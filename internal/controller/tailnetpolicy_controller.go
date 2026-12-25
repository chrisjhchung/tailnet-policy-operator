// Package controller reconciles TailnetPolicy objects against the Tailscale API.
package controller

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/chrisjhchung/tailnet-policy-operator/api/v1alpha1"
	"github.com/chrisjhchung/tailnet-policy-operator/internal/tsapi"
)

const (
	defaultInterval = 5 * time.Minute
	confirmDelay    = 5 * time.Second
	retryDelay      = time.Millisecond
	credentialRetry = time.Minute
)

// Condition reasons set by this controller.
const (
	reasonReconciled        = "Reconciled"
	reasonPaused            = "Paused"
	reasonObserving         = "Observing"
	reasonFragmentListError = "FragmentListFailed"
	reasonCredentials       = "CredentialsUnavailable"
	reasonAPIError          = "APIError"
	reasonInvalidLive       = "InvalidLivePolicy"
	reasonInSync            = "InSync"
	reasonOutOfSync         = "OutOfSync"
	reasonConfirming        = "Confirming"
	reasonDrift             = "LiveEdited"
	reasonDriftHeld         = "DriftHeld"
	reasonTestsRequired     = "TestsRequired"
	reasonApproval          = "ApprovalRequired"
	reasonValidationFailed  = "ValidationFailed"
	reasonValidated         = "Validated"
	reasonNotChecked        = "NotChecked"
	reasonNoFragments       = "NoFragments"
	reasonUnblocked         = "NoGateTripped"
)

// APIFactory builds a PolicyAPI for a resolved configuration.
type APIFactory func(tsapi.Config) tsapi.PolicyAPI

// DefaultAPIFactory builds the real HTTP client with request metrics.
func DefaultAPIFactory(cfg tsapi.Config) tsapi.PolicyAPI {
	cfg.Observe = ObserveAPI
	return tsapi.New(cfg)
}

// TailnetPolicyReconciler reconciles a TailnetPolicy.
type TailnetPolicyReconciler struct {
	client.Client
	// Secrets reads credential Secrets uncached, so only "get" is needed on them.
	Secrets    client.Reader
	Recorder   events.EventRecorder
	NewAPI     APIFactory
	apiClients sync.Map // policy name -> cachedAPI
}

type cachedAPI struct {
	secretRV string
	apiURL   string
	tailnet  string
	api      tsapi.PolicyAPI
}

// +kubebuilder:rbac:groups=tailnetpolicy.dev,resources=tailnetpolicies,verbs=get;list;watch
// +kubebuilder:rbac:groups=tailnetpolicy.dev,resources=tailnetpolicies/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=tailnetpolicy.dev,resources=policyfragments,verbs=get;list;watch
// +kubebuilder:rbac:groups=tailnetpolicy.dev,resources=policyfragments/status,verbs=get;update;patch
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch

// Reconcile implements reconcile.Reconciler.
func (r *TailnetPolicyReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var tp v1alpha1.TailnetPolicy
	if err := r.Get(ctx, req.NamespacedName, &tp); err != nil {
		if apierrors.IsNotFound(err) {
			r.apiClients.Delete(req.Name)
			forgetMetrics(req.Name)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	before := tp.Status.DeepCopy()
	tp.Status.ObservedGeneration = tp.Generation

	res, runErr := r.run(ctx, &tp)
	publishMetrics(&tp)
	if !equality.Semantic.DeepEqual(before, &tp.Status) {
		if err := r.Status().Update(ctx, &tp); err != nil {
			return ctrl.Result{}, errors.Join(runErr, err)
		}
	}
	return res, runErr
}

// run is one pass of the reconcile algorithm; it records its outcome in tp.Status.
func (r *TailnetPolicyReconciler) run(ctx context.Context, tp *v1alpha1.TailnetPolicy) (ctrl.Result, error) {
	frags, err := r.selectFragments(ctx, tp)
	if err != nil {
		// Never treat a failed List as "no fragments": hold, and write nothing.
		setBlocked(tp, true, reasonFragmentListError, err.Error())
		setReady(tp, false, reasonFragmentListError, err.Error())
		return ctrl.Result{}, err
	}
	tp.Status.FragmentCount = int32(len(frags))

	if tp.Spec.Paused {
		setReady(tp, false, reasonPaused, "reconciliation is paused")
		return ctrl.Result{}, nil
	}

	api, err := r.apiFor(ctx, tp)
	if err != nil {
		setReady(tp, false, reasonCredentials, err.Error())
		return ctrl.Result{RequeueAfter: credentialRetry}, nil
	}
	p := &pass{r: r, tp: tp, api: api}
	return p.run(ctx, frags)
}

func interval(tp *v1alpha1.TailnetPolicy) time.Duration {
	if d := tp.Spec.Interval.Duration; d > 0 {
		return d
	}
	return defaultInterval
}

// apiFor returns the cached API client, rebuilding it when the Secret or endpoint changed.
func (r *TailnetPolicyReconciler) apiFor(ctx context.Context, tp *v1alpha1.TailnetPolicy) (tsapi.PolicyAPI, error) {
	ref := tp.Spec.CredentialsSecretRef
	var secret corev1.Secret
	if err := r.Secrets.Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, &secret); err != nil {
		return nil, fmt.Errorf("read credentials secret %s/%s: %w", ref.Namespace, ref.Name, err)
	}
	id, secretValue := string(secret.Data["client_id"]), string(secret.Data["client_secret"])
	if id == "" || secretValue == "" {
		return nil, fmt.Errorf("credentials secret %s/%s must have non-empty keys client_id and client_secret", ref.Namespace, ref.Name)
	}
	if v, ok := r.apiClients.Load(tp.Name); ok {
		c := v.(cachedAPI)
		if c.secretRV == secret.ResourceVersion && c.apiURL == tp.Spec.APIURL && c.tailnet == tp.Spec.Tailnet {
			return c.api, nil
		}
	}
	api := r.NewAPI(tsapi.Config{BaseURL: tp.Spec.APIURL, Tailnet: tp.Spec.Tailnet, ClientID: id, ClientSecret: secretValue})
	r.apiClients.Store(tp.Name, cachedAPI{secretRV: secret.ResourceVersion, apiURL: tp.Spec.APIURL, tailnet: tp.Spec.Tailnet, api: api})
	return api, nil
}

// selector converts an optional LabelSelector; nil selects everything.
func selector(s *metav1.LabelSelector) (labels.Selector, error) {
	if s == nil {
		return labels.Everything(), nil
	}
	return metav1.LabelSelectorAsSelector(s)
}

// selectFragments lists the fragments this policy owns, oldest first is left to policy.Compose.
func (r *TailnetPolicyReconciler) selectFragments(ctx context.Context, tp *v1alpha1.TailnetPolicy) ([]v1alpha1.PolicyFragment, error) {
	fragSel, err := selector(tp.Spec.FragmentSelector)
	if err != nil {
		return nil, fmt.Errorf("fragmentSelector: %w", err)
	}
	var list v1alpha1.PolicyFragmentList
	if err := r.List(ctx, &list, client.MatchingLabelsSelector{Selector: fragSel}); err != nil {
		return nil, fmt.Errorf("list PolicyFragments: %w", err)
	}
	nsSel, err := selector(tp.Spec.NamespaceSelector)
	if err != nil {
		return nil, fmt.Errorf("namespaceSelector: %w", err)
	}
	if nsSel.Empty() {
		return list.Items, nil
	}
	var namespaces corev1.NamespaceList
	if err := r.List(ctx, &namespaces, client.MatchingLabelsSelector{Selector: nsSel}); err != nil {
		return nil, fmt.Errorf("list Namespaces: %w", err)
	}
	allowed := make(map[string]bool, len(namespaces.Items))
	for _, ns := range namespaces.Items {
		allowed[ns.Name] = true
	}
	var out []v1alpha1.PolicyFragment
	for _, f := range list.Items {
		if allowed[f.Namespace] {
			out = append(out, f)
		}
	}
	return out, nil
}

// SetupWithManager wires watches. Status-only updates never retrigger a reconcile.
func (r *TailnetPolicyReconciler) SetupWithManager(mgr ctrl.Manager) error {
	enqueueAll := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, _ client.Object) []reconcile.Request {
		var list v1alpha1.TailnetPolicyList
		if err := r.List(ctx, &list); err != nil {
			log.FromContext(ctx).Error(err, "list TailnetPolicies to enqueue")
			return nil
		}
		reqs := make([]reconcile.Request, len(list.Items))
		for i, tp := range list.Items {
			reqs[i] = reconcile.Request{NamespacedName: types.NamespacedName{Name: tp.Name}}
		}
		return reqs
	})
	return ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.TailnetPolicy{}, builder.WithPredicates(predicate.Or(predicate.GenerationChangedPredicate{}, predicate.AnnotationChangedPredicate{}))).
		Watches(&v1alpha1.PolicyFragment{}, enqueueAll, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Named("tailnetpolicy").
		Complete(r)
}
