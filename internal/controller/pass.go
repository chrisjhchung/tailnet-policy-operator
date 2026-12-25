package controller

import (
	"context"
	"errors"
	"fmt"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/chrisjhchung/tailnet-policy-operator/api/v1alpha1"
	"github.com/chrisjhchung/tailnet-policy-operator/internal/policy"
	"github.com/chrisjhchung/tailnet-policy-operator/internal/tsapi"
)

// pass holds the state of one reconcile attempt against a reachable API.
type pass struct {
	r   *TailnetPolicyReconciler
	tp  *v1alpha1.TailnetPolicy
	api tsapi.PolicyAPI

	etag        string
	res         *policy.Result
	live        policy.Blocks
	diff        policy.Diff
	liveHash    string
	desiredHash string
	inSync      bool
	drifted     bool
}

func (p *pass) run(ctx context.Context, frags []v1alpha1.PolicyFragment) (ctrl.Result, error) {
	tp := p.tp
	doc, etag, err := p.api.Get(ctx)
	if err != nil {
		return p.apiFailure(err)
	}
	p.etag, tp.Status.LiveETag = etag, etag

	manage := make([]string, len(tp.Spec.Manage))
	for i, k := range tp.Spec.Manage {
		manage[i] = string(k)
	}
	if p.res, err = policy.Compose(toFragments(frags), manage, doc); err == nil {
		p.live, err = policy.ManagedBlocks(doc, manage)
	}
	if err == nil {
		p.diff, err = policy.Compare(p.live, p.res.Managed)
	}
	if err != nil {
		setReady(tp, false, reasonInvalidLive, err.Error())
		return ctrl.Result{RequeueAfter: interval(tp)}, nil
	}
	p.r.reportFragments(ctx, frags, p.res.Verdicts)
	p.classify()

	switch tp.Spec.Mode {
	case v1alpha1.ModeEnforce:
		return p.enforce(ctx)
	case v1alpha1.ModeDryRun:
		return p.dryRun(ctx)
	}
	clearCondition(tp, v1alpha1.ConditionValid)
	setBlocked(tp, false, reasonObserving, "Observe mode never writes")
	setReady(tp, true, reasonObserving, "observing; no writes in Observe mode")
	return p.again(), nil
}

func (p *pass) again() ctrl.Result { return ctrl.Result{RequeueAfter: interval(p.tp)} }

// classify derives sync/drift state and publishes status.pending.
func (p *pass) classify() {
	tp := p.tp
	p.liveHash, p.desiredHash = policy.Hash(p.live), policy.Hash(p.res.Managed)
	p.inSync = p.diff.Empty()
	p.drifted = !p.inSync && tp.Status.LastAppliedHash != "" && p.liveHash != tp.Status.LastAppliedHash

	if p.inSync {
		tp.Status.Pending = nil
		setCondition(tp, v1alpha1.ConditionSynced, true, reasonInSync, "live policy matches the desired policy")
	} else {
		tp.Status.Pending = &v1alpha1.Pending{
			Hash:    policy.DiffHash(p.live, p.res.Managed),
			Added:   int32(p.diff.Added),
			Removed: int32(p.diff.Removed),
			Changed: int32(p.diff.Changed),
			Diff:    p.diff.Text,
		}
		setCondition(tp, v1alpha1.ConditionSynced, false, reasonOutOfSync,
			fmt.Sprintf("%d to add, %d to remove, %d to change", p.diff.Added, p.diff.Removed, p.diff.Changed))
	}
	if p.drifted {
		if setCondition(tp, v1alpha1.ConditionDrifted, true, reasonDrift, "live managed blocks differ from what the operator last applied") {
			p.r.event(tp, "Warning", "Drift", "live policy was edited outside the operator")
		}
	} else {
		setCondition(tp, v1alpha1.ConditionDrifted, false, reasonInSync, "no out-of-band edits detected")
	}
}

func (p *pass) dryRun(ctx context.Context) (ctrl.Result, error) {
	tp := p.tp
	setBlocked(tp, false, reasonObserving, "DryRun mode never writes")
	if p.inSync {
		setCondition(tp, v1alpha1.ConditionValid, true, reasonInSync, "nothing to validate: live is in sync")
		setReady(tp, true, reasonObserving, "dry run; live is in sync")
		return p.again(), nil
	}
	if res, stop, err := p.validate(ctx); stop {
		return res, err
	}
	setReady(tp, true, reasonObserving, "dry run; change validated, not written")
	return p.again(), nil
}

// validate asks Tailscale to check the desired document. stop is true when the
// pass must end with the returned result.
func (p *pass) validate(ctx context.Context) (res ctrl.Result, stop bool, err error) {
	tp := p.tp
	err = p.api.Validate(ctx, p.res.Document)
	var ve *tsapi.ValidationError
	switch {
	case err == nil:
		setCondition(tp, v1alpha1.ConditionValid, true, reasonValidated, "Tailscale accepted the desired policy")
		return res, false, nil
	case errors.As(err, &ve):
		p.rejected(ve.Message)
		return p.again(), true, nil
	}
	res, err = p.apiFailure(err)
	return res, true, err
}

func (p *pass) rejected(message string) {
	tp := p.tp
	if setCondition(tp, v1alpha1.ConditionValid, false, reasonValidationFailed, message) {
		p.r.event(tp, "Warning", "ValidationFailed", message)
	}
	setReady(tp, false, reasonValidationFailed, message)
}

func (p *pass) enforce(ctx context.Context) (ctrl.Result, error) {
	tp := p.tp
	if tp.Status.FragmentCount == 0 {
		// Never adopt or write on an empty selection: a later first batch of
		// fragments must still pass the first-write approval gate.
		msg := "no PolicyFragments selected; nothing is adopted or written"
		if setBlocked(tp, true, reasonNoFragments, msg) {
			p.r.event(tp, "Warning", reasonNoFragments, msg)
		}
		setReady(tp, false, reasonNoFragments, msg)
		return p.again(), nil
	}
	if p.inSync {
		p.adopt()
		setBlocked(tp, false, reasonUnblocked, "")
		setReady(tp, true, reasonInSync, "live policy matches the desired policy")
		return p.again(), nil
	}
	if p.drifted && tp.Spec.Drift != v1alpha1.DriftEnforce {
		setBlocked(tp, false, reasonDriftHeld, "")
		setReady(tp, false, reasonDriftHeld, "live policy was edited outside the operator; drift is Report so nothing was written (see status.pending.diff)")
		return p.again(), nil
	}
	if blocked, msg := p.gate(); blocked != "" {
		if setBlocked(tp, true, blocked, msg) {
			p.r.event(tp, "Warning", blocked, msg)
		}
		setReady(tp, false, blocked, msg)
		return p.again(), nil
	}
	if res, stop, err := p.validate(ctx); stop {
		return res, err
	}
	setBlocked(tp, false, reasonUnblocked, "")
	return p.write(ctx)
}

// gate returns a reason and message when a safety gate stops the write.
func (p *pass) gate() (reason, message string) {
	tp := p.tp
	if tp.Spec.Safety.RequireTestsEnabled() {
		ok, err := policy.HasTests(p.res.Document)
		if err != nil {
			return reasonInvalidLive, err.Error()
		}
		if !ok {
			return reasonTestsRequired, "the composed policy has no tests or sshTests; add a PolicyFragment with tests or set safety.requireTests=false"
		}
	}
	maxRemovals := tp.Spec.Safety.MaxRemovalsOrDefault()
	first := tp.Status.LastAppliedHash == ""
	if !first && p.diff.Removed <= maxRemovals {
		return "", ""
	}
	hash := tp.Status.Pending.Hash
	if tp.Annotations[v1alpha1.ApproveAnnotation] == hash {
		return "", ""
	}
	why := fmt.Sprintf("it removes %d entries (safety.maxRemovals is %d)", p.diff.Removed, maxRemovals)
	if first {
		why = "it is the first write for this TailnetPolicy"
	}
	return reasonApproval, fmt.Sprintf("approval required because %s: review status.pending.diff, then set annotation %s=%s", why, v1alpha1.ApproveAnnotation, hash)
}

func (p *pass) write(ctx context.Context) (ctrl.Result, error) {
	tp := p.tp
	newETag, err := p.api.Set(ctx, p.res.Document, p.etag)
	var ve *tsapi.ValidationError
	switch {
	case err == nil:
		now := metav1.Now()
		tp.Status.LastAppliedETag, tp.Status.LastAppliedHash, tp.Status.LastAppliedTime = newETag, p.desiredHash, &now
		setCondition(tp, v1alpha1.ConditionSynced, false, reasonConfirming, "written; confirming against live")
		setReady(tp, true, reasonConfirming, "policy written; confirming")
		p.r.event(tp, "Normal", "Applied", fmt.Sprintf("wrote policy: %d added, %d removed, %d changed", p.diff.Added, p.diff.Removed, p.diff.Changed))
		return ctrl.Result{RequeueAfter: confirmDelay}, nil
	case errors.Is(err, tsapi.ErrPreconditionFailed):
		return ctrl.Result{RequeueAfter: retryDelay}, nil
	case errors.As(err, &ve):
		p.rejected(ve.Message)
		return p.again(), nil
	}
	return p.apiFailure(err)
}

// adopt records the live state as applied without writing.
func (p *pass) adopt() {
	st := &p.tp.Status
	if st.LastAppliedHash != p.desiredHash || st.LastAppliedTime == nil {
		now := metav1.Now()
		st.LastAppliedTime = &now
	}
	st.LastAppliedHash, st.LastAppliedETag = p.desiredHash, p.etag
}

// apiFailure records an API error. Rate limiting honours Retry-After; the rest back off.
func (p *pass) apiFailure(err error) (ctrl.Result, error) {
	setReady(p.tp, false, reasonAPIError, err.Error())
	var se *tsapi.StatusError
	if errors.As(err, &se) && se.RetryAfter > 0 {
		return ctrl.Result{RequeueAfter: se.RetryAfter}, nil
	}
	return ctrl.Result{}, err
}

func toFragments(frags []v1alpha1.PolicyFragment) []policy.Fragment {
	out := make([]policy.Fragment, len(frags))
	for i, f := range frags {
		out[i] = policy.Fragment{Namespace: f.Namespace, Name: f.Name, Created: f.CreationTimestamp.Time, Spec: f.Spec}
	}
	return out
}

// reportFragments writes each fragment's Accepted condition when it changed.
func (r *TailnetPolicyReconciler) reportFragments(ctx context.Context, frags []v1alpha1.PolicyFragment, verdicts map[string]policy.Verdict) {
	for i := range frags {
		f := &frags[i]
		v := verdicts[f.Namespace+"/"+f.Name]
		status := metav1.ConditionFalse
		if v.Accepted {
			status = metav1.ConditionTrue
		}
		cond := metav1.Condition{Type: v1alpha1.ConditionAccepted, Status: status, Reason: v.Reason, Message: v.Message, ObservedGeneration: f.Generation}
		changed := meta.SetStatusCondition(&f.Status.Conditions, cond)
		if !changed && f.Status.ObservedGeneration == f.Generation {
			continue
		}
		f.Status.ObservedGeneration = f.Generation
		if err := r.Status().Update(ctx, f); err != nil && !apierrors.IsNotFound(err) {
			log.FromContext(ctx).Error(err, "update PolicyFragment status", "fragment", f.Namespace+"/"+f.Name)
		}
	}
}

func (r *TailnetPolicyReconciler) event(tp *v1alpha1.TailnetPolicy, eventType, reason, message string) {
	if r.Recorder != nil {
		r.Recorder.Eventf(tp, nil, eventType, reason, "Reconcile", "%s", message)
	}
}
