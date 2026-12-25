package controller

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/chrisjhchung/tailnet-policy-operator/api/v1alpha1"
	"github.com/chrisjhchung/tailnet-policy-operator/internal/tsapi"
)

const ns = "default"

type harness struct {
	t    *testing.T
	name string
	api  *tsapi.Fake
}

func ptr[T any](v T) *T { return &v }

// setup creates credentials and a TailnetPolicy named after the test case,
// selecting only fragments labelled case=<name>.
func setup(t *testing.T, name string, live string, mutate func(*v1alpha1.TailnetPolicy)) *harness {
	t.Helper()
	h := &harness{t: t, name: name, api: tsapi.NewFake(live)}
	fakes.Store(name, h.api)
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns}, StringData: map[string]string{"client_id": "id", "client_secret": "secret"}}
	must(t, k8s.Create(context.Background(), secret))
	tp := &v1alpha1.TailnetPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: v1alpha1.TailnetPolicySpec{
			Tailnet:              name,
			APIURL:               "https://api.example.com",
			CredentialsSecretRef: v1alpha1.SecretReference{Name: name, Namespace: ns},
			Manage:               []v1alpha1.ManagedKey{"groups"},
			Mode:                 v1alpha1.ModeEnforce,
			Drift:                v1alpha1.DriftReport,
			Interval:             metav1.Duration{Duration: 200 * time.Millisecond},
			FragmentSelector:     &metav1.LabelSelector{MatchLabels: map[string]string{"case": name}},
			Safety:               v1alpha1.Safety{RequireTests: ptr(false)},
			Paused:               true,
		},
	}
	if mutate != nil {
		mutate(tp)
	}
	must(t, k8s.Create(context.Background(), tp))
	t.Cleanup(func() {
		_ = k8s.Delete(context.Background(), tp)
		_ = k8s.Delete(context.Background(), secret)
		_ = k8s.DeleteAllOf(context.Background(), &v1alpha1.PolicyFragment{}, client.InNamespace(ns), client.MatchingLabels{"case": name})
	})
	return h
}

// start unpauses the policy; tests create their fragments first so the first
// reconcile already sees them (an empty first pass would adopt the live state).
func (h *harness) start() {
	h.t.Helper()
	tp := h.policy()
	patch := client.MergeFrom(tp.DeepCopy())
	tp.Spec.Paused = false
	must(h.t, k8s.Patch(context.Background(), tp, patch))
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (h *harness) fragment(name string, spec v1alpha1.PolicyFragmentSpec) *v1alpha1.PolicyFragment {
	h.t.Helper()
	f := &v1alpha1.PolicyFragment{ObjectMeta: metav1.ObjectMeta{Name: h.name + "-" + name, Namespace: ns, Labels: map[string]string{"case": h.name}}, Spec: spec}
	must(h.t, k8s.Create(context.Background(), f))
	return f
}

func groups(kv ...string) v1alpha1.PolicyFragmentSpec {
	g := map[string][]string{}
	for i := 0; i < len(kv); i += 2 {
		g[kv[i]] = []string{kv[i+1]}
	}
	return v1alpha1.PolicyFragmentSpec{Groups: g}
}

func (h *harness) policy() *v1alpha1.TailnetPolicy {
	var tp v1alpha1.TailnetPolicy
	must(h.t, k8s.Get(context.Background(), types.NamespacedName{Name: h.name}, &tp))
	return &tp
}

func (h *harness) cond(typ string) *metav1.Condition {
	return meta.FindStatusCondition(h.policy().Status.Conditions, typ)
}

// eventually polls until ok returns true.
func (h *harness) eventually(what string, ok func() bool) {
	h.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	h.t.Fatalf("timed out waiting for %s; status: %+v", what, h.policy().Status)
}

func (h *harness) waitCond(typ string, status metav1.ConditionStatus, reason string) {
	h.t.Helper()
	h.eventually(typ+"="+string(status)+" "+reason, func() bool {
		c := h.cond(typ)
		return c != nil && c.Status == status && (reason == "" || c.Reason == reason)
	})
}

func (h *harness) sets() int { _, _, s := h.api.Calls(); return s }

// settle lets several reconcile intervals pass.
func settle() { time.Sleep(700 * time.Millisecond) }

func (h *harness) approve() {
	h.t.Helper()
	h.eventually("pending hash", func() bool { return h.policy().Status.Pending != nil })
	tp := h.policy()
	patch := client.MergeFrom(tp.DeepCopy())
	tp.Annotations = map[string]string{v1alpha1.ApproveAnnotation: tp.Status.Pending.Hash}
	must(h.t, k8s.Patch(context.Background(), tp, patch))
}

func (h *harness) live() string { return string(h.api.Doc()) }

func TestObserveNeverWrites(t *testing.T) {
	h := setup(t, "observe", `{"groups":{}}`, func(tp *v1alpha1.TailnetPolicy) { tp.Spec.Mode = v1alpha1.ModeObserve })
	h.fragment("a", groups("group:a", "a@example.com"))
	h.start()
	h.waitCond(v1alpha1.ConditionSynced, metav1.ConditionFalse, reasonOutOfSync)
	settle()
	if _, validates, sets := h.api.Calls(); validates != 0 || sets != 0 {
		t.Fatalf("Observe called validate=%d set=%d", validates, sets)
	}
	if p := h.policy().Status.Pending; p == nil || p.Added != 1 || !strings.Contains(p.Diff, "group:a") {
		t.Fatalf("pending = %+v", p)
	}
}

func TestDryRunValidatesOnly(t *testing.T) {
	h := setup(t, "dryrun", `{"groups":{}}`, func(tp *v1alpha1.TailnetPolicy) { tp.Spec.Mode = v1alpha1.ModeDryRun })
	h.fragment("a", groups("group:a", "a@example.com"))
	h.start()
	h.waitCond(v1alpha1.ConditionValid, metav1.ConditionTrue, reasonValidated)
	settle()
	if _, validates, sets := h.api.Calls(); validates == 0 || sets != 0 {
		t.Fatalf("DryRun validate=%d set=%d", validates, sets)
	}
}

func TestValidationFailureIsVerbatimAndBlocksWrite(t *testing.T) {
	h := setup(t, "invalid", `{"groups":{}}`, nil)
	h.api.ValidateErr = &tsapi.ValidationError{Message: "group:a: bad member"}
	h.fragment("a", groups("group:a", "a@example.com"))
	h.start()
	h.waitCond(v1alpha1.ConditionBlocked, metav1.ConditionTrue, reasonApproval)
	h.approve()
	h.waitCond(v1alpha1.ConditionValid, metav1.ConditionFalse, reasonValidationFailed)
	if got := h.cond(v1alpha1.ConditionValid).Message; got != "group:a: bad member" {
		t.Fatalf("message = %q", got)
	}
	if h.sets() != 0 {
		t.Fatal("wrote an invalid policy")
	}
}

func TestFirstWriteNeedsApprovalThenAppliesWithIfMatch(t *testing.T) {
	h := setup(t, "first", `{"groups":{}}`, nil)
	h.fragment("a", groups("group:a", "a@example.com"))
	h.start()
	h.waitCond(v1alpha1.ConditionBlocked, metav1.ConditionTrue, reasonApproval)
	settle()
	if h.sets() != 0 {
		t.Fatal("wrote before approval")
	}
	h.approve()
	h.waitCond(v1alpha1.ConditionSynced, metav1.ConditionTrue, reasonInSync)
	if h.sets() != 1 || !strings.Contains(h.live(), "group:a") {
		t.Fatalf("sets=%d live=%s", h.sets(), h.live())
	}
	if h.policy().Status.LastAppliedHash == "" || h.policy().Status.LastAppliedTime == nil {
		t.Fatal("lastApplied not recorded")
	}
	// Later changes need no approval.
	h.fragment("b", groups("group:b", "b@example.com"))
	h.eventually("second apply", func() bool { return strings.Contains(h.live(), "group:b") })
	if h.cond(v1alpha1.ConditionBlocked).Status != metav1.ConditionFalse {
		t.Fatal("blocked after approved first write")
	}
}

func TestRemovalsAboveMaxNeedApproval(t *testing.T) {
	h := setup(t, "removals", `{"groups":{"group:a":["a@example.com"]}}`, func(tp *v1alpha1.TailnetPolicy) { tp.Spec.Safety.MaxRemovals = ptr(int32(0)) })
	f := h.fragment("a", groups("group:a", "a@example.com"))
	h.start()
	h.eventually("adoption", func() bool { return h.policy().Status.LastAppliedHash != "" })
	if h.sets() != 0 {
		t.Fatal("adoption must not write")
	}
	must(t, k8s.Get(context.Background(), client.ObjectKeyFromObject(f), f))
	f.Spec = groups("group:b", "b@example.com")
	must(t, k8s.Update(context.Background(), f))
	h.waitCond(v1alpha1.ConditionBlocked, metav1.ConditionTrue, reasonApproval)
	if h.sets() != 0 {
		t.Fatal("removal written without approval")
	}
	h.approve()
	h.eventually("approved removal applied", func() bool { return strings.Contains(h.live(), "group:b") && !strings.Contains(h.live(), "group:a") })
}

func TestRequireTestsBlocks(t *testing.T) {
	h := setup(t, "tests", `{"groups":{}}`, func(tp *v1alpha1.TailnetPolicy) { tp.Spec.Safety.RequireTests = nil })
	h.fragment("a", groups("group:a", "a@example.com"))
	h.start()
	h.waitCond(v1alpha1.ConditionBlocked, metav1.ConditionTrue, reasonTestsRequired)
	h.approve()
	settle()
	if h.sets() != 0 {
		t.Fatal("wrote without tests")
	}
}

func TestPreconditionFailedRetriesWithFreshState(t *testing.T) {
	h := setup(t, "etag", `{"groups":{}}`, nil)
	var once atomic.Bool
	h.api.BeforeSet = func() {
		if once.CompareAndSwap(false, true) {
			h.api.Replace(`{"groups":{},"hosts":{"h":"100.64.0.1"}}`)
		}
	}
	h.fragment("a", groups("group:a", "a@example.com"))
	h.start()
	h.waitCond(v1alpha1.ConditionBlocked, metav1.ConditionTrue, reasonApproval)
	h.approve()
	h.eventually("write after 412", func() bool { return strings.Contains(h.live(), "group:a") })
	if !strings.Contains(h.live(), "100.64.0.1") {
		t.Fatalf("unmanaged key lost: %s", h.live())
	}
}

func adopted(t *testing.T, name string, drift v1alpha1.DriftPolicy) *harness {
	h := setup(t, name, `{"groups":{"group:a":["a@example.com"]}}`, func(tp *v1alpha1.TailnetPolicy) { tp.Spec.Drift = drift })
	h.fragment("a", groups("group:a", "a@example.com"))
	h.start()
	h.eventually("adoption", func() bool { return h.policy().Status.LastAppliedHash != "" })
	return h
}

func TestDriftReportDoesNotWrite(t *testing.T) {
	h := adopted(t, "driftreport", v1alpha1.DriftReport)
	h.api.Replace(`{"groups":{"group:a":["a@example.com"],"group:rogue":["x@example.com"]}}`)
	h.waitCond(v1alpha1.ConditionDrifted, metav1.ConditionTrue, reasonDrift)
	settle()
	if h.sets() != 0 {
		t.Fatal("Report mode wrote")
	}
	if !strings.Contains(h.policy().Status.Pending.Diff, "group:rogue") {
		t.Fatal("diff should show the out-of-band edit")
	}
}

func TestDriftEnforceRestores(t *testing.T) {
	h := adopted(t, "driftenforce", v1alpha1.DriftEnforce)
	h.api.Replace(`{"groups":{"group:a":["a@example.com"],"group:rogue":["x@example.com"]}}`)
	// One removal is within maxRemovals (5), so no approval is needed.
	h.eventually("rogue removed", func() bool { return !strings.Contains(h.live(), "group:rogue") })
	h.waitCond(v1alpha1.ConditionDrifted, metav1.ConditionFalse, "")
}

func TestPausedDoesNothing(t *testing.T) {
	h := setup(t, "paused", `{"groups":{}}`, func(tp *v1alpha1.TailnetPolicy) { tp.Spec.Paused = true })
	h.fragment("a", groups("group:a", "a@example.com"))
	h.waitCond(v1alpha1.ConditionReady, metav1.ConditionFalse, reasonPaused)
	settle()
	if gets, _, _ := h.api.Calls(); gets != 0 {
		t.Fatalf("paused policy called the API %d times", gets)
	}
}

func TestMissingSecretSetsCondition(t *testing.T) {
	h := setup(t, "nosecret", `{"groups":{}}`, func(tp *v1alpha1.TailnetPolicy) { tp.Spec.CredentialsSecretRef.Name = "absent" })
	h.start()
	h.waitCond(v1alpha1.ConditionReady, metav1.ConditionFalse, reasonCredentials)
	if strings.Contains(h.cond(v1alpha1.ConditionReady).Message, "secret\"") {
		t.Fatal("message must not leak credentials")
	}
}

func TestFragmentVerdicts(t *testing.T) {
	h := setup(t, "verdicts", `{"groups":{}}`, func(tp *v1alpha1.TailnetPolicy) { tp.Spec.Mode = v1alpha1.ModeObserve })
	older := h.fragment("a", groups("group:x", "a@example.com"))
	time.Sleep(1100 * time.Millisecond) // creationTimestamp has 1s resolution
	newer := h.fragment("b", groups("group:x", "b@example.com"))
	notManaged := h.fragment("c", v1alpha1.PolicyFragmentSpec{Hosts: map[string]string{"h": "100.64.0.2"}})
	h.start()
	accepted := func(f *v1alpha1.PolicyFragment) *metav1.Condition {
		var got v1alpha1.PolicyFragment
		_ = k8s.Get(context.Background(), client.ObjectKeyFromObject(f), &got)
		return meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionAccepted)
	}
	h.eventually("verdicts", func() bool {
		o, n, m := accepted(older), accepted(newer), accepted(notManaged)
		return o != nil && o.Status == metav1.ConditionTrue &&
			n != nil && n.Status == metav1.ConditionFalse && n.Reason == v1alpha1.ReasonConflict &&
			m != nil && m.Status == metav1.ConditionFalse && m.Reason == v1alpha1.ReasonNotManaged
	})
}

func TestNoFragmentsNeverAdoptsAndKeepsFirstWriteGate(t *testing.T) {
	h := setup(t, "nofrags", `{"groups":{}}`, nil)
	h.start()
	h.waitCond(v1alpha1.ConditionBlocked, metav1.ConditionTrue, reasonNoFragments)
	settle()
	if st := h.policy().Status; st.LastAppliedHash != "" || h.sets() != 0 {
		t.Fatalf("adopted or wrote with no fragments: %+v", st)
	}
	h.fragment("a", groups("group:a", "a@example.com"))
	h.waitCond(v1alpha1.ConditionBlocked, metav1.ConditionTrue, reasonApproval)
	if h.sets() != 0 {
		t.Fatal("first batch of fragments skipped the approval gate")
	}
}
