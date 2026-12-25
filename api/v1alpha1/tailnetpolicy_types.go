package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ApproveAnnotation approves the pending change whose hash it carries.
const ApproveAnnotation = "tailnetpolicy.dev/approve"

// Condition types reported on a TailnetPolicy.
const (
	ConditionReady   = "Ready"
	ConditionSynced  = "Synced"
	ConditionDrifted = "Drifted"
	ConditionBlocked = "Blocked"
	ConditionValid   = "Valid"
)

// Mode controls how far the operator goes.
// +kubebuilder:validation:Enum=Observe;DryRun;Enforce
type Mode string

// Operating modes.
const (
	ModeObserve Mode = "Observe"
	ModeDryRun  Mode = "DryRun"
	ModeEnforce Mode = "Enforce"
)

// DriftPolicy controls what happens when live was edited out of band.
// +kubebuilder:validation:Enum=Report;Enforce
type DriftPolicy string

// Drift policies.
const (
	DriftReport  DriftPolicy = "Report"
	DriftEnforce DriftPolicy = "Enforce"
)

// ManagedKey is a top-level key of the policy file.
// +kubebuilder:validation:Enum=groups;hosts;tagOwners;acls;grants;ssh;nodeAttrs;autoApprovers;postures;ipsets;tests;sshTests
type ManagedKey string

// SecretReference names the Secret holding the OAuth client credentials
// (keys client_id and client_secret).
type SecretReference struct {
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`
	// +kubebuilder:validation:MinLength=1
	Namespace string `json:"namespace"`
}

// Safety holds the write guards.
type Safety struct {
	// RequireTests refuses to write a document without tests or sshTests.
	// +kubebuilder:default=true
	// +optional
	RequireTests *bool `json:"requireTests,omitempty"`
	// MaxRemovals is the most top-level entries one apply may remove without approval.
	// +kubebuilder:default=5
	// +kubebuilder:validation:Minimum=0
	// +optional
	MaxRemovals *int32 `json:"maxRemovals,omitempty"`
}

// TailnetPolicySpec defines the desired state of a tailnet policy.
type TailnetPolicySpec struct {
	// Tailnet is the tailnet name; "-" means the credential's own tailnet.
	// +kubebuilder:default="-"
	Tailnet string `json:"tailnet,omitempty"`
	// APIURL overrides the Tailscale API base URL.
	// +kubebuilder:default="https://api.tailscale.com"
	APIURL string `json:"apiURL,omitempty"`
	// CredentialsSecretRef points at the OAuth client credentials.
	CredentialsSecretRef SecretReference `json:"credentialsSecretRef"`
	// +kubebuilder:default=Observe
	Mode Mode `json:"mode,omitempty"`
	// Paused stops all reconciliation work.
	Paused bool `json:"paused,omitempty"`
	// Interval is the period of the live re-check (drift detection).
	// +kubebuilder:default="5m"
	Interval metav1.Duration `json:"interval,omitempty"`
	// +kubebuilder:default=Report
	Drift DriftPolicy `json:"drift,omitempty"`
	// Manage lists the top-level keys this operator owns. Others are carried over untouched.
	// +kubebuilder:validation:MinItems=1
	Manage []ManagedKey `json:"manage"`
	// FragmentSelector selects PolicyFragments by label; empty selects all.
	// +optional
	FragmentSelector *metav1.LabelSelector `json:"fragmentSelector,omitempty"`
	// NamespaceSelector selects fragment namespaces by label; empty selects all.
	// +optional
	NamespaceSelector *metav1.LabelSelector `json:"namespaceSelector,omitempty"`
	// +kubebuilder:default={requireTests: true, maxRemovals: 5}
	Safety Safety `json:"safety,omitempty"`
}

// Pending describes the change between live and desired.
type Pending struct {
	// Hash binds an approval to this exact change.
	Hash    string `json:"hash,omitempty"`
	Added   int32  `json:"added"`
	Removed int32  `json:"removed"`
	Changed int32  `json:"changed"`
	// Diff is a unified diff of the canonical managed blocks, truncated to 8 KiB.
	Diff string `json:"diff,omitempty"`
}

// TailnetPolicyStatus reports the observed state.
type TailnetPolicyStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
	LiveETag   string             `json:"liveETag,omitempty"`
	// LastAppliedETag is the live ETag when the operator last wrote or adopted.
	LastAppliedETag string `json:"lastAppliedETag,omitempty"`
	// LastAppliedHash is the hash of the managed blocks last written or adopted.
	LastAppliedHash string       `json:"lastAppliedHash,omitempty"`
	LastAppliedTime *metav1.Time `json:"lastAppliedTime,omitempty"`
	FragmentCount   int32        `json:"fragmentCount"`
	// Pending is empty when live is in sync.
	Pending *Pending `json:"pending,omitempty"`
	Message string   `json:"message,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster
// +kubebuilder:printcolumn:name="Mode",type=string,JSONPath=`.spec.mode`
// +kubebuilder:printcolumn:name="Synced",type=string,JSONPath=`.status.conditions[?(@.type=="Synced")].status`
// +kubebuilder:printcolumn:name="Drifted",type=string,JSONPath=`.status.conditions[?(@.type=="Drifted")].status`
// +kubebuilder:printcolumn:name="Blocked",type=string,JSONPath=`.status.conditions[?(@.type=="Blocked")].status`
// +kubebuilder:printcolumn:name="Fragments",type=integer,JSONPath=`.status.fragmentCount`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// TailnetPolicy owns the managed part of one tailnet's policy file.
type TailnetPolicy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   TailnetPolicySpec   `json:"spec,omitempty"`
	Status TailnetPolicyStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// TailnetPolicyList is a list of TailnetPolicy.
type TailnetPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []TailnetPolicy `json:"items"`
}

// RequireTestsEnabled reports whether the tests guard is on (default true).
func (s Safety) RequireTestsEnabled() bool { return s.RequireTests == nil || *s.RequireTests }

// MaxRemovalsOrDefault returns MaxRemovals, defaulting to 5.
func (s Safety) MaxRemovalsOrDefault() int {
	if s.MaxRemovals == nil {
		return 5
	}
	return int(*s.MaxRemovals)
}

func init() {
	SchemeBuilder.Register(&TailnetPolicy{}, &TailnetPolicyList{})
}
