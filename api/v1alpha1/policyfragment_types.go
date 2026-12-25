package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
)

// Condition types and reasons reported on a PolicyFragment.
const (
	ConditionAccepted = "Accepted"

	ReasonAccepted   = "Accepted"
	ReasonConflict   = "Conflict"
	ReasonNotManaged = "NotManaged"
	ReasonInvalid    = "Invalid"
)

// AutoApprovers mirrors the policy file's autoApprovers block.
type AutoApprovers struct {
	// Routes maps a CIDR to the principals allowed to advertise it.
	// +optional
	Routes map[string][]string `json:"routes,omitempty"`
	// ExitNode lists the principals allowed to be exit nodes.
	// +optional
	ExitNode []string `json:"exitNode,omitempty"`
}

// PolicyFragmentSpec mirrors the top-level keys of a Tailscale policy file.
// List entries are opaque JSON: the Tailscale API validates them.
type PolicyFragmentSpec struct {
	// +optional
	Groups map[string][]string `json:"groups,omitempty"`
	// +optional
	Hosts map[string]string `json:"hosts,omitempty"`
	// +optional
	TagOwners map[string][]string `json:"tagOwners,omitempty"`
	// +optional
	Postures map[string][]string `json:"postures,omitempty"`
	// +optional
	IPSets map[string][]string `json:"ipsets,omitempty"`
	// +optional
	AutoApprovers *AutoApprovers `json:"autoApprovers,omitempty"`
	// +optional
	ACLs []apiextensionsv1.JSON `json:"acls,omitempty"`
	// +optional
	Grants []apiextensionsv1.JSON `json:"grants,omitempty"`
	// +optional
	SSH []apiextensionsv1.JSON `json:"ssh,omitempty"`
	// +optional
	NodeAttrs []apiextensionsv1.JSON `json:"nodeAttrs,omitempty"`
	// +optional
	Tests []apiextensionsv1.JSON `json:"tests,omitempty"`
	// +optional
	SSHTests []apiextensionsv1.JSON `json:"sshTests,omitempty"`
}

// PolicyFragmentStatus reports how a fragment was used.
type PolicyFragmentStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Accepted",type=string,JSONPath=`.status.conditions[?(@.type=="Accepted")].status`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.status.conditions[?(@.type=="Accepted")].reason`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// PolicyFragment contributes a slice of the tailnet policy file.
type PolicyFragment struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   PolicyFragmentSpec   `json:"spec,omitempty"`
	Status PolicyFragmentStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// PolicyFragmentList is a list of PolicyFragment.
type PolicyFragmentList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []PolicyFragment `json:"items"`
}

func init() {
	SchemeBuilder.Register(&PolicyFragment{}, &PolicyFragmentList{})
}
