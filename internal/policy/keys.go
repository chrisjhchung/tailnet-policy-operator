// Package policy composes PolicyFragments into a Tailscale policy document
// and compares documents semantically. It is a pure package: no I/O.
package policy

import (
	"fmt"
	"slices"
)

type kind int

const (
	kindMap kind = iota
	kindList
	kindAutoApprovers
)

// keyOrder is the fixed order of top-level keys in the emitted document.
var keyOrder = []string{
	"groups", "tagOwners", "hosts", "acls", "grants", "ssh", "nodeAttrs",
	"autoApprovers", "postures", "ipsets", "tests", "sshTests",
}

var keyKinds = map[string]kind{
	"groups":        kindMap,
	"tagOwners":     kindMap,
	"hosts":         kindMap,
	"postures":      kindMap,
	"ipsets":        kindMap,
	"acls":          kindList,
	"grants":        kindList,
	"ssh":           kindList,
	"nodeAttrs":     kindList,
	"tests":         kindList,
	"sshTests":      kindList,
	"autoApprovers": kindAutoApprovers,
}

// Keys returns the top-level keys the operator knows how to manage, in document order.
func Keys() []string { return slices.Clone(keyOrder) }

// ValidateManage rejects empty or unknown managed keys.
func ValidateManage(manage []string) error {
	if len(manage) == 0 {
		return fmt.Errorf("manage must list at least one key")
	}
	for _, k := range manage {
		if _, ok := keyKinds[k]; !ok {
			return fmt.Errorf("unknown managed key %q", k)
		}
	}
	return nil
}

// orderedManaged returns the managed keys deduplicated, in document order.
func orderedManaged(manage []string) []string {
	var out []string
	for _, k := range keyOrder {
		if slices.Contains(manage, k) {
			out = append(out, k)
		}
	}
	return out
}
