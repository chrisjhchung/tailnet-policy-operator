package policy

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"

	"github.com/chrisjhchung/tailnet-policy-operator/api/v1alpha1"
)

const header = "// managed by tailnet-policy-operator, edit PolicyFragments"

// Fragment is one PolicyFragment as seen by the composer.
type Fragment struct {
	Namespace string
	Name      string
	Created   time.Time
	Spec      v1alpha1.PolicyFragmentSpec
}

// Ref is the fragment's "namespace/name" identity.
func (f Fragment) Ref() string { return f.Namespace + "/" + f.Name }

// Verdict says whether a fragment was fully used.
type Verdict struct {
	Accepted bool
	Reason   string
	Message  string
}

// Result is the output of Compose.
type Result struct {
	// Document is the composed HuJSON policy.
	Document []byte
	// Managed holds the canonical managed blocks, keyed by top-level key.
	Managed Blocks
	// Verdicts holds one entry per input fragment, keyed by Fragment.Ref.
	Verdicts map[string]Verdict
}

// section is one group of entries a fragment contributes to a block.
type section struct {
	top   string // top-level key it belongs to
	name  string // accumulator name (autoApprovers is split in two)
	isMap bool
	m     map[string]string // canonical JSON values by entry key
	l     []string          // canonical JSON entries
}

// Compose merges fragments into a policy document. live, when non-empty, supplies
// the unmanaged top-level keys that are carried over verbatim.
func Compose(fragments []Fragment, manage []string, live []byte) (*Result, error) {
	if err := ValidateManage(manage); err != nil {
		return nil, err
	}
	liveMembers, err := parseObject(live)
	if err != nil {
		return nil, err
	}
	frags := slices.Clone(fragments)
	slices.SortStableFunc(frags, func(a, b Fragment) int {
		return cmp.Or(a.Created.Compare(b.Created), cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
	})

	acc := newAccumulator()
	verdicts := make(map[string]Verdict, len(frags))
	managed := make(map[string]bool, len(manage))
	for _, k := range manage {
		managed[k] = true
	}
	for _, f := range frags {
		verdicts[f.Ref()] = acc.add(f, managed)
	}

	blocks, err := acc.blocks(orderedManaged(manage))
	if err != nil {
		return nil, err
	}
	doc, err := writeDocument(blocks, liveMembers)
	if err != nil {
		return nil, err
	}
	return &Result{Document: doc, Managed: blocks, Verdicts: verdicts}, nil
}

type accumulator struct {
	maps  map[string]map[string]string
	lists map[string][]string
}

func newAccumulator() *accumulator {
	return &accumulator{maps: map[string]map[string]string{}, lists: map[string][]string{}}
}

// add merges one fragment (oldest first) and reports how it fared.
func (a *accumulator) add(f Fragment, managed map[string]bool) Verdict {
	secs, err := sections(&f.Spec)
	if err != nil {
		return Verdict{Reason: v1alpha1.ReasonInvalid, Message: err.Error()}
	}
	var conflicts, unmanaged []string
	for _, s := range secs {
		if !managed[s.top] {
			unmanaged = append(unmanaged, s.top)
			continue
		}
		if !s.isMap {
			a.lists[s.name] = append(a.lists[s.name], s.l...)
			continue
		}
		dst := a.maps[s.name]
		if dst == nil {
			dst = map[string]string{}
			a.maps[s.name] = dst
		}
		for _, k := range sortedKeys(s.m) {
			if _, taken := dst[k]; taken {
				conflicts = append(conflicts, s.name+"."+k)
				continue
			}
			dst[k] = s.m[k]
		}
	}
	switch {
	case len(conflicts) > 0:
		return Verdict{Reason: v1alpha1.ReasonConflict, Message: "keys already defined by an older fragment were dropped: " + strings.Join(conflicts, ", ")}
	case len(unmanaged) > 0:
		return Verdict{Reason: v1alpha1.ReasonNotManaged, Message: "ignored keys not listed in spec.manage: " + strings.Join(dedupeSorted(unmanaged), ", ")}
	}
	return Verdict{Accepted: true, Reason: v1alpha1.ReasonAccepted}
}

// blocks renders and normalises the managed blocks.
func (a *accumulator) blocks(keys []string) (Blocks, error) {
	out := make(Blocks, len(keys))
	for _, k := range keys {
		var raw json.RawMessage
		switch keyKinds[k] {
		case kindList:
			raw = rawArray(a.lists[k])
		case kindMap:
			raw = rawObject(a.maps[k])
		default:
			raw = rawObject(map[string]string{
				"routes":   string(rawObject(a.maps["autoApprovers.routes"])),
				"exitNode": string(rawArray(a.lists["autoApprovers.exitNode"])),
			})
		}
		n, err := normalize(k, raw, true)
		if err != nil {
			return nil, err
		}
		out[k] = n
	}
	return out, nil
}

// sections splits a fragment spec into the groups it contributes.
func sections(spec *v1alpha1.PolicyFragmentSpec) ([]section, error) {
	var out []section
	addStrings := func(top string, m map[string][]string) {
		if len(m) == 0 {
			return
		}
		s := section{top: top, name: top, isMap: true, m: make(map[string]string, len(m))}
		for k, v := range m {
			s.m[k] = marshal(v)
		}
		out = append(out, s)
	}
	addStrings("groups", spec.Groups)
	addStrings("tagOwners", spec.TagOwners)
	addStrings("postures", spec.Postures)
	addStrings("ipsets", spec.IPSets)
	if len(spec.Hosts) > 0 {
		s := section{top: "hosts", name: "hosts", isMap: true, m: make(map[string]string, len(spec.Hosts))}
		for k, v := range spec.Hosts {
			s.m[k] = marshal(v)
		}
		out = append(out, s)
	}
	if aa := spec.AutoApprovers; aa != nil {
		if len(aa.Routes) > 0 {
			s := section{top: "autoApprovers", name: "autoApprovers.routes", isMap: true, m: make(map[string]string, len(aa.Routes))}
			for k, v := range aa.Routes {
				s.m[k] = marshal(v)
			}
			out = append(out, s)
		}
		if len(aa.ExitNode) > 0 {
			out = append(out, section{top: "autoApprovers", name: "autoApprovers.exitNode", l: marshalEach(aa.ExitNode)})
		}
	}
	opaque := []struct {
		key     string
		entries []apiextensionsv1.JSON
	}{
		{"acls", spec.ACLs}, {"grants", spec.Grants}, {"ssh", spec.SSH},
		{"nodeAttrs", spec.NodeAttrs}, {"tests", spec.Tests}, {"sshTests", spec.SSHTests},
	}
	for _, o := range opaque {
		if len(o.entries) == 0 {
			continue
		}
		c, err := canonEntries(o.entries)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", o.key, err)
		}
		out = append(out, section{top: o.key, name: o.key, l: c})
	}
	return out, nil
}

func canonEntries(entries []apiextensionsv1.JSON) ([]string, error) {
	out := make([]string, len(entries))
	for i, e := range entries {
		c, err := canon(e.Raw)
		if err != nil {
			return nil, err
		}
		out[i] = c
	}
	return out, nil
}

func marshal(v any) string {
	s, err := encode(v)
	if err != nil {
		panic(fmt.Sprintf("marshal %T: %v", v, err)) // strings and string slices always encode
	}
	return s
}

func marshalEach(items []string) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = marshal(it)
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func dedupeSorted(s []string) []string {
	s = slices.Clone(s)
	slices.Sort(s)
	return slices.Compact(s)
}

// writeDocument emits the HuJSON document: managed blocks from composition,
// everything else copied from live.
func writeDocument(blocks Blocks, live map[string]json.RawMessage) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString(header + "\n{\n")
	first := true
	emit := func(key string, raw []byte) error {
		c, err := canon(raw)
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		if !first {
			buf.WriteString(",\n")
		}
		first = false
		kj, _ := encode(key)
		buf.WriteString("  " + kj + ": ")
		var ind bytes.Buffer
		if err := json.Indent(&ind, []byte(c), "  ", "  "); err != nil {
			return err
		}
		buf.Write(ind.Bytes())
		return nil
	}
	emitted := map[string]bool{}
	for _, k := range keyOrder {
		raw, isManaged := blocks[k]
		if !isManaged {
			if raw, isManaged = live[k]; !isManaged {
				continue
			}
		}
		emitted[k] = true
		if err := emit(k, raw); err != nil {
			return nil, err
		}
	}
	for _, k := range sortedKeys(live) {
		if emitted[k] {
			continue
		}
		if err := emit(k, live[k]); err != nil {
			return nil, err
		}
	}
	buf.WriteString("\n}\n")
	return buf.Bytes(), nil
}

// HasTests reports whether the document has non-empty tests or sshTests.
func HasTests(doc []byte) (bool, error) {
	members, err := parseObject(doc)
	if err != nil {
		return false, err
	}
	for _, k := range []string{"tests", "sshTests"} {
		var items []json.RawMessage
		if raw, ok := members[k]; ok {
			if err := json.Unmarshal(raw, &items); err != nil {
				return false, fmt.Errorf("%s: expected an array: %w", k, err)
			}
		}
		if len(items) > 0 {
			return true, nil
		}
	}
	return false, nil
}
