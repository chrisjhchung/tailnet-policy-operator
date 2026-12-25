package policy

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// MaxDiffBytes caps Diff.Text.
const MaxDiffBytes = 8 << 10

// Blocks holds canonical managed blocks keyed by top-level key.
type Blocks map[string]json.RawMessage

// ManagedBlocks extracts and canonicalises the managed blocks of a live document.
// Missing blocks become empty. Lists are kept as multisets (no deduplication).
func ManagedBlocks(doc []byte, manage []string) (Blocks, error) {
	if err := ValidateManage(manage); err != nil {
		return nil, err
	}
	members, err := parseObject(doc)
	if err != nil {
		return nil, err
	}
	out := Blocks{}
	for _, k := range orderedManaged(manage) {
		n, err := normalize(k, members[k], false)
		if err != nil {
			return nil, err
		}
		out[k] = n
	}
	return out, nil
}

// Equal reports whether two sets of blocks are semantically identical.
func Equal(a, b Blocks) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || string(v) != string(w) {
			return false
		}
	}
	return true
}

// Hash identifies a set of managed blocks.
func Hash(b Blocks) string {
	h := sha256.New()
	for _, k := range keyOrder {
		if v, ok := b[k]; ok {
			fmt.Fprintf(h, "%s=%s\n", k, v)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// DiffHash identifies one live-to-desired change, so an approval covers exactly it.
func DiffHash(live, desired Blocks) string {
	sum := sha256.Sum256([]byte(Hash(live) + "\n" + Hash(desired)))
	return hex.EncodeToString(sum[:])
}

// Diff summarises the change from live to desired managed blocks.
type Diff struct {
	Added, Removed, Changed int
	// Text is a unified-style diff of the canonical blocks, at most MaxDiffBytes.
	Text string
}

// Empty reports whether there is no difference.
func (d Diff) Empty() bool { return d.Added == 0 && d.Removed == 0 && d.Changed == 0 }

// line is one rendered entry of a block.
type line struct {
	block   string
	entry   string
	value   string
	isList  bool
	keyed   bool // map entry: same key with a new value is a change
	blockIx int
}

func (l line) text() string {
	if l.isList {
		return l.block + ": " + l.value
	}
	return l.block + "[" + l.entry + "]: " + l.value
}

func (l line) compare(o line) int {
	return cmp.Or(cmp.Compare(l.blockIx, o.blockIx), cmp.Compare(l.entry, o.entry), cmp.Compare(l.value, o.value))
}

// lines flattens blocks into sorted entry lines.
func lines(b Blocks) ([]line, error) {
	var out []line
	for ix, k := range keyOrder {
		raw, ok := b[k]
		if !ok {
			continue
		}
		ls, err := blockLines(k, raw)
		if err != nil {
			return nil, err
		}
		for i := range ls {
			ls[i].blockIx = ix
		}
		out = append(out, ls...)
	}
	slices.SortFunc(out, line.compare)
	return out, nil
}

func blockLines(key string, raw json.RawMessage) ([]line, error) {
	if keyKinds[key] == kindList {
		var items []json.RawMessage
		if err := json.Unmarshal(raw, &items); err != nil {
			return nil, err
		}
		out := make([]line, len(items))
		for i, it := range items {
			out[i] = line{block: key, entry: string(it), value: string(it), isList: true}
		}
		return out, nil
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, err
	}
	var out []line
	for name, v := range members {
		switch {
		case keyKinds[key] == kindAutoApprovers && name == "routes":
			var routes map[string]json.RawMessage
			if err := json.Unmarshal(v, &routes); err != nil {
				return nil, err
			}
			for cidr, rv := range routes {
				out = append(out, line{block: key, entry: "routes/" + cidr, value: string(rv), keyed: true})
			}
		case keyKinds[key] == kindAutoApprovers && name == "exitNode":
			var nodes []json.RawMessage
			if err := json.Unmarshal(v, &nodes); err != nil {
				return nil, err
			}
			for _, n := range nodes {
				out = append(out, line{block: key, entry: "exitNode/" + string(n), value: string(n)})
			}
		default:
			out = append(out, line{block: key, entry: name, value: string(v), keyed: true})
		}
	}
	return out, nil
}

// Compare computes the semantic difference between live and desired blocks.
func Compare(live, desired Blocks) (Diff, error) {
	l, err := lines(live)
	if err != nil {
		return Diff{}, err
	}
	d, err := lines(desired)
	if err != nil {
		return Diff{}, err
	}
	var (
		diff Diff
		text strings.Builder
	)
	var removed, added []line
	i, j := 0, 0
	for i < len(l) || j < len(d) {
		switch {
		case j == len(d) || (i < len(l) && l[i].compare(d[j]) < 0):
			removed = append(removed, l[i])
			i++
		case i == len(l) || l[i].compare(d[j]) > 0:
			added = append(added, d[j])
			j++
		default:
			i++
			j++
		}
	}
	diff.Added, diff.Removed, diff.Changed = classify(removed, added)
	text.WriteString("--- live\n+++ desired\n")
	for _, r := range removed {
		text.WriteString("-" + r.text() + "\n")
	}
	for _, a := range added {
		text.WriteString("+" + a.text() + "\n")
	}
	if !diff.Empty() {
		diff.Text = truncate(text.String())
	}
	return diff, nil
}

// classify pairs removed and added map entries that share a key as changes.
func classify(removed, added []line) (addedN, removedN, changedN int) {
	type id struct{ block, entry string }
	gone := map[id]bool{}
	for _, r := range removed {
		if r.keyed {
			gone[id{r.block, r.entry}] = true
		}
	}
	changed := map[id]bool{}
	for _, a := range added {
		if k := (id{a.block, a.entry}); a.keyed && gone[k] {
			changed[k] = true
		}
	}
	for _, r := range removed {
		if !r.keyed || !changed[id{r.block, r.entry}] {
			removedN++
		}
	}
	for _, a := range added {
		if !a.keyed || !changed[id{a.block, a.entry}] {
			addedN++
		}
	}
	return addedN, removedN, len(changed)
}

func truncate(s string) string {
	const marker = "... (truncated)\n"
	if len(s) <= MaxDiffBytes {
		return s
	}
	cut := strings.LastIndexByte(s[:MaxDiffBytes-len(marker)], '\n') + 1
	return s[:cut] + marker
}
