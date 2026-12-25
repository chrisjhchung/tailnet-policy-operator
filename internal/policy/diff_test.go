package policy

import (
	"strings"
	"testing"

	"github.com/tailscale/hujson"

	"github.com/chrisjhchung/tailnet-policy-operator/api/v1alpha1"
)

func standardizeForTest(doc []byte) ([]byte, error) {
	return hujson.Standardize(append([]byte(nil), doc...))
}

func blocksOf(t *testing.T, doc string, manage ...string) Blocks {
	t.Helper()
	b, err := ManagedBlocks([]byte(doc), manage)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSemanticEquality(t *testing.T) {
	m := []string{"groups", "acls", "autoApprovers"}
	cases := []struct {
		name       string
		live, want string
		equal      bool
	}{
		{"identical", `{"groups":{"g":["a"]}}`, `{"groups":{"g":["a"]}}`, true},
		{"object key order", `{"groups":{"a":["x"],"b":["y"]}}`, `{"groups":{"b":["y"],"a":["x"]}}`, true},
		{"comments and trailing commas", "// hi\n{\"groups\": {\"g\": [\"a\"],}, /* c */}", `{"groups":{"g":["a"]}}`, true},
		{"list reorder", `{"acls":[{"a":1},{"b":2}]}`, `{"acls":[{"b":2},{"a":1}]}`, true},
		{"nested object key order in list entry", `{"acls":[{"a":1,"b":2}]}`, `{"acls":[{"b":2,"a":1}]}`, true},
		{"absent equals empty", `{}`, `{"groups":{},"acls":[],"autoApprovers":{}}`, true},
		{"null equals empty", `{"groups":null}`, `{"groups":{}}`, true},
		{"empty autoApprover members dropped", `{"autoApprovers":{"routes":{},"exitNode":[]}}`, `{}`, true},
		{"exitNode reorder", `{"autoApprovers":{"exitNode":["b","a"]}}`, `{"autoApprovers":{"exitNode":["a","b"]}}`, true},
		{"group member order matters", `{"groups":{"g":["a","b"]}}`, `{"groups":{"g":["b","a"]}}`, false},
		{"duplicate list entry is drift", `{"acls":[{"a":1},{"a":1}]}`, `{"acls":[{"a":1}]}`, false},
		{"value differs", `{"groups":{"g":["a"]}}`, `{"groups":{"g":["b"]}}`, false},
		{"extra entry", `{"groups":{"g":["a"]}}`, `{}`, false},
		{"number formatting preserved", `{"acls":[{"n":1.0}]}`, `{"acls":[{"n":1.0}]}`, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Equal(blocksOf(t, c.live, m...), blocksOf(t, c.want, m...)); got != c.equal {
				t.Fatalf("Equal = %v, want %v", got, c.equal)
			}
		})
	}
}

func TestUnmanagedKeysNeverDiffed(t *testing.T) {
	a := blocksOf(t, `{"groups":{"g":["a"]},"derpMap":{"x":1},"acls":[{"a":1}]}`, "groups")
	b := blocksOf(t, `{"groups":{"g":["a"]},"derpMap":{"x":2}}`, "groups")
	if !Equal(a, b) {
		t.Fatal("unmanaged differences must not count")
	}
}

func TestCompareCounts(t *testing.T) {
	m := []string{"groups", "acls", "autoApprovers"}
	live := blocksOf(t, `{
		"groups":{"keep":["a"],"change":["a"],"gone":["a"]},
		"acls":[{"r":1},{"r":2}],
		"autoApprovers":{"routes":{"10.0.0.0/8":["tag:a"]},"exitNode":["tag:e"]}}`, m...)
	want := blocksOf(t, `{
		"groups":{"keep":["a"],"change":["b"],"new":["a"]},
		"acls":[{"r":2},{"r":3}],
		"autoApprovers":{"routes":{"10.0.0.0/8":["tag:b"]},"exitNode":["tag:e","tag:f"]}}`, m...)
	d, err := Compare(live, want)
	if err != nil {
		t.Fatal(err)
	}
	// added: group new, acl r3, exitNode f = 3; removed: group gone, acl r1 = 2; changed: group change, route = 2
	if d.Added != 3 || d.Removed != 2 || d.Changed != 2 {
		t.Fatalf("diff = +%d -%d ~%d", d.Added, d.Removed, d.Changed)
	}
	for _, want := range []string{"--- live", "+++ desired", `-groups[gone]: ["a"]`, `+groups[new]: ["a"]`, `+acls: {"r":3}`, `-acls: {"r":1}`, `+autoApprovers[exitNode/"tag:f"]: "tag:f"`} {
		if !strings.Contains(d.Text, want) {
			t.Errorf("diff text lacks %q:\n%s", want, d.Text)
		}
	}
	if strings.Contains(d.Text, "keep") {
		t.Error("unchanged entries must not appear")
	}
}

func TestCompareEmptyAndDuplicateMultiset(t *testing.T) {
	b := blocksOf(t, `{"acls":[{"a":1}]}`, "acls")
	d, err := Compare(b, b)
	if err != nil || !d.Empty() || d.Text != "" {
		t.Fatalf("identical blocks: %+v %v", d, err)
	}
	dup := blocksOf(t, `{"acls":[{"a":1},{"a":1}]}`, "acls")
	d, _ = Compare(dup, b)
	if d.Removed != 1 || d.Added != 0 {
		t.Fatalf("duplicate removal: %+v", d)
	}
}

func TestDiffTextTruncated(t *testing.T) {
	var sb strings.Builder
	sb.WriteString(`{"groups":{`)
	for i := 0; i < 600; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(`"group:` + strings.Repeat("x", 20) + string(rune('a'+i%26)) + strings.Repeat("y", i/26) + `":["member@example.com"]`)
	}
	sb.WriteString(`}}`)
	d, err := Compare(blocksOf(t, `{}`, "groups"), blocksOf(t, sb.String(), "groups"))
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Text) > MaxDiffBytes || !strings.HasSuffix(d.Text, "... (truncated)\n") {
		t.Fatalf("len=%d tail=%q", len(d.Text), d.Text[max(0, len(d.Text)-30):])
	}
	if d.Added == 0 {
		t.Fatal("counts must reflect the full diff")
	}
}

func TestHashes(t *testing.T) {
	a := blocksOf(t, `{"groups":{"g":["a"]}}`, "groups")
	b := blocksOf(t, `{"groups":{"g":["b"]}}`, "groups")
	if Hash(a) == Hash(b) || Hash(a) != Hash(blocksOf(t, "// c\n"+`{"groups":{"g":["a"]}}`, "groups")) {
		t.Fatal("Hash must follow semantic content only")
	}
	if DiffHash(a, b) == DiffHash(b, a) || DiffHash(a, b) == DiffHash(a, a) {
		t.Fatal("DiffHash must bind both sides in order")
	}
}

func TestComposedDocumentRoundTripsAsNoDrift(t *testing.T) {
	spec := v1alpha1.PolicyFragmentSpec{
		Groups:        map[string][]string{"group:a": {"a@example.com"}},
		ACLs:          js(`{"action":"accept","src":["group:a"],"dst":["tag:app:443"]}`),
		AutoApprovers: &v1alpha1.AutoApprovers{ExitNode: []string{"tag:e"}},
	}
	res := mustCompose(t, []Fragment{frag("n", "a", 0, spec)}, allKeys, `{"tests":[{"src":"a"}]}`)
	back, err := ManagedBlocks(res.Document, allKeys)
	if err != nil {
		t.Fatal(err)
	}
	// tests are carried from live but managed here, so they were emptied: compare all but tests.
	delete(back, "tests")
	want := Blocks{}
	for k, v := range res.Managed {
		if k != "tests" {
			want[k] = v
		}
	}
	if !Equal(back, want) {
		t.Fatalf("composed document does not parse back to its own blocks")
	}
}
