package policy

import (
	"encoding/json"
	"math/rand"
	"strings"
	"testing"
	"time"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"

	"github.com/chrisjhchung/tailnet-policy-operator/api/v1alpha1"
)

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func js(items ...string) []apiextensionsv1.JSON {
	out := make([]apiextensionsv1.JSON, len(items))
	for i, it := range items {
		out[i] = apiextensionsv1.JSON{Raw: []byte(it)}
	}
	return out
}

func frag(ns, name string, age int, spec v1alpha1.PolicyFragmentSpec) Fragment {
	return Fragment{Namespace: ns, Name: name, Created: t0.Add(time.Duration(age) * time.Minute), Spec: spec}
}

var allKeys = []string{"groups", "hosts", "tagOwners", "acls", "grants", "ssh", "nodeAttrs", "autoApprovers", "postures", "ipsets", "tests", "sshTests"}

func mustCompose(t *testing.T, frags []Fragment, manage []string, live string) *Result {
	t.Helper()
	res, err := Compose(frags, manage, []byte(live))
	if err != nil {
		t.Fatalf("compose: %v", err)
	}
	return res
}

func block(t *testing.T, res *Result, key string) string {
	t.Helper()
	b, ok := res.Managed[key]
	if !ok {
		t.Fatalf("block %q missing", key)
	}
	return string(b)
}

func TestComposeConflictOldestWins(t *testing.T) {
	older := frag("a", "old", 0, v1alpha1.PolicyFragmentSpec{Groups: map[string][]string{"group:admin": {"x@example.com"}}})
	newer := frag("a", "new", 5, v1alpha1.PolicyFragmentSpec{Groups: map[string][]string{
		"group:admin": {"y@example.com"}, "group:dev": {"z@example.com"}}})
	// input order must not matter
	for _, in := range [][]Fragment{{older, newer}, {newer, older}} {
		res := mustCompose(t, in, []string{"groups"}, "")
		if got := block(t, res, "groups"); got != `{"group:admin":["x@example.com"],"group:dev":["z@example.com"]}` {
			t.Fatalf("groups = %s", got)
		}
		if v := res.Verdicts["a/old"]; !v.Accepted {
			t.Fatalf("older verdict = %+v", v)
		}
		v := res.Verdicts["a/new"]
		if v.Accepted || v.Reason != v1alpha1.ReasonConflict || !strings.Contains(v.Message, "groups.group:admin") {
			t.Fatalf("newer verdict = %+v", v)
		}
	}
}

func TestComposeConflictTieBreaksByNamespaceThenName(t *testing.T) {
	spec := func(v string) v1alpha1.PolicyFragmentSpec {
		return v1alpha1.PolicyFragmentSpec{Hosts: map[string]string{"h": v}}
	}
	res := mustCompose(t, []Fragment{frag("b", "a", 0, spec("100.64.0.2")), frag("a", "z", 0, spec("100.64.0.1"))}, []string{"hosts"}, "")
	if got := block(t, res, "hosts"); got != `{"h":"100.64.0.1"}` {
		t.Fatalf("hosts = %s", got)
	}
}

func TestComposeAutoApprovers(t *testing.T) {
	a := frag("n", "a", 0, v1alpha1.PolicyFragmentSpec{AutoApprovers: &v1alpha1.AutoApprovers{
		Routes: map[string][]string{"10.0.0.0/8": {"tag:r"}}, ExitNode: []string{"tag:e2", "tag:e1"}}})
	b := frag("n", "b", 1, v1alpha1.PolicyFragmentSpec{AutoApprovers: &v1alpha1.AutoApprovers{
		Routes: map[string][]string{"10.0.0.0/8": {"tag:other"}, "192.168.0.0/16": {"tag:r"}}, ExitNode: []string{"tag:e1", "tag:e3"}}})
	res := mustCompose(t, []Fragment{a, b}, []string{"autoApprovers"}, "")
	want := `{"exitNode":["tag:e1","tag:e2","tag:e3"],"routes":{"10.0.0.0/8":["tag:r"],"192.168.0.0/16":["tag:r"]}}`
	if got := block(t, res, "autoApprovers"); got != want {
		t.Fatalf("autoApprovers = %s", got)
	}
	if v := res.Verdicts["n/b"]; v.Reason != v1alpha1.ReasonConflict {
		t.Fatalf("verdict = %+v", v)
	}
}

func TestComposeListsDedupeAndSort(t *testing.T) {
	rule1 := `{"action":"accept","src":["a"],"dst":["b:1"]}`
	rule1Reordered := `{"dst":["b:1"],"src":["a"],"action":"accept"}`
	rule2 := `{"action":"accept","src":["a"],"dst":["b:2"]}`
	res := mustCompose(t, []Fragment{
		frag("n", "a", 0, v1alpha1.PolicyFragmentSpec{ACLs: js(rule2, rule1)}),
		frag("n", "b", 1, v1alpha1.PolicyFragmentSpec{ACLs: js(rule1Reordered)}),
	}, []string{"acls"}, "")
	want := `[{"action":"accept","dst":["b:1"],"src":["a"]},{"action":"accept","dst":["b:2"],"src":["a"]}]`
	if got := block(t, res, "acls"); got != want {
		t.Fatalf("acls = %s", got)
	}
	if !res.Verdicts["n/b"].Accepted {
		t.Fatal("duplicate-only fragment must still be accepted")
	}
}

func TestComposeEmptyManagedBlocksAreEmitted(t *testing.T) {
	res := mustCompose(t, nil, allKeys, `{"groups":{"group:x":["a@example.com"]}}`)
	for _, k := range allKeys {
		want := "[]"
		switch k {
		case "groups", "hosts", "tagOwners", "postures", "ipsets", "autoApprovers":
			want = "{}"
		}
		if got := block(t, res, k); got != want {
			t.Errorf("%s = %s, want %s", k, got, want)
		}
	}
	doc := string(res.Document)
	if !strings.Contains(doc, `"groups": {}`) || !strings.Contains(doc, `"tests": []`) {
		t.Fatalf("document lacks empty blocks:\n%s", doc)
	}
}

func TestComposeCarriesUnmanagedBlocks(t *testing.T) {
	live := `// comment
	{
	  "groups": {"group:old": ["a@example.com"]},
	  "tests": [{"src": "a@example.com", "accept": ["100.64.0.1:22"]},],
	  "randomizeClientPort": true,
	  "derpMap": {"OmitDefaultRegions": false},
	}`
	res := mustCompose(t, []Fragment{frag("n", "a", 0, v1alpha1.PolicyFragmentSpec{Groups: map[string][]string{"group:new": {"b@example.com"}}})}, []string{"groups"}, live)
	var got map[string]json.RawMessage
	std, err := standardizeForTest(res.Document)
	if err != nil {
		t.Fatalf("output is not HuJSON: %v\n%s", err, res.Document)
	}
	if err := json.Unmarshal(std, &got); err != nil {
		t.Fatal(err)
	}
	if string(got["groups"]) == "" || strings.Contains(string(got["groups"]), "group:old") {
		t.Fatalf("groups not replaced: %s", got["groups"])
	}
	for _, k := range []string{"tests", "randomizeClientPort", "derpMap"} {
		if _, ok := got[k]; !ok {
			t.Errorf("unmanaged key %q dropped", k)
		}
	}
	ok, err := HasTests(res.Document)
	if err != nil || !ok {
		t.Fatalf("HasTests = %v, %v; want carried-over tests to count", ok, err)
	}
	if !strings.HasPrefix(string(res.Document), header) {
		t.Fatal("missing header comment")
	}
}

func TestComposeDeterministic(t *testing.T) {
	var frags []Fragment
	for i := 0; i < 8; i++ {
		n := string(rune('a' + i))
		frags = append(frags, frag("ns"+n, "f"+n, i%3, v1alpha1.PolicyFragmentSpec{
			Groups:    map[string][]string{"group:" + n: {n + "@example.com"}},
			ACLs:      js(`{"action":"accept","src":["` + n + `"],"dst":["*:*"]}`),
			NodeAttrs: js(`{"target":["*"],"attr":["` + n + `"]}`),
		}))
	}
	base := mustCompose(t, frags, allKeys, `{"x":1}`)
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 20; i++ {
		rng.Shuffle(len(frags), func(a, b int) { frags[a], frags[b] = frags[b], frags[a] })
		again := mustCompose(t, frags, allKeys, `{"x":1}`)
		if string(again.Document) != string(base.Document) {
			t.Fatalf("shuffle %d changed bytes:\n%s\nvs\n%s", i, base.Document, again.Document)
		}
	}
}

func TestComposePreservesOpaqueCapabilityPayload(t *testing.T) {
	grant := `{"src":["group:admin"],"dst":["tag:idp"],"app":{"tailscale.com/cap/tsidp":[{"users":["*"],"resources":["*"],"allow_admin_ui":true,"extraClaims":{"n":1.50,"s":"<a&b>"}}]}}`
	res := mustCompose(t, []Fragment{frag("tsidp", "tsidp", 0, v1alpha1.PolicyFragmentSpec{Grants: js(grant)})}, []string{"grants"}, "")
	got := block(t, res, "grants")
	for _, want := range []string{`"tailscale.com/cap/tsidp":[{"allow_admin_ui":true,"extraClaims":{"n":1.50,"s":"<a&b>"},"resources":["*"],"users":["*"]}]`} {
		if !strings.Contains(got, want) {
			t.Fatalf("payload altered:\n got %s\nwant substring %s", got, want)
		}
	}
}

func TestComposeVerdictNotManaged(t *testing.T) {
	f := frag("n", "a", 0, v1alpha1.PolicyFragmentSpec{
		Groups: map[string][]string{"group:a": {"a@example.com"}},
		Hosts:  map[string]string{"h": "100.64.0.1"},
	})
	res := mustCompose(t, []Fragment{f}, []string{"groups"}, "")
	v := res.Verdicts["n/a"]
	if v.Accepted || v.Reason != v1alpha1.ReasonNotManaged || !strings.Contains(v.Message, "hosts") {
		t.Fatalf("verdict = %+v", v)
	}
	if got := block(t, res, "groups"); got != `{"group:a":["a@example.com"]}` {
		t.Fatalf("managed part must still apply, got %s", got)
	}
	if _, ok := res.Managed["hosts"]; ok {
		t.Fatal("hosts must not be managed")
	}
}

func TestComposeVerdictInvalid(t *testing.T) {
	bad := frag("n", "bad", 0, v1alpha1.PolicyFragmentSpec{ACLs: js(`{not json`), Groups: map[string][]string{"group:a": {"a@example.com"}}})
	res := mustCompose(t, []Fragment{bad}, allKeys, "")
	if v := res.Verdicts["n/bad"]; v.Accepted || v.Reason != v1alpha1.ReasonInvalid {
		t.Fatalf("verdict = %+v", v)
	}
	if got := block(t, res, "groups"); got != "{}" {
		t.Fatalf("invalid fragment must contribute nothing, groups = %s", got)
	}
}

func TestComposeErrors(t *testing.T) {
	cases := map[string]struct {
		manage []string
		live   string
	}{
		"empty manage":    {nil, ""},
		"unknown key":     {[]string{"derpMap"}, ""},
		"unparsable live": {[]string{"groups"}, "{"},
	}
	for name, c := range cases {
		if _, err := Compose(nil, c.manage, []byte(c.live)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestHasTests(t *testing.T) {
	cases := map[string]bool{
		``:                                false,
		`{}`:                              false,
		`{"tests": []}`:                   false,
		`{"tests": [{"src":"a"}]}`:        true,
		`{"sshTests": [{"src":"a"}]}`:     true,
		`{"tests": [], "sshTests": [{}]}`: true,
		"// c\n{\"tests\": [{},],}":       true,
	}
	for doc, want := range cases {
		got, err := HasTests([]byte(doc))
		if err != nil || got != want {
			t.Errorf("HasTests(%q) = %v, %v; want %v", doc, got, err, want)
		}
	}
}
