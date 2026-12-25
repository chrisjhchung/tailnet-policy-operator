package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fragments = `
apiVersion: tailnetpolicy.dev/v1alpha1
kind: PolicyFragment
metadata: {name: one, namespace: apps, labels: {team: a}}
spec:
  groups: {"group:admin": ["a@example.com"]}
  acls: [{action: accept, src: ["group:admin"], dst: ["tag:app:443"]}]
---
apiVersion: v1
kind: ConfigMap
metadata: {name: ignored}
---
apiVersion: tailnetpolicy.dev/v1alpha1
kind: PolicyFragment
metadata: {name: two, namespace: apps, labels: {team: b}}
spec:
  tests: [{src: "a@example.com", accept: ["tag:app:443"]}]
`

func write(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestComposeThenDiff(t *testing.T) {
	dir := t.TempDir()
	frag := write(t, dir, "f.yaml", fragments)
	live := write(t, dir, "live.hujson", `{"randomizeClientPort": true}`)

	var out, errb bytes.Buffer
	if code := run([]string{"compose", "--fragments", frag, "--manage", "groups,acls,tests", "--live", live}, nil, &out, &errb); code != 0 {
		t.Fatalf("compose exit %d: %s", code, errb.String())
	}
	composed := write(t, dir, "composed.hujson", out.String())
	for _, want := range []string{"managed by tailnet-policy-operator", `"group:admin"`, `"randomizeClientPort": true`, `"tests"`} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("composed output lacks %q:\n%s", want, out.String())
		}
	}

	out.Reset()
	if code := run([]string{"diff", "--live", composed, "--desired", composed, "--manage", "groups,acls,tests"}, nil, &out, &errb); code != 0 {
		t.Fatalf("self diff exit %d: %s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"diff", "--live", live, "--desired", composed, "--manage", "groups,acls,tests"}, nil, &out, &errb); code != 1 || !strings.Contains(out.String(), "+groups[group:admin]") {
		t.Fatalf("diff exit %d:\n%s", code, out.String())
	}
}

func TestComposeFromStdinWithTailnetPolicySelector(t *testing.T) {
	dir := t.TempDir()
	tp := write(t, dir, "tp.yaml", `
apiVersion: tailnetpolicy.dev/v1alpha1
kind: TailnetPolicy
metadata: {name: main}
spec:
  manage: [groups]
  fragmentSelector: {matchLabels: {team: a}}
`)
	var out, errb bytes.Buffer
	code := run([]string{"compose", "--fragments", "-", "--tailnet-policy", tp}, strings.NewReader(fragments), &out, &errb)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "group:admin") || strings.Contains(out.String(), "tests") || strings.Contains(out.String(), "acls") {
		t.Fatalf("selector/manage not honoured:\n%s", out.String())
	}
	if !strings.Contains(errb.String(), "NotManaged") {
		t.Fatalf("expected a NotManaged warning for the acls in fragment one, got %q", errb.String())
	}
}

func TestUsageErrors(t *testing.T) {
	var out, errb bytes.Buffer
	for _, args := range [][]string{nil, {"bogus"}, {"compose"}, {"diff"}, {"compose", "--fragments", "/nonexistent", "--manage", "groups"}} {
		if code := run(args, nil, &out, &errb); code != 2 {
			t.Errorf("run(%v) = %d, want 2", args, code)
		}
	}
}
