// Command tpctl composes and diffs Tailscale policy documents offline, using
// the same code as the operator.
package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/yaml"

	"github.com/chrisjhchung/tailnet-policy-operator/api/v1alpha1"
	"github.com/chrisjhchung/tailnet-policy-operator/internal/policy"
)

const usage = `usage:
  tpctl compose --fragments <file|dir|-> --manage k1,k2 [--live live.hujson] [--tailnet-policy policy.yaml]
  tpctl diff --live live.hujson --desired composed.hujson --manage k1,k2
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var (
		code int
		err  error
	)
	switch args[0] {
	case "compose":
		code, err = compose(args[1:], stdin, stdout, stderr)
	case "diff":
		code, err = diff(args[1:], stdout)
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "tpctl:", err)
		if code == 0 {
			code = 2
		}
	}
	return code
}

func compose(args []string, stdin io.Reader, stdout, stderr io.Writer) (int, error) {
	fs := flag.NewFlagSet("compose", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fragments := fs.String("fragments", "", "PolicyFragment YAML: file, directory or - for stdin")
	manage := fs.String("manage", "", "comma-separated top-level keys to manage")
	livePath := fs.String("live", "", "live policy file supplying unmanaged keys")
	tpPath := fs.String("tailnet-policy", "", "TailnetPolicy YAML supplying manage and fragmentSelector")
	if err := fs.Parse(args); err != nil {
		return 2, nil
	}
	if *fragments == "" {
		return 2, errors.New("--fragments is required")
	}
	keys := splitKeys(*manage)
	var selector labels.Selector = labels.Everything()
	if *tpPath != "" {
		tp, err := loadTailnetPolicy(*tpPath)
		if err != nil {
			return 2, err
		}
		if len(keys) == 0 {
			for _, k := range tp.Spec.Manage {
				keys = append(keys, string(k))
			}
		}
		if tp.Spec.FragmentSelector != nil {
			if selector, err = metav1.LabelSelectorAsSelector(tp.Spec.FragmentSelector); err != nil {
				return 2, fmt.Errorf("fragmentSelector: %w", err)
			}
		}
	}
	var live []byte
	if *livePath != "" {
		var err error
		if live, err = os.ReadFile(*livePath); err != nil {
			return 2, err
		}
	}
	frags, err := loadFragments(*fragments, stdin, selector)
	if err != nil {
		return 2, err
	}
	res, err := policy.Compose(frags, keys, live)
	if err != nil {
		return 2, err
	}
	for _, f := range frags {
		if v := res.Verdicts[f.Ref()]; !v.Accepted {
			fmt.Fprintf(stderr, "warning: fragment %s: %s: %s\n", f.Ref(), v.Reason, v.Message)
		}
	}
	_, err = stdout.Write(res.Document)
	return 0, err
}

func diff(args []string, stdout io.Writer) (int, error) {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	livePath := fs.String("live", "", "live policy file")
	desiredPath := fs.String("desired", "", "desired policy file")
	manage := fs.String("manage", "", "comma-separated top-level keys to compare")
	if err := fs.Parse(args); err != nil {
		return 2, nil
	}
	if *livePath == "" || *desiredPath == "" {
		return 2, errors.New("--live and --desired are required")
	}
	keys := splitKeys(*manage)
	live, err := loadBlocks(*livePath, keys)
	if err != nil {
		return 2, err
	}
	desired, err := loadBlocks(*desiredPath, keys)
	if err != nil {
		return 2, err
	}
	d, err := policy.Compare(live, desired)
	if err != nil {
		return 2, err
	}
	if d.Empty() {
		fmt.Fprintln(stdout, "no semantic difference")
		return 0, nil
	}
	fmt.Fprint(stdout, d.Text)
	fmt.Fprintf(stdout, "added %d, removed %d, changed %d\n", d.Added, d.Removed, d.Changed)
	return 1, nil
}

func loadBlocks(path string, keys []string) (policy.Blocks, error) {
	doc, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return policy.ManagedBlocks(doc, keys)
}

func splitKeys(s string) []string {
	var out []string
	for _, k := range strings.Split(s, ",") {
		if k = strings.TrimSpace(k); k != "" {
			out = append(out, k)
		}
	}
	return out
}

func loadTailnetPolicy(path string) (*v1alpha1.TailnetPolicy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var tp v1alpha1.TailnetPolicy
	if err := yaml.Unmarshal(raw, &tp); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &tp, nil
}

// loadFragments reads PolicyFragment documents from a file, directory or stdin.
func loadFragments(src string, stdin io.Reader, selector labels.Selector) ([]policy.Fragment, error) {
	var inputs []io.Reader
	switch {
	case src == "-":
		inputs = append(inputs, stdin)
	default:
		paths, err := yamlPaths(src)
		if err != nil {
			return nil, err
		}
		for _, p := range paths {
			raw, err := os.ReadFile(p)
			if err != nil {
				return nil, err
			}
			inputs = append(inputs, bytes.NewReader(raw))
		}
	}
	var out []policy.Fragment
	for _, in := range inputs {
		r := utilyaml.NewYAMLReader(bufio.NewReader(in))
		for {
			doc, err := r.Read()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, err
			}
			var f v1alpha1.PolicyFragment
			if err := yaml.Unmarshal(doc, &f); err != nil {
				return nil, fmt.Errorf("decode fragment: %w", err)
			}
			if f.Kind != "PolicyFragment" || !selector.Matches(labels.Set(f.Labels)) {
				continue
			}
			out = append(out, policy.Fragment{Namespace: f.Namespace, Name: f.Name, Created: f.CreationTimestamp.Time, Spec: f.Spec})
		}
	}
	return out, nil
}

func yamlPaths(src string) ([]string, error) {
	info, err := os.Stat(src)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{src}, nil
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, e := range entries {
		if ext := filepath.Ext(e.Name()); !e.IsDir() && (ext == ".yaml" || ext == ".yml") {
			paths = append(paths, filepath.Join(src, e.Name()))
		}
	}
	slices.Sort(paths)
	return paths, nil
}
