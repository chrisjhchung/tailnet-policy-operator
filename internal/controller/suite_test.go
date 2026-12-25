package controller

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/chrisjhchung/tailnet-policy-operator/api/v1alpha1"
	"github.com/chrisjhchung/tailnet-policy-operator/internal/tsapi"
)

var (
	k8s    client.Client
	scheme = runtime.NewScheme()
	fakes  sync.Map // tailnet name -> *tsapi.Fake
)

// TestMain starts envtest and the real reconciler wired to fake Tailscale APIs.
// Without KUBEBUILDER_ASSETS the envtest-based tests are skipped (use `make test`).
func TestMain(m *testing.M) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		fmt.Fprintln(os.Stderr, "KUBEBUILDER_ASSETS unset: skipping controller tests; run `make test`")
		os.Exit(0)
	}
	os.Exit(run(m))
}

func run(m *testing.M) int {
	_ = clientgoscheme.AddToScheme(scheme)
	_ = v1alpha1.AddToScheme(scheme)
	env := &envtest.Environment{CRDDirectoryPaths: []string{filepath.Join("..", "..", "config", "crd", "bases")}, ErrorIfCRDPathMissing: true}
	cfg, err := env.Start()
	if err != nil {
		fmt.Fprintln(os.Stderr, "start envtest:", err)
		return 1
	}
	defer func() { _ = env.Stop() }()

	mgr, err := ctrl.NewManager(cfg, ctrl.Options{Scheme: scheme, Metrics: metricsserver.Options{BindAddress: "0"}})
	if err != nil {
		fmt.Fprintln(os.Stderr, "new manager:", err)
		return 1
	}
	r := &TailnetPolicyReconciler{
		Client:   mgr.GetClient(),
		Secrets:  mgr.GetAPIReader(),
		Recorder: events.NewFakeRecorder(1000),
		NewAPI: func(c tsapi.Config) tsapi.PolicyAPI {
			f, _ := fakes.Load(c.Tailnet)
			return f.(*tsapi.Fake)
		},
	}
	if err := r.SetupWithManager(mgr); err != nil {
		fmt.Fprintln(os.Stderr, "setup:", err)
		return 1
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = mgr.Start(ctx) }()
	k8s, err = client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		fmt.Fprintln(os.Stderr, "client:", err)
		return 1
	}
	if !mgr.GetCache().WaitForCacheSync(ctx) {
		return 1
	}
	return m.Run()
}
