package controller

import (
	"strconv"

	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/chrisjhchung/tailnet-policy-operator/api/v1alpha1"
)

var (
	syncedGauge    = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "tailnetpolicy_synced", Help: "1 when live policy matches the desired policy."}, []string{"policy"})
	driftedGauge   = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "tailnetpolicy_drifted", Help: "1 when live policy was edited outside the operator."}, []string{"policy"})
	blockedGauge   = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "tailnetpolicy_blocked", Help: "1 when a write is blocked by a safety gate."}, []string{"policy"})
	fragmentsGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "tailnetpolicy_fragments", Help: "Number of selected PolicyFragments."}, []string{"policy"})
	lastApplyGauge = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "tailnetpolicy_last_apply_timestamp_seconds", Help: "Unix time of the last write or adoption."}, []string{"policy"})
	apiRequests    = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "tailnetpolicy_api_requests_total", Help: "Tailscale API requests by operation and HTTP status (0 = transport error)."}, []string{"op", "code"})
)

func init() {
	metrics.Registry.MustRegister(syncedGauge, driftedGauge, blockedGauge, fragmentsGauge, lastApplyGauge, apiRequests)
}

// ObserveAPI counts one Tailscale API request.
func ObserveAPI(op string, code int) { apiRequests.WithLabelValues(op, strconv.Itoa(code)).Inc() }

func boolGauge(g *prometheus.GaugeVec, policy string, v bool) {
	val := 0.0
	if v {
		val = 1
	}
	g.WithLabelValues(policy).Set(val)
}

// publishMetrics mirrors the policy status into gauges.
func publishMetrics(tp *v1alpha1.TailnetPolicy) {
	cond := func(t string) bool {
		for _, c := range tp.Status.Conditions {
			if c.Type == t {
				return c.Status == "True"
			}
		}
		return false
	}
	boolGauge(syncedGauge, tp.Name, cond(v1alpha1.ConditionSynced))
	boolGauge(driftedGauge, tp.Name, cond(v1alpha1.ConditionDrifted))
	boolGauge(blockedGauge, tp.Name, cond(v1alpha1.ConditionBlocked))
	fragmentsGauge.WithLabelValues(tp.Name).Set(float64(tp.Status.FragmentCount))
	if t := tp.Status.LastAppliedTime; t != nil {
		lastApplyGauge.WithLabelValues(tp.Name).Set(float64(t.Unix()))
	}
}

func forgetMetrics(policy string) {
	for _, g := range []*prometheus.GaugeVec{syncedGauge, driftedGauge, blockedGauge, fragmentsGauge, lastApplyGauge} {
		g.DeleteLabelValues(policy)
	}
}
