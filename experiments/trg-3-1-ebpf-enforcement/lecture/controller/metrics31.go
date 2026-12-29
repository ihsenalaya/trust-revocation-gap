// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

var (
	operational31 = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "trg31_operational", Help: "Last acknowledged decision-channel operation. Not a data plane observation."}, []string{"backend", "operational"})
	duration31    = prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "trg31_reconcile_duration_seconds", Help: "Wall duration of one control pass, excluding delay.", Buckets: prometheus.DefBuckets}, []string{"backend"})
	failures31    = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "trg31_reconcile_failures_total", Help: "Passes returning an error, including partial convergence."}, []string{"backend"})
	queue31       = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "trg31_queue_depth", Help: "Singleton periodic queue. One means a timer is armed."}, []string{"backend"})
	backoff31     = prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "trg31_backoff_seconds", Help: "Retry delay after an error, zero on regular polls."}, []string{"backend"})
)

func init() { metrics.Registry.MustRegister(operational31, duration31, failures31, queue31, backoff31) }
func (c *control31) observed(op string) {
	for _, key := range []string{"pending", "applied", "failed"} {
		var n float64
		if key == op {
			n = 1
		}
		operational31.WithLabelValues(c.backend, key).Set(n)
	}
}
