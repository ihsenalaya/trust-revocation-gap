package controller

import (
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/prometheus/client_golang/prometheus"
)

// collectorCallsTotal is Phase 4's real "external cost" metric: every time
// Reconcile actually invokes a collector's Collect (as opposed to skipping
// it because the scheduler decided this source is not yet due), this
// counter increments. Scraped the same way any controller-runtime metric
// is (the manager's /metrics endpoint), so Phase 4's cost comparison
// across schedulers reads a real, exported counter rather than an
// in-process tally that could drift from what an external observer sees.
var collectorCallsTotal = prometheus.NewCounterVec(
	prometheus.CounterOpts{
		Name: "trustgap_collector_calls_total",
		Help: "Number of real collector.Collect invocations (external requests), by source type and artifact scheduling strategy. Phase 4's external-cost metric.",
	},
	[]string{"source_type", "scheduling_strategy"},
)

// collectorCallsSkippedTotal is the complementary count: how many times a
// source's check was skipped because the active scheduler decided it was
// not yet due. Together with collectorCallsTotal this gives the real,
// measured cost saving (or lack of it) of each scheduling strategy,
// directly comparable to the naive baseline's by-construction zero skip
// rate.
var collectorCallsSkippedTotal = prometheus.NewCounterVec(
	prometheus.CounterOpts{
		Name: "trustgap_collector_calls_skipped_total",
		Help: "Number of source checks skipped because the scheduler decided the source was not yet due, by source type and scheduling strategy.",
	},
	[]string{"source_type", "scheduling_strategy"},
)

// reconcilePhaseDurationSeconds is the T_total decomposition: real,
// measured wall-clock time spent in each Reconcile sub-phase, so the
// scalability bottleneck (Section~\ref{sec:scalability}) can be identified
// from data rather than architectural argument alone. "queue" (time
// spent waiting in the workqueue before Reconcile starts) is deliberately
// NOT one of the phase labels here - controller-runtime already exports
// it natively (client-go workqueue metrics, e.g.
// workqueue_queue_duration_seconds{name="artifacttrustassessment"}), so
// re-measuring it inside Reconcile would either double-count or require
// reaching outside this function's own span; T_queue is read directly from
// that existing metric instead. "collector" sums every real per-source
// fault-injection-check + Collect call this reconcile actually made (zero
// if every source was skipped as not-yet-due); "verification" sums
// Appraise + CompositeWithExplanation; "status_update" is the real
// Kubernetes API status-subresource write; "reconcile_total" is the whole
// function's own wall-clock span, letting collector+verification+status be
// checked against it directly (the residual is scheduling/bookkeeping
// overhead inside Reconcile itself, not queue wait).
var reconcilePhaseDurationSeconds = prometheus.NewHistogramVec(
	prometheus.HistogramOpts{
		Name:    "trustgap_reconcile_phase_duration_seconds",
		Help:    "Real, measured wall-clock duration of each Reconcile sub-phase (T_total decomposition), by phase.",
		Buckets: prometheus.DefBuckets,
	},
	[]string{"phase"},
)

func init() {
	metrics.Registry.MustRegister(collectorCallsTotal, collectorCallsSkippedTotal, reconcilePhaseDurationSeconds)
}
