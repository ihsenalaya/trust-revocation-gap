// SPDX-License-Identifier: Apache-2.0
package controller

import (
	"encoding/json"
	"os"
	"time"

	v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sys/unix"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

var decisions31 = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "trg31_decisions_total", Help: "Computed decisions before persistence. A counts state transitions, B/C count distinct generations."}, []string{"backend", "state"})
var failedTrace31 = prometheus.NewCounter(prometheus.CounterOpts{Name: "trg31_trace_failures_total", Help: "Clock and output errors in decision probe."})

func init() { metrics.Registry.MustRegister(decisions31, failedTrace31) }

type event31 struct {
	Event         string `json:"event"`
	Backend       string `json:"backend"`
	AssessmentUID string `json:"assessmentUID"`
	AssessmentRV  string `json:"assessmentRV"`
	WorkloadUID   string `json:"workloadUID"`
	Generation    uint64 `json:"generation"`
	Image         string `json:"image"`
	State         string `json:"state"`
	UTC           int64  `json:"utc_ns"`
	Before        int64  `json:"mono_before_ns"`
	After         int64  `json:"mono_after_ns"`
}

func t031(backend string, a *v.ArtifactTrustAssessment, workUID string, generation uint64, state v.TrustState) {
	var lo, hi unix.Timespec
	left := unix.ClockGettime(unix.CLOCK_MONOTONIC, &lo)
	now := time.Now().UnixNano()
	right := unix.ClockGettime(unix.CLOCK_MONOTONIC, &hi)
	decisions31.WithLabelValues(backend, string(state)).Inc()
	if left != nil || right != nil || hi.Nano() < lo.Nano() {
		failedTrace31.Inc()
		return
	}
	ev := event31{"trg31_decision", backend, string(a.UID), a.ResourceVersion, workUID, generation, a.Spec.ArtifactRef, string(state), now, lo.Nano(), hi.Nano()}
	if err := json.NewEncoder(os.Stdout).Encode(ev); err != nil {
		failedTrace31.Inc()
	}
}
