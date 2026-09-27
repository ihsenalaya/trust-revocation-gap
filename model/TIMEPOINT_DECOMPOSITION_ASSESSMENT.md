# TIMEPOINT_DECOMPOSITION_ASSESSMENT.md

A finer decomposition was considered (2026-08-10): replacing the paper's current 4-term decomposition
($\Delta_{\mathrm{pub}}+\Delta_{\mathrm{prop}}+\Delta_{\mathrm{rec}}+\Delta_{\mathrm{enf}}$,
5 timepoints: $t_0 \to t_{\mathrm{pub}} \to t_{\mathrm{available}} \to
t_{\mathrm{state}} \to t_{\mathrm{effective}}$) with a finer 6-7-timepoint
model ($t_0 \to t_{\mathrm{pub}} \to t_{\mathrm{available}} \to
t_{\mathrm{observed}} \to t_{\mathrm{state}} \to t_{\mathrm{decision}} \to
t_{\mathrm{effective}}$). This document answers, by measurement rather
than assertion, the concrete question: **is each of the two new timepoints actually instrumentable with
what this system already records, or would adopting them be exactly the
"decorative formalism" `model/FORMAL_MODEL.md` already warns against?**

## The two candidate new timepoints, assessed individually

### $t_{\mathrm{observed}}$ (distinct from $t_{\mathrm{available}}$)

**Proposed definition:** the moment *this specific collector*
actually retrieved evidence that was already, in principle, retrievable
externally since $t_{\mathrm{available}}$.

**Verdict: real, already instrumented, not yet extracted into results.**
`SourceStatus.LastCheckedAt` (`operator/api/v1alpha1/artifacttrustassessment_types.go:166`)
is written by the controller on every reconcile attempt
(`operator/internal/controller/artifacttrustassessment_controller.go:262`)
and is exactly $t_{\mathrm{observed}}$ for that source. It is a real,
separate wall-clock timestamp from $t_{\mathrm{available}}$ (when the source
answers a fetch and the caller receives a response, which the collector
records as `EvidenceTimestamp`, `types.go:180`) — for a scheduler with a
staleness budget $\tau$, the gap $t_{\mathrm{observed}} - t_{\mathrm{available}}$
is precisely the real polling-cadence-induced wait this paper currently folds
into $\Delta_{\mathrm{rec}}$ without separating it out. **This is a real,
measurable sub-term this paper is currently leaving on the table, not a
fabricated distinction** — see the rerun below.

### $t_{\mathrm{decision}}$ (distinct from $t_{\mathrm{state}}$)

**Proposed definition:** the moment an enforcement decision is
made using the updated composite state, distinct from the moment that state
was itself written.

**Verdict: conceptually real, but NOT separately instrumentable in the
current architecture — and forcing it would be exactly the decorative
formalism to avoid.** `ArtifactTrustAssessmentStatus.LastTransition`
(`types.go:216`) carries a single `Timestamp` field for both the state
transition (`From`/`To`) *and* the resulting `EnforcementAction` — because
the reference controller computes $CT(a,t)$ and decides the enforcement
action synchronously, in the same `Reconcile()` call, with no queued or
deferred decision step. There is no code path in this implementation where
$t_{\mathrm{decision}} \ne t_{\mathrm{state}}$ could occur; recording two
timestamps that are, by construction, always bit-for-bit identical would not
be a measurement, it would be a copy. Adopting a 7-timepoint model that
implies these are independently variable would misrepresent the system.
**The honest position:** $t_{\mathrm{decision}} \equiv t_{\mathrm{state}}$
for this reference implementation, stated as a property of *this*
architecture (a single-loop reconciler), not as a general claim that the two
concepts always coincide. A future implementation that decoupled policy
evaluation into a separate controller or admission webhook would need to
instrument this separately, and this limitation is now disclosed rather than
silently assumed away.

## The resulting decomposition adopted for this paper

Not the full 6-7-timepoint renumbering (which would rename established,
already-published terms without new evidence justifying two of the four new
labels), and not a refusal to add anything either. The adopted repair:

$$\Delta_{\mathrm{rec}} = \Delta_{\mathrm{wait}} + \Delta_{\mathrm{proc}}$$

where $\Delta_{\mathrm{wait}} = t_{\mathrm{observed}} - t_{\mathrm{available}}$
(scheduling-cadence-induced: bounded by $\tau$ for a compliant scheduler, by
Property P1) and $\Delta_{\mathrm{proc}} = t_{\mathrm{state}} -
t_{\mathrm{observed}}$ (the controller's own fetch-to-write processing
latency, which excludes the enforcement dispatch step, since
$t_{\mathrm{state}} \equiv t_{\mathrm{decision}}$ per the finding above, so
$\Delta_{\mathrm{enf}}$ is unchanged and still measures decision-to-effective
separately). $\Delta_{\mathrm{pub}}$ and $\Delta_{\mathrm{prop}}$ are
unchanged from the existing model.

**A further, disclosed limitation specific to the live scheduler/enforcement
experiments (not the H1 external-source study):** these experiments use a
ConfigMap-backed fault injector, where a `kubectl apply` to a ConfigMap is
immediately readable via the Kubernetes API — there is no real external
propagation delay analogous to a Rekor/NVD/OSV/GHSA publication lag. For this
specific fault mechanism, $t_{\mathrm{pub}} \approx t_{\mathrm{available}}$
by construction, so $\Delta_{\mathrm{wait}}$ as measured in these experiments
is effectively $t_{\mathrm{observed}} - t_{\mathrm{pub}}$, not a "propagation
then wait" two-stage delay. $\Delta_{\mathrm{prop}}$ for a real external
source (Section 6's H1 study) remains a genuinely separate, already-measured
quantity from a different, real dataset (Rekor/Fulcio, NVD/OSV/GHSA) — the
two must not be confused or averaged together.

## Implementation and measurement

`scripts/phase4/run_scheduler_experiment.py` was extended (2026-08-10) to
capture `sourceStates[].evidenceTimestamp` at the moment `REVOKED` is first
observed and compute a real `delta_wait_s = t_observed - t_available` per
trial. This was run live alongside the $N{\ge}30$ scheduler rerun — see
`results/scheduling/scheduler_comparison_n30.jsonl`.

**$\Delta_{\mathrm{proc}}$ was attempted and dropped, for a reason discovered
by measurement, not assumed in advance** — this is exactly the kind of
finding that should be surfaced rather than smoothed over. A one-trial smoke test computing
$t_{\mathrm{state}} - t_{\mathrm{observed}}$ from
`status.lastTransition.timestamp` returned $-2.0\mathrm{s}$: negative, and
suspiciously round. Reading `artifacttrustassessment_controller.go:130`
explains why: `now := time.Now()` is captured once, at the *start* of
`Reconcile()`, before that reconcile's per-source collector fetches run, and
this same `now` is what gets written into `LastTransition.Timestamp`
(`controller.go:290`). Since the revocation collector stamps its own
`Evidence.Timestamp` with its *own*, later `time.Now()` call
(`collector/revocation.go`), `lastTransition.timestamp` is structurally
earlier than the evidence timestamp of the very source that caused the
transition, for any reconcile that changes state — a negative
$\Delta_{\mathrm{proc}}$ is not a measurement of processing time at all, it
is an artifact of which of two different `now` calls within one reconcile
happens to run first. Reporting it as a number would mean publishing an
unexamined statistic. Fixing this soundly
would require moving the transition's timestamp capture to immediately
before the `Status().Update()` call (or adding a dedicated
`stateWrittenAt` field) — a real operator code change, out of scope for this
rerun, and logged here as a genuine, disclosed instrumentation gap rather
than a fabricated positive number. $\Delta_{\mathrm{wait}}$ alone (which
depends on none of this) remains sound and is reported.
