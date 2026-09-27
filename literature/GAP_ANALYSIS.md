# GAP_ANALYSIS.md

Part A of the Q1 repositioning mission. Synthesizes `LITERATURE_MATRIX.csv`
into an explicit answer to: does any of the 21 references already do what
this paper claims to contribute, and if not, exactly which piece is missing
from each of the closest candidates? Feeds `NOVELTY_CLAIM_TRACEABILITY.md`
(Part B).

## The claim being tested against the literature

This paper claims: a real, end-to-end, measured decomposition of the delay
between a real-world trust-invalidating event and a real Kubernetes
workload's enforcement consequence
($\mathrm{TRG} = \Delta_{\mathrm{pub}}+\Delta_{\mathrm{prop}}+\Delta_{\mathrm{rec}}+\Delta_{\mathrm{enf}}$),
plus a formally specified, proven staleness-budget scheduler implemented and
measured against real baselines on live infrastructure, plus a measured
security-availability trade-off across enforcement strategies, plus a
measured scalability bottleneck identified and then fixed by real
re-measurement.

## Closest four candidates, and exactly what each does not do

| Candidate | What it already does that overlaps | What it stops short of |
|---|---|---|
| **Broken Shield** (`kim2018brokenshield`) | Real, empirical measurement of revocation *dissemination* failures across a real PKI ecosystem — the closest methodological cousin in spirit (measure, don't just architect). | Windows code-signing certs, not container artifacts; measures whether revocation info disseminates correctly at all, not the latency of a live re-check loop; no staleness-budget model, no Kubernetes enforcement action, no scheduler comparison. |
| **CRLite** (`larisch2017crlite`) | Compact, push-based propagation of *all* revocation status to *all* clients — the closest propagation-plane engineering analogue to this paper's $\Delta_{\mathrm{prop}}$ concern. | TLS/browser domain; the "enforcement" action is a connection refusal decided locally from an already-pushed bit vector, not a live re-evaluation loop against a running workload; no formal staleness bound, no measured trade-off across enforcement strategies. |
| **CAEP** (`caep2025spec`) | Continuous, event-driven re-evaluation as a first-class concept — the closest standardized analogue to "don't just check once." | Identity/session plane (was this user's session revoked?), not the artifact/build-provenance plane (is this running container's evidence still valid?); a signaling protocol, not a staleness-budget model with a proven detection bound. |
| **RATS** (`rfc9334`) / **SCITT** (`rfc9943`) | RATS names freshness (synchronized clocks, nonces, epoch IDs) as an explicit architectural concern; SCITT defines registration-then-later-verification of signed statements across transparency services — architecturally the nearest standard to "verify something again later." | Both are architecture/vocabulary standards, not implementations; neither mandates a re-verification cadence, defines a staleness budget, proves a detection bound, or measures anything against real infrastructure. SCITT (RFC 9943) is dated June 2026 — newer than this paper's own baseline measurements, which is itself worth flagging: a Q1 reviewer may ask whether this paper's model should be framed as a possible SCITT re-evaluation profile rather than an unrelated construction (see `NOVELTY_CLAIM_TRACEABILITY.md`). |

## The actual, defensible gap

No reference in `LITERATURE_MATRIX.csv` combines all four of:

1. **Post-admission, artifact-plane re-evaluation** (ruled out for TUF, SLSA, in-toto, Sigstore, CHAINIAC — all stop at build/admission time; ruled out for CAEP — identity plane, not artifact plane).
2. **A real, live, measured implementation against real infrastructure**, not a proposed mechanism or a standard (ruled out for Let's Revoke — a design proposal; ruled out for RATS/SCITT/CAEP — standards, no implementation measured end-to-end here; Broken Shield and CRLite pass this bar but in a different domain).
3. **A formally specified and proven staleness bound**, not just an engineering description (no candidate in the matrix provides this for any domain).
4. **A measured trade-off across multiple enforcement strategies with a real availability cost**, including a strategy that fails to dominate on both axes (no candidate provides this).

The gap is real but narrower than an earlier draft of this paper implied: it
is not "nobody has ever measured revocation propagation" (Broken Shield and
CRLite already do exactly that, in different domains) and not "nobody has
proposed continuous re-evaluation" (CAEP already standardizes it, in a
different plane). It is the **combination**, for the **artifact/build-provenance
plane**, in a **Kubernetes** runtime, with a **proven** staleness model and a
**measured** multi-strategy enforcement trade-off, that is absent from the
21 references surveyed. `NOVELTY_CLAIM_TRACEABILITY.md` states this precisely,
claim by claim, rather than as a single blanket "no one has done this."

## Explicit limitation of this gap analysis

This is a targeted 21-reference survey (`SEARCH_PROTOCOL.md`), anchored on
the mission's 14 mandatory seed references plus this paper's own
dependencies. It is not a systematic review. A real Q1 reviewer may know of
a closer unpublished or recently-published system this search did not surface
(SCITT itself is only weeks old relative to this paper's own measurement
dates, and RFC 9943's June 2026 publication means any SCITT *profile* or
*implementation* paper building on it, if one exists, was very unlikely to be
indexed anywhere this session's searches reached). This limitation is stated
here rather than discovered by a reviewer.
