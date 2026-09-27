#!/usr/bin/env python3
"""Validates the final campaign (trg-v4-final) result files.

Checks sample sizes, digest-based enforcement postconditions, stable
quarantine criteria, matched query-rate budgets, the scalability matrix,
raw-data paths cited by the paper, traceability of abstract numbers, and the
paper's quoted numbers (via verify_table_numbers.py). Missing data is a
FAIL, not an implicit skip. Exit code 0 only if every check passes.
"""
from __future__ import annotations

import json
import pathlib
import re
import statistics
import subprocess
import sys
from collections import defaultdict
from datetime import datetime


BASE = pathlib.Path(__file__).resolve().parent.parent
CAMPAIGN_ID = "trg-v4-final"
CAMPAIGN_DIR = BASE / "results" / "campaigns" / CAMPAIGN_ID

E2E_PATH = BASE / "results" / "phase10" / f"e2e_trials_{CAMPAIGN_ID}.jsonl"
EVICT_PATH = BASE / "results" / "enforcement" / f"eviction_trials_{CAMPAIGN_ID}.jsonl"
QUAR_PATH = BASE / "results" / "enforcement" / f"quarantine_stable_trials_{CAMPAIGN_ID}.jsonl"
SCHED_PATH = BASE / "results" / "scheduling" / f"matched_budget_scheduler_{CAMPAIGN_ID}.jsonl"
SCALE_PATH = BASE / "results" / "scalability" / f"scalability_matrix_{CAMPAIGN_ID}.jsonl"

PAPER = BASE / "paper" / "main.tex"
PAPER_TRACE = BASE / "RESULT_TRACEABILITY.md"


def load_jsonl(path: pathlib.Path) -> list[dict]:
    if not path.exists():
        return []
    rows = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError as exc:
            rows.append({"status": "error", "_parse_error": f"{path}:{lineno}: {exc}"})
    return rows


def load_text(path: pathlib.Path) -> str:
    return path.read_text(encoding="utf-8") if path.exists() else ""


def parse_time(value: str | None):
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def ok_rows(rows: list[dict]) -> list[dict]:
    return [r for r in rows if r.get("status") == "ok"]


def has_effective_digest_postcondition(row: dict) -> bool:
    basis = row.get("effective_postcondition") or row.get("t_effective_basis")
    return (
        basis == "zero_running_pods_with_revoked_digest"
        and row.get("t_effective") == row.get("t_no_revoked_digest_running")
        and row.get("t_no_revoked_digest_running")
        and row.get("revoked_digest_running_before") is True
        and row.get("revoked_digest_running_after") is False
        and row.get("revoked_digest_running_count_after") == 0
    )


def rel_mismatch(values: list[float]) -> float | None:
    if len(values) < 2:
        return None
    lo, hi = min(values), max(values)
    mean = statistics.mean(values)
    if mean == 0:
        return 0.0 if hi == 0 else None
    return (hi - lo) / mean


class GateRunner:
    def __init__(self):
        self.results: list[tuple[str, bool, str]] = []

    def gate(self, gate_id: str, passed: bool, detail: str):
        self.results.append((gate_id, passed, detail))

    def emit(self) -> int:
        for gate_id, passed, detail in self.results:
            status = "PASS" if passed else "FAIL"
            print(f"{gate_id}: {status} - {detail}")
        all_passed = all(passed for _, passed, _ in self.results)
        if all_passed:
            print("FINAL CAMPAIGN VALIDATION: PASS")
            return 0
        print("FINAL CAMPAIGN VALIDATION: FAIL")
        return 1


def gate_e2e(g: GateRunner):
    rows = load_jsonl(E2E_PATH)
    ok = ok_rows(rows)
    g.gate("GATE-E2E-01", len(ok) >= 30, f"{E2E_PATH.relative_to(BASE)} ok N={len(ok)}")
    required_ts = ["t0", "t_pub", "t_available", "t_state", "t_decision", "t_effective"]
    bad = [
        r.get("run_id", r.get("rep"))
        for r in ok
        if not has_effective_digest_postcondition(r)
        or any(not r.get(k) for k in required_ts)
        or parse_time(r.get("t_effective")) is None
    ]
    g.gate(
        "GATE-E2E-02",
        not bad and len(ok) >= 30,
        "all ok runs use zero-running-revoked-digest t_effective"
        if not bad
        else f"{len(bad)} runs lack strong digest postcondition/timestamps",
    )


def gate_eviction(g: GateRunner):
    rows = load_jsonl(EVICT_PATH)
    ok = ok_rows(rows)
    g.gate("GATE-EVICT-01", len(ok) >= 30, f"{EVICT_PATH.relative_to(BASE)} ok N={len(ok)}")
    bad = []
    for r in ok:
        before = r.get("revoked_digest_running_count_before")
        after = r.get("revoked_digest_running_count_after")
        if not (
            before is not None
            and before >= 1
            and after == 0
            and r.get("all_matching_pods_before")
            and isinstance(r.get("all_matching_pods_after"), list)
            and r.get("effective_postcondition") == "zero_running_pods_with_revoked_digest"
            and r.get("t_effective") == r.get("t_no_revoked_digest_running")
        ):
            bad.append(r.get("run_id", r.get("rep")))
    g.gate(
        "GATE-EVICT-02",
        not bad and len(ok) >= 30,
        "all successful eviction runs eliminate Running revoked digest"
        if not bad
        else f"{len(bad)} eviction runs do not prove digest elimination",
    )


def gate_quarantine(g: GateRunner):
    rows = load_jsonl(QUAR_PATH)
    ok = ok_rows(rows)
    g.gate("GATE-QUAR-01", len(ok) >= 30, f"{QUAR_PATH.relative_to(BASE)} ok N={len(ok)}")
    pre_bad = [r for r in ok if r.get("pre_successful_probe_streak", 0) < 5]
    post_bad = [r for r in ok if r.get("post_consecutive_failed_probe_streak", 0) < 5]
    basis_bad = [
        r
        for r in ok
        if not (
            r.get("t_first_failed_probe")
            and r.get("t_stable_block")
            and r.get("t_effective") == r.get("t_stable_block")
            and r.get("latency_basis") == "t_stable_block"
        )
    ]
    interval_bad = []
    for r in ok:
        interval = r.get("probe_interval_s")
        justified = bool(r.get("probe_interval_justification"))
        if interval is None or interval <= 0 or (interval > 0.25 and not justified):
            interval_bad.append(r)
    g.gate("GATE-QUAR-02", not pre_bad and len(ok) >= 30, f"{len(pre_bad)} runs have <5 pre-success probes")
    g.gate("GATE-QUAR-03", not post_bad and len(ok) >= 30, f"{len(post_bad)} runs have <5 post-failure probes")
    g.gate(
        "GATE-QUAR-04",
        not basis_bad and not interval_bad and len(ok) >= 30,
        f"{len(basis_bad)} runs lack stable-block timing; {len(interval_bad)} runs lack interval justification",
    )


def gate_sched(g: GateRunner):
    rows = ok_rows(load_jsonl(SCHED_PATH))
    by_budget_strategy: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for r in rows:
        budget = r.get("target_budget_calls_per_min")
        strategy = r.get("scheduler") or r.get("strategy")
        if budget is not None and strategy:
            by_budget_strategy[(str(budget), strategy)].append(r)

    matched_budgets = []
    n_bad = []
    cost_bad = []
    for budget in sorted({b for b, _ in by_budget_strategy}):
        strategies = sorted(s for b, s in by_budget_strategy if b == budget)
        headline = [s for s in strategies if len(by_budget_strategy[(budget, s)]) >= 30]
        if len(headline) < 2:
            continue
        means = []
        for s in headline:
            vals = [r.get("actual_calls_per_min") for r in by_budget_strategy[(budget, s)]]
            if any(v is None for v in vals):
                cost_bad.append((budget, s))
            else:
                means.append(statistics.mean(vals))
        mismatch = rel_mismatch(means) if len(means) >= 2 else None
        mismatch_reported = all(
            "actual_query_rate_mismatch_pct" in r or "actual_query_rate_mismatch" in r
            for s in headline
            for r in by_budget_strategy[(budget, s)]
        )
        if mismatch is not None and mismatch <= 0.10 and mismatch_reported:
            matched_budgets.append(budget)
    for key, trials in by_budget_strategy.items():
        if len(trials) < 30:
            n_bad.append((key, len(trials)))

    strategies_total = {s for _, s in by_budget_strategy}
    g.gate(
        "GATE-SCHEDCOST-01",
        len(matched_budgets) >= 2 and len(strategies_total) >= 2,
        f"matched budgets={matched_budgets}, strategies={sorted(strategies_total)}",
    )
    headline_pairs = [
        key for key, trials in by_budget_strategy.items() if key[0] in matched_budgets and len(trials) >= 30
    ]
    g.gate(
        "GATE-SCHEDCOST-02",
        len(matched_budgets) >= 2 and all(len(by_budget_strategy[key]) >= 30 for key in headline_pairs),
        f"{len(headline_pairs)} headline scheduler/budget cells have N>=30",
    )
    g.gate(
        "GATE-SCHEDCOST-03",
        not cost_bad and len(matched_budgets) >= 2,
        "actual query cost and <=10% mismatch reported"
        if not cost_bad
        else f"missing actual query cost in {cost_bad[:5]}",
    )


def gate_scalability(g: GateRunner):
    rows = ok_rows(load_jsonl(SCALE_PATH))
    workers = sorted({r.get("worker_count") for r in rows if r.get("worker_count") is not None})
    resources = sorted({r.get("resource_count") or r.get("n") for r in rows if (r.get("resource_count") or r.get("n")) is not None})
    by_cell = defaultdict(list)
    phase_bad = []
    metric_bad = []
    for r in rows:
        resource_count = r.get("resource_count") or r.get("n")
        key = (r.get("worker_count"), resource_count)
        if key[0] is not None and key[1] is not None:
            by_cell[key].append(r)
        phases = [r.get(k) for k in ("T_queue_s", "T_collector_s", "T_verification_s", "T_status_s", "T_total_s")]
        if any(v is None for v in phases):
            phase_bad.append(r)
        else:
            total = sum(phases[:4])
            if abs(total - phases[4]) > max(0.05, phases[4] * 0.05):
                phase_bad.append(r)
        for k in ("throughput", "cpu_m", "memory_Mi", "external_calls", "timeouts", "errors", "strict_tau_violation_rate"):
            if k not in r:
                metric_bad.append(k)
    repeated = {k: len(v) for k, v in by_cell.items() if len(v) >= 10}
    g.gate("GATE-SCALE-01", len(workers) >= 4, f"worker levels={workers}")
    g.gate("GATE-SCALE-02", len(resources) >= 4, f"resource levels={resources}")
    g.gate(
        "GATE-SCALE-03",
        len(repeated) >= 16 and all(len(v) >= 10 for v in by_cell.values()),
        f"{len(repeated)} worker/resource cells have >=10 repetitions",
    )
    g.gate(
        "GATE-SCALE-04",
        not phase_bad and not metric_bad and bool(rows),
        f"phase_bad={len(phase_bad)}, missing_metric_types={sorted(set(metric_bad))}",
    )


def gate_h1(g: GateRunner):
    paper = load_text(PAPER)
    trace = load_text(PAPER_TRACE)
    old_h1 = re.search(
        r"H1.*\\Delta_\{\\mathrm\{pub\}\}.*\\Delta_\{\\mathrm\{prop\}\}.*dominates.*\\Delta_\{\\mathrm\{rec\}\}.*\\Delta_\{\\mathrm\{enf\}\}.*two to four",
        paper,
        re.I | re.S,
    )
    required = [
        "Hypothesis",
        "Operational variables",
        "Dataset",
        "Statistical test",
        "Effect size",
        "Result",
        "Conclusion",
    ]
    exact_trace = all(term in trace for term in required) and CAMPAIGN_ID in trace
    g.gate(
        "GATE-H1-01",
        not old_h1 and exact_trace,
        "H1 traceability defines measured variables and current campaign"
        if not old_h1 and exact_trace
        else "old H1 formula remains or H1 traceability entry is incomplete",
    )


def gate_raw_source_trace(g: GateRunner):
    paper = load_text(PAPER)
    raw_refs = sorted(set(re.findall(r"data/raw/[A-Za-z0-9_./{}*,-]+", paper)))
    missing = []
    for ref in raw_refs:
        cleaned = ref.rstrip(".,);:]")
        if any(ch in cleaned for ch in "{}*,"):
            continue
        if not (BASE / cleaned).exists():
            missing.append(cleaned)
    g.gate(
        "GATE-RAW-01",
        not missing,
        "all concrete data/raw paths advertised by manuscript exist"
        if not missing
        else f"missing raw paths={missing[:8]}",
    )
    required_sources = [
        "operator/internal/collector/controlledevidence.go",
        "operator/internal/controller/metrics.go",
        "operator/internal/controller/artifacttrustassessment_controller.go",
        "operator/internal/enforcement/actions.go",
    ]
    missing_sources = [p for p in required_sources if not (BASE / p).exists()]
    g.gate(
        "GATE-SOURCE-01",
        not missing_sources,
        "required operator source files exist"
        if not missing_sources
        else f"missing sources={missing_sources}",
    )

    paper_trace = load_text(PAPER_TRACE)
    g.gate(
        "GATE-TRACE-01",
        CAMPAIGN_ID in paper_trace,
        "traceability contains current experiment campaign"
        if CAMPAIGN_ID in paper_trace
        else "current campaign id missing from traceability",
    )
    abstract = ""
    m = re.search(r"\\begin\{abstract\}(.*?)\\end\{abstract\}", paper, re.S)
    if m:
        abstract = m.group(1)
    abstract_numbers = re.findall(r"(?<![A-Za-z])\d+(?:\.\d+)?(?:/\\?\d+)?", abstract)
    trace_numbers = paper_trace
    missing_numbers = [n for n in abstract_numbers if n not in trace_numbers]
    g.gate(
        "GATE-TRACE-02",
        bool(abstract_numbers) and not missing_numbers,
        f"abstract numeric claims={len(abstract_numbers)}, missing trace refs={missing_numbers[:8]}",
    )


def gate_paper_numbers(g: GateRunner):
    table = subprocess.run(
        [sys.executable, "scripts/verify_table_numbers.py"],
        cwd=BASE,
        capture_output=True,
        text=True,
        timeout=120,
    )
    g.gate(
        "GATE-STATS-01",
        table.returncode == 0,
        "table verification script executes successfully"
        if table.returncode == 0
        else (table.stderr or table.stdout).strip().splitlines()[:3].__repr__(),
    )
    g.gate(
        "GATE-STATS-02",
        table.returncode == 0,
        "reported N/mean/median agree with generated values"
        if table.returncode == 0
        else "verify_table_numbers.py failed",
    )


def main() -> int:
    g = GateRunner()
    metadata_path = CAMPAIGN_DIR / "campaign_metadata.json"
    g.gate(
        "GATE-CAMPAIGN-01",
        metadata_path.exists() and json.loads(metadata_path.read_text()).get("campaign_id") == CAMPAIGN_ID,
        f"campaign metadata at {metadata_path.relative_to(BASE)}",
    )
    for path, expected in [(E2E_PATH, 30), (EVICT_PATH, 30), (QUAR_PATH, 30), (SCHED_PATH, 120), (SCALE_PATH, 160)]:
        rows = load_jsonl(path)
        ids = [r.get("run_id") for r in rows]
        valid = (len(rows) == expected and len(set(ids)) == expected and None not in ids
                 and all(r.get("status") == "ok" and r.get("campaign_id") == CAMPAIGN_ID for r in rows))
        g.gate("GATE-ACCOUNTING-" + path.stem, valid, "exact sample count, unique run IDs, successful current-campaign records")
    gate_e2e(g)
    gate_eviction(g)
    gate_quarantine(g)
    gate_sched(g)
    gate_scalability(g)
    gate_h1(g)
    gate_raw_source_trace(g)
    gate_paper_numbers(g)
    return g.emit()


if __name__ == "__main__":
    raise SystemExit(main())
