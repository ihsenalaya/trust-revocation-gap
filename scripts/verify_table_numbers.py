#!/usr/bin/env python3
"""Recomputes every quantitative literal quoted in paper/main.tex from
results/phase7/statistical_analysis.json and the raw results files, and
asserts that each literal is present and matches within a rounding
tolerance. Catches exactly the "paper says median but the number is really
the mean" class of bug at its source, automatically, rather than by
one-time manual inspection.

Exits 1 and prints every mismatch if any check fails.
"""
import json
import pathlib
import re
import sys

BASE = pathlib.Path(__file__).resolve().parent.parent
STATS = json.loads((BASE / "results" / "phase7" / "statistical_analysis.json").read_text())
TEX = (BASE / "paper" / "main.tex").read_text()

TOLERANCE = 0.05  # relative tolerance for rounding in the printed table

# Table 2 (scheduler comparison) shows only a median column, no mean column.
# Found 2026-08-10: 3 of
# its 4 non-naive rows were silently reporting the MEAN in that column.
# This guards against a regression.
SCHEDULER_MEDIAN_ONLY_CHECKS = [
    # Values as of the N=30 rerun (2026-08-10); the N=10 values this
    # replaced (5.26/30.67/50.93/3.98) are preserved in git history.
    ("scheduler_delta_rec_PeriodicUniform", "5.45", "5.36"),
    ("scheduler_delta_rec_NaiveRecheckAll", "30.12", "30.15"),
    ("scheduler_delta_rec_Hybrid", "50.25", "50.50"),
    ("scheduler_delta_rec_Adaptive", "3.75", "4.48"),
]


def close(a, b, tol=TOLERANCE):
    a = float(str(a).replace(",", ""))
    b = float(str(b).replace(",", ""))
    if b == 0:
        return abs(a) < 1e-9
    return abs(a - b) / abs(b) <= tol


def check_scheduler_table(failures):
    """The scheduler-comparison table (Table 2) reports
    tau-compliance counts derived from
    results/scheduling/scheduler_comparison_deduped_n30.json (strict
    semantics, deduplicated N=30/scheduler). Regenerate that file and assert its
    numbers still appear in main.tex, so a future silent slack
    reintroduction (tau*1.5, tau*2) or a stale un-regenerated table is caught
    automatically rather than trusted from a one-time manual fix.
    """
    dedup_path = BASE / "results" / "scheduling" / "scheduler_comparison_deduped_n30.json"
    if not dedup_path.exists():
        failures.append("scheduler table: results/scheduling/scheduler_comparison_deduped_n30.json missing - run scripts/phase4/dedupe_scheduler_trials.py --raw scheduler_comparison_n30.jsonl --out scheduler_comparison_deduped_n30.json")
        return
    dedup = json.loads(dedup_path.read_text())
    main_tex = (BASE / "paper" / "main.tex").read_text()
    for strategy, row in dedup["strategies"].items():
        tau_compliant = row["tau_compliant"]
        if tau_compliant != "n/a" and tau_compliant not in main_tex:
            failures.append(f"scheduler table: {strategy}'s real tau_compliant '{tau_compliant}' not found in main.tex (table may be stale or a slack term was reintroduced)")
        median = row["median_delta_rec_s"]
        if median is not None and f"{median:.2f}" not in main_tex:
            failures.append(f"scheduler table: {strategy}'s real median_delta_rec_s {median:.2f} not found in main.tex")


def check_h3_counts(failures):
    """Found 2026-08-10 during a re-read: main.tex claimed "18 of 20" non-audit transient_blip trials fired an
    aggressive action, but the raw data
    (results/enforcement/enforcement_trials.jsonl) says 19/20 - a real,
    previously undetected miscount, not a formatting issue. Recomputes both
    H3 counts directly from the raw trials file on every run so this class
    of drift is caught mechanically, not by hoping a future re-read repeats
    the same manual check.
    """
    path = BASE / "results" / "enforcement" / "enforcement_trials.jsonl"
    recs = [json.loads(l) for l in path.read_text().splitlines() if l.strip()]
    blip = [r for r in recs if r.get("fault_mode") == "transient_blip"]
    left_trusted = sum(1 for r in blip if r.get("left_trusted_during_blip"))
    non_audit = [r for r in blip if r.get("strategy") != "audit"]
    aggressive = sum(1 for r in non_audit if r.get("aggressive_action_fired"))
    left_trusted_str = f"{left_trusted}/{len(blip)}"
    aggressive_str = f"{aggressive} of {len(non_audit)}"
    if left_trusted_str not in TEX:
        failures.append(f"H3: real left-trusted count '{left_trusted_str}' not found in main.tex")
    if aggressive_str not in TEX:
        failures.append(f"H3: real aggressive-action count '{aggressive_str}' not found in main.tex (main.tex may still have a stale count)")


def check_scheduler_median_only(failures):
    for key, median_literal, mean_literal_not_expected in SCHEDULER_MEDIAN_ONLY_CHECKS:
        real_median = STATS[key]["median"]
        real_mean = STATS[key]["mean"]
        if median_literal not in TEX:
            failures.append(f"{key}: expected median literal '{median_literal}' not found anywhere in main.tex")
        elif not close(median_literal, real_median):
            failures.append(f"{key}: literal '{median_literal}' does not match recomputed median {real_median}")
        if median_literal in TEX and close(median_literal, real_mean) and not close(median_literal, real_median):
            failures.append(f"{key}: literal '{median_literal}' matches the MEAN ({real_mean}), not the median ({real_median}) - likely a mean/median swap")


def check_controlled_propagation(failures):
    """Controlled propagation: the controlled propagation experiment (Section
    sec:controlled-prop) quotes per-condition medians/means computed by
    scripts/phase7/analyze_and_plot.py's G_controlled_propagation_by_condition
    block from results/phase10/propagation_trials.jsonl (90 real trials).
    Recomputed here from that same JSON, not re-derived independently, so a
    future regeneration of the raw trials (different N, different fault
    parameters) can't silently drift out of sync with the prose."""
    g = STATS.get("G_controlled_propagation_by_condition")
    if not g:
        failures.append("Controlled propagation: G_controlled_propagation_by_condition missing from statistical_analysis.json - run scripts/phase7/analyze_and_plot.py")
        return
    checks_ms = [
        ("normal", "delta_prop_commit_to_available_s", "median", 1000, "11.0"),
        ("normal", "delta_publish_to_commit_s", "median", 1000, "3.9"),
    ]
    for cond, key, stat, scale, literal in checks_ms:
        real = g[cond][key][stat] * scale
        if literal not in TEX:
            failures.append(f"Controlled propagation {cond}/{key}/{stat}: expected literal '{literal}' not found in main.tex")
        elif not close(literal, real):
            failures.append(f"Controlled propagation {cond}/{key}/{stat}: literal '{literal}' does not match recomputed {real}")
    checks_s = [
        ("normal", "delta_wait_available_to_observed_s", "median", "4.48"),
        ("added_latency", "delta_prop_commit_to_available_s", "median", "1.512"),
        ("intermittent_timeout", "delta_prop_commit_to_available_s", "median", "3.04"),
        ("intermittent_timeout", "delta_prop_commit_to_available_s", "mean", "5.15"),
        ("intermittent_timeout", "delta_prop_commit_to_available_s", "min", "0.01"),
        ("intermittent_timeout", "delta_prop_commit_to_available_s", "max", "18.16"),
        ("recovery", "delta_prop_commit_to_available_s", "median", "3.034"),
    ]
    for cond, key, stat, literal in checks_s:
        real = g[cond][key][stat]
        if literal not in TEX:
            failures.append(f"Controlled propagation {cond}/{key}/{stat}: expected literal '{literal}' not found in main.tex")
        elif not close(literal, real):
            failures.append(f"Controlled propagation {cond}/{key}/{stat}: literal '{literal}' does not match recomputed {real}")
    # outage: every one of the 10 real trials must show zero successful
    # retrievals within the observation window (the "10 of 10" claim).
    outage = g.get("outage", {})
    n_trials = outage.get("n_trials", 0)
    n_avail = outage.get("delta_prop_commit_to_available_s", {}).get("n", -1)
    if not (n_trials == 10 and n_avail == 0):
        failures.append(f"Controlled propagation outage: expected 10/10 trials with zero successful retrievals, got n_trials={n_trials} n_available={n_avail}")
    elif "10 of 10" not in TEX:
        failures.append("Controlled propagation outage: '10 of 10' literal not found in main.tex")


def check_cost_latency(failures):
    """Cost-latency: the unmatched steady-state scheduler tradeoff paragraph
    quotes calls/minute and latency values from
    J_cost_normalized_scheduler_comparison_tau5. It must not validate a
    Pareto-dominance claim or a latency-per-call conclusion."""
    j = STATS.get("J_cost_normalized_scheduler_comparison_tau5")
    if not j:
        failures.append("Cost-latency: J_cost_normalized_scheduler_comparison_tau5 missing from statistical_analysis.json - run scripts/phase7/analyze_and_plot.py")
        return
    checks = [
        ("Adaptive", "steady_state_calls_per_min_tau5", "2.68"),
        ("PeriodicUniform", "steady_state_calls_per_min_tau5", "2.30"),
        ("NaiveRecheckAll", "steady_state_calls_per_min_tau5", "1.53"),
        ("Adaptive", "median_delta_rec_s_tau5", "3.75"),
        ("PeriodicUniform", "median_delta_rec_s_tau5", "5.45"),
        ("NaiveRecheckAll", "median_delta_rec_s_tau5", "30.12"),
    ]
    for scheduler, field, literal in checks:
        if scheduler not in j:
            failures.append(f"Cost-latency: scheduler '{scheduler}' missing from J_cost_normalized_scheduler_comparison_tau5")
            continue
        real = j[scheduler][field]
        if literal not in TEX:
            failures.append(f"Cost-latency {scheduler}/{field}: expected literal '{literal}' not found in main.tex")
        elif not close(literal, real):
            failures.append(f"Cost-latency {scheduler}/{field}: literal '{literal}' does not match recomputed {real}")


def check_behavioral_postconditions(failures):
    """Behavioral: the behavioral-postcondition subsection (Section
    sec:behavioral) quotes counts and medians computed directly from
    results/enforcement/enforcement_behavioral_tests_n30.jsonl (90 real
    trials, 3 strategies x N=30). Recomputed here from the raw trials, the
    same discipline as check_h3_counts, since this data has no describe()
    aggregation in statistical_analysis.json."""
    path = BASE / "results" / "enforcement" / "enforcement_behavioral_tests_n30.jsonl"
    if not path.exists():
        failures.append("Behavioral: results/enforcement/enforcement_behavioral_tests_n30.jsonl missing")
        return
    recs = [json.loads(l) for l in path.read_text().splitlines() if l.strip()]
    import statistics as st

    q = [r for r in recs if r.get("strategy") == "quarantine" and r.get("status") == "ok"]
    confirmed = sum(1 for r in q if r.get("real_network_block_confirmed"))
    if f"{confirmed} of {len(q)} trials" not in TEX:
        failures.append(f"Behavioral quarantine: real-block-confirmed count '{confirmed} of {len(q)}' not found in main.tex")
    blocked = [r["delta_enf_to_verified_blocked_s"] for r in q if r.get("delta_enf_to_verified_blocked_s") is not None]
    if blocked and not close("3.78", st.median(blocked)):
        failures.append(f"Behavioral quarantine: literal '3.78' does not match recomputed median {st.median(blocked)}")

    r_roll = [r for r in recs if r.get("strategy") == "prevent-rollout" and r.get("status") == "ok"]
    prevented = sum(1 for r in r_roll if r.get("rollout_actually_prevented"))
    if f"{prevented} of {len(r_roll)}" not in TEX:
        failures.append(f"Behavioral prevent-rollout: real-prevented count '{prevented} of {len(r_roll)}' not found in main.tex")
    detect_roll = [r["delta_rec_detection_s"] for r in r_roll if r.get("delta_rec_detection_s") is not None]
    if detect_roll and not close("4.71", st.median(detect_roll)):
        failures.append(f"Behavioral prevent-rollout: literal '4.71' does not match recomputed median {st.median(detect_roll)}")

    r_block = [r for r in recs if r.get("strategy") == "block-new-replicas" and r.get("status") == "ok"]
    # The prose's "29 of 30" claims the scale-up reached the full attempted
    # value unopposed, not cap_continuously_reenforced (which is False in
    # all 30, since none reached the cap of 2 - one reached a real, disclosed
    # PARTIAL value of 3 instead of the attempted 5, neither the cap nor a
    # clean "unopposed" outcome).
    succeeded_outright = sum(1 for r in r_block if r.get("actual_replicas_after_scale_attempt") == r.get("attempted_replicas"))
    if f"{succeeded_outright} of {len(r_block)}" not in TEX:
        failures.append(f"Behavioral block-new-replicas: real 'succeeded outright' count '{succeeded_outright} of {len(r_block)}' not found in main.tex")
    if any(r.get("cap_continuously_reenforced") for r in r_block):
        failures.append("Behavioral block-new-replicas: cap_continuously_reenforced was True in at least one trial, but main.tex's framing assumes it is 0/30 - re-check the prose")


def check_phase_decomposition(failures):
    """Phase decomposition: the reconcile-phase decomposition (queue/collector/
    verification/status) closing Q9. Recomputed directly from the raw
    Prometheus-snapshot-delta JSON, the same file the paper prose quotes."""
    path = BASE / "results" / "scalability" / "phase_decomposition_n30_tau5.json"
    if not path.exists():
        failures.append("Phase decomposition: results/scalability/phase_decomposition_n30_tau5.json missing")
        return
    d = json.loads(path.read_text())
    phases = d.get("phases", {})
    checks = [
        ("queue", "73.4"),
        ("collector", "2.42"),
        ("status_update", "0.13"),
    ]
    for phase, literal in checks:
        mean = phases.get(phase, {}).get("mean_s")
        if mean is None:
            failures.append(f"Phase decomposition: phase '{phase}' has no mean_s in phase_decomposition_n30_tau5.json")
            continue
        if literal not in TEX:
            failures.append(f"Phase decomposition {phase}: expected literal '{literal}' not found in main.tex")
        elif not close(literal, mean):
            failures.append(f"Phase decomposition {phase}: literal '{literal}' does not match recomputed mean {mean}")
    q = phases.get("queue", {}).get("mean_s")
    rt = phases.get("reconcile_total", {}).get("mean_s")
    if q is not None and rt is not None:
        total = q + rt
        pct = q / total * 100
        if not close("75.9", total):
            failures.append(f"Phase decomposition: total latency literal '75.9' does not match recomputed {total}")
        if pct < 96 or pct > 97:
            failures.append(f"Phase decomposition: queue share literal 'over 96%' does not match recomputed {pct:.2f}%")


def check_full_chain_e2e(failures):
    """Full-chain e2e: the merged full-chain e2e extension (Section sec:e2e's
    second paragraph) quotes medians computed directly from
    results/phase10/e2e_trials_full_chain.jsonl. Recomputed here from the
    raw trials, matching check_h3_counts's discipline for data with no
    describe() aggregation in statistical_analysis.json."""
    path = BASE / "results" / "phase10" / "e2e_trials_full_chain.jsonl"
    if not path.exists():
        failures.append("Full-chain e2e: results/phase10/e2e_trials_full_chain.jsonl missing")
        return
    recs = [json.loads(l) for l in path.read_text().splitlines() if l.strip()]
    ok = [r for r in recs if r.get("status") == "ok"]
    import statistics as st
    checks = [
        ("delta_t0_to_state_decision_s", "4.41"),
        ("delta_t0_to_detected_s", "4.88"),
        ("delta_decision_to_publish_s", "6.3", 1000),
        ("delta_publish_to_commit_s", "4.1", 1000),
        ("delta_prop_commit_to_available_s", "10.0", 1000),
        ("delta_available_to_state_decision_s", "4.39"),
        ("delta_state_decision_to_effective_s", "0.89"),
    ]
    for entry in checks:
        key, literal = entry[0], entry[1]
        scale = entry[2] if len(entry) > 2 else 1
        vals = [r[key] for r in ok if r.get(key) is not None]
        if not vals:
            failures.append(f"Full-chain e2e: no data for '{key}' in e2e_trials_full_chain.jsonl")
            continue
        real = st.median(vals) * scale
        if literal not in TEX:
            failures.append(f"Full-chain e2e {key}: expected literal '{literal}' not found in main.tex")
        elif not close(literal, real):
            failures.append(f"Full-chain e2e {key}: literal '{literal}' does not match recomputed median {real}")
    if f"N{{=}}{len(ok)}" not in TEX.replace(" ", ""):
        failures.append(f"Full-chain e2e: real trial count N={len(ok)} not found in main.tex (may still say a stale N)")


def check_h3_fault_coverage(failures):
    """H3 fault coverage: the 8-condition H3 fault-coverage extension (Section
    sec:enforcement's H3 subsection, "Broadening real fault coverage")
    quotes the real count of conditions where the monotonicity invariant
    held and the total real sample count, recomputed directly from
    results/phase7/h3_fault_coverage.jsonl."""
    path = BASE / "results" / "phase7" / "h3_fault_coverage.jsonl"
    if not path.exists():
        failures.append("H3 fault coverage: results/phase7/h3_fault_coverage.jsonl missing")
        return
    recs = [json.loads(l) for l in path.read_text().splitlines() if l.strip()]
    if len(recs) != 8:
        failures.append(f"H3 fault coverage: expected 8 conditions, found {len(recs)}")
    n_holds = sum(1 for r in recs if r.get("monotonicity_holds"))
    total_samples = sum(r.get("n_samples", 0) for r in recs)
    if f"{n_holds} of {len(recs)}" not in TEX:
        failures.append(f"H3 fault coverage: real holds-count '{n_holds} of {len(recs)}' not found in main.tex")
    if f"{total_samples} real polled samples" not in TEX:
        failures.append(f"H3 fault coverage: real sample-count '{total_samples} real polled samples' not found in main.tex")


def main():
    failures = []
    check_scheduler_table(failures)
    check_scheduler_median_only(failures)
    check_h3_counts(failures)
    check_controlled_propagation(failures)
    check_cost_latency(failures)
    check_behavioral_postconditions(failures)
    check_phase_decomposition(failures)
    check_full_chain_e2e(failures)
    check_h3_fault_coverage(failures)
    if failures:
        print("FAIL: table-number verification found mismatches:", file=sys.stderr)
        for f in failures:
            print(f"  - {f}", file=sys.stderr)
        sys.exit(1)
    print("PASS: every checked literal in paper/main.tex matches its recomputed value.", file=sys.stderr)
    sys.exit(0)


if __name__ == "__main__":
    main()
