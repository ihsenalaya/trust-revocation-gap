"""Post hoc P5 checks. Read only the frozen design and compact replay outputs.

python3 -B tools/p5_extra.py derived
No cluster access. JSON on stdout. All ratios use the denominator named next to them.
"""
from collections import Counter, defaultdict
from pathlib import Path
import argparse
import csv
import json
import math
import statistics

BASE = Path(__file__).resolve().parents[1]
STRATEGIES = ("PeriodicUniform", "Adaptive")
CLASSES = ("High", "Medium", "Low")
DONE = {"ok", "failed", "censored"}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def wilson(k, n):
    """Two-sided 95% score interval for independent traces, never individual GETs."""
    check(0 <= k <= n, "bad count")
    if n == 0:
        return [None, None]
    z = 1.959963984540054
    p = k / n
    center = k + z*z/2
    radius = z * math.sqrt(n*p*(1-p)+z*z/4)
    return [0.0 if k == 0 else (center-radius)/(n+z*z),
            1.0 if k == n else (center+radius)/(n+z*z)]


def rate(flags):
    """Conservative interval when some trace outcomes cannot be resolved."""
    n = len(flags)
    tally = Counter(flags)
    check(set(tally) <= {"yes", "no", "unknown"}, "unknown flag")
    low, high = tally["yes"], n - tally["no"]
    return dict(traces=n, yes=low, no=tally["no"], unknown=tally["unknown"],
                rate_bounds=[low/n, high/n] if n else [None,None],
                wilson95=[wilson(low,n)[0], wilson(high,n)[1]])


def per_class(arms, cls, horizons):
    """Each arm in this list comes from a distinct pair. Keep the four digests together."""
    cells = [x["classes"][cls] for x in arms]
    for c in cells:
        check(len(c["records"])==4 and len({r["slot"] for r in c["records"]})==4,
              "expected four distinct digests per class")
        check(c["censored"]==sum(not x["detected"] for x in c["records"]), "censor mismatch")
        for key in ("gaps","over_tau","over_20"):
            check(c[key]==sum(x[key] for x in c["records"]), "gap denominator")
    deadlines = {}
    for h in horizons:
        flags = []
        for c in cells:
            vals = c["horizons"].get(h,c["horizons"].get(str(h)))
            check(sum(vals.values())==4 and all(i>=0 for i in vals.values()), "deadline population")
            flags.append("no" if vals["no"] else "unknown" if vals["unknown"] else "yes")
        deadlines[h] = rate(flags)
    def exceed(key):
        return rate(["yes" if c[key] else "unknown" if any(o["last_gap_lower_bound"]
                     for o in c["records"]) else "no" for c in cells])
    missed = sum(c["censored"] for c in cells)
    return dict(events=4*len(arms), detected=4*len(arms)-missed, censored=missed,
                arms_with_censoring=sum(c["censored"]>0 for c in cells),
                all_four_in_time=deadlines, any_gap_over_tau=exceed("over_tau"),
                any_gap_over_20s=exceed("over_20"), intervals=sum(c["gaps"] for c in cells),
                intervals_over_tau=sum(c["over_tau"] for c in cells),
                intervals_over_20s=sum(c["over_20"] for c in cells),
                open_final_gaps=sum(o["last_gap_lower_bound"] for c in cells for o in c["records"]))


def telemetry(arms, seconds):
    def observed(k):
        known = [a[k] for a in arms if a[k] is not None]
        return dict(known_arms=len(known), unknown_arms=len(arms)-len(known),
                    total_in_known_arms=sum(known) if known else None)
    count = len(arms)
    src, ctl = (sum(a[k] for a in arms) for k in ("requests", "collector_calls"))
    return dict(arms=count, seconds=count*seconds, source_gets=src, collector_calls=ctl,
                source_cpm=60*src/(count*seconds) if count else None,
                collector_cpm=60*ctl/(count*seconds) if count else None,
                counter_mismatch_arms=sum(a["collector_calls"]!=a["requests"] for a in arms),
                source_errors=observed("source_errors"), skipped=observed("skipped"),
                retries=observed("retries"), batches=observed("batches"))


def gap(a,b):
    return 2*abs(a-b)/(a+b) if a is not None and b is not None and a+b else None


def audit(plan, attempts, analysis, audits, counts):
    """Cross-check src.results outputs without running the underlying collection or bootstrap."""
    cfg = plan["P5"]
    goals = [p for p in plan["main"] if p["exp"]=="p5"]
    design = {t["id"]:t for t in goals}
    check(len(design)==len(goals) and not analysis["invalid"], "nonunique trials or invalid replay")
    paired_design = defaultdict(list)
    for t in goals:
        paired_design[t["pair"]["pair_id"]].append(t)
    for ts in paired_design.values():
        check(len(ts)==2 and ts[0]["pair"]==ts[1]["pair"] and
              [r["strategy"] for r in ts]==ts[0]["pair"]["order"] and
              set(ts[0]["pair"]["order"])==set(STRATEGIES), "design order mismatch")
    rows = [r for r in attempts if r["stage"]=="main" and r["cell"].startswith("P5/")]
    off = Counter((r["stage"],r["status"]) for r in attempts
                  if r["stage"]!="main" and r["cell"].startswith("P5/"))
    out = dict(scope="supplementary_post_hoc", non_main_attempts={f"{k}/{s}":v for (k,s),v in off.items()},
               unit="one trace per pair within strategy and class",
               ci="95% Wilson, pointwise, unknowns counted as all no then all yes",
               budgets={})
    by_id = {a["attempt_id"]:a for a in analysis["arms"]}
    verified = [r for r in audits if r["stage"]=="main"]
    audit_by_id = {r["attempt_id"]:r for r in verified}
    check(len(by_id)==len(analysis["arms"]) and len(audit_by_id)==len(verified), "duplicate arm")
    terminal = {}
    started = {}
    trial_attempts = defaultdict(list)
    for r in rows:
        t = design[r["trial"]]
        check(r["cell"]==f"P5/{t['pair']['budget_cpm']}/{t['strategy']}", "trial cell mismatch")
        check((r.get("retry_of") or None)==started.get(t["id"]) and t["id"] not in terminal,
              "retry chain mismatch")
        started[t["id"]]=r["attempt"]
        trial_attempts[t["id"]].append(r)
        if r["status"] in DONE:
            terminal[t["id"]]=r["attempt"]
            a=by_id[r["attempt"]]
            v=audit_by_id[r["attempt"]]
            check(v["verified"] and v["duration_s"]==t["pair"]["duration_s"]==cfg["observation_s"]
                  and a["pair_id"]==v["pair_id"]==t["pair"]["pair_id"]
                  and a["strategy"]==v["strategy"]==t["strategy"]
                  and a["budget_cpm"]==v["budget_cpm"]==t["pair"]["budget_cpm"], "arm assignment")
            check(v["requests"]==a["requests"]==sum(c["source_requests"] for c in a["classes"].values())
                  and v["calls"]==a["collector_calls"] and
                  v["delta_calls_minus_requests"]==a["discrepant_calls"]==v["calls"]-v["requests"],
                  "collector and source accounting")
            check(len(v["events"])==cfg["artifacts"]==12 and
                  len({e["slot"] for e in v["events"]})==12, "event population")
    check(set(terminal.values())==set(by_id)==set(audit_by_id), "orphan or missing arm")
    lookup = {r["cell"]:r for r in counts}
    check({int(k) for k in analysis["budgets"]}=={t["pair"]["budget_cpm"] for t in goals},
          "budget mismatch")
    for key, cell in analysis["budgets"].items():
        b = int(key)
        planned = {pid:ts for pid,ts in paired_design.items() if ts[0]["pair"]["budget_cpm"]==b}
        check(len(planned)==cfg["pairs_per_budget"]==cell["planned_pairs"], "pair target")
        seen = Counter(sum(t["id"] in started for t in ts) for ts in planned.values())
        done = Counter(sum(t["id"] in terminal for t in ts) for ts in planned.values())
        paired_ids = {pair["pair_id"] for pair in cell["pairs"]}
        check(len(paired_ids)==len(cell["pairs"])==cell["observed_pairs"], "paired denominator")
        unpaired = {pid for pid,ts in planned.items() if any(t["id"] in terminal for t in ts)} - paired_ids
        check(unpaired==set(cell["unmatched"]), "unmatched denominator")
        ab = Counter()
        for pair in cell["pairs"]:
            ts=planned[pair["pair_id"]]
            check([terminal[t["id"]] for t in ts]==pair["attempts"], "wrong matched attempts")
            ab[ts[0]["strategy"]] += 1
        result=dict(planned_pairs=len(planned), launched_both=seen[2], launched_one=seen[1],
                    never_started=seen[0], completed_both=done[2], completed_one=done[1],
                    neither_complete=done[0], matched=len(paired_ids), unmatched=sorted(unpaired),
                    first_strategy_matched={s:ab[s] for s in STRATEGIES}, arms={})
        for strategy in STRATEGIES:
            trials=[t["id"] for ts in planned.values() for t in ts if t["strategy"]==strategy]
            calls=[x for trial in trials for x in trial_attempts[trial]]
            completed=[by_id[terminal[t]] for t in trials if t in terminal]
            selected=[x for x in completed if x["pair_id"] in paired_ids]
            check(len(selected)==len(paired_ids), "arm count per pair")
            stats=Counter(r["status"] for r in calls)
            totals=dict(planned=len(trials),launched=sum(t in started for t in trials),
                        completed=len(completed),attempts=len(calls),invalid_attempts=stats["invalid"],
                        interrupted=stats["interrupted"],unrun=sum(t not in started for t in trials))
            reported=lookup[f"P5/{b}/{strategy}"]
            check(all(reported[k]==value for k,value in totals.items()), "counts table mismatch")
            all_arm_metrics=telemetry(completed,cfg["observation_s"])
            paired_metrics=telemetry(selected,cfg["observation_s"])
            check((not selected and cell["source_cpm_by_strategy"][strategy] is None) or
                  (selected and math.isclose(paired_metrics["source_cpm"],
                                             cell["source_cpm_by_strategy"][strategy])),
                  "mean paired rate mismatch")
            audit_rows=[audit_by_id[a["attempt_id"]] for a in completed]
            events=[e for v in audit_rows for e in v["events"]]
            result["arms"][strategy]=dict(**totals,
                all_complete=all_arm_metrics, matched=paired_metrics,
                unmatched_complete=len(completed)-len(selected),
                classes_all={c:per_class(completed,c,cfg["horizons_s"]) for c in CLASSES},
                classes_matched={c:per_class(selected,c,cfg["horizons_s"]) for c in CLASSES},
                events_audited=len(events), single_put=sum(e["put_matches"]==1 for e in events),
                max_clock_offset_span_s=max((v["clock_offset_span_s"] for v in audit_rows),default=None),
                max_assessment_gap_s=max((v["max_gap_s"] for v in audit_rows),default=None),
                operator_http_errors=sum(v["status_http_errors"] for v in audit_rows) if audit_rows else None)
        chosen=[result["arms"][name]["matched"] for name in STRATEGIES]
        src_gap=gap(*(x["source_cpm"] for x in chosen))
        ctl_gap=gap(*(x["collector_cpm"] for x in chosen))
        rels=[gap(*(by_id[i]["requests"] for i in p["attempts"])) for p in cell["pairs"]]
        known=[x for x in rels if x is not None]
        comparable=bool(src_gap is not None and src_gap<=cfg["tolerance"]
                        and len(known)==len(planned) and not any(x["counter_mismatch_arms"] for x in chosen))
        check(comparable==cell["comparable_rates"] and
              ((src_gap is None and cell["relative_gap"] is None) or
               (src_gap is not None and math.isclose(src_gap,cell["relative_gap"],abs_tol=1e-12))),
              "rate comparability mismatch")
        result.update(source_relative_gap=src_gap, collector_relative_gap=ctl_gap,
                      pairs_gap_known=len(known), pairs_over_tolerance=sum(v>cfg["tolerance"] for v in known),
                      median_relative_gap=statistics.median(known) if known else None,
                      max_relative_gap=max(known,default=None), comparable_rates=comparable)
        out["budgets"][b]=result
    return out


def load(directory):
    folder=BASE/Path(directory)
    check(folder.resolve()==folder and folder.parent in (BASE,BASE/"tmp")
          and folder.name.startswith("derived"), "expected a local derived folder")
    def read(path):
        check(path.resolve()==path, "linked input")
        return path.read_text(encoding="utf-8-sig")
    return audit(json.loads(read(BASE/"protocol.yaml")),
                 list(csv.DictReader(read(folder/"attempts.csv").splitlines())),
                 json.loads(read(folder/"p5.json")),json.loads(read(folder/"p5-audit.json")),
                 json.loads(read(folder/"counts.json")))


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("directory",nargs="?",default="derived")
    print(json.dumps(load(cli.parse_args().directory),sort_keys=True,allow_nan=False,indent=2))
