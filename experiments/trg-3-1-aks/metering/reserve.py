#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""First-session financial documents only. No Azure access, no admission or vote generation."""
import argparse
import datetime as dt
from fractions import Fraction as F
import json
import os
from pathlib import Path
import re
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import estimate as m
import reconcile as rc

CAMPAIGN = "trg31aks-19d3b7b-261229"
PLAN = "40dd935611fa2681ed580c73b4cc63f888edd3c7f2c0ef5afe3dc652e774ce52"
START = "2026-12-29T22:00:00Z"
END = "2027-01-05T22:00:00Z"
IDS = ["inventory", "access-test", "stop-drill"]
SURVEYS = ("power.json", "after-retirement.json", "power-after-inventory.json", "survey.json")
MANDATORY = (*SURVEYS, "retired.json", "stop-test.json", "not-started.json", "COST_AND_POWER.md",
             "work.json", "cost-arm.json", "finances.json")
DOLLAR = 1_000_000
MAX_USD, REVIEW = 75 * DOLLAR, 30 * DOLLAR
SCHEDULE, CLOSE = 7200, 1800
DAY = 86400
# Integer micro-USD. The two P6 disks are independent of any CSI benchmark.
VM, P6, BASIC, BLOB = 213000, 12349900, 166600, 19200
ACI_CPU, ACI_RAM, TASK = 48600, 5300, 100
AUX_ACI, AUTOMATION, TASK_WINDOW = 1800+300, 3600, 600
EXTRA, AUTOMATION_LOGIC = 5*DOLLAR, 5*DOLLAR
need = m.require


def pack(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode()


def pin(value):
    return value, m.digest(value)


def ts(value):
    return int(m.moment(value).timestamp())


def integer(x, smallest=1):
    need(type(x) is int and smallest <= x <= 10**17, "bad_integer")
    return x


def ceiling(x):
    return -((-F(x)) // 1)


def hash_value(x):
    need(type(x) is str and re.fullmatch("[0-9a-f]{64}", x) and x not in ("0"*64, m.digest(b"")), "bad_anchor")
    return x


def mandatory(files):
    need(all(k in files and type(files[k]) is bytes and 0 < len(files[k]) <= m.MAX for k in MANDATORY),
         "missing_source")
    doc = files["COST_AND_POWER.md"].decode("utf-8-sig")
    need(all(x in doc for x in ("D4as_v7", "0,213", "P6", "12,3499", "0,1666", "0,0192")),
         "unrecognized_price_document")


def validate(files, now, valid_until, stop_at):
    mandatory(files)
    need(ts(START) <= integer(now) < integer(valid_until) <= now + 300 and
         valid_until + SCHEDULE + CLOSE <= integer(stop_at) <= ts(END), "insufficient_window")
    work = m.decode(files["work.json"])
    need(work["ids"] == IDS and work["campaign"] == CAMPAIGN and work["mode"] == "create"
         and work["phase"] == "initial" and work["plan_sha256"] == PLAN and work["status"] == "READY"
         and integer(work["scheduled_seconds"]) == SCHEDULE and integer(work["concurrency"]) == 1
         and integer(work["in_flight"], 0) == 0 and 1 <= integer(work["batch"]) <= 352, "wrong_work")
    hash_value(work["workload_sha256"])
    f = m.decode(files["finances.json"])
    need(f["schema"] == "trg.aks.finance/1" and f["campaign"] == CAMPAIGN, "finance_scope")
    observed = ts(f["observed_utc"])
    need(ts(START) <= observed <= now and now - observed <= 900, "stale_cost")
    need(f["cost_scope"] == "rg-" + CAMPAIGN and f["cost_type"] == "ActualCost"
         and integer(f["cost_http"]) == 200 and f["cost_sha256"] == m.digest(files["cost-arm.json"]),
         "wrong_cost_basis")
    need(f["authorizes_aks"] is True and integer(f["limit_microusd"]) == MAX_USD
         and integer(f["limit_seconds"]) == m.LIMIT and f["authority_deadline"] == END
         and ts(START)-DAY <= ts(f["authority_at"]) <= observed, "missing_authority")
    need(type(f["fx_source"]) is str and re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9_.-]{1,63}", f["fx_source"])
         and 0 <= observed-ts(f["fx_at"]) <= 7*DAY and integer(f["fx_eur_per_usd_ppm"]) <= 10*DOLLAR, "fx")
    need(len({hash_value(f[k]) for k in ("fx_evidence_sha256", "authority_sha256", "automation_evidence_sha256")})
         == 3, "indistinct_evidence")
    durations = f["automation_seconds"]
    need(type(durations) is list and all(integer(n) for n in durations)
         and all(durations.count(n) >= [14, 6, 6].count(n) for n in (14, 6)), "automation_history")
    upcoming = f.get("future_automation_seconds", [])
    need(type(upcoming) is list and all(integer(t) for t in upcoming), "automation_plans")
    need(integer(f["network_7d_microusd"]) == 7*DOLLAR, "network_reserve")
    need(type(f["no_push_ids"]) is list and {"dde", "ddf"} <= set(f["no_push_ids"]), "no_push_ids")
    return f


def actual(raw, f):
    # A successful query with no rows is a lack of postings, never a zero invoice.
    response = m.decode(raw)
    if response.get("id"):
        need(("/resourcegroups/rg-" + CAMPAIGN + "/providers/microsoft.costmanagement/") in
             response["id"].lower(), "wrong_cost_identifier")
    p = response["properties"]
    need(not response.get("error") and not response.get("nextLink") and not p.get("nextLink")
         and type(p["rows"]) is list, "cost_incomplete")
    rows = p["rows"]
    if not rows:
        return dict(status="no_rows", rows=0, observed_microusd=None, posted_floor_microusd=0,
                    invoice_complete=False)
    cols = [c["name"] for c in p["columns"]]
    need(len(cols) == 2 and "Currency" in cols and len(rows) == 1 and
         len(set(cols) & {"Cost", "PreTaxCost", "CostUSD"}) == 1, "cost_columns")
    need(type(rows[0]) is list and len(rows[0]) == len(cols), "cost_row")
    i = cols.index("Currency")
    value, currency = rows[0][1-i], rows[0][i]
    need(type(value) in (int, m.D) and value >= 0 and value <= 10**9
         and m.D(value).as_tuple().exponent >= -28, "cost_amount")
    need(currency in ("USD", "EUR") and ("CostUSD" not in cols or currency == "USD"), "cost_currency")
    usd = F(value) * DOLLAR
    if currency == "EUR":
        usd = usd*DOLLAR/f["fx_eur_per_usd_ppm"]
    amount = ceiling(usd)
    return dict(status="postings", rows=1, currency=currency, observed_microusd=amount,
                posted_floor_microusd=amount, invoice_complete=False)


def historical(files, f, now):
    survey = m.decode(files["survey.json"])
    need(survey["aci"] == [] and survey["target"] == [] and 0 <= now-ts(survey["survey_utc"]) <= 900,
         "not_cold_or_stale")
    origin = m.decode(files["power.json"])
    need(ts(origin["registered"]) >= ts(START) and ts(m.decode(files["stop-test.json"])["last_progress_utc"]) >= ts(START)
         and all(ts(x["start"]) >= ts(START) for x in origin["aci"] if x.get("start")), "outside_campaign")
    report = rc.reconcile([pin(files[k]) for k in SURVEYS], pin(files["retired.json"]),
                          pin(files["stop-test.json"]), pin(files["not-started.json"]), f["no_push_ids"])
    need(report["retained_aci_count"] == 0 and report["aci"]["count"] == 10 and
         report["retired_subset_included"] == report["aci"], "incomplete_retirements")
    before = m.decode(files["power-after-inventory.json"])
    old = {x["id"] for x in before["acr"]}
    fresh = {x["id"] for x in survey["acr"]} - old
    need(fresh <= set(f["no_push_ids"]), "unexpected_new_run")
    return report, max(0, 3-len(fresh))


def meter(spent=0, next_cost=0, reserve=0):
    return dict(spent_microusd=ceiling(spent), next_microusd=ceiling(next_cost),
                reserve_microusd=ceiling(reserve))


def sum_meters(meters):
    return sum(sum(row.values()) for row in meters.values())


def schedule(report, automation, upcoming, future):
    rows = report["aci"]["rows"] + report["acr_tasks"]["rows"]
    # ARM truncates to seconds. Reserve up to one more second per measured
    # interval, including subsecond jobs in the positive integer ledger.
    consumed = [max(1, row["seconds"]) for row in rows] + automation
    padding = sum(row["seconds"] > 0 for row in rows)
    remaining = max(sum(upcoming), AUTOMATION - (sum(automation)-26))
    extras = dict(arm_resolution=padding, prior_aci_start_allowance=300*report["aci"]["count"],
                  future_automation=remaining, next_aci_with_wait=AUX_ACI,
                  remaining_acr=future*TASK_WINDOW)
    total = sum(consumed) + SCHEDULE + CLOSE + sum(extras.values())
    need(total <= m.LIMIT, "compute_cap")
    return consumed, dict(actual_intervals_seconds=report["clock"]["elapsed_seconds"],
                          automation_observed_seconds=sum(automation), reserved_seconds=extras,
                          guarded_total_seconds=total, margin_seconds=m.LIMIT-total)


def forecast(report, future, cost, network, days):
    usd = report["usd"]
    observed_compute = F(usd["observed_compute"]) * DOLLAR
    observed_registry = F(usd["registry_elapsed"]) * DOLLAR
    gap = max(0, cost["posted_floor_microusd"]-observed_compute-observed_registry)
    # ACI extra durations are charged against the same rounded requests.
    prior_aci = sum((F(301*(x["rated_cpu"]*ACI_CPU + F(x["rated_gib"])*ACI_RAM), 3600)
                     for x in report["aci"]["rows"]), F(0))
    task_extra = report["acr_tasks"]["count"]*2*TASK
    retained = max(0, BASIC*days-observed_registry)
    # Pricing caps for operations and traffic are distinct from recurring network
    # resources. No CSI claim or additional image build in this first session.
    return {
        "compute": meter(observed_compute, F(2*VM*SCHEDULE, 3600), F(2*VM*CLOSE, 3600)),
        "disks": meter(reserve=F(2*P6*days, 30)),
        "network": meter(reserve=F(network*days, 7)),
        "storage": meter(reserve=2*50*BLOB),
        "registry": meter(observed_registry, reserve=retained),
        "watchdog": meter(reserve=AUTOMATION_LOGIC),
        "other": meter(reserve=EXTRA),
        "aci": meter(next_cost=F(AUX_ACI*(ACI_CPU + 2*ACI_RAM), 3600)),
        "acr_tasks": meter(next_cost=future*TASK_WINDOW*2*TASK),
        "prior_allowances": meter(reserve=prior_aci+task_extra),
        "posted_gap": meter(spent=gap),
    }


def _proposal(files, *, now, valid_until, stop_at):
    f = validate(files, now, valid_until, stop_at)
    cost = actual(files["cost-arm.json"], f)
    report, future = historical(files, f, now)
    consumed, timing = schedule(report, f["automation_seconds"], f.get("future_automation_seconds", []), future)
    base = forecast(report, future, cost, f["network_7d_microusd"], 7)
    high = forecast(report, future, cost, f["network_7d_microusd"], 30)
    total = sum_meters(base)
    need(total <= MAX_USD, "usd_cap")
    rate = f["fx_eur_per_usd_ppm"]
    euros = (total*rate+DOLLAR-1)//DOLLAR
    prices = dict(vm_pair_hour=2*VM, p6_month=P6, registry_day=BASIC, private_gb_30days=BLOB,
                  aci_cpu_hour=ACI_CPU, aci_gib_hour=ACI_RAM, acr_cpu_second=TASK)
    tariff = dict(campaign=CAMPAIGN, currency="USD", unit="micro", price_date="2026-12-29",
                  price_document_sha256=m.digest(files["COST_AND_POWER.md"]), rates_microusd=prices,
                  primary_duration_days=7, p6_os_disks=2, evidence_gb=100, retention_days=30, csi_disks=0,
                  remaining_no_push_tasks=future, network_cap_7d_microusd=f["network_7d_microusd"],
                  combined_logic_and_automation_cap=AUTOMATION_LOGIC, ancillary_cap=EXTRA,
                  meters=base, separate_30d_projection=dict(authorizes_aks=False, meters=high,
                      total_microusd=sum_meters(high), exceeds_limit=sum_meters(high)>MAX_USD))
    ledger = dict(campaign=CAMPAIGN, ids=IDS, compute_seconds=consumed, timing=timing,
                  actual_cost_query=cost, posted_microusd=cost["posted_floor_microusd"],
                  posted_basis="recorded_lower_bound", invoice_complete=False,
                  spent_basis="arm_elapsed_estimates_plus_any_positive_posted_gap",
                  scope="initial_only_no_csi", unpriced=[], unaccounted_compute=[],
                  covered_by_reserves=report["omitted"], observed_utc=f["observed_utc"],
                  snapshots=report["snapshots"], reconciliation_sha256=m.digest(pack(report)),
                  source_sha256={k:m.digest(files[k]) for k in MANDATORY},
                  authorization=dict(at=f["authority_at"], evidence_sha256=f["authority_sha256"],
                                     ceiling_microusd=f["limit_microusd"], limit_seconds=f["limit_seconds"]),
                  automation_seconds=f["automation_seconds"], future_automation_seconds=f.get("future_automation_seconds", []),
                  automation_evidence_sha256=f["automation_evidence_sha256"])
    fx = dict(campaign=CAMPAIGN, source=f["fx_source"], at=f["fx_at"], eur_per_usd_ppm=rate,
              evidence_sha256=f["fx_evidence_sha256"])
    parts = {"ledger.json": pack(ledger), "tariff.json": pack(tariff), "fx.json": pack(fx)}
    budget = dict(schema="trg.aks.budget/1", authorizes_aks=f["authorizes_aks"], campaign=CAMPAIGN,
                  observed_utc=f["observed_utc"], window_start=START, currency="USD", ids=IDS,
                  work_sha256=m.digest(files["work.json"]), scheduled_seconds=SCHEDULE, teardown_seconds=CLOSE,
                  compute_seconds=consumed, posted_microusd=cost["posted_floor_microusd"],
                  posted_observation=cost["observed_microusd"], eur_per_usd_ppm=rate, meters=base,
                  ledger_sha256=m.digest(parts["ledger.json"]), tariff_sha256=m.digest(parts["tariff.json"]),
                  fx_sha256=m.digest(parts["fx.json"]))
    summary = dict(schema="trg.aks.reservation-preview/1", authorizes_aks=False, meter_status=cost["status"],
                   quote_sha256=m.digest(pack(budget)), forecast_microusd=total, forecast_microeur=euros,
                   needs_review30=euros>REVIEW, remaining_microusd=MAX_USD-total,
                   projected_30d_microusd=sum_meters(high), **timing)
    return parts, budget, summary


def preview(files, *, now, valid_until, stop_at):
    """No artifacts or vote. Stable digest of a fully specified request."""
    return _proposal(files, now=now, valid_until=valid_until, stop_at=stop_at)[2]


def build(files, *, now, valid_until, stop_at):
    """Return admission inputs only, never perform admission."""
    parts, budget, summary = _proposal(files, now=now, valid_until=valid_until, stop_at=stop_at)
    if summary["needs_review30"]:
        need("review30.json" in files, "independent_review_required")
        vote = m.decode(files["review30.json"])
        need(vote["campaign"] == CAMPAIGN and vote["decision"] == "APPROVED" and
             ts(budget["observed_utc"]) <= ts(vote["at"]) <= now and
             integer(vote["forecast_microeur"]) == summary["forecast_microeur"] and
             vote["quote_sha256"] == summary["quote_sha256"], "review_mismatch")
        parts["review30.json"] = files["review30.json"]
    parts["budget.json"] = pack(budget)
    return parts


def load(directory):
    root = Path(directory).resolve(strict=True)
    inputs = {}
    for filename in (*MANDATORY, "review30.json"):
        path = root / filename
        if filename == "review30.json" and not path.exists():
            continue
        need(path.resolve(strict=True) == path and path.is_file(), "not_plain_source")
        inputs[filename] = m.read(path)
    return inputs


def cli():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("inputs", type=Path)
    p.add_argument("--stop-at", required=True, help="UTC lease limit, YYYY-MM-DDTHH:MM:SSZ")
    p.add_argument("--valid-until", help="Admission validity end in UTC, default now + 300 seconds")
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--preview", action="store_true")
    group.add_argument("--dest", type=Path, help="new, private destination for four financial inputs")
    args = p.parse_args()
    os.umask(0o077)
    try:
        now = int(time.time())
        params = dict(now=now, valid_until=ts(args.valid_until) if args.valid_until else now+300,
                      stop_at=ts(args.stop_at))
        files = load(args.inputs)
        summary = preview(files, **params)
        if args.dest:
            parts = build(files, **params)
            args.dest.mkdir(mode=0o700, exist_ok=False)
            for name in sorted(parts, key=lambda x:x=="budget.json"):
                with (args.dest/name).open("xb") as h:
                    h.write(parts[name])
                    h.flush()
                    os.fsync(h.fileno())
            summary["financial_inputs_sha256"] = {k:m.digest(v) for k,v in parts.items()}
        print(pack(summary).decode())
    except Exception as exc:
        print(pack(dict(refused=True, authorizes_aks=False, reason=str(exc) if isinstance(exc,m.Refusal)
                        else "invalid_or_missing_input")).decode())
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(cli())
