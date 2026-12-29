#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Azure only, offline. Partial estimates from the ARM survey. Never an admission receipt."""
import argparse
from collections import Counter
import datetime as dt
from decimal import Decimal as D, ROUND_CEILING
from fractions import Fraction as F
import hashlib
import json
from pathlib import Path
import re
import sys

SCHEMA = "trg.aks.partial-metering/1"
LIMIT = 72 * 3600
USD = D("75")
CPU, MEMORY, TASK, REGISTRY, GB30 = map(D, ("0.0486", "0.0053", "0.0001", "0.1666", "0.0192"))
UTC = "%Y-%m-%dT%H:%M:%SZ"
FIRST = dt.datetime(2026, 12, 29, tzinfo=dt.timezone.utc)
DEADLINE = dt.datetime(2027, 1, 5, 22, tzinfo=dt.timezone.utc)
LOSS = "aci-trg31-loss-01"
GUARD = "trg31-safe-stop"
MAX = 4 << 20


class Refusal(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Refusal(reason)


def duplicate_safe(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate_key")
        result[key] = value
    return result


def decode(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX, "input_size")
    def invalid(_value):
        raise Refusal("invalid_number")
    return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=duplicate_safe,
                      parse_float=D, parse_constant=invalid)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def fields(row, names, message):
    require(type(row) is dict and set(row) == set(names.split()), message)


def moment(text):
    require(type(text) is str and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", text),
            "missing_or_invalid_time")
    try:
        return dt.datetime.strptime(text, UTC).replace(tzinfo=dt.timezone.utc)
    except ValueError:
        raise Refusal("invalid_date") from None


def number(value, maximum):
    require(type(value) in (int, D) and D(value).is_finite() and 0 < value <= maximum
            and D(value).as_tuple().exponent >= -6, "ambiguous_quantity")
    return D(value)


def exact_int(value, minimum=0):
    require(type(value) is int and value >= minimum, "invalid_integer")
    return value


def seconds(first, last):
    return int((last-first).total_seconds())


def money(n):
    # Fractions retain exact rates including seconds per hour and per day.
    # Positive costs are rounded up and remaining amounts down, once.
    return format(D(-((-F(n)*10**6) // 1)).scaleb(-6), "f")


def margin(n):
    return format(D((F(n)*10**6) // 1).scaleb(-6), "f")


def hours(n):
    return format((D(n)/3600).quantize(D(".000001")), "f")


def verified_stop(raw, pin, now):
    require(raw is not None and type(pin) is str and digest(raw) == pin, "stop_pin")
    s = decode(raw)
    fields(s, "target scope reason last_progress_utc stop_utc confirmed_utc state verified kept lease_sha256 watchdog",
           "stop_shape")
    require((s["target"], s["scope"], s["reason"], s["state"], s["watchdog"]) ==
            ("ACI", "dedicated", "LOST_PROGRESS", "Stopped", "Disabled") and s["verified"] is True
            and exact_int(s["kept"], 2) >= 2 and re.fullmatch("[a-f0-9]{64}", s["lease_sha256"]), "stop_scope")
    a, b, c = (moment(s[k]) for k in ("last_progress_utc", "stop_utc", "confirmed_utc"))
    require(FIRST <= a < b <= c <= now and 900 <= seconds(a, b) <= 1200, "stop_timeline")
    return a, b, c


def bounds(item, minimum, now):
    a, b = moment(item["start"]), moment(item["end"])
    require(minimum <= a <= b <= now, "chronology")
    return a, b


def aci(row, now, stop):
    fields(row, "name state process exit start end cpu gib source", "aci_shape")
    name, state, proc, code = (row[k] for k in ("name", "state", "process", "exit"))
    require(re.fullmatch("aci-trg31-[a-z0-9-]{1,52}", name) and not name.endswith("-"), "aci_scope")
    require(state in ("Succeeded", "Failed", "Stopped"), "aci_active_or_unsettled")
    fallback = stale = False
    if name == LOSS:
        require(state == "Stopped" and row["source"] is None and proc in (None, "Running", "Terminated")
                and (code is None or type(code) is int) and stop is not None, "loss_unconfirmed")
        a, b, c = stop
        start = moment(row["start"]) if row["start"] is not None else None
        end = moment(row["end"]) if row["end"] is not None else None
        require((start is None or FIRST <= start <= b) and (end is None or a <= end <= c), "loss_contradiction")
        stale = proc == "Running"
        fallback = start is None or end is None
        if fallback:
            start, end = a, c
        require(start <= end, "loss_contradiction")
    else:
        require(type(row["source"]) is str and re.fullmatch("[0-9a-f]{64}", row["source"]), "aci_source")
        require(proc == "Terminated" and type(code) is int, "aci_process_unconfirmed")
        require(state == "Stopped" or (state == "Succeeded") == (code == 0), "aci_exit_conflict")
        start, end = bounds(row, FIRST, now)
    cpu = number(row["cpu"], 256).to_integral_value(rounding=ROUND_CEILING)
    gib = number(row["gib"], 2048).quantize(D("0.1"), rounding=ROUND_CEILING)
    return dict(name=name, state=state, cpu=cpu, gib=gib, seconds=seconds(start, end),
                rate=F(cpu*CPU + gib*MEMORY)/3600, fallback=fallback, stale=stale)


def acr(row, registered, now):
    verification = row.get("verification_only") is True
    fields(row, "id state start end cpu outputs" + (" verification_only" if verification else ""), "acr_shape")
    require(re.fullmatch("[a-zA-Z0-9_-]{1,96}", row["id"]), "task_id")
    require(row["state"] in ("Succeeded", "Failed", "Canceled", "Cancelled", "Timeout", "Error"),
            "task_active_or_unsettled")
    a, b = bounds(row, registered, now)
    cpu = number(row["cpu"], 256)
    require(cpu == 2, "unexpected_task_profile")
    outputs = row["outputs"]
    require(type(outputs) is list, "task_outputs")
    if verification:
        require(outputs in ([], ["@"]), "inconsistent_verify_only")
    if (row["state"] != "Succeeded" or verification) and outputs == ["@"]:
        outputs = []  # Empty PowerShell projection of a missing output image.
    require((outputs or verification or row["state"] != "Succeeded") and len(set(outputs)) == len(outputs)
            and all(type(v) is str and re.fullmatch("[a-z0-9][a-z0-9._/-]*@sha256:[a-f0-9]{64}", v)
                    for v in outputs), "task_outputs")
    return dict(name=row["id"].lower(), state=row["state"], cpu=cpu, gib=D(0),
                seconds=seconds(a, b), rate=F(cpu*TASK))


def unique(rows):
    names = {r["name"] for r in rows}
    require(len(names) == len(rows), "duplicate_resource")
    return names


def details(rows):
    elapsed = sum(r["seconds"] for r in rows)
    charged = sum((r["seconds"]*r["rate"] for r in rows), F(0))
    return dict(count=len(rows), states=dict(Counter(r["state"] for r in rows)),
                elapsed_seconds=elapsed, elapsed_hours=hours(elapsed),
                rated_vcpu_seconds=int(sum(r["cpu"]*r["seconds"] for r in rows)),
                rated_gib_seconds=str(sum((r["gib"]*r["seconds"] for r in rows), D(0))),
                cost_usd=money(charged), subsecond_candidates=sum(r["seconds"] == 0 for r in rows),
                rows=[dict(alias=digest(r["name"].encode())[:24], state=r["state"], seconds=r["seconds"],
                           rated_cpu=int(r["cpu"]), rated_gib=str(r["gib"]), cost_usd=money(r["seconds"]*r["rate"]))
                      for r in sorted(rows, key=lambda x:x["name"])])


def not_started(raw, pin, names, now):
    if raw is None and pin is None:
        return set()
    require(raw is not None and type(pin) is str and digest(raw) == pin, "not_started_pin")
    evidence = decode(raw)
    fields(evidence, "schema scope entries", "not_started_shape")
    require(evidence["schema"] == "trg.aks.not-started/1" and evidence["scope"] == "dedicated ARM only"
            and type(evidence["entries"]) is list and evidence["entries"], "not_started_scope")
    extra = set()
    for entry in evidence["entries"]:
        fields(entry, "name workflow state failure_utc error quota used limit group_absent compute_started verified",
               "not_started_entry")
        name, workflow = entry["name"], entry["workflow"]
        require(type(name) is str and re.fullmatch("aci-trg31-[a-z0-9-]{1,52}", name) and not name.endswith("-")
                and name != LOSS and name not in names and workflow == "stop-" + name
                and workflow not in extra and entry["state"] == "Disabled", "not_started_conflict")
        require(entry["group_absent"] is True and entry["compute_started"] is False and entry["verified"] is True
                and entry["error"] == "ContainerGroupQuotaReached" and entry["quota"] == "StandardCores"
                and exact_int(entry["used"], 1) == exact_int(entry["limit"], 1)
                and FIRST <= moment(entry["failure_utc"]) <= now, "not_started_unverified")
        extra.add(workflow)
    return extra


def estimate(raw, stop_raw=None, stop_sha=None, not_started_raw=None, not_started_sha=None):
    s = decode(raw)
    fields(s, "scope survey_utc target aci workflows acr registered resources", "survey_shape")
    require(s["scope"] == "dedicated ARM only", "foreign_scope")
    require(all(type(s[k]) is list for k in ("target", "aci", "workflows", "acr")), "invalid_collection")
    now, registered = moment(s["survey_utc"]), moment(s["registered"])
    require(FIRST <= registered <= now < DEADLINE, "outside_window")
    for t in s["target"]:
        fields(t, "kind state", "unknown_target")
        require(t["kind"] == "AKS" and t["state"] == "Stopped", "aks_active_or_unsettled")
    require(not s["target"], "aks_duration_not_in_survey")
    require(s["aci"] and s["acr"], "missing_history")
    require(exact_int(s["resources"], 1) >= 1 + len(s["aci"]) + len(s["workflows"]), "resource_count")
    stop = verified_stop(stop_raw, stop_sha, now) if stop_raw is not None or stop_sha is not None else None
    jobs = [aci(r, now, stop) for r in s["aci"]]
    tasks = [acr(r, registered, now) for r in s["acr"]]
    names = unique(jobs)
    unique(tasks)
    require(LOSS in names and stop is not None, "missing_loss_history")
    for flow in s["workflows"]:
        fields(flow, "name state", "workflow_shape")
        require(flow["state"] == "Disabled" or (flow["name"] == GUARD and flow["state"] == "Enabled"),
                "workflow_active_or_unsettled")
    flows = unique(s["workflows"])
    extra = not_started(not_started_raw, not_started_sha, names, now)
    require(flows == {GUARD} | {"stop-" + n for n in names} | extra, "workflow_scope")
    monitor_state = next(x["state"] for x in s["workflows"] if x["name"] == GUARD)
    combined = jobs + tasks
    used = sum(x["seconds"] for x in combined)
    rated = int(sum(x["cpu"]*x["seconds"] for x in combined))
    # ARM output retains only whole seconds. A +1 s scenario is not a bound
    # on time spent pulling images, missing jobs or other unobserved charges.
    allowance = sum((x["rate"] for x in combined), F(0)) + F(REGISTRY) / 86400
    elapsed = seconds(registered, now)
    future = seconds(now, DEADLINE)
    compute = sum((x["seconds"]*x["rate"] for x in combined), F(0))
    accrued = compute + elapsed*F(REGISTRY)/86400
    reserve = 2*50*F(GB30)
    residual = future*F(REGISTRY)/86400 + reserve
    projected = accrued + residual
    return dict(schema=SCHEMA, estimate_only=True, authorizes_aks=False, financial_review_required=True,
                survey_sha256=digest(raw), stop_test_sha256=stop_sha, asof_utc=s["survey_utc"],
                scope="single_group_asserted_upstream", group_independently_proven=False,
                not_started_sha256=not_started_sha, not_started_count=len(extra),
                not_started_aliases=sorted(digest(w[5:].encode())[:24] for w in extra),
                guard_state=monitor_state, verified_loss_fallback=any(r["fallback"] for r in jobs),
                stale_loss_process=any(r["stale"] for r in jobs), resources=s["resources"],
                aci=details(jobs), acr_tasks=details(tasks),
                rates_usd=dict(aci_vcpu_hour=str(CPU), aci_gib_hour=str(MEMORY), acr_cpu_second=str(TASK),
                               registry_day=str(REGISTRY), private_gb_30_days=str(GB30)),
                clock=dict(limit_seconds=LIMIT, deadline_utc=DEADLINE.strftime(UTC), wall_seconds_left=future,
                           elapsed_seconds=used, elapsed_hours=hours(used), rated_vcpu_seconds=rated,
                           rated_vcpu_hours=hours(rated), partial_seconds_left=LIMIT-used,
                           resolution_scenario_seconds=used+len(combined),
                           partial_seconds_left_after_resolution=LIMIT-used-len(combined),
                           observed_limit_reached=used >= LIMIT),
                usd=dict(ceiling=str(USD), observed_compute=money(compute), registry_elapsed_seconds=elapsed,
                         registry_elapsed=money(elapsed*F(REGISTRY)/86400), observed_subtotal=money(accrued),
                         registry_remaining=money(future*F(REGISTRY)/86400), private_30d_reserve=money(reserve),
                         residual_scenario=money(residual), projected_subtotal=money(projected),
                         partial_margin=margin(F(USD)-projected), rounding_scenario_extra=money(allowance),
                         partial_margin_after_rounding=margin(F(USD)-projected-allowance),
                         observed_or_projected_limit_reached=projected >= USD),
                eur=dict(review_threshold="30", status="unknown_no_fx_or_actuals", converted_amount=None),
                omitted=["aci_image_pull_and_other_overhead", "deleted_or_prior_runs", "metering_runner",
                         "non_inventory_preparations", "logic_apps", "blob_operations_and_excess_capacity",
                         "registry_excess_storage", "disk_network_dns_monitoring_and_transfer",
                         "future_compute", "taxes_discounts_and_currency_conversion"])


def read(path):
    if path == "-":
        return sys.stdin.buffer.read(MAX + 1)
    with Path(path).open("rb") as f:
        return f.read(MAX + 1)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("survey")
    parser.add_argument("--stop-test", required=True)
    parser.add_argument("--stop-sha256", required=True)
    parser.add_argument("--not-started")
    parser.add_argument("--not-started-sha256")
    p = parser.parse_args()
    try:
        require(p.survey != p.stop_test, "ambiguous_inputs")
        require(p.not_started not in (p.survey, p.stop_test), "ambiguous_inputs")
        report = estimate(read(p.survey), read(p.stop_test), p.stop_sha256,
                          read(p.not_started) if p.not_started is not None else None, p.not_started_sha256)
    except Exception as exc:
        report = dict(schema=SCHEMA, estimate_only=True, authorizes_aks=False, financial_review_required=True,
                      refused=True, reason=str(exc) if isinstance(exc, Refusal) else "invalid_input")
    print(json.dumps(report, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False))
    return 1 if report.get("refused") else 0


if __name__ == "__main__":
    sys.exit(main())
