#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Rapprochement cumulatif de relevés ARM privés dans Azure, sans accès réseau.

Depuis la racine des sources, utiliser Python 3.12 standard.

  python3 -I -B -S metering/test_reconcile.py
  python3 -I -B -S metering/reconcile.py AVANT APRES
    --before-sha256 EMPREINTE_AVANT --after-sha256 EMPREINTE_APRES
    --retired RECU --retired-sha256 EMPREINTE_RECU
    --stop-test ARRET --stop-sha256 EMPREINTE_ARRET
    [--not-started REFUS --not-started-sha256 EMPREINTE_REFUS]
    [--intermediate RELEVE_INTERMEDIAIRE EMPREINTE] [--no-push ID]

Saisir la seconde commande sur une seule ligne. Toutes les empreintes portent
sur les octets originaux vérifiés séparément dans Azure. Les relevés facultatifs
intermédiaires doivent être ordonnés. Conserver un relevé avant chaque vague de
retraits. Le registre de retraits est cumulatif. Un reçu concerne un seul groupe,
lui-même visible avant sa disparition. Tous ses workflows doivent subsister.
La seule réussite ACR sans image admise par défaut est ddd, si elle apparaît.
Répéter --no-push une fois par autre ID attendu, après vérification indépendante.

Les jobs ACI archivés restent inclus au même tarif et avec les mêmes durées
que dans le premier relevé qui les décrit. Les bornes d'archivage ne deviennent
jamais des bornes d'exécution. Un ID retrouvé doit désigner exactement la même
observation. Toute réapparition après absence ou toute différence entraîne un
refus. Deux états identiques ne peuvent exclure une réutilisation invisible entre
deux lectures. Conserver le registre externe de non-réutilisation. La fenêtre du
test de perte de progression, les préparations, les réserves, les frais omis et
le seuil de revue restent soumis au contrat de metering/README.md.

Le contrôle s'appuie sur le reçu d'archivage à double relecture, son empreinte
et l'observation d'absence. Il n'ouvre ni journaux ni archives et ne remplace
pas le contrôle indépendant des deux copies. Il ne supprime aucune ressource.
Le résultat est une estimation partielle et n'autorise jamais un démarrage AKS.
"""
import argparse
from fractions import Fraction as F
import json
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import estimate as m

SCHEMA = "trg.aks.partial-reconciliation/1"
need = m.require


def checked(pair, label):
    raw, pin = pair
    need(type(raw) is bytes and type(pin) is str and m.digest(raw) == pin, label)
    return m.decode(raw)


def no_image(row):
    # No substitute image or fictitious task status is introduced.
    m.fields(row, "id state start end cpu outputs", "acr_shape")
    need(row["state"] == "Succeeded" and row["outputs"] in ([], ["@"]), "no_push_mismatch")
    need(m.number(row["cpu"], 256) == 2, "unexpected_task_profile")


def task(row, registered, now, approved):
    if row["id"] in approved:
        if row["state"]!="Succeeded":
            # Bill a failed no-push verification at its real duration.
            # It is never a successful verification or an image build.
            need(row["outputs"] in ([], ["@"]), "no_push_mismatch")
            return m.acr(row, registered, now)
        no_image(row)
        a, b = m.bounds(row, registered, now)
        return dict(name=row["id"].lower(), state=row["state"], cpu=m.D(2), gib=m.D(0),
                    seconds=m.seconds(a, b), rate=F(2)*F(m.TASK))
    return m.acr(row, registered, now)


def validate_survey(s, previous, first_registration):
    m.fields(s, "scope survey_utc target aci workflows acr registered resources", "survey_shape")
    need(s["scope"] == "dedicated ARM only", "foreign_scope")
    need(all(type(s[k]) is list for k in ("target", "aci", "workflows", "acr")), "invalid_collection")
    now, registered = m.moment(s["survey_utc"]), m.moment(s["registered"])
    need(m.FIRST <= registered <= now < m.DEADLINE and (previous is None or previous < now), "chronology")
    need(first_registration is None or first_registration == registered, "registry_changed")
    need(s["target"] == [], "aks_present_or_unsettled")
    need(s["acr"] and (previous is not None or s["aci"]), "missing_history")
    need(m.exact_int(s["resources"], 1) >= 1 + len(s["aci"]) + len(s["workflows"]), "resource_count")
    return now, registered


def workflows(survey, history, refusals):
    flows = survey["workflows"]
    for row in flows:
        m.fields(row, "name state", "workflow_shape")
        need(row["state"] == "Disabled" or (row["name"] == m.GUARD and row["state"] == "Enabled"),
             "workflow_active_or_unsettled")
    expected = {m.GUARD} | {"stop-" + n for n in history} | refusals
    need(m.unique(flows) == expected, "workflow_scope")
    return next(row["state"] for row in flows if row["name"] == m.GUARD)


def retirements(data, missing, history):
    m.fields(data, "schema entries", "retired_shape")
    need(data["schema"] == "trg.aci.retired/1" and type(data["entries"]) is list, "retired_schema")
    seen, archives, logs = set(), set(), {}
    for entry in data["entries"]:
        m.fields(entry, "name state archive_sha256 log_sha256 log_bytes copies_verified arm_absent verified_utc",
                 "retired_fields")
        name, archive, log = (entry[key] for key in ("name", "archive_sha256", "log_sha256"))
        need(name in missing and name not in seen, "retired_unmatched")
        need(entry["state"] == history[name]["state"] and entry["state"] in ("Succeeded", "Failed", "Stopped")
             and m.exact_int(entry["copies_verified"]) == 2 and entry["arm_absent"] is True, "retired_unverified")
        count = m.exact_int(entry["log_bytes"], 1)
        need(all(type(x) is str and re.fullmatch("[a-f0-9]{64}", x) and
                 x not in (m.digest(b""), "0"*64) for x in (archive, log)), "retired_digest")
        need(archive != log and archive not in archives and logs.get(log, count) == count, "retired_collision")
        before, after = missing[name]
        need(before <= m.moment(entry["verified_utc"]) <= after, "retired_chronology")
        seen.add(name)
        archives.add(archive)
        logs[log] = count
    need(seen == set(missing), "retired_incomplete")


def accounting(jobs, tasks, registered, now):
    # The interval cost of every unique execution is present exactly once.
    runs = list(jobs.values()) + list(tasks.values())
    elapsed = sum(x["seconds"] for x in runs)
    rated = int(sum(x["seconds"]*x["cpu"] for x in runs))
    compute = sum((x["seconds"]*x["rate"] for x in runs), F(0))
    per_second = F(m.REGISTRY)/86400
    resolution = per_second + sum((x["rate"] for x in runs), F(0))
    seconds = m.seconds(registered, now)
    future = m.seconds(now, m.DEADLINE)
    reserve = 100*F(m.GB30)
    accrued = compute + seconds*per_second
    remaining = future*per_second + reserve
    projected = accrued + remaining
    headroom = F(m.USD) - projected
    return dict(
        aci=m.details(list(jobs.values())), acr_tasks=m.details(list(tasks.values())),
        clock=dict(limit_seconds=m.LIMIT, deadline_utc=m.DEADLINE.strftime(m.UTC), wall_seconds_left=future,
                   elapsed_seconds=elapsed, elapsed_hours=m.hours(elapsed), rated_vcpu_seconds=rated,
                   rated_vcpu_hours=m.hours(rated), partial_seconds_left=m.LIMIT-elapsed,
                   resolution_scenario_seconds=elapsed+len(runs),
                   partial_seconds_left_after_resolution=m.LIMIT-elapsed-len(runs),
                   observed_limit_reached=elapsed >= m.LIMIT),
        usd=dict(ceiling=str(m.USD), observed_compute=m.money(compute), registry_elapsed_seconds=seconds,
                 registry_elapsed=m.money(seconds*per_second), registry_remaining=m.money(future*per_second),
                 private_30d_reserve=m.money(reserve), residual_scenario=m.money(remaining),
                 observed_subtotal=m.money(accrued), projected_subtotal=m.money(projected),
                 partial_margin=m.margin(headroom), rounding_scenario_extra=m.money(resolution),
                 partial_margin_after_rounding=m.margin(headroom-resolution),
                 observed_or_projected_limit_reached=projected >= m.USD),
        eur=dict(review_threshold="30", status="unknown_no_fx_or_actuals", converted_amount=None))


def reconcile(surveys, retired, stop, not_started=None, no_push=()):
    """Each input pair is (raw bytes, independently expected lowercase SHA-256)."""
    need(len(surveys) >= 2, "missing_snapshot")
    need(all(type(x) is str and re.fullmatch("[a-zA-Z0-9_-]{1,96}", x) for x in no_push)
         and len({x.lower() for x in no_push}) == len(no_push), "no_push_id")
    allowed = {"ddd", *no_push}
    before = registered = None
    old_jobs, old_tasks, jobs, tasks, missing = {}, {}, {}, {}, {}
    observations = []
    refusals = checked(not_started, "not_started_pin") if not_started is not None else None
    for raw, pin in surveys:
        s = checked((raw, pin), "survey_pin")
        now, registered = validate_survey(s, before, registered)
        proof = m.verified_stop(stop[0], stop[1], now)
        present = set()
        for row in s["aci"]:
            detail = m.aci(row, now, proof)
            k = detail["name"]
            need(k not in present, "duplicate_job")
            need(k not in missing, "returned_job")
            if k in jobs:
                need(old_jobs[k] == row and jobs[k] == detail, "changed_job")
            else:
                need(before is None or m.moment(row["start"]) >= before, "unobserved_job")
                old_jobs[k], jobs[k] = row, detail
            present.add(k)
        need(m.LOSS in jobs, "missing_loss_history")
        for k in jobs.keys() - present - missing.keys():
            missing[k] = before, now
        found = set()
        for row in s["acr"]:
            detail = task(row, registered, now, allowed)
            k = detail["name"]
            need(k not in found, "duplicate_task")
            if k in tasks:
                need(old_tasks[k] == row and tasks[k] == detail, "changed_task")
            else:
                need(before is None or m.moment(row["start"]) >= before, "unobserved_task")
                old_tasks[k], tasks[k] = row, detail
            found.add(k)
        need(found == tasks.keys(), "missing_task")
        extra = set()
        if refusals is not None:
            extra = {x["workflow"] for x in refusals["entries"] if m.moment(x["failure_utc"]) <= now}
        guard = workflows(s, jobs.keys(), extra)
        observations.append(dict(survey_sha256=pin, survey_utc=s["survey_utc"], aci_live_inventory=len(present),
                                 aci_cumulative=len(jobs), acr_cumulative=len(tasks), retired_cumulative=len(missing),
                                 resources=s["resources"], guard_state=guard))
        before = now
    if not_started is not None:
        need(m.not_started(*not_started, jobs.keys(), now) == extra, "not_started_scope")
    retirements(checked(retired, "retired_pin"), missing, jobs)
    observed = {x["id"] for x in old_tasks.values() if x["id"] in allowed}
    need(set(no_push) <= observed, "unused_no_push_id")
    report = accounting(jobs, tasks, registered, now)
    archived = [jobs[k] for k in sorted(missing)]
    report.update(schema=SCHEMA, estimate_only=True, financial_review_required=True, authorizes_aks=False,
                  scope="single_group_asserted_upstream", group_independently_proven=False,
                  asof_utc=observations[-1]["survey_utc"], snapshots=observations, retired_sha256=retired[1],
                  stop_test_sha256=stop[1], not_started_sha256=not_started[1] if not_started else None,
                  retired_subset_included=m.details(archived), retained_aci_count=len(jobs)-len(archived),
                  no_push_aliases=sorted(m.digest(x.lower().encode())[:24] for x in observed),
                  verified_loss_fallback=jobs[m.LOSS]["fallback"], stale_loss_process=jobs[m.LOSS]["stale"],
                  omitted=["aci_image_pull_and_other_overhead", "runs_not_observable_in_any_survey",
                           "other_preparations_and_future_compute", "logic_apps", "blob_operations",
                           "storage_beyond_reserve", "disks_network_and_monitoring", "taxes_discounts_and_fx"])
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("before")
    parser.add_argument("after")
    parser.add_argument("--before-sha256", required=True)
    parser.add_argument("--after-sha256", required=True)
    parser.add_argument("--intermediate", nargs=2, action="append", default=[])
    for key in ("retired", "stop-test", "not-started"):
        parser.add_argument("--" + key, required=key != "not-started")
        parser.add_argument("--" + key.replace("-test", "") + "-sha256", required=key != "not-started")
    parser.add_argument("--no-push", action="append", default=[])
    p = parser.parse_args()
    try:
        inputs = [(p.before, p.before_sha256), *p.intermediate, (p.after, p.after_sha256)]
        need(bool(p.not_started) == bool(p.not_started_sha256), "not_started_pair")
        report = reconcile([(m.read(path), pin) for path, pin in inputs],
                           (m.read(p.retired), p.retired_sha256), (m.read(p.stop_test), p.stop_sha256),
                           (m.read(p.not_started), p.not_started_sha256) if p.not_started else None, p.no_push)
    except Exception as exc:
        report = dict(schema=SCHEMA, estimate_only=True, financial_review_required=True, authorizes_aks=False,
                      refused=True, reason=str(exc) if isinstance(exc, m.Refusal) else "invalid_input")
    print(json.dumps(report, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False))
    return 1 if report.get("refused") else 0


if __name__ == "__main__":
    sys.exit(main())
