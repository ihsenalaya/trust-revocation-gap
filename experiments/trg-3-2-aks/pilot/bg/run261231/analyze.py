"""Relecture hors cluster d'un pilote. Seuils repris du PROTOCOL.md TRG-3.1-bg.1.

usage: analyze.py EVIDENCE_DIR            -> JSON des mesures et verdicts sur stdout
Tous les délais sont comptés depuis la borne basse de l'écriture du retrait
(anchor_commit du contrôleur) sur l'horloge CLOCK_MONOTONIC du nœud A, qui
porte Blue, le contrôleur, les sondes et le générateur.
"""
import datetime
import gzip
import json
import re
import sys
from pathlib import Path

S = 1_000_000_000
PASS, FAIL, INC, NOT = "PASS", "FAIL", "INCONCLUSIVE", "NOT_RUN"


def text(d, name):
    p = d / name
    if p.exists():
        return p.read_text(errors="replace")
    z = d / (name + ".gz")
    return gzip.decompress(z.read_bytes()).decode(errors="replace") if z.exists() else ""


def lines(d, name):
    out = []
    for line in text(d, name).splitlines():
        if line.startswith("{"):
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return out


def ms(a, b):
    return None if a is None or b is None else round((a - b) / 1e6, 1)


def stable(rows, after):
    """Début du premier refus continu : 5 refus, au moins 1 s, écarts <= 500 ms."""
    run = []
    for r in (r for r in rows if r["lo"] >= after):
        if r["ok"] or (run and r["lo"] - run[-1]["lo"] > S // 2):
            run = []
        if not r["ok"]:
            run.append(r)
            if len(run) >= 5 and run[-1]["lo"] - run[0]["lo"] >= S:
                return run[0]["lo"]
    return None


def path_report(rows, t0, active):
    rows = sorted(rows, key=lambda r: r["lo"])
    before = [r for r in rows if r["hi"] < t0]
    after = [r for r in rows if r["lo"] >= t0]
    ok_after = [r for r in after if r["ok"]]
    return {"before": len(before), "before_ok": sum(r["ok"] for r in before),
            "after": len(after), "after_ok": len(ok_after),
            "last_success_ms": ms(max((r["hi"] for r in ok_after), default=None), t0),
            "stable_refusal_ms": ms(stable(rows, t0), t0),
            "success_sent_after_activation": None if active is None else sum(r["ok"] and r["lo"] > active for r in rows)}


def egress_rows(d, boot_minus_mono):
    rows = []
    for line in text(d, "blue-egress.txt").splitlines():
        m = re.fullmatch(r"egress-(pod|svc) (\d+) ([\d.]+) ([\d.]+) (\d+) (\d{3})", line.strip())
        if m:
            lo, hi = (int(float(m[i]) * S) - boot_minus_mono for i in (3, 4))
            rows.append({"path": "blue-egress-" + m[1], "lo": lo, "hi": hi, "ok": m[6] == "200"})
    return rows


def server_side(d, utc_minus_mono, selective, full):
    """Ce que Blue a réellement reçu après l'activation, d'après son propre journal.

    Le webhook journalise chaque requête de sonde reçue (corps vide), nginx chaque requête HTTPS.
    Ce contrôle départage un accès réel d'une réponse ancienne lue en retard par une sonde persistante.
    """
    webhook, app = [], []
    for line in text(d, "blue-access.log").splitlines():
        m = re.match(r"E(\d\d)(\d\d) (\d\d):(\d\d):(\d\d)\.(\d{6})\s+\d+ server\.go", line)
        if m:
            month, day, hour, minute, second, micro = map(int, m.groups())
            # Le journal klog ne donne pas l'année : elle vient de l'instant d'activation.
            base = datetime.datetime.fromtimestamp((utc_minus_mono + (selective or 0)) / S, datetime.timezone.utc)
            year = base.year + (1 if month < base.month else -1 if month > base.month else 0) * (month in (1, 12))
            at = datetime.datetime(year, month, day, hour, minute, second, micro, datetime.timezone.utc)
            webhook.append(int(at.timestamp() * 1000000) * 1000 - utc_minus_mono)
        m = re.match(r"(\d{10}\.\d{3}) [A-Z]\d+ \d{3} ", line)
        if m:
            app.append(int(float(m[1]) * S) - utc_minus_mono)
    return {"webhook_received_after_selective": None if selective is None or not webhook
            else sum(t > selective for t in webhook),
            "app_received_after_full": None if full is None or not app else sum(t > full for t in app)}


def access(d, name, utc_minus_mono):
    out = []
    for line in text(d, name).splitlines():
        m = re.match(r"(\d{10}\.\d{3}) (M\d{4}|W\d{3}|L000) (\d{3}) ", line)
        if m:
            out.append((int(float(m[1]) * S) - utc_minus_mono, m[2], int(m[3])))
    return out


def traffic(d, t0, full, switch):
    rows = lines(d, "generator.jsonl")
    due = {r["data"]["id"]: r["data"] for r in rows if r["kind"] == "dispatch"}
    res = {r["data"]["id"]: r["data"] for r in rows if r["kind"] == "result"}
    group = lambda p: [i for i in due if i.startswith(p)]
    good = lambda i: i in res and res[i]["cause"] is None and res[i]["status"] == 200
    bad = sorted((i for i in due if not good(i)), key=lambda i: due[i]["due_ns"])
    ends = sorted(res[i]["end_ns"] for i in group("M") if good(i))
    beats = sorted(r["hi"] for r in rows if r["kind"] == "beat")
    out = {
        "main": {"planned": len(group("M")), "ok": sum(map(good, group("M")))},
        "witness_direct_backend": {"planned": len(group("W")), "ok": sum(map(good, group("W")))},
        "long_stream": {"ok": good("L000"), "beats": len(beats),
                        "max_pause_ms": ms(max((b - a for a, b in zip(beats, beats[1:])), default=None), 0),
                        "first_beat_ms": ms(beats[0] if beats else None, t0),
                        "last_beat_ms": ms(beats[-1] if beats else None, t0)},
        "late_dispatch_over_50ms": sum(res[i]["wire_ns"] - due[i]["due_ns"] > S // 20
                                       for i in res if res[i].get("wire_ns")),
        "max_gap_between_successes_ms": ms(max((b - a for a, b in zip(ends, ends[1:])), default=None), 0),
        "pools": {p: sum(1 for i in group("M") if good(i) and res[i]["pool"] == p) for p in ("blue", "green")},
        "failures": len(bad),
        "failure_causes": {}, "first_failure_ms": ms(due[bad[0]]["due_ns"], t0) if bad else None,
        "failures_before_isolation": sum(1 for i in bad if full is None or due[i]["due_ns"] < full),
        "failures_before_t0": sum(1 for i in bad if i != "L000" and due[i]["due_ns"] < t0 - S // 4),
    }
    for i in bad:
        key = "%s/%s" % (res.get(i, {}).get("stage"), res.get(i, {}).get("cause"))
        out["failure_causes"][key] = out["failure_causes"].get(key, 0) + 1
    if switch is not None:
        green = sorted((res[i] for i in group("M") if good(i) and res[i]["pool"] == "green"), key=lambda r: r["end_ns"])
        out["first_green_response_ms"] = ms(green[0]["end_ns"] if green else None, t0)
        out["first_green_after_command_ms"] = ms(green[0]["end_ns"] if green else None, switch)
        out["blue_pool_dispatched_after_switch"] = sum(
            1 for i in group("M") if good(i) and res[i]["pool"] == "blue" and due[i]["due_ns"] > switch)
    return out


def analyze(d):
    d = Path(d)
    runner = lines(d, "runner.jsonl")
    pilot = next(r["pilot"] for r in runner if r["event"] == "start")
    out = {"pilot": pilot, "run": next(r["run"] for r in runner if r["event"] == "start"),
           "incidents": [r for r in runner if r["event"] in ("incident", "abort", "renewal_error", "collect_failed")]}
    commits = [r for r in lines(d, "controller.log")
               if r.get("event") == "anchor_commit" and r.get("side") == "blue" and r.get("state") == "REVOKED"]
    if not commits:
        out["verdicts"] = {k: NOT for k in ("decision", "protection", "switch", "https", "isolation", "green", "removal")}
        return out
    first = commits[0]
    t0 = first["before"]["MonoLo"]
    utc_minus_mono = first["before"]["UTC"] - first["before"]["MonoLo"]
    out["t0"] = {"ack": first["ack"], "isolation_mode": first["isolation"],
                 "write_bracket_ms": ms(first["after"]["MonoHi"], t0)}
    agent = lines(d, "agent-a.jsonl")
    cut = [e for e in agent if e.get("reason") == "withdrawal" and e.get("updated") and e.get("pod_uid")]
    sel = next((e for e in cut if e["phase"] == "selective"), None)
    iso = next((e for e in cut if e["phase"] == "isolated"), None)
    if iso is None:
        iso = next((e for e in agent if e.get("phase") == "isolated" and e.get("updated")), None)
    counts = agent[-1]["counts"] if agent else None
    first_drop = lambda i: ms(counts[i]["FirstNS"], t0) if counts and counts[i]["FirstNS"] else None
    out["agent"] = {
        "T1_selective_received_ms": ms(sel and sel.get("event_received_mono_ns"), t0),
        "T2_selective_active_ms": ms(sel and sel["active_hi_ns"], t0),
        "T3_first_webhook_drop_ms": first_drop(9),
        "T2_full_active_ms": ms(iso and iso["active_hi_ns"], t0),
        "first_drop_proxy_ingress_isolated_ms": first_drop(18),
        "first_drop_backend_egress_isolated_ms": first_drop(23),
        "drops_by_phase": {ph: sum(counts[i]["Drops"] for i in range(n * 8, n * 8 + 8))
                           for n, ph in enumerate(("initial", "selective", "isolated"))} if counts else None,
    }
    active_sel = sel and sel["active_hi_ns"]
    active_full = iso and iso["active_hi_ns"]
    boot_minus_mono = agent[-1]["boot_ns"] - agent[-1]["mono_ns"] if agent else 0
    probes = [r for r in lines(d, "sentinel.jsonl") + lines(d, "proxy-side.jsonl") if "path" in r]
    probes += egress_rows(d, boot_minus_mono)
    names = sorted({r["path"] for r in probes})
    paths = {}
    for n in names:
        rows = [r for r in probes if r["path"] == n]
        active = None if n.startswith("green") else active_sel if "webhook" in n else active_full
        paths[n] = path_report(rows, t0, active)
    out["paths"] = paths
    webhook = [paths[n] for n in names if n.startswith("blue-webhook")]
    app = [paths[n] for n in names if n.startswith(("blue-app", "blue-egress"))]
    green = [paths[n] for n in names if n.startswith("green")]

    command = next((r for r in lines(d, "proxy.log")
                    if r.get("kind") == "command" and r["data"].get("action") == "switch"), None)
    switch = command and command["data"]["at_ns"]
    out["switch_command_ms"] = ms(switch, t0)
    out["traffic"] = traffic(d, t0, active_full, switch)
    # Les sondes de mesure envoient l'identifiant W001 : elles sont comptées à part du trafic de charge.
    logged = access(d, "blue-access.log", utc_minus_mono)
    blue = [row for row in logged if row[1][0] in "ML"]
    out["residual_blue_access_log"] = {
        "probe_requests_after_t0": sum(t > t0 and i[0] == "W" for t, i, _ in logged),
        "completed_after_t0": sum(t > t0 for t, _, _ in blue),
        "completed_after_switch_command": None if switch is None else sum(t > switch for t, _, _ in blue),
        "completed_after_full_activation": None if active_full is None else sum(t > active_full for t, _, _ in blue),
        "last_completed_ms": ms(max((t for t, _, _ in blue), default=None), t0)}
    out["server_side"] = server_side(d, utc_minus_mono, active_sel, active_full)
    # Repli fermé : isolement provoqué par la perte de surveillance et non par la décision.
    out["agent"]["watch_fallback_ms"] = next((ms(e["active_hi_ns"], t0) for e in agent
                                              if e.get("reason") == "watch_unavailable" and e.get("updated")
                                              and e.get("active_hi_ns", 0) >= t0), None)
    # Coupures avant tout retrait : Blue encore de confiance, mais l'agent passe en refus.
    served = cuts = False
    count = 0
    for e in agent:
        if e.get("mono_ns", 0) >= t0:
            break
        if e.get("allow"):
            served, cuts = True, False
        elif served and not cuts:
            cuts, count = True, count + 1
    out["agent"]["cuts_while_trusted"] = count
    # Agent corrigé (fix1) seulement : relectures pendant un renouvellement, et budgets épuisés.
    for field in ("decision_rereads", "decision_rereads_exhausted"):
        if any(field in e for e in agent):
            out["agent"][field] = max(e.get(field, 0) for e in agent)
    drops = text(d, "cilium-drops.txt")
    out["cilium_policy_drop_lines"] = drops.count("Policy denied")
    check = next((r for r in runner if r["event"] == "removal_check"), None)
    late = next((r for r in runner if r["event"] == "removed"), None)
    watch = next((r for r in runner if r["event"] == "removal_watch"), None)
    final = next((r for r in runner if r["event"] == "final_blue"), None)
    if watch:
        present, gone = watch["present_ms"], watch["gone_ms"]
    else:  # essais antérieurs : un contrôle ponctuel vers 31 s
        present = check["after_ms"] if check and check["blue_pods"] else None
        gone = (late and late["after_ms"]) if present is not None else check and check["after_ms"]
    # Le pilote compte depuis sa demande ; le protocole compte depuis l'écriture acquittée (T0).
    asked_t0 = next((r["node_mono"] for r in runner if r["event"] == "t0_request"), None)
    lag = round(ms(t0, asked_t0)) if asked_t0 else 0
    present, gone = [None if v is None else v - lag for v in (present, gone)]
    removal = {"last_seen_present_ms": present, "first_seen_gone_ms": gone,
               "blue_pods_at_end": final and final["blue_pods"]}
    out["removal"] = removal

    def refusal(group, activation, limit):
        if not group or activation is None:
            return INC
        if any(p["success_sent_after_activation"] for p in group):
            return FAIL
        if any(not p["before"] or p["before_ok"] < p["before"] for p in group):
            return INC
        if any(p["stable_refusal_ms"] is None for p in group):
            return INC
        return PASS if max(p["stable_refusal_ms"] for p in group) <= limit else FAIL

    v = {"decision": PASS if first["ack"] and first["isolation"] == "drain" else FAIL,
         "protection": refusal(webhook, active_sel, 3000),
         "isolation": refusal(webhook + app, active_full, 15000)}
    out["protection_ms"] = max((p["stable_refusal_ms"] for p in webhook if p["stable_refusal_ms"] is not None), default=None)
    out["isolation_ms"] = (max(p["stable_refusal_ms"] for p in app)
                           if app and all(p["stable_refusal_ms"] is not None for p in app) else None)
    out["secondary_goal_protection_1s"] = out["protection_ms"] is not None and out["protection_ms"] <= 1000
    out["drain_within_12s"] = out["agent"]["T2_full_active_ms"] is not None and out["agent"]["T2_full_active_ms"] <= 12000
    # Le protocole attend avant de demander l'isolement total : ce délai-ci exclut cette attente.
    asked = next((r["node_mono"] for r in runner if r["event"] == "full_request"), None)
    out["isolation_after_full_request_ms"] = (None if asked is None or out["isolation_ms"] is None
                                              else round(out["isolation_ms"] - ms(asked, t0), 1))
    t = out["traffic"]
    if pilot == "switch":
        v["switch"] = (NOT if switch is None else
                       PASS if t["first_green_response_ms"] is not None and out["switch_command_ms"] <= 8000
                       and t["blue_pool_dispatched_after_switch"] == 0 else FAIL)
        v["https"] = PASS if (t["failures"] == 0 and t["main"]["planned"] == 440 and t["witness_direct_backend"]["planned"] == 110
                              and t["long_stream"]["beats"] == 49 and t["long_stream"]["max_pause_ms"] <= 1000
                              and t["max_gap_between_successes_ms"] <= 1000 and not t["late_dispatch_over_50ms"]) else FAIL
    else:
        # Sans bascule, le routage reste sur Blue : les refus après isolement sont attendus.
        v["switch"] = NOT
        v["https"] = PASS if t["failures_before_isolation"] == 0 and t["long_stream"]["ok"] else FAIL
    v["green"] = INC if not green else PASS if all(p["after"] and p["after_ok"] == p["after"] for p in green) else FAIL
    present, gone = removal["last_seen_present_ms"], removal["first_seen_gone_ms"]
    v["removal"] = (PASS if gone is not None and gone <= 30000 and removal["blue_pods_at_end"] == 0 else
                    FAIL if (present is not None and present >= 30000) or removal["blue_pods_at_end"] else INC)
    v["ebpf_attribution"] = INC  # l'agent ne publie que des compteurs, aucune preuve paquet par paquet
    out["verdicts"] = v
    return out


if __name__ == "__main__":
    print(json.dumps(analyze(sys.argv[1]), indent=1, sort_keys=True))
