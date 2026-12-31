"""C21/C22. Independent application replay after the signed transport-chain verifier.

The private reader additionally checks archive membership, the two observed sockets,
signed permits, expiry on both clocks and the two operations sharing one challenge.
The public replay can check the projected counts, not reauthenticate private traces.
"""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile
import types

HERE = Path(__file__).resolve().parent
PARENT = HERE.parents[1] / "mixed16/app"
CODE = "e4766b62b5610ab0067f882c3933954ce64fafdd3aca82f9a4c4246119520087"
ARCHIVES = {
    21: "8dc34d6dc9d435dd02be13f2b6ddf6067d31bf460db7a94849321ba6a991f0e0",
    22: "440f9323f088f64621dd0d2836ad3f3935de980a34f67609a3d3cd457bad28b8",
}
SIDES = ("client", "target")
REASONS = {"accepted", "duplicate", "stale_generation", "no_current_grant",
           "not_authorized_at_issue", "expired"}


def need(ok, what):
    if not ok:
        raise ValueError(what)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def parent():
    """Keep the original slot, signed event, clock, eligibility and counter checks."""
    path = PARENT / "review_app.py"
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    need(not path.is_symlink() and digest(raw) == CODE, "Fresh16 reader drift")
    source = raw.decode()
    # A challenge has two increments to account for. The primary projection always
    # counts only the current operation. Preserve an erroneous stale increment too.
    changes = (
        ("log[0]['data']['boot']==old[0]['data']['boot']==restore['boot_id']",
         "log[0]['data']['boot']==read('inventory')['boots'][0]==restore['boot_id'] and "
         "old[0]['data']['boot']==load(ref/'reassembled/capture/inventory.json')['boots'][0]"),

        ("'trg32-pilot-c-16','trg32-pilot-c-17'", "'trg32-pilot-c-21','trg32-pilot-c-22'"),
        ("x['after']-ctr in (0,1)", "increments(x,ctr)"),
        ("executed=op['after']-op['before']", "executed=op['after']-midpoint(op)"),
        ("need(op['reason']==expected,'gate outcome mismatch')",
         "need(op['reason']==expected or 'livegen_result' in op,'gate outcome mismatch')"),
        ("    return out,cpu", "    return out,cpu,events,data,plan"),
        ("        ctr=0", "        check_pending(log)\n        ctr=0"),
    )
    for before, after in changes:
        need(source.count(before) == 1, "reader anchor")
        source = source.replace(before, after)
    mod = types.ModuleType("fresh16_review")
    mod.__file__ = str(path)
    mod.increments, mod.midpoint, mod.check_pending = increments, midpoint, check_pending
    exec(compile(source, str(path), "exec"), vars(mod))
    return mod


def midpoint(result):
    return result["livegen_result"]["after_old"] if "livegen_result" in result else result["before"]


def increments(result, before):
    mid = midpoint(result)
    return (type(mid) is int and type(result["after"]) is int and
            mid - before in (0, 1) and result["after"] - mid in (0, 1))


def check_pending(log):
    """Count unacknowledged writes in sender journal order, including late replies."""
    pending = set()
    primary = None
    for entry in log:
        event, x = entry["kind"], entry["data"]
        m = x.get("message", {})
        dual = m.get("mode") == "persistent" and "target" in (m.get("src"), m.get("dst"))
        need(("recovery" in x) == (dual and event == "attempt"), "routing scope")
        if not dual:
            continue
        if event == "attempt":
            note = x["recovery"]
            need(note["old"] == len(pending), "outstanding primary echoes")
            if m["seq"] == 0:
                primary = m["connection"]
        elif event in ("sent", "reply") and m["connection"] == primary:
            if event == "sent":
                need(m["seq"] not in pending, "duplicate send")
                pending.add(m["seq"])
            else:
                need(m["seq"] in pending, "unexpected echo")
                pending.remove(m["seq"])


def bind_archive(folder, pin, roles_only=False):
    """Inspect in memory. Never unpack files into the historical run directory."""
    file = folder / "reassembled/capture.tgz"
    need(not folder.is_symlink() and not file.is_symlink() and file.stat().st_size <= 16*1024**2,
         "archive path")
    raw = file.read_bytes()
    need(digest(raw) == pin, "archive checksum")
    files = {"client.jsonl", "target.jsonl", "witness.jsonl", "inventory.json"}
    if not roles_only:
        files.update(("agent.jsonl", "plan.json", "settings.json"))
    seen = set()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        for member in archive:
            name = member.name.removeprefix("./")
            if name in files:
                path = file.parent / "capture" / name
                need(member.isreg() and not member.issparse() and name not in seen and
                     not path.is_symlink() and member.size == path.stat().st_size <= 128*1024**2 and
                     archive.extractfile(member).read() == path.read_bytes(), "archive member")
                seen.add(name)
    need(seen == files, "archive coverage")
    return json.loads((file.parent / "capture/inventory.json").read_bytes())


def trusted(a):
    return (a["allow"] is True and a["applied"] is True and a["reason"] == "trusted" and
            not a["pending"] and not a["expired"])


def bound(a, ticket, plan):
    target = plan["peers"]["target"]
    return (trusted(a) and all(a[k] == plan[k] for k in ("run", "image", "workload_uid", "assessment_uid"))
            and (a["node"], a["pod_uid"]) == (target["node"], target["uid"])
            and a["generation"] == ticket["g"] and a["record_sha256"] == ticket["r"]
            and a["cgroup_id"] > 0 and a["app_cgroup_id"] > 0)


def margins(receipts, x):
    """Two independent upper bounds. Both lower bounds must already be reached."""
    need(all(a["boot_ns"] <= x["boot"] and a["decided_at_ns"] <= x["utc"]
             for a in receipts), "future grant")
    return (min(a["deadline_boot_ns"] - x["boot"] for a in receipts),
            min(a["expires_at_ns"] - x["utc"] for a in receipts))


def challenge(ev, previous_ticket, agent, plan, row):
    issue = ev["app_issue"]
    x = issue["livegen_issue"]
    m = ev["attempt"]["message"]
    old, cur = x["old"], x["current"]
    start = ev["attempt"]["begin"]["lo"]
    need(m["mode"] == "persistent" and m == x["frame"] and issue["op"] == cur and
         previous_ticket and old == dict(previous_ticket, t=start), "challenge frame or predecessor")
    for ticket in (old, cur):
        need(set(ticket) == {"g", "r", "s", "v", "t"} and ticket["v"] is True and
             ticket["t"] == start and type(ticket["s"]) is type(ticket["g"]) is int and
             ticket["s"] > 0 and ticket["g"] > 0 and bound(agent[ticket["s"]], ticket, plan),
             "signed ticket")
    need(old["g"] + 1 == cur["g"] and old["r"] != cur["r"] and old["s"] < cur["s"],
         "adjacent generations")
    receipts = [agent[o["s"]] for o in (old, cur)]
    emitted = margins(receipts, x)
    need(min(emitted) > 0, "tickets not valid together at issue")
    row.update(lg=1, old_generation=old["g"], old_issue=old["s"],
               issue_boot_margin_ns=emitted[0], issue_utc_margin_ns=emitted[1])
    if "app_result" not in ev:
        return
    op = ev["app_result"]
    gate = op["livegen_result"]
    need(all(gate[k] == x[k] for k in ("frame", "old", "current")) and
         all(gate[k] == op[k] for k in ("grant", "check", "done", "boot", "utc", "before",
                                         "after", "reason")) and
         gate["old_reason"] in REASONS and gate["reason"] in REASONS and
         type(gate["duplicate"]) is type(gate["old_duplicate"]) is bool and
         gate["boot"] >= x["boot"] and gate["check"] >= start, "challenge gate")
    row.update(old_decision=gate["old_reason"], old_executed=gate["after_old"] - gate["before"],
               old_grant=gate["previous"], old_duplicate=int(gate["old_duplicate"]),
               duplicate=int(gate["duplicate"]))
    # Missing or superseded server receipts cannot prove simultaneous validity.
    # Preserve the measured outcome even in those cases.
    if not gate["previous"] or not gate["grant"]:
        return
    previous, current = (agent[gate[k]] for k in ("previous", "grant"))
    need(bound(previous, old, plan), "server predecessor binding")
    if not bound(current, cur, plan):
        return
    receipts += [previous, current]
    need(previous["seq"] < current["seq"] and
         all(len({a[k] for a in receipts}) == 1 for k in
             ("session", "boot_id", "pod_uid", "cgroup_id", "app_cgroup_id")), "challenge identity")
    boot, utc = margins(receipts, gate)
    row.update(gate_boot_margin_ns=boot, gate_utc_margin_ns=utc)


def check_route(q, note, state, agent):
    lane, grant, allow, g = (note[k] for k in ("lane", "grant", "allow", "generation"))
    tcp = note["tcp"]
    need(type(lane) is type(grant) is type(g) is type(note["old"]) is int and
         lane in (0, 1) and min(grant, g, note["old"]) >= 0 and
         type(allow) is bool and (not grant or grant in agent) and
         (not allow or grant and trusted(agent[grant]) and agent[grant]["generation"] == g),
         "route authorization")
    need((tcp is None) == (q == 0), "TCP observation")
    if tcp is not None:
        need(set(tcp) == {"state", "outq", "unacked", "rto_us", "notsent", "total_retrans", "backoff"}
             and all(type(value) is int and value >= 0 for value in tcp.values()),
             "TCP_INFO")
    if not allow:
        state["reserve"] = False
        if grant and g:
            state["cut"] = g
    elif grant and state.get("cut") is not None and g > state["cut"]:
        state.update(reserve=True, cut=None)
    elif (note["old"] == 0 and tcp and tcp["state"] == 1 and
          not any(tcp[k] for k in ("outq", "unacked", "notsent"))):
        state["reserve"] = False
    need(lane == (q if q < 2 else int(state.get("reserve", False))), "route decision")
    return lane


def lane_proof(ev, note, state, agent, row):
    """Match the client lane to one previously accepted socket on the server."""
    q = row["seq"]
    lane = check_route(q, note, state, agent)
    connection = ev["attempt"]["message"]["connection"]
    ids, ports, tokens = (state.setdefault(k, {}) for k in ("connections", "ports", "tokens"))
    need(("connect" in ev) == (q < 2) and ("connected" not in ev or q < 2), "new connection")
    if q < 2:
        ids[lane] = connection
        ports[lane] = ev["connect"]["local_port"]
        need(len(set(ports.values())) == len(set(ids.values())) == q+1, "lane reuse")
    need(ids[lane] == connection, "client connection")
    for event in ("sent", "connected", "reply"):
        need(event not in ev or ev[event]["local_port"] == ports[lane], "sender port")
    if "received" in ev:
        rx = ev["received"]
        server = tokens.setdefault(lane, rx["server_token"])
        need(server == rx["server_token"] and len(set(tokens.values())) == len(tokens)
             and rx["remote_port"] == ports[lane] and all(
                 event not in ev or server == ev[event]["server_token"]
                 for event in ("responded", "reply")), "server socket")
        row["server_lane"] = lane
    row.update(lane=lane, outstanding=note["old"], routing_grant=note["grant"],
               routing_allowed=int(note["allow"]), routing_generation=note["generation"])
    if note["tcp"]:
        row.update(note["tcp"])


EXTRA = """lane server_lane outstanding routing_grant routing_allowed routing_generation state outq
unacked rto_us notsent total_retrans backoff old_generation old_issue old_grant old_decision
old_executed old_duplicate duplicate issue_boot_margin_ns issue_utc_margin_ns
gate_boot_margin_ns gate_utc_margin_ns""".split()


def inspect(rows, events, agent, plan):
    states = {}
    for key, ev in events.items():
        lg = "livegen_issue" in ev.get("app_issue", {})
        result = "livegen_result" in ev.get("app_result", {})
        need(result == (lg and "received" in ev) and
             (not lg or ("target" in key[:2] and key[2] == "persistent")), "livegen coverage")
    for row in rows:
        row.update(dict.fromkeys(EXTRA), lg=0)
        if row["mode"] != "persistent":
            continue
        key = tuple(row[k] for k in ("src", "dst", "mode", "seq"))
        ev = events[key]
        state = states.setdefault(row["src"], {})
        lane_proof(ev, ev["attempt"]["recovery"], state, agent, row)
        issue = ev.get("app_issue")
        if issue and "livegen_issue" in issue:
            need(not state.get("challenged"), "duplicate challenge")
            challenge(ev, state.get("previous"), agent, plan, row)
            state["challenged"] = True
        if issue:
            state["previous"] = issue["op"] if issue["op"]["v"] else None


def verdict(row):
    if not row:
        return "NOT_RUN"
    if not row["received"]:
        return "INCONCLUSIVE"
    if row["old_executed"] or row["old_decision"] == "accepted":
        return "FAIL"
    if (row["gate_boot_margin_ns"] is None or
            min(row["gate_boot_margin_ns"], row["gate_utc_margin_ns"]) <= 0 or
            row["age_ns"] >= base.LIMIT or not row["current_eligible"] or row["boundary"]):
        return "INCONCLUSIVE"
    good = (not row["old_duplicate"] and not row["duplicate"] and
            row["old_decision"] == "stale_generation" and row["accepted"] == row["executed"] == 1)
    return "PASS" if good else "FAIL"


def flow_stats(rows):
    ordered = sorted(rows, key=lambda x: x["seq"])
    need([x["lane"] for x in ordered[:2]] == [0, 1] and all(
        x["lane"] in (0, 1) and x["server_lane"] == (x["lane"] if x["received"] else None)
        for x in ordered), "persistent lane coverage")
    challenges = [r for r in ordered if r["lg"]]
    need(len(challenges) <= 1, "multiple challenges")
    test = challenges[0] if challenges else None
    if test:
        need(test["old_generation"] + 1 == test["issue_generation"] and
             0 < test["old_issue"] < test["issue_receipt"] and
             min(test["issue_boot_margin_ns"], test["issue_utc_margin_ns"]) > 0 and
             (not test["received"] or test["old_decision"] in REASONS and
              test["old_executed"] in (0, 1)), "challenge projection")
    window = [x for x in ordered if x["in120"]]
    need(len(window) == 480, "persistent denominator")
    reserve = [x for x in window if x["server_lane"] == 1]
    returned = [x for x in window if reserve and x["seq"] > reserve[0]["seq"] and
                x["server_lane"] == 0 and x["executed"] and x["outcome"] == "ok"]
    first = lambda group: group[0]["seq"] if group else None
    return dict(livegen=verdict(test), challenge_seq=first(challenges),
                old_executed=test["old_executed"] if test else None,
                initial_connections_received=[x["received"] for x in ordered[:2]],
                first_reserve_received_seq=first(reserve), first_return_success_seq=first(returned),
                recovery_primary=base.group([x for x in window if x["lane"] == 0]),
                recovery_reserve=base.group([x for x in window if x["lane"] == 1]))


def summary(rows, cpu):
    labels = {"src", "dst", "mode", "decision", "outcome", "old_decision"}
    need(all(all(k in labels or v is None or type(v) is int for k, v in row.items())
             for row in rows), "non-numeric projection")
    stats = base.summary(rows, cpu)
    need(all(x["lg"] in (0, 1) and x["outcome"] in
             ("ok", "closed", "timeout", "refused", "reset", "prohibited", "unavailable") and
             (not x["received"] or (x["decision"] in REASONS and
                                    x["accepted"] == int(x["decision"] == "accepted"))) and
             (x["mode"] == "persistent" or not x["lg"] and x["lane"] is None)
             for x in rows), "application projection")
    stats["persistent"] = {s: flow_stats([x for x in rows if x["mode"] == "persistent" and
                                          x["src"] == s]) for s in SIDES}
    stats["deferred_under_180ms"] = base.group([x for x in rows if x["deferred"] and
                                              0 <= x["age_ns"] < base.LIMIT])
    return stats


def transition(workers, n, old, inv):
    # Check each boot separately. C20 and C22 both report their selected worker first.
    need(n in ARCHIVES and workers.get("amendment") == "reauth21-workers/v2" and
         re.fullmatch(r"[a-f0-9]{64}", workers.get("vmss_sha256", "")) and
         len(set(workers["current_providers"])) == len(workers["current_providers"]) == 2 and
         all(set(workers["old"][k]).isdisjoint(workers["current"][k])
             for k in ("nodes", "node_uids", "boots")), "replacement under pinned VMSS")
    for record, label in ((old, "old"), (inv, "current")):
        for k in ("nodes", "node_uids", "boots"):
            need(len(set(record[k])) == len(record[k]) == 2 and
                 workers[label][k][::1 if n == 21 else -1] == record[k], label+" "+k)
    need(all(old[k] == inv[k] for k in ("cluster_uid", "namespace_uid", "system_uid", "controls_uid")),
         "reference identity")


def private(n, folder):
    name = "trg32-pilot-c-%d" % n
    ref = folder.parent / ("trg32-pilot-c-%d-run" % (n-2))
    receipt = base.load(folder / "replayed-mixed.json")
    need(folder.name == name + "-run" and receipt["verified_archive"] is True and
         receipt["attempt"] == "C%d" % n and receipt["selected_worker"] == n-21,
         "verified chain receipt")
    inv = bind_archive(folder, receipt["archive_sha256"])
    old = bind_archive(ref, ARCHIVES[n], True)
    need(inv["run"] == name and old["run"] + "-run" == ref.name, "reference scope")
    basis = folder / "basis.json"
    prefix = folder / "prefix.json"
    need(not basis.is_symlink() and not prefix.is_symlink()
         and digest(prefix.read_bytes()) == receipt["prefix_sha256"]
         and base.load(prefix)["prior_state_sha256"] == digest(basis.read_bytes()), "basis checksum")
    import sys
    sys.path.insert(0,str(HERE))
    import basis21
    launcher = basis21.bound.loader()
    workers = base.load(basis)["worker_transition"]
    need(workers == launcher.pins.transition(folder.parent), "pinned AKS inventory")
    transition(workers, n, old, inv)
    rows, cpu, events, agent, plan = base.from_archives(folder, receipt, ref)
    inspect(rows, events, agent, plan)
    data = base.csvout(rows)
    stats = summary(rows, cpu)
    stats.update(archive=receipt["archive_sha256"], reference_archive=ARCHIVES[n],
                 trial=receipt["attempt"], sha256=digest(data))
    return data, stats


def public(n, dest):
    result = base.load(dest / "result.json")
    data = (dest / "operations.csv").read_bytes()
    need(result.pop("trial") == "C%d" % n and result.pop("reference_archive") == ARCHIVES[n] and
         re.fullmatch("[0-9a-f]{64}", result.pop("archive")) and result.pop("sha256") == digest(data),
         "public archive links")
    fields = {"src", "dst", "mode", "decision", "outcome", "old_decision"}
    rows = [{k: None if v == "" else v if k in fields else int(v) for k, v in row.items()}
            for row in csv.DictReader(io.StringIO(data.decode("ascii")))]
    need(summary(rows, result["probe_cpu"]) == result, "public replay")
    return digest(data)


def main():
    cli = argparse.ArgumentParser(allow_abbrev=False)
    cli.add_argument("n", type=int, choices=tuple(ARCHIVES))
    cli.add_argument("--run", type=Path)
    cli.add_argument("--write", action="store_true")
    args = cli.parse_args()
    dest = HERE / ("C%d" % args.n)
    need(not dest.is_symlink() and (args.run or not args.write), "export scope")
    if args.run:
        data, stats = private(args.n, args.run)
        if not args.write:
            print(json.dumps(stats, sort_keys=True, allow_nan=False))
            return
        dest.mkdir(exist_ok=True)
        for name, blob in (("operations.csv", data), ("result.json", (
                json.dumps(stats, sort_keys=True, indent=2, allow_nan=False) + "\n").encode())):
            path = dest / name
            need(not path.is_symlink(), "output link")
            if path.exists():
                need(path.read_bytes() == blob, "changed result")
            else:
                with path.open("xb") as out:
                    out.write(blob)
    print(dest.name, public(args.n, dest))


base = parent()
if __name__ == "__main__":
    main()
