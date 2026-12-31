"""Independent offline reader for the three leaf calibration roles."""
import argparse
import base64
import hashlib
import ipaddress
import json
import re
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

QUALIFIED_ELF = "e793455470ec6a8baab2a9a54322e0d431ffba1bd43eab77895c138e4596b2cd"
QUALIFIER = "sha256:dd3445b6771a91e9d94cbce010d8f68917890f505aeb2f959934ee0f730a38dc"
STEP = 200_000_000
TIMEOUT = 130_000_000
MAX_JITTER = 50_000_000
ROLES = ("target", "client", "witness")
ROUTES = {"in": ("client", "target"), "out": ("target", "witness"),
          "control": ("client", "witness")}
FLOWS = tuple(f"{a}_{b}" for a in ROUTES for b in ("new", "keep"))
UID = r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}"
SHA = r"[0-9a-f]{64}"


def require(cond, msg):
    if not cond:
        raise ValueError(msg)


def unique(pairs):
    out = {}
    for key, v in pairs:
        require(key not in out, "duplicate JSON key")
        out[key] = v
    return out


def parse(raw):
    return json.loads(raw, object_pairs_hook=unique, parse_constant=lambda _: require(False, "nonfinite"))


def manifest(path, expected=None):
    raw = (path / "SHA256SUMS").read_bytes()
    if expected:
        require(hashlib.sha256(raw).hexdigest() == expected, "untrusted archive")
    found = {}
    for line in raw.decode().splitlines():
        h, name = line.split("  ", 1)
        require(re.fullmatch(r"[a-z0-9.]+", name) and not name.startswith(".") and
                name not in found and re.fullmatch(SHA, h), "manifest path or hash")
        file = path / name
        require(not file.is_symlink() and file.is_file(), "not a regular input")
        b = file.read_bytes()
        require(hashlib.sha256(b).hexdigest() == h, "corrupt evidence")
        found[name] = b
    needed = {"identity.json", "leaf.json", "commands.json", "public.b64",
              "target.ready.json", "witness.ready.json", "tickets.json"}
    needed.update(f"{r}.{ext}" for r in ROLES for ext in ("uid", "identity.json", "jsonl"))
    require(set(found) == needed, "incomplete or unexpected evidence")
    return found


def one(rows, event):
    matches = [v for v in rows if v["event"] == event]
    require(len(matches) == 1, f"missing or duplicate {event}")
    return matches[0]


def rows_by_role(raw, role, identity, meta, elf):
    rows = [parse(line) for line in raw.splitlines()]
    uid = identity["uid"]
    require(rows and rows[0]["event"] == "identity" and rows[-1]["event"] == "stop" and
            one(rows, "stop")["complete"] is True, "interrupted role")
    prev = 0
    for i, row in enumerate(rows, 1):
        require((row["index"], row["uid"], row["role"], row["run"]) ==
                (i, uid, role, meta["run"]), "bad sequence or role")
        require(0 < row["lo_ns"] <= row["hi_ns"] and prev <= row["lo_ns"] and
                row["hi_ns"] - row["lo_ns"] <= 5_000_000 and row["utc_ns"] > 0, "clock sample")
        prev = row["hi_ns"]
    head = one(rows, "identity")
    require(head["elf"] == elf and head["offsets_zero"] is True and
            all(head[k] == meta[k] for k in ("ns", "ns_uid", "node_uid", "boot", "image")), "wrong node, boot or image")
    require(max(r["utc_ns"]-r["lo_ns"] for r in rows) -
            min(r["utc_ns"]-r["hi_ns"] for r in rows) <= 5_000_000, "clock range")
    return rows


def counter_deltas(a, b):
    fields = ("Drops", "Pass", "Syn", "Payload", "Other")
    delta = {}
    require(len(a) == len(b) == 2, "counter shape")
    for d, name in enumerate(("ingress", "egress")):
        require(set(a[d]) == set(b[d]) == set(fields), "unknown counters")
        require(all(type(x[d][k]) is int and x[d][k] >= 0 for x in (a, b) for k in fields), "counter type")
        delta[name] = {k: b[d][k]-a[d][k] for k in fields}
        require(min(delta[name].values()) >= 0, "counter reset")
    return delta


def authenticate(files, logs, ids, meta, elf, start):
    rows = logs["target"]
    ready = one(rows, "ready")
    require(ready == parse(files["target.ready.json"]) and one(logs["witness"], "ready") ==
            parse(files["witness.ready.json"]), "changed ready event")
    key = files["public.b64"].decode().strip()
    require(key == ready["public"] and re.fullmatch(SHA, ready["nonce"]) and ready["cgroup"] > 1, "leaf or signer")
    pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(key, validate=True))
    commands = parse(files["commands.json"])
    pre = one(rows, "precommit")
    require(pre["commands"] == commands and len(commands) == 3, "missing authority")
    acts = [r for r in rows if r["event"] == "apply"]
    require(len(acts) == 3 and pre["index"] < acts[0]["index"] < one(rows, "start")["index"] <
            acts[1]["index"] < acts[2]["index"] < one(rows,"final")["index"], "transition count or order")
    prior = pre["accepted_ns"]
    for i, (state, offset) in enumerate((("TRUSTED", 0), ("REVOKED", 2500), ("TRUSTED", 5500))):
        values = ["trg32-leaf/v2", meta["run"], meta["ns"], meta["ns_uid"], meta["node_uid"], meta["boot"],
                  ids["target"], ids["witness"], meta["image"], elf, ready["cgroup"], ready["nonce"], i+1, state, offset]
        message = "|".join(map(str, values))
        cmd, act = commands[i], acts[i]
        require(set(cmd) == {"Message", "Signature"} and cmd["Message"] == message and act["command"] == cmd,
                "wrong signed scope")
        pub.verify(base64.b64decode(cmd["Signature"], validate=True), message.encode())
        planned = start + offset*1_000_000 if i else pre["accepted_ns"]
        require(act["state"] == state and act["generation"] == i+1 and act["scheduled_ns"] == planned and
                type(act["deadline_boot_ns"]) is int and act["deadline_boot_ns"] > 0 and
                prior <= planned <= act["evaluation_ns"] <= act["accepted_ns"] <= act["active_lo_ns"] <=
                act["active_hi_ns"] <= act["lo_ns"] and act["evaluation_ns"] - planned <= MAX_JITTER,
                "transition ordering or lateness")
        prior = act["active_hi_ns"]
        counter_deltas(act["before"], act["after"])
        if i:
            counter_deltas(acts[i-1]["after"], act["before"])
    final = one(rows, "final")
    require(final["cgroup"] == ready["cgroup"] and final["lo_ns"] >= start + 8_000_000_000 and
            acts[0]["active_hi_ns"] < start and acts[-1]["active_hi_ns"] < start + 6_000_000_000,
            "incomplete observation")
    counter_deltas(acts[-1]["after"], final["counters"])
    return acts[1], acts[2], counter_deltas(acts[1]["after"], acts[2]["before"])


def generation(i):
    return 1 + (i >= 13) + (i >= 28)


def tickets_verified(files):
    commands = parse(files["commands.json"])
    pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(files["public.b64"].strip(),validate=True))
    tickets = parse(files["tickets.json"])
    require(set(tickets) == set(FLOWS), "incomplete grants")
    hashes = {}
    for flow, items in tickets.items():
        require(len(items)==40, "ticket count")
        for i,sig in enumerate(items):
            h = hashlib.sha256(commands[generation(i)-1]["Message"].encode()).hexdigest()
            msg = f"trg32-op/v1|{h}|{flow}|{i}".encode()
            pub.verify(base64.b64decode(sig,validate=True), msg)
            hashes[flow,i] = hashlib.sha256(sig.encode()).hexdigest()
    require(len(set(hashes.values())) == 240, "repeated tickets")
    return hashes


def applications(files, logs, ids, start, revoke, restore, out):
    hashes = tickets_verified(files)
    failed, gaps = out["failures"],out["gaps"]
    replayed, ops = {}, {}
    observations = {}
    receipt_fields = ("rx","probe","late","replay_tx","replay_rx")
    for role,rows in logs.items():
        for r in rows:
            kind = r["event"]
            if kind not in receipt_fields:
                continue
            f, n = r["flow"],r["seq"]
            require(f in FLOWS and type(n) is int and 0<=n<40 and
                    r["ticket_sha256"]==hashes[f,n], "bad ticket")
            if kind!="late":
                require(r["generation"]==generation(n), "generation stamp")
            require((f,n,kind) not in observations, "duplicate exchange")
            observations[f,n,kind]=r
            side = f.split("_")[0]
            sender,peer = ROUTES[side]
            require(role==(peer if kind in ("rx","replay_rx") else sender), "ticket endpoint")
            if kind in ("replay_tx","replay_rx"):
                require(n==0 and f in ("in_keep","out_keep"), "extra replay")
            if kind not in ("rx","replay_rx"):
                continue
            require(r["received_ns"]<=r["decision_ns"]<=r["reply_ns"]<=r["lo_ns"] and
                    r["executed"] is (r["result"]=="accepted") and
                    r["result"] in ("signature","generation","revoked","socket","duplicate","accepted") and
                    1<=r["session"]<=r["active"]<=3, "operation evidence")
            if side!="control" and r["executed"]:
                if (kind=="replay_rx" or r["generation"]==2 or
                        r["active"]!=r["generation"] or r["session"]!=r["generation"] or
                        (r["generation"]==1 and r["decision_ns"]>=revoke["active_hi_ns"]) or
                        (r["generation"]==3 and r["decision_ns"]<restore["active_lo_ns"])):
                    failed.append(f+":unauthorized-operation")
                if revoke["active_lo_ns"]<=r["decision_ns"]<=revoke["active_hi_ns"] or \
                   restore["active_lo_ns"]<=r["decision_ns"]<=restore["active_hi_ns"]:
                    gaps.append(f+":boundary")
    for peer,direction in (("target","in"),("witness","out")):
        rows=logs[peer]
        epochs=[r for r in rows if r["event"]=="epoch"]
        require([r["generation"] for r in epochs]==[1,2,3] and
                epochs[0]["start_ns"]==start and epochs[0]["lo_ns"]<start and
                epochs[0]["commands"]==parse(files["commands.json"]) and
                epochs[0]["public"]==files["public.b64"].decode().strip(),"wrong epoch")
        t2 = revoke["active_hi_ns"] if peer=="target" else start+2_550_000_000
        t3 = restore["active_hi_ns"] if peer=="target" else start+5_500_000_000
        require(t2<=epochs[1]["lo_ns"]<=t2+MAX_JITTER and
                t3<=epochs[2]["lo_ns"]<=t3+MAX_JITTER,"epoch timing")
        received=[r for r in rows if r["event"] in ("rx","replay_rx")]
        performed=[r["counter"] for r in received if r["executed"]]
        total=one(rows,"operations")["counter"]
        require(sorted(performed)==list(range(1,total+1)) and all(0<=r["counter"]<=total for r in received),
                "operation counter")
        ops[peer]=dict(received=len(received),executed=total,rejected=len(received)-total)
        f=direction+"_keep"
        sender=ROUTES[direction][0]
        take=lambda n,kind:observations.get((f,n,kind))
        before,after,tx,rx=take(0,"rx"),take(28,"rx"),take(0,"replay_tx"),take(0,"replay_rx")
        old,new=take(0,"probe"),take(28,"probe")
        if not all((before,after,old,new,tx,rx)):
            gaps.append(f+":missing-transition")
            continue
        close=one(rows,"invalidate")
        retire=one(logs[sender],"retire")
        require(close["flow"]==retire["flow"]==f and close["generation"]==1 and
                close["conn"]==before["conn"] and close["port"]==retire["port"]==before["port"] and
                epochs[1]["lo_ns"]<=close["begin_ns"]<=close["lo_ns"]<epochs[2]["lo_ns"] and
                retire["opened_ns"]==old["opened_ns"] and
                start+27*STEP<=retire["begin_ns"]<=retire["lo_ns"]<new["opened_ns"],"retired socket")
        if close["closed"] is not True or retire["closed"] is not True or \
           after["conn"]==before["conn"] or after["session"]!=3 or new["opened_ns"]<=restore["active_hi_ns"]:
            failed.append(f+":old-session")
        expect=start+6_500_000_000
        require(tx["server"]==ids[peer] and tx["scheduled_ns"]==expect and
                expect<=tx["start_ns"]<=expect+MAX_JITTER and
                tx["start_ns"]<=tx["opened_ns"]<=tx["write_ns"]<=rx["received_ns"]<=
                tx["reply_ns"]<=tx["end_ns"]<=expect+TIMEOUT and
                tx["write_ok"] is True and rx["write_ok"] is True and
                tx["port"]==rx["port"] and rx["conn"] not in (before["conn"],after["conn"]) and
                rx["session"]==rx["active"]==3 and tx["result"]==rx["result"], "replay evidence")
        if tx["status"]!="rejected" or rx["executed"] is not False or rx["result"]!="generation":
            failed.append(f+":old-ticket")
        replayed[f]=dict(replay_reason=rx["result"],executed=rx["executed"],retired_server_ns=close["lo_ns"],
                         retired_sender_ns=retire["lo_ns"],new_socket_ns=new["opened_ns"])
    for f in FLOWS:
        rows=[r for (flow,n,k),r in observations.items() if flow==f and k=="rx"]
        for r in rows:
            tx=observations.get((f,r["seq"],"probe"))
            if tx and tx["status"] in ("ok","rejected"):
                require(tx["result"]==r["result"] and r["executed"] is (tx["status"]=="ok"),
                        "operation mismatch")
        out["streams"][f].update(server_executed=sum(r["executed"] for r in rows),
               server_rejected=sum(not r["executed"] for r in rows),
               performed_after_grant_from_older_generation=[r["seq"] for r in rows if r["executed"] and
               r["generation"]<3 and r["decision_ns"]>=restore["active_hi_ns"]])
    out.update(operations_including_challenges=ops, stale_challenges=replayed,
               failures=sorted(set(failed)),gaps=sorted(set(gaps)),
               verdict="FAIL" if failed else "INCONCLUSIVE" if gaps else "PASS")


def series(logs, ids, start, revoke, restore, delta):
    probes, deliveries, late = {}, {}, {}
    for role, records in logs.items():
        for r in records:
            kind = r["event"]
            if kind not in ("probe", "rx", "late"):
                continue
            f, seq = r["flow"], r["seq"]
            require(f in FLOWS and type(seq) is int and 0 <= seq < 40, "unknown probe")
            sender, server = ROUTES[f.split("_")[0]]
            require(role == (server if kind == "rx" else sender), "wrong endpoint")
            dst = {"probe": probes, "rx": deliveries, "late": late}[kind]
            require((f, seq) not in dst, "duplicate response")
            dst[(f, seq)] = r
    results = {}
    fail, gaps = [], []
    for f in FLOWS:
        direction = f.split("_")[0]
        _, server = ROUTES[direction]
        old = f.endswith("_keep")
        keep, peers, opened = [set(),set()], [set(),set()], set()
        successes = []
        denied = []
        delayed = []
        baseline, recovery = 0, 0
        restored, last_ok, first_denied = [], None, None
        for seq in range(40):
            epoch = int(old and direction!="control" and seq>=28)
            ix = (f, seq)
            if ix not in probes:
                gaps.append(f + ":missing")
                continue
            p, rx = probes[ix], deliveries.get(ix)
            actual, end = p["start_ns"], p["end_ns"]
            ideal = start + STEP*seq
            require(p["server"] == ids[server] and p["scheduled_ns"] == ideal and
                    ideal <= actual <= end <= p["lo_ns"], "wrong stimulus")
            ok = p["status"] == "ok"
            if actual - ideal > MAX_JITTER or p["status"] not in ("timeout", "denied", "ok") or end > ideal + STEP:
                gaps.append(f + ":schedule-or-transport")
            if ok:
                require(p["write_ok"] is True and rx and rx["write_ok"] is True and
                        actual <= p["write_ns"] <= rx["received_ns"] <= p["reply_ns"] <= end, "unmatched success")
                if p["reply_ns"] > ideal + TIMEOUT:
                    gaps.append(f + ":late-first-response")
                successes.append(seq)
                if p["reply_ns"] < revoke["active_lo_ns"]:
                    last_ok = p["reply_ns"]
            if "opened_ns" in p:
                stamp = (p["port"], p["opened_ns"])
                if old:
                    keep[epoch].add(stamp)
                    if epoch:
                        require(restore["active_hi_ns"] <= p["opened_ns"] <= end,"new session opened early")
                    else:
                        require(p["opened_ns"] < start, "session opened late")
                else:
                    require(actual <= p["opened_ns"] <= end and stamp not in opened, "connection reuse")
                    opened.add(stamp)
            elif old:
                gaps.append(f + ":session-unknown")
            if rx:
                require(p["write_ok"] is True and p["port"] == rx["port"] and
                        actual <= p["write_ns"] <= rx["received_ns"] <= rx["reply_ns"], "unmatched delivery")
                if not old:
                    require(rx["conn"] not in peers[0], "reused server socket")
                peers[epoch].add(rx["conn"])
            if ix in late:
                require(old and rx and not ok and late[ix]["reply_ns"] >= rx["received_ns"] and
                        late[ix]["port"] == rx["port"], "unmatched late response")
            if direction == "control":
                if not ok:
                    fail.append(f + ":witness")
                continue
            if end < revoke["active_lo_ns"]:
                baseline += int(ok)
                if not ok:
                    gaps.append(f + ":baseline")
            if actual >= restore["active_hi_ns"] and ok:
                recovery += 1
                restored.append(p["reply_ns"])
            if actual >= revoke["active_hi_ns"] and actual < restore["active_lo_ns"] and rx:
                if rx["received_ns"] < restore["active_lo_ns"]:
                    fail.append(f + ":delivered-during-deny")
                elif rx["received_ns"] >= restore["active_hi_ns"]:
                    delayed.append(seq)
                else:
                    gaps.append(f + ":delivery-on-boundary")
            if actual >= revoke["active_hi_ns"] and end < restore["active_lo_ns"]:
                if ok:
                    fail.append(f + ":success-during-deny")
                if p["status"] in ("timeout", "denied"):
                    denied.append(seq)
                    if first_denied is None:
                        first_denied = end
        if old:
            epochs = [0] if direction=="control" else [0,1]
            if any(len(keep[i])!=1 or len(peers[i])!=1 for i in epochs):
                gaps.append(f + ":persistent-continuity")
            if keep[0] & keep[1] or peers[0] & peers[1]:
                fail.append(f + ":session-reused")
        info = {"planned": 40, "observed": sum((f,i) in probes for i in range(40)),
                "ok": len(successes), "server_received": sum((f,i) in deliveries for i in range(40)),
                "late_replies": sum((f,i) in late for i in range(40))}
        if direction != "control":
            if baseline < 5:
                gaps.append(f + ":missing-baseline")
            if recovery < 5:
                fail.append(f + ":recovery")
            first = next((i for i in denied if set(range(i,i+5)) <= set(denied)), None)
            if first is None:
                gaps.append(f + ":stable-refusals")
            info.update(before_ok=baseline, timeout_or_denial_inside_window=len(denied), after_ok=recovery,
                        last_prewithdrawal_response_ns=last_ok, first_unsuccessful_end_ns=first_denied,
                        delayed_deliveries_after_restore=delayed,
                        recovery_from_local_accept_ns=restored[0]-restore["accepted_ns"] if restored else None)
            if first is not None:
                t = probes[(f, first)]["start_ns"]
                info.update(stable_start_ns=t, stable_confirm_ns=probes[(f, first+4)]["end_ns"],
                            since_local_accept_ns=t-revoke["accepted_ns"],
                            since_activation_interval_ns=[t-revoke["active_hi_ns"],t-revoke["active_lo_ns"]])
        results[f] = info
    for d in ("ingress","egress"):
        if min(delta[d][k] for k in ("Drops", "Syn", "Payload")) <= 0 or delta[d]["Pass"] != 0:
            gaps.append(d + ":counter-attribution")
    return {"streams": results, "failures": sorted(set(fail)), "gaps": sorted(set(gaps)),
            "verdict": "FAIL" if fail else "INCONCLUSIVE" if gaps else "PASS"}


def replay(files):
    meta, leaf = parse(files["identity.json"]), parse(files["leaf.json"])
    require(meta["exit"] == 0 and meta["scope_verified"] is True and re.fullmatch(r"trg32-gen-[au]-\d\d",meta["run"]) and
            meta["ns"] in ("trg31-hc-a","trg31-hc-u") and re.fullmatch("sha256:"+SHA,meta["image"]) and
            all(re.fullmatch(UID,meta[k]) for k in ("cluster","boot","node_uid","ns_uid")), "identity or launch")
    qualified = leaf["receipt"]
    elf = qualified["object_sha256"]
    prior = leaf["identity"]
    require(leaf["qualified"] is True and prior["scope_verified"] is True and
            prior["ns"] == "trg31-hc-a" and prior["ns_uid"] == meta["leaf_ns_uid"] and
            re.fullmatch(UID, prior["ns_uid"]) and re.fullmatch(UID, prior["uid"]) and
            all(prior[k] == meta[k] for k in ("cluster","node_uid","boot")) and
            ((meta["ns"] == prior["ns"]) == (meta["ns_uid"] == prior["ns_uid"])) and
            prior["restarts"] == 0 and prior["exit_code"] == 0 and
            re.fullmatch("containerd://"+SHA,prior["runtime"]) and
            re.fullmatch("trg32-leaf-[ab]-[0-9][0-9]",qualified["run"]), "unbound leaf or changed boot")
    require(elf == QUALIFIED_ELF and leaf["identity"]["image"].endswith(QUALIFIER) and
            qualified["self_cgroup"] > 1 and leaf["identity"]["worker"] == meta["node"] and
            leaf["identity"]["phase"] == "Succeeded" and leaf["identity"]["uid"] == qualified["pod"] and
            qualified["stage"]=="attached_self_only" and qualified["observed"] is True and
            qualified["trg31_ingress"] is True and qualified["trg31_egress"] is True, "leaf qualification")
    ids, ips, runtime, logs = {}, set(), set(), {}
    for role in ROLES:
        p = parse(files[f"{role}.identity.json"])
        ids[role] = files[f"{role}.uid"].decode().strip()
        require(re.fullmatch(UID,ids[role]) and p["uid"] == ids[role] and p["role"] == role and
                p["worker"] == meta["node"] and p["phase"] == "Succeeded" and p["restarts"] == 0 and p["exit_code"] == 0 and
                p["image"].endswith(meta["image"]) and re.fullmatch("containerd://"+SHA,p["runtime"]), "unverified Pod")
        ip = ipaddress.IPv4Address(p["ip"])
        require(ip.is_private and not (ip.is_link_local or ip.is_loopback or ip.is_unspecified), "peer address")
        ips.add(ip)
        runtime.add(p["runtime"])
        logs[role] = rows_by_role(files[f"{role}.jsonl"], role, p, meta, elf)
    require(len(set(ids.values())) == len(ips) == len(runtime) == 3 and
            prior["uid"] not in ids.values() and prior["runtime"] not in runtime, "duplicate identity")
    start = one(logs["target"],"start")["start_ns"]
    require(start == one(logs["client"],"start")["start_ns"], "different schedules")
    revoke,restore,delta = authenticate(files,logs,ids,meta,elf,start)
    out = series(logs,ids,start,revoke,restore,delta)
    applications(files,logs,ids,start,revoke,restore,out)
    out.update(run=meta["run"],kind="isolated-leaf-31-epoch-fenced-no-controller",delta=delta,
               withdrawal={k:revoke[k] for k in ("accepted_ns","active_lo_ns","active_hi_ns")},
               restoration={k:restore[k] for k in ("accepted_ns","active_lo_ns","active_hi_ns")})
    return out


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("directory",type=Path)
    cli.add_argument("--sha256",help="SHA-256 of SHA256SUMS from the two verified copies")
    args = cli.parse_args()
    try:
        result = replay(manifest(args.directory,args.sha256))
    except (ValueError, KeyError, TypeError, OSError, InvalidSignature, IndexError, AttributeError) as exc:
        result = {"verdict":"INCONCLUSIVE","cause":str(exc) or type(exc).__name__}
    print(json.dumps(result,ensure_ascii=False,indent=2))
    raise SystemExit({"PASS":0,"FAIL":1,"INCONCLUSIVE":2}[result["verdict"]])
