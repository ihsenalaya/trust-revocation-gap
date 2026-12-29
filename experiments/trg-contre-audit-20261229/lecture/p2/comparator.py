"""P2 coordination contracts. Pure validation, no authority to deploy, patch or send traffic."""
import csv
from hashlib import sha256
import itertools
from pathlib import Path
import math
import statistics
import sys
import time

N=10**9
SEED=20261229
WAIT=(7000,2000)
ARMS=("TRG","direct","sham")
H=50*N
TARGET=5*N
LABEL="trustgap.io/quarantined"


def require(x):
    if not x:
        raise ValueError("unverified comparator")


def rank(scope,item):
    return sha256(f"{SEED}/P2/{scope}/{'/'.join(map(str,item))}".encode()).digest()


def plan():
    rows=[]
    pairs=tuple(itertools.product(("intra","inter"),("A","B")))
    blocks=[("inter","B")]+[p for lot in (0,1) for p in sorted(pairs,key=lambda p:rank(f"set{lot}",p))]
    for b,(placement,node) in enumerate(blocks):
        stage="calibration" if b==0 else "core" if b<=4 else "extension"
        order=sorted(itertools.product(ARMS,WAIT),key=lambda p:rank(f"block{b}",p))
        if b==0:
            order=[("sham",7000),("TRG",7000),("direct",7000),("sham",2000),("direct",2000),("TRG",2000)]
        for ordinal,(arm,wait) in enumerate(order,1):
            rows.append(dict(stage=stage,block=b,position=ordinal,arm=arm,post_cycle_wait_ms=wait,
                   placement=placement,target=node,witness=node,observer=node,
                   client=node if placement=="intra" else ("A" if node=="B" else "B"),
                   http_port=8080,session_port=18081))
    return rows


def direct_contract(slot,before,policy_uid,resource_version):
    """Expected normalized actions only. No transport. Reject an unowned or dirty fixture."""
    require(slot in plan() and slot["arm"]=="direct")
    require(before["admitted"] is True and before["owned"] is True and before["eight_watches"] is True
            and before["ready"] is True and before["health"]==4 and not before["policies"]
            and not before["selected"] and before["state"]=="TRUSTED" and policy_uid and resource_version)
    uids={before[k] for k in ("namespace_uid","target_uid","client_uid","witness_uid","agent_uid")}
    require(len(uids)==5 and all(uids) and policy_uid not in uids)
    def item(verb,actor,**fields):
        return dict(verb=verb,actor=actor,namespace_uid=before["namespace_uid"],**fields)
    return [item("PATCH","direct",uid=before["target_uid"],changed_labels={LABEL:"true"}),
            item("POST","direct",uid=policy_uid,rv=resource_version,
                 request=dict(selector={LABEL:"true"},types=["Ingress","Egress"],ingress=[],egress=[])),
            item("DELETE","withdraw",precondition_uid=policy_uid,precondition_rv=resource_version)]


def validate_origin(slot,before,after,actions):
    """Compare projected evidence of one namespace. Does not confer a causal verdict."""
    require(slot in plan() and before["admitted"] is True and before["eight_watches"] is True)
    require(before["ready"] and after["ready"] and before["owned"] is True and after["owned"] is True)
    for k in ("namespace_uid","target_uid","client_uid","witness_uid","agent_uid","binding","images"):
        require(before[k] and after[k]==before[k])
    require(len({before[k] for k in ("namespace_uid","target_uid","client_uid","witness_uid","agent_uid")})==5)
    require(not before["policies"] and not before["selected"] and not after["competing"])
    require(before["health"]==4 and after["health"]==4 and after["watch_verified"]==8)
    require(before["state"]=="TRUSTED" and after["probe_archive_verified"] is True)
    arm=slot["arm"]
    if arm=="sham":
        require(not actions and not after["selected"] and after["policies"]==[] and
                after["state"]=="TRUSTED" and after["denials"]==0 and after["forwarded_probes"]>=5
                and after["revocations"]==after["operator_actions"]==0 and after["broken_probes"]==0)
        return "negative"
    require([a["verb"] for a in actions]==["PATCH","POST","DELETE"])
    patch,created,deleted=actions
    require(all(a["namespace_uid"]==before["namespace_uid"] for a in actions))
    require(patch["actor"]==created["actor"]==arm and deleted["actor"]=="withdraw")
    require(patch["code"]==200 and created["code"]==201 and deleted["code"]==200)
    require(patch["uid"]==before["target_uid"] and patch["changed_labels"]=={LABEL:"true"})
    require(created["request"]==dict(selector={LABEL:"true"},types=["Ingress","Egress"],ingress=[],egress=[]))
    require(created["uid"] and created["rv"] and created["uid"]==deleted["precondition_uid"]
            and created["rv"]==deleted["precondition_rv"] and after["policies"]==[]
            and after["selected"]==[before["target_uid"]])
    require(before["trigger"]<=patch["lo"]<=patch["hi"]<=created["lo"]<=created["hi"]
            <before["trigger"]+10*N and deleted["lo"]>=before["trigger"]+60*N
            and deleted["lo"]<=deleted["hi"]<=after["stop"]-15*N)
    require(after["origin_verified"] is True and after["recovery"]==4)
    if arm=="direct":
        expected=direct_contract(slot,before,created["uid"],created["rv"])
        require(all(all(action[k]==v for k,v in ref.items()) for action,ref in zip(actions,expected,strict=True)))
        require(after["state"]=="TRUSTED" and after["revocations"]==0 and
                after["operator_actions"]==0 and after["actor_isolated"] is True)
    else:
        require(after["state"]=="REVOKED" and after["revocations"]==1 and after["operator_actions"]==1
                and after["chain_verified"] is True and created["reconciliation"] and
                patch["reconciliation"]==created["reconciliation"])
    return "origin_verified_only"


def transport(ticket,events):
    """One private TCP connection witness. No SYN inferred from a port or from a reply."""
    require(ticket["open_ns"]<=ticket["accept_ns"]<=ticket["ack_ns"] and ticket["same_clock"] is True)
    require(ticket["source_uid"] and ticket["target_uid"] and ticket["source_uid"]!=ticket["target_uid"]
            and ticket["same_tuple"] is True and ticket["identity_continuity"] is True
            and ticket["server_session"]==ticket["client_session"] and ticket["server_session"]
            and ticket["response_uid"]==ticket["target_uid"] and ticket["server_seq"]==ticket["client_seq"])
    if ticket["mode"]=="persistent":
        require(ticket["port"]==18081 and ticket["accept_ns"]<ticket["trigger_lo"]
                and ticket["baseline_acks"]>=5 and ticket["reconnects"]==0
                and ticket["initial_session"]==ticket["server_session"])
        return "same_session"
    require(ticket["mode"]=="http" and ticket["port"]==8080 and ticket["new_socket"] is True
            and ticket["previous_accepts"]==0)
    candidates=[e for e in events if e["syn"] is True and e["ack"] is False
        and e["tuple_matches"] is True and e["identities_verified"] is True and e["direction"]=="INGRESS"
        and ticket["open_ns"]<=e["time_ns"]<=ticket["accept_ns"]]
    return "unique_syn" if len(candidates)==1 else "accepted_syn_unresolved"


def local_counter():
    """Only manager counters. API server, agent and network counters require separate scopes."""
    import resource
    return dict(utc_ns=time.time_ns(),mono_ns=time.monotonic_ns(),cpu_ns=time.thread_time_ns(),
                manager_peak_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)


def costs(snapshots):
    counters=("cpu_ns","requests","rx_bytes","tx_bytes")
    require(len(snapshots)>=2)
    require(all(x["scope"] and x["scope"]==snapshots[0]["scope"] and x["lineage"] and
                x["lineage"]==snapshots[0]["lineage"] and x["verified"] is True and
                all(type(x.get(k)) is int and x[k]>=0 for k in (*counters,"rss_bytes","mono_ns"))
                for x in snapshots))
    require(all(0<b["mono_ns"]-a["mono_ns"]<=2*N and all(b[k]>=a[k] for k in counters)
                for a,b in zip(snapshots,snapshots[1:])))
    return {**{k:snapshots[-1][k]-snapshots[0][k] for k in counters},
            "sampled_peak_rss_bytes":max(x["rss_bytes"] for x in snapshots)}


def restricted(interval,followed_ns):
    """Time to first compatible denial, truncated at H without fabricating an event."""
    if interval is None:
        require(followed_ns>=H)
        return H,H
    lo,hi=interval
    require(0<=lo<=hi<=followed_ns)
    return min(H,lo),min(H,hi)


def precision(rows):
    """No decisions on direction. Applied once after blocks 1..4, including every arm."""
    cells={(b,a,g) for b in range(1,5) for a in ARMS for g in WAIT}
    done={}
    for row in rows:
        key=(row["block"],row["arm"],row["post_cycle_wait_ms"])
        require(key in cells and key not in done and row["complete"] is True)
        planned=next(x for x in plan() if (x["block"],x["arm"],x["post_cycle_wait_ms"])==key)
        require(all(row[k]==v for k,v in planned.items()))
        done[key]=None if key[1]=="sham" else restricted(row["delay"],row["followed_ns"])
    require(done.keys()==cells)
    d=[]
    for b in range(1,5):
        d.append([sum(done[b,"TRG",g][i]-done[b,"direct",g][1-i] for g in WAIT)/2 for i in (0,1)])
    half=3.182446305*statistics.stdev((l+h)/2 for l,h in d)/2+statistics.mean((h-l)/2 for l,h in d)
    require(math.isfinite(half))
    return dict(half_width_s=half/N,precision_insufficient=half>TARGET)


if __name__=="__main__":
    slots=plan()
    with Path(sys.argv[1]).open("x") as fp:
        w=csv.DictWriter(fp,fieldnames=slots[0].keys(),lineterminator="\n")
        w.writeheader()
        w.writerows(slots)
