"""Adaptateur passif de journaux privés ou résultats locaux vers le format textfile."""
import argparse
import collections
import csv
import json
import math
from pathlib import Path
import re

LOCAL = "loopback-relays-no-kubernetes"
NS = 10**9
MODES = ("blue","green","switch","fault")


def check(ok):
    if not ok:
        raise ValueError("incohérence de collecte")


def finite(x):
    return type(x) in (float,int) and math.isfinite(x) and x >= 0


def unique(pairs):
    result = dict(pairs)
    check(len(result)==len(pairs))
    return result


def decode(s):
    return json.loads(s, object_pairs_hook=unique, parse_constant=lambda _:check(False))


def rows(path):
    check(not path.is_symlink() and path.is_file())
    with path.open(encoding="utf-8") as f:
        for row in f:
            check(row.endswith("\n"))
            yield decode(row)


class Samples:
    def __init__(self):
        self.items = {}

    def add(self, suffix, value, **labels):
        check(finite(value))
        check(all(re.fullmatch("[a-zA-Z0-9_]+",v) for v in labels.values()))
        key = "trg31_bg_"+suffix
        if labels:
            key += "{"+",".join(k+'="'+v+'"' for k,v in sorted(labels.items()))+"}"
        check(key not in self.items)
        self.items[key] = value

    def text(self):
        check(self.items)
        return "".join(k+" "+str(v)+"\n" for k,v in sorted(self.items.items()))


def local(base):
    out = Samples()
    modes = set()
    for run in sorted(base.glob("local-*")):
        check(run.is_dir() and not run.is_symlink())
        result = run/"results"
        r = decode((result/"summary.json").read_bytes())
        q = decode((run/"quality.json").read_bytes())
        m = r["mode"]
        check(m in MODES and m not in modes and q["mode"]==m)
        modes.add(m)
        check(r["scope"]==q["scope"]==LOCAL and r["run"]==run.name and r["externally_matched"] is True)
        check(q["frozen_verdict"]==r["verdict"] and r["verdict"] in ("failed","passed","detected","inconclusive"))
        out.add("loop_verdict",1,mode=m,verdict=r["verdict"])
        out.add("loop_strict_ok",int(q["stricter_local_check"]=="conforme"),mode=m)
        out.add("loop_max_gap_seconds",r["max_gap_ns"]/NS,mode=m)
        out.add("loop_duration_seconds",r["duration_s"],mode=m)
        ids = set()
        groups = collections.defaultdict(list)
        with (result/"requests.csv").open(newline="",encoding="utf-8") as f:
            for x in csv.DictReader(f):
                check(x["id"] and x["id"] not in ids and x["ok"] in ("True","False"))
                ids.add(x["id"])
                if x["client"] in ("new","keep","witness"):
                    groups[x["client"]].append(x)
        groups["main"] = groups["new"]+groups["keep"]
        for tag in ("new","keep","main","witness"):
            all_rows = groups[tag]
            successful = [x for x in all_rows if x["ok"]=="True"]
            stats = r["stats"][tag]
            check(stats["count"]==len(all_rows) and stats["ok"]==len(successful))
            out.add("loop_requests",len(all_rows),mode=m,client=tag)
            out.add("loop_failures",len(all_rows)-len(successful),mode=m,client=tag)
            latencies = sorted(int(x["end_ns"])-int(x["due_ns"]) for x in successful)
            if latencies:
                check(latencies[0]>=0)
                for pct in (50,95,99,100):
                    value = latencies[math.ceil(pct*len(latencies)/100)-1]
                    key = "max" if pct==100 else "p"+str(pct)
                    check(abs(stats["scheduled"][key+"_ms"]-value/1e6)<1e-6)
                    out.add("loop_latency_seconds",value/NS,mode=m,client=tag,stat=key)
        with (result/"costs.csv").open(newline="",encoding="utf-8") as f:
            roles = set()
            for row in csv.DictReader(f):
                role = row["role"]
                check(role in ("blue","green","stable","backend","generator","bench") and role not in roles)
                roles.add(role)
                out.add("loop_cpu_seconds",int(row["cpu_ns"])/NS,mode=m,process=role)
                out.add("loop_peak_rss_bytes",int(row["rss_high_kib"])*1024,mode=m,process=role)
            check(len(roles)==6)
    check(modes)
    return out.text()


def bracket(row):
    x,y = row["before"],row["after"]
    check(0 < x["MonoLo"] <= x["MonoHi"] <= y["MonoLo"] <= y["MonoHi"])
    check(0 < x["UTC"] <= y["UTC"])
    return (y["MonoHi"]-x["MonoLo"])/NS


def cluster(base):
    # Input is private and already sealed upstream. No dynamic identifiers
    # are emitted. Never derive T4 from drops or infer an application verdict.
    out = Samples()
    commits,admissions = collections.Counter(),collections.Counter()
    links,observed = {},collections.defaultdict(dict)
    run = arm = None
    for row in rows(base/"controller.jsonl"):
        if run is None:
            run,arm = row["run"],row["backend"]
        check(run and arm in ("R","E") and row["run"]==run and row["backend"]==arm)
        side = row["side"]
        check(row["event"]=="anchor_commit" and side in ("blue","green") and type(row["ack"]) is bool)
        duration = bracket(row)
        commits[side,"ack" if row["ack"] else "failed"]+=1
        if side!="blue" or not row["ack"] or row["state"]!="REVOKED":
            continue
        key = (row["anchor_uid"],row["anchor_rv"],row["generation"])
        check(all(key) and key not in links and row["isolation"] in ("drain","full"))
        links[key] = (row,duration)
    check(run)
    for (side,result),v in commits.items():
        out.add("file_commits",v,side=side,result=result,arm=arm)
    requests = set()
    for row in rows(base/"guard.jsonl"):
        check(row["event"]=="admission" and row["run"]==run and row["backend"]==arm)
        check(row["uid"] and row["uid"] not in requests and type(row["allowed"]) is bool)
        requests.add(row["uid"])
        bracket(row)
        admissions["allowed" if row["allowed"] else "denied"]+=1
    for result,n in admissions.items():
        out.add("file_admissions",n,result=result,arm=arm)
    pods,sessions = {},set()
    for source in sorted(base.glob("agent-*.jsonl")):
        prior = session = None
        for seq,row in enumerate(rows(source),1):
            check(row["role"]=="blue" and row["backend"]==arm and row["observation_only"] is (arm=="R"))
            if not session:
                session = row["session"]
                check(session and session not in sessions)
                sessions.add(session)
            check(session==row["session"] and row["seq"]==seq)
            check(not prior or (row["boot_id"],row["node"])==(prior["boot_id"],prior["node"]))
            check(not prior or prior["mono_hi_ns"]<row["mono_lo_ns"])
            prior = row
            pod = row["pod_uid"]
            check(pod and pods.setdefault(pod,session)==session)
            if row["reason"]!="withdrawal" or row.get("transition_bound") is not True:
                continue
            key = (row["anchor_uid"],row["anchor_rv"],row["generation"])
            check(key in links and row["updated"] is True and row["applied"] is True)
            check(all(row[k]==links[key][0][k] and row[k] for k in ("assessment_uid","workload_uid","image")))
            t1,lo,hi = row["event_received_mono_ns"],row["active_lo_ns"],row["active_hi_ns"]
            check(0<t1==row["received_mono_ns"]<=lo<=hi<=row["mono_hi_ns"] and pod not in observed[key])
            observed[key][pod]=((lo-t1)/NS,(hi-t1)/NS)
    check(pods)
    out.add("file_blue_pods",len(pods),arm=arm)
    for phase in ("drain","full"):
        matches = [k for k,(event,_) in links.items() if event["isolation"]==phase]
        if not matches:
            continue
        check(len(matches)==1)
        key = matches[0]
        out.add("file_commit_width_seconds",links[key][1],arm=arm,action=phase)
        out.add("file_matching_pods",len(observed[key]),arm=arm,action=phase)
        if set(observed[key])==set(pods):
            for i,limit in enumerate(("lo","hi")):
                out.add("file_agent_delay_seconds",max(t[i] for t in observed[key].values()),
                        arm=arm,action=phase,bound=limit)
    return out.text()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scope",choices=["local","cluster"])
    parser.add_argument("input",type=Path)
    parser.add_argument("output",type=Path)
    args = parser.parse_args()
    try:
        content = (local if args.scope=="local" else cluster)(args.input)
        with args.output.open("x",encoding="ascii") as f:
            f.write(content)
    except (OSError,ValueError,TypeError,KeyError,IndexError,OverflowError):
        parser.exit(2,"Aucun export validé. Vérifier le périmètre, les champs, les séquences et la destination.\n")


if __name__=="__main__":
    main()
