"""Private postmortem of the coordinator's GET brackets. Never a qualification."""
from pathlib import Path
import argparse,sys,json
sys.path.insert(0,str(Path(__file__).resolve().parent))
import retire_ticket as T
from read_live import A,decode,sha,check,lines

def describe(files):
    results={"diagnostic_only":True}
    if "probe-choice.jsonl" in files:
        results["probe_candidate_age_us"]=[r["age_us"] for r in lines(files["probe-choice.jsonl"])]
    for action in ("probe","withdraw","restore"):
        root="bridge-"+action+"/"
        if root+"input.json" not in files:continue
        read=lambda k:decode(files[root+k+".json"])
        doc=read("input")
        proof=doc["task"]
        digest=sha(A.b64(proof["payload_b64"]))
        active=decode(decode(files["action-"+action+".json"])["Data"]["record"])
        check(digest==active["Digest"],"task_digest")
        summary={"explicit":decode(A.b64(proof["payload_b64"]))["reason"].split(":")[-1]=="grant",
                 "snapshots":[]}
        results[action]=summary
        if action=="restore":check(summary["explicit"],"restore_renewal")
        for offset in (0,7,14):
            names=[str(offset+i) for i in range(1,8)]
            if not all(root+"read-"+i+".json" in files for i in names):break
            a,_,_,_,_,anchor,b=[read("read-"+i) for i in names]
            row={"stable":a["data"]==b["data"] and a["data"]["record"]==anchor["data"]["record"]
                 and all(a["metadata"][k]==b["metadata"][k] for k in ("uid","resourceVersion")),
                 "matched":all(decode(o["data"]["record"])["Digest"]==digest for o in (a,anchor,b))}
            summary["snapshots"].append(row)
            if root+"time-"+names[0]+".json" in files:
                times=[read("time-"+i) for i in names]
                check(all(x["begin_us"]<=x["end_us"] for x in times) and
                      all(times[0]["end_us"]<=x["begin_us"] and x["end_us"]<=times[6]["begin_us"]
                          for x in times[1:6]),"bracket")
                row.update(elapsed_us=times[-1]["end_us"]-times[0]["begin_us"],
                           per_get_us=[x["end_us"]-x["begin_us"] for x in times])
    return results

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder",type=Path)
    options=parser.parse_args()
    try:
        doc,ticket=T.read(options.folder)
        raw=T.M.L.archive(T.M.b64(doc["left"]),doc["sha256"],doc["run"])
        print(json.dumps(describe(raw),sort_keys=True))
    except Exception as exc:
        print("Diagnostic refused",type(exc).__name__,file=sys.stderr)
        raise SystemExit(3)
