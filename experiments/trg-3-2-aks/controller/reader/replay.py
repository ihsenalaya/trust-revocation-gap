"""Independent, offline check. The input pair stays private."""
import argparse
from pathlib import Path
import re
import sys
from cryptography.exceptions import InvalidSignature

sys.path.insert(0,str(Path(__file__).resolve().parent))
import render as r


def evaluate(bundle_raw, receipt_raw, raw=None):
    need=r.need
    b,receipt=r.parse(bundle_raw),r.parse(receipt_raw)
    need(b["schema"]==r.SCHEMA and receipt["schema"]=="trg32-reader-receipt/v1" and
         receipt["exit"]==0 and receipt["run"]==b["run"] and re.fullmatch(r.RUN,b["run"]) and
         receipt["bundle_sha256"]==r.sha(bundle_raw), "unsealed or incomplete pair")
    slots=b["readers"]
    need(len(slots)==len(receipt["created"])==len(receipt["rows"])==2 and
         all(len(set(s[k] for s in slots))==2 for k in ("node","boot","node_uid")), "placement")
    if raw is not None:
        expect=r.render(raw,b["run"],b["image"].split("@sha256:")[1],b["ns_uid"],
                        [s["node"] for s in slots],[s["node_uid"] for s in slots],[s["boot"] for s in slots])
        need(b==expect,"different source")
    payload=slots[0]["pod"]["spec"]["containers"][0]["env"][-1]
    need(payload["name"]=="READER_INPUT","input")
    buf=r.b64(payload["value"])
    req=r.parse(buf)
    c=req["Scope"]
    need(c["JournalNamespace"]==r.NS and c["Namespace"]==r.TARGET and c["Backend"]=="B" and
         c["ClusterUID"]==b["cluster"] and c["NamespaceUID"]==b["target_ns_uid"] and
         c["JournalName"]==b["journal"] and c["JournalUID"]==b["journal_uid"] and
         req["RV"]==b["rv"] and b["rv"] and re.fullmatch(r"trg31[a-z0-9]+\.azurecr\.io/trg/reader@sha256:"+r.HASH,b["image"]),
         "wrong scope")
    prev,live=r.verified(c,req["Old"]),r.verified(c,b["final"])
    record_hash=r.sha(b["final"]["record"].encode())
    need(prev["State"]=="TRUSTED" and live["State"]=="REVOKED" and prev["Binding"]==live["Binding"] and
         prev["Generation"]+1==live["Generation"]==req["Generation"] and
         prev["Version"]<live["Version"] and r.ts(prev["Decided"])<r.ts(live["Decided"]) and
         record_hash==req["WithdrawalSHA256"] and req["Old"]["record"]!=b["final"]["record"], "wrong lineage")
    expected_snapshot={"uid":c["JournalUID"],"rv":b["rv"],"data":b["final"]}
    sets, verdicts=[], []
    for i,slot in enumerate(("first","second")):
        s,a,p=slots[i],receipt["created"][i],receipt["rows"][i]
        need(s["slot"]==slot and s["pod"]==r.pod(b["run"],slot,s["node"],s["boot"],b["image"],c,payload["value"]),
             "changed manifest")
        need(p["name"]==a["name"]==b["run"]+"-"+slot and p["worker"]==s["node"] and
             p["uid"]==a["uid"] and re.fullmatch(r.UID,p["uid"]) and p["restarts"]==0 and
             p["image"] in {b["image"], b["image"].split("@")[1], "docker-pullable://"+b["image"]} and re.fullmatch("containerd://"+r.HASH,p["runtime"]) and
             p["before"]==p["after"]==expected_snapshot, "wrong execution")
        result=p["reading"]
        need(result["schema"]=="trg32-decision-reader/v1" and result["pod_uid"]==p["uid"] and
             result["run"]==b["run"] and result["node_sha256"]==r.sha(s["node"].encode()) and
             result["boot_sha256"]==r.sha(s["boot"].encode()) and result["input_sha256"]==r.sha(buf) and
             result["scope_sha256"]==r.scope_hash(c) and result["rv_sha256"]==r.sha(b["rv"].encode()), "wrong reader")
        t=r.ts(result["checked_utc"])
        need(r.ts(p["started"])<=t<r.ts(p["finished"])+10**9 and
             t>=r.ts(live["Decided"]), "clock")
        need(result["old_generation"]==prev["Generation"] and result["generation"]==live["Generation"] and
             result["old_sha256"]==r.sha(req["Old"]["record"].encode()) and
             result["withdrawal_sha256"]==record_hash and
             result["old_valid_at_issue"] is True and r.ts(prev["Decided"])+5_000_000 < r.ts(prev["Expires"]) and
             result["old_fresh_now"] is (t+5_000_000 < r.ts(prev["Expires"])) and
             result["live_revocation_authenticated"] is True, "bad comparison")
        # No local wall-clock substitution. For the live journal, exact raw
        # record mismatch alone is sufficient to reject the earlier anchor.
        flags=[result[k] for k in ("mismatch_rejected","replay_rejected","withdrawal_disallows")]
        need(all(type(v) is bool for v in flags), "boolean")
        ok=all(flags)
        need((result["verdict"],p["phase"],p["exit_code"])==
             (("PASS","Succeeded",0) if ok else ("FAIL","Failed",1)), "inconsistent verdict")
        sets.append((p["uid"],p["runtime"]))
        verdicts.append(dict(slot=slot,old_expired_at_read=not result["old_fresh_now"],
                            mismatch_rejected=flags[0],replay_rejected=flags[1],withdrawal_disallows=flags[2],
                            verdict=result["verdict"]))
    need(sets[0][0]!=sets[1][0] and sets[0][1]!=sets[1][1],"duplicate Pod or runtime")
    return dict(test="two-readers-only",source_rebuilt=raw is not None,
                verdict="PASS" if all(v["verdict"]=="PASS" for v in verdicts) else "FAIL",
                readings=verdicts,api_admission="NOT_RUN",running_workload="NOT_RUN")


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    cli.add_argument("bundle",type=Path)
    cli.add_argument("receipt",type=Path)
    cli.add_argument("--source-stdin",action="store_true",help="verify against the exact decompressed P14 raw.json")
    args=cli.parse_args()
    try:
        result=evaluate(args.bundle.read_bytes(),args.receipt.read_bytes(),sys.stdin.buffer.read() if args.source_stdin else None)
    except (ValueError,TypeError,KeyError,InvalidSignature,OSError,IndexError,AttributeError) as e:
        result=dict(verdict="INCONCLUSIVE",cause=type(e).__name__)
    print(r.compact(result).decode())
    raise SystemExit({"PASS":0,"FAIL":1,"INCONCLUSIVE":2}[result["verdict"]])
