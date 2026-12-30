# SPDX-License-Identifier: Apache-2.0
"""Relecture structurelle hors connexion, sans réinterroger Kubernetes."""
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import private_qualify as q
from private_qualify import k, sha, serial, probe, need, ORDER, STEPS


def _sealed(pair,expected):
    need(type(pair) in (tuple,list) and len(pair)==2 and all(type(b) is bytes for b in pair)
         and pair[0]==pair[1] and sha(pair[0])==probe.digest(expected),"twin_pin")
    report=probe.decode(pair[0])
    need(serial(report)==pair[0],"encoding")
    return report


def _report(pair,stamp,mode):
    result=_sealed(pair,stamp)
    body={n:v for n,v in result.items() if n!="result_sha256"}
    required=dict(private_aks=True,two_ready=True,disk_csi=True,foreign_free=True,
                  read_ok=True,bootstrap_ok=True,least_privilege=True)
    need(sha(body)==result["result_sha256"] and result["schema"]==q.SCHEMA and
         result["mode"]==mode and result["passed"] is True and result["external_stop_required"] is True and
         result["bindings_created"]==0 and result["auth_mismatches"]==[] and
         serial(result["admission"])==serial(required),"invalid_report")
    for field in ("admission_sha256","approval_sha256","watchdog_sha256","inventory_sha256","nodes_sha256"):
        probe.digest(result[field])
    audit=result["audit"]
    need(0<len(audit)<=1500,"incomplete_audit")
    end=result["started_utc_ns"]
    for entry in audit:
        need(entry["complete"] is True and entry["method"] in ("GET","POST","PATCH")
             and entry["status"]==(201 if entry["method"]=="POST" else 200) and
             end<=entry["submitted_utc_ns"]<=entry["result_utc_ns"]<=result["end_utc_ns"],"exchange")
        end=entry["result_utc_ns"]
        for field in ("route_sha256","body_sha256","request_sha256","output_sha256"):
            probe.digest(entry[field])
    for entry in (audit[0],audit[-1]):
        need(entry["request_sha256"]==sha(["GET",k.SYSTEM,None]),"identity_read")
    tests=[sha(["POST",k.AUTH,k.review_body(item)]) for _,item in k.checks()]
    seen=[entry["request_sha256"] for entry in audit if entry["route_sha256"]==sha(k.AUTH)]
    need(seen==tests and all(any(e["request_sha256"]==sha(["GET",path+"?limit=250",None])
        for e in audit) for path in k.LISTS.values()),"preflight")
    if mode=="inventory":
        need(all(e["method"]=="GET" or e["route_sha256"]==sha(k.AUTH) for e in audit),"inventory_write")
    return result


def verify(approved,inventory_copies,final_copies,final_pin,journal):
    """Les épingles et le journal proviennent du superviseur admis, hors du rapport."""
    old=_report(inventory_copies,approved["inventory_receipt_sha256"],"inventory")
    report=_report(final_copies,final_pin,"qualify")
    scope=report["identity"]
    need(approved["mode"]=="qualify" and sha(approved)==report["admission_sha256"] and
         approved["session"]==scope["session"] and approved["initial_head"]==sha(["new",scope]) and
         sha(k.pod.values(approved["config"]))==scope["config_sha256"] and
         approved["worker_sha256"]==scope["worker_sha256"] and approved["disk_scope"]==scope["disk_scope"] and
         all(approved[x]==report[x] for x in ("approval_sha256","watchdog_sha256","inventory_receipt_sha256"))
         and all(old[x]==report[x] for x in ("identity","inventory_sha256","nodes_sha256"))
         and 0<=report["started_utc_ns"]-old["end_utc_ns"]<3600*10**9 and report["terminal"] is True,
         "lineage")
    need(type(journal) is list and len(journal)==2*len(STEPS) and
         report["checkpoints_sha256"]==sha(journal),"journal_count")
    objects=q.manifests(approved)
    ids=report["object_keys"]
    need(set(ids)==set(STEPS) and len({probe.digest(ids[n]) for n in ORDER})==len(ORDER)
         and ids["PersistentVolumeClaim"]==ids["expand"],"object_keys")
    audit=report["audit"]
    acts=[e for e in audit if e["method"]!="GET" and e["route_sha256"]!=sha(k.AUTH)]
    need(len(acts)==len(ORDER)*2+1,"mutation_count")
    for i,kind in enumerate(STEPS):
        intent,ack=journal[2*i:2*i+2]
        for j,row in enumerate((intent,ack),2*i):
            need(row["seq"]==j+1 and row["scope_sha256"]==sha(scope) and row["session"]==scope["session"]
                 and row["kind"]==kind and row["stage"]==("ack" if j%2 else "intent") and
                 row["previous"]==(sha(journal[j-1]) if j else k.ZERO) and
                 (journal[j-1]["utc_ns"] if j else report["started_utc_ns"])<=row["utc_ns"]<=report["end_utc_ns"],
                 "journal_chain")
        if kind=="expand":
            event=acts[-1]
            need(event["method"]=="PATCH" and event["route_sha256"]==sha(k.REF["PersistentVolumeClaim"]),"patch")
        else:
            dry,event=acts[2*i:2*i+2]
            path=k.OBJECTS[kind][0]
            need(dry["request_sha256"]==sha(["POST",path+"?dryRun=All",objects[kind]]) and
                 dry["result_utc_ns"]<=intent["utc_ns"] and
                 event["request_sha256"]==sha(["POST",path,objects[kind]]) and
                 intent["request_sha256"]==sha(objects[kind]),"manifest")
        need(event["body_sha256"]==intent["request_sha256"] and event["reply_sha256"]==ack["response_sha256"]
             and ack["uid_sha256"]==ids[kind] and intent["utc_ns"]<=event["submitted_utc_ns"]
             and event["result_utc_ns"]<=ack["utc_ns"],"receipt_link")
    raw=report["csi_raw"]
    need(sha(raw)==report["receipt_sha256"] and raw["before_ids"][:2]==[ids["StorageClass"],ids["PersistentVolumeClaim"]]
         and raw["pod_uid_sha256"]==ids["Pod"],"receipt_ids")
    def sample(field):
        x=raw[field]
        action=raw["requested" if field=="before" else "expanded"]
        return dict(phase=field,pod_uid_sha256=ids["Pod"],mono=action["mono"],boot=action["boot"],
                    **{n:x[n] for n in (*q.SIZE,"write_read_bytes","io_ns","observed_utc_ns")})
    before=dict(sample("before"),projection_bps=raw["synthetic_peak_bps"])
    after=sample("after")
    terminal=dict(phase="terminal",pressure=raw["pressure"],polls=raw["polls"],
                  reader_process=raw["reader_process"],end_utc_ns=raw["end_utc_ns"])
    rebuilt,summary=q.compose(approved["config"],raw["before_ids"],before,after,terminal)
    need(serial(rebuilt)==serial(raw) and serial(summary)==serial(report["csi"]) and
         report["probe_sha256"]==sha([before,after,terminal]),"recalculation")
    logs=[(i,e["output_sha256"]) for i,e in enumerate(audit) if e["route_sha256"]==sha(k.LOG) and
          e["output_sha256"]!=sha(b"")]
    patch=audit.index(acts[-1])
    need(len(logs)==2 and logs[0][0]<patch<logs[1][0] and logs[0][1]==sha(serial(before)+b"\n")
         and logs[1][1]==sha(b"".join(serial(row)+b"\n" for row in (before,after,terminal))),"log_link")
    return summary
