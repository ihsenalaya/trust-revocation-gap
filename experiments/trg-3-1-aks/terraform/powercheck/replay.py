"""Verify the sealed, redacted control-plane exports only. No cluster calls."""
import json, sys, hashlib, datetime
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]

def must(v, msg):
    if not v:raise ValueError(msg)

def only(items):
    result={}
    for k,v in items:
        must(k not in result, "duplicate")
        result[k]=v
    return result

def raw(name):
    return json.loads((ROOT/"evidence"/name).read_bytes(),object_pairs_hook=only)

def utc(t):
    x=datetime.datetime.fromisoformat(t.replace("Z","+00:00"))
    must(x.utcoffset()==datetime.timedelta(0),"zone")
    return x

def verify(begin,active,end):
    stamps=begin["acr"]["pins"]
    must(set(stamps)=={"stop.json","empty.json"} and len(stamps)==2,"pins")
    for p,h in stamps.items():
        must(hashlib.sha256((Path(__file__).parent/p).read_bytes()).hexdigest()==h,"source drift")
    t0=utc(begin["create"]["utc"])
    must(begin["create"]["http"]==201 and begin["create"]["guard"]=="Running","deployment")
    ready=active["cluster"]
    settled=end["cluster"]
    c0=begin["first"]["cluster"]
    for row in [c0,ready,settled]:
        for k in ("uid_sha256","effective","version","image","plugin","mode","os","policy","dataplane","sku"):
            must(row[k] and row[k]==ready[k],"drift "+k)
        for k in ("private","no_local","no_run","azure_rbac","workload_identity"):
            must(row[k] is True,k)
        must(row["node_public"] is False and row["public_dns"] is False,"public")
    must(ready["nodes"]==active["machines"]["count"]==2 and ready["power"]=="Running" and ready["provisioning"]=="Succeeded","ready")
    w=end["guard"]
    must(w["status"]=="Succeeded" and utc(w["start"])==utc(begin["first"]["guard"]["start"])<t0 and
         utc(w["deadline"])==utc(begin["create"]["limit"]),"workflow identity")
    checks=w["Check"]
    must(checks[0]["code"]=="NotFound" and utc(checks[0]["time"])<t0,"first read")
    for a,b in zip(checks,checks[1:]):
        must(0<(utc(b["time"])-utc(a["time"])).total_seconds()<=330,"watch gap")
    must(all(r["state"]=="Succeeded" for r in checks[1:]),"missing read")
    calls=[r for r in w["Stop"] if r["state"]!="Skipped"]
    must(calls and len(w["Stop"])==len(checks),"stop coverage")
    sent=utc(calls[0]["time"])
    must(calls[0]["state"]=="Succeeded" and calls[0]["code"] in ("Accepted","OK","NoContent"),"stop response")
    must(sent>=utc(w["deadline"]) and 900<=(sent-t0).total_seconds()<=1200,"loss threshold")
    must(utc(active["operation"]["end"])<=utc(ready["utc"])<sent,"timestamps")
    inv=end["inventory"]
    for row in (inv, inv["cli"], settled):
        must(row["power"]=="Stopped" and row.get("provisioning",row.get("status"))=="Succeeded","stop unconfirmed")
    must(not inv["discrepancy"] and inv["peering_count"]==0 and inv["no_node_public"],"exposure")
    stop=utc(end["operation"]["end"])
    must(end["operation"]["op"]=="Succeeded" and sent<=stop<=utc(w["end"])<=utc(settled["utc"]),"ordering")
    return {"scope":"power-only-v1","acquisitions":0,"loss_to_request_s":(sent-t0).total_seconds(),
            "control_plane_creation_s":(utc(active["operation"]["end"])-utc(active["operation"]["start"])).total_seconds(),
            "request_to_arm_completion_s":(stop-sent).total_seconds(),"stop_actions":len(calls),
            "stop_accepted":sum(r["state"]=="Succeeded" for r in calls),"reads_before_request":sum(utc(r["time"])<sent for r in checks[1:]),
            "power":"Stopped","restart_qualified":False}
def main():
    try:out=verify(*(raw(k) for k in ("aks-create.json","aks-ready.json","aks-stop.json")))
    except (ValueError,TypeError,KeyError,AttributeError,IndexError,OSError) as exc:
        print("BGCHECK_POWER INCONCLUSIVE",type(exc).__name__,str(exc)[:65])
        return 2
    print("BGCHECK_POWER",json.dumps(out,sort_keys=True));return 0
if __name__=="__main__":sys.exit(main())
