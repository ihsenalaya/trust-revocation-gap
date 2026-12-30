"""Recheck Pod snapshots and binding together with the original five streams."""
import argparse
import ipaddress
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import prepare as p
import audit_probe as audit


def identities(a,d):
    p.scope(a)
    pods=d["pods"]
    accounts=d["accounts"]
    p.need(len(pods)==5 and len(accounts)==2,"snapshot")
    for ns in (p.LAB,p.SYS):
        sa,=[r for r in accounts if r["metadata"]["namespace"]==ns]
        m=sa["metadata"]
        p.need(sa["kind"]=="ServiceAccount" and m["name"]==p.SA and m["uid"] and
            m["labels"][p.RUN]==a.run and not m.get("deletionTimestamp") and
            sa["automountServiceAccountToken"] is False and not sa.get("secrets") and not sa.get("imagePullSecrets")
            and not any("identity" in k for k in m.get("annotations",{})),"service-account")
    binding=p.bind(a,[v for v in pods if v["metadata"]["name"] in ("bg-cross","bg-sink")])
    identities=[]
    for role in audit.ROLES:
        client=role not in ("sink","cross")
        row,=[r for r in pods if r["metadata"]["name"]=="bg-"+role]
        expected=p.pod(a,role,binding if client else None)
        m,s,t=row["metadata"],row["spec"],row["status"]
        p.need(row["kind"]=="Pod" and m["namespace"]==expected["metadata"]["namespace"] and
            m["uid"] and m["resourceVersion"] and not m.get("deletionTimestamp") and
            not m.get("ownerReferences") and all(m["labels"].get(k)==v for k,v in expected["metadata"]["labels"].items()),"owner")
        p.need(not any(s.get(k) for k in ("hostNetwork","hostIPC","hostPID","shareProcessNamespace",
           "initContainers","ephemeralContainers","volumes","imagePullSecrets","hostAliases")),"isolation")
        for key in ("automountServiceAccountToken","serviceAccountName","restartPolicy","enableServiceLinks",
                    "securityContext","nodeSelector","activeDeadlineSeconds"):
            p.need(s[key]==expected["spec"][key],"pod-"+key)
        p.need(s["nodeName"]==s["nodeSelector"]["kubernetes.io/hostname"],"placement")
        ctr,=s["containers"]
        st,=t["containerStatuses"]
        for key in ("securityContext","name","image","imagePullPolicy","command","env"):
            p.need(ctr[key]==expected["spec"]["containers"][0][key],"container-"+key)
        p.need(not any(ctr.get(k) for k in ("envFrom","args","volumeMounts","lifecycle","ports")),"container")
        pin=ctr["image"]
        p.need(st["imageID"] in (pin,"docker-pullable://"+pin,pin.split("@")[1]) and
              st["name"]==ctr["name"] and st["restartCount"]==0 and st["containerID"].startswith("containerd://"),"runtime pin")
        ip=ipaddress.IPv4Address(t["podIP"])
        p.need(ip.is_private and not (ip.is_link_local or ip.is_loopback or ip.is_unspecified or ip.is_multicast),"pod IP")
        if client:
            start=audit.rows(d[role])[0]
            p.need(start["event"]=="begin" and start["binding"]==binding["binding"],"link")
            p.need(t["phase"]=="Succeeded" and st["state"]["terminated"]["exitCode"]==0,"client exit")
        identities.append((m["uid"],st["containerID"],str(ip)))
    p.need(all(len(set(group))==5 for group in zip(*identities)),"reused identity")
    return p.hash_value(identities)


def verify(a,d):
    result=audit.verify(a.run,d)
    try:
        result["pod_snapshot_sha256"]=identities(a,d)
        p.need(result["policy_readback"]=="MATCH","policies")
    except (ValueError,TypeError,KeyError,AttributeError,IndexError):
        result["errors"].append("workload-or-policy-snapshot")
        if result["control"]!="FAIL":
            result["control"]="INCONCLUSIVE"
    return result


if __name__=="__main__":
    arg=argparse.ArgumentParser()
    arg.add_argument("--nodes",nargs=2,required=True)
    arg.add_argument("--registry",required=True)
    arg.add_argument("--run",required=True)
    a=arg.parse_args()
    verdict=verify(a,json.loads(sys.stdin.buffer.read(),object_pairs_hook=audit.objpairs))
    print(json.dumps(verdict,sort_keys=True))
    raise SystemExit(0 if verdict["control"]=="PASS" else 2)
