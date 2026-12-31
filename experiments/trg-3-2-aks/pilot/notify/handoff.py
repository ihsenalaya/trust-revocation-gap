"""Run in the existing reader Pod. No cached responses or API writes."""
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import sys
import time

def need(ok):
    if not ok: raise ValueError("unverified handoff")

def read_cycle(get,run,uid,state,op):
    first=get("trg31-hc-u",run)
    need(first["metadata"]["uid"]==uid)
    r=json.loads(first["data"]["record"])
    if r["State"]!=state:return
    root=get("trg31-hc-a","trg31-anchor")
    channel=get("trg31-hc-a","trg31-decision")
    last=get("trg31-hc-u",run)
    need(last["metadata"]["uid"]==uid)
    if (first["metadata"]["resourceVersion"]==last["metadata"]["resourceVersion"]
        and first["data"]==last["data"] and root["data"]["record"]==first["data"]["record"]
        and channel["data"]["generation"]==str(r["Generation"])
        and channel["data"]["state"]==state and channel["data"]["operational"]==op):
        return [first,root,channel,last]

def main():
    uid,state,op=sys.argv[1:]
    run=os.environ["RUN"]
    need(re.fullmatch("nv32h-0[1-8]-[12]",run) and re.fullmatch("[0-9a-f-]{36}",uid)
         and ((state=="REVOKED" and op in ("pending","applied")) or (state=="TRUSTED" and op=="applied")))
    sa=Path("/var/run/secrets/kubernetes.io/serviceaccount")
    conn=http.client.HTTPSConnection(os.environ["KUBERNETES_SERVICE_HOST"],443,
        context=ssl.create_default_context(cafile=str(sa/"ca.crt")),timeout=.8)
    headers={"Authorization":"Bearer "+(sa/"token").read_text().strip()}
    def get(ns,name):
        conn.request("GET",f"/api/v1/namespaces/{ns}/configmaps/{name}",headers=headers)
        r=conn.getresponse()
        b=r.read(128*1024+1)
        need(r.status==200 and len(b)<=128*1024)
        obj=json.loads(b)
        m=obj["metadata"]
        need(m["name"]==name and m["namespace"]==ns and m["resourceVersion"] and
             m["uid"] and not m.get("deletionTimestamp") and obj["kind"]=="ConfigMap")
        return {"metadata":{k:m[k] for k in ("name","namespace","uid","resourceVersion")},"data":obj["data"]}
    end=time.monotonic()+6.0
    while time.monotonic()<end:
        items=read_cycle(get,run,uid,state,op)
        if items is not None:
            for x in items:print(json.dumps(x,separators=(",",":")))
            return
        time.sleep(.08)
    raise RuntimeError("no coherent decision")

if __name__=="__main__":main()

