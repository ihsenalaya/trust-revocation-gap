"""Private readiness check only. No PATCH, release, write or policy transition."""
from pathlib import Path
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import adapter as A
import readiness as R
import http_plan as H
from plan import require

SERVICE=R.SERVICE+"."+R.NS+".svc"


def check(run,cfg,uid,observe,inventory,nodes,images,read_api):
    """Coordinator supplies authenticated observations twice around exactly three GETs.

    Invoke outside all timing windows, on an initial grant issued for this run.
    The returned booleans concern baseline discovery only, not the ability to
    quarantine or an effect on application traffic.
    """
    pos,=[x for x in H.positions() if x["id"]==run]
    require(cfg["Backend"]=="C" and cfg["Namespace"]==H.PROFILE["target_namespace"]
            and cfg["JournalNamespace"]==H.PROFILE["controls_namespace"]
            and cfg["JournalName"]==run and cfg["Workload"]=="target","scope")
    node=nodes[pos["target_node"]]

    def snapshot():
        inv=R.check(inventory(),nodes,cfg["ClusterUID"],images,time.time_ns())
        pod,proof,refs=observe("grant",uid)
        rec=A.verify_record(cfg,proof,"restore",time.time_ns())
        A.verify_lineage(pod,refs,cfg,rec)
        require(refs["assessment"]["metadata"]["name"]=="assessment" and
                rec["Generation"]==1,"first_grant")
        cid=A.identity(pod,cfg,uid,run,node)
        return inv,pod["metadata"]["name"],cid,rec,proof["journal_rv"],proof["anchor_rv"]

    before=snapshot()
    _,name,cid,*_=before
    calls=[]
    def only_read(endpoint,op):
        require((len(calls),op) in ((0,"read"),(1,"read"),(2,"config")),"read_only")
        require(A.HEX.fullmatch(endpoint) and (len(calls)!=2 or endpoint==calls[1]),"parent")
        calls.append(endpoint)
        return read_api(endpoint,op)
    parent,active,state,_=A.lookup(only_read,cid,name,node)
    require(calls==[cid,parent,parent] and not active and state!="quarantined","not_baseline")
    require(snapshot()==before,"identity_or_grant_changed")
    return dict(observation="read_only_initial_grant",http_gets=3,quarantine_active=False,
                matching_sandbox=True,reported_capability=True,write_checked=False,
                isolation_checked=False,effect_checked=False)


def mounted(run,cfg,uid,observe,inventory,nodes,images,ca_file,key_file):
    """All arguments are in-process. Use a scoped key mounted only on the observer."""
    api=A.Transport(SERVICE,ca_file,key_file)
    return check(run,cfg,uid,observe,inventory,nodes,images,api.call)
