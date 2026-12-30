"""Protocol unit tests only. No cluster, campaign recordings or mock results."""
import unittest
from pathlib import Path
import importlib.util

root=Path(__file__).resolve().parent
def module(path,name):
    spec=importlib.util.spec_from_file_location(name,path)
    value=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value

a=module(root/"audit.py","pc_audit")
mount=module(root/"mount_pc.py","pc_mount")


class TestScope(unittest.TestCase):
    def test_isolation(self):
        self.assertEqual(a.tag(2,1),"d88p3conflict/r02/")
        self.assertEqual(a.tag(2,2),"d88p3conflict/r02/a02/")
        for n in (1,3,32):
            with self.assertRaises(a.Reject):a.tag(n,1)
        for args in ((1,1,a.PRIOR),(2,2,a.PRIOR),(2,1,"f"*64)):
            with self.assertRaises(ValueError):mount.before(*args,None)

    def test_build_overlay(self):
        old=module(root.parent/"p3fix"/"mount.py","fix_mount")
        s=mount.wave(old.wave((root.parent/"p3"/"wave.py").read_text()))
        compile(s,"wave.py","exec")
        self.assertNotIn("pf-{rank:",s)
        self.assertNotIn("paired(rank-1,",s)
        self.assertIn("mount_pc.before(rank,prior_attempt,prior,dual)",s)
        self.assertIn("first==last==2",s)
        self.assertIn('PREFIX="d88p3conflict"',s)
        self.assertIn("lease.fence(self)",s)
        with self.assertRaises(ValueError):mount.wave(s)
        self.assertEqual(mount.PREVIOUS,a.PRIOR)
        self.assertEqual(mount.PINA,a.FIX_PIN)

    def test_seal(self):
        receipt=dict(rank=2,id="p3-01-80-2",previous_sha256=a.PRIOR)
        op=dict(pins=dict(modules=dict(a.PC_MODULES)))
        a._scope(receipt,op)
        self.assertFalse(receipt["linux_exit_proven"])
        self.assertEqual(receipt["additional_primary_units"],0)
        with self.assertRaises(a.Reject):
            a._scope(dict(receipt,previous_sha256="0"*64),op)
        op["pins"]["modules"]["lease.py"]="0"*64
        with self.assertRaises(a.Reject):a._scope(receipt,op)


class TestEviction(unittest.TestCase):
    def setUp(self):
        self.n="pc-02-00"
        self.pod=self.n+"-abc-def"
        self.uri=a.POD+"/"+self.pod
        self.ident=dict(target=self.n,dep="d",ata="a",rs="rs",setname=self.n+"-abc",
                        pods={(self.pod,"u")},anchor="x",channel="y")
        self.ctx=dict(slot=0,request_id="one")
        self.events=[]
        self.rows=[]
        self.post(409)

    def http(self,m,path,code):
        t=len(self.events)*100+10
        self.rows.append(dict(sequence=len(self.rows)+1,method=m,path=path,code=code,failed=False,
                              start_clock_mono_ns=t,headers_clock_mono_ns=t+1))

    def event(self,kind,**props):
        t=len(self.events)*100+60
        self.events.append(dict(self.ctx,phase=kind,pod=self.pod,uid="u",clock=dict(lo_ns=t,hi_ns=t+1),**props))

    def post(self,code,attempt=1,rv="1"):
        self.http("POST",self.uri+"/eviction",code)
        self.event("post",result="ok" if code==201 else str(code),target=self.n,
                   attempt=attempt,rv=rv,deployment_uid="d",ata_uid="a",generation=7,rs="rs")

    def get(self,absent=True,attempt=1,turn=1):
        self.http("GET",self.uri,404 if absent else 200)
        self.event("get",result="404" if absent else "ok",absent=absent,current_uid="" if absent else "u",
                   current_rv="" if absent else "2",deleting=False,attempt=attempt,**{"pass":turn})

    def fence(self,live=False,attempt=1,turn=1):
        for path in (a.ATA+self.n,a.APP+"deployments/"+self.n,a.CM+"trg31-anchor-"+self.n,
                     a.CM+"trg31-decision-"+self.n,a.APP+"replicasets",a.POD):
            self.http("GET",path,200)
        self.event("fence",attempt=attempt,authorized=True,ata_uid="a",deployment_uid="d",dep_rv="4",
                   dep_gen=2,observed=2,desired=0,marker="true",generation=7,state="REVOKED",action="evict",
                   anchor_uid="x",channel_uid="y",anchor_rv="2",channel_rv="3",sets_rv="3",pods_rv="4",
                   sets=[dict(Name=self.n+"-abc",RV="3",UID="rs",Want=0,Gen=2,Observed=2)],
                   members=[dict(Name=self.pod,RV="2",UID="u",Parent="rs",Deleting=False)] if live else [],
                   **{"pass":turn})

    def close(self,attempt=1,turn=1):
        self.event("absence",attempt=attempt,**{"pass":turn})

    def trace(self,result="ok"):
        disp=dict(self.ctx,clock=dict(hi_ns=1))
        end=dict(self.ctx,clock=dict(lo_ns=2000),result=result)
        return a._trace(self.events,disp,end,self.ident,a._transport(self.rows),{7})

    def test_conflict_requires_live_reread(self):
        with self.assertRaises(a.Reject):self.trace()
        self.get()
        with self.assertRaises(a.Reject):self.trace()
        self.fence()
        self.assertFalse(self.trace("rejected")["confirmed"])
        with self.assertRaises(a.Reject):self.trace()
        self.close()
        self.assertTrue(self.trace()["confirmed"])
        self.rows[1]["path"]=self.uri+"-other"
        with self.assertRaises(a.Reject):self.trace()

    def test_no_http_gaps(self):
        self.get();self.fence();self.close()
        self.rows[2]["sequence"]=1
        with self.assertRaises(a.Reject):self.trace()
        self.rows[2]["sequence"]=3
        self.rows.pop()
        with self.assertRaises(a.Reject):self.trace()

    def test_no_false_absence(self):
        self.get();self.fence();self.close()
        for i,k,v in ((1,"absent",False),(2,"authorized",False),(2,"desired",1),
                      (2,"dep_gen",3),(2,"state","TRUSTED"),(2,"ata_uid","changed"),
                      (2,"deployment_uid","changed"),(2,"channel_uid","changed"),
                      (2,"anchor_uid","changed"),(2,"generation",6),(2,"sets",[]),
                      (2,"members",[dict(Name="another",UID="new",RV="3",Parent="rs",Deleting=True)])):
            with self.subTest(field=k):
                before=self.events[i][k]
                self.events[i][k]=v
                with self.assertRaises(a.Reject):self.trace()
                self.events[i][k]=before

    def test_repeated_conflict(self):
        self.get(False);self.fence(True);self.post(409,2,"2")
        self.get(attempt=2,turn=2);self.fence(attempt=2,turn=2);self.close(2,2)
        self.assertEqual(self.trace()["codes"],[409,409])
        self.events[3]["rv"]="1"
        with self.assertRaises(a.Reject):self.trace()
        self.events[3]["rv"]="2"
        self.events[2]["members"][0]["Deleting"]=True
        with self.assertRaises(a.Reject):self.trace()

    def test_retry_accepted_still_missing_confirmation(self):
        self.get(False);self.fence(True);self.post(201,2,"2")
        with self.assertRaises(a.Reject):self.trace()
        self.assertFalse(self.trace("timeout")["confirmed"])

    def test_direct_404(self):
        self.events=[];self.rows=[]
        self.post(404)
        with self.assertRaises(a.Reject):self.trace()
        self.get()
        self.assertEqual(self.trace()["direct_404"],1)
        self.assertFalse(self.trace()["confirmed"])
        self.rows[1]["code"]=200
        with self.assertRaises(a.Reject):self.trace()

    def test_cross_link_and_unmatched_request(self):
        self.get();self.fence();self.close()
        disp=dict(self.ctx,event="trg31_multi_dispatch",clock=dict(hi_ns=1))
        end=dict(self.ctx,event="trg31_multi_end",clock=dict(lo_ns=2000),result="ok",retry_ns=0)
        decision=dict(event="trg31_decision",assessmentUID="a",generation=7,state="REVOKED")
        ops=[disp,decision]+[dict(e,event="trg31_multi_eviction") for e in self.events]+[end]
        files={"operator.jsonl":b"".join(a.pack(x)+b"\n" for x in ops)}
        initial={a.D:{self.n:dict(uid="d")},a.A:{self.n:dict(uid="a")},
                 "pods":{self.n:[dict(name=self.pod,uid="u")]},
                 "replicasets":{self.n:dict(name=self.n+"-abc",uid="rs")}}
        cm={"trg31-decision-"+self.n:dict(uid="y",data=dict(state="REVOKED",operational="applied")),
            "trg31-anchor-"+self.n:dict(uid="x")}
        snap=dict(data={self.n:cm})
        def replay():
            files["transport.jsonl"]=b"".join(a.pack(x)+b"\n" for x in self.rows)
            return a._control(files,initial,snap,snap,dict(pods=[]),{self.n:dict(channel_applied=True)})
        v=replay()
        self.assertEqual(v["resolved_conflict_calls"],1)
        self.assertEqual(v["direct_404"],1)
        self.assertEqual(v["conflicting_targets"],1)
        self.http("POST",self.uri+"/eviction",409)
        with self.assertRaises(a.Reject):replay()

    def test_three_reads_limit(self):
        for turn in range(1,5):
            self.get(False,turn=turn)
            self.fence(True,turn=turn)
        with self.assertRaises(a.Reject):self.trace("rejected")


if __name__=="__main__":unittest.main()
