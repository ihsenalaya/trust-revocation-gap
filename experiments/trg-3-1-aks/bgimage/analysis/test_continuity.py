# SPDX-License-Identifier: Apache-2.0
"""Tests logiciels. Ordonnanceur, journal et vérifieur gelés, réponses simulées en mémoire."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent))
import continuity as c

PARENT=Path("/opt/parent")
sys.path.insert(0,str(PARENT))
import spec as s
import generator as g

MS=10**6
ORIGIN=10*s.NS
V=c.verified_module(PARENT/"verify.py")


def create(root,mode,case="",pod=False):
    """Le banc ne démarre pas. Seules les primitives sans socket du parent sont employées."""
    root.mkdir(parents=True)
    for sub in ("commands","acks"):
        (root/sub).mkdir()
    scope=s.POD if pod else s.LOCAL
    roles=("stable","backend") if pod else V.ROLES
    run="local-"+str(c.ORDER.index(mode)+1)*16
    duration=s.seconds(mode)
    s.write(root/"plan.json",dict(run=run,scope=scope,mode=mode,start_ns=ORIGIN,duration_s=duration,external=False))
    rows=[]
    def add(t,role,event,**data):
        if role in roles:
            rows.append((t,role,event,data))
    end=ORIGIN+duration*s.NS
    add(ORIGIN-1,"bench","ready")
    for role in (*V.SERVERS,"generator"):
        add(end+50*MS,"bench","exit",name=role,code=0)
    if mode=="switch":
        for rev,(action,offset) in enumerate(s.COMMANDS,1):
            t=ORIGIN+offset*s.NS
            cmd=dict(run=run,seq=rev,action=action)
            ack=dict(cmd,pool="green" if rev>=2 else "blue",at_ns=t)
            name="%06d.json"%rev
            s.write(root/"commands"/name,cmd)
            s.write(root/"acks"/name,ack)
            add(t,"stable","command",**ack)
    sessions={}
    for i,(due,rid,kind,slot,method,path,body) in enumerate(g.schedule(mode,ORIGIN),1):
        rev=sum(due>=ORIGIN+k*s.NS for _,k in s.COMMANDS) if mode=="switch" else 0
        direct=kind=="witness"
        long=kind=="long"
        pool=None if direct else "green" if mode=="green" or rev>=2 else "blue"
        if long:
            code,reply=200,b"".join(s.beat(n) for n in range(s.BEATS))
        else:
            code,reply=s.app(method,path,body,rid)
        first=kind!="keep" or slot not in sessions
        con=sessions.setdefault(slot,i) if kind=="keep" else i
        port=20000+con
        if case=="port" and rid=="M0009":
            port+=5000
        if case=="reconnect" and rid=="M0009":
            first=True
            con+=5000
        tls=None if direct else "TLSv1.3"
        msg=dict(id=rid,method=method,path=path,body=s.sha(body))
        dispatch=dict(msg,due_ns=due,client=kind,slot=slot)
        add(due,"generator","dispatch",**dispatch)
        if case=="retry" and rid=="M0009":
            add(due+1,"generator","result",id=rid,stage="connect",cause="reset",status=None,pool=None,
                first_ns=None,source_port=None,body=None,wire_ns=None,end_ns=due+1)
            add(due+2,"generator","dispatch",**dispatch)
        if first and not (case=="witness" and rid=="W002"):
            add(due+MS,"generator","connected",id=rid,source_port=port,tls=tls)
        wire=due+2*MS
        add(wire+1,"generator","sent",id=rid,wire_ns=wire,source_port=port)
        if not direct:
            add(due+3*MS,"stable","request",**msg,connection=con,client_port=port,tls=tls)
            add(due+4*MS,"stable","route",id=rid,revision=rev,pool="blue" if rid=="M0150" and case=="wrong" else pool)
            add(due+5*MS,"stable","upstream",id=rid,dest=pool,source_port=30000+i,tls=tls)
            add(due+6*MS,pool,"request",**msg,connection=i,client_port=30000+i,tls=tls)
            add(due+7*MS,pool,"upstream",id=rid,dest="backend",source_port=40000+i,tls=None)
        add(due+8*MS,"backend","request",**msg,connection=i,client_port=port if direct else 40000+i,tls=None)
        h=due+12*MS
        add(h,"generator","headers",id=rid,status=code,pool=pool,app="shop",echo=rid,first_ns=h)
        tail=due+9*MS
        if long:
            for n in range(s.BEATS):
                for j,role in enumerate(("backend",pool,"stable","generator")):
                    info={"body":s.sha(s.beat(n))} if role=="generator" else {}
                    add(h+MS+n*s.TICK+j,role,"beat",id=rid,index=n,**info)
            tail=due+12*s.NS+15*MS
        result=dict(id=rid,status=code,body=s.sha(reply))
        add(tail,"backend","response",**result,connection=i)
        if not direct:
            add(tail+MS,pool,"response",**result,connection=i)
            add(tail+2*MS,"stable","response",**result,connection=con)
        finish=tail+4*MS
        add(finish,"generator","result",**result,stage="done" if code==200 else "validation",
            cause=None if code==200 else "http_status",pool=pool,source_port=port,
            first_ns=h,wire_ns=wire,end_ns=finish)
    t=ORIGIN-s.NS
    with patch.object(s.time,"monotonic_ns",lambda:t), patch.object(s.time,"time_ns",lambda:t+1234):
        writers={role:s.Journal(role,run,scope,root/(role+".jsonl")) for role in roles}
        for t,role,event,data in sorted(rows,key=lambda a:a[0]):
            writers[role].event(event,**data)
        t=end+s.NS
        for writer in writers.values():
            writer.close()
    s.write(root/"pins.json",{f.relative_to(root).as_posix():s.sha(f.read_bytes()) for f in root.rglob("*") if f.is_file()})
    return s.sha((root/"pins.json").read_bytes())


class Cases(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)/"case"

    def test_persistent_tuple_native_gap(self):
        seal=create(self.root,"switch","port")
        result=c.audit(V,self.root,seal,"switch")
        self.assertEqual(result["parent"],"passed")
        self.assertEqual(result["verdict"],"INCONCLUSIVE")
        self.assertIn("keep_socket_contradiction:M0009",result["gaps"])

    def test_no_witness_connected(self):
        seal=create(self.root,"fault","witness")
        report=c.audit(V,self.root,seal,"fault")
        self.assertEqual(report["parent"],"detected")
        self.assertIn("connected_count:W002",report["gaps"])
        self.assertEqual(report["verdict"],"INCONCLUSIVE")

    def test_failed_first_not_erased_by_success_and_loss(self):
        seal=create(self.root,"fault","retry")
        (self.root/"backend.jsonl").unlink()
        report=c.audit(V,self.root,seal,"fault")
        self.assertEqual(report["verdict"],"FAIL")
        self.assertIn("first_client_error:M0009",report["violations"])
        self.assertIn("backend_unsealed_or_absent",report["gaps"])
        self.assertEqual(report["main"]["outcomes"]["FAILED"],1)

    def test_reconnect(self):
        seal=create(self.root,"fault","reconnect")
        result=c.audit(V,self.root,seal,"fault")
        self.assertEqual(result["verdict"],"FAIL")
        self.assertIn("keep_reconnect:M0009",result["violations"])

    def test_external_hash(self):
        create(self.root,"fault","retry")
        report=c.audit(V,self.root,"0"*64,"fault")
        self.assertEqual(report["verdict"],"INCONCLUSIVE")
        self.assertFalse(report["violations"])

    def test_pod_no_client(self):
        seal=create(self.root,"blue",pod=True)
        result=c.audit(V,self.root,seal,"blue")
        self.assertEqual(result["verdict"],"INCONCLUSIVE")
        self.assertIn("unobserved_client",result["gaps"])
        self.assertIsNone(result["main"]["emitted"])

    def test_pod_wrong_route_observed(self):
        seal=create(self.root,"switch","wrong",pod=True)
        result=c.audit(V,self.root,seal,"switch")
        self.assertIn("route_after_cut_or_wrong_color",result["violations"])
        self.assertEqual(result["verdict"],"FAIL")

    def test_full_registry_paired_and_no_retry(self):
        rows=[]
        for mode in c.ORDER:
            seal=create(self.root/"logs"/mode,mode)
            for event in ("start","end","replay"):
                item=dict(mono_ns=1+len(rows),mode=mode,event=event,scope=s.LOCAL)
                if event=="end":
                    item.update(seal=seal,status=0)
                if event=="replay":
                    item.update(status=0)
                rows.append(item)
        target=self.root/"sequence.jsonl"
        def run():
            data=b"".join(s.packed(row)+b"\n" for row in rows)
            target.write_bytes(data)
            return c.suite(V,self.root,s.sha(data))
        result=run()
        self.assertEqual(result["verdict"],"PASS",[(k,v.get("gaps",[])[:4],v.get("violations",[])[:4])
                                                   for k,v in result["attempts"].items()])
        self.assertEqual(result["attempts"]["switch"]["keep_calls"],[55]*4)
        self.assertEqual(result["attempts"]["switch"]["stream"]["generator"]["observed"],49)
        self.assertEqual(result["paired"]["green"]["new"]["both_ok"],220)
        self.assertEqual(result["attempts"]["fault"]["witness"]["outcomes"]["EXPECTED_ERROR"],1)
        rows.append(dict(rows[-3],mono_ns=100))
        self.assertEqual(run()["verdict"],"FAIL")


if __name__=="__main__":
    with patch.object(s.socket,"socket",side_effect=AssertionError("network_disabled")):
        unittest.main()
