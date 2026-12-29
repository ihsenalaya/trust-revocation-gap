"""Offline checks only. The transport fixture uses local anonymous Unix socket pairs."""
from collections import Counter
import csv
from concurrent.futures import ThreadPoolExecutor
from itertools import product
from pathlib import Path
import socket
import sys
import unittest

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import study30 as s
import traffic30 as t

N=10**9
COOKIE=t.tag("trial","client","target")


class Design(unittest.TestCase):
    def test_cells(self):
        plan=s.plan()
        with (HERE/"design/matrix.csv").open() as fp:
            self.assertEqual(list(csv.DictReader(fp)),[{k:str(v) for k,v in row.items()} for row in plan])
        self.assertEqual(len(plan),240)
        self.assertEqual([x["trial"] for x in plan],list(range(1,241)))
        for b in range(1,11):
            expect=list(product(("control","quarantine"),("inter","intra"),("A","B"),s.GAPS_MS))
            self.assertEqual(Counter((x["arm"],x["placement"],x["target"],x["gap_ms"])
                                     for x in plan if x["block"]==b), Counter(expect))

    def test_inversion_and_wrong_uid(self):
        pinned={"A":("A-id","A-runtime"),"B":("B-id","B-runtime")}
        for arm in ("intra","inter"):
            slot=next(x for x in s.plan() if x["target"]=="B" and x["placement"]==arm)
            pods={k:dict(node_uid=pinned[slot[k]][0],uid=k,ready=True) for k in ("client","target","witness")}
            agent=dict(uid="agent",node_uid="B-id",ready=True,image_verified=True)
            out=s.placement(slot,pinned,pinned,pods,agent)
            self.assertEqual(out["client_node_uid"], "A-id" if arm=="inter" else "B-id")
            wrong=dict(pinned,B=("replacement","B-runtime"))
            self.assertRaises(ValueError,s.placement,slot,pinned,wrong,pods,agent)
            self.assertRaises(ValueError,s.placement,slot,pinned,pinned,pods,dict(agent,node_uid="A-id"))

    def test_cost(self):
        state=dict(lineage="one",scope_verified=True)
        a=dict(state,mono_ns=100,**{k:1 for k in (*s.COUNTERS,*s.GAUGES)})
        b=dict(state,mono_ns=100+N,**{k:3 for k in (*s.COUNTERS,*s.GAUGES)})
        got=s.external_cost([a,b])
        self.assertEqual(got["agent_rx_bytes"],2)
        self.assertEqual(got["peak_agent_rss_bytes"],3)
        for wrong in [dict(b,lineage="two"),dict(b,agent_rx_bytes=0),dict(b,agent_tx_bytes=None),
                      dict(b,mono_ns=4*N),dict(b,scope_verified=False)]:
            self.assertRaises(ValueError,s.external_cost,[a,wrong])

    def test_cadence(self):
        class Stop:
            n=0
            def is_set(self):return self.n>=2
            def wait(self,s):
                self.n+=1
                delays.append(s)
        for gap in s.GAPS_MS:
            seq=[]
            delays=[]
            slot=next(row for row in s.plan() if row["gap_ms"]==gap)
            s.observe(slot,lambda name:b"{}",lambda *args:None,seq.append,Stop())
            self.assertEqual(delays,[gap/1000]*2)
            self.assertEqual([x["seq"] for x in seq],[0,1,2])
            self.assertTrue(all(x["returned_body_bytes"]==16 and x["complete"] for x in seq))
            self.assertEqual([x["key"] for x in seq[0]["reads"]],list(s.READS))

    def test_observer_error(self):
        sink={}
        def source(k):
            if k=="client_pod":
                raise OSError()
            return b"data"
        r=s.cycle(source,lambda k,data:sink.update({k:data}))
        self.assertFalse(r["complete"])
        self.assertIsNone(r["returned_body_bytes"])
        self.assertEqual(len(sink),7)
        self.assertEqual(sink["hubble_http"],b"data")

    def test_desired_is_not_the_realization(self):
        actual={"id":2,"policy-enabled":"none","policy-revision":12}
        desired={"id":2,"policy-enabled":"both","policy-revision":12}
        status=dict(state="regenerating",identity=dict(id=2),policy=dict(spec=desired,realized=actual))
        r=s.state(dict(status=status))
        self.assertFalse(r["same_policy"])
        self.assertEqual(r["desired_revision"],r["realized_revision"])
        del desired["policy-revision"]
        self.assertIsNone(s.state(dict(status=status))["desired_revision"])

    def test_verdict_after_full_evidence(self):
        pairs=[dict(probe=i,event=i+10,sample_indices=[0,1],time_ns=(2+i)*N,
                    brackets_ns=[[0,N],[7*N,8*N]]) for i in range(5)]
        args=(pairs,{i:(2+i)*N+1 for i in range(5)},[N,8*N],{10+i:9*N for i in range(5)})
        r=s.evidence_times(*args,20*N,21*N,22*N,23*N,24*N)
        self.assertEqual(r["last_pair_input_ns"],9*N)
        self.assertEqual(r["proof_complete_ns"],22*N)
        self.assertRaises(ValueError,s.evidence_times,*args,20*N,21*N,22*N,19*N,24*N)
        pairs[0]["event"]=11
        self.assertRaises(ValueError,s.evidence_times,*args,20*N,21*N,22*N,23*N,24*N)

    def test_nominal_projection(self):
        out=s.projection(HERE/"history")
        self.assertEqual(len(out),120)
        self.assertTrue(all(a["period_s"]>b["period_s"]>c["period_s"]
            for a,b,c in zip(out[::3],out[1::3],out[2::3])))
        self.assertTrue(all(0<x["nominal_busy_fraction"]<1 for x in out))


class AdditionalTraffic(unittest.TestCase):
    def test_receivers(self):
        for mode in t.MODES:
            typ=socket.SOCK_DGRAM if mode=="udp" else socket.SOCK_STREAM
            a,b=socket.socketpair(socket.AF_UNIX,typ)
            with a,b,ThreadPoolExecutor(1) as pool:
                b.settimeout(1)
                receiver=t.Receiver(mode,COOKIE,b)
                client=t.Session(mode,COOKIE,a)
                for seq in range(3):
                    future=pool.submit(receiver.once)
                    result=client.tick()
                    self.assertEqual(result["status"],"OK")
                    self.assertEqual(future.result()["seq"],seq)
                self.assertEqual(result["session"],client.reference)

    def test_stream_closed_no_replacement(self):
        a,b=socket.socketpair()
        with a,b:
            client=t.Session("tcp_session",COOKIE,a)
            b.close()
            result=client.tick()
            self.assertTrue(result["terminal"])
            self.assertRaises(ValueError,client.tick)

    def test_wrong_role_unknown_uid(self):
        data=t.frame("continuous",1,COOKIE)
        self.assertRaises(ValueError,t.respond,"tcp_session",data,COOKIE)
        self.assertRaises(ValueError,t.respond,"continuous",data,t.tag("trial","client","other"))
        self.assertRaises(ValueError,t.respond,"continuous",data[:-1],COOKIE)

    def test_stale_data(self):
        a,b=socket.socketpair()
        with a,b:
            client=t.Session("tcp_session",COOKIE,a)
            b.sendall(t.frame("tcp_session",0,COOKIE,True))
            self.assertEqual(client.tick()["status"],"OK")
            b.sendall(t.frame("tcp_session",0,COOKIE,True)+t.frame("tcp_session",1,COOKIE,True))
            self.assertEqual(client.tick()["stale_replies"],1)

    def test_unknown_peer(self):
        a,b=socket.socketpair()
        with a,b:
            client=t.Session("tcp_session",COOKIE,a)
            self.assertRaises(ValueError,client.check_peer,"unknown")

    def test_no_attribution_or_reconnect(self):
        rows=[dict(mode="tcp_session",seq=i,session="s",start_ns=i*N,end_ns=i*N+1,
                   start_mono_ns=i*N,end_mono_ns=i*N+1,established_by_ns=0,
                   terminal=False,status="OK" if i<9 or i>=66 else "TIMEOUT") for i in range(75)]
        result=t.summarize(rows,[5*N,5*N+1],[65*N+1,65*N+1000])
        self.assertEqual(result["first_non_ok_ns"],9*N+1)
        self.assertEqual(result["same_session_restored_ns"],70*N+1)
        self.assertNotIn("causal",result)
        rows[-1]["session"]="s2"
        self.assertRaises(ValueError,t.summarize,rows,[5*N,5*N+1])
        self.assertRaises(ValueError,t.summarize,rows[1:],[5*N,5*N+1])


if __name__=="__main__":
    unittest.main()
