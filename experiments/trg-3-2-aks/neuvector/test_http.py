"""Synthetic tests in memory only. They are never published as observations."""
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import adapter as A
import http_plan as H
import http_review as M
import test_neuvector as T
from plan import S,pack,sha

START=T.START
P=M.reader(os.environ.get("TRG_AKS31",HERE.parents[1]/"trg-3-1-aks"))
RUN=H.positions()[1]
CONTROL=H.positions()[7]


def sample(pos,block):
    members={role:dict(uid=role,ip=f"192.0.2.{i}",node=str(pos[role+"_node"]))
             for i,role in enumerate(("client","target","witness"),1)}
    events=[dict(utc_ns=START+t*S) for t in (5,65)] if pos["stimulus"]=="quarantine" else []
    rows=[]
    for i in range(320):
        for f in P.FLOWS:
            role=f.split("_")[0]
            local=f.endswith("_health")
            src=members[role if local else "client"]
            dst=members[role]
            t=START+i*M.STEP+20*M.MS
            loss=block and f=="target" and 24<=i<260
            u=t+(P.TIMEOUT if loss else 2*M.MS)
            rows.append(dict(schema="p2/1",flow=f,seq=i,campaign="software",attempt=pos["id"],node=src["node"],
                clock_id="boot-"+src["node"],event_id=f"{f}-{i}",connection="close",method="GET",path="/",
                connection_id=f"{i}-{f}",retry=0,dest_port=8080,source_port=30000+i,timeout_ns=P.TIMEOUT,
                source_ip="127.0.0.1" if local else src["ip"],dest_ip="127.0.0.1" if local else dst["ip"],
                observer_uid=src["uid"],dest_uid=role,start=[t-1,t+1],end=[u-1,u+1],start_utc_ns=t,
                end_utc_ns=u,start_mono_ns=t-START,end_mono_ns=u-START,scheduling_lag_ns=0,
                status="TIMEOUT" if loss else "OK",rc=5 if loss else 0,response_uid=None if loss else role,
                http=None if loss else 200,error="connect_timeout" if loss else None))
    return [P,rows,pos,START,members,events]


def journal(pos,bad_release=False):
    cfg,sign=T.fixture()
    proofs=[]
    logs=[]
    selected=pos["stimulus"]=="quarantine"
    schedule=([(-2,"grant"),(5,"revoke"),(65,"renew" if bad_release else "grant"),(75,"renew")] if selected
              else [(i,"grant" if i==-2 else "renew") for i in range(-2,80,10)])
    for i,(offset,action) in enumerate(schedule,1):
        t=START+offset*S
        p=sign(t,i,action)
        proofs.append(p)
        logs.append(dict(event="trg31_decision",generation=i,mono_before_ns=t,mono_after_ns=t,utc_ns=t,
            backend="C",state="REVOKED" if action=="revoke" else "TRUSTED",image=T.PIC,
            assessmentUID="ata-uid",assessmentRV=str(123+i),workloadUID="deploy-uid"))
        logs.append(dict(event="trg32_journal_commit",pre=[t+10]*3,post=[t+20]*3,generation=i,
            uid=cfg["JournalUID"],rv=str(i+50),previous_rv=str(i+49),scope_sha256=A.scope_hash(cfg),
            data=dict(record=p["record"],signature=p["signature"]),record_sha256=sha(p["record"].encode())))
    root=dict(cluster_uid=cfg["ClusterUID"],namespace_uid=cfg["NamespaceUID"],image=T.PIC,
              decision_key=cfg["PublicKeyB64"],source_key=cfg["SourceKeyB64"],backend="C")
    return [T.lines(logs),proofs,dict(config=cfg),root,pos,START]


class TestHTTP(unittest.TestCase):
    def test_positions(self):
        rows=H.positions()
        self.assertEqual(len(set(x["id"] for x in rows)),16)
        self.assertEqual(pack(H.plan())+b"\n",(HERE/"http_plan.json").read_bytes())
        for stimulus,n in [("control",2),("quarantine",6)]:
            s=[x for x in rows if x["stimulus"]==stimulus]
            self.assertEqual(len(s),n*2)
            for k,v in (("placement","intra"),("target_node",0),("arm","TRG32")):
                self.assertEqual(len([x for x in s if x[k]==v]),n)
            self.assertEqual(len([x for x in s if x["arm"]=="TRG32" and x["order"]==1]),n//2)

    def test_http_comparison(self):
        rows=[M.http(*sample(p,p["stimulus"]=="quarantine")) for p in H.positions()]
        self.assertEqual([x["verdict"] for x in rows],["PASS"]*16)
        for x in rows:x.update(total_cpu_ns=100,peak_sum_rss_bytes=1024)
        result=[M.difference(*rows[i:i+2]) for i in range(0,16,2)]
        self.assertIsNone(result[3]["nv_minus_trg_confirmed_lo_ns"])
        self.assertIsNone(rows[6]["stable_start_hi_ns"])
        self.assertEqual(rows[1]["target_during_n"],240)
        self.assertEqual(rows[1]["target_before_ok"],20)
        self.assertEqual(rows[1]["target_during_ok"],4)
        self.assertEqual(rows[1]["target_after_ok"],60)

    def test_missing_slot(self):
        data=sample(RUN,True)
        data[1].pop(200)
        with self.assertRaises(ValueError):M.http(*data)

    def test_changed_request(self):
        for field,bad in (("retry",1),("method","POST"),("connection","keep-alive"),("attempt","old"),
                          ("connection_id","0-target"),("start_mono_ns",0)):
            data=sample(RUN,True)
            data[1][200][field]=bad
            with self.assertRaises(ValueError):M.http(*data)

    def test_wrong_placement(self):
        data=sample(RUN,True)
        data[4]["client"]["node"]="wrong"
        with self.assertRaises(ValueError):M.http(*data)

    def test_valid_negative(self):
        self.assertEqual(M.http(*sample(RUN,False))["verdict"],"CENSORED")
        self.assertEqual(M.http(*sample(CONTROL,True))["verdict"],"FAIL")
        data=sample(RUN,True)
        data[1][200]=sample(RUN,False)[1][200]
        self.assertEqual(M.http(*data)["verdict"],"FAIL")

    def test_signals_and_control(self):
        self.assertEqual(len(M.decisions(*journal(RUN))[1]),2)
        self.assertEqual(M.decisions(*journal(CONTROL))[1],[])
        data=journal(RUN)
        data[4]=CONTROL
        with self.assertRaises(ValueError):M.decisions(*data)
        with self.assertRaises(ValueError):M.decisions(*journal(RUN,True))

    def test_tamper(self):
        data=journal(CONTROL)
        data[1][1]["journal_rv"]="old"
        with self.assertRaises(ValueError):M.decisions(*data)

    def test_no_double_filter(self):
        logs=[dict(seq=i,utc_ns=START+i*S//2,cluster_cni_sha256="q",uid="u",lost=0,other_deny_uids=[],
                   witness_deny_uids=[],trg_deny=False,nv_quarantine=12<=i<130,trg_linked=False)
              for i in range(161)]
        self.assertTrue(M.check_guards(logs,RUN,START,"u","q"))
        self.assertTrue(M.check_guards(logs,CONTROL,START,"u","q"))
        logs[14]["trg_deny"]=True
        with self.assertRaises(ValueError):M.check_guards(logs,RUN,START,"u","q")

    def test_nv_single_uid(self):
        cfg,sign=T.fixture()
        logs=[]
        uid="pod-a"
        member=dict(uid=uid,container="a"*64,name=uid,node=T.NODE)
        def observe(action,uid):
            pod,refs=T.pod_and_refs(uid)
            pod["metadata"]["labels"]["trg32.io/trial"]=RUN["id"]
            proof=sign(START-2*S,2) if action=="withdraw" else sign(START,3,"grant")
            return pod,proof,refs
        with self.assertRaisesRegex(ValueError,"trial"):
            A.Bridge(CONTROL["id"],cfg,T.NODE,T.NoNetwork(),observe,logs.append)
        bridge=A.Bridge(RUN["id"],cfg,T.NODE,T.NoNetwork(),observe,logs.append)
        times=iter(range(START,START+S,100))
        with patch.object(A.time,"time_ns",return_value=START+S),patch.object(A,"stamp",side_effect=lambda:T.stamps(next(times))):
            bridge.apply("withdraw",uid)
            with self.assertRaises(ValueError):bridge.apply("replacement",uid)
            bridge.apply("restore",uid)
        signals=[dict(generation=g,utc_ns=START-2*S) for g in (2,3)]
        M.old.verify_bridge(T.lines(logs),[member,member],signals,http=True)


if __name__=="__main__":
    unittest.main()
