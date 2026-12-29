"""Synthetic negative checks. Never imports a live collector or writes into a campaign."""
import copy
import csv
import json
from pathlib import Path
import sys
import unittest

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import comparator as c
import replay as r

N=10**9


def evidence(arm="direct"):
    slot=next(x for x in c.plan() if x["arm"]==arm)
    b=dict(admitted=True,eight_watches=True,owned=True,ready=True,namespace_uid="namespace",client_uid="client",
           target_uid="target",witness_uid="witness",agent_uid="agent",binding="one",images="same",
           policies=[],selected=[],health=4,state="TRUSTED",trigger=0)
    a=dict(b,competing=[],watch_verified=8,probe_archive_verified=True,stop=76*N,revocations=int(arm=="TRG"),
           origin_verified=True,operator_actions=int(arm=="TRG"),actor_isolated=True,chain_verified=True,
           state="REVOKED" if arm=="TRG" else "TRUSTED",recovery=4,denials=0,forwarded_probes=8,broken_probes=0)
    if arm=="sham":
        return slot,b,a,[]
    a["selected"]=["target"]
    def op(verb,start,code,**kw):
        return dict(verb=verb,namespace_uid="namespace",actor="withdraw" if verb=="DELETE" else arm,
                    lo=start,hi=start+1000,code=code,reconciliation="one",**kw)
    operations=[op("PATCH",N,200,uid="target",changed_labels={c.LABEL:"true"}),
        op("POST",2*N,201,uid="policy",rv="r",request=dict(selector={c.LABEL:"true"},types=["Ingress","Egress"],
           ingress=[],egress=[])),op("DELETE",60*N,200,precondition_uid="policy",precondition_rv="r")]
    return slot,b,a,operations


def core():
    return [dict(s,complete=True,delay=(8*N,8*N+1000),followed_ns=55*N) for s in c.plan() if s["stage"]=="core"]


class Audit(unittest.TestCase):
    def test_exact_plan(self):
        plan=c.plan()
        with (HERE/"matrix.csv").open() as fp:
            self.assertEqual(list(csv.DictReader(fp)),[{k:str(v) for k,v in x.items()} for x in plan])
        self.assertEqual(len(plan),54)
        for stage in ("core","extension"):
            rows=[x for x in plan if x["stage"]==stage]
            self.assertEqual(len(rows),24)
            self.assertEqual(len({(x["placement"],x["target"],x["arm"],x["post_cycle_wait_ms"]) for x in rows}),24)

    def test_valid(self):
        for arm in c.ARMS:
            self.assertEqual(c.validate_origin(*evidence(arm)),"negative" if arm=="sham" else "origin_verified_only")

    def test_direct_contract_is_scoped(self):
        slot,b,a,ops=evidence()
        expected=c.direct_contract(slot,b,"policy","r")
        self.assertEqual(expected[1]["request"],ops[1]["request"])
        self.assertRaises(ValueError,c.direct_contract,slot,b,"agent","r")
        self.assertRaises(ValueError,c.direct_contract,slot,dict(b,policies=["existing"]),"policy","r")
        self.assertRaises(ValueError,c.direct_contract,evidence("TRG")[0],b,"policy","r")
        self.assertRaises(ValueError,c.direct_contract,slot,dict(b,owned=False),"policy","r")

    def test_ownership_or_alias(self):
        for k,v in (("binding","other"),("target_uid","replacement"),("competing",["duplicate"]),
                    ("watch_verified",7),("owned",False),("selected",["target","witness"]),("probe_archive_verified",False)):
            slot,b,a,ops=evidence()
            a[k]=v
            self.assertRaises(ValueError,c.validate_origin,slot,b,a,ops)

    def test_actor_or_wrong_withdrawal(self):
        for i,k,v in ((0,"actor","TRG"),(0,"uid","witness"),(1,"code",409),
                      (1,"request",{}),(2,"precondition_uid","changed"),(2,"precondition_rv","other"),(2,"lo",N)):
            slot,b,a,ops=evidence()
            ops[i][k]=v
            self.assertRaises(ValueError,c.validate_origin,slot,b,a,ops)

    def test_sham_or_direct_with_native_action(self):
        for arm in ("sham","direct"):
            slot,b,a,ops=evidence(arm)
            a["operator_actions"]=1
            self.assertRaises(ValueError,c.validate_origin,slot,b,a,ops)
        slot,b,a,ops=evidence("TRG")
        a["chain_verified"]=False
        self.assertRaises(ValueError,c.validate_origin,slot,b,a,ops)

    def test_no_inferred_syn(self):
        row=dict(open_ns=1,accept_ns=2,ack_ns=3,same_clock=True,source_uid="A",target_uid="B",response_uid="B",
                 same_tuple=True,identity_continuity=True,server_session="s",client_session="s",
                 server_seq=0,client_seq=0,mode="http",port=8080,new_socket=True,previous_accepts=0)
        e=dict(ack=False,syn=True,time_ns=2,tuple_matches=True,direction="INGRESS",identities_verified=True)
        for events in ([],[dict(e,direction="EGRESS")],[e,e],[dict(e,time_ns=8)],[dict(e,ack=True)]):
            self.assertEqual(c.transport(row,events),"accepted_syn_unresolved")
        self.assertEqual(c.transport(row,[e]),"unique_syn")
        row.update(mode="persistent",port=18081,trigger_lo=10,baseline_acks=5,reconnects=0,initial_session="s")
        self.assertEqual(c.transport(row,[]),"same_session")
        self.assertRaises(ValueError,c.transport,dict(row,reconnects=1),[])

    def test_extension_is_symmetric(self):
        self.assertFalse(c.precision(core())["precision_insufficient"])
        widths=[]
        for arm in ("TRG","direct"):
            entries=core()
            for row in entries:
                if row["arm"]==arm and row["block"]==1:
                    row["delay"]=(40*N,40*N)
            res=c.precision(entries)
            self.assertTrue(res["precision_insufficient"])
            widths.append(res["half_width_s"])
        self.assertEqual(*widths)

    def test_missing_no_optional_extension(self):
        self.assertRaises(ValueError,c.precision,core()[:-1])
        self.assertRaises(ValueError,c.precision,core()+core()[:1])
        self.assertRaises(ValueError,c.restricted,None,49*N)
        self.assertEqual(c.restricted(None,55*N),(50*N,50*N))
        self.assertEqual(c.restricted((49*N,51*N),55*N),(49*N,50*N))

    def test_process_costs(self):
        base=dict(mono_ns=100,scope="worker",lineage="epoch",cpu_ns=5,requests=3,rx_bytes=6,tx_bytes=7,
                  rss_bytes=100,verified=True)
        after=dict(base,mono_ns=N,requests=7)
        self.assertEqual(c.costs([base,after])["requests"],4)
        for x in [dict(after,requests=2),dict(after,lineage="moved"),dict(after,rx_bytes=None),dict(after,verified=False)]:
            self.assertRaises(ValueError,c.costs,[base,x])

    def test_detached_agent(self):
        fixture=dict(configmap={"identity-management-mode":"agent"},agents=[
            dict(role=role,image_id="sha256:"+r.AGENT,exit=0,config=dict(CiliumIdentityMaxJitter=30*N,
                 IdentityChangeGracePeriod=5*N,EnableK8sNetworkPolicy=True,EnablePolicy="default"))
                 for role in ("control-plane","worker","worker2")])
        r.verify_agent(fixture)
        fixture["agents"][2]["config"]["CiliumIdentityMaxJitter"]=30
        self.assertRaises(ValueError,r.verify_agent,fixture)

    def test_time_and_tuple_ambiguity(self):
        ids={"target":dict(uid="A",ip="B",node="C"),"client":dict(uid="D",ip="E")}
        e=dict(ambiguous=False,node="C",protocol="TCP",source_uid="D",source_ip="E",dest_uid="A",dest_ip="B",
               dest_port=8080,endpoint_explicit=True,verdict="DROPPED",direction="INGRESS",reason="POLICY_DENIED",
               conflicting_direction=False,time_ns=5,source_port=101)
        p=dict(start_utc_ns=1,end_utc_ns=7,utc_resolution_ns=1,status="TIMEOUT")
        self.assertIs(r.matched(e,ids,{101:[p]},True),p)
        self.assertIsNone(r.matched(e,ids,{101:[p,p]},True))
        for changed in [dict(e,time_ns=7),dict(e,direction="EGRESS"),dict(e,ambiguous=True),dict(e,endpoint_explicit=False)]:
            self.assertIsNone(r.matched(changed,ids,{101:[p]},True))


if __name__=="__main__":
    unittest.main()
