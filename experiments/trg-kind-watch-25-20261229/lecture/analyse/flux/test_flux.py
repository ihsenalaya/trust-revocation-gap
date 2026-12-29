"""Fictions locales pour tester le rejeu, sans accès à un système de mesure."""
import csv
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


spec=importlib.util.spec_from_file_location("flux25",Path(__file__).with_name("replay.py"))
f=importlib.util.module_from_spec(spec)
spec.loader.exec_module(f)
S=f.NS
MS=S//1000


class LiaisonFictive:
    """La preuve des projections a sa propre suite. Ici on vérifie son utilisation."""
    @staticmethod
    def verifier(a):
        if "private" in a:
            raise AssertionError("verdict privé consulté")
        samples=[dict(s,revision=7,realized=7,client_uid=a["identities"]["client"]["uid"],
                      dest_uid=a["identities"]["target"]["uid"],cep_uid="U000051",
                      client_cep_uid="U000052",agent_uid="U000053") for s in a["samples"]]
        return dict(samples=samples,events=a["events"],realizations=a["realizations"])

    @staticmethod
    def pair(e,a,v):
        return 0,*v["samples"]

    @staticmethod
    def encadrer(e,a,v):
        if e.get("denied"):
            return None
        return dict(method="direct" if e["policy_uid"] else "independent",
                    policy_uid=a["policy"]["uid"],sample_indices=[0,1],
                    brackets_ns=[[s["start_ns"],s["end_ns"]] for s in v["samples"]],
                    repository_revision=7,realized_revision=7)

    @staticmethod
    def transmission(e,a,v):
        return not e.get("denied")


def build(n=1,index=1,stage="pilot",instrument=False,direct=False):
    """Le plan est inchangé. Tous les instants et les identités de ce test sont fictifs."""
    slot=f.slots()[n-1]
    ctl=slot["arm"]=="control"
    origin=dict(campaign=f.CAMPAIGN,stage=stage,trial=n,retry_of=None,version=f.VERSION)
    ids={role:dict(uid=f"U{i:06d}",ip=f"I{i:06d}",name=f"P{i:06d}",
                   node="N000002" if role=="client" and slot["placement"]=="inter" else "N000001")
         for i,role in enumerate(("target","witness","client"),1)}
    subject="F000001"
    ata=dict(uid="U000004",subject=subject,state="TRUSTED",action=None,generation=1,observed=1)
    final=ata if ctl else dict(ata,state="REVOKED",action="quarantine")
    t0=[10*S,10*S+(0 if ctl else MS)]
    before=dict(subject=subject,version=1,payload="Y000001",event_id="S000001",
                start_ns=9*S,end_ns=9*S+MS,state="trusted")
    after=dict(before,event_id="S000002",request_id="Q000001",start_ns=t0[1]+100*MS,
               end_ns=t0[1]+120*MS)
    rev=None
    if not ctl:
        after.update(state="revoked",version=2,payload="Y000002")
        rev=dict(after,event_id="S000003",issued_ns=t0[0],committed_ns=t0[0]+500_000,
                 start_ns=t0[0],end_ns=t0[1])
    source=dict(subject=subject,ata_uid=ata["uid"],reads=[before,after],before=before,
                after=after,revoke=rev)
    policy=deletion=None
    watches={k:dict(contiguous=True,through_ns=88*S,changes=[])
             for k in ("policies","cnp","ccnp","pods","ata")}
    ns="Z000001"
    if not ctl:
        uid="U000005"
        post=[10500*MS,10600*MS]
        policy=dict(uid=uid,rv="R000001",name="P000005",namespace=ns,
                    post_ns=post,creation_ns=post,created_second_ns=10*S,
                    reconcile_id="J000001",label_ns=[10400*MS,10450*MS],decision_ns=10300*MS,
                    prior=[],competing=[],selected=[ids["target"]["uid"]],types=["Ingress","Egress"],
                    ingress=[],egress=[],watch_added=[uid],watch_deleted=[uid],
                    source_chain=True,post_ok=True,selector_matches=True,
                    chain=dict(label_mono_ns=[40,45],post_mono_ns=[50,60],decision_mono_ns=30,
                               request_id=after["request_id"],ata_uid=ata["uid"],state="REVOKED",
                               action="quarantine",collector_end_mono_ns=25))
        deletion=dict(uid=uid,precondition_uid=uid,precondition_rv=policy["rv"],
                      start_ns=71*S,end_ns=71*S+MS)
        watches["policies"]["changes"]=[dict(namespace=ns,uid=uid,rv=policy["rv"],through_ns=t,type=typ)
                                          for t,typ in [(11*S,"ADDED"),(72*S,"DELETED")]]
        watches["pods"]["changes"]=[dict(namespace=ns,uid=ids["target"]["uid"],
                                          ip=ids["target"]["ip"],rv="R000002",
                                          through_ns=11*S,type="MODIFIED",selected=True)]
    probes,events=[],[]
    for name in f.FLOWS:
        local=name.endswith("_health")
        to=ids[name.split("_")[0]]
        actor=to if local else ids["client"]
        for seq in range(316):
            start=8*S+125*MS+seq*f.STEP
            paired=name=="target" and 16<=seq<21
            failed=not ctl and paired
            rc=5 if failed else 0
            src_port=11000+seq+1000*index
            probe=dict(event_id=f"E{len(probes)+1:06d}",schema="p2/1",flow=name,seq=seq,
                    observer_uid=actor["uid"],node=actor["node"],dest_uid=to["uid"],dest_port=8080,
                    source_port=src_port,source_ip="loopback" if local else actor["ip"],
                    dest_ip="loopback" if local else to["ip"],status=f.CODES[rc],rc=rc,
                    error="timeout" if failed else None,http=None if failed else 200,response_uid=to["uid"],
                    timeout_ns=f.TIMEOUT,clock_id="C000001",start_mono_ns=start,start_utc_ns=start,
                    end_mono_ns=start+50*MS,end_utc_ns=start+50*MS,utc_resolution_ns=10,
                    monotonic_resolution_ns=10,cpu_ns=400,scheduling_lag_ns=0)
            probes.append(probe)
            if paired:
                rule=(dict(consistent=True,network_policy=True,namespace=ns,name=policy["name"],
                           tagged_uid=direct,uid=policy["uid"] if direct else None) if not ctl else None)
                events.append(dict(event_id=f"H{seq:06d}",time_ns=start+25*MS,protocol="TCP",
                                   source_ip=actor["ip"],dest_ip=to["ip"],source_port=src_port,
                                   dest_port=8080,source_uid=actor["uid"],dest_uid=to["uid"],
                                   direction="INGRESS",node=to["node"],ambiguous=False,
                                   verdict="FORWARDED" if ctl else "DROPPED",conflicting_direction=False,
                                   denied_rules=[rule] if rule else [],reason="POLICY_DENIED" if failed else None,
                                   policy_uid=policy["uid"] if direct and not ctl else None))
    samples=[dict(start_ns=t,end_ns=t+100*MS,flows=0 if i==0 else len(events),errors=0,
                  hubble_end_ns=t+200*MS,agent_ok=True) for i,t in enumerate((11*S,14*S))]
    counts=dict(samples=2,flows=len(events),events=len(events),packet_rejected=0,unsupported=0,
                duplicates=0,uuid_conflicts=0,realization_rejected=0,realized=0)
    return dict(id=f"A{index:06d}",stage=stage,trial=n,version=f.VERSION,origin=origin,
                phase="instrument" if instrument else "acquisition",source=source,t0=t0,probes=probes,
                clock_id="C000001",epoch=dict(utc_ns=0,mono_ns=0),identities=ids,identities_after=ids,
                identities_final=ids,namespace=ns,after_ns=70*S+MS,stop_ns=87*S,policy=policy,
                deletion=deletion,watches=watches,ata=dict(before=ata,after=final,final=final),
                samples=samples,events=events,agent_unchanged=True,realizations=[],observation_counts=counts,
                policy_scope=dict(prior=[],competing=[],after=[] if ctl else [uid],final=[]))


def seal(a):
    assert "private" not in a
    result=f.evaluate(a,f.slots()[a["trial"]-1])
    d={k:result[k] for k in ("status","p2","causal")}
    d.update(replayed=result["status"]!="invalid",problems=[])
    if d["replayed"]:
        d["observations"]=f.public_observations(result)
        d["problems"]=list(result["problems"])
        d["visibility"]=dict(result["raw_visibility"],duplicate=0,unsupported=0)
    else:
        d["error_type"]="ValueError"
    a["private"]=d
    return a


def incident():
    a=build()
    a["source"].update(after=None,revoke=None,reads=a["source"]["reads"][:1])
    a.update(probes=a["probes"][:6],t0=None,stop_ns=None,after_ns=None,events=[],policy=None,deletion=None)
    a["probes"][0]["start_utc_ns"]+=8*MS
    a["probes"][0]["end_utc_ns"]+=8*MS
    a["observation_counts"].update(flows=0,events=0)
    a["samples"][-1]["flows"]=0
    return a

def bind_fixture(a):
    """Deux observations synthétiques complètes pour le contrat de liaison partagé."""
    ns,ids,policy=a["namespace"],a["identities"],a["policy"]
    def pod(role,i):
        host=ids[role]["node"].replace("N","D")
        p=dict(ids[role],pod=True,running=True,deleting=False,rv=f"R{10+i:06d}",host=host,namespace=ns,
               selected=role=="target" and bool(policy),label_present=role=="target" and bool(policy),
               container=f"B{i:06d}",ready=True,restarts=0,in_running_state=True)
        c=dict(cep=True,ready=True,deleting=False,uid=f"U{10+i:06d}",rv=f"R{20+i:06d}",
               owners=[dict(pod=True,api_v1=True,uid=p["uid"],name=p["name"])],name=p["name"],
               namespace=ns,host=host,ips=[p["ip"]],endpoint=i+5,identity=i+50,attachment=f"K{i:06d}")
        return p,c
    target,tc=pod("target",1)
    client,cc=pod("client",2)
    repo=dict(revision=7,rule_set="L000002",rules=[])
    listing=dict(complete=True,items=[])
    ep=dict(ready=True,ips=[target["ip"]],attachment=tc["attachment"],endpoint=tc["endpoint"],
            identity=tc["identity"],realized_identity=tc["identity"],namespace=ns,spec="L000003",
            realized="L000003",revision=7,names=[],both=bool(policy),disabled=not policy)
    if policy:
        record={k:policy[k] for k in ("name","namespace","uid","rv")}
        record.update(network_policy=True,deleting=False,selector=True,both=True,ingress_empty=True,
                      egress_empty=True,known_keys=True,spec="L000004")
        listing["items"].append(record)
        origins=[["name",policy["name"]],["namespace",ns],["uid",policy["uid"]],["derived-from",True]]
        shared=dict(origins=origins,tier=200,priority=0,verdict=0,
                    default_deny=True,node_false=True,l3_null=True,l4_null=True,
                    subject_exact=True,quarantined=True,no_auth=True,no_log=True,no_extensions=True,
                    subject_namespace=ns,body="L000005")
        repo["rules"]=[dict(ingress=k,**shared) for k in (True,False)]
        ep.update(allow_host_only=True,allow_ingress=[3],no_egress=True,
                  l4=dict(incoming=1,tier=255,port=0,no_egress=True,only_directions=True,
                          origin_local=True,selector_local=True,keys=True,any_protocol=True,
                          l7_local=True,rule_keys=True))
    data=dict(schema="p2-binding/1",agent_uid="U000040",host_identity=3,node=target["node"],
              initial_containers=dict(target="B000001",client="B000002"),
              active_spec="L000004" if policy else None,samples=[],packets=[])
    for i,raw in enumerate(a["samples"]):
        data["samples"].append(dict(index=i,start_ns=raw["start_ns"],end_ns=raw["end_ns"],agent_uid=data["agent_uid"],
                                    endpoint_recorded=True,pod=target,cep=tc,client_pod=client,client_cep=cc,
                                    policy_list=listing,node_ip=target["host"],endpoint=ep,repository=repo))
    def side(p,c):
        return dict(name=p["name"],namespace=ns,uid=p["uid"],endpoint=c["endpoint"],identity=c["identity"])
    for e in a["events"]:
        e.update(source_identity=cc["identity"],identity=tc["identity"],endpoint=tc["endpoint"],
                 source_uid_explicit=True,dest_uid_explicit=True,endpoint_explicit=True)
        data["packets"].append(dict(index=1,event_id=e["event_id"],source=side(client,cc),destination=side(target,tc)))
    a["liaison"]=data
    a["realizations"]=f.liaison().realiser(a)
    a["observation_counts"]["realized"]=len(a["realizations"])
    return a


class TestIntegration(unittest.TestCase):
    def test_real_verifier_on_synthetic_records(self):
        for direct in (True,False):
            a=seal(bind_fixture(build(direct=direct)))
            b=seal(bind_fixture(build(4,2)))
            results,summary,missing=f.reconcile(f.slots(),[a,b])
            self.assertTrue(summary["available"])
            self.assertEqual(results[0]["attribution_mode"],"direct" if direct else "indirect_attributed")
            self.assertEqual(results[1]["p2"],"CONTROL_OK")
            self.assertEqual(len(missing),40)

    def test_two_pilots_and_separate_main_matrix(self):
        def stream():
            for i,n in enumerate((1,4),1):
                yield seal(bind_fixture(build(n,i)))
            for n in range(1,41):
                yield seal(bind_fixture(build(n,n+2,stage="main")))
        records,summary,missing=f.reconcile(f.slots(),stream())
        self.assertTrue(summary["available"])
        self.assertEqual(len(records),42)
        self.assertEqual(summary["pilot"]["completed"],2)
        self.assertEqual(summary["main"]["arms"],{"control":10,"quarantine":30})
        self.assertEqual(summary["main"]["completed"],40)
        self.assertEqual(missing,[])
        strata=list(f.local_module("flux/rapports.py").group_data(records,summary,f.slots()))
        self.assertEqual(len(strata),6)
        self.assertEqual(sum(row["completed"] for keys,row,_ in strata if keys["stage"]=="main"),40)

    def test_forwarded_packet_inside_window_http_finishes_later(self):
        a=build(4)
        boundary=a["t0"][0]+60*S
        p=max((x for x in a["probes"] if x["flow"]=="target" and x["start_utc_ns"]<boundary),
              key=lambda r:r["start_utc_ns"])
        p.update(end_utc_ns=boundary+50*MS,end_mono_ns=boundary+50*MS)
        a["events"][-1].update(source_port=p["source_port"],time_ns=boundary)
        a["samples"][1]["flows"]-=1
        for t in (68*S,71*S):
            a["samples"].append(dict(start_ns=t,end_ns=t+100*MS,flows=int(t==71*S),
                                     errors=0,hubble_end_ns=t+200*MS,agent_ok=True))
        a["observation_counts"]["samples"]=4
        bind_fixture(a)
        a["liaison"]["packets"][-1]["index"]=3
        r=f.evaluate(a,f.slots()[3])
        self.assertEqual(r["window"]["target"]["n"],239)
        self.assertEqual(r["status"],"ok")
        self.assertEqual(r["network"]["forwarded_probes"],5)
        self.assertIn(p["event_id"],[pair["probe"] for pair in r["transmissions"]])
        a["events"][-1]["time_ns"]+=1
        changed=f.evaluate(a,f.slots()[3])
        self.assertEqual(changed["network"]["forwarded_probes"],4)
        self.assertEqual(changed["status"],"failed")
        self.assertEqual(changed["problems"],["negative_visibility"])

    def test_failed_control_blocks_acquisition(self):
        p=seal(bind_fixture(build()))
        c=bind_fixture(build(4,2))
        c["events"][-1]["source_identity"]=89
        c["liaison"]["packets"][-1]["source"]["identity"]=89
        seal(c)
        results,summary,missing=f.reconcile(f.slots(),[p,c])
        r=results[1]
        self.assertEqual(r["status"],"failed")
        self.assertEqual(r["p2"],"CONTROL_OK")
        self.assertEqual(r["network"]["realized_samples"],0)
        self.assertEqual(r["network"]["binding_samples"],2)
        self.assertEqual(r["raw_visibility"]["forwarded"],5)
        self.assertEqual(r["raw_visibility"]["rejected"],1)
        self.assertEqual(r["raw_visibility"]["forwarded_probes"],4)
        self.assertEqual(r["problems"],["negative_visibility"])
        self.assertFalse(summary["available"])
        self.assertEqual(len(missing),40)
        with self.assertRaises(f.Invalid):
            f.reconcile(f.slots(),[p,c,build(1,3,stage="main")])

    def test_control_private_visibility_must_be_reproduced(self):
        pilot=seal(bind_fixture(build()))
        for name in ("forwarded","forwarded_probes","direct","independent_valid","rejected","duplicate"):
            a=seal(bind_fixture(build(4,2)))
            a["private"]["visibility"][name]+=1
            with self.subTest(counter=name),self.assertRaises(f.Invalid):
                f.reconcile(f.slots(),[pilot,a])

    def test_changed_endpoint_without_revision_is_not_attributed(self):
        a=bind_fixture(build())
        a["liaison"]["samples"][1]["cep"]=dict(a["liaison"]["samples"][1]["cep"],rv="R000099")
        a["realizations"]=f.liaison().realiser(a)
        result=f.evaluate(a,f.slots()[0])
        self.assertEqual(f.mode(result),"indeterminate")

    def short_watch(self,*kinds):
        a=bind_fixture(build())
        for i,k in enumerate(kinds,1):
            a["watches"][k]["through_ns"]=a["stop_ns"]-i*MS
        seal(a)
        a["private"]["problems"]=["lifecycle:ValueError"]
        a["private"]["visibility"]=dict(samples=2,forwarded=0,dropped=5,independent=5,direct=0,
            rejected=0,independent_rejected=0,independent_valid=2,duplicate=0,unsupported=0,
            uuid_conflicts=0,collection_errors=0)
        return a

    def test_short_final_coverage_failed_without_pairs(self):
        for kinds in (("policies",),("ata",),("policies","ata")):
            a=self.short_watch(*kinds)
            results,summary,missing=f.reconcile(f.slots(),[a])
            r=results[0]
            self.assertEqual((r["status"],r["p2"],r["causal"]),("failed","REACHABILITY_LOSS","indeterminate"))
            self.assertEqual(r["continuity"]["shortfalls_ns"],{k:i*MS for i,k in enumerate(kinds,1)})
            self.assertEqual(r["paired_denials"],[])
            self.assertIsNone(r["applied_by_ns"])
            self.assertIsNone(r["attribution"])
            self.assertIsNone(r["first_attributed_failure"])
            self.assertTrue(all(r["recovery"].values()))
            self.assertTrue(r["loss_confirmation"])
            self.assertFalse(summary["available"])
            self.assertEqual(len(missing),40)
            with self.assertRaises(f.Invalid):
                f.reconcile(f.slots(),[a,build(4,2)])

    def test_short_coverage_requires_exact_private_concordance(self):
        for key,value in (("problems",[]),("problems",["lifecycle:ValueError","other"]),
                          ("status","ok"),("p2","POLICY_BLOCK_OBSERVED"),("causal","confirmed")):
            a=self.short_watch("ata")
            a["private"][key]=value
            with self.subTest(key=key),self.assertRaises(f.Invalid):
                f.reconcile(f.slots(),[a])
        a=self.short_watch("policies")
        a["private"]["visibility"]["independent"]=4
        with self.assertRaises(f.Invalid):
            f.reconcile(f.slots(),[a])
        a=seal(bind_fixture(build()))
        a["private"]["problems"]=["lifecycle:ValueError"]
        with self.assertRaises(f.Invalid):
            f.reconcile(f.slots(),[a])

    def test_no_other_watch_failures_under_short_coverage(self):
        for key,value in (("contiguous",False),("through_ns",70*S),("changes",{})):
            a=self.short_watch("ata")
            a["watches"]["ata"][key]=value
            with self.subTest(key=key),self.assertRaises(f.Invalid):
                f.reconcile(f.slots(),[a])
        a=self.short_watch("policies")
        a["watches"]["policies"]["changes"][1]["uid"]="U000099"
        with self.assertRaises(f.Invalid):
            f.reconcile(f.slots(),[a])
        a=self.short_watch("ata")
        a["watches"]["pods"]["through_ns"]=a["stop_ns"]-MS
        with self.assertRaises(f.Invalid):
            f.reconcile(f.slots(),[a])

    def test_damaged_packet_evidence_rejected(self):
        a=bind_fixture(build())
        a["liaison"]["packets"][0]["source"]["uid"]="U000011"
        with self.assertRaises(f.Invalid):
            f.evaluate(a,f.slots()[0])


class TestFlux(unittest.TestCase):
    def setUp(self):
        mock=patch.object(f,"liaison",return_value=LiaisonFictive)
        mock.start()
        self.addCleanup(mock.stop)

    def evaluate(self,a):
        return f.evaluate(a,f.slots()[a["trial"]-1])

    def replay(self,*attempts,instrument=False):
        return f.reconcile(f.slots(),attempts,instrument)

    def test_journal_of_new_trials_only(self):
        for version in ("2.2-kind","2.3-kind","2.4-kind",None):
            a=build()
            a["version"]=version
            with self.assertRaises(f.Invalid):
                self.replay(a)
        a=build()
        del a["origin"]
        with self.assertRaises(f.Invalid):
            self.replay(a)
        a=build()
        a["origin"]["version"]="2.3-kind"
        with self.assertRaises(f.Invalid):
            self.replay(a)

    def test_filiation_cannot_be_substituted(self):
        for name,value in (("campaign","other"),("version","2.4-kind"),("phase","instrument"),
                           ("stage","main"),("trial",4),("retry_of","A000001")):
            a=seal(build())
            a["origin"][name]=value
            with self.subTest(name=name),self.assertRaises(f.Invalid):
                self.replay(a)
        a=seal(build())
        del a["origin"]["version"]
        with self.assertRaises(f.Invalid):
            self.replay(a)

    def test_direct_and_indirect_require_brackets(self):
        for direct in (True,False):
            a=build(direct=direct)
            result=self.evaluate(a)
            self.assertEqual(result["p2"],"POLICY_BLOCK_OBSERVED")
            self.assertEqual(result["status"],"ok")
            self.assertEqual(f.mode(result),"direct" if direct else "indirect_attributed")
            self.assertEqual(len(result["attribution"]["pairs"]),5)
            self.assertTrue(all(result["recovery"].values()))
            a["events"][-1]["denied"]=True
            changed=self.evaluate(a)
            self.assertEqual((changed["p2"],changed["status"],f.mode(changed)),
                             ("REACHABILITY_LOSS","failed","indeterminate"))
            self.assertTrue(all(changed["recovery"].values()))

    def test_no_loss_alone(self):
        a=build()
        for e in a["events"]:
            e["denied"]=True
        obj=self.evaluate(a)
        self.assertEqual(obj["network"]["denied_probes"],0)
        self.assertEqual(obj["status"],"failed")
        self.assertIsNotNone(obj["loss_confirmation"])

    def test_wrong_rule_or_ambiguous_never_counts(self):
        for key,val in (("ambiguous",True),("direction","EGRESS"),("policy_uid","U000007"),
                        ("reason","OTHER"),("source_uid","U000002"),("source_port",2048)):
            a=build(direct=True)
            a["events"][0][key]=val
            with self.subTest(key=key):
                self.assertEqual(self.evaluate(a)["p2"],"REACHABILITY_LOSS")

    def test_duplicate_event_or_probe(self):
        for name in ("probes","events"):
            a=build()
            a[name][-1]=dict(a[name][0])
            with self.assertRaises(f.Invalid):
                self.evaluate(a)

    def test_wrong_timeline(self):
        for name,change in (("samples",dict(start_ns=12*S,end_ns=12149*MS)),
                            ("samples",dict(start_ns=9*S,end_ns=9*S+MS))):
            a=build()
            a[name][0].update(**change,hubble_end_ns=13*S)
            with self.assertRaises(f.Invalid):
                self.evaluate(a)
        a=build()
        a["policy"]["decision_ns"]=10*S
        with self.assertRaises(f.Invalid):
            self.evaluate(a)

    def test_observation_projection_disagreement(self):
        a=build()
        with patch.object(LiaisonFictive,"verifier",return_value=dict(
                samples=a["samples"],events=[],realizations=[])),self.assertRaises(f.Invalid):
            self.evaluate(a)

    def test_control_needs_five_verified_forwards(self):
        a=build(4)
        r=self.evaluate(a)
        self.assertEqual(r["status"],"ok")
        self.assertEqual(r["network"]["forwarded_probes"],5)
        a["events"][0]["denied"]=True
        r=self.evaluate(a)
        self.assertEqual(r["network"]["forwarded"],5)
        self.assertEqual(r["network"]["forwarded_probes"],4)
        self.assertEqual(r["status"],"failed")

    def test_lost_recovery(self):
        a=build()
        for p in a["probes"]:
            if p["flow"]=="target_health" and p["start_utc_ns"]>71*S:
                p.update(rc=5,status="TIMEOUT",error="timeout")
        r=self.evaluate(a)
        self.assertEqual(r["p2"],"POLICY_BLOCK_OBSERVED")
        self.assertEqual(r["status"],"failed")
        self.assertIsNone(r["recovery"]["target_health"])

    def test_instrument_isolated(self):
        a=seal(build(instrument=True))
        _,summary,pending=self.replay(a,instrument=True)
        self.assertTrue(summary["instrument_passed"])
        self.assertFalse(summary["available"])
        self.assertEqual((summary["pilot"]["planned"],len(pending)),(1,40))
        with self.assertRaises(f.Invalid):
            self.replay(a)
        with self.assertRaises(f.Invalid):
            self.replay(a,build(4,2,instrument=True),instrument=True)

    def test_control_then_main(self):
        p=seal(build())
        q=seal(build(4,2))
        m=seal(build(1,3,stage="main"))
        _,summary,missing=self.replay(p,q,m)
        self.assertEqual(summary["main"]["completed"],1)
        self.assertTrue(summary["available"])
        self.assertEqual(len(missing),39)
        self.assertEqual(missing[0]["trial"],2)

    def test_raw_transmissions_distinct_from_probes(self):
        a=build(4)
        second=dict(a["events"][0],event_id="H000099",time_ns=a["events"][0]["time_ns"]+MS)
        a["events"].append(second)
        a["samples"][1]["flows"]+=1
        a["observation_counts"].update(flows=6,events=6)
        result=self.evaluate(a)
        self.assertEqual((result["network"]["forwarded"],result["network"]["forwarded_probes"]),(6,5))

    def test_censorship_closes_pilot(self):
        a=build()
        last=[p for p in a["probes"] if p["rc"]==5][-1]
        last.update(status="OK",rc=0,error=None,http=200)
        seal(a)
        self.assertEqual(a["private"]["status"],"censored")
        retry=build(index=2)
        retry["origin"]["retry_of"]=a["id"]
        with self.assertRaises(f.Invalid):
            self.replay(a,retry)

    def test_discontinuous_schedule_and_changed_watch(self):
        a=build()
        a["probes"][19]["scheduling_lag_ns"]=2
        with self.assertRaises(f.Invalid):
            self.evaluate(a)
        a=build()
        a["watches"]["pods"]["contiguous"]=False
        with self.assertRaises(f.Invalid):
            self.evaluate(a)

    def test_exact_duplicate_under_new_stage(self):
        a=seal(build())
        b=seal(build(4,2))
        m=dict(a,id="A000003",stage="main",origin=dict(a["origin"],stage="main"))
        with self.assertRaisesRegex(f.Invalid,"réutilisée"):
            self.replay(a,b,m)

    def test_control_requires_positive_and_main_both(self):
        with self.assertRaises(f.Invalid):
            self.replay(build(4))
        with self.assertRaises(f.Invalid):
            self.replay(seal(build()),build(1,2,stage="main"))
        fail=build()
        fail["events"][0]["denied"]=True
        seal(fail)
        for n in (1,4):
            with self.assertRaises(f.Invalid):
                self.replay(fail,build(n,2))

    def test_invalid_is_retained_and_retry_link_required(self):
        a=seal(incident())
        b=seal(build(index=2))
        with self.assertRaises(f.Invalid):
            self.replay(a,b)
        b["origin"]["retry_of"]=a["id"]
        _,summary,_=self.replay(a,b)
        self.assertEqual(summary["pilot"]["counts"],dict(ok=1,invalid=1))
        self.assertEqual(summary["retries"],1)

    def test_private_status_must_agree(self):
        a=seal(build())
        a["private"]["visibility"]["forwarded"]+=1
        with self.assertRaises(f.Invalid):
            self.replay(a)

    def test_all_outputs_and_empty_export(self):
        for cases in ([],[seal(build()),seal(build(4,2))]):
            with tempfile.TemporaryDirectory() as tmp:
                src=Path(tmp)/"source"
                out=Path(tmp)/"calcul"
                src.mkdir()
                for name,rows in (("plan",f.slots()),("attempts",cases)):
                    (src/(name+".jsonl")).write_text("".join(json.dumps(x)+"\n" for x in rows))
                f.run(src,out)
                def rows(name):
                    with (out/(name+".csv")).open() as fo:
                        return list(csv.DictReader(fo))
                self.assertEqual(len(rows("flows")),8*len(cases))
                self.assertEqual(len(rows("links")),5*len(cases))
                self.assertEqual(len(rows("strata")),6)
                self.assertEqual(len(rows("missing")),40)
                self.assertEqual(len(rows("attempts")),len(cases))
                self.assertIn("P2",(out/"P2.md").read_text())
                if cases:
                    self.assertTrue(any(x["checkpoint"]=="recovered" for x in rows("timeline")))
                    self.assertTrue(any(x["checkpoint"]=="attribution" and x["measured"]=="1"
                                        for x in rows("times")))


if __name__=="__main__":
    unittest.main()
