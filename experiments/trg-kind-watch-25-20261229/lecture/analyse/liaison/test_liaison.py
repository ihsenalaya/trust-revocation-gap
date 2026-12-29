"""Cas construits hors réseau et hors collecte, uniquement en mémoire."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest


def here(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(name+".py"))
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pr=here("projeter")
pub=here("verifier")
S=1_000_000_000


class Aliases:
    def __init__(self):
        self.ids={}

    def __call__(self,k,x):
        if x is None:
            return None
        values=self.ids.setdefault(k,{})
        n=values.setdefault(x,len(values)+1)
        return n if k in ("identity","endpoint") else f"{k}{n:06d}"

    def rel(self,t):
        return t


def obj(name):
    return dict(name=name,namespace="synthetic",uid="uid-"+name,resourceVersion="rv-"+name)


def machine(role,epid,identity,selected=False):
    meta=dict(obj(role),labels={})
    if selected:
        meta["labels"]={pr.ROLE:"true"}
    pod=dict(kind="Pod",metadata=meta,spec=dict(nodeName="node-"+role),
             status=dict(containerStatuses=[dict(containerID="runtime-"+role,ready=True,restartCount=0,
                    state=dict(running={}))],podIP="network-"+role,hostIP="host-"+role,phase="Running"))
    owner=dict(apiVersion="v1",kind="Pod",name=role,uid=meta["uid"])
    cm=dict(obj("cep-"+role),name=role,ownerReferences=[owner])
    state=dict(id=epid,state="ready",identity=dict(id=identity),
               networking=dict(node="host-"+role,addressing=[dict(ipv4="network-"+role)]))
    state["external-identifiers"]={"cni-attachment-id":"attachment-"+role}
    return pod,dict(kind="CiliumEndpoint",metadata=cm,status=state)


def api_policy():
    return dict(kind="NetworkPolicy",metadata=obj("isolation"),
                spec=dict(podSelector=dict(matchLabels={pr.ROLE:"true"}),policyTypes=["Ingress","Egress"]))


def rule(ingress):
    meta=api_policy()["metadata"]
    tags={k:meta[k] for k in ("uid","namespace","name")}
    tags["derived-from"]="NetworkPolicy"
    return dict(Ingress=ingress,Priority=0,Node=False,Tier=200,Authentication=None,Log={},
                Verdict=0,DefaultDeny=True,L3=None,L4=None,
                Subject=dict(matchLabels={pr.NS:"synthetic",pr.SELECT:"true"}),
                Labels=[dict(key="io.cilium.k8s.policy."+k,source="k8s",value=v) for k,v in tags.items()])


def snapshot(start,control):
    p,c=machine("target",77,101,not control)
    cp,cc=machine("client",78,102)
    special={"tier":255,"port":0,"protocol":"ANY","l7-rules":[{pr.HOST:{"priority":10}}]}
    item={"rule":json.dumps(special),"derived-from-rules":[[pr.LOCAL]],"rules-by-selector":{pr.HOST:[[pr.LOCAL]]}}
    realized={"policy-revision":12,"policy-enabled":"none" if control else "both","id":101,
              "allowed-ingress-identities":[] if control else [1],"allowed-egress-identities":None,
              "l4":dict(ingress=[] if control else [item],egress=[])}
    endpoint=dict(id=77,status=dict(state="ready",identity=dict(id=101),
        networking=dict(addressing=[dict(ipv4="network-target")]),
        policy=dict(spec=copy.deepcopy(realized),realized=realized)))
    endpoint["status"]["external-identifiers"]={"cni-attachment-id":"attachment-target"}
    return dict(start_ns=start,end_ns=start+S,errors=[],agent="agent",node_ip="host-target",pod=p,client_pod=cp,
                cep=c,client_cep=cc,endpoint=[endpoint],flows=[],
                repository=dict(revision=12,policy=[] if control else [rule(True),rule(False)]),
                policy_list=dict(kind="NetworkPolicyList",metadata=dict(resourceVersion="listing"),
                                 items=[] if control else [api_policy()]))


def project(change=None,control=False,tagged=False):
    a=Aliases()
    raw=[snapshot(S,control),snapshot(5*S,control)]
    f=dict(uuid="packet",source=dict(pod_name="client",namespace="synthetic",identity=102),
           destination=dict(pod_name="target",namespace="synthetic",identity=101,ID=77))
    raw[-1]["flows"]=[f]
    before=dict(pods=dict(items=copy.deepcopy([raw[0]["pod"],raw[0]["client_pod"]])))
    if change:
        change(raw,f)
    ids={role:dict(name=a("P",role),uid=a("U","uid-"+role),ip=a("I","network-"+role),
                   node=a("N","node-"+role)) for role in ("target","client","witness")}
    meta=dict(cilium=dict(local=dict(uid="agent",node="node-target")))
    active=api_policy()["metadata"]
    policy=None if control else dict(uid=a("U",active["uid"]),name=a("P",active["name"]),
           namespace=a("Z","synthetic"),rv=a("R",active["resourceVersion"]),creation_ns=[1,2])
    list_rules=[dict(name=policy["name"],namespace=policy["namespace"],uid=policy["uid"],
                     tagged_uid=True,network_policy=True,consistent=True)] if tagged else []
    event=dict(event_id=a("H","packet"),time_ns=3*S,direction="EGRESS" if control else "INGRESS",
               protocol="TCP",verdict="FORWARDED" if control else "DROPPED",dest_port=8080,source_port=10001,
               reason=None if control else "POLICY_DENIED",policy_uid=policy["uid"] if tagged else None,
               denied_rules=list_rules,ambiguous=False,conflicting_direction=False,
               source_uid_explicit=False,dest_uid_explicit=False,source_uid=ids["client"]["uid"],
               dest_uid=ids["target"]["uid"],source_ip=ids["client"]["ip"],dest_ip=ids["target"]["ip"],
               node=ids["target"]["node"],endpoint=a("endpoint",f["destination"].get("ID")),
               identity=a("identity",f["destination"].get("identity")))
    samples=[dict(start_ns=r["start_ns"],end_ns=r["end_ns"],hubble_end_ns=r["end_ns"]+S,errors=0,
                  agent_ok=True,flows=len(r["flows"])) for r in raw]
    data=dict(id="A000003",version="2.5-kind",origin=dict(version="2.5-kind"),namespace=a("Z","synthetic"),
              t0=[0,5],policy=policy,identities=ids,identities_after=ids,identities_final=ids,
              agent_unchanged=True,events=[event],samples=samples,deletion=None if control else dict(start_ns=62*S))
    data["liaison"]=pr.projeter(a,raw,meta,None if control else api_policy(),ids,events=data["events"],before=before)
    rows=data["realizations"]=pub.realiser(data)
    taken=len(samples) if not control else 0
    data["observation_counts"]=dict(realized=len(rows),realization_rejected=taken-len(rows))
    return data


def bracket(a):
    return pub.encadrer(a["events"][0],a,pub.verifier(a))


class Binding(unittest.TestCase):
    def test_old_or_unversioned_inputs_rejected_before_results(self):
        for location in ("origin","version"):
            for previous in ("2.2-kind","2.3-kind","2.4-kind",None):
                a=project(control=True)
                (a["origin"] if location=="origin" else a)["version"]=previous
                with self.subTest(field=location,version=previous),self.assertRaises(ValueError):
                    pub.verifier(a)
        a=project(control=True)
        a.pop("origin")
        with self.assertRaises(ValueError):
            pub.verifier(a)

    def test_control_empty_repository_and_no_l4(self):
        def nulls(rows,f):
            for row in rows:
                row["repository"]["policy"]="null"
                for kind in ("spec","realized"):
                    row["endpoint"][0]["status"]["policy"][kind]["l4"]=None
        a=project(nulls,control=True)
        self.assertTrue(pub.transmission(a["events"][0],a,pub.verifier(a)))
        b=project(nulls)
        self.assertIsNone(bracket(b))

    def test_zero_endpoint_or_identity_not_usable_for_control(self):
        for key in ("ID","identity"):
            a=project(lambda r,f:f["destination"].update({key:0}),control=True)
            self.assertFalse(pub.transmission(a["events"][0],a,pub.verifier(a)))

    def test_control_missing_repository_or_direction_cannot_prove_transfer(self):
        for change in (lambda rows,f:rows[0]["repository"].pop("policy"),
                       lambda rows,f:rows[0]["repository"]["policy"].append(rule(True)),
                       lambda rows,f:rows[0]["policy_list"]["items"].append(api_policy())):
            a=project(change,control=True)
            self.assertFalse(pub.transmission(a["events"][0],a,pub.verifier(a)))

    def test_attachment_without_pod_name(self):
        a=project()
        self.assertEqual(len(a["realizations"]),2)
        proof=bracket(a)
        self.assertEqual(proof["sample_indices"],[0,1])
        self.assertEqual(proof["method"],"independent")
        self.assertIsNone(a["events"][0]["policy_uid"])
        self.assertEqual(proof["policy_uid"],a["policy"]["uid"])

    def test_direct_is_also_bracketed(self):
        self.assertEqual(bracket(project(tagged=True))["method"],"direct")
        a=project(lambda r,f:r[0].pop("client_cep"),tagged=True)
        self.assertIsNone(bracket(a))

    def test_no_withdrawal(self):
        a=project()
        a["deletion"]=None
        self.assertIsNone(bracket(a))

    def test_attachment_required_even_with_name(self):
        def remove(rows,f):
            ids=rows[0]["endpoint"][0]["status"]["external-identifiers"]
            ids["pod-name"]="target"
            ids.pop("cni-attachment-id")
        self.assertIsNone(bracket(project(remove)))

    def test_inconsistent_pod_name(self):
        self.assertIsNone(bracket(project(lambda r,f:r[0]["endpoint"][0]["status"]["external-identifiers"]
                                  .update({"pod-name":"other"}))))

    def test_each_endpoint_link_is_necessary(self):
        for key in ("cep","pod","client_pod","client_cep","node_ip","endpoint","policy_list","repository"):
            with self.subTest(key=key):
                self.assertIsNone(bracket(project(lambda r,f:r[0].pop(key))))

    def test_wide_pair(self):
        def move(rows,f):
            rows[1].update(start_ns=20*S+1,end_ns=21*S+1)
        self.assertIsNone(bracket(project(move)))

    def test_no_skipping_one_bad_observation(self):
        def gap(rows,f):
            s=snapshot(3*S,False)
            s.pop("endpoint")
            rows.insert(1,s)
        a=project(gap)
        self.assertEqual(len(a["realizations"]),2)
        self.assertIsNone(bracket(a))

    def test_margins_and_width_are_inclusive(self):
        for t,ok in ((2*S+4_999_999,False),(2*S+5_000_000,True),
                     (5*S-5_000_000,True),(5*S-4_999_999,False)):
            a=project()
            a["events"][0]["time_ns"]=t
            self.assertEqual(bool(bracket(a)),ok)
        def move(rows,f):
            rows[1].update(start_ns=20*S,end_ns=21*S)
        self.assertTrue(bracket(project(move)))

    def test_both_pod_and_cep_versions_stable(self):
        for k in ("pod","client_pod","cep","client_cep"):
            with self.subTest(key=k):
                a=project(lambda r,f:r[1][k]["metadata"].update(resourceVersion="new"))
                self.assertEqual(len(a["realizations"]),2)
                self.assertIsNone(bracket(a))

    def test_changed_agent_and_policy_rv(self):
        self.assertIsNone(bracket(project(lambda r,f:r[0].update(agent="another"))))
        self.assertIsNone(bracket(project(lambda r,f:r[1]["policy_list"]["items"][0]["metadata"]
                                          .update(resourceVersion="new"))))

    def test_pod_container_and_owner_api(self):
        for key in ("pod","client_pod"):
            for mutation in (dict(ready=False),dict(state={}),dict(restartCount=1),dict(containerID="other")):
                with self.subTest(role=key,mutation=mutation):
                    a=project(lambda r,f:r[0][key]["status"]["containerStatuses"][0].update(mutation))
                    self.assertIsNone(bracket(a))
        for key in ("cep","client_cep"):
            a=project(lambda r,f:r[0][key]["metadata"]["ownerReferences"][0].update(apiVersion="other"))
            self.assertIsNone(bracket(a))
        a=project(lambda r,f:r[1]["client_pod"]["metadata"]["labels"].update({pr.ROLE:"false"}))
        self.assertIsNone(bracket(a))

    def test_rules_order_irrelevant_after_origin(self):
        a=project(lambda r,f:r[1]["repository"]["policy"].reverse())
        self.assertTrue(bracket(a))
        a=project(lambda r,f:r[1]["policy_list"]["items"][0]["spec"].update(ingress=[]))
        self.assertIsNone(bracket(a))

    def test_source_endpoint_if_supplied(self):
        for eid,ok in ((0,True),(78,True),(79,False),(-1,False)):
            with self.subTest(eid=eid):
                a=project(lambda r,f:f["source"].update(ID=eid))
                self.assertEqual(bool(bracket(a)),ok)

    def test_control_disabled(self):
        def change(rows,f):
            for k in ("spec","realized"):
                rows[0]["endpoint"][0]["status"]["policy"][k]["policy-enabled"]="ingress"
        a=project(change,control=True)
        self.assertFalse(pub.transmission(a["events"][0],a,pub.verifier(a)))

    def test_ceps_must_match_owner_host_and_network(self):
        for k in ("cep","client_cep"):
            for change in (lambda c:c["metadata"]["ownerReferences"][0].update(uid="bad"),
                           lambda c:c["status"]["networking"].update(node="other"),
                           lambda c:c["status"]["networking"]["addressing"][0].update(ipv4="other"),
                           lambda c:c["status"].update(state="not-ready")):
                self.assertIsNone(bracket(project(lambda r,f:change(r[1][k]))))

    def test_id_mandatory_in_packet(self):
        self.assertIsNone(bracket(project(lambda r,f:f["destination"].pop("ID"))))
        self.assertIsNone(bracket(project(lambda r,f:f["destination"].update(ID=89))))
        for side in ("source","destination"):
            self.assertIsNone(bracket(project(lambda r,f:f[side].pop("identity"))))
            self.assertIsNone(bracket(project(lambda r,f:f[side].update(identity=888))))

    def test_conflicting_policies(self):
        self.assertIsNone(bracket(project(lambda r,f:r[0]["policy_list"]["items"].append(api_policy()))))
        self.assertIsNone(bracket(project(lambda r,f:r[0]["repository"]["policy"][1]["Labels"][0]
                                          .update(value="other-origin"))))

    def test_rules_must_be_directional_and_equivalent(self):
        for update in (dict(Ingress=True),dict(DefaultDeny=False),dict(Tier=1),
                       dict(L3={}),dict(L4=[]),dict(Verdict=9),dict(Node=True)):
            with self.subTest(change=update):
                self.assertIsNone(bracket(project(lambda r,f:r[0]["repository"]["policy"][1].update(update))))
        self.assertIsNone(bracket(project(lambda r,f:r[0]["repository"]["policy"].append(rule(False)))))

    def test_extra_or_wrong_selector(self):
        for k in ("unknown",pr.NS,pr.SELECT):
            self.assertIsNone(bracket(project(lambda r,f:r[0]["repository"]["policy"][0]
                                              ["Subject"]["matchLabels"].update({k:"bad"}))))

    def test_policy_spec_revision_and_allowance(self):
        for field,value in (("id",104),("policy-enabled","ingress"),("policy-revision",13),
                            ("allowed-ingress-identities",[102]),("allowed-egress-identities",[102])):
            def change(r,f):
                policy=r[0]["endpoint"][0]["status"]["policy"]
                for k in ("spec","realized"):
                    policy[k][field]=value
            self.assertIsNone(bracket(project(change)))
        self.assertIsNone(bracket(project(lambda r,f:r[0]["endpoint"][0]["status"]["policy"]["spec"].clear())))

    def test_l4_exception(self):
        def change(rows,f):
            policy=rows[0]["endpoint"][0]["status"]["policy"]
            for k in ("spec","realized"):
                policy[k]["l4"]["ingress"][0]["derived-from-rules"]=[["other"]]
        self.assertIsNone(bracket(project(change)))

    def test_forwarded_control_identity(self):
        a=project(control=True)
        self.assertEqual(a["realizations"],[])
        self.assertTrue(pub.transmission(a["events"][0],a,pub.verifier(a)))
        b=project(lambda r,f:f["source"].update(identity=77),control=True)
        self.assertFalse(pub.transmission(b["events"][0],b,pub.verifier(b)))

    def test_recomputed_rows_and_events(self):
        for alter in (lambda a:a["realizations"][0].update(revision=42),
                      lambda a:a["liaison"]["samples"][0]["cep"].update(attachment=None),
                      lambda a:a["events"][0].update(endpoint_explicit=False),
                      lambda a:a["liaison"]["packets"].pop()):
            a=project()
            alter(a)
            with self.assertRaises(ValueError):
                pub.verifier(a)

    def test_no_raw_values_and_no_mutation(self):
        a=project()
        before=copy.deepcopy(a)
        self.assertTrue(bracket(a))
        self.assertEqual(before,a)
        raw=json.dumps(a)
        for word in ("uid-target","host-target","network-client","attachment-target","synthetic",pr.LOCAL,pr.HOST):
            self.assertNotIn(word,raw)


if __name__=="__main__":
    unittest.main()
