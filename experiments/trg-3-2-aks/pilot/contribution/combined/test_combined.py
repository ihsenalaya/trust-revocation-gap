"""Local assertions only. No acquisition and no request to a cluster."""
from pathlib import Path
import copy
import json
import subprocess
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import review_combined as K
from review_combined import C,B,S,pack

def build(mode="absent",slot=1,combined=True):
    return (C if combined else B).render("nv32h-01-"+str(slot),["aks-demo-0","aks-demo-1"],
            "lab.azurecr.io","contrast-01"+("-c" if combined else ""),mode)

def policy():
    m=dict(namespace="trg31-hc-a",uid="0"*36,resourceVersion="25",name=C.POLICY,
           ownerReferences=[dict(name="assessment",uid="a",controller=True,kind="ArtifactTrustAssessment",
                                  apiVersion="trust.trustgap.io/v1alpha1")],
           labels={"trg31.io/target":"target","trg31.io/manager":"controller31",
                   "trg31.io/assessment":"a","trg31.io/workload":"w"})
    return dict(kind="NetworkPolicy",apiVersion="networking.k8s.io/v1",metadata=m,
        spec=dict(podSelector=dict(matchLabels={"trg31.io/target":"target"}),policyTypes=["Ingress","Egress"]))

class Cases(unittest.TestCase):
    def test_isolated_render(self):
        for mode in ("absent","passive"):
            initial=build(mode,combined=False)
            additional=build(mode)
            script=additional["run.sh"]
            subprocess.run(["bash","-n"],input=script,check=True)
            for cmd in (b"bridge restore",b"bridge withdraw",b"issue renew",b"kubectl apply"):
                self.assertNotIn(cmd,script)
            for cmd in (b"policy_active",b"policy_released",b"selected_now before",
                        b"watch_target",b"ack_grant",b"$d.data.operational==\"applied\""):
                self.assertIn(cmd,script)
            base,doc=[json.loads(d["case.json"]) for d in (initial,additional)]
            self.assertEqual(B.sha(script),doc["contrast"]["script_sha256"])
            self.assertTrue(doc["controlImage"].endswith("/trg/d32-control@"+C.IMAGE))
            self.assertFalse(doc["contrast"]["counted"])
            for k in ("witness","client","timer0","timer1","source","leaf","nodes","position","reader"):
                self.assertEqual(doc[k],base[k])
            rules=[]
            for obj in doc["setup"]:
                if obj["kind"]!="Role":continue
                keep=[]
                for r in obj["rules"]:
                    if "networking.k8s.io" in r["apiGroups"]:
                        self.assertEqual(obj["metadata"]["namespace"],"trg31-hc-a")
                        rules.append(r)
                    else:keep.append(r)
                obj["rules"]=keep
            self.assertEqual(doc["setup"],base["setup"])
            self.assertEqual(len(rules),2)
            self.assertEqual(rules[0]["verbs"],["create"])
            self.assertEqual(rules[1]["verbs"],["get","update","delete"])
            self.assertEqual(rules[1]["resourceNames"],[C.POLICY])
            self.assertEqual(initial,build(mode,combined=False))

    def test_refuse_non_ebpf(self):
        with self.assertRaises(ValueError):build(slot=2)

    def test_ownership(self):
        def verify(p):
            return K.check_policy(p,"trg31-hc-a","a","w")
        self.assertEqual(verify(policy()),("0"*36,"25"))
        for field in ("namespace","name","owner","labels","port","subject","direction"):
            x=policy()
            m=x["metadata"]
            if field in ("namespace","name"):m[field]="other"
            if field=="owner":m["ownerReferences"][0]["uid"]="b"
            if field=="labels":m["labels"]["trg31.io/workload"]="other"
            if field=="subject":x["spec"]["podSelector"]={}
            if field=="port":x["spec"]["egress"]=[{}]
            if field=="direction":x["spec"]["policyTypes"]=["Ingress"]
            with self.assertRaises(ValueError):verify(x)

    def test_replacement(self):
        who=dict(name="target-test",uid="u",namespace="trg31-hc-a")
        f={"selected-"+key+".json":pack(dict(who,rv="3",pod_rv="1",link="r"))
            for key in ("initial","before","active","released","after")}
        f["target.start.json"]=pack(who)
        f["selected.events.jsonl"]=b""
        f["selected.window.json"]=pack(dict(begin=0,end=82*S))
        K.selected(f,"r",S,"u")
        for event,uid in (("ADDED","u"),("MODIFIED","other"),("DELETED","u"),("ERROR","u")):
            f["selected.events.jsonl"]=pack(dict(type=event,uid=uid,link="r",target="target",
                                                 terminating=False,rv="4"))
            with self.assertRaises(ValueError):K.selected(f,"r",S,"u")
        f["selected.events.jsonl"]=b""
        f["selected.window.json"]=pack(dict(begin=0,end=80*S))
        with self.assertRaises(ValueError):K.selected(f,"r",S,"u")

    def test_assignment(self):
        def arm(slot,combined=False):
            doc=json.loads(build(slot=slot,combined=combined)["case.json"])
            row=dict(doc["position"],arm=doc["contrast"]["treatment"],verdict="PASS",target_during_ok=2)
            return dict(row=row,conditions="pair",common="same",start=90*S*(3 if combined else slot),
                        ids={doc["contrast"]["id"]})
        a,b,c=arm(1),arm(2),arm(1,True)
        self.assertFalse(K.compare(a,b,c)["counted"])
        for change in (dict(common="other"),dict(start=180*S),dict(ids=a["ids"])):
            with self.assertRaises(ValueError):K.compare(a,b,dict(c,**change))

    def test_policy_events(self):
        p=policy()
        newer=copy.deepcopy(p)
        newer["metadata"]["resourceVersion"]="26"
        s=C.runner(B.runner("absent"))
        part=s.split('if [[ $role == "$ns-np" ]];then',1)[1]
        query=part.split('--arg space "$ns" \'',1)[1].split("' \"$run/$role.events",1)[0]
        created=dict(type="ADDED",object=p)
        deleted=dict(type="DELETED",object=newer)
        def check(events):
            return subprocess.run(["jq","-se","--arg","p",C.POLICY,"--arg","space","trg31-hc-a",query],
                input=b"\n".join(pack(x) for x in events),stdout=subprocess.PIPE).returncode
        self.assertEqual(check([created,dict(type="BOOKMARK"),deleted]),0)
        self.assertEqual(check([created]),1)
        self.assertEqual(check([created,dict(type="ERROR"),deleted]),1)
        newer["metadata"]["uid"]="9"*36
        self.assertEqual(check([created,deleted]),1)

    def test_api_list(self):
        body=(C.HERE/"guard.sh").read_text()
        command=body.split('--arg t "$tgt" \'',1)[1].split("' >\"$run/selected-",1)[0]
        pod=dict(metadata=dict(name="target-test",namespace="trg31-hc-a",uid="u",resourceVersion="one",
            labels={"trg32.io/link":"r","trg31.io/target":"target","trg32.io/role":"target"}))
        data=dict(apiVersion="v1",kind="PodList",items=[pod],metadata=dict(resourceVersion="two"))
        def verify(change):
            return subprocess.run(["jq","-ce","--arg","r","r","--arg","n","trg31-hc-a",
               "--arg","t","target-test","--arg","uid","u",command],
                input=pack(dict(data,**change)),stdout=subprocess.PIPE)
        checked=json.loads(verify({}).stdout)
        self.assertEqual(checked["rv"],"two")
        self.assertEqual(checked["pod_rv"],"one")
        for bad in (dict(items=[pod,pod]),dict(kind="List"),dict(metadata={"resourceVersion":""}),
                    dict(metadata={"resourceVersion":"two","continue":"partial"})):
            self.assertNotEqual(verify(bad).returncode,0)

if __name__=="__main__":unittest.main()
