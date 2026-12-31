"""Synthetic fixtures only. No cluster, client, server or credentials."""
import copy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import paths as x
import test_guard as tg
from guard import p


def fixture():
    a,old = tg.fixture()
    d = old["before"]
    d.update(pods=[],slices=[],api_destinations=["10.2.0.10"],webhook_sources=["10.2.0.11"],
             services=list(x.services(a)))
    for i,svc in enumerate(d["services"]):
        svc["metadata"].update(uid="svc"+str(i),resourceVersion="a")
        ip="10.1.0."+str(i+1)
        svc["spec"].update(clusterIP=ip,clusterIPs=[ip])
    for i,q in enumerate(x.extra(a,d)):
        q["metadata"].update(uid="pol"+str(i),resourceVersion="b")
        d["policies" if q["kind"]=="NetworkPolicy" else "cilium"].append(q)
    x.check(a,d)
    d["before"]=copy.deepcopy(d)
    d["logs"]={role:[] for role in x.ORDER}
    def event(role,kind,**kw):
        d["logs"][role].append(dict(event=kind,run=a.run,role=role,**kw))
    placed=()
    for stage,roles in x.STAGES.items():
        known=x.bind(a,d,placed)
        for role in roles:
            row=x.pod(a,d,role,known)
            uid="pod-"+role
            row["metadata"].update(uid=uid,resourceVersion="1")
            spec=row["spec"]
            spec.update(nodeName=spec["nodeSelector"]["kubernetes.io/hostname"])
            c=spec["containers"][0]
            isload=role=="load"
            ip="10.3.0."+str(len(d["pods"])+1)
            row.update(status=dict(podIP=ip,phase="Succeeded" if isload else "Running",
            containerStatuses=[dict(name="probe",containerID="containerd://"+role,imageID=c["image"],restartCount=0,
                    state=dict(terminated=dict(exitCode=0)) if isload else {},ready=not isload)]))
            d["pods"].append(row)
            for svc in d["services"]:
                if svc["spec"]["selector"][p.ROLE]!=role:
                    continue
                m=svc["metadata"]
                d["slices"].append(dict(addressType="IPv4",metadata=dict(namespace=p.LAB,
                    labels={"kubernetes.io/service-name":m["name"]},
                    ownerReferences=[dict(kind="Service",uid=m["uid"],name=m["name"])]),
                    ports=[dict(protocol="TCP",port=svc["spec"]["ports"][0]["targetPort"])],
                    endpoints=[dict(targetRef=dict(kind="Pod",namespace=p.LAB,uid=uid,name="path-"+role),
                                    conditions=dict(ready=True),addresses=[ip])]))
            event(role,"begin",start=0)
            tests=json.loads(c["env"][0]["value"])["tests"]*3
            for i,(name,addr,port,peer,target,allow) in enumerate(tests):
                event(role,"sample",seq=i,path=name,observed="echo" if allow else "timeout",
                      start=(15+i)*10**9,end=(15+i)*10**9+750000000)
                if allow:
                    event(peer,"reply",ticket="BG32:"+a.run+":"+role+":"+str(i),port=target)
            event(role,"end",count=len(tests))
        placed+=roles
    return a,d


class Paths(unittest.TestCase):
    def test_selectors(self):
        a,d=fixture()
        self.assertEqual(len(d["policies"]),17)
        self.assertEqual(len(d["cilium"]),4)
        for role,cnp in zip(x.SIDES,d["cilium"][-2:]):
            self.assertEqual(cnp["spec"]["endpointSelector"],dict(matchLabels=p.match(a,role)))
            self.assertEqual(cnp["spec"]["egressDeny"],[{"toCIDR":[x.g.METADATA]},{"toEntities":["host","remote-node"]}])
        for q in d["pods"]:
            self.assertNotIn(p.MARK,q["metadata"]["labels"])
            self.assertFalse(q["spec"]["automountServiceAccountToken"])
            self.assertEqual(q["spec"]["containers"][0]["image"],a.registry+p.PIN)
            for step in json.loads(q["spec"]["containers"][0]["env"][0]["value"])["tests"]:
                self.assertIn(step[1],{v["status"]["podIP"] for v in d["pods"]}|
                              {v["spec"]["clusterIP"] for v in d["services"]})
        compile(x.WIRE,"wires.py","exec")

    def test_verified(self):
        a,d=fixture()
        report=x.verify(a,d)
        self.assertEqual(report["control"],"PASS",report)
        self.assertEqual(report["counts"],dict(echo=36,timeout=30))
        witness = [r for r in d["logs"]["load"] if r.get("path","").startswith("backend-")]
        self.assertEqual(len(witness),6)
        self.assertTrue(all(r["observed"]=="echo" for r in witness))
        self.assertFalse(report["historical_approved"])

    def test_incomplete(self):
        for action in (lambda d:d["before"]["api_destinations"].append("10.2.1.30"),
                       lambda d:d["services"][1]["spec"]["ports"][0].update(targetPort=443),
                       lambda d:d["slices"][0]["endpoints"][0]["targetRef"].update(uid="other"),
                       lambda d:d["slices"].pop(),
                       lambda d:d["policies"].pop(),
                       lambda d:d["cilium"][2]["spec"]["egressDeny"].pop(),
                       lambda d:d["logs"]["green"].pop(),
                       lambda d:d["pods"][1]["spec"].update(automountServiceAccountToken=True)):
            a,d=fixture()
            action(d)
            self.assertEqual(x.verify(a,d)["control"],"INCONCLUSIVE")

    def test_refused(self):
        a,d=fixture()
        d["logs"]["proxy"][2]["observed"]="connected"
        d["logs"]["proxy"] = d["logs"]["proxy"][:3]
        d["cilium"].pop()
        self.assertEqual(x.verify(a,d)["control"],"FAIL")


if __name__=="__main__":
    unittest.main()
