#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tests reproductibles, sans cluster, horloge réelle ni accès réseau."""
from copy import deepcopy
from pathlib import Path
import base64
import calendar
import sys
import time
import unittest
from unittest.mock import patch
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit as a
import manifest as m
import replay as r

EPOCH = "2026-12-30T12:00:00Z"
START = calendar.timegm(time.strptime(EPOCH,"%Y-%m-%dT%H:%M:%SZ"))*a.SEC
SUB = "11000000-0000-0000-0000-000000000022"


def uid(k):
    s = a.key("synthetic/" + str(k))
    return "-".join((s[:8], s[8:12], s[12:16], s[16:20], s[20:32]))


def data():
    cfg = dict(schema="trg.aks.private/1", campaign=a.CAMPAIGN, revision="a"*40, session="b"*20,
               opens_ns=START, expires_ns=START+600*a.SEC, api_private="10.182.0.20",
               system_uid_sha256=a.key(uid(a.SYSTEM)), namespace_uid_sha256=a.key(uid(a.NS)),
               ca_sha256=a.key("ca"), code_sha256=a.sha(m.source()), cluster_uid_sha256=a.key("cluster"),
               node_scope_sha256=a.key(SUB+"/mc_test"))
    return cfg


def node(i):
    labels = {"kubernetes.azure.com/agentpool":"system", "node.kubernetes.io/instance-type":"Standard_D4as_v7"}
    meta = dict(uid=uid(i), name="fixture-hidden-"+str(i), labels=labels)
    provider = ("azure:///subscriptions/"+SUB+"/resourceGroups/MC_test/providers/Microsoft.Compute/"
                "virtualMachineScaleSets/dummy/virtualMachines/"+str(i))
    info = dict(operatingSystem="linux", architecture="amd64", systemUUID=uid(i+10), bootID=uid(i+20),
                machineID=uid(i+30).replace("-", ""), kubeletVersion="v1.35.10", osImage="Ubuntu 24.04.2 LTS",
                kernelVersion="6.8.0-1024-azure", containerRuntimeVersion="containerd://2.0.4")
    conditions = [dict(type=k, status="True" if k=="Ready" else "False", lastHeartbeatTime=EPOCH)
                  for k in a.FLAGS]
    status = dict(nodeInfo=info, conditions=conditions, capacity={
        "cpu":"4","memory":"15700000Ki","pods":"110","ephemeral-storage":"128Gi"}, allocatable={
        "cpu":"3860m","memory":"14Gi","pods":"110","ephemeral-storage":"100001234567800m"})
    return dict(metadata=meta, status=status, spec=dict(providerID=provider))


def reply(slot):
    if slot in ("system", "local"):
        ns = a.NS if slot=="local" else a.SYSTEM
        return 200, dict(kind="Namespace", apiVersion="v1", metadata=dict(name=ns, uid=uid(ns)),
                         status=dict(phase="Active"))
    if slot=="server":
        return 200, {"gitVersion":"v1.35.10"}
    if slot=="nodes":
        return 200, dict(apiVersion="v1",kind="NodeList", metadata={}, items=[node(1),node(2)])
    k, name = slot.split("/")
    meta = dict(name=name, namespace=a.SYSTEM, uid=uid(slot), generation=8)
    if k=="services":
        return 200, dict(kind="Service", apiVersion="v1", metadata=meta)
    ds = k=="daemonsets"
    st = (dict(desiredNumberScheduled=2, numberReady=2, updatedNumberScheduled=2, numberAvailable=2,
               currentNumberScheduled=2) if ds else dict(replicas=2, readyReplicas=2,
               availableReplicas=2, updatedReplicas=2))
    spec = dict(replicas=2,template=dict(spec=dict(containers=[
        dict(name="fixture", image="example.invalid/fixture-"+name+":v1.20.6")])))
    return 200, dict(apiVersion="apps/v1", kind="DaemonSet" if ds else "Deployment", metadata=meta,
                     spec=spec, status=dict(observedGeneration=8, **st))


class API:
    def __init__(self, change=None):
        self.calls, self.change, self.t = [], change, 0

    def clock(self):
        self.t += 2000000
        return [self.t, START+self.t, self.t+300]

    def get(self, slot):
        self.calls.append(slot)
        code, obj = reply(slot)
        if self.change:
            return self.change(slot, code, obj, len(self.calls)>len(a.ACCESS))
        return code, obj


def collect(cfg, change=None):
    api = API(change)
    return a.collect(cfg, uid("pod"), api, api.clock)


def evidence(cfg, report):
    _, job = m.build(cfg)
    msg = a.encode(report)
    job["metadata"]["uid"] = uid("job")
    job["status"] = dict(succeeded=1, conditions=[dict(type="Complete",status="True")])
    pod = deepcopy(job["spec"]["template"])
    pod["metadata"].update(namespace=a.NS, uid=uid("pod"), ownerReferences=[
        dict(apiVersion="batch/v1",kind="Job",name=m.name(cfg),uid=uid("job"),controller=True)])
    pod["status"] = dict(phase="Succeeded",containerStatuses=[dict(name="inventory", restartCount=0,
        state=dict(terminated=dict(reason="Completed",exitCode=0,message=msg)))])
    pods = dict(apiVersion="v1",kind="PodList",metadata={},items=[pod])
    return [cfg,job,pods,a.key(uid("job")),a.key(uid("pod")),msg.encode()+b"\n"]


class Private(unittest.TestCase):
    def setUp(self):
        self.cfg = data()
        self.report = collect(self.cfg)
        self.args = evidence(self.cfg, self.report)
        self.pod = self.args[2]["items"][0]

    def analyze(self, x=None):
        return a.summary(self.cfg, self.report if x is None else x, a.key(uid("pod")))

    def test_roundtrip(self):
        out = r.verify(*self.args)
        self.assertEqual(self.report, out["observations"])
        self.assertTrue(out["result"]["status_consistent"] and out["stdout_cross_checked"])
        self.assertEqual(out["result"]["healthy_per_round"], [2,2])
        self.assertFalse(out["result"]["workload_authorized"])
        self.assertEqual(out["result"]["hubble_event_visibility"], "unmeasured")
        for sensitive in [uid("pod"), SUB, "MC_test", "fixture-hidden", "example.invalid", "10.182.0.20"]:
            self.assertNotIn(sensitive, a.pack(out).decode())
        self.assertLessEqual(len(self.args[5])-1, 4096)
        self.assertFalse(r.verify(*self.args[:-1])["stdout_cross_checked"])

    def test_no_namespace_anchor(self):
        self.cfg.update(system_uid_sha256=None,namespace_uid_sha256=None)
        result = self.analyze(collect(self.cfg))
        self.assertTrue(result["inventory_only"])
        self.assertFalse(result["status_consistent"])

    def test_job_security_and_rbac(self):
        objs, job = m.build(self.cfg)
        self.assertEqual(len(objs),7)
        docs = m.files(self.cfg)
        self.assertEqual(set(docs),{"prepare.json","job.json","kustomization.yaml"})
        self.assertEqual(docs["kustomization.yaml"]["resources"],["job.json"])
        self.assertEqual(docs["job.json"],job)
        self.assertEqual(job["spec"]["backoffLimit"],0)
        self.assertNotIn("ttlSecondsAfterFinished",job["spec"])
        for obj in objs:
            for rule in obj.get("rules",[]):
                self.assertIn(rule["verbs"],(["get"],["list"]))
                if rule["verbs"] == ["list"]:
                    self.assertEqual(rule["resources"],["nodes"])
                elif "resources" in rule:
                    self.assertTrue(rule["resourceNames"])
                self.assertFalse({"secrets","pods","pods/log","nodes/proxy","configmaps"} &
                                 set(rule.get("resources",[])))
        self.assertTrue(objs[0]["immutable"])
        self.assertEqual(a.key(objs[0]["data"]["audit.py"]),self.cfg["code_sha256"])
        self.assertFalse(objs[1]["automountServiceAccountToken"])
        policy = objs[-1]["spec"]
        self.assertEqual(policy["ingress"],[])
        self.assertEqual(policy["egress"][0]["ports"],[dict(protocol="TCP",port=443)])
        self.assertEqual([x["ipBlock"]["cidr"] for x in policy["egress"][0]["to"]],
                         ["10.186.0.1/32","10.182.0.20/32"])
        spec = job["spec"]["template"]["spec"]
        self.assertEqual(spec["securityContext"]["seccompProfile"]["type"],"RuntimeDefault")
        self.assertFalse(spec["automountServiceAccountToken"])
        self.assertEqual(spec["volumes"][1]["projected"]["sources"][0]["serviceAccountToken"]
                         ["expirationSeconds"],600)
        self.assertEqual(spec["containers"][0]["image"],a.IMAGE)
        self.assertTrue(spec["containers"][0]["securityContext"]["readOnlyRootFilesystem"])
        compile(spec["containers"][0]["command"][-1],"<entry>","exec")

    def test_read_only(self):
        api = API()
        a.collect(self.cfg,uid("pod"),api,api.clock)
        self.assertEqual(api.calls, list(a.ACCESS)*2)
        self.assertEqual(len(api.calls),22)
        reader = object.__new__(a.Reader)
        reader.ctx = None
        with patch.object(a.http.client,"HTTPSConnection") as connector, patch.object(
                a.Path,"read_text",return_value="test-only"):
            conn = connector.return_value
            response = conn.getresponse.return_value
            response.status = 200
            response.getheader.return_value = "application/json"
            response.read.return_value = b"{}"
            for slot, path in a.ACCESS.items():
                reader.get(slot)
                self.assertEqual(conn.request.call_args.args,("GET",path))
                self.assertEqual(connector.call_args.args,("10.186.0.1",443))
            with self.assertRaises(KeyError):
                reader.get("secrets")
            for status in (301,302,307,401,409,429,503):
                response.status = status
                with self.assertRaises(a.Reject):
                    reader.get("server")

    def test_block_source_identity_and_private_endpoint(self):
        for f,v in (("revision","latest"),("campaign","test"),("code_sha256",a.key("new")),
                    ("ca_sha256","0"*64),("api_private","8.8.8.8"),("api_private","10.182.0.1"),
                    ("opens_ns",False),("namespace_uid_sha256",None),("extra","bad")):
            with self.subTest(field=f), self.assertRaises(ValueError):
                m.build({**self.cfg, f:v})

    def test_pressure_and_version(self):
        for k in a.FLAGS:
            x = deepcopy(self.report)
            x["rounds"][0]["reads"]["nodes"][0]["flags"][k] = "Unknown"
            self.assertEqual(self.analyze(x)["healthy_per_round"],[1,2])
        for r_ in self.report["rounds"]:
            r_["reads"]["server"]="v1.35.11"
        self.assertFalse(self.analyze()["status_consistent"])

    def test_allocatable_and_heartbeat(self):
        self.assertEqual(a.units("cpu","3860m"),3860)
        self.assertEqual(a.units("ephemeral-storage","1000999m"),1000)
        self.assertEqual(a.units("memory","14Gi"),14*1024**3)
        n = self.report["rounds"][0]["reads"]["nodes"][0]
        n["heartbeat_s"] -= 900
        self.assertEqual(self.analyze()["healthy_per_round"],[1,2])
        n["allocatable"]["cpu"]="5000m"
        with self.assertRaises(a.Reject):
            self.analyze()

    def test_boot_and_node_duplicate(self):
        n1,n2 = self.report["rounds"][1]["reads"]["nodes"]
        n1["boot"] = a.key("changed")
        out = self.analyze()
        self.assertEqual(out["changed_boot_for_uid"],[n1["uid"]])
        self.assertFalse(out["status_consistent"])
        n1["boot"] = n2["boot"]
        with self.assertRaises(a.Reject):
            self.analyze()

    def test_hubble_not_found_forbidden(self):
        for code in (403,404):
            def missing(slot, status, obj, second):
                if slot=="deployments/hubble-relay":
                    return code,dict(kind="Status",code=code,reason="NotFound" if code==404 else "Forbidden",
                                     details=dict(kind="deployments",name="hubble-relay"))
                return status,obj
            out = self.analyze(collect(self.cfg,missing))
            self.assertEqual(out["named_queries_authorized"],code==404)
            self.assertEqual(out["hubble_event_visibility"],"unmeasured")

    def test_cilium_not_current(self):
        for r_ in self.report["rounds"]:
            r_["reads"]["daemonsets/cilium"]["observed"] -= 1
        self.assertFalse(self.analyze()["cilium_daemonset_current"])
        self.assertFalse(self.analyze()["status_consistent"])

    def test_missing_and_truncated_reads(self):
        for defect in ("page","dup","provider","api","namespace"):
            def corrupt(slot,status,obj,second):
                if slot=="nodes" and second:
                    if defect=="page":
                        obj["metadata"]["continue"]="more"
                    if defect=="dup":
                        obj["items"][0]["status"]["conditions"].append(dict(type="Ready",status="True"))
                    if defect=="provider":
                        obj["items"][0]["spec"]["providerID"]="other"
                    if defect=="api":
                        raise TimeoutError("do not emit")
                if defect=="namespace" and slot=="system":
                    obj["metadata"]["uid"]=uid("foreign")
                return status,obj
            x = collect(self.cfg,corrupt)
            self.assertIsNotNone(x["error"])
            self.assertNotIn("do not emit",a.pack(x).decode())
            with self.assertRaises(a.Reject):
                self.analyze(x)

    def test_termination_invalid(self):
        msg = self.args[-1].decode().strip()
        for bad in (msg[1:],msg[:-1],msg+"\n",msg+".",msg*2,msg[:16]+"!"+msg[17:],"",msg.replace("END","BAD")):
            with self.assertRaises((ValueError,zlib.error)):
                a.decode(bad)
        self.args[-1] += b"\n"
        with self.assertRaises(a.Reject):
            r.verify(*self.args)

    def test_sizes_and_duplicates(self):
        for b in (b'{"x":1,"x":1}',b"x"*(a.MAX_RAW+1)):
            msg = "TRGRO1."+base64.urlsafe_b64encode(zlib.compress(b)).decode()+"."+a.sha(b)+".END"
            with self.assertRaises(a.Reject):
                a.decode(msg)
        with self.assertRaises(a.Reject):
            a.encode("".join(a.key(str(i)) for i in range(120)))

    def test_reject_other_pod_or_job(self):
        for mutate in ("sidecar","env","owner","exit","restart","double","uid","job","network","shell"):
            cfg,job,pods,j,p,out = deepcopy(self.args)
            pod = pods["items"][0]
            box = pod["spec"]["containers"][0]
            state = pod["status"]["containerStatuses"][0]
            if mutate=="sidecar": pod["spec"]["containers"].append(dict(name="other"))
            if mutate=="env": box["env"].append(dict(name="NEW",value="bad"))
            if mutate=="owner": pod["metadata"]["ownerReferences"][0]["uid"]=uid("other")
            if mutate=="exit": state["state"]["terminated"]["exitCode"]=1
            if mutate=="restart": state["restartCount"]=1
            if mutate=="double": pods["items"].append(deepcopy(pod))
            if mutate=="uid": p = a.key("other")
            if mutate=="job": job["spec"]["backoffLimit"]=1
            if mutate=="network": pod["spec"]["hostNetwork"]=True
            if mutate=="shell": box["command"]=["sh"]
            with self.subTest(mutation=mutate), self.assertRaises(a.Reject):
                r.verify(cfg,job,pods,j,p,out)

    def test_window_and_sha(self):
        with self.assertRaises(a.Reject):
            a.summary({**self.cfg,"session":"1"*20},self.report,a.key(uid("pod")))
        self.report["rounds"][1]["after"][1]+=a.SEC
        with self.assertRaises(a.Reject):
            self.analyze()


if __name__=="__main__":
    unittest.main()
