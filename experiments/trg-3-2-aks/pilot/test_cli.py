"""Bash/jq integration against private, in-memory-shaped fixtures. No cluster calls."""
import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import uuid

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from test_render import sample,select,r

# A Bash function is installed by the test and cannot fall back to kubectl.
# The separate PATH contains only the named tools below.
HARNESS='''
set -eu
kubectl() {
  [[ $1 == --request-timeout=8s ]] || return 92
  shift
  if [[ $1 == -n ]];then shift 2;fi
  if [[ $1 == get ]];then
    case "$2" in
      namespace)
        if [[ $5 == jsonpath* ]]; then jq -er .metadata.uid "$3";else cat "$3";fi;;
      node) cat "$3";;
      pod) [[ $3 == "$PILOT-agent" ]] && return 0
           [[ $3 == "$PILOT-retire" ]] || return 98
           if [[ -f retire ]];then cat retire;fi;return 0;;
      *) cat "$2";;
    esac
    return
  fi
  if [[ $1 == create && $2 == --dry-run=server ]];then
    jq '.metadata.resourceVersion="1"|.spec.containers[0].securityContext.privileged=false'
    return
  fi
  if [[ $1 == create && $2 == -f ]];then
    jq '.metadata.resourceVersion="2"|.metadata.uid="test"'
    return
  fi
  if [[ $1 == exec && $2 == "$PILOT-retire" && $3 == -c && $4 == retire && $5 == -- &&
        $6 == /trg-agent && $7 == retire && $8 == "$(jq -ser '.[0].target_uid' receipt)" &&
        $9 == "$(jq -er .namespace_uid inventory)" ]];then return 0;fi
  return 88
}
source "$@"
'''


@unittest.skipUnless(os.name=="posix" and shutil.which("jq") and shutil.which("bash"),"requires local Bash and jq")
class CLI(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        for key in ("jq","tr","cat","sleep"):
            (self.root/key).symlink_to(shutil.which(key))
        c,i,w=sample()
        self.c,self.i,self.w=c,i,w
        self.save("settings",c)
        self.save("inventory",i)
        self.save("template",w["agent-template"])
        self.save("kube-system",dict(metadata=dict(uid=i["cluster_uid"])))
        for ns,key in ((r.SYS,"system"),(r.PRO,"namespace"),(r.CTRL,"controls")):
            item=select(w,"Namespace",ns)
            item["metadata"]["uid"]=i[key+"_uid"]
            item["status"]=dict(phase="Active")
            self.save(ns,item)
        for j,n in enumerate(c["nodes"]):
            self.save(n,dict(metadata=dict(name=n,uid=i["node_uids"][j],labels={r.HOST:n}),
                status=dict(nodeInfo=dict(operatingSystem="linux",architecture="amd64",
                       containerRuntimeVersion="containerd://test",bootID=i["boots"][j]),
                       conditions=[dict(type="Ready",status="True"),dict(type="DiskPressure",status="False")])))
        self.dep=select(w,"Deployment","target")
        self.dep["metadata"]["uid"]=i["workload_uid"]
        self.ata=select(w,"ArtifactTrustAssessment","assessment")
        self.ata["metadata"].update(uid=i["assessment_uid"],generation=1)
        self.cm=select(w,"ConfigMap",c["run"])
        self.cm["metadata"]["uid"]=i["journal_uid"]
        for name,obj in (("configmap",self.cm),("deployment",self.dep),
                         ("artifacttrustassessments.trust.trustgap.io",self.ata),("pods",dict(items=[]))):
            self.save(name,obj)

    def save(self,name,obj):
        (self.root/name).write_text(json.dumps(obj))

    def call(self,script,*args,ok=True):
        env=dict(COPY_A_SHA256="a"*64,COPY_B_SHA256=getattr(self,"copy","a"*64),PATH=str(self.root),PILOT=self.c["run"],KUBE_SYSTEM_UID=self.i["cluster_uid"])
        if "LD_LIBRARY_PATH" in os.environ:
            env["LD_LIBRARY_PATH"]=os.environ["LD_LIBRARY_PATH"]
        p=subprocess.run([shutil.which("bash"),"--noprofile","--norc","-c",HARNESS,"local",str(HERE/script),
                          "settings",*args],cwd=self.root,env=env,capture_output=True,text=True,timeout=8)
        self.assertEqual(p.returncode==0,ok,f"exit={p.returncode} {p.stderr}")
        return p.stdout

    def test_inventory(self):
        self.assertEqual(json.loads(self.call("inventory.sh")),self.i)
        self.save("pods",dict(items=[dict()]))
        self.call("inventory.sh",ok=False)
        self.save("pods",dict(items=[]))
        self.cm["data"]={"record":"unknown"}
        self.save("configmap",self.cm)
        self.call("inventory.sh",ok=False)

    def active(self):
        self.dep["spec"]["replicas"]=1
        self.save("deployment",self.dep)
        self.ata["status"]=dict(observedGeneration=1,trustState="TRUSTED")
        self.save("artifacttrustassessments.trust.trustgap.io",self.ata)
        record=dict(State="TRUSTED",Binding=dict(AssessmentUID=self.i["assessment_uid"],WorkloadUID=self.i["workload_uid"]))
        self.cm["data"]=dict(record=json.dumps(record),signature="a"*88)
        self.save("configmap",self.cm)
        self.save("validatingwebhookconfiguration",select(self.w,"ValidatingWebhookConfiguration","trg31-guard"))
        uid=str(uuid.uuid4())
        owner=dict(uid=uid,controller=True,name="target-12345",kind="ReplicaSet")
        self.save("replicaset",dict(metadata=dict(uid=uid,ownerReferences=[dict(uid=self.i["workload_uid"],
                 controller=True,name="target",kind="Deployment")])))
        pod=copy.deepcopy(self.dep["spec"]["template"])
        pod["metadata"].update(uid=str(uuid.uuid4()),ownerReferences=[owner])
        pod["spec"]["nodeName"]=self.c["nodes"][0]
        pod["status"]=dict(qosClass="BestEffort",initContainerStatuses=[dict(name="trg31-gate",restartCount=0,
                 containerID="containerd://"+"a"*64,imageID=self.c["images"]["gate"],state={"running":{}})])
        self.save("pods",dict(items=[pod]))
        return pod

    def test_attachment(self):
        pod=self.active()
        self.assertEqual(self.call("attach.sh","inventory","template","dry").strip(),"dry-only")
        rec=[json.loads(line) for line in self.call("attach.sh","inventory","template","create").splitlines()]
        self.assertEqual([x["name"] for x in rec],[self.c["run"]+s for s in ("-agent","-retire")])
        self.assertTrue(all(x["target_uid"]==pod["metadata"]["uid"] for x in rec))
        pod["spec"]["nodeName"]=self.c["nodes"][1]
        self.save("pods",dict(items=[pod]))
        self.call("attach.sh","inventory","template","dry",ok=False)

    def test_retirement(self):
        pod=self.active()
        self.dep["spec"]["replicas"]=0
        self.save("deployment",self.dep)
        self.save("pods",dict(items=[]))
        target=pod["metadata"]["uid"]
        run=self.c["run"]
        records=[dict(name=run+"-"+role,uid=str(uuid.uuid4()),target_uid=target) for role in ("agent","retire")]
        (self.root/"receipt").write_text("".join(json.dumps(x)+"\n" for x in records))
        rt=self.w["agent-template"]["items"][1]
        rt["metadata"]["uid"]=records[1]["uid"]
        rt["spec"]["nodeName"]=self.i["nodes"][0]
        for x in rt["spec"]["containers"][0]["env"]:
            if x["name"]=="TRG32_TARGET_POD_UID":
                x["value"]=target
        rt["status"]=dict(containerStatuses=[dict(state={"running":{}},restartCount=0,imageID=self.c["images"]["agent"])])
        self.save("retire",rt)
        check=lambda ok:self.call("retire.sh","inventory","receipt",ok=ok)
        self.assertEqual(json.loads(check(True))["pod"],target)
        self.copy="b"*64
        check(False)
        self.copy="a"*64
        rt["metadata"]["uid"]=str(uuid.uuid4())
        self.save("retire",rt)
        check(False)
        self.save("pods",dict(items=[pod]))
        check(False)

    def test_unsafe_attachment(self):
        self.active()
        tpl=self.w["agent-template"]
        s=tpl["items"][0]["spec"]
        original=copy.deepcopy(s)
        for mutate in (lambda x:x.update(hostNetwork=True),lambda x:x["containers"][0]["securityContext"].update(privileged=True),
                       lambda x:x["volumes"][1]["hostPath"].update(path="/sys/fs/bpf"),
                       lambda x:x["containers"][0]["volumeMounts"][0].update(readOnly=False)):
            current=copy.deepcopy(original)
            mutate(current)
            tpl["items"][0]["spec"]=current
            self.save("template",tpl)
            self.call("attach.sh","inventory","template","dry",ok=False)
        self.save("template",{"items":[]})
        self.call("attach.sh","inventory","template","dry",ok=False)

if __name__=="__main__":
    unittest.main()
