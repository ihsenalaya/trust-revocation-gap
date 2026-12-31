"""Software-only checks. No AKS access and no execution of an installed cluster client."""
import base64
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import prepare_retry
import replay2
import test_p2 as base

def receipt():
    raw=(HERE/"test_p2.py").read_text(encoding="utf-8")
    ns=dict(__file__=str(HERE/"test_p2.py"),__name__="software_test")
    exec(compile(raw.replace("trg32-p2-00",replay2.RUN),"fixture","exec"),ns)
    files=ns["fixture"]()
    status=json.loads(files["status.json"])
    labels={"topology.kubernetes.io/region":"offline","topology.kubernetes.io/zone":"offline-1"}
    files["placement.json"]=base.dump(dict(node=status["node"],boot=status["boot"],labels=labels,
        retry_of=replay2.FIRST,incident_sha256=replay2.INCIDENT))
    for role in ("client","target","witness"):
        for stage in ("start","final"):
            key=role+"."+stage+".json"
            pod=json.loads(files[key])
            pod["labels"].update(labels)
            files[key]=base.dump(pod)
    return files

class Retry(unittest.TestCase):
    def test_strict_admission(self):
        files=receipt()
        public=replay2.check(files,base.seal(files))
        self.assertEqual(public["verdict"],"OBSERVED")
        self.assertEqual(public["previous_attempt"],"INCONCLUSIVE")
        with self.assertRaises(ValueError):base.r.check(files,base.seal(files))
        for key in ("extra","changed","missing","incident","node","faults"):
            f=files.copy()
            pod=json.loads(f["witness.final.json"])
            place=json.loads(f["placement.json"])
            if key=="extra":pod["labels"]["extra"]="injected"
            if key=="changed":pod["labels"]["topology.kubernetes.io/zone"]="other"
            if key=="missing":pod["labels"].pop("topology.kubernetes.io/region")
            if key=="node":place["node"]="changed"
            if key=="faults":f["faults.jsonl"]=b"{}\n"
            if key=="incident":place["incident_sha256"]="0"*64
            f["witness.final.json"]=base.dump(pod)
            f["placement.json"]=base.dump(place)
            with self.assertRaises(ValueError):replay2.check(f,base.seal(f))

    def test_competing_selector(self):
        files=receipt()
        key="trg31-hc-a.base.json"
        s=json.loads(files[key])
        s["items"]=[dict(name="competing",uid=base.uid(45),rv="6",applies=False,
                         selector={"matchLabels":{"topology.kubernetes.io/zone":"offline-1"}})]
        files[key]=base.dump(s)
        with self.assertRaisesRegex(ValueError,"other-applicable-policy"):replay2.check(files,base.seal(files))

    @unittest.skipUnless(sys.platform=="linux" and shutil.which("jq"),"bash + jq under Linux")
    def test_exit_descriptor(self):
        for retry,issue in ((False,"labels"),(True,"labels"),(True,"missing")):
            with self.subTest(retry=retry,issue=issue),tempfile.TemporaryDirectory(dir=HERE) as name:
                root=Path(name)
                run=replay2.RUN if retry else replay2.FIRST
                cfg=base.dump(base.render.render(run,"aks-offline-1","hello.azurecr.io"))
                (root/"cfg.json").write_bytes(cfg)
                src=prepare_retry.build().decode() if retry else (HERE/"run.sh").read_text()
                # Replace the only client invocation before running the shell code.
                src=src.replace('kubectl --request-timeout=12s "$@"','double "$@"')
                self.assertNotIn("kubectl",src)
                commands=r"""
sleep(){ :; }
double(){
 if [[ $1 == get ]];then
   case "$2" in
      namespace) case "$3" in kube-system) echo "$KUBE_SYSTEM_UID";; trg31-hc-a) echo "$NS_UID";; trg31-hc-u) echo "$JOURNAL_NS_UID";; esac;;
      node) jq -nc --arg b "$BOOT_ID" --arg n "$NODE_UID" '{metadata:{uid:$n,labels:{"kubernetes.io/hostname":"aks-offline-1","topology.kubernetes.io/region":"offline","topology.kubernetes.io/zone":"offline-1"}},status:{nodeInfo:{bootID:$b,architecture:"amd64",operatingSystem:"linux",containerRuntimeVersion:"containerd://1"},conditions:[{type:"Ready",status:"True"}]}}';;
      --raw) echo '{"kind":"NetworkPolicyList","metadata":{"resourceVersion":"1"},"items":[]}';;
      *) return 44;;
   esac
 else
   shift 2
   case "$1-$2" in
     get-pods) echo '{"items":[]}';;
     create--f) jq -c '.metadata.uid=("22222222-"+"2222-3333-4444-555555555555")|.metadata.resourceVersion="1"';;
     wait-*) return 0;;
     get-pod) jq -c --arg role "@{3##*-}" --arg err "$FAULT" '.pods[$role]|.metadata.uid=("22222222-"+"2222-3333-4444-555555555555")|.metadata.resourceVersion="1"|.spec.nodeName="aks-offline-1"|.status={phase:"Running",podIP:"192.0.2.1",containerStatuses:[{imageID:.spec.containers[0].image,restartCount:0,state:{running:{}}}]}|.metadata.labels["topology.kubernetes.io/region"]="offline"|.metadata.labels["topology.kubernetes.io/zone"]="offline-1"|if $err=="labels" then .metadata.labels.extra="added" else . end' cfg.json;;
     logs-*) echo '["start"]';;
     *) return 44;;
   esac
 fi
}
""".replace("@{","$"+"{")
                env={k:base.uid(i+1) for i,k in enumerate(("KUBE_SYSTEM_UID","NS_UID","JOURNAL_NS_UID","NODE_UID","BOOT_ID"))}
                env.update(CFG_SHA256=hashlib.sha256(cfg).hexdigest(),FAULT=issue,INCIDENT_SHA256=replay2.INCIDENT,
                           PATH=str(Path(shutil.which("jq")).parent)+":/usr/bin:/bin")
                cmd=subprocess.run(["/bin/bash","-c",commands+src,"offline","cfg.json","execute"],
                    env=env,cwd=root,capture_output=True,timeout=25)
                self.assertNotEqual(cmd.returncode,0)
                if not retry:
                    self.assertEqual((cmd.returncode,cmd.stdout,cmd.stderr),(3,b"",b""))
                    self.assertGreater((root/run/"target.start.json").stat().st_size,10000)
                    continue
                self.assertIn(b"identity-target" if issue=="labels" else b"baseline-target",cmd.stderr)
                with tarfile.open(fileobj=io.BytesIO(base64.b64decode(cmd.stdout.strip(),validate=True))) as tar:
                    status=json.load(tar.extractfile(run+"/status.json"))
                    self.assertEqual(status["exit"],cmd.returncode)
                    self.assertTrue(tar.getmember(run+"/faults.jsonl").size)
                    self.assertLess(tar.getmember(run+"/target.start.json").size,1500)

if __name__=="__main__":unittest.main()
