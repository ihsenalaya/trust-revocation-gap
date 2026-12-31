"""Synthetic negative checks only. No cluster or real journal."""
import base64,copy,io,os,subprocess,sys,tarfile,unittest,uuid
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from cryptography.exceptions import InvalidSignature
sys.path.insert(0,str(Path(__file__).resolve().parent))
import retirement as M,series,arm,read_live as L
from plan import pack,sha
from adapter import identity,scope_hash,verify_lineage
from test_live import case

def uid():
    return str(uuid.uuid4())

def enc(b):
    return base64.b64encode(b).decode("ascii")

def pub(key):
    return enc(key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw))

def dual(b):
    return dict(left=enc(b),right=enc(b),sha256=sha(b))

def bundle():
    doc=case()
    j=uid()
    state=dict(cluster=uid(),namespace=uid(),journal_namespace=uid(),scope=True,
            node=uid(),boot=uid(),stage="control",exit=3)
    records=[dict(kind=k,ns=n,name=t,uid=i,rv="rv")
                for k,n,t,i in (("Deployment",doc["ns"],"target",uid()),
                 ("ArtifactTrustAssessment",doc["ns"],"assessment",uid()),("ConfigMap",doc["sys"],doc["run"],j))]
    seed=Ed25519PrivateKey.generate()
    cfg={"TRG32_CLUSTER_UID":state["cluster"],"TRG32_NAMESPACE_UID":state["namespace"],
         "TRG32_JOURNAL_UID":j,"TRG32_JOURNAL_NAME":doc["run"],"TRG31_IMAGE":doc["leaf"],
         "TRG32_WORKLOAD_UID":records[0]["uid"],"TRG32_ASSESSMENT_UID":records[1]["uid"],
         "TRG32_PUBLIC_KEY_B64":pub(seed),"TRG32_SOURCE_KEY_B64":pub(Ed25519PrivateKey.generate())}
    files={"status.json":pack(state),"render.json":pack(doc),"scope.json":pack(cfg),
           "created.jsonl":b"".join(pack(x)+b"\n" for x in records)}
    files["SHA256SUMS"]="".join(sha(b)+"  ./"+k+"\n" for k,b in files.items()).encode()
    b=io.BytesIO()
    with tarfile.open(fileobj=b,mode="w") as tar:
        for name,data in files.items():
            entry=tarfile.TarInfo(doc["run"]+"/"+name)
            entry.size=len(data)
            tar.addfile(entry,io.BytesIO(data))
    ticket=M.prepare(dict(dual(b.getvalue()),run=doc["run"]))
    value=pack(dict(Generation=3,Binding=dict(Backend="C",Image=doc["leaf"],
               WorkloadUID=records[0]["uid"],AssessmentUID=records[1]["uid"])))
    signature=seed.sign(b"TRG32/decision/v1\n"+scope_hash(ticket["scope"]).encode()+b"\n"+value)
    journal=dict(name=doc["run"],uid=j,rv="opaque",namespace=doc["sys"],labels={"trg32.io/link":doc["run"]},
                 data=dict(record=value.decode(),signature=enc(signature)))
    snap={k:ticket[k] for k in ("raw_sha256","manifest_sha256","run","phase","cluster","namespace","journal_namespace","scope")}
    snap.update(journal=journal)
    archive=dict(archive_name=doc["run"]+"-seal-"+j,archive_uid=uid(),archive_rv="1",snapshot=pack(snap).decode())
    return ticket,archive,snap

class Conditions(unittest.TestCase):
    def test_immutable_receipt(self):
        ticket,archive,snap=bundle()
        data=dual(pack(archive))
        self.assertEqual(M.verify_backup(ticket,data),data["sha256"])
        data["right"]=enc(b"x")
        self.assertRaises(ValueError,M.verify_backup,ticket,data)

    def test_invalid_key_or_uid(self):
        ticket,archive,snap=bundle()
        bad=copy.deepcopy(snap)
        bad["journal"]["uid"]=uid()
        self.assertRaises(ValueError,M.verify_backup,ticket,dual(pack(dict(archive,snapshot=pack(bad).decode()))))
        snap["journal"]["data"]["signature"]=enc(bytes(64))
        self.assertRaises(InvalidSignature,M.verify_backup,ticket,dual(pack(dict(archive,snapshot=pack(snap).decode()))))

    def test_release_one_cm_only(self):
        script=M.script({},'c'*64).decode()
        self.assertEqual(script.count('k delete --raw='),1)
        self.assertIn('configmaps/$run"',script)
        self.assertIn('preconditions:{uid:$uid,resourceVersion:$rv}',script)
        self.assertNotIn("retire /",script)

    def test_accepted_aks_pod_topology(self):
        for run in ("nv32h-01-1","nv32h-01-2"):
            d=case(run)
            dep,ata=[o for o in d["setup"] if o["kind"] in ("Deployment","ArtifactTrustAssessment")]
            def tag(item):
                item["metadata"].update(uid=uid(),resourceVersion="v")
                return item
            tag(dep);tag(ata)
            dep["spec"]["replicas"]=1
            def ref(item):
                return dict(apiVersion="apps/v1",kind=item["kind"],controller=True,
                            uid=item["metadata"]["uid"],name=item["metadata"]["name"])
            rs=copy.deepcopy(dep);tag(rs)
            rs.update(kind="ReplicaSet")
            rs["metadata"].update(name="target-abc123",ownerReferences=[ref(dep)])
            spec=dep["spec"]["template"]["spec"]
            pod=tag(copy.deepcopy(dep["spec"]["template"]))
            pod.update(kind="Pod",apiVersion="v1",status=dict(phase="Running",containerStatuses=[dict(name="app",
              imageID=d["leaf"],containerID="containerd://"+"a"*64,ready=True,restartCount=0,state={"running":{}})]))
            pod["spec"]["nodeName"]=d["node"]
            pod["metadata"].update(name="target-abc123-12345",namespace=d["ns"],ownerReferences=[ref(rs)])
            pod["metadata"]["labels"].update({"topology.kubernetes.io/region":"test-region","topology.kubernetes.io/zone":"test-zone","pod-template-hash":"abc123"})
            cfg=dict(Image=d["leaf"],Workload="target")
            owner=dict(deployment=dep,replicaset=rs,assessment=ata)
            signed=dict(Binding=dict(WorkloadUID=dep["metadata"]["uid"],AssessmentUID=ata["metadata"]["uid"]))
            verify_lineage(pod,owner,cfg,signed)
            args=(pod,cfg,pod["metadata"]["uid"],run,d["node"])
            self.assertEqual(identity(*args),"a"*64)
            pod["metadata"]["labels"]["trg32.io/trial"]="nv32h-08-2"
            self.assertRaises(ValueError,identity,*args)
            pod["metadata"]["labels"]["trg31.io/target"]="foreign"
            self.assertRaises(ValueError,verify_lineage,pod,owner,cfg,signed)

    def test_generated_scripts(self):
        source=series.runner()
        self.assertIn('relay.OUT=OUT/uid',source)
        self.assertIn('journal:-$campaign',source)
        for part in source.split("<<'PY'\n")[1:]:compile(part.partition("\nPY\n")[0],"receiver","exec")
        for raw in (source.encode(),M.script({}),M.script({},'d'*64)):
            subprocess.run(["bash","-n"],input=raw,check=True)
            subprocess.run(["shellcheck","-f","gcc","-S","warning","-"],input=raw,check=True)

if __name__=="__main__":unittest.main()
