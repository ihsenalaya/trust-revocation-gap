"""Providerless Terraform release. Reads no credentials and never creates an ARM resource."""
from pathlib import Path
import tempfile, hashlib, subprocess, zipfile, urllib.request, json
from io import BytesIO
def require(v):
    if not v:raise ValueError("unverified")
with tempfile.TemporaryDirectory() as d:
    tf=Path(d)/"terraform"
    with urllib.request.urlopen("https://releases.hashicorp.com/terraform/1.14.6/terraform_1.14.6_linux_amd64.zip",timeout=60) as r:
        raw=r.read(65000000)
    require(hashlib.sha256(raw).hexdigest()=="364c6ee08b0cb8fcbb28a115aacb2aa48e88abc56c149170bd65c2f75d98ea8d")
    tf.write_bytes(zipfile.ZipFile(BytesIO(raw)).read("terraform"))
    tf.chmod(0o700)
    def run(*cmd):
        return subprocess.check_output([tf,*cmd],env={"CHECKPOINT_DISABLE":"1","HOME":d},timeout=30)
    run("init","-backend=false","-input=false")
    run("validate")
    run("plan","-input=false","-out="+d+"/release")
    release=json.loads(run("show","-json",d+"/release"))
    require(not release.get("resource_changes"))
    outputs=release["planned_values"]["outputs"]["release"]["value"]
    require(outputs=={p:hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in ("extension.json","pins.json","resume-stop.json","recovery-watch.json","q1.json","runq.ps1","recover.ps1")})
    print("BGCHECK_POWER",json.dumps(outputs,sort_keys=True),flush=True)
