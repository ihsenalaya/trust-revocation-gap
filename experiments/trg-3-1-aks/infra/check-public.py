"""ACR Tasks Linux recipe. No cluster token, Blob identity or AKS activation."""
import hashlib,io,json,os,pathlib,re,subprocess,sys,urllib.request,zipfile
root=pathlib.Path.cwd()
def need(v):
    if not v:raise RuntimeError("unverified")
def read(sha):
    urls={"364c6ee08b0cb8fcbb28a115aacb2aa48e88abc56c149170bd65c2f75d98ea8d":"https://releases.hashicorp.com/terraform/1.14.6/terraform_1.14.6_linux_amd64.zip","674e9289684754583b3b80c9cb65d054bd5f4556475ac50ffb7d7e3626f48f2f":"https://releases.hashicorp.com/terraform-provider-azurerm/4.70.0/terraform-provider-azurerm_4.70.0_linux_amd64.zip","9bbddd9312a8e0819c2262d640a6852be64414347f068ffe4513c09b36b7cfe7":"https://github.com/Azure/terraform-provider-azapi/releases/download/v2.5.0/terraform-provider-azapi_2.5.0_linux_amd64.zip"}
    with urllib.request.urlopen(urls[sha],timeout=55) as resp:
        need(resp.geturl().startswith("https://"))
        data=resp.read(256*1024*1024)
    need(hashlib.sha256(data).hexdigest()==sha)
    return data
try:

    stage="terraform"
    tf=pathlib.Path("/tmp/terraform")
    with zipfile.ZipFile(io.BytesIO(read("364c6ee08b0cb8fcbb28a115aacb2aa48e88abc56c149170bd65c2f75d98ea8d"))) as z:
        tf.write_bytes(z.read("terraform"))
    tf.chmod(0o700)
    for vendor,provider,version,h in [
        ("hashicorp","azurerm","4.70.0","674e9289684754583b3b80c9cb65d054bd5f4556475ac50ffb7d7e3626f48f2f"),
        ("azure","azapi","2.5.0","9bbddd9312a8e0819c2262d640a6852be64414347f068ffe4513c09b36b7cfe7")]:
        stage=provider
        directory=pathlib.Path("/tmp/mirror/registry.terraform.io")/vendor/provider
        directory.mkdir(parents=True)
        (directory/f"terraform-provider-{provider}_{version}_linux_amd64.zip").write_bytes(read(h))
    config=pathlib.Path("/tmp/terraform.rc")
    config.write_text('disable_checkpoint=true\nprovider_installation {\nfilesystem_mirror {\npath="/tmp/mirror"\n}\n}\n')
    os.environ.update(TF_CLI_CONFIG_FILE=str(config),TF_IN_AUTOMATION="1",CHECKPOINT_DISABLE="1",
        TF_INPUT="0",ARM_USE_MSI="false",ARM_USE_CLI="false")
    def safe(msg):
        msg=re.sub(r'(?:[a-fA-F0-9]{8}-[a-fA-F0-9-]{27,}|https?://\S+|/subscriptions/\S+)','[id]',msg)
        return ' '.join(x[:200] for x in msg.splitlines() if x.strip() and not re.search(r'(?i)secret|token|key=|authorization|signature|sas',x))[:660]
    def invoke(*args):
        return subprocess.run([str(tf),*args],capture_output=True,timeout=100)
    results={}
    extra=["networkpath"] if (root/"networkpath/main.tf").is_file() else []
    for m in ['cluster','foundation','safety']+extra:
        stage=m
        os.chdir(root/"networkpath" if m=="networkpath" else root/"terraform"/m)
        init=invoke("init","-backend=false","-no-color")
        if init.returncode:
            print("TF_INIT",m,safe(init.stderr.decode()))
            results[m]=False
            continue
        validation=invoke("validate","-json")
        v=json.loads(validation.stdout)
        results[m]=v["valid"]
        print("TF_VALIDATE",m,v["valid"],v["error_count"],v["warning_count"],flush=True)
        for t in v["diagnostics"][:6]:
            print("TF_INFO",m,t.get("range",{}).get("start",{}).get("line"),safe(t["summary"]+" "+t["detail"])[:300])
    stage="scope_check"
    import runpy
    sc=runpy.run_path(str(root/"qualification"/"permissions.py"))["scopes"]()
    contract=(root/"terraform"/"cluster"/"identity.tf").read_text()
    for part,key in (("inventory","read"), ("system","additional"), ("collector","namespace_additional")):
        tail=contract.split("    "+part+" = [",1)[1].split("]",1)[0]
        names=re.findall(r'"([^"]+)"',tail)
        need(len(set(names))==len(names))
        need(sorted(["Microsoft.ContainerService/managedClusters/"+x for x in names])==sorted(sc[key]))
        print("TF_SCOPE",part,len(names),flush=True)
    need("/namespaces/"+sc["namespace"] in contract and "escalate/action" not in contract
         and "bind/action" not in contract and "secrets/read" not in contract)
    print("TF_COMPLETE",results,flush=True)
    sys.exit(0 if all(results.values()) else 4)
except Exception as e:
    if isinstance(e,urllib.error.URLError):print("TF_CAUSE",type(e.reason).__name__,getattr(e.reason,"verify_code",None),getattr(e,"code",None),flush=True)
    print("TF_ABORT",stage,type(e).__name__,[n for f,n in __import__("traceback").walk_tb(e.__traceback__)],flush=True)
    sys.exit(3)
