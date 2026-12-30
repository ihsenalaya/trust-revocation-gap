"""Azure build check, isolated registry on TLS loopback. Never uses a Kubernetes cluster."""
import os, json, ssl, time, subprocess, re, secrets, tempfile, urllib.request, urllib.parse
from pathlib import Path
from hashlib import sha256
import traceback
HOST="127.0.0.1:5493"
BASE="https://"+HOST
REPO="synthetic/probe"
MEDIA="application/vnd.oci.image.manifest.v1+json"
def digest(data):
    return "sha256:"+sha256(data).hexdigest()
def pack(obj):
    return json.dumps(obj,separators=(",",":"),sort_keys=True).encode()
def want(ok,reason):
    if not ok:raise ValueError(reason)
def request(method,path,body=None,content="application/octet-stream"):
    url=urllib.parse.urljoin(BASE,path)
    want(url.startswith(BASE+"/v2/"),"loopback")
    req=urllib.request.Request(url,data=body,headers={"Content-Type":content,"Accept":MEDIA},method=method)
    with urllib.request.urlopen(req,timeout=5,context=CTX) as r:
        return r.headers,r.read()
def artifact(name):
    config=pack(dict(os="linux",architecture="amd64",config=dict(Labels={"trg-fixture":name}),
                     rootfs=dict(type="layers",diff_ids=[])))
    url="/v2/"+REPO
    headers,_=request("POST",url+"/blobs/uploads/",b"")
    next_url=headers["Location"]
    next_url+=("&" if "?" in next_url else "?")+"digest="+digest(config)
    request("PUT",next_url,config)
    manifest=pack(dict(schemaVersion=2,mediaType=MEDIA,config=dict(digest=digest(config),size=len(config),
                  mediaType="application/vnd.oci.image.config.v1+json"),layers=[]))
    request("PUT",url+"/manifests/"+name,manifest,MEDIA)
    _,raw=request("GET",url+"/manifests/"+digest(manifest))
    want(raw==manifest,"manifest")
    return HOST+"/"+REPO+"@"+digest(manifest)

def tool(step,command,strict=True):
    global STAGE
    STAGE=step
    result=subprocess.run(command,capture_output=True,timeout=38,env=ENV)
    log=result.stdout+b"\n"+result.stderr
    # Never emit secrets or unchecked process diagnostics.
    safe=["unknown flag","signature not found","no signatures","no matching signatures",
          "certificate signed by unknown authority","dial tcp","connection refused","invalid policy",
          "verification failed","unsupported","no matching policies","unable to load","failed to initialize",
          "policy is invalid","must provide","invalid reference","tlog","failed to fetch","error loading"]
    safe.extend(["trusted_root.json","sigstore","root.json","tuf","metadata.azure","tuf-repo-cdn",
                 "failed to initialize signature","unable to access","registry client","azurecr.io",
                 "expired","failure retrieving","not found","public key","no bundles","offline verification failed","failed to verify","unsupported media type",
                 "signature verification","signed entry","trusted root","signedentity","authentication","transparency log","error fetching","local cache","failed to download","unable to initialize"])
    markers=[s for s in safe if s in log.decode(errors="ignore").lower()]
    print("BGCHECK",step,result.returncode,digest(log),json.dumps(markers),flush=True)
    if strict:want(result.returncode==0,step)
    return result.returncode,result.stdout,log

def deny_reason(log):
    return any(s in log.lower() for s in (b"no signatures",b"no matching signatures",b"signature not found",
                                           b"no matching attestations",b"no valid signatures"))
def check(tmp):
    global CTX,ENV,STAGE
    env=dict(PATH="/opt:/usr/local/bin:/usr/bin:/bin",HOME=str(tmp),COSIGN_PASSWORD=secrets.token_urlsafe(28),
             COSIGN_YES="true",COSIGN_TLOG_UPLOAD="false",GOMAXPROCS="2",NO_PROXY="127.0.0.1,localhost",
             HTTP_PROXY="http://127.0.0.1:1",HTTPS_PROXY="http://127.0.0.1:1",
             SSL_CERT_FILE=str(tmp/"cert.pem"))
    ENV=env
    os.chdir(tmp)
    tool("tls",["openssl","req","-newkey","rsa:2048","-nodes","-x509","-sha256","-days","1","-subj","/CN=localhost",
                "-addext","subjectAltName=IP:127.0.0.1","-keyout","key.pem","-out","cert.pem"])
    CTX=ssl.create_default_context(cafile="cert.pem")
    conf=dict(version=0.1,log=dict(level="error"),storage={"inmemory":{}},
              http=dict(addr=HOST,secret=secrets.token_hex(32),tls=dict(certificate="cert.pem",key="key.pem")))
    Path("registry.json").write_bytes(pack(conf))
    # Acquire only public trust roots before generating either issuer.
    # No test digest or credential exists yet. The checks then run behind the
    # closed loopback-only proxy with the cache and experimental TLS root.
    staging=dict(ENV)
    try:
        for key in ("HTTP_PROXY","HTTPS_PROXY","COSIGN_PASSWORD","SSL_CERT_FILE"):
            ENV.pop(key,None)
        tool("public-trust-root",["cosign","initialize"])
    finally:
        ENV=staging
    server=subprocess.Popen(["/opt/registry","serve","registry.json"],env=env,
                            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        STAGE="registry"
        for _ in range(80):
            want(server.poll() is None,"registry_start")
            try:
                request("GET","/v2/")
                break
            except OSError:time.sleep(.1)
        else:raise ValueError("registry_timeout")
        images={k:artifact(k) for k in ("approved","unknown","unsigned")}
        want(len(set(images.values()))==3,"distinct")
        for role,ref in images.items():print("BGDIGEST",role,ref.split("@")[1],flush=True)
        for key in ("approved","unknown"):
            tool("generate-"+key,["cosign","generate-key-pair","--output-key-prefix",key])
            tool("sign-"+key,["cosign","sign","--yes","--key",key+".key","--tlog-upload=false",
                "--use-signing-config=false","--new-bundle-format=false",images[key]])
        verify=["cosign","verify","--key","approved.pub","--new-bundle-format=false","--rekor-threshold=0"]
        ok=True
        for role,ref in images.items():
            code,out,log=tool("verify-"+role,verify+[ref],False)
            if role=="approved":
                ok &= code==0 and ref.split("@")[1].encode() in out
            else:
                ok &= code!=0 and deny_reason(log)
        print("BGVERIFY","PASS" if ok else "INCONCLUSIVE",flush=True)
        _,spec,_=tool("render",["node","/work/kyverno/bench/render.cjs","approved.pub"])
        policy=json.loads(spec)
        want(policy["kind"]=="ImageValidatingPolicy" and policy["spec"]["failurePolicy"]=="Fail","signature_policy")
        Path("policy.yaml").write_bytes(spec)
        # Each Kyverno process creates its own TUF client. Only the public
        # signed metadata host may be contacted outside this test registry.
        # No private signing input is passed to the verifier.
        trust=tmp/"public-and-registry.pem"
        trust.write_bytes(Path("/etc/ssl/certs/ca-certificates.crt").read_bytes()+b"\n"+Path("cert.pem").read_bytes())
        ENV.pop("COSIGN_PASSWORD",None)
        ENV["SSL_CERT_FILE"]=str(trust)
        ENV["NO_PROXY"]="127.0.0.1,localhost,tuf-repo-cdn.sigstore.dev"
        want(all(r.startswith(HOST+"/synthetic/probe@sha256:") for r in images.values()),"only_fixtures")
        verified_positive=False
        for role,ref in images.items():
            obj=dict(apiVersion="v1",kind="Pod",metadata=dict(namespace="trg31-bg",name="probe-"+role),
                     spec=dict(containers=[dict(image=ref,name="app")]))
            Path("pod.yaml").write_bytes(pack(obj))
            rc,_,log=tool("policy-"+role,["kyverno","apply","policy.yaml","-r","pod.yaml","--registry"],False)
            pos=role=="approved"
            result=[int(x) for x in re.findall(rb"(?:pass|fail|warn|error|skip):\s*(\d+)",log)]
            matched=rc==(0 if pos else 1) and re.search(rb"pass:\s*1\b" if pos else rb"fail:\s*1\b",log) is not None
            transport_error=any(s in log.lower() for s in (b"failed to initialize",b"dial tcp",
                                  b"connection refused",b"unknown authority",b"timeout",b"failed to fetch"))
            matched=matched and sum(result)==1 and not transport_error and (pos or
                    (b"TRG-K-SIGNATURE" in log and verified_positive))
            if pos:verified_positive=matched
            print("BGPOLICY",role,result,"MATCH" if matched else "INCONCLUSIVE",flush=True)
            ok &= matched
        want(ok,"incomplete")
        print("BGCHECK_COMPLETE","3 fixtures","local issuer","no cluster",flush=True)
    finally:
        server.terminate()
        server.wait(timeout=10)
STAGE="start"
try:
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir="/dev/shm") as folder:check(Path(folder))
except Exception as e:
    print("BGSTOP",STAGE,type(e).__name__,getattr(e,"code",0),[n for f,n in traceback.walk_tb(e.__traceback__)],flush=True)
    raise SystemExit(3)
