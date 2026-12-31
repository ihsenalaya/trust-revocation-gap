"""AKS overlay for the pinned 3.1 B/C renderer. No Kubernetes or cloud calls."""
import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ed25519, ec

HERE=Path(__file__).resolve().parent
BASE=HERE.parents[1]/"trg-3-1-ebpf-enforcement/lecture"
OWNER="trg32.io/pilot"
HOST="kubernetes.io/hostname"
UID=r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"
RUN=r"trg32-pilot-[bc]-[0-9]{2}"
NODE=r"aks-[a-z0-9-]{1,55}"
PINS={"deploy/bootstrap.py":"4c4ab1e5c3b89079184f1a7be23ed56c5b48ca43fa52cdd6015308c066a703a9",
      "deploy/render.py":"e5d1715e90056dfa943ea19962142b24aa72fa4f782eecc8d153350ac03dbed6"}


def need(ok,msg):
    if not ok:
        raise ValueError(msg)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def checked(path):
    f=BASE/path
    need(not f.is_symlink() and sha(f.read_bytes().replace(b"\r\n",b"\n"))==PINS[path],"3.1 drift")
    spec=importlib.util.spec_from_file_location("parent_"+f.stem, f)
    lib=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lib)
    return lib


r=checked("deploy/render.py")
boot=checked("deploy/bootstrap.py")
SYS,PRO,CTRL=r.SYS,r.PRO,r.CTRL
RB=r.RB+"/v1"


def unique(items):
    o=dict(items)
    need(len(o)==len(items),"duplicate key")
    return o


def read(f):
    need(f.is_file() and not f.is_symlink(),"regular file required")
    return json.loads(f.read_bytes(),object_pairs_hook=unique)


def write(path,value):
    raw=json.dumps(value,separators=(",",":"),sort_keys=True,allow_nan=False).encode()+b"\n"
    with path.open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())


def batch(items,run):
    for obj in items:
        obj["metadata"].setdefault("labels",{})[OWNER]=run
    return dict(apiVersion="v1",kind="List",items=items)


def key():
    sk=ed25519.Ed25519PrivateKey.generate()
    return (boot.b64(sk.private_bytes(ser.Encoding.Raw,ser.PrivateFormat.Raw,ser.NoEncryption())),
            boot.b64(sk.public_key().public_bytes(ser.Encoding.Raw,ser.PublicFormat.Raw)))


def settings(run,nodes,backend,action,images,placement="inter"):
    need(backend in ("B","C") and re.fullmatch(RUN,run) and run.split("-")[2]==backend.lower(),"run/backend")
    need(len(nodes)==len(set(nodes))==2 and all(re.fullmatch(NODE,n) for n in nodes),"two workers")
    need(action in ("evict","quarantine") and placement in ("inter","intra"),"endpoint")
    expected={"control","probe"}|({"agent"} if backend=="C" else set())
    need(expected<=images.keys() and set(images)<=expected|{"observer"},"expected control/probe and agent for C")
    need(all(re.fullmatch(r"[a-z0-9]+\.azurecr\.io/trg/[a-z0-9-]+@sha256:[a-f0-9]{64}",v) for v in images.values()) and
         len({v.split('/')[0] for v in images.values()})==1 and
         images.get("observer",images["probe"])==images["probe"] and
         len({images[k].rsplit("@",1)[1] for k in expected})==len(expected),"registry or image")
    imgs={k:images["control"] for k in ("controller","webhook","source")}
    imgs.update(probe=images["probe"],observer=images["probe"])
    if backend=="C":
        imgs.update(gate=images["control"],agent=images["agent"])
    seed,source=key()
    decision_seed,decision=key()
    boot.ca=ec.generate_private_key(ec.SECP256R1())
    ca=boot.cert(boot.ca,"trg32-lab")
    tls=ec.generate_private_key(ec.SECP256R1())
    cert=boot.cert(tls,"webhook.trg31-system.svc",ca)
    need(cert.issuer==ca.subject,"TLS issuer")
    ca.public_key().verify(cert.signature,cert.tbs_certificate_bytes,ec.ECDSA(cert.signature_hash_algorithm))
    secrets=[
        boot.secret("tls",{"tls.crt":boot.b64(cert.public_bytes(ser.Encoding.PEM)),
                          "tls.key":boot.b64(tls.private_bytes(ser.Encoding.PEM,ser.PrivateFormat.PKCS8,ser.NoEncryption()))},
                    "kubernetes.io/tls"),
        boot.secret("signer",{"seed":seed},"Opaque"),
        boot.secret("decision",{"seed":decision_seed},"Opaque")]
    cfg=dict(images=imgs,signer_public=source,decision_public=decision,webhook_ca=boot.b64(ca.public_bytes(ser.Encoding.PEM)),
             run=run,nodes=nodes,backend=backend,action=action,placement=placement)
    if backend=="C":
        s,agent=key()
        secrets.append(boot.secret("agent",{"ed25519.seed":s},"Opaque"))
        cfg["agent_public"]=agent
        need(len({source,decision,agent})==3,"distinct key roles")
    return cfg,secrets


def access(c):
    run=c["run"]
    items=[r.obj("v1","ConfigMap",SYS,run,data={"bootstrap":"trg32/v1"})]
    for who in ("controller","webhook","agent"):
        if who=="agent" and c["backend"]!="C":
            continue
        name="trg32-journal-"+who
        verbs=["get","update"] if who=="controller" else ["get"]
        items.extend([
            r.obj(RB,"Role",SYS,name,rules=[dict(apiGroups=[""],resources=["configmaps"],resourceNames=[run],verbs=verbs)]),
            r.obj(RB,"RoleBinding",SYS,name,roleRef=dict(kind="Role",name=name,apiGroup=r.RB),
                  subjects=[dict(kind="ServiceAccount",namespace=SYS,name=who)])])
    return items


def maintenance(run):
    user="retire"
    ref=[dict(kind="ServiceAccount",namespace=SYS,name=user)]
    return [r.obj("v1","ServiceAccount",SYS,user,automountServiceAccountToken=False),
            r.obj(RB,"Role",PRO,user,rules=[dict(apiGroups=[""],resources=["pods"],verbs=["list"])]),
            r.obj(RB,"RoleBinding",PRO,user,roleRef=dict(kind="Role",name=user,apiGroup=r.RB),subjects=ref),
            r.obj(RB,"ClusterRole",None,run,rules=[dict(apiGroups=[""],resources=["namespaces"],resourceNames=[PRO],verbs=["get"])]),
            r.obj(RB,"ClusterRoleBinding",None,run,roleRef=dict(kind="ClusterRole",name=run,apiGroup=r.RB),subjects=ref)]


def scoped_roles(role,c):
    rules=[]
    # Only create/list cannot be restricted by name in this namespace.
    for rule in role["rules"]:
        resource,=rule["resources"]
        if resource=="pods/eviction" and c["action"]!="evict":
            continue
        if resource=="deployments" and c["action"]!="evict":
            rule["verbs"]=["get"]
        names={r.ATA:["assessment"],"deployments":["target"],"configmaps":["trg31-anchor","trg31-decision"],
               "networkpolicies":["trustgap-quarantine-target"],"ciliumnetworkpolicies":["trg31-deny-target"]}
        if resource in names:
            if "create" in rule["verbs"]:
                rules.append(dict(rule,verbs=["create"]))
                rule["verbs"].remove("create")
            rule["resourceNames"]=names[resource]
        rules.append(rule)
    rules.append(dict(apiGroups=[""],resources=["configmaps"],resourceNames=["trustgap-controlled-evidence"],verbs=["get"]))
    role["rules"]=rules


def native(c):
    a,b=c["nodes"]
    batches=r.render(c,c["backend"],c["action"],a,a if c["placement"]=="intra" else b)
    for docs in batches.values():
        for d in docs:
            kind,name=d["kind"],d["metadata"]["name"]
            if kind=="Role" and name=="controller":
                scoped_roles(d,c)
            if kind not in ("Deployment","DaemonSet"):
                continue
            spec=d["spec"]["template"]["spec"]
            spec["nodeSelector"].pop("trg31.io/eligible",None)
            if name in ("webhook","controller","source"):
                spec["nodeSelector"][HOST]=a
            if name=="observer":
                spec["nodeSelector"][HOST]=a if c["placement"]=="intra" else b
            for x in spec["containers"]+spec.get("initContainers",[]):
                x["imagePullPolicy"]="IfNotPresent"
            if name=="target" and c["backend"]=="C":
                spec["volumes"][1]["hostPath"]=dict(path="/run/"+c["run"],type="DirectoryOrCreate")
            if name=="observer":
                spec["containers"][0]["command"]=["python3","-I","-B","/opt/trg31/observer.py"]
            if name=="controller":
                ctr=spec["containers"][0]
                ctr["command"]=["/operator32"]
                ctr["args"]=[v.replace("=:18","=127.0.0.1:18") for v in ctr["args"]]
                spec["securityContext"]["fsGroup"]=10001
                spec["volumes"]=[dict(name="decision",secret=dict(secretName="trg31-decision",defaultMode=288))]
                ctr["volumeMounts"]=[r.mount("decision","/trg32-decision")]
    return batches


def opening(c,secrets):
    b=native(c)
    out={"00-scope":b["00-scope"],"05-secrets":secrets,"10-access":b["10-access"],
         "15-journal":access(c),"40-challenge":b["40-challenge"]}
    if c["backend"]=="C":
        out["16-maintenance"]=maintenance(c["run"])
    return {k:batch(v,c["run"]) for k,v in out.items()}


def application(c,inventory):
    flat=("cluster_uid","system_uid","namespace_uid","controls_uid","journal_uid","workload_uid","assessment_uid")
    all_ids=[inventory[k] for k in flat]+inventory["node_uids"]+inventory["boots"]
    need(inventory["nodes"]==c["nodes"] and inventory["run"]==c["run"] and len(inventory["boots"])==len(inventory["node_uids"])==2 and
         len(all_ids)==len(set(all_ids)) and all(re.fullmatch(UID,v) for v in all_ids),"object identities")
    common=dict(TRG32_CLUSTER_UID=inventory["cluster_uid"],TRG32_NAMESPACE_UID=inventory["namespace_uid"],
                TRG32_JOURNAL_NAMESPACE=SYS,TRG32_JOURNAL_NAME=c["run"],TRG32_JOURNAL_UID=inventory["journal_uid"],
                TRG32_PUBLIC_KEY_B64=c["decision_public"],TRG32_SOURCE_KEY_B64=c["signer_public"])
    b=native(c)
    a,z=c["nodes"]
    services=[]
    out={}
    for d in b["20-services"]+b["50-control"]:
        if d["kind"]=="Service":
            services.append(d)
            continue
        name=d["metadata"]["name"]
        spec=d["spec"]["template"]["spec"]
        env=spec["containers"][0]["env"]
        env.extend(r.env(**common))
        if name=="source":
            env.extend(r.env(TRG31_NAMESPACE=PRO,TRG31_WORKLOAD="target",TRG31_BACKEND=c["backend"],
                             TRG32_ASSESSMENT_UID=inventory["assessment_uid"],TRG32_WORKLOAD_UID=inventory["workload_uid"]))
        if name=="webhook":
            env.extend(r.env(TRG32_HOST_A=a,TRG32_HOST_B=z,TRG32_GATE_PATH="/run/"+c["run"]))
        if name=="agent":
            out["agent-template"]=agent(c,inventory,spec)
            continue
        if name!="controller":
            services.append(d)
    out.update({"20-services":services,"30-guard":b["30-guard"],"50-control":b["50-control"],
                "60-witness":b["60-witness"]})
    return {k:batch(v,c["run"]) for k,v in out.items()}


def agent(c,inv,spec):
    import copy
    run=c["run"]
    spec["nodeSelector"][HOST]=c["nodes"][0]
    spec.update(restartPolicy="Never",terminationGracePeriodSeconds=10,activeDeadlineSeconds=840)
    ctr=spec["containers"][0]
    ctr["env"].extend(r.env(TRG32_NODE_NAME=c["nodes"][0],TRG32_NODE_BOOT=inv["boots"][0],
                            TRG32_TARGET_POD_UID="UNBOUND",TRG32_RUN=run))
    # bind the Pod directory itself after admission; template intentionally invalid until then.
    spec["volumes"]=[
        dict(name="cg",hostPath=dict(path="UNBOUND",type="Directory")),
        dict(name="pins",hostPath=dict(path="/sys/fs/bpf/"+run,type="DirectoryOrCreate")),
        dict(name="gate",hostPath=dict(path="/run/"+run,type="Directory"))]
    maint=copy.deepcopy(spec)
    maint.update(serviceAccountName="retire",activeDeadlineSeconds=900)
    m=maint["containers"][0]
    m.update(name="retire",args=["hold"])
    m["env"].extend(r.env(TRG32_RETIREE="1"))
    ctr["env"].extend(r.env(TRG32_KEY_ID=sha(base64.b64decode(c["agent_public"],validate=True))))
    spec["volumes"].extend([dict(name="proofs",hostPath=dict(path="/var/lib/trg32/"+inv["namespace_uid"],type="DirectoryOrCreate")),
                            dict(name="seed",secret=dict(secretName="trg31-agent",defaultMode=256))])
    ctr["volumeMounts"].extend([r.mount("proofs","/var/lib/trg32",False),r.mount("seed","/var/run/trg32")])
    return [r.obj("v1","Pod",SYS,run+"-agent",spec=spec),r.obj("v1","Pod",SYS,run+"-retire",spec=maint)]


def main():
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    sub=p.add_subparsers(dest="step",required=True)
    start=sub.add_parser("prepare")
    start.add_argument("--images",type=Path,required=True)
    start.add_argument("--nodes",nargs=2,required=True)
    start.add_argument("--backend",choices=("B","C"),required=True)
    start.add_argument("--run",required=True)
    start.add_argument("--action",choices=("evict","quarantine"),required=True)
    start.add_argument("--placement",choices=("intra","inter"),default="inter")
    start.add_argument("--out",type=Path,required=True)
    bind=sub.add_parser("bind")
    bind.add_argument("--dir",type=Path,required=True)
    bind.add_argument("--inventory",type=Path,required=True)
    opt=p.parse_args()
    os.umask(0o077)
    if opt.step=="prepare":
        cfg,secrets=settings(opt.run,opt.nodes,opt.backend,opt.action,read(opt.images),opt.placement)
        out=opt.out
        out.mkdir(mode=0o700,exist_ok=False)
        docs=opening(cfg,secrets)
        write(out/"settings.json",cfg)
    else:
        out=opt.dir
        need(out.is_dir() and not out.is_symlink(),"existing private folder")
        cfg=read(out/"settings.json")
        docs=application(cfg,read(opt.inventory))
    for k,data in docs.items():
        write(out/(k+".json"),data)


if __name__=="__main__":
    main()
