"""Port p14_trial.manifests. Initial zeros are required by the 3.1 anchor."""
from render import *
from observer import need
import hashlib

WORK = "p14-work"
ATA = "trust.trustgap.io/v1alpha1"
LABEL = "trg31.io/target"
CFG = "trustgap-controlled-evidence"
PROFILES = {"default":(30,["sleep","3600"]),"grace0":(0,["sleep","3600"]),
            "sigterm":(30,["sh","-c","trap 'exit 0' TERM; sleep 3600 & wait"])}
FILES = ("observer.py","collect.py","render.py","workload.py","replay.py","emit.py")


def params(unit):
    if re.fullmatch(r"p1-long-(?:0[1-9]|10)",unit):
        return True,int(unit[-2:]),"grace0"
    m = re.fullmatch(r"p4-b(0[1-9]|[12][0-9]|30)-(default|grace0|sigterm)",unit)
    need(m,"unit")
    return False,int(m[1]),m[2]


def targets(args):
    long,block,profile = params(args.unit)
    grace,command = PROFILES[profile]
    labels = {LABEL:WORK,"trg31.io/attempt":"p14-"+args.attempt}
    c = dict(name="app",image=args.registry+APP,imagePullPolicy="IfNotPresent",command=command,
             resources=dict(requests=dict(cpu="5m",memory="4Mi"),limits=dict(cpu="100m",memory="32Mi")),
             securityContext=LOCK)
    pod = dict(serviceAccountName="workload",automountServiceAccountToken=False,
               terminationGracePeriodSeconds=grace,containers=[c],
               securityContext=dict(runAsNonRoot=True,runAsUser=65534,seccompProfile=dict(type="RuntimeDefault")))
    if long:
        pod["topologySpreadConstraints"]=[dict(topologyKey="kubernetes.io/hostname",maxSkew=1,
            whenUnsatisfiable="ScheduleAnyway",labelSelector=dict(matchLabels=labels))]
    else:
        pod["nodeSelector"]={"kubernetes.io/hostname":args.nodes[(block-1)%2]}
    dep = obj(NS,"Deployment",WORK,"apps/v1",spec=dict(replicas=0,selector=dict(matchLabels=labels),
         template=dict(metadata=dict(labels=labels),spec=pod)))
    ata = obj(NS,"ArtifactTrustAssessment",WORK,ATA,spec=dict(
         artifactRef=c["image"],criticality="Critical",stalenessBudget="5s",schedulingStrategy="PeriodicUniform",
         sources=[dict(type="ControlledEvidence",degradedCeiling="3s",untrustedCeiling="10s")],
         enforcementPolicy=dict(onRevoked="evict",onDegraded="quarantine",onUntrusted="quarantine"),
         workload=dict(kind="Deployment",name=WORK,namespace=NS)))
    return dep,ata


def rbac(name):
    def rule(group,resource,verbs,*names):
        return dict(apiGroups=[group],resources=[resource],verbs=verbs.split(),
                    **({"resourceNames":list(names)} if names else {}))
    g="networking.k8s.io"
    a="trust.trustgap.io"
    rules=[
        rule("","configmaps","create"),
        rule("","configmaps","get",CFG),
        rule("","configmaps","get update","trg31-anchor","trg31-decision"),
        rule("","pods","list"),rule("","pods/eviction","create"),
        rule("apps","replicasets","list"),
        rule("apps","deployments","get patch",WORK),
        rule(a,"artifacttrustassessments","get",WORK),
        rule(a,"artifacttrustassessments/status","get update",WORK),
        rule(g,"networkpolicies","create"),
        rule(g,"networkpolicies","get update", "trustgap-quarantine-"+WORK),
    ]
    yield obj(NS,"Role",name,RBAC,rules=rules)
    yield obj(NS,"RoleBinding",name,RBAC,roleRef=dict(apiGroup="rbac.authorization.k8s.io",kind="Role",name=name),
              subjects=[dict(kind="ServiceAccount",namespace=SINK,name="q1-collector")])


def render(args):
    name="p14-"+args.attempt
    dep,ata=targets(args)
    keys=("TRG_PRIMARY","TRG_SECONDARY","TRG_PRIMARY_CLIENT_ID","TRG_SECONDARY_CLIENT_ID","AZURE_TENANT_ID")
    # Read a previous collector Pod from stdin. Never write environment values into source code.
    previous=json.load(sys.stdin)
    need(previous["metadata"]["namespace"]==SINK and previous["spec"]["serviceAccountName"]=="q1-collector"
         and previous["status"]["phase"]=="Succeeded","collector-template")
    env={r["name"]:r["value"] for r in previous["spec"]["containers"][0]["env"] if r["name"] in keys}
    need(set(env)==set(keys) and env["TRG_PRIMARY"]!=env["TRG_SECONDARY"],"storage")
    templates=[json.loads(i) for i in (HERE.parents[1]/"first/objects.yaml").read_bytes().split(b"\n---\n")]
    pod,=[t for t in templates if t["kind"]=="Pod" and t["metadata"]["name"]=="q1-collector"]
    net,=[t for t in templates if t["kind"]=="NetworkPolicy" and t["metadata"]["name"]=="q1-sink"]
    select={SENDER:name}
    src=code(SINK,name,FILES)
    src["data"]["dual.py"]=(HERE.parents[1]/"first/spool/dual.py").read_text().replace('startswith("q1/")','startswith("p14/")')
    src["data"]["input.json"]=json.dumps(dict(unit=args.unit,attempt=args.attempt,nodes=args.nodes,
         version="direct-p14-2",retry_of=args.retry_of,
         registry=args.registry,operator=args.registry+PYTHON,
         scripts={k:hashlib.sha256(v.encode()).hexdigest() for k,v in src["data"].items()},
         coverage_sha="76c01618f5ec49505b9accba4ce3d8e60745bc19"))
    yield src
    net["metadata"]["name"]=name
    net["spec"].update(podSelector=dict(matchLabels=select),ingress=[
        {"from":[peer(NS,ROLE,name)],"ports":[dict(protocol="TCP",port=8079)]}])
    yield net
    yield obj(SINK,"Service",name,spec=dict(type="ClusterIP",selector=select,ports=[dict(port=8079,targetPort=8079)]))
    yield from rbac(name)
    yield obj(NS,"NetworkPolicy",name+"-deny",NET,spec=dict(podSelector=dict(matchLabels={LABEL:WORK}),
             policyTypes=["Ingress","Egress"],ingress=[],egress=[]))
    for item in dep,ata:
        item["metadata"]["labels"]={LABEL:WORK}
        yield item
    yield from readers(args)
    pod["metadata"].update(name=name,labels=select)
    spec=pod["spec"]
    spec.pop("affinity",None)
    spec["activeDeadlineSeconds"]=570
    spec["volumes"][0]["configMap"]["name"]=name
    spec["securityContext"]["fsGroupChangePolicy"]="OnRootMismatch"
    c,=spec["containers"]
    c.update(command=["python3","-I","-B","/code/collect.py"],image=args.registry+PYTHON,
             env=[dict(name=k,value=v) for k,v in env.items()]+[field("POD_UID","metadata.uid")])
    c["volumeMounts"][-1]["subPath"]=name+"-only"
    yield pod

