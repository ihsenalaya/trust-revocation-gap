"""Assemble one isolated HTTP link. No cluster API calls at render time."""
import argparse,copy,hashlib,json,re,sys,types
from pathlib import Path
HERE=Path(__file__).resolve().parent
PARENT=HERE.parents[1]/"pilot/scoped"
PINS={"render.py":"cc9712b65225a2925f19406c0232ad25f3cab9fdaab663a4e58221d8dd00c375",
      "run.sh":"a6c3fcb8fbc4da1cff871fbd58c13fea71137f47e4271a419bf3f83fa9433aab",
      "cleanup.sh":"24bc349d5605a9187130b6b559234fbc7de8f3b8ed8b4c880ce8589f618b09b8"}
SIGNER="sha256:c0f77c1c2fa6b52ed3586416a0703cece0410daff6f954c8b223c328f575dc8b"
CTRL="sha256:f157393fc81da4f3bf07a5afcc7802e56731f94518fe95a8c336c7a713d70b3b"
PY="sha256:6835027052236d684984b1ebf363e88e4c4f31fafe46fe4862d8a4a2a96433dd"
PLAN="e90fc016e7d5d023dc1eb3239f4423328d1bdff219cf40682f1d72a16422bf9c"
UNHELD="sha256:3290c72f1cf203aa711dd8435651fa79bb0690d9ab6b2805215c4bd438df22bf"

def check(b,r):
    if not b: raise ValueError(r)

def pin(path,h):
    data=path.read_bytes().replace(b"\r\n",b"\n")
    check(hashlib.sha256(data).hexdigest()==h,path.name)
    return data.decode()

def parent(name):
    return pin(PARENT/name,PINS[name])

def project(run,nodes,registry,http,phase,campaign):
    plan=json.loads(pin(HERE.parent/"http_plan.json",PLAN))
    pos,=[r for r in plan["positions"] if r["id"]==run]
    check(len(nodes)==len(set(nodes))==2 and all(re.fullmatch(r"aks-[0-9a-z-]+",i) for i in nodes),"nodes")
    check(re.fullmatch(r"[a-z0-9][a-z0-9-]{2,40}",campaign),"campaign")
    check(phase in ("qualification","comparison") and http=="sha256:6844d32719f91c0446ec83a896aaed86f06a3b8cd61b263103b61641261ac2b8","phase/image")
    src=parent("render.py").replace(r"trg32-link-[au]-\d\d","nv32h-0[1-8]-[12]").replace('run.split("-")[2]', '"a"')
    src=src.replace('target=run+"-target"','target="target"').replace('assessment=run+"-ata"','assessment="assessment"')
    src=src.replace("/trg/d32-link@","/trg/nv32-http@").replace("/trg/d32-control@","/trg/nv32-control@")
    m=types.ModuleType("static_arm")
    exec(compile(src,"static_arm.py","exec"),m.__dict__)
    m.CONTROL=CTRL
    doc=m.render(run,nodes[pos["target_node"]],registry,http)
    doc.update(position=pos,phase=phase,campaign=campaign,nodes=nodes,python=registry+"/trg/p1432@"+PY)
    sys=doc["sys"]
    for x in doc["setup"]:
        if x["kind"]=="Role":
            x["rules"]=[r for r in x["rules"] if r["apiGroups"]!=["networking.k8s.io"]]
        if x["kind"]!="Deployment":continue
        t=x["spec"]["template"]
        t["metadata"]["labels"].update({"trg32.io/trial":run,"trg32.io/role":"target"})
        if pos["arm"]=="NeuVector":
            s=t["spec"]
            del s["initContainers"],s["volumes"]
            a=s["containers"][0]
            del a["volumeMounts"]
            a["securityContext"]=copy.deepcopy(doc["witness"]["spec"]["containers"][0]["securityContext"])
    doc["source"]["spec"]["containers"][0]["image"]=registry+"/trg/d32-grant@"+SIGNER
    # Reserve the client's existing limit, identically in both arms.
    client=doc["client"]["spec"]["containers"][0]
    check(client["resources"]["limits"]["cpu"]=="500m","client_limit")
    client["resources"]["requests"]["cpu"]="500m"
    for kind in ("source","control","client","witness"):
        p=doc[kind]
        p["metadata"]["namespace"]=sys
        p["spec"]["activeDeadlineSeconds"]=430
        if kind in ("client","witness"):
            p["spec"]["nodeSelector"][m.HOST]=nodes[pos[kind+"_node"]]
    def peer(kind,index):
        p=copy.deepcopy(doc["witness"])
        p["metadata"]["name"]=run+"-"+kind
        p["spec"]["nodeSelector"][m.HOST]=nodes[index]
        c=p["spec"]["containers"][0]
        c["name"]=kind
        doc[kind]=p
        return p,c
    for i in range(2):
        _,c=peer("timer"+str(i),i)
        next(x for x in c["env"] if x["name"]=="ROLE")["value"]="timer"
    for role,idx in (("proof",pos["target_node"]),("reader",pos["target_node"]),("cost0",0),("cost1",1)):
        p,c=peer(role,idx)
        c.update(image=doc["python"],command=["python3","-I","-B","-u","-c",
                 (HERE/(role+".py" if role in {"reader","proof"} else "cost.py")).read_text(encoding="utf-8")],
                 env=[])
        if role.startswith("cost") and globals().get("HOST_TELEMETRY"):
            c["command"][-1]=c["command"][-1].replace("cpu_ns=cpu,rss_bytes=rss", "start_ticks=int(fields[19]),cpu_ns=cpu,rss_bytes=rss")
        if role=="reader":
            p["spec"].update(automountServiceAccountToken=True,serviceAccountName=run+"-reader")
        elif role.startswith("cost"):
            c["volumeMounts"]=[dict(name="cg",mountPath="/host-cgroup",readOnly=True)]
            p["spec"].update(hostPID=True,volumes=[dict(name="cg",hostPath=dict(path="/sys/fs/cgroup",type="Directory"))])
    return doc

def common(s):
    return (s.replace("^trg32-link-[au]-[0-9][0-9]$","^nv32h-0[1-8]-[12]$")
        .replace('[[ $ns =~ ^trg31-hc-[au]$ && $sys =~ ^trg31-hc-[au]$ && $sys != "$ns" && $run == "trg32-link-${ns: -1}-"* ]]',
                 '[[ $ns == trg31-hc-a && $sys == trg31-hc-u ]]')
        .replace("trg/d32-link@","trg/nv32-http@").replace("$run-target","target").replace("$run-ata","assessment")
        .replace('($run+"-target")','"target"').replace('($r+"-target")','"target"').replace('($run+"-ata")','"assessment"'))

def cleanup():
    s=common(parent("cleanup.sh"))
    a=s.index("for role in client witness")
    b=s.index("if [[ -n $au",a)
    q=s[a:b].replace('"$ns"','"$sys"').replace("in client witness","in client witness timer0 timer1 proof reader cost0 cost1")
    q+='''
for space in "$ns" "$sys";do
 for kind in RoleBinding Role;do
  id=$(uidof "$space" "$kind" "$run-reader")
  retire /apis/rbac.authorization.k8s.io/v1 "$space" "${kind,,}s" "$run-reader" "$id"
 done
done
id=$(uidof "$sys" ServiceAccount "$run-reader")
retire /api/v1 "$sys" serviceaccounts "$run-reader" "$id"
'''
    s=s[:a]+q+s[b:]
    a=s.index(" if [[ -n $np")
    b=s.index(" retire /apis/trust",a)
    return s[:a]+' [[ -z $np ]] || { echo "unexpected policy; refusing" >&2;exit 4; }\n'+s[b:]

def runner():
    s=common(parent("run.sh"))
    s=s[:s.index('stage=witness')]
    s=s.replace('scope\nleaf_ns_uid=',(HERE/"scope.sh").read_text(encoding="utf-8")+'\nleaf_ns_uid=')
    s=s.replace('select(.metadata.labels["trg32.io/link"]==$r and .spec.nodeName',
                'select(.metadata.labels["trg.campaign/id"]!="trg31-hc" and .metadata.labels["trg32.io/link"]==$r and .spec.nodeName')
    s=s.replace('{role:$role,name:.metadata.name,uid:', '{campaign_label:.metadata.labels["trg.campaign/id"],role:$role,name:.metadata.name,uid:')
    s=s.replace('source control target witness client;','source control target witness client proof reader timer0 timer1 cost0 cost1;')
    s=s.replace('   witness|client) space=$ns;;','   witness|client) space=$sys;;')
    s=s.replace('--arg n "$node" \'\n select(.metadata.labels', '--arg n "$(host "$role")" \'\n select(.metadata.labels')
    s=s.replace('  ok=true','  ok=true\n  if [[ -s $run/watchers ]];then while read -r pid;do wait "$pid" || rc=3;done < "$run/watchers";fi')
    s=s.replace('$total -le 8','$total -le 32')
    s=s.replace('for f in ./*.json ./*.jsonl ./*.log;', 'for f in ./*.json ./*.jsonl ./*.log ./*/*.json ./*/*.jsonl;')

    s=s.replace('--arg sk "$source_key"', '--arg engine "$engine" --arg sk "$source_key"')
    s=s.replace('{TRG31_NAMESPACE:$ns','{TRG32_NV_ENGINE:$engine,TRG31_NAMESPACE:$ns')
    s=s.replace(' --arg role "$role" \'\n select(.container.ready',' --arg role "$role" --arg engine "$engine" \'\n select(.container.ready')
    s=s.replace('.spec.pid!=true','((.spec.pid==true)==($role=="cost0" or $role=="cost1"))')
    s=s.replace('(.spec.hostPaths|length)==0','((.spec.hostPaths|length)==(if ($role=="cost0" or $role=="cost1") then 1 else 0 end))')
    s=s.replace('.token==($role=="control")','.token==($role=="control" or $role=="reader")')
    s=s.replace('if $role=="target" then','if $role=="target" and $engine=="TRG32" then')
    s=s.replace('$d.data.operational=="applied"', '$d.data.operational==(if $state=="TRUSTED" then "applied" else "pending" end)')
    s=s.replace('AnchorUID:$root.metadata.uid,','AnchorRV:$root.metadata.resourceVersion,AnchorUID:$root.metadata.uid,')
    s=s.replace('issue trusted\njq -c .control','prepare_timers\nissue trusted\njq -c .control')
    s=s.replace('stage=source', (HERE/"prepare.sh").read_text(encoding="utf-8")+'\nstage=source')
    src=parent("run.sh")
    target=src[src.index("stage=target"):src.index("jq -e --arg i",src.index("stage=target"))]
    target+='if [[ $engine == TRG32 ]];then\n'+src[src.index("jq -e --arg i",src.index("stage=target")):src.index("read -r rs rsuid")]
    target+='else jq -e \'.init==null and .spec.init==0\' "$run/target.start.json" >/dev/null;fi\n'
    target+=src[src.index("read -r rs rsuid"):src.index("\nhas guard\n")]
    return s+'\n'+(HERE/"measure.sh").read_text(encoding="utf-8").replace("# TARGET_SETUP",target).replace("# NVWATCH", (HERE/"nvwatch.py").read_text(encoding="utf-8"))

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--nodes",nargs=2,required=True)
    for x in ("run","registry","http","campaign"):parser.add_argument("--"+x,required=True)
    parser.add_argument("--phase",choices=["qualification","comparison"],default="qualification")
    parser.add_argument("--out",type=Path,required=True)
    o=parser.parse_args()
    if o.phase=="comparison" and not globals().get("HOST_TELEMETRY"):raise SystemExit("use comparison.py")
    doc=project(o.run,o.nodes,o.registry,o.http,o.phase,o.campaign)
    if globals().get("HOST_TELEMETRY"):doc["policy_scope"]="hc-deny-v1"
    files={"case.json":json.dumps(doc,separators=(",",":"),sort_keys=True)+"\n","run.sh":runner(),"cleanup.sh":cleanup(),
           "invoke.sh":(HERE/"invoke.sh").read_text(encoding="utf-8")}
    o.out.mkdir(mode=0o700,parents=False,exist_ok=False)
    for name,value in files.items():
        raw=value.encode()
        (o.out/name).write_bytes(raw)
        print(hashlib.sha256(raw).hexdigest(),name)
if __name__=="__main__":main()
