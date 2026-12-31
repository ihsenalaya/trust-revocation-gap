"""HTTP04, action controller + eBPF. Local, offline rendering only."""
import argparse
import json
import os
from pathlib import Path
import re
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
import render as B
from render import check,once,sha,HTTP

STUDY="trg32-http-actuator-combined-v1"
IMAGE="sha256:c867f1bce559d8b70dbf71c9bc2f0c23b03b7c4662d06a11e18ef966129a7787"
POLICY="trustgap-quarantine-target"
TREATMENT="ebpf-networkpolicy"

def runner(script):
    s=once(script,B.STUDY,STUDY)
    s=once(s,'.contrast.treatment==(if .position.arm=="TRG32" then "ebpf" else "no-filter" end)',
           '.position.arm=="TRG32" and .contrast.treatment=="ebpf-networkpolicy"')
    s=once(s,'control=$(jq -er .controlImage "$cfg")',
      'control=$(jq -er .controlImage "$cfg")\n[[ $control == */trg/d32-control@'+IMAGE+' ]]')
    s=once(s,'$d.data.operational==(if $state=="TRUSTED" then "applied" else "pending" end)',
             '$d.data.operational=="applied"')
    # This one watch alone expects a create and matching deletion. All other
    # namespaces, network policies, labels and Cilium resources stay fenced.
    s=once(s,'if [[ $role != anchors ]];then', '''if [[ $role == "$ns-np" ]];then
   jq -se --arg p "$policy" --arg space "$ns" '
      [.[] | select(.type!="BOOKMARK")] |
      length==2 and .[0].type=="ADDED" and .[1].type=="DELETED" and
      .[0].object.metadata.uid==.[1].object.metadata.uid and
      all(.[];.object.metadata.name==$p and .object.metadata.namespace==$space)
      ' "$run/$role.events.jsonl" >/dev/null
 elif [[ $role != anchors ]];then''')
    s=once(s,'stage=trusted\ndeliver TRUSTED',
        (HERE/"guard.sh").read_text(encoding="utf-8")+'\nstage=trusted\ndeliver TRUSTED')
    s=once(s,'stage=exclusive\ninventory initial','stage=exclusive\nwatch_target\ninventory initial')
    s=once(s,'stage=withdrawal\ntrigger revoked','stage=withdrawal\nselected_now before\ntrigger revoked')
    s=once(s,'if [[ $engine == TRG32 ]];then has REVOKED;fi','has REVOKED\npolicy_active')
    s=once(s,'ack_grant "$run/generation-$last.json"\ngrants ', 'ack_grant "$run/generation-$last.json"\npolicy_released\ngrants ')
    s=once(s,'inventory after\n','inventory after\nselected_now after\n')
    check(all(x not in s for x in ('bridge withdraw','bridge restore','apply -f','issue renew')),"actuator")
    return s

def render(run,nodes,registry,campaign,observer):
    check(campaign.endswith("-c") and re.fullmatch("contrast-[a-z0-9][a-z0-9-]{0,28}-c",campaign),"campaign_suffix")
    files=B.render(run,nodes,registry,campaign,observer)
    doc=json.loads(files["case.json"])
    check(doc["position"]["arm"]=="TRG32" and doc["policy"]==POLICY and
          doc["ns"]=="trg31-hc-a" and doc["sys"]=="trg31-hc-u","combined_scope")
    c,=doc["control"]["spec"]["containers"]
    check(c["image"]==doc["controlImage"]==registry+"/trg/nv32-control@"+B.arm.CTRL and
          doc["control"]["spec"]["serviceAccountName"]==run+"-control","controller")
    c["image"]=doc["controlImage"]=registry+"/trg/d32-control@"+IMAGE
    role,=[o for o in doc["setup"] if o["kind"]=="Role" and o["metadata"]["namespace"]==doc["ns"]]
    check(role["metadata"]["name"]==run+"-control" and
          not any("networking.k8s.io" in rule["apiGroups"] for rule in role["rules"]),"role")
    template=dict(apiGroups=["networking.k8s.io"],resources=["networkpolicies"])
    role["rules"].extend([dict(**template,verbs=["create"]),
                          dict(**template,verbs=["get","update","delete"],resourceNames=[POLICY])])
    script=runner(files["run.sh"].decode()).encode()
    doc["contrast"].update(study=STUDY,treatment=TREATMENT,script_sha256=sha(script))
    files["run.sh"]=script
    files["case.json"]=(json.dumps(doc,sort_keys=True,separators=(",",":"))+"\n").encode()
    return files

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for k in ("run","registry","campaign"):p.add_argument("--"+k,required=True)
    p.add_argument("--nodes",nargs=2,required=True)
    p.add_argument("--observer",choices=("passive","absent"),required=True)
    p.add_argument("--out",type=Path,required=True)
    opt=p.parse_args()
    os.umask(0o077)
    files=render(opt.run,opt.nodes,opt.registry,opt.campaign,opt.observer)
    opt.out.mkdir(exist_ok=False)
    for name,payload in files.items():
        with (opt.out/name).open("xb") as f:f.write(payload)
        print(sha(payload),name)
