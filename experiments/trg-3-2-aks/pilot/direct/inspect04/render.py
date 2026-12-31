"""C04 retained-pin inventory. No Azure operations and no host, map or link edits."""
import argparse,hashlib,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
PINS={"empty-check.sh":"2a9c419c05f544895ead042c7a263445d8ada2535e3ca852a5e8963ff4eb928c",
      "empty-access.sh":"b9894e38e4a87255d878d7fcefd00a9ef637b8f4781b87a02e1512d5d3b07c3f"}

def original(name):
    s=(HERE.parent/name).read_bytes().replace(b'\r\n',b'\n')
    if hashlib.sha256(s).hexdigest()!=PINS[name]:raise ValueError("parent")
    return s.decode('ascii')

def once(s,old,new):
    if s.count(old)!=1:raise ValueError("parent fragment")
    return s.replace(old,new)

# Existing failed gate evidence is required. No relaxation for failed scientific experiments.
GUARD=r'''[[ $run == trg32-pilot-c-02 ]]
jq -e --arg r "$run" '.run==$r and .stage=="wait" and .exit==1' status.json >/dev/null
jq -e --arg r "$run" --slurpfile c settings.json --slurpfile i inventory.json --arg uid "$uid" '
 .scope==$r and .attempt=="trg32-pilot-c-04" and .retry_of=="trg32-pilot-c-03" and .agent==$c[0].images.agent and
 (.agent|endswith("@sha256:81fe740c530487c51d306660676b22c03c3af8ab30fa155611fb01bf19422156")) and
 .journal_uid==$i[0].journal_uid and .prior_pod!=$uid and .prior_pod!=null' retry.json >/dev/null
jq -e --arg r "$run" --arg uid "$uid" --arg node "$node" --slurpfile c settings.json --slurpfile i inventory.json '
 [.[]|select(.kind=="ReplicaSet" and .owner[0].controller==true and .owner[0].kind=="Deployment" and
 .owner[0].name=="target" and .owner[0].uid==$i[0].workload_uid)|.uid] as $owners|
 [.[] | select(.kind=="Pod")] | length==1 and (.[0] | .node==$node and .uid==$uid and
 .deleted==null and .phase=="Pending" and .labels["app.kubernetes.io/name"]=="target" and
 .labels["trg31.io/target"]=="target" and (.owner|length)==1 and .owner[0].kind=="ReplicaSet" and
 .owner[0].controller==true and $owners==[.owner[0].uid] and
 .app[0].image==$c[0].images.probe and .init[0].image==$c[0].images.gate and
 (.init_statuses|length)==1 and .init_statuses[0].name=="trg31-gate" and
 .init_statuses[0].state.running!=null and .init_statuses[0].restartCount>0 and
 .init_statuses[0].lastState.terminated.exitCode==1 and
 (.statuses|length)==1 and .statuses[0].state.waiting.reason=="PodInitializing" and
 .statuses[0].started==false and .statuses[0].containerID==null and
 .statuses[0].restartCount==0 and .statuses[0].lastState=={})' trg31-protected.json >/dev/null
jq -Rse 'split("\n") | if .[-1]=="" then .[:-1] else . end |
 (length>0 and length%2==0 and all(to_entries[]; .value==
 (if .key%2==0 then "trg32-check stage=sync.acquire errno=1" else "target not verified; marker withheld" end)))' agent.log >/dev/null
'''
HOLD=r'''
# Only verify the existing read-only target cgroup bind in the maintenance Pod specification.
# The path or a dead Pod is never used as proof the kernel cgroup itself has disappeared.
hold(){
 local path
 path="/sys/fs/cgroup/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod@{uid//-/_}.slice"
 k -n trg31-system get pod "$run-retire" -o json |jq -ce --arg uid "$uid" --arg node "$node" --arg path "$path" --arg run "$run" \
     --slurpfile a agent-created.jsonl --slurpfile c settings.json --slurpfile b trg31-system.json '
 .metadata.uid as $id | select(
   [$a[]|select(.name==$run+"-retire" and .target_uid==$uid)|.uid]==[$id] and
   [$b[0][]|select(.kind=="Pod" and .name==$run+"-retire" and .app[0].image==$c[0].images.agent)|.uid]==[$id] and
   .metadata.labels["trg32.io/pilot"]==$run and .metadata.deletionTimestamp==null and
   (.metadata.ownerReferences//[])==[] and .spec.nodeName==$node and .spec.serviceAccountName=="retire" and
   .spec.restartPolicy=="Never" and .spec.activeDeadlineSeconds==900 and (.spec.containers|length)==1 and
   [.spec.volumes[]|select(.name=="cg")|.hostPath]==[{path:$path,type:"Directory"}] and
   (.spec.containers[0]|.name=="retire" and .image==$c[0].images.agent and .args==["hold"] and
    (.command//[])==[] and [.env[]|select(.name=="TRG32_TARGET_POD_UID")|.value]==[$uid] and
    [.env[]|select(.name=="TRG32_TARGET_CGROUP")|.value]==[$path] and
    any(.volumeMounts[];.name=="cg" and .mountPath=="/host/cgroup" and .readOnly==true) and
    (.securityContext.capabilities.add|sort)==["BPF","NET_ADMIN"]) and
   .status.containerStatuses[0].restartCount==0)|
   {uid:$id,phase:.status.phase,read_only_cgroup_spec:true,host_path_bound_to_target:true}'
}
'''
CHECK=r''' .probe.version=="trg32-readonly-inventory-v1" and .probe.boot_verified==true and
 .probe.retained_inventory_verified==true and .probe.empty_verified==false and
 .probe.cgroup_removed=="unknown" and .probe.links_detached=="unknown" and
 .probe.programs_verified==false and .probe.pins_removed==false and
 .probe.first==.probe.second and .probe.first.gates.secure==true and .probe.first.gates.count==0 and
 .probe.first.gates.ro==true and .probe.first.state.ro==true and .probe.first.pins.ro==true and
 .probe.first.state.secure==true and .probe.first.state.count==1 and .probe.first.state.durable_candidate==true and
 .probe.first.pins.fs=="bpf" and .probe.first.pins.secure==true and .probe.first.pins.count==1 and
 .probe.first.pins.trg32.secure==true and .probe.first.pins.trg32.count==1 and
 .probe.first.pins.trg32.pod_uid==.pod and .probe.first.pins.trg32.pod.secure==true and
 .probe.first.pins.trg32.pod.count==4 and
 .probe.first.pins.trg32.pod.entries==["trg31_counts","trg31_egress","trg31_ingress","trg31_lease"] and
 (.probe.first.pins.trg32.pod.inventory_sha256|test("^[0-9a-f]{64}$")) and
 .hold.uid==$holder and .hold.read_only_cgroup_spec==true and .hold.host_path_bound_to_target==true and
 .retry=="trg32-pilot-c-04" and .retry_sha256==$retry_hash) | .audit_uid'''

def scripts():
    probe=(HERE/"inspect_pins.py").read_bytes().replace(b'\r\n',b'\n')
    digest=hashlib.sha256(probe).hexdigest()
    pin="printf '%s  inspect_pins.py\\n' "+digest+" |sha256sum --quiet -c -\n"
    check=original("empty-check.sh")
    check=once(check,'jq -e --arg r "$run" --arg node "$node"',pin+GUARD+'jq -e --arg r "$run" --arg node "$node"')
    check=once(check,'.phase=="Failed" and .node==$node and','.phase=="Running" and .node==$node and')
    check=once(check,'.statuses[0].state.terminated.exitCode==1 and','.statuses[0].state.running!=null and')
    check=once(check,'scope\nname="$run-audit"',HOLD+'\nscope\nfirst_hold=$(hold)\nname="$run-inventory04"')
    check=once(check,'--rawfile code empty_check.py','--arg uid "$uid" --rawfile code inspect_pins.py')
    check=once(check,'env:[{name:"EXPECTED_BOOT"','env:[{name:"TARGET_UID",value:$uid},{name:"EXPECTED_BOOT"')
    check=once(check,'trg32-readonly-v1','trg32-readonly-inventory-v1')
    check=once(check,'src=$(sha256sum empty_check.py)', '''src=$(sha256sum inspect_pins.py)
retry_sum=$(sha256sum retry.json)
holder=$(hold)
[[ $(jq -er .uid <<<"$holder") == "$(jq -er .uid <<<"$first_hold")" ]]''')
    check=once(check,'--argjson probe "$result"','--argjson probe "$result" --argjson holder "$holder" --arg retry_hash "@{retry_sum%% *}"')
    check=once(check,'{run:$run,pod:$uid','{retry:"trg32-pilot-c-04",retry_sha256:$retry_hash,hold:$holder,run:$run,pod:$uid')
    access=original("empty-access.sh").replace("empty_check.py","inspect_pins.py").replace("empty.json","inventory04.json")
    access=access.replace("EMPTY_A_SHA256","INSPECT_A_SHA256").replace("EMPTY_B_SHA256","INSPECT_B_SHA256")
    access=access.replace("$run-audit","$run-inventory04")
    intro=pin+'''uid=$(jq -ser 'select(length==2 and (map(.target_uid)|unique|length)==1)|.[0].target_uid' agent-created.jsonl)
[[ $uid =~ ^[0-9a-f-]{36}$ ]]
'''+GUARD+HOLD+'''
holder=$(hold|jq -er .uid)
retry_sum=$(sha256sum retry.json)
'''
    access=once(access,'puid=$(jq -er --arg run "$run"',intro+'puid=$(jq -er --arg holder "$holder" --arg retry_hash "@{retry_sum%% *}" --arg run "$run"')
    access=access[:access.index(' .probe.version==')]+CHECK+access[access.index("' inventory04.json)"):]
    access=once(access,'if [[ -n $live ]];then\n rv=$(jq -er --arg id "$puid"','''[[ -n $live ]] || { echo "missing audit" >&2;exit 3; }
if [[ -n $live ]];then
 rv=$(jq -er --arg id "$puid" --arg uid "$uid"''')
    access=once(access,'.spec.containers[0].command==["python3"', '''.spec.containers[0].securityContext.capabilities.drop==["ALL"] and (.spec.containers[0].securityContext.capabilities.add//[])==[] and
 [.spec.containers[0].env[]|select(.name=="TARGET_UID")|.value]==[$uid] and
 .spec.containers[0].command==["python3"''')
    access=once(access,'echo "verified withdrawal', 'echo "C04 retained inventory, no unpin, no native retirement, no verified removal of cgroup" >&2\necho "verified withdrawal')
    def convert(s):
        return s.replace("read-only-check-after-early-failure","read-only-inventory-after-sync-failure").replace('@{','$'+'{').encode()
    return {'inspect.sh':convert(check),'access.sh':convert(access),'inspect_pins.py':probe}

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument('--dest',required=True,type=Path)
    opt=p.parse_args()
    outputs=scripts()
    opt.dest.mkdir(mode=0o700,parents=False,exist_ok=False)
    for name,value in outputs.items():
        with (opt.dest/name).open("xb") as f:f.write(value)
        print(hashlib.sha256(value).hexdigest(),name)
