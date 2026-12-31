"""Generate one read-only clock probe and check equal copies before scoped retirement."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shlex

N="trg31-hc-u"
NAME="v32fast02-clock"
LABEL="trg32.io/time-only"
IMAGE="/trg/hc-pilot@sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824"
SCRIPT="82d052853b5370a3af96610482d3ff6ace3d95a10dbb6e22edfaa7df80bcf902"
U=5_000_000
def sha(b):return hashlib.sha256(b).hexdigest()
def need(v,why):
    if not v:raise ValueError(why)
def packed(v):return json.dumps(v,separators=(",",":"))
def objects(registry,nodes):
    need(re.fullmatch(r"trg31[a-z0-9]+\.azurecr\.io",registry) and len(nodes)==2 and len(set(nodes))==2 and
         all(re.fullmatch("aks-[a-z0-9-]{1,59}",n) for n in nodes),"scope")
    script=Path(__file__).with_name("clock_runtime.py").read_bytes()
    need(sha(script)==SCRIPT,"clock-runtime")
    def selector(role):return dict(matchLabels={LABEL:NAME+"-"+role})
    policies={}
    pods={}
    for role,node in zip(("target","probe"),nodes):
        target=role=="target"
        m=dict(namespace=N,name=NAME+"-"+role,labels=selector(role)["matchLabels"])
        direction="ingress" if target else "egress"
        peer="probe" if target else "target"
        spec=dict(podSelector=selector(role),policyTypes=["Ingress","Egress"],ingress=[],egress=[])
        spec[direction]=[{"from" if target else "to":[dict(podSelector=selector(peer))],
                          "ports":[dict(protocol="TCP",port=8079)]}]
        policies[role]=dict(apiVersion="networking.k8s.io/v1",kind="NetworkPolicy",metadata=m,spec=spec)
        def field(name,path):return dict(name=name,valueFrom=dict(fieldRef=dict(fieldPath=path)))
        env=[field("POD_UID","metadata.uid"),field("NODE","spec.nodeName"),dict(name="ROLE",value=role),
             field("ADDRESS","status.podIP") if target else dict(name="ADDRESS",value="unset")]
        c=dict(name="clock",image=registry+IMAGE,imagePullPolicy="IfNotPresent",
               command=["python3","-I","-B","-S","-c",script.decode()],env=env,
               resources=dict(requests=dict(cpu="10m",memory="32Mi"),limits=dict(cpu="500m",memory="96Mi")),
               securityContext=dict(allowPrivilegeEscalation=False,readOnlyRootFilesystem=True,
                                    capabilities=dict(drop=["ALL"])))
        pods[role]=dict(apiVersion="v1",kind="Pod",metadata=m,
            spec=dict(restartPolicy="Never",activeDeadlineSeconds=100,terminationGracePeriodSeconds=2,
                      enableServiceLinks=False,automountServiceAccountToken=False,serviceAccountName="workload",
                      securityContext=dict(runAsNonRoot=True,runAsUser=10001,runAsGroup=10001,
                                           seccompProfile=dict(type="RuntimeDefault")),
                      nodeSelector={"kubernetes.io/hostname":node},containers=[c]))
    return policies,pods

def render(registry,nodes):
    policies,pods=objects(registry,nodes)
    main=r'''set -euo pipefail
export LC_ALL=C
ns=trg31-hc-u
run=v32fast02-clock
step=begin
trap 'rc=$?; if [ "$rc" != 0 ]; then echo "CLOCK_ABORT $step $rc"; fi' EXIT
k() { kubectl -n "$ns" --request-timeout=8s "$@"; }
hashfield() { jq -j "$1" | sha256sum | cut -d' ' -f1; }
for role in target probe; do
  for resource in pods networkpolicies.networking.k8s.io; do
    test -z "$(k get "$resource" "$run-$role" --ignore-not-found -o name)"
  done
  test "$(k get pods -l "trg32.io/time-only=$run-$role" -o json | jq '.items|length')" -eq 0
done
step=create
policy1=$(printf '%s' @P1@ | k create -f - -o json | hashfield .metadata.uid)
policy2=$(printf '%s' @P2@ | k create -f - -o json | hashfield .metadata.uid)
uid1=$(printf '%s' @C1@ | k create -f - -o json | hashfield .metadata.uid)
step=target
for i in {1..35}; do
  if test "$(k logs "$run-target" -c clock 2>/dev/null || true)" = READY; then break; fi
  sleep 1
done
test "$(k logs "$run-target" -c clock)" = READY
t=$(k get pod "$run-target" -o json)
test "$(printf '%s' "$t" | hashfield .metadata.uid)" = "$uid1"
ip=$(printf '%s' "$t" | jq -er '.status.podIP|select(test("^[0-9.]+$"))')
uid2=$(printf '%s' @C2@ | jq --arg a "$ip" '.spec.containers[0].env[3].value=$a' | k create -f - -o json | hashfield .metadata.uid)
step=exchange
for role in probe target; do
  for i in {1..65}; do
    j=$(k get pod "$run-$role" -o json)
    phase=$(printf '%s' "$j" | jq -r '.status.phase')
    if test "$phase" = Succeeded || test "$phase" = Failed; then break; fi
    sleep 1
  done
  test "$phase" = Succeeded
  printf '%s' "$j" | jq -e --arg r "$run-$role" --arg image "@IMAGE@" '
    .metadata.labels["trg32.io/time-only"]==$r and ((.metadata.ownerReferences//[])|length)==0 and
    .spec.serviceAccountName=="workload" and .spec.automountServiceAccountToken==false and
    .spec.nodeName==.spec.nodeSelector["kubernetes.io/hostname"] and (.spec.containers|length)==1 and
    .spec.containers[0].image==$image and .status.containerStatuses[0].restartCount==0 and
    .status.containerStatuses[0].state.terminated.exitCode==0' >/dev/null
  h=$(printf '%s' "$j"|hashfield .metadata.uid)
  if test "$role" = target; then
    test "$h" = "$uid1"
    test "$(printf '%s' "$j" | jq -er '.status.podIP')" = "$ip"
    a=$(k logs "$run-$role" -c clock | tail -n 1)
  else
    test "$h" = "$uid2"
    source=$(printf '%s' "$j" | hashfield .status.podIP)
    b=$(k logs "$run-$role" -c clock)
  fi
done
step=seal
proof=$(printf '{"name":"v32fast02-clock","script":"@SCRIPT@","uids":["%s","%s","%s","%s"],"source":"%s","nodes":["@N0@","@N1@"],"target":%s,"probe":%s}' "$uid1" "$uid2" "$policy1" "$policy2" "$source" "$a" "$b" | base64 | tr -d '\n')
test "$(printf %s "$proof" | wc -c)" -le 9400
echo "CLOCK32 $proof"
'''
    for key,v in (("@P1@",policies["target"]),("@P2@",policies["probe"]),
                  ("@C1@",pods["target"]),("@C2@",pods["probe"])):
        main=main.replace(key,shlex.quote(packed(v)))
    return main.replace("@IMAGE@",registry+IMAGE).replace("@SCRIPT@",SCRIPT).replace(
        "@N0@",sha(nodes[0].encode())).replace("@N1@",sha(nodes[1].encode()))

def unique(seq):
    d=dict(seq)
    need(len(d)==len(seq),"duplicate")
    return d

def bounds(rows):
    need(len(rows)==12,"count")
    left=[];right=[]
    for a,b,c in rows:
        for x in (a,b,c):
            need(len(x)==3 and all(type(v) is int and v>0 for v in x) and x[0]<=x[2],"point")
        left.extend((a,c))
        right.append(b)
    spans=[]
    for stream in (left,right):
        need(all(x[2]<=y[0] and x[1]<=y[1] for x,y in zip(stream,stream[1:])),"order")
        spans.append(max(t-a for a,t,b in stream)-min(t-b for a,t,b in stream))
    low=max(b[1]-c[1] for a,b,c in rows)
    high=min(b[1]-a[1] for a,b,c in rows)
    return dict(observed=12,low_ns=low,high_ns=high,span_ns=spans,
                within=(-U<=low<=high<=U and max(spans)<=U))

def checked(a,b):
    need(type(a) is bytes and type(b) is bytes and 0<len(a)<=7050 and a==b,"backup")
    d=json.loads(a,object_pairs_hook=unique)
    need(d["script"]==SCRIPT and d["name"]==NAME and len(d["uids"])==len(set(d["uids"]))==4
         and len(d["nodes"])==len(set(d["nodes"]))==2 and
         all(re.fullmatch("[0-9a-f]{64}",v) for v in [*d["uids"],*d["nodes"],d["source"]]),"identity")
    t,p=d["target"],d["probe"]
    need([t["node"],p["node"]]==d["nodes"] and [t["uid"],p["uid"]]==d["uids"][:2] and
        t["peer"]==[p["uid"],d["source"]] and p["peer"]==[t["uid"]] and
        t["role"]=="target" and p["role"]=="probe" and len(t["rows"])==len(p["rows"])==12,"link")
    rows=[]
    for i,((j,x),(k,l,m,r)) in enumerate(zip(t["rows"],p["rows"])):
        need(type(j) is type(k) is int and j==i==k and x==m,"exchange")
        rows.append((l,m,r))
    return d,rows

def review(a,b):
    d,rows=checked(a,b)
    return dict(check_sha256=sha(a),**bounds(rows))

def cleanup(a,b):
    """Emit UID + current RV guarded deletion of these two terminal Pods and their policies."""
    d,_=checked(a,b)
    return r'''set -euo pipefail
ns=trg31-hc-u
run=v32fast02-clock
declare -a paths bodies
save() {
  local r=$1 role=$2 expected=$3 kind=$4 ver=$5
  obj=$(kubectl -n "$ns" get "$r" "$run-$role" -o json)
  test "$(printf '%s' "$obj" | jq -j '.metadata.uid' | sha256sum | cut -d' ' -f1)" = "$expected"
  printf '%s' "$obj" | jq -e --arg n "$run-$role" --arg ns "$ns" --arg k "$kind" '
    .kind==$k and .metadata.name==$n and .metadata.namespace==$ns and
    .metadata.labels["trg32.io/time-only"]==$n and (.metadata.ownerReferences//[]|length)==0 and
    (.metadata.uid|test("^[0-9a-f-]{36}$")) and (.metadata.resourceVersion|test("^[0-9]+$")) and
    (if $k=="Pod" then .status.phase=="Succeeded" and .spec.containers[0].name=="clock"
     else .spec.podSelector.matchLabels=={"trg32.io/time-only":$n} end)' >/dev/null
  bodies+=("$(printf '%s' "$obj" | jq -c '{apiVersion:"v1",kind:"DeleteOptions",preconditions:(.metadata|{uid,resourceVersion})}')")
  paths+=("$ver/namespaces/$ns/$r/$run-$role")
}
save pods target @0@ Pod /api/v1
save pods probe @1@ Pod /api/v1
save networkpolicies target @2@ NetworkPolicy /apis/networking.k8s.io/v1
save networkpolicies probe @3@ NetworkPolicy /apis/networking.k8s.io/v1
for i in 0 1 2 3; do
  printf '%s' "${bodies[$i]}" | kubectl delete --raw="${paths[$i]}" -f - >/dev/null
done
echo CLOCK32_REMOVED
'''.replace("@0@",d["uids"][0]).replace("@1@",d["uids"][1]).replace("@2@",d["uids"][2]).replace("@3@",d["uids"][3])

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--registry",required=True)
    p.add_argument("--nodes",nargs=2,required=True)
    o=p.parse_args()
    print(render(o.registry,o.nodes),end="")
