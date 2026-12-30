"""Emit an internal teardown for a single P2 attempt. No cluster calls here.

A valid backup may document a failed or incomplete attempt. Its existence
never marks that attempt as a successful scientific outcome. A remaining TRG
quarantine must be resolved by TRG before removal of any lab resource.
"""
import gzip
import hashlib
import json
import re

FILES=("opening.json","raw.json.gz","result.json")
UUID=r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"
DIGEST=r"[0-9a-f]{64}"
PILOT="/trg/hc-pilot@sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824"


def require(v, label):
    if not v:
        raise ValueError(label)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(raw):
    def unique(rows):
        value=dict(rows)
        require(len(value)==len(rows),"duplicate-key")
        return value
    return json.loads(raw,object_pairs_hook=unique)


def unpack(a,b,unit,attempt):
    require(a is not b and all(type(a[k]) is bytes and a[k] and type(b[k]) is bytes and
                               a[k]==b[k] for k in FILES),"backup")
    require(re.fullmatch("p2r0[1-8]a[0-9]{2}",attempt) and unit=="p2-plan-"+attempt[3:5],"run")
    opening=read(a["opening.json"])
    d=read(gzip.decompress(a["raw.json.gz"]))
    res=read(a["result.json"])
    p=d["plan"]
    require(res["raw_sha256"]==sha(a["raw.json.gz"]) and re.fullmatch(DIGEST,opening["input"])
            and re.fullmatch(UUID,d["client_uid"]) and opening["instance"]==sha(d["client_uid"].encode()),"opening")
    require(res["unit"]==unit==p["unit"] and res["attempt"]==attempt==p["name"]
            and res.get("retry_of")==p.get("retry_of") and
            re.fullmatch("[a-z0-9]{5,50}\\.azurecr\\.io",p["registry"]) and
            p["ref"]==p["registry"]+PILOT,"plan")
    require(set(p["pins"])=={"read88.py","p2analyze.py","p2.py","dual.py","observer.py","collect.py",
                              "render.py","workload.py","replay.py","emit.py"} and
            all(re.fullmatch(DIGEST,val) for val in p["pins"].values()),"code")
    return opening,d,res


def script(a,b,unit,attempt):
    opening,d,_=unpack(a,b,unit,attempt)
    dep,ata=d.get("uids",["",""])
    cfg=d.get("source_uid","")
    require(all(v=="" or re.fullmatch(UUID,v) for v in (dep,ata,cfg)), "identity")
    return "set -eu\nrun=%s\nexpected=%s\nopened=%s\ndep=%s\nata=%s\ncfg=%s\nimage=%s\n"%(
        attempt,opening["instance"],opening["input"],dep,ata,cfg,d["plan"]["ref"])+r'''
ns=trg31-hc-a
sink=trg-q1
hashfield() { jq -j "$1" | sha256sum | cut -d' ' -f1; }
pending=""
record() {
    namespace=$1 kind=$2 name=$3 version=$4 condition=$5
    resource=$kind
    case "$version" in
      /apis/*) group=$(echo "$version" | cut -d/ -f3); resource="$kind.$group";;
    esac
    obj=$(kubectl -n "$namespace" get "$resource" "$name" --ignore-not-found=true -o json)
    test -n "$obj" || return 0
    printf '%s' "$obj" | jq -e --arg run "$run" --arg ns "$namespace" --arg name "$name" \
        --arg dep "$dep" --arg ata "$ata" --arg cfg "$cfg" --arg image "$image" \
        '(.metadata.name==$name and .metadata.namespace==$ns and (.metadata.uid|test("^[0-9a-f-]{36}$")) and
        (.metadata.resourceVersion|test("^[a-zA-Z0-9._-]+$"))) and ('"$condition"')' >/dev/null || {
        echo "REFUSED $namespace $kind $name"; exit 3; }
    if [ "$namespace/$kind" = "$sink/pods" ]; then
        test "$(printf '%s' "$obj" | hashfield '.metadata.uid')" = "$expected"
    fi
    if [ "$namespace/$kind" = "$sink/configmaps" ]; then
        test "$(printf '%s' "$obj" | hashfield '.data["trial.json"]')" = "$opened"
    fi
    body=$(printf '%s' "$obj" | jq -c '{apiVersion:"v1",kind:"DeleteOptions",preconditions:(.metadata|{uid,resourceVersion})}')
    pending="$pending
$version/namespaces/$namespace/$kind/$name $body"
}
direct() {
    record "$1" "$2" "$3" "$4" '.metadata.labels["trg31.io/p2-run"]==$run and ('"$5"')'
}
# Keep the owner if a policy remains. Only TRG may withdraw it.
policy=$(kubectl -n "$ns" get networkpolicies.networking.k8s.io trustgap-quarantine-p2d-target --ignore-not-found=true -o name)
test -z "$policy" || { echo "REFUSED remaining TRG quarantine"; exit 3; }
direct "$sink" pods "$run" /api/v1 '.metadata.labels["trg31.io/p2-sink"]==$run and .spec.serviceAccountName=="q1-collector" and (.status.phase=="Succeeded" or .status.phase=="Failed") and .spec.containers[0].image==$image'
direct "$ns" rolebindings "$run" /apis/rbac.authorization.k8s.io/v1 '.roleRef.name==$run and .roleRef.kind=="Role" and (.subjects|length)==1 and .subjects[0].name=="q1-collector" and .subjects[0].namespace=="trg-q1"'
direct "$ns" roles "$run" /apis/rbac.authorization.k8s.io/v1 'any(.rules[]; (.resourceNames//[])|index("p2d-target")!=null)'
deploy='.spec.template.metadata.labels["trg31.io/p2-attempt"]==$run and .spec.selector.matchLabels["trg31.io/p2-attempt"]==$run and .spec.template.spec.serviceAccountName=="workload"'
direct "$ns" deployments p2d-target /apis/apps/v1 "$deploy"' and (.metadata.uid==$dep or $dep=="") and .spec.template.spec.containers[0].image==$image and .spec.selector.matchLabels["trg31.io/target"]=="p2d-target" and .spec.selector.matchLabels["trg31.io/p2-role"]=="target"'
direct "$ns" deployments "$run-w" /apis/apps/v1 "$deploy"' and .spec.selector.matchLabels["trg31.io/p2-role"]=="witness"'
owned='.metadata.labels["trg31.io/manager"]=="controller31" and .metadata.labels["trg31.io/assessment"]==$ata and .metadata.labels["trg31.io/workload"]==$dep and .metadata.labels["trg31.io/target"]=="p2d-target" and $dep!="" and $ata!=""'
record "$ns" configmaps trg31-decision /api/v1 "$owned"
record "$ns" configmaps trg31-anchor /api/v1 "$owned"
record "$ns" configmaps trustgap-controlled-evidence /api/v1 '(.metadata.uid==$cfg or $cfg=="") and .metadata.labels["trg31.io/attempt"]==$run and .immutable'
direct "$ns" artifacttrustassessments p2d-target /apis/trust.trustgap.io/v1alpha1 '(.metadata.uid==$ata or $ata=="") and .spec.artifactRef==$image and .spec.workload.name=="p2d-target" and .spec.workload.namespace==$ns'
direct "$ns" configmaps "$run" /api/v1 '.immutable and (.data|has("probe88.py")) and (.data|has("p2.py"))'
direct "$sink" networkpolicies "$run" /apis/networking.k8s.io/v1 '.spec.podSelector.matchLabels["trg31.io/p2-sink"]==$run'
direct "$sink" configmaps "$run" /api/v1 '.immutable and (.data|has("read88.py")) and (.data|has("trial.json"))'
printf '%s\n' "$pending" | while read -r url body; do
    if [ -n "$url" ]; then
        printf '%s' "$body" | kubectl delete --raw="$url" -f - >/dev/null
        echo "REMOVED $url"
    fi
done
'''

