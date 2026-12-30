"""Emit an internal sh+jq teardown only after both complete archives have replayed."""
import base64
import json
from pathlib import Path
import re
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import review
from layout import layout,need

UUID=r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}"


def script(a,b,block,attempt,digest,revision):
    need(re.fullmatch("sha256:[0-9a-f]{64}",digest) and re.fullmatch("[0-9a-f]{40}",revision),"image-source")
    report=review.verify(a,b,block,attempt,digest,revision)
    h=review.reader()
    h.read=lambda name:a[name]
    opening=h.decode(a["opening.json"])
    result=h.decode(a["result.json"])
    schedule=layout(block,attempt)
    run=schedule["run"]
    mappings=[]
    seen=set()
    for item,s in zip(schedule["items"],result["attempts"]):
        files=h.archive(s)
        log=h.lines(files["p5"])
        prepared,=[r["result"] for r in log if r["name"]=="prepared"]
        cfg=prepared["config"]
        def control(value):
            need(re.fullmatch(UUID,value) and value not in seen,"uid")
            seen.add(value)
            return value
        need(cfg["key_sha256"]==s["key_sha256"] and h.hex64(cfg["key_sha256"]),"issuer")
        tag="r%02d"%item["rank"]
        mappings.append(" ".join([item["mode"],tag,control(cfg["uid"]),cfg["key_sha256"],
                                  *[control(prepared["assessments"][k]) for k in h.SLOTS]]))
    need(len(seen)==39,"objects")
    return "set -eu\nrun=%s\npodsha=%s\nplan=%s\nimage=%s\n"%(
        run,opening["identity"]["uid"],report["spec_sha256"],digest)+r'''
q=trg-q1
pending=""
record() {
    namespace=$1 kind=$2 name=$3 version=$4 condition=$5 pin=$6 rank=$7 issuer=$8
    resource=$kind
    case "$version" in
      /apis/*) group=$(echo "$version" | cut -d/ -f3); resource="$kind.$group";;
    esac
    obj=$(kubectl -n "$namespace" get "$resource" "$name" --ignore-not-found=true -o json)
    test -n "$obj" || return 0
    printf '%s' "$obj" | jq -e --arg run "$run" --arg ns "$namespace" --arg name "$name" \
        --arg pin "$pin" --arg rank "$rank" --arg image "$image" --arg plan "$plan" \
        '(.metadata.name==$name and .metadata.namespace==$ns and (.metadata.uid|test("^[0-9a-f-]{36}$")) and
        (.metadata.resourceVersion|test("^[a-zA-Z0-9._-]+$")) and
        (.metadata.ownerReferences//[] | length)==0 and .metadata.deletionTimestamp==null and
        ($pin=="" or .metadata.uid==$pin)) and ('"$condition"')' >/dev/null || {
        echo "REFUSED $namespace $kind $name"; exit 3; }
    case "$namespace/$kind" in
    "$q/pods")
        test "$(printf '%s' "$obj" | jq -j '.metadata.uid' | sha256sum | cut -d' ' -f1)" = "$podsha";;
    "$q/configmaps")
        test "$(printf '%s' "$obj" | jq -j '.data["trial.json"]' | sha256sum | cut -d' ' -f1)" = "$plan";;
    */configmaps)
        test "$(printf '%s' "$obj" | jq -j '.data.trustedPublicKeyB64' | base64 -d | sha256sum | cut -d' ' -f1)" = "$issuer";;
    esac
    body=$(printf '%s' "$obj" | jq -c '{apiVersion:"v1",kind:"DeleteOptions",preconditions:(.metadata|{uid,resourceVersion})}')
    pending="$pending
$version/namespaces/$namespace/$kind/$name $body"
}
direct() {
    record "$1" "$2" "$run" "$3" '.metadata.labels["trg31.io/a88"]==$run and ('"$4"')' "" "" ""
}
direct "$q" pods /api/v1 '.spec.serviceAccountName=="q1-collector" and .status.phase=="Succeeded" and
    .spec.containers[0].name=="measure" and (.spec.containers[0].image|endswith("/trg/adaptive88b@"+$image))
    and any(.spec.containers[0].env[]; .name=="A88_PIN" and .value==$plan)'
for role in a u; do
    ns="trg31-hc-$role"
    direct "$ns" rolebindings /apis/rbac.authorization.k8s.io/v1 '.roleRef.name==$run and .roleRef.kind=="Role"
        and (.subjects|length)==1 and .subjects[0].kind=="ServiceAccount"
        and .subjects[0].name=="q1-collector" and .subjects[0].namespace=="trg-q1"'
    direct "$ns" roles /apis/rbac.authorization.k8s.io/v1 '(.rules|length)==7 and
        any(.rules[]; .resources==["artifacttrustassessments/status"] and (.resourceNames|length)>=12 and
        all(.resourceNames[];test("^p5-r[0-9]{2}-(high|medium|low)-[1-4]$")))'
done
while read -r mode tag source key refs; do
    ns="trg31-hc-$mode"
    set -- $refs
    test "$#" -eq 12
    for level in high medium low; do
        for n in 1 2 3 4; do
            record "$ns" artifacttrustassessments "p5-$tag-$level-$n" /apis/trust.trustgap.io/v1alpha1 \
                '.metadata.labels["trg31.io/a88"]==$run and .metadata.labels["trg31.io/rank"]==$rank
                 and .metadata.labels["trg.campaign/id"]=="trg31-hc" and .metadata.generation==1
                 and .spec.workload.namespace==$ns and .spec.workload.kind=="Deployment"
                 and .spec.workload.name==("p5-"+.metadata.labels["trg.campaign/slot"])
                 and .metadata.name==("p5-"+$rank+"-"+.metadata.labels["trg.campaign/slot"])' "$1" "$tag" ""
            shift
        done
    done
    record "$ns" configmaps "trustgap-controlled-evidence-$tag" /api/v1 \
        '.immutable and .metadata.labels["trg.campaign/id"]=="trg31-hc"
         and .metadata.labels["trg31.io/rank"]==$rank and .data.baseURL=="http://127.0.0.1:18773"' \
        "$source" "$tag" "$key"
done <<'A88'
'''+"\n".join(mappings)+r'''
A88
direct "$q" networkpolicies /apis/networking.k8s.io/v1 '.spec.podSelector.matchLabels=={"trg31.io/a88":$run} and
    (.spec.ingress//[]|length)==0 and (.spec.egress|length)==2'
direct "$q" configmaps /api/v1 '.immutable and (.data|has("trial.py")) and (.data|has("trial.json"))'
printf '%s\n' "$pending" | while read -r url body; do
    if [ -n "$url" ]; then
        printf '%s' "$body" | kubectl delete --raw="$url" -f - >/dev/null
        echo "REMOVED $url"
    fi
done
'''


if __name__=="__main__":
    a,b=[{k:base64.b64decode(v,validate=True) for k,v in copy.items()} for copy in json.load(sys.stdin)]
    print(script(a,b,sys.argv[1],int(sys.argv[2]),sys.argv[3],sys.argv[4]))
