"""Produce a scoped private, UID/RV-conditional retirement from two verified backup reads."""
import argparse,base64,json,re,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import arm,read_live as L
from plan import sha,decode,pack,require as check
from adapter import b64,scope_hash
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

UID=re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
def prepare(data):
    run=data["run"]
    body=b64(data["left"])
    check(body==b64(data["right"]),"two_copies")
    raw=L.archive(body,data["sha256"],run)
    doc=decode(raw["render.json"])
    state=decode(raw["status.json"])
    phase=doc["phase"]
    check(doc["run"]==run and doc["position"] in L.H.positions() and doc["position"]["id"]==run
        and doc["ns"]=="trg31-hc-a" and doc["sys"]=="trg31-hc-u" and doc["ata"]=="assessment" and
        doc["target"]=="target" and phase in ("qualification","comparison") and state["scope"] is True,"identity")
    check(all(UID.fullmatch(state[k]) for k in ("cluster","namespace","journal_namespace","node","boot")),"cluster")
    check(re.fullmatch(r"aks-[0-9a-z-]+",doc["node"]),"node")
    created=L.lines(raw["created.jsonl"])
    seen=set()
    byname={}
    for row in created:
        key=row["ns"],row["kind"],row["name"]
        check(row["ns"] in (doc["ns"],doc["sys"]) and UID.fullmatch(row["uid"]) and key not in byname and
              row["uid"] not in seen and row["rv"],"created")
        seen.add(row["uid"])
        byname[key]=row["uid"]
    scope=None
    if "scope.json" in raw:
        k=decode(raw["scope.json"])
        scope=dict(ClusterUID=state["cluster"],NamespaceUID=state["namespace"],Namespace=doc["ns"],
            Workload=doc["target"],Image=doc["leaf"],Backend="C",JournalNamespace=doc["sys"],JournalName=run,
            JournalUID=byname[doc["sys"],"ConfigMap",run],PublicKeyB64=k["TRG32_PUBLIC_KEY_B64"],SourceKeyB64=k["TRG32_SOURCE_KEY_B64"])
        check(k["TRG32_CLUSTER_UID"]==scope["ClusterUID"] and k["TRG32_NAMESPACE_UID"]==scope["NamespaceUID"]
            and k["TRG32_JOURNAL_UID"]==scope["JournalUID"] and k["TRG32_JOURNAL_NAME"]==run and
            k["TRG32_WORKLOAD_UID"]==byname[doc["ns"],"Deployment",doc["target"]] and
            k["TRG32_ASSESSMENT_UID"]==byname[doc["ns"],"ArtifactTrustAssessment",doc["ata"]] and
            k["TRG31_IMAGE"]==doc["leaf"] and scope["PublicKeyB64"]!=scope["SourceKeyB64"],"scope")
    opening={}
    if raw.get("open.json"):
        obs=decode(raw["open.json"])
        check(scope and obs["UID"]==scope["JournalUID"] and obs["RV"]==obs["Again"] and obs["Anchor"]==obs["Data"]["record"]
            and UID.fullmatch(obs["channelUID"]) and UID.fullmatch(obs["AnchorUID"]) and
            obs["channelUID"]!=obs["AnchorUID"],"opening")
        verify_decision(obs["Data"],scope,created)
        opening=dict(AnchorUID=obs["AnchorUID"],channelUID=obs["channelUID"])
    cfg={k:doc[k] for k in ("run","target","ata","ns","sys","node","phase")}
    return dict(raw_sha256=data["sha256"],manifest_sha256=sha(raw["SHA256SUMS"]),run=run,phase=phase,render=cfg,
        scope=scope,status=state,created=created,opening=opening,cluster=state["cluster"],
        namespace=state["namespace"],journal_namespace=state["journal_namespace"])

def verify_decision(data,scope,created):
    check(scope and set(data)=={"record","signature"},"decision_fields")
    pk=Ed25519PublicKey.from_public_bytes(b64(scope["PublicKeyB64"]))
    msg=("TRG32/decision/v1\n"+scope_hash(scope)+"\n"+data["record"]).encode("ascii")
    pk.verify(b64(data["signature"]),msg)
    record=decode(data["record"])
    b=record["Binding"]
    owners={(x["kind"],x["name"]):x["uid"] for x in created if x["ns"]==scope["Namespace"]}
    check(record["Generation"]>0 and b["Backend"]=="C" and b["Image"]==scope["Image"] and
          b["WorkloadUID"]==owners["Deployment","target"] and
          b["AssessmentUID"]==owners["ArtifactTrustAssessment","assessment"],"binding")
    return record

def verify_backup(ticket,data):
    one,two=b64(data["left"]),b64(data["right"])
    check(one==two and data["sha256"]==sha(one),"journal_copies")
    env=decode(one)
    snap=decode(env["snapshot"])
    check(all(snap[k]==ticket[k] for k in ("raw_sha256","manifest_sha256","run","phase","cluster","namespace",
          "journal_namespace","scope")),"foreign_journal")
    run=ticket["run"]
    j=snap["journal"]
    uid,=[o["uid"] for o in ticket["created"] if (o["kind"],o["ns"],o["name"])==("ConfigMap","trg31-hc-u",run)]
    check(j["uid"]==uid and j["name"]==run and j["namespace"]=="trg31-hc-u" and j["labels"]["trg32.io/link"]==run
        and j["rv"] and env["archive_name"]==run+"-seal-"+uid and UID.fullmatch(env["archive_uid"]) and
        env["archive_uid"]!=uid and env["archive_rv"],"identity")
    if j["data"]=={"bootstrap":"trg32/v1"}:
        check(not ticket["opening"] and ticket["status"]["stage"]!="collected","bootstrap")
    else:
        verify_decision(j["data"],ticket["scope"],ticket["created"])
    return sha(one)

def script(ticket,expected=""):
    payload=pack(ticket)+b"\n"
    base=arm.cleanup()
    first=base[:base.index("run=$1")]
    middle=base[base.index("cfg=$run/render.json"):base.index('du=$(uidof')]
    body=base[base.index('du=$(uidof'):]
    if expected:middle=middle[:middle.index("retire(){")]
    intro="""set +x
ticket=$1
[[ -f $ticket && ! -L $ticket ]]
[[ $(sha256sum "$ticket"|awk '{print $1}') == '_TICKET_' ]]
run=$(jq -er .run "$ticket")
[[ $run =~ ^nv32h-0[1-8]-[12]$ && ! -e $run && ! -L $run ]]
operation=_OP_
expected='_SEAL_'
mkdir -m 700 -- "$run"
jq -c .render "$ticket" > "$run/render.json"
jq -c .status "$ticket" > "$run/status.json"
jq -c '.created[]' "$ticket" > "$run/created.jsonl"
jq -c '.opening|select(length>0)' "$ticket" > "$run/open.json"
"""
    intro=intro.replace("_TICKET_",sha(payload)).replace("_OP_","release" if expected else "preserve").replace("_SEAL_",expected)
    return (first+intro+middle+("" if expected else body)+"\n"+(HERE/"preserve.sh").read_text(encoding="utf-8")).encode()

def main():
    p=argparse.ArgumentParser()
    p.add_argument("stage",choices=("preserve","release"))
    p.add_argument("out",type=Path)
    opt=p.parse_args()
    data=decode(sys.stdin.buffer.read())
    ticket=prepare(data)
    expected=""
    if opt.stage=="release":
        check(ticket["phase"]=="qualification","never_release_nominal")
        expected=verify_backup(ticket,data["journal"])
    opt.out.mkdir(exist_ok=False,mode=0o700)
    for name,value in (("ticket.json",pack(ticket)+b"\n"),(opt.stage+".sh",script(ticket,expected))):
        with (opt.out/name).open("xb") as f:f.write(value)
        print(sha(value),name)

if __name__=="__main__":
    try:main()
    except Exception as exc:
        reason=str(exc) if isinstance(exc,ValueError) and re.fullmatch("[a-z_]+",str(exc)) else type(exc).__name__
        print(reason,file=sys.stderr);raise SystemExit(3)
