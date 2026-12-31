"""Materialize only the private R1 render/replay tools. No API contact."""
import argparse
import base64
import re
import sys
from pathlib import Path

HERE=Path(__file__).resolve().parent
NV=HERE.parent
sys.path[:0]=[str(HERE),str(NV/"live")]
import build
from build import replace
import pair as P
import retirement as T
from pair import L,sha,check,pack,decode

# References to the two preserved raw dossiers, never an image tag or a status guess.
ARCHIVES=("3d9bb938714260ab5c68e0da57631f6c3f7589bc088c74f806dc067b05a5a3fc",
          "792b20a6541f4ff7303aa3aebc6c168fead66169fe4de9a175fe46cf046e2eb1")
SEALS=("be03713ac39b9798ac59f35f73fd91d37bd90a7f43de64b912ba097c5cd3706e",
       "a1017915af2762e7f32af53bbc7fb6fb8b2222095ee3bf40cc40b33d94dec8c5")
PATTERN="nv32h-01-[12]-r1"
OLD="nv32h-0[1-8]-[12]"
EXPERIMENT="nv32h-recovery-01-r1"
LIVE="""arm.py comparison.py series.py read_live.py pair.py reader.py cost.py proof.py actuator.py
grant_watch.sh fresh_probe.sh fenced_reads.sh invoke.sh measure.sh nvwatch.py prepare.sh
scope.sh watch.sh fetch.py pull.sh preserve.sh retirement.py retire.ps1 retire_ticket.py
aborted.py aborted.sh""".split()

def parents(folders,aks):
    provenance={}
    identity=set()
    for i,folder in enumerate(folders):
        data=decode((folder/"dual.json").read_bytes())
        check(data["run"]==build.RUNS[i] and data["sha256"]==ARCHIVES[i],"parent_run")
        ticket=T.prepare(data)
        check(ticket["phase"]=="comparison" and ticket["status"]["stage"]=="collected","parent_phase")
        journal=(folder/"journal.private.json").read_bytes()
        # Hash of the single local receipt already verified by the operator on both
        # storage accounts. This is *not* another remote re-read.
        check(sha(journal)==SEALS[i],"parent_seal")
        snap=decode(decode(journal)["snapshot"])
        check(all(snap[k]==ticket[k] for k in ("raw_sha256","manifest_sha256","cluster","namespace",
              "journal_namespace","scope","run","phase")),"seal_crosslink")
        j=snap["journal"]
        check(j["uid"]==ticket["scope"]["JournalUID"] and j["name"]==data["run"] and
              j["namespace"]=="trg31-hc-u" and j["uid"] not in identity,"seal_identity")
        identity.add(j["uid"])
        decision=T.verify_decision(j["data"],ticket["scope"],ticket["created"])
        if not i:
            check(P.read(data,aks)["row"]["verdict"]=="FAIL","unexpected_first")
        else:
            try: P.read(data,aks)
            except ValueError as ex: check(str(ex)=="state","not_expected_incident")
            else: raise ValueError("valid_parent_forbidden")
            files=L.archive(T.b64(data["left"]),data["sha256"],data["run"])
            doc,cfg=L.clock_config(files)
            raw,proofs=L.controllers(files,cfg)
            final=[decode(p["record"]) for p in proofs[-3:]]
            check([p["State"] for p in final]==["REVOKED","TRUSTED","Unknown"] and
                  decision==final[-1] and decision["Generation"]==43,"not_expected_transition")
            start=decode(files["start.json"])
            check(start+65*P.S <= P.A.nanos(final[-2]["Expires"]) <
                  decode(raw.splitlines()[-2])["utc_ns"] < start+80*P.S,"outside_recovery")
        provenance[data["run"]+"-r1"]=dict(series=EXPERIMENT,source_run=data["run"],
            source_sha256=data["sha256"],source_seal_sha256=SEALS[i],
            # Preserve the valid first-arm failure. A new measurement on 1 is
            # solely an independent matching control for the changed binaries.
            reason="recovery_state_unknown" if i else "matched_new_build",
            retry_of=data["sha256"] if i else None)
    check(len(provenance)==2,"parents")
    return provenance

def assemble(link,control,http,*,v2=False):
    check(len({control,http,L.CONTROL,L.IMAGE})==4 and all(re.fullmatch(r"sha256:[0-9a-f]{64}",v)
          for v in (control,http)),"new_images")
    pristine=L.bridge.content()
    def read(rel):return (NV/rel).read_bytes()
    out={p:read(p) for p in ("http_review.py","review.py","install/bridge.py","cadence.py",
                             *pristine, *("live/"+f for f in LIVE))}
    source=pristine["http_plan.py"]
    if v2:
        import build2
        pattern="nv32h-0[2-8]-[12]-r2"
        experiment="nv32h-recovery-r2"
        plan=replace(source,b'id=f"nv32h-{n:02d}-{j}"',b'id=f"nv32h-{n:02d}-{j}-r2"')
        out["http_plan.json"]=build2.plan()
    else:
        pattern=PATTERN
        experiment=EXPERIMENT
        plan=replace(source,b'id=f"nv32h-{n:02d}-{j}"',b'id=f"nv32h-{n:02d}-{j}"+("-r1" if n==1 else "")')
        out["http_plan.json"]=build.plan()
    out["http_plan.py"]=plan
    out["install/bridge.py"]=replace(out["install/bridge.py"],sha(source).encode(),sha(plan).encode())
    out["lineage.json"]=pack(link)+b"\n"
    for name in LIVE:
        k="live/"+name
        text=out[k].decode("utf8")
        text=text.replace(OLD,pattern)
        if name in ("arm.py","read_live.py"):
            text=replace(replace(text,L.IMAGE,http),L.CONTROL,control)
        if name=="arm.py":
            text=replace(text,build.PLAN,sha(out["http_plan.json"]))
            text=replace(text,'phase in ("qualification","comparison")','phase=="comparison"')
            text=replace(text,'sys=doc["sys"]',
                'doc["lineage"]='+repr(link)+'[run]\n    sys=doc["sys"]')
        if name=="series.py":
            text=replace(text,"    s=runner()","    sys.path.insert(0,str(HERE.parent))\n    from cadence import align\n    s=align(runner())")
            text=replace(text,"    arm.runner=lambda:s",'''    once=comparison.once
    s=once(s,"await_state(){",(HERE/"next.sh").read_text(encoding="utf-8")+"\\nawait_state(){")
    s=once(s,"   doc=$(await_state TRUSTED 5 probe)",
        "   local candidate\\n   candidate=$(next_candidate) || return 4\\n   doc=$(await_state TRUSTED 5 probe \\"$candidate\\")")
    s=once(s,"     a=$(probe_latest)",'     if [[ -n ${4:-} ]];then a=$4;set -- "$1" "$2" "$3";else a=$(probe_latest) || return 4;fi')
    s=once(s,"   (( age_us>=0 && age_us<=1100000 )) && break",
        "   (( $(utcus)<choose_limit && $(utcus)<begin-12000000 )) || return 4\\n   (( age_us>=0 && age_us<=1100000 )) && break")
    arm.runner=lambda:s''')
            out["live/next.sh"]=(HERE/"next.sh").read_bytes()
        if name=="read_live.py":
            text=replace(text,'    signer=doc["source"]', '''    check(doc["phase"]=="comparison" and doc["lineage"]=='''+repr(link)+'''[doc["run"]],"lineage")
    for step in ("start","id"):
        c=decode(files["control."+step+".json"])["container"]
        check(c["imageID"].split("@")[-1]==CONTROL and c["restartCount"]==0,"control_binary")
    signer=doc["source"]''')
        if name=="pair.py":
            text=replace(text,'count_towards_pairs=x["phase"]=="comparison",',
                'count_towards_pairs=False,count_towards_'+("r2" if v2 else "r1")+'=True,series="'+experiment+'",lineage={k:v for k,v in '+repr(link)+'.items() if k in (x["row"]["id"],y["row"]["id"])},')
        if name=="retire.ps1":
            text=replace(text,'[ValidateSet("preserve","verify","release")]','[ValidateSet("preserve","verify")]')
        if name=="preserve.sh":
            text=text.split('[[ $operation == release &&')[0]+'exit 4\n'
            check("delete --raw" not in text and "PRIVATE_JOURNAL_B64" in text,"preserve_only")
        if name=="comparison.py":
            raw=read("live/invoke.sh").replace(b"\r\n",b"\n")
            check(sha(raw)=="67c91f4567d9e4695f63c92af8eea86afc23a08a26e3e9ed5f251a3c72680126","invoke_parent")
            text=replace(text,sha(raw),sha(replace(raw,OLD.encode(),pattern.encode())))
        if name=="actuator.py":
            # The existing relay imports the experiment plan in its own exec process.
            # Bind that process to the same R1 plan as the operator. Refuse all
            # changes in mounted reader code. No persistent bridge file is written.
            hook=bridge_hook(pristine,plan,read("live/relay.py").replace(b"\r\n",b"\n"),pattern)
            text=replace(text,'from relay import A,CA,OUT,SERVICE,data,emit,live,require,trial',
                 hook+'\nfrom relay import A,CA,OUT,SERVICE,data,emit,live,require,trial')
        out[k]=text.encode()
    for name in ("render.py","run.sh","cleanup.sh"):
        out["../pilot/scoped/"+name]=read("../pilot/scoped/"+name)
    for name in ("verify.py","probe.py","evidence.py"):
        out["../../trg-3-1-ebpf-enforcement/lecture/verifier/"+name]=read("../../trg-3-1-ebpf-enforcement/lecture/verifier/"+name)
    for name,v in out.items():
        if name.endswith(".py"):compile(v,name,"exec")
    return out

def bridge_hook(pristine,plan,relay,pattern=PATTERN):
    # This is a new schema for just two physical IDs. The mounted adapter,
    # its authentication, action order, scope checks and signed proofs are reused.
    pins={name:sha(content) for name,content in pristine.items() if name in ("adapter.py","plan.py","http_plan.py")}
    pins["relay.py"]=sha(relay)
    return '''import hashlib,types,re
from pathlib import Path
for _name,_hash in '''+repr(pins)+'''.items():
    if hashlib.sha256((Path("/program")/_name).read_bytes()).hexdigest()!=_hash:
        raise ValueError("mounted_source")
if not re.fullmatch('''+repr(pattern)+''',sys.argv[1]) or "http_plan" in sys.modules:
    raise ValueError("foreign_trial")
_r1=types.ModuleType("http_plan")
_r1.__file__="/program/http_plan.py"
exec(compile('''+repr(plan)+''',"http_plan_r1.py","exec"),_r1.__dict__)
if not any(p["id"]==sys.argv[1] for p in _r1.positions()):
    raise ValueError("physical_id")
sys.modules["http_plan"]=_r1'''

def write(out,files):
    root=out/"experiments/trg-3-2-aks/neuvector"
    out.mkdir(mode=0o700,parents=False,exist_ok=False)
    payload={}
    for k,v in files.items():
        dest=(root/k).resolve()
        name=dest.relative_to(out.resolve()).as_posix()
        check(name not in payload,"path")
        dest.parent.mkdir(parents=True,exist_ok=True)
        with dest.open("xb") as f:f.write(v)
        payload[name]=v
    manifest=build.sums(payload)
    (out/"SHA256SUMS").write_bytes(manifest)
    return sha(manifest)

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--parents",nargs=2,type=Path,required=True)
    for k in ("aks","out"):p.add_argument("--"+k,required=True,type=Path)
    for k in ("control","http"):p.add_argument("--"+k,required=True)
    o=p.parse_args()
    print(write(o.out,assemble(parents(o.parents,o.aks),o.control,o.http)))
