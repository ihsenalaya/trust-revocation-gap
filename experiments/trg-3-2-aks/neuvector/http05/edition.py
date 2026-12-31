"""Derive isolated HTTP05 names from the exact H05 event artefacts. Offline only."""
import argparse
import ast
import json
from pathlib import Path
import re
import sys
import types

HERE=Path(__file__).resolve().parent
LAB=HERE.parents[1]
sys.path.insert(0,str(HERE))
import build
from build import need,sha,replace
EVENT="479ca2d95ef39045176db5e56fa523f9eb563215155e1e5127e6fdb5a9dbc561"
N="edition/neuvector/"
L=N+"live/"
C="edition/pilot/contribution/"
EXTRA={
"neuvector/retry/edition.py":"ba4878f759f4478393b92315dd3094812212e0e2286e89af20ec1599eee8e1cd",
"neuvector/retry/next.sh":"35c6ed4f479301c644c50c3b278344669c94bcf3f0043180eacdf4772f3f1211",
"neuvector/cadence.py":"9b0533156a2f87fed4cde02fda43ccf6666912057a46797be8f19ed3ba394c50",
"neuvector/live/retire.ps1":"0bd876f5e04d684b79068460489ea053d1bb41896a846d8c36274a141a83b045",
"pilot/notify/review_event.py":"8a41da664d082c5c1df59988aa011788274a96ea977857d358d97af25a972225",
"pilot/notify/invoke_event.py":"c89ad430927a7d179ededbb1e5868d5d46b9fd5650c26421d9c7f85f7c1af166",
"pilot/notify/timing.py":"646386f60bc9f4f9f1e6a34d3f838e70acd653873411966cf482a1480cfdf8ba",
}
def extra(key):
    b=(LAB/key).read_bytes().replace(b"\r\n",b"\n")
    need(sha(b)==EXTRA[key],key)
    return b

def module(src,path):
    m=types.ModuleType("frozen")
    m.__file__=str(path)
    exec(compile(src,str(path),"exec"),m.__dict__)
    return m

def originals(root):
    key="pilot/notify/review_event.py"
    rev=module(extra(key),LAB/key)
    images,pins=rev.edition(root)
    manifest=json.loads(rev.locked(root/"notify.lock.json",EVENT))
    return {k:rev.locked(root/k,v) for k,v in manifest["files"].items()},images,pins

def hook(root,files,plan,pattern):
    # Reuse the checked in-process bridge hook. It pins the older code actually
    # mounted in /program, then binds only this Python process to its own table.
    path=N+"install/bridge.py"
    pristine=module(files[path],root/path).content()
    src=extra("neuvector/retry/edition.py").decode()
    tree=ast.parse(src)
    node,=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="bridge_hook"]
    env=dict(PATTERN=pattern,sha=sha)
    exec(compile(ast.Module(body=[node],type_ignores=[]),"bridge_hook","exec"),env)
    return env["bridge_hook"](pristine,plan,files[L+"relay.py"],pattern).replace("http_plan_r1.py","http_plan_h5.py")

def event_watch(src):
    # Carry over R2's screening of a new watch row before the baseline only.
    old=extra("neuvector/retry/edition.py").decode()
    s=old.index("            text=replace(text,\"    arm.runner=lambda:s\"")
    node=ast.parse(old[s:old.index('            out["live/next.sh"]',s)].strip())
    env=dict(text=src,replace=replace)
    exec(compile(node,"next_candidate","exec"),env)
    text=env["text"]
    # Apply this pre-window screen to the qualification renderer as well,
    # which invokes runner() directly rather than running this file as __main__.
    a=text.index("    once=comparison.once",text.index("    s=runner()"))
    b=text.index("    arm.runner=lambda:s",a)
    return replace(text[:a]+text[b:],"    s=watched_probe(fresh_probe(s))",
                   "    s=watched_probe(fresh_probe(s))\n"+text[a:b])

def handoff(text,qualification):
    # Keep the original jq, consuming binary, packet and renewal criteria.
    # A forked renewal process sees this file only after the Pod is ready.
    text=replace(text,'if [[ $'+'{2:-} == direct ]];then',
        'if [[ $'+'{2:-} == direct ]] || { [[ -s "$run/reader-ready.json" ]] && (( $(utcus)<begin+71000000 )); };then')
    text=replace(text,'    return once(script,','''    script=once(script,'stage=sensors\\nsensor\\n','stage=sensors\\nsensor\\necho true > "$run/reader-ready.json"\\n')
    return once(script,''')
    if qualification:return text
    # Nominal operation uses the same four uncached reads for direct transfers.
    a=text.index("    if not (")
    b=text.index("    need_applied=",a)
    text=text[:a]+'''    if combined or "contrast.study" in script or "bridge withdraw REVOKED" not in script or "bridge restore TRUSTED" not in script:
        raise ValueError("nominal scope")
'''+text[b:]
    a=text.index("    script=once(script,'\\ndeliver REVOKED")
    b=text.index("    script=once(script,'stage=sensors",a)
    text=text[:a]+'''    script=once(script,'  deliver REVOKED\\\\n','  deliver REVOKED direct\\\\n')
    script=once(script,'then deliver TRUSTED;ack_grant','then deliver TRUSTED direct;ack_grant')
    script=once(script,'  doc=$(await_state "$state" 10 bridge)','  doc=$(handoff32 "$state") || return 4')
'''.replace('\\\\n','\\n')+text[b:]
    return text[:text.index("def adapt(")]

def make(root,http,control,qual):
    f,images,pins=originals(root)
    need(len(set([http,control,pins['http'],*images]))==6 and
         all(re.fullmatch("sha256:[0-9a-f]{64}",v) for v in (http,control)),"fresh image digests")
    suffix="-h5q" if qual else "-h5"
    regex=("nv32h-01-[12]" if qual else build.BASE)+suffix
    phase="qualification" if qual else "comparison"
    marker=b'id=f"nv32h-{n:02d}-{j}"'
    py=replace(f[N+"http_plan.py"],marker,marker[:-1]+suffix.encode()+b'"')
    plan=build.plan(suffix)
    if qual:
        py=replace(py,b"    return out\n",b"    return out[:2]\n")
        d=json.loads(plan)
        d["positions"]=d["positions"][:2]
        plan=pack(d)
    need(f[N+"http_plan.json"]==build.plan().replace(b'-h5"',b'"'),"plan parent")
    shim=hook(root,f,py,regex)
    f[N+"install/bridge.py"]=replace(f[N+"install/bridge.py"],sha(f[N+"http_plan.py"]).encode(),sha(py).encode())
    f[N+"http_plan.py"]=py
    f[N+"http_plan.json"]=plan
    f[L+"retire.ps1"]=extra("neuvector/live/retire.ps1")
    f[L+"next.sh"]=extra("neuvector/retry/next.sh")
    f[N+"cadence.py"]=extra("neuvector/cadence.py")
    def update(name,old,new,n=1):
        f[name]=replace(f[name],old.encode(),new.encode(),n)
    for k in ("arm.py","read_live.py"):
        update(L+k,images[1],control)
        update(L+k,pins["http"],http)
    update(C+"render.py",pins["http"],http)
    update(C+"render.py","nv32h-0[123578]-[12]",regex)
    update(L+"arm.py",build.PLAN,sha(plan))
    update(L+"arm.py",'phase in ("qualification","comparison")',f'phase=="{phase}"')
    update(L+"retirement.py",'phase in ("qualification","comparison")',f'phase=="{phase}"')
    invoke=sha(f[L+"invoke.sh"])
    for k,count in (("arm.py",2),("invoke.sh",1),("nvwatch.py",1),("pull.sh",1),("reader.py",1),
                    ("aborted.sh",1),("retirement.py",1),("read_live.py",1)):
        update(L+k,build.BASE,regex,count)
    update(C+"handoff.py",build.BASE,regex)
    act="from relay import A,CA,OUT,SERVICE,data,emit,live,require,trial"
    update(L+"actuator.py",act,shim+"\n"+act)
    # standalone invoke.sh is text input to the authenticated broker only.
    update(L+"invoke.sh","set -euo pipefail","set -euo pipefail\nexit 64")
    update(L+"comparison.py",invoke,sha(f[L+"invoke.sh"]))
    s=event_watch(f[L+"series.py"].decode())
    # Align warmup to the source cycle; no change to the 5/60/15 second windows.
    s=replace(s,"    s=comparison.runner()","    sys.path.insert(0,str(HERE.parent))\n    from cadence import align\n    s=align(comparison.runner())")
    if qual:
        update(C+"combined/expired.sh","nv32h-01-1","nv32h-01-1-h5q",4)
        f[C+"relay.py"]=handoff(f[C+"relay.py"].decode(),True).encode()
    else:
        f[L+"handoff.py"]=f[C+"handoff.py"]
        f[L+"handoff05.py"]=handoff(f[C+"relay.py"].decode(),False).encode()
        s=replace(s,'    arm.runner=lambda:s','''    once=comparison.once
    from handoff05 import runner as transfer
    s=transfer(s)
    s=once(s,'[[ $phase == comparison || $phase == qualification ]]',
           '[[ $phase == comparison && $campaign == nv32h-h5 ]]')
    arm.runner=lambda:s''')
        update(L+"arm.py","    sys=doc[\"sys\"]",'    check(campaign=="nv32h-h5","campaign")\n    sys=doc["sys"]')
        update(L+"read_live.py",'    signer=doc["source"]','''    check(doc["phase"]=="comparison" and doc["campaign"]=="nv32h-h5","http05")
    for step in ("start","id"):
        c=decode(files["control."+step+".json"])["container"]
        check(c["imageID"].split("@")[-1]==CONTROL and c["restartCount"]==0,"control_binary")
    signer=doc["source"]''')
        update(L+"retire.ps1",'[ValidateSet("preserve","verify","release")]','[ValidateSet("preserve","verify")]')
        f[L+"preserve.sh"]=f[L+"preserve.sh"].split(b'[[ $operation == release &&')[0]+b'exit 4\n'
        need(b"delete --raw" not in f[L+"preserve.sh"],"nominal journal")
        update(L+"pair.py",'count_towards_pairs=x["phase"]=="comparison",',
               'count_towards_pairs=False,count_towards_h5=True,series="nv32h-h5",')
    f[L+"series.py"]=s.encode()
    # Do not replicate installer utilities, old fixture runners or old contexts.
    keep=set("arm.py comparison.py series.py read_live.py pair.py reader.py cost.py proof.py actuator.py grant_watch.sh fresh_probe.sh fenced_reads.sh invoke.sh measure.sh nvwatch.py prepare.sh scope.sh watch.sh fetch.py pull.sh preserve.sh retirement.py retire.ps1 retire_ticket.py aborted.py aborted.sh next.sh relay.py handoff.py handoff05.py".split())
    f={k:v for k,v in f.items() if not (k.startswith(L) and k[len(L):] not in keep)
       and (not k.startswith(N+"install/") or k==N+"install/bridge.py")
       and (qual or not k.startswith(C)) and "/test_" not in k}
    for k,v in f.items():
        if k.endswith(".py"):compile(v,k,"exec")
    if qual:
        new=pack(dict(base=EVENT,images=[images[0],control,images[2]],pins=dict(pins,http=http),
                      files={k:sha(v) for k,v in sorted(f.items())}))
        f["notify.lock.json"]=new
        r=extra("pilot/notify/review_event.py").decode()
        r=replace(r,EVENT,sha(new))
        r=r[:r.index("    old=json.loads(locked")]+'''    now=json.loads(locked(root/"notify.lock.json",LOCK))
    need(now["base"]=="'''+EVENT+'''","event")
    for k,pin in now["files"].items():locked(root/k,pin)
    need({p.relative_to(root).as_posix() for t in ("edition","trg-3-1-ebpf-enforcement") for p in (root/t).rglob("*")
          if p.is_file() or p.is_symlink()}==set(now["files"]),"inventory")
    return now["images"],now["pins"]

'''+r[r.index("def bind("):]
        f["review_event.py"]=r.replace("nv32h-01-1'","nv32h-01-1-h5q'").replace("nv32h-01-2'","nv32h-01-2-h5q'").encode()
        for name in ("invoke_event.py","timing.py"):f[name]=extra("pilot/notify/"+name)
    return f

def pack(d):
    return json.dumps(d,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()+b"\n"

def main():
    cli=argparse.ArgumentParser(allow_abbrev=False)
    for k in ("root","out"):cli.add_argument("--"+k,required=True,type=Path)
    for k in ("http","control"):cli.add_argument("--"+k,required=True)
    opt=cli.parse_args()
    files={}
    for phase in ("qualification","comparison"):
        files.update({phase+"/"+k:b for k,b in make(opt.root.resolve(),opt.http,opt.control,phase=="qualification").items()})
    digest=sha(build.sums(files))
    files["SHA256SUMS"]=build.sums(files)
    build.write(opt.out,files)
    print("HTTP05",digest)

if __name__=="__main__":main()
