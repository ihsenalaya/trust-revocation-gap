"""Assemble the three HTTP05 qualification arms only, keeping the parent immutable."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy

HERE=Path(__file__).resolve().parent
BASE=HERE.parents[1]/"neuvector/http05/edition.py"
SHA=lambda data:hashlib.sha256(data).hexdigest()
READ=lambda path:path.read_bytes().replace(b"\r\n",b"\n")
CONTEXT="2299c653dcc2ac6f4ed7886079d47da1c6cf8f47c17f36ba3afc45e890799be4"
CAPTURE=r'''   if [[ $role == target ]];then
    k -n "$space" logs "$name" -c "$con" > "$run/target.full.log" || rc=3
    # Keep every original line and preserve the original HTTP indexes.
    LC_ALL=C awk 'index($0,"{\"local_negative\":")==1' "$run/target.full.log" > "$run/local-negative.jsonl" || rc=3
    LC_ALL=C awk 'index($0,"{\"local_negative\":")!=1' "$run/target.full.log" > "$run/target.log" || rc=3

   else
    k -n "$space" logs "$name" -c "$con" > "$run/$role.log" || rc=3
   fi'''
PARENT='   k -n "$space" logs "$name" -c "$con" > "$run/$role.log" || rc=3'

def inject(kit, files):
    name=kit["C"]+"relay.py"
    replace=kit["replace"]
    lock=json.loads(files["notify.lock.json"])
    before=SHA(files["notify.lock.json"])
    script=b'script=runner(files["run.sh"].decode(),combined).encode()'
    edited=('script=once(runner(files["run.sh"].decode(),combined),'+repr(PARENT)+','+repr(CAPTURE)+').encode()').encode()
    files[name]=replace(files[name],script,edited)
    key=kit["C"]+"negative_review.py"
    files[key]=READ(HERE/"negative_review.py")
    lock["files"].update({p:SHA(files[p]) for p in (name,key)})
    lock["negative_context_sha256"]=CONTEXT
    files["notify.lock.json"]=kit["pack"](lock)
    code=replace(files["review_event.py"],before.encode(),SHA(files["notify.lock.json"]).encode())
    marker=b"    return dict(arm=row['arm'],raw_sha256=digest,verdict=row['verdict'],network_contract=row['network_contract'],"
    patch=b"""    from negative_review import evaluate
    negative=evaluate(files,logs['target'],doc,K)
    return dict(local_negative=negative,arm=row['arm'],raw_sha256=digest,verdict=row['verdict'],network_contract=row['network_contract'],"""
    files["review_event.py"]=replace(code,marker,patch)
    for k,b in files.items():
        if k.endswith(".py"):compile(b,k,"exec")
    return files

if __name__=="__main__":
    cli=argparse.ArgumentParser(allow_abbrev=False)
    for k in ("root","out"):cli.add_argument("--"+k,required=True,type=Path)
    for k in ("http","control"):cli.add_argument("--"+k,required=True)
    opt=cli.parse_args()
    kit=runpy.run_path(str(BASE))
    files=inject(kit,kit["make"](opt.root.resolve(),opt.http,opt.control,True))
    stage={"qualification/"+k:b for k,b in files.items()}
    stage["SHA256SUMS"]=kit["build"].sums(stage)
    kit["build"].write(opt.out,stage)
    print("H05-local",SHA(stage["SHA256SUMS"]))
