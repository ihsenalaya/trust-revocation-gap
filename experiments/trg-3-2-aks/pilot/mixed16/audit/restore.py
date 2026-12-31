"""Verify permit withdrawal and all prior template identities before restoring six templates."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import basis16 as base
from basis16 import read,need,tag
adapter=base.derive('restore.py',base.script('restore.py'))
original=adapter.documents

def documents(d):
    loader,n=base.activation(d)
    f=d/'reassembled'/f'close-c{n}'/f'permit-c{n}.txt'
    need(f.is_file() and not f.is_symlink() and f.read_bytes()==
         ('trg32-permit-cleared:'+tag(n)+'\n').encode(),"permit receipt")
    cfg,_,prefix,_=loader.validate(d)
    # Verify all 3 client appends and the webhook key. Require the previous templates to have none.
    loader.checked_mounts(cfg,prefix,read(d/'stage.json'),n)
    for row in read(d/'basis.json')['deployments']:
        if row["name"] not in base.old.TECH:continue
        spec=row["spec"]["template"]["spec"]
        need(not any(v["name"]=="auth" or v.get("hostPath",{}).get("path","").endswith("-auth")
                     for v in spec.get("volumes",[])),"prior channel")
        for co in spec["containers"]+spec.get("initContainers",[]):
            need(not any(v["name"]=="auth" or v["mountPath"]=="/app-auth" for v in co.get("volumeMounts",[]))
                and not any(v["name"]=="TRG32_AGENT_PUBLIC" for v in co.get("env",[])),"prior key or mount")
    return original(d)

adapter.documents=documents
prepare=adapter.prepare
if __name__=='__main__':prepare(Path(sys.argv[1]))
