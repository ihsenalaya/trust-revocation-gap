"""Reconstruct the expected private edition without importing any staged Python."""
import json,re,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import edition as E
import edition2 as F
import build

def inspect(tools,captures,aks,version):
    base=tools/"experiments/trg-3-2-aks/neuvector"
    v2=version=="r2"
    reader=(base/"live/read_live.py").read_text(encoding="utf-8")
    control,http=[re.search('^'+k+'="(sha256:[0-9a-f]{64})"',reader,re.M).group(1) for k in ("CONTROL","IMAGE")]
    origin=lambda n:captures/("comparison-"+n+"-np8")
    links=F.links([origin(F.FST)]) if v2 else E.parents(list(map(origin,build.RUNS)),aks)
    data=E.assemble(links,control,http,v2=v2)
    expected={(base/name).resolve().relative_to(tools.resolve()).as_posix():v for name,v in data.items()}
    manifest=build.sums(expected)
    E.check((tools/"SHA256SUMS").read_bytes()==manifest,"unexpected_inventory")
    for path in tools.rglob("*"):
        E.check(not path.is_symlink() and (path.is_dir() or path.name=="SHA256SUMS" or
                path.relative_to(tools).as_posix() in expected),"unknown_file")
    E.check(all((tools/k).read_bytes()==v for k,v in expected.items()),"changed_edition")
    return E.sha(manifest)

if __name__=="__main__":
    tools,captures,aks=map(Path,sys.argv[1:4])
    print(inspect(tools,captures,aks,sys.argv[4]))
