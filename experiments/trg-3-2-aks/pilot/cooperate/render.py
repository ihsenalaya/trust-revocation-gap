"""Deploy as the next distinctly named, cooperative control, never as Fresh-2."""
import argparse,hashlib,re,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import context as C

def emit(run,node,registry,digest):
    C.d.need(re.fullmatch(r"trg32-fresh-[au]-03",run),"run")
    C.d.need(re.fullmatch("sha256:[a-f0-9]{64}",digest) and digest not in (C.d.DIGEST,"sha256:"+"0"*64),"digest")
    out=C.d.parent("render.py").emit(run,node,registry,digest)
    for k in ("run.sh","cleanup.sh"):
        out[k]=out[k].replace("trg32-fresh-[au]-[0-9][0-9]","trg32-fresh-[au]-03")
    a='waitpod "$ns" "$run-witness" witness "$img"'
    s=C.one(out["run.sh"],a,a+r'''
receiverkey(){
 local name=$1 container=$2 k
 for _ in {1..15};do
  k=$(pro logs "$name" -c "$container"|jq -sr '[.[]|select(.event=="receiver_key")|.public]|if length==1 then .[0] else "" end')
  if [[ $k =~ ^[a-zA-Z0-9+/]{43}=$ ]];then printf '%s' "$k";return;fi
  sleep .1
 done
 return 5
}
witness_key=$(receiverkey "$run-witness" witness)
base=$(jq -ce --arg k "$witness_key" '.+{WITNESS_KEY:$k}' <<<"$base")
''')
    s=C.one(s,'stage=client\npeer client "$base"',r'''stage=client
target_key=$(receiverkey "$tgt" app)
[[ $target_key != "$witness_key" ]]
base=$(jq -ce --arg k "$target_key" --argjson scope "$envJSON" --slurpfile t "$run/target.start.json" --slurpfile a "$run/open.json" '
 .+$scope+{TARGET_KEY:$k,TARGET_CID:$t[0].container.containerID,TARGET_ANCHOR:$a[0].AnchorUID}' <<<"$base")
peer client "$base"''')
    out["run.sh"]=s
    return out

if __name__=="__main__":
    p=argparse.ArgumentParser(allow_abbrev=False)
    for k in ("run","node","registry","digest"):p.add_argument("--"+k,required=True)
    p.add_argument("--out",type=Path,required=True)
    a=p.parse_args()
    files=emit(a.run,a.node,a.registry,a.digest)
    a.out.mkdir(mode=0o700,exist_ok=False)
    for name,text in files.items():
        raw=text.encode()
        with (a.out/name).open("xb") as f:f.write(raw)
        print(hashlib.sha256(raw).hexdigest(),name)
