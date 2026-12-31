"""Generate the private Fresh-4 run, preserving Fresh-3 traffic settings and isolation."""
import argparse,hashlib,json,re,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import pinned as p

def emit(run,node,registry,digest,signer):
    p.need(re.fullmatch(r'trg32-fresh-[au]-04',run),'run')
    p.need(re.fullmatch(r'sha256:[a-f0-9]{64}',signer) and signer not in (digest,'sha256:'+'0'*64),'source pin')
    m=p.parent('render.py',p.text('render.py').replace('trg32-fresh-[au]-03','trg32-fresh-[au]-04'))
    files=m.emit(run,node,registry,digest)
    doc=json.loads(files['pilot.json'])
    sign=registry+'/trg/d32-grant@'+signer
    p.need(doc['source']['spec']['containers'][0]['image']==doc['controlImage'] and
           not doc['controlImage'].endswith(signer),'inputs')
    doc['source']['spec']['containers'][0]['image']=sign
    files['pilot.json']=json.dumps(doc,sort_keys=True,separators=(',',':'))+'\n'
    s=files['run.sh']
    s=p.one(s,'waitpod "$sys" "$run-source" source "$control"', '''source_image=$(jq -er '.source.spec.containers[0].image' "$cfg")
[[ $source_image == "'''+sign+'''" ]]
waitpod "$sys" "$run-source" source "$source_image"''')
    opening='await_state TRUSTED 20 > "$run/open.json"'
    s=p.one(s,opening,'''ack_grant(){
 local file=$1
 sys exec -i "$run-source" -c source -- /admission32 ack < "$run/$file.json" >&2
}
'''+opening+'\nack_grant open')
    # Never delay delivery of the reauthorization to the target.
    files['run.sh']=p.one(s,'deliver 2 TRUSTED','deliver 2 TRUSTED\nack_grant step2')
    return files

if __name__=='__main__':
    a=argparse.ArgumentParser(allow_abbrev=False)
    for k in ('run','node','registry','digest','signer'):a.add_argument('--'+k,required=True)
    a.add_argument('--out',type=Path,required=True)
    args=a.parse_args()
    files=emit(args.run,args.node,args.registry,args.digest,args.signer)
    args.out.mkdir(mode=0o700,exist_ok=False)
    for name,text in files.items():
        raw=text.encode()
        with (args.out/name).open('xb') as f:f.write(raw)
        print(hashlib.sha256(raw).hexdigest(),name)
