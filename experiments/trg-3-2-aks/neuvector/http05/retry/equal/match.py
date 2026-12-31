"""One sealed pair at a time. H5-Pool measurement, named H5M, no network commands."""
from pathlib import Path
import argparse,sys,re,types,json
sys.path.insert(0,str(Path(__file__).resolve().parent))
import eligibility as G
import frozen as F
import sources as S
from sources import need,sha
replace=S.C.replace

def pinset():
    need(re.fullmatch('sha256:[0-9a-f]{64}',F.HTTP) and re.fullmatch('sha256:[0-9a-f]{64}',F.CONTROL) and
         re.fullmatch('[0-9a-f]{64}',F.TOOLS) and F.CONTROL!=F.HTTP,'unpinned')
    return types.SimpleNamespace(**vars(F))

def launcher(lineage,pins):
    body=S.source("launch.py")
    body=body[:body.index("def main()")]
    body=replace(body,"330adb0923a751adcdd99ae2eb8832be48909d1eefcd5ff7003bff3f4d3c3a7d",
        "64fcc0bb13780eaa9f11cfe8e966dfe58e9585c64ddd40d6d065443f66cc8a20")
    body=body[:body.index('import parents as A')]+body[body.index('def transport()'):]
    body=replace(body,'runs=sorted({k[:-4]+str(j)+"-h5m" for k in A.INCIDENTS for j in (1,2)})','runs=A.runs')
    l=S.derive("launch.py",body,A=lineage,pins=pins,H=S.M.H,C=S.C,E=S.E,sha=sha,need=need,replace=replace,base=S.M.base)
    need(l.transport()[0]==pins.POOL,"transport")
    if lineage.n==8 and lineage.cert['parents']==[list(x) for x in G.EIGHT]:
        prior=l.script
        def synchronised(tools):
            text,arm=prior(tools)
            # Before scheduling the read-only Pod, see a new, joined TRUSTED record.
            # The reader's two reads, signed replay and all measurement bounds stay intact.
            gate=""" local initial latest observed limit
 initial=$(sys get cm "$run" -o json |jq -er --arg uid "$journal" 'select(.metadata.uid==$uid)|.data.record|select(length>0)')
 limit=$(( $(utcus)+8500000 ))
 while :;do
   (( $(utcus)<limit && $(utcus)+45000000<begin )) || return 4
   latest=$(sys get cm "$run" -o json |jq -er --arg uid "$journal" 'select(.metadata.uid==$uid)|.data.record|select(length>0)')
   if [[ $latest != "$initial" ]];then
     observed=$(pro get cm trg31-anchor -o json |jq -er '.data.record|select(length>0)')
     if [[ $latest == "$observed" ]];then
       jq -e '.State=="TRUSTED"' <<<"$latest" >/dev/null
       break
     fi
   fi
   sleep .2
 done
"""
            return replace(text,' peer reader "',gate+' peer reader "'),arm
        l.script=synchronised
    return l

def reviewer(l,pins):
    body=S.source("check.py")
    body=body[:body.index('def main()')]
    body=body[:body.index('import launch as L')]+body[body.index('def projection('):]
    body=replace(body,'"source_run","source_sha256"','"eligibility_sha256","source_run","source_sha256"')
    start=body.index("HTTP05-R.")
    end=body.index('",\n',start)
    body=body[:start]+("HTTP05-M. Les deux bras utilisent les mêmes images. Cette comparaison supplémentaire reste "
        "séparée des éditions H5 et H5R. Les observations et journaux d’origine sont conservés sans reclassement. "
        "Aucune extrapolation à partir de cette seule paire.")+body[end:]
    v=S.derive("check.py",body,A=l.A,L=l,pins=pins,H=l.H,base=l.base,sha=sha,need=need,replace=replace,E=S.E,PAIR=F.PAIR)
    return v.reviewer()

def trial(o):
    match=re.fullmatch(r'nv32h-0([2-8])-([12])-h5m',o.run)
    need(match and o.phase=="comparison" and o.campaign=="nv32h-h5m" and o.http==F.HTTP,"assignment")
    o.pair=int(match[1])
    need(o.out.absolute()==o.captures.absolute()/("comparison-"+o.run+"-np15")
         and not any(o.captures.glob("comparison-"+o.run+"-np*")),"duplicate")
    order=int(match[2])
    if order==1:
        need(not any(o.captures.glob("comparison-"+G.runs(o.pair)[1]+"-np*")),"attempt_order")
    pins=pinset()
    lineage=G.obtain(o)
    l=launcher(lineage,pins)
    text,arm=l.script(o.tools)
    if order==2:
        first=lineage.runs[0]
        d=o.captures/("comparison-"+first+"-np15")
        need(d.is_dir() and sha(G.raw(d/"run.sh"))==sha(text.encode()) and
             not list(p for p in o.captures.glob("comparison-"+first+"-np*") if p!=d),"prior_launcher")
        previous=json.loads(G.raw(d/"case.json"))
        need(previous["run"]==first and previous["nodes"]==o.nodes and previous["campaign"]==o.campaign and
             previous["leaf"]==o.registry+"/trg/nv32-http@"+o.http,"prior_assignment")
    original,argv=arm.runner,sys.argv[1:]
    telemetry=getattr(arm,"HOST_TELEMETRY",False)
    try:
        arm.runner=lambda:text
        arm.HOST_TELEMETRY=True
        sys.argv[1:]=["--out",str(o.out),"--run",o.run,"--phase",o.phase,"--campaign",o.campaign,
             "--registry",o.registry,"--http",o.http,"--nodes",*o.nodes]
        arm.main()
    finally:
        arm.runner=original
        arm.HOST_TELEMETRY=telemetry
        sys.argv[1:]=argv

def metadata(out,n):
    name=f"h5m-{n:02}-lineage.json"
    return out/name,out/(name+".sha256")

def files(o,link,script):
    p,h=metadata(o.out,o.pair)
    need(re.fullmatch('[a-f0-9]{64}',script),"launcher_pin")
    payload=S.E.pack(dict(eligibility=link.cert,script_sha256=script,tools_sha256=F.TOOLS))
    checksum=(sha(payload)+"  "+p.name+"\n").encode()
    for path,b in ((p,payload),(h,checksum)):
        need(not path.is_symlink(),"link")
        if o.check or path.exists():need(path.read_bytes()==b,"lineage_drift")
    return ((p,payload),(h,checksum))

def verify(o):
    pins=pinset()
    if o.public:
        need(o.check and o.out and not any((o.original,o.retry_tools,o.tools,o.captures,o.aks,o.single)),"public_check_only")
        data=json.loads(G.raw(metadata(o.out,o.pair)[0]))
        link=G.Lineage(data["eligibility"])
        need(link.n==o.pair,"wrong_pair")
        pins.SCRIPT=data["script_sha256"]
        l=launcher(link,pins)
    else:
        need(o.tools and o.aks and o.captures and o.original,"private_inputs")
        link=G.obtain(o)
        l=launcher(link,pins)
        pins.SCRIPT=sha(l.script(o.tools)[0].encode())
        for run in link.runs:
            if o.single and o.single!=run:continue
            folder=o.captures/("comparison-"+run+"-np15")
            need(list(o.captures.glob("comparison-"+run+"-np*"))==[folder] and
                 sha(G.raw(folder/"run.sh"))==pins.SCRIPT,"runner")
    t=reviewer(l,pins)
    if o.single:
        need(o.single in link.runs and not o.out,"single_slot")
        p,_=t.load(o.tools)
        doc=p.decode(G.raw(o.captures/("comparison-"+o.single+"-np15")/"dual.json"))
        need(set(doc)=={"run","left","right","sha256"} and doc["run"]==o.single,"archive")
        item=p.read(doc,o.aks)
        need(item["phase"]=="comparison" and item["root"]["campaign"]=="nv32h-h5m","edition")
        print(json.dumps(dict(verified_single=True,paired=False,raw_sha256=doc["sha256"])))
        return
    need(o.out,"output")
    extra=files(o,link,pins.SCRIPT)
    t.H.load=t.load
    o.pairs=[o.pair]
    t.H.main(o)
    if o.write:
        for path,b in extra:
            if not path.exists():
                with path.open('xb') as f:f.write(b)
            need(G.raw(path)==b,"output")
    if o.check or o.write:print(sha(extra[0][1]),extra[0][0].name)

def main():
    cli=argparse.ArgumentParser(allow_abbrev=False)
    sub=cli.add_subparsers(dest='command',required=True)
    for k in ("launch","review"):
        p=sub.add_parser(k,allow_abbrev=False)
        G.arguments(p)
        p.add_argument("--tools",type=Path)
        p.add_argument("--out",type=Path,required=k=="launch")
        if k=="review":
            p.add_argument("--public",action="store_true")
            p.add_argument("--pair",required=True,type=int,choices=range(2,9))
            mode=p.add_mutually_exclusive_group(required=True)
            mode.add_argument("--single")
            for key in ("check","write","validate"):mode.add_argument("--"+key,action="store_true")
        else:
            p.add_argument("--nodes",required=True,nargs=2)
            for key in ("run","phase","campaign","registry","http"):p.add_argument("--"+key,required=True)
    o=cli.parse_args()
    if o.command=="launch":trial(o)
    else:verify(o)

if __name__=="__main__":
    try:main()
    except Exception as e:
        msg=str(e) if isinstance(e,ValueError) and re.fullmatch("[a-z_]{2,36}",str(e)) else type(e).__name__
        print("Rejeu refusé. "+msg,file=sys.stderr)
        raise SystemExit(3)
