"""Relecture locale depuis les pièces partagées. Bibliothèque standard, sans réseau.
Usage depuis public : python3 -I -B tools/replay_local.py [--dest DOSSIER_NEUF]
"""
import argparse
import collections
import csv
import gzip
import hashlib
import importlib.util
import io
import json
import re
import sys
import tempfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
FROZEN='08ea993e34e8e4f3a3e93ec9815d356b1fd520cf503334d92e3ed3c961eec6e1'
ORDER=('blue','green','fault','switch')
SCOPE='loopback-relays-no-kubernetes'
NS=10**9
JITTER=50_000_000

def require(ok,why):
    if not ok:raise ValueError(why)
def digest(b):return hashlib.sha256(b).hexdigest()
def render(obj):return json.dumps(obj,ensure_ascii=True,allow_nan=False,sort_keys=True,separators=(',',':')).encode()+b'\n'
def write(path,b):
    path.parent.mkdir(exist_ok=True,parents=True)
    with path.open('xb')as f:f.write(b)
def load(p):return json.loads(p.read_bytes())
def valid_run(name):return re.fullmatch('local-[a-f0-9]{16}',name)
def safe_data(raw):
    # Le banc n'a besoin d'aucune adresse IP ni de texte libre de diagnostic pour le calcul.
    require(not re.search(rb'(?:[0-9]{1,3}[.]){3}[0-9]{1,3}|-----BEGIN|/home/|/mnt/|[A-Za-z]:[\\/]|authorization[: ]|bearer |password|private.key',raw,re.I),'unsafe_source')
def names(root):
    paths=list(root.rglob('*'))
    require(not any(p.is_symlink()for p in paths),'link')
    return sorted(p.relative_to(root).as_posix()for p in paths if p.is_file())
def manifest(root):
    return ''.join(digest((root/x).read_bytes())+'  '+x+'\n'for x in names(root)if x!='SHA256SUMS').encode()
def verifier():
    seal=(ROOT/'plans/local.sha256').read_bytes()
    require(digest(seal)==FROZEN,'protocol_hash')
    files=[]
    for line in seal.decode().splitlines():
        h,name=line.split('  ',1)
        require(digest((ROOT/name).read_bytes())==h,'frozen_input')
        files.append(name)
    require('traffic/verify.py'in files,'frozen_verifier')
    spec=importlib.util.spec_from_file_location('offline_verifier',ROOT/'traffic/verify.py')
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def gzip_data(data):
    b=io.BytesIO()
    with gzip.GzipFile(fileobj=b,mode='wb',mtime=0,filename='',compresslevel=6)as f:f.write(data)
    return b.getvalue()

def files_from_receipt(raw,out):
    for sub in ("commands","acks"):(out/sub).mkdir(parents=True)
    for name in names(raw):
        require(re.fullmatch(r'(?:[a-z-]+[.](?:json|stderr|jsonl[.]gz)|(?:commands|acks)/[0-9]{6}[.]json|stop|ready-[a-z]+)',name),'filename')
        data=(raw/name).read_bytes()
        if name.endswith('.gz'):
            with gzip.GzipFile(fileobj=io.BytesIO(data),mode='rb')as f:data=f.read(32*1024**2+1)
            require(len(data)<=32*1024**2,'size')
            name=name[:-3]
        safe_data(data)
        write(out/name,data)

def quantile(v):
    if not v:return None
    y=sorted(v)
    return {str(k):y[(k*len(y)+99)//100-1]for k in (50,95,99,100)}

def quality(result,raw):
    summary,requests,beats,costs=result
    mode=summary['mode']
    plan=load(raw/'plan.json')
    require(mode==plan['mode']and summary['scope']==SCOPE,'mode')
    main=[r for r in requests if r['client']in ('new','keep')]
    expected=40 if mode=='fault'else 440
    all_jitters={}
    for cat,part in [('all',requests),('main',main),('witness',[r for r in requests if r['client']=='witness']),
                     ('stream',[r for r in requests if r['client']=='long'])]:
        stats=dict(planned=len(part))
        for field in ('dispatch_ns','wire_ns'):
            elapsed=[r[field]-r['due_ns']for r in part if r.get(field)is not None]
            stats[field]=dict(observed=len(elapsed),missing=len(part)-len(elapsed),
                              out_of_bounds=sum(not 0<=z<=JITTER for z in elapsed),percentiles_ns=quantile(elapsed))
        all_jitters[cat]=stats
    gaps=[]
    for role in ('backend','blue','green','stable','generator','bench'):
        events=[json.loads(line)for line in (raw/(role+'.jsonl')).read_bytes().splitlines()]
        gaps.append(dict(role=role,n=len(events),width_max_ns=max(e['hi']-e['lo']for e in events),
                         low=min(e['utc']-e['hi']for e in events),high=max(e['utc']-e['lo']for e in events)))
    spread=max(x['high']for x in gaps)-min(x['low']for x in gaps)
    def metric(xs):
        good=[a for a in xs if a['ok']]
        return dict(n=len(xs),ok=len(good),blue=sum(a['pool']=='blue'for a in good),green=sum(a['pool']=='green'for a in good),
                    first_ns=min((a['end_ns']for a in good),default=None),last_ns=max((a['end_ns']for a in good),default=None),
                    due_to_response_ns=quantile([a['end_ns']-a['due_ns']for a in good]))
    sections={}
    for left,right in ((0,30),(30,33),(33,45),(45,110)):
        if left>=plan['duration_s']:continue
        hi=min(plan['duration_s'],right)
        sections[str(left)+'-'+str(hi)]=metric([x for x in main if left*NS<=x['due_ns']<hi*NS])
    extra={}
    if mode=='switch':
        cut=summary['commands'][1]['relative_ns']
        after=[x for x in main if x['route_ns']is not None and x['route_ns']>=cut]
        before=[x for x in main if x['route_ns']is not None and x['route_ns']<cut]
        late=[x for x in requests if x.get('pool')=='blue'and x.get('end_ns')and x['end_ns']>cut]
        extra.update(before=metric(before),after=metric(after),switch_ns=cut,
                     last_blue_including_stream_ns=max((x['end_ns']for x in requests if x['pool']=='blue'and x['ok']),default=None),
                     first_green_ns=min((x['end_ns']for x in main if x['pool']=='green'and x['ok']),default=None),
                     blue_completed_after_switch=[x['id']for x in late],wrong_after=sum(r['pool']!='green'for r in after))
    jitter_ok=all(all_jitters['all'][key]['missing']==all_jitters['all'][key]['out_of_bounds']==0 for key in ('dispatch_ns','wire_ns'))
    frozen=summary['verdict']==('detected'if mode=='fault'else'passed')
    good=frozen and jitter_ok and len(main)==expected and extra.get('wrong_after',0)==0
    return dict(scope=SCOPE,mode=mode,not_in_main=True,expected=expected,planned=len(main),frozen_verdict=summary['verdict'],
                stricter_local_check='conforme'if good else'non_conforme',jitter_limit_ns=JITTER,starts=all_jitters,
                cpu_s_by_process={x['role']:round(x['cpu_ns']/NS,8)for x in costs},
                intervals_by_due=sections,routing=extra,clock_offset_span_ns=spread,
                bracket_width_max_ns=max(x['width_max_ns']for x in gaps),journal_rows={x['role']:x['n']for x in gaps})
def receipt(mode,seq):
    i=ORDER.index(mode)
    rows=seq[3*i:3*i+3]
    require(tuple(x['event']for x in rows)==('start','end','replay')and
            all(x['scope']==SCOPE and x['mode']==mode for x in rows)and
            rows[0]['mono_ns']<rows[1]['mono_ns']<rows[2]['mono_ns'],'order')
    return dict(ordinal=i+1,mode=mode,sequence=rows,protocol_sha256=FROZEN,scope=SCOPE)

def export_one(module,private,mode):
    # La clé TLS et les diagnostics privés ne sont jamais parcourus.
    seq=[json.loads(line)for line in (private/'sequence.jsonl').read_bytes().splitlines()]
    rec=receipt(mode,seq)
    raw=private/'logs'/mode
    plan=load(raw/'plan.json')
    name=plan['run']
    require(plan['mode']==mode and valid_run(name),'run')
    result=module.review(raw,rec['sequence'][1]['seal'])
    q=quality(result,raw)
    payload={}
    for rel in names(raw):
        b=(raw/rel).read_bytes()
        if rel.endswith('.stderr'):require(not b,'diagnostics_not_public')
        safe_data(b)
        if rel.endswith('.jsonl'):
            b=gzip_data(b)
            rel+='.gz'
        payload['raw/'+rel]=b
    src=private/'results'/mode
    for rel in names(src):
        require(rel in ('summary.json','requests.csv','costs.csv','heartbeat.csv'),'unknown_result')
        b=(src/rel).read_bytes()
        safe_data(b)
        payload['results/'+rel]=b
    root=ROOT/'runs'/name
    root.mkdir()
    for rel,b in payload.items():write(root/rel,b)
    write(root/'receipt.json',render(rec))
    write(root/'quality.json',render(q))
    write(root/'SHA256SUMS',manifest(root))
    return root

def compare(module,root,out):
    require(valid_run(root.name)and manifest(root)==(root/'SHA256SUMS').read_bytes(),'run_inventory')
    rec=load(root/'receipt.json')
    require(rec['scope']==SCOPE and rec['protocol_sha256']==FROZEN and
            rec['ordinal']==ORDER.index(rec['mode'])+1,'metadata')
    with tempfile.TemporaryDirectory()as tmp:
        tmp=Path(tmp)
        raw=tmp/'logs'
        files_from_receipt(root/'raw',raw)
        summary=module.review(raw,rec['sequence'][1]['seal'])
        require(summary[0]['run']==root.name and summary[0]['mode']==rec['mode'],'cross_run')
        outputs=tmp/'results'if out is None else out/root.name
        module.save(outputs,summary)
        for name in ('summary.json','requests.csv','costs.csv','heartbeat.csv'):
            require((outputs/name).read_bytes()==(root/'results'/name).read_bytes(),'different_result')
        q=quality(summary,raw)
        require(render(q)==(root/'quality.json').read_bytes(),'quality')
        if out is not None:write(outputs/'quality.json',render(q))
        print(rec['mode'],summary[0]['verdict'],q['stricter_local_check'],summary[0]['main_ok'],summary[0]['main'])
    return rec

def main():
    parser=argparse.ArgumentParser(description='Rejeu des quatre contrôles HTTPS sur boucle locale')
    parser.add_argument('--dest',type=Path,help='répertoire neuf de résultats reproduits')
    parser.add_argument('--export',type=Path,help='réservé à la projection initiale de la suite privée')
    parser.add_argument('--mode',choices=ORDER,help='vérifier seulement cette condition')
    args=parser.parse_args()
    module=verifier()
    if args.dest:args.dest.mkdir()
    wanted=[args.mode]if args.mode else ORDER
    if args.export:
        roots=[export_one(module,args.export,mode)for mode in wanted]
    else:
        roots=[x for x in (ROOT/'runs').iterdir()if valid_run(x.name)and load(x/'receipt.json')['mode']in wanted]
    records=sorted([compare(module,r,args.dest)for r in roots],key=lambda q:q['ordinal'])
    require(tuple(x['mode']for x in records)==tuple(wanted),'coverage')
    seq=[]
    for r in records:
        seq.extend(r['sequence'])
        require(receipt(r['mode'],[None]*((r['ordinal']-1)*3)+r['sequence'])==r,'sequence')
    require(all(a['mono_ns']<b['mono_ns']for a,b in zip(seq,seq[1:])),'sequence_order')
    # Un rejeu fidèle peut attester une condition défavorable.
    return 0
if __name__=='__main__':sys.exit(main())

