"""Rapprochement du contrôle couplé local. Aucune commande HTTP ni Kubernetes.
Depuis public : python3 -I -B -S bridge/https/replay.py [--dest DOSSIER_NEUF]
L'exporteur privé ne lit que l'inventaire des événements de trafic. Les ports
sont des numéros d'alias, l'heure UTC a une translation commune et les temps
monotones sont conservés pour permettre la jointure avec le contrôle Go.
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

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
FROZEN='08ea993e34e8e4f3a3e93ec9815d356b1fd520cf503334d92e3ed3c961eec6e1'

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
    for sub in ('commands','acks'):(out/sub).mkdir(parents=True)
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

def quality(result,raw,receipt):
    summary,requests,beats,costs=result
    mode=summary['mode']
    plan=load(raw/'plan.json')
    if summary['verdict']=='inconclusive':
        return dict(scope=SCOPE,mode=mode,not_in_main=True,expected=440,planned=0,frozen_verdict='inconclusive',
                    stricter_local_check='non_evaluable',run_sha256=receipt['run_sha256'],pins_sha256=receipt['pins_sha256'],
                    projection_sha256=summary['pins_sha256'],start_ns=plan['start_ns'],switch_ns=None,commands=summary['commands'])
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
    command_ok=all(0<=c['lag_ns']<NS for c in summary['commands'])
    good=frozen and jitter_ok and len(main)==expected and extra.get('wrong_after',0)==0 and command_ok
    return dict(scope=SCOPE,mode=mode,not_in_main=True,expected=expected,planned=len(main),frozen_verdict=summary['verdict'],
                run_sha256=receipt['run_sha256'],pins_sha256=receipt['pins_sha256'],projection_sha256=summary['pins_sha256'],
                start_ns=plan['start_ns'],commands={c['action']:plan['start_ns']+c['relative_ns']for c in summary['commands']},
                switch_ns=plan['start_ns']+extra['switch_ns'],
                stricter_local_check='conforme'if good else'non_conforme',jitter_limit_ns=JITTER,commands_before_limit=command_ok,starts=all_jitters,
                cpu_s_by_process={x['role']:round(x['cpu_ns']/NS,8)for x in costs},
                intervals_by_due=sections,routing=extra,clock_offset_span_ns=spread,
                bracket_width_max_ns=max(x['width_max_ns']for x in gaps),journal_rows={x['role']:x['n']for x in gaps})
def checked(module,src,seal):
    try:
        return module.review(src,seal)
    except (ValueError,TypeError,KeyError,AttributeError,OSError,IndexError)as exc:
        # Conserver une commande absente ou tardive. Aucune nouvelle exécution.
        p,logs,pins=module.read(src,seal)
        commands={r['data']['action']:r['data']['at_ns']for r in logs['stable']if r['kind']=='command'}
        msg=str(exc)if type(exc)is ValueError and re.fullmatch('[a-z_]{1,60}',str(exc))else type(exc).__name__
        return (dict(scope=SCOPE,mode=p['mode'],run=p['run'],verdict='inconclusive',cause=msg,
                     commands=commands,pins_sha256=pins,main_ok=None),[],[],[])

def pseudonymize(module,src,raw,seal):
    require(digest((src/'pins.json').read_bytes())==seal,'source_pins')
    plan,logs,pins=module.read(src,seal)
    require(plan['mode']=='switch'and plan.get('external')is True,'external_mode')
    source=checked(module,src,seal)
    old=plan['run']
    commitment=digest(old.encode('ascii'))
    alias='local-'+commitment[:16]
    require(alias!=old,'alias')
    stamp=min((r['utc'],r['lo'])for log in logs.values()for r in log)
    shift=stamp[0]-stamp[1]
    ports={}
    approved=('open','close','command','intent','ready','exit','request','response','route','connected','beat',
              'upstream','sent','headers','dispatch','result','error','over_capacity','handshake_error','socket_error','command_error')
    for role,rows_ in logs.items():
        prev='0'*64
        output=bytearray()
        for row in rows_:
            require(row['kind']in approved,'event_type')
            row.update(prev=prev,run=alias,utc=row['utc']-shift)
            d=row['data']
            if 'run'in d:
                require(d['run']==old,'run')
                d['run']=alias
            for key in ('client_port','source_port'):
                if d.get(key)is not None:
                    port=d[key]
                    require(type(port)is int and 1<=port<=65535,'port')
                    d[key]=ports.setdefault(port,len(ports)+1)
            prev=digest(module.encode(row))
            output.extend(render(dict(row,hash=prev)))
        safe_data(output)
        require(old.encode()not in output,'source_name')
        write(raw/(role+'.jsonl'),output)
    for name in names(src):
        if name=='pins.json'or name.endswith('.jsonl'):continue
        if name.endswith('.stderr'):
            require((src/name).stat().st_size==0,'stderr')
            write(raw/name,b'')
            continue
        require(re.fullmatch(r'plan[.]json|stop|ready-(stable|blue|green|backend)|(?:commands|acks)/[0-9]{6}[.]json',name),'non_public')
        obj=load(src/name)
        if 'run'in obj:
            require(obj['run']==old,'source_run')
            obj['run']=alias
        b=render(obj)
        require(old.encode()not in b,'source_name')
        safe_data(b)
        write(raw/name,b)
    write(raw/'pins.json',render({k:digest((raw/k).read_bytes())for k in names(raw)}))
    seal2=digest((raw/'pins.json').read_bytes())
    projected=checked(module,raw,seal2)
    a,b=source[0],projected[0]
    omit={'run','pins_sha256'}
    require({k:v for k,v in a.items()if k not in omit}=={k:v for k,v in b.items()if k not in omit},'summary')
    require(source[2]==projected[2],'heartbeat')
    require(len(source[1])==len(projected[1]),'request_count')
    for u,v in zip(source[1],projected[1]):
        require(dict(u,upstream_port=ports.get(u['upstream_port']))==v,'request_projection')
    original_bytes={}
    for u,v in zip(source[3],projected[3]):
        require(dict(u,bytes=v['bytes'])==v,'cost_projection')
        original_bytes[u['role']]=u['bytes']
    receipt=dict(scope=SCOPE,mode='external-switch',run_sha256=commitment,pins_sha256=seal,
                 projected_pins_sha256=seal2,protocol_sha256=FROZEN,source_matches_projection=True,
                 timebase='monotonic unchanged, common offset removed from UTC',aliases=len(ports),
                 original_journal_bytes=original_bytes)
    return projected,receipt

def export(module,src,seal):
    require(seal and re.fullmatch('[a-f0-9]{64}',seal),'seal_required')
    require(not any((HERE/k).exists()for k in ('results','raw','quality.json','receipt.json','SHA256SUMS')),'already_exported')
    with tempfile.TemporaryDirectory()as tmp:
        raw=Path(tmp)/'events'
        result,receipt=pseudonymize(module,src,raw,seal)
        q=quality(result,raw,receipt)
        for name in names(raw):
            data=(raw/name).read_bytes()
            if name.endswith('.jsonl'):
                data=gzip_data(data)
                name+='.gz'
            write(HERE/'raw'/name,data)
        write(HERE/'receipt.json',render(receipt))
        write(HERE/'quality.json',render(q))
        module.save(HERE/'results',result)
    write(HERE/'SHA256SUMS',manifest(HERE))

def link(q):
    control=HERE.parent/'control.json'
    if not control.exists():return None
    ctrl=load(control)
    require(ctrl.get('run_sha256')==q['run_sha256']and ctrl.get('pins_sha256')==q['pins_sha256'],'control_identity')
    if 'start_ns'in ctrl:require(ctrl['start_ns']==q['start_ns'],'timebase_link')
    t0=ctrl.get('t0')
    if not isinstance(t0,dict)or not all(k in t0 for k in ('lo','hi')):return None
    lo,hi=t0['lo'],t0['hi']
    require(type(lo)is int and type(hi)is int and q['start_ns']<=lo<=hi,'t0')
    return {k:[v-hi,v-lo]for k,v in q['commands'].items()}

def main():
    parser=argparse.ArgumentParser(description='Rejeu HTTPS du contrôle couplé local')
    parser.add_argument('--dest',type=Path)
    parser.add_argument('--export',type=Path)
    parser.add_argument('--seal')
    args=parser.parse_args()
    module=verifier()
    if args.export:export(module,args.export,args.seal)
    require(manifest(HERE)==(HERE/'SHA256SUMS').read_bytes(),'public_inventory')
    receipt=load(HERE/'receipt.json')
    require(receipt['scope']==SCOPE and receipt['mode']=='external-switch'and receipt['protocol_sha256']==FROZEN,'provenance')
    with tempfile.TemporaryDirectory()as tmp:
        raw=Path(tmp)/'events'
        files_from_receipt(HERE/'raw',raw)
        result=checked(module,raw,receipt['projected_pins_sha256'])
        require(result[0]['run']=='local-'+receipt['run_sha256'][:16]and load(raw/'plan.json')['external']is True,'trial')
        dest=args.dest or Path(tmp)/'verified'
        module.save(dest,result)
        for name in ('summary.json','requests.csv','costs.csv','heartbeat.csv'):
            require((dest/name).read_bytes()==(HERE/'results'/name).read_bytes(),'reproduction')
        q=quality(result,raw,receipt)
        require(render(q)==(HERE/'quality.json').read_bytes(),'quality')
        if args.dest:write(args.dest/'quality.json',render(q))
        print(json.dumps(dict(scope=SCOPE,verdict=q['frozen_verdict'],strict=q['stricter_local_check'],
             requests=q['planned'],ok=result[0]['main_ok'],relative_to_control_t0_ns=link(q)),sort_keys=True))
    return 0
if __name__=='__main__':sys.exit(main())

