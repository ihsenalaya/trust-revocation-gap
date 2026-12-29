"""Rejeu local autonome, sans dépendance au code de routage, d'émission ou de calcul des réponses."""
import argparse
import collections
import csv
import hashlib
import json
import math
import re
from pathlib import Path

N=10**9
LOCAL='loopback-relays-no-kubernetes'
SERVERS=('stable','blue','green','backend')
ROLES=SERVERS+('generator','bench')
CMDS=[('revoke',30),('switch',33),('retire',45)]

def require(ok,why):
    if not ok:raise ValueError(why)
def digest(b):return hashlib.sha256(b).hexdigest()
def encode(obj):return json.dumps(obj,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def unique(rows):
    x=dict(rows)
    require(len(x)==len(rows),'duplicate_json_key')
    return x
def parse(x):return json.loads(x,object_pairs_hook=unique,parse_constant=lambda k:require(False,'non_finite'))

def exact(data):
    require(data.endswith(b'\n'),'truncated')
    return [parse(line)for line in data.splitlines()]
def read(src,seal):
    raw=(src/'pins.json').read_bytes()
    if seal:require(digest(raw)==seal,'external_seal')
    pins=parse(raw)
    require(type(pins)is dict,'pins_schema')
    actual={p.relative_to(src).as_posix()for p in src.rglob('*')if p.is_file()}
    require(actual==set(pins)|{'pins.json'}and not any(p.is_symlink()for p in src.rglob('*')),'inventory')
    for name,value in pins.items():
        p=src/name
        require(p.stat().st_size<=32*1024**2 and digest(p.read_bytes())==value,'digest')
        if name.endswith('.stderr'):require(p.stat().st_size==0,'process_diagnostic')
    plan=parse((src/'plan.json').read_bytes())
    require(plan['scope']==LOCAL and re.fullmatch('local-[a-f0-9]{16}',plan['run'])and
            plan['mode']in ('blue','green','switch','fault')and
            plan['duration_s']==(10 if plan['mode']=='fault'else 110),'scope')
    logs={}
    for role in ROLES:
        rows=exact((src/(role+'.jsonl')).read_bytes())
        prev='0'*64
        before=0
        for seq,r in enumerate(rows):
            h=r.pop('hash')
            require(r['role']==role and r['run']==plan['run']and r['scope']==LOCAL and
                    r['seq']==seq and r['prev']==prev and digest(encode(r))==h,'chain')
            require(0<r['lo']<=r['hi']and r['lo']>=before and r['utc']>0,'clock_order')
            before=r['hi']
            prev=h
        require(len(rows)>=2 and rows[0]['kind']=='open'and rows[-1]['kind']=='close'and
                rows[-1]['data']['previous']==len(rows)-1 and
                all(x['kind']not in ('open','close')for x in rows[1:-1]),'closure')
        logs[role]=rows
    return plan,logs,digest(raw)

def routing(src,plan,logs):
    phase=0
    pool='green'if plan['mode']=='green'else'blue'
    commands=[]
    ids=set()
    for r in logs['stable']:
        d=r['data']
        if r['kind']=='command':
            require(plan['mode']=='switch'and phase<3,'unexpected_command')
            action,due=CMDS[phase]
            phase+=1
            if phase==2:pool='green'
            cmd={'run':plan['run'],'seq':phase,'action':action}
            name='%06d.json'%phase
            require(parse((src/'commands'/name).read_bytes())==cmd and
                    parse((src/'acks'/name).read_bytes())==d and
                    d==dict(cmd,pool=pool,at_ns=d['at_ns']),'ack')
            lag=d['at_ns']-plan['start_ns']-due*N
            require(d['at_ns']<=r['lo'] and 0<=lag<=N,'command_time')
            commands.append(dict(action=action,seq=phase,pool=pool,relative_ns=d['at_ns']-plan['start_ns'],lag_ns=lag))
        if r['kind']=='route':
            require(d['revision']==phase and d['pool']==pool and d['id']not in ids,'route_order')
            ids.add(d['id'])
    require(phase==(3 if plan['mode']=='switch'else 0),'missing_command')
    wanted={'%06d.json'%i for i in range(1,phase+1)}
    for directory in ('commands','acks'):
        require({f.name for f in (src/directory).iterdir()}==wanted,'command_inventory')
    return commands

def schedules(mode):
    count=10 if mode=='fault'else 110
    menu=[{'cents':1975,'sku':'teapot'},{'cents':725,'sku':'mug'},{'cents':395,'sku':'tea'}]
    for i in range(count*4):
        rid='M%04d'%i
        kind='keep'if i%2 else'new'
        if i%4 in (0,3):
            method,path,body='GET','/catalog',b''
            reply=encode({'catalog':menu,'id':rid})
        else:
            sku=menu[(i//2)%3]
            units=1+i%5
            item={'sku':sku['sku'],'units':units}
            method,path,body='POST','/cart',encode(item)
            reply=encode({'id':rid,'cart':item,'total_cents':sku['cents']*units})
        yield rid,kind,i*N//4,method,path,body,reply
    for i in range(count):
        rid='W%03d'%i
        fault=mode=='fault'and i==4
        path='/health?bad=1'if fault else'/health'
        reply=encode({'id':rid,'error':'invalid_request'}if fault else{'id':rid,'status':'healthy'})
        yield rid,'witness',i*N+N//8,'GET',path,b'',reply
    if mode!='fault':
        yield 'L000','long',26*N,'GET','/stream',b'',b''.join(('L000|%03d|heartbeat\n'%i).encode()for i in range(49))

def pct(values):
    y=sorted(values)
    if not y:return dict(n=0)
    return dict(n=len(y),**{'p'+str(q)+'_ms':round(y[math.ceil(q*len(y)/100)-1]/1e6,6)for q in (50,95,99)},
                max_ms=round(y[-1]/1e6,6))

def beat_proof(chain,group,t,origin):
    beats=[]
    pauses={}
    for role in chain:
        rows=group[role,'beat']
        require(len(rows)==49,'beat_count')
        times=[]
        for i,r in enumerate(rows):
            require(r['data']['index']==i,'beat_sequence')
            if role=='generator':
                require(r['data']['body']==digest(('L000|%03d|heartbeat\n'%i).encode()),'beat_content')
            times.append(r['lo'])
            beats.append(dict(role=role,index=i,relative_ns=r['lo']-origin))
        require(times[0]>=t and 11900_000_000<=times[-1]-times[0]<=13*N,'stream_duration')
        pauses[role]=max(b-a for a,b in zip([t]+times,times))
    require(max(pauses.values())<=N,'stream_pause')
    return beats,pauses

def review(src,seal=None):
    plan,logs,pins=read(src,seal)
    mode=plan['mode']
    origin=plan['start_ns']
    stop=origin+plan['duration_s']*N
    commands=routing(src,plan,logs)
    tasks=list(schedules(mode))
    allowed={q[0]for q in tasks}
    index=collections.defaultdict(lambda:collections.defaultdict(list))
    costs=[]
    problems=[]
    offsets=[]
    bracket=0
    for role,rows in logs.items():
        a,b=rows[0],rows[-1]
        span=b['hi']-a['lo']
        cpu=b['data']['cpu_ns']-a['data']['cpu_ns']
        require(span>0 and cpu>=0 and a['hi']<origin and b['lo']>=stop,'producer_span')
        costs.append(dict(role=role,cpu_ns=cpu,rss_high_kib=b['data']['rss_high_kib'],window_ns=span,
                          cores=round(cpu/span,6),bytes=(src/(role+'.jsonl')).stat().st_size))
        for r in rows:
            offsets.append(r['utc']-(r['lo']+r['hi'])//2)
            bracket=max(bracket,r['hi']-r['lo'])
            d=r['data']
            if 'id'in d:
                require(d['id']in allowed,'foreign_id')
                index[d['id']][role,r['kind']].append(r)
            elif r['kind']not in ('open','close','command','intent','exit','ready'):
                problems.append(role+'_process_error')
    require({r['data']['name']:r['data']['code']for r in logs['bench']if r['kind']=='exit'}==
            {name:0 for name in SERVERS+('generator',)},'process_exit')
    streams=[]
    pauses={}
    clients=set()
    keep={}
    report=[]
    for rid,kind,delay,method,path,request,reply in tasks:
        g=index[rid]
        d=origin+delay
        def single(role,k):
            a=g[role,k]
            require(len(a)==1,'missing_or_duplicate_'+role+'_'+k)
            return a[0]
        row=dict(id=rid,client=kind,method=method,path=path,due_ns=delay,dispatch_ns=None,
                 wire_ns=None,route_ns=None,pool=None,revision=None,connection=None,upstream_port=None,
                 first_ns=None,end_ns=None,status=None,deadline_ns=None,cause=None,ok=False)
        try:
            dispatch=single('generator','dispatch')
            terminal=single('generator','result')['data']
            row.update(dispatch_ns=dispatch['lo']-origin,status=terminal['status'],end_ns=terminal['end_ns']-origin,
                       cause=terminal['cause'],pool=terminal['pool'])
            u=dispatch['data']
            require(u['client']==kind and u['due_ns']==d and u['method']==method and u['path']==path and
                    u['body']==digest(request),'schedule')
            require(0<=dispatch['lo']-d<250_000_000,'dispatch_gap')
            sent=single('generator','sent')['data']
            src_port=sent['source_port']
            h=single('generator','headers')['data']
            row.update(wire_ns=sent['wire_ns']-origin,first_ns=h['first_ns']-origin)
            require(terminal['wire_ns']==sent['wire_ns']and terminal['source_port']==src_port and
                    terminal['first_ns']==h['first_ns']and dispatch['lo']<=sent['wire_ns']<=h['first_ns']<=terminal['end_ns'],'client_clock')
            require(h['echo']==rid and h['app']=='shop'and h['pool']==terminal['pool']and h['status']==terminal['status'],'response_identity')
            if kind=='witness':
                require(h['pool']is None and all(not g[r,'request']for r in ('stable','blue','green')),'witness_route')
                chain=['backend']
            else:
                r=single('stable','route')
                pool=r['data']['pool']
                other='blue'if pool=='green'else'green'
                require(h['pool']==pool and not g[other,'request'],'pool_mismatch')
                row.update(route_ns=r['lo']-origin,revision=r['data']['revision'])
                chain=['stable',pool,'backend']
                require(single('stable','request')['seq']<r['seq']<single('stable','upstream')['seq'],'route_timing')
                row['upstream_port']=single('stable','upstream')['data']['source_port']
            previous=sent['wire_ns']
            for i,role in enumerate(chain):
                a=single(role,'request')
                b=single(role,'response')
                info=a['data']
                require(previous<=a['lo']<=b['lo'] and info['client_port']==src_port and
                        info['connection']==b['data']['connection'],'hop')
                require((info['method'],info['path'],info['body'])==(method,path,digest(request)),'content_request')
                require((b['data']['status'],b['data']['body'])==(terminal['status'],digest(reply)),'content_response')
                require((info['tls']in ('TLSv1.2','TLSv1.3'))if role!='backend'else info['tls']is None,'protocol')
                if i+1<len(chain):
                    upstream=single(role,'upstream')
                    require(a['seq']<upstream['seq']<b['seq']and upstream['data']['dest']==chain[i+1],'bridge')
                    previous=upstream['lo']
                    src_port=upstream['data']['source_port']
            if kind!='witness':
                c=single('stable','request')['data']['connection']
                row['connection']=c
                slot=u['slot']
                first=True
                if kind=='keep':
                    require(slot==(int(rid[1:])//2)%4,'lane')
                    first=slot not in keep
                    keep.setdefault(slot,c)
                    require(keep[slot]==c,'keep_reconnect')
                if first:
                    require(c not in clients,'connection_reused')
                    clients.add(c)
                require(len(g['generator','connected'])==int(first),'connect_count')
                if first:
                    connect=g['generator','connected'][0]['data']
                    require(connect['source_port']==sent['source_port']and connect['tls']in ('TLSv1.2','TLSv1.3'),'client_tls')
            require(terminal['body']==digest(reply),'client_body')
            if kind=='long':
                streams,pauses=beat_proof(chain+['generator'],g,d,origin)
                if commands:
                    pivot=commands[1]['relative_ns']
                    require(row['pool']=='blue'and row['first_ns']<pivot<row['end_ns'],'no_drain')
                deadline=row['first_ns']-delay
            else:
                deadline=row['end_ns']-delay
            row['deadline_ns']=deadline
            require(deadline<=N,'sla')
            require(terminal['status']==200,'http_status')
            require(terminal['cause']is None and terminal['stage']=='done','generator_error')
            row['ok']=True
        except ValueError as exc:
            row['cause']=row['cause']or str(exc)
            row['verification_error']=str(exc)
        report.append(row)
    bad=[x for x in report if not x['ok']]
    if mode=='fault':
        if len(bad)!=1 or bad[0]['id']!='W004'or bad[0]['status']!=400 or bad[0].get('verification_error')!='http_status':
            problems.append('positive_control_not_detected')
    elif bad:
        problems.append('request_failure')
    main=[r for r in report if r['client']in ('new','keep')]
    witness=[r for r in report if r['client']=='witness']
    completed=sorted(x['end_ns']for x in main if x['ok'])
    gaps=[b-a for a,b in zip([0]+completed,completed+[stop-origin])]
    summary=dict(scope=LOCAL,mode=mode,run=plan['run'],duration_s=plan['duration_s'],pins_sha256=pins,
                 externally_matched=bool(seal),verdict=('failed'if problems else'detected'if mode=='fault'else'passed'),
                 problems=problems,main=len(main),main_ok=sum(x['ok']for x in main),
                 witness=len(witness),witness_ok=sum(x['ok']for x in witness),failures=dict(collections.Counter(x['cause']for x in bad)),
                 long_beats=sum(r['role']=='generator'for r in streams),pauses_ns=pauses,
                 max_gap_ns=max(gaps),gaps_gt_500ms=sum(v>N//2 for v in gaps),
                 clocks=dict(max_bracket_ns=bracket,offset_range_ns=max(offsets)-min(offsets)),
                 clients=len(clients),keep_connections=len(keep),commands=commands,stats={})
    for name,subset in [('main',main),('witness',witness)]+[(tag,[r for r in main if r['client']==tag or r['pool']==tag])for tag in ('new','keep','blue','green')]:
        good=[x for x in subset if x['ok']]
        summary['stats'][name]=dict(count=len(subset),ok=len(good),
             scheduled=pct([x['end_ns']-x['due_ns']for x in good]),
             request=pct([x['end_ns']-x['wire_ns']for x in good]),
             first_headers=pct([x['first_ns']-x['due_ns']for x in good]),
             launch=pct([x['dispatch_ns']-x['due_ns']for x in subset if x['dispatch_ns']is not None]),
             first_success_ns=min((x['end_ns']for x in good),default=None),
             last_success_ns=max((x['end_ns']for x in good),default=None))
    return summary,report,streams,costs

def save(out,result):
    out.mkdir()
    with (out/'summary.json').open('xb')as f:f.write(encode(result[0])+b'\n')
    for filename,rows in zip(('requests.csv','heartbeat.csv','costs.csv'),result[1:]):
        with (out/filename).open('x',encoding='utf-8',newline='')as f:
            if rows:
                w=csv.DictWriter(f,list(dict.fromkeys(k for row in rows for k in row)),lineterminator='\n')
                w.writeheader()
                w.writerows(rows)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('src',type=Path)
    parser.add_argument('dest',type=Path)
    parser.add_argument('--seal')
    args=parser.parse_args()
    try:result=review(args.src,args.seal)
    except (ValueError,TypeError,KeyError,AttributeError,OSError,IndexError)as exc:
        msg=str(exc)if type(exc)is ValueError and re.fullmatch('[a-z_]{1,60}',str(exc))else type(exc).__name__
        result=(dict(scope=LOCAL,verdict='inconclusive',cause=msg),[],[],[])
    save(args.dest,result)
    print(result[0]['verdict'])
    return {'passed':0,'detected':0,'failed':1,'inconclusive':2}[result[0]['verdict']]
if __name__=='__main__':raise SystemExit(main())

