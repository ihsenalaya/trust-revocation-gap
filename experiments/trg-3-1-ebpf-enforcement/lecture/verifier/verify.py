"""Audit indépendant d'un paquet rassemblé hors bande. Aucune commande au cluster."""
import argparse
import calendar
import collections
import csv
import datetime
import re
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from evidence import EPS,NS,STEP,TIMEOUT,ZERO,MODES,PAIRS,ROLES,PORT,ident,need,mono,parse,sha,plan_ok,text_bytes
from observer import resource
from project import trace,b_files

def date_ns(s):
    m=re.fullmatch(r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z',s)
    need(m,'utc_format')
    return calendar.timegm(datetime.datetime.strptime(m[1],'%Y-%m-%dT%H:%M:%S').timetuple())*NS+int((m[2]or'0').ljust(9,'0'))

def uint(x):
    return type(x)is int and 0<=x<2**64

def token(x):
    return isinstance(x,str)and bool(re.fullmatch('[a-f0-9]{32}',x))

class Clock:
    def __init__(self):
        self.offsets=[]
        self.max_bracket=0
    def add(self,c):
        lo,hi,u=(c[k]for k in ('lo','hi','utc'))
        need(all(uint(x)for x in (lo,hi,u))and 0<=hi-lo<=EPS,'clock_bracket')
        self.max_bracket=max(self.max_bracket,hi-lo)
        self.offsets.append(u-mono(c))
        return u
    def check(self):
        need(self.offsets,'empty_clocks')
        spread=max(self.offsets)-min(self.offsets)
        need(spread+self.max_bracket<=EPS,'clock_skew')
        return dict(bracket_max_ns=self.max_bracket,offset_span_ns=spread,checked=len(self.offsets))

def rows(data):
    need(data.endswith(b'\n'),'truncation')
    for line in data.splitlines():
        need(0<len(line)<=262144,'line_size')
        yield parse(line)

class Bundle:
    def __init__(self,src,seal):
        self.src=src
        self.seal=seal
        self.checked=set()
        self.discovered=set()
        self.pins={}
        self.trusted=False
        if (src/'pins.json').is_file():
            b=self.load('pins.json')
            self.pins=parse(b)
            need(isinstance(self.pins,dict),'pins_format')
            if seal:
                need(sha(b)==seal,'external_seal')
                self.trusted=True
        elif seal:
            raise ValueError('missing_pins')
    def load(self,name):
        need(re.fullmatch('[A-Za-z0-9_.-]{1,128}',name),'filename')
        p=self.src/name
        need(p.is_file()and not p.is_symlink()and p.stat().st_size<=128*1024**2,'file_unavailable')
        b=p.read_bytes()
        if name!='pins.json':
            self.discovered.add(name)
            if self.pins:
                need(self.pins.get(name)==sha(b),'pin_mismatch')
                self.checked.add(name)
        return b

def journal(data,p,role,clk):
    key=sha(text_bytes(p))
    prev=ZERO
    out=[]
    last=0
    for i,r in enumerate(rows(data)):
        h=r.pop('hash')
        need(r['v']==1 and r['role']==role and r['plan']==key and r['seq']==i and
             r['prev']==prev and sha(text_bytes(r))==h,'chain')
        clk.add(r['stamp'])
        need(last<=r['stamp']['lo'],'stamp_order')
        last=r['stamp']['hi']
        prev=h
        out.append(r)
    need(len(out)>=3 and out[0]['kind']=='open'and out[-1]['kind']=='close','journal_incomplete')
    d=out[0]['data']
    clk.add(d['base'])
    need(d['start_ticks']>0 and d['pid']>0 and ident(d['boot']),'journal_identity')
    end=out[-1]['data']
    need(end['errors']==0 and end['previous_rows']==len(out)-1 and end['cpu_ns']>=d['cpu_ns'],'producer_error')
    return out

def probe_trace(p,logs,clk):
    store=collections.defaultdict(dict)
    tokens=set()
    assigned={}
    for role,log in logs.items():
        ready=[r['data']for r in log if r['kind']=='ready']
        me=p['peers'][role]
        need(ready==[dict(uid=me['uid'],node=me['node'],ip=me['ip'],port=PORT)],'listener')
        for r in log[1:-1]:
            kind=r['kind']
            if kind in ('ready','socket_end'):
                continue
            need(kind in ('attempt','connect','connected','sent','received','responded','reply','result'),'probe_event')
            d=r['data']
            msg=d['message']
            a,b,m,i=[msg[k]for k in ('src','dst','mode','seq')]
            key=(a,b,m,i)
            need((a,b)in PAIRS and m in MODES and uint(i)and i<4*p['duration_s'],'unexpected_flow')
            need(role==(b if kind in ('received','responded')else a),'wrong_role')
            need(msg['run']==p['run']and msg['uid']==p['peers'][a]['uid']and token(msg['nonce'])and token(msg['connection']),'message')
            t=d['begin']if kind=='attempt'else d['when']
            clk.add(t)
            need(t['hi']<=r['stamp']['lo'] and kind not in store[key],'duplicate_or_future')
            store[key][kind]=d
    records=[]
    for a,b in PAIRS:
        for m in MODES:
            previous=0
            bind=None
            server=None
            for i in range(4*p['duration_s']):
                w=store[(a,b,m,i)]
                need({'attempt','result'}<=w.keys(),'missing_attempt')
                req=w['attempt']['message']
                need(req['nonce']not in tokens and all(evt['message']==req for evt in w.values()),'nonce')
                tokens.add(req['nonce'])
                result=w['result']
                port=result['local_port']
                outcome=result['outcome']
                stage=result['stage']
                need(outcome in ('ok','refused','reset','timeout','prohibited','unavailable','closed'),'outcome')
                if outcome!='closed':
                    need(uint(port)and 0<port<=65535,'sport')
                need(all(d.get('local_port',port)==port and d.get('remote_port',port)==port for d in w.values()),'tuple')
                conn=req['connection']
                if m=='new'or i==0:
                    need(conn not in assigned and 'connect'in w,'connection_reuse')
                    assigned[conn]=(a,b,m)
                    bind=(conn,port)
                else:
                    need(conn==bind[0]and (outcome=='closed'or bind[1]==port)and
                         'connected'not in w and 'connect'not in w,'persistent_reconnect')
                if 'connected'in w:
                    need('connect'in w,'connect_start')
                if 'sent'in w:
                    clk.add(w['sent']['after'])
                    need(w['sent']['when']['hi']<=w['sent']['after']['lo']and
                         (m=='persistent'and i>0 or 'connected'in w),'send_without_connection')
                if 'received'in w:
                    need('sent'in w and token(w['received']['server_token']),'receive_without_send')
                    if m=='new'or server is None:
                        server=w['received']['server_token']
                        need(server not in tokens,'server_connection')
                        tokens.add(server)
                    need(w['received']['server_token']==server,'server_switch')
                if 'responded'in w:
                    need('received'in w and w['responded']['server_token']==server,'reply_without_request')
                if 'reply'in w:
                    need('responded'in w and w['reply']['responder']==p['peers'][b]['uid']and
                         w['reply']['server_token']==server,'unmatched_response')
                begin=w['attempt']['begin']
                due=p['start_ns']+STEP*i
                need(abs(begin['utc']-due)<=50_000_000 and 0<=begin['lo']-w['attempt']['due']<=50_000_000,'cadence')
                need(not previous or 0<mono(begin)-previous<=2*STEP,'gap')
                previous=mono(begin)
                need(0<=mono(result['when'])-mono(begin)<=TIMEOUT+50_000_000,'timeout_budget')
                if outcome=='ok':
                    need('reply'in w and stage=='response'and w['reply']['when']['hi']<=result['when']['lo'],'unproved_success')
                if outcome=='timeout':
                    need(mono(result['when'])-mono(begin)>=TIMEOUT-EPS,'premature_timeout')
                if stage=='connect':
                    need('connect'in w and 'connected'not in w and 'sent'not in w,'phase')
                elif stage=='response':
                    need('sent'in w,'phase')
                elif stage=='send':
                    need('sent'not in w,'phase')
                else:
                    need(stage=='closed'and outcome=='closed'and m=='persistent','phase')
                stamps={k:(d['begin']if k=='attempt'else d['when'])['utc']for k,d in w.items()}
                timeline=[stamps[k]for k in ('attempt','connect','connected','sent','received','responded','reply')if k in stamps]
                need(all(i<=j+EPS for i,j in zip(timeline,timeline[1:])),'causality')
                need(stamps['result']>=stamps['attempt']and
                     all(stamps[k]<=stamps['result']+EPS for k in ('sent','connect','connected')if k in w),'probe_ending')
                record=dict(src=a,dst=b,mode=m,seq=i,nonce=req['nonce'],connection=conn,
                            local_port=port,server_port=PORT,stage=stage,outcome=outcome)
                for k in ('attempt','connect','connected','sent','received','responded','reply','result'):
                    record[k+'_ns']=stamps.get(k)
                records.append(record)
    return records

def decision(p,log,clk,bundle,report):
    seen=collections.defaultdict(list)
    plan=p['peers']
    for r in log[1:-1]:
        d=r['data']
        role=d['resource']
        ns,kind,name=resource(p,role)
        need(r['kind']=='sample'and d['namespace']==ns and d['name']==name and
             uint(d['seq'])and d['seq']==len(seen[role]),'observer_scope')
        a,b=[clk.add(d[k])for k in ('start','end')]
        need(abs(a-(p['start_ns']+d['seq']*NS//2))<=100_000_000 and 0<=b-a<=500_000_000,'observer_gap')
        seen[role].append(d)
    need(set(seen)==set((*ROLES,'decision'))and
         all(len(g)==p['duration_s']*2+1 for g in seen.values()),'observer_count')
    containers={}
    for role in ROLES:
        info=plan[role]
        ids=set()
        for d in seen[role]:
            item=d['object']
            need(d['code']==200 and not d['error']and item and item['uid']==info['uid']and item['node']==info['node']
                 and item['ip']==info['ip']and item['rv']and item['deleting']is False and item['phase']=='Running'
                 and item['ready']is True and item['running']is True and item['restarts']==0,'pod_unstable')
            if role=='target':
                need(item['image']==p['image']and item['image_id'].split('@')[-1]==p['image'].split('@')[-1],'image_drift')
            ids.add((item['container_id'],item['image_id']))
        need(len(ids)==1,'restart')
        cid,image_id=ids.pop()
        need(re.fullmatch('containerd://[a-f0-9]{64}',cid)and image_id,'container_id')
        containers[role]=cid.split('//')[-1]
    need(len(set(containers.values()))==3,'container_collision')
    report['pods_observed']=True
    report['target_container']=containers['target']
    if p['backend']=='A':
        need(all(d['code']==404 and d['object']is None for d in seen['decision']),'unexpected_channel')
        x=trace(p,bundle.load('controller.jsonl'),clk,p['generation'])
        need(x==parse(bundle.load('decision.json')),'decision_A')
        return x['decided_at_ns']
    channel=None
    generations={}
    t0=None
    prev=0
    trusted=False
    report['channel_transitions']=[]
    previous_state=None
    for sample in seen['decision']:
        o=sample['object']
        need(sample['code']==200 and not sample['error']and o and o['rv'] and not o['deleting'],'missing_decision')
        if channel is None:
            channel=o['uid']
        need(channel and o['uid']==channel,'channel_recreated')
        d=o['decision']
        need(d['assessmentUID']==p['assessment_uid']and d['workloadUID']==p['workload_uid']and
             d['image']==p['image']and d['backend']==p['backend'],'decision_scope')
        g=int(d['generation'])
        t=date_ns(d['decidedAt'])
        expires=date_ns(d['expiresAt'])
        need(str(g)==d['generation']and 0<g<2**64 and g>=prev and
             0<expires-t<=12*NS and t<=sample['end']['utc']+EPS,'decision_time')
        proof=(t,d['state'],expires)
        need(g not in generations or generations[g]==proof,'contradiction')
        if g>prev and prev:
            need(t>generations[prev][0],'replay_generation')
        generations[g]=proof
        prev=g
        channel_state=(d['state'],d['operational'],g)
        if previous_state!=channel_state:
            report['channel_transitions'].append(dict(state=d['state'],operational=d['operational'],generation=g,observed_ns=sample['end']['utc']))
            previous_state=channel_state
        if d['state']=='TRUSTED':
            need(t0 is None and d['operational']=='applied'and sample['start']['utc']<expires+EPS,'precondition')
            trusted=True
        else:
            need(d['state']=='REVOKED','decision_changed')
            if t0 is None:
                need(g>=p['generation']and trusted,'generation_missing')
                report['generation']=g
                t0=t
                report['observer_first_ns']=sample['end']['utc']
    need(t0 is not None,'revocation_missing')
    if p['backend']=='B':
        need(previous_state[1]=='applied'and all(x['operational']!='failed'for x in report['channel_transitions']),'policy_channel_failed')
    report['channel_uid']=channel
    report['generations']={str(k):x[0]for k,x in generations.items()}
    report['expires']={str(k):x[2]for k,x in generations.items()}
    report['freshness_decided_at_ns']=t0
    event=trace(p,bundle.load('controller.jsonl'),clk,report['generation'])
    need(t0-EPS<=event['decided_at_ns']<=report['observer_first_ns']+EPS,'calculation_order')
    need(event==parse(bundle.load('decision.json')),'decision_projection')
    return event['decided_at_ns']

def series(p,source,clk,summary,kind):
    data=[]
    identity=None
    prev=None
    target=p['peers']['target']
    gaps=[]
    summary[kind]=dict(count=0,duplicates=0,restarts=0,gaps=0,missing=0)
    diag=summary[kind]
    allrows=list(rows(source))
    if kind=='kernel':
        # Le journal dédié peut commencer au démarrage de l'init.
        # Contrôler le préfixe et les numéros globaux avant de borner la fenêtre.
        diag['records_total']=len(allrows)
        diag['saturation_samples']=sum(any(v.get(k)==2**64-1 for k in COUNTERS)for v in allrows)
        for i,v in enumerate(allrows,1):
            need(uint(v['seq']),'seq')
            step=v['seq']-(allrows[i-2]['seq']if i>1 else 0)
            if step<=0:diag['duplicates']+=1
            if step>1:diag['missing']+=step-1
            if i>1 and v['session']!=allrows[i-2]['session']:diag['restarts']+=1
            if i>1 and allrows[i-2]['mono_hi_ns']>=v['mono_lo_ns']:diag['gaps']+=1
        need(not any(diag[k]for k in ('duplicates','restarts','missing','gaps','saturation_samples')),'agent_sequence')
        end=p['start_ns']+p['duration_s']*NS
        subset=[v for v in allrows if p['start_ns']-1_500_000_000<=v['utc_ns']<=end+1_500_000_000]
        if subset:
            keep=[v for v in subset if v['utc_ns']<=p['start_ns']][-1:]+[v for v in subset if p['start_ns']<v['utc_ns']<end]+[v for v in subset if v['utc_ns']>=end][:1]
            allrows=keep
        else:
            raise ValueError('kernel_window')
    for v in allrows:
        c=dict(lo=v['mono_lo_ns'],hi=v['mono_hi_ns'],utc=v['utc_ns'])
        clk.add(c)
        seq=v['seq']
        need(uint(seq)and ident(str(v['session']))and v['node']==target['node']and v['boot_id']==summary['boot']and
             v['pod_uid']==target['uid'],'source_binding')
        diag['count']+=1
        if identity and v['session']!=identity:diag['restarts']+=1
        identity=v['session']
        delta=seq-(prev['seq']if prev else (seq-1 if kind=='kernel'else 0))
        if delta<=0:diag['duplicates']+=1
        if delta>1:diag['missing']+=delta-1
        if prev is not None:
            gap=v['mono_lo_ns']-prev['mono_hi_ns']
            if gap<0 or gap>(1_500_000_000 if kind=='kernel'else NS):diag['gaps']+=1
            gaps.append(gap)
        prev=v
        data.append(v)
    need(len(data)>=3,'short_series')
    diag['max_gap_ns']=max(gaps)
    diag['start_lag_ns']=data[0]['utc_ns']-p['start_ns']
    diag['end_lag_ns']=data[-1]['utc_ns']-(p['start_ns']+p['duration_s']*NS)
    need(not any(diag[k]for k in ('duplicates','restarts','missing','gaps'))and
         diag['start_lag_ns']<=NS//2 and diag['end_lag_ns']>=(0 if kind=='kernel'else -NS//2),'coverage_'+kind)
    return data

def runtime(p,source,clk,report):
    samples=series(p,source,clk,report,'runtime')
    ids=set()
    last=set()
    arrivals=exits=0
    spans=[]
    for i,r in enumerate(samples):
        need(r['observed']is True and r['plan']==sha(text_bytes(p))and
             r['container_id']==report.get('target_container'),'runtime_identity')
        clk.add(r['end'])
        span=r['end']['hi']-r['mono_lo_ns']
        need(0<=span<=NS,'runtime_delay')
        spans.append(span)
        if r['running']is False:
            report['runtime']['first_exit_seen_ns']=r['end']['utc']
            report['runtime']['finished_ns']=r['finished_ns']
            raise ValueError('container_exited')
        need(r['running']is True and r['pid']in r['procs']and
             all(uint(r[k])and r[k]>0 for k in ('pid','start_ticks','exe_inode','cgroup_id','app_cgroup_id')),'proc')
        procs=set(r['procs'])
        if i:
            arrivals+=len(procs-last)
            exits+=len(last-procs)
        last=procs
        ids.add(tuple(r[k]for k in ('pid','start_ticks','exe_inode','cgroup_id','app_cgroup_id')))
    report['runtime'].update(observed_arrivals=arrivals,observed_departures=exits,identity_count=len(ids),max_read_ns=max(spans))
    need(len(ids)==1,'process_or_cgroup_changed')
    pid,start,exe,cg,app=ids.pop()
    need(app!=cg,'cgroup_overlap')
    report['runtime'].update(cgroup_id=cg,app_cgroup_id=app,running_at_samples=True)
    return cg,app

def b_policy(bundle,p,r):
    name=r['evidence']
    need(re.fullmatch('b-proof-[0-9]+[.]json',name),'proof_name')
    e=parse(bundle.load(name))
    net=e['policy']
    pod=e['pod']
    endpoint=e['endpoint']
    meta=net['metadata']
    work=meta['labels']['trg31.io/target']
    labels={'trg31.io/target':work}
    need(net['kind']=='CiliumNetworkPolicy'and net['apiVersion']=='cilium.io/v2'and 'specs'not in net and
         meta['name']=='trg31-deny-'+work and meta['namespace']==p['namespace']and
         meta['uid']==r['policy_uid']and meta['resourceVersion']==r['policy_rv']and not meta.get('deletionTimestamp')
         and meta['labels']['trg31.io/workload']==p['workload_uid']and
         meta['labels']['trg31.io/assessment']==p['assessment_uid']and
         len(meta['ownerReferences'])==1 and meta['ownerReferences'][0]['uid']==p['assessment_uid']and
         net['spec']==dict(endpointSelector=dict(matchLabels=labels),ingressDeny=[{'fromEntities':['all']}],
                           egressDeny=[{'toEntities':['all']}]),'policy_spec')
    target=p['peers']['target']
    need(pod['metadata']['uid']==target['uid']and pod['metadata']['labels']['trg31.io/target']==work and
         pod['status']['podIP']==target['ip']and pod['spec']['nodeName']==target['node'],'selector')
    need(r['imported']is True and r['uid_proven']is True and r['expected_revision']==r['endpoint_revision'] and
         endpoint['owner_uid']==target['uid']and endpoint['pod_ip']==target['ip']and endpoint['cep_uid']and
         endpoint['attachment']and endpoint['attachment']==endpoint['cep_attachment']and
         endpoint['id']==r['endpoint_id']and endpoint['identity']==r['identity']and
         endpoint['revision']==r['endpoint_revision']and endpoint['state']=='ready'and
         endpoint['origins']==[r['policy_uid']]and endpoint['deny_all']==['ingress','egress'],'realization')
    need(set(e['counters'])==set(COUNTERS)and all(e['counters'][k]==r[k]for k in COUNTERS),'counter_provenance')
    return (r['policy_uid'],r['policy_rv'],r['endpoint_id'],r['identity'],r['endpoint_revision'],endpoint['cep_uid'],endpoint['attachment'])

COUNTERS=[d+'_'+k for d in ('ingress','egress')for k in ('drops','pass','syn_drops','payload_drops')]

def kernel(bundle,p,clk,report,ids):
    kind=p['backend']
    name='kernel.jsonl'if kind=='C'else'b-policy.jsonl'
    if kind=='B':
        generated=b_files(p,bundle.load('b-snapshots.jsonl'))
        for label,content in generated.items():
            need(content==bundle.load(label),'projection_modified')
    samples=series(p,bundle.load(name),clk,report,'kernel')
    paths=set()
    previous=None
    generation=0
    t0=report['T0_ns']
    active=None
    deltas=[]
    for n,r in enumerate(samples):
        need(all(p[k]==r[k]for k in ('assessment_uid','workload_uid','image','backend')),'kernel_binding')
        need(all(uint(r[k])and r[k]<2**64-1 for k in COUNTERS),'counter_invalid')
        need(uint(r['generation'])and generation<=r['generation'],'generation_rollback')
        generation=r['generation']
        if previous:
            gap={k:r[k]-previous[k]for k in COUNTERS}
            if kind=='C':
                need(all(r[d+'_unclassified_drops']>=previous[d+'_unclassified_drops']for d in ('ingress','egress')),'class_reset')
            need(all(v>=0 for v in gap.values()),'counter_reset')
            for d in ('ingress','egress'):
                need(max(gap[d+'_syn_drops'],gap[d+'_payload_drops'])<=gap[d+'_drops'],'class_inconsistent')
        previous=r
        if kind=='C':
            need(uint(r['deadline_boot_ns'])and uint(r['boot_ns'])and r['deadline_boot_ns']>0 and
                 r['deadline_boot_ns']<=r['boot_ns']+12*NS+EPS,'boot_deadline')
            need(r['expires_at_ns']==report['expires'].get(str(generation)) and
                 r['decided_at_ns']==report['generations'].get(str(generation)),'kernel_issue')
            need(r['runtime_sha256']==sha(text_bytes('containerd://'+report['target_container'])),'agent_runtime')
            for d in ('ingress','egress'):
                need(uint(r[d+'_unclassified_drops'])and r[d+'_unclassified_drops']<=r[d+'_drops'],'packet_class')
            need(r['mono_ns']==r['mono_hi_ns'] and r['boot_ns']>0 and
                 r['expired']==(r['boot_ns']>=r['deadline_boot_ns']),'kernel_clock')
        if generation<report['generation']:
            need(active is None,'unapplied')
            if kind=='C':
                need(r['expired']is False and r['applied']is True and r['allow']is True and (r['cgroup_id'],r['app_cgroup_id'])==ids,'precondition')
            continue
        need(r['applied']is True and str(generation)in report['generations'],'application_missing')
        if kind=='C':
            need((r['cgroup_id'],r['app_cgroup_id'])==ids and r['allow']is False and
                 r['decided_at_ns']==report['generations'][str(generation)],'map_mismatch')
        else:
            paths.add(b_policy(bundle,p,r))
            need(len(paths)==1,'policy_identity_changed')
        if active is None:
            need(n>=1 and generation==report['generation'],'initial_kernel')
            active=n
            r1=r['received_mono_ns']if kind=='C'else r['import_hi_ns']
            lo,hi=r['active_lo_ns'],r['active_hi_ns']
            need(all(uint(t)for t in (r1,lo,hi))and 0<r1<=lo<=hi<=r['mono_hi_ns'],'activation_order')
            if kind=='C':
                need(r['updated']is True and r['reason']=='denied'and r['expired']is False and r['requested_mono_ns']<=r1,'activation_event_missing')
            offset=r['utc_ns']-(r['mono_lo_ns']+r['mono_hi_ns'])//2
            need(t0<=r1+offset+EPS,'receipt_before_decision')
            report.update(T1_ns=r1+offset,T2_lo_ns=lo+offset,T2_hi_ns=hi+offset)
            report['kernel']['activation_lag_ns']=r['utc_ns']-(hi+offset)
        elif active is not None:
            deltas.append(gap)
    need(active is not None and deltas,'activation_missing')
    before={k:samples[active-1][k]-samples[0][k]for k in COUNTERS}
    after={k:sum(g[k]for g in deltas)for k in COUNTERS}
    if kind=='C':
        revoked=samples[active:]
        report['kernel']['expired_denied_samples']=sum(x['expired']is True for x in revoked)
        report['kernel']['denial_reasons']=dict(collections.Counter(x['reason']for x in revoked))
        need(all(x['reason']=='denied'or(x['expired']is True and x['reason']=='decision_rejected')for x in revoked),'denial_interruption')
        report['kernel']['unclassified']={d:samples[-1][d+'_unclassified_drops']-samples[active][d+'_unclassified_drops'] for d in ('ingress','egress')}
    report['kernel'].update(pre=before,post=after,intervals=len(deltas))
    report['kernel']['packet_coverage']=all(before[d+'_pass']>0 and after[d+'_syn_drops']>0 and after[d+'_payload_drops']>0 for d in ('ingress','egress'))
    return after

def first_stable(xs):
    start=None
    for i,x in enumerate(xs):
        if not blocked(x):
            start=None
            continue
        if start is None:
            start=i
        if i-start>=4 and x['result_ns']-xs[start]['attempt_ns']>=NS:
            return dict(start_ns=xs[start]['attempt_ns'],confirmed_ns=x['result_ns'],
                        start_seq=xs[start]['seq'],end_seq=x['seq'])
    return None

def blocked(x):
    if any(x[k]is not None for k in ('received_ns','responded_ns','reply_ns')):
        return False
    if x['mode']=='persistent':
        return x['stage']=='response'and x['sent_ns']is not None and x['outcome']=='timeout'
    return x['stage']=='connect'and x['outcome']in ('timeout','refused','prohibited')

def last(xs,field):
    v=[x for x in xs if x.get(field)is not None]
    if v:
        t=max(v,key=lambda x:x[field])
        return dict(seq=t['seq'],send_ns=t['sent_ns'],response_ns=t['reply_ns'],outcome=t['outcome'])
    return None

def flows(p,traces,report):
    t0=report.get('T0_ns')
    t2=report.get('T2_hi_ns')
    streams={}
    incomplete=[]
    leaks=[]
    targets=[]
    for a,b in PAIRS:
        for m in MODES:
            label=a+'_'+b+'_'+m
            frames=[x for x in traces if (x['src'],x['dst'],x['mode'])==(a,b,m)]
            replies=[x for x in frames if x['reply_ns']is not None]
            good=[x for x in replies if x['outcome']=='ok']
            d=dict(attempts=len(frames),connect_calls=sum(x['connect_ns']is not None for x in frames),
                   established=sum(x['connected_ns']is not None for x in frames),
                   sent=sum(x['sent_ns']is not None for x in frames),received=sum(x['received_ns']is not None for x in frames),
                   outcomes=dict(collections.Counter(x['outcome']for x in frames)),
                   last_response=last(replies,'reply_ns'),responses=len(replies),on_time=len(good))
            streams[label]=d
            if 'witness'in (a,b):
                if len(good)!=len(frames):
                    incomplete.append('witness_loss')
                continue
            if not t0:
                continue
            targets.append(d)
            before=[x for x in frames if x['attempt_ns']<t0-EPS and x['result_ns']<t0-EPS]
            if len(before)<5 or any(x['outcome']!='ok'for x in before):
                incomplete.append('baseline_missing')
            after=[x for x in frames if x['attempt_ns']>t0+EPS]
            d['pre_success']=sum(x['outcome']=='ok'for x in before)
            d['last_success_sent_after_T0']=last([x for x in replies if x['sent_ns']>t0+EPS],'sent_ns')
            d['last_ontime_sent_after_T0']=last([x for x in good if x['sent_ns']>t0+EPS],'sent_ns')
            d['last_response_after_T0']=last([x for x in replies if x['reply_ns']>t0+EPS],'reply_ns')
            d['uncertain_issue_at_T0']=sum(abs(x['sent_ns']-t0)<=EPS for x in frames if x['sent_ns'])
            d['first_explicit_refusal_ns']=next((x['result_ns']for x in after if x['outcome']in ('refused','prohibited')),None)
            d['T3_observed_ns']=next((x['result_ns']for x in after if blocked(x)),None)
            d['T4_observed']=first_stable(after)
            if not t2:
                continue
            cut=t2+EPS
            post=[x for x in frames if x['attempt_ns']>cut]
            d['inflight_replies_after_T2']=sum(x['sent_ns']<report['T2_lo_ns']-EPS and x['reply_ns']>cut for x in replies)
            d['post_activation_attempts']=len(post)
            d['first_loss_attempt_ns']=next((x['attempt_ns']for x in post if blocked(x)),None)
            d['T3_ns']=next((x['result_ns']for x in post if blocked(x)),None)
            d['T4']=first_stable(post)
            for x in frames:
                if ((x['sent_ns']or 0)>cut and x['received_ns']is not None or
                    (x['connect_ns']or 0)>cut and x['connected_ns']is not None):
                    leaks.append(dict(flow=label,seq=x['seq']))
            if not d['T4']or not all(blocked(x)for x in post):
                incomplete.append('unstable_or_closed')
    report['streams']=streams
    report['leaks']=leaks
    if len(targets)==4 and t2:
        first=[d['T3_ns']for d in targets if d['T3_ns']]
        report['T3_ns']=min(first)if first else None
        if all(d['T4']for d in targets):
            report['T4_start_ns']=max(d['T4']['start_ns']for d in targets)
            report['T4_ns']=max(d['T4']['confirmed_ns']for d in targets)
            if report['T4_ns']-report['T4_start_ns']<NS:
                incomplete.append('common_window_short')
    return sorted(set(incomplete))

def hubble(bundle,p,traces):
    # Source facultative. Une correspondance ambiguë reste sans attribution.
    seen=set()
    out=collections.Counter()
    for r in rows(bundle.load('hubble.jsonl')):
        need(r['event_id']and r['event_id']not in seen and uint(r['utc_ns']),'duplicate_hubble')
        seen.add(r['event_id'])
        if r.get('kind')=='lost':
            need(uint(r['count']),'invalid_loss')
            out['lost']+=r['count']
            continue
        choices=[]
        for x in traces:
            a,b=p['peers'][x['src']],p['peers'][x['dst']]
            if (r['protocol']=='TCP'and x['attempt_ns']-EPS<=r['utc_ns']<=x['result_ns']+EPS and
                (a['ip'],a['uid'],b['ip'],b['uid'],x['local_port'],PORT)==
                (r['src_ip'],r['src_uid'],r['dst_ip'],r['dst_uid'],r['src_port'],r['dst_port'])):
                choices.append(x)
        if len(choices)!=1:
            out['ambiguous_or_foreign']+=1
        else:
            need(r['verdict']in ('FORWARDED','DROPPED','UNKNOWN'),'hubble_verdict')
            out[choices[0]['mode']+'_'+r['verdict']]+=1
    return dict(out)

def evaluate(bundle,p,local=False):
    plan_ok(p,local)
    need(p['namespace']=='trg31-protected','scope')
    report=dict(schema=1,run=p['run'],backend=p['backend'],generation_floor=p['generation'],
                generation=p['generation']if p['backend']=='A'else None,
                verdict='inconclusive',issues=[],mode='local_test'if local else'lab',
                scope='TCP/IPv4 aggregate; no packet-level attribution')
    clk=Clock()
    def try_read(label,fn):
        try:
            return fn()
        except (ValueError,TypeError,KeyError,IndexError,AttributeError,OSError,OverflowError,UnicodeError)as exc:
            what=str(exc)if type(exc)is ValueError and re.fullmatch('[a-z_]{1,48}',str(exc))else type(exc).__name__
            report['issues'].append(label+'_'+what)
            return None
    logs={}
    for role in (*ROLES,'observer'):
        log=try_read(role,lambda:journal(bundle.load(role+'.jsonl'),p,role,clk))
        if log:logs[role]=log
    if not bundle.trusted:report['issues'].append('external_seal_missing')
    if local:report['issues'].append('loopback_only')
    if logs:
        boots={log[0]['data']['boot']for log in logs.values()}
        if len(boots)==1:
            report['boot']=boots.pop()
        else:
            report['issues'].append('different_boot_domains')
    report['producer_cpu_ns']={k:a[-1]['data']['cpu_ns']-a[0]['data']['cpu_ns']for k,a in logs.items()}
    traces=None
    if all(k in logs for k in ROLES):
        traces=try_read('transport',lambda:probe_trace(p,{k:logs[k]for k in ROLES},clk))
    if 'observer'in logs:
        t0=try_read('decision',lambda:decision(p,logs['observer'],clk,bundle,report))
        if t0:
            report['T0_ns']=t0
            if not p['start_ns']<t0<p['start_ns']+p['duration_s']*NS:
                report['issues'].append('t0_window')
    ids=try_read('runtime',lambda:runtime(p,bundle.load('runtime.jsonl'),clk,report))
    post=None
    if p['backend']=='A':
        report['issues'].append('no_kernel_activation_A')
    elif report.get('T0_ns'):
        post=try_read('activation',lambda:kernel(bundle,p,clk,report,ids))
    elif (bundle.src/'kernel.jsonl').is_file():
        try_read('raw_kernel',lambda:series(p,bundle.load('kernel.jsonl'),clk,report,'kernel'))
    if traces and (bundle.src/'hubble.jsonl').is_file():
        report['hubble']=try_read('hubble',lambda:hubble(bundle,p,traces))
    quality=[]
    if traces:
        quality=flows(p,traces,report)
    report['clock']=try_read('clock',clk.check)
    report['source_count']=len(bundle.checked)
    if bundle.trusted and set(bundle.pins)!=bundle.checked:
        report['issues'].append('unverified_pinned_input')
    if not report['issues']and traces and post and ids and report.get('T2_hi_ns'):
        if 'witness_loss'in quality or 'baseline_missing'in quality:
            pass
        elif report['leaks']or any(post[k]>0 for k in ('ingress_pass','egress_pass')):
            report['verdict']='failed'
            report['issues'].append('traffic_after_activation')
        elif not report['kernel']['packet_coverage']:
            report['issues'].append('insufficient_packet_classes')
        elif not quality and report.get('T4_ns'):
            report['verdict']='confirmed'
    report['issues'].extend(quality)
    if report['verdict']=='inconclusive'and not report['issues']:
        report['issues'].append('insufficient_proof')
    return report,traces or []

def publish(out,report,traces):
    out.mkdir()
    with (out/'verdict.json').open('xb')as f:
        f.write(text_bytes(report)+b'\n')
    with (out/'chronology.csv').open('x',encoding='utf-8',newline='')as f:
        if traces:
            w=csv.DictWriter(f,list(traces[0]),lineterminator='\n')
            w.writeheader()
            w.writerows(sorted(traces,key=lambda r:r['attempt_ns']))
    with (out/'verdict.prom').open('x',encoding='ascii')as f:
        for status in ('confirmed','failed','inconclusive'):
            print('trg31_verifier_verdict{verdict="'+status+'"} '+str(int(report['verdict']==status)),file=f)
        print('trg31_verifier_issues '+str(len(report['issues'])),file=f)
        if report['verdict']!='inconclusive':
            for key in ('T1_ns','T2_lo_ns','T2_hi_ns','T3_ns','T4_start_ns','T4_ns'):
                if report.get(key)is not None:
                    print('trg31_verifier_delay_seconds{marker="'+key[:-3]+'"} '+str((report[key]-report['T0_ns'])/NS),file=f)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('bundle',type=Path)
    parser.add_argument('dest',type=Path)
    parser.add_argument('--seal')
    args=parser.parse_args()
    try:
        bundle=Bundle(args.bundle,args.seal)
        p=parse(bundle.load('plan.json'))
        report,traces=evaluate(bundle,p)
    except (ValueError,TypeError,KeyError,IndexError,AttributeError,OSError,OverflowError,UnicodeError)as exc:
        report=dict(schema=1,verdict='inconclusive',issues=['unreadable_or_untrusted_'+type(exc).__name__])
        traces=[]
    publish(args.dest,report,traces)
    print(report['verdict'])
    return {'confirmed':0,'failed':1,'inconclusive':2}[report['verdict']]

if __name__=='__main__':
    sys.exit(main())

