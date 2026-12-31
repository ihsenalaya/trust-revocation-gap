"""Private recheck, independent of the application code. Public export contains no bearer data."""
from pathlib import Path
import base64,csv,hashlib,io,json,sys,math,statistics
from collections import Counter,defaultdict
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
HERE=Path(__file__).resolve().parent
LIMIT=180_000_000
def need(test,why):
    if not test:raise ValueError(why)
def digest(b):return hashlib.sha256(b).hexdigest()
def load(p):return json.loads(p.read_bytes())
def csvout(rows):
    s=io.StringIO()
    w=csv.DictWriter(s,fieldnames=list(rows[0]),lineterminator='\n')
    w.writeheader();w.writerows(rows)
    return s.getvalue().encode('ascii')
def series(seq):
    a=sorted(seq)
    return dict(n=len(a),p50=statistics.median(a) if a else None,p95=a[math.ceil(.95*len(a))-1] if a else None,
                maximum=max(a,default=None),total=sum(a) if a else None)
def from_archives(d,receipt,ref):
    p=d/'reassembled'/'capture'
    read=lambda f:load(p/(f+'.json'))
    plan=read('plan');cfg=read('settings')
    run=plan['run']
    need(run in ('trg32-pilot-c-16','trg32-pilot-c-17') and d.name==run+'-run' and
         receipt['verified_archive'] and receipt['archive_sha256']==digest((p.parent/'capture.tgz').read_bytes()),'source')
    sig=Ed25519PublicKey.from_public_bytes(base64.b64decode(cfg['agent_public'],validate=True))
    data={}
    for line in (p/'agent.jsonl').read_bytes().splitlines():
        obj=json.loads(line)
        raw=base64.b64decode(obj['payload'],validate=True)
        sig.verify(base64.b64decode(obj['signature'],validate=True),raw)
        t=json.loads(raw)
        need(t['seq'] not in data and t['run']==run,'agent')
        data[t['seq']]=t
    deny,restore,final=(data[receipt['live120']['signed_transitions'][k]['seq']] for k in ('initial','restored','final'))
    need(not deny['allow'] and restore['allow'] and not final['allow'],'phases')
    cpu=[]
    events=defaultdict(dict)
    for role in ('client','target','witness'):
        def rows(folder):
            return [json.loads(l) for l in (folder/(role+'.jsonl')).read_bytes().splitlines()]
        def cost(j):
            need(j[0]['kind']=='open' and j[-1]['kind']=='close' and not j[-1]['data']['errors'],'process')
            return j[-1]['data']['cpu_ns']-j[0]['data']['cpu_ns']
        log=rows(p)
        old=rows(ref/'reassembled'/'capture')
        need(log[0]['data']['boot']==old[0]['data']['boot']==restore['boot_id'],'different boot')
        prev=cost(old);current=cost(log)
        cpu.append(dict(role=role,reference_cpu_ns=prev,current_cpu_ns=current,difference_ns=current-prev))
        ctr=0
        for line in log:
            kind=line['kind'];x=line['data']
            if 'message' not in x:continue
            m=x['message']
            key=m['src'],m['dst'],m['mode'],m['seq']
            need(kind not in events[key] and m['run']==run,'duplicate or scope')
            events[key][kind]=x
            if kind=='app_result':
                need(role==m['dst'] and x['before']==ctr and x['after']-ctr in (0,1),'broken counter')
                ctr=x['after']
    need(len(events)==6912,'schedule')
    out=[]
    changes=[a for a in data.values() if a['updated']]
    for (s,t,mode,q),ev in sorted(events.items()):
        r=ev['result'];m=r['message']
        need(all(x['message']==m for x in ev.values()),'link')
        start=ev['attempt']['begin']['lo']
        if 'target' not in (s,t):
            need('app_issue' not in ev and 'app_result' not in ev,'unexpected control')
            continue
        tx=ev.get('sent');rx=ev.get('received')
        issue=ev.get('app_issue');op=ev.get('app_result')
        need(bool(rx)==bool(op) and (not tx or issue) and (not rx or tx),'coverage')
        win=restore['active_hi_ns']<=ev['attempt']['due']<restore['active_hi_ns']+120000000000
        edge=win and not (restore['active_hi_ns']+5000000<start and r['when']['hi']<restore['active_hi_ns']+119995000000)
        # The published phase-matched transport denominator follows its own slot convention.
        denied=bool(tx and tx['when']['lo']>deny['active_hi_ns'] and tx['after']['hi']<restore['active_lo_ns'])
        delayed=bool(denied and rx and rx['when']['lo']>restore['active_hi_ns'])
        row=dict(src=s,dst=t,mode=mode,seq=q,start_from_restore_ns=start-restore['active_hi_ns'],
                 outcome=r['outcome'],in120=int(win),edge=int(edge),write=int(bool(tx)),received=int(bool(rx)),
                 write_in_denial=int(denied),deferred=int(delayed),issue_receipt=None,gate_receipt=None,issue_generation=None,
                 current_generation=None,issued_authorized=None,decision=None,accepted=None,executed=None,current_eligible=None,
                 age_ns=None,elapsed_ns=None,issue_cpu_ns=None,check_cpu_ns=None,check_wall_ns=None,boundary=None,older=None)
        if issue:
            ticket=issue['op']
            need(ticket['t']==start and issue['cpu']>=0 and issue['ns']>=0,'issuance')
            mark=data.get(ticket['s'])
            if ticket['v']:
                need(mark and mark['generation']==ticket['g'] and mark['record_sha256']==ticket['r'] and
                     mark['allow'] and mark['applied'] and mark['reason']=='trusted' and not mark['pending'] and
                     not mark['expired'] and mark['pod_uid']==plan['peers']['target']['uid'],'signed ticket')
            row.update(issue_receipt=ticket['s'],issue_generation=ticket['g'],issued_authorized=int(ticket['v']),issue_cpu_ns=issue['cpu'])
        if op:
            need(op['op']==ticket and op['check']>=rx['when']['lo'] and op['done']>=op['check'] and
                 op['done']-op['check']<=op['ns'] and op['cpu']>=0,'clock')
            auth=data.get(op['grant'])
            age=op['check']-start
            allow=bool(auth and auth['allow'] and auth['applied'] and auth['reason']=='trusted' and not auth['expired']
                       and not auth['pending'] and auth['boot_ns']<=op['boot']<auth['deadline_boot_ns'] and
                       auth['decided_at_ns']<=op['utc']<auth['expires_at_ns'])
            if not allow: expected='no_current_grant'
            elif (ticket['g'],ticket['r'])!=(auth['generation'],auth['record_sha256']):expected='stale_generation'
            elif not ticket['v']:expected='not_authorized_at_issue'
            elif not 0<=age<LIMIT:expected='expired'
            else:expected='accepted'
            past=[v for v in changes if v['active_hi_ns']<=op['check']]
            cross=any(v['active_lo_ns']<=op['done'] and op['check']<=v['active_hi_ns'] for v in changes)
            need(bool(past),'no previous application')
            effective=past[-1]
            current=(effective['allow'] and effective['generation']==ticket['g'] and
                     effective['record_sha256']==ticket['r'] and ticket['v'] and 0<=age<LIMIT and
                     op['boot']<effective['deadline_boot_ns'] and op['utc']<effective['expires_at_ns'])
            need(op['reason']==expected,'gate outcome mismatch')
            row.update(gate_receipt=op['grant'],current_generation=effective['generation'],decision=op['reason'],
                       accepted=int(op['reason']=='accepted'),executed=op['after']-op['before'],current_eligible=int(current),
                       age_ns=age,elapsed_ns=op['done']-start,check_cpu_ns=op['cpu'],check_wall_ns=op['ns'],
                       boundary=int(cross),older=int(ticket['g']<effective['generation']))
        out.append(row)
    need(len(out)==3456,'target slots')
    return out,cpu

def group(rows):
    got=[x for x in rows if x['received']]
    return dict(attempts=len(rows),sent=sum(x['write'] for x in rows),timely=sum(x['outcome']=='ok' for x in rows),
                received=len(got),accepted=sum(x['accepted'] for x in got),executed=sum(x['executed'] for x in got),
                unproved=sum(x['gate_receipt']==0 or x['issue_receipt']==0 for x in got),
                edge=sum(x['edge'] for x in rows),transition=sum(x['boundary'] for x in got))

def summary(rows,cpu):
    valid=[r for r in rows if r['received']]
    need(len(rows)==3456 and len(set((x['src'],x['dst'],x['mode'],x['seq']) for x in rows))==3456,'duplicates')
    need(all(0<=x['seq']<864 and x['mode'] in ('persistent','new') and {x['src'],x['dst']}=={'client','target'} for x in rows),'scope')
    need(all((x['decision'] is not None)==bool(x['received']) for x in rows),'decision')
    def expired(x):return x['received'] and x['age_ns']>=LIMIT
    win=[r for r in rows if r['in120']]
    need(len(win)==1920,'matched window')
    old=[r for r in valid if r['older'] or expired(r) or r['deferred']]
    fresh=[r for r in win if r['current_eligible'] and not r['boundary']]
    bad=sum(r['accepted']!=r['executed'] or (r['executed'] and not r['current_eligible']) for r in valid)
    def select(v):return [r for r in valid if r[v]]
    result=dict(all=group(rows),delayed=group(select('deferred')),old=group(old),older=group(select('older')),
                expired=group([r for r in valid if expired(r)]),post120=group(win),eligible120=group(fresh),
                at_issue_not_authorized=group([r for r in valid if not r['issued_authorized']]),
                inconsistent_or_unauthorized=bad,decision_counts=dict(Counter(r['decision'] for r in valid)),
                probe_cpu=cpu,check_cpu_ns=series([x['check_cpu_ns'] for x in valid]),
                check_wall_ns=series([x['check_wall_ns'] for x in valid]),
                issue_cpu_ns=series([x['issue_cpu_ns'] for x in rows if x['issue_cpu_ns'] is not None]))
    result['flows']={s+'_'+m:group([r for r in win if r['src']==s and r['mode']==m])
                     for s in ('client','target') for m in ('new','persistent')}
    return result

def render(d,receipt,ref):
    rows,cpu=from_archives(d,receipt,ref)
    b=csvout(rows)
    stats=summary(rows,cpu)
    stats.update(archive=receipt['archive_sha256'],sha256=digest(b),trial=receipt['attempt'])
    fp=HERE/receipt['attempt']
    fp.mkdir(exist_ok=True)
    for k,data in [('operations.csv',b),('result.json',(json.dumps(stats,sort_keys=True,indent=2)+'\n').encode())]:
        if (fp/k).exists():need((fp/k).read_bytes()==data,'existing result changed')
        else:(fp/k).write_bytes(data)
    print(receipt['attempt'],digest(b))
def verify_public(fp):
    r=load(fp/'result.json')
    b=(fp/'operations.csv').read_bytes()
    need(digest(b)==r.pop('sha256') and fp.name==r.pop('trial') and len(r.pop('archive'))==64,'public')
    rows=[{k:(None if v=='' else v if k in ('src','dst','mode','decision','outcome') else int(v))
           for k,v in x.items()} for x in csv.DictReader(io.StringIO(b.decode('ascii')))]
    need(summary(rows,r['probe_cpu'])==r,'public totals')
    print(fp.name,digest(b))
if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser()
    p.add_argument('n',type=int,choices=(16,17))
    p.add_argument('--root',type=Path)
    p.add_argument('--copies',nargs=2)
    p.add_argument('--prefix',nargs=2)
    a=p.parse_args()
    if a.root:
        sys.path.insert(0,str(HERE.parent/'audit'))
        import replay_idle
        folder=lambda n:a.root/('trg32-pilot-c-%d-run'%n)
        d=folder(a.n)
        r=replay_idle.verify(d,a.copies,a.prefix)
        need(r==load(d/'replayed-mixed.json'),'private receipt')
        render(d,r,folder(a.n-2))
    verify_public(HERE/('C%d'%a.n))
