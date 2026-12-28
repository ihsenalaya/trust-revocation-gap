"""Reconcile logical units independently of the archive replay and generate the two queues."""
import json,csv,hashlib,gzip,collections,base64,os,sys,subprocess
from pathlib import Path
C=Path(__file__).resolve().parents[1]
B=Path.home()/'trg-azure'/C.name/'baseline'
if not B.is_dir() or B.resolve()!=B or B==C/'baseline':raise RuntimeError('wrong historical input root')
EXIT={'ok','failed','censored'}
def check(x,msg):
    if not x:raise ValueError(msg)
def rows(f):
    with open(f,encoding='utf-8-sig')as p:return list(csv.DictReader(p))
def lines(f):return [json.loads(x)for x in f.read_text().splitlines()if x.strip()]
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def dump(f,v):
    with f.open('x')as h:json.dump(v,h,indent=2,ensure_ascii=False,sort_keys=True)
def write(f,records):
    with f.open('x',newline='')as h:
        w=csv.DictWriter(h,fieldnames=list(dict.fromkeys(k for r in records for k in r)))
        w.writeheader();w.writerows(records)
def audit(objects=True):
    hashes={k:v for v,k in (l.split('  ',1)for l in (B/'SHA256SUMS').read_text().splitlines())}
    check(len(hashes)==1822 and all(sha(B/p)==v for p,v in hashes.items()),'hash manifest')
    if objects:
        tree=subprocess.check_output(['git','-C',os.environ['HIST'],'ls-tree','-r',os.environ['REF'],os.environ['SUB']+'/'],text=True)
        for line in tree.splitlines():
            left,name=line.split('\t',1)
            p=B/Path(name).relative_to(os.environ['SUB']);data=p.read_bytes()
            check(hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()==left.split()[2],'git object '+name)
        check(len(tree.splitlines())==1823,'git file count')
    keys=list(B.glob('raw/*/source/public.raw'))+list(B.glob('pilots/*/source/public.raw'))
    for f in keys:
        history=lines(f.with_name('evidence_log.jsonl'))
        check(history and all(base64.b64decode(x['signing_key_b64'])==f.read_bytes() for x in history),'public key mismatch')
    return len(keys)
def make(plan):
    p2=lines(B/'manifests/p2-plan.jsonl')
    check(p2==plan['P2']['plan'] and plan['P2']['blocked'],'old P2 plan')
    qa=[dict(t,id=f"p2-plan-{t['trial']:02d}",exp='p2',workers=1) for t in p2]
    items=plan['main']+qa
    check(len(set(t['id']for t in items))==len(items)==420,'plan identity')
    return items
def registry(plan,items):
    log=lines(B/'logs/attempts.jsonl'); events={}
    clean={}; owned={}; starts={};ends={};prev={}
    for x in log:
        check(x['event']not in events and x['campaign']==plan['campaign'],'event collision')
        events[x['event']]=x
        if x['tag']=='clean':
            check(x['namespace']not in clean and owned[x['namespace']]==x['uid'],'cleanup uid')
            clean[x['namespace']]=x['uid'];continue
        a=x['attempt'];tid=x['trial'];key=x['stage'],tid
        if x['tag']=='start':
            check(a not in starts and prev.get(key)==x.get('retry_of'),'duplicate attempt or broken link')
            starts[a]=x;prev[key]=a
        elif x['tag']=='owned':
            check(x['namespace']not in owned and a in starts,'ownership')
            owned[x['namespace']]=x['uid']
        elif x['tag']=='end':
            check(a not in ends and all(starts[a][k]==x[k] for k in ('namespace','protocol','trial','plan','stage')),'end mismatch')
            ends[a]=x
        else:raise ValueError('invalid lifecycle')
    check(clean==owned and set(starts)==set(ends),'unclosed namespace or attempt')
    session={}
    for path in (B/'logs').glob('run-*.log'):
        rc=int(path.with_suffix('.exit').read_text())
        txt=path.read_text().splitlines()
        for line in txt:
            if line.startswith('start '):
                a=line.split()[2];check(a not in session,'ambiguous session');session[a]=(path.name,rc,txt[-1][:125])
    versions=[sha(B/'inventory/protocol-v1.0.yaml'),sha(B/'protocol.yaml')]
    old=json.loads((B/'inventory/main-v1.0.json').read_text())
    refs={t['id']:t for t in items}
    rows0=[r for r in rows(B/'derived/attempts.csv')if r['stage']=='main']
    check(len({x['attempt']for x in rows0})==len(rows0)==len(session)==sum(x['stage']=='main' for x in starts.values()),'main denominator')
    groups=collections.defaultdict(list)
    for r in rows0:
        a=r['attempt'];t=r['trial'];raw=B/'raw'/a
        s,f=starts[a],ends[a];exp=s['plan']['exp']
        check(s['plan']==refs[t] and s['stage']=='main' and s['namespace']in clean and a in session,'bad trial')
        check(r['status']==f['status'] and r['protocol']==s['protocol']==versions[int(a not in old)] and (s.get('retry_of')or'')==r['retry_of'],'audit version')
        check(raw.resolve()==raw and raw.is_dir()and (raw/'source/access.jsonl').is_file(),'missing observations')
        stream=next(raw.glob('*.jsonl.gz'),raw/'raw.jsonl')
        with (gzip.open(stream) if stream.suffix=='.gz' else stream.open('rb'))as g:
            first=json.loads(next(g))
        check(first.get('attempt',first.get('attempt_id'))==a and first['namespace']==r['namespace'],'raw identity')
        receipt=B/'logs'/(a+'-result.jsonl')
        if r['status'] in EXIT:
            check(receipt.is_file()and not any(x['status']in EXIT for x in groups[t]),'duplicate result')
            rec=lines(receipt)
            check(len(rec)==1 and rec[0].get('attempt',rec[0].get('attempt_id'))==a,'receipt identity')
        else:check(r['status']=='invalid','unknown status')
        reason=session[a][2] if r['status']=='invalid'else 'replacement' if r['status']=='failed'else ''
        r.update(exp=exp,first=not bool(groups[t]),reason=reason,session=session[a][0],session_exit=session[a][1],raw=str(stream.relative_to(B)),raw_sha256=sha(stream),receipt=str(receipt.relative_to(B))if receipt.is_file()else '')
        groups[t].append(r)
    check([x['attempt']for x in rows0[:len(old)]]==old,'cutover')
    return groups,rows0
def generate(dest,plans,gh=False):
    key_count=audit(gh)
    plan=json.loads((B/'protocol.yaml').read_text());items=make(plan)
    groups,attempts=registry(plan,items)
    out=[];queue=[];extras=[]
    for i,t in enumerate(items,1):
        id=t['id'];g=groups[id];ok=[x for x in g if x['status']in EXIT]
        check(not g or len(ok)==1,'historical ambiguity')
        if not ok:queue.append(t)
        x=ok[0] if ok else {}
        out.append(dict(position=i,lane_position=t['trial'] if t['exp']=='p2' else i,lane='p2' if t['exp']=='p2' else 'kindnet',trial=id,exp=t['exp'],block=t.get('block'),profile=t.get('profile'),size=t.get('size'),workers=t.get('workers'),pair=t.get('pair',{}).get('pair_id'),strategy=t.get('strategy'),arm=t.get('arm'),placement=t.get('placement'),attempts=len(g),first=g[0]['status']if g else '',outcome=x.get('status','unrun'),attempt=x.get('attempt'),protocol=x.get('protocol'),evidence=x.get('raw')))
        reason=''
        if id=='p1-long-04':reason='coverage_below_60'
        if t['exp']=='p4' and t['block']in [2,3,5,7,8,10,11,12,13,15]:reason='unconfirmed_sigterm_full_triplet'
        if id in ['p3-01-20-1','p3-01-80-1','p3-02-80-2','p3-03-80-4']:reason='pods_followup_below_3'
        if t.get('pair',{}).get('pair_id')in ['p5v3-120-24','p5v3-180-20']:reason='counting_window' if '120' in id else 'diagnostic_pair_gap'
        if reason:extras.append(dict(t,id='supp-'+id,original=id,original_attempt=x['attempt'],reason=reason))
    check(collections.Counter(x['status']for x in attempts)==dict(ok=154,failed=30,invalid=6),'reference counts')
    check(len(queue)==236 and len(extras)==39 and not any(groups[x['id']] for x in queue),'queue')
    check([x['id']for x in queue[:2]]==['p3-05-40-8','p3-05-20-8'],'order')
    check(sum(t['size']for t in queue if t['exp']=='p3')==3060,'p3 occurrences')
    check(collections.Counter(t['exp']for t in queue)==dict(p1=5,p2=40,p3=82,p4=45,p5=64),'counts')
    for budget in (120,180):
        pairs=[t['pair']for t in items if t['exp']=='p5' and t['pair']['budget_cpm']==budget and t['strategy']=='Adaptive']
        check(len(pairs)==30 and set(collections.Counter(tuple(p['order'])for p in pairs).values())=={15},'p5 order')
    orders=collections.Counter(tuple(t['profile']for t in items if t['exp']=='p4'and t['block']==b)for b in range(1,31))
    check(len(orders)==6 and set(orders.values())=={5},'p4 permutations')
    write(dest/'coverage.csv',out);write(dest/'attempts.csv',attempts);write(dest/'missing.csv',[r for r in out if r['outcome']=='unrun'])
    write(dest/'supplementary.csv',[dict(position=i,id=t['id'],experiment=t['exp'],linked=t['original'],linked_attempt=t['original_attempt'],reason=t['reason'],status='unrun')for i,t in enumerate(extras,1)])
    dump(plans/'remaining.json',[t for t in queue if t['exp']!='p2']);dump(plans/'p2.json',[t for t in queue if t['exp']=='p2']);dump(plans/'extras.json',extras)
    dump(dest/'matrix.json',dict(keys=key_count,git_objects=1823,sha256=1822,replayed=198,planned=420,finished=184,missing=len(queue),extras=len(extras),sessions=7,first=collections.Counter(x['first']for x in out),attempts=collections.Counter(x['status']for x in attempts)))
    print('matrix',key_count,len(attempts),len(items),len(queue),len(extras))
if __name__=='__main__':generate(C,C/'plans',True)
