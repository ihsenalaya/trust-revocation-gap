"""Cumul à l'arrêt, contrôle de l'égalité avec le filtre privé sous verrou.
Utilisation: cumulative.py ROOT CHECKS NOUVEL_EXPORT. Jamais de mutation des registres.
"""
import csv,json,sys,hashlib,collections,fcntl,os,datetime
from pathlib import Path
from contextlib import ExitStack
def require(c,m):
    if not c:raise RuntimeError(m)
def sha(f):
    with f.open('rb') as g:return hashlib.file_digest(g,'sha256').hexdigest()
def load(f):return json.loads(f.read_bytes())
def rows(f):
    with f.open(newline='')as g:return list(csv.DictReader(g))
def export(f,data,keys=None):
    with f.open('x',newline='')as g:
        w=csv.DictWriter(g,fieldnames=keys or data[0].keys());w.writeheader();w.writerows(data)
def run(w,checks,out):
    base=Path(__file__).resolve().parents[1]
    require(w.name=='trg-kind-20261228t1329z-3b4e2d1','scope')
    c=w/'continuation'
    j=c/'logs/attempts.jsonl'
    h=sha(j)
    require((checks/'journal.sha256').read_text().strip()==h,'stale ledger')
    pins=(checks/'pins.txt').read_text().splitlines()
    report=load(checks/'complete.json')
    require([sha(w/'protocol.yaml'),sha(w/'tools/complete.py'),sha(checks/'complete.json')]==[x.split()[0] for x in pins[:3]],'stale output')
    plan=load(w/'protocol.yaml')
    cur=sha(w/'protocol.yaml')
    require(cur=='dcdf45a146c4e85f52db74d6ea1958424997b2ceaebc6566f73a3fe54cf8b69b','not 2.2')
    previous=base/'v2.1'/w.name
    lineage=load(w/'plans/lineage-2.1.json')
    prev=sha(previous/'protocol.yaml')
    require(prev==lineage['protocol']==plan['previous_protocol_sha256']==sha(w/'plans/protocol-2.1.yaml'),'parent')
    inherited=(previous/'continuation/logs/attempts.jsonl').read_bytes()
    require(hashlib.sha256(inherited).hexdigest()==lineage['journal_sha256'] and j.read_bytes().startswith(inherited),'history')
    versions={prev:'2.1-kind',cur:'2.2-kind'}
    allrows=[json.loads(line)for line in j.read_bytes().splitlines()]
    cov=rows(base/'export/coverage-cumulative.csv')
    attempts=rows(base/'export/attempts-cumulative.csv')
    supp=rows(base/'export/supplementary-cumulative.csv')
    qual=rows(base/'export/qualifications.csv')
    byid={('main',r['trial']):r for r in cov}
    byid.update({('supplementary',r['id']):r for r in supp})
    byid.update({('pilot' if r['stage']=='ramp' else r['stage'],r['trial']):r for r in qual})
    require(len(byid)==420+39+16,'plans')
    for t in cov+supp+qual:
        if 'planned_protocol' in t and t['planned_protocol']:t['planned_protocol']=cur
        if 'filter_key' in t:t.update(protocol=cur if t['trial'] not in {x['trial'] for x in allrows if x['tag']=='end' and x['protocol']==prev and x['status']!='invalid'} else prev)
    scopes=collections.defaultdict(list);index=set(x['attempt'] for x in attempts)
    events=[];proofs=[];issues=[]
    for r in allrows:
        if r['tag']=='incident':
            issues.append({k:r.get(k,'')for k in ('utc','trial','lane','stage','error')})
        if r['tag']!='start':continue
        attempt=r['attempt'];key=r['stage'],r['trial']
        require(key in byid and attempt not in index and r['protocol']==(prev if attempt in lineage['attempts'] else cur),'unknown registration')
        prior=scopes[key];index.add(attempt)
        require(not prior or all(a['status']=='invalid' for a in prior),'unjustified repeat')
        require(r['retry_of']==(prior[-1]['attempt'] if prior else None),'retry link')
        owned=[i for i in allrows if i['tag']=='owned' and i.get('attempt')==attempt]
        ends=[i for i in allrows if i['tag']=='end' and i.get('attempt')==attempt]
        require(len(ends)<=1 and len(owned)<=1,'duplicate')
        end=ends[0] if ends else {}
        clean=bool(owned and len([i for i in allrows if i['tag']=='clean' and i['namespace']==r['namespace'] and i['uid']==owned[0]['uid']])==1)
        replayed=any(i['tag']=='replayed' and i['attempt']==attempt for i in allrows)
        status=end.get('status','pending')
        terminal=status in ('ok','failed','censored')
        require(not terminal or clean,'missing namespace cleanup')
        logfile=c/'logs'/(attempt+'-result.jsonl')
        root=c/('pilots' if key[0] in ('pilot','calibration')else 'raw')/attempt
        core=list(sorted(f for f in root.rglob('*') if f.is_file()))
        files=core+sorted((c/'logs').glob(attempt+'-*'))
        if terminal:
            require(logfile in files and core and (root/'source/access.jsonl').is_file(),'proof missing')
        rawhash=hashlib.sha256()
        for f in files:
            require(f.resolve()==f and f.is_relative_to(c),'linked proof')
            digest=sha(f)
            label=f.relative_to(c).as_posix()
            proofs.append(dict(attempt=attempt,proof=label,bytes=f.stat().st_size,sha256=digest))
            if f in core:rawhash.update((digest+'  '+label+'\n').encode())
        receipt=sha(logfile) if logfile.exists() else ''
        duration=(end['mono_ns']-r['mono_ns'])/1e9 if end else ''
        event=dict(protocol=r['protocol'],version=versions[r['protocol']],lane=r['lane'],stage=key[0],exp=r['plan']['exp'],trial=key[1],attempt=attempt,retry_of=r['retry_of']or'',first=not prior,status=status,first_outcome=prior[0]['status'] if prior else status,reason=end.get('error',''),utc=r['utc'],duration_s=duration,clean=clean,replayed_in_lane=replayed,verified_in_complete=terminal,receipt_sha256=receipt,evidence_files=len(files),raw_manifest_sha256=rawhash.hexdigest() if core else '')
        events.append(event);prior.append(event)
        target=byid[key]
        if key[0]=='main':
            target.update(attempts=len(prior),first=prior[0]['status'])
            if terminal:target.update(outcome=status,attempt=attempt,protocol=r['protocol'],evidence=root.relative_to(c).as_posix(),version=versions[r['protocol']],raw_sha256=event['raw_manifest_sha256'],receipt_sha256=receipt,planned_protocol='')
        elif terminal:target['status']=status
    missing=[i for i in cov if i['outcome']=='unrun']
    require(set(report['missing'])=={t['trial'] for t in missing} and len(missing)==report['missing_count'],'main disagreement')
    require(set(report['controls_missing'])=={t['id'] for t in supp if t['status']=='unrun'},'controls disagreement')
    require(sha(j)==h,'ledger changed')
    out.mkdir(mode=0o700,parents=False,exist_ok=False)
    export(out/'coverage.csv',cov)
    export(out/'missing.csv',missing,cov[0].keys())
    export(out/'supplementary.csv',supp)
    export(out/'qualifications.csv',qual)
    export(out/'issues.csv',issues,('utc','trial','lane','stage','error'))
    export(out/'proofs.csv',proofs,('attempt','proof','bytes','sha256'))
    keys=('protocol','version','lane','stage','exp','trial','attempt','retry_of','first','status','first_outcome','reason','utc','duration_s','clean','replayed_in_lane','verified_in_complete','receipt_sha256','evidence_files','raw_manifest_sha256')
    export(out/'new-attempts.csv',events,keys)
    for row in attempts:
        row['first_outcome']=byid['main',row['trial']]['first']
        row['verified_in_complete']=row['status']!='invalid'
        row['raw_manifest_sha256']=''
    combined=attempts+[e for e in events if e['stage']=='main']
    export(out/'attempts.csv',combined,list(dict.fromkeys([*attempts[0],*keys])))
    summary=dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),journal=h,report=sha(checks/'complete.json'),baseline=184,additional=report['covered']-184,protocol=sha(w/'protocol.yaml'),version=plan['version'],attempts=len(events),closed_per_stage=dict(collections.Counter(i['stage'] for i in events if i['verified_in_complete'])),invalid=sum(i['status']=='invalid'for i in events),**report)
    (out/'status.json').write_text(json.dumps(summary,ensure_ascii=False,indent=2))
    print({k:summary[k]for k in ['baseline','additional','attempts','closed_per_stage','invalid','covered','controls_executed','complete']})
if __name__=='__main__':
    w,checks,out=[Path(x).resolve() for x in sys.argv[1:]]
    with ExitStack()as stack:
        for name in ('session.lock','lock'):
            f=stack.enter_context((w/'continuation/tmp'/name).open('rb'))
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        run(w,checks,out)
