#!/usr/bin/env python3
"""Vérification indépendante du lot de contrôle, en lecture seule, sans accès au lab."""
import sys,hashlib,subprocess,csv,json,statistics,collections,re
from pathlib import Path
from datetime import datetime
root=Path(__file__).resolve().parent
W=root/'v2.1/trg-kind-20261228t1329z-3b4e2d1'
def require(x,msg):
    if not x:raise ValueError(msg)
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def rows(n):
    with (root/n).open(newline='',encoding='utf-8') as f:return list(csv.DictReader(f))
def read(p):return json.loads(p.read_bytes())
def valid(s):return bool(re.fullmatch('[a-f0-9]{64}',s))
def check():
    entries=set()
    for line in (root/'SHA256SUMS').read_text(encoding='ascii').splitlines():
        h,n=line.split('  ',1)
        f=root/n
        require(valid(h) and n not in entries and f.resolve()==f and root in f.parents and sha(f)==h,'fichier '+n)
        entries.add(n)
    files={p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file()}
    require(files==entries|{'SHA256SUMS'},'inventaire non conforme')
    p0=W/'plans/protocol-2.0.yaml';p1=W/'protocol.yaml'
    require(sha(p0)=='aba7dc968b98679e563223a7772ef5d699203fa3bad8c08a7b85fada03a3821d','protocole 2.0')
    require(sha(p1)=='696b9df1f620e74dda8da46137b6fe91560e44a289f7c79dcfd9ac2586e2c69f','protocole 2.1')
    proto=read(p1)
    require(sha(W/'tools/controle_TRG_5862ed5.py')==sha(root/'tools/controle_TRG_5862ed5.py'),'filtre original')
    for folder,files in [('continuation',proto['inputs']),('',proto['support'])]:
        for rel,h in files.items():
            f=W/folder/rel
            if f.exists():require(sha(f)==h,'entrée '+rel)
    receipts=read(root/'inventory/reconciliation.json')['archived_sessions']
    require(len(receipts)==2 and {t['lane']for t in receipts}=={'kindnet','p2'},'sessions antérieures')
    for t in receipts:
        f=root/'checks/receipts-2.0'/t['receipt']
        events=[json.loads(line)for line in f.read_bytes().splitlines()]
        require(sha(f)==t['receipt_sha256'] and events==[dict(lane=t['lane'],start=t['start']),dict(exit=75,end=t['end'])],'session 75')
        gate=read(f.parent/('launch-'+t['lane']+'.json'))
        require(gate['free_C_MiB']==1367 and set(gate['blockers'])=={'space','old_creation'},'capacité historique')
    reports=set()
    for version,prg,path in [('2.0',root/'tools/controle_TRG_5862ed5.py',p0),('2.1',W/'tools/filter_21.py',p1)]:
        for lane in ['kindnet','p2']:
            d=root/'checks'/(version+'-'+lane)
            report=d/'complete.json';reports.add(sha(report))
            pins=[x.split()[0] for x in (d/'pins.txt').read_text().splitlines()]
            require(pins==[sha(path),read(path)['support']['tools/complete.py'],sha(report),sha(prg)],'provenance des rapports')
            require((d/'journal.sha256').read_text().strip()=='absent' and (d/'review.log').read_text().startswith('0 verified'),'journal')
            codes=dict(x.split() for x in (d/'exit-codes').read_text().splitlines())
            require(codes=={lane:'2','all':'2','complete':'2'},'codes')
            for k in (lane,'all'):
                run=subprocess.run([sys.executable,'-B',str(prg),k,'--protocol',str(path),'--report',str(report)],capture_output=True,env={**__import__('os').environ,'PYTHONUTF8':'1'})
                require(run.returncode==2 and json.loads(run.stdout)==read(d/(k+'.json')),'filtre '+version+' '+k)
    require(len(reports)==1,'rapports divergents')
    s=read(report)
    exp=lambda n:rows('export/'+n+'-cumulative.csv')
    a=exp('attempts');c=exp('coverage');m=exp('missing');extra=exp('supplementary')
    ids=set();last={};done={};versions={v['version']:v['protocol']for v in rows('export/versions.csv')}
    for t in a:
        key=t['trial'];u=t['attempt'];prev=last.get(key,'')
        require(t['stage']=='main' and t['lane']=='kindnet' and key not in done and u not in ids and t['retry_of']==prev and t['protocol']==versions[t['version']],'tentative '+u)
        require(all(valid(t[f])for f in ('raw_sha256','session_sha256','exit_sha256')),'trace '+u)
        ids.add(u);last[key]=u
        if t['status']=='invalid':require(not t['receipt_sha256'] and t['reason'],'incident')
        else:
            require(valid(t['receipt_sha256']),'reçu '+u)
            done[key]=t
    require(collections.Counter(t['status'] for t in a)==dict(ok=154,failed=30,invalid=6),'statuts')
    require(len(done)==184 and len(c)==len(set(t['trial'] for t in c))==420,'dénominateur')
    require([t for t in c if t['outcome']=='unrun']==m,'lacunes')
    for r in c:
        if r['trial'] in done:
            t=done[r['trial']]
            require(r['outcome']==t['status'] and all(t[k]==r[k]for k in ('exp','lane','attempt','protocol','raw_sha256','receipt_sha256')),'attribution')
    for lane,group in [('kindnet','main'),('p2','p2')]:
        require([t['trial'] for t in m if t['lane']==lane]==[t['id'] for t in proto[group]],'ordre '+lane)
    require([t['id'] for t in extra]==[t['id'] for t in proto['supplementary']] and all(done[t['linked']]['attempt']==t['linked_attempt'] for t in extra),'compléments')
    require(set(s['missing'])=={t['trial']for t in m} and set(s['controls_missing'])=={t['id']for t in extra},'file')
    gaps=rows('export/gaps.csv');q=rows('export/qualifications.csv')
    require(len(gaps)==275 and set(t['unit']for t in gaps)==set(s['missing']+s['controls_missing']),'registre des lacunes')
    require(len(q)==16 and {t['filter_key'] for t in q}==set(s['qualifications_missing']),'qualifications')
    require(sum(int(t['size'])for t in m if t['exp']=='p3')==3060,'occurrences')
    print(len(entries),'empreintes conformes. 4 rapports concordants. 190 tentatives, 184 résultats, 236 lacunes, 39 contrôles et 16 qualifications en attente.')
    rek=[int(x['integrated_time'])-datetime.fromisoformat(x['cert_not_before']).timestamp()for x in rows('history/rekor.csv')if x['cert_not_before']]
    h=rows('derived/rq1-pairs.csv')
    require((len(rek),statistics.median(rek))==(944,18),'Rekor')
    for col,filt,count,median in [('nvd',False,274,1056.1965),('ghsa',False,253,86422),('ghsa',True,155,11304.562)]:
        a=[float(i[col])for i in h if i[col] and (not filt or i['exclude_may_2022']=='False')]
        require(len(a)==count and abs(statistics.median(a)-median)<1e-5,'sources '+col)
    p14=rows('derived/p14-trials.csv')
    short=[i for i in p14 if i['long']=='False']
    require(len(short)==45 and len(p14)==50 and sum(i['long']==i['covered']=='True' for i in p14)==4,'suivis')
    require([sum(i[k]!='no_proof' for i in short)for k in ['api_presence','cri_presence']]==[26,11] and sum(bool(i['linux_global_minus_t0']) for i in short)==35 and sum(i['simultaneous_covered']=='True'for i in short)==20,'présences')
    p3=rows('derived/p3-attempts.csv');first=[x for x in p3 if x['first']=='True' and x['status']=='ok']
    require(len(p3)==83 and len(first)==74 and sum(int(i['size']) for i in p3 if i['status']=='ok')==2940,'vagues')
    require([sum(min(float(i[k]) for k in group)>=3 for i in first)for group in [('pods_mono_end_s',),('pods_mono_start_s',),('pods_mono_start_s','assessments_mono_start_s','deployments_mono_start_s')]]==[70,47,47],'suivi P3')
    big=[i for i in first if i['size']=='80']
    require(len(big)==16 and [sum(int(i[k])for i in big)for k in ('confirmed_10','early_10')]==[363,941],'horizon 10 s')
    p5=rows('derived/p5-windows.csv')
    require(len(p5)==56 and set(collections.Counter(x['pair_id']for x in p5).values())=={2},'paires')
    require([sum(int(i[k]) for i in p5)for k in ['nominal_started','increments','between_started']]==[9909,9910,9910] and sum(i['between_counter_minus_get']!='0'for i in p5)==0,'coûts')
    p5a=rows('derived/p5-audit.csv')
    require(len(p5a)==672 and sum(i['disjoint']=='True' for i in p5a)==7,'horloges')
    e=[i for i in rows('derived/p5-edges.csv') if i['pair_id']=='p5v3-120-24' and i['strategy']=='PeriodicUniform' and i['source_line']=='167']
    require(len(e)==1 and [int(e[0][k])for k in ['get_start_ns','get_end_ns','metric_start_ns']]==[72001855524,72002216167,72006177440],'ligne 167')
    print('Contrôles historiques conformes. Couverture partielle, filtres kindnet, p2 et all à 2. Aucun accès au lab.')
    return 2
if __name__=='__main__':
    try:code=check()
    except Exception as exc:
        print('Erreur de vérification',repr(exc),file=sys.stderr)
        code=3
    sys.exit(code)
