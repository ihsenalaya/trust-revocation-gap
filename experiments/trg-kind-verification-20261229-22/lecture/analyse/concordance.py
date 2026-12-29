"""Vérification croisée des plans, verdicts et observations publiques, sans charger le contrôleur."""
import hashlib,sys,csv,json,collections,itertools
from pathlib import Path
def check(ok,why):
    if not ok:raise ValueError(why)
def digest(f):
    with f.open('rb') as r:return hashlib.file_digest(r,'sha256').hexdigest()
def load(p):return json.loads(p.read_bytes())
def csvrows(p):
    with p.open(encoding='utf-8',newline='')as f:
        rd=csv.DictReader(f);v=list(rd)
        check(rd.fieldnames and len(set(rd.fieldnames))==len(rd.fieldnames)and all(None not in x and None not in x.values() for x in v),p.name)
        return v
def lines(f):return [json.loads(x)for x in f.read_bytes().splitlines()]
def write(f,items):
    with f.open('x',encoding='utf-8',newline='') as dest:
        wr=csv.DictWriter(dest,fieldnames=items[0],lineterminator='\n');wr.writeheader();wr.writerows(items)
def same_fields(plan,actual,fields):
    check(len(actual)==len(plan)and all(a[k]==b[k]for a,b in zip(plan,actual)for k in fields),'plan ou ordre modifié')
def run(d,out):
    base=d/'v2.2/trg-kind-20261228t1329z-3b4e2d1';p=load(base/'protocol.yaml')
    e=d/'export';s=d/'synthese';checks=d/'checks'
    coverage=csvrows(e/'coverage.csv');histo=csvrows(base/'coverage.csv')
    same_fields(histo,coverage,'position lane_position lane trial exp block profile size workers pair strategy arm placement'.split())
    supp=csvrows(e/'supplementary.csv')
    same_fields(csvrows(base/'supplementary.csv'),supp,'position id experiment linked linked_attempt reason'.split())
    check([x['trial']for x in histo if x['outcome']=='unrun']==[x['id']for x in p['main']+p['p2']],'file gelée')
    check([x['id']for x in supp]==[x['id']for x in p['supplementary']],'ordre des contrôles')
    # Les artefacts de P2 sont confrontés à la base de preuve, par étape et occurrence.
    plan=lines(e/'p2/plan.jsonl')
    check(len(plan)==len(p['p2'])==40 and all(x=={k:y[k] for k in ('experiment','trial','block','arm','placement')}for x,y in zip(plan,p['p2'])),'contrat de plan P2')
    new=csvrows(e/'new-attempts.csv');main=csvrows(e/'attempts.csv')
    same_fields([x for x in new if x['stage']=='main'],main[190:],new[0].keys())
    known={'ok','failed','censored'}
    terms=[x for x in new if x['status'] in known]
    reg={x['attempt']:x for x in main}
    check(len(reg)==len(main),'tentative principale dupliquée')
    n=collections.Counter(a['trial']for a in main)
    for x in coverage:
        check(n[x['trial']]==int(x['attempts']),'nombre de tentatives')
        if x['outcome']=='unrun':
            check(not x['attempt'],'essai sans issue')
            continue
        row=reg[x['attempt']]
        check(row['trial']==x['trial'] and row['status']==x['outcome'] and row['stage']=='main' and row['exp']==x['exp'] and row['version']==x['version'] and row['verified_in_complete']=='True','verdict principal')
        check(row['first_outcome']==x['first'] and x['receipt_sha256']==row['receipt_sha256'] and x['raw_sha256']==(row['raw_manifest_sha256'] or row['raw_sha256']),'preuve ou issue initiale')
    report=load(checks/'complete.json');status=load(e/'status.json')
    check(collections.Counter(x['stage'] for x in terms)==status['closed_per_stage'],'répartition de la reprise')
    check(len(terms)==status['additional']+status['controls_executed']+sum(x['stage']in ('pilot','calibration')for x in terms),'total des preuves')
    check((checks/'review.log').read_text().split()[0]==str(len(terms)),'rejeu privé')
    qual=csvrows(e/'qualifications.csv')
    keys=lambda x:('pilot' if x['stage']=='ramp'else x['stage'],x['trial'])
    check(len(set(map(keys,qual)))==16,'identités de qualification')
    corr={keys(x):x for x in qual}
    check({keys(x)for x in terms if x['stage']in ('pilot','calibration')}=={keys(x)for x in qual if x['status']in known},'qualifications et preuves')
    check({q['filter_key'] for q in qual if q['lane']=='kindnet'and q['status']not in known}==set(report['qualifications_missing'])-{'p2-attributed-pilots'},'pilotes kindnet')
    for num in (1,4):
        check(corr['pilot',p['p2'][num-1]['id']]['lane']=='p2','pilote P2')
    public=load(s/'p2/summary.json')
    priv=load(checks/'progress-private.json')
    check(public['available']==priv['available']==('p2-attributed-pilots' not in report['qualifications_missing']),'qualification P2')
    for k in ('pilot','main'):
        check(public[k]=={f:v for f,v in priv[k].items() if f!='cells'},'progrès P2 '+k)
    check([p['p2'][t-1]['id']for t in public['main']['remaining']]==[t['trial']for t in coverage if t['lane']=='p2' and t['outcome']=='unrun'],'manquants P2')
    pp=csvrows(s/'p2/attempts.csv')
    rr=[x for x in new if x['lane']=='p2']
    check(len(pp)==len(rr)==public['private_matches'],'raccordement P2')
    bridge=[]
    for a,b in zip(pp,rr,strict=True):
        t=p['p2'][int(a['trial'])-1]
        check(a['stage']==b['stage']and b['trial']==t['id']and a['arm']==t['arm']and a['placement']==t['placement']and a['status']==b['status']and a['private_match']=='True','verdict P2')
        check(b['clean']=='True'and int(b['evidence_files'])>0,'preuves P2')
        bridge.append(dict(alias=a['id'],attempt=b['attempt'],stage=b['stage'],trial=b['trial'],retry_of=b['retry_of'],verdict=a['status'],manifest=b['raw_manifest_sha256']))
    first=load(checks/'signatures-p2.json')
    check(first['attempt']==rr[0]['attempt'] and first['clock_span_ns']==int(pp[0]['clock_span_ns']) and first['verified_gets']==int(pp[0]['source_reads']) and first['emission_verified'] is True and first['rejected_by_clocks'] is True and first['triggered'] is False,'pilote initial')
    cap=load(e/'prequalification/recu.json')
    check(cap['launcher_sha256']==digest(d/'analyse/requalifier-p2.sh')and cap['protocol']==digest(base/'protocol.yaml') and cap['journal_before']==load(checks/'origine.json')['reference_journal'],'préqualification indépendante')
    for what in ('avant','apres'):
        rec=load(checks/('cible-'+what+'.json'))
        check(rec['terminal']==len(terms)and rec['pending']==0 and rec['journal']==status['journal']==first['journal']==cap['journal_after'] and rec['journal_unchanged']is True,'journal ou tentative ouverte')
        check(all(rec[k]is True for k in ('docker_ids_verified','agent_uids_match','namespace_uids_match','versions_verified')) and len(rec['agents'])==3,'propriété')
        for k,name,count,field in [('kindnet','closure-kindnet.json','backup_files','backup_manifest_sha256'),('pilot','point-reprise.json','verified_files','manifest')]:
            src=load(checks/name);v=rec['backups'][k]
            check(v['files']==src[count]and v['verified']is True and v['manifest']==src[field],'identité sauvegarde')
    profiles=csvrows(s/'p14/profils.csv')
    chosen=[x for x in profiles if x['stratum'] in ('ref_short','main_short','ref_long','main_long')]
    matched=[]
    for x in chosen:
        hist=x['stratum'].startswith('ref_')
        series='p1' if x['stratum'].endswith('_long') else 'p4'
        v=[t for t in coverage if t['exp']==series and t['version'].startswith('1.')==hist and x['profile']in ('all',t['profile'])]
        check(len(v)==int(x['n'])and sum(i['outcome']=='failed'for i in v)==int(x['failed']),'sous-groupe P1/P4')
        matched.append({k:x[k]for k in ('stratum','profile','n','failed','censored','covered','global_confirmed')})
    q=[x for x in chosen if x['profile']=='all']
    p1=sum(int(x['covered'])for x in q if x['stratum'].endswith('_long'))
    p4=sum(int(x['global_confirmed'])for x in q if x['stratum'].endswith('_short'))
    waves=csvrows(s/'p3/rq5-waves.csv')
    starts=sum(x['first']=='True'and x['status']in known for x in waves)
    budgets=[int(x['budget_cpm']) for x in csvrows(s/'p5/rq4-costs.csv')if x['stratum']=='cumulative'and x['window']=='nominal'and x['strict_nominal_pass']=='True']
    check((p1,p4,starts,budgets)==(9,78,156,[180]),'mesures distinctes de la correction')
    by=[]
    for exp in ['p1','p2','p3','p4','p5']:
        orig=[x for x in histo if x['exp']==exp]
        obs=[x for x in coverage if x['exp']==exp]
        by.append(dict(series=exp,plan=len(obs),december=sum(x['outcome']in known for x in orig),covered=sum(x['outcome']in known for x in obs),failed=sum(x['outcome']=='failed' for x in obs),invalid_attempts=sum(x['exp']==exp and x['status']=='invalid' for x in main),missing=sum(x['outcome']=='unrun'for x in obs)))
    out.mkdir()
    write(out/'profils.csv',matched)
    write(out/'p2-liaisons.csv',bridge)
    write(out/'series.csv',by)
    with (out/'controle.json').open('x')as f:
        json.dump(dict(plan=len(coverage),observed=report['covered'],attempts=collections.Counter(x['status']for x in main),supplementary=collections.Counter(x['status']for x in supp),qualifications=collections.Counter(x['status']for x in qual),long_strict=p1,global_linux=p4,waves_first=starts,comparable_budgets=budgets),f,indent=2,sort_keys=True)
if __name__=='__main__':run(*map(Path,sys.argv[1:]))
