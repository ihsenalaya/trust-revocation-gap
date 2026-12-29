#!/usr/bin/env python3
"""Vérification du lot public. 0 complet, 2 partiel, 3 incohérent. Aucun accès au réseau."""
from pathlib import Path
import json,csv,hashlib,sys,subprocess,tempfile,collections,os,re,importlib.util
D=Path(__file__).resolve().parent
CAMPAIGN='trg-kind-20261228t1329z-3b4e2d1'
P=D/'v2.2'/CAMPAIGN
N=D/'v2.3'/CAMPAIGN
def check(b,why):
    if not b:raise ValueError(why)
def sha(f):
    with f.open('rb') as r:return hashlib.file_digest(r,'sha256').hexdigest()
def load(f):return json.loads(f.read_bytes())
def rows(f):
    with f.open(newline='',encoding='utf-8')as r:return list(csv.DictReader(r))
def manifest(d):
    return {f.relative_to(d).as_posix():sha(f)for f in sorted(d.rglob('*')) if f.is_file()}
def compare_replay(unit,d):
    reference=D/'synthese'/unit
    check(d.is_dir() and reference.is_dir(),'sortie manquante '+unit)
    if unit=='docker':
        check((d/'DIAGNOSTIC.md').is_file(),'diagnostic Docker absent')
    files=manifest(d)
    check(files and files==manifest(reference),'reproduction divergente '+unit)
    print(unit,len(files),'fichiers régénérés à l’identique',flush=True)

def independent():
    import statistics,datetime,itertools
    hist=load(D/'historique/historical.json')
    src=D/'reference/history'
    def utc(t):
        result=datetime.datetime.fromisoformat(t)
        return result if result.tzinfo else result.replace(tzinfo=datetime.timezone.utc)
    def compare(field,seq):
        check((len(seq),statistics.median(seq),sum(x<0 for x in seq))==tuple(hist[field][k]for k in ('n','median','negative')),'historique '+field)
    sign=rows(src/'rekor.csv')
    check(len(sign)==1000 and len({r['index']for r in sign})==hist['rekor_indices'],'index Rekor')
    compare('rekor_s',[int(r['integrated_time'])-utc(r['cert_not_before']).timestamp()for r in sign if r['cert_not_before']])
    stamps=rows(src/'timestamps.csv')
    check(len(stamps)==len({r['cve']for r in stamps})==300,'population CVE')
    for k in ('osv','nvd','ghsa'):
        check(collections.Counter(r[k+'_state']for r in stamps)==hist['source_status'][k],'sources '+k)
    for k,query,keep in [('nvd','nvd_minus_osv_s',None),('ghsa','ghsa_minus_osv_s',None),('ghsa','ghsa_no_may_s',False),('ghsa','ghsa_may_only_s',True)]:
        compare(query,[(utc(r[k])-utc(r['osv'])).total_seconds()for r in stamps if r['osv'] and r[k] and (keep is None or r[k].startswith('2022-05')==keep)])
    m=rows(src/'manifest.csv')
    check(len(m)==63 and all(i['expected']==i['actual'] for i in m),'comparaison historique')
    seq=collections.defaultdict(list)
    for t in rows(D/'export/coverage.csv'):
        if t['exp']=='p4':seq[t['block']].append(t['profile'])
    check(collections.Counter(tuple(v) for v in seq.values())=={x:5 for x in itertools.permutations(('default','grace0','sigterm'))},'ordres P4')
    rel=rows(D/'checks/horloges-relatives.csv')
    for r in rows(D/'checks/horloges.csv'):
        v=[s for s in rel if s['receipt']==r['receipt']]
        check(len(v)==int(r['resolution_samples']) and max(int(s['offset_max_ns'])for s in v)-min(int(s['offset_min_ns'])for s in v)==int(r['variation_ns']),'continuité des horloges')
    print('Historique, ordres des triplets et amplitudes des horloges vérifiés.',flush=True)
def run():
    expected={}
    for line in (D/'SHA256SUMS').read_text('ascii').splitlines():
        h,n=line.split('  ',1)
        p=D/n
        check(n not in expected and p.resolve()==p and D in p.parents and p.is_file(),'chemin ou doublon '+n)
        expected[n]=h
    got=manifest(D);got.pop('SHA256SUMS')
    check(expected==got,'contenu modifié ou incomplet')
    independent()
    spec=importlib.util.spec_from_file_location('public_concordance',D/'analyse/concordance.py')
    concordance=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(concordance)
    protocol,h,prefix=concordance.provenance(D)
    for root,doc in ((P,load(P/'protocol.yaml')),(N,protocol)):
        for f,hashes in [('',doc['support']),('continuation',doc['inputs'])]:
            for n,d in hashes.items():
                item=root/f/n
                check(item.resolve()==item and root in item.parents,'chemin d’entrée non local')
                if item.exists():check(sha(item)==d,'entrée épinglée '+n)
    report=load(D/'checks/complete.json')
    status=load(D/'export/status.json')
    env={**os.environ,'PYTHONUTF8':'1','PYTHONDONTWRITEBYTECODE':'1'}
    for lane in ['kindnet','p2','all']:
        proc=subprocess.run([sys.executable,'-I','-B','-c','import sys,runpy;sys.path.insert(0,sys.argv[1]);sys.argv=sys.argv[2:];runpy.run_path(sys.argv[0],run_name="__main__")',str(N/'tools'),str(N/'tools/filter_23.py'),lane,'--protocol',str(N/'protocol.yaml'),'--report',str(D/'checks/complete.json')],env=env,capture_output=True)
        check(proc.returncode in (0,2),'filtre '+lane)
        check(proc.returncode==load(D/'checks/filtres.json')[lane],'code du filtre '+lane)
        out=json.loads(proc.stdout)
        check(out==load(D/'checks'/(lane+'.json')) and out['couverture_voie_suffisante']==(proc.returncode==0),'filtre archivé '+lane)
        if lane=='all':check((proc.returncode==0)==report['complete'],'couverture')
    new=rows(D/'export/new-attempts.csv');c=rows(D/'export/coverage.csv');supp=rows(D/'export/supplementary.csv')
    trials=rows(D/'export/attempts.csv')
    baseline=rows(P/'attempts.csv')
    def key(r):return r['stage'],r['trial']
    check(len(c)==420 and len(supp)==39 and len(baseline)==190,'effectifs')
    check(len(set(i['trial'] for i in c))==420 and len(set(i['id']for i in supp))==39,'unités dupliquées')
    for a,b in zip(baseline,trials):
        check(all(b[k]==v for k,v in a.items()),'tentative historique transformée')
    check([x['attempt'] for x in new if x['stage']=='main']==[x['attempt'] for x in trials[190:]],'tentatives cumulées')
    q=rows(D/'export/qualifications.csv')
    concordance.generations(h,prefix,new,trials,c,supp,q)
    proofrows=rows(D/'export/proofs.csv')
    proofs=collections.defaultdict(dict)
    for p in proofrows:
        a=p['attempt'];path=p['proof']
        check(a in path and path not in proofs[a] and int(p['bytes'])>=0 and re.fullmatch('[a-f0-9]{64}',p['sha256']),'identité de preuve')
        proofs[a][path]=p['sha256']
    seen=set();latest={};completed={};valid={'ok','failed','censored'}
    for r in baseline+new:
        a=r['attempt'];k=key(r)
        check(a not in seen and k not in completed and r['retry_of']==latest.get(k,''),'reprise ou tentative dupliquée '+a)
        seen.add(a);latest[k]=a
        if r['status']in valid:completed[k]=r
        else:check(r['status']in ('invalid','pending'),'statut')
        if a in {t['attempt'] for t in baseline}:continue
        check(r['lane']==('p2' if r['exp']=='p2' else 'kindnet'),'voie de la tentative')
        check(int(r['evidence_files'])==len(proofs[a]),'nombre de preuves')
        part={p:q for p,q in proofs[a].items()if not p.startswith('logs/')}
        if part:
            raw=hashlib.sha256(''.join(part[p]+'  '+p+'\n' for p in sorted(part)).encode()).hexdigest()
            check(raw==r['raw_manifest_sha256'],'empreinte des preuves '+a)
        if r['status']in valid:
            check(r['verified_in_complete']=='True' and r['clean']=='True' and r['replayed_in_lane']=='True','rejeu manquant')
            check(proofs[a]['logs/'+a+'-result.jsonl']==r['receipt_sha256'] and part,'reçu absent')
    check(set(proofs)<=seen,'preuve non reliée')
    # Même réalisation pour chaque stage. Aucun essai principal ne remplace un pilote.
    for path in ('protected-before.json','protected-after.json'):
        result=load(D/'checks'/path)
        check(result['git_matches'] is True and not result['unavailable'] and not result['changed'] and
              sum(result['ok'].values())==result['total'],'fichiers protégés '+path)
    check(load(D/'checks/protected-before.json')['ok']==load(D/'checks/protected-after.json')['ok'],'périmètre des mesures')
    diff=load(D/'checks/diff-protege.json')
    check(diff['commit']=='796b068f7323cc06455b6a17346aa0790b81ef3a' and diff['branch']=='main' and all(diff[k]==0 for k in ('diff_exit','diff_lines','cached_exit','cached_lines','status_lines')),'périmètre du diff')
    base=load(D/'checks/base-e6fff33.json')
    check(base['commit']=='e6fff331e238b0c1fc5d060a539e6ed4ebcf5424' and
          base['archive']=='7564c994a3ee4de2c326f2547d165190946bad6fabf69578ad65ced79a168d1c' and
          base['manifest_entries']==376 and base['verify_rc']==2,'référence e6fff33')
    base=load(D/'checks/base-3989f96.json')
    check(base['commit']=='3989f96f3d2b30f2c4966cdd38c3dfc43410580f' and
          base['archive']=='02cb575b5d0b8a7b2b849edf06e71028e69fa4fba2533c182f4a56739fd6a297' and
          base['manifest']=='789167a5cf75125df85637441b6d77af406932ef32f472de5aa40b2c4c128749' and
          base['git_files']==423 and base['manifest_entries']==420 and base['verify_rc']==2 and
          base['reference_journal']==protocol['parent_journal_sha256'],'référence 3989f96')
    previous=load(D/'checks/base-2f23927.json')
    check(previous['commit']=='2f239276748d923e57ef755fed6516fc9de9fd42'
          and previous['manifest']=='ec3cbc68deea04016d8d61ec3d02602da5657535df4e64320fce57fd2fcf6604'
          and previous['archive']=='83ef54ae1c08a35bbe1da3045d651e1b61c11f739ecb5ae38682a8bf6830b0a5'
          and previous['reference_journal']==protocol['parent_journal_sha256']
          and previous['manifest_entries']==548 and previous['verify_rc']==2,'référence 2f23927')
    dossier=D/'checks'
    j=load(dossier/'journal.json')
    snap=load(dossier/'point-d6.json')
    end=load(dossier/'sortie-s02.json')
    sessions=rows(D/'synthese/prequalification/sessions.csv')
    last=sessions[-1]
    check(last['id']==end['session']==j['sessions'][-1]['id'] and last['entered_collect']=='True'
          and last['passed']=='True' and int(last['shell_exit'])==end['exit_code']
          and end['private_filters']==load(dossier/'filtres.json')
          and end['locked_rc']==end['private_filters']['all']
          and end['start']<last['start']<last['end']<end['end'],'horaires et codes de commande')
    check(end['prefix_sha256']==j['reference_sha256']==previous['reference_journal']
          and end['final_sha256']==j['final_sha256']==snap['journal']
          and end['final_lines']-end['prefix_lines']==len(end['events'])
          and end['events']==['start','owned','end','clean','replayed'],'enchaînement s02')
    ls=rows(D/'synthese/concordance/p2-liaisons.csv')
    linked=[x for x in ls if x['session']==end['session']]
    [pilot]=linked
    check((pilot['attempt'],pilot['retry_of'],pilot['verdict'])==
          (end['attempt'],end['retry_of'],end['status']) and pilot['stage']=='pilot'
          and pilot['trial']=='p2-plan-01' and pilot['alias']==j['sessions'][-1]['attempts'][0]['alias']
          and (end['exit_code'],end['stage'],end['reason'])==(1,'prerequisites','ValueError: unsuccessful P2 pilot'),
          'motif de sortie s02')
    check(snap['verified'] is True and snap['closed'] is False and snap['verified_files']>0
          and snap['bytes']>0 and re.fullmatch('[a-f0-9]{64}',snap['manifest'])
          and snap['protocol']==sha(N/'protocol.yaml') and snap['pending']==0,'sauvegarde partielle')
    for file,state,order in [('cible-reprise','prefix_sha256',-1),('cible-prequalification-d6','prefix_sha256',-1),
                             ('cible-apres','final_sha256',0)]:
        obj=load(dossier/(file+'.json'))
        check(obj['journal']==end[state] and obj['journal_unchanged'] is True
              and obj['protocol']==snap['protocol'] and obj['versions_verified'] is True
              and obj['docker_ids_verified'] is True and obj['namespace_uids_match'] is True
              and obj['agent_uids_match'] is True and obj['terminal']==snap['terminal']+order
              and obj['pending']==0 and obj['nodes']==len(obj['agents'])==3
              and all(t['status']=='ok' for t in obj['agents'])
              and (obj['end']<end['start'] if order else obj['utc']>end['end']),'cible '+file)
    identity=load(dossier/'identite-d6.json')
    check(identity['protocol']==snap['protocol'] and identity['journal']==end['prefix_sha256']
          and identity['original_uid'] and identity['config_match'] and identity['ok']
          and identity['engine']==protocol['amendment']['environment']['engine']
          and len(identity['verified'])==3 and sum(n['new_address']for n in identity['verified'])==identity['node_ips_changed']
          and all(n[k] is True for n in identity['verified'] for k in
            ('id','image','volumes','ports','cri_same','kube_address','cilium_address','agent_address','agent_uid','agent_ready')),
          'identités Docker et Kubernetes')
    domain=load(dossier/'domaine-d6.json')
    check(domain['engine']==identity['engine'] and len(domain['nodes'])==3 and
          all(n['kernel']==domain['launcher'] and n['same_boot'] and n['clock']==last['source'] and
              n['offsets']==[['monotonic','0','0'],['boottime','0','0']] for n in domain['nodes']),'domaine temporel')
    print('Reçus D6, session, motif d’arrêt et sauvegarde partielle vérifiés.',flush=True)
    mapping=load(D/'checks/correction-p14.json')
    for f,expected_hash in {**mapping['outputs'],**mapping['identical_files']}.items():
        check(sha(D/'synthese/p14'/f)==expected_hash,'contrôle de correction P1/P4 '+f)
    check(mapping['input_hashes']=={name:sha(D/'export'/name)for name in ('attempts.csv','coverage.csv')},'jointure P1/P4')
    check(report['pending']==[],'tentative ouverte')
    check(len(q)==len(set(t['trial'] for t in q))==16,'qualifications')
    for t in q:
        k=('pilot' if t['stage']=='ramp' else t['stage'],t['trial'])
        check(t['status']==completed.get(k,{}).get('status','unrun'),'qualification '+t['trial'])
        if k in completed:
            check(t['protocol']==completed[k]['protocol'] and t['exp']==completed[k]['exp'],'filiation de qualification')
    check(len(trials)==190+sum(x['stage']=='main' for x in new),'taille du registre')
    check(set(report['pending'])=={r['attempt'] for r in new if r['status']=='pending'},'tentatives ouvertes')
    check(status['attempts']==len(new) and status['invalid']==sum(x['status']=='invalid' for x in new),'statut incident')
    check(len(proofs)==len(new) or all(r['status'] in ('invalid','pending') for r in new if r['attempt'] not in proofs),'preuves par tentative')
    
    for t in c:
        k=('main',t['trial'])
        if k not in completed:check(t['outcome']=='unrun','unité sans reçu')
        else:
            r=completed[k]
            check(t['attempt']==r['attempt'] and t['outcome']==r['status'] and t['exp']==r['exp'] and t['protocol']==r['protocol'],'couverture cellule '+t['trial'])
    for t in supp:
        check(completed['main',t['linked']]['attempt']==t['linked_attempt'],'lien historique')
        check(t['status']==completed.get(('supplementary',t['id']),{}).get('status','unrun'),'état du contrôle')
    check({t['trial']for t in c if t['outcome']=='unrun'}==set(report['missing']),'lacunes')
    check([t for t in c if t['outcome']=='unrun']==rows(D/'export/missing.csv'),'file restante')
    check({t['id']for t in supp if t['status']=='unrun'}==set(report['controls_missing']),'contrôles manquants')
    check(collections.Counter(t['exp']for t in c if t['outcome']!='unrun')=={k:v for k,v in report['by_experiment'].items() if v},'effectifs par série')
    print(len(expected),'empreintes conformes,',report['covered'],'/ 420 et',report['controls_executed'],'/ 39. Trois filtres vérifiés.',flush=True)
    with tempfile.TemporaryDirectory()as tmp:
        for unit,script,src in [('diagnostic','diagnostic.py','export/diagnostic'),
                                ('docker','docker.py','export/docker'),
                                ('p2','p2/replay.py','export/p2'),
                                ('p2-attribution','p2/diagnostic_attribution.py','export/p2'),
                                ('prequalification','qualification.py','export/prequalification'),
                                ('concordance','concordance.py','.')]:
            d=Path(tmp)/unit
            proc=subprocess.run([sys.executable,'-I','-B',str(D/'analyse'/script),str(D/src),str(d)],env=env,capture_output=True)
            check(proc.returncode==0,'preuve ou identité incohérente '+unit)
            compare_replay(unit,d)
        for unit in ('p14','p3','p5'):
            d=Path(tmp)/unit
            proc=subprocess.run([sys.executable,'-I','-B',str(D/'analyse'/unit/'synthese.py'),str(D/'historique'),str(D/'export'/unit),str(d)],env=env,capture_output=True)
            check(proc.returncode==0,'calcul '+unit+' interrompu')
            compare_replay(unit,d)
        for name,script,inputs in [
            ('p14-put','p14/controle_put.py',['export/p14','export/status-transitions.csv','synthese/p14']),
            ('p3-adjacent','p3/adjacent.py',['synthese/p3']),
            ('p3-temps','p3/windows.py',['replay','historique','synthese/p3-temps/reprise.csv']),
            ('p5-put','p5/put.py',['replay','synthese/p5-put/rq4-put-events.csv'])]:
            d=Path(tmp)/name
            cmd=[sys.executable,'-I','-B',str(D/'analyse'/script)]+[i if i=='replay' else str(D/i)for i in inputs]+[str(d)]
            proc=subprocess.run(cmd,env=env,capture_output=True)
            check(proc.returncode==0 and manifest(d)==manifest(D/'synthese'/name),'reproduction divergente '+name)
            print(name,len(manifest(d)),'fichiers régénérés à l’identique',flush=True)
        img=Path(tmp)/'figures'
        proc=subprocess.run([sys.executable,'-I','-B',str(D/'analyse/figures22.py'),str(D/'synthese'),str(img)],env=env,capture_output=True)
        check(proc.returncode==0 and manifest(img)==manifest(D/'figures'),'reproduction des figures')
        print(len(manifest(img)),'figures régénérées à l’identique',flush=True)
        docs=Path(tmp)/'rapport'
        proc=subprocess.run([sys.executable,'-I','-B',str(D/'analyse/rapport.py'),str(D),str(docs)],env=env,capture_output=True)
        check(proc.returncode==0 and manifest(docs)=={name:sha(D/name)for name in ['STATUS.md','RAPPORT_TRG_KIND_FR.md']},'rapport ou état divergent')
        print('Rapport français et état régénérés à l’identique.',flush=True)
    if not report['complete']:
        check(not (D/'checks/closure-p2.json').exists(),'fermeture sur plan incomplet')
    if report['complete']:
        check(len(c)==420 and len(supp)==39 and len(q)==16 and not report['pending'] and not report['pairs_incomplete'],'fermeture impossible')
        check(all(t['status'] in valid for t in supp+q) and all(t['outcome'] in valid for t in c),'verdict absent')
        check(load(D/'synthese/p2/summary.json')['available'] is True,'pilotes réseau non qualifiés')
        if not (D/'checks/closure-p2.json').exists():
            print('Acquisition complète. Reçu de fermeture P2 encore absent.')
            return 2
        for lane in ('kindnet','p2'):
            record=load(D/'checks'/('closure-'+lane+'.json'))
            check(record['backup_verified'] is True and record['kind_removed'] is True and record['volumes_remaining']==[] and record['campaign_namespaces']==0 and record['credential_file_remaining'] is False and record['control_uid_match'] is True and record['remaining_assessments']==0 and record['backup_files']>0 and re.fullmatch('[a-f0-9]{64}',record['backup_manifest_sha256']),'fermeture '+lane)
        return 0
    return 2
if __name__=='__main__':
    try:rc=run()
    except Exception as e:
        print('Contrôle impossible',repr(e),file=sys.stderr)
        rc=3
    sys.exit(rc)
