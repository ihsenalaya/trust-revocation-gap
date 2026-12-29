"""États de publication P2, avec registres de test fictifs et système de fichiers temporaire."""
from collections import Counter
import csv
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

SPEC=importlib.util.spec_from_file_location('rapport',Path(__file__).with_name('rapport.py'))
r=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(r)
ROOT=Path(__file__).resolve().parents[1]

def write(path,content):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(content,encoding='utf-8')

def obj(path,content):
    write(path,json.dumps(content))

def table(path,data,names=None):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('w',encoding='utf-8',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=names or data[0].keys())
        writer.writeheader()
        writer.writerows(data)

def fixture(base,n=0,pilots=0,invalid=False,retry=False,closure=False,refused=False,unexpected=False):
    """Le plan public et les synthèses figées des autres voies sont lus sans modification."""
    d=base/'source'
    for k in ('export/p2/plan.jsonl','synthese/concordance/profils.csv','synthese/p5/rq4-costs.csv',
              'checks/correction-p14.json','checks/closure-kindnet.json'):
        write(d/k,(ROOT/k).read_text(encoding='utf-8'))
    plan=r.lines(d/'export/p2/plan.jsonl')
    public,links,proofs=[],[],[]
    last={}
    def add(stage,i,verdict,partial_restore=False):
        trial=plan[i-1]
        num=len(public)+1
        xid=f'A{num:06}'
        failed=verdict=='invalid'
        control=trial['arm']=='control'
        attribution=not failed and not control and verdict!='censored' and not unexpected
        outcome='' if failed else 'CONTROL_OK' if control else 'POLICY_BLOCK_OBSERVED' if attribution else 'NO_STABLE_LOSS_BY_HORIZON'
        causal='' if failed else 'control' if control else 'confirmed' if attribution else 'indeterminate'
        rec=None if failed or control else {k:dict(probes=list(range(5)),elapsed_ns=[1,2]) for k in r.FLOWS}
        if partial_restore:
            rec['witness']=None
        restored='' if not rec else all(rec.values())
        public.append(dict(id=xid,stage=stage,trial=i,status=verdict,arm=trial['arm'],placement=trial['placement'],
                     private_match=True,clock_valid=not failed,reason='clock_span_exceeded' if failed else '',
                     clock_span_ns=7000000 if failed else 1000,p2=outcome,causal=causal,restored=restored))
        pairs=[dict(event=j,probe=j) for j in range(5)]
        proofs.append(dict(id=xid,stage=stage,trial=i,status=verdict,arm=trial['arm'],placement=trial['placement'],
                   private_match=True,t0=None if failed else [1,2],p2=outcome,causal=causal,
                   window={k:dict(coverage=True) for k in r.FLOWS},attribution=dict(pairs=pairs) if attribution else None,
                   removal_ns=[3,4] if rec else None,recovery=rec,loss_confirmation=bool(attribution)))
        links.append(dict(alias=xid,attempt=f'test-{num}',stage=stage,trial=f'p2-plan-{i:02}',
                          retry_of=last.get((stage,i),''),verdict=verdict))
        last[stage,i]=f'test-{num}'
    if invalid:
        add('pilot',1,'invalid')
    for num in (1,4)[:pilots]:
        add('pilot',num,'ok')
    for i in range(1,n+1):
        if retry and i==1:
            add('main',i,'invalid')
        verdict='failed' if i==2 else 'censored' if i==3 else 'ok'
        add('main',i,verdict,i==2)
    summary=dict(available=pilots==2,private_matches=len(public))
    qualified=[]
    for stage,required in (('pilot',[1,4]),('main',list(range(1,len(plan)+1)))):
        attempts=[x for x in public if x['stage']==stage]
        done={x['trial']:x['status'] for x in attempts if x['status'] in r.VALID}
        summary[stage]=dict(planned=len(required),attempts=len(attempts),completed=len(done),
            counts=Counter(x['status'] for x in attempts),remaining=[i for i in required if i not in done],
            confirmed=sum(x['causal']=='confirmed' for x in attempts),arms=Counter(x['arm'] for x in attempts if x['status'] in r.VALID))
        if stage=='pilot':
            qualified=[dict(lane='p2',trial=f'p2-plan-{i:02}',status=done.get(i,'unrun')) for i in required]
    table(d/'export/qualifications.csv',qualified)
    table(d/'export/coverage.csv',[dict(exp='p2',trial='p2-plan-%02d'%z['trial'],arm=z['arm'],placement=z['placement'],
            outcome=done.get(z['trial'],'unrun')) for z in plan])
    obj(d/'synthese/p2/summary.json',summary)
    table(d/'synthese/p2/attempts.csv',public,public[0].keys() if public else ['id'])
    table(d/'synthese/concordance/p2-liaisons.csv',links,links[0].keys() if links else ['alias'])
    write(d/'synthese/p2/proofs.jsonl',''.join(json.dumps(z)+'\n' for z in proofs))
    controls=r.load(ROOT/'synthese/concordance/controle.json')
    ordinary=[x for x in r.rows(ROOT/'export/attempts.csv') if x['exp']!='p2']
    register=[dict(status=x['status']) for x in ordinary+public if x['stage']=='main']
    table(d/'export/attempts.csv',register)
    series=r.rows(ROOT/'synthese/concordance/series.csv')
    for v in series:
        if v['series']=='p2':
            v.update(covered=n,missing=len(plan)-n,failed=summary['main']['counts']['failed'],
                     invalid_attempts=summary['main']['counts']['invalid'])
    table(d/'synthese/concordance/series.csv',series)
    count=sum(int(x['covered']) for x in series)
    controls.update(observed=count,attempts=Counter(row['status'] for row in register))
    obj(d/'synthese/concordance/controle.json',controls)
    full=n==len(plan)
    obj(d/'checks/complete.json',dict(complete=full,pending=[],denominator=controls['plan'],covered=count,
        missing=summary['main']['remaining'],missing_count=len(plan)-n,qualifications_missing=[] if pilots==2 else ['p2'],
        controls_executed=39,controls_expected=39,by_experiment=dict(p2=n)))
    write(d/'checks/utc','2026-12-29T11:00:00Z')
    obj(d/'checks/filtres.json',dict(all=0 if full else 2,p2=0 if full else 2,kindnet=0))
    obj(d/'export/status.json',dict(journal='f'*64))
    if closure:
        obj(d/'checks/closure-p2.json',dict(lane='p2',kind_removed=True,backup_verified=True,
            credential_file_remaining=False,control_uid_match=True,campaign_namespaces=0,volumes_remaining=[],
            remaining_assessments=0,backup_files=25,backup_manifest_sha256='e'*64,journal='f'*64,
            receipt_sha256='c'*64,verified_utc='2026-12-29T11:00:00Z'))
    if refused or pilots:
        history=r.load(ROOT/'synthese/prequalification/sessions.json')['sessions'][:2]
        receipt=dict(history[1],id='s02',graph='s02/horloge.svg',count=481,
                     start='2026-12-29T10:01:00Z',end='2026-12-29T10:03:00Z',
                     max_offset_span_ns=6000000 if refused else 300,threshold_ns=5000000,
                     passed=not refused,entered_collect=not refused,shell_exit=75 if refused else 0,
                     reason='span_exceeded' if refused else 'accepted')
        records=[*history,receipt]
        obj(d/'synthese/prequalification/sessions.json',dict(sessions=records,new_session_unavailable=None))
        table(d/'synthese/prequalification/sessions.csv',records)
    return d

class Rapport(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)
        self.out=self.base/'rapports'

    def render(self,*args,**kwargs):
        src=fixture(self.base,*args,**kwargs)
        r.generate(src,self.out)
        self.assertEqual({f.name for f in self.out.iterdir()},{'STATUS.md','RAPPORT_TRG_KIND_FR.md'})
        docs=[f.read_text(encoding='utf-8') for f in self.out.iterdir()]
        for text in docs:
            self.assertNotIn(str(self.base),text)
            self.assertNotIn('test-1',text)
            self.assertIn('Un contrôle logiciel réussi ne prouve aucun effet réseau.',text)
            self.assertIn('synthese/diagnostic/DIAGNOSTIC.md',text)
            self.assertIn('synthese/docker/DIAGNOSTIC.md',text)
        return '\n'.join(docs)

    def test_avant_reprise(self):
        msg=self.render()
        self.assertIn('Avant reprise',msg)
        self.assertIn('Aucune quarantaine principale exploitable',msg)
        self.assertIn('380/420',msg)

    def test_refus_sans_creation_de_tentative(self):
        msg=self.render(invalid=True,refused=True)
        self.assertIn('Préqualification refusée',msg)
        self.assertIn('tentatives 1, reprises 0',msg)
        self.assertIn('6,000000',msg)

    def test_premier_pilote_repris(self):
        msg=self.render(pilots=1,invalid=True)
        self.assertIn('Qualification des pilotes en cours',msg)
        self.assertIn('tentatives 2, reprises 1',msg)
        self.assertIn('encore à qualifier — 04',msg)
        self.assertIn('P2 principal 0/40',msg)

    def test_pilotes_ne_remplissent_pas_le_plan(self):
        msg=self.render(pilots=2)
        self.assertIn('Pilotes qualifiés',msg)
        self.assertIn('380/420',msg)
        self.assertIn('Aucune preuve de restauration sur une quarantaine principale',msg)

    def test_partiel_reprise_et_restaurations(self):
        msg=self.render(4,pilots=2,invalid=True,retry=True)
        self.assertIn('Collecte partielle',msg)
        self.assertIn('384/420',msg)
        self.assertIn('P2 principal 4/40',msg)
        self.assertIn('2 blocages attribués',msg)
        self.assertIn('Blocage attribué et restauration vérifiée dans 1/3',msg)
        self.assertIn('Témoins principaux conformes 1/1',msg)
        self.assertIn('sans résultat — 05, 06',msg)

    def test_collecte_complete_pas_de_cloture_implicite(self):
        msg=self.render(40,pilots=2)
        self.assertIn('420/420',msg)
        self.assertIn('Collecte terminée, fermeture non attestée',msg)
        self.assertNotIn('Fermeture vérifiée',msg)
        self.assertIn('29 blocages attribués',msg)
        self.assertIn('28/30',msg)
        self.assertIn('Témoins principaux conformes 10/10',msg)
        self.assertIn('Unités principales sans résultat — aucune',msg)

    def test_fermeture_verifiee(self):
        msg=self.render(40,pilots=2,closure=True)
        self.assertIn('Fermeture vérifiée',msg)
        self.assertIn('25 fichiers sauvegardés',msg)
        self.assertNotIn('La cible reste dédiée et active',msg)

    def test_rejet_fermeture_prematuree(self):
        with self.assertRaisesRegex(ValueError,'fermeture'):
            self.render(4,pilots=2,closure=True)
        self.assertFalse(self.out.exists())

    def test_rejet_autre_journal(self):
        src=fixture(self.base,40,pilots=2,closure=True)
        obj(src/'export/status.json',dict(journal='d'*64))
        with self.assertRaisesRegex(ValueError,'fermeture'):
            r.generate(src,self.out)

    def test_rejet_mesures_sans_qualification(self):
        with self.assertRaisesRegex(ValueError,'qualification'):
            self.render(1,pilots=1)

    def test_rejet_succes_sans_attribution(self):
        with self.assertRaisesRegex(ValueError,'sans preuve'):
            self.render(1,pilots=2,unexpected=True)

    def test_rejet_reprise_non_reliee(self):
        src=fixture(self.base,1,pilots=2,retry=True)
        t=src/'synthese/concordance/p2-liaisons.csv'
        bad=r.rows(t)
        bad[-1]['retry_of']=''
        table(t,bad)
        with self.assertRaisesRegex(ValueError,'Filiation'):
            r.generate(src,self.out)

    def test_rejet_quatre_succes_sur_un_flux(self):
        src=fixture(self.base,1,pilots=2)
        f=src/'synthese/p2/proofs.jsonl'
        seq=r.lines(f)
        seq[-1]['recovery']['target']['probes'].pop()
        write(f,''.join(json.dumps(z)+'\n' for z in seq))
        with self.assertRaisesRegex(ValueError,'restauration'):
            r.generate(src,self.out)

    def test_rejet_attribution_hors_fenetre(self):
        src=fixture(self.base,1,pilots=2)
        f=src/'synthese/p2/proofs.jsonl'
        seq=r.lines(f)
        seq[-1]['window']['witness_health']['coverage']=False
        write(f,''.join(json.dumps(z)+'\n' for z in seq))
        with self.assertRaises(ValueError):
            r.generate(src,self.out)

    def test_rejet_verdict_reutilise(self):
        src=fixture(self.base,1,pilots=2)
        f=src/'synthese/p2/proofs.jsonl'
        seq=r.lines(f)
        seq[-1]['attribution']['pairs'][-1]['event']=0
        write(f,''.join(json.dumps(z)+'\n' for z in seq))
        with self.assertRaisesRegex(ValueError,'réutilisés'):
            r.generate(src,self.out)

    def test_rejet_csv_discordant(self):
        src=fixture(self.base,refused=True)
        f=src/'synthese/prequalification/sessions.csv'
        records=r.rows(f)
        records[-1]['entered_collect']='True'
        table(f,records)
        with self.assertRaisesRegex(ValueError,'préqualification'):
            r.generate(src,self.out)

    def test_instantane_et_sessions(self):
        src=fixture(self.base,invalid=True,refused=True)
        pre=src/'synthese/prequalification'
        table(pre/'temporalite.csv',[dict(alias='A000001',status='invalid',clock_span_ns=7000000,
                                          clock_valid=False,session='incident_initial')])
        r.generate(src,self.out)
        text=(self.out/'STATUS.md').read_text(encoding='utf-8')
        self.assertIn('Préqualification refusée',text)
        self.assertIn('s01/horloge.svg',text)
        self.assertIn('s02/horloge.svg',text)
        self.assertIn('2026-12-29 09:21:51',text)
        self.assertIn('105,736007',text)
        self.assertIn('8,576486',text)
        self.assertIn('deux refus sous TRG 2.2',text)
        self.assertIn('Sous TRG 2.3, la dernière session (s02) a dépassé la limite',text)
        self.assertIn('0/1 conformes',text)
        self.assertIn('2026-12-29 08:26:49',text)
        self.assertIn('2026-12-29 10:01:00',text)

    def revise(self,change):
        src=fixture(self.base,invalid=True,refused=True)
        pre=src/'synthese/prequalification'
        doc=r.load(pre/'sessions.json')
        change(doc)
        obj(pre/'sessions.json',doc)
        table(pre/'sessions.csv',doc['sessions'])
        r.generate(src,self.out)
        return [(self.out/name).read_text(encoding='utf-8') for name in ('STATUS.md','RAPPORT_TRG_KIND_FR.md')]

    def test_reprise_sans_nouvelle_prequalification(self):
        def absent(doc):
            doc['sessions'].pop()
            doc['new_session_unavailable']='docker_unavailable'
        for text in self.revise(absent):
            self.assertIn('Reprise non engagée',text)
            self.assertIn('Aucune nouvelle préqualification sous TRG 2.3',text)
            self.assertIn('docker_unavailable',text)
            self.assertIn('105,736007',text)
            self.assertIn('8,576486',text)
            self.assertNotIn('Préqualification refusée',text)
            self.assertNotIn('s02/horloge.svg',text)

    def test_code_75_accepte_et_collecteur_appele(self):
        def accepted(doc):
            doc['sessions'][-1].update(max_offset_span_ns=5_000_000,passed=True,entered_collect=True,
                                       reason='accepted',shell_exit=75)
        for text in self.revise(accepted):
            self.assertIn('Collecteur appelé, pilote à vérifier',text)
            self.assertIn('Le code 75 observé après une acceptation',text)
            self.assertNotIn('Préqualification refusée',text)

    def test_code_75_accepte_sans_collecte(self):
        def accepted(doc):
            doc['sessions'][-1].update(max_offset_span_ns=5_000_000,passed=True,entered_collect=False,
                                       reason='accepted',shell_exit=75)
        for text in self.revise(accepted):
            self.assertIn('Préqualification satisfaite, collecte en attente',text)
            self.assertIn('sans appel au collecteur',text)
            self.assertNotIn('Préqualification refusée',text)

    def test_refus_22_manquant(self):
        with self.assertRaisesRegex(ValueError,'préqualification'):
            self.revise(lambda d:d['sessions'].pop(1))

    def test_rejet_seuil_modifie(self):
        with self.assertRaisesRegex(ValueError,'préqualification'):
            self.revise(lambda d:d['sessions'][-1].update(threshold_ns=5_000_001))

    def test_rejet_session_et_absence(self):
        with self.assertRaisesRegex(ValueError,'préqualification'):
            self.revise(lambda d:d.update(new_session_unavailable='no_test'))

    def test_hors_p2_effectifs_inchanges(self):
        msg=self.render(4,pilots=2)
        for literal in ('28/45','33/45','61/90','2/5','3/5','5/10','4,717 à 4,732 s',
                        '4318 / 4320','6470 / 6458','2 935 confirmations finales','156 premières vagues'):
            self.assertIn(literal,msg)

if __name__=='__main__':
    unittest.main()
