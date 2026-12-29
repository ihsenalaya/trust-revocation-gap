"""Independent per-contract checks for this release. No live access."""
import csv,hashlib,json,re,datetime
from pathlib import Path
import cycle
C='trg-kind-20261228t1329z-3b4e2d1'
J24='be621b10357f3901bd963425cfa86f8230da7503e2187687dcc33fb257211226'
SHA24='2fd05c481bd178bfac200991c5d4d2dbd5d70f70d259ca8aeefeea6895600f87'
PINS={'instrument':'279281fa920adcaa617df0f463047829d4be55bccfcf702e34126ff5da2062c0',
      'acquisition':'a64ff735b0e19d05f5fb336a542ac5acad5503c2163419f211b333e0ff6fab01'}
TERMINAL=('ok','failed','censored')
def expect(x,why):
    if not x:raise ValueError(why)
def parse(data):
    def pairs(xs):
        expect(len(dict(xs))==len(xs),'champ dupliqué')
        return dict(xs)
    return json.loads(data,object_pairs_hook=pairs)
def read(f):return parse(f.read_bytes())
def sha(f):
    with f.open('rb') as h:return hashlib.file_digest(h,'sha256').hexdigest()
def rows(f):
    with f.open(encoding='utf-8',newline='')as h:return list(csv.DictReader(h))
def valid(x):return isinstance(x,str) and bool(re.fullmatch('[a-f0-9]{64}',x))
def utc(x):return datetime.datetime.fromisoformat(x.replace('Z','+00:00')).timestamp()
def clock(s):
    seq=s['readings']
    expect(len(seq)==481 and s['clock']=='tsc' and s['stable'] is True and valid(s['private_sha256']),'synchronisation')
    prev=None
    for i,(u,l,h) in enumerate(seq):
        expect(all(type(v)is int for v in (u,l,h)) and l<=h,'borne UTC')
        a,b=u-h,u-l
        if prev is None:origin=a+b
        expect((prev is None or prev<a) and abs(a+b-origin-i*500000000)<250000000,'cadence')
        prev=b
    value=max(x[2]for x in seq)-min(x[1] for x in seq)
    expect(s['span_ns']==value and s['cadence'] is True and s['accepted'] is (value<=5000000),'seuil')
    expect(s['start']*10**9<=seq[0][0]<seq[-1][0]<=(s['end']+1)*10**9,'date')
    return value
def provenance(root,old,phase):
    import difflib
    d=root/'phase'/phase;previous=old/'phase/acquisition'
    p=read(d/'protocol.yaml');prior=read(previous/'protocol.yaml')
    pin=PINS[phase]
    expect(sha(d/'protocol.yaml')==pin==(d/'pin.sha256').read_text().strip(),'protocole')
    expect(sha(previous/'protocol.yaml')==SHA24==p['previous_protocol_sha256'] and
           p['parent_journal_sha256']==J24==read(old/'export/acquisition/journal.json')['digest']
           and p['parent_journal_bytes']==897866,'ascendance')
    a=p['amendment']
    expect(p['campaign']==C and p['seed']==20261227 and p['version']=='2.5-kind' and
        a==read(d/'plans/amendment-2.5.json') and a['phase']==phase and
        a['parent_commit']=='72a48682d18a8c56e6f6bb75b0a68f5eb91cd4c5' and
        a['previous_sha256']==SHA24 and a['journal_sha256']==J24,'phase')
    for k in ('environment','clock','binding','policy','bracket','network','classes','refusals','limits','resume'):
        expect(a[k]==prior['amendment'][k],'contrat '+k)
    for k,v in prior.items():
        if k not in ('inputs','support','version','amendment','frozen_utc','parent_journal_sha256','parent_journal_bytes','previous_protocol_sha256'):
            expect(p[k]==v,'plan '+k)
    changed=['src/lab.py','src/p2_replay.py','src/p2_live.py','src/watch25.py','src/gate24.py']
    expect(a['changed']==changed,'diff attendu')
    for group,folder in [('inputs','continuation'),('support','')]:
        expect(prior[group].keys()<=p[group].keys(),'entrée perdue')
        allow=changed if group=='inputs'else ['tools/session25.sh','tools/preclose24.py','plans/qualified-instrument.json','plans/protocol-2.4.yaml','plans/amendment-2.5.json']
        for k,h in p[group].items():
            f=d/folder/k
            if k not in allow:expect(prior[group][k]==h,'hors périmètre')
            if f.exists():expect(sha(f)==h,'entrée '+k)
            elif k=='plans/protocol-2.4.yaml':expect(h==SHA24,'parent')
            else:
                expect(prior[group][k]==h,'entrée non reproductible')
                oldf=previous/folder/k
                if oldf.is_file():expect(sha(oldf)==h,'entrée protégée')
    delta=[]
    for rel in ['continuation/'+k for k in changed]+['tools/session25.sh','tools/preclose24.py']:
        prev=previous/rel;f=d/rel
        delta.extend(difflib.unified_diff(prev.read_text().splitlines(True) if prev.exists()else [],
             f.read_text().splitlines(True),fromfile='2.4/'+rel,tofile='2.5/'+rel))
        if phase=='acquisition':
            expect(sha(f)==sha(root/'phase/instrument'/rel),'observateur modifié')
    expect(''.join(delta)==(root/'diff'/(phase+'.patch')).read_text(),'diff de phase')
    if phase=='acquisition':
        g=read(d/'plans/qualified-instrument.json')
        ctrl=root/'export/instrument'
        expect(sha(d/'plans/qualified-instrument.json')==a['instrumental_gate'] and
               g['instrument']==PINS['instrument'] and g['verdicts']==5 and g['qualified'] and
               sha(ctrl/'control.json')==g['checks_sha256'] and g['journal']==read(ctrl/'journal.json')['digest']
               and g['observations_sha256']==sha(ctrl/'observations/attempts.jsonl') and
               g['links_sha256']==sha(ctrl/'synthese/links.csv') and g['active_verified'] and
               g['live_receipt']==sha(root/'export/d02/resume.json') and g['prior_diagnostic']==sha(root/'export/d01/resume.json')
               and g['active_verifier']==sha(root/'diagnostic/publier.py') and g['eight_watches']==8
               and g['watch_table']==sha(ctrl/'veilles.csv'),'contrôle préalable')
        expect(read(ctrl/'sessions.json')[-1]['end']<=utc(p['frozen_utc']),'gel avant qualification')
    return p

def verify_phase(d,phase,protocol,out):
    pin=PINS[phase];w=read(d/'journal.json');b=read(d/'backup.json')
    expect(w['protocol']==pin==b['protocol'] and w['prior']==J24 and w['prefix'] and w['verified_locked'] and
           w['prior_bytes']==897866 and w['phase']==phase and w['pending']==0 and
           w['digest']==b['journal'] and valid(w['digest']) and b['verified'] and valid(b['manifest']),'journal et sauvegarde')
    if phase=='acquisition' and any(r['error']=='JSONDecodeError'for r in w['attempts']):
        import incident
        expect(incident.audit(d),'preuve incident')
    sessions=read(d/'sessions.json')
    expect(sessions and sessions[0]['journal']==J24,'avant préqualification')
    for s in sessions:
        expect(s['protocol']==pin and s['start']>utc(protocol['frozen_utc']),'gel')
        clock(s)
    attempts=rows(out/'attempts.csv')
    expect(len(w['attempts'])==len(attempts) and w['lines']==1304+len(attempts)*5,'longueur')
    proofs=set();finished={};prior={};c=[]
    with (d/'observations/attempts.jsonl').open('rb') as raw:
        for i,(row,decl,line) in enumerate(zip(attempts,w['attempts'],raw,strict=True),1):
            a=parse(line);key=(row['stage'],int(row['trial']))
            expect(key not in finished and row['id']==a['id']==decl['id']==f'A{i:06}' and
                    (decl['stage'],decl['trial'])==key and decl['version']=='2.5-kind' and
                    decl['phase']==phase and decl['protocol']==pin and decl['status']==row['status'] and
                    row['private_match']=='True' and decl['clean'] and decl['retry_of']==prior.get(key),'identité ou reprise')
            prior[key]=a['id']
            t=utc(decl['start']);end=utc(decl['end'])
            expect(any(s['accepted'] and s['readings'][-1][0]/1e9<=t<=end<s['end']+1 for s in sessions),'tentative hors admission')
            expect(decl['free_start_mib']>=1200 and valid(decl['attempt_sha256']) and decl['attempt_sha256'] not in proofs,'preuve dupliquée')
            proofs.add(decl['attempt_sha256'])
            terminal=row['status']in TERMINAL
            expect(decl['replayed'] is terminal and decl['tags']==['start','owned','end','clean','replayed' if terminal else 'incident'],'séquence')
            paths=set()
            for f in decl['proofs']:
                name=f['path']
                expect('ATTEMPT' in name and name not in paths and valid(f['sha256']) and f['bytes']>=0,'index de preuves')
                paths.add(name)
            if terminal:
                base='pilots/' if key[0]=='pilot' else 'raw/'
                for name in ('p2.json','source/access.jsonl','source/evidence_log.jsonl','client.jsonl','target.jsonl','witness.jsonl','cilium.jsonl','watch-pods.jsonl','watch-ceps.jsonl','watch-policies.jsonl'):
                    expect(base+'ATTEMPT/'+name in paths,'preuve absente '+name)
                expect('logs/ATTEMPT-result.jsonl'in paths and int(row['clock_span_ns'])<=5000000,'statut absent ou horloge')
                finished[key]=row
                c.append(f"{a['id']} {cycle.verify(a)}")
            else:expect(decl.get('error') and row['status']=='invalid','incident')
    expect(c==(d/'cep.txt').read_text().splitlines(),'watch CEP')
    expect(b['terminal']==len(finished) and b['main']==sum(k[0]=='main'for k in finished),'point de sauvegarde')
    if phase=='instrument':
        r=read(d/'control.json');q=read(out/'summary.json')
        expect(q['instrument_passed'] is True and len(finished)==1 and r['journal']==w['digest'] and r['protocol']==pin
               and len(r['checks'])==21 and all(k['pass_check']for k in r['checks']) and r['recovered']==4
               and r['flow_controls']==3 and r['distinct_verdicts']==5,'témoins')
    return proofs

