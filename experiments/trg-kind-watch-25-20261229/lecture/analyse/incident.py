"""Projection étroite de la tentative 27 invalide, sans résultat scientifique."""
from pathlib import Path
import hashlib,json
ATTEMPT='3481fb78ee120ff9c49e520fc748135ac6279c959fac04688f7fdff721917470'
PREFIX='77a9c94f7e929480d31e2d7628a308609c210683c1b926ac2ad930f619e3b5ae'
MANIFEST='488925e1700cb453a2bada07ddb58bed210b8c757a1b5e0704635f0b1eff8892'
RECEIPT='38a6a2d9bbdac4c1c673b652d8731ebf8532c880a7f21c52944ab8b62b332568'
SIGNATURE='6ba36a986fe32045e6c941834f81eec8e8e570f59bbce66e6236d8b72b44e728'
def need(v,m):
    if not v:raise ValueError(m)
def sha(b):return hashlib.sha256(b).hexdigest()
def digest(x):return sha(json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode())
def receipt():
    raw=(Path(__file__).resolve().parents[1]/'checks/incident-27.json').read_bytes()
    need(sha(raw)==RECEIPT,'reçu technique')
    r=json.loads(raw)
    need(r['journal']==PREFIX and r['manifest']==MANIFEST and r['attempt_sha256']==ATTEMPT and
         r['verified'] and not r['replayed'] and not r['private_result'] and r['pending']==r['streams_saved']==0 and
         ['p2_live.py','read',160] in r['frames'] and r['error']=='JSONDecodeError','qualification de l’incident')
    return r
def project(proof,start,end,index):
    name=start['attempt'];r=receipt()
    need(sha(name.encode())==ATTEMPT and end['status']=='invalid' and end['error']==r['error'] and
         index==29 and start['stage']=='main'and start['plan']['trial']==27,'autre incident')
    raw=(proof.base/'logs/attempts.jsonl').read_bytes().splitlines(keepends=True)
    need(sha(b''.join(raw[:1449]))==PREFIX and json.loads(raw[1448])['frames']==r['frames'],'préfixe incident')
    base='raw/'+name+'/'
    files={}
    for key,h in proof.index.items():
        if key.startswith((base,'logs/'+name+'-')):
            f=proof.base/key
            need(f.resolve()==f and sha(f.read_bytes())==h,'pièce de l’incident')
            files[key.replace(name,'ATTEMPT')]=h
    need(not any((proof.base/rel).exists() or rel in proof.index for rel in
             [base+x for x in ('client.jsonl','target.jsonl','witness.jsonl','p2.json')]+['logs/'+name+'-result.jsonl']),'preuve à réexaminer')
    ck=proof.read(base+'checkpoints.jsonl')
    need([o['stage']for o in ck]==['initial','trigger','after','withdrawn','stop']==r['stages'],'déroulement')
    origin=ck[1]['t0'][0];withdraw=ck[3]['deletion']
    relative=[v-origin for v in (origin,ck[1]['t0'][1],ck[2]['utc_ns'],withdraw['start_ns'],withdraw['end_ns'],ck[4]['stop_ns'],ck[4]['signal_ns'])]
    made=dict(prefix=PREFIX,receipt=RECEIPT,attempt=ATTEMPT,files=files,
        times_ns=relative,stages=r['stages'],error='JSONDecodeError',saved_probe_logs=0)
    need(made==evidence(),'preuves privées changées')
    return dict(id='A000029',stage='main',trial=27,incident='I27',probes=[],
        private=dict(status='invalid',error_type='JSONDecodeError',replayed=False,p2=None,causal=None))
def evidence():
    receipt()
    x=json.loads((Path(__file__).resolve().parents[1]/'checks/incident-27-index.json').read_bytes())
    need(digest(x)==SIGNATURE and x['attempt']==ATTEMPT and x['prefix']==PREFIX and x['receipt']==RECEIPT,'preuve de l’incident différente')
    return x
def check(a):
    x=evidence()
    need(a['incident']=='I27' and a['probes']==[], 'absence des sondes')
    need(set(a)=={'id','stage','trial','incident','probes','private','phase','version','origin'} and
         (a['id'],a['stage'],a['trial'],a['phase'],a['version'])==('A000029','main',27,'acquisition','2.5-kind')
         and a['origin']['retry_of'] is None and a['private']==dict(status='invalid',error_type='JSONDecodeError',replayed=False,p2=None,causal=None),
         'identité ou statut de l’incident')
    vals=x['times_ns']
    need(vals==sorted(vals)and vals[0]==0 and vals[2]-vals[1]>=60*10**9 and vals[5]-vals[4]>=15*10**9 and
         x['saved_probe_logs']==0 and len([n for n in x['files'] if '/watch-'in n])==8,'chronologie')
    return x
def invalid(a,slot):
    x=check(a)
    need(slot['trial']==27 and slot['placement']=='inter' and slot['arm']=='quarantine','mauvais créneau')
    return dict(id=a['id'],stage='main',trial=27,arm='quarantine',placement='inter',status='invalid',
        p2=None,causal=None,reason='JSONDecodeError · journaux HTTP non enregistrés',incident=a["incident"],
        private_match=True,policy=None,attribution=None,recovery=None)
def audit(d):
    r=receipt()
    w=json.loads((d/'journal.json').read_bytes());sessions=json.loads((d/'sessions.json').read_bytes())
    entries=w['attempts'];first=entries[28]
    need(len(sessions)>=2 and sessions[0]['rc']==1 and sessions[1]['journal']==PREFIX and
         sessions[0]['end']<=sessions[1]['start'] and r['protocol']==w['protocol'],'liaison des sessions')
    need(first['attempt_sha256']==ATTEMPT and first['status']=='invalid' and first['error']=='JSONDecodeError'and
         first['clean'] and not first['replayed']and first['retry_of'] is None,'tentative invalide')
    with (d/'observations/attempts.jsonl').open()as f:
        alias=json.loads(next(row for i,row in enumerate(f,1)if i==29))
    x=check(alias)
    need(x['files']=={k['path']:k['sha256']for k in first['proofs']},'inventaire incomplet')
    if len(entries)>29:
        need(entries[29]['retry_of']==first['id'] and entries[29]['trial']==27 and entries[29]['stage']=='main','reprise non liée')
    return True
