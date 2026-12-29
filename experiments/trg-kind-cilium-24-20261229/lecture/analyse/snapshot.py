from pathlib import Path
import os,json,sys,hashlib,subprocess
from src import runner,lab
from tools import admission24
from tranches24 import checkpoint
from datetime import datetime,timezone
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def save(f,d):
 with f.open('x')as file:json.dump(d,file,indent=2);file.write('\n')
lock=lab.activate()
lab.verify_inputs()
root=lab.ROOT;phase=root.parent.parent.name
reg=runner.journal()
initial=sha(lab.J)
done,pending=runner.validate(reg)
assert not pending and reg and reg[-1]['tag']=='replayed'
checkpoint()
backup=root.parent.parent/'points'/initial
assert sha(backup/'logs/attempts.jsonl')==initial
dst=Path(sys.argv[1])
dst.mkdir()
log=[]
alias={}
for i,start in enumerate([e for e in reg if e['tag']=='start'],1):
 name=start['attempt'];prefix=start['stage']
 alias[name]=f'A{i:06}'
 [end]=[e for e in reg if e['tag']=='end' and e['attempt']==name]
 idx=reg.index(start)
 a,b,c,d,e=reg[idx:idx+5]
 assert b['tag']=='owned' and c==end and d['tag']=='clean' and b['uid']==d['uid'] and a['namespace']==b['namespace']==d['namespace'] and b['attempt']==name
 assert e['tag']==('incident' if end['status']=='invalid' else 'replayed')
 valid=end['status']!='invalid'
 if valid:
    assert e['attempt']==name
    res=runner.replay(end)
    assert res['version']==start['version'] and res['phase']==phase
 paths=sorted(str(f.relative_to(backup)) for area in ('logs','raw','pilots') for f in (backup/area).rglob('*') if f.is_file() and name in f.relative_to(backup).as_posix())
 assert paths
 manifest=[dict(path=path.replace(name,'ATTEMPT'),bytes=(backup/path).stat().st_size,sha256=sha(backup/path))for path in paths]
 log.append(dict(id=alias[name],stage=prefix,trial=start['plan']['trial'],version=start['version'],phase=phase,protocol=start['protocol'],
                retry_of=alias.get(start['retry_of']),attempt_sha256=hashlib.sha256(name.encode()).hexdigest(),tags=[r['tag']for r in (a,b,c,d,e)],
                status=end['status'],start=start['utc'],end=end['utc'],free_start_mib=start['space_MiB'][0],
                clean=True,replayed=valid,error=end.get('error'),proofs=manifest))
assert len(log)*5==len(reg)
sessions=[]
for f in sorted(root.parent.glob('tmp/clock-*.json')):
 clock=json.loads(f.read_bytes())
 seq=clock['readings']
 assert admission24.measure(seq)==clock['span_ns']
 sid=f.stem.split('-')[-1]
 receipt=[json.loads(i)for i in (root/f'logs/session-p2-{sid}.jsonl').read_bytes().splitlines()]
 assert len(receipt)==2
 sessions.append(dict(start=receipt[0]['start'],end=receipt[1]['end'],rc=receipt[1]['exit'],private_sha256=sha(f),**clock))
save(dst/'sessions.json',sessions)
save(dst/'journal.json',dict(phase=phase,protocol=sha(root/'protocol.yaml'),prior=lab.J23,prior_bytes=len(lab.prefix23()),prefix=True,verified_locked=True,
       digest=initial,lines=len(lab.J.read_bytes().splitlines()),pending=len(pending),attempts=log))
save(dst/'backup.json', json.loads((backup/'receipt.json').read_bytes()))
assert initial==sha(lab.J)
print(phase,len(log),len(done),initial,flush=True)

