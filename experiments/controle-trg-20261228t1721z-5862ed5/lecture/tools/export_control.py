"""Cumul figé à la date du contrôle. Refuse toute capture ultérieure ou non rejouée."""
from pathlib import Path
import os,hashlib,csv,json,sys,difflib,collections
A=Path(__file__).resolve().parents[1]
R=Path(os.environ['R'])
W=A/'v2.1'/R.name
out=A/'export'
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
def obj(f):return json.loads(f.read_bytes())
def rows(f):return list(csv.DictReader(f.open(newline='')))
def dump(path,table):
    with path.open('w',newline='') as h:
        w=csv.DictWriter(h,fieldnames=table[0]);w.writeheader();w.writerows(table)
proto=obj(W/'protocol.yaml')
assert sha(W/'protocol.yaml')==(A/'inventory/protocol-2.1.sha256').read_text().strip()
assert sha(R/'protocol.yaml')==proto['previous_protocol_sha256']
files=set('continuation/'+k for k in proto['inputs'])|set(proto['support'])|set(str(x.relative_to(W))for x in (W/'continuation/tests').glob('test*.py'))
patch=[]; changes=[]
for name in sorted(files):
    a=R/name;b=W/name
    if name in ['plans/protocol-2.0.yaml','runtime/images.oci.tar'] or not b.is_file():continue
    if a.exists() and sha(a)==sha(b):continue
    prev=a.read_text() if a.exists() else ''
    cur=b.read_text()
    for line in difflib.unified_diff(prev.splitlines(True),cur.splitlines(True),fromfile='a/'+name if a.exists() else '/dev/null',tofile='b/'+name):
        patch.append(line if line.endswith('\n') else line+'\n\\ No newline at end of file\n')
    changes.append(dict(file=name,before=sha(a) if a.exists() else '',after=sha(b)))
(A/'diff/changes.patch').write_text(''.join(patch))
dump(A/'diff/changes.csv',changes)
print('changed',len(changes))
for root in R,W:
    assert not (root/'continuation/logs/attempts.jsonl').exists()
    assert not list((root/'continuation/inventory').glob('cluster-id*.json'))
reports=list((A/'checks').glob('2.*-*/complete.json'))
assert len(reports)==4 and len(set(map(sha,reports)))==1
state=obj(reports[0])
assert state['covered']==184 and state['controls_executed']==0 and not state['pending']
pins={sha(R/'baseline/inventory/protocol-v1.0.yaml'):'1.0',sha(R/'baseline/protocol.yaml'):'1.1',sha(R/'protocol.yaml'):'2.0-kind',sha(W/'protocol.yaml'):'2.1-kind'}
tt=rows(R/'attempts.csv')
index={}
for row in tt:
    assert row['stage']=='main' and row['attempt'] not in index
    index[row['attempt']]=row
    raw=R/'baseline'/row['raw']
    assert sha(raw)==row['raw_sha256']
    session=R/'baseline/logs'/row['session']
    assert bool(row['receipt'])==(row['status']!='invalid')
    assert int(session.with_suffix('.exit').read_text())==int(row['session_exit'])
    row.update(lane='kindnet',version=pins[row['protocol']],receipt_sha256=sha(R/'baseline'/row['receipt']) if row['receipt'] else '',
               session_sha256=sha(session),exit_sha256=sha(session.with_suffix('.exit')))
dump(out/'attempts-cumulative.csv',tt)
for name in ('coverage','missing'):
    data=rows(R/(name+'.csv'))
    for r in data:
        if r['attempt']:
            rec=index[r['attempt']]
            assert rec['trial']==r['trial'] and rec['status']==r['outcome'] and rec['protocol']==r['protocol']
            r.update(version=rec['version'],raw_sha256=rec['raw_sha256'],receipt_sha256=rec['receipt_sha256'],planned_protocol='')
        else:
            assert r['trial'] in state['missing']
            r.update(version='',raw_sha256='',receipt_sha256='',planned_protocol=sha(W/'protocol.yaml'))
    dump(out/(name+'-cumulative.csv'),data)
supp=rows(R/'supplementary.csv')
for r in supp:
    assert r['id'] in state['controls_missing'] and index[r['linked_attempt']]['trial']==r['linked']
    r.update(lane='kindnet',linked_version=index[r['linked_attempt']]['version'],planned_protocol=sha(W/'protocol.yaml'))
dump(out/'supplementary-cumulative.csv',supp)
versions=[]
for h,v in pins.items():
    c=collections.Counter(t['status'] for t in tt if t['version']==v)
    versions.append(dict(version=v,protocol=h,main_attempts=sum(c.values()),ok=c['ok'],failed=c['failed'],invalid=c['invalid'],censored=c['censored'],results=c['ok']+c['failed']+c['censored']))
dump(out/'versions.csv',versions)
gaps=rows(R/'checks/gaps.csv')
assert {g['unit'] for g in gaps}==set(state['missing']+state['controls_missing']) and len(gaps)==275
for g in gaps:
    p=g['lane']=='p2'
    g.update(blocker='kindnet_close_required+capacity' if p else 'storage_before_creation',
         receipt='checks/2.1-p2/capacity-only.json' if p else 'checks/2.1-kindnet/check.json',
         resume_in_frozen_order='bash tools/resume.sh %s check && bash tools/resume.sh %s collect'%(g['lane'],g['lane']))
dump(out/'gaps.csv',gaps)
os.chdir(W/'continuation')
sys.path.insert(0,str(Path.cwd()))
from src import runner
q=[]
for lane,stage,seq in [('kindnet','pilot',runner.pilots()),('kindnet','ramp',runner.ramps()),('kindnet','calibration',runner.calibration()),('p2','pilot',[proto['p2'][i]for i in (0,3)])]:
    for row in seq:
        q.append(dict(lane=lane,stage=stage,exp=row['exp'],trial=row['id'],status='unrun',filter_key=row['id'] if lane=='kindnet' else 'p2-attributed-pilots',protocol=sha(W/'protocol.yaml')))
assert len(q)==16 and set(x['filter_key'] for x in q)==set(state['qualifications_missing'])
dump(out/'qualifications.csv',q)
windows=obj(A/'inventory/windows.json')
windows['vhdx']=list({(d['name'],d['bytes'],d['drive']):d for d in windows['vhdx']}.values())
windows.pop('diskNames')
(out/'windows.json').write_text(json.dumps(windows,indent=2))
print('export',len(index),len(gaps),len(q))
