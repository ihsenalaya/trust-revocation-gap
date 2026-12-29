"""Reproduce the full analysis offline. No Kubernetes, Azure, container runtime or Git calls."""
from pathlib import Path
import sys,json,hashlib,shutil,re
C=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(C))
from src import lab,results
from src.lab import ok
from tools import audit,p14_extra,p3_extra,p5_extra

def compute(d):
    from tools.replay_inputs import verify
    verify()
    plan=results.readj(C/'protocol.yaml')
    reg=results.ledger(plan)
    ok(all(x['clean'] or x['status'] not in results.EXIT for x in reg),'active experiment')
    results.compute(d,plan,10000,True)
    audit.main(d)
    m=p14_extra.audit(plan,reg,results.readj(d/'p14-trials.json'))
    results.dump(d,'p14-extra',m)
    results.table(d,'p14-episodes',m['episodes'])
    results.dump(d,'p5-extra',p5_extra.load(d))
    from src.versions import strata
    rows=strata(results.readj(d/'p3.json')['records'])
    results.table(d,'p3-strata',rows)
    results.dump(d,'p3-strata',rows)
    from tools.contrast import write
    write(d,plan,reg)
    from tools import presence
    presence.write(d,reg)
    for stage in ['main','pilot']:
        results.dump(d,'p3-extra-'+stage,p3_extra.analyze(stage,True))
    print('supplementary data verified',flush=True)

def hashes(folder):
    h={}
    for f in sorted(folder.rglob('*')):
        ok(f.resolve()==f,'linked output')
        if f.is_file():h[f.relative_to(folder).as_posix()]=hashlib.sha256(f.read_bytes()).hexdigest()
    return h

def public():
    data=hashes(C/'derived')
    data.update({'figures/'+k:v for k,v in hashes(C/'figures').items()})
    return data

def compare(a,b,publish=False):
    first=hashes(a)
    other=hashes(b) if b else public()
    issues=[k for k in set(first)|set(other) if first.get(k)!=other.get(k)]
    ok(first and not issues,'divergence '+str(issues))
    if publish:
        ok(not public(),'destination already populated')
        for k in first:
            dst=C/k if k.startswith('figures/') else C/'derived'/k
            ok(dst.resolve()==dst and not dst.exists(),'unsafe output')
            with dst.open('xb') as f:f.write((a/k).read_bytes())
        ok(public()==first,'published files differ')
        with (C/'inventory/replay.json').open('x') as out:
            json.dump(dict(trees=[a.name,b.name],match=True,files=first),out,sort_keys=True,indent=2)
    print(len(first),'identical files')

def target(s):
    ok(re.fullmatch(r'derived[a-zA-Z0-9_-]+',s),'provide new directory name beginning with derived')
    d=C/'tmp'/s
    ok(d.resolve()==d,'linked path')
    return d

if __name__=='__main__':
    args=sys.argv[1:]
    if len(args)==1:compute(target(args[0]))
    elif len(args)==2 and args[0]=='--check':compare(target(args[1]),None)
    elif len(args)==3 and args[0] in ('--compare','--install'):
        a,b=map(target,args[1:])
        ok(a!=b,'two independent directories required')
        compare(a,b,args[0]=='--install')
    else:raise SystemExit('new dir | --compare dir1 dir2 | --install dir1 dir2 | --check dir')
