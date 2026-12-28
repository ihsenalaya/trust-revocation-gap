from pathlib import Path
import json,csv,hashlib,subprocess,sys,os,collections,stat
A=Path(__file__).resolve().parents[1]
R=Path(os.environ['R'])
repo=Path(os.environ['GitReview'])
rev="5862ed52a6006419e8b965f59759e3e4362739ab"
ref="3b4e2d18a7b9ae707c9622fcc2e1520b69b306c4"
protocol="aba7dc968b98679e563223a7772ef5d699203fa3bad8c08a7b85fada03a3821d"
def git(*args):return subprocess.check_output(['git','-C',str(repo),*args])
def sha(f):
    with open(f,'rb')as h:return hashlib.file_digest(h,'sha256').hexdigest()
def receipts():
    assert not sys.flags.optimize
    assert git('rev-parse',rev+'^').decode().strip()==ref
    assert R.resolve()==R and R==Path.home()/'trg-azure/trg-kind-20261228t1329z-3b4e2d1'
    for f in (R,R/'baseline',R/'continuation',R/'runtime',R/'continuation/tools/trg',R/'continuation/tools/p14-agent',R/'runtime/images.oci.tar'):
        assert f.stat().st_uid==os.getuid() and f.resolve()==f and f.stat().st_mode & 0o077==0
    assert sha(R/'SHA256SUMS')=='f4954454491d026bbc85fb34c6cb892575e4725b94443c4b8e4ae60e7f7e05b1'
    lines=(R/'SHA256SUMS').read_text().splitlines()
    manifest={f:h for h,f in (s.split('  ',1)for s in lines)}
    assert len(lines)==len(manifest)==2364
    for f,h in manifest.items():assert sha(R/f)==h,f
    extras=collections.Counter()
    for f in R.rglob('*'):
        if f.is_file()and f.relative_to(R).as_posix() not in manifest:
            p=f.relative_to(R)
            extras['/'.join(p.parts[:2])if p.parts[0]!='tmp'else 'tmp/'+('reports' if p.name.startswith('etat-')else 'other')]+=1
    assert sha(R/'protocol.yaml')==sha(R/'continuation/protocol.yaml')==protocol
    prefix='experiments/'+R.name+'/'
    pinned=json.loads((R/'protocol.yaml').read_text())
    tree={p.removeprefix(prefix):mode.split()[2]for mode,p in (s.split('\t',1) for s in git('ls-tree','-r',rev,prefix).decode().splitlines())}
    assert len(tree)==190
    def at(f):return hashlib.sha256(git('cat-file','blob',tree[f])).hexdigest() if f in tree else None
    assert at('protocol.yaml')==protocol
    inputs=pinned['inputs']
    rows=[]
    for f,h in inputs.items():
        local=R/'continuation'/f
        gg=at('continuation/'+f)
        assert local.resolve()==local and sha(local)==h and gg in (None,h),f
        rows.append((f,h,'git+private' if gg else 'private_only'))
    for f,h in pinned['support'].items():assert sha(R/f)==h
    counts=collections.Counter(k[-1] for k in rows)
    print('inputs',len(rows),counts)
    with (A/'inventory/inputs-2.0.csv').open('x')as g:
        w=csv.writer(g);w.writerow(['entry','sha256','verified_in']);w.writerows(rows)
    with (A/'inventory/read-index.csv').open('x')as g:
        w=csv.writer(g);w.writerow(['entry','lines','sha256'])
        paths=['STATUS.md','VALIDATION.md','inventory/RECETTES.md','plans/amendment-2.0.json','tools/resume.sh','tools/complete.py','tools/backup.py']
        for d in ['checks','continuation/src','continuation/tools','continuation/tests']:
            paths.extend(sorted(p.relative_to(R).as_posix()for p in (R/d).glob('*')if p.suffix in ('.md','.csv','.json','.py','.go','.sh')and p.name!='overlay.json'))
        for f in paths:
            text=(R/f).read_text()
            if f.endswith('.py'):compile(text,f,'exec')
            w.writerow([f,len(text.splitlines()),sha(R/f)])
    regs=list((R/'continuation/logs').glob('session-*.jsonl'))
    sess=[]
    for f in sorted(regs):
        start,end=map(json.loads,f.read_text().splitlines())
        lane=start['lane']
        launch=json.loads((R/f'inventory/launch-{lane}.json').read_text())
        assert launch['lane']==lane and 'space' in launch['blockers']and end['exit']==75
        sess.append(dict(**start,**end,receipt=f.name,receipt_sha256=sha(f),cause='capacity_before_creation'))
    assert len(sess)==2 and not (R/'continuation/logs/attempts.jsonl').exists()
    assert not any(list((R/'continuation'/name).iterdir()) for name in ['raw','pilots'])
    assert not list((R/'continuation/inventory').glob('cluster-id*'))
    d=dict(reference=ref,resumption=rev,private_delivery=len(manifest),delivery_drift=0,protocol=protocol,inputs=counts,
        support=len(pinned['support']),git_files=len(tree),archived_sessions=sess,unmanifested_by_scope=extras,new_main=0,new_controls=0,
        journal_absent=True,public_identity_checked=True)
    (A/'inventory/reconciliation.json').write_text(json.dumps(d,indent=2))
    print(d['unmanifested_by_scope'])
if __name__=='__main__':receipts()
