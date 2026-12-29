"""Vérification publique de cette livraison sans accès au cluster."""
import argparse,csv,hashlib,io,json,re,subprocess,sys
from pathlib import Path
src=Path(__file__).resolve().parent
def need(test,detail):
    if not test:raise ValueError(detail)
def data(name):return json.loads((src/name).read_bytes())
def digest(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def manifest(name):
    entries={}
    for line in (src/name).read_text().splitlines():
        h,k=line.split('  ',1)
        p=src/k
        need(not p.is_symlink() and p.resolve().is_relative_to(src) and k not in entries and h==digest(p),k)
        entries[k]=h
    return entries
def run(*a,expected=''):
    r=subprocess.run([sys.executable,'-I','-B','-S',*a],cwd=src,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=180)
    need(r.returncode==0 and expected in r.stdout,repr(a)+r.stdout[-1300:])
    print(a[0],expected or 'OK')
def verify():
    e=manifest('SHA256SUMS')
    actual={p.relative_to(src).as_posix() for p in src.rglob('*') if p.is_file()}
    need(set(e)|{'SHA256SUMS'}==actual,'inventory')
    frozen=manifest('plans/freeze.sha256')
    need(set(frozen)=={k for k in e if k.startswith(('controller/','agent/','verifier/','deploy/','admission/','runtime/','monitoring/','plans/','tools/','regression/','integration/')) and k!='plans/freeze.sha256'}|{'analysis/paired.py','checks/ELF.sha256','checks/images.json','checks/clock.py'},'protocol pins')
    for n in ('before','after','last-scope'):
        r=data('checks/'+n+'.json')
        need(r['git_matches'] and sum(r['ok'].values())==r['total']==8206 and not r['changed'] and not r['unavailable'],n)
    t=data('checks/target.json')
    need(not t['admitted'] and t['matched']==12 and t['total']==14 and t['pending']==0 and t['backup_files']==1043,'target')
    need(sorted(x['component']for x in t['diff'])==['etcd','kube-apiserver'],'mirror drift')
    need(t['containers']==t['volumes']==t['cilium_agents']==t['ready_nodes']==3,'inventory')
    phases=[line for line in (src/'integration/resultat.txt').read_text().splitlines() if line.startswith('LOCAL ')]
    need(phases==(src/'checks/integration-repeat.txt').read_text().splitlines() and len(phases)==13,'integration receipts')
    for backend in 'BC':
        for step,gen,op in [('failure503',2,'failed'),('resume',2,'applied'),('repair_deleted',2,'applied'),('fresh_grant',3,'applied')]:
            need(any(f'backend={backend} phase={step} generation={gen} 'in l and l.endswith('operational='+op)for l in phases),'phases')
    p=data('plans/protocol.json')
    need(not p['admitted']and p['attempted']==0,'no authorized field data')
    imgs=data('checks/images.json')
    need(len(imgs['images'])==8 and not imgs['loaded'],'build')
    for path,a,b in [('controller/verification.txt',16,37),('checks/agent.txt',11,9),('checks/admission.txt',5,22)]:
        s=(src/path).read_text()
        need((s.count('\n--- PASS:'),s.count('\n    --- PASS:'))==(a,b),path)
    receipt=(src/'controller/verification.txt').read_text()
    need(receipt.count('state=REVOKED gen=2 operational=failed policy=absent')==13 and
         receipt.count('recovered gen=2 operational=applied owned=true stable=true')==3,'fault matrix')
    print(len(e),'files,',len(frozen),'frozen entries')
    run('plans/freeze.py')
    run('checks/clock.py','checks/clock.jsonl',expected='"span_ns": 71014')
    run('analysis/p2/recalculate.py')
    run('analysis/p2/figure.py')
    run('analysis/other/verify.py')
    for path,count in [('verifier/test_verifier.py',37),('verifier/test_plan.py',5),('runtime/test_runtime.py',8),
                       ('monitoring/test_monitoring.py',5),('checks/test_contract.py',7)]:
        run(path,expected=f'Ran {count} tests')
    need(manifest('SHA256SUMS')==e,'changes during replay')
    print('Rejeu public conforme. Aucune admission, aucun essai terrain 3.1.')
if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--field',action='store_true',help='contrôle de couverture de CETTE archive')
    a=ap.parse_args()
    verify()
    if a.field:
        print('0/6 pilotes et 0/144 unités. Aucune qualification.')
        sys.exit(2)
