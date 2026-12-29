#!/usr/bin/env python3
"""Offline verification. 0 complete and closed, 2 incomplete, 3 inconsistent."""
import json,re,subprocess,sys,tempfile,shutil
from pathlib import Path
BASE=Path(__file__).resolve().parent
sys.path.insert(0,str(BASE/'analyse'))
from gate import expect,read,sha,valid,verify_phase,provenance,PINS
import synthese,tests_publics
def run(argv,cwd=BASE,rc=0):
    p=subprocess.run(argv,cwd=cwd,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    if p.returncode!=rc:
        print(p.stdout[-1800:],file=sys.stderr)
        raise ValueError(f'{Path(str(argv[0])).name} code {p.returncode}, attendu {rc}')
def py(script,*args,cwd=BASE,rc=0):
    run([sys.executable,'-I','-B',script,*args],cwd,rc)
def tree(d):
    result={}
    for f in d.rglob('*'):
        expect(not f.is_symlink(),'lien non permis')
        if f.is_file():result[f.relative_to(d).as_posix()]=sha(f)
    return result
def identical(a,b):
    x,y=tree(a),tree(b)
    expect(x and x==y,'divergence '+str(sorted(set(x.items())^set(y.items()))[:2]))
def manifest():
    rows=(BASE/'SHA256SUMS').read_text().splitlines()
    checks={}
    for line in rows:
        digest,k=line.split('  ',1)
        expect(valid(digest) and k not in checks,'empreinte ou chemin répété')
        checks[k]=digest
    data=tree(BASE)
    del data['SHA256SUMS']
    expect(data==checks,'lot différent du manifeste')
    run(['sha256sum','-c','--quiet','SHA256SUMS'])
    return len(checks)
def protected():
    for k in ('before','after'):
        r=read(BASE/'checks'/('protected-'+k+'.json'))
        expect(r['total']==sum(r['ok'].values())==8206 and r['git_matches'] and not r['changed'] and not r['unavailable'],'périmètre antérieur')
    g=read(BASE/'checks/diff-protege.json')
    expect(g['branch']=='main'and g['commit']=='796b068f7323cc06455b6a17346aa0790b81ef3a'and
           all(g[k]==0 for k in ('diff_exit','diff_lines','cached_exit','cached_lines','status_lines')),'diff')
    checks=read(BASE/'checks/tests-prives.json')
    expect(checks['parent']['count']==60 and checks['parent']['passed'] and
           {k:r['count']for k,r in checks['v24'].items()}==dict(binding=22,unit=13,admission=39,integration=11)
           and all(r['passed'] and valid(r['log_sha256']) for r in checks['v24'].values()),'tests privés')
    identity=read(BASE/'checks/identite-145211.json')
    expect(identity['ok'] and len(identity['verified'])==3 and all(all(v for k,v in x.items()if k!='new_address')for x in identity['verified']),'cible')
def watch(tmp):
    d=BASE/'correctif'
    x=read(BASE/'checks/veille-direct.json')
    f=tmp/'continuation/src/p2_live.py'
    f.parent.mkdir(parents=True)
    shutil.copyfile(BASE/'phase/acquisition/continuation/src/p2_live.py',f)
    expect(x['script']==sha(d/'check_live.py') and x['patch']==sha(d/'watch.patch') and x['frozen']==sha(f),'candidat')
    run(['patch','--batch','--fuzz=0','-s','-p1','-i',d/'watch.patch'],cwd=tmp)
    expect(x['candidate']==sha(f) and x['journal']==read(BASE/'export/acquisition/journal.json')['digest'],'diagnostic')
    expect(len(x['results'])==8 and {r['resource'] for r in x['results']}==set(read(BASE/'checks/veilles/acquisition.json'))
           and all(0<=r['last_start_ns']<=r['last_end_ns'] and valid(r['sha256']) and r['parts']>0 and
           r['changes']==r['rc']==0 for r in x['results']),'terminaison des surveillances')
def audit(tmp):
    ref=tmp/'d6'
    tests_publics.reference(ref)
    expect(sha(ref/'SHA256SUMS')=='4237343f6e246a369e736122e52556cf6fbaf1132bd7e08bff21a4d503dfd40e','référence D6')
    py('verify.py',cwd=ref,rc=2)
    run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=ref)
    protected()
    watch(tmp)
    print('D6 · 574 empreintes, rejeu au code 2 et reçus du périmètre antérieur vérifiés.',flush=True)
    py('historique/schema23.py','--public','historique/mesures/observations.json',tmp/'hist')
    identical(BASE/'historique/mesures',tmp/'hist')
    seen=set()
    for phase in PINS:
        proto=provenance(BASE,ref,phase)
        d=BASE/'export'/phase
        out=tmp/phase
        args=['--instrument']if phase=='instrument'else []
        py('analyse/flux/replay.py',d/'observations',out,*args)
        identical(out,d/'synthese')
        proofs=verify_phase(d,phase,proto,out)
        expect(seen.isdisjoint(proofs),'tentative dupliquée')
        seen.update(proofs)
        print(phase,'·',len(proofs),'tentative(s), empreintes, chronologie et verdict concordants.',flush=True)
    q=synthese.summarize(BASE,ref,tmp/'bilan')
    identical(tmp/'bilan',BASE/'bilan')
    expect(synthese.report(tmp/'bilan')==(BASE/'RAPPORT_TRG_KIND_FR.md').read_text(),'rapport')
    print(q['global_documented'],'/ 420 ·',q['added_p2'],'/ 40 P2 ·',q['extras'],'/ 39 contrôles ·',q['qualifications'],'/ 16 qualifications ·',q['pending'],'ouverte(s).')
    return 0 if q['complete'] else 2
if __name__=='__main__':
    try:
        n=manifest()
        with tempfile.TemporaryDirectory()as tmp:code=audit(Path(tmp))
        expect(n==manifest(),'manifestes divergents')
        print(n,'empreintes conformes. Code de couverture',code)
    except Exception as exc:
        print('Rejeu refusé',repr(exc),file=sys.stderr)
        sys.exit(3)
    sys.exit(code)
