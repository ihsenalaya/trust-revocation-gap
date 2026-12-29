#!/usr/bin/env python3
"""Offline verification. 0 complete and closed, 2 incomplete, 3 inconsistent."""
import json,re,subprocess,sys,tempfile,shutil
from pathlib import Path
BASE=Path(__file__).resolve().parent
sys.path.insert(0,str(BASE/'analyse'))
from gate import expect,read,sha,valid,verify_phase,provenance,PINS
import rapport,tests_publics,segments25,points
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
    for phase in ('instrument','acquisition'):
        expect(checks[phase]['counts']==[13,22,14,13,43] and checks[phase]['errors']==0 and valid(checks[phase]['log_sha256']),'suites privées')
    target=sorted((BASE/'checks').glob('identite-*.json'))
    expect(len(target)==2,'identités')
    for phase,f in zip(PINS,target):
        obj=read(f)
        expect(obj['ok'] and obj['protocol']==PINS[phase] and obj['containers']==obj['volumes']==len(obj['verified'])==3 and
            obj['engine']=='29.10.2' and obj['original_uid'] and obj['config_match'] and all(all(v for k,v in x.items()if k!='new_address')for x in obj['verified']),'cible')
    final=read(BASE/'checks/cible-finale.json')
    closure=read(BASE/'checks/fermeture-refusee.json')
    j=read(BASE/'export/acquisition/journal.json')
    expect(final['protocol']==closure['protocol']==j['protocol'] and
           final['journal']==closure['journal']==j['digest'] and final['ok'] and final['original_uid'] and
           final['config_match'] and final['containers']==final['volumes']==len(final['verified'])==3 and
           all(all(v for k,v in x.items()if k!='new_address')for x in final['verified']),'cible finale')
    expect(closure['dry_exit']==1 and closure['refusal']=='unexpected system change'and
           closure['unchanged_since_24'] and not closure['closed'] and not closure['delete_requested'] and
           closure['system_uids_before']==closure['system_uids_after']==14 and closure['matching_uids']==12 and
           closure['all_running'] and len(closure['diff'])==2 and {r['component']for r in closure['diff']}=={'etcd','kube-apiserver'}
           and all(r['owner_node'] and r['mirror'] and r['source_file'] and r['uid_changed'] and r['ready']and
                   r['created']<read(BASE/'phase/instrument/protocol.yaml')['frozen_utc'] for r in closure['diff']) and
           closure['backup_verified'] and closure['backup_files']==1043 and valid(closure['backup_manifest_sha256']) and
           not (BASE/'checks/closure-p2.json').exists(),'fermeture refusée')
    codes=read(BASE/'checks/codes.json')
    sessions=read(BASE/'export/acquisition/sessions.json')
    expect(len(codes)==len(sessions)==2 and all(r['rc_native']==r['rc_shell']==s['rc']==1-i and
             r['accepted']==s['accepted']==True and valid(r['sha256_output']) for i,(r,s) in enumerate(zip(codes,sessions))),'codes de session')
def controls(tmp):
    for key,exit_code in [('d01',2),('d02',0)]:
        path=BASE/'export'/key
        py('diagnostic/publier.py','--public',path/'observations.json',tmp/key,rc=exit_code)
        identical(path,tmp/key)
        q=read(path/'resume.json')
        expect(q['accepted'] is (key=='d02') and q['journal_unchanged'] and q['namespace_removed'] and q['scientific_trials']==0 and
               q['positive_streams']==16 and q['interrupted']==1 and q['unaffected_streams']==7 and
               sha(BASE/'diagnostic'/('d01' if key=='d01' else '')/'instrument25.py')==q['program_sha256'],'diagnostic')
    print('D01 refusé et D02 accepté, deux arrêts sur huit flux et une interruption réelle vérifiés.')
def audit(tmp):
    ref=tmp/'parent'
    tests_publics.reference(ref)
    expect(sha(ref/'SHA256SUMS')=='c414e373a75c7c868101b4f50d3a31ac392498418374a93baf45e5aa2a233e07','référence 2.4')
    py('verify.py',cwd=ref,rc=2)
    run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=ref)
    protected()
    run(["sha256sum","-c","--quiet","checks/reprise-27.sha256"])
    controls(tmp)
    print('Référence 2.4 vérifiée au code 2, 8 206 fichiers dans le périmètre des reçus.')
    seen=set()
    for phase in PINS:
        proto=provenance(BASE,ref,phase)
        d=BASE/'export'/phase
        out=tmp/phase
        args=['--instrument']if phase=='instrument'else []
        py('analyse/flux/replay.py',d/'observations',out,*args)
        segments25.replay(d,tmp/(phase+'.csv'))
        expect(sha(tmp/(phase+'.csv'))==sha(d/'veilles.csv'),'rejeu de fin')
        identical(out,d/'synthese')
        proofs=verify_phase(d,phase,proto,out)
        expect(seen.isdisjoint(proofs),'tentative dupliquée')
        seen.update(proofs)
        print(phase,'·',len(proofs),'tentative(s), empreintes, chronologie et verdict concordants.',flush=True)
    print(points.verify(BASE/'export/acquisition'),'points de sauvegarde reliés au journal.')
    q,report,status=rapport.generate(BASE,ref,tmp/'bilan')
    identical(tmp/'bilan',BASE/'bilan')
    expect(status==(BASE/'STATUS.md').read_text() and report==(BASE/'RAPPORT_TRG_KIND_FR.md').read_text(),'rapport')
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
