"""Rejouer les projections publiques, hors ligne dans un temporaire neuf. Le code concerne l'audit."""
from pathlib import Path
from collections import Counter
import csv,hashlib,sys,tempfile,zipfile,subprocess,json
R=Path(__file__).resolve().parent
def check(ok,why):
 if not ok: raise ValueError(why)
def sha(f):
 with f.open('rb') as s:return hashlib.file_digest(s,'sha256').hexdigest()
def tree(x):
 t={}
 for f in x.rglob('*'):
  check(not f.is_symlink(),'lien')
  if f.is_file():t[str(f.relative_to(x))]=sha(f)
 return t
def rows(f):return list(csv.DictReader(f.open()))
def js(f):return json.loads(f.read_bytes())
def match(a,b):check(tree(a)==tree(b),f'écart {a.name}')
def manifest(x):
 pairs=[s.split('  ',1)for s in (x/'SHA256SUMS').read_text().splitlines()]
 v=tree(x);v.pop('SHA256SUMS')
 check(v=={p:k for k,p in pairs} and len(v)==len(pairs),'empreintes')
def extract(src,dst,h):
 check(sha(src)==h,'référence')
 with zipfile.ZipFile(src) as z:
  check(len(set(z.namelist()))==len(z.namelist())and z.testzip()is None,'archive')
  for f in z.namelist():check(not f.startswith('/')and '..'not in Path(f).parts and '\\' not in f,'chemin')
  z.extractall(dst)
 manifest(dst)
def run(*a,root=R,rc=0):
 got=subprocess.run([sys.executable,'-I','-B',*a],cwd=root,stdin=subprocess.DEVNULL).returncode
 check(got==rc,f'{a[0]} {got} au lieu de {rc}')
def control(ref):
 p=js(R/'protocol.json')
 check(p['version']=='C1' and p['field_acquisitions']==0 and p['admission']is False,'contrat')
 for path,h in p['pins'].items():check(sha(R/path)==h,path)
 q=js(R/'checks/target.json')
 check((q['matched'],q['total'],q['backup_files'],q['pending'],q['admitted'])==(12,14,1043,0,False)and q['free_C_MiB']<1200,'cible')
 q2=js(R/'checks/recheck.json')
 check(q2['matched']==12 and not q2['admitted'] and q2['total']==14 and q2['free_C_MiB']==2558 and all(q2[k]==q[k]for k in ('backup_manifest','inventory','journal','protocol','diff','pending')),'second contrôle')
 for label in ('before','after'):
  j=js(R/f'checks/protected-{label}.json')
  check(j['total']==sum(j['ok'].values())==8206 and j['git_matches']and not j['unavailable'] and not j['changed'],'protection')
 a=rows(ref/'evidence/Attempts.csv')
 covered=rows(ref/'evidence/Coverage.csv')
 check(len(covered)==len(set(t['id']for t in covered))==420 and Counter(t['outcome'] for t in a if t['stage']=='main')==dict(ok=354,failed=66,invalid=12),'historique')
 check(Counter(t['stage'] for t in rows(R/'p2/matrix.csv'))==dict(calibration=6,core=24,extension=24),'P2')
 check(Counter(t['phase'] for t in js(R/'p14/plan.json'))==dict(control=3,factor=24),'P14')
 facts=rows(R/'faiblesses.csv')
 check(len(facts)>=10 and len(set(t['id']for t in facts))==len(facts) and all(all(t.values()) and (R/t['preuve']).is_file()for t in facts),'table des faiblesses')
def replay(w):
 ref=w/'ref';base=w/'baseline'
 extract(R/'reference/controle-trg-kind-30.zip',ref,'e8c1f5fc6e363b0a60de7e340e9a2fed5cf3cbffc9c4bb1967fedf1fac895a3b')
 extract(ref/'reference/controle-trg-kind-watch-25.zip',base,'28bd3156b0554e33a9b4a6954d9e9692c435a9d44ee3a1414698c2f6e90ceaea')
 control(ref)
 run('p2/test_audit.py')
 run('p2/comparator.py',w/'matrix.csv')
 check(sha(w/'matrix.csv')==sha(R/'p2/matrix.csv'),'matrice')
 run('p2/replay.py',ref,base,w/'network')
 match(w/'network',R/'p2/results')
 run('p14/test_p14.py')
 run('p14/weak.py',ref)
 run('p14/audit.py',ref,w/'p14')
 match(w/'p14',R/'p14/resultats')
 run('p3/tests.py')
 run('p3/rejouer.py',ref,w/'p3')
 match(w/'p3',R/'p3/resultats')
 run('p5/test_budget.py',ref)
 run('p5/equity.py',ref,w/'p5')
 match(w/'p5',R/'p5/out')
 run('rq1/populations.py',ref,w/'rq1.csv')
 check(sha(w/'rq1.csv')==sha(R/'rq1/sensibilite.csv'),'RQ1')
 run('summary.py',ref,w/'figures')
 match(w/'figures',R/'output/figures')
 print('Recalculs C1 conformes. Rejeu du parent intégral, code attendu 2.',flush=True)
 run('verify.py',root=ref,rc=2)
 manifest(ref);manifest(base)
if __name__=='__main__':
 check(__debug__ and len(sys.argv)==1,'Python sans optimisation et sans arguments')
 manifest(R)
 with tempfile.TemporaryDirectory()as d:replay(Path(d))
 manifest(R)
 print('Audit C1 conforme. 420 historiques, 0 nouvel essai. La couverture 3.0 et la clôture restent incomplètes.')
