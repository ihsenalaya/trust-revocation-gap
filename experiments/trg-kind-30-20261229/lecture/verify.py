"""Rejeu public du lot partiel immuable 3.0. Aucun accès au réseau."""
from pathlib import Path
import tempfile,sys,json,subprocess,hashlib,csv,os,zipfile,collections
R=Path(__file__).resolve().parent
def need(b,why):
 if not b:raise ValueError(why)
def sha(f):
 with f.open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()
def js(f):return json.loads(f.read_bytes())
def rows(f):
 with f.open(newline='')as stream:return list(csv.DictReader(stream))
def tree(x):
 files={}
 for f in x.rglob('*'):
  need(not f.is_symlink(),'lien')
  if f.is_file():files[f.relative_to(x).as_posix()]=sha(f)
 return files
def compare(x,y):need(tree(x)==tree(y),'écart de rejeu '+x.name)
def manifest(base):
 v=tree(base);v.pop('SHA256SUMS')
 q=[r.split('  ',1)for r in (base/'SHA256SUMS').read_text().splitlines()]
 need(v=={p:h for h,p in q}and len(v)==len(q),'manifeste')
def unpack(src,dst,h):
 need(sha(src)==h,'archive '+src.name)
 with zipfile.ZipFile(src)as z:
  need(len(set(z.namelist()))==len(z.namelist())and not z.testzip(),'ZIP')
  for n in z.namelist():need(not n.startswith('/')and '..'not in Path(n).parts and '\\' not in n,'chemin')
  z.extractall(dst)
 manifest(dst)
def run(script,*args,cwd=R,expected=0):
 rc=subprocess.run([sys.executable,'-I','-B',script,*args],cwd=cwd,stdin=subprocess.DEVNULL,check=False).returncode
 need(rc==expected,f'{script} code {rc}, attendu {expected}')
def registry():
 p=js(R/'protocol.json')
 need(p['version']=='3.0-kind'and p['seed']==20261229 and not p['authorized_for_live'],'version')
 for data in [p['pins'],js(R/'prereg/core.json')['files']]:
  for n,h in data.items():need(sha(R/n)==h,n)
 a=rows(R/'evidence/Attempts.csv');c=rows(R/'evidence/Coverage.csv')
 ids={};last={}
 for x in a:
  k=x['stage'],x['trial'];prev=last.get(k)
  need(x['attempt']not in ids and (prev is None or prev['outcome']=='invalid')and x['retry_of']==(prev['attempt']if prev else ''),'chaîne')
  ids[x['attempt']]=last[k]=x
 need(len(c)==len(set(t['id']for t in c))==420 and len(a)==434,'total')
 need(collections.Counter(t['serie']for t in c)==dict(p1=10,p2=40,p3=160,p4=90,p5=120),'séries')
 need(collections.Counter(t['outcome']for t in a if t['stage']=='main')==dict(ok=354,invalid=12,failed=66),'issues')
 for x in c:
  t=last['main',x['id']]
  need((x['tentative'],x['issue'],x['protocole'])==(t['attempt'],t['outcome'],t['protocol'])and t['outcome']!='invalid','erreur de lien')
 need(len(rows(R/'evidence/Supplementary.csv'))==39,'compléments')
 need(len(js(R/'plan/plan.json'))==len(rows(R/'plan/Missing.csv'))==892,'plan')
 for stage in ['before','after']:
  h=js(R/f'checks/protected-{stage}.json')
  need(h['total']==sum(h['ok'].values())==8206 and h['git_matches']and not h['changed']and not h['unavailable'],'protection')
 target=js(R/'checks/target.json')
 need(target['matched']==12 and target['total']==14 and target['pending']==0 and not target['admitted'],'cible')
 need(not rows(R/'plan/Attempts.csv') and not rows(R/'plan/Coverage.csv'),'acquisition non prévue dans ce lot')
 need({r['question'] for r in rows(R/'matrice.csv')}=={'RQ'+str(i) for i in range(1,6)},'questions')
def replay(w):
 h,l=w/'v22',w/'v25'
 unpack(R/'reference/controle-trg-kind-verification-22.zip',h,'7564c994a3ee4de2c326f2547d165190946bad6fabf69578ad65ced79a168d1c')
 unpack(R/'reference/controle-trg-kind-watch-25.zip',l,'28bd3156b0554e33a9b4a6954d9e9692c435a9d44ee3a1414698c2f6e90ceaea')
 run('analyse/tests_publics.py',cwd=l)
 run('verify.py',cwd=l,expected=2)
 manifest(l)
 run('histoire/audit_reference.py',l,h,w/'old')
 compare(w/'old',R/'histoire/resultats')
 run('extract.py',h,l,w/'extract')
 compare(w/'extract',R/'evidence')
 run('rq1/verifier.py')
 run('kindnet/tests/test_kindnet30.py')
 for src,name,check in [(l,'controle-trg-kind-cilium-24','v24'),(w/'v24','controle-trg-kind-d6','d6')]:
  pin=(src/'reference'/(name+'.zip.sha256')).read_text().split()[0]
  unpack(src/'reference'/(name+'.zip'),w/check,pin)
 run('kindnet/code/history30.py','project',w/'d6',w/'proj')
 compare(R/'kindnet/preuves/d6',w/'proj')
 run('kindnet/code/history30.py','analyze',w/'proj',w/'kindnet')
 compare(w/'kindnet',R/'kindnet/resultats')
 run('p2/verify30.py',l,w/'p2')
 run('concurrence/assemble.py',next((h/'v2.2').glob('*/continuation/src')),w/'p3')
 need(sha(w/'p3/collecte.patch')==sha(R/'concurrence/collecte.patch'),'diff')
 run('tests/regression.py')
 run('design.py',w/'plan')
 for name in ['plan.json','Missing.csv']:need(sha(w/'plan'/name)==sha(R/'plan'/name),name)
 run('reanalyse.py',w/'new')
 compare(R/'resultats',w/'new')
 run('plot.py',w/'plots')
 compare(R/'figures',w/'plots')
 need(sha(R/'validite/app.c')==js(R/'validite/images.json')['source'].split(':')[1],'source OCI')
def main():
 manifest(R);registry()
 with tempfile.TemporaryDirectory()as d:replay(Path(d))
 manifest(R)
 print('Contrôles conformes. Référence 420/420. RQ1 partielle. Kind 3.0 sans départ, clôture absente.')
 return 2
if __name__=='__main__':
 try:sys.exit(main())
 except Exception as e:
  print(type(e).__name__,str(e),file=sys.stderr);sys.exit(3)
