"""Produit les deux sources dans un répertoire neuf depuis la version publique 2.2."""
from pathlib import Path
import difflib,hashlib,sys
def assemble(src,out):
 out.mkdir(exist_ok=False)
 changes=[]
 for f,pin in [('p3.py','97e836ff87d3b502b2cf8875d747122a767f53f30baf05593ef03d790a39de24'),('p3_follow.py','e64c5ec4970b417f0ac43b2f37b55a1303d34dd6be951c8f539a86cea29b4d97')]:
  data=(src/f).read_bytes()
  if hashlib.sha256(data).hexdigest()!=pin:raise ValueError(f)
  base=(src/f).read_text()
  if f=='p3.py':
   result=base
   for a,b in [('(5, 10, 30, 60)','(5, 10, 20, 30, 60)'),('follow_s=FOLLOW','follow_s=60,legacy_follow_s=FOLLOW'),('next_owner=due+.5','next_owner=due'),('window.observe(pod,ready,max(state["end"]["mono_ns"],dep["end"]["mono_ns"]))','window.observe(pod,ready,state,dep)'),('min(stop+10,legacy["mono_ns"]/NS+10)','stop+70'),('variant="kind-wsl-api-grace0"','variant="kind30-all-60s"')]:
    if result.count(a)!=1:raise ValueError(a)
    result=result.replace(a,b)
  else:result=Path(__file__).with_name('window30.py').read_text()
  compile(result,f,'exec')
  (out/f).write_text(result)
  changes.extend(difflib.unified_diff(base.splitlines(True),result.splitlines(True),'a/src/'+f,'b/src/'+f))
 (out/'collecte.patch').write_text(''.join(changes))
if __name__=='__main__':assemble(*map(Path,sys.argv[1:]))
