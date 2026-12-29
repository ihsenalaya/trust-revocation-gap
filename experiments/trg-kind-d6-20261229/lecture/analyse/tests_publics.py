"""Exécute les tests de l'archive diffusée sans charger les instruments privés."""
import os,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def main():
    env=dict(os.environ,PUT_EVENTS=str(ROOT/'synthese/p5-put/rq4-put-events.csv'),
             RQ4_HIST=str(ROOT/'historique'),RQ4_NEW=str(ROOT/'export/p5'),P14_REFERENCE=str(ROOT))
    for k in ('PYTHONPATH','PYTHONHOME'):
        env.pop(k,None)
    for part in ('qualification','journal','rapport','diagnostic','concordance','lineage','docker'):
        print('Contrôle',part,flush=True)
        subprocess.run([sys.executable,'-I','-B',str(ROOT/'analyse'/('test_'+part+'.py')),'-v'],cwd=ROOT,env=env,check=True)
    for name in ('p14','p2','p3','p5'):
        path=ROOT/'analyse'/name
        if name=='p2':
            args=['-I',str(path/'test_replay.py'),str(ROOT/'export/p2')]
        else:
            units=[x.stem for x in sorted(path.glob('test_*.py')) if x.name!='test_binding22.py']
            args=['-E','-s','-m','unittest','-v',*units]
        print('Série',name,flush=True)
        subprocess.run([sys.executable,'-B',*args],cwd=path,env=env,check=True)
    print('Diagnostic d’attribution P2',flush=True)
    subprocess.run([sys.executable,'-I','-B',str(ROOT/'analyse/p2/test_attribution.py'),str(ROOT/'export/p2')],
                   cwd=ROOT,env=env,check=True)
if __name__=='__main__':main()
