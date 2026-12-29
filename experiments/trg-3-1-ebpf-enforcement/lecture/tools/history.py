"""Rejoue le parent épinglé, puis recalcule les métriques depuis les exportations."""
from pathlib import Path
import tempfile,hashlib,sys,zipfile,io,subprocess
root=Path(__file__).resolve().parents[1]
def need(v):
    if not v:raise ValueError('history')
def run(*a):
    subprocess.run([sys.executable,'-I','-B',*a],check=True)
with tempfile.TemporaryDirectory() as work:
    z=Path(sys.argv[1]).read_bytes()
    need(hashlib.sha256(z).hexdigest()=='34cb636a4fbf42eff7260e78d1dd770915c54df50355b4ae8d57f0279203294c')
    folder=Path(work)/'C1'
    with zipfile.ZipFile(io.BytesIO(z))as c1:c1.extractall(folder)
    run(folder/'verify.py')
    for f in ('chronology','counterchecks','controls'):
        need((folder/'p2/results'/(f+'.csv')).read_bytes()==(root/'analysis/p2'/(f+'.csv')).read_bytes())
    need((root/'checks/c1_faults.txt').read_bytes()==(folder/'controller/recus.txt').read_bytes())
    run(root/'analysis/other/verify.py','--c1',folder)
    with zipfile.ZipFile(folder/'reference/controle-trg-kind-30.zip')as c30:
        with zipfile.ZipFile(io.BytesIO(c30.read('reference/controle-trg-kind-watch-25.zip')))as c25:
            raw=Path(work)/'observations.jsonl'
            raw.write_bytes(c25.read('export/acquisition/observations/attempts.jsonl'))
            run(root/'analysis/p2/recalculate.py',raw)
