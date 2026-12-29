"""Offline release audit. No cluster, cloud login, image pull, clock adjustment or test server."""
from pathlib import Path
import ast,hashlib,sys,subprocess,os,tempfile
base=Path(__file__).resolve().parents[1]
def check(cond,label):
    if not cond:raise ValueError(label)
def verify():
    hashes=(base/'SHA256SUMS').read_text().splitlines()
    files=[p.relative_to(base).as_posix()for p in base.rglob('*') if p.is_file()and p!=base/'SHA256SUMS']
    check(not any(p.is_symlink()for p in base.rglob('*')),'symlink')
    check(len(files)==len(hashes)and set(files)=={r[66:]for r in hashes},'file inventory')
    for row in hashes:
        path=base/row[66:]
        check(hashlib.sha256(path.read_bytes()).hexdigest()==row[:64],row[66:])
        if path.suffix=='.py':ast.parse(path.read_text())
    print('SHA256',len(hashes),flush=True)
def run(*args,code=0,python=sys.executable):
    out=subprocess.run([python,'-I','-B',*args],cwd=base,stdin=subprocess.DEVNULL)
    check(out.returncode==code,args[0])
def main():
    verify()
    for path in ('plans/local.sha256','deploy/dry.sha256','bridge/freeze.sha256'):
        file=base/path
        subprocess.run(['sha256sum','-c','--quiet',str(file)],cwd=file.parent if file.parent.name!='plans'else base,check=True)
    for x in ('bridge/test_join.py','traffic/test_traffic.py','control/test_render.py','deploy/test_lab.py','monitor/test_monitor.py','orchestrator/test_fsm.py','orchestrator/test_effects.py'):
        run(x)
    for x in ('deploy/test_pki.py','deploy/test_render.py'):
        run(x,python=os.environ.get('PY_CRYPTO','/usr/bin/python3'))
    for x in ('plans/design.py','provenance/images.py','deploy/qualification.py','tools/replay_local.py','bridge/https/replay.py','bridge/join.py'):
        run(x)
    run('control/audit.py','control/envtest.json')
    with tempfile.TemporaryDirectory()as tmp:
        path=Path(tmp)/'monitor.prom'
        run('monitor/collect.py','local','runs',str(path))
        check(path.read_bytes()==(base/'checks/local/metrics.prom').read_bytes(),'metrics')
    run('tools/status.py',code=2)
    verify()
    print('Offline OK. Live coverage NOT_RUN (tools/status.py exit 2).')
if __name__=='__main__':main()
