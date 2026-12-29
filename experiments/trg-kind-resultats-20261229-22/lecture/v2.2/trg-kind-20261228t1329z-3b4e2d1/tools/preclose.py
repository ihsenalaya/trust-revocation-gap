"""Read-only evidence gate for the explicit close action. Never launches teardown."""
from pathlib import Path
import hashlib,sys,os,subprocess,tempfile,json,time
import filter_22 as filter_21
ROOT=Path(__file__).resolve().parents[1]
def sha(path):
    if path.resolve()!=path:raise ValueError("linked journal or receipt")
    return hashlib.sha256(path.read_bytes()).hexdigest()
def journal():
    path=ROOT/'continuation/logs/attempts.jsonl'
    return sha(path) if path.exists() else 'absent'
def proof(lane):
    if lane not in ('kindnet','p2'):raise ValueError('bad lane')
    return ROOT/'tmp'/('preclose-'+lane+'.json')
def rerun(lane):
    before=journal()
    proto=filter_21.load(ROOT/'protocol.yaml')
    with tempfile.TemporaryDirectory(dir=ROOT/'tmp')as temp:
        path=Path(temp)/'report.json'
        with path.open('xb') as f:
            p=subprocess.run([sys.executable,'-B',str(ROOT/'tools/complete.py')],stdout=f,cwd=ROOT)
        if p.returncode not in (0,2):raise ValueError("private replay failed")
        result=filter_21.evaluate(proto,json.loads(path.read_bytes(),object_pairs_hook=filter_21.unique_pairs),lane)
        if not result["couverture_voie_suffisante"] or before=='absent':raise ValueError("partial coverage or missing journal")
        if lane=='p2' and (p.returncode!=0 or not result["couverture_globale_complete"]):raise ValueError('partial overall coverage')
        if before!=journal():raise ValueError('journal changed during replay')
        return dict(journal=before,protocol=filter_21.pin(),lane=lane,report=sha(path))
def require_fresh(lane):
    file=proof(lane)
    if file.resolve()!=file:raise ValueError('unexpected link')
    d=json.loads(file.read_bytes())
    if (d["journal"]!=journal() or d["journal"]=='absent' or d["lane"]!=lane or
        d["protocol"]!=filter_21.pin() or not 0<=time.monotonic()-d["monotonic"]<=3600 or
        d["boot"]!=sha(Path('/proc/sys/kernel/random/boot_id'))):
        raise ValueError("stale coverage certificate")
def verify_kindnet_closed():
    receipt=ROOT/'continuation/inventory/cleanup.json'
    if receipt.resolve()!=receipt:raise ValueError("linked cleanup")
    d=json.loads(receipt.read_bytes())
    if not (d["kind_removed"] is True and d["control_uid_match"] is True and not d["credential_file_remaining"]
            and not d["volumes_remaining"] and not d["campaign_namespaces"] and not d["remaining_assessments"]):
        raise ValueError("kindnet closure not proved")
    backup=ROOT/'backup-kindnet'
    if backup.resolve()!=backup:raise ValueError("linked backup")
    if not (backup/'SHA256SUMS').is_file():raise ValueError("backup absent")
    subprocess.run(['sha256sum','--quiet','-c','SHA256SUMS'],check=True,cwd=backup)
    rerun('kindnet')
    if subprocess.check_output(['docker','ps','-aq','--filter','label=io.x-k8s.kind.cluster=trg-suite-3b4e2d1']).strip():
        raise ValueError("kindnet containers remain")
def main():
    if sys.argv[1:]==['before-p2']:
        verify_kindnet_closed()
        return
    lane=sys.argv[1]
    d=rerun(lane)
    d.update(monotonic=time.monotonic(),boot=sha(Path('/proc/sys/kernel/random/boot_id')))
    with tempfile.NamedTemporaryFile(mode='w',dir=ROOT/'tmp',delete=False)as f:
        json.dump(d,f)
        f.flush();os.fsync(f.fileno())
    os.replace(f.name,proof(lane))
    require_fresh(lane)
if __name__=='__main__':main()
