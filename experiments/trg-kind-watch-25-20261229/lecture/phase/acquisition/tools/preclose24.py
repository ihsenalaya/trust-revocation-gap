"""Read-only enforcement for the dedicated 2.5 acquisition. Only guards native teardown."""
import hashlib,json,time,sys,subprocess
from pathlib import Path
C=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(C/'continuation'))
from src import lab,runner
from src.gate24 import qualify
def digest(f):
    lab.ok(f.resolve()==f,'linked receipt')
    return hashlib.sha256(f.read_bytes()).hexdigest()
def require_fresh(lane):
    lab.ok(lab.ROOT==C/'continuation' and lane==lab.LANE=='p2' and C.parent.name=='acquisition','phase')
    lab.verify_inputs()
    p=json.loads((C/'protocol.yaml').read_bytes());qualify(p)
    proof=C/'tmp/preclose-p2.json'
    lab.ok(proof.is_file() and proof.resolve()==proof,'missing completion')
    cert=json.loads(proof.read_bytes())
    lab.ok(digest(lab.J)==cert['journal'] and cert['protocol']==digest(C/'protocol.yaml') and
       cert['boot']==digest(Path('/proc/sys/kernel/random/boot_id')) and 0<=time.monotonic()-cert['monotonic']<=3600
       and cert['matches']==42 and cert['public_replay'] and cert['global']==420 and cert['controls']==39
       and cert['qualifications']==16 and cert['prior']==lab.J24,'no fresh coverage')
    reg=runner.journal()
    done,pending=runner.validate(reg)
    target=[('pilot',p['p2'][i]['id']) for i in [0,3]]+[('main',t['id']) for t in p['p2']]
    lab.ok(list(done)==target and not pending,'coverage')
    for i,rec in enumerate(done.values()):
        row=runner.replay(rec)
        lab.ok(rec['protocol']==cert['protocol'] and row['phase']=='acquisition'
          and row['version']=='2.5-kind' and row['status'] in runner.TERMINAL,'invalid evidence')
        if i<2:lab.ok(row['status']=='ok' and row['p2']==('POLICY_BLOCK_OBSERVED','CONTROL_OK')[i],'pilots')
        lab.ok(len([x for x in reg if x['tag']=='replayed' and x['attempt']==rec['attempt']])==1,'replay receipt')
    save=C/'backup-p2'
    lab.ok(digest(save/'SHA256SUMS')==cert['manifest'] and digest(save/'logs/attempts.jsonl')==cert['journal']==digest(lab.J),'backup provenance')
    subprocess.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=save,check=True)

