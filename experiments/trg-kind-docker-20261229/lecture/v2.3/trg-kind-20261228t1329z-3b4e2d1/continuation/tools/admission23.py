"""Admission P2 sur la cible déjà provisionnée, sous les verrous de reprise."""
from pathlib import Path
import hashlib,json,os,subprocess,sys,time
from src import lab,runner,p2_replay
from tools import p2_bootstrap
def require(condition,text):
    if not condition:raise ValueError(text)
def sha(f):
    return hashlib.sha256(Path(f).read_bytes()).hexdigest()
def measure(readings):
    require(len(readings)==481,'missing observation')
    previous=None
    for i,(u,l,h) in enumerate(readings):
        require(all(type(x) is int for x in (u,l,h)) and l<=h,'invalid interval')
        a,b=u-h,u-l
        require(previous is None or a>previous,'non-monotone')
        if not i:first=a+b
        require(abs(a+b-first-500000000*i)<250000000,'off grid')
        previous=b
    return max(r[2] for r in readings)-min(r[1] for r in readings)
def main():
    lease=lab.activate()
    lab.verify_inputs()
    env=json.loads((lab.ROOT/'protocol.yaml').read_bytes())['amendment']['environment']
    require(lab.LANE=='p2','wrong lane')
    version=subprocess.check_output(['powershell.exe','-NoProfile','-NonInteractive','-Command',
        '(Get-Item "$env:ProgramFiles\\Docker\\Docker\\Docker Desktop.exe").VersionInfo.FileVersion'],timeout=20).decode().strip()
    require(version==env['desktop_build'],'wrong Desktop')
    require([sha(x) for x in (lab.KCFG,lab.ID_FILE,lab.PIN,lab.ROOT/'inventory/p2-bootstrap.jsonl')]==env['identity'],'pinned identity')
    require(lab.preflight()==p2_bootstrap.check_target(),'target mismatch')
    boot=json.loads((lab.ROOT/'inventory/p2-bootstrap.jsonl').read_bytes().splitlines()[-1])
    agents=lab.get('pods','-n','kube-system','-l','k8s-app=cilium')['items']
    require(len(agents)==3 and {p['metadata']['uid'] for p in agents}=={p['uid'] for p in boot['agents']},'Cilium identity')
    for p in agents:
        prefix=['-n','kube-system','exec',p['metadata']['name'],'-c','cilium-agent','--']
        lab.k(*prefix,'cilium-dbg','status','--brief')
        lab.k(*prefix,'hubble','status')
        require(lab.k(*prefix,'hubble','version').decode().startswith('hubble v1.20.6'),'Hubble version')
    for which in ['kindnet','pilot']:
        backup=lab.ROOT.parent/'backup-kindnet' if which=='kindnet' else lab.BASE/'private/kindnet-20261228t1939z/backup-partial-08'
        require(sha(backup/'SHA256SUMS')==env['backups'][which]['manifest'],'backup changed')
        subprocess.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=backup,check=True)
    require(subprocess.check_output(['systemctl','show','systemd-timesyncd','-p','ActiveState','--value']).strip()==b'inactive','time service')
    require(b'#* PHC0' in subprocess.check_output(['wsl.exe','--system','--exec','chronyc','-n','sources'],timeout=20,cwd='/mnt/c'),'PHC0')
    done,pending=runner.validate(runner.journal())
    require(not pending and not (lab.ROOT/'tmp/PAUSE').exists(),'pending')
    plan=json.loads((lab.ROOT/'protocol.yaml').read_bytes())['p2']
    stages=[('pilot',plan[i]) for i in [0,3]]+[('main',t) for t in plan]
    todo=[(s,t) for s,t in stages if (s,t['id']) not in done]
    require(todo,'complete')
    p2_replay.require_admission(*todo[0])
    src=Path('/sys/devices/system/clocksource/clocksource0/current_clocksource')
    clock=src.read_text().strip()
    prior=sha(lab.J)
    proof=Path(os.environ['TRG_CLOCK_RECEIPT'])
    require(proof.resolve()==proof and proof.parent==lab.ROOT.parent/'tmp' and proof.stat().st_size==0,'wrong destination')
    seq=[]
    t=time.monotonic_ns()
    for i in range(481):
        time.sleep(max(0,(t+250000000*i-time.monotonic_ns())/1e9))
        a=time.monotonic_ns();u=time.time_ns();b=time.monotonic_ns()
        seq.append((u,u-b,u-a))
    span=max(x[2] for x in seq)-min(x[1] for x in seq)
    try: cadence=(span==measure(seq))
    except ValueError:cadence=False
    stable=clock==src.read_text().strip()=='tsc' and prior==sha(lab.J)
    ok=span<=5000000 and stable and cadence
    with proof.open('r+') as f:
        json.dump(dict(clock=clock,span_ns=span,accepted=ok,journal=prior,readings=seq,
                    cadence=cadence,stable=stable,protocol=sha(lab.ROOT/'protocol.yaml')),f)
        f.flush();os.fsync(f.fileno())
    print('Amplitude UTC moins monotone en ms',span/1e6,flush=True)
    if not ok:sys.exit(75)
if __name__=='__main__':main()
