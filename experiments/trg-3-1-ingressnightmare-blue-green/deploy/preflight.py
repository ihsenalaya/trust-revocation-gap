"""Read-only WSL measurements. A local pass alone never authorizes a live target."""
import argparse,hashlib,os,json,subprocess,shutil,time,sys,datetime
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def cmd(*args):
    return subprocess.check_output(args,timeout=18,stdin=subprocess.DEVNULL,text=True).strip()
def need(x,reason):
    if not x:raise ValueError(reason)
def clock(samples):
    need(len(samples)==481 and all(len(r)==3 and all(type(z)is int for z in r) and r[0]<=r[2]for r in samples),'clock samples')
    need(all(0<b[0]-a[2]<500_000_000 for a,b in zip(samples,samples[1:])),'clock continuity')
    need(samples[-1][2]-samples[0][0]>=120_000_000_000,'duration')
    span=max(u-a for a,u,b in samples)-min(u-b for a,u,b in samples)
    need(span<=5_000_000,'clock instability')
    return span
def sample(dest):
    with dest.open('x')as f:
        start=time.monotonic_ns()+10_000_000
        for i in range(481):
            time.sleep(max(0,(start+250_000_000*i-time.monotonic_ns())/1e9))
            r=[time.monotonic_ns(),time.time_ns(),time.monotonic_ns()]
            f.write(json.dumps(r)+'\n')
            f.flush()
        os.fsync(f.fileno())
    return clock([json.loads(l)for l in dest.read_text().splitlines()])
def audit(root):
    health=json.loads((ROOT/'plans/protocol.json').read_bytes())['health']
    def free(p):return shutil.disk_usage(p).free//(1024**2)
    clusters=cmd('kind','get','clusters').splitlines()
    docker=cmd('docker','system','df','--format','{{.Type}} {{.TotalCount}} {{.Active}} {{.Reclaimable}}').splitlines()
    c=free('/mnt/c')
    mem=int(next(k.split()[1] for k in Path('/proc/meminfo').read_text().splitlines() if k.startswith('MemAvailable:')))//1024
    return dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),kind_clusters=len(clusters),
        candidate_count=sum(n.startswith('trg31-bg-') for n in clusters),docker=docker,engine=cmd('docker','version','--format','{{.Server.Version}}'),
        windows_mib=c,new_cilium_deficit_mib=max(0,health['new_cilium_mib']-c),
        floor_headroom_mib=c-health['free_host_floor_mib'],memory_mib=mem,results_mib=free(root),
        local_ok=mem>=health['memory_mib']and c>=health['free_host_floor_mib'] and free(root)>=health['results_mib'],
        allowed_by_local_check_alone=False)
if __name__=='__main__':
    os.umask(0o077)
    ap=argparse.ArgumentParser()
    ap.add_argument('--clock',type=Path)
    opt=ap.parse_args()
    state=audit(Path.cwd())
    if opt.clock and state['local_ok']:state['diagnostic_clock_span_ns']=sample(opt.clock)
    print(json.dumps(state,indent=2))
    if not state['local_ok'] or state['candidate_count']!=1:sys.exit(75)

def free_space(root):
    h=json.loads((ROOT/'plans/protocol.json').read_bytes())['health']
    mem=int(next(k.split()[1] for k in Path('/proc/meminfo').read_text().splitlines() if k.startswith('MemAvailable:')))//1024
    return (shutil.disk_usage('/mnt/c').free//2**20>=h['free_host_floor_mib']
            and shutil.disk_usage(root).free//2**20>=h['results_mib'] and mem>=h['memory_mib'])
