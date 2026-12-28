"""Wait on a bounded tmux run. Retry only a known, recovered measurement incident once."""
from pathlib import Path
import sys,json,time,subprocess,re,fcntl
C=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(C))
from src import lab
from monitor import view

def recoverable(info,events):
    if info['exit']!=1 or info['last']!='clean':return False
    if len(events)<3:return False
    end,clean=events[-2:]
    if end['tag']!='end' or end.get('stage')!='main' or end['status']!='invalid' or end['namespace']!=clean['namespace']:return False
    if sum(1 for x in events if x['tag']=='start' and x['stage']=='main' and x['trial']==end['trial'])!=1:return False
    if info['error']=='ValueError: kubelet stats unavailable: deadline':return end['plan']['exp']=='p3'
    if info['error']=='RuntimeError: p14: binding_failed:bind_identity':return end['plan']['exp'] in ['p1','p4']
    return False

def run(seconds):
    deadline=time.monotonic()+seconds
    watch=(C/'tmp/supervisor.lock').open('a')
    fcntl.flock(watch,fcntl.LOCK_EX|fcntl.LOCK_NB)
    while True:
        job=(C/'tmp/active').read_text().strip()
        lab.ok(re.fullmatch(r'[0-9]{8}T[0-9]{6}Z-[0-9]+',job),'job id')
        receipt=C/'logs'/('run-'+job+'.exit')
        while not receipt.exists() and time.monotonic()<deadline:time.sleep(8)
        row=view()
        print(json.dumps(row),flush=True)
        if time.monotonic()>=deadline or not row['exit']:return
        events=[json.loads(line) for line in lab.J.read_text().splitlines()]
        if not recoverable(row,events) or (C/'tmp/PAUSE').exists():return
        time.sleep(8)
        lease=lab.activate()
        lab.verify_inputs()
        lab.preflight()
        lab.ok(job==(C/'tmp/active').read_text().strip(),'session changed')
        lab.ok(not (C/'tmp/PAUSE').exists(),'pause')
        for node in [lab.NAME+'-worker',lab.NAME+'-worker2']:
            stats=json.loads(lab.k('get','--raw','/api/v1/nodes/'+node+'/proxy/stats/summary?only_cpu_and_memory=true'))
            lab.ok(stats['node']['nodeName']==node and stats['node']['cpu'] and stats['node']['memory'],'node statistics')
            lab.ok(lab.cmd(['docker','exec',node,'crictl','ps','-o','json']).strip() and
                   lab.cmd(['docker','exec',node,'cat','/proc/1/stat']).startswith(b'1 ('),'runtime observation')
        lab.write(C/'logs/recovery.jsonl',dict(stopped=row,at=lab.stamp(),checks='preflight, hashes, node stats, CRI and procfs',action='single retry'))
        lease.close()
        subprocess.run(['bash','tools/session.sh'],cwd=C,check=True,timeout=90)
        time.sleep(4)
        lab.ok(job!=(C/'tmp/active').read_text().strip(),'no new job')
if __name__=='__main__':run(min(7200,max(0,int(sys.argv[1]))))
