"""Read the ledger and the termination receipt. No Kubernetes or Docker writes."""
import time,sys,shutil,json
from pathlib import Path
C=Path(__file__).resolve().parents[1]
def view():
    job=(C/'tmp/active').read_text().strip()
    log=C/'logs'/('run-'+job+'.log')
    receipt=log.with_suffix('.exit')
    events=[json.loads(line) for line in (C/'logs/attempts.jsonl').read_text().splitlines() if line.endswith('}') and line.startswith('{')]
    current=[r for r in events if r.get('stage')=='main']
    completed={r['trial'] for r in current if r['tag']=='end' and r['status'] in ['ok','failed','censored']}
    counts={exp:len({r['trial'] for r in current if r['trial'] in completed and r['plan']['exp']==exp}) for exp in ['p1','p3','p4','p5']}
    status=dict(total=len(completed),counts=counts,invalid=sum(r.get('status')=='invalid' for r in current),
          last=events[-1]['tag'],trial=current[-1]['trial'] if current else None,utc=events[-1]['utc'],
          disk_MiB=shutil.disk_usage(C).free//2**20,job=job,exit=int(receipt.read_text()) if receipt.exists() else None)
    if status['exit']: status['error']=log.read_text().splitlines()[-1][:160]
    return status
if __name__=='__main__':
    deadline=time.monotonic()+(int(sys.argv[1]) if len(sys.argv)>1 else 0)
    while True:
        row=view()
        if row['exit'] is not None or time.monotonic()>=deadline:
            print(json.dumps(row));sys.exit(row['exit'] or 0)
        time.sleep(5)
