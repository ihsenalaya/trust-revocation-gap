"""Interrupt the real pre-signal pilot exactly once, check cleanup, then resume."""
import time,os,json,subprocess as sp,sys
from pathlib import Path
C=Path(__file__).resolve().parents[1]
os.chdir(C)
def attempts():return [json.loads(x) for x in Path('logs/attempts.jsonl').read_text().splitlines()]
cmd=[sys.executable,'-B','-m','src.runner','pilot','p4-grace0']
before={r['attempt'] for r in attempts() if r.get('trial')=='p4-grace0' and r['tag']=='start'}
assert not any(r.get('trial')=='p4-grace0' and r.get('status')=='ok' for r in attempts())
p=sp.Popen(cmd)
end=time.monotonic()+80
while p.poll() is None and time.monotonic()<end:
    paths=[f for f in Path('pilots').glob('pilot-p4-grace0-*/raw.jsonl') if f.parent.name not in before]
    if paths and '"probe":"control_start"' in paths[0].read_text().replace(' ',''):
        p.terminate()
        break
    time.sleep(.1)
rc=p.wait(timeout=170)
print('interruption',rc,flush=True)
assert rc==143
old=next(r for r in attempts() if r['tag']=='end' and r['trial']=='p4-grace0' and r['attempt'] not in before)
assert old['status']=='invalid' and any(r['tag']=='clean' and r['namespace']==old['namespace'] for r in attempts())
sp.run([sys.executable,'-B','-m','src.runner','recover'],check=True)
sp.run(cmd,check=True)
new=next(r for r in attempts() if r.get('retry_of')==old['attempt'] and r['tag']=='start')
assert new['attempt']!=old['attempt']
sp.run(cmd,check=True)
assert len([r for r in attempts() if r.get('trial')=='p4-grace0' and r['tag']=='start'])==len(before)+2
print('resume and idempotence ok',flush=True)
