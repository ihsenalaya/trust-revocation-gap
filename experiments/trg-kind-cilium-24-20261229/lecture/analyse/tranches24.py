"""Execute in original order with verified incremental private backups. No retry loop."""
from pathlib import Path
import os,json,hashlib,time,sys,shutil,subprocess
from src import runner,lab
from src.lab import ok

def sha(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def checkpoint():
    lab.verify_inputs()
    reg=runner.journal()
    done,pending=runner.validate(reg)
    ok(not pending and reg and reg[-1]['tag']=='replayed','incomplete attempt')
    for r in done.values():runner.replay(r)
    anchor=sha(lab.J)
    root=lab.ROOT.parent.parent/'points'
    root.mkdir(exist_ok=True,mode=0o700)
    dest=root/anchor
    if dest.exists():
        subprocess.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=dest,check=True)
        return
    prev=sorted((r for r in root.iterdir() if (r/'receipt.json').is_file()),key=lambda r:r.stat().st_mtime_ns)
    files=sorted(f for sub in ('logs','raw','pilots','inventory') for f in (lab.ROOT/sub).rglob('*') if f.is_file())
    size=sum(f.stat().st_size for f in files)
    ok(lab.check_space()[0]>1500+size//2**20,'backup margin')
    dest.mkdir(mode=0o700)
    with (dest/'SHA256SUMS').open('x')as file:
        for f in files:
            rel=f.relative_to(lab.ROOT)
            ok(f.resolve()==f,'unsafe evidence link')
            q=dest/rel
            q.parent.mkdir(exist_ok=True,parents=True)
            h=sha(f)
            if prev and (prev[-1]/rel).is_file() and sha(prev[-1]/rel)==h:
                os.link(prev[-1]/rel,q)
            else:
                shutil.copyfile(f,q)
            ok(sha(q)==h,'backup mismatch')
            print(h,'',str(rel),file=file)
        file.flush();os.fsync(file.fileno())
    subprocess.run(['sha256sum','-c','--quiet','SHA256SUMS'],cwd=dest,check=True)
    ok(anchor==sha(lab.J)==sha(dest/'logs/attempts.jsonl'),'journal changed')
    with (dest/'receipt.json').open('x')as f:
        json.dump(dict(protocol=sha(lab.ROOT/'protocol.yaml'),terminal=len(done),main=sum(k[0]=='main'for k in done),
            journal=anchor,files=len(files),bytes=size,manifest=sha(dest/'SHA256SUMS'),verified=True),f)
        f.flush();os.fsync(f.fileno())
    print('point',len(done),len(files),size,anchor[:10],flush=True)

def main():
    lock=lab.activate();lab.verify_inputs()
    start=int(sys.argv[1])
    plan=json.loads((lab.ROOT/'protocol.yaml').read_bytes())['p2']
    done,pending=runner.validate(runner.journal())
    ok(not pending and all(('pilot',k)in done for k in ('p2-plan-01','p2-plan-04')),'incomplete pilots')
    from src.p2_replay import require_admission
    todo=[t for t in plan if ('main',t['id'])not in done]
    ok(todo,'no remaining slots')
    require_admission('main',todo[0])
    checkpoint()
    for b in range(10):
        remain=43200-(int(time.time())-start)
        if remain<=480:raise SystemExit(75)
        tasks=plan[4*b:4*b+4]
        ok(len(set(t['block']for t in tasks))==1,'block order drift')
        if all(('main',t['id'])in done for t in tasks):continue
        runner.launch('main',tasks,remain)
        checkpoint()
        print('block',b+1,'/ 10',lab.check_space(),flush=True)
if __name__=='__main__':main()

