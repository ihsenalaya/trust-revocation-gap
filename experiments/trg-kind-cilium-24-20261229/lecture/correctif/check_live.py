"""Read-only lab diagnostic. Requires the private verification locks. No trial or credentials exported."""
import os,sys,ast,concurrent.futures,threading,hashlib,time,datetime,json,tempfile,shutil,subprocess
from pathlib import Path
from src import lab,runner,p2_live as live
def sha(f):return hashlib.sha256(f.read_bytes()).hexdigest()
here=Path(__file__).resolve().parent
def check(ok):
    if not ok:raise RuntimeError('barrière de surveillance')
lease=lab.activate()
lab.verify_inputs()
check(not runner.validate(runner.journal())[1])
prior=sha(lab.J)
check(prior==os.environ['EXPECTED_JOURNAL'])
lab.preflight()
end=[x for x in runner.journal()if x['tag']=='end'][-1]
ns=end['namespace']
check(end['status']=='failed' and end['stage']=='pilot' and ns not in {x['metadata']['name']for x in lab.get('namespaces')['items']})
source=Path(live.__file__)
with tempfile.TemporaryDirectory(dir=lab.ROOT/'tmp')as d:
    p=Path(d)/'continuation/src/p2_live.py'
    p.parent.mkdir(parents=True)
    shutil.copyfile(source,p)
    subprocess.run(['patch','--batch','--fuzz=0','-s','-p1','-i',str(here/'watch.patch')],cwd=d,check=True)
    [fn]=[f for f in ast.parse(p.read_text()).body if getattr(f,'name',None)=='resource_watch']
    env=vars(live).copy()
    exec(compile(ast.Module([fn],type_ignores=[]),'<watch>','exec'),env)
    event=threading.Event()
    streams=live.api_paths(ns)
    with lab.proxy(),concurrent.futures.ThreadPoolExecutor(max_workers=8)as pool:
        initial={k:live.get(v)for k,v in streams.items()}
        check(all(not x['items']for x in initial.values()))
        entries={k:v['metadata']['resourceVersion']for k,v in initial.items()}
        jobs={k:pool.submit(env['resource_watch'],Path(d),k,ns,rv,event)for k,rv in entries.items()}
        try:
            time.sleep(4)
            stop=time.time_ns()
        finally:event.set()
        for job in jobs.values():job.result(timeout=22)
    result=[]
    for k,rv in entries.items():
        f=Path(d)/('watch-'+k+'.jsonl')
        parts=list(map(json.loads,f.read_text().splitlines()))
        for part in parts:
            check(part['rv']==rv and part['rc']==0)
            for ev in part['events']:
                check(ev['type']=='BOOKMARK')
                rv=ev['object']['metadata']['resourceVersion']
        check(parts[-1]['start_ns']>=stop and parts[-1]['end_ns']>=parts[-1]['start_ns'])
        result.append(dict(resource=k,parts=len(parts),last_start_ns=parts[-1]['start_ns']-stop,last_end_ns=parts[-1]['end_ns']-stop,
                           changes=0,rc=0,sha256=sha(f)))
    check(len(result)==8 and prior==sha(lab.J))
    receipt=dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),scope='empty retired namespace and CCNP',journal=prior,
        script=sha(Path(__file__)),patch=sha(here/'watch.patch'),frozen=sha(source),candidate=sha(p),results=result)
    shutil.copytree(d,Path(os.environ['RAW_DEST']))
    with Path(sys.argv[1]).open('x')as file:json.dump(receipt,file,indent=2)
    print('GET watch',len(result),'verified')
