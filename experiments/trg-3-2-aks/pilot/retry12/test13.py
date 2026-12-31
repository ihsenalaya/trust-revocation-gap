"""Read-only local tests. No credentials, writes, synthetic receipts or cluster calls."""
from pathlib import Path
import argparse,sys,re,subprocess
sys.path.insert(0,str(Path(__file__).resolve().parent))
import build13 as b
import replay13 as replay
import close13

def exercise(work,syntax,emit):
    d=work/(b.RETRY+'-run')
    c,i,p,t=b.origin(d)
    src=work/'v32/experiments/trg-3-1-ebpf-enforcement/lecture/verifier'
    if not src.is_dir():src=b.P.parents[1]/'trg-3-1-ebpf-enforcement/lecture/verifier'
    m={'__name__':'plan_b','__file__':str(src/'plan.py')}
    raw=b.pin(work/(b.B+'-run')/'plan.py',b.PLAN)
    exec(compile(raw,'pinned observer generator','exec'),m)
    pods={k:b.read(d/'log-drive'/(k+'.json')) for k in ('client','target','witness','observer')}
    from time import time_ns
    now=time_ns()
    spec=dict(run=b.TRIAL,backend='C',generation=193,image=c['images']['probe'],duration_s=216,
              assessment_uid=i['assessment_uid'],workload_uid=i['workload_uid'],start_ns=now+100*10**9)
    plan,objects=m['generate'](spec,pods,now)
    assert plan['run']==b.TRIAL and len(objects)==3 and all(x['metadata']['name']=='trg31-probes-b' for x in objects.values())
    denied=b.read(d/'reassembled/capture/target.json')
    try:m['generate'](spec,dict(pods,target=denied),now)
    except ValueError:pass
    else:raise ValueError('restarted target accepted')
    docs=b.scripts(d,192)
    ps=docs['Steps13.ps1'].decode()
    if emit:
        print(ps)
        return
    assert ps.count(b.PLAN)==2 and 'trg32-pilot-c-09-run/plan.py' in ps and 'transport13.parts(13)' in ps
    assert ps.count(' -ne 192')==2 and 'log-drive-b' not in ps and 'Steps12' not in ps
    assert '{'+'}'==('{}\n').strip() and docs['start.sh'].count(br'"{}\n"')==2 and docs['drive.sh'].count(br'"{}\n"')==3
    assert 'raw.strip()not in' in (src/'evidence.py').read_text('utf-8')
    drv=docs['drive.sh']
    assert drv.count(b'issue revoked')==2 and drv.count(b'issue trusted')==1 and b'duration_s:216' in drv and b'sleep_until 146' in drv
    for name in ('drive.sh','capture.sh','attach.sh','read-part.sh'):
        assert b.TRIAL.encode() in docs[name] and b.RETRY.encode() not in docs[name]
    parts=b.parts(13)
    parent=d/'reassembled/parts.jsonl'
    try:parts.records(parent.read_bytes())
    except ValueError:pass
    else:raise ValueError('wrong fragment identity')
    loader=replay.reader()
    reader=loader.reader(13,'0'*64,{})
    assert reader.expected_run==b.TRIAL and reader.attempt=='C13'
    root,_=close13.load()
    closure=root.helper(13,192,t['agent'])
    texts=closure.retained(b.TRIAL)
    for k in ('close.sh','close-snapshot.sh'):
        texts[k]=closure.native(d,k,b.TRIAL)
    for name,body in texts.items():
        if name.endswith('.sh'):
            assert b'.prior_generation==192' in body and b'.retry_of=="trg32-pilot-c-12"' in body and b.TRIAL.encode() in body
    assert b'len(history)!=2' in texts['inspect_pins.py'] and b'.prior_pods[-2:]' in texts['inspect.sh']
    if syntax:
        for name,body in {**docs,**texts}.items():
            if name.endswith('.sh'):
                cmd=['bash','-n'] if sys.platform!='win32' else ['wsl.exe','-d','Ubuntu-22.04','--','bash','-n']
                subprocess.run(cmd,check=True,input=body)
    print('C13: initial Pods admitted, restarted target rejected, B only, scripts/reader/transport OK')

if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('work',type=Path)
    parser.add_argument('--syntax',action='store_true')
    parser.add_argument('--emit-ps',action='store_true')
    opt=parser.parse_args()
    exercise(opt.work,opt.syntax,opt.emit_ps)
