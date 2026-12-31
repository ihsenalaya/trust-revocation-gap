"""Private closure after two remote archive re-reads. No unlink fallback on retirement failure."""
import argparse,sys,types,json
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import build_live as l
from build_live import P,OLD,A,B,mod,one,need,tag,scope,read,sha,prep
SECOND=P/'second'
def checked(p,h):return mod(p,prep.pinned(p,h))
def helper(n,generation,agent):
    x=checked(OLD/'withdraw.py','7ab557090a795ee4bfc775f3747358fdae5f5b5feafbe87b9af9f505c7d4f94d')
    two=n==12
    need(n in (11,12) and generation>0,'close session')
    a=tag(n)
    q=x.helper()
    q.C06=tag(21-n)
    q.C08=a
    q.PENDING='/'+l.image(agent).split('/',1)[1]
    q.loader10=types.SimpleNamespace(make=lambda i:(None,None,l.parts(i)))
    q.RUN=scope(n)
    q.c.RUN=q.RUN
    q.c.identify=l.parts(n).identify
    if two:
        q.r=l.m.signed
        q.signed=q.r.verify
    # Bind the original pending helper to the same scope as the live loader.
    cbase=prep.pinned(P/'pending/withdraw.py','e2188681f257ddae7f18ce3d0087b5f8fcd7a946dc3eda58d940cf5a6c3de82e')
    src=cbase[cbase.index('def private('):cbase.index('def native(')]
    src=one(src,'attempt in (C06,C07)','attempt==C08')
    src=one(src,'(C05 if attempt==C06 else C06)','C06')
    src=src.replace('pending-once-v1','live120')
    src=one(src,"tr=scoped(PILOT/'transport_pending.py','transport_pending')","tr=loader10")
    unsigned={}
    exec(compile(src,'private binding','exec'),q.__dict__,unsigned)
    def local(d,cluster,copies):
        need(l.number(d)==n and all((d/k).read_bytes()==v for k,v in l.bound(d).items()),'startup evidence')
        return unsigned['private'](d,cluster,copies)
    q.private=local
    # For B, CAS checks use the exact B deployment and policies, including every projected technical template.
    sw=checked(SECOND/'withdraw.py','2edf76b18625461524c49dfff35fa6b7ec31bc8d41f42ff3771af36cedbe8216')
    if two:
        q.retire_script=sw.native('retire.sh')
        body=cbase[cbase.index('def prepare('):cbase.index("if __name__=='__main__':")]
        body=one(body,"inputs['retire.sh']=checked(PILOT/'retire.sh',c.PIN['retire.sh']).encode()","inputs['retire.sh']=retire_script")
        body=one(body,'inputs=c.inspect(snapshot,anchors,h)',"inputs=c.inspect(snapshot,anchors,h)\n        inputs['prefix.json']=read(d/'prefix.json',131072)")
        exec(compile(body,'alternate target closure','exec'),q.__dict__)
    parent_native=q.native
    def native(d,k,attempt):
        need(attempt==a,'wrong trial')
        if not two:
            data=parent_native(d,k,a).decode().replace('renewal120','live120')
            data=one(data,'.prior_generation==233',f'.prior_generation=={generation}')
        else:
            data=sw.native(k).decode()
            data=one(data,'.attempt==$r and .revision=="renewal2-independent"',
                     f'.attempt=="{a}" and .continuation_of=="{B}" and .prior_generation=={generation} and .revision=="live120"')
        return data.encode()
    q.native=native
    old_retained=q.retained
    def retained(attempt):
        need(attempt==a,'attempt')
        files=old_retained(a)
        # Host A has C04/C05/C06/C08/C10; C04 never wrote a gate. B only has C09.
        count,gates,refs,offset=(2,2,7,0) if two else (6,5,6,1)
        p=files['inspect_pins.py']
        src=p.decode().replace('len(history)!=4',f'len(history)!={count-1}')
        src=src.replace("prior.split(',')[1:]",f"prior.split(',')[{offset}:]")
        src=src.replace("gates['count']==4",f"gates['count']=={gates}").replace("folder.get('count')==5",f"folder.get('count')=={count}")
        compile(src,'retained metadata','exec')
        files['inspect_pins.py']=src.encode()
        for k in ('inspect.sh','access.sh'):
            s=one(files[k].decode(),sha(p),sha(src.encode()))
            s=s.replace('renewal120','live120')
            s=one(s,'.prior_generation==233',f'.prior_generation=={generation}')
            s=one(s,'(.prior_pods|length)==4 and (.prior_pods|unique|length)==4)|.prior_pods|join(",")',
                  f'(.prior_pods|length)=={refs} and (.prior_pods|unique|length)=={refs})|'+
                  ('.prior_pods[-1]' if two else '(.prior_pods[:4]+[.prior_pods[-1]])|join(",")'))
            s=one(s,','.join(['[0-9a-f-]{36}']*4),','.join(['[0-9a-f-]{36}']*(count-1)))
            if k=='access.sh':
                s=one(s,'.probe.first.gates.count==4',f'.probe.first.gates.count=={gates}')
                s=one(s,'.probe.first.pins.trg32.count==5',f'.probe.first.pins.trg32.count=={count}')
            if two:
                s=sw.l.labels(s)
                s=one(s,'[[ $run == '+A,'[[ $run == '+B)
                s=one(s,'and .name=="target-b" and .replicas==0','and .name=="target" and .replicas==0')
                s=one(s,'$sibling[0].labels["trg32.io/pilot"]=="'+B+'"','$sibling[0].labels["trg32.io/pilot"]=="'+A+'"')
                s=one(s,'.owner[0].name=="target-b" and .owner[0].controller==true and .owner[0].uid==$sibling[0].uid',
                         '.owner[0].name=="target" and .owner[0].controller==true and .owner[0].uid==$sibling[0].uid')
                s=one(s,'.owner[0].name=="target" and .owner[0].uid==$i[0].workload_uid',
                         '.owner[0].name=="target-b" and .owner[0].uid==$i[0].workload_uid')
                s=one(s,'["trg31.io/target"]=="target"','["trg31.io/target"]=="target-b"')
                s=sw.zero(s) if k=='access.sh' else one(s,'get deployment target -o','get deployment target-b -o')
            files[k]=s.encode()
        return files
    q.retained=retained
    return q

if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--stage',choices=['snapshot','quiesce','access','inspect','kept'],required=True)
    cli.add_argument('--directory',type=Path,required=True)
    cli.add_argument('--cluster-uid',required=True)
    cli.add_argument('--finish',action='store_true')
    for k in ('copies','snap','retire','inventory'):
        cli.add_argument('--'+k,nargs=2,required=k=='copies',default=[])
    o=cli.parse_args()
    t=read(o.directory/'retry.json')
    print(json.dumps(helper(l.number(o.directory),t['prior_generation'],t['agent']).prepare(o)))
