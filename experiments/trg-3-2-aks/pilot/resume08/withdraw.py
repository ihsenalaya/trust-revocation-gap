"""C08 ONLY. Adapt the sealed Pending withdrawal to the running node's complete lineage."""
import argparse
from pathlib import Path
import sys
import types
import json
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import run as u

def helpers():
    src=u.OLD/'withdraw.py'
    s=u.source(src,'e2188681f257ddae7f18ce3d0087b5f8fcd7a946dc3eda58d940cf5a6c3de82e')
    # Preserve the C05 native snapshot/withdrawal hashes. Only the identity
    # guard and the fallback metadata inventory are specific to C08.
    s=u.section(s,'    prior=C05 if attempt==C06','def retained(attempt):', '''    need(attempt==C08, 'attempt')
    return one(s,before,f'.attempt=="{C08}" and .continuation_of=="{C06}" and .interrupted=="{C07}" and .prior_generation==197 and has("retry_of") and .retry_of==null and .revision=="renewal2" and (.agent|endswith("{PENDING}"))')\n''')
    s=s.replace('attempt in (C06,C07)','attempt==C08').replace('pending-once-v1','renewal2')
    s=u.one(s,'(C05 if attempt==C06 else C06)','C06')
    s=u.one(s,"tr=scoped(PILOT/'transport_pending.py','transport_pending')","tr=scoped(HERE/'transport.py','transport08')")
    s=u.one(s,'parent_count=3 if attempt==C06 else 1','parent_count=4')
    s=u.one(s,'gate_count=2 if attempt==C06 else 1','gate_count=3')
    s=u.one(s,'count=2 if attempt==C06 else 3','count=3')
    s=u.one(s,"expected=[pod] if prior=='none' else [pod,prior.split(',')[-1]]","expected=[pod]+prior.split(',')[1:]")
    s=u.one(s,"""('.prior_pods|join(",")' if attempt==C06 else '"none"')""","""'.prior_pods|join(",")'""")
    s=u.one(s,"'[[ $prior =~ ^[0-9a-f-]{36},[0-9a-f-]{36}$ ]]' if attempt==C06 else '[[ $prior == none ]]'",
          "'[[ $prior =~ ^[0-9a-f-]{36},[0-9a-f-]{36},[0-9a-f-]{36}$ ]]'")
    # C07 rolled the target template and left an older RS at replicas=0.
    s=u.one(s,'if attempt==C07:', 'if attempt==C08:')
    m=types.ModuleType('withdraw08')
    m.__file__=str(HERE/'withdraw.py')
    exec(compile(s,'withdraw08.py','exec'),m.__dict__)
    m.PENDING=u.AGENT
    m.C08=u.C08
    verify=m.private
    def private(d,cluster,copies):
        inputs=u.documents(d.parent/(u.C06+'-run'),[(h,h)for h in u.C06_SHA+u.C07_SHA],
                           u.render.read(d/'settings.json')['images']['agent'])
        expected=inputs['predecessor']
        expected['prefix_sha256']=u.sha(u.read(d/'prefix.json',65536))
        u.need(u.load(u.read(d/'retry.json',65536))==expected and
               all(u.render.read(d/(k+'.json'))==inputs[k] for k in ('inventory','settings')),'closure identity')
        return verify(d,cluster,copies)
    m.private=private
    return m

if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--stage',choices=['snapshot','quiesce','access','inspect','kept'],required=True)
    cli.add_argument('--directory',type=Path,required=True)
    cli.add_argument('--cluster-uid',required=True)
    cli.add_argument('--finish',action='store_true')
    for k in ('copies','snap','retire','inventory'):
        cli.add_argument('--'+k,nargs=2,required=k=='copies',default=[])
    print(json.dumps(helpers().prepare(cli.parse_args())))
