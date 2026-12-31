"""Independent Fast04 control, preserving the Fast02 barrier and drain reader."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
HERE=Path(__file__).resolve().parent
P=HERE.parent
sys.path[:0]=[str(HERE),str(P/'fast2')]
if hashlib.sha256((P/'fast2/fast2.py').read_bytes()).hexdigest()!='1e8f18b278fa14483f32295784d26750b812128e1c2e609aab736092b55ae265':
    raise ValueError('Fast02 reader drift')
import context_fast4
import fast2 as v2

need,sha,pack,r=v2.need,v2.sha,v2.pack,v2.r
S,U,UNIT,fresh=v2.S,v2.U,v2.UNIT,v2.fresh
ATTEMPT='v32fast04'
STRATUM='p1432-fast-drain-v4'
CONTEXT='30b1d7e8a3b9c825751ff354193bae1221029571e077c3ebd1513f0d54a8944f'
IMAGE='97ae18650cf2e5549b820b35213ff06d3e2f543b633454c735705c91559f3204'
BINARY='f18c5408f263c564a9fc6f849c0daceda31b38dd0f88e47bf6a53054ad688bcd'

def code(lib,binary):
    need(binary==BINARY,'binary-drift')
    files=v2.code(lib,v2.BINARY)
    s=lib.replace_once(files['collect.py'],v2.BINARY,binary)
    s=lib.replace_once(s,'        self.data["early_events"]=[]',
                        '        self.data["scale_samples32"]=[]\n        self.data["early_events"]=[]')
    actor='                    if b"trg32_fast" in line and line.strip().startswith(b"{"):'
    # The envelope includes an embedded observation. Do not feed this into
    # the separate native fence reader. The raw operator log remains intact.
    s=lib.replace_once(s,actor,'''                    if b"trg32_convergence" in line and line.strip().startswith(b"{"):
                        sample=json.loads(line)
                        if sample["event"]=="trg32_convergence":
                            self.data["scale_samples32"].append([stamp(),sample])
                            continue
'''+actor)
    compile(s,'collect.py','exec')
    files['collect.py']=s
    return files

def prechecks(d):
    # Reconstruct the waits from both API transport and operator samples.
    rows=d['scale_samples32']
    need(1<=len(rows)<=3,'observations')
    _,commit=d['commits32'][-1]
    ids=d['restart32']['fast_origin']
    records=[json.loads(line) for line in d['instrument']['transport.jsonl'].splitlines() if line.strip()]
    patch,=[x for x in records if x['method']=='PATCH' and x['path'].endswith('/deployments/p14-work') and
            x['start_ns']>=commit['post'][1] and x['code']==200 and not x['failed']]
    gate=json.loads(d['fences'][0][1])
    points=[]
    def utc(t):
        value=fresh.base.point(t)
        points.extend((value-t[0],value-t[2]))
        return value
    previous=patch['headers_ns']
    utc(commit['post'])
    lag=0
    reads=0
    for pos,(arrival,item) in enumerate(rows):
        pre=utc(item['pre'])
        post=utc(item['post'])
        view=item['fence']
        rs,=view['Sets']
        pods=item['pods']
        need(item['event']=='trg32_convergence' and item['sample']==pos and item['scope_ok'] is True
             and item['deployment_rv'] and item['generation']==commit['generation']
             and item['journal_rv']==commit['rv'] and previous<=pre<=view['UTC']<=post<=gate['UTC']
             and post<=utc(arrival)<=d['fences'][0][0][1] and
             (pos==0 or rows[pos-1][1]['post'][2]+250_000_000-U<=item['pre'][0]),'precheck-order')
        need(view['Event']=='trg31_scale_fence' and view['Deployment']==ids[0] and
             view['Generation']==gate['Generation'] and 0<=view['Observed']<=view['Generation']
             and 0<=view['Live']<=len(pods) and set(pods)==set(ids[3:]) and all(pods.values())
             and rs['UID']==ids[2] and rs['RV'] and 0<=rs['Observed']<=rs['Generation']
             and rs['Generation']>0 and 0<=rs['Desired']<=2,'precheck-scope')
        ready=(view['Observed']==view['Generation'] and rs['Observed']==rs['Generation'] and rs['Desired']==0)
        need(view['Ready'] is ready and (not ready or pos==len(rows)-1) and
             (ready or pos<2 and pos+1<len(rows) or pos==2),'precheck-readiness')
        lag+=int(not ready)
        calls=[x for x in records if pre<=x['start_ns']<=x['headers_ns']<=post]
        rs_path='/apis/apps/v1/namespaces/trg31-hc-u/replicasets'
        expected=(['/apis/apps/v1/namespaces/trg31-hc-u/deployments/p14-work'] if pos else [])+[
             rs_path,'/api/v1/namespaces/trg31-hc-u/pods',rs_path]
        need([x['path'].split('?')[0] for x in calls]==expected and
             all(x['method'] in ('GET','LIST') and x['code']==200 and x['failed'] is False for x in calls),
             'precheck-transport')
        reads+=len(calls)
        previous=post
    need(rows[-1][1]['post'][2]-rows[0][1]['pre'][0]<=S and max(points)-min(points)<=U,'precheck-clock')
    return dict(precheck_samples=len(rows),precheck_lag_samples=lag,precheck_api_reads=reads,
                precheck_elapsed_ns=previous-rows[0][1]['pre'][1],
                patch_ack_to_ready_fence_ns=gate['UTC']-patch['headers_ns'])

def first_proof(d):
    result=v2.first_proof(d)
    result.update(prechecks(d))
    return result

def control(allow_pending):
    edits=[('d["plan"]["attempt"]=="v32fresh01"','d["plan"]["attempt"]=="v32fast04"')]
    if allow_pending:
        edits.append(('else ("failed","applied")','else ("pending",)'))
    module=v2.parent.source_module(P/'fresh/fresh.py',
        '0492a153e601dbd12c24829b6b36e794394e0d07ae778dc180c5667fc8b3489c',edits)
    module.STRATUM,module.ATTEMPT,module.BINARY,module.IMAGE=STRATUM,ATTEMPT,BINARY,IMAGE
    module.unpack=unpack
    if allow_pending:
        quiet,_=module.old_controls()
        snapshots=mod.lifecycle()
        module.old_controls=lambda:(quiet,snapshots)
    return module

mod=v2.compose()
mod.STRATUM,mod.ATTEMPT,mod.BINARY,mod.IMAGE=STRATUM,ATTEMPT,BINARY,IMAGE
mod.CONTEXT,mod.context_fast,mod.code,mod.first_proof=CONTEXT,context_fast4,code,first_proof
mod.challenge=control
identity,render,receipt,verify,cleanup=mod.identity,mod.render,mod.receipt,mod.verify,mod.cleanup
unpack,reader=mod.unpack,mod.reader

def profile():
    return v2.parent.source_module(P/'fast2/profile2.py',
      '40de55851f65b2eb13ba424e21feb9107a21112accc770c9585f3f8fdb4a3c22',
      [(',"v32fast02")',',"v32fast04")'),('if expected=="v32fast02":','if expected=="v32fast04":'),
       ('current["attempt"]=="v32fast02"','current["attempt"]=="v32fast04"'),
       ('"candidate":"v32fast02"','"candidate":"v32fast04"')])

if __name__=='__main__':
    p=argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument('--aks-root',type=Path,default=r.context.AKS)
    for name in ('image-sha','operator-sha','cluster-uid','namespace-uid'):
        p.add_argument('--'+name,required=True)
    opt,tail=p.parse_known_args()
    out=render(opt.aks_root,opt.image_sha,opt.operator_sha,opt.cluster_uid,opt.namespace_uid,tail,sys.stdin.buffer.read())
    print(json.dumps(out,separators=(',',':')))
