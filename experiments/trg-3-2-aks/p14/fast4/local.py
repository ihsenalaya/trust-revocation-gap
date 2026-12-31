"""Local private rendering or replay. No Kubernetes or storage access, no secret output."""
import argparse
import base64
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import fast4 as f
import fast3 as prior
need=f.need

def strict(items):
    result={}
    for k,v in items:
        need(k not in result,'duplicate')
        result[k]=v
    return result

def plan(obj):
    m,=[x for x in obj['items'] if x['kind']=='ConfigMap' and x['metadata']['namespace']=='trg-q1']
    return json.loads(m['data']['input.json'],object_pairs_hook=strict)

def checked(args):
    old=json.loads(args.prior.read_bytes(),object_pairs_hook=strict)
    original=plan(old)
    need(original['unit']==f.UNIT and original['attempt']==prior.ATTEMPT and
         original['retry_of']==prior.PREVIOUS,'not-fast03')
    nodes=original['nodes']
    cid,nid=original['cluster_uid'],original['namespace_uid']
    common=['--unit',f.UNIT,'--registry',original['registry'],'--nodes',*nodes]
    src=args.template.read_bytes()
    with tempfile.TemporaryDirectory() as tmp:
        proof=Path(tmp)/'proof'
        proof.write_bytes(base64.b64decode(original['retry_proof']['clock_b64'],validate=True))
        restored=prior.render(args.aks_root,prior.IMAGE,prior.BINARY,cid,nid,
            ['--clock-proof',str(proof),'--attempt',prior.ATTEMPT,'--retry-of',prior.PREVIOUS,*common],src)
        need(restored==old,'prior-manifest')
    bundle=f.render(args.aks_root,f.IMAGE,f.BINARY,cid,nid,['--attempt',f.ATTEMPT,*common],src)
    expected=plan(bundle)
    mutable={'attempt','retry_of','retry_proof','build_inputs','collector_image','fixed_binary','version','scripts'}
    red=lambda x:{k:v for k,v in x.items() if k not in mutable}
    need(red(expected)==red(original) and expected['retry_of'] is None and 'retry_proof' not in expected and
         expected['attempt']==f.ATTEMPT and expected['version']==f.STRATUM and
         set(expected['scripts'])==set(original['scripts']) and
         {k for k in expected['scripts'] if expected['scripts'][k]!=original['scripts'][k]}=={'collect.py'},'plan')
    need(len(bundle['items'])==len(old['items'])==16,'object-count')
    # The only non-collector difference is the unique attempt label and object names.
    def normalized(obj,attempt):
        out=json.loads(f.pack(obj).decode().replace(attempt,'attempt'))
        for x in out['items']:
            if x['metadata']['namespace']!='trg-q1':continue
            if x['kind']=='ConfigMap':
                for key in ('input.json','collect.py'):x['data'].pop(key)
            if x['kind']=='Pod':x['spec']['containers'][0].pop('image')
        return out
    need(normalized(bundle,f.ATTEMPT)==normalized(old,prior.ATTEMPT),'unexpected-object-change')
    return bundle,expected

def review(a,b,bundle,root):
    expected=plan(bundle)
    args=(a,b,f.UNIT,f.ATTEMPT,f.BINARY,f.IMAGE,expected['cluster_uid'],expected['namespace_uid'],root)
    _,_,data,result=f.unpack(*args)
    need(data['plan']==expected,'different-input')
    ticket=f.receipt(*args)
    if result['status']=='invalid':
        return dict(status='invalid',stage=result.get('stage'),counts_towards_p14=False),ticket
    summary=f.verify(*args)
    report=dict(result=summary,projection=None)
    if summary['status']=='ok' and summary['restart_collection']=='recorded' and summary['replacement_test']=='PASS':
        with contextlib.redirect_stdout(io.StringIO()):
            report['projection']=f.profile().project(f,args,summary)
    return report,ticket

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('mode',choices=('render','check','review'))
    for k in ('aks-root','prior','template','manifest'):parser.add_argument('--'+k,type=Path,required=True)
    parser.add_argument('--copies',type=Path,nargs=2)
    args=parser.parse_args()
    expected,inputs=checked(args)
    if args.mode=='render':
        with args.manifest.open('xb') as f1:f1.write(f.pack(expected))
    same=json.loads(args.manifest.read_bytes(),object_pairs_hook=strict)
    need(same==expected,'manifest-drift')
    report=dict(attempt=f.ATTEMPT,unit=f.UNIT,image_sha256=f.IMAGE,binary_sha256=f.BINARY,
                input_sha256=f.sha(f.pack(inputs)),manifest_sha256=f.sha(args.manifest.read_bytes()),
                same_scope=True,prior_checked=True)
    if args.mode=='review':
        need(args.copies and not args.copies[0].samefile(args.copies[1]),'distinct-copies')
        files=('opening.json','raw.json.gz','result.json')
        a,b=[{k:(p/k).read_bytes() for k in files} for p in args.copies]
        report,_=review(a,b,expected,args.aks_root)
    else:need(args.copies is None,'unexpected-copy')
    print(json.dumps(report,indent=2))

if __name__=='__main__':main()
