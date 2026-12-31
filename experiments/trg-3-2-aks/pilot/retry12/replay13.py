"""C13 complete signed replay. Only a run on B, bound to C12's failed technical preparation."""
from pathlib import Path
import argparse,sys,json
sys.path.insert(0,str(Path(__file__).resolve().parent))
import build13 as b

def reader():
    file=b.LIVE/'replay_live.py'
    raw=b.pin(file,'33d2303663f7ed15fd79089596db4ac30103bc73bb44f07d9b063d7c9363f51c').decode()
    b.need(raw.count('n==12')==5,'scope branches')
    raw=raw.replace('n==12','n==13')
    raw=b.one(raw,'selected_worker=n-11','selected_worker=1')
    module=b.old.mod(file,raw)
    module.l=b
    return module

def verify(d,copies,prefix):
    b.number(d)
    m=reader()
    result=m.verify(d,copies,prefix)
    parent=b.read(d/'retry.json')
    b.need(result['attempt']=='C13' and result['selected_worker']==1 and
           result['journal']['initial_generation']==parent['prior_generation']==192 and
           parent['retry_of']==parent['continuation_of']==b.RETRY and parent['scope']==b.B,'retry binding')
    result['attempt12']=dict(status='INVALID_PRE_DISTRIBUTION',slot='C12',initial_generation=65,
        final_generation=192,source_sha256=parent['prior_capture_sha256'],prefix_sha256=b.PINS['prefix.json'],
        first_sha256=b.PINS['log-drive/capture.tar'],second_sha256=b.PINS['log-drive-b/capture.tar'])
    return result

if __name__=='__main__':
    args=argparse.ArgumentParser()
    args.add_argument('directory',type=Path)
    for k in ('copies','prefix'):args.add_argument('--'+k,nargs=2,required=True)
    opt=args.parse_args()
    print(json.dumps(verify(opt.directory,opt.copies,opt.prefix),sort_keys=True,allow_nan=False))
