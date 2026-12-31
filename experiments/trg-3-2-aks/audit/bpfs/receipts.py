"""Read the three private receipts for one trial. Never export Kubernetes UIDs."""
import argparse, csv, hashlib, json
from pathlib import Path

def need(v, msg):
    if not v:
        raise ValueError(msg)

def check(doc):
    a,b,c=(row['probe'] for row in doc['observations'])
    need(all(row['pod_removed'] and row['probe']['samples']==2 and row['probe']['identity']
             for row in doc['observations']),'sampling or scope')
    need(a['readonly'] and b['readonly'] and a['grant']==b['grant']==a['pending']==b['pending']==0,'state')
    need(a['status']=='attached' and b['status']=='detached' and a['parent']==b['parent']!=0,'target')
    need(a['phase']=='before' and b['phase']=='after' and
         a['start_ns']<a['end_ns']<b['start_ns']<b['end_ns'],'order')
    need(a['maps']==b['maps'] and len(set(a['maps']))==2 and len(a['ids'])==len(b['ids'])==2,'maps')
    need(all(len({z[k] for z in a['ids']})==2 for k in ('hook','link','prog')),'links')
    for i,(x,y) in enumerate(zip(a['ids'],b['ids'])):
        need(x['hook']==i and x['cg']==a['parent'] and y['cg']==0 and dict(x,cg=0)==y,'link identity')
    need(c['status']=='six-pins-removed' and c['detached'] and c['remaining']==0,'release')

def export(work,n):
    run=f'trg32-pilot-c-{n}-run'
    inv=json.loads((work/run/'inventory.json').read_bytes())
    current=json.loads((work/'node-inventory-round4.private').read_bytes())[n-21]
    need(inv['nodes'][0]==current['n'] and inv['boots'][0]==current['boot'] and
         inv['node_uids'][0]==current['uid'],'boot lineage')
    data=[]
    for tag in [f'links-{n}-r01',f'links-{n}-r02',f'six-{n}-r03']:
        folder=work/tag
        raw=(folder/'receipt.private').read_bytes()
        lines=raw.splitlines()
        need(lines[1:3]==[b'retired-six' if tag.startswith('six-') else b'links-complete',b'rc-0'],'end')
        rec=json.loads(lines[0])
        cfg=json.loads((folder/'bpfs-scope.json').read_bytes())
        need(cfg['node']==current['n'] and cfg['boot']==current['boot'] and cfg['run']==run[:-4]
             and cfg['code']==rec['code'],'run or worker')
        data.append((cfg,rec,hashlib.sha256(raw).hexdigest()))
    need(len({r['holder']['uid'] for _,r,_ in data})==1 and
         data[0][1]['holder']['holder']==data[1][1]['holder']['holder'],'holder drift')
    obj=dict(trial=f'C{n}',position='AB'[n-21],observations=[
        dict(probe=r['probe'],code=r['code'],pod_removed=r['pod_removed'],receipt_sha256=h)
        for _,r,h in data])
    check(obj)
    return obj

if __name__=='__main__':
    ap=argparse.ArgumentParser()
    ap.add_argument('trial',type=int,choices=(21,22))
    ap.add_argument('--work',type=Path)
    opt=ap.parse_args()
    dest=Path(__file__).with_name(f'C{opt.trial}.json')
    if opt.work:
        value=json.dumps(export(opt.work,opt.trial),indent=2,sort_keys=True).encode()+b'\n'
        if not dest.exists():
            with dest.open('xb') as f:f.write(value)
        need(dest.read_bytes()==value,'projection drift')
    obj=json.loads(dest.read_bytes())
    need(obj['trial']==f'C{opt.trial}' and obj['position']=='AB'[opt.trial-21],'trial')
    check(obj)
    print(obj['trial'], 'attached -> detached, six pins removed')
