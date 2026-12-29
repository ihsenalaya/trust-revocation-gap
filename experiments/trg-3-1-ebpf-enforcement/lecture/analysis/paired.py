"""Dans un coffre privé. Rejoue chaque dossier P2 avec un scellement fourni séparément.
Sortie descriptive par bloc, sans qualification d'une voie ou lancement d'essai."""
import argparse,csv,hashlib,io,json,math,random,statistics,sys
from pathlib import Path
base=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(base/'verifier'))
import verify as v
from evidence import parse,NS,EPS,need
def stat(xs):
    if not xs:return None
    vals=sorted(xs)
    rng=random.Random(310129)
    bs=sorted(statistics.median(rng.choices(vals,k=len(vals)))for _ in range(5000))
    return dict(n=len(vals),median=statistics.median(vals),p95=vals[math.ceil(.95*len(vals))-1],
        p99=vals[math.ceil(.99*len(vals))-1],maximum=max(vals),median_IC95=[bs[124],bs[4874]]if len(vals)>1 else None)
def pairs(arms):
    out={}
    for x,y in ('CA','CB','BA'):
        blocks=sorted(arms[x].keys() & arms[y].keys())
        out[x+'-'+y]=dict(blocks=blocks,seconds=stat([arms[x][b]-arms[y][b] for b in blocks]))
    return out
def metric(r):
    # Common descriptive endpoint independent of a kernel claim.
    if r['mode']!='lab' or set(r['issues'])-{'no_kernel_activation_A','traffic_after_activation','unstable_or_closed'}:return
    if not (r.get('T0_ns') and len(r.get('streams',{}))==8):return
    streams=[f for name,f in r['streams'].items()if 'target'in name]
    if len(streams)!=4 or not all(f.get('T4_observed')for f in streams):return
    return (max(f['T4_observed']['start_ns']for f in streams)-r['T0_ns'])/NS
def replay(root,pins):
    with (base/'plans/order.csv').open() as f:order=list(csv.DictReader(f))
    reports=[]
    arms={k:{}for k in 'ABC'}
    seen=set()
    for x in order:
        if x['endpoint']!='P2':continue
        name=x['run']
        mode=x['backend']
        b=int(x['block'])
        folder=root/name
        if name not in pins:
            need(not folder.exists(),'unlisted')
            reports.append(dict(run=name,status='not_run'))
            continue
        need(pins[name]not in seen and not folder.is_symlink(),'identity')
        seen.add(pins[name])
        bundle=v.Bundle(folder,pins[name])
        p=parse(bundle.load('plan.json'))
        need(p['run']==name and p['backend']==mode and p['duration_s']==80,'plan')
        same=p['peers']['target']['node']==p['peers']['client']['node']
        need(same==(x['placement']=='intra'),'topology')
        r,_=v.evaluate(bundle,p)
        dur=metric(r)
        if r.get('T0_ns',0) and p['start_ns']+p['duration_s']*NS-r['T0_ns']<60*NS+EPS:
            r['issues'].append('short_window')
            r['verdict']='inconclusive'
            dur=None
        if dur is not None:arms[mode][b]=dur
        delays={k:(r[k]-r['T0_ns'])/NS for k in ('T1_ns','T2_lo_ns','T2_hi_ns','T3_ns','T4_start_ns','T4_ns') if r.get(k) and r.get('T0_ns')}
        reports.append(dict(run=name,status=r['verdict'],issues=r['issues'],common_first_start_s=dur,
             delays=delays,post_activation_leaks=len(r.get('leaks',[])) if r.get('T2_hi_ns') else None))
    need(len(seen)==len(pins),'unplanned or duplicated')
    return dict(kind='descriptive TCP onset, no qualification',expected=72,replayed=len(seen),entries=reports,
                seconds={m:stat(list(obs.values())) for m,obs in arms.items()},paired=pairs(arms))
if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('root',type=Path)
    ap.add_argument('seals',type=Path)
    ap.add_argument('--sha',required=True)
    opt=ap.parse_args()
    buf=opt.seals.read_bytes()
    need(hashlib.sha256(buf).hexdigest()==opt.sha,'manifest')
    result=replay(opt.root,parse(buf))
    print(json.dumps(result,indent=2))
    sys.exit(2 if result['replayed']!=72 or any(x['status']=='inconclusive' for x in result['entries']) else 0)
