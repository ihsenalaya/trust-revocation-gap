from . import lab,p5,p5_live,p14
from .lab import ROOT,ok
import argparse,sys,json,time,random,itertools,signal,hashlib
def invoke(t,stage):
    def execute(**kw):
        if t['exp'] in ('p4','p1'):
            from . import p14_trial
            return p14_trial.run(profile=t['profile'],long=t['exp']=='p1',block=t['block'],**kw)
        imgs=json.loads((ROOT/'inventory/images.json').read_text())
        if t['exp']=='p5':
            return p5_live.run(images=list(imgs)[:12],pair=t['pair'],strategy=t['strategy'],image_ids=imgs,calibration=stage=='calibration',**kw)
        if t['exp']=='p3':
            from . import p3
            return p3.run(images=list(imgs)[:t['size']],workers=t['workers'],block=t['block'],image_ids=imgs,**kw)
        raise ValueError('unsupported experiment')
    lab.run(t,stage,execute)
def pilots():
    pair=next(p for p in p5.plan() if p['budget_cpm']==120)
    return [dict(id='p5-'+s.lower(),exp='p5',pair=pair,strategy=s) for s in p5.STRATEGIES]+[dict(id='p4-'+prof,exp='p4',profile=prof,block=1) for prof in ('grace0','sigterm','default')]+[dict(id='p1-long',exp='p1',profile='grace0',block=1),dict(id='p3-wave',exp='p3',block=1,workers=1,size=10)]
def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('stage',choices=['dry','pilot','ramp','calibration','main','recover'])
    parser.add_argument('ids',nargs='*')
    args=parser.parse_args()
    lease=lab.activate()
    if args.stage=='recover':
        reg=[json.loads(line) for line in lab.J.read_text().splitlines()]
        for item in reg:
            if item['tag']=='owned' and not any(r['tag']=='clean' and r['uid']==item['uid'] for r in reg):
                ok(lab.get('ns','kube-system')['metadata']['uid']==json.loads((ROOT/'inventory/cluster-id.json').read_text())['system_uid'],'identity')
                lab.cleanup(item['namespace'],item['uid'])
        lab.preflight()
        return
    if args.stage=='dry':
        lab.preflight()
        (ROOT/'manifests/scope-example.json').write_text(json.dumps(lab.resources('trg-example'),indent=2))
        print('preflight ok',lab.check_space(),[t['id'] for t in pilots()])
        return
    if args.stage=='pilot': tasks=pilots()
    elif args.stage=='ramp':
        tasks=[dict(id='p3-ramp-'+str(size),exp='p3',block=1,workers=workers,size=size) for size,workers in ((20,2),(40,4),(80,8))]
    elif args.stage=='calibration':
        tasks=[dict(exp='p5',id=f'p5-cal-{b}-{s.lower()}',strategy=s,pair=next(p for p in p5.plan(accelerated=True) if p['budget_cpm']==b)) for b in (120,180) for s in (p5.STRATEGIES if b==120 else p5.STRATEGIES[::-1])]
    else:
        plan=json.loads((ROOT/'protocol.yaml').read_text())
        ok(plan['stage']=='frozen' and (ROOT/'inventory/protocol.sha256').read_text().strip()==hashlib.sha256((ROOT/'protocol.yaml').read_bytes()).hexdigest(),'protocol not frozen')
        tasks=plan[args.stage]
    todo=[t for t in tasks if not args.ids or t['id'] in args.ids or t['exp'] in args.ids]
    ok(todo,'empty plan')
    for t in todo: invoke(t,'pilot' if args.stage=='ramp' else args.stage)
if __name__=='__main__':main()
