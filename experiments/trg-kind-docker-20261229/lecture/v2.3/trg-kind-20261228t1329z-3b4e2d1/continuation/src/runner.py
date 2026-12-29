from . import lab,p5,p5_live,p14
from .lab import ROOT,ok
import argparse,sys,json,time,random,itertools,signal,hashlib
def invoke(t,stage):
    def execute(**kw):
        if t['exp'] in ('p4','p1'):
            from . import p14_trial
            return p14_trial.run(profile=t['profile'],long=t['exp']=='p1',block=t['block'],series=("sensitivity" if t["exp"]=="p4" else "additional") if stage=="supplementary" else ("pilot" if stage=="pilot" else "continuation"),**kw)
        if t['exp']=='p2':
            from . import p2_live
            return p2_live.run(trial=t,**kw)
        imgs=json.loads((ROOT/'inventory/images.json').read_text())
        if t['exp']=='p5':
            return p5_live.run(images=list(imgs)[:12],pair=t['pair'],strategy=t['strategy'],image_ids=imgs,calibration=stage=='calibration',**kw)
        if t['exp']=='p3':
            from . import p3
            return p3.run(images=list(imgs)[:t['size']],workers=t['workers'],block=t['block'],image_ids=imgs,**kw)
        raise ValueError('unsupported experiment')
    if t["exp"]=="p2":
        # Direct callers must not bypass the pre-start check in launch().
        from .p2_replay import require_admission
        require_admission(stage,t)
    lab.run(t,stage,execute)
def pilots():
    pair=next(p for p in p5.plan() if p['budget_cpm']==120)
    return [dict(id='p5-'+s.lower(),exp='p5',pair=pair,strategy=s) for s in p5.STRATEGIES]+[dict(id='p4-'+prof,exp='p4',profile=prof,block=1) for prof in ('grace0','sigterm','default')]+[dict(id='p1-long',exp='p1',profile='grace0',block=1),dict(id='p3-wave',exp='p3',block=1,workers=1,size=10)]
TERMINAL={"ok","failed","censored"}
def journal():
    raw=lab.J.read_bytes()
    lab.assert_journal(raw)
    return [json.loads(x)for x in raw.splitlines()]
def validate(reg):
    started={};ended={};latest={};done={}
    for r in reg:
        if r["tag"] not in ("start","end"):continue
        attempt=r["attempt"]
        key=r["stage"],r["trial"]
        ok(r["campaign"]==lab.C and r["plan"]["id"]==r["trial"],"wrong campaign or plan")
        if r["tag"]=="start":
            prior=latest.get(key)
            ok(attempt not in started and key not in done,"duplicate attempt or scientific retry")
            ok(r["retry_of"]==prior and (not prior or prior in ended),"invalid retry chain")
            started[attempt]=r
            latest[key]=attempt
        else:
            ok(attempt in started and attempt not in ended and all(r[k]==started[attempt][k]for k in
                ("plan","protocol","namespace","lane","stage","trial")),"dangling or inconsistent end")
            ok(r["status"] in TERMINAL|{"invalid"},"unknown status")
            ended[attempt]=r
            if r["status"] in TERMINAL:done[key]=r
    return done,[v for a,v in started.items() if a not in ended]
def recover(reg):
    done,pending=validate(reg)
    incomplete=[x for x in reg if x.get("lane")==lab.LANE and x["tag"]=="owned"
                and not any(r["tag"]=="clean" and r["uid"]==x["uid"] for r in reg)]
    ok(incomplete or any(r["lane"]==lab.LANE for r in pending),"no documented interruption")
    lab.identity()
    _,pending=validate(reg)
    for x in reg:
        if x.get("lane")!=lab.LANE or x["tag"]!="owned":continue
        if not any(r["tag"]=="clean" and r["uid"]==x["uid"] for r in reg):
            lab.cleanup(x["namespace"],x["uid"])
    lab.preflight()
    for x in pending:
        if x["lane"]!=lab.LANE:continue
        fields={k:x[k] for k in ("lane","trial","attempt","namespace","stage","protocol","plan")}
        lab.log("end",**fields,status="invalid",error="interruption")
    validate(journal())
def ramps():
    return [dict(id="p3-ramp-"+str(n),exp="p3",block=1,size=n,workers=w)for n,w in [(20,2),(40,4),(80,8)]]
def calibration():
    return [dict(exp="p5",id=f"p5-cal-{b}-{s.lower()}",strategy=s,pair=next(p for p in p5.plan(accelerated=True) if p["budget_cpm"]==b)) for b in (120,180) for s in (p5.STRATEGIES if b==120 else p5.STRATEGIES[::-1])]
def replay(r):
    from . import status_join
    t=r["plan"];a=r["attempt"];pilot=r["stage"]=="pilot"
    path=ROOT/("pilots" if pilot or r["stage"]=="calibration" else "raw")/a
    ok((path/"source/public.raw").is_file() and (path/"source/access.jsonl").stat().st_size>0,"source proof")
    read=lambda key:json.loads((ROOT/"logs"/(a+"-"+key+".jsonl")).read_text())
    summary=read("result")
    ok(read("joined")["links"]==status_join.for_attempt(ROOT,a) and read("overhead")["cpu_self_s"]>=0,"join or cost mismatch")
    if t["exp"]=="p3":
        from . import p3
        p3.audit(path)
        res=p3.replay(path)
        ok(res==summary and (res["status"]!="ok" or res["follow"]["strict"]),"P3 replay")
    elif t["exp"]=="p5":
        from . import p5_replay
        res,audit=p5_replay.replay(a)
        ok(audit["verified"] and res==summary,"P5 replay")
        if r["stage"]=="calibration":
            ok(res["calibration"] and res["duration_s"]==72 and not res["events"],"calibration replay")
    elif t["exp"]=="p2":
        from . import p2_replay
        res=p2_replay.replay(path)
        ok(res==summary,"P2 replay")
    else:
        from . import p14_replay
        res=p14_replay.replay(a,pilot=pilot)
        ok(res["validation"]["matched"] and all(res.get(k)==v for k,v in summary.items()) and res["profile"]==t["profile"] and
           (res["status"]!="ok" or res["followup"]["covered"]),"P14 replay")
    from . import outcome
    ok(outcome.validate(t,r["stage"],summary,attempt=a)==r["status"] and
       outcome.validate(t,r["stage"],res,attempt=a)==r["status"],"result status")
    return res
def prerequisites(stage,t,done,proto,seen):
    exp=t["exp"]
    if exp=="p2":
        from .p2_replay import require_admission
        require_admission(stage,t)
        return
    required=[]
    if stage!="pilot" or t["id"].startswith("p3-ramp"):
        required=[("pilot",p)for p in pilots() if p["exp"]==exp]
        if exp=="p3":
            required+=[("pilot",p)for p in ramps() if stage!="pilot" or p["size"]<t["size"]]
        if exp=="p5" and stage!="calibration":required+=[("calibration",p)for p in calibration()]
    for category,p in required:
        r=done.get((category,p["id"]))
        ok(r and r["plan"]==p,"qualification missing "+p["id"])
        if r["attempt"] not in seen:
            replay(r)
            seen.add(r["attempt"])
def launch(stage,tasks,limit=43200):
    end=time.monotonic()+min(limit,43200)
    proto=json.loads((ROOT/"protocol.yaml").read_text())
    seen=set();blocked=set()
    for t in tasks:
        if t["exp"] in blocked:continue
        done,pending=validate(journal())
        ok(not pending,"recover interrupted attempt before new work")
        if (stage,t["id"]) in done:
            prior=done[stage,t["id"]]
            ok(prior["plan"]==t and prior["lane"]==lab.LANE and prior["protocol"]==lab.expected_protocol(prior),"previous attempt drift")
            continue
        if time.monotonic()+480>=end:raise SystemExit(75)
        if t["exp"]=="p2":
            # Refusal is read-only, before probes, start, ownership or incident logging.
            prerequisites(stage,t,done,proto,seen)
        lab.preflight()
        lab.verify_inputs()
        ok(not (ROOT/"tmp/PAUSE").exists(),"paused")
        try:
            if t["exp"]!="p2":
                prerequisites(stage,t,done,proto,seen)
            if stage in ("main","supplementary"):
                stage_tasks=proto["p2"] if lab.LANE=="p2" else proto[stage]
                ok(t in stage_tasks,"outside planned slots")
            invoke(t,stage)
            r=validate(journal())[0][stage,t["id"]]
            replay(r)
            lab.log("replayed",attempt=r["attempt"],trial=t["id"],stage=stage,lane=lab.LANE)
        except Exception as e:
            import traceback
            from pathlib import Path
            where=[(Path(x.filename).name,x.name,x.lineno) for x in traceback.extract_tb(e.__traceback__)]
            lab.log("incident",trial=t["id"],stage=stage,lane=lab.LANE,error=type(e).__name__,frames=where)
            blocked.add(t["exp"])
            lab.preflight()
    ok(not blocked,"incidents requiring review "+str(sorted(blocked)))
def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("stage",choices=["dry","pilot","ramp","calibration","main","supplementary","recover","verify"])
    parser.add_argument("ids",nargs="*")
    args=parser.parse_args()
    lease=lab.activate()
    lab.verify_inputs()
    p=json.loads((ROOT/"protocol.yaml").read_text())
    ok(p["stage"]=="frozen" and p["campaign"]==lab.C,"protocol mismatch")
    reg=journal()
    if args.stage=="recover":return recover(reg)
    done,pending=validate(reg)
    if args.stage in ("main","supplementary","pilot","ramp","calibration"):
        ok(not pending,"document interruption and recover")
        for r in done.values():
            ok(r["protocol"]==lab.expected_protocol(r),"protocol drift")
            replay(r)
    if args.stage=="verify":
        ok(not pending,"pending")
        for r in done.values():replay(r)
        print(len(done),"verified, including pilots and calibrations")
        return
    if lab.LANE!="p2" or args.stage=="dry":
        lab.preflight()
    if lab.LANE=="kindnet":
        from tools import images
        receipt=ROOT/"inventory"/("oci-"+lab.NAME+".json")
        ok(receipt.is_file(),"missing CRI proof")
        images.deploy(lab,images.oci.verify(ROOT.parent/"runtime/images.oci.tar"),preload="both",install=False)
    else:
        bootstrap=ROOT/"inventory/p2-bootstrap.jsonl"
        ok(bootstrap.is_file() and json.loads(bootstrap.read_text().splitlines()[-1])["stage"]=="complete","Cilium bootstrap required")
    if args.stage=="dry":return
    if lab.LANE=="p2":
        ok(args.stage in ("main","pilot"),"separate P2 plan")
        tasks=p["p2"] if args.stage=="main" else [p["p2"][i]for i in [0,3]]
    else:
        if args.stage=="pilot":tasks=pilots()
        elif args.stage=="calibration":tasks=calibration()
        elif args.stage=="ramp":tasks=ramps()
        else:tasks=p[args.stage]
    todo=[t for t in tasks if not args.ids or t["id"] in args.ids or t["exp"] in args.ids]
    ok(todo and (not args.ids or args.stage in ("pilot","ramp","calibration")),"empty or reordered main plan")
    launch("pilot" if args.stage=="ramp" else args.stage,todo,int(lab.os.getenv("TRG_SLICE_SECONDS","43200")))
if __name__=="__main__":main()
