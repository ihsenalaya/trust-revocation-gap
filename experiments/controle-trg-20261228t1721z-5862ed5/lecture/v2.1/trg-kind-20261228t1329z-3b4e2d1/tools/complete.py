"""Independent, fail-closed count. Never backfill from the auxiliary cohorts."""
import sys,json,hashlib,csv,collections,argparse,tempfile
from pathlib import Path
import matrix
R=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(R/'continuation'))
from src import runner,lab
def check(x,m):
    if not x:raise ValueError(m)
def read(p):return json.loads(p.read_bytes())
def paired(items,complete):
    seen=collections.defaultdict(list)
    for t in items:
        if t['exp']=='p5' and t['id'] in complete:seen[t['pair']['pair_id']].append(t)
    for pair,members in seen.items():
        check(len(members)<=2 and all(r['pair']==members[0]['pair'] for r in members),'pair mismatch')
        check([t['strategy']for t in members]==members[0]['pair']['order'][:len(members)],'pair order')
    return sorted(k for k,v in seen.items() if len(v)!=2)
def run():
    lab.verify_inputs()
    check(not (lab.ARCHIVE/"continuation/logs/attempts.jsonl").exists(),"new 2.0 attempts require reconciliation")
    proto=read(R/'protocol.yaml')
    check(proto['parent_sha256']==matrix.sha(matrix.B/'protocol.yaml'),'protocol parent')
    with tempfile.TemporaryDirectory(dir=R/'tmp')as temp:
        dest=Path(temp)
        (dest/'plans').mkdir()
        import contextlib
        with contextlib.redirect_stdout(sys.stderr):matrix.generate(dest,dest/'plans')
        for f in dest.rglob('*'):
            if f.is_file():check(f.read_bytes()==(R/f.relative_to(dest)).read_bytes(),'coverage drift '+f.name)
    all_units=matrix.make(read(matrix.B/'protocol.yaml'))
    planned={x['id']:x for x in all_units}
    todo=proto['main']+proto['p2']
    supplementary=proto['supplementary']
    check(todo==read(R/'plans/remaining.json')+read(R/'plans/p2.json') and
          supplementary==read(R/'plans/extras.json'),'frozen queue')
    targets={('supplementary' if t in supplementary else 'main',t['id']):t for t in todo+supplementary}
    check(len(targets)==275,'duplicate plan identity')
    historic={r['trial']:r for r in matrix.rows(R/'coverage.csv') if r['outcome']!='unrun'}
    attempts={r['attempt'] for r in matrix.rows(R/'attempts.csv')}
    check(len(historic)==184 and len(attempts)==190,'reference counts')
    for s in supplementary:
        check(historic[s['original']]['attempt']==s['original_attempt'],'control link')
    reg=runner.journal()
    done,pending=runner.validate(reg)
    for x in reg:
        if x['tag']!='start':continue
        check(x['attempt'] not in attempts and x['protocol']==matrix.sha(R/'protocol.yaml'),'duplicate or unpinned attempt')
        attempts.add(x['attempt'])
        if x['stage'] in ('main','supplementary'):
            check(targets.get((x['stage'],x['trial']))==x['plan'],'wrong unit')
            check(x['lane']==('p2' if x['plan']['exp']=='p2' else 'kindnet'),'lane drift')
    pilots=runner.pilots()+runner.ramps()+[proto['p2'][i] for i in [0,3]]
    qualifications={("pilot",p["id"]):p for p in pilots}
    qualifications.update({("calibration",p["id"]):p for p in runner.calibration()})
    for s in [x for x in reg if x["tag"]=="start"]:
        if s["stage"] not in ("main","supplementary"):
            check(qualifications.get((s["stage"],s["trial"]))==s["plan"],"wrong qualification plan")
        check(s["lane"]==("p2" if s["plan"]["exp"]=="p2" else "kindnet"),"wrong lane")
    valid=set(historic);extra=set()
    for (stage,trial),r in done.items():
        row=runner.replay(r)
        owner=[x for x in reg if x["tag"]=="owned" and x["attempt"]==r["attempt"] and x["namespace"]==r["namespace"]]
        check(len(owner)==1 and len([x for x in reg if x["tag"]=="clean" and x["namespace"]==r["namespace"] and x["uid"]==owner[0]["uid"]])==1,"missing cleanup or UID mismatch")
        check(row and r['status'] in runner.TERMINAL,'missing verdict')
        if stage=='main':
            check(trial not in valid and planned[trial]==r['plan'],'repeat')
            valid.add(trial)
        if stage=='supplementary':extra.add(trial)
    gaps=paired(all_units,valid)+paired(supplementary,extra)
    missing=[t['id'] for t in all_units if t['id'] not in valid]
    controls=[t['id']for t in supplementary if t['id'] not in extra]
    p2=False
    if reg:
        from src import p2_replay
        p2=p2_replay.progress()['available']
    requirements=[p['id']for p in runner.pilots()+runner.ramps()if ('pilot',p['id'])not in done]
    requirements.extend(t['id']for t in runner.calibration()if ('calibration',t['id'])not in done)
    if not p2:requirements.append('p2-attributed-pilots')
    status=dict(covered=len(valid),denominator=420,missing=missing,missing_count=len(missing),controls_executed=len(extra),
                controls_expected=39,controls_missing=controls,pairs_incomplete=gaps,pending=[r['attempt']for r in pending],
                qualifications_missing=requirements,by_experiment={k:sum(planned[t]['exp']==k for t in valid)for k in ('p1','p2','p3','p4','p5')})
    status['complete']=not any((missing,controls,gaps,pending,requirements))
    return status
if __name__=='__main__':
    s=run()
    print(json.dumps(s,indent=2))
    sys.exit(0 if s['complete'] else 2)
