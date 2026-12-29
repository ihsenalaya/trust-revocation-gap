"""Rebuild the parent design and freeze the separate continuation before collecting observations."""
import json, hashlib, random, itertools, collections, sys
from . import lab,p14,p5,p3,p2,p5_replay
from .lab import ROOT,ok
SEED=20261227
def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
def design():
    p4=[dict(exp='p4',id=f'p4-b{b:02d}-{profile}',block=b,profile=profile,workers=1)
        for b,order in enumerate(p14.blocks(SEED),1) for profile in order]
    p1=[dict(exp='p1',id=f'p1-long-{i:02d}',block=i,profile='grace0',workers=1) for i in range(1,11)]
    waves=[dict(exp='p3',id='p3-{block:02d}-{size}-{workers}'.format(**t),**t) for t in p3.plan(SEED)]
    arms=[dict(exp='p5',id=pair['pair_id']+'-'+s.lower(),block=i,strategy=s,pair=pair,workers=1)
          for i,pair in enumerate(p5.plan(SEED,accelerated=True),1) for s in pair['order']]
    # One triplet, then one or two entire waves or paired arms. No concurrent experiments.
    tasks=[]
    for b in range(1,31):
        tasks.extend(p4[3*(b-1):3*b])
        if b%3==0:tasks.append(p1[b//3-1])
        tasks.extend(waves[160*(b-1)//30:160*b//30])
        tasks.extend(arms[4*(b-1):4*b])
    ok(len({t['id'] for t in tasks})==len(tasks)==380,'duplicate trial')
    ok(set(collections.Counter(tuple(row) for row in p14.blocks(SEED)).values())=={5},'bad P4 permutations')
    return tasks
def freeze():
    lock=lab.activate()
    import os,shutil
    base=ROOT.parent
    def load(f):return json.loads((base/f).read_bytes())
    parent=load("plans/parent.yaml")
    ok(design()==parent["main"] and parent["P2"]["blocked"],"parent changed")
    path=ROOT/"protocol.yaml"
    saved=ROOT/"inventory/protocol.sha256"
    ok(not any(p.exists()for p in (saved,path,lab.J,base/"protocol.yaml")),"already frozen")
    main=load("plans/remaining.json")
    extra=load("plans/extras.json")
    p2=load("plans/p2.json")
    ok(len(main)==196 and len(extra)==39 and len(p2)==40,"plan sizes")
    ok([t for t in design() if t["id"] in {u["id"]for u in main}]==main,"unit order")
    ok([t["trial"] for t in p2]==list(range(1,41)),"P2 order")
    files=[ROOT/"tools"/x for x in ("trg","p14-agent","create.py","images.py","p2_bootstrap.py","p2_images.py","teardown.py","observe.py","prepare.py","transport.txt")]
    for d in ("src","work","manifests"):
        files.extend(p for p in (ROOT/d).rglob("*") if p.is_file())
    files+=[ROOT/"inventory/images.json",ROOT/"inventory/busybox-index.json"]
    old=load("plans/protocol-2.0.yaml")
    ok(digest(base/"plans/protocol-2.0.yaml")==lab.OLD_SHA,"original protocol")
    ok(old["main"]==main and old["p2"]==p2 and old["supplementary"]==extra,"different plan")
    manifest={str(p.relative_to(ROOT)):digest(lab.source_path(str(p.relative_to(ROOT)))) for p in sorted(files)}
    ok(set(old["inputs"])<=set(manifest),"missing inputs")
    inherited=load("plans/amendment-2.0.json")
    ok(inherited==old["amendment"],"parent amendment")
    support=("tools/oci.py","tools/resume.sh","tools/complete.py","tools/backup.py","plans/parent.yaml","plans/amendment-2.0.json",
        "plans/lineage-2.1.json","plans/protocol-2.1.yaml","plans/amendment-2.2.json","tools/filter_22.py","plans/amendment-2.1.json","tools/filter_21.py","tools/controle_TRG_5862ed5.py","tools/preclose.py","tools/matrix.py",
        "plans/protocol-2.0.yaml","plans/extras.json","plans/p2.json","plans/remaining.json","runtime/images.oci.tar",
        "coverage.csv","attempts.csv","missing.csv","supplementary.csv")
    config=dict(campaign=lab.C,version="2.2-kind",previous_protocol_sha256=lab.PRIOR_SHA,resume_commit="5862ed52a6006419e8b965f59759e3e4362739ab",stage="frozen",frozen_utc=lab.stamp()["utc"],seed=SEED,
        parent_sha256=digest(base/"plans/parent.yaml"),parent_commit="3b4e2d18a7b9ae707c9622fcc2e1520b69b306c4",
        code="796b068f7323cc06455b6a17346aa0790b81ef3a",parent_amendment=inherited,conditions_21=load("plans/amendment-2.1.json"),amendment=load("plans/amendment-2.2.json"),
        total=420,previous=184,main=main,p2=p2,supplementary=extra,inputs=manifest,
        support={n:digest(base/n)for n in support},
        controls_outside_plan=True,readiness="separate preflight and pilot proofs required")
    with path.open("x")as f:json.dump(config,f,indent=2,ensure_ascii=False);f.flush();os.fsync(f.fileno())
    with saved.open("x")as f:f.write(digest(path)+"\n")
    with (base/"protocol.yaml").open("xb")as f:f.write(path.read_bytes())
    with (base.parents[1]/"inventory/protocol-2.2.sha256").open("x")as f:f.write(digest(path)+"\n")
    lab.verify_inputs()
    print(config["version"],config["frozen_utc"],digest(path),len(manifest))
if __name__=="__main__":freeze()
