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
    manifest={str(p.relative_to(ROOT)):digest(p) for p in sorted(files)}
    config=dict(campaign=lab.C,version="2.0-kind",stage="frozen",frozen_utc=lab.stamp()["utc"],seed=SEED,
        parent_sha256=digest(base/"plans/parent.yaml"),parent_commit="3b4e2d18a7b9ae707c9622fcc2e1520b69b306c4",
        code="796b068f7323cc06455b6a17346aa0790b81ef3a",amendment=load("plans/amendment-2.0.json"),
        total=420,previous=184,main=main,p2=p2,supplementary=extra,inputs=manifest,
        support={n:digest(base/n)for n in ("tools/oci.py","tools/resume.sh","tools/complete.py","tools/backup.py","plans/parent.yaml","plans/amendment-2.0.json")},
        controls_outside_plan=True,readiness="separate preflight and pilot proofs required")
    with path.open("x")as f:json.dump(config,f,indent=2,ensure_ascii=False);f.flush();os.fsync(f.fileno())
    with saved.open("x")as f:f.write(digest(path)+"\n")
    with (base/"protocol.yaml").open("xb")as f:f.write(path.read_bytes())
    lab.verify_inputs()
    print(config["version"],config["frozen_utc"],digest(path),len(manifest))
if __name__=="__main__":freeze()
