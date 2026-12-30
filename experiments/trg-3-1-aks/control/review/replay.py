"""Second lecteur exécuté par Azure Automation. Aucun appel de mise en service."""
import base64, tempfile, sys, concurrent.futures, traceback
from pathlib import Path
INDEX="8417bf348b8d1e90f087d1a1742bb046eaf290ee801f98d0687d855660f1364d"
BUNDLE="6f631c4c24ad7d342aa90d86ace3bd44f567e8ad956921598f2f1be406ffdde9"
RESULT="9754ed4a820b411d960886e48517cd3c073facaf3a422fbb23517e88c71d59b6"
COMMIT="6daae43145ce499e5d0fc86741c50adff66e0e86"
FILES={
  "control/admit.py": "249d1edf1d67b1d2f5237582fa0e5c56a2d94af0",
  "control/clock.py": "d8152f586c262fa3ce8a33c912d135d14f7d9bf1",
  "control/facts.py": "b5c219dc8180afd15d9c61f6cacec701a1c06fb3",
  "control/new/assemble.py": "783253ff466f2380632816f946cc32716d3e1f7e",
  "qualification/aks.py": "96bd07a624258c8a1ec8e68c7ca66c316fad84fa",
  "qualification/inventory.py": "0054d0e581a7bf11f412f27841faa9a68048d665",
  "qualification/permissions.py": "52eb9bf5fc6813979ac541ff526ab03b0c767396",
  "qualification/run.py": "3f1b199a1507c4429a80ba24574d5b9672e8faa1",
  "terraform/cluster/admission.tf": "ebbbdd1119fed3fa6b517aab8d9d7fab522465ac",
  "terraform/cluster/cluster.tf": "fb46fc313513e6a78f4ca85333dcd6ce121387c4",
  "terraform/cluster/identity.tf": "a83428e65b84f599ad68e8708ecfdc99fc673c2d",
  "terraform/cluster/versions.tf": "9fbf1fa5b12fa7b60b51386dffde22d0c3550d2f",
  "terraform/safety/watchdog.json": "7a844b69dc608d3d11625b848282efc3a91213c2"
}
def exact(key,pin):
    checked=[]
    for store in STORES:
        h={"Authorization":BLOB,"x-ms-version":"2023-11-03","x-ms-date":email.utils.formatdate(usegmt=True)}
        addr="https://"+store+".blob.core.windows.net/evidence/"+key
        _,headers,raw=ask(addr,h)
        need(headers.get("x-ms-server-encrypted")=="true" and sha(raw)==pin)
        checked.append(raw)
    need(checked[0]==checked[1])
    return checked[0]
def source(key):
    url="https://raw.githubusercontent.com/ihsenalaya/trust-revocation-gap/"+COMMIT+"/experiments/trg-3-1-aks/"+key
    raw=ask(url)[2]
    need(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\x00"+raw).hexdigest()==FILES[key])
    return key,raw
def test(root):
    global STAGE
    STAGE="pinned"
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as threads:
        for k,b in threads.map(source,FILES):
            p=root/k
            p.parent.mkdir(parents=True,exist_ok=True)
            p.write_bytes(b)
    sys.path.insert(0,str(root/"control"))
    import admit as g
    STAGE="recheck"
    base=VERSION+"/assessment/"+BUNDLE+"/"
    payload=g.decode(exact(base+"bundle.json",BUNDLE))
    decision=exact(base+"refusal.json",RESULT)
    original=g.decode(decision)
    need(payload["commit"]==COMMIT and payload["plan_key"]=="checks/aci-trg31-preflight-02/plan/plan.jsonl")
    m=payload["index"]
    need(sha(g.pack(m))==INDEX)
    parts={k:base64.b64decode(v,validate=True) for k,v in payload["files"].items()}
    mat=exact(payload["plan_key"],g.PLAN)
    need(set(parts).isdisjoint({"a-plan.jsonl","b-plan.jsonl"}))
    parts.update({"a-plan.jsonl":mat,"b-plan.jsonl":mat})
    need(set(parts)==set(m["files"]))
    for k,data in parts.items():
        need(sha(data)==m["files"][k])
    STAGE="lineage"
    rows=[g.decode(x) for x in mat.splitlines()]
    need(len(rows)==898 and len({x["id"] for x in rows})==898)
    need(all(row["ordre"]==i and row["statut_initial"]=="NOT_RUN" for i,row in enumerate(rows,1)))
    blocks=[row["tranche"] for row in rows]
    need(blocks==sorted(blocks) and set(blocks)==set(range(1,353)) and max(blocks.count(v) for v in set(blocks))<=3)
    STAGE="budget"
    c=g.decode(parts["scope-evidence.json"])
    diag=c["rights"]["diagnostic"]
    need(sha(c["rights"]["proof"].encode())==c["rights"]["proof_sha256"])
    payload=g.decode(parts["budget.json"])
    for k in ("tariff","fx","ledger"):
        need(payload[k+"_sha256"]==sha(parts[k+".json"]))
    charges=payload["meters"]
    cost=sum(v["spent_microusd"] for v in charges.values())
    commit=sum(sum(v[k] for k in ("spent_microusd","next_microusd","reserve_microusd")) for v in charges.values())
    forecast=(commit*payload["eur_per_usd_ppm"]+999999)//1000000
    need(commit==27431686 and forecast==25010511)
    need(c["survey"]["target"]==[] and c["survey"]["aci"]==[])
    need(payload["posted_observation"] is None and c["cost"]["status"]==200)
    STAGE="replay"
    d=root/"evidence"
    d.mkdir()
    for k,data in parts.items():
        (d/g.name(k)).write_bytes(data)
    g.write(d,"index.json",m)
    t=int(g.ts(original["at"]))
    src=g.Inputs(d,INDEX,"initial",t)
    res,permit=g.evaluate(src,"initial",t)
    need(permit is None and src.verified and decision==g.pack(res))
    need(len(res["controls"])==len({v["control"] for v in res["controls"]})==20)
    n=sum(v["status"]=="VERIFIED" for v in res["controls"])
    need(diag["tfstate_writers_or_deleters"]>1 and not diag["stop_direct"])
    pub=dict(schema="trg.aks.separate-replay/1",at=g.utc(time.time()),snapshot=original["at"],
        applies_to="predeployment_only",identical=True,source_commit=COMMIT,bundle_sha256=BUNDLE,assessment_sha256=RESULT,
        files=len(parts),verified=n,total=20,copies=2,planned=len(rows),slices=len(set(blocks)),spent_partial_microusd=cost,
        reserved_forecast_microusd=commit,forecast_microeur=forecast,posted=None,
        tfstate_potential_writers=diag["tfstate_writers_or_deleters"],runcommand_potential=diag["runcommand_principals"],
        rbac_gets=diag["reads"],compute_allowed=False,authorized_result_count=0)
    data=pack(pub)
    both("replay/"+sha(data)+".json",data)
    print("TRG_RECEIPT "+pack(dict(pub,sha256=sha(data))).decode(),flush=True)
try:
    with tempfile.TemporaryDirectory() as work:test(Path(work))
except Exception as e:
    fail("second",e)
    print("TRG_REFUSE",[(Path(f.f_code.co_filename).name,n) for f,n in traceback.walk_tb(e.__traceback__)][-4:])
    raise RuntimeError(STAGE) from None
