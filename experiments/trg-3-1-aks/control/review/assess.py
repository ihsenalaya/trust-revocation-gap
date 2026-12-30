"""Audit Azure uniquement. Préfixer avec le transport restreint de retire/seal.py."""
import base64, concurrent.futures, math, sys, tempfile, traceback
from pathlib import Path
COMMIT="a0c3a2085f9de33c7a7f438c8e527e4d6d210b88"
FILES={
  "COST_AND_POWER.md": "2d0dd1ac3c85533f3fecb7503cc8228c2d6f8402",
  "control/admit.py": "9420460eeba9f7871975aad02db1e24c1440ba41",
  "control/clock.py": "d8152f586c262fa3ce8a33c912d135d14f7d9bf1",
  "control/facts.py": "b5c219dc8180afd15d9c61f6cacec701a1c06fb3",
  "control/new/assemble.py": "783253ff466f2380632816f946cc32716d3e1f7e",
  "evidence/after-retirement.json": "b4a88a4235c2258d75c74897badfeffb16f2301b",
  "evidence/azure-jobs.json": "f12e0f94cc9eb366bd1bcef2efdd890bbd6f4e42",
  "evidence/not-started.json": "fd25b2e65691d45c7a57d82565772fd6b20430a4",
  "evidence/power-after-inventory.json": "11b6d6e2e707a7974b55be07acfc64137e2bbd77",
  "evidence/power.json": "37e3c6ba82dd0ca5ea090740bddf36de4287948c",
  "evidence/preflight.json": "31ef8933e0628e304adb7dae2f1dd27847279272",
  "evidence/retired.json": "da0c6a088ba96f60566e7ea3412251c2ed7b3b6f",
  "evidence/stop-test.json": "7cf23890cb021740486d3d1e971ad92494562bdd",
  "evidence/verification.json": "61cee050cde2c4d252a528b604cfcc9724221ae0",
  "metering/estimate.py": "f71cfd0644c3125c795d31e89dbd30ca86bc0c58",
  "metering/reconcile.py": "66052bc848d4e7788c8f1024262a4b13910d661a",
  "metering/reserve.py": "0b1c6bc89537a93b68f7d0d7de85aec759ee0fad",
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
CONFIG="__TRG_REVIEW_B64__"
PLAN_KEY="checks/aci-trg31-preflight-02/plan/plan.jsonl"

def grab(key):
    url="https://raw.githubusercontent.com/ihsenalaya/trust-revocation-gap/"+COMMIT+"/experiments/trg-3-1-aks/"+key
    raw=ask(url)[2]
    need(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\x00"+raw).hexdigest()==FILES[key])
    return key,raw

def plan(account):
    url="https://"+account+".blob.core.windows.net/evidence/"+PLAN_KEY
    status,headers,data=ask(url,{"Authorization":BLOB,"x-ms-version":"2023-11-03",
                                "x-ms-date":email.utils.formatdate(usegmt=True)})
    return dict(status=status,headers=dict(headers.items()),body=data,url=url)

def seconds(row):
    def ticks(k):
        val=row[k]
        head=re.fullmatch(r"(.*T\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)",val)
        need(head)
        t=datetime.datetime.fromisoformat(head[1]+head[3].replace("Z","+00:00"))
        return int(t.timestamp())*10**9+int((head[2] or "").ljust(9,"0"))
    need(row["state"] in ("Completed","Failed") and ticks("end")>=ticks("begin"))
    return max(1,(ticks("end")-ticks("begin")+999999999)//1000000000)

def funding(cfg,sources,raw,now):
    import reserve
    cost=cfg["cost"]
    if cost["status"]!=200:return {"cost_status":cost["status"]}
    doc=sources["COST_AND_POWER.md"]
    need(b"0,3884 EUR" in doc and b"0,426 USD" in doc and b"75 USD" in doc)
    proof=[k for k in doc.splitlines() if b"0,3884 EUR" in k]
    vote=[k for k in doc.splitlines() if b"75 USD" in k and b"72 h" in k]
    need(len(proof)==1 and vote)
    payload=base64.b64decode(cost["data"],validate=True)
    jobs=cfg["automation"]
    need(len(set(v["task"] for v in jobs))==len(jobs))
    fresh=set(v["id"] for v in cfg["survey"]["acr"])-set(v["id"] for v in json.loads(
        sources["evidence/power-after-inventory.json"])["acr"])
    need(fresh.issubset({"ddg","ddh","ddi","ddj","ddk","ddl"}))
    f=dict(schema="trg.aks.finance/1",campaign=CAMPAIGN,observed_utc=cfg["stamp"],
           cost_scope="rg-"+CAMPAIGN,cost_http=200,cost_type="ActualCost",cost_sha256=sha(payload),
           fx_at="2026-12-29T22:00:00Z",fx_source="AzureRetailPairFC",fx_eur_per_usd_ppm=math.ceil(3884*10**6/4260),
           fx_evidence_sha256=sha(proof[0]),authority_at="2026-12-29T22:00:00Z",
           authority_sha256=sha(b"\n".join(vote)),authorizes_aks=True,limit_microusd=75000000,
           limit_seconds=259200,authority_deadline="2027-01-05T22:00:00Z",
           automation_seconds=[seconds(j) for j in jobs],automation_evidence_sha256=sha(pack(jobs)),
           no_push_ids=sorted({"dde","ddf"}|fresh),network_7d_microusd=7000000)
    inputs={k.rsplit("/",1)[1]:v for k,v in sources.items() if k.startswith("evidence/")}
    inputs.update({"COST_AND_POWER.md":doc,"work.json":raw["work.json"],"finances.json":pack(f),
                   "cost-arm.json":payload,"survey.json":pack(cfg["survey"])})
    times=dict(now=now,valid_until=now+300,stop_at=now+9600)
    quote=reserve.preview(inputs,**times)
    if not quote["needs_review30"]:
        raw.update(reserve.build(inputs,**times))
    return quote

def detail(e):
    return [type(e).__name__,[(Path(frame.f_code.co_filename).name,lineno) for frame,lineno in traceback.walk_tb(e.__traceback__)][-4:]]

def review(root):
    global STAGE
    STAGE="pinned-sources"
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        sources=dict(pool.map(grab,FILES))
    for k,data in sources.items():
        dest=root/k
        dest.parent.mkdir(parents=True,exist_ok=True)
        dest.write_bytes(data)
    sys.path[:0]=[str(root/"control"),str(root/"metering")]
    import admit as a, facts
    from new.assemble import from_arm
    cfg=a.decode(base64.b64decode(CONFIG,validate=True))
    arm=facts.ARM(SUB,ARM.split(" ",1)[1])
    STAGE="private-inventory"
    observer=facts.Facts(arm)
    lab,checks=facts.lab_only(observer)
    who=cfg["identity"]
    need(who["subscription_id"]==SUB and who["campaign"]==CAMPAIGN)
    reg=cfg["regional"]
    stamp=reg["absence.json"]["as_of"]
    need(0<=time.time()-a.ts(stamp)<900 and reg["absence.json"]["relevant_count"]==0 and
         reg["absence.json"]["group_http"]==200 and reg["absence.json"]["campaign"]==CAMPAIGN)
    pin=a.sha(a.pack(reg["network-overlap.json"]))
    STAGE="copies"
    logs={}
    other={"blobs":[]}
    for i,account in enumerate(STORES):
        try:other["blobs"].append(plan(account))
        except Exception as e:logs["copy"+str(i)]=[getattr(e,"code",0),detail(e)]
    if (lab.get("target-presence.json")=={"http":404} and not reg["network-overlap.json"]["own_network_present"]
            and not any("Microsoft.Network/" in v["id"] for v in lab["lab-resources.json"]["resources"])):
        other["network"]=dict(campaign=CAMPAIGN,reserved=a.NETWORK,comparison_sha256=pin,
                              peerings=[],foreign_routes=[],gateways=[],foreign_links=[],exposed_services=[])
    rights=cfg.get("rights") or {}
    if rights.get("tfstate"):other["tfstate"]=rights["tfstate"]
    STAGE="assembling"
    parts,assembled=from_arm(lab,reg,who,sources,other)
    for k in ("release.json","workflow.json"):
        if k in reg or k in lab:parts[k]=reg.get(k,lab.get(k))
    for k,v in rights.get("files",{}).items():
        need(k in ("stop-rights.json","permissions.json","access.json"))
        if v is not None:parts[k]=v
    raw={k:(v if type(v) is bytes else a.pack(v)) for k,v in parts.items()}
    for k in ("stop-test.json","azure-jobs.json","preflight.json","verification.json"):
        raw[k]=sources["evidence/"+k]
    ids=["inventory","access-test","stop-drill"]
    deps={k:sha(v) for k,v in sources.items() if k.startswith("qualification/")}
    raw["workload.json"]=a.pack(dict(campaign=CAMPAIGN,phase="initial",ids=ids,modules=deps,
         executable_sha256=deps["qualification/run.py"],scope="inventory_only",scientific_workloads=[]))
    raw["work.json"]=a.pack(dict(campaign=CAMPAIGN,phase="initial",mode="create",batch=1,concurrency=1,
         status="READY",in_flight=0,ids=ids,scheduled_seconds=7200,plan_sha256=a.PLAN,
         workload_sha256=sha(raw["workload.json"])))
    # This request contains only inventory/read/stop operations. It cannot deploy any Pod.
    need(set(ids)=={"inventory","access-test","stop-drill"} and cfg["survey"]["target"]==[])
    raw["isolation.json"]=a.pack(dict(campaign=CAMPAIGN,public_services=[],undeclared_destinations=[],
         unexpected_secrets=[],mutable_images=[],unapproved_privileges=[],manifest_sha256=sha(raw["workload.json"]),
         scope="qualification_only",scientific_workloads=[]))
    now=int(time.time())
    STAGE="finance"
    try:forecast=funding(cfg,sources,raw,now)
    except Exception as e:
        forecast={"unavailable":True}
        logs["forecast"]=detail(e)
        if re.fullmatch("[a-z_]{3,48}",str(e)):logs["reason"]=str(e)
    STAGE="seal-inputs"
    raw["scope-evidence.json"]=a.pack(cfg)
    # Store the two existing plan copies in place. Never overwrite or re-upload them.
    manifest=dict(schema="trg.aks.inputs/1",campaign=CAMPAIGN,phase="initial",plan_sha256=a.PLAN,
        nonce=os.urandom(16).hex(),as_of=stamp,expires_at=a.utc(a.ts(stamp)+900),files={k:sha(v) for k,v in raw.items()})
    bundle={k:base64.b64encode(v).decode() for k,v in raw.items() if not k.endswith("-plan.jsonl")}
    data=pack(dict(files=bundle,index=manifest,plan_key=PLAN_KEY,commit=COMMIT,checks=checks,
                   assembler=assembled,arm=arm.calls,logs=logs))
    prefix="assessment/"+sha(data)+"/"
    both(prefix+"bundle.json",data)
    dest=root/"evaluation"
    dest.mkdir()
    for k,v in raw.items():(dest/k).write_bytes(v)
    index=a.write(dest,"index.json",manifest)
    STAGE="decision"
    now=int(time.time())
    reader=a.Inputs(dest,index,"initial",now)
    outcome,permit=a.evaluate(reader,"initial",now)
    need(permit is None and not outcome["compute_allowed"])
    audit=a.pack(outcome)
    both(prefix+"refusal.json",audit)
    states={item["control"]:item["status"] for item in outcome["controls"]}
    pub=dict(schema="trg.aks.diagnostic/1",commit=COMMIT,at=outcome["at"],index=index,
             outcome=outcome["outcome"],copies=2,compute_allowed=False,bundle_sha256=sha(data),
             assessment_sha256=sha(audit),controls=states,checks_passed=list(states.values()).count("VERIFIED"),
             forecast=forecast,logs=logs,source_checks=checks,arm_reads=len(arm.calls),cost_http=cfg["cost"]["status"],
             missing=[x["first_missing"] for x in outcome["controls"] if x["first_missing"]],
             partial=[k for k,v in assembled["pieces"].items() if v!="OBSERVED"])
    print("TRG_RECEIPT "+pack(pub).decode(),flush=True)
try:
    with tempfile.TemporaryDirectory() as tmp:review(Path(tmp))
except Exception as e:
    fail("review",e)
    print("TRG_REFUSE",detail(e),flush=True)
    raise RuntimeError(STAGE) from None
