"""Non-authorizing ARM inventory, with two sealed copies in Azure. Uses the seal.py transport."""
import sys, tempfile
from pathlib import Path
COMMIT="fa136e5b976c4172208da56661ab7bd12f8b1702"
FILES={"control/admit.py":"2149277ad08d4085b81a680480731e7d78c32321",
       "control/clock.py":"d8152f586c262fa3ce8a33c912d135d14f7d9bf1",
       "control/facts.py":"b5c219dc8180afd15d9c61f6cacec701a1c06fb3",
       "terraform/safety/watchdog.json":"7a844b69dc608d3d11625b848282efc3a91213c2"}
def inventory():
    global STAGE
    STAGE="sources"
    pins={}
    with tempfile.TemporaryDirectory() as tmp:
        target=Path(tmp)
        for k,bid in FILES.items():
            raw=ask("https://raw.githubusercontent.com/ihsenalaya/trust-revocation-gap/"+COMMIT+"/experiments/trg-3-1-aks/"+k)[2]
            need(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\x00"+raw).hexdigest()==bid)
            p=target/k
            p.parent.mkdir(parents=True,exist_ok=True)
            p.write_bytes(raw)
            pins[k]=sha(raw)
        STAGE="inputs"
        sys.path.insert(0,str(target/"control"))
        import facts
        arm=facts.ARM(SUB,ARM.split(" ",1)[1])
        STAGE="inventory"
        pieces,checks=facts.lab_only(facts.Facts(arm))
        now=datetime.datetime.now(datetime.timezone.utc).isoformat()
        report=dict(schema="trg.automation.arm/1",issued_utc=now,actor="dedicated_automation",
                    region="francecentral",inputs=pins,commit=COMMIT,checks=checks,calls=arm.calls,items=pieces)
        data=pack(report)
        VERSIONKEY="inventory/"+sha(data)+"/"
        both(VERSIONKEY+"observed.json",data)
        sanitized=dict(schema=report["schema"],scope="lab_only",sha256=sha(data),
                       issued_utc=now,copies_verified=2,checks=checks,target=pieces.get("target-presence.json",{}).get("http"),
                       compute_allowed=False,gate="not_evaluated",inputs=pins,commit=COMMIT)
        print("TRG_RECEIPT "+pack(sanitized).decode(),flush=True)
        for call in arm.calls:
            if call["status"] not in (200,404):
                print("TRG_REFUSE",call["kind"],call["status"])
        return all(s=="READ" for s in checks.values())
try:
    result=inventory()
except Exception as e:
    fail("inventory",e)
    print("TRG_REFUSE",getattr(e,"reason",None).__class__.__name__,[n for f,n in __import__("traceback").walk_tb(e.__traceback__)])
    raise RuntimeError(STAGE) from None
if not result:raise RuntimeError("partial inventory")
