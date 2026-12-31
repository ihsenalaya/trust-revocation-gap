"""Observer of the one enrolled sandbox. Never patches, cannot enroll another Pod."""
import json,re,sys,time
sys.path.insert(0,"/program")
from relay import A,OUT,CA,SERVICE,require
run,stamp=sys.argv[1:]
require(re.fullmatch("nv32h-0[1-8]-[12]",run),"scope")
start=int(stamp)
now=time.time_ns
mono=time.monotonic_ns
base=mono()+start-now()
require(base>mono()+10**9 and base<mono()+170*10**9 and
        int((OUT/"expiry").read_text())*10**9>start+95*10**9,"bound")
data=json.loads((OUT/run/"target").read_bytes())
require(A.HEX.fullmatch(data["sandbox"]),"endpoint")
api=A.Transport(SERVICE,CA,OUT/"key")
for seq in range(161):
    time.sleep(max(0,(base+seq*500000000-mono())/1e9))
    begin=now()
    endpoint=data["sandbox"]
    obj=api.call(endpoint,"read")["workload"]
    require(obj["id"]==endpoint and obj["domain"]==A.TARGET_NS and obj["host_name"]==data["node"]
            and [obj["host_id"],obj["enforcer_id"]]==data["agent"] and obj.get("cap_quarantine") is True
            and not obj.get("share_ns_with") and obj["state"] in ("monitor","discover","quarantined","protect"),"identity")
    cfg=api.call(endpoint,"config")["config"]
    require(type(cfg["quarantine"]) is bool and
       (not cfg["quarantine"] or cfg.get("quarantine_reason")=="user-configured"),"quarantine")
    print(json.dumps(dict(seq=seq,before=begin,after=now(),uid=data["uid"],sandbox=A.sha(endpoint.encode()),
          state=obj["state"],requested=cfg["quarantine"]),separators=(",",":")),flush=True)
time.sleep(2)
