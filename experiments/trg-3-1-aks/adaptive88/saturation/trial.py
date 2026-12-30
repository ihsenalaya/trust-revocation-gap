"""Direct AKS pair. Reuse HC acquisition, source, operator and signed evidence contracts."""
import json
import os
from pathlib import Path
import re
import signal
import sys
import time
import threading
import bisect
from types import SimpleNamespace
HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),"/p5"]
from layout import BASE,SAT,FAMILY,LIMIT,verify_inputs
import replica
import run as hc
from run import arm,need,stamp,digest,file_sha,pack,p5,p5_source,p5_live

old_runtime=hc.runtime
current=None
measuring=None
delay_ns=0
arrival_lock=threading.Lock()
arrivals=[]
rate=None
base_flags=list(hc.FLAGS)


def load_multireader(pin):
    # The archived HC reader already validates the schema and all numeric
    # stamps. Bind the only two extensions to the measured worker count and
    # the monotonic grant log of this image.
    import inspect
    need(file_sha(Path(hc.__file__))==pin=="d45c04e285676abda4b96df70e61d54584b790d9a620f428c1e29343c2496246","hc-reader")
    original=inspect.getsource(hc.collect_multi)
    need(original.count('x["concurrency"] == 1')==1,"concurrency-binding")
    code=original.replace('x["concurrency"] == 1','x["concurrency"] == state["workers"]')
    hc.TRACE_FIELDS["source"]+=" grant_elapsed_ns"
    exec(compile(code,"saturation_hc_reader","exec"),vars(hc))


def admit_read(start):
    # Chronological source receipts, before the artificial service time.
    # An overrun is an explicit acquisition fault. No retry or defer here.
    with arrival_lock:
        bisect.insort(arrivals,start)
        for count,span in ((rate,60*hc.S),(rate*6//5,LIMIT)):
            need(all(b-a>=span for a,b in zip(arrivals,arrivals[count:])),"arrival-quota")
        return measuring


class SignedSource(p5_source.ObservedHandler):
    """Delay only the GET handler, inside the original source journal, not POST."""
    def _record(self,fn):
        def read():
            begin=self.event["start"]["mono_ns"]
            if self.command=="GET":
                origin=admit_read(begin)
                if origin is not None and origin<=begin<origin+LIMIT:
                    time.sleep(delay_ns/10**9)
            return fn()
        return super()._record(read)


class Matched(hc.Guarded):
    """A distinct HC name and key per arm. Replay exactly one stimulus per budget."""
    def __init__(self,*args,**kw):
        stimulus=kw["pair"]
        allocated=p5.plan(accelerated=True)[current["rank"]-1]
        need(stimulus["budget_cpm"]==allocated["budget_cpm"],"allocation")
        super().__init__(*args,**dict(kw,pair=allocated))
        need(self.rank==current["rank"] and self.attempt==current["attempt"] and
             self.strategy==current["strategy"] and self.namespace==current["namespace"],"binding")
        self.allocated=allocated
        self.pair=stimulus
        self.duration,self.events=p5_live.schedule(self.pair,False,False)
        self.meta["pair_id"]=stimulus["pair_id"]
        need(self.duration==72 and self.events==stimulus["events"],"trace")

    def read_metrics(self):
        global measuring
        if measuring is None:
            with arrival_lock:
                result=super().read_metrics()
                measuring=result["end"]["mono_ns"]
                return result
        return super().read_metrics()


def runtime(a,plan,state):
    # HC uses the original rank pair to derive resource names and settings.
    # Only the event order and warm-up come from the separate stimulus.
    p=a.pair
    need(p==plan["pair"] and p["budget_cpm"]==a.allocated["budget_cpm"],"budget")
    try:
        a.pair=a.allocated
        return old_runtime(a,dict(plan,pair=a.allocated),state)
    finally:
        a.pair=p


def put(name,data):
    need(re.fullmatch(r"(?:hc[ua][0-9]{2}/)?[a-z][a-z0-9.-]{0,80}",name) and
         0<len(data)<=hc.LIMIT,"scope")
    hc.keep(hc.ROOT/name,data)
    result=replica.put("a88/"+hc.ROOT.name+"/"+name,data)
    need(result==digest(data),"replica")
    hc.last_progress=hc.now()
    return result


def collect(d,pin):
    global current,measuring,delay_ns,rate
    hc.ROOT=Path("/evidence")/d["run"]
    hc.ROOT.mkdir(mode=0o700)
    hc.sync_dir(hc.ROOT.parent)
    hc.wall_stop=time.time_ns()+760*hc.S
    hc.mono_stop=hc.now()+760*hc.S
    hc.last_progress=hc.now()
    hc.Guarded,hc.runtime,hc.put=Matched,runtime,put
    p5_source.ObservedHandler=SignedSource
    clock=hc.Clock()
    rec=dict(contract=FAMILY,run=d["run"],block=d["block"],spec=pin,started=stamp(),
             completed=False,phase="opening",attempts=[],identity=clock.identity)
    rec["opening_sha256"]=hc.record("opening",dict(rec,configuration=d))
    print("A88S OPEN",d["run"],flush=True)
    try:
        rec["phase"]="preflight"
        hc.capacity()
        stimulus=p5.plan(accelerated=True)[d["stimulus"]-1]
        common=hc.inputs(stimulus,d["stimulus"])
        pins=d["pins"]
        need(common["operator_sha256"]==pins["operator_sha256"]==BASE and
             file_sha(Path("/saturation"))==SAT and common["runner_sha256"]==pins["runner_sha256"] and
             common["modules"]==pins["modules"] and common["dual_sha256"]==pins["dual_sha256"] and
             common["registry"]==d["registry"] and common["revision"]==d["revision"] and
             stimulus["budget_cpm"]==d["budget"],"pins")
        load_multireader(pins["runner_sha256"])
        rate=d["budget"]
        rows=hc.lineage_rows(stimulus,d["stimulus"])
        rec["phase"]="clock"
        clock.thread.start()
        clock.cover(hc.N)
        pre=clock.proof(hc.N)
        need(pre["count"]==481 and pre["span_ns"]<=5000000 and not pre["error"],"clock")
        rec["pre_sha256"]=hc.record("clock-pre",pre)
        print("A88S CLOCK OK",flush=True)
        previous={}
        for item in d["items"]:
            current=item
            arrivals.clear()
            measuring=None
            delay_ns=d["delay_ns"]
            os.environ["HC_FIRST"]=str(item["first"])
            os.environ["HC_LAST"]=str(item["last"])
            hc.BINARY=Path("/saturation")
            need(item["workers"] in (1,4) and base_flags.count("--max-concurrent-reconciles=1")==1,"worker-count")
            hc.FLAGS=[f"--max-concurrent-reconciles={item['workers']}" if f=="--max-concurrent-reconciles=1" else f for f in base_flags]
            need(file_sha(hc.BINARY)==item["binary"],"operator")
            rec["phase"]=item["uid"]
            state=dict(workers=item["workers"],attempt=item["attempt"],arm=item["arm"],uid=item["uid"],
                       strategy=item["strategy"],namespace=item["namespace"],phase="preparation")
            rec["attempts"].append(state)
            line,=[r for r in rows if r["stimulus"]["strategy"]==item["strategy"]]
            plan=dict(common,schema="trg.aks.adaptive88s.plan/1",protocol=FAMILY,version=FAMILY,
                famille=FAMILY,rank=item["rank"],run=d["run"],arm=item["arm"],uid=item["uid"],
                workers=item["workers"],operator_flags=hc.FLAGS,min_spacing_ns=d["min_spacing_ns"],operator_sha256=item["binary"],delay_ns=delay_ns,stimulus=d["stimulus"],
                opening_sha256=rec["opening_sha256"],pre_sha256=rec["pre_sha256"],spec=pin)
            clock.gate()
            print("A88S BEGIN",item["uid"],flush=True)
            hc.run_arm(state,plan,clock,previous,line)
            print("A88S END",item["uid"],state["phase"],state.get("error","none"),flush=True)
            need(state["completed"] and state["archive_verified"],"arm_incomplete")
            previous=state
        rec["phase"]="close"
        clock.cover()
        hc.capacity()
    except Exception as e:
        hc.fail(rec,e)
    finally:
        clock.done.set()
        if clock.thread.ident is not None: clock.thread.join(3)
        proof=clock.proof()
        rec["clock_sha256"]=hc.record("clock",proof)
        rec["completed"]=bool(not hc.cancelled and not clock.thread.is_alive() and
            not proof["error"] and proof["count"]>=hc.N and proof["span_ns"]<=5000000 and
            rec["phase"]=="close" and not rec.get("error") and len(rec["attempts"])==2
            and all(s["completed"] for s in rec["attempts"]))
        rec["ended"]=stamp()
        seal=hc.record("result",rec)
        print("A88S SEALED",rec["completed"],rec["phase"],rec.get("error","none"),seal,flush=True)
    return 0 if rec["completed"] else 2


def main():
    raw=(HERE/"trial.json").read_bytes()
    pin=digest(raw)
    d=json.loads(raw)
    need(pin==os.environ["A88_PIN"] and d["run"]==os.environ["A88_NAME"] and
         all(file_sha(HERE/k)==h for k,h in d["code"].items()),"configuration")
    expected=verify_inputs(SimpleNamespace(**d,attempt=int(d["run"][-2:])))
    need(all(d[k]==v for k,v in expected.items()),"assignment")
    return collect(d,pin)


if __name__=="__main__":
    os.umask(0o077)
    for sig in (signal.SIGTERM,signal.SIGINT):
        signal.signal(sig,hc.stop_requested)
    try:
        rc=main()
    except Exception as e:
        print("A88S ERROR",hc.reason(e),flush=True)
        rc=2
    sys.exit(rc)
