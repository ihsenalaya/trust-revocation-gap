"""Software-only concurrency and cap checks. Fixtures cannot be read as acquisitions."""
import ast
import bisect
from pathlib import Path
import sys
import threading
import types
import unittest
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import layout
import review
import parallel

S=10**9


def code_of(name):
    tree=ast.parse((HERE/"trial.py").read_text())
    body=[x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name==name]
    if len(body)!=1: raise RuntimeError(name)
    return compile(ast.Module(body=body,type_ignores=[]),"trial.py","exec")


def sample(workers):
    h=review.reader()
    h.select_rank(31)
    h.timing=lambda *a:{} # Focus on concurrency, not the separate signed-read replay.
    rank=31
    budget=h.BUDGET
    gap=(60*S+budget-1)//budget
    refs={s:"fixture-"+s for s in h.SLOTS}
    targets=[dict(namespace="trg31-hc-a",assessment=h.ATA_PREFIX+slot,workload="p5-"+slot,
                  image=refs[slot],criticality=h.SLOTS[slot],degradedSeconds=1080//budget,untrustedSeconds=120)
             for slot in h.SLOTS]
    inventory=h.pack(dict(version=1,mode="native",action="audit",strategy="Adaptive",tauSeconds=h.tau_s("Adaptive"),
                   budgetPerMinute=budget,kubeQPS=20,kubeBurst=30,targets=targets))
    pin=h.sha(inventory)
    prior=100
    def stamp(t):
        return dict(lo_ns=t,hi_ns=t+1,utc_ns=10**18+t)
    session="b"*32
    rows=[dict(event="trg31_multi_start",clock=stamp(10),session=session,plan_sha256=pin,
                  targets=12,action="audit",backend="B",mode="native",strategy="Adaptive",concurrency=workers,
                  budget_per_minute=budget)]
    ops=[]
    reads=[]
    for group in range(0,12,workers):
        for slot in range(group,group+workers):
            x=dict(event="trg31_multi_dispatch",clock=stamp(prior),slot=slot,session=session,
               request_id=f"{session}-{slot:02d}-{slot+1}",wait_ns=0,attempt=1,ready=12-slot,inflight=slot-group+1,
               start_ns=prior)
            x["class"]=targets[slot]["criticality"]
            rows.append(x)
            prior+=10
        ds=rows[-workers:]
        for j in range(workers):
            # Finish out of order. Concurrent identities must remain distinct.
            z=ds[workers-1-j]
            slot=z["slot"]
            rid="read-"+str(slot)
            st=(len(ops)+1)*gap+5000+group*2*S
            en=st+S
            ops.append(dict(request_id=rid,artifact_ref=targets[slot]["image"],increment_done_mono_ns=st-40,end_mono_ns=en+10,failed=False))
            reads.append(dict(request_id=rid,subject=targets[slot]["image"],start=dict(mono_ns=st,utc_ns=10**18+st),end=dict(mono_ns=en,utc_ns=10**18+en)))
            rows.append(dict(event="trg31_multi_source",slot=slot,clock=stamp(en+5),request_id=z["request_id"],
                      collector_id=rid,increment=stamp(st-30),start=stamp(st-10),end_headers=stamp(en),
                      code=200,transport_ok=True,grant_elapsed_ns=st-5000,call=1))
            end=dict(event="trg31_multi_end",slot=slot,session=session,clock=stamp(en+20),request_id=z["request_id"],
                     start_ns=z["start_ns"],duration_ns=en+20-z["start_ns"],source_calls=1,source_bad_http=0,attempt=1,result="ok")
            end["class"]=z["class"]
            rows.append(end)
            prior=en+30
    state=dict(workers=workers,inventory_sha256=pin,strategy="Adaptive",namespace="trg31-hc-a",
                 ended=[100*S],multi_counts=dict(start=1,dispatch=12,audit=0,end=12,source=12))
    h.bounds=lambda x:(x["start"]["mono_ns"],x["end"]["mono_ns"])
    h.lines=lambda x:x
    return (h,dict(inventory=inventory,multi_log=rows),state,dict(workers=workers,rank=rank,min_spacing_ns=gap),
            dict(origin=90,cut=90+72*S,prepared=1),refs,ops,reads)


class Tests(unittest.TestCase):
    def test_calendar(self):
        classes=["High"]*4+["Medium"]*4+["Low"]*4
        slots=[4,5,8,6,0,9,1,7,2,10,3,4,11,0]
        rows=[dict(event="trg31_multi_dispatch",slot=i,**{"class":classes[i]}) for i in slots]
        parallel.calendar(rows,classes)
        rows[0],rows[1]=rows[1],rows[0]
        with self.assertRaises(ValueError):parallel.calendar(rows,classes)

    def test_orders(self):
        h=review.reader()
        for b in layout.MATRIX:
            d=layout.layout(b,1)
            for x in d["items"]:
                for k in (x["rank"],d["stimulus"]):
                    h.select_rank(k)
                    self.assertEqual(h.BUDGET,d["budget"])
                self.assertEqual(x["namespace"],"trg31-hc-a")
                self.assertTrue(x["first"]<=x["rank"]<=x["last"]<=60)
            self.assertEqual([x["workers"] for x in d["items"]],[4])

    def test_replay(self):
        for n in (1,4):
            got=parallel.audit(*sample(n))
            self.assertEqual(got["peak_jobs_72s"],n)
            self.assertEqual(got["traffic"]["arrivals_72s"],12)
            self.assertEqual(got["traffic"]["peak_source_active_72s"],min(2,n))

    def test_mutations(self):
        for fault in ("duplicate","identity","inflight","bad_slot","quota","tail","workers"):
            args=sample(4)
            x=args[1]["multi_log"]
            if fault=="duplicate":x[7]["collector_id"]=x[5]["collector_id"]
            if fault=="identity":args[7][0]["subject"]="other"
            if fault=="inflight":x[4]["inflight"]=3
            if fault=="bad_slot":x[3]["slot"]=x[2]["slot"]
            if fault=="quota":x[7]["grant_elapsed_ns"]-=1
            if fault=="tail":x.pop()
            if fault=="workers":args[2]["workers"]=1
            with self.assertRaises((ValueError,RuntimeError,AssertionError),msg=fault):parallel.audit(*args)

    def test_arrival_gate(self):
        for rate in (120,180):
            context=dict(hc=types.SimpleNamespace(S=S),rate=rate,LIMIT=72*S,measuring=0,
                        arrival_lock=threading.Lock(),arrivals=[],need=layout.need,bisect=bisect)
            exec(code_of("admit_read"),context)
            check=context["admit_read"]
            gap=(60*S+rate-1)//rate
            for i in range(rate):check(i*gap)
            check(60*S)
            with self.assertRaises(ValueError):check(60*S+1)
            self.assertEqual(parallel.quota([0,60*S],1,60*S),1)
            with self.assertRaises(ValueError):parallel.quota([0,60*S-1],1,60*S)
            with self.assertRaises(ValueError):parallel.quota([0,72*S-1],1,72*S)

    def test_runner(self):
        # Perform the exact saturated HC parser installation on the pinned source.
        import importlib.util
        import hashlib
        root=HERE.parents[1]
        hc=types.ModuleType("test_hc")
        path=root/"hc/run.py"
        hc.__file__=str(path)
        keys={"need":layout.need,"hc":hc,"file_sha":lambda p:hashlib.sha256(p.read_bytes()).hexdigest(),"Path":Path}
        text=path.read_text()
        exec(compile("\n"*text[:text.index("TRACE_FIELDS =")].count("\n")+text[text.index("TRACE_FIELDS ="):text.index("def acquire(")],str(path),"exec"),vars(hc))
        exec(code_of("load_multireader"),keys)
        keys["load_multireader"](keys["file_sha"](path))
        self.assertIn("grant_elapsed_ns",hc.TRACE_FIELDS["source"])
        self.assertIn("workers",hc.collect_multi.__code__.co_consts)


if __name__=="__main__":
    unittest.main()
