"""Synthetic negative controls only, no deployment, AKS or result output."""
import argparse
from copy import deepcopy
from pathlib import Path
import runpy
import sys
import unittest

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
import mount32, early, test_deadline
sys.path.insert(0,str(HERE))
import mount, confirm as c

S=c.S


class Confirmation(unittest.TestCase):
    def test_terminal_cancel(self):
        def stamp(t):
            return dict(lo_ns=t,hi_ns=t+1,utc_ns=62*c.S+t)
        s=dict(uid="a",rv="3")
        x=dict(s,confirmed=False,reason="cancelled",method="PUT",code=0,data=None,
               before=stamp(15),after=stamp(18),clock=stamp(22))
        end=dict(result="cancelled")
        def verify(a,b=end,trace=None):
            c.terminal_cancel(a,b,trace or [a,b],s,11,14,1)
        verify(x)
        for k,v in dict(rv="2",uid="b",method="POST",code=200,confirmed=True,data={},
                        reason="error",before=stamp(14)).items():
            with self.assertRaises(ValueError):verify(dict(x,**{k:v}))
        with self.assertRaises(ValueError):verify(x,dict(result="ok"))
        with self.assertRaises(ValueError):verify(x,end,[x,end,end])
        with self.assertRaises(ValueError):c.terminal_cancel(x,end,[x,end],s,15,12,1)
        with self.assertRaises(ValueError):c.terminal_cancel(x,end,[x,end],s,11,12,4*c.S)

    def test_derivation(self):
        f=runpy.run_path(str(root/"direct88/p3fix/mount.py"))
        w=f["wave"]((root/"direct88/p3/wave.py").read_text(encoding="utf-8"))
        e=f["evaluator"]((root/"direct88/p3/evaluate.py").read_text(encoding="utf-8"))
        d=(root/"first/spool/dual.py").read_text(encoding="utf-8").replace("q1/","d88p3fix/")
        programs=mount32.modules(w,e,d)
        programs["wave.py"]=early.instrument(programs["wave.py"])
        for name,value in programs.items():
            src=mount.derive(name,value.encode())
            self.assertEqual(c.hashlib.sha256(src).hexdigest(),c.MODULES[name])
            with self.assertRaises(ValueError):mount.derive(name,src)

    def test_scope(self):
        for i in range(1,33):
            if i in (15,17):
                self.assertEqual(m.tag(i,1),f"d32p3r/r{i}/")
                self.assertEqual(m.tag(i,2),f"d32p3r/r{i}/a02/")
                unit,ref,_=m.REF[i]
                sealed=dict(rank=i,id=unit,previous_sha256=ref)
                op=dict(pins=dict(modules=m.PC_MODULES.copy()))
                m._scope(sealed,op)
                self.assertEqual(sealed["additional_primary_units"],0)
                op["pins"]["modules"]["wave.py"]="f"*64
                with self.assertRaises(ValueError):m._scope(sealed,op)
            else:
                with self.assertRaises(ValueError):m.tag(i,1)

    def test_both_lists(self):
        def samples(delay):
            rows=test_deadline.fixture(58_600_000_000)
            late=test_deadline.fixture(delay)[-2]
            rows[-1]["seq"]=7
            rows.insert(-1,dict(late,kind="confirmation32",seq=6))
            return rows
        def replay(rows):
            return c.snapshots(dict(size=2,convergence_complete=True,convergence_ns=52*S),rows,int)
        x=replay(samples(59_995_000_000))
        self.assertTrue(x["both_by_60_proven"] and x["list597_both_by_60"])
        self.assertFalse(replay(samples(59_995_000_001))["list597_both_by_60"])
        for kind in ("missing","changed","mixed","early"):
            rows=samples(59_845_000_000)
            row=rows[-2]["data"]["a"]["trg31-decision-a"]
            if kind=="missing":del rows[-2]
            if kind=="changed":row["uid"]="other"
            if kind=="mixed":row["list_rv"]="new"
            if kind=="early":rows[-2]["start"]=[59*S]*3
            with self.assertRaises(ValueError):replay(rows)

    def test_retry(self):
        def events(i):
            return [dict(event="trg31_multi_dispatch",request_id=str(i),slot=4,inflight=1,attempt=i,
                         lane="normal" if i==1 else "retry",retry_of="" if i==1 else str(i-1),
                         retry_ready=int(i>1),wait_ns=100,clock=dict(hi_ns=i*S,lo_ns=i*S-2)),
                    dict(event="trg31_multi_end",request_id=str(i),slot=4,attempt=i,result="ok" if i==3 else "rejected",
                         exhausted=False,retry_ns=250_000_000*(2**(i-1)),clock=dict(hi_ns=i*S+15,lo_ns=i*S+10))]
        ops=events(1)+events(2)+events(3)
        info=c.schedule(ops)[2]
        self.assertEqual(info["retry_dispatches"],2)
        self.assertEqual(info["retry_succeeded"],1)
        for k,v in (("slot",5),("retry_of",""),("retry_ready",0),("lane","normal"),("attempt",4)):
            wrong=deepcopy(ops)
            wrong[2][k]=v
            with self.assertRaises(ValueError):c.schedule(wrong)
        with self.assertRaises(ValueError):c.schedule(ops[:-1])

    def test_receipt(self):
        stamp=lambda n:dict(lo_ns=n,hi_ns=n,utc_ns=n)
        x=dict(before=stamp(10),after=stamp(30),clock=stamp(32),confirmed=True,uid="a",rv="3",
               name="trg31-decision-pr-17-00",code=200,method="PUT")
        def table():
            return {("PUT",c.CM+"/"+x["name"]):[dict(code=200,start_clock_mono_ns=11,
                    headers_clock_mono_ns=28,failed=False)]}
        reqs=table()
        c.transport(reqs,x)
        with self.assertRaises(ValueError):c.transport(reqs,x)
        for k,v in (("before",stamp(20)),("after",stamp(27)),("rv",""),("code",201)):
            with self.assertRaises(ValueError):c.transport(table(),dict(x,**{k:v}))

    def test_individual(self):
        t0=dict(a=10,b=20)
        def run(links):
            return c.report(dict(convergence_complete=True,size=2,convergence_ns=43*S),links,t0,8,0)
        t=60*S-c.EPS+10
        self.assertTrue(run(dict(a=t,b=t))["individual_both_by_60"])
        late=run(dict(a=t,b=t+1))
        self.assertEqual(late["individual_by_60"],2)
        self.assertFalse(late["individual_both_by_60"])
        self.assertFalse(run(dict(a=t))["individual_both_by_60"])
        self.assertIsNone(run({})["latest_confirmation_ns"])


    def test_wave_receipts(self):
        # Only in-memory clocks and synthetic identifiers, never a campaign outcome.
        date="2020-01-02T00:00:00Z"
        origin=m.exact(date)
        mark=lambda n:dict(lo_ns=n,hi_ns=n,utc_ns=origin+n-2*S)
        op,tx,rows=[],[],[]
        for gen,state in ((1,"TRUSTED"),(2,"REVOKED")):
            snapshot={}
            for i in range(80):
                key=f"pr-15-{i:02d}"
                uid="channel-"+str(i)
                name=c.CHANNEL+key
                at=gen*S+i*100+100
                req="software-"+str(at)
                data=dict(state=state,generation=str(gen),operational="applied",backend="B",
                          image=f"test-{i}",assessmentUID="a"+str(i),workloadUID="w"+str(i))
                common=dict(slot=i,request_id=req,attempt=1)
                op.extend([dict(common,event="trg31_multi_dispatch",clock=mark(at),inflight=1,
                                retry_ready=0,lane="normal",retry_of="",wait_ns=0),
                           dict(data,event="trg31_decision",generation=gen,mono_after_ns=at+1),
                           dict(common,event="trg31_multi_confirm",name=name,before=mark(at+2),after=mark(at+12),
                                clock=mark(at+13),method="PUT",confirmed=True,code=200,uid=uid,rv=str(at),data=data),
                           dict(common,event="trg31_multi_end",clock=mark(at+17),result="ok",exhausted=False)])
                tx.append(dict(sequence=len(tx)+1,path=c.CM+"/"+name,method="PUT",code=200,failed=False,
                               start_clock_mono_ns=at+3,headers_clock_mono_ns=at+11))
                snapshot[key]={name:dict(uid=uid,rv=str(at),data=data)}
            if gen==1:
                op.append(dict(event="trg31_multi_prepare",phase="ready",clock=mark(2*S)))
                rows.append(dict(kind="channels",data=snapshot,end=[2*S]*3))
                rows.extend(dict(kind="revoke",data=dict(name=k,signed=dict(statement=dict(issued_at=date))))
                            for k in snapshot)
            else:
                for kind in ("deadline32","confirmation32","channels"):
                    rows.append(dict(kind=kind,data=deepcopy(snapshot),end=[62*S]*3))

        def run():
            files={name+".jsonl":b"".join(m.pack(line)+b"\n" for line in seq)
                   for name,seq in (("operator",op),("transport",tx))}
            return c.individual(m,dict(size=80,workers=1,rank=15,final_channel_applied=80,
                                convergence_complete=True,convergence_ns=40*S),files,
                                {"samples":[(2*S,origin,2*S)]},rows)
        output=run()
        self.assertEqual(output["individual_by_60"],80)
        self.assertEqual(output["latest_confirmation_ns"],8012)
        self.assertTrue(output["individual_both_by_60"])
        for obj,key in ((rows[-1]["data"]["pr-15-17"][c.CHANNEL+"pr-15-17"],"rv"),
                        (op[2],"uid"),(op[-2],"request_id"),(tx[4],"path")):
            old=obj[key]
            obj[key]="not-linked"
            with self.assertRaises((ValueError,KeyError)):run()
            obj[key]=old

    def test_projection(self):
        row={key:None for key in c.PUBLIC}
        row.update(verified_backup=True,scientific_replay=True,cleanup_reported=True,
                   rank=17,size=80,workers=1,additional_primary_units=0,status="censored",
                   private_detail="never-export")
        self.assertNotIn("private_detail",c.aggregate(row))
        for key,value in (("rank",13),("status","invalid"),("cleanup_reported",False),
                          ("scientific_replay",False),("verified_backup",False),("additional_primary_units",1)):
            with self.assertRaises(ValueError):c.aggregate(dict(row,**{key:value}))


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--aks-root",type=Path,default=HERE.parents[2]/"trg-3-1-aks")
    root=p.parse_args().aks_root
    m=(c.reader(root) if (HERE/"build.json").exists() else
       c._reader(root,dict(operator="f"*64,image="sha256:"+"b"*64)))
    # Regression coverage on a complete trajectory for the new target namespace.
    text=(root/"direct88/p3conflict/test_conflict.py").read_bytes()
    if c.hashlib.sha256(text).hexdigest()!="7f6a2706aba3bbe1e9cf9188c0fb38bf5b615c2f34b633e94dd47586155164f2":
        raise ValueError("fixture_drift")
    s=text.decode()
    a=m
    exec(compile(s[s.index("class TestEviction"):s.index("if __name__")].replace("pc-02-00","pr-15-00"),
                 "historical-tests","exec"))
    unittest.main(argv=[sys.argv[0]])
