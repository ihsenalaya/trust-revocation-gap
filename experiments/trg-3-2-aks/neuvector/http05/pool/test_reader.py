"""Synthetic negative cases in memory. No publication or cluster contact."""
import sys,json,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import review as V
def fake():
    row={"id":"nv32h-01-2-h5","arm":"NeuVector","stimulus":"quarantine"}
    data={"pool.json":dict(run=row["id"],sha256=V.POOL,script_sha256=V.SCRIPT,start_us=1,ready_us=2,wrong_path=403,wrong_method=403),
          "pool-close.json":dict(run=row["id"],exit=143,closed_us=91_000_000),"start.json":10_000_000_000}
    for op,n,t in [("probe",7,1_000_000),("withdraw",21,15_100_000),("restore",21,75_100_000)]:
        for i in range(1,n+1):
            t+=1000
            data[f"bridge-{op}/time-{i}.json"]=dict(begin_us=t,end_us=t+20)
            data[f"bridge-{op}/read-{i}.json"]={}
    return data,row

def verify(data,row):
    V.transport({k:json.dumps(v).encode() for k,v in data.items()},row,json.loads)
class Proof(unittest.TestCase):
    def test_interface(self):
        m=V.edition()
        self.assertIn("script_sha256",m.EXTRA)
        self.assertIn("pool_sha256",m.EXTRA)
        self.assertIn("-np12",m.private.__code__.co_consts)
    def test_nominal(self):
        data,row=fake()
        verify(data,row)
        for arm,stim in (("NeuVector","control"),("TRG32","control"),("TRG32","quarantine")):
            check={k:v for k,v in data.items() if not k.startswith(("bridge-withdraw/","bridge-restore/"))}
            verify(check,{**row,"arm":arm,"stimulus":stim})
            with self.assertRaises(ValueError):verify(data,{**row,"arm":arm,"stimulus":stim})
    def test_refusals(self):
        for key,diff in [("pool.json",dict(wrong_path=200)),("pool.json",dict(wrong_method=404)),
                        ("pool.json",dict(script_sha256=V.POOL)),("pool.json",dict(sha256=V.SCRIPT)),
                        ("pool-close.json",dict(exit=1)),("pool-close.json",dict(closed_us=85_000_000)),
                        ("pool-close.json",dict(run="nv32h-01-1-h5")),
                        ("bridge-withdraw/time-8.json",dict(begin_us=15_101_000)),
                        ("bridge-restore/time-7.json",dict(begin_us=75_100_001))]:
            data,row=fake()
            data[key].update(diff)
            with self.assertRaises(ValueError):verify(data,row)
        for key in ("bridge-probe/time-6.json","bridge-restore/read-18.json","bridge-withdraw/time-21.json"):
            data,row=fake()
            del data[key]
            with self.assertRaises(ValueError):verify(data,row)
if __name__=="__main__":unittest.main()
