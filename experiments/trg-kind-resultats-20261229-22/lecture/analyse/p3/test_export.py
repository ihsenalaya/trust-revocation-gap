"""Small synthetic ledger tests, removed immediately after each test."""
import csv
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import export as p


def write(path,*rows):
    path.write_text("".join(json.dumps(row)+"\n" for row in rows),encoding="utf-8")


class Extract(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(tmp.cleanup)
        self.top=Path(tmp.name).resolve()
        self.base=self.top/"continuation"
        self.logs=self.base/"logs"
        self.logs.mkdir(parents=True)
        (self.base/"inventory").mkdir()
        self.t=dict(id="p3-test",trial=91,experiment="P3",exp="p3",block=6,size=10,workers=1)
        self.pilot=dict(id="p3-wave",exp="p3",block=1,size=10,workers=1)
        self.campaign="PRIVATE-campaign"
        proto=dict(campaign=self.campaign,version="2.1-kind",stage="frozen",main=[self.t])
        for path in (self.base,self.top):
            write(path/"protocol.yaml",proto)
        self.pin=hashlib.sha256((self.base/"protocol.yaml").read_bytes()).hexdigest()
        (self.base/"inventory/protocol.sha256").write_text(self.pin)
        self.events=[]
        self.dest=self.top/"new-export"

    def record(self,*,stage="main",num=1,status="ok",retry=None,replay=True,strict=True,missing=False):
        t=self.t if stage=="main" else self.pilot
        key=stage+"-"+t["id"]+"-"+f"{num:012x}"
        meta=dict(campaign=self.campaign,stage=stage,attempt=key,lane="kindnet",trial=t["id"])
        detail=dict(plan=t,protocol=self.pin,namespace="PRIVATE-namespace")
        self.events.append(dict(meta,**detail,tag="start",retry_of=retry))
        if status:
            self.events.append(dict(meta,**detail,tag="end",status=status))
        if replay:
            self.events.append(dict(meta,tag="replayed"))
        write(self.logs/"attempts.jsonl",*self.events)
        if not replay:
            return key
        follow=dict(strict=strict,origin_mono_ns=500,resets=1,legacy_verdict=True,
            sensitivity_all_start_3s=False,final_pods="PRIVATE-P",closing_event="PRIVATE-P" if strict else None,
            last_event_by_stream=dict(pods="PRIVATE-P",assessments="PRIVATE-A",deployments="PRIVATE-D"),
            lower_ns=3*p.NS if strict else p.NS,
            last_lower_ns_by_stream=dict(pods=3*p.NS if strict else p.NS,
                                         assessments=3*p.NS,deployments=29*p.NS//10))
        metrics=dict(samples=8,start_ns=0,end_ns=5*p.NS,workers=1,cpu_s=2.5,rss_peak_bytes=8*2**20,
            active_peak=1,queue_depth_peak=3,api_calls=5,api_429=None,errors=0,collector_calls=4,
            retries=1,throttle=dict(total_s=.01),queue=dict(total_s=4,n=4,mean_s=1),
            work=dict(total_s=2,n=4,mean_s=.5))
        artifacts=[dict(slot=f"d{i:03}",t0_ns=100,trigger_event="PRIVATE-T",source_event="PRIVATE-S",
            ref="PRIVATE-reference"+str(i),state_event="PRIVATE-A",api_event="PRIVATE-P",
            scale_event="PRIVATE-D",verified_s=2,outcome="confirmed",scale_zero=True,
            final_state="REVOKED",reappearances=0,replacements=[],state_seen_s=.8,first_read_s=.6)
            for i in range(10)]
        if missing:
            artifacts[-1].update(verified_s=None,outcome="observation_gap")
        n=9 if missing else 10
        result=dict(complete=True,attempt_id=key,experiment="P3",target="kind-wsl",campaign=self.campaign,
            namespace=detail["namespace"],variant="kind-wsl-api-grace0",pilot=stage=="pilot",block=t["block"],
            workers=1,size=10,status=status,spread_s=0,convergence_s=None if missing else 2,follow=follow,
            counts=dict(digests=10,assessments=10,deployments=10,pods=10),effective=n,all_effective=n==10,
            by_horizon={str(h):dict(confirmed=n,total=10) for h in p.HORIZONS},
            instrumentation=dict(source_errors=0),metrics=metrics,artifacts=artifacts)
        write(self.logs/(key+"-result.jsonl"),result)
        write(self.logs/(key+"-overhead.jsonl"),dict(start=dict(mono_ns=0,user_s=0,sys_s=.1),
            end=dict(mono_ns=8*p.NS,user_s=.2,sys_s=.4,rss_high_KiB=4096),cpu_self_s=.5))
        return key

    def rows(self,name):
        with (self.dest/(name+".csv")).open() as f:
            return list(csv.DictReader(f))

    def test_pilots_costs_and_boundaries(self):
        self.record(stage="pilot")
        self.record(status="censored",strict=False)
        p.export(self.top,self.dest)
        [main],[pilot]=self.rows("main_waves"),self.rows("pilot_waves")
        self.assertEqual(main["convergence_observed_s"],"2")
        self.assertEqual(main["convergence_ok_s"],"")
        self.assertEqual(main["censored_follow"],"True")
        self.assertEqual(pilot["strict"],"True")
        self.assertEqual(pilot["three_streams_3s"],"False")
        self.assertEqual(pilot["follow_min_three_s"],"2.9")
        self.assertEqual(pilot["controller_cpu_cores"],"0.5")
        self.assertEqual(pilot["manager_rss_high_MiB"],"4.0")
        self.assertEqual(pilot["api_429"],"")
        self.assertTrue(all("PRIVATE" not in file.read_text() and str(self.top) not in file.read_text()
                            for file in self.dest.iterdir()))
        with self.assertRaises(ValueError):
            p.export(self.top,self.dest)

    def test_invalid_then_replayed_and_censored(self):
        first=self.record(status="invalid",replay=False)
        self.record(num=2,status="censored",retry=first,missing=True,strict=False)
        p.export(self.base,self.dest)
        [a],[b]=self.rows("main_first"),self.rows("main_slots")
        self.assertEqual(a["analyzed"],"0")
        self.assertEqual(a["rate_60s"],"")
        self.assertEqual(a["max_started_60s"],"1.0")
        self.assertEqual(b["analyzed"],"1")
        self.assertEqual(b["retries_included"],"1")
        self.assertEqual(b["convergence_observed_s_n"],"0")
        self.assertEqual(b["rate_60s"],"0.9")
        self.assertEqual(b["max_started_60s"],"1.0")
        self.assertEqual(b["gaps_unconfirmed"],"1")
        self.assertEqual(b["censored_both"],"1")

    def test_unreplayed_never_reads_results(self):
        self.record(replay=False)
        self.record(stage="pilot",status=None,replay=False)
        p.export(self.top,self.dest)
        self.assertEqual(self.rows("main_waves"),[])
        self.assertEqual(self.rows("pilot_waves"),[])
        self.assertEqual(self.rows("main_first")[0]["ended_without_replay"],"1")
        self.assertEqual(self.rows("pilot_first")[0]["in_progress"],"1")

    def test_scientific_retry_is_rejected(self):
        first=self.record()
        self.record(num=2,retry=first)
        with self.assertRaises(ValueError):
            p.export(self.top,self.dest)
        self.assertFalse(self.dest.exists())

    def test_bogus_success_rejected(self):
        self.record(strict=False)
        with self.assertRaises(ValueError):
            p.export(self.top,self.dest)
        self.assertFalse(self.dest.exists())


if __name__=="__main__":
    unittest.main()
