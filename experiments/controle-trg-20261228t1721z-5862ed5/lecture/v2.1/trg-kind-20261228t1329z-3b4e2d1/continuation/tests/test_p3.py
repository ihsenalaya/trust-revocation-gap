"""Synthetic waves. No cluster, external HTTP, disk writes or OS commands."""
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from src import p3

NS=p3.NS
ORIGIN=1780000000
CAMPAIGN=p3.base.CAMPAIGN
IMAGES=["example.invalid/unit@sha256:"+f"{k:064x}" for k in range(80)]


def stamp(t):
    return dict(utc_ns=ORIGIN*NS+round(t*NS),mono_ns=round(t*NS))


def fixture(n=10,partial=False):
    key=p3.p5_source.VolatileKey()
    store=p3.p5_source.source.EvidenceStore(key_path=key,pubkey_path=key,log_path=key)
    refs=p3.refs_for(IMAGES[:n],True)
    wave=p3.Wave(None,io.StringIO(),campaign=CAMPAIGN,namespace="trg-synthetic",attempt="p3-test",
                 images=IMAGES[:n],workers=1,pilot=True,block=1)
    events=[]
    source=[]
    def record(name,t,obj,before=None):
        events.append(wave.log(name,stamp(t if before is None else before),stamp(t),result=obj))
    def iso(t):
        return datetime.fromtimestamp(ORIGIN+t,timezone.utc).isoformat()
    def access(route,t,ref,record):
        source.append(dict(attempt=wave.attempt,campaign=CAMPAIGN,route=route,end=stamp(t),subject=ref,
                      status="OK",event_id=f"src-{len(source)}",http_code=200,returncode=0,record=record))
    pods=[dict(slot=k,ref=ref,namespace=wave.namespace,campaign=CAMPAIGN,
               node=wave.placements[k],uid="pod-"+k,phase="Running",deletion=None,
               containers=[dict(ready=True,running=True,restarts=0,imageID=ref,id="container-"+k)])
          for k,ref in refs.items()]
    record("plan",.1,dict(refs=refs,placements=wave.placements))
    record("deployments",.2,{k:dict(uid="dep-"+k,desired=1,marker=None) for k in refs})
    record("pods",.4,pods)
    record("assessments",.5,{k:dict(uid="ata-"+k,state="TRUSTED",action=None) for k in refs})
    record("metrics",.6,dict(process_start_time_seconds=1234,process_cpu_seconds_total=2))
    record("barrier",.7,dict(size=n))
    for idx,(k,ref) in enumerate(refs.items()):
        access("get",.45,ref,store._sign(dict(subject=ref,status="trusted",version=1)))
        t=1+idx*.001
        event=store._sign(dict(subject=ref,status="revoked",version=2,issued_at=iso(t)))
        event["server_committed_at"]=iso(t+.0001)
        access("revoke",t+.0002,ref,event)
        record("revoke",t+.0003,dict(event=dict(slot=k),issued_at=iso(t),
               server_committed_at=event["server_committed_at"]),before=.8)
        access("get",1.20,ref,event)
    record("assessments",1.3,{k:dict(uid="ata-"+k,state="REVOKED",action="evict") for k in refs})
    record("deployments",1.4,{k:dict(uid="dep-"+k,desired=0,marker="true") for k in refs})
    window=p3.p3_follow.Window()
    for i in range(17):
        t=1.5+i*.25
        record("pods",t,pods[:1] if partial else [])
        pod=events[-1]
        window.observe(pod,i>=4 and not partial,stamp(1.4)["mono_ns"])
        record("follow_cycle",t,dict(pods=pod["event_id"],window=window.result(pod)))
    record("legacy_cut",t,dict(pods=pod["event_id"],ready=not partial))
    record("metrics",5.6,dict(process_start_time_seconds=1234,process_cpu_seconds_total=3.5))
    return events,source,store.public_key_b64


class Tests(unittest.TestCase):
    def test_schedule(self):
        plan=p3.plan()
        self.assertEqual(len(plan),160)
        self.assertEqual(plan,p3.plan())
        for b in range(10):
            self.assertEqual(len({(v["size"],v["workers"]) for v in plan[16*b:16*(b+1)]}),16)
        with self.assertRaises(ValueError):
            p3.refs_for([IMAGES[0]]*10,False)
        with self.assertRaises(ValueError):
            p3.refs_for(IMAGES[:4],False)

    def test_objects(self):
        refs=p3.refs_for(IMAGES,False)
        cfg,deps,atas=p3.manifests("trg-synthetic",CAMPAIGN,refs,"example")
        self.assertEqual(len(atas),80)
        self.assertEqual(cfg["data"]["baseURL"],"http://127.0.0.1:18773")
        for idx,(d,a) in enumerate(zip(deps,atas)):
            s=d["spec"]["template"]["spec"]
            self.assertEqual(s["containers"][0]["image"],a["spec"]["artifactRef"])
            self.assertEqual(s["terminationGracePeriodSeconds"],0)
            self.assertEqual(s["nodeSelector"]["kubernetes.io/hostname"],p3.NODES[idx%2])
            self.assertEqual(a["spec"]["workload"]["name"],d["metadata"]["name"])
            self.assertEqual(a["spec"]["enforcementPolicy"]["onRevoked"],"evict")

    def test_capacity(self):
        nodes={name:dict(allocatable={"pods":"110"},addresses=250) for name in p3.NODES}
        q=[dict(hard={"pods":"84"},used={"pods":"0"})]
        pl={k:p3.NODES[k%2] for k in range(80)}
        p3.capacity(nodes,{},q,pl)
        with self.assertRaises(ValueError):
            p3.capacity(nodes,{p3.NODES[0]:71},q,pl)
        with self.assertRaises(ValueError):
            p3.capacity(nodes,{},[],pl)
        q[0]["used"]["pods"]="5"
        with self.assertRaises(ValueError):
            p3.capacity(nodes,{},q,pl)

    def test_track(self):
        tr=p3.Track()
        def add(t,status="OK",present=False):
            tr.add(dict(start=stamp(t),end=stamp(t),status=status),present)
        add(0)
        add(.5)
        add(.9,"UNKNOWN")
        add(1)
        add(1.5)
        self.assertIsNone(tr.confirmed)
        add(2)
        self.assertIsNotNone(tr.confirmed)
        add(2.4,present=True)
        self.assertIsNone(tr.confirmed)
        self.assertEqual(tr.reappearances,1)
        add(2.5)
        add(3.5)
        self.assertIsNone(tr.confirmed)
        self.assertEqual(tr.gaps,2)

    def test_signed_wave(self):
        out=p3.analyze(*fixture())
        self.assertEqual(out["by_horizon"]["5"],dict(confirmed=10,total=10))
        self.assertAlmostEqual(out["convergence_s"],1.5)
        self.assertAlmostEqual(out["spread_s"],.009)
        self.assertEqual(out["metrics"]["cpu_s"],1.5)
        self.assertIsNone(out["metrics"]["api_calls"])
        self.assertEqual(out["status"],"ok")
        censored=p3.analyze(*fixture(partial=True))
        self.assertEqual(censored["by_horizon"]["60"],dict(confirmed=9,total=10))
        self.assertIsNone(censored["convergence_s"])
        self.assertEqual(censored["status"],"censored")

    def test_reject_incomplete(self):
        rows,source,pub=fixture()
        rows[0]["status"]="UNKNOWN"
        with self.assertRaises(ValueError):
            p3.analyze(rows,source,pub)
        rows[0]["status"]="OK"
        source[1]["record"]["statement"]["subject"]="wrong"
        with self.assertRaises(ValueError):
            p3.analyze(rows,source,pub)
        with self.assertRaises(ValueError):
            p3.complete(dict(kind="PodList",metadata=dict(resourceVersion="12",**{"continue":"next"}),items=[]),"Pod")

    def _mock_usage(self):
        w=p3.Wave(None,io.StringIO(),images=IMAGES[:10],workers=1,pilot=True,block=1,
                  namespace="trg-synthetic",attempt="p3-synthetic",campaign=CAMPAIGN,
                  kubeconfig="/tmp/example",context=p3.base.TARGET)
        host=p3.NODES[0]
        w.usage_journal=io.StringIO()
        w.node_ids={host:"known-worker"}
        w.guard=mock.Mock(return_value={host:{"uid":"known-worker"}})
        body=dict(node=dict(nodeName=host,cpu=dict(time="now",usageCoreNanoSeconds=99),
                       memory=dict(time="now",workingSetBytes=123)),pods=["NOT_RETAINED"])
        response=mock.Mock(returncode=0,stdout=json.dumps(body).encode(),stderr=b"")
        return w,host,response

    def test_pinned_usage(self):
        w,host,success=self._mock_usage()
        fail=mock.Mock(returncode=1,stderr=b"Forbidden user SECRET")
        with mock.patch.object(p3.subprocess,"run",side_effect=[success,fail]) as call:
            w.usage(host)
            self.assertIn("--kubeconfig",call.call_args.args[0])
            self.assertEqual(call.call_args.args[0][-1],"/api/v1/nodes/"+host+
                             "/proxy/stats/summary?only_cpu_and_memory=true")
            with self.assertRaisesRegex(ValueError,"access_denied"):
                w.usage(host)
            self.assertEqual(call.call_count,2)
        logs=w.usage_journal.getvalue()
        self.assertNotIn("NOT_RETAINED",logs)
        self.assertNotIn("SECRET",logs)
        self.assertEqual(json.loads(logs.splitlines()[-1])["returncode"],1)
        self.assertEqual(json.loads(w.journal.getvalue().splitlines()[-1])["status"],"UNKNOWN")

    @mock.patch.object(p3.time,"sleep")
    def test_usage_retry(self,sleep):
        w,host,success=self._mock_usage()
        fail=mock.Mock(returncode=1,stderr=b"deadline exceeded")
        with mock.patch.object(p3.subprocess,"run",side_effect=[fail,success]):
            w.usage(host)
        samples=list(map(json.loads,w.usage_journal.getvalue().splitlines()))
        self.assertEqual([x["status"] for x in samples],["UNKNOWN","OK"])
        self.assertEqual(len({x["sample_id"] for x in samples}),1)
        self.assertEqual([x["retry"] for x in samples],[0,1])
        from src import p3_analysis as analysis
        samples[0].update(start=stamp(0),end=stamp(.1))
        samples[1].update(start=stamp(.6),end=stamp(.8))
        main_stream=[json.loads(line) for line in w.journal.getvalue().splitlines()]
        self.assertEqual(analysis._check_usage(samples,main_stream),
                         dict(kubelet_calls=2,kubelet_unknown=1,kubelet_recovered=1))
        samples[1].update(start=stamp(.4))
        with self.assertRaisesRegex(ValueError,"retry delay"):
            analysis._check_usage(samples,main_stream)
        w.guard.assert_called_once()
        sleep.assert_called_once_with(.5)
        with mock.patch.object(p3.subprocess,"run",return_value=fail) as call:
            with self.assertRaisesRegex(ValueError,"deadline"):
                w.usage(host)
            self.assertEqual(call.call_count,3)
        w.guard.return_value={host:{"uid":"different-worker"}}
        with mock.patch.object(p3.subprocess,"run",side_effect=[fail,success]):
            with self.assertRaisesRegex(ValueError,"node changed"):
                w.usage(host)

    def test_native_identity(self):
        uid="8a91ba3f-7c87-4505-a5c1-c99137ec565d:18:2498"
        rows=[dict(result=dict(process_start_time_seconds=123+t,operator_identity=uid),end=stamp(t))
              for t in (0,1)]
        self.assertEqual(p3.metric_summary(rows)["prometheus_start_range_s"],[123,124])
        rows[-1]["result"]["operator_identity"]=uid+"1"
        with self.assertRaisesRegex(ValueError,"operator changed"):
            p3.metric_summary(rows)
        rows[-1]["result"].pop("operator_identity")
        with self.assertRaises(ValueError):
            p3.metric_summary(rows)

    def test_metrics(self):
        data="""process_start_time_seconds 12
workqueue_queue_duration_seconds_sum{name="artifacttrustassessment"} 5
workqueue_queue_duration_seconds_count{name="artifacttrustassessment"} 2
process_resident_memory_bytes 10000
"""
        first=p3.metric_view(data)
        second=p3.metric_view(data.replace("} 5","} 11").replace("} 2","} 5"))
        rows=[dict(result=first,end=stamp(.2)),dict(result=second,end=stamp(6))]
        output=p3.metric_summary(rows)
        self.assertEqual(output["queue"]["mean_s"],2)
        self.assertEqual(output["rss_peak_bytes"],10000)
        second["process_start_time_seconds"]=15
        with self.assertRaises(ValueError):
            p3.metric_summary(rows)


class AggregationTests(unittest.TestCase):
    def test_denominators(self):
        from src import p3_analysis as analysis
        plan=[dict(exp="p3",size=10,workers=1,id="w1",block=1),
              dict(exp="p3",size=10,workers=1,id="w2",block=2)]
        base=dict(stage="main",campaign=CAMPAIGN,protocol="test",plan=plan[0],trial="w1")
        reg=[dict(base,tag="start",attempt="trial-a",retry_of=None),
             dict(base,tag="end",attempt="trial-a",status="invalid"),
             dict(base,tag="start",attempt="trial-b",retry_of="trial-a")]
        result=analysis.analyze(registry=reg,stage="main",plan=plan)
        cell=result["cells"][0]
        self.assertEqual((cell["attempts"],cell["invalid"],cell["unrun"]),(2,1,1))
        self.assertIsNone(cell["by_horizon"]["5"]["observed_proportion"])
        self.assertEqual(cell["by_horizon"]["5"]["observable_bounds"],[0,1])
        self.assertIsNone(cell["metrics"]["convergence_s"]["median"])
        with self.assertRaises(ValueError):
            analysis.analyze(registry=reg+reg,stage="main",plan=plan)

    def test_paired(self):
        from src import p3_analysis as analysis
        starts=[]
        for i in range(1,11):
            for w in (1,2):
                wave=dict(workers=w,size=10,block=i,rates={"10":{"rate":w/2}},
                          convergence_s=20-w,queue_mean_s=1/w)
                starts.append(dict(first=True,wave=wave))
        result=analysis._paired({(10,1),(10,2)},starts,500,32)
        self.assertEqual(len(result),3)
        self.assertEqual(result[0]["summary"]["median"],.5)
        self.assertEqual(result[0]["summary"]["median_ci95"],[.5,.5])
        self.assertEqual(result[0]["sign_p"],2/2**10)
        self.assertEqual(result[0]["holm_p"],6/2**10)
        self.assertEqual(result[1]["summary"]["median"],-.5)
        self.assertIsNone(analysis._bootstrap([1,2,3],min,500,1))
        self.assertEqual(analysis._bootstrap([1,2,3,4,5],max,500,42),
                         analysis._bootstrap([1,2,3,4,5],max,500,42))

    def test_first_confirmation_sensitivity(self):
        from src import p3_analysis as analysis
        item=dict(slot="aa",t0_ns=ORIGIN*NS,api_confirmation_s=12,state_seen_s=2,scale_seen_s=2,gaps=1)
        wave=dict(artifacts=[item])
        polls=[dict(seq=i+1,start=stamp(t),end=stamp(t),result=[])
               for i,t in enumerate((1,1.5,2,11,11.5,12))]
        out=analysis._sensitivity(polls,wave)
        self.assertEqual(out["holes"],1)
        self.assertEqual(out["first_verified_by_horizon"]["10"],1)
        self.assertEqual(out["first_verified_s"]["aa"],2)
        item["api_confirmation_s"]=2
        with self.assertRaisesRegex(ValueError,"disagreement"):
            analysis._sensitivity(polls,wave)

    def test_bottleneck_signal(self):
        from src import p3_analysis as analysis
        cell=dict(workers=1,size=20,waves_with_http_429=0,
                  metrics={"queue_minus_work_s":{"median_ci95":[.1,.2]}},
                  censored=0,invalid=0,interrupted=0,unrun=0)
        pairs=[dict(start=[10,1],end=[20,1],metric=key,holm_p=.11,
                    summary={"median":.2,"median_ci95":[.1,.3]})
               for key in ("queue_mean_s","convergence_s")]
        summary=analysis._signals([cell],pairs)
        self.assertEqual(summary[0]["descriptive_queue_rise"]["to_size"],20)
        self.assertIsNone(summary[0]["first_queue_signal"])
        self.assertIsNone(summary[0]["first_http_429"])

    def test_non_estimable(self):
        from src import p3_analysis as analysis
        result=analysis.analyze(paths=[],stage="main",plan=p3.plan())
        self.assertEqual(result["scheduled"],160)
        self.assertEqual(len(result["cells"]),16)
        self.assertTrue(all(c["unrun"]==10 for c in result["cells"]))
        self.assertTrue(all(c["by_horizon"]["30"]["observable_bounds"] is None
                            for c in result["cells"]))


if __name__=="__main__":
    unittest.main()
