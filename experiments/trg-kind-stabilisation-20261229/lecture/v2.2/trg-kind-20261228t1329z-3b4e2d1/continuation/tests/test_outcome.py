"""Offline contracts. No cluster, real credentials or raw campaign files."""
from copy import deepcopy
import json
import unittest

from src import outcome as o, p5, p5_accounting as accounting

NS = o.NS


def frame(exp, stage, **kw):
    trial = dict(id=exp+"-test", exp=exp, **kw)
    attempt = stage+"-"+trial["id"]+"-000000000001"
    row = dict(attempt_id=attempt) if exp in ("p3","p5") else dict(attempt=attempt)
    if exp != "p2":
        row.update(complete=True, pilot=stage=="pilot", target="kind-wsl")
    if exp != "p5":
        row["status"] = "ok"
    return trial,stage,row,attempt


def p5_case(stage="main", tail=False, censored=False):
    pilot = stage=="pilot"
    calibration = stage=="calibration"
    pair = next(x for x in p5.plan(accelerated=not pilot) if x["budget_cpm"]==120)
    strategy = "Adaptive"
    trial,_,row,attempt = frame("p5",stage,pair=pair,strategy=strategy)
    duration=30 if pilot else 72
    uid="operator"
    row.update(pair_id=pair["pair_id"], strategy=strategy, budget_cpm=120, calibration=calibration,
               source_complete=True,supplementary=stage=="supplementary",operator_uid=uid,
               operator_uid_end=uid,operator_identity_source="boot:pid:ticks",calls_start=12,
               calls_end=24+int(tail),duration_s=duration,checks={},requests=[],events=[],
               skipped_start=None, skipped_end=None,source_cpm=12*60/duration,
               metrics_window_s=duration+.01,delta_calls_minus_requests=int(tail))
    def snap(a,b,n):
        return dict(start=dict(mono_ns=a),end=dict(mono_ns=b),code=200,returncode=0,status="OK",
                    result=dict(calls=n,operator_identity=uid))
    t=3*NS
    stop=t+duration*NS
    start=snap(t-1000,t,12)
    end=snap(stop+6_000_000,stop+10_000_000,24+int(tail))
    ops,access=[],[]
    def add(slot,when,ref,rid):
        ops.append(dict(start_mono_ns=when-5,increment_mono_ns=when-4,increment_done_mono_ns=when-3,
                        end_mono_ns=when+2,start_ns=when,increment_ns=when+1,end_ns=when+2,
                        request_id=rid,reconcile_id="r-"+rid,artifact_ref=ref,strategy=strategy,
                        source_type="ControlledEvidence",failed=False))
        event=dict(start=dict(mono_ns=when),end=dict(mono_ns=when+1),method="GET",route="get",
                   request_id=rid,event_id="s-"+rid,subject=ref,status="OK",http_code=200)
        access.append(event)
        if t<=when<stop:
            row["requests"].append(dict(id=event["event_id"],request_id=rid,at_s=(when-t)/NS,
                                        slot=slot,status="OK"))
    refs=set()
    for i,e in enumerate(pair["events"]):
        slot=e["slot"]
        ref=f"example.invalid/study@sha256:{i:064x}"
        refs.add(ref)
        when=3+i*.5 if pilot or calibration else e["offset_ms"]/1000
        add(slot,t-NS+i,ref,"warm-"+slot)
        add(slot,t+round((when+1)*NS),ref,"obs-"+slot)
        row["checks"][slot]=[-1,when+1]
        if not calibration:
            miss=censored and i==0
            row["events"].append(dict(slot=slot,event_id=e["event_id"],artifact_ref=ref,
                trusted_ready=True,signed_verified=True,version_initial=1,version_revoked=2,
                observed_through_end=True,accepted_s=row["checks"][slot],t0_s=when,
                t0_bounds_s=[when,when+.01],read_revoked=not miss,
                state_bounds_s=None if miss else [when+1,when+1.5]))
        if tail and i==0:
            add(slot,stop+1_855_524,ref,"tail")
    row["accounting"]=accounting.account(start,end,ops,access,refs,strategy,duration)
    return trial,stage,row,attempt


def p14_case(exp="p4",stage="main"):
    trial,_,row,attempt=frame(exp,stage,profile="grace0",block=1)
    long=exp=="p1"
    channels=("api/manager","cri/a","cri/b","linux/a","linux/b")
    stream={k:dict(met=True,last=dict(state="ABSENT",event=k,bounds_ns=[200,210])) for k in channels}
    row.update(experiment="P1-long" if long else "P4+P1",long=long,block=1,profile="grace0",
        series=(("additional" if long else "sensitivity") if stage=="supplementary"
                else "pilot" if stage=="pilot" else "continuation"),
        evidence=dict(v1=True,v2=True,controller_v2=True,reads=2,failed_reads=0),
        timing_ns=dict(t0=[1,2],controller_get=[3,4],t_state=[4,5],transition_record=dict(to="REVOKED")),
        bindings={"c1":dict(initial=True),"c2":dict(initial=True)},witnesses={"a":{},"b":{}},
        control=dict(probe="control_ok"),
        observers=dict(confirmed=True,reappeared=False,replacement_uids=[],replacement_cids=[],
                       stats={k:dict(reappearances=0) for k in channels},
                       api=dict(confirmed=[20,21]),cri=dict(confirmed=[22,23]),linux=dict(confirmed=[24,25])),
        followup=dict(covered=True,censored=False,legacy=dict(covered=True),required_ns=195,cap_ns=220,
                      streams=stream,unbound=[],contract=dict(original_s=60 if long else 1)))
    return trial,stage,row,attempt


def p3_case():
    trial,stage,row,attempt=frame("p3","main",size=10,workers=4,block=1)
    row.update(experiment="P3",variant="kind-wsl-api-grace0",block=1,size=10,workers=4,
        counts=dict(digests=10,deployments=10,assessments=10,pods=10),effective=10,all_effective=True,
        artifacts=[dict(slot=f"d{i:03}",ref=str(i),verified_s=2,outcome="confirmed",scale_zero=True,
                        final_state="REVOKED",api_event="a",scale_event="s",state_event="t",
                        trigger_event=f"t{i}",source_event=f"r{i}") for i in range(10)],
        by_horizon={str(h):dict(confirmed=10,total=10) for h in (5,10,30,60)},
        follow=dict(strict=True,closing_event="p",final_pods="p",lower_ns=3*NS))
    return trial,stage,row,attempt


def p2_case(control=False):
    trial,stage,row,attempt=frame("p2","pilot",trial=4 if control else 1,block=1,
                                arm="control" if control else "quarantine",
                                placement="intra" if control else "inter")
    pos=dict(events=list("abcde"),verdicts=list("uvwxy"))
    result="CONTROL_OK" if control else "POLICY_BLOCK_OBSERVED"
    report=dict(arm=trial["arm"],placement=trial["placement"],status=result,
                pre={k:True for k in o.FLOWS},coverage={k:True for k in o.FLOWS},
                instrument={k:dict(n=5,errors=0,missing_rounds=0,counts=dict(OK=5)) for k in o.FLOWS},
                attribution=None if control else pos,policy=None if control else dict(uid="p"),
                recovery=None if control else {k:dict(event_id=k) for k in o.FLOWS})
    if not control:
        report["instrument"]["target"]["counts"]={"OK":0,"TIMEOUT":5}
    row.update(p2=result,trial=dict(trial,experiment="P2"),causal="control" if control else "confirmed",
               t0=[100,101],report=report,problems=[],wall_probe_bytes=1000,
               source=dict(before={"e":1},after={"e":2},chain={"request_id":"r"}),
               visibility=dict(samples=1,forwarded_probes=5,dropped=0))
    return trial,stage,row,attempt

class Outcomes(unittest.TestCase):
    def assert_label(self,case,expected):
        t,stage,row,attempt=case
        original=deepcopy(row)
        self.assertEqual(o.validate(t,stage,row,attempt=attempt),expected)
        self.assertEqual(row,original)
        saved=json.loads(json.dumps(row))
        self.assertEqual(o.validate(t,stage,saved,attempt=attempt),expected)

    def rejected(self,case):
        t,stage,row,attempt=case
        with self.assertRaises(o.InvalidOutcome):
            o.validate(t,stage,row,attempt=attempt)

    def test_explicit_native_outcomes_only(self):
        for case in (p14_case(),p14_case("p1"),p2_case(),p3_case()):
            self.assert_label(case,"ok")
            for value in (None,"","success","complete","completed","invalid",True,[]):
                bad=deepcopy(case)
                bad[2]["status"]=value
                self.rejected(bad)
            del case[2]["status"]
            self.rejected(case)

    def test_no_default_even_for_partial_evidence(self):
        for t,stage,row,attempt in (p14_case(),p3_case(),p2_case(),p5_case()):
            for bad in (None, {}, "ok", {"status":"ok"}, {"complete":True,"source_complete":True}):
                self.rejected((t,stage,bad,attempt))
            self.rejected((t,stage,row,attempt+"x"))
            self.rejected((dict(t,exp="other"),stage,row,attempt))

    def test_p14_unfavorable_is_terminal_even_if_followup_censored(self):
        for exp in ("p1","p4"):
            for stage in ("pilot","main","supplementary"):
                case=p14_case(exp,stage)
                self.assert_label(case,"ok")
                row=case[2]
                row["followup"]["streams"]["cri/b"]["met"]=False
                row["followup"].update(covered=False,censored=True)
                self.rejected(case)
                row["status"]="censored"
                self.assert_label(case,"censored")
                row["observers"].update(reappeared=True,replacement_cids=["new"])
                row["status"]="failed"
                self.assert_label(case,"failed")
                row["status"]="ok"
                self.rejected(case)

    def test_missing_technical_evidence(self):
        for key in ("evidence","control","followup","observers","bindings","witnesses"):
            case=p14_case()
            del case[2][key]
            self.rejected(case)
        case=p14_case()
        del case[2]["followup"]["streams"]["cri/b"]
        self.rejected(case)

    def test_p2_loss_or_missing_instrument_not_a_success(self):
        for control in (False,True):
            case=p2_case(control)
            self.assert_label(case,"ok")
            row=case[2]
            row["report"]["coverage"]["target"]=False
            self.rejected(case)
            row["p2"]=row["report"]["status"]="INCOMPLETE_CONTROL" if control else "INCOMPLETE_OBSERVATION"
            row["report"]["attribution"]=None
            row["causal"]="control" if control else "indeterminate"
            row["status"]="failed"
            self.assert_label(case,"failed")
            del row["report"]["instrument"]["target"]
            self.rejected(case)

    def test_p2_recovery_attribution_and_censoring(self):
        case=p2_case()
        row=case[2]
        row["report"]["recovery"]["target"]=None
        self.rejected(case)
        row["status"]="failed"
        self.assert_label(case,"failed")
        row["report"]["attribution"]["verdicts"][2]="u"
        self.rejected(case)
        row["report"]["attribution"]=None
        row["p2"]=row["report"]["status"]="NO_STABLE_LOSS_BY_HORIZON"
        row["causal"]="indeterminate"
        row["status"]="censored"
        self.assert_label(case,"censored")
        row["problems"]=["no_identifiable_rule"]
        self.rejected(case)
        row["status"]="failed"
        self.assert_label(case,"failed")

    def test_p3_followup_and_horizon(self):
        case=p3_case()
        row=case[2]
        row["follow"]["lower_ns"]=3*NS-1
        self.rejected(case)
        row["follow"].update(strict=False,closing_event=None)
        self.rejected(case)
        row["status"]="censored"
        self.assert_label(case,"censored")
        row["by_horizon"]["60"]["confirmed"]=9
        self.rejected(case)
        del row["by_horizon"]["60"]
        self.rejected(case)

    def test_p3_unconfirmed_artifact_is_retained(self):
        case=p3_case()
        row=case[2]
        row.update(status="censored",effective=9,all_effective=False)
        row["artifacts"][3].update(verified_s=None,outcome="observation_gap",api_event=None)
        row["follow"].update(strict=False,closing_event=None)
        for h in row["by_horizon"].values():
            h["confirmed"]=9
        self.assert_label(case,"censored")
        row["artifacts"].pop()
        self.rejected(case)

    def test_p5_producer_has_no_status_field(self):
        for stage in ("pilot","main","calibration","supplementary"):
            case=p5_case(stage)
            self.assertNotIn("status",case[2])
            self.assert_label(case,"ok")
            self.assertNotIn("status",case[2])
            case[2]["status"]="failed"
            self.assert_label(case,"failed")
            case[2]["status"]=None
            self.rejected(case)

    def test_p5_strict_proof_flags(self):
        for stage in ("pilot","main","calibration","supplementary"):
            for key in ("source_complete","complete"):
                case=p5_case(stage)
                for bad in (False,1,"true",None):
                    case[2][key]=bad
                    self.rejected(case)
                del case[2][key]
                self.rejected(case)

    def test_p5_censoring_is_not_lost_observation(self):
        case=p5_case(censored=True)
        self.assert_label(case,"censored")
        row=case[2]
        row["status"]="ok"
        self.rejected(case)
        row.pop("status")
        row["events"][0]["observed_through_end"]=False
        self.rejected(case)

    def test_p5_cost_difference_is_preserved(self):
        case=p5_case(tail=True)
        self.assert_label(case,"ok")
        row=case[2]
        self.assertEqual(row["delta_calls_minus_requests"],1)
        self.assertEqual(row["accounting"]["between"]["counter_delta_minus_gets"],0)
        row["delta_calls_minus_requests"]=0
        self.rejected(case)

    def test_p5_probe_loss_or_counter_reset(self):
        for key in ("request","account","between","operator","op_lifetime","source","lost","time","missing_id"):
            case=p5_case()
            row=case[2]
            if key=="request": row["requests"].pop()
            if key=="account": del row["accounting"]
            if key=="between": del row["accounting"]["between"]
            if key=="operator": row["operator_uid_end"]="other"
            if key=="op_lifetime": row["accounting"]["operator_lifetime_verified"]=False
            if key=="source": row["requests"][0]["status"]="UNKNOWN"
            if key=="lost": row["calls_end"]=1
            if key=="time": row["metrics_window_s"]=71
            if key=="missing_id": del row["requests"][0]["request_id"]
            with self.subTest(key=key):
                self.rejected(case)

    def test_p5_missing_or_extra_events(self):
        case=p5_case("pilot")
        case[2]["events"].pop()
        self.rejected(case)
        case=p5_case("calibration")
        case[2]["events"].append({})
        self.rejected(case)
        case=p5_case()
        case[2]["events"][0]["signed_verified"]=False
        self.rejected(case)


if __name__=="__main__":
    unittest.main()

