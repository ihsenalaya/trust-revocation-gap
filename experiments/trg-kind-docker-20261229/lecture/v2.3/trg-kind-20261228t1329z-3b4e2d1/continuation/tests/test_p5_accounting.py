"""Synthetic-only tests for dual-window P5 accounting. No cluster client."""
import copy
from email.message import Message
import unittest
from src.p5_accounting import NS, account, request_id

S="PeriodicUniform"
IMAGE="example.invalid/control@sha256:"+"a"*64


def snapshot(start,end,calls):
    return dict(start=dict(mono_ns=start),end=dict(mono_ns=end),status="OK",code=200,returncode=0,
                result=dict(operator_identity="boot:pid:ticks",calls=calls))


def pair(key,when,delay=500000):
    op=dict(request_id=key,artifact_ref=IMAGE,strategy=S,source_type="ControlledEvidence",
            failed=False,reconcile_id="r-"+key,start_mono_ns=when-3000,increment_mono_ns=when-2000,
            increment_done_mono_ns=when-1000,end_mono_ns=when+delay,start_ns=when+10000000,
            increment_ns=when+10001000,end_ns=when+10003000+delay)
    access=dict(route="get",method="GET",subject=IMAGE,status="OK",http_code=200,
                request_id=key,event_id="s-"+key,start=dict(mono_ns=when),end=dict(mono_ns=when+200000))
    return op,access


def fixture():
    begin=snapshot(NS-500000,NS,1)
    end=snapshot(73*NS+6177440,73*NS+8536352,4)
    ops,access=zip(pair("warmup",NS//2),pair("early",2*NS),
                   pair("late",73*NS-100000),pair("tail",73*NS+1855524))
    return [begin,end,list(ops),list(access),{IMAGE},S,72]


class DualWindow(unittest.TestCase):
    def test_tail_keeps_nominal_mismatch(self):
        report=account(*fixture())
        self.assertEqual(report["counter_delta"],3)
        self.assertEqual(report["nominal"]["gets"],2)
        self.assertEqual(report["nominal"]["get_completions"],1)
        self.assertEqual(report["between"]["gets"],3)
        self.assertEqual(report["nominal"]["counter_delta_minus_gets"],1)
        self.assertEqual(report["between"]["counter_delta_minus_gets"],0)
        self.assertEqual(report["tail_get_ids"],["tail"])
        self.assertEqual(report["in_flight"]["nominal_end"],
                         dict(collector=["late"],source=["s-late"]))

    def test_snapshot_ambiguity(self):
        args=fixture()
        op,get=pair("overlap",args[1]["start"]["mono_ns"]+50000)
        args[2].append(op)
        args[3].append(get)
        self.assertEqual(account(*args)["final"]["possible"],[4,5])
        args[1]["result"]["calls"]=5
        report=account(*args)
        self.assertEqual(report["final"]["overlapping_increments"],["overlap"])
        self.assertEqual(report["between"]["counter_delta_minus_gets"],1)

    def test_get_at_nominal_end_is_excluded(self):
        args=fixture()
        op,get=pair("boundary",73*NS)
        args[2][-1],args[3][-1]=op,get
        r=account(*args)
        self.assertEqual(r["tail_get_ids"],["boundary"])
        self.assertEqual(r["nominal"]["increment_without_arrival"],["boundary"])

    def test_error_or_retry_is_not_hidden(self):
        args=fixture()
        duplicate=copy.deepcopy(args[3][2])
        duplicate["event_id"]="retry"
        args[3][2].update(status="UNKNOWN",http_code=503)
        args[3].append(duplicate)
        r=account(*args)
        self.assertEqual(r["nominal"]["source_errors"],1)
        self.assertEqual(r["nominal"]["additional_gets_same_id"],1)
        self.assertEqual(r["nominal"]["distinct_request_ids"],2)

    def test_failed_collector_without_get(self):
        args=fixture()
        args[2][1]["failed"]=True
        args[3].pop(1)
        r=account(*args)
        self.assertEqual(r["nominal"]["collector_failures"],1)
        self.assertEqual(r["nominal"]["increment_without_arrival"],["early"])

    def test_missing_duplicate_unmatched(self):
        for target in ("request_id","source","duplicate","operation","no_operation","foreign","clock"):
            args=fixture()
            if target=="request_id": args[3][0]["request_id"]=None
            if target=="source": args[3].pop()
            if target=="duplicate": args[3].append(args[3][-1])
            if target=="operation": args[2].append(args[2][-1])
            if target=="no_operation": args[2].pop()
            if target=="foreign": args[2][0]["artifact_ref"]="other"
            if target=="clock": args[2][1]["end_mono_ns"]=1
            with self.subTest(target=target),self.assertRaises(ValueError):
                account(*args)

    def test_identity_counter_decrease_or_hidden_reset(self):
        for field,value in (("operator_identity","different"),("calls",0),("calls",2),
                            ("calls",5),("calls",None)):
            args=fixture()
            args[1]["result"][field]=value
            with self.subTest(field=field,value=value),self.assertRaises(ValueError):
                account(*args)

    def test_header_whitelist(self):
        h=Message()
        h["Other-Header"]="unrelated"
        self.assertIsNone(request_id(h))
        h["X-TRG-Request-ID"]="r-12"
        self.assertEqual(request_id(h),"r-12")
        h["X-TRG-Request-ID"]="r-13"
        self.assertIsNone(request_id(h))
        h=Message()
        h["X-TRG-Request-ID"]="invalid space"
        self.assertIsNone(request_id(h))

    def test_unknown_scrape_and_early_scrape(self):
        args=fixture()
        args[0]["status"]="UNKNOWN"
        with self.assertRaises(ValueError):account(*args)
        args=fixture()
        args[1]["start"]["mono_ns"]=72*NS
        with self.assertRaises(ValueError):account(*args)


if __name__=="__main__":
    unittest.main()

