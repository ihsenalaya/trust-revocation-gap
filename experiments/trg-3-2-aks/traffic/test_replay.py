"""In-memory checks only. No cluster, socket, log output or acquisition."""
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("reader", Path(__file__).with_name("replay.py"))
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)


class Cases(unittest.TestCase):
    def setUp(self):
        self.logs = {k: [] for k in reader.ROLES}
        self.ids = {k: k for k in reader.ROLES}
        self.start = 2_000_000_000
        self.down = {"active_lo_ns":self.start+2_500_000_000, "active_hi_ns":self.start+2_500_000_100,
                     "accepted_ns":self.start+2_499_999_999}
        self.up = {k:v+3_000_000_000 for k,v in self.down.items()}
        self.counts = {d:{"Drops":80, "Syn":12, "Payload":4, "Pass":0} for d in ("ingress","egress")}
        for flow in reader.FLOWS:
            side, kind = flow.split("_")
            sender, server = reader.ROUTES[side]
            for i in range(40):
                ts = self.start + reader.STEP*i
                blocked = side != "control" and 13 <= i <= 27
                port = 35001 + (i if kind == "new" else 0)
                record = {"flow":flow, "seq":i, "port":port}
                self.logs[sender].append(dict(record,event="probe",scheduled_ns=ts,start_ns=ts+1,
                    end_ns=ts+(reader.TIMEOUT if blocked else 20), lo_ns=ts+reader.TIMEOUT+5,
                    server=server,status="timeout" if blocked else "ok",write_ns=ts+4,
                    write_ok=True,reply_ns=ts+11,opened_ns=(ts+2 if kind=="new" else self.start-1)))
                if not blocked:
                    self.logs[server].append(dict(record,event="rx",conn=port,received_ns=ts+8,
                                                  reply_ns=ts+9,write_ok=True))

    def result(self):
        return reader.series(self.logs,self.ids,self.start,self.down,self.up,self.counts)

    def test_strict(self):
        self.assertEqual(self.result()["verdict"],"PASS")

    def test_single_delivery_during_denial(self):
        self.logs["target"].append(dict(event="rx",flow="in_keep",seq=19,conn=35001,port=35001,
                                        received_ns=self.start+4_000_000_000,
                                        reply_ns=self.start+4_000_000_001,write_ok=True))
        self.assertEqual(self.result()["verdict"],"FAIL")

    def test_buffered_delivery_is_visible(self):
        self.logs["witness"].append(dict(event="rx",flow="out_keep",seq=19,conn=35001,port=35001,
                                         received_ns=self.start+6_000_000_000,
                                         reply_ns=self.start+6_000_000_001,write_ok=True))
        self.assertEqual(self.result()["streams"]["out_keep"]["delayed_deliveries_after_restore"],[19])

    def test_event_gap(self):
        self.logs["client"].pop()
        self.assertEqual(self.result()["verdict"],"INCONCLUSIVE")

    def test_counter_gap(self):
        self.counts["ingress"]["Payload"]=0
        self.assertEqual(self.result()["verdict"],"INCONCLUSIVE")

    def test_reconnection(self):
        self.logs["client"][40]["opened_ns"]-=5
        self.assertEqual(self.result()["verdict"],"INCONCLUSIVE")

    def test_duplicate(self):
        self.logs["target"].append(self.logs["target"][0])
        with self.assertRaises(ValueError):
            self.result()

    def test_json_duplicate(self):
        with self.assertRaises(ValueError):
            reader.parse('{"a":1,"a":2}')


if __name__=="__main__":
    unittest.main()
