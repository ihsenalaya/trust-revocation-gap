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
                fresh = kind=="keep" and side!="control" and i>=28
                port = 35001 + (i if kind == "new" else int(fresh))
                record = {"flow":flow, "seq":i, "port":port}
                self.logs[sender].append(dict(record,event="probe",scheduled_ns=ts,start_ns=ts+1,
                    end_ns=ts+(reader.TIMEOUT if blocked else 20), lo_ns=ts+reader.TIMEOUT+5,
                    server=server,status="timeout" if blocked else "ok",write_ns=ts+4,
                    write_ok=True,reply_ns=ts+11,opened_ns=(ts+2 if kind=="new" else self.start+28*reader.STEP+2 if fresh else self.start-1)))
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


class Signed(unittest.TestCase):
    def setUp(self):
        import base64, hashlib, json
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key=Ed25519PrivateKey.generate()
        pub=base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw))
        cmds=[{"Message":str(i)} for i in [1,2,3]]
        signed={}
        for f in reader.FLOWS:
            signed[f]=[]
            for n in range(40):
                h=hashlib.sha256(str(reader.generation(n)).encode()).hexdigest()
                msg=f"trg32-op/v1|{h}|{f}|{n}".encode()
                signed[f].append(base64.b64encode(key.sign(msg)).decode())
        self.files={"commands.json":json.dumps(cmds).encode(), "public.b64":pub,"tickets.json":json.dumps(signed).encode()}
        stamps=reader.tickets_verified(self.files)
        self.case=Cases('test_strict')
        c=self.case
        c.setUp()
        for role,records in c.logs.items():
            n=0
            for r in records:
                f,i=r["flow"],r["seq"]
                g=reader.generation(i)
                r.update(generation=g,ticket_sha256=stamps[f,i],result="accepted")
                if r["event"]=="rx":
                    n+=1
                    r.update(decision_ns=r["received_ns"]+1,lo_ns=r["reply_ns"]+1,active=g,
                             session=1 if f=="control_keep" else g,counter=n,executed=True)
            if role!="client":
                records.extend([dict(event="epoch",generation=1,lo_ns=c.start-100,commands=cmds,public=pub.decode(),start_ns=c.start),
                    dict(event="epoch",generation=2,lo_ns=c.start+2_550_000_000),
                    dict(event="epoch",generation=3,lo_ns=c.start+5_500_000_100),
                    dict(event="operations",counter=n)])
        for f in ("in_keep","out_keep"):
            sender,peer=reader.ROUTES[f.split("_")[0]]
            tx=c.logs[sender]
            rx=c.logs[peer]
            ts=c.start+6_500_000_000
            signal=dict(flow=f,seq=0,generation=1,port=47889,write_ok=True,result="generation",ticket_sha256=stamps[f,0])
            tx.append(dict(signal,event="replay_tx",server=c.ids[peer],scheduled_ns=ts,start_ns=ts+1,
                           opened_ns=ts+2,write_ns=ts+3,reply_ns=ts+11,end_ns=ts+14,status="rejected"))
            rx.append(dict(signal,event="replay_rx",conn=9887,active=3,session=3,received_ns=ts+6,decision_ns=ts+7,
                           reply_ns=ts+9,lo_ns=ts+10,counter=reader.one(rx,"operations")["counter"],executed=False))
            tx.append(dict(event="retire",flow=f,port=35001,opened_ns=c.start-1,
                           begin_ns=ts-1_000_000_000,lo_ns=ts-1_000_000_000+1,closed=True))
            rx.append(dict(event="invalidate",flow=f,generation=1,port=35001,conn=35001,
                           begin_ns=ts-3_950_000_000,lo_ns=ts-3_950_000_000+1,closed=True))

    def verify(self):
        c=self.case
        out=c.result()
        reader.applications(self.files,c.logs,c.ids,c.start,c.down,c.up,out)
        return out

    def test_signed_window(self):
        out=self.verify()
        self.assertEqual(out["verdict"],"PASS")
        self.assertEqual(out["operations_including_challenges"]["target"],dict(received=51,executed=50,rejected=1))
        self.assertEqual(out["operations_including_challenges"]["witness"],dict(received=131,executed=130,rejected=1))

    def test_stale_ticket_failure_kept(self):
        tx,rx=self.case.logs["client"],self.case.logs["target"]
        reader.one(tx,"replay_tx").update(status="ok",result="accepted")
        reader.one(rx,"replay_rx").update(result="accepted",executed=True,counter=51)
        reader.one(rx,"operations").update(counter=51)
        self.assertEqual(self.verify()["verdict"],"FAIL")

    def test_wrong_operation_count(self):
        reader.one(self.case.logs["target"],"operations")["counter"]+=1
        with self.assertRaises(ValueError):
            self.verify()

    def test_different_generation(self):
        self.case.logs["client"][1]["generation"]=3
        with self.assertRaises(ValueError):
            self.verify()

    def test_tampered_signatures(self):
        from cryptography.exceptions import InvalidSignature
        import json
        grant=reader.parse(self.files["tickets.json"])
        grant["in_new"][0]=grant["out_new"][0]
        self.files["tickets.json"]=json.dumps(grant).encode()
        with self.assertRaises(InvalidSignature):
            self.verify()


if __name__=="__main__":
    unittest.main()
