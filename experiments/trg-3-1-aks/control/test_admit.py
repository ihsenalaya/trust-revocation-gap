"""Tests isolés des limites. Aucune action ARM, écriture de reçu ou lecture de secrets."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import admit as a
import clock

NOW=int(a.ts(a.START))+3600


class Inputs:
    verified=False
    until=0

    def __init__(self, **pieces):
        self.pieces=pieces

    def raw(self,k):
        if k not in self.pieces:
            raise a.Missing(k)
        return a.pack(self.pieces[k])

    def get(self,k):
        return a.decode(self.raw(k))


def drill(wait=900, delay=1, target="ACI"):
    return dict(target=target,scope="dedicated",reason="LOST_PROGRESS",state="Stopped",verified=True,
                last_progress_utc=a.utc(NOW-1800),stop_utc=a.utc(NOW-1800+wait),
                confirmed_utc=a.utc(NOW-1800+wait+delay))


def clocks():
    data=[]
    for i in range(481):
        start=10**9+i*clock.STEP+(2000 if i else 0)
        data.append([i,start,(NOW-125)*10**9+start,start+100])
    return dict(schema="trg.aks.initial-clock/1",job="aci-trg31-test",source="CLOCK_REALTIME",
                bracket="CLOCK_MONOTONIC",boot_sha256=a.sha(b"TEST"),samples=data)


def budget():
    meters={k:dict(spent_microusd=0,next_microusd=0,reserve_microusd=0)
            for k in ("compute","disks","network","storage","registry","watchdog")}
    meters["compute"].update(spent_microusd=1000000,next_microusd=73000000,reserve_microusd=1000000)
    return dict(schema="trg.aks.budget/1", authorizes_aks=True,
                campaign=a.CAMPAIGN, currency="USD", observed_utc=a.utc(NOW-20),
                window_start=a.START,scheduled_seconds=1800,teardown_seconds=1200,
                ledger_sha256=a.sha(b"ledger"), tariff_sha256=a.sha(b"tariff"), fx_sha256=a.sha(b"fx"),
                compute_seconds=[256200],meters=meters,posted_microusd=900000,eur_per_usd_ppm=400000)


def cost(b, vote=None, end=None):
    if end is None:
        end=int(a.ts(a.END))
    return a.duration_cost(b,1800,NOW,NOW+300,end,lambda:vote if vote else {})


class Tests(unittest.TestCase):
    def test_explicit_refusal(self):
        for phase in ("initial","science"):
            report,record=a.evaluate(Inputs(),phase,NOW)
            self.assertIsNone(record)
            self.assertEqual(report["outcome"],"REFUSE")
            self.assertFalse(report["compute_allowed"] or report["scientific_allowed"])
            self.assertEqual(len(report["controls"]),20)
            self.assertTrue(all(c["status"]=="MISSING" and c["next_action"] for c in report["controls"]))

    def test_partial_does_not_authorize(self):
        src=Inputs(**{"stop-test.json":drill(),"clock.json":clocks()})
        report,record=a.evaluate(src,"initial",NOW)
        self.assertIsNone(record)
        self.assertEqual(report["partial_checks"]["aci_stop"]["attente_s"],900)
        self.assertEqual(report["partial_checks"]["clock_aci"]["n"],481)
        self.assertFalse(report["index_verified"])

    def test_stop_limits(self):
        for delay in (900,1200):
            self.assertEqual(a.stop_test(drill(delay,300),"ACI",NOW)["attente_s"],delay)
        for obj in (drill(899),drill(1201),drill(900,301),dict(drill(),state="Stopping"),
                    dict(drill(),verified=1),dict(drill(),scope="shared"),dict(drill(),reason="TIMEOUT")):
            with self.assertRaises(ValueError):
                a.stop_test(obj,"ACI",NOW)
        with self.assertRaises(ValueError):
            a.stop_test(drill(),"AKS",NOW)
        self.assertEqual(a.stop_test(drill(target="AKS"),"AKS",NOW)["cible"],"AKS")

    def test_clock_limits(self):
        record=clocks()
        record["samples"][12][2]+=5000000-100
        self.assertEqual(clock.verify(record)["span_ns"],5000000)
        record["samples"][12][2]+=1
        with self.assertRaises(ValueError):
            clock.verify(record)
        for action in ("missing","duplicate","drift"):
            changed=clocks()
            if action=="missing":
                changed["samples"].pop()
            elif action=="duplicate":
                changed["samples"][4]=changed["samples"][3]
            else:
                changed["samples"][250][1]+=100000000
            with self.assertRaises(ValueError):
                clock.verify(changed)

    def test_exact_cost_and_time(self):
        m=budget()
        ok=cost(m)
        self.assertEqual(ok["forecast_total_eur"],30.0)
        self.assertFalse(ok["review_30_eur"])
        for field,value in (("compute_seconds",[256201]),("compute_seconds",[]),
                            ("scheduled_seconds",0),("teardown_seconds",0),("posted_microusd",1000001),
                            ("currency","EUR"),("window_start",a.utc(NOW)),("observed_utc",a.utc(NOW-901))):
            with self.assertRaises(ValueError):
                cost(dict(m,**{field:value}))
        m["meters"]["compute"]["next_microusd"]+=1
        with self.assertRaises(ValueError):
            cost(m)
        with self.assertRaises(ValueError):
            cost(budget(),end=NOW+3299)
        with self.assertRaises(ValueError):
            cost(budget(),end=int(a.ts(a.END))+1)

    def test_partial_estimate_never_authorizes(self):
        for obj in (dict(budget(),schema="trg.aks.partial-metering/1"),
                    dict(budget(),authorizes_aks=False),dict(budget(),authorizes_aks=1)):
            with self.assertRaises(ValueError):
                cost(obj)

    def test_cost_requires_specific_review(self):
        m=dict(budget(),eur_per_usd_ppm=500000)
        with self.assertRaises((KeyError,ValueError)):
            cost(m)
        decision=dict(campaign=a.CAMPAIGN,decision="APPROVED",quote_sha256=a.sha(a.pack(m)),
                      at=a.utc(NOW),forecast_microeur=37500000)
        self.assertTrue(cost(m,decision)["review_30_eur"])
        with self.assertRaises(ValueError):
            cost(dict(m,posted_microusd=1),decision)

    def test_no_work(self):
        gate=a.Gate(Inputs(),"initial",NOW)
        self.assertRaises(a.Missing,gate.schedule)
        for tasks in ([],["measurement"],["inventory","inventory"],["nodecheck","inventory","binding","csi"]):
            gate.r.pieces["identity.json"]=dict(campaign=a.CAMPAIGN,name="FHIR",mode="create",phase="initial",
                subscription_id=self.ident(1),tenant_id=self.ident(2),actor_id=self.ident(3),state="Enabled",
                environmentName="AzureCloud")
            gate.r.pieces["workload.json"]=dict(campaign=a.CAMPAIGN,phase="initial",ids=tasks,
                                                  executable_sha256=a.sha(b"TEST"))
            gate.r.pieces["work.json"]=dict(campaign=a.CAMPAIGN,mode="create",phase="initial",batch=1,
                concurrency=1,in_flight=0,status="READY",plan_sha256=a.PLAN,ids=tasks,scheduled_seconds=600,
                workload_sha256=a.sha(a.pack(gate.r.pieces["workload.json"])))
            with self.assertRaises(ValueError):
                gate.schedule()

    @staticmethod
    def ident(i):
        import uuid
        return str(uuid.UUID(int=i))

    def test_duplicate_keys(self):
        with self.assertRaises(ValueError):
            a.decode(b'{"phase":"initial","phase":"science"}')


if __name__=="__main__":
    unittest.main()
