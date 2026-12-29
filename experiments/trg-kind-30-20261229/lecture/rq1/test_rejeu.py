"""Contrôles du recalcul public. Mutations limitées à des copies en mémoire."""
import argparse
import copy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent))
import analyse as a
import commun as c
import controle as ctl


class Dates(unittest.TestCase):
    def test_timezone(self):
        self.assertEqual(c.parse("2025-01-03T03:04:05.001","nvd"),
                         c.parse("2025-01-03T05:04:05.001+02:00","ghsa"))
        for key in ("ghsa","osv"):
            with self.assertRaises(ValueError):
                c.parse("2025-01-03T03:04:05.001",key)

    def test_fraction_seconds(self):
        self.assertEqual(c.parse("1970-01-01T00:00:00.000000001Z","osv"),(1,1))
        self.assertEqual(c.parse("1970-01-01T00:00:00Z","osv"),(0,10**9))

    def test_uncertain_sign(self):
        rows=[dict(ns=x,margin=2)for x in (-3,-2,0,2,3)]
        out=a.summary(a.HIST,"x","x",rows,axis="test")
        self.assertEqual([out[x] for x in ("negatifs","nuls","positifs")],[2,1,2])
        self.assertEqual([out[x] for x in ("negatifs_hors_marge","ordre_sensible","positifs_hors_marge")],[1,3,1])

    def test_missing_never_zero(self):
        self.assertEqual(a.field("ok",None)["status"],"date_absente")
        self.assertEqual(a.field("ok","invalide")["status"],"date_invalide")
        with self.assertRaises(ValueError):
            c.parse("2024-02-31T12:15:00Z","osv")

    def test_matching(self):
        y="CVE-2024-0001"
        item=dict(cve=y,published="2025-01-03T02:03:00Z",modified=None,withdrawn=None)
        row=dict(state="ok",items=[item],ids=[y])
        self.assertEqual(a.match("nvd",row,y)["status"],"ok")
        self.assertEqual(a.match("nvd",dict(row,items=[]),y)["status"],"absent")
        self.assertEqual(a.match("nvd",dict(row,items=[item,item]),y)["status"],"ambigu")
        self.assertEqual(a.match("osv",row,"CVE-2025-1111")["status"],"cle_incompatible")
        self.assertEqual(a.match("nvd",dict(row,items=[dict(item,rejected=True)]),y)["status"],"retire")

    def test_historical_dates(self):
        data=a.old_records()
        self.assertEqual(len(data),300)
        self.assertEqual(sum(len(a.eligible(r))==3 for r in data),252)
        for metric,pop,n,median in (
            ("nvd_osv",a.PAIR,274,1056.1965),("nvd_osv",a.TRI,252,251.3325),
            ("ghsa_osv",a.PAIR,253,86422),("ghsa_osv","hors_mai_2022",155,11304.562),
            ("ghsa_osv",a.TRI,252,86421)):
            vals=a.subgroup([i for r in data if (i:=a.interval(r,metric))],pop)
            self.assertEqual(len(vals),n)
            self.assertEqual(a.stat.median(r["ns"]for r in vals)/c.NS,median)

    def test_rekor(self):
        with patch.object(a,"old_ci",return_value=(None,None)):
            pairs,stats=a.rekor()
        self.assertEqual((len(pairs),stats[0]["n"],stats[0]["mediane_s"]),(1000,944,18))

    def test_may_is_ghsa_not_cve(self):
        r=dict(id="CVE-2019-0001",month=None,
               nvd=a.field("absent"),ghsa=a.field("ok","2022-05-01T10:00:00Z"),
               osv=a.field("ok","2022-04-30T01:00:00Z"))
        t=a.interval(r,"ghsa_osv")
        self.assertTrue(t["may"])
        self.assertEqual(t["dimensions"]["annee_cve"],"2019")
        self.assertEqual(t["dimensions"]["periode_osv"],"avant")

    def test_group_cutoff(self):
        rows=[dict(ns=1,month=str(i)) for i in range(7)]
        self.assertEqual(a.cluster_ci(rows),(None,None))
        self.assertEqual(a.cluster_ci(rows+[dict(ns=1,month="7")]),(1,1))


class File:
    def __init__(self,body):
        self.body=body

    def exists(self):
        return self.body is not None

    def read_bytes(self):
        return self.body


class Memory:
    def __init__(self,root):
        self.files={name.name:name.read_bytes()for name in root.iterdir()
                    if name.name in ("observations.jsonl","selection.json","recu.json","interruptions.jsonl")}

    def __truediv__(self,key):
        return File(self.files.get(key))


class Projected(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.memory=Memory(cls.source)
        cls.log,cls.frame,cls.chosen,cls.manifest=ctl.verify_capture(cls.memory,cls.partial)

    def test_exact_sample(self):
        self.assertEqual((len(self.frame),len(self.chosen)),(2400,480))
        self.assertEqual(len({r["cve"] for r in self.chosen}),480)
        self.assertFalse(c.previous()&{r["cve"] for r in self.chosen})
        self.assertEqual(set(a.Counter(r["month"]for r in self.chosen).values()),{20})

    def test_corrupted_prefix(self):
        for name in ("selection.json","observations.jsonl"):
            temp=copy.deepcopy(self.memory)
            temp.files[name]=b" "+temp.files[name]
            with self.assertRaises(ValueError):
                ctl.verify_capture(temp,self.partial)

    def test_removed_request(self):
        temp=copy.deepcopy(self.memory)
        records=temp.files["observations.jsonl"].splitlines(keepends=True)
        temp.files["observations.jsonl"]=b"".join(records[:30]+records[31:])
        with self.assertRaises(ValueError):
            ctl.verify_capture(temp,self.partial)

    def test_unexpected_content(self):
        x=self.log[0]["items"][0]
        with self.assertRaises(ValueError):
            ctl.check_item(dict(x,summary="interdit"),"ghsa")

    def test_invalid_key(self):
        x=self.log[0]["items"][0]
        with self.assertRaises(ValueError):
            ctl.check_item(dict(x,cve="autre"),"ghsa")

    def test_unjournalled_request(self):
        prior=ctl.load('{"after":39,"cause":"capacite","event":"interruption","host_available_MiB":1111,'
            '"utc":"2026-12-29T19:13:49+00:00","prefix":"'+ctl.PREFIX+'","selection":"'+ctl.SELECTION+'"}')
        with self.assertRaises(ValueError):
            ctl.interruptions([prior],self.log[:39]+[dict(seq=40,state="ok")],False)

    def test_missing_has_distinct_category(self):
        rows=a.new_records(self.log[:39],self.chosen)
        self.assertEqual(sum(r["nvd"]["status"]=="non_demande"for r in rows),180)
        self.assertTrue(all(r["osv"]["status"]=="non_demande"for r in rows))

    def test_duplicate_json_key(self):
        with self.assertRaises(ValueError):
            ctl.load('{"key":"v","key":"v"}')


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture",type=Path,default=c.BASE/"capture")
    parser.add_argument("--partiel",action="store_true")
    args=parser.parse_args()
    Projected.source=args.capture
    Projected.partial=args.partiel
    unittest.main(argv=[sys.argv[0]])
