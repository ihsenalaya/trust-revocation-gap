"""Contrôles construits en mémoire, sans réseau ni accès à la cohorte."""
import io
import contextlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent))
import commun as c
import collecter as q


def alert(i,month="2024-01",**more):
    item=dict(type="reviewed",ghsa_id=f"GHSA-aaaa-bbbb-{i:04d}",cve_id=f"CVE-2024-{i:04d}",
              published_at=month+"-01T04:05:06Z",description="confidentiel")
    item.update(more)
    return c.project_ghsa(item)


def pages():
    return [dict(month=m,items=[])for m in c.MONTHS]


class Instrument(unittest.TestCase):
    def test_pins(self):
        self.assertEqual(len(c.previous()),300)
        self.assertEqual(c.protocol()["target"],480)

    def test_scope(self):
        self.assertIn("2024-02-29",q.target("ghsa","2024-02",[]))
        with self.assertRaises(ValueError):q.target("ghsa","2023-02",[])
        with self.assertRaises(ValueError):q.target("osv","2024-02",["autre"])
        with self.assertRaises(ValueError):q.target("nvd","2024-02",["CVE-2024-0001"]*21)

    def test_projection(self):
        x=alert(1,body=["secret"],user="secret")
        self.assertFalse(any(w in c.encode(x) for w in ("confidentiel","secret","body")))
        self.assertFalse(c.project_osv(dict(id="autre"))["cve"])
        self.assertTrue(c.project_nvd(dict(cve=dict(id="CVE-2024-0001",vulnStatus="Rejected")))["rejected"])

    def test_sampling(self):
        p=pages()
        p[0]["items"]=[alert(i)for i in range(90)]
        p[2]["items"]=[alert(1,month="2024-03"),alert(111,month="2024-03")]
        a,b=c.select(p,{"CVE-2024-0000"})
        self.assertEqual(len(b),21)
        self.assertEqual(sum(r["category"]=="doublon"for r in a),1)
        self.assertFalse(any(r["cve"]=="CVE-2024-0000"for r in b))
        p[0]["items"].reverse()
        self.assertEqual([x["cve"]for x in b],[x["cve"]for x in c.select(p,{"CVE-2024-0000"})[1]])

    def test_missing_and_invalid(self):
        p=pages()
        p[0]["items"]=[alert(1,cve_id=None),alert(2,type="unreviewed"),alert(3,published_at=None),
                       alert(4,withdrawn_at="2024-03-01T01:00:00Z"),
                       alert(5,identifiers=[dict(type="CVE", value="CVE-2023-0001")])]
        self.assertEqual(c.select(p,set())[1],[])

    def test_months(self):
        p=pages()
        p[0],p[1]=p[1],p[0]
        with self.assertRaises(ValueError):c.select(p,set())

    def test_precision(self):
        self.assertEqual(c.parse("2024-01-01T01:00:00.004+01:00","osv"),
                         c.parse("2024-01-01T00:00:00.004","nvd"))
        self.assertEqual(c.parse("2024-01-01T00:00:00.000000001Z","ghsa")[1],1)
        self.assertEqual(c.project_date("2024-01-01T01:00:00","osv"),"invalide")

    def test_failure_budget(self):
        for code,limit in ((403,1),(429,1),(500,3),(401,1)):
            def request(row,budget):
                row.update(state="http",code=code)
            with tempfile.TemporaryFile(mode="w+") as stream, contextlib.redirect_stdout(io.StringIO()):
                session=q.Session(stream,c.protocol()["http"],request,lambda duration:None)
                entries=[session.get("ghsa",m,[])for m in c.MONTHS]
                self.assertEqual(sum(r["state"]!="non_demande"for r in entries),limit)

    def test_no_retry_if_absent(self):
        def request(row,budget):
            row.update(state="absent",code=404)
        sleeps=[]
        with tempfile.TemporaryFile(mode="w+") as stream, contextlib.redirect_stdout(io.StringIO()):
            s=q.Session(stream,c.protocol()["http"],request,sleeps.append)
            [s.get("osv","2024-01",[f"CVE-2024-{i:04d}"])for i in range(5)]
            self.assertEqual(s.counts["osv"],5)
            self.assertEqual(sleeps,[1]*4)


if __name__=="__main__":
    with patch.object(q.http.client,"HTTPSConnection",side_effect=AssertionError("réseau interdit")):
        unittest.main()
