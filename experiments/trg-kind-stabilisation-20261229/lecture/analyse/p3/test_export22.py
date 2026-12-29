"""Authenticated split checks in temporary fixtures only. No campaign I/O."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import export22 as exporter
from test_export import Extract as _Factory,write


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Lineage(unittest.TestCase):
    def setUp(self):
        tree=tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(tree.cleanup)
        home=Path(tree.name).resolve()
        self.campaign="TEST-SCOPE"
        self.root=home/"v2.2"/self.campaign
        self.prior=home/"v2.1"/self.campaign
        self.dest=home/"new"
        self.base=self.root/"continuation"
        self.logs=self.base/"logs"
        self.old_logs=self.prior/"continuation/logs"
        for path in (self.logs,self.old_logs,self.base/"inventory",self.root/"plans"):
            path.mkdir(parents=True)
        self.pilot=dict(id="p3-wave",exp="p3",block=1,size=10,workers=1)
        self.t=dict(id="p3-test",trial=91,experiment="P3",exp="p3",block=6,size=10,workers=1)
        shared=dict(campaign=self.campaign,stage="frozen",main=[self.t],p2=[],supplementary=[dict(exp='p3',id=k,block=int(k.split('-')[2]),size=n,workers=w) for k,(_,n,w) in exporter.CONTROLS.items()],
                    code="test",parent_sha256="test",seed=1,total=1,previous=0)
        old=dict(shared,version="2.1-kind",amendment={"version":"test21"})
        self.old_doc=self.root/"plans/protocol-2.1.yaml"
        for path in (self.old_doc,self.prior/"protocol.yaml",self.prior/"continuation/protocol.yaml"):
            write(path,old)
        self.pin=digest(self.old_doc)
        self.history=self.pin
        self.events=[]
        self.pilot_id=_Factory.record(self,stage="pilot")
        self.old_ledger=self.old_logs/"attempts.jsonl"
        write(self.old_ledger,*self.events)
        self.proof=self.root/"plans/lineage-2.1.json"
        write(self.proof,dict(protocol=self.pin,journal_sha256=digest(self.old_ledger),
                              attempts={self.pilot_id:"ok"}))
        self.current=dict(shared,version="2.2-kind",amendment=dict(previous_sha256=self.pin),
                          previous_protocol_sha256=self.pin,conditions_21=old["amendment"])
        self.seal()
        _Factory.record(self,num=2,status="censored",strict=False)

    def seal(self):
        self.current["support"]={"plans/protocol-2.1.yaml":digest(self.old_doc),
                                 "plans/lineage-2.1.json":digest(self.proof)}
        for path in (self.root/"protocol.yaml",self.base/"protocol.yaml"):
            write(path,self.current)
        self.pin=digest(self.base/"protocol.yaml")
        (self.base/"inventory/protocol.sha256").write_text(self.pin)
        self.enterContext(mock.patch.multiple(exporter,CURRENT=self.pin,PREVIOUS=self.history))

    def fail_closed(self):
        with self.assertRaises(ValueError):
            exporter.export(self.root,self.dest)
        self.assertFalse(self.dest.exists())

    def test_two_versions_one_ledger(self):
        record=exporter.export(self.root,self.dest)
        self.assertTrue(record["prefix_21_verified"])
        self.assertEqual(record["totals"]["pilot"]["first"]["from_21"],1)
        self.assertEqual(record["totals"]["main"]["first"]["from_22"],1)
        self.assertEqual(record["totals"]["main"]["slots"]["censored"],1)
        self.assertTrue(all("PRIVATE" not in p.read_text() and self.campaign not in p.read_text()
                            for p in self.dest.iterdir()))

    def test_suffix_claims_prior_treatment(self):
        self.events[-3]["protocol"]=self.history
        write(self.logs/"attempts.jsonl",*self.events)
        self.fail_closed()

    def test_prior_journal_changed(self):
        self.old_ledger.write_bytes(self.old_ledger.read_bytes()+b"\n")
        self.fail_closed()

    def test_extension_changes_just_one_previously_sealed_byte(self):
        f=self.logs/"attempts.jsonl"
        f.write_bytes(f.read_bytes().replace(b"PRIVATE",b"REVISED",1))
        self.fail_closed()

    def test_lineage_not_pinned(self):
        self.proof.write_bytes(self.proof.read_bytes()+b"\n")
        self.fail_closed()

    def test_protocol_not_pinned(self):
        self.old_doc.write_bytes(self.old_doc.read_bytes()+b"\n")
        self.fail_closed()

    def test_wrong_status_index_even_when_sealed(self):
        proof=json.loads(self.proof.read_bytes())
        proof["attempts"][self.pilot_id]="invalid"
        write(self.proof,proof)
        self.seal()
        for row in self.events[-3:]:
            if "protocol" in row:
                row["protocol"]=self.pin
        write(self.logs/"attempts.jsonl",*self.events)
        self.fail_closed()


# Prevent unittest discovery from also collecting the helper's unrelated 2.1 tests.
def load_tests(loader,tests,pattern):
    return loader.loadTestsFromTestCase(Lineage)


if __name__=="__main__":
    unittest.main()
