"""Synthetic-only tests for the sealed journal and P5 2.2 adapter."""
import csv
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import export22 as x
from test_export import fixture, design


def encode(rows):
    return b"".join(x.canonical(row)+b"\n" for row in rows)


class Lineage(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent,prefix="synthetic22_")
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)/"study"
        self.dest=self.root.parent/"report"
        self.dir=self.root/"continuation"
        self.logs=self.dir/"logs"
        self.logs.mkdir(parents=True)
        self.ledger=self.logs/"attempts.jsonl"
        (self.dir/"inventory").mkdir()
        (self.root/"plans").mkdir()
        self.plan=dict(version="2.1-kind",stage="frozen",campaign="private-host",seed=20261227,
                       amendment=dict(name="previous"),main=design(),supplementary=design("supplementary",180,20),
                       inputs={name:"digest" for name in ("src/p5.py","src/p5_live.py","src/p5_replay.py",
                               "src/p5_source.py","src/p5_accounting.py","src/outcome.py")})
        parent=x.canonical(self.plan)
        self.old=x.sha(parent)
        (self.root/"plans/protocol-2.1.yaml").write_bytes(parent)
        t=dict(self.plan["main"][0],id="p5-periodicuniform")
        self.enterContext(patch.dict(x.QUALIFICATIONS,{t["id"]:x.sha(x.canonical(t))}))
        records,row=fixture(t,"pilot","only")
        self.prior=row["attempt_id"]
        self.save(row)
        self.prefix=encode([dict(r,protocol=self.old) for r in records])
        self.proof=dict(protocol=self.old,attempts={self.prior:"ok"},journal_sha256=x.sha(self.prefix))
        self.ledger.write_bytes(self.prefix)
        self.pin()

    def pin(self):
        proof=x.canonical(self.proof)
        (self.root/"plans/lineage-2.1.json").write_bytes(proof)
        current=dict(self.plan,version="2.2-kind",previous_protocol_sha256=self.old,
                     conditions_21=self.plan["amendment"],amendment=dict(previous_sha256=self.old),
                     support={"plans/protocol-2.1.yaml":self.old,"plans/lineage-2.1.json":x.sha(proof)})
        buf=x.canonical(current)
        self.new=x.sha(buf)
        (self.root/"protocol.yaml").write_bytes(buf)
        (self.dir/"protocol.yaml").write_bytes(buf)
        (self.dir/"inventory/protocol.sha256").write_text(self.new)
        self.enterContext(patch.multiple(x,PARENT_SHA=self.old,CURRENT_SHA=self.new))

    def save(self,row):
        (self.logs/(row["attempt_id"]+"-result.jsonl")).write_bytes(x.canonical(row)+b"\n")

    def append(self,records,sha):
        with self.ledger.open("ab") as f:
            f.write(encode([dict(r,protocol=sha) for r in records]))

    def test_pilots_only_does_not_consume_new_records(self):
        with self.ledger.open("ab") as f:
            f.write(b"truncated new record")
        out=x.export(self.root,self.dest,pilots_only=True)
        self.assertEqual(out["accepted_by_protocol"],{"2.1-kind":1})
        self.assertEqual(out["rows"]["pairs"],0)
        self.assertIsNone(out["nominal_cost_equivalence_established"])
        with self.assertRaises(x.Error):
            x.export(self.root,self.root.parent/"other")

    def test_split_phase_and_keep_censored_main(self):
        for i,t in enumerate(self.plan["main"]):
            records,row=fixture(t,"main",f"new{i}",miss=bool(i),tail=not i)
            self.append(records,self.new)
            self.save(row)
        out=x.export(self.root,self.dest)
        self.assertEqual(out["accepted_by_protocol"],{"2.1-kind":1,"2.2-kind":2})
        self.assertEqual(out["decisions"]["main"],{"ok":1,"censored":1})
        self.assertEqual(out["rows"]["paired-effects"],3)
        self.assertFalse(out["nominal_cost_equivalence_established"])
        with (self.dest/"p5-paired-effects.csv").open() as f:
            self.assertTrue(all(r["protocol_version"]=="2.2-kind" for r in csv.DictReader(f)))
        text="".join(p.read_text() for p in self.dest.iterdir())
        for s in ("private-", "secret-", self.prior, self.new, str(self.root), "sha256:"):
            self.assertNotIn(s,text)

    def test_seal_hash_is_byte_exact(self):
        self.ledger.write_bytes(b" "+self.prefix)
        with self.assertRaises(x.Error):
            x.export(self.root,self.dest,pilots_only=True)
        self.assertFalse(self.dest.exists())

    def test_parent_and_annex_tampering(self):
        for name in ("lineage-2.1.json","protocol-2.1.yaml"):
            p=self.root/"plans"/name
            original=p.read_bytes()
            p.write_bytes(original+b" ")
            with self.subTest(name=name),self.assertRaises(x.Error):
                x.export(self.root,self.dest)
            p.write_bytes(original)
        self.assertFalse(self.dest.exists())

    def test_unpinned_protocol_even_when_both_copies_agree(self):
        buf=(self.root/"protocol.yaml").read_bytes()+b"\n"
        (self.root/"protocol.yaml").write_bytes(buf)
        (self.dir/"protocol.yaml").write_bytes(buf)
        (self.dir/"inventory/protocol.sha256").write_text(x.sha(buf))
        with self.assertRaises(x.Error):
            x.export(self.root,self.dest)

    def test_attempt_map_checked_independently_of_digest(self):
        self.proof["attempts"][self.prior]="invalid"
        self.pin()
        with self.assertRaises(x.Error):
            x.export(self.root,self.dest)

    def test_old_protocol_outside_prefix(self):
        records,_=fixture(self.plan["main"][0],"main","foreign")
        self.append(records,self.old)
        with self.assertRaises(x.Error):
            x.export(self.root,self.dest)

    def test_cannot_relabel_replayed_pilot(self):
        self.append([dict(tag="replayed",campaign="private-host",attempt=self.prior)],self.new)
        with self.assertRaises(x.Error):
            x.export(self.root,self.dest)


if __name__=="__main__":
    unittest.main()

