"""Tests isolés du contrôle des journaux, sans cible ni données privées."""
from collections import deque
from pathlib import Path
from unittest.mock import patch
import importlib.util
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("public_journal",Path(__file__).with_name("journal.py"))
j = importlib.util.module_from_spec(spec)
spec.loader.exec_module(j)


def line(obj):
    return j.canonical(obj)+b"\n"


def example():
    plan = {"id":"p2-plan-01","trial":1,"exp":"p2"}
    base = dict(lane="p2",stage="pilot",trial=plan["id"])
    token = "1"*12
    a = "pilot-p2-plan-01-"+token
    fields = dict(**base,attempt=a,protocol=j.PROTO,namespace="trg-"+token,plan=plan)
    items = [
        dict(**fields,tag="start",retry_of="first",mono_ns=100,utc="test"),
        dict(**fields,tag="owned",uid="owner"),
        dict(**fields,tag="end",status="ok",mono_ns=150),
        dict(tag="clean",uid="owner",namespace=fields["namespace"]),
        dict(**base,tag="replayed",attempt=a),
    ]
    for i,ev in enumerate(items,1):
        ev.update(event=f"{i:032x}",campaign=j.CAMPAIGN)
    row = dict(**base,attempt=a,retry_of="first",status="ok",reason="",duration_s="5e-08",utc="test",protocol=j.PROTO)
    link = dict(alias="A000002",trial=1,stage="pilot",status="ok")
    return items, {"p2":[plan]}, (row,link)


class TestJournal(unittest.TestCase):
    def setUp(self):
        self.items,self.plan,self.attempt = example()
        self.base = line({"event":"0"*32})
        self.current = self.base+b"".join(map(line,self.items))
        self.rows = [dict(before_bytes=len(self.base),after_bytes=len(self.current),
                          before_sha256=j.sha(self.base),after_sha256=j.sha(self.current),
                          entered_collect=True,attempts=[])]

    def private(self, current, expected=1):
        with patch.object(j,"BASE",j.sha(self.base)):
            j.private_links(self.base,current,self.rows,self.plan,[None]+[self.attempt]*expected)

    def test_append_authorized(self):
        self.private(self.current)
        self.assertEqual(self.rows[0]["attempts"],[self.attempt[1]])

    def test_altered_reference_even_with_new_final_hash(self):
        changed=b"!"+self.current[1:]
        self.rows[0]["after_sha256"]=j.sha(changed)
        with self.assertRaises(ValueError):
            self.private(changed)

    def test_orphan_tail(self):
        with self.assertRaises(ValueError):
            self.private(self.current+line(self.items[-1]))

    def test_missing_proof(self):
        row,link = self.attempt
        row.update(exp="p2",receipt_sha256="",evidence_files="0",verified_in_complete="True",
                   replayed_in_lane="True",clean="True")
        public = dict(id=link["alias"],trial=1,stage="pilot",private=dict(status="ok",replayed=True))
        with self.assertRaisesRegex(ValueError,"preuve manquante"):
            j.bind(row,public,{},2)

    def test_repeated_record(self):
        data = self.current[len(self.base):]
        with self.assertRaisesRegex(ValueError,"dupliqué"):
            j.validate_append(data+data,deque([self.attempt]*2),self.plan,set())

    def test_unauthorized_attempt(self):
        self.rows[0]["entered_collect"]=False
        with self.assertRaisesRegex(ValueError,"interdite"):
            self.private(self.current)

    def test_unmatched_rows(self):
        with self.assertRaises(ValueError):
            self.private(self.current,expected=2)

    def test_wrong_rule_or_changed_owner(self):
        for i,k in ((0,"trial"),(3,"uid"),(4,"attempt"),(2,"status")):
            with self.subTest(key=k),self.assertRaises(ValueError):
                altered=[dict(e) for e in self.items]
                altered[i][k]="changed"
                j.validate_append(b"".join(map(line,altered)),deque([self.attempt]),self.plan,set())

    def test_proof_duplicate(self):
        row=dict(attempt="a",proof="raw/a/probe.jsonl",bytes="1",sha256="0"*64)
        with self.assertRaisesRegex(ValueError,"dupliquée"):
            j.proof_indices([row,row],{"a"})

    def test_historical_no_append(self):
        self.rows[0].update(after_bytes=len(self.base),after_sha256=j.sha(self.base),entered_collect=False)
        self.private(self.base,expected=0)
        self.assertEqual(self.rows[0]["attempts"],[])

    def test_lock_excludes_other_reader(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)
            (path/"tmp").mkdir()
            (path/"logs").mkdir()
            lock=path/"tmp/session.lock"
            lock.touch()
            current=path/"logs/attempts.jsonl"
            current.write_bytes(self.current)
            with j.locked(lock,None,current):
                with self.assertRaises(BlockingIOError),j.locked(lock,None,current):
                    self.fail("verrou non exclusif")
            with lock.open("rb") as f,j.locked(None,f.fileno(),current):
                self.assertEqual(j.stable_read(current)[1],self.current)

    def test_change_during_export(self):
        with tempfile.TemporaryDirectory() as temp:
            d=Path(temp)
            (d/"tmp").mkdir()
            (d/"logs").mkdir()
            lock=d/"tmp/session.lock"
            lock.touch()
            current=d/"logs/attempts.jsonl"
            current.write_bytes(self.current)
            source=d/"reference"
            source.write_bytes(self.base)
            def changed(root,report):
                current.write_bytes(self.current+b"!")
                return report
            with patch.object(j,"BASE",j.sha(self.base)),patch.object(j,"public_check",side_effect=changed), \
                 patch.object(j,"public_attempts",return_value=[None,self.attempt]), \
                 patch.object(j,"receipts",return_value=(self.rows,self.plan)), \
                 self.assertRaisesRegex(ValueError,"changé pendant"):
                j.export(d,source,current,d/"result.json",lock)
            self.assertFalse((d/"result.json").exists())


if __name__=="__main__":
    unittest.main()
