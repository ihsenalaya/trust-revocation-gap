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

    def test_append_wrong_protocol(self):
        for row in self.items[:3]:
            row["protocol"]="x"*64
        with self.assertRaises(ValueError):
            j.validate_append(b"".join(map(line,self.items)),deque([self.attempt]),self.plan,set())

    def test_append_foreign_campaign(self):
        self.items[3]["campaign"]="foreign"
        with self.assertRaises(ValueError):
            j.validate_append(b"".join(map(line,self.items)),deque([self.attempt]),self.plan,set())

    def test_no_extra_or_missing_mark(self):
        raw = self.current[len(self.base):]
        for data in (raw+line(self.items[-1]), b"".join(map(line,self.items[:-1]))):
            with self.assertRaises(ValueError):
                j.validate_append(data,deque([self.attempt]),self.plan,set())

    def test_incomplete_approved_plan(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            child=root/"v2.3"/j.CAMPAIGN/"protocol.yaml"
            parent=root/"v2.2"/j.CAMPAIGN/"protocol.yaml"
            for p in (child.parent,parent.parent,root/"checks"):
                p.mkdir(parents=True)
            base=dict(campaign=j.CAMPAIGN,p2=[dict(trial=1)])
            parent.write_bytes(line(base))
            original=j.sha(parent.read_bytes())
            good=dict(base,version="2.3-kind",previous_protocol_sha256=original,
                      parent_journal_sha256=j.BASE,parent_journal_bytes=j.PARENT_BYTES)
            (root/"checks/base-3989f96.json").write_bytes(line(dict(commit=j.PARENT_COMMIT,
                                                                     reference_journal=j.BASE)))
            with patch.object(j,"PROTO",original),patch.object(j,"load_support") as support:
                for key,value in ((None,None),("campaign","other"),("parent_journal_sha256","x"*64),
                                  ("parent_journal_bytes",0),("previous_protocol_sha256","0"*64),
                                  ("version","2.2-kind"),("p2",[])):
                    payload=good if not key else dict(good,**{key:value})
                    child.write_bytes(line(payload))
                    expected=j.sha(child.read_bytes())
                    support.return_value.authorized.return_value=expected
                    if not key:
                        self.assertEqual(j.authorized_protocol(root),expected)
                        support.return_value.authorized.return_value="a"*64
                    with self.assertRaises(ValueError):
                        j.authorized_protocol(root)

    def test_invalid_is_still_documented(self):
        items=self.items
        items[2].update(status="invalid",error="ValueError")
        items[-1].update(tag="incident",error="ValueError")
        del items[-1]["attempt"]
        row,link=self.attempt
        row.update(status="invalid",reason="ValueError")
        link.update(status="invalid")
        result=j.validate_append(b"".join(map(line,items)),deque([self.attempt]),self.plan,set())
        self.assertEqual(result,[link])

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


class TestIntervention(unittest.TestCase):
    """Les IP de nœuds, les identifiants persistants et le droit de préqualifier sont distincts."""
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        for folder in ("checks","export/docker","export/prequalification"):
            (self.root/folder).mkdir(parents=True)
        self.child="8"*64
        self.tip=j.BASE
        self.count=2
        before=line(dict(protocol=j.PROTO,journal=j.BASE,stamp="avant"))
        old=line(dict(protocol=j.PROTO,journal=j.BASE,stamp="historique"))
        (self.root/"checks/cible-avant.json").write_bytes(before)
        self.after=self.root/"checks/cible-apres.json"
        self.after.write_bytes(old)
        self.waiting=self.root/"checks/cible-en-attente.json"
        self.info=dict(target_before=j.sha(before),installed=True,installer_exit=0,
                       observed_after="4.103.0.249122",observed_engine="29.10.2",changed_node_ips=2,
                       identity_verified=False,admission_ready=False,admission_reason=j.CHANGED)
        self.reason=j.CHANGED
        self.block=dict(protocol=self.child,journal=j.BASE,before=j.sha(before),prior_target=j.sha(old),
                        phase="paused_after_update",reason=j.CHANGED,eligible=False,
                        docker_ids_verified=True,nodes_checked=3,changed_node_ips=2,
                        prequalification_started=False,collection_started=False)
        (self.root/"checks/complete.json").write_bytes(line(dict(complete=False)))
        (self.root/"export/status.json").write_bytes(line(dict(protocol=self.child,journal=j.BASE,version="2.3-kind")))
        for key,pin in (("BEFORE_UPDATE",j.sha(before)),("OLD_TARGET",j.sha(old))):
            context=patch.object(j,key,pin)
            context.start()
            self.addCleanup(context.stop)
        self.report=j.load_support(Path(__file__).resolve().parents[1],"rapport.py")

    def verify(self):
        data=line(self.info)
        (self.root/"export/docker/intervention.json").write_bytes(data)
        (self.root/"export/prequalification/sessions.json").write_bytes(
            line(dict(new_session_unavailable=self.reason)))
        if self.block:
            self.block.setdefault("intervention_sha256",j.sha(data))
            self.waiting.write_bytes(line(self.block))
        return j.target_protocol(self.root,self.child,self.tip,self.count)

    def admit(self):
        self.info.update(identity_verified=True,admission_ready=True,admission_reason=None)
        self.block=None
        self.count=3
        self.reason=None
        self.target=dict(protocol=self.child,journal=j.BASE,docker_ids_verified=True,nodes=3,
                         agent_uids_match=True,namespace_uids_match=True,versions_verified=True)
        self.after.write_bytes(line(self.target))

    def test_historical_pending_keeps_both_old_targets(self):
        self.info.update(installed=False,installer_exit=None,observed_after=None,observed_engine=None)
        self.block.update(phase="paused_before_admission",reason=j.UAC)
        self.reason=j.UAC
        self.assertEqual(self.verify(),j.PROTO)

    def test_after_installation_no_admission(self):
        self.assertEqual(self.verify(),j.PROTO)
        text,blocked=self.report.updated_target(self.root,self.info,self.reason)
        self.assertTrue(blocked)
        self.assertIn("2/3",text)
        self.assertIn("historiques",text)
        for key,value in (("intervention_sha256","0"*64),("eligible",True),("changed_node_ips",1),
                          ("phase","paused_before_admission"),("prior_target","f"*64),
                          ("collection_started",True),("prequalification_started",True)):
            with self.subTest(key=key),patch.dict(self.block,{key:value}),self.assertRaises(ValueError):
                self.verify()

    def test_unverified_container_ids_can_only_explain_suspension(self):
        self.block["docker_ids_verified"]=False
        self.assertEqual(self.verify(),j.PROTO)
        text,blocked=self.report.updated_target(self.root,self.info,self.reason)
        self.assertTrue(blocked)
        self.assertIn("n’est pas établie",text)
        self.block["docker_ids_verified"]=0
        with self.assertRaises(ValueError):
            self.verify()

    def test_extra_session_or_append_without_admission(self):
        for count,tip in ((3,j.BASE),(2,"1"*64)):
            self.count,self.tip=count,tip
            with self.assertRaises(ValueError):
                self.verify()
        self.count,self.tip=2,j.BASE
        self.block=None
        self.waiting.unlink()
        with self.assertRaises(ValueError):
            self.verify()

    def test_ip_change_with_verified_target(self):
        self.admit()
        self.assertEqual(self.verify(),self.child)
        text,blocked=self.report.updated_target(self.root,self.info,self.reason)
        self.assertFalse(blocked)
        self.assertIn("2/3",text)
        self.assertIn("UID",text)
        for key,value in (("protocol",j.PROTO),("agent_uids_match",False),("docker_ids_verified",False),
                          ("namespace_uids_match",False),("versions_verified",False)):
            self.after.write_bytes(line(dict(self.target,**{key:value})))
            with self.subTest(key=key),self.assertRaises(ValueError):
                self.verify()

    def test_versions_status_and_stale_block(self):
        self.admit()
        for key,value in (("installer_exit",False),("installer_exit",1),("observed_engine","29.6.1"),
                          ("identity_verified",False),("admission_ready",False),("changed_node_ips",True)):
            with self.subTest(key=key),patch.dict(self.info,{key:value}),self.assertRaises(ValueError):
                self.verify()
        self.waiting.write_bytes(line(dict(eligible=False)))
        with self.assertRaises(ValueError):
            self.verify()


if __name__=="__main__":
    unittest.main()
