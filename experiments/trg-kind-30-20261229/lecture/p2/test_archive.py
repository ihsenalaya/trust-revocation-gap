"""Integration tests with real HTTPResponse parsers over local byte fixtures. No sockets."""
import ast
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest.mock import patch
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import probe_archive as arc

IDS = {r:{"name":r+"-test"} for r in arc.ROLES}
BODY = b'{"a":1}\n{"a":2}\n'


class LocalResponse:
    def __init__(self,status,expected,data):
        head = b"HTTP/1.1 %d fixture\r\nContent-Length: %d\r\n\r\n"%(status,expected)
        self.wire = head+data

    def makefile(self,mode):
        return io.BytesIO(self.wire)


class TestProbeArchive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not hasattr(cls, "patched"):
            return
        tree = ast.parse((cls.patched/"p2_live.py").read_text())
        fn = [n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=="logs"]
        assert len(fn)==1
        ctx = dict(require=lambda ok,msg:arc.must(ok), probe_archive=arc,
                   offline=types.SimpleNamespace(ROLES=arc.ROLES))
        exec(compile(ast.Module(body=fn,type_ignores=[]),"logs","exec"),ctx)
        cls.hook=staticmethod(ctx["logs"])

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name).resolve()
        self.responses = {r:(200,len(BODY),BODY) for r in IDS}

    def run_logs(self, stage="final"):
        responses=self.responses
        class Wire:
            def __init__(self,*args,**kwargs):pass
            def request(self,method,path):
                if method!="GET" or not path.startswith("/api/v1/namespaces/fixture/pods/"):
                    raise AssertionError("unexpected route")
                self.role=path.split("=")[-1]
            def getresponse(self):
                spec=responses[self.role]
                if isinstance(spec, BaseException):
                    raise spec
                r=http.client.HTTPResponse(LocalResponse(*spec))
                r.begin()
                return r
            def close(self):pass
        with patch.object(http.client,"HTTPConnection",Wire):
            if hasattr(self,"hook"):
                return self.hook("fixture",IDS,self.path,stage)
            return arc.collect(self.path,stage,arc.http_source("fixture",IDS))

    @property
    def batch(self):
        return self.path/"probe-archive"/"00000-final"

    def failure(self, bad, role="target", expected=None, status=200):
        self.responses[role]=(status,len(bad) if expected is None else expected,bad)
        with self.assertRaises(arc.IncompleteEvidence):
            self.run_logs()
        got=json.loads((self.batch/"parsed.json").read_bytes())
        self.assertEqual(list(got["faults"]),[role])
        self.assertEqual(got["decoded"],{k:2 for k in IDS if k!=role})
        for row in arc.inventory(self.path):
            data=bad if row["role"]==role else BODY
            self.assertEqual(row["length"],len(data))
            self.assertEqual(row["sha256"],hashlib.sha256(data).hexdigest())
            self.assertEqual((self.batch/(row["role"]+".raw")).read_bytes(),data)
        return got["faults"][role]

    def test_truncation(self):
        items=self.failure(BODY+b'{"a":',role="client")
        self.assertEqual([x["error"] for x in items],["MissingTerminator","JSONDecodeError"])
        self.assertEqual(items[1]["line"],3)
        self.assertEqual(items[1]["byte"],len(BODY))

    def test_partial_http_ends_at_valid_boundary(self):
        self.assertEqual(self.failure(BODY,"witness",len(BODY)+100)[0]["error"],"TransferFailed")

    def test_json_without_lf(self):
        self.assertEqual(self.failure(BODY[:-1])[0]["error"],"MissingTerminator")

    def test_non_json(self):
        self.failure(b"not-json\n")

    def test_invalid_unicode(self):
        self.failure(b"\xff\n")

    def test_empty(self):
        self.failure(b"")

    def test_http_status(self):
        self.failure(b'{"kind":"Status"}\n',status=401)

    def test_invalid_multiple(self):
        self.responses["client"]=(200,2,b'!\n')
        self.responses["target"]=(200,2,b'?\n')
        with self.assertRaises(arc.IncompleteEvidence):
            self.run_logs()
        self.assertEqual(json.loads((self.batch/"parsed.json").read_bytes())["decoded"],{"witness":2})

    def test_disconnect(self):
        self.responses["client"]=http.client.IncompleteRead(BODY)
        with self.assertRaises(arc.IncompleteEvidence):
            self.run_logs()
        self.assertEqual((self.batch/"client.raw").read_bytes(),BODY)
        self.assertEqual(len(list(arc.inventory(self.path))),3)

    def test_empty_baseline(self):
        self.responses["client"]=(200,0,b"")
        self.assertEqual(self.run_logs("baseline")["client"],[])

    def test_keyboard_interrupt(self):
        self.responses["target"]=KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.run_logs()
        self.assertFalse((self.batch/"sealed.json").exists())
        self.assertEqual((self.batch/"client.raw").read_bytes(),BODY)
        self.assertEqual((self.batch/"witness.raw").read_bytes(),BODY)
        self.assertEqual(json.loads((self.batch/"target.json").read_bytes())["error"],"KeyboardInterrupt")

    def test_abrupt_exit(self):
        pid=os.fork()
        if pid==0:
            try:
                def interrupt(role,write,record):
                    if role=="witness":
                        write(BODY+b"{")
                        os._exit(73)
                    write(BODY)
                arc.collect(self.path,"final",interrupt)
            finally:
                os._exit(74)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid,0)[1]),73)
        inv={r["role"]:r for r in arc.inventory(self.path)}
        row=inv["witness"]
        self.assertEqual(row["status"],"interrupted")
        self.assertEqual(row["sha256"],hashlib.sha256(BODY+b"{").hexdigest())
        with self.assertRaises(arc.IncompleteEvidence):
            arc.verify(self.path)

    def test_no_parse_before_fsync(self):
        orig=arc.parse
        calls=[]
        def check(data,final):
            for role in IDS:
                self.assertEqual((self.batch/(role+".raw")).read_bytes(),BODY)
                self.assertTrue((self.batch/(role+".json")).is_file())
            self.assertTrue((self.batch/"sealed.json").is_file())
            calls.append(1)
            return orig(data,final)
        with patch.object(arc,"parse",check):
            self.run_logs()
        self.assertEqual(len(calls),3)

    def sequence(self, indices):
        for role,flows in {"target":["target_health"],"witness":["witness_health"],"client":["target","witness"]}.items():
            data=b"".join(arc.canonical({"flow":flow,"seq":i}) for i in indices for flow in flows)
            self.responses[role]=(200,len(data),data)
            (self.path/(role+".jsonl")).write_bytes(data)

    def test_partial_missing_valid_prefix(self):
        self.sequence([0,1])
        self.run_logs("baseline")
        self.sequence([0])
        self.run_logs("final")
        with self.assertRaises(arc.IncompleteEvidence):
            arc.verify(self.path)

    def test_partial_gap(self):
        self.sequence([0])
        self.run_logs("baseline")
        self.sequence([0,2])
        self.run_logs("final")
        with self.assertRaises(arc.IncompleteEvidence):
            arc.verify(self.path)

    def test_full_archive(self):
        self.sequence([0])
        self.run_logs("baseline")
        self.run_logs("baseline")
        self.sequence([0,1])
        self.run_logs("final")
        result=arc.verify(self.path)
        self.assertEqual(result["batches"],3)
        (self.path/"witness.jsonl").write_bytes(BODY*2)
        with self.assertRaises(arc.IncompleteEvidence):
            arc.verify(self.path)
        (self.path/"witness.jsonl").write_bytes(self.responses["witness"][2])
        (self.path/"probe-archive"/"00001-baseline"/"client.raw").write_bytes(BODY[:-1])
        with self.assertRaises(arc.IncompleteEvidence):
            arc.verify(self.path)

    def test_storage_error_cannot_qualify(self):
        with patch.object(arc, "save",side_effect=OSError("disk")):
            with patch.object(arc,"parse",side_effect=AssertionError("parse attempted")):
                with self.assertRaises(OSError):
                    self.run_logs()
        self.assertTrue(all((self.batch/(role+".raw")).read_bytes()==BODY for role in IDS))

    def test_duplicate_keys(self):
        self.failure(b'{"a":1,"a":2}\n')


if __name__=="__main__":
    if len(sys.argv)>1 and not sys.argv[1].startswith("-"):
        dest=Path(sys.argv.pop(1))
        if (dest/"probe_archive.py").read_bytes()!=Path(arc.__file__).read_bytes():
            raise ValueError("unverified archive module")
        TestProbeArchive.patched=dest
    unittest.main()
