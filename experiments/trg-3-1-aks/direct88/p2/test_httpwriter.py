import hashlib
import json
from pathlib import Path
import sys
import threading
import unittest
H=Path(__file__).resolve().parent
sys.path.insert(0,str(H))
import httpwriter as w
from render_retry88 import adapt


class TestHTTPWriter(unittest.TestCase):
    def test_deadline(self):
        for i in (0,178,179):
            self.assertEqual(w.http_next(i,i*250+181,0,250),i+1)
            with self.assertRaisesRegex(w.HTTPWriteFault,"missed-slot"):
                w.http_next(i,i*250+251,0,250)

    def test_durable_order(self):
        active=threading.Event()
        unblock=threading.Event()
        seen=[]
        def slow(key,row):
            active.set()
            if not unblock.wait(1):
                raise OSError()
            seen.append((key,row["i"]))
        with w.HTTPWriter(slow) as sink:
            sink.submit({"i":178})
            self.assertTrue(active.wait(.5))
            sink.submit({"i":179})
            self.assertEqual(sink.stored,0)
            unblock.set()
        self.assertEqual(seen,[("http",178),("http",179)])
        self.assertEqual((sink.sent,sink.stored),(2,2))
        self.assertFalse(sink.worker.is_alive())

    def test_full(self):
        active=threading.Event()
        unblock=threading.Event()
        def slow(*x):
            active.set()
            unblock.wait(1)
        with w.HTTPWriter(slow,1) as sink:
            sink.submit({})
            self.assertTrue(active.wait(.5))
            sink.submit({})
            with self.assertRaisesRegex(w.HTTPWriteFault,"overflow"):
                sink.submit({})
            unblock.set()
        self.assertEqual(sink.stored,2)

    def test_io(self):
        def bad(*x): raise OSError()
        with self.assertRaisesRegex(w.HTTPWriteFault,"fsync"):
            with w.HTTPWriter(bad) as sink:
                sink.submit({})

    def test_thread(self):
        unblock=threading.Event()
        with self.assertRaisesRegex(w.HTTPWriteFault,"not-flushed"):
            with w.HTTPWriter(lambda *args:unblock.wait(1),timeout=.05) as sink:
                sink.submit({})
        unblock.set()
        sink.worker.join(1)
        self.assertFalse(sink.worker.is_alive())

    def test_build(self):
        text=(H/"read88.py").read_text(encoding="utf-8")
        a,b="p2r08a02","p2r08a01"
        data={"read88.py":text,"trial.json":json.dumps({"name":a,"retry_of":b,
              "pins":{"read88.py":hashlib.sha256(text.encode()).hexdigest()}})}
        with self.assertRaisesRegex(ValueError,"retry"):
            adapt(data,a,a)
        adapt(data,a,b)
        compile(data["read88.py"],"read88.py","exec")
        self.assertIn("writer.submit(r)",data["read88.py"])
        self.assertNotIn('self.log("http",r)',data["read88.py"])
        self.assertEqual(json.loads(data["trial.json"])["pins"]["read88.py"],
                         hashlib.sha256(data["read88.py"].encode()).hexdigest())


if __name__=="__main__":
    unittest.main()
