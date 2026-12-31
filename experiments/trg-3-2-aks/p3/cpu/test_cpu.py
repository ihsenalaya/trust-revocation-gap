"""Replay all parent software-only tests under the separate scope."""
from pathlib import Path
import sys
import json
import runpy
import unittest
HERE=Path(__file__).parent.resolve()
sys.path.insert(0,str(HERE))
import confirm as c
import mount_cpu

class Extra(unittest.TestCase):
    def test_refuse_parent(self):
        for v in (dict(operator=c.BASE_OP,image=c.BASE_IMAGE),dict(operator="b"*64,image="sha256:"+"a"*64)):
            with self.assertRaises(ValueError):c._reader(root,v)
        for k in mount_cpu.PINS:
            with self.assertRaises(ValueError):mount_cpu.derive(k,b"x")

    def test_paired(self):
        if not (HERE/"build.json").exists():self.skipTest("awaiting ACR digest")
        for rank in (15,17):
            ref=json.loads(c.pinned(HERE.parents[1]/"results/retry"/f"rank{rank}.json",c.BASELINE[rank]))
            row=dict(ref,profile=c.PROFILE,image_digest=json.loads((HERE/"build.json").read_bytes())["image"],
                  result_sha256="b"*64,cpu_seconds=ref["cpu_seconds"]*.5)
            self.assertEqual(c.comparison(row)["verdict"],"cpu_lower_no_observed_cost")
            self.assertEqual(c.comparison(dict(row,peak_rss=row["peak_rss"]+1))["verdict"],"cpu_tradeoff")
            self.assertEqual(c.comparison(dict(row,cpu_seconds=None))["verdict"],"incomplete")
            self.assertEqual(c.comparison(dict(row,stable=False))["verdict"],"coverage_not_proven")
            with self.assertRaises(ValueError):c.comparison(dict(row,previous_sha256="x"))

text=c.pinned(c.RETRY/"test_confirm.py","ee1773f745d0cd3c5e99f0daec45737991e11734f59455eaed142f9782f9f14c")
text=text.replace("import mount, confirm as c","import types\nmount=types.SimpleNamespace(**runpy.run_path(str(c.RETRY/'mount.py')))")
text=text.replace("d32p3r/","d32p3cpu/").replace('operator="f"*64','operator=c.BASE_OP')
text=text.replace('src=mount.derive(name,value.encode())',
    '''initial=mount.derive(name,value.encode())
            src=mount_cpu.derive(name,initial)
            if name=="wave.py":
                text=src.decode()
                self.assertEqual(text.count('env.update(GOGC="250",GOMEMLIMIT="200MiB",GOMAXPROCS="1")'),1)
                self.assertTrue('env=env,stdin=subprocess.DEVNULL' in text)
                self.assertNotIn("d32p3r",text)
                self.assertEqual(text.count("pr-"),initial.decode().count("pr-"))''')
text=text.replace('private_detail="never-export")',
    '''private_detail="never-export",profile=c.PROFILE,operator_sha256=c.BASE_OP,
                     image_digest=json.loads((HERE/"build.json").read_bytes())["image"])''')
text=text.replace('    def test_projection(self):','    def test_projection(self):\n        if not (HERE/"build.json").exists():self.skipTest("awaiting ACR digest")')
exec(compile(text,"parent-confirmation-tests","exec"))
