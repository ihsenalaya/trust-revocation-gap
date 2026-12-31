"""CLI render, replay guard and isolated read-only path tests, without a cluster."""
from pathlib import Path
import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest

HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE.parent)]
import pinfix
import test_render


class PinFix(unittest.TestCase):
    def setUp(self):
        c,i,_=test_render.sample(placement='intra')
        self.original=test_render.r.application(c,i)['agent-template']
        i['run']=c['run']='trg32-pilot-c-03'
        self.obj=test_render.r.application(c,i)['agent-template']
        self.digest=c['images']['agent'].rsplit(':',1)[1]

    def test_patch(self):
        expected=copy.deepcopy(self.obj)
        for obj in expected['items']:
            v,=[m for m in obj['spec']['containers'][0]['volumeMounts'] if m['name']=='pins']
            v['mountPath']='/trg32-pins'
        with tempfile.TemporaryDirectory() as tmp:
            orig=Path(tmp)/'old'
            out=Path(tmp)/'new'
            orig.write_text(json.dumps(self.obj))
            prev=hashlib.sha256(orig.read_bytes()).digest()
            cmd=[sys.executable,'-I','-B',str(HERE/'pinfix.py'),'render','--input',str(orig),
                 '--output',str(out),'--digest',self.digest]
            subprocess.run(cmd,check=True)
            self.assertEqual(json.loads(out.read_bytes()),expected)
            self.assertEqual(hashlib.sha256(orig.read_bytes()).digest(),prev)
            self.assertNotEqual(subprocess.run(cmd,capture_output=True).returncode,0)

    def test_reject(self):
        with self.assertRaises(ValueError):
            pinfix.render(self.original,self.digest)
        with self.assertRaises(ValueError):
            pinfix.render(self.obj,'0'*64)
        self.obj['items'][0]['spec']['volumes'][1]['hostPath']['path']='/sys/fs/bpf'
        with self.assertRaises(ValueError):
            pinfix.render(self.obj,self.digest)


if __name__=='__main__':
    unittest.main()

