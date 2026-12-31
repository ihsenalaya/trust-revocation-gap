"""Local structural checks only. No cluster or real pinned objects."""
import copy
import os
from pathlib import Path
import shutil
import subprocess
import sys
import types
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import render

class InspectTests(unittest.TestCase):
    def setUp(self):
        self.parts=render.scripts()

    def test_artifacts(self):
        self.assertEqual({k:render.sha(v) for k,v in self.parts.items()},{
            'inspect_pins.py':'0d879be94ca25ae2a9b092fdcf1551000a3d0c07eec9c7346b2852701104eed2',
            'inspect.sh':'a675e10b242ff6e852d9d19dcbac256e39ced514924c3624ef44ab8c8550ae14',
            'access.sh':'d27734bc025ee67c3367ed591501d4346201d25a64332c4f1c81eb92ddca3644'})
        for key in ('inspect.sh','access.sh'):
            src=self.parts[key].decode()
            self.assertIn('trg32-pilot-c-05',src)
            self.assertIn('not-certified',src)
            self.assertNotIn('bash retire.sh',src)
            self.assertNotIn('delete namespace',src)
            self.assertIn('withdraw-after-capture',src)
            for arg in ('COPY_A_SHA256','COPY_B_SHA256','SNAP_A_SHA256','SNAP_B_SHA256'):
                self.assertIn('$'+arg,src)
            if os.name=='posix':
                subprocess.run(['bash','-n'],input=src,text=True,check=True)
                if shutil.which('shellcheck'):
                    subprocess.run(['shellcheck','--severity=error','-'],input=src,text=True,check=True)
        self.assertNotIn(' delete ',self.parts['inspect.sh'].decode())
        self.assertIn('INSPECT_A_SHA256',self.parts['access.sh'].decode())
        self.assertIn('INSPECT_B_SHA256',self.parts['access.sh'].decode())

    @unittest.skipUnless(os.name=='posix','Linux metadata reader')
    def test_inventory(self):
        m=types.ModuleType('inventory05')
        exec(compile(self.parts['inspect_pins.py'],'offline','exec'),m.__dict__)
        self.assertEqual(m.NAMES,sorted(['trg31_counts','trg31_lease','trg31_ingress','trg31_egress','trg31_ingress_prog','trg31_egress_prog']))
        uid='-'.join('1'*n for n in (8,4,4,4,12))
        gate=dict(ro=True,secure=True,count=1,marker_verified=True,gate_uid=uid)
        local=dict(secure=True,count=6,entries=list(m.NAMES),inventory_sha256='0'*64)
        top=dict(secure=True,count=2,pod_uid=uid,pod=local)
        pins=dict(ro=True,secure=True,count=1,fs='bpf',trg32=top)
        state=dict(ro=True,secure=True,count=1,durable_candidate=True)
        shot=dict(gates=gate,state=state,pins=pins)
        self.assertTrue(m.retained(shot,copy.deepcopy(shot),uid))
        self.assertFalse(m.retained(shot,shot,'other'))
        for target,key,value in [(gate,'marker_verified',False),(gate,'ro',False),
                                  (state,'durable_candidate',False),(local,'count',4),(local,'entries',m.NAMES[:-1]),
                                  (top,'count',1),(top,'count',3),(pins,'secure',False),(pins,'fs','tmpfs')]:
            old=target[key]
            snapshot=copy.deepcopy(shot)
            target[key]=value
            self.assertFalse(m.retained(snapshot,shot,uid))
            self.assertFalse(m.retained(shot,shot,uid))
            target[key]=old

if __name__=='__main__':unittest.main()
