"""Pure evidence checks plus optional offline rendering of the pinned private tree."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import review_event as r
ROOT=None
K=types.SimpleNamespace(decode=json.loads,lines=lambda v:[json.loads(s) for s in v.splitlines()],
                        A=types.SimpleNamespace(nanos=int))
enc=lambda d:json.dumps(d).encode('ascii')
lines=lambda rows:b'\n'.join(enc(x) for x in rows)

class Timing(unittest.TestCase):
    # Arbitrary numbers only exercise validation, never consumed by a renderer or a result.
    def setUp(self):
        t=self.t=6*r.S
        self.ev=dict(event='trg31_decision',generation=2,state='REVOKED',utc_ns=t,
                     mono_before_ns=t-1,mono_after_ns=t+1)
        self.d=dict(event='trg32_verified',sample=[t-51,t-50,t-49],digest='test')
        self.record=dict(State='REVOKED',Generation=2,Digest='test',Issued=str(t-100))
        self.commit=dict(event='trg32_journal_commit',generation=2,data=dict(record=json.dumps(self.record)),
                         pre=[t+10,t+11,t+12],post=[t+13,t+14,t+15])
        self.logs=dict(target=[])
        self.files={'start.json':b'0','revoked.json':enc(5*r.S+1),
                    'proof.log':lines([dict(digest='test',pre=t-100,post=t+23)])}

    def run_phase(self,control=None):
        self.files['control.log']=lines(control if control is not None else [self.d,self.ev,self.commit])
        return r.phase(self.files,self.ev,self.logs,K)

    def test_reference_no_activation(self):
        out=self.run_phase()
        self.assertEqual(out['journal_from_decision_ns'],[9,16])
        self.assertEqual(out['decision_from_detection_ns'],[48,52])
        self.assertIsNone(out['activation_from_decision_ns'])
        self.assertIsNone(out['under_one_second'])

    def test_threshold(self):
        for delay,expected in [(r.S-2*r.EPS-1,True),(r.S-2*r.EPS,None),
                               (r.S,None),(r.S+2*r.EPS+1,False)]:
            hi=self.t+delay
            self.logs['target']=[dict(event='apply',generation=2,state='REVOKED',received_ns=hi-5,
                                  active_lo_ns=hi-1,active_hi_ns=hi,lo_ns=hi+1,utc_ns=hi+1,hi_ns=hi+1)]
            row=self.run_phase()
            self.assertEqual(row['activation_local_ns'],[4,5])
            self.assertIs(row['under_one_second'],expected)

    def test_absence_and_duplicates(self):
        self.assertIsNone(self.run_phase([self.ev,self.commit])['detection_from_issue_ns'])
        for control in [[self.d,self.d,self.ev,self.commit],[self.ev,self.d,self.commit],
                        [self.ev,self.commit,self.commit],[self.commit,self.ev]]:
            with self.assertRaises(ValueError):self.run_phase(control)

    def test_trigger_and_source(self):
        self.files['revoked.json']=enc(5*r.S+50_000_001)
        with self.assertRaises(ValueError):self.run_phase()
        self.files['revoked.json']=enc(5*r.S+1)
        self.files['proof.log']+=b'\n'+self.files['proof.log']
        with self.assertRaises(ValueError):self.run_phase()

    def test_labels(self):
        doc=dict(run='nv32h-01-1',phase='qualification',campaign=r.CAMPAIGN,
                 contrast=dict(counted=False,treatment='ebpf',observer='passive',handoff='reader-in-pod-v1'))
        r.check_case(doc,r.CASES[0],'passive')
        for change in (dict(counted=True),dict(handoff=''),dict(observer='absent'),dict(treatment='no-filter')):
            x=copy.deepcopy(doc)
            x['contrast'].update(change)
            with self.assertRaises(ValueError):r.check_case(x,r.CASES[0],'passive')

class Private(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        global ROOT
        if ROOT:return
        # A fresh checkout contains the public locked source recipes but no private archives.
        tmp=tempfile.TemporaryDirectory(dir=HERE)
        cls.addClassCleanup(tmp.cleanup)
        http=Path(tmp.name)/'http05'
        http.mkdir()
        ROOT=Path(tmp.name)/'event'
        src=HERE.parents[1]
        lock=r.locked(HERE.parent/'selective/HTTP05.lock.json',r.HTTP05)
        pins=json.loads(lock)['pins']
        builder=src/'neuvector/live/health/build.py'
        r.locked(builder,pins['builder'])
        subprocess.run([sys.executable,'-I','-B',builder,'edition',http,'--root',src,
                        '--checker',pins['checker'],'--http',pins['http'],'--elf',pins['elf']],
                       check=True,capture_output=True)
        with (http/'HTTP05.lock.json').open('xb') as f:f.write(lock)
        subprocess.run([sys.executable,'-I','-B',HERE/'derive.py','--private-root',http,
            '--lock-sha256',r.HTTP05,'--out',ROOT,'--images',
            'sha256:f20ce2bf41a4e8cf8986598f76a1fe92653d4adfa220154b801e6700d94a2042',
            'sha256:788bb6f23d6f7b138da2738eb38201517dc97aabbd9f5efce47b5c2920c235bf',
            'sha256:4de4a61c0ca389f9c2dffb22eeea273308af5e41f440da91b42d45b9c8352253'],
            check=True,capture_output=True)

    def test_lock(self):
        images,pins=r.edition(ROOT)
        self.assertEqual(len(set(images)),3)
        self.assertEqual(len(pins['elf']),64)
        with tempfile.TemporaryDirectory(dir=HERE) as tmp:
            dst=Path(tmp)
            (dst/'notify.lock.json').write_bytes((ROOT/'notify.lock.json').read_bytes()+b' ')
            with self.assertRaisesRegex(ValueError,'pin'):r.edition(dst)

    def test_new_process_per_arm(self):
        # No preloaded relay in the child, in particular on Windows.
        for mode in ('passive','absent'):
            report=r.examine(ROOT,None,[],mode)
            self.assertEqual(report['mode'],'offline_render_only')
            self.assertFalse(report['counted'])
            with tempfile.TemporaryDirectory(dir=HERE) as tmp:
                for i,(run,treatment) in enumerate(r.CASES):
                    combo=treatment=='ebpf-networkpolicy'
                    out=Path(tmp)/str(i)
                    child=subprocess.run([sys.executable,'-I','-B',HERE/'invoke_event.py','--root',ROOT,
                          'combined' if combo else 'render','--run',run,'--nodes','aks-test-a','aks-test-b',
                          '--registry','test.azurecr.io','--campaign',r.CAMPAIGN+('-c' if combo else ''),
                          '--observer',mode,'--out',out],check=True,capture_output=True)
                    self.assertFalse(child.stderr)
                    doc=json.loads((out/'case.json').read_bytes())
                    r.check_case(doc,r.CASES[i],mode)
                    data=(out/'run.sh').read_bytes()
                    self.assertEqual(hashlib.sha256(data).hexdigest(),report['script_sha256'][i])
                    self.assertIn(b'else ["trg31-anchor","trg31-decision"] end',data)
                    self.assertNotIn(b'bridge withdraw',data)
                    self.assertNotIn(b'bridge restore',data)

    def test_incomplete(self):
        with self.assertRaisesRegex(ValueError,'three_archives_required'):
            r.examine(ROOT,None,[ROOT,ROOT],'passive')

if __name__=='__main__':
    a=argparse.ArgumentParser()
    a.add_argument('--root',type=Path)
    opt=a.parse_args()
    ROOT=opt.root.resolve() if opt.root else None
    unittest.main(argv=[sys.argv[0]])
