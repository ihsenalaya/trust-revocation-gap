"""Small regression suite outside evidence directories. No cluster calls."""
from pathlib import Path
import hashlib, json, shutil, subprocess, sys, unittest

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import public, replay, replay10
withdraw=replay.mod(HERE/'withdraw.py',(HERE/'withdraw.py').read_bytes())

class Window(unittest.TestCase):
    def test_loss_bursts_and_censor(self):
        rows=[dict(seq=k,attempt_ns=200*k,result_ns=200*k+15,outcome=q)
              for k,q in enumerate(('ok','timeout','reset','ok','timeout','ok'))]
        r=replay.stream_summary(rows,0,1001,5)
        self.assertEqual((r['full'],r['pre'],r['failures']),(6,5,3))
        self.assertEqual([x['failed'] for x in r['episodes']],[2,1])
        self.assertEqual(r['episodes'][0]['observed_recovery_ns'],415)
        self.assertTrue(r['episodes'][1]['right_censored'])
        self.assertIsNone(r['episodes'][1]['observed_recovery_ns'])
    def test_short_window(self):
        class Sensor:
            signed_events=[]
            EPS=5_000_000
        with self.assertRaisesRegex(ValueError,'short measurement horizon'):
            replay.summarize(Sensor(),[],[],dict(start_ns=1),dict(timing=dict(T0_since_origin_ns=120_000_000_001)))
    def test_timing_specialization_only(self):
        for x in (replay.load().adapted('a'*64,{}),replay10.reader('b'*64,{})):
            self.assertIn(192,x.examine.__code__.co_consts)
            self.assertNotIn(80,x.examine.__code__.co_consts)
            self.assertEqual(len(x.v.MODES)*len(x.v.PAIRS),8)
            self.assertEqual(x.EPS,5_000_000)
    def test_no_missing_as_zero(self):
        self.assertEqual(public.encode([dict(node='A',delay_ns=None,failures=0)]),b'node,delay_ns,failures\nA,,0\n')
        with self.assertRaises(ValueError):
            public.encode([dict(name='A',details={'private':1})])
    def test_signed_fragment_names(self):
        module=replay10.a.make(10)[2]
        o=dict(kind='trg32-private-tgz',name='trg32-pilot-c-10-archive-0',namespace='trg31-system',
               uid='-'.join('1'*n for n in (8,4,4,4,12)),sha256='b'*64,index=0,parts=1)
        self.assertEqual(module.records(json.dumps(o).encode()),[o])
        o['name']='trg32-pilot-c-08-archive-0'
        with self.assertRaises(ValueError):module.records(json.dumps(o).encode())
    def test_preserve_other_target(self):
        q=withdraw.helper()
        docs=q.retained(replay10.a.C10)
        for k in ('inspect.sh','access.sh'):
            self.assertIn(b'.prior_generation==233',docs[k])
            self.assertIn(b'.name=="target-b" and .replicas==0',docs[k])
            self.assertNotIn(b'zero trg31-protected target-b',docs[k])
            if shutil.which('bash'):
                subprocess.run(['bash','-n'],input=docs[k],check=True)
        self.assertIn(b'.probe.first.pins.trg32.count==5',docs['access.sh'])
        self.assertIn(b'.probe.first.gates.count==4',docs['access.sh'])
    def test_validated_csv(self):
        base=HERE/'published'
        if not base.exists():self.skipTest('no released results')
        for d in base.iterdir():
            self.assertIn(d.name,('A','B'))
            names=set()
            for row in (d/'SHA256SUMS').read_text().splitlines():
                h,k=row.split('  ')
                self.assertEqual(Path(k).name,k)
                self.assertNotIn(k,names)
                self.assertEqual(hashlib.sha256((d/k).read_bytes()).hexdigest(),h)
                names.add(k)
            self.assertEqual(names,{p.name for p in d.iterdir()}-{'SHA256SUMS'})
            self.assertEqual(len((d/'streams.csv').read_text().splitlines()),9)

if __name__=='__main__':unittest.main()
