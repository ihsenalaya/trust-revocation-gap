from pathlib import Path
import tempfile,unittest,sys,copy,json,shutil
sys.path.insert(0,str(Path(__file__).resolve().parent))
import gate,cycle
D=Path(__file__).resolve().parents[1]/'export/instrument'
class Audit(unittest.TestCase):
    def setUp(self):
        self.x=gate.read(D/'sessions.json')[0]
    def test_exact_limit(self):
        for span in (5000000,5000001):
            t=self.x['start']*10**9
            self.x.update(readings=[[t+i*250000000,1000,1000+span]for i in range(481)],accepted=span==5000000,span_ns=span)
            self.assertEqual(gate.clock(self.x),span)
        self.x['accepted']=True
        with self.assertRaises(ValueError):gate.clock(self.x)
    def test_missing(self):
        self.x['readings'].pop()
        with self.assertRaises(ValueError):gate.clock(self.x)
    def test_sampling(self):
        self.x['readings'][42][0]+=150000000
        with self.assertRaises(ValueError):gate.clock(self.x)
    def test_contradiction(self):
        self.x['span_ns']+=1
        with self.assertRaises(ValueError):gate.clock(self.x)
    def test_cycle(self):
        a=gate.read(D/'observations/attempts.jsonl')
        self.assertGreater(cycle.verify(a),0)
        for k in ('uid','attachment','endpoint','host','ips','deleting'):
            alt=copy.deepcopy(a)
            alt['cep_chain']['after']['items'][0][k]='X'
            with self.assertRaises(ValueError):cycle.verify(alt)
    def test_revision(self):
        a=gate.read(D/'observations/attempts.jsonl')
        a['cep_chain']['watch'][0]['rv']='X'
        with self.assertRaises(ValueError):cycle.verify(a)
    def test_short(self):
        a=gate.read(D/'observations/attempts.jsonl')
        a['cep_chain']['watch'][-1]['end_ns']=a['stop_ns']-1
        with self.assertRaises(ValueError):cycle.verify(a)
    def test_journal(self):
        protocol=gate.read(D.parents[1]/'phase/instrument/protocol.yaml')
        with tempfile.TemporaryDirectory()as tmp:
            d=Path(tmp)/'copy'
            shutil.copytree(D,d)
            original=gate.read(d/'journal.json')
            for k in ('dup','proof','retry','closed','prefix','protocol','terminal'):
                x=copy.deepcopy(original)
                a=x['attempts'][0]
                if k=='dup':x['attempts'].append(a)
                if k=='proof':a['proofs']=[]
                if k=='retry':a['retry_of']='A000000'
                if k=='closed':x['pending']=1
                if k=='prefix':x['prior']='0'*64
                if k=='protocol':a['protocol']='0'*64
                if k=='terminal':a['status']='invalid'
                (d/'journal.json').write_text(json.dumps(x))
                with self.assertRaises(ValueError):gate.verify_phase(d,'instrument',protocol,d/'synthese')
if __name__=='__main__':unittest.main()

