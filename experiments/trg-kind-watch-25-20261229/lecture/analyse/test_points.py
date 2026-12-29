"""Vérifie le lecteur des sauvegardes sur des données de test isolées."""
from pathlib import Path
import tempfile,unittest,sys,hashlib,json
sys.path.insert(0,str(Path(__file__).parent))
import points
class Receipt(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory=Path(self.tmp.name)
        prev='be621b10357f3901bd963425cfa86f8230da7503e2187687dcc33fb257211226'
        self.rows=[]
        self.journal=dict(protocol='a'*64,prior=prev,attempts=[dict(stage='pilot' if i<2 else 'main',status='failed' if i==4 else 'ok')for i in range(42)])
        for n in range(0,41,4):
            h=hashlib.sha256(str(n).encode()).hexdigest()
            row=dict(previous=prev,lines=1314+n*5,added_lines=10 if not n else 20,
                     proof_files=5+4*n,files=60+4*n,terminal=n+2,main=n,bytes=100+n,
                     verified=True,journal=h,protocol='a'*64,manifest='b'*64)
            self.rows.append(row)
            prev=h
        self.journal.update(digest=prev,lines=self.rows[-1]['lines'])
        self.receipt=dict(self.rows[-1])
    def audit(self):
        for k,r in [('journal',self.journal),('points',self.rows),('backup',self.receipt)]:
            (self.directory/(k+'.json')).write_text(json.dumps(r))
        return points.verify(self.directory)
    def reject(self):
        with self.assertRaises(ValueError):self.audit()
    def test_scientific_failure_retained(self):self.assertEqual(self.audit(),11)
    def test_mismatch(self):
        self.rows[1]['previous']='d'*64
        self.reject()
    def test_batch_missing(self):
        del self.rows[2]
        self.rows[2].update(previous=self.rows[1]['journal'],added_lines=40)
        self.reject()
    def test_receipt_mismatch(self):
        self.receipt['manifest']='c'*64
        self.reject()
    def test_repeated_point(self):
        self.rows[1]['journal']=self.rows[0]['journal']
        self.rows[2]['previous']=self.rows[0]['journal']
        self.reject()
    def test_wrong_sector(self):
        self.journal['attempts'][1]['stage']='main'
        self.reject()
    def test_split_attempt(self):
        self.rows[0].update(lines=1313,added_lines=9)
        self.rows[1]['added_lines']=21
        self.reject()
    def test_invalid_is_not_terminal(self):
        self.journal['attempts'][5]['status']='invalid'
        self.reject()
if __name__=='__main__':unittest.main()
