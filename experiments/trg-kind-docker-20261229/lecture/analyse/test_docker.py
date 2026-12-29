"""Relecture des fenêtres entières et refus des états Windows incohérents."""
from pathlib import Path
import tempfile,unittest,sys,shutil,json
sys.path.insert(0,str(Path(__file__).resolve().parent))
import docker as audit
D=Path(__file__).resolve().parents[1]
class Tests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        for part in ('export/docker','export/prequalification','checks','v2.3'):
            shutil.copytree(D/part,self.root/part)
        self.src=self.root/'export/docker'
    def run_audit(self):audit.build(self.src,self.root/'result')
    def drift(self,**changes):
        file=self.src/'intervention.json'
        data=json.loads(file.read_bytes())
        data.update(changes)
        file.write_text(json.dumps(data))
        with self.assertRaises((ValueError,KeyError)):self.run_audit()
    def test_complet(self):
        self.run_audit()
        self.assertEqual((self.root/'result/amplitudes.csv').read_bytes(),(D/'synthese/docker/amplitudes.csv').read_bytes())
    def test_perte_lecture(self):
        p=self.src/'off/lectures.csv'
        p.write_bytes(p.read_bytes()[:-80])
        with self.assertRaises(ValueError):self.run_audit()
    def test_sans_trace(self):
        p=self.src/'d5/appels.csv'
        p.write_bytes(b'')
        with self.assertRaises(ValueError):self.run_audit()
    def test_oubli_off(self):self.drift(series=['d5'])
    def test_cible_etrangere(self):self.drift(target_before='a'*64)
    def test_procedure_non_verifiee(self):self.drift(backup_verified=False)
    def test_trace_non_retiree(self):self.drift(tracing_removed=False)
    def test_fausse_identite_apres(self):self.drift(identity_verified=True,observed_after='4.82.0')
if __name__=='__main__':unittest.main()
