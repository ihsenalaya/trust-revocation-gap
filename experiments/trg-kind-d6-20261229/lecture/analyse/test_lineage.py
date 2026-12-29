"""Essais de lecture du gel. Aucune commande Docker ou Kubernetes."""
import unittest,sys,tempfile,shutil,json
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import lineage as gate
D=Path(__file__).resolve().parents[1]
class Tests(unittest.TestCase):
    def test_pins(self):
        self.assertEqual(gate.authorized(D),gate.PIN)
    def reject(self,key):
        with tempfile.TemporaryDirectory() as work:
            root=Path(work).resolve()
            for item in ('v2.2','v2.3','diff','inventory'):
                shutil.copytree(D/item,root/item)
            self.assertEqual(gate.authorized(root),gate.PIN)
            with (root/key).open('ab') as f:f.write(b'\n')
            with self.assertRaises((ValueError,OSError)):gate.authorized(root)
    def test_parent(self):self.reject('v2.2/'+gate.C+'/protocol.yaml')
    def test_launch(self):self.reject('v2.3/'+gate.C+'/tools/resume.sh')
    def test_target(self):self.reject('v2.3/'+gate.C+'/continuation/src/lab.py')
    def test_gate(self):self.reject('v2.3/'+gate.C+'/continuation/src/p2_replay.py')
    def test_guard(self):self.reject('v2.3/'+gate.C+'/continuation/tools/admission23.py')
    def test_history(self):self.reject('v2.3/'+gate.C+'/plans/lineage-2.2.json')
    def test_delta(self):self.reject('diff/instruments-23.patch')
    def test_plan(self):self.reject('v2.3/'+gate.C+'/plans/p2.json')
if __name__=='__main__':unittest.main()
