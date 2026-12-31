"""Offline guards for C21/C22. No keys, no remote access, no observations."""
import hashlib, json, sys, unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent))
import identity as z
import pins

def sample(k):
    def ident(j):return str(j)*8+("-"+str(j)*4)*3+"-"+str(j)*12
    return [dict(ready=True,pressures=[],n="aks-"+str(i),uid=ident(i+1),boot=ident(i+k*2+3),
                 provider="test"+str(i),max="110",sku="D",region="a",pool="p",k8s="b",kernel="c")
            for i in [0,1]]

def load(current):
    with patch.object(Path,'is_file',return_value=True), patch.object(Path,'is_symlink',return_value=False), \
         patch.object(Path,'stat') as stat, patch.object(Path,'read_bytes',side_effect=[
          json.dumps(x).encode() for x in (sample(0),current)]):
        stat.return_value.st_size=300
        return pins.transition(Path("."))

class TestTransition(unittest.TestCase):
    def test_scopes(self):
        for n in (21,22):
            self.assertEqual(hashlib.sha256(z.plan(n)).hexdigest(),pins.PLAN[n])
            self.assertIn(z.tag(n).encode(),pins.shell("scope.sh"))
            self.assertIn(z.tag(n).encode(),pins.shell("reserve.sh"))
        self.assertIn(b"bootID",pins.shell("scope.sh"))
        self.assertNotEqual(pins.PLAN[21],pins.PLAN[22])
    def test_domains(self):
        t=load(sample(1))
        identities=dict(cluster_uid='c',namespace_uid='n',system_uid='s',controls_uid='w')
        parent=dict(t['old'],**identities)
        for n in (21,22):
            child=dict({k:v[::1 if n==21 else -1] for k,v in t['current'].items()},**identities)
            pins.assignment(t,n,parent,child)
            with self.assertRaises(ValueError):pins.assignment(t,43-n,parent,child)
            with self.assertRaises(ValueError):pins.assignment(t,n,parent,dict(child,boots=t['old']['boots']))
            with self.assertRaises(ValueError):pins.assignment(t,n,parent,dict(child,namespace_uid='other'))
    def test_reject(self):
        with self.assertRaises(ValueError):load(sample(0))
        with self.assertRaises(ValueError):load(sample(1)[::-1])
        for bad in (dict(ready=False),dict(pressures=['disk']),dict(kernel='other'),
                    dict(provider='foreign'),dict(n='aks-1'),dict(uid=sample(1)[1]['uid'])):
            now=sample(1)
            now[0].update(bad)
            with self.assertRaises(ValueError):load(now)

if __name__=="__main__":unittest.main()
