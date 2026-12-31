"""Offline guards for C21/C22. No keys, no remote access, no observations."""
import hashlib, json, sys, unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent))
import identity as z
import pins


VMSS="azure:///subscriptions/test/resourceGroups/lab/providers/Microsoft.Compute/virtualMachineScaleSets/aks-p-sample-vmss"
def digest(b):return hashlib.sha256(b).hexdigest()

def sample(k):
    def ident(j):return str(j)*8+("-"+str(j)*4)*3+"-"+str(j)*12
    return [dict(ready=True,pressures=[],n="aks-p-sample-vmss"+str(i).zfill(6),uid=ident(i+1),
                 boot=ident(i+5),provider=VMSS+"/virtualMachines/"+str(i),max="110",
                 sku="D",region="a",pool="p",k8s="b",kernel="c") for i in [2*k,2*k+1]]

def load(current,change=None,corrupt=False):
    refs=[json.dumps(x).encode() for x in (sample(0),current)]
    hashes={n:digest(payload) for n,payload in enumerate(refs,3)}
    rows=[dict(node=v['n'],uid=v['uid'],boot=v['boot'],arm=v['provider'][8:],state='Succeeded',vm='vm'+str(i))
          for i,v in enumerate(sample(1))]
    if change:rows[1].update(change)
    receipt=json.dumps(dict(rows=rows,source3=hashes[3],source4=hashes[4])).encode()
    if corrupt:refs[1]+=b'\n'
    with patch.object(Path,'is_file',return_value=True), patch.object(Path,'is_symlink',return_value=False), \
         patch.object(Path,'stat') as stat, patch.object(Path,'read_bytes',side_effect=refs+[receipt]), \
         patch.object(pins,'INVENTORY',hashes),patch.object(pins,'VMSS',digest(VMSS.encode())), \
         patch.object(pins,'ARM',digest(receipt)):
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
    def test_arm(self):
        for change in (dict(state='Failed'),dict(arm='other'),dict(vm='vm0'),
                       dict(node='other'),dict(boot='stale'),dict(uid='other')):
            with self.assertRaises(ValueError):load(sample(1),change=change)
        with self.assertRaises(ValueError):load(sample(1),corrupt=True)

    def test_reject(self):
        with self.assertRaises(ValueError):load(sample(0))
        with self.assertRaises(ValueError):load(sample(1)[::-1])
        for bad in (dict(ready=False),dict(pressures=['disk']),dict(kernel='other'),
                    dict(provider='foreign'),dict(n='aks-1'),dict(uid=sample(1)[1]['uid'])):
            now=sample(1)
            now[0].update(bad)
            with self.assertRaises(ValueError):load(now)

if __name__=="__main__":unittest.main()
