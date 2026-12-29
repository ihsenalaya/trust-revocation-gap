"""Tests de contrat sans accès réseau, données construites exclues des mesures."""
import base64,csv,hashlib,itertools,json,runpy,sys,tempfile,unittest
from pathlib import Path
src=Path(__file__).resolve().parents[1]
def code(s):return runpy.run_path(str(src/s))
class Contract(unittest.TestCase):
    def config(self):
        return dict(images=json.loads((src/'checks/images.json').read_bytes())['images'],
                    signer_public=base64.b64encode(bytes(32)),webhook_ca=base64.b64encode(b'-----BEGIN CERTIFICATE-----'))
    def test_namespace(self):
        for mode,action in itertools.product('ABC',['quarantine','evict']):
            groups=code('deploy/render.py')['render'](self.config(),mode,action,'one','two')
            items=sum(groups.values(),[])
            self.assertFalse(any(x['kind'].startswith('ClusterRole')for x in items))
            hooks=groups['30-guard']
            self.assertEqual(len(hooks),int(mode!='A'))
            if hooks:
                w=hooks[0]['webhooks'][0]
                self.assertEqual(w['namespaceSelector'],{'matchLabels':{'kubernetes.io/metadata.name':'trg31-protected'}})
                self.assertEqual(w['failurePolicy'],'Fail')
            agent=[x for x in items if x['kind']=='DaemonSet']
            self.assertEqual(len(agent),int(mode=='C'))
            if agent:
                s=agent[0]['spec']['template']['spec']
                self.assertEqual(s['nodeSelector']['trg31.io/eligible'],'true')
                self.assertFalse(s.get('hostPID')or s.get('hostNetwork'))
                self.assertFalse(s['containers'][0]['securityContext'].get('privileged'))
            for role in [x for x in items if x['kind']=='Role'and x['metadata']['name']in ['agent','observer','webhook']]:
                self.assertTrue(all(set(r['verbs'])<={'get','list'}for r in role['rules']))
            spec,ata=[x['spec']for x in groups['40-challenge']]
            self.assertEqual(spec['replicas'],0)
            pod=spec['template']['spec']
            self.assertEqual(len(pod.get('initContainers',[])),int(mode=='C'))
            self.assertFalse(pod['automountServiceAccountToken'])
            self.assertEqual(ata['artifactRef'],pod['containers'][0]['image'])
            self.assertEqual(action,ata['enforcementPolicy']['onRevoked'])
    def test_mutable(self):
        c=self.config()
        c['images']['probe']='test.invalid/image:mutable'
        self.assertRaises(ValueError,code('deploy/render.py')['render'],c,'C','evict','one','two')
    def test_times(self):
        f=code('checks/clock.py')['qualify']
        rows=[[i*250000000]*3 for i in range(481)]
        for x in [5000000,5000001]:
            rows[240][1]=rows[240][0]+x
            self.assertEqual(f(rows)<=5000000,x==5000000)
        self.assertRaises(ValueError,f,rows[1:])
        rows[10]=rows[11]
        self.assertRaises(ValueError,f,rows)
    def test_counter_origin(self):
        f=code('analysis/p2/recalculate.py')['after_decision']
        self.assertEqual(f(dict(decision_lo_ns=4,decision_hi_ns=10,event_lo_ns=14,event_hi_ns=21),'event'),[10,11])
    def test_empty(self):
        a=code('analysis/paired.py')
        with tempfile.TemporaryDirectory()as d:
            r=a['replay'](Path(d),{})
            self.assertEqual(r['replayed'],0)
            self.assertTrue(all(v is None for v in r['seconds'].values()))
            self.assertRaises(ValueError,a['replay'],Path(d),{'alien':'bad'})
    def test_matching(self):
        f=code('analysis/paired.py')['pairs']
        r=f(dict(A={1:0,2:1},B={2:5},C={2:4,3:9}))
        self.assertEqual(r['C-A']['seconds']['median'],3)
        self.assertEqual(r['C-B']['blocks'],[2])
    def test_balance(self):
        with (src/'plans/order.csv').open()as f:rows=list(csv.DictReader(f))
        self.assertEqual(len({x['run']for x in rows}),144)
        for endpoint in ['P2','P14']:
            seq=[x for x in rows if x['endpoint']==endpoint]
            self.assertEqual(len(seq),72)
            for i in range(0,72,3):
                group=seq[i:i+3]
                self.assertEqual(''.join(x['backend']for x in group),group[0]['order'])
                self.assertEqual(len({x['block']for x in group}),1)
            for o in itertools.permutations('ABC'):
                self.assertEqual(len({(x['initial_worker'],x['placement'])for x in seq if x['order']==''.join(o)}),4)
if __name__=='__main__':unittest.main()
