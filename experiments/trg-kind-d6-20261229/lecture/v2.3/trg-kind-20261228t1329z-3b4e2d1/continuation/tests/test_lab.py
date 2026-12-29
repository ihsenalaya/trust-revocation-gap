from unittest import TestCase,mock
import subprocess as sp
from collections import Counter
import json
from src import lab,freeze,p5
class Safety(TestCase):
    def test_orders(self):
        plan=freeze.design()
        self.assertEqual(len(plan),380)
        self.assertEqual(len({t['id'] for t in plan}),380)
        self.assertEqual(Counter(t['exp'] for t in plan),dict(p1=10,p4=90,p3=160,p5=120))
        cells=Counter((r['workers'],r['size']) for r in plan if r['exp']=='p3')
        self.assertEqual((len(cells),set(cells.values())),(16,{10}))
        arms=[r for r in plan if r['exp']=='p5']
        self.assertEqual(len(arms),120)
        orders=Counter()
        for i in range(0,len(arms),2):
            a,b=arms[i:i+2]
            self.assertEqual(a['pair'],b['pair'])
            self.assertEqual([a['strategy'],b['strategy']],a['pair']['order'])
            self.assertEqual(a['pair']['duration_s'],72)
            orders[a['pair']['budget_cpm'],a['strategy']]+=1
        self.assertEqual(set(orders.values()),{15})
    def test_pressure_abort(self):
        nodes=[dict(metadata={'name':lab.NAME+'-'+name},status={'nodeInfo':dict(kernelVersion='6.6.87.2-microsoft-standard-WSL2',kubeletVersion='v1.35.0',containerRuntimeVersion='containerd://2.2.0'),
          'conditions':[dict(type=c,status=str(c=='Ready')) for c in ('Ready','PIDPressure','DiskPressure','MemoryPressure')]}) for name in ('control-plane','worker','worker2')]
        lab.validate_nodes(nodes)
        nodes[2]['status']['conditions'][1]['status']='True'
        with self.assertRaises(RuntimeError):lab.validate_nodes(nodes)
        with self.assertRaises(RuntimeError):lab.validate_nodes(nodes[:2])
    def test_namespace_refusal(self):
        with mock.patch.object(lab,'k',return_value=b'{"metadata":{"uid":"other"}}') as k:
            with self.assertRaises(RuntimeError):lab.cleanup('trg-0123456789ab','owner')
            self.assertEqual(k.call_count,1)
            with self.assertRaises(RuntimeError):lab.cleanup('kube-system','owner')
            self.assertEqual(k.call_count,1)
    def test_exit_propagation(self):
        with mock.patch.object(lab,'write') as journal:
            with self.assertRaises(RuntimeError):lab.cmd(['python3','-c','import sys;sys.exit(37)'])
            self.assertEqual(journal.call_args.args[1]['rc'],37)
    def test_never_mutate_shared_rbac(self):
        r=lab.resources('trg-example')
        self.assertEqual([v['kind'] for v in r],['ServiceAccount','ServiceAccount','ResourceQuota','Role','RoleBinding'])
        self.assertTrue(all(v['metadata']['namespace']=='trg-example' for v in r))
        self.assertFalse(any('*' in rule['verbs'] or 'secrets' in rule['resources'] for rule in r[3]['rules']))
    def test_idempotence(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            j=Path(d)/'journal'
            j.write_text(json.dumps(dict(stage='main',trial='x',tag='end',status='failed'))+'\n')
            with mock.patch.object(lab,'J',j), mock.patch.object(lab,'preflight'):
                lab.run({'id':'x'},'main',lambda **kw:self.fail('scientific failure was repeated'))
