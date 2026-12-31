"""Private offline checks. The simulated identifiers and states never leave process memory."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import build
import prepare as m

ROOT = None


def uid(n):
    return '00000000-0000-4000-8000-%012d'%n


def test_receipt(bundle):
    bundle=deepcopy(bundle)
    for n,x in enumerate(bundle['items'],1):
        x['metadata'].update(uid=uid(n),generation=1,resourceVersion=str(n))
    return bundle


def idle(models,ids):
    items=[]
    for name,x in deepcopy(models).items():
        x['metadata'].update(uid=ids[name]['uid'],generation=1,labels={m.r.OWNER:m.OLD},resourceVersion='10')
        x['spec']['replicas']=0
        x['status']=dict(observedGeneration=1)
        items.append(x)
    return dict(kind='List',items=items)


class TestProjection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base,cls.i,cls.ids,cls.rights=m.baseline(ROOT/'trg32-pilot-c-08-run')
        prefix=cls.base['images']['probe'].split('/')[0]+'/trg/second-'
        cls.images={role:prefix+role+'@sha256:'+m.IMAGE_PINS[role] for role in build.ORIG}
        cls.c=m.settings(cls.base,cls.images)
        cls.open=m.opening(cls.c,cls.rights)
        cls.start=cls.open['create-only']
        cls.receipt=test_receipt(cls.start)
        # Use the known API defaults from the real, previously archived target.
        model=cls.receipt['items'][-2]['spec']
        model.update(revisionHistoryLimit=10,progressDeadlineSeconds=600)
        t=m.r.read(ROOT/'trg32-pilot-c-08-run/basis.json')['template']
        t['metadata']['labels'][m.TAG]=m.TARGET
        t['spec']['nodeSelector'][m.r.HOST]=cls.c['nodes'][0]
        t['spec']['volumes'][0]['configMap']['name']=m.PLAN
        t['spec']['volumes'][1]['hostPath']['path']='/run/'+m.RUN
        model['template']=t
        cls.inv=m.bind(cls.i,cls.c,cls.start,cls.receipt,cls.ids)
        cls.old=m.old_peers(cls.base,cls.i)
        cls.peers,cls.docs=m.app(cls.c,cls.inv)

    def test_isolation(self):
        self.assertEqual(len(self.start['items']),6)
        dep,ata=self.start['items'][-2:]
        self.assertEqual(dep['spec']['selector']['matchLabels'][m.TAG],m.TARGET)
        self.assertEqual(dep['spec']['replicas'],0)
        self.assertEqual(ata['spec']['workload']['name'],m.TARGET)
        self.assertEqual(dep['spec']['template']['spec']['nodeSelector'][m.r.HOST],self.i['nodes'][1])
        self.assertEqual(self.inv['boots'],self.i['boots'][::-1])
        self.assertEqual(self.inv['node_uids'],self.i['node_uids'][::-1])
        for member in self.docs['agent-template']['items']:
            spec=member['spec']
            self.assertEqual(spec['nodeSelector'][m.r.HOST],self.i['nodes'][1])
            env={x['name']:x.get('value') for x in spec['containers'][0]['env']}
            self.assertEqual(env['TRG32_JOURNAL_UID'],self.inv['journal_uid'])
            self.assertEqual(env['TRG31_WORKLOAD'],m.TARGET)
            self.assertEqual(env['TRG32_NODE_BOOT'],self.i['boots'][1])
            volumes={v['name']:v['hostPath']['path'] for v in spec['volumes'] if 'hostPath' in v}
            self.assertEqual(volumes['cg'],'UNBOUND')
            self.assertEqual(volumes['pins'],'/sys/fs/bpf/'+m.RUN)
        self.assertEqual(self.peers['controller']['spec']['template']['spec']['volumes'][0]['secret']['secretName'],
                         'trg31-decision')
        for k in ('probe','gate','source'):
            self.assertEqual(self.c['images'][k],self.base['images'][k])
        compile(m.plan(),'<projected-plan>','exec')

    def test_rbac(self):
        after=self.open['10-rights']['items']
        before=self.rights['items']
        self.assertEqual(len(before),len(after))
        for a,b in zip(before,after):
            self.assertEqual(a['kind'],b['kind'])
            self.assertEqual(a['metadata']['name'],b['metadata']['name'])
            self.assertEqual(a.get('subjects'),b.get('subjects'))
            for old,new in zip(a.get('rules',[]),b.get('rules',[])):
                self.assertEqual(old['resources'],new['resources'])
                self.assertEqual(old['verbs'],new['verbs'])
                self.assertFalse((set(m.NAMES)|{m.OLD}).intersection(new.get('resourceNames',[])))

    def test_positive_and_negative_cas(self):
        live=idle(self.old,self.ids)
        fixtures=deepcopy(self.ids)
        # Simulated peers have no API defaults. Real CAS always uses the private C07 hashes.
        for item in live['items']:
            fixtures[item['metadata']['name']]['spec_hash']=m.spec_hash(item['spec'])
        forward=m.patches(self.old,self.peers,fixtures,live)
        reverse=m.patches(self.peers,self.old,fixtures,idle(self.peers,self.ids),True)
        self.assertEqual(set(forward),m.PEERS)
        for k in m.PEERS:
            self.assertEqual([x['path'] for x in forward[k]['patch']],[x['path'] for x in reverse[k]['patch']])
            for op in forward[k]['patch']:
                if op['op']=='replace':
                    self.assertTrue(op['path'].startswith('/spec/template/spec/'))
        for path,value in [('uid',uid(71)),('deletionTimestamp','today')]:
            bad=deepcopy(live)
            bad['items'][0]['metadata'][path]=value
            with self.assertRaises(ValueError):
                m.patches(self.old,self.peers,fixtures,bad)
        bad=deepcopy(live)
        bad['items'][3]['spec']['replicas']=1
        with self.assertRaises(ValueError):
            m.patches(self.old,self.peers,fixtures,bad)

    def test_reject_reuse_or_drift(self):
        for k in ('journal_uid','assessment_uid','workload_uid'):
            x=deepcopy(self.receipt)
            x['items'][-1]['metadata']['uid']=self.i[k]
            with self.assertRaises(ValueError):
                m.bind(self.i,self.c,self.start,x,self.ids)
        x=deepcopy(self.receipt)
        x['items'][-2]['spec']['template']['spec']['nodeSelector'][m.r.HOST]=self.i['nodes'][0]
        with self.assertRaises(ValueError):
            m.bind(self.i,self.c,self.start,x,self.ids)
        x=deepcopy(self.receipt)
        x['items'][3]['data']['record']='not a fresh authority'
        with self.assertRaises(ValueError):
            m.bind(self.i,self.c,self.start,x,self.ids)
        with self.assertRaises(ValueError):
            m.settings(self.base,dict(self.images,agent=self.base['images']['agent']))

    def test_unexpected_defaults(self):
        changed=deepcopy(self.receipt)
        changed['items'][-2]['spec']['template']['spec']['hostPID']=True
        with self.assertRaises(ValueError):
            m.bind(self.i,self.c,self.start,changed,self.ids)
        with self.assertRaises(ValueError):
            m.patches(self.old,self.peers,self.ids,idle(self.old,self.ids))

    def test_build(self):
        data=dict(build.contexts(ROOT))
        self.assertEqual(len(data),3)
        for role,rows in data.items():
            if role=='observer':
                self.assertIn(b"'trg31-decision-b'",rows['observer.py'])
                compile(rows['observer.py'],'observer','exec')
                continue
            self.assertEqual(rows['SHA256SUMS'],build.sums({k:v for k,v in rows.items() if k not in ('Dockerfile','SHA256SUMS')}))
            self.assertEqual(rows['compile.sh'].count(b'second.py" '+role.encode()),1)
            input_files={}
            for name,b in rows.items():
                if not name.endswith('.go'):
                    continue
                short=name.split('/')[-1]
                if role=='control' and '/admission/' in name:
                    input_files['cmd/trg32/'+short]=b
                elif role=='control' and short=='trg31.go':
                    input_files['internal/controller/trg31.go']=b
                elif role=='agent':
                    input_files[short]=b
            changes=build.revise(role,input_files)
            for k,b in changes.items():
                for word in build.NAMES:
                    b=b.replace(word+b'-b',word)
                self.assertEqual(b,input_files[k])
            with self.assertRaises(ValueError):
                build.revise(role,{**input_files,**changes})


if __name__=='__main__':
    ROOT=Path(sys.argv.pop(1))
    unittest.main()
