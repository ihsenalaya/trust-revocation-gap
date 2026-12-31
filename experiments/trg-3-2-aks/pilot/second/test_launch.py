"""Non-executing source checks. No shell is called with an active command."""
from pathlib import Path
import subprocess
import sys
import re
import unittest
import shutil
import json
from cryptography.exceptions import InvalidSignature

sys.path.insert(0,str(Path(__file__).resolve().parent))
import launch as l
import replay as v
import withdraw as z
import test_second as test
from launch import r,m,seed,need,RUN,OLD,source,HERE


class TestField(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test.ROOT=ROOT
        test.TestProjection.setUpClass()
        cls.ref=ROOT/'trg32-pilot-c-08-run'
        cls.c,cls.i,_,_,_,_,_=seed.ancestor(cls.ref)
        cls.image=r.read(ROOT/'second32-images.json')
        cls.scripts=l.scripts(cls.ref)
        q=z.helper()
        cls.scripts.update(z.kept(q,cls.image['agent'],4))
        for k in ('close-snapshot.sh','close.sh','retire.sh'):
            cls.scripts[k]=z.native(k)
        for k in ('reserve.sh','scope.sh','restore.sh'):
            cls.scripts[k]=source(HERE/k)

    def test_ancestor(self):
        manifest=r.read(self.ref/'reassembled'/'transport.json')
        h=r.sha((self.ref/'reassembled'/'capture.tgz').read_bytes())
        self.assertEqual(h,manifest['capture_sha256'])
        check=seed.seed(self.ref,self.image,[h,manifest['capture_sha256']])
        body=json.loads(check['basis.json'])
        prior=json.loads(body['journal']['data']['record'])
        self.assertEqual(prior['State'],'REVOKED')
        self.assertEqual(json.loads(body['plan'])['run'],'trg32-pilot-c-08')
        self.assertGreater(prior['Generation'],197)
        for k in ('scope.sh','check.sh'):
            self.assertIn(('.Generation=='+str(prior['Generation'])).encode(),check[k])
            self.assertNotIn(b'.Generation==197',check[k])
        for k in ('check.sh','basis.json'):
            self.assertIn(r.sha(check[k]).encode(),check['scope.sh'])
        with self.assertRaises(ValueError):
            seed.seed(self.ref,self.image,[h,'0'*64])

    def test_renewal(self):
        cap=self.ref/'reassembled/capture'
        diag=v.continuation_code()
        events=[v.rec.unpack(v.rec.b64(v.rec.unpack(row)['payload'])) for row in (cap/'agent.jsonl').read_bytes().splitlines()]
        origin=r.read(cap/'plan.json')['start_ns']
        ref=r.read(self.ref/'replayed08.json')
        report=diag['correlate'](diag['read_traces'](events),events,list(v.q.old.read_commits(cap/'controller.jsonl')),
                  origin,origin+ref['timing']['T0_since_origin_ns'])
        self.assertEqual(report,ref['agent']['renewal2'])
        events[0]['seq']+=1
        with self.assertRaises(ValueError):
            diag['read_traces'](events)

    def test_plan(self):
        cap=self.ref/'reassembled/capture'
        plan=r.read(cap/'plan.json')
        ctx=dict(__name__='trg31_plan',__file__='plan.py')
        exec(compile(self.scripts['plan.py'],'plan.py','exec'),ctx)
        objects={role:r.read(cap/(role+'.json')) for role in ctx['NS_BY_ROLE']}
        for pod in objects.values():
            for vol in pod['spec']['volumes']:
                if vol['name']=='plan':
                    vol['configMap']['name']=m.PLAN
        spec={k:plan[k] for k in ctx['SPEC']}
        with self.assertRaises(ValueError):
            ctx['generate'](spec,objects,spec['start_ns']-100*v.rec.NS)
        objects['target']['metadata']['labels'][m.TAG]='target-b'
        _,cms=ctx['generate'](spec,objects,spec['start_ns']-100*v.rec.NS)
        self.assertTrue(all(x['metadata']['name']==m.PLAN for x in cms.values()))

    def test_isolation(self):
        s=self.scripts
        self.assertIn(b'pro get deployment target-b -o json',s['attach.sh'])
        self.assertNotIn(b'activate target\n',s['start.sh'])
        self.assertIn(b'assert_policy',s['start.sh'])
        self.assertIn(b'zero trg31-protected target-b',s['close.sh'])
        self.assertNotIn(b'zero trg31-protected target\n',s['close.sh'])
        self.assertIn(b'renewal2-independent',s['access.sh'])
        self.assertNotIn(b'pending-once-v1',s['access.sh'])
        self.assertIn(b'trg31-decision-b',s['drive.sh'])
        self.assertIn(b'trg31-probes-b',s['drive.sh'])
        self.assertIn(r.sha(s['plan.py']).encode(),s['drive.sh'])
        self.assertIn(b'dep=target-b',s['drive.sh'])
        self.assertIn(b'.metadata.name=="observer" then "observer"',s['start.sh'])
        self.assertIn(b'get cm "$cm-b"',s['capture.sh'])
        self.assertEqual(l.parts().RUN,RUN)

    def test_reader(self):
        x=v.adapted('0'*64,{})
        self.assertEqual(x.signed.RUN,x.expected_run)
        self.assertEqual(x.resource({},'decision')[-1],'trg31-decision-b')
        j=r.read(self.ref/'basis.json')['journal']
        v.q.r.verify(j,self.c,self.i)
        with self.assertRaises(InvalidSignature):
            v.signed.verify(j,self.c,self.i)
        self.assertNotEqual(v.signed.scope(self.c,self.i),v.q.r.scope(self.c,self.i))
        self.assertEqual(v.q.r.RUN,OLD)
        self.assertEqual(v.q.old.resource({},'decision')[-1],'trg31-decision')

    def test_projection(self):
        t=test.TestProjection
        old=t.old
        peers=t.peers
        inventory=test.idle(old,t.ids)
        fixtures=m.deepcopy(t.ids)
        for d in inventory['items']:
            fixtures[d['metadata']['name']]['spec_hash']=m.spec_hash(d['spec'])
        forward=m.patches(old,peers,fixtures,inventory)
        moved=test.idle(peers,t.ids)
        reverse=m.patches(peers,old,fixtures,moved,True)
        for d in inventory['items']:
            n=d['metadata']['name']
            new=l.projected(d['spec'],forward[n]['patch'])
            self.assertEqual(new,dict(peers[n]['spec'],replicas=0))
            self.assertEqual(l.projected(new,reverse[n]['patch']),d['spec'])

    @unittest.skipUnless(shutil.which('bash') and shutil.which('jq'),'run in Linux')
    def test_syntax(self):
        counts=0
        for k,b in self.scripts.items():
            if not k.endswith('.sh'):
                continue
            subprocess.run(['bash','-n'],input=b,check=True)
            if shutil.which('shellcheck'):
                subprocess.run(['shellcheck','--severity=error','-s','bash','-'],input=b,check=True)
            for match in re.finditer(r"\bjq\s+[-\w \t\"$/.]+?'([^']+)'",b.decode()):
                code=match.group(1)
                if code.startswith('{.metadata.'):
                    continue
                params=[]
                for name in sorted(set(re.findall(r'\$([A-Za-z_]\w*)',code))):
                    params+=['--arg',name,'']
                check=subprocess.run(['jq','-n',*params,'empty | ('+code+')'],capture_output=True)
                self.assertEqual(check.returncode,0,k+' '+check.stderr.decode())
                counts+=1
        self.assertGreater(counts,60)


if __name__=='__main__':
    ROOT=Path(sys.argv.pop(1))
    unittest.main()
