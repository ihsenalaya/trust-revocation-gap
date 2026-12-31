"""Offline contracts only. Synthetic inputs, no live control plane and no credentials."""
import base64,copy,json,sys,unittest
from pathlib import Path
from unittest.mock import Mock,patch
sys.path.insert(0,str(Path(__file__).resolve().parent))
import action as a
import aliases
import test_paths

def b64(x):
    return base64.b64encode(x).decode()

def fixture(mode='prepare',second=1):
    f=dict(schema='trg31-bg-advisory/v1',advisory='CVE-2025-1974',component='ingress-nginx/controller',
           affected='v1.12.0',fixed='v1.12.1',mode=mode,scope=dict(drainAllowed=True),
           issuedAt=f'2025-01-01T00:00:{second:02d}.123456789Z',
           expiresAt=f'2025-01-01T00:00:{second+12:02d}.123456789Z')
    f['generation']=a.utc(f['issuedAt'])//1000
    return dict(payload=b64(a.dump(f)),signature=b64(bytes(64)))

class Contracts(unittest.TestCase):
    def test_native_channel(self):
        for i,k in enumerate(('revoke','switch','retire'),1):
            script=a.native()('lab',i)
            self.assertEqual(a.load(script[-1]),dict(action=k,run='lab',seq=i))
            self.assertIn('/routing/acks',script[-2])
        with self.assertRaises(ValueError):a.native()('../wrong',2)
    def test_no_implicit_authority(self):
        with patch.object(a.subprocess,'run') as command:
            with self.assertRaises(FileNotFoundError): a.Action(Path('no-operator-permission'),'', 'scope')
            command.assert_not_called()
    def test_signature_required(self):
        from cryptography.exceptions import InvalidSignature
        with self.assertRaises(InvalidSignature):
            a.rule(fixture(),a.Ed25519PublicKey.from_public_bytes(bytes(range(32))),{'drainAllowed':True})
    def test_post_signature_bounds(self):
        key=Mock()
        now=a.utc('2025-01-01T00:00:04Z')
        s=dict(drainAllowed=True)
        a.advance(key,s,'prepare',now,fixture())
        a.advance(key,s,'drain',now,fixture('drain',2),fixture())
        a.advance(key,s,'full',now,fixture('full',3),fixture('drain',2))
        self.assertEqual(key.verify.call_count,5)
        for t,cmd,prior in [(now,fixture('full'),None),(now,fixture('prepare',2),fixture('full')),
                 (now,fixture(),fixture()),(now,fixture('drain',5),fixture()),
                 (a.utc('2025-01-01T00:00:13.123456789Z'),fixture(),None)]:
            mode=a.load(a.decode(cmd['payload']))['mode']
            with self.assertRaises(ValueError):a.advance(key,s,mode,t,cmd,prior)
        with self.assertRaises(ValueError):a.advance(key,dict(drainAllowed=False),'prepare',now,fixture())
    def test_validation(self):
        hooks=[dict(name='ingresses.bg.trg31.io',failurePolicy='Fail',
                    namespaceSelector={'matchLabels':{'kubernetes.io/metadata.name':a.NS}},
                    clientConfig=dict(caBundle=b64(b'blue'),service=dict(name='blue-validation',
                    namespace=a.NS,port=443,path='/networking/v1/ingresses')))]
        for next_stage in ('suspend','green'):
            hook,=a.switched(hooks,next_stage,b64(b'green'))
            self.assertEqual(hook['clientConfig']['service']['name'],next_stage+'-validation')
            self.assertEqual(hook['failurePolicy'],'Fail')
        with self.assertRaises(ValueError):a.switched(hooks,'green',b64(b'blue'))
        hooks[0]['failurePolicy']='Ignore'
        with self.assertRaises(ValueError):a.switched(hooks,'suspend',b64(b'green'))
    def test_patch_uid_and_resource_version(self):
        o=object.__new__(a.Action)
        d=dict(kind='Deployment',metadata=dict(uid='one',resourceVersion='opaque',name='blue',namespace=a.NS))
        o.call=Mock(return_value=d)
        o.patch(d,'/spec/replicas',1,0)
        args=o.call.call_args[0]
        changes=a.load(args[args.index('-p')+1])
        self.assertEqual([(c['op'],c['value']) for c in changes],[('test','one'),('test','opaque'),('test',1),('replace',0)])
    def test_six_aliases_and_witness_only(self):
        cfg,d=test_paths.fixture()
        review=aliases.project(cfg.run,d)
        self.assertFalse(review['historical_approved'])
        self.assertEqual(len(review['hostAliases']),6)
        self.assertEqual(len(review['load']),2)
        for policy in review['witness_candidates']:
            spec=policy['spec']
            rule,=spec['ingress']+spec['egress']
            self.assertEqual(rule['ports'],[dict(port=8080,protocol='TCP')])
        for operation in ('address','selector','port','public'):
            bad=copy.deepcopy(d)
            item=bad['services'][0]['spec']
            if operation=='address':item['clusterIP']=bad['services'][1]['spec']['clusterIP']
            if operation=='selector':item['selector'][a.RUN]='another'
            if operation=='port':item['ports'][0]['targetPort']=8081
            if operation=='public':item['type']='LoadBalancer'
            with self.assertRaises(ValueError):aliases.project(cfg.run,bad)

if __name__=='__main__':unittest.main()
