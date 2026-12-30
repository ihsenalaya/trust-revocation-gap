"""Offline checks. No AKS access and no acquisition."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess as sp
import sys
import unittest
import jsonschema
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

BASE=Path(__file__).resolve().parent
sys.path.insert(0,str(BASE))
from render import LAB,SYS,NS,REL,ROLE,POL,chart,limit,net
from check_scope import verify


def key():
    k=ec.generate_private_key(ec.SECP256R1())
    return k.public_key().public_bytes(serialization.Encoding.PEM,
                                       serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def cmd(action,params):
    return json.loads(sp.check_output(['node',str(BASE/'policy.cjs'),action],
                      input=json.dumps(params).encode(),stderr=sp.PIPE))


def disabled_autogen_schema(version):
    # Kubernetes strict decoding rejects unknown fields omitted by Draft4's
    # default additionalProperties=true. Only close this CRD subtree.
    schema=copy.deepcopy(version['schema']['openAPIV3Schema']['properties']['spec']['properties']['autogen'])
    pod=schema['properties']['podControllers']
    for obj,field in ((schema,'podControllers'),(pod,'controllers')):
        obj['additionalProperties']=False
        obj['required']=[field]
    # v1.20.0 ivpol/autogen: nil keeps AllConfigs. An explicitly empty list
    # selects no controllers. Enforce that lab choice as well as schema validity.
    pod['properties']['controllers']['maxItems']=0
    return jsonschema.Draft4Validator(schema)


class Distribution(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.parts=limit(chart('1.35.10'),net(['10.0.0.1'],['10.1.1.2'],['10.2.2.2']))
        cls.c=dict(registry='trg31test.azurecr.io',generation=1,run='unit-test',publicKey=key())
        cls.initial=cmd('initial',cls.c)

    def test_scoped_rights(self):
        roles=[r for r in self.parts['setup'] if r['kind']=='ClusterRole']
        self.assertEqual(len(roles),1)
        self.assertEqual(roles[0]['metadata']['name'],ROLE)
        self.assertNotIn('aggregationRule',roles[0])
        for r in roles[0]['rules']:
            self.assertFalse(set(r['verbs'])&{'delete','deletecollection','*'})
            self.assertFalse(set(r['resources'])&{'secrets','configmaps','pods','*'})
            if set(r['verbs'])&{'update','patch'}:self.assertTrue(r['resourceNames'])
        self.assertTrue(all(x['metadata'].get('namespace',SYS) in (SYS,LAB) for x in self.parts['setup']))

    def test_preseed(self):
        from render import preseed,GROUP
        p=copy.deepcopy(self.parts)
        preseed(p)
        hooks=[o for o in p["setup"] if o["kind"].endswith("WebhookConfiguration")]
        self.assertEqual(len(hooks),5)
        self.assertTrue(all(o["webhooks"]==[] for o in hooks))
        cluster,=(o for o in p["setup"] if o["kind"]=="ClusterRole")
        rights=[r for r in cluster["rules"] if r["apiGroups"]==[GROUP]]
        self.assertFalse(any("create" in r["verbs"] for r in rights))
        self.assertEqual({name for r in rights for name in r.get("resourceNames",[])},
                         {o["metadata"]["name"] for o in hooks})

    def test_receipt(self):
        from receipt import classify
        def result(s,profile='unsigned'):
            return classify(s,1,self.c['run'],'blue',profile)['status']
        marker=b'admission webhook validate.ivpol.kyverno.svc denied trg31-authorize '
        self.assertEqual(result(marker+b'no matching signatures'),'PASS')
        self.assertEqual(result(marker+b'trg-k-revoked-blue','withdrawn'),'PASS')
        self.assertEqual(result(marker+b'trg-k-binding'),'INCONCLUSIVE')
        self.assertEqual(result(marker+b'no matching signatures x509: error'),'INCONCLUSIVE')
        self.assertEqual(result(marker+b'trg-k-revoked-blue','authorized'),'FAIL')
        raw=json.dumps(cmd('dry',dict(self.c,role='green'))).encode()
        self.assertEqual(classify(raw,0,self.c['run'],'green','unsigned')['status'],'FAIL')

    def test_pins(self):
        pod=self.parts['controller'][0]['spec']['template']['spec']
        self.assertNotIn('imagePullSecrets',pod)
        pins=json.loads((BASE/'images.json').read_bytes())
        for ctr in pod['initContainers']+pod['containers']:
            self.assertIn(ctr['image'],['reg.kyverno.io/kyverno/'+k+'@'+v['amd64'] for k,v in pins.items()])

    def test_network(self):
        for addr in ('0.0.0.0/0','169.254.169.254','168.63.129.16','10.0.0.0/8'):
            with self.assertRaises(ValueError):
                net(['10.1.1.2'],[addr],['10.2.2.2'])
        with self.assertRaises(ValueError):
            net(['10.1.1.2'],['10.1.1.3'],['0.0.0.0/0'])

    def test_schema(self):
        crd,=(c for c in self.parts['crds'] if c['metadata']['name']=='imagevalidatingpolicies.policies.kyverno.io')
        v,=(x for x in crd['spec']['versions'] if x['name']=='v1' and x['served'])
        spec=self.initial['spec']
        jsonschema.Draft4Validator(v['schema']['openAPIV3Schema']).validate(self.initial)
        disabled_autogen_schema(v).validate(spec['autogen'])
        self.assertEqual(spec['autogen'],{'podControllers':{'controllers':[]}})
        self.assertEqual(spec['credentials']['secrets'],['trg31-kyverno-read'])
        self.assertEqual(spec['failurePolicy'],'Fail')
        self.assertEqual(spec['matchConstraints']['namespaceSelector'],{'matchLabels':{NS:LAB}})
        self.assertEqual(spec['credentials']['providers'],['default'])
        self.assertTrue(spec['attestors'][0]['cosign']['ctlog']['insecureIgnoreTlog'])
        self.assertTrue(spec['validationConfigurations']['required'])

    def test_reject_ambiguous_autogen(self):
        crd,=(c for c in self.parts['crds'] if c['metadata']['name']=='imagevalidatingpolicies.policies.kyverno.io')
        v,=(x for x in crd['spec']['versions'] if x['name']=='v1' and x['served'])
        validator=disabled_autogen_schema(v)
        for obj in ({}, {'podControllers':{}}, {'podControllers':{'enabled':False}},
                    {'podControllers':{'controllers':[],'enabled':False}},
                    {'podControllers':{'controllers':[],'typo':False}},
                    {'podControllers':{'controllers':[]},'typo':False},
                    {'podControllers':{'controllers':None}},
                    {'podControllers':{'controllers':['Deployment']}}):
            with self.subTest(autogen=obj), self.assertRaises(jsonschema.ValidationError):
                validator.validate(obj)

    def test_decision(self):
        images=cmd('images',self.c)
        live=copy.deepcopy(self.initial)
        uid='11111111-2222-4333-a444-555555555555'
        live['metadata'].update(uid=uid,resourceVersion='opaque.1')
        d=dict(self.c,live=live,uid=uid,revoke=images['blue'],nextGeneration=2)
        patch=cmd('revoke',d)
        self.assertEqual(patch[0],dict(op='test',path='/metadata/uid',value=uid))
        self.assertEqual(patch[1]['value'],'opaque.1')
        self.assertEqual(patch[-1]['value']['autogen'],{'podControllers':{'controllers':[]}})
        self.assertEqual(patch[-1]['value']['validations'][1:],live['spec']['validations'])
        self.assertNotIn(images['green'],patch[-1]['value']['validations'][0]['expression'])
        for delta in [dict(nextGeneration=1),dict(uid='foreign'),dict(revoke=images['green']),
                      dict(publicKey=key()),dict(run='different')]:
            with self.assertRaises(sp.CalledProcessError):cmd('revoke',dict(d,**delta))
        live['spec']['failurePolicy']='Ignore'
        with self.assertRaises(sp.CalledProcessError):cmd('revoke',d)

    def test_dry(self):
        images=cmd('images',self.c)
        for k in ('blue','green','backend','proxy'):
            o=cmd('dry',dict(self.c,role=k))
            self.assertEqual(o['spec']['containers'][0]['image'],images[k])
            self.assertEqual(o['metadata']['namespace'],LAB)
            self.assertFalse(o['spec']['automountServiceAccountToken'])
            self.assertNotIn('imagePullSecrets',o['spec'])

    def test_webhooks(self):
        svc={'service':dict(namespace=SYS,name=REL+'-svc',path='/ivpol/validate'),'caBundle':'fixture'}
        h=dict(clientConfig=svc,sideEffects='NoneOnDryRun',failurePolicy='Fail',
            namespaceSelector={'matchExpressions':[{'key':NS,'operator':'In','values':[LAB]}]},
            rules=[dict(apiGroups=[''],apiVersions=['v1'],operations=['CREATE','UPDATE'],
                        resources=['pods','pods/ephemeralcontainers'])])
        def wh(name,w):
            return dict(kind='ValidatingWebhookConfiguration',metadata={'name':'kyverno-'+name+'-validating-webhook-cfg'},
                        webhooks=[w])
        a=wh('policy',dict(h,rules=[dict(apiGroups=['policies.kyverno.io'],operations=['CREATE'],resources=['imagevalidatingpolicies'])]))
        self.assertEqual(verify(dict(items=[a,wh('resource',h)]))['scope'],LAB)
        for change in (dict(namespaceSelector={}),dict(failurePolicy='Ignore'),dict(rules=[]),dict(objectSelector={'hidden':True})):
            with self.assertRaises(ValueError):verify(dict(items=[a,wh('resource',dict(h,**change))]))


if __name__=='__main__':unittest.main()
