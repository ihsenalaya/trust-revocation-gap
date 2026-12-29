"""Objets factices complétés sur le rendu adjacent, sans API Kubernetes."""
import base64
import contextlib
import io
import runpy
import sys
import tempfile
import time
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import plan
from evidence import NS,parse,text_bytes

def fixtures(mode='C'):
    names=['native','observer','source','controller','webhook','probe','agent','gate']
    images={k:'fixture/'+k+'@sha256:'+str(i+1)*64 for i,k in enumerate(names)}
    config=dict(images=images,signer_public=base64.b64encode(bytes(32)),webhook_ca=base64.b64encode(b'-----BEGIN CERTIFICATE-----'))
    mod=runpy.run_path(str(Path(__file__).resolve().parents[1]/'deploy/render.py'))
    groups=mod['render'](config,mode,'quarantine','node-a','node-b')
    objects={}
    for items in groups.values():
        for d in items:
            role=d['metadata']['name']
            if d['kind']!='Deployment'or role not in plan.NS_BY_ROLE:continue
            i=len(objects)+1
            q=d['spec']['template']
            q.update(kind='Pod',apiVersion='v1')
            replica=role+'-rs'
            q['metadata'].update(uid=role+'-uid',namespace=d['metadata']['namespace'],resourceVersion='1',
                name=replica+'-pod',ownerReferences=[dict(name=replica,kind='ReplicaSet',apiVersion='apps/v1',controller=True,uid=replica+'-uid')])
            q['spec']['nodeName']=q['spec']['nodeSelector'].get('kubernetes.io/hostname','node-a')
            c=q['spec']['containers'][0]
            q['status']=dict(phase='Running',podIP='10.244.0.'+str(i+1),
                containerStatuses=[dict(name=c['name'],ready=True,restartCount=0,state=dict(running={}),imageID=c['image'],
                                        containerID='containerd://'+str(i)*64)])
            objects[role]=q
    return dict(backend=mode,run='test',generation=1,assessment_uid='assessment',workload_uid='workload',
                image=images['probe'],duration_s=20,start_ns=time.time_ns()+90*NS),objects

class TestPlan(unittest.TestCase):
    def test_unmodified_templates(self):
        for backend in ('A','B','C'):
            spec,objs=fixtures(backend)
            with tempfile.TemporaryDirectory()as d:
                src=Path(d)
                for k,v in dict(objs,spec=spec).items():(src/(k+'.json')).write_bytes(text_bytes(v))
                out=src/'new'
                with contextlib.redirect_stdout(io.StringIO()):
                    plan.main(src,out)
                raw=(out/'plan.json').read_text()
                self.assertEqual(len(parse(raw)['peers']),3)
                for ns in set(plan.NS_BY_ROLE.values()):
                    cm=parse((out/(ns+'.json')).read_bytes())
                    self.assertEqual(cm['data']['plan.json'],raw)
                    self.assertEqual(cm['metadata']['namespace'],ns)
                with self.assertRaises(FileExistsError):plan.main(src,out)
    def test_untrusted_uid(self):
        s,o=fixtures()
        o['target']['metadata']['uid']=o['client']['metadata']['uid']
        self.assertRaises(ValueError,plan.generate,s,o,time.time_ns())
    def test_token(self):
        s,o=fixtures()
        o['target']['spec']['automountServiceAccountToken']=True
        self.assertRaises(ValueError,plan.generate,s,o,time.time_ns())
    def test_mount(self):
        s,o=fixtures()
        o['client']['spec']['containers'][0]['volumeMounts'][0]['subPath']='plan.json'
        self.assertRaises(ValueError,plan.generate,s,o,time.time_ns())
    def test_command(self):
        s,o=fixtures()
        o['witness']['spec']['containers'][0]['args']=['wrong']
        self.assertRaises(ValueError,plan.generate,s,o,time.time_ns())

if __name__=='__main__':unittest.main()

