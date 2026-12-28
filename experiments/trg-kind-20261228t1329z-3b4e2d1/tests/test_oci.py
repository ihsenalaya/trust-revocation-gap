"""Contrôles OCI sans Docker, sans appel de registre et sans création de fichier."""
from pathlib import Path
import copy
import importlib.util
import io
import json
import tarfile
import unittest
from unittest.mock import patch


ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('offline_loader',ROOT/'continuation/tools/images.py')
loader=importlib.util.module_from_spec(spec)
spec.loader.exec_module(loader)
oci=loader.oci
INVENTORY=ROOT/'baseline/inventory'
REFS=json.loads((INVENTORY/'images.json').read_bytes())


class Fake:
    ROOT=loader.BASE
    C=ROOT.parent.name
    LANE='kindnet'
    NAME=loader.TARGETS[LANE]
    NODE_SHA='sha256:'+'1'*64
    def __init__(self):
        self.ids={self.NAME+'-'+node:str(i+1)*64 for i,node in enumerate(('worker','worker2','control-plane'))}
        self.ids['system_uid']='fixture'
        self.imported=[]
    def identity(self):
        return dict(self.ids)
    def check_space(self):
        pass
    def cmd(self,cmd,data=None,timeout=None):
        assert tuple(cmd[:3])==oci.DOCKER
        if cmd[3]=='inspect':
            n=next(n for n,v in self.ids.items() if v==cmd[4])
            return json.dumps([dict(Name='/'+n,Id=cmd[4],Image=self.NODE_SHA,State=dict(Running=True),
                Config=dict(Labels={'io.x-k8s.kind.cluster':self.NAME,'io.x-k8s.kind.role':'worker'}))]).encode()
        assert cmd[3]=='exec'
        docker_id=cmd[5] if cmd[4]=='-i' else cmd[4]
        assert docker_id in ['1'*64,'2'*64]
        if 'import' in cmd:
            assert '--local' in cmd and '--digests' in cmd and data in (b'base',b'archive')
            self.imported.append((docker_id,data))
            return b''
        bindings,names=loader.required(REFS,'both')
        if 'crictl' in cmd:
            return json.dumps(dict(images=[dict(id=v,repoDigests=[k]) for k,v in bindings.items()])).encode()
        assert cmd[-1]=='ls'
        return '\n'.join(f'{name} media {dg}' for name,dg in names.items()
            if (docker_id,b'archive' if name.startswith(oci.REPO) else b'base') in self.imported).encode()


class OCI(unittest.TestCase):
    def test_baseline_receipts(self):
        self.assertEqual(oci.sha((INVENTORY/'busybox-index.json').read_bytes()),oci.PIN)
        receipt=oci.prior(INVENTORY,REFS)
        self.assertEqual([x['matched'] for x in receipt['workers'].values()],[80,80])
        self.assertFalse(receipt['current_cluster_checked'])
        changed=copy.deepcopy(REFS)
        changed[next(iter(changed))][1]=oci.CONFIG
        with self.assertRaises(ValueError):
            oci.prior(INVENTORY,changed)

    def test_archive_rejected_before_local_inspection(self):
        with patch.object(oci,'local',side_effect=AssertionError('unexpected command')):
            with self.assertRaises(ValueError):
                oci.verify(INVENTORY/'images.json')

    def test_unsafe_duplicate_or_incorrect_blob(self):
        for names in (['../a'],['index.json','index.json'],[oci.key(oci.PIN)]):
            data=io.BytesIO()
            with tarfile.open(fileobj=data,mode='w') as archive:
                for name in names:
                    t=tarfile.TarInfo(name)
                    t.size=1
                    archive.addfile(t,io.BytesIO(b'x'))
            with self.assertRaises(ValueError):
                oci.unpack(data.getvalue())

    def test_declared_size_and_digest(self):
        content=b'test'
        dg=oci.sha(content)
        d=dict(digest=dg,mediaType=oci.MEDIA+'manifest.v1+json',size=len(content))
        self.assertEqual(oci.descriptor({oci.key(dg):content},d,'manifest.v1+json'),content)
        for data in (b'FAIL',b'badlength'):
            with self.assertRaises(ValueError):
                oci.descriptor({oci.key(dg):data},d,'manifest.v1+json')

    def test_worker_id_or_lane_mismatch(self):
        lab=Fake()
        with self.assertRaises(ValueError):
            loader.node(lab,lab.identity(),lab.NAME+'-control-plane')
        wrong=lab.identity()
        wrong[lab.NAME+'-worker']='bad'
        with self.assertRaises(ValueError):
            loader.validate_target(lab,wrong)
        lab.LANE='p2'
        with self.assertRaises(ValueError):
            loader.validate_target(lab,lab.identity())

    def test_image_group_and_conflict(self):
        self.assertEqual(len(loader.required(REFS,'busybox')[0]),1)
        self.assertEqual(len(loader.required(REFS,'variants')[0]),80)
        busy,names=loader.required(REFS,'busybox')
        with self.assertRaises(ValueError):
            loader.entries((loader.BUSY+' media '+oci.MANIFEST).encode(),names)
        for state in (dict(images=[]),dict(images=[dict(repoDigests=[loader.BUSY],id=oci.PIN)])):
            with self.assertRaises(ValueError):
                loader.mapping(state,busy)

    def test_no_write_without_install(self):
        verified=(({},{'archive':oci.ARCHIVE,'mapping':REFS},{}),(b'base',b'archive'))
        lab=Fake()
        with self.assertRaisesRegex(ValueError,'read-only'):
            loader.deploy(lab,verified)
        self.assertFalse(lab.imported)

    def test_simulate_install_verify_and_resume(self):
        verified=(({},{'archive':oci.ARCHIVE,'mapping':REFS},{}),(b'base',b'archive'))
        lab=Fake()
        with patch.object(oci,'write') as write,patch.object(Path,'exists',return_value=False):
            receipt=loader.deploy(lab,verified,install=True)
            self.assertEqual(len(lab.imported),4)
            self.assertTrue(all(v['cri_bindings']==81 for v in receipt['workers'].values()))
            self.assertEqual(loader.deploy(lab,verified),receipt)
            self.assertEqual(loader.deploy(lab,verified,install=True),receipt)
            self.assertEqual(len(lab.imported),4)
            self.assertEqual(write.call_count,2)


if __name__=='__main__':
    unittest.main()
