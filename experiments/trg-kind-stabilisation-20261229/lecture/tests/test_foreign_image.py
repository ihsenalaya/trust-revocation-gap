"""Tests isolés des contrôles d'image de nœud. Aucune commande réelle."""
from contextlib import ExitStack
from hashlib import sha256
import importlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, mock_open, patch


sys.dont_write_bytecode = True
A = Path(__file__).resolve().parents[1]
REFERENCE = A.parent / 'trg-kind-20261228t1329z-3b4e2d1'
PIN = 'sha256:4613778f3cfcd10e615029370f5786704559103cf27bef934597ba562b269661'
FOREIGN = 'sha256:' + '3'*64


def load(file, name):
    spec = importlib.util.spec_from_file_location(name, file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def frozen_modules():
    base = REFERENCE / 'continuation'
    with patch.dict(sys.modules), patch.object(sys, 'path', [str(base), *sys.path]), \
         patch.dict('os.environ', {'TRG_LANE':'kindnet'}):
        for name in tuple(sys.modules):
            if name == 'src' or name.startswith('src.'):
                del sys.modules[name]
        lab = importlib.import_module('src.lab')
        create = load(base/'tools/create.py', 'trg_fixture_create')
        images = load(base/'tools/images.py', 'trg_fixture_images')
        if lab.ROOT != base or create.lab is not lab or images.BASE != base:
            raise RuntimeError('invalid fixture source')
        return lab, create, images


class Accepted(Exception):
    """Sortie avant toute opération ultérieure à la vérification des trois nœuds."""


class Refusal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab,cls.create,cls.images = frozen_modules()

    def setUp(self):
        # Une tentative involontaire d'exécution ou d'accès réseau échoue.
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        for target in ('subprocess.run','subprocess.check_output','subprocess.Popen',
                       'socket.create_connection','urllib.request.urlopen'):
            self.stack.enter_context(patch(target, side_effect=AssertionError('unexpected external operation')))
        self.assertEqual(self.lab.NODE_SHA, PIN)
        self.assertEqual(self.create.NODE_SHA, PIN)
        self.assertEqual(self.create.node, 'kindest/node:v1.35.0')
        self.names = [self.lab.NAME+'-'+node for node in ('control-plane','worker','worker2')]
        self.identity = {node: str(i+1)*64 for i,node in enumerate(self.names)}
        self.identity['system_uid']='fixture'
        self.worker = self.names[-1]
        self.endpoint = 'https://127.0.0.1:1'
        self.config = json.dumps({'clusters':[{'cluster':{'server':self.endpoint}}],
                                  'current-context': self.lab.CTX}).encode()

    def inspect(self, name, changed):
        return json.dumps([dict(
            Id=self.identity[name], Name='/'+name, State=dict(Running=True),
            Image=FOREIGN if name==changed else PIN,
            Config=dict(Labels={'io.x-k8s.kind.cluster':self.lab.NAME,
                'io.x-k8s.kind.role':'control-plane' if name==self.names[0] else 'worker'}))]).encode()

    def capacity(self,digest):
        def read(*cmd):
            if cmd[:3]==('docker','image','inspect'):
                self.assertEqual(cmd[3], 'kindest/node:v1.35.0')
                return json.dumps(['kindest/node@'+digest])
            if cmd[0]=='kubectl':
                return json.dumps(dict(clientVersion=dict(gitVersion='v1.36.1')))
            if cmd[:2]==('docker','info'):
                return '12'
            if cmd[:2]==('docker','context'):
                return 'unix:mock'
            return ''
        with patch.object(self.create,'read',side_effect=read):
            return self.create.capacity()['checks']['node_digest']

    def creation(self,changed=None):
        def read(*cmd):
            if cmd[:3]==('kind','get','nodes'):
                return ' '.join(self.names)
            self.assertEqual(cmd[:2], ('docker','inspect'))
            return self.inspect(cmd[2],changed)
        cfg=Mock()
        cfg.read_bytes.return_value=b'fixture'
        with patch.object(self.create,'capacity',return_value={'blockers':[]}), \
             patch.object(self.create,'read',side_effect=read), \
             patch.object(self.create,'KCFG',cfg), \
             patch.object(self.create,'newfile') as write, \
             patch.object(self.lab,'verify_inputs'), \
             patch.object(self.lab,'k',return_value=self.config), \
             patch.object(self.lab,'get',return_value={'metadata':{'uid':'fixture'}}), \
             patch.object(self.lab,'stop'), \
             patch.object(self.lab,'identity',side_effect=Accepted), \
             patch.object(self.create.sp,'Popen',return_value=Mock(poll=lambda:0,returncode=0)), \
             patch.object(Path,'open',mock_open()):
            try:
                self.create.create()
            finally:
                if changed:
                    write.assert_not_called()

    def guard_identity(self,changed=None):
        def command(cmd):
            self.assertEqual(cmd[:2], ['docker','inspect'])
            if cmd[2]=='--format':
                return self.identity[cmd[-1]].encode()
            name=next(n for n,v in self.identity.items() if v==cmd[-1])
            return self.inspect(name,changed)
        cfg=Mock()
        cfg.resolve.return_value=cfg
        cfg.is_file.return_value=True
        cfg.read_bytes.return_value=b'fixture'
        ids=Mock()
        ids.read_text.return_value=json.dumps(self.identity)
        pin=Mock()
        pin.read_text.return_value=json.dumps(dict(
            campaign=self.lab.C,lane=self.lab.LANE,config=sha256(b'fixture').hexdigest(),
            server=sha256(self.endpoint.encode()).hexdigest()))
        version=json.dumps(dict(clientVersion=dict(gitVersion='v1.36.1'),
                                serverVersion=dict(gitVersion='v1.35.0'))).encode()
        with patch.object(self.lab,'cmd',side_effect=command), \
             patch.object(self.lab,'k',side_effect=[self.config,version]), \
             patch.object(self.lab,'KCFG',cfg),patch.object(self.lab,'ID_FILE',ids), \
             patch.object(self.lab,'PIN',pin), \
             patch.object(self.lab,'get',return_value={'metadata':{'uid':'fixture'}}):
            return self.lab.identity()

    def preload(self,changed=None):
        with patch.object(self.lab,'cmd',return_value=self.inspect(self.worker,changed)) as read:
            try:
                return self.images.node(self.lab,self.identity,self.worker)
            finally:
                read.assert_called_once_with([*self.images.oci.DOCKER,'inspect',self.identity[self.worker]])

    def test_capacity_exact(self):
        self.assertTrue(self.capacity(PIN))

    def test_capacity_foreign(self):
        self.assertFalse(self.capacity(FOREIGN))

    def test_created_nodes_exact(self):
        with self.assertRaises(Accepted):
            self.creation()

    def test_created_nodes_foreign(self):
        for name in self.names:
            with self.subTest(role=name),self.assertRaisesRegex(RuntimeError,'^node pin$'):
                self.creation(name)

    def test_identity_exact(self):
        self.assertEqual(self.guard_identity(),self.identity)

    def test_identity_foreign(self):
        for name in self.names:
            with self.subTest(role=name),self.assertRaisesRegex(RuntimeError,'^container labels/image$'):
                self.guard_identity(name)

    def test_preload_exact(self):
        self.assertEqual(self.preload(),self.identity[self.worker])

    def test_preload_foreign(self):
        with self.assertRaisesRegex(ValueError,'^untrusted Docker node$'):
            self.preload(self.worker)


if __name__=='__main__':
    unittest.main()
