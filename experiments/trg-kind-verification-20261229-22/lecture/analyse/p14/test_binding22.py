"""Tests de collision cible de laboratoire et identité CRI. Données synthétiques uniquement."""
import copy
import importlib
import io
import json
import sys
import unittest
from unittest.mock import patch


class BindingContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch.dict(sys.modules),patch.object(sys,'path',list(sys.path)):
            for name in tuple(sys.modules):
                if name=='src' or name.startswith('src.') or name=='diagnostic22':
                    del sys.modules[name]
            diag=importlib.import_module('diagnostic22')
            if diag.live.ROOT!=diag.NEW:
                raise RuntimeError('wrong version under test')
            cls.trial,cls.replay=diag.trial,diag.replay

    def setUp(self):
        self.meta=dict(target=self.trial.TARGET,namespace='trg-fixture',attempt='pilot-unit',
                       block=1,long=False,pilot=True,profile='grace0')
        self.file=io.StringIO()
        self.writer=self.trial.Trial(None,self.meta,self.file)
        self.item=dict(uid='12345678-9abc-4def-8012-3456789abcde',cid='1'*64,pod='fixture-pod',
                       image=self.trial.p.REF,image_id='',image_ref=self.trial.p.digest(self.trial.p.REF),
                       name='app',running=True)
        self.base=dict(boot='boot',host='worker',scope='trg-fixture',state='PRESENT',rc=0,error=None)
        self.cri=dict(self.base,probe='cri',items=[dict(self.item)])
        self.bind=dict(self.base,probe='bind',target=dict(self.item),
                       items=[dict(self.item,init_pid=101,init_ticks='9876')])

    def test_roundtrip(self):
        original=copy.deepcopy(self.bind)
        self.writer.emit(self.cri)
        self.writer.emit(self.bind)
        rows=list(map(json.loads,self.file.getvalue().splitlines()))
        self.assertEqual(self.bind,original)
        self.assertEqual(rows[1]['target'],'kind-wsl')
        self.assertEqual(rows[1]['binding_target'],self.item)
        self.replay.check_journal(rows,self.meta)

    def test_conflict_reserved_fields(self):
        for bad in (dict(self.cri,target='other'),dict(self.cri,attempt='other'),
                    dict(self.cri,pilot=1),dict(self.cri,block=True),
                    dict(self.cri,binding_target=self.item),dict(self.bind,binding_target=self.item)):
            with self.assertRaises(ValueError):
                self.writer.emit(bad)

    def test_target_or_identity_changed(self):
        original=[self.writer.emit(self.cri),self.writer.emit(self.bind)]
        for field in ('uid','cid','image_ref','name','pod','running','image_id','image'):
            altered=copy.deepcopy(original)
            altered[1]['binding_target'][field]='mismatch'
            with self.subTest(field=field),self.assertRaises(ValueError):
                self.replay.check_journal(altered,self.meta)
        for key in ('target','binding_target'):
            altered=copy.deepcopy(original)
            del altered[1][key]
            with self.assertRaises(ValueError):
                self.replay.check_journal(altered,self.meta)
        with self.assertRaisesRegex(ValueError,'metadata_drift'):
            self.replay.check_journal([original[0],dict(original[1],target=self.item)],self.meta)

    def test_correlated_tamper_still_needs_prior_cri(self):
        rows=[self.writer.emit(self.cri),self.writer.emit(self.bind)]
        for key,value in (('cid','2'*64),('uid','01010101-0101-4101-8101-010101010101')):
            altered=copy.deepcopy(rows)
            altered[1]['binding_target'][key]=value
            altered[1]['items'][0][key]=value
            with self.assertRaisesRegex(ValueError,'binding_target_without_cri'):
                self.replay.check_journal(altered,self.meta)
        for pair in ([rows[1]],rows[::-1],[rows[0],dict(rows[1],host='other')],
                     [rows[0],dict(rows[1],boot='other')]):
            with self.assertRaisesRegex(ValueError,'binding_target_without_cri'):
                self.replay.check_journal(pair,self.meta)

    def test_unknown_keeps_failure_evidence(self):
        failed=dict(self.bind,state='UNKNOWN',error='inactive_binding',items=[])
        saved=self.writer.emit(failed)
        self.assertEqual(saved['state'],'UNKNOWN')
        self.assertEqual(saved['target'],self.trial.TARGET)
        self.assertEqual(saved['binding_target'],self.item)
        with self.assertRaisesRegex(ValueError,'failed_bind'):
            self.trial.verify.identity({},[dict(uid='a',cid='1'),dict(uid='b',cid='2')],[saved],self.trial.DIGESTS)


if __name__=='__main__':
    unittest.main()
