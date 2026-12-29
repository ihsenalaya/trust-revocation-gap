"""Rejection and partial-result checks over the actual private reports only."""
import copy,json,sys,tempfile,unittest,hashlib
from pathlib import Path
from unittest.mock import patch
A=Path(__file__).resolve().parents[1]
W=A/'v2.1/trg-kind-20261228t1329z-3b4e2d1'
sys.path.insert(0,str(W/'tools'))
import filter_21 as f,preclose,controle_TRG_5862ed5 as old
class Guards(unittest.TestCase):
    def setUp(self):
        self.p=f.load(W/'protocol.yaml')
        self.p0=old.load_protocol(W/'plans/protocol-2.0.yaml')
        self.report=json.loads((A/'checks/2.1-kindnet/complete.json').read_text())
    def test_locked_partial_reports(self):
        for lane in ['kindnet','p2','all']:
            a=f.evaluate(self.p,self.report,lane)
            self.assertEqual(a,old.evaluate(self.p0,self.report,lane))
            self.assertFalse(a['couverture_voie_suffisante'])
    def test_original_filter_refuses_amended_protocol(self):
        with self.assertRaises(ValueError):old.load_protocol(W/'protocol.yaml')
    def test_amended_filter_denies_original_pin(self):
        with self.assertRaises(ValueError):f.load(W/'plans/protocol-2.0.yaml')
    def test_swap(self):
        for entries in ['p2','main','supplementary']:
            p=copy.deepcopy(self.p)
            p[entries][0],p[entries][1]=p[entries][1],p[entries][0]
            with self.assertRaises(ValueError):f.correspondence(self.p0,p)
    def test_mismatch_and_duplicates(self):
        for which in ['missing','controls_missing','qualifications_missing']:
            r=copy.deepcopy(self.report)
            r[which].append(r[which][0])
            with self.assertRaises(ValueError):f.evaluate(self.p,r,'all')
        with self.assertRaises(ValueError):json.loads('{"same":0,"same":1}',object_pairs_hook=old.unique_pairs)
    def test_false_success(self):
        for k,v in [('covered',420),('complete',True),('missing_count',0),('controls_executed',39),('pairs_incomplete',['unexpected'])]:
            with self.assertRaises(ValueError):f.evaluate(self.p,dict(self.report,**{k:v}),'kindnet')
    def test_unknown_unit(self):
        self.report['missing'][0]='p1-long-04'
        with self.assertRaises(ValueError):f.evaluate(self.p,self.report,'kindnet')
    def test_journal_drift(self):
        with tempfile.TemporaryDirectory(dir=A/'tmp')as d:
            path=Path(d)/'prior'
            path.write_text('{"journal":"old"}')
            with patch.object(preclose,'proof',return_value=path),patch.object(preclose,'journal',return_value='new'):
                with self.assertRaises(ValueError):preclose.require_fresh('p2')
    def test_empty_review_no_closure(self):
        self.assertEqual(preclose.journal(),'absent')
        with self.assertRaises((ValueError,FileNotFoundError)):preclose.require_fresh('kindnet')
        with self.assertRaises((ValueError,FileNotFoundError)):preclose.verify_kindnet_closed()
    def test_pins(self):
        p=copy.deepcopy(self.p)
        p['inputs'].pop('tools/trg')
        with self.assertRaises(ValueError):f.correspondence(self.p0,p)
        p=copy.deepcopy(self.p)
        p['previous_protocol_sha256']='0'*64
        with self.assertRaises(ValueError):f.correspondence(self.p0,p)
