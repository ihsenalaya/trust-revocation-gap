"""Negative controls use an in-memory copy, never overwritten AKS measurements."""
from pathlib import Path
import copy
import sys
import unittest

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import replay


class AttachmentCheck(unittest.TestCase):
    def setUp(self):
        self.proof=replay.read(HERE/'proof/trg32-rx-a000a.json.gz')
        self.links=self.proof['links']
        self.baseline,self.during,self.after=self.links['observer']
        replay.attachments(self.proof)

    def rejected(self):
        with self.assertRaises((ValueError, KeyError)):
            replay.attachments(self.proof)

    def test_one_missing_final_observation(self):
        self.after['empty_after']=2
        self.rejected()

    def test_mismatch_live_instance(self):
        self.after['child']+=1
        self.rejected()

    def test_unrelated_program(self):
        self.during['hooks'][0]['program']+=22
        self.rejected()

    def test_lingering_egress(self):
        self.after['hooks'][1]['program']=self.during['hooks'][1]['program']
        self.rejected()

    def test_mismatched_closed_link(self):
        self.links['close'][0]['link']=self.links['close'][1]['link']
        self.rejected()

    def test_extra_active_attachment(self):
        self.during['hooks'].append(copy.deepcopy(self.during['hooks'][1]))
        self.rejected()

    def test_a_posteriori_baseline(self):
        self.baseline['hi']=self.during['hi']
        self.rejected()

    def test_changed_run(self):
        self.after['run']='not-the-same'
        self.rejected()

    def test_unordered_final_observation(self):
        self.after['lo']=self.links['close'][1]['ns']-1
        self.rejected()

if __name__=='__main__':
    unittest.main()
