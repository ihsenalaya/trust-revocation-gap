"""Synthetic negative controls only. Does not read or write any AKS results."""
from pathlib import Path
import argparse
import sys
import unittest

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import audit32
import context
import mount32


class Scope(unittest.TestCase):
    def test_wave_link(self):
        for rank,(unit,pin,previous) in mount32.PINS.items():
            self.assertEqual(a.tag(rank,1),f"d32p3/r{rank:02d}/")
            self.assertEqual(a.tag(rank,2),f"d32p3/r{rank:02d}/a02/")
            receipt=dict(rank=rank,id=unit,previous_sha256=pin)
            op=dict(pins=dict(modules=dict(a.PC_MODULES)))
            a._scope(receipt,op)
            self.assertEqual(receipt["additional_primary_units"],0)
            self.assertEqual(receipt["previous_applied"],previous)
            self.assertFalse(receipt["linux_exit_proven"])
            with self.assertRaises(a.Reject):
                a._scope(dict(receipt,previous_sha256="0"*64),op)
            op["pins"]["modules"]["lease.py"]="0"*64
            with self.assertRaises(a.Reject):a._scope(receipt,op)
            with self.assertRaises(ValueError):mount32.before(rank,2,pin,None)
        for rank in sorted(set(range(1,33))-set(mount32.PINS)):
            with self.assertRaises(a.Reject):a.tag(rank,1)
        with self.assertRaises(ValueError):audit32.reader(root,"","sha256:"+"b"*64)

    def test_missing_original_or_backup(self):
        with self.assertRaises(a.Reject):a.verify({}, {},"p3-01-80-4")
        with self.assertRaises(a.Reject):a.copies(lambda i,k:bytes([i]),"","")
        with self.assertRaises(ValueError):mount32.before(13,1,"f"*64,None)

    def test_convergence_and_attribution_are_separate(self):
        sample=dict(scientific_replay=True,verified_backup=True,size=80,final_channel_applied=80,
            valid_at_barrier=80,by_horizon={"60":80},stable=True,status="ok",initial_201=5,
            initial_201_confirmed=5,unresolved_conflict_calls=0,observed_replacements_on_recheck=0)
        self.assertTrue(a.summary(dict(sample))["operations_fully_confirmed"])
        for k,v in (("final_channel_applied",79),("by_horizon",{"60":79}),("status","censored"),("stable",False)):
            self.assertFalse(a.summary(dict(sample,**{k:v}))["convergence_complete"])
        for k,v in (("initial_201_confirmed",4),("unresolved_conflict_calls",1),("observed_replacements_on_recheck",1)):
            r=a.summary(dict(sample,**{k:v}))
            self.assertTrue(r["convergence_complete"])
            self.assertFalse(r["operations_fully_confirmed"])

    def test_context(self):
        self.assertEqual(context.materialize(root,None),
            "872c75c72d9846dd26a0e04c012e5755cfe69d38cf2d6731a86911ce8fd68c14")


class Accepted(unittest.TestCase):
    def setUp(self):
        self.base=TestEviction()
        self.base.setUp()
        self.base.rows=[]
        self.base.events=[]
        self.base.post(201)

    def test_201_never_suffices(self):
        with self.assertRaises(a.Reject):self.base.trace()
        self.base.get(False)
        with self.assertRaises(a.Reject):self.base.trace()
        self.assertEqual(self.base.trace("rejected")["direct_404"],0)

    def test_201_with_fifth_get(self):
        for i in range(1,5):
            self.base.get(False,turn=i)
        self.base.get(turn=5)
        self.assertEqual(self.base.trace()["direct_404"],1)
        self.base.rows[-1]["path"]+="-other"
        with self.assertRaises(a.Reject):self.base.trace()

    def test_201_replacement(self):
        self.base.get(False)
        self.base.events[-1]["current_uid"]="other"
        self.assertIn("other",self.base.trace("rejected")["replacements"])
        self.base.get(turn=2)
        with self.assertRaises(a.Reject):self.base.trace()

    def test_201_bounds(self):
        for i in range(1,6):self.base.get(False,turn=i)
        self.base.get(turn=6)
        with self.assertRaises(a.Reject):self.base.trace()

    def test_201_no_unseen_post_after_404(self):
        self.base.get()
        self.base.post(201,2,"2")
        with self.assertRaises(a.Reject):self.base.trace()

    def test_no_extra_get(self):
        self.base.get()
        self.base.get(turn=2)
        with self.assertRaises(a.Reject):self.base.trace()


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--aks-root",type=Path,default=context.AKS)
    root=p.parse_args().aks_root
    a=audit32.reader(root)
    old=audit32.pinned(root/"direct88/p3conflict/test_conflict.py","7f6a2706aba3bbe1e9cf9188c0fb38bf5b615c2f34b633e94dd47586155164f2")
    old=old[old.index("class TestEviction"):old.index("if __name__")].replace("pc-02-00","pg-13-00")
    exec(compile(old,"frozen_p3_conflict_tests","exec"))
    unittest.main(argv=[sys.argv[0]])
