"""Cas de contrôle isolés pour la trace système."""
import unittest,importlib.util
from pathlib import Path
src=Path(__file__).with_name('diagnostic.py')
spec=importlib.util.spec_from_file_location('d',src)
d=importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)
class Timing(unittest.TestCase):
    def test_bounds(self):
        row=dict(index=0,mono_before_ns=0,mono_after_ns=10,utc_ns=10**18,mono_phc_after_ns=12,phc_ns=10**18,raw_ns=0,boot_ns=0)
        self.assertEqual(d.span(d.read_samples([row])),10)
        with self.assertRaises(ValueError):d.read_samples([row,row])
        with self.assertRaises(ValueError):d.read_samples([dict(row,mono_after_ns=-1)])
    def test_modes(self):
        for x,y in [(0,'lecture'),(0x1c,'etat'),(0x203d,'progressif'),(0x4002,'progressif'),(0x100,'saut')]:
            self.assertEqual(d.classify(x),y)
    def test_orphan(self):
        entry=dict(task='initd',thread='1',event='sys_settimeofday_enter',mono_ns=99)
        with self.assertRaises(ValueError):d.events([entry])
        with self.assertRaises(ValueError):d.events([entry,entry])
        ok,marks=d.events([entry,dict(entry,event='do_settimeofday64'),dict(entry,event='sys_settimeofday_exit',result='0')])
        self.assertEqual(ok[0]['kind'],'saut')
        self.assertEqual(marks['do_settimeofday64'],1)
    def test_real_clock(self):
        p=src.parents[1]/'export/diagnostic/d1'
        r,links,_,_=d.analyze(p,1601)
        self.assertEqual((r['span_ns'],r['steps'],len(links)),(132479285,5,5))
        with self.assertRaises(ValueError):d.analyze(p,1600)
if __name__=='__main__':unittest.main()
