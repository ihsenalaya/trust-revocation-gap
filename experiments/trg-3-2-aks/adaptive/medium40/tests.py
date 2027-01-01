"""Software-only checks. Exercise rejection on copies of the public measurements."""
import copy
import csv
import json
from pathlib import Path
import sys
import unittest

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import replay
import queue_check

class Checks(unittest.TestCase):
    def setUp(self):
        self.b='h07'
        self.i=replay.candidate()
        self.doc=json.loads((HERE/'proof'/'h07.json').read_bytes(),object_pairs_hook=replay.unique)

    def test_receipt(self):
        seen=set()
        self.i.checked(self.b,self.doc,seen)
        with self.assertRaises(ValueError):
            self.i.checked(self.b,self.doc,seen)
        for k,v in (('revision','0'*40),('operator_image',replay.previous.IMAGE),
                    ('clock_span_ns',5_000_001),('pre_count',480),('budget',121),('copies',1)):
            with self.subTest(field=k),self.assertRaises(ValueError):
                self.i.checked(self.b,{**self.doc,k:v},set())

    def test_gaps(self):
        with (HERE/'gets-h07.csv').open() as f:
            next(f)
            rows=[(k,int(s),int(e),int(c)) for k,s,e,c in csv.reader(f)]
        a=self.doc['arms'][0]
        replay.windows.check(rows,a)
        for changed in (rows[:-1],rows+[rows[-1]],rows[::-1]):
            with self.assertRaises(ValueError):replay.windows.check(changed,a)
        self.assertEqual(replay.windows.peak([0,60*10**9],60),1)
        self.assertEqual(replay.windows.peak([0,60*10**9-1],60),2)

    def test_queue(self):
        with (HERE/'queue-h07-I.csv').open() as f:
            rows=[{k:(v if k=='priority' else int(v)) for k,v in x.items()} for x in csv.DictReader(f)]
        queue_check.measure(rows,self.doc)
        for k in ('due','seq','slot'):
            changed=copy.deepcopy(rows)
            changed[13][k]+=1
            with self.assertRaises(ValueError):queue_check.measure(changed,self.doc)

if __name__=='__main__':unittest.main()
