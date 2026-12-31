"""Régressions en mémoire à partir des seules tables publiques."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import replay_causes as c


class CausesTest(unittest.TestCase):
    def setUp(self):
        self.data = {k:(c.HERE/'B'/k).read_bytes() for k in c.NAMES}
        self.meta, self.gaps = c.baseline()

    def check_summary(self):
        return c.summary(self.meta,self.gaps,self.data)

    def test_published(self):
        self.assertEqual(self.check_summary(),self.data['summary.json'])

    def test_margin(self):
        f = dict(deny_hi_ns=100, allow_lo_ns=200, allow_hi_ns=210)
        self.assertEqual(c.classify(110,f,5),'ambiguous')
        self.assertEqual(c.classify(111,f,5),'inside')
        self.assertEqual(c.classify(190,f,5),'ambiguous')
        self.assertEqual(c.classify(220,f,5),'ambiguous')
        self.assertEqual(c.classify(221,f,5),'after')

    def test_duplicate(self):
        self.data['timeouts.csv'] += self.data['timeouts.csv'].splitlines(True)[1]
        self.assertRaises(ValueError,self.check_summary)

    def test_hidden_tail(self):
        self.data['timeouts.csv'] = self.data['timeouts.csv'].replace(b',after,',b',inside,',1)
        self.assertRaises(ValueError,self.check_summary)

    def test_incomplete_gets(self):
        self.data['gets.csv'] = b''.join(self.data['gets.csv'].splitlines(True)[:-1])
        self.assertRaises(ValueError,self.check_summary)

    def test_reused_grant(self):
        self.data['fronts.csv'] = self.data['fronts.csv'].replace(b',channel_mixed,45,174,',b',channel_mixed,44,174,')
        self.assertRaises(ValueError,self.check_summary)

if __name__ == '__main__':
    unittest.main()
