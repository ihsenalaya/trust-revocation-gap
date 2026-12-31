"""Use only existing public pairs. No generated observations."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent))
import bilan as h


class Public(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pairs = h.collect()

    def test_exact_published_first(self):
        edition, file, rows = self.pairs[1]
        self.assertEqual((edition, file.name), ('h5r','h5r-01.csv'))
        self.assertEqual([rows[a]['verdict'] for a in h.ARMS], ['PASS','FAIL'])
        self.assertEqual(h.losses([rows['NeuVector']], 'target_health'), '245/320')
        expected = (file.parent/'BILAN_H5R_01_FR.md').read_bytes()
        one = h.report({1:self.pairs[1]})
        for metric in ('stable_start','confirmed','recovery'):
            interval = h.bounds([rows], metric).encode()
            self.assertIn(interval, expected)
            self.assertIn(interval, one)

    def test_no_mixed(self):
        for edition, file, pair in self.pairs.values():
            self.assertIn(edition, h.EDITIONS)
            self.assertNotIn('h5x',file.name)
            self.assertEqual(set(pair),set(h.ARMS))
        self.assertNotIn(b'h5x-02.csv',h.report(self.pairs))

    def test_partial_growth(self):
        prefix = {}
        for n, items in self.pairs.items():
            edition, file, rows = items
            prefix[n] = items
            section = h.report(prefix).decode()
            self.assertIn(f'**{len(prefix)}/8 paires', section)
            for _, source, _ in prefix.values():
                self.assertEqual(section.count('/'+source.name+')'), 1)
            self.assertNotIn('/h5x-',section)
            if rows[h.ARMS[0]]['stimulus'] == 'quarantine':
                baseline = (file.parent/f'BILAN_{edition.upper()}_{n:02}_FR.md').read_bytes()
                for metric in ('stable_start','confirmed','recovery'):
                    interval = h.bounds([rows],metric)
                    if not interval.startswith('—'):
                        self.assertIn(interval.encode(), baseline)
            else:
                self.assertTrue(all(not r['post_decision_n'] for r in rows.values()))
                self.assertIn('| — | — | — |', h.report({n:items}).decode())

    def test_missing_and_duplicate(self):
        old = h.paths
        with patch.object(h, 'paths', side_effect=lambda n:old(n) if n==1 else ()):
            with self.assertRaisesRegex(ValueError, 'couverture'):
                h.collect(final=True)
        with patch.object(h, 'paths', side_effect=lambda n:list(old(1))*2):
            with self.assertRaisesRegex(ValueError, 'deux éditions'):
                h.collect()


if __name__ == '__main__':
    unittest.main()
