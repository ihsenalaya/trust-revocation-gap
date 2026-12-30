"""Static checks, no shell execution and no cluster calls."""
import copy
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import cleanup


def receipt():
    return dict(run="fixture-id",verified_sha256=["a"*64,"a"*64],uids={
        name:"aaaaaaaa-bbbb-cccc-dddd-"+"%012d"%i for i,name in enumerate(cleanup.NAMES)})


class Removal(unittest.TestCase):
    def test_scoped(self):
        src=cleanup.script(receipt())
        self.assertEqual(src.count("\ncheck "),5)
        self.assertEqual(src.count("delete --raw="),1)
        self.assertIn("preconditions:(.metadata|{uid,resourceVersion})",src)
        self.assertIn('/api/v1/namespaces/$ns/pods/$name',src)
        self.assertNotIn("--force",src)
        self.assertNotIn("delete namespace",src)

    def test_reject(self):
        for edit in (lambda d:d["uids"].pop("sink"),lambda d:d["uids"].update(green=d["uids"]["blue"]),
                     lambda d:d.update(run="ab;'"),lambda d:d["uids"].update(other="uid"),
                     lambda d:d["uids"].update(blue="a;"),lambda d:d.update(verified_sha256=["a"*64,"b"*64]),
                     lambda d:d.update(verified_sha256=["0"*64]*2),lambda d:d["verified_sha256"].pop()):
            d=receipt()
            edit(d)
            with self.assertRaises(ValueError):
                cleanup.script(d)


if __name__=="__main__":
    unittest.main()
