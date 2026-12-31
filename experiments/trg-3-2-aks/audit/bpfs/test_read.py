"""Offline tests. No cluster, host mounts or BPF objects are accessed."""
import sys
import os
import unittest
from unittest.mock import patch
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import bpfs_read as reader

class Tests(unittest.TestCase):
    def test_only_exact_paths(self):
        names=[]
        def missing(name, *, dir_fd, follow_symlinks):
            self.assertEqual(dir_fd,101)
            self.assertIs(follow_symlinks,False)
            names.append(name)
            raise FileNotFoundError()
        with patch.object(os,"stat",side_effect=missing),patch.object(os,"listdir",side_effect=AssertionError):
            obs=reader.sample(101)
        self.assertEqual(names,["trg32-pilot-c-%02d"%i for i in range(1,23)])
        self.assertEqual(obs,[(k,None) for k in names])

    def test_nonabsence(self):
        with patch.object(os,"stat",side_effect=PermissionError()):
            with self.assertRaises(PermissionError):
                reader.sample(101)
        with patch.object(os,"stat",side_effect=NotADirectoryError()):
            with self.assertRaises(NotADirectoryError):
                reader.sample(101)

    def test_existing_name(self):
        obj=Path(__file__).stat()
        def f(name, **kwargs):
            if name=="trg32-pilot-c-05":
                return obj
            raise FileNotFoundError()
        with patch.object(os,"stat",side_effect=f):
            nonempty=[k for k,v in reader.sample(101) if v is not None]
        self.assertEqual(nonempty,["trg32-pilot-c-05"])

if __name__=="__main__":
    unittest.main()
