"""Only exercise the entry checks, before any cluster or filesystem action."""
import ast
from pathlib import Path
import unittest


class LinkTest(unittest.TestCase):
    def entry(self,rank,prior,attempt=1):
        tree=ast.parse(Path(__file__).with_name('wave.py').read_bytes())
        one,=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='one']
        cut=next(i for i,n in enumerate(one.body) if isinstance(n,ast.Assign))
        one.body=one.body[:cut]
        calls=[]
        env=dict(hc=type('Scope',(),dict(permitted=lambda n:None)),prior_attempt=1,
                 need=lambda ok,msg:self.assertTrue(ok,msg),attempt=attempt,incident='incident',
                 paired=lambda *args:calls.append(args))
        exec(compile(ast.Module(body=[one],type_ignores=[]),'link','exec'),env)
        env['one'](None,rank,prior,None,None,None,None,None)
        return calls

    def test_first(self):
        self.assertEqual(self.entry(1,''),[])

    def test_all_successors(self):
        for rank in range(2,33):
            self.assertEqual(self.entry(rank,'prior'),[(rank-1,1,'prior',None,False)])

    def test_retry(self):
        self.assertEqual(self.entry(2,'prior',2),
                         [(1,1,'prior',None,False),(2,1,'incident',None,True)])


if __name__=='__main__':
    unittest.main()
