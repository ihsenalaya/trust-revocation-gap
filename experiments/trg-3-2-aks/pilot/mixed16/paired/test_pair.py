"""Run inherited guard and adversarial tests, including private revalidation when requested."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import common as g
s=g.source('test_pair.py')
s=s[:s.index('for n,pin in [(11,')]+'for n,pin in g.TAGS.items():'+s[s.index('\n                rows=pr.project'):]
s=g.once(s,"        root=HERE/('inputs-'+node)",'''        basecheck=check.check(old,main,more,g.previous(old)[1])
        assert basecheck['s']['run']=='C'+str(old)
        invalid(old,main,more,g.previous(old)[1])
        root=HERE/('inputs-'+node)''')
exec(compile(s,'mixed16/test_pair','exec'),globals())
