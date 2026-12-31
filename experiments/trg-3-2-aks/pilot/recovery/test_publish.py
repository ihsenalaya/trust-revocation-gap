"""Read-only checks on the complete public projection and altered in-memory copies."""
import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import publish as p

class Checks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        out=p.R.HERE/"results"
        cls.table=p.safe(out/p.NAME)
        cls.rows=p.audit(cls.table)
        if p.safe(out/(p.NAME+".sha256"))!=(p.SHA(cls.table)+"  "+p.NAME+"\n").encode():raise ValueError("digest")
    def test_cells(self):
        self.assertEqual(len(self.rows),4)
        self.assertEqual({q["order"] for q in self.rows},{"1","2","3","4"})
    def test_complete_ordered(self):
        h,a,b,c,d=self.table.splitlines(keepends=True)
        for data in (h+a+b+c,h+b+a+c+d,h+a+a+c+d,h+a+b+c+d+d):
            with self.assertRaises(ValueError):p.audit(data)
    def test_identity(self):
        for key in ("image","probe_sha256","sha256"):
            a,b=self.rows[:2]
            with self.assertRaises(ValueError):p.audit(self.table.replace(a[key].encode(),b[key].encode(),1))
    def test_invalid_claims(self):
        for old,new in ((b",FAIL,",b",PASS,"),(b",44,",b",45,"),(b",True,",b",False,")):
            self.assertIn(old,self.table)
            with self.assertRaises(ValueError):p.audit(self.table.replace(old,new,1))
if __name__=="__main__":unittest.main()
