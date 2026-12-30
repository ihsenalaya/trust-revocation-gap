from pathlib import Path
import copy,sys,unittest
sys.path.insert(0,str(Path(__file__).parent))
import replay as r

class Receipts(unittest.TestCase):
    def setUp(self):
        self.b,self.a,self.e=[r.raw(k) for k in ("aks-create.json","aks-ready.json","aks-stop.json")]

    def reject(self):
        with self.assertRaises((ValueError,TypeError,KeyError,IndexError)):
            r.verify(self.b,self.a,self.e)

    def test_control(self):
        self.assertEqual(r.verify(self.b,self.a,self.e)["acquisitions"],0)
    def test_other_cluster(self):
        self.e["cluster"]["uid_sha256"]="0"*64
        self.reject()
    def test_no_read(self):
        self.e["guard"]["Check"].pop(1)
        self.reject()
    def test_missing_order(self):
        self.e["guard"]["Stop"]=[]
        self.reject()
    def test_no_stop(self):
        self.e["inventory"]["cli"]["power"]="Running"
        self.reject()
    def test_bad_time(self):
        self.e["operation"]["end"]=self.b["create"]["utc"]
        self.reject()
    def test_public_dns(self):
        self.a["cluster"]["public_dns"]=True
        self.reject()
    def test_swapped_document(self):
        self.b["acr"]["pins"]["stop.json"]="0"*64
        self.reject()
    def test_wrong_cluster_size(self):
        self.a["cluster"]["nodes"]=1
        self.reject()
    def test_no_restriction(self):
        self.e["cluster"]["no_run"]=False
        self.reject()
if __name__=="__main__":unittest.main()
