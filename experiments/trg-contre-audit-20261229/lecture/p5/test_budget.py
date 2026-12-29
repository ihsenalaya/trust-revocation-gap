"""Tests de contrat avec temps déterministe, sans appel externe."""
from pathlib import Path
import tempfile,sys,json,unittest,copy
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).parent))
sys.path.insert(0,str(Path(sys.argv.pop(1))/'budget'))
import scheduler
from ledger import validate
class Ledger(unittest.TestCase):
 def make(self,start):
  origin=10**12
  state=[origin+start];source=[]
  def sleep(x):state[0]+=round(10**9*x)
  def request(slot,k):
   source.append(dict(request_id=k,subject=slot,status=200,inflight_end=0,increments=1,retry=0,process='test',cache=False,counter=len(source)+1))
   return source[-1]
  with tempfile.TemporaryDirectory()as d,patch.object(scheduler.time,'sleep',sleep),patch.object(scheduler.time,'monotonic_ns',lambda:state[0]):
   path=Path(d)/'journal'
   scheduler.run(180,'Adaptive',origin,request,path,lambda:state[0],lambda *a:True)
   ev=[json.loads(l)for l in path.read_text().splitlines()]
  return [ev,source,scheduler.wheel('Adaptive'),origin,180,0,len(source),'test']
 def test_nominal(self):
  self.assertEqual(validate(*self.make(0)),540)
 def test_lost(self):
  a=self.make(400000000)
  self.assertEqual((a[0][-1]['expected'],len(a[1]),a[0][0]['index']),(540,539,1))
  self.assertRaises(ValueError,validate,*a)
 def test_tamper(self):
  a=self.make(0)
  for stream,i,k,x in [(0,2,'index',0),(0,10,'process','changed'),(1,100,'counter',1),(1,5,'cache',True),(1,5,'inflight_end',1),(0,6,'granted',0),(1,2,'status',500),(0,2,'call',a[0][0]['call'])]:
   b=copy.deepcopy(a)
   b[stream][i][k]=x
   self.assertRaises(ValueError,validate,*b)
if __name__=='__main__':unittest.main()
