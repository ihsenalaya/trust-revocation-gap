from pathlib import Path
import sys,unittest,random,json,copy
R=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(R),str(R/'concurrence'),str(R/'budget')]
import guard as g,window30 as w,scheduler as s,reanalyse as m
def cycle(i,delay=0):
 return [dict(name=k,status='OK',returncode=0,code=200,event_id=k+str(i),start=dict(mono_ns=100+i*250000000+delay),end=dict(mono_ns=101+i*250000000+delay),result=[])for k in w.KINDS]
def tick(v,r,ready=True):return v.observe(r[0],ready,r[1],r[2])
class Wave(unittest.TestCase):
 def test_three(self):
  v=w.Window()
  for i in range(241):self.assertFalse(tick(v,cycle(i)))
  self.assertTrue(tick(v,cycle(241)));self.assertEqual(len(v.closing),3)
 def test_too_short_one(self):
  v=w.Window()
  for i in range(240):tick(v,cycle(i))
  rows=cycle(240,1);rows[-1]['start']['mono_ns']-=1
  self.assertFalse(tick(v,rows))
 def test_exact(self):
  v=w.Window()
  for i in range(240):tick(v,cycle(i))
  self.assertTrue(tick(v,cycle(240,1)))
 def test_gap(self):
  v=w.Window();tick(v,cycle(1));tick(v,cycle(5));self.assertEqual(v.resets,1)
 def test_return(self):
  v=w.Window()
  for i in range(240):tick(v,cycle(i))
  r=cycle(240);r[0]['result']=[{'slot':'new'}];tick(v,r)
  self.assertFalse(tick(v,cycle(241)))
 def test_lost_action(self):
  v=w.Window();tick(v,cycle(1));self.assertFalse(tick(v,cycle(2),False));self.assertIsNone(v.origin)
 def test_missing(self):
  a=cycle(0);a[1]=None
  with self.assertRaises(ValueError):tick(w.Window(),a)
 def test_api(self):
  a=cycle(0);a[-1]['code']=410
  with self.assertRaises(ValueError):tick(w.Window(),a)
 def test_duplicate(self):
  v=w.Window();tick(v,cycle(0))
  with self.assertRaises(ValueError):tick(v,cycle(0))
 def test_truncated(self):
  with self.assertRaises(ValueError):w.audit(cycle(1),[1],object)
 def test_ids(self):
  z=cycle(1)+[dict(name='follow_cycle',result=dict(pods='foreign'))]
  with self.assertRaises(ValueError):w.audit(z,[1],object)
class Clock(unittest.TestCase):
 def setUp(self):self.r=[[x,x+5,x]for x in range(1,120000000002,250000000)]
 def test_low(self):
  self.r[50][1]+=5000000;self.assertTrue(g.check_clock(self.r)['accepted'])
 def test_high(self):
  self.r[50][1]+=5000001;self.assertFalse(g.check_clock(self.r)['accepted'])
 def test_short(self):
  with self.assertRaises(ValueError):g.check_clock(self.r[:-1])
 def test_bad_order(self):
  self.r[300]=self.r[200]
  with self.assertRaises(ValueError):g.check_clock(self.r)
 def test_uid(self):
  a=dict(version='3.0-kind',matched=12,total=14,contract='a',identity_verified=True)
  with self.assertRaises(ValueError):g.gate(a,'3.0-kind','a')
 def test_version(self):
  with self.assertRaises(ValueError):g.gate({},'2.5-kind','wrong')
class Budget(unittest.TestCase):
 def test_periods(self):
  self.assertEqual(set(s.max_gap('PeriodicUniform').values()),{12})
  self.assertEqual(set(s.max_gap('Adaptive').values()),{9,12,18})
 def test_quota(self):
  for b in (120,180):
   for t in ('PeriodicUniform','Adaptive'):
    v=s.Bucket(b,t,0);prev=0;slots=[]
    for i in range(v.stop):
     now=i*((60*s.NS+b-1)//b);q=v.grant(now);self.assertEqual(q[0],i);slots.append(q[1]);self.assertIsNone(v.grant(now))
    self.assertIsNone(v.grant(180*s.NS));self.assertEqual(len(set(slots)),12);self.assertEqual(len(slots),3*b)
 def test_stall(self):
  v=s.Bucket(180,'Adaptive',0);self.assertEqual(v.grant(10*s.NS)[0],30);self.assertIsNone(v.grant(10*s.NS+1))
 def test_rewind(self):
  v=s.Bucket(120,'PeriodicUniform',0);v.grant(5000)
  with self.assertRaises(ValueError):v.grant(4999)
 def test_bad_method(self):
  with self.assertRaises(ValueError):s.Bucket(120,'other',0)
 def test_balanced(self):
  a=json.loads((R/'plan/plan.json').read_bytes())
  for mode in ('native','controlled'):
   for b in (120,180):
    rows=[x['settings']for x in a if x['exp']=='P5_'+mode and x['settings']['cpm']==b]
    self.assertEqual(len(rows),60);self.assertEqual(sum(r['order']=='Adaptive'for r in rows),30)
    for x,y in zip(rows[::2],rows[1::2]):
     self.assertEqual(x['events_ms'],y['events_ms']);self.assertNotEqual(x['policy'],y['policy']);self.assertEqual(x['order'],x['policy'])
     if mode=='controlled':self.assertEqual(x['tau'],y['tau'])
class Stats(unittest.TestCase):
 def test_sign(self):
  self.assertEqual(m.sign(9,0),2/512);self.assertEqual(m.sign(0,0),1)
 def test_holm(self):
  z=[dict(raw=p)for p in (.03,.01,.011)]
  m.holm(z);self.assertEqual([x['holm']for x in z],[.03,.03,.03])
 def test_changed(self):
  import tempfile,hashlib
  with tempfile.TemporaryDirectory()as d:
   f=Path(d)/'data';f.write_bytes(b'v1');h=hashlib.sha256(f.read_bytes()).digest();f.write_bytes(b'v2')
   with self.assertRaises(ValueError):g.check(hashlib.sha256(f.read_bytes()).digest()==h)
if __name__=='__main__':unittest.main()
