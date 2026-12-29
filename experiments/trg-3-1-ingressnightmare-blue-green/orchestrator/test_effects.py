"""Scénarios construits en mémoire. Aucun élément de collecte ni écriture de registre."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import effects as e

def b(t):return [t,t]
def fixture(arm='E'):
    t=dict(uid='U1',image='D1',container='C1',cgroup='G1',generation=7)
    plan=dict(executed=True,run='unit',arm=arm,t0=b(0),switch=b(3*e.NS),green='U2',
              targets=[t],offset_span_ns=0,sealed=True,clock_verified=True)
    data={name:[]for name in e.TABLES}
    data['plan']=plan
    common=dict(t,run='unit')
    if arm=='E':
        for name,delay in (('selective',0),('full',10)):
            data['activations'].append(dict(common,phase=name,proof=name,session='A',
                receipt=b(delay*e.NS+10000000),active=b(delay*e.NS+50000000),updated=True,links=2,installed=True))
    for k in range(-2,31):
        data['runtime'].append(dict(common,session='R',seq=k+3,pid=8,ticks=23,at=b(k*e.NS),
            state='running'if k<20 else'absent',replacements=0,continuous=True))
    for i,flow in enumerate(e.CHANNELS):
        for j in range(82):
            when=-1375000000+j*e.STEP
            rid='P%d-%d'%(i,j)
            wid='W%d-%d'%(i,j)
            f=dict(zip(e.FLOW,flow))
            socket=rid if flow[-1]=='new'else'K'+str(i)
            embargo=(arm=='E'and when>(0 if flow[0]=='webhook'else 10*e.NS))
            data['probes'].append(dict(common,**f,id=rid,nonce=rid,session='H',seq=j+1,connection=socket,
                  tuple=socket,sent=b(when),end=b(when+100000000),witness=wid,result='timeout'if embargo else'ok',
                  peer_uid=t['uid'],echo=None if embargo else rid))
            data['witnesses'].append(dict(**f,run='unit',id=wid,probe=rid,nonce=wid,echo=wid,session='W',peer_uid='U3',
                                         sent=b(when),end=b(when+20000000),result='ok'))
            if embargo:
                data['packets'].append(dict(common,**f,id='E'+rid,session='A',probe=rid,at=b(when+20000000),
                    tuple=socket,connection=socket,action='DROP',protocol='TCP',packet='SYN'if flow[-1]=='new'else'DATA',
                    phase='selective'if when<10*e.NS else'full',lost=0,saturated=False))
    data['packets'].sort(key=lambda row:row['at'])
    for i,p in enumerate(data['packets'],1):p['seq']=i
    for i in range(440):
        tm=-30000000000+i*e.STEP+125000000
        target='U1'if tm<3*e.NS else'U2'
        rid='M'+str(i)
        data['routes'].append(dict(run='unit',seq=i+1,id=rid,session='S',mode='new'if i%2==0 else'persistent',
            connection=rid if i%2==0 else'K'+str(i//2%4),route=b(tm),end=b(tm+5000000),result='ok',
            destination=target,observed_uid=target,nonce=rid,echo=rid))
    return data

class Test(unittest.TestCase):
    def setUp(self):self.d=fixture()
    def outcome(self):return e.evaluate(self.d)['verdict']
    def test_not_run(self):self.assertEqual(e.evaluate({})['verdict'],e.NOT)
    def test_ref(self):self.assertEqual(e.evaluate(fixture('R'))['verdict'],e.PASS)
    def test_e(self):
        r=e.evaluate(self.d)
        self.assertEqual(r['verdict'],e.PASS)
        self.assertEqual(r['targets'][0]['webhook']['T4_worst'],[145000000]*2)
        self.assertEqual(r['targets'][0]['application']['T4_worst'],[10145000000]*2)
    def test_missing(self):
        self.d['packets']=[]
        self.assertEqual(self.outcome(),e.INC)
    def test_duplicate(self):
        self.d['packets'].append(dict(self.d['packets'][1]))
        self.assertEqual(self.outcome(),e.INC)
    def test_clock(self):
        self.d['plan']['offset_span_ns']=5000001
        self.assertEqual(self.outcome(),e.INC)
    def test_packet_class(self):
        self.d['packets'][0]['packet']='anything'
        self.assertEqual(self.outcome(),e.INC)
    def test_priority(self):
        x=next(v for v in self.d['probes']if v['result']=='timeout')
        x.update(result='ok',echo=x['nonce'])
        self.d['packets']=[]
        self.d['witnesses']=[]
        self.d['runtime']=[]
        self.assertEqual(self.outcome(),e.FAIL)
    def test_session(self):
        self.d['packets'][12]['session']='other'
        self.assertEqual(self.outcome(),e.INC)
    def test_cni(self):
        self.d=fixture('R')
        self.d['packets']=[dict(self.d['probes'][0],action='CNI_DROP',at=b(10))]
        self.assertEqual(self.outcome(),e.INC)
    def test_closed(self):
        self.d['probes'][10]['result']='reset'
        self.assertEqual(self.outcome(),e.INC)
    def test_wrong_service(self):
        self.d['packets'][1]['path']='other'
        self.assertEqual(self.outcome(),e.INC)
    def test_recreation(self):
        self.d['runtime'][-1]['replacements']=1
        self.assertEqual(self.outcome(),e.FAIL)
    def test_blue_again(self):
        self.d['routes'][-1]['destination']='U1'
        self.d['probes']=[]
        self.assertEqual(self.outcome(),e.FAIL)
    def test_no_witness(self):
        self.d['witnesses'].pop()
        self.assertEqual(self.outcome(),e.INC)
    def test_restart_socket(self):
        next(v for v in self.d['probes']if v['mode']=='persistent')['connection']='new'
        self.assertEqual(self.outcome(),e.INC)
    def test_missing_second_uid(self):
        target=dict(self.d['plan']['targets'][0],uid='U4',container='C4',cgroup='G4')
        self.d['plan']['targets'].append(target)
        z=e.evaluate(self.d)
        self.assertEqual(z['verdict'],e.INC)
        self.assertIsNone(z['webhook']['T4_worst'])
    def test_persistent_tuple(self):
        next(v for v in self.d['probes']if v['mode']=='persistent')['tuple']='different'
        self.assertEqual(self.outcome(),e.INC)
    def test_saturated(self):
        self.d['packets'][-1]['saturated']=True
        self.assertEqual(self.outcome(),e.INC)
    def test_bad_line_after_independent_failure(self):
        self.d['packets'][-1]['action']='PASS'
        self.d['routes'].append({})
        self.d['runtime'].append(None)
        self.assertEqual(self.outcome(),e.FAIL)
    def test_full_before_receipt(self):
        self.d['activations'][1]['receipt']=b(13*e.NS)
        self.assertEqual(self.outcome(),e.INC)
    def test_inflight(self):
        x=next(v for v in self.d['routes']if v['route'][0]>2_800_000_000)
        x['end']=b(3*e.NS+10000000)
        self.assertEqual(self.outcome(),e.PASS)
    def test_gap(self):
        self.assertIsNone(e.stable([b(v)for v in [0,e.STEP,2*e.STEP,3*e.STEP,6*e.STEP]]))
        self.assertIsNone(e.stable([[x*e.STEP,x*e.STEP+1]for x in range(5)]))
        self.assertIsNotNone(e.stable([b(x*e.STEP)for x in range(5)]))

if __name__=='__main__':unittest.main()

