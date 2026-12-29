"""Vérifications sur données synthétiques, sans connexion ni exécutable de laboratoire."""
import copy,csv,hashlib,itertools,json,sys,unittest
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import probe,audit

A='fcadba98-0001-0022-0987-123456789012'
B='fcadba98-0002-0022-0987-123456789012'
C='fcadba98-0003-0022-0987-123456789012'
def row(i=1,ok=True,uid=C,mode=1):
    token=f'{i:016x}'
    a=1_000_000_000+250_000_000*i
    return dict(uid=uid,mode=mode,session=i,index=1,token=token,ok=ok,
            result=dict(answer=probe.expected(token,mode),pid=1,parent=0,ticks=11,cpu_ns=0) if ok else None,
            error=None if ok else 'TimeoutError',start=[a,a,a],end=[a+1]*3,close=True)

class Reponse(unittest.TestCase):
    def setUp(self):
        self.pop={s:dict(initial=s!=C,processes=[dict(pid=1,ticks=11,verified=True,cid='app',inode=3)]) for s in (A,B,C)}
        self.marks=dict(publication=[100,110],state=[200,220],api=[1200000000,1300000000],cri=None)
    def analyze(self,rows,mode=1):
        return probe.evidence(rows,self.pop,[-1000,1000],self.marks,mode)[-1]
    def test_validate(self):
        token='1111111112222222'
        body=f'{C} {token} {probe.expected(token,1)} 1 1 1 0 11 700'.encode()
        self.assertEqual(probe.validate(body,C,token,1,1)['cpu_ns'],700)
        for args in [(B,token,1,1),(C,token,2,1),(C,token,1,2),(C,token[:-1]+'1',1,1)]:
            with self.assertRaises(ValueError):probe.validate(body,*args)
    def test_arithmetic(self):
        token='12340000deaffeed';x=int(token,16);x=(x^(x>>32))&0xffffffff
        for i in range(500000):
            x=(1664525*x+1013904223)&0xffffffff
            if i==1023:self.assertEqual(probe.expected(token,1),f'{x:08x}')
        self.assertEqual(probe.expected(token,3),f'{x:08x}')
    def test_overlap(self):
        result=self.analyze([row()])
        self.assertFalse(result['initial'])
        self.assertEqual(result['post_pid'],dict(publication=1,state=1,api=0,cri=None))
        self.assertTrue(result['censored'])
    def test_no_pid_join(self):
        self.pop[C]['processes'][0]['ticks']=2
        q=self.analyze([row()])
        self.assertEqual(q['post']['state'],1)
        self.assertEqual(q['post_pid']['state'],0)
    def test_reuse(self):
        with self.assertRaises(ValueError):self.analyze([row(),row()])
    def test_unknown(self):
        with self.assertRaises(ValueError):self.analyze([row(uid=C[:-1]+'0')])
    def test_session(self):
        x=row(1,mode=2);y=row(2,mode=2);y.update(session=1,index=2)
        with self.assertRaises(ValueError):self.analyze([x,y],2)
        x['close']=False
        self.assertEqual(self.analyze([x,y],2)['later_same_connection'],1)
        y['uid']=B
        with self.assertRaises(ValueError):self.analyze([x,y],2)
    def test_bad_reply(self):
        q=row();q['result']['answer']='00000001'
        with self.assertRaises(ValueError):self.analyze([q])
    def test_bounds(self):
        q=row();q['start'][2]+=10
        with self.assertRaises(ValueError):self.analyze([q])
    def test_stable_and_return(self):
        lost=[row()]+[row(i,False) for i in range(2,8)]
        self.assertFalse(self.analyze(lost)['censored'])
        self.assertTrue(self.analyze(lost[:-2])['censored'])
        self.assertTrue(self.analyze(lost+[row(8)])['censored'])
        self.assertTrue(self.analyze(lost[1:])['censored'])
        lost[-1]['error']='ValueError'
        self.assertTrue(self.analyze(lost)['censored'])
    def test_descendant(self):
        q=row(mode=3)
        with self.assertRaises(ValueError):self.analyze([q],3)
        q['result'].update(pid=11,parent=1)
        self.assertEqual(self.analyze([q],3)['post_pid']['publication'],0)

class Reference(unittest.TestCase):
    def test_plan(self):
        rows=probe.generator();self.assertEqual(rows,audit.js(HERE/'plan.json'))
        self.assertEqual(len({r['id'] for r in rows}),27)
        blocks=[tuple(r['profile'] for r in rows if r['phase']=='factor' and r['block']==i and r['profile']!='trap0') for i in range(1,7)]
        self.assertEqual(set(blocks),set(itertools.permutations(('default','grace0','sigterm'))))
    def test_source(self):
        self.assertEqual(audit.digest(HERE/'service.c'),audit.js(HERE/'temoins-locaux.json')['source'])
    def test_projection(self):
        items=audit.js(HERE/'traces.json')['trials']
        self.assertEqual(len(items),100)
        self.assertEqual(sum(r['running_new'] for r in items),66)
        self.assertEqual(sum(r['api_new'] for r in items),70)
        self.assertEqual(sum(bool(r['replacement']) for r in items),74)
        self.assertEqual(sum(r['api_final_running'] for r in items),3)
    def test_409(self):
        items=audit.js(HERE/'traces.json')['trials']
        for block,action in [(20,False),(22,True)]:
            x=audit.one(r for r in items if r['id']==f'p4-b{block}-sigterm')
            c=audit.one(z for z in x['events'] if z['code']==409)
            self.assertEqual(c['decision'],action)
            self.assertLess(x['replacement']['first'][1],c['t'][0])
            self.assertEqual(bool(x['replacement']['n_linux']),not action)
    def test_evicted(self):
        rows=audit.csvrows(HERE/'resultats/essais.csv')
        ev=[r for r in rows if int(r['replacement_201'])]
        self.assertEqual(len(ev),12)
        self.assertEqual(sum(int(r['first_ready_after_own_post']) for r in ev),12)
        self.assertEqual(sum(int(r['first_linux_after_own_post']) for r in ev),11)
        self.assertTrue(all(r['useful_capacity']=='unmeasured' for r in rows))
    def test_order(self):
        self.assertEqual(audit.signed_order([0,5],[5,7]),'overlap')
        self.assertEqual(audit.signed_order([0,4],None),'absent')
if __name__=='__main__':unittest.main()
