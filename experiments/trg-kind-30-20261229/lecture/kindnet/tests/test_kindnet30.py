"""Tests déterministes sans client réseau ni processus de collecte."""
import copy,csv,hashlib,itertools,json,sys,unittest
from pathlib import Path
from collections import Counter

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'code'))
import history30 as h,design30 as d,panel30 as panel,replay30 as r,runner30 as runner

class Design(unittest.TestCase):
    def test_refusal(self):
        for guard in (None,True,object()):
            with self.assertRaises(PermissionError):
                runner.collect(d.design()[0],'aa','trg-unit',guard=guard,native=object())
    def test_absent(self):
        class Guard:
            def admit(self,*args):raise PermissionError('cible kindnet absente')
        from types import SimpleNamespace as N
        fake=N(CAMPAIGN=d.CAMPAIGN,NODES=d.NODES,live=N(ROOT=Path('.')))
        with self.assertRaisesRegex(PermissionError,'absente'):
            runner.collect(d.design()[0],'aa','trg-unit',guard=Guard(),native=fake)
    def test_plan(self):
        rows=d.validate(json.loads((ROOT/'plan/plan.json').read_text()))
        self.assertEqual(len(rows),192)
        for group,n,k in [('triplet',3,5),('factoriel',4,1)]:
            seq=[x['profile'] for x in rows if x['serie']==group]
            orders=Counter(tuple(seq[i:i+n]) for i in range(0,len(seq),n))
            self.assertEqual(orders,Counter({p:k for p in itertools.permutations(d.NAMES[:n])}))
        self.assertTrue(all(x['horizon_s']==120 and x['cap_after_reference_s']==240 for x in rows))
    def test_drift(self):
        with self.assertRaises(ValueError):d.validate(d.design()[1:])
        with self.assertRaises(ValueError):runner.require_entry(dict(d.design()[0],worker=True))
    def test_power(self):
        self.assertEqual(d.detectable(30,8)['k'],23)
        self.assertEqual(d.detectable(24,12)['k'],20)

class History(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows=json.loads((ROOT/'preuves/d6/observations.json').read_text())
    def test_projection(self):
        h.validate(self.rows)
        shorts=[x for x in self.rows if x['stratum'] in ('ref_short','main_short')]
        self.assertEqual(Counter(x['profile'] for x in shorts if not x['global_confirmed']),{'sigterm':12})
        self.assertEqual(Counter(x['profile'] for x in shorts if x['api_group']!='no_proof'),{'sigterm':23,'grace0':30})
        self.assertEqual(sum(r['cri_group']!='no_proof' for r in shorts),23)
        self.assertEqual(sum(r['status']=='failed' for r in shorts),61)
    def test_identity_negative(self):
        rows=copy.deepcopy(self.rows)
        rows[0]['streams'][0]['stream']=rows[0]['streams'][1]['stream']
        with self.assertRaises(ValueError):h.validate(rows)
    def test_cut(self):
        # T dans [0,2], M=6, E=11. La partition 5/11 à 5/9 traverse 50 %.
        p=h.partition([9,11],[4,6],2)
        self.assertEqual(p['dominance'],'indecidable')
        self.assertEqual(p['post'],[5,5])
        self.assertEqual(p['fraction'],[5/11,5/9])
        self.assertEqual(h.partition([5,7],[6,8],2)['fraction'],[-1/5,-1/7])
        with self.assertRaises(ValueError):h.partition([7,8],[4,6],2)
    def test_survival(self):
        curve,area=h.survival([[2,3],[6,None]],10)
        self.assertEqual(area,[4,6.5])
        self.assertIn((6,0,.5),curve)
        with self.assertRaises(ValueError):h.survival([[5,1]],10)
    def test_censors(self):
        cases=json.loads((ROOT/'resultats/cas.json').read_text())
        self.assertEqual(set(cases),{'B20','B22'})
        b=cases['B20']
        self.assertIsNone(b['end_s'][1])
        self.assertGreater(b['cri_last_replacement_s'][0],30)
        tail=[s for s in b['sequences'] if s['stream']=='linux_worker2'][-1]
        self.assertEqual((tail['state'],tail['samples']),('ABSENT',3))
        self.assertLess(tail['last'][1]-tail['first'][0],h.NS)
        self.assertEqual(cases['B22']['missing_binding'],1)
        self.assertEqual(cases['B22']['covered_streams'],4)
        self.assertEqual(cases['B22']['cri'],'no_proof')
    def test_dominance(self):
        with (ROOT/'resultats/dominance.csv').open() as f:
            table={(z['profile'],z['endpoint']):z for z in csv.DictReader(f) if z['series']=='combined_short' and z['cut']=='get'}
        for p in h.PROFILES:
            self.assertEqual(table[p,'api_confirmed']['apres'],'30' if p=='default' else '0')
        self.assertEqual(table['grace0','cri_confirmed']['indecidable'],'8')
    def test_followup(self):
        a,b=[sum(x['covered'] for x in self.rows if x['stratum']==s) for s in ['ref_short','main_short']]
        self.assertEqual((a,b),(20,43))
        self.assertEqual(sum(x['covered'] for x in self.rows if x['stratum'] in ('ref_long','main_long')),9)

    def test_e1(self):
        rows=json.loads((ROOT/'preuves/d6/e1.json').read_text())
        self.assertEqual(len(rows),30)
        self.assertEqual(sum(r['marker_minus_t0_s']<0 for r in rows),1)
        self.assertTrue(all(2*r['external_s']<r['first_s']<=r['t0_to_api_s'] for r in rows))
    def test_receipts(self):
        import receipt30
        source=json.loads((ROOT/'preuves/d6/status.json').read_text())
        stats=receipt30.summary(source)
        self.assertEqual(stats,json.loads((ROOT/'resultats/status.json').read_text()))
        self.assertEqual((stats['all']['n409'],stats['all']['n200'],stats['all']['linked']),(33,114,11))
        source['rows'][5]['successes']+=1
        with self.assertRaises(ValueError):receipt30.summary(source)

class Pipeline(unittest.TestCase):
    def setUp(self):
        attrs=dict(reconcile_id='r',uid='u',name='p14-work',action='evict',state='REVOKED',failed=False)
        self.target=dict(uid='u',rv='c',trust='REVOKED',action='evict',start_utc_ns=194)
        req=dict(attrs,mono_ns=80,resource_version='a')
        resp=dict(attrs,mono_ns=94,resource_version='c')
        put=dict(method='PUT',code=200,failed=False,reconcile_id='r',request_number=1,
            path='/apis/trust.trustgap.io/v1alpha1/namespaces/trg-a/artifacttrustassessments/p14-work/status',
            start_clock_mono_ns=83,headers_clock_mono_ns=90,start_ns=183,headers_ns=190,audit_id='a')
        self.link=dict(evidence='attributed',uid='u',reconcile_id='r',decision=dict(req,mono_ns=60,utc_ns=160),
                  request=req,response=resp,transport=put,actions=[])
        self.anchor=dict(probe='ata',result=dict(uid='u',rv='a',trust='TRUSTED'),event='aa')
        self.parts=[dict(probe='status_watch',complete=True,code=200,error=None,anchor='aa',rv='a',
                     part=0,start_ns=1,end_ns=100,seen=[dict(self.target,start_ns=94)])]
    def match(self,seq):
        return r.transport_status(seq,'u',self.target,'trg-a',[150,220],[])
    def test_match(self):
        self.assertEqual(self.match([self.link])['write_ns'],[183,190])
        self.assertIsNone(self.match([self.link,self.link]))
        self.assertIsNone(self.match([dict(self.link,evidence='conflict')]))
        for field in ('uid','resource_version','reconcile_id','state','action'):
            bad=copy.deepcopy(self.link)
            bad['response'][field]='invalid'
            self.assertIsNone(self.match([bad]))
    def test_watch(self):
        self.assertEqual(r.watch_target(self.parts,self.anchor,'u')[1],'rv_observed')
        self.parts[0]['rv']='x'
        with self.assertRaises(ValueError):r.watch_target(self.parts,self.anchor,'u')
        self.parts[0]['code']=410
        self.assertEqual(r.watch_target(self.parts,self.anchor,'u'),(None,'broken'))
    def test_audit(self):
        call=self.link['transport']
        audit=dict(auditID='a',stage='ResponseComplete',verb='update',requestURI=call['path'],responseStatus=dict(code=200))
        self.assertEqual(r.validate_audit([call],[audit]),[1])
        with self.assertRaises(ValueError):r.validate_audit([call],[audit,audit])
        with self.assertRaises(ValueError):r.validate_audit([call],[dict(audit,verb='patch')])
    def test_join(self):
        # GET en retard sur le premier RV réellement révoqué. Seul le watch relie la première écriture.
        result=dict(namespace='trg-a',timing_ns=dict(t0=[100,110],state_outer_interval=[145,250],availability=[112,115]))
        publish=dict(probe='publication',stages={k:[i,100+i,i+1] for i,k in enumerate(
            ('sign_start','signed','before_fsync','after_fsync','committed'),1)})
        late=dict(probe='ata',event='cc',result=dict(self.target,rv='d'),start_utc_ns=220,end_utc_ns=250)
        reads=[dict(status='OK',record={'statement':{'version':2}},request_id='q',
                   start=dict(mono_ns=45,utc_ns=145),end=dict(utc_ns=150))]
        collect=[dict(request_id='q',reconcile_id='r',failed=False,start_mono_ns=40,end_mono_ns=58)]
        stages=[dict(phase=k,reconcile_id='r',request_id='q',uid='u',resource_version='a',name='p14-work',
                 mono_ns=t,before_ns=t-1,utc_ns=100+t,state=v) for k,t,v in [
                 ('entry',25,''),('cache',32,'TRUSTED'),('verified',55,'revoked'),('apply',70,'evict')]]
        def run(parts):
            return r.pipeline(result,[self.anchor,publish,late]+parts,reads,[self.link['transport']],[self.link],stages,collect)
        self.assertEqual(run(self.parts)['status_attribution'],'watch_put')
        self.assertFalse(run(self.parts)['put']['persisted_by_get'])
        self.assertEqual(run([])['status_attribution'],'GET_bounds')
        stages[0]['utc_ns']+=6_000_000
        with self.assertRaisesRegex(ValueError,'discontinuity'):run(self.parts)
        stages[0]['utc_ns']-=6_000_000
        reads[0]['request_id']='foreign'
        with self.assertRaises(ValueError):run(self.parts)

class Sensors(unittest.TestCase):
    def test_cpu(self):
        b={'c':dict(host='w',uid='u',inode=7,initial=True)}
        def sample(t,value,ticks=4):
            proc=dict(role='pid1',pid=10,start_ticks=ticks,cpu=dict(user_ticks=value,system_ticks=0))
            return dict(probe='linux',state='PRESENT',host='w',boot='b',start_ns=t,end_ns=t+1,start_utc_ns=t,
                       end_utc_ns=t+1,items=[dict(inode=7,uid='u',cid='c',usage_usec=value,cgroup_removed=False,processes=[proc])])
        def run(*rows):return r.cpu(rows,b,{('w','b'):[0,0]},[0,1],dict(api=[1,2]))
        a=run(sample(3,10),sample(5,10),sample(7,11))
        self.assertEqual(len(a['positive_deltas']),2)
        self.assertEqual(a['positive_deltas'][0]['after'],['api'])
        self.assertEqual(run(sample(3,10),sample(5,10,6))['reused_pid_numbers'],1)
        with self.assertRaises(ValueError):run(sample(3,10),sample(5,9))
    def test_http(self):
        self.assertIsNone(r.service([],'default',[],[0,1],{})['success'])
        base=[dict(uid='u',pod='p'),dict(uid='v',pod='q')]
        samples=[dict(probe='http_uid',**item,code=200,match=True,error=None,start_ns=n,end_ns=n+1,
            start_utc_ns=n,end_utc_ns=n+1) for item in base for n in range(3)]
        rows=[dict(probe='api',items=base)]+samples
        self.assertEqual(r.service(rows,'http30',base,[5,6],{})['success'],6)
        with self.assertRaises(ValueError):r.service(rows[:-1],'http0',base,[5,6],{})
        with self.assertRaises(ValueError):r.service(rows,'grace0',base,[5,6],{})
    def test_both_cri(self):
        def sample(t):
            t*=250_000_000
            return dict(boot='b',state='ABSENT',start_ns=t,end_ns=t+1,start_utc_ns=t,end_utc_ns=t+1,error=None,rc=0)
        data={('cri',worker):[sample(t) for t in range(8)] for worker in ('x','y')}
        clocks={(worker,'b'):[0,0] for worker in ('x','y')}
        self.assertEqual(r.synchronized(data,clocks)['confirmed'][0],1_250_000_000)
        data['cri','y'][3]['state']='PRESENT'
        self.assertIsNone(r.synchronized(data,clocks))

class Contrast(unittest.TestCase):
    def test_interaction(self):
        values=[[10,11],[3,4],[5,6],[1,2]]
        self.assertEqual(panel.linear(values,panel.EFFECTS['interaction']),[1,5])
        self.assertEqual(panel.restrict([2,None],10),[2,10])
        self.assertIsNone(panel.linear([None,[1,2]],[1,-1]))
    def test_signs(self):
        self.assertGreater(panel.inference([[1,2]]*9,30,100)['p'],.99)
        family=panel.holm([dict(p=.01),dict(p=.002),dict(p=.1)])
        self.assertEqual([x['holm'] for x in family],[.02,.006,.1])
    def test_full_and_unbalanced(self):
        from unittest.mock import patch
        original=panel.inference
        rows=[]
        for entry in d.design():
            if entry['phase']=='qualification':continue
            val=dict(default=10,grace0=3,sigterm=6,trap0=2)[entry['profile']]*h.NS
            metrics={k+'_'+o:[val,val+1] for k in panel.END+('restricted_global',) for o in ('t0','state','get')}
            rows.append(dict(id=entry['id'],status='failed',measurements_ns=metrics,global_survival_ns=[val,val+1]))
        with patch.object(panel,'inference',lambda b,n:original(b,n,draws=100)):
            report=panel.analyze(rows)
            self.assertTrue(report['final'])
            self.assertEqual(report['main'],186)
            self.assertEqual(report['contrasts']['main8'][0]['negative'],30)
            self.assertEqual(report['contrasts']['factor12'][-1]['positive'],24)
            lost=panel.analyze(rows[1:])
            self.assertFalse(lost['final'])
            self.assertEqual(lost['contrasts']['main8'][0]['missing'],1)
        with self.assertRaises(ValueError):panel.analyze(rows+[rows[0]])
    def test_empty(self):
        a=panel.analyze([])
        self.assertFalse(a['final'])
        self.assertTrue(all(x['holm']==1 for g in a['contrasts'].values() for x in g))

if __name__=='__main__':unittest.main()
