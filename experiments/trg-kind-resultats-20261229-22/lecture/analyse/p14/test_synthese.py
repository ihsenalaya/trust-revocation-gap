"""Tests unitaires sans lecture de campagne. python -B -m unittest test_synthese"""
import unittest
from unittest.mock import patch
import synthese as s

def fake_blocks():
    items=[]
    for group,block in [('ref_short',1),('ref_short',3),('main_short',16),
                        ('main_short',17),('supplementary_short',3),('qualification_short',1)]:
        for i,profile in enumerate(s.PROFILES):
            if block==17 and profile=='default':
                continue
            row=dict(stratum=group,block=block,profile=profile,
                     recovered=group=='ref_short' and block==3 and profile=='sigterm')
            t={k:[i*100+1000,i*100+1010] for k in s.END}
            if profile=='sigterm' and group=='ref_short' and block==3:
                t['linux_global']=None
            row.update(s.metrics(t,2,dict(get=[99,121],state=[102,114],post=[-5,5])))
            items.append(row)
    return items

class Comparaisons(unittest.TestCase):
    def setUp(self):
        self.override=patch.object(s,'DRAWS',40)
        self.override.start()
        self.addCleanup(self.override.stop)
        self.addCleanup(s.samples.cache_clear)
        self.addCleanup(s.bootstrap.cache_clear)
        self.addCleanup(s.fraction_boot.cache_clear)

    def test_difference_origine_commune(self):
        t0=[100,120]
        a=[450,455]
        b=[300,320]
        pa,pb=s.diff(a,t0),s.diff(b,t0)
        self.assertEqual(s.diff(pa,pb,20),s.diff(a,b))
        self.assertNotEqual(s.diff(pa,pb),s.diff(a,b))
        self.assertIsNone(s.diff(pa,None))
        with self.assertRaises(ValueError):
            s.diff([1,1],[3,4],5)

    def test_temoin_strict(self):
        x={}
        s.witnesses(x,{'api_confirmed':[10,25],'cri_confirmed':[20,35]},5,
                  [(True,[20,31]),(False,[21,29])])
        self.assertEqual(x['api_group'],'replacement')
        self.assertEqual(x['cri_group'],'no_proof')
        self.assertEqual(x['api_initial_last_minus_confirmation'][0],0)

    def test_separation_et_censure(self):
        blocks=s.by_block(fake_blocks())
        self.assertEqual(len(blocks),5)
        self.assertEqual(sum(r['complete'] for r in blocks),4)
        self.assertFalse(any('qualification' in b['stratum'] for b in blocks))
        stats=s.panels(blocks)
        def n(g,k,c='including_recovered'):
            return next(x['n'] for x in stats if x['stratum']==g and x['cohort']==c and x['metric']==k)
        self.assertEqual(n('ref_short','api_first_minus_t0','first'),1)
        self.assertEqual(n('ref_short','api_first_minus_t0'),2)
        self.assertEqual(n('ref_short','linux_global_minus_t0'),1)
        self.assertEqual(n('combined','api_confirmed_minus_get'),3)
        self.assertEqual(n('combined','api_confirmed_minus_t0','first'),2)
        self.assertEqual(n('supplementary_short','cri_confirmed_minus_t0'),1)
        for x in stats:
            if x['stratum']=='combined':
                self.assertNotIn('global',x['metric'])
                self.assertNotIn('state',x['metric'])
            if x['n']<2:
                self.assertIsNone(x['ci95_s'])

    def test_duplicata(self):
        records=fake_blocks()
        with self.assertRaises(ValueError):
            s.by_block(records+[records[0]])

    def test_signe_indecidable(self):
        a=s.inference([[1,2]]*9+[[0,1],None],['a']*11)
        b=s.inference([None],['a'])
        self.assertEqual(a['n'],10)
        self.assertEqual(a['undecided'],1)
        self.assertAlmostEqual(a['conservative_p'],22/2**10)
        s.holm([a,b])
        self.assertAlmostEqual(a['holm_p'],44/2**10)
        self.assertIsNone(b['holm_p'])

    def test_rechantillonnage_stratifie(self):
        for ix in s.samples((2,3)):
            self.assertEqual(sum(x<2 for x in ix),2)
            self.assertEqual(sum(x>=2 for x in ix),3)

    def test_suivi(self):
        unit=s.NS
        pt=lambda v:[v-10,v]
        x=dict(reference_ns=pt(unit),t0_width_ns=10,original_s=1,initial_target_ns=pt(2*unit),
               cap_ns=pt(32*unit),required_ns=pt(12*unit),rearmed=False,
               legacy_covered=True,covered=True,censored=False,unbound=0,
               post_stop_nonabsence=0,global_stop_confirmed=True,state_evidence='get_bounds',
               state_ns=[10,40],state_outer_ns=[10,40],write_ns=None)
        streams=[dict(confirmation=dict(bounds_ns=pt(unit),event=str(i)),reference_event=str(i),
                      legacy_before=None,legacy_reached=dict(bounds_ns=pt(2*unit)),
                      last=dict(bounds_ns=pt(12*unit),state='ABSENT'),met=True) for i in range(5)]
        s.recheck_follow(x,streams)
        streams[1]['last']['bounds_ns']=pt(12*unit-1)
        with self.assertRaises(ValueError):
            s.recheck_follow(x,streams)
        streams[1]['met']=False
        x.update(covered=False,censored=True,global_stop_confirmed=False)
        s.recheck_follow(x,streams)
        streams[0]['confirmation']=dict(bounds_ns=pt(3*unit),event='nouveau')
        with self.assertRaises(ValueError):
            s.recheck_follow(x,streams)
        for f in streams:
            f['met']=False
        x.update(rearmed=True,required_ns=pt(14*unit))
        s.recheck_follow(x,streams)
        x.update(global_stop_confirmed=True)
        with self.assertRaises(ValueError):
            s.recheck_follow(x,streams)

    def test_histories_closed(self):
        x=dict(group='main_short',block=18,profile='sigterm',retry_of=None,
               returns_after_absence=0,all_flows_after_reference_ns=[40,42])
        ph=[dict(initial=True,uid=i,cid=i,role='pid1') for i in [3,4]]
        flow=[dict(stream=k,samples=1,returns=0,observed_after_reference_ns=[40,42],
                   last=dict(event=k,state='PRESENT',bounds_ns=[100,102])) for k in s.STREAM]
        h=[dict(stream=k,state='PRESENT',active=[[3,3],[7,7]],count=1,gap_before=False,
             first_ns=[100,102],last_ns=[100,102],last=k) for k in s.STREAM]
        seq=s.recheck_history(x,flow,h,ph)
        self.assertEqual(len(seq),5)
        self.assertEqual((seq[0]['initial'],seq[0]['other']),(1,1))
        self.assertFalse(any(k in seq[0] for k in ('uid','cid','attempt','pid','active')))
        with self.assertRaises(ValueError):
            s.recheck_history(x,flow,h[:-1],ph)
        with self.assertRaises(ValueError):
            s.recheck_history(x,flow,h,ph[:-1])
        h[0]['last_ns'][0]=99
        with self.assertRaises(ValueError):
            s.recheck_history(x,flow,h,ph)

    def test_extra_strata_no_cross_pairing(self):
        # Données arbitraires de test, sans utilisation de mesures publiées.
        base=fake_blocks()
        shape=[x for x in base if x['stratum']=='ref_short' and x['block']==1]
        extras=[dict(item,block=b,stratum='supplementary_short')
                for b in range(1,14) for item in shape]
        self.assertEqual(len(extras),39)
        source=[x for x in base if x['stratum']!='supplementary_short']
        stats=s.panels(s.by_block(source+extras))
        con=[e for e in stats if e['family']=='api_cri' and e['cohort']=='including_recovered']
        self.assertEqual({e['n'] for e in con if e['stratum']=='supplementary_short'},{13})
        self.assertEqual({e['n'] for e in con if e['stratum']=='combined'},{3})
        self.assertEqual({e['n'] for e in con if e['stratum']=='ref_short'},{2})

    def test_long_qualifications_never_paired(self):
        shape=[x for x in fake_blocks() if x['stratum']=='ref_short' and x['block']==1]
        for group in ('main_long','supplementary_long','qualification_short','qualification_long'):
            self.assertEqual(s.by_block([dict(x,stratum=group) for x in shape]),[])

if __name__=='__main__':
    unittest.main()

