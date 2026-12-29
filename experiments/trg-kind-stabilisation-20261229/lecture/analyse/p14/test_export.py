"""Fixtures en mémoire, distinctes de toute trace du laboratoire."""
import copy
import json
from pathlib import Path
import tempfile
import unittest

import export as x


def ledger(stage='pilot',exp='p4',profile='grace0',suffix='aaaaaaaaaaaa',retry=None,status='ok'):
    trial=exp+'-fixture-'+profile
    plan=dict(exp=exp,id=trial,block=1,profile=profile)
    common=dict(plan=plan,trial=trial,stage=stage,campaign='private-test',lane='kindnet',
                attempt=stage+'-'+trial+'-'+suffix,protocol='digest',namespace='trg-'+suffix)
    start=dict(common,tag='start',retry_of=retry)
    end=dict(common,tag='end',status=status)
    marker=dict(common,tag='replayed')
    return [start,end,marker]


def select(records):
    plans={(r['stage'],r['trial']):r['plan'] for r in records}
    return x.select(records,plans,'digest','private-test')


def fixture(end,covered=True,attributed=False):
    plan=end['plan']
    long=plan['exp']=='p1'
    pilot=end['stage']=='pilot'
    obs=dict(confirmed=True,replacement_uids=[],replacement_cids=[],reappeared=False,
             stats={},initial_stop=dict(cessation=[29,31]))
    for k in ('api','cri','linux'):
        obs[k]=dict(first=[18,19],confirmed=[20,21])
    names=['node-secret-1','node-secret-2']
    records={}
    snap=dict(covered=covered,target_ns=33,streams={})
    for key in ['api/host-private']+[v+'/'+h for v in ('cri','linux') for h in names]:
        p=dict(event='private/path/to/event',state='ABSENT',bounds_ns=[40,41],active=[])
        records[key]=dict(last=p,first=p,confirmation=p,last_positive=None,met=covered,
                n=24,gaps=[],invalid=[],returns=[],median_period_ns=250000000,max_period_ns=260000000)
        snap['streams'][key]=dict(before=p,reached=p if covered else None)
        obs['stats'][key]=dict(reappearances=[])
    follow=dict(streams=records,legacy=snap,reference={k:'secret' for k in records},reference_ns=[20,21],
                required_ns=40,cap_ns=50,covered=covered,censored=not covered,rearmed=False,unbound=[],
                contract=dict(original_s=60 if long else 1,extra_s=10,limit_after_original_s=30,
                    before_reference_s=90,cadence_ns=250000000,max_gap_ns=750000000,stable_ns=x.NS,version=2))
    link=None
    if attributed:
        link=dict(write_utc_ns=[14,15],reconcile_id='secret',uid='private',request_rv='private',
                  response_rv='private2',status_http=200,retry_after_conflict=None,
                  action_sequences={'patch':[1],'evict':[2,3]})
    times=dict(t0=[10,11],controller_get=[12,13],availability=[11,12],decision=[13,14],t_state=[14,15],
               transition_record={'to':'REVOKED'},state_outer_interval=[12,18],status_link=link)
    validation=dict(matched=True,status_put_unique=attributed,patch_bounds_ns=[[13,14]],
                    eviction_bounds_ns=[[14,15]],status_candidates_ns=[[14,15]])
    treatment=('pilot' if pilot else 'continuation' if end['stage']=='main' else
               'additional' if long else 'sensitivity')
    hist={k:[dict(state='ABSENT',count=10,first='secret',last='secret',gap_before=False,
                  first_ns=[30,31],last_ns=[40,41],active=[])] for k in records}
    proc=dict(uid='secret-uid',cid='secret-cid',pid=3020,start_ticks='secret',host=names[0],
              cgroup='/private/path',inode=9301,role='pid1',observations=5,first='secret',last='secret',
              after='secret',last_presence_ns=[27,28],exit_ns=[27,32],possibly_last=True)
    episode=dict(probe='linux',host=names[0],uid='secret-uid',cid='secret-cid',episode=1,
                 initial=True,new_cid=False,first='secret',last='secret',previous_absent=None,
                 first_absent='secret',confirmation='secret',first_observed_ns=[5,6],
                 last_observed_ns=[27,28],start_bounded=False,cessation_ns=[27,32],duration_ns=None,
                 minimum_observed_span_ns=21,final_episode=True,censored=False)
    return dict(status=end['status'],attempt=end['attempt'],namespace=end['namespace'],
        profile=plan['profile'],block=plan['block'],series=treatment,long=long,pilot=pilot,complete=True,
        target='kind-wsl',experiment='P1-long' if long else 'P4+P1',followup=follow,timing_ns=times,
        validation=validation,control=dict(probe='control_ok',duration_s=5.1),
        evidence=dict(v1=True,v2=True,controller_v2=True,reads=4,failed_reads=0),follow_s=2.3,
        observers=obs,post_stop_activity=[],streams_at_stop=hist,
        witnesses={v:dict(observed_lifetime_ns=[930000000,1030000000]) for v in names},
        global_stop=dict(cessation=[33,34] if covered else None),
        bindings={'secret-cid':dict(host=names[0],initial=True,uid='secret-uid'),
                  'other-secret':dict(host=names[0],initial=True,uid='other-uid')},
        processes=[proc],episodes=[episode])


class Export(unittest.TestCase):
    def test_require_both_markers(self):
        start,end,mark=ledger()
        for reg,why in (([start],'in_progress'),([start,end],'awaiting_replayed')):
            selected,counts=select(reg)
            self.assertFalse(selected)
            self.assertEqual(counts[why],1)
        with self.assertRaises(ValueError):
            select([start,mark,end])
        with self.assertRaises(ValueError):
            select([start,end,mark,mark])

    def test_invalid_is_not_replayed(self):
        start,end,_=ledger(status='invalid')
        retry=ledger(suffix='bbbbbbbbbbbb',retry=start['attempt'])
        selected,counts=select([start,end]+retry)
        self.assertEqual(counts,{'invalid':1,'retained':1})
        self.assertEqual(selected[0][1],start['attempt'])
        with self.assertRaises(ValueError):
            select([start,dict(end,status='failed')]+retry)

    def test_no_data(self):
        output=x.produce([],lambda _:self.fail('cannot fetch'),{},False)
        self.assertEqual(output['summary']['trials'],0)
        self.assertFalse(output['signs'])
        self.assertFalse(output['triplets'])

    def test_incomplete_journal_tail_and_fresh_destination(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parent) as tmp:
            root=Path(tmp)
            (root/'journal').write_bytes(b'{"x":1}\n{"secret"')
            self.assertEqual(x.journal_snapshot(root/'journal'),([{'x':1}],True))
            row=x.produce([],None,{},False)
            x.save(row,root/'out')
            with self.assertRaises(ValueError):
                x.save(row,root/'out')

    def test_qualification_isolated_and_pseudonymous(self):
        retained,counts=select(ledger())
        result=x.produce(retained,lambda r:(fixture(r,attributed=True),[8,12]),counts,False)
        x.checksafe(result)
        self.assertEqual(len(result['qualifications']),1)
        trial=result['qualifications'][0]
        self.assertEqual(trial['api_later_group'],'initial')
        self.assertEqual(trial['state_evidence'],'attributed_put')
        self.assertEqual(trial['measurements_ns']['api_first_minus_state'],[3,5])
        self.assertEqual(len(result['streams']),5)
        self.assertFalse(result['trials'] or result['triplets'] or result['signs'])
        for secret in ('private','secret','aaaaaaaaaaaa','/','3020'):
            self.assertNotIn(secret,json.dumps(result))

    def test_terminal_failure_and_censoring_retained(self):
        for status in ('failed','censored'):
            retained,counts=select(ledger(stage='supplementary',status=status))
            result=x.produce(retained,lambda r:(fixture(r,covered=False),[8,12]),counts,False)
            trial=result['trials'][0]
            self.assertEqual(trial['status'],status)
            self.assertTrue(trial['censored'])
            self.assertEqual(trial['state_evidence'],'get_bounds')
            self.assertIsNone(trial['measurements_ns']['linux_global_minus_t0'])
            self.assertFalse(result['triplets'][0]['complete'])
            self.assertFalse(result['signs'])

    def test_pairs_by_series(self):
        attempts=[]
        for stage in ('main','supplementary'):
            for i,profile in enumerate(x.PROFILES):
                attempts.extend(ledger(stage=stage,profile=profile,suffix=str(i+1)*12))
        selected,counts=select(attempts)
        result=x.produce(selected,lambda r:(fixture(r),[8,12]),counts,False,draws=20)
        self.assertEqual(len(result['triplets']),2)
        self.assertEqual(sum(r['family']=='api_cri' for r in result['signs']),16)
        self.assertTrue(all(r['undecided']==1 for r in result['signs']))
        x.checksafe(result)

    def test_interval_signs_and_holm(self):
        rows=[x.infer([[-4,-3]]*10,20),x.infer([[1,2],[-1,1],None],20)]
        x.holm(rows)
        self.assertEqual(rows[0]['holm_p'],4/1024)
        self.assertEqual(rows[1]['undecided'],1)
        self.assertEqual(rows[1]['missing'],1)
        self.assertEqual(rows[1]['conservative_p'],1)
        self.assertEqual(x.sign([0,5]),'undecided')
        self.assertEqual(x.diff([0,3],[2,4]),[-4,1])

    def test_mismatch_refused(self):
        _,record,_=ledger()
        row=fixture(record)
        row['validation']['matched']=False
        with self.assertRaises(ValueError):
            x.extract(record,None,row,[8,12])


if __name__=='__main__':
    unittest.main()
