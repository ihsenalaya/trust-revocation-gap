"""Épreuves négatives hors ligne du contrat à cinq flux."""
import copy
import unittest

from src import p14_follow as f, p14 as p

KEYS=[('api','manager'),('cri','a'),('cri','b'),('linux','a'),('linux','b')]
CLOCKS={(h,'boot'):[-2,2] for k,h in KEYS}


def sample(key,tick,state='ABSENT',items=None):
    k,h=key
    start=p.SECOND + tick*p.INTERVAL
    return dict(probe=k,host=h,boot='boot',attempt='test',scope='trg-unit',event=f'{k}/{h}/{tick}',
                start_ns=start,end_ns=start+1,start_utc_ns=start,end_utc_ns=start+1,
                state=state,items=items or [],error=None,rc=0,interval_ns=p.INTERVAL)


def streams(ticks):
    return {key:[sample(key,i) for i in range(ticks+1)] for key in KEYS}


def ref():
    return f.reference(streams(5),[])


def witness(node):
    ms=10**6
    points=[dict(start_ns=1+i*50*ms,end_ns=2+i*50*ms,state='S' if i<20 else 'Z',start_ticks='100')
            for i in range(21)]
    return dict(role='technical',probe='witness',pid=52,host=node,event=node,
                start_ns=0,launch_ns=0,started_ns=1,wait_ns=3+p.SECOND,end_ns=5+p.SECOND,
                requested_ns=p.SECOND,points=points,state='ABSENT',rc=0,error=None,items=[],start_ticks='100')


class Follow(unittest.TestCase):
    def test_reference_elapsed_not_sufficient(self):
        self.assertIsNone(f.reference(streams(4),[]))
        self.assertTrue(ref())
        case=streams(49)
        state=f.assess(case,CLOCKS,ref(),False,[])
        self.assertTrue(state['legacy']['covered'])
        self.assertTrue(state['censored'])
        self.assertEqual(state['required_ns'],state['reference_ns'][1]+11*p.SECOND)
        self.assertTrue(f.assess(streams(50),CLOCKS,ref(),False,[])['covered'])

    def test_each_of_five_mandatory(self):
        for key in KEYS:
            with self.subTest(key=key):
                case=streams(50)
                case[key].pop()
                self.assertFalse(f.assess(case,CLOCKS,ref(),False,[])['covered'])
                del case[key]
                with self.assertRaises(ValueError):
                    f.assess(case,CLOCKS,ref(),False,[])

    def test_snapshot_and_extra(self):
        case=streams(10)
        state=f.assess(case,CLOCKS,ref(),False,[])
        self.assertFalse(state['covered'])
        self.assertTrue(state['legacy']['covered'])
        target=state['legacy']['target_ns']
        for view in state['legacy']['streams'].values():
            self.assertLessEqual(view['before']['bounds_ns'][1],target)
            self.assertGreaterEqual(view['reached']['bounds_ns'][0],target)
        case[KEYS[-1]].pop()
        self.assertFalse(f.assess(case,CLOCKS,ref(),False,[])['legacy']['covered'])

    def test_longs_and_post_calibration(self):
        self.assertFalse(f.assess(streams(245),CLOCKS,ref(),True,[])['legacy']['covered'])
        self.assertTrue(f.assess(streams(246),CLOCKS,ref(),True,[])['legacy']['covered'])
        self.assertTrue(f.assess(streams(286),CLOCKS,ref(),True,[])['covered'])
        shifted=dict(CLOCKS)
        shifted['b','boot']=[-300_000_000,20]
        self.assertFalse(f.assess(streams(286),shifted,ref(),True,[])['covered'])

    def test_invalid_breaks_steady_absence(self):
        for override in (dict(state='UNKNOWN'),dict(error='timeout'),dict(rc=1),
                         dict(end_utc_ns=1),dict(end_ns=99*p.SECOND)):
            case=streams(50)
            case[KEYS[0]][-1].update(override)
            out=f.assess(case,CLOCKS,ref(),False,[])
            self.assertTrue(out['censored'])
            self.assertEqual(out['streams']['api/manager']['last']['state'],'UNKNOWN')
            self.assertIsNone(out['required_ns'])

    def test_gap_resets_even_if_later_absence_confirmed(self):
        case=streams(50)
        del case[KEYS[1]][15:18]
        out=f.assess(case,CLOCKS,ref(),False,[])
        self.assertTrue(out['rearmed'])
        self.assertFalse(out['covered'])
        self.assertGreater(out['required_ns'],out['legacy']['target_ns']+10*p.SECOND)
        self.assertEqual(len(out['streams']['cri/a']['gaps']),1)
        case=streams(72)
        del case[KEYS[1]][15:18]
        self.assertTrue(f.assess(case,CLOCKS,ref(),False,[])['covered'])

    def test_maximum_gap_and_configured_cadence(self):
        case=streams(50)
        del case[KEYS[3]][30:32]
        self.assertTrue(f.assess(case,CLOCKS,ref(),False,[])['covered'])
        case[KEYS[2]][13]['interval_ns']=500_000_000
        with self.assertRaises(ValueError):
            f.assess(case,CLOCKS,ref(),False,[])

    def test_return_and_cap(self):
        case=streams(128)
        key=KEYS[-1]
        event=sample(key,108,'PRESENT',[dict(running=True,uid='u',cid='new')])
        case[key][108]=event
        data=f.assess(case,CLOCKS,ref(),False,[])
        self.assertFalse(data['covered'])
        self.assertTrue(data['rearmed'])
        self.assertGreater(data['required_ns'],data['cap_ns'])
        self.assertEqual(data['streams']['linux/b']['last']['state'],'ABSENT')
        case[key][-1]=sample(key,128,'PRESENT',event['items'])
        data=f.assess(case,CLOCKS,ref(),False,[])
        self.assertEqual(data['streams']['linux/b']['last']['active'],[['u','new']])
        self.assertIsNone(data['required_ns'])

    def test_binding_and_unlinked_identity_on_other_worker(self):
        case=streams(55)
        item=dict(running=True,uid='u',cid='new')
        case[KEYS[2]][20]=sample(KEYS[2],20,'PRESENT',[item])
        unbound=f.assess(case,CLOCKS,ref(),False,[])
        self.assertEqual(unbound['unbound'],[['b','u','new']])
        bind=sample(('bind','b'),21,'PRESENT',[item])
        own=f.assess(case,CLOCKS,ref(),False,[bind])
        self.assertEqual(own['unbound'],[])
        self.assertTrue(own['rearmed'])
        self.assertFalse(own['covered'])
        self.assertEqual(own['streams']['linux/b']['last_positive']['event'],bind['event'])

    def test_process_witness_per_worker(self):
        pair=[witness('a'),witness('b')]
        self.assertEqual(set(f.witnesses(pair,['a','b'])),{'a','b'})
        for mutation in ('duplicate','wrong_ticks','short','unreaped','bad_role'):
            bad=copy.deepcopy(pair)
            w=bad[-1]
            if mutation=='duplicate':
                w['host']='a'
            if mutation=='wrong_ticks':
                w['points'][-1]['start_ticks']='200'
            if mutation=='short':
                w['points']=w['points'][:5]
                w['points'][-1]['state']='Z'
            if mutation=='unreaped':
                w['points'][-1]['state']='S'
            if mutation=='bad_role':
                w['role']='app'
            with self.assertRaises(ValueError):
                f.witnesses(bad,['a','b'])

    def test_reference_token_missing(self):
        tokens=ref()
        tokens['cri/b']='api/manager/5'
        with self.assertRaises(ValueError):
            f.assess(streams(50),CLOCKS,tokens,False,[])

    def test_pid_cgroup_and_creation(self):
        rows=streams(0)
        bindings=[]
        before=[]
        digest=p.digest(p.REF)
        for i,node in enumerate(('a','b')):
            uid,cid=f'u{i}',f'cid{i}'
            group='/pod'+uid+'/'+cid
            pid=10+i
            proc=dict(role='pid1',pid=pid,start_ticks='123',nspid=[pid,1],state='S',cgroup=group)
            item=dict(uid=uid,cid=cid,pod=f'pod{i}',node=node,image_id=digest,image_ref=digest,running=True,
                      init_pid=pid,init_ticks='123',inode=321,cgroup=group,processes=[proc],name='app')
            before.append(item)
            bindings.append(sample(('bind',node),0,'PRESENT',[item]))
            for k in ('cri','linux'):
                rows[k,node][0]=sample((k,node),0,'PRESENT',[copy.deepcopy(item)])
        self.assertEqual(len(f.identity(rows,before,bindings,{digest})),2)
        for field,value in (('init_ticks','124'),('inode',322),('cgroup','/x'),('uid','u0'),('image_ref','bad')):
            bad=copy.deepcopy(rows)
            bad['linux','b'][0]['items'][0][field]=value
            with self.assertRaises(ValueError):
                f.identity(bad,before,bindings,{digest})


if __name__=='__main__':
    unittest.main()
