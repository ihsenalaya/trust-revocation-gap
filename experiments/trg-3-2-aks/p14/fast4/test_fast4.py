"""Software-only checks. No external API or archive is used."""
import copy
import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import types
import unittest

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import fast4 as f

if f.IMAGE==f.v2.IMAGE or f.BINARY==f.v2.BINARY:
    raise ValueError('reused parent artifact')

older=types.ModuleType('fast04_fixture')
older.__file__=str(f.P/'fast2/test_fast2.py')
source=Path(older.__file__).read_bytes()
if f.sha(source)!='99ac9a60e89efb76eeea86e69158a4e9589e037f12a0d08de98827200130cc70':
    raise ValueError('Fast02 fixture drift')
s=source.decode().split('class Early(')[0]
s=s.replace('import fast2 as ','import fast4 as ').replace('"v32fast01","v32fast02"','"v32fast01","v32fast04"')
s=s.replace('f.context_fast2.materialize','f.context_fast4.materialize')
exec(compile(s,'fixture','exec'),older.__dict__)
t=older.tick

def fixture():
    sample,d,q=older.fixture()
    barrier=json.loads(d['fences'][0][1])
    start=barrier['UTC']-190
    barrier['UTC']=start+100
    d['scale_samples32']=[[t(start+120),dict(event='trg32_convergence',sample=0,pre=t(start),post=t(start+112),
        generation=3,journal_rv='3',deployment_rv='bound',pods={'u0':'9','u1':'10'},scope_ok=True,fence=barrier)]]
    rs='/apis/apps/v1/namespaces/trg31-hc-u/replicasets'
    d['instrument']['transport.jsonl']=d['instrument']['transport.jsonl'].rstrip()+'\n'
    for i,path in enumerate([rs,'/api/v1/namespaces/trg31-hc-u/pods',rs]):
        r=dict(method='GET',code=200,failed=False,path=path,start_ns=start+1+i*10,headers_ns=start+4+i*10)
        d['instrument']['transport.jsonl']+=json.dumps(r)+'\n'
    return sample,d,q

older.test.fixture=fixture
TestParent=older.TestParent

class Precheck(unittest.TestCase):
    def test_receipt(self):
        sample,d,_=fixture()
        args=older.fx.fx.archives(sample,d)
        result=f.verify(*args)
        self.assertEqual(result['drain_test'],'PASS',result)
        self.assertEqual(result['restart_test'],'INCONCLUSIVE',result)
        self.assertEqual(result['precheck_samples'],1)
        self.assertEqual(result['precheck_api_reads'],3)
        self.assertEqual(result['channel_puts_after_restart'],1)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(f.profile().project(f,args,result)['attempt'],f.ATTEMPT)
        self.assertFalse(result['counts_towards_p14'])

    def test_conflict(self):
        _,data,_=fixture()
        for case in ('no-precheck','unconfirmed','uid','clock','extra','generation','foreign','missing-pod','missing-read'):
            with self.subTest(case=case):
                d=copy.deepcopy(data)
                sample=d['scale_samples32'][0][1]
                if case=='no-precheck':d['scale_samples32']=[]
                if case=='unconfirmed':sample['fence']['Ready']=False
                if case=='uid':sample['fence']['Sets'][0]['UID']='other'
                if case=='clock':sample['pre'][1]+=f.S
                if case=='extra':d['scale_samples32']*=2
                if case=='generation':sample['fence']['Observed']=2
                if case=='foreign':sample['pods']['new']='new'
                if case=='missing-pod':sample['pods'].pop('u0')
                if case=='missing-read':d['instrument']['transport.jsonl']='\n'.join(d['instrument']['transport.jsonl'].splitlines()[:-1])
                with self.assertRaises(ValueError):f.prechecks(d)
    def test_two_samples_from_an_unsettled_generation(self):
        _,data,_=fixture()
        # Separate software-only trace based on the 3/2, live=2 counterexample.
        old=data['scale_samples32'][0]
        rs=old[1]['fence']['Sets'][0]
        original=copy.deepcopy(old)
        old[1]['fence'].update(Observed=2,Live=2,Ready=False)
        rs.update(Observed=2,Generation=3,Desired=0)
        newtime=old[1]['post'][1]+250_000_000
        original[0]=t(newtime+160)
        original[1].update(sample=1,pre=t(newtime),post=t(newtime+140),deployment_rv='advanced')
        original[1]['fence']['UTC']=newtime+122
        original[1]['fence']['Sets'][0].update(Generation=3,Observed=3)
        data['scale_samples32'].append(original)
        calls=data['instrument']['transport.jsonl']
        paths=['/apis/apps/v1/namespaces/trg31-hc-u/deployments/p14-work']
        paths += [json.loads(x)['path'] for x in calls.splitlines()[-3:]]
        for i,path in enumerate(paths):
            row=dict(method='GET',code=200,failed=False,path=path,start_ns=newtime+i*10+1,headers_ns=newtime+i*10+3)
            calls+=json.dumps(row)+'\n'
        data['instrument']['transport.jsonl']=calls
        final=json.loads(data['fences'][0][1])
        final['UTC']=newtime+180
        data['fences'][0]=[t(newtime+220),json.dumps(final)]
        out=f.prechecks(data)
        self.assertEqual((out['precheck_samples'],out['precheck_lag_samples'],out['precheck_api_reads']),(2,1,7))
        old[1]['fence']['Ready']=True
        with self.assertRaises(ValueError):f.prechecks(data)

    def test_mixed_version(self):
        for who in (f.v2.ATTEMPT,'v32fast03'):
            with self.assertRaises(ValueError):f.identity(f.UNIT,who,f.IMAGE,f.BINARY,None)
        with self.assertRaises(ValueError):f.identity(f.UNIT,f.ATTEMPT,f.IMAGE,f.BINARY,'v32fast03')

if __name__=='__main__':unittest.main(argv=[sys.argv[0],*older.fx.fx.tail],verbosity=2)
