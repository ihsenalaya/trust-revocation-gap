"""Tests facultatifs du module assemblé dans une copie privée. Aucun accès réseau."""
from pathlib import Path
import ast, hashlib, sys, tempfile, unittest
from types import SimpleNamespace as N
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1]
def config(private_assembly,deps):
    global s,v,t,p
    sys.path[:0]=[str(private_assembly.resolve()),str(deps.resolve())]
    from src import p14_follow,p14_trial,p5_source,p14_replay
    s,v,t,p=p5_source,p14_follow,p14_trial,p14_replay
    if t.live.ROOT!=private_assembly.resolve():raise ValueError('bad native module')
    if (t.live.ROOT/'instrument.patch').read_bytes()!=(ROOT/'plan/changes.patch').read_bytes():
        raise ValueError('diff drift')
def fixtures(end=490):
    samples={}
    clocks={}
    for probe,host in [('api','host'),('cri','a'),('cri','b'),('linux','a'),('linux','b')]:
        clocks[host,'boot']=(0,0)
        rows=[]
        for i in range(end):
            m=(i+1)*250_000_000
            rows.append(dict(start_ns=m,end_ns=m+1,start_utc_ns=m,end_utc_ns=m+1,
                     interval_ns=250_000_000,event=f'{probe}-{host}-{i}',probe=probe,
                     host=host,boot='boot',state='ABSENT',items=[],rc=0,error=None))
        samples[probe,host]=rows
    return samples,clocks

@unittest.skipUnless(__name__=='__main__','assemblage privé requis')
class Native(unittest.TestCase):
    def test_exact_five(self):
        rows,clocks=fixtures()
        refs=v.reference(rows,[])
        verified=v.assess(rows,clocks,refs,False,[])
        self.assertTrue(verified['covered'])
        self.assertEqual(verified['required_ns'],verified['reference_ns'][1]+120*10**9)
        self.assertEqual(verified['cap_ns'],verified['reference_ns'][1]+240*10**9)
        rows['cri','b'].pop()
        for _ in range(8):rows['cri','b'].pop()
        self.assertTrue(v.assess(rows,clocks,refs,False,[])['censored'])
        del rows['linux','a']
        with self.assertRaises(ValueError):v.assess(rows,clocks,refs,False,[])
    def test_rearm(self):
        rows,clocks=fixtures(965)
        refs=v.reference(rows,[])
        rows['linux','a'][550].update(state='PRESENT',items=[dict(running=True,uid="replacement",cid="other")])
        report=v.assess(rows,clocks,refs,False,[])
        self.assertTrue(report['rearmed'] and report['censored'])
        self.assertGreater(report['required_ns'],report['cap_ns'])
    def test_indeterminate(self):
        rows,clocks=fixtures()
        refs=v.reference(rows,[])
        rows['linux','b'][-3].update(state='UNKNOWN',error='transition',rc=1)
        report=v.assess(rows,clocks,refs,False,[])
        self.assertTrue(report['rearmed'] and report['censored'])
    def test_plans(self):
        for profile in t.p.PROFILES:
            _,dep,ata=t.manifests('trg-unit',profile,1,False,'pub')
            pod=dep['spec']['template']['spec']
            self.assertEqual(ata['spec']['enforcementPolicy']['onRevoked'],'evict')
            self.assertFalse(pod['automountServiceAccountToken'])
            self.assertEqual(pod.get('terminationGracePeriodSeconds',30),t.p.PROFILES[profile][0])
            self.assertEqual('volumes' in pod,profile.startswith('http'))
        self.assertEqual(t.p.PROFILES['sigterm'][1],t.p.PROFILES['trap0'][1])
        self.assertEqual(t.p.PROFILES['default'][1],t.p.PROFILES['grace0'][1])
    def test_signed(self):
        with tempfile.TemporaryDirectory(dir=t.live.ROOT/'tmp') as tmp:
            d=Path(tmp)
            store=s.source.EvidenceStore(key_path=s.VolatileKey(),log_path=d/'history',pubkey_path=d/'public')
            a=store.get_latest(t.p.REF)
            b=store.revoke(t.p.REF)
            self.assertTrue(all(s.source.verify_statement(x) for x in (a,b)))
            marks=store.clock30[2]
            self.assertLessEqual(marks['before_fsync'][2],marks['after_fsync'][0])
            self.assertGreaterEqual(marks['committed'][1],t.utc_ns(b['server_committed_at']))
            self.assertNotIn('clock30',b)
    def test_watch_gone(self):
        collected=[]
        trial=N(statuses=[dict(event='a',result=dict(trust='TRUSTED',rv='2',uid='u'))],
                 uid='u',emit=collected.append,atas='/atas')
        monitor=N(stop=N(is_set=lambda:False),port=18770)
        with patch.object(t.passive30.http.client,'HTTPConnection') as conn:
            conn.return_value.getresponse.return_value.status=410
            t.passive30.watch_status(trial,monitor)
        self.assertEqual(len(collected),1)
        self.assertEqual(collected[0]['code'],410)
        self.assertFalse(collected[0]['complete'])

if __name__=='__main__':
    config(Path(sys.argv[1]),Path(sys.argv[2]))
    unittest.main(argv=[sys.argv[0]])
