import json,sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import fsm as f
N=f.N
def event(t,keys='',**kv):
    return dict(arm='E',run='check',boot='b',at=int(t*N),observed={**dict.fromkeys(keys.split(),True),**kv})
def steps():
    return [event(1,'blue_https validation_blue witness long_started clock capacity target',blue_uids=['pod']),
        event(1.03,'persisted signature admission_closed blue_bound',persist_lower=N,generation=3),
        event(2.6,'validation_suspended witness verified_selective',uids=['pod']),
        event(3,'green_fresh green_capacity green_routes green_tls green_dryrun receipt_green'),
        event(5,'new_green green_correlation'),event(9,'no_inflight no_active stream_done'),
        event(10.5,'verified_both process_alive witness green_https',uids=['pod']),
        event(12,'runtime_absent no_recreation green_https admission_closed'),
        event(71,'coverage client_complete sealed')]
def play(events,arm='E'):
    state=f.initial('check',arm,'b')
    for e in events:state=f.advance(state,dict(e,arm=arm))
    return state
class Contracts(unittest.TestCase):
    def test_complete(self):
        self.assertEqual(play(steps())['phase'],'complete')
    def test_reference(self):
        ev=steps()[:5]
        ev[2]=event(3,'validation_suspended witness reference_alive',uids=['pod'])
        self.assertEqual(play(ev+[event(15)],'R')['phase'],'drain')
        self.assertEqual(play(ev+[event(16),event(19,'reference_captured')],'R')['phase'],'remove')
    def test_new_uid(self):
        ev=steps()[:3]
        ev[2]['observed']['uids']=['other']
        self.assertEqual(play(ev)['phase'],'protect')
        self.assertEqual(play(ev+[event(4)])['reason'],'unconfined')
    def test_loss(self):
        self.assertEqual(play(steps()[:4]+[dict(event(4),incident='loss')])['reason'],'loss')
    def test_wrong_generation(self):
        self.assertEqual(play(steps()[:3]+[event(2.7,generation=1)])['reason'],'stale-scope')
    def test_clock_boot(self):
        self.assertEqual(play(steps()[:4]+[dict(event(4),boot='other')])['reason'],'clock-domain')
    def test_no_return(self):
        self.assertEqual(play(steps()[:5]+[steps()[0]])['phase'],'stopped')
    def test_no_extension(self):
        self.assertEqual(play(steps()[:5]+[event(11),event(15)])['reason'],'lease')
    def test_no_green(self):
        self.assertEqual(play(steps()[:3]+[event(9)])['reason'],'green-deadline')
    def test_violation_overrides(self):
        self.assertEqual(play(steps()[:7]+[event(12,forbidden_success=True)])['phase'],'stopped')
    def test_crash_and_tamper(self):
        with tempfile.TemporaryDirectory()as d:
            root=Path(d)
            for e in steps():
                a=f.write(root,e)
                self.assertEqual(f.write(root,e),a)
            self.assertEqual(len(list(root.glob('*.receipt'))),9)
            x=root/'00000003.receipt'
            r=json.loads(x.read_bytes())
            r['state']['until']+=1
            x.write_text(json.dumps(r))
            with self.assertRaises(ValueError):f.write(root,event(73))
if __name__=='__main__':unittest.main()
