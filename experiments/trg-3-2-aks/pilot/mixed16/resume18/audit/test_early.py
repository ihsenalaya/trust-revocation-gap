"""In-memory rejection tests. No capture is written or admitted by these fixtures."""
import copy,json,sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import early
import basis18 as b

class FastRetry(unittest.TestCase):
    def setUp(self):
        self.journal={}
        for g in (1,2,3):
            shadow=dict(assessmentUID='a',workloadUID='w',backend='C',generation=str(g),
                    image='image',state='TRUSTED',decidedAt='d',expiresAt='e')
            raw=json.dumps(dict(State='TRUSTED',Generation=g,Binding='binding',Version=g,KeyPin='key',Action=''))
            h=b.sha(raw.encode())
            self.journal[g]=(dict(state='TRUSTED'),dict(record_sha256=h,pre=[int(1e6)*g],
                            data={'record':raw,'signature':'example'}),shadow,'bound'+str(g))
        schema=b.bound.signed(18).continuation_code()
        def sample(seq,g,at,granted=True):
            stamp=at*1_000_000
            return dict({k:'same' for k in schema['SAME']},seq=seq,generation=g,deadline_boot_ns=11_000_000_000,
                        boot_ns=stamp,record_sha256=self.journal[g][1]['record_sha256'],proof_sha256='bound'+str(g),
                        expires_at_ns=12_000_000_000,decided_at_ns=g,assessment_uid='a',workload_uid='w',image='image',
                        mono_lo_ns=stamp-1,mono_hi_ns=stamp,mono_ns=stamp,utc_ns=stamp,active_lo_ns=stamp-3,active_hi_ns=stamp-2,
                        pending=False,expired=False,applied=True,updated=True,allow=granted,
                        reason='allowed' if granted else 'decision_unavailable')
        def diagnostic(at,stage,retry=None):
            count=7 if stage=='verified' else 4
            gets=[dict(step=k,before_ns=at+2*i+1,after_ns=at+2*i+2,ok=True)
                  for i,k in enumerate(schema['GETS'][:count])]
            data=dict(stage=stage,start_ns=at,end_ns=at+17,gets=gets)
            if retry is not None:data.update(retry_of=retry)
            return data
        self.sample,self.trace=sample,diagnostic
        self.events=[sample(1,1,100),sample(2,1,200,False),sample(3,2,400)]
        self.events[1]['read32']=diagnostic(133_000_000,'channel_mixed')
        self.events[2].update(read32=diagnostic(202_000_000,'verified',2),
                              requested_mono_ns=202_000_001,received_mono_ns=202_000_014)
        self.mark=dict(journal_generation=2,decision_generation=1,
            journal_record_sha256=self.journal[2][1]['record_sha256'],
            anchor_record_sha256=self.journal[2][1]['record_sha256'],
            decision_data_sha256=early.data_hash(dict(self.journal[1][2],operational='applied')),
            journal_data_sha256=early.data_hash(self.journal[2][1]['data']))
        self.events[1]['read32']['early_mixed']=self.mark

    def audit(self,events=None):
        return early.diagnostics(self.events if events is None else events,self.journal,[],0,500000000)['early_mixed']
    def invalid(self,events=None):
        with self.assertRaises((ValueError,TypeError)):self.audit(events)
    def test_matched(self):
        self.assertEqual(self.audit()['reopened'],1)
        self.assertEqual(self.audit()['episodes'][0]['wait_ns'],2_000_000)
        self.assertEqual(self.audit(self.events[:2])['observed'],'NOT_RUN')
    def test_all_marker_fields(self):
        for k,v in self.mark.items():
            for value in (None,False,True,'0'*64,3):
                x=copy.deepcopy(self.events)
                x[1]['read32']['early_mixed'][k]=value
                self.invalid(x)
        for malformed in (None,True,{},dict(self.mark,other=1)):
            x=copy.deepcopy(self.events)
            x[1]['read32']['early_mixed']=malformed
            self.invalid(x)
    def test_old_delay_still_required(self):
        del self.events[1]['read32']['early_mixed']
        self.invalid()
        for ns in (324_999_999,325_000_000):
            self.events[2].update(read32=self.trace(ns,'verified',2),requested_mono_ns=ns+1,received_mono_ns=ns+14)
            if ns<325_000_000:self.invalid()
            else:self.assertEqual(self.audit()['marked'],0)
    def test_refusal_precedes_retry(self):
        for k,v in [('allow',True),('applied',False),('updated',False),('expired',True),
                    ('pending',True),('generation',2),('active_hi_ns',203_000_000)]:
            x=copy.deepcopy(self.events)
            x[1][k]=v
            self.invalid(x)
        self.events[2]['read32']['start_ns']=199_999_999
        self.invalid()
    def test_lease_bounds(self):
        self.events[0]['deadline_boot_ns']=self.events[1]['deadline_boot_ns']=575_000_000
        self.assertEqual(self.audit()['reopened'],1)
        self.events[0]['deadline_boot_ns']=self.events[1]['deadline_boot_ns']=574_999_999
        self.invalid()
        self.events[0]['deadline_boot_ns']=self.events[1]['deadline_boot_ns']=575_000_000
        self.events[2]['boot_ns']=575_000_000
        self.invalid()
    def test_repeated_error_cannot_reopen(self):
        denied=self.sample(3,1,400,False)
        denied.update(read32=self.trace(202_000_000,'channel_mixed',2),updated=False)
        self.events[2]=denied
        self.assertEqual(self.audit()['reopened'],0)
        another=self.sample(4,2,600)
        another.update(read32=self.trace(540_000_000,'verified',3),
                       requested_mono_ns=540_000_001,received_mono_ns=540_000_014)
        self.invalid(self.events+[another])
        self.invalid(self.events+[self.sample(4,1,700)])
        denied['read32']['early_mixed']=self.mark
        self.invalid()
    def test_bad_marker_placement(self):
        self.events[2]['read32']['early_mixed']=self.mark
        self.invalid()
        del self.events[2]['read32']['early_mixed']
        self.events[1]['read32']['stage']='channel_fence'
        self.invalid()
    def test_exact_generation_proof(self):
        for k,v in (('generation',3),('proof_sha256','bad'),('record_sha256','bad'),('decision_uid','changed')):
            x=copy.deepcopy(self.events)
            x[2][k]=v
            self.invalid(x)
        self.journal[2][1]['pre'][0]=222_000_000
        self.invalid()
    def test_abbreviated_reread(self):
        self.events[2]['read32']['gets'].pop()
        self.invalid()
    def test_unauthorized_binding(self):
        self.journal[1][2]['image']='different'
        self.invalid()

if __name__=='__main__':unittest.main()