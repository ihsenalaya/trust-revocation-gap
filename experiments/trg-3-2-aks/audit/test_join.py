"""Synthetic signed unit tests only. No cluster, deployment or campaign input."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).parent.resolve()))
import join
import receipts as r
import test_receipts
from test_receipts import enc,b64,Ed25519PrivateKey


BASE=r.ns('2026-01-01T00:00:00Z')
MS=10**6


def utc(ms):
    return [BASE+ms*MS,BASE+ms*MS+100]


class Joined(unittest.TestCase):
    def setUp(self):
        self.base=test_receipts.Evidence()
        self.base.setUp()
        self.cfg=self.base.cfg
        self.who=self.base.inventory
        self.ctrl=Ed25519PrivateKey.generate()
        self.cfg['PublicKeyB64']=b64(self.ctrl.public_key().public_bytes_raw())
        self.who.update(generation_floor=5)
        self.records={}
        for g,sec in ((6,1),(7,2),(8,4)):
            rec=r.unpack(self.base.ss['anchor'].encode())
            rec.update(Generation=g,Version=g,Decided=f'2026-01-01T00:00:0{sec}Z')
            if g!=7:
                rec.update(State='TRUSTED',Action='')
            body=enc(rec)
            sig=self.ctrl.sign(b'TRG32/decision/v1\n'+r.scope_hash(self.cfg).encode()+b'\n'+body)
            self.records[g]=dict(uid=self.cfg['JournalUID'],rv=str(g),
                    data=dict(record=body.decode(),signature=b64(sig)),anchor=body.decode())
        self.peer=dict(pod_uid='other',cgroup_id=223,app_cgroup_id=224,runtime_sha256='e'*64)
        self.caps=[]
        self.rows=[]
        self.probes=[]
        self.source={k:self.who[k] for k in join.POD_FIELDS+('run','image','node','boot_id')}
        self.source.update(observer_key_id='f'*64,decision_utc=utc(2000),runtime_alive=True,
                           clock_samples=481,clock_span_ns=500,lost=0,probes=self.probes)
        self.pins=dict(observer_key_id='f'*64,n_per_flow=7,max_gap_ns=800*MS)
        self.setup()

    def setup(self,multi=False,restore=False):
        self.rows=[]
        self.probes.clear()
        if multi:
            self.who['peers']=[self.peer]
        def add(g,ms,updated,other,counts):
            d=dict(self.base.d)
            d.update(scope_sha256=r.scope_hash(self.cfg),record_sha256=r.sha(self.records[g]['anchor'].encode()),
                     generation=g,updated=updated,allow=g!=7,expired=False,deadline_boot_ns=10*r.NS,
                     **dict.fromkeys(r.COUNTERS,counts))
            if other:d.update(self.peer)
            decided=(1 if g==6 else 2 if g==7 else 4)*r.NS
            activation=decided+100*MS
            d.update(decided_at_ns=BASE+decided,expires_at_ns=BASE+10*r.NS,
                     active_lo_ns=activation,active_hi_ns=activation+100,
                     requested_mono_ns=activation-500,received_mono_ns=activation-200,
                     utc_ns=BASE+ms*MS,mono_ns=ms*MS,boot_ns=ms*MS,
                     mono_lo_ns=ms*MS-1,mono_hi_ns=ms*MS)
            if updated and not other and g>=7:
                phase=dict(generation=g,record_sha256=d['record_sha256'],activation_mono=[activation,activation+100],
                           active_utc=[BASE+activation,BASE+activation+101])
                if g==7:
                    self.source.update(phase)
                    self.pins['record_sha256']=d['record_sha256']
                else:
                    self.source['restoration']=phase
                    self.pins['restore_record_sha256']=d['record_sha256']
            self.rows.append(d)
            return d
        add(6,1400,True,False,0)
        if multi:add(6,1500,True,True,100)
        self.source['start']=add(7,2110,True,False,1)
        if multi:add(7,2200,True,True,101)
        self.source['end']=add(7,3750,False,False,10)
        if restore:
            add(8,4110,True,False,10)
            add(8,4700,False,False,10)
            self.pins['n_per_flow']=8
        self.source.update({k:{c:self.source[k][c] for c in r.COUNTERS} for k in ('start','end')})
        for i,k in enumerate(sorted(join.FLOWS)):
            for seq,ms in enumerate([1900,2200,2460,2720,2980,3240,3500]+([4200] if restore else [])):
                echo=k[0]=='witness' or seq in (0,7)
                name=f'{i}-{seq}'
                self.probes.append(dict(id=name,seq=seq,flow=k,sent=utc(ms),done=utc(ms+15),
                    session=str(i) if k[2]=='established' else name,reconnected=False,syn_seen=True,
                    result='echo' if echo else 'timeout',received_at_peer=echo,
                    received_utc=utc(ms+5) if echo else None,peer_id=name if echo else None))

    def seal(self):
        self.caps=[]
        prev=r.ZERO
        for seq,row in enumerate(self.rows,1):
            line=self.base.sign(dict(row,prev_sha256=prev,seq=seq,index=seq))
            prev=r.sha(line.encode())
            self.caps.append(dict(line=line,snapshot=self.records[row['generation']],
                         utc_lo_ns=row['utc_ns']+1,utc_hi_ns=row['utc_ns']+2))
        self.tail=dict(index=seq,events=seq,lost=0,restarts=0,last_sha256=prev)

    def verify(self,reseal=True):
        if reseal:self.seal()
        who,source,caps=map(enc,(self.who,self.source,self.caps))
        pins=dict(self.pins,identity_sha256=r.sha(who),capture_sha256=r.sha(caps),external_sha256=r.sha(source))
        return join.evaluate(self.cfg,who,caps,self.tail,source,pins)

    def delivery(self,result='timeout',with_time=True):
        p=self.probes[1]
        p.update(result=result,peer_id=p['id'],received_at_peer=True,
                 received_utc=utc(2205) if with_time else None)
        return p

    def test_baseline(self):
        self.assertEqual(self.verify()['verdict'],'confirmed')

    def test_all_outcomes_with_receipt(self):
        for result in ('echo','timeout','reset'):
            with self.subTest(result=result):
                self.delivery(result)
                out=self.verify()
                self.assertEqual(out['verdict'],'failed',out)
                self.assertEqual(out['counts']['post_activation_deliveries'],1)

    def test_timeout_without_time_before_end(self):
        self.delivery(with_time=False)
        self.assertEqual(self.verify()['verdict'],'failed')

    def test_timeout_without_echo_id(self):
        p=self.delivery(with_time=False)
        p['peer_id']=None
        self.assertEqual(self.verify()['verdict'],'failed')

    def test_wrong_peer(self):
        self.delivery()['peer_id']="other"
        self.assertEqual(self.verify()['verdict'],'inconclusive')

    def test_inflight_reply(self):
        p=self.probes[1]
        p.update(sent=utc(2090),received_at_peer=True,peer_id=p['id'],received_utc=utc(2105),result='echo')
        out=self.verify()
        self.assertEqual(out['counts']['inflight_replies_after_t2'],1)
        self.assertEqual(out['counts']['inflight_deliveries_after_t2'],1)
        self.assertNotIn('post_activation_deliveries',out['counts'])

    def test_overlap_t2(self):
        self.probes[1]['sent']=utc(2100)
        out=self.verify()
        self.assertEqual(out['verdict'],'inconclusive',out)

    def test_overlap_t0(self):
        self.source['decision_utc']=utc(2100)
        self.assertEqual(self.verify()['verdict'],'inconclusive')

    def test_t2_disjoint(self):
        self.source['active_utc']=utc(2110)
        self.assertEqual(self.verify()['verdict'],'inconclusive')

    def test_t2_wrong_active_mono(self):
        self.source['activation_mono'][1]+=10
        self.assertEqual(self.verify()['verdict'],'inconclusive')

    def test_signed_receipt_time_order(self):
        self.rows[1]['received_mono_ns']+=500
        self.assertEqual(self.verify()['verdict'],'inconclusive')

    def test_signed_decision_clock(self):
        self.rows[1]['decided_at_ns']+=500
        self.assertEqual(self.verify()['verdict'],'inconclusive')

    def test_interleaved(self):
        self.setup(multi=True)
        out=self.verify()
        self.assertEqual(out['verdict'],'confirmed',out)

    def test_interleaved_gap(self):
        self.setup(multi=True)
        self.seal()
        del self.caps[1]
        self.tail['events']-=1
        self.assertEqual(self.verify(False)['verdict'],'inconclusive')

    def test_other_pod_signature_tamper(self):
        self.setup(multi=True)
        self.seal()
        e=r.unpack(self.caps[1]['line'].encode())
        e['signature']=b64(bytes(64))
        self.caps[1]['line']=enc(e).decode()
        self.assertEqual(self.verify(False)['verdict'],'inconclusive')

    def test_peer_regression(self):
        for k,v in (('ingress_syn_drops',0),('app_cgroup_id',9999),('boot_id','other')):
            with self.subTest(field=k):
                self.setup(multi=True)
                self.rows[3][k]=v
                self.assertEqual(self.verify()['verdict'],'inconclusive')

    def test_unregistered_pod(self):
        self.setup(multi=True)
        self.who['peers']=[]
        self.assertEqual(self.verify()['verdict'],'inconclusive')

    def test_restore(self):
        self.setup(multi=True,restore=True)
        out=self.verify()
        self.assertEqual(out['verdict'],'confirmed',out)
        self.assertEqual(out['counts']['restored_echoes'],4)

    def test_restore_missing_proof(self):
        self.setup(restore=True)
        self.source.pop('restoration')
        self.assertEqual(self.verify()['verdict'],'inconclusive')

    def test_timeout_before_restore(self):
        self.setup(restore=True)
        self.delivery()
        self.assertEqual(self.verify()['verdict'],'failed')

    def test_late_arrival_after_restore(self):
        self.setup(restore=True)
        p=self.delivery()
        p['received_utc']=utc(4300)
        out=self.verify()
        self.assertEqual(out['verdict'],'inconclusive')
        self.assertEqual(out['counts']['delivery_after_reauthorization'],1)

    def test_timeout_missing_peer_time_with_restore(self):
        self.setup(restore=True)
        self.delivery(with_time=False)
        self.assertEqual(self.verify()['verdict'],'inconclusive')

    def test_witness_loss_independent(self):
        p=next(x for x in self.probes if x['flow'][0]=='witness')
        p['result']='reset'
        self.seal()
        self.tail['lost']=1
        self.assertEqual(self.verify(False)['verdict'],'failed')

    def test_peer_arrival_after_end(self):
        self.delivery()['received_utc']=utc(4000)
        self.assertEqual(self.verify()['verdict'],'inconclusive')

    def test_global_bundle_larger_than_one_envelope(self):
        self.setup(multi=True)
        for t in range(2500,2550):
            x=dict(self.rows[-2])
            x.update(updated=False,utc_ns=BASE+t*MS,mono_ns=t*MS,boot_ns=t*MS,
                     mono_lo_ns=t*MS-1,mono_hi_ns=t*MS)
            self.rows.insert(-1,x)
        out=self.verify()
        self.assertGreater(len(enc(self.caps)),65536)
        self.assertEqual(out['verdict'],'confirmed',out)

    def test_preserve_observed_failure_with_loss(self):
        self.delivery()
        self.source['lost']=1
        self.probes.pop()
        out=self.verify()
        self.assertEqual(out['verdict'],'failed')
        self.assertTrue(out['issues'])


if __name__=='__main__':
    unittest.main()
