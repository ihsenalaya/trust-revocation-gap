"""Negative software tests, no experimental observations."""
import base64, json, sys, unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
sys.path.insert(0,str(Path(__file__).parent.resolve()))
import receipts as r

def b64(x):
    return base64.b64encode(x).decode()
def enc(o):
    return json.dumps(o, separators=(',',':')).encode()


class Evidence(unittest.TestCase):
    def setUp(self):
        ctrl, self.key, src = [Ed25519PrivateKey.generate() for _ in range(3)]
        pub=lambda k:b64(k.public_key().public_bytes_raw())
        cfg=dict.fromkeys(r.FIELDS,'x')
        cfg.update(PublicKeyB64=pub(ctrl),SourceKeyB64=pub(src),Image='x@sha256:'+'1'*64,Backend='C')
        bind={'Backend':'C','Image':cfg['Image'],'AssessmentUID':'ata','WorkloadUID':'deploy','SpecHash':'1'*64}
        d=dict(Binding=bind,Generation=7,Version=2,Issued='2026-01-01T00:00:00Z',
               Decided='2026-01-01T00:00:01Z',Expires='2026-01-01T00:00:10Z',
               Digest='2'*64,KeyPin=r.sha(enc(cfg['SourceKeyB64'])),State='REVOKED',Action='quarantine')
        raw=enc(d)
        sig=ctrl.sign(b'TRG32/decision/v1\n'+r.scope_hash(cfg).encode()+b'\n'+raw)
        self.ss=dict(uid=cfg["JournalUID"],rv='rv',data=dict(record=raw.decode(),signature=b64(sig)),anchor=raw.decode())
        self.cfg=cfg
        idem=dict(node='n',boot_id='boot',assessment_uid='ata',workload_uid='deploy',pod_uid='pod',
                  runtime_sha256='1'*64,object_sha256='2'*64,image=cfg['Image'],anchor_uid='a',
                  decision_uid='d',cgroup_id=133,app_cgroup_id=134,session='s',run='test')
        self.inventory=dict(idem,agent_key=pub(self.key),prev_sha256=r.ZERO,index=0,seq=0,
                            generation_floor=6,record_floor='0'*64)
        self.kid=r.sha(self.key.public_key().public_bytes_raw())
        self.d=dict(idem,**dict.fromkeys(r.COUNTERS,0),schema=r.SCHEMA,scope_sha256=r.scope_hash(cfg),
                    key_id=self.kid,backend='C',record_sha256=r.sha(raw),generation=7,
                    allow=False,pending=False,applied=True,active_lo_ns=4,active_hi_ns=5,
                    received_mono_ns=3,requested_mono_ns=2)
        self.captures=[]
        h=r.ZERO
        for i in [1,2]:
            t=r.ns(d['Decided'])+i*r.NS
            payload=dict(self.d,index=i,seq=i,prev_sha256=h,mono_ns=i*r.NS,boot_ns=i*r.NS,
                         utc_ns=t,mono_lo_ns=i*r.NS-1,mono_hi_ns=i*r.NS)
            line=self.sign(payload)
            h=r.sha(line.encode())
            self.captures.append(dict(line=line,utc_lo_ns=t+100,utc_hi_ns=t+200,snapshot=self.ss))
        self.seal=dict(lost=0,restarts=0,index=2,events=2,last_sha256=h)

    def sign(self,d):
        p=enc(d)
        return enc(dict(schema=r.SCHEMA,key_id=self.kid,payload=b64(p),signature=b64(self.key.sign(p)))).decode()

    def check(self):
        return r.stream(self.cfg,self.inventory,self.captures,self.seal)

    def test_valid(self):
        self.assertEqual(len(self.check()),2)

    def test_edited_payload(self):
        cap=self.captures[-1]
        m=json.loads(cap['line'])
        m['payload']=b64(r.b64(m['payload'])+b' ')
        cap['line']=enc(m).decode()
        with self.assertRaises(InvalidSignature): self.check()

    def test_controller_tamper(self):
        self.ss['data']['signature']=b64(bytes(64))
        with self.assertRaises(InvalidSignature): self.check()

    def test_loss(self):
        self.seal['lost']=1
        with self.assertRaises(ValueError): self.check()

    def test_truncation(self):
        self.captures.pop()
        with self.assertRaises(ValueError): self.check()

    def test_age(self):
        self.captures[1]['utc_hi_ns']+=3*r.NS
        self.captures[1]['utc_lo_ns']+=3*r.NS
        with self.assertRaisesRegex(ValueError,'stale'): self.check()

    def test_resigned_invalid(self):
        last=self.captures[-1]
        d=r.unpack(r.b64(json.loads(last['line'])['payload']))
        for k,v in dict(index=1,seq=1,prev_sha256=r.ZERO,pod_uid='new',cgroup_id=1002,boot_id='later',
                        runtime_sha256='8'*64,allow=True,applied=False,generation=6,mono_ns=0,
                        session='other',scope_sha256=r.ZERO,ingress_drops=-1).items():
            with self.subTest(field=k):
                last['line']=self.sign({**d,k:v})
                self.seal['last_sha256']=r.sha(last['line'].encode())
                with self.assertRaises(ValueError): self.check()

    def test_floor(self):
        self.inventory['generation_floor']=8
        with self.assertRaises(ValueError): self.check()


if __name__=='__main__':
    unittest.main()
