"""Offline contract tests. No network, transport invocation, Pods, mounts or host writes."""
import base64
import json
from pathlib import Path
import sys
import unittest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import withdraw as w
import resume as p

def b64(b):
    return base64.b64encode(b).decode("ascii")

def actor(attempt):
    key=Ed25519PrivateKey.generate()
    raw=key.public_key().public_bytes_raw()
    cfg=dict(agent_public=b64(raw),signer_public=b64(b"a"*32),decision_public=b64(b"d"*32),
             images=dict(agent="fixture.invalid"+p.PENDING,probe="fixture.invalid/example"),run=p.RUN)
    inv=dict(nodes=["node-a","node-b"],boots=["a","b"],cluster_uid="lab",namespace_uid="protected",journal_uid="journal")
    env=[dict(name="TRG32_RUN",value=attempt),dict(name="TRG32_TARGET_POD_UID",value="target")]
    obj=dict(metadata=dict(name=p.RUN+"-agent",uid="actor"),spec=dict(containers=[dict(image=cfg['images']['agent'],env=env)]))
    created=b''.join(p.encoded(dict(uid=name,name=p.RUN+"-"+role,target_uid="target")) for name,role in
                     [("actor","agent"),("holder","retire")])
    chain=[]
    previous="0"*64
    for i in [1,2]:
        body=p.encoded(dict(schema="trg32-agent/v1",key_id=p.sha(raw),seq=i,index=i,prev_sha256=previous,
             scope_sha256=p.r.scope(cfg,inv),session="boot-test",run=attempt,backend="C",node="node-a",boot_id="a",pod_uid="target"))
        env=p.encoded(dict(key_id=p.sha(raw),schema='trg32-agent/v1',payload=b64(body),signature=b64(key.sign(body))))
        chain.append(env)
        previous=p.sha(env.rstrip())
    return {"agent.json":p.encoded(obj),"agent-created.jsonl":created,"agent.jsonl":b"".join(chain)},cfg,inv

class PendingTests(unittest.TestCase):
    def test_signed_run_distinct_from_arm_scope(self):
        for who in [p.C06,p.C07]:
            files,cfg,inv=actor(who)
            w.signed_session(files,cfg,inv,who,"target")
            for attempt,uid in [(p.RUN,"target"),(who,"another")]:
                with self.assertRaises(ValueError):
                    w.signed_session(files,cfg,inv,attempt,uid)
            agent=json.loads(files["agent.json"])
            agent["metadata"]["uid"]="foreign"
            files["agent.json"]=p.encoded(agent)
            with self.assertRaises(ValueError):
                w.signed_session(files,cfg,inv,who,"target")

    def test_chain(self):
        files,cfg,inv=actor(p.C06)
        first,last=files["agent.jsonl"].splitlines(keepends=True)
        for log in (last+first,first+first,last,first.rstrip(),b"",
                    first+p.encoded(dict(json.loads(last),signature=b64(b"z"*64)))):
            with self.assertRaises((ValueError,InvalidSignature)):
                w.signed_session(dict(files,**{"agent.jsonl":log}),cfg,inv,p.C06,"target")
        inv['nodes'].reverse()
        with self.assertRaises(ValueError):
            w.signed_session(files,cfg,inv,p.C06,"target")

    def test_transport(self):
        tr=w.scoped(w.PILOT/'transport_pending.py','fragment_reader')
        for n in (6,7):
            reader=tr.make(n)[2]
            row=dict(kind="trg32-private-tgz",name="trg32-pilot-c-%02d-archive-0"%n,namespace="trg31-system",
                     uid="-".join(["1"*8,"2222","4333","8444","5"*12]),index=0,parts=1,sha256="a"*64)
            self.assertEqual(reader.records(p.encoded(row)),[row])
            for bad in (p.RUN, p.C06 if n==7 else p.C07):
                with self.assertRaises(ValueError):
                    reader.records(p.encoded(dict(row,name=bad+"-archive-0")))
        with self.assertRaises(ValueError):
            w.c.checked_digest(b"one",[p.sha(b"one"),p.sha(b"two")])

    def test_isolated_inventory(self):
        for attempt,count,gate in ((p.C06,3,2),(p.C07,1,1)):
            data=w.retained(attempt)
            code=data["inspect_pins.py"].decode()
            self.assertIn("folder.get('count')=="+str(count),code)
            self.assertIn("gates['count']=="+str(gate),code)
            self.assertIn("local.get('count')==6",code)
            self.assertIn("trg31_ingress_prog",code)
            self.assertIn("trg31_egress_prog",code)
            for name in ("inspect.sh","access.sh"):
                script=data[name].decode()
                self.assertIn(attempt,script)
                self.assertIn(p.PENDING,script)
                self.assertIn("not-certified",script)
                self.assertIn(p.sha(data["inspect_pins.py"]),script)
                self.assertNotIn("delete namespace",script)
                self.assertNotIn("bash retire.sh",script)
            self.assertIn("INSPECT_B_SHA256",data["access.sh"].decode())
            if attempt==p.C07:
                self.assertIn("select(.replicas==1)",data["access.sh"].decode())
        with self.assertRaises(ValueError):
            w.retained(p.C05)

if __name__=="__main__":
    unittest.main()
