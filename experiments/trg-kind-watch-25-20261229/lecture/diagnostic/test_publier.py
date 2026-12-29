"""Maquettes sans accès au laboratoire. Exerce uniquement le lecteur indépendant."""
import copy
import contextlib
import io
import importlib.util
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("publier",Path(__file__).with_name("publier.py"))
audit=importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)
S=audit.NS


def fixture():
    digest="b"*64
    objects=dict(pods=["U1","U2"],deployments=["U3"],replicasets=["U4"],ceps=["U5","U6"])
    doc=dict(schema="diagnostic-watch/1",protocol=digest,program=digest,watch=digest,live=digest,
             manifest=digest,image="sha256:"+digest,journal_before=digest,journal_after=digest,
             agents=True,preflight=True,removed=True,objects=objects,server="U1",client="U2",cycles=[],
             http=[dict(seq=i,start=i*S,end=i*S+4,ok=True) for i in range(60)])
    for i,mode in enumerate(audit.MODES):
        first=(1+20*i)*S
        boundary=first+4*S+10000
        signal=boundary+10
        case=dict(mode=mode,start=first,boundary=boundary,signal=signal,joined=signal+5*S,streams={},gate={},cut={})
        if mode=="rupture":
            case["cut"]=dict(status=200,connected_ns=first+100,shutdown_ns=first+200)
        else:
            case["policy"]=dict(first_ns=first+S+300,start_ns=first+S+400,stop_ns=first+3*S,
                                removed_ns=first+3*S+10,uid="U7",created="R30",patched="R31")
            case["gate"]=dict(seq=0,end_ns=first+4*S,enter_ns=boundary-300,gate_ns=boundary-50,
                              release_ns=signal+5,durable_ns=signal+8 if mode=="persistance" else boundary-98,
                              exit_ns=signal+10)
        for key in audit.KEYS:
            expected=objects.get(key,[])
            initial=[] if not i else expected
            events=[dict(kind="ADDED",uid=u,rv="R"+str(2+j)) for j,u in enumerate(expected) if not i]
            if key=="policies" and mode!="rupture":
                events=[dict(kind="ADDED",uid="U7",rv="R30"),dict(kind="MODIFIED",uid="U7",rv="R31",patched=True),
                        dict(kind="DELETED",uid="U7",rv="R32")]
            part=dict(start=first,end=first+4*S,duration=4*S,rc=0,seq=0,rv="R1",error=None,
                      events=events,final=False,signal=None)
            last=dict(start=signal+100,end=signal+100+4*S,duration=4*S,rc=0,seq=1,
                      rv=events[-1]["rv"] if events else "R1",error=None,events=[],final=True,signal=signal)
            stream=dict(initial="R1",before=initial,after=expected,parts=[part,last],reported=last["end"]-boundary)
            if key=="policies" and mode=="rupture":
                part.update(rc=1,error="IncompleteRead",end=first+300,duration=300)
                stream.update(parts=[part],reported=None)
            case["streams"][key]=stream
        doc["cycles"].append(case)
    return doc


class Tests(unittest.TestCase):
    def setUp(self):
        self.data=fixture()

    def test_eight(self):
        streams,stats=audit.verify(self.data)
        self.assertEqual(len(streams),24)
        self.assertEqual(len(stats),2)
        self.assertEqual(len(audit.negatives(self.data)),11)

    def test_replay(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()):
            one,two=Path(tmp)/"one",Path(tmp)/"two"
            audit.render(self.data,one)
            audit.main(["--public",str(one/"observations.json"),str(two)])
            self.assertEqual({f.name:f.read_bytes() for f in one.iterdir()},
                             {f.name:f.read_bytes() for f in two.iterdir()})

    def test_connection_loss_not_hidden(self):
        self.data["cycles"][2]["streams"]["policies"]["parts"][0].update(rc=0,error=None)
        with self.assertRaises(ValueError):
            audit.verify(self.data)

    def test_stop_not_before_flush(self):
        case=self.data["cycles"][1]
        case["gate"]["durable_ns"]=case["signal"]-1
        with self.assertRaises(ValueError):
            audit.verify(self.data)

    def test_traffic(self):
        self.data["http"]=[]
        with self.assertRaises(ValueError):
            audit.verify(self.data)

    def test_foreign_object_or_changed_journal(self):
        for key,value in (("journal_after","c"*64),("client","U6"),("removed",False)):
            data=copy.deepcopy(self.data)
            data[key]=value
            with self.assertRaises(ValueError):
                audit.verify(data)


if __name__=="__main__":
    unittest.main()

