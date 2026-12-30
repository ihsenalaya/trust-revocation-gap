"""In-memory checks for a narrowly scoped recovery. Never open a socket."""
from pathlib import Path
import copy,sys,unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import abort_channels as m

def catalog():
    items=[]
    evidence=[]
    for i,name in enumerate(sorted(m.NAMES),1):
        uid=f"00000000-0000-4000-8000-{i:012d}"
        item=dict(metadata=dict(namespace=m.NS,name=name,uid=uid,resourceVersion=str(i)),data={"t":"dummy"})
        items.append(item)
        evidence.append(dict(name=name,uid=uid,rv=str(i),sha256=m.sha(m.pack(item))))
    return evidence,dict(apiVersion="v1",kind="ConfigMapList",metadata={"resourceVersion":"42"},items=items)

class Recovery(unittest.TestCase):
    def test_scoped(self):
        e,x=catalog()
        todo=m.deletes(e,m.parse(m.pack(x)))
        self.assertEqual(len(todo),160)
        for obj,(path,body) in zip(e,todo):
            self.assertEqual(path,m.BASE+"/"+obj["name"])
            self.assertEqual(m.decode(body),dict(apiVersion="v1",kind="DeleteOptions",
                preconditions=dict(uid=obj["uid"],resourceVersion=obj["rv"])))
    def test_residual_recovery(self):
        e,x=catalog()
        x["items"]=x["items"][-3:]
        self.assertEqual(len(m.deletes(e,m.parse(m.pack(x)))),3)
        x["items"]=[]
        self.assertEqual(m.deletes(e,m.parse(m.pack(x))),[])
        with self.assertRaises(m.a.Reject):m.deletes(e[:-1],{})
    def test_metadata(self):
        for bad in (dict(namespace="other"),dict(name="trg31-anchor-p3-01-00"),dict(ownerReferences=[{}]),
                    dict(finalizers=["foreign"]),dict(deletionTimestamp="pending"),dict(uid="bad"),dict(resourceVersion="")):
            _,x=catalog()
            x["items"][0]["metadata"].update(bad)
            with self.assertRaises(m.a.Reject):m.parse(m.pack(x))
    def test_mutation(self):
        for key in ("uid","resourceVersion","data"):
            e,x=catalog()
            y=x["items"][0]
            if key=="data":y["data"]={"t":"other"}
            else:y["metadata"][key]="-".join(("1"*8,"2"*4,"4333","8444","5"*12))
            with self.assertRaisesRegex(m.a.Reject,"drift"):m.deletes(e,m.parse(m.pack(x)))
    def test_foreign_or_missing(self):
        e,x=catalog()
        x["metadata"]["continue"]="page"
        with self.assertRaises(m.a.Reject):m.parse(m.pack(x))
        del x["metadata"]["continue"]
        x["items"].append(x["items"][0])
        with self.assertRaises(m.a.Reject):m.parse(m.pack(x))
        with self.assertRaises(m.a.Reject):m.prepare(lambda i,p:b"{}",b"{}","f"*64)
        with self.assertRaises(m.a.Reject):m.commands(lambda i,p:b"a" if i else b"b",b"{}","f"*64,m.PRIOR,"b"*64)
    def test_failure_identity(self):
        d=dict(id="p3-01-80-2",attempt=1,rank=2,outcome="invalid",complete=False,
               error="readiness",measurement_started=False,previous_sha256=m.PRIOR,operator_exit=0,incident="")
        m.expected_failure(d,dict(complete=True))
        for bad in (dict(complete=True),dict(rank=3),dict(measurement_started=True),
                    dict(operator_exit=1),dict(attempt=2),dict(error="clock"),dict(previous_sha256="b"*64)):
            with self.assertRaises(m.a.Reject):m.expected_failure(dict(d,**bad),dict(complete=True))

if __name__=="__main__":unittest.main()
