"""In-memory checks of sealed pair selection, links and global completeness."""
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import test_http as T
import http_review as M
import http_plan as H
from plan import S,pack,sha


class TestPair(unittest.TestCase):
    def manifest(self,n):
        self.payload={}
        self.overlap=self.reuse=False
        positions=[x for x in H.positions() if n is None or x["pair"]==n]
        conditions=dict(profile=H.PROFILE,nodes=["a","b"],image="test@sha256:"+"1"*64,
                        cni_sha256="2"*64,probe_sha256="3"*64)
        root=dict(conditions,conditions=conditions,conditions_sha256=sha(pack(conditions)),
                  plan_sha256=sha(pack(H.plan())),campaign="software-test",scope="approved-lab-only",
                  engines=dict(TRG32="a"*64,NeuVector="b"*64),backend="C",arms=[])
        if n is not None:root["pair"]=n
        self.index="index.json" if n is None else f"index-pair-{n:02d}.json"
        for x in positions:
            entries={}
            for name in ("evidence.json","controller.jsonl","http.jsonl","guards.jsonl","adapter.jsonl"):
                if name=="adapter.jsonl" and (x["arm"]!="NeuVector" or x["stimulus"]=="control"):
                    continue
                value=pack(dict(id=x["id"],file=name))
                self.payload[x["id"]+"/"+name]=value
                entries[name]=sha(value)
            root["arms"].append(dict(id=x["id"],files=entries))
        return root

    def replay(self,doc,n):
        # The existing suites exercise the engine and HTTP proofs separately.
        # This suite replaces the storage transport and per-arm engine only.
        index=pack(doc)
        def read(roots,name):
            if name==self.index:return index
            return self.payload[name]
        def arm(get,p,pos,root):
            for name in ("evidence.json","controller.jsonl","http.jsonl","guards.jsonl"):
                get(name)
            if pos["arm"]=="NeuVector" and pos["stimulus"]=="quarantine":
                get("adapter.jsonl")
            start=(100*pos["pair"]*2+(0 if self.overlap else 100*pos["order"]))*S
            values=M.http(*T.sample(pos,pos["stimulus"]=="quarantine"))
            values.update(total_cpu_ns=200,peak_sum_rss_bytes=50)
            return values,start,start+80*S,{"same" if self.reuse else pos["id"]}
        with patch.object(M.old,"read_pair",read),patch.object(M,"arm",arm),patch.object(M,"reader",return_value=T.P):
            return M.replay(HERE,HERE.parent,sha(index),None,pair=n)

    def test_complete_pairs_include_controls(self):
        for n in range(1,9):
            rows,pairs=self.replay(self.manifest(n),n)
            self.assertEqual(len(rows),2)
            self.assertEqual(len(pairs),1)
            self.assertEqual(pairs[0]["pair"],n)
            self.assertEqual(rows[0]["pair_index_sha256"],rows[1]["pair_index_sha256"])
            self.assertEqual(pairs[0]["stimulus"],"control" if n in (4,6) else "quarantine")
            self.assertEqual(pairs[0]["nv_minus_trg_confirmed_lo_ns"] is None,n in (4,6))

    def test_global(self):
        doc=self.manifest(None)
        x,y=self.replay(doc,None)
        self.assertEqual((len(x),len(y)),(16,8))
        doc["arms"].pop()
        with self.assertRaises(ValueError):self.replay(doc,None)

    def test_order_and_membership(self):
        for change in (lambda x:x.pop(),lambda x:x.reverse(),lambda x:x.append(x[0]),
                       lambda x:x.__setitem__(1,x[0]),lambda x:x[1].update(id="nv32h-03-2")):
            doc=self.manifest(1)
            change(doc["arms"])
            with self.assertRaises(ValueError):self.replay(doc,1)

    def test_foreign_or_unsealed_pair(self):
        doc=self.manifest(4)
        for k,v in (("pair",6),("plan_sha256","0"*64),("backend","B")):
            with self.assertRaises(ValueError):self.replay(dict(doc,**{k:v}),4)
        for n in (0,9,True,1.1):
            with self.assertRaises(ValueError):self.replay(doc,n)

    def test_controller_evidence_and_unexpected_action(self):
        doc=self.manifest(1)
        doc["arms"][1]["files"].pop("adapter.jsonl")
        with self.assertRaises(ValueError):self.replay(doc,1)
        doc=self.manifest(4)
        doc["arms"][1]["files"]["adapter.jsonl"]="f"*64
        with self.assertRaises(ValueError):self.replay(doc,4)

    def test_missing_pins_or_changed_content(self):
        for k in ("controller.jsonl","guards.jsonl","http.jsonl","evidence.json"):
            doc=self.manifest(1)
            doc["arms"][0]["files"].pop(k)
            with self.assertRaises(ValueError):self.replay(doc,1)
            doc=self.manifest(1)
            self.payload["nv32h-01-2/"+k]+=b"!"
            with self.assertRaises(ValueError):self.replay(doc,1)

    def test_identity_and_time(self):
        doc=self.manifest(8)
        self.overlap=True
        with self.assertRaises(ValueError):self.replay(doc,8)
        self.overlap=False
        self.reuse=True
        with self.assertRaises(ValueError):self.replay(doc,8)


if __name__=="__main__":
    unittest.main()
