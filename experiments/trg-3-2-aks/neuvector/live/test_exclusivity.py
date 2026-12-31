"""Local synthetic regressions only. No cluster calls, files or experiment rows."""
from pathlib import Path
import sys,unittest,copy,json
sys.path.insert(0,str(Path(__file__).resolve().parent))
import pair, test_live
from pair import pack,decode,S

def fixture():
    doc=test_live.case()
    doc["policy_scope"]="hc-deny-v1"
    files={"cni.log":b"\n","cni-end.log":b""}
    for role in (*pair.POD_FIELDS,"target"):
        row=dict(role=role,uid="synthetic-"+role,namespace=doc["ns"] if role=="target" else doc["sys"],
                 name="target-a-b" if role=="target" else doc["run"]+"-"+role,campaign_label=None)
        for stage in ("start","id"):files[role+"."+stage+".json"]=pack(row)
    for key in ["anchors"]+[space+"-"+t for space in (doc["ns"],doc["sys"]) for t in ("np","hc")]:
        payload=dict(metadata=dict(resourceVersion="list"),items=[])
        files[key+".window.json"]=pack(dict(begin=S,end=86*S))
        files[key+".events.jsonl"]=b""
        if key.endswith("-np"):
            space=key[:-3]
            payload["items"]=[dict(spec=pair.HC_SPEC,metadata=dict(name="hc-deny",namespace=space,
                      uid="ffffffff-ffff-ffff-ffff-fffffffffff"+space[-1].replace("u","0"),resourceVersion="opaque_7"))]
            for stage,i in (("initial",1),("before",2),("after",87)):
                files[stage+"/utc.json"]=pack(i*S)
                files[stage+"/"+space+".json"]=pack(payload)
                files[stage+"/"+space+".pin.json"]=pack(pair.hc_pin(payload,space))
        files[key+".snapshot.json"]=pack(payload)
    files["anchors.events.jsonl"]=b'{"type":"ADDED"}\n'
    return files,doc

class Exclusivity(unittest.TestCase):
    def test_strict_pin(self):
        files,doc=fixture()
        self.assertEqual(len(pair.filters(files,doc,4*S)),64)
        for stage in ("initial","before","after"):
            for mutation in ("uid","resourceVersion","name","spec","duplicate"):
                name=stage+"/"+doc["ns"]+".json"
                row=decode(files[name])
                if mutation=="duplicate":row["items"]*=2
                elif mutation=="spec":row["items"][0]["spec"]["podSelector"]={}
                else:row["items"][0]["metadata"][mutation]="changed"
                self.assertRaises(ValueError,pair.filters,{**files,name:pack(row)},doc,4*S)

    def test_coverage(self):
        files,doc=fixture()
        for space in (doc["ns"],doc["sys"]):
            for suffix in ("-np","-hc"):
                for event in ("ADDED","MODIFIED","DELETED","ERROR"):
                    f={**files,space+suffix+".events.jsonl":pack(dict(type=event))+b"\n"}
                    self.assertRaises(ValueError,pair.filters,f,doc,4*S)
                f={**files,space+suffix+".window.json":pack(dict(begin=S,end=83*S))}
                self.assertRaises(ValueError,pair.filters,f,doc,4*S)
            name=space+"-hc.snapshot.json"
            row=decode(files[name])
            row["items"].append(dict(uid="foreign",name="target-a-b",link="else"))
            self.assertRaises(ValueError,pair.filters,{**files,name:pack(row)},doc,4*S)
        self.assertRaises(ValueError,pair.filters,{**files,"cni-end.log":b"ciliumnetworkpolicies.cilium.io"},doc,4*S)

    def test_selected(self):
        files,doc=fixture()
        for role in (*pair.POD_FIELDS,"target"):
            d=copy.deepcopy(doc)
            obj=d[role] if role!="target" else next(x for x in d["setup"] if x["kind"]=="Deployment")["spec"]["template"]
            obj["metadata"]["labels"]["trg.campaign/id"]="trg31-hc"
            self.assertRaises(ValueError,pair.filters,files,d,4*S)
            for stage in ("start","id"):
                name=role+"."+stage+".json"
                row=decode(files[name])
                row["campaign_label"]="trg31-hc"
                self.assertRaises(ValueError,pair.filters,{**files,name:pack(row)},doc,4*S)

if __name__=="__main__":unittest.main()
