"""Exercise the remote Bash reader offline with fixed JSON fixtures only."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import transfer
import test_guard
import test_paths
from guard import p

FAKE=r'''
import json,sys
d=json.load(open("fixture.json"))
args=sys.argv[3:]
ns=None
if args[0]=="-n":
    ns=args[1]
    args=args[2:]
verb,resource,*tail=args
if verb=="logs":
    open("log-attempt","a").write(resource+"\n")
    for row in d["logs"][resource.split("-")[-1]]:
        print(json.dumps(row))
    sys.exit(0)
assert verb=="get"
key={"ciliumclusterwidenetworkpolicies":"clusterwide","networkpolicies":"policies",
     "ciliumnetworkpolicies":"cilium","pods":"pods","services":"services",
     "endpointslices":"slices","serviceaccount":"accounts","pod":"pods"}[resource.split(".")[0]]
items=[q for q in d.get(key,[]) if q["metadata"].get("namespace")==ns]
if resource in ("pod","serviceaccount"):
    row,=[q for q in items if q["metadata"]["name"]==tail[0]]
    print(json.dumps(row))
else:
    print(json.dumps(dict(items=items)))
'''


class Offline(unittest.TestCase):
    def snap(self,a,d,stage,refused=False):
        with tempfile.TemporaryDirectory() as name:
            folder=Path(name)
            (folder/"fixture.json").write_text(json.dumps(d))
            (folder/"pins.json").write_text(json.dumps(transfer.pins()))
            (folder/"fake.py").write_text(FAKE)
            shell='kubectl(){ python3 -I -B fake.py "$@"; }; source "$0" "$@"'
            result=subprocess.run(["bash","-c",shell,str(HERE/"snapshot.sh"),stage,"test-only",a.run,a.registry],
                cwd=folder,capture_output=True,timeout=35)
            if refused:
                self.assertNotEqual(result.returncode,0)
                self.assertFalse((folder/"log-attempt").exists())
                return
            self.assertEqual(result.returncode,0,result.stderr)
            e=transfer.decode(result.stdout)
            self.assertEqual(e["stage"],stage)
            return e["snapshot"]

    def test_base(self):
        a,d=test_guard.fixture()
        d["logs"]={role:d.pop(role) for role in test_guard.g.audit.ROLES}
        snap=self.snap(a,d,"after")
        snap.update(snap.pop("logs"),before=d["before"])
        self.assertEqual(test_guard.g.verify(a,snap)["control"],"PASS")

    def test_paths(self):
        a,d=test_paths.fixture()
        snap=self.snap(a,d,"paths-after")
        for field in ("api_destinations","webhook_sources","before"):
            snap[field]=d[field]
        self.assertEqual(test_paths.x.verify(a,snap)["control"],"PASS")

    def test_reject_image_before_logs(self):
        a,d=test_paths.fixture()
        d["pods"][0]["spec"]["containers"][0]["image"]="other"
        self.snap(a,d,"paths-after",True)


if __name__=="__main__":
    unittest.main()
