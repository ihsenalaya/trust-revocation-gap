"""Local shell fixtures only. No cluster calls, no acquisition."""
from pathlib import Path
import os,sys,subprocess,tempfile,unittest,shutil,json
sys.path.insert(0,str(Path(__file__).resolve().parent))
import series

class Fresh(unittest.TestCase):
    def test_driver(self):
        body=series.runner()
        subprocess.run(["bash","-n"],input=body,text=True,check=True)
        self.assertIn("inventory initial\nopen_broker\nbridge probe TRUSTED",body)
        self.assertEqual(body.count("coproc CHANNEL"),1)
        self.assertEqual(body.count('push_rpc "$file"'),1)
        self.assertNotIn("issue trusted",body[body.index("open_broker(){"):body.index("stage=trusted")])
        self.assertIn('trigger trusted "$((begin+65000000))"',body)
        self.assertIn('bridge restore TRUSTED',body)

    def run_choice(self,op,bad=False):
        fixture="""
set -euo pipefail
run=.
op=$1; state=TRUSTED
begin=100000000
utcus(){ echo 20000000; }
await_state(){
 echo read >> calls
 g=3; version=16100000000
 if [[ -s probe-choice.jsonl ]];then g=4;version=19500000000;fi
 jq -nc --arg state "$1" --argjson g "$g" --argjson v "$version" '
 {Data:{record:({State:$state,Generation:$g,Version:$v,Digest:"fixture"}|tojson)}}'
}
choose(){
 local doc
""" + (series.HERE/"fresh_probe.sh").read_text() + """
 jq -er '.Data.record|fromjson|.Generation' <<<"$doc"
}
choose
"""
        if bad:fixture=fixture.replace('op=$1; state=TRUSTED','op=$1; state=REVOKED')
        env=dict(os.environ)
        env["PATH"]=str(Path.home()/".local/bin")+os.pathsep+env["PATH"]
        if not shutil.which("jq",path=env["PATH"]):self.skipTest("jq required")
        with tempfile.TemporaryDirectory() as d:
            p=subprocess.run(["bash","-c",fixture,"bash",op],capture_output=True,env=env,text=True,cwd=d,timeout=3)
            choices=Path(d)/"probe-choice.jsonl"
            return (p.returncode,p.stdout.strip(),[json.loads(x)["generation"] for x in choices.read_text().splitlines()] if choices.exists() else [])

    def test_delayed_probe(self):
        self.assertEqual(self.run_choice("probe"),(0,"4",[3,4]))
    def test_restore_cannot_choose_renewal(self):
        self.assertEqual(self.run_choice("restore"),(0,"3",[]))
    def test_untrusted_probe(self):
        self.assertNotEqual(self.run_choice("probe",True)[0],0)

if __name__=="__main__":unittest.main()
