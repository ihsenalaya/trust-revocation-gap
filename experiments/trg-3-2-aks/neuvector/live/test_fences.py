"""No remote calls. Fake shell functions are scoped to temporary test folders."""
import json,os,shutil,subprocess,sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import series

class Fences(unittest.TestCase):
    def runsh(self,script,fail=False):
        env=dict(os.environ)
        env["PATH"]=str(Path.home()/".local/bin")+os.pathsep+env["PATH"]
        if not shutil.which("jq",path=env["PATH"]):self.skipTest("jq required")
        with tempfile.TemporaryDirectory() as d:
            p=subprocess.run(["bash","-s"],cwd=d,env=env,input="""set -euo pipefail
shopt -s inherit_errexit
run=trial; ns=a;sys=b;pod=target-0;rs=target;tgt=$pod;journal=uid
mkdir trial
utcus(){ local e=$EPOCHREALTIME;printf '%s' "${e//[.,]/}"; }
kubectl(){ return 80; }
k(){ return 80; }
"""+script,text=True,capture_output=True,timeout=6)
            self.assertEqual(p.returncode==0,not fail,p.stderr)
            return p.stdout

    def test_fenced(self):
        src=(series.HERE/"fenced_reads.sh").read_text()+"""
dest=trial
kubectl(){ jq -cn --arg path "$4" '{value:$path}'; }
exec 7> replies
infd=7
for slot in 0 7 14;do
 n=$slot; stamps=()
 for path in /api/v1/namespaces/b/configmaps/trial /apis/trust.trustgap.io/v1alpha1/namespaces/a/artifacttrustassessments/assessment /apis/apps/v1/namespaces/a/deployments/target /apis/apps/v1/namespaces/a/replicasets/target /api/v1/namespaces/a/pods/target-0 /api/v1/namespaces/a/configmaps/trg31-anchor /api/v1/namespaces/b/configmaps/trial;do
   n=$((n+1))
   rpc_reply "$n" "$path"
   stamps+=("trial/time-$n.json")
 done
 jq -se '.[0].end_us as $a|.[6].begin_us as $b|all(.[1:6][];.begin_us>=$a and .end_us<=$b)' "${stamps[@]}" >/dev/null
done
exec 7>&-
cat replies
"""
        data=[json.loads(line) for line in self.runsh(src).splitlines()]
        self.assertEqual(len(data),21)
        self.assertTrue(all(x["object"]["value"]==x["path"] for x in data))
        self.runsh(src.replace("rpc_reply \"$n\" \"$path\"","rpc_reply \"$n\" wrong"),True)
        self.runsh(src.replace("kubectl(){ jq","kubectl(){ [[ $4 != */pods/* ]] || return 5; jq"),True)

    def test_journal(self):
        code=series.runner()
        start=code.index("probe_watch(){")
        end=code.index("await_state TRUSTED 20",start)
        sample=code[start:end]+"""
assessment=aa;workload=ww;img=img
r='{"State":"TRUSTED","Binding":{"AssessmentUID":"aa","WorkloadUID":"ww","Backend":"C","Image":"img"},"Generation":8}'
live=$(jq -nc --arg r "$r" '{metadata:{namespace:"b",name:"trial",uid:"uid",resourceVersion:"2"},data:{record:$r}}')
k(){
 case "$3" in
 */trg31-anchor) echo "$live";;
 */trg31-decision) echo '{"metadata":{"uid":"channel"},"data":{"assessmentUID":"aa","workloadUID":"ww","image":"img","state":"TRUSTED","generation":"8","operational":"applied"}}';;
 */trial) echo "$live";;
 *) return 3;;
 esac
}
kubectl(){ jq -nc --argjson live "$live" '{type:"MODIFIED",object:$live}'; }
choose_limit=$(( $(utcus)+2000000 ))
probe_watch
wait
await_state TRUSTED 2 probe
"""
        self.assertEqual(json.loads(self.runsh(sample))["Again"],"2")
        self.runsh(sample.replace('type:"MODIFIED"', 'type:"DELETED"'),True)

if __name__=="__main__":unittest.main()
