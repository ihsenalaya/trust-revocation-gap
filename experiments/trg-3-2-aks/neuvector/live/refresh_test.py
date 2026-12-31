"""Offline tests. The shell harness shadows kubectl and never invokes the executable."""
import hashlib,json,os,shutil,subprocess,sys,tempfile,time,unittest
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import refresh as R
import refresh_bootstrap as B

ROLE="nv32-testonly"
OLD=ROLE+"-bridge"
UID="-".join(["1"*8]+["1234"]*3+["123456789abc"])
EXPIRES=int(time.time())-10
def spec():
    return R.pod.render("example.azurecr.io",ROLE,"aks-node1",UID)

class API:
    def __init__(self,fault=""):
        self.fault=fault
        self.calls=[]
    def __call__(self,op,path,body=None):
        self.calls.append((op,path))
        if (op,path)==("POST","auth"):return {"token":{"token":"fake"}}
        if op=="GET" and path=="user_role/"+ROLE:
            rules=[dict(id="rt_policy",write=True,read=True)]
            if self.fault=="global":rules.append(dict(id="extra",read=True,write=False))
            return dict(role=dict(name=ROLE,reserved=False,permissions=rules))
        if op=="GET" and path.startswith("api_key/"):
            old=path=="api_key/"+OLD
            if old and self.fault=="gone":raise B.A.Denied("nv_GET_api_key_404")
            return dict(apikey=dict(apikey_name=path.split("/")[1],
                role="admin" if self.fault=="wrong_new" and not old else "",
                role_domains={ROLE:["elsewhere" if old and self.fault=="foreign" else B.A.DOMAIN]},
                expiration_type="onehour",
                expiration_timestamp=EXPIRES if old and self.fault!="active" else int(time.time())+3600))
        if (op,path)==("POST","api_key"):
            b=body["apikey"]
            if b["role"]!="" or b["role_domains"]!={ROLE:[B.A.DOMAIN]} or b["expiration_type"]!="onehour":
                raise AssertionError("role leakage")
            return dict(apikey=dict(apikey_name=b["apikey_name"],apikey_secret="test-local-only"))
        if op=="DELETE" and path in ("auth","api_key/"+OLD+"-11111111"):return {}
        raise AssertionError("unexpected operation")

STUB=r"""
kubectl(){
 if [[ $1 == --request-timeout=* ]];then shift;fi
 if [[ $1 == -n ]];then shift 2;fi
 case "$1 $2" in
  'get namespace')
    jq -nc --arg ns "$uid" --arg r "$run" --arg a "$NS_UID" --arg b "$JOURNAL_NS_UID" --arg c "$root" '
      {items:({"trg32-nv":$ns,"trg31-hc-a":$a,"trg31-hc-u":$b,"kube-system":$c}|to_entries|
        map({metadata:{name:.key,uid:.value,labels:{"trg31.io/nv-install":$r}}}))}' ;;
  'get pods')
    if [[ $fault == active ]];then echo '{"items":[{"metadata":{"name":"target-something"}}]}';else echo '{"items":[]}';fi;;
  'get deployment/target') return 0;;
  'get deployment/neuvector-controller-pod')
    jq -c --arg uid "$uid" --arg fault "$fault" '
     .base.items[0] | .metadata.uid=$uid | .metadata.generation=1 |
     . as $c | {items:[$c,
       ($c|.metadata.name="nv32-api-ca"|.binaryData={"ca.crt":("-----BEGIN CERTIFICATE-----"|@base64)}),
       ($c|.metadata.name="controller"|.kind="Deployment"|.status={observedGeneration:1,readyReplicas:1,updatedReplicas:1}),
       ($c|.metadata.name="enforcer"|.kind="DaemonSet"|.status={observedGeneration:1,numberReady:2,updatedNumberScheduled:2,
          desiredNumberScheduled:2,numberMisscheduled:0})]} |if $fault=="config" then .items[0].data={} else . end' "$doc";;
  'get pod')
    if [[ -f live ]];then
       jq -c '.metadata.uid=("22222222-"+"1234-1234-1234-123456789abc") |
         .status={phase:"Running",containerStatuses:[{ready:true,restartCount:0}]}' live
    else
       jq -c --arg old "$prev" --arg f "$fault" '
        .base.items[1]|.metadata.uid=(if $f=="uid" then "changed" else $old end) | .metadata.resourceVersion="1" |
        .spec.nodeName="aks-node1" | .spec.initContainers[0].env+=[{name:"NV_BOOTSTRAP_ROTATED",value:"yes"}] |
        .status={phase:(if $f=="running" then "Running" else "Failed" end),reason:"DeadlineExceeded",
          initContainerStatuses:[{state:{terminated:{exitCode:0}}}],
          containerStatuses:[{state:{terminated:{exitCode:137}},restartCount:0}]}' "$doc"
    fi;;
  'logs nv32-bridge')
    jq -nc --arg f "$fault" '{stage:"domain_role_verified",global_role:false,domain:"trg31-hc-a",ttl_hours:1,
       expires:((now|floor)+(if $f=="key" then 30 else -9 end)),transport:"TLS",write_checked:false,refreshed:true}' ;;
  'create --dry-run=server') cat >/dev/null;;
  'delete --raw=/api/v1/namespaces/trg32-nv/pods/nv32-bridge')
    jq -e --arg old "$prev" '.preconditions=={uid:$old,resourceVersion:"1"}' >/dev/null
    echo pod-delete >>mutations;;
  'create -f')
    cat >live
    jq -ec --slurpfile ref "$doc" '
      select(.spec.containers==$ref[0].base.items[1].spec.containers and
       .spec.initContainers[0].command[4]==$ref[0].bootstrap) |
       .metadata.uid=("22222222-"+"1234-1234-1234-123456789abc")' live
    echo pod-create >>mutations;;
  'wait --for=delete'|'wait --for=condition=Ready') return 0;;
  *) return 97;;
 esac
}
"""

class Tests(unittest.TestCase):
    def test_role_reuse(self):
        for fault in ("","gone"):
            api=API(fault)
            k,_=B.issue(api,ROLE,"fake",OLD,EXPIRES,UID)
            self.assertTrue(k.startswith(OLD+"-11111111:"))
            self.assertEqual(api.calls.count(("POST","api_key")),1)
            self.assertIsNone(api.session)
    def test_role_or_old_key_refused(self):
        for fault in ("foreign","global","active"):
            api=API(fault)
            self.assertRaises(B.A.Denied,B.issue,api,ROLE,"fake",OLD,EXPIRES,UID)
            self.assertNotIn(("POST","api_key"),api.calls)
            self.assertIsNone(api.session)
    def test_early(self):
        api=API()
        self.assertRaises(B.A.Denied,B.issue,api,ROLE,"fake",OLD,int(time.time()),UID)
        self.assertFalse(api.calls)
    def test_rollback_new_only(self):
        api=API("wrong_new")
        self.assertRaises(B.A.Denied,B.issue,api,ROLE,"fake",OLD,EXPIRES,UID)
        self.assertIn(("DELETE","api_key/"+OLD+"-11111111"),api.calls)
    def test_render(self):
        ref=spec()
        self.assertEqual(R.render(ref)["base"],ref)
        ref["items"][1]["spec"]["automountServiceAccountToken"]=True
        self.assertRaises(ValueError,R.render,ref)

    def shell(self,fault):
        env=dict(os.environ,fault=fault,NS_UID=UID,JOURNAL_NS_UID=UID)
        env["PATH"]=str(Path.home()/".local/bin")+os.pathsep+env["PATH"]
        if not shutil.which("jq",path=env["PATH"]):self.skipTest("jq required")
        src=STUB+(HERE/"refresh.sh").read_text()
        with tempfile.TemporaryDirectory() as d:
            data=json.dumps(R.render(spec())).encode()
            (Path(d)/"doc.json").write_bytes(data)
            p=subprocess.run(["bash","-s","--","doc.json",UID,hashlib.sha256(data).hexdigest(),UID,UID],
                 cwd=d,env=env,input=src,text=True,capture_output=True,timeout=10)
            log=Path(d)/"mutations"
            if fault:
                self.assertFalse(log.exists(),fault)
                self.assertEqual(p.returncode,3,p.stderr)
            else:
                self.assertEqual(p.returncode,0,p.stderr)
                self.assertEqual(log.read_text().splitlines(),["pod-delete","pod-create"])
    def test_shell(self):self.shell("")
    def test_guards(self):
        for fault in ("key","active","uid","config","running"):
            with self.subTest(fault=fault):self.shell(fault)

if __name__=="__main__":unittest.main()
