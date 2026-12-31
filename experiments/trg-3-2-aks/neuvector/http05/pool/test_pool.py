"""Local-only fixture. Pass no Kubernetes credentials and use an ephemeral TLS endpoint."""
import tempfile, http.server, threading, ssl, json, os, subprocess, unittest, base64
from pathlib import Path
HERE=Path(__file__).resolve().parent
RUN="nv32h-01-1-h5"
BOOT="""
set -eu
source ./transport.sh
utcus(){ local e=$EPOCHREALTIME;printf '%s' "${e//[.,]/}"; }
run=nv32h-01-1-h5
ns=trg31-hc-a
sys=trg31-hc-u
rs=target-abcdefgh
tgt=$rs-ijklm
mkdir "$run"
trap 'pool_close' EXIT
pool_start
"""
class Mock(http.server.BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"
    def log_message(self,*a):pass
    def do_GET(self):
        srv=self.server
        with srv.lock:
            srv.requests.append((self.path,self.client_address,self.headers.get("Authorization")))
            n=len(srv.requests)
        body=json.dumps({"sequence":n}).encode()
        self.send_response(srv.code)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    do_HEAD=do_GET
class Test(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=d=Path(tmp.name)
        (d/"transport.sh").write_bytes((HERE/"transport.sh").read_bytes())
        subprocess.run(["openssl","req","-newkey","rsa:2048","-nodes","-x509","-days","1","-subj","/CN=127.0.0.1",
                        "-addext","subjectAltName=IP:127.0.0.1","-keyout","key","-out","crt"],cwd=d,check=True,stderr=subprocess.DEVNULL)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(d/"crt",d/"key")
        srv=self.srv=http.server.ThreadingHTTPServer(("127.0.0.1",0),Mock)
        srv.socket=ctx.wrap_socket(srv.socket,server_side=True)
        srv.requests=[];srv.code=200;srv.lock=threading.Lock()
        threading.Thread(target=srv.serve_forever,daemon=True).start()
        self.addCleanup(srv.server_close);self.addCleanup(srv.shutdown)
        kube={"kind":"Config","apiVersion":"v1","clusters":[{"name":"fake","cluster":{
            "server":"https://127.0.0.1:%s"%srv.server_port,"certificate-authority-data":base64.b64encode((d/"crt").read_bytes()).decode()}}],
            "users":[{"name":"test","user":{"token":"offline"}}],
            "contexts":[{"name":"only","context":{"cluster":"fake","user":"test"}}],"current-context":"only"}
        (d/"config").write_text(json.dumps(kube))
    def execute(self,script):
        d=self.path
        return subprocess.run(["bash","-c",BOOT+script],cwd=d,timeout=12,env=dict(KUBECONFIG=str(d/"config"),PATH=os.environ["PATH"],HOME=str(d)))
    def test_probe_reads(self):
        x=self.execute(r'''
pool_read "/api/v1/namespaces/$ns/configmaps/trg31-anchor" > a
pool_read "/api/v1/namespaces/$ns/configmaps/trg31-decision" > b
pool_read "/api/v1/namespaces/$sys/configmaps/$run" > c
if pool_read "/api/v1/namespaces/$ns/configmaps/trg31-decision-other";then exit 55;fi
''')
        self.assertEqual(x.returncode,0)
        self.assertEqual([json.loads((self.path/f).read_bytes())["sequence"] for f in "abc"],[1,2,3])
        self.assertEqual(len(self.srv.requests),3)
        self.assertTrue(all(x[2]=="Bearer offline" for x in self.srv.requests))
    def test_pool(self):
        x=self.execute('''
for i in 1 2 3;do
 pool_get "/api/v1/namespaces/$sys/configmaps/$run" "$i"
done
if pool_get "/api/v1/namespaces/$sys/configmaps/$run-x" extra;then exit 55;fi
''')
        self.assertEqual(x.returncode,0)
        self.assertEqual([json.loads((self.path/str(i)).read_text())["sequence"] for i in range(1,4)],[1,2,3])
        self.assertEqual(len(self.srv.requests),3)
        self.assertEqual(len(set(self.srv.requests)),1)
        self.assertEqual(self.srv.requests[0][2],"Bearer offline")
        self.assertTrue((self.path/RUN/"pool-close.json").is_file())
    @unittest.skipUnless(os.environ.get("POOL_TEST_RUN_SH"),"set POOL_TEST_RUN_SH to exercise the exact 1-5-1 runner")
    def test_fenced(self):
        import hashlib
        code=Path(os.environ["POOL_TEST_RUN_SH"]).read_bytes()
        self.assertEqual(hashlib.sha256(code).hexdigest(),"26b3c4501ba0290d6af0c8a62c6ad13683014a8b6e427826595383b2ca6ce06d")
        text=code.decode()
        start=text.index(" rpc_get(){")
        end=text.index("push_rpc(){",start)
        rpc=text[start:end]
        x=self.execute(rpc+'''
pod=$tgt
dest=$run
infd=5
exec 5>wire
for i in 1 8 15;do
 rpc_reply "$i" "/api/v1/namespaces/$sys/configmaps/$run"
 rpc_reply "$((i+1))" "/apis/trust.trustgap.io/v1alpha1/namespaces/$ns/artifacttrustassessments/assessment"
 rpc_reply "$((i+2))" "/apis/apps/v1/namespaces/$ns/deployments/target"
 rpc_reply "$((i+3))" "/apis/apps/v1/namespaces/$ns/replicasets/$rs"
 rpc_reply "$((i+4))" "/api/v1/namespaces/$ns/pods/$pod"
 rpc_reply "$((i+5))" "/api/v1/namespaces/$ns/configmaps/trg31-anchor"
 rpc_reply "$((i+6))" "/api/v1/namespaces/$sys/configmaps/$run"
done
exec 5>&-
''')
        self.assertEqual(x.returncode,0)
        rows=[json.loads(line) for line in (self.path/"wire").read_text().splitlines()]
        self.assertEqual(len(rows),21)
        self.assertEqual(len(self.srv.requests),21)
        self.assertLess(len(set(q[1] for q in self.srv.requests)),21)
        for k,r in enumerate(rows):
            j=r["object"]["sequence"]-1
            q=self.srv.requests[j]
            self.assertEqual((q[0],q[2]),(r["path"],"Bearer offline"))
            self.assertEqual(r["observed"],json.loads((self.path/RUN/f"time-{k+1}.json").read_text())["end_us"]*1000)
            self.assertEqual(j//7,k//7)
            if k%7 in (0,6):self.assertEqual(j,k)
        self.assertEqual(len(set(x["object"]["sequence"] for x in rows)),21)

    def test_api_failure(self):
        self.srv.code=503
        self.assertEqual(self.execute('pool_get "/api/v1/namespaces/$sys/configmaps/$run" "result"').returncode,4)
        self.assertEqual(len(self.srv.requests),1)
        self.assertTrue((self.path/RUN/"pool-close.json").is_file())
if __name__=="__main__":unittest.main()
