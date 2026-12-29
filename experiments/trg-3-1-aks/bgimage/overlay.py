# SPDX-License-Identifier: Apache-2.0
"""Create an independent work tree. The hash-checked parent stays immutable."""
from hashlib import sha256
from pathlib import Path
import shutil
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import fetch

HERE = Path(__file__).resolve().parent
BLUE = "14b086caae811a1cb3cae9b6c316042c157c6bbde046f1fc7a5297012a2c92bb"
GREEN = "5c2a1b6c03c4d18ecf14685d21a32bf6763a022f6f8cc07e9578f6cd5eca6180"
ORIG = "registry.k8s.io/ingress-nginx/controller@sha256:"


def replace(text, old, new, n=1):
    if text.count(old) != n:
        raise ValueError("unexpected upstream layout: " + old[:65])
    return text.replace(old, new)


def edit(path, *edits):
    text = path.read_text(encoding="utf-8")
    for args in edits:
        text = replace(text, *args)
    path.write_text(text, encoding="utf-8")


def adapt_go(cmd):
    edit(cmd/"main.go",
         ('const imageA = "' + ORIG + BLUE + '"', 'const blueDigest = "sha256:' + BLUE + '"'),
         ('const imageB = "' + ORIG + GREEN + '"', 'const greenDigest = "sha256:' + GREEN + '"'),
         ('func execute(args []string) error {', '''func execute(args []string) error {
 if onlyGate=="1" && (len(args)!=1 || args[0]!="gate"){return reject}'''))
    edit(cmd/"rule.go", ('if !token.MatchString(s.Run)', 'if !pinnedPair(s.Blue.Image,s.Green.Image) || !token.MatchString(s.Run)'))
    edit(cmd/"controller.go", ('return (c.backend == "R"', 'return c.acr() && (c.backend == "R"'))
    edit(cmd/"guard.go",
         ('if privileged(x) || x.Lifecycle', 'if x.ImagePullPolicy!=core.PullIfNotPresent || privileged(x) || x.Lifecycle'),
         ('g.Image != c.gate ||', 'g.ImagePullPolicy!=core.PullIfNotPresent || g.Image != c.gate ||'))
    for file in ("registry.go", "registry_test.go"):
        shutil.copyfile(HERE/file, cmd/file)

    # Keep application and assertions. Replace only the envtest control plane
    # and socket listener with a namespaced client and in-memory HTTP recorder.
    path = cmd/"integration_test.go"
    old = path.read_text()
    old = replace(old, "core.PullNever", "core.PullIfNotPresent", 2)
    old = replace(old, '"local/gate@sha256:"', 'registry+"/trg/bg-gate@sha256:"')
    old = replace(old, '"local/app@sha256:"', 'registry+"/trg/bg-bench@sha256:"')
    for imp in ("net", "net/url", "os", "sigs.k8s.io/controller-runtime/pkg/envtest"):
        old = replace(old, '"' + imp + '"', "")
    old = replace(old, 'import (', '''import (
 "k8s.io/apimachinery/pkg/types"
 "k8s.io/client-go/kubernetes/scheme"
 "sigs.k8s.io/controller-runtime/pkg/client/fake"
 "sigs.k8s.io/controller-runtime/pkg/client/interceptor"''')
    old = old[:old.index("func TestLoopbackBG(")] + '''
func TestACRReplay(t *testing.T) {
 ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second)
 defer cancel()
 s:=runtime.NewScheme()
 must(t,scheme.AddToScheme(s))
 must(t,v.AddToScheme(s))
 base:=fake.NewClientBuilder().WithScheme(s).WithStatusSubresource(&v.ArtifactTrustAssessment{}).Build()
 n:=0
 cl:=interceptor.NewClient(base,interceptor.Funcs{
  Create:func(ctx context.Context,b client.WithWatch,o client.Object,opts ...client.CreateOption)error{
   n++
   o.SetUID(types.UID(fmt.Sprintf("test-%d",n)))
   o.SetGeneration(1)
   if svc,ok:=o.(*core.Service);ok && svc.Spec.Type==""{svc.Spec.Type=core.ServiceTypeClusterIP}
   return b.Create(ctx,o,opts...)
  },
 })
 ''' + old[old.index("pub, priv, e := ed25519.GenerateKey(nil)"):]
    old = replace(old, "time.Sleep(3 * time.Second)", 'need(t,c.valid(),"invalid control fixture")')
    old = replace(old, "server := httptest.NewTLSServer(c)", "")
    old = replace(old, "defer server.Close()", "")
    old = replace(old, 'resp, e := server.Client().Post(server.URL+"/validate", "application/json", bytes.NewReader(wire))', '''
  recorder:=httptest.NewRecorder()
  request:=httptest.NewRequest("POST","/validate",bytes.NewReader(wire))
  request.Header.Set("Content-Type","application/json")
  c.ServeHTTP(recorder,request)
  resp:=recorder.Result()''')
    old = replace(old, "restart.Client, e = direct(cfg)", "restart.Client, e = cl, nil")
    old = replace(old, "BG_OK faults=", "BG_FAKE_API_OK faults=")
    path.write_text(old)


def adapt_render(root):
    ctl = root/"control"
    dep = root/"deploy"
    edit(ctl/"render.py",
         ('import base64', 'import base64\nimport os'),
         ('BLUE = "'+ORIG, '''REGISTRY = os.environ.get("TRG_BG_REGISTRY", "")
if not re.fullmatch(r"[a-z0-9][a-z0-9-]{3,61}[a-z0-9][.]azurecr[.]io", REGISTRY):
    raise ValueError("TRG_BG_REGISTRY must be an ACR FQDN")
BLUE = REGISTRY + "/trg/ingress-nginx/controller@sha256:'''),
         ('GREEN = "'+ORIG, 'GREEN = REGISTRY + "/trg/ingress-nginx/controller@sha256:'),
         ('for field in ("control", "agent", "bench"):', '''for field in ("control", "agent", "bench", "gate"):
        if (not c.get(field, "").startswith(REGISTRY+"/trg/bg-"+field+"@sha256:")
                or c[field].endswith(":"+"0"*64)):
            raise ValueError("mismatched ACR path")'''),
         ('("control", "agent", "bench", "blue", "green")}) != 5',
          '("control", "agent", "bench", "blue", "green", "gate")}) != 6'),
         ('return dict(TRG_BG_NAMESPACE=NS,', 'return dict(TRG_BG_REGISTRY=REGISTRY, TRG_BG_NAMESPACE=NS,'),
         ('TRG31_GATE_IMAGE=c["control"]', 'TRG31_GATE_IMAGE=c["gate"]'),
         ('imagePullPolicy="Never"', 'imagePullPolicy="IfNotPresent"', 2))
    edit(dep/"render.py",
         ("from control.render import _config", "from control.render import REGISTRY,_config"),
         ("cfg=env(dict(TRG_BG_BACKEND=", "cfg=env(dict(TRG_BG_REGISTRY=REGISTRY,TRG_BG_BACKEND="),
         ("imagePullPolicy='Never'", "imagePullPolicy='IfNotPresent'", 3),
         ("TRG31_GATE_IMAGE=c['control']", "TRG31_GATE_IMAGE=c['gate']"),
         ("        if x['kind']=='DaemonSet':", """        if x['kind']=='Deployment' and x['metadata']['name']=='green':
            x['metadata']['labels']['trg31.io/gitops']='green'
        if x['kind']=='DaemonSet':"""))
    edit(ctl/"test_render.py",
         ('"fixture.invalid/" + name', 'm["REGISTRY"] + "/trg/bg-" + name'),
         ('("control", "agent", "bench"), "abc"', '("control", "agent", "bench", "gate"), "abcd"'),
         ('"Never"', '"IfNotPresent"'))
    path = dep/"test_render.py"
    tests = path.read_text()
    # The upstream CA fixture uses Python cryptography. OpenSSL creates three
    # throwaway CA certificates entirely in the build. No key is persisted.
    tests = tests[:tests.index("    # Keep ephemeral test certificates")] + '''
    import subprocess
    result={}
    for role in ("blue","green","guard"):
        cert=subprocess.check_output(["openssl","req","-config","/dev/null","-new","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1",
            "-nodes","-x509","-days","1","-subj","/CN=fixture-"+role,"-addext","basicConstraints=critical,CA:TRUE",
            "-keyout","/dev/null"],stderr=subprocess.DEVNULL)
        result[role+"_ca"]=base64.b64encode(cert).decode("ascii")
    return result


''' + tests[tests.index("def fixture("):]
    tests = replace(tests, '(("agent","1"),("control","2"),("bench","3"))',
                    '(("agent","1"),("control","2"),("bench","3"),("gate","4"))')
    tests = replace(tests, '"registry.invalid/lab/"+name', '__import__("os").environ["TRG_BG_REGISTRY"]+"/trg/bg-"+name')
    tests = replace(tests, '=="Never"', '=="IfNotPresent"')
    tests = replace(tests, 'TRG31_GATE_IMAGE=c["control"]', 'TRG31_GATE_IMAGE=c["gate"]')
    tests = replace(tests, '("blue","green","agent","bench","control")', '("blue","green","agent","bench","control","gate")')
    # Resolve environment variables by name. TRG_BG_REGISTRY was inserted
    # before TRG_BG_BACKEND, so the former positional mutation hit the FQDN.
    tests = replace(tests, 'required=dict(TRG_BG_BACKEND=c["arm"]',
                    'required=dict(TRG_BG_REGISTRY=R["REGISTRY"],TRG_BG_BACKEND=c["arm"]')
    tests = replace(tests, '("mode","target","duplicate","read"', '("mode","registry","target","duplicate","read"')
    tests = replace(tests, '                app["env"][0]["value"]="R"', '''                field, = [entry for entry in app["env"] if entry["name"] == "TRG_BG_BACKEND"]
                self.assertEqual(c["arm"], "E")
                self.assertEqual(field["value"], "E")
                self.assertEqual(values(app)["TRG_BG_REGISTRY"], R["REGISTRY"])
                field["value"] = "R"
                self.assertEqual(values(app)["TRG_BG_BACKEND"], "R")
                self.assertEqual(values(app)["TRG_BG_REGISTRY"], R["REGISTRY"])
            elif mutation=="registry":
                field, = [entry for entry in app["env"] if entry["name"] == "TRG_BG_REGISTRY"]
                self.assertEqual(field["value"], R["REGISTRY"])
                field["value"] = "other.invalid"
                self.assertEqual(values(app)["TRG_BG_REGISTRY"], "other.invalid")
                self.assertEqual(values(app)["TRG_BG_BACKEND"], c["arm"])''')
    tests = replace(tests, '                app["env"].append(app["env"][0])', '''                field, = [entry for entry in app["env"] if entry["name"] == "TRG_BG_BACKEND"]
                self.assertEqual(field["value"], c["arm"])
                app["env"].append(dict(field))
                self.assertEqual(sum(entry["name"] == "TRG_BG_BACKEND" for entry in app["env"]), 2)''')
    path.write_text(tests)


def main():
    source, work = map(Path, sys.argv[1:])
    if source.resolve() in work.resolve().parents or work.exists():
        raise ValueError("use a new independent output")
    expected = fetch.entries((HERE/"inputs.sha256").read_text())
    files = {f: h for f, h in expected.items() if f.startswith(("control/", "deploy/"))}
    base = source/"control"/"base.sha256"
    if sha256(base.read_bytes()).hexdigest() != files["control/base.sha256"]:
        raise ValueError("parent manifest")
    files.update({"operator/"+k: h for k, h in fetch.entries(base.read_text(), operator=True).items()})
    for f, h in files.items():
        b = (source/f).read_bytes()
        if sha256(b).hexdigest() != h:
            raise ValueError(f)
        path = work/f
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as out:
            out.write(b)
    cmd = work/"operator"/"cmd"/"bg"
    cmd.mkdir(parents=True)
    for path in (work/"control").glob("*.go"):
        shutil.copyfile(path, cmd/path.name)
    adapt_go(cmd)
    adapt_render(work)


if __name__ == "__main__":
    main()
