# SPDX-License-Identifier: Apache-2.0
"""Minimal wiring in the hash-checked CI copy. Never edit the original operator."""
import base64
import json
import os
from pathlib import Path
import runpy
import sys


def inject(path, edits):
    data = path.read_text(encoding="utf-8")
    for before, after in edits:
        if data.count(before) != 1:
            raise RuntimeError("unexpected upstream layout: "+path.name)
        data = data.replace(before, after)
    path.write_text(data, encoding="utf-8")


base = Path("internal/controller")
inject(base/"trg31.go", [
    ("type control31 struct {", """type control31 struct {
    verifyTarget func(*v.ArtifactTrustAssessment) bool
    index int
"""),
    ("func setup31(mgr ctrl.Manager, mode string, workers int) error {", """
func setup31(mgr ctrl.Manager, mode string, workers int) error {
 if path,exists:=os.LookupEnv("TRG31_PLAN"); exists{
  return setupMany(mgr, mode, workers, path)
 }"""),
    ("s, d := f.ata.Spec, f.dep.Spec", """
 if c.verifyTarget!=nil && !c.verifyTarget(&f.ata){return errors.New("inventory drift")}
 s, d := f.ata.Spec, f.dep.Spec"""),
])

inject(base/"metrics31.go",[
    ("func (c *control31) observed(op string) {","""func (c *control31) observed(op string) {
    if c.verifyTarget!=nil{observedMany(c.index,op);return}"""),
])

inject(Path("cmd/trg31/guard.go"), [
    ("type guard struct {","""type guard struct {
    namespace string
    targets map[string]*guard
    verifyTarget func(*api.ArtifactTrustAssessment)bool
"""),
    ("func (g *guard) checkPod(s v.PodSpec) bool {", """func (g *guard) checkPod(s v.PodSpec) bool {
 ns:=g.scope()"""),
    ("func (g *guard) admit(ctx context.Context, r *adm.AdmissionRequest) string {", """
func (g *guard) admit(ctx context.Context, r *adm.AdmissionRequest) string {
 if r==nil{return "scope"}
 if g.targets!=nil{
  target:=g.targets[r.Namespace]
  if target==nil{return "scope"}
  return target.admit(ctx,r)
 }
 ns:=g.scope()"""),
    ('if ata.Spec.Workload.Kind != "Deployment"', '''if g.verifyTarget!=nil && !g.verifyTarget(&ata){return "inventory"}
 if ata.Spec.Workload.Kind != "Deployment"'''),
    ('x := pub.Data', '''if g.verifyTarget!=nil && !stableBinding(g,ctx,&anchor,&pub,&ata,&dep){return "binding"}
 x := pub.Data'''),
    ("cfg.Burst = 60", """cfg.Burst=60
 inventory:=guardInventory(cfg)"""),
    ('if !g.valid() || os.Getenv("TRG31_NAMESPACE") != ns {', '''if inventory!=nil{
  g=guards(rd,*inventory,os.Getenv("TRG31_BACKEND"),os.Getenv("TRG31_GATE_IMAGE"),time.Now)
  if g==nil{log.Fatal("invalid multi-target admission configuration")}
 }else if !g.valid() || os.Getenv("TRG31_NAMESPACE") != ns {'''),
])

# The pinned, historical render test only reads the target Deployment and
# assessment. The fields below are non-deployable fixtures, never credentials.
renderer=runpy.run_path(sys.argv[1])["render"]
names=("probe","observer","source","controller","webhook","agent","gate")
cfg={"images":{k:"example.invalid/"+k+"@sha256:"+str(i+1)*64 for i,k in enumerate(names)},
     "signer_public":base64.b64encode(bytes(32)).decode(),
     "webhook_ca":base64.b64encode(b"-----BEGIN CERTIFICATE-----test-fixture").decode()}
for mode in ("B","C"):
    items=renderer(cfg,mode,"quarantine","one","two")["40-challenge"]
    target=Path(os.environ["TRG31_TEST_DIR"])/mode/"40-challenge.json"
    target.parent.mkdir(parents=True)
    target.write_text(json.dumps({"items":items}),encoding="utf-8")
