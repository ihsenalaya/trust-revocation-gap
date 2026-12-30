"""ACR build only. Merge the pinned timeline instrumentation with TRG 3.1 audit."""
from pathlib import Path
import runpy
import sys
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0,"/extension")
from fetch import fetch,require

m=Path("/multi")
base=Path("internal/controller")
root="experiments/trg-3-1-ebpf-enforcement/lecture/controller/"
pins={root+name:h for h,name in (r.split("  ") for r in (m/"build.sh").read_text().split("<<'PIN'\n")[1].split("\nPIN\n")[0].splitlines()) if name.startswith("controller/") for name in [name[11:]]}
with ThreadPoolExecutor(max_workers=4) as pool:
    sources=dict(pool.map(fetch,pins.items()))
patch=sources[root+"integration.patch"]
subprocess.run(["git","apply","--check","-"],input=patch,check=True)
subprocess.run(["git","apply","-"],input=patch,check=True)
for f,src in sources.items():
    # Include the original pinned controller fixtures required by multirun_test.go.
    if f.endswith(".go"):
        with (base/Path(f).name).open("xb") as h:
            h.write(src)
for path in ("fleet","controller"):
    for f in (m/path).glob("*.go"):
        dest=Path("internal")/path/f.name
        dest.parent.mkdir(exist_ok=True)
        require(not dest.exists(),"collision")
        shutil.copyfile(f,dest)
# Include exactly the upstream controller overlay; admission generation is not needed.
hook=(m/"overlay.py").read_text()
start='inject(Path("cmd/trg31/guard.go"),'
require(hook.count(start)==1,"overlay")
exec(compile(hook.split(start)[0],str(m/"overlay.py"),"exec"))
# Admit repeated namespaces exclusively for a complete ranked audit plan.
# The same plan must map each of the twelve slots exactly once to a stable
# deployment and to a never-used assessment. No other permission is added.
inject(Path("internal/fleet/plan.go"),[
 ("seen[digest] || seen[t.Namespace] ||", """seen[digest] || seen[t.Namespace] ||
  seen["ata/"+t.Namespace+"/"+t.Assessment] || seen["dep/"+t.Namespace+"/"+t.Workload] ||"""),
 ("seen[t.Namespace]=true", """seen["ata/"+t.Namespace+"/"+t.Assessment]=true
  seen["dep/"+t.Namespace+"/"+t.Workload]=true
  if t.Namespace=="trg31-hc-u" || t.Namespace=="trg31-hc-a" {
   tag:=t.HCRank()
   if tag=="" || p.Action!="audit" || p.Mode!=Native || len(p.Targets)!=12 ||
    p.Targets[0].Namespace!=t.Namespace || p.Targets[0].HCRank()!=tag ||
    (t.Namespace=="trg31-hc-u")!=(p.Strategy=="PeriodicUniform") ||
    p.Budget!=120 && p.Budget!=180 ||
    (strings.HasSuffix(t.Namespace,"-u") && p.Tau!=720/p.Budget) ||
    (strings.HasSuffix(t.Namespace,"-a") && p.Tau!=1080/p.Budget) ||
    t.Degraded!=1080/p.Budget || t.Untrusted!=120 {return Plan{},ErrPlan}
  }else{
   if p.Targets[0].HCRank()!=""{return Plan{},ErrPlan}
   seen[t.Namespace]=true
  }""")
])
with Path("internal/fleet/plan.go").open("a", encoding="utf-8") as f:
    f.write(r'''
var hcRE=regexp.MustCompile("^p5-(r0[1-9]|r[1-5][0-9]|r60)-((high|medium|low)-[1-4])$")
func(t Target)HCRank()string{
 if t.Namespace!="trg31-hc-u" && t.Namespace!="trg31-hc-a" {return ""}
 m:=hcRE.FindStringSubmatch(t.Assessment)
 if len(m)!=4 || t.Workload!="p5-"+m[2] || strings.ToLower(string(t.Class))!=m[3]{return ""}
 return m[1]
}
''')

# Guard the exact wiring of the original collector. The pinned evidence
# verifier still performs the API read on every invocation, not the manager.
reconciler = (base/"artifacttrustassessment_controller.go").read_text()
require("Config: collector.ConfigMapControlledEvidenceConfig{ Client: r.Client, ConfigMapName: ControlledEvidenceConfigMap,"
        in " ".join(reconciler.split()), "evidence client binding")
audit=base/"multiaudit.go"
require("ArtifactTrustAssessmentReconciler{Client:s," in audit.read_text(), "audit scope")
inject(audit,[
 ('apps "k8s.io/api/apps/v1"', '''apps "k8s.io/api/apps/v1"
 core "k8s.io/api/core/v1"'''),
 ("ata,work types.UID", """ata,work types.UID
 hcUID types.UID
 hcRV string"""),
 ("e:=s.Client.Get(ctx,key,obj,opts...)", r'''hc:=key.Name==ControlledEvidenceConfigMap &&
  (t.Namespace=="trg31-hc-u" || t.Namespace=="trg31-hc-a")
 if hc {
  if _,ok:=obj.(*core.ConfigMap);!ok || t.HCRank()=="" || s.inventory.Action!="audit" ||
    s.inventory.Mode!=fleet.Native {s.problem=fleet.ErrPlan;return s.problem}
  key.Name+="-"+t.HCRank()
 }
 e:=s.Client.Get(ctx,key,obj,opts...)
 if hc {
  if e!=nil{s.problem=e;return e}
  c:=obj.(*core.ConfigMap)
  if c.Namespace!=key.Namespace || c.Name!=key.Name || c.UID=="" ||
   c.ResourceVersion=="" || c.DeletionTimestamp!=nil || len(c.OwnerReferences)!=0 ||
   c.Labels["trg.campaign/id"]!="trg31-hc" || c.Labels["trg31.io/rank"]!=t.HCRank() ||
   c.Immutable==nil || !*c.Immutable || len(c.BinaryData)!=0 || len(c.Data)!=2 ||
   c.Data["baseURL"]!="http://127.0.0.1:18773" || c.Data["trustedPublicKeyB64"]=="" ||
   (s.hcUID!="" && (s.hcUID!=c.UID || s.hcRV!=c.ResourceVersion)) {
   s.problem=fleet.ErrPlan;return s.problem
  }
  s.hcUID,s.hcRV=c.UID,c.ResourceVersion
 }''')
])

inject(base/"multibudget.go",[
 ('r.Header.Set("X-TRG-Request-ID",request)', '''collectorID := r.Header.Get("X-TRG-Request-ID")
 if collectorID==""{r.Header.Set("X-TRG-Request-ID",request)}'''),
 ('"request_id":request,"grant_ns"', '"request_id":request,"collector_id":collectorID,"grant_ns"'),
])
with (base/"multi_hc_test.go").open("x", encoding="utf-8") as f:
    f.write(r'''// SPDX-License-Identifier: Apache-2.0
package controller

import (
 "context"
 "encoding/json"
 "fmt"
 "testing"

 v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
 "github.com/ihsenalaya/trust-revocation-gap/operator/internal/collector"
 "github.com/ihsenalaya/trust-revocation-gap/operator/internal/fleet"
 core "k8s.io/api/core/v1"
 "k8s.io/apimachinery/pkg/types"
 "sigs.k8s.io/controller-runtime/pkg/client"
)

// An in-memory API probe only. No cluster, real signature or HTTP request.
type hcProbe struct {
 client.Client
 seen []client.ObjectKey
 rank,uid string
}
func (p *hcProbe)Get(_ context.Context,k client.ObjectKey,obj client.Object,_ ...client.GetOption) error{
 p.seen=append(p.seen,k)
 cm:=obj.(*core.ConfigMap)
 cm.Name,cm.Namespace,cm.UID,cm.ResourceVersion=k.Name,k.Namespace,types.UID(p.uid),"10"
 cm.Labels=map[string]string{"trg.campaign/id":"trg31-hc","trg31.io/rank":p.rank}
 yes:=true
 cm.Immutable=&yes
 cm.Data=map[string]string{"baseURL":"http://127.0.0.1:18773","trustedPublicKeyB64":"probe"}
 return nil
}

func hcTestPlan(ns,rank string,budget int) fleet.Plan{
 p:=fleet.Plan{Version:1,Action:"audit",Mode:fleet.Native,QPS:20,Burst:30,Budget:budget}
 p.Strategy,p.Tau="PeriodicUniform",720/budget
 if ns=="trg31-hc-a"{p.Strategy,p.Tau="Adaptive",1080/budget}
 for i,level:=range []string{"high","medium","low"}{
  for j:=1;j<=4;j++{
   slot:=fmt.Sprintf("%s-%d",level,j)
   p.Targets=append(p.Targets,fleet.Target{
    Namespace:ns,Assessment:"p5-"+rank+"-"+slot,Workload:"p5-"+slot,
    Image:fmt.Sprintf("example.invalid/p@sha256:%064x",4*i+j),
    Class:[]v.Criticality{v.CriticalityHigh,v.CriticalityMedium,v.CriticalityLow}[i],
    Degraded:1080/budget,Untrusted:120})
  }
 }
 return p
}
func hcParse(p fleet.Plan)(fleet.Plan,error){
 b,e:=json.Marshal(p)
 if e!=nil{return fleet.Plan{},e}
 return fleet.Parse(b)
}
func TestHCRankResolve(t *testing.T){
 for _,ns:=range []string{"trg31-hc-u","trg31-hc-a"}{
  for _,rank:=range []string{"r01","r02","r60"}{
   for _,budget:=range []int{120,180}{
    p,e:=hcParse(hcTestPlan(ns,rank,budget))
    if e!=nil{t.Fatal(e)}
    api:=&hcProbe{rank:rank,uid:"one"}
    s:=&auditScope{Client:api,inventory:p,i:11}
    r:=&ArtifactTrustAssessmentReconciler{Client:s}
    raw,e:=r.buildCollector(v.SourceTypeControlledEvidence,ns)
    if e!=nil{t.Fatal(e)}
    c:=raw.(collector.ControlledEvidenceCollector)
    ctx:=context.Background()
    for i:=1;i<=2;i++{
     url,key,e:=c.Config.Resolve(ctx)
     if e!=nil || key!="probe" || url!="http://127.0.0.1:18773" || len(api.seen)!=i ||
      api.seen[i-1].Namespace!=ns || api.seen[i-1].Name!=ControlledEvidenceConfigMap+"-"+rank {
      t.Fatal("wrong evidence source",ns,rank,budget,e)
     }
    }
    api.uid="replaced"
    if _,_,e:=c.Config.Resolve(ctx);e==nil{t.Fatal("replacement accepted")}
    api.uid="one"
    api.rank="other"
    if _,_,e:=c.Config.Resolve(ctx);e==nil{t.Fatal("wrong rank accepted")}
    // Other ConfigMaps, including the native fault injector, are not remapped.
    k:=client.ObjectKey{Namespace:ns,Name:FaultInjectionConfigMap}
    if e:=s.Get(ctx,k,&core.ConfigMap{});e!=nil || api.seen[len(api.seen)-1]!=k{t.Fatal("foreign remap")}
   }
  }
 }
}
func TestHCRankReject(t *testing.T){
 for _,bad:=range []string{"r00","r61","r2","R02","r002","r03-high-1"}{
  if _,e:=hcParse(hcTestPlan("trg31-hc-u",bad,120));e==nil{t.Fatal("accepted",bad)}
 }
 for i:=0;i<9;i++{
  p:=hcTestPlan("trg31-hc-a","r02",180)
  switch i {
  case 0:p.Targets[11].Assessment="p5-r03-low-4"
  case 1:p.Targets[11].Namespace="trg31-hc-u"
  case 2:p.Targets[11].Workload="p5-low-3"
  case 3:p.Targets[11].Class=v.CriticalityMedium
  case 4:p.Action="evict"
  case 5:p.Mode=fleet.Controlled
  case 6:p.Tau=4
  case 7:p.Targets=p.Targets[:11]
  case 8:p.Budget=0
  }
  if _,e:=hcParse(p);e==nil{t.Fatal("accepted mutation",i)}
 }
}
''')
print("HC_OVERLAY",len(pins),flush=True)
