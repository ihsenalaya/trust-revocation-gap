// SPDX-License-Identifier: Apache-2.0
package controller

import (
 "context"
 "encoding/json"
 "fmt"
 "net/http"
 "sync"
 "sync/atomic"
 "testing"
 "time"

 v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
 "github.com/ihsenalaya/trust-revocation-gap/operator/internal/fleet"
 apps "k8s.io/api/apps/v1"
 core "k8s.io/api/core/v1"
 netv1 "k8s.io/api/networking/v1"
 policyv1 "k8s.io/api/policy/v1"
 ae "k8s.io/apimachinery/pkg/api/errors"
 m "k8s.io/apimachinery/pkg/apis/meta/v1"
 "k8s.io/apimachinery/pkg/types"
 "k8s.io/client-go/util/flowcontrol"
 "sigs.k8s.io/controller-runtime/pkg/client"
 "sigs.k8s.io/controller-runtime/pkg/client/fake"
 "sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

func inventoryMany(t *testing.T,n int,audit bool)fleet.Plan{
 t.Helper()
 p:=fleet.Plan{Version:1,Action:"evict",Strategy:"PeriodicUniform",Mode:"native",Tau:3,QPS:40,Burst:60}
 if audit{p.Action="audit";p.Strategy="Adaptive";p.Tau=9;p.Budget=120}
 for i:=0;i<n;i++{
  x:=fleet.Target{Namespace:fmt.Sprintf("trg31-job-%02d",i),Assessment:"assessment",Workload:"target",Image:fmt.Sprintf("example.invalid/app@sha256:%064x",i+1),Class:v.CriticalityMedium,Degraded:15,Untrusted:60}
  if audit{x.Class=[]v.Criticality{v.CriticalityHigh,v.CriticalityMedium,v.CriticalityLow}[i%3];x.Degraded=9;x.Untrusted=120}
  p.Targets=append(p.Targets,x)
 }
 b,e:=json.Marshal(p)
 must31(t,e)
 p,e=fleet.Parse(b)
 must31(t,e)
 return p
}

// Exercise the real dispatcher, including simultaneous completions. No
// sleeps are used for scheduling correctness; the timeout only detects stalls.
func TestMultiWaveMatrix(t *testing.T){
 for _,n:=range []int{10,20,40,80}{
  p:=inventoryMany(t,n,false)
  for _,concurrency:=range []int{1,2,4,8}{
   t.Run(fmt.Sprintf("%dx%d",n,concurrency),func(t *testing.T){
    ctx,cancel:=context.WithTimeout(bg31,15*time.Second)
    defer cancel()
    jobs:=make([]workerMany,n)
    reached:=make(chan struct{})
    var active,peak,total atomic.Int32
    seen:=make([]atomic.Int32,n)
    for i:=range jobs{
     idx:=i
     jobs[i]=workerMany{func(run context.Context)(time.Duration,error){
      count:=active.Add(1)
      defer active.Add(-1)
      for old:=peak.Load();count>old;old=peak.Load(){
       if peak.CompareAndSwap(old,count){break}
      }
      seen[idx].Add(1)
      call:=total.Add(1)
      if int(call)==concurrency{close(reached)}
      select{case <-reached:case <-run.Done():return 0,run.Err()}
      if int(call)==n{cancel()}
      return time.Hour,nil
     },&countersMany{}}
    }
    must31(t,dispatch(ctx,p,concurrency,"B",jobs))
    if int(peak.Load())!=concurrency || active.Load()!=0 || int(total.Load())!=n{t.Fatal("worker accounting")}
    for i:=range seen{if seen[i].Load()!=1{t.Fatal("duplicate or missed dispatch",i)}}
   })
  }
 }
}

// Build real, distinct signed statements and Kubernetes objects in a single
// fake API. Reconciliation, status, owner checks and persistence are unchanged.
type stackMany struct{
 p fleet.Plan
 labs []*lab31
 base client.WithWatch
 api client.Client
 jobs []workerMany
 issued atomic.Uint64
 err503 atomic.Bool
 evictions atomic.Int32
}
func stack(t *testing.T,n int,audit bool)*stackMany{
 t.Helper()
 f:=&stackMany{p:inventoryMany(t,n,audit)}
 var objects []client.Object
 for i,x:=range f.p.Targets{
  l:=new31(t)
  var ata v.ArtifactTrustAssessment
  var dep apps.Deployment
  var cfg core.ConfigMap
  l.get(l.c.name,&ata);l.get(l.c.work,&dep);l.get(ControlledEvidenceConfigMap,&cfg)
  ata.Namespace=x.Namespace;dep.Namespace=x.Namespace;cfg.Namespace=x.Namespace
  ata.UID=types.UID(fmt.Sprintf("a-%d",i));dep.UID=types.UID(fmt.Sprintf("d-%d",i))
  ata.Spec.Workload.Namespace=x.Namespace
  ata.Spec.ArtifactRef=x.Image
  ata.Spec.Criticality=x.Class
  ata.Spec.SchedulingStrategy=f.p.Strategy
  ata.Spec.StalenessBudget=m.Duration{Duration:time.Duration(f.p.Tau)*time.Second}
  ata.Spec.Sources[0].DegradedCeiling=m.Duration{Duration:time.Duration(x.Degraded)*time.Second}
  ata.Spec.Sources[0].UntrustedCeiling=m.Duration{Duration:time.Minute}
  if audit{
   ata.Spec.Sources[0].UntrustedCeiling=m.Duration{Duration:2*time.Minute}
   ata.Spec.EnforcementPolicy=v.EnforcementPolicy{OnRevoked:v.ActionAudit,OnDegraded:v.ActionAudit,OnUntrusted:v.ActionAudit}
  }
  dep.Spec.Template.Spec.Containers[0].Image=x.Image
  l.c.image=x.Image
  l.c.ns=x.Namespace
  l.next("trusted",1)
  objects=append(objects,&ata,&dep,&cfg)
  f.labs=append(f.labs,l)
 }
 f.base=fake.NewClientBuilder().WithScheme(f.labs[0].base.Scheme()).WithStatusSubresource(&v.ArtifactTrustAssessment{}).WithObjects(objects...).Build()
 f.api=interceptor.NewClient(f.base,interceptor.Funcs{
  Create:func(ctx context.Context,b client.WithWatch,o client.Object,opts ...client.CreateOption)error{
   if o.GetNamespace()==f.p.Targets[0].Namespace && o.GetName()=="trustgap-quarantine-target" && f.err503.Swap(false){return ae.NewServiceUnavailable("test")}
   o.SetUID(types.UID(fmt.Sprintf("%s-%s-%d",o.GetNamespace(),o.GetName(),f.issued.Add(1))))
   return b.Create(ctx,o,opts...)
  },
  SubResourceCreate:func(ctx context.Context,b client.Client,sub string,o,body client.Object,opts ...client.SubResourceCreateOption)error{
   eviction,ok:=body.(*policyv1.Eviction)
   if !ok || sub!="eviction" || eviction.DeleteOptions==nil || eviction.DeleteOptions.Preconditions==nil{return fleet.ErrPlan}
   pre:=eviction.DeleteOptions.Preconditions
   if pre.UID==nil || *pre.UID!=o.GetUID() || pre.ResourceVersion==nil || *pre.ResourceVersion!=o.GetResourceVersion(){return fleet.ErrPlan}
   f.evictions.Add(1)
   return b.Delete(ctx,o,client.Preconditions(*pre))
  },
 })
 for _,l:=range f.labs{l.base=f.base}
 f.restart()
 return f
}
func (s *stackMany)restart(){
 s.jobs=nil
 gate:=paced(s.p.Gap())
 for i,l:=range s.labs{
  s.jobs=append(s.jobs,makeWorker(s.p,i,"B",false,s.api,s.base.Scheme(),l,gate,l.c.clock))
 }
}
func (s *stackMany)one(i int)outcomeMany{
 return s.jobs[i].execute(bg31,dispatchMany{id:requestID("fixture",i,s.jobs[i].totals.calls.Load()+1),begin:time.Now()})
}
func (s *stackMany)wave(n int)[]outcomeMany{
 out:=make([]outcomeMany,len(s.jobs))
 sem:=make(chan struct{},n)
 var wg sync.WaitGroup
 for i:=range out{
  wg.Add(1)
  sem<-struct{}{}
  go func(j int){defer wg.Done();defer func(){<-sem}();out[j]=s.one(j)}(i)
 }
 wg.Wait()
 return out
}
func TestMultiSignedAudit(t *testing.T){
 s:=stack(t,12,true)
 for i,l:=range s.labs{
  if i%2==1{l.next("revoked",2)}
 }
 for i,r:=range s.wave(4){
  must31(t,r.err)
  if r.calls!=1 || r.next!=s.p.Period(i){t.Fatal(i,r.calls,r.next,s.p.Period(i))}
  var a v.ArtifactTrustAssessment
  s.labs[i].get("assessment",&a)
  want:=v.TrustStateTrusted
  if i%2==1{want=v.TrustStateRevoked}
  if a.Status.TrustState!=want{t.Fatal(i,a.Status.TrustState)}
  if !ae.IsNotFound(s.base.Get(bg31,s.labs[i].c.key(anchor31),&core.ConfigMap{})){t.Fatal("audit issued a lease")}
 }
 if s.evictions.Load()!=0{t.Fatal("audit affected pods")}
 var drift v.ArtifactTrustAssessment
 s.labs[1].get("assessment",&drift)
 drift.Spec.EnforcementPolicy.OnRevoked=v.ActionEvict
 must31(t,s.base.Update(bg31,&drift))
 if s.one(1).err==nil{t.Fatal("audit accepted active policy drift")}
}
func TestMultiSignedEighty(t *testing.T){
 s:=stack(t,80,false)
 for i,r:=range s.wave(8){
  must31(t,r.err)
  if r.calls!=1{t.Fatal("missing source",i)}
 }
 for i,l:=range s.labs{
  if i%2==0{l.scale(1);l.pod(fmt.Sprintf("pod-%d",i));l.next("revoked",2)}
 }
 s.err503.Store(true)
 for i,r:=range s.wave(8){
  if (r.err!=nil)!=(i==0){t.Fatal(i,r.err)}
  var pub core.ConfigMap
  s.labs[i].get(channel31,&pub)
  state,op,gen:="TRUSTED","applied","1"
  if i%2==0{state,gen="REVOKED","2"}
  if i==0{op="failed"}
  if pub.Data["state"]!=state || pub.Data["operational"]!=op || pub.Data["generation"]!=gen{t.Fatal("mixed outcome",i,pub.Data)}
 }
 if s.evictions.Load()!=40{t.Fatal("eviction count",s.evictions.Load())}
 s.restart()
 must31(t,s.one(0).err)
 var np netv1.NetworkPolicy
 s.labs[0].get("trustgap-quarantine-target",&np)
 before:=np.ResourceVersion
 if len(np.OwnerReferences)!=1 || np.OwnerReferences[0].UID!="a-0"{t.Fatal("foreign policy")}
 s.labs[0].issue(s.labs[0].c.image,"trusted",1,s.labs[0].now)
 if s.one(0).err==nil{t.Fatal("stale authorization")}
 s.labs[0].get(np.Name,&np)
 if np.ResourceVersion!=before || s.evictions.Load()!=40{t.Fatal("non-idempotent restart")}
 s.labs[0].next("trusted",3)
 must31(t,s.one(0).err)
 if !ae.IsNotFound(s.base.Get(bg31,s.labs[0].c.key(np.Name),&netv1.NetworkPolicy{})){t.Fatal("fresh release did not converge")}
 s.labs[2].get(np.Name,&np)
 if np.OwnerReferences[0].UID!="a-2"{t.Fatal("cross-release")}
}

type fakeRound func(*http.Request)(*http.Response,error)
func (f fakeRound)RoundTrip(r *http.Request)(*http.Response,error){return f(r)}
func TestMultiKubeBudget(t *testing.T){
 var calls int
 b:=kubeBudget{flowcontrol.NewTokenBucketRateLimiter(1,1),fakeRound(func(*http.Request)(*http.Response,error){
  calls++
  return &http.Response{StatusCode:429},nil
 })}
 r,e:=http.NewRequest("GET","https://fixture.invalid/",nil)
 must31(t,e)
 x,e:=b.RoundTrip(r)
 must31(t,e)
 if x.StatusCode!=429{t.Fatal(x)}
 ctx,cancel:=context.WithCancel(bg31)
 cancel()
 if _,e=b.RoundTrip(r.WithContext(ctx));e==nil || calls!=1{t.Fatal("unmetered transport")}
}
func TestMultiGetBudget(t *testing.T){
 before:=time.Now()
 budget:=paced(10*time.Millisecond)
 for i:=0;i<4;i++{
  granted,e:=budget.admit(bg31)
  must31(t,e)
  if granted.Sub(before)<10*time.Millisecond{t.Fatal("pacing")}
  before=granted
 }
 ctx,stop:=context.WithCancel(bg31);stop()
 if _,e:=budget.admit(ctx);e==nil{t.Fatal("cancelled grant")}
}

func TestMultiPartialFailure(t *testing.T){
 for _,code:=range []int{503,429,409}{
  t.Run(fmt.Sprint(code),func(t *testing.T){
   s:=stack(t,2,false)
   for i,r:=range s.wave(2){
    must31(t,r.err)
    s.labs[i].next("revoked",2)
   }
   for _,r:=range s.wave(2){must31(t,r.err)}
   l:=s.labs[0]
   name:="trustgap-quarantine-target"
   var a,b netv1.NetworkPolicy
   l.get(name,&a)
   s.labs[1].get(name,&b)
   oldUID:=a.UID
   a.Spec.PolicyTypes=nil
   must31(t,s.base.Update(bg31,&a))
   clean:=s.api
   l.faults[name]=[]int{code}
   s.api=interceptor.NewClient(s.base,interceptor.Funcs{
    Update:func(ctx context.Context,b client.WithWatch,obj client.Object,opts ...client.UpdateOption)error{
     if obj.GetName()==name && obj.GetNamespace()==l.c.ns{
      if e:=l.fault(name);e!=nil{return e}
     }
     return b.Update(ctx,obj,opts...)
    },
   })
   s.restart()
   if r:=s.one(0);errorKind(r.err)!=fmt.Sprint(code){t.Fatal("hidden API failure",r.err)}
   var ch core.ConfigMap
   l.get(channel31,&ch)
   if ch.Data["state"]!="REVOKED" || ch.Data["generation"]!="2" || ch.Data["operational"]!="failed"{t.Fatal("unexpected failure channel",ch.Data)}
   s.api=clean
   s.restart()
   for _,r:=range s.wave(2){must31(t,r.err)}
   l.get(name,&a)
   if a.UID!=oldUID || len(a.Spec.PolicyTypes)!=2{t.Fatal("repair missed or replaced owner")}
   must31(t,s.base.Delete(bg31,&a))
   s.restart()
   must31(t,s.one(0).err)
   l.get(name,&a)
   if a.UID==oldUID || len(a.Spec.PolicyTypes)!=2{t.Fatal("missing policy not recreated")}
   a.OwnerReferences[0].UID="other-owner"
   must31(t,s.base.Update(bg31,&a))
   l.next("trusted",3)
   if s.one(0).err==nil{t.Fatal("released a foreign policy")}
   var foreign,unchanged netv1.NetworkPolicy
   l.get(name,&foreign)
   s.labs[1].get(name,&unchanged)
   if foreign.ResourceVersion!=a.ResourceVersion || unchanged.ResourceVersion!=b.ResourceVersion{t.Fatal("interfered with foreign or independent object")}
  })
 }
}
func TestAuditWithheldOnChangedIdentity(t *testing.T){
 s:=stack(t,2,true)
 must31(t,s.one(0).err)
 l:=s.labs[0]
 var before,after v.ArtifactTrustAssessment
 l.get(l.c.name,&before)
 var d apps.Deployment
 l.get(l.c.work,&d)
 must31(t,s.base.Delete(bg31,&d))
 d.ResourceVersion=""
 d.UID="replaced"
 must31(t,s.base.Create(bg31,&d))
 if s.one(0).err==nil{t.Fatal("replaced deployment")}
 l.get(l.c.name,&after)
 if before.ResourceVersion!=after.ResourceVersion{t.Fatal("wrote status after identity drift")}
}
