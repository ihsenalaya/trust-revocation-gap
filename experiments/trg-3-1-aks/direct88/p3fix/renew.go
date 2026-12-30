// SPDX-License-Identifier: Apache-2.0
// AKS-only readiness barrier. The normal dispatcher's queue, deadlines,
// worker count, limiter and post-trigger step are never replaced.
package controller

import (
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "net/http"
 "os"
 "reflect"
 "sync"
 "time"

 app "k8s.io/api/apps/v1"
 core "k8s.io/api/core/v1"
 netv1 "k8s.io/api/networking/v1"
 apierrors "k8s.io/apimachinery/pkg/api/errors"
 m "k8s.io/apimachinery/pkg/apis/meta/v1"
 "k8s.io/apimachinery/pkg/labels"
 "k8s.io/apimachinery/pkg/runtime/schema"
 "sigs.k8s.io/controller-runtime/pkg/client"

 v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
 "github.com/ihsenalaya/trust-revocation-gap/operator/internal/fleet"
)

const fixNS = "trg31-hc-a"
const fixIO = 6
const fixGuard = 500*time.Millisecond

// All signals are private to the new, exclusive per-attempt working directory.
// A signal permits one phase transition only. It never grants a decision.
type fixPrepare func(context.Context,string)error

func fixSignal(name,digest string)error{
 f,e:=os.OpenFile("fix."+name,os.O_CREATE|os.O_EXCL|os.O_WRONLY,0600)
 if e!=nil{return e}
 _,e=f.WriteString(digest)
 closeErr:=f.Close()
 return errors.Join(e,closeErr)
}

func fixReady(name,digest string)(bool,error){
 path:="fix."+name
 info,e:=os.Lstat(path)
 if os.IsNotExist(e){return false,nil}
 if e!=nil{return false,e}
 if !info.Mode().IsRegular()||info.Size()>64{return false,errors.New("bad signal")}
 if info.Size()<64{return false,nil}
 b,e:=os.ReadFile(path)
 if e!=nil{return false,e}
 if len(digest)!=64||string(b)!=digest{return false,errors.New("signal scope")}
 return true,nil
}

func fixWait(ctx context.Context,name,digest string)error{
 tick:=time.NewTicker(5*time.Millisecond);defer tick.Stop()
 for {
  ready,e:=fixReady(name,digest)
  if e!=nil||ready{return e}
  select{case <-ctx.Done():return ctx.Err();case <-tick.C:}
 }
}

// Shared snapshots apply ONLY while the dispatcher is drained. Writes are
// delegated to the real client with the original resourceVersion. No map can
// satisfy a GET outside the requested namespace or outside the current wave.
type fixView struct{
 client.Client
 ata map[string]*v.ArtifactTrustAssessment
 dep map[string]*app.Deployment
 cm map[string]*core.ConfigMap
 sets *app.ReplicaSetList
 pods *core.PodList
 np *netv1.NetworkPolicyList
}

func (s *fixView) Get(ctx context.Context,k client.ObjectKey,dst client.Object,opts ...client.GetOption)error{
 if k.Namespace!=fixNS||len(opts)!=0||ctx.Err()!=nil{return fleet.ErrPlan}
 switch o:=dst.(type){
 case *v.ArtifactTrustAssessment:
  if x:=s.ata[k.Name];x!=nil{x.DeepCopyInto(o);return nil}
 case *app.Deployment:
  if x:=s.dep[k.Name];x!=nil{x.DeepCopyInto(o);return nil}
 case *core.ConfigMap:
  if x:=s.cm[k.Name];x!=nil{x.DeepCopyInto(o);return nil}
 case *netv1.NetworkPolicy:
  if s.np==nil||s.np.Continue!=""||s.np.ResourceVersion==""{return fleet.ErrPlan}
  for _,x:=range s.np.Items{if x.Name==k.Name{return errors.New("policy remains")}}
  // Only from a complete, unfiltered namespace LIST. Preserve the client
  // semantics consumed by c.network for a verified absence.
  return apierrors.NewNotFound(schema.GroupResource{Group:"networking.k8s.io",Resource:"networkpolicies"},k.Name)
 }
 return errors.New("incomplete renewal snapshot")
}

func (s *fixView) List(ctx context.Context,dst client.ObjectList,opts ...client.ListOption)error{
 opt:=(&client.ListOptions{}).ApplyOptions(opts)
 if ctx.Err()!=nil||opt.Namespace!=fixNS||opt.FieldSelector!=nil||opt.LabelSelector!=nil||
    opt.Limit!=0||opt.Continue!=""{return fleet.ErrPlan}
 // Targets is read-only. Copies prevent aliasing mutable fields across jobs.
 switch x:=dst.(type){
 case *app.ReplicaSetList:if s.sets!=nil{s.sets.DeepCopyInto(x);return nil}
 case *core.PodList:if s.pods!=nil{s.pods.DeepCopyInto(x);return nil}
 }
 return errors.New("missing cohort snapshot")
}

func fixBulk(ctx context.Context,n,limit int,fn func(int)error)error{
 if n<1||limit<1{return fleet.ErrPlan}
 g,done:=context.WithCancel(ctx);defer done()
 var wg sync.WaitGroup
 var once sync.Once
 var err error
 jobs:=make(chan int,n)
 for i:=0;i<n;i++{jobs<-i}
 close(jobs)
 for j:=0;j<min(n,limit);j++{
  wg.Add(1)
  go func(){
   defer wg.Done()
   for i:=range jobs{
    if g.Err()!=nil{return}
    if e:=fn(i);e!=nil{once.Do(func(){err=e;done()});return}
   }
  }()
 }
 wg.Wait()
 if err!=nil{return err}
 return ctx.Err()
}

func fixSnapshot(ctx context.Context,api client.Client,tag string,full bool)(*fixView,error){
 view:=&fixView{Client:api,ata:map[string]*v.ArtifactTrustAssessment{},dep:map[string]*app.Deployment{},cm:map[string]*core.ConfigMap{}}
 a,d,c:=&v.ArtifactTrustAssessmentList{},&app.DeploymentList{},&core.ConfigMapList{}
 var src core.ConfigMap
 ns:=client.InNamespace(fixNS)
 selector:=client.MatchingLabels{"trg31.io/direct88":tag}
 lists:=[]client.ObjectList{a,d,c}
 if full{
  view.sets=&app.ReplicaSetList{}
  view.pods=&core.PodList{}
  view.np=&netv1.NetworkPolicyList{}
  lists=append(lists,view.sets,view.pods,view.np)
 }
 e:=fixBulk(ctx,len(lists)+1,fixIO,func(i int)error{
  if i==len(lists){
   return api.Get(ctx,client.ObjectKey{Namespace:fixNS,Name:ControlledEvidenceConfigMap+"-"+tag},&src)
  }
  opts:=[]client.ListOption{ns}
  if i<=1{opts=append(opts,selector)}
  if i==2{opts=append(opts,client.MatchingLabels{"trg31.io/manager":"controller31"})}
  obj:=lists[i]
  if e:=api.List(ctx,obj,opts...);e!=nil{return e}
  if obj.GetResourceVersion()==""||obj.GetContinue()!=""{return errors.New("partial list")}
  return nil
 })
 if e!=nil{return nil,e}
 if src.Immutable==nil||!*src.Immutable||src.UID==""||src.DeletionTimestamp!=nil||
  src.Labels["trg31.io/direct88"]!=tag||src.Data["baseURL"]!="http://127.0.0.1:18773"||src.Data["trustedPublicKeyB64"]==""{return nil,fleet.ErrPlan}
 view.cm[src.Name]=&src
 for i:=range a.Items{x:=&a.Items[i];view.ata[x.Name]=x}
 for i:=range d.Items{x:=&d.Items[i];view.dep[x.Name]=x}
 for i:=range c.Items{x:=&c.Items[i];view.cm[x.Name]=x}
 if len(view.ata)!=len(a.Items)||len(view.dep)!=len(d.Items)||len(view.cm)!=len(c.Items)+1{return nil,fleet.ErrPlan}
 return view,nil
}

func fixFresh(old,x record31,since,now time.Time)bool{
 return old.State==v.TrustStateTrusted&&old.Action==""&&old.valid()&&
  x.valid()&&x.Binding==old.Binding&&x.KeyPin==old.KeyPin&&x.State==v.TrustStateTrusted&&x.Action==""&&
  x.Generation==old.Generation+1&&x.Version>old.Version&&x.Issued.After(old.Issued)&&
  !x.Issued.Before(since)&&!x.Issued.After(x.Decided)&&!x.Decided.After(now)&&
  x.Expires.Equal(x.Issued.Add(lease31))&&x.Expires.After(now.Add(fixGuard))
}

func fixPolicy(s *fixView,f *frame31)error{
 if s.np==nil||s.pods==nil||s.sets==nil||s.np.ResourceVersion==""||s.np.Continue!=""{return fleet.ErrPlan}
 for _,policy:=range s.np.Items{
  sel,e:=m.LabelSelectorAsSelector(&policy.Spec.PodSelector)
  if e!=nil||sel.Matches(labels.Set(f.dep.Spec.Template.Labels)){return errors.New("template policy")}
  for _,pod:=range s.pods.Items{
   if pod.Labels[target31]==f.dep.Name&&sel.Matches(labels.Set(pod.Labels)){return errors.New("pod policy")}
  }
 }
 return nil
}

func fixRenew(ctx context.Context,session string,p fleet.Plan,n int,api client.Client,h *http.Client,gate *sourceBudget)error{
 ctx,cancel:=context.WithTimeout(ctx,60*time.Second);defer cancel()
 count:=len(p.Targets)
 tag:=p.Targets[0].Workload[:5]
 emit:=func(phase string){
  emitMany("prepare",map[string]any{"session":session,"phase":phase,"targets":count,"workers":n,"io_limit":fixIO})
 }
 emit("drained")
 if e:=fixSignal("drained",p.Digest);e!=nil{return e}
 // Collect inventory before requesting fresh signatures. This time is never
 // subtracted from the resulting validity windows.
 before,e:=fixSnapshot(ctx,api,tag,false)
 if e!=nil{return e}
 if len(before.ata)!=count||len(before.dep)!=count{return fleet.ErrPlan}
 frames:=make([]frame31,count)
 controllers:=make([]*control31,count)
 for i,t:=range p.Targets{
  slot:=i
  c:=&control31{Client:before,backend:"B",ns:t.Namespace,name:t.Assessment,work:t.Workload,image:t.Image,
   index:i,clock:time.Now,http:sourceMany{h,gate,&countersMany{},p.Mode,string(t.Class),i},
   verifyTarget:func(ata *v.ArtifactTrustAssessment)bool{return p.Matches(slot,ata)}}
  controllers[i]=c
  f:=&frames[i]
  if e:=c.load(ctx,f);e!=nil{return e}
  if f.ata.Status.TrustState!=v.TrustStateTrusted||f.ata.Status.ObservedGeneration!=f.ata.Generation||
     *f.dep.Spec.Replicas!=1||f.before.State!=v.TrustStateTrusted||
     !reflect.DeepEqual(f.public.Data,f.before.data("applied")){return errors.New("not trusted before refresh")}
 }
 // Allow the existing 40/s limiter to replenish its own burst, not a second bucket.
 select{case <-ctx.Done():return ctx.Err();case <-time.After(1500*time.Millisecond):}
 since:=time.Now().UTC()
 emit("request")
 if e:=fixSignal("request",p.Digest);e!=nil{return e}
 if e:=fixWait(ctx,"issued",p.Digest);e!=nil{return e}
 emit("issued")
 // Never exceed the configured concurrency for signature appraisal.
 if e:=fixBulk(ctx,count,n,func(i int)error{
  c,f:=controllers[i],&frames[i]
  id:=fmt.Sprintf("%s-pre-%02d",session,i)
  emitMany("renew",map[string]any{"session":session,"slot":i,"request_id":id})
  x,e:=c.appraise(context.WithValue(ctx,dispatchID{},id),f)
  if e!=nil{return e}
  if !fixFresh(f.before,x,since,c.clock()){return errors.New("not a fresh grant")}
  f.desired=x
  t031(c.backend,&f.ata,string(f.dep.UID),x.Generation,x.State)
  return nil
 });e!=nil{return e}
 emit("appraised")
 // Two ordered writes for each target, independent targets may overlap.
 if e:=fixBulk(ctx,count,fixIO,func(i int)error{
  c,f:=controllers[i],&frames[i]
  b,e:=json.Marshal(f.desired)
  if e!=nil{return e}
  if e=c.save(ctx,f,&f.anchor,anchor31,map[string]string{"record":string(b)});e!=nil{return e}
  return c.pending(ctx,f)
 });e!=nil{return e}
 emit("pending")
 current,e:=fixSnapshot(ctx,api,tag,true)
 if e!=nil{return e}
 if len(current.ata)!=count||len(current.dep)!=count{return fleet.ErrPlan}
 sourceName:=ControlledEvidenceConfigMap+"-"+tag
 a,b:=before.cm[sourceName],current.cm[sourceName]
 if a.UID!=b.UID||a.ResourceVersion!=b.ResourceVersion{return fleet.ErrPlan}
 // The native identity and owner checks run against fresh complete reads after
 // publication of pending. No policy creation, repair or deletion is admissible.
 if e:=fixBulk(ctx,count,n,func(i int)error{
  c,f:=controllers[i],&frames[i]
  c.Client=current
  ata,dep:=current.ata[c.name],current.dep[c.work]
  if ata==nil||dep==nil||ata.ResourceVersion!=f.ata.ResourceVersion||dep.Generation!=f.dep.Generation{return fleet.ErrPlan}
  if e:=fixPolicy(current,f);e!=nil{return e}
  if e:=c.enforce(ctx,f);e!=nil{return e}
  if !f.desired.Expires.After(c.clock().Add(fixGuard)){return errors.New("expired before application")}
  return nil
 });e!=nil{return e}
 emit("fenced")
 if e:=fixBulk(ctx,count,fixIO,func(i int)error{
  c,f:=controllers[i],&frames[i]
  if !f.desired.Expires.After(c.clock().Add(fixGuard)){return errors.New("expired during publish")}
  if e:=c.save(ctx,f,&f.public,channel31,f.desired.data("applied"));e!=nil{return e}
  if e:=c.status(ctx,f,"applied");e!=nil{return e}
  return nil
 });e!=nil{return e}
 for _,f:=range frames{if !f.desired.Expires.After(time.Now().Add(fixGuard)){return errors.New("short grant")}}
 emit("ready")
 if e:=fixSignal("ready",p.Digest);e!=nil{return e}
 if e:=fixWait(ctx,"release",p.Digest);e!=nil{return e}
 for _,f:=range frames{if !f.desired.Expires.After(time.Now()){return errors.New("expired at release")}}
 emit("released")
 return nil
}
