// SPDX-License-Identifier: Apache-2.0
// P3Conflict: one complementary 80-target wave. No GET, on its own,
// establishes convergence, process exit or absence of replacement Pods.
package controller

import (
 "context"
 "errors"
 "fmt"
 "time"

 app "k8s.io/api/apps/v1"
 core "k8s.io/api/core/v1"
 policyv1 "k8s.io/api/policy/v1"
 apierrors "k8s.io/apimachinery/pkg/api/errors"
 m "k8s.io/apimachinery/pkg/apis/meta/v1"
 "k8s.io/apimachinery/pkg/types"
 "sigs.k8s.io/controller-runtime/pkg/client"

 v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
)

var pcIncomplete=errors.New("eviction evidence incomplete")

// Record the actual namespaced lists used by the native c.targets function.
// Nothing in this wrapper services a read from cache.
type pcLists struct{
 client.Client
 sets *app.ReplicaSetList
 pods *core.PodList
}
func (s *pcLists) List(ctx context.Context,out client.ObjectList,opts ...client.ListOption)error{
 if err:=s.Client.List(ctx,out,opts...);err!=nil{return err}
 if out.GetContinue()!=""||out.GetResourceVersion()==""{return pcIncomplete}
 switch x:=out.(type){
 case *app.ReplicaSetList:s.sets=x
 case *core.PodList:s.pods=x
 default:return pcIncomplete
 }
 return nil
}

func pcOwner(p *core.Pod)*m.OwnerReference{
 ref:=m.GetControllerOf(p)
 if len(p.OwnerReferences)!=1||ref==nil||ref.APIVersion!="apps/v1"||ref.Kind!="ReplicaSet"||
  ref.UID==""||ref.Name==""{return nil}
 return ref
}

func pcAbsent(err error,name string)bool{
 var st *apierrors.StatusError
 if !apierrors.IsNotFound(err)||!errors.As(err,&st){return false}
 status:=st.ErrStatus
 return status.Code==404&&status.Reason==m.StatusReasonNotFound&&status.Details!=nil&&
  status.Details.Group==""&&status.Details.Name==name&&status.Details.Kind=="pods"
}

// The persisted revocation is authoritative while the matching ATA/status
// write is still pending. Never grant a stale revocation on a new subject.
func pcSame(f,live *frame31)bool{
 a,b:=f.desired,live.before
 d:=&live.dep
 return a.State==v.TrustStateRevoked&&a.Action==v.ActionEvict&&b.State==a.State&&b.Action==a.Action&&
  a.Generation>0&&a.Generation==b.Generation&&a.Version==b.Version&&a.Digest==b.Digest&&
  a.Binding==b.Binding&&a.KeyPin==b.KeyPin&&a.Issued.Equal(b.Issued)&&
  live.ata.UID==f.ata.UID&&live.ata.Generation==f.ata.Generation&&
  live.anchor.UID==f.anchor.UID&&live.anchor.ResourceVersion==f.anchor.ResourceVersion&&
  live.public.UID==f.public.UID&&live.public.ResourceVersion==f.public.ResourceVersion&&
  live.public.Data["state"]==string(v.TrustStateRevoked)&&
  live.public.Data["generation"]==fmt.Sprint(a.Generation)&&
  d.UID==f.dep.UID&&d.UID!=""&&d.Spec.Replicas!=nil&&*d.Spec.Replicas==0&&
  d.Annotations["trustgap.io/evict-scaled-to-zero"]=="true"&&d.DeletionTimestamp==nil
}

type pcSet struct{ Name,RV string;UID types.UID;Want int32;Gen,Observed int64 }
type pcPod struct{ Name,RV string; UID,Parent types.UID;Deleting bool }

// Require the exact ReplicaSet and all remaining owned sets at zero. Inspect
// the entire selected Pod list. An independently observed replacement never
// inherits the stale eviction, even if a name is reused.
func pcCohort(d *app.Deployment,original *core.Pod,rs []app.ReplicaSet,pods []core.Pod)([]pcSet,[]pcPod,bool){
 parent:=pcOwner(original)
 sets:=[]pcSet{}
 members:=[]pcPod{}
 if parent==nil||original.Namespace!=d.Namespace||original.UID==""||d.UID==""||
    d.Spec.Replicas==nil||*d.Spec.Replicas!=0||d.DeletionTimestamp!=nil{return sets,members,false}
 valid:=d.Generation>0&&d.Status.ObservedGeneration==d.Generation
 ids:=map[types.UID]string{}
 for i:=range rs{
  r:=&rs[i]
  ref:=m.GetControllerOf(r)
  if ref==nil||ref.UID!=d.UID{
   if r.Spec.Template.Labels[target31]==d.Name||r.UID==parent.UID{valid=false}
   continue
  }
  if r.UID==""||r.Name==""||r.ResourceVersion==""||r.Spec.Replicas==nil||r.Namespace!=d.Namespace||
     len(r.OwnerReferences)!=1||ref.Name!=d.Name||ref.Kind!="Deployment"||ref.APIVersion!="apps/v1"||
     ids[r.UID]!=""||r.DeletionTimestamp!=nil{valid=false;continue}
  ids[r.UID]=r.Name
  sets=append(sets,pcSet{r.Name,r.ResourceVersion,r.UID,*r.Spec.Replicas,r.Generation,r.Status.ObservedGeneration})
  if *r.Spec.Replicas!=0||r.Generation<1||r.Status.ObservedGeneration!=r.Generation{valid=false}
 }
 if ids[parent.UID]!=parent.Name{valid=false}
 for i:=range pods{
  p:=&pods[i]
  ref:=pcOwner(p)
  if ref==nil||ids[ref.UID]!=ref.Name||p.Namespace!=d.Namespace||p.UID==""||p.ResourceVersion==""{
   valid=false
   continue
  }
  members=append(members,pcPod{p.Name,p.ResourceVersion,p.UID,ref.UID,p.DeletionTimestamp!=nil})
  if p.UID!=original.UID||p.Name!=original.Name||ref.UID!=parent.UID{valid=false}
 }
 return sets,members,valid&&len(members)<=1
}

func (c *control31) pcEvict(ctx context.Context,f *frame31,p *core.Pod,ev *policyv1.Eviction)error{
 req,_:=ctx.Value(dispatchID{}).(string)
 parent:=pcOwner(p)
 if req==""||c.backend!="B"||c.ns!=fixNS||p.Namespace!=c.ns||p.UID==""||p.ResourceVersion==""||
  parent==nil||f.desired.State!=v.TrustStateRevoked||f.desired.Action!=v.ActionEvict||
  ev.DeleteOptions==nil||ev.DeleteOptions.Preconditions==nil{return pcIncomplete}
 posts:=0
 submit:=func(current *core.Pod)error{
  if current.UID!=p.UID||current.Name!=p.Name||current.Namespace!=p.Namespace||
     current.ResourceVersion==""||posts>=2{return pcIncomplete}
  fresh:=ev.DeepCopy()
  fresh.DeleteOptions.Preconditions=&m.Preconditions{UID:&current.UID,ResourceVersion:&current.ResourceVersion}
  posts++
  e:=c.SubResource("eviction").Create(ctx,current.DeepCopy(),fresh)
  emitMany("eviction",map[string]any{"phase":"post","request_id":req,"slot":c.index,"attempt":posts,
   "target":c.work,"deployment_uid":f.dep.UID,"ata_uid":f.ata.UID,"generation":f.desired.Generation,
   "pod":p.Name,"uid":p.UID,"rv":current.ResourceVersion,"rs":parent.UID,"result":errorKind(e)})
  return e
 }
 e:=submit(p)
 if e==nil||(!apierrors.IsConflict(e)&&!apierrors.IsNotFound(e)){return e}
 conflict:=apierrors.IsConflict(e)
 // A 404 from an eviction subresource is not a Pod GET. Require the latter,
 // with the exact Status kind and name. Conflicts also need a fresh fence.
 for pass:=1;pass<=3;pass++{
  if pass>1{
   select{case <-ctx.Done():return ctx.Err();case <-time.After(time.Duration(pass)*40*time.Millisecond):}
  }
  var now core.Pod
  readErr:=c.Get(ctx,client.ObjectKeyFromObject(p),&now)
  missing:=pcAbsent(readErr,p.Name)
  emitMany("eviction",map[string]any{"phase":"get","request_id":req,"slot":c.index,"attempt":posts,
    "pass":pass,"pod":p.Name,"uid":p.UID,"result":errorKind(readErr),"absent":missing,
    "current_uid":now.UID,"current_rv":now.ResourceVersion,"deleting":now.DeletionTimestamp!=nil})
  if readErr!=nil&&!missing{return readErr}
  if !conflict{
   if missing{return nil}
   return pcIncomplete
  }
  var current frame31
  if e=c.load(ctx,&current);e!=nil{return e}
  if !pcSame(f,&current){return pcIncomplete}
  lists:=&pcLists{Client:c.Client}
  reader:=*c
  reader.Client=lists
  owned,e:=reader.targets(ctx,&current)
  if e!=nil{return e}
  if lists.sets==nil||lists.pods==nil{return pcIncomplete}
  sets,cohort,safe:=pcCohort(&current.dep,p,lists.sets.Items,owned)
  d:=&current.dep
  emitMany("eviction",map[string]any{"phase":"fence","request_id":req,"slot":c.index,"pass":pass,
    "pod":p.Name,"uid":p.UID,"attempt":posts,"authorized":safe,"ata_uid":current.ata.UID,
    "deployment_uid":d.UID,"dep_rv":d.ResourceVersion,"dep_gen":d.Generation,"observed":d.Status.ObservedGeneration,
    "desired":*d.Spec.Replicas,"marker":d.Annotations["trustgap.io/evict-scaled-to-zero"],
    "generation":current.before.Generation,"state":current.before.State,"action":current.before.Action,
    "anchor_uid":current.anchor.UID,"anchor_rv":current.anchor.ResourceVersion,"channel_uid":current.public.UID,
    "channel_rv":current.public.ResourceVersion,"sets_rv":lists.sets.ResourceVersion,"pods_rv":lists.pods.ResourceVersion,
    "sets":sets,"members":cohort})
  if !missing&&now.UID!=p.UID{return pcIncomplete}
  for _,q:=range owned{if q.UID!=p.UID{return pcIncomplete}}
  if !safe{continue}
  if missing&&len(owned)==0{
   emitMany("eviction",map[string]any{"phase":"absence","request_id":req,"slot":c.index,
    "uid":p.UID,"pod":p.Name,"attempt":posts,"pass":pass})
   return nil
  }
  if missing||len(owned)!=1||posts>=2||pass==3||now.DeletionTimestamp!=nil{continue}
  x:=&owned[0]
  if x.DeletionTimestamp!=nil||x.ResourceVersion!=now.ResourceVersion||x.ResourceVersion==p.ResourceVersion{continue}
  // One bounded retry using the confirmed new resourceVersion and the
  // original UID. A retry acceptance must itself be followed by absence.
  e=submit(x)
  if e!=nil&&!apierrors.IsConflict(e)&&!apierrors.IsNotFound(e){return e}
 }
 return pcIncomplete
}
