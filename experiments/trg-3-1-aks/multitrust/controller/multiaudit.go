// SPDX-License-Identifier: Apache-2.0
package controller

import (
 "context"
 "errors"
 "time"

 v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
 "github.com/ihsenalaya/trust-revocation-gap/operator/internal/collector"
 "github.com/ihsenalaya/trust-revocation-gap/operator/internal/fleet"
 apps "k8s.io/api/apps/v1"
 "k8s.io/apimachinery/pkg/runtime"
 "k8s.io/apimachinery/pkg/types"
 ctrl "sigs.k8s.io/controller-runtime"
 "sigs.k8s.io/controller-runtime/pkg/client"
)

// Historical audit only: leave appraisal, the LastCheckedAt cache, and the
// operator's returned RequeueAfter in the original Reconcile implementation.
// Admission is not attached to this profile. RBAC need grant only status writes.
type auditScope struct{
 client.Client
 inventory fleet.Plan
 i int
 ata,work types.UID
 problem error
}
func (s *auditScope)Get(ctx context.Context,key client.ObjectKey,obj client.Object,opts ...client.GetOption)error{
 t:=s.inventory.Targets[s.i]
 if key.Namespace!=t.Namespace{return fleet.ErrPlan}
 e:=s.Client.Get(ctx,key,obj,opts...)
 switch x:=obj.(type){
 case *v.ArtifactTrustAssessment:
  if e==nil && (!s.inventory.Matches(s.i,x) || (s.ata!="" && s.ata!=x.UID)){e=fleet.ErrPlan}
  if e==nil{s.ata=x.UID}
  s.problem=e
 case *apps.Deployment:
  if e==nil && (x.Name!=t.Workload || x.UID=="" || x.DeletionTimestamp!=nil || (s.work!="" && s.work!=x.UID) ||
   len(x.Spec.Template.Spec.Containers)!=1 || x.Spec.Template.Spec.Containers[0].Image!=t.Image){e=fleet.ErrPlan}
  if e==nil{s.work=x.UID}else{s.problem=e}
 }
 return e
}
// Reconcile normally tolerates a workload lookup failure. In this profile
// a missing/changed inventory object must also suppress status writes.
type auditWriter struct{
 client.SubResourceWriter
 scope *auditScope
}
func (s *auditScope) Status() client.SubResourceWriter{
 return auditWriter{s.Client.Status(),s}
}
func (w auditWriter) Update(ctx context.Context,obj client.Object,opts ...client.SubResourceUpdateOption)error{
 a,ok:=obj.(*v.ArtifactTrustAssessment)
 s:=w.scope
 if s.problem!=nil{return s.problem}
 if !ok || s.work=="" || s.ata=="" || s.ata!=a.UID || !s.inventory.Matches(s.i,a){return fleet.ErrPlan}
 return w.SubResourceWriter.Update(ctx,obj,opts...)
}
// Only the label of the notification is retained. The API event stream is
// deliberately excluded to avoid writes via a second, unmetered client.
type auditRecorder struct{slot int}
func (r auditRecorder) Event(_ runtime.Object,kind,reason,_ string){
 emitMany("audit",map[string]any{"slot":r.slot,"type":kind,"reason":reason})
}
func (r auditRecorder) Eventf(obj runtime.Object,kind,reason,format string,_ ...interface{}){
 r.Event(obj,kind,reason,format)
}
func (r auditRecorder) AnnotatedEventf(obj runtime.Object,_ map[string]string,kind,reason,format string,_ ...interface{}){
 r.Event(obj,kind,reason,format)
}
type auditOnly struct{}
func (auditOnly)Apply(_ context.Context,a v.EnforcementAction,_ v.WorkloadRef,_ string)error{
 if a!=v.ActionAudit{return errors.New("active action prohibited in audit mode")}
 return nil
}
func auditJob(p fleet.Plan,i int,api client.Client,scheme *runtime.Scheme,h collector.HTTPDoer)reconcileMany{
 s:=&auditScope{Client:api,inventory:p,i:i}
 r:=&ArtifactTrustAssessmentReconciler{Client:s,Scheme:scheme,HTTPClient:h,Recorder:auditRecorder{i},Enforcer:auditOnly{}}
 req:=ctrl.Request{NamespacedName:types.NamespacedName{Namespace:p.Targets[i].Namespace,Name:p.Targets[i].Assessment}}
 return func(ctx context.Context)(time.Duration,error){
  s.problem=nil
  result,e:=r.Reconcile(ctx,req)
  if e==nil{e=s.problem}
  return result.RequeueAfter,e
 }
}
