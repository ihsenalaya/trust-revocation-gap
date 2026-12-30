// SPDX-License-Identifier: Apache-2.0
package controller

import (
 "errors"
 "testing"

 app "k8s.io/api/apps/v1"
 core "k8s.io/api/core/v1"
 apierrors "k8s.io/apimachinery/pkg/api/errors"
 m "k8s.io/apimachinery/pkg/apis/meta/v1"
 "k8s.io/apimachinery/pkg/runtime/schema"

 v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
)

func TestPCNeedsNamed404(t *testing.T){
 resource:=schema.GroupResource{Resource:"pods"}
 if !pcAbsent(apierrors.NewNotFound(resource,"subject"),"subject"){t.Fatal("named pod")}
 for _,e:=range []error{
  nil,errors.New("404"),apierrors.NewConflict(resource,"subject",errors.New("409")),
  apierrors.NewNotFound(resource,"other"),apierrors.NewNotFound(schema.GroupResource{Resource:"evictions"},"subject"),
  apierrors.NewNotFound(schema.GroupResource{Resource:"pods",Group:"other"},"subject"),
 }{if pcAbsent(e,"subject"){t.Fatal("unverified absence")}}
}

func pcObjects()(*app.Deployment,*app.ReplicaSet,*core.Pod){
 zero:=int32(0)
 yes:=true
 d:=&app.Deployment{}
 d.Name="pc-02-00"; d.Namespace=fixNS;d.UID="dep";d.Generation=3;d.Status.ObservedGeneration=3
 d.Spec.Replicas=&zero
 d.Annotations=map[string]string{"trustgap.io/evict-scaled-to-zero":"true"}
 r:=&app.ReplicaSet{}
 r.Namespace=d.Namespace;r.Name="set";r.UID="rs";r.ResourceVersion="1"
 r.Spec.Replicas=&zero;r.Generation=2;r.Status.ObservedGeneration=2
 r.OwnerReferences=[]m.OwnerReference{{APIVersion:"apps/v1",Kind:"Deployment",UID:d.UID,Name:d.Name,Controller:&yes}}
 p:=&core.Pod{}
 p.Namespace=d.Namespace;p.Name="subject";p.UID="pod";p.ResourceVersion="1"
 p.OwnerReferences=[]m.OwnerReference{{APIVersion:"apps/v1",Kind:"ReplicaSet",UID:r.UID,Name:r.Name,Controller:&yes}}
 return d,r,p
}

func TestPCOwnership(t *testing.T){
 d,r,p:=pcObjects()
 if _,members,ok:=pcCohort(d,p,[]app.ReplicaSet{*r},nil);!ok||len(members)!=0{t.Fatal("empty list")}
 if _,members,ok:=pcCohort(d,p,[]app.ReplicaSet{*r},[]core.Pod{*p});!ok||len(members)!=1{t.Fatal("live original")}
 if _,_,ok:=pcCohort(d,p,nil,nil);ok{t.Fatal("missing parent")}
 q:=p.DeepCopy();q.UID="replacement"
 if _,m,ok:=pcCohort(d,p,[]app.ReplicaSet{*r},[]core.Pod{*q});ok||len(m)!=1{t.Fatal("replacement")}
 for i,bad:=range []func(*app.Deployment,*app.ReplicaSet,*core.Pod){
  func(d *app.Deployment,r *app.ReplicaSet,p *core.Pod){d.UID="new"},
  func(d *app.Deployment,r *app.ReplicaSet,p *core.Pod){one:=int32(1);d.Spec.Replicas=&one},
  func(d *app.Deployment,r *app.ReplicaSet,p *core.Pod){d.Status.ObservedGeneration--},
  func(d *app.Deployment,r *app.ReplicaSet,p *core.Pod){one:=int32(1);r.Spec.Replicas=&one},
  func(d *app.Deployment,r *app.ReplicaSet,p *core.Pod){r.Status.ObservedGeneration--},
  func(d *app.Deployment,r *app.ReplicaSet,p *core.Pod){r.UID="new"},
  func(d *app.Deployment,r *app.ReplicaSet,p *core.Pod){p.OwnerReferences=nil},
 }{
  x,y,z:=pcObjects()
  bad(x,y,z)
  if _,_,ok:=pcCohort(x,z,[]app.ReplicaSet{*y},nil);ok{t.Fatalf("bad fence %d",i)}
 }
}

func TestPCChangedRevocation(t *testing.T){
 d,_,_:=pcObjects()
 f,x:=frame31{},frame31{}
 f.desired=record31{Generation:7,State:v.TrustStateRevoked,Action:v.ActionEvict}
 f.ata.UID="ata";f.ata.Generation=1;f.dep=*d
 f.anchor.UID="anchor";f.anchor.ResourceVersion="5"
 f.public.UID="public";f.public.ResourceVersion="6"
 f.public.Data=map[string]string{"state":string(v.TrustStateRevoked),"generation":"7"}
 x=f;x.before=f.desired
 if !pcSame(&f,&x){t.Fatal("valid fence")}
 x.before.Generation++
 if pcSame(&f,&x){t.Fatal("stale generation")}
 x.before=f.desired;x.ata.UID="other"
 if pcSame(&f,&x){t.Fatal("changed ATA")}
 x.ata.UID=f.ata.UID;x.before.State=v.TrustStateTrusted
 if pcSame(&f,&x){t.Fatal("trust restored")}
}
