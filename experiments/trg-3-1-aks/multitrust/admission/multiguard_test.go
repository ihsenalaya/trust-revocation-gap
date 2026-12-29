// SPDX-License-Identifier: Apache-2.0
package main

import (
 "context"
 "encoding/json"
 "strings"
 "testing"
 "time"

 api "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
 "github.com/ihsenalaya/trust-revocation-gap/operator/internal/fleet"
 core "k8s.io/api/core/v1"
 m "k8s.io/apimachinery/pkg/apis/meta/v1"
 "sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func scopedFixture(space,ref,mode string)(*fixture,fleet.Target){
 f:=fixtureFor(mode)
 for _,o:=range []m.Object{f.a,f.rs,f.d,f.pub,f.anchor,f.p}{o.SetNamespace(space)}
 for _,s:=range []*core.PodSpec{&f.p.Spec,&f.rs.Spec.Template.Spec,&f.d.Spec.Template.Spec}{
  app:=&s.Containers[0]
  app.Image=ref
  for i,e:=range app.Env{
   if e.Name=="TRG31_NAMESPACE"{app.Env[i].Value=space}
  }
 }
 f.req.Namespace=space
 s:=&f.a.Spec
 s.Workload.Namespace=space
 s.ArtifactRef=ref
 s.SchedulingStrategy="PeriodicUniform"
 s.StalenessBudget=m.Duration{Duration:time.Second*3}
 s.Criticality=api.CriticalityMedium
 s.Sources=[]api.SourceSpec{{Type:api.SourceTypeControlledEvidence,DegradedCeiling:m.Duration{Duration:15*time.Second},UntrustedCeiling:m.Duration{Duration:time.Minute}}}
 s.EnforcementPolicy=api.EnforcementPolicy{OnRevoked:api.ActionEvict,OnUntrusted:api.ActionQuarantine,OnDegraded:api.ActionQuarantine}
 f.pub.Data["image"]=ref
 f.anchor.Data["record"]=strings.ReplaceAll(f.anchor.Data["record"],img,ref)
 raw:=strings.Replace(f.anchor.Data["record"],"\"Binding\":{","\"Binding\":{\"SpecHash\":\""+bindingHash(f.a,f.d)+"\",",1)
 f.anchor.Data["record"]=raw
 f.wire()
 return f,fleet.Target{Namespace:space,Assessment:"a",Workload:"w",Image:ref,Class:api.CriticalityMedium,Degraded:15,Untrusted:60}
}
func TestMultiGate(t *testing.T){
 for _,mode:=range []string{"B","C"}{
  for _,variation:=range []string{"ready","stale","revoked","foreign","unknown","misdirected","drift","route","template","owner"}{
   t.Run(mode+"-"+variation,func(t *testing.T){
    a,x:=scopedFixture("trg31-one",img,mode)
    b,y:=scopedFixture("trg31-two","example.invalid/other@sha256:"+strings.Repeat("a",64),mode)
    spec:=fleet.Plan{Version:1,Mode:fleet.Native,Action:"evict",Strategy:"PeriodicUniform",Tau:3,Targets:[]fleet.Target{x,y},QPS:30,Burst:12}
    raw,_:=json.Marshal(spec)
    p,e:=fleet.Parse(raw)
    if e!=nil{t.Fatal(e)}
    switch variation{
    case "stale":a.a.Generation++
    case "revoked":a.pub.Data["state"]="REVOKED"
    case "foreign":a.p.OwnerReferences[0].UID="substitute";a.wire()
    case "unknown":a.req.Namespace="trg31-unknown"
    case "misdirected":a.req.Namespace=b.req.Namespace
    case "drift":a.a.Spec.Criticality=api.CriticalityLow
    case "template":a.d.Spec.Template.Annotations=map[string]string{"new":"annotation"}
    case "owner":a.anchor.OwnerReferences=[]m.OwnerReference{{Name:"other"}}
    case "route":a.d.Spec.Template.Spec.Containers[0].Image=y.Image
    }
    reader:=fake.NewClientBuilder().WithScheme(decoderScheme()).WithObjects(a.rs,a.d,a.a,a.pub,a.anchor,b.rs,b.d,b.a,b.pub,b.anchor).Build()
    g:=guards(reader,p,mode,gateImage,time.Now)
    if g==nil{t.Fatal("missing guards")}
    if cause:=g.admit(context.Background(),a.req);(cause=="")!=(variation=="ready"){t.Fatal("unexpected admission A",cause)}
    if cause:=g.admit(context.Background(),b.req);cause!=""{t.Fatal("A affected B",cause)}
    p.Targets[1].Namespace=p.Targets[0].Namespace
    if guards(reader,p,mode,gateImage,time.Now)!=nil{t.Fatal("overlapping guards")}
    p.Action="audit"
    if guards(reader,p,mode,gateImage,time.Now)!=nil{t.Fatal("audit is not a grant")}
   })
  }
 }
}
