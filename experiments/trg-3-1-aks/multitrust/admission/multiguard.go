// SPDX-License-Identifier: Apache-2.0
package main

import (
 "context"
 "crypto/sha256"
 "encoding/json"
 "fmt"
 "log"
 "os"
 "time"

 api "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
 "github.com/ihsenalaya/trust-revocation-gap/operator/internal/fleet"
 apps "k8s.io/api/apps/v1"
 core "k8s.io/api/core/v1"
 "k8s.io/client-go/rest"
 "k8s.io/client-go/util/flowcontrol"
 "sigs.k8s.io/controller-runtime/pkg/client"
)

func (g *guard) scope()string{
 if g.namespace!=""{return g.namespace}
 return ns
}
func guardInventory(cfg *rest.Config)*fleet.Plan{
 path,enabled:=os.LookupEnv("TRG31_PLAN")
 if !enabled{return nil}
 p,e:=fleet.Read(path)
 if e!=nil{log.Fatal("admission inventory rejected")}
 cfg.QPS=float32(p.QPS)
 cfg.Burst=p.Burst
 cfg.RateLimiter=flowcontrol.NewTokenBucketRateLimiter(cfg.QPS,cfg.Burst)
 return &p
}
func guards(rd client.Reader,p fleet.Plan,mode,gate string,now func()time.Time)*guard{
 switch os.Getenv("TRG31_CILIUM"){case "0","1","":default:return nil}
 if len(p.Targets)==0 || p.Action=="audit" {return nil}
 result:=&guard{targets:map[string]*guard{}}
 for idx,t:=range p.Targets{
  i:=idx
  root:=&guard{read:rd,mode:mode,gate:gate,image:t.Image,name:t.Assessment,work:t.Workload,
   namespace:t.Namespace,now:now,verifyTarget:func(ata *api.ArtifactTrustAssessment)bool{return p.Matches(i,ata)}}
  if !root.valid() || t.Namespace=="" || result.targets[t.Namespace]!=nil{return nil}
  result.targets[t.Namespace]=root
 }
 return result
}

func bindingHash(ata *api.ArtifactTrustAssessment,d *apps.Deployment)string{
 raw,e:=json.Marshal([]interface{}{ata.Spec,d.Spec.Selector,d.Spec.Template,os.Getenv("TRG31_CILIUM")=="1"})
 if e!=nil{return ""}
 return fmt.Sprintf("%x",sha256.Sum256(raw))
}
// Bind the admission decision to the same actual template, selector, evidence
// configuration and policy mechanism as the controller, not only the image.
func stableBinding(g *guard,ctx context.Context,anchor,pub *core.ConfigMap,ata *api.ArtifactTrustAssessment,d *apps.Deployment)bool{
 var record struct{Binding struct{SpecHash string}}
 if len(anchor.OwnerReferences)!=0 || len(pub.OwnerReferences)!=0 || len(anchor.Data)!=1 ||
  json.Unmarshal([]byte(anchor.Data["record"]),&record)!=nil ||
  record.Binding.SpecHash=="" || record.Binding.SpecHash!=bindingHash(ata,d){return false}
 for _,pair:=range [][2]client.Object{{ata,&api.ArtifactTrustAssessment{}},{d,&apps.Deployment{}}}{
  old,current:=pair[0],pair[1]
  if g.read.Get(ctx,client.ObjectKeyFromObject(old),current)!=nil || current.GetDeletionTimestamp()!=nil ||
   current.GetUID()!=old.GetUID() || current.GetResourceVersion()!=old.GetResourceVersion(){return false}
 }
 return true
}
