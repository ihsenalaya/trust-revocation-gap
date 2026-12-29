// SPDX-License-Identifier: Apache-2.0
// Package fleet contains the shared controller and admission inventory.
package fleet

import (
 "bytes"
 "crypto/sha256"
 "encoding/json"
 "errors"
 "fmt"
 "io"
 "os"
 "regexp"
 "strings"
 "time"

 v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
 "github.com/ihsenalaya/trust-revocation-gap/operator/internal/scheduling"
 "k8s.io/apimachinery/pkg/util/validation"
)

type Plan struct {
 Version int `json:"version"`
 Mode string `json:"mode"`
 Action string `json:"action"`
 Strategy string `json:"strategy"`
 Tau int `json:"tauSeconds"`
 Budget int `json:"budgetPerMinute"`
 QPS int `json:"kubeQPS"`
 Burst int `json:"kubeBurst"`
 Targets []Target `json:"targets"`
 Digest string `json:"-"`
}
type Target struct {
 Namespace string `json:"namespace"`
 Assessment string `json:"assessment"`
 Workload string `json:"workload"`
 Image string `json:"image"`
 Class v.Criticality `json:"criticality"`
 Degraded int `json:"degradedSeconds"`
 Untrusted int `json:"untrustedSeconds"`
}

var imageRE = regexp.MustCompile("^[a-z0-9][a-z0-9._:/-]*@sha256:[a-f0-9]{64}$")
var ErrPlan=errors.New("invalid or ambiguous TRG31_PLAN")
const Native = "native"
const Controlled = "controlled"
func Read(path string)(Plan,error){
 f,err:=os.Open(path)
 if err!=nil{return Plan{},err}
 defer f.Close()
 b,err:=io.ReadAll(io.LimitReader(f,1<<20+1))
 if err!=nil{return Plan{},err}
 return Parse(b)
}

// Deny duplicates (including case aliases) before decoding structs.
func unique(d *json.Decoder,depth int)error{
 if depth>5{return ErrPlan}
 tok,e:=d.Token()
 if e!=nil || tok==nil{return ErrPlan}
 kind,composite:=tok.(json.Delim)
 if !composite{return nil}
 if kind!='{' && kind!='['{return ErrPlan}
 seen:=map[string]bool{}
 for d.More(){
  if kind=='{'{
   key,e:=d.Token()
   name,ok:=key.(string)
   lower:=strings.ToLower(name)
   if e!=nil || !ok || seen[lower]{return ErrPlan}
   seen[lower]=true
  }
  if unique(d,depth+1)!=nil{return ErrPlan}
 }
 _,e=d.Token()
 return e
}

func Parse(b []byte)(Plan,error){
 var p Plan
 if len(b)>1<<20 || unique(json.NewDecoder(bytes.NewReader(b)),0)!=nil{return p,ErrPlan}
 d:=json.NewDecoder(bytes.NewReader(b))
 d.DisallowUnknownFields()
 if d.Decode(&p)!=nil || d.Decode(&struct{}{})!=io.EOF{return Plan{},ErrPlan}
 if (p.Action!="audit" && p.Action!="evict" && p.Action!="quarantine") || p.Version!=1 || (p.Mode!=Native && p.Mode!=Controlled) ||
  (p.Strategy!=string(scheduling.PeriodicUniform) && p.Strategy!=string(scheduling.Adaptive)) ||
  p.Tau<1 || p.Tau>12 || p.QPS<1 || p.QPS>1000 || p.Burst<1 || p.Burst>1000 ||
  len(p.Targets)<1 || len(p.Targets)>80 ||
  (p.Budget!=0 && p.Budget!=120 && p.Budget!=180) || (p.Mode==Controlled && p.Budget==0){return Plan{},ErrPlan}
 seen:=map[string]bool{}
 for _,t:=range p.Targets {
  _,digest,_:=strings.Cut(t.Image,"@")
  if !strings.HasPrefix(t.Namespace,"trg31-") || t.Namespace=="trg31-system" ||
   len(validation.IsDNS1123Label(t.Namespace))+len(validation.IsDNS1123Label(t.Workload))+len(validation.IsDNS1123Subdomain(t.Assessment))!=0 ||
   !imageRE.MatchString(t.Image) || seen[digest] || seen[t.Namespace] || t.Degraded<1 || t.Untrusted<t.Degraded || t.Untrusted>86400{return Plan{},ErrPlan}
  switch t.Class{
  case v.CriticalityCritical,v.CriticalityHigh,v.CriticalityMedium,v.CriticalityLow:
  default:return Plan{},ErrPlan
  }
  seen[digest]=true
  seen[t.Namespace]=true
 }
 p.Digest=fmt.Sprintf("%x",sha256.Sum256(b))
 return p,nil
}
func (p Plan) Matches(i int,ata *v.ArtifactTrustAssessment)bool{
 if ata==nil || i<0 || i>=len(p.Targets){return false}
 t:=p.Targets[i]
 s:=ata.Spec
 secondary:=v.ActionQuarantine
 if p.Action=="audit"{secondary=v.ActionAudit}
 if s.EnforcementPolicy.OnRevoked!=v.EnforcementAction(p.Action) || s.EnforcementPolicy.OnUntrusted!=secondary || s.EnforcementPolicy.OnDegraded!=secondary{return false}
 return ata.UID!="" && ata.DeletionTimestamp==nil && ata.Namespace==t.Namespace && ata.Name==t.Assessment && s.ArtifactRef==t.Image &&
 s.Workload.Namespace==t.Namespace && s.Workload.Name==t.Workload && s.Workload.Kind=="Deployment" &&
 s.Criticality==t.Class && s.StalenessBudget.Duration==time.Duration(p.Tau)*time.Second &&
 s.SchedulingStrategy==p.Strategy && len(s.Sources)==1 && s.Sources[0].Type==v.SourceTypeControlledEvidence &&
 s.Sources[0].DegradedCeiling.Duration==time.Duration(t.Degraded)*time.Second &&
 s.Sources[0].UntrustedCeiling.Duration==time.Duration(t.Untrusted)*time.Second
}
func (p Plan) Period(i int)time.Duration{
 t:=p.Targets[i]
 return scheduling.NextDue(scheduling.Strategy(p.Strategy),time.Duration(p.Tau)*time.Second,
  t.Class,0,time.Duration(t.Degraded)*time.Second)
}
