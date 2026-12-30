// SPDX-License-Identifier: Apache-2.0
// AKS one-target harness. No changes to appraise, verification or the decision engine.
package controller
import(
 "bufio"
 "context"
 "crypto/ed25519"
 "crypto/rand"
 "crypto/sha256"
 "encoding/base64"
 "encoding/json"
 "fmt"
 "log"
 "net"
 "net/http"
 "os"
 "regexp"
 "time"
 core "k8s.io/api/core/v1"
 m "k8s.io/apimachinery/pkg/apis/meta/v1"
 "k8s.io/client-go/rest"
 "sigs.k8s.io/controller-runtime/pkg/client"
 v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
)
var digest=regexp.MustCompile("^.+@sha256:[a-f0-9]{64}$")
func must(e error){if e!=nil{log.Fatal(e)}}
func assertQ(ok bool){if !ok{log.Fatal("binding or decision mismatch")}}
func RunQ1(){
 const image="mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545"
 cfg,e:=rest.InClusterConfig();must(e);cfg.Timeout=4*time.Second
 cl,e:=client.New(cfg,client.Options{});must(e)
 c:=control31{ns:"trg-q1",Client:cl,clock:time.Now,image:image,http:&http.Client{Timeout:time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}}
 var f frame31
 f.ata.Spec.ArtifactRef=image
 f.ata.Spec.Sources=[]v.SourceSpec{{Type:v.SourceTypeControlledEvidence,DegradedCeiling:m.Duration{Duration:15*time.Second},UntrustedCeiling:m.Duration{Duration:20*time.Second}}}
 f.ata.Spec.EnforcementPolicy=v.EnforcementPolicy{OnRevoked:v.ActionQuarantine,OnUntrusted:v.ActionQuarantine,OnDegraded:v.ActionQuarantine}
 pub,priv,e:=ed25519.GenerateKey(rand.Reader);must(e)
 listener,e:=net.Listen("tcp4","127.0.0.1:0");must(e)
 path:="/evidence/q1/latest.json"
 go http.Serve(listener,sourceHandler(image,func()([]byte,error){return os.ReadFile(path)}))
 ctx,cancel:=context.WithTimeout(context.Background(),220*time.Second);defer cancel()
 var src core.ConfigMap
 must(cl.Get(ctx,c.key(ControlledEvidenceConfigMap),&src))
 assertQ(src.UID!="" && src.Data["phase"]=="trg-q1" && len(src.Data)==1)
 key:=base64.StdEncoding.EncodeToString(pub)
 src.Data["baseURL"]="http://"+listener.Addr().String()
 src.Data["trustedPublicKeyB64"]=key
 must(cl.Update(ctx,&src))
 uid:=src.UID
 r:=bufio.NewScanner(os.Stdin)
 stage:="start"
 for r.Scan(){
  cmd:=r.Text()
  assertQ((cmd=="trusted" && (stage=="start" || stage=="trusted" || stage=="revoked")) || (cmd=="revoked" && stage=="trusted"))
  if stage=="trusted"{assertQ(time.Now().Before(f.before.Expires))}
  value,e:=sign(priv.Seed(),image,cmd,time.Now(),f.before.Version);must(e)
  raw,e:=json.Marshal(value);must(e)
  tmp,e:=os.CreateTemp("/evidence/q1","issue-");must(e)
  _,e=tmp.Write(raw);must(e);must(tmp.Sync());must(tmp.Close());must(os.Rename(tmp.Name(),path))
  dir,e:=os.Open("/evidence/q1");must(e);must(dir.Sync());must(dir.Close())
  published:=time.Now().UTC()
  must(cl.Get(ctx,c.key(ControlledEvidenceConfigMap),&src))
  assertQ(src.UID==uid && src.Data["trustedPublicKeyB64"]==key)
  decision,e:=c.appraise(ctx,&f);must(e)
  assertQ(decision.Version==value.Statement.Version && decision.Digest==value.Hash && decision.KeyPin==hash31(key) && decision.Generation==f.before.Generation+1)
  assertQ(cmd=="revoked" && decision.State==v.TrustStateRevoked && decision.Action==v.ActionQuarantine || cmd=="trusted" && decision.State==v.TrustStateTrusted && decision.Action=="")
  must(json.NewEncoder(os.Stdout).Encode(map[string]any{"statement":value,"published":published,"decision":decision}))
  f.before=decision
  if stage=="revoked"{return};stage=cmd
 }
}
