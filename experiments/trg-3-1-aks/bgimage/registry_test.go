// SPDX-License-Identifier: Apache-2.0
package main

import (
 "strings"
 "encoding/json"
 "os"
 "testing"

 core "k8s.io/api/core/v1"
)

func TestACRRegistry(t *testing.T){
 if !pinnedPair(imageA,imageB) || registry!="fixture.azurecr.io"{t.Fatal("unexpected test registry")}
 for _,bad:=range []string{"fixture.azurecr.io:443","example.invalid","other.azurecr.io/extra","registry.k8s.io","fixture.azurecr.io.invalid","", "UPPER.azurecr.io"}{
  if serverName.MatchString(bad){t.Fatal("invalid origin")}
 }
 c:=control{key:make([]byte,32),backend:"R",run:"test",a:imageA,b:imageB,
  gate:registry+"/trg/bg-gate@sha256:"+strings.Repeat("a",64),
  bench:registry+"/trg/bg-bench@sha256:"+strings.Repeat("d",64)}
 if !c.valid(){t.Fatal("rejected ACR pair")}
 for _,wrong:=range []string{imageB,"registry.k8s.io/ingress-nginx/controller@"+blueDigest,registry+"/trg/ingress-nginx/controller:v1.12.0",
  strings.Replace(imageA,"fixture","outside",1),strings.Replace(imageA,"/trg/","/other/",1),imageA+"0"}{
  bad:=c
  bad.a=wrong
  if bad.valid() || pinnedPair(wrong,imageB){t.Fatal("accepted wrong pairing")}
 }
 for _,wrong:=range []string{imageA,c.bench,strings.Replace(c.gate,"/trg/","/bad/",1),
  strings.Replace(c.gate,"fixture","other",1),strings.Replace(c.gate,"bg-gate","bg-control",1),
  registry+"/trg/bg-gate@"+blueDigest,registry+"/trg/bg-gate@sha256:"+strings.Repeat("d",64)}{
  bad:=c
  bad.gate=wrong
  if bad.valid(){t.Fatal("accepted foreign gate")}
 }
}

func TestACRHelper(t *testing.T) {
 c:=control{bench:registry+"/trg/bg-bench@sha256:"+strings.Repeat("b",64)}
 no:=false
 for name,mode:=range map[string]string{"proxy":"stable","backend":"backend"}{
  a:=core.Container{Name:"app",Image:c.bench,ImagePullPolicy:core.PullIfNotPresent,
   Command:[]string{"/usr/bin/python3","-I","-B","-S","/opt/bg/traffic/serve.py","pod",mode}}
  spec:=core.PodSpec{ServiceAccountName:name,AutomountServiceAccountToken:&no,Containers:[]core.Container{a}}
  if !c.checkSpec(name,spec){t.Fatal("bench command")}
  spec.Containers[0].ImagePullPolicy=core.PullNever
  if c.checkSpec(name,spec){t.Fatal("unexpected local pull policy")}
 }
}

func TestACRRendered(t *testing.T) {
 for _,mode:=range []string{"R","E"}{
  b,e:=os.ReadFile(os.Getenv("TRG_BG_TEST_DIR")+"/"+mode+".json")
  must(t,e)
  var specs map[string]core.PodSpec
  must(t,json.Unmarshal(b,&specs))
  c:=control{key:make([]byte,32),backend:mode,run:"test",a:imageA,b:imageB,
   gate:registry+"/trg/bg-gate@sha256:"+strings.Repeat("4",64),
   bench:registry+"/trg/bg-bench@sha256:"+strings.Repeat("3",64)}
  if !c.valid() || len(specs)!=4{t.Fatal("fixture origin")}
  for _,side:=range []string{"blue","green","proxy","backend"}{
   s:=specs[side]
   if !c.checkSpec(side,s){t.Fatal(mode,side,"unexpected drift between Go and rendering")}
   s.Containers[0].ImagePullPolicy=core.PullNever
   if c.checkSpec(side,s){t.Fatal("local policy")}
   s.Containers[0].ImagePullPolicy=core.PullIfNotPresent
   s.Containers[0].Image=strings.Replace(s.Containers[0].Image,"fixture.","other.",1)
   if c.checkSpec(side,s){t.Fatal("unexpected registry")}
  }
 }
}
