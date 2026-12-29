// SPDX-License-Identifier: Apache-2.0
package main

import (
 "strings"
 "testing"
)

func TestAuthorizedMirror(t *testing.T){
 host:="fixture.azurecr.io"
 c:=config{Image:host+"/trg/ingress-nginx/controller@"+blueManifest,
   Gate:host+"/trg/bg-gate@sha256:"+strings.Repeat("1",64),
   Bench:host+"/trg/bg-bench@sha256:"+strings.Repeat("2",64)}
 if !authorizedMirror(c,host){t.Fatal("valid pins")}
 for _,bad:=range []string{"",host+":443","other.azurecr.io","host.invalid"}{
  if authorizedMirror(c,bad){t.Fatal("unknown registry")}
 }
 x:=c
 x.Image=strings.Replace(x.Image,blueManifest,greenManifest,1)
 if authorizedMirror(x,host){t.Fatal("green selected")}
 x=c
 x.Gate=strings.Replace(c.Bench,"bg-bench","bg-gate",1)
 if authorizedMirror(x,host){t.Fatal("duplicate digest")}
}
