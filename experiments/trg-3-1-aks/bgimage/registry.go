// SPDX-License-Identifier: Apache-2.0
package main

import (
 "os"
 "regexp"
 "strings"
)

var onlyGate string
var registry = os.Getenv("TRG_BG_REGISTRY")
var serverName = regexp.MustCompile("^[a-z0-9][a-z0-9-]{3,61}[a-z0-9][.]azurecr[.]io$")
var imageA = registry + "/trg/ingress-nginx/controller@" + blueDigest
var imageB = registry + "/trg/ingress-nginx/controller@" + greenDigest

func pinnedPair(a, b string) bool {
 return serverName.MatchString(registry) && a == imageA && b == imageB
}

func (c *control) acr() bool {
 if !pinnedPair(c.a,c.b){return false}
 seen:=map[string]bool{blueDigest:true,greenDigest:true}
 for role,img:=range map[string]string{"gate":c.gate,"bench":c.bench}{
  prefix,digest,ok:=strings.Cut(img,"@")
  if !ok || prefix!=registry+"/trg/bg-"+role || !digestRE.MatchString(img) ||
    digest=="sha256:"+strings.Repeat("0",64) || seen[digest]{return false}
  seen[digest]=true
 }
 return true
}
