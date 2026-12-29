// SPDX-License-Identifier: Apache-2.0
package main

import (
 "regexp"
 "strings"
)

const blueManifest="sha256:14b086caae811a1cb3cae9b6c316042c157c6bbde046f1fc7a5297012a2c92bb"
const greenManifest="sha256:5c2a1b6c03c4d18ecf14685d21a32bf6763a022f6f8cc07e9578f6cd5eca6180"

func authorizedMirror(c config,host string)bool{
 if !regexp.MustCompile("^[a-z0-9][a-z0-9-]{3,61}[a-z0-9][.]azurecr[.]io$").MatchString(host) ||
  c.Image!=host+"/trg/ingress-nginx/controller@"+blueManifest{return false}
 seen:=map[string]bool{blueManifest:true,greenManifest:true}
 for role,img:=range map[string]string{"gate":c.Gate,"bench":c.Bench}{
  prefix,digest,ok:=strings.Cut(img,"@")
  if !ok || prefix!=host+"/trg/bg-"+role || !imageRE.MatchString(img) ||
    digest=="sha256:"+strings.Repeat("0",64) || seen[digest]{return false}
  seen[digest]=true
 }
 return true
}
