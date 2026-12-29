// SPDX-License-Identifier: Apache-2.0
//go:build linux

package main

import (
 "context"
 "io"
 "net/http"
 "strings"
 "testing"
)

const fixture = `trg31_agent_up 1
trg31_agent_bound_pods 2
trg31_agent_allowed_pods 1
trg31_agent_lease_seconds 1.125000000
trg31_agent_queue_depth 0
trg31_agent_events_total{result="allow"} 99
trg31_agent_events_total{result="deny"} 1
trg31_agent_events_total{result="error"} 2
trg31_agent_packets_total{direction="ingress"} 201
trg31_agent_drops_total{direction="ingress"} 7
trg31_agent_packets_total{direction="egress"} 18446744073709551615
trg31_agent_drops_total{direction="egress"} 9
`

func TestCollectSchema(t *testing.T){
 m,e:=decode([]byte(fixture))
 if e!=nil || m[fields[10]]!="18446744073709551615"{t.Fatal("counter precision")}
 cases:=[]string{
  fixture[:len(fixture)-1],fixture+"extra 4\n",strings.Replace(fixture,"1.125000000","NaN",1),
  strings.Replace(fixture,"1.125000000","12.200000000",1),
  strings.Replace(fixture,"allowed_pods 1","allowed_pods 5",1),
  strings.Replace(fixture,"queue_depth 0","queue_depth -1",1),
  strings.Replace(fixture,"queue_depth 0","up 0",1),
  strings.Replace(fixture," 201"," 1",1),
  strings.Replace(fixture,"18446744073709551615","18446744073709551616",1),
 }
 for i,b:=range cases{
  if _,e:=decode([]byte(b));e==nil{t.Fatalf("accepted malformed sample %d",i)}
 }
}
type transport func(*http.Request)(*http.Response,error)
func (f transport) RoundTrip(r *http.Request)(*http.Response,error){return f(r)}
func TestCollectBound(t *testing.T){
 for _,test:=range []struct{
  code int
  body,want string
 }{{200,fixture,"ok"},{200,strings.Repeat("x",bodyLimit+1),"oversize"},{200,"bad","schema"},{503,fixture,"status"},{302,fixture,"status"}}{
  c:=localClient()
  n:=0
  c.Transport=transport(func(r *http.Request)(*http.Response,error){
   n++
   if r.Method!="GET" || r.URL.String()!=endpoint{t.Fatal("non-local operation")}
   h:=http.Header{}
   if test.code==302{h.Set("Location","http://example.invalid/")}
   return &http.Response{StatusCode:test.code,Header:h,Body:io.NopCloser(strings.NewReader(test.body))},nil
  })
  values,status:=scrape(context.Background(),c)
  if n!=1 || status!=test.want || (values!=nil)!=(status=="ok"){t.Fatal(n,status)}
 }
}
func TestCollectOrder(t *testing.T){
 o:=ordering{origin:11}
 if n,m,e:=o.record(11,60);e!=nil || n!=1 || m!=0{t.Fatal("first")}
 if n,m,e:=o.record(11+4*cadence,90+4*cadence);e!=nil || n!=5 || m!=3{t.Fatal("loss")}
 for _,p:=range [][2]int64{{11,12},{100+4*cadence,150+4*cadence},{11+5*cadence,8+5*cadence}}{
  if _,_,e:=o.record(p[0],p[1]);e==nil{t.Fatal("invalid sequence")}
 }
}
func TestCollectReset(t *testing.T){
 old,e:=decode([]byte(fixture))
 if e!=nil{t.Fatal(e)}
 current,e:=decode([]byte(strings.Replace(fixture," 99"," 97",1)))
 if e!=nil || !decreased(old,current) || decreased(old,nil) || decreased(nil,current) || decreased(current,old){t.Fatal("counter decrease")}
}
