// SPDX-License-Identifier: Apache-2.0
package fleet

import (
 "encoding/json"
 "fmt"
 "strings"
 "testing"
 "time"

 v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
)

func testPlan(n int)Plan{
 p:=Plan{Version:1,Mode:Native,Action:"audit",Strategy:"PeriodicUniform",Tau:6,Budget:120,QPS:40,Burst:60}
 for i:=0;i<n;i++{
  p.Targets=append(p.Targets,Target{
   Namespace:fmt.Sprintf("trg31-item-%02d",i),Assessment:"assessment",Workload:"target",
   Image:fmt.Sprintf("example.invalid/app@sha256:%064x",i+1),Degraded:9,Untrusted:120,
   Class:[]v.Criticality{v.CriticalityHigh,v.CriticalityMedium,v.CriticalityLow}[i%3]})
 }
 return p
}
func TestInventoryClosed(t *testing.T){
 for _,n:=range []int{1,10,12,20,40,80}{
  p:=testPlan(n)
  b,_:=json.Marshal(p)
  got,e:=Parse(b)
  if e!=nil || len(got.Digest)!=64 || len(got.Targets)!=n{t.Fatal(n,e)}
 }
 for _,name:=range []string{"count","duplicate","namespace","digest","class","action","budget","kube","mode","untrusted","unknown","extra","duplicate-json"}{
  p:=testPlan(12)
  switch name{
  case "count":p=testPlan(81)
  case "duplicate":p.Targets[1].Namespace=p.Targets[0].Namespace
  case "namespace":p.Targets[0].Namespace="kube-system"
  case "digest":p.Targets[1].Image=strings.Replace(p.Targets[0].Image,"app","other",1)
  case "class":p.Targets[3].Class="other"
  case "action":p.Action="unrestricted"
  case "budget":p.Mode=Controlled;p.Budget=0
  case "kube":p.QPS=0
  case "mode":p.Mode="disabled"
  case "untrusted":p.Targets[3].Untrusted=8
  }
  b,_:=json.Marshal(p)
  if name=="unknown"{b=append([]byte(`{"unexpected":2,`),b[1:]...)}
  if name=="duplicate-json"{b=append([]byte(`{"VERSION":2,`),b[1:]...)}
  if name=="extra"{b=append(b,'{','}')}
  if _,e:=Parse(b);e==nil{t.Fatal(name)}
 }
}
func TestNominalP5(t *testing.T){
 for _,budget:=range []int{120,180}{
  for _,strategy:=range []string{"PeriodicUniform","Adaptive"}{
   p:=testPlan(12)
   p.Budget=budget
   p.Strategy=strategy
   p.Tau=720/budget
   if strategy=="Adaptive"{p.Tau=1080/budget}
   expected:=120.0
   if budget==180{expected=180}
   calls:=0.0
   for i:=range p.Targets{
    p.Targets[i].Degraded=1080/budget
    d:=p.Period(i)
    want:=time.Duration(720/budget)*time.Second
    if strategy=="Adaptive"{
     want=[]time.Duration{4500*time.Millisecond,6*time.Second,9*time.Second}[i%3]
     if budget==180{want=want*2/3}
    }
    if d!=want{t.Fatal(strategy,budget,i,d,want)}
    calls+=60/d.Seconds()
   }
   if calls<expected-.001 || calls>expected+.001 || p.Gap()!=0{t.Fatal("native is not paced",calls)}
  }
 }
}
func TestSimultaneousEligibility(t *testing.T){
 for _,n:=range []int{10,20,40,80}{
  for _,concurrency:=range []int{1,2,4,8}{
   p:=testPlan(n)
   now:=time.Unix(1,0)
   q:=NewQueue(p,now)
   seen:=map[int]bool{}
   for len(seen)<n{
    var running []int
    for len(running)<concurrency {
     task,ok:=q.Take(now)
     if !ok{break}
     if seen[task.Index]{t.Fatal("duplicated claim",task)}
     running=append(running,task.Index)
     seen[task.Index]=true
    }
    if len(running)==0 || q.Busy()!=len(running){t.Fatal(n,concurrency)}
    for _,i:=range running{q.Finish(i,now,false,0)}
   }
   if q.Busy()!=0 || q.Ready(now)!=0{t.Fatal("completion")}
  }
 }
}
func TestPriorityAndStarvation(t *testing.T){
 p:=testPlan(80)
 p.Mode=Controlled
 p.Tau=2
 p.Strategy="Adaptive"
 for i:=range p.Targets{p.Targets[i].Degraded=2}
 p.Targets[0].Class=v.CriticalityLow
 start:=time.Unix(100,0)
 q:=NewQueue(p,start)
 seen:=map[int]bool{}
 for i:=0;i<100;i++{
  now:=start.Add(time.Duration(i)*p.Gap())
  s,ok:=q.Take(now)
  if !ok || (i==0 && p.Targets[s.Index].Class!=v.CriticalityHigh){t.Fatal("priority")}
  if _,ok:=q.Take(now);ok{t.Fatal("dispatch burst")}
  if s.Aged && s.Due.After(now.Add(-4*time.Second)){t.Fatal("unexpected aged job")}
  seen[s.Index]=true
  q.Finish(s.Index,now,false,0)
 }
 if len(seen)!=80{t.Fatal("starvation",len(seen))}
}
func TestSpacingBeyondOneMinute(t *testing.T){
 for _,n:=range []int{120,180}{
  p:=testPlan(80)
  p.Mode=Controlled
  p.Budget=n
  now:=time.Unix(1,0)
  q:=NewQueue(p,now)
  starts:=[]time.Time{}
  for i:=0;i<4*n;i++{
   if s,ok:=q.Take(now);ok{
    starts=append(starts,now)
    q.Finish(s.Index,now,i%5==0,0)
   }else{t.Fatal(i)}
   if q.Wait(now)!=p.Gap(){t.Fatal("gap")}
   now=now.Add(q.Wait(now))
  }
  for i:=n;i<len(starts);i++{
   if starts[i].Sub(starts[i-n])<time.Minute{t.Fatal(n,i)}
  }
 }
}
func TestRetryBoundAndRecovery(t *testing.T){
 p:=testPlan(2)
 now:=time.Unix(0,0)
 q:=NewQueue(p,now)
 for i,delay:=range []time.Duration{250*time.Millisecond,500*time.Millisecond,time.Second,15*time.Second}{
  s,ok:=q.Take(now)
  if !ok || s.Index!=0 || s.Attempt!=i+1{t.Fatal("retry ordering",s)}
  r:=q.Finish(0,now,true,0)
  if r.Delay!=delay || r.Exhausted!=(i==3){t.Fatal("retry burst",r)}
  if i==0{
   next,ok:=q.Take(now)
   if !ok || next.Index!=1{t.Fatal("cross-target blocking")}
   q.Finish(1,now,false,0)
  }
  now=now.Add(delay)
 }
 first,ok:=q.Take(now)
 if !ok || first.Index!=1{t.Fatal("other target overdue")}
 q.Finish(1,now,false,0)
 task,ok:=q.Take(now)
 if !ok || task.Index!=0 || task.Attempt!=1{t.Fatal("restart")}
 r:=q.Finish(0,now,false,3*time.Second)
 if r.Due!=now.Add(3*time.Second){t.Fatal("native requeue ignored")}
}
