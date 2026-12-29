// SPDX-License-Identifier: Apache-2.0
package controller

import (
 "context"
 "crypto/rand"
 "encoding/hex"
 "errors"
 "net/http"
 "os"
 "time"

 v "github.com/ihsenalaya/trust-revocation-gap/operator/api/v1alpha1"
 "github.com/ihsenalaya/trust-revocation-gap/operator/internal/collector"
 "github.com/ihsenalaya/trust-revocation-gap/operator/internal/fleet"
 "k8s.io/apimachinery/pkg/runtime"
 "k8s.io/client-go/rest"
 "k8s.io/client-go/util/flowcontrol"
 ctrl "sigs.k8s.io/controller-runtime"
 "sigs.k8s.io/controller-runtime/pkg/client"
 "sigs.k8s.io/controller-runtime/pkg/manager"
)

type reconcileMany func(context.Context)(time.Duration,error)
type workerMany struct{
 run reconcileMany
 totals *countersMany
}
type dispatchMany struct{
 task fleet.Start
 begin time.Time
 id string
}
type outcomeMany struct{
 dispatchMany
 next time.Duration
 end time.Time
 err error
 calls,bad uint64
}

func setupMany(mgr ctrl.Manager,backend string,n int,path string)error{
 p,e:=fleet.Read(path)
 if e!=nil{return e}
 opt:=os.Getenv("TRG31_CILIUM")
 if (backend!="B" && backend!="C") || (opt!="1" && opt!="0" && opt!="") || !validWorkers(n){return fleet.ErrPlan}
 cfg:=rest.CopyConfig(mgr.GetConfig())
 cfg.Timeout=3*time.Second
 // One shared bucket for typed and unstructured clients. Do not silently
 // create a separate limiter per REST mapping.
 cfg.QPS=-1
 cfg.RateLimiter=nil
 limit:=flowcontrol.NewTokenBucketRateLimiter(float32(p.QPS),p.Burst)
 cfg.Wrap(func(next http.RoundTripper)http.RoundTripper{return kubeBudget{limit,next}})
 direct,e:=client.New(cfg,client.Options{Scheme:mgr.GetScheme(),Mapper:mgr.GetRESTMapper()})
 if e!=nil{return e}

 sourceClient:=&http.Client{Timeout:2*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
 jobs:=make([]workerMany,len(p.Targets))
 budget:=paced(p.Gap())
 for i:=range jobs{
  jobs[i]=makeWorker(p,i,backend,opt=="1",direct,mgr.GetScheme(),sourceClient,budget,time.Now)
 }
 return mgr.Add(manager.RunnableFunc(func(ctx context.Context)error{return dispatch(ctx,p,n,backend,jobs)}))
}
func validWorkers(n int)bool{return n==1 || n==2 || n==4 || n==8}
func makeWorker(p fleet.Plan,i int,backend string,cilium bool,api client.Client,scheme *runtime.Scheme,source collector.HTTPDoer,gate *sourceBudget,clock func()time.Time)workerMany{
 t:=p.Targets[i]
 totals:=&countersMany{}
 h:=sourceMany{source,gate,totals,p.Mode,string(t.Class),i}
 if p.Action=="audit"{return workerMany{auditJob(p,i,api,scheme,h),totals}}
 core:=&control31{Client:api,backend:backend,ns:t.Namespace,name:t.Assessment,work:t.Workload,image:t.Image,
  index:i,cilium:cilium,clock:clock,http:h,verifyTarget:func(ata *v.ArtifactTrustAssessment)bool{return p.Matches(i,ata)}}
 return workerMany{func(ctx context.Context)(time.Duration,error){return 0,core.step(ctx)},totals}
}

func (w workerMany) execute(ctx context.Context,d dispatchMany)outcomeMany{
 before,bad:=w.totals.calls.Load(),w.totals.bad.Load()
 step,cancel:=context.WithTimeout(context.WithValue(ctx,dispatchID{},d.id),10*time.Second)
 defer cancel()
 next,e:=w.run(step)
 return outcomeMany{d,next,time.Now(),e,w.totals.calls.Load()-before,w.totals.bad.Load()-bad}
}
func dispatch(ctx context.Context,p fleet.Plan,n int,backend string,jobs []workerMany)error{
 if !validWorkers(n) || len(jobs)==0 || len(jobs)!=len(p.Targets){return fleet.ErrPlan}
 var nonce [16]byte
 if _,e:=rand.Read(nonce[:]);e!=nil{return e}
 session:=hex.EncodeToString(nonce[:])
 emitMany("start",map[string]any{"session":session,"plan_sha256":p.Digest,"targets":len(jobs),
  "action":p.Action,"backend":backend,"mode":p.Mode,"strategy":p.Strategy,"concurrency":n,"budget_per_minute":p.Budget})
 q:=fleet.NewQueue(p,time.Now())
 done:=make(chan outcomeMany,n)
 serial:=uint64(0)
 observe:=func(r outcomeMany){
  i:=r.task.Index
  class:=string(p.Targets[i].Class)
  completion:=q.Finish(i,r.end,r.err!=nil,r.next)
  duration31.WithLabelValues(backend).Observe(r.end.Sub(r.begin).Seconds())
  if r.err!=nil{failures31.WithLabelValues(backend).Inc()}
  if completion.Exhausted{manyExhausted.WithLabelValues(class).Inc()}
  emitMany("end",map[string]any{"session":session,"slot":i,"request_id":r.id,"class":class,
    "start_ns":r.begin.UnixNano(),"end_ns":r.end.UnixNano(),"duration_ns":r.end.Sub(r.begin).Nanoseconds(),
    "attempt":r.task.Attempt,"source_calls":r.calls,"source_bad_http":r.bad,
    "result":errorKind(r.err),"due_ns":completion.Due.UnixNano(),"retry_ns":completion.Delay.Nanoseconds(),
    "exhausted":completion.Exhausted})
 }
 for ctx.Err()==nil{
  for q.Busy()<n && ctx.Err()==nil{
   now:=time.Now()
   task,ok:=q.Take(now)
   if !ok{break}
   serial++
   i:=task.Index
   id:=requestID(session,i,serial)
   class:=string(p.Targets[i].Class)
   manyWait.WithLabelValues(class).Observe(now.Sub(task.Due).Seconds())
   emitMany("dispatch",map[string]any{"session":session,"slot":i,"class":class,"request_id":id,
    "due_ns":task.Due.UnixNano(),"start_ns":now.UnixNano(),"wait_ns":now.Sub(task.Due).Nanoseconds(),
    "attempt":task.Attempt,"ready":task.Ready,"inflight":q.Busy(),"aged":task.Aged})
   go func(w workerMany,d dispatchMany){done<-w.execute(ctx,d)}(jobs[i],dispatchMany{task,now,id})
  }
  now:=time.Now()
  manyDue.Set(float64(q.Ready(now)))
  manyBusy.Set(float64(q.Busy()))
  wait:=time.Hour
  if q.Busy()<n{wait=q.Wait(now)}
  timer:=time.NewTimer(wait)
  select{case <-ctx.Done():case result:=<-done:observe(result);case <-timer.C:}
  timer.Stop()
 }
 // Drain up to n completions. No second job may start after cancellation.
 for q.Busy()>0{observe(<-done)}
 manyBusy.Set(0)
 manyDue.Set(0)
 if errors.Is(ctx.Err(),context.Canceled){return nil}
 return ctx.Err()
}
