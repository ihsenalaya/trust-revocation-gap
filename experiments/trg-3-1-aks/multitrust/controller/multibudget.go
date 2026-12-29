// SPDX-License-Identifier: Apache-2.0
package controller

import (
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "net/http"
 "os"
 "strconv"
 "sync/atomic"
 "time"

 "github.com/ihsenalaya/trust-revocation-gap/operator/internal/collector"
 "github.com/prometheus/client_golang/prometheus"
 "golang.org/x/sys/unix"
 apierrors "k8s.io/apimachinery/pkg/api/errors"
 "k8s.io/client-go/util/flowcontrol"
 "sigs.k8s.io/controller-runtime/pkg/metrics"
)

var (
 manyDue=prometheus.NewGauge(prometheus.GaugeOpts{Name:"trg31_multi_ready",Help:"Due artifacts awaiting a worker or dispatch slot."})
 manyBusy=prometheus.NewGauge(prometheus.GaugeOpts{Name:"trg31_multi_inflight",Help:"Artifact jobs in progress."})
 manyWait=prometheus.NewHistogramVec(prometheus.HistogramOpts{Name:"trg31_multi_wait_seconds",Help:"From due time to worker start, includes controlled pacing.",Buckets:[]float64{.001,.01,.05,.1,.25,.5,1,2,4,8,16,32,64,128}},[]string{"class"})
 manyReads=prometheus.NewCounterVec(prometheus.CounterOpts{Name:"trg31_multi_source_gets_total",Help:"Authorized logical source HTTP calls including unsuccessful responses."},[]string{"mode","class","slot"})
 manyKube=prometheus.NewCounterVec(prometheus.CounterOpts{Name:"trg31_multi_kube_requests_total",Help:"Direct controller transport attempts after pacing."},[]string{"result"})
 manyOps=prometheus.NewGaugeVec(prometheus.GaugeOpts{Name:"trg31_multi_operational",Help:"Last acknowledged channel state indexed by inventory position."},[]string{"slot","operational"})
 manyExhausted=prometheus.NewCounterVec(prometheus.CounterOpts{Name:"trg31_multi_retry_exhausted_total",Help:"Artifact retry bursts stopped before cooldown."},[]string{"class"})
)
func init(){metrics.Registry.MustRegister(manyDue,manyBusy,manyWait,manyReads,manyKube,manyOps,manyExhausted)}

func observedMany(i int,op string){
 for _,key:=range []string{"pending","applied","failed"}{
  var value float64
  if key==op{value=1}
  manyOps.WithLabelValues(strconv.Itoa(i),key).Set(value)
 }
}

func errorKind(e error)string{
 switch {
 case e==nil:return "ok"
 case apierrors.IsConflict(e):return "409"
 case apierrors.IsTooManyRequests(e):return "429"
 case apierrors.IsServiceUnavailable(e):return "503"
 case apierrors.IsNotFound(e):return "404"
 case errors.Is(e,context.DeadlineExceeded):return "timeout"
 case errors.Is(e,context.Canceled):return "cancelled"
 default:return "rejected"
 }
}
func statusKind(n int)string{
 switch n{
 case 409,429,503,404:return strconv.Itoa(n)
 case 0:return "transport"
 }
 if n>=200 && n<300{return "ok"}
 return "other"
}
func stampMany()map[string]int64{
 var lo,hi unix.Timespec
 left:=unix.ClockGettime(unix.CLOCK_MONOTONIC,&lo)
 now:=time.Now().UnixNano()
 right:=unix.ClockGettime(unix.CLOCK_MONOTONIC,&hi)
 if left!=nil || right!=nil || lo.Nano()>hi.Nano(){failedTrace31.Inc();return nil}
 return map[string]int64{"utc_ns":now,"lo_ns":lo.Nano(),"hi_ns":hi.Nano()}
}
func emitMany(kind string,data map[string]any){
 data["event"]="trg31_multi_"+kind
 data["clock"]=stampMany()
 if json.NewEncoder(os.Stdout).Encode(data)!=nil{failedTrace31.Inc()}
}

// Applied to the direct Kubernetes client only, once per RoundTrip. The
// discovery client, admission process and other infrastructure are distinct.
type kubeBudget struct{
 limit flowcontrol.RateLimiter
 next http.RoundTripper
}
func (b kubeBudget)RoundTrip(req *http.Request)(*http.Response,error){
 if e:=b.limit.Wait(req.Context());e!=nil{return nil,e}
 r,e:=b.next.RoundTrip(req)
 n:=0
 if r!=nil{n=r.StatusCode}
 manyKube.WithLabelValues(statusKind(n)).Inc()
 return r,e
}

type sourceBudget struct{
 serial chan struct{}
 gap time.Duration
 next time.Time
}
func paced(gap time.Duration)*sourceBudget{
 // An unconditional first gap makes a clean, non-overlapping restart
 // conservative. This does not constitute a distributed rate limiter.
 return &sourceBudget{serial:make(chan struct{},1),gap:gap,next:time.Now().Add(gap)}
}
func (b *sourceBudget) admit(ctx context.Context)(time.Time,error){
 if b.gap==0{return time.Now(),ctx.Err()}
 select{case b.serial<-struct{}{}:case <-ctx.Done():return time.Time{},ctx.Err()}
 defer func(){<-b.serial}()
 if wait:=time.Until(b.next);wait>0{
  t:=time.NewTimer(wait)
  defer t.Stop()
  select{case <-t.C:case <-ctx.Done():return time.Time{},ctx.Err()}
 }
 if ctx.Err()!=nil{return time.Time{},ctx.Err()}
 now:=time.Now()
 b.next=now.Add(b.gap)
 return now,nil
}
type dispatchID struct{}
type countersMany struct{
 calls atomic.Uint64
 bad atomic.Uint64
}
type sourceMany struct{
 base collector.HTTPDoer
 budget *sourceBudget
 counter *countersMany
 mode,class string
 slot int
}
func (s sourceMany) Do(r *http.Request)(*http.Response,error){
 request,ok:=r.Context().Value(dispatchID{}).(string)
 if !ok || request=="" || r.Method!=http.MethodGet{return nil,errors.New("source outside scheduled request")}
 r=r.Clone(r.Context())
 r.Header.Set("X-TRG-Request-ID",request)
 grant,e:=s.budget.admit(r.Context())
 if e!=nil{return nil,e}
 increment:=stampMany()
 num:=s.counter.calls.Add(1)
 manyReads.WithLabelValues(s.mode,s.class,strconv.Itoa(s.slot)).Inc()
 start:=stampMany()
 response,e:=s.base.Do(r)
 end:=stampMany()
 code:=0
 if response!=nil{code=response.StatusCode}
 if e!=nil || code!=200{s.counter.bad.Add(1)}
 emitMany("source",map[string]any{"slot":s.slot,"request_id":request,"grant_ns":grant.UnixNano(),
 "call":num,"increment":increment,"start":start,"end_headers":end,"code":code,"transport_ok":e==nil})
 return response,e
}
func requestID(session string,slot int,n uint64)string{
 return fmt.Sprintf("%s-%02d-%d",session,slot,n)
}
