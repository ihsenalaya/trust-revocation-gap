// SPDX-License-Identifier: Apache-2.0
package fleet

import (
 "testing"
 "time"
)

func TestP5NextCheckFromDispatch(t *testing.T) {
 for _, strategy := range []string{"PeriodicUniform", "Adaptive"} {
  for _, budget := range []int{120,180} {
   for _, level := range []int{0,1,2} {
    p:=testPlan(3)
    p.Targets=[]Target{p.Targets[level]}
    p.Strategy=strategy
    p.Budget=budget
    p.Tau=720/budget
    if strategy=="Adaptive" {p.Tau=1080/budget}
    p.Targets[0].Degraded=1080/budget
    period:=p.Period(0)
    start:=time.Unix(100,0)
    q:=NewQueue(p,start)
    for i:=0;i<20;i++ {
     if _,ok:=q.Take(start);!ok {t.Fatal("late",i)}
     if _,ok:=q.Take(start.Add(period));ok {t.Fatal("overlap")}
     now:=start.Add(100*time.Millisecond)
     c:=q.Finish(0,now,false,period)
     if c.Due!=start.Add(period)||q.Wait(now)!=period-100*time.Millisecond {t.Fatal("processing included",budget,strategy,level)}
     if budget==120 && strategy=="PeriodicUniform" && q.Wait(now)!=5900*time.Millisecond {t.Fatal("expected 5.9s")}
     if _,ok:=q.Take(c.Due.Add(-time.Nanosecond));ok {t.Fatal("early")}
     start=c.Due
    }
   }
  }
 }
}
func TestP5NoBackfillOrImmediateRetry(t *testing.T) {
 start:=time.Unix(100,0)
 q:=NewQueue(testPlan(1),start)
 q.Take(start)
 end:=start.Add(13*time.Second)
 q.Finish(0,end,false,6*time.Second)
 if q.Wait(end)!=0 {t.Fatal("overdue")}
 s,ok:=q.Take(end)
 if !ok||s.Due!=start.Add(6*time.Second) {t.Fatal("lost lateness")}
 q.Finish(0,end,false,6*time.Second)
 if q.Wait(end)!=6*time.Second {t.Fatal("catch-up burst")}
 q.Take(end.Add(6*time.Second))
 failed:=end.Add(7*time.Second)
 q.Finish(0,failed,true,6*time.Second)
 if q.Wait(failed)!=250*time.Millisecond {t.Fatal("shortened backoff")}
}
func TestP5ControlledUnchanged(t *testing.T) {
 p:=testPlan(1)
 p.Mode=Controlled
 start:=time.Unix(100,0)
 q:=NewQueue(p,start)
 q.Take(start)
 end:=start.Add(100*time.Millisecond)
 q.Finish(0,end,false,6*time.Second)
 if q.Wait(end)!=6*time.Second {t.Fatal("controlled schedule changed")}
}
