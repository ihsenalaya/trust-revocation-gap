// SPDX-License-Identifier: Apache-2.0
package fleet

import "time"

// Queue is only touched by the dispatcher. It never gives two workers the
// same artifact. All timestamps come from a single monotonic Go process clock.
type task struct{
 due time.Time
 start time.Time
 period time.Duration
 failures int
 busy bool
}
type Queue struct{
 jobs []task
 cursor int
 busy int
 // Native P5 returns the check interval measured from reconciliation start.
 startBased bool
 weighted bool
 maxAge time.Duration
 spacing time.Duration
 next time.Time
}
type Start struct{
 Index int
 Due time.Time
 Attempt int
 Ready int
 Aged bool
}
type Completion struct{
 Due time.Time
 Delay time.Duration
 Exhausted bool
}

func (p Plan) Gap()time.Duration{
 if p.Mode!=Controlled{return 0}
 return (time.Minute+time.Duration(p.Budget)-1)/time.Duration(p.Budget)
}
func NewQueue(p Plan,now time.Time)*Queue{
 q:=&Queue{startBased:p.Mode==Native && p.Action=="audit",jobs:make([]task,len(p.Targets)),weighted:p.Mode==Controlled && p.Strategy=="Adaptive",maxAge:2*time.Duration(p.Tau)*time.Second,spacing:p.Gap(),next:now}
 for i:=range q.jobs{q.jobs[i]=task{due:now,period:p.Period(i)}}
 return q
}
func (q *Queue) Busy()int{return q.busy}
func (q *Queue) Ready(now time.Time)int{
 count:=0
 for _,job:=range q.jobs{
  if !job.busy && !now.Before(job.due){count++}
 }
 return count
}
// Eligible jobs reaching two nominal tau are served oldest first. Priorities
// only act before this guard and only in the controlled Adaptive arm.
func (q *Queue) prefer(a,b task,now time.Time)bool{
 aged:=now.Sub(a.due)>=q.maxAge || now.Sub(b.due)>=q.maxAge
 if !q.weighted || aged{return a.due.Before(b.due)}
 left:=float64(now.Sub(a.due))/float64(a.period)
 right:=float64(now.Sub(b.due))/float64(b.period)
 return left>right || (left==right && a.period<b.period)
}

func (q *Queue) Take(now time.Time)(Start,bool){
 if now.Before(q.next){return Start{},false}
 best:=-1
 ready:=0
 for j:=0;j<len(q.jobs);j++{
  i:=(q.cursor+j)%len(q.jobs)
  a:=q.jobs[i]
  if a.busy || a.due.After(now){continue}
  ready++
  if best<0 || q.prefer(a,q.jobs[best],now){best=i}
 }
 if best<0{return Start{},false}
 s:=&q.jobs[best]
 s.busy=true
 q.busy++
 s.start=now
 q.next=now.Add(q.spacing)
 q.cursor=(best+1)%len(q.jobs)
 return Start{Index:best,Due:s.due,Ready:ready,Attempt:s.failures+1,Aged:now.Sub(s.due)>=q.maxAge},true
}
func (q *Queue) Wait(now time.Time)time.Duration{
 var due time.Time
 for _,job:=range q.jobs{
  if job.busy{continue}
  if due.IsZero() || job.due.Before(due){due=job.due}
 }
 if due.IsZero(){return time.Hour}
 if q.next.After(due){due=q.next}
 return max(0,due.Sub(now))
}
func (q *Queue) Finish(i int,now time.Time,failed bool,requeue time.Duration)Completion{
 s:=&q.jobs[i]
 if !s.busy || now.Before(s.start){panic("invalid completion")}
 s.busy=false
 q.busy--
 s.due=s.start.Add(s.period)
 var result Completion
 if !failed{
  s.failures=0
  if requeue>0{
   // A check interval is not a cooldown. Keep an overdue timestamp so
   // Wait returns zero and dispatch reports the real lateness. A new
   // dispatch takes its own anchor: no backfill of missed checks.
   anchor:=now
   if q.startBased{anchor=s.start}
   s.due=anchor.Add(requeue)
  }
 }else{
  s.failures++
  if s.failures<=3{
   result.Delay=(250*time.Millisecond)<<uint(s.failures-1)
  }else{
   // Subsequent independent health checks remain periodic. One failed
   // target cannot occupy the entire pool with a tight requeue loop.
   result.Delay=max(15*time.Second,s.period)
   result.Exhausted=true
   s.failures=0
  }
  s.due=now.Add(result.Delay)
 }
 result.Due=s.due
 return result
}
