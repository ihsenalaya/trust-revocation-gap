"""Adaptive88I, single-worker correction on the H operator only."""
from pathlib import Path
src=Path('internal')
def replace(name,old,new):
    file=src/(name+'.go')
    text=file.read_bytes().decode()
    if text.count(old)!=1:
        raise ValueError(f'parent mismatch {name}: {old}')
    file.write_bytes(text.replace(old,new).encode())

# Read this field only at completion on the dispatch goroutine. Each slot
# owns its gate and can have at most one worker running at a time.
replace('controller/multibudget','type countersMany struct{','type countersMany struct{\n nextSource88I time.Time')
replace('controller/multibudget',' s.budget.after88D()', ''' s.budget.after88D()
 if s.budget.slotBound && s.class=="Low" { s.counter.nextSource88I=s.budget.next }''')
replace('controller/multirun','  completion:=q.Finish(i,r.end,r.err!=nil,r.next)', '''  completion:=q.Finish(i,r.end,r.err!=nil,r.next)
  if p.Budget==120 && p.QPS>0 && n==1 && p.Gap88D(i)>0 && class=="Low" &&
      r.err==nil && r.calls==1 && r.bad==0 && r.next==p.Period(i) {
    // Leave one Kubernetes rate interval for preparation. Never change
    // eligibility in the reconciler or the rate limiter at the source.
    q.Reserve88I(i,jobs[i].totals.nextSource88I.Add(-time.Second/time.Duration(p.QPS)))
  }''')
replace('fleet/queue','type task struct{','type task struct{\n notBefore88I time.Time')
replace('fleet/queue','func (q *Queue) Busy()', '''// due remains the actual periodic deadline, including for wait metrics.
func (a task) eligible88I() time.Time {
 if a.notBefore88I.After(a.due) {return a.notBefore88I}
 return a.due
}
func (q *Queue) Reserve88I(i int, t time.Time) {
 if !q.advance88 || q.jobs[i].busy {panic("unexpected reservation")}
 q.jobs[i].notBefore88I=t
}
func (q *Queue) Busy()''')
replace('fleet/queue','!now.Before(job.due)','!now.Before(job.eligible88I())')
replace('fleet/queue','a.busy || a.due.After(now)','a.busy || a.eligible88I().After(now)')
replace('fleet/queue','if due.IsZero() || job.due.Before(due){due=job.due}', 'if d:=job.eligible88I(); due.IsZero() || d.Before(due){due=d}')
replace('fleet/queue',' s.busy=false',' s.busy=false\n s.notBefore88I=time.Time{}')
with (src/'fleet'/'reservation_test.go').open('xb') as f:
    f.write(Path(__file__).with_name('reservation_test.go').read_bytes())
