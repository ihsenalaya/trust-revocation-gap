"""Overlay on an already authenticated Adaptive88B source tree, before Go build."""
from pathlib import Path
import shutil
here = Path(__file__).resolve().parent
def sub(file,a,b):
    f=Path("internal",file+".go")
    s=f.read_bytes().decode()
    if s.count(a)!=1:
        raise ValueError(f"{file}: unexpected parent {a!r}")
    f.write_bytes(s.replace(a,b).encode())
for src,dest in (("limits.go","fleet"),("limits_test.go","fleet"),("gate_test.go","controller")):
    with Path("internal",dest,src).open("xb") as f:
        f.write((here/src).read_bytes())
sub("fleet/plan","type Plan struct {","type Plan struct {\n capped88 bool")
sub("fleet/plan","func (p Plan) Adaptive88Interval(i int) time.Duration {",
    """func (p Plan) Adaptive88Interval(i int) time.Duration {
 if p.capped88 {d,_:=p.cadence88D(i);return d}""")
sub("controller/multirun",' opt:=os.Getenv("TRG31_CILIUM")',
    """ p,e=p.Capped88(n)
 if e!=nil{return e}
 opt:=os.Getenv("TRG31_CILIUM")""")
sub("controller/multirun"," jobs:=make([]workerMany,len(p.Targets))",
    """ // A stale HTTP connection must not trigger a transparent second GET.
 sourceClient.Transport=&http.Transport{DisableKeepAlives:true}
 jobs:=make([]workerMany,len(p.Targets))""")
sub("controller/multirun"," h:=sourceMany{source,gate,totals,p.Mode,string(t.Class),i}",
    """ if gap:=p.Gap88D(i);gap>0 {gate=slot88D(gap)}
 h:=sourceMany{source,gate,totals,p.Mode,string(t.Class),i}""")
sub("controller/multibudget","type sourceBudget struct{",
    """// A slot is owned by a single worker. The queue forbids overlapping
// reconciliations of that slot. No cross-process or restart guarantee.
func slot88D(d time.Duration)*sourceBudget{
 return &sourceBudget{serial:make(chan struct{},1),gap:d,slotBound:true}
}
func (b *sourceBudget) after88D(){
 if b.slotBound {b.next=time.Now().Add(b.gap)}
}
type sourceBudget struct{
 slotBound bool""")
sub("controller/multibudget"," response,e:=s.base.Do(r)",
    """ response,e:=s.base.Do(r)
 // Even after a failed attempt reserve this slot. A successful response
 // necessarily follows receipt at the source. Never credit an error.
 s.budget.after88D()""")
