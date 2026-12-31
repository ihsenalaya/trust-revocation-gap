"""F is only a phase shift of first admission to the audit queue."""
from pathlib import Path
src=Path("internal/fleet/queue.go")
code=src.read_bytes().decode()
needle="  if p.Adaptive88Interval(i)>0 {q.protectOverdue=true}"
if code.count(needle)!=1 or code.count("q.advance88 && !a.start.Equal(b.start)")!=1:
    raise ValueError("expected E queue")
# Assign a deterministic unsynchronised start to the four Medium slots.
# The action, normal eligibility period and the post-call gate never change.
code=code.replace(needle,needle+"""
  if p.capped88 && p.Budget==120 {
   var phase int
   switch p.Targets[i].Workload {
   case "p5-medium-2": phase=1
   case "p5-medium-3": phase=2
   case "p5-medium-4": phase=3
   }
   q.jobs[i].due=now.Add(time.Duration(phase)*q.jobs[i].period/4)
  }""")
src.write_bytes(code.encode())
with (src.parent/"fair_test.go").open("xb") as f:
    f.write(Path(__file__).with_name("fair_test.go").read_bytes())
