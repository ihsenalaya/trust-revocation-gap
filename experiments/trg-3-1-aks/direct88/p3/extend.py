"""Adapt the pinned multitrust assembly for one isolated AKS wave, in ACR only."""
from pathlib import Path
import re

# Reuse the HC import, historical collector tracing and pinned multi overlay.
head = Path("/extension/hc.py").read_text().split("# Admit repeated namespaces exclusively")
if len(head) != 2:
    raise RuntimeError("HC source drift")
exec(compile(head[0], "hc-bootstrap", "exec"))
# Keep canonical uniqueness and classification checks. The ONLY namespace
# exception is a complete, ordered P3 wave. Mixed plans remain forbidden.
inject(Path("internal/fleet/plan.go"), [
    ("seen:=map[string]bool{}\n for _,t:=range p.Targets {", '''
 seen:=map[string]bool{}
 wave := p.Targets[0].Namespace=="trg31-hc-a"
 prefix:=""
 if wave {
  if !(len(p.Targets)==10||len(p.Targets)==20||len(p.Targets)==40||len(p.Targets)==80) ||
   p.Mode!="native" || p.Strategy!="PeriodicUniform" || p.Action!="evict" ||
   p.Budget!=0 || p.Tau!=3 || p.QPS!=40 || p.Burst!=60 ||
   !regexp.MustCompile("^p3-(0[1-9]|[12][0-9]|3[012])-00$").MatchString(p.Targets[0].Workload){return Plan{},ErrPlan}
  prefix=p.Targets[0].Workload[:5]
 }
 for i,t:=range p.Targets {
  if wave != (t.Namespace=="trg31-hc-a"){return Plan{},ErrPlan}
  if wave && (t.Workload!=fmt.Sprintf("%s-%02d",prefix,i) || t.Assessment!=t.Workload ||
   string(t.Class)!="Medium" || t.Degraded!=15 || t.Untrusted!=60){return Plan{},ErrPlan}
'''),
    ("seen[digest] || seen[t.Namespace] ||", "seen[digest] || (!wave && seen[t.Namespace]) ||"),
])
inject(base/"multirun.go", [
    ("opt:=os.Getenv", '''if p.Targets[0].Namespace!="trg31-hc-a" || backend!="B" || os.Getenv("TRG31_CILIUM")!="0"{return fleet.ErrPlan}
 opt:=os.Getenv'''),
])
# Isolation of the two durable channels MUST apply to reads and creates.
# Save callbacks keep the logical channel name, preserving native telemetry.
inject(base/"trg31.go", [
    ("func (c *control31) key(name string) client.ObjectKey {", '''
func (c *control31) p3name(name string) string {
 if c.verifyTarget!=nil && c.ns=="trg31-hc-a" {
  switch name {
  case anchor31,channel31:return name+"-"+c.work
  case ControlledEvidenceConfigMap:return name+"-"+c.work[:5]
  }
 }
 return name
}
func (c *control31) key(name string) client.ObjectKey {
 name=c.p3name(name)'''),
    ("Name: name, Namespace: c.ns, Labels: c.labels(f)", "Name: c.p3name(name), Namespace: c.ns, Labels: c.labels(f)"),
])
# One-to-one HTTP / dispatcher correlation as in HC. Do not change the rate.
inject(base/"multibudget.go",[
    ('r.Header.Set("X-TRG-Request-ID",request)', '''collectorID := r.Header.Get("X-TRG-Request-ID")
 if collectorID==""{collectorID=request;r.Header.Set("X-TRG-Request-ID",request)}'''),
    ('"request_id":request,"grant_ns"', '"request_id":request,"collector_id":collectorID,"grant_ns"'),
])
