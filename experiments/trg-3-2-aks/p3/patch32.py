"""ACR only. Apply P3Fix and the P3Conflict handling on four pinned waves."""
from pathlib import Path
src=Path("/extension/adapt.py")
exec(compile(src.read_bytes(),str(src),"exec"))
inject(Path("internal/fleet/plan.go"),[
    ('"^pf-(0[1-9]|[12][0-9]|3[012])-00$"','"^pg-(13|15|17|20)-00$"'),
    ('!(len(p.Targets)==10||len(p.Targets)==20||len(p.Targets)==40||len(p.Targets)==80)','len(p.Targets)!=80'),
])
inject(base/"multirun.go",[
    ('if p.Targets[0].Namespace!="trg31-hc-a"', '''if n!=map[string]int{"pg-13-00":4,"pg-15-00":1,"pg-17-00":1,"pg-20-00":2}[p.Targets[0].Workload] ||
      p.Targets[0].Namespace!="trg31-hc-a"'''),
])
inject(base/"trg31_effects.go",[
    ('if err := c.SubResource("eviction").Create(ctx, p, ev); err != nil && !apierrors.IsNotFound(err) {',
     'if err := c.pcEvict(ctx, f, p, ev); err != nil {')
])
for name in ("conflict.go","conflict_test.go","accepted.go","accepted_test.go"):
    with (base/("p3_"+name)).open("xb") as out:
        out.write((Path("/extension")/name).read_bytes())
inject(base/"p3_conflict.go",[
    ('if e==nil||(!apierrors.IsConflict(e)&&!apierrors.IsNotFound(e)){return e}',
     '''if e==nil{return c.pgAccepted(ctx,req,p)}
 if !apierrors.IsConflict(e)&&!apierrors.IsNotFound(e){return e}''')
])
