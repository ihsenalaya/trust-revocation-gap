"""ACR build only. Reproduce dd2f and isolate the 80/2 supplementary case."""
from pathlib import Path
src=Path("/extension/adapt.py")
exec(compile(src.read_bytes(),str(src),"exec"))
inject(Path("internal/fleet/plan.go"),[
    ('"^pf-(0[1-9]|[12][0-9]|3[012])-00$"','"^pc-02-00$"'),
    ('!(len(p.Targets)==10||len(p.Targets)==20||len(p.Targets)==40||len(p.Targets)==80)','len(p.Targets)!=80'),
])
inject(base/"multirun.go",[
    ('if p.Targets[0].Namespace!="trg31-hc-a"', 'if n!=2 || p.Targets[0].Namespace!="trg31-hc-a"'),
])
inject(base/"trg31_effects.go",[
    ('if err := c.SubResource("eviction").Create(ctx, p, ev); err != nil && !apierrors.IsNotFound(err) {',
     'if err := c.pcEvict(ctx, f, p, ev); err != nil {')
])
for name in ("conflict.go","conflict_test.go"):
    with (base/("p3_"+name)).open("xb") as out:
        out.write((Path("/extension")/name).read_bytes())
