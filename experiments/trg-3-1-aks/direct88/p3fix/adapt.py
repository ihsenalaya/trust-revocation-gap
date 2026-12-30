"""Azure ACR only. Extend the *existing* P3 assembly, checking every edit."""
from pathlib import Path
src=Path("/extension/extend.py")
exec(compile(src.read_bytes(),str(src),"exec"))
inject(Path("internal/fleet/plan.go"),[
    ('"^p3-(0[1-9]|[12][0-9]|3[012])-00$"','"^pf-(0[1-9]|[12][0-9]|3[012])-00$"'),
])
inject(base/"multirun.go",[
 ("return dispatch(ctx,p,n,backend,jobs)",
  """return dispatch(ctx,p,n,backend,jobs,func(ctx context.Context,session string)error{
    return fixRenew(ctx,session,p,n,direct,sourceClient,budget)
  })"""),
 ("func dispatch(ctx context.Context,p fleet.Plan,n int,backend string,jobs []workerMany)error{",
  """func dispatch(ctx context.Context,p fleet.Plan,n int,backend string,jobs []workerMany,prepare ...fixPrepare)error{
 if len(prepare)>1{return fleet.ErrPlan}
 waiting:=len(prepare)==1"""),
 ("for ctx.Err()==nil{\n  for q.Busy()<n",
  """for ctx.Err()==nil{
  if waiting{
   ready,e:=fixReady("pause",p.Digest);if e!=nil{return e}
   if ready{
    // Do not discard, reset, reprioritize or regenerate queue entries.
    for q.Busy()>0{observe(<-done)}
    if e:=prepare[0](ctx,session);e!=nil{
     emitMany("prepare",map[string]any{"phase":"failed","session":session,"class":errorKind(e)})
     return e
    }
    waiting=false
   }
  }
  for q.Busy()<n"""),
 ("timer:=time.NewTimer(wait)", """if waiting && wait>50*time.Millisecond{wait=50*time.Millisecond}
  timer:=time.NewTimer(wait)"""),
])
for name in ("renew.go","renew_test.go"):
    with (base/("p3fix_"+name)).open("xb") as out:
        out.write((Path("/extension")/name).read_bytes())
