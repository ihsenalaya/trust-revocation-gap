"""Apply only to an ephemeral copy of the preceding agent projection."""
from pathlib import Path
import shutil
import sys
here=Path(__file__).resolve().parent

def once(file, old, new):
    p=Path(file)
    s=p.read_text()
    if s.count(old)!=1:
        raise ValueError(old)
    p.write_text(s.replace(old,new))

if sys.argv[1:] == ['agent']:
    for f in ('lookup.go','lookup_test.go'):
        shutil.copyfile(here/f,f)
    once('main.go','type service struct {','type service struct {\nroute36 route36')
    once('main.go','pods, e := s.api.list(ctx)','ctx,pods,e:=s.select36(ctx,ctx.Value(notified36{})==true)')
    once('main.go','dep, e := s.api.owner(ctx, p)','dep,e:=s.owner36(ctx,p)')
    once('main.go','e = s.cycle(early)','e = s.cycle(context.WithValue(early,notified36{},true))')
    once('agent32.go','begin := mono()\n\tfirst, _, e := s.api.journal(ctx, c)','first,begin,e:=s.first36(ctx)')
elif sys.argv[1:] == ['pilot']:
    once('native.go','pods,e:=a.list(ctx);must(e)','ctx,pods,e:=s.select36(ctx,hint!=0);must(e)')
    once('native.go','dep,e:=a.owner(ctx,p);must(e)','dep,e:=s.owner36(ctx,p);must(e)')
    marker='payload,err:=json.Marshal(body)'
    once('native.go',marker,'''if x,ok:=ctx.Value(verified36{}).(*reads36);ok{
        body["lookups"]=x.lookups
        body["journal"]=x.trace.Gets[0]
    }
    '''+marker)
else:
    raise ValueError('agent or pilot')
