"""Insert an additional deny-only callback. Input is a fresh revoke34 copy."""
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
    for name in ('guard.go','guard_test.go'):
        shutil.copyfile(here/name,name)
    marker='ata, r, e := s.api.afterNotice(ctx, first)'
    once('agent32.go',marker,'''if s.guard35(ctx,first)!=nil {return assessment{},response{},reject}
    '''+marker)
    once('main.go','s.decision32(context.WithValue(ctx, traceKey32{}, trace))',
        's.decision32(s.guarded35(context.WithValue(ctx, traceKey32{}, trace),q,old,key,dep,run))')
elif sys.argv[1:] == ['pilot']:
    once('native.go','ata,r,e=s.decision32(context.WithValue(ctx,traceKey32{},log))','''g35:=withdrawGuard35{old:*current,pod:pod,dep:dep,cid:cid}
   g35.deny=func(rec fence32.Record,raw string)error{
    if g35.live(q)!=nil{return reject}
    before:=counts()
    active,hi,err:=q.replace(current.deny())
    if err!=nil{return err}
    *current=active
    first=hi
    after:=counts()
    body:=map[string]any{"run":env("RUN"),"lo":active.ActiveLo,"hi":hi,"ns":mono(),
      "g":rec.Generation,"old_g":active.Generation,"grant":active.Grant,"pending":active.Pending,
      "before":before,"after":after,"record_sha256":fence32.SHA(raw),"scope":cfg.ScopeHash(),
      "parent":active.Parent,"child":active.Child,"pod":pod,"boot_ns":bootTime(),"deadline":active.Deadline}
    payload,err:=json.Marshal(body);if err!=nil{return err}
    trace("guard35",map[string]any{"body":base64.StdEncoding.EncodeToString(payload),
      "sig":base64.StdEncoding.EncodeToString(ed25519.Sign(priv,append([]byte("TRG32/guard35/v1|"),payload...)))})
    return nil
   }
   ata,r,e=s.decision32(context.WithValue(context.WithValue(ctx,traceKey32{},log),guardKey35{},g35))''')
    once('native.go','checkRV(current.Grant==1 || first!=0)','''if first!=0{trace("unavailable",map[string]any{"lo":current.ActiveLo,"hi":first,"stage":log.Stage,"gets":log.Gets})}
   checkRV(current.Grant==1 || first!=0)''')
else:
    raise ValueError('agent or pilot')
