"""Stage only the disposable Go module, immediately after the C19/20 overlays."""
from pathlib import Path
HERE=Path(__file__).resolve().parent
def once(s,old,new):
    if s.count(old)!=1:raise ValueError('unexpected module: '+old[:40])
    return s.replace(old,new)
def stage(s):
    s=once(s,'type service struct {','type service struct {\n    denied21 bool')
    s=once(s,'return s.emit32(q, l, event)','''err := s.emit32(q, l, event)
    s.denied21 = eligible21(s.pending32.single, l, reason, err)
    return err''')
    s=once(s,'pods, e := s.api.list(ctx)','s.denied21 = false\n    pods, e := s.api.list(ctx)')
    s=once(s,'case <-tick.C:', 'case <-tick.C:') # Preserve the native timer.
    old='''if e = s.guard32.recheck(s.pending32, ctx, due32, bootTime, s.cycle); e != nil {
            return e
        }'''.replace('            return e','\t\t\treturn e').replace('        }','\t\t}')
    s=once(s,old,old+'''
        if e = wake21(ctx, due32, s.denied21, s.cycle); e != nil {
            return e
        }''')
    return s
if __name__=='__main__':
    if any(not Path(k).is_file() for k in ('guard.c','permit_agent.go','coherent.go','pilot32renew.go')):
        raise ValueError('not the staged agent')
    src=Path('main.go')
    body=stage(src.read_text())
    for name in ('wake.go','wake_test.go'):
        with Path(name).open('xb') as out:out.write((HERE/name).read_bytes())
    src.write_text(body)
