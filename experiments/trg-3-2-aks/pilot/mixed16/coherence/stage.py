"""Only after staging the disposable agent module."""
from pathlib import Path
HERE=Path(__file__).resolve().parent


def once(text,key,new):
    if text.count(key)!=1: raise ValueError('source drift: '+str(key)[:45])
    return text.replace(key,new)


if __name__=='__main__':
    if not Path('guard.c').is_file() or not Path('permit_agent.go').is_file():
        raise ValueError('Fresh16 disposable module only')
    pending=Path('pilot32pending.go').read_text()
    pending=once(pending,'''wait := time.NewTimer(pendingWait32)
	defer wait.Stop()
	select {
	case <-ctx.Done():
		return nil
	case <-wait.C:
	}''','''// Keep the initial 375ms guard. Do not spend the skipped wait on I/O.
    reserved := time.Duration(0)
    if immediate, _ := ctx.Value(earlyKey32{}).(bool); immediate {
        reserved = pendingWait32
    } else {
        wait := time.NewTimer(pendingWait32)
        defer wait.Stop()
        select {
        case <-ctx.Done():
            return nil
        case <-wait.C:
        }
    }''')
    pending=once(pending,'left := budget()', 'left := budget() - reserved')
    renewal=Path('pilot32renew.go').read_text()
    renewal=once(renewal,'type retryGate32 struct {','type retryGate32 struct {\n    eager bool')
    renewal=once(renewal,'type readTrace32 struct {','''type readTrace32 struct {
    Early *earlyMixed32 `json:"early_mixed,omitempty"`
    prev lease
    journalHash string''')
    renewal=once(renewal,'priorProof: l.Proof,','prev:l, priorProof: l.Proof,')
    renewal=once(renewal,'''d.Stage = "channel_mixed"
		d.transient = true
	}''','''d.Stage = "channel_mixed"
        d.transient = true
        d.Early = d.coherentHint(c,m,anchor,time.Now())
    }''')
    renewal=once(renewal,'out.seq = seq','''out.seq = seq
    if d.Early != nil && d.Stage=="channel_mixed" && d.prev==old && d.gate.ahead==([32]byte{}) {
        out.eager=true
        out.ahead=out.digest
    }''')
    renewal=once(renewal,'return h.recheck(ctx, tick, boot, func(ctx context.Context) error {','''if g.eager {
        if g.floor!=g.prior+1 || g.floor==0 || g.ahead==([32]byte{}) || g.ahead!=g.digest {return reject}
        ctx=context.WithValue(ctx,earlyKey32{},true)
    }
    return h.recheck(ctx, tick, boot, func(ctx context.Context) error {''')
    agent=Path('agent32.go').read_text()
    marker='s.reading32.seen(rec, doc.Data["record"], now)'
    agent=once(agent,marker,marker+'''
    if d:=s.reading32; d!=nil && d.seenCount==1 && !d.blocked {
        d.journalHash=mapHash32(doc.Data)
    }''')
    for filename,text in [('agent32.go',agent),('pilot32renew.go',renewal),('pilot32pending.go',pending)]:
        Path(filename).write_bytes(text.encode())
    for name in ('coherent.go','coherent_test.go'):
        with Path(name).open('xb') as f:f.write((HERE/name).read_bytes())
