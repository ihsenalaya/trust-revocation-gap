"""Crash-consistent outbox. Intent does not attest execution. A receipt is needed for each effect."""
import fcntl,hashlib,json,os,re,sys,time
from pathlib import Path
N=10**9
def require(flag,reason):
    if not flag:raise ValueError(reason)
def encode(x):return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
def digest(x):return hashlib.sha256(encode(x)).hexdigest()
def initial(run,arm,boot):
    require(bool(re.fullmatch('[a-z][a-z0-9-]{0,59}',run))and arm in ('R','E')and bool(boot),'identity')
    return dict(run=run,arm=arm,boot=boot,phase='reference',at=0,t0=None,until=None,blue=[],generation=0,
                reason=None,routing='blue',commands=['qualify.reference'])
def advance(old,event):
    """Mono time on coordinator only. Never calculate an offset from an agent mono time."""
    s=old.copy()
    p=s['phase']
    at=event['at']
    observed=event['observed']
    require(event['run']==s['run']and event['arm']==s['arm'],'wrong trial')
    require(type(at)is int and at>0 and isinstance(observed,dict),'bad observation')
    require(p not in ('complete','stopped'),'terminal')
    def transition(name,*commands,**changes):
        s.update(phase=name,at=at,commands=list(commands),**changes)
        return s
    def fail(reason):
        return transition('stopped','validation.suspend','authority.full','routing.no-blue','retain.evidence',
                          routing='no-blue',reason=reason)
    if event['boot']!=s['boot'] or at<s['at']:return fail('clock-domain')
    if event.get('incident'):return fail(event['incident'])
    if observed.get('unexpected_uid') or observed.get('compromise') or observed.get('forbidden_success'):
        return fail('unsafe')
    if s['t0'] is not None:
        age=at-s['t0']
        if age>=30*N and p!='tail':return fail('removal-deadline')
        if p in ('protect','green','switch','drain'):
            if s['arm']=='E' and at>=s['until']:return fail('lease')
            if p=='protect' and age>=3*N and s['arm']=='E':return fail('unconfined')
            if p in ('green','switch') and age>=8*N:return fail('green-deadline')
            if p=='drain' and s['arm']=='E' and at>=s['drain_end']:return fail('drain-timeout')
        if p in ('isolating','reference-end') and age>=19*N:return fail('isolation-unverified')
    def proven(*keys):return all(observed.get(k)is True for k in keys)
    if p=='reference' and proven('blue_https','validation_blue','witness','long_started','clock','capacity','target'):
        u=observed.get('blue_uids')
        require(type(u)is list and u and len(set(u))==len(u) and all(type(x)is str and x for x in u),'blue set')
        return transition('withdraw','authority.drain','validation.suspend',blue=sorted(u),requested=at)
    if p=='withdraw':
        if at-s['requested']>=3*N:return fail('withdraw-unconfirmed')
        if proven('persisted','signature','admission_closed','blue_bound'):
            t=observed['persist_lower']
            gen=observed['generation']
            require(type(gen)is int and gen>0 and type(t)is int and s['requested']<=t<=at,'withdrawal')
            return transition('protect','proxy.revoke','agent.check','green.prepare',
                              generation=gen,t0=t,until=t+14*N)
    if s['t0'] is not None and observed.get('generation',s['generation'])!=s['generation']:
        return fail('stale-scope')
    if p=='protect' and proven('validation_suspended','witness') and sorted(observed.get('uids',[]))==s['blue']:
        if (s['arm']=='R'and proven('reference_alive'))or(s['arm']=='E'and proven('verified_selective')):
            return transition('green','green.direct','validation.green')
    if p=='green'and proven('green_fresh','green_capacity','green_routes','green_tls','green_dryrun','receipt_green'):
        return transition('switch','proxy.switch',routing='green')
    if p=='switch' and proven('new_green','green_correlation'):
        return transition('drain','proxy.drain',drain_end=min(s['until'],at+12*N),switched=at)
    if p=='drain':
        if s['arm']=='R'and age>=15*N:
            return transition('reference-end','observe.reference-end')
        if s['arm']=='E'and proven('no_inflight','no_active','stream_done'):
            return transition('isolating','authority.full','agent.check','proxy.retire')
    if p in ('isolating','reference-end'):
        if (p=='isolating'and proven('verified_both','process_alive','witness','green_https')and
            sorted(observed.get('uids',[]))==s['blue'])or(p=='reference-end'and proven('reference_captured') and age>=18*N):
            return transition('remove','blue.remove-owned','check.recreation',proof_at=at)
    if p=='remove'and proven('runtime_absent','no_recreation','green_https','admission_closed'):
        return transition('tail','traffic.continue')
    if p=='tail'and at>=s['proof_at']+60*N and proven('coverage','client_complete','sealed'):
        return transition('complete','review.independent')
    return s
def check(rows):
    prev='0'*64
    state=None
    for i,r in enumerate(rows):
        e=r['event']
        if not i:state=initial(e['run'],e['arm'],e['boot'])
        require(r['seq']==i and r['prev']==prev and digest(e)==r['event_hash'],'journal integrity')
        state=advance(state,e)
        require(r['state']==state and r['hash']==digest({k:v for k,v in r.items()if k!='hash'}),'replay')
        prev=r['hash']
    return state
def write(root,event):
    # Existing run directory in private storage. Every file is a complete commit, never overwritten.
    root=Path(root)
    with (root/'lock').open('a')as f:
        fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        rows=[]
        for i,k in enumerate(sorted(root.glob('*.receipt'))):
            require(k.name==f'{i:08d}.receipt','missing record')
            rows.append(json.loads(k.read_bytes()))
        state=check(rows)
        if rows and rows[-1]['event_hash']==digest(event):return state
        if not rows:state=initial(event['run'],event['arm'],event['boot'])
        new=advance(state,event)
        row=dict(seq=len(rows),prev=rows[-1]['hash']if rows else '0'*64,event=event,event_hash=digest(event),state=new)
        row['hash']=digest(row)
        name=root/f'{len(rows):08d}.receipt'
        part=root/('pending-'+os.urandom(8).hex())
        with part.open('xb')as o:
            o.write(encode(row)+b'\n')
            o.flush()
            os.fsync(o.fileno())
        os.link(part,name)
        part.unlink()
        fd=os.open(root,os.O_DIRECTORY)
        try:os.fsync(fd)
        finally:os.close(fd)
        return new
if __name__=='__main__':
    os.umask(0o077)
    x=json.loads(Path(sys.argv[2]).read_bytes())
    # Receipts from independent validators only. Never read a caller-supplied clock at runtime.
    x.update(boot=hashlib.sha256(Path('/proc/sys/kernel/random/boot_id').read_bytes()).hexdigest(),at=time.monotonic_ns())
    print(json.dumps(write(Path(sys.argv[1]),x)))
