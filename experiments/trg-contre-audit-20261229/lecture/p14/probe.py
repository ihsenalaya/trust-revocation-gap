"""Client sans découverte ni connexion implicite. La garde fournit un socket déjà relié."""
import itertools,json,random,re,secrets,socket,time
from pathlib import Path
from statistics import median

NS=10**9
UID=re.compile('[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}')
def need(ok,message):
    if not ok:raise ValueError(message)
def generator():
    rng=random.Random(20261229)
    settings={'default':(30,'default'),'grace0':(0,'default'),'sigterm':(30,'drain'),'trap0':(0,'drain')}
    def cell(phase,block,rank,profile,mode):
        grace,handler=settings[profile]
        return dict(id=f'p14-{phase}-{block:02}-{profile}-{mode}',phase=phase,block=block,rank=rank,
                    worker=1+(block-1)%2,profile=profile,grace_s=grace,handler=handler,mode=mode,
                    period_ms=1250 if mode==2 else 250,deadline_ms=1150 if mode==2 else 180,
                    before_reference_s=120,horizon_s=120,cap_after_reference_s=240)
    out=[cell('control',m,1,'sigterm',m) for m in (1,2,3)]
    three=list(itertools.permutations(('default','grace0','sigterm')))
    # Les permutations cycliques et inverses sont équilibrées séparément sur chaque worker.
    halves=[[three[i] for i in perm] for perm in ((0,3,4),(1,2,5))]
    rng.shuffle(halves[0]);rng.shuffle(halves[1]);rng.shuffle(halves)
    # Position d'insertion du contrôle croisé équilibrée au mieux sur chaque worker.
    options=[]
    for slots in itertools.product(range(4),repeat=6):
        if sorted(slots.count(i) for i in range(4))!=[1,1,2,2]:continue
        if not all(len(set(slots[j::2]))==3 for j in (0,1)):continue
        orders=[]
        for order,slot in zip(itertools.chain(*zip(*halves)),slots):
            v=list(order);v.insert(slot,'trap0');orders.append(v)
        penalty=sum((sum(row[index]==p for row in orders)-1.5)**2 for p in settings for index in range(4))
        options.append((penalty,orders))
    best=min(p[0] for p in options)
    chosen=rng.choice([z for v,z in options if v==best])
    for b,order in enumerate(chosen,1):
        for rank,profile in enumerate(order,1):out.append(cell('factor',b,rank,profile,1))
    return out

def expected(token,mode):
    """Calcul indépendant du défi linéaire par composition de transformations affines."""
    n=500000 if mode==3 else 1024
    x=int(token,16);x=(x^(x>>32))&0xffffffff
    a,b=1664525,1013904223
    while n:
        if n&1:x=(a*x+b)&0xffffffff
        a,b=(a*a)&0xffffffff,(a*b+b)&0xffffffff
        n>>=1
    return f'{x:08x}'
def validate(body,uid,challenge,mode,index):
    need(UID.fullmatch(uid) and re.fullmatch('[a-f0-9]{16}',challenge),'scope')
    other,key,val,kind,no,pid,parent,ticks,cpu=body.decode('ascii').split(' ')
    need(other==uid and key==challenge and kind==str(mode) and no==str(index),'identity')
    need(val==expected(challenge,mode),'computation')
    pid,parent,ticks,cpu=map(int,(pid,parent,ticks,cpu))
    need(pid>0 and parent>=0 and ticks>0 and cpu>=0,'process')
    return dict(pid=pid,parent=parent,ticks=ticks,cpu_ns=cpu,answer=val)
def failure(uid,mode,session,index,token,why,start,finish):
    return dict(uid=uid,mode=mode,session=session,index=index,token=token,error=why,
                start=start,end=finish,ok=False,result=None)
def stamp():
    return [time.monotonic_ns(),time.time_ns(),time.monotonic_ns()]
def ask(sock,uid,mode,session,index,token=None):
    need(UID.fullmatch(uid) and mode in (1,2,3) and index>=1 and (mode==2 or index==1),'probe scope')
    token=token or secrets.token_hex(8)
    need(re.fullmatch('[a-f0-9]{16}',token),'challenge')
    begin=stamp()
    budget=1.15 if mode==2 else .180
    deadline=begin[0]+round(budget*NS)
    def remaining():
        left=(deadline-time.monotonic_ns())/NS
        if left<=0:raise TimeoutError()
        sock.settimeout(left)
    try:
        remaining()
        sock.sendall(f'GET /op/{token} HTTP/1.1\r\nHost: lab\r\n\r\n'.encode('ascii'))
        buf=b''
        while b'\r\n\r\n' not in buf:
            remaining();chunk=sock.recv(512-len(buf))
            if not chunk:raise EOFError()
            buf+=chunk
        header,body=buf.split(b'\r\n\r\n',1)
        match=re.fullmatch(rb'HTTP/1\.1 200 OK\r\nContent-Length: ([0-9]{1,3})\r\nConnection: (close|keep-alive)',header)
        need(match,'HTTP')
        n=int(match[1]);need(0<n<=255 and len(body)<=n,'length')
        while len(body)<n:
            remaining();chunk=sock.recv(n-len(body))
            if not chunk:raise EOFError()
            body+=chunk
        finish=stamp()
        if finish[2]>deadline:raise TimeoutError()
        result=validate(body,uid,token,mode,index)
        return dict(uid=uid,mode=mode,session=session,index=index,token=token,
                  start=begin,end=finish,ok=True,error=None,result=result,close=match[2]==b'close')
    except (TimeoutError,EOFError,OSError,ValueError) as exc:
        return failure(uid,mode,session,index,token,type(exc).__name__,begin,stamp())

def evidence(records,population,clocks,marks,mode):
    """Rejeu sur journaux privés. Ne retourner que les compteurs et durées relatifs."""
    need(mode in (1,2,3) and len([u for u in population if population[u]['initial']])==2,'baseline')
    need(all(m is None or m[0]<=m[1] for m in marks.values()),'interval')
    need(marks.get('publication') and 'state' in marks and 'api' in marks and 'cri' in marks,'landmarks')
    period=1.25 if mode==2 else .25
    tokens=set();connections={};history={uid:[] for uid in population}
    for r in records:
        uid=r['uid'];session=r['session'];token=r['token']
        need(uid in population and UID.fullmatch(uid) and r['mode']==mode and token not in tokens,'unknown or reused')
        tokens.add(token)
        a,b=r['start'],r['end']
        need(a[0]<=a[2]<=b[0]<=b[2] and a[1]<=b[1],'clock')
        lo,hi=clocks
        need(lo<=hi and hi-lo<=5_000_000,'calibration')
        interval=[a[1]+lo,b[1]+hi]
        if session in connections:
            owner,index,closed,prev=connections[session]
            need(mode==2 and owner==uid and not closed and index+1==r['index'] and prev<=a[0],'session')
        else:need(r['index']==1,'first request')
        connections[session]=uid,r['index'],not r['ok'] or r.get('close',True),b[2]
        linked=False
        if r['ok']:
            obj=r['result']
            need(not r['error'] and obj['answer']==expected(token,mode) and obj['cpu_ns']>=0
                 and b[2]-a[0]<=int((1.15 if mode==2 else .18)*NS),'false success')
            need(obj['pid']>0 and obj['ticks']>0 and (obj['pid']==1 if mode!=3 else obj['pid']>1 and obj['parent']==1),'PID role')
            linked=any(x['pid']==obj['pid'] and x['ticks']==obj['ticks'] and x['verified']
                       and x['cid'] and x['inode']>0 for x in population[uid]['processes'])
        else:need(r['error'] and not r['result'],'false failure')
        history[uid].append((interval,r['ok'],linked,r['error'],r['index']))
    output=[]
    for uid,items in history.items():
        items.sort()
        valid=[z for z in items if z[1]]
        controls=sum(z[0][1]<marks['publication'][0] for z in valid)
        last=valid[-1][0] if valid else None
        # Une série non interrompue d'échecs de chemin n'est qu'un critère opérationnel.
        tail=[z for z in items if last and z[0][0]>last[1] and not z[1]]
        stable=[]
        for z in tail:
            if z[3] not in ('TimeoutError','EOFError','ConnectionResetError','BrokenPipeError','ConnectionRefusedError'):
                stable=[];continue
            if stable and z[0][0]-stable[-1][0][0]>3*period*NS:stable=[]
            stable.append(z)
        confirmed=len(stable)>=5 and stable[-1][0][0]-stable[0][0][1]>=NS
        origin=marks['publication']
        def rel(a):return [a[0]-origin[1],a[1]-origin[0]] if a else None
        output.append(dict(initial=population[uid]['initial'],attempts=len(items),successes=len(valid),
            pre_successes=controls,post={k:None if m is None else sum(z[0][0]>m[1] for z in valid)
                for k,m in marks.items()},post_pid={k:None if m is None else sum(z[2] and z[0][0]>m[1] for z in valid)
                for k,m in marks.items()},later_same_connection=sum(z[4]>1 for z in valid),
            last_success_ns=rel(last),loss_ns=rel([last[0],stable[0][0][1]]) if confirmed else None,
            failure_counts={why:sum(z[3]==why for z in items) for why in sorted(set(z[3] for z in items if z[3]))},
            censored=not confirmed))
    return output
if __name__=='__main__':
    import sys
    with Path(sys.argv[1]).open('x') as out:json.dump(generator(),out,indent=2);out.write('\n')
