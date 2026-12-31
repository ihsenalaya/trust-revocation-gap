"""Recompute each verdict from the two raw container logs and map boundaries."""
import csv
import hashlib
import json
from pathlib import Path
from base64 import b64decode
from collections import Counter
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

D=Path(__file__).resolve().parent
DIGEST='sha256:300d20e931c967f2cd28493a8d68ecb0d8765e437644585f9ca86f68840f4c94'
FINAL='sha256:6fdf49e4e6d106c5cfe0e36650483a8329e2df4872fc55415240735d40528a1e'
def require(test,reason):
    if not test:
        raise ValueError(reason)

def decode(x):
    return b64decode(x,validate=True)

def receipts(root,arm):
    lines=(root/'writer.log').read_text().splitlines()
    require(len(lines)==83 and lines[0].startswith('key '),'receipt count')
    pk=Ed25519PublicKey.from_public_bytes(decode(lines[0].split()[1]))
    data=[]
    for line in lines[1:]:
        payload,sig=map(decode,line.split())
        pk.verify(sig,payload)
        data.append(json.loads(payload))
    base=data[0][1]
    require(data[0]==['start',base,'hash',464,31,534,250000000,8000000],'input')
    versions={}
    last=0
    for i in range(1,41):
        tag,g,allow,lo,hi,start,end,again,h=data[2*i-1]
        kind,raw,sig,dispatch,finish=data[2*i]
        pk.verify(decode(sig),decode(raw))
        msg=json.loads(decode(raw))
        at=msg[4]
        require(tag=='map' and g==i and allow==int(i!=39) and kind=='command' and
                msg==['local',arm,i,allow,at,base] and len(h)==64,'map identity')
        require(last<at<=dispatch<=lo<=hi<=start<=end<=again<=finish,'map order')
        last=finish
        versions[i]=dict(t0=at-base,dispatch=dispatch-base,lo=lo-base,hi=hi-base,
                         signed=start-base,published=end-base,rechecked=again-base,exit=finish-base,
                         record=h,allow=allow)
    require(data[-1][0]=='closed' and data[-1][1]>last,'map closure')
    return versions,data[-1][1]-base

def check(root):
    pod=json.loads((root/'pod.json').read_text())
    arm=pod['arm']
    image=pod['image']
    require((image==DIGEST and arm in ('base','guard') or image==FINAL and arm=='guard') and pod['phase']=='Succeeded' and
            pod['same_node_uid_and_boot_checked'] and
            set(pod['containers'])=={'writer','reader'} and
            all(c['exitCode']==c['restartCount']==0 and c['imageID']==image
                for c in pod['containers'].values()),'pod')
    versions,closed=receipts(root,arm)
    lines=(root/'reader.log').read_text().splitlines()
    acks=[int(l.split(',')[1]) for l in lines if l.startswith('acks_ns,')]
    require(len(acks)==1,'ack')
    rows=list(csv.DictReader([l for l in lines if not l.startswith('acks_ns,')]))
    race=[('target','persistent'),('client','persistent'),('client','new'),
          ('target','new'),('client','persistent'),('target','new')]
    lanes=[(s,m) for s in ('client','target') for m in ('new','persistent')]
    expected={(s,m,i) for s,m in lanes for i in list(range(534))+[542]}
    expected.update((s,m,534+j) for j,(s,m) in enumerate(race))
    expected.update((s,m,i) for s in ('client','target') for m,i in [('negative',541),('old',543)])
    count=Counter()
    last=Counter()
    failures=[]
    stale_pairs=set()
    crossed=set()
    max_ns=0
    max_lag=0
    controls={}
    restored=[]
    for r in sorted(rows,key=lambda a:int(a['check'])):
        i,a,b,c,g,s,v,h,x,y=[int(r[k]) for k in ('seq','start','check','done','issued','receipt',
                                                'valid','gate','before','after')]
        src=r['src']
        key=(src,r['mode'],i)
        expected.remove(key)
        require(0<=a<=b<=c<closed and x==last[src] and y-x in (0,1),'counter or time')
        last[src]=y
        accepted=(r['reason']=='accepted')
        require(accepted==(y==x+1),'side effect')
        candidates=[k for k,u in versions.items() if u['hi']<=b]
        require(candidates and all(u['lo']>c or u['hi']<=b for u in versions.values()),'ambiguous map')
        current=max(candidates)
        actual=versions[current]
        if accepted and not (v==actual['allow']==1 and g==s==h==current and
                             r['record']==actual['record'] and b-a<180_000_000):
            failures.append(('unsafe',key))
        if r['old']:
            require(src not in stale_pairs and r['mode']=='persistent','duplicate old control')
            stale_pairs.add(src)
            if r['old']!='stale_generation' or int(r['after_old'])!=x:
                failures.append(('overlap ticket',key))
        if i in (541,543):
            if i==541:
                controls[src]=(a,g,s,v,r['record'])
            else:
                require(controls[src]==(a,g,s,v,r['record']),'replay not same ticket')
            want=39 if i==541 else 40
            reason='no_current_grant' if i==541 else 'stale_generation'
            fresh=(b-a<180_000_000)
            if not (x==y and current==h==want and g==s==38 and v==1 and
                    r['record']==versions[38]['record'] and r['reason']==reason):
                failures.append(('withdrawal or replay',key))
            count['denial_refused' if i==541 else 'old_refused']+=int(x==y)
            if i==543:
                count['fresh_old_controls']+=int(fresh)
            continue
        if i==542:
            require(versions[40]['exit']<=a<=c<=acks[0]<closed,'recovery bounds')
            restored.append(accepted and g==40 and c-a<180_000_000)
            continue
        group='normal' if i<534 else 'challenge'
        if i<534:
            max_ns=max(max_ns,c-a)
            max_lag=max(max_lag,a-i*250000000)
            for k in range(2,33):
                z=versions[k]
                if a<z['signed'] and c>z['hi']:
                    crossed.add(k)
        else:
            change=versions[i-534+33]
            require(a<=change['t0']<=b and g==i-534+32 and v==1,'not in flight')
            count['guarded_until_commit']+=int(c<change['lo'])
        count[group+'_n']+=1
        count[group+'_executed']+=int(accepted)
        count[group+'_interrupted']+=int(not accepted or c-a>=180_000_000)
        if not accepted:
            count[group+'_'+r['reason']]+=1
            if r['reason']=='stale_generation':
                require(g<current==h and s==g and v==1 and r['record']==versions[g]['record'],'stale')
    require(not expected and len(stale_pairs)==2 and len(restored)==4,'coverage')
    z=versions[40]
    require(len({x['record'] for x in versions.values()})==40,'record reuse')
    return dict(node=pod['node'],arm=('bounded' if image==FINAL else arm),**count,renewals=31,legacy_overlap_checks=len(stale_pairs),
                max_schedule_lag_ns=max_lag,normal_max_to_gate_end_ns=max_ns,normal_transitions_overlapped=len(crossed),
                violations=failures,restored=sum(restored),restore_n=4,
                restore_map_lo_ns=z['lo']-z['t0'],restore_map_hi_ns=z['hi']-z['t0'],
                restore_publication_hi_ns=z['published']-z['t0'],
                restore_four_ack_ns=acks[0]-z['t0'] if all(restored) else None)

if __name__=='__main__':
    for line in (D/'SHA256SUMS').read_text().splitlines():
        h,name=line.split()
        require(hashlib.sha256((D/name).read_bytes()).hexdigest()==h,name)
    table=list(csv.DictReader((D/'comparison.csv').open()))
    require(len(table)==6,'rows')
    for row,(node,arm) in zip(table,[(n,m) for n in ('A','B') for m in ('base','guard','bounded')]):
        root=D/'proof'/f'{node}-{arm}'
        r=check(root)
        require(r['node']==node and r['arm']==arm and json.loads((root/'result.json').read_text())==r,'summary')
        require(all(k in r and str(r[k])==v for k,v in row.items()),'comparison')
        print(node,arm,r['normal_interrupted'],r['challenge_interrupted'],r['restore_four_ack_ns'],r['violations'])
