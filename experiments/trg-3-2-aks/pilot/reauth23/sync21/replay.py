"""Independent operation-level comparison against real map intervals. No cluster needed."""
import base64,csv,hashlib,json,sys
from collections import Counter
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

def require(test,why):
    if not test:
        raise ValueError(why)
def b64(s):
    return base64.b64decode(s,validate=True)
def replay(root):
    lines=(root/'writer.log').read_text().splitlines()
    require(lines[0].startswith('key '),'public key')
    key=Ed25519PublicKey.from_public_bytes(b64(lines[0].split()[1]))
    data=[]
    for line in lines[1:]:
        payload,sig=map(b64,line.split())
        key.verify(sig,payload)
        data.append(json.loads(payload))
    base=data[0][1]
    require(data[0]==['start',base,'hash',464,31,534,250000000,8000000] and
            len(data)==35 and data[-1][0]=='closed','signed bounds')
    changes=[]
    for i,(tag,g,grant,lo,hi,start,end,last,record) in enumerate(data[1:-1],1):
        require(tag=='map' and g==i and grant==int(g<=32) and
                0<lo<=hi<=start<=end<=last and len(record)==64 and
                (i==1 or changes[-1][4] < lo-base),'nonlinear map history')
        changes.append((lo-base,hi-base,start-base,end-base,last-base,g,grant,record))
    require(data[-1][1]>changes[-1][4]+base,'map close')
    rows=list(csv.DictReader((root/'operations.csv').open()))
    want={(s,m,i) for s in ['client','target'] for m in ['new','persistent'] for i in range(534)}
    want.update((s,'negative',534) for s in ['client','target'])
    counts=Counter()
    before={'client':0,'target':0}
    covered=set()
    crossed=set()
    overlaps=0
    lanes=set()
    bad=[]
    for r in sorted(rows,key=lambda a:int(a['check'])):
        key=r['src'],r['mode'],int(r['seq'])
        want.remove(key)
        a,b,c,g,s,v,h,x,y=[int(r[k]) for k in ('start','check','done','issued','receipt','valid','gate','before','after')]
        require(0<=a<=b<=c and x==before[key[0]] and y-x in (0,1),'trace/side effect')
        before[key[0]]=y
        require((r['reason']=='accepted')==(y-x==1),'acceptance vs execution')
        # Never assign an operation to one side of an uncertain map update.
        known=[z for z in changes if z[1]<=b]
        require(known and not any(z[0]<=c and z[1]>b for z in changes),'ambiguous update')
        _,_,_,_,_,current,grant,record=known[-1]
        if key[1]=='negative':
            require(not grant and h==33 and r['reason']=='no_current_grant' and x==y,'withdrawal')
            counts['withdrawal_refused']+=1
            continue
        if r['old']:
            require(r['old']=='stale_generation' and int(r['after_old'])==x and
                    key[1]=='persistent' and key[0] not in lanes,'old ticket')
            lanes.add(key[0])
        overlap=[z for z in changes[1:-1] if z[1]<=a<z[2]]
        for z in changes[1:-1]:
            if a<z[2] and c>z[1]:
                overlaps+=1
                crossed.add(z[5])
        if overlap:
            counts['issued_in_challenge_window']+=1
            covered.add(overlap[0][5])
        counts['attempted']+=1
        if x==y:
            if r['reason']=='stale_generation':
                require(1<=g<current==h and s==g and v==1 and r['record']==changes[g-1][7],'refusal reason')
            counts['refused_'+r['reason']]+=1
            continue
        counts['executed']+=1
        if not (v==grant==1 and s==h==g==current and r['record']==record and b-a<180000000):
            bad.append(key)
    require(not want and sum(before.values())==counts['executed'],'missing or duplicate')
    require(len(lanes)==2 and len(covered)>0 and counts['executed']>0,'unexercised')
    return dict(counts,transitions=31,overlapping_operations=overlaps,
                transitions_overlapped=len(crossed),transitions_challenged=len(covered),old_refused=len(lanes),
                inconsistent=len(bad),violations=bad)
if __name__=='__main__':
    root=Path(__file__).resolve().parent/'proof'
    for line in (root/'SHA256SUMS').read_text().splitlines():
        digest,name=line.split()
        require(hashlib.sha256((root/name).read_bytes()).hexdigest()==digest,'digest '+name)
    result=replay(root)
    require(json.loads((root/'result.json').read_text())==result,'report drift')
    print(json.dumps(result,sort_keys=True))
