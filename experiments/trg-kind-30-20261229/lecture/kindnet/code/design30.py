"""Plan bloqué reproductible. Chaque ligne représente un seul déploiement, deux répliques."""
import itertools, json, math, random, sys
from pathlib import Path
from collections import Counter

SEED=20261229
NAMES=('default','grace0','sigterm','trap0')
GRACE=dict(default=30,grace0=0,sigterm=30,trap0=0,http30=30,http0=0)
CAMPAIGN='trg30-20261229t1904z-76c0161'
CLUSTER='trg30-suite-76c0161'
NODES=(CLUSTER+'-worker',CLUSTER+'-worker2')

def design():
    rng=random.Random(SEED)
    result=[]
    def add(phase,serie,b,rank,p):
        result.append(dict(id=f'p14-{serie}-{b:02}-{p}',phase=phase,serie=serie,block=b,rank=rank,
                worker=1+(b-1)%2,profile=p,grace_s=GRACE[p],
                pid1='httpd' if p.startswith('http') else 'trap' if p in ('sigterm','trap0') else 'sleep',
                reference_cap_s=120,horizon_s=120,cap_after_reference_s=240))
    for group,profiles in [('pilote',NAMES),('temoin',('http30','http0'))]:
        for b,p in enumerate(rng.sample(profiles,len(profiles)),1):
            add('qualification',group,b,1,p)
    for name,pool,repeat in [('triplet',NAMES[:3],5),('factoriel',NAMES,1)]:
        halves=[[],[]]
        for perm in itertools.permutations(pool):
            order=list(map(pool.index,perm))
            parity=sum(i>j for n,i in enumerate(order) for j in order[n+1:])%2
            for i in range(repeat):halves[(parity+i)%2].append(perm)
        rng.shuffle(halves[0]);rng.shuffle(halves[1]);rng.shuffle(halves)
        for i,perm in enumerate(itertools.chain.from_iterable(zip(*halves)),1):
            for rank,p in enumerate(perm,1):add('main',name,i,rank,p)
    return result

def power(n,k,p):
    return sum(math.comb(n,i)*p**i*(1-p)**(n-i) for i in range(k,n+1))
def detectable(n,m):
    k=next(i for i in range(n//2+1,n+1) if 2*power(n,i,.5)<=.05/m)
    return dict(n=n,family=m,k=k,p_null=2*power(n,k,.5),
                power_at_080=power(n,k,.8)+1-power(n,n-k+1,.8),
                power_at_085=power(n,k,.85)+1-power(n,n-k+1,.85))
def validate(rows):
    if rows!=design() or len({x['id'] for x in rows})!=len(rows):raise ValueError('plan modifié')
    for s,n in [('triplet',3),('factoriel',4)]:
        counts=Counter((x['worker'],x['profile'],x['rank']) for x in rows if x['serie']==s)
        if len(counts)!=2*n*n or len(set(counts.values()))!=1:raise ValueError('déséquilibre')
    return rows

if __name__=='__main__':
    dest=Path(sys.argv[1])
    for name,obj in [('plan',validate(design())),('puissance',[detectable(30,8),detectable(30,4),detectable(24,12)])]:
        with (dest/(name+'.json')).open('x') as out:json.dump(obj,out,indent=2);out.write('\n')
