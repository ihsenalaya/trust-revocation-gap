"""Comparaison des confirmations depuis la publication individuelle. Les répétitions ne complètent pas une première tentative."""
import sys,json,csv,hashlib,gzip,collections,itertools
from pathlib import Path
def check(ok):
    if not ok:raise ValueError('incohérence de fenêtre P3')
def csvrows(f):
    with f.open(newline='')as r:return list(csv.DictReader(r))
def write(path,a):
    with path.open('x',newline='')as f:
        w=csv.DictWriter(f,fieldnames=a[0]);w.writeheader();w.writerows(a)
def private(root,export):
    subject=[]
    pp={r['proof']:r['sha256'] for r in csvrows(export/'proofs.csv')}
    for e in csvrows(export/'new-attempts.csv'):
        if e['exp']!='p3' or e['stage'] not in ('main','supplementary') or e['status']!='ok':continue
        aid=e['attempt']
        def path(n):
            f=root/n
            check(hashlib.sha256(f.read_bytes()).hexdigest()==pp[n])
            return f
        info=json.load(open(path('logs/'+aid+'-result.jsonl')))
        raw=list(map(json.loads,gzip.open(path('raw/'+aid+'/p3.jsonl.gz'))))
        [m]=[x['seq']for x in raw if x['name']=='barrier']
        rows=[x for x in raw if x['seq']>m and x['name'] in ('assessments','deployments','pods')]
        check(all((r['status'],r['returncode'],r['code'])==('OK',0,200)for r in rows))
        polls=[(x,{p['slot']for p in x['result']})for x in rows if x['name']=='pods']
        for target in info['artifacts']:
            slot=target['slot']
            t0=target['t0_ns']
            st=next(x for x in rows if x['name']=='assessments' and x['result'][slot]['state']=='REVOKED' and x['result'][slot]['action']=='evict')
            sc=next(x for x in rows if x['name']=='deployments' and x['result'][slot]['desired']==0 and x['result'][slot]['marker']=='true')
            early=last=anchor=prev=None
            for r,seen in polls:
                stop=r['end']['mono_ns']
                if prev is not None:
                    check(stop>prev)
                    if stop-prev>750000000:anchor=last=None
                prev=stop
                if slot in seen:
                    anchor=last=None
                elif anchor is None:anchor=stop
                elif last is None and r['start']['mono_ns']-anchor>=10**9:
                    last=r
                    if early is None:early=r
            def time(x):
                return (max((x,st,sc),key=lambda q:q['end']['mono_ns'])['end']['utc_ns']-t0)/1e9
            check(last and early and abs(time(last)-target['verified_s'])<1e-8)
            subject.append(dict(stage=e['stage'],trial=e['trial'],attempt=aid,size=info['size'],workers=info['workers'],slot=slot,early_seq=early['seq'],final_seq=last['seq'],first_verified_s=time(early),verified_s=time(last)))
    return subject
def review(hist,subjects,dest):
    old=[i for i in csvrows(hist/'p3-subjects.csv')if i['primary_eligible']=='True']
    check(len(old)==2620)
    main=[i for i in subjects if i['stage']=='main']
    check(len(main)==3060 and len(subjects)==3320)
    allrows=old+main
    check(len({(r['trial'],r['slot'])for r in allrows})==5680)
    results=[]
    for size,k,h in itertools.product((10,20,40,80),(0,1,2,4,8),(5,10,30,60)):
        q=[r for r in allrows if int(r['size'])==size and (not k or int(r['workers'])==k)]
        total=size*(10 if k else 40)
        missing=total-len(q)
        early,last=[sum(float(r[key])<=h for r in q)for key in ('first_verified_s','verified_s')]
        check(0<=last<=early<=len(q)<=total)
        results.append(dict(size=size,workers=k or 'all',seconds=h,attempted=total,observed=len(q),unknown=missing,first=early,final=last,first_max=early+missing,final_max=last+missing))
    prev=[x for x in old if x['size']=='80']
    check([sum(float(x[k])<=10 for x in prev)for k in ('first_verified_s','verified_s')]==[941,363])
    dest.mkdir(exist_ok=False)
    write(dest/'reprise.csv',subjects);write(dest/'horizons.csv',results)
    print([x for x in results if x['size']==80 and x['workers']=='all'and x['seconds']==10])
if __name__=='__main__':
    mode,hist,src,dest=sys.argv[1:5]
    check(mode in ['extract','replay'])
    review(Path(hist),private(Path(src),Path(sys.argv[5]))if mode=='extract' else csvrows(Path(src)),Path(dest))
