"""Independent, read-only main trace checks. Output goes to a new file under a replay directory."""
import sys,json,hashlib,base64,gzip,csv,math,statistics
from pathlib import Path
from collections import defaultdict,Counter
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
C=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(C))
from src import lab,results
from src.lab import ok

def collect(rows):
    by=defaultdict(list)
    first=defaultdict(Counter)
    ids=set()
    calls=Counter()
    def event(k):
        ok(k and k not in ids,'missing or duplicate event id '+str(k))
        ids.add(k)
    details=[]
    for r in rows:
        t=r['plan']
        cell=results.cell(t)
        if r['first']:first[cell][r['status']]+=1
        attempt=r['attempt']
        folder=C/'raw'/attempt
        good=r['status'] in results.EXIT
        group=t['exp'] if good else 'invalid-'+t['exp']
        ok(folder.resolve()==folder and folder.is_relative_to(C/'raw'),'source escape')
        nr=0
        source=folder/'source'
        if (source/'evidence_log.jsonl').is_file():
            key=(source/'public.raw').read_bytes()
            checker=Ed25519PublicKey.from_public_bytes(key)
            for x in map(json.loads,(source/'evidence_log.jsonl').read_text().splitlines()):
                data=base64.b64decode(x['payload_b64'],validate=True)
                ok(hashlib.sha256(data).hexdigest()==x['payload_sha256'] and
                   key==base64.b64decode(x['signing_key_b64']) and json.loads(data)==x['statement'],'evidence '+attempt)
                checker.verify(base64.b64decode(x['signature_b64'],validate=True),data)
                nr+=1
        if good:ok(nr==2*t.get('size',12 if t['exp']=='p5' else 1),'unexpected signatures')
        streams=defaultdict(list)
        count=rcerr=back=unknown=negative=0
        files=list(folder.glob('*.jsonl.gz'))
        if not files and not good:
            files=[folder/f for f in ('raw.jsonl','p3.jsonl','p5.jsonl') if (folder/f).is_file()]
        if good:ok(len(files)==1,'missing gz')
        for f in files:
            seqs=set()
            with (gzip.open(f) if f.suffix=='.gz' else f.open('rb')) as lines:
                for x in map(json.loads,lines):
                    ok(x.get('attempt',x.get('attempt_id'))==attempt and x['campaign']==lab.C and x['namespace']==r['namespace'],'identity '+attempt)
                    event(x.get('event_id',x.get('event')))
                    ok(x['seq'] not in seqs,'sequence collision')
                    seqs.add(x['seq'])
                    count+=1
                    status=x.get('state',x.get('status'))
                    rc=x.get('rc',x.get('returncode'))
                    name=x.get('probe',x.get('name'))
                    if rc not in (0,None):
                        rcerr+=1
                        calls[group,name,str(rc),str(status)]+=1
                    unknown+=status=='UNKNOWN'
                    if 'start_ns' in x and 'end_ns' in x:
                        start,end=x['start_ns'],x['end_ns']
                        a,b=x.get('start_utc_ns'),x.get('end_utc_ns')
                    elif isinstance(x.get('start'),dict) and isinstance(x.get('end'),dict):
                        start,end=x['start']['mono_ns'],x['end']['mono_ns']
                        a,b=x['start']['utc_ns'],x['end']['utc_ns']
                    else:continue
                    back+=int(a is not None and b is not None and b<a)
                    negative+=end<start
                    if name in ['api','ata','cri','linux','pods','assessments','deployments','metrics','usage','nodes']:
                        streams[name,x['host']].append((start,end))
            if good:ok(not negative,'decreasing local monotonic clock')
        for (name,host),items in streams.items():
            items.sort()
            if len(items)<2:continue
            intervals=[(b[0]-a[0])/1e6 for a,b in zip(items,items[1:])]
            elapsed=[(b-a)/1e6 for a,b in items]
            by[group,name].append((len(items),statistics.median(intervals),max(intervals),statistics.median(elapsed),sum(i>750 for i in intervals)))
        details.append(dict(attempt=attempt,cell=cell,first=r['first'],status=r['status'],signatures=nr,events=count,rc_nonzero=rcerr,unknown=unknown,utc_reverse=back,mono_reverse=negative))
    return dict(first=first,events=len(ids),signatures=sum(t['signatures'] for t in details),
        rc=[list(k)+[v] for k,v in sorted(calls.items())],
        probes=[dict(group=g,probe=n,series=len(v),samples=sum(x[0] for x in v),median_of_intervals_ms=statistics.median(x[1] for x in v),max_interval_ms=max(x[2] for x in v),median_duration_ms=statistics.median(x[3] for x in v),gaps_above_750_ms=sum(x[4] for x in v)) for (g,n),v in sorted(by.items())],
        attempts=details)

def main(dest):
    from tools.replay_inputs import verify
    verify()
    ok(dest==dest.resolve() and dest.parent in (C,C/'tmp') and dest.name.startswith('derived') and dest.is_dir(),'output')
    plan=json.loads((C/'protocol.yaml').read_text())
    rows=[r for r in results.ledger(plan) if r['stage']=='main']
    data=collect(rows)
    with (dest/'audit.json').open('x') as out:json.dump(data,out,sort_keys=True,ensure_ascii=False,indent=1)
    results.table(dest,'audit',data['attempts'])
    results.table(dest,'cadence',data['probes'])
    print('independent audit',len(rows),data['events'],data['signatures'])
if __name__=='__main__':main(C/sys.argv[1])
