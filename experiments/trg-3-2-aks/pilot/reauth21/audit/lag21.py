"""C21 strict application counterexample. Retain all failures in the original counts."""
import argparse, base64, csv, io, json, statistics, sys, tarfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import API, compare
from review21 import need

def project(folder):
    API.read(21,folder)  # Hash, identity, signature of every agent record, chain and coverage.
    t=API.summary(21)
    with tarfile.open(folder/'reassembled/capture.tgz',mode='r:gz') as arc:
        def lines(name):
            item,=[x for x in arc if x.name.removeprefix('./')==name+'.jsonl']
            need(item.isreg() and not item.issparse() and item.size<=128*1024**2,'file')
            return [json.loads(x) for x in arc.extractfile(item) if x.startswith(b'{')]
        records=[json.loads(base64.b64decode(x['payload'],validate=True)) for x in lines('agent')]
        commits=lines('controller')
        g=t['transitions']['restored']['generation']
        d,=[x for x in commits if x['event']=='trg31_decision' and x['generation']==g]
        obs=[x['data'] for x in lines('observer') if x['kind']=='sample' and x['data']['resource']=='decision']
        # The observer is separate. Its UTC bounds are not agent GET timestamps.
        o=next(z for z in obs if z['object']['decision']['generation']==str(g)
               and z['object']['decision']['operational']=='applied')
        need(o['object']['decision']['state']=='TRUSTED','observable state')
        print('independent first applied, UTC relative to decision ns',
              o['start']['utc']-d['utc_ns'],o['end']['utc']-d['utc_ns'])
    origin=records[t['transitions']['restored']['seq']-1]['active_hi_ns']
    read=lambda x:x-origin
    a,b=records[154:156]
    need(a['seq']==155 and a['pending'] and not a['allow'] and b['allow'] and
         all(a[k]==b[k] for k in ('generation','proof_sha256','record_sha256','expires_at_ns',
                                  'deadline_boot_ns','runtime_sha256','app_cgroup_id')), 'same pending lease')
    out=[]
    for x in records:
        if not x['generation']: continue
        row=dict(seq=x['seq'],generation=x['generation'],reason=x['reason'],
                 allow=int(x['allow']),pending=int(x['pending']),updated=int(x['updated']),
                 lo_ns=read(x['active_lo_ns']),hi_ns=read(x['active_hi_ns']),
                 request_ns=read(x['requested_mono_ns']) if x['updated'] else None,
                 received_ns=read(x['received_mono_ns']) if x['updated'] else None)
        out.append(row)
    buf=io.StringIO()
    w=csv.DictWriter(buf,list(out[0]),lineterminator='\n')
    w.writeheader()
    w.writerows(out)
    return buf.getvalue().encode('ascii')

def replay(data):
    _,r,items,_=compare.trial(21)
    rows=[{k:v if k in ('src','dst','mode','decision','outcome','old_decision') else int(v) if v else None
           for k,v in x.items()} for x in items]
    frames={}
    for x in csv.DictReader(io.StringIO(data.decode('ascii'))):
        n=int(x['seq'])
        need(not frames or n==max(frames)+1,'sequence')
        frames[n]={k:v if k=='reason' or not v else int(v) for k,v in x.items()}
    t=API.summary(21)
    need(r['archive']==t['archive'] and t['transitions']['restored']['seq']==156 and
         t['agent_records']==max(frames) and frames[156]['hi_ns']==0,'scope')
    lo,hi=t['transitions']['restored']['T2_ns']
    origin=hi+frames[156]['lo_ns']-lo
    need(0<=origin<=5_000_000 and frames[155]['pending']==1 and frames[155]['generation']==38 and
         frames[156]['generation']==38 and frames[156]['allow']==1,'handoff')
    for n in (155,156):
        x=frames[n]
        print(n,x['reason'],'ns since decision',
              [(x[k]+hi-origin,x[k]+hi) for k in ('request_ns','received_ns','lo_ns','hi_ns')])
    bad=[x for x in rows if x['received'] and (x['accepted']!=x['executed'] or
         x['executed'] and not x['current_eligible'])]
    need(len(bad)==r['inconsistent_or_unauthorized'],'counter')
    delays=[]
    turns=set()
    early=late=0
    for z in bad:
        a=frames[z['gate_receipt']]
        b=frames[z['gate_receipt']+1]
        need(z['issue_receipt']==a['seq'] and z['issued_authorized']==1 and z['boundary']==0 and
             z['accepted']==z['executed']==1 and z['age_ns']<180_000_000 and
             z['issue_generation']==a['generation']==b['generation']-1==z['current_generation']-1 and
             a['reason']==b['reason']=='trusted' and a['allow']==b['allow']==b['updated']==1,
             'not consecutive valid grants')
        start=z['start_from_restore_ns']
        check=start+z['age_ns']
        need(b['hi_ns']<check<frames[b['seq']+1]['hi_ns'],'check order')
        turns.add(b['seq'])
        delays.append(check-b['hi_ns'])
        early+=start<b['lo_ns']
        late+=start>b['hi_ns']
    print('stale executions / executed',len(bad),r['all']['executed'],'turns',len(turns),
          'starts before/after update',early,late)
    print('check after map high, ns min/median/max',min(delays),statistics.median(delays),max(delays))
    limits={x['flow']:(int(x['first_seq']),int(x['last_seq'])) for x in
            csv.DictReader(io.StringIO((HERE/'C21/continuity.csv').read_text())) if x['trial']=='C21'}
    def inside(x):
        first,last=limits['_'.join(x[k] for k in ('src','dst','mode'))]
        return first<=x['seq']<=last
    for name,pred in (('restored',inside),('120s',lambda x:x['in120'])):
        selected=[x for x in rows if pred(x)]
        print(name,'attempts / transport / executed / mismatches',len(selected),
              sum(x['outcome']=='ok' for x in selected),sum(x['executed'] or 0 for x in selected),
              sum(pred(x) for x in bad))
    for n in (89,90,91,92):
        v=[x for x in rows if x['seq']==n]
        need(len(v)==4,'four target flows')
        print(n,'transport / executed / reasons',sum(x['outcome']=='ok' for x in v),
              sum(x['executed'] or 0 for x in v),sorted(x['decision'] or 'not_received' for x in v))

if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('--run',type=Path)
    cli.add_argument('--write',action='store_true')
    a=cli.parse_args()
    file=HERE/'lag21.csv'
    need(not file.is_symlink() and (a.run or not a.write),'scope')
    data=project(a.run) if a.run else file.read_bytes().replace(b'\r\n',b'\n')
    replay(data)
    if a.write and not file.exists():
        with file.open('xb') as f:f.write(data)
    if file.exists(): need(file.read_bytes().replace(b'\r\n',b'\n')==data,'drift')
