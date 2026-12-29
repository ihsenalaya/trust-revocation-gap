"""Projection privée. Les seuls temps exportés sont relatifs à la fenêtre du bras."""
from pathlib import Path
import base64,csv,hashlib,gzip,json,sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

old,base,cont,proof,dest=map(Path,sys.argv[1:])
def csvs(p):return list(csv.DictReader(p.open()))
def sha(b):return hashlib.sha256(b).hexdigest()
def dec(s):return base64.b64decode(s,validate=True)
def load(b):return [json.loads(l)for l in b.splitlines()]
def one(rows):
 [v]=rows
 return v
def check(t,why):
 if not t:raise ValueError(why)
manifest={base:{k.strip().removeprefix('./'):s for s,k in (l.split(None,1)for l in (base/'SHA256SUMS').read_text().splitlines())},
          cont:{r['proof']:r['sha256']for r in csvs(proof/'export/proofs.csv')}}
alltries=csvs(old/'evidence/Attempts.csv')
pairs=csvs(old/'evidence/pairs.csv')
rows=[]
for pair in pairs:
 root=base if pair['pair'].startswith('H')else cont
 trace=None
 for strategy in ('PeriodicUniform','Adaptive'):
  trial=pair['design']+'-'+strategy.lower()
  match=[a for a in alltries if a['stage']=='main'and a['trial']==trial]
  t=one(r for r in match if r['outcome']=='ok')
  name=t['attempt']
  def read(k):
   path='raw/'+name+'/'+k
   f=root/path
   data=f.read_bytes()
   check(f.resolve()==f and sha(data)==manifest[root][path],path)
   return data
  data=gzip.decompress(read('p5.jsonl.gz'))
  check(sha(data)==read('p5.jsonl.sha256').decode().split()[0],'sha')
  events=load(data)
  access=load(read('source/access.jsonl'))
  pub=read('source/public.raw')
  key=Ed25519PublicKey.from_public_bytes(pub)
  signed={}
  for r in load(read('source/evidence_log.jsonl')):
   b=dec(r['payload_b64'])
   key.verify(dec(r['signature_b64']),b)
   st=json.loads(b)
   check(sha(b)==r['payload_sha256'] and pub==dec(r['signing_key_b64']) and st==r['statement'],'signature')
   ix=(st['subject'],st['version'])
   check(ix not in signed and st['status']=={1:'trusted',2:'revoked'}[ix[1]],'state')
   signed[ix]=r
  check(len(signed)==24,'missing')
  for stream in (events,access):
   check(len({x['event_id']for x in stream})==len(stream),'id')
   check(all(x['seq']==i and x['host']==events[0]['host'] and x['start']['mono_ns']<=x['end']['mono_ns'] and x['returncode']==0 for i,x in enumerate(stream,1)),'seq')
  check(all(x['attempt_id']==name and x['pair_id']==pair['design'] and x['strategy']==strategy for x in events)and events[-1]['name']=='finished','arm')
  plan=one(x['result'] for x in events if x['name']=='plan')
  check(trace is None or trace==plan['events'],'trace')
  trace=plan['events']
  refs=plan['refs']
  check(len(set(refs.values()))==12==len(refs),'refs')
  for x in access:
   v=x['record']['statement']['version']
   check(x['attempt']==name and x['http_code']==200 and x['status']=='OK' and x['subject'] in refs.values() and x['route']=={'GET':'get','POST':'revoke'}[x['method']],'http')
   check(all(x['record'][k]==y for k,y in signed[x['subject'],v].items()),'origin')
  start,end=[e for e in events if e['name']=='metrics']
  check(start['result']['operator_identity']==end['result']['operator_identity'],'operator')
  incr=end['result']['calls']-start['result']['calls']
  t0=start['end']['mono_ns']
  def lo(x):return x['start']['mono_ns']-t0
  def hi(x):return x['end']['mono_ns']-t0
  scans=[x for x in events if x['name']=='assessments']
  first=max(i for i,x in enumerate(scans)if x['seq']<start['seq'])
  for slot,ref in sorted(refs.items()):
   post=one(r for r in access if r['subject']==ref and r['method']=='POST')
   reads=sorted([r for r in access if r['subject']==ref and r['method']=='GET'],key=lo)
   versions=[r['record']['statement']['version']for r in reads]
   check(versions==sorted(versions)and versions[0]==1 and versions[-1]==2 and post['record']['statement']['version']==2,'v2')
   rev=reads[versions.index(2)]
   series=[(r,one(x for x in r['result']if x[0]==slot)) for r in scans[first:]]
   check(len({x[1] for r,x in series})==1 and all(x[3]==x[4]==1 and not x[9]for r,x in series),'uid')
   j=next(i for i,(r,x)in enumerate(series)if x[5]=='REVOKED')
   check(j>0 and all(x[5]==('TRUSTED' if i<j else 'REVOKED') for i,(r,x)in enumerate(series)),'change')
   rows.append(dict(pair=pair['pair'],strategy=strategy,slot=slot,retry=int(bool(t['retry_of'])),
           post0=lo(post),post1=hi(post),first_read0=lo(rev),first_read1=hi(rev),last_trusted0=lo(series[j-1][0]),
           revoked1=hi(series[j][0]),post_line=post['seq'],read_line=rev['seq'],scan_line=series[j][0]['seq'],
           increments=incr,finish=lo(end),reads=' '.join(str(lo(r))+':'+str(hi(r))for r in reads)))
check(len(rows)==1440,'population')
with dest.open('x')as f:
 w=csv.DictWriter(f,fieldnames=rows[0],lineterminator='\n')
 w.writeheader();w.writerows(rows)
print('Verified',len(rows),'event chains, 2880 signed statements')
