"""Réduction déterministe des exports 2.2 et 2.5 vérifiés."""
import sys,csv,json,pathlib as pl,hashlib,collections
from statistics import median
def read(p):
 with p.open(encoding='utf-8-sig',newline='')as f:return list(csv.DictReader(f))
def write(root,name,rows):
 with (root/name).open('x',newline='')as f:
  w=csv.DictWriter(f,fieldnames=rows[0],lineterminator='\n');w.writeheader();w.writerows(rows)
def req(v):
 if not v:raise ValueError('incohérence de preuve')
def export(h,l,out):
 out.mkdir(exist_ok=False)
 for root,pin in [(h,'00fa3e32a8c4cbfbc01a4bf9a3377ac0c189bd51e031ce1b41975b7be29c08bd'),(l,'6ed8630c9a40a1ca07262ecc1c6b18ab6648259856c8602fadd9444b94392831')]:
  data=(root/'SHA256SUMS').read_bytes()
  req(hashlib.sha256(data).hexdigest()==pin)
  for line in data.decode().splitlines():
   sha,name=line.split('  ',1);req(hashlib.sha256((root/name).read_bytes()).hexdigest()==sha)
 x=h/'historique';s=h/'synthese';e=h/'export'
 ar=read(e/'attempts.csv')
 attempts=[dict(stage=a['stage'],series=a['exp'],version=a['version'],trial=a['trial'],attempt=a['attempt'],retry_of=a['retry_of'],outcome=a['status'],reason=a['reason'],protocol=a['protocol'])for a in ar if a['exp']!='p2']
 for a in read(l/'bilan/attempts.csv'):
  attempts.append(dict(stage=a['stage'],series='p2',version=a['version'],trial='p2-plan-%02d'%int(a['trial']),attempt=a['id'],retry_of=a['retry_of'],outcome=a['status'],reason=a['reason'],protocol=a['protocol']))
 write(out,'Attempts.csv',attempts)
 write(out,'Coverage.csv',read(l/'bilan/coverage.csv'))
 write(out,'Supplementary.csv',read(e/'supplementary.csv'))
 waves=read(s/'p3/rq5-waves.csv')
 subjects=[a for a in read(x/'p3-subjects.csv')if a['status']=='ok']+[a for a in read(s/'p3-temps/reprise.csv')if a['stage']=='main']
 req(len(waves)==160 and len(subjects)==6000)
 cells={}
 for r in waves:
  k=tuple(int(r[c]) for c in ('block','size','workers'));req(k not in cells);cells[k]=r
  r['trial']='p3-%02d-%d-%d'%k
  a=[t for t in subjects if t['trial']==r['trial']]
  req(len(set(t['slot']for t in a))==len(a)==k[1])
  for n in (5,10,20,30,60):
   early,late=[sum(float(t[name])<=n for t in a)for name in ['first_verified_s','verified_s']]
   if n!=20:req(int(r['c'+str(n)])==late)
   r['c'+str(n)]=late;r['e'+str(n)]=early
 write(out,'waves.csv',waves)
 pairs=read(s/'p5/rq4-pairs.csv')
 pairs=[p for p in pairs if p['stratum']in ('historical','continuation')]
 old=read(x/'p5-audit.csv');new=read(e/'p5/p5-events.csv')
 slots=[]
 for p in pairs:
  a=[t for t in old if t['pair_id']==p['design']] if p['stratum']=='historical' else [t for t in new if t['stage']=='main'and t['pair']==p['pair']]
  req(len(a)==24)
  for t in a:
   if 'api_last_start_mono_ns'in t:
    lo=max(0,int(t['api_last_start_mono_ns'])-int(t['post_end_mono_ns']))/1e9
    hi=(int(t['api_first_end_mono_ns'])-int(t['post_start_mono_ns']))/1e9
    req([lo,hi]==json.loads(t['api_s']))
   else:
    req(t['censored']=='False')
    lo,hi=float(t['low_s']),float(t['high_s'])
   slots.append(dict(pair=p['pair'],strategy=t['strategy'],slot=t['slot'],criticality=t['criticality'],low_s=lo,high_s=hi,disjoint=t.get('disjoint','False')))
  for st in ('uniform','adaptive'):
   if p['stratum']=='historical':
    [w]=[r for r in read(x/'p5-windows.csv')if r['pair_id']==p['design'] and r['strategy'].lower().endswith(st)]
    req(int(w['counter_after'])-int(w['counter_before'])==int(p[st+'_increments']))
    for q in ['nominal','between']:req(w[q+'_started']==p[st+'_'+q+'_gets'])
   else:
    z=[r for r in read(e/'p5/p5-windows.csv')if r['stage']=='main'and r['pair']==p['pair'] and r['strategy'].lower().endswith(st)]
    req(len(z)==2 and all(r['counter_delta']==p[st+'_increments'] and r['gets']==p[st+'_'+r['window']+'_gets']for r in z))
 write(out,'pairs.csv',pairs);write(out,'slots.csv',slots)
 write(out,'freshness.csv',[p for p in read(s/'p5/rq4-classes.csv')if p['stratum']=='cumulative'])
if __name__=='__main__':export(*map(pl.Path,sys.argv[1:]))

