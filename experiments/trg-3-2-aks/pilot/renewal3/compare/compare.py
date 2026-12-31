"""Recheck aggregate-only C09–C12 projections. Descriptive paired contrasts, no per-request CI."""
import argparse
import csv
import hashlib
import io
import re
from pathlib import Path

HERE=Path(__file__).resolve().parent
NS=10**9
EPS=5_000_000
STEP=250_000_000
NODE={9:'B',10:'A',11:'A',12:'B'}
FLOWS=tuple(f'{p}_{m}' for p in ['client_target','target_client','client_witness','witness_client']
            for m in ['new','persistent'])
PINS={9:'e4394110add33e895f085367d2409afede639b5eabe1887d7e09476d134a0ced',
      10:'fbe53ba68291e25ef37a45839cc01d8f604b8580550b372aafac26a4612f5eac'}
STAGES=['full','before','denial','decision','commit','active','matched','post_T2']


def need(ok,why):
    if not ok:raise ValueError(why)


def selection(stop):
    # All planned ticks in [T0 - 121 s, T0 - 1 s), independently of outcomes.
    return (stop-121*NS+STEP-1)//STEP


def unique(items):
    result=dict(items)
    need(len(result)==len(items),'duplicate field')
    return result


def digest(b):
    return hashlib.sha256(b).hexdigest()


def manifest(entries):
    return ''.join(f'{digest(blob)}  {key}\n' for key,blob in sorted(entries.items())).encode('ascii')


def seal(dest,entries):
    expected={**entries,'SHA256SUMS':manifest(entries)}
    if not dest.exists():
        dest.mkdir(exist_ok=False)
        for k,b in expected.items():
            with (dest/k).open('xb') as f:f.write(b)
    need(not dest.is_symlink() and {p.name for p in dest.iterdir()}==set(expected) and
         all(not (dest/k).is_symlink() and (dest/k).read_bytes()==v for k,v in expected.items()),'stale output')


def encode(rows):
    out=io.StringIO()
    w=csv.DictWriter(out,fieldnames=list(rows[0]),lineterminator='\n')
    w.writeheader()
    for r in rows:
        need(set(r)==set(rows[0]),'columns')
        w.writerow(r)
    return out.getvalue().encode('ascii')


def tab(b):
    rows=csv.reader(io.StringIO(b.decode('ascii')))
    fields=next(rows)
    need(len(fields)==len(set(fields)),'duplicate column')
    def typed(k,v):
        if not v:return None
        if k.endswith('sha256'):return v
        return int(v) if re.fullmatch(r'-?[0-9]+',v) else v
    return [{k:typed(k,v) for k,v in zip(fields,vals,strict=True)} for vals in rows]


def prior(n):
    k=HERE.parents[1]/'renewal120/published'/NODE[n]
    m=(k/'SHA256SUMS').read_bytes()
    need(digest(m)==PINS[n],'previous manifest')
    for line in m.decode('ascii').splitlines():
        p,file=line.split()
        need(p==digest((k/file).read_bytes()),'previous projection')
    meta,=tab((k/'overview.csv').read_bytes())
    return meta,tab((k/'streams.csv').read_bytes())


def validate(n,entries):
    old=n<11
    s,=tab(entries['summary.csv'])
    rows=tab(entries['flows.csv'])
    bins=tab(entries.get('blocks.csv',b'run,flow,second,failed\n'))
    steps=tab(entries.get('milestones.csv',b'run,phase\n'))
    tag=f'C{n:02d}'
    need(all(x['run']==tag for x in [s,*rows,*bins,*steps]) and s['node']==NODE[n] and
        s['variant']==('R2' if old else 'R3') and s['duration_s']==(192 if old else 216),'worker')
    need(all(re.fullmatch('[a-f0-9]{64}',s[k]) for k in ('source_sha256','prefix_sha256','receipt_sha256')),'hash')
    need(s['verdict'] in ('PASS','FAIL','INCONCLUSIVE','CONFIRMED') and s['continuity'] in
        ('PASS','FAIL','INCONCLUSIVE','NO_LOSS_OBSERVED') and s['guard_ns']==EPS and
        s['clock_span_ns']<=EPS and s['matched'] in (0,1) and s['confidence_120s'] in (0,1) and
        s['matched_first_slot']==selection(s['decision_ns']),'conditions')
    need(all(abs(v)<10**15 for z in [s,*steps] for k,v in z.items() if k.endswith('_ns') and v is not None),'absolute timestamp')
    need(0<s['T1_lo_ns']<=s['T1_hi_ns']<=s['T2_hi_ns'] and s['T1_lo_ns']<=s['T2_lo_ns']<=s['T2_hi_ns'],'activation')
    allowed={'summary.csv','flows.csv'}
    phases={'full','decision','post_T2'}
    if not old:
        allowed.update(['milestones.csv','recovery.csv','diagnostic.csv'])
        reads=tab(entries['diagnostic.csv'])
        need(all(y['run']==tag and y['phase'] in ('full','decision') and
             0<=y['retry_allowed']<=y['followed_by_retry']<=y['failures']<=y['samples'] for y in reads),'reads')
        for h in ('full','decision'):
            total,=[y for y in reads if y['phase']==h and y['stage']=='all']
            stages=[y for y in reads if y['phase']==h and y['stage']!='all']
            need(total['samples']==s['full_agent_samples' if h=='full' else 'samples'] and
                 len(set(y['stage'] for y in stages))==len(stages) and
                 all(sum(y[k] for y in stages)==total[k] for k in ('failures','followed_by_retry','retry_allowed'))
                 and (h=='full' or total['failures']==s['unavailable']),'reason totals')
        recovery=tab(entries['recovery.csv'])
        need(len(recovery)==8 and {y['flow'] for y in recovery}==set(FLOWS) and
             all(y['run']==tag for y in recovery) and
             all(y['span_ns'] and y['span_ns']>120*NS+EPS for y in recovery)==bool(s['confidence_120s']),'horizon')
        need([x['phase'] for x in steps]==['initial','restored','final'],'timeline')
        a,g,z=steps
        need(0<a['decision_ns']<g['decision_ns']==s['start_window_ns']<s['decision_ns']==z['decision_ns']
             and g['activation_hi_ns']==s['activation_ns'],'boundaries')
        for x in steps:
            need(x['issued_ns']<=x['decision_ns']+EPS and x['cas_lo_ns']<=x['cas_hi_ns'] and
                 (all(x[k] is None for k in ('activation_lo_ns','activation_hi_ns','T2_lo_ns','T2_hi_ns')) or
                  x['activation_lo_ns']<=x['activation_hi_ns'] and x['T2_lo_ns']<=x['T2_hi_ns']),'step order')
        phases.update(['before','commit'])
        if a['activation_hi_ns'] is not None and a['activation_hi_ns']+EPS<g['decision_ns']:phases.add('denial')
        if g['activation_hi_ns'] is not None and g['activation_hi_ns']+EPS<z['decision_ns']:phases.add('active')
    if s['matched']:
        phases.add('matched')
        allowed.add('blocks.csv')
        need(old or 'active' in phases,'activity missing')
    need(set(entries)==allowed and len(rows)==len(phases)*8,'missing phase')
    lookup={(r['flow'],r['phase']):r for r in rows}
    need(set(lookup)=={(k,u) for k in FLOWS for u in phases},'missing flow')
    for x in rows:
        need(0<=x['failed']<=x['n']<=4*s['duration_s'] and 0<=x['received']<=x['n'] and
             0<=x['sent']<=x['n'],'counts')
        if x['phase']=='full':need(x['n']==4*s['duration_s'],'incomplete')
        if x['phase']!='post_T2':
            need(0<=x['late']<=x['failed'] and x['right_censored'] in (0,1) and
                 x['right_censored']<=x['outages']<=x['failed'],'failures')
    need(len(bins)==960*s['matched'],'bins')
    for flow in FLOWS:
        if s['matched']:
            selected=[v for v in bins if v['flow']==flow]
            y=lookup[flow,'matched']
            need([b['second'] for b in selected]==list(range(120)) and y['n']==480 and
             all(0<=v['failed']<=4 for v in selected) and sum(v['failed'] for v in selected)==y['failed'],'fixed slots')
    if old:
        p,flows=prior(n)
        for cat,k in [('source_sha256','source_sha256'),('prefix_sha256','prefix_sha256'),
                      ('receipt_sha256','receipt_canonical_sha256'),('continuity','availability'),
                      ('samples','pre_agent_samples'),('pending','pre_pending_distinct'),
                      ('unavailable','pre_unavailable'),('expired','pre_expired_samples'),
                      ('lagged','pre_lagged_allow_samples'),('trusted_commits','pre_trusted_commits'),
                      ('prior_generation','first_generation'),('final_generation','revoked_generation'),
                      ('T2_lo_ns','T2_lo_ns'),('T2_hi_ns','T2_hi_ns')]:
            need(s[cat]==p[k],'parent discrepancy '+k)
        for h in flows:
            obs=lookup[h['flow'],'decision']
            need((obs['n'],obs['failed'],obs['outages'])==(h['pre_n'],h['pre_failed'],h['pre_outages']),'loss accounting')
    elif 'denial' in phases:
        for flow in recovery:
            need(0<=flow['deferred_acked']<=flow['deferred'] and flow['received_in_denial']>=0 and
                 flow['received_in_denial']+flow['deferred']<=lookup[flow['flow'],'denial']['received'],
                 'deferred deliveries')
    return s,lookup,bins


def get(n):
    root=HERE/f'C{n:02d}'
    need(root.is_dir() and not root.is_symlink() and
         all(p.is_file() and not p.is_symlink() for p in root.iterdir()),'scope')
    entries={p.name:p.read_bytes() for p in root.iterdir() if p.name!='SHA256SUMS'}
    need(manifest(entries)==(root/'SHA256SUMS').read_bytes(),'projection altered')
    return validate(n,entries)


def aggregate(s,rows,bins):
    out=[]
    for phase in STAGES:
        for actor in ('target','witness'):
            q=[v for (k,h),v in rows.items() if actor in k and h==phase]
            if not q:continue
            def total(key):
                return sum(z[key] for z in q) if all(z[key] is not None for z in q) else None
            out.append(dict(run=s['run'],node=s['node'],phase=phase,actor=actor,n=total('n'),
                failed=total('failed'),ok=total('n')-total('failed'),sent=total('sent'),
                received=total('received'),late=total('late'),outages=total('outages'),
                right_censored=total('right_censored'),
                blocks_with_failure=len({b['second'] for b in bins if actor in b['flow'] and b['failed']})
                                       if phase=='matched' else None))
    return out


def contrast(left,right):
    a,b=left[0],right[0]
    need(a['node']==b['node'] and a['variant']=='R2' and b['variant']=='R3' and
        a['source_sha256']!=b['source_sha256'] and a['final_generation']==b['prior_generation'],'pair lineage')
    def counts(k,actor):
        if not k[0]['matched']:return None,None
        q=[v for (f,p),v in k[1].items() if actor in f and p=='matched']
        return sum(v['failed'] for v in q),sum(v['n'] for v in q)
    old,n=counts(left,'target')
    new,m=counts(right,'target')
    return dict(node=a['node'],reference=a['run'],successor=b['run'],reference_failed=old,
        reference_n=n,successor_failed=new,successor_n=m,
        delta_failed_pp=round(100*(new/m-old/n),6) if m and n else None,
        T2_delta_lo_ns=b['T2_lo_ns']-a['T2_hi_ns'],T2_delta_hi_ns=b['T2_hi_ns']-a['T2_lo_ns'],
        T4_delta_ns=b['T4_ns']-a['T4_ns'] if a['T4_ns'] is not None and b['T4_ns'] is not None else None)


def regenerate(ns):
    studies={n:get(n) for n in ns}
    need(len(set(k[0]['source_sha256'] for k in studies.values()))==len(studies),'same capture')
    counts=[row for study in studies.values() for row in aggregate(*study)]
    diffs=[contrast(studies[21-n],studies[n]) for n in ns if n>10]
    return {'totals.csv':encode(counts), 'indicators.csv':encode([k[0] for k in studies.values()]),
            **({'differences.csv':encode(diffs)} if diffs else {})}


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--through',type=int,choices=[10,11,12],default=12)
    cli.add_argument('--write',type=Path)
    opt=cli.parse_args()
    results=regenerate(range(9,opt.through+1))
    if opt.write:seal(opt.write,results)
    if 'differences.csv' in results:print(results['differences.csv'].decode().strip())
    print('OK',digest(manifest(results)))
