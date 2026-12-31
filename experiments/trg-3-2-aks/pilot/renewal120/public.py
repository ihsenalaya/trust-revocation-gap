"""Generate one anonymous per-worker CSV bundle after verifying both archive readings, prefix and replay receipt."""
import argparse, csv, io, json, os, sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import replay
from replay import need

def packed(obj):
    return json.dumps(obj,sort_keys=True,allow_nan=False,separators=(',',':')).encode('ascii')

def read_receipt(d):
    def pairs(xs):
        out=dict(xs)
        need(len(out)==len(xs),'duplicate receipt key')
        return out
    p=d/'replayed120.json'
    need(p.is_file() and not p.is_symlink() and p.stat().st_size<=32*1024*1024,'private local receipt missing')
    return json.loads(p.read_bytes().decode('utf-8-sig'),object_pairs_hook=pairs)

def checked(d,copies,prefix):
    original=read_receipt(d)
    need(original['verified_archive'] is True and original['archive_sha256']==copies[0]==copies[1],'unread archive')
    need(prefix[0]==prefix[1]==replay.prep.sha((d/'prefix.json').read_bytes()),'unread prefix')
    if d.name=='trg32-pilot-c-09-run':
        rec=replay.load().inspect(d,copies,prefix)
        worker='B'
    elif d.name=='trg32-pilot-c-10-run':
        import replay10
        rec=replay10.verify(d,copies,prefix)
        worker='A'
    else: raise ValueError('worker boundary')
    need(packed(original)==packed(rec)==packed(read_receipt(d)),'replay mismatch')
    return worker,rec

def encode(rows):
    out=io.StringIO()
    w=csv.DictWriter(out,fieldnames=list(rows[0]),lineterminator='\n')
    w.writeheader()
    for row in rows:
        need(row.keys()==rows[0].keys(),'missing field')
        need(all(v is None or type(v) in (str,int,bool) for v in row.values()),'no freeform structures')
        w.writerow(row)
    return out.getvalue().encode('ascii')

def table(worker,res,prefix):
    x=res['renewal120']
    agent=res['agent']; traffic=res['transport']; timing=res['timing']
    need(worker in ('A','B') and x['variant']=='renewal120-'+worker.lower()+'01' and
        res['selected_worker']==int(worker=='B') and res['verified_archive'] is True and
        res['verdict'] in ('INCONCLUSIVE','FAIL') and x['at_least_120s_by_stream'] is True and
        x['duration_s']==192 and len(x['streams'])==8,'not a complete 120 s control')
    flows=[]; intervals=[]
    for src,dst in [('client','target'),('target','client'),('client','witness'),('witness','client')]:
        for mode in ('new','persistent'):
            k='_'.join([src,dst,mode])
            rec=x['streams'][k]; f=traffic['flows'][k]
            need(f['total']['n']==rec['full']==4*192 and f['pre']['n']==rec['pre'] and
                 f['pre']['ok']+rec['failures']==rec['pre'] and f['total']['ok']+rec['full_failures']==rec['full']
                 and rec['observed_pre_span_ns']>120_000_000_000,'flow coverage')
            flows.append(dict(worker=worker,flow=k,operations=rec['full'],pre_ns=rec['observed_pre_span_ns'],
                pre_n=rec['pre'],pre_failed=rec['failures'],pre_outages=len(rec['episodes']),
                recovered=sum(not s['right_censored'] for s in rec['episodes']),
                transition_n=f['transition']['n'],transition_ok=f['transition']['ok'],
                post_T2_n=f['post']['n'],post_T2_ok=f['post']['ok'],post_T2_received=f['post']['received'],
                post_T2_sent=f['post']['sent'],post_T2_established=f['real_new_success_after_T2'],
                first_observed_loss_from_T0_ns=f.get('first_loss_seen_from_T0_ns'),
                last_reply_from_T0_ns=f['last_response_from_T0_ns'],
                returned_after_timeout=len(f['responses_after_timeout']),
                max_attempt_gap_ns=f['maximum_gap_ns']))
            for ep in rec['episodes']:
                intervals.append(dict(worker=worker,flow=k,first_seq=ep['first'],failed=ep['failed'],
                                recovered_seq=ep['recovery_seq'],first_start_ns=ep['first_start_ns'],
                                observed_recovery_ns=ep['observed_recovery_ns'],right_censored=ep['right_censored']))
    need(sum(f['operations'] for f in flows)==traffic['total_attempts'] and
         sum(f['pre_n'] for f in flows)==x['target']['pre']+x['witness']['pre'],'denominator')
    core=dict(worker=worker,control=x['variant'],source_sha256=res['archive_sha256'],prefix_sha256=prefix,
              receipt_canonical_sha256=replay.prep.sha(packed(res)),outcome=res['verdict'],
              first_generation=res['journal']['initial_generation'],revoked_generation=timing['revocation_generation'],
              duration_s=x['duration_s'],T0_from_origin_ns=timing['T0_since_origin_ns'],
              initial_grant_to_probe_lo_ns=x['first_trusted_cas_to_probe_origin_ns'][0],
              initial_grant_to_probe_hi_ns=x['first_trusted_cas_to_probe_origin_ns'][1],
              allow_sample_to_origin_ns=x['first_signed_allow_sample_to_origin_ns'],
              pre_trusted_commits=x['pre_T0_trusted_commits'],pre_agent_samples=x['pre_T0_samples'],
              pre_pending_distinct=len(x['pre_T0_pending_generations']),pre_unavailable=x['pre_T0_unavailable'],
              pre_expired_samples=x['pre_T0_expired_samples'],pre_lagged_allow_samples=len(x['pre_T0_allow_samples_after_newer_cas']),
              agent_signed=agent['signed_records'],pending_total=agent['pending_renewals']['observed'],
              unavailable_total=agent['renewal2']['unavailable'],retries_total=agent['renewal2']['retries_observed'],
              retries_granted_newer=agent['renewal2']['granted_newer'],gaps_gt_1500ms=agent['gaps_over_1500ms'],
              T1_lo_ns=timing['T1_from_T0_ns'][0],T1_hi_ns=timing['T1_from_T0_ns'][1],
              T2_lo_ns=timing['T2_from_T0_ns'][0],T2_hi_ns=timing['T2_from_T0_ns'][1],
              T3_from_T0_ns=traffic['T3_after_T2_from_T0_ns'],T4_from_T0_ns=traffic['T4_common_start_from_T0_ns'],
              T4_confirm_from_T0_ns=traffic['T4_common_confirmation_from_T0_ns'],
              clock_span_ns=res['clock']['offset_span_ns'],clock_guard_ns=traffic['timing_guard_ns'],
              allow_after_T2=agent['observed_allow_after_T2'],leaks=len(traffic['post_T2_leaks']))
    for k in ('target','witness'):
        core.update({k+'_'+key:v for key,v in x[k].items()})
    core['availability']='FAIL' if (x['target']['pre_failures'] or x['witness']['full_failures']) else 'NO_LOSS_OBSERVED'
    result={'overview.csv':encode([core]),'streams.csv':encode(flows)}
    if intervals:result['interruptions.csv']=encode(intervals)
    pending=[];diagnostics=[]
    for event in agent['pending_renewals']['episodes']:
        points=event['operations']
        span=event['close_duration_ns'] or (None,None)
        for group in ('target','witness'):
            sample=[v['issued_during_closure'] for k,v in points.items() if group in k] if points else None
            pending.append(dict(worker=worker,generation=event['generation'],actor=group,series=event['kind'],
               active_lo_ns=event['active_from_origin_ns'][0],active_hi_ns=event['active_from_origin_ns'][1],
               close_duration_lo_ns=span[0],close_duration_hi_ns=span[1],outcome=event['end'],
               in_window=event['start_in_probe_window'],samples=event['signed_pending_samples'],
               operations=sum(z['n'] for z in sample) if sample else None,
               ok=sum(z['ok'] for z in sample) if sample else None,
               replies=sum(z['responses'] for z in sample) if sample else None))
    for diag in agent['renewal2']['signed_diagnostics']:
        diagnostics.append(dict(worker=worker,seq=diag['seq'],generation=diag['generation'],stage=diag['stage'],
             retry_of=diag['retry_of'],pending=diag['pending'],allow=diag['allow'],updated=diag['updated'],
             sample_from_origin_ns=diag['sample_from_origin_ns'],elapsed_ns=diag['elapsed_ns'],
             delay_from_denial_sample_ns=diag.get('delay_from_denial_sample_ns')))
    if pending:result['pending.csv']=encode(pending)
    if diagnostics:result['diagnostics.csv']=encode(diagnostics)
    return result

def write(base,worker,entries):
    out=base/worker
    # Append only; a second read must match exactly.
    seal=''.join(replay.prep.sha(value)+'  '+key+'\n' for key,value in sorted(entries.items()))
    entries={**entries,'SHA256SUMS':seal.encode('ascii')}
    if not out.exists():
        out.mkdir(mode=0o700,parents=True,exist_ok=False)
        for k,b in entries.items():
            with (out/k).open('xb') as f:f.write(b)
    need(not out.is_symlink() and set(entries)=={p.name for p in out.iterdir()} and
         all(not (out/k).is_symlink() and (out/k).read_bytes()==v for k,v in entries.items()),'stale or different public output')

if __name__=='__main__':
    args=argparse.ArgumentParser(description=__doc__)
    args.add_argument('directory',type=Path)
    args.add_argument('--copies',nargs=2,required=True)
    args.add_argument('--prefix',nargs=2,required=True)
    args.add_argument('--out',type=Path,default=HERE/'published')
    a=args.parse_args()
    worker,r=checked(a.directory,a.copies,a.prefix)
    write(a.out,worker,table(worker,r,a.prefix[0]))
    print('Verified',worker)
