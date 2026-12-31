"""Private C11/C13 revalidation and C14/C15 export. No Kubernetes or credential calls."""
from pathlib import Path
import argparse, base64, json, sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common as g
from common import EPS, STEP, NS, FLOWS, PAIRS, PILOT, HERE, c, detail, need, sha, emit

sys.path.insert(0, str(PILOT/'idle32/audit'))
import replay_idle as idle
import replay13 as retry
from bound import live
proj = g.legacy.load('project', [])
OBS = ('received_after_client_failure', 'echo_after_client_failure', 'reply_after_client_failure',
       'reply_definitely_after_180ms', 'reply_boundary_180ms', 'request_write_in_denial',
       'received_under_denial', 'received_after_reopening', 'sent_echo_after_reopening', 'reply_after_reopening',
       'uncertain_receipt_boundary', 'response_failed_before_arrival', 'sent_during_final_denial_and_received')


def verified(d, n, copies, prefix, receipt):
    need(d.name == f'trg32-pilot-c-{n}-run' and not d.is_symlink() and
         receipt in ('replayed-live.json', 'replayed-idle.json'), 'run directory or receipt')
    need(len(copies) == len(prefix) == 2 and
         copies[0] == copies[1] == sha((d/'reassembled/capture.tgz').read_bytes()) and
         prefix[0] == prefix[1] == sha((d/'prefix.json').read_bytes()), 'dual read')
    reader = {11: live, 13: retry, 14: idle, 15: idle}[n]
    result = reader.verify(d, copies, prefix)
    saved = d / receipt
    need(saved.is_file() and not saved.is_symlink() and saved.stat().st_size <= 32*1024**2, 'receipt')
    rec = json.loads(saved.read_text('utf-8-sig'), object_pairs_hook=c.unique)
    def packed(obj):
        return json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('ascii')
    need(packed(result) == packed(rec) and result['verified_archive'] is True and
         result['attempt'] == 'C' + str(n) and result['selected_worker'] == int(c.NODE[n] == 'B') and
         result['archive_sha256'] == copies[0] and result['transport']['timing_guard_ns'] == EPS and
         result['transport']['total_attempts'] == 8*216*4, 'replay or schedule mismatch')
    return result, sha(packed(result))


def window(rows, high, stop):
    # The *scheduled* slots belong to [restore high, high+120s). Split boundaries
    # instead of shifting the window when execution misses a slot or the guard.
    if high is None or high + 120*NS + EPS >= stop:
        return None
    lo = (high + STEP-1)//STEP
    scheduled = rows[lo:lo+480]
    need([z['seq'] for z in scheduled] == list(range(lo,lo+480)), 'short observation')
    certain = [z for z in scheduled if z['start'] > high + EPS and z['end'] < high + 120*NS - EPS]
    stats = proj.stats(certain)
    need(certain and certain[-1]['seq']-certain[0]['seq']+1 == len(certain), 'interior gap')
    return dict(first_slot=lo, planned=480, edge=480-len(certain),
                edge_failed=sum(not z['ok'] for z in scheduled)-stats['failed'],
                closed=sum(z['state']=='closed_closed' for z in certain), **stats)


def inspect(d, n, r):
    cap = d/'reassembled/capture'
    timeline = r['live120']
    transition = timeline['signed_transitions']
    agent = [json.loads(base64.b64decode(e['payload'], validate=True)) for e in proj.logs(cap,'agent')]
    epochs = []
    for label in ('initial','restored','final'):
        frame = transition[label]
        if not frame:
            epochs = []
            break
        event, = [e for e in agent if e['seq'] == frame['seq']]
        need(event['generation'] == frame['generation'] and event['updated'] and event['applied'] and
             not event['expired'] and not event['pending'] and event['allow'] == (label=='restored'),
             'signed activation')
        epochs.append(event)
    origin = json.loads((cap/'plan.json').read_bytes())['start_ns']
    stop = timeline['intervals_ns_from_plan']['final']
    opened = transition['restored']
    high = opened['activation_from_origin_ns'][1] if opened else None
    streams = proj.traffic(cap, 216, origin)
    logs = {k:list(proj.logs(cap,k)) for k in ('client','target','witness')}
    metrics = []
    for key in FLOWS:
        src, dst, mode = key.split('_')
        tr = r['transport']['flows'][key]
        extra = idle.late(logs, src, dst, mode, epochs)
        if n >= 14:
            need(extra == r['idle01']['received_and_echoes'][key], 'delivery mismatch')
        w = window(streams[key], high, stop)
        if w is None:
            w = {k:None for k in ('first_slot','planned','edge','edge_failed','closed','n','failed',
                                   'outages','right_censored','late','received','sent')}
        stable = tr.get('T4_after_T2_window_from_T0_ns') or (None,None)
        ok_replies = {z['seq'] for z in streams[key] if z['ok']}
        sent, replies = {}, {}
        for e in logs[src]:
            if e['kind'] not in ('sent','reply'): continue
            data = e['data']
            msg = data['message']
            if (msg['src'],msg['dst'],msg['mode']) != (src,dst,mode): continue
            bucket = sent if e['kind'] == 'sent' else replies
            need(msg['seq'] not in bucket, 'duplicate')
            bucket[msg['seq']] = data['when']['utc']-origin-stop
        need(ok_replies <= set(sent) and ok_replies <= set(replies) and
             max(replies.values(),default=None) == tr['last_response_from_T0_ns'] and
             sum(sent[t]>EPS for t in ok_replies) == tr['success_sent_after_T0'], 'reply linkage')
        last = max(ok_replies, key=sent.get, default=None)
        metrics.append(dict(run='C'+str(n),flow=key,**w,
            connections=tr['connections'], connect_calls=tr['attempts_to_connect'],
            T3_ns=tr.get('T3_after_T2_from_T0_ns'), T4_begin_ns=stable[0], T4_confirm_ns=stable[1],
            explicit_refusal_ns=tr.get('explicit_refusal_from_T0_ns'),
            matched_final=tr['post']['matched_block_pattern'], post_T0_success=tr['success_sent_after_T0'],
            last_success_send_ns=sent.get(last),last_success_reply_ns=replies.get(last),
            last_reply_ns=tr['last_response_from_T0_ns'],inflight_after_T2=tr.get('after_T2_inflight_replies'),
            issue_boundary_T0=tr['uncertain_attempt_T0'],issue_boundary_T2=tr['uncertain_attempt_T2'],
            late_responses=tr['response_outside_180ms'],late_after_timeout=len(tr['responses_after_timeout']),
            **{name: extra[name] for name in OBS}))
    return emit(metrics)


def pairing(work, before, after):
    """Test the actual pairing in private, without exporting any identity."""
    need((before,after) in PAIRS.values(), 'node mapping')
    def fields(n, name):
        body = (work/f'trg32-pilot-c-{n}-run'/'reassembled/capture'/f'{name}.json').read_bytes()
        return json.loads(body, object_pairs_hook=c.unique)
    a,b = [fields(n,'inventory') for n in (before,after)]
    need(all(a[k] == b[k] for k in ('nodes','node_uids','boots','cluster_uid','namespace_uid',
                                    'controls_uid','system_uid')), 'different host, boot or namespace')
    names = ('workload_uid','assessment_uid','journal_uid')
    need(len({x[k] for x in (a,b) for k in names}) == 6, 'reused binding')
    x,y = [fields(n,'settings') for n in (before,after)]
    need(all(x[k] == y[k] for k in ('backend','action','placement','webhook_ca')) and
         len({z[k] for z in (x,y) for k in ('agent_public','decision_public','signer_public')}) == 6 and
         all(x['images'][k] == y['images'][k] for k in ('gate','source')) and
         x['images']['probe'] != y['images']['probe'], 'pair scope')
    need(len({fields(n,k)['metadata']['uid'] for n in (before,after)
              for k in ('target','client','witness','observer')}) == 8, 'reused probe')


def project(work, n, copies=None, prefix=None, receipt='replayed-idle.json'):
    d = work/f'trg32-pilot-c-{n}-run'
    if n in g.PINS:
        expected = g.reference(n)
        row, = g.tab(expected[0]['summary.csv'])
        # Pinned double-reading receipts of the earlier publication plus current local re-hash.
        copies = [row['source_sha256'],sha((d/'reassembled/capture.tgz').read_bytes())]
        prefix = [row['prefix_sha256'],sha((d/'prefix.json').read_bytes())]
        receipt = 'replayed-live.json'
    result = verified(d,n,copies,prefix,receipt)
    proj.private = lambda *args: result
    entries, more = proj.project(d,n,copies,prefix,receipt)
    detail.validate(c.validate(n,entries),more)
    if n in g.PINS:
        need((entries,more) == expected, 'older aggregates mismatch')
    extra = inspect(d,n,result[0])
    need(sha((d/'reassembled/capture.tgz').read_bytes()) == copies[0], 'archive drift')
    return entries,more,extra


def main():
    import review
    cli = argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    cli.add_argument('node',choices=tuple(PAIRS))
    cli.add_argument('--work',type=Path,required=True)
    cli.add_argument('--reference-only',action='store_true')
    cli.add_argument('--copies',nargs=2)
    cli.add_argument('--prefix',nargs=2)
    cli.add_argument('--receipt',choices=('replayed-idle.json','replayed-live.json'),default='replayed-idle.json')
    args = cli.parse_args()
    before,after = PAIRS[args.node]
    need((args.reference_only and not args.copies and not args.prefix) or
         (not args.reference_only and args.copies and args.prefix), 'two new receipts required')
    left = project(args.work,before)
    review.check(before,*left)
    if args.reference_only:
        print(f'C{before}', 'replayed', sha(left[2]))
        return
    main,more,extra = project(args.work,after,args.copies,args.prefix,args.receipt)
    pairing(args.work,before,after)
    entries = dict(main,**more,**{f'C{before}-timing.csv':left[2],f'C{after}-timing.csv':extra})
    result = review.compare(args.node, entries)
    c.seal(HERE/('inputs-'+args.node),entries)
    c.seal(HERE/args.node,result)
    print(args.node,sha(c.manifest(result)))


if __name__ == '__main__':
    main()
