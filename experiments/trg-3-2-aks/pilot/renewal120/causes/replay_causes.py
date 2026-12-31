"""Relecture fermée du contrôle C09. Aucun accès aux services distants."""
import argparse
import base64
import csv
import hashlib
import io
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
PARENT = HERE.parent / 'published' / 'B'
PIN = 'e4394110add33e895f085367d2409afede639b5eabe1887d7e09476d134a0ced'
BUNDLE = '32d9721d62022dbb0e871d23105e0d2c23462c07ef4878ccc5edbe4435adb4be'
NAMES = ['fronts.csv', 'timeouts.csv', 'gets.csv', 'summary.json']


def need(ok, what):
    if not ok:
        raise ValueError(what)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def readtab(b):
    return list(csv.DictReader(io.StringIO(b.decode('ascii'))))


def baseline():
    manifest = (PARENT / 'SHA256SUMS').read_bytes()
    need(digest(manifest) == PIN, 'parent manifest')
    for line in manifest.decode('ascii').splitlines():
        h, name = line.split()
        need(digest((PARENT / name).read_bytes()) == h, 'parent file')
    meta, = readtab((PARENT / 'overview.csv').read_bytes())
    gaps = readtab((PARENT / 'interruptions.csv').read_bytes())
    return meta, gaps


def verify_private(d, meta):
    # Contrôle local de copie avec les pins indépendants déjà publiés par le lecteur B.
    # Cela ne représente pas une nouvelle relecture distante des deux espaces.
    sys.path.insert(0, str(HERE.parent))
    import public
    pin = digest((d / 'reassembled/capture.tgz').read_bytes())
    prefix = digest((d / 'prefix.json').read_bytes())
    worker, rec = public.checked(d, [pin, meta['source_sha256']], [prefix, meta['prefix_sha256']])
    need(worker == 'B' and digest(public.packed(rec)) == meta['receipt_canonical_sha256'], 'receipt')
    for name, blob in public.table(worker, rec, prefix).items():
        need(blob == (PARENT / name).read_bytes(), 'published mismatch')
    return public.encode


def bounds(event, start):
    offset = event['utc_ns'] - start
    return (offset - event['mono_hi_ns'] + event['active_lo_ns'],
            offset - event['mono_lo_ns'] + event['active_hi_ns'])


def classify(t, f, guard):
    # Deux horloges, chacune élargie de la tolérance maximale.
    if f['deny_hi_ns'] + 2 * guard < t < f['allow_lo_ns'] - 2 * guard:
        return 'inside'
    if t > f['allow_hi_ns'] + 2 * guard:
        return 'after'
    return 'ambiguous'


def project(d, meta, gaps):
    encode = verify_private(d, meta)
    cap = d / 'reassembled/capture'
    start = json.loads((cap / 'plan.json').read_bytes())['start_ns']
    stop = int(meta['T0_from_origin_ns'])
    guard = int(meta['clock_guard_ns'])
    def rows(name):
        for line in (cap / (name + '.jsonl')).read_bytes().splitlines():
            if line.startswith(b'{'):
                yield json.loads(line)

    commits = {r['generation']:r for r in rows('controller') if r['event'] == 'trg32_journal_commit'}
    agent = [json.loads(base64.b64decode(r['payload'], validate=True)) for r in rows('agent')]
    window = [r for r in agent if guard < r['utc_ns'] - start < stop-guard]
    need(len(window) == int(meta['pre_agent_samples']) and not any(x['expired'] for x in window), 'pre-T0')
    fronts, gets = [], []
    for i, r in enumerate(window):
        trace = r.get('read32')
        if trace:
            for g in trace['gets']:
                need(g['ok'] is True, 'failed GET')
                gets.append(dict(seq=r['seq'], stage=trace['stage'], step=g['step'],
                    before_ns=g['before_ns'] - r['active_hi_ns'], after_ns=g['after_ns'] - r['active_hi_ns']))
        if r['allow']:
            continue
        p, a = window[i-1], window[i+1]
        need(i and a['seq'] == r['seq']+1 == p['seq']+2 and p['allow'] and a['allow'] and
             r['updated'] and a['updated'] and all(x['applied'] for x in [p,r,a]), 'discontinuity')
        dl, dh = bounds(r, start)
        al, ah = bounds(a, start)
        cause = 'pending' if r['pending'] else trace['stage']
        retry = a.get('read32', {}).get('retry_of')
        need(retry in (None, r['seq']), 'retry link')
        cas = commits[a['generation']]
        fronts.append(dict(seq=r['seq'], generation=r['generation'], cause=cause,
            reopened_generation=a['generation'], retry_of=retry,
            deny_lo_ns=dl, deny_hi_ns=dh, allow_lo_ns=al, allow_hi_ns=ah,
            duration_lo_ns=a['active_lo_ns']-r['active_hi_ns'],
            duration_hi_ns=a['active_hi_ns']-r['active_lo_ns'],
            prev_slack_ns=p['expires_at_ns']-start-dh-2*guard,
            next_read_ns=a['requested_mono_ns']-r['active_hi_ns'],
            read_to_allow_ns=a['active_hi_ns']-a['requested_mono_ns'],
            cas_lo_ns=cas['pre'][0]-r['active_hi_ns'], cas_hi_ns=cas['post'][2]-r['active_hi_ns'],
            ingress_delta=a['ingress_drops']-p['ingress_drops'], egress_delta=a['egress_drops']-p['egress_drops']))
    ops = defaultdict(dict)
    for role in ['client', 'target', 'witness']:
        for e in rows(role):
            data, kind = e['data'], e['kind']
            msg = data.get('message')
            if not msg or kind not in ('attempt', 'sent', 'received', 'reply', 'result'):
                continue
            k = ('_'.join(msg[t] for t in ('src','dst','mode')), msg['seq'])
            op = ops[k]
            need(kind not in op and op.setdefault('msg',msg) == msg, 'duplicate or mismatched message')
            op[kind] = data
    need(len(ops) == 8*768, 'traffic scope')
    failed = []
    for ep in gaps:
        k, s, end = ep['flow'], int(ep['first_seq']), int(ep['recovered_seq'])
        need(end == s + int(ep['failed']) and ops[k,end]['result']['outcome'] == 'ok', 'recovery')
        front, = [f for f in fronts if classify(int(ep['first_start_ns']), f, guard) == 'inside']
        for j in range(s,end):
            op = ops[k,j]
            begin = op['attempt']['begin']['utc']-start
            result = op['result']
            need(result['outcome'] == 'timeout' and result['when']['utc']-start < stop-guard, 'outcome')
            if k.endswith('persistent'):
                need(ops[k,end]['msg']['connection'] == op['msg']['connection'], 'socket')
            def at(kind, field='when'):
                return op[kind][field]['utc']-start if kind in op else None
            failed.append(dict(front=front['seq'], flow=k, slot=j, stage=result['stage'],
                placement=classify(begin,front,guard), attempt_ns=begin, sent_ns=at('sent','after'),
                result_ns=at('result'), received_ns=at('received'), reply_ns=at('reply'),
                from_close_lo_ns=begin-front['deny_hi_ns']-2*guard,
                until_open_lo_ns=front['allow_lo_ns']-begin-2*guard,
                after_open_lo_ns=begin-front['allow_hi_ns']-2*guard))
    failed.sort(key=lambda t:(t['front'], t['slot'], t['flow']))
    data = {'fronts.csv':encode(fronts), 'timeouts.csv':encode(failed), 'gets.csv':encode(gets)}
    data['summary.json'] = summary(meta, gaps, data)
    return data


def summary(meta, gaps, entries):
    def records(name):
        return [{k:int(v) if v.lstrip('-').isdigit() else v for k,v in row.items()}
                for row in readtab(entries[name+'.csv'])]
    fronts, failures, gets = map(records, ['fronts','timeouts','gets'])
    f = {r['seq']:r for r in fronts}
    guard = int(meta['clock_guard_ns'])
    need(len(f) == len(fronts) == 10 and all(r['duration_lo_ns'] > 0 and
         r['duration_lo_ns'] <= r['duration_hi_ns'] and r['prev_slack_ns'] > 0 and
         r['deny_lo_ns'] <= r['deny_hi_ns'] < r['allow_lo_ns'] <= r['allow_hi_ns'] and
         r['next_read_ns'] + r['read_to_allow_ns'] <= r['duration_hi_ns'] for r in fronts), 'fronts')
    expected = {(ep['flow'],i):ep for ep in gaps for i in range(int(ep['first_seq']),int(ep['recovered_seq']))}
    need(len(expected) == len(failures) == int(meta['target_pre_failures']) and
         set(expected) == {(t['flow'],t['slot']) for t in failures}, 'coverage')
    for t in failures:
        e, r, a = expected[t['flow'],t['slot']], f[t['front']], t['attempt_ns']
        need(classify(int(e['first_start_ns']), r, guard) == 'inside' and
             (int(e['first_seq']) != t['slot'] or a == int(e['first_start_ns'])) and
             classify(a,r,guard) == t['placement'] and
             a-r['deny_hi_ns']-2*guard == t['from_close_lo_ns'] and
             r['allow_lo_ns']-a-2*guard == t['until_open_lo_ns'] and
             a-r['allow_hi_ns']-2*guard == t['after_open_lo_ns'], 'association')
        if t['placement'] == 'after':
            need(t['stage']=='response' and a <= t['sent_ns'] < t['result_ns'] < t['reply_ns'] and
                 t['received_ns']-t['result_ns'] > 2*guard, 'tail')
    partial = [r for r in fronts if r['cause'] != 'pending']
    ordered = ['journal','ata','decision','anchor','decision_again','anchor_again','journal_again']
    chains = defaultdict(list)
    for g in gets:
        need(g['before_ns'] <= g['after_ns'] <= 0, 'GET outside decision')
        chain = chains[g['seq']]
        need(not chain or chain[-1]['after_ns'] <= g['before_ns'], 'overlapping GET')
        chain.append(g)
    expected_chains = {r['seq']:r['cause'] for r in partial}
    for r in partial:
        if r['retry_of']:
            need(r['retry_of']==r['seq'] and r['reopened_generation'] > r['generation'], 'retry floor')
            expected_chains[r['seq']+1] = 'verified'
    need(set(chains)==set(expected_chains), 'diagnostic scope')
    for seq, stage in expected_chains.items():
        chain = chains[seq]
        size = dict(channel_mixed=4,channel_fence=4,decision_again_changed=5,anchor_again_changed=6,verified=7)[stage]
        need(all(g['stage']==stage for g in chain) and
             [g['step'] for g in chain] == ordered[:size], 'GET order')
    short = sum(g['seq'] in f for g in gets)
    cycles = int(meta['pre_agent_samples'])
    fast = sum(r['cause']=='pending' or bool(r['retry_of']) for r in fronts)
    # 1 LIST, 2 owners, 7 contrôles, puis 1 Pod. En lecture incomplète
    # les 7 contrôles et le Pod final sont remplacés par les GET signés.
    estimated = 2*cycles + 8*(cycles-len(partial)) + short
    counts = Counter(f[t['front']]['cause']+'/'+t['placement'] for t in failures)
    obj = dict(parent_manifest_sha256=PIN, source_sha256=meta['source_sha256'],
        target_pre=int(meta['target_pre']), witness_pre=int(meta['witness_pre']),
        witness_failed=int(meta['witness_pre_failures']), timeout_count=len(failures),
        timeout_by_stage=Counter(t['stage'] for t in failures), timeout_by_window=counts,
        clock_guard_each_ns=guard, fronts=len(f), pre_partial_cycles=len(partial),
        signed_get_intervals=len(gets), signed_gets_partial=short,
        inferred_agent=dict(list=cycles, get=estimated, total=cycles+estimated,
                           early_recovery_cycles=fast, calls_in_early_recovery=fast*11))
    return (json.dumps(obj, indent=2, sort_keys=True)+'\n').encode('ascii')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory',type=Path,nargs='?',help='dossier original C09, sinon vérification publique')
    parser.add_argument('--out',type=Path,default=HERE/'B')
    args=parser.parse_args()
    meta, gaps=baseline()
    if args.directory:
        entries=project(args.directory,meta,gaps)
    else:
        entries={k:(args.out/k).read_bytes() for k in NAMES}
        need(entries['summary.json']==summary(meta,gaps,entries),'public summary')
    entries['SHA256SUMS']=''.join(digest(entries[k])+'  '+k+'\n' for k in sorted(NAMES)).encode('ascii')
    need(digest(entries['SHA256SUMS']) == BUNDLE, 'C09 projection mismatch')
    if not args.out.exists() and args.directory:
        args.out.mkdir(mode=0o700,exist_ok=False)
        for k,b in entries.items():
            with (args.out/k).open('xb') as h:
                h.write(b)
    need(not args.out.is_symlink() and set(entries)=={p.name for p in args.out.iterdir()} and
         all(not (args.out/k).is_symlink() and (args.out/k).read_bytes()==v for k,v in entries.items()),'stale output')
    print('C09 OK', 'private' if args.directory else 'public', digest(entries['SHA256SUMS']))

if __name__ == '__main__':
    main()
