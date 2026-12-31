"""Count signed reports at their emission time. Never infer CPU from another process.
Per complete single-target cycle, the agent issues 11 logical Kubernetes GET calls.
One lists Pods, two read owners, two read the journal, five read the assessment,
decision and anchor (the latter two twice each), one rereads the Pod. This uses
main.go cycle/syncPod, api.go list/owner/decision/reread, agent32.go decision32.
Not a count of physical HTTP attempts or responses in the same interval. The
read32 field only exists on errors or retries. Most signed frames retain the
previous lease timestamps, which must not be used to count individual reads.
"""
import argparse
import base64
import csv
from collections import Counter
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from review21 import ARCHIVES, need

SECOND = 10**9
CYCLES = {'trusted', 'denied', 'decision_rejected'}


def source(n):
    need(n in (19, 20, 21, 22), 'scope')
    return (HERE.parents[1] / 'recover19/audit' if n < 21 else HERE) / f'C{n}'


def summary(n):
    x = json.loads((source(n) / 'timing.json').read_bytes())
    need(x['trial'] == f'C{n}' and x['duration_s'] == 216 and
         (n >= 21 or ARCHIVES[n + 2] == x['archive']), 'published reference')
    return x


def read(n, folder):
    name = f'trg32-pilot-c-{n}'
    need(folder.name == name + '-run' and not folder.is_symlink(), 'trial directory')
    raw = (folder / 'reassembled/capture.tgz').read_bytes()
    receipt = json.loads((folder / 'replayed-mixed.json').read_bytes())
    t = summary(n)
    need(receipt['verified_archive'] is True and receipt['attempt'] == t['trial'], 'receipt')
    need(receipt['selected_worker'] == (n - 19) % 2 and
         hashlib.sha256(raw).hexdigest() == t['archive'] == receipt['archive_sha256'] and
         receipt['live120']['signed_transitions'] == t['transitions'], 'verified capture')
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as arc:
        def file(k):
            m, = [z for z in arc if z.name.removeprefix('./') == k]
            need(m.isreg() and not m.issparse() and m.size <= 128*1024**2, 'file')
            return arc.extractfile(m).read()
        cfg, inv, plan = [json.loads(file(k+'.json')) for k in ('settings', 'inventory', 'plan')]
        need(plan['duration_s'] == 216 and plan['start_ns'] % SECOND == 0 and
             cfg['run'] == inv['run'] == plan['run'] == name, 'trial scope')
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(cfg['agent_public'], validate=True))
        events = []
        for line in file('agent.jsonl').splitlines():
            item = json.loads(line)
            raw = base64.b64decode(item['payload'], validate=True)
            key.verify(base64.b64decode(item['signature'], validate=True), raw)
            x = json.loads(raw)
            need(x['run'] == name and x['boot_id'] == inv['boots'][0] and
                 x['node'] == inv['nodes'][0] and x['applied'] and
                 x['index'] == x['seq'] == len(events) + 1 and
                 x['mono_lo_ns'] <= x['mono_hi_ns'] == x['mono_ns'], 'agent identity and order')
            if events:
                prev = events[-1]
                need(x['session'] == prev['session'] and x['mono_lo_ns'] > prev['mono_hi_ns'] and
                     x['utc_ns'] > prev['utc_ns'], 'timeline')
            events.append(x)

    a = receipt['agent']
    need(len(events) == a['signed_records'] == t['agent_records'] and
         a['index_gaps'] == a['duplicates'] == 0 and a['sessions'] == 1 and
         receipt['clock']['offset_span_ns'] <= 5_000_000, 'verified scope')
    start = plan['start_ns']
    stop = start + 216 * SECOND
    need(events[0]['utc_ns'] < start and stop <= events[-1]['utc_ns'], 'missing edge')
    during = [z for z in events if start <= z['utc_ns'] < stop]
    need(len(during) == a['in_window_samples'] and
         dict(Counter(x['reason'] for x in during)) == a['during_observation'] and
         len({(x['pod_uid'], x['cgroup_id'], x['runtime_sha256']) for x in during}) == 1,
         'window identity and counts')
    return count(t, start, during)


def count(t, start, rows):
    slots = Counter((x['utc_ns'] - start) // SECOND for x in rows)
    need(all(0 <= s < 216 for s in slots), 'window')
    reasons = Counter(x['reason'] for x in rows)
    complete = sum(reasons[s] for s in CYCLES)
    trace = [x['read32'] for x in rows if 'read32' in x]
    visible = sum(len(z['gets']) for z in trace)
    issued = [x for x in rows if x['updated'] and 0 < x['requested_mono_ns'] <
              x['received_mono_ns'] <= x['mono_ns']]
    spans = len({(x['requested_mono_ns'], x['received_mono_ns']) for x in issued})
    return dict(trial=t['trial'], archive=t['archive'], duration_s=216,
                reports=len(rows), empty_seconds=216-len(slots),
                seconds_with_multiple_reports=sum(v > 1 for v in slots.values()),
                reports_beyond_first=sum(v-1 for v in slots.values()),
                trusted=reasons['trusted'], denied=reasons['denied'],
                decision_rejected=reasons['decision_rejected'], other_reports=len(rows)-complete,
                distinct_updated_read_spans=spans, diagnostic_reports=len(trace),
                diagnostic_get_entries=visible, complete_cycles=complete,
                logical_get_estimate_complete_only=11*complete,
                journal_get_estimate_complete_only=2*complete,
                observed_total_http_get=None, agent_cpu_ns=None)


def export(n, folder):
    rows = [read(i, folder.parent / f'trg32-pilot-c-{i}-run') for i in
            ([n] if n < 21 else [n - 2, n])]
    buf = io.StringIO()
    out = csv.DictWriter(buf, list(rows[0]), lineterminator='\n')
    out.writeheader()
    out.writerows(rows)
    return buf.getvalue().encode('ascii')


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('n', type=int, choices=range(19, 23))
    cli.add_argument('--run', type=Path, required=True)
    cli.add_argument('--write', action='store_true')
    opt = cli.parse_args()
    need(opt.run.name == f'trg32-pilot-c-{opt.n}-run', 'directory')
    payload = export(opt.n, opt.run)
    path = source(opt.n) / 'agent-api.csv'
    if opt.write:
        need(opt.n >= 21, 'do not write to reference')
        if not path.exists():
            with path.open('xb') as f:
                f.write(payload)
    if path.exists():
        need(not path.is_symlink() and path.read_bytes() == payload, 'projection drift')
    sys.stdout.buffer.write(payload)
