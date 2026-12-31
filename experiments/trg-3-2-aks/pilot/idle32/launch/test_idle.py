"""Read-only local regression tests. No submission and no trial receipts generated."""
from pathlib import Path
import argparse, copy, subprocess, sys
import json
sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_idle as b

PINS = {14: '053fe87446b8db769088407dd565de3f432336990247618bb33f04c3dec7f7d8',
        15: '3d9b22a611354ce1875cd03f71d93ca12ea65a9aeb715d386783e2d6c8f85862'}


def reject(call):
    try:
        call()
    except ValueError:
        return
    raise AssertionError('mutant accepted')


def exercise(work, n, syntax):
    docs = b.scripts(work, n)
    ps = docs[f'Steps{n}.ps1'].decode()
    start, drive, attach, capture, part = [docs[k + '.sh'].decode()
                                          for k in ('start', 'drive', 'attach', 'capture', 'read-part')]
    own = b.scope(n)
    suffix = b.suffix(n)
    other = b.scope(29-n)
    pin = PINS[n]
    for name, body in docs.items():
        assert all(x.encode() not in body for x in (other, b.tag(9), b.tag(12), b.PLAN_A, b.PLAN_B,
                   'target-b', 'assessment-b', 'trg31-probes-b', 'trg31-decision-b', '$cm-b'))
        if syntax and name.endswith('.sh'):
            cmd = ['bash', '-n'] if sys.platform != 'win32' else ['wsl.exe', '-d', 'Ubuntu-22.04', '--', 'bash', '-n']
            subprocess.run(cmd, check=True, input=body)
    if syntax:
        cmd = ['pwsh', '-NoProfile', '-NonInteractive', '-Command',
               '$ErrorActionPreference="Stop";[void][scriptblock]::Create([Console]::In.ReadToEnd())']
        subprocess.run(cmd, input=ps.encode(), check=True)
    assert 'TRG32_JOURNAL_NAME' in attach and '"/var/lib/trg32/"+$run' in attach
    assert 'trg31-agent' + suffix in attach and own in attach and 'target' + suffix in attach
    assert 'jq' in part and 'run=' + own in part and own + '-archive-' in part
    assert 'trg31-probes' + suffix in drive and 'trg31-decision' + suffix in drive
    assert 'assessment' + suffix in capture and '$cm' + suffix in capture and own + '-archive-' in capture
    assert start.count('scope.sh cold') == 1 and start.count('scope.sh active') == 2
    assert start.index('scope.sh cold') < start.index('for pass in server none') < start.index('stage=rights')
    assert start.count('issue trusted') == 1 and 'bootstrap:"trg32/v1"' in start
    assert 'prior_generation' not in ps and 'Precheck' not in ps and 'predecessor.json' not in ps
    assert ps.count(pin) == 2 and f'transport_idle.parts({n})' in ps and 'plan.py' in ps
    assert b.parts(n).RUN == own and b.parts(29-n).RUN != own
    assert 'duration_s:216' in drive and 'duration_s"]==216' in capture and drive.count(pin) == 1
    assert drive.count('issue revoked') == 2 and drive.count('issue trusted') == 1
    assert 'sleep_until 8\n' in drive and 'sleep_until 146\n' in drive
    assert 'start=origin+18*10**9' in drive and '4*10**9' in drive and '300000000' in drive
    test_plan(work, n)
    test_templates(work, n)


def test_templates(work, n):
    p = b.old.payload(work, 12, 'prefix.json')
    expected = p['settings']['images']['probe'].split('@')[0] + '@sha256:' + b.PROBE
    body = b.rename(json.dumps(p), n).replace(p['settings']['images']['probe'], expected)
    p = json.loads(body)
    stage = {}
    for role in b.old.TECH:
        dep = p['deployed'][role]
        control = dep['spec']['template']['spec']
        changes = []
        if role in ('source', 'controller'):
            for idx, vol in enumerate(control['volumes']):
                if 'secret' in vol:
                    old = vol['secret']['secretName']
                    vol['secret']['secretName'] = old + b.suffix(n)
                    field = f'/spec/template/spec/volumes/{idx}/secret/secretName'
                    changes += [dict(op='test', path=field, value=old),
                                dict(op='replace', path=field, value=old + b.suffix(n))]
        prior = copy.deepcopy(dep['spec'])
        for vol in prior['template']['spec']['volumes']:
            if 'secret' in vol and role in ('source', 'controller'):
                vol['secret']['secretName'] = vol['secret']['secretName'].removesuffix(b.suffix(n))
        stage[role] = dict(name=role, namespace=dep['ns'], patch=[
            dict(op='test', path='/metadata/uid', value=dep['uid']),
            dict(op='test', path='/metadata/resourceVersion', value='test'),
            dict(op='test', path='/spec', value=prior), *changes])
    def check():
        b.check_templates(p['settings'], p['inventory'], p, stage, n)
    check()
    stage['source']['patch'][0]['value'] = 'wrong'
    reject(check)
    stage['source']['patch'][0]['value'] = p['deployed']['source']['uid']
    stage['client']['patch'].append(dict(op='replace', path='/spec/replicas', value=1))
    reject(check)
    stage['client']['patch'].pop()
    check()
    p['ata']['workload']['name'] = 'target-b'
    reject(check)
    rb = b.rights(work, n)
    assert len(rb['items']) == 20
    names = {name for item in rb['items'] for rule in item.get('rules', []) for name in rule.get('resourceNames', [])}
    assert names == {'trg31-protected', b.scope(n)} | {v + b.suffix(n) for v in (
        'target', 'assessment', 'trg31-anchor', 'trg31-decision', 'trg31-deny-target',
        'trustgap-controlled-evidence', 'trustgap-quarantine-target')}


def test_plan(work, n):
    # The following in-memory copies model input shapes only. Never save them as observations.
    code = b.plan(work, n)
    assert b.sha(code) == PINS[n] and b.sha(b.plan(work, 29-n)) != PINS[n]
    verifier = b.P.parents[1] / 'trg-3-1-ebpf-enforcement/lecture/verifier'
    env = {'__name__': 'test_idle_plan', '__file__': str(verifier/'plan.py')}
    exec(compile(code, 'idle plan', 'exec'), env)
    src = work / (b.tag(9) + '-run') / 'log-drive120'
    data = {k: b.read(src / (k + '.json')) for k in ('target', 'witness', 'client', 'observer')}
    origin = b.old.payload(work, 12, 'settings.json')
    inv = b.old.payload(work, 12, 'inventory.json')
    image = origin['images']['probe'].split('@')[0] + '@sha256:' + b.PROBE
    for role, obj in data.items():
        if role == 'target':
            obj['metadata']['labels']['trg31.io/target'] = 'target' + b.suffix(n)
        if role != 'observer':
            obj['spec']['containers'][0]['image'] = image
            obj['status']['containerStatuses'][0]['imageID'] = image
        for vol in obj['spec']['volumes']:
            if vol['name'] == 'plan':
                vol['configMap']['name'] = 'trg31-probes' + b.suffix(n)
    now = b.read(src/'plan.json')['start_ns'] - 100 * 10**9
    spec = dict(run=b.tag(n), backend='C', generation=2, duration_s=216, image=image,
                workload_uid=inv['workload_uid'], assessment_uid=inv['assessment_uid'], start_ns=now + 100 * 10**9)
    generate = env['generate']
    p, manifests = generate(spec, data, now)
    assert p['run'] == b.tag(n) and p['duration_s'] == 216 and p['image'] == image
    assert len(manifests) == 3 and all(doc['metadata']['name'] == 'trg31-probes' + b.suffix(n)
                                       for doc in manifests.values())
    altered = copy.deepcopy(data)
    altered['target']['metadata']['labels']['trg31.io/target'] = 'target-b'
    reject(lambda: generate(spec, altered, now))
    altered = copy.deepcopy(data)
    altered['witness']['status']['containerStatuses'][0]['restartCount'] = 1
    reject(lambda: generate(spec, altered, now))
    altered = copy.deepcopy(data)
    altered['client']['spec']['containers'][0]['image'] = origin['images']['probe']
    reject(lambda: generate(spec, altered, now))
    altered = copy.deepcopy(data)
    for v in altered['observer']['spec']['volumes']:
        if v['name'] == 'plan':
            v['configMap']['name'] = 'trg31-probes' + b.suffix(29-n)
    reject(lambda: generate(spec, altered, now))


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('work', type=Path)
    cli.add_argument('--syntax', action='store_true')
    a = cli.parse_args()
    reject(lambda: b.parts(13))
    reject(lambda: b.scope(12))
    for k in (14, 15):
        exercise(a.work.resolve(), k, a.syntax)
        print('C%d: OK, plan SHA256 %s' % (k, PINS[k]))
