"""C14/C15. Offline, create-only generation for independent idle01 authorizations."""
from pathlib import Path
import argparse, copy, re, sys

HERE = Path(__file__).resolve().parent
P = HERE.parents[1]
LIVE = P / 'live120'
sys.path.insert(0, str(HERE))
from transport_idle import parts
sys.path.insert(0, str(LIVE))
import build_live as old
from build_live import need, one, prep, sha, read, tag, packed, write, m, image, segment

PROBE = '5af862c71d5767048d7d63c5ed5cd9519546edc4f3bd670007d6dd496f78937b'
PLAN_B = 'de4cc3923a9723be230f7af9b0eb7d0584383ab2d167f44c0b45ba7901a9f3b2'
PLAN_A = '52d894ba5c19430f734f7e3556edcfaae2d2400392b6eb0e5e9b61bb67b0dd21'
PARENT = {
    'build_live.py': 'b2287a33e47b2fa8015824fbf05b15baa86fe18e9114ecf140ac67655cb58d35',
    'anchors.json': '34aeca78bbb25699c57f89f497884a95e3c4d15bbc32b1189ca60c8799fb129c',
    'issue.sh': '381b5476f7ab86cab844ad61e270f30efcfe18eac6fbba0d9be1e775845fbda6',
    'check.sh': 'af921c13870b43aec519ec31e64245669f9b67d426756c52b4c42293c932ab59',
    'stage.sh': 'e31e39ca3396c523d5952064e01c922900c92c7c4581de2d44d90ccea9d6aa02'}
ACTIVATE = ('inventory.json', 'settings.json', 'prefix.json', 'basis.json', 'retry.json',
            'scope.sh', 'stage.json', '10-rights.json', '30-guard.json', '50-control.json',
            '60-witness.json', 'agent-template.json', 'attach.sh', 'start.sh')


def scope(n):
    need(n in (14, 15), 'independent trial only')
    return tag(n)


def number(d):
    need(not d.is_symlink() and d.name in {scope(k) + '-run' for k in (14, 15)}, 'private directory')
    return int(d.name[-6:-4])


def raw(path):
    need(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= 1024**2,
         'missing, linked or unexpected file ' + path.name)
    return path.read_bytes()


def suffix(n):
    scope(n)
    return '-i' + str(n)


def rename(body, n):
    body = body.replace(tag(9), scope(n)).replace(tag(12), scope(n))
    for k in ('target', 'assessment', 'trg31-probes', 'trg31-anchor', 'trg31-decision', '$cm'):
        body = body.replace(k + '-b', k + suffix(n))
    return body


def plan(work, n):
    src = raw(work / (tag(9) + '-run') / 'plan.py')
    need(sha(src) == PLAN_B, 'observer generator parent')
    return rename(src.decode('utf-8'), n).encode('utf-8')


def activation(work, n):
    s = old.text(work, 12, 'start.sh')
    s = one(s, 'fresh-second/v1', 'idle32/v1')
    s = one(s, 'renewal2-independent', 'renewal3-idle')
    s = one(s, 'cp retry.json "$work/"', 'cp retry.json "$work/"\ncp prefix.json "$work/precheck.json"')
    s = segment(s, 'assert_old(){', 'fresh=$(pro get cm',
                'bash scope.sh cold >/dev/null\n')
    s = one(s, 'assert_old\nassert_policy\nscope', 'bash scope.sh active >/dev/null\nscope')
    s = one(s, 'assert_old\nstage=activated', 'bash scope.sh active >/dev/null\nstage=activated')
    s = one(s, '--arg prior_target "$(jq -er .prior_pod retry.json)"',
            '--arg prior_target "$(jq -er .prior_pod retry.json)" --slurpfile hist retry.json')
    s = one(s, 'select(.metadata.uid!=$prior_target and',
            'select(.metadata.uid as $id | ($hist[0].prior_pods|index($id))==null)|select(.metadata.uid!=$prior_target and')
    s = one(s, 'sha256sum --quiet -c RETRY_SHA256SUMS',
            'sha256sum --quiet -c RETRY_SHA256SUMS\n[[ "$run" == "' + scope(n) + '" ]]\n'
            'jq -e --arg digest "@sha256:' + PROBE + '" \'.images.probe|endswith($digest)\' "$cfg" >/dev/null')
    att = old.text(work, 12, 'attach.sh')
    att = one(att, '["trg31-agent"]', '["trg31-agent' + suffix(n) + '"]')
    att = one(att, '"/var/lib/trg32/"+$i[0].namespace_uid', '"/var/lib/trg32/"+$run')
    att = one(att, '([.env[]|select(.name=="TRG32_RUN")',
              '([.env[]|select(.name=="TRG32_JOURNAL_NAME").value]==[$run]) and\n ([.env[]|select(.name=="TRG32_RUN")')
    return rename(s, n), rename(att, n)


def supervise(ps, n, pin):
    ps = rename(ps, n)
    for k in ('C', 'Trg', 'TRG'):
        ps = ps.replace(k + '12', k + str(n))
    ps = one(ps, "ValidateSet('Precheck','Start'", "ValidateSet('Start'")
    ps = one(ps, 'Precheck -> separate dual backup -> run.py bind', 'Dedicated bootstrap -> separate dual backup -> build_idle.py bind')
    for _ in range(2):
        ps = segment(ps, "      'Precheck' {", "      'Start' {", '')
    ps = one(ps, "'predecessor.json'", "'retry.json'")
    ps = one(ps, "$pre.revision -cne 'live120'", "$pre.revision -cne 'renewal3-idle'")
    ps = one(ps, "$pre.prior_generation -ne 65", "$null -ne $pre.retry_of -or $pre.scope -cne $run")
    ps = one(ps, "'retry.json','check.sh'", "'retry.json','scope.sh','stage.json'")
    ps = one(ps, 'if ($PrefixA -cne $actual', 'if ($pre.prefix_sha256 -cne $actual -or $PrefixA -cne $actual')
    ps = one(ps, "/'pilot'/'live120'", "/'pilot'/'idle32'/'launch'")
    ps = one(ps, "    import transport\n    m=transport.parts(12)",
             f"    import transport_idle\n    m=transport_idle.parts({n})")
    ps = one(ps, PLAN_A, pin)
    ps = one(ps, "if (!$Plan) { $Plan=Join-Path (Split-Path -Parent $root) 'trg-3-1-ebpf-enforcement/lecture/verifier/plan.py' }",
             """$ownPlan=Join-Path $d 'plan.py'
        if ($Plan -and (Get-Item -LiteralPath $Plan).FullName -cne $ownPlan) {throw 'Wrong idle plan path'}
        $Plan=$ownPlan""")
    ps = one(ps, "Invalid 3.1 plan", "Invalid idle plan")
    ps = one(ps, "    if not check:\n        for name,value in table.items():", """    if check:
        if not all((root/k).is_file() and not (root/k).is_symlink() and (root/k).read_bytes()==v for k,v in table.items()): raise ValueError()
    else:
        for name,value in table.items():""")
    ps = one(ps, '    $baseFiles=@(\'settings.json\',\'inventory.json\')', r"""    $pilotPlan=Join-Path $d 'plan.py'
    if ((Get-FileHash -LiteralPath $pilotPlan -Algorithm SHA256).Hash -ne '""" + pin + """') {throw 'Changed idle plan'}
    $fixed=@(Get-Content -LiteralPath (Join-Path $d 'TRANSPORT_SHA256SUMS'))
    foreach ($k in @('drive.sh','capture.sh','read-part.sh','settings.json','inventory.json','retry.json',
                      'basis.json','prefix.json','plan.py','RETRY_SHA256SUMS','Steps""" + str(n) + """.ps1')) {
        $fp=(Get-FileHash -LiteralPath (Join-Path $d $k) -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($fixed -cnotcontains ($fp+'  '+$k)) { throw 'Static transport input changed' }
    }
    $baseFiles=@('settings.json','inventory.json')""")
    ps = one(ps, "        $started=@('status.json'", """        Read-Trg""" + str(n) + """LocalTar $Python $ls08 -VerifyOnly
        $started=@('status.json'""")
    ps = one(ps, "        $outDir=$parts\n        $dr=Get-Content",
             "        $outDir=$parts\n        Read-Trg" + str(n) + "LocalTar $Python $ld08 -VerifyOnly\n        $dr=Get-Content")
    need(ps.count(pin) == 2 and 'Precheck' not in ps and 'prior_generation' not in ps and PLAN_A not in ps,
         'supervisor mapping')
    return ps


def scripts(work, n):
    scope(n)
    for k, pin in PARENT.items():
        need(sha(raw(LIVE/k).replace(b'\r\n', b'\n')) == pin, 'changed parent ' + k)
    # This parent renderer is used only for the traffic schedule, archive and supervisor.
    # No C12 grant, generation, historical target or predecessor is carried over.
    parent = old.scripts(work, 12, 65)
    pin = sha(plan(work, n))
    s, att = activation(work, n)
    drive = one(rename(parent['drive.sh'].decode(), n), PLAN_B, pin)
    ps = supervise(parent['Steps12.ps1'].decode(), n, pin)
    return {'start.sh': s.encode(), 'attach.sh': att.encode(), 'drive.sh': drive.encode(),
            'capture.sh': rename(parent['capture.sh'].decode(), n).encode(),
            'read-part.sh': rename(parent['read-part.sh'].decode(), n).encode(),
            f'Steps{n}.ps1': ps.encode()}


def rights(work, n):
    # An idle grant cannot widen the older RBAC profile or take over its targets.
    r = old.payload(work, 12, '10-rights.json')
    for item in r['items']:
        item['metadata']['labels']['trg32.io/pilot'] = scope(n)
        for rule in item.get('rules', ()):
            if 'resourceNames' in rule:
                rule['resourceNames'] = [('trustgap-controlled-evidence' + suffix(n)
                                         if k == 'trustgap-controlled-evidence' else rename(k, n))
                                         for k in rule['resourceNames']]
    return r


def check_templates(c, i, p, stage, n):
    idle = image(c['images']['probe'])
    need(idle.endswith('/trg/d32-probes@sha256:' + PROBE) and i['nodes'] == c['nodes'] and
         len(set(i['nodes'])) == 2 and len(set(i['boots'])) == 2, 'images or placement')
    need(set(stage) == set(old.TECH), 'six scoped patches')
    target = 'target' + suffix(n)
    need(p['ata']['artifactRef'] == idle and p['ata']['workload']['name'] == target and
         p['ata']['workload']['kind'] == 'Deployment', 'bound image and workload')
    need(set(p['deployed']) == set(old.TECH) | {target} and
         p['deployed'][target]['uid'] == i['workload_uid'], 'target inventory')
    for key, binding in p['deployed'].items():
        role = 'target' if key == target else key
        ns = 'trg31-' + ('protected' if role == 'target' else 'controls' if role in ('client', 'witness') else 'system')
        dep = binding['spec']
        spec = dep['template']['spec']
        ctor, = spec['containers']
        want = 'probe' if role in ('client', 'target', 'witness') else role
        need(binding['ns'] == ns and dep['replicas'] == 0 and
             spec['nodeSelector']['kubernetes.io/hostname'] == i['nodes'][0] and
             ctor['image'] == image(c['images'][want]), 'deployment ' + key)
        if role in ('source', 'controller', 'webhook'):
            expected = dict(TRG32_JOURNAL_NAME=scope(n), TRG32_JOURNAL_UID=i['journal_uid'],
                            TRG31_WORKLOAD=target, TRG31_IMAGE=idle, TRG32_CLUSTER_UID=i['cluster_uid'],
                            TRG32_NAMESPACE_UID=i['namespace_uid'], TRG32_PUBLIC_KEY_B64=c['decision_public'],
                            TRG32_SOURCE_KEY_B64=c['signer_public'])
            if role == 'source':
                expected.update(TRG32_ASSESSMENT_UID=i['assessment_uid'], TRG32_WORKLOAD_UID=i['workload_uid'])
            else:
                expected['TRG31_ASSESSMENT'] = 'assessment' + suffix(n)
            if role == 'webhook':
                expected['TRG32_GATE_PATH'] = '/run/' + scope(n)
            for k, value in expected.items():
                need([e.get('value') for e in ctor['env'] if e['name'] == k] == [value],
                     'technical identity ' + key + ' ' + k)
            secret = {'controller': 'trg31-decision' + suffix(n), 'source': 'trg31-signer' + suffix(n),
                      'webhook': 'trg31-tls'}[role]
            need([v['secret']['secretName'] for v in spec['volumes'] if 'secret' in v] == [secret],
                 'secret mount ' + key)
        if role in ('target', 'client', 'witness', 'observer'):
            need([v['configMap']['name'] for v in spec['volumes'] if v['name'] == 'plan'] ==
                 ['trg31-probes' + suffix(n)], 'projected plan ' + key)
        if role == 'target':
            need(dep['template']['metadata']['labels']['trg31.io/target'] == target and
                 dep['selector']['matchLabels']['trg31.io/target'] == target, 'dedicated target selector')
            continue
        row = stage[key]
        ops = row['patch']
        tests = {o['path']: o['value'] for o in ops if o['op'] == 'test'}
        need(row['name'] == key and row['namespace'] == ns and
             tests['/metadata/uid'] == binding['uid'] and tests['/metadata/resourceVersion'] and
             tests['/spec']['replicas'] == 0, 'patch identity')
        updated = copy.deepcopy(tests['/spec'])
        for op in ops:
            if op['op'] == 'test':
                continue
            path = op['path']
            need(op['op'] == 'replace' and re.fullmatch(
                r'/spec/template/spec/(nodeSelector/kubernetes.io~1hostname|containers/0/(env/[0-9]+/value|image)'
                r'|volumes/[0-9]+/(configMap/name|secret/secretName))', path), 'unexpected patch field')
            value = updated
            parts0 = path.split('/')[2:]
            for part in parts0[:-1]:
                value = value[int(part)] if isinstance(value, list) else value[part.replace('~1', '/')]
            last = parts0[-1].replace('~1', '/')
            need(value[last] == tests[path], 'unguarded change')
            value[last] = op['value']
        need(updated == dep, 'patch result ' + key)


def validate(d):
    n = number(d)
    c, i, p, t = [read(d / (k + '.json')) for k in ('settings', 'inventory', 'prefix', 'retry')]
    run = scope(n)
    need(c['run'] == i['run'] == p['scope'] == t['scope'] == t['attempt'] == run and
         p['inventory'] == i and p['settings'] == c and p['kind'] == 'idle32/v1' and
         t['revision'] == 'renewal3-idle' and t['retry_of'] is None and
         t['agent'] == c['images']['agent'] and t['prefix_sha256'] == sha(raw(d/'prefix.json')) and
         len(set(t['prior_pods'])) == len(t['prior_pods']) >= 3 and t['prior_pod'] in t['prior_pods'] and
         i['assessment_uid'] and i['workload_uid'] and p['journal']['rv'] and
         i['journal_uid'] == p['journal']['uid'] == t['journal_uid'] and
         p['journal']['data'] == {'bootstrap': 'trg32/v1'} and
         p['prior_state_sha256'] == sha(raw(d/'basis.json')) and
         p['stage_sha256'] == sha(raw(d/'stage.json')), 'idle bootstrap')
    need(c['backend'] == 'C' and c['placement'] == 'intra' and c['action'] == 'quarantine' and
         set(p['probes']) == {'trg31-system', 'trg31-protected', 'trg31-controls'} and
         all(v['uid'] and v['rv'] for v in p['probes'].values()) and
         len({v['uid'] for v in p['probes'].values()}) == 3, 'three distinct projections')
    prior = old.payload(d.parent, 12, 'inventory.json')
    cfg = old.payload(d.parent, 12, 'settings.json')
    need(read(d/'10-rights.json') == rights(d.parent, n), 'unexpected privilege or object name')
    need(c['webhook_ca'] == cfg['webhook_ca'] and c['images']['controller'] == c['images']['webhook'] and
         all(c['images'][k] == cfg['images'][k] for k in ('source', 'gate')) and
         all(image(v).split('/')[0] == cfg['images']['probe'].split('/')[0] for v in c['images'].values()),
         'source, TLS, gate, registry or controller')
    keys = ('decision_public', 'signer_public', 'agent_public')
    need(len({c[k] for k in keys}) == 3 and not ({c[k] for k in keys} & {cfg[k] for k in keys}),
         'independent signing identities')
    for k in ('cluster_uid', 'namespace_uid', 'system_uid', 'controls_uid'):
        need(i[k] == prior[k], 'cluster or namespaces')
    for k in ('nodes', 'boots', 'node_uids'):
        need(i[k] == (prior[k][::-1] if n == 14 else prior[k]), 'worker identity')
    for ref in (prior, old.payload(d.parent, 11, 'inventory.json')):
        need(all(i[k] != ref[k] for k in ('journal_uid', 'assessment_uid', 'workload_uid')), 'scope reuse')
    need(raw(d/'plan.py') == plan(d.parent, n), 'unexpected plan generator')
    check_templates(c, i, p, read(d/'stage.json'), n)
    templates = read(d/'agent-template.json')['items']
    need(len(templates) == 2 and {obj['metadata']['name'] for obj in templates} ==
         {run + '-agent', run + '-retire'}, 'agent template identities')
    for item in templates:
        agent = item['metadata']['name'] == run + '-agent'
        spec = item['spec']
        ctrl, = spec['containers']
        need(ctrl['image'] == image(c['images']['agent']) and
             [v['secret']['secretName'] for v in spec['volumes'] if 'secret' in v] ==
             (['trg31-agent' + suffix(n)] if agent else []), 'agent identity')
        for k in ('TRG32_JOURNAL_NAME', 'TRG32_RUN'):
            need([e.get('value') for e in ctrl['env'] if e['name'] == k] == [run], 'agent journal identity')
        paths = {v['name']: v['hostPath']['path'] for v in spec['volumes'] if 'hostPath' in v}
        need(paths['gate'] == '/run/' + run and paths['pins'] == '/sys/fs/bpf/' + run and
             (paths.get('proofs') == '/var/lib/trg32/' + run if agent else 'proofs' not in paths),
             'per-run host paths')
    return c, i, p, t


def sums(mapping):
    return ''.join(sha(v) + '  ' + k + '\n' for k, v in sorted(mapping.items())).encode('ascii')


def bound(d):
    n = number(d)
    validate(d)
    fresh = scripts(d.parent, n)
    inputs = {k: raw(d/k) for k in (*ACTIVATE, 'plan.py') if k not in fresh}
    fresh['RETRY_SHA256SUMS'] = sums({k: (fresh | inputs)[k] for k in ACTIVATE})
    fresh['TRANSPORT_SHA256SUMS'] = sums(inputs | fresh)
    return fresh


def preflight(d):
    for k, v in bound(d).items():
        need(raw(d/k) == v, 'render mismatch ' + k)
    return sha(raw(d/'prefix.json'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stage', choices=['bind', 'check', 'assemble'])
    parser.add_argument('directory', type=Path)
    opt = parser.parse_args()
    d = opt.directory.resolve()
    n = number(d)
    if opt.stage == 'bind':
        write(d, bound(d))
    prefix = preflight(d)
    if opt.stage == 'assemble':
        print(parts(n).process(d/'parts', d/'reassembled'))
    else:
        print(prefix)


if __name__ == '__main__':
    main()
