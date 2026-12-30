"""Anonymise a single kubectl create --dry-run=server result. Never invokes kubectl."""
import argparse
import hashlib
import json
import re
import sys
import subprocess
from pathlib import Path


def classify(data,code,run,role,scenario):
    if not re.fullmatch('[a-z][a-z0-9-]{1,28}[a-z0-9]',run) or role not in ('blue','green','backend','proxy'):
        raise ValueError('scope')
    if scenario not in ('authorized','unsigned','withdrawn'):
        raise ValueError('scenario')
    if scenario=='withdrawn' and role!='blue':raise ValueError('direction')
    out=dict(role=role,scenario=scenario,rc=code,evidence_sha256=hashlib.sha256(data).hexdigest(),
             status='INCONCLUSIVE',cause='missing-admission-proof')
    if code==0:
        try:
            item=json.loads(data)
            m=item['metadata']
            if (item['kind']!='Pod' or m['namespace']!='trg31-bg' or m['name']!='trg31-dry-'+role or
                m['labels']['trg31.io/run']!=run or m['labels']['trg31.io/target']!=role or
                item['spec']['serviceAccountName']!=role):raise ValueError('object')
            image=item['spec']['containers'][0]['image']
            registry=image.split('/')[0]
            if not re.fullmatch(r'trg31[a-z0-9]{1,44}\.azurecr\.io',registry):raise ValueError('registry')
            expected=json.loads(subprocess.check_output(['node',str(Path(__file__).with_name('policy.cjs')),'dry'],
                      input=json.dumps(dict(registry=registry,run=run,role=role)).encode()))
            for field in ('containers','initContainers','ephemeralContainers'):
                def group(v):return [(c['name'],c['image']) for c in v['spec'].get(field,[])]
                if group(expected)!=group(item):raise ValueError('image-drift')
            out.update(status='PASS' if scenario=='authorized' else 'FAIL',cause='server-accepted',
                       image_sha256=hashlib.sha256(image.encode()).hexdigest())
        except (ValueError,TypeError,KeyError,IndexError):
            pass
        return out
    s=data.decode('utf-8','replace').lower()
    if any(v in s for v in ('unauthorized','x509:', 'failed calling webhook','connection refused','i/o timeout',
                             'context deadline','no such host','denied: requested access','no endpoints available',
                             '429 too many requests','failed to get imagedata','failed to fetch')):
        out.update(cause='transport-or-registry')
        return out
    if not ('trg31-authorize' in s and 'kyverno.svc' in s and 'denied' in s):return out
    if 'trg-k-binding' in s:
        out.update(cause='binding')
        return out
    revoked='trg-k-revoked-blue' in s
    signature=any(v in s for v in ('no signatures', 'no matching signatures','no valid signatures',
                                    'signature not found'))
    if signature==revoked:return out
    out.update(status='PASS' if (signature and scenario=='unsigned') or
               (revoked and scenario=='withdrawn') else 'FAIL',
               cause='signature' if signature else 'revoked')
    return out


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('run')
    p.add_argument('role')
    p.add_argument('scenario')
    p.add_argument('code',type=int)
    a=p.parse_args()
    verdict=classify(sys.stdin.buffer.read(),a.code,a.run,a.role,a.scenario)
    print(json.dumps(verdict,sort_keys=True))
    sys.exit({'PASS':0,'FAIL':1,'INCONCLUSIVE':2}[verdict['status']])
