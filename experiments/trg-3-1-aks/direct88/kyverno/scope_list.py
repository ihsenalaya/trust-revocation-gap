"""Private Run Command input for withdrawal. Read only the exact --preseed render."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import render as r


def inventory(bundle):
    r.need(re.fullmatch('[a-z0-9-]{1,32}',bundle),'bundle')
    path=r.SCRATCH/bundle
    net,=(o for o in json.loads((path/'setup.json').read_bytes())['items'] if o['kind']=='NetworkPolicy')
    expected=r.limit(r.chart('1.35.10'),net)
    r.preseed(expected)
    out=[]
    def record(rank,mode,api,kind,name,ns='-'):
        base='/api/v1' if api=='v1' else '/apis/'+api
        group='' if api=='v1' else '.'+api.split('/')[0]
        scope='' if ns=='-' else '/namespaces/'+ns
        resource=kind.lower()+'s' if not kind.endswith('Policy') else kind.lower()[:-1]+'ies'
        out.append((rank,' '.join([mode,ns,resource+group,name,base+scope+'/'+resource+'/'+name])))
    for group,objects in expected.items():
        actual=json.loads((path/(group+'.json')).read_bytes())['items']
        r.need(objects==actual,'preseed build drift')
        for o in actual:
            k=o['kind']
            m=o['metadata']
            step={'Deployment':10,'ValidatingWebhookConfiguration':20,'MutatingWebhookConfiguration':20,
                  'CustomResourceDefinition':90}.get(k,60)
            record(step,'static',o['apiVersion'],k,m['name'],m.get('namespace','-'))
    record(1,'static',r.CRDS+'/v1','ImageValidatingPolicy',r.POL)
    record(2,'credential','v1','Secret','trg31-kyverno-read',r.SYS)
    for part in ('ca','pair'):
        record(40,'generated','v1','Secret',r.REL+'-svc.'+r.SYS+'.svc.kyverno-tls-'+part,r.SYS)
    for name in ('kyverno','kyvernopre','kyverno-health','kyvernopre-lock'):
        record(40,'generated','coordination.k8s.io/v1','Lease',name,r.SYS)
    return '\n'.join(line for rank,line in sorted(out))+'\n'


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('bundle')
    payload=inventory(p.parse_args().bundle).encode()
    sys.stdout.buffer.write(payload)
    print(hashlib.sha256(payload).hexdigest(),file=sys.stderr)
