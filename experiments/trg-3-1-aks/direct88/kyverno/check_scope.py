"""Audit only the live lab admission webhooks from kubectl get -o json via stdin."""
import json
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from render import LAB,NS,SYS,REL,WEB,need


def exact(s):
    if s.get("matchLabels",{}).get(NS)==LAB:return True
    return any(x.get('key')==NS and x.get('operator')=='In' and x.get('values')==[LAB]
               for x in s.get('matchExpressions',[]))


def verify(data):
    ids=set()
    rules=[]
    admin=0
    for o in data['items']:
        m=o['metadata']
        name=m['name']
        if name not in WEB:
            need(all(w.get('clientConfig',{}).get('service',{}).get('namespace')!=SYS
                     for w in o.get('webhooks',[])),'unexpected system webhook')
            continue
        need(name not in ids and not m.get('deletionTimestamp'),'webhook collision')
        ids.add(name)
        for w in o.get('webhooks',[]):
            c=w['clientConfig']
            svc=c['service']
            need(svc['namespace']==SYS and svc['name']==REL+'-svc' and
                 svc.get('port',443)==443 and c.get('caBundle') and not c.get('url'),'service')
            need(w['sideEffects'] in ('None','NoneOnDryRun'),'side effects')
            for r in w.get('rules',[]):
                groups,resources,ops=r['apiGroups'],r['resources'],r['operations']
                if groups and set(groups)<={'kyverno.io','policies.kyverno.io'}:
                    admin+=1
                    continue
                if name=='kyverno-verify-mutating-webhook-cfg':
                    need(groups==['coordination.k8s.io'] and resources==['leases'] and ops==['UPDATE']
                         and w['failurePolicy']=='Ignore' and
                         w['objectSelector']['matchLabels']['app.kubernetes.io/name']=='kyverno','health scope')
                    continue
                need(name in {'kyverno-resource-validating-webhook-cfg','kyverno-resource-mutating-webhook-cfg'}
                     and exact(w.get('namespaceSelector',{})),'unscoped webhook')
                need(groups==[''] and r['apiVersions']==['v1'] and set(ops)<={'CREATE','UPDATE'}
                     and set(resources)<={'pods','pods/ephemeralcontainers'} and w['failurePolicy']=='Fail'
                     and not w.get('objectSelector') and not w.get('matchConditions'),'unexpected scope')
                rules.append((o['kind'],resources,ops,svc['path']))
    actual={(res,op) for k,rs,ops,path in rules if k=='ValidatingWebhookConfiguration' and 'ivpol' in path
            for res in rs for op in ops}
    need({('pods','CREATE'),('pods','UPDATE'),('pods/ephemeralcontainers','UPDATE')}<=actual,
         'no complete IVP webhook')
    need(admin>0,'missing administrative webhooks')
    return {'scope':LAB,'resource_rules':rules,'internal_rules':admin,'webhooks':sorted(ids)}


if __name__=='__main__':
    print(json.dumps(verify(json.loads(sys.stdin.buffer.read())),sort_keys=True))
