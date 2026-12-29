"""TRG 2.4. Cilium 1.20.6, local policy repository and two adjacent observations."""
from .p2 import NS, require, QUARANTINE
import json,re
SLACK=5_000_000

def primary(obj,ns,ref):
    m=obj['metadata']
    require((m['namespace'],m['name'])==(ns,ref['name']) and m['uid']
            and m['resourceVersion'] and not m.get('deletionTimestamp'),'stale object')
    return m

def associate(pod,cep,ns,ref):
    m=primary(pod,ns,ref)
    s=pod['status']
    [cs]=s['containerStatuses']
    require(m['uid']==ref['uid'] and pod['spec']['nodeName']==ref['node'] and s['phase']=='Running'
        and cs['ready'] and cs['restartCount']==0 and 'running' in cs['state']
        and cs['containerID']==ref['container_id'] and s['podIP']==ref['ip'],'changed Pod')
    cm=primary(cep,ns,ref)
    [owner]=cm['ownerReferences']
    require(owner['apiVersion']=='v1' and owner['kind']=='Pod' and owner['name']==m['name']
        and owner['uid']==m['uid'],'wrong CEP owner')
    state=cep['status']
    net=state['networking']
    attachment=state['external-identifiers']['cni-attachment-id']
    require(net['node']==s['hostIP'] and [ip['ipv4'] for ip in net['addressing'] if ip.get('ipv4')]==[ref['ip']]
        and state['state']=='ready' and attachment and type(attachment)==str,'CEP not ready')
    ident,eid=state['identity']['id'],state['id']
    require(type(ident)==type(eid)==int and ident>0 and eid>0,'empty CEP identity')
    return (ident,eid,cm['uid'],attachment,m['uid'],m['resourceVersion'],cm['resourceVersion'],net['node'],ref['node'],ref['ip'])

def attach(sample,ids,ns):
    a=associate(sample['pod'],sample['cep'],ns,ids['target'])
    c=associate(sample['client_pod'],sample['client_cep'],ns,ids['client'])
    require(a[2]!=c[2] and a[3]!=c[3] and a[4]!=c[4] and a[9]!=c[9] and
        ((a[7]==c[7])==(a[8]==c[8])) and (a[7]!=c[7] or a[1]!=c[1]),'ambiguous endpoints')
    b=sample['endpoint']
    if isinstance(b,list): [b]=b
    s=b['status']
    ext=s['external-identifiers']
    require(s['state']=='ready' and sample['node_ip']==a[7] and b['id']==a[1]
        and s['identity']['id']==a[0] and ext['cni-attachment-id']==a[3] and
        [k['ipv4'] for k in s['networking']['addressing'] if k.get('ipv4')]==[a[9]],'endpoint mismatch')
    for key in ('k8s-pod-name','pod-name'):
        if key in ext:require(ext[key] in (ids['target']['name'],ns+'/'+ids['target']['name']),'contradictory agent name')
    if 'k8s-namespace' in ext:require(ext['k8s-namespace']==ns,'agent namespace mismatch')
    rp=s['policy']['realized']
    require(rp==s['policy']['spec'] and rp['id']==a[0],'agent policy in transition')
    return a,c,rp

def realization(sample,policy,ids,ns):
    from .p2_evidence import same_rule,hashed
    require(not sample['errors'] and sample['agent'] and sample['start_ns']<sample['end_ns'],'sample error')
    a,c,rp=attach(sample,ids,ns)
    repo=sample['repository']
    rev=repo['revision']
    rules=repo['policy']
    if isinstance(rules,str):rules=json.loads(rules)
    current=sample['policy_list']
    require(not current['metadata'].get('continue') and current['metadata']['resourceVersion'],'truncated policies')
    if not policy:
        require(not current['items'] and not rules and rp["policy-enabled"]=="none" and rp["policy-revision"]==rev>0,'control has policies')
        return a,c,sample['agent'],rev,rp['policy-revision'],None
    [obj]=current['items']
    m=policy['metadata']
    require(all(obj['metadata'][k]==m[k] for k in ('namespace','uid','resourceVersion','name'))
            and m['namespace']==ns and m['uid'] and not obj['metadata'].get('deletionTimestamp')
            and obj['spec']==policy['spec'] and policy['spec']['podSelector']=={'matchLabels':{QUARANTINE:'true'}}
            and sorted(policy['spec']['policyTypes'])==['Egress','Ingress'] and not any(policy['spec'].get(k) for k in ('ingress','egress'))
            and sample['pod']['metadata']['labels'][QUARANTINE]=='true'
            and QUARANTINE not in sample['client_pod']['metadata']['labels'],'foreign policy')
    require(isinstance(rules,list) and len(rules)==2 and all(type(r['Ingress']) is bool for r in rules)
            and {r['Ingress']for r in rules}=={True,False} and all(same_rule(r,m) for r in rules),'ambiguous origin')
    x,y=[{k:v for k,v in r.items()if k!='Ingress'} for r in rules]
    require(x==y and x['Subject']=={'matchLabels':{'k8s:io.kubernetes.pod.namespace':ns,'k8s:'+QUARANTINE:'true'}}
        and x['DefaultDeny'] is True and x['Node'] is False and x['L3'] is None and x['L4'] is None
        and x['Tier']==200 and x['Priority']==x['Verdict']==0 and x["Authentication"] is None and x["Log"]=={} and set(x)==set("Tier Priority Authentication Log Subject L3 L4 Labels DefaultDeny Verdict Node".split()),'direction or selector')
    require(type(rev)==int and rp['policy-revision']==rev>0 and rp['policy-enabled']=='both'
            and rp['allowed-ingress-identities']==[1] and c[0]!=1 and not rp['allowed-egress-identities']
            and not rp['l4']['egress'],'unrealized or conflicting policy')
    [host]=rp['l4']['ingress']
    [selector]=host['rules-by-selector']
    labels=[['reserved:io.cilium.policy.derived-from=allow-localhost-ingress']]
    require(host['derived-from-rules']==host['rules-by-selector'][selector]==labels and
        selector=='&LabelSelector{MatchLabels:map[string]string{reserved:host: ,},MatchExpressions:[]LabelSelectorRequirement{},}' and
        json.loads(host['rule'])=={'tier':255,'port':0,'protocol':'ANY','l7-rules':[{selector:{'priority':10}}]},'other ingress')
    return a,c,sample['agent'],rev,rp['policy-revision'],(m['uid'],m['resourceVersion'],hashed(sorted(map(hashed,rules))))

def bracket(t,f,evidence):
    from .p2_evidence import field
    for a,b in zip(evidence,evidence[1:]):
        if not (a and b and a[1]+SLACK<=t<=b[0]-SLACK and b[1]-a[0]<=20*NS and a[2]==b[2]):continue
        dst,src=a[2][:2]
        require(f['destination']['identity']==dst[0] and f['source']['identity']==src[0] and
                f['destination'].get('ID',f['destination'].get('id'))==dst[1],'unbound Hubble endpoint')
        sid=f['source'].get('ID',f['source'].get('id'))
        require(sid in (None,0,src[1]),'source endpoint changed')
        return a,b
    raise ValueError('no adjacent binding')

def continuity(path,data,initial,parts):
    """List-watch-list by resourceVersion, including the identity change on labelling."""
    ns=data['meta']['namespace']
    begin=data['cep_before']
    rv=begin['metadata']['resourceVersion']
    def bind(obj):
        m=obj['metadata']
        ref=next(q for k,q in initial['identities'].items() if k in ('target','client','witness') and q['name']==m['name'])
        primary(obj,ns,ref)
        [owner]=m['ownerReferences']
        require(owner['uid']==ref['uid'] and owner['kind']=='Pod' and owner['name']==ref['name'],'CEP replaced')
        s=obj['status']
        require(any(v.get('ipv4')==ref['ip'] for v in s['networking']['addressing']),'CEP IP changed')
        return m['uid'],s['id'],s['external-identifiers']['cni-attachment-id'],s['networking']['node']
    chain={o['metadata']['name']:bind(o) for o in begin['items']}
    require(len(chain)==len(begin['items'])==3 and not begin['metadata'].get('continue'),'CEP population')
    require(parts and parts[-1]['end_ns']>=data['stop_ns'],'CEP watch too short')
    for part in parts:
        require(part['rc']==0 and part['rv']==rv and part['start_ns']<=part['end_ns'],'CEP watch interrupted')
        for e in part['events']:
            obj=e['object'];m=obj['metadata'];rv=m['resourceVersion']
            if e['type']=='BOOKMARK':continue
            require(e['type']=='MODIFIED' and bind(obj)==chain[m['name']],'CEP lifecycle')
    for s in [json.loads(l)for l in (path/'cilium.jsonl').read_bytes().splitlines()]:
        for k in ('cep','client_cep'):
            obj=s[k]
            require(bind(obj)==chain[obj['metadata']['name']],'CEP rebound')
    end=data['cep_final']
    require(not end['metadata'].get('continue') and len(end['items'])==3 and
            {o['metadata']['name']:bind(o) for o in end['items']}==chain,'CEP set changed')

