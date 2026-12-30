"""Render an offline Kyverno distribution for the existing disposable AKS laboratory."""
import argparse
import copy
import gzip
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import urllib.request

import yaml

BASE=Path(__file__).resolve().parent
SCRATCH=BASE/'.scratch'
REL='trg31-kyverno'
SYS='trg31-bg-system'
LAB='trg31-bg'
POL='trg31-authorize'
ROLE=REL+':admission-controller'
SA='kyverno-admission-controller'
TAG='trg31.io/trg-policy'
NS='kubernetes.io/metadata.name'
TGZ='kyverno-3.10.0.tgz'
PIN='55961392dc0821eb367323f0e9585c061dd4407ef7ada921bd56ea1642c2a301'
R=['get','list','watch']
W=['create','update','patch']
GROUP='admissionregistration.k8s.io'
CRDS='policies.kyverno.io'
WEB=['kyverno-'+t+'-webhook-cfg' for t in (
    'policy-validating','resource-validating','exception-validating','cel-exception-validating',
    'global-context-validating','cleanup-validating','policy-mutating','resource-mutating',
    'verify-mutating','ttl-validating')]


def need(value,msg):
    if not value:
        raise ValueError(msg)


def chart(version):
    need(re.fullmatch(r'1\.(34|35|36|37)\.\d+',version),'version AKS')
    SCRATCH.mkdir(exist_ok=True,mode=0o700)
    loc=SCRATCH/TGZ
    if not loc.exists():
        url='https://kyverno.github.io/kyverno/'+TGZ
        with urllib.request.urlopen(url,timeout=60) as f:
            need(f.url.startswith('https://'),'TLS')
            raw=f.read(8<<20)
        need(hashlib.sha256(raw).hexdigest()==PIN,'chart')
        with loc.open('xb') as f:f.write(raw)
    need(hashlib.sha256(loc.read_bytes()).hexdigest()==PIN,'chart')
    env=dict(os.environ,HOME=str(SCRATCH),KUBECONFIG=os.devnull,TMPDIR=str(SCRATCH))
    cmd=['helm','template',REL,str(loc),'--namespace',SYS,'--kube-version',version,
         '--include-crds','--skip-tests','--no-hooks','-f',str(BASE/'values.yaml')]
    out=subprocess.check_output(cmd,cwd=SCRATCH,env=env)
    return list(filter(None,yaml.load_all(out,Loader=getattr(yaml,'CSafeLoader',yaml.SafeLoader))))


def meta(name,ns):
    return {'name':name,'namespace':ns,'labels':{TAG:'temporary'}}


def net(api,acr,master):
    def peer(cidr,purpose):
        n=ipaddress.ip_network(cidr)
        private=any(n.subnet_of(ipaddress.ip_network(s)) for s in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))
        need(n.version==4 and not (n.is_loopback or n.is_multicast or n.is_link_local
             or n.is_unspecified or n.is_reserved) and str(n.network_address)!='168.63.129.16','endpoint')
        need((private or purpose=='acr' and n.is_global) and n.prefixlen>=(24 if purpose=='master' else 32),'cidr')
        return {'ipBlock':{'cidr':str(n)}}
    dns={'namespaceSelector':{'matchLabels':{NS:'kube-system'}},'podSelector':{'matchLabels':{'k8s-app':'kube-dns'}}}
    select={'app.kubernetes.io/instance':REL,'app.kubernetes.io/component':'admission-controller'}
    need(api and acr and master,'destinations')
    return {'apiVersion':'networking.k8s.io/v1','kind':'NetworkPolicy','metadata':meta(REL,SYS),
        'spec':{'podSelector':{'matchLabels':select},'policyTypes':['Ingress','Egress'],
           'ingress':[{'from':[peer(ip,'master') for ip in master],'ports':[{'protocol':'TCP','port':9443}]}],
           'egress':[{'to':[dns],'ports':[{'port':53,'protocol':p} for p in ('TCP','UDP')]},
                     {'to':[peer(ip,'api') for ip in api]+[peer(ip,'acr') for ip in acr],
                      'ports':[{'protocol':'TCP','port':443}]}]}}


def rule(g,res,verbs,names=None):
    x={'apiGroups':[g],'resources':res.split(),'verbs':verbs}
    if names:x['resourceNames']=names
    return x


def limit(objs,netpol):
    def get(k,name):
        obj,=(o for o in objs if o['kind']==k and o['metadata']['name']==name)
        return obj
    need(sum(o['kind']=='CustomResourceDefinition' for o in objs)==22,'CRD count')
    cm=get('ConfigMap',REL)['data']
    e=json.loads(cm['webhooks'])['namespaceSelector']['matchExpressions']
    need({'key':NS,'operator':'In','values':[LAB]} in e and 'webhookAnnotations' not in cm,'scope')
    dep=get('Deployment',SA)['spec']['template']
    match=netpol['spec']['podSelector']['matchLabels']
    need(all(dep['metadata']['labels'][k]==v for k,v in match.items()),'network labels')
    need(dep['spec']['serviceAccountName']==SA and not dep['spec'].get('imagePullSecrets'),'sa')
    images={c['image'] for t in ('containers','initContainers') for c in dep['spec'][t]}
    need(images=={'reg.kyverno.io/kyverno/'+i+':v1.20.0' for i in ('kyverno','kyvernopre')},'images')
    pins=json.loads((BASE/'images.json').read_bytes())
    for ctr in dep['spec']['containers']+dep['spec']['initContainers']:
        img=ctr['image'].split(':')[0]
        pin=pins[img.split('/')[-1]]['amd64']
        need(re.fullmatch(r'sha256:[a-f0-9]{64}',pin),'pin')
        ctr['image']=img+'@'+pin
    dep['spec'].setdefault('nodeSelector',{}).update({'kubernetes.io/os':'linux','kubernetes.io/arch':'amd64'})
    role=get('ClusterRole',ROLE)
    role.pop('aggregationRule')
    source=get('ClusterRole',ROLE+':core')['rules']
    wh='validatingwebhookconfigurations mutatingwebhookconfigurations'
    # Kubernetes authorizes create without resourceNames. Updates are limited to Kyverno names.
    role['rules']=[rule(GROUP,wh,['create']),rule(GROUP,wh,['update','patch'],WEB),
                   rule(CRDS,'imagevalidatingpolicies/status',['patch','update'],[POL]),
                   rule('','namespaces',R),rule('authorization.k8s.io','subjectaccessreviews',['create'])]
    for r in source:
        g=r['apiGroups'][0]
        if g in ('','coordination.k8s.io','authorization.k8s.io'):continue
        verbs=[v for v in R if v in r['verbs']]
        if verbs:
            role['rules'].append(rule(g,' '.join(r['resources']),verbs))
    tls=[REL+'-svc.'+SYS+'.svc.kyverno-tls-'+s for s in ('ca','pair')]
    local=get('Role',ROLE)
    local['rules']=[rule('','secrets',R+['create']),rule('','secrets',['patch','update'],tls),
        rule('','configmaps serviceaccounts',R),rule('coordination.k8s.io','leases',R+W),
        rule('apps','deployments',R),rule('','events',W),rule('events.k8s.io','events',W)]
    lab=copy.deepcopy(local)
    lab['metadata']=meta(ROLE,LAB)
    lab['rules']=[
        rule('','events',W),rule('events.k8s.io','events',W)]
    bind=copy.deepcopy(get('RoleBinding',ROLE))
    bind['metadata']=meta(ROLE,LAB)
    parts={'crds':[],'setup':[netpol,lab,bind],'controller':[]}
    for obj in objs:
        k,m=obj['kind'],obj['metadata']
        if k=='ClusterRole' and m['name']!=ROLE:continue
        if k=='Service' and m['name'].endswith('-metrics'):continue
        if k in ('ClusterRoleBinding','RoleBinding'):
            need(obj['subjects']==[{'kind':'ServiceAccount','name':SA,'namespace':SYS}]
                 and obj['roleRef']['name']==ROLE,'binding')
        if k=='CustomResourceDefinition':
            need(m['name'].endswith(('.kyverno.io','.wgpolicyk8s.io')),'unknown CRD')
            part='crds'
        elif k in ('ClusterRole','ClusterRoleBinding'):
            need(m['name']==ROLE,'cluster role')
            part='setup'
        else:
            need(m.get('namespace')==SYS and k in ('Role','RoleBinding','Service','ServiceAccount',
                'Deployment','ConfigMap'),'scope')
            part='controller' if k=='Deployment' else 'setup'
        m.setdefault('labels',{})[TAG]='temporary'
        parts[part].append(obj)
    need(len(parts['controller'])==1,'one controller')
    return parts


def preseed(parts):
    """Pre-create empty lab webhooks. SA cannot create new admission objects."""
    role,=(o for o in parts['setup'] if o['kind']=='ClusterRole')
    role['rules']=[r for r in role['rules'] if r['apiGroups']!=[GROUP] or not set(r['verbs'])&set(W)]
    for family,stems in [('Validating',['policy','resource']),('Mutating',['policy','resource','verify'])]:
        kind=family+'WebhookConfiguration'
        names=['kyverno-'+s+'-'+family.lower()+'-webhook-cfg' for s in stems]
        need(set(names)<=set(WEB),'names')
        role['rules'].append(rule(GROUP,kind.lower()+'s',['update','patch'],names))
        for name in names:
            parts['setup'].append(dict(apiVersion=GROUP+'/v1',kind=kind,
                metadata={'name':name,'labels':{TAG:'temporary'}},webhooks=[]))


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--kube',required=True)
    for name in ('api','acr','master'):
        p.add_argument('--'+name,action='append',required=True)
    p.add_argument('--out',required=True)
    p.add_argument('--preseed',action='store_true')
    args=p.parse_args()
    need(re.fullmatch('[a-z0-9-]{1,32}',args.out),'output name')
    parts=limit(chart(args.kube),net(args.api,args.acr,args.master))
    if args.preseed:preseed(parts)
    out=SCRATCH/args.out
    out.mkdir(mode=0o700)
    for name,items in parts.items():
        b=json.dumps(dict(apiVersion='v1',kind='List',items=items),separators=(',',':')).encode()
        z=gzip.compress(b,compresslevel=9,mtime=0)
        (out/(name+'.json')).write_bytes(b)
        (out/(name+'.json.gz')).write_bytes(z)
        print(name,len(items),len(z),hashlib.sha256(b).hexdigest())


if __name__=='__main__':main()
