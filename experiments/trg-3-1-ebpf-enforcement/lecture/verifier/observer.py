"""Observateur de l'API native. TLS avec CA montée. Quatre GET fixes, aucune redirection."""
import http.client
import os
import ssl
import sys
import threading
import time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from evidence import Journal, NS, ROLES, clock, need, parse, read_plan, until

ACCOUNT=Path('/var/run/secrets/kubernetes.io/serviceaccount')
KEYS=('state','generation','assessmentUID','workloadUID','image','expiresAt','decidedAt','operational','backend')

def resource(p,role):
    if role=='decision':
        return 'trg31-protected','configmaps','trg31-decision'
    return ('trg31-protected' if role=='target' else 'trg31-controls'),'pods',p['peers'][role]['name']

def project(item,ns,kind,name):
    meta=item['metadata']
    need(item['apiVersion']=='v1'and meta['namespace']==ns and meta['name']==name,'object')
    result={'uid':meta['uid'],'rv':meta['resourceVersion'],'deleting':bool(meta.get('deletionTimestamp'))}
    if kind=='configmaps':
        need(item['kind']=='ConfigMap','kind')
        result['decision']={k:item.get('data',{}).get(k)for k in KEYS}
    else:
        need(item['kind']=='Pod','kind')
        status=item['status']
        ctr,=status['containerStatuses']
        spec,=item['spec']['containers']
        result.update(node=item['spec']['nodeName'],ip=status.get('podIP'),container_id=ctr.get('containerID'),
                      image=spec['image'],image_id=ctr.get('imageID'),phase=status.get('phase'),ready=ctr.get('ready'),
                      restarts=ctr['restartCount'],running='running'in ctr['state'])
    return result

def poll(p,role,j,ctx):
    ns,kind,name=resource(p,role)
    path='/api/v1/namespaces/'+ns+'/'+kind+'/'+name
    c=None
    for seq in range(p['duration_s']*2+1):
        due=j.at+seq*NS//2
        until(due)
        start=clock()
        code=None
        data=None
        err=None
        try:
            if c is None:
                c=http.client.HTTPSConnection('kubernetes.default.svc',443,timeout=.4,context=ctx)
            tok=(ACCOUNT/'token').read_text(encoding='ascii').strip()
            c.request('GET',path,headers={'Accept':'application/json','Authorization':'Bearer '+tok})
            response=c.getresponse()
            code=response.status
            body=response.read(1024*1024+1)
            need(len(body)<=1024*1024,'body')
            if code==200:
                data=project(parse(body),ns,kind,name)
            else:
                err='http'
        except Exception as exc:
            err=type(exc).__name__
            if c:
                c.close()
                c=None
        j.write('sample',resource=role,namespace=ns,name=name,seq=seq,due=due,start=start,end=clock(),
                code=code,error=err,object=data)
    if c:
        c.close()

def main():
    p=read_plan()
    need(p['namespace']=='trg31-protected','namespace')
    ctx=ssl.create_default_context(cafile=str(ACCOUNT/'ca.crt'))
    j=Journal(p,'observer')
    need(j.at>time.monotonic_ns(),'late_observer')
    tasks=[threading.Thread(target=poll,args=(p,role,j,ctx))for role in ('decision',)+ROLES]
    for t in tasks:t.start()
    for t in tasks:t.join()
    j.close()
    if os.environ.get('TRG31_HOLD')=='1':
        time.sleep(600)

if __name__=='__main__':
    try:
        main()
    except Exception as exc:
        print(type(exc).__name__,file=sys.stderr)
        sys.exit(3)

