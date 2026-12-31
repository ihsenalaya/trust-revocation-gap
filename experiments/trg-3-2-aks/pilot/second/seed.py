"""Generate read-only checks and a six-object reservation for a separate, zero-replica scope."""
import argparse
from pathlib import Path
import sys
import os
import json
from datetime import datetime, timezone, timedelta
from cryptography import x509
import base64

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import prepare as m
from prepare import r,need,RUN,OLD,PLAN,TARGET,ATA,PEERS
import build


def packed(x):
    return json.dumps(x,sort_keys=True,separators=(',',':'),allow_nan=False).encode()+b'\n'


def save(out,raw):
    out.mkdir(mode=0o700,parents=False,exist_ok=False)
    for k,b in raw.items():
        with (out/k).open('xb') as f:
            f.write(b)


def source(p):
    need(p.is_file() and not p.is_symlink(),'source file')
    return p.read_bytes().replace(b'\r\n',b'\n')


def once(s,old,new):
    need(s.count(old)==1,'template mismatch '+old[:35])
    return s.replace(old,new)


def ancestor(d,previous=None):
    c,i,ids,access=m.baseline(d)
    prior=r.read(d/'basis.json')
    old=prior['journal']
    # Preserve the last known independent boundary including prior Pod UIDs.
    need(r.sha((d/'predecessor.json').read_bytes())=='501071764483062f0864d98f989ff55a5728292c49f00de01b67dd3983121083','prior Pod list')
    targets=r.read(d/'predecessor.json')['prior_pods']
    need(targets and len(set(targets))==len(targets) and
         all(m.re.fullmatch(r.UID,x) for x in targets),'prior targets')
    cert=x509.load_pem_x509_certificate(base64.b64decode(c['webhook_ca'],validate=True))
    now=datetime.now(timezone.utc)
    expiry=cert.not_valid_after_utc if hasattr(cert,'not_valid_after_utc') else cert.not_valid_after.replace(tzinfo=timezone.utc)
    need(now+timedelta(minutes=30)<expiry,'renewal required for the TLS authority')
    evidence=None
    if previous:
        sys.path.insert(0,str(HERE.parent/'direct'))
        from recovery_verify import chain,read_commits
        import parts
        raw=parts.read(d/'reassembled'/'capture.tgz',16*1024*1024)
        need(r.sha(raw)==previous[0]==previous[1],'unverified C08 archive')
        evidence=r.sha(raw)
        files=parts.unpack(raw)
        parts.identify(files)
        cap=d/'reassembled'/'capture'
        need(all(parts.read(cap/k,len(b)+1)==b for k,b in files.items()),'C08 archive extraction')
        obj=lambda name:parts.load(files[name+'.json'])
        need(obj('settings')==c and obj('inventory')==i and obj('plan')['run']=='trg32-pilot-c-08','C08 scope')
        j=obj('journal')
        summary=chain(c,i,prior,read_commits(cap/'controller.jsonl'),j)
        need(summary['state']=='REVOKED' and summary['initial_generation']==197,'prior withdrawal')
        prior['journal']=dict(uid=j['metadata']['uid'],rv=j['metadata']['resourceVersion'],data=j['data'])
        for data in prior['local']:
            o=obj(data['name'])
            need(o['metadata']['uid']==data['uid'],'changed local anchor')
            data.update(rv=o['metadata']['resourceVersion'],data=o['data'])
        need(obj('trg31-anchor')['data']['record']==j['data']['record'] and
             obj('trg31-decision')['data']['state']=='REVOKED' and
             obj('assessment')['metadata']['uid']==i['assessment_uid'] and
             obj('assessment')['spec']==prior['ata']['spec'],'prior scope drift')
        prior['policies']=[]
        for name in ('np','cnp'):
            o=obj(name)
            md=o['metadata']
            prior['policies'].append(dict(name=md['name'],uid=md['uid'],owners=md['ownerReferences'],
                                          labels=md['labels'],spec=o['spec']))
        prior['plan']=files['plan.json'].decode().rstrip('\n')
        for ns,x in prior['probes'].items():
            live=r.read(d/'log-drive'/(ns+'.json'))
            need(live['uid']==x['uid'] and live['rv']!=x['rv'],'stale probe')
            x.update(rv=live['rv'])
        targets=targets+[obj('target')['metadata']['uid']]
    return c,i,ids,access,prior,targets,evidence


def seed(reference,images,previous):
    c,i,ids,rights,b,targets,archive=ancestor(reference,previous)
    projected=m.settings(c,images)
    docs=m.opening(projected,rights)
    rows={k:source(reference/k) for k in ('inventory.json','settings.json','check.sh','10-rights.json')}
    rows['basis.json']=packed(b) if previous else (reference/'basis.json').read_bytes()
    generation=json.loads(b['journal']['data']['record'])['Generation']
    scope=source(HERE/'scope.sh').decode()
    if previous:
        digest='99d899770b29ea19546c0a8c38f4f908e931bf39c2d251e862d3d9aa28af9998'
        need(r.sha(rows['check.sh'])==digest,'C08 check drift')
        projection=once(rows['check.sh'].decode(),'.Generation==197','.Generation=='+str(generation))
        projection=once(projection,'.plan=="{}"','(.plan|fromjson|.run=="trg32-pilot-c-08")')
        rows['check.sh']=projection.encode()
        scope=once(scope,digest,r.sha(rows['check.sh']))
    scope=once(scope,m.PINS['basis'],r.sha(rows['basis.json']))
    scope=once(scope,'.Generation==197','.Generation=='+str(generation))
    rows['scope.sh']=scope.encode()
    rows['reserve.sh']=source(HERE/'reserve.sh')
    rows['create-only.json']=packed(docs['create-only'])
    rows['SEED_SHA256SUMS']=build.sums(rows)
    rows['request.json']=packed(dict(images=images,scope=RUN,prior_archive=archive,
                                     prior_generation=generation,prior_pods=targets))
    return rows


if __name__=='__main__':
    os.umask(0o077)
    opt=argparse.ArgumentParser(description=__doc__)
    opt.add_argument('--reference',type=Path,required=True)
    opt.add_argument('--images',type=Path,required=True)
    opt.add_argument('--previous',nargs=2)
    opt.add_argument('--out',type=Path,required=True)
    args=opt.parse_args()
    data=seed(args.reference,r.read(args.images),args.previous)
    save(args.out,data)
    print('reservation attachments:',*(k for k in data if k!='request.json'))
