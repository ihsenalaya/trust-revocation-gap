"""Independent, local check of the signed boot grant. Does not issue a network verdict."""
import argparse, base64, json, os, re, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import identity as z
from identity import read,need,sha


def verify(p,j,channel):
    c,i=p['settings'],p['inventory']
    run=p['scope']
    need(run in (z.tag(14),z.tag(15)) and c['run']==i['run']==run,'scope')
    suffix='-i'+run[-2:]
    target='target'+suffix
    need(c['images']['probe'].endswith('/trg/'+z.PROBE) and i['workload_uid']==p['deployed'][target]['uid']
         and p['ata']['artifactRef']==c['images']['probe'] and p['ata']['workload']['name']==target
         and p['journal']['uid']==i['journal_uid'] and p['journal']['data']=={'bootstrap':'trg32/v1'}
         and p['evidence']['data']['trustedPublicKeyB64']==c['signer_public'],'image or anchor')
    for o,ns,name in ((j,z.r.SYS,run),(channel,z.r.PRO,'trg31-decision'+suffix)):
        m=o['metadata']
        need(o['kind']=='ConfigMap' and o['apiVersion']=='v1' and m['name']==name and m['namespace']==ns
             and m['resourceVersion'] and not m.get('ownerReferences') and not m.get('deletionTimestamp')
             and not o.get('immutable') and not o.get('binaryData') and re.fullmatch(z.r.UID,m['uid']),'unbound channel')
    need(j['metadata']['uid']==i['journal_uid']!=channel['metadata']['uid']
         and j['metadata']['resourceVersion']!=p['journal']['rv']
         and set(j['data'])=={'record','signature'},'journal identity')
    cfg=dict(ClusterUID=i['cluster_uid'],NamespaceUID=i['namespace_uid'],Namespace=z.r.PRO,
             Workload=target,Image=c['images']['probe'],Backend='C',JournalNamespace=z.r.SYS,
             JournalName=run,JournalUID=i['journal_uid'],PublicKeyB64=c['decision_public'],
             SourceKeyB64=c['signer_public'])
    body=j['data']['record']
    scope=sha(b'TRG32/scope/v1\n'+json.dumps(cfg,separators=(',',':')).encode())
    pub=z.Ed25519PublicKey.from_public_bytes(base64.b64decode(c['decision_public'],validate=True))
    pub.verify(base64.b64decode(j['data']['signature'],validate=True),
               ('TRG32/decision/v1\n'+scope+'\n'+body).encode())
    x=z.parts.load(body)
    b=x['Binding']
    need(x['State']=='TRUSTED' and x['Action']=='' and x['Generation']>0 and x['Version']>0 and
         x['KeyPin']==sha(json.dumps(c['signer_public']).encode()) and
         b['Backend']=='C' and b['Image']==cfg['Image'] and b['WorkloadUID']==i['workload_uid']
         and b['AssessmentUID']==i['assessment_uid'] and re.fullmatch(r'[0-9a-f]{64}',b['SpecHash']),'grant identity')
    q=dict(assessmentUID=i['assessment_uid'],backend='C',decidedAt=x['Decided'],expiresAt=x['Expires'],
           generation=str(x['Generation']),image=b['Image'],operational='applied',state='TRUSTED',workloadUID=i['workload_uid'])
    need(channel['data']==q,'unmatched channel')
    return dict(scope=run,kind='historical-boot-grant-only',generation=x['Generation'],record_sha256=sha(body.encode()))


def check(d):
    p=read(d/'prefix.json')
    t=read(d/'retry.json')
    o=d/'log-start'
    need(p['scope']==d.name.removesuffix('-run')==t['attempt']
         and t['prefix_sha256']==sha((d/'prefix.json').read_bytes()) and t['retry_of'] is None
         and p==read(o/'precheck.json') and t==read(o/'retry.json')
         and read(o/'status.json')=={'run':p['scope'],'stage':'activated','exit':0},'activation linkage')
    return verify(p,read(o/'commit.json'),read(o/'channel.json'))


if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('directory',type=Path)
    print(json.dumps(check(ap.parse_args().directory)))

