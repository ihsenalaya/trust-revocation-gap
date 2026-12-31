"""C14/C15 closure. Signed final withdrawal and two archived copies required."""
from pathlib import Path
import argparse,sys,json,types,re
sys.path.insert(0,str(Path(__file__).resolve().parent))
import bound as b
from bound import source,tag,suffix,need,old,one,sha,P,read

def module(n):
    # Specialise C09 for a new journal. A and B have their own signed identities.
    run=tag(n)
    body=source('second/withdraw.py')
    body=body.replace("renewal2-independent","renewal3-idle")
    body=body.replace("target-b","target"+suffix(n)).replace("assessment-b","assessment"+suffix(n))
    body=one(body,"and prior_count in (3,4)","and prior_count>=1")
    body=one(body,"/trg/second-agent@sha256:","/trg/[a-z0-9-]+@sha256:")
    body=one(body,"parts=l.parts()","parts=loader.parts("+str(n)+")")
    body=one(body,"v=module(HERE/'replay.py',source(HERE/'replay.py'))","v=verified")
    body=one(body,"inventory=kept(q,cfg['images']['agent'],len(req['prior_pods']))",
             "inventory=retained(q,cfg['images']['agent'],req,d)")
    # The paths to files are pinned by the unmodified C09 module.
    m=old.mod(P/'second/withdraw.py',body)
    m.RUN=run
    m.verified=b.signed(n)
    return m

def targets(n):
    return {'target':old.A,'target-b':old.B,**({'target-i14':tag(14)} if n==15 else {})}

def native(m,n,k):
    src=m.native(k).decode()
    if k=='close-snapshot.sh':
        # Include the old zero-replica Deployments as well as their inactive ReplicaSets.
        owners=json.dumps(sorted(set(targets(n).values())),separators=(',',':'))
        src=one(src,'.kind=="Deployment" and .metadata.labels["trg32.io/pilot"]=="'+old.A+'"',
            '.kind=="Deployment" and (.metadata.labels["trg32.io/pilot"] as $x|('+owners+'|index($x))!=null)')
    return src.encode()

def retained(m,n,q,img,req,d):
    # An empty unique state root at opening means zero inherited names on this mount.
    refs=req['prior_pods']
    need(len(set(refs))==len(refs)>0 and refs[-1]==req['prior_pod'],'prior Pods')
    paths=m.kept(q,img,len(refs))
    previous=read(d/'basis.json')['deployments']
    peers=targets(n)
    known={x['name']:{'uid':x['uid'],'owner':peers[x['name']]} for x in previous if x['name'] in peers}
    need(set(known)==set(peers) and len({x['uid'] for x in known.values()})==len(peers)
         and all(re.fullmatch('[a-f0-9-]{36}',x['uid']) for x in known.values()),'prior Deployments')
    for k in ('inspect.sh','access.sh'):
        s=paths[k].decode().replace('inventory09','inventory'+str(n)).replace('C09 retained','C'+str(n)+' retained')
        if k=='inspect.sh':
            s=one(s,'"/var/lib/trg32/"+$ns','"/var/lib/trg32/"+$run')
        # Require a bijection between known inactive Deployments and the previous identities.
        start=s.index(' [.[]|select(.kind=="Deployment" and .name=="target" and .replicas==0')
        end=s.index(' [.[]|select(.kind=="ReplicaSet" and .owner[0].uid==$i[0].workload_uid)]',start)
        check=' '+json.dumps(known,sort_keys=True,separators=(',',':'))+''' as $past |
 [.[]|select(.kind=="Deployment" and .uid!=$i[0].workload_uid)] as $other |
 select(($other|map(.name)|sort)==($past|keys) and all($other[];
  .replicas==0 and (.ready//0)==0 and .deleted==null and .labels["trg32.io/pilot"]==$past[.name].owner and
  .uid==$past[.name].uid))|
 select(all(.[]|select(.kind=="ReplicaSet" and .owner[0].uid!=$i[0].workload_uid);
  .deleted==null and .replicas==0 and (.ready//0)==0 and (.owner|length)==1 and
  .owner[0].kind=="Deployment" and .owner[0].controller==true and
  .owner[0].uid!=null and .owner[0].uid==$past[.owner[0].name].uid))|
'''
        s=s[:start]+check+s[end:]
        paths[k]=s.encode()
    return paths

def helper(n,loader):
    m=module(n)
    m.loader=loader
    m.retained=lambda q,img,req,d:retained(m,n,q,img,req,d)
    q=m.helper()
    q.native=lambda d,k,attempt:native(m,n,k)
    inner=q.private
    def verify(d,cluster,copies):
        need(loader.number(d)==n,'wrong target')
        c,i,p,t=loader.validate(d)
        b.identity(n,c,i,p,t)
        need(all((d/k).read_bytes()==v for k,v in loader.bound(d).items()),'startup evidence')
        return inner(d,cluster,copies)
    q.private=verify
    return q

if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    cli.add_argument('--stage',choices=['snapshot','quiesce','access','inspect','kept'],required=True)
    cli.add_argument('--directory',type=Path,required=True)
    cli.add_argument('--cluster-uid',required=True)
    cli.add_argument('--finish',action='store_true')
    for k in ('copies','snap','retire','inventory'):
        cli.add_argument('--'+k,nargs=2,required=k=='copies',default=[])
    o=cli.parse_args()
    loader=b.loader()
    print(json.dumps(helper(loader.number(o.directory),loader).prepare(o)))
