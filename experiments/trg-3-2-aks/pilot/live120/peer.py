"""Use A only as a verified, inactive sibling of B."""
import pathlib,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
import build_live as l
from build_live import read,need,tag,sha
def prior11(work,prior,peer,live,inv):
    d=work/(tag(11)+'-run')
    cfg,i,p,t=l.validate(d)
    need(i==inv and p['journal']==live['journal'] and t['copies10']==prior and
         all((d/k).read_bytes()==v for k,v in l.bound(d).items()),'A predecessor')
    raw=(d/'reassembled/capture.tgz').read_bytes()
    need(sha(raw)==peer[0]==peer[1],'unverified A')
    m=l.parts(11)
    f=m.unpack(raw)
    m.identify(f)
    need(all((d/'reassembled/capture'/k).read_bytes()==v for k,v in f.items()),'altered A archive')
    get=lambda n:m.load(f[n+'.json'])
    j=get('journal')
    import recovery_verify as rv
    final=rv.chain(cfg,i,p,rv.read_commits(d/'reassembled/capture/controller.jsonl'),j)
    need(final['state']=='REVOKED' and get('inventory')==i and get('settings')==cfg and
         get('plan')['run']==tag(11) and j['metadata']['uid']==i['journal_uid'],'A signed withdrawal')
    end=dict(uid=i['journal_uid'],rv=j['metadata']['resourceVersion'],data=j['data'])
    restored=read(d/'restored-live.json')
    need(read(d/'end.json')==end and restored['prefix_sha256']==sha((d/'prefix.json').read_bytes()) and
         {v['name']:v['uid'] for v in restored['restored']}=={k:p['deployed'][k]['uid'] for k in l.TECH},'A restore')
    live.update(archive=sha(raw),journal=end,policies=[])
    for k in ('np','cnp'):
        v=get(k);md=v['metadata']
        need(md['uid']==get('trg31-anchor')['metadata']['annotations']['trg31.io/'+k+'-uid'] and
             md['ownerReferences'][0]['uid']==i['assessment_uid'],'A denial')
        live['policies'].append(dict(name=md['name'],uid=md['uid'],owners=md['ownerReferences'],labels=md['labels'],spec=v['spec']))
    for k in live['local']:
        o=get(k['name'])
        need(k['uid']==o['metadata']['uid'],'A local')
        k.update(data=o['data'],rv=o['metadata']['resourceVersion'])
    need(get('assessment')['spec']==live['ata']['spec'] and get('assessment')['status']['trustState']=='REVOKED'
         and get('trg31-anchor')['data']['record']==j['data']['record'] and get('trg31-decision')['data']['operational']=='applied'
         and get('trg31-decision')['data']['state']=='REVOKED','A immutable identity')
    return live,get('target')['metadata']['uid']
