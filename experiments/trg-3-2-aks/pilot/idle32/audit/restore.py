"""Construct verified restoration inputs after a signed terminal withdrawal, offline."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import bound as b
from bound import source,need,sha,read,tag,old,suffix,one
from close_idle import targets

def documents(d):
    loader=b.loader()
    n=loader.number(d)
    run=tag(n)
    c,i,p,t=loader.validate(d)
    b.identity(n,c,i,p,t)
    need(all((d/k).read_bytes()==v for k,v in loader.bound(d).items()),'startup evidence')
    ev=d/'reassembled'/('close-c'+str(n))
    access=[f for f in ev.iterdir() if f.name in ('access.txt','access-kept'+str(n)+'.txt')]
    need(len(access)==1 and not access[0].is_symlink() and access[0].read_bytes().strip()==
         b'verified withdrawal of named permissions; no namespace, journal, state or Secret removed','no access receipt')
    j=read(d/'reassembled/capture/journal.json')
    end=dict(uid=j['metadata']['uid'],rv=j['metadata']['resourceVersion'],data=j['data'])
    final=b.signed(n).signed.verify(end,c,i)
    need(final['Generation']>0 and final['State']=='REVOKED' and end['uid']==i['journal_uid']
         and final['Action']=='quarantine' and j['metadata']['name']==run,'latest withdrawal')
    basis=read(d/'basis.json')
    need(p['prior_state_sha256']==sha((d/'basis.json').read_bytes()) and basis['scope']==run,'baseline')
    base={row['name']:row for row in basis['deployments']}
    tech=set(old.TECH)
    peers=targets(n)
    need(len(base)==len(basis['deployments']) and set(base)==tech|set(peers),'baseline members')
    for key,entry in base.items():
        need(entry['owner']==peers.get(key,old.A) and entry['spec']['replicas']==0,'ownership')
        if key in tech:
            need(p['deployed'][key]['uid']==entry['uid'] and p['deployed'][key]['ns']==entry['ns']
                 and p['deployed'][key]['spec']==dict(entry['spec'],template=p['deployed'][key]['spec']['template']),
                 'only template projected')
    newname='target'+suffix(n)
    base[newname]=dict(p['deployed'][newname],owner=run,name=newname)
    history={x['run']:x['journal'] for x in basis['previous']}
    need(len(history)==len(basis['previous']) and set(history)==set(peers.values()),'prior journals')
    for row in history.values():
        need(row['uid'] and row['rv'] and row['data']['record'] and row['data']['signature'],'prior record')
    history={k:{field:v[field] for field in ('uid','rv','data')} for k,v in history.items()}
    history[run]=end
    state=dict(base=base,journals=history,scope=run,target=newname,
               before_sha256=p['prior_state_sha256'],prefix_sha256=t['prefix_sha256'])
    return {'end.json':old.packed(end),'restore-input.json':old.packed(state)}

def prepare(d):
    for k,data in documents(d).items():
        if not (d/k).exists():old.write(d,{k:data})
        need(not (d/k).is_symlink() and (d/k).read_bytes()==data,'receipt drift')

if __name__=='__main__':prepare(Path(sys.argv[1]))
