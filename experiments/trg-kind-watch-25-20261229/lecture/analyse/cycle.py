"""Independent list/watch/list check over aliases. No direct server access."""
import json
from pathlib import Path
def expect(ok,label):
    if not ok:raise ValueError(label)
def verify(a):
    if a['t0'] is None:
        expect(not a.get('cep_chain'),'unexpected lifecycle')
        return
    x=a['cep_chain'];base=x['before'];ids=a['identities']
    pop={v['name']:v for v in ids.values()}
    def index(rows):
        expect(len(rows)==len(pop)==3,'CEP population')
        result={}
        for obj in rows:
            name=obj['name']
            pod=pop[name]
            expect(name not in result and obj['owners']==[dict(name=name,uid=pod['uid'],pod=True)]
                   and obj['namespace']==a['namespace'] and obj['ips']==[pod['ip']]
                   and obj['host'] and obj['attachment'] and type(obj['endpoint']) is int and obj['endpoint']>0 and obj['uid']
                   and obj['deleting'] is False,'CEP track')
            result[name]=obj
        for key in ('uid','attachment'):
            expect(len({o[key] for o in rows})==3,'duplicate CEP')
        return result
    initial=index(base['items'])
    expect(initial==index(x['after']['items']),'CEP replacement')
    rv=base['rv']
    expect(x['watch'] and x['watch'][-1]['end_ns']>=a['stop_ns'],'short watch')
    for w in x['watch']:
        expect(rv and w['rv']==rv and w['start_ns']<=w['end_ns'] and w['rc']==0,'watch gap')
        for e in w['events']:
            rv=e['rv']
            if e['change']=='BOOKMARK':
                expect(e['item'] is None,'bookmark')
            else:
                o=e['item']
                expect(e['change']=='MODIFIED' and o==initial[o['name']],'lifecycle breach')
    for sample in a['liaison']['samples']:
        for name in ('cep','client_cep'):
            ep=sample[name]
            q=initial[ep['name']]
            expect(all(ep[k]==q[k]for k in ('uid','attachment','endpoint','ips','host','namespace','name')),'sample diverges from watch')
    return len(x['watch'])
if __name__=='__main__':
    import sys
    for line in Path(sys.argv[1]).read_bytes().splitlines():
        a=json.loads(line)
        if 'incident' in a:
            sys.path.insert(0,str(Path(__file__).resolve().parent))
            import incident
            incident.check(a)
        else:print(a['id'],verify(a))

