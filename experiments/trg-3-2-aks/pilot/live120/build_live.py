"""Private offline rendering. Signed scopes stay C02/C09. Only technical templates at zero are patched."""
import argparse,copy,hashlib,json,re,sys,types
from pathlib import Path
HERE=Path(__file__).resolve().parent
P=HERE.parent
OLD=P/'renewal120'
sys.path.insert(0,str(HERE))
sys.path.insert(0,str(OLD))
import launch10 as a
from launch10 import prep,packed,write,need,one,segment,sha,mod
m=a.m
read=a.r.read
A='trg32-pilot-c-02'
B=a.C09
def tag(n):return 'trg32-pilot-c-%02d'%n
def scope(n):return A if n==11 else B
def get(work,n,key):
    pin=read(HERE/'anchors.json')[str(n)][key]
    data=(work/(tag(21-n)+'-run')/key).read_bytes()
    need(sha(data)==pin,'prior input '+key)
    return data
def text(work,n,key):return get(work,n,key).decode().replace('\r\n','\n')
def payload(work,n,key):return json.loads(get(work,n,key))
def parts(n):
    need(n in (11,12),'scope')
    s=prep.pinned(P/'direct/parts.py','adad86e98075acbd03922908d22cee8eaaebca647c5c84a2441298152ebf6d7a')
    s=one(s,"r['name']==RUN+'-archive-'",f"r['name']=='{tag(n)}-archive-'")
    return mod(P/'direct/parts.py',s.replace(A,scope(n)))
def scripts(work,n,generation):
    two=n==12
    orig=tag(21-n)
    start=text(work,n,'start.sh')
    t=text(work,11,'start.sh')
    check=(HERE/'check.sh').read_text()
    guard=check[check.index('# BEGIN PEER'):check.index('# END PEER')]
    prefix=t[t.index('bash check.sh'):t.index('stage=placement')]
    if two:prefix=prefix.replace('trg31-probes','trg31-probes-b')
    activate=text(work,12,'start.sh')
    activate=activate[activate.index('activate(){'):activate.index('stage=rights')]
    if not two:activate=activate.replace('target-b','target')
    start=segment(start,'sha256sum --quiet -c RETRY_SHA256SUMS\n','stage=rights',
       'sha256sum --quiet -c RETRY_SHA256SUMS\n'+prefix+'stage=placement\n'+(HERE/'stage.sh').read_text()+'\n'+activate)
    if two:
        newauth=t[t.index('.Generation>($p[0]'):t.index('(.Generation|tostring)')]
        start=segment(start,'.Generation>0 and .State=="TRUSTED"','(.Generation|tostring)',newauth)
    start=segment(start,'stage=activate\n','scope\nsame_guard\nactivate target',
                  'stage=activate\n'+guard+'guard_host sibling sibling\n')
    start=start[:start.index('activate observer\n')]+ 'activate observer\nguard_host sibling sibling\nstage=activated\n'
    att=one(text(work,n,'attach.sh'),'["'+orig+'"]','["'+tag(n)+'"]')
    d=text(work,n,'drive120.sh' if two else 'drive.sh')
    d=one(d,'run:"'+orig+'"','run:"'+tag(n)+'"')
    d=one(d,'duration_s:192','duration_s:216')
    d=d[:d.index('stage=withdrawal\n')]+(HERE/'issue.sh').read_text().replace('CHANNEL','trg31-decision'+('-b' if two else ''))
    cap=text(work,n,'capture120.sh' if two else 'capture.sh')
    cap=one(one(cap,'duration_s"]==192','duration_s"]==216'),'1e-9+197','1e-9+221')
    part=text(work,n,'read-part.sh')
    name='$run' if two else orig
    cap=one(cap,'name='+name+'-archive-','name='+tag(n)+'-archive-')
    part=one(part,'name='+name+'-archive-','name='+tag(n)+'-archive-')
    part=one(part,'--arg run "'+name+'" --argjson index','--arg run "'+tag(n)+'" --argjson index')
    ps=text(work,11,'Steps10.ps1')
    ps=ps.replace('pilot\'/\'renewal120','pilot\'/\'live120').replace('import launch10','import launch').replace('launch10.make(10)[2]',f'launch.parts({n})')
    ps=ps.replace(A,scope(n)).replace(a.C10,tag(n)).replace('C10',f'C{n}').replace('Trg10',f'Trg{n}').replace('TRG10',f'TRG{n}').replace(' -ne 233',' -ne '+str(generation)).replace("'renewal120'","'live120'")
    # The transport uses only the standard library, unlike the signing/validation pass.
    ps=one(ps,'    import launch\n    m=launch.parts('+str(n)+')','    import transport\n    m=transport.parts('+str(n)+')')
    return {k:v.encode() for k,v in [('check.sh',check),('start.sh',start),('drive.sh',d),
          ('attach.sh',att),('capture.sh',cap),('read-part.sh',part),(f'Steps{n}.ps1',ps)]}
def image(digest):
    need(re.fullmatch(r'[a-z0-9]{5,50}\.azurecr\.io/trg/[a-z0-9-]+@sha256:[0-9a-f]{64}',digest),'immutable image')
    return digest
def identity(work,n,copies,host):
    i=21-n
    d=work/(tag(i)+'-run')
    raw=(d/'reassembled/capture.tgz').read_bytes()
    need(sha(raw)==copies[0]==copies[1],'parent dual read')
    f=a.make()[2] if i==10 else m.l.parts()
    files=f.unpack(raw)
    f.identify(files)
    need(all((d/'reassembled/capture'/k).read_bytes()==v for k,v in files.items()),'unpacked ancestor')
    obj=lambda k:json.loads(files[k+'.json'])
    c,i0=[payload(work,n,k+'.json') for k in ('settings','inventory')]
    p=payload(work,n,'prefix.json')
    need(obj('settings')==c and i0==obj('inventory') and obj('plan')['run']==tag(i),'scope')
    j=obj('journal')
    if n==11:
        import recovery_verify as rv
        summary=rv.chain(c,i0,p,rv.read_commits(d/'reassembled/capture/controller.jsonl'),j)
    else:summary=m.chain(c,i0,p,list(m.q.old.read_commits(d/'reassembled/capture/controller.jsonl')),j)
    need(summary['state']=='REVOKED' and i0['journal_uid']==j['metadata']['uid'],'withdrawn')
    pin=lambda o:dict(uid=o['metadata']['uid'],rv=o['metadata']['resourceVersion'],data=o['data'])
    local=[]
    for name in ('trg31-anchor','trg31-decision'):
        o=obj(name)
        need(o['metadata']['name']==name+('-b' if n==12 else ''),'local name')
        local.append(dict(name=o['metadata']['name'],**pin(o)))
    need(local[0]['data']['record']==j['data']['record'] and local[1]['data']['state']=='REVOKED' and
         local[1]['data']['operational']=='applied','denied')
    policies=[]
    for name in ('np','cnp'):
        o=obj(name);md=o['metadata']
        need(md['ownerReferences'][0]['uid']==i0['assessment_uid'],'policy owner')
        policies.append(dict(name=md['name'],uid=md['uid'],owners=md['ownerReferences'],labels=md['labels'],spec=o['spec']))
    ata=obj('assessment')
    need(ata['metadata']['uid']==i0['assessment_uid'] and ata['status']['trustState']=='REVOKED','assessment')
    probes={ns:read(d/('log-drive' if n==11 else 'log-drive120')/(ns+'.json')) for ns in ('trg31-controls','trg31-protected','trg31-system')}
    before={v['ns']:v for v in p['probes']} if n==11 else p['probes']
    need(all(probes[k]['uid']==before[k]['uid'] and probes[k]['rv']!=before[k]['rv'] for k in probes),'projections')
    pair=dict(journal=pin(j),local=local,policies=policies,uid=i0['workload_uid'],scope=i0['run'],
              target='target'+('-b' if n==12 else ''),assessment=ata['metadata']['name'],
              project='trg31-probes'+('-b' if n==12 else ''),template=host,archive=copies[0],
              ata=dict(uid=i0['assessment_uid'],spec=ata['spec'],generation=ata['metadata']['generation']))
    return c,i0,pair,probes,files['plan.json'].decode().rstrip('\n'),obj('target')['metadata']['uid']
C09SHA='3c32a3b983fb734a340e06fc05c7119aec8ff0ab0c70365cd68f1d6c4610d8ba'
TECH=('client','controller','observer','source','webhook','witness')
def state(work,n,prior,agent,controller,peer=None):
    s=payload(work,12,'stage.json')
    b=payload(work,12,'prefix.json')['deployed']
    h=payload(work,11,'basis.json')
    cfg,inv,live,probes,plan,uid=identity(work,11,prior,h['template'])
    alt,bi,second,bp,planb,buid=identity(work,12,[C09SHA,C09SHA],b['target-b']['spec']['template'])
    need(inv['nodes']==bi['nodes'][::-1] and inv['boots']==bi['boots'][::-1] and
        all(inv[k]==bi[k] for k in ('cluster_uid','controls_uid','system_uid','namespace_uid')) and
        all(inv[k]!=bi[k] for k in ('journal_uid','assessment_uid','workload_uid')),'sibling scope')
    base={'target':dict(owner=A,ns='trg31-protected',uid=inv['workload_uid'],template=h['template']),
        'target-b':dict(owner=B,**b['target-b'])}
    for k in TECH:
        old,=[o['value'] for o in s[k]['patch'] if o['op']=='test' and o['path']=='/spec']
        spec=dict(uid=b[k]['uid'],ns=b[k]['ns'],spec=old,owner=A)
        check=copy.deepcopy(old)
        check['template']['spec']['nodeSelector']['kubernetes.io/hostname']=''
        need(sha(packed(check))==h['spec_sha256'][k],'parent template '+k)
        base[k]=spec
    dest={k:{l:copy.deepcopy((base if n==11 else b)[k][l]) for l in ('uid','ns','spec')} for k in TECH}
    priorpods=payload(work,11,'retry.json')['prior_pods']
    need(uid!=buid and uid not in priorpods and buid not in priorpods,'prior target')
    priorpods=priorpods+[buid,uid]
    if n==12:
        from peer import prior11
        live,c11uid=prior11(work,prior,peer,live,inv)
        priorpods=priorpods[:-1]+[uid,c11uid,buid]
        # Prior pod is the immediate predecessor on the same host only once.
        priorpods=list(dict.fromkeys([x for x in priorpods if x!=buid]))+[buid]
        cfg,inv,live,probes,plan,second=alt,bi,second,bp,planb,live
    need(len(priorpods)==len(set(priorpods))==(6 if n==11 else 7),'prior bindings')
    old=cfg['images']
    reg=old['agent'].split('/')[0]
    need(all(image(k).split('/')[0]==reg for k in (agent,controller)) and agent!=controller and
         agent!=old['agent'] and controller!=old['controller'],'registry, prior image or distinct agent')
    updated=copy.deepcopy(cfg)
    updated['images'].update(controller=controller,agent=agent)
    ctr,=dest['controller']['spec']['template']['spec']['containers']
    need(ctr['image']==old['controller'] and ctr['command']==['/operator32'],'prior controller')
    ctr['image']=controller
    basis=dict(base=base,next=dest,own=live,sibling=second,plan=plan,journal=live['journal'],
        probes=probes,original_target_sha256=h['spec_sha256']['target'])
    orig=tag(21-n)
    record=live['journal']['data']['record']
    lineage=dict(scope=scope(n),attempt=tag(n),continuation_of=orig,retry_of=None,revision='live120',
        agent=agent,controller=controller,journal_uid=inv['journal_uid'],prior_agent=old['agent'],prior_controller=old['controller'],
        prior_record_sha256=sha(record.encode()),prior_generation=json.loads(record)['Generation'],prior_pod=priorpods[-1],
        previous_rv=live['journal']['rv'],prior_pods=priorpods,prior_pins='retained-not-certified',
        prior_capture_sha256=live['archive'],sibling_archive=second['archive'],copies10=prior,copies11=peer,
        prior_retry_sha256=sha(get(work,n,'retry.json')))
    extras={k:get(work,n,k) for k in ('10-rights.json','30-guard.json','60-witness.json')}
    doc=payload(work,n,'50-control.json')
    ctr,=doc['items'][0]['spec']['template']['spec']['containers']
    need(ctr['image']==old['controller'],'control')
    ctr['image']=controller
    extras['50-control.json']=packed(doc)
    at=payload(work,n,'agent-template.json')
    for item in at['items']:
        binary,=item['spec']['containers']
        e,=[z for z in binary['env'] if z['name']=='TRG32_RUN']
        need(e['value']==orig and binary['image']==old['agent'],'guard template')
        e['value']=tag(n)
        binary['image']=agent
    extras['agent-template.json']=packed(at)
    extras.update({'settings.json':packed(updated),'inventory.json':packed(inv),
      'basis.json':packed(basis),'predecessor.json':packed(lineage)},**scripts(work,n,lineage['prior_generation']))
    return extras
def number(d):
    need(d.name in (tag(11)+'-run',tag(12)+'-run'),'private directory')
    return int(d.name[-6:-4])
def validate(d):
    n=number(d)
    t=read(d/'predecessor.json')
    extra=state(d.parent,n,t['copies10'],t['agent'],t['controller'],t['copies11'])
    need(all((d/k).read_bytes()==v for k,v in extra.items()),'immutable scripts')
    c,i,b,p=[read(d/(x+'.json')) for x in ('settings','inventory','basis','prefix')]
    own=b['own'];target=own['target']
    need(p['run']==i['run']==c['run']==scope(n) and p['kind']=='prefix-32-quiesced-v1' and
        p['inventory']==i and p['journal']==b['journal']==own['journal'] and p['local']==own['local'] and
        p['ata']['uid']==i['assessment_uid'] and p['ata']['generation']==own['ata']['generation'] and
        p['ata']['status']['trustState']=='REVOKED' and p['ata']['status']['observedGeneration']==p['ata']['generation'] and
        p['probes']==[dict(ns=ns,**b['probes'][ns]) for ns in sorted(b['probes'])] and
        [x['name'] for x in p['deployments']]==sorted(list(TECH)+[target]) and
        all(b['base'][x['name']]['uid']==x['uid'] and b['base'][x['name']]['ns']==x['ns'] and x['rv'] and
            x['generation']>0 for x in p['deployments']) and
        set(p['deployed'])==set(TECH)|{target} and all(p['deployed'][k]==b['next'][k] for k in TECH),'prefix mismatch')
    pin=p['deployed'][target]
    need(pin['uid']==i['workload_uid'] and pin['ns']=='trg31-protected' and
         pin['spec']['template']==own['template'] and pin['spec']['replicas']==0,'projection')
    orig=copy.deepcopy(pin['spec'])
    orig['template']['spec']['nodeSelector']['kubernetes.io/hostname']=''
    need(sha(packed(orig))==b['original_target_sha256'] if n==11 else pin['spec']==b['base'][target]['spec'],'protected spec')
    return c,i,p,dict(t,prefix_sha256=sha((d/'prefix.json').read_bytes()))
def bound(d):
    c,i,p,t=validate(d)
    retry=packed(t)
    names=['settings.json','inventory.json','prefix.json','basis.json','retry.json','check.sh','10-rights.json',
           '30-guard.json','50-control.json','60-witness.json','agent-template.json','attach.sh','start.sh']
    sums=''.join(sha(retry if k=='retry.json' else (d/k).read_bytes())+'  '+k+'\n' for k in sorted(names)).encode()
    return {'retry.json':retry,'RETRY_SHA256SUMS':sums}
def main():
    cli=argparse.ArgumentParser()
    cli.add_argument('stage',choices=('seed','bind','assemble'))
    cli.add_argument('directory',type=Path)
    cli.add_argument('--copies10',nargs=2)
    cli.add_argument('--copies11',nargs=2)
    cli.add_argument('--agent')
    cli.add_argument('--controller')
    args=cli.parse_args()
    d=args.directory.resolve()
    n=number(d)
    if args.stage=='seed':
        need(args.copies10 and args.agent and args.controller and bool(args.copies11)==(n==12),'inputs')
        docs=state(d.parent,n,args.copies10,args.agent,args.controller,args.copies11)
        d.mkdir(mode=0o700,parents=False,exist_ok=False)
        write(d,docs)
        print('Seed verified for C'+str(n))
    elif args.stage=='bind':
        write(d,bound(d))
        print(sha((d/'prefix.json').read_bytes()))
    else:
        print(parts(n).process(d/'parts',d/'reassembled'))
if __name__=='__main__':main()
