"""Generate private C09 scripts. Only templates are read, no cloud or process client."""
from pathlib import Path
from copy import deepcopy
import argparse
import os
import sys
import types
import json
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import seed
from seed import source,once,need,r,m,build,packed,save,OLD,RUN,TARGET,ATA,PLAN
PINS={'start.sh':'5d23ee6f4050b367f32051fafbdfbba8f77c7245ab5d2ff998f95a77e0e82603',
      'attach.sh':'e79635c8979e704dfd70a6dc89c66fe259cd3b7a8fec480b02fa7ec6c60fb626',
      'drive.sh':'9bde9a8a82a351443e20b975e2b4cfeafe38d60ae87e43c3dac377e592594a50',
      'capture.sh':'730eb735365f82ce7116f4dab083e57e6ba1de412d4bdcc3a96abf006d84cac7',
      'read-part.sh':'76d3ed42d048e466a986e2b46e0e701b1387f1dc0f7ae882c0452d8d94e651ad',
      'parts.py':'adad86e98075acbd03922908d22cee8eaaebca647c5c84a2441298152ebf6d7a'}


def template(d,n):
    b=source(d/n)
    need(r.sha(b)==PINS[n],n+' drift')
    return b.decode()


def section(text,start,end,replacement):
    lo=text.index(start)
    hi=text.index(end,lo)
    return once(text,text[lo:hi],replacement+'\n')


def labels(s):
    return once(s,'--arg r "$run" --arg key "$key"','--arg r "'+OLD+'" --arg key "$key"')


def scripts(ref):
    c06=ref.parent/'trg32-pilot-c-06-run'
    direct=HERE.parent/'direct'
    s=labels(template(c06,'start.sh'))
    for a,b in (
        ('  target) space=','  target-b) space='),
        ('"target","witness","client"','"target-b","witness","client"'),
        ('deployment target -o json','deployment target-b -o json'),
        ('deployment/target --timeout','deployment/target-b --timeout'),
        ('trg31.io/target=target ','trg31.io/target=target-b '),
        ('activate target\n','activate target-b\n'),
        ('assessment -o json','assessment-b -o json'),
        ('get cm trg31-anchor ','get cm trg31-anchor-b '),
        ('get cm trg31-decision ','get cm trg31-decision-b '),
        ('get deployment "$name" -o json|jq -er --arg r "$run"', 'get deployment "$name" -o json|jq -er --arg r "'+OLD+'"'),
        ('k get namespace trg31-protected -o json|jq -e --slurpfile i "$inv" --arg r "$run"',
         'k get namespace trg31-protected -o json|jq -e --slurpfile i "$inv" --arg r "'+OLD+'"'),
        ('.metadata.labels["trg32.io/pilot"]==$run and .spec.replicas==0 and (.status.replicas//0)==0 and\n (.spec.template.spec.containers|length)==1',
         '.metadata.labels["trg32.io/pilot"]==(if $role=="target-b" then $run else "'+OLD+'" end) and .spec.replicas==0 and (.status.replicas//0)==0 and\n (.spec.template.spec.containers|length)==1'),
        ('.spec.template.spec.containers[0].image==$c[0].images.probe and',
         '.spec.template.spec.containers[0].image==$c[0].images[if .metadata.name=="observer" then "observer" else "probe" end] and'),
        ('.Generation>($p[0].journal.data.record|fromjson|.Generation) and .State=="TRUSTED" and .Version>($p[0].journal.data.record|fromjson|.Version) and .Issued!=($p[0].journal.data.record|fromjson|.Issued)',
         '.Generation>0 and .State=="TRUSTED" and .Version>0 and .Issued!="0001-01-01T00:00:00Z" and $p[0].journal.data=={bootstrap:"trg32/v1"}'),
    ):
        s=once(s,a,b)
    s=section(s,'bash check.sh >','activate(){',source(HERE/'stage.sh').decode())
    s=section(s,'stage=activate\nfor kind in networkpolicies.', 'scope\nsame_guard\nactivate target-b', 'stage=activate\nassert_old\nassert_policy')
    # The first explicit grant must be acknowledged by a scoped channel before scaling.
    s=once(s,'stage=activated\n','assert_old\nstage=activated\n')
    a=template(c06,'attach.sh')
    for before,after in (
        ('deployment target -o','deployment target-b -o'),
        ('assessment -o json','assessment-b -o json'),
        ('["trg31.io/target"]=="target"','["trg31.io/target"]=="target-b"'),
        ('^target-[a-z0-9-]+$','^target-b-[a-z0-9-]+$'),
        ('.name=="target" and .kind=="Deployment"', '.name=="target-b" and .kind=="Deployment"'),
        ('trg32-pilot-c-06',RUN)):
        a=once(a,before,after)
    d=labels(template(c06,'drive.sh')).replace('trg31-probes',PLAN)
    d=once(d,'trg32-pilot-c-06',RUN)
    d=once(d,'52d894ba5c19430f734f7e3556edcfaae2d2400392b6eb0e5e9b61bb67b0dd21',r.sha(m.plan()))
    d=once(d,'get cm trg31-decision ','get cm trg31-decision-b ')
    d=once(d,' kubectl -n "$ns" rollout status "deployment/$role"', ' dep=$role; if [[ $role == target ]]; then dep=target-b; fi\n kubectl -n "$ns" rollout status "deployment/$dep"')
    c=labels(template(direct,'capture.sh'))
    for before,after in (
        ('pro get cm "$cm"','pro get cm "$cm-b"'),
        ('assessment -o json','assessment-b -o json'),
        ('trustgap-quarantine-target --','trustgap-quarantine-target-b --'),
        ('trg31-deny-target --','trg31-deny-target-b --')):
        c=once(c,before,after)
    part=once(template(direct,'read-part.sh'),'run='+OLD,'run='+RUN)
    part=once(part,'inventory.json --arg r "$run"', 'inventory.json --arg r "'+OLD+'"')
    return {'start.sh':s.encode(),'attach.sh':a.encode(),'drive.sh':d.encode(),
            'capture.sh':c.encode(),'read-part.sh':part.encode(),'plan.py':m.plan()}


def projected(spec,patch):
    x=deepcopy(spec)
    for op in patch:
        if op['op']=='test':
            continue
        need(op['op']=='replace' and op['path'].startswith('/spec/template/spec/'),'narrow template patch')
        p=op['path'].split('/')[2:]
        a=x
        for key in p[:-1]:
            a=a[int(key)] if isinstance(a,list) else a[key.replace('~1','/')]
        a[p[-1].replace('~1','/')]=op['value']
    return x


def generate(ref,images,previous,created,idle):
    prior,i,ids,access,b,targets,archive=seed.ancestor(ref,previous)
    c=m.settings(prior,images)
    opening=m.opening(c,access)
    inv=m.bind(i,c,opening['create-only'],created,ids)
    peers,docs=m.app(c,inv)
    old=m.old_peers(prior,i)
    patches=m.patches(old,peers,ids,idle)
    deployed={}
    for x in idle['items']:
        n=x['metadata']['name']
        deployed[n]=dict(uid=x['metadata']['uid'],ns=x['metadata']['namespace'],
                         spec=projected(x['spec'],patches[n]['patch']))
    journal=None
    probes={}
    for x in created['items']:
        meta=x['metadata']
        n=meta['name']
        if n==PLAN:probes[meta['namespace']]=dict(uid=meta['uid'],rv=meta['resourceVersion'])
        if n==RUN:journal=dict(uid=meta['uid'],rv=meta['resourceVersion'],data=x['data'])
        if n==TARGET:deployed[n]=dict(uid=meta['uid'],ns=meta['namespace'],spec=x['spec'])
        if n==ATA:ata=x['spec']
    need(journal and len(probes)==3 and len(deployed)==7,'linkage')
    p=dict(kind='fresh-second/v1',scope=RUN,settings=c,inventory=inv,probes=probes,journal=journal,
           ata=ata,deployed=deployed,prior_state_sha256=r.sha(packed(b)),stage_sha256=r.sha(packed(patches)))
    request=dict(attempt=RUN,scope=RUN,revision='renewal2-independent',retry_of=None,
                 agent=c['images']['agent'],journal_uid=inv['journal_uid'],prior_pods=targets,prior_pod=targets[-1],
                 prefix_sha256=r.sha(packed(p)),prior_archive=archive)
    docs.update(settings=c,inventory=inv,stage=patches,prefix=p,basis=b,retry=request)
    docs['10-rights']=opening['10-rights']
    docs['50-control']=r.batch([peers['controller']],RUN)
    docs['60-witness']=r.batch([peers[n] for n in ('client','witness','observer')],RUN)
    raw={k+'.json':packed(v) for k,v in docs.items()}
    raw.update(scripts(ref))
    names=[k for k in raw if k not in ('drive.sh','capture.sh','read-part.sh','plan.py')]
    raw['RETRY_SHA256SUMS']=build.sums({k:raw[k] for k in names})
    return raw,names+['RETRY_SHA256SUMS']


def parts():
    code=once(template(HERE.parent/'direct','parts.py'),"RUN='"+OLD+"'","RUN='"+RUN+"'")
    x=types.ModuleType('independent_parts')
    exec(compile(code,'independent_parts.py','exec'),x.__dict__)
    return x


if __name__=='__main__':
    os.umask(0o077)
    cli=argparse.ArgumentParser(description=__doc__)
    cmds=cli.add_subparsers(dest='op',required=True)
    b=cmds.add_parser('bind')
    for k in ('reference','images','created','idle','out'):
        b.add_argument('--'+k,type=Path,required=True)
    b.add_argument('--previous',nargs=2)
    a=cmds.add_parser('assemble')
    a.add_argument('dir',type=Path)
    opt=cli.parse_args()
    if opt.op=='assemble':
        print(parts().process(opt.dir/'parts',opt.dir/'reassembled'))
    else:
        raw,names=generate(opt.reference,r.read(opt.images),opt.previous,r.read(opt.created),r.read(opt.idle))
        save(opt.out,raw)
        print('prefix',r.sha(raw['prefix.json']))
        print('activation',' '.join(names))
        print('drive','drive.sh settings.json inventory.json status.json agent-created.jsonl source.json target.json guard.json plan.py hold-trg31-controls.json hold-trg31-protected.json hold-trg31-system.json')
