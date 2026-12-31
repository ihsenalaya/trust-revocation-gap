"""Private C09 local reader. An independent signed chain from the fresh bootstrap."""
from pathlib import Path
import argparse
import json
import re
import sys
import types
from collections import Counter

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import launch as l
from launch import m,need,r,RUN,OLD,ATA,TARGET,PLAN,once,source
DIRECT=HERE.parent/'direct'
PENDING=HERE.parent/'read_pending'


def load(path,pin):
    body=source(path)
    need(r.sha(body)==pin,'pinned reader drift')
    x=types.ModuleType('second_'+path.stem)
    x.__file__=str(path)
    exec(compile(body,str(path),'exec'),x.__dict__)
    return x


q=load(PENDING/'replay.py','6cb36215f20d42771a057c7012e2eb03cc8f5b15402583c5b95413f2634f662b')
v,rec=q.v,q.rec


def signatures():
    # Keep the canonical ScopeHash, decoded bytes and standard Ed25519 verification.
    text=source(DIRECT/'recovery.py').decode()
    need(r.sha(text.encode())==q.PINS['recovery.py'],'signature reader')
    text=text[text.index('def scope('):text.index('def checked_prefix(')]
    text=once(text,"Workload='target'","Workload='target-b'")
    # Initial Unknown is the native fail-closed state before the first publication.
    text=once(text,"r['KeyPin']==sha(rawjson(c['signer_public']).encode())\n          and r['Generation']>0 and r['Version']>0",
        """r['Generation']>0 and ((r['KeyPin']==sha(rawjson(c['signer_public']).encode())
          and r['Version']>0 and re.fullmatch('[a-f0-9]{64}',r['Digest'])) or
          (r['Generation']==1 and r['State']=='Unknown' and r['Action']=='quarantine'
          and r['KeyPin']=='' and r['Digest']=='' and r['Issued']=='0001-01-01T00:00:00Z' and r['Version']==0))""")
    x=types.ModuleType('scope_second')
    x.__dict__.update(q.r.__dict__)
    x.RUN=RUN
    exec(compile(text,'pinned_scope.py','exec'),x.__dict__)
    return x


signed=signatures()


def chain(c,i,p,rows,last):
    need(p['journal']['uid']==i['journal_uid'] and p['journal']['data']=={'bootstrap':'trg32/v1'},
         'not a fresh journal')
    rv=p['journal']['rv']
    seen={rv}
    version=issued=grants=revoked=0
    binding=None
    need(rows,'empty journal')
    for n,item in enumerate(rows,1):
        need(item['event']=='trg32_journal_commit' and item['scope_sha256']==signed.scope(c,i) and
             item['previous_rv']==rv and item['rv'] and item['rv'] not in seen and
             item['record_sha256']==r.sha(item['data']['record'].encode()),'journal discontinuity')
        x=signed.verify(item,c,i)
        if not binding:
            binding=x['Binding']
        need(x['Generation']==n==item['generation'] and x['Version']>=version and x['Binding']==binding and
             re.fullmatch('[0-9a-f]{64}',binding['SpecHash']),'bound generation')
        t=rec.ns(x['Issued']) if x['Version'] else 0
        decision=rec.ns(x['Decided'])
        expiry=rec.ns(x['Expires'])
        need(t<=decision<expiry<=decision+12*rec.NS,'lease horizon')
        if x['State']=='TRUSTED':
            need(not revoked and x['Version']>version and t>issued and x['Action']=='' and
                 expiry<=t+12*rec.NS,'stale authorization')
            grants+=1
        else:
            need(x['Action']=='quarantine' and x['State'] in ('Unknown','DEGRADED','UNTRUSTED','REVOKED'),
                 'unknown action')
            if x['State']=='REVOKED':
                need(grants and n==len(rows) and x['Version']>version and t>issued,'unexpected withdrawal')
                revoked+=1
        issued=t
        version=x['Version']
        rv=item['rv']
        seen.add(rv)
    need(grants>0 and revoked==1 and last['metadata']['uid']==i['journal_uid'] and
         last['metadata']['resourceVersion']==rv and last['metadata']['name']==RUN and
         last['data']==rows[-1]['data'],'final decision')
    return dict(scope='independent-second-node',initial_generation=0,final_generation=len(rows),
                state='REVOKED',commits=len(rows),trusted=grants,revoked=revoked)


def resource(p,role):
    ns,kind,name=q.old.resource(p,role)
    if role=='decision':
        need(name=='trg31-decision','prior observer')
        return ns,kind,'trg31-decision-b'
    return ns,kind,name


def adapted(pin,continuation):
    # Recompile the previously pinned logic in memory, leaving legacy readers intact.
    body=source(PENDING/'replay.py').decode()
    need(r.sha(body.encode())=='6cb36215f20d42771a057c7012e2eb03cc8f5b15402583c5b95413f2634f662b','reader pin')
    body=body[body.index('def reader('):body.index('def inspect(')]
    body=once(body,"    # Only the body",'''    replace("labels={'trg31.io/target':'target'}","labels={'trg31.io/target':'target-b'}")
    # Only the body''')
    env=dict(q.__dict__)
    exec(compile(body,'second_observer','exec'),env)
    x=env['reader'](9,pin,continuation)
    x.signed=signed
    x.resource=resource
    vcopy=types.ModuleType('verifier_second')
    vcopy.__dict__.update(v.__dict__)
    vcopy.resource=resource
    vcopy.decision=types.FunctionType(v.decision.__code__,vcopy.__dict__)
    x.v=vcopy
    x.strict_channel=types.FunctionType(q.strict_channel.__code__,dict(q.strict_channel.__globals__,v=vcopy))
    text=source(DIRECT/'inspect_c05.py').decode()
    need(r.sha(text.encode())==q.PINS['inspect_c05.py'],'kernel reader pin')
    history=text[text.index('def history('):text.index('def sensors(')]
    history=once(history,"prior=signed.verify(previous,conf,inv)['Generation']",
                 "need(previous['data']=={'bootstrap':'trg32/v1'},'origin');prior=0")
    exec(compile(history,'fresh_history','exec'),x.__dict__)
    return x


def continuation_code():
    body=source(HERE.parent/'resume08'/'replay08.py')
    need(r.sha(body)=='75fa87b793e3f94cce4a30d8968f5f5410a09ee6feaf67295cce040e502216c4','renewal2 reader drift')
    text=body.decode()
    env=dict(p=q,need=need)
    exec(compile(text[text.index('GETS='):text.index('def validate_parent')],'renewal2.py','exec'),env)
    return env


def boundary(d,cap,p,req,parts,files,archive,pin,commits):
    body,record,members=parts.assemble(d/'parts')
    need(body==archive and parts.read(d/'reassembled/parts.jsonl',131072)==record and
         r.read(d/'reassembled/transport.json')==dict(scope='private-capture-transport-only',run=RUN,
          capture_sha256=r.sha(body),capture_bytes=len(body),manifest_sha256=pin,parts_sha256=r.sha(record),
          fragments=members,files=len(parts.FILES)),'transport')
    reference=d.parent/'trg32-pilot-c-08-run'
    for k,b in l.scripts(reference).items():
        need(parts.read(d/k,131072)==b,'C09 scripts changed')
    need(parts.read(d/'stage.json',131072) and r.sha((d/'stage.json').read_bytes())==p['stage_sha256'],'technical scope')
    old,identity,ids,grants,basis,targets,previous=l.seed.ancestor(reference,[req['prior_archive']]*2)
    need(r.read(d/'basis.json')==basis and targets==req['prior_pods'] and previous,'C08 prefix')
    start=d/'log-start'
    for k in ('status.json','agent-created.jsonl'):
        need(parts.read(start/k,65536)==files[k],'activation')
    need(parts.read(d/'log-drive/driver.json',65536)==files['driver.json'],'driver')
    observed=r.read(start/'commit.json')
    first=next(x for x in commits if json.loads(x['data']['record'])['State']=='TRUSTED')
    need(observed['metadata']['uid']==first['uid'] and observed['metadata']['resourceVersion']==first['rv'] and
         observed['data']==first['data'],'grant_lineage')
    grant=r.read(start/'channel.json')
    need(grant['data']['generation']==str(first['generation']) and grant['data']['state']=='TRUSTED' and
         grant['data']['operational']=='applied' and grant['metadata']['uid']==r.read(cap/'trg31-decision.json')['metadata']['uid'],'grant_channel')
    target=r.read(start/'target.json')
    pod=r.read(cap/'target.json')
    need(target['uid']==pod['metadata']['uid'] and target['node']==pod['spec']['nodeName'] and
         target['cid']==pod['status']['containerStatuses'][0]['containerID'] and
         target['name']==pod['metadata']['name'],'target_activation')
    init,=pod['status']['initContainerStatuses']
    need(init['restartCount']==0 and init['state']['terminated']['exitCode']==0 and
         pod['status']['qosClass']=='BestEffort' and init['imageID'].split('@')[-1]==
         p['settings']['images']['gate'].split('@')[-1],'gate')
    for name in ('observer','client','target','witness'):
        need(r.read(d/'log-drive'/(name+'.json'))['metadata']['uid']==r.read(cap/(name+'.json'))['metadata']['uid'],'drive_identity')


def inspect(d,copies,prefix):
    parts=l.parts()
    ra=d/'reassembled'
    archive=parts.read(ra/'capture.tgz',16*1024*1024)
    need(r.sha(archive)==copies[0]==copies[1],'unverified copies')
    files=parts.unpack(archive)
    parts.identify(files)
    cap=ra/'capture'
    need(set(files)=={p.name for p in cap.iterdir()} and all(parts.read(cap/k,len(b)+1)==b for k,b in files.items()),
         'extraction')
    pin=r.sha(files['SHA256SUMS'])
    get=lambda name:parts.load(files[name+'.json'])
    c,i=get('settings'),get('inventory')
    p=r.read(d/'prefix.json')
    req=r.read(d/'retry.json')
    base=d.parent/'trg32-pilot-c-08-run'
    prior,orig,ids,rights=m.baseline(base)
    images=dict(agent=c['images']['agent'],control=c['images']['controller'],observer=c['images']['observer'])
    need(c==m.settings(prior,images) and all(i[k]==orig[k][::-1] for k in ('nodes','node_uids','boots')) and
         i['run']==RUN and all(i[k]==orig[k] for k in ('cluster_uid','system_uid','controls_uid','namespace_uid')) and
         not {orig[x] for x in m.IDS}&{i[x] for x in m.IDS},'wrong scope')
    r.application(c,i)
    need(p['scope']==RUN and req['attempt']==RUN and req['retry_of'] is None and
         req['revision']=='renewal2-independent' and c==p['settings'] and i==p['inventory'] and
         r.sha(parts.read(d/'prefix.json',131072))==req['prefix_sha256']==prefix[0]==prefix[1] and
         p['prior_state_sha256']==r.sha(l.packed(r.read(d/'basis.json'))),'prefix')
    need(parts.read(d/'log-drive/plan.json',65536)==files['plan.json'] and
         get('target')['metadata']['uid'] not in req['prior_pods'],'plan or Pod reuse')
    need(get('assessment')['metadata']['uid']==i['assessment_uid'] and
         get('assessment')['metadata']['name']==ATA and get('assessment')['spec']==p['ata'] and
         get('assessment')['status']['trustState']=='REVOKED','final assessment')
    for name in ('trg31-anchor','trg31-decision'):
        md=get(name)['metadata']
        need(md['name']==name+'-b' and md['namespace']==r.PRO and md['labels'][m.TAG]==TARGET and
             md['labels']['trg31.io/assessment']==i['assessment_uid'] and
             md['labels']['trg31.io/workload']==i['workload_uid'],'anchor scope')
    need(get('trg31-anchor')['data']['record']==get('journal')['data']['record'] and
         get('trg31-decision')['data']['state']=='REVOKED' and
         get('trg31-decision')['data']['operational']=='applied','signed denial')
    for role in (*v.ROLES,'observer'):
        volumes=get(role)['spec']['volumes']
        need([x['configMap']['name'] for x in volumes if x['name']=='plan']==[PLAN],'mounted plan')
    need(get('target')['metadata']['labels'][m.TAG]==TARGET and
         get('target')['spec']['nodeSelector'][r.HOST]==i['nodes'][0],'second worker')
    for role in ('source','controller','webhook','agent'):
        env=get(role)['spec']['containers'][0]['env']
        items={'TRG32_JOURNAL_UID':i['journal_uid'],'TRG32_JOURNAL_NAME':RUN,'TRG31_WORKLOAD':TARGET}
        if role=='agent':
            items.update(TRG32_TARGET_POD_UID=get('target')['metadata']['uid'],TRG32_RUN=RUN,
                         TRG32_NODE_NAME=i['nodes'][0],TRG32_NODE_BOOT=i['boots'][0])
        for k,value in items.items():
            need([e.get('value') for e in env if e['name']==k]==[value],'identity linkage')
    commits=list(q.old.read_commits(cap/'controller.jsonl'))
    summary=chain(c,i,p,commits,get('journal'))
    boundary(d,cap,p,req,parts,files,archive,pin,commits)
    x=adapted(pin,summary)
    x.cap_root=cap
    res=x.examine(d,cap,None,pin)
    need(res['agent']['object_sha256']==q.OBJECT05 and
         res['timing']['revocation_generation']==summary['final_generation'],'kernel or journal disagreement')
    res.update(verified_archive=True,selected_worker=1)
    res['agent']['read_stages']=dict(Counter(e['read32']['stage'] for e in x.signed_events if e.get('read32')))
    diag=continuation_code()
    origin=get('plan')['start_ns']
    res['agent']['renewal2']=diag['correlate'](diag['read_traces'](x.signed_events),x.signed_events,commits,
            origin,origin+res['timing']['T0_since_origin_ns'])
    need(parts.read(ra/'capture.tgz',16*1024*1024)==archive,'capture_changed')
    res['archive_sha256']=r.sha(archive)
    return res


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('directory',type=Path)
    cli.add_argument('--copies',nargs=2,required=True)
    cli.add_argument('--prefix',nargs=2,required=True)
    o=cli.parse_args()
    print(json.dumps(inspect(o.directory,o.copies,o.prefix),sort_keys=True,allow_nan=False))
