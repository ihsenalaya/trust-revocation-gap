"""C08 replay. Only read fixed scripts and private archives. No writes or network."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import types

HERE=Path(__file__).resolve().parent
PARENT=HERE.parent/'read_pending'
PIN06='7ad958ec96739c464fcd549756a09864c298a4a84c385e00c68a7f68cc983048'
AGENT='8b4015a4fc11c55e2219172058d18ac5e720a97ace5e504ead501c580aea5a1f'
for path,digest in [
    (PARENT/'replay.py','6cb36215f20d42771a057c7012e2eb03cc8f5b15402583c5b95413f2634f662b'),
    (PARENT/'episodes.py','1b76475ad2db83ab4c2a28378955d4fde0683118a328ebfb076fb380199b1c59'),
    (HERE/'run.py','80f989b02589de8a234c251f23872300796c69c8b3f81410a9ef95359ca6cdff'),
    (HERE/'transport.py','1d69c2cce1543c88eff338913f81af3046aa58397a911922e50a0293bf74d911')]:
    if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest()!=digest:
        raise ValueError('reader_pin')
sys.path[:0]=[str(HERE),str(PARENT)]
import replay as p
import run as config
need,sha,read=p.need,p.sha,p.read
GETS=('journal','ata','decision','anchor','decision_again','anchor_again','journal_again')
STAGES={'first_auth':1,'channel_mixed':4,'channel_fence':4,
        'decision_again_changed':5,'decision_again_invalid':5,'anchor_again_changed':6,
        'anchor_again_invalid':6,'cancelled':7,'second_auth':7,'authority':7,
        'journal_changed':7,'record_mismatch':7,'channel_behind':7,'verified':7,'floor':7}
TRANSIENT={'channel_mixed','decision_again_changed','anchor_again_changed','journal_changed','channel_behind'}
SAME=('session','boot_id','node','object_sha256','assessment_uid','workload_uid','pod_uid','image',
      'runtime_sha256','anchor_uid','decision_uid','cgroup_id','app_cgroup_id')
LEASE=('generation','deadline_boot_ns','record_sha256','proof_sha256','expires_at_ns','decided_at_ns')

def pos(x):
    return type(x) is int and 0<x<2**64

def diagnostic(event,previous):
    d=event['read32']
    need(type(d) is dict and set(d)-{'retry_of'}=={'stage','start_ns','end_ns','gets'},'read32_shape')
    a,b=d['start_ns'],d['end_ns']
    last=previous['mono_ns'] if previous else 0
    need(pos(a) and pos(b) and last<a<=b<=event['mono_lo_ns'],'read32_time')
    if event['updated']:
        need(b<=event['active_lo_ns'],'read32_before_update')
    gets=d['gets']
    need(type(gets) is list and 1<=len(gets)<=len(GETS),'read32_count')
    at=a
    for i,g in enumerate(gets):
        need(type(g) is dict and set(g)=={'step','ok','before_ns','after_ns'} and
             g['step']==GETS[i] and type(g['ok']) is bool and
             pos(g['before_ns']) and pos(g['after_ns']) and at<=g['before_ns']<=g['after_ns']<=b and
             (g['ok'] or i==len(gets)-1),'read32_get')
        at=g['after_ns']
    step=gets[-1]['step']
    stage=d['stage']
    failure=event['reason']=='decision_unavailable'
    need(type(stage) is str and (stage=='verified')!=failure,'read32_reason')
    if stage in STAGES:
        need(len(gets)==STAGES[stage] and gets[-1]['ok'],'read32_substage')
    elif stage!=step:
        need(stage in (step+'_body',step+'_http',step+'_transport') and not gets[-1]['ok'],'read32_substage')
    if failure:
        need(event['allow'] is event['pending'] is False,'unavailable_not_closed')
        if previous and previous['generation']:
            need(all(previous[k]==event[k] for k in SAME+LEASE),'unavailable_lease')
    return dict(seq=event['seq'],generation=event['generation'],stage=stage,
                elapsed_ns=b-a,gets=[dict(step=g['step'],ok=g['ok'],duration_ns=g['after_ns']-g['before_ns'])
                                      for g in gets],retry_of=d.get('retry_of'),allow=event['allow'])

def read_traces(events):
    rows=[]
    for i,x in enumerate(events):
        y=events[i-1] if i else None
        need(all(type(x[k]) is bool for k in ('allow','updated','expired','pending','applied')),'agent_booleans')
        need(pos(x['seq']) and x['seq']==i+1 and type(x['generation']) is int and x['generation']>=0,'agent_index')
        need(not x['allow'] or x['generation'] and x['boot_ns']<x['deadline_boot_ns'] and
             x['utc_ns']<x['expires_at_ns'] and not x['expired'] and not x['pending'],'agent_grant')
        if y and y['generation']==x['generation'] and x['generation']:
            need(all(y[k]==x[k] for k in SAME+LEASE),'same_generation_changed')
            need(not x['allow'] or y['allow'] or (y['pending'] and x['updated']),'same_generation_reopened')
        if 'read32' not in x:
            need(x['reason']!='decision_unavailable','read32_missing')
            continue
        row=diagnostic(x,y)
        d=x['read32']
        if 'retry_of' not in d:
            need(x['reason']=='decision_unavailable','unexpected_read32')
        else:
            need(y is not None and pos(d['retry_of']) and y['seq']==d['retry_of'] and
                 y['reason']=='decision_unavailable' and 'retry_of' not in y['read32'] and
                 y['updated'] and not y['allow'] and not y['pending'] and
                 all(x[k]==y[k] for k in SAME) and i>=2 and events[i-2]['allow'] and
                 events[i-2]['generation']==y['generation']>0,'retry_not_closed')
            stage=y['read32']['stage']
            need(stage in TRANSIENT or stage.endswith(('_transport','_body','_http')),'retry_nontransient')
            wait=d['start_ns']-y['mono_hi_ns']
            need(wait>=125_000_000 and y['deadline_boot_ns']-y['boot_ns']>=375_000_000,'retry_budget')
            row['delay_from_denial_sample_ns']=wait
            if x['allow']:
                need(x['updated'] and x['generation']>y['generation'] and
                     d['stage']=='verified' and x['boot_ns']<y['deadline_boot_ns'] and
                     d['start_ns']<=x['requested_mono_ns']<=d['gets'][0]['before_ns'] and
                     d['gets'][-1]['before_ns']<=x['received_mono_ns']<=d['gets'][-1]['after_ns'],'retry_grant')
        rows.append(row)
    attempts=[r for r in rows if r['retry_of'] is not None]
    return dict(signed_diagnostics=rows,unavailable=sum(x['reason']=='decision_unavailable' for x in events),
                retries_observed=len(attempts),granted_newer=sum(x['allow'] for x in attempts),
                status='retry_observed' if attempts else 'no_signed_retry_observed',
                interpretation='signed GET bounds, not raw API replies; no diagnostic before decision reads')

def correlate(diag,events,commits,origin,t0):
    """Same boot as controller. Preserve ambiguity if the CAS overlaps either GET."""
    for row in diag['signed_diagnostics']:
        x=events[row['seq']-1]
        lo,hi=p.episodes.active_utc(x)
        row.update(activation_from_origin_ns=[lo-origin,hi-origin],pending=x['pending'],
                   updated=x['updated'],sample_from_origin_ns=x['utc_ns']-origin)
        if row['stage']!='journal_changed':
            continue
        first,last=x['read32']['gets'][0],x['read32']['gets'][-1]
        matches=[]
        for entry in commits:
            left,right=entry['pre'][0],entry['post'][2]
            if left>last['after_ns'] or right<first['before_ns']:
                continue
            matches.append(dict(generation=entry['generation'],
                        bounds_from_first_get_ns=[left-first['before_ns'],right-first['before_ns']],
                        strictly_between=first['after_ns']<left<=right<last['before_ns']))
        need(bool(matches),'journal_change_unexplained')
        row['controller_commits']=matches
    diag['diagnostics_in_probe_window_before_T0']=sum(
        0<=z['sample_from_origin_ns']<t0-origin for z in diag['signed_diagnostics'])
    return diag

def validate_parent(d,prior):
    need(d.name==config.C08+'-run' and prior==d.parent/(config.C06+'-run'),'wrong_layout')
    expected=config.documents(prior,[(h,h) for h in config.C06_SHA+config.C07_SHA],
                              read(d/'settings.json')['images']['agent'])
    for k,obj in expected.items():
        need(read(d/(k+'.json'))==obj,'input_changed')
    c,i,b,t=(expected[k] for k in ('settings','inventory','basis','predecessor'))
    need(c['images']['agent'].endswith('/trg/ag32renewal@sha256:'+AGENT),'agent_image')
    raw=p.parts.read(d/'prefix.json',65536)
    j=p.v.parse(raw)
    need(read(d/'retry.json')==read(d/'log-start/retry.json')==dict(t,prefix_sha256=sha(raw)) and
         read(d/'log-start/precheck.json')==j,'prefix_receipt')
    need(j['run']==config.RUN and j['kind']=='prefix-32-quiesced-v1' and j['inventory']==i and
         j['journal']==b['journal'] and j['local']==b['local'] and
         j['ata']['uid']==i['assessment_uid'] and j['ata']['generation']==b['ata']['generation'] and
         j['ata']['status']['observedGeneration']==j['ata']['generation'] and
         j['ata']['status']['trustState']=='REVOKED' and
         j['probes']==[dict(ns=n,**b['probes'][n]) for n in config.NAMES] and
         [{k:x[k] for k in ('ns','uid','name')} for x in j['deployments']]==sorted(b['deployments'],key=lambda x:x['name'])
         and all(x['generation']>0 and x['rv'] for x in j['deployments']),'prefix_state')
    for probe in j['probes']:
        ns=probe['ns']
        hold=read(d/'log-start'/('hold-'+ns+'.json'))
        need(hold==probe,'held_projection')
    record=p.r.verify(j['journal'],c,i)
    need(record['Generation']==t['prior_generation']==197 and record['State']=='REVOKED' and
         t['previous_rv']==j['journal']['rv'] and t['journal_uid']==i['journal_uid'] and
         t['prior_record_sha256']==sha(j['journal']['data']['record'].encode()),'authority_prefix')
    need(p.parts.read(d/'check.sh',32768)==config.check_script(),'check_changed')
    for name,value in config.scripts(d.parent/(config.C05+'-run')).items():
        need(p.parts.read(d/name,65536)==value,'script_changed')
    listed=['settings.json','inventory.json','prefix.json','basis.json','retry.json','check.sh','10-rights.json',
            '30-guard.json','50-control.json','60-witness.json','agent-template.json','attach.sh','start.sh']
    need(p.parts.read(d/'RETRY_SHA256SUMS',4096)==''.join(
        f'{sha(p.parts.read(d/f,100000))}  {f}\n' for f in sorted(listed)).encode(),'start_pins')
    return c,i,j

def boundary(n,d,prior,previous,targets):
    h,cap=previous
    c,i,j=validate_parent(d,prior)
    t=read(d/'retry.json')
    need(n==8 and t['continuation_of']==config.C06 and t['interrupted']==config.C07 and
         h==t['prior_capture_sha256']==config.C06_SHA[0] and t['retry_of'] is None and
         t['prior_pods']==targets and len(set(targets))==len(targets)==3 and t['prior_pod']==targets[-1] and
         t['prior_retry_sha256']==sha(p.parts.read(prior/'retry.json',65536)),'c06_identity')
    deployments,inv=p.snapshot(6,prior,h,*config.C06_SHA[1:])
    need({x['name']:x['uid']for x in j['deployments']}==deployments and t['prior_inventory_hash']==inv,'c06_scope')
    previous_cfg=read(cap/'settings.json')
    need(i==read(cap/'inventory.json') and
         c==dict(previous_cfg,images=dict(previous_cfg['images'],agent=c['images']['agent'])),'same_node')
    return c,i,j

def bind_start(d,cap):
    start=d/'log-start'
    for k in ('status.json','agent-created.jsonl'):
        need(p.parts.read(start/k,65536)==p.parts.read(cap/k,65536),'start_identity')
    need(p.parts.read(d/'log-drive/driver.json',65536)==p.parts.read(cap/'driver.json',65536),'driver_identity')
    post=read(start/'commit.json')
    first=next(p.old.read_commits(cap/'controller.jsonl'))
    need(first['generation']==198 and post['metadata']['uid']==first['uid'] and
         post['metadata']['resourceVersion']==first['rv'] and post['data']==first['data'],'grant_lineage')
    grant=read(start/'channel.json')
    need(grant['data']['generation']=='198' and grant['data']['state']=='TRUSTED' and
         grant['data']['operational']=='applied' and grant['metadata']['uid']==read(cap/'trg31-decision.json')['metadata']['uid'],'grant_channel')
    target=read(start/'target.json')
    pod=read(cap/'target.json')
    need(target['uid']==pod['metadata']['uid'] and target['node']==pod['spec']['nodeName'] and
         target['cid']==pod['status']['containerStatuses'][0]['containerID'] and
         target['name']==pod['metadata']['name'],'target_activation')
    for name in ('observer','client','target','witness'):
        need(read(d/'log-drive'/(name+'.json'))['metadata']['uid']==read(cap/(name+'.json'))['metadata']['uid'],'drive_identity')

def transport(d,h,pin):
    collect,part,m=config.make()
    need(p.parts.read(d/'capture.sh',65536)==collect.encode() and
         p.parts.read(d/'read-part.sh',65536)==part.encode(),'transport_scripts')
    body,record,members=m.assemble(d/'parts')
    assembled=d/'reassembled'
    need(sha(body)==h and p.parts.read(assembled/'parts.jsonl',131072)==record and
         read(assembled/'transport.json')==dict(scope='private-capture-transport-only',run=config.RUN,
            capture_sha256=h,capture_bytes=len(body),manifest_sha256=pin,parts_sha256=sha(record),
            fragments=members,files=len(m.FILES)),'transport_evidence')

def replay(work,pin):
    need(re.fullmatch('[0-9a-f]{64}',pin) and pin not in (p.old.PIN,PIN06),'manifest_pin')
    d=work/(config.C08+'-run')
    prior=work/(config.C06+'-run')
    ref=p.replay(work,6,PIN06)
    need(ref['journal']['final_generation']==197 and ref['reference_cross_check'],'parent_check')
    previous=p.archive(prior,PIN06)
    targets=read(prior/'retry.json')['prior_pods']+[read(previous[1]/'target.json')['metadata']['uid']]
    h,cap=p.archive(d,pin)
    transport(d,h,pin)
    # Preserve every pending verifier predicate after the restored C07 boundary.
    inherited=types.FunctionType(p.prefix_check.__code__,dict(p.prefix_check.__globals__,check_boundary=boundary))
    continuation=inherited(8,d,cap,prior,previous,targets)
    need(continuation['initial_generation']==197,'parent_generation')
    bind_start(d,cap)
    result=p.inspect(8,d,cap,pin,continuation)
    # These are the exact signed payloads verified by the pinned historical reader.
    events=[p.rec.unpack(p.rec.b64(p.rec.unpack(line)['payload']))
            for line in (cap/'agent.jsonl').read_bytes().splitlines()]
    origin=read(cap/'plan.json')['start_ns']
    result['agent']['renewal2']=correlate(read_traces(events),events,
        list(p.old.read_commits(cap/'controller.jsonl')),origin,origin+result['timing']['T0_since_origin_ns'])
    result['lineage']=ref['lineage']+[dict(attempt='C07',status='aborted-before-activation',
              unchanged_generation=197,incident_sha256=config.C07_SHA[0],snapshot_sha256=config.C07_SHA[1],
              restore_sha256=config.C07_SHA[2]),dict(attempt='C08',manifest_sha256=pin,
              final_generation=continuation['final_generation'])]
    result['reference_cross_check']=True
    result['archive_sha256']=h
    need(p.archive(d,pin)==(h,cap) and p.archive(prior,PIN06)==previous,'capture_changed')
    return result

def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('work',type=Path)
    parser.add_argument('--manifest-sha',required=True)
    opt=parser.parse_args()
    try:
        result=replay(opt.work,opt.manifest_sha.lower())
        print(json.dumps(result,sort_keys=True,allow_nan=False,indent=2))
    except Exception as exc:
        reason=str(exc) if type(exc) is ValueError and re.fullmatch('[a-z0-9_]{2,64}',str(exc)) else type(exc).__name__
        print(json.dumps(dict(verdict='INCONCLUSIVE',replay='rejected',error=reason)))
        return 3
    return 0

if __name__=='__main__':
    sys.exit(main())
