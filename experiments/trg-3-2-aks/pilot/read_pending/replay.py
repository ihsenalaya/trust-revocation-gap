"""Read-only replay of complete private C06 and C07 archives linked to C05."""
import argparse
import hashlib
import json
import re
import sys
import types
from pathlib import Path

HERE=Path(__file__).resolve().parent
DIRECT=HERE.parent/'direct'
PINS={
    'inspect_c05.py':'cb34936c8f8e3cdf335a1c339fa2101f5f89d5ad24553e56d04a0e03242c291d',
    'recovery_c05_verify.py':'c1ab0b35d2d21a596927f37173a4cd50b10e8d7526413a626120ce88a9b43d24',
    'recovery_verify.py':'e057914aa895ee72d15a92b64e7ce2740052e3813172a9f352c8ef8340e09a00',
    'recovery.py':'fbea7e4d80c1fe8ce2e8e6dbf5eb62f06c26cc0ab83003507f56babd37cc93a9',
    '../render.py':'6c6d122cf9f9a4de365890fe15664ce9ad60ba0c1fc20c97b88e70e3bd3a68c7',
    '../../audit/receipts.py':'7e432e155484341c552ded79717c09bc943e83383282606887ea9575c1be2506',
    'close_c05.py':'d6bd677e7acf6bf8353604bed500e3bd62438308eb899a0673fb2917699c0b0a',
    'parts.py':'adad86e98075acbd03922908d22cee8eaaebca647c5c84a2441298152ebf6d7a'}
AGENT='ffa18a61fb94f776b22d16e36d107824984279bb1c7ec44dde5a71f0cd3bed0b'
ARCHIVE05='68b27fc7ea2cf6b20aebd42a5134d67050632598ceac8205b446e2f68e3257cd'
SNAP05='8e3143036401971d81a42ac071b03627602e5a9e4940aa58423d9cb3f4518b62'
INV05='571f4c2ac5bcfbd628d0b85699b5537d70c90cd7a69eef280c5c5940b1292283'
OBJECT05='61e198cb3dc012cf46f05b32577464d213bd54ece1d8aad354dfdf57bb2c07bd'
def sha(raw):
    return hashlib.sha256(raw).hexdigest()

for name,digest in PINS.items():
    p=DIRECT/name
    if p.is_symlink() or sha(p.read_bytes())!=digest:
        raise ValueError('reader_pin')
sys.path[:0]=[str(HERE),str(DIRECT)]
import episodes
import inspect_c05 as old
import close_c05 as close
import parts
from recovery_verify import chain
v,r,rec,need=old.v,old.signed,old.rec,old.need
read=lambda path:v.parse(parts.read(path,1024*1024))
run=lambda n:'trg32-pilot-c-%02d'%n


def archive(d,pin):
    ra=d/'reassembled'
    raw=parts.read(ra/'capture.tgz',16*1024*1024)
    files=parts.unpack(raw)
    parts.identify(files)
    cap=ra/'capture'
    need(sha(files['SHA256SUMS'])==pin and not cap.is_symlink() and
         {k.name for k in cap.iterdir()}==set(files) and
         all(not (cap/k).is_symlink() and (cap/k).is_file() and (cap/k).read_bytes()==b
             for k,b in files.items()),'unpacked_capture')
    need(all(parts.read(d/k,512000)==files[k] for k in ('inventory.json','settings.json')),'capture_identity')
    return sha(raw),cap


def snapshot(n,d,h,pin,inventory_pin):
    ra=d/'reassembled'
    body=parts.read(ra/('close-c%02d'%n)/'snapshot.tar',1024*1024)
    need(sha(body)==pin,'snapshot_digest')
    anchors={k:(ra/'capture'/k).read_bytes() for k in close.BOUND}
    anchors.update({'transport.json':(ra/'transport.json').read_bytes(),'retry.json':(d/'retry.json').read_bytes()})
    rows=close.inspect(body,anchors,h)
    need(all(read(ra/'capture'/k)==v.parse(rows[k]) for k in ['journal.json','assessment.json']),
         'snapshot_current')
    archived=parts.read(ra/('close-c%02d'%n)/('inventory%02d.json'%n),65000)
    proof=v.parse(archived)
    source=proof['probe']
    need(sha(archived)==inventory_pin and (n!=5 or inventory_pin==INV05) and
         proof['run']==r.RUN and proof['retry']==run(n) and proof['archives_sha256']==h and
         proof['snapshot_manifest_sha256']==sha(rows['SHA256SUMS']) and
         proof['retry_sha256']==sha(anchors['retry.json']) and
         proof['pod']==read(ra/'capture/target.json')['metadata']['uid'] and
         proof['retirement']=='not-certified' and source['first']==source['second'] and
         source['boot_verified'] is source['retained_inventory_verified'] is True and
         source['pins_removed'] is False and proof['boot']==v.parse(rows['inventory.json'])['boots'][0] and
         source['first']['pins']['trg32']['pod_uid']==proof['pod'] and
         source['first']['pins']['trg32']['pod']['count']==6,'retained_inventory')
    deployments=[x for ns in ('protected','system','controls') for x in
                 v.parse(rows['trg31-'+ns+'.json']) if x['kind']=='Deployment']
    out={x['name']:x['uid'] for x in deployments}
    need(len(deployments)==len(out)==7,'prior_deployments')
    return out,source['first']['pins']['trg32']['pod']['inventory_sha256']


def prior_root(d05,d04):
    h,cap=archive(d05,old.PIN)
    need(h==ARCHIVE05,'changed_c05')
    # Unchanged C05 reader calls recovery_c05_verify.verify including C04 signatures.
    base=old.examine(d05,cap,d04,old.PIN)
    need(base['journal']['final_generation']==162 and base['journal']['state']=='REVOKED' and
         base['agent']['object_sha256']==OBJECT05,'root_generation')
    targets=[read(d05/'retry.json')['prior_pod'], read(cap/'target.json')['metadata']['uid']]
    return h,cap,targets,base


def check_boundary(n,d,prior,previous,targets):
    h,pcap=previous
    c,i,j,request=[read(d/(k+'.json')) for k in ('settings','inventory','prefix','retry')]
    cfg,inv,older=[read(prior/(k+'.json')) for k in ('settings','inventory','retry')]
    need(request['attempt']==run(n) and request['retry_of'] is None and
         request['continuation_of']==older['attempt']==run(n-1) and request['scope']==r.RUN and
         request['prior_retry_sha256']==sha((prior/'retry.json').read_bytes()) and
         request['prior_capture_sha256']==h and request['prior_pod']==targets[-1] and
         request['prior_pods']==targets and len(set(targets))==len(targets) and
         request['prior_agent']==cfg['images']['agent'] and request['agent']==c['images']['agent'] and
         request['revision']=='pending-once-v1' and request['prior_pins']=='retained-not-certified' and
         request['prefix_sha256']==sha((d/'prefix.json').read_bytes()) and
         request['journal_uid']==i['journal_uid'],'trial_identity')
    need(c['images']['agent'].endswith('/trg/ag32pending@sha256:'+AGENT),'pending_agent')
    if n==7:
        for key in ('nodes','node_uids','boots'):
            inv[key]=list(reversed(inv[key]))
        cfg['nodes']=list(reversed(cfg['nodes']))
    cfg['images']['agent']=c['images']['agent']
    need(c==cfg and i==inv and r.scope(c,i)==r.scope(read(prior/'settings.json'),read(prior/'inventory.json')),
         'scope_changed')
    deployments,old_inventory=snapshot(n-1,prior,h,request['prior_snapshot_sha256'],request['inventory_sha256'])
    need(j['inventory']==i and j['kind']=='prefix-32-quiesced-v1' and
         request['prior_inventory_hash']==old_inventory,'prefix_identity')
    probes=[dict(ns=ns,**read(prior/'log-drive'/(ns+'.json'))) for ns in
            ('trg31-controls','trg31-protected','trg31-system')]
    need(j['probes']==probes and len({x['uid'] for x in probes})==3 and
         all(x['rv'] for x in probes),'probe_uid')
    need(j['run']==r.RUN and len(j['deployments'])==7 and
         {x['name']:x['uid'] for x in j['deployments']}==deployments,'deployment_change')
    journal=read(pcap/'journal.json')
    expected=dict(uid=journal['metadata']['uid'],rv=journal['metadata']['resourceVersion'],data=journal['data'])
    need(j['journal']==expected and request['previous_rv']==expected['rv'] and
         request['prior_record_sha256']==sha(expected['data']['record'].encode()),'not_prior_journal')
    record=r.verify(j['journal'],c,i)
    need(record['State']=='REVOKED' and record['Generation']==request['prior_generation'] and
         (n!=6 or record['Generation']==162) and j['ata']['uid']==i['assessment_uid'] and
         j['ata']['status']['trustState']=='REVOKED' and
         j['ata']['generation']==j['ata']['status']['observedGeneration']==
         read(pcap/'assessment.json')['metadata']['generation'],'prior_revocation')
    for item,k in zip(j['local'],('trg31-anchor','trg31-decision'),strict=True):
        prev=read(pcap/(k+'.json'))
        need(item['name']==k and item['uid']==prev['metadata']['uid'] and item['data']==prev['data'] and item['rv']==prev['metadata']['resourceVersion'],'local_prefix')
    return c,i,j


def prefix_check(n,d,cap,prior,previous,targets):
    _,pcap=previous
    c,i,j=check_boundary(n,d,prior,previous,targets)
    need(parts.read(d/'log-drive/plan.json',65536)==parts.read(cap/'plan.json',65536),'plan_archive')
    for item in j['local']:
        need(item['uid']==read(cap/(item['name']+'.json'))['metadata']['uid'],'local_anchor')
    latest=read(cap/'journal.json')
    result=chain(c,i,j,old.read_commits(cap/'controller.jsonl'),latest)
    decision,anchor=[read(cap/('trg31-'+k+'.json')) for k in ('decision','anchor')]
    ata=read(cap/'assessment.json')
    need(result['state']=='REVOKED' and result['revoked']==1 and result['trusted']>0 and
         ata['metadata']['uid']==i['assessment_uid'] and ata['status']['trustState']==result['state'] and
         anchor['data']['record']==latest['data']['record'] and decision['data']['operational']=='applied' and
         decision['data']['state']==result['state'] and
         decision['data']['generation']==str(result['final_generation']),'final_decision')
    result['policy_uid_changed']={}
    for kind in ('np','cnp'):
        policy=read(cap/(kind+'.json'))
        need(policy['metadata']['uid']==anchor['metadata']['annotations']['trg31.io/'+kind+'-uid'],'policy_filiation')
        result['policy_uid_changed'][kind]=policy['metadata']['uid']!=read(pcap/(kind+'.json'))['metadata']['uid']
    pod=read(cap/'target.json')
    init,=pod['status']['initContainerStatuses']
    need(pod['metadata']['uid'] not in targets and pod['status']['qosClass']=='BestEffort' and
         init['restartCount']==0 and init['state']['terminated']['exitCode']==0,'new_target')
    env=read(cap/'agent.json')['spec']['containers'][0]['env']
    for k,value in [('TRG32_TARGET_POD_UID',pod['metadata']['uid']),('TRG32_RUN',run(n)),
                    ('TRG32_NODE_NAME',i['nodes'][0]),('TRG32_NODE_BOOT',i['boots'][0]),
                    ('TRG32_JOURNAL_UID',i['journal_uid'])]:
        need([e.get('value') for e in env if e['name']==k]==[value],'agent_scope')
    return result


def strict_channel(p,obs,cap,out):
    # Reproduce the historical test even if it fails. Its projector assumes
    # a single stream of JSON decisions starting with g1, not a continuation.
    result={}
    try:
        v.decision(p,obs,v.Clock(),v.Bundle(cap,None),result)
    except ValueError as exc:
        reason='non_json_controller' if isinstance(exc,json.JSONDecodeError) else str(exc)
        need(reason in {'precondition','trace_binding','trace_gap_or_reservation',
                        'non_json_controller','file_unavailable'},'channel_invalid')
        out['strict_31']=reason
    else:
        out['strict_31']='verified'
    return out


def reader(episode,expected,continuation):
    """Hash-checked in-memory specialization. Do not edit the original reader.
    Keep verification of the full signed stream before grouping any renewals."""
    module=types.ModuleType('pending_inspection')
    module.__dict__.update(old.__dict__)
    text=(DIRECT/'inspect_c05.py').read_text(encoding='utf8')
    def replace(src,dest):
        nonlocal text
        need(text.count(src)==1,'adapter_mismatch')
        text=text.replace(src,dest)
    def span(start,end,with_text):
        pos=text.index(start)
        replace(text[pos:text.index(end,pos)],with_text)
    span('    # Unmodified original verifier','def packet_change',
         '    return strict_channel(p,obs,cap_root,out)\n\n')
    span('    pending,=[','    gaps=[','    signed_events.extend(events)\n')
    span('        pending_renewal=dict(','        before_T2_sample_counts=','')
    # Absence of a drop must remain observable, not trigger min(empty).
    replace('min(x["first_loss_seen_from_T0_ns"] for x in output.values()\n'
            '                    if x.get("first_loss_seen_from_T0_ns") is not None)',
            'min((x["first_loss_seen_from_T0_ns"] for x in output.values()\n'
            '                    if x.get("first_loss_seen_from_T0_ns") is not None),default=None)')
    replace("if traffic['first_observed_loss_from_T0_ns']+EPS<",
            "if traffic['first_observed_loss_from_T0_ns'] is not None and traffic['first_observed_loss_from_T0_ns']+EPS<")
    replace('    journal_scope=lineage.verify(directory,cap,prior)',
            '    journal_scope=verified_continuation')
    replace("p['run']==conf['run']", "p['run']==expected_run and conf['run']==signed.RUN")
    replace("return dict(attempt='C05'", "return dict(attempt=attempt")
    replace('    traffic=transport(','''    stats['pending_renewals']=episodes.pending(signed_events,journal,p['start_ns'],
        p['start_ns']+p['duration_s']*NS,t0['utc_ns'],traces,original)
    traffic=transport(''')
    replace("    if 'runtime.jsonl' not in pinned:",'''    if monitor['strict_31'] not in ('verified','precondition'):
        issues.append('strict_31_'+monitor['strict_31'])
    if stats['gaps_over_1500ms']:issues.append('agent_sampling_gap')
    if 'runtime.jsonl' not in pinned:''')
    # Only the body of the original functions, never code from the archive.
    body=text[text.index('def sensors('):text.index("if __name__=='__main__':")]
    exec(compile(body,'pinned_c05_functions','exec'),module.__dict__)
    module.PIN=expected
    module.expected_run=r.RUN if episode==5 else run(episode)
    module.verified_continuation=continuation
    module.attempt='C%02d'%episode
    module.signed_events=[]
    module.original=old
    module.episodes=episodes
    module.strict_channel=strict_channel
    return module


def inspect(n,d,cap,pin,continuation):
    adapted=reader(n,pin,continuation)
    adapted.cap_root=cap
    result=adapted.examine(d,cap,None,pin)
    need(result['agent']['object_sha256']==OBJECT05,'unexpected_kernel_object')
    need(result['timing']['revocation_generation']==continuation['final_generation'],'journal_end')
    result['verified_archive']=True
    result['selected_worker']=1 if n==7 else 0
    return result


def compare_base(d05,cap,base):
    # Require the old and new readers to agree on every historic result
    # except the new representation of zero/one/many renewal episodes.
    extended=inspect(5,d05,cap,old.PIN,base['journal'])
    prior=base['agent']['pending_renewal']
    observed,=[x for x in extended['agent']['pending_renewals']['episodes'] if x['start_in_probe_window']]
    need(observed['generation']==prior['generation']==161 and
         observed['counter_deltas_between_signed_samples']==prior['counts'],'pending_reference')
    saved=extended['agent'].pop('pending_renewals')
    for key in ('verified_archive','selected_worker'):
        extended.pop(key)
    extended['agent']['pending_renewal']=prior
    need(extended==base,'historical_disagreement')
    return saved


def replay(work,n,pin,c06_pin=None,directory=None):
    need(n in (5,6,7) and re.fullmatch('[a-f0-9]{64}',pin),'manifest_sha')
    location=lambda m:work/(run(m)+'-run')
    d05=location(5)
    h,cap,targets,base=prior_root(d05,location(4))
    need(sha((d05/'reassembled/close-c05/snapshot.tar').read_bytes())==SNAP05,'C05_snapshot_sha')
    extra=compare_base(d05,cap,base)
    if n==5:
        need(pin==old.PIN,'root_manifest')
        return dict(attempt='C05',source='historical_cross_check_only',journal=base['journal'],
                    verdict=base['verdict'],pending_renewals=extra,matched_historical_reader=True)
    links=[dict(attempt='C05',manifest_sha256=old.PIN,final_generation=162)]
    previous=d05
    for m in range(6,n+1):
        fresh=(directory if m==n and directory else location(m))
        expected=pin if m==n else c06_pin
        need(expected and expected not in [x['manifest_sha256'] for x in links],'missing_or_repeated_manifest')
        next_h,next_cap=archive(fresh,expected)
        result=prefix_check(m,fresh,next_cap,previous,(h,cap),targets)
        need(result['initial_generation']==links[-1]['final_generation'],'parent_generation')
        outcome=inspect(m,fresh,next_cap,expected,result)
        need(archive(fresh,expected)==(next_h,next_cap),'capture_changed')
        targets.append(read(next_cap/'target.json')['metadata']['uid'])
        links.append(dict(attempt=outcome['attempt'],manifest_sha256=expected,
                          final_generation=result['final_generation']))
        previous,h,cap=fresh,next_h,next_cap
    outcome['lineage']=links
    outcome['reference_cross_check']=True
    return outcome


def main():
    parser=argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('work',type=Path)
    parser.add_argument('attempt',choices=['C05','C06','C07'])
    parser.add_argument('--manifest-sha',required=True)
    parser.add_argument('--agent-digest',default=AGENT)
    parser.add_argument('--c06-sha')
    parser.add_argument('--directory',type=Path)
    o=parser.parse_args()
    try:
        need(o.agent_digest.removeprefix('sha256:')==AGENT,'unexpected_agent')
        out=replay(o.work,int(o.attempt[-1]),o.manifest_sha.lower(),o.c06_sha.lower() if o.c06_sha else None,o.directory)
        print(json.dumps(out,allow_nan=False,sort_keys=True,indent=2))
    except Exception as e:
        # Never include file paths, runtime identifiers or arbitrary raw exceptions.
        reason=str(e) if type(e) is ValueError and re.fullmatch('[a-z0-9_]{2,64}',str(e)) else type(e).__name__
        print(json.dumps(dict(verdict='INCONCLUSIVE',replay='rejected',error=reason)))
        return 3
    return 0


if __name__=='__main__':
    sys.exit(main())
