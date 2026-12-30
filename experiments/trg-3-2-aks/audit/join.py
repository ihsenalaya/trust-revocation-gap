"""Independent TCP and signed node-chain replay for one stable Pod.

The observer pins the node checkpoint and both clocks before replay. UTC
bounds are inclusive. No comparison across different monotonic domains.
"""
from pathlib import Path
import collections
import json
import re
import sys
sys.path.insert(0,str(Path(__file__).parent.resolve()))
import receipts as r
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

FLOWS = {(role, direction, mode) for role in ('target','witness')
         for direction in ('ingress','egress') for mode in ('new','established')}
POD_FIELDS = ('pod_uid','cgroup_id','app_cgroup_id','runtime_sha256')
SHARED = ('node','boot_id','assessment_uid','workload_uid','image','object_sha256',
          'anchor_uid','decision_uid','run','session')
ERRORS = (ValueError,TypeError,KeyError,IndexError,InvalidSignature,AttributeError,OverflowError)


def bound(pair):
    a,b=pair
    r.need(type(a) is int and type(b) is int and 0<a<=b<=a+r.CLOCK,'clock')
    return a,b


def aggregate(body):
    # The 64 KiB limit of receipts.unpack still applies to every envelope,
    # payload and signed record. A full multi-Pod recording is much larger.
    r.need(type(body) is bytes and 0<len(body)<=64<<20,'archive size')
    return json.loads(body,object_pairs_hook=r.unique,parse_constant=lambda _:r.need(False,'constant'))


def instance(obj):
    return tuple(obj[k] for k in POD_FIELDS)


def interleaved(cfg,who,caps,seal):
    """Same signed scope on one node. Never filter before authenticating all links."""
    signer=r.b64(who['agent_key'])
    r.need(signer not in (r.b64(cfg['PublicKeyB64']),r.b64(cfg['SourceKeyB64'])),'key separation')
    key=Ed25519PublicKey.from_public_bytes(signer)
    domain=r.scope_hash(cfg)
    r.need(cfg['Backend']=='C' and who['image']==cfg['Image'] and all(who[k] for k in SHARED),'scope')
    roster={}
    groups=set()
    runtimes=set()
    for pod in [who]+who['peers']:
        uid,parent,app,runtime=instance(pod)
        r.need(type(uid) is str and uid and uid not in roster and type(runtime) is str and runtime and runtime not in runtimes
               and all(type(v) is int and v>0 and v not in groups for v in (parent,app))
               and parent!=app and all(pod.get(k,who[k])==who[k] for k in SHARED),'peer identity')
        groups.update((parent,app))
        runtimes.add(runtime)
        roster[uid]=pod
    prev,index,seq=(who[k] for k in ('prev_sha256','index','seq'))
    epoch,head=who['generation_floor'],who['record_floor']
    r.need(index>=0 and ((index==0)==(prev==r.ZERO)) and re.fullmatch('[a-f0-9]{64}',prev),'origin')
    r.need(len(caps)>=2 and seal['lost']==0 and seal['restarts']==0 and seal['events']==len(caps),'coverage')
    rows=[]
    latest={}
    for cap in caps:
        raw=cap['line'].encode()
        envelope=r.unpack(raw)
        r.need(set(envelope)=={'key_id','schema','signature','payload'} and
               envelope['schema']==r.SCHEMA and envelope['key_id']==r.sha(signer),'envelope')
        payload=r.b64(envelope['payload'])
        key.verify(r.b64(envelope['signature']),payload)
        d=r.unpack(payload)
        uid=d['pod_uid']
        r.need(d['schema']==r.SCHEMA and d['key_id']==r.sha(signer) and d['backend']=='C'
               and d['scope_sha256']==domain and uid in roster and
               all(type(d[k])==type(who[k]) and d[k]==who[k] for k in SHARED) and
               all(type(d[k])==type(roster[uid][k]) and d[k]==roster[uid][k] for k in POD_FIELDS),'changed-instance')
        for k in r.COUNTERS+['mono_lo_ns','mono_hi_ns','mono_ns','utc_ns','active_lo_ns','active_hi_ns',
                            'boot_ns','requested_mono_ns','received_mono_ns','generation','index','seq']:
            r.need(type(d[k]) is int and d[k]>=0,'integer')
        r.need(d['prev_sha256']==prev and d['index']==index+1 and d['seq']==seq+1,'gap')
        r.need(0<d['active_lo_ns']<=d['active_hi_ns']<=d['mono_ns']==d['mono_hi_ns']
               and 0<=d['mono_hi_ns']-d['mono_lo_ns']<=r.CLOCK,'clock')
        lo,hi=bound((cap['utc_lo_ns'],cap['utc_hi_ns']))
        r.need(-r.CLOCK<=lo-d['utc_ns']<=hi-d['utc_ns']<=r.MAX_AGE,'stale')
        rec,digest=r.decision(cfg,cap['snapshot'],d['utc_ns'])
        r.need(digest==d['record_sha256'] and rec['Generation']==d['generation']>=epoch
               and (epoch!=d['generation'] or digest==head)
               and rec['Binding']['AssessmentUID']==who['assessment_uid']
               and rec['Binding']['WorkloadUID']==who['workload_uid'],'anchor')
        r.need(d['applied'] is True and d['pending'] is False and type(d['allow']) is bool,'pending')
        if rec['State']=='TRUSTED':
            r.need(d['allow'] and d['expired'] is False and
                   0<d['deadline_boot_ns']-d['boot_ns']<=12*r.NS,'not-granted')
        else:
            r.need(not d['allow'],'revoked-allowed')
        if rows:
            prior=rows[-1]
            r.need(prior['mono_ns']<d['mono_ns'] and prior['boot_ns']<d['boot_ns'] and
                   prior['utc_ns']<=d['utc_ns']+r.CLOCK,'node clock')
        if uid in latest:
            r.need(all(d[k]>=latest[uid][k] for k in r.COUNTERS),'counter reset')
        rows.append(d)
        latest[uid]=d
        epoch,head=d['generation'],digest
        prev,index,seq=r.sha(raw),index+1,seq+1
    r.need(index==seal['index'] and prev==seal['last_sha256'],'tail')
    return rows


def chain(cfg,who,caps,seal):
    # Keep the original verifier for a stream without interleaved identities.
    rows=(interleaved(cfg,who,caps,seal) if who.get('peers') else r.stream(cfg,who,caps,seal))
    low=min(d['utc_ns']-d['mono_hi_ns'] for d in rows)
    high=max(d['utc_ns']-d['mono_lo_ns'] for d in rows)
    r.need(high-low<=r.CLOCK,'drift')
    for cap,d in zip(caps,rows):
        dec=r.unpack(cap['snapshot']['anchor'].encode())
        r.need(type(d['updated']) is bool and
               0<d['requested_mono_ns']<=d['received_mono_ns']<=d['active_lo_ns']
               and d['active_hi_ns']<=d['mono_lo_ns'],'local clock order')
        r.need(d['decided_at_ns']==r.ns(dec['Decided']) and d['expires_at_ns']==r.ns(dec['Expires']),
               'signed decision times')
    target=[d for d in rows if instance(d)==instance(who)]
    r.need(len(target)>=2,'short target chain')
    return target,(low,high)


def activation(d,offset,external=None):
    """Never use a narrower external interval to improve the timing verdict."""
    lo,hi=bound((d['active_lo_ns']+offset[0],d['active_hi_ns']+offset[1]))
    if external is not None:
        r.need(external['activation_mono']==[d['active_lo_ns'],d['active_hi_ns']] and
               external['generation']==d['generation'] and external['record_sha256']==d['record_sha256'],
               'wrong activation')
        left,right=bound(external['active_utc'])
        r.need(max(left,lo)<=min(right,hi),'UTC inconsistent with signed activation')
        lo,hi=bound((min(lo,left),max(hi,right)))
    return lo,hi


def window(source,pins,signed,offset,gaps):
    t0=bound(source['decision_utc'])
    r.need(type(source['generation']) is int and source['generation']>0,'generation')
    transitions=[i for i,d in enumerate(signed) if d['generation']==source['generation']
                 and d['updated'] is True and d['allow'] is False]
    r.need(len(transitions)==1 and source['record_sha256']==pins['record_sha256'],'revocation')
    idx=transitions[0]
    a=signed[idx]
    t2=activation(a,offset,source)
    r.need(idx>0 and all(d['allow'] and d['generation']<a['generation'] for d in signed[:idx])
           and signed[0]['utc_ns']+r.CLOCK<t0[0],'initial state')
    r.need(t0[0]<=t2[1] and a['decided_at_ns']<=t0[1],'impossible decision order')
    if t0[1]>=t2[0]:
        gaps.append('ambiguous T0/T2 order')
    later=next((i for i in range(idx+1,len(signed)) if signed[i]['allow']),len(signed))
    restore=None
    if later<len(signed):
        d=signed[later]
        r.need(d['updated'] and d['generation']>a['generation'] and
               all(x['allow'] for x in signed[later:]),'ambiguous reauthorization')
        restore=activation(d,offset,source.get('restoration'))
        r.need(t2[1]<restore[0] and d['decided_at_ns']<=restore[1],'restore order')
        if source.get('restoration') is None or d['record_sha256']!=pins.get('restore_record_sha256'):
            gaps.append('unlinked reauthorization')
    elif source.get('restoration') is not None or pins.get('restore_record_sha256') is not None:
        gaps.append('missing signed reauthorization')
    return t0,t2,restore,a,signed[later-1]


def overlaps(a,b):
    return a[0]<=b[1] and b[0]<=a[1]


def probe(x,k,t2,restore,bad,gaps,counts,covered_until):
    """A peer can receive even if the client ultimately times out."""
    start,end=bound(x['sent']),bound(x['done'])
    echo=x['result']=='echo'
    received=x['received_at_peer']
    r.need(x['result'] in ('echo','timeout','reset') and type(received) is bool
           and start[0]<=end[1],'probe')
    if start[1]>=end[0]:
        gaps.append('uncertain send/completion order')
    if echo:
        r.need(received and x['peer_id']==x['id'],'uncorrelated response')
    if received:
        # A sink receipt linked to this probe ID survives a client timeout.
        # peer_id is the echoed identifier and can be null without a reply.
        r.need(x.get('peer_id') in (None,x['id']),'uncorrelated receipt')
    rx=bound(x['received_utc']) if x.get('received_utc') is not None else None
    if rx is not None:
        r.need(received and start[0]<=rx[1] and (not echo or rx[0]<=end[1]),'impossible peer time')
        if start[1]>=rx[0] or (echo and rx[1]>=end[0]):
            gaps.append('uncertain peer order')
    if k[0]=='witness':
        if not echo:
            bad.append('witness loss')
        return
    if overlaps(start,t2) or (restore and overlaps(start,restore)):
        gaps.append('ambiguous send at transition')
    if start[1]<t2[0]:
        if echo and end[0]>t2[1]:
            counts['inflight_replies_after_t2']+=1
        if rx and rx[0]>t2[1]:
            counts['inflight_deliveries_after_t2']+=1
        if (echo and overlaps(end,t2)) or (rx and overlaps(rx,t2)):
            gaps.append('ambiguous inflight delivery or reply')
        return
    if start[0]<=t2[1]:
        return
    if restore and start[0]>restore[1]:
        if echo:
            counts['restored_echoes']+=1
        return
    if restore and start[1]>=restore[0]:
        return
    if not received:
        if restore and end[1]>=restore[0]:
            gaps.append('probe spans reauthorization')
        return
    # A timeout/reset is not an upper bound on delivery. A correlated echo is.
    latest=rx[1] if rx else end[1] if echo else None
    if latest is not None and latest>covered_until:
        gaps.append('delivery outside signed window')
        return
    if restore and (latest is None or latest>=restore[0]):
        if rx and rx[0]>restore[1]:
            counts['delivery_after_reauthorization']+=1
        gaps.append('delivery not proven before reauthorization')
        return
    counts['post_activation_deliveries']+=1
    counts['post_activation_'+x['result']]+=1
    bad.append('post-activation success' if echo else 'post-activation delivery')


def evaluate(cfg,identity,captures,seal,observation,pins):
    bad,gaps=[],[]
    times={}
    counts=collections.Counter()
    try:
        r.need(pins['external_sha256']==r.sha(observation) and pins['identity_sha256']==r.sha(identity)
               and pins['capture_sha256']==r.sha(captures),'unsealed')
        who=r.unpack(identity)
        source=aggregate(observation)
        for k in POD_FIELDS+('run','image','node','boot_id'):
            r.need(type(source[k])==type(who[k]) and source[k]==who[k],'foreign observation')
        r.need(source['observer_key_id']!=r.sha(r.b64(who['agent_key'])) and
               source['observer_key_id']==pins['observer_key_id'],'observer identity')
        if source['runtime_alive'] is not True:
            gaps.append('no live target')
        if source['lost']!=0 or source['clock_samples']!=481 or not 0<=source['clock_span_ns']<=r.CLOCK:
            gaps.append('observer quality')
        # A correlated witness failure is independently observable even if
        # the kernel trace is later rejected. Never infer a target T2 here.
        for x in source['probes']:
            if tuple(x.get('flow',())) in FLOWS and x['flow'][0]=='witness' and x.get('id') and x.get('result') in ('timeout','reset'):
                bad.append('witness loss')
        signed,offset=chain(cfg,who,aggregate(captures),seal)
        t0,t2,restore,a,last=window(source,pins,signed,offset,gaps)
        times=dict(decision_utc=t0,active_utc=t2,restore_utc=restore)
        byflow={k:[] for k in FLOWS}
        ids=set()
        for x in source['probes']:
            try:
                k=tuple(x['flow'])
                r.need(k in byflow and x['id'] and x['id'] not in ids,'duplicate or foreign flow')
                ids.add(x['id'])
                probe(x,k,t2,restore,bad,gaps,counts,signed[-1]['utc_ns']-r.CLOCK)
                byflow[k].append(x)
            except ERRORS as exc:
                gaps.append(str(exc) if type(exc) is ValueError else type(exc).__name__)
        for k,events in byflow.items():
            r.need(len(events)==pins['n_per_flow'] and
                   [x['seq'] for x in events]==list(range(len(events))),'coverage')
            if k[2]=='established':
                r.need(len({x['session'] for x in events})==1 and events[0]['session'] and
                       all(x['reconnected'] is False for x in events),'session changed')
            else:
                r.need(len({x['session'] for x in events})==len(events) and
                       all(x['session'] and x['syn_seen'] is True for x in events),'SYN')
            r.need(any(x['done'][1]<t0[0] and x['result']=='echo' for x in events),'baseline')
            r.need(all(b['sent'][0]>a0['sent'][1] and b['sent'][1]-a0['sent'][0]<=pins['max_gap_ns']
                       for a0,b in zip(events,events[1:])), 'cadence')
            after=[x for x in events if x['sent'][0]>t2[1] and (not restore or x['done'][1]<restore[0])]
            r.need(len(after)>=5 and after[-1]['sent'][0]-after[0]['sent'][1]>=r.NS,'short window')
            r.need(last['utc_ns']>=max(x['done'][1] for x in after)+r.CLOCK,'short denial receipt')
            if restore:
                r.need(any(x['sent'][0]>restore[1] and x['result']=='echo' for x in events),'unverified return')
        r.need(signed[-1]['utc_ns']>=max(x['done'][1] for x in source['probes'])+r.CLOCK,'short receipt')
        for d in ('ingress','egress'):
            for metric in ('syn_drops','payload_drops'):
                key=d+'_'+metric
                r.need(last[key]>a[key] and last[key]==source['end'][key] and
                       a[key]==source['start'][key],'independent counter')
    except ERRORS as exc:
        gaps.append(str(exc) if type(exc) is ValueError else type(exc).__name__)
    return dict(verdict='failed' if bad else 'inconclusive' if gaps else 'confirmed',
                violations=sorted(set(bad)),issues=sorted(set(gaps)),counts=dict(counts),times=times)
