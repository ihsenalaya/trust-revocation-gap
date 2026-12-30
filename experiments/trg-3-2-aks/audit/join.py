"""One fixed-identity interval, with independent TCP endpoints and kernel counters.

The caller supplies the pinned observation receipt and calibrated UTC bounds
from both endpoints. No subtraction across boot time domains.
"""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).parent.resolve()))
import receipts as r
from cryptography.exceptions import InvalidSignature

FLOWS = {(role, direction, mode) for role in ('target','witness')
         for direction in ('ingress','egress') for mode in ('new','established')}


def bound(pair):
    a,b=pair
    r.need(type(a) is int and type(b) is int and 0<a<=b<=a+r.CLOCK,'clock')
    return a,b


def evaluate(cfg, identity, captures, seal, observation, pins):
    """The two independent input hashes must be furnished by the auditor, not the agent."""
    bad, gaps = [], []
    try:
        r.need(pins['external_sha256']==r.sha(observation) and
               pins['identity_sha256']==r.sha(identity) and
               pins['capture_sha256']==r.sha(captures),'unsealed')
        who = r.unpack(identity)
        source = r.unpack(observation)
        for k in ('pod_uid','cgroup_id','app_cgroup_id','run','image','node','boot_id','runtime_sha256'):
            r.need(source[k]==who[k],'foreign observation')
        r.need(source['observer_key_id']!=r.sha(r.b64(who['agent_key'])) and
               source['observer_key_id']==pins['observer_key_id'],'observer identity')
        t0=bound(source['decision_utc'])
        t2=bound(source['active_utc'])
        r.need(t0[0]<=t2[1] and source['runtime_alive'] is True,'no live target')
        if source['lost']!=0 or source['clock_samples']!=481 or not 0<=source['clock_span_ns']<=r.CLOCK:
            gaps.append('observer quality')
        byflow={k:[] for k in FLOWS}
        ids=set()
        for x in source['probes']:
            k=tuple(x['flow'])
            r.need(k in byflow and x['id'] not in ids,'duplicate or foreign flow')
            ids.add(x['id'])
            start,end=bound(x['sent']),bound(x['done'])
            r.need(start[0]<=end[1] and x['result'] in ('echo','timeout','reset'),'probe')
            if x['result']=='echo':
                r.need(x['peer_id']==x['id'] and x['received_at_peer'] is True,'uncorrelated response')
                if k[0]=='target' and start[0]>t2[1]:
                    bad.append('post-activation success')
            elif k[0]=='witness':
                bad.append('witness loss')
            byflow[k].append(x)
        for k,events in byflow.items():
            r.need(len(events)==pins['n_per_flow'] and
                   [x['seq'] for x in events]==list(range(len(events))),'coverage')
            if k[2]=='established':
                r.need(len({x['session'] for x in events})==1 and events[0]['session'] and
                       not any(x['reconnected'] for x in events),'session changed')
            else:
                r.need(len({x['session'] for x in events})==len(events) and
                       all(x['syn_seen'] is True for x in events),'SYN')
            r.need(any(x['done'][1]<t0[0] and x['result']=='echo' for x in events),'baseline')
            r.need(all(0<b['sent'][0]-a['sent'][0]<=pins['max_gap_ns'] for a,b in zip(events,events[1:])), 'cadence')
            after = [x for x in events if x['sent'][0]>t2[1]]
            r.need(len(after)>=5 and after[-1]['sent'][0]-after[0]['sent'][1]>=r.NS,'short window')
        signed = r.stream(cfg,who,r.unpack(captures),seal)
        transitions=[d for d in signed if d['generation']==source['generation'] and d['updated'] is True and d['allow'] is False]
        r.need(len(transitions)==1 and transitions[0]['record_sha256']==source['record_sha256'],'revocation')
        a=transitions[0]
        r.need(source['activation_mono']==[a['active_lo_ns'],a['active_hi_ns']] and
               source['record_sha256']==pins['record_sha256'],'wrong activation')
        r.need(signed[0]['allow'] and signed[0]['utc_ns']<t0[0] and
               all(not d['allow'] for d in signed[signed.index(a):]),'state change')
        last=signed[-1]
        r.need(last['utc_ns']>=max(x['done'][1] for x in source['probes'])+r.CLOCK,'short receipt')
        for d in ('ingress','egress'):
            for metric in ('syn_drops','payload_drops'):
                key=d+'_'+metric
                r.need(last[key]>a[key] and last[key]==source['end'][key] and
                       a[key]==source['start'][key],'independent counter')
    except (ValueError,TypeError,KeyError,IndexError,InvalidSignature,AttributeError) as e:
        gaps.append(type(e).__name__)
    return dict(verdict='failed' if bad else 'inconclusive' if gaps else 'confirmed',
                violations=sorted(set(bad)),issues=gaps)
