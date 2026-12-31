"""Read the pseudonymous TCP traces, never the collector verdict."""
import argparse
import csv
import io
import json
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
import traffic39 as traffic
from traffic39 import need
import authority39
check=traffic.readers()

VARIANTS={"1":"standby","2":"bounded","3":"early"}


def ms(ns):
    return round(ns/1e6,6)


def measure(p):
    data=json.loads(p.read_bytes(),object_pairs_hook=check.fast.unique)
    a=data['authority']
    need(a['run']==p.stem and a['worker']==p.stem[-5].upper() and
         a['guard_verified'] and a['reports_verified']==3 and
         a['detached_observed'] and a['cleanup']=='verified','private verification receipt')
    need(a['offset_range_ns']<=check.EPS and a['final_channel']=='TRUSTED/applied','state')
    g=a['grant_ns']
    lo,hi=a['allow_lo_ns'],a['allow_hi_ns']
    policy=a['policy']
    absent=policy['policy_absent']['post_ns']
    need(a['revoke_ns']<a['deny_hi_ns']<=a['revoke_final_hi_ns']<g<
         policy['policy_delete']['pre_ns']<policy['policy_delete']['post_ns']<=
         policy['policy_absent']['pre_ns']<absent<lo<=hi,'policy')
    t=a['timings'][-1]
    need([z['grant'] for z in a['timings']]==[1,0,1] and t['g']==a['decisions_verified']
         and t['operation']=='applied' and t['decision_to_map_hi_ns']==hi-g
         and 0<=t['decision_to_map_lo_ns']<=lo-g,'decision chain')
    reads=a['release_reads']
    gets=sum(len(x['gets']) for x in reads)
    need(gets==a['retry_gets']+7 and len(reads)==a['retry38_n']+1 and
         [x['step'] for x in reads[-1]['gets']]==
         ['journal','ata','decision','anchor','decision_again','anchor_again','journal_again']
         and all(x['ok'] for x in reads[-1]['gets']),'release read trace')
    authority39.verify_public(a)
    r=traffic.verify(data['tcp'],a,a['hint_ns'])
    need(r['at_ns']==a['at_ns'],'clock')
    base={'run':p.stem,'node':a['worker'],'variant':VARIANTS[p.stem[-2]]}
    row=dict(base,verdict_tcp=r['verdict'],map_under_200ms=hi-g<200000000,
             decision_to_map_lower_ms=ms(t['decision_to_map_lo_ns']),
             decision_to_map_upper_ms=ms(hi-g),signal_to_decision_ms=ms(t['signal_to_decision_ns']),
             decision_to_absent_ms=ms(absent-g),absent_to_map_upper_ms=ms(hi-absent),
             decision_to_deny_upper_ms=ms(a['deny_hi_ns']-a['revoke_ns']),
             retries=a['retry38_n'],decision_reads=gets,peak_final_reads=t['peak_get'],
             counter_ingress_drops=a['deny_counters'][0]['Drops'],
             counter_egress_drops=a['deny_counters'][1]['Drops'],
             guard_signed=a['guard_verified'],reports=a['reports_verified'],
             observer_detached=a['detached_observed'],link_lookup_denials=a['direct_link_lookup_denied'],
             archive_sha256=a['raw_sha256'])
    row.update(r['summary'])
    row['allow_to_ready_ms']=ms(a['enabled_ns']-hi)
    row.update(r['properties'])
    for phase in ('allow','grant'):
        field='post_'+phase+'_strict'
        groups=['primary_'+field,'fast_'+field]
        row[field]=('FAIL' if any(row[k+'_ok']<row[k+'_n'] for k in groups)
                    else 'INCONCLUSIVE' if any(not row[k+'_n'] for k in groups)
                    else r['properties']['after_'+phase])
    # Reconstruct the two ordered streams. Quantify request holding without
    # restarting the SLA at write or receiving the signed notice.
    clean,_,_,frames=traffic.split(data['tcp'], check)
    original=check.fast.PAIRS
    try:
        check.fast.PAIRS=tuple(f for f in original if f!='ct')
        _,at,singles,events=check.unpack(clean)
    finally:
        check.fast.PAIRS=original
    streams={f:list(check.primary(f,at,events)) for f in ('ct_new','tw_new','tw_keep')}
    streams['tw_fast']=list(check.auxiliary('tw',at,singles,a['revoke_ns'],a['deny_hi_ns']))
    for route in r['routes']:
        flow=route['flow']
        stream=(traffic.keep_rows(check,at,events) if flow=='ct_keep'
                else traffic.fast_rows(check,at,frames))[0]
        streams[flow]=stream
        window=[x for x in stream if hi<x['s']<a['enabled_ns']]
        route.update(
            map_to_notice_n=len(window),map_to_notice_ok=sum(x['ok'] for x in window),
            cross_map_writes=sum(x['s']<lo and x['w']>hi for x in stream),
            max_offer_to_write_ms=ms(max(x['w']-x['s'] for x in stream)),
            max_post_allow_latency_ms=ms(max(x['r']-x['s'] for x in stream if x['s']>hi))
                if any(x['s']>hi for x in stream) and all(x['r'] is not None for x in stream if x['s']>hi)
                else None)
    misses=[]
    for f,stream in streams.items():
        def delta(t):
            return None if t is None else ms(t-g)
        missed=[x for x in stream if x['s']>g and not x['ok']]
        flow=next(y for y in r['flows'] if y['flow']==f)
        for t,phase in ((g,'grant'),(hi,'allow')):
            k='post_'+phase+'_strict'
            need(sum(x['s']>t for x in missed)==flow[k+'_n']-flow[k+'_ok'],'miss reconciliation')
        for x in missed:
            misses.append(dict(base,flow=f,slot=x['i'],start_ms=delta(x['s']),
                write_ms=delta(x['w']),activation_lower_ms=delta(lo),activation_upper_ms=delta(hi),
                notice_ready_ms=delta(a['enabled_ns']),server_ms=delta(x['rx']),reply_ms=delta(x['r']),
                latency_ms=None if x['r'] is None else ms(x['r']-x['s']),
                started_before_map=x['s']<lo,started_after_map=x['s']>hi))
    return row,[[dict(base,**x) for x in r[k]] for k in ('flows','delayed','routes')]+[misses]


def render(rows):
    buf=io.StringIO()
    writer=csv.DictWriter(buf,fieldnames=rows[0].keys(),lineterminator='\n')
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue().encode()


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--generate',action='store_true')
    args=parser.parse_args()
    outputs={'results.csv':[], 'flows.csv':[], 'delayed.csv':[], 'routes.csv':[], 'comparison.csv':[], 'timeouts.csv':[]}
    with (ROOT.parent/'regrant38'/'results.csv').open() as f:
        baseline={x['node']:x for x in csv.DictReader(f) if x['variant']=='thin'}
    seen=set()
    images={}
    raw=set()
    for f in sorted((ROOT/'proof').glob('*.json')):
        rows,(flows,late,routes,misses)=measure(f)
        node,variant=rows['node'],rows['variant']
        need((node,variant) not in seen and rows['archive_sha256'] not in raw,'duplicate')
        seen.add((node,variant))
        raw.add(rows['archive_sha256'])
        a=json.loads(f.read_bytes())['authority']
        pin=a['agent_image'], a['controller_image']
        need(images.setdefault(variant,pin)==pin,'mixed images')
        outputs['results.csv'].append(rows)
        outputs['flows.csv'].extend(flows)
        outputs['delayed.csv'].extend(late)
        outputs['routes.csv'].extend(routes)
        outputs['timeouts.csv'].extend(misses)
        for group in ('primary','fast'):
            for phase in ('grant','allow'):
                k=group+'_post_'+phase+'_strict'
                ref=baseline[node]
                def counts(x):
                    n,ok=int(x[k+'_n']),int(x[k+'_ok'])
                    return n,ok,n-ok
                bn,bo,bf=counts(ref)
                an,ao,af=counts(rows)
                outputs['comparison.csv'].append(dict(node=node,group=group,after=phase,
                    reference=ref['run'],before_n=bn,before_ok=bo,before_misses=bf,
                    current=rows['run'],after_n=an,after_ok=ao,after_misses=af))
        print(f.stem,variant,rows['decision_to_map_upper_ms'],rows['verdict_tcp'],
              rows['primary_post_grant_strict_ok'],rows['primary_post_grant_strict_n'],
              rows['primary_post_allow_strict_ok'],rows['primary_post_allow_strict_n'],
              rows['primary_first_all_from_grant_ms'])
    need(seen=={(n,v) for n in 'AB' for v in VARIANTS.values()}, 'coverage')
    need(images['standby']==('sha256:b8154c77290dd40b278577e38fa06eef298982424c887a9d9bcba5f60517b570',
                             'sha256:089044aefc29d64a538a10b2906bd92a5e558637206efb3c9e1eef6c61eecbf1'),'images')
    need(images['bounded']==('sha256:d176e203101c5508c2f994b492a052a03bc096535cf7130b38e087333fddcf16',
                             images['standby'][1]),'bounded images')
    need(images['early']==('sha256:a602a41ab692bc67c3c04228316d9e310391b3ea5078f0558d2d5575724df382',
                           images['standby'][1]),'early images')
    for file,rows in outputs.items():
        path=ROOT/file
        result=render(rows)
        if args.generate and not path.exists():
            with path.open('xb') as f:
                f.write(result)
        need(path.read_bytes().replace(b'\r\n',b'\n')==result,file+' mismatch')


if __name__=='__main__':
    main()
