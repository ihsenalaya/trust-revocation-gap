"""Read the pseudonymous TCP traces, never the collector verdict."""
import argparse
import csv
import io
import json
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
import traffic_check as check
from traffic_check import need

VARIANTS={'1':'serial','2':'parallel','3':'thin'}
FIELDS=('revoke_ns','deny_hi_ns','grant_ns','allow_lo_ns','allow_hi_ns','run')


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
    r=check.verify(data['tcp'],**{k:a[k] for k in FIELDS})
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
    return row,[dict(base,**flow) for flow in r['flows']], [dict(base,**x) for x in r['delayed']]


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
    outputs={'results.csv':[], 'flows.csv':[], 'delayed.csv':[]}
    seen=set()
    images={}
    raw=set()
    for f in sorted((ROOT/'proof').glob('*.json')):
        rows,flows,late=measure(f)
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
        print(f.stem,variant,rows['decision_to_map_upper_ms'],rows['verdict_tcp'],
              rows['primary_post_grant_strict_ok'],rows['primary_post_grant_strict_n'],
              rows['primary_post_allow_strict_ok'],rows['primary_post_allow_strict_n'],
              rows['primary_first_all_from_grant_ms'])
    need(seen=={(n,v) for n in 'AB' for v in VARIANTS.values()}, 'coverage')
    need(images['thin'][1]==images['parallel'][1] and len(set(images.values()))==3,'variants')
    for file,rows in outputs.items():
        path=ROOT/file
        result=render(rows)
        if args.generate and not path.exists():
            with path.open('xb') as f:
                f.write(result)
        need(path.read_bytes().replace(b'\r\n',b'\n')==result,file+' mismatch')


if __name__=='__main__':
    main()
