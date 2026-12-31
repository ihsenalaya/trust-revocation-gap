"""Check migration of identities across C04 and C05. No network attribution."""
import sys
import argparse
from pathlib import Path
import json
import re
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import recovery_c04 as c4
import recovery_c05 as c5
from recovery_verify import r,chain,read_commits,rec

def verify(directory,cap,prior):
    settings,inv,prefix,retry=[r.render.read(directory/(k+'.json')) for k in ('settings','inventory','prefix','retry')]
    prev=r.render.read(prior/'retry.json')
    r.check(prev['attempt']==c4.RETRY and prev['retry_of']==r.RETRY and retry['scope']==r.RUN and
            retry['prior_retry_sha256']==r.sha((prior/'retry.json').read_bytes()) and
            prev['prefix_sha256']==r.sha((prior/'prefix.json').read_bytes()) and
            prev['agent']==retry['prior_agent'] and retry['prior_agent']!=retry['agent'] and
            prev['prior_pod']!=retry['prior_pod'] and inv==r.render.read(prior/'inventory.json') and
            retry['prior_pins']=='retained-not-certified' and retry['revision']=='per-pod-program-pins-v1' and
            all(re.fullmatch('[0-9a-f]{64}',retry[k]) for k in ('inventory_sha256','prior_inventory_hash')),
            'prior retry does not match')
    p0=r.render.read(prior/'prefix.json')
    s0=r.render.read(prior/'settings.json')
    old=r.verify(p0['journal'],s0,inv)
    new=r.verify(prefix['journal'],settings,inv)
    r.check(old['Generation']<new['Generation'] and old['Binding']==new['Binding'] and
            old['Version']<new['Version'] and r.scope(s0,inv)==r.scope(settings,inv) and
            new['Generation']==retry['prior_generation'] and
            r.sha(prefix['journal']['data']['record'].encode())==retry['prior_record_sha256'],
            'changed signers or epoch not advanced')
    r.check(settings==r.render.read(cap/'settings.json') and inv==r.render.read(cap/'inventory.json') and
            retry['attempt']==c5.RETRY and retry['retry_of']==c4.RETRY and retry['agent']==settings['images']['agent'] and
            retry['prefix_sha256']==r.sha((directory/'prefix.json').read_bytes()) and retry['journal_uid']==inv['journal_uid'] and
            retry['previous_rv']==prefix['journal']['rv'],'different retry')
    foot=(cap/'SHA256SUMS').read_text().splitlines()
    required={'settings.json','inventory.json','journal.json','controller.jsonl','trg31-anchor.json','trg31-decision.json',
              'assessment.json','target.json','agent-created.jsonl'}
    seen=set()
    for s in foot:
        h,name=s.split('  ')
        r.check(re.fullmatch(r'\./[a-zA-Z0-9._-]+',name) and name not in seen and not (cap/name).is_symlink() and
                r.sha((cap/name).read_bytes())==h,'capture changed')
        seen.add(name)
    r.check({'./'+n for n in required}<=seen,'incomplete capture')
    current=r.render.read(cap/'journal.json')
    result=chain(settings,inv,prefix,read_commits(cap/'controller.jsonl'),current)
    a,d=prefix['local']
    anchor,public,ata,pod=[r.render.read(cap/(k+'.json')) for k in ('trg31-anchor','trg31-decision','assessment','target')]
    owned=[rec.unpack(s) for s in (cap/'agent-created.jsonl').read_bytes().splitlines()]
    r.check(anchor['metadata']['uid']==a['uid'] and public['metadata']['uid']==d['uid'] and
            ata['metadata']['uid']==inv['assessment_uid'] and anchor['data']['record']==current['data']['record'] and
            public['data']['generation']==str(result['final_generation']) and public['data']['state']==result['state'] and
            len(owned)==2 and all(x['target_uid']==pod['metadata']['uid']!=retry['prior_pod'] for x in owned),
            'anchor, target or local state not aligned')
    r.check(pod['metadata']['uid']!=prev['prior_pod'] and pod['status']['qosClass']=='BestEffort' and
            pod['status']['initContainerStatuses'][0]['restartCount']==0 and
            pod['status']['initContainerStatuses'][0]['state']['terminated']['exitCode']==0,
            'target Pod changed before first scope check')
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('directory',type=Path)
    parser.add_argument('capture',type=Path)
    parser.add_argument('prior',type=Path)
    a=parser.parse_args()
    print(json.dumps(verify(a.directory,a.capture,a.prior),indent=2))
