"""Verify the C02-to-C03 journal continuation only. This is not a network verifier."""
from pathlib import Path
import argparse
import json
import re
import sys
HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE.parents[1]/'audit')]
import recovery as r
import receipts as rec


def chain(c,i,prefix,rows,last):
    j=prefix['journal']
    prior=r.verify(j,c,i)
    gen0=prior['Generation']
    previous=j['rv']
    seen={previous}
    grants=withdrawals=0
    for row in rows:
        r.check(row['event']=='trg32_journal_commit' and row['scope_sha256']==r.scope(c,i) and
                row['previous_rv']==previous and row['rv'] and row['rv'] not in seen and
                row['record_sha256']==r.sha(row['data']['record'].encode()),'journal discontinuity')
        current=r.verify(row,c,i)
        r.check(current['Binding']==prior['Binding'] and current['Generation']==row['generation']==prior['Generation']+1
                and current['Version']>=prior['Version'],'generation regression')
        t=[rec.ns(current[x]) for x in ('Issued','Decided','Expires')]
        r.check(t[0]<=t[1]<t[2]<=t[1]+12*rec.NS,'lease bounds')
        if current['State']=='TRUSTED':
            r.check(current['Version']>prior['Version'] and t[0]>rec.ns(prior['Issued']) and
                    current['Action']=='' and t[2]<=t[0]+12*rec.NS,'old grant or bad action')
            grants+=1
        else:
            r.check(current['Action']=='quarantine' and current['State'] in ('Unknown','REVOKED','UNTRUSTED','DEGRADED'),
                    'unrecognized state')
            if current['State']=='REVOKED':
                r.check(grants>0,'no intervening grant')
                withdrawals+=1
        j=row
        prior=current
        previous=j['rv']
        seen.add(previous)
    r.check(j['rv']==last['metadata']['resourceVersion'] and last['metadata']['uid']==i['journal_uid']
            and j['data']==last['data'] and grants>0 and withdrawals>0,'no final signed transition')
    return {'scope':'journal_continuity_only','initial_generation':gen0,'final_generation':prior['Generation'],
            'commits':len(seen)-1,'trusted':grants,'revoked':withdrawals,'state':prior['State']}


def read_commits(path):
    for line in path.read_bytes().splitlines():
        # Controller also logs other events and plaintext diagnostics. Do not ignore a malformed commit.
        if b'trg32_journal_commit' not in line:
            continue
        yield rec.unpack(line)


def verify(directory,cap):
    settings,inv,prefix,retry=[r.render.read(directory/(k+'.json')) for k in ('settings','inventory','prefix','retry')]
    r.check(settings==r.render.read(cap/'settings.json') and inv==r.render.read(cap/'inventory.json') and
            retry['attempt']==r.RETRY and retry['retry_of']==r.RUN and retry['agent']==settings['images']['agent'] and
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
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('directory',type=Path)
    parser.add_argument('capture',type=Path)
    a=parser.parse_args()
    print(json.dumps(verify(a.directory,a.capture),indent=2))

