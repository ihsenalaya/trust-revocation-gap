"""Read the signed C16 chain and print relative, non-identifying transport diagnostics only."""
import argparse, base64, json, sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import project_idle as pr
from common import need,tab,readset,timing
sys.path.insert(0,str(HERE.parent/'app'))
import review_app as app


def inspect(work):
    d=work/'trg32-pilot-c-16-run'
    summary,=tab(readset(HERE/'inputs-A')['summary.csv'])
    need(summary['source_sha256']=='7dd8588979c900396a900d4b3fd220fe23de4d7d88a4f0ade6bd584fc61b05bc' and
         summary['prefix_sha256']=='e69bdb5a5ed3491d17170cda12419127545314732da7164d474aac7210aa493d','C16')
    result,pin=pr.verified(d,16,[summary['source_sha256']]*2,[summary['prefix_sha256']]*2,'replayed-mixed.json')
    need(pin==summary['receipt_sha256'],'replay drift')
    rows,_=app.from_archives(d,result,work/'trg32-pilot-c-14-run')
    stale={(x['src'],x['mode'],x['seq']) for x in rows if x['decision']=='stale_generation'}
    delayed={(x['src'],x['mode'],x['seq']) for x in rows if x['deferred']}
    expired={(x['src'],x['mode'],x['seq']) for x in rows if x['decision']=='expired'}
    need(stale=={(s,'persistent',i) for s in ('client','target') for i in range(38,88)} and
         delayed=={(s,'persistent',i) for s in ('client','target') for i in range(40,88)} and
         expired=={('client','persistent',i) for i in range(88,92)},'classification')
    folder=d/'reassembled/capture'
    signed=[json.loads(base64.b64decode(z['payload'],validate=True)) for z in pr.proj.logs(folder,'agent')]
    records={z['seq']:z for z in signed}
    phases=result['live120']['signed_transitions']
    deny,restore=[records[phases[t]['seq']] for t in ('initial','restored')]
    at=restore['active_hi_ns']
    linked={}
    for role in ('client','target'):
        for entry in pr.proj.logs(folder,role):
            event=entry['data']
            m=event.get('message')
            if not m or m['mode']!='persistent' or 'target' not in (m['src'],m['dst']):continue
            item=linked.setdefault((m['src'],m['seq']),{})
            need(item.setdefault('msg',m)==m and entry['kind'] not in item,'message link')
            item[entry['kind']]=event
    for role in ('client','target'):
        series=[linked[role,i] for i in range(864)]
        need(sum('connect' in p for p in series)==1 and 'connected' in series[0] and
             len({p['msg']['connection'] for p in series})==1 and
             len({p['received']['server_token'] for p in series if 'received' in p})==1 and
             all(series[i]['sent']['after']['hi']<deny['active_lo_ns'] and
                 series[i]['received']['when']['lo']>at for i in (38,39)), 'socket or prior frames')
    train=[linked['client',i]['received']['when'] for i in range(38,93)]
    need(all(a['hi']<b['lo'] for a,b in zip(train,train[1:])),'delivery order')
    start=train[0]['lo']
    print('stale delayed expired',len(stale),len(delayed),len(expired))
    print('first and last prior reads ms',timing(start-at),timing(train[49]['lo']-at))
    print('slot start send_end read app_age echo check_duration expiry_before_first_read remaining_lease (ms)')
    for i in range(88,93):
        v=linked['client',i]
        begin=v['attempt']['begin']['lo']
        op=v['app_result']
        ticket=v['app_issue']['op']
        grant=records[op['grant']]
        need(ticket['g']==grant['generation']==39 and ticket['v'] and
             ticket['r']==grant['record_sha256'] and v['result']['outcome']==('ok' if i==92 else 'timeout') and
             op['after']-op['before']==int(i==92) and grant['deadline_boot_ns']>op['boot']+9*10**9,'grant')
        if i!=92:
            need(v['result']['when']['hi']<start and start>begin+app.LIMIT,'prior failure')
        print(i,*(timing(t) for t in (begin-at,v['sent']['after']['hi']-at,v['received']['when']['lo']-at,
          op['check']-begin,v['reply']['when']['lo']-begin,op['ns'],start-begin-app.LIMIT,
          grant['deadline_boot_ns']-op['boot'])))


if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('--work',type=Path,required=True)
    inspect(cli.parse_args().work)
