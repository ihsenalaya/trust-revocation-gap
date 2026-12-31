"""Independent set intersection. Never equate a client timeout with a delayed arrival."""
from pathlib import Path
import argparse, json, sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import common as g
from common import need, HERE, PAIRS, FLOWS, sha, tab, emit, c


def join(flow, ref, events, projection):
    src,dst,mode=flow.split('_')
    table={}
    for role,actions in ((src,('attempt','result','sent','reply')),(dst,('received','responded'))):
        for event in events[role]:
            key=event['kind']
            if key not in actions:continue
            val=event['data']
            msg=val['message']
            if (msg['src'],msg['dst'],msg['mode'])!=(src,dst,mode):continue
            row=table.setdefault(msg['seq'],{})
            need(row.setdefault('message',msg)==msg and key not in row,'sequence or nonce mismatch')
            row[key]=val
    need(sorted(table)==list(range(864)) and all('attempt' in r and 'result' in r for r in table.values()),
         'incomplete trajectory')
    delayed=set(ref['delayed_sequences'])
    after={k for k,r in table.items() if r['result']['outcome']!='ok' and 'reply' in r and
           r['reply']['when']['lo']>r['result']['when']['hi']}
    need(len(after)==ref['reply_after_client_failure']==projection['reply_after_client_failure'],'late total')
    if ref['received_after_reopening'] is None:
        need(not delayed and projection['received_after_reopening'] is None,'unavailable classification')
        return dict(delayed=None,with_echo=None,result_ok=None,result_timeout=None,result_other=None,
                    delayed_echo_after_failure=None,echo_after_failure_elsewhere=None,all_echo_after_failure=len(after))
    need(len(delayed)==len(ref['delayed_sequences'])==ref['received_after_reopening']==projection['received_after_reopening']
         and all({'sent','received'}<=set(table[k]) for k in delayed),'delayed linkage')
    echoed={k for k in delayed if 'reply' in table[k]}
    ok={k for k in delayed if table[k]['result']['outcome']=='ok'}
    timeout={k for k in delayed if table[k]['result']['outcome']=='timeout'}
    need(len(echoed)==projection['reply_after_reopening'] and ok<=echoed and
         all('responded' in table[k] for k in echoed) and not ok & after,'echo or success linkage')
    return dict(delayed=len(delayed),with_echo=len(echoed),result_ok=len(ok),result_timeout=len(timeout),
                result_other=len(delayed-ok-timeout),delayed_echo_after_failure=len(delayed & after),
                echo_after_failure_elsewhere=len(after-delayed),all_echo_after_failure=len(after))


def private(work,node,copies,prefix,receipt):
    import project_idle as pr
    n=PAIRS[node][1]
    d=work/f'trg32-pilot-c-{n}-run'
    result,pin=pr.verified(d,n,copies,prefix,receipt)
    need(result['idle01']['application_operation']=='NOT_INSTRUMENTED','different observation')
    inputs=g.readset(HERE/('inputs-'+node))
    summary,=tab(inputs['summary.csv'])
    need(pin==summary['receipt_sha256'] and copies[0]==summary['source_sha256'] and
         prefix[0]==summary['prefix_sha256'],'published pair')
    metrics=tab(inputs[f'C{n}-timing.csv'])
    cap=d/'reassembled/capture'
    events={k:list(pr.proj.logs(cap,k)) for k in ('client','target','witness')}
    rows=[dict(run=f'C{n}',flow=k,**join(k,result['idle01']['received_and_echoes'][k],events,m))
          for k,m in zip(FLOWS,metrics,strict=True)]
    need(sha((cap.parent/'capture.tgz').read_bytes())==copies[0],'archive drift')
    return emit(rows)


def public(node,payload):
    import review
    inputs=g.readset(HERE/('inputs-'+node))
    need(review.compare(node,inputs)==g.readset(HERE/node),'pair outputs')
    n=PAIRS[node][1]
    rows=tab(payload)
    metrics=tab(inputs[f'C{n}-timing.csv'])
    cols={'delayed','with_echo','result_ok','result_timeout','result_other',
          'delayed_echo_after_failure','echo_after_failure_elsewhere','all_echo_after_failure'}
    for k,r,m in zip(FLOWS,rows,metrics,strict=True):
        need(set(r)==cols|{'run','flow'} and r['flow']==m['flow']==k and r['run']==m['run']==f'C{n}' and
             r['all_echo_after_failure']==m['reply_after_client_failure'] and r['delayed']==m['received_after_reopening'],
             'aggregate identity')
        if r['delayed'] is None:
            need(all(r[name] is None for name in cols-{'all_echo_after_failure'}),'scope')
            continue
        need(all(type(r[name]) is int and 0<=r[name]<=864 for name in cols) and
             r['result_ok']+r['result_timeout']+r['result_other']==r['delayed'] and
             r['delayed_echo_after_failure']+r['echo_after_failure_elsewhere']==r['all_echo_after_failure'] and
             r['delayed_echo_after_failure']+r['result_ok']<=r['with_echo']==m['reply_after_reopening'] and
             r['with_echo']<=r['delayed'],'aggregate arithmetic')
    return {col:sum(r[col] for r in rows if 'target' in r['flow'])
            if all(r[col] is not None for r in rows if 'target' in r['flow']) else None for col in sorted(cols)}


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    cli.add_argument('node',choices=tuple(PAIRS))
    cli.add_argument('--work',type=Path)
    cli.add_argument('--copies',nargs=2)
    cli.add_argument('--prefix',nargs=2)
    cli.add_argument('--receipt',choices=('replayed-idle.json','replayed-live.json'),default='replayed-idle.json')
    a=cli.parse_args()
    root=HERE/('delivery-'+a.node)
    if a.work:
        need(a.copies and a.prefix,'dual receipts required')
        payload=private(a.work,a.node,a.copies,a.prefix,a.receipt)
        public(a.node,payload)
        c.seal(root,{'joins.csv':payload})
    else:
        need(not a.copies and not a.prefix,'unexpected arguments')
    bundle=g.readset(root)
    need(set(bundle)=={'joins.csv'},'unexpected output')
    print(a.node,json.dumps(public(a.node,bundle['joins.csv']),sort_keys=True))
