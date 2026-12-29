"""Observations complémentaires, uniquement sur un cumul contrôlé hors collecte."""
import json,csv,hashlib,sys,collections,os,re
from pathlib import Path
w,dest=[Path(s).resolve() for s in sys.argv[1:]]
c=w/'continuation'
def sha(f):
    with f.open('rb') as a:return hashlib.file_digest(a,'sha256').hexdigest()
def require(value): 
    if not value:raise ValueError('incompatible private dataset')
def csvdata(n):
    with (dest/n).open(newline='')as f:return list(csv.DictReader(f))
def write(n,rows,keys=None):
    if not rows and not keys:return
    with (dest/n).open('x',newline='')as f:
        out=csv.DictWriter(f,fieldnames=keys or rows[0].keys());out.writeheader();out.writerows(rows)
def read(f):return json.loads(f.read_bytes())
def lines(f):return [json.loads(i)for i in f.read_bytes().splitlines()]
def compact(d):return json.dumps(d,sort_keys=True,ensure_ascii=False,separators=(',',':'))
def alias(s):return hashlib.sha256(('trg-kind-public/v2.2/'+str(s)).encode()).hexdigest()[:16] if s else ''
meta=read(dest/'status.json')
journal=c/'logs/attempts.jsonl'
require(meta['journal']==sha(journal) and meta['protocol']==sha(w/'protocol.yaml'))
events=csvdata('new-attempts.csv')
mon=collections.defaultdict(list)
for r in lines(c/'logs/monitor.jsonl'):mon[r['attempt']].append(r)
sources=[];network=[];verdicts=[];samples=[];cost=[];incidents=[];transitions=[]
for e in events:
    a=e['attempt'];prefix=dict(attempt=a,trial=e['trial'],stage=e['stage'],series=e['exp'],version=e['version'],status=e['status'])
    readlog=lambda suf:c/'logs'/(a+'-'+suf+'.jsonl')
    if e['status'] in ['invalid','pending']:
        incidents.append(dict(**prefix,retry_of=e['retry_of'],error=e['reason']))
    if e['verified_in_complete']=='True':
        require(sha(readlog('result'))==e['receipt_sha256'])
        value=read(readlog('result'))
        links=read(readlog('joined'))['links']
        ov=read(readlog('overhead'))
        classified=collections.Counter(o['evidence']for o in links)
        records=mon[a]
        require(all(o['rc']==0 for o in records))
        cost.append(dict(**prefix,management_cpu_s=ov['cpu_self_s'],elapsed_s=(ov['end']['mono_ns']-ov['start']['mono_ns'])/1e9,manager_peak_KiB=ov['end']['rss_high_KiB'],monitor_samples=len(records),min_ready=min([o['ready'] for o in records],default=None),max_abs_delta_ns=max([abs(o['offset_change_ns'])for o in records],default=None),min_memory_MiB=min([o['memory_MiB']for o in records],default=None),min_C_MiB=min([o['free_MiB']for o in records],default=None),status_links=len(links),attributed=classified['attributed'],conflicts=classified['conflict'],bounds_only=classified['GET_bounds_required']))
        byuid=collections.defaultdict(list)
        for link in links:
            byuid[link['uid']].append(link)
        for uid,seq in byuid.items():
            first=True
            for link in seq:
                rq=link['request'] or {};rp=link['response'] or {};dec=link['decision']or{}
                state=rq.get('state',dec.get('state'))
                if state!='REVOKED' and link['evidence']!='conflict' and not link.get('retry_after_conflict'):continue
                if state=='REVOKED' and not first and link['evidence']=='attributed' and not link.get('retry_after_conflict'):continue
                if state=='REVOKED' and link['evidence']=='attributed':first=False
                transitions.append(dict(**prefix,uid=alias(uid),reconcile=alias(link['reconcile_id']),state=state,action=rq.get('action'),request_rv=rq.get('resource_version'),response_rv=rp.get('resource_version'),decision_ns=dec.get('mono_ns'),request_ns=rq.get('mono_ns'),response_ns=rp.get('mono_ns'),http=link['http_code'],write_bounds_ns=compact(link.get('write_bounds')),evidence=link['evidence'],retry_after_conflict=alias(link.get('retry_after_conflict')),action_methods=compact([m['method'] for m in link['actions']])))
        if e['exp']=='p2':
            r=value['report'];v=value['visibility'];tr=value['trial']
            policy=r.get('policy')or{}
            attr=r.get('attribution')or{}
            restored=r.get('recovery')or{}
            seq=attr.get('verdicts',[])
            require(not seq or (len(seq)==len(set(seq))==5 and len(attr['events'])==5))
            network.append(dict(**prefix,arm=tr['arm'],placement=tr['placement'],observed=value['p2'],causal=value['causal'],identified_denials=len(seq),policy_uid=alias(policy.get('uid')),first_loss_ns=compact((r.get('first_loss')or{}).get('elapsed_ns')),loss_confirmed_ns=compact(((r.get('confirmation')or{}).get('confirmed')or{}).get('elapsed_ns')),first_denial_ns=compact((attr.get('first')or{}).get('elapsed_ns')),denial_confirmed_ns=compact((attr.get('confirmed')or{}).get('elapsed_ns')),controls=compact(r.get('control_errors')),visibility_errors=v.get('collection_errors'),forwarded=v.get('forwarded_probes'),restored=len(restored)==4 and all(restored.values()),bytes=value['wall_probe_bytes'],issues=compact(value.get('problems'))))
            for i,(probe,verdict)in enumerate(zip(attr.get('events',[]),seq)):
                verdicts.append(dict(**prefix,position=i+1,event_id=alias(probe),verdict_id=alias(verdict),method=attr['methods'][i]))
            for flow,vals in r['instrument'].items():
                samples.append(dict(**prefix,flow=flow,pre=r['pre'][flow],n=vals['n'],counts=compact(vals['counts']),period_median_ns=vals['median_period_ns'],timeout_ns=vals['total_timeout_ns'],restored_ns=compact((restored.get(flow)or{}).get('elapsed_ns'))))
write('status-transitions.csv',transitions)
write('probe-cost.csv',cost)
write('invalid.csv',incidents)
write('network.csv',network)
write('network-verdicts.csv',verdicts)
write('network-flows.csv',samples)
require(sha(journal)==meta['journal'])
print('attempts',len(events),'costs',len(cost),'transitions',len(transitions),'network',len(network))
