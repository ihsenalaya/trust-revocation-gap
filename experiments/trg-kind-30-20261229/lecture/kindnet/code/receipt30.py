"""Vérification complémentaire P1/P4 de la relation entre décisions, écritures et GET."""
import argparse,csv,hashlib,json
from collections import Counter,defaultdict
from pathlib import Path
from statistics import median
def require(valid):
    if not valid:raise ValueError('inconsistent transition')
def alias(kind,*args):
    raw=json.dumps([kind,*args],separators=(',',':'),ensure_ascii=True).encode()
    return kind+'-'+hashlib.sha256(raw).hexdigest()[:16]
def extract(d):
    digests={}
    def table(name):
        data=(d/name).read_bytes()
        digests[name]=hashlib.sha256(data).hexdigest()
        return list(csv.DictReader(data.decode().splitlines()))
    trials=table('export/p14/trials.csv')
    by=defaultdict(list)
    for x in table('export/status-transitions.csv'):
        if x['series'] not in ('p1','p4') or x['stage']=='pilot':continue
        require(x['action']=='evict' and x['state']=='REVOKED' and x['version']=='2.2-kind')
        by[alias('a',x['attempt'])].append(x)
    require(len(by)==len(trials)==81 and set(by)=={t['attempt'] for t in trials})
    data=[]
    for t in trials:
        aid=t['attempt']
        tx=by[aid]
        require(len(set(x['uid'] for x in tx))==1 and len({x['reconcile'] for x in tx})==len(tx))
        require(all(x['status']==t['status'] and x['stage']==t['group'].split('_')[0] for x in tx))
        successes=[x for x in tx if x['http']=='200']
        failures=[x for x in tx if x['http']=='409']
        require(len(tx)==len(successes)+len(failures))
        retries=[x for x in successes if x['retry_after_conflict']]
        primary,=[x for x in successes if not x['retry_after_conflict']]
        require(Counter(x['reconcile'] for x in failures)==Counter(x['retry_after_conflict'] for x in retries))
        require(all(not x['decision_ns'] and not json.loads(x['action_methods']) for x in retries))
        require(json.loads(primary['action_methods'])==['PATCH','POST','POST'])
        for x in successes:
            b=json.loads(x['write_bounds_ns'])
            require(x['evidence']=='attributed' and x['request_rv']!=x['response_rv'] and
                    int(x['request_ns'])<=b[0]<=b[1]<=int(x['response_ns']))
        for x in failures:
            require(x['evidence']=='conflict' and not json.loads(x['write_bounds_ns'] or 'null'))
        linked=t['state_evidence']=='attributed_put'
        same=[x for x in successes if all(alias('v',aid,x[k])==t[k] for k in ('request_rv','response_rv'))]
        require(same==([primary] if linked else []))
        a,b=json.loads(primary['write_bounds_ns'])
        dec,request,response=[int(primary[k+'_ns']) for k in ['decision','request','response']]
        require(dec<=request<=a<=b<=response)
        left,right=json.loads(t['state_outer_ns'])
        l,r=json.loads(t['state_ns'])
        w=int(t['t0_width_ns'])
        require(left<=l<=r<=right and (linked or (l,r)==(left,right)))
        data.append(dict(stratum=t['group'],block=int(t['block']),profile=t['profile'],
                  linked=linked,candidates=int(t['status_candidates']),successes=len(successes),conflicts=len(failures),
                  conflicts_after_response=sum(int(x['request_ns'])>=response for x in failures),
                  conflict_actions=[json.loads(x['action_methods']) for x in failures],
                  get_uncertainty_ns=right-left-w,final_uncertainty_ns=r-l-w,
                  decision_to_update_ns=request-dec,
                  decision_to_write_ns=[a-dec,b-dec],write_width_ns=b-a,update_to_response_ns=response-request))
    return dict(sources=digests,rows=data)

def summary(data):
    out={}
    base=data['rows']
    require(len({(v['stratum'],v['block'],v['profile']) for v in base})==len(base)==81)
    for name in ['all',*sorted({v['stratum'] for v in base})]:
        rows=[v for v in base if name=='all' or v['stratum']==name]
        linked=[x for x in rows if x['linked']]
        require(all(x['successes']==x['conflicts']+1 for x in rows))
        def ms(k,vals=rows):
            return round(median(x[k] for x in vals)/1e6,6) if vals else None
        out[name]=dict(n=len(rows),linked=len(linked),candidates=sum(x['candidates'] for x in rows),
               unique=sum(x['candidates']==1 for x in rows),n200=sum(x['successes'] for x in rows),
               n409=sum(x['conflicts'] for x in rows),n_with_409=sum(bool(x['conflicts']) for x in rows),
               conflicts_after_response=sum(x['conflicts_after_response'] for x in rows),
               conflicts_after_action=sum(bool(a) for x in rows for a in x['conflict_actions']),
               median_decision_to_update_ms=ms('decision_to_update_ns'),
               median_decision_to_write_ms=[median(c)/1e6 for c in zip(*(x['decision_to_write_ns'] for x in rows))],
               median_put_width_ms=ms('write_width_ns'),get_linked_ms=ms('get_uncertainty_ns',linked),
               retained_linked_ms=ms('final_uncertainty_ns',linked))
    return out
if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('mode',choices=('project','analyze'))
    for arg in ('src','file'):p.add_argument(arg,type=Path)
    a=p.parse_args()
    result=extract(a.src) if a.mode=='project' else summary(json.loads(a.src.read_text()))
    with a.file.open('x') as out:json.dump(result,out,sort_keys=True,indent=2);out.write('\n')
