"""Recompute the reported denominators from public projections. No claim to verify private signatures."""
from pathlib import Path
import csv
import json
import subprocess
import sys

ROOT=Path(__file__).resolve().parent

def require(test, field):
    if not test:
        raise ValueError(field)

def read(path):
    return json.loads((ROOT/path).read_bytes())

def rows(path):
    return list(csv.DictReader((ROOT/path).read_text().splitlines()))

def main():
    gen=[read(f'livegen/worker{i}.json')['receipt'] for i in range(2)]
    require(len({x['node_sha256'] for x in gen})==2 and len({x['cluster_sha256'] for x in gen})==1,'node scope')
    for g in gen:
        q=[r for r in g['observations'] if r['round']==3]
        require(len(q)==2 and {r['direction'] for r in q}=={'in','out'},'directions')
        require(g['clock_span_ns']<=5000000 and all(r['verdicts']==['stale_generation','accepted'] and
                0<r['frame_remaining_at_verdict_ns']<=130000000 and r['lease_remaining_ns']>0 for r in q),'expiry')
    table=subprocess.check_output([sys.executable,'-I','-B',str(ROOT/'cooperate/compare.py')],text=True)
    require(table.splitlines()==(ROOT/'cooperate/summary.csv').read_text().splitlines(),'tcp projection')
    tcp=[r for r in rows('cooperate/summary.csv') if r['version']=='cooperate']
    def sum_tcp(names,key):
        return sum(int(r[key]) for r in tcp if r['flow'] in names)
    persistent=['in_keep','out_keep']
    require(sum_tcp(persistent,'measured_writes')==0 and sum_tcp(persistent,'gated_local')>0,'cooperation')
    e=read('advance/replay.json')['blocks']
    require(sorted(b['block'] for b in e)==['h%02d'%i for i in range(5,11)],'blocks')
    e_rows={}
    for b in e:
        q=rows('advance/'+b['block']+'.csv')
        require(len(q)==3 and {r['priority'] for r in q}=={'High','Medium','Low'},'classes')
        cap,=[x for x in q if x['e_trace_peak_60s']]
        for r in q:
            require(int(r['budget'])==b['budget'] and int(r['tau_s'])*b['budget']==1080,'budget/tau')
            require(int(cap['e_trace_peak_60s'])==b['peak_60']<=b['budget'] and
                    int(cap['e_trace_peak_72s'])==b['peak_72']<=b['budget']*72//60,'rolling windows')
            require(int(r['e_detected'])+int(r['e_censored'])==4 and
                    int(r['e_over_tau'])==b['late_by_class'][r['priority']],'totals')
            e_rows[r['block'],r['priority']]=r
        require(sum(int(r['e_gaps']) for r in q)==b['total_gaps'],'gaps')
    f=rows('fair/paired.csv')
    require(len(f)==6 and len({(r['block'],r['priority']) for r in f})==6,'sensitivity')
    for r in f:
        base=e_rows[r['block'],r['priority']]
        require(all(r[k]==base[k] for k in ('e_archive_sha256','stimulus','priority','budget','tau_s')),'matching')
        cap,=[x for x in f if x['block']==r['block'] and x['f_trace_peak_60s']]
        require(int(cap['f_trace_peak_60s'])<=int(r['budget']) and
                int(cap['f_trace_peak_72s'])<=int(r['budget'])*72//60,'F cap')
    pilot=read('integrated05/observed.json')
    flows=pilot['transport']['flows']
    require(len(flows)==8 and sum(s['total']['n'] for s in flows.values())==2560,'flow totals')
    require(pilot['verdict']=='INCONCLUSIVE' and
            pilot['transport']['first_observed_loss_from_T0_ns']<pilot['timing']['T2_from_T0_ns'][0],'attribution')
    for row in rows('integrated05/flows.csv'):
        r=flows[row['flux']]
        require(int(row['prevues'])==r['pre']['n']+r['transition']['n']+r['post']['n']==r['total']['n'] and
                int(row['ok_apres_t2'])==r['post']['ok'],'timeline')
    a=read('fast05/observed.json')
    require(a['result']['restart_test']=='INCONCLUSIVE' and a['result']['retry_of']=='v32fast04','restart')
    print(json.dumps(dict(generation_checks=sum(r['round']==3 for g in gen for r in g['observations']),
                          persistent_on_time=sum_tcp(persistent,'post_ok'),persistent_post=sum_tcp(persistent,'post'),
                          controls_ok=sum_tcp(['control_new','control_keep'],'success'),
                          E_intervals=sum(b['total_gaps'] for b in e),E_late=sum(b['total_late'] for b in e),
                          F_intervals=sum(int(r['f_gaps']) for r in f),F_late=sum(int(r['f_over_tau']) for r in f),
                          C05=pilot['verdict'],restart=a['result']['restart_test']),sort_keys=True))
if __name__=='__main__':
    main()
