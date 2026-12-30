"""À utiliser après le rejeu privé des deux copies. Ne lit que des valeurs expurgées."""
from pathlib import Path
import csv
import json
import re
import sys
import io
from collections import Counter

root=Path(__file__).resolve().parent
cover=root/'couverture.csv'
status=root.parent/'STATUS.md'
rows=list(csv.DictReader(cover.open(encoding='utf-8-sig')))
plan={r['id_source']:r for r in rows}
assert len(rows)==len(plan)==88 and Counter(r['serie'] for r in rows)==dict(p1=10,p2=8,p3=32,p4=18,p5=20)
keys=dict(p14='unit status strict gaps replacements unbound api_confirm_ns cri_confirm_ns linux_confirm_ns decision_ns raw_sha256 result_sha256')
keys.update(p2='unit arm placement status reason scope attribution target_n target_ok witness_n witness_ok target_health_n target_health_ok witness_health_n witness_health_ok target_timeout target_refused last_ok_ns first_loss_ns stable_start_ns stable_confirm_ns returns_after_confirmation policy_ns after_policy_n after_policy_ok restored recovery_ns release_ns after_end_other raw_sha256 result_sha256',
            p3='unit status size workers by_horizon trigger_spread_ns first_ns convergence_ns stable api_gaps_per_wave cpu_seconds peak_rss queue_median_ns queue_max_ns pre_snapshot_applied_unexpired_at_barrier final_channel_applied raw_sha256 result_sha256')
def table(data):
    out=io.StringIO()
    wr=csv.DictWriter(out,fieldnames=list(data[0]),lineterminator='\n')
    wr.writeheader()
    for row in data:
        wr.writerow({k:json.dumps(v,separators=(',',':'),allow_nan=False) if isinstance(v,(dict,list)) else v for k,v in row.items()})
    return out.getvalue()
def save(path,text):
    if path.exists() and path.read_bytes()==text.encode():return
    path.write_bytes(text.encode())

def update(group,edition,items):
    fields=keys[group].split()
    filename=root/(group+'.csv')
    historic=list(csv.DictReader(filename.open(encoding='utf-8'))) if filename.exists() else []
    by_id={r['unit']:r for r in historic}
    assert len(by_id)==len(historic)
    for x in items:
        y={k:x[k] for k in fields}
        u=y['unit']
        row=plan[u]
        assert row['serie'] in {'p14':('p1','p4'),'p2':('p2',),'p3':('p3',)}[group]
        assert y['status'] in {'ok','failed','censored'}
        assert all(re.fullmatch('[a-f0-9]{64}',y[k]) for k in ('raw_sha256','result_sha256'))
        if u in by_id:
            assert list(csv.DictReader(io.StringIO(table([y]))))==[by_id[u]]
            assert row['sha256_resultat']==y['result_sha256']
            continue
        assert row['statut']=='NOT_RUN' and not row['sha256_resultat']
        row.update(statut=y['status'].upper(),strate=edition,sha256_resultat=y['result_sha256'])
        by_id[u]=y
    assert len(set(r['raw_sha256'] for r in by_id.values()))==len(by_id)
    save(filename,table([by_id[u] for u in plan if u in by_id]))
    save(cover,table(rows))

def refresh():
    n=Counter(r['serie'] for r in rows if r['statut']!='NOT_RUN')
    total=n.total()
    doc=status.read_text(encoding='utf-8')
    doc=re.sub(r'\*\*\d+/88 essais vérifiés \([0-9,]+ %\)\.\*\*',f'**{total}/88 essais vérifiés ({100*total/88:.2f} %).**'.replace('.',',',1),doc)
    for series,num in enumerate([10,8,32,18,20],1):
        m=n['p'+str(series)]
        doc=re.sub(rf'(?m)^\| P{series} \| \d+ \| \d+ \| \d+ \|',f'| P{series} | {m} | {num} | {num-m} |',doc)
    marker='## Mesures supplémentaires vérifiées'
    doc=doc.split(marker)[0].rstrip()+'\n\n'+marker+'\n'
    for k,t in [('p14','P1 et P4'),('p2','P2'),('p3','P3')]:
        p=root/(k+'.csv')
        if not p.exists():continue
        units=list(csv.DictReader(p.open()))
        counts=Counter(r['status'] for r in units)
        doc+=f'\n[{t}](direct88/{k}.csv) · {len(units)} essais vérifiés, dont {counts["ok"]} favorables, {counts["failed"]} défavorables et {counts["censored"]} censurés.\n'
    doc+='\n[Interprétation et écarts de mesure](direct88/LECTURE.md) · [Test logiciel Adaptive](adaptive88/README.md).\n'
    save(status,doc)
if __name__=='__main__':
    group,edition=sys.argv[1:]
    assert re.fullmatch('[A-Za-z0-9.-]{1,28}',edition)
    update(group,edition,json.load(sys.stdin))
    refresh()
    print(Counter(r['statut'] for r in rows))
