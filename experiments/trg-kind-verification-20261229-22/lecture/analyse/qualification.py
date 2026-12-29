"""Relecture intégrale des bornes d'horloge P2. Pas de nouvelle sonde."""
from pathlib import Path
import csv,datetime,json,hashlib,statistics,sys

def require(test,reason):
    if not test:raise ValueError(reason)
def read(p):
    return json.loads(p.read_bytes())
def at(ns):
    return datetime.datetime.fromtimestamp(ns//10**9,datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S')+f'.{ns%10**9:09d}Z'
def replay(src,out):
    r=read(src/'recu.json')
    before,after=[read(src/('charge-'+s+'.json')) for s in ('avant','apres')]
    windows=[read(src/('host-'+s+'.json'))for s in ('avant','apres')]
    require(not out.exists(),'destination occupée')
    with (src/'releves.csv').open(newline='')as f:
        samples=[{k:int(v)for k,v in x.items()}for x in csv.DictReader(f)]
    require([row['index']for row in samples]==list(range(481)),'population')
    u=[row['utc_ns']for row in samples]
    l=[row['offset_min_rel_ns']for row in samples]
    h=[row['offset_max_rel_ns']for row in samples]
    # Les deux bornes de chaque lecture sont translatées du même décalage.
    require(l[0]==0 and all(x<=y for x,y in zip(l,h)),'borne inversée')
    require(all(u[i]-h[i]>u[i-1]-l[i-1]for i in range(1,len(u))),'ordre')
    require(before['end']['utc_ns']<=u[0]<u[-1]<=after['at']['utc_ns'],'époque')
    # Calculer les différences sur les entiers d'origine, sans perte de précision.
    dt=[u[i]-u[i-1]-(l[i]+h[i]-l[i-1]-h[i-1])/2 for i in range(1,len(u))]
    span=max(h)-min(l)
    require(span==r['received_span_ns'] and r['journal_before']==r['journal_after'],'reçu')
    require(before['source']==r['source']==after['source'],'horloge')
    require((span<=5000000) is r['accepted'],'seuil')
    require(r['step']=='prequalification' and r['rc']==75 and r['accepted'] is False and r['entered_collect'] is False,'étape du refus')
    # Repérage descriptif des bonds supérieurs à 1 ms. Les 481 lectures entrent dans le test de 5 ms.
    jumps=[]
    for i in range(1,len(samples)):
        lo=l[i]-h[i-1];hi=h[i]-l[i-1]
        if lo>1000000 or hi< -1000000:
            jumps.append(dict(index=i,left=at(u[i-1]),right=at(u[i]),min_ns=lo,max_ns=hi))
    cpu=[b-a for a,b in zip(before['cpu'],after['cpu'])]
    report=dict(count=len(u),period_target_ns=250000000,period_min_ns=min(dt),period_median_ns=statistics.median(dt),period_max_ns=max(dt),
        duration_mono_midpoints_ns=sum(dt),duration_utc_ns=u[-1]-u[0],max_call_width_ns=max(b-a for a,b in zip(l,h)),
        max_offset_span_ns=span,threshold_ns=5000000,passed=r['accepted'],shell_exit=r['rc'],start=at(u[0]),end=at(u[-1]),jumps=jumps,
        cpu_busy_percent_excluding_iowait=round(100*(1-(cpu[3]+cpu[4])/sum(cpu)),3),
        ntp_packets=int(after['ntp']['Packet count'])-int(before['ntp']['Packet count']),
        host_events_in_interval=[x for x in windows[-1]['system_events']if at(u[0])<x['utc']<at(u[-1])],
        guest_events_in_interval=[x for e in after['journal'].values() for x in e['last'] if u[0]<=x['utc_us']*1000<=u[-1]])
    # Recalcul de sensibilité, distinct de la préqualification du jour.
    with (src.parents[1]/'checks/horloges-relatives.csv').open(newline='')as f:
        previous=list(csv.DictReader(f))
    historical=[]
    for receipt in sorted({x['receipt'] for x in previous if x['receipt'].startswith('p2-clock-')}):
        series=[x for x in previous if x['receipt']==receipt]
        bounds=[(int(x['offset_min_ns']),int(x['offset_max_ns']))for x in series]
        require(all(a<=b for a,b in bounds),'historique inversé')
        variations=[max(b for a,b in bounds[i:i+481])-min(a for a,b in bounds[i:i+481]) for i in range(len(bounds)-480)]
        historical.extend(variations)
    report['previous_windows']=dict(count=len(historical),passed=sum(x<=5000000 for x in historical),min_span_ns=min(historical),max_span_ns=max(historical))
    out.mkdir()
    with (out/'controle.json').open('x')as f:json.dump(report,f,indent=2,ensure_ascii=False)
    top=(max(10,span//1000000)//20+1)*20
    svg=['<svg xmlns="http://www.w3.org/2000/svg" width="960" height="420" viewBox="0 0 960 420">',
         '<title>Qualification P2 sur 120 secondes</title><rect width="100%" height="100%" fill="white"/>',
         '<g font-family="DejaVu Sans,sans-serif" fill="#133249"><text x="36" y="41" font-weight="700" font-size="24">P2    Évolution de l’écart UTC − temps monotone</text>',
         '<text x="36" y="70" font-size="16">Variation en millisecondes par rapport à la première lecture. Les 481 relevés sont conservés.</text>']
    y=lambda v:338-230*v/top
    for v in range(0,top+1,20):
        svg += [f'<path d="M92 {y(v):.2f}H905" stroke="#e0e6ea"/><text x="78" y="{y(v)+5:.2f}" text-anchor="end">{v}</text>']
    for i in range(5):svg.append(f'<text x="{92+813*i/4}" y="363" text-anchor="middle">{30*i} s</text>')
    svg.append(f'<path d="M92 {y(5):.2f}H905" stroke="#b04614" stroke-width="2" stroke-dasharray="6 4"/>')
    pts=' '.join(f'{92+813*i/480:.2f},{y((x+z)/2e6):.2f}'for i,(x,z)in enumerate(zip(l,h)))
    svg.append(f'<polyline points="{pts}" fill="none" stroke="#126479" stroke-width="3"/>')
    svg.append('<text x="36" y="398" fill="#ad4215">Seuil d’amplitude sur la fenêtre entière    5 ms</text>')
    svg.append(f'<text x="905" y="398" text-anchor="end" font-weight="700">Amplitude observée    {span/1e6:.6f} ms</text></g></svg>')
    (out/'horloge.svg').write_text('\n'.join(svg)+'\n',encoding='utf-8')
if __name__=='__main__':replay(*map(Path,sys.argv[1:]))
