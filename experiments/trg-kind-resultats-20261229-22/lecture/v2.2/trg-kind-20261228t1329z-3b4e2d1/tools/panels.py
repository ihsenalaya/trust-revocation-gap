"""Deterministic audit tables and SVGs for the experimental report."""
import json,csv,html
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def rows(p):
    with p.open()as f:return list(csv.DictReader(f))
def emit(p,fields,items):
    with p.open('x')as f:
        w=csv.writer(f);w.writerow(fields);w.writerows(items)
def make(src,out,fig,plan):
    proof=json.loads((src/'p14-evidence.json').read_text())
    anomalies=[];timeline=[]
    for a in rows(plan/'attempts.csv'):
        if a['status']=='invalid':anomalies.append([a['trial'],a['attempt'],'invalid',a['reason'],'attempts.csv'])
    for t in proof:
        if not t['valid']:continue
        attempt=t['attempt'];orig=attempt[5:-13];timing=t['timing_ns'];z=timing['t0']
        if not t['points_ns']['linux_global']:
            anomalies.append([orig,attempt,'linux_global','censored','p14-evidence.json'])
        if t['long'] and not t['covered']:
            anomalies.append([orig,attempt,'five_streams',str(t['span_ns']),'p14-evidence.json'])
        if len(timing['put_candidates'])!=1:anomalies.append([orig,attempt,'status','GET_bounds_required','p14-evidence.json'])
        if not (t['long'] or orig=='p4-b12-sigterm'):continue
        def add(kind,bounds,events='',where='manager'):
            if not bounds or len(bounds)!=2:return
            l,h=bounds
            timeline.append([orig,attempt,kind,where,l,h,(l-z[1])/1e9,(h-z[0])/1e9,events])
        for kind in ('t0','available','controller','decision','state'):
            add(kind,timing[kind])
        for kind in ('patch','evict'):
            for b in timing[kind]:add(kind,b)
        for label,s in t['channels'].items():
            for kind in ('first','confirmed'):
                add(kind,s['stable'][kind],','.join(filter(None,s['stable']['events'])),label)
            add('final_'+s['last_state'],s['valid_last'],'',label)
        for ep in t['episodes']:
            role='initial' if ep['initial']else 'replacement'
            add(role+'_first',ep['first_presence_ns'],ep['first_event'],ep['host'])
            add(role+'_last',ep['last_presence_ns'],ep['last_event'],ep['host'])
            add(role+'_exit',ep['end_ns'],ep['first_absence'],ep['host'])
    for w in rows(src/'p3-short-follow.csv'):
        anomalies.append([w['trial'],w['attempt'],'pods_end_below_3s',w['pods_utc_end_s'],'p3-short-follow.csv'])
    for e in rows(src/'p5-disjoint.csv'):
        anomalies.append([e['pair_id']+'/'+e['slot'],e['attempt_id'],'PUT_vs_API_ns',e['put_minus_api_upper_ns'],'p5-disjoint.csv'])
    p5=json.loads((src/'p5-review.json').read_text())
    anomalies.append(['p5v3-120-24',p5['source_line_167']['attempt_id'],'GET_after_72s',p5['source_line_167']['source_event_id'],'p5-edges.csv'])
    anomalies.append(['p5v3-180-20','paired','relative_gap',p5['budgets']['180']['rate_comparisons']['nominal']['gaps']['p5v3-180-20'],'p5-review.json'])
    emit(out/'anomalies.csv',['trial','attempt','cause','detail','table'],anomalies)
    emit(out/'chronologies.csv',['trial','attempt','event','stream','lower_utc_ns','upper_utc_ns','lower_s','upper_s','event_id'],sorted(timeline,key=lambda r:(r[0],r[4])))
    cov=rows(plan/'coverage.csv')
    def start(title,note,h=440):
        return [f'<svg xmlns="http://www.w3.org/2000/svg" width="1000" height="{h}" viewBox="0 0 1000 {h}" role="img"><title>{title}</title><rect width="100%" height="100%" fill="#fafaf7"/><g font-family="Segoe UI,DejaVu Sans,sans-serif" fill="#132f46">',text(42,49,title,26,700),text(43,82,note,16)]
    def text(x,y,s,fs=17,weight=400,anchor='start'):
        return f'<text x="{x}" y="{y}" font-size="{fs}" font-weight="{weight}" text-anchor="{anchor}">{html.escape(str(s))}</text>'
    def rect(x,y,w,h,fill):return f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="3" fill="{fill}"/>'
    def close(name,items):
        with (fig/(name+'.svg')).open('x')as f:f.write('\n'.join(items+['</g></svg>']))
    v=start('184 unités documentées sur 420','Chaque ligne a son propre dénominateur. Les 39 contrôles indépendants restent hors plan.')
    for i,(exp,label) in enumerate(zip(['p1','p2','p3','p4','p5'],['P1 · suivis longs','P2 · réseau','P3 · vagues','P4 · essais courts','P5 · bras'])):
        s=[r for r in cov if r['exp']==exp]
        n=sum(r['outcome']!='unrun'for r in s);y=135+56*i
        v.extend([text(43,y,label,18,600),rect(246,y-18,520,22,'#dfe5e7'),rect(246,y-18,520*n/len(s),22,'#087a76'),text(798,y,f'{n} / {len(s)}',18,600),text(952,y,f'{100*n/len(s):.1f} %'.replace('.',','),16,400,'end')])
    v.append(text(43,413,'154 favorables au sens du registre, 30 défavorables, 6 tentatives invalides conservées.'.replace('favorables au sens du registre','avec statut « ok »'),16))
    close('couverture',v)
    cells=rows(src/'p3-cells.csv')
    v=start('Convergence observée par vague','Médianes en secondes · premières tentatives exploitables · effectifs entre parenthèses',460)
    for j,w in enumerate(('1','2','4','8')):v.append(text(318+j*180,126,w+' en parallèle',16,600,'middle'))
    for i,n in enumerate(('10','20','40','80')):
        y=146+i*60
        v.append(text(43,y+30,n+' artefacts',18,600))
        for j,w in enumerate(('1','2','4','8')):
            c=next(r for r in cells if r['version']=='all'and r['size']==n and r['workers']==w)
            val=float(c['convergence_s']);x=236+j*180
            shade=['#e4efee','#bee2d8','#82c7bc','#52adac'][min(3,int(val/7.8))]
            v.extend([rect(x,y,164,50,shade),text(x+82,y+32,f'{val:.2f}  ({c["valid_first"]})'.replace('.',','),18,600,'middle')])
    v.append(text(43,423,'Deux workers partagent le même hôte. La concurrence indiquée est celle du contrôleur.',16))
    close('convergence',v)
    v=start('Différences appariées entre profils','grace0 − sigterm · depuis la publication signée · 15 blocs avec reprise · secondes',430)
    signs=rows(src/'p14-sign.csv')
    x=lambda q:290+110*(q+1)
    for k in range(-1,6):
        v.extend([rect(x(k),113,2,238,'#93a5b1' if k else '#132f46'),text(x(k),378,k,16,500,'middle')])
    for i,(metric,label)in enumerate([('api_first','API · première absence'),('api_confirmed','API · confirmation'),('cri_first','CRI · première absence'),('cri_confirmed','CRI · confirmation')]):
        r=next(r for r in signs if r['cohort']=='original_recovered' and r['metric']==metric+'_minus_t0')
        y=143+i*57
        v.append(text(42,y+5,label))
        for k,b,c in [('ci95_s',4,'#627988'),('median_s',16,'#a4492c' if i<2 else '#087a76')]:
            a,z=json.loads(r[k]);v.append(rect(x(a),y-b/2,max(4,x(z)-x(a)),b,c))
    v.append(text(42,409,'Trait fin en gris pour l’IC par blocs à 95 %. Trait épais pour les bornes temporelles de la médiane.',15))
    close('contrastes',v)
if __name__=='__main__':make(R/'derived',R/'derived',R/'figures',R)
