"""Relecture des diagnostics distincts des sessions scientifiques. Horloge en ns entières."""
from pathlib import Path
import csv,datetime,json,hashlib,collections,sys,re
NS=10**9
def need(x,msg):
    if not x:raise ValueError(msg)
def read(p):return json.loads(p.read_bytes())
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def at(ns):
    return datetime.datetime.fromtimestamp(ns//NS,datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S')+f'.{ns%NS:09d}Z'
def rows(p):
    with p.open(newline='') as f:return list(csv.DictReader(f))
def csvfile(path,lines):
    with path.open('x')as f:
        w=csv.DictWriter(f,fieldnames=lines[0].keys(),lineterminator='\n');w.writeheader();w.writerows(lines)
def ms(ns):return f'{ns/10**6:.6f}'.replace('.',',')
def span(s):
    need(len(s)>0 and all(x['lo']<=x['hi']for x in s),'bornes du diagnostic')
    return max(x['hi'] for x in s)-min(x['lo'] for x in s)
def read_samples(data):
    parsed=[]
    for i,r in enumerate(data):
        j,a,u,b,p,c,raw,boot=(int(r[k])for k in ('index','mono_before_ns','utc_ns','mono_after_ns','phc_ns','mono_phc_after_ns','raw_ns','boot_ns'))
        need(i==j and a<=b<=c and p>0,'ordre des bornes')
        if i:need(a>parsed[-1]['c'] and raw>parsed[-1]['raw'] and boot>parsed[-1]['boot'],'ordre monotone')
        else:need(a==0 and raw==0 and boot==0,'origine')
        parsed.append(dict(a=a,b=b,c=c,u=u,lo=u-b,hi=u-a,raw=raw,boot=boot,phc_lo=p-c,phc_hi=p-b))
    return parsed
def classify(mode):
    if mode in (0,0xa001):return 'lecture'
    if mode==0x8001:return 'progressif'
    if mode&0x100:return 'saut'
    if mode&0x4003:return 'progressif'
    return 'etat'
def events(seq):
    active={};calls=[];markers=collections.Counter()
    for e in seq:
        key=(e['task'],int(e['thread']));tag=e['event'];t=int(e['mono_ns'])
        if tag in ('hv_set_host_time','timekeeping_inject_sleeptime64','timekeeping_inject_offset','timesync_onchannelcallback'):
            markers[tag]+=1
        elif tag.endswith('_enter'):
            need(key not in active,'entrée dupliquée')
            active[key]=dict(start_ns=t,task=key[0],syscall=tag[:-6],mode=None,kernel=False)
        elif tag=='modes':
            need(key in active and active[key]['mode'] is None,'mode sans appel')
            active[key]['mode']=int(e['mode'])
        elif tag=='do_settimeofday64':
            markers[tag]+=1
            if key in active:active[key]['kernel']=True
        elif tag=='do_adjtimex':
            markers[tag]+=1
        elif tag.endswith('_exit'):
            call=active.pop(key)
            need(call['syscall']==tag[:-5]and t>=call['start_ns'],'sortie incohérente')
            call.update(stop_ns=t,result=int(e['result']))
            if tag in ('sys_settimeofday_exit','sys_clock_settime_exit'):
                call['kind']='saut' if call['kernel']else 'non_attribue'
            else:
                need(call['mode'] is not None,'mode non observé')
                call['kind']=classify(call['mode'])
            calls.append(call)
        else:raise ValueError('marqueur absent')
    need(not active,'appel non terminé')
    return calls,markers
def analyze(f,expected=None):
    info=read(f/'recu.json')
    need(info['removed'] is True and info['public']=={k:sha(f/k)for k in ('lectures.csv','appels.csv')},'intégrité du diagnostic')
    need(all(re.fullmatch('[a-f0-9]{64}',v)for v in info['private'].values()),'empreintes privées')
    need(info['before']['source']==info['after']['source']=='tsc','source')
    samples=read_samples(rows(f/'lectures.csv'))
    trace=rows(f/'appels.csv')
    need(len(samples)==info['rows'] and len(trace)==info['events'] and (not expected or len(samples)==expected),'effectifs')
    calls,marks=events(trace)
    steps=[x for x in calls if x['kind']=='saut' and x['result']==0]
    matches=[];used=set()
    for j,(x,y) in enumerate(zip(samples,samples[1:]),1):
        lo=y['lo']-x['hi'];hi=y['hi']-x['lo']
        found=[i for i,t in enumerate(steps) if x['a']<=t['start_ns']+1000 and t['stop_ns']-1000<=y['b']]
        if not found and lo<=10**6 and hi>=-10**6:continue
        one=steps[found[0]] if len(found)==1 else {}
        need(not used.intersection(found),'attribution double')
        used.update(found)
        matches.append(dict(series=f.name,index=j,from_utc=at(x['u']),to_utc=at(y['u']),
            min_ns=lo,max_ns=hi,events=len(found),task=one.get('task',''),syscall=one.get('syscall',''),
            start_ns=one.get('start_ns',''),end_ns=one.get('stop_ns',''),result=one.get('result',''),
            above_1ms=int(lo>10**6 or hi< -10**6)))
    counts=collections.Counter((x['task'],x['kind'],x['mode'],x['result'])for x in calls)
    summary=[dict(series=f.name,task=t,kind=k,mode=hex(m)if m is not None else '',status=r,n=n)
                 for (t,k,m,r),n in counts.items()]
    timesync=sum(x['task']=='systemd-timesyn' for x in calls)
    final=samples[-1601:]
    result=dict(series=f.name,count=len(samples),start=at(samples[0]['u']),end=at(samples[-1]['u']),span_ns=span(samples),
         final_160s_span_ns=span(final),max_width_ns=max(x['b']-x['a']for x in samples),
         drift_mono_raw_ns=samples[-1]['a']-samples[-1]['raw'],steps=len(steps),unmatched_calls=len(steps)-len(used),
         large_changes=sum(x['above_1ms']for x in matches),by_initd=sum(x['task']=='initd' and x['above_1ms']for x in matches),
         hv_set_host_time=marks['hv_set_host_time'],hv_callbacks=marks['timesync_onchannelcallback'],
         suspend=marks['timekeeping_inject_sleeptime64'],timesyncd=timesync,chronyd=sum(x['task']=='chronyd'for x in calls),
         phc_gap_min_ns=min(x['phc_lo']-x['hi']for x in samples),phc_gap_max_ns=max(x['phc_hi']-x['lo']for x in samples))
    return result,matches,summary,samples
def graph(data,path):
    ht=90+210*len(data)
    lines=[f'<svg xmlns="http://www.w3.org/2000/svg" width="1000" height="{ht}" viewBox="0 0 1000 {ht}">',
           '<title>Diagnostic WSL · écarts UTC moins monotone</title><rect width="100%" height="100%" fill="white"/>',
           '<g fill="#18354b" font-family="DejaVu Sans,sans-serif"><text x="34" y="34" font-size="21" font-weight="bold">Écart UTC − monotone depuis la première lecture, en ms</text>',
           '<text x="34" y="60" font-size="14">En orange, appels settimeofday réussis. Chaque panneau a sa propre échelle. Les observations sont intégrales.</text>']
    for ix,(r,links,_,samples)in enumerate(data):
        top=112+210*ix
        lines.append(f'<text x="32" y="{top-14}" font-size="16" font-weight="bold">{r["series"].upper()}    ·    {r["count"]} lectures    ·    amplitude {ms(r["span_ns"])} ms</text>')
        base=samples[0]['lo']
        lo=min(t['lo']for t in samples)
        spanv=max(1000,r['span_ns'])
        x=lambda t:110+840*t/samples[-1]['a']
        y=lambda val:top+132-132*(val-lo)/spanv
        for frac in [0,.5,1]:
            v=lo+frac*spanv
            lines.append(f'<path d="M110 {y(v)}h840" stroke="#d9e5e9"/><text x="101" y="{y(v)+4}" text-anchor="end" font-size="13">{(v-base)/1e6:.2f}</text>')
        for tick in range(0,(len(samples)-1)//10+1,60 if len(samples)>2000 else 40):
            lines.append(f'<text x="{x(tick*NS)}" y="{top+153}" text-anchor="middle" font-size="13">{tick} s</text>')
        pts=' '.join(f"{x(t['a']):.2f},{y(t['lo']+(t['hi']-t['lo'])//2):.2f}"for t in samples)
        lines.append(f'<polyline points="{pts}" fill="none" stroke="#036c80" stroke-width="2"/>')
        for q in links:
            if q['syscall']=='sys_settimeofday':
                t=samples[q['index']]
                lines.append(f'<circle cx="{x(t["a"]):.2f}" cy="{y(t["lo"]):.2f}" r="4" fill="#c45312"/>')
    path.write_text('\n'.join(lines+['</g></svg>'])+'\n')

def report(src,out):
    need(not out.exists(),'sortie existante')
    names=sorted(x.name for x in src.iterdir() if x.is_dir())
    need(names==['d1','d2','d3','d4'],'fenêtre absente')
    data=[analyze(src/x,n)for x,n in zip(names,[1601,1601,3601,1601])]
    out.mkdir()
    ds=[r[0]for r in data]
    samples=[r[3]for r in data]
    for i,rs in enumerate(samples):
        if i:need(rs[0]['u']>samples[i-1][-1]['u'],'diagnostics entrelacés')
    need(ds[0]['timesyncd']>0 and ds[1]['timesyncd']>0 and ds[2]['timesyncd']==ds[3]['timesyncd']==0,'état timesyncd')
    for s in ds:need(s['chronyd'] and not s['unmatched_calls'],'perte d’événement')
    srcinfo=read(src/'environnement.json')
    host=srcinfo['host']
    for h in host:
        need(h['w32time']=='Running' and h['status_rc']==0 and h['leap']=='0' and
             any(line.startswith('#* PHC0') for line in h['source']) and
             any('Leap status' in line and 'Normal'in line for line in h['chrony']),'synchronisation non vérifiée')
    target=srcinfo['target']
    need(len(target['nodes'])==3 and all(not n['same_time_ns'] and n['same_boot'] and n['kernel']==target['launcher']
        and n['offsets']==[['monotonic','0','0'],['boottime','0','0']] for n in target['nodes']),'domaine')
    for d in ('d3','d4'):
        check3=read(src/d/'recu.json')
        need(all('ActiveState=inactive'in check3[k]['sync']for k in ('before','after')),'service réactivé')
    events=[]
    for ev in host[-1]['events']:
        for row in ds:
            if row['start']<=ev['utc']<=row['end']:events.append((ev,row['series']))
    linux=[e for e in srcinfo['linux'] if any(s[0]['u']<=1000*e['utc_us']<=s[-1]['u']for s in samples)]
    mark=dict(windows_inside=events,linux_inside=linux,authoritative_source='PHC0',test_order=names)
    with (out/'alignement.json').open('x')as f:json.dump(mark,f,indent=2,ensure_ascii=False)
    csvfile(out/'bilan.csv',ds)
    csvfile(out/'sauts.csv',[q for row in data for q in row[1]])
    csvfile(out/'modes.csv',[q for row in data for q in row[2]])
    graph(data,out/'horloge.svg')
    numbers='\n'.join(f"| {r['series']} | {r['start'][11:19]} | {r['count']} | {ms(r['span_ns'])} | {r['steps']} | {r['by_initd']}/{r['large_changes']} | {r['timesyncd']} | {r['chronyd']} |"for r in ds)
    history=read(src.parents[1]/'synthese/prequalification/controle.json')
    first=read(src.parents[1]/'checks/signatures-p2.json')
    end=ds[2]
    need(ds[3]['start']>read(src/'decision-d4.json')['start_utc_after'],'délai de stabilisation absent')
    stop=srcinfo['stop']
    total=sum(x['large_changes']for x in ds)
    assigned=sum(x['by_initd']for x in ds)
    summary=(f"Sur les 160 dernières secondes de D3, la variation est de {ms(end['final_160s_span_ns'])} ms. "
             "La totalité de la transition figure dans le tableau. La période finale, de même durée que D1, décrit la stabilisation.")
    provenance=srcinfo['decision']
    errors=[sum(x['n']for x in r[2]if x['status']==5 and x['task']=='chronyd')for r in data]
    sessions=read(src.parents[1]/'export/prequalification/sessions.json')['sessions']
    extra=[]
    for session in sessions[1:]:
        table=src.parents[1]/'export/prequalification'/session['directory']/'releves.csv'
        need(sha(table)==session['samples_sha256'],'empreinte des sauts')
        values=rows(table)
        for j,(x,y) in enumerate(zip(values,values[1:]),1):
            lo=int(y['offset_min_rel_ns'])-int(x['offset_max_rel_ns'])
            hi=int(y['offset_max_rel_ns'])-int(x['offset_min_rel_ns'])
            if lo>10**6 or hi< -10**6:
                extra.append(dict(session=session['id'],index=j,utc_lo=at(int(x['utc_ns'])),utc_hi=at(int(y['utc_ns'])),min_ns=lo,max_ns=hi))
    if extra:csvfile(out/'sauts-prequalification.csv',extra)
    text=f"""# Diagnostic de l’horloge commune de WSL2

[Mesures et configuration](../../export/diagnostic/) · [Appels et bornes](sauts.csv) · [Modes de réglage](modes.csv) · [Bilan](bilan.csv) · [Événements](alignement.json)

Le pilote initial avait atteint {ms(first['clock_span_ns'])} ms avant révocation. La préqualification indépendante de référence avait atteint {ms(history['max_offset_span_ns'])} ms et rendu 75 sans démarrer le collecteur. Les quatre diagnostics suivants ne sont ni des préqualifications ni des observations P2. Ils ne remplissent aucune unité.

## Tests réels du 29 décembre 2026

| Série | Début UTC | Lectures | Amplitude en ms | Sauts système | Changements supérieurs à 1 ms reliés à initd | Appels timesyncd | Appels chronyd |
|---|---|---:|---:|---:|---:|---:|---:|
{numbers}

D1 mesure le fonctionnement initial. À {stop[0]}, le service Ubuntu a été arrêté sans modifier son activation au démarrage. La requête de statut de synchronisation du diagnostic a été suivie du redémarrage du service via une interface activable par D-Bus. Les appels du service sont visibles dans D2. Ce diagnostic est conservé et ne représente pas un arrêt effectif du service.

D3 suit l’arrêt à {stop[1]}, avec lecture de l’état du service sans appel au fournisseur de synchronisation d’Ubuntu. La source PHC0 reste sélectionnée par chronyd. {summary}

D4 évalue une durée identique à D1 après le renouvellement des échantillons de synchronisation. [Décision préalable](../../export/diagnostic/decision-d4.json). L’amplitude est de {ms(ds[3]['span_ns'])} ms sur cette dernière fenêtre de 160 s. Les 1 601 lectures entrent dans le calcul. La préqualification indépendante conserve sa durée de 120 s et ses propres observations.

![Traces intégrales](horloge.svg)

## Attribution et limites

Chaque lecture de temps réel u est encadrée par les temps monotones a et b. Les bornes de décalage sont [u − b, u − a]. Le calcul soustrait le minimum des bornes basses au maximum des bornes hautes, en nanosecondes entières. La colonne RAW est un diagnostic de fréquence. La décision expérimentale conserve le couple UTC et monotone du protocole.

Les observations ont été espacées de 100 ms. La trace noyau emploie la base monotone avec affichage à la microseconde. Le rapprochement exige un seul appel réussi de début et fin compatibles avec l’intervalle entre deux observations. Les {assigned} changements attribués à initd sur {total} de plus de 1 ms sont accompagnés d’un passage dans do_settimeofday64. Le seuil descriptif de 1 ms ne retire aucune lecture ni aucun appel de l’amplitude. Le rapprochement concerne les exécutions actuelles. Les sauts d’archives sans trace système contemporaine restent sans attribution certaine.

Le nom du processus et les appels concordent avec la présence de /initd dans la distribution Docker Desktop. Le nom seul ne certifie pas le chemin de chaque exécutable. Une [observation indépendante signalée à Docker](https://github.com/docker/desktop-feedback/issues/761) décrit le même mécanisme. Les réglages exposés localement et la [documentation des paramètres Docker Desktop](https://docs.docker.com/desktop/settings-and-maintenance/settings/) n’ont fourni aucun réglage vérifié pour transformer ces pas en corrections progressives.

Les modes de clock_adjtime distinguent les corrections de fréquence et de phase des mises à l’heure immédiates. Les modes 0x1c concernent les bornes d’erreur et l’état. Le mode 0x4002 agit sur la fréquence et le tick, 0x203d comporte la correction de phase progressive. Les retours sont conservés. Une lecture de contrôle n’est pas assimilée à un réglage. Le noyau a reçu {sum(r['hv_callbacks'] for r in ds)} rappels Hyper-V et exécuté {sum(r['hv_set_host_time'] for r in ds)} fois hv_set_host_time dans les traces. Voir le [pilote du noyau WSL correspondant](https://github.com/microsoft/WSL2-Linux-Kernel/blob/linux-msft-wsl-6.6.87.2/drivers/hv/hv_util.c#L323-L350).

La sélection de PHC0 est attestée aux relevés de contrôle. Les retours de clock_adjtime incluent {errors[2]} codes TIME_ERROR pendant D3 et {errors[3]} pendant D4. [Le manuel Linux](https://man7.org/linux/man-pages/man2/adjtimex.2.html) décrit cet indicateur d’état de synchronisation du noyau. Il interdit de certifier la synchronisation en continu à partir des seuls instants de consultation de chronyd. Les quatre séries conservent leurs appels, y compris ces retours.

## Périmètre et retour arrière

Windows 11 build 26300.10251, WSL {host[0]['wsl']}, noyau {target['launcher']}, Docker Desktop {host[0]['desktop']}, moteur {target['engine']}. Ubuntu 22.04 et docker-desktop sont actifs. Les trois nœuds ont le même noyau, la même identité de démarrage et la même source TSC que le lanceur. Leurs espaces de noms temporels sont distincts de celui du lanceur, avec deux décalages nuls. Le contrôle natif de l’identité de démarrage et des sondes reste actif.

W32Time fonctionne sur Windows. Le service invité vmictimesync sur cet hôte est arrêté. Les mécanismes de l’invité WSL incluent le pilote Hyper-V, le périphérique PHC et chronyd. Le service timesyncd est propre à Ubuntu mais agit sur la même horloge. Les journaux retenus contiennent {len(events)} événements Windows de temps ou de veille et {len(linux)} changements de service ou événements de temps Linux dans les fenêtres. La synchronisation déclarée au PTP de l’hôte ne garantit pas une précision UTC absolue de 5 ms.

{provenance}

Les sondes et points de trace temporaires ont été retirés. Aucun redémarrage global, aucun réglage manuel d’heure, aucune modification persistante de Windows, du noyau ou d’Hyper-V. L’état de démarrage du service Ubuntu reste activé. Pour le retour arrière, exécuter dans Ubuntu en tant que root `systemctl start systemd-timesyncd` puis vérifier `systemctl is-active systemd-timesyncd`. Cela réintroduit un deuxième régulateur pour les distributions partageant la VM.
"""
    (out/'DIAGNOSTIC.md').write_text(text,encoding='utf-8')
if __name__=='__main__':report(*map(Path,sys.argv[1:]))

