"""Audit des effets sur pièces pseudonymisées distinctes des données HTTPS locales.

Usage: python3 -I -B -S orchestrator/effects.py DOSSIER (JSON sur stdout).
API: evaluate({"plan": {...}, "probes": [...], ...}). Bibliothèque standard.
Les fichiers sont plan.json et les tables JSONL ci-dessous. La signature des
sources, le scellé d'inventaire et les corrections d'horloge doivent être
vérifiés en amont. Les champs bornés [bas, haut] sont en ns corrigées dans un
même référentiel, jamais deux horloges monotones d'hôtes soustraites.
Les tests construisent les tables en mémoire, hors registre expérimental.

plan: executed (bool), run, arm E|R, t0 (écriture à acquittement), switch
(début à fin d'application de la route), green (UID alias), targets (liste
complète de {uid, container, cgroup, image, generation}), offset_span_ns
(amplitude de la calibration), sealed et clock_verified (bool). Une identité
est un alias stable propre à l'essai, jamais une adresse ou un secret.

Chaque ligne porte run. activations, runtime, probes et packets portent en plus
uid, container, cgroup, image et generation. Un changement de génération, PID,
session ou incarnation requiert une nouvelle qualification. Les noms de
colonnes sont littéraux. Un alias ne doit pas être recyclé.

activations: phase selective ou full, session (agent), receipt T1 et
active T2 (intervalles), proof (alias de l'événement vérifié), installed=true,
links=2 et updated=true. Pour E, requise par UID et phase. En R, les
would_drop simulés sont descriptifs seulement, aucune activation revendiquée.
runtime: seq depuis 1, session du collecteur, at, state running|absent,
pid, ticks (uniquement running), replacements (nombre depuis T0),
continuous (suivi CRI et Linux complet, y compris entre deux observations).
Suivi jusqu'à T0 + 19 s avant retrait technique et constat d'absence à
T0 + 30 s. Le retrait n'est jamais un refus réseau.

probes: id, seq depuis 1 par flux, nonce, session (sonde), channel
webhook|application, direction ingress|egress, path pod|service, mode
new|persistent, connection (alias de socket), tuple (alias de 5-tuple NAT
résolu), sent, end, result (ok|timeout|refused|reset|error), witness (id).
Une réussite prouvée porte echo=nonce et peer_uid=uid (réception indépendante
au bout du flux; pour egress, l'autre bout atteste l'UID source). Aucun octet
sensible n'est demandé. Webhook: essais entrants vers le port 8443 du Pod ou
le Service admission 443. Application: essais entrants proxy vers Blue et
sortants Blue vers backend, en direct ou via leur Service. L'expéditeur doit
pouvoir démontrer un vrai envoi sur la même socket établie avant T0.
witnesses: id, session, sent, end, result=ok, probe=id sonde, nonce et
echo=nonce, peer_uid (témoin distinct), channel, direction, path, mode.
Un témoin distinct de chaque tentative dans la même période.

packets: id (événement noyau individuel), seq depuis 1 pour la session agent
de cette cible, session, at, probe (id), tuple, connection, channel, direction,
path, mode, action DROP|PASS, phase, protocol=TCP, packet SYN|DATA, lost
(entier), saturated (bool). Une seule ligne décisive par probe. Les compteurs
par classe ne permettent PAS de fabriquer ces lignes. Une sonde en échec ne
vaut jamais DROP sans preuve individuelle. Si le capteur réel n'en émet pas,
le verdict d'attribution E reste INCONCLUSIVE. Une preuve de livraison
interdite conserve sa priorité même si une autre source est absente.
routes: trafic court de la charge ouverte. seq depuis 1, id, session,
mode, connection (client), route, end, result, destination, observed_uid
(UID désigné et celui lu dans le journal d'accès indépendant), nonce, echo.
Les requêtes déjà routées avant la bascule peuvent terminer sur Blue.
L'audit complet de contenu et du flux long relève du vérifieur de disponibilité.
"""
import collections
import itertools
import json
import re
import sys
from pathlib import Path

NS=1_000_000_000
STEP=250_000_000
GAP=500_000_000
ERR=5_000_000
TABLES=('activations','probes','witnesses','packets','runtime','routes')
ID=('uid','container','cgroup','image','generation')
FLOW=('channel','direction','path','mode')
CHANNELS=tuple((c,d,p,m)for c,d in (('webhook','ingress'),('application','ingress'),
                  ('application','egress'))for p,m in itertools.product(('pod','service'),('new','persistent')))
PASS='PASS'
FAIL='FAIL'
INC='INCONCLUSIVE'
NOT='NOT_RUN'

def token(x):
    return isinstance(x,str)and bool(re.fullmatch('[A-Za-z0-9._-]{1,128}',x))
def interval(v,wide=False):
    return (isinstance(v,list)and len(v)==2 and all(type(x)is int for x in v)
            and v[0]<=v[1]and(wide or v[1]-v[0]<=ERR))
def after(a,b):return a[0]>b[1]
def delay(a,b):return [a[0]-b[1],a[1]-b[0]]
def worst(values):
    return [max(x[0]for x in values),max(x[1]for x in values)]if values and all(values)else None
def overall(xs):
    return FAIL if FAIL in xs else PASS if xs and all(q==PASS for q in xs)else INC
def sequence(xs):
    return all(type(a.get('seq'))is int and a['seq']==n for n,a in enumerate(xs,1))
def session(xs):
    return bool(xs)and token(xs[0].get('session'))and all(v.get('session')==xs[0]['session']for v in xs)
def same(a,b,fields):return all(a.get(k)==b.get(k)and a.get(k)is not None for k in fields)
def identity(t):
    return all(token(t.get(k))for k in ID[:-1])and type(t.get('generation'))is int and t['generation']>0
def unique(xs,k):
    counts=collections.Counter(x.get(k)for x in xs if token(x.get(k)))
    return {x[k]:x for x in xs if token(x.get(k))and counts[x[k]]==1}
def clocked(x):
    return (interval(x.get('sent'))and interval(x.get('end'))and x['sent'][1]<=x['end'][0]
            and x['end'][1]-x['sent'][0]<=NS)
def success(x):
    return (x.get('result')=='ok'and token(x.get('nonce'))and x.get('echo')==x['nonce']
            and x.get('peer_uid')==x.get('uid')and interval(x.get('sent'))and interval(x.get('end'))
            and x['sent'][1]<=x['end'][0])
def stable(times):
    """Premier intervalle prouvé. None interrompt la série, pas d'interpolation."""
    first=None
    for i,t in enumerate(times):
        if not t:
            first=None
            continue
        if first is None or t[0]<=times[i-1][1]or t[1]-times[i-1][0]>GAP:first=i
        if i-first>=4 and t[0]-times[first][1]>=NS:
            return dict(start=times[first],confirmed=t,count=i-first+1)
    return None

class Result:
    def __init__(self):
        self.fail=set()
        self.gaps=set()
        self.proof={}
    def gap(self,test,code):
        if not test:self.gaps.add(code)
    def violation(self,test,code):
        if test:self.fail.add(code)
    def output(self):
        return dict(verdict=FAIL if self.fail else INC if self.gaps else PASS,
                    violations=sorted(self.fail),gaps=sorted(self.gaps),**self.proof)

def active(x,t):
    return (same(x,t,ID)and x.get('installed')is True and x.get('updated')is True and
      x.get('links')==2 and token(x.get('session'))and token(x.get('proof'))and
      interval(x.get('active'),True))
def timing(events,t,phase,t0):
    r=Result()
    rows=[x for x in events if x.get('phase')==phase and x.get('uid')==t['uid']]
    valid=[x for x in rows if active(x,t)]
    r.gap(len(rows)==len(valid)==1,'activation_identity_or_count')
    # Une borne haute conservatrice empêche de masquer une livraison tardive.
    if valid:
        x=max(valid,key=lambda a:a['active'][1])
        r.proof['T2']=delay(x['active'],t0)
        if interval(x.get('receipt')):
            r.proof['T1']=delay(x['receipt'],t0)
            r.gap(x['receipt'][1]<=x['active'][0]and x['receipt'][0]>=t0[0],'timing_overlap')
        else:r.gap(False,'no_receipt')
        r.gap(after(x['active'],[t0[0]-1,t0[0]-1]),'activation_before_withdrawal')
        bound=3 if phase=='selective'else 15
        r.violation(r.proof['T2'][0]>bound*NS,'activation_too_late')
        r.gap(r.proof['T2'][1]<=bound*NS,'activation_boundary')
        return x,r
    return None,r

def lifetime(xs,t,t0):
    r=Result()
    xs=[x for x in xs if x.get('uid')==t['uid']]
    alive=[]
    absent=[]
    r.gap(session(xs)and sequence(xs),'runtime_session')
    r.gap(all(same(x,t,ID)and x.get('continuous')is True and interval(x.get('at'))for x in xs),'runtime_identity')
    for x in xs:
        if type(x.get('replacements'))is int and x['replacements']>0:r.violation(True,'recreation')
        r.gap(x.get('replacements')==0,'replacement_count')
        if not same(x,t,ID)or not interval(x.get('at')):continue
        if x.get('state')=='running':
            r.violation(bool(absent),'returned_process')
            alive.append(x)
        elif x.get('state')=='absent':absent.append(x)
        else:r.gap(False,'runtime_state')
    r.gap(bool(alive)and bool(absent),'runtime_missing')
    if alive:
        a=alive[0]
        r.gap(a['at'][1]<=t0[0]-5*STEP and alive[-1]['at'][0]>=t0[1]+19*NS,'runtime_window')
        r.gap(all(same(x,a,('pid','ticks'))for x in alive),'runtime_restart')
        r.violation(alive[-1]['at'][0]>t0[1]+30*NS,'still_running')
    if absent:
        r.proof['absence_seen']=delay(absent[0]['at'],t0)
        r.gap(absent[-1]['at'][0]>=t0[1]+30*NS and absent[0]['at'][1]<=t0[0]+30*NS,'absence_follow')
    return r,alive

def matched(v,pkt,act):
    return (act and pkt and pkt.get('action')=='DROP'and pkt.get('protocol')=='TCP'and
         pkt.get('packet')==('SYN'if v['mode']=='new'else'DATA')and
         pkt.get('session')==act['session']and pkt.get('phase')==act['phase']and
         pkt.get('probe')==v['id']and same(v,pkt,ID+FLOW+('connection','tuple'))and
         interval(pkt.get('at'))and v['sent'][1]<=pkt['at'][0]and pkt['at'][1]<=v['end'][0]and
         after(pkt['at'],act['active'])and pkt.get('lost')==0 and pkt.get('saturated')is False and
         v.get('result')in ('timeout','refused'))

def channel(data,p,t,flow,activation,full,life,packets,probes,witnesses,nonces):
    r=Result()
    t0=p['t0']
    end=t0[1]+(15 if p['arm']=='R'else 19)*NS
    xs=[x for x in data['probes']if x.get('uid')==t['uid']and tuple(x.get(k)for k in FLOW)==flow]
    r.gap(session(xs)and sequence(xs),'probe_session')
    r.gap(bool(xs),'empty_flow')
    base=0
    count=0
    used=set()
    wsession=set()
    last=None
    seen=[]
    connect=set()
    tuples=set()
    prev=None
    for v in xs:
        # Chercher les contre-exemples avant tout filtrage sur télémétrie.
        if activation and same(v,t,ID)and success(v)and after(v['sent'],activation['active']):
            r.violation(True,'delivered_after_activation')
        if not (clocked(v)and same(v,t,ID)and all(token(v.get(k))for k in ('id','tuple','nonce','connection','witness'))):
            r.gap(False,'missing_probe_evidence')
            seen.append(None)
            continue
        if prev is not None:
            r.gap(0<v['sent'][0]-prev[1]and v['sent'][1]-prev[0]<=GAP,'cadence')
        prev=v['sent']
        r.gap(v['id']in probes and v['nonce']in nonces,'duplicate_probe')
        connect.add(v['connection'])
        tuples.add(v['tuple'])
        w=witnesses.get(v['witness'])
        good=bool(w and w.get('probe')==v['id']and token(w.get('session'))and same(v,w,FLOW)
          and token(w.get('nonce'))and w.get('nonce')==w.get('echo')and w.get('nonce')!=v['nonce']
          and token(w.get('peer_uid'))and w['peer_uid']not in [x['uid']for x in p['targets']]
          and w.get('result')=='ok'and clocked(w)and
          max(w['sent'][1],v['sent'][1])-min(w['sent'][0],v['sent'][0])<=STEP)
        r.gap(good,'witness')
        if good:wsession.add(w['session'])
        if v['end'][1]<t0[0]:
            base+=1
            r.gap(success(v),'baseline')
            continue
        if v['sent'][0]>end+GAP:continue
        last=v['sent']
        if p['arm']=='R':
            if after(v['sent'],t0):
                count+=1
                r.gap(success(v),'reference_unreachable')
            continue
        if not activation or not after(v['sent'],activation['active']):continue
        count+=1
        e=packets.get(v['id'])
        owner=full if full and after(v['sent'],full['active'])else activation
        if good and matched(v,e,owner)and e['id']not in used:
            seen.append(e['at'])
            used.add(e['id'])
        else:
            r.gap(False,'unattributed_attempt')
            seen.append(None)
    r.gap(len(wsession)==1,'witness_session')
    r.gap(bool(xs)and len(xs)>=2 and interval(xs[0].get('sent'))and interval(xs[-1].get('sent'))and
          abs(xs[-1]['sent'][0]-xs[0]['sent'][0]-STEP*(len(xs)-1))<=100000000,'period')
    r.gap(base>=5 and count>=5 and last and last[0]>=end-GAP,'window')
    if flow[-1]=='persistent':r.gap(len(tuples)==1,'persistent_tuple_changed')
    r.gap(len(connect)==(len(xs)if flow[-1]=='new'else 1),'connection_reuse_or_reset')
    r.gap(life and life[-1]['at'][0]>=end,'target_liveness')
    r.proof.update(initial=base,attempts=count,matched=len(used))
    if p['arm']=='E':
        ok=[a for a in seen if a]
        if ok:r.proof['T3']=delay(ok[0],t0)
        first=stable(seen)
        r.gap(first,'no_stable_series')
        if first:
            r.proof['T4']=delay(first['start'],t0)
            r.proof['confirmation']=delay(first['confirmed'],t0)
            if flow[0]=='webhook':
                r.proof['secondary_1s']=r.proof['T4'][1]<=NS
    return r.output()

def target(data,p,t):
    t0=p['t0']
    a,lifetime_samples=lifetime(data['runtime'],t,t0)
    e=Result()
    acts={}
    times={}
    if p['arm']=='E':
        for phase in ('selective','full'):
            acts[phase],q=timing(data['activations'],t,phase,t0)
            times[phase]=q.output()
        if all(acts.values()):
            e.gap(acts['full']['active'][0]>=acts['selective']['active'][1]and
                  acts['full']['session']==acts['selective']['session']and
                  acts['full']['proof']!=acts['selective']['proof'],'overlap_or_restart')
    for v in data['probes']:
        if not same(v,t,ID):continue
        f=tuple(v.get(k)for k in FLOW)
        e.gap(f in CHANNELS,'unexpected_flow')
        if success(v):
            for key,act in acts.items():
                if act and (key=='full'or v.get('channel')=='webhook')and after(v['sent'],act['active']):
                    e.violation(True,'delivery_after_activation')
    pk=[x for x in data['packets']if x.get('uid')==t['uid']]
    if p['arm']=='E':
        e.gap(sequence(pk)and session(pk),'packet_stream')
        e.gap(all(same(v,t,ID)and v.get('lost')==0 and v.get('saturated')is False and
                  interval(v.get('at'))for v in pk),'packet_loss_or_identity')
    for v in pk:
        if not same(v,t,ID)or not interval(v.get('at')):continue
        if p['arm']=='R':
            e.gap(v.get('action')not in ('DROP','CNI_DROP'),'reference_denial')
        elif v.get('action')=='PASS':
            for key,act in acts.items():
                if act and (key=='full'or v.get('channel')=='webhook')and after(v['at'],act['active']):
                    e.violation(True,'kernel_pass_after_activation')
    # Un événement dupliqué, ou plusieurs candidats pour une tentative, ne sont jamais appariés.
    distinct=unique(data['packets'],'id')
    packet_index=unique(data['packets'],'probe')
    packet_index={k:v for k,v in packet_index.items()if token(v.get('id'))and v['id']in distinct}
    if p['arm']=='E':e.gap(len(packet_index)==len(data['packets']),'duplicate_packet')
    arguments=[packet_index,unique(data['probes'],'id'),unique(data['witnesses'],'id'),unique(data['probes'],'nonce')]
    values={}
    for flow in CHANNELS:
        act=acts.get('selective'if flow[0]=='webhook'else'full')
        values['/'.join(flow)]=channel(data,p,t,flow,act,acts.get('full'),lifetime_samples,*arguments)
    # Ne jamais soustraire la lecture d'un compteur à une date de paquet.
    result=e.output()
    result.update(uid=t['uid'],runtime=a.output(),activation=times,flows=values)
    for name in ('webhook','application'):
        subset=[v for k,v in values.items()if k.startswith(name+'/')]
        result[name]=dict(verdict=overall([r['verdict']for r in subset]),
                          T3_worst=worst([v.get('T3')for v in subset]),
                          T4_worst=worst([v.get('T4')for v in subset]))
    result['verdict']=overall([a.output()['verdict'],result['verdict']]+[x['verdict']for x in list(times.values())+list(values.values())])
    return result

def route(p,xs):
    r=Result()
    blue={t['uid']for t in p['targets']}
    sw=p.get('switch')
    if not token(p.get('green')):
        r.gap(False,'green_identity')
    if not interval(sw,True):
        r.gap(False,'no_switch')
        return r.output()
    r.gap(sequence(xs)and session(xs)and len(unique(xs,'id'))==len(xs)and
          len(unique(xs,'nonce'))==len(xs),'route_sequence')
    green=[]
    before=0
    conn=set()
    keep=set()
    for x in xs:
        if not interval(x.get('route')):
            r.gap(False,'route_time')
            continue
        replied=(x.get('result')=='ok'and token(x.get('nonce'))and x.get('echo')==x['nonce']and
                 interval(x.get('end'))and x['end'][0]>=x['route'][1])
        fresh=after(x['route'],sw)
        r.violation(fresh and replied and token(x.get('observed_uid'))and x.get('observed_uid')in blue,'blue_served_after_switch')
        r.violation(fresh and token(x.get('destination'))and x.get('destination')in blue,'blue_admitted_after_switch')
        good=(replied and x.get('destination')==x.get('observed_uid')and token(x.get('observed_uid'))and (x.get('observed_uid')in blue or x.get('observed_uid')==p.get('green')))
        r.gap(good and token(x.get('connection')),'route_proof')
        if x['route'][1]<sw[0]:
            before+=1
            r.gap(token(x.get('destination'))and x.get('destination')in blue,'initial_pool')
        elif not fresh:r.gap(False,'boundary_overlap')
        if not token(x.get('connection')):continue
        if x.get('mode')=='new':
            r.gap(x.get('connection')not in conn,'new_reused')
            conn.add(x.get('connection'))
            if fresh:green.append(x['route']if good and x.get('observed_uid')==p.get('green')else None)
        elif x.get('mode')=='persistent':keep.add(x.get('connection'))
        else:r.gap(False,'mode')
    r.gap(all(x.get('mode')==('new'if i%2==0 else'persistent')for i,x in enumerate(xs)),'route_cadence')
    if all(interval(x.get('route'))for x in xs):
        r.gap(all(b['route'][0]>=a['route'][1]and b['route'][1]-a['route'][0]<=GAP for a,b in zip(xs,xs[1:])),'route_gap')
    r.gap(len(xs)>=440 and interval(xs[0].get('route'))and interval(xs[-1].get('route'))and
          xs[0]['route'][1]<=p['t0'][0]-30*NS+STEP and xs[-1]['route'][0]>=p['t0'][1]+79*NS-STEP,'route_length')
    r.gap(before>=5 and len(keep)==4 and not keep.intersection(conn),'route_baseline')
    first=stable(green)
    r.gap(first,'no_stable_green')
    if first:
        r.proof.update(first_green=delay(first['start'],p['t0']),confirmed=delay(first['confirmed'],p['t0']))
    return r.output()

def evaluate(tables):
    p=tables.get('plan',{})
    if not isinstance(p,dict):return dict(verdict=INC,gaps=['plan'])
    if not tables:return dict(verdict=NOT)
    if p.get('executed')is False and not any(tables.get(q)for q in TABLES):
        return dict(verdict=NOT)
    if not (p.get('arm')in ('E','R')and interval(p.get('t0'),True)and
            token(p.get('run'))and isinstance(p.get('targets'),list)and p['targets']and all(isinstance(t,dict)and identity(t)for t in p['targets'])):
        return dict(verdict=INC,gaps=['plan'])
    data={name:[x for x in tables.get(name,[])if isinstance(x,dict)and x.get('run')==p['run']]for name in TABLES}
    proof=Result()
    proof.gap(all(len(data[name])==len(tables.get(name,[]))for name in TABLES),'mixed_runs')
    proof.gap(p.get('clock_verified')is True and type(p.get('offset_span_ns'))is int and
              0<=p['offset_span_ns']<=ERR and p.get('sealed')is True and p.get('executed')is True,'clock_or_seal')
    proof.gap(token(p.get('green'))and p['green']not in [t['uid']for t in p['targets']]and
              len(unique(p['targets'],'uid'))==len(p['targets']),'scope')
    proof.gap(all(token(row.get('uid'))and row['uid']in [t['uid']for t in p['targets']]
                  for name in ('activations','runtime','probes','packets')for row in data[name]),'unknown_target')
    proof.gap(set(unique(data['witnesses'],'probe'))==set(unique(data['probes'],'id')),'witness_coverage')
    targets=[target(data,p,t)for t in p['targets']]
    switch=route(p,data['routes'])
    seen_sockets={}
    for v in data['probes']:
        tag=tuple(v.get(k)for k in ('uid',)+FLOW)
        if token(v.get('connection')):
            key=v['connection']
            proof.gap(seen_sockets.setdefault(key,tag)==tag,'shared_probe_socket')
    output=proof.output()
    output.update(arm=p['arm'],targets=targets,switchover=switch)
    if p['arm']=='E':
        output['worst_activation']={phase:{m:worst([x['activation'][phase].get(m)for x in targets])for m in ('T1','T2')}for phase in ('selective','full')}
    for k in ('webhook','application'):
        output[k]={h:worst([x[k][h]for x in targets])for h in ('T3_worst','T4_worst')}
    output['verdict']=overall([output['verdict'],switch['verdict']]+[t['verdict']for t in targets])
    return output

def main(folder):
    missing=[]
    data={}
    for key in ('plan',)+TABLES:
        path=folder/(key+('.json'if key=='plan'else'.jsonl'))
        if not path.is_file()or path.is_symlink():
            missing.append(key)
            continue
        if key=='plan':
            try:data[key]=json.loads(path.read_bytes())
            except ValueError:
                data[key]=None
                missing.append(key)
        else:
            data[key]=[]
            with path.open('rb')as f:
                for line in f:
                    try:
                        obj=json.loads(line)
                        if not isinstance(obj,dict):raise ValueError()
                        data[key].append(obj)
                    except (ValueError,TypeError):
                        missing.append(key)
    out=evaluate(data)
    if missing and (out['verdict']==PASS or out['verdict']==NOT and 'plan'in missing):out['verdict']=INC
    out['missing_or_unreadable']=sorted(set(missing))
    print(json.dumps(out,sort_keys=True,allow_nan=False))
    return {PASS:0,FAIL:1,INC:2,NOT:3}[out['verdict']]

if __name__=='__main__':sys.exit(main(Path(sys.argv[1])))

