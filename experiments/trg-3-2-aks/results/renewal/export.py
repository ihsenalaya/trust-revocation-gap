"""Recompute both signed archives before exporting a fixed, de-identified projection."""
import argparse
import csv
import hashlib
import io
import sys
from pathlib import Path

HERE=Path(__file__).resolve().parent
READER=HERE.parents[1]/'pilot/read_pending'
for name,h in [('replay.py','6cb36215f20d42771a057c7012e2eb03cc8f5b15402583c5b95413f2634f662b'),
               ('episodes.py','1b76475ad2db83ab4c2a28378955d4fde0683118a328ebfb076fb380199b1c59')]:
    if hashlib.sha256((READER/name).read_bytes()).hexdigest()!=h:
        raise ValueError('reader_pin')
sys.path.insert(0,str(READER))
import replay as p

PIN06='7ad958ec96739c464fcd549756a09864c298a4a84c385e00c68a7f68cc983048'
need,eps=p.need,p.v.EPS
DIRECTIONS=('ingress','egress')
STREAMS={a+'_'+b+'_'+m for a,b in p.v.PAIRS for m in p.v.MODES}


def observations(cap):
    plan=p.read(cap/'plan.json')
    clock=p.v.Clock()
    logs={role:p.v.journal((cap/(role+'.jsonl')).read_bytes(),plan,role,clock) for role in p.v.ROLES}
    rows=p.v.probe_trace(plan,logs,clock)
    clock.check()
    # Read only after the parent has verified all envelopes, signatures and links.
    signed=[p.rec.unpack(p.rec.b64(p.rec.unpack(line)['payload']))
            for line in (cap/'agent.jsonl').read_bytes().splitlines()]
    return plan['start_ns'],rows,signed


def quantify(n,report,cap,h):
    tag='C%02d'%n
    t,rows,events=observations(cap)
    tr,tm,agent=report['transport'],report['timing'],report['agent']
    t0=t+tm['T0_since_origin_ns']
    t2hi=t0+tm['T2_from_T0_ns'][1]
    flows=tr['flows']
    need(set(flows)==STREAMS and len(events)==agent['signed_records'] and
         len(rows)==tr['total_attempts']==2560 and report['attempt']==tag,'denominators')
    before=[x for x in rows if x['attempt_ns']<t0-eps and x['result_ns']<t0-eps]
    failures=[x for x in before if 'target' in (x['src'],x['dst']) and x['outcome']!='ok']
    summary=dict(pilote=tag,noeud=2 if n==7 else 1,generation_retrait=report['journal']['final_generation'],
                 recus_signes=len(events),manifeste_sha256=report['manifest_sha256'],archive_sha256=h,
                 verdict_global=report['verdict'],disponibilite_avant_T0='FAIL' if failures else 'sans_echec_observe',
                 T0_depuis_origine_ns=tm['T0_since_origin_ns'])
    overview=[]
    for role in ('target','witness'):
        subset=[x for x in rows if role in (x['src'],x['dst'])]
        need(len(subset)==1280,'role_count')
        for period,accepted in [('avant',lambda x:x['result_ns']<t0-eps and x['attempt_ns']<t0-eps),
                                ('apres',lambda x:x['attempt_ns']>t2hi+eps),
                                ('total',lambda x:True)]:
            parts=[x for x in subset if accepted(x)]
            summary[role+'_'+period+'_ok']=sum(x['outcome']=='ok' for x in parts)
            summary[role+'_'+period+'_n']=len(parts)
    for label,q in sorted(flows.items()):
        need(q['total']['n']==sum(q[k]['n'] for k in ('pre','transition','post'))==320,'flow_total')
        f=dict(pilote=tag,flux=label)
        for k in ('pre','transition','post'):
            for field in ('n','ok','sent','received'):
                f[k+'_'+field]=q[k][field]
        f.update(post_socket_fermee=q['post']['outcomes'].get('closed_closed',0),
                 post_timeout_envoi=q['post']['outcomes'].get('send_timeout',0),
                 reponses_tardives=len(q['responses_after_timeout']))
        overview.append(f)
    for key in ('T1','T2'):
        summary[key+'_min_ns'],summary[key+'_max_ns']=tm[key+'_from_T0_ns']
    summary.update(premiere_perte_ns=tr['first_observed_loss_from_T0_ns'],
                   debut_sequence_ns=tr['T4_common_start_from_T0_ns'],
                   confirmation_ns=tr['T4_common_confirmation_from_T0_ns'])
    for side in DIRECTIONS:
        for field in ('pass','drops'):
            k=side+'_'+field
            summary['apres_T2_'+k]=agent['from_first_denied_sample']['inside'][k]
    observed=[]
    pending=0
    for i,x in enumerate(events):
        if x['allow'] or not x['generation'] or not x['updated'] or x['utc_ns']>=t0:
            continue
        if not x['pending'] and x['utc_ns']<t:
            continue
        # A previous refusal still in force is not a second start.
        if i and not events[i-1]['allow'] and not x['pending']:
            continue
        if i and x['pending'] and events[i-1]['pending'] and events[i-1]['generation']==x['generation']:
            continue
        cause='pending' if x['pending'] else x['reason']
        need(cause in ('pending','decision_unavailable','decision_rejected','scope_changed',
                       'runtime_unknown','runtime_changed','cgroup_missing','pod_unverified','link_unverified','denied'),
             'unexpected_denial_reason')
        y=next((e for e in events[i+1:] if e['allow'] or e['generation']!=x['generation'] and x['pending']),None)
        lo,hi=p.episodes.active_utc(x)
        row=dict(pilote=tag,motif=cause,generation_fermeture=x['generation'],
                 generation_reouverture=None,debut_min_ns=lo-t,debut_max_ns=hi-t,
                 fin_min_ns=None,fin_max_ns=None,duree_min_ns=None,duree_max_ns=None,
                 fenetre='censure',target_emis=None,target_ok=None,witness_emis=None,witness_ok=None,
                 echecs_target_bord=None,echecs_target_apres_avant_T0=None)
        row.update({k:None for k in p.rec.COUNTERS})
        observed.append(row)
        if x['pending']:
            pending+=1
        if not y or not y['allow']:
            continue
        l,r=p.episodes.active_utc(y)
        need(hi<=l and y['updated'] and y['active_lo_ns']>=x['active_hi_ns'],'interval_order')
        row.update(generation_reouverture=y['generation'],fin_min_ns=l-t,fin_max_ns=r-t,
                   duree_min_ns=y['active_lo_ns']-x['active_hi_ns'],
                   duree_max_ns=y['active_hi_ns']-x['active_lo_ns'])
        row.update(p.old.packet_change(x,y))
        if r<t:
            row['fenetre']='hors_sondes'
        elif t<=lo and r<t0:
            row['fenetre']='avant_retrait'
            for role in ('target','witness'):
                aligned=[z for z in before if role in (z['src'],z['dst']) and hi+eps<z['attempt_ns']<l-eps]
                row[role+'_emis']=len(aligned)
                row[role+'_ok']=sum(z['outcome']=='ok' for z in aligned)
            row['echecs_target_bord']=sum(lo-eps<=z['attempt_ns']<=hi+eps or l-eps<=z['attempt_ns']<=r+eps
                                         for z in failures)
            row['echecs_target_apres_avant_T0']=sum(z['attempt_ns']>r+eps for z in failures)
        else:
            row['fenetre']='partielle'
    need(pending==agent['pending_renewals']['observed'],'pending_inventory')
    need(summary['target_avant_n']-summary['target_avant_ok']==len(failures),'pre_counts')
    return summary,overview,observed


def tables(root,pin07):
    folder=lambda n:root/(p.run(n)+'-run')
    h,cap,_,base=p.prior_root(folder(5),folder(4))
    base['agent']['pending_renewals']=p.compare_base(folder(5),cap,base)
    results=[quantify(5,base,cap,h)]
    for n,pin in [(6,PIN06)]+([(7,pin07)] if pin07 else []):
        result=p.replay(root,n,pin,PIN06)
        need(result==p.read(folder(n)/'replayed.json'),'published_replay_mismatch')
        digest,cap=p.archive(folder(n),pin)
        results.append(quantify(n,result,cap,digest))
    for name,rows in [('pilotes',[r[0] for r in results]),('flux',[v for r in results for v in r[1]]),
                      ('fermetures',[v for r in results for v in r[2]])]:
        out=io.StringIO()
        writer=csv.DictWriter(out,fieldnames=list(rows[0]),lineterminator='\n')
        writer.writeheader()
        writer.writerows(rows)
        yield name+'.csv',out.getvalue().encode('ascii')


if __name__=='__main__':
    a=argparse.ArgumentParser()
    a.add_argument('work',type=Path)
    a.add_argument('--c07-sha')
    a.add_argument('--out',type=Path,help='new CSV files only; otherwise compare against the published projection')
    args=a.parse_args()
    outputs=dict(tables(args.work,args.c07_sha))
    if args.out:
        args.out.mkdir(exist_ok=True)
        need(not any((args.out/k).exists() for k in outputs),'destination_occupied')
    for k,data in outputs.items():
        if args.out:
            with (args.out/k).open('xb') as f:
                f.write(data)
        need(((args.out or HERE)/k).read_bytes()==data,'projection_mismatch')
        print(p.sha(data),k)
