"""C08 only. Regenerate in memory and compare by default; --out writes fresh CSV files."""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import re
import sys
import types
HERE=Path(__file__).resolve().parent
READER=HERE.parents[1]/'pilot/resume08'
sys.path.insert(0,str(READER))
import replay08 as replay
base=HERE.parent/'renewal/export.py'
raw=base.read_bytes()
if base.is_symlink() or hashlib.sha256(raw).hexdigest()!='f819b7265ecc3086c42af419504e778d013f491ce7e7bbfbd7a5c73e211f41bb':
    raise ValueError('parent_export')
export=types.ModuleType('export_renewal')
export.__file__=str(base)
exec(compile(raw,str(base),'exec'),export.__dict__)
p=replay.p
FIELDS=('pilote motif generation_fermeture generation_reouverture debut_min_ns debut_max_ns fin_min_ns '
        'fin_max_ns duree_min_ns duree_max_ns fenetre target_emis target_ok witness_emis witness_ok '
        'echecs_target_bord echecs_target_apres_avant_T0').split()+p.rec.COUNTERS
EXTRA=('recu_debut etape_read32 nombre_get lectures_ok cas_generation cas_strictement_intercale '
       'recu_reprise attente_vers_lecture_ns generation_reprise etat_reprise inclut_pending').split()

def append_denials(cap,result,windows):
    """Include pre-probe read failures, as well as pre-probe pending episodes in the original table."""
    origin,_,events=export.observations(cap)
    diag=result['agent']['renewal2']['signed_diagnostics']
    matched={x['retry_of']:x for x in diag if x['retry_of'] is not None}
    for row in windows:
        row.update(dict.fromkeys(EXTRA))
    for entry in diag:
        i=entry['seq']-1
        x=events[i]
        if x['reason']!='decision_unavailable' or not x['updated'] or i==0 or not events[i-1]['allow']:
            continue
        lo,hi=entry['activation_from_origin_ns']
        if entry['sample_from_origin_ns']>=0:
            row,=[z for z in windows if z['motif']=='decision_unavailable' and z['debut_min_ns']==lo]
        else:
            row=dict.fromkeys(FIELDS+EXTRA)
            row.update(pilote='C08',motif='decision_unavailable',generation_fermeture=x['generation'],
                       debut_min_ns=lo,debut_max_ns=hi,fenetre='censure')
            windows.append(row)
            end=next((k for k in range(i+1,len(events)) if events[k]['allow']),None)
            if end is not None:
                y=events[end]
                a,b=p.episodes.active_utc(y)
                p.need(y['generation']>x['generation'] and y['updated'] and origin+hi<=a,'reopen')
                row.update(fin_min_ns=a-origin,fin_max_ns=b-origin,generation_reouverture=y['generation'],
                           duree_min_ns=y['active_lo_ns']-x['active_hi_ns'],
                           duree_max_ns=y['active_hi_ns']-x['active_lo_ns'],
                           inclut_pending=int(any(q['pending'] for q in events[i+1:end])),
                           fenetre='hors_sondes' if b<origin else 'partielle')
                row.update(p.old.packet_change(x,y))
        row.update(recu_debut=x['seq'],etape_read32=entry['stage'],nombre_get=len(entry['gets']),
                   lectures_ok=sum(m['ok'] for m in entry['gets']))
        if len(entry.get('controller_commits',[]))==1:
            cas,=entry['controller_commits']
            row.update(cas_generation=cas['generation'],cas_strictement_intercale=int(cas['strictly_between']))
        attempt=matched.get(x['seq'])
        if attempt:
            row.update(recu_reprise=attempt['seq'],attente_vers_lecture_ns=attempt['delay_from_denial_sample_ns'],
                       generation_reprise=attempt['generation'],
                       etat_reprise='autorise' if attempt['allow'] else 'pending' if attempt['pending'] else 'refuse')
    windows.sort(key=lambda z:z['debut_min_ns'])

def table(rows,fields=None):
    out=io.StringIO()
    keys=fields if fields is not None else list(rows[0])
    writer=csv.DictWriter(out,fieldnames=keys,lineterminator='\n')
    writer.writeheader()
    for row in rows:
        p.need(set(row)==set(keys) and row['pilote']=='C08','schema')
        writer.writerow(row)
    return out.getvalue().encode('ascii')

def tables(work,pin):
    d=work/(p.run(8)+'-run')
    result=replay.replay(work,pin)
    archive,cap=p.archive(d,pin)
    p.need(archive==result['archive_sha256'],'archive_changed')
    summary,flows,windows=export.quantify(8,result,cap,archive)
    p.need(len(flows)==8 and all(f['pre_n']+f['transition_n']+f['post_n']==320 for f in flows),'flow_count')
    # Preserve the C05/C06 columns and append only aggregate fields.
    diag=result['agent']['renewal2']
    append_denials(cap,result,windows)
    summary.update(lectures_indisponibles=diag['unavailable'],
                   reprises_read32_observees=diag['retries_observed'],
                   nouvelles_autorisations_sur_reprise=diag['granted_newer'],
                   diagnostics_sous_sondes_avant_T0=diag['diagnostics_in_probe_window_before_T0'],
                   episodes_avec_imbrications=len(windows))
    p.need(p.archive(d,pin)==(archive,cap),'capture_changed')
    return {'pilotes.csv':table([summary]),'flux.csv':table(flows),
            'fermetures.csv':table(windows,FIELDS+EXTRA)}

def main():
    a=argparse.ArgumentParser(allow_abbrev=False)
    a.add_argument('work',type=Path)
    a.add_argument('--manifest-sha',required=True)
    a.add_argument('--out',type=Path,help='directory for new files, no overwrite')
    args=a.parse_args()
    try:
        outputs=tables(args.work,args.manifest_sha.lower())
        dest=args.out or HERE
        p.need(not dest.is_symlink(),'destination')
        if args.out:
            dest.mkdir(exist_ok=True)
            p.need(not any((dest/k).exists() or (dest/k).is_symlink() for k in outputs),'destination_occupied')
        for k,data in outputs.items():
            f=dest/k
            if args.out:
                with f.open('xb') as fd:
                    fd.write(data)
            p.need(not f.is_symlink() and f.read_bytes()==data,'projection_mismatch')
            print(p.sha(data),k)
    except Exception as e:
        label=str(e) if type(e) is ValueError and re.fullmatch('[a-z0-9_]{2,64}',str(e)) else type(e).__name__
        print(json.dumps(dict(replay='rejected',error=label)))
        return 3
    return 0

if __name__=='__main__':
    sys.exit(main())
