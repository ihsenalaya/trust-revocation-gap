"""Rejouer les diagnostics réels avant et après intervention, séparément de P2."""
import sys,json
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import diagnostic as d
def build(src,out):
    info=d.read(src/'intervention.json')
    env=info['environment']
    files=info['series']
    d.need(files in (['d5','off'],['d5','off','d6']) and set(x.name for x in src.iterdir())==set(files+['intervention.json']),'séries de diagnostic')
    results=[d.analyze(src/n,1601) for n in files]
    d.need(all(x[0]['count']==1601 and x[0]['suspend']==0 and abs(x[3][-1]['a']-160_000_000_000)<100_000_000 for x in results),'durée des relevés')
    d.need(info['previous']==dict(desktop_build='4.82.0.233772',engine='29.6.1'),'environnement initial')
    d.need(info['backup_verified'] and info['target_before'] and info['tracing_removed'],'sauvegarde ou diagnostic')
    changed=info['installed']
    d.need(env['role']=='required_before_admission' and env['engine']=='29.10.2' and env['desktop_build']=='4.103.0.249122','version cible')
    d.need(changed==info['installed'] and (not changed or info['installer_exit']==0),'version installée')
    if info['identity_verified']:
        d.need(changed and len(files)==3 and info['observed_after']==env['desktop_build'],'préqualification prématurée')
    if info['installer_exit'] is None:
        pending=info['uac']
        d.need(not changed and not info['identity_verified'] and pending['installer_pending'] and pending['consent_pending'] and not pending['backend'] and 'UAC prompt' in pending['event'] and pending['executable']==info['previous']['desktop_build'] and not info['observed_after'],'état Windows incohérent')
        d.need(len(files)==2 and len(d.read(src.parent/'prequalification/sessions.json')['sessions'])==2,'collecte sans admission')
    d.need(info['target_before']==d.sha(src.parents[1]/'checks/cible-avant.json'),'identité avant arrêt')
    parent=src.parents[1]
    prot=d.read(parent/'v2.3/trg-kind-20261228t1329z-3b4e2d1/protocol.yaml')
    d.need(prot['amendment']['environment']==env,'écart de version')
    out.mkdir(parents=True,exist_ok=False)
    d.csvfile(out/'amplitudes.csv',[r[0]for r in results])
    d.csvfile(out/'appels.csv',[e for r in results for e in r[2]])
    d.csvfile(out/'sauts.csv',[e for r in results for e in r[1]])
    d.graph(results,out/'horloge.svg')
    lines=['# Interruption de Docker Desktop et horloge WSL','',
           'Le [reçu de l’intervention](../../export/docker/intervention.json) distingue la version proposée et la version observée. La branche 4.99.0 [annonce une correction des vidages de cache DNS sous WSL](https://docs.docker.com/desktop/release-notes/#4990). Cette note ne garantit aucune amplitude UTC.',
           '',f"Version proposée et signée par Docker Inc. — Desktop 4.103.0. Code de sortie du programme d’installation — {info['installer_exit'] if info['installer_exit'] is not None else 'indisponible, confirmation Windows en attente'}.",
           '',info['outcome'],'',
           '| Diagnostic | Desktop | Engine | Amplitude, ms | Variations > 1 ms | Associées à initd | Appels chronyd |',
           '|---|---|---|---:|---:|---:|---:|']
    for i,(r,*_) in enumerate(results):
        ver=env if i==2 else info['previous'] if not i else dict(desktop_build='arrêté',engine='arrêté')
        lines.append(f"| {r['series'].upper()} | {ver['desktop_build']} | {ver['engine']} | {d.ms(r['span_ns'])} | {r['large_changes']} | {r['by_initd']} | {r['chronyd']} |")
    lines+=['','![Dérive et sauts de temps](horloge.svg)','',
        'Chaque diagnostic couvre 160 secondes, avec 1 601 lectures ciblées à 100 ms. Pour chaque UTC, les bornes soustraient le temps monotone lu juste après puis juste avant. L’amplitude est le maximum des bornes hautes moins le minimum des bornes basses. [Les variations](sauts.csv) sont appariées à des appels réussis sans réutilisation. [Les appels](appels.csv) distinguent lectures, réglages progressifs et sauts. La proximité temporelle ne prouve pas une cause unique.',
        '',info['sync'],'',
        'Les traces de diagnostic ont été retirées. Seule la [préqualification](../prequalification/sessions.csv) de 481 lectures à 250 ms pendant 120 s peut autoriser la collecte. Le contrôle de 5 ms s’applique aussi à chaque essai. Ces diagnostics ne comptent ni comme pilotes ni comme essais P2.',
        '',info['next_action'],'']
    (out/'DIAGNOSTIC.md').write_text('\n'.join(lines))
if __name__=='__main__':build(Path(sys.argv[1]).resolve(),Path(sys.argv[2]))
