"""Freeze exactly one schedule after qualification on the identified local cluster."""
import json, hashlib, random, itertools, collections, sys
from . import lab,p14,p5,p3,p2,p5_replay
from .lab import ROOT,ok
SEED=20261227
def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
def design():
    p4=[dict(exp='p4',id=f'p4-b{b:02d}-{profile}',block=b,profile=profile,workers=1)
        for b,order in enumerate(p14.blocks(SEED),1) for profile in order]
    p1=[dict(exp='p1',id=f'p1-long-{i:02d}',block=i,profile='grace0',workers=1) for i in range(1,11)]
    waves=[dict(exp='p3',id='p3-{block:02d}-{size}-{workers}'.format(**t),**t) for t in p3.plan(SEED)]
    arms=[dict(exp='p5',id=pair['pair_id']+'-'+s.lower(),block=i,strategy=s,pair=pair,workers=1)
          for i,pair in enumerate(p5.plan(SEED,accelerated=True),1) for s in pair['order']]
    # One triplet, then one or two entire waves or paired arms. No concurrent experiments.
    tasks=[]
    for b in range(1,31):
        tasks.extend(p4[3*(b-1):3*b])
        if b%3==0:tasks.append(p1[b//3-1])
        tasks.extend(waves[160*(b-1)//30:160*b//30])
        tasks.extend(arms[4*(b-1):4*b])
    ok(len({t['id'] for t in tasks})==len(tasks)==380,'duplicate trial')
    ok(set(collections.Counter(tuple(row) for row in p14.blocks(SEED)).values())=={5},'bad P4 permutations')
    return tasks
def freeze():
    lock=lab.activate()
    lab.preflight()
    saved=ROOT/'inventory/protocol.sha256'
    ok(not saved.exists(),'protocol already frozen')
    reg=[json.loads(line) for line in lab.J.read_text().splitlines()]
    ok(not any(x.get('stage')=='main' for x in reg),'main already started')
    qualified=[x for x in reg if x['tag']=='end' and x['status'] in ['ok','failed','censored']]
    ok(all(any(t['trial']==x for t in qualified) for x in ['p4-grace0','p4-default','p4-sigterm','p1-long','p3-wave','p3-ramp-20','p3-ramp-40','p3-ramp-80','p5-periodicuniform','p5-adaptive']),'pilot missing')
    calibration=[]
    for row in qualified:
        if row['stage']=='calibration':
            r,a=p5_replay.replay(row['attempt'])
            ok(r['calibration'] and a['verified'] and r['duration_s']==72 and not r['events'],'bad calibration')
            calibration.append({k:r[k] for k in ['attempt_id','budget_cpm','strategy','source_cpm','delta_calls_minus_requests']})
    ok(len(set((r['budget_cpm'],r['strategy']) for r in calibration))==4,'calibration missing')
    receipts=json.loads((ROOT/'inventory/acr-receipts.json').read_text())
    images=json.loads((ROOT/'inventory/images.json').read_text())
    ok(len(receipts)==80 and set(receipts.values())=={x[0] for x in images.values()},'ACR receipts mismatch')
    for node in [lab.NAME+'-worker',lab.NAME+'-worker2']:
        info=json.loads(lab.cmd(['docker','exec',node,'crictl','images','-o','json']))
        by_ref={r:c['id'] for c in info['images'] for r in c.get('repoDigests',[])}
        ok(all(by_ref.get(ref) in ids for ref,ids in images.items()),'worker digest mismatch')
    protocol=ROOT/'protocol.yaml'
    previous=ROOT/'inventory/protocol-pilot.yaml'
    if not previous.exists():previous.write_bytes(protocol.read_bytes())
    ok(digest(previous)==reg[0]['protocol'],'unexpected pilot digest')
    plan=dict(campaign=lab.C,version='1.0-kind',stage='frozen',frozen_utc=lab.stamp()['utc'],seed=SEED,
      git='796b068f7323cc06455b6a17346aa0790b81ef3a',pilot_protocol_sha256=digest(previous),
      cible='kind-trg-796b068, WSL2. Deux workers conteneurisés sur un seul hôte. Aucun calcul Azure.',
      environnement='Versions v5 de Kubernetes, client, containerd, noyau, kind, Docker et digest BusyBox. Opérateur et source sur loopback WSL. Cache borné au namespace du compte de service et mesure des requêtes par transport. Version binaire historique indisponible.',
      changements=['Cible kind et registre Azure uniquement selon la précision de l’utilisateur. P3 locale distincte du scénario multi-VM.',
       'Même image sur P1/P4, deux répliques sur le même worker alterné par bloc pour P4. Pour P1 long, grace0 sur les deux workers afin de vérifier les retours constatés au pilote.',
       'P2 préparée, non lancée car kindnet historique et absence de cible Cilium autorisée.',
       'P5, fenêtre de 72 s et phase décalée de 0 à 3999 ms par paire. La fenêtre de 30 s du pilote a donné 6,90 % d’écart. 72 s est divisible par tous les intervalles des deux budgets. Aucun limiteur ajouté.',
       'Les pilotes initiaux Python 3.10 ont été suivis du passage à Python 3.12 et cryptography 48.0.1 conformément au Dockerfile de la source. Les sondes locales sont déployées dans /var/tmp du nœud dédié après échec rc 126 dans /tmp.'],
      registre=dict(sku='Basic',region='eastus',max_usd=1,receipts_sha256=digest(ROOT/'inventory/acr-receipts.json'),images=80,usage='Manifestes créés et relus via API OCI. Sur kind, copie préchargée des mêmes digests. Aucun aller-retour réseau vers ACR pendant la mesure.'),
      commun=dict(origin='t0 à la source signée v2 après v1 TRUSTED et Pods prêts. Conserver émission, fsync, première lecture et statut séparément. P1/4 bornent t0 entre émission et commit. P3 utilise issued_at. P5 borne par POST monotone sur le même hôte.',
       state='REVOKED persisté borné par GET de statut et, si l’attribution est unique, PUT réussi. Ne pas utiliser le timestamp de transition pour dater la persistance.',
       cadence_ms=250,maximum_gap_ms=750,confirmation_s=1,unknown='Rupture sur requête non valide. Aucun zéro imputé. Réapparitions conservées. Statut failed utilisable pour les métriques valides.',
       isolation='Une identité, un namespace avec quota, une source, une clé et un contrôleur par tentative. Vérifier UID du cluster, conteneurs Docker, résidus et nœuds. Aucune superposition.',
       retry='Toute tentative est conservée. L’incident de mesure interrompt le lot. La reprise utilise un nouvel identifiant lié au précédent. Dénominateur opérationnel sur les premières tentatives, distinguer les relances des mesures de première intention. Pas de relance pour résultat défavorable ou censure.'),
      seuils=dict(C_libre_MiB_min=1200,WSL_MemAvailable_MiB_min=2000,CPU_threads=12,thresholds='Ready, aucun MemoryPressure/DiskPressure/PIDPressure, pas de dérive d’identité ni perte d’instrument. Quota de 84 pods, 700m et 500 Mi demandés, 8,5 cœurs et 3 Gi limites. Marge 2 places par worker avant vague. Arrêt sur panne, tranche de 12 h maximum.'),
      P1=dict(question='Écarts signés entre absence API, CRI et fin de la dernière activité Linux, remplaçants compris',shared=90,extra=10,follow_s=60,probe='cgroup v2 et /proc, appariement UID, CID, PID et ticks, cgroup du conteneur app, inventaire toutes les 250 ms, borne prudente de sortie. Aucun traçage noyau ajouté.',orders='avant si borne supérieure négative, après si inférieure positive, sinon indéterminé'),
      P2=dict(question='Joignabilité et attribution à Cilium',requires='Cilium',blocked=True,period_ms=250,timeout_ms=180,max_gap_ms=500,streak=5,window_s=60,recovery_s=15,plan=p2.plan(SEED)),
      P3=dict(question='Effet de la taille et de la concurrence sur le dernier succès confirmé par API',profiles='grace0, Medium, τ 3 s, un Deployment et un Pod par digest',sizes=[10,20,40,80],workers=[1,2,4,8],blocks=10,follow_s=3,horizons_s=[5,10,30,60],timeout_s=60,unit='vague entière sur deux workers kind. Critère API, ni fin Linux ni indépendance physique.',criterion='Suivi jusqu’à la dernière absence stable sans retour ou trou ultérieur. Sensibilité à la première séquence validée. Compter séparément création de nouveaux UID et observations Running.'),
      duree_et_cout='Les pilotes suggèrent environ 7 h pour les 380 unités, avec une marge de temps jusqu’à 12 h. Traces estimées autour de 250 Mio avant compression NTFS. Surveiller le disque toutes les 5 s. ACR Basic à 0,1666 USD/jour selon tarif public. Aucun autre service de calcul, de journalisation ou de stockage Azure provisionné.',
      P4=dict(question='Signe du contraste apparié grace0 moins sigterm par critère',profiles=p14.PROFILES,blocks=30,permutations=6,repetitions=5,control_s=5,deadline_s=90,horizons_s=[10,45,90],tau_s=5,criticality='Critical',metrics='première absence stable, confirmation et API confirmée versus CRI première depuis t0 et t_state. Mesurer aussi la dernière sortie Linux initiale et globale.'),
      P5=dict(question='Temps de détection par classe et consommation du collecteur sur la fenêtre commune',budgets=p5.candidates(True),calibration=calibration,tolerance=.02,artifacts=12,pairs_per_budget=30,phase='t0 indépendants de la phase de collecte, [10,28[ s',observation_s=72,horizons_s=[5,10,20,30],maximum_post_window_s=30,measure='coût par GET et par compteur, part, t_state−t0 par classe, dépassements de τ et de 20 s, risque de famine. Taux comparables uniquement si dénominateurs complets, compteurs concordants et écart relatif à la moyenne ≤2 %.'),
      statistiques='Médianes, Q1 et Q3, intervalles à 95 % par bootstrap de blocs, vagues ou paires entières. Pas de regroupement des Pods comme répétitions. Taux aux horizons, bornes de censure. IC descriptifs marginaux, pas de preuve d’équivalence. Comparaisons adjacentes P3 par signes et Holm. P95 descriptif à partir de 40 observations et P99 à partir de 200. Pour les 90 observations partagées, seulement 30 blocs indépendants, queue fragile.',
      mesures='P4 principal ajoute 1 s de suivi après confirmation pour rejouer différentes fenêtres de stabilité. Sur P3, statistiques CPU/mémoire kubelet limitées, 8 s, jusqu’à deux reprises après 0,5 s et 1,5 s. Identité Linux boot, PID et ticks de création vérifiée, car la métrique UTC process_start_time_seconds a varié de 1 s pendant la qualification. Garde globale toutes les 5 s.',
      inputs={str(p.relative_to(ROOT)):digest(p) for p in sorted([ROOT/'tools/trg',ROOT/'tools/p14-agent',ROOT/'inventory/images.json',ROOT/'inventory/busybox-index.json',*[(ROOT/'src'/f) for f in ('p14_agent.go','p14_trial.py','p14_live.py','p14_observe.py','p14.py','p3.py','p5_live.py','p5.py','p5_source.py','lab.py','runner.py')]])},
      main=design())
    final=json.dumps(plan,ensure_ascii=False,indent=2,allow_nan=False)+'\n'
    tmp=ROOT/'tmp/protocol.tmp'
    tmp.write_text(final)
    tmp.replace(protocol)
    saved.write_text(digest(protocol)+'\n')
    print(digest(protocol),len(plan['main']))
if __name__=='__main__':freeze()
