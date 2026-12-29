# TRG sur kind · Rapport de vérification du 2026-12-29

**Qualification des pilotes non acquise.** 380/420 unités principales et 39/39 contrôles. Pilotes P2 qualifiés 0/2. P2 principal 0/40.

La correction historique a rétabli 30 verdicts défavorables. La synthèse P1/P4 est passée de 36 à 66 sur 100 essais principaux. Les registres les comptaient déjà.

[État de la campagne](STATUS.md) · [Matrice principale](export/coverage.csv) · [Tentatives](export/attempts.csv) · [Contrôles](export/supplementary.csv) · [Validation](VALIDATION.md)

## Correction des verdicts P1/P4

La synthèse d’origine écrivait « retained » dans le champ du verdict historique. Le comptage de « failed » rendait donc zéro, y compris pour les essais défavorables. Le [calcul corrigé](analyse/p14/synthese.py) garde l’indicateur d’inclusion dans « included ». Il exige pour chacune des 50 tentatives historiques retenues une jointure unique avec la couverture puis le registre des tentatives. Une référence absente ou contradictoire arrête le calcul. Le statut technique de la première tentative de B03 sigterm et la reprise scientifique demeurent distincts.

| Profil | Historique, failed/n | Reprise, failed/n | Cumul |
|---|---:|---:|---:|
| P4 default | 11/15 | 15/15 | 26/30 |
| P4 grace0 | 6/15 | 5/15 | 11/30 |
| P4 sigterm | 11/15 | 13/15 | 24/30 |
| **P4 ensemble** | 28/45 | 33/45 | 61/90 |
| **P1 longs** | 2/5 | 3/5 | 5/10 |

Les lignes de profil détaillent le total P4. Elles ne s’y ajoutent pas. Toutes séries confondues, les 391 tentatives principales comprennent 314 résultats ok, 66 résultats failed, 0 censures, 11 invalidités, 0 tentatives en attente. Les résultats scientifiques défavorables restent dans les 380 résultats couverts.

Le [comparatif automatique](checks/correction-p14.json) retrouve 50 libellés historiques corrigés et 12 compteurs affectés, y compris les sous-groupes ciblés. Il confirme l’identité des autres cellules comparables des deux tableaux et des sept autres fichiers de synthèse, dont les chronologies, durées, intervalles, signes et effectifs. Les [bornes de mesure](synthese/p14/signes.csv) décrivent l’incertitude temporelle. Les IC à 95 % proviennent des blocs, vagues ou paires entières.

## RQ1 · Sensibilité des sources historiques

Les [dates sources](reference/history/timestamps.csv) et les [appariements](historique/rq1-pairs.csv) donnent une médiane de 18 s sur 944 observations Rekor (IC 16 à 20,5) et de 1 056,1965 s sur 274 écarts NVD moins OSV (IC 0,457 à 1 977,94). GHSA moins OSV passe de 86 422 s sur 253 paires à 11 304,562 s sur 155 paires après exclusion de mai 2022. La sensibilité au filtre est importante. Il manque 25 réponses OSV, 23 GHSA et une NVD, avec une erreur NVD. Les 56 observations Rekor sans début de validité restent exclues. [Résultats et IC](historique/historical.json). Ces délais ne s’ajoutent pas à la chronologie TRG.

## RQ2 · Décision, état et éviction

Pour les 45 essais courts de reprise, les médianes de t₀ à la confirmation API valent 37,406 à 37,420 s pour default, 4,717 à 4,732 s pour grace0 et 4,974 à 4,986 s pour sigterm. Le délai de grâce et la réaction de PID 1 changent ensemble. TRG demande zéro réplique avant l’éviction. La transition interne est datée en début de réconciliation. Elle ne mesure pas l’écriture du statut. Sur 81 observations de reprise hors pilotes, 11 PUT permettent de resserrer l’intervalle d’état. Les 70 autres cas conservent les bornes GET. [Décomposition et chronologies](synthese/p14/RQ23.md) · [Attribution et conflits](synthese/p14-put/RQ23-put.md).

## RQ3 · Observations API, CRI, Linux et réseau

**Durée de suivi.** P1 atteint les 60 s sur 4/5 longs historiques et 5/5 nouveaux, soit 9/10. Le suivi indépendant de 04 est couvert. Il ne prolonge pas l’historique de 59,923182 à 59,976021 s. Les remplacements observés dans les longs 04 et 05 sont conservés.

**Fin Linux.** P4 confirme 35/45 fins globales historiques et 43/45 de reprise, soit 78/90. Les 20/45 stabilités simultanées strictes historiques mesurent autre chose. La présence Linux après confirmation est certaine dans 53/90 cas après API et 23/90 après CRI, ces derniers concernant des remplaçants. B20 et B22 sigterm restent censurés. Les dix triplets ciblés prolongés ont 30 fins globales confirmées, sans modifier les dix censures historiques dont B12. Voir les [séquences](synthese/p14/sequences.csv).

**Comparaison.** Depuis la publication sur 30 triplets, grace0 − sigterm vaut −0,271 à −0,240 s en médiane pour l’API confirmée (IC −0,494 à −0,231), et +2,193 à +2,315 s pour le CRI confirmé (IC +1,964 à +4,309). Les six ordres apparaissent cinq fois. Le classement s’inverse. Pour l’API depuis l’état borné les signes sont moins nets, avec 11 indécidables sur 30 et p ajusté de Holm de 0,401. La sensibilité aux PUT directement reliés donne 0,1975.

![Contrastes P4](figures/p4.svg)

### P2 · Qualification des pilotes non acquise

380/420 unités principales et 39/39 contrôles. Pilotes P2 qualifiés 0/2. P2 principal 0/40.

**Pourquoi P2 s’arrête.** Sur 60 s, 203 des 239 requêtes vers la cible expirent consécutivement. Le serveur témoin et les deux sondes locales restent disponibles (240/240 · 240/240 · 240/240). Hubble relève 408 rejets `POLICY_DENIED`. Aucun ne fournit l’UID de la règle et aucune des 11 observations Cilium ne permet de l’attribuer selon le protocole. Les quatre flux retrouvent chacun cinq succès consécutifs après retrait. Le pilote reste `failed` avec le verdict `REACHABILITY_LOSS`. Le [lanceur](checks/sortie-s02.json) sort au code 1 avant le démarrage du 04. La tentative est close. Une mesure complémentaire demanderait un protocole distinct validant le lien entre le point de terminaison Cilium, le Pod et la règle. [Chronologie, attribution et restauration](synthese/p2-attribution/diagnostic.md).

| Placement | Bras | Couverts | Manquants | ok | failed | Censurés | Invalides | Reprises | 4 flux complets | Blocage attribué | Restauration |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Inter-nœuds | Quarantaine | 0/15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Inter-nœuds | Témoin | 0/5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | s.o. | s.o. |
| Intra-nœud | Quarantaine | 0/15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Intra-nœud | Témoin | 0/5 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | s.o. | s.o. |

Les pilotes restent hors de ce tableau. Les verdicts ok, failed et censurés comptent une seule fois par unité. Les invalidités et les reprises comptent des tentatives. La restauration concerne le bras quarantaine.

Pilote 01 (quarantaine, inter-nœuds) — failed · sans attribution · restauration prouvée, tentatives 2, reprises 1.

Pilote 04 (témoin, intra-nœud) — non tenté, tentatives 0, reprises 0.

La première tentative pilote s’arrête avant le déclenchement. Les sondes de santé enregistrent 16 succès sur la cible et 14 sur le témoin. Le journal compte 3 lectures de la source et 0 requêtes client. Cette tentative ne fournit ni verdict réseau ni preuve de restauration.

Tentatives invalides — pilote 01 (seuil d’horloge dépassé, 49,619590 ms).

Unités principales sans résultat — 01, 02, 03, 04, 05, 06, 07, 08, 09, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40.

Les [tentatives P2](synthese/p2/attempts.csv) et leurs [liens de reprise](synthese/concordance/p2-liaisons.csv) distinguent chaque phase.

**Qualité de mesure.** Aucune fenêtre principale de 60 s à évaluer sur les quatre flux.

**Effet réseau.** Aucune quarantaine principale exploitable. L’efficacité sur le plan principal reste indéterminée. Aucun témoin principal observé.

**Restauration.** Aucune preuve de restauration sur une quarantaine principale. [Preuves de rejeu](synthese/p2/proofs.jsonl).

Un contrôle logiciel réussi ne prouve aucun effet réseau.

### Préqualification et clôture

| Session | TRG | Début UTC | Lectures | Amplitude (ms) | Limite (ms) | Contrôle | Collecteur appelé | Code |
|---|---|---|---:|---:|---:|---|---|---:|
| [historique](synthese/prequalification/horloge.svg) | 2.2 | 2026-12-29 08:26:49 | 481 | 105,736007 | 5,000 | refus | non | 75 |
| [s01](synthese/prequalification/s01/horloge.svg) | 2.2 | 2026-12-29 09:21:51 | 481 | 8,576486 | 5,000 | refus | non | 75 |
| [s02](synthese/prequalification/s02/horloge.svg) | 2.3 | 2026-12-29 13:21:38 | 481 | 0,033614 | 5,000 | conforme | oui | 1 |

La limite de 5 ms porte sur l’amplitude des 481 lectures de la fenêtre entière de 120 s.

Les deux refus sous TRG 2.2 ont précédé la reprise. Aucun des deux n’a déclenché le collecteur ni ajouté de tentative.

Sous TRG 2.3, la dernière session (s02) a satisfait le contrôle et le collecteur a été appelé.

[Diagnostic antérieur des horloges](synthese/diagnostic/DIAGNOSTIC.md) · [Diagnostic Docker](synthese/docker/DIAGNOSTIC.md). Le diagnostic, la préqualification et la vérification des horloges de chaque essai sont distincts. [Registre des sessions](synthese/prequalification/sessions.csv). [Vérifications en cours d’essai](synthese/prequalification/temporalite.csv) — 1/2 conformes.

**Docker Desktop.** Le [programme d’installation](export/docker/intervention.json) a renvoyé le code 0. Les versions observées sont Desktop 4.103.0.249122 et Engine 29.10.2. Nombre de nœuds dont l’adresse IP dynamique a changé au redémarrage — 2/3. Le [contrôle de la cible](checks/cible-apres.json) confirme les identifiants des conteneurs et les UID des agents et des espaces de noms. Sur 160 secondes, l’amplitude atteint 11,482438 ms avec Docker, puis 0,069922 ms à l’arrêt. Les sauts supérieurs à 1 ms associés à initd passent de 5 à 0. La fenêtre sans Docker ne qualifie pas le réseau. [Mesures et chronologie](synthese/docker/DIAGNOSTIC.md). Après installation, D6 mesure 0,078216 ms. Ce diagnostic ne remplace pas la préqualification de 120 s et ne permet pas d’isoler l’effet de la version.

Lors du diagnostic antérieur à la reprise 2.3, sur deux fenêtres de même durée, l’amplitude passe de 132,479285 à 10,826176 ms après l’arrêt temporaire du service Ubuntu. Les 5 appels de mise à l’heure observés dans la dernière trace persistent. Les variations s’accumulent même quand chacune est petite. Ces deux fenêtres ne servent pas à autoriser la collecte.

![Préqualification P2 · s02](synthese/prequalification/s02/horloge.svg)

Filtres kindnet, P2 et global — 0, 2 et 2. Tentatives ouvertes — 0. Qualifications kindnet — 12 favorables et 2 défavorables. Contrôles supplémentaires — 16 favorables, 23 défavorables et 0 censurés.

La [fermeture kindnet](checks/closure-kindnet.json) est vérifiée avec 3342 fichiers sauvegardés. La cible P2 reste en place. La [sauvegarde partielle vérifiée](checks/point-d6.json) contient 3392 fichiers. La qualification requise a échoué. Les essais principaux restent bloqués.

## RQ4 · Coût et délai des consultations

| Budget nominal | GET Uniform / Adaptive | Écart agrégé | Compteurs rapprochés | Coût comparable |
|---:|---:|---:|---:|---|
| 120 | 4318 / 4320 | 0,0463 % | 59/60 | non |
| 180 | 6470 / 6458 | 0,1856 % | 60/60 | oui |

Les 60 paires sont complètes. Le GET tardif historique 120-24 commence à +72,001855524 s après le début du relevé utile et précède le relevé final. Il explique 142 GET nominaux pour 143 incréments. L’accord entre relevés ne modifie pas le critère initial. L’écart individuel de 2,421 % à 180-20 reste diagnostique. Le seuil de 2 % porte sur le budget agrégé. Les sept intervalles PUT UTC et API monotones historiques disjoints restent isolés.

Les 1 440 événements sont détectés à 10 s. À 180 uniquement, le critère de coût est rempli. La différence appariée de délai Adaptive − Uniform en High est bornée entre −0,936 et −0,405 s (IC descriptif −1,133 à −0,206), en Low entre +0,505 et +1,035 s (IC +0,168 à +1,363). En Medium l’IC inclut zéro, sans démonstration d’équivalence. Les réglages de fraîcheur sont 6/9 s à 120 et 4/6 s à 180. La comparaison porte sur ces configurations natives, sans limiteur global. Les fenêtres brèves ne garantissent pas l’absence de famine. [Analyse par classe](synthese/p5/RQ4.md) · [Sensibilité PUT](synthese/p5-put/RQ4-put.md)

![Mesures P5](figures/p5.svg)

## RQ5 · Vagues et concurrence

Les 156 premières vagues exploitables sur 160 donnent 2 935 confirmations finales à 10 s sur 5 680 observations. Quatre premières tentatives invalides à 80 laissent 320 occurrences inconnues. Le cinquième incident concerne une reprise de la vague p3-04-80-4. Les bornes sont 48,9 à 54,2 % sur les 6 000 occurrences de 80 manifestes à couche commune. Sur les vagues de 80, 2 167 premières séquences donnent 792 confirmations finales à 10 s sur 2 880 mesurables. Les quatre compléments passent les contrôles stricts. La convergence à 60 s ne démontre pas une stabilité continue de 60 s.

À 80, la comparaison de 1 à 8 réconciliations donne −5,87 s en médiane sur 9 paires comparables (IC −7,47 à −4,41). Sur la reprise seule, l’attente moyenne en file passe en médiane de 5,31 à 2,01 s et le CPU de 3,46 à 4,44 s par vague. Parmi les comparaisons adjacentes, seul le passage de 2 à 4 à 40 artefacts franchit le seuil après correction sur 15 tests par taille (−1,09 s, 10 paires, p ajusté 0,02930). La famille de tests est un choix analytique. Les deux nœuds partagent un hôte. Ces mesures ne suffisent pas à établir un goulot causal. [Vagues et coûts](synthese/p3/RQ5.md) · [Contrastes adjacents](synthese/p3-adjacent/RQ5-adjacent.md) · [Première et dernière confirmations](synthese/p3-temps/horizons.csv)

![Convergence P3](figures/p3.svg)

Référence de ce lot `2f239276748d923e57ef755fed6516fc9de9fd42`. La correction des verdicts historiques est comparée à `34f4612514f94c719c802485ce6d4d641a3187fc`. [Procédure et conditions de reprise](REJEU.md).
