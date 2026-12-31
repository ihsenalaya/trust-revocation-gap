# TRG · Avancement expérimental au 31 décembre 2026

**Les 88 expériences du plan AKS réduit sont vérifiées.** Le décompte porte sur la couverture. Les résultats défavorables restent visibles. Les validations de TRG 3.2 et les comparaisons entre produits ont leurs propres dénominateurs.

## Deux campagnes de référence distinctes

La [référence kind 2.5](https://github.com/ihsenalaya/trust-revocation-gap/blob/76c01618f5ec49505b9accba4ce3d8e60745bc19/experiments/trg-kind-watch-25-20261229/lecture/bilan/coverage.csv) couvre 420/420 unités. Le [bilan AKS 3.1](https://github.com/ihsenalaya/trust-revocation-gap/blob/07da02f0c5da616bfb29057d365ca64c247cfd27/experiments/trg-3-1-aks/direct88/BILAN_AKS.md) documente séparément les cinq séries suivantes.

| Série AKS | Vérifiées | Observation principale |
|---|---:|---|
| P1 · suivi long | 10/10 | 4 favorables, 6 défavorables avec remplacement. |
| P2 · HTTP | 8/8 | 6 quarantaines restaurées, 0 succès sur 1 413 requêtes après la règle. Les 2 témoins réussissent chacun 240/240 requêtes. Attribution précise des rejets indéterminée. |
| P3 · vagues | 32/32 | 1 200/1 200 confirmations API à 60 s, 1 173/1 200 canaux appliqués au dernier relevé. Validité simultanée des baux initiaux indéterminée sur 2 vagues. |
| P4 · arrêts | 18/18 | 15 favorables, 3 défavorables avec remplacement, un par profil. |
| P5 · détection | 20/20 | 240/240 retraits détectés. Les 6 bras HG Adaptive dépassent tous au moins une fois le seuil de fraîcheur Low. |

## Validations ciblées hors des 88

| Question | Ce que les observations établissent | Limite |
|---|---|---|
| [Remplacements P1/P4](P14_FR.md) | 8 cas ciblés et un contrôle supplémentaire. Fin Linux confirmée 9/9, aucun nouveau Pod ou processus de remplacement détecté. | Cas sélectionnés après incident, sans eBPF ni POST d’éviction nécessaire. [Fast05](fast05/README.md) converge après redémarrage, la constance stricte reste indéterminée. |
| [P3 à 80 cibles](P3_FR.md) | 316/320 canaux confirmés avant 60 s, 319/320 au dernier relevé. Les [deux reprises corrigées](retry/README.md) atteignent chacune 80/80 pour l’API et les canaux avant 60 s. | La [variante CPU](cpu/README.md) économise plus de 54 % du temps CPU du contrôleur dans les deux cas, avec davantage de mémoire et une convergence plus lente. |
| [Adaptive88E](advance/README.md) | 72/72 retraits détectés en 10 s. Sur 6 blocs, les dépassements Low passent de 135/280 à 0/296 intervalles, budgets GET source respectés. | [Adaptive88F](fair/README.md) atténue la régression Medium sur h07 mais ralentit h09 par rapport à E. Deux blocs à 120 GET/min. |
| [HTTP05 avec eBPF seul](qualif05/EBPF_FR.md) | Entre activations, 0/245 succès distants, 245/245 succès de santé locale. | Un essai inter-nœuds. Le premier des cinq échecs survient entre 1,027 et 1,047 s après décision. |

## TCP et contrôle applicatif

Les références [C14 sur A](../pilot/idle32/paired/A/LECTURE.md) et [C15 sur B](../pilot/idle32/paired/B/LECTURE.md) montrent 104 et 96 messages différés livrés par TCP. Elles ne mesuraient pas l’exécution applicative.

- [Fresh16, C16 et C17](../pilot/mixed16/README.md) a refusé **192/192 opérations différées** sans incrément du compteur. Chaque nœud a confirmé 31 renouvellements sans Pending ni expiration de bail. Dans les 120 s de reprise, 3 832/3 840 opérations ont été exécutées. Les 8 autres ont expiré sur les connexions persistantes vers la cible. Les témoins ont réussi 6 912/6 912 créneaux sur 216 s. Le temps CPU cumulé du client et de la cible augmente de 44,8 % sur A et de 47,3 % sur B, instrumentation incluse.
- Aucun de ces 192 messages n’avait moins de 180 ms à réception. Le [contrôle LiveGen distinct](livegen/README.md) observe 4/4 refus d’anciennes générations encore fraîches et 4/4 acceptations courantes simultanées. Il ne valide pas à lui seul la chaîne intégrée.
- [C18 sur B](../pilot/mixed16/resume18/audit/C18/README.md) a refusé 80/80 différés. Les échéances manquées passent de 4 à 11 sur 1 920. La relecture anticipée ne s’est jamais déclenchée. Son effet reste inconnu.

## Comparaisons et pilotes

- **Reprise TCP et génération** · [C19 sur A](../pilot/recover19/audit/C19/README.md) et [C20 sur B](../pilot/recover19/audit/C20/README.md) passent de 3 832 à 3 840 opérations exécutées à temps sur 3 840 après activation. Aucun des 192 messages différés n’a été exécuté. Les deux sens utilisent chacun deux connexions persistantes préétablies au lieu d’une, avec retour à la voie initiale. Les 4 contrôles avec bail ancien valide isolent un refus de génération. Le contrôle strict depuis la décision échoue encore. Surcoûts CPU client et cible de 10,64 % et 11,03 % face à C16 et C17, sur deux observations.
- **TRG 3.2 et NeuVector** · [8/8 paires vérifiées](h5pairs/SYNTHESE_FR.md), dont 6 avec retrait et 2 témoins. Après décision, 13/1 421 requêtes cibles ont réussi sous TRG et 56/1 426 sous NeuVector. La sonde locale de santé de la cible réussit 1 920/1 920 fois sous TRG et 456/1 920 sous NeuVector pendant les bras avec retrait. Les deux rétablissent le trafic 6/6 fois. [Décomposition des délais, coûts et limites](h5pairs/LECTURE_FR.md) et [écarts par paire](h5pairs/paired.csv).
- **IngressNightmare** · [Aucun des deux pilotes exécuté](../pilot/bg/recheck19/README.md). Aucun nœud jetable attesté et aucune preuve suffisante d’isolement des métadonnées Azure. Les interruptions, les délais de bascule et les accès résiduels restent inconnus.
