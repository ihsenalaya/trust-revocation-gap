# Validation · Périmètres et limites

**Rejeu valide du périmètre observé, campagne 3.0 partielle.** Les contrôles reproductibles sont dans [verify.py](verify.py). La [recette](REJEU.md) vérifie séparément le ZIP, les empreintes des fichiers et la couverture.

| Contrôle | Constat |
|---|---|
| Référence Git | 76c01618f5ec49505b9accba4ce3d8e60745bc19 sur experiments/trg-kind-watch-25-20261229. La racine de travail éditoriale reste sur main, dans un autre répertoire. |
| Extraction vierge 2.5 | 136 empreintes conformes. 424 tests hérités puis 163 vérifications 2.5. Ces suites se recouvrent. Code de couverture 2 lié à la fermeture refusée. [Journal public réduit](checks/reference.log). |
| Ancien périmètre | [Avant](checks/protected-before.json) et [après](checks/protected-after.json), mêmes 8 206 fichiers conformes aux empreintes antérieures, aucun changement ou indisponible, état Git identique. 3 952 du dépôt, 2 409 de décembre, 1 823 publiés, 19 sauvegardés et 3 archives. Aucun traitement éditorial. |
| Cible privée | [Observation](checks/target.json) sous verrous, 1 043 fichiers de sauvegarde vérifiés, préfixe 2.4 et digest du journal contrôlés, 0 tentative ouverte, écart d'identité sur 2/14 Pods. Retour 2. Aucune commande de fermeture. |
| Données sources | [Empreintes des recalculs](checks/raw.json). 63 entrées du manifeste historique, zéro écart. Extraction de 900 réponses ou états d'absence et de 1 000 entrées Rekor. Cinq tables et trois sorties historiques identiques. Les séries v4 et v5 restent distinctes. |
| Essais historiques | Réextraction des traces de base en mémoire avec les lecteurs p14_review, p3_review et p5_review. Comparaison exacte de 9, 8 et 7 fichiers. Réexport privé 2.2 des volets P3 et P5, code 0, sans différence. Vérification des 3 320 lignes temporelles P3 incluant 260 complémentaires. |
| Audit local antérieur | [Script](histoire/audit_reference.py) et [résultats](histoire/resultats/audit.json), régénération sans différence. Les 60 corrections de Holm adjacentes cumulées sont reproduites par le second calcul. |
| Métadonnées externes | Deux gels et préfixe de 39 réponses, 9 tests instrumentaux et 17 de rejeu. Comparaison de 13 fichiers déterministes. Pas d'interrogation des services au rejeu. |
| P1/P4 | 25 tests publics et 6 vérifications d’assemblage hors ligne en environnement privé, 10 fichiers reproduits. Contrôleur compilé deux fois avec empreintes identiques après arrêt de la première tentative de construction. Agent compilé. Aucun coût en fonctionnement établi. |
| P2 | 18 tests d’archivage et 14 tests d’instrumentation. Diff appliqué sur copie isolée. 43 tentatives relues, 336 surveillances, 419 relevés principaux. Sept CSV reproduits. Les données de l'invalidité 27 ne sont pas reconstituées. |
| P3, P5 et gardes | 26 tests de régression transversaux. Diff P3 appliqué aux deux sources épinglées et compilation Python en mémoire. Six tests Go du paquet natif d’ordonnancement passés. La régulation contrôlée demeure séparée. |
| Applications | Trois manifestes OCI issus de deux constructions indépendantes identiques. Contrôles HTTP du service bref, de deux requêtes sur la connexion du service long et du service à descendant. [Empreintes](validite/images.json). Ces contrôles ne sont pas une mesure de terminaison sur kind. |
| État de la collecte | Code 75 du garde d'arrêt. Aucune préqualification 3.0 kind, aucun pilote admis et aucun appel mutateur au cluster. [Versions et capacité](checks/environment.json) et [construction](checks/build.json). |

La première exécution intégrée a signalé un dossier de sortie neuf non créé par l'extracteur. L'extracteur crée maintenant ce dossier avec refus s'il existe déjà. Les entrées et les calculs historiques sont inchangés. Le vérificateur doit retourner 2 uniquement après concordance de toutes les preuves prévues pour cette photographie.

Le ZIP contient les archives de référence publiques déjà pseudonymisées, leurs outils et ses propres sources, tables et preuves publiques. Les contrôles interdisent les liens symboliques, les chemins hors arborescence et les fichiers imprévus. Les empreintes identifient les contenus. Elles ne constituent ni un horodatage tiers ni une signature des services de métadonnées. Le contrôle 3.0 ne réauthentifie pas l’intégralité des systèmes privés depuis cette copie.

