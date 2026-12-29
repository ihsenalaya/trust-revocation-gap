# Rejeu public des flux P2 sous TRG 2.5

Lancer depuis la racine publique avec un répertoire de destination neuf pour chaque phase. Les quatre variables désignent les deux exports et les deux dossiers de sortie choisis pour le rejeu hors ligne.

```sh
python3 -I -B analyse/flux/replay.py "$EXPORT_INSTRUMENT" "$OUT_INSTRUMENT" --instrument
python3 -I -B analyse/flux/replay.py "$EXPORT_ACQUISITION" "$OUT_ACQUISITION"
python3 -I -B analyse/flux/test_flux.py
```

Le code de retour 0 indique que les calculs publics et les observations privées concordent. Un résultat expérimental défavorable reste présent. Le code 3 signale une incohérence ou une entrée inutilisable. Aucune commande ne contacte le laboratoire. Les tests sont synthétiques. Les tests d’intégration traversent également le module public de liaison sur données fictives.

## Périmètre

Chaque répertoire contient le plan ordonné de 40 emplacements dans `plan.jsonl` et les seules tentatives de la phase dans `attempts.jsonl`. Une tentative porte la version `2.5-kind` et la phase `instrument` ou `acquisition`. Son origine précise la campagne, la version, le stade, le numéro et le lien `retry_of`. Un essai autonome a un lien nul. Chaque export commence avec l’alias A000001. Le journal et les empreintes des données sources font l’objet de contrôles distincts. Le rejeu public recalcule ce que permettent les données pseudonymisées et ne vérifie aucune signature avec une clé privée.

* L’instrument accepte au plus une tentative pilote 01. Les 40 emplacements principaux demeurent non joués. Son succès ne qualifie aucun pilote de la série.
* L’acquisition exige pour le pilote 01 une perte attribuée et une restauration complète. Le pilote 04 doit ensuite réussir comme témoin. Les départs principaux suivent l’ordre de 01 à 40.
* Un incident démontré avant déclenchement reste compté dans les tentatives invalides. La reprise éventuelle cite l’alias précédent de la même unité. Un verdict terminal, y compris défavorable ou censuré, ferme l’unité.
* Les versions 2.2, 2.3 et 2.4 sont exclues de ces calculs. L’absence de tentative donne des groupes vides et ne permet aucune conclusion sur l’efficacité.

## Critères et bornes

Le rejeu recoupe le placement des trois identités, le démarrage des quatre flux, leurs périodes programmées, l’horloge et les cinq succès initiaux récents. Le déclenchement est l’intervalle de révocation ou le point de référence du témoin. Une mesure de la fenêtre d’exposition doit commencer après la borne haute et finir au plus tard 60 secondes après la borne basse. Les séries consécutives exigent des numéros adjacents et un écart de départ au plus égal à 500 ms. Une perte de la cible désigne un refus ou un dépassement du délai.

Le module `analyse/liaison/verifier.py` rejoue les observations d’identité et de réalisation sans lire le verdict privé. Il contrôle les paquets et l’encadrement autour de chaque événement. Les deux mesures doivent être adjacentes, avec une marge de 5 ms de part et d’autre et une largeur totale d’au plus 20 secondes. Une observation manquante ou contradictoire ne peut pas être sautée. Une variation de révision ou de version des objets suivis peut donc laisser une attribution indéterminée.

Une attribution demande cinq échecs consécutifs de la cible associés à cinq rejets distincts avec la bonne direction, le motif de refus de politique, le même trajet, la même règle et des contrôles de santé et de témoin conformes. La résolution d’horloge réduit la fenêtre utilisable pour associer un rejet à sa sonde. Une perte suivie d’une restauration peut rester sans attribution.

| Mode public | Condition |
|---|---|
| `direct` | L’UID de règle est directement attesté pour chacun des cinq paquets et l’encadrement est conforme. |
| `indirect_attributed` | Chaque paquet est encadré. Au moins un rejet s’appuie sur la chaîne indépendante complète en l’absence d’UID directement attesté. |
| `indeterminate` | La quarantaine n’a pas de série attribuable. Une tentative invalide sans exposition reste exclue du dénominateur des quarantaines. |
| `not_applicable` | Le bras témoin ne requiert aucune règle de quarantaine. |

La chaîne indépendante porte encore le nom `independent` dans les preuves détaillées pour comparaison exacte avec le calcul natif. Le témoin doit rester joignable, sans rejet observé, avec au moins cinq sondes HTTP distinctes appariées à des transmissions encadrées. La restauration après retrait requiert cinq succès consécutifs dans les 15 secondes sur chaque flux. Elle est distincte du verdict d’attribution.

### Témoin et visibilité brute

Le comptage des transmissions distingue les paquets et les sondes. La fenêtre de 60 s s’applique à l’horodatage du paquet, borne initiale exclue et borne finale incluse. Une transmission encadrée doit tomber entre le début et la fin d’une requête HTTP réussie de la cible, avec le même port source. Cette requête peut chevaucher une borne de la fenêtre. Elle ne contribue alors pas au calcul de couverture de l’exposition. Plusieurs paquets d’une même requête apportent au plus une sonde au seuil de cinq. Les transmissions sans encadrement demeurent dans le total brut.

Le rapprochement vérifie la présence et les valeurs des compteurs privés de visibilité, y compris les refus et les erreurs de collecte. La projection dédoublonne toute la collecte avant la sélection temporelle. Le calcul privé dédoublonne les paquets après la sélection temporelle, y compris les codes non repris dans les événements exportés. Faute de temps individuels pour les doublons écartés, le rejeu vérifie que le nombre privé reste entre zéro et la somme des doublons et des paquets non pris en charge dans l’export. Le compteur privé `unsupported` demeure à zéro dans cette version. Les événements réutilisés et les identifiants en conflit restent interdits.

Le contrôle des huit fins de surveillance du protocole 2.5 est distinct du rejeu de ces flux. Le rejeu utilise les bornes de suivi exportées et ne crée aucune borne supplémentaire.

## Fin de suivi trop courte

Quand un suivi continu des règles ou de l’évaluation de confiance couvre le retrait mais finit avant la borne requise, le rejeu mesure le déficit par suivi en nanosecondes. Les autres contrôles de continuité, d’identité, de chronologie, d’intégrité et d’encadrement restent exigés. Pour ce cas, le rejeu exige une perte confirmée par les sondes, le motif privé unique `lifecycle:ValueError`, le verdict terminal `failed` et la concordance des compteurs selon les règles ci-dessus. Il n’admet aucune paire causale. Il conserve les sondes de retour. L’unité reste close et ne qualifie aucun pilote.

En présence de ce défaut, `attempts.csv` détaille les découpages bruts des paquets et les durées manquantes. Les correspondances locales directes et indirectes restent des paquets, sans crédit d’attribution. Le détail `continuity.shortfalls_ns` figure alors dans `proofs.jsonl`. Chaque tentative déclenchée y conserve ses décomptes bruts recalculés dans `raw_visibility`.

## Lecture des tableaux

| Sortie | Unité et dénominateur |
|---|---|
| `P2.md`, `summary.json` | Bilan de la phase et de ses deux stades. Les témoins et quarantaines restent séparés. |
| `attempts.csv` | Une ligne par tentative. Les colonnes de flux comptent toutes les sondes. `raw_dropped` et `raw_forwarded` comptent les événements du trajet dans la fenêtre. `denials` et `forwards` comptent les sondes appariées distinctes. Les transmissions appariées sont calculées pour le témoin. |
| `strata.csv` | Stade, bras et placement. `completed/planned` mesure la couverture, `invalid/attempts` et `retries/attempts` les incidents et reprises, `ok`, `failed` et `censored` se rapportent aux unités closes. Les pertes et la couverture des quatre flux se rapportent aux expositions. Séries stables, modes d’attribution, retraits et succès conjoints se rapportent aux quarantaines déclenchées. La restauration se rapporte aux retraits et les contrôles conformes aux témoins déclenchés. |
| `flows.csv` | Un flux par tentative et période. `all` inclut les sondes avant et après exposition. `exposure` en est un sous-ensemble. Les codes et les erreurs se rapportent à `n` sondes. Les périodes et ruptures portent sur les `max(n-1, 0)` paires adjacentes. |
| `timeline.csv` | Une ligne par jalon observé. Temps pseudonymisés et intervalles relatifs au déclenchement en nanosecondes. Les jalons de perte datent la fin de la sonde, les confirmations la cinquième fin. Le premier rejet apparié borne l’application sans dater exactement son début. |
| `times.csv` | Pour chaque jalon, `measured/eligible` et `unmeasured`. Les médianes des bornes portent seulement sur les cas mesurés. Pour le retour commun des quatre flux, prendre le maximum de leurs confirmations et le retrait comme origine. Les autres délais partent du déclenchement. |
| `links.csv` | Un paquet par sonde appariée. Les indices d’échantillons partent de zéro. Les identifiants relient sonde, paquet, agents, objets Cilium, règle, lecture et réconciliation. `decision_series` repère les cinq appariements utilisés pour la série ou les premières transmissions retenues. |
| `proofs.jsonl` | Justificatifs détaillés par tentative, contrôles, intervalles, reprises et statut de concordance. |
| `missing.csv` | Emplacements non clos du plan principal, sur 40. |

Les instants pseudonymisés ne s’alignent pas entre tentatives. Deux intervalles indépendants sont soustraits en opposant les bornes. Le repère du déclenchement lui-même vaut zéro. Une cellule temporelle vide désigne une mesure indisponible.
