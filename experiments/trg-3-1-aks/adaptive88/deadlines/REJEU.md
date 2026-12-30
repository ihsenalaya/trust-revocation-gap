# Adaptive88C sous surcharge

## Question

Avec quatre réconciliations concurrentes, une seconde de délai source par GET et le même plafond d'appels, réserver à l'avance des créneaux par classe réduit-il le nombre d'intervalles Low dépassant τ sans créer de dépassements High ou Medium ? La comparaison descriptive porte sur A88C-4 et les deux bras A88B-4 déjà acquis sous les mêmes stimuli. Aucune ligne de cette variante ne compte dans les 420 unités. Il s'agit de deux observations complémentaires, une par budget, sans test de supériorité.

## Constat antérieur

Dans les archives [s120](../saturation/s120.csv) et [s180](../saturation/s180.csv) à quatre travailleurs, Low dépasse respectivement 22/36 et 30/52 intervalles complets. Les [comptes s120](../saturation/s120-gaps.csv) et [comptes s180](../saturation/s180-gaps.csv) montrent quatre dépassements au bord de début pour chaque budget. Ils n'expliquent donc pas la totalité des retards. Aucun des intervalles tardifs de ces deux bras ne présente une réconciliation intermédiaire sans GET. Ce résultat écarte dans ces observations le cas d'attente de cache isolé lors du contrôle de la phase précédente.

La [période Low antérieure](../adaptive88.patch) vaut 8,75 s ou 5,75 s, soit une réserve de 250 ms. Le [limiteur partagé](../saturation/saturation.go) impose un écart minimal de 500 000 000 ns ou 333 333 334 ns entre autorisations. L'échéance interne est calculée au départ de la réconciliation. Des opérations API et une attente du limiteur peuvent encore survenir avant la lecture. La priorité aux éléments ayant déjà atteint τ est trop tardive pour garantir le respect de τ. Par exemple, à 120 GET/min, 18 intervalles de débit strict à leur minimum atteignent exactement 9 s. Au moindre retard cumulé sur ces autorisations, leur écart dépasse τ. Le seuil scientifique porte toutefois sur les fins des lectures, qui peuvent être décalées en sens inverse. La différence des temps de traitement et le passage en surcharge comptent également.

Le script [diagnose.py](diagnose.py) distingue la première étape où l'écart de temps entre deux contrôles du même artefact dépasse τ. Il rejoue chaque paire B complète ou le bras C avant de lire les traces. Seuls les dépassements des bras à quatre travailleurs sont exportés. Les champs delta_dispatch_lo_ns et delta_dispatch_hi_ns encadrent la différence des départs d'après les offsets observés. delta_grant_ns utilise les autorisations monotones du même limiteur. delta_http_start_ns et delta_http_end_ns proviennent des deux horodatages de la source. grant_steps compte les pas entre les deux autorisations, cap_minimum_ns leur espacement minimal théorique. grant_slack_ns regroupe tous les excédents sur ces pas. La première étape de franchissement ne prouve pas une cause unique. En particulier, grant inclut la phase API précédant le limiteur. La somme des temps de plusieurs travailleurs ne représente pas un délai de bout en bout.

## Où le retard devient mesurable sous A88B-4

Le [second calcul](audit_b.py) recoupe les intervalles détaillés avec les colonnes d'erreurs, les totaux de dépassement et les empreintes des archives des deux bras B à quatre travailleurs. Le [tableau agrégé](b-late.csv) résume les constatations suivantes.

| Budget | Low tardifs sur intervalles fermés | Premier franchissement au départ de la réconciliation | À l'autorisation GET | À l'arrivée HTTP | À la fin de la lecture | Départ indécidable |
|---|---:|---:|---:|---:|---:|---:|
| 120 | 22/36 | 17/22 | 4/22 | 0/22 | 1/22 | 0/22 |
| 180 | 30/52 | 28/30 | 2/30 | 0/30 | 0/30 | 0/30 |

Ces fractions portent sur les intervalles consécutifs de mêmes artefacts dans un seul bras par budget. Elles ne constituent pas des répétitions indépendantes. Les 52 intervalles tardifs se rattachent chacun à deux distributions et lectures uniques, sans saut de mise en file. Quand le franchissement est déjà établi au départ, l'attente médiane au-delà de l'échéance interne est de 316,054 ms sur 17 cas à 120 et 328,516 ms sur 28 cas à 180. La marge de 250 ms est donc épuisée dès la distribution dans ces cas. Le retard du processus qui examine la file, la disponibilité des travailleurs et la position des autres artefacts sont des explications possibles. Ces champs seuls ne permettent pas de les départager.

Pour les intervalles strictement intérieurs à la surcharge, tous les retards sont déjà visibles entre autorisations GET puis à l'arrivée des requêtes, soit 18/18 à 120 et 26/26 à 180. Les durées de service entre les deux lectures changent de moins de 0,632 ms en valeur absolue. À 120, douze de ces dix-huit intervalles couvrent 18 pas d'autorisation et six en couvrent 17. À 180, dix-sept des vingt-six couvrent 18 pas, sept en couvrent 17 et deux en couvrent 16. Même quand 18 pas consomment à eux seuls toute la marge de τ, le seul plafond ne suffit pas à expliquer les autres cas. Un appel préalable à l'API, le temps d'attente et la sous-utilisation momentanée du plafond restent compatibles avec les observations.

Les quatre intervalles tardifs à cheval sur le début de charge à chaque budget ont une autre particularité. Les autorisations et arrivées GET restent espacées de moins de τ, puis le service augmente de 996,368 à 996,741 ms à 120 et de 996,326 à 996,460 ms à 180. Dans trois cas sur quatre à 120 et les quatre cas à 180, l'écart de départ avait déjà dépassé τ avant de se résorber à l'autorisation puis de dépasser à nouveau τ à la fin de lecture. Le premier franchissement et la cause du dépassement final ne sont donc pas interchangeables. Ces observations restent incluses.

| Budget | Appels Kubernetes | HTTP signalés en erreur | Dont 404 attendus du sélecteur d'injection | Autres erreurs | Variation du compteur | GET source en 72 s | GET entre relevés |
|---|---:|---:|---:|---:|---:|---:|---:|
| 120 | 694 | 139 | 139 | 0 | 138 | 141 | 141 |
| 180 | 1 024 | 205 | 205 | 0 | 205 | 207 | 207 |

Les 404 proviennent de la lecture de la ConfigMap de contrôle de panne désactivée. Les lectures de source disposent d'un journal distinct. Le compteur commence à l'entrée du collecteur avant l'attente du débit et peut diverger aux frontières. La concordance des deux fenêtres de GET ne corrige pas cette divergence. Elle n'établit aucune égalité de coût entre versions.

Pour reproduire le tableau, écrire chaque sortie de diagnose.py b vers un fichier privé sans modifier les octets, puis exécuter `python3 -I -B audit_b.py "$diagnostic120" "$diagnostic180"`. Les empreintes des diagnostics désignent les fichiers de calcul originaux et dépendent de la présence éventuelle d'une fin de ligne supplémentaire à l'export. Le rapprochement porte sur le contenu CSV et les empreintes des archives. Aucune identité de cluster n'est nécessaire pour ce calcul.

## Affectation avant collecte

| Bloc | Rang HC | Stimulus d'origine | Plafond sur 60 s | Plafond sur 72 s | τ |
|---|---|---|---:|---:|---:|
| s120 | r35 | p5v3-120-29, rang 45 | 120 | 144 | 9 s |
| s180 | r36 | p5v3-180-06, rang 47 | 180 | 216 | 6 s |

Les deux bras reprennent le contrôleur B en audit, la stratégie Adaptive, douze artefacts dont quatre par priorité, la phase de chauffe et les événements de la source historique, puis la fenêtre de 72 s. Le [serveur](trial.py) attend une seconde uniquement pour les GET commençant dans la fenêtre. Un intervalle chevauchant le début supporte donc une augmentation de durée du service qui peut approcher une seconde. L'évaluation conserve les bords, les censures et les résultats défavorables. Chaque essai dispose de sa propre préqualification d'horloge de 481 points à 250 ms et du plafond de 5 ms, de son propre Pod de collecte et de deux copies. Les signaux et l'origine ne sont pas recalés après la mesure.

Le [correctif](deadlines.patch) est spécifique à ces deux rangs et à quatre travailleurs. Le [calendrier](deadlines.go) fait tourner les quatre artefacts d'une classe. Sur 28 positions, High reçoit 11 créneaux, Medium 9, Low 8. La phase de chaque artefact se répète après 112 positions. Aucun crédit de débit ne s'accumule à cause d'un retard. Le limiteur de la source reste présent. Les fenêtres glissantes sont contrôlées indépendamment sur les départs et les arrivées.

| Classe | Éligibilité interne en pas | Écart prévu entre départs en pas | Écart maximal théorique à 120 | À 180 |
|---|---:|---:|---:|---:|
| High | 8 | 9 à 11 | 5,5 s | 3,667 s |
| Medium | 10 | 11 à 14 | 7 s | 4,667 s |
| Low | 13 | 14 | 7 s | 4,667 s |

Un pas vaut le plafond entier de 60 milliards de nanosecondes divisé par le nombre de GET/min. Les intervalles en pas valent pour l'ordre des départs observé. Les durées de la table supposent les pas à leur valeur minimale. Quatre créneaux de réserve par rapport à τ absorbent alors le changement nominal de durée source à la frontière initiale, avec une marge de 1 s à 120 ou environ 333 ms à 180. Les retards réels de travailleurs, les conflits, l'attente de la source ou la perte d'une lecture peuvent épuiser cette marge. Une tâche non éligible retarde la suivante. L'attente de réconciliation inclut la réservation du créneau. Le coût et les délais High peuvent se dégrader, la répartition des GET change. La comparaison doit donc rendre les trois classes, le nombre de GET réellement émis et les erreurs. Elle ne permet pas d'isoler le seul effet de la concurrence, identique dans les deux bras.

## Construction et vérification

Utiliser Python 3.10+ et Go 1.27.5 sous Linux amd64. La construction [build.py](build.py) reprend dans un répertoire temporaire les sources du parent 19d3b7bb60a951c29bf20e89963715da3588b602, la couche HC et les correctifs épinglés des phases précédentes. Le [Dockerfile](Dockerfile) reprend le contexte de saturation auquel s'ajoutent les quatre fichiers adaptive88/deadlines/{Dockerfile,deadlines.go,deadlines_test.go,deadlines.patch}. L'image doit exposer le binaire /deadlines de SHA-256 5e7b9b0f8fd0a6cae6f03a489592ecc89c4b14c5164f65a96e8252361ad7cd01. Les [tests du logiciel](LOCAL_TESTS.txt) ne constituent aucune validation AKS.

```bash
set -euo pipefail
sha256sum --quiet -c SHA256SUMS
python3 -I -B test_render.py -v
python3 -I -B test_parallel.py -v
python3 -I -B test_diagnose.py -v
python3 -I -B build.py
```

[render.ps1](render.ps1) expose New-A88CManifest et Test-A88CReplicaPair. Ce dernier nom se rapporte aux deux copies des mêmes octets. L'identifiant de run prend la forme a88c-s120-01 ou a88c-s180-01. Vérifier la vacance des noms et l'absence de session en cours. Les deux versions gardent leurs propres préfixes et images. Une seule acquisition à la fois sur les workloads existants. Un échec scientifique valide ne donne lieu à aucune reprise. Une reprise technique exige une nouvelle identité et le lien documenté à la tentative invalide.

L'entrée privée de review.py est une liste JSON de deux dictionnaires, un par copie téléchargée indépendamment sous a88/a88c-<bloc>-<NN>/. Chaque valeur est le Base64 des octets correspondant à son chemin relatif. Les détails de diagnostic restent privés. Les colonnes globales des bras ne sont inscrites qu'une fois, sur la ligne High. Les cases vides ne sont pas des zéros. Les colonnes eligibility_ns, minimum_slots et maximum_slots décrivent les réglages de la distribution. Les détections et le dépassement de τ sont recalculés depuis les traces. Le lecteur indépendant contrôle également l'ordre exact des douze cibles. Le retrait des objets de l'essai requiert la réussite du rejeu sur les deux copies et les préconditions UID et version de [cleanup.py](cleanup.py).

```bash
set -euo pipefail
python3 -I -B review.py "$bloc" "$tentative" "$digest" "$revision" < "$copies" > "$verifie"
python3 -I -B table.py "$verifie" > "$table"
python3 -I -B tails.py "$bloc" "$tentative" "$digest" "$revision" < "$copies" | python3 -I -B projection.py "$table"
python3 -I -B diagnose.py c "$bloc" "$tentative" "$digest" "$revision" < "$copies"
python3 -I -B diagnose.py b "$bloc" "$tentativeB" "$digestB" "$revisionB" < "$copiesB"
```

En l'absence de dépassement le diagnostic n'émet aucune ligne. Le tableau principal et la projection restent indispensables pour confirmer les effectifs et les bords manquants.
