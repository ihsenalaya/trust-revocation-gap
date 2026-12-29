# Audit contradictoire du prototype TRG

29 décembre 2026 · C1 · [État du laboratoire](STATUS.md) · [Matrice des 19 faiblesses](faiblesses.csv) · [Validation](VALIDATION.md) · [Plan conditionnel](PLAN.md) · [Rejeu](REJEU.md)

**La limite la mieux établie est une capacité réellement exercée après la création de la règle.** Dans les 30 quarantaines, au moins une requête émise plus de cinq secondes après la création a obtenu la réponse attendue. La dernière réponse valide est arrivée jusqu’à 34,27 s après la création. C’est une objection à la coupure immédiate, compatible avec les 30 blocages finalement attribués. Un second défaut se trouve dans le contrôleur. En test logiciel, il peut conserver une action de quarantaine après un échec de création, sans que les lectures suivantes de la révocation réessaient cette action.

Les [420 unités acquises](https://github.com/ihsenalaya/trust-revocation-gap/tree/76c01618f5ec49505b9accba4ce3d8e60745bc19/experiments/trg-kind-watch-25-20261229/lecture) restent la référence. Ce dossier approfondit [l’audit 3.0](https://github.com/ihsenalaya/trust-revocation-gap/tree/f803ac9fa6aae4816028e7d5d443c9cb8394bbe8/experiments/trg-kind-30-20261229/lecture). Il ajoute une réanalyse, des observations administratives et des tests de code. **Zéro nouvelle acquisition Kubernetes.** Les contrôles instrumentaux locaux ne modifient aucun effectif.

## 1 · P2, la cible sert encore des requêtes

![Délai de la dernière réponse et du premier rejet pour les 30 quarantaines](output/figures/p2.svg)

| Affirmation mise à l’épreuve | Résultat et dénominateur | Verdict |
|---|---|---|
| Une règle créée suffit à arrêter le service | 2 218 succès sur 6 939 requêtes entièrement postérieures. L’essai 03 répond encore entre 34,260 et 34,269 s. | Contredite |
| Il suffit de voir la règle importée | 1 892 succès après le premier relevé établissant l’import, dont 477 après le dernier relevé à l’ancienne identité | Contredite |
| Ces succès prouvent chacun l’ouverture d’une nouvelle session | 1 882 ports jusque-là inédits, 1 881 associés à l’ancienne identité. Les 7 352 événements FORWARDED correspondants sont tous en sortie. | Indéterminé pour le SYN entrant |
| L’intervention finit par bloquer avec récupération démontrée | 15/15 intra et 15/15 inter avec attribution indirecte et restauration. 5/5 témoins intra et 5/5 inter conformes. | Confirmé dans le périmètre |
| La première expiration identifie la règle | 0/30 première perte attribuable selon le contrat. Au total, 3 141/4 721 expirations appariées strictement. Hubble ne fournit ici aucun UID direct de règle. | Contredite |

**Fenêtre d’exposition.** Depuis la création API, les bornes médianes de la dernière réponse sont 19,557–19,571 s. L’enveloppe bootstrap descriptive à 95 % est beaucoup plus large, 14,971–22,943 s, sur dix blocs entiers. L’omission successive d’un bloc donne 17,654–20,231 s. Après 10 s, 24/30 essais montrent encore un départ ultérieur réussi, après 20 s, 14/30, après 30 s, 1/30. Ce sont des observations ponctuelles de service. Une disponibilité continue sur tout l’intervalle n’est pas démontrée.

**Temps technique et temps de preuve.** Sur la même origine, le premier paquet rejeté compatible intervient en médiane à 19,805–19,819 s et la première expiration HTTP achevée à 19,985–19,999 s. Le premier rejet strictement attribué suit le premier compatible de 6,250 s en médiane appariée. Depuis la révocation, la lecture TRG se situe à 1,951–1,959 s, la création à 2,076–2,096 s et la fin de la cinquième sonde attribuée à 30,974–30,983 s. Le dernier relevé nécessaire pour ces paquets se clôt vers 38,62 s. Le verdict complet est seulement encadré par les traces finales. Ni 31 s ni 38,62 s ne mesurent la programmation eBPF.

**Correction d’interprétation du relevé 3.0.** Dans 72/210 instantanés sous politique, les modèles diffèrent. Dans ces 72 cas, le contenu de spec coïncide avec le modèle réalisé avant la révocation. Dans aucun il ne coïncide avec le nouveau modèle. La révision réalisée peut avancer sans régénérer cet endpoint. Le premier rejet est antérieur à la première lecture de nouvelle identité dans 26 essais, dans sa fenêtre dans deux et après dans deux. L’instant de changement demeure inconnu.

La [configuration des trois agents](checks/cilium.json) et le [code Cilium 1.20.6](p2/MECANISME.md) rendent plausible une résolution différée de l’identité après le changement de label. Le maximum de délai aléatoire configuré vaut 30 s et la grâce conditionnelle 5 s. Les 30 intervalles du PATCH au premier rejet compatible se trouvent entre 5,614 et 34,538 s. Le tirage, le temps effectivement passé dans chaque chemin, l’instant de régénération et l’écriture des cartes n’ont pas été mesurés. L’import seul n’explique pas la chronologie. La part causale de chaque composante reste indéterminée.

[Chronologies par essai](p2/results/chronology.csv) · [Sondes et paquets](p2/results/counterchecks.csv) · [Bornes par bloc](output/figures/p2_bootstrap.csv) · [Contrôles et comparateur](p2/README.md)

## 2 · Un défaut propre au contrôleur

Le [test contradictoire isolé](controller/README.md) exécute la source Go du contrôleur et l’exécuteur natifs avec un client Kubernetes en mémoire. Chaque cas comporte une lecture saine puis trois lectures révoquées. **Un seul appel Create échoue avant persistance avec 503.** L’événement d’avertissement existe, l’état reste REVOKED avec l’action quarantine, le Pod a reçu le label et la règle reste absente après deux lectures supplémentaires. Le code déclenche Apply au changement d’état. Dans un deuxième cas, un objet homonyme qui sélectionne une autre cible entraîne zéro avertissement. La simple lecture du champ d’action est donc insuffisante même pour certifier la création.

La variante logicielle [guard_test.go](controller/guard_test.go) réalise une deuxième tentative bornée après 503 et constat d’absence. Elle rétablit l’objet attendu dans le cas du refus isolé et signale l’homonyme sans le modifier. Deux refus laissent encore la règle absente. La correction est **partielle, validée uniquement dans ce test**. Une solution durable devrait suivre l’état d’application séparément de la décision, avec filiation et reprise idempotente. Aucun de ces incidents injectés n’explique les trente POST réussis du terrain. Les [huit reçus](controller/recus.txt) ne constituent pas huit essais réseau.

## 3 · P1/P4, extinction et capacité utile

**Ce que signifient les 66 défavorables.** Sur 10 longs, 5 défavorables, 10 fins initiales et globales confirmées, 9 horizons stricts. Sur 90 courts, 61 défavorables, dont 26/30 default, 11/30 grace0 et 24/30 sigterm. Les 90 fins initiales sont confirmées. Les 12 fins globales censurées parmi 90 sont toutes sigterm. La confirmation d’une fin et le respect de l’horizon complet sont des propriétés distinctes.

- Les 53 présences Linux après confirmation API sur 90 courts incluent 34 cas avec un remplaçant. Après confirmation CRI, les 23/90 concernent uniquement des remplaçants. Dans les 100 essais longs et courts, 74 montrent un autre UID dans au moins une vue. Huit n’atteignent que Pending. Parmi les 66 défavorables, 49 remplaçants sont visibles Running et sous Linux, 16 au runtime sans Running observé, un uniquement Running côté API.
- Les 12 évictions acceptées visant le nom du remplaçant sont suivies dans 12/12 cas d’une première observation Running et Ready, et dans 11/12 d’une présence Linux. Association unique dans les échantillons, sans précondition UID de l’éviction. Tous les remplaçants vus Running sont déjà en suppression. Ces observations suffisent à réfuter l’extinction dès l’acquittement. Elles ne prouvent aucun service.
- **B20** conserve une présence du remplaçant 30,470–30,518 s après confirmation CRI. Les relevés négatifs finaux ne couvrent que 0,502 s au plus. **B22** montre Running et Ready entre 5,659 et 5,670 s, sans liaison exploitable CRI/Linux. Dans les deux cas, le nouvel UID apparaît avant le premier conflit.
- Le dénominateur explique les comptes de conflits. Les 33 réponses 409 sur 29 des 81 essais de reprise incluent 31 compléments. Les seuls 50 principaux de cette strate donnent 20 réponses sur 18 essais. Les 100 principaux de toutes versions en donnent 24 sur 22. Sur 66 défavorables, 47 n’en ont pas et 18 des 19 autres montrent déjà le nouvel UID. Trois essais favorables ont un conflit. L’hypothèse d’une cause nécessaire ou suffisante est contredite.

La première lecture REVOKED rejoint une écriture réussie par sa version dans les 50 principaux de reprise. Seules 4/50 appartiennent à la réconciliation portant la décision. Les 46 autres sont des réécritures. Le repère GET reste nécessaire. La composante après état domine jusqu’à confirmation API dans 30/30 default et 0/30 de chacun des deux autres profils. La grâce et le comportement de PID 1 changent ensemble.

La [sonde de capacité](p14/PLAN.md) vérifie un calcul lié à un défi, une session et un UID. Quatre réponses locales conformes sur trois modes attestent le fonctionnement du test. Aucun des 100 essais historiques ne mesure une telle opération. Le test pertinent sur cluster exige une demande **commencée après** le repère et un résultat du bon processus. L’effet utile après éviction reste indéterminé.

[Contre-épreuves et contrôles](p14/README.md) · [100 essais](p14/resultats/essais.csv) · [B20 et B22](p14/resultats/chronologies.json)

## 4 · P3, la vitesse de convergence masque une régression à dix secondes

Sur 160 positions et 165 tentatives, 156 premières vagues exploitables, dont 129 à suivi commun strict. À 80 digests, quatre premières vagues invalides laissent 320 occurrences inconnues. Sur 36 vagues valides, **792/2 880** confirmations finales à 10 s et **0/36** vague entière complète. Sur les 3 200 occurrences prévues la proportion est bornée à 24,75–34,75 %. Les reprises ne remplacent pas cette incertitude.

| À 80 digests | 1 réconciliation | 8 réconciliations |
|---|---:|---:|
| Premier passage à 10 s | 297/720 | 778/800 |
| Confirmation terminale à 10 s | 210/720 | 196/800 |
| Passages ne conservant pas l’échéance | 87 | 582 |

Même en imputant zéro confirmation à la vague initialement inconnue à une réconciliation, 210/800 excède 196/800. Sur les neuf blocs appariés, huit moins une donne −5,865 s de convergence finale, +57,5 points de premier passage à 10 s, **−5 points de couverture finale à 10 s**, +12,5 points à 20 s et +27,17 % de CPU. Le compromis dépend de l’horizon. L’horloge de chaque digest part de sa publication. Le suivi disponible n’atteste pas 60 s de stabilité continue.

Les 21 434 PUT de statut réussis appariés de 2.2 totalisent 2 090,19 s avant transport, 787,09 s jusqu’aux en-têtes et 22,41 s de retour. À 80×8, 87,62 % du temps d’écriture précède le transport, contre 27,84 % à 80×1. L’attente moyenne groupée en file baisse de 5,138 à 1,916 s, le travail moyen monte de 90 à 401 ms. Les temps cumulés de réconciliations concurrentes se recouvrent. Aucun compteur ne démontre la part du limiteur client. Accuser le serveur Kubernetes seul ne serait pas fondé.

À taille 40, le contraste de convergence 2 vers 4 donne p ajusté de 0,0293 pour 15 tests, 0,1172 pour 60, et 0,2188 pour 15 sur les sept blocs stricts. Les comparaisons adjacentes et le contraste 1 vers 8 ne constituent pas la même famille. Aucune famille n’est choisie après coup pour rétablir un résultat.

[Durées, ressources, incertitude](p3/AUDIT.md) · [Inconnues](p3/resultats/censure.csv) · [Recalcul Holm](output/figures/p3_sensibilite.csv)

## 5 · P5, un transfert de coût entre classes

![Intervalles des différences de délai par classe](output/figures/p5.svg)

À 180 GET/min, 30 paires, 6 458 GET Adaptive contre 6 470 Uniform. Dès la première lecture de la preuve v2, High gagne en moyenne 0,665–0,685 s, Low perd 0,766–0,787 s. L’écart résiduel entre lecture et API n’est pas résolu. Sur l’état API, High gagne 0,405–0,936 s, Low perd 0,505–1,035 s. Les deux signes sont certains simultanément dans 14/30 paires. Entre 13 et 15 paires comportent au moins une détection Low après 5 s sous Adaptive, contre zéro sous Uniform.

La moyenne à poids égaux ne démontre aucun gain. En privilégiant High à 60/30/10, les bornes moyennes de détection API favorisent Adaptive, mais l’enveloppe bootstrap va de −0,728 à +0,089 s. Les 1 440 événements détectés à 10 s ou avant ne prouvent pas l’absence de famine. À 120, le rapprochement de 120-24 entre relevés explique la divergence sans valider le coût nominal. La paire 180-20 reste visible malgré l’acceptation du budget agrégé à 180.

L’effet propre de l’algorithme reste confondu avec τ. Le code Go natif demande théoriquement 200 GET/min sous Adaptive contre 180 sous Uniform à τ commun de 4 s avec plafond dégradé 6 s. Dans la variante 3.0 le nombre attendu de crédits ne garantit pas qu’ils ont tous été émis. Le nouveau contrôle rejette une séquence de test à 539/540. [Calculs, contre-exemples et critères](p5/README.md) · [Paires](p5/out/paires.csv)

## 6 · RQ1, les métadonnées ne mesurent pas la propagation

Sur 944/1 000 entrées Rekor, la médiane vaut 18 s entre début de validité et intégration. Pour GHSA moins OSV, 253 appariements donnent 86 422 s, contre 11 304,562 s sur 155 hors mai 2022 selon GHSA. En retirant le même mois selon OSV on obtient 86 420 s sur 249 paires. Deux écarts négatifs persistent. Sur les 252 CVE communes, 90 des 98 avis GHSA de mai 2022 ont un écart NVD moins OSV nul. La médiane NVD moins OSV évolue de 1 056,1965 s sur 274 à 251,3325 s sur 252, puis à 2 936,932 s hors ce mois sur 154.

Le filtre change donc aussi la population de comparaison d’une autre source. Les bornes de médiane GHSA sur 300 CVE si les 47 dates manquantes pouvaient occuper des rangs extrêmes vont de 47 341,403 à 1 705 515 s. Ce calcul de sensibilité n’impute aucune date réelle. La cohorte 3.0 reste partielle. Aucun nouvel appel de collecte aux sources externes. [Retrait successif de chaque mois et périodes](rq1/sensibilite.csv).

## Ce qui reste déterminant

Les deux expériences prioritaires sont la comparaison de la remise directe à TRG avec sessions identifiables, puis le service utile sur les remplaçants. Une nouvelle grille générale n’est pas justifiée. Le mécanisme de reprise mérite une vérification d’intégration distincte du temps de convergence. Une mesure sur un seul hôte WSL, à deux workers kind et avec des couches applicatives peu diverses, ne donne aucune garantie de production. Les objectifs restants et leurs conditions sont inscrits dans le [plan](PLAN.md).
