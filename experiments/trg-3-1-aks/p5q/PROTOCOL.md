# P5Q · Deux qualifications AKS de l'ordonnanceur historique

Avenant de transposition daté du 30 décembre 2026. La question est de savoir si les deux stratégies, avec des preuves réelles, donnent sur AKS un historique vérifiable de détection et de coût. Deux positions dans les seize qualifications de [plans/build.py](../plans/build.py), aucune dans les 120 unités principales P5.

| Ordre | Unité | Tentative | Contrat source | Stratégie | τ |
|---|---|---|---|---|---|
| 1 | qual-p5-periodicuniform | p5qu01 | 2.1-kind | PeriodicUniform | 6 s |
| 2 | qual-p5-adaptive | p5qa01 | 2.1-kind | Adaptive | 9 s |

La paire `p5-120-08` donne les douze événements répartis par classe, quatre par classe. Utiliser les décalages de `p5_live.schedule` ramenés entre 3 et 13 secondes, sans préchauffage, mesure 30 s par stratégie, budget nominal de 120 GET/min. Ne tester ici ni l'équivalence économique ni une supériorité de l'une des stratégies. Le coût concerne les lectures de la source, pas toutes les requêtes vers Kubernetes. Les deux stratégies ne partagent pas de limiteur global.

## Conditions et provenance

* Même AKS privé que [AP202](../ap202/PROTOCOL.md), deux nœuds, Flux limité aux namespaces. La garde indépendante et le job de cette acquisition sont distincts. Aucune admission ou autre acquisition en parallèle. Le scellé d'AP202 doit être relu sur les deux comptes, sans exigence d'un résultat favorable.
* Exécutable d'origine reconstruit avec son instrumentation. [Recettes et images de travail](azure.json), [images finales](images.json). Les douze manifestes ont une couche commune et des configurations distinctes. Les empreintes OCI relues ne prouvent pas de signature amont. Le moteur vérifie les preuves de confiance de la source de laboratoire. Chaque bras reçoit une source locale, une clé éphémère, un journal, des objets et un processus opérateur neufs.
* Les deux namespaces de travail ont chacun douze Deployments inertes sans jeton, une politique d'isolement et douze évaluations. L'opérateur agit sur un seul namespace par bras. Le compte du collecteur lit les objets, crée la configuration de la source si absente et peut écrire les statuts des douze objets nommés. La configuration n'accorde aucun droit cluster. Pas de suppression. Les objets précréés par Flux sont relus avant 12 états TRUSTED. Aucun événement de création synthétique dans le rejeu.
* Un collecteur unique, volume CSI existant dans un sous-répertoire neuf. Capacité libre supérieure à 60 Gio, occupation et inodes sous 60 %. Vérifier 481 triplets monotone/UTC/monotone à 250 ms, intervalle 200–300 ms et amplitude ≤ 5 ms sur les bornes, puis poursuivre jusqu'à la fin. Les temps de détection sont locaux à la source et au lecteur. Aucune soustraction de temps monotones de nœuds différents.

## Recevabilité

Rejouer les deux copies exactes des archives, la filiation des journaux, les signatures, l'identité des douze références, la chronologie et les deux compteurs. Une preuve TRUSTED effectivement vérifiée ouvre la tentative scientifique. Distinguer une tentative non ouverte, une interruption technique et un bras terminé avec effet défavorable. Le second bras ne part qu'après clôture technique du premier. Pas de nouvelle tentative dans cette session. Un résultat complet contraire à l'hypothèse reste terminal.

Pour chaque bras, relever les douze délais jusqu'au statut lu et conserver la censure en cas de non-détection. Rapprocher les GET nominaux sur [0,30 s[ des incréments entre relevés. Conserver un écart nominal même si la fenêtre entre relevés l'explique. Une identité incertaine, une signature non vérifiable, un journal incomplet, une erreur d'horloge, une remise à zéro ou une divergence de copie empêchent une qualification positive. Les essais servent à qualifier l'instrumentation de l'ordonnanceur, sans mesure de blocage réseau. Toute extension à la série principale doit respecter son propre protocole.
