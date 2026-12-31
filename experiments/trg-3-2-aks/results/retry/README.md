# Deux contrôles ciblés du dernier défaut P3

Référence du [lecteur antérieur](../P3_FR.md) et [modifications du collecteur](../../p3/confirmation/README.md). Aucune de ces vagues n’entre dans les 88. Le [CSV](comparison.csv) se recalcule avec `python3 -I -B compare.py`. Les deltas valent après moins avant. Les temps sont en ns, le CPU en secondes et le pic résident en octets. Les deux copies brutes restent privées. Ces mesures concernent la disparition API et le canal du contrôleur. Elles ne suffisent pas à prouver la fin de toute exécution.

Sur le rang 17 initial, le créneau 27 a reçu HTTP 201 à la demande d’éviction, puis HTTP 404 à la relecture du Pod nommé. Les traces situent le début de ces deux appels vers 48,175 et 48,273 s. Les listes de ReplicaSets et de Pods ont ensuite répondu 200. Un traitement rejeté a demandé une reprise avec 250 ms de délai. Aucune exécution suivante de cette reprise n’apparaît dans la fenêtre. La condition précise du rejet reste inconnue. La nouvelle version alterne reprises éligibles et autres contrôles et parallélise les lectures indépendantes avec une seule réconciliation métier, comme l’exigent les deux identifiants en -1.

L’AKS a conservé son identité et les UID des namespaces. Les deux nœuds ont changé après la remise en marche. La région, le pool, le SKU et la version Kubernetes ont été revérifiés. Les comparaisons portent sur deux cas choisis après incident. Elles ne permettent pas d’isoler l’effet causal de chaque modification.

## [p3-01-80-1](rank15.json)

- Au départ, 80/80 autorisations valides. Avant correction, 78/80 canaux démontrés avant 60 s et 80/80 au relevé final. Après correction, 80/80 confirmés avant 60 s par les horodatages d’écriture et les deux relevés de contrôle. Les 80 versions du second relevé concordent avec celles du relevé final.
- Les 80 confirmations API sont réunies à 53,530 s contre 59,285 s précédemment. Dernière confirmation individuelle à 52,243 s. Marge d’horloge de 5 ms conservée. Les 14 réponses 201 et les 26 conflits 409 initiaux ont été contrôlés. Une reprise a été exécutée et a abouti.
- Attente médiane en file de 50,887 à 46,382 s. Le coût CPU de l’opérateur augmente de 2,30 à 2,99 s (+30 %). Le nombre de requêtes instrumentées passe de 4 872 à 4 869.
- Le lecteur initial exigeait une trace HTTP pour un dernier appel annulé au terme du processus. Le correctif de lecture identifie strictement une annulation locale terminale, code nul, sans données, même UID et version que le dernier relevé, après tous les échanges et après l’échéance. Elle reste une écriture non confirmée. Sur le rang 15 elle survient à 64,870 s. Aucune confirmation n’en dépend. Le changement de lecteur est testé sur des contre-exemples. Aucun changement de seuil, de données ou de code de terrain entre les deux vagues.

## [p3-02-80-1](rank17.json)

- Au départ 80/80 autorisations valides. La correction obtient 80/80 confirmations API et 80/80 canaux avant 60 s. La référence obtenait 78 canaux démontrés avant l’échéance et 79 au relevé final. Les 80 versions du second relevé restent identiques au dernier relevé. La dernière écriture confirmant l’état final est horodatée à 50,369 s. Un appel de fin de processus a aussi été annulé sur cette vague, après le relevé final, sans crédit opérationnel.
- Convergence API de 57,782 à 51,530 s. Les 4 réponses 201 et les 18 conflits 409 initiaux ont été contrôlés. Aucun conflit ne reste ouvert. Aucune reprise de réconciliation n’a été nécessaire sur cette vague. La preuve d’exécution d’une reprise vient du rang 15 uniquement.
- Attente médiane en file de 50,355 à 44,761 s. CPU de 2,30 à 3,00 s (+30,4 %). Requêtes de 4 857 à 4 862. La baisse de latence ne constitue donc pas une économie systématique de ressources.

## Horodatage et interprétation

[80 canaux rang 15](times15.csv) et [80 canaux rang 17](times17.csv). Les colonnes source_ns et confirmed_ns ont pour origine la première publication de la vague. Chaque ligne lie la réponse à la version et à l’UID de l’objet du dernier relevé. elapsed_ns prend pour origine la publication de la cible. La décision sur l’échéance incorpore 5 ms de marge. Le contrôle conjoint exige aussi que la dernière confirmation de toute la vague respecte la même borne. L’absence de remplaçant lors des relectures ne prouve pas l’absence de tout remplacement entre deux relevés.

Les deux images de nœud utilisent Kubernetes 1.35.10 et Linux 6.8.0-1077-azure sur deux D4as_v7. Version de collecte [92ceb93](https://github.com/ihsenalaya/trust-revocation-gap/commit/92ceb93449226906d580c6efa172f8fdf3472394). Les horodatages détaillés sont projetés depuis le champ channel_times du [lecteur](../../p3/confirmation/confirm.py). Les deux archives par vague ont été relues séparément avant retrait des collecteurs.
