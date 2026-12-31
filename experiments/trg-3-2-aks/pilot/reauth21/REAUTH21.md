# Réautorisation de la cible après retrait temporaire

C21 sur le nouvel emplacement A et C22 sur le nouvel emplacement B reprennent [C19 et C20](../recover19/PROTOCOL.md). Chaque essai a une cible et un témoin sur le même nœud, 216 s de trafic, huit flux et un départ par flux toutes les 250 ms. Le délai de 180 ms, les connexions neuves et persistantes dans les deux sens, le retrait temporaire, la réautorisation puis le retrait final sont inchangés. Les 88 essais initiaux et les paires NeuVector restent hors du calcul.

## Facteur modifié

La décision du contrôleur et la lecture programmée de l’agent occupent des phases distinctes de la seconde. Dans les deux références, une grande partie de l’attente se situe après l’accusé de publication du journal et avant la lecture appliquée. Les temps proviennent des deux captures privées de [C19](../recover19/audit/C19/timing.json) et [C20](../recover19/audit/C20/timing.json). Les bornes sont en millisecondes.

| Essai | Décision → accusé du journal | Accusé → lecture | Lecture | Fin de lecture → map | Décision → map |
|---|---:|---:|---:|---:|---:|
| C19 | 15,331090–15,332362 | 594,093595–594,094096 | 62,800636 | 19,653686–19,661588 | 691,879508–691,888181 |
| C20 | 12,890379–12,891481 | 549,995458–549,996099 | 66,484798 | 20,264198–20,272681 | 649,635474–649,644418 |

[Le correctif](stage.py) ne change que l’ordonnancement de la lecture après une observation signée et publiée de refus sur une cible unique. Le dernier état doit avoir une génération non nulle, aucun droit actif et aucune autorisation en attente. L’agent [prévoit une observation supplémentaire](wake.go) à la phase de 125 ms et conserve son contrôle régulier à 650 ms. Les deux contrôles séquentiels utilisent le même ancrage monotone et le même chemin de réconciliation. L’observation supplémentaire doit laisser 25 ms de garde avant le contrôle régulier. S’il reste moins de 250 ms, elle est omise.

Le journal signé, la cohérence du canal, l’identité et les droits sur le cgroup sont revérifiés avant toute autorisation. Aucune durée de validité ni aucun critère de refus ne change. Une publication tardive peut faire manquer cette occasion et ramener l’attente à celle de la lecture régulière. Un refus durable peut ajouter un cycle par seconde et davantage de lectures de l’API.

Les images du contrôleur et de l’observateur utilisent les nouveaux identifiants de campagne. La sonde et l’objet compilé eBPF ne changent pas. [L’assemblage](build_roles.py) contrôle les empreintes des trois sources précédentes avant projection dans un espace privé distinct. Les [images](pins.py) sont vérifiées par digest jusqu’à l’état exécuté des huit conteneurs. Les captures et les journaux antérieurs gardent leurs propres générations et identités.

## Critères et périmètre des résultats

* `reauthorization.csv` décompose le premier retour d’autorisation après retrait. Le départ est la première décision TRUSTED après le premier retrait. L’accusé correspond à la réception de la réponse du journal pour la génération appliquée. Une différence négative entre cet accusé et la lecture indique des opérations qui se chevauchent. Le délai jusqu’à la map conserve les bornes du relevé de l’agent et les bornes du contrôleur. Ni cette lecture ni la map ne démontrent seules une reprise de la communication.
* `windows.csv` conserve le verdict transport dès la décision. `continuity.csv` lie les quatre flux cible à leurs séquences dans `operations.csv`. Les demandes et résultats doivent être entièrement dans la fenêtre avec la garde historique de 5 ms sur les frontières. Une interruption de la cible dans cette fenêtre ou un échec du témoin suffit à faire échouer la continuité. La fenêtre de 120 s après activation est présentée séparément.
* Un écho TCP peut transporter un refus de l’application. Le service exige un acquittement dans les délais, l’acceptation et l’incrément du compteur. Toute opération périmée exécutée reste défavorable. Pour la comparaison directe des générations, les deux baux et les deux opérations doivent encore être valides, la génération obsolète doit être rejetée uniquement pour ce motif et seule l’opération courante doit incrémenter le compteur. Une épreuve manquante ou temporellement ambiguë ne peut démontrer la propriété.
* Les références présentent respectivement 2 036/2 048 et 1 990/2 000 succès de transport depuis la décision. Sur C20, la [séquence 91 des deux flux persistants](../recover19/audit/C20/operations.csv) renvoie un refus de génération malgré l’écho. Les compteurs de service sont donc 2 036/2 048 et 1 988/2 000.
* `comparison.csv` compare A à A puis B à B. Les deux machines ont été remplacées dans le même groupe de machines virtuelles. A et B désignent des positions dans chaque inventaire. Les deux inventaires, le groupe, la taille, les versions et la capacité sont vérifiés séparément. Le changement de machine et la charge concurrente sont des facteurs de confusion. La comparaison ne permet donc pas d’attribuer la totalité des écarts au seul correctif. Chaque durée provient d’une seule horloge monotone. Les horloges absolues de deux démarrages ne sont jamais soustraites. Les différences de délais au niveau des requêtes sont descriptives sur les mêmes positions de flux et les seuls succès communs. Les échecs restent dans les dénominateurs complets. Le CPU couvre uniquement les deux processus de sonde. Une exécution par condition et nœud ne permet pas de neutraliser la variabilité de la charge ni de déduire une garantie.

## Rejeu

Depuis `experiments/trg-3-2-aks/pilot/reauth21`, les commandes suivantes utilisent Python avec cryptography. Les tests de retrait nécessitent aussi Bash et jq. Ils n’appellent pas le cluster.

```bash
set -eu
for test in audit/test_*.py; do python3 -I -B "$test"; done
# Pour chaque dossier publié, fixer n à 21 ou 22.
python3 -I -B audit/review21.py "$n"
python3 -I -B audit/windows.py "$n"
python3 -I -B audit/compare.py "$n"
```

Le rejeu public recalcule les compteurs des CSV expurgés. Les signatures, le contenu des captures et les instants précis nécessitent les fichiers privés. Le répertoire privé de l’essai doit être adjacent à celui de sa référence. Les quatre empreintes suivantes viennent des relectures des deux copies distantes. La première commande produit un reçu privé. Après son contrôle, le conserver sous le nom `replayed-mixed.json` une seule fois dans le répertoire de l’essai, sans écrasement.

```bash
python3 -I -B audit/replay_idle.py "$directory" --copies "$archiveA" "$archiveB" --prefix "$prefixA" "$prefixB"
python3 -I -B audit/review21.py "$n" --run "$directory" --write
python3 -I -B audit/timing.py "$n" --run "$directory"
python3 -I -B audit/windows.py "$n" --run "$directory"
python3 -I -B audit/compare.py "$n" --write
```

Le [retrait](audit/CloseMixed.ps1) exige les deux relectures et conserve la preuve de retrait du permis. La [restauration](audit/restore.sh) refuse les divergences de namespace, de propriétaire, d’UID, de version de ressource ou de spécification. Elle ne modifie que les six modèles techniques. L’arrêt du cluster ou le retrait des droits ne prouve pas le détachement des liens eBPF.
