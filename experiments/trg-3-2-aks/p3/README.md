# P3 sur AKS · Complément 3.2 sur les évictions

Le périmètre est gelé avant acquisition. Les quatre vagues viennent du [constat P3v2](../../trg-3-1-aks/direct88/p3v2/ETATS.md). La cohorte a été choisie parce qu’elle présentait une divergence. Elle permet de tester une correction sur les mêmes conditions de charge. Elle ne permet pas d'estimer la fréquence générale du défaut. Les vagues initiales restent inchangées. Ce complément ajoute **zéro unité** au compteur principal.

| Rang | Unité initiale | Cibles | Réconciliations concurrentes | Canaux appliqués en v2 | En échec avec 409 | En échec avec 201 |
|---:|---|---:|---:|---:|---:|---:|
| 13 | p3-01-80-4 | 80 | 4 | 78 | 2 | 0 |
| 15 | p3-01-80-1 | 80 | 1 | 75 | 2 | 3 |
| 17 | p3-02-80-1 | 80 | 1 | 72 | 4 | 4 |
| 20 | p3-02-80-2 | 80 | 2 | 72 | 6 | 2 |

## Comportement testé

Le code réutilise le backend B, le renouvellement P3Fix et la relecture P3Conflict. Il ajoute au chemin d’éviction une vérification bornée, sans modifier la décision TRG, les 80 digests, l’ordre, la charge ou les critères de convergence. Une vague par exécution, dans l’ordre du tableau. Les Pods de test ont des identités neuves. Le préfixe de stockage est `d32p3/rNN/`. Le montage vérifie dans les deux copies le reçu antérieur P3v2, l’empreinte et le nombre de canaux appliqués pour le rang. Les identifiants sont dans [mount32.py](mount32.py).

- **409**. Le contrôleur relit le Pod, l’évaluation, le Deployment, l’ancre, le canal, les ReplicaSets et la cohorte des Pods. Il vérifie la génération, les UID, les propriétaires et le passage à zéro. Un second POST conditionnel est permis sur le même UID avec une nouvelle version vérifiée. Après trois passes au maximum, le défaut reste visible si l’absence n’est pas établie.
- **201 initial**. [accepted.go](accepted.go) vérifie la disparition par GET du nom exact. Une réponse 200 doit toujours porter l’identité attendue. Les cinq lectures au plus sont précédées d’attentes de 0, 25, 50, 100 et 200 ms. Ces attentes font partie de la latence. Le seul constat d’absence recevable dans ce chemin est une erreur Kubernetes NotFound typée pour ce Pod. Aucun second POST sur cette branche. Le contrôleur relit ensuite la cohorte et publie l’état opérationnel via son chemin normal. En cas de renouvellement d’UID, de lecture impossible ou de persistance du Pod, il conserve une erreur et reprend sa réconciliation ordinaire. Une acceptation après un conflit reste dans le chemin 409.
- **Comparaison**. Le critère `convergence_complete` exige 80 baux valides à la barrière, 80 confirmations finales à 60 s au plus et 80 canaux REVOKED/applied au dernier relevé. La confirmation finale associe preuve signée, état REVOKED, réplicas à zéro et absence API durable. Le maintien de trois secondes porte sur les trois flux, selon le rejeu P3Fix. La limite d’écart entre lectures Pods est de 750 ms. Les horizons secondaires restent 5, 10 et 30 s. La garde horloge conserve 481 lectures à 250 ms et le seuil de 5 ms.
- **Attribution**. `operations_fully_confirmed` demande en plus la confirmation des 201 initiaux, la résolution de tous les groupes 409 dans leur traitement et l’absence de remplacement observé lors de la relecture. Le dénominateur de `initial_201` et de `initial_409` est le groupe requête–UID. Les nouvelles tentatives dans un groupe sont dénombrées à part. Un code absent ne démontre pas qu’un chemin a été exercé. La disparition API ne démontre ni l’arrêt Linux ni la fin de toute capacité applicative.

L’état `ok` de la série antérieure porte sur la convergence API et la stabilité. Un échec opérationnel reste publié même si ce premier critère est rempli. Un essai complet et défavorable n’est jamais répété. Une reprise technique avant stimulus conserve l’incident et son empreinte dans une tentative distincte. Les 23 divergences d’origine ne suffisent pas à établir une cause unique. Le surcoût des GET et les changements de calendrier du cluster restent des facteurs de confusion.

## Assemblage et exécution

Le contexte ACR est une projection des sources contrôlées. `$aks` pointe sur le répertoire `experiments/trg-3-1-aks` de référence, `$newContext` sur un répertoire neuf et privé. Les commandes ci-dessous partent de ce répertoire P3.

```powershell
python -I -B context.py --aks-root $aks --dest $newContext
az acr build --registry $ACR --platform linux/amd64 --file Dockerfile --build-arg "REGISTRY=$REGISTRY" --image trg/d32-p3:v1 $newContext
```

| Pièce gelée | SHA-256 |
|---|---|
| Contexte | `872c75c72d9846dd26a0e04c012e5755cfe69d38cf2d6731a86911ce8fd68c14` |
| Binaire /trg-p3 du build dd2r | `312c5427903c5733e4c2fb5e5dca2b21068f1da258717305ac69489c45bbba80` |
| Image du build dd2r | `f6873d1276ec262acbd28a03d9b32525792f329f9fb2c567e9066f1a13e3c792` |

Le rendu PowerShell construit en mémoire les quatre objets de la vague en reprenant les paramètres privés de P3Fix. Le changement de droits se limite au GET des Pods en plus du LIST déjà accordé. Vérifier le digest réellement exécuté sur le Pod collecteur. L’empreinte du binaire est également vérifiée par le rejeu. Ne pas inscrire les paramètres privés dans le dépôt.

```powershell
. ./render32.ps1
$digest = 'sha256:f6873d1276ec262acbd28a03d9b32525792f329f9fb2c567e9066f1a13e3c792'
$manifest = New-TRG32P3 -AksRoot $aks -Rank 13 -Registry $Registry -PilotDigest $digest -Revision $Revision -Parameters $Parameters -TenantId $TenantId -Nodes $Nodes -Until $Until
```

Déployer une seule vague sur la cible autorisée et vérifier les deux copies et les reçus de retrait avant la suivante. Ne pas lancer deux vagues simultanément. Conserver l’empreinte de la tentative et le lien à sa vague source.

## Rejeu privé

Depuis ce dossier, sous Linux avec Go, Python et les dépendances du lecteur P3Fix, les contrôles logiciels utilisent uniquement les sources existantes. La variable `operator` désigne la source du contrôleur correspondant à la référence.

```bash
python3 -I -B test_build.py --aks-root "$aks" "$operator"
python3 -I -B test32.py --aks-root "$aks"
```

Les 18 tests Python comprennent les huit tests de trajectoire de P3Conflict. Ils ne constituent pas des vagues. Le lecteur [audit32.py](audit32.py) utilise deux lecteurs antérieurs vérifiés par SHA-256 et joint journaux de transport et réconciliations par fenêtre monotone, identité et URI. Les deux variables `left` et `right` sont des dictionnaires indépendants nom de fichier vers octets issus des deux comptes, sans le préfixe du rang.

```python
import audit32
m = audit32.reader(aks_root)
r = m.verify(left, right, "p3-01-80-4", 1)
assert r["scientific_replay"] and r["cleanup_reported"]
```

Une autre interface accepte `m.audit(read, rank, attempt)`, où `read(replica, relative)` renvoie les octets du chemin complet de l’objet pour la copie 0 ou 1. `m.validate_backup` vérifie les archives, y compris les tentatives invalides, sans les qualifier.
