# Adaptive88B et l’échéance du cache

Le contrat `adaptive88b-window-v1` est une comparaison complémentaire de P5. Aucun bras ne compte dans les 420. Cette note distingue la preuve du problème dans A88, les vérifications logicielles de la variante B et les conditions nécessaires à une nouvelle observation AKS.

## Cas réel qui motive la variante

Dans [le triplet nominal à 120 GET/min](../aks/n120.csv), A88 présente un intervalle Low hors seuil sur 36. La [projection des intervalles](../aks/n120-gaps.csv) le situe à l’ouverture de la fenêtre. La dernière lecture avant l’origine et la première après l’origine restent incluses. L'archive compressée du bras a pour SHA-256 `2028cc179ba4bd569a65b8b5f32ceb0dc5506ab60314e6789a471a38049e429b`.

Le rejeu privé du créneau Low-4 montre deux fins de lecture à −1,051586599 s et +8,541093215 s, soit un intervalle de **9,592679814 s** pour τ = 9 s. Le départ intermédiaire numéro 28 intervient 0,894188 ms après son échéance et dure 52,180058 ms. L'opérateur lit l’ArtifactTrustAssessment et le Deployment, conserve l'état sur cache puis écrit le statut sans relire la source. Le rapprochement de l'UID, de la resourceVersion lue et de LastCheckedAt situe l'attente résiduelle au contrôle d'éligibilité entre **23,800749 et 24,024532 ms**. L’encadrement utilise les en-têtes de réponse de la première lecture API et le départ de la lecture du Deployment. La projection UTC utilise l'enveloppe des offsets mesurés sur l'hôte du contrôleur.

Le code précédent applique un plancher d’une seconde à RequeueAfter. Ici, l'échéance renvoyée est bien à 1 s du départ intermédiaire. La réconciliation suivante reprend cette échéance et démarre 0,193723 ms plus tard. Le bilan en secondes est 8,750 + 0,000894188 + 1 + 0,000193723 − 0,158408097 = 9,592679814. Le dernier terme est la différence résiduelle entre temps du départ à la fin de lecture, horloges comprises. La seconde programmée est attestée. Le gain qu’aurait produit une autre file sur cette même exécution reste inconnu.

La série à 180 GET/min montre également un cas Low sur deux dépassements A88 avec passage intermédiaire sans GET réinscrit à une seconde dans la [table des intervalles](../aks/n180-gaps.csv). Cela laisse au moins un dépassement pour lequel ce mécanisme ne suffit pas à expliquer le résultat.

## Intervention isolée

Le [patch](window.patch) transporte l’instant de départ du travailleur vers Reconcile. La comparaison d'éligibilité et la preuve de confiance sont inchangées. Le [calcul de la prochaine échéance](window.go) est réservé à la voie A88, pour une source ControlledEvidence unique. Si la prochaine échéance est encore future et distante de moins d'une seconde, le délai depuis le départ devient le temps monotone déjà écoulé jusqu’au contrôle plus le délai résiduel. Cette addition compense l'ancre utilisée dans Queue.Finish. Le travailleur occupé ne peut être repris avant la fin de sa tâche. Les erreurs, les tentatives en attente, l’absence d’ancre valide et les échéances déjà atteintes conservent leurs protections. Un retour à l’échéance ne garantit pas la disponibilité du travailleur.

Les trois exécutables embarqués sont distingués par [leurs empreintes](layout.py).

| Bras | Binaire | Politique |
|---|---|---|
| U | `/trg-p5` | PeriodicUniform HG de référence |
| A88 | `/adaptive88` | Adaptive avec réserve Low et garde des demandes en retard |
| A88B | `/adaptive88b` | A88 et correction du réveil après passage sur cache |

Seuls A88 et A88B isolent l'effet du réveil. Les périodes High, Medium et Low restent celles de [la variante A88](../README.md). À 120, les deux stratégies Adaptive conservent τ = 9 s et U conserve τ = 6 s. À 180, les limites sont 6 s et 4 s respectivement. Les GET sur la source signée et les lectures du serveur Kubernetes sont comptés séparément. Le plan ne suppose aucune égalité de coût a priori.

## Plan distinct, sans réutilisation des données

| Bloc | Ordre | Rangs des objets | Stimulus | Décalage initial |
|---|---|---|---|---|
| n120 | U, A88, A88B | 59 et 60 | p5v3-120-29 | 762 ms |
| n180 | A88B, A88, U | 52 et 53 | p5v3-180-06 | 1 614 ms |

Chaque bras dispose de son propre statut initial, de sa clé et de ses douze objets. Les deux stratégies Adaptive ont les mêmes douze retraits que le témoin U, avec quatre artefacts par priorité et une fenêtre de 72 s. Le contrôle de 481 lectures à 250 ms, la limite de 5 ms sur le triplet et les deux copies restent exigés. Le plan prévoit deux triplets nominaux avec ordre inversé. Il ne contient aucun bras retardé artificiellement, aucune augmentation d'effectif ni modification du seuil d'après les résultats. Un bloc par budget fournit un contraste descriptif conditionnel à la trace, à l’ordre et à la charge de la plateforme.

## Vérification hors cluster

Depuis ce dossier, sous Linux amd64 avec Go 1.27.5 et Python 3.10 ou plus récent, les dépendances épinglées sont reprises depuis la copie du dépôt et les sources publiques du parent lorsqu'elles manquent.

```bash
set -euo pipefail
sha256sum --quiet -c SHA256SUMS
python3 -I -B test_aks.py -v
python3 -I -B test_cache.py -v
python3 -I -B build_window.py
```

[Reçu des tests locaux](LOCAL_TESTS.txt). Le test [boundary_test.go](boundary_test.go) est ajouté à la seule copie locale de test. Il utilise un client Kubernetes en mémoire, une preuve signée du banc logiciel et l'horloge réelle du processus. Il vérifie le passage sans GET, l'échéance de reprise et l'unique GET devenu éligible. Il ne produit aucun chiffre expérimental AKS. La construction [Dockerfile](Dockerfile) dérive du même opérateur A88 et exige les trois SHA-256.

## Rendu, relecture et preuves

Le script [render.ps1](render.ps1) expose `New-A88BManifest` et `Test-A88BReplicaPair`. Le rendu prend le dernier Pod terminé autorisé en mémoire, le registre, le digest de l'image, la révision, le nœud, le bloc et la tentative. La collecte est exclusive. Le volume et les namespaces sont ceux d'HC. Les identifiants privés restent hors du dépôt. Le préfixe privé est `a88/a88b-<bloc>-<NN>/`. [cleanup.py](cleanup.py) produit le retrait limité aux objets du triplet uniquement après relecture complète des deux copies et exige les préconditions UID et resourceVersion.

Les lecteurs [review.py](review.py), [tails.py](tails.py) et [cache.py](cache.py) utilisent les mêmes arguments et la même entrée standard privée. Celle-ci contient une liste JSON de deux dictionnaires, un par copie téléchargée indépendamment, clés relatives au préfixe et valeurs en Base64 des octets originaux. Les lectures ne nécessitent aucune connexion Azure. La sortie complète de review.py inclut des identifiants d'essai et doit être examinée avant partage.

```bash
python3 -I -B review.py "$bloc" "$tentative" "$digest" "$revision" < "$copies" > "$verifie"
python3 -I -B table.py "$verifie" > "$table"
python3 -I -B tails.py "$bloc" "$tentative" "$digest" "$revision" < "$copies" | python3 -I -B ../aks/projection.py "$table"
python3 -I -B cache.py "$bloc" "$tentative" "$digest" "$revision" < "$copies"
```

`cache.py` accepte aussi `--previous` en dernier argument pour les copies de la famille précédente A88, avec leurs propres digest et révision. Le contrôle complet des signatures, plans et dénominateurs précède les rapprochements. La liste `no_get` couvre les passages réussis sans appel source, y compris les intervalles non tardifs. Les compteurs suffixés `72` portent sur les départs du journal du répartiteur dans la fenêtre nominale. Les intervalles entre lectures adjacentes de cette vue sont descriptifs. Seuls les intervalles corroborés par le statut du lecteur principal définissent les dépassements.

`cache_path_confirmed` exige une association au même objet et à la même réconciliation avec lectures de l'évaluation et du Deployment suivies d'une écriture de statut réussie. En présence du LastCheckedAt échantillonné à la bonne version, `remaining_ns` borne le temps restant, sinon il reste nul au sens JSON. `window_change_witness72` exige en plus un bras A88B et une reprogrammation strictement positive sous une seconde. Cette condition fournit un témoin suffisant de l'activation du chemin modifié. Sa valeur zéro ne prouve ni son absence pour toute l'exécution ni la correction du problème sur AKS. Une variation du maximum Low à elle seule ne démontre aucun mécanisme causal.
