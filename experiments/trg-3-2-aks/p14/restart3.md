# Deuxième reprise instrumentale du redémarrage P14

Seule la tentative `v32restart03`, liée à `v32restart02`, peut employer cette version. Le témoin reste hors série. Les deux contrôles antérieurs conservent leurs données et leurs lecteurs. Le [premier](restart.md) a rencontré une lecture API interrompue. Le [deuxième](restart2.md) a terminé cinq cycles mais le rejeu de l’horloge a signalé une discordance. L’étendue du contrôleur était de 2 174 ns sur le préfixe de 689 points et de 2 235 ns sur les 690 points archivés. Les deux nœuds ont conservé leurs étendues de 4 317 et 4 436 ns. Aucun verdict favorable rétroactif n’est attribué.

Les SHA-256 de filiation de la deuxième tentative sont `778219c1cd3034d7fa0673f73c93b7b7c0a9840ba7646b5cbc87441b5d4f3aaf` pour l’archive et `c68fb8cbe90b0cbcb662fa928ccd1c394132d945737c7c7a170a22b32d5a7690` pour le résultat. L’orchestrateur doit vérifier les deux copies et l’admissibilité de la reprise avant de lancer ce nouveau contrôle.

## Fermeture de l’horloge

Un fil qui attend déjà son prochain instant d’échantillonnage peut encore ajouter un point après le signal de fermeture. Le collecteur conserve son identifiant de fil en mémoire, relève le nombre de points et l’empreinte du préfixe après ce signal, puis attend explicitement la terminaison du fil pendant deux secondes au maximum. Il conserve le dernier point éventuel et vérifie la fin normale du fil avant les lectures API terminales et l’évaluation. Aucun échantillon n’est supprimé. La trace conserve le préfixe exact au début du tableau `controller_clock`.

Le lecteur contrôle le préfixe et la série complète au moyen de leurs longueurs, empreintes et étendues recalculées. Il admet zéro ou un point de plus pendant la jointure. Il contrôle l’ordre des instants de fermeture et la fin effective de la mesure avant le relevé terminal. Toute divergence empêche la validation. Le contrôle 3.1 des séries complètes, le rejeu des décisions signées, les identités, les lectures et la fermeture après le dernier cycle restent obligatoires.

## Procédure

Conserver tous les modules des deux versions précédentes. Reprendre les prérequis, droits et vérifications de vacance de [restart.md](restart.md). Employer une destination neuve et le même modèle privé. Le collecteur rendu a pour SHA-256 `65c9b3cd4387de829d2bec731a03fed7de2358ab86f5c9765a8141858d962cae`. La strate est `p1432-restart-replay-v3`.

```sh
set -C
python3 -I -B restart3.py --aks-root "$AKS31" \
  --unit p4-b01-default --attempt v32restart03 --retry-of v32restart02 \
  --registry "$REGISTRY" --nodes "$NODE0" "$NODE1" \
  --image-sha 6835027052236d684984b1ebf363e88e4c4f31fafe46fe4862d8a4a2a96433dd \
  --operator-sha 0395d419c5b9d38d62e948b9279311defb2437516483afccc3a3c45d0068a234 \
  --cluster-uid "$KUBE_SYSTEM_UID" --namespace-uid "$HC_U_UID" \
  < "$TEMPLATE_PRIVE" > "$LISTE_NEUVE"
```

Lire indépendamment les trois objets des deux copies sous `p1432/v32restart03/`. Le texte de nettoyage conserve le journal et n’est pas exécuté automatiquement.

```python
import restart3

args = (copy_a, copy_b, "p4-b01-default", "v32restart03", restart3.BINARY,
        restart3.IMAGE, cluster_uid, namespace_uid, aks31)
summary = restart3.verify(*args)
receipt = restart3.receipt(*args)
teardown = restart3.cleanup(receipt, aks31)
```

Distinguer `replacement_test` et `restart_test`. Les champs `clock_joined`, `clock_prefix_count`, `clock_count`, `clock_tail_count`, `clock_prefix_span_ns` et `clock_complete_span_ns` décrivent le contrôle de fin de mesure. Une erreur de validation ne permet aucune conclusion favorable.

Les tests hors cluster utilisent des données de test en mémoire et un vrai fil de mesure local dont le dernier ajout est retardé volontairement. Ils ne constituent pas une mesure AKS.

```sh
python3 -I -B restart3_test.py --aks-root "$AKS31" -v
```
