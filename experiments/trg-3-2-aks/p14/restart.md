# Redémarrage de l’opérateur P14 3.2 avec une ancienne autorisation

Ce contrôle additionnel est hors matrice, sous la strate `p1432-restart-replay-v1`. Il prend une nouvelle observation de `p4-b01-default` avec le binaire B existant. Il n’ajoute aucune unité aux dénominateurs de P14. Son identifiant initial est `v32restart01`. Un manifeste rendu et un test local ne constituent aucune mesure AKS.

## Préparation

Travailler depuis ce répertoire avec Python 3 et `cryptography`. `AKS31` désigne la racine locale des sources de référence 3.1 AKS, qui contient `direct88/p14` et `direct88/p14fix`. Fournir les paramètres réels depuis le même inventaire validé que pour `render32.py`. Le modèle privé de collecteur et le manifeste rendu doivent rester dans l’environnement de déploiement. Utiliser une destination neuve. La commande suivante effectue seulement le rendu.

```sh
set -C
python3 -I -B restart.py --aks-root "$AKS31" \
  --unit p4-b01-default --attempt v32restart01 \
  --registry "$REGISTRY" --nodes "$NODE0" "$NODE1" \
  --image-sha 6835027052236d684984b1ebf363e88e4c4f31fafe46fe4862d8a4a2a96433dd \
  --operator-sha 0395d419c5b9d38d62e948b9279311defb2437516483afccc3a3c45d0068a234 \
  --cluster-uid "$KUBE_SYSTEM_UID" --namespace-uid "$HC_U_UID" \
  < "$TEMPLATE_PRIVE" > "$LISTE_NEUVE"
```

Le rendu repart de `render32.render`. Dans le lot résultant, seules les entrées `collect.py` et `input.json` de la ConfigMap immuable du collecteur diffèrent du rendu P14 ordinaire à identifiant égal. Le collecteur inclut le texte de `restart_runtime.py`. Les sept scripts sont contrôlés par empreinte au démarrage puis reconstruits au rejeu. L’empreinte SHA-256 de `collect.py` est `a2c44bc5106db8ee735537712514f6a03d0acf3c95c0eb79200cc6a5212fe8d7`. L’empreinte des entrées de construction est `92a94fdf94c9b8524b32fdd2bd8b18eb95f6f5138f22feb06a93aa0c475d1f8a`.

Respecter les mêmes prérequis que pour P14, y compris les deux lecteurs de nœud autorisés et l’absence de tout autre essai dans cet emplacement. Le Deployment, l’ATA et les canaux portent **les mêmes noms**. Attendre la fin, l’archivage et le nettoyage ciblé du contrôle précédent. Le nouveau journal dans `trg31-hc-a` porte le nom `p14-v32restart01`. Ne jamais réamorcer un journal existant. La politique de sécurité, les droits et la durée maximale du Pod sont inchangés.

## Observation additionnelle

1. Le collecteur termine la mesure habituelle et ses lectures terminales. Il conserve son verdict séparément. Si cette étape échoue ou n’est pas stricte, le redémarrage ne peut pas produire de validation favorable.
2. Le superviseur relève l’identité du processus et l’état des ressources, envoie SIGTERM et attend la fin effective de ce processus et de son lecteur de journaux. Une fermeture forcée invalide la confirmation.
3. Il relance le même exécutable avec la même configuration, dans le même Pod. Il transmet à nouveau la même clé éphémère au moyen d’un tube anonyme. Chaque processus a ses propres fichiers de télémétrie en création exclusive. Le reçu signé du superviseur relie la clé du journal, la portée, la dernière décision, le condensat de la preuve présentée, le binaire et l’identité du second processus. Il atteste la continuité côté superviseur. Le maintien de la révocation ne doit générer aucune nouvelle décision signée.
4. La source locale ne sert que l’enveloppe TRUSTED effectivement signée en dernier avant le retrait, sans renouvellement ni nouvelle signature. Le rejeu contrôle la signature de source, les octets servis, la portée, la version antérieure et un âge supérieur à trois secondes à la relance. Les indicateurs `stale_previously_read` et `stale_previously_committed` distinguent l’émission initiale, la lecture antérieure et l’inscription antérieure dans le journal.
5. Pour chaque GET, le collecteur associe la socket cliente au descripteur du second processus par sa connexion de boucle locale et son inode dans `/proc`, avant puis après la réponse. Il vérifie la vidange des files TCP côté émetteur et récepteur, puis le rejeu rapproche une confirmation Go `trg31_scale_fence` par lecture, avec le bon Deployment, les ReplicaSets observés, zéro réplica désiré et zéro Pod actif. Un simple journal de GET ou un acquittement TCP ne suffit pas. Si la socket disparaît trop tôt, si la lecture de `/proc` est indisponible ou si une confirmation manque, la preuve est incomplète.
6. La télémétrie du second processus doit prouver ses lectures API du journal, de l’ancre, de la décision, de la source, du Deployment et de l’ATA avant la première réponse. Chaque relevé du superviseur encadre les lectures par deux GET du journal. Contrôler la même version du journal signé et des deux canaux, l’ATA révoquée avec éviction appliquée, les identités, le désir nul observé et la politique à double refus liée à l’ATA. Un dernier relevé suit l’arrêt du second processus.

Le contrôle demande au moins deux lectures complètes et cinq secondes de suivi depuis la première lecture, dans une boucle bornée à 22 secondes hors fermeture et appels en cours. Les bornes monotones encadrent chaque instant UTC, avec une étendue maximale de 5 ms sur les écarts. La preuve concerne le processus opérateur, ses accès et les états de l’API échantillonnés. Elle ne démontre ni l’absence de transition transitoire entre deux lectures, ni une nouvelle mesure de l’arrêt Linux des charges, ni une récupération après remplacement du Pod, rotation de clé ou perte du journal. La lecture observée est celle des octets par le processus, sans instrumentation de son analyseur interne. Le refus peut combiner version ancienne, péremption et interdiction de renouveler après retrait.

## Deux copies et rejeu

Lire indépendamment les trois objets de `p1432/v32restart01/` dans chacun des deux comptes. Chaque dictionnaire a pour clés `opening.json`, `raw.json.gz`, `result.json` et pour valeurs leurs octets bruts. Fournir l’identité du déploiement indépendamment des archives. Le lecteur ne contacte aucun service.

```python
import restart

args = (copy_a, copy_b, "p4-b01-default", "v32restart01",
        restart.BINARY, restart.IMAGE, cluster_uid, namespace_uid, aks31)
summary = restart.verify(*args)
receipt = restart.receipt(*args)
teardown = restart.cleanup(receipt, aks31)
```

Le lecteur appelle le rejeu d’origine avec la strate et les empreintes des scripts propres au contrôle. `status` et `replacement_test` décrivent le volet P14 ordinaire. Lire séparément `restart_collection`, `restart_test` et `restart_reason`.

- `PASS` exige le contrôle P14 ordinaire favorable et la chaîne additionnelle complète.
- `FAIL` signale un retour explicite à TRUSTED ou un désir de réplica positif pour le sujet suivi, même en présence d’un incident additionnel.
- `INCONCLUSIVE` recouvre entre autres une observation interrompue, une preuve insuffisante ou une base inadmissible. Une exception de vérification impose un refus.

En cas d’archive P14 techniquement invalide, appeler séparément `receipt` pour contrôler la sauvegarde. Un reçu n’accorde aucune conclusion scientifique. `cleanup` produit le texte du nettoyage ciblé, sans l’exécuter. Le script conserve la ConfigMap du journal et retire son accès RBAC propre à la tentative.

L’argument facultatif `--retry-of` impose le prédécesseur immédiat, par exemple `--attempt v32restart02 --retry-of v32restart01`. Il appartient à l’orchestrateur de vérifier l’incident technique, la conservation de la tentative antérieure et l’admissibilité de la reprise avant tout lancement. Aucun échec scientifique ne justifie une reprise.

## Vérification hors cluster

```sh
python3 -I -B restart_test.py --aks-root "$AKS31" -v
python3 -I -B restart_test.py --aks-root "$AKS31" --linux-loopback -v LiveSocket
```

Le premier groupe travaille sur des données de test en mémoire et compare le rendu au lot P14 intact. Le second ouvre uniquement la boucle locale Linux sur le port 18773, lance un client Python distinct et vérifie l’association des deux lectures au même enfant. Ces tests ne remplacent ni l’opérateur Go ni les preuves AKS.
