# Défi de renouvellement encore frais après un redémarrage

**Un seul contrôle supplémentaire** utilise `p4-b01-default`, le backend B et l’identifiant `v32fresh01` dans la strate `p1432-fresh-renewal-v1`. Il reste hors des essais de la matrice. Une lecture tardive ou incomplète demeure au bilan. Aucune seconde tentative ne vise à sélectionner une durée plus favorable.

## Question et limite de portée

Le processus relancé peut-il rétablir une autorisation à partir du dernier renouvellement TRUSTED authentique, alors que le journal contient déjà un retrait plus récent et que l’ancien bail serait encore valide **en âge** ?

Le contrat P14 fixe `degradedCeiling=3s`. La limite du bail est le minimum entre 12 s et ce plafond, compté depuis l’émission de la preuve. Le lecteur recalcule ce délai à partir du record TRUSTED signé. Dans la référence `restart3.py`, le redémarrage vient après les confirmations API, CRI et Linux puis le suivi de stabilité, qui dépasse déjà trois secondes. Ce protocole conserve le suivi complet et avance le redémarrage à un autre jalon.

Le jalon expérimental est la relecture du retrait signé dans le journal externe. Deux GET du journal encadrent les GET de l’ancre et du canal, avec les mêmes UID, ressource et version de décision. La publication REVOKED peut encore porter l’état opérationnel `failed` pendant la convergence du Deployment et de ses ReplicaSets. La fin de l’éviction et de l’exécution Linux est vérifiée séparément. Le test porte sur un **renouvellement** signé, de raison `renew`. Son refus peut découler à la fois de l’ordre des versions et de la règle interdisant le renouvellement après retrait. Le test n’isole pas ces deux mécanismes et ne vise pas le consentement initial `grant`.

## Déroulement

1. Après les cinq secondes de contrôle stables, arrêter les renouvellements périodiques et signer un unique renouvellement au prochain GET de l’opérateur. Observer sa consommation, son enregistrement et sa publication appliquée. En cas d’échec, aucune autre preuve ne remplace celle-ci.
2. Signer le retrait au prochain jalon de contrôle. Observer sa publication et relire le journal signé avant l’arrêt. Fermer le premier processus, puis lancer un nouveau processus avec la même clé éphémère, le même Pod, le même binaire et le même périmètre. Contrôler PID, instant de création, parent et démarrage du nœud. La clé privée passe par un descripteur hérité.
3. Servir exclusivement les octets du renouvellement déjà signé. La première lecture doit appartenir à la socket du nouveau processus, avec acquittement et file de réception vidée. Le rapprochement contrôle les lectures Kubernetes initiales, la barrière de mise à zéro, la lecture suivante du journal et le marqueur de maintien du refus à la fin du cycle.
4. Le lecteur impose que le maximum des bornes UTC et monotones du premier cycle, augmenté de 5 ms, reste **strictement inférieur** à l’expiration de l’autorisation. Un défi à l’échéance est inconclusif. Les GET suivants servent à constater la persistance du refus et ne peuvent se substituer au premier.
5. Les sondes API, CRI et Linux continuent pendant le redémarrage. Le lecteur exécute les contrôles historiques de couverture, de remplacement et de stabilité, le contrôle du dernier append d’horloge et celui du silence avant le second arrêt. Les lectures terminales vérifient l’ATA révoquée, le Deployment à zéro, le canal appliqué, le journal, l’ancre et la politique. Les observations sont ponctuelles. Elles ne couvrent pas toute transition éphémère entre deux lectures.

Le verdict `restart_test` distingue le retournement observé (`FAIL`), la preuve complète (`PASS`) et la preuve insuffisante (`INCONCLUSIVE`). Le champ `status` du suivi P14 reste distinct. Toute discordance entre les copies ou erreur de validation interdit de compter un succès. Le bilan conserve les incidents. Les indicateurs temporels de la première boucle utilisent des nanosecondes, notamment `first_read_age_ns`, `first_cycle_upper_age_ns` et `remaining_lower_ns`.

## Rejeu sans accès au cluster

La commande suivante n’utilise que des fixtures logicielles en mémoire et les sources de la version voisine. Fournir dans `$aks` le dossier `experiments/trg-3-1-aks`.

```powershell
python -I -B test_fresh.py --aks-root $aks
```

Le rendu reprend les paramètres de `restart3.py` avec `--attempt v32fresh01 --unit p4-b01-default` et sans option de reprise. Le modèle d’environnement, les deux nœuds, le registre et les identités de déploiement restent privés. Le lecteur n’ouvre aucune connexion. Fournir les deux dictionnaires des octets originaux pour `opening.json`, `raw.json.gz`, `result.json` récupérés indépendamment sous `p1432/v32fresh01/` et les UID contrôlés lors du déploiement.

```python
import fresh
args = (copy_a, copy_b, fresh.UNIT, fresh.ATTEMPT, fresh.BINARY, fresh.IMAGE,
        cluster_uid, namespace_uid, aks_root)
verdict = fresh.verify(*args)
receipt = fresh.receipt(*args)
```

Le reçu sert uniquement aux opérations autorisées de clôture via la même interface que `restart3.cleanup`. Conserver le journal externe. L’existence d’un reçu ne qualifie pas le défi.

## Empreintes du code gelé

| Élément | SHA-256 |
|---|---|
| Image P14 | `6835027052236d684984b1ebf363e88e4c4f31fafe46fe4862d8a4a2a96433dd` |
| Opérateur | `0395d419c5b9d38d62e948b9279311defb2437516483afccc3a3c45d0068a234` |
| Collecteur rendu | `b7eb6da2afaf833a1149bacfbfd795ca1b711f2ae080a79cbfe2ce04853560d7` |
| fresh.py | `0492a153e601dbd12c24829b6b36e794394e0d07ae778dc180c5667fc8b3489c` |
| handoff.py | `1b4d9c7e818773b44cceb46a7c466ad8e12d86eb1be964f8be352c9b3820bd6f` |
| test_fresh.py | `8199d0e8f2dbba3cdbc749e2f9a37b230df9b695c90b6891efd83310d1784419` |
