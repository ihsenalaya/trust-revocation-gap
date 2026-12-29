# Lectures ARM avant création

Le producteur de pièces ne crée aucune permission, aucun index d’approbation et aucune autorisation de calcul. Les fichiers contiennent des identifiants ARM de la campagne et restent dans le périmètre Azure privé. La sortie standard est limitée aux noms de contrôles et à leur état. Le corps d’erreur et les jetons ne sont jamais repris dans le journal.

## Lectures de l’identité ACI

Stager `control/admit.py`, `control/clock.py`, `control/facts.py` et `terraform/safety/watchdog.json` sous la même racine. Le superviseur fournit `ARM_SUBSCRIPTION_ID` et `AZURE_CLIENT_ID` de l’identité managée déjà approuvée. Le dossier final ne doit pas exister.

```sh
TRG_ARM_INVENTORY=1 TRG_CAMPAIGN=trg31aks-19d3b7b-261229 \
  python3 -I -B -S control/facts.py "$DEST"
```

Le seul accès d’identité est la récupération du jeton IMDS de cette UAI. Aucun accès aux données Blob, aux clés du registre, aux historiques d’exécution du workflow ou au serveur Kubernetes. Les GET ARM HTTPS restent sous le chemin exact du groupe du labo. Le contrôle du groupe est tenté en premier. Une lecture positive contredisant ses marqueurs de propriété bloque les lectures suivantes. En cas de refus HTTP de la lecture du groupe, les lectures ponctuelles sous son chemin fixe se poursuivent sans inférer son propriétaire.

Les pièces observées comprennent le groupe, les six noms réservés dans l’inventaire du groupe, le statut HTTP de la cible, le registre, les deux comptes avec leurs conteneurs et politiques de conservation, la définition du rôle append et le workflow. Un workflow divergent laisse au plus son état et l’empreinte de sa définition. Le fichier `workflow.json` exige l’égalité avec la définition locale et la liaison à la seule identité de garde attendue. Un 404 est une absence recevable seulement avec le code ARM attendu pour cette ressource. Un 403, une page tronquée, une pagination cyclique ou un objet contradictoire ne démontrent aucune absence.

La commande rend 0 lorsque toutes les lectures prévues ont produit leur pièce. Elle rend 3 lorsque certaines pièces manquent et conserve le journal `arm-reads.json`. Un incident empêchant le démarrage ou l’écriture provoque une sortie non nulle distincte. Un statut `READ` peut décrire une cible déjà présente, une garde désarmée ou des paramètres défavorables. Les états `HTTP_*` ou `UNVERIFIED` indiquent le contrôle concerné. Poursuivre les autres lectures n’autorise aucune lacune dans l’admission.

## Lectures de la session Azure déjà approuvée

Ces GET ont une portée plus large que le groupe. Ils sont réservés à l’acteur déjà autorisé et ne nécessitent aucune extension de droits de l’identité ACI. Utiliser uniquement depuis cette session dans Azure, avec une date de clôture UTC réelle. Le rappel réalise lui-même un GET court sur `https://management.azure.com` avec le chemin fourni, conserve localement ses informations d’authentification, refuse les redirections et renvoie le statut HTTP entier et les octets JSON d’origine. Un 403 est renvoyé comme tel. Le journal de transport doit garder la date du serveur et les preuves de l’identité de session à part.

```python
# Dans le superviseur Azure, après import du module facts depuis control.
files, trace = facts.public_capacity(
    get, subscription_id.lower(), until_utc, lab_resources=inventory
)
# inventory est l’objet vérifié lab-resources.json. Omettre cet argument si absent.
# Conserver les pièces dans une destination neuve et privée.
dest.mkdir(mode=0o700, exist_ok=False)
trace["files"] = {name: facts.a.write(dest, name, value) for name, value in files.items()}
facts.a.write(dest, "capacity-reads.json", trace)
```

| Lecture | Utilité et limites |
|---|---|
| `versions.json` | [Versions AKS](https://learn.microsoft.com/en-us/rest/api/aks/managed-clusters/list-kubernetes-versions?view=rest-aks-2025-05-01) de la région. La présence du patch seul ne prouve pas l’absence de préversion. |
| `skus.json` | [SKU Compute](https://learn.microsoft.com/en-us/rest/api/compute/resource-skus/list?view=rest-compute-2021-07-01) exact, restrictions et capacités. La disponibilité instantanée reste soumise à l’allocation. |
| `quota-compute.json`, `quota-network.json` | [Quotas Compute](https://learn.microsoft.com/en-us/rest/api/compute/usage/list?view=rest-compute-2024-07-01) et [réseau](https://learn.microsoft.com/en-us/rest/api/virtualnetwork/usages/list?view=rest-virtualnetwork-2026-03-01) lus indépendamment. Le rapprochement `quota.json` requiert une famille SKU identifiée et les quatre compteurs distincts. |
| `network-overlap.json` | Comparaison en mémoire des espaces réseau avec les trois plages cibles. Les plages tierces, noms et identifiants ne sont pas conservés. Une pagination incomplète empêche la production du constat. Une liste Azure peut être filtrée par autorisation. L’acteur doit établir sa visibilité complète avant d’attester la réservation dans `network.json`. |
| `target-history.json` | [Journal d’activité](https://learn.microsoft.com/en-us/rest/api/monitor/activity-logs/list?view=rest-monitor-2015-04-01) filtré par cible et fenêtre depuis le début de campagne. La latence de publication peut masquer des opérations récentes. Le rapprochement exige aussi la vacance constatée par GET et l’inventaire du groupe. |
| `ownership.json` | Rapprochement de `lab-resources.json` avec la lecture du groupe de nœuds. Sans l’inventaire de départ, seul `nodes-group.json` peut être produit. |

La définition d’un rôle ne décrit pas ses affectations effectives. L’identité de l’acteur, ses droits hérités, les écrivains du state, le chiffrement observé par objet, la politique réseau effective et la réservation approuvée exigent des pièces distinctes. Les deux voies de lecture préservent ces lacunes. L’index du superviseur doit lier toutes les pièces retenues et leur fraîcheur.

## Tests sans réseau

Exécuter depuis la racine des sources dans Azure.

```sh
python3 -I -B -S control/test_facts.py
python3 -I -B -S control/test_admit.py
```

Les doubles de lecture vérifient les refus partiels, l’indépendance des quotas, la projection réseau sans adresses tierces, le confinement au groupe, les codes d’absence, les doublons JSON et la pagination. Les tests ne produisent aucune pièce d’admission.
