# Contrôle bénin de l’isolation Blue-Green

Ce contrôle reprend les cinq Pods de test et les huit NetworkPolicies du répertoire [direct88/bg](https://github.com/ihsenalaya/trust-revocation-gap/tree/07da02f0c5da616bfb29057d365ca64c247cfd27/experiments/trg-3-1-aks/direct88/bg). Il ajoute une CiliumNetworkPolicy dans chacun des deux espaces. Elle vise exclusivement les Pods de la tentative portant le marqueur de sonde. Elle refuse les sorties IMDS sur 169.254.169.254/32 et les flux vers et depuis les entités host, remote-node et world. Aucune règle Cilium globale, modification de Cilium, inscription d’extension Azure ou modification des droits.

Le témoin existant n'envoie aucun en-tête, demande de jeton ou octet applicatif à IMDS. Il observe seulement le résultat d'une ouverture TCP vers le port 80. Les deux couleurs et le témoin utilisent le même binaire bénin. Le délai fixe de 15 s du parent précède les trois cycles de mesure. Chaque connexion interdite réussie constitue un échec. La synthèse ne publie ni les IP ni les identifiants. Conserver les relectures complètes en privé.

## Exécution ciblée

Bash. Renseigner BG31 avec le chemin absolu de direct88/bg de la copie épinglée, CTX avec le contexte du laboratoire vérifié, RUN avec une identité de tentative inédite, REG avec le FQDN du registre, N0 et N1 avec les noms des deux nœuds vérifiés et PRIV avec un dossier privé vide hors Git. Les deux namespaces doivent être neufs, dédiés, sans charge ni attribution de droits. La création des namespaces exige un opérateur déjà habilité. Le test `rights` vérifie les verbes de lecture et de création des objets dans ces espaces ainsi que le retrait des Pods témoins. Il n'accorde aucun droit.

```bash
set -euo pipefail
umask 077
export BG31
test -n "$CTX"
test -d "$PRIV"
set -C
cfg=(--run "$RUN" --nodes "$N0" "$N1" --registry "$REG")
g() { python3 -I -B guard.py "$1" "${cfg[@]}"; }
r() { python3 -I -B readback.py "$1" --context "$CTX" "${cfg[@]}"; }
k() { kubectl --context="$CTX" --request-timeout=15s "$@"; }
python3 -I -B test_guard.py -v
# Uniquement si les deux espaces doivent être créés. Ne jamais écraser un homonyme.
g namespaces > "$PRIV/ns.json"
k create -f "$PRIV/ns.json"
r rights
g fence > "$PRIV/fence.json"
k create -f "$PRIV/fence.json"
r before > "$PRIV/before.json"
g check < "$PRIV/before.json"
g probe > "$PRIV/servers.json"
k create -f "$PRIV/servers.json"
k -n trg31-bg wait --for=condition=Ready pod/bg-sink --timeout=90s
k -n trg31-bg-system wait --for=condition=Ready pod/bg-cross --timeout=90s
r servers > "$PRIV/bind.json"
g clients < "$PRIV/bind.json" > "$PRIV/clients.json"
k create -f "$PRIV/clients.json"
# Même en cas de client échoué, relire et conserver la tentative.
k -n trg31-bg wait --for=jsonpath='{.status.phase}'=Succeeded pod/bg-blue pod/bg-green pod/bg-witness --timeout=75s || echo 'Relire les journaux des clients'
r after < "$PRIV/before.json" > "$PRIV/after.json"
g verify < "$PRIV/after.json" > "$PRIV/verdict.json"
```

Le rejeu hors ligne emploie la dernière commande avec les mêmes paramètres et une sortie vierge. Le code 2 de `verify` signale un échec ou une preuve incomplète. Une lecture impossible ne vaut jamais succès. Vérifier la sauvegarde privée puis réutiliser le retrait par UID `cleanup.py` du parent uniquement pour les cinq Pods, sur le contexte dédié explicitement vérifié. Les règles ne doivent pas être retirées pendant que les Pods sont actifs.

## Portée de la preuve

Les dénominateurs attendus sont 15 échanges autorisés et 18 ouvertures interdites, dont six vers IMDS. Une expiration TCP seule n'identifie aucun responsable du filtrage. La correspondance des politiques aux deux bornes n'établit pas à elle seule une continuité entre ces bornes. Le contrôle laisse toujours `historical_approved=false`. La sélection des sondes n'inclut ni les contrôleurs historiques, ni les composants système. Ne jamais extrapoler leur protection. Vérifier séparément l'inventaire signé et le caractère jetable des deux nœuds, les flux réels de l'hôte et de sortie, les identités, les traductions de Service, les exceptions exactes du webhook et de l’API privée, les politiques et leurs réalisations sur la configuration définitive, avec des charges bénignes avant toute admission historique.

[Azure CNI Cilium, prise en charge L3/L4 et limites ipBlock](https://learn.microsoft.com/en-us/azure/aks/azure-cni-powered-by-cilium) · [Priorité des refus Cilium](https://docs.cilium.io/en/stable/security/policy/deny/) · [Exception du nœud local dans Kubernetes](https://kubernetes.io/docs/concepts/services-networking/network-policies/) · [Traitement de l'hôte par Cilium](https://docs.cilium.io/en/stable/security/policy/layer3/#access-to-from-local-host).

## Relecture privée par fichiers

Quand le poste de commande distant ne possède pas Python, joindre uniquement `snapshot.sh` et le `pins.json` produit localement avec `python3 -I -B transfer.py pins > "$PRIV/pins.json"`. Le fichier contient les commandes de sondes bénignes et la référence d'image attendue. Depuis le répertoire où les deux fichiers sont montés, utiliser `bash snapshot.sh before "$CTX" "$RUN" "$REG"` avec le contexte privé vérifié. Remplacer `before` par `servers`, `after`, `paths` ou `paths-after` pour chaque lecture correspondante. Conserver la sortie base64 seule dans un fichier privé neuf pour chaque étape, y compris les relectures répétées de [la seconde phase](PATHS.md). N'accepter que les réponses complètes de code zéro.

Le seul contrôle hors des deux namespaces porte sur l'absence de CCNP. Une politique supplémentaire exige examen. Les identités et les commandes des Pods sont contrôlées avant les logs. Seules les pièces privées nécessaires à la relecture sont transférées. Ne pas publier ces fichiers ni leur forme encodée. Exemple de décodage local, avec les paramètres Bash précédents.

```bash
t() { python3 -I -B transfer.py "$@" "${cfg[@]}"; }
t before < "$PRIV/before.b64" > "$PRIV/before.json"
t servers < "$PRIV/servers.b64" > "$PRIV/bind.json"
t after --before "$PRIV/before.json" < "$PRIV/after.b64" > "$PRIV/after.json"
g verify < "$PRIV/after.json"
t paths --peers "$PRIV/peers.json" < "$PRIV/path-before.b64" > "$PRIV/path-before.json"
t paths-after --before "$PRIV/path-before.json" < "$PRIV/path-after.b64" > "$PRIV/path-after.json"
q verify < "$PRIV/path-after.json"
```

`python3 -I -B test_snapshot.py` teste cette lecture avec des objets synthétiques, Bash, jq, tar et base64. Les commandes de gestion sont remplacées uniquement pendant le test local.
