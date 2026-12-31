# Contrôles de réautorisation sur AKS

Depuis ce dossier, Python 3.12 et les lecteurs voisins de la branche suffisent au contrôle public.

```sh
sha256sum --quiet -c SHA256SUMS
python3 -IB replay.py
python3 -IB test_readers.py
```

Le lecteur rapproche chaque séquence, temps d'envoi et écho avec la lecture distante de la même opération. Les ports sont pseudonymisés par bijection dans une tentative. Les CSV sont recalculés en mémoire et comparés octet par octet. Les identités privées, les preuves signées d'origine et le contexte Kubernetes ne sont pas publiés. Le contrôle public porte sur les projections temporelles, leurs jointures et leurs dénominateurs. Les signatures brutes et l'identité des charges ne sont vérifiables qu'en privé.

## Mesure

Base Git `6510f9796e2ce71f9ff7467166c1ad722b4d43ea`. Le pilote reprend [revoke36](../revoke36/README.md) et son instrumentation du contrôleur. Un seul retrait et une seule réautorisation par essai. Les deux commandes sont programmées à 3,125 et 5,225 s. Toutes les métriques utilisent la décision réellement horodatée. La fenêtre passe de 7 à 10 s pour inclure la reprise avec une queue de lecture de 600 ms. Noyau AKS Linux 6.8.0-1077-azure, même identité de nœud et de démarrage entre les variantes d'un nœud.

- `ct` va du client vers la cible, `tw` de la cible vers le témoin. `cw` et `wc` sont les flux de contrôle. Les suffixes `new` et `keep` correspondent aux connexions neuves et persistantes. Chacun porte 40 opérations toutes les 250 ms. Les trois canaux auxiliaires `fast` portent chacun 500 opérations toutes les 20 ms sans attente de la réponse précédente. Ne pas additionner ces canaux aux principaux.
- Délai de réponse inchangé de 180 ms. La marge de 5 ms écarte les opérations à cheval sur une borne dans les colonnes sans suffixe. Les colonnes `strict` conservent les opérations proches des bornes sans marge. Le premier retour est calculé sur une nouvelle requête, jamais sur une ancienne réponse. Les séquences stables sont des suites de cinq succès. Les colonnes vides indiquent une métrique non observable.
- Les traces de décision sont encadrées par deux mesures monotones. L'écart entre horloges UTC et monotone est contrôlé sur les reçus de la même machine. Le watch peut arriver pendant que le PUT du journal est encore en cours côté émetteur. Une valeur négative de `ack_to_cycle_ns` décrit ce chevauchement.
- [Tentatives](attempts.csv) donne l'ordre et les empreintes des archives privées. Le témoin de B382a a refusé au démarrage une adresse exclue par les règles de la sonde. Aucun agent actif ni mesure. Seule cette tentative a été remplacée par B382b. La vérification de l'adresse est restée en place. Les six mesures comportent toutes un échec scientifique de continuité.

## Reconstruction privée

Conserver le contexte C21 vérifié et la construction [revoke36](../revoke36/build.sh). Les sorties doivent être neuves et sous une racine isolée nommée `regrant38`. Utiliser Go 1.27.5, Clang 15 pour l'objet parent et les modules verrouillés. Les deux contrôleurs et les deux variantes d'agent ont été compilés séparément. La sonde 383 ajoute une option aux sockets persistantes sans recompiler l'agent.

```sh
mkdir -p "$OUT"/{serial,fast}
bash control/build.sh "$CTX21" "$OUT/serial/control/operator" native
bash control/build.sh "$CTX21" "$OUT/fast/control/operator" fast
cp control/Dockerfile "$OUT/serial/control/"
cp control/Dockerfile "$OUT/fast/control/"
bash build.sh "$BUILD36" "$OUT/serial" serial
bash build.sh "$BUILD36" "$OUT/fast" fast
cp -R "$OUT/fast/image" "$OUT/thin"
python3 -IB thin38.py "$OUT/thin/probes.py"
python3 -IB prepare.py script "$OUT"
```

Les Dockerfiles reprennent la sonde idle01 par digest. Les empreintes des images réellement exécutées et de l'objet eBPF sont dans chaque reçu. Le script généré reprend [run.sh](../revoke33/run.sh) avec le droit delete du contrôleur restreint au nom exact de la règle temporaire. Arguments dans l'ordre `RUN watch NODE BOOT CLUSTER_UID AGENT_IMAGE integrated 0 0 CONTROLLER_IMAGE`. Le mode intégré utilise les horaires de son contrôleur. N'utiliser que le contexte du laboratoire et des identifiants neufs. Les sondes demandent le même placement que le contrôleur. Le pilote ouvre des liens de durée bornée sur le cgroup de la cible uniquement.

Conserver la sortie exacte du lanceur dans `$P/cmd.log`, sous un répertoire privé portant l'identifiant de la tentative. `prepare.py capture "$P"` vérifie le format d'archive et extrait les journaux. Le [nettoyage](../revoke33/close.sh) confronte `refs.json` et `names.txt` aux UID réels. Conserver son reçu dans `clean.txt`. Puis, avec cryptography et les deux digests attendus, utiliser un répertoire de projection neuf.

```sh
python3 -IB export.py "$P" "$INVENTORY21" "$AGENT_SHA" "$CONTROL_SHA" "$PUBLIC_OUT"
```

Le rejeu privé vérifie les signatures Ed25519, le chaînage des rapports, la décision de retrait et son successeur, le propriétaire de la règle, sa disparition, le cgroup et les preuves de détachement, puis impose la concordance entre les résultats TCP privés et pseudonymisés. Les contrôles logiciels et le rejeu sont séparés des mesures.
