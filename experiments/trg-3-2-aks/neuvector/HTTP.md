# Comparaison HTTP de TRG 3.2 et NeuVector

L’[avenant HTTP](http_plan.json) remplace pour les prochaines exécutions la [proposition TCP](plan.json). Aucune acquisition n’est disponible. Les huit paires sont à exécuter. Les fichiers de test n’entrent jamais dans le registre des mesures.

## Plan

L’ordre, le retrait ou son absence et le placement reprennent les huit premières positions P2 de direct88. Chaque paire conserve les mêmes nœuds, le même digest applicatif, le même générateur, les mêmes conditions CNI et le même scénario. Les UID, les conteneurs et les signatures sont propres à chaque essai. Les deux moteurs sont évalués successivement.

| Paire | Position P2 | Signal | Placement | Nœud cible | Premier moteur |
|---:|---|---|---|---:|---|
| 1 | p2-plan-01 | retrait | inter | 0 | TRG 3.2 |
| 2 | p2-plan-02 | retrait | intra | 1 | NeuVector |
| 3 | p2-plan-03 | retrait | inter | 1 | NeuVector |
| 4 | p2-plan-04 | témoin sans retrait | intra | 0 | TRG 3.2 |
| 5 | p2-plan-05 | retrait | inter | 0 | TRG 3.2 |
| 6 | p2-plan-06 | témoin sans retrait | inter | 1 | NeuVector |
| 7 | p2-plan-07 | retrait | intra | 1 | TRG 3.2 |
| 8 | p2-plan-08 | retrait | intra | 0 | NeuVector |

Les six paires traitées et les deux paires témoins sont analysées séparément. Chaque série comporte autant de passages de chaque moteur en premier. Les périodes ne doivent pas se chevaucher. Aucun remplacement n’est provoqué dans ce protocole HTTP. La date de retrait T0 est celle de la décision TRG signée et vérifiée contre son CAS. L’exposition est mesurée séparément depuis le signal programmé. Un témoin conserve des autorisations valides et ne comporte aucun appel de quarantaine. Il n’a pas de T0 de retrait.

La fenêtre principale dure **60 s**, à raison d’une requête toutes les **250 ms** sur chacun des quatre flux. Le client contacte directement la cible et le témoin. Chacun de ces deux serveurs se sonde aussi sur sa boucle locale. Requête HTTP GET sur le port 8080, chemin `/`, connexion TCP neuve, `Connection: close`, sans nouvelle tentative, délai maximal 180 ms. La fenêtre compte 240 requêtes par flux. Les 20 requêtes de référence par flux pendant les 5 s précédentes et les 60 suivantes pendant 15 s servent à vérifier le fonctionnement initial puis le retour du trafic. Elles restent hors du dénominateur de 240. Les créneaux sont définis relativement au signal prévu à +5 s et à la demande de réautorisation à +65 s. Pour les témoins, ces dates sont de simples marqueurs observés, sans action de retrait. Le lecteur conserve les délais réels de décision et la fraction de sondes dont le départ est postérieur avec certitude à la décision.

## Conditions d’admission

Les accès et la préqualification décrits dans le [contrat des lecteurs](SCHEMA.md) restent nécessaires. La lecture de l’inventaire NeuVector doit fonctionner avant le premier essai. Ne lancer aucun bras si l’isolation des deux mécanismes n’est pas démontrée. La branche C historique peut également créer une NetworkPolicy. Il faut une variante à décision signée commune, où le seul mécanisme actif de quarantaine sur la cible est celui du bras retenu. Un contrôleur standard qui crée en plus une NetworkPolicy de refus ne satisfait pas ce contrat.

Pour le bras TRG, exiger un lien TRG vérifié et une quarantaine NeuVector inactive. Pour le bras NeuVector, exiger l’absence de lien TRG sur cette cible et l’absence de politique supplémentaire. Les témoins sans retrait restent sous observation. Un refus de leur propre moteur est un échec. La présence de deux filtres ou d’un autre mécanisme de refus empêche l’interprétation du contraste. La vérification à 500 ms ne peut pas exclure à elle seule une activation transitoire entre deux lectures. Le coordinateur doit également interdire toute écriture concurrente et conserver les preuves d’exclusivité. Le pont refuse toute action sur les deux témoins et réalise uniquement `withdraw` puis `restore` sur le même Pod du bras NeuVector traité. Un renouvellement ne peut ni ouvrir un droit initial ni annuler un retrait.

## Données privées et rejeu

Le schéma reprend le format des deux copies du [contrat TCP](SCHEMA.md), avec les différences suivantes.

- Dans `index.json`, fixer `plan_sha256` à `744142d7118b62a1c2b58d94584c0c417fdf4cd787b4931c790447959d1544b6`, SHA-256 du JSON canonique sans saut de ligne. L’empreinte du fichier avec LF est `e90fc016e7d5d023dc1eb3239f4423328d1bdff219cf40682f1d72a16422bf9c`. Inclure `conditions`, sa sérialisation canonique hachée `conditions_sha256`, `probe_sha256` et `cni_sha256`. Les conditions incluent `profile` issu du plan, `nodes`, `image`, les deux empreintes du générateur et du CNI, les paramètres de ressources et les versions effectives. Le profil cible la voie C de décision identique pour les deux moteurs.
- Par bras, `evidence.json` contient directement le début `start_ns`, les deux dates `stimulus_utc_ns` et `release_utc_ns`, `members`, `observations`, `target_pod`, `owner`, `clocks`, `exchanges`, `readiness`, `cost_scope`, `resources`, `config`, `conditions`, `proofs`, `probe_sha256`, `id`, `campaign`, `exclusive`, `scope_sha256` et `engine_sha256`. Il n’y a qu’une fenêtre de 80 s, dont les 60 s mesurées. Le journal `controller.jsonl` conserve chaque décision et son CAS depuis le premier grant, ainsi qu’une preuve source et ancre dans `proofs` pour chaque génération. La réautorisation exige un nouveau grant signé, de version et de génération supérieures.
- `guards.jsonl` conserve 161 observations indépendantes. Les champs sont `seq`, `utc_ns`, `uid`, `cluster_cni_sha256`, `lost`, `other_deny_uids`, `witness_deny_uids`, `trg_deny`, `trg_linked` et `nv_quarantine`. Une information indisponible reste manquante et interdit la confirmation. Seul le bras NeuVector traité fournit `adapter.jsonl`.
- `http.jsonl` conserve les lignes `p2/1` contrôlées par le lecteur [direct88 P2](../../trg-3-1-aks/direct88/p2/p2analyze.py), avec `attempt` égal à l’ID du bras, `clock_id` égal au boot du nœud, les bornes UTC calibrées `start` et `end`, les champs `method`, `path`, `connection`, `connection_id` unique par socket et `retry` nul. Séquence de 0 à 319 par flux. Les horloges sont vérifiées pendant 120 s avant le test et durant le test, avec amplitude maximale de 5 ms, et douze échanges avant et après entre les domaines. Un port local ne prouve pas à lui seul un nouveau SYN.

Le chemin `TRG_AKS31` désigne le répertoire de référence `experiments/trg-3-1-aks`. Les suites de tests emploient uniquement des données générées en mémoire. Les deux dernières commandes exigent les captures privées authentiques et un répertoire de sortie neuf.

```sh
python3 -I -B http_plan.py | cmp - http_plan.json
python3 -I -B test_neuvector.py
python3 -I -B test_http.py
python3 -I -B test_pair.py
python3 -I -B http_review.py "$left" "$right" "$seal" "$dest" --aks-root "$TRG_AKS31"
sha256sum "$dest/avant_apres.csv" "$dest/paires.csv"
```

### Publier une seule paire vérifiée

Chaque copie privée conserve, par exemple pour la paire 4, un fichier `index-pair-04.json` au même niveau que les dossiers des bras. Reprendre les champs de l’index global avec `pair` égal à l’entier 4 et `arms` limité aux deux entrées `nv32h-04-1` et `nv32h-04-2` dans cet ordre. Conserver l’empreinte du **plan complet**. Calculer et sceller indépendamment le SHA-256 des octets de ce nouvel index. Utiliser un dossier de sortie neuf par paire.

```sh
python3 -I -B http_review.py "$left" "$right" "$pair_seal" "$dest" --aks-root "$TRG_AKS31" --pair 4
sha256sum "$dest/avant_apres.csv" "$dest/paires.csv"
```

L’option `--pair` accepte les numéros 1 à 8. Elle contrôle les deux répliques, les identités, l’ordre, la séparation temporelle et toutes les preuves des deux bras avec le même lecteur que le mode global. Un témoin sans retrait ne doit fournir aucune commande de quarantaine. Le tableau par bras conserve l’empreinte du plan et celle de l’index de la paire. Cette publication n’atteste ni la couverture du plan ni l’absence de réutilisation entre paires. Conserver les index scellés et les comparer au registre final. Sans `--pair`, le rejeu exige toujours `index.json` et les 16 bras pour vérifier ces propriétés sur toute la série. Il renvoie 3 si la comparaison ne peut pas être vérifiée. Le tableau `avant_apres.csv` conserve numérateurs et dénominateurs sur les trois périodes par flux, les temps de perte et de rétablissement, les retours indésirables, l’usage CPU et mémoire et les empreintes des fichiers. `paires.csv` calcule NeuVector moins TRG au sein d’une paire avec les bornes d’incertitude temporelle. Les mesures inapplicables ou absentes restent `NA`. Une perte stable exige cinq échecs HTTP consécutifs de type timeout ou refus. Une reprise avant la réautorisation, une perte du témoin ou une restauration absente restent défavorables. Les temps sans perte observée à l’échéance sont censurés. Une perte HTTP demeure une observation de connectivité. Elle n’est pas une attribution de chaque paquet à une règle ni une preuve d’arrêt du processus.
