# Contrôle des objets épinglés avant Pending

Le lecteur vérifie les deux inventaires privés et leurs liens. En mode `--observer`, le programme émis lit les métadonnées des seuls répertoires de C04 et C05, deux fois à une seconde d'intervalle. Il faut monter en lecture seule les trois chemins de la sonde [C05](../inspect05/README.md), sans jeton, capacité Linux ni PID hôte, sur le même nœud et le même démarrage. Passer les deux UID de Pod historiques et le boot attendu par environnement. Les rapports bruts restent privés.

```bash
python3 -I -B compare.py "$C04" "$C05" --expected05 "$SHA_INV05" --observer > "$PRIVATE/inspect_pins.py"
python3 -I -B compare.py "$C04" "$C05" --expected05 "$SHA_INV05" --observed "$PRIVATE/observed.json"
```

Le premier essai de l'observateur a calculé l'empreinte sur quatre noms au lieu des six attendus pour C05. L'égalité avec l'inventaire a échoué. Les deux copies ont été conservées. La correction énumère **toutes** les entrées après comparaison des noms à la liste exacte du Pod. Les deux lectures du nouveau contrôle AKS sont stables et les métadonnées concordent avec les deux inventaires. Les Pods de lecture ont ensuite été retirés sous préconditions d'UID et de version.

[Reçu expurgé](observation.json). La présence des dix entrées exclut un nettoyage intégral à cet instant. Ni le détachement des liens, ni la destruction des cgroups, ni l'effet sur le trafic ne peuvent être déduits de ces métadonnées. Aucune suppression d'épingle n'a été tentée par ce lecteur.
