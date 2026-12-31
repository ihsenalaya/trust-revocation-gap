# Reprise instrumentale P2

L'essai `trg32-p2-01` est interrompu avant création du client et de la politique. Les deux serveurs terminés ne suffisent pas à former une observation d'intervention. Le relevé de récupération des deux Pods et des journaux, attesté par les deux copies privées à l'empreinte `fc4daaaf4a2f567dace726bc3e705caca2ba770097c08dc37df1ac636380d342`, est lu par la fonction `recover` de replay2.py. Il ne contient pas la sortie perdue du premier superviseur.

Le rendu initial exigeait l'égalité du dictionnaire d'étiquettes du Pod avec les deux étiquettes du contrôle. L'admission AKS a ajouté les étiquettes de région et de zone. L'identité a donc été refusée. Le gestionnaire EXIT de Bash a hérité de la redirection de la lecture interrompue et a écrit le tar dans le fichier de cette lecture, laissant la sortie standard vide. Une doublure locale reproduit cette combinaison de code de retour 3 et de sortie vide.

La reprise `trg32-p2-02` conserve le producteur, le rendu des objets, la topologie, l'intervention, les seuils et les critères de mesure. La seule extension admise aux étiquettes est la paire `topology.kubernetes.io/region` et `topology.kubernetes.io/zone` avec les valeurs lues sur le nœud d'identité vérifiée. Le lecteur rapproche les valeurs des Pods avec le nœud et contrôle les autres sélecteurs sur ces étiquettes effectives. Tout autre ajout est refusé. La sortie du tar et les codes d'incident ont des descripteurs préservés avant les redirections. Le superviseur conserve le premier code d'erreur. Le tar en cas d'erreur est une preuve d'incident, jamais un succès.

```sh
python3 -I -B test_retry.py
python3 -I -B replay2.py premier.tar --incident-only
python3 -I -B render.py --node "$NODE" --registry "$REGISTRY" --run trg32-p2-02 --out cfg2.json
python3 -I -B prepare_retry.py --out run2.sh
```

Le script dérivé porte l'empreinte `83fa8537ae9df188e4da78f70bd6a663938f6df6de56cb89771231ada13b6666`. Les variables de contrôle restent celles du README. Renseigner CFG_SHA256 pour cfg2.json et INCIDENT_SHA256 pour le tar du premier relevé répliqué. Utiliser uniquement le fichier dérivé dans la session dédiée du laboratoire. Le premier superviseur n'est jamais réutilisé contre un identifiant occupé.

```sh
bash run2.sh cfg2.json dry
bash run2.sh cfg2.json execute
python3 -I -B replay2.py second.tar --manifest-sha "$MANIFEST_SHA"
```

Pour la relecture du premier incident, `bash recover01.sh cfg.json read` ne relit que les deux Pods terminés et vérifie l'absence du client et de l'intervention. L'éventuel retrait de ces seuls serveurs exige les empreintes des copies A et B du tar brut, un nouveau contrôle d'identité et la relecture à l'identique des membres privés. Toute divergence empêche la suppression. Les deux DELETE utilisent les UID et resourceVersion relus. La récupération ne recrée aucune ressource.
