# Contribution du filtre TRG sur les requêtes HTTP neuves

Cette comparaison exploratoire reste hors des campagnes kind et AKS et hors des paires NeuVector. Le contrôleur signe dans les deux bras le retrait puis la réautorisation. Le bras sans filtre enregistre les décisions sans les transmettre à un mécanisme de blocage. Le bras eBPF transmet les mêmes types de décisions à la cible qui attache les filtres locaux et vérifie leur présence. L'image HTTP 04 conserve les identifiants techniques du rendu original. Le résultat publié remplace ces identifiants par ceux de la campagne `contrast-*`. Le champ technique `position.arm=NeuVector` de la version sans filtre sélectionne le binaire sans attachement. **Aucune demande de quarantaine NeuVector n'est envoyée.**

Deux nœuds, quatre flux HTTP avec connexion neuve toutes les 250 ms, 5 s avant le signal, 60 s de retrait et 15 s pour le retour. Les deux contrôles locaux et le témoin distant doivent rester disponibles. La charge, les versions, les boots, les rôles et les instruments sont identiques dans une paire. Le bras actif comprend le gate, ses capacités et la diffusion locale en plus du filtrage. Ce contraste mesure le chemin complet, sans isoler le seul coût d'une instruction eBPF.

## Utilisation limitée au laboratoire

Rendre un dossier vierge par bras avec les deux nœuds dans un ordre fixe. Le premier bloc compare, dans l'ordre, eBPF et absence de filtre sur deux nœuds. Si une réplication est requise, 02-1 puis 02-2 inverse cet ordre sur le même nœud. Garder les placements distincts.

```bash
TRG_TEST_AKS31="$aks31" python3 -I -B test_contribution.py
python3 -I -B render.py --run nv32h-01-1 --nodes "$node0" "$node1" \
  --registry "$registry" --campaign contrast-01 --observer absent --out "$first"
python3 -I -B render.py --run nv32h-01-2 --nodes "$node0" "$node1" \
  --registry "$registry" --campaign contrast-01 --observer absent --out "$second"
```

Le mode `absent` exige l'absence du namespace dédié trg32-nv avant et après le test ainsi qu'un watch continu de ce nom. Le mode `passive` exige un pont valide, la vérification initiale des composants et 161 observations sans quarantaine. Il faut le choisir dans les **deux** bras si l'installation existe encore. Ne jamais alterner entre les deux modes dans une paire.

Utiliser le canal autorisé de `../../neuvector/live`, avec les fichiers rendus ici, notamment `case.json`, `run.sh` et `invoke.sh`. Le pilote utilise les UID attendus dans `KUBE_SYSTEM_UID NS_UID JOURNAL_NS_UID NODE_UID BOOT_ID`, ainsi que `NV_UID BRIDGE_UID` en mode passif. Sur l'hôte de commande, exécuter `bash run.sh case.json "$leaf" dry` puis `bash run.sh case.json "$leaf" execute` après validation du dry. La variable `leaf` contient le même manifeste d'autorisation privé que le lanceur original. Le second bras exige un nouveau journal, de nouvelles clés et de nouveaux UID. Refuser toute concurrence, tout nom encore occupé et toute réutilisation d'un journal. Le lecteur vérifie l'absence de sélection par la politique préexistante hc-deny, sa stabilité et les autres politiques de l'API disponibles. Des mécanismes non exposés par ces API restent une limite.

Archiver chaque tentative et relire les deux copies avec `fetch.py`. Ne libérer les noms de qualification qu'après la procédure restreinte `retirement.py preserve`, sauvegarde et relecture du journal, puis `retirement.py release`. Garder les journaux antérieurs, les erreurs, les archives et les clés hors du dépôt. Un identifiant de comparaison nominal ne doit jamais être retiré par ce chemin. Aucun des fichiers ici ne donne l'autorisation de supprimer une autre ressource.

```bash
# aks31 désigne le dossier experiments/trg-3-1-aks du lecteur de référence.
python3 -I -B replay.py --aks "$aks31" "$first/dual.json"
python3 -I -B replay.py --aks "$aks31" "$first/dual.json" "$second/dual.json"
```

Le premier appel vérifie un bras sans en publier de mesure. Le second restitue les deux lignes et la différence des nombres de succès sur les 240 créneaux sous retrait. Une paire incomplète ou mélangée ne fournit aucun contraste. Le code 3 signale une preuve irrecevable. Le code 0 signifie que le calcul a abouti, y compris si un verdict est défavorable. Aucune valeur manquante n'est convertie en zéro.

## Lecture des verdicts

- Sans filtre, les quatre flux doivent réussir intégralement pour que ce bras établisse une référence exploitable. L'absence de perte sur la cible produit naturellement une censure de la métrique de premier refus.
- Avec filtrage, il faut le maintien du témoin et des deux sondes locales, aucun retour prématuré, la restauration, des compteurs de refus croissants pendant le retrait et cinq échecs consécutifs entièrement compris entre la borne haute d'activation et la borne basse du retour. Une livraison corrélée à la cible dans cet intervalle constitue un échec, y compris si le client expire sans réponse. Les observations chevauchant la borne d'activation ne déterminent pas cet ordre. Les colonnes `post_activation_stable_*` mesurent depuis la décision la fin de la première tentative de cette série, séparément de la confirmation par la cinquième requête.
- Le contraste est recevable pour la contribution observée si les deux verdicts sont favorables. Un succès apparent de l'isolement sans contrôle exploitable reste indéterminé. Les compteurs de paquets sont agrégés. L'attribution individuelle d'un paquet à une politique reste indéterminée. Le coût inclut ensemble le processus de décision et l'application cible, dont l'agent embarqué lorsqu'il est actif.

Ces sondes ne couvrent ni les sessions persistantes ni une émission indépendante en sens inverse. La coexistence avec un deuxième filtre actif imposerait un autre bras et un autre contrat d'attribution. Aucune conclusion sur une politique combinée, sur la production ou sur la taille d'un effet reproductible n'est déduite d'une paire.
