# Blue-Green, décision de périmètre sur les deux nœuds

**Les garanties manquantes ne peuvent pas être établies avec les seuls contrôles internes autorisés.** L'inventaire disponible conserve le verdict INCONCLUSIVE. Les deux pilotes historiques restent NOT_RUN. Le lecteur ne déploie rien et ne peut pas donner un feu vert.

## Pièces vérifiées

- Le [protocole initial, ligne 7](../../../trg-3-1-ingressnightmare-blue-green/PROTOCOL.md#L7) exige une cible jetable autorisée et isolée, un état vierge, un inventaire signé et des identités concordantes, sans accès externe ni identité cloud exploitable. Le [rendu AKS, ligne 147](https://github.com/ihsenalaya/trust-revocation-gap/blob/07da02f0c5da616bfb29057d365ca64c247cfd27/experiments/trg-3-1-aks/direct88/bg/staged.py#L147) impose aux Pods linux/amd64 le sélecteur `trg31.io/disposable=true`. La préparation conserve les six Deployments à zéro et diffère l'agent, les droits et les webhooks. Un label seul ne prouve ni le mandat de destruction ni l'état vierge.
- L'[inventaire ARM et Kubernetes](../../audit/current/network.json) du 31 décembre à 01 h 34 UTC indique deux nœuds sans IP publique, API privée, Cilium, six NetworkPolicies avec refus par défaut, CNP et CCNP absentes à la lecture. Il n'y a aucune observation d'endpoint actif. Les champs de qualification jetable et de restriction IMDS sont nuls. Une valeur nulle ne signifie ni autorisation ni interdiction effective. Les [réserves d'isolation](../../audit/current/README.md) signalent le réimageage nécessaire à l'activation d'une restriction IMDS manquante. Les permissions de lecture CNP et CCNP de ce relevé ont été retirées. L'instantané ne décrit pas nécessairement les nœuds d'une session plus récente.
- Le [contrôle de sondes bénignes](https://github.com/ihsenalaya/trust-revocation-gap/blob/07da02f0c5da616bfb29057d365ca64c247cfd27/experiments/trg-3-1-aks/direct88/bg/ISOLATION_AKS.md) retrouve 15 échos et 18 expirations lors du second contrôle, dont six sur le trajet métadonnées. Seuls les comptes archivés sont relus. Le premier contrôle inconclusif reste conservé. Aucune commande proposée ici ne réexécute les connexions vers les métadonnées.
- Les [six admissions à blanc Kyverno](https://github.com/ihsenalaya/trust-revocation-gap/blob/07da02f0c5da616bfb29057d365ca64c247cfd27/experiments/trg-3-1-aks/direct88/kyverno/ADMISSION_AKS.md) contrôlent les signatures de laboratoire puis le refus de Blue par digest, avec zéro Pod de charge. Ce contrôle ne mesure ni les flux HTTPS ni le retrait à chaud. L'API privée, le mode de sortie par répartiteur de charge et le refus réseau par défaut ne tranchent pas l'exception du nœud local ou l'ensemble des routes de sortie. L'agent du banc d'origine requiert en outre des accès au nœud exclus de ce contrôle.

## Rejeu hors cluster

Depuis ce dossier, définir AKS31 sur la racine experiments/trg-3-1-aks de la livraison 3.1 épinglée. Les fonctions de lecture n'importent aucun code de cette copie.

```sh
python3 -I -B test_decision.py
python3 -I -B decision.py --aks-root "$AKS31"
```

Sans `--aks-root`, le lecteur vérifie seulement l'empreinte du relevé 3.2. Avec cette option il vérifie aussi le protocole, le rendu et les reçus de contrôle ci-dessus. Code 2 lorsque les pièces sont cohérentes mais l'isolation non démontrée. Code 3 sur pièce manquante, altérée ou invalide. Aucun code de démarrage n'est prévu.

## Observation complémentaire facultative

Le seul complément directement vérifiable avec les droits de lecture des deux nœuds est la concordance ponctuelle des sélecteurs de placement. Il n'autorise pas de chargement historique. Dans une session privée de laboratoire déjà autorisée, préconfigurée et authentifiée, fournir les identifiants attendus KUBE_SYSTEM_UID, NODE0, NODE1, NODE0_UID, NODE1_UID, BOOT0_ID, BOOT1_ID. L'outil effectue deux GET de kube-system et deux GET de chacun des deux objets Node nommés. Il ne consulte aucun système de fichiers de nœud, aucune adresse de Pod, aucun endpoint de métadonnées, aucun service externe, aucun secret ni jeton de charge. Il ne modifie aucun objet, droit, label ou paramètre du pool.

```sh
bash read_workers.sh > lecture-privee.json
python3 -I -B decision.py --aks-root "$AKS31" --workers lecture-privee.json
```

Un refus de lecture ou un changement d'identité interrompt la projection. Une concordance indique uniquement le nombre de nœuds prêts correspondant au sélecteur au moment de ces lectures. Elle ne relie pas les nouveaux UID aux anciens résultats et ne prétend pas résoudre les restrictions de capacité, les taints, l'isolation hôte, l'identité cloud ou l'exposition externe. [Contrôle AKS complémentaire du 31 décembre 2026 à 08 h 20 UTC](workers.json). Aucun des deux nœuds prêts ne correspond au sélecteur. Les autres contrôles réseau du fichier proviennent du relevé antérieur à 01 h 34 UTC. Aucune identité de nœud de ce relevé n’a été transposée au nouveau démarrage. Aucun essai des images historiques n’a été lancé.
