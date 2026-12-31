# TRG 3.2 sur AKS, compléments du 31 décembre 2026

Les deux nœuds du pool système ont redémarré avec de nouvelles identités. L’identifiant du cluster privé et ceux des namespaces autorisés concordent avec les contrôles antérieurs. Les deux nouveaux nœuds ont été rattachés au groupe de nœuds managé du laboratoire et au pool attendu à partir des identifiants Azure. Les nœuds utilisent Kubernetes 1.35.10 et Linux 6.8.0-1077-azure. Le nombre de nœuds, leur SKU et la région sont inchangés. Cette variation d’identité et les petits effectifs limitent l’interprétation du contraste avant/après.

| Contrôle indépendant | Exécuté / prévu | Constat |
|---|---:|---|
| [P3 à 80 cibles](retry/README.md) | 2/2 vagues | Les deux critères temporels sont atteints deux fois. Une seule reprise exécutée. Le CPU augmente sur les deux vagues. |
| [TCP avec participation des pairs](generation/README.md) | 2/2 nœuds | Aucun message différé observé dans les deux sens. Aucun des quatre rejeux intentionnels n’a produit d’opération. |
| [Ancien bail encore frais](FRESH_FR.md) | 1/1 | Aucun retour à TRUSTED observé. Le contrôle conjoint reste indéterminé en raison de la transition opérationnelle. |
| [Intégration complète](../pilot/README.md) | Non exécutée | Les [images construites](../images/build.json) ne prouvent aucun filtrage par l'agent intégré. |
| [NeuVector](../neuvector/adapter/DECISION.md) | 0/16 bras | Aucune paire qualifiée. Les médianes et les deltas de ressources ne sont pas disponibles. |
| [IngressNightmare](../audit/current/README.md) | 0/2 pilotes | Isolement incomplet. Aucune charge vulnérable lancée. |

## Obstacles observés

`kubectl auth can-i` répond négativement pour la création de namespaces, de configurations de validation, de rôles de cluster et de Pods dans `trg31-protected`, `trg31-controls`, `trg31-system` et `neuvector`. La réponse Azure est `User does not have access to the resource in Azure. Update role assignment to allow access.` Le cluster ne contient aucun de ces quatre namespaces. La lecture des CRD est également refusée. Les accès temporaires sur les trois namespaces antérieurs ne suffisent pas pour installer un webhook et son RBAC. Aucun droit de gestion globale n’a été utilisé pour lever ces refus.

Pour l’intégration, autoriser les trois namespaces dédiés du pilote, son webhook borné et la lecture du namespace protégé par l'identité de maintenance. Utiliser les images épinglées et qualifier explicitement les deux nœuds après remise en marche. La recréation, le redémarrage de l’agent, l’expiration sous panne et la réautorisation bout en bout ne sont pas couverts par la calibration TCP.

Pour NeuVector, le [rendu examiné](../neuvector/adapter/README.md) produit des objets cluster et des Enforcers privilégiés. Il faut une installation autorisée à cette portée, un certificat d’API adapté, puis vérifier le parent réseau et la présence exclusive du filtre assigné avant le plan de huit paires. Aucun résultat de performance comparée avant cette vérification.

## Reproduction

Depuis la racine de l’expérience 3.2, garder le répertoire voisin `trg-3-1-ebpf-enforcement/lecture` dans le même checkout. Utiliser une seconde copie de la branche [3.1 AKS épinglée](https://github.com/ihsenalaya/trust-revocation-gap/tree/07da02f0c5da616bfb29057d365ca64c247cfd27/experiments/trg-3-1-aks) pour `AKS31`, chemin absolu du répertoire contenant direct88. L’export des seules sources 3.2 ne suffit pas pour le contrôle des sources d’origine P14.

```sh
python3 -I -B results/check.py
python3 -I -B results/review32r.py
python3 -I -B p3/confirmation/test_confirm.py --aks-root "$AKS31"
python3 -I -B traffic/generation/test_replay.py
python3 -I -B p14/fresh/test_fresh.py --aks-root "$AKS31"
```

Le rejeu depuis une extraction vierge vérifie les empreintes des projections et les CSV, puis 17 tests du lecteur P3, 13 de TCP et 4 du contrôle de fraîcheur. Les tests ne sont pas des répétitions. La relecture complète des sauvegardes privées a utilisé les deux comptes distincts. Aucune clé ou archive privée n’est publiée.

## Périmètre Git

État 3.2 au début de la reprise `482d93b587fb3af81f180fc03312681b92ee3004`. La comparaison avec la base `257c97d699c872462b89d22382dfb49f6d954471` exclut uniquement `experiments/trg-3-2-aks/`. Les 10 354 entrées hors périmètre portent la même empreinte d’inventaire Git `f8f011e8f071d9a7938a6bf28fa0fe940439f052af90cced61bb839cddb3a86f`. L’inventaire de 9 344 entrées hors périmètre 3.1 reste à `f7c427dc9b43c2c1267def96538dca3847bd1463be86fbe8c573546753cbecb7`. Les fichiers éditoriaux et résultats historiques restent intacts.

## Fin de la session de mesure

[Reçu de vérification](../audit/current/stop.json). Du lancement de l’opération de démarrage à la fin de l’arrêt, 33 min 58 s se sont écoulées en incluant les transitions Azure. Ce temps ne constitue pas un relevé de facturation. La fermeture est confirmée à 01 h 48 min 21 s UTC, soit 02 h 48 min 21 s en France. Pouvoir de commande à distance désactivé, cluster et pool arrêtés, aucun groupe ACI ou VM auxiliaire dans le groupe du laboratoire. Les 11 lectures de contrôle des attributions et définitions temporaires retournent 404. Les deux ensembles de déploiements témoins ont retrouvé leur nombre initial de réplicas. Les preuves et les registres restent en place. Les ressources conservées peuvent encore engendrer des frais.
