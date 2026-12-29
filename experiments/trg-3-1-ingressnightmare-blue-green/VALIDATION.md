# Validation indépendante et limites de publication

## Base et périmètre

Le dépôt de travail principal était sur `main` à `796b068f7323cc06455b6a17346aa0790b81ef3a`. Index et diff local vides au relevé initial. Le développement a utilisé une copie de travail Git séparée. Le choix du parent [43d6347](https://github.com/ihsenalaya/trust-revocation-gap/commit/43d634712d43c98496d2c5de936039fbc6f59028) conserve la 3.1 eBPF, sa pile Go et les preuves locales précédentes. Le [contre-audit](https://github.com/ihsenalaya/trust-revocation-gap/commit/124b336251f14b3e25f34b710d4a5b9691485df7) et la [2.5](https://github.com/ihsenalaya/trust-revocation-gap/commit/76c01618f5ec49505b9accba4ce3d8e60745bc19) sont antérieurs. Aucun lancement de leurs collecteurs.

Le [premier rapprochement](checks/protection.json) et le [contrôle final indépendant](checks/protection-final.json) comparent 8 206 fichiers aux empreintes privées figées, dont 3 952 dans le dépôt initial, 2 409 de décembre, 1 823 publiés, 19 de sauvegarde et 3 d'archive. Aucune divergence ou indisponibilité. Les empreintes de l'index, des deux diffs, du statut et de l'arbre parent concordent. Les originaux ne sont pas redistribués. La vérification Git exige des ajouts exclusivement dans le nouveau répertoire.

```sh
git diff --name-status --no-renames 43d634712d43c98496d2c5de936039fbc6f59028 HEAD
git diff --exit-code 43d634712d43c98496d2c5de936039fbc6f59028 HEAD -- . ':(exclude)experiments/trg-3-1-ingressnightmare-blue-green/**'
```

## Contrôles effectués

| Contrôle | Constat | Preuve |
|---|---|---|
| Collecteur historique sur entrées contrôlées | 4 cas logiciels, aucun scan automatique du couple | [sortie](checks/collector.txt) |
| Décision et admission | 3 tests de règle, 1 contrôle API, erreurs 409/429/503 injectées dans le client, 15 appels de garde | [reçu](control/envtest.json) |
| Agent | 18 tests Go par objet de programme sur les deux bras, deux exécutions du test natif C, construction reproductible, aucun chargement | [construction](enforcer/build.sh) |
| Ressources | 46 objets et 2 variantes de webhook par bras. 96 opérations dryRun, sentinelle négative refusée. API 1.29.0 sans nœud | [journal](deploy/dry.txt) |
| HTTPS local | quatre conditions distinctes, erreur incluse | [tableau](checks/local/traffic.csv) |
| Décision et HTTPS couplés | un contrôle indépendant, 12 AdmissionReview TLS, cinq refus après retrait, ordre des commandes vérifié | [pièces](bridge/README.md) |
| Rejeu Python | 73 méthodes de test dans neuf suites, contrôles d'empreintes et jointures séparés | [script](tools/check.py) |
| Terrain | préflight 75, registre 2, aucune exécution | [état](STATUS.md) |

Les 73 méthodes correspondent à 2 de jointure, 9 de trafic, 2 de rendu de contrôle, 6 de garde du banc, 9 de supervision, 11 d'états, 23 d'effets, 2 de PKI et 9 de rendu global. Ne pas additionner les deux passages des mêmes tests Go ou les sous-cas. La validation de la supervision porte sur les documents, le lecteur passif et les [métriques locales](checks/local/metrics.prom). Aucun déploiement Grafana ou mesure de perte en conditions de charge sur cluster.

Les empreintes de la campagne locale et du contrôle couplé ont été figées séparément avant acquisition. Le fichier SHA256SUMS de livraison est un manifeste de transport ultérieur. Une première exécution de l'agrégateur de rejeu a échoué sur un chemin de manifeste local. La résolution du chemin a été corrigée en conservant les empreintes des acquisitions. Les jeux négatifs ne sont jamais injectés dans les tableaux de terrain.

## Assemblage Azure et coût

Avec l'autorisation spécifique de 1 USD, ACR Basic en East US a servi exclusivement aux trois images TRG. Les exécutables Go et les objets BPF ont été compilés sous WSL. Les trois constructions des images OCI et leurs pushes ont eu lieu dans ACR Tasks, sur 2 vCPU avec délai maximal de 300 s par tâche. Les deux images ingress-nginx n'ont pas été envoyées à Azure. Aucun manuscrit, clé, archive de mesures ou contexte Git dans les [contextes restreints](checks/build-inputs.json).

Les manifestes retournés correspondent aux tâches et aux dépôts. Les configurations, les couches compressées et décompressées et les octets des binaires et scripts TRG ont été relus et vérifiés. Les [reçus vérifiés](checks/acr.json) conservent les trois digests. L'accès administrateur et l'accès anonyme étaient désactivés. Le groupe ne contenait que ce registre et était vide après son retrait. Sa disparition est [confirmée](checks/azure-cleanup.json).

Estimation au tarif public de la région à la date d'exécution, sur une hypothèse d'une journée entière de registre et de 124 secondes-vCPU arrondies. 0,1666 + 124 × 0,0001 = 0,179 USD, hors éventuel transfert et taxes. Le tarif et l'usage sont distincts du relevé de facturation. Sources [tarification ACR](https://azure.microsoft.com/en-us/pricing/details/container-registry/) et [API de prix de détail](https://learn.microsoft.com/en-us/rest/api/cost-management/retail-prices/azure-retail-prices).

## Limite de la démonstration

Le choix d'une configuration de laboratoire sans routage externe et la stabilité de l'attestation restent des prérequis. Le mode R ne fournit pas de refus causal du filtre. Les contrôles de trafic sur la boucle locale et les requêtes de garde directes ne sont ni pilotes ni simulations acceptées de verdicts réseau. Un verdict de production ou une promesse de continuité générale seraient injustifiés.
