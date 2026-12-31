# C05 · première activation mesurée avec l’agent hôte intégré

**Verdict INCONCLUSIVE.** Le pilote sur AKS réunit le contrôleur, son journal signé, le webhook, l’agent hôte et l’observateur. Il concerne un Pod sur un nœud. Les 88 expériences existantes sont inchangées. Les essais antérieurs C03 et C04 restent interrompus avant mesure complète. C05 conserve le préfixe du journal. Les deux programmes épinglés sont relus par leur chemin dans le répertoire du Pod.

## Chronologie

L’origine T0 est la trace de décision de la génération 162. L’écriture du journal est bornée entre +0,014 et +10,836 ms. Tous les délais ci-dessous sont relatifs à la trace de décision.

| Observation | Délai |
|---|---:|
| Première expiration après retrait, toutes sondes cible confondues | 352,937 ms |
| Réception par l’agent T1 | 421,454 ms |
| Mise à jour locale T2 | 438,027 à 438,046 ms |
| Début de la première séquence commune d’échecs après T2 | 672,141 ms |
| Confirmation de cette séquence | 1 852,891 ms |

La première perte précède l’activation de l’agent. Une NetworkPolicy et une CiliumNetworkPolicy sont présentes. Le délai de 438 ms correspond à la mise à jour locale. On ne peut attribuer les premiers échecs au seul agent ni valider la cible d’isolation en une seconde.

## Contre-exemple avant révocation

Sur les quatre flux cible, 42 des 45 premières opérations par flux ont réussi dans le délai. Les créneaux 31 à 33 ont expiré dans chaque direction avant T0. Pendant le renouvellement de la génération 161, l’état TRUSTED est passé par pending. Le filtre a été fermé pendant environ 927 ms. Les compteurs ont augmenté de sept rejets entrants et huit sortants. Six messages persistants ont ensuite reçu une réponse hors délai. Cette perte de disponibilité est une faiblesse de la configuration intégrée. Il faut distinguer la préparation d’un renouvellement de l’invalidation d’une autorisation en cours, tout en conservant le refus immédiat après retrait ou expiration.

## Après activation

Aucun succès cible sur les 1 092 créneaux postérieurs à T2. Parmi eux, 546 tentatives d’ouverture ont expiré. Sur les deux flux persistants, 56 créneaux sont sur socket déjà fermée et deux envois ont expiré. Ces 58 créneaux ne prouvent aucun rejet de paquet. Les quatre flux témoins ont réussi 1 280 opérations sur 1 280. Les compteurs du Pod ont progressé de 530 rejets sortants et dix entrants entre le premier relevé de refus et le dernier dans la fenêtre. Aucune attribution paquet par paquet ne peut être déduite des compteurs agrégés.

## Vérification

Le [rejeu](../../pilot/direct/inspect_c05.py) contrôle 203 signatures de l’agent, 36 engagements successifs, 644 relevés Kubernetes et les 2 560 issues de créneaux sur 80 s. Il distingue les [huit flux](flows.csv) et les [bornes de temps](observed.json). Le journal se termine en REVOKED. Les décisions ultérieures à la fin de capture, la réautorisation, la terminaison CRI/Linux et un redémarrage de l’agent sur ce Pod restent hors de cette mesure. Aucun capteur Hubble individuel ni reçu extérieur de fin de chaîne. Cette capture ne justifie pas une validation complète.

Deux copies privées de l’archive compressée ont été relues. SHA-256 `68b27fc7ea2cf6b20aebd42a5134d67050632598ceac8205b446e2f68e3257cd`. Recalcul sur cette archive reconstituée et les inventaires privés, depuis la racine de l’expérience.

```sh
python3 -I -B pilot/direct/inspect_c05.py "$C05" "$C05/reassembled/capture" "$C04" --manifest-sha 04d37f089a56d2cfa50ba55851beb727a154bd762aee1aa6bac94283ef8d648c
```

Le retrait a rencontré un chemin de cgroup absent. Le contrôle a refusé la suppression des objets épinglés. L’inventaire séparé a retrouvé les six objets de ce Pod. Leur présence ne prouve ni le maintien d’un attachement actif ni son détachement.
