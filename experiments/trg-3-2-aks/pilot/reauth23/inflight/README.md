# C21 – protéger les opérations en vol pendant un renouvellement

Le [contrôle initial de synchronisation](../sync21/README.md) avait détecté six refus sur 2 136 envois aux créneaux 48, 256 et 304. Les permis étaient valides à l’envoi. La génération avait changé à la réception. Le compteur applicatif ne devait pas progresser dans cet état. La correction porte donc sur la publication du renouvellement et la durée de la réservation côté émetteur.

## Mesures AKS

[Tableau recalculable](comparison.csv) · [Contrôle indépendant](check.py) · [Empreintes](SHA256SUMS)

| Nœud | Version | Interruptions en trafic normal | Interruptions provoquées | Reprise locale des quatre flux | Exécutions non conformes |
|---|---|---:|---:|---:|---:|
| A | [base](proof/A-base/result.json) | 3 / 2136 | 6 / 6 | 17,952 ms | 0 |
| A | [guard](proof/A-guard/result.json) | 0 / 2136 | 1 / 6 | 18,591 ms | 0 |
| A | [bounded](proof/A-bounded/result.json) | 0 / 2136 | 0 / 6 | 18,285 ms | 0 |
| B | [base](proof/B-base/result.json) | 24 / 2136 | 6 / 6 | 20,771 ms | 0 |
| B | [guard](proof/B-guard/result.json) | 0 / 2136 | 1 / 6 | 24,123 ms | 0 |
| B | [bounded](proof/B-bounded/result.json) | 0 / 2136 | 0 / 6 | 19,774 ms | 0 |

La version finale a exécuté 4 272 opérations normales sur 4 272 et 12 opérations en concurrence sur 12. Les 62 renouvellements sous trafic sont distincts des 12 changements provoqués. Pour chaque changement provoqué, le compteur a progressé avant le début de la mise à jour de la carte. Pour les deux essais finaux, les quatre demandes sous retrait et les quatre anciens tickets présentés après réautorisation ont été refusés sans incrément. Les quatre anciens tickets étaient encore frais. Les contrôles LiveGen intégrés ont aussi refusé quatre anciens tickets.

Les quatre flux ont repris localement en moins de 200 ms sur chaque nœud. Par rapport à la référence appariée, la reprise a pris 0,333 ms de plus sur A et 0,997 ms de moins sur B. Il n’y a pas de gain de vitesse démontré. Le résultat principal concerne la continuité au changement de génération. Aucune revendication d’un risque nul.

Les deux nœuds ont chacun reçu le même trafic sous trois configurations. Les bras base et guard ont été alternés entre les deux nœuds. Le correctif final bounded a été évalué en dernier après observation du défaut de guard. Une exécution par configuration et par nœud. Les requêtes d’un même essai partagent les mêmes changements de génération. Elles ne constituent pas des répétitions indépendantes. Les six refus du contrôle initial restent séparés de cette comparaison. La fréquence des chevauchements varie avec l’ordonnancement.

### Mécanisme

- **base** utilise le verrou du [correctif précédent](../gate.py) pour émettre puis un second verrou pour vérifier et incrémenter à réception. Un renouvellement peut intervenir entre ces deux sections.
- **guard** conserve le verrou partagé jusqu’à la réponse ou jusqu’au déclenchement d’une minuterie de 5 ms lancée à l’envoi. Les deux échecs sous concurrence concernent la séquence 534. La demande locale de renouvellement arrive 40,612 ms après le début sur A et 40,069 ms sur B. La minuterie ne couvre donc plus la transition. Les traces ne permettent pas d’attribuer ce délai de commande à une cause TCP précise.
- **bounded** utilise un [verrou partagé sur le fichier du permis](bounded/hold.py) pour signaler une opération en cours. L’émetteur le libère à la réponse ou en sortie sur erreur. Lors d’un renouvellement de confiance, [l’agent](bounded/drain.go) relâche temporairement le verrou exclusif du répertoire pour que le destinataire puisse vérifier et exécuter. Son budget d’attente volontaire de 5 ms part de la demande de renouvellement. En cas de client bloqué, il peut avancer avec le verrou exclusif du répertoire. L’opération retardée reste alors soumise au refus pour génération obsolète. Le budget de prise du verrou du répertoire reste de 10 ms. Ces temporisations dépendent de l’ordonnanceur.

L’indice de présence ne signe ni ne valide une autorisation. La révocation retire immédiatement le marqueur OFD et remplace la carte sans attendre le drainage. Les contrôles de génération, identité, signature, expiration, compteur, unicité et fraîcheur à 180 ms restent ceux du destinataire précédent. Aucun nouvel envoi automatique ni réétiquetage d’un ancien ticket. Le test Linux couvre également la disparition du marqueur lors du retrait avec une réservation encore ouverte.

### Ce que mesure le test

Deux conteneurs sur un même nœud partagent le répertoire de permis, en lecture seule côté application. La carte HASH eBPF est réelle, créée dans le noyau, relue et fermée, sans épinglage ni attachement à des charges. Les quatre flux TCP en boucle locale correspondent à deux sens logiques et deux modes de connexion, neuve et persistante. L’agent et les lecteurs partagent la base monotone du nœud. Les identités de nœud et de boot ont été comparées à l’inventaire privé avant et après. Les reçus signés utilisent une clé éphémère locale, sans autorité externe.

- **Trafic normal** — 534 créneaux à 250 ms sur chacun des quatre flux. 31 renouvellements espacés de 4 s. La pause de test de 8 ms entre relecture de la carte et signature est identique au [contrôle précédent](../sync21/writer.go). Une interruption correspond à une opération refusée ou qui ne rend pas sa décision applicative dans la fenêtre de 180 ms. La couverture exige aussi le retour TCP de chaque réponse. L’horodatage du contrôle applicatif ne mesure pas tout le trajet de retour.
- **Concurrence provoquée** — six opérations supplémentaires reprennent les sens et types de connexion des six refus. Après l’envoi TCP, le banc demande un renouvellement avant de vérifier l’opération reçue. Le calcul exige que la décision de renouvellement soit intervenue entre le départ et le contrôle. Ce test force une interférence et ne reproduit pas les délais historiques à l’identique.
- **Retrait et reprise** — deux tickets encore valides sont présentés sous retrait puis après réautorisation. Le rejeu confronte les générations aux bornes de carte, aux horodatages et à chaque incrément. Le délai de reprise part de l’instant local précédant la signature de la décision de génération 40 et finit au dernier des quatre acquittements, sous condition que les quatre opérations aient été acceptées et exécutées. Le générateur attend la notification de réouverture avant ces quatre sondes. Cette mesure inclut la publication locale mais exclut le contrôleur Kubernetes, les lectures de l’API et les hooks de filtrage réseau. Elle ne démontre ni une reprise globale sous 200 ms ni la continuité pendant le retrait. Le délai du pilote intégré C21 n’est pas directement comparable.

### Relecture

Depuis ce dossier, avec Python et cryptography, les commandes suivantes contrôlent les fichiers, les signatures, les plages temporelles des écritures, l’exhaustivité des créneaux, la concordance du CSV et les compteurs.

```sh
sha256sum --quiet -c SHA256SUMS
python3 -IB check.py
python3 -IB test_hold.py
```

Sous Linux amd64, avec les prérequis du [build C21](../sync21/build.sh), générer deux contextes dans des répertoires absolus distincts et neufs. Le premier contient la référence et la première correction. Le second intègre la réservation bornée dans l’agent et le lecteur. Les sources opérationnelles sont projetées hors de l’arborescence historique.

```sh
bash build.sh "$CONTEXTE_C21/agent" "$PREMIER"
bash bounded/build.sh "$PREMIER" "$FINAL"
```

Utiliser le Dockerfile de chaque dossier image avec le même parent épinglé. Le rendu de [pod.py](pod.py) utilise MODE=base ou guard avec la première image et MODE=guard avec la seconde. Le digest réellement exécuté distingue les deux versions de guard. Le sélecteur est limité au lecteur de validation. La sonde opérationnelle corrigée utilise directement Flight. Dans chaque dossier de preuve, reader.log contient les opérations au format CSV avec une ligne spéciale acks_ns, writer.log les événements signés, pod.json l’identité expurgée des images et le statut des conteneurs, cleanup.json la vérification de suppression et result.json le calcul indépendant. Les temps sont en nanosecondes, sauf indication contraire.
