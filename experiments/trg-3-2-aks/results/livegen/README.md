# Ancienne autorisation encore valide dans le temps · 31 décembre 2026

**Quatre refus explicites pour génération obsolète sur quatre présentations. Les quatre présentations courantes simultanées sont acceptées.** La durée de validité n’explique aucun de ces quatre refus. Les [118 réceptions différées](../fresh/README.md) précédentes concernaient des messages déjà expirés et ne séparaient donc pas ces hypothèses.

Sur chaque nœud AKS, trois Pods distincts échangent des décisions signées et des messages TCP en local au nœud. Les deux sens utilisent chacun une connexion maintenue. L’autorisation 1 est d’abord acceptée. Le journal signe le retrait 2 puis l’autorisation 3 sur la même identité. Une seule trame contient ensuite les présentations 1 et 3. Le [récepteur](../../pilot/livegen/livegen.go) contrôle l’identité, la décision et sa signature, le bail de 12 s et l’échéance de 130 ms. L’ancien état figure encore dans le journal vérifié, et le verdict explicite est `stale_generation` contre `accepted` pour la génération courante.

| Nœud | Sens relatif à la cible | Marge du bail à la fin, ms | Marge à la décision applicative, ms | Borne haute aller-retour, ms |
|---|---|---:|---:|---:|
| [0](worker0.json) | Entrée | 11 993,486 | 129,315 | 1,423 |
| 0 | Sortie | 11 993,475 | 129,429 | 0,983 |
| [1](worker1.json) | Entrée | 11 992,503 | 129,369 | 1,152 |
| 1 | Sortie | 11 992,513 | 129,505 | 0,997 |

Marges arrondies par défaut, durées maximales par excès. Le [rejeu individuel](../../pilot/livegen/replay.py) relit les événements signés des pairs, les horodatages et les identités. Le [rejeu conjoint](../../pilot/livegen/both.py) vérifie que les deux essais sont sur le même cluster et des nœuds et démarrages distincts. Les deux copies de chaque archive ont été relues avant le retrait des Pods. Les JSON sont les reçus de rejeu expurgés. Leurs empreintes et le digest de l’image permettent de reproduire le contrôle avec les archives privées.

Cette variante isole la logique de vérification de génération. Le journal Ed25519 éphémère du banc réutilise la vérification 3.2. Elle ne teste ni la durabilité lors d’un redémarrage, ni l’intégration du contrôleur au webhook, ni le blocage de paquets par eBPF. Les deux sens d’un même essai partagent le journal et le nœud. Aucun ajout aux 88 expériences.
