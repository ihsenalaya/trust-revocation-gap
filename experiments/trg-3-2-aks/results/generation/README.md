# AKS, messages TCP différés et tickets de génération

[Protocole](../../traffic/generation/README.md) · [Code testé](https://github.com/ihsenalaya/trust-revocation-gap/commit/42033bce0d16dea60e643950b5038f5ae6ed16b5) · [Référence](../TCP_FR.md) · [Comparaison par flux](comparison.csv).

| Mesure | Nœud 1 | Nœud 2 |
|---|---:|---:|
| Attachement local identifié | [Deux sens](../../kernel/trg32-leaf-a-03.json) | [Deux sens](../../kernel/trg32-leaf-b-03.json) |
| Exécution et rejeu | [PASS](trg32-gen-a-01.json) | [PASS](trg32-gen-a-02.json) |
| Créneaux observés | 240/240 | 240/240 |
| Témoin neuf ou persistant réussi | 80/80 | 80/80 |
| Tentatives protégées entièrement dans la fenêtre, sans succès | 56/56 | 56/56 |
| Messages persistants livrés après réouverture, avant → après | 30 → 0 | 30 → 0 |
| Paquets rejetés entrants / sortants | 23 / 34 | 23 / 34 |
| Incréments de passage entrants / sortants pendant le refus | 0 / 0 | 0 / 0 |
| Rejeux volontaires d’anciens tickets reçus après réouverture | 2/2 | 2/2 |
| Opérations exécutées pour ces rejeux | 0/2 | 0/2 |
| Début du refus stable depuis acceptation locale, ms | 99,31–100,00 | 99,99–100,19 |
| Première réponse de reprise depuis acceptation locale, ms | 100,81–101,33 | 99,82–100,43 |

Les intervalles de temps donnent les extrêmes observés sur les quatre flux protégés par nœud. La cadence des sondes borne la précision. Les deux prises de mesure sont intra-nœud, chacune avec deux pairs, un témoin et un filtre eBPF attaché au cgroup du processus. Les nœuds ont été renouvelés depuis les observations précédentes. Les deux copies de chaque archive ont été relues séparément avant retrait des Pods de ce test.

**Livraison et exécution.** Sur chaque nœud, les requêtes ordinaires conduisent à 180 réceptions par les serveurs et 180 opérations exécutées, dont 80 témoins. Les deux anciens tickets sont injectés séparément sur de nouvelles connexions. Les deux serveurs les reçoivent, retournent explicitement le motif de génération et n’exécutent aucune opération associée. La réception désigne le décodage côté serveur. Les compteurs de paquets mesurent autre chose. La version antérieure n’instrumentait pas l’exécution applicative, qui reste inconnue.

**Limite.** La barrière applicative, le retrait des anciens sockets et le renouvellement des connexions changent conjointement. Le serveur distant coopère en fermant le socket sortant à l’échéance fixée. Les clients ferment les anciennes connexions avant la reprise. Cette validation ne démontre ni l’abandon d’octets chez un correspondant quelconque, ni le maintien d’une connexion existante au-delà du retrait. Le programme eBPF est celui de la calibration 3.1 piloté par trois décisions locales signées. Les résultats ne qualifient ni la propagation du contrôleur 3.2 à l’agent distant, ni un rejeu du journal de production.

La commande `python3 -I -B compare.py` reproduit le CSV depuis les quatre projections. Les champs absents restent vides. Les rejouements complets exigent les archives privées et le lecteur [replay.py](../../traffic/generation/replay.py). Les deux refus de lancement initiaux avant création de Pod, pendant la libération du volume P3, restent hors dénominateur.
