# Contre-épreuves et limites de TRG dans le portage Azure

Les [observations du contre-audit](https://github.com/ihsenalaya/trust-revocation-gap/blob/124b336251f14b3e25f34b710d4a5b9691485df7/experiments/trg-contre-audit-20261229/lecture/AUDIT_FAIBLESSES_TRG_FR.md) motivent le choix des comparaisons. Elles restent rattachées à leur version. Aucune ligne historique ne compte comme résultat Azure.

| Propriété | Risque ou contre-exemple de départ | Réponse instrumentale | Preuve qui manque sur AKS |
|---|---|---|---|
| Réconciliation | 503 puis décision inchangée, homonyme hors propriété | Cibles indépendantes, nouvelles tentatives bornées, vérification de propriété, contrôle des générations | Injecter 409, 429 et 503, reprise et dérive du même objet. Contrôler chaque appel et son effet |
| Admission | Une signature valide peut coexister avec une révocation | Liaison immuable par digest et génération. Séparer verdict de signature et politique d'autorisation | Essais réels Kyverno et TRG, identité du composant ayant refusé, remplacement sur deux nœuds |
| Réseau | Succès après création de la règle dans 30 quarantaines sur 30 de la référence | Horodater décision, activation et effets séparément sur connexions neuves et persistantes | Refus corroboré par le noyau, maintien des témoins, retrait et rétablissement vérifiés. Une politique acceptée en API ne démontre aucun délai d'effet |
| Exécution | Remplaçants Linux vus dans 65 des 100 essais longs et courts du contre-audit | UID, CID, cgroup, PID et instant de naissance, processus et effets métier séparés | Échantillons API, CRI et Linux simultanés, trafic utile identifié par instance, suivi jusqu'à l'horizon |
| Charge | Écart possible entre résultat terminal et couverture à 10 s | Ordonnancement multi-artefacts, compteurs de file et requêtes horodatées | 80 identités réelles, distribution fixe, absence de pression et de dommage sur les classes faibles |
| Équité | Amélioration High confondue avec le réglage de fraîcheur et un coût déplacé vers Low | Conserver les deux fenêtres de coût et les paires par budget | Rapprocher les GET, requêtes en vol et incréments. Zéro différence détectée ne prouve aucune équivalence |
| Bascule | Une redirection peut simuler un confinement sans filtrage des instances | Références R et E, refus direct vers Pods vivants et réponse de Green | Mesurer chaque session et chaque émission, pertes et erreurs de première tentative. Aucun test de disponibilité sur le cluster |
| Reprise | Un heartbeat actif peut masquer une absence de progrès | Contrôle d’échéance externe, identité ARM vérifiée avant arrêt | Simuler la perte de l’orchestrateur puis une reprise sur le vrai cluster après scellement des preuves |

## Incidents propres à la préparation

- La première importation dans un conteneur Azure a échoué lors d'un accès direct à une source distante. Les objets ont été copiés côté Azure puis vérifiés par identifiants Git et SHA-256. Le retour initial 3 reste visible.
- L'import de la garde Terraform a signalé un écart de représentation portant sur les tags et la récurrence évaluée par ARM. L'import vérifié n'a pas écrasé la ressource. Le plan de contrôle suivant est sans changement.
- La première construction de l'agent et le premier test de configuration Blue-Green ont échoué. Les corrections concernent la disponibilité des paquets et le repérage de la variable testée, sans modifier les seuils scientifiques.
- Le plafond régional ACI a refusé la création d'un job avant exécution. Le [reçu](evidence/not-started.json) le sépare des jobs terminés. Les contrôles logiciels publiables peuvent être confiés à ACR Tasks sans identité de cluster.
- La première recette ACR sans publication d'image a passé les suites Python avant une erreur de téléchargement Terraform. Aucun succès de déploiement ne peut s'en déduire.

Le transfert des résultats de kind vers AKS reste une question ouverte. Deux machines virtuelles ne constituent aucune preuve d'indépendance des hôtes physiques sous-jacents. La distribution des images, les points d'observation du réseau géré et les horloges distinctes peuvent modifier les délais.
