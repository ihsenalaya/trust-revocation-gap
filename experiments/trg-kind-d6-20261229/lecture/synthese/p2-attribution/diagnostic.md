# P2 · Pilote 01 inter-nœuds

**Le client n’a reçu aucune réponse de la cible pendant 203 sondes consécutives. L’attribution à la règle de quarantaine reste indéterminée.** Le verdict scientifique `failed` est conservé (`REACHABILITY_LOSS`, `no_identifiable_rule`). Le pilote 04 et le plan principal restent bloqués.

Le premier essai, interrompu avant révocation avec un écart d’horloge de 49,619590 ms, reste invalide. Pour le pilote analysé, l’amplitude UTC moins temps monotone atteint 0,061566 ms sur une limite de 5 ms. Les quatre flux ont chacun cinq succès initiaux.

## Chronologie de la perte

Sur 29 lectures de la source, 4 rendent le statut de confiance initial et 25 la révocation. La première lecture révoquée est reliée à la décision, à l’étiquetage de la seule cible et au POST de création. Le même UID est suivi jusqu’au retrait avec préconditions d’UID et de version.

| Observation | Secondes depuis la révocation |
|---|---:|
| Premier GET de la version révoquée | 2,784 à 2,795 |
| Décision du contrôleur | 2,784 à 2,796 |
| Étiquetage de la cible | 2,891 à 2,922 |
| Création de la règle dans l’API | 2,915 à 2,938 |
| Fin du dernier succès avant la perte | 8,929 à 8,941 |
| Premier rejet Hubble dans la fenêtre | 9,176 à 9,187 |
| Fin du premier délai expiré | 9,356 à 9,368 |
| Fin du cinquième délai expiré consécutif | 10,356 à 10,368 |
| Retrait de la règle | 60,083 à 60,425 |

Les bornes tiennent compte de la durée du POST de révocation et de la précision des mesures. Elles sont arrondies vers l’extérieur. L’instant d’application effective de la règle reste inconnu.

## Flux HTTP et rétablissement

| Flux | Succès sur 60 s | Délais expirés | Succès après retrait | Cinquième succès consécutif après retrait (s) |
|---|---:|---:|---:|---:|
| Cible distante | 36/239 | 203 | 58/59 | 1,265 à 1,596 |
| Serveur témoin | 240/240 | 0 | 59/59 | 1,015 à 1,346 |
| Santé locale de la cible | 240/240 | 0 | 59/59 | 1,167 à 1,499 |
| Santé locale du témoin | 240/240 | 0 | 59/59 | 1,124 à 1,455 |

Seules les sondes entièrement comprises dans chaque fenêtre sont comptées. Les délais expirés représentent 84,9 % des requêtes vers la cible. La série commence à la séquence 41. Après le retrait, le client reçoit 58 réponses de la cible sur 59 sondes. Les quatre flux retrouvent cinq succès consécutifs dans les 15 s.

## Pourquoi la règle reste indéterminée

Hubble relève 408 rejets entrants `POLICY_DENIED` dans la fenêtre de 60 s. Les adresses, les ports, le trajet TCP et les horodatages rattachent 406 événements aux 203 sondes en échec, soit 2 par sonde. Les 2 autres correspondent à la séquence 244, achevée après 60 s. 4 rejets supplémentaires se situent hors fenêtre.

**Preuve directe.** Aucun de ces rejets ne porte l’UID de la règle. Les UID des pods sont rapprochés grâce aux identités surveillées. Hubble ne fournit explicitement ni l’UID du pod source ni celui du destinataire. La concordance temporelle ne permet pas de désigner la règle.

**Observation indépendante.** Les 11 échantillons de réalisation sont rejetés. Le dépôt est vide dans 4 cas (1 avant la révocation, 3 après le retrait). Les 7 autres contiennent chacun deux règles concordantes, mais le champ donnant le nom du pod manque dans l’endpoint Cilium. Aucune paire de réalisations validées n’encadre un rejet. La série exigée de cinq rejets consécutifs attribués ne peut donc pas être établie.

Le détail des obstacles provient du relevé privé complémentaire `realizations.csv`, relié aux échantillons par tentative, index et bornes de temps. Chaque échantillon compte une fois, au premier contrôle bloquant. La copie pseudonymisée ne permet pas de reconstruire indépendamment l’UID absent. Le rétablissement après retrait ne remplace pas cette preuve.
