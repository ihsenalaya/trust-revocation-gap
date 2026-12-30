# TRG 3.2 sur AKS

Développement distinct de la [campagne TRG 3.1 sur 88 positions](https://github.com/ihsenalaya/trust-revocation-gap/tree/experiments/trg-3-1-aks/experiments/trg-3-1-aks/direct88). Base de code `257c97d699c872462b89d22382dfb49f6d954471`. Aucune position 3.1 n'est attribuée à 3.2.

- [Décision et admission](controller/README.md). L'autorité de décision du contrôleur signe après évaluation de la source. Le registre de génération persiste hors du namespace des charges.
- [Agent](agent/README.md). L'agent relie le cgroup du Pod et celui du conteneur à l'autorisation et au journal. Le retrait persiste. Les deux constructions Linux et les tests logiciels ne prouvent pas le comportement dans le noyau AKS.
- [Qualification noyau](kernel/README.md). Deux contrôles indépendants prévus, un par nœud. Aucune conclusion réseau à partir des seuls attachements.

## Origine et périmètre

La branche publique [RuntimeGuard](https://github.com/ihsenalaya/runtimeguard/tree/0692cde338d7b581f6e80d60eb7f8129573cd0d9/experiments/RQ4) contient des données. Aucun fichier Go, C, Rust ou Python du moteur n'y est publié à ce SHA. Réutilisation des critères observables de RQ4-UID, RQ4-REPLAY, RQ4-FRESH et RQ4-RECREATE. En particulier, conserver le refus après redémarrage, refuser une association à une ancienne identité, distinguer la fraîcheur de l'autorisation et celle du rapport, garder la preuve du Pod antérieur. Aucune reprise de mesures ou prétention de réutilisation binaire.

## Dénominateurs distincts

| Volet | Prévu | État |
|---|---:|---|
| Contre-épreuves P1/P4 B | 8 + 1 | NOT_RUN |
| Connexions TCP avec C | Hors matrice | NOT_RUN |
| NeuVector et TRG | 16 bras | NOT_RUN |
| IngressNightmare | 2 pilotes | NOT_RUN, isolation du banc historique non démontrée |

Les huit cas P1/P4 ciblés sont les suivis longs 01, 02, 04, 05, 06 et 07, B01 default et B05 sigterm. Le contre-exemple B11 grace0 sert de contrôle indépendant supplémentaire. Cette série renseigne ces cas sélectionnés, sans estimer la fréquence générale des remplacements. B désigne le contrôleur sans filtre noyau TRG. L'absence API, l'état du dernier processus, la perte de joignabilité et l'attribution du filtrage se vérifient séparément.
