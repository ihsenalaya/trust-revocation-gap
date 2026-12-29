# État expérimental · 29 décembre 2026 UTC

**Collecte kindnet fermée et sauvegardée. P2 partielle, qualification refusée.** Aucune collecte concurrente. Le journal de [l’export](export/status.json) est celui de la [revue sous verrou](checks/journal.sha256). Les preuves originales et les deux sauvegardes restent privées.

| Contrôle | Constat |
|---|---|
| Référence du 27 décembre | 184/420 et 190 tentatives principales |
| Kindnet | 196/196 ajoutées, 39/39 contrôles, 10/10 pilotes, 4/4 calibrations |
| P2 | 0/40, 0/2 pilotes qualifiés, 1 tentative de pilote invalide |
| Total | 380/420, aucune paire incomplète ni tentative ouverte |
| Rejeu privé | 249 résultats vérifiés avec les qualifications et les contrôles |
| Filtres | kindnet 0, P2 2, all 2, complete 2 |

Le [reçu kindnet](checks/closure-kindnet.json) confirme la vérification des 3 342 fichiers de sauvegarde, les identités système inchangées, le retrait du cluster et l’absence de volume ou de fichier d’accès résiduel. Le [point privé P2](checks/point-reprise.json) contient 3 368 fichiers vérifiés. Cette copie de sécurité ne vaut pas fermeture. La cible P2 reste en place pour la reprise sous contrôle. Le namespace du pilote a été supprimé par UID. Le fichier d’accès privé reste nécessaire à la voie P2.

## File restante

1. Requalifier l’horloge de la cible isolée existante. Les variations UTC moins temps monotone franchissent la limite P2 de 5 ms. Le premier pilote s’est arrêté avant v2. Il ne faut imputer ni blocage, ni absence d’effet. [Rapport d’incident](checks/p2-invalid.json)
2. Reprendre le pilote 01 avec lien à sa première tentative, puis exécuter le pilote 04 sans révocation. Exiger attribution indépendante, maintien des témoins, retrait par UID et restauration. La présence de Cilium et Hubble ne qualifie pas le réseau.
3. Seulement après qualification, traiter `p2-plan-01` à `p2-plan-40` dans leur ordre indépendant. Les 10 blocs prévoient 15 quarantaines intra-nœud, 15 inter-nœuds, 5 témoins intra et 5 inter. Chaque emplacement figure dans [missing.csv](export/missing.csv). Les identifiants de pilotes et de tentatives principales restent séparés par l’étape.
4. Rejouer sous verrou, authentifier les deux filtres et le journal inchangé, vérifier la sauvegarde et la propriété avant de décider de la fermeture. Aucun retrait P2 n’a été déclenché par le contrôle.

Les [tranches](etapes/tranches.csv) et les [incidents](export/invalid.csv) conservent les motifs des interruptions. Les [résultats par version](export/new-attempts.csv) préservent les premières issues et les reprises. Le code 2 signale ici une couverture incomplète. Les codes 143 observés pendant kindnet ont donné lieu à des contrôles d’horloge indépendants. Les séries ne sont jamais relancées pour améliorer leur effet.

[Rapport](RAPPORT_TRG_KIND_FR.md) · [Validation](VALIDATION.md) · [Commande de reprise](REJEU.md)

## Qualification temporelle de P2

Les fenêtres de 120, 180 et 350 s sous l’horloge Linux TSC donnent respectivement 74,152197, 57,988221 et 115,019564 ms de variation. Sur 1 163 fenêtres glissantes de 120 s formées à 250 ms, la plus petite amplitude vaut 6,640464 ms. Aucune ne respecte 5 ms. Ces fenêtres se chevauchent et ne sont pas des répétitions indépendantes. La durée de 120 s est un contrôle préventif externe. Chaque pilote conserve sa propre vérification sur sa durée effective. Le réglage du noyau partagé reste inchangé. [Mesures relatives](checks/horloges-relatives.csv)
