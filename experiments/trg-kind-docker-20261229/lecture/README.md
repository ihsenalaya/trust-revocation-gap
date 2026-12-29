# TRG sur kind · Contrôle Docker et admission P2

**380/420 unités, 39/39 contrôles, 14/16 qualifications.** L’installation de Docker Desktop 4.103.0 attend l’élévation Windows. Aucun nouvel essai. Les 40 emplacements de P2 et les deux pilotes restent à qualifier. Les résultats des autres séries ont été rejoués.

[Rapport](RAPPORT_TRG_KIND_FR.md) · [État et scénarios](STATUS.md) · [Rejeu](REJEU.md) · [Validation](VALIDATION.md) · [Liste des 40 lacunes](export/missing.csv)

Les [deux diagnostics de 160 s](synthese/docker/DIAGNOSTIC.md) donnent 11,482438 ms avec Docker Desktop 4.82.0, puis 0,069922 ms Docker arrêté. Les cinq sauts associés à initd dans la première séquence disparaissent dans la seconde. La cible était indisponible pendant cette dernière fenêtre. L’effet de la mise à jour et l’efficacité des quarantaines sont indéterminés.

Le [diff des instruments](diff/instruments-23.patch) et [l’avenant 2.3](v2.3/trg-kind-20261228t1329z-3b4e2d1/plans/amendment-2.3.json) conservent les entrées 2.2, le contrôleur, les plans et les seuils. Le refus du second pilote précède toute création de ressource si le premier n’a pas démontré le blocage puis la restauration. Le [journal](checks/journal.json) et les [sessions](synthese/prequalification/sessions.csv) retracent les incidents.
