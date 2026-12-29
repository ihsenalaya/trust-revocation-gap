# TRG · Attribution Cilium sur kind

**Lot expérimental 2.4 du 29 décembre 2026.** [État](STATUS.md) · [Rapport français](RAPPORT_TRG_KIND_FR.md) · [Contrats](CONTRATS.md) · [Contrôles](VALIDATION.md) · [Reproduction hors ligne](REJEU.md)

![Contrôle instrumental et pilote d’acquisition](bilan/chronologies.svg)

- [Diagnostic de la version 2.3](historique/DIAGNOSTIC.md) et [archive D6 conservée](reference/controle-trg-kind-d6.zip)
- [Contrôle instrumental 2.4](export/instrument/synthese/P2.md) et [21 vérifications](export/instrument/control.json)
- [Pilote 2.4](export/acquisition/synthese/P2.md) et [marges de fin des huit surveillances](bilan/veilles.csv)
- [Couverture par unité](bilan/coverage.csv) et [résultat du contrôle global](bilan/completion.json)
- [Diff de l’acquisition](diff/acquisition.patch) et [correctif de fin de surveillance évalué séparément](correctif/watch.patch)

Les empreintes courantes sont dans `SHA256SUMS`. La vérification renvoie 2 pour couverture partielle. Aucun verdict favorable du contrôle instrumental n'est transféré aux pilotes ou au plan principal.
