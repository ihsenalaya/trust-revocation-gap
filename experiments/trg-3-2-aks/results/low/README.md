# Adaptive88B sur les stimuli de la paire HG 05

**Le respect de τ pour Low s'accompagne d'un dépassement de budget.** Une seule reprise sur AKS, distincte des 88, dans le régime normal à un worker, 12 artefacts et 72 s. Les deux copies relues correspondent. [Mesures et empreintes](h05.csv). La comparaison porte sur la même trace de changements, à des dates et sur des instances différentes.

| Priorité | Intervalles > 6 s avant | Avec B | Maximum avec B | Changements détectés avant ou à 10 s avec B |
|---|---:|---:|---:|---:|
| High | 0/98 | 0/100 | 3,217 s | 4/4 |
| Medium | 0/76 | 0/76 | 4,593 s | 4/4 |
| Low | 27/52 | 0/54 | 5,880 s | 4/4 |

Les 12 changements antérieurs étaient aussi détectés avant ou à 10 s. Le temps moyen restreint de détection de Medium augmente sur ce passage. Les bornes passent de 2,487–2,788 s à 3,422–3,717 s. Pour Low elles passent de 1,347–1,643 s à 1,781–2,077 s. La réduction des intervalles tardifs n'implique donc pas une détection systématiquement plus rapide.

Sur la source, 214 GET avant et 218 avec B pour un plafond de 216 sur 72 s. Une fenêtre glissante de 60 s atteint 184 contre 180 autorisés. La cadence nominale ne limite pas toutes les fenêtres réelles. Coût Kubernetes distinct de B, 872 GET et 218 PUT de statut, dont 218 lectures HTTP 404 du seul ConfigMap facultatif trustgap-fault-injection. Les 218 lectures de l'évaluation, les 218 du Deployment, les 218 de la configuration de source et les 218 écritures de statut ont reçu HTTP 200.

Le [lecteur](../../adaptive/prepare.py) contrôle la version historique 1.0 et la position source 36 de cet essai. La première lecture imposait à tort 2.2-kind à partir du rang réservé aux objets techniques. Seule la relecture a été corrigée. Le code envoyé au cluster est resté identique. Ce résultat exclut une conclusion de supériorité à coût égal.
