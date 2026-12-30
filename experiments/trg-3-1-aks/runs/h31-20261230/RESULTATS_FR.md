# Première paire P5 · AKS · 30 décembre 2026

**Deux bras acquis et vérifiés sur 420 positions.** La comparaison repose sur une seule paire p5v3-120-07 et ne tranche pas l'effet moyen de la stratégie. Les douze artefacts par bras partagent la même chronologie d'injection. Une unité expérimentale pour les effets appariés. Aucun intervalle de confiance entre paires calculable ici.

| Bras | Détections ≤ 10 s | GET / incréments sur 72 s | GET entre relevés | Moyenne des bornes du délai API | Signatures |
|---|---:|---:|---:|---:|---:|
| Adaptive, τ 9 s | 12/12 | 140/140 | 140 | 2,330–2,623 s | 24/24 |
| PeriodicUniform, τ 6 s | 12/12 | 144/144 | 144 | 2,728–3,022 s | 24/24 |

Les délais sont bornés depuis le POST de révocation jusqu'à la lecture de l'état. Le seuil de 10 s est descriptif. Le profil audit ne démontre ni coupure de trafic ni fin d'un processus. La colonne favorable du registre ne décrit ici que la détection complète dans la fenêtre. La différence relative symétrique de coût vaut 2,817 % pour cette paire. L'égalité de coût reste indéterminée. La tolérance de 2 % se juge au niveau agrégé après 30 paires à ce budget. Les deux réglages diffèrent.

Le bras Adaptive affecte 60 GET à High, 48 à Medium et 32 à Low. Pour Low, la moyenne des bornes est 3,387–3,683 s contre 2,642–2,932 s en Uniform. Les 36 intervalles de consultation Low mesurés dépassent strictement τ dans Adaptive. Les 156 intervalles Uniform dépassent aussi strictement leur seuil. Ces intervalles décrivent les consultations, pas des observations indépendantes. Les horizons à 5 s conservent une détection tardive Low et un intervalle High indécidable en Uniform.

Sur la vie complète des processus, 172/863 et 168/843 appels API ont renvoyé 404. Le lecteur 5 attribue les 340 réponses à des GET de la ConfigMap facultative trustgap-fault-injection. [Le contrôleur traite son absence comme une injection inactive](https://github.com/ihsenalaya/trust-revocation-gap/blob/19d3b7bb60a951c29bf20e89963715da3588b602/operator/internal/collector/faultinjection.go). Ces consultations ont un coût API réel. Zéro erreur de source dans les fenêtres, 24 décisions REVOKED liées au bon PUT et à la version observée, aucun conflit de statut. Incertitude temporelle et incertitude entre paires sont distinctes.

## Rejeu et provenance

Les deux dépôts privés concordent pour les reçus, plans, horloges, segments et fichiers. L'horloge a donné 1 612 ns sur 481 lectures et 2 464 ns sur les 1 153 lectures cumulées, dans la limite de 5 ms. Le premier lecteur a comparé deux listes de types d'empreintes classées différemment. Le second a supposé que la préparation commençait après ses propres sous-étapes. Le troisième vérifie les deux empreintes distinctes triées, l'inclusion temporelle et l'ordre du journal. Les lecteurs 4 et 5 ajoutent le diagnostic HTTP. Les trois derniers lecteurs confirment les deux bras d'origine. Aucun bras rejoué sur le terrain.

Depuis la racine AKS, contrôler `sha256sum --quiet -c runs/h31-20261230/SHA256SUMS`. Sous l'identité autorisée, consulter `& ./h31/receipt.ps1` et `& ./h31/review5.ps1 -Action Read`. Le lecteur 5 dérive du code gelé via reader5.ps1. Les archives signées restent dans Azure. La publication ne suffit pas à répéter la vérification des octets privés.

[Résultats](p5-20261230.csv) · [Détail des classes](classes.csv) · [Événements et bornes](rejeu.json) · [Reçus](collecteur.json) · [États par série](bilan.csv) · [Arrêt](puissance.json)

AKS a reçu le démarrage à 12 h 07 UTC et l'arrêt à 12 h 21 UTC. L'arrêt est confirmé à 12 h 23 min 11 s UTC, pool arrêté, aucune VM auxiliaire et aucun ACI. Aucun autre essai ou bloc comparatif comptabilisé.
