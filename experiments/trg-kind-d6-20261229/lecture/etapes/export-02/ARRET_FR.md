# Arrêt du 28 décembre 2026 à 20 h 49 UTC

Revue sous verrou et filtre de voie au code 2. Le cumul rejoué atteint 215/420. Les 14 qualifications kindnet sont fermées. Les 31 nouvelles unités comprennent 18 vagues, 12 bras P5 et une observation P4 défavorable. Aucune tentative ouverte. La tranche s’est terminée au code 143, avec nettoyage par UID. Les six nouvelles paires sont complètes. Rapprochement nominal sur ces paires seulement, 432 GET contre 432 au budget 120 et 648 contre 648 au budget 180.

Les deux pilotes invalides 2.1 par collision de métadonnées sont conservés. Trois incidents principaux 2.2 doivent rester dans les analyses de première tentative.

- B16 sigterm, événement 320, liaison en état UNKNOWN avec erreur read_stat. Conserver la première confirmation à l’événement 315 et la présence API à 322 comme observations partielles. La chronologie du processus est incomplète.
- P1 long 06, passage à DEGRADED et action audit avant l’émission de v2. La preuve v1 reste inchangée. Un seul GET de source réussi et âge de preuve observé de 3,979301588 s pour le seuil de 3 s. Conserver cette transition du témoin comme anomalie. La condition de départ n’est plus satisfaite.
- P5 120-12 Adaptive, interruption au contrôle des horloges. Les horodatages du dernier relevé et du premier relevé périodique montrent un écart UTC moins monotone d’environ 123 ms, au-delà des 100 ms. Le moniteur journalise RuntimeError sans son sous-motif. Le delta suffit à interdire l’acceptation, sans certifier que ce fut la seule cause.

Les trois reprises sont techniques. Aucun contrôle ou effet défavorable n’est remplacé. Requalifier le temps et la propriété, puis utiliser le même journal et la même version. Pas de récupération destructive ni de fermeture.
