# Résultats TRG 3.1 dans Azure · préparation

## Verdict du point de contrôle

**Aucun résultat expérimental AKS.** Le [registre](coverage.csv) sépare 898 positions du plan initial et 34 de la [comparaison Kyverno](KYVERNO_TRG_COMPARISON_FR.md). Les mesures 2.5 restent dans leur environnement d’acquisition. Ni le succès de huit builds, ni une régression logicielle réussie ne compte comme unité. Voir [état détaillé](STATUS.md), [plan](PROTOCOL_AKS.md) et [écarts avec kind](ECARTS_KIND_AKS.md).

| Question | Numérateur et dénominateur de terrain | Résultat et incertitude |
|---|---|---|
| Révocation et dernière exécution | 0/10 suivis et 0/90 courts, 0/72 comparaisons d'éviction | Disparition Linux, dernière activité et refus de remplacement indéterminés |
| Protection effective | 0/40 HTTP et 0/72 comparaisons TCP | T0–T4 et maintien des sessions non mesurés. Pas de preuve d'effet eBPF |
| Charge et classes | 0/160 vagues et 0/120 bras | Débit, saturation, coût par classe et équité non mesurés |
| Fiabilité et surcharge | 0/162 positions de panne et 0/9 de coût | Délai de reprise et surcoût CPU relatif inconnus |
| Bascule | 0/20 bascules chaudes, 0/2 froides et 0/16 comparaisons nominales Kyverno | Aucune session ni transaction chronométrée. Aucune affirmation de continuité |

Le tableau isole les questions. Les témoins supplémentaires et qualifications figurent dans le registre. Il n'existe aucun bloc apparié admissible, donc aucun effet ni intervalle statistique à publier.

## Essais techniques réellement effectués

1. Azure Linux dans Azure Container Instances (ACI) a permis de relire les 26 objets sources de planification et de contrôler les deux copies. Les [tests du stockage](STORAGE_AUDIT.md) emploient des données synthétiques. Les sources Git et leur ascendance sont référencées dans [l'avenant](plans/AVENANT.md).
2. Les tâches ACR ont produit le contrôleur multi-artefacts, l'admission, l'agent et le collecteur ainsi que quatre composants de bascule. [Les huit configurations et leurs empreintes](ENVIRONMENT.lock.json) distinguent images, couches, signature et exécution. Les quatre dernières ont été relues par un processus séparé dans Azure, y compris les commandes distinctes du contrôleur et du filtre de décision.
3. [Le second job de lecture](evidence/blue-preflight.json) rapporte neuf tests de qualification réussis, une amplitude UTC moins monotone de 179 087 ns et 481 observations sur 120 000 153 226 ns dans ce job. Il reste à borner le décalage entre les deux nœuds, indépendamment de leur dérive.
4. La CLI Kyverno a accepté la référence de test correcte et rejeté les deux cas négatifs du contrôle de liaison. La signature Cosign, la remédiation sur Pods existants, le contrôle d'accès au webhook et le chemin de décision réel sont hors de ce test. [Cas historique](INGRESSNIGHTMARE_FR.md).
5. Une Logic App distincte de la charge s'est déclenchée toutes les cinq minutes après perte volontaire de progression sur un groupe ACI. Sur quatre interventions, trois contrôles ont laissé le groupe fonctionner jusqu'au seuil. Le quatrième a envoyé l'arrêt. Entre le dernier progrès et la demande, 1 176 s se sont écoulées. L'état Stopped a été confirmé 16 s après la demande. [Reçu du test](evidence/stop-test.json). La reproductibilité d’un arrêt AKS, son redémarrage et la reprise des écritures restent à vérifier.

## Prochain verrou

L'abonnement a opposé le quota régional de dix cœurs ACI au lancement de l'inventaire privé. Le refus reste archivé. Le [retrait vérifié](retire/README.md) a ensuite libéré les dix cœurs et [l’inventaire via Azure Automation](evidence/arm-read-02.json) a abouti. L'absence de droits de déploiement sur le principal de simple lecture est volontaire. Ne pas monter un compte administrateur dans une image de build. L'admission initiale exige encore les contrôles d'identité, de coût, de vacance et de retour sûr avec relecture des deux copies. La première tranche doit être réservée à l'arrêt, à la restauration et au stockage CSI. Aucun démarrage sur simple succès logiciel. Les [risques résiduels](AUDIT_FAIBLESSES_FR.md) demeurent ouverts.
