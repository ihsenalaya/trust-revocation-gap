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

6. La [qualification de signature](evidence/signatures.json) sur trois images de test approuve la clé prévue et rejette l’autre clé et l’absence de signature. Les trois tâches antérieures ayant rejeté le témoin positif sont conservées. Le profil de clé éphémère ne teste pas l’inclusion dans un journal de transparence.
7. Le [générateur HTTPS](INGRESSNIGHTMARE_FR.md) a exécuté 340 s de fenêtres de contrôle dans une tâche Azure séparée. Les 440 requêtes principales pendant la bascule ont abouti dès la première tentative, avec quatre connexions réutilisées. Le témoin fautif volontaire a été détecté dans le contrôle distinct. Aucune mesure sur les instances réelles d'Ingress.
8. Le [contrôle de campagne](evidence/gate-02.json) a refusé la voie qui utilise le backend Terraform partagé. Le rejeu a confirmé ce résultat sur les deux comptes. Un [exercice de puissance uniquement](terraform/powercheck/README.md) a ensuite été lancé sur un vrai AKS privé. Il est indépendant du backend Blob, sans Run Command ni autorisation de collecte. La [preuve d'ouverture](evidence/aks-create.json) contient les horodatages de création et les paramètres vérifiés.

## Prochain verrou

L’API privée doit être accessible par un gestionnaire authentifié de périmètre minimal. Les contrôles de sauvegarde exigent deux copies protégées, des accès vérifiables et la restauration depuis B. Une qualification complète exige encore la reprise après arrêt, les deux nœuds, le tampon CSI, les capteurs et les horloges. Les [risques résiduels](AUDIT_FAIBLESSES_FR.md) demeurent ouverts. Les refus d’admission et les échecs de tâches techniques restent hors du compte des verdicts scientifiques.
