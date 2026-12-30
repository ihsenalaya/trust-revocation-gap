# Résultats TRG 3.1 dans Azure · mesure Q1

## Verdict du point de contrôle

**Un essai signé Q1 réalisé et vérifié sur AKS, hors des séries comparatives.** Le [registre](coverage.csv) sépare 898 positions du plan initial et 34 de la [comparaison Kyverno](KYVERNO_TRG_COMPARISON_FR.md). Les mesures 2.5 restent dans leur environnement d’acquisition. Ni le succès de huit builds, ni une régression logicielle réussie ne compte comme unité. Voir [état détaillé](STATUS.md), [plan](PROTOCOL_AKS.md) et [écarts avec kind](ECARTS_KIND_AKS.md).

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
5. Une Logic App distincte de la charge s'est déclenchée toutes les cinq minutes après perte volontaire de progression sur un groupe ACI. Sur quatre interventions, trois contrôles ont laissé le groupe fonctionner jusqu'au seuil. Le quatrième a envoyé l'arrêt. Entre le dernier progrès et la demande, 1 176 s se sont écoulées. L'état Stopped a été confirmé 16 s après la demande. [Reçu du test](evidence/stop-test.json). Les arrêts et reprises d'AKS sont désormais documentés dans [STATUS](STATUS.md).

6. La [qualification de signature](evidence/signatures.json) sur trois images de test approuve la clé prévue et rejette l’autre clé et l’absence de signature. Les trois tâches antérieures ayant rejeté le témoin positif sont conservées. Le profil de clé éphémère ne teste pas l’inclusion dans un journal de transparence.
7. Le [générateur HTTPS](INGRESSNIGHTMARE_FR.md) a exécuté 340 s de fenêtres de contrôle dans une tâche Azure séparée. Les 440 requêtes principales pendant la bascule ont abouti dès la première tentative, avec quatre connexions réutilisées. Le témoin fautif volontaire a été détecté dans le contrôle distinct. Aucune mesure sur les instances réelles d'Ingress.
8. Le [contrôle de campagne](evidence/gate-02.json) a refusé la voie qui utilise le backend Terraform partagé. Le rejeu a confirmé ce résultat sur les deux comptes. Un [exercice de puissance uniquement](terraform/powercheck/README.md) a ensuite été lancé sur un vrai AKS privé. Il est indépendant du backend Blob, sans Run Command ni autorisation de collecte. La [preuve d'ouverture](evidence/aks-create.json) contient les horodatages de création et les paramètres vérifiés.

## Q1 du 30 décembre 2026

[CSV de mesure](runs/q1-20261230/Q1_20261230.csv) · [Bordures des fenêtres](runs/q1-20261230/edges.json) · [Rejeu indépendant](runs/q1-20261230/independent.json) · [Réconciliation Azure](runs/q1-20261230/azure.json) · [Arrêt](evidence/aks-restart-08.json).

Un retrait signé de génération 9 entre huit évaluations TRUSTED et une réautorisation de génération 10. Les dix signatures ont été vérifiées par le moteur Go et par OpenSSL sur les deux copies concordantes. Le contrôle a relu 19 segments et 5 278 événements. Les quatre processus ont chacun fourni 481 lectures à 250 ms puis 601. L’amplitude maximale sur l’union est de 4 207 ns. Les durées ci-dessous utilisent l’horloge commune du collecteur et du client. L’instant de décision est borné par un intervalle de 25,669 ms et le PATCH par 52,245 ms. Les bornes temporelles ne constituent pas des intervalles de confiance.

| Mesure | Nouvelles connexions | Session initiale puis reconnexions |
|---|---:|---:|
| Succès avant changement, fenêtre de référence | 122/122 | 122/122 |
| Succès entièrement entre la décision et la réautorisation | 1/241 | 1/241 |
| Dernière réponse après décision, avant la réautorisation | 203,415–229,085 ms | 199,717–225,386 ms |
| Succès après PATCH et avant réautorisation | 0/240 | 0/240 |
| Succès dans les 60 s après la relecture | 0/239 | 0/239 |
| Début de la première séquence admissible depuis la décision | 699,471–725,141 ms | 699,457–725,127 ms |
| Même début depuis le PATCH | 411,414–463,659 ms | 411,400–463,645 ms |
| Confirmation depuis la décision | 1,880–1,905 s | 1,880–1,905 s |
| Première réponse de la séquence de récupération depuis le PATCH de retour | 150,655–190,907 ms | 141,043–181,294 ms |
| Témoin, fenêtre entière | 520/520 | 520/520 |

Les lignes 489 et 491 ont réussi après la décision, avant le PATCH, borné à 235,812–313,726 ms de la décision. Les observations 493 et 495, démarrées après le PATCH mais avant la fenêtre complète de relecture, expliquent l’écart entre 240 et 239. La 493 a expiré en connexion et la 495 attendait la réponse sur la session initiale. La sonde a alors fermé cette socket. Tous les essais suivants vers cette cible ont nécessité une reconnexion. La perte puis le retour du service sont observés. La survie du même socket durant toute la quarantaine n’est pas évaluée dans Q1.

Les 2 080 créneaux ont des résultats. Les fenêtres débutant avant la réautorisation excluent les échanges à cheval sur celle-ci. Le journal de 130 s inclut aussi le retour. Le verdict porte sur une unité avec adaptation de l’action par sélecteur. Aucun verdict noyau attribué, aucune généralisation à une nouvelle exécution. Le critère de 1 s des quatre flux cibles en C reste distinct. Voir le [contrat Q1](first/PROTOCOL.md).
