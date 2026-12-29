# Validation et limites de vérification

## Chaîne de conservation

Le parent Git de la branche est f803ac9fa6aae4816028e7d5d443c9cb8394bbe8. Son ZIP public complet est épinglé par SHA-256 dans [protocol.json](protocol.json). Les archives historiques 2.2 et 2.5 sont celles du parent. Références lues depuis des extractions neuves, sous Linux avec Python 3.12.16. [Avant](checks/protected-before.json) et [après](checks/protected-after.json), 3 952 fichiers du dépôt, 2 409 historiques privés, 1 823 publiés, 19 de sauvegarde et 3 d’archives concordent avec les contrôles gelés, soit 8 206/8 206. Aucun fichier inaccessible de cette liste. Même état Git du dépôt de travail. Périmètre limité à la liste accessible. Aucun document éditorial édité ou compilé. Aucun changement dans RuntimeGuard, les séries ou le contrôleur d’origine.

La branche de livraison est préparée sur une copie sans extraction des fichiers historiques. L’arbre de départ reprend exactement le parent. Un contrôle de diff exige exclusivement des ajouts dans experiments/trg-contre-audit-20261229. Les archives antérieures sont identifiées par leur empreinte, les nouveaux fichiers et les liens sont contrôlés séparément. Ni kubeconfig ni journal brut ni clé privée dans la projection.

## Contrôles effectués

| Contrôle | Constat |
|---|---|
| Référence publique 2.4 puis 2.5 | 424 tests puis 163 vérifications, suites recouvrantes. Couverture 2.5 complète, fermeture absente, code 2. |
| Référence publique 3.0 | Contrôle d’intégrité et reconstitution du registre, tables et plans conformes depuis l’archive. Retour 2, cohorte et nouvelles acquisitions incomplètes. |
| Journal P2 privé | Verrous de la chaîne, empreinte stable 2e06eda70e3fc7e44a54f6e472c5c5fc769718ae12c34d92006b0c9049684f5a. 42 rejeux valides dont deux pilotes. Une invalidité distincte et une reprise liée, 43 tentatives. Export régénéré de 51 852 sondes identique octet pour octet. |
| P1/P4 | 91 121 événements des 100 résultats, jointures par essai et sensibilité aux conflits. Test supplémentaire de falsification en mémoire de 14 résumés favorables accepté par le seul réducteur de statut 2.2. Le rejeu complet compare aussi les observations. Aucun changement de verdict. |
| P3 | Deux extractions de 164 traces exploitables, avec les 4 compléments séparés. Les 5 tentatives invalides restent au registre. Deltas des compteurs et réponses transport d’après les journaux, repères terminaux selon les reçus du rejeu natif. |
| P5 | Contrôle des empreintes et de 2 880 entrées signées avec cryptography 48.0.1. 1 440 événements et dix contrastes API de référence retrouvés. |
| RQ1 | Extraction à neuf des cinq tables d’historique identique. 63/63 entrées du manifeste concordent. Les 370 et 90 essais historiques v4/v5 restent séparés. Aucune nouvelle interrogation des sources de métadonnées. |
| Logiciel C1 | 12 tests P2, 17 P1/P4, 5 P3 et 3 du contrôle budgétaire. Huit cas de transition en mémoire et huit calculs de débit sur les sources Go. Reproduction distincte des reçus Go. Trois modes de service locaux, quatre réponses. Aucun de ces tests n’est une mesure d’efficacité de TRG sur kind. |
| Garde de terrain | Premier contrôle parent code 1 par exception de stockage, second code 2 pour les identités. L’inspection administrative C1 rend 75 par construction, sans permettre une collecte. Ce code ne signale pas une instabilité d’horloge. |

## Portée

Les empreintes prouvent la concordance des octets avec les références désignées. Les preuves de signatures privées, l’existence des événements hors des périodes observées, les décisions internes du CNI et l’identité physique ne peuvent pas être intégralement recertifiées à partir de la seule projection publique. Le lecteur public recalcule les résultats à partir de cette projection et valide les reçus et la concordance des tables. Le scénario de panne et le serveur local ont des dépendances de test séparées. Voir [REJEU.md](REJEU.md).

La [documentation Cilium des paramètres d’agent](https://docs.cilium.io/en/stable/cmdref/cilium-agent/) et [la commande de lecture de la configuration](https://docs.cilium.io/en/stable/cmdref/cilium-dbg_config/) complètent les [sources épinglées à la version observée](p2/MECANISME.md). L’état a été consulté après la campagne. Aucun réglage de l’agent n’a été changé.
