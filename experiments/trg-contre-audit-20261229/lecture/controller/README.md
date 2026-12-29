# Contre-épreuve logicielle de la reprise d’une action

**Un échec de création et une décision de quarantaine peuvent coexister durablement dans les réconciliations observées.** Ce résultat porte uniquement sur les appels du code natif dans un test en mémoire. Il n'est pas compté dans P2.

## Périmètre et cause

Le [test](action_test.go) exécute le réconciliateur et l’exécuteur de production du commit 796b068, sans modification de leur source. Le client de controller-runtime, l’enregistreur d’événements et la sortie de commande pour l’identité sont simulés. Le collecteur Revocation consulte réellement le registre ConfigMap en mémoire. Aucun appel de signature ou de réseau n’est effectué. Cette entrée diffère de ControlledEvidence. Les chemins de transition et de mise en œuvre sont communs après la décision. Le contrôle sain exige d’abord TRUSTED et zéro création. Après inscription au registre, trois évaluations lisent une révocation identique. Pour rendre chaque évaluation immédiatement exigible, le test positionne LastCheckedAt en arrière dans la seule fixture, sans avancer l’horloge. Les quatre lectures et le label du Pod sont vérifiés.

Dans internal/controller/artifacttrustassessment_controller.go, lignes 306–340, Apply est dans la condition de changement d’état. En cas d’erreur un événement EnforcementFailed est émis. Le statut conserve l’action demandée et une écriture réussie peut rendre REVOKED visible. Les deux réconciliations suivantes voient le même état. Il n’existe alors aucune nouvelle tentative déclenchée par cette branche. Dans internal/enforcement/actions.go, lignes 119–158, le label est posé avant la création et AlreadyExists est accepté sans vérification de la sélection. Les [empreintes Go](native.sha256) distinguent ces sources des deux fichiers de test.

## [Reçus](recus.txt)

Chaque ligne donne le scénario, le nombre de lectures de source, de lectures révoquées, l’état, l’action, les appels Create de politique, les avertissements EnforcementFailed, la présence d’un objet homonyme et la conformité de sa sélection. La conformité exige un sélecteur unique sur le label attendu du Pod, les deux directions et zéro permission. Elle n’évalue ni les autres politiques actives ni le datapath.

| Incident injecté, un cas déterministe par cellule | Natif | [Variante de test](guard_test.go) |
|---|---|---|
| Aucun | 1 appel, règle conforme | 1 appel, règle conforme |
| Premier appel refusé 503 avant persistance | 1 appel, avertissement, règle absente | 2 appels, règle conforme |
| Homonyme visant une autre cible | 1 appel, aucun avertissement, sélection incorrecte | 1 appel, avertissement, objet intact |
| Deux refus 503 | non testé | 2 appels, avertissement, règle absente |
| Premier 503, homonyme déjà présent lors de la relecture | non testé | 1 appel, avertissement, objet intact |

L’adaptateur de test refuse une provenance incertaine et limite la reprise à une seule tentative après 503 avec lecture NotFound. Son efficacité est limitée au modèle de panne injecté. Il reste insuffisant en cas de panne prolongée, de cache obsolète ou d’acquittement perdu. Même en cas d’avertissement le champ d’action ne garantit toujours pas l’effet. Le passage à un contrôleur de production demanderait un état d’application indépendant et persistant, des contrôles d’identité à chaque reprise et un suivi des changements de population avec limites de débit. Aucune variante n’a été déployée.

Les 30 quarantaines 2.5 vérifient explicitement la création. Ces tests n’expliquent donc pas la fenêtre avec politique constatée. Ils réfutent une interprétation plus large du seul statut. Aucun taux d’incident de production n’est estimé.

## Reproduction facultative sur les sources

Exécuter `bash controller/replay.sh /chemin/vers/operator` depuis la livraison avec le module à 796b068 et les dépendances Go en cache. Go 1.27.5 sur Linux amd64 dans le contrôle effectué. Le script ne modifie que sa copie temporaire. Il ajoute au module copié la dépendance json-patch v4 déjà épinglée dans go.sum pour le client en mémoire. Il vérifie également les calculs P5. Aucun client réel, fichier d’accès ou image requis.
