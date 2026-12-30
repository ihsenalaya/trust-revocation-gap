# Rejeu des vérifications et des mesures Azure

## Pilote AP202 · incident de préqualification

~~~bash
sha256sum --quiet -c ap202/SHA256SUMS
sha256sum --quiet -c evidence/prestart-ap202/SHA256SUMS
sha256sum --quiet -c runs/ap202-20261230/SHA256SUMS
python3 -I -B ap202/check_offsets.py
~~~

Le lecteur privé déjà exécuté, `ap202/review.ps1 -Action Read`, vérifie les deux copies. Le complément `ap202/diagnose.ps1 -Action Read` relit les résultats du contrôle des mesures. L'analyse publique utilise uniquement les intervalles exportés. Aucune de ces commandes ne démarre le cluster.

## Statut persistant P2C01

Depuis la racine de l'expérience Azure, les commandes suivantes contrôlent les pièces publiques, sans identifiant Azure.

~~~bash
set -euo pipefail
sha256sum --quiet -c runs/p2c01-20261230/SHA256SUMS
node ata1/export.mjs | cmp - runs/p2c01-20261230/P2_TCP_20261230.csv
~~~

Les temps UTC de statut sont des chaînes de chiffres pour préserver les nanosecondes entières. Le [rejeu](ata1/independent.py) a contrôlé les octets et les signatures en privé. Le [diagnostic de récupération](ata1/recovery.py) recoupe les numéros aux deux extrémités, y compris les expirations. Le rendu public seul ne réauthentifie pas les preuves privées. Les scripts lisent les travaux Azure déjà exécutés, sans réinstaller la CRD ni réarmer la session.

~~~powershell
./ata1/installation.ps1
./ata1/receipt.ps1
./ata1/review.ps1 -Action Read
./ata1/windows.ps1 -Action Read
./ata1/recovery.ps1 -Action Read
~~~

## Mesures de service, sans remettre AKS en route

Les données brutes restent privées. Le [rejeu TCP](p2first/retry/independent.py) vérifie séparément les signatures, les deux copies et les numéros de requête dans Azure Automation. Le [second lecteur](p2first/retry/windows.py) rapporte aussi l’instant de réception côté serveur des requêtes dont la sonde a expiré. Il utilise uniquement le préambule commun de lecture. Il n'intervient dans aucune décision d'admission. La validation des résultats nécessite les deux copies et le rapprochement avec le reçu signé de chaque évaluation. Les résumés publics ne permettent pas de refaire une vérification privée des signatures.

Depuis le répertoire de cette expérience, sans création d’objet, un opérateur possédant le droit de lecture des tâches du laboratoire peut consulter les reçus existants.

~~~powershell
./p2first/review.ps1 -Action Read
./p2first/retry/status.ps1
./p2first/retry/receipt.ps1
./p2first/retry/review.ps1 -Action Read
./p2first/retry/windows.ps1 -Action Read
~~~

La première commande lit P2A01, les quatre suivantes P2A02. Aucun de ces appels ne déclenche de mesures. Les actions de programmation et d'exécution dans les scripts sont à usage unique et ne doivent pas être répétées. Pour Q1, consulter les [résultats HTTP](runs/q1-20261230/Q1_20261230.csv) et leurs [bornes](runs/q1-20261230/edges.json).

Le tableau P2A02 se régénère hors ligne depuis les résumés publics en utilisant Node.js et la commande suivante. Elle lit les trois fichiers JSON et les identifiants préenregistrés. Elle n'appelle aucun service et ne relance aucun essai.

~~~bash
set -euo pipefail
node p2first/retry/export.mjs | cmp - runs/p2a02-20261230/P2_TCP_20261230.csv
sha256sum --quiet -c runs/p2a02-20261230/SHA256SUMS
~~~

### Fenêtres TCP

Un succès exige la réponse vérifiée avant 180 ms. La colonne `decision_to_grant_ok` du rendu public compte ceux dont la sonde est entièrement comprise entre la fin de la décision de révocation et le début de la nouvelle évaluation de confiance. La fenêtre `patch_to_grant` débute après la réponse Kubernetes. Le critère de service du pilote utilise `patch_to_restore` qui se termine avant la requête de restauration. Ces trois fenêtres se chevauchent. Les requêtes à cheval restent dans les totaux. Une réponse relue tardivement n'annule jamais l’expiration de la requête.

Les suffixes `_lo_ns` et `_hi_ns` indiquent les bornes temporelles en nanosecondes. Les bornes de la dernière réponse avant nouvelle confiance peuvent être négatives si celle-ci précédait la décision de retrait. Les flux `in` partent du même domaine monotone que la décision. Les flux `out` partent d'un autre nœud. Leur classement par UTC est descriptif. Le relevé du serveur se trouve à l'autre extrémité et sa base figure dans `receiver_clock`. Une valeur vide ne vaut pas zéro. Un refus stable est daté au départ de la première sonde de la séquence, distinct de la fin de la cinquième. Ces instants ne donnent pas la date d'application dans le noyau.

## Rejeux de préparation antérieurs

Depuis un environnement de gestion autorisé, utiliser exclusivement la branche `experiments/trg-3-1-aks`. Les scripts de contrôle PowerShell nécessitent PowerShell 7 et une session Azure CLI sur l'abonnement de laboratoire. Le calcul de validation est effectué dans Azure Linux. Les scripts ne fournissent aucune identité par défaut à un Pod.

## Examiner l'état, sans lancer de calcul

```powershell
Set-Location experiments/trg-3-1-aks
./infra/survey.ps1
./infra/usage.ps1
./infra/check-images.ps1 -Job aci-trg31-readback-02 -Pin cbd83261af329d06926a5716e3fc67f3e5bf45ad683b3842baf4bb8a1a845137
./infra/check-results.ps1 -Run ddd
```

La commande de relecture exige les droits Entra sur les deux comptes. Elle vérifie les empreintes des contenus et le chiffrement serveur. Les SAS temporaires des logs ACR ne sont pas imprimées. Ne pas publier les sorties privées des tâches ou des API de gestion. Les résumés publics sont dans [evidence](evidence/). L'identifiant de tâche ACR est une référence de consultation dans le seul registre de campagne.

## Rejouer les tests des sources publiques sur Azure

Le lancement ci-dessous est facturé à la seconde CPU. Il est réservé à une vérification autorisée avec réserve budgétaire. Il ne modifie aucun cluster. Ne pas le confondre avec la lecture du résultat déjà acquis.

```powershell
./infra/check-public.ps1 -Revision b4adb54af6413994dc7dcf79f80de0b79b65867a
```

La [recette](infra/verification.Dockerfile) reconstruit un contexte de test isolé sans pousser une image. Elle lit le [plan Kyverno](kyverno/plan.jsonl), lance les tests d’admission, d’inventaire et de relecture, puis vérifie la configuration Terraform à partir d’archives épinglées. Le sous-processus de revue de pièces publiques doit refuser au code 3 l’admission d’un AKS faute d’un dossier privé à jour. Le parent exige explicitement que ce refus soit émis. Un retour 0 du parent valide le contrôle du refus. Il n’autorise aucun calcul.

## Reprise fonctionnelle

La [procédure d'admission](control/README.md) et les [lectures limitées](control/FACTS.md) distinguent les données régionales et l’inventaire du laboratoire. Le [module de qualification](qualification/README.md) est réservé au cluster dédié après décision. Une nouvelle recette privée exige un nom unique, une identité restreinte et sa garde activée avant démarrage. Le rôle de lecture Terraform ne suffit pas pour déployer le cluster. La décision privée doit venir d’un gestionnaire indépendant. La [procédure de stockage](STORAGE_AUDIT.md) explique les pièces qui restent à acquérir. Aucune commande automatique de destruction n'est fournie.

La vérification scientifique K1 à K4 exige un export authentifié du banc conforme à [kinfer](kinfer/README.md). En l'absence de telles traces, le seul résultat valable est NOT_RUN. Le registre de planification et les tests de refus ne sont pas des traces de trafic.

## Exercice de puissance et tests Azure indépendants

La lecture est sans relance. La [procédure](terraform/powercheck/README.md) distingue les opérations ponctuelles de la consultation. Les appels ci-dessous sont réservés au contexte de gestion du laboratoire.

~~~powershell
./terraform/powercheck/control.ps1 -Action Observe
./terraform/powercheck/inventory.ps1
./terraform/powercheck/repetitions.ps1
./infra/check-results.ps1 -Run ddr
./infra/check-results.ps1 -Run dds
./infra/check-results.ps1 -Run ddt
~~~

Recette des contrôles logiciels de cette révision, uniquement en cas de nouveau besoin de vérification. La première commande valide les deux documents déclaratifs par Terraform et le pont GitOps. La suivante vérifie les signatures de laboratoire. La dernière exécute la séquence réelle des quatre conditions de trafic en boucle locale dans la tâche. Aucune d'elles ne crée de cluster ou de ressource dans Kubernetes.

~~~powershell
./infra/test-public.ps1 -Profile bridge -Revision 1b5d91abbda378a9b18e3b98f977259c26687a08
./infra/test-public.ps1 -Profile signature -Revision 257c4bfd51ed1daacab05319832bf7ee689f6d0f
./infra/test-public.ps1 -Profile flow -Revision 257c4bfd51ed1daacab05319832bf7ee689f6d0f
~~~

Pour le rejeu de l'arrêt, la tâche ddx s'appuie uniquement sur les trois exports expurgés de l'exercice et les documents contrôlés par Terraform. [Reçu du rejeu](evidence/aks-stop-review.json). Les deux recettes privées sur données synthétiques utilisent les versions consignées dans [leur journal](evidence/private-tests.json).

~~~powershell
./infra/test-public.ps1 -Profile audit -Revision 98a03a3a76e56ea73c9308cba034f59154d1eef8
./infra/test-public.ps1 -Profile private -Revision 5ff2ccaba543f5bccb449c998c53150da004fab8
./infra/test-public.ps1 -Profile disk -Revision ad651603c41621e399eeeb011fa32e54a97bb8eb
./infra/test-public.ps1 -Profile recovery -Revision 85c110c4b95b35a3dc144c3df3a534e524e12bee
~~~

Le dernier profil vérifie le plan Terraform limité aux trois documents. Pour consulter la reprise réelle sans redémarrage, utiliser `./gitops/extension/recover.ps1 -Action Status`. Les préconditions et la règle d'exécution unique figurent dans [le contrat de reprise](gitops/extension/README.md).

## Reprise autonome de l’essai signé

Voir [la procédure de consultation](first/cloud/README.md) et le [premier arrêt sur fenêtre insuffisante](evidence/aks-restart-01.json). La commande de gestion en lecture seule est `./first/cloud/status.ps1`. Le profil précédent ne doit pas être relancé.
