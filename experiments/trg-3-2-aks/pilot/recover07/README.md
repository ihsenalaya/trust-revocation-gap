# C07 — interruption avant activation de la cible

La tentative indépendante C07 s’est interrompue au stade `source-grant` avec le code 3. Le démarrage de l’autorité, du webhook et du contrôleur ne vaut pas autorisation de la cible. Aucun commit de nouvelle autorisation, démarrage de la cible, rattachement de l’agent ni distribution du plan de sondes n’est établi. Il s’agit d’un **incident avant mesure**. Les huit flux attendus restent sans observations recevables pour cette tentative.

## Cause et contrôles

Le contrôleur a signalé `anchor or clock mismatch`. Ce message groupe plusieurs motifs. La discordance du modèle suffit à expliquer le refus. Dans `trg31.go` le chargement calcule `SpecHash` sur la spécification de l’ATA, le sélecteur, le modèle complet de Pod et le choix Cilium. L’ancre existante est réutilisable seulement si cette liaison entière concorde, y compris les UID du Deployment et de l’ATA. L’autorisation précédente a été retirée à la génération 197 sur le premier hôte. C07 a modifié le champ `kubernetes.io/hostname` du modèle de la cible à zéro réplique pour préparer son placement sur l’autre hôte. La liaison a donc changé. L’activation s’est arrêtée devant une protection attendue. Aucune dérive d’horloge ne se déduit à elle seule de ce message.

Les pièces privées à conserver sont le préfixe journalisé signé de C06, `basis.json`, `prefix.json`, `retry.json` et l’archive de démarrage `log-start/capture.tar` de C07. Celle-ci contient notamment le statut, le précontrôle, les sept placements enregistrés, les trois projections de plan en attente, l’objet cible à zéro et les témoins d’identité des services et du webhook. Les empreintes de deux relectures de la même archive sont exigées. Le relevé `snapshot07.json` associe le préfixe aux identités des trois instances du système, aux sept modèles, au webhook et aux vingt objets RBAC. Il constitue un **constat préalable**. Une restauration effective demande son propre reçu terminal.

## Procédure réservée au superviseur du laboratoire

Depuis ce dossier, préparer une destination privée neuve. Conserver les fichiers rendus et l’archive d’entrée hors dépôt. Les deux valeurs de chaque paire d’empreintes doivent provenir de relectures indépendantes. Le transport des scripts relève du superviseur.

    python -I -B render.py --dir "$C07" --out "$RECOVER" --copies "$START_A" "$START_B"

Transmettre `scope07.json` et `withdraw07.sh`. Renseigner l’UID de contrôle du cluster et le SHA-256 du fichier de portée. Les empreintes sont exprimées en hexadécimal minuscule.

    KUBE_SYSTEM_UID="$CLUSTER" SCOPE_SHA256="$SCOPE" bash withdraw07.sh snapshot

Enregistrer l’unique ligne JSON privée en UTF-8 sans BOM terminée par LF. La sauvegarder puis la relire dans les deux copies. Transmettre en plus `snapshot07.json` pour la seconde phase.

    KUBE_SYSTEM_UID="$CLUSTER" SCOPE_SHA256="$SCOPE" SNAP_A_SHA256="$A" SNAP_B_SHA256="$B" bash withdraw07.sh restore

Cette phase compare de nouveau le relevé avant toute écriture. Elle prévoit de mettre le contrôleur à zéro en premier pour qu’il ne puisse plus accepter une nouvelle autorisation pendant le retour au placement initial. Elle arrête ensuite la source et retire la seule configuration de webhook identifiée avant d’arrêter le webhook. Après contrôle d’absence de Pods, elle rétablit les sept sélections d’hôte à zéro, sous précondition d’UID, de version, d’échelle et de placement. Elle vérifie la conservation des autres propriétés des modèles. Les liaisons de rôles puis les rôles sont retirés sous préconditions d’UID et de version conformément au relevé initial.

Le contrôle final exige de retrouver les deux politiques de retrait, l’ancre, la décision, l’ATA et le journal révoqué identiques dans leur périmètre contrôlé. Les trois projections de plan restent vides. Aucun Secret, namespace, journal, historique de ReplicaSet, droit hors relevé ou objet de l’hôte n’est supprimé. Ces opérations successives ne forment pas une transaction distribuée. Toute interruption exige un nouvel examen de l’état résiduel. Le script ne reprend pas une restauration partielle sur la foi du seul ancien relevé.

## Possibilité d’un pilote sur le deuxième hôte

Avec les binaires et le périmètre en place, le second placement ne peut pas être validé par une autre affectation de Pod. La garde de `pilot/overlay.py` vérifie la concordance du nœud avec le sélecteur de la cible. Une seconde cible dans le même namespace rencontrerait aussi les noms fixes `trg31-anchor` et `trg31-decision` déjà liés aux anciennes identités. L’admission et l’observateur de la version de référence utilisent le namespace protégé fixe.

Un nouveau pilote intégré sur le second hôte demande donc une portée préparée séparément dès sa création, avec une cible à zéro, un modèle initial épinglé à ce second hôte, un journal, une ancre, une décision et une ATA indépendants. Il faudrait vérifier l’admission, l’observation, les rôles et les lecteurs dans cette nouvelle portée. Elle n’est pas créée ici. L’identité et le retrait précédents doivent être conservés.
