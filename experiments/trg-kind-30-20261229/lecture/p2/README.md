# P2 · Rejeu 2.5 et préparation de 3.0

- [Diagnostic des connexions après création](DIAGNOSTIC.md) et [chronologie mesurée](history/timing.csv).
- [Plan, précision et limites](PLAN.md), [240 positions](design/matrix.csv) et [sensibilité de la cadence](design/sensitivity.csv).
- [Diff de conservation des journaux](archive.patch), [module d’archivage](probe_archive.py) et [tests de défaillance](test_archive.py).
- [Instrumentation des coûts](study30.py), [trafic complémentaire](traffic30.py) et [tests locaux](test_study30.py).

## Reproduire sans cluster

Sous Linux, avec Python 3.12 et GNU patch, appeler depuis ce dossier en indiquant le dossier public 2.5 qui contient son propre SHA256SUMS et le nom d’un dossier de travail neuf extérieur aux livraisons.

```sh
python3 -I -B verify30.py "$PUBLIC25" "$NOUVEAU_DOSSIER"
```

[verify30.py](verify30.py) vérifie [les empreintes locales](PINS.sha256), copie les cinq seuls fichiers Python publics épinglés de la phase d’acquisition, vérifie le diff, l’applique sans approximation et compile en mémoire. Les 18 tests d’archivage exécutent la fonction de lecture modifiée depuis son arbre syntaxique, sans charger le lanceur. Ils utilisent le véritable parseur HTTP sur des octets locaux. Le test d’arrêt brutal interrompt un processus enfant après écriture d’un préfixe. Les 14 tests d’instrumentation utilisent notamment des paires anonymes de sockets Unix. Aucune connexion IP n’est requise. Les deux ensembles de CSV sont recalculés puis comparés octet par octet. Aucun octet de la base publique n’est modifié.

Les étapes peuvent être reproduites séparément, avec des destinations neuves.

```sh
python3 -I -B apply30.py "$PUBLIC25" "$COPIE"
python3 -I -B test_archive.py "$COPIE"
python3 -I -B test_study30.py
python3 -I -B diagnostic25.py "$PUBLIC25" "$HISTORIQUE"
python3 -I -B study30.py "$HISTORIQUE" "$PLAN"
```

Le [calcul historique](diagnostic25.py) contrôle l’empreinte du manifeste 2.5 et les fichiers consommés, y compris les modules de rejeu public. Les vérifications d’identité, de séquence, d’encadrement et de statut privé restent celles de cette référence. Ces empreintes établissent la cohérence avec la base gelée. Elles ne constituent pas une signature de provenance.

## Incident 27 et modification proposée

Le reçu public 2.5 `checks/incident-27.json` identifie une erreur de décodage dans la lecture finale des journaux, après révocation et retrait. L’ancienne fonction décodait dans trois tâches parallèles et attendait un dictionnaire complet avant d’écrire le premier rôle. Une seule exception interrompait cette étape. Le rôle fautif et la cause de la ligne restent inconnus. La tentative A000029 est invalide et A000030 la référence comme prédécesseur. Aucun fichier manquant n’est reconstruit.

La nouvelle branche copie exactement le périmètre de lecture des journaux de la cible, du témoin et du client via le proxy local déjà dédié. Chaque consultation initiale ou finale reçoit un dossier numéroté. Pour chacun des trois rôles, elle crée un fichier privé exclusif, persiste les octets à mesure de leur réception et écrit un reçu distinct avec rôle, statut HTTP, longueur annoncée lorsqu’elle existe, longueur observée, horodatage, erreur de transport éventuelle et SHA-256. Un corps non JSON est conservé comme tel. Aucun suivi de redirection ni nouvel essai implicite.

La barrière entre lecture et analyse est explicite. Tous les rôles terminent la persistance avant le premier décodage JSON des corps. Le lot scellé conserve ses trois reçus. Une erreur de syntaxe produit un constat par rôle avec numéro de ligne et position du début de ligne en octets. L’analyse poursuit les autres rôles. Une ligne tronquée, un transfert incomplet, une réponse finale vide, un statut HTTP non conforme ou un défaut d’écriture interdit le verdict. Le lecteur de reprise `probe_archive.inventory` permet de recalculer la longueur et l’empreinte de tout préfixe présent après interruption, sans décoder les lignes. Le décompte des réponses reçues n’est pas une preuve de complétude du journal dans le Pod.

L’écriture utilise des fichiers sans tampon, la [synchronisation du fichier](https://docs.python.org/3/library/os.html#os.fsync) après chaque bloc et celle du répertoire lors des créations. La source et le rejeu vérifient les empreintes, les préfixes des lectures précédentes, les numéros de séquence par flux à partir de zéro, le rôle et la concordance avec les fichiers normalisés. Le résultat privé lie l’ensemble des reçus. Une interruption avant persistance ne garantit pas la récupération des octets encore en transit. La [rotation des journaux Kubernetes](https://kubernetes.io/docs/concepts/cluster-administration/logging/) peut retirer un préfixe antérieur. Tout écart vérifiable interdit la validation. Le contrôle 2.5 de la couverture, des horloges, de la continuité et du retrait reste nécessaire même si tous les JSON sont valides.

La copie appliquée sert au contrôle hors ligne du correctif. Les marqueurs de référence, l’admission et les empreintes natives de la branche 2.5 restent inchangés. Le diff ne permet donc pas de déployer le collecteur modifié comme s’il correspondait à la version scellée. La branche 3.0 complète, les adaptations de placement, les sondes additionnelles, les collecteurs de coûts et leur export doivent encore être intégrés, épinglés et qualifiés avant tout lancement autorisé. Les corps privés, UID et adresses n’appartiennent pas au dossier publiable.
