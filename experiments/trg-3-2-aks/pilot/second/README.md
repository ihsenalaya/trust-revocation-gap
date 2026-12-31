# C09 · Vérification indépendante sur le second nœud

Ce pilote réutilise la charge TCP et la version de renouvellement de C08. Le placement reste intra-nœud. Les deux nœuds, leurs UID et leurs identifiants de démarrage permutent ensemble. Le processus agent démarre sur le second nœud avec un compte protégé et ses chemins dédiés. Le répertoire durable du nœud doit rester compatible avec cette identité. Une collision ou une preuve incomplète interdit de reprendre un ancien journal sous une autre identité.

La protection de la cible historique reste active. Ses deux politiques sélectionnent uniquement `target`. La deuxième cible utilise le rôle réseau target, le Deployment target-b et le sélecteur trg31.io/target=target-b. Elle reçoit une nouvelle évaluation assessment-b, un nouveau journal, deux nouvelles ConfigMaps d'ancre et de décision et trois nouvelles projections de plan. La génération débute sur ce journal indépendant. Les autorités de signature et le certificat de service restent ceux du laboratoire. Cette séparation des identités ne prouve aucune indépendance des autorités.

Les trois namespaces, les Services, les six Deployments techniques et les comptes de service sont réutilisés. Aucun secret n'est lu par les scripts. Les accès temporaires conservent les mêmes verbes, ressources et sujets. Seuls changent les noms de ressources dans les autorisations ciblées. Le rôle au niveau du cluster conserve le seul accès antérieur au namespace protégé. Le webhook fermé en cas de panne reste strictement borné à ce namespace. Aucun changement de nœud, d'agent système, de CNI ni de politique historique.

## Reproduction privée

Les scripts Python lisent les fichiers originaux, leurs empreintes et les archives privées reçues du laboratoire. Les pièces émises contiennent des identifiants de laboratoire et doivent rester dans un répertoire privé neuf. Le transport direct et la relecture des deux copies relèvent de l'opérateur. Les commandes suivantes supposent le répertoire courant pilot/second, un Python doté de cryptography et les références privées épinglées.

~~~powershell
python -B test_second.py $work -v
python -B test_launch.py $work -v
python -B build.py --root $work --out $newContexts
$d08=Join-Path $work 'trg32-pilot-c-08-run'
$d09=Join-Path $work 'trg32-pilot-c-09-run'
$images=Join-Path $work 'second32-images.json'
python -B seed.py --reference $d08 --images $images --previous $a08 $b08 --out $seed
~~~

Les trois contextes control, agent et observer changent les seules références des objets de contrôle distincts. Le fichier privé des images associe ces trois clés aux références ACR par digest vérifiées dans prepare.py. Les images des sondes, de la porte initiale et du signataire ne changent pas.

Les valeurs a08 et b08 proviennent de deux relectures indépendantes de capture.tgz. En cas d'interruption de C08 avant tout changement d'état, l'absence de --previous n'est envisageable que si le contrôle confirme exactement la génération 197, son plan vide et les états de départ. Le contrôle échoue si C08 a progressé. Aucune réécriture rétroactive.

1. Après retrait des droits, des cibles et des Pods techniques C08, envoyer les fichiers indiqués par seed.py. Fixer KUBE_SYSTEM_UID depuis l'inventaire vérifié pour chaque appel. Exécuter `bash reserve.sh reserve`. Ce script vérifie deux fois le périmètre, effectue un dry-run serveur puis crée les six objets, sans Pod. Décoder la réponse base64 tar privée. Préserver created.json et idle.json. Le mode read relit une réservation déjà effectuée, uniquement avec les reçus de création conservés. Une création partielle ou une collision impose un rapprochement des UID avant toute reprise.
2. Exécuter la liaison et sauvegarder le préfixe puis relire les deux copies. Ne pas appliquer les objets obtenus avec un apply générique.

~~~powershell
python -B launch.py bind --reference $d08 --images $images --created $created --idle $idle --out $d09 --previous $a08 $b08
~~~

3. Envoyer la liste affichée sous activation. Exporter aussi PREFIX_A_SHA256 et PREFIX_B_SHA256 avec les deux empreintes du préfixe relu. Lancer `bash start.sh`. Conserver la sortie décodée dans log-start, même en cas d'erreur. Seul un retour activated de code zéro autorise la suite. Les étapes contrôlent l'intégrité de la portée antérieure, les UID, resourceVersion, l'état sans réplique, les six correctifs de template par tests CAS et dry-run, les droits temporaires, TLS, le refus par le webhook d'une admission sans propriétaire, le premier accord explicite et le rattachement au Pod réel.
4. Envoyer les pièces indiquées sous drive à partir de log-start et du rendu. Lancer `bash drive.sh`. Garder la sortie décodée dans log-drive. Le départ est fixé sur le nœud d'observation à environ 100 secondes. La mesure dure 80 secondes et la révocation est demandée à 10 secondes. Toutes les émissions restent dans les traces, y compris les échecs. Un code nul et la phase issued sont requis pour `bash capture.sh`, avec les fichiers cités dans son préambule et webhook.json. Garder la sortie dans parts/parts.jsonl. Pour chaque indice depuis zéro transmettre inventory.json, parts.jsonl et read-part.sh. Sauvegarder la sortie de `bash read-part.sh N` dans parts/N.b64 sans autre contenu.
5. Rassembler les fragments puis vérifier les deux copies de reassembled/capture.tgz. Rejouer hors cluster.

~~~powershell
python -B launch.py assemble $d09
python -B replay.py $d09 --copies $a09 $b09 --prefix $pA $pB
~~~

## Retrait et restitution

Utiliser le transport privé Invoke-TrgKubectl fourni par le pilote. Chaque paire d'empreintes est issue de deux relectures des preuves concernées. L'état mesuré et la clôture opérationnelle se vérifient séparément.

~~~powershell
. ./Close09.ps1
$x=@{Directory=$d09;ClusterUID=$clusterUid;Root32=$root32;CopyA=$a09;CopyB=$b09}
Invoke-Trg09Close @x -Stage Snapshot
# Après double relecture de reassembled/close-c09/snapshot.tar
$x.SnapA=$sA
$x.SnapB=$sB
Invoke-Trg09Close @x -Stage Quiesce
# Uniquement après retrait natif réussi et double relecture de retire.json
Invoke-Trg09Close @x -Stage Access -RetireA $rA -RetireB $rB
~~~

Si le retrait natif n'a fourni aucun reçu après la mise au repos constatée, conserver l'erreur et les pins. Exécuter Inspect puis, uniquement après confirmation par double relecture d'inventory09.json, Kept avec InventoryA et InventoryB. Cette voie retire les droits du pilote. Elle ne prouve ni le détachement du programme ni la suppression du cgroup. Le lecteur ne retire aucun pin.

Après confirmation du retrait des droits et de l'absence des Pods, envoyer restore.sh, prefix.json, stage.json et basis.json avec les mêmes trois variables que pour start. Exécuter `bash restore.sh`. La restauration rétablit uniquement les champs du template des six Deployments techniques modifiés. Elle exige deux cibles à zéro, les empreintes des modèles initiaux, le journal précédent intact, le périmètre au repos et un dry-run préalable. Une interruption partielle reste visible. Aucun retour automatique à un artefact révoqué.

Les pilotes ne comptent pas dans les 420 essais historiques. Une lacune CRI, l'absence de preuve réseau indépendante ou un incident de télémétrie reste dans le verdict. Les tests hors ligne n'établissent aucune propriété du noyau.
