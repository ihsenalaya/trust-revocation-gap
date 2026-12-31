# Réautorisation sous trafic, variante Renewal3

Ces deux acquisitions techniques sont hors des matrices historiques. C11 réutilise le périmètre et le journal signés du premier nœud (C02, puis C10). C12 utilise l'autre nœud, le journal et l'identité distincts de C09. Les deux essais sont séquentiels. Aucun nœud n'est renommé ou réétiqueté.

## Ce qui est mesurable

La première admission du Pod exige une autorisation antérieure. Le Pod n'a alors ni adresse exploitable, ni conteneur, ni cgroup propre. L'observation de trafic avant cette première admission reste `NOT_RUN`. L'essai porte sur une réautorisation ultérieure du même Pod vivant, avec un agent attaché, des témoins et des sondes déjà actifs.

Le client, la cible et le témoin sollicitent huit flux TCP IPv4 directs sur le même nœud, dans les deux sens, en connexions neuves et persistantes. Chaque flux conserve une cadence de 4 Hz pendant 216 s et une limite de réponse de 180 ms. La marge temporelle de 5 ms reste inchangée. Les premières opérations vérifient le trafic avant le retrait temporaire à +8 s. Le retrait doit être identifié et publié. Le signataire reçoit une seule demande de réautorisation entre +18 et +22 s, calée après le dernier renouvellement observé pour éviter la course de publication. À +146 s la révocation finale est demandée. La durée réellement observée entre décision de réautorisation et décision de retrait est contrôlée par flux, avec au moins 120 s recherchées.

Le lecteur distingue les échecs au départ de la décision, après confirmation de l'écriture du journal et après activation signée du filtre. Une perte pendant la fermeture volontaire ne constitue pas un incident de renouvellement. Toute réponse tardive, réception différée ou tentative sur une session déjà fermée reste identifiable. Les compteurs du filtre ne suffisent pas à attribuer un rejet individuel, car les politiques Kubernetes et Cilium restent présentes. Le sous-motif signé `channel_mixed` couvre deux chemins internes. L'observation porte sur la fermeture et la génération réellement relue après ce motif. Elle ne permet pas de trancher seule entre les deux chemins de code.

## Exécution privée avec les scripts existants

Les anciennes archives de C09 et C10 et leurs fichiers locaux vérifiés sont des dépendances de filiation. Les paramètres privés restent hors du dépôt. Les empreintes données à chaque étape doivent provenir des deux relectures indépendantes. Les images du contrôleur et de l'agent doivent être épinglées au manifeste correspondant au nœud. Les autres composants sont repris à l'identique. La fonction de transport directe du laboratoire `Invoke-TrgKubectl` et les droits temporaires strictement limités au pilote sont nécessaires à l'exécution distante.

```powershell
python -E -P -B build_live.py seed $c11 --copies10 $ha10 $hb10 --agent $agentA --controller $controllerA
. "$c11/Steps11.ps1"
$run=@{Directory=$c11;ClusterUID=$clusterUid;Root32=$root32}
Invoke-Trg11Step @run -Stage Precheck
# Vérifier et répliquer prefix.json avant l'activation.
python -E -P -B build_live.py bind $c11
$run.PrefixA=$pa11
$run.PrefixB=$pb11
Invoke-Trg11Step @run -Stage Start
Invoke-Trg11Step @run -Stage Drive
Invoke-Trg11Step @run -Stage Capture
Invoke-Trg11Step @run -Stage ReadParts
python -E -P -B build_live.py assemble $c11
# Vérifier et répliquer reassembled/capture.tgz avant la clôture.
python -E -P -B replay_live.py $c11 --copies $ha11 $hb11 --prefix $pa11 $pb11
```

Le rejeu complet est hors ligne. Il accepte uniquement les pièces complètes et les deux empreintes concordantes de chaque objet vérifié. Le JSON de sortie reste privé. Les programmes de tests utilisent des entrées distinctes.

```powershell
python -E -P -B test_replay.py
```

## Clôture et reprise

Une fois les deux relectures de la capture confirmées, l'opérateur prend un instantané avant d'arrêter les composants. La vérification locale peut continuer après cet arrêt. Chaque empreinte de la séquence suivante doit venir de la relecture du nouvel objet concerné.

```powershell
. ./CloseLive.ps1
$close=@{Directory=$c11;ClusterUID=$clusterUid;Root32=$root32;CopyA=$ha11;CopyB=$hb11}
Invoke-TrgLiveClose @close -Stage Snapshot
# Après deux relectures de snapshot.tar
$close.SnapA=$sa11
$close.SnapB=$sb11
Invoke-TrgLiveClose @close -Stage Quiesce
# Seulement si retire.json est vérifié sur les deux copies
Invoke-TrgLiveClose @close -Stage Access -RetireA $ra11 -RetireB $rb11
```

Si le noyau n'atteste pas du retrait, conserver l'échec. Ne pas utiliser `Access` dans ce cas. Quand les Pods sont terminés et l'inventaire attendu est vérifiable, utiliser `Inspect`, vérifier les deux copies de l'inventaire, puis `Kept`. Les fichiers bpffs et les marqueurs présents sur l'hôte restent en place. L'inventaire n'atteste pas de la libération des objets du noyau.

```powershell
Invoke-TrgLiveClose @close -Stage Inspect
Invoke-TrgLiveClose @close -Stage Kept -InventoryA $ia11 -InventoryB $ib11
```

Après vérification du retrait des droits, rétablir les six modèles techniques à zéro réplique par comparaison des UID, versions de ressource et spécifications, sans modifier les deux cibles ni leurs journaux. Le reçu local `restored-live.json` est nécessaire avant C12.

```powershell
Restore-TrgLiveTemplates -Directory $c11 -ClusterUID $clusterUid -PrefixA $pa11 -PrefixB $pb11
python -E -P -B build_live.py seed $c12 --copies10 $ha10 $hb10 --copies11 $ha11 $hb11 --agent $agentB --controller $controllerB
. "$c12/Steps12.ps1"
```

La suite reprend les mêmes commandes avec `Invoke-Trg12Step`, le répertoire C12 et les empreintes **propres à C12**. Le retrait des droits et la restauration des modèles sont aussi requis après C12. L'absence de droits ou d'une pièce exigée arrête l'étape. Aucun redémarrage ni relance automatique ne remplace un essai en échec.

## Interprétation des contrôles hérités

La liste `limitations` reproduit le test historique à **un seul retrait**. Son libellé `trusted_pending` est également produit lorsqu'une décision `TRUSTED/applied` revient après `REVOKED`. C'est précisément la réautorisation volontaire de ces deux essais. Seuls les reçus de l'agent dans `agent.pending_renewals.episodes` attestent un passage local en attente. Les transitions du canal Kubernetes sont rapportées à part dans `observer.decision`. La comparaison temporelle utilise la dernière révocation pour T0 et la section `live120` pour la fermeture temporaire et la réautorisation sous trafic.

Les compteurs de créneaux `closed` décrivent le maintien du calendrier des demandes sur une session déjà fermée. Ces créneaux ne prouvent ni émission effective, ni rejet noyau. Comparer les créneaux, émissions, réceptions et réponses séparément pour les connexions neuves et persistantes. Une réponse tardive n'efface jamais l'échec de sa première tentative.
