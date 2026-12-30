# Vérification distincte

Le lecteur distingue l’état signé d’une décision, son application locale et la livraison observée par les deux extrémités TCP. Il ne valide pas les huit flux à partir d’une qualification réduite en mode feuille. Les mesures de la variante B suivent le [lecteur P14](../p14/audit32.py) et ne contiennent pas de reçus d’application eBPF.

## Chaîne du nœud et identité

`receipts.stream` reçoit le périmètre épinglé, le relevé d’identité du runtime, les lignes signées et le reçu de fin scellé par le lecteur. Chaque entrée garde les deux bornes UTC de réception et une double lecture du journal avec ancre concordante. L’âge maximal admis du rapport est de 2 s, avec une incertitude de 5 ms. L’échéance du droit local reste distincte. Un arrêt de journal est détectable si le lecteur indépendant en scelle le nombre d’événements et la tête attendue. La sécurité dépend de cette racine de confiance externe. Un seul journal remis par un émetteur ne prouve pas qu’aucune donnée ne manque.

`join.evaluate(cfg, identity, captures, seal, observation, pins)` reçoit les octets JSON de l’inventaire, des captures et de l’observation. Leurs empreintes et l’identité de l’observateur proviennent de l’auditeur. Les paramètres du plan fixent `n_per_flow` et `max_gap_ns`. Le vérificateur garde une limite de 64 Kio par enveloppe, charge utile et record. Un tableau de captures ou d’observations peut atteindre 64 Mio.

- Sur un segment à identité unique, le lecteur historique reste inchangé.
- Pour plusieurs Pods intercalés, l’inventaire indépendant liste les autres instances dans `identity.peers`. Chaque entrée épingle `pod_uid`, `cgroup_id`, `app_cgroup_id` et `runtime_sha256`. Les autres identités du périmètre sont communes. Le lecteur vérifie toutes les signatures, les indices, les séquences et le chaînage du nœud jusqu’au reçu final. Les compteurs sont comparés par Pod. La projection sur la cible intervient ensuite. Une ligne étrangère, une lacune, un redémarrage, un changement d’UID ou une régression des compteurs rendent la preuve insuffisante.
- La fenêtre exige des états rattachables à une décision signée. Une ligne d’initialisation de génération zéro ou un refus de secours sans lien au record ne peuvent pas servir de preuve de révocation. Une recréation de la cible impose un nouveau segment et une nouvelle vérification indépendante.

## Temps et attribution

Le retrait est lié à une génération et à `record_sha256`. T0 est l’intervalle indépendant `decision_utc`. Le marqueur interne `Decided` du record est contrôlé séparément. T2 est une écriture du noyau portant `updated=true`. La date UTC est encadrée à partir des lectures signées du même nœud et du même démarrage. Pour chaque ligne, le décalage est compris entre `utc_ns − mono_hi_ns` et `utc_ns − mono_lo_ns`. On propage les bornes extrêmes aux deux bornes monotones de l’activation. Les intervalles observé et calculé doivent se recouper. Le lecteur conserve leur enveloppe et exige que sa largeur soit au plus 5 ms. Cette opération dépend de la calibration entre machines fournie par l’observateur. Une faible dérive locale ne garantit pas cette synchronisation.

Les huit flux distinguent cible et témoin, entrée et sortie, connexion neuve et connexion établie. Pour chaque identifiant, `sent` désigne les bornes de l’envoi et `done` celles de la fin côté client. `received_at_peer` est une observation indépendante de réception rattachée à cet identifiant. Le champ facultatif `received_utc` donne ses bornes. Une réponse exige le même identifiant dans `peer_id`. Le verdict distingue les cas suivants.

- Une requête émise avec certitude après T2 et livrée pendant le refus constitue un échec, même avec timeout ou reset. Le compteur `post_activation_deliveries` englobe les trois issues. Un échec du témoin reste visible même si le journal noyau est incomplet.
- Un envoi certain avant T2 dont la livraison ou la réponse intervient après T2 reste séparé dans `inflight_deliveries_after_t2` et `inflight_replies_after_t2`. Il ne s’agit pas d’un nouvel envoi après activation.
- Une ambiguïté au voisinage d’une borne ou une preuve incomplète donne `inconclusive`, sauf en présence d’une violation établie. Une livraison avec horodatage extérieur à la couverture du journal ne peut pas être imputée au refus.
- La fenêtre de refus s’achève à la première réautorisation signée, effectivement appliquée et de génération strictement supérieure. Si elle a lieu, le lecteur attend `pins.restore_record_sha256` et `observation.restoration` avec `generation`, `record_sha256`, `activation_mono` et `active_utc`. Les compteurs de `end` doivent correspondre à la dernière observation signée du refus. Un écho est attendu par flux après la réautorisation. La fin d’un timeout ne borne pas la date de livraison. Si une réautorisation se produit et que l’horodatage de réception manque, on ne peut pas conclure sur ce paquet.

Le lecteur exige cinq sondes après activation couvrant au moins une seconde par flux, la continuité de la session établie, les SYN des connexions neuves et les compteurs d’entrée et de sortie concordants. Les compteurs sont agrégés. Ils ne désignent pas la cause du rejet de chaque paquet et ne démontrent pas un arrêt du processus.

## Vérification hors ligne

Depuis ce dossier, avec Python et la dépendance `cryptography` du lecteur historique, exécuter les suites séparément.

```sh
python3 -I -B test_receipts.py
python3 -I -B test_join.py
```

Les 8 contrôles historiques et les 26 contrôles de jointure utilisent uniquement des données de test. Ils n’apportent aucune acquisition AKS.
