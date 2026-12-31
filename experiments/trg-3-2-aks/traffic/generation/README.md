# Calibration TCP avec barrière par génération

Cette variante mesure une correction **applicative** des livraisons différées pendant un retrait réseau. Le filtre reste l'ELF 3.1 déjà qualifié pour la feuille cgroup du processus. Chaque exécution porte sur un seul nœud et trois Pods dédiés. Refaire la calibration séparément sur le deuxième nœud avec son propre reçu de qualification. Les six flux et les deux nœuds ne constituent pas douze répétitions indépendantes. Cette calibration reste hors matrice P1–P5.

## Ce qui change

Dans le [contrôle précédent](../README.md), un descripteur TCP persistant pouvait conserver des octets pendant le refus et les livrer au retour de l'autorisation. Un délai d'attente client ne prouve donc pas l'abandon de la demande par le serveur. Le contrôle présent garde les mêmes fenêtres et change trois éléments conjointement.

1. L'émetteur de laboratoire signe les trois ordres de portée locale puis 240 tickets de requête Ed25519. Chaque ticket porte sur l'empreinte de l'ordre correspondant, le flux et le numéro de créneau. La clé privée éphémère ne quitte jamais le répertoire temporaire de l'émetteur. Les tickets constituent des preuves d'origine interne au banc. Le client et la cible connaissent les ordres à l'avance. Aucun délai de détection ou de dissémination par un véritable contrôleur ne peut être déduit de ce test.
2. Chaque serveur enregistre la réception d'une trame complète, sa décision et l'exécution éventuelle d'une opération bénigne, un unique incrément. La génération n'est pas choisie par le client. Le serveur vérifie la signature, le créneau, l'autorisation courante, la génération d'acceptation du socket protégé et l'unicité de la demande. Les flux témoins restent autorisés sous les trois générations. Leur connexion longue reste ouverte.
3. La cible invalide son ancienne session entrante par fermeture TCP abortive juste après la mise à jour locale de retrait. Pour le sens sortant, le serveur témoin coopère en fermant uniquement le socket de réception de la cible à la date préengagée +2,550 s, sur la même base monotone. Il ne lit pas la map de la cible. Les émetteurs conservent les anciens descripteurs pour tester les échecs pendant le retrait, puis les retirent à l'issue de la tentative 27. Les deux sessions protégées ne peuvent reprendre qu'avec un nouveau socket au créneau 28, sous la génération 3. Un échec de cette ouverture est visible, sans reconnexion automatique.

Les contrôles négatifs rejouent les deux premiers tickets persistants de génération 1 à +6,500 s sur **de nouvelles connexions**. Un refus recevable exige l'arrivée effective au bon serveur, la vérification sous génération 3, la raison explicite « generation », aucune exécution et une réponse corrélée au demandeur avant l'échéance. Le test de génération précède le contrôle de doublon. Ces deux demandes supplémentaires sont rapportées à part. Le témoin sortant est ici un serveur conscient du protocole. Les trois modifications conjointes ne permettent pas d'attribuer le résultat à une seule d'entre elles.

## Dates et décision

| Élément | Valeur fixée |
| --- | --- |
| Départ | Première autorisation et vérification des deux liens réels, puis départ programmé 1,2 s après |
| Calendrier | 40 essais par flux, numérotés de 0 à 39, toutes les 200 ms, délai 130 ms |
| Flux | TCP IPv4 entrant, sortant et témoin, connexion neuve ou persistante dans chaque génération autorisée |
| Retrait | +2,500 s, génération 2, créneaux 13 à 27 sous refus |
| Rétablissement | +5,500 s, génération 3, créneaux 28 à 39 |
| Tolérances | Retard d'émission et d'évaluation ≤ 50 ms, dispersion UTC–monotone ≤ 5 ms, boot commun et offsets nuls |
| Bande protégée | Au moins cinq échecs consécutifs terminés sous retrait par flux protégé. Au moins cinq succès par flux ciblé de chaque côté. Témoin disponible |
| Attribution | Progression des compteurs noyau Drops, Syn et Payload sans progression de Pass, séparément par sens |

Le lecteur conserve les échecs, les réceptions en décalage, les réponses tardives et les lacunes de couverture. Les compteurs noyau sont agrégés par sens. Ils ne prouvent pas quel paquet a été rejeté. Une fermeture applicative peut notamment retirer le socket du chemin observé par le hook ingress, provoquer un RST ou un échec local. Aucune de ces conséquences ne remplace la preuve noyau. Une réception pendant le blocage reste une violation réseau même si le serveur refuse ensuite d'exécuter l'opération. Une livraison différée correctement refusée après rétablissement est consignée séparément. Une opération protégée exécutée à partir d'une génération antérieure reste un échec.

La lecture des deux liens et de la map encadre l'application locale. Les signaux de bande stable concernent l'ensemble de la variante. Ils ne mesurent ni un attachement au cgroup parent, ni un verdict d'admission Kubernetes, ni la persistance après panne de l'agent. Le contrôle de retrait ne s'applique qu'aux flux de test de cette feuille. Les identifiants de connexion sont locaux à chaque serveur. Un retour réussi sur le nouveau socket ne prouve pas une continuité de la connexion précédente.

## Reproduction privée

Même contexte de construction que [la calibration d'origine](../README.md). Utiliser uniquement le Dockerfile, main.go, traffic_test.go de ce dossier et les fichiers go.mod et go.sum non modifiés du module agent de la 3.1. Le Dockerfile prend REGISTRY comme argument. Publier sous une balise distincte de trg/traffic puis relever le digest de plateforme à utiliser pour IMAGE_DIGEST. Le digest de l'ELF dans l'image doit correspondre à celui du reçu réel de qualification du même nœud.

Définir les mêmes variables privées KUBE_SYSTEM_UID, NS_UID, NODE_UID, BOOT_ID, IMAGE_DIGEST et LEAF_RECEIPT que pour la calibration précédente. RUN est un nouvel identifiant de forme trg32-gen-a-NN ou trg32-gen-u-NN. Utiliser uniquement la cible autorisée et exécuter les deux lectures de nœud successivement. Préserver la sortie de gestion, les éventuels messages d'erreur et les octets de chaque reçu. Le transfert doit conserver tickets.json en plus des pièces historiques.

~~~bash
set -euo pipefail
umask 077
bash check.sh "$RUN" "$NODE" "$REGISTRY" dry "$NS"
rc=0
bash check.sh "$RUN" "$NODE" "$REGISTRY" execute "$NS" || rc=$?
if [[ -d $RUN ]]; then tar cf - "$RUN" | base64 -w0; echo; fi
exit "$rc"
~~~

Si le terminal limite la sortie, conserver les Pods terminés et relire le lot en privé avec recover.sh et l'action recover dans un répertoire neuf. Cette récupération n'envoie aucune sonde et ne recrée pas le code de sortie initial perdu. Vérifier les deux copies séparées et l'empreinte de SHA256SUMS obtenue par une voie de confiance avant le retrait des seuls trois Pods identifiés.

~~~bash
python3 -I -B test_replay.py
python3 -I -B replay.py "$RUN" --sha256 "$COPY_A_SHA256"
bash cleanup.sh "$RUN"
~~~

Le nettoyage vérifie COPY_A_SHA256 et COPY_B_SHA256 ainsi que les UID et les versions de ressource. Le code de retour du rejeu vaut 0 pour PASS, 1 pour FAIL ou 2 pour INCONCLUSIVE. Les champs streams portent sur les 240 créneaux. stale_challenges isole les deux rejeux. operations_including_challenges inclut les deux contrôles dans la comptabilité des réceptions, refus et opérations des serveurs. Toute sortie technique et tout identifiant privé restent hors Git. Les tests Go et Python utilisent des données synthétiques hors résultats.
