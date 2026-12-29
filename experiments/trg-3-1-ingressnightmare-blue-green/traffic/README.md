# Qualification HTTPS de continuité · banc local uniquement

Les deux couleurs du banc sont deux relais TLS écrits en Python. Il n'y a ni Ingress, ni Pod, ni API Kubernetes dans cet exercice. Les quatre contrôles ne font partie d'aucun dénominateur d'essais du cluster. Le marqueur de révocation est un jalon logique sans action de sécurité. Retirer Blue signifie maintenir l'exclusion de Blue du routage après le drainage. Les serveurs restent vivants jusqu'à la clôture des journaux.

## Contrat figé

Une exécution de suite.py prépare un certificat de test temporaire valable deux jours avec OpenSSL. Les quatre processus serveurs sont le point HTTPS stable, les relais TLS Blue et Green et un seul serveur HTTP de catalogue et de calcul d'un panier. Le panier est déterministe et sans écriture métier. Le générateur et l'orchestrateur sont deux autres processus. Chaque connexion du mode local se limite au loopback. Le client vérifie le certificat avec le nom shop.trg.invalid, y compris au second saut. Même nom dans Host. Aucun mécanisme de cache applicatif ni de réessai. Un appel défaillant est conservé.

| Condition | Durée | Requêtes principales | Témoin direct | Flux long | Commandes |
|---|---:|---:|---:|---:|---|
| blue | 110 s | 440 | 110 | 1 | aucune |
| green | 110 s | 440 | 110 | 1 | aucune |
| fault | 10 s | 40 | 10 | 0 | aucune |
| switch | 110 s | 440 | 110 | 1 | +30, +33, +45 s |

Les émissions principales sont programmées en boucle ouverte toutes les 250 ms, en alternant une nouvelle connexion TLS et une connexion réutilisable. Les requêtes réutilisables tournent sur quatre sockets, chacune créée une seule fois au premier usage. Une socket perdue n'est pas recréée. Un succès exige le contenu exact, les journaux appariés par numéro et par connexion, le bon relais et une réponse complète dans la seconde suivant l'heure prévue. Le témoin appelle le backend directement par HTTP à 1 Hz avec décalage de 125 ms. Il partage générateur, hôte et serveur d'application. L'erreur du contrôle fault est la requête W004 invalide à +4,125 s, réponse HTTP 400. La détection exige cette seule erreur et la bonne réponse d'erreur.

Le flux L000 démarre à +26 s et contient 49 battements numérotés à 250 ms d'intervalle. La première réponse et les pauses sont limitées à une seconde. Le banc suit l'ancienne connexion pendant la bascule et vérifie qu'elle reste sur Blue jusqu'au dernier battement vers +38 s. Chaque requête HTTP ordinaire utilise un nouveau saut vers le relais, même à partir d'une connexion client conservée. Le choix de couleur est linéarisé dans le journal stable, indépendamment de la date de fin de la requête. Une dernière réponse Blue peut donc suivre la bascule sans indiquer une nouvelle admission Blue.

## Commandes et rejeu

```sh
python3 -I -B -S traffic/test_traffic.py
python3 -I -B -S traffic/suite.py DOSSIER_NEUF
python3 -I -B -S traffic/verify.py DOSSIER_NEUF/logs/switch RESULTAT_NEUF --seal EMPREINTE
```

La commande suite.py démarre de vrais processus et des sockets locales. Elle réserve un dossier neuf et ne répète aucune condition. Le dossier private doit rester hors de la livraison. Le registre sequence.jsonl conserve les statuts et les SHA-256 des fichiers pins.json de chaque condition. L'empreinte doit être vérifiée par un registre indépendant pour attribuer une provenance. Les journaux append-only et chaînés détectent les lacunes et incohérences, sans protéger contre la réécriture coordonnée de toute la preuve. Le vérifieur relit les événements, recalcule les corps et contrôle l'ordre de routage sans importer le répartiteur, le générateur ou l'application. Un verdict de contrôle détecté retourne 0, un échec 1 et une preuve indéterminée 2. Le code de la commande de collecte demeure distinct.

Les temps du CSV sont en ns relatifs au départ, sauf deadline_ns qui est un délai. Les quantiles de summary.json utilisent le rang supérieur et les seuls succès. Les dénominateurs et échecs restent visibles. Le délai scheduled va de l'échéance planifiée à la fin de réponse, request part de l'émission HTTP après connexion et first_headers s'arrête aux en-têtes reçus. Les trous entre succès incluent les bords. costs.csv contient temps CPU du processus et pic RSS pendant sa vie, sans addition des pics. Une horloge monotone commune est employée sur l'hôte local. Les lectures UTC encadrées et écarts d'horloge sont diagnostiques. Ces données ne synchronisent pas des nœuds distincts.

## Interface externe et isolation

Le mode local externe est `bench.py external PRIVATE RUN_DIR switch` après `bench.py prepare PRIVATE`. L'identifiant et le départ monotone sont dans RUN_DIR/plan.json. Publier chaque jalon avec `bench.py command RUN_DIR RUN_ID SEQ ACTION`, en suivant les paires 1 revoke, 2 switch et 3 retire. Les commandes et les accusés numérotés sont publiés par création atomique sans remplacement dans commands et acks. La bascule devient visible au choix de la première requête suivant le jalon effectif. Un mauvais identifiant ou un ordre invalide bloque le routage.

Deux entrées distinctes sont prévues pour un futur déploiement autorisé après vérification du banc. Le mode pod de serve.py exige TRG31_BG_VERIFIED=1, TRG31_BG_RUN et TRG31_BG_MODE. Les seuls rôles admissibles sont backend HTTP sur 8080 et stable HTTPS sur 8443. Aucun client Kubernetes. Le répartiteur utilise exclusivement blue.trg31-bg.svc et green.trg31-bg.svc en HTTPS sur 443. Il impose une seule ClusterIP IPv4 privée par nom et le SNI shop.trg.invalid. Monter /tls/tls.crt, /tls/tls.key et /tls/ingress-ca.crt en lecture seule ainsi que /routing/commands et /routing/acks. Contrôler séparément les droits de publication. Les deux Ingress doivent relayer au même backend.trg31-bg.svc sur 8080, conserver Host et X-Trg31-Id, désactiver réessais et mise en tampon et fournir une preuve indépendante de couleur. L'absence de X-Trg31-Pool n'autorise aucune déduction de destination à partir de la seule réponse du répartiteur. Le rejeu fourni est strictement réservé au banc local. Les futures preuves Kubernetes nécessitent les journaux indépendants des Ingress, du runtime et du réseau.

