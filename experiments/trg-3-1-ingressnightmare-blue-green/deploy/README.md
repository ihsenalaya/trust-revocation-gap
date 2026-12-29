# Déploiement réservé à un nouveau banc jetable

**Aucune cible n'est autorisée par les fichiers de cette livraison.** Le nom historique est exclu. Ne pas appliquer les objets en lot. La garde et les étapes d'initialisation servent des objectifs différents. Les images historiques ne doivent jamais être exposées. Il manque encore une validation du cycle complet sur le runtime et une instrumentation individuelle du verdict sur chaque paquet. Aucun lancement autonome des 34 positions n'est prévu avant ces contrôles.

## Deux flux et une commande

```mermaid
flowchart LR
  Client[Client de mesure] -->|HTTPS stable| P[Proxy du banc]
  P -->|443| A[Service Blue]
  P -->|443| B[Service Green]
  A --> IA[Ingress Blue]
  B --> IB[Ingress Green]
  IA -->|8080| Shop[Catalogue et panier]
  IB -->|8080| Shop
  API[API Kubernetes] -->|CREATE ou UPDATE Ingress| H{Validation Ingress}
  H -->|443 vers 8443| IA
  H -->|443 vers 8443| IB
  H -->|suspension explicite Fail| X[Service sans endpoint]
  API -->|Admission de Pods| G[Garde TRG]
  Avis[Avis signé du laboratoire] --> C[Contrôleur TRG]
  C --> T[Ancres et canaux]
  T --> G
  T --> D[Agent par worker]
  D -->|hooks cgroup de Blue| IA
  O[Observateur indépendant] -.-> P
  O -.-> T
  O -.-> D
```

Chaque couleur a sa propre IngressClass, sa classe de contrôleur, son identifiant d'élection, ses certificats et son Service de validation. Les contrôleurs n'écrivent pas le statut Ingress. Le routage vers la boutique est identique. Le chemin de validation de l'API est distinct du service HTTPS. La garde de Pods utilise le port 443 de son propre Service vers le port 8443 de son propre serveur dans le namespace système du banc. Les webhooks ciblent le seul namespace de test par son nom Kubernetes immuable.

## Conditions d'entrée

1. Obtenir l'accord pour un cluster **distinct**, fermé, dédié, sans secrets réels, volumes partagés, identité de fournisseur ou accès externe. Préparer les artefacts vérifiés en dehors du banc. Conserver les références OCI exactes et précharger tous les nœuds. Ne pas télécharger au lancement. Vérifier intégrité, CRD compatible, absence de contrôleur concurrent, une architecture linux/amd64, deux workers étiquetés exclusivement pour cet essai, restrictions CNI identiques sur les deux bras, DNS interne et refus de toute sortie vers l'extérieur. Le rendu ne crée pas cette enveloppe d'isolement.
2. Contrôler `python3 -I -B deploy/preflight.py --clock "$ESSAI/clock.jsonl"` sur le volume réel. Réserver 12 288 Mio libres avant création d'une cible Cilium, 8 192 avant installation CNI, 4 096 pour les résultats, 2 000 de mémoire et au moins 1 200 libres sur C pendant l'exécution. Inspecter le stockage physique et toutes les charges. Vérifier le domaine de chaque horloge et l'admission de chaque essai. La préqualification WSL n'est pas une preuve inter-nœuds.
3. Vérifier hors charge les privilèges minimaux, l'attachement, l'instant d'ouverture de la garde, un témoin non protégé, le crash, les deux sens et l'expiration sur un workload inoffensif. Bloquer les pilotes si la liaison au cgroup, la remise d'une décision ou la preuve individuelle du refus fait défaut. Les hooks ne doivent pas modifier les programmes, maps ou verdicts de Cilium.
4. Fournir l'identité de la cible via un dossier privé 0700. Le fichier access.json est une configuration Kubernetes mono-contexte TLS vers le serveur local dédié avec certificats éphémères uniquement. Le contrôle [lab.py](lab.py) exige un permis privé dont la SHA-256 est fournie séparément par le responsable. Ce permis est un point de confiance externe. Le contrôle local ne certifie pas seul l'isolement. Aucun exemple renseigné, jeton ou moyen de générer un permis favorable n'est livré.

## Mise en place par étapes

Créer les certificats jetables avec [pki.py](pki.py) selon [DRY.md](DRY.md). Fournir le JSON config du bras avec run, arm, blue, green, agent, bench, control et les quatre valeurs de config.json. Les trois images TRG sont les assemblages vérifiés correspondant aux rôles. Les identifiants d'exécution réellement retournés par le CRI restent obligatoires. La commande `python3 -I -B deploy/render.py "$CONFIG"` produit la liste hors ligne. Le second argument optionnel blue, suspend ou green ne rend que la configuration du webhook Ingress.

Le pilote manuel protégé accepte une étape via `python3 -I -B deploy/lab.py "$ESSAI" "$SHA_PERMIS" "$ETAPE"`. Le schéma de permis et les contrôles sont directement lisibles dans les fonctions open_lab, verify et step. Réévaluer et resceller les identités externes à mesure que le proxy et les contrôles deviennent disponibles. Si une création s'interrompt avant son reçu, suspendre pour expertise de la cible. Aucun mécanisme d'adoption par nom.

- prepare crée uniquement les objets rendus et les certificats privés approuvés. Les deux couleurs et les applications sont à zéro. Les deux Ingress internes sont préparés avant activation du service de validation. Interdire toute modification Ingress externe avant la qualification.
- guard installe la garde après vérification des deux composants système et du DaemonSet. Confirmer réellement les refus et les accords avec des requêtes bénignes. issue-prepare lie l'avis aux UID observés. Conserver le matériel privé d'émission hors cluster et installer le binaire épinglé à côté du permis. Prévoir le renouvellement des preuves toutes les quatre secondes par l'autorité, sans prolonger le drainage. Les opérations start-backend et start-proxy précèdent start-blue et, pour le scénario chaud, start-green.
- validation active le chemin Blue. Exiger une vraie prise en charge du dry-run probe-blue, et préparer séparément l'accès direct à Green. Le seul succès API n'établit pas l'identité du validateur. Le générateur [client.py](client.py) exige son propre inventaire privé des deux Services, les UID, adresses, CA et mode. Il réutilise le calendrier et les validations du générateur sur un processus client séparé. Aucun kubeconfig du poste de commande chez le client.
- À la demande de retrait, suspend ferme le chemin des écritures quand nécessaire, issue-drain adresse l'avis au contrôleur. Vérifier l'ancre persistée avant le repère route1. Pour un refus ou incident, demander issue-full immédiatement. Le sélecteur commun de l'application ne doit jamais gouverner une mutation. La durée maximale codée est 14 s et la limite protocolaire 15 s. Le témoin R ne filtre aucun paquet par ce programme.
- Pour chaque Blue vivant, exiger séparément l'observation du Service et du Pod sur la véritable interface, avec connexions nouvelles et déjà ouvertes. La phase de protection sélective doit précéder les pilotes. Le passage green-validation exige contrôle CA, SAN, route, classe et sélecteurs, puis probe-green doit être corrélé aux journaux du validateur Green. Sans cette preuve, ne pas procéder au transfert.
- route2 adresse un ordre numéroté au seul Pod proxy identifié, sur API authentifiée, et attend l'acquittement. Le proxy utilise des fichiers ordinaires publiés atomiquement sur emptyDir. Les droits d'exécution dans ce Pod doivent rester réservés au pilote sur la cible entièrement dédiée. Ce transport n'a pas été mesuré. Les temporisations de projection ConfigMap ne sont pas utilisées. Toute perte du volume ou divergence de l'incarnation impose l'arrêt et l'isolement.
- Contrôler le drainage, émettre issue-full sans attendre l'échéance absolue. route3 n'apporte aucune preuve réseau. Confirmer les deux sens sur A vivant, puis retire-blue exige sauvegarde et fin de fenêtre et ne réduit que le Deployment Blue dont l'UID, le sélecteur et l'image concordent. Vérifier CRI, Linux, refus de recréation et maintien du témoin et de Green. Ne jamais recréer A comme repli.

[La machine à états](../orchestrator/fsm.py) journalise l'état, les demandes et les preuves normalisées avec ordre, verrou et synchronisation durable. Le consommateur externe doit contrôler les accusés et déclencher les étapes. Elle ne s'auto-attribue pas un succès de collecte. Le gel du plan terrain est provisoire tant que l'adaptateur de télémétrie, les exécutions périodiques et la reprise bout en bout n'ont pas été qualifiés. Le [lecteur](../orchestrator/effects.py) reste indépendant des décisions. Les contrôles négatifs y sont essentiels.

## Retrait du banc

Le dossier [enforcer](../enforcer/README.md) décrit le retrait de chaque attachement correspondant au Pod disparu. Vérifier l'absence de charge, les pins et la sauvegarde. Ne jamais désinstaller l'agent avant ces vérifications. `python3 -I -B deploy/cleanup.py "$ESSAI" "$SHA_PERMIS" "$LOT_NEUF"` propose une liste d'objets exclusivement détenus, avec préconditions UID et version, à examiner avant toute suppression. Le script ne supprime rien. Les ancres, le matériel PKI et les namespaces demandent une vérification finale du propriétaire. Ne pas supprimer un namespace en bloc. Aucun nettoyage de cluster n'a été exécuté dans cette livraison.
