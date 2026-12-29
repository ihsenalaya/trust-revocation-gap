# Estimation partielle à partir du relevé ARM

Le calculateur utilise uniquement Python 3.12 standard dans Azure et n’appelle aucun service. Il lit le JSON de `infra/survey.ps1` et le justificatif de `infra/finish-loss.ps1`, après vérification indépendante des preuves. Il ne provisionne, ne reprend et n’arrête aucune ressource.

## Entrées et commande

Le pilote vérifie le groupe unique de campagne et son appartenance avant le relevé. Il conserve les octets exacts et leurs empreintes dans les deux copies privées. Le relevé doit décrire un instant sans calcul actif et précéder toute nouvelle tâche de mesure. Le justificatif du test d’arrêt doit être celui de `aci-trg31-loss-01`. Le pilote établit cette attribution et fournit l’empreinte des octets exacts depuis une référence vérifiée séparément. Le fichier ne contient pas lui-même le nom de la cible. Recalculer l’empreinte depuis une copie non vérifiée à la seule fin de l’accepter rendrait le contrôle circulaire.

```bash
python3 -I -B -S metering/test_estimate.py
python3 -I -B -S metering/estimate.py "$SURVEY" \
  --stop-test "$STOP_TEST" --stop-sha256 "$STOP_HASH"
```

Le chemin du relevé peut être remplacé par `-` pour lire l’entrée standard. Les entrées sont des JSON UTF-8 d’au plus 4 Mio, éventuellement précédés d’un BOM. La sortie standard est un JSON de synthèse avec identifiants abrégés par SHA-256. Un refus entraîne le code de sortie 1 et une raison fixe. Un succès indique uniquement que le calcul partiel est exploitable. Le schéma `trg.aks.partial-metering/1` impose `estimate_only=true`, `financial_review_required=true` et `authorizes_aks=false` dans les deux cas.

## Refus avant création d’une ACI

Si un workflow supplémentaire existe après un refus ARM, ajouter **les deux** paramètres `--not-started "$NOT_STARTED" --not-started-sha256 "$NOT_STARTED_HASH"`. L’empreinte porte sur les octets exacts du justificatif expurgé et doit provenir d’un contrôle indépendant. Sans workflow excédentaire, omettre ces paramètres. Un reçu inutilisé, incomplet, en double, contradictoire ou non vérifié bloque l’estimation.

Le fichier porte les champs exacts `schema="trg.aks.not-started/1"`, `scope="dedicated ARM only"` et `entries`, liste non vide. Chaque élément doit préciser le nom du groupe non créé dans `name`, le nom associé dans `workflow` (préfixe stop-), `state="Disabled"`, `failure_utc` au format UTC du relevé, `error="ContainerGroupQuotaReached"`, `quota="StandardCores"`, les entiers positifs égaux `used` et `limit`, ainsi que `group_absent=true`, `compute_started=false` et `verified=true`. Le pilote doit avoir vérifié le refus ARM avant création, l’absence du groupe et la désactivation du workflow.

Cette justification concerne uniquement le rapprochement des workflows supplémentaires, un à un. Tous les groupes présents sont contrôlés **avant** cette étape et aucun de leurs noms ne peut apparaître dans les exceptions. L’entrée ne retire aucune durée ni aucun coût. Aucune durée artificielle n’est attribuée à une opération qui n’a jamais démarré. Les frais du plan de contrôle restent hors estimation.

## Périmètre contrôlé

- Sont exigés le contrat de portée `dedicated ARM only`, les listes complètes, des éléments non ambigus, les identifiants uniques et des heures UTC à la seconde. La preuve du groupe unique et de l’absence de pagination dépend de l’outil d’inventaire. Le JSON ne contient ni l’ID du groupe ni l’historique des ressources supprimées. Le calculateur ne peut pas les prouver indépendamment.
- Un AKS même arrêté entraîne un refus, son historique de démarrages, de nœuds et de facturation étant absent de ce schéma. Les tâches ACI, y compris les préparations identifiables, doivent avoir un état de groupe terminal, un processus terminé et une sortie cohérente. Les sources sont identifiées par SHA-256. Les tâches ACR de ce lot ont deux vCPU et des états terminaux. L’élément vide rendu par PowerShell sous la forme `["@"]` est accepté uniquement en cas d’absence d’image sur une tâche non réussie. Les échecs restent comptés.
- Chaque workflow stop associé doit être désactivé. La garde distincte `trg31-safe-stop` peut être armée ou désactivée. Son état est restitué séparément. Il ne prouve ni le succès de ses actions ni son coût.
- Pour la seule ACI du test de perte de progression, le groupe doit être Stopped, le workflow Disabled et le reçu vérifié, avec au moins deux maintiens puis demande d’arrêt 900 à 1 200 secondes après la dernière progression. L’horodatage de confirmation doit suivre ou égaler celui de la demande et précéder ou égaler celui du relevé. Si au moins une des deux bornes de processus manque, on retient toute la fenêtre dernière progression → confirmation, même si l’autre borne existe. Un état résiduel Running du processus est alors signalé séparément et ne vaut jamais permission de reprise. Le début de téléchargement de l’image, les préparations avant progression et la latence de confirmation ne peuvent pas être isolés par ce repli. C’est une approximation documentée.

## Convention de calcul

Le plafond de 72 h concerne le calcul cumulé, préparations comprises. La somme des durées ACI et ACR n’enlève pas les chevauchements. Les heures-vCPU après arrondi des demandes restent distinctes de ces heures. Le délai civil restant jusqu’au **5 janvier 2027 à 22 h UTC** est aussi distinct. Le scénario de résolution ajoute une seconde par durée, registre inclus pour la marge en dollars. Il illustre la troncature des horodatages et ne couvre pas les charges omises.

Les prix fournis pour cette estimation sont des hypothèses en USD. Les règles de [facturation ACI Linux](https://azure.microsoft.com/en-us/pricing/details/container-instances/) motivent l’arrondi de chaque demande de CPU à l’entier supérieur et de mémoire au dixième supérieur. Le champ gib du relevé reprend memoryInGB et est utilisé directement selon la convention de prix demandée. La durée accessible depuis l’état du processus ne couvre pas nécessairement le téléchargement de l’image, alors que celui-ci peut être facturé. Les [états du groupe et du processus](https://learn.microsoft.com/en-us/azure/container-instances/container-state) sont contrôlés séparément. Le calcul des [tâches ACR](https://azure.microsoft.com/en-us/pricing/details/container-registry/) suppose des agents partagés.

| Élément | Coût estimé |
|---|---|
| ACI | secondes × (0,0486 × vCPU + 0,0053 × Gio) / 3 600 |
| ACR Tasks | secondes × vCPU × 0,0001 |
| Registre | 0,1666 par jour au prorata depuis registered jusqu’au relevé puis jusqu’à l’échéance |
| Réserve privée | 2 comptes × 50 Go × 0,0192 pour 30 jours, soit 1,92 USD |

Les montants intermédiaires sont rationnels exacts. La présentation arrondit les coûts au millionième de dollar supérieur et les marges au millionième inférieur. L’addition de lignes déjà arrondies peut donc varier légèrement du total. La réserve de 30 jours n’établit ni la taille réellement occupée ni le respect de la rétention.

Les marges sur 72 h et 75 USD sont **partielles**. Les frais non renseignés restent explicitement inconnus, notamment les préparations non observées, les calculs supprimés, l’exécution du relevé, la mesure elle-même, les opérations et capacités excessives Blob ou ACR, Logic Apps, les disques conservés, le réseau, le suivi, toute charge ultérieure, la fiscalité et le change. Aucune hypothèse de coût nul n’est admise. La revue à **30 EUR** reste requise faute de facture et de taux de conversion justifiés. Même un solde partiel positif ne permet aucune admission financière.
