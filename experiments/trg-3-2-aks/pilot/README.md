# Pilote intégré TRG 3.2 sur AKS

Ce répertoire réalise le rendu, la liaison à la cible et les contrôles du retrait. Il ne contient aucun résultat d'acquisition. Le mode B inclut le contrôleur, l'admission et les politiques du réseau. Le mode C ajoute une barrière d'initialisation et le filtre du cgroup d'un Pod. Un remplacement a un autre UID et doit rester en attente d'une nouvelle liaison. Ce dispositif borné ne teste pas le déploiement automatique d'un agent sur tout le cluster.

## Construire et vérifier hors cluster

Le rendu relit deux sources 3.1 avec contrôle SHA-256. Les adaptations Go ne s'appliquent qu'aux copies de construction 3.2. Lancer `python3 -I -B /pilot/overlay.py guard` après la préparation du module opérateur et `python3 -I -B /pilot/overlay.py agent` après celle du module agent. Garder les tests des deux modules. Le digest du contrôle fournit `/operator32` et `/admission32`, ce dernier en point d'entrée avec l'argument par défaut `gate`. L'agent fournit `/trg-agent` et `/trg31.o`.

Exécuter depuis ce répertoire avec Python 3, cryptography, Bash 4.4+ et jq. Les tests CLI emploient une fonction en mémoire et un chemin de recherche limité, sans accès à Kubernetes.

```bash
python3 -I -B test_render.py -v
python3 -I -B test_cli.py -v
shellcheck inventory.sh attach.sh retire.sh
```

Construction de la sonde et de l'observateur dans une image commune. Le contexte plat neuf doit contenir seulement le Dockerfile et les trois modules 3.1, en LF. Le build vérifie leurs empreintes. Effectuer cette étape dans le registre du laboratoire autorisé.

```bash
set -euo pipefail
umask 077
V=../../trg-3-1-ebpf-enforcement/lecture/verifier
mkdir "$BUILD_DIR"
cp Dockerfile "$V/evidence.py" "$V/probe.py" "$V/observer.py" "$BUILD_DIR/"
az acr build --registry "$REGISTRY" --image "trg/d32-probes:$TAG" \
  --build-arg "REGISTRY=$REGISTRY.azurecr.io" "$BUILD_DIR"
```

Utiliser le digest du manifeste Linux amd64 dans le fichier JSON privé `IMAGES` avec les clés `control`, `probe` et, pour C seulement, `agent`. Un seul registre de laboratoire. Vérifier l'identité des builds, des manifestes et du runtime avant la mesure. Ne publier ni les fichiers générés ni les traces brutes.

## Conditions d'utilisation

- Contexte kubectl isolé autorisé par l'exploitant et UID de kube-system déjà identifié indépendamment. Deux nœuds distincts AKS Linux amd64 avec containerd, connus, prêts et sans pression. Kubernetes doit exposer le nom du nœud via kubernetes.io/hostname. Ne modifier aucun label de nœud.
- Les trois namespaces exclusifs sont trg31-protected pour la cible, trg31-controls pour client et témoin, trg31-system pour les services, l'observateur et le journal. Ce sont les noms des lecteurs 3.1 et du certificat. Ne réutiliser aucun namespace préexistant étranger. Interdire les autres producteurs et déploiements concurrents. Ne jamais appliquer le rendu par-dessus un autre pilote.
- ArtifactTrustAssessment trust.trustgap.io/v1alpha1 déjà installé, politiques NetworkPolicy et CiliumNetworkPolicy cilium.io/v2 effectivement prises en charge. TLS 1.3, résolution DNS et Service internes. Le webhook de validation Fail exige son propre nom libre, une configuration d'admission autorisée et se limite aux créations et modifications de Pods dans trg31-protected. Le ReplicaSet doit être issu de l'identité vérifiée par le contrôleur de validation. Les contrôles et les services restent hors de son périmètre.
- Droits de création et de lecture des objets rendus uniquement, passage à une réplique via patch conditionnel, lecture des journaux, mise à jour des trois ConfigMaps de plan, exécution de la commande de signature dans le Pod source, retrait contrôlé des seuls objets créés. Ne pas élargir le RBAC de l'opérateur. Le signataire de source n'a pas d'accès à l'API. Les clés Ed25519 de source, de journal et d'agent sont distinctes. Les secrets éphémères de chaque rendu restent dans un emplacement privé autorisé.
- Pour C, les deux Pods techniques utilisent UID 0, NET_ADMIN et BPF, sans mode privilégié, sans réseau ni PID hôte, sans socket CRI. Il faut un bpffs déjà présent et accessible uniquement dans le sous-répertoire du pilote, cgroup v2 systemd, openat2, BPF_LINK, hooks ingress et egress autorisés. Le répertoire du seul cgroup du Pod est monté en lecture seule. La racine de mountinfo, le boot, le nœud, le runtime et l'UID doivent correspondre. Une vue virtualisée non vérifiable bloque le pilote. Aucun montage plus large en repli.
- Les seules écritures hôte de C concernent les sous-répertoires propres au pilote dans /run et /sys/fs/bpf, et les reçus durables sous /var/lib/trg32/UID-du-namespace-protégé. Vérifier l'absence de conflit avec d'autres propriétaires. Le maintien de l'état local ne garantit pas sa survie à la perte d'un nœud. Répliquer et relire les deux archives avant retrait. Le Pod de maintenance accède uniquement à la liste de Pods protégés et à la lecture par nom du namespace protégé. Cette dernière requiert une ClusterRole et un binding bornés à cette lecture.

## Ordre des objets

Exemple C sur un même nœud. Choisir un identifiant neuf. Pour B, utiliser `--backend B`, un identifiant `trg32-pilot-b-NN` et omettre l'étape 16 et les commandes de l'agent. Le mode `--placement inter` place le client et l'observateur sur le second nœud. Le lecteur 3.1 rejette alors deux domaines de boot différents. Garder le résultat temporel indéterminé sans vérification indépendante des décalages entre machines.

```bash
set -euo pipefail
umask 077
export KUBE_SYSTEM_UID
test -n "$KUBE_SYSTEM_UID"
test "$(kubectl get namespace kube-system -o jsonpath='{.metadata.uid}')" = "$KUBE_SYSTEM_UID"
python3 -I -B render.py prepare --run trg32-pilot-c-01 --nodes "$NODE1" "$NODE2" \
  --backend C --action quarantine --placement intra --images "$IMAGES" --out "$DIR"
```

Après vérification de la vacance des trois namespaces, du nom trg31-guard et des droits, créer les listes dans cet ordre. Chaque création partielle requiert le rapprochement des reçus et des UID avant une autre commande. Utiliser create et enregistrer les métadonnées des objets créés sans jamais exporter les valeurs de Secret. Ne jamais appliquer globalement le répertoire.

```bash
for key in 00-scope 05-secrets 10-access 15-journal 16-maintenance 40-challenge; do
  kubectl create -f "$DIR/$key.json" -o name
done
bash inventory.sh "$DIR/settings.json" > "$DIR/inventory.json"
python3 -I -B render.py bind --dir "$DIR" --inventory "$DIR/inventory.json"
kubectl create -f "$DIR/20-services.json" -o name
for name in source webhook; do
  kubectl -n trg31-system rollout status "deployment/$name" --timeout=90s
done
```

Vérifier l'UID, le propriétaire et les endpoints du signataire et du webhook. Conserver les identifiants de création et les certificats publics. L'ordre est intentionnel. La cible a zéro réplique jusqu'à publication et confirmation d'une première décision signée.

```bash
kubectl create -f "$DIR/30-guard.json" -o name
kubectl -n trg31-system exec "$SOURCE_POD" -c source -- /admission32 issue trusted
kubectl create -f "$DIR/50-control.json" -o name
```

Attendre l'évaluation TRUSTED, la génération observée, la condition TRG31Applied, la signature du journal, la concordance UID/record des ancres et les neuf champs de la décision appliquée. Vérifier le webhook, les stratégies et les identités avant le patch. Le webhook et l'agent relisent la preuve avec fence32. Le contrôle jq de la forme du journal ne vérifie pas une signature. Dans une même session, borner la mutation par UID et resourceVersion et démarrer aussitôt la liaison C.

```bash
patch=$(kubectl -n trg31-protected get deployment target -o json | jq -ce --slurpfile i "$DIR/inventory.json" '
 select(.metadata.uid==$i[0].workload_uid and .spec.replicas==0 and .metadata.deletionTimestamp==null) |
 [{op:"test",path:"/metadata/uid",value:.metadata.uid},
  {op:"test",path:"/metadata/resourceVersion",value:.metadata.resourceVersion},
  {op:"test",path:"/spec/replicas",value:0},{op:"replace",path:"/spec/replicas",value:1}]')
kubectl -n trg31-protected patch deployment target --type=json -p "$patch"
bash attach.sh "$DIR/settings.json" "$DIR/inventory.json" "$DIR/agent-template.json" create \
  > "$DIR/agent-created.jsonl"
kubectl create -f "$DIR/60-witness.json" -o name
```

Le gabarit agent-template contient une sentinelle UNBOUND. Ne jamais le soumettre tel quel. La commande attach.sh vérifie la chaîne de propriétaires et l'init en cours, injecte le seul cgroup par UID, puis fait un dry-run serveur des deux objets avant création. Le paramètre dry s'arrête après ce dry-run. Si l'init redémarre, si une mutation modifie le placement ou si les deux objets ne sont pas conformes, archiver l'incident. Le délai de l'init est de 60 s. Une autorisation locale expire au plus tard au terme du bail de 12 s. Aucun redémarrage du cluster ne fait partie de cette procédure.

## Acquisition et interprétation

Les trois sondes et l'observateur attendent la projection du plan pendant 300 s. Utiliser le plan 3.1 de verifier/plan.py avec les quatre Pods actifs et spec.json du pilote selon les paramètres fixés avant acquisition. Le lecteur lie les UID, adresses, digest, compteurs de redémarrage, placement et commande. Choisir une date de départ laissant la marge de diffusion prévue par le plan. Reporter seulement plan.json dans les ConfigMaps trg31-probes des trois namespaces, après vérification des UID et de la valeur initiale, avec précondition resourceVersion. Vérifier la projection et le trafic initial avant la révocation. L'absence de l'une des preuves requises rend le critère associé indéterminé.

```bash
python3 -I -B "$V/plan.py" "$INPUT_PODS" "$PLAN_DIR"
# Au point prévu et après validation des témoins
kubectl -n trg31-system exec "$SOURCE_POD" -c source -- /admission32 issue revoked
```

Conserver tous les flux et les décisions depuis le démarrage, les journaux du webhook, le journal signé et ses versions, les captures indépendantes de la présence Linux et du runtime, les reçus d'application signés et les compteurs. Le plan API seul ne fournit pas runtime.jsonl. B requiert en plus les instantanés et les preuves Cilium avec provenance et identités. En C, les bornes locales d'application restent distinctes de la latence du trafic et du T0 de persistance. Ne pas confondre l'arrêt du trafic, l'état de la politique et l'arrêt du processus. Une API indisponible, une perte de trace ou une mesure non attribuable ne valide pas le confinement. L'absence de décision signée ou la perte de l'état du signataire requiert un diagnostic, sans réinitialiser le journal.

## Retrait borné

1. Arrêter les commandes d'émission. Sceller, dupliquer et relire les archives privées. Vérifier les UID du cluster, des objets et la propriété exclusive. Revenir à zéro réplique de target avec les mêmes tests UID et resourceVersion, uniquement après acquisition. Garder le webhook et le refus actifs. Vérifier les disparitions API, runtime et cgroup séparément.
2. En C, conserver le Pod de maintenance. Après la fin du Pod cible et la collecte de ses dernières preuves, arrêter uniquement le Pod agent enregistré, avec précondition UID. Attendre la fin du bail. Le plafond de vie de l'agent est de 840 s et celui du retrait de 900 s. Les deux valeurs de SHA-256 suivantes doivent être calculées sur les deux archives effectivement relues par le superviseur. Le script contrôle leur concordance, sans contacter les comptes de stockage.

```bash
export COPY_A_SHA256 COPY_B_SHA256 KUBE_SYSTEM_UID
bash retire.sh "$DIR/settings.json" "$DIR/inventory.json" "$DIR/agent-created.jsonl"
```

3. L'agent de retrait vérifie l'absence du Pod, l'inode d'origine sans lien de répertoire, la disparition de cgroup.events, le bail, le verrou, les pins, les tags et la séparation des liens. Un refus, un journal manquant ou un délai dépassé interdit le retrait manuel des pins. Archiver le refus et préserver les répertoires. Le script ne supprime aucun objet Kubernetes.
4. Si retrait prouvé et explicitement autorisé, retirer par précondition UID les seuls objets temporaires enregistrés, d'abord les producteurs, puis le contrôleur, puis la configuration de validation avant son Service, enfin les secrets éphémères et autorisations temporaires. Vérifier les règles résiduelles et les objets non possédés. Ne supprimer aucun namespace, journal, preuve ou état persistant par cette recette. Ne jamais réutiliser l'identifiant pour contourner un retrait incomplet.
