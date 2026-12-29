# Qualification du tampon sur Azure

Cet essai précède toute campagne. Il exige un PVC **neuf** de 128 Gio et une autorisation de coût couvrant **256 Gio** de Standard SSD LRS, y compris sa conservation après l’arrêt du calcul. Le disque ne peut pas être réduit par cette procédure. Aucune commande ne déploie d’elle-même les objets Kubernetes. Le pilote reste responsable de la cible, de l’autorisation, de l’exclusion des charges concurrentes et de l’arrêt du calcul. Toutes les commandes ci-dessous sont réservées à un environnement Linux privé dans Azure.

## Construction ACR

Le [contexte Git d’ACR Tasks](https://learn.microsoft.com/en-us/azure/container-registry/container-registry-tasks-overview#context-locations) est le sous-dossier `experiments/trg-3-1-aks` d’un commit complet du dépôt public. L’image Python Azure Linux de base est épinglée dans le Dockerfile, sans installation de paquets. Le build vérifie la révision fournie, Python 3.12.16, l’UID et le GID 10001, le contexte TLS par défaut et quatre suites synthétiques sans accès API. Les deux tests supplémentaires de `test_buffer.py` vérifient les droits rendus, les refus d’entrées invalides et le trajet synthétique avec un seul PATCH simulé, des refus de relecture et un refus de deuxième tentative. Les écritures de ces suites sont limitées à la mémoire de l’étape de build. Le journal de construction comprend les SHA-256 des fichiers installés. L’image ne contient ni clé ni profil CLI.

Fixer `TRG_COMMIT` au SHA Git de 40 chiffres hexadécimaux approuvé et `TRG_ACR` au nom du registre vérifié, sans domaine. Le lanceur contrôlé peut lire sur stdout le [corps DockerBuildRequest](https://learn.microsoft.com/en-us/azure/templates/microsoft.containerregistry/2025-03-01-preview/registries/taskruns#dockerbuildrequest) pour son propre appel ARM.

```bash
python3 -I -B -S bufferimage/build.py "$TRG_COMMIT" --request
python3 -I -B -S bufferimage/build.py "$TRG_COMMIT" --receipt < "$PRIVATE/acr-run.json"
```

En alternative, depuis une tâche Azure dotée d’une identité de construction et d’Azure CLI, le mode suivant vérifie le registre puis demande le [build](https://learn.microsoft.com/en-us/cli/azure/acr?view=azure-cli-latest#az-acr-build) et attend son résultat. Ne pas soumettre deux fois. L’abonnement doit être explicite dans `ARM_SUBSCRIPTION_ID` et le groupe, la région et le tag de campagne correspondent à l’amorçage. Le script ne demande aucun jeton de registre au pilote.

```bash
TRG_ACR_BUILD_COMMIT="$TRG_COMMIT" python3 -I -B -S bufferimage/build.py "$TRG_COMMIT" --build
```

La commande équivalente requiert `--file bufferimage/Dockerfile --build-arg TRG_GIT_SHA="$TRG_COMMIT" --image "trg/buffer:git-$TRG_COMMIT" --platform linux/amd64` et l’URL complète `https://github.com/ihsenalaya/trust-revocation-gap.git#<sha40>:experiments/trg-3-1-aks`. Le résultat doit annoncer une seule sortie du registre attendu avec le dépôt, le tag et le digest SHA-256 valides. Une erreur de réception impose de relire le run avant toute décision. Conserver son ID et relier le contexte effectivement soumis au digest. Le label Git et le tag d’image seuls ne prouvent pas l’origine. Employer exclusivement l’image **par digest** dans le Pod.

## Préparation et droits

Le pilote doit vérifier l’identité du cluster AKS, les deux nœuds Ready sans DiskPressure, le pilote Azure Disk CSI disponible, le droit de tirage ACR du kubelet, le namespace `trg-aks-system` et l’absence de consommateur du disque. Le mode [WaitForFirstConsumer](https://learn.microsoft.com/en-us/azure/aks/create-volume-azure-disk) laisse le PVC en attente tant que le Pod n’est pas placé. Ne pas attendre un état Bound avant la création du premier consommateur. Les valeurs de taille et de débit initiales doivent être des bornes conservatrices explicites. Le minimum calculé est le premier palier en puissances de deux supérieur ou égal à `max(64 Gio, 2 × plus grosse tranche + 3 600 × débit de pointe) / 0,70`. Si le résultat dépasse 128 Gio, ce test borné est refusé.

```bash
export TRG_GIB=128 TRG_APPROVED_MAX_GIB=256 TRG_CLAIM=trg-buffer
: "${TRG_LARGEST_BYTES:?}" "${TRG_PEAK_BPS:?}" "${TRG_IMAGE:?}" "${TRG_COMMIT:?}" "${TRG_ACR:?}"
python3 -I -B -S storage/render.py volume
python3 -I -B -S bufferimage/pod.py rbac
python3 -I -B -S bufferimage/pod.py
```

Ces rendus, dans cet ordre, donnent la classe et le PVC, les objets RBAC et un Pod unique nommé `trg-buffer-qualification`. Si le SA existe déjà, vérifier son identité et ses attributions puis choisir `rbac-existing-sa` pour ne pas le modifier. Ne pas installer le Deployment, les permissions de production ou un autre consommateur en même temps. Le mode RWO ne suffit pas à exclure un deuxième Pod sur le même nœud. La qualification emploie le seul jeton de service de l’API Kubernetes. Elle ne requiert pas la fédération Azure ni de droits sur les données Blob.

| Portée | Droit effectif nécessaire |
|---|---|
| Namespace trg-aks-system | get du seul Pod de qualification et get, patch du seul PVC trg-buffer |
| Cluster | get de la seule classe trg-standard-retain, get de PV dont le nom dynamique est découvert depuis le PVC, list des nœuds |
| Identité du contrôleur CSI | Autorisation de provisionner et d’agrandir le disque Azure géré |
| Identité séparée du pilote | Lecture ARM du seul disque pour confirmer la référence, la taille et le chiffrement SSE |

Le rendu n’accorde aucune suppression ni écriture de PV. Vérifier les droits effectifs cumulés du SA et l’absence de liaisons supplémentaires. Kubernetes autorise le PATCH au niveau de l’objet et ne limite pas le champ modifié. Seul le programme restreint l’opération à la demande de taille avec tests UID, resourceVersion et valeur antérieure. À la fin du créneau, le pilote doit retirer les deux bindings temporaires après vérification de leur propriété, avant d’utiliser le SA en production. Conserver le PVC et le PV Retain. Le profil de production `storage/deployment.yaml` ne donne aucun droit PATCH par défaut.

## Observations et limites

1. Le Pod vérifie son UID, sa révision, le digest demandé, la classe, le lien PVC/PV, le montage et deux lectures de topologie autour d’un test de 64 Kio avec fsync et relecture. Le disque doit être vierge de tout marqueur d’essai, de toute opération en cours et de toute charge réelle.
2. Le programme injecte une prévision de débit à une heure telle que l’occupation projetée atteigne 75 % de la capacité montée plus 128 Mio. Aucun volume de charge correspondant n’est écrit. La politique de production `monitor.status` sélectionne le palier suivant après vérification de la marge et du plafond. Un [PATCH réel du PVC](https://kubernetes.io/docs/concepts/storage/persistent-volumes/#expanding-persistent-volumes-claims) demande 256 Gio. Aucune écriture directe du PV. La permission logique est ensuite ramenée à zéro dans le processus. Le Pod attend jusqu’à 480 secondes, par périodes de 5 secondes hors lectures API. Le délai maximal global du Pod vaut 720 secondes. Le pilote reste tenu de l’interrompre à sa propre échéance si elle est plus courte.
3. La confirmation exige que la classe, le PVC, le PV et le disque restent identiques, que les capacités liées passent de 128 à 256 Gio, que la capacité réellement montée augmente et qu’une nouvelle écriture soit relue. Les deux petits fichiers aléatoires de chaque phase servent uniquement de sondes temporaires. Aucun remplissage du disque. L’identité de stockage ne dispose pas de `Microsoft.Compute/disks/read`. Comparer séparément `disk_key_sha256` au SHA-256 de l’ID ARM du disque en minuscules et vérifier le SKU et SSE côté Azure.
4. Le seuil de 85 % est **simulé** uniquement dans le processus sur un état fictif isolé sous `/buffer/qualification/pressure`. Les fonctions du producteur et du surveillant vérifient une acceptation initiale puis un arrêt avant tout appel Kubernetes, une tentative incomplète durable et un refus de poursuivre même après le retour à l’occupation réelle. Un autre processus Python relit le refus. Cette dernière preuve ne couvre ni le redémarrage de l’AKS ni celui d’un Pod et ne démontre aucun déclenchement du watchdog externe.
5. Le Pod `restartPolicy: Never` consigne sur stdout deux jalons puis le reçu final. Une issue incertaine impose de conserver les traces et le disque, de vérifier les UID, les marqueurs et les capacités, puis de suspendre toute nouvelle tentative automatique. Aucun nettoyage de la qualification, aucune réduction ou purge.

Le contrôle indépendant lit les trois lignes JSON brutes de ce Pod seul ou le fichier `/buffer/qualification/receipt.json` d’un succès. Il vérifie les bornes, la chronologie, les empreintes, les mesures et la séparation des injections. Il n’authentifie pas à lui seul les journaux. Conserver le reçu et la preuve de déploiement dans les deux copies distantes sous la garde du pilote.

```bash
python3 -I -B -S bufferimage/receipt.py "$TRG_COMMIT" "${TRG_IMAGE##*@}" < "$PRIVATE/pod.log"
```
