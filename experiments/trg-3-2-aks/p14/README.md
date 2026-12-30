# P1/P4 B — décision persistante et barrière ReplicaSet

## Portée

Cinq contre-épreuves initialement fixées, hors compteur et hors plan principal, reprennent les cas sélectionnés pour remplacement dans direct88. Le lien aux deux références de chaque cas est conservé dans le plan privé par les empreintes des archives initiale et P14fix. L'ordre est p1-long-01, p1-long-02, p1-long-04, p4-b01-default, p4-b05-sigterm. Tout nouvel essai invalide conserve son archive et fournit son identifiant à `--retry-of`. Ne pas rejouer un essai recevable.

Le profil B réutilise la source signée sur loopback, le calcul de confiance 3.1, le retrait, la réduction à zéro, la barrière ReplicaSet de P14fix et le contrôle indépendant des cinq flux API, CRI et Linux. Les profils et seuils temporels sont ceux de P14. Les enveloppes de décision 3.2 utilisent des signatures Ed25519 distinctes des signatures de preuve. Le journal externe lie la génération au digest, au périmètre et aux deux UID de l'évaluation et du Deployment.

Les processus sleep et trap historiques ne correspondent pas aux charges instrumentées que le webhook 3.1 accepte dans son namespace protégé. Cette contre-épreuve n'installe aucun webhook et ne qualifie ni l'admission de nouveaux Pods, ni une autorisation par cgroup, ni eBPF. La stratégie réseau préventive de P14 isole la cible. Une présence Linux ne mesure pas une capacité applicative. Ces cas sélectionnés sur les échecs initiaux ne permettent pas d'estimer une fréquence générale.

## Extension avant la première acquisition 3.2

Après les cinq contrôles prévus, reprendre dans cet ordre les suivis P1 longs 05, 06 et 07, soit huit contre-épreuves au total. Ces trois unités ont un remplacement Linux vérifié dans [le registre initial](https://github.com/ihsenalaya/trust-revocation-gap/blob/095bd04066c6e744f9628190c6c37ecf9c8d3b88/experiments/trg-3-1-aks/direct88/p14.csv). Pour chacune, le rendu vérifie le SHA-256 initial et le statut défavorable. Le champ prior reste nul car aucune observation P14Fix intermédiaire ne leur correspond. Les cinq autres conservent leurs deux liens. Aucun changement de binaire, de charge, de durée ni de critère. Toute autre observation de la campagne principale reste analysée dans sa série et hors de ce sous-ensemble spécifié.

## Neuvième contrôle indépendant

Après les huit positions ci-dessus, `p4-b11-grace0` reprend le bloc P4 11 avec `terminationGracePeriodSeconds=0`, la commande `sleep 3600` et le premier nœud de la liste. Cet ajout conserve l’ordre et les paramètres des huit contrôles initiaux. Consigner ce cas séparément, hors plan principal et hors du [contrôle de redémarrage](restart.md).

La ligne unique de `direct88/p14.csv` pour ce cas indique un échec strict, un remplacement et aucune lacune dans la série 3.1. Le rendu et le rejeu exigent la correspondance avec son empreinte brute SHA-256 `1384f54163018c99c81fe1c51b674e32b40aa63ffe451d38cf0de2074f11b673`. Le champ `prior` reste nul en l’absence de mesure intermédiaire P14Fix. Cette filiation ne préjuge pas du résultat 3.2.

## Contrôles hors ligne et construction

Dans ce répertoire, définir AKS31 sur la copie intacte de experiments/trg-3-1-aks et OPERATOR sur les sources originales épinglées du module. Le dossier 3.1 du contrôleur doit se trouver dans le même répertoire experiments que le présent dossier. Les comparaisons de fichiers sont strictes et exigent les octets d'origine.

```sh
python3 -I -B test_build.py --aks-root "$AKS31" "$OPERATOR"
python3 -I -B test32.py --aks-root "$AKS31" -v
python3 -I -B context.py --aks-root "$AKS31" --dest "$CONTEXTE_NEUF"
az acr build --registry "$ACR" --build-arg "REGISTRY=$REGISTRY" --image "trg/p1432:$TAG" --file Dockerfile "$CONTEXTE_NEUF"
```

Le contrôle Linux avec Go 1.27.5 compile le contrôleur 3.1 local avec le raccordement HC, la barrière et les changements 3.2. La construction ACR complète utilise en plus les sources historiques de télémétrie vérifiées par fetch.py. Les fixtures Go ont une génération initiale du Deployment déjà observée en l'absence de contrôleur de Deployment dans le faux client. Le test TestP14Fence vérifie séparément le rejet d'une génération en retard. Le contexte de construction n'inclut ni dossier de travail complet, ni clé privée. Son manifeste SHA-256 est `92a94fdf94c9b8524b32fdd2bd8b18eb95f6f5138f22feb06a93aa0c475d1f8a`. Consigner les deux empreintes du manifeste OCI produit et du binaire /trg-p5 relevé à la construction. Le modèle de charge et l'image des observateurs ne changent pas.

Les cinq tests de `test32.py` vérifient en mémoire les neuf rendus, la filiation et le profil du bloc 11, le rejet de sept altérations de preuve, le maintien d'un remplacement comme résultat défavorable et un rejeu synthétique complet. Les huit rendus antérieurs ont gardé les mêmes empreintes lors de l’ajout. Ces contrôles hors ligne n’effectuent aucune mesure AKS.

## Rendu privé par tentative

Vérifier sur la cible autorisée la vacance des objets P14, des deux nœuds, du volume et du nom de tentative. Extraire par le contexte dédié les UID de kube-system et de trg31-hc-u. Vérifier le contexte, les noms et la disponibilité des droits avant de rendre un seul lot à la fois. La lecture de la configuration de stockage provient du Pod collecteur réussi de référence, en entrée standard. Ne jamais publier le rendu.

```sh
umask 077
python3 -I -B render32.py --aks-root "$AKS31" --unit "$UNIT" --attempt "$ATTEMPT" \
  --registry "$REGISTRY" --nodes "$NODE0" "$NODE1" --image-sha "$IMAGE_HEX" \
  --operator-sha "$OPERATOR_HEX" --cluster-uid "$KUBE_SYSTEM_UID" \
  --namespace-uid "$HC_U_UID" < "$TEMPLATE_PRIVE" > "$LISTE_PRIVEE"
kubectl --context "$LAB_CONTEXT" create --dry-run=server -f "$LISTE_PRIVEE"
kubectl --context "$LAB_CONTEXT" create -f "$LISTE_PRIVEE"
```

Les identifiants de tentative commencent par v32. Le rendu crée les objets P14 habituels et trois objets préalables dans trg31-hc-a. Une ConfigMap initialisée une fois avec bootstrap=trg32/v1 porte le nom de l'essai. Le Role et le RoleBinding donnent get/update sur ce nom précis à trg-q1/q1-collector. Vérifier qu'aucune autre charge n'utilise cette identité pendant la fenêtre. La cible sans jeton se trouve dans trg31-hc-u. La clé de décision est éphémère, remise au seul processus prévu par un tube hérité. Aucun contenu de clé privée ne passe dans les variables d'environnement, les manifests ou les archives. La perte du collecteur met fin à cette tentative. L'absence de clé ne vaut jamais permission de redémarrer à partir d'une nouvelle génération 1.

## Rejeu et clôture

Les deux copies de opening.json, raw.json.gz et result.json sous `p1432/<attempt>/` sont chacune transmises sous forme de dictionnaire de noms vers les octets exacts. L'analyse reconstruit les empreintes et compare les deux copies avant d'évaluer les signatures, l'ordre des générations, les bornes du CAS, la stabilité des identités, le canal, la barrière avant chaque éviction, les UID, les CID, les PID et les cinq flux. La propriété de remplacement reste défavorable dès qu'un contre-exemple est établi, y compris si un autre suivi est censuré. Une absence de preuve ne donne jamais PASS.

```python
import audit32
args = (copy_a, copy_b, unit, attempt, operator_sha, image_sha, cluster_uid, namespace_uid, aks31)
summary = audit32.verify(*args)
receipt = audit32.receipt(*args)
teardown = audit32.cleanup(receipt, aks31)
```

Le script de clôture est du texte privé, sans exécution automatique. Il conserve la ConfigMap signée dans trg31-hc-a et retire les deux objets de droits temporaires strictement identifiés. Il réutilise les vérifications de propriété, d'UID, de resourceVersion et de lecture des deux copies du banc direct. Les deux clés publiques sont créées par le collecteur isolé et conservées dans l'archive privée. Ces signatures permettent de vérifier la cohérence interne. Sans attestation externe du collecteur elles ne prouvent pas à elles seules la provenance physique. Le temps de persistance est borné par les lectures entourant le CAS. Le marqueur de décision TRG 3.1 reste l'instant logiciel précédent. Les lectures terminales rapprochent l'état du dernier retrait signé des deux lectures du journal, de l'ancre 3.1 et du canal.
