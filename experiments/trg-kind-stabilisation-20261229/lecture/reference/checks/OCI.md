# Identité OCI et préparation des workers

## Contrôle effectué

Le contrôle lit l’archive de référence et le BusyBox présent sur le socket Docker local par `image inspect` et `image save`. Aucun registre n’a été consulté. Le programme vérifie le contenu des fichiers en mémoire, sans extraction sur disque. Un chemin inattendu, un lien, un doublon, une taille erronée ou une divergence de somme provoque un échec.

| Objet vérifié | SHA-256 |
|---|---|
| Index BusyBox | `73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662` |
| Manifeste Linux amd64 | `b7f3d86d6e84fc17718c48bcde1450807faa2d56704205c697b4bd5df7b9e29f` |
| Configuration BusyBox | `b116e155074440ffd9e449559433feb4cd2341eb3554b1da1c638c976e56451d` |
| Couche gzip commune | `034d6572bf287fa79604fee9be062f0683809ae3a3685bc7b0e17bd1c48c50e8` |
| Couche décompressée, diff_id | `97e4ece8f8a4d01b66df2c55c1f1e8a2860597b54dffbbc0df2f9942062cb34d` |
| Archive des 80 variantes | `5ea7f24e0e67287a961f99007994dfc70456e0d97a957df31f733010d1fae7f6` |

Les 80 manifestes et leurs 80 configurations distinctes reproduisent exactement et dans le même ordre les références de décembre. Chaque configuration diffère du BusyBox local uniquement par les étiquettes prévues. Les étiquettes immuables de l’image portent donc encore l’identifiant historique. Les ressources Kubernetes vivantes doivent porter l’identifiant de la campagne courante. Une réécriture des étiquettes de la configuration changerait les digests. La vérification locale couvre la plateforme Linux amd64. Les autres plateformes de l’index multiarchitecture ne sont pas nécessaires à cette exécution.

- [Identité BusyBox](../inventory/oci-source.json) décrit le fichier local.
- [Variantes](../inventory/oci-variants.json) donne la correspondance ordonnée des références `trg.invalid/trg`, manifestes et configurations. Les 80 correspondances avec les anciens reçus de registre ont été vérifiées sur fichiers.
- [Reçus CRI de référence](../inventory/oci-cri-reference.json) établit 80 correspondances exactes avec les configurations sur chacun des deux workers historiques. Ces reçus ne prouvent aucun chargement dans le nouveau cluster.

Le contrôle se rejoue depuis la racine de campagne, avec `SOURCE` pointant sur la référence autorisée et BusyBox déjà présent localement. L’option `--out` accepte un nouveau dossier au sein de la campagne.

```sh
PYTHONDONTWRITEBYTECODE=1 python tools/oci.py --archive "../runtime/images.oci.tar" --out controle-oci
PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -p test_oci.py
```

Huit tests sans Docker couvrent les divergences de somme, les archives invalides, les cibles non autorisées, les incohérences CRI, le mode de lecture seule et la simulation d’une installation suivie d’une reprise. L’installation effective sur un nouveau worker n’a pas été exécutée dans ce contrôle.

## Chargement futur

Le chargeur `continuation/tools/images.py` vérifie les artefacts avant toute utilisation. Sans drapeau de déploiement, il se limite à la validation de l’archive et du BusyBox local. Le mode d’installation exige le verrou du gestionnaire et contrôle l’identité du cluster, les ID Docker, les étiquettes et l’image kind, puis les deux inventaires avant import. Seuls les deux workers dédiés peuvent être ciblés. Les images absentes sont importées par `ctr` en mode local, plateforme Linux amd64, sans pull. Un conflit de digest bloque l’opération. Le script contrôle ensuite chaque référence dans containerd et chaque configuration du CRI. Il ne supprime aucune image. Les reçus courants sont distincts par nom de cluster, dans `continuation/inventory/oci-<nom-du-cluster>.json`.

Depuis `continuation/`, voici les deux commandes prévues pour les essais kindnet, une fois le contexte vérifié et les prérequis matériels réunis. Elles n’ont pas été lancées dans ce contrôle.

```sh
TRG_LANE=kindnet python3 -B tools/images.py --archive "../runtime/images.oci.tar" --preload both --install-dedicated-workers
TRG_LANE=kindnet python3 -B tools/images.py --archive "../runtime/images.oci.tar" --preload both --verify-dedicated-workers
```

Le gestionnaire qui possède déjà le verrou peut appeler `images.deploy(lab, images.oci.verify(archive_path), preload="both", install=True)`. L’option `both` exige 81 liaisons par worker, `busybox` une liaison, et `variants` 80. La cible `TRG_LANE=p2` est isolée des workers kindnet et n’est pertinente que pour un usage explicite de ces mêmes images. Le présent contrôle ne valide pas les images spécifiques à Cilium ou à l’expérience réseau.
