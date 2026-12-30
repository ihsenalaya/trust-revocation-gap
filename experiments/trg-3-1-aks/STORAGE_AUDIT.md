# Intégrité et capacité du stockage Azure

## Changement de consigne le 30 décembre

Aucune nouvelle période de conservation ajoutée. Aucune modification ni suppression des deux copies existantes. Les paramètres historiques ci-dessous décrivent ce qui est déjà déployé. Aucune nouvelle acquisition scientifique dans ces conteneurs. Le [rejeu de 35 pièces](evidence/gate-replay.json) confirme la concordance des deux instantanés. Il identifie également deux écrivains potentiels du backend au lieu d’un. Une affectation héritée de Storage Blob Data Owner s’applique hors de l’identité Terraform. Ce constat de capacité d’accès ne démontre ni écriture indue ni altération. Les 16 titulaires potentiels de Run Command ont été comptés avant la création. L’AKS privé est créé sans cette interface.

L’exercice d’alimentation emploie directement l’état ARM pour le périmètre vide. Aucun accès aux preuves par le cluster, aucun état Terraform du cluster déposé sur Blob. Une reprise avec collecte exige toujours deux écritures indépendantes, une relecture authentifiée et un test de reprise du tampon.

## État de la preuve

Deux comptes StorageV2 Hot LRS distincts de France Central hébergent les copies A et B. Les conteneurs de preuve sont privés, les clés partagées désactivées et la version TLS minimale est 1.2. La rétention temporelle de 30 jours est en mode déverrouillé. Un administrateur autorisé pourrait encore la modifier. Aucun effacement à échéance. Le canal modifiable de progression, les entrées de build et l'état Terraform disposent de conteneurs distincts. A et B partagent la région et un producteur de recette. Une panne régionale ou une erreur du même principal peut donc affecter les deux. L’autorisation en écriture du producteur est distincte de celle qui gère l’état Terraform.

Le [reçu synthétique](evidence/preflight.json) atteste trois fragments pour 196 617 octets d'entrée avant compression. Le flux reconstitué exclusivement depuis B correspond à l'empreinte `70fd1940bac95e1fd3e12fd4a8c4a843d6f74830bd10e07209c2e09962056bc6`. Le manifeste porte l’empreinte `222b3af25baa332c1e4a57a4c842a1965766a8a9c34b6794bd1ed8695ea7665a`. Le test réussi de stockage précède un refus d'import de sources dans le même job. Le code global de cette première tentative est 3.

| Test de recette | Observation | Réserve d'interprétation |
|---|---|---|
| Création conditionnelle et doublon | Deux passages sur le même flux, 3 fragments uniques retrouvés | Aucune tolérance de collision entre contenus différents |
| Coupure, accusé perdu, corruption | Refus et reprise vérifiés, erreurs injectées au niveau du client | Pas de panne Azure induite |
| Fermeture et réouverture | État persistant relu, fin vérifiée | Aucune perte réelle de nœud ni éviction CSI provoquée |
| Double lecture | Flux synthétique relu sur chaque compte, chiffrement serveur vérifié | Identité commune à la recette |
| Restauration B | Relecture sans accès à A dans le chemin de restauration | Données synthétiques uniquement |
| Planification et builds | Empreintes du plan et reçus logiciels comparés sur A et B | Aucun essai scientifique stocké |

A a enregistré 34 lectures et 8 écritures, B 36 et 7, l'état 4 et 3. Les 7, 2 et 1 conflits respectifs sont conservés dans le reçu. Les statistiques concernent les appels de cette recette. Elles ne mesurent ni le débit durable, ni les frais réels des transactions du compte.

## Seuils et dimensionnement

Le calcul porte sur les octets conservés, leur réplication et les inodes consommés. Pour le plus gros lot L et le débit maximal durable D en octets/s, réserver au moins `max(64 Gio, 1,30 × (2 × L + 3 600 × D))`, puis arrondir au palier facturé supérieur. Vérifier les quotas et la limite de débit séparément. Le test [CSI](bufferimage/README.md) prévoit un nouveau PVC RWO Standard SSD de 128 Gio extensible à 256 Gio. Le coût de 256 Gio doit être réservé au préalable, car l'agrandissement ne peut pas être annulé. Seul un pilote monté peut déterminer si ce palier suffit. Travailler avec un seul écrivain, sur volume retenu.

| Mesure requise | État |
|---|---|
| P3 à 80, P5 maximal, paquets et Blue-Green, tailles brutes et compressées | NOT_RUN |
| Pics d'écriture, file et retard maximal des deux copies | NOT_RUN |
| Extension CSI et augmentation effective du système de fichiers | NOT_RUN |
| Test de relecture et restauration sur nœud neuf | NOT_RUN |
| Vérification des observations de pression, inodes et temps avant saturation sur deux nœuds | NOT_RUN |

Par minute, vérifier les octets, inodes, pressions des nœuds, latences et le retard de copie. À 60 % ou plus tôt selon projection, demander une extension autorisée entre blocs. À 75 % ou si le lot suivant ne tient plus, suspendre les départs et accélérer les transferts. À 85 % ou menace immédiate, préserver les préfixes incomplets et arrêter la tranche. Un disque temporaire ou une mesure CLI d'espace logique ne remplace jamais ce reçu. Les [commandes de sauvegarde et de reprise](storage/README.md) et le [contrôle de la cible](qualification/README.md) sont indépendants du poste personnel.

La projection de deux copies de 50 Go est budgétaire. Il reste à observer les débits réels avant admission. Les [écritures conditionnelles Blob](https://learn.microsoft.com/en-us/rest/api/storageservices/put-blob), [Azure Disk CSI](https://learn.microsoft.com/en-us/azure/aks/azure-disk-csi) et [Workload Identity](https://learn.microsoft.com/en-us/azure/aks/workload-identity-overview) définissent les interfaces utilisées.
