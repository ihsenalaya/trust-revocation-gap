# P3v2 pour les rangs principaux 03 à 32

Les deux premières positions conservent leurs résultats P3 d’origine. Les qualifications P3Fix restent hors matrice. La série principale change d’instrument au rang 03. Il faut préserver cette distinction pour toute comparaison, en particulier pour la fraîcheur des autorisations, l’attente dans la file et le coût de préparation.

## Filiations vérifiées

Le Dockerfile dérive exclusivement de l’image dd2f épinglée à `sha256:5509a37fa3b1134e1501e0408f815bcb0a3f02df837eeba968fbbedebe2aec37`. La surcouche applique les noms de stockage et la transition entre versions à l’entrée du collecteur. Elle ne modifie ni le binaire Go `8bf47753d8767cf04668e5db51185c50b91c35493a2704e80536d8bbc9314735`, ni les fonctions de préparation et de mesure, ni le module de contrôle des baux. Les paramètres et limites de mesure de [P3Fix](../p3fix/README.md) continuent de s’appliquer.

Avant d’ouvrir le rang 03, le collecteur exige le SHA-256 du résultat d’origine du rang 02, tentative 2, transmis par Previous. Il vérifie les archives, reçus et nettoyages en double copie des deux tentatives. La première doit être invalide avant mesure, avec l’empreinte `bfbae5193ac1c0ba9aba510bebee6c931ef8de506b89171bc62cbb8fff748683`. Le lecteur d’origine, épinglé à la construction, rejoue la seconde tentative et vérifie le lien avec l’incident et le premier rang. Les reçus du rang 03 conservent cette transition. Un résultat censuré vérifié reste censuré. Un défaut de preuve bloque la suite.

À partir du rang 04, seul le prédécesseur immédiat de P3v2 est admissible. Les chemins commencent par `d88p3v2/rNN/`. Les reprises techniques conservent leur suffixe. Les Pods collecteurs, rôles, politiques du collecteur et sous-chemins PVC ont le préfixe d88p3v2. Le binaire dd2f impose les noms pf-RR-II pour les ATA et les Deployments. Les préfixes pf-01 et pf-02 restent réservés aux qualifications, pf-03 à pf-32 à la présente série. Ne jamais lancer P3Fix sur ces mêmes rangs. Les vérifications de capacité, d’absence de résidus, d’identité, de nettoyage et de sauvegarde continuent de s’appliquer.

## Commandes

Depuis la racine experiments/trg-3-1-aks, fournir au build ACR `-f direct88/p3v2/Dockerfile --build-arg REGISTRY=<hôte> -t trg/d88-p3v2:<tag>`. L’image exécute la vérification des empreintes, le contrôle du plan et les tests de baux.

Charger `direct88/p3v2/render.ps1`. Appeler `New-D88P3V2 -First 3 -Last 5 -PriorAttempt 2 -Previous <SHA256 du result.json de d88p3/r02/a02>` avec les mêmes paramètres privés que New-D88P3Fix et le digest de l’image v2. Les lots suivants comportent une à trois vagues consécutives, avec Previous égal au SHA du résultat précédent et PriorAttempt égal à sa tentative. Le manifeste ne doit pas être publié.

Utiliser `python3 -I -B direct88/p3v2/audit.py GAUCHE DROITE RANG --expected SHA256` ou l’interface `verify(copie1, copie2, unit, attempt=1, expected=None)` du lecteur. Ce dernier dépend du fichier [p3fix/audit.py](../p3fix/audit.py), dont l’empreinte est contrôlée avant chargement. Le contrôle de la transition dans cette interface porte sur les trois reçus du rang 03 et les empreintes des liens. Les archives privées de la tentative 2 sont lues et rejouées par transition.py avant l’ouverture réelle. Il appartient à l’orchestrateur de confronter la valeur Previous à son registre.

Tests sans réseau avec `python3 -I -B direct88/p3v2/test_transition.py`.
