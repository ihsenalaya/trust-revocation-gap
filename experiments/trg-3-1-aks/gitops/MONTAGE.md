# Montage du plan multi-artefacts

Complément au bootstrap, à exécuter uniquement dans la CI Azure autorisée. Ces commandes préparent des fichiers dans un emplacement privé et n'appliquent aucun objet. Prévoir le ServiceAccount `trg-controller` dans le namespace `trg-aks-system` et les droits par namespace de l'inventaire, selon le profil choisi dans la notice multitrust. L'exemple correspond au profil audit P5. Une validation de rendu ne constitue pas un essai du profil.

```bash
python3 -I -B gitops/test_workload.py -v
python3 -I -B gitops/workload.py --registry "$ACR_LOGIN_SERVER" --workers 4 \
  --backend B --cilium 0 --plan "$PLAN_P5" "$PRIVATE/controller-zero.json"
```

Le générateur accepte un fichier de `multitrust/inventory.py`. Il vérifie les options du montage et la forme générale du plan. La validation métier détaillée revient au générateur d'inventaire et au contrôleur. Le contrôleur s'exécute sous l'UID 10001, avec le seul conteneur controller utilisant le digest inclus dans le manifeste Git. Le Deployment est inactif à zéro réplique. La ConfigMap immuable expose les octets UTF-8 du plan, fin de ligne comprise. Les empreintes de ces octets et de la spec lue sur le serveur doivent ensuite figurer dans le verrou GitOps.

Lors de la qualification, examiner les valeurs par défaut du serveur et les ressources allouées. Le rendu fixe une demande de 100 mCPU et 128 Mio et des limites de 1 CPU et 512 Mio. Ces choix influencent les files et les comparaisons de concurrence. La sonde readyz du contrôleur vérifie son processus. Interroger séparément les décisions, le traitement effectif, les observations réseau et les métriques du plan de charge. Ne pas substituer une ConfigMap sous le même nom. Changer de plan crée une nouvelle identité à vérifier avant le bloc.
