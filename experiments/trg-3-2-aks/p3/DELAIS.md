# Avenant avant les quatre vagues AKS 3.2

Le [rejeu des quatre références 3.1](../results/comparateurs-p3.json) situe la fin de la lecture terminale après 64 s. La valeur de channel_confirmed_by_60 y dénombre exclusivement les preuves disponibles dans cette fenêtre. L'état opérationnel à 60 s est **inconnu** sur ces quatre références. Le nombre de canaux appliqués à la dernière lecture reste exploitable.

## Instrument et critères

Une requête LIST supplémentaire au premier tour du collecteur à partir de 58,5 s après libération de la barrière. La boucle historique fonctionne à 250 ms. Le délai laisse une marge pour le tour et la réponse API. Le relevé utilise la même sélection et les mêmes contrôles de propriétaire, d'UID, de génération et de resourceVersion. Le relevé final reste en place au-delà de 64 s. La durée réelle est conservée, y compris si le retour dépasse le seuil. La comparaison de surcoût inclut cet observateur supplémentaire.

Chaque origine individuelle est le champ issued_at du retrait signé, tronqué à la microseconde comme dans le lecteur initial. Les temps utilisent le même domaine UTC que celui de la campagne P3. La fin de la LIST donne une borne haute commune. Ajouter la marge de 5 ms de l'horloge. Une observation tardive ne prouve pas une application tardive.

Le critère conjoint exige les 80 confirmations API, une observation stable, les 80 canaux révoqués et appliqués avant 60 s de la première émission, marge comprise, et la conservation des mêmes données et de la même version des canaux jusqu'au dernier relevé. Les effectifs selon l'origine individuelle sont fournis séparément. Ne pas confondre confirmation API et arrêt Linux. Comparer les temps de convergence, le CPU du contrôleur, la mémoire maximale et les appels de transport aux mêmes rangs 3.1. Ces quatre rangs sont sélectionnés sur incident, avec un exemplaire de chaque version. Aucun effet causal individuel ne peut être isolé à partir de ces différences.

## Recette

Après le build de l'image parente décrit dans README, copier uniquement early.py et Dockerfile.early dans un répertoire vierge. L'image dd2t n'a pas été produite car un contrôle de forme attendait deux appels explicites à snapshot. Le premier est réalisé par lease.prep dans la version effectivement utilisée. Le parent et son empreinte restent imposés. Build dd2u, image sha256:59baff2711820b22957948b7f4375a2c38741a805ac7f6118d1d928568307441, opérateur inchangé. Le code de lecture impose le SHA du collecteur issu du build et celui du contrôleur.

```sh
az acr build --registry "$ACR" --build-arg "REGISTRY=$REGISTRY" --file Dockerfile.early --image trg/d32-p3:early-02 "$CONTEXTE"
python3 -I -B test32.py --aks-root "$AKS31"
python3 -I -B test_limit.py
python3 -I -B test_deadline.py
```

Rejeu privé, avec les deux dictionnaires d'octets des comptes indépendants, le nom de l'unité et le numéro de tentative. Utiliser deadline.timing pour 3.2. Le lecteur historique 3.1 reste intact. limit.timing seul ne vérifie que le dernier relevé.

```python
import audit32, deadline
r = deadline.timing(audit32.reader(aks_root), left, right, unit, attempt)
```
