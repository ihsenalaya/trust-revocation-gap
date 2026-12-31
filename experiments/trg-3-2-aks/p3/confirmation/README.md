# P3 complémentaire, confirmation des rangs 15 et 17

Deux vagues distinctes de 80 cibles reprennent les conditions de `p3-01-80-1` et `p3-02-80-1`, avec une seule réconciliation à la fois. Chacune a son propre préfixe, respectivement `d32p3r/r15/` et `d32p3r/r17/`, et ses sujets `pr-15-00` à `pr-15-79` ou `pr-17-00` à `pr-17-79`. Le nombre de nouvelles unités principales est nul. Les acquisitions existantes gardent leurs verdicts.

## Exécution

Depuis ce dossier, définir `AKS31` comme chemin absolu du dossier `experiments/trg-3-1-aks` contenant les lecteurs 3.1 originaux.

```sh
python3 -I -B test_confirm.py --aks-root "$AKS31"
python3 -I -B ../retry/context_retry.py --aks-root "$AKS31"
```

La deuxième commande calcule l’empreinte du contexte. L’option `--dest` le matérialise dans un répertoire neuf de construction isolé. Le Dockerfile hérite de l’image 3.2 avec lecture anticipée, applique `mount.py` et incorpore l’opérateur du dossier [retry](../retry). Le reçu de construction `build.json` doit fournir le digest OCI de l’image comme `image` et le SHA-256 du binaire comme `operator`. Le rendu PowerShell reste en mémoire avec les paramètres privés de la tranche.

```powershell
. ./render.ps1
$manifest = New-TRG32P3R -Rank 15 -AksRoot $aks31 -PilotDigest $pin.image @parametres
```

Le dictionnaire privé comprend Registry, Revision, Parameters, TenantId, Nodes et Until. Le rendu contrôle le parent, réduit la tranche à une vague et conserve la preuve antérieure exigée par le collecteur. Le rang 17 s'exécute séparément, après vérification de la tranche précédente. Aucun lancement, téléchargement ou nettoyage par ce lecteur.

## Mesures

La barrière par cible et le contrôle de l'horloge restent obligatoires, avec 481 lectures à 250 ms, une amplitude maximale de 5 ms et une surveillance pendant la vague. Le moteur alterne entre travail ordinaire et relances échues lorsqu'ils sont simultanément prêts. Il peut aussi chevaucher deux lectures indépendantes dans une même réconciliation. Ces modifications sont évaluées ensemble.

* La convergence API suit le critère antérieur de la vague. Les observations continuent au moins 64 s après la dernière émission. Les verdicts API et les confirmations du canal opérationnel restent distincts.
* La lecture anticipée `deadline32` vers 58,5 s est inchangée. La seconde LIST `confirmation32` commence au plus tôt à 59,7 s de la fin de la barrière. Son arrivée tardive éventuelle reste visible. Chaque lecture a ses propres bornes, UID, révisions et données. Chaque succès collectif exige aussi que les valeurs et révisions confirmées soient inchangées à la lecture finale.
* Chaque réponse POST ou PUT de canal est rapprochée d'un appel HTTP unique, du rang, de la demande, de la décision, de la génération et des identités du sujet. Le rejeu exige un lien à la version et au contenu exacts du dernier état observé. La borne individuelle est l'heure après réception de l'accusé, avec 5 ms de marge. Elle ne localise pas l'instant précis d'écriture dans la base.
* Les comptes individuels à 60 s utilisent l'origine signée de chaque cible. Les délais de fin de LIST et `latest_confirmation_ns` sont relatifs à la première émission signée. Ce dernier maximum se limite aux confirmations finales liées, dont le nombre est `individual_final_links`. Il vaut `null` si aucune ne satisfait le critère.
* Les indicateurs `both_by_60_proven`, `list597_both_by_60` et `individual_both_by_60` exigent conjointement la convergence API et la confirmation de toutes les cibles au plus tard 60 s après la première émission, marge de 5 ms comprise. Le premier utilise la LIST initialement prévue, le deuxième la LIST supplémentaire et le troisième les accusés individuels. Conserver les trois. Une mesure manquante ou un lien incohérent empêche le rejeu strict. Une lecture tardive peut ne pas prouver l'échéance même si l'action a eu lieu avant celle-ci.

## Rejeu hors ligne

Lire séparément les deux répliques privées dans deux dictionnaires `left` et `right` de noms de fichiers relatifs au préfixe exact de tentative vers les octets intacts. Conserver les objets opening, plan, result, cleanup et tous les segments de l'archive. Pour la première tentative, employer `attempt=1`. Une reprise technique possède son propre préfixe retourné par `m.tag(rank, attempt)`.

```python
import json
import confirm
m = confirm.reader(aks_root)
out = confirm.timing(m, left, right, unit, attempt)
print(json.dumps(confirm.aggregate(out), sort_keys=True))
```

`timing` appelle le rejeu de base puis les contrôles de délai, de filiation des relances et d'identité. `aggregate` ne rend que les champs autorisés dans `confirm.PUBLIC`, après vérification des sauvegardes, du rejeu et du reçu de nettoyage. Ne publier ni archive ni dictionnaire de travail. Ces mesures renseignent l'état API et le canal du contrôleur. Elles ne démontrent ni la disparition de tout processus Linux, ni l'effet sur les paquets.
