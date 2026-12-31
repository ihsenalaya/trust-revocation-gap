# Adaptive88F, répartition des premières lectures Medium

## Ce que montre E07

La comparaison utilise les deux stimuli HG à 120 GET/min. Les événements de ces deux blocs ont déjà été vus. La vérification F est donc exploratoire. Les quatre retraits Medium du bloc h07 sont tous détectés dans les deux versions de référence. Les bornes ci-dessous correspondent aux observations de l’API après publication. Ce ne sont pas des intervalles de confiance.

| Bloc | Version | GET Medium sur 72 s | Délai moyen restreint à 30 s, Medium | Écart maximal entre lectures Medium |
| --- | --- | ---: | ---: | ---: |
| h07 | HG | 48 | 1,002 à 1,299 s | 6,088 s |
| h07 | E | 44 | 5,148 à 5,452 s | 6,888 s |
| h09 | HG | 48 | 3,742 à 4,045 s | 6,052 s |
| h09 | E | 44 | 2,976 à 3,274 s | 6,941 s |

Sur E07, les 48 intervalles Medium sont appariés, les quatre cibles respectent τ et l’attente maximale après éligibilité atteint 59,029 ms. Le calendrier de lecture à 6,84 s place les quatre retraits de 0,580 à 2,167 s après la fin du GET précédent. Le premier GET suivant commence 4,671 à 6,269 s après le retrait selon les bornes du POST. La moyenne de ce délai est comprise entre 5,326 et 5,331 s. La demande PUT commence entre 0,460 et 0,565 ms après le début du GET en utilisant la même borne du retrait. Cette dernière mesure concerne la demande. Elle ne date pas la persistance du statut.

La phase des contrôles explique donc l’essentiel du délai mesuré sur ces quatre cas. L'effet s'inverse pour h09. Les observations ne démontrent ni une régression générale de Medium ni un goulot d’étranglement dans la file. Le script [diagnose.py](diagnose.py) lit une projection privée des deux journaux, sans imprimer d’identifiant. Il joint chaque objet au digest du plan, exige un seul POST par objet à l’intérieur d’un unique appel de retrait et vérifie l’ordre des GET. Les identifiants d’événement des deux journaux ne sont pas assimilés. Les deux journaux et les bornes métier viennent du même banc et du même domaine monotone pour les horodatages utilisés. La projection ne remplace pas le rejeu privé complet.

## Hypothèse F et limites

L’objectif est de disperser les lectures simultanées des quatre objets Medium et de limiter le risque qu’une publication groupée survienne juste après le passage des quatre. Seule leur première éligibilité est décalée, à 0, 1,710, 3,420 et 5,130 s depuis l’initialisation de la file. Les décalages valent un quart de période par rang dans la classe. Le code ne connaît ni le rang du bloc étudié ni les heures des événements. Il n’ajoute pas de pause récurrente. Les autres priorités restent immédiatement éligibles. Pour les plans hors périmètre le chemin d’origine reste actif.

La première vérification du dernier objet Medium peut être retardée de 5,13 s, plus l’attente de service. Le lecteur ajoute `startup_f` pour contrôler les dates d'éligibilité de toutes les cibles, le démarrage effectif et l’écart jusqu’à l’origine de mesure. Ce coût doit être présenté séparément de la fenêtre nominale. L’adaptation peut déplacer les phases relatives des autres classes lorsque le démarrage de la mesure attend tous les objets. Elle peut aussi pénaliser une révocation isolée. Aucun gain n’est présumé.

Le profil conserve un travailleur, les périodes E de 4 550, 6 840 et 8 610 ms, les écarts minimaux de 4 510, 6 700 et 8 600 ms après réponse et τ de 9 s. Pour 60 s puis 72 s, les bornes de demandes source par fenêtre semi-ouverte sont 4 × (14 + 9 + 7) = 120 et 4 × (16 + 11 + 9) = 144, sous les hypothèses du mécanisme D. Une période Medium de 6 s avec son plancher ramené à 6 s porterait ces majorants à 124 et 148. E07 atteint déjà 144 sur une fenêtre de 72 s malgré seulement 140 GET nominaux. Les pics réels sont recalculés sur toute la trace. Les limites s’appliquent aux GET de la source. Les requêtes Kubernetes sont décomptées séparément.

## Exécuter et vérifier

Utiliser la racine AKS 3.1 épinglée, un contexte neuf, le registre du laboratoire et un répertoire privé de rendu hors Git. Les sources de construction incluent les vérifications antérieures. L’image doit contenir l’exécutable F vérifié en plus des exécutables précédents.

```bash
python3 -I -B build.py "$AKS_ROOT"
python3 -I -B test_fair.py "$AKS_ROOT"
python3 -I -B context.py --aks-root "$AKS_ROOT" --dest "$CONTEXT"
az acr build --registry "$ACR" --image "trg/adaptive88f:fair01" --build-arg "REGISTRY=$REGISTRY" "$CONTEXT"
python3 -I -B prepare.py --aks-root "$AKS_ROOT" --dest "$DEST" --digest "$IMAGE_DIGEST"
python3 -I -B diagnose.py --reader "$DEST" --e07 "$E07" --timing "$EXTRAIT_PRIVE"
```

Le binaire attendu est `fd833f74915768ce2fafc566943efc34f0ccb3b8c2c361a3fd74a9c3d14095ac`. Le contrôle du manifeste d’image est distinct de cette empreinte. Charger `render.ps1` produit par prepare.py. Enchaîner h07 puis h09 avec `New-A32FManifest`, sans changer le stimulus historique, sa durée ou sa mise en régime. Les rangs techniques 39 et 43 doivent être vacants après le retrait contrôlé du bras précédent. Les répertoires privés ont le préfixe `a88/a32f-`. Exiger le rejeu des deux copies par `Test-A32FReplicaPair`, puis le contrôle des UID avant nettoyage par le script produit. Tout résultat défavorable reste acquis. Seuls les incidents techniques justifiés autorisent une nouvelle tentative avec identité distincte.

```bash
python3 -I -B "$DEST/table.py" "$F07" "$F09"
python3 -I -B "$DEST/compare.py" --aks-root "$AKS_ROOT" "$F07" "$F09"
python3 -I -B paired.py --aks-root "$AKS_ROOT" --digest "$IMAGE_DIGEST" --e "$E07" "$E09" --f "$F07" "$F09"
```

[paired.py](paired.py) exige les deux blocs et les quatre rapports E/F issus du rejeu privé. Le résultat est un CSV de six lignes avec les classes séparées. Les bornes de la différence sont calculées par soustraction croisée. Une valeur négative correspond à un délai F plus court. Les valeurs globales du bras ne figurent que sur sa ligne High. L’interprétation doit conserver les éventuels dépassements de τ, les délais de chaque classe, la couverture à 5 et 10 s, les coûts et le temps de préparation. Une amélioration sur h07 accompagnée d’une pénalisation ailleurs ne démontre pas une amélioration générale. Aucun de ces essais ne s'ajoute au dénominateur historique.
