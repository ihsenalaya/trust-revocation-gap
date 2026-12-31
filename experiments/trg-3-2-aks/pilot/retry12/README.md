# Reprise technique sur le second nœud

La tentative C12 reste une interruption avant distribution, avec deux reçus conservés séparément. La première commande a transmis le fichier de plan prévu pour A. Le contrôle d'empreinte du pilote B l'a rejeté à l'étape `prepare`, code 1. La seconde commande, avec le bon fichier, s'est arrêtée à l'étape `peers`, code 4. Les conteneurs des quatre sondes avaient redémarré. L'attente du plan vide est limitée à 300 s par `read_plan`. Un redémarrage invalide la précondition du même conteneur. Aucune mesure de disponibilité ne peut être tirée de ces étapes.

Le journal B de C09 se terminait en génération 65. C12 a néanmoins servi des autorisations, puis enregistré un retrait explicite en génération 192. Il faut donc authentifier les 127 nouveaux engagements avant toute réutilisation du journal. L'inventaire de retrait de C12 indique deux répertoires et deux marqueurs sur B. Il ne prouve ni le détachement des programmes ni la suppression des épingles.

## Périmètre

C13 est la seule reprise de cette position. `attempt` identifie C13. `retry_of` et `continuation_of` pointent sur C12. L'identité de service et le journal signés gardent le périmètre B. L'identité du Pod cible et le flux de preuves de l'agent doivent être nouveaux. Les identités de tous les prédécesseurs restent exclues.

Le script reconstruit les paramètres d'origine avec les deux images existantes de B. Il exige l'archive interrompue, l'immobilisation, l'inventaire et leurs deux empreintes concordantes, le retrait des droits, le retour aux six modèles de base et un contrôle des deux branches au repos. Les trois ConfigMaps de sondes n'ont jamais reçu de plan C12. Leur format d'attente passe de deux accolades à ces mêmes accolades suivies d'un saut de ligne. Cela renouvelle les versions contrôlées des objets, tout en restant un marqueur vide après `strip()`. Les identités et versions antérieures sont relues et testées par les mises à jour conditionnelles.

La durée de 216 s, le retrait temporaire à +8 s, la demande de réouverture entre +18 et +22 s, le retrait final à +146 s, les huit flux, les échéances et les gardes restent ceux de [live120](../live120/README.md). Le plan ciblé B est contrôlé localement avant activation, puis une seconde fois par l'observateur. Il faut enchaîner `Drive` immédiatement après `Start`. Toute erreur interrompt la procédure, sans nouvel essai automatique.

## Recette de l'opérateur autorisé

Exécuter depuis ce dossier. Le dossier privé neuf porte le nom `trg32-pilot-c-13-run`. Les variables de paires d'empreintes proviennent de relectures indépendantes. La fonction de transport privée doit déjà être fournie par le superviseur. Les résultats privés restent en dehors de l'arbre de publication.

```powershell
& $python -I -B test13.py $work --syntax
& $python -I -B build13.py seed $d13 --withdraw $wa $wb --snapshot $sa $sb --inventory $ia $ib
. "$d13/Steps13.ps1"
$run=@{Directory=$d13; ClusterUID=$clusterUid; Root32=$root32; Python=$python}
Invoke-Trg13Step @run -Stage Precheck
# Vérifier deux copies du nouveau préfixe avant de lier le lancement.
& $python -I -B build13.py bind $d13
$run.PrefixA=$pa
$run.PrefixB=$pb
Invoke-Trg13Step @run -Stage Start
Invoke-Trg13Step @run -Stage Drive
Invoke-Trg13Step @run -Stage Capture
Invoke-Trg13Step @run -Stage ReadParts
& $python -I -B build13.py assemble $d13
# Vérifier deux copies de la capture avant le retrait.
& $python -I -B replay13.py $d13 --copies $a $b --prefix $pa $pb | Set-Content -Encoding utf8NoBOM "$d13/replayed-live.json"
```

Le superviseur doit contrôler les codes de sortie et interrompre la suite à la première erreur. La clôture réemploie le protocole de [live120](../live120/README.md) après chargement de `. ./Close13.ps1`. Les commandes deviennent `Invoke-Trg13Close` et `Restore-Trg13Templates`. L'inventaire attendu en cas de refus du retrait natif tient compte des deux identités B précédentes et de la nouvelle. Toute discordance bloque. Un inventaire conservé ne remplace jamais une attestation de retrait.

## Publication et relecture

Une fois les vérifications privées terminées, `python -I -B compare13.py --private DOSSIER_C13 --copies A B --prefix PA PB` appelle les lecteurs épinglés et exporte uniquement les projections minimales. `python -I -B compare13.py` permet le recalcul public sans pièces privées à partir des tableaux C09 à C11 et de ceux de C13. La ligne de transition conserve l'incident C12 et son dernier état retiré. La comparaison par nœud reste descriptive. Elle reprend la [fenêtre, les critères et les limites](../renewal3/compare/README.md) de la comparaison partielle et le [décompte des lectures](../renewal3/compare/LATENCE.md).
