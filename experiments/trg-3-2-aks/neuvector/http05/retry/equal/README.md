# HTTP05-M, deux bras aux images identiques

H5 02‑1 et H5R 02‑2 restent deux observations valides sur des images distinctes. La première exécution de H5 02‑2 demeure refusée sur le critère de décalage d’horloge. Ces trois captures et leurs journaux sont conservés. Une comparaison appariée homogène nécessite deux nouvelles identités de la même édition. Aucun de ces bras ne remplace un verdict antérieur.

Le code contrôle les deux copies et les scellés privés avant rendu et avant rejeu. Le plan est identique à HTTP05 après remplacement du suffixe des seize noms. Le lancement est limité aux deux noms d’une paire admissible. La paire 01 n’est jamais éligible. Pour 03 à 08, seule une tentative refusée sur `offset`, corroborée par les échanges d’horloge d’origine et la signature du journal, permet une comparaison supplémentaire de la paire concernée. Une paire déjà valide est refusée. Une issue scientifique défavorable ne constitue pas un motif de reprise.

Les affectations, les quatre flux, le retrait ou son absence, les cadences, la fenêtre et les seuils ne changent pas. Chaque bras porte une nouvelle identité en `-h5m` et le même couple d’images. La série est distincte du suivi H5 et H5R. Le champ `retry_of` est réservé aux seules reprises d’invalidités techniques. Les deux nouveaux bras de 02 documentent le besoin de comparabilité par le lien à leur observation antérieure et leur motif `matched_new_series`.

## Assemblage

Ces commandes locales reprennent les entrées épinglées de HTTP05, dans des dossiers de sortie neufs. Employer les mêmes paramètres de compilation que H5R.

~~~powershell
& $py -I -B build_equal.py http "$work/build-http05/http" "$work/http05m-acr-http"
& $py -I -B build_equal.py control "$work/ht05-notification/control" "$work/http05m-acr-control"
& $py -I -B build_equal.py tools "$work/h05-event" "$work/h05m-named" --http $http --control $control
~~~

Le fichier `frozen.py` contient les empreintes des images et de l’édition de lecture. Les inventaires de construction HTTP et contrôleur doivent respectivement donner `9d4444571a1cea4b15ef6ed7d56c584d382c2682b80e032396e1dfffd35f0bab` et `f449469fd3121c698fb7ac0be45afd366840d8f870d4d839f732def144106013`.

## Rendu, contrôle et rejeu

~~~powershell
$argsM=@('--original',"$work/h05-named",'--retry-tools',"$work/h05r-named",'--tools',"$work/h05m-named",'--captures',$captures,'--aks',$aks)
& $py -I -B test_equal.py @argsM --root "$work/h05-event"
& $py -I -B match.py launch @argsM --run $run --phase comparison --campaign nv32h-h5m --registry $registry --nodes $node0 $node1 --http $http --out "$captures/comparison-$run-np15"
& $py -I -B match.py review @argsM --pair 2 --single $run
& $py -I -B match.py review @argsM --pair 2 --out $public --write
& $py -I -B match.py review @argsM --pair 2 --out $public --check
& $py -I -B match.py review --pair 2 --out $public --public --check
~~~

Rendre `nv32h-02-1-h5m` puis `nv32h-02-2-h5m`. Entre le rendu et le rejeu individuel, utiliser le transport H5-Pool existant pour le test à blanc, l’exécution et la double sauvegarde. Employer exclusivement les outils sous `h05m-named/comparison/edition/neuvector/live` pour la capture et la préservation des journaux. Aucun appel réseau n’est effectué par ce dossier.

Le contrôle privé exige les signatures, l’exclusivité, le lien aux horloges, la filiation des parents, le même environnement et les mêmes digests entre les deux bras, leur ordre et l’absence de chevauchement. Le jeu public d’une paire comprend les deux CSV, le bilan, le fichier de filiation et leurs empreintes. Le contrôle public vérifie les calculs et les liens visibles. Il ne peut authentifier les journaux privés à lui seul.