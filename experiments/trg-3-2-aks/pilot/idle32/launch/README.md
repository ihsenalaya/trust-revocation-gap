# Activation et transport de C14 et C15

Ces deux essais utilisent trois sondes idle01 de même empreinte, une nouvelle autorisation par essai et un nouveau journal. Ils reprennent les étapes chronométrées de C11 et C13. Leurs générations commencent sur le marqueur de réservation. Les engagements précédents restent attachés à leur propre identité.

Les sources de lancement sont les scripts C09 et C10 du laboratoire, vérifiés par les empreintes des modèles de live120. Le rendu associe le même générateur de plan dédié à la supervision et à la vérification embarquée dans l’observateur. Il conserve les trois projections vides d’origine jusqu’à la distribution. Le transport vérifie les noms, l’identité et les empreintes des fragments. Le module voisin audit assure la vérification scientifique et la clôture.

## Préparation privée

Après la génération des objets par le module identity, conserver séparément les deux copies vérifiées de prefix.json. La commande bind crée huit fichiers dans le dossier privé de l’essai. Elle refuse toute réécriture. La commande check reconstruit ces fichiers en mémoire et compare leurs octets.

~~~powershell
$launcher = Join-Path $n 'pilot/idle32/launch'
& $python -I -B "$launcher/test_idle.py" $work --syntax
$d14 = Join-Path $work 'trg32-pilot-c-14-run'
& $python -I -B "$launcher/build_idle.py" bind $d14
& $python -I -B "$launcher/build_idle.py" check $d14
~~~

Les tests travaillent uniquement en mémoire avec les formes de Pod et de déploiement historiques. Ils rejettent notamment une image étrangère, un redémarrage, une projection destinée à l’autre essai, un changement du sélecteur et une modification sortant des chemins de mise à jour autorisés.

## Ordre des opérations réservées au responsable de campagne

Le transport nécessite la fonction privée Invoke-TrgKubectl et les deux empreintes du préfixe relu. Le chargement de Steps ne lance aucune commande distante. Contrôler chaque retour. En cas d’erreur, conserver la sortie et interrompre la séquence. Aucun lancement partiel ne doit être répété à partir du même répertoire.

~~~powershell
. "$d14/Steps14.ps1"
$params14 = @{Directory=$d14; Root32=$n; Python=$python; ClusterUID=$uid; PrefixA=$prefixA; PrefixB=$prefixB}
Invoke-Trg14Step @params14 -Stage Start -CheckOnly
Invoke-Trg14Step @params14 -Stage Start
Invoke-Trg14Step @params14 -Stage Drive
Invoke-Trg14Step @params14 -Stage Capture
Invoke-Trg14Step @params14 -Stage ReadParts
& $python -I -B "$launcher/build_idle.py" assemble $d14
~~~

Enchaîner Drive immédiatement après confirmation du démarrage, avant expiration de l’attente de plan. La commande retire l’autorisation à +8 s, demande une restauration entre +18 et +22 s à la phase retenue de la source, puis retire l’autorisation à +146 s. La capture attend elle-même la fin des 216 s et une marge de 5 s. Le transport ne charge aucun fichier de secrets. Les métadonnées et les journaux restent privés. Seuls les fragments déjà scellés peuvent être relus individuellement via ReadParts avec Index.

Pour C15, utiliser le dossier et les deux empreintes dédiés, Steps15.ps1 et Invoke-Trg15Step. L’étape est conditionnée à la vérification et à la clôture du bras A, dont les objets antérieurs doivent conserver leurs propres identités.
