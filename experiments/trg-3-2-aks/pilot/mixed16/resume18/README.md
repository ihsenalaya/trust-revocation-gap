# C18 sur le second nœud · contrôle supplémentaire

C18 dispose de sa propre autorisation, de trois clés dédiées, de son propre Deployment cible, de son évaluation, de son journal et de trois objets de distribution du plan. Le suffixe est -i18. Le modèle garde le calendrier de C17, les mêmes sondes applicatives, le même démarrage Linux et les mêmes contrôles de délai. L’essai est indépendant et hors compteur. Il ne remplace aucun résultat, même si C17 et C18 divergent.

Les sources de C16 et C17 sont relues par empreinte. Les six états antérieurs correspondent aux campagnes terminées via C11, C13, C14, C15, C16 et C17. La réservation et la liaison exigent les empreintes des deux relectures des captures de C16 et C17. Les scripts scope.sh et reserve.sh sont dérivés à l’identique en mémoire en restreignant leur portée à C18. Les contrôles de l’identité et des journaux signés restent actifs.

## Préparation privée

Depuis ce dossier, définir les quatre empreintes de relecture, la racine privée et un fichier images fourni par le responsable de campagne avec les trois rôles control, agent et observer. Les chemins de sortie des deux étapes doivent être neufs.

~~~powershell
& $python -I -B test18.py $work --syntax
$prior = @('--root',$work,'--n','18','--images',$images,'--copies16',$a16,$b16,'--copies17',$a17,$b17)
& $python -I -B identity/identity.py seed @prior --out $seed18
~~~

La réservation privée est à effectuer uniquement par le responsable, après clôture complète du contrôle précédent, avec le même transport scellé que pour C17. Transmettre les seuls fichiers indiqués par seed, avec KUBE_SYSTEM_UID déjà vérifié. Le script reserve.sh reserve renvoie uniquement les reçus de création et les six modèles techniques à zéro. Le mode read est limité à la récupération d’un reçu après création confirmée. Garder les clés hors des archives. Ne jamais répéter une création partielle.

~~~powershell
& $python -I -B identity/identity.py bind @prior --out $d18 --seed $seed18 --receipts $receipts18
& $python -I -B launch/build_idle.py bind $d18
& $python -I -B launch/build_idle.py check $d18
~~~

## Exécution supervisée

Après les deux sauvegardes et relectures du préfixe C18, reprendre les fonctions privées de transport. Contrôler chaque réponse et interrompre la procédure au premier échec. La distribution du plan doit suivre immédiatement le démarrage.

~~~powershell
. "$d18/Steps18.ps1"
$params18 = @{Directory=$d18; Root32=$n; Python=$python; ClusterUID=$uid; PrefixA=$prefix18a; PrefixB=$prefix18b}
Invoke-Trg18Step @params18 -Stage Start -CheckOnly
Invoke-Trg18Step @params18 -Stage Start
Invoke-Trg18Step @params18 -Stage Drive
Invoke-Trg18Step @params18 -Stage Capture
Invoke-Trg18Step @params18 -Stage ReadParts
& $python -I -B launch/build_idle.py assemble $d18
~~~

La durée reste de 216 secondes avec un créneau par flux toutes les 250 ms, un délai de 180 ms, un retrait demandé à +8 s, un rétablissement entre +18 et +22 s et un retrait final à +146 s. La double conservation et le rejeu privé précèdent la fermeture via le module audit. La comparaison est descriptive et ne crédite aucune opération à partir d’un écho ou d’un accusé d’activation seul.
