# C16 et C17 · lancement de la variante applicative

Les deux nouvelles identités reprennent le calendrier et les contraintes de C14 sur le premier nœud et de C15 sur le second. Le journal de chaque essai démarre vierge. Le lanceur vérifie les empreintes des modèles, l’isolement des clés, les identités des nœuds, le démarrage système, les métadonnées des objets et la portée de chaque mise à jour. La cible et le client lisent uniquement le répertoire dédié des reçus de l’agent. Le témoin reste hors de ce canal. Le contrôle distinct du contenu et de l’acceptation applicative relève du lecteur applicatif.

## Préparation

Les fichiers de pilotage restent privés. Générer d’abord les objets et le préfixe avec le module identity. Conserver les deux sauvegardes du préfixe et les relire intégralement. Les archives C14 et C15, dont les préfixes sont épinglés, doivent être en place. Conserver aussi les données C16 lors de C17. La commande bind écrit les fichiers manquants de la nouvelle tentative une seule fois. La commande check les reconstitue en mémoire avant de comparer les octets.

~~~powershell
$launcher = Join-Path $n 'pilot/mixed16/launch'
& $python -I -B "$launcher/test_idle.py" $work --syntax
& $python -I -B "$launcher/test_integration.py" $work
$d16 = Join-Path $work 'trg32-pilot-c-16-run'
& $python -I -B "$launcher/build_idle.py" bind $d16
& $python -I -B "$launcher/build_idle.py" check $d16
~~~

Le premier test emploie Bash et jq, disponibles sous WSL Ubuntu-22.04 sur Windows, puis PowerShell 7. Le second contrôle l’interopérabilité avec les objets de test du générateur d’identités et les refus sur altérations. Les objets de test restent en mémoire, sans accès au cluster ni écriture de reçus.

## Exécution réservée au responsable de campagne

Le transport nécessite la fonction privée Invoke-TrgKubectl. Remplacer les deux empreintes du préfixe par les deux valeurs issues des relectures complètes. Vérifier chaque commande avant de poursuivre. Une erreur impose de conserver la sortie et d’arrêter la séquence. Aucun lancement partiel ne doit être répété.

~~~powershell
. "$d16/Steps16.ps1"
$params16 = @{Directory=$d16; Root32=$n; Python=$python; ClusterUID=$uid; PrefixA=$prefixA; PrefixB=$prefixB}
Invoke-Trg16Step @params16 -Stage Start -CheckOnly
Invoke-Trg16Step @params16 -Stage Start
Invoke-Trg16Step @params16 -Stage Drive
Invoke-Trg16Step @params16 -Stage Capture
Invoke-Trg16Step @params16 -Stage ReadParts
& $python -I -B "$launcher/build_idle.py" assemble $d16
~~~

Enchaîner Drive immédiatement après la confirmation du démarrage. Sur les 216 secondes de suivi, la première révocation est demandée à +8 s, la restauration entre +18 et +22 s à la phase retenue de la source, et la seconde révocation à +146 s. La capture attend la fin de la fenêtre et une marge de cinq secondes. Le transport vérifie les noms et empreintes des fragments. Le module audit assure la vérification scientifique et la clôture. Un accusé d’activation isolé ne démontre aucune protection.

Après clôture de C16, utiliser pour C17 son propre dossier, son préfixe relu deux fois, Steps17.ps1 et Invoke-Trg17Step. L’ensemble des objets à identité dédiée conserve un suffixe différent pour chaque tentative.
