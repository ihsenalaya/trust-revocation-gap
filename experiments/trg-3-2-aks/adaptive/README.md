# Contrôle ciblé des échéances Adaptive

Six reprises indépendantes, dans l’ordre HG 05 à 10. Les sources de comparaison sont les deux lots vérifiés de la branche 3.1 au commit 07da02f0c5da616bfb29057d365ca64c247cfd27. Le second passage conserve les stimuli, les 12 artefacts, les priorités, la fenêtre de 72 s, un worker et le budget de 120 ou 180 GET/min du rang. La série 88 ne change pas.

L'image Adaptive88B window01 est épinglée dans prepare.py. Le calendrier réserve de la marge à Low, au prix d'un déplacement des lectures Medium. Le budget nominal et les seuils de fraîcheur restent inchangés. Mesurer aussi le maximum de départs GET sur toute fenêtre glissante de 60 s et le coût complet sur 72 s. Tout dépassement reste visible. Une source interrogée à temps ne garantit pas la ponctualité des écritures Kubernetes. Ce passage ne constitue pas un essai randomisé contemporain.

Depuis la racine 3.2, AKS_ROOT désigne la racine 3.1 AKS, DEST un dossier privé neuf. La préparation vérifie les empreintes des scripts parents.

```sh
python3 -I -B adaptive/test_adaptive.py "$AKS_ROOT"
python3 -I -B adaptive/prepare.py --aks-root "$AKS_ROOT" --dest "$DEST"
```

Utiliser le rendu privé New-A32BManifest du fichier render.ps1 généré et un seul producteur actif. Le journal de chaque tentative est distinct. Relire les deux copies Blob via Test-A32BReplicaPair, conserver chaque JSON vérifié en privé et exécuter cleanup.py sur les mêmes deux copies avant le rang suivant. Générer les projections avec compare.py --aks-root "$AKS_ROOT" suivi des rapports relus. Ne relancer qu’une invalidité documentée. Le résultat par classe inclut les dépassements de τ et les temps de détection. Le coût total figure une fois par bras.
