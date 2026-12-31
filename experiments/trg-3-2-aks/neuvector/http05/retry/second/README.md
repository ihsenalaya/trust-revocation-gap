# HTTP05 avec reprise du second bras de la paire 02

La première exécution de 02‑1 (NeuVector) est conservée. Le contrôle de décalage entre horloges a refusé la première exécution de 02‑2 (TRG32). Le lecteur rejoue ce refus et vérifie les deux archives privées et leurs journaux, leurs empreintes, les identités, les émissions signées et l'absence de recouvrement. Le seuil reste 5 ms. Ce code ne permet de lancer que le second bras avec le suffixe H5R, et n'autorise aucun effacement de journal.

Depuis ce dossier, définir les arguments privés du lanceur de comparaison.

```powershell
$nv = @('--original',$original,'--tools',$tools,'--captures',$captures,'--aks',$aks)
& $py -I -B launch02.py @nv --run nv32h-02-2-h5r --phase comparison --campaign nv32h-h5r --nodes $node0 $node1 --registry $registry --http sha256:1cbd401b8cf043510bd84bfbd984d2ecc421f03036b739d413e1d5a52ccbe133 --out "$captures/comparison-nv32h-02-2-h5r-np15"
```

Utiliser le même transport et la même procédure de sauvegarde et de retrait que H5R. Le lanceur refuse un dossier de tentative déjà existant.

```powershell
& $py -I -B check02.py @nv --validate
& $py -I -B check02.py @nv --out $public --write
& $py -I -B check02.py @nv --out $public --check
& $py -I -B check02.py --public --out $public --check
```

Les deux lecteurs épinglés tournent dans des interpréteurs séparés. Les conditions communes incluent cluster, namespace, profils HTTP, placement, démarrages des nœuds, CNI et empreintes des moteurs. Les digests distincts des images du contrôleur et des sondes, les identités d'exécution et le rattachement de la reprise sont explicités dans le CSV. Un refus de la preuve interdit l'export. Le mode public ne refait que les contrôles visibles dans la projection et ses empreintes.

Ces deux bras H5 et H5R forment un rapprochement descriptif d'éditions distinctes. Ils restent hors dénominateurs homogènes et hors qualifications. Aucun effet indépendant d'une différence de version ni aucune attribution par paquet ne peut être déduit de ce seul rapprochement.
