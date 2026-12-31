# Lecture et retrait C18, nœud B

Cette édition est distincte de C17. Elle conserve le trafic, les sondes applicatives, le délai de réponse de 180 ms et les fenêtres de C17. Les identités et trois images sont dédiées à C18. L’image des trois sondes reste celle de C17. Le lecteur exige le préfixe, la chaîne complète et deux relectures indépendantes de chaque archive comme auparavant. Il refuse un lanceur non épinglé, un ancien journal et une attribution à un autre nœud.

## Lecture privée

Depuis ce dossier, dans un nouveau processus Python à chaque commande, avec les deux reçus du fichier de capture et les deux reçus du préfixe déjà vérifiés, exécuter

```powershell
$json = & $py -I -B ./replay_idle.py $dir --copies $copyA $copyB --prefix $pa $pb
if ($LASTEXITCODE -ne 0) { throw 'Échec du rejeu privé' }
$file = Join-Path $dir 'replayed-mixed.json'
$bytes = [Text.Encoding]::UTF8.GetBytes(($json -join [char]10)+[char]10)
$stream = [IO.File]::Open($file,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
try { $stream.Write($bytes,0,$bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
& $py -I -B ./review_app.py 18 --root $work --copies $copyA $copyB --prefix $pa $pb
& $py -I -B ./review_app.py 18
```

Le premier reçu reste privé. Le deuxième lecteur vérifie à nouveau les signatures, la filiation des messages et le compteur applicatif. Il extrait `C18/operations.csv` et `C18/result.json`. Le delta CPU concerne les trois processus de sondage, comparés à C17 sur le même démarrage Linux. Les octets de ces journaux de référence sont rapprochés de l’archive C17 scellée que lie le préfixe C18. Le dernier appel recalcule les totaux publics à partir du CSV. Le seul rejeu public ne vérifie ni les données privées ni l’origine des chiffres CPU.

## Refus suivi d’une relecture

Le contrôle `agent.read32.early_mixed` porte sur le flux signé complet. Il identifie la seule situation où la temporisation de 125 ms est omise après fermeture effective. La dernière autorisation en vigueur était de génération g. Le journal signé et l’ancre attestent g+1, tandis que la projection en lecture indique encore g appliquée. Les empreintes des cartes de données et de l’enregistrement de g+1 sont recalculées depuis les preuves signées. Une simple observation du stade `channel_mixed` ne suffit pas.

Le refus conserve l’ancien bail fermé. La relecture unique exige une réserve d’au moins 375 ms au refus et un lien direct vers sa séquence. Le rétablissement exige sept GET probants, la même identité, un bail encore valide et la preuve exacte de g+1. Une nouvelle erreur conserve le refus. Elle ne permet ni reprise en chaîne ni réouverture de la même génération. Pour les autres refus la borne de 125 ms demeure inchangée. L'instant de l'échéance interne du prochain minuteur n'est pas signé. Il est donc impossible de recalculer la totalité du budget d'E/S depuis les seuls reçus.

Une tentative de reprise peut démarrer au-delà de 125 ms. Conserver alors le délai observé. Sans reprise éligible, le contrôle d'accélération reste `NOT_RUN`. Même une réouverture rapide ne prouve aucune continuité des sessions ni aucun gain causal. Les délais de transport et l’exécution des messages différés se vérifient séparément.

## Clôture du seul C18

Charger `CloseMixed.ps1` depuis ce dossier. Le contrat de `Invoke-TrgMixedClose` reste celui de C17. Contrôler Snapshot et ses deux copies avant Quiesce. Sur réussite native confirmée et sauvegarde des deux copies du retrait, utiliser Access. En cas d’échec natif sans reçu, la branche Inspect puis Kept nécessite deux relectures identiques de l’inventaire et conserve les épingles. Elle ne prouve aucun détachement. Conserver également `reassembled/close-c18/permit-c18.txt` et son empreinte. Les six déploiements antérieurs doivent être inactifs et les anciens journaux intacts. `Restore-TrgMixedTemplates` rétablit les six modèles techniques et produit `restored-mixed.json`. Aucun droit ni chemin de nettoyage supplémentaire.

## Tests locaux hors campagne

Sous Linux avec Python, cryptography, bash et jq, exécuter `python3 -I -B test_early.py` puis `python3 -I -B test_audit.py`. Sous PowerShell, exécuter `./test_close.ps1` pour le parseur des reçus. Ces commandes n'utilisent ni le réseau ni le cluster.
