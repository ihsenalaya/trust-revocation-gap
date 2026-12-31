# HTTP05 nominal · contrôle des renouvellements tardifs

Le lecteur initial `pair.py` contrôle les enveloppes d’application jusqu’à la fermeture de la cible. Sa source `controllers()` fournit les décisions jusqu’à 80 s. Une application postérieure au dernier échantillon peut ainsi manquer à l’index de jointure. Ce cas a été observé pendant la qualification, ce qui ne permet pas de présumer de sa présence dans une paire nominale.

Le [lecteur complémentaire](report_tail.py) vérifie le verrou des outils et les 16 positions de la série. Il remplace en mémoire uniquement la construction de l’index dans `reconcile`. Quand tous les messages sont déjà couverts, le dictionnaire reste identique. Un message supplémentaire exige un bras TRG32 du plan nominal et le [contrôle des signatures et des bornes](../../pilot/localnegative/tail.py) adapté au périmètre h5. Une application supplémentaire doit être un renouvellement de confiance valide, après le relevé 160 et avant la fermeture du processus. Les références du journal, du canal, de l’ancre, de la source, du conteneur et de la génération restent obligatoires.

Le lecteur contrôle toutes les applications, y compris les applications tardives. Les preuves et le journal transmis au calcul des verdicts conservent leur borne initiale de 80 s. Aucune ligne de trace n’est retirée. Les 161 prélèvements restent requis. Une génération tardive ne peut pas justifier un prélèvement. Les lectures terminales du contrôleur sans livraison ne démontrent aucun effet sur la cible. Une qualification n’entre jamais dans ces tableaux.

```bash
python3 -I -B test_report_tail.py --tools "$named" --aks "$aks31"
python3 -I -B report_tail.py --tools "$named" --aks "$aks31" --single "$dual"
python3 -I -B report_tail.py --tools "$named" --captures "$captures" --aks "$aks31" --pairs 1 --out "$out" --validate
```

Le contrôle individuel ne publie aucune comparaison. Pour une paire complète, reprendre les mêmes options que [le rapport nominal](README.md) avec `--write` puis `--check`. Le test de portée n’est pas une acquisition. Les tests de rejet sur la première preuve de qualification restent séparés dans [test_tail.py](../../pilot/localnegative/test_tail.py).
