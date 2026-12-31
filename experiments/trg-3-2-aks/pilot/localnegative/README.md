# HTTP05 · connexion locale témoin sous révocation

Cette variante est réservée à la qualification hors série sur trois bras. Elle répond à une seule question. Un second port local peut-il établir une connexion vers le même serveur au moment où le GET de santé reste autorisé ?

Le processus de la cible reste seul dans son cgroup. Les contrôles d’identité du programme et `g.check()` sont inchangés. La nouvelle goroutine ne lit et ne modifie aucune carte BPF. Elle conserve le même ELF et ne fait aucun appel au serveur Kubernetes. Elle s’active seulement pour la cible de `trg31-hc-a` sur les identifiants `nv32h-01-1-h5q` et `nv32h-01-2-h5q`, campagne `contrast-h05-event`. Le premier identifiant accepte également le suffixe de campagne `-c`. Les autres campagnes gardent leurs images initiales.

## Mesure et limites

- Toutes les quatre sondes de santé, la goroutine reçoit une notification de réservation de port. La notification suit la création de l’exception sur les deux bras filtrés. La file bornée couvre les 80 notifications prévues. L’émetteur ne sollicite aucune nouvelle permission.
- Chaque notification déclenche un seul `connect` TCP IPv4 non bloquant depuis un autre port vers 127.0.0.1:8080. Aucun message applicatif, nouvel écouteur, nouvel essai ni nouvelle règle. Le délai limite est de 180 ms. Les quatre flux HTTP gardent leurs 320 créneaux respectifs.
- Le retour de l’appel système et l’état final de la socket sont datés séparément. La correspondance avec un GET simultané exige une réponse HTTP correcte, un retour de `connect` avant la fin du GET, avant le début du retrait du port et avant son échéance BOOTTIME. Un échec ou une expiration doit être accompagné d’une croissance des rejets sortants sur les relevés encadrants de même génération pour compter comme preuve corroborée. Cette augmentation agrégée ne permet pas l’attribution d’un paquet individuel.
- L’intervalle de retrait est borné par la fin d’activation locale et le début du rétablissement local, dans le temps monotone du même Pod. Les intervalles chevauchant une transition restent ambigus. Une connexion réussie entièrement sous retrait est un échec. La perte d’un GET de santé est aussi un échec. Une observation manquante, un ordre ambigu, un refus TCP ordinaire sous retrait ou une absence de contrôle corroboré rendent la propriété inconclusive en l’absence de violation établie.
- Le verdict favorable exige la couverture des 80 créneaux, une santé complète, les témoins avant et après, aucun succès sous retrait et au moins un refus local corroboré chevauchant une autorisation de santé. Le lecteur donne les effectifs de chevauchement réellement observés. Dans le bras sans filtre, les 80 ouvertures sont attendues.
- La capture intacte `target.full.log` est conservée. La séparation en `target.log` et `local-negative.jsonl` se fait sans conversion de timestamp ni modification des numéros HTTP. Les deux projections sont vérifiées octet pour octet. La durée du traitement supplémentaire est incluse dans les ressources du processus cible. Aucun coût marginal isolé n’est estimé.
- Le processus de confiance et le serveur sont communs aux deux sondes locales. Cela ne démontre ni une isolation contre la compromission du processus ni l’absence d’autres canaux. Le comparatif avec le filtre complémentaire ne distingue pas tous les effets des deux filtres.

## Recette privée

Partir du [contexte nommé](../../neuvector/http05/build.py) sous Linux. Pour la filiation de l’ELF et du qualificateur, conserver les valeurs de [HTTP05](../selective/HTTP05.lock.json). Les répertoires de sortie sont neufs et hors du dépôt.

```bash
python3 -I -B ../../neuvector/http05/build.py http "$base05/http" "$parent"
python3 -I -B build.py "$parent" "$out"
python3 -I -B test_review.py
```

Le manifeste des sources parentes donne `692edf137164278a1d767c4dd1589b65ec4f889f8f2ea060c180eab2d23c9d60`, celui du contexte dérivé `2299c653dcc2ac6f4ed7886079d47da1c6cf8f47c17f36ba3afc45e890799be4`. Le Dockerfile effectue la vérification de l’ELF, les tests Go, la compilation et les empreintes avec les mêmes arguments `REGISTRY`, `CHECKER` et `ELF` que HTTP05. Le digest HTTP de la nouvelle construction sert uniquement aux trois bras de qualification.

```bash
python3 -I -B edition.py --root "$event" --out "$dir" --http "$digest_http_qualification" --control "$digest_controle"
q="$dir/qualification"
python3 -I -B "$q/review_event.py" --root "$q" --aks "$aks31" --observer "$observer"
python3 -I -B "$q/review_event.py" --root "$q" --aks "$aks31" --observer "$observer" "$ebpf_dual" "$reference_dual" "$combined_dual"
```

Le premier appel au lecteur vérifie uniquement le rendu. Le second exige les deux copies de chacun des trois bras et expose `phases[].local_negative` en complément des verdicts HTTP. Les contrôles initiaux restent indépendants. Cette documentation n’annonce aucune acquisition.

## Projection publique et garde des noms

Le [lecteur](public.py) refuse les images et manifestes étrangers à cette édition. Il charge la [projection des quatre flux](../../results/actuator/export.py) après contrôle de son empreinte et la relie au lecteur de qualification H05. Sans chemin de preuve, seul le rendu est testé. Un bras vérifié donne quatre lignes HTTP. Trois bras dans l'ordre donnent douze lignes après contrôle de leur comparabilité. Les colonnes `negative_` figurent sur la ligne de santé de la cible. Elles décrivent les 80 ouvertures TCP supplémentaires et ne s'ajoutent à aucun compte HTTP. Les indicateurs de bras sont répétés sur les lignes et ne doivent pas être additionnés. Les champs non applicables restent vides.

```bash
python3 -I -B public.py --root "$q" --aks "$aks31" --observer "$observer" --out "$table" "$ebpf_dual" "$reference_dual" "$combined_dual"
python3 -I -B public.py --root "$q" --aks "$aks31" --observer "$observer" --check "$table" "$ebpf_dual" "$reference_dual" "$combined_dual"
```

Le [chargeur PowerShell](Retire-Http05.ps1) authentifie l'inventaire local avant utilisation et ne change aucun fichier gelé. Il conserve le contrôle des deux copies et des identités du retrait initial. Son option `-CheckOnly` ne déclenche aucun appel distant. Les seules adaptations portent sur la phase admissible, le nom h5q ou h5 et l'emplacement du lecteur. Sur les essais nominaux, seules les opérations de conservation et de vérification sont acceptées. Pour le combiné, le nom de la qualification initiale ne peut être repris qu'après conservation vérifiée, double sauvegarde et libération conditionnelle par la procédure de qualification. Le lien du dossier d'archive au même UID de journal est vérifié indépendamment du nom.

```powershell
. ./Retire-Http05.ps1
Invoke-TrgHttp05Journal -Root $q -Stage preserve -Path $path -Uids $uids -Python $py -CheckOnly
```
## Renouvellement hors fenêtre

Le lecteur initial arrêtait son tableau de preuves à 80 s, alors que le dernier message appliqué à la cible pouvait arriver après le prélèvement 160 et avant la fermeture du processus de mesure. Cette différence produisait une clé absente à la jointure. Aucun changement de délai ni de signal n'est appliqué.

Le [complément de lecture](tail.py) intervient uniquement en mémoire pour ces trois bras. Il vérifie la chaîne de génération, les signatures de décision et la continuité des écritures après la borne. Pour tout renouvellement appliqué tardivement, il reprend aussi les signatures de source, l’ancre observée, le canal, les identités et l’ordre après le dernier échantillon et avant la fermeture. Une génération tardive mentionnée par un échantillon n’est jamais admise. Un renouvellement du contrôleur après la dernière application ne peut justifier aucun effet sur la cible. La vérification de ces dernières entrées du journal ne prétend pas disposer d’une preuve d’application ou d’une observation indépendante de la source après la fermeture des capteurs.

Deux calculs du lecteur d’activation d’origine doivent ensuite donner exactement le même résultat. Le premier vérifie toutes les applications, le second utilise la fenêtre de référence sans les renouvellements tardifs vérifiés. Les 161 prélèvements, les quatre flux et les limites temporelles restent identiques. Le [lecteur JSON](review_tail.py) et [l’export CSV](public.py) ajoutent ce contrôle à l’édition gelée sans la modifier. Le premier accepte un bras seul ou les trois bras ordonnés. Le test vise spécifiquement la première archive avec renouvellement 47.

```bash
python3 -I -B review_tail.py --root "$q" --aks "$aks31" --observer passive "$ebpf_dual"
python3 -I -B test_tail.py --root "$q" --aks "$aks31" --observer passive "$ebpf_dual"
```

Le test travaille exclusivement en mémoire. Les 16 altérations ciblées sont rejetées. Les modes `--out` et `--check` de la projection ont produit puis vérifié le même fichier temporaire privé. Un octet supplémentaire a déclenché le code 3.