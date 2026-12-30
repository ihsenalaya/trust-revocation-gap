# Contrôle distinct de l'initialisation réseau

La variante `bg31-261230-01-warm` conserve le périmètre `bg31-261230-01`, les ServiceAccounts et les huit NetworkPolicies. Elle crée de nouveaux Pods et garde leur provenance séparée. Les traces initiales ne sont ni filtrées ni reclassées. Aucun de ces contrôles n'est une unité principale ou un pilote d'admission.

La seule modification expérimentale est un délai fixe de 15 secondes sur chaque client après l'enregistrement de son début et avant la première opération réseau. Le champ `archive_run` distingue les traces. Le compteur commence toujours au cycle 1, séquence 1. Un succès interdit prime sur une couverture incomplète. Les clients conservent leur échéance initiale. Un résultat différent après attente n'identifie pas la cause du premier délai.

```sh
scope=bg31-261230-01
python3 -I -B test_warm.py
python3 -I -B prepare.py probe --run "$scope" --registry "$REG" --nodes "$N0" "$N1"
python3 -I -B warm.py clients --run "$scope" --registry "$REG" --nodes "$N0" "$N1" < serveurs-prives.json
python3 -I -B warm.py audit --run "$scope" < journaux.json
python3 -I -B warm.py recheck --run "$scope" --registry "$REG" --nodes "$N0" "$N1" < controle-prive.json
```

Le rendu ne fait aucun appel au cluster. Réutiliser la procédure de [lecture et retrait](README.md) après vérification des deux copies propres à la variante. Les noms de Pod restent identiques. Les UID d'ouverture sont ceux des **nouveaux** objets. La relecture attend les cinq flux, les huit politiques, puis les cinq Pods et les deux comptes pour le contrôle strict. Elle compare la commande déployée octet par octet avant de réutiliser les contrôles d'identité du parent. Chaque délai observé est calculé dans le domaine monotone d'un seul client. Les mesures d'isolation TCP n'autorisent jamais seules le chargement d'une image historique.
