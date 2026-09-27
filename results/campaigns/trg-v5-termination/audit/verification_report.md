# Vérification de la campagne `trg-v5-termination`

Vérification effectuée le 27 septembre 2026 à partir des fichiers présents et
d'une lecture du cluster `kind-trustgap`. Aucune campagne n'a été relancée.
Les scripts, les résultats bruts, le manuscrit et la synthèse originale ont été
conservés. Les deux fichiers de ce répertoire sont les seuls livrables ajoutés.

## État réel

Le profil `default` corrigé est **terminé : 30/30 résultats marqués `ok`**,
et non 18/30. La dernière ligne de `../rerun_default.log` confirme la fin.
La relance s'est déroulée le 27 septembre de **17:42:29 à 18:02:47, heure de
Paris**. `grace0` et `sigterm` comptent également 30 résultats `ok` chacun.
Aucun processus de campagne actif n'a été trouvé lors du contrôle ; les
Deployments expérimentaux et les ArtifactTrustAssessments ne sont plus présents.
L'opérateur et la source de preuves sont encore actifs.

Les trois fichiers actuels contiennent chacun les répétitions 0 à 29,
sans doublon de `run_id`, avec deux Pods avant révocation et zéro Pod Running
du workload utilisant le digest révoqué à la fin. Les 60 UID initiaux sont
distincts au sein de chaque profil. Chaque essai contient aussi une confirmation
d'absence de conteneur par le watcher du runtime.

## Correction de la contamination

L'ancienne série `e2e_trials_trg-v5-termination.jsonl.contaminated_bak` contient
15 essais avec quatre Pods initiaux au lieu de deux, et 10 délais
état → demande de suppression négatifs, allant de −25 à −9 secondes.

Le runner corrigé attend les anciens Pods encore Running et en suppression
(`scripts/phase10/run_digest_postcondition_experiment.py:283`), puis exclut
les Pods ayant déjà un `deletionTimestamp` de la population initiale
(ligne 421). La nouvelle série `default` présente deux Pods initiaux dans
30/30 essais, une grâce observée de 30 secondes et aucun délai calculé négatif.
Ces éléments soutiennent la correction du problème observé ; les snapshots
initiaux sauvegardés ne contiennent toutefois pas eux-mêmes `deletionTimestamp`.

## Chiffres recalculés

Médianes, en secondes, calculées sur les 30 résultats actuels de chaque profil :

| Profil | Révocation → absence stable dans l'API | État REVOKED → absence stable dans l'API | État REVOKED → premier échantillon runtime sans conteneur |
|---|---:|---:|---:|
| `default` corrigé | 36,986278 | 33,118888 | 30,511599 |
| `grace0` | 6,528582 | 2,749754 | 3,005063 |
| `sigterm` | 7,172068 | 3,439257 | 0,989155 |

Le dernier endpoint est le premier échantillon sans conteneur d'une séquence
ensuite confirmée stable ; ce n'est pas l'instant exact de sortie du processus.
Les statistiques détaillées sont dans
[`termination_analysis_recomputed.json`](termination_analysis_recomputed.json),
avec les empreintes SHA-256 des entrées et les réserves d'interprétation.

## Points à résoudre avant intégration aux résultats finaux

1. **La synthèse originale est périmée.** Le recalcul avec la sauvegarde
   contaminée et les deux autres profils reproduit exactement l'intégralité
   de `../termination_analysis.json`. Ce fichier contient donc encore les
   anciens chiffres, notamment les délais négatifs. Le recalcul séparé fourni
   ici utilise les nouvelles données sans écraser cette trace historique.

2. **L'endpoint API ne prouve pas l'arrêt du conteneur au même instant.**
   Le runner fixe `t_effective` à l'absence API (ligne 516), puis attend la
   confirmation runtime (ligne 523) sans modifier ce timestamp. Pour `grace0`,
   le premier échantillon runtime sans conteneur arrive après `t_effective`
   dans 26/30 essais (écart médian sur les 30 : +0,300 s ; maximum : +0,877 s).
   Les répétitions 6 et 17 ont aussi un échantillon rapportant RUNNING horodaté
   après `t_effective`. L'heure est prise après la commande CRI : sa durée
   fait partie de l'incertitude. Il faut distinguer les deux endpoints ; le
   classement `grace0`/`sigterm` s'inverse selon celui utilisé.

3. **Les données conservées ne suivent plus le protocole intercalé annoncé.**
   `grace0` et `sigterm` ont été recueillis avant la relance complète de
   `default`. `campaign_metadata.json` et `run_order.jsonl` décrivent la
   campagne initiale. Documenter la relance et cette limite est nécessaire ;
   une comparaison strictement intercalée nécessiterait une nouvelle campagne.
   Les tests statistiques recalculés ne suppriment pas ce facteur temporel.

4. **Deux fenêtres de stabilité présentent une discordance d'horodatage.**
   Les timestamps UTC donnent 0,879157 s pour la stabilité runtime de
   `default`, répétition 8, et 0,863614 s pour la stabilité API de `sigterm`,
   répétition 13, alors que le seuil déclaré est 1 s. Le code teste ce seuil
   avec `time.monotonic()` mais ne sauvegarde pas ces durées. Une différence
   entre horloges est une explication possible, non démontrée par les fichiers.
   On ne peut donc pas confirmer indépendamment le seuil pour ces deux fenêtres.

5. **La réussite de l'orchestrateur ne suffit pas à valider une campagne.**
   `run_termination_campaign.py:102` ignore le code de retour des sous-processus.
   Le runner retourne aussi 0 après des essais marqués `error` (comportement
   préexistant). Aucun essai `error` n'a été trouvé dans les 90 lignes actuelles,
   mais les prochaines campagnes devraient faire échouer explicitement leur
   validation si des essais manquent ou échouent. De même, `list_pods` retourne
   une liste vide lors d'une erreur kubectl (ligne 76, préexistant), ce qui peut
   fausser une mesure API ; les données enregistrées ne permettent pas de savoir
   si une telle erreur transitoire s'est produite.

Deux précautions supplémentaires concernent l'interprétation : les timestamps
du contrôleur et de suppression sont à la seconde, donc les 58 valeurs
observables de délai état → suppression égales à zéro ne prouvent pas une
latence nulle. Le ratio nommé `grace_period_share_of_state_to_effective`
(médiane recalculée : 95,02 %) inclut tout le délai demande de suppression →
disparition du Pod, et pas seulement la grâce configurée.

Le manuscrit et les documents de traçabilité décrivent toujours `trg-v4-final`.
Cette campagne complémentaire n'y a pas encore été intégrée. Les modifications
et fichiers laissés par Claude ne sont pas commités.

## Vérifications exécutées

- Lecture des journaux, métadonnées et 120 lignes JSONL, sauvegarde comprise.
- 3 278 assertions sur les 90 lignes actuelles : identifiants, répétitions,
  digests, populations initiales/finales, paramètres de grâce, horodatages,
  calculs des intervalles et stabilité. Deux assertions de stabilité UTC
  signalées ci-dessus ; les 3 276 autres satisfaites.
- Recalcul des statistiques avec les fonctions du script d'analyse existant,
  et reproduction exacte de la synthèse ancienne à partir du backup contaminé.
- Vérification de syntaxe des trois scripts Python concernés.
- `python3 -B scripts/phase10/test_evidence_source.py` : **9 contrôles réussis**,
  sur un serveur HTTP local isolé, avec signature Ed25519 et injection de fautes.
- Lecture de l'état courant du cluster et des processus, sans mutation.

**Conclusion : aucun essai ne manque. La correction observée est cohérente avec
les nouvelles données, mais la synthèse et la présentation méthodologique doivent
être mises à jour avant de déclarer cette campagne entièrement validée.**
