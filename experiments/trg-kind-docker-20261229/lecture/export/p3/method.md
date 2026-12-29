# P3 · Lecture des tableaux

Le journal 2.2 doit prolonger octet pour octet le journal 2.1 authentifié. Les empreintes des
deux protocoles et de la preuve de filiation sont contrôlées avant tout calcul. Les résultats
hérités ne sont pris en compte qu'une fois. La colonne protocol_version donne leur origine.
Les colonnes from_21 et from_22 décomposent l'effectif analysé. L'export lit les lignes start et end du
journal et exige un marqueur replayed postérieur pour publier les mesures. Il vérifie la cohérence des
résumés et des bornes. Il ne refait pas le rejeu des journaux bruts.

Les tableaux pilot isolent les qualifications et les paliers. Les tableaux supplementary
isolent les quatre contrôles indépendants S01 à S04, avec leurs propres premières tentatives.
Ils ne modifient ni les effectifs ni les appariements de la série principale. Les tableaux main ne portent que sur les
lignes P3 du plan commun aux protocoles 2.1 et 2.2. Une cellule correspond à la taille de vague et au nombre de workers du
contrôleur. Une vague constitue une répétition. Les identifiants Q et M sont des ordinaux locaux.
Les numéros de bloc des pilotes ne permettent aucun appariement avec les séries principales.

Le tableau waves contient une ligne par résultat rejoué. Les cellules first retiennent la première
tentative de chaque ligne. Les cellules slots autorisent le résultat rejoué après une invalidation,
une seule fois. Une première tentative invalidée reste inconnue dans first. Les tentatives invalides,
non closes et closes sans marqueur de rejeu sont dénombrées séparément. Aucune valeur n'est
imputée à une vague non démarrée. Les deux vues ne doivent pas être additionnées.

Les colonnes confirmed à 5, 10, 30 et 60 secondes comptent les artefacts vérifiés depuis leur propre
publication. Les taux utilisent tous les artefacts des vagues analysées, censures comprises.
Les intervalles min_started et max_started divisent par le nombre d'artefacts des lignes démarrées.
La borne supérieure ajoute les lignes sans mesure exploitable et les artefacts dont l'absence de
confirmation correspond à une lacune d'observation. Ces bornes de sensibilité ne sont pas des
intervalles de confiance. Les bornes wave_ok considèrent les seules lignes sans mesure comme
indéterminées. Les résultats censurés ne comptent pas comme succès.

Le suivi strict compare le début de la dernière liste Pods à l'origine commune de la période de
surveillance continue. Le seuil est de trois secondes. Les trois colonnes follow donnent les bornes
inférieures de durée depuis cette origine, en secondes, pour Pods, évaluations et Deployments.
Une valeur négative reste signée. Une origine absente laisse les bornes vides. three_streams_3s exige
les trois débuts à trois secondes ou plus dans une analyse de sensibilité. legacy_verdict rapporte
l'ancien critère produit par le rejeu. Une vague ok exige le suivi strict Pods et toutes les
confirmations à 60 secondes. Les censures d'horizon et de suivi peuvent se recouvrir.

La convergence observée va de la première publication à la dernière vérification de la vague entière.
Elle reste vide si un seul artefact manque. Une convergence complète peut donc être observée après
l'horizon ou avec un suivi insuffisant. Les tableaux séparent sa description brute, la sous-population
ok et les éventuelles observations de vagues censurées. Aucune censure n'est remplacée par 60 s.
Les médianes de temps ont un effectif explicite, sans correction de censure.

controller_cpu_s est la différence du compteur CPU du contrôleur sur la fenêtre de métriques.
controller_cpu_cores est son rapport à la durée de cette fenêtre. controller_rss_peak_MiB est le
maximum échantillonné. manager_cpu_s concerne le gestionnaire, ses observateurs et la source embarquée
sur leur propre fenêtre. manager_rss_high_MiB est le maximum du processus depuis son démarrage et
peut hériter des vagues antérieures. Les deux fenêtres et les deux processus sont distincts.
La profondeur de file et le nombre actif sont des maxima échantillonnés. queue_mean_s et work_mean_s
décrivent les durées moyennes de file et de travail par vague. Les médianes donnent le même poids à
chaque vague. Les weighted_mean_s pondèrent par le nombre d'événements instrumentés. Les compteurs
absents restent vides. Ces mesures descriptives ne désignent pas à elles seules un goulot causal.
