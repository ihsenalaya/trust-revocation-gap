# Contre-vérification historique hors P2

Les chiffres proviennent du contre-audit C1. Ils ne mesurent aucun effet des variantes 3.1. Les entrées sont les projections pseudonymisées, sans journaux privés. [Résultats JSON](results.json) · [Calcul et empreintes SHA-256](verify.py)

## P1 et P4

Sur 100 essais, dont trois reprises valides, **66** ont un verdict défavorable. Dans 49 cas, un remplaçant est observé à la fois `Running` et sous Linux. Dans 16 autres, le runtime seul établit une présence active. Pour B22 sigterm, seule l'API signale `Running`, sans lien Linux. Les **65** présences Linux après l'état révoqué se répartissent entre default (26/30), grace0 court (11/30), sigterm (23/30) et grace0 long (5/10). Le nombre de verdicts défavorables vaut respectivement 26, 11, 24 et 5.

Un processus de remplacement est encore observé après la première confirmation API dans 39 essais et après la première confirmation CRI dans 23 essais. Les 12 censures de fin globale concernent sigterm. Une première observation Ready suit l'acquittement HTTP 201 destiné au nom du remplaçant dans chacun des 12 cas concernés. Le nom ne garantit pas l'UID lors de l'éviction. Parmi les 66 verdicts défavorables, 47 n'ont aucun conflit de statut observé. **Ni la consommation CPU de ces processus ni la capacité de répondre n'étaient mesurées.**

## P3 à 80 digests

Parmi les 156 premières vagues valides, 36 ont une charge de 80. Aucune des 36 ne conserve une couverture complète à dix secondes. Avec un travailleur, 297/720 digests passent une première fois à dix secondes et 210/720 gardent cette confirmation jusqu'au dernier relevé. À huit travailleurs, ces comptes valent 778/800 et 196/800. Affecter zéro à 80 confirmations à la vague initiale manquante à un travailleur borne sa couverture à 26,25–36,25 %, contre 24,50 % à huit.

Sur neuf blocs comparables, la différence médiane huit moins un vaut +57,5 points au premier passage à dix secondes, **−5 points** pour la confirmation retenue à dix secondes et +12,5 points à vingt secondes. La dernière confirmation avance de 5,865 s, avec +0,950 s CPU du contrôleur. Les rangs 2 et 8 dans le JSON donnent un intervalle individuel de couverture théorique 96,09 % sous indépendance des blocs et médiane commune continue. Seulement 129/156 vagues ont au moins trois secondes de suivi commun terminal. Le critère restait une observation d'objets API. Les deux horizons ne prouvent pas la permanence d'une extinction.

## P5 aux deux budgets

Chaque budget comporte 30 paires de deux bras de 72 s, dont une paire avec reprise. Chaque bras fournit quatre changements par classe. Les bornes API de chaque changement encadrent la détection depuis la publication. Le calcul soustrait en croix les bornes des moyennes appariées, Adaptive moins PeriodicUniform. Une différence négative favorise Adaptive.

| GET/min | High, s | Low, s | Gain High et perte Low certains dans la même paire | Low > 5 s, Adaptive puis Uniform |
|---|---:|---:|---:|---:|
| 180 | −0,936 à −0,405 | +0,505 à +1,035 | 14/30 | 14–20/120 puis 0/120 |
| 120 | −0,916 à −0,386 | +0,850 à +1,381 | 12/30 | 48–50/120 puis 22–30/120 |

À 180, les 6 458 et 6 470 départs concordent avec les compteurs des 60 bras. Le supplément High se paie par une moindre fréquence Low. Les 1 316 intervalles Low Adaptive entièrement intérieurs dépassent six secondes. À 120, les 4 320 et 4 318 départs incluent un bras Uniform 120-24 à 142 départs pour 143 incréments. L'appel supplémentaire avant le relevé final explique l'écart sans rétablir le critère nominal de coût. L'égalité de coût à 120 reste indémontrée. La stratégie et le paramètre de période variaient ensemble. Les 1 440 événements sont bornés à dix secondes dans ces essais seulement. Les enveloppes bootstrap exploratoires du JSON proviennent de 5 000 rééchantillonnages de paires, graine 20261229, sans correction multiple.

## Rejeu

Depuis ce dossier, le contrôle autonome des huit CSV de C1 et de la projection compacte des 1 440 événements vérifie les empreintes, recalcule les mesures, puis compare le résultat octet pour octet. La seconde commande facultative régénère en mémoire la projection à partir de `p5/series.csv` dans la copie C1 épinglée et compare également les huit entrées originales.

```sh
python3 -I -B verify.py
python3 -I -B verify.py --c1 "$LECTURE_C1"
```

Ajouter `--stdout` pour produire le JSON au lieu de le comparer. Aucun accès au cluster ni écriture de fichier par le vérificateur.
