# HG07 — délai de détection et cadence de lecture

[Comparaison HG, E, F et G](../../results/hg07/h07.csv) · [Données du diagnostic](diagnostic_h07.csv) · [Recalcul](decompose.py)

Les quatre bras ont chacun 12 retraits, soit quatre par priorité. Ils partagent les mêmes stimuli et proviennent de sessions différentes. Les différences portent sur des durées internes à chaque essai. Les bornes traduisent l’incertitude de mesure. Ce bloc ne donne pas quatre répétitions indépendantes de la stratégie.

## Décomposition de l’écart Medium

Par rapport à HG, G a confirmé les quatre retraits Medium plus tard. Le délai moyen de publication à confirmation observée par l’API augmente de 211 à 784 ms. L’écart apparaît déjà au moment du PUT. Le lecteur privé a apparié, pour chaque cible, une seule requête d’écriture compatible et la même version de ressource. On borne le délai de la publication à cette écriture entre le début du PUT et la réception des en-têtes de réponse. Il reste incertain quand l’API a persisté le statut à l’intérieur de cette fenêtre.

| Comparaison de G | PUT moyen de G moins celui du témoin (ms) | Plus lents / retraits | Plus rapides / retraits |
|---|---:|---:|---:|
| Medium contre HG | +423,794 à +463,474 | 4/4 | 0/4 |
| Medium contre E | −3 728,157 à −3 695,695 | 0/4 | 4/4 |
| Medium contre F | −2 021,136 à −1 988,581 | 1/4 | 3/4 |
| High contre F | +421,425 à +454,892 | 3/4 | 1/4 |
| Low contre HG | −807,103 à −766,392 | 0/4 | 4/4 |

Les 52 intervalles de lecture Medium de HG et les 52 de G sont tous rattachés à une seule consultation et à l’échéance précédente. Ils comprennent les intervalles traversant les deux bords de la fenêtre nominale. Chaque bras compte 48 GET Medium dans la fenêtre. La file calcule la prochaine échéance à partir du début de traitement. La durée du traitement précédent n’est donc pas additionnée à la période.

| Écart des sommes sur les 52 intervalles, G moins HG | Millisecondes |
|---|---:|
| Période, 52 × (6 050 − 6 000) | +2 600,000 |
| Attente en file | +256,001 |
| Variation du décalage entre départ du traitement et fin du GET, bruit d’horloge compris | +69,543 |
| Somme des écarts entre fins de GET | +2 925,544 |

Ce cumul porte sur quatre cibles et toute la fenêtre. Il ne chiffre pas la part causale de chaque composante dans les quatre délais de détection. Le moment du retrait par rapport au prochain GET compte aussi. À titre d’exemple, en High contre F, trois événements sont plus lents et un est plus rapide d’environ 2,94 s. G consacre 60 GET à High contre 64 pour F. F échelonne le premier accès Medium. La phase de départ et les périodes changent ensemble. Aucune famine ni erreur d’API n’est nécessaire pour expliquer une détection tardive.

## Pourquoi la période de 6 000 ms est exclue

La [garde par cible](../capped/apply.py) réserve le prochain départ après le retour de la requête, même en cas d’erreur. Le [test des plafonds](../capped/limits_test.go) exige un espacement minimal strictement inférieur à la période. Pour une fenêtre semi-ouverte de largeur W, quatre cibles par classe et des espacements g, la borne est la somme sur les trois classes de 4 × plafond(W / g). Le [test du débit moyen](../advance/advance_test.go), appliqué à [G](overlay.py), exige en plus un débit nominal au plus égal à celui de E. Les pics réels de chaque trace restent à vérifier séparément.

| Période / minimum Medium (ms) | Borne 60 s / 72 s (GET) | GET nominaux par minute | Contraintes |
|---|---:|---:|---|
| 6 050 / 6 010, G | 120 / 144 | 115,5440 | respectées |
| 6 000 / 6 000 | 120 / 144 | 115,8746 | minimum égal à la période et débit supérieur à E |
| 6 000 / 5 999 | 124 / 148 | 115,8746 | plafonds et débit supérieurs |
| 6 025 / 6 010, borne entière | 120 / 144 | 115,7086 | respectées |

À périodes High et Low de G fixes, le débit nominal est 240 000 × (1/5 000 + 1/p + 1/8 610) GET/min pour p en ms. La contrainte imposée par E, environ 115,7095 GET/min, donne p ≥ 6 024,8567446 ms. La [variante H](minimum/README.md) utilise le premier entier admissible. Ce calcul ne lit aucun instant de retrait. La durée entre deux consultations réelles reste soumise à l’attente et à la réponse précédente.

## Vérification hors ligne

Depuis ce dossier, le premier appel recalcule les écarts publics. Le second reconstruit les données à partir des entrées déjà relues sur les deux copies et les compare octet par octet. Les noms de cible sont remplacés par des indices de 1 à 4, dans l’ordre identique du plan de chaque priorité. Le fichier ne contient ni adresse ni horodatage absolu.

```sh
python3 -I -B decompose.py
python3 -I -B decompose.py --work "$DOSSIER_PRIVE"
```
