# Contre-audit P2 · Combien de temps la cible répond-elle encore ?

**Dans les 30 quarantaines, une requête démarrée plus de 5 s après création de la NetworkPolicy a encore obtenu une réponse valide.** La dernière réponse réussie arrive après un délai médian borné entre **19,557 et 19,571 s** depuis la création. Dans l’essai 3, le plus tardif, elle arrive entre 34,260 et 34,269 s. Chaque estimation est fondée sur le succès HTTP et l’identité attendue de la cible. La réutilisation éventuelle d’une session reste une question distincte.

[Exposition de chaque essai en secondes](results/exposure_s.csv) · [Chronologie complète des 30 essais](results/chronology.csv) · [Interprétation du code TRG et Cilium](MECANISME.md) · [Comparateur proposé](PLAN.md)

## Ce que les réponses et les paquets prouvent

Le rejeu historique 2.5 vérifie 43 tentatives et 336 suivis. Il écarte les deux pilotes des statistiques et conserve l’incident de décodage de l’essai 27, suivi de sa reprise liée. Sur 40 unités principales, 30 quarantaines disposent d’une attribution indirecte et d’un retour vérifié. Les [10 témoins sans révocation](results/controls.csv) ont 9 600 requêtes sur les quatre flux, zéro erreur et zéro rejet, dont 2 400 requêtes vers la cible et 2 131 sondes appariées à des transmissions recevables. Il n’existe aucune acquisition nouvelle dans ce lot.

| Horizon après création | Essais avec une requête réussie lancée au moins aussi tard |
|---|---:|
| 5 s | 30/30 |
| 10 s | 24/30 |
| 15 s | 19/30 |
| 20 s | 14/30 |
| 25 s | 10/30 |
| 30 s | 1/30 |
| 35 s | 0/30 |

Ces [comptages](results/horizons.csv) décrivent des succès observés ultérieurement. Ils ne mesurent pas la disponibilité continue à chaque instant. Les bornes haute et basse donnent les mêmes effectifs pour ces seuils.

- Sur 6 939 requêtes entièrement postérieures à la création, 2 218 réussissent. Il en reste 1 892 après la première observation de la règle importée, et 477 après le dernier relevé montrant encore l’identité initiale. Ces derniers succès existent dans 30/30 essais.
- Parmi les 1 892, 1 882 ont un port inédit vers la cible dans le journal observé. Sur ces dernières, 1 881 ont un paquet transmis vers l’endpoint portant l’ancienne identité. Les 7 352 événements FORWARDED correspondants sont **tous EGRESS**, sans attestation de SYN entrant. Les 30 dernières réponses sont sur des ports inédits avec un tel événement. La preuve de réponse vient du journal HTTP. Un port inédit et un événement de sortie ne suffisent pas à établir l’ouverture d’une nouvelle connexion.
- Les 9 508 rejets bruts comprennent 9 442 événements INGRESS compatibles avec 4 721 sondes distinctes en échec. Les 4 721 ont chacune plusieurs événements. Le contrat complet crédite 3 141 sondes distinctes. Les 30 premiers rejets compatibles portent la nouvelle identité du même endpoint. Aucun de ces premiers paquets ne dispose alors des deux réalisations adjacentes requises. L’attribution d’une série ultérieure ne les requalifie pas.

[Détails et contre-vérifications par essai](results/counterchecks.csv). Un rejet compatible exige notamment le motif POLICY_DENIED, TCP 8080, le bon nœud, les adresses, le trajet et un seul intervalle de sonde en échec correspondant au port. Il atteste un paquet refusé. L’imputation à une règle conserve la chaîne complète de la version 2.5.

## Où situer le passage ?

Le dernier lancement couronné de succès est daté de 19,554 à 19,568 s en médiane après création. La dernière réponse est suivie du premier rejet compatible environ 248 ms plus tard. Avec une sensibilité supplémentaire de ±5 ms sur le paquet, la médiane de cet écart va de 243 à 253 ms. La sonde suivante est toujours celle qui échoue. La borne prudente de passage entre **début du dernier échange réussi** et **premier paquet rejeté** couvre environ 251 ms avant l’incertitude de création. Elle situe deux observations de service à la cadence de la sonde. Elle n’horodate pas l’écriture d’une carte eBPF et ne démontre pas une transition unique sans réouverture transitoire.

Dans 26 essais, le premier rejet précède le début du relevé montrant la nouvelle identité. Il tombe pendant ce relevé dans les essais 31 et 35, et après sa fin dans les essais 7 et 37. Dans ces quatre cas, la dernière réponse valide tombe elle-même dans l’intervalle de lecture et l’identité du CEP est encore décalée. Les lectures des objets sont séquentielles. Les 30 rejets précèdent le premier relevé entièrement admissible. L’intervalle extérieur entre le début du dernier relevé ancien et la fin du premier relevé nouveau a une largeur médiane de 9,361 s, bien plus grande que l’intervalle de la sonde HTTP.

Les [états intermédiaires](MECANISME.md) contredisent la lecture immédiate du champ de révision. Dans les 72 relevés transitoires, le contenu désiré correspond encore au modèle réalisé initial. La révision affichée de l’état réalisé a changé et la politique reste désactivée. Le code rend possible une progression de la révision sans recalcul pour l’identité en place. Les 30 délais PATCH–premier rejet compatible, bornés globalement de 5,614 à 34,538 s, sont compatibles avec une attente variable et une grâce lors d’un changement d’identité. Les paramètres relus ne mesurent pas les délais réellement empruntés.

## Chronologie et sensibilité

Dans [chronology.csv](results/chronology.csv), chaque colonne en `_lo_ns` et `_hi_ns` donne les bornes en ns. Sauf référence explicite dans le nom, l’origine est le POST de révocation borné. Les durées sont formées par soustraction croisée dans chaque essai. La marque de commit publiée se situe à l’intérieur du POST, d’où une borne relative basse parfois négative. Les lectures Cilium désignent des intervalles d’observation. Les champs `import_outer` et `identity_outer` offrent des enveloppes prudentes pour un changement survenu entre deux mesures. La colonne `first_equal_new` impose la nouvelle identité, un endpoint prêt, les deux directions actives et des modèles désiré et réalisé égaux. Le CEP peut encore différer.

| Depuis le POST de révocation, 30 essais | Médiane des bornes en secondes |
|---|---:|
| Lecture de révocation par TRG | 1,951 à 1,959 |
| Décision | 1,951 à 1,960 |
| PATCH de sélection | 2,055 à 2,080 |
| Création API | 2,076 à 2,096 |
| Première lecture montrant l’import | 3,864 à 4,840 |
| Dernière réponse réussie | 21,966 à 21,979 |
| Premier rejet compatible | 22,214 à 22,227 |
| Premier échec HTTP achevé | 22,394 à 22,407 |
| Premier relevé de nouvelle identité locale et modèles égaux | 24,847 à 25,774 |
| Première réalisation complètement vérifiée | 28,784 à 29,687 |
| Premier rejet attribué | 29,793 à 29,802 |
| Cinquième rejet attribué et fin de sa sonde | 30,794 à 30,802 et 30,974 à 30,983 |
| Fin des lectures nécessaires pour ces paquets | 38,620 à 38,629 |
| Retrait avec préconditions | 60,064 à 60,340 |
| Premier puis cinquième retour de la cible | 60,640 à 60,653 et 61,640 à 61,653 |
| Jointure des huit suivis | 80,313 à 80,322 |
| Preuve globale et verdict, enveloppe commune héritée | 80,313 à 86,387 |

Les deux dernières bornes relatives à la preuve globale et au verdict sont reprises de 3.0. Leur égalité reflète l’absence d’horodatage distinct. Le premier rejet attribué survient 6,250 s après le premier compatible en médiane appariée. Le délai entre retrait et premier succès est de 0,313 à 0,581 s. Soustraire des médianes marginales donnerait d’autres valeurs.

[Résultats par bloc et placement](results/groups.csv). Depuis la création, la dernière réponse a une médiane de 13,795 à 13,804 s en inter et de 21,282 à 21,289 s en intra, 15 essais de chaque côté. Les médianes sur les trois quarantaines de chaque bloc vont de 11,028–11,037 s au bloc 9 à 27,579–27,588 s au bloc 2. [Omettre successivement chacun des dix blocs](results/omissions_s.csv) donne des médianes sur 27 essais comprises entre 17,654 et 20,231 s. Cette sensibilité ne constitue pas un intervalle de confiance. La cible historique restait sur un seul worker du même hôte.

## Rejeu public

Le [script](replay.py) utilise uniquement la bibliothèque standard et les modules publics de référence vérifiés par empreinte. Il reprend le contrat d’attribution 2.5, puis refait séparément les appariements de paquets et recherche les contre-exemples. Il recoupe les bornes communes à 3.0. Le [jeu de tests](test_audit.py) exerce le comparateur local, les témoins, les rejets ambigus, les sessions, les coûts et la règle d’extension. Exécuter les commandes depuis ce dossier avec les racines publiques de 3.0 et de 2.5 et une destination extérieure neuve.

```sh
python3 -I -B replay.py "$PUBLIC30" "$PUBLIC25" "$NEUF"
python3 -I -B test_audit.py
python3 -I -B comparator.py "$NEUF/matrix.csv"
cmp matrix.csv "$NEUF/matrix.csv"
for f in results/*.csv; do cmp "$f" "$NEUF/${f##*/}"; done
```

Le reçu administratif provient de `../checks/cilium.json`. L’option `--agent` accepte une copie explicitement désignée. Le programme ne contacte aucune cible.
