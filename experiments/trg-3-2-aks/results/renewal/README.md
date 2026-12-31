# Disponibilité pendant le renouvellement des autorisations

**La variante C06 présente encore une interruption avant révocation.** La disponibilité de la cible échoue dans les deux pilotes. Le verdict d’ensemble reste **INCONCLUSIVE** pour chacun. Les compteurs et les sondes ne permettent pas d’attribuer tous les refus au seul filtre de l’agent.

Il s’agit de deux pilotes intra-nœud de 80 s sur le même nœud AKS. Chaque pilote comprend quatre flux TCP pour la cible et quatre pour le témoin, avec connexions nouvelles et persistantes dans les deux sens. Les 320 créneaux par flux sont espacés de 250 ms. Le délai applicatif reste de 180 ms. Ces créneaux ne sont pas des répétitions indépendantes. Les pilotes restent hors du décompte principal.

| Mesure | C05, agent initial | C06, lecture anticipée |
|---|---:|---:|
| Opérations cible réussies avant T0 | 168/180 | 155/176 |
| Délais dépassés avant T0, toutes causes | 12/180 | 21/176 |
| Réponses tardives sur connexions persistantes | 6 | 11 |
| Succès du témoin pendant les 80 s | 1 280/1 280 | 1 280/1 280 |
| Succès cible après T2 | 0/1 092 | 0/1 092 |
| Génération du retrait | 162 | 197 |
| Reçus signés de l’agent vérifiés | 203 | 235 |

T0 correspond à la trace de décision du contrôleur. La position de T0 par rapport au début des sondes diffère entre les pilotes. Le groupe avant T0 exige un début et un résultat strictement antérieurs à T0 moins 5 ms. Le groupe après T2 exige une tentative strictement postérieure à la borne haute de T2 plus 5 ms. Les autres créneaux restent dans la transition. Les [huit flux](flux.csv) distinguent les tentatives, les émissions et les réceptions, y compris les réponses tardives.

## Ce que le correctif a effectivement rencontré

En [C05](../integrated05/README.md), un renouvellement de la génération 161 a placé l’agent en refus avec le bit Pending. La fermeture a duré entre 927,356260 et 927,383081 ms. Les 12 tentatives cible engagées strictement à l’intérieur de cette fermeture ont dépassé le délai, tandis que le témoin a réussi 12/12. Entre les deux relevés signés, les compteurs ont progressé de sept rejets entrants et huit sortants, sans progression des passages. Deux autres attentes, aux générations 132 et 141, précédaient les sondes.

La [variante C06](../../pilot/pending/README.md) autorise une lecture anticipée après constat d’un refus Pending sur une génération de confiance croissante. Les deux attentes avérées de l’agent ont eu lieu **avant la fenêtre des sondes**. La génération 174 s’est rouverte après 255,522477 à 255,548066 ms, la génération 183 après 256,120308 à 256,147889 ms. Les compteurs de paquets n’ont pas progressé entre ces relevés. Ces durées caractérisent l’état local. Aucune opération réseau de la fenêtre ne permet de vérifier un bénéfice de disponibilité sur ces deux épisodes. Le canal Kubernetes a aussi été vu en attente à la génération 195 pendant le trafic. Les reçus de l’agent n’y montrent aucune fermeture Pending.

Pendant le trafic de C06, le motif signé est `decision_unavailable`. L’agent refusait encore sur la génération 193, puis il a rouvert sur la génération 194. Les deux mises à jour se situent respectivement entre 2,459292212 et 2,459303539 s et entre 3,504798797 et 3,504809884 s après le début des sondes. La fermeture a duré **1 045,495468 à 1 045,517462 ms**. Entre les relevés, les compteurs ont progressé de dix rejets entrants et douze sortants, sans progression des passages.

Parmi les 21 dépassements de délai de C06 avant T0, 16 tentatives ont débuté strictement pendant cette fermeture avec la marge de 5 ms, quatre au voisinage de la réouverture et une sur connexion persistante après réouverture. Le témoin a réussi 16/16 pendant l’intervalle strict. Les bornes permettent de situer les tentatives. Elles ne suffisent pas à attribuer chaque expiration à un paquet rejeté. Le chemin [decision32](../../agent/agent32.go) regroupe plusieurs causes de refus, dont les lectures de l’autorité, les vérifications de cohérence et l’expiration du contexte. Les traces ne distinguent pas ici la cause précise.

Les [épisodes et compteurs](fermetures.csv) sont exprimés en nanosecondes depuis le début des sondes. Les bornes de durée utilisent les horodatages monotones locaux autour des écritures de carte. Les compteurs sont des différences entre relevés signés. Les champs suffixés par `_emis` comptent les opérations initiées par le générateur, même si la connexion n’aboutit pas. Un champ vide signifie que les sondes ne couvraient pas la fermeture. Ces groupes ne doivent pas être sommés entre épisodes.

## Après la décision de retrait

| Délais depuis T0, en ms | C05 | C06 |
|---|---:|---:|
| Première perte observée | 352,936896 | 409,076767 |
| Réception T1 | 421,453581 à 421,454072 | 717,498838 à 717,499179 |
| Activation locale T2 | 438,027153 à 438,046142 | 734,303364 à 734,316885 |
| Début de la première séquence commune après T2 | 672,141272 | 978,512342 |
| Confirmation de cette séquence | 1 852,891383 | 2 159,432759 |

Dans chaque pilote, la première perte précède T2. Une NetworkPolicy et une CiliumNetworkPolicy sont présentes. Entre le premier relevé de refus et le dernier relevé dans la fenêtre, les rejets entrants et sortants ont progressé de 10 et 530 pour C05, de 10 et 527 pour C06. Les compteurs de passage sont restés constants. Sur les connexions persistantes après T2, respectivement 56 et 58 créneaux concernent une socket déjà fermée. Deux envois supplémentaires par pilote ont expiré. Ils n’établissent aucun rejet de paquet. L’absence de capture Hubble individuelle, de flux CRI indépendant et de preuve extérieure de fin de chaîne limite la conclusion. Une séquence d’échecs ne démontre ni l’exclusivité du filtre ni l’extinction du processus.

## Vérification et portée

Les [synthèses et empreintes](pilotes.csv) se recalculent à partir des archives privées. Le [lecteur](../../pilot/read_pending/README.md) relit la chaîne signée à partir du retrait de génération 162. L’exporteur exige la concordance avec le rejeu C06 conservé. Les identifiants privés, adresses et journaux bruts ne sont pas exportés.

```sh
python3 -B export.py "$RACINE_PRIVEE"
```

Sans option de sortie, cette commande vérifie l’égalité octet pour octet des trois CSV. Pour une projection distincte étendue au pilote C07, fournir aussi `--c07-sha` avec l’empreinte vérifiée de son manifeste interne et `--out` avec un dossier neuf. Le changement de nœud ne constitue pas un nouveau contrôle C05 apparié. Les mesures présentes ne permettent aucune estimation de supériorité générale de la variante.
