# Couplage local de la décision et du répartiteur

Ce contrôle indépendant, hors matrice, est un essai unique. Le contrat et les empreintes des éléments d’acquisition ont été gelés avant démarrage. Le programme Go a relié l’identifiant aléatoire du banc à la portée des messages Ed25519 avant la première charge. Le retrait a été persisté par un véritable serveur d’API Kubernetes éphémère, puis relu dans l’ancre, le canal et le statut. Les appels à la garde ont été adressés directement en TLS au handler avec des demandes synthétiques de création de Pod. Aucun objet Pod n’a été créé. Le pilote a appelé les méthodes de réconciliation aux échéances programmées. Ce chemin synchrone ne mesure pas un temps de détection par la boucle périodique.

Le trafic provient du générateur HTTPS en mode external. Les relais Blue et Green sont deux processus du banc de test sur la boucle locale. Ils n’exécutent ni les images d’index ni les binaires ingress-nginx. Les commandes du pilote sont conditionnées aux lectures de l’API et aux réponses de la garde. Sur les trois commandes, seule `switch` change la destination des nouvelles opérations. `revoke` et `retire` servent de repères du répartiteur. La transition `full` est une consigne persistée. Ce protocole ne constitue aucune preuve d’isolation, de délai eBPF, d’absence de recréation de Pod ou de résistance à une compromission.

## Résultats

Le contrôle de couplage satisfait les conditions observables du [contrat](CONTRAT.md). Les quatre ports fixes étaient libres. La même horloge monotone Linux relie les traces de commande et de trafic. Les bornes de T0 couvrent 5,115 ms. L’amplitude maximale des décalages entre UTC et temps monotone dans les relevés Go atteint 4 108 ns. Pour le rapprochement des journaux, seules les valeurs monotones sont communes aux deux projections publiques.

| Repère | Depuis le départ du générateur, s | Après T0, s |
|---|---:|---:|
| Écriture acquittée Blue REVOKED, consigne drain | [30,032191 à 30,037306] | origine |
| Marqueur après relecture concordante | 30,146 | [0,108977 à 0,114093] |
| Acquittement revoke | 30,408 | [0,370935 à 0,376051] |
| Acquittement switch | 33,281 | [3,243566 à 3,248681] |
| Première réponse courte Green terminée | 33,513 | [3,476079 à 3,481195] |
| Fin du flux L000 reçu sur Blue | 38,020 | [7,982837 à 7,987952] |
| Écriture acquittée full | [39,032555 à 39,037062] | [8,995249 à 9,004871] |
| Acquittement retire | 45,260 | [15,222588 à 15,227703] |

Les intervalles ont pour bornes le minimum et le maximum compatibles avec l’encadrement des écritures. Le marqueur de relecture correspond à la fin de la vérification des deux couleurs. Les autres valeurs ponctuelles sont les horodatages des événements, arrondis à la milliseconde. L’acquittement technique retire est **postérieur à T0 + 15 s**. L’écriture full le précède. Aucun de ces deux temps ne mesure l’activation d’une barrière réseau.

Les 29 publications Green ont maintenu une preuve valide aux 32 vérifications, la dernière à +110 s. Blue a connu 9 publications préparatoires et 2 de retrait. La même date de retrait et la même échéance ont été conservées. Les 12 demandes d’admission synthétiques ont reçu sept autorisations et cinq refus. Les deux couleurs étaient autorisées avant charge. Blue a été refusé pour motif d’autorisation et Green accepté aux cinq contrôles à +30, +33, +39, +45 et +110 s. Les décisions n’ont pas été sondées en continu entre ces repères.

Le [rejeu HTTPS](https/README.md) confirme 440 réponses courtes correctes, 110 témoins valides et les 49 battements du flux L000. L’écart maximal entre deux succès courts est de 265,039 ms. Sur les 440 requêtes, 134 ont emprunté Blue et 306 Green. **Treize requêtes courtes dont l’émission a commencé après la borne haute de T0 ont encore été servies correctement via le relais Blue**. Elles vont de M0121 à M0133, avec sept POST de calcul de panier et six GET de catalogue, sept connexions réutilisées et six neuves. Douze suivent aussi l’acquittement revoke. Aucune émission courte ne tombe dans l’intervalle d’incertitude de T0. Aucune nouvelle opération courte ne passe par Blue après l’acquittement switch. Le flux long commencé avant T0 se termine sur Blue après la bascule. Ces observations illustrent la différence entre le refus de créations, le routage des nouvelles demandes et l’achèvement d’une demande déjà engagée.

## Vérification hors ligne

Depuis ce dossier, le contrôle suivant utilise Python standard et ne lance aucun service.

```sh
sha256sum -c freeze.sha256
python3 -I -B -S https/replay.py
python3 -I -B -S join.py
python3 -I -B -S test_join.py
```

`control.json` projette les événements de la sortie Go, les générations et les empreintes des preuves, sans clés, UID, RV ou chemins privés. Avant la projection, `join.py` a contrôlé la stabilité des identités et l’unicité des RV d’ancre dans le journal local. Les deux projections engagent le même identifiant et la même empreinte du journal HTTPS original. Le rejeu public vérifie les générations, périodes de validité, horloges, gardes, actions et acquittements. Il joint les traces par les empreintes, le temps de départ et les trois instants d’acquittement. Les détails par requête sont dans `https/results/requests.csv`. Le contrôle négatif refuse huit altérations. Les signatures d’autorisation ont été vérifiées par le code Go au moment de l’essai. Un rejeu de la seule projection expurgée ne refait pas ces vérifications cryptographiques.

Une nouvelle expérience exigerait un espace privé neuf et le même environnement que [le contrôle logiciel](../control/README.md), avec les modules Go déjà disponibles, le Python système et OpenSSL. La commande `bash run.sh "$OP" "$SORTIE_PRIVEE_NEUVE"` démarrerait des processus locaux sur boucle locale uniquement. L’export du journal privé est `python3 -I -B -S join.py "$SORTIE_PRIVEE_NEUVE" NOUVEL_EXPORT.json`. Il ne faut pas confondre une nouvelle exécution avec le rejeu hors ligne ci-dessus.
