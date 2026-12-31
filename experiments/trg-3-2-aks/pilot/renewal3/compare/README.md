# Contrôles de renouvellement sur les nœuds A et B

Cette analyse hors série compare C10 à C11 sur A, C09 à C12 sur B. Les lettres indiquent les nœuds, indépendamment du nom du mécanisme C. Chaque nœud apporte **une seule acquisition par variante**. C09 et C10 utilisent Renewal2. Les essais suivants associent Renewal3 à une réautorisation au cours du trafic. Les deux expériences changent simultanément, ce qui empêche d'attribuer un contraste à une seule modification du logiciel.

## Fenêtres et unités

Les références [C09 sur B](../../renewal120/published/B/overview.csv) et [C10 sur A](../../renewal120/published/A/overview.csv) démarrent les sondes alors que la cible est déjà autorisée. Leur seule révocation est définitive. Dans [le protocole suivant](../../live120/issue.sh), un premier retrait est suivi d'un grant explicite sur le même Pod avant la révocation définitive. Une réautorisation retardée peut dégrader la continuité, même si les renouvellements suivants ne perdent aucune requête.

Le rejeu conserve séparément les phases suivantes dans `flows.csv`, avec quatre flux cible et quatre témoins. Chaque groupe comprend les deux sens et les connexions neuves et persistantes. La cadence est de 250 ms, le délai de réponse de 180 ms. Une réponse arrivée après l'échéance reste un échec.

| Phase | Définition |
|---|---|
| full | Tous les créneaux, 192 s pour R2 et 216 s pour R3. Cette ligne inclut les refus intentionnels. |
| before | Sur R3, opérations terminées avant la première décision de retrait. |
| denial | Sur R3, entre l'activation du refus temporaire et la décision de réautorisation. |
| decision | Fenêtre native de continuité. Sur R2, dès le démarrage des sondes. Sur R3, dès la décision de réautorisation. Fin avant la décision définitive de retrait. |
| commit | Sur R3, dès la borne haute de l'engagement signé de la réautorisation. |
| active | Sur R3, dès la borne haute de la réouverture effective de la carte. |
| matched | Complément analytique de 120 s selon la règle ci-dessous. |
| post_T2 | Opérations initiées après l'activation du retrait définitif, selon le vérificateur de transport. |

Les phases se recouvrent. Ne pas additionner leurs effectifs. Les fenêtres du rejeu natif exigent une émission et un premier résultat sans ambiguïté à l'intérieur des bornes avec la garde de 5 ms. Pour le suivi après le dernier T2, le début de l'opération suffit. Une émission après le retrait ne prouve pas une livraison. `recovery.csv` sépare les réceptions pendant le retrait temporaire et les réceptions différées après réautorisation pour les opérations de `denial`. Les réponses aux opérations déjà échues ne rétablissent pas leur ponctualité. Les valeurs manquantes restent vides.

**Complément à exposition égale.** La règle a été fixée après examen des références et avant lecture des résultats R3. T0 est la décision de retrait définitif. On prend tous les départs *planifiés* de [T0 − 121 s, T0 − 1 s[, soit 480 créneaux par flux et 1 920 par groupe. La seconde de marge finale évite de confondre une réponse en cours avec le retrait. Aucune sélection par succès et aucun glissement vers une fenêtre plus favorable. Sur R3 il faut que les 480 opérations de chaque flux commencent après la réouverture confirmée, garde comprise. Sur les deux versions, toutes doivent finir avant T0 moins la garde. Sinon la comparaison de cette fenêtre est indisponible. `confidence_120s` est le booléen de couverture temporelle native, sans interprétation en probabilité. Il ne se déduit pas de 480 points.

`blocks.csv` donne le nombre d'échecs par ensemble de quatre créneaux successifs dans cette fenêtre. L'indice 0 appartient au début de la sélection. Une même perte de disponibilité peut provoquer des échecs synchrones sur quatre flux et des effets différés sur les connexions existantes. Ces blocs servent à montrer la concentration temporelle. Ils ne constituent pas des répétitions indépendantes. Les compteurs de fenêtres `matched_*` sur l'agent et le journal utilisent des événements à l'intérieur des bornes temporelles de ces 120 s, avec la garde de 5 ms, indépendamment du comptage des créneaux. `pending` compte les générations distinctes et `unavailable` les observations de lecture indisponible. `lagged` signale une observation signée d'autorisation après le CAS d'une génération plus récente. Elle ne démontre pas à elle seule une livraison de paquet.

## Incertitude et interprétation

L'onglet de [comparaison partielle](partial-A/COMPARAISON.md) sépare les renouvellements sous trafic, les deux modes TCP et la fenêtre de 120 s. Les tables D09 à D11 complètent les tableaux C09 à C11. Pour chaque génération entre le grant de départ et le retrait final, generations.csv indique les bornes du CAS, la présence sous trafic et la confirmation de cette génération par une mise à jour appliquée, autorisée, signée, non expirée et non provisoire avec la même empreinte. Pour R3, la réautorisation est exclue explicitement même si son CAS se situe dans la fenêtre. La colonne trusted_commits des anciens tableaux compte les CAS TRUSTED dans la fenêtre, sans ce contrôle supplémentaire. Un objectif atteint sur les 31 renouvellements n'équivaut ni à une absence d'interruption ni à une garantie de disponibilité des connexions existantes.

Les rapprochements de fermetures dans closures.csv utilisent les événements de la même extrémité réceptrice, le port du correspondant et l'unicité de la session sur ce port. Ils n'exposent aucun port ni jeton. L'intervalle minimal est mesuré depuis la dernière réponse envoyée. Dans outcomes.csv, closed_closed indique une socket déjà perdue avant l'opération. Dans C11 les deux serveurs consignent une expiration après plus de 4 s depuis leur dernière réponse, avant la restauration. Le témoin reste disponible. L'effet attribuable au seul renouvellement ne peut donc pas être déduit du nombre brut de créneaux échoués sur connexions persistantes.

Le [contrôle de latence](LATENCE.md) précise la couverture réelle des GET, les quantiles et les chevauchements possibles avec les écritures. Les deux commandes de test sont `python -I -B test_compare.py` et `python -I -B test_detail.py`.

Les écarts sont calculés dans le sens R3 moins R2, par nœud. Les temps sont en nanosecondes. Les jalons d'émission et de publication sont relatifs au début des sondes. Les bornes T1 et T2 sont relatives à la décision concernée. L'intervalle de différence T2 vaut [borne basse R3 − borne haute R2, borne haute R3 − borne basse R2]. Il propage l'incertitude d'horodatage. T4 reste une différence de dates du premier intervalle stable échantillonné. Sa résolution dépend des sondes.

L'écart de risque en points de pourcentage et la dispersion entre A et B sont descriptifs. Un intervalle binomial calculé sur les requêtes sous-estimerait l'incertitude liée aux renouvellements communs, aux rafales et aux deux nœuds d'un même cluster. L'ordre des versions est fixe, la charge de l'API peut changer, le contexte de réouverture et l'historique des sockets diffèrent. On ne calcule ni valeur p, ni intervalle causal, ni extrapolation de population. Une absence de perte observée dans `matched` ne répare pas un échec de `decision` et ne remplace jamais le verdict intégré.

## Vérification hors ligne

Depuis ce dossier, le contrôle des tableaux publics utilise seulement Python standard. `python -I -B compare.py --through 10` vérifie les deux références. Remplacer 10 par 11 ou 12 uniquement quand les pièces correspondantes sont présentes. Le lecteur refuse de compléter une acquisition manquante. Ajouter `--write DOSSIER_NEUF` pour matérialiser les agrégats. `python -I -B report.py --through 11 --out DOSSIER_NEUF` produit aussi le commentaire comparatif partiel. Utiliser `--through 12` pour les deux nœuds. Pour tous les scripts, une sortie existante doit être identique octet pour octet. `python -I -B test_compare.py` vérifie les références et les rejets sur copies en mémoire.

`diagnostic.csv` agrège les refus pour lecture indisponible sur R3, séparément sur l'acquisition entière et sur la fenêtre native de continuité. La ligne `all` inclut les sous-motifs qui suivent. Une reprise compte seulement si le reçu suivant porte le lien de séquence signé. Le motif `channel_mixed` regroupe deux chemins internes dont la signature publiée ne distingue pas la cause. Il ne démontre à lui seul ni l'activation d'un correctif particulier ni une livraison de paquet.

Le producteur `project.py` appelle le [rejeu authentifié de référence](../../renewal120/public.py) ou [le rejeu live120](../../live120/replay_live.py), puis contrôle la concordance du reçu, les traces et les dénominateurs. Il a besoin du dossier original, de ses ancêtres et des dépendances de ces lecteurs. Lancer chaque invocation dans un processus distinct.

```sh
python -I -B project.py "$C09"
python -I -B project.py "$C10"
python -I -B project.py "$C11" --copies "$COPY_A" "$COPY_B" --prefix "$PREFIX_A" "$PREFIX_B"
```

Pour C12 utiliser ses propres empreintes relues. Les références antérieures sont rapprochées des empreintes déjà publiées. Pour R3, les deux empreintes de capture et les deux empreintes du préfixe proviennent de relectures indépendantes par le superviseur. Ce script local ne contacte aucun stockage distant. La projection publique ne contient ni clé, ni adresse, ni date absolue, ni identité de Pod. Ses empreintes servent à vérifier les octets. Les CSV seuls ne permettent pas de refaire l'authentification des pièces privées.
