# Audit des limites · conclusions à défendre avec prudence

Le [rapport de calcul](RAPPORT_TRG_KIND_FR.md), la [matrice par question](matrice.csv) et les [menaces préalables](THREATS_TO_VALIDITY.md) ont des fonctions distinctes. Les analyses de données déjà connues sont exploratoires. Les correctifs proposés ne reclassent aucun essai antérieur.

## Objections majeures encore possibles

1. **Portée du terme enforcement.** La fin du statut Running, la disparition CRI, l’extinction de l’ensemble des processus et la perte d’une capacité applicative sont des événements différents. Les 53 présences Linux après confirmation API et les 23 après CRI ne renseignent pas sur le travail utile ou la dernière instruction CPU. Il manque le suivi prolongé commun, l’observation des processus et la validation du trafic applicatif.
2. **Attribution temporelle réseau.** La nouvelle identification des paquets transmis après import rend peu plausible une explication limitée aux anciennes sessions. L’instant d’installation effectif et le rôle de la régénération restent inconnus. La projection de cadence est calculée sur des durées anciennes. Les coûts aux nouvelles fréquences restent non mesurés. Une cinquième sonde attribuée vers 31 s ne mesure pas un délai de blocage de 31 s.
3. **Sélection sous censure.** Toutes les fins globales manquantes sont concentrées sous sigterm. Une médiane conditionnelle peut rendre plus rapide le profil ayant le plus de pertes de suivi. B20 fournit une borne positive tardive, B22 une liaison manquante. Les dix compléments anciens ne corrigent pas les observations d'origine. Voir [courbes et bornes](kindnet/README.md).
4. **Stratégie, budget et équité.** L'amélioration High et la détérioration Low coexistent. La fenêtre nominale échoue dans un bras à 120. Le test d'un régulateur distinct n'établit aucun effet à réglages communs. La nouvelle politique d'allocation reste une variante à qualifier et son évaluation ne suffira pas à identifier tout l'effet du code natif.
5. **Multiplicité et dépendances.** Le résultat concernant 40 artefacts est sensible au regroupement des hypothèses et au suivi strict. Un contraste 8 contre 1 choisi après lecture ne devient pas confirmatoire sur cette même série. Les incidents à 80 peuvent dépendre de la charge. L’hypothèse d’indépendance d’un bloc à l’autre reste fragile.
6. **Sélection des calendriers.** Le premier avis rencontré peut différer de la première diffusion. Une égalité entre bases peut provenir d'un champ repris. Les premières pages mensuelles surreprésentent le début de mois, puis l’arrêt de la collecte tronque le calendrier. Les [bornes de sensibilité](rq1/resultats/bornes_positifs.csv) portent sur des proportions et ne corrigent pas la médiane.
7. **Validité externe et réplication.** Un seul hôte, deux workers virtuels. Quatre ou huit réconciliations n'ajoutent pas de nœuds. Les manifestes antérieurs partagent une couche applicative, les trois nouveaux services partagent le même environnement de compilation. Les images reconstruites hors ligne ne sont pas une réplication multi-hôtes. La continuité du matériel et des UID ne se vérifie pas entièrement à partir de la seule archive publique.

## Renforcement effectivement apporté

* L'extraction brute des dates historiques a reproduit cinq tables de sources et trois sorties historiques. Les [champs officiels](rq1/SOURCES.md) sont examinés séparément des résultats du service. La nouvelle cohorte reste partielle.
* Les observations P14 montrent le changement de composante dominante par profil. Les intervalles d’action, d’état et de confirmation restent distincts. [Contrôle et instrumentation](kindnet/INSTRUMENTATION.md).
* La chaîne d'identité 2.5 a permis de rapprocher des paquets et des requêtes individuellement, avec leurs bornes temporelles. Les sondes synthétiques restent hors des résultats. [Preuves de la séquence](p2/history/intervals.csv).
* Les [contrastes par bloc](resultats/P3_blocs.csv) montrent simultanément les délais et les fractions. Les [effets par paire](resultats/P5_paires.csv) maintiennent les incertitudes de mesure avant agrégation.

La preuve de robustesse porte sur les observations définies par chaque contrat. Il reste à démontrer leur transférabilité et la validité opérationnelle de l’instrumentation 3.0.

