# Avenant P1, P4 et RQ2 · TRG 3.0-kind

**État avant toute acquisition.** La cible est absente, l’admission indisponible. Le présent texte définit le plan prospectif. Il n’autorise aucune création ou modification de cluster. La comparaison historique, postérieure à la connaissance de ses résultats, est séparée.

## Plan d’expérience

La graine 20261229, le [générateur](code/design30.py), les [192 lignes ordonnées](plan/plan.json), les [sources de référence](plan/sources.json), le [différentiel](plan/changes.patch) et le code de ce module sont à figer ensemble avant qualification. Une modification ultérieure impose un nouvel avenant et conserve les tentatives antérieures. L’unité est un déploiement isolé de deux répliques sur le worker attribué au bloc. Une réplique, un événement, un PID et une réconciliation ne constituent pas des répétitions indépendantes.

1. Quatre pilotes couvrent chacun une combinaison de grâce et de PID 1. Deux contrôles d’activité HTTP séparés valident le chemin de sonde. Les six qualifications n’entrent dans aucune estimation principale.
2. Trente triplets complets comparent `default`, `grace0` et `sigterm`. Chaque permutation apparaît cinq fois. Pour chaque worker et chaque rang, chaque profil apparaît cinq fois.
3. Vingt-quatre blocs factoriels indépendants de ces triplets croisent deux valeurs de grâce et deux commandes. Chaque permutation apparaît une fois. Pour chaque worker et chaque rang, chaque profil apparaît trois fois. Un bloc factoriel ne réutilise aucun résultat du triplet.
4. La collecte est séquentielle. Les conditions de nœud, d’image, de ressources, de cadence, d’assessment et d’horizon restent constantes à l’intérieur d’un bloc. L’alternance des deux workers et les permutations répartissent les effets de position. Les séries se suivent et ne sont pas interchangeables.

| Profil | Grâce demandée | PID 1 | Affectation |
|---|---:|---|---|
| default | 30 s, défaut contrôlé | sleep | pilote, triplets et factorielle |
| grace0 | 0 s | sleep | pilote, triplets et factorielle |
| sigterm | 30 s, défaut contrôlé | shell avec trap TERM, sleep enfant | pilote, triplets et factorielle |
| trap0 | 0 s | shell avec trap TERM, sleep enfant | pilote et factorielle |
| http30, http0 | 30 ou 0 s | httpd en avant-plan, port 8088 | contrôle technique uniquement |

La factorielle sépare le délai demandé de la commande de PID 1. Le shell ajoute un descendant et une stratégie d’attente. L’effet de la commande comprend ces changements. Le délai configuré ne prouve pas qu’un signal précis ait été reçu ni qu’un délai effectif lui soit égal.

## Conditions d’admission et d’arrêt

Le gestionnaire commun doit attester une cible dédiée, l’identité et les verrous, les binaires, les images préchargées, le contexte et TLS, les droits bornés, la capacité de stockage et la restauration. Le déploiement est soumis à TRG avec la même politique d’éviction, la même source contrôlée signée, la même périodicité et le même budget. Aucun observateur n’envoie de signal au processus suivi, d’éviction, de PATCH ou d’écriture de statut. Aucun nettoyage de la charge n’intervient avant la clôture. La libération contrôlée de l’espace de noms et la vérification d’absence de résidus incombent au gestionnaire.

Chaque essai exige deux UID et CID initiaux distincts, l’image admise, les liaisons Linux correspondantes et cinq secondes de contrôle sous état fiable avant révocation. Chaque worker a son propre témoin de durée nominale 1 s. Les contrôles HTTP exigent au moins trois succès associés à chaque UID initial avant publication. Contrôler l’accès au sous-chemin de proxy des Pods et la disponibilité de httpd dans l’image avant cette qualification. Si ce contrôle échoue, l’activité applicative reste non qualifiée.

Pour les pilotes, exiger un rejeu concordant, une liaison initiale complète, les témoins, un contrôle stable, le suivi des cinq flux, une lecture v2 vérifiée, une demande PATCH observée et un canal de statut exploitable. Qualifier séparément le watch et l’attribution PUT, les compteurs CPU et les réponses HTTP. Une absence de données de ces instruments ne devient jamais une valeur nulle. Un résultat expérimental défavorable ne justifie pas une nouvelle tentative. Toute défaillance de sécurité, d’identité, d’isolation, de capacité ou de restauration suspend la série.

Une tentative invalide pour cause instrumentale reste inscrite et peut être reprise une fois à la même position avec un nouvel identifiant, uniquement après résolution et contrôle de la cause. Une seconde invalidité suspend la progression. Les résultats scientifiques `ok`, `failed` et `censored` sont conservés sans reprise. Le registre conserve le motif de chaque échec, la filiation, l’unique ligne retenue par ID et l’ensemble des tentatives. Présenter en sensibilité les premières tentatives seules. Une correction d’instrument nécessite une version distincte. Aucune interruption ne conduit à remplir des lignes manquantes.

## Horloges, suivi et censures

L’origine t₀ va de la date signée, capturée avant la signature, jusqu’au marqueur de publication durable consécutif au fsync, résolution microseconde incluse. Conserver séparément signature, fsync, disponibilité, vérification, décision et persistance. Ne soustraire des horloges monotones qu’au sein d’un même domaine. Encadrer les observations d’agent par trois échanges avant et trois après, retenir le meilleur aller-retour de chaque série et l’enveloppe des offsets. La largeur maximale admise au rejeu 3.0 est 5 ms. Une discontinuité de référence invalide la chronologie concernée.

* Sondages à 250 ms, écart toléré 750 ms, absence stable pendant au moins une seconde entre la fin du premier relevé négatif et le début du relevé de confirmation. Une présence, un intervalle excessif ou un relevé inconnu réarme le flux.
* Première référence lorsque l’assessment est révoqué et que les cinq séquences négatives sont simultanément confirmées. Attente maximale de 120 s après la lecture de disponibilité. Sans référence, consigner le motif et la censure.
* Horizon de 120 s pour toutes les conditions. La borne basse de la dernière observation valide de chacun des cinq flux doit atteindre la plus tardive des bornes hautes des confirmations courantes plus 120 s. Tout retour entraîne une nouvelle confirmation avant de recommencer l’horizon. L’instantané de l’échéance initiale est conservé.
* Plafond de 240 s après la première référence, soit 120 s supplémentaires après l’échéance initiale. Un relevé dont la borne haute dépasse ce plafond ne peut faire valider l’horizon. Le programme peut terminer l’étalonnage et vidanger les journaux après cette échéance. Aucune observation tardive ne convertit une censure en succès. Le watchdog de l’agent vaut 450 s après lancement.
* API signifie absence de Pod ciblé en phase Running. Le critère CRI de 3.0 exige des fenêtres négatives qui se chevauchent sur les deux workers. Conserver séparément le calcul natif historique. La fin Linux initiale exige la disparition des processus des deux CID initiaux. La fin globale inclut tous les épisodes, réapparitions et remplaçants, avec leur rattachement à UID, cgroup, PID et instant de création. Un remplaçant sans liaison prouvée laisse la fin globale ouverte.
* Pour toute fin non confirmée, retenir la dernière présence certaine comme borne basse, sans borne haute. Une absence non stabilisée ne fournit aucune date finale. Distinguer la censure du verdict et du défaut de couverture. Une observation positive postérieure au marqueur de fin invalide la fin globale. Une preuve après confirmation exige le dépassement strict de sa borne haute.

## Estimation et précision

Les durées et leurs différences sont des intervalles. Les huit critères principaux sont la première absence stable et sa confirmation API et CRI, depuis t₀ puis depuis l’état borné. Chaque différence **grace0 moins sigterm** est calculée dans un bloc complet. La famille Linux comporte les fins initiales et globales aux deux origines. Une sensibilité à quatre critères reprend les seules bornes GET. La décomposition RQ2, les compteurs, les épisodes, la qualité et les témoins sont descriptifs. Une différence de médianes marginales ne remplace jamais le contraste apparié.

La factorielle emploie, dans l’ordre default, grace0, sigterm, trap0, les coefficients de grâce (−½, +½, −½, +½), de commande (−½, −½, +½, +½) et d’interaction (+1, −1, −1, +1). La famille de douze tests porte sur les confirmations API et CRI, la fin Linux initiale et la fin globale restreinte à 60 s depuis t₀. Présenter les effets simples et les interactions avant toute interprétation mécanistique.

Tests de signes exacts bilatéraux, correction de Holm à 5 % séparément par famille. Les signes indécidables et données manquantes comptent contre le rejet sur l’effectif prévu. Pour les médianes observables, intervalle descriptif de percentiles des bornes par 10 000 rééchantillonnages de blocs entiers, graine 20261229. Conserver les effectifs et lacunes par critère, la série des tentatives et la sélection des cas complets. Les calculs partiels restent descriptifs.

Le [calcul de puissance](plan/puissance.json) prend la borne de Bonferroni du premier seuil de Holm. Avec 30 blocs indépendants sans perte ni signe indécidable, il faut 23 signes concordants. Pour une probabilité de concordance de 0,85, la puissance bilatérale atteint 93,0 %, contre 76,1 % à 0,80. Les trente blocs équilibrent les six ordres et ciblent donc les effets fortement directionnels. Les 24 blocs factoriels équilibrent les 24 ordres. Au premier seuil sur douze tests, 20 signes concordants donnent une puissance de 71,3 % à 0,85. Cette série reste exploratoire pour les interactions faibles. Les pertes, l’autocorrélation et la réutilisation de la même machine réduisent la portée de ces calculs.

Présenter les enveloppes de survie et du temps moyen restreint à 60 s pour la fin globale, par profil et série. Chaque borne ouverte reste ouverte jusqu’à la troncature analytique. Ces enveloppes n’exigent pas de censure indépendante. Aucun estimateur ponctuel de survie de population n’est prévu en cas de censure liée aux remplacements. Un horizon instrumental de 120 s et un plafond analytique de 60 s servent deux objectifs différents.
