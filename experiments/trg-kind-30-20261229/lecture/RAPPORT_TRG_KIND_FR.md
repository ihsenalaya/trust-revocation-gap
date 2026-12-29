# TRG 3.0-kind · Bilan expérimental du 29 décembre 2026

**Livraison partielle.** La référence reste complète en acquisitions et incomplète en clôture. La campagne 3.0 a produit une cohorte externe partielle et des réanalyses indépendantes. Elle ne contient aucune acquisition Kubernetes nouvelle. Une qualification logicielle ne réduit pas le nombre de mesures manquantes.

[État](STATUS.md) · [Matrice scientifique](matrice.csv) · [Audit des limites](AUDIT_LIMITES_FR.md) · [Méthode](PROTOCOL.md) · [Rejeu](REJEU.md)

## 1. Registres

| Série | Résultats antérieurs | Données 3.0 sur kind | Qualité et portée |
|---|---:|---:|---|
| P1 | 10/10 | Aucune | 9/10 longs stricts. Les 90 courts partagés restent comptés dans P4 uniquement. |
| P2 | 40/40 | 0/240 | Effet indirect confirmé dans 30 quarantaines. Latence de programmation non observée directement. |
| P3 | 160/160 | 0/160 | 156 premières vagues exploitables et 129 suivis stricts sur trois flux parmi les 156. |
| P4 | 90/90 | 0/90 essais en 30 triplets et 0/96 essais factoriels | Douze fins globales censurées. Aucun remplacement d'une observation par sa répétition. |
| P5 | 120/120 | 0/120 bras natifs et 0/120 contrôlés | Le critère nominal de coût est rempli à 180 uniquement. |
| Diversité | Hors référence | 0/60 | Trois services de laboratoire construits et testés localement. Pas de démarrage de conteneur. |

Le [registre de référence](evidence/Coverage.csv) relie les 380 observations antérieures à P2 aux 40 de 2.5. Le [journal réduit](evidence/Attempts.csv) conserve les 432 tentatives principales, soit 354 ok, 66 failed et 12 invalid, plus deux pilotes 2.5. Les 66 résultats défavorables, 5 longs et 61 courts, comptent dans les 420. Les [39 contrôles](evidence/Supplementary.csv) et 16 qualifications restent séparés. Les anciens journaux et les échecs de qualification des phases antérieures demeurent dans les archives de référence. La réussite sur nouvelles identités de phase ne modifie aucun verdict précédent.

## 2. RQ1 · Sensible aux hypothèses

Le [recalcul](rq1/resultats/RQ1.md) retrouve 944 écarts Rekor sur 1 000, médiane 18 s, dont 82 écarts nuls. Le début de validité d'un certificat peut différer de l'instant de signature. Pour 300 CVE historiques, la médiane NVD moins OSV varie de 1 056,1965 s sur 274 paires à 251,3325 s sur les 252 communes aux trois sources. GHSA moins OSV passe de 86 422 s sur 253 à 11 304,562 s sur 155 hors mai 2022. Les deux valeurs négatives sont conservées. [L'annonce GitHub de juin 2022](https://github.blog/changelog/2022-06-08-all-historical-nvd-advisories-are-now-listed-on-github/) documente un rattrapage historique sans indiquer quels avis individuels lui sont imputables.

**Nouvelles observations.** Le cadre limité à la première page mensuelle fournit 2 400 avis, puis 480 CVE disjointes du lot initial, dont 299 publiées les sept premiers jours du mois. Les 24 pages GHSA et 15 premiers lots NVD sont conservés. Sur 300 CVE demandées à la NVD, deux sont rejetées. Parmi les 298 dates appariées, GHSA précède NVD 72 fois et la suit 226 fois. Médiane signée GHSA moins NVD de 4 527,9365 s, enveloppe descriptive à 95 % par mois de 1 342,6435 à 4 584,733 s. Cette analyse exploratoire correspond au début du calendrier. Il manque 180 interrogations de CVE NVD en 9 lots et les 480 consultations OSV. Les comparaisons nouvelles à OSV restent non testées. Aucune somme entre horodatages des bases et durée de réconciliation n'est interprétable.

## 3. RQ2 · Le profil change la composante dominante

Sur [30 blocs](kindnet/resultats/dominance.csv), le temps après l'état REVOKED borné par GET domine jusqu'à la confirmation API dans 30/30 essais default, 0/30 grace0 et 0/30 sigterm. Les médianes de fractions sont respectivement encadrées par 89,87–90,64 %, 23,34–29,43 % et 30,93–37,04 %. Le classement persiste au repère PATCH. Pour CRI sous grace0, 13 essais donnent une majorité de temps après l'état, neuf avant et huit restent indécidables. L'API mesure la fin d'une présence Running, un objet peut encore exister.

Sur [81 essais de reprise](kindnet/resultats/status.json), dont 31 complémentaires, une réconciliation inclut la décision, un PATCH, deux POST et une réponse de PUT 200. La fenêtre médiane décision–PUT est de 284,672 à 303,357 ms. Seules 4/50 écritures principales et 7/31 complémentaires sont reliées au statut observé avec le critère strict. Les 33 conflits 409 sur 29 essais surviennent après la première réponse considérée. Leur présence ne permet pas d'imputer les remplacements à un conflit. La décision interne, la demande d'action et la persistance restent distinctes. [Contrôle historique E1](kindnet/resultats/e1.json).

## 4. RQ3 · Trois effets à séparer

**Processus.** Sur 90 essais courts, 53 montrent une présence Linux après confirmation API et 23 après CRI. Les 90 sorties initiales et 78 fins incluant les remplaçants sont confirmées. Dans B20, un remplaçant reste observable au moins 29,658 s. Dans B22, un nouvel UID Running n'a pas de liaison Linux exploitable. [Ces cas](kindnet/resultats/cas.json) ne répondent pas à la même question. La moyenne restreinte empirique à 60 s de la fin globale sigterm est bornée entre 6,477 et 27,189 s sur 30 essais. L'amplitude rend fragile toute estimation ponctuelle. Un PID présent ne prouve ni activité CPU ni service disponible.

![Survie empirique bornée](kindnet/resultats/survie.svg)

Depuis la publication, la différence médiane appariée grace0 moins sigterm pour la confirmation API vaut −0,271 à −0,240 s, contre +2,193 à +2,315 s pour CRI. À partir de l'état borné par GET, 19 différences API sont négatives et 11 indécidables. L'inversion observée depuis la publication ne justifie donc pas une conclusion indépendante du repère. [Tests et intervalles](histoire/resultats/p4_signes.csv).

**Réseau.** Quinze quarantaines et cinq témoins pour chaque placement, avec respectivement 15/15 attributions indirectes et restaurations et 5/5 témoins conformes dans les deux placements. La première tentative de l'essai 27 reste invalide, sa reprise est liée. Sur 6 939 nouvelles requêtes entièrement postérieures à la création, 2 218 réussissent. Parmi elles, 1 892 commencent après un relevé prouvant déjà l'import de la règle. Pour 1 882 ports source jusque-là inédits, 1 881 requêtes ont un paquet FORWARDED du bon endpoint portant l'identité initiale. Les 30 premiers rejets compatibles portent la nouvelle identité. L'import seul ne certifie donc pas l'effectivité sur cette connexion.

![Chronologie P2](figures/p2.svg)

Dans les observations sous politique, 72/210 présentent encore une divergence entre état souhaité et réalisé malgré des révisions égales. La médiane appariée création–première expiration vaut 19,985 à 19,999 s. La médiane du décalage entre le premier rejet compatible et le premier attribué est 6,250 s. Les 3 141 appariements parmi 4 721 expirations ne permettent d'attribuer aucune première expiration selon la règle stricte. La fin du second relevé est vers 38,10 s. Le calcul du verdict final reste encadré bien plus tard, entre 80,313 et 86,387 s pour les médianes de bornes. Aucun de ces délais ne date directement une programmation eBPF. [Diagnostic et comparaisons intra/inter](p2/DIAGNOSTIC.md).

## 5. RQ4 · Arbitrage entre classes

À 120 GET/min, 4 318 contre 4 320 GET Uniform et Adaptive. Seuls 59/60 bras concordent sur 72 s. Dans 120-24 Uniform, un GET à +72,001855524 s explique 142 lectures nominales contre 143 incréments. Les 143 lectures entre relevés ne changent pas le critère initial. À 180, 6 470 contre 6 458 GET et 60/60 concordances. L'écart individuel de 2,421 % sur 180-20 reste descriptif. Le critère agrégé de 2 % est respecté à ce budget. [Paires](evidence/pairs.csv) et [compteurs](resultats/P5_cout.csv).

![Effets par classe et fonction de perte](figures/p5.svg)

Sur 30 paires à 180, Adaptive moins Uniform donne −0,936 à −0,405 s en High et +0,505 à +1,035 s en Low. À poids égaux, l'enveloppe de rééchantillonnage à 95 % atteint −0,381 à +0,452 s. Avec 60/30/10, elle atteint −0,728 à +0,089 s. À 120, retirer symétriquement les sujets concernés par les intervalles disjoints fait passer la limite haute High de −0,031 à +0,034 s. [Sensibilités sur paires entières](resultats/P5_effets.csv). Les 1 440 événements sont détectés en dix secondes mais les écarts entre lectures dépassent τ dans les 11 508 intervalles Uniform et les 2 636 intervalles Adaptive Low. Fenêtres brèves, réglages différents et absence de limiteur natif empêchent de conclure à l'effet propre d'Adaptive ou à une absence de famine.

## 6. RQ5 · L'effet dépend de l'horizon

À 10 s, 4 839/5 680 premières confirmations contre 2 935/5 680 dernières confirmations observées. Les 320 inconnues donnent une plage de 48,92 à 54,25 % sur 6 000. Avec reprises, 3 034/6 000. À taille 80, 2 167 contre 792 sur 2 880 et aucune vague complète sur les 36 exploitables à cette échéance. [Toutes les tailles et les cinq horizons](resultats/P3_horizons.csv).

Passer de 1 à 8 réconciliations à taille 80 réduit la convergence médiane appariée de 5,865 s sur neuf blocs, IC descriptif de −7,471 à −4,408 s. La fraction confirmée à 10 s diminue pourtant de cinq points, IC de −10 à −1,25 points. Avec suivi strict, sept blocs restent comparables. L'[interaction descriptive](resultats/P3_interactions.csv) sur neuf blocs homogènes entre tailles 80 et 10 atteint −5,111 s. Les [coûts](resultats/P3_ressources.csv) ne permettent pas d'identifier un goulot causal. Les 80 digests réutilisent une couche commune.

Dans la famille historique, à taille 40, le passage de 2 à 4 réconciliations donne p ajusté de 0,0293 sur 15 tests, 0,1172 sur les 60, et 0,21875 sur 15 avec suivi strict. [Contrastes et corrections](resultats/P3_blocs.csv). Les deux nouveaux contrastes prioritaires appliqués ici aux données connues sont exploratoires. Les 60 secondes de stabilité après convergence demeurent non testées.

## 7. Périmètre restant

Les réanalyses précisent les limites sans valider le collecteur 3.0 en charge. La première cause bloquante est la [cible](checks/target.json), puis le [stockage](checks/environment.json). L’[état d’exécution](STATUS.md) documente aussi les composants à terminer. Les tests de laboratoire n'établissent aucune validité sur plusieurs machines physiques.

