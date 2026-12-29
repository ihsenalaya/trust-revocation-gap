# RQ1 · Rejeu hors ligne

[Résultats et limites](resultats/RQ1.md) · [Plan initial](PROTOCOLE.md) · [Avenant de capacité](AVENANT.md) · [Sources officielles et licences](SOURCES.md)

**La cohorte est partielle.** 480 CVE sont déjà sélectionnées et disjointes des 300 CVE historiques. Les 24 lectures GHSA et 15 premiers lots NVD sont conservés. Les 9 autres lots NVD et les 480 requêtes OSV n’ont pas été envoyés. L’absence de seconde passe respecte l’interruption imposée par la capacité disponible. Aucun refus de service public n’est déduit de cet arrêt.

## Une commande de contrôle

Depuis ce dossier, avec Python 3.12 et sa bibliothèque standard, exécuter hors ligne

~~~sh
python3 -I -B verifier.py
~~~

Cette commande contrôle les empreintes, exécute les 9 tests de l’instrument et les 17 tests du rejeu, recalcule les 13 sorties dans un dossier temporaire puis les compare octet pour octet. Pour conserver un recalcul dans un répertoire neuf choisi par le lecteur, utiliser

~~~sh
python3 -I -B analyse.py --partiel /tmp/verification-rq1
~~~

Le dossier de destination doit être absent. Le rejeu n’exécute aucun appel aux bases publiques. Les programmes collecter.py et reprendre.py décrivent l’acquisition et ne font pas partie des commandes de contrôle.

## Traçabilité

- Le protocole gelé et les deux tables historiques sont couverts par [gel.sha256](gel.sha256). Le protocole initial fixe la population, les estimands et les seuils. [gel-suite.sha256](gel-suite.sha256) rattache l’avenant et la procédure de continuation au premier gel.
- [Le journal](capture/observations.jsonl) contient les projections à liste blanche des 39 réponses, la date locale d’acquisition, le statut HTTP et l’empreinte de chaque réponse. [La sélection](capture/selection.json) a été écrite après les pages GHSA et avant les requêtes NVD. [Le constat](capture/interruptions.jsonl) transcrit l’arrêt observé, à la seconde, entre les requêtes 39 et 40. Aucun reçu de fin normale n’est produit.
- Les réponses intégrales ne sont pas conservées. Le contrôle rétablit les critères de sélection et les calculs sur les seules projections, sans réauthentifier leur provenance auprès des services. L’heure de récupération ne date jamais la première disponibilité d’une information.
- Le lecteur peut distinguer les dates admissibles, absentes, retirées ou non demandées dans [etats.csv](resultats/etats.csv) et [independante.csv](resultats/independante.csv). Les colonnes de durée vides représentent les valeurs non observables. Les zéros numériques sont des égalités de dates.

**This product uses the NVD API but is not endorsed or certified by the NVD.** Données projetées à partir de la [GitHub Advisory Database](https://github.com/advisories), de la [NVD](https://nvd.nist.gov/) et, pour l’historique, d’[OSV](https://osv.dev/) et [Rekor](https://docs.sigstore.dev/logging/overview/).
