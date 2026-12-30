# Dossier financier du premier créneau AKS

Le programme `reserve.py` traite un seul créneau initial, dans l’ordre `inventory`, `access-test`, `stop-drill`. Il ne lance aucune commande Azure. La production de pièces financières ne donne ni accès au cluster ni autorisation de déploiement. L’autorité distincte [control/admit.py](../control/admit.py) reste responsable des vingt contrôles. Les montants en microdollars proviennent d’un devis prudent et de la lecture des écritures déjà visibles. La facture peut arriver plus tard.

## Entrées privées

Fournir au gestionnaire dans Azure les onze fichiers suivants, vérifiés en amont et conservés comme un ensemble cohérent.

| Fichier | Justification |
|---|---|
| power.json, after-retirement.json, power-after-inventory.json | Relevés historiques ordonnés. Le premier précède les retraits. |
| retired.json, stop-test.json, not-started.json | Preuves des retraits après deux copies, de l’arrêt contrôlé ACI et du refus avant création. |
| COST_AND_POWER.md | [Prix de référence](../COST_AND_POWER.md) du 29 décembre 2026 et conditions de conservation. |
| survey.json | Nouveau relevé complet de [survey.ps1](../infra/survey.ps1), daté de moins de 900 s, sans ACI ni AKS. |
| cost-arm.json | Corps JSON intact d’une réponse HTTP 200 au [coût enregistré](../infra/usage.ps1) du seul groupe. Conserver la réponse brute, pas la ligne de résumé imprimée par le script. |
| work.json | Demande exacte du contrôleur pour le créneau. |
| finances.json | Attestation datée du pilote financier indépendant, comprenant les références aux preuves non publiques. |

Le relevé Cost Management demande ActualCost et agrège PreTaxCost au seul groupe. Couvrir depuis le début de campagne y compris lors d’un changement de mois. Une requête MonthToDate de janvier seule ne convient pas. Le gestionnaire garantit cette couverture, la provenance de l’appel et l’exhaustivité des relevés. Le corps ARM ne doit pas indiquer de page supplémentaire. Le programme admet `properties.rows=[]` ou un unique total non négatif avec Currency USD ou EUR et colonne Cost, PreTaxCost ou CostUSD. Avec zéro ligne, la borne inférieure des montants déjà enregistrés est zéro pour le contrat de contrôle. Les champs `posted_observation` et `observed_microusd` restent nuls au sens JSON. Aucune facture à zéro n’est déduite. Si le coût enregistré dépasse l’estimation des éléments déjà consommés, seule la différence positive est ajoutée.

Dans work.json, H représente le SHA-256 des octets de workload.json contrôlés séparément. Le plan est fixe.

```json
{
  "campaign": "trg31aks-19d3b7b-261229",
  "plan_sha256": "40dd935611fa2681ed580c73b4cc63f888edd3c7f2c0ef5afe3dc652e774ce52",
  "phase": "initial",
  "mode": "create",
  "batch": 1,
  "ids": ["inventory", "access-test", "stop-drill"],
  "concurrency": 1,
  "status": "READY",
  "in_flight": 0,
  "scheduled_seconds": 7200,
  "workload_sha256": "H"
}
```

Le gabarit suivant n’est pas un accord. Les champs à renseigner sont volontairement invalides. Les heures sont des chaînes UTC à la seconde, au format `YYYY-MM-DDTHH:MM:SSZ`. La date observed_utc est celle de l’observation financière, au plus 900 s avant l’évaluation. La preuve de change doit dater d’au plus sept jours et donner les euros par dollar, en millionièmes, arrondis prudemment. La comparaison des prix régionaux en deux monnaies ne remplace pas une preuve du taux.

```json
{
  "schema": "trg.aks.finance/1",
  "campaign": "trg31aks-19d3b7b-261229",
  "observed_utc": "DATE_RELEVE",
  "cost_scope": "rg-trg31aks-19d3b7b-261229",
  "cost_http": 200,
  "cost_type": "ActualCost",
  "cost_sha256": "EMPREINTE_REPONSE_ARM",
  "fx_at": "DATE_CHANGE",
  "fx_source": "IDENTIFIANT_SOURCE",
  "fx_eur_per_usd_ppm": null,
  "fx_evidence_sha256": "EMPREINTE_PREUVE_CHANGE",
  "authority_at": "DATE_ACCORD",
  "authority_sha256": "EMPREINTE_ACCORD",
  "authorizes_aks": false,
  "limit_microusd": 75000000,
  "limit_seconds": 259200,
  "authority_deadline": "2027-01-05T22:00:00Z",
  "automation_seconds": [14, 6, 6],
  "automation_evidence_sha256": "EMPREINTE_REGISTRE_AUTOMATION",
  "future_automation_seconds": [],
  "no_push_ids": ["dde", "ddf"],
  "network_7d_microusd": 7000000
}
```

Une autorité externe doit confirmer l’accord déjà donné pour ce seul périmètre et fournir elle-même le booléen strict authorizes_aks. Le programme ne le déduit ni d’une dépense faible ni d’une simple projection. Le pilote conserve et authentifie séparément les pièces d’accord, de taux et d’activité Automation. Les trois empreintes correspondantes sont distinctes et non nulles. Le programme lie ces références au devis et vérifie directement les octets du coût ARM et des onze entrées. Il ne peut pas prouver l’authenticité d’une attestation créée par un tiers. Un relevé sans origine vérifiable, un coût non couvert ou un calcul omis exigent un refus par le gestionnaire.

Compléter automation_seconds avec chaque durée positive observée. Le champ facultatif future_automation_seconds contient les bornes individuelles des jobs futurs prévus. La réserve de temps retenue est le maximum de leur somme et du solde des 3 600 secondes additionnelles initialement réservées après les 26 secondes déjà observées. Les durées ajoutées à l’historique diminuent donc cette seconde composante. Compléter no_push_ids avec chaque réussite ACR sans sortie supplémentaire dont le statut a été vérifié séparément. La tâche ddd est déjà prise en compte par [reconcile.py](reconcile.py).

## Devis et bornes

Le relevé final est rapproché des trois relevés antérieurs. Les ACI archivées restent comptées. Le temps de chaque tentative est additionné, même si plusieurs tentatives ont eu lieu simultanément. Les durées tronquées à zéro sont inscrites pour une seconde. L’enveloppe de 259 200 secondes inclut une seconde d’incertitude par intervalle ARM, 300 s par ACI passée pour les préparations non mesurées, les jobs Automation observés et réservés, l’ACI future, les tâches ACR restantes, les deux heures AKS et les 1 800 s de fermeture. Les 300 secondes supplémentaires par ACI constituent une hypothèse de réserve à confirmer, sans garantie physique de borne. Le détail de cette réserve est contrôlé séparément de la liste des secondes historiques de budget.json. L’échéance civile impose au moins 9 000 secondes entre la fin de validité de l’admission et la limite du bail.

| Poste | Réservation |
|---|---|
| Deux D4as_v7 | 0,213 USD par nœud-heure, 7 200 s et 1 800 s de fermeture |
| Deux disques système de 64 Gio | P6 à 12,3499 USD chacun par convention de 30 jours, prorata 7 jours. Aucun disque de données CSI pour ce créneau. |
| Registre | 0,1666 USD par jour pendant sept jours depuis l’enregistrement, déduction faite du prorata déjà compté |
| Stockage privé | Deux copies de 50 Go à 0,0192 USD/Go sur les 30 jours entiers |
| ACI | 1 cœur, 2 Go, 1 800 s et 300 s d’attente. Tarifs de 0,0486 USD/cœur-heure et 0,0053 USD/Go-heure |
| ACR Tasks | Jusqu’à trois vérifications après ddf de 600 s à deux vCPU. Les runs déjà observés remplacent leur réserve. Tarif de 0,0001 USD par vCPU-seconde. |
| Réseau | 7 USD sur sept jours pour l’IP, le répartiteur et le DNS |
| Automatisation | Une seule provision de 5 USD pour Azure Automation et Logic Apps |
| Frais annexes | Une seule provision de 5 USD pour le trafic, les opérations et les impondérables |

Les enveloppes forfaitaires doivent être confrontées aux observations par le pilote. La projection à 30 jours prolonge uniquement les charges récurrentes de disques, réseau et registre. Elle ne s’ajoute pas au devis à sept jours. La réserve des deux copies couvre déjà 30 jours. Tout maintien au-delà de sept jours nécessite une nouvelle revue, y compris si aucun retrait n’a été autorisé. Aucune suppression n’est implicite.

## Interface

```bash
python3 -I -B -S metering/test_reserve.py
python3 -I -B -S metering/reserve.py "$INPUTS" --stop-at "$UTC_LIMIT" --preview
python3 -I -B -S metering/reserve.py "$INPUTS" --stop-at "$UTC_LIMIT" --dest "$NEW_PRIVATE_OUTPUT"
```

Les fonctions importables `preview(files, *, now, valid_until, stop_at)` et `build(files, *, now, valid_until, stop_at)` reçoivent un dictionnaire de noms de fichiers vers leurs octets bruts et trois horodatages Unix entiers. La limite du bail est fournie par le pilote. La fin de validité vaut au plus now + 300 secondes. La CLI accepte `--valid-until` au format UTC et emploie, par défaut, l’heure courante plus 300 secondes.

Le premier appel ne livre aucune pièce autorisante. Il expose l’empreinte canonique du devis et les montants de synthèse. Au-dessus de 30 EUR, le contrôleur exige une revue distincte du devis exact. Le pilote doit fournir en supplément review30.json avec campaign, decision APPROVED, forecast_microeur exact, quote_sha256 exact et at compris entre observed_utc et l’instant de contrôle. Le calculateur ne crée aucune décision de revue. Un dépassement de 75 USD ou de 72 h reste bloquant.

Le second appel restitue un dictionnaire d’octets pour budget.json, ledger.json, tariff.json, fx.json et, si nécessaire, la revue fournie par le pilote. Le pilote doit conserver ces octets sans réencodage, les indexer avec les pièces communes et les faire examiner par l’autorité indépendante. Le dépôt d’une pièce financière ne valide ni la garde, ni le bail, ni les autres contrôles.
