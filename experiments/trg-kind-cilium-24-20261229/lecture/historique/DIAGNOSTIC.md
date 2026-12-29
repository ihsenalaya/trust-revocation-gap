# Pilote historique P2 01 · Où l’attribution s’arrête

**Le verdict du pilote inter-nœuds 2.3 reste défavorable (failed).** Les 11 lectures de réalisation ont toutes échoué au contrôle d’attribution. Quatre dépôts sont vides. Les sept autres contiennent deux entrées compatibles avec une seule NetworkPolicy. Pour ces sept lectures, le premier obstacle est le nom de Pod absent de la réponse de l’agent. La version 1.20.6 de Cilium déclare ces champs facultatifs et son constructeur ne renseigne à cet endroit que l’identifiant de rattachement CNI. Le [code de l’agent](https://github.com/cilium/cilium/blob/v1.20.6/pkg/endpoint/api.go#L145-L153) explique ainsi l’écart entre le contrat de lecture 2.3 et les réponses.

[Schémas, commandes et exemples](SCHEMAS.md) · [Données pseudonymisées](mesures/observations.json) · [Synthèse](mesures/resume.json) · [Lecteur indépendant](schema23.py)

## Ordre des contrôles

Dans la version publiée 2.3, les chemins `src/` ci-dessous sont relatifs à `continuation/`.

- `src/p2_live.py`, `observe`, lignes 96–128, lit successivement le CiliumEndpoint (CEP), le dépôt puis l’endpoint de l’agent local. L’intervalle de réalisation s’achève avant la lecture Hubble. Les requêtes successives ne constituent pas une photographie atomique.
- `src/p2_evidence.py`, `independent`, lignes 64–102, appelle `same_rule` et `labels` puis contrôle les directions et le propriétaire du CEP. Le prédicat de la ligne 90 s’arrête sur le nom de Pod. Les lignes 91–100 ne sont donc pas atteintes pour les sept dépôts non vides. Les quatre dépôts vides s’arrêtent dès le test des lignes 71–72.
- `src/p2_evidence.py`, `packet` et `verdicts`, lignes 105–197, traitent séparément les flux et les réalisations. `src/p2_replay.py`, `replay`, lignes 353–373, relie l’absence d’attribution à `no_identifiable_rule`. `analyse/p2/export_private.py`, `realization`, lignes 357–396, applique la même contrainte sur le nom pour l’export 2.3.

[Contrôles par lecture](mesures/controles.csv) · [Observations indépendantes](mesures/echantillons.csv)

Les temps ci-dessous sont relatifs à la borne basse de t0. Le tableau est arrondi à la milliseconde. Le calcul conserve les nanosecondes entières. Les révisions sont celles du dépôt puis de `status.policy.spec` et de `status.policy.realized`. Les deux identités sont celles de l’agent puis du CEP. L’index correspond à la colonne `index` du relevé 2.3.

| Index | Intervalle en s | Révisions | État agent | Mode réalisé | Identités | Premier blocage | Suite non évaluée |
|---:|---:|---|---|---|---|---|---|
| 0 | −6,356 à −4,608 | 1 / 1 / 1 | ready | none | I1 / I1 | dépôt vide | A |
| 1 | 3,157 à 4,467 | 2 / 1 / 2 | waiting-for-identity | none | I1 / I1 | nom absent | B |
| 2 | 12,016 à 13,104 | 2 / 2 / 2 | ready | both | I2 / I1 | nom absent | B |
| 3 | 20,644 à 21,651 | 2 / 2 / 2 | ready | both | I2 / I2 | nom absent | B |
| 4 | 29,218 à 30,281 | 2 / 2 / 2 | ready | both | I2 / I2 | nom absent | B |
| 5 | 37,887 à 38,997 | 2 / 2 / 2 | ready | both | I2 / I2 | nom absent | B |
| 6 | 46,611 à 47,676 | 2 / 2 / 2 | ready | both | I2 / I2 | nom absent | B |
| 7 | 55,278 à 56,371 | 2 / 2 / 2 | ready | both | I2 / I2 | nom absent | B |
| 8 | 64,018 à 65,065 | 3 / 3 / 3 | ready | none | I2 / I2 | dépôt vide | A |
| 9 | 72,711 à 73,756 | 3 / 3 / 3 | ready | none | I2 / I2 | dépôt vide | A |
| 10 | 75,486 à 76,533 | 3 / 3 / 3 | ready | none | I2 / I2 | dépôt vide | A |

**A.** La provenance des règles, les directions, le propriétaire du CEP, le nom de Pod et toute la suite B sont restés sans évaluation. La première lecture précède t0. Les trois dernières suivent le retrait, dont la requête est bornée entre +60,094 et +60,424 s.

**B.** La vérification du namespace externe, de l’état prêt, de l’égalité des ID locaux, de l’IPv4, du mode `both`, des révisions, de l’identité de sécurité et de l’ordre des bornes est restée sans évaluation. Dans le CSV, `NE` désigne une condition non évaluée par le chemin historique. Les valeurs calculées séparément dans le tableau n’en font pas des succès du pilote.

## Lecture des transitions

À l’index 1, la révision réalisée vaut déjà 2 mais l’endpoint attend une identité et le mode vaut `none`. À l’index 2, l’agent montre I2 et le label de quarantaine. Le CEP conserve I1 et la même version de ressource R2 qu’à la lecture précédente. Ces lectures asynchrones ne permettent pas de dater exactement la convergence. Aux index 3 à 7, les deux sources concordent sur I2, le CEP porte R3 et le mode réalisé vaut `both`. Après retrait, le mode redevient `none` à la révision 3. Le label de quarantaine et I2 persistent. La révision de la politique, le numéro de version Kubernetes du CEP et l’identité de sécurité mesurent donc trois choses différentes.

Sur les 11 lectures, le Pod propriétaire P1, le CEP C1, l’agent A1, le nœud N1, l’ID local E1 et le rattachement CNI L1 restent concordants. L’IPv4 de l’agent et celle du CEP correspondent au Pod. Une [identité Cilium est liée aux labels et peut être partagée](https://github.com/cilium/cilium/blob/v1.20.6/Documentation/security/network/identity.rst#L38-L49). Une même instance a ici changé d’identité au cours du suivi.

## Une politique, deux directions

Les [14 entrées du dépôt](mesures/regles.csv) sont sept observations répétées de la même paire. Le JSON décodé contient deux objets qui ne diffèrent que par `Ingress`. Les quatre labels Kubernetes d’origine associent le même nom, namespace, UID NP1 et type NetworkPolicy. Le sujet ajoute le namespace au sélecteur `trustgap.io/quarantined=true`. Ce sélecteur correspond à la cible après la révocation. Le témoin et le client ne le portent pas.

La politique Kubernetes a les deux directions et aucune autorisation explicite. Le [traducteur 1.20.6](https://github.com/cilium/cilium/blob/v1.20.6/pkg/k8s/network_policy.go#L232-L277) produit dans ce cas une entrée par direction avec `DefaultDeny=true`. `Verdict=0` est la [valeur interne Allow](https://github.com/cilium/cilium/blob/v1.20.6/pkg/policy/types/policyentry.go#L20-L34) des entrées Kubernetes. Ce nombre ne décrit pas le sort d’un paquet. Les inventaires fournis ne montrent aucune CNP ou CCNP concurrente. La double représentation est expliquée pour ces observations. Sa présence dans le dépôt ne démontre ni sa réalisation continue ni l’origine de chaque rejet.

## Limite de l’attribution

Les [866 flux archivés](mesures/flux.csv) ont des UUID distincts. Sur 412 rejets `INGRESS / POLICY_DENIED / 133`, 408 tombent dans la fenêtre stricte `t0.haut < t ≤ t0.bas + 60 s`. Pour 454 flux `FORWARDED`, 155 tombent dans cette fenêtre. Ces événements ne correspondent pas nécessairement à autant de sondes. La collecte Hubble relit un tampon. L’index du lot ne donne pas l’heure du paquet. Ainsi, au lot 8, 26 des 30 rejets lus après le retrait appartiennent encore à la fenêtre initiale.

Aucun rejet ne comporte `ingress_denied_by`. Aucun des 11 prélèvements n’a fourni de réalisation acceptée pour encadrer un flux. Les deux voies d’attribution de 2.3 restent donc sans preuve. Cette analyse rétrospective n’accorde aucune admission de pilote et ne modifie aucun verdict.

## Reproduction hors ligne

Depuis ce dossier, l’une des commandes suivantes écrit les mêmes six fichiers dans une destination neuve.

```sh
python3 -I -B schema23.py --public mesures/observations.json SORTIE
python3 -I -B schema23.py --prive DOSSIER_PILOTE SORTIE
```

Le mode privé vérifie les empreintes exactes de `p2.json` et `cilium.jsonl`, extrait les éléments utiles et contrôle les correspondances sans importer le contrôleur. Le mode public vérifie l’empreinte de la projection et recalcule les tableaux sur les alias. Il ne peut pas authentifier les égalités brutes sans les deux originaux. Les alias ne valent que pour ce pilote. Les temps sont relatifs, sans accès réseau ni lecture du cluster.
