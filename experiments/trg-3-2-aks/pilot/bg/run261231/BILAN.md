# Pilotes IngressNightmare sur AKS : bilan de la série d'origine

Trafic bénin uniquement, sans exploitation de CVE-2025-1974. Essais du 31 décembre 2026 et du 1er janvier 2027 (UTC).
Les délais sont comptés depuis T0, l'écriture acquittée du retrait de confiance par le contrôleur.

## Verdicts

| Pilote | Verdict | En une phrase |
|---|---|---|
| Ciblage (révocation et isolement de Blue) | **Échec** | La révocation et l'isolement fonctionnent, mais le Pod Blue disparaît après la limite de 30 s, dans tous les essais de la série. |
| Bascule Blue-Green (continuité HTTPS) | **Échec** | La bascule sans aucune requête perdue est obtenue (`sw05`), mais elle n'est pas reproductible : l'agent coupe parfois Blue avant tout retrait. |

Les verdicts suivent les règles fixées avant les essais. Aucun n'a été requalifié.

## Résultats de la série annoncée

### Ciblage

| Essai | Refus stable du webhook Blue (limite 3 s) | Isolement HTTPS depuis T0 (limite 15 s) | dont après la demande d'isolement | Blue disparu (limite 30 s) | Requêtes perdues avant T0 | Verdicts en échec |
|---|---|---|---|---|---|---|
| `tg11` | 0,70 s | 9,67 s | 0,81 s | 31,6 s | 6 | protection, isolement, HTTPS, retrait |
| `tg12` | 0,68 s | 9,41 s | 0,55 s | 32,4 s | 2 | protection, isolement, HTTPS, retrait |
| `tg13` | 0,04 s | 8,86 s | 0,23 s | 31,3 s | 0 | retrait |
| `tg10` (contrôle, hors série) | 0,08 s | 9,09 s | 0,23 s | 31,6 s | 0 | retrait |

L'isolement total est demandé par le scénario environ 9 s après T0. La colonne « après la demande » donne le délai propre au mécanisme.

### Bascule

| Essai | Bascule commandée | Première réponse de Green | Isolement HTTPS | Requêtes échouées sur 550 | Plus long intervalle sans succès (limite 1 s) | Verdicts en échec |
|---|---|---|---|---|---|---|
| `sw04` | refusée | aucune | 4,09 s | 315 | 0,75 s | protection, HTTPS, isolement, Green, retrait |
| `sw05` | 4,97 s | 5,08 s | 9,17 s | 0 | 0,27 s | retrait |
| `sw06` | 5,59 s | 5,77 s | 9,66 s | 105 (voir ci-dessous) | 1,25 s | protection, HTTPS, isolement, retrait |
| `sw07` (contrôle, hors série) | 4,87 s | 5,06 s | 9,30 s | 0 | 0,28 s | HTTPS (1 départ du générateur en retard de plus de 50 ms), retrait |

- Après la bascule, aucune requête n'est envoyée vers Blue (`sw05` à `sw07`).
- Le flux long traverse la bascule sans interruption dans `sw05`, `sw06` et `sw07` (49 battements sur 49).
- `sw04` : une sonde persistante vers Green a été coupée avant T0, cause inconnue. La bascule a été refusée, comme prévu en cas de Green non vérifié. Les requêtes échouées viennent pour l'essentiel de l'isolement de Blue sans bascule.

### Requêtes résiduelles vers Blue

- Entre T0 et l'isolement total, Blue termine encore des requêtes : c'est le drainage prévu (11 à 37 requêtes par essai).
- Après l'activation de l'isolement, les journaux de Blue ne montrent **aucune requête reçue**, dans tous les essais.

## Ce que les essais ont révélé

### 1. L'agent coupe Blue alors qu'il est encore de confiance

Le contrôleur écrit l'ancre, puis la décision, puis le statut. Si l'agent lit pendant ces écritures, il voit deux générations différentes et refuse Blue pendant environ 0,5 s (`decision_unavailable`).

- Observé dans 9 des 15 essais exploitables : `sw04`, `sw06`, `tg04`, `tg05`, `tg06`, `tg08`, `tg10`, `tg11`, `tg12`.
- Les 12 coupures examinées suivent de 11 à 25 ms une écriture de renouvellement.
- Quand la charge rencontre la coupure, jusqu'à 6 requêtes par essai dépassent leur délai.

### 2. Blue disparaît trop tard

Avec la mesure continue, sa disparition est constatée entre 30,9 et 36,2 s après T0, pour une limite de 30 s. Cause probable : l'attente de 10 s d'ingress-nginx après l'arrêt de nginx. La variante corrigée doit le vérifier.

### 3. Un reste d'un essai antérieur provoque l'isolement total

Des épingles eBPF de Pods disparus font échouer la coupure sélective (`tg04`). L'agent ne les supprime pas. Les nœuds sont donc nettoyés avant chaque essai.

### 4. Deux défauts des instruments, visibles après une coupure de l'agent

- **Faux succès tardifs.** La sonde persistante compte une réponse arrivée en retard comme le succès de la requête suivante. C'est la cause des échecs « protection » et « isolement » de `tg06`, `tg08`, `tg11`, `tg12`, `sw04` et `sw06` : ces « succès après activation » ne correspondent à aucune requête reçue par Blue.
- **Échecs amplifiés.** Le générateur de charge ne rouvre pas une connexion persistante cassée. Dans `sw06`, 6 requêtes sont réellement perdues et 99 échouent ensuite à l'envoi sur ces connexions. Le même effet gonfle les échecs de `sw04`, `tg06`, `tg08`, `tg11` et `tg12`.

## Essais hors série

Tous sont conservés dans [resultats.csv](resultats.csv) et [preuves/](preuves/). Les motifs sont détaillés dans [SERIE.md](SERIE.md).

| Essais | Motif |
|---|---|
| `tg01` à `tg03` | mise au point : AppArmor, privilèges eBPF, webhook modifié par AKS |
| `tg04` | invalide : restes d'essais antérieurs sur le nœud |
| `tg05` | exploratoire : une sonde perdue avant T0 |
| `tg06` | terminé après l'arrêt de la première série |
| `sw01`, `sw02`, `sw03`, `tg07`, `tg08` | défauts du script de pilotage |
| `tg10`, `sw07` | essais de contrôle |

`tg09` n'a jamais été lancé : la série qui le contenait a été arrêtée.

## Isolation du laboratoire

249 ouvertures TCP vérifiées ([preuves/isolation.json](preuves/isolation.json)).

- Pods du laboratoire : 213 sur 213 conformes (bloqués ou ouverts comme prévu).
- Témoin sans politique : 33 sur 36. Les 3 écarts concernent WireServer (168.63.129.16), injoignable même sans politique. Son blocage ne peut donc pas être attribué à Cilium.
- Le verdict « FAIL » écrit par le script est conservé.

## Banc et écarts au protocole

AKS privé, Kubernetes 1.35.10, deux nœuds Standard_D4as_v7, image de nœud `AKSUbuntu-2404gen2containerd-202612.17.0`, Azure CNI Overlay avec Cilium 1.18.17. Le cluster de référence n'a été que lu.

- Région `swedencentral`, faute de quota dans la région d'origine.
- Libellé `osSku` `Ubuntu` au lieu de `Ubuntu2404`, pour la même image de nœud.
- Ni Flux ni orchestrateur. Une VM de pilotage avec accès SSH limité à une seule adresse.
- Accès aux métadonnées bloqué par CiliumNetworkPolicy, au lieu de la fonction AKS en préversion.
- Agent avec AppArmor `Unconfined`, `CAP_PERFMON` et `CAP_SYS_ADMIN`, nécessaires sur ce noyau ([diagnostic/RESULTAT.md](diagnostic/RESULTAT.md)).
- Annotation `admissions.enforcer/disabled` sur les deux webhooks du laboratoire.
- Kyverno absent. La porte d'approbation signée d'`action.py` n'est pas rejouée.
- Une réplique du contrôleur et de la garde. Le script relit jusqu'à 2 s une décision surprise entre deux écritures.
- Blue et les instruments de mesure sont sur le même nœud, pour partager une horloge.

## Limites

- Aucun témoin sans protection : la durée d'exposition sans le mécanisme n'est pas mesurée.
- Aucune exploitation n'est jouée : rien ici ne démontre le blocage d'une attaque.
- La suppression du Pod Blue est demandée par le scénario à T0+19 s : son délai de disparition inclut cette attente.
- Trois répétitions par pilote : les délais sont des observations, pas des statistiques.
- L'attribution des refus à eBPF reste non concluante dans tous les essais : l'agent ne publie que des compteurs.
- Les images et les délais propres à ce banc ne se transposent pas à un répartiteur de production.

## Suite

Une variante qui corrige l'agent, l'arrêt de Blue et la sonde est mesurée à part, dans [../run270101-fix1](../run270101-fix1/SERIE.md). Elle ne remplace aucun résultat ci-dessus.

Les 88 expériences, le manuscrit et les résultats historiques n'ont pas été modifiés.
