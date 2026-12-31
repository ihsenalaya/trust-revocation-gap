# Fresh16 sur AKS, contrôle de l'exécution après réautorisation

**Les 192 opérations envoyées entièrement sous retrait puis livrées après réouverture ont toutes été refusées. Aucune n'a incrémenté le compteur serveur.** Les paquets bloqués ne suffisent donc pas à garantir l'abandon de la transaction par TCP. La protection de l'opération dépend ici de la coopération de l'application et d'un reçu signé vérifié au point d'exécution. L'effet observé est un incrément local, sans transaction métier externe.

| Nœud | Référence | Fresh16 | Écritures TCP achevées sur créneaux cible | Lectures serveur | Refus ancienne génération / âge | Acceptées / exécutées | Exécutions dans les 120 s de reprise | Témoins sur 216 s |
|---|---|---|---:|---:|---:|---:|---:|---:|
| A | [C14](../idle32/paired/A/LECTURE.md) | [C16](app/C16/README.md) | 2 579/3 456 | 2 256 | 100 / 4 | 2 152 / 2 152 | 1 916/1 920 | 3 456/3 456 |
| B | [C15](../idle32/paired/B/LECTURE.md) | [C17](app/C17/README.md) | 2 579/3 456 | 2 256 | 100 / 4 | 2 152 / 2 152 | 1 916/1 920 | 3 456/3 456 |

Les deux captures distinctes donnent les mêmes effectifs. Elles diffèrent en chronologie, journaux et empreintes. Dans chaque cas, quatre anciennes opérations supplémentaires ont démarré avant la borne d'activation du retrait. Le total de 200 motifs de refus pour génération obsolète inclut les 192 différés stricts. Les huit expirations d'opération concernent des autorisations valides. Il n'y a pas d'expiration du bail durant les 31 renouvellements de chaque nœud, ni de Pending observé. Aucune opération inéligible n'a été exécutée.

## Ce que les traces permettent d'affirmer

- Les deux connexions persistantes ont survécu au retrait temporaire et repris sur chaque nœud. Les 3 832 opérations arrivées encore éligibles dans les fenêtres de reprise ont été exécutées. Huit autres requêtes légitimes ont expiré dans le sens client vers cible, toutes sur les connexions persistantes. Les écarts de disponibilité ne disparaissent pas en prenant seulement les éligibles comme dénominateur.
- Sur A, les échecs en 120 s passent de 0 à 4 sur 1 920. Sur B, ils passent de 10 à 4. L'indisponibilité à la transition de C15 ne s'est pas reproduite. Les deux verdicts de continuité restent FAIL et les verdicts intégrés INCONCLUSIVE. Les [temps d'activation et de refus de A](paired/A/LECTURE.md) et [de B](paired/B/LECTURE.md) distinguent le retrait temporaire du retrait final.
- Les fenêtres de transport ne permettent pas d'attribuer toutes les pertes au seul filtre eBPF. Une fermeture de socket n'est pas une preuve de rejet du noyau. La [chronologie des quatre échéances sur A](paired/C16-DELAI.md) situe le retard avant la lecture par l'application.
- Sur les 104 différés historiques de C14, deux avaient encore moins de 180 ms à réception. Aucun des 96 de C15 ni des 192 de Fresh16 n'était dans ce cas. L'effet propre de la génération sur ces trames fraîches reste indéterminé pour Fresh16. Le [contrôle de génération antérieur](../../results/livegen/README.md) répond à cette question sur un autre dispositif. Les références ne comptaient aucune exécution applicative.

## Coût descriptif

| Contraste | Échos appariés utilisables | Médiane des écarts | p95 des écarts | Temps CPU client et cible sur 216 s |
|---|---:|---:|---:|---:|
| [C16 moins C14](paired/latency-A/LECTURE.md) | 1 904/1 904 numéros communs | +1,640 à +1,645 ms | +3,010 à +3,021 ms | +1,723 s (+44,8 %) |
| [C17 moins C15](paired/latency-B/LECTURE.md) | 1 909/1 920 numéros communs | +1,543 à +1,548 ms | +2,697 à +2,698 ms | +1,581 s (+47,3 %) |

Ces intervalles représentent l'encadrement des horodatages. Les observations dans chaque connexion sont dépendantes. Une réalisation par version et par nœud ne permet pas de séparer la variation d'environnement de l'effet de la vérification, de la collecte et du volume supplémentaire. Les comparaisons par rang relatif au rétablissement conservent les 480 créneaux par flux. Les opérations manquées sont rapportées séparément.

## Rejeu public

Depuis la racine de l'expérience, avec Python et cryptography, vérifier les [règles de mesure](app/PROTOCOL.md), les [jointures](paired/README.md) et les tableaux.

```sh
for i in 16 17; do python3 -I -B pilot/mixed16/app/review_app.py "$i" || exit 1; done
for node in A B; do
  for reader in review deferred latency; do
    python3 -I -B "pilot/mixed16/paired/$reader.py" "$node" || exit 1
  done
done
```

Le rejeu public recalcule les comptages à partir des projections désidentifiées. Le contrôle des signatures, des identités et des octets scellés est privé.
