# C21 sur AKS, position A

**Continuité FAIL, objectif de 200 ms manqué, verdict global INCONCLUSIVE.** L'essai et les contre-exemples sont conservés. Une lecture anticipée constate un refus temporaire. La condition pour essayer à nouveau n'est examinée qu'avant cette lecture. Voir le [diagnostic des reçus 155 et 156](../LAG21.md).

| Mesure | C19 | C21 |
|---|---:|---:|
| Décision → autorisation dans la carte | 691,880–691,888 ms | 686,954–686,960 ms |
| Acquittements TCP dès la décision | 2 036/2 048 | 1 991/2 000 |
| Opérations exécutées et acquittées dès la décision | 2 036/2 048 | 1 988/2 000 |
| Acquittements TCP dans la fenêtre après activation | 2 036/2 036 | 1 988/1 988 |
| CPU des deux sondes | 6,163 s | 5,389 s |
| Cycles complets observés sur 216 s | 216 | 297 |
| GET logiques estimés | 2 376 | 3 267 |

Les bornes proviennent des lectures d'horloge. Les deux positions sont dans le même pool, sur [des machines différentes](../../identity/WORKERS_V2.md). Une seule observation par version ne permet aucune inférence générale. Le CPU de l'agent et le décompte physique des GET sont indisponibles.

## Cohérence et disponibilité

- Sur la fenêtre de 120 s, 1 916/1 920 échéances de transport ont été tenues. Les 3 456 opérations témoins ont toutes réussi. Les 31 renouvellements contrôlés sont confirmés. Un état Pending est observé.
- Aucun des 102 messages différés n'a été exécuté. Aucun n'avait moins de 180 ms à réception. Deux comparaisons dédiées avec baux et messages encore valides confirment le refus de l'ancienne génération dans les deux sens.
- 90 des 2 136 exécutions ont utilisé la génération précédente après un changement de carte entre deux générations autorisées. Ce défaut de cohérence interdit de conclure à l'absence d'opérations obsolètes. Après le retrait final, aucune des 1 088 sollicitations ciblées n'a réussi.
- Les deux liens ont été relus sur la même machine avant puis après la disparition du cgroup. Le retrait natif a échoué avec ENOENT lors du contrôle de ce cgroup. Les six objets identifiés ont été retirés séparément après vérification du détachement. [Reçu du noyau expurgé](../../../../audit/bpfs/C21.json) et [méthode](../../../../audit/bpfs/LINKS.md). Le capteur ne démontre pas la libération de toutes les références internes du noyau.

[Délais et dénominateurs](reauthorization.csv) · [Service par flux](continuity.csv) · [Fenêtres](windows.csv) · [Comparaison](comparison.csv) · [Opérations](operations.csv) · [CPU et verdicts](result.json) · [Coût API](agent-api.csv) · [Rejeu](../../REAUTH21.md)

La capture privée SHA-256 `dfb6e65255b16e8267d24df6c5a02dc18c43bfdc4b522a1d71a2bbdde751a958` a été relue sur les deux comptes. Les exports publics permettent le recalcul des agrégats. La vérification cryptographique complète requiert la capture privée.
