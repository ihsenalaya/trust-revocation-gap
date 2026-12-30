# AKS · Blocage de connexions nouvelles et persistantes

Les deux nœuds ont chacun reçu une cible, un client et un témoin dans le même nœud. Les liens entrants et sortants ont été identifiés sur le cgroup de la cible. La calibration utilise l’objet ELF TRG 3.1 dans les tests préparatoires 3.2, avec trois décisions de laboratoire signées acceptées localement. Pas de contrôleur distant ni de mesure de propagation à travers l’API dans ces délais. [Contrat de mesure](../traffic/README.md).

| Par nœud | [Premier](trg32-tcp-a-01.json) | [Second](trg32-tcp-a-02.json) |
|---|---:|---:|
| Tentatives observées sur six flux | 240/240 | 240/240 |
| Témoins réussis, TCP neuf et persistant | 80/80 | 80/80 |
| Tentatives entièrement dans la fenêtre interdite, sans succès | 56/56 | 56/56 |
| Paquets rejetés entrants / sortants | 22 / 33 | 22 / 33 |
| Incréments de passage entrants / sortants pendant le refus | 0 / 0 | 0 / 0 |
| Début du refus stable des quatre flux après acceptation locale, ms | 99,26–99,93 | 100,00–100,31 |
| Premier retour par flux après levée locale, ms | 100,13–403,18 | 100,57–388,28 |
| Messages persistants émis pendant le refus et reçus après la levée | 30 | 30 |

Les compteurs de refus incluent des SYN et des paquets portant des données dans les deux sens. Les tentatives et les paquets ont des dénominateurs différents. Le suivi couvre 40 échéances par flux, dont 14 entièrement dans la fenêtre de retrait pour chacun des quatre flux ciblés. Les intervalles du tableau sont des étendues entre flux. Le début du refus stable est daté à la première émission de la série confirmée, au pas de sonde de 200 ms. Il ne date pas la programmation du noyau.

**Limite importante.** Les connexions persistantes ont pu livrer 15 messages en attente par sens et par nœud après réautorisation. Le blocage ne vide donc pas les files TCP. Une opération créée sous retrait peut arriver plus tard. Pour les opérations dont la validité dépend de la génération, faire vérifier à l’application l’autorisation au moment du traitement. Cette piste n'a pas été mesurée.

L’image de trafic issue du build dd2w est sha256:d1bbc0b8cc69fcdf5f37ad80ed9b32206aa1627e1b0193a0047b8d84be20a745. Sur le premier nœud, l’absence de gzip a empêché le transfert initial du tar. Le second reçu résulte de la relecture des trois Pods d’origine, sans aucune réémission. Le code de sortie initial du lanceur reste inconnu. Les trois conteneurs ont chacun terminé avec le code 0, sans redémarrage. Sur le second nœud, le transfert direct non compressé a réussi. Le lecteur a contrôlé les empreintes des deux sauvegardes par nœud, les signatures, les identités et les échanges, puis les six Pods ont été retirés. Ces calibrations ne sont ni deux bras NeuVector ni une preuve de l’intégration de l’agent 3.2 au cycle de vie des Pods.
