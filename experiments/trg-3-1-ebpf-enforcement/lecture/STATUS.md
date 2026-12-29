# État de TRG 3.1 au 29 décembre 2026

**Implémentation et intégration API locales vérifiées. Qualification sur kind bloquée.** Aucune installation sur les nœuds, aucun droit d’admission activé, aucun programme chargé. La référence 2.5 reste à 420/420. Les unités 3.1 sont distinctes.

| Étape | Prévu | Exécuté | Valide | Favorable | Défavorable | Inconclusif | Reste |
|---|---:|---:|---:|---:|---:|---:|---:|
| Pilotes A/B/C, réseau et éviction | 6 | 0 | 0 | 0 | 0 | 0 | 6 |
| P2 A | 24 | 0 | 0 | 0 | 0 | 0 | 24 |
| P2 B | 24 | 0 | 0 | 0 | 0 | 0 | 24 |
| P2 C | 24 | 0 | 0 | 0 | 0 | 0 | 24 |
| P1/P4 A | 24 | 0 | 0 | 0 | 0 | 0 | 24 |
| P1/P4 B | 24 | 0 | 0 | 0 | 0 | 0 | 24 |
| P1/P4 C | 24 | 0 | 0 | 0 | 0 | 0 | 24 |
| Comparaison principale | 144 | 0 | 0 | 0 | 0 | 0 | 144 |

Aucune tentative ouverte en 3.1. Pannes sur nœud, partitions, arrêt de l’agent, rétablissement, isolation et surcoût restent non exécutés. Les huit pannes communes et les trois spécifiques à C sont conditionnelles aux pilotes. L’étude de charge multi-artefacts n’est pas admissible sur la boucle singleton actuelle. Les résultats d’injection en mémoire ou sur envtest ne figurent pas dans ces lignes.

## Préconditions en échec

À 21 h 15 UTC, [l’inspection sous verrou](checks/target.json) a retrouvé les trois conteneurs et leurs volumes, le serveur, le cluster et les namespaces attendus, trois agents Cilium 1.20.6, les 1 043 fichiers de sauvegarde et le journal fermé. **12 UID système sur 14 concordent.** Les deux autres sont ceux de miroirs etcd et kube-apiserver liés au nœud et à une source fichier. C’est compatible avec une recréation de miroir, sans prouver sa cause ni autoriser une nouvelle identité. Refus 75 maintenu. Aucun retrait, changement d’inventaire ou effacement.

Le [relevé Windows](checks/windows.json) à 21 h 36 UTC donne 2 270 Mio libres sur C. La marge au-dessus de l’arrêt à 1 200 Mio était alors de 1 070 Mio. Elle ne vaut pas réservation. Le [relevé WSL de fin](checks/capacity-end.json) a donné 2 181 Mio. À cette dernière mesure, une nouvelle cible Cilium exigerait au minimum **10 107 Mio libres supplémentaires** pour atteindre 12 288 Mio. Recontrôler 8 192 Mio après les nœuds avant Cilium. Ces deux seuils successifs ne s’ajoutent pas. Le seuil 4 096 Mio avant kindnet ne qualifierait pas la comparaison Cilium.

## Prochaine opération terrain

La voie sûre proposée est une cible Cilium supplémentaire isolée, **sous accord structurel préalable**, sans toucher à la 2.5. Prévoir un contrôle et deux workers, une sauvegarde indépendante, un contexte dédié et un inventaire neuf. Le changement consommerait de la place sur le volume physique Docker et des ressources du même hôte. Retour arrière limité aux seuls objets et à la seule cible créés pour 3.1, après contrôle de propriété, sauvegarde et autorisation. Aucune commande de création n’a été exécutée.

Une fois la capacité et la cible autorisées, contrôler la correspondance des images, les horloges de tous les domaines, la compatibilité des hooks et la collecte indépendante, puis qualifier les pilotes. Les gabarits et l’adaptateur hôte ne sont pas un ordonnanceur de collecte qualifié. Suivre [le plan](plans/PROTOCOL.md) et [l’installation](deploy/README.md). La seule commande de reprise actuellement ouverte est le [rejeu local](REJEU.md). Il n’existe pas de commande autorisant un lancement sur la cible divergente.

Sources du contrôleur 796b068, arbre operator adf00586b5ac594ca779f1dba1b24a26ca570bd6 sous le parent 124b336. Les versions des binaires et images sont dans [ELF.sha256](checks/ELF.sha256) et [images.json](checks/images.json). [Registre](plans/coverage.csv) · [Ordre des 144 unités](plans/order.csv) · [Rapport](TRG_3_1_RESULTS_FR.md).
