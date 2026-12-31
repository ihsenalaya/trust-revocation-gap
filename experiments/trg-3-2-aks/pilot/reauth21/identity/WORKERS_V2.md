# Avenant reauth21-workers/v2 · placement de C21 et C22

Le contrôle initial a refusé la poursuite avec les identités de la session précédente. Les deux instances ont été remplacées au redémarrage du pool AKS. Cet avenant, limité à C21 et C22, précède leur réservation. Il conserve les attributions et les refus signés des campagnes antérieures.

## Entrées privées figées

| Document | Empreinte SHA-256 |
| --- | --- |
| Inventaire round3 | `fb14935e42a4b14f7d0e64e921f495b076c45d05464f6349953c8be86c3037ec` |
| Inventaire round4 | `8a1267093e7f2f92bb0560e374effb917cc53c4efee5dd0922a02fffedf59adc` |
| Vérification des deux instances par Azure Resource Manager à 19 h 11 min 31 s UTC le 31 décembre 2026 | `eda48da55cba1e99f37cb70bde6adf90044340d44a32c02a96ccc53a595d1d91` |
| Parent commun des quatre identifiants de fournisseur, chaîne brute sans suffixe d’instance | `b0d7615b111114d6923cea5e5bd6cdf396f61eed721a9f057b428565989a3967` |

Le [contrôle](../pins.py) exige les trois reçus octet pour octet. Il exige le même groupe d’instances VMSS, le même pool, la même région, le même SKU, la même capacité de Pods, la même version Kubernetes et le même noyau. Il vérifie la correspondance entre nom du nœud et numéro de l’instance, la présence de deux confirmations ARM réussies, la disponibilité des nœuds et l’absence de pression signalée. Les quatre noms, UID de nœud, identifiants de démarrage et identifiants d’instance doivent être distincts.

L’[identité](identity.py) attribue A à la première nouvelle instance et B à la seconde, dans l’ordre du reçu round4. Le témoin suit la cible sur la même instance, comme dans la paire de référence. Les anciens journaux, objets et certificats de référence restent soumis à leurs contrôles d’origine. La nouvelle liaison inclut les empreintes des trois reçus. Chaque attribution requiert des UID et clés propres ainsi que le contrôle des archives parentes. La portée Kubernetes contrôle en direct le nom, l’UID, le démarrage, le fournisseur et la disponibilité des deux nœuds. Tout autre remplacement impose un nouvel examen.

## Interprétation

C19 et C21 partagent un rôle logique, tout comme C20 et C22. Chaque délai utilise les horloges de son propre essai. Aucun écart n’est calculé directement entre compteurs monotones de démarrages différents. La durée prévue, les sondes, les critères et les dénominateurs par essai restent inchangés. Un écart de latence ou de CPU entre sessions peut refléter un effet du remplacement des machines ou de la charge de l’hôte. La comparaison est exploratoire et ne permet pas d’attribuer l’écart au seul correctif.

Le test `python3 -I -B identity/test_boot.py` vérifie les contrôles avec des données synthétiques hors acquisition. Les reçus individuels et leurs identifiants restent privés.
