# Capacité des 932 positions et coût après arrêt

**L’exécution intégrale n’est pas garantie.** Dans le scénario central ci-dessous, il reste **4 050 s** sur 72 h, soit 1 h 07 min 30 s pour l’ensemble des aléas. Avec sa marge de 20 %, le plan initial dépasse déjà les 72 h. Même à calcul arrêté, conserver les disques pendant 30 jours peut dépasser les 75 USD. Cette fiche prospective ne délivre aucune admission.

## Point de calcul et premier créneau

Le calcul reprend le [dernier sous-total documenté](../COST_AND_POWER.md) au 29 décembre 2026 à 23 h 57 min 46 s UTC, après la tâche ddf. Les dix ACI retirés restent comptés dans [le rapprochement](reconcile.py). Les activités ultérieures, dont le diagnostic du 30 décembre, nécessitent un relevé actualisé. Le succès d’une requête Cost Management ne donne ni facture complète ni solde disponible. Quand la réponse est vide, le montant observé reste inconnu. Le plancher numérique de zéro sert uniquement au rapprochement.

| Poste de durée | Secondes | Origine |
|---|---:|---|
| ACI | 1 658 | 466 de préparation et 1 192 pour l’essai de perte de progression, confirmation incluse |
| ACR Tasks | 1 822 | 1 605 + 102 + 59 + 56, y compris les échecs |
| Automation | 26 | Durées minimales documentées dans le contrat financier, 14 + 6 + 6 |
| Précision et démarrages antérieurs | 3 025 | 10 ACI × 300 s, plus 1 s par intervalle ACI ou ACR positif, ou minimum 1 s pour une durée arrondie à zéro |
| Déploiement ACI | 2 100 | 1 800 + 300 de marge |
| Vérifications ACR futures | 1 800 | Trois créneaux de 600 s après ddf, à remplacer par les durées observées |
| Automation future | 3 600 | Provision initiale, à relever si la somme des futurs jobs est plus élevée |
| Créneau AKS et arrêt | 9 000 | 7 200 + 1 800 réservées à la fermeture |
| **Sous-total avec provisions** | **23 031** | **6 h 23 min 51 s**, dont 3 506 s de durées identifiées |

[La réservation](reserve.py) couvre uniquement l’inventaire, le contrôle d’accès et l’exercice d’arrêt. Ce créneau ne valide aucune cellule scientifique et exclut le tampon CSI. Le cluster à deux nœuds consomme une durée de session dans ce modèle. Son prix inclut les deux nœuds. Les deux vCPU de chaque tâche ACR multiplient son coût, sa durée de tâche ne compte qu’une fois. Tout calcul autonome supplémentaire s’ajoute à son propre titre. Les 23 031 s sont un scénario de référence, à recalculer avant démarrage. Toute provision consommée est remplacée par le réalisé et le reste à engager. Un quatrième contrôle ACR futur demanderait un nouveau chiffrage.

## Capacité du parcours sériel

| Composante | Effectif | Hypothèse de durée | Total (s) |
|---|---:|---|---:|
| Unités du [plan initial](../plans/AVENANT.md) | 898 | Somme par série, pilotes et calibrations inclus | 150 859 |
| Contrôles de tranche | 352 | 120 s d’horloge et 40 s de contrôle et double copie | 56 320 |
| Installation des contrôles et clôture | 1 | 3 h + 1 h | 14 400 |
| **Plan initial** | **898** | **61 h 32 min 59 s** | **221 579** |
| [Extension Kyverno](../kyverno/order.cjs) | 34 | Par analogie avec Blue-Green, 60 + 140 + 30 s | 7 820 |
| Tranches Kyverno | 17 | Deux positions par tranche, 160 s de contrôle | 2 720 |
| **Parcours projeté** | **932** | **64 h 28 min 39 s** | **232 119** |

Les 34 positions sont quatre qualifications, seize comparaisons nominales et sept paires témoin/panne. [Le protocole complémentaire](../KYVERNO_TRG_COMPARISON_FR.md) conserve l’horizon de référence. Les 230 s par position sont une hypothèse de capacité à vérifier, notamment pour l’installation des politiques et le retour à l’état initial. La provision transversale de quatre heures reste entière. Aucun chevauchement avec le premier créneau technique n’est déduit sans preuve d’un travail commun. Une seule unité peut être active. [L’admission](../control/admit.py) vérifie explicitement 898 positions, 352 tranches et un bail lié au premier registre. Les 34 positions doivent garder leur registre et faire l’objet d’un contrôle distinct avec reprise des dépenses cumulées.

- Après le premier créneau et ses réserves, 259 200 − 23 031 = **236 169 s** restent disponibles. Après les 898 positions et les 17 contrôles supplémentaires, les 34 unités disposent ensemble de 11 870 s, soit 349 s en moyenne si rien d’autre ne s’ajoute.
- Avec les 230 s supposées, la marge est de **4 050 s**, moins de 11 s par tranche sur les 369. Une augmentation globale de 1,75 % l’épuiserait. La création, la reprise, les tentatives admissibles, la supervision et la collecte excédant les provisions restent à mesurer.
- Avec 20 % de marge, les 898 positions seules exigent 265 895 s après arrondi supérieur. Les 932 exigeraient 278 543 s, soit un déficit de **42 374 s** avec les 23 031 s initiales. Conserver les fenêtres, les critères et les contrôles de fermeture. Suspendre avant la tranche qui ne tient plus et publier le reliquat par strate.

La **première tranche scientifique** du [générateur](../plans/build.py) comporte les deux pilotes P5 puis P4 grace0. Elle représente 2 × (45 + 30 + 20) + (25 + 121 + 15) + 160 = **511 s**, soit environ **0,0605 USD** de nœuds. Cette tranche est déjà incluse dans les 221 579 s. Comparer son temps effectif et celui de chaque série à leurs composantes propres. Une tranche de pilotes ne suffit pas à estimer tout le plan.

## Contrôles d’arrêt et horloges

Les deux runbooks de garde continue sont une hypothèse, sans mise en service constatée dans ce calcul. Pour le plafond de calcul, additionner les intervalles actifs de chaque job distinct même s’ils se chevauchent ou attendent le même événement. Dédupliquer les relectures d’un même job par son identifiant. Une attente hors exécution ne devient pas automatiquement du calcul. Les minutes effectivement facturées, arrondis et franchises exigent les compteurs correspondants.

| Hypothèse pour les deux gardes | Durée cumulée future retenue | Total initial | Marge après les 932 |
|---|---:|---:|---:|
| Provision initiale, sans deux boucles continues | 3 600 s | 23 031 s | +4 050 s |
| Deux jobs actifs de 7 200 s | 14 400 s | 33 831 s | −6 750 s |
| Deux jobs actifs pendant 9 000 s, fermeture comprise | 18 000 s | 37 431 s | −10 350 s |

Ces valeurs remplacent la réserve de 3 600 s. Les autres jobs prévus s’ajoutent aux deux durées avant application du minimum. **Préférer une Logic App Consumption événementielle bornée aux deux runbooks permanents.** Déclencher des vérifications brèves à échéances fixes même sans événement de progression, borner le nombre d’actions et de reprises, et vérifier la confirmation d’arrêt. Maintenir une fonction de secours indépendante, armée avant démarrage, capable d’arrêter à l’échéance absolue ou sur perte du contrôle principal. Tester la perte de progression et la panne de la garde primaire. Comptabiliser toutes les exécutions et les opérations, y compris celles du secours.

| Horloge | Critère indépendant |
|---|---|
| Calendrier UTC | Du 29 décembre 2026 à 22 h au 5 janvier 2027 à 22 h, soit 168 h. À 00 h 13 UTC le 30 décembre, il reste 165 h 47 civiles. Une reprise ne décale pas la limite. Après arrêt AKS confirmé, prévoir 30 min avant reprise. |
| Calcul cumulé | 72 h sur tous les calculs, préparatifs et échecs inclus. Les services parallèles consomment chacun leur part. L’arrêt du cluster n’arrête pas les auxiliaires. |
| Autorisation et bail | Relevés frais au plus 900 s, admission au plus 300 s. La validité, les 7 200 s et la fermeture de 1 800 s doivent tenir avant l’arrêt réservé. Le bail dépasse la validité de plus de 20 s sans dépasser cette échéance. Distinguer battement et progression effective. |
| Perte de progression | Vérifier une demande d’arrêt entre 900 et 1 200 s après la dernière progression et la confirmation dans les 300 s suivantes. L’essai ACI ne démontre aucun arrêt AKS. |
| [Mesure scientifique](../control/clock.py) | 481 relevés à 250 ms, au moins 120 s et amplitude de l’écart UTC/monotone au plus 5 ms. Le contrôle ACI initial ne qualifie pas les deux nœuds. Vérifier chaque domaine et borner séparément le décalage entre domaines. |
| Rétention | Conserver les preuves privées 30 jours. La durée des disques et du réseau dépend de leur maintien réel et de l’autorisation de retrait. |

## Risque résiduel en USD

Les [prix de travail](../COST_AND_POWER.md) et les enveloppes du [devis](RESERVATION.md) donnent les ordres de grandeur suivants. La colonne à 30 jours remplace celle à sept jours. Les preuves sont provisionnées pour 30 jours dans les deux cas.

| Poste | Sept jours | Trente jours |
|---|---:|---:|
| Deux disques système P6 | 5,7633 | 24,6998 |
| ACR Basic à 0,1666 par jour depuis l’enregistrement | 1,1662 | 4,9980 |
| IP, répartiteur et DNS, extrapolation de 7 USD sur sept jours | 7,0000 | 30,0000 |
| Deux copies de 50 Go à 0,0192 par Go | 1,9200 | 1,9200 |
| Automation et Logic, puis aléas et trafic, deux provisions uniques de 5 USD | 10,0000 | 10,0000 |
| **Sous-total hors calcul principal et CSI** | **25,8495** | **71,6178** |
| Deux nœuds D4as_v7 à 0,426 USD/h la paire pendant 2 h 30 | 1,0650 | 1,0650 |
| ACI 2 100 s à 0,0592 USD/h et trois tâches de 600 s à deux vCPU | 0,3945 | 0,3945 |
| ACI et ACR Tasks antérieurs, registre exclu | ≈ 0,3908 | ≈ 0,3908 |
| **Sous-total indicatif du premier créneau avec historique** | **≈ 27,70** | **≈ 73,47** |
| Option CSI E10 de 128 Gio seule | +2,4640 | +10,5600 |
| Option CSI E15 de 256 Gio seule | +4,9280 | +21,1200 |

Les montants excluent la réserve de démarrage et de précision des dix ACI selon leurs tailles, la précision des quinze tâches ACR (0,003 USD), ainsi que tout écart positif avec les montants comptabilisés. Le registre déjà écoulé est compris une seule fois dans la période globale. La provision pour les opérations reste à valider. Les tailles effectives, transactions, taxes et frais non couverts sont inconnus ici. Le montant indicatif de 73,47 USD ne garantit donc pas une marge de 1,53 USD.

Une extension du même tampon cumule les durées successives aux deux paliers. Un second disque réellement provisionné ajoute son propre coût. Pour le parcours de 232 119 s, compter environ **27,47 USD** de nœuds supplémentaires. Avec le premier créneau et un E15 sur sept jours, on atteint déjà **60,10 USD** avant ajustements. Conserver les deux P6 seuls 23 jours de plus ajouterait **18,94 USD**, portant cette projection à **79,03 USD** avant arrondi des composantes même sans prolonger l’E15, le registre ou le réseau. Conserver aussi l’E15 ajouterait encore **16,19 USD**. Une cible arrêtée peut donc rester incompatible avec le plafond.

## Décision avant chaque tranche

Rapprocher le nouveau relevé ARM, les identifiants retirés, les reçus de garde et les coûts effectivement comptabilisés. Recalculer les durées du prochain bloc et de l’arrêt, le calcul cumulé avec toutes ses provisions et le maintien jusqu’à une date de retrait réaliste. Le contrôle de durée dans l’admission ne reprend pas à lui seul toutes les réserves de `reserve.schedule`. Le scénario de 30 jours est informatif dans `reserve.forecast`. Si le retrait à sept jours ne peut être garanti, réévaluer la durée de conservation avant admission. Ne présumer aucune suppression.

Conserver le plafond de 75 USD, la revue au-delà de 30 EUR avec taux daté, les 72 h cumulées et l’échéance UTC. Un justificatif manquant, un coût non couvert, une garde défaillante ou un dépassement prévisible impose de suspendre l’engagement. Cette lecture statique n’a ni interrogé Azure ni exécuté le calculateur.
