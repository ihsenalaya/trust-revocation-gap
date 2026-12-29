# État au 29 décembre 2026 · TRG 3.0-kind

**Partiel, acquisition kind interdite en l’état.** Le rejeu du parent confirme 420/420, 39/39, 16/16, zéro tentative ouverte. La fermeture de la cible historique reste refusée. Le code de couverture 2 de cette livraison est attendu tant que les données 3.0 manquent. Il ne valide aucune expérience nouvelle.

## Ce qui a réellement été fait

* Vérification des branches, du préfixe du registre et de la sauvegarde, contrôle non mutant de la seule cible sous verrou. Aucune commande de création, de suppression, de migration ou de facturation.
* Nouvelle cohorte externe partielle, 39 réponses sur 528 prévues, 480 CVE choisies et 298 appariements GHSA–NVD. Le [journal](rq1/capture/observations.jsonl) ne contient que les projections et les empreintes des réponses.
* Réanalyse des protocoles antérieurs, composants instrumentaux construits hors ligne, tests logiciels, trois images OCI et requêtes de vérification locales. Aucun de ces tests ne compte dans les observations kind.

## Ce qui manque

Le [plan complet](plan/plan.json) fixe 892 positions, dont six qualifications P14, 186 essais P14, 160 vagues, 240 bras P5, 60 applications et 240 unités P2. Le [détail par ID](plan/Missing.csv) est exhaustif pour ce registre. Les [tentatives](plan/Attempts.csv) et [résultats](plan/Coverage.csv) 3.0 sur kind sont vides. Les douze pilotes P2 préalables, les calibrations, les contrôles de surcoût et la vérification d’horloge ne font pas partie des 892 positions. Aucune fenêtre de préqualification lancée sans cible admissible. Les 12 invalidités principales du parent sont conservées.

## Deux blocages indépendants

1. **Identité.** L'ancien kindnet n'existe plus. Sur la seule cible Cilium, 3/3 conteneurs et volumes, trois agents, serveur, contexte, nœuds, espaces de noms et UID de kube-system restent liés. L'inventaire des Pods ne concorde que pour 12/14 UID. Les miroirs kube-apiserver et etcd portent les dates respectives 13:09:48 et 13:09:49 UTC, une référence propriétaire au nœud vérifié et des annotations de miroir issu d’un fichier. Les [Pods statiques Kubernetes](https://kubernetes.io/docs/concepts/workloads/pods/static-pods/) peuvent avoir un miroir recréé indépendamment du processus. La cause exacte n’est pas établie. [Reçu du contrôle](checks/target.json). Ni réadmission, ni remplacement d'inventaire, ni fermeture.
2. **Volume hôte.** Ubuntu et Docker reposent sur C. Au contrôle du cluster, 2 521 Mio libres. La compilation initiale en cache dédié a consommé de l'espace avant son interruption. Le retrait des seuls temporaires de construction n’a pas rendu immédiatement au volume hôte les blocs alloués au disque virtuel. À l'arrêt de la collecte externe, 1 111 Mio. Le [relevé de gel](checks/environment.json) donne 1 132 Mio disponibles, soit 68 Mio sous le seuil d’arrêt, 2 964 Mio sous le démarrage kindnet et 11 156 Mio sous la création Cilium. Les seuils de création ne s'additionnent pas. Cilium exige encore 8 192 Mio avant installation. D est un disque USB exFAT, indisponible dans la distribution au contrôle. Son espace n’augmente pas la capacité des deux VHDX actifs sur C. Aucun transfert, compactage ou changement de synchronisation n'a été exécuté.

## Point de reprise

Une fois C durablement au-dessus du seuil, dans la copie privée 3.0, reprendre d’abord RQ1. La [procédure](REJEU.md) ne demande que les neuf lots NVD et les 480 appels OSV non envoyés. Conserver cette photographie partielle.

Pour kind, une nouvelle cible dédiée par voie est une intervention structurelle qui nécessite un accord. Réserver la capacité réelle de calcul, de journalisation et de sauvegarde. Conserver la cible 2.5. Le retrait ultérieur ne pourrait viser que les nouvelles cibles après vérification de leur propriété, de leurs sauvegardes et de leur clôture. Il reste à raccorder le garde de cible et l’intégration des transports P2 et P5, puis à geler les binaires retenus, mesurer les surcoûts, préqualifier l’horloge et réussir les pilotes. Le contrôle `python3 -I -B guard.py` est une vérification d'arrêt. Aucun lanceur de collecte de 2.2 à 2.5 ne doit être réutilisé pour ouvrir 3.0.

