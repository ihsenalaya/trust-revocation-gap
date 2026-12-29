# État C1 · 29 décembre 2026

**Audit hors ligne et tests logiciels effectués. Aucune acquisition expérimentale nouvelle.** La [matrice](faiblesses.csv) classe les preuves et les limites. [Rapport complet](AUDIT_FAIBLESSES_TRG_FR.md) · [Plan sans admission](PLAN.md) · [Contrôles](VALIDATION.md)

| Série historique | Couverture | Favorables | Défavorables | Acquisition C1 |
|---|---:|---:|---:|---:|
| P1 | 10/10 | 5 | 5 | 0 |
| P2 | 40/40 | 40 | 0 | 0 |
| P3 | 160/160 | 160 | 0 | 0 |
| P4 | 90/90 | 29 | 61 | 0 |
| P5 | 120/120 | 120 | 0 | 0 |
| Ensemble | 420/420 | 354 | 66 | 0 |

Les 432 tentatives principales incluent aussi 12 invalidités. Les 39 contrôles et les 16 qualifications restent distincts. Aucune tentative ouverte. La qualification de l’instrument ne garantit ni l’instantanéité de la quarantaine ni l’équivalence de coût.

## Pourquoi aucun essai de terrain

Au [premier contrôle](checks/target.json) à 20 h 06 UTC, 1 049 Mio libres sur C, soit 151 Mio sous le seuil d’arrêt. Le lecteur d’origine signale une insuffisance de ressources. Au [second contrôle](checks/recheck.json) à 20 h 24 UTC, la place est remontée à 2 558 Mio sans intervention de l’audit. Le contrôle parent rend alors 2 pour divergence d’identité. Les 6 573 Mio de mémoire disponible dans WSL ne compensent pas la contrainte de stockage physique. Aucun volume de données secondaire accessible n’a été identifié au relevé Windows. Ubuntu et le moteur Docker résident sur C.

Trois conteneurs et leurs volumes d’origine, les UID du cluster et des trois agents Cilium sont conservés. Douze sur quatorze UID système concordent. Les deux écarts concernent des Pods miroirs etcd et kube-apiserver, créés vers 13 h 09 UTC avec référence au nœud attendu et source fichier. C’est compatible avec une recréation de l’objet miroir. La cause exacte n’est pas identifiée. Aucun élément ne permet d’écarter la divergence du contrôle gelé. Tous les 1 043 fichiers de sauvegarde correspondent au manifeste. Le journal reste inchangé.

**Reprise conditionnelle.** Aucun remplacement ni modification de l’inventaire. D’abord obtenir un espace durable et une cible admissible. À la dernière mesure sous verrou, il manquerait au minimum 1 538 Mio pour atteindre 4 096 Mio avant création kindnet, ou 9 730 Mio pour 12 288 Mio avant création Cilium. Les seuils de création ne s’ajoutent pas. Ils n’incluent pas nécessairement la réserve de campagne et la conservation des deux cibles. Il faudrait encore 8 192 Mio avant installation de Cilium. Les 892 positions de 3.0 ne sont pas retenues.

Si les UID historiques ne peuvent pas être authentifiés dans le contrat d’origine, une cible dédiée supplémentaire exigerait un accord structurel explicite après nouveau chiffrage. La procédure envisagée conserverait entièrement la 2.5, créerait une identité et une sauvegarde séparées et n’autoriserait le retrait de la nouvelle cible seule qu’après contrôle de propriété, de couverture et de sauvegarde. Aucun retour arrière par suppression de la 2.5. Le lecteur d’inspection n’est pas un lanceur. Il manque l’intégration et le gel des exécutables de terrain, la validation des pilotes et la préqualification d’horloge. Les collecteurs anciens restent fermés.
