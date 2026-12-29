# IngressNightmare · ce qui sera mesuré sur AKS

L’[avis Kubernetes](https://github.com/kubernetes/kubernetes/issues/131009) identifie les versions affectées et le correctif historique. La [description du rôle du webhook](https://kubernetes.io/blog/2025/03/24/ingress-nginx-cve-2025-1974/) justifie de mesurer la validation indépendamment du chemin HTTPS. Le projet est [retiré](https://kubernetes.io/blog/2026/04/22/kubernetes-v1-36-release/). Les références 1.12.0 et 1.12.1 désignent deux versions d’étude. Aucune utilisation en production. L’objectif se limite à mesurer l’effet d’un avis de retrait avec des requêtes bénignes.

## Trois chemins observables

```text
Générateur TLS → répartiteur interne → Service Blue ou Green → même application
API Kubernetes → validation Ingress → Service du webhook → Pod correspondant
Admission d'un Pod → contrôles de digest et signature → autorisation à génération courante

Décision TRG → canal authentifié → agent du nœud → cgroup identifié
Sondes indépendantes + logs du banc + observations noyau → vérifieur en lecture
```

Le [banc de construction](bgimage/) porte sur des composants instrumentaux TRG. La réussite d’un build de ce banc ne dit rien sur la provenance des deux images historiques, sur leur admission ou sur la capacité du réseau à confiner une instance. Le rendu [GitOps](gitops/MONTAGE.md) est distinct de l’observation des ressources appliquées. La [comparaison Kyverno](KYVERNO_TRG_COMPARISON_FR.md) possède son propre plan.

| Série | Prévue | Tentée | Valide | État |
|---|---:|---:|---:|---|
| Pilotes Blue-Green | 2 | 0 | 0 | NOT_RUN |
| Bascule chaude R et E | 20 | 0 | 0 | NOT_RUN |
| Bascule froide | 2 | 0 | 0 | NOT_RUN |
| Autres références et contrôles du banc | 10 | 0 | 0 | NOT_RUN |
| Kyverno, qualifications K1 à K4 | 4 | 0 | 0 | NOT_RUN |
| Kyverno, quatre blocs complets | 16 | 0 | 0 | NOT_RUN |
| Kyverno, sept paires contrôle et panne | 14 | 0 | 0 | NOT_RUN |

## Conditions supplémentaires

Interdire la charge historique tant que l’isolation des destinations publiques, des autres namespaces, du réseau hôte et de l’identité cloud n'est pas vérifiée. Un Service interne seul n’apporte pas cette garantie. Utiliser des secrets de test sans réemploi. Bloquer les réadmissions par digest et génération, même sous sélecteur commun. Une CVE classée critique ne constitue pas à elle seule une décision REVOKED. Séparer retrait signé, constat automatique et signature encore valide. Les deux webhooks ont des responsabilités et des fenêtres de panne différentes.

Observer la validation au port réel de chaque Pod et via son Service, sur connexions neuves et persistantes. Pendant l'intervalle de protection, seules les communications applicatives nécessaires des identités déjà liées peuvent bénéficier d'une exception courte et non renouvelable. En cas d'échec de protection, de perte de confiance dans l'identité ou d'expiration, bloquer entièrement Blue et enregistrer les conséquences. Ne jamais lever automatiquement le refus du digest. Mesurer séparément l'indisponibilité des modifications Ingress avec la validation configurée en refus par défaut. Les [règles d'admission dynamique](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/) et le [cycle de vie des Pods](https://kubernetes.io/docs/concepts/workloads/pods/pod-lifecycle/) sont des contraintes d'interprétation.

Le témoin R a une échéance indépendante des refus eBPF. Une interdiction Cilium en R empêche d'attribuer automatiquement un gain au filtre TRG. Les bornes décision vers protection, bascule puis isolement incluent l'attente de préparation éventuelle. Observer le retrait du Pod après les sondes d'isolement d'une instance vivante. Une session TCP déjà ouverte n’est pas assimilable à une nouvelle connexion.

**Aucune mesure de T_protection, T_bascule, T_isolation ou de disponibilité HTTPS sur AKS.** Les dénominateurs de requêtes et de sessions de terrain sont nuls. Aucun gain ni continuité client ne peuvent être déduits des recettes logicielles.
