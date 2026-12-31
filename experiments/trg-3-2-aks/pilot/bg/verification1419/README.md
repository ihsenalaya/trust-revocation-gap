# Éligibilité du laboratoire le 31 décembre 2026

**Pilotes Blue-Green 1 et 2 • NOT_RUN.** Le contrôle AKS en lecture seule retrouve deux nœuds Linux amd64 prêts. Aucun ne satisfait le sélecteur d’isolement `trg31.io/disposable=true` du [rendu de référence](https://github.com/ihsenalaya/trust-revocation-gap/blob/07da02f0c5da616bfb29057d365ca64c247cfd27/experiments/trg-3-1-aks/direct88/bg/staged.py#L147). L'ajout d'une étiquette sans changement d’affectation laisserait les autres usages des nœuds en place.

Le [relevé de gestion](azure.json) confirme l’API privée, Cilium et le type de sortie. Aucune propriété attestant le blocage des métadonnées n’a été trouvée dans les trois ensembles de champs recherchés. Ce contrôle ne démontre ni l’accès ni son impossibilité. Les sondes plus anciennes, les admissions à blanc et le relevé réseau de 01 h 34 UTC restent datés séparément dans [la décision](review.json). Aucun paquet de ce contrôle n'a été adressé au service de métadonnées.

Les [règles réseau Kubernetes](https://kubernetes.io/docs/concepts/services-networking/network-policies/) prévoient une exception pour le trafic du nœud local. La [restriction AKS documentée par Microsoft](https://learn.microsoft.com/en-us/azure/aks/imds-restriction) concerne les Pods hors réseau hôte. Sur un cluster existant, son activation exige aussi le renouvellement des images des nœuds. Ce changement affecterait les deux nœuds de comparaison. Aucune modification du pool ou de Cilium n'a été faite.

La solution sans achat supplémentaire serait de réutiliser une cible déjà réservée à ce cas, sans autre charge, avec une preuve positive des restrictions côté hôte, métadonnées et sortie publique. Aucune cible répondant à ces critères n’a été identifiée dans le périmètre AKS autorisé. Un namespace seul est insuffisant. Les valeurs de protection, de transfert, d’isolation, de latence, d’erreurs et de trafic résiduel restent indisponibles.

## Vérification

Depuis `pilot/bg` avec la copie 3.1 au commit `07da02f0c5da616bfb29057d365ca64c247cfd27`, définir AKS31 sur `experiments/trg-3-1-aks`.

```sh
python3 -I -B decision.py --workers verification1419/workers.json --aks-root "$AKS31" > /tmp/trg-bg-review-1419.json
rc=$?
test "$rc" = 2 && cmp /tmp/trg-bg-review-1419.json verification1419/review.json
```

Le code 2 indique une isolation non attestée. Le fichier des nœuds exporte uniquement les quatre indicateurs par nœud après deux lectures concordantes des identités et des démarrages.
