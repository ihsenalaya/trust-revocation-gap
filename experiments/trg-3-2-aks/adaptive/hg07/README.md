# Adaptive88G, contrôle ciblé de Medium

Version exploratoire distincte, avant acquisition. Un bras G sur h07 et un sur h09, dans cet ordre. Aucune répétition motivée par le résultat. Les témoins appariés par stimulus sont les acquisitions HG, E et F déjà vérifiées de [la comparaison précédente](../../results/fair/paired.csv). Ils ne sont pas simultanés. Il ne s'agit pas d'une comparaison randomisée. Aucun nouvel essai du dénominateur de 88.

Dans h07, E présente une attente du prochain GET de 4,671 à 6,269 s pour Medium. Le PUT dure moins de 0,565 ms. L'échelonnement initial F réduit le délai sans le ramener à la référence HG. La question est de savoir si transférer une lecture de High à Medium par cible à budget constant réduit la régression sur h07, et ce que ce choix coûte sur les autres classes et sur h09.

Seules les périodes et espacements minimaux du profil E à 120 GET/min changent, en ms. Pas de calage sur les instants de révocation. Les quatre cibles par classe, les stimuli, les fenêtres, le calcul du délai et le seuil τ de 9 s demeurent inchangés.

| Classe | Période E → G | Minimum E → G | Maximum G par cible sur 60 / 72 s |
|---|---|---|---|
| High | 4550 → 5000 | 4510 → 4810 | 13 / 15 |
| Medium | 6840 → 6050 | 6700 → 6010 | 10 / 12 |
| Low | 8610 → 8610 | 8600 → 8600 | 7 / 9 |

Le plafond théorique est de 120 et 144 GET sur les deux fenêtres. Le vérificateur contrôle aussi les horodatages effectifs. Les appels Kubernetes sont comptés séparément. Pour chaque classe, conserver les détections, censures, bornes du délai moyen restreint, dépassements et intervalle maximal. Une borne supérieure de la différence strictement négative démontre une amélioration sur cette trace, une borne inférieure strictement positive indique une dégradation. Tout chevauchement reste indéterminé. Un résultat défavorable reste publié.

Source AKS 3.1 au commit `07da02f0c5da616bfb29057d365ca64c247cfd27`. Image G `sha256:2b48d4f7331f76712d9d564786b63a29556a931d7f1c66824f9979fd37ff42c9`. Le binaire Go est vérifié à la construction et dans l'image. Le lecteur privé exige les deux copies et les mêmes contrôles de provenance que E.

```sh
python3 -I -B build.py "$AKS31"
python3 -I -B prepare.py --aks-root "$AKS31" --dest "$DOSSIER_NEUF" --digest sha256:2b48d4f7331f76712d9d564786b63a29556a931d7f1c66824f9979fd37ff42c9
```

Le rendu privé fournit New-A32GManifest et Test-A32GReplicaPair dans render.ps1. Les entrées de collecte, les réponses et l'accès aux deux comptes restent privés.
