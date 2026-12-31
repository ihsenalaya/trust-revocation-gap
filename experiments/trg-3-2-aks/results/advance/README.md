# Adaptive88E sur AKS, contrôle de HG 05

La [variante E](../../adaptive/advance/README.md) anticipe Low et ajuste Medium pour respecter l’enveloppe. Même stimulus, un worker, 180 GET/min, τ de 6 s, fenêtre nominale de 72 s. Les [données vérifiées](h05.csv) concernent une comparaison par version. Les classes ne constituent pas trois répétitions.

| Classe | Dépassements HG | Dépassements E | Intervalle maximal E | Détection avant ou à 10 s |
|---|---:|---:|---:|---:|
| High | 0/98 | 0/96 | 3,688 s | 4/4 |
| Medium | 0/76 | 0/68 | 4,626 s | 4/4 |
| Low | 27/52 | 0/56 | 5,769 s | 4/4 |

Le coût est de 208 GET source dans la fenêtre nominale contre 214 avec HG. Les pics sur la trace complète sont de 180 GET en 60 s et de 215 en 72 s. Distinguer les 832 GET Kubernetes et les 208 réponses attendues du sélecteur d’injection. Aucun autre échec API relevé. [Version D et contre-exemples](../capped/README.md).

**Limite.** Sur ce cas, les bornes du délai moyen restreint de High augmentent de 0,894–1,190 s à 1,465–1,767 s. Conserver cette contrepartie. La tenue de τ sur ce contrôle ne démontre ni l’absence de famine en surcharge, ni un gain global.

Image E `sha256:e6c54aac252e165b64d8a32750fd83673f64e5a8f13afa674b6a1af1dad118c6`. Révision `f4b6266d7584548aeb98847c6a93e4e6fb0999f3`. La comparaison est générée avec le lecteur de l’édition E après relecture des deux copies. Les traces restent privées.
