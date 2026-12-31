# Publication des décisions pour la comparaison HTTP

Cette variante s’applique uniquement à la comparaison [nv32-http-2](../HTTP.md). Elle n’est pas destinée aux vagues P3, à la campagne principale ou à un déploiement général. Les deux bras utilisent le même exécutable de décision. Le filtre TRG et le pont NeuVector restent distincts et leurs empreintes respectives sont nécessaires en plus de celle du contrôleur.

## Construction isolée

Sous Linux, dans le répertoire `neuvector`, indiquer le chemin absolu de la source `operator` 3.1 et un répertoire privé neuf. Le cache des modules Go doit déjà être approvisionné. Utiliser un répertoire temporaire Linux natif pour conserver les permissions POSIX exigées par `TestReceipt`. La recette ne modifie pas les tests du parent.

```sh
python3 -B adapter/build.py "$OPERATOR" --output "$OUT"
TRG_AKS31="$AKS31" python3 -B -m unittest discover -s . -p 'test_*.py'
python3 -B adapter/test_probe.py
```

Sans `--output`, la commande compile puis ne conserve que l’empreinte sur sa sortie standard. Le SHA-256 local de `operator32-nv`, Linux amd64, Go 1.27.5 et CGO désactivé, est `1baea5714b80facb9a7d6afe5947f2f90d2919bf7e7611fc3e6d0c6972268423`. Il identifie l’exécutable, pas une image OCI.

Le script reprend la recette de [construction 3.2](../../controller/build.sh) après contrôle des empreintes. Il exécute les régressions 3.1 puis 3.2 avant d’appliquer la variante dans un module temporaire. La liste des 16 affectations provient du fichier `http_plan.json` dont l’empreinte avec LF est vérifiée à la compilation. Aucun accès au cluster n’est effectué.

## Portée de l’opérateur

Conserver le montage privé du signataire, le journal créé au préalable et les identités de la [configuration 3.2](../../controller/README.md). Le tableau précise les paramètres d’exécution propres à la variante.

| Champ | Valeur |
| --- | --- |
| `TRG31_BACKEND` | `C` dans les deux bras |
| `TRG31_CILIUM` | `0` explicite |
| `TRG31_NAMESPACE`, `TRG31_WORKLOAD`, `TRG31_ASSESSMENT` | `trg31-hc-a`, `target`, `assessment` |
| `TRG32_JOURNAL_NAMESPACE`, `TRG32_JOURNAL_NAME` | `trg31-hc-u`, identifiant exact du bras, par exemple `nv32h-01-2` |
| `TRG32_NV_ENGINE` | `NeuVector` ou `TRG32` selon le bras figé |
| Template et Pod | `trg31.io/target=target`, `trg32.io/trial=<identifiant>`, `trg32.io/role=target` |
| Réplicas | zéro au préchargement si nécessaire, un seul pendant la mesure |
| Pod | `automountServiceAccountToken: false`, un conteneur `app`, aucun réseau ou PID hôte |
| Initialisation | Aucun init sur NeuVector. Uniquement `trg31-gate` sur TRG32. Le coordinateur doit vérifier son digest et son attachement effectif. |
| Action de retrait | `quarantine` |

La réconciliation conserve la vérification Ed25519 de la source, les intentions grant, renew et revoke, la génération monotone, le CAS signé, l’ancre, la relecture du journal et les journaux antérieurs de décision. Le nom du journal entre dans le périmètre signé. Un autre moteur déclaré ou un changement de sujet invalide la transaction. Un grant publié sous `TRUSTED/applied` est une autorisation du canal, sans garantie d’ouverture du réseau. Le retrait est publié sous `REVOKED/pending`. La condition `TRG31Applied` demeure fausse pour ce retrait. Seuls les contrôles du moteur externe et le trafic peuvent confirmer le résultat.

Le chemin d’effet contrôleur ne peut plus appeler `network`, `ciliumPolicy` ou `evict`. Ne lui donner aucun droit d’écriture sur NetworkPolicy, CiliumNetworkPolicy, Pods, évictions ou Deployments. Les droits nécessaires portent sur les lectures d’identité, la source, les ConfigMaps du journal, de l’ancre et du canal, et le statut de l’ATA. L’agent ou le pont externe reste seul responsable de son action. Les deux composants ne doivent jamais agir sur le même Pod.

## Portée des tests

Les trois groupes Go propres à la variante vérifient les deux bras, les 16 affectations du plan, le rejet des changements de scope et les transitions signées, y compris les décisions obsolètes après redémarrage. Le retrait ne crée pas de politique locale ni d’éviction et ne change pas le nombre de réplicas dans les tests. Les tests Python vérifient notamment le refus de deux filtres actifs ou d’une liaison du mauvais bras. L’absence de lien eBPF sur NeuVector, la présence du lien sur TRG32, les règles CNI communes, la réservation exclusive et l’absence d’interception concurrente doivent encore être observées sur le cluster pendant les 161 contrôles. Ces tests logiciels ne constituent pas une mesure de trafic.
