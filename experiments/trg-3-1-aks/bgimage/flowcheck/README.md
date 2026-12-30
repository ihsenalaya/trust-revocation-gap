# Contrôle HTTPS logiciel dans ACR

Une seule tâche de construction Azure Linux, sans publication. Utiliser un registre autorisé et le SHA Git complet de la révision examinée.

```bash
az acr build --registry "$ACR" --platform linux/amd64 --no-push --timeout 900 \
  --file bgimage/flowcheck/Dockerfile \
  "https://github.com/ihsenalaya/trust-revocation-gap.git#${REVISION}:experiments/trg-3-1-aks"
```

Le téléchargement HTTPS se limite au manifeste public `plans/local.sha256` et à six scripts du [parent gelé](https://github.com/ihsenalaya/trust-revocation-gap/tree/19d3b7bb60a951c29bf20e89963715da3588b602/experiments/trg-3-1-ingressnightmare-blue-green/traffic). Chaque fichier est contrôlé avant utilisation. Le manifeste attendu a pour empreinte SHA-256 `08ea993e34e8e4f3a3e93ec9815d356b1fd520cf503334d92e3ed3c961eec6e1`. Les trois dépendances du test de continuité sont issues des mêmes octets. L’image de base et son empreinte sont celles du banc Kyverno.

Après les tests logiciels de continuité, le processus non privilégié lance le parent inchangé dans `/dev/shm`. Une génération de certificat TLS et quatre fenêtres de trafic en boucle locale se succèdent dans une même instruction de construction. Les fenêtres blue, green, fault, switch durent 110, 110, 10 et 110 s. La durée totale de trafic est de 340 s, à laquelle s’ajoutent les préparations, les démarrages et les vérifications. Aucune condition ne se répète. Le banc comporte des relais HTTPS logiciels et un backend local. Aucun Ingress, Pod ou mécanisme de révocation n’est mis en service.

Les sorties restent sous `/dev/shm` si 132 Mio y sont disponibles. Sinon, elles utilisent un dossier temporaire privé sous `/tmp` avec le même minimum et 128 Mio libres exigés juste avant la suite. Cette réserve préserve le seuil de 64 Mio du parent à chaque condition. Le champ `storage` signale le choix. Les répertoires privés sont retirés avant toute confirmation finale. Aucun fichier TLS ou journal de requêtes ne fait partie de la sortie publiée. Les seules empreintes exportées concernent le code public, les scellés des observations et les synthèses.

Conserver les lignes `BGTRAFFIC` et le statut ACR, y compris en cas d’échec. Exiger les étapes sources, tests, start, quatre condition dans l’ordre et summary. Une étape en cache, une interruption ou une synthèse manquante ne qualifie aucun essai. Les lignes condition donnent les effectifs, les verdicts natifs et de continuité, les causes regroupées et les p99 des succès principaux, par rang supérieur. Le temps `scheduled` va de l’échéance prévue à la fin de réponse. Le temps `request` part de l’envoi. Les valeurs sont en millisecondes.

Pour chaque fenêtre de 110 s, le parent prévoit 440 requêtes principales, 110 témoins et un flux de 49 battements. Le contrôle fault attend 40 principales, neuf témoins réussis et un HTTP 400 témoin détecté, sans flux long. Le contrôle complémentaire relit la séquence scellée et chaque condition. Un résultat positif exige le code zéro, les verdicts natifs attendus et les quatre verdicts de continuité positifs. Les empreintes lient les agrégats aux pièces éphémères pendant cette tâche. Les agrégats seuls ne permettent pas un nouveau rejeu exhaustif.

Ce contrôle reste hors matrice expérimentale. Son résultat ne démontre ni continuité sur Kubernetes ni comportement d’un véritable contrôleur Ingress.
