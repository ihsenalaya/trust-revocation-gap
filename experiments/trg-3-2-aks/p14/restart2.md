# Reprise instrumentale du redémarrage P14

La tentative `v32restart01` reste [non concluante](../results/restart.json). Les six lectures de démarrage étaient présentes. Un GET Deployment de la boucle suivante a débuté 12,682 ms avant SIGTERM et son échec de transport a été relevé 0,129 ms après ce signal. Le code HTTP nul n’est pas assimilé à un succès. Le verdict P14 ordinaire et le verdict additionnel restent distincts.

Cette reprise est réservée à `v32restart02`, avec `--retry-of v32restart01`, et ne compte dans aucune série principale. Les empreintes de filiation de la première tentative sont `64a42388457477b15f939558e54457be5dc856210dd8c9c7223259ad394a6534` pour l’archive et `2bbaccd1d4c8cc884e5ddec6193c29ee626cbbf9157df8ce401a8edf3ce8b43d` pour le résultat. Le collecteur de reprise les conserve dans son enregistrement. L’orchestrateur garde la responsabilité d’authentifier les deux copies précédentes avant le lancement.

## Clôture de la dernière réconciliation

Le signal de barrière ReplicaSet est émis durant la réconciliation. Le contrôleur relit ensuite le journal externe avant de confirmer l’état du canal. Le message `TRG31 retry` contenant `stale or absent proof, denial retained` est émis après retour de la fonction de traitement lorsque l’ancienne preuve n’autorise pas la levée du retrait.

Le collecteur conserve toutes les garanties du [protocole initial](restart.md). Il exige de plus quatre cycles complets au minimum, chaque fois une barrière prête, un GET 200 du journal entre la barrière et le message de fin de boucle, puis ce message. Après quatre itérations de cette nature le délai programmé avant le prochain tour est d’au moins deux secondes. On ne déclenche la dernière observation que sur un marqueur récent de 600 ms au plus. Deux lectures du fichier de transport doivent être identiques et distantes d’au moins 200 ms. Elles encadrent le dernier relevé API effectué du vivant du processus. Le signal est exigé dans la seconde suivant le marqueur, ce qui réserve une marge avant la reprise normale du contrôleur.

Le rejeu impose l’identité entre ces deux empreintes et le journal complet récupéré **après** la terminaison, la séquence des appels et la fin des lectures avant le marqueur. Un changement, une lecture incomplète ou une preuve de fin absente empêche de confirmer le contrôle. Toute réouverture de la permission conserve la priorité. Le suivi minimal de cinq secondes après la première consommation et la borne de 22 secondes de la boucle instrumentale restent en vigueur.

## Rendu, relecture et tests

Utiliser la procédure et les mêmes vérifications privées que dans [restart.md](restart.md), en réservant une destination neuve. Conserver les modules d’origine. La seule substitution du collecteur concerne le contenu de la ConfigMap de code et son plan. Le SHA-256 du collecteur rendu est `4d8c9e8f0cb3a4cbf23a885e333735b6811d081d10641227a0b27ea4a217d407`.

```sh
set -C
python3 -I -B restart2.py --aks-root "$AKS31" \
  --unit p4-b01-default --attempt v32restart02 --retry-of v32restart01 \
  --registry "$REGISTRY" --nodes "$NODE0" "$NODE1" \
  --image-sha 6835027052236d684984b1ebf363e88e4c4f31fafe46fe4862d8a4a2a96433dd \
  --operator-sha 0395d419c5b9d38d62e948b9279311defb2437516483afccc3a3c45d0068a234 \
  --cluster-uid "$KUBE_SYSTEM_UID" --namespace-uid "$HC_U_UID" \
  < "$TEMPLATE_PRIVE" > "$LISTE_NEUVE"
```

Sous `p1432/v32restart02/`, charger les deux copies indépendantes des trois objets de la tentative. La signature des fonctions est inchangée. Le contrôle de reprise appelle intégralement le vérificateur de preuve initial avant les exigences additionnelles.

```python
import restart2

args = (copy_a, copy_b, "p4-b01-default", "v32restart02", restart2.BINARY,
        restart2.IMAGE, cluster_uid, namespace_uid, aks31)
summary = restart2.verify(*args)
receipt = restart2.receipt(*args)
teardown = restart2.cleanup(receipt, aks31)
```

La strate est `p1432-restart-replay-v2`. Lire les champs `replacement_test` et `restart_test` séparément. Pour une observation confirmée, les champs `completed_loops`, `journal_after_fence`, `last_journal_seq`, `quiet_ns` et `retry_to_stop_ns` détaillent les preuves de clôture. L’ancienne tentative conserve son propre lecteur `restart.py` et son journal. Le texte de nettoyage n’est jamais exécuté par le lecteur.

Les tests suivants vérifient hors cluster le rendu, la filiation, le rejet des lectures interrompues, la garde de silence, l’indépendance des vérificateurs et le contrôle de propriété avant nettoyage. Ils n’ajoutent aucun résultat AKS.

```sh
python3 -I -B restart2_test.py --aks-root "$AKS31" -v
python3 -I -B restart_test.py --aks-root "$AKS31" --linux-loopback -v
```
