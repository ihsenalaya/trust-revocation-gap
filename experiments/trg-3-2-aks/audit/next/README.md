# Clôture de la session AKS du 31 décembre 2026

**AKS et son pool de deux nœuds sont arrêtés.** Le [relevé Azure expurgé](stop.json) et les [empreintes de contrôle](receipts.json) séparent l’arrêt, le retrait des droits, la vérification des résultats et l’intégrité du dépôt. Les horodatages du tableau sont en UTC.

| Heure | Observation |
|---|---|
| 18 h 12 min 50 s | Retrait des quatre rôles et liaisons supplémentaires du contrôleur NeuVector. |
| 18 h 13 min 00 s | Lecture d’une liaison de rôle globale refusée. L’inventaire préalable a arrêté la désinstallation. |
| 18 h 21 min 59 s | Après attribution temporaire des opérations de lecture et suppression des rôles et liaisons globaux, retrait des 21 objets identifiés. Le contrôle final a conservé le namespace à cause d’un secret généré. |
| 18 h 23 min 42 s | Retrait du seul secret généré par le contrôleur du banc après contrôle du namespace, de l’absence de charges et de volumes persistants, de la date, des métadonnées et des préconditions UID et version de ressource. Aucun contenu de secret publié. |
| 18 h 24 min 18 s | Le [script de retrait](../../neuvector/install/remove.sh) confirme la disparition du namespace et des deux objets de contrôle d’accès globaux NeuVector. |
| 18 h 26 min 22 s | Fin de la désactivation de Run Command. |
| 18 h 26 min 36 s | Début de l’arrêt AKS. |
| 18 h 28 min 26 s | Les 27 lectures des ressources temporaires d’accès renvoient toutes une absence. Les premières lectures montraient encore certaines définitions. |
| 18 h 28 min 58 s | L’opération d’arrêt passe à `Succeeded`. |
| 18 h 29 min 11 s | Relecture du cluster et de son pool, tous deux `Stopped`, Run Command désactivé. |
| 18 h 29 min 15 s | Un seul AKS dans le groupe de laboratoire, aucune VM auxiliaire et aucun groupe ACI. |

Les 27 lectures couvrent les définitions et attributions de dix rôles temporaires ainsi que sept attributions de périmètre namespace. Les droits hérités de l’abonnement ne sont pas modifiés. Le retrait des composants expérimentaux et l’arrêt du calcul préservent les archives et leurs deux copies. Le stockage et le registre peuvent entraîner des frais résiduels. Le reçu d’arrêt ne constitue pas un relevé de facturation.

**Limite sur les pilotes TCP.** Le [retrait des permissions de C19 et C20](../../pilot/recover19/audit/RETRAIT.md) et la restauration des modèles ont été vérifiés. Les inventaires conservés ne certifient pas le détachement des liens eBPF ni le retrait de tous les objets épinglés.

## Contrôle des publications

Le [bilan des huit paires](../../results/h5pairs/LECTURE_FR.md) comprend 16 captures distinctes. Un contrôle séparé a relu 20 480 créneaux HTTP sur deux copies. L’export du commit `90ddf4eff90d4ba855ef6f2be85c94a66de1a47b`, vérifié sur la branche distante et extrait dans un dossier vierge, a passé les contrôles de synthèse, les différences appariées et les recalculs des opérations, fenêtres et comparaisons de [C19](../../pilot/recover19/audit/C19/README.md) et [C20](../../pilot/recover19/audit/C20/README.md).

Pour la branche 3.2, la comparaison des arbres Git avec `257c97d699c872462b89d22382dfb49f6d954471` exclut uniquement le répertoire `experiments/trg-3-2-aks/`. Les 10 354 autres entrées sont identiques. L’empreinte porte sur les lignes de `git ls-tree -r --full-tree` dans l’ordre Git, séparées et terminées par LF, encodées en UTF-8. Aucun changement dans le manuscrit, les fichiers éditoriaux ou les séries historiques AKS et kind. Depuis le résultat de C18, aucun chemin Adaptive n’a changé.

```sh
# Depuis la racine du dépôt
for ref in 257c97d699c872462b89d22382dfb49f6d954471 HEAD
do
  git ls-tree -r --full-tree "$ref" | awk -F '\t' '$2 !~ /^experiments\/trg-3-2-aks\//' | sha256sum
done
git diff --exit-code 257c97d699c872462b89d22382dfb49f6d954471 HEAD -- . ':(exclude)experiments/trg-3-2-aks/**'
```

[État de la cible IngressNightmare](../../pilot/bg/recheck19/README.md) · Les deux pilotes historiques sont restés non exécutés. Leurs mesures sont absentes.
