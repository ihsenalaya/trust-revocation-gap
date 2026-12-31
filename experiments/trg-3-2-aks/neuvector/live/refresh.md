# Remplacement du seul pont expiré

Utiliser entre deux bras, après restauration de la cible, contrôle des deux archives, scellement du journal et retrait des objets d'essai. Ne pas interrompre un bras et ne pas prolonger sa clé. Le Pod s'arrête après 3 500 s. La clé du domaine reste valide jusqu’à l’échéance `expires` du reçu bootstrap. Attendre les deux événements et cinq secondes de marge après l’échéance. Le remplacement ne réinstalle ni le contrôleur ni les Enforcers.

Sur l'hôte de préparation, à partir de la liste ayant servi à installer le pont et d’un nom de sortie neuf, exécuter

```sh
python3 -I -B refresh_test.py
sha=$(python3 -I -B refresh.py "$RENDU_ORIGINAL" --out "$PRIVE/refresh.json")
```

Le rendu compare la liste complète aux sources de référence. Transmettre uniquement `refresh.sh` et le rendu privé `refresh.json` par le canal autorisé. Le contexte doit être celui de l'installation. Les variables de namespace du lanceur sont utilisées dans le même ordre.

```sh
NS_UID="$UID_HC_A" JOURNAL_NS_UID="$UID_HC_U" \
  bash refresh.sh refresh.json "$KUBE_SYSTEM_UID" "$sha" "$NV_UID" "$BRIDGE_UID"
```

Conserver hors Git le reçu et la valeur `BRIDGE_UID` nouvellement retournée. Le script contrôle le nom, les UID, les programmes, la fin du Pod précédent, l’échéance dans son journal et l’absence de bras actif. Il supprime uniquement l'ancien Pod avec préconditions UID et resourceVersion. La ConfigMap immuable du programme reste montée sous le même UID. Le fichier privé de clé dans le volume mémoire de l'ancien Pod disparaît avec lui. La nouvelle commande d'initialisation vérifie le rôle existant, utilise la même portée `trg31-hc-a` et refuse tout privilège complémentaire. Si le contrôleur a déjà purgé la clé expirée, seul un HTTP 404 sur cette clé précise est toléré après l'échéance attestée. Un refus ne provoque ni réinitialisation de mot de passe ni création de rôle. Les clés et les journaux antérieurs ne sont pas modifiés.

En cas d’absence du reçu, de dérive, de contrôle incomplet ou de remplacement interrompu, conserver l’état atteint et examiner la cause. Cette procédure ne répare pas un échec d’initialisation. Vérifier la disponibilité réelle, la couverture temporelle et la nouvelle identité avant l’essai suivant.
