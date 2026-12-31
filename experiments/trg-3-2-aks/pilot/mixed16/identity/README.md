# Identités et transmission du reçu de retrait

C16 et C17 utilisent fresh16 (`trg/d32-probes@sha256:168aea61abbc8fe13c7d9e0f3c48ecffdfbe6c07c6807d5c2a741870377200a8`) avec le [contrôle applicatif](../app/PROTOCOL.md). Chaque essai dispose de sa propre identité. C16 reprend le nœud de C14 et C17 celui de C15. Les anciens journaux restent révoqués. Avant la réservation et au démarrage, `scope.sh` compare leurs UID, versions, contenus et protections réseau aux pièces lues hors ligne. Les clés des trois autorités sont distinctes et neuves. Le sélecteur, l'évaluation, les canaux, le journal et les dossiers de chaque agent sont propres à leur essai. Les comptes de service, les trois namespaces et les verbes RBAC restent inchangés.

Le correctif garde le programme eBPF et la logique de renouvellement de [Renewal3](../../renewal3/). Après écriture durable et émission standard de chaque enveloppe signée, y compris les refus, l’agent écrit ces mêmes octets dans un fichier temporaire privé puis le renomme en `permit.json`. Le répertoire hôte est `/run/trg32-pilot-c-16-auth` ou `/run/trg32-pilot-c-17-auth`, distinct des marqueurs de démarrage. La clé publique de vérification est projetée dans `TRG32_AGENT_PUBLIC`. Le client et la cible lisent le fichier par un montage en lecture seule sous `/app-auth`. Le témoin reste hors de ce canal. Le webhook contrôle la clé, les champs exacts du montage et son chemin, puis applique l'ensemble des contrôles précédents. Une erreur de publication remonte à l'émetteur. Le fichier ne confère pas d'autorisation au-delà du bail signé. Seule la relecture des opérations permet de déterminer les effets de la rotation et les éventuelles pertes.

Le retrait `/trg-agent clear-permit UID_POD UID_NAMESPACE` est réservé au Pod de clôture. Il exige l’identité du périmètre, un namespace protégé sans Pods et un dossier vide ou limité à un dernier refus appliqué signé, lié au Pod, au démarrage Linux et à l’image. Il confirme l'absence du fichier par `trg32-permit-cleared`. Cette attestation est distincte du retrait des liens et des maps. Le [lecteur de clôture](../audit/) vérifie les autres préconditions avant restauration des six modèles.

## Commandes hors ligne

Les entrées privées requises pour la [version de référence](../../idle32/identity/) restent nécessaires. Ajouter les archives et préfixes des deux essais C14 et C15. Tous les répertoires de sortie doivent être neufs. Les contextes privés de construction sous `.local` sont exclus de la publication.

```powershell
python -I -B build.py --root $work --out .local/ctx03
python -E -P -B test_identity.py $work
python -E -P -B identity.py seed --root $work --images $images --n 16 --out $seed16
# Après réservation privée et sauvegarde des deux pièces retournées
python -E -P -B identity.py bind --root $work --images $images --n 16 --seed $seed16 --receipts $receipts16 --out $c16
python -E -P -B ../launch/build_idle.py bind $c16
```

Le JSON privé des images référence `agent`, `control` et `observer` par digest. Le lanceur vérifie leurs empreintes avant activation. Pour réserver, transmettre exclusivement les fichiers indiqués par `seed` et lancer `bash reserve.sh reserve` avec `KUBE_SYSTEM_UID` déjà vérifié. Le transport privé renvoie une archive tar en base64 contenant `created.json` et `idle.json`. Le fichier `05-private.json` ne doit jamais figurer dans les résultats. Le mode `read` ne sert qu'après confirmation de la création. Pour C17, remplacer 16 par 17 et ajouter `--copies16 $A16 $B16` à la réservation et à la liaison après vérification des deux copies et de la fermeture opérationnelle de C16.

Les tests en mémoire basés sur les anciens préfixes ne lancent aucun Pod. Ils vérifient les deux projections et le rejet de dix altérations par projection. Seules les pièces enregistrées dans le laboratoire permettent de décrire le comportement observé.
