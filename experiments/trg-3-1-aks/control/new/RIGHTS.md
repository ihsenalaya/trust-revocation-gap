# Revue des droits avant admission

`rights.ps1` définit uniquement `Get-TrgRights`. Le chargement du fichier n’interroge aucune API. La fonction est réservée à la session ARM déjà approuvée du superviseur, initialisée par `infra/control.ps1`. Elle ne crée ni rôle, ni affectation, ni autorisation temporaire. Elle ne modifie aucun contrôle.

## Appel par le superviseur

L’exemple suppose que les deux fichiers de fonctions ont été chargés dans la même session PowerShell 7 et que les variables de contexte du labo sont présentes. Les identifiants en entrée sont les identifiants **d’objet** Entra des acteurs approuvés. Le paramètre de revue désigne le titulaire des droits directs de lecture sur les preuves et d’écriture sur les sources prévus au bootstrap. Il ne faut pas le déduire d’un nom affiché.

```powershell
$review = Get-TrgRights -ReviewerPrincipal $me -TerraformPrincipal $actor -TfstateAuth $authentication
$review.diagnostic
```

Ne pas afficher ou envoyer l’objet de session complet. Aucun identifiant d’un tiers, corps de GET, URL de pagination, jeton ou en-tête d’autorisation n’est retourné. Seules les pièces transmises en privé à l’autorité Azure peuvent contenir les identifiants des acteurs du labo. Le rapport lisible ne contient que catégories, compteurs, états et dates.

| Propriété | Traitement |
|---|---|
| `diagnostic` | Résumé expurgé, toujours `authorizes_aks=false`. Les dénominateurs portent sur les affectations et les principaux distincts observés. |
| `proof` | Texte JSON compact privé. Le hash de chaque lecture porte sur le texte de la réponse décodé puis réencodé en UTF-8. Les identifiants de demande ARM sont remplacés par leurs empreintes. |
| `proof_sha256` | SHA-256 des octets UTF-8 exacts de `proof` sans retour final. Vérifier ces octets avant toute liaison de pièce, sans resérialisation. |
| `tfstate` | Objet pour `other["tfstate"]` de `new.assemble.from_arm` lorsque les preuves le permettent. Si nul, omettre la clé. L’empreinte `evidence_sha256` lie la preuve complète. |
| `files` | Dictionnaire des pièces candidates `permissions.json`, `stop-rights.json`, `access.json`. Les pièces manquantes doivent rester absentes. Une pièce de permissions contenant des conflits constitue un constat défavorable. |

Les paramètres supplémentaires sont facultatifs. Les déclarations doivent être vérifiées et liées à leurs reçus par le superviseur **avant** leur transmission. Le code contrôle la présence et la cohérence des champs. Il ne vérifie pas l’authenticité d’une pièce que l’appelant n’a pas fournie.

| Paramètre | Champs et conditions |
|---|---|
| `-TerraformPrincipal` | Recoupe l’identité managée réelle `uai-trg31-tfplan`. Le titulaire observé ne peut pas être remplacé par le signataire de la session ARM. |
| `-TfstateAuth` | Dictionnaire issu d’une authentification réelle du backend. Fournir `account`, `container=tfstate`, `principal_id`, `authentication=Entra` et `evidence_sha256`. Un rôle Blob ne prouve pas l’utilisation de ce mode d’authentification. |
| `-BootstrapPrincipal`, `-BootstrapProof` | Identifiant du principal de service dédié, puis dictionnaire `principal_id`, `cluster_id`, `temporary_only=true`, `direct_route=false`, `evidence_sha256`. Nécessitent la preuve réelle, distincte, du caractère temporaire et du mode d’entrée. |
| `-DirectProof` | Dictionnaire `cluster_id`, `direct_route=true`, `private_path_sha256` du chemin privé éprouvé. Le code exige en outre l’absence de titulaire Run Command. |
| `-GuardProof` | Dictionnaire `principal_id`, `cluster_id`, `independent_authority=true`, `evidence_sha256` du contrôle indépendant de la garde. Cette pièce ne remplace ni le bail ni l’essai d’arrêt réel. |

## Périmètre observé

Toutes les lectures partent du groupe du labo. La fonction ne parcourt pas les autres groupes et n’interroge ni Microsoft Graph ni les données utilisateur. Elle contrôle le groupe, les identités de planification, de test et d’arrêt, l’identité système de l’archive Automation et l’état de présence du cluster. Le groupe est ensuite interrogé pour les affectations visibles dans son arborescence. Les vues `atScope()` d’ARM sont recoupées pour le groupe, les cinq conteneurs et, si la cible existe, le cluster et le namespace d’amorçage. Les définitions nécessaires sont relues à partir de la portée du groupe, avec l’ID canonique retourné par ARM.

La pagination reste à l’hôte et au chemin d’origine. Un cycle, un filtre modifié, un HTTP refusé, une définition manquante, un désaccord entre portées, une affectation conditionnelle ou déléguée, un groupe privilégié non résolu ou un refus explicite rendent la revue incomplète. Les requêtes suivantes restent indépendantes dans les limites de 210 lectures, 30 pages par liste, 64 Mio de texte et 240 secondes avant ouverture d’une nouvelle requête. Chaque appel est borné à 20 secondes. Une indisponibilité n’équivaut jamais à une liste vide.

### Contrôle et données

- `administrative_principals` compte les détenteurs observés d’opérations administratives sensibles. Les rôles permettant de remanier les droits, d’agir sur les comptes ou de modifier la garde peuvent compromettre l’isolement même sans accès direct actuel aux blobs. Les conflits hérités figurent dans `findings.inherited`. Les droits de modification du plan de contrôle sont rapportés séparément de Run Command et des droits Blob.
- `tfstate_readers`, `tfstate_writers_or_deleters` et `tfstate_other_data_principals` portent sur les `DataActions` applicables au conteneur. Les masques sont évalués avec leurs exclusions dans chaque bloc de permissions avant réunion des droits. Un rôle d’administration sans `DataActions` ne devient pas un écrivain Blob dans ces compteurs. Le calcul conserve notamment les droits de modification, création, suppression, déplacement, gestion des autorisations et des métadonnées. Tout accès de données du state par un principal imprévu est bloquant, y compris une simple lecture.
- Le contributeur Blob de Terraform doit disposer du rôle prévu **au conteneur tfstate**. Un rôle hérité plus large ne remplit pas cette condition. Un compte rendu de droits directs conforme ne neutralise pas une administration héritée incompatible dans `permissions.json`.
- Les opérations directes sur les sources, les deux preuves et le bail suivent les rôles prévus pour test, archive, arrêt et relecteur. Les affectations d’un collecteur scientifique ne sont pas couvertes par cette revue initiale. La phase scientifique nécessite ses preuves supplémentaires.

### Arrêt et amorçage

Le script d’amorçage `infra/prepare-identity.ps1` assigne le rôle `stop-only` à l’échelle du groupe. Si cet état est observé, le diagnostic conserve `stop_inherited=true` et `stop_assignment_wider_than_cluster`. La lecture sur le conteneur `state` est contrôlée séparément. Cette configuration ne produit pas un reçu prétendant que le pouvoir d’arrêt est restreint au seul cluster.

Pour le chemin temporaire, la revue exige les quatre rôles observés de `terraform/cluster/identity.tf` au cluster ou au namespace selon leur portée. Elle vérifie les opérations et les exclusions et recoupe les listes avec le contrat de `qualification/permissions.py`. Un principal disposant déjà de Run Command via un rôle générique reste un titulaire effectif potentiel. Aucune affectation future du plan Terraform n’est convertie en permission présente. Si AKS n’existe pas et qu’aucun chemin privé vérifié n’est disponible, `access.json` reste absent. La fermeture et la suppression de droits temporaires exigent une vérification distincte.

## Limites d’interprétation

Cette revue couvre l’instantané ARM visible. Elle ne prétend pas résoudre les membres d’un groupe, les autorisations éligibles mais inactives, les accès par secrets, les délégations conditionnelles ou les autres mécanismes de stockage hors RBAC. Les compteurs de titulaires sont des indicateurs de droits potentiels lorsque la couverture est incomplète. Une lecture simultanée ne garantit pas la stabilité ultérieure des affectations. Le superviseur doit contrôler la fraîcheur, la source et l’intégrité des pièces dans Azure avant décision. Aucun résultat de cette fonction ne donne par lui-même le droit de créer ou démarrer AKS.
