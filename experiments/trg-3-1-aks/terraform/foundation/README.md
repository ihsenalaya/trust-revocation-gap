# Rattachement de la fondation existante

Cette racine importe les objets créés par `infra/bootstrap.ps1`. Elle ne crée ni cluster ni infrastructure de calcul. Terraform 1.10 ou plus récent dans la branche 1.x est requis. La recette cible Linux amd64 dans Azure, avec Terraform 1.14.6. Aucun état, plan, jeton ou identifiant personnel ne doit rejoindre les sources ou les journaux publics.

## Périmètre et frontières

| Type | Objets | Contrôle |
|---|---:|---|
| Groupe de ressources | 1 | Nom, région, tags et abonnement |
| Comptes GPv2 | 2 | Standard LRS, Hot, HTTPS, TLS 1.2, OAuth par défaut, accès anonyme, clés partagées et réplication intertenant désactivés |
| Conteneurs privés | 4 | evidence A et B, source A, state A |
| Politiques de rétention | 2 | evidence A et B, 30 jours, état Unlocked, aucune écriture protégée par ajout |
| Identité managée du test | 1 | Même ID d’objet qu'au démarrage |
| Rôle personnalisé | 1 | Lecture et écriture Blob sans suppression, seul périmètre assignable du groupe |
| Attributions | 8 | Deux identités et quatre conteneurs, contrôle de chaque ID, portée, rôle, type et principal |

Les huit attributions donnent la lecture et l’écriture à l’identité de test sur evidence et state, et la lecture à l’opérateur. Les droits sont inversés sur source. Le rôle « append-verify » autorise l’écriture Blob en général. La création conditionnelle, les contrôles de contenu et les politiques de conservation apportent des garanties distinctes. Les politiques déverrouillées sont modifiables par une autorité ARM suffisamment privilégiée. Les deux comptes partagent le même périmètre administratif.

Le [backend AzureRM](https://developer.hashicorp.com/terraform/language/backend/azurerm) utilise le conteneur séparé `tfstate` du compte A et la clé `foundation.tfstate`. Les composants d’amorçage suivants restent hors de l’état géré par cette racine, même après import.

- Le conteneur tfstate, distinct de state, sans rétention WORM et avec les baux de verrouillage du backend.
- L’identité managée dédiée `uai-trg31-tfplan`, seule identité attendue sur la tâche d’import.
- Ses trois attributions, Reader au groupe, Storage Blob Data Reader sur source et Storage Blob Data Contributor sur tfstate. Les identités applicatives n’obtiennent aucun de ces droits sur tfstate.

Le backend et les fournisseurs utilisent l’identité managée. Le lanceur doit garantir qu’aucune autre identité ni méthode d’authentification n’est disponible. Aucun recours aux clés, à un SAS, au profil CLI ou à l’enregistrement automatique des fournisseurs. Le contrôle HCL vérifie que le principal connecté diffère de l’utilisateur initial et de l’identité de test.

## Lectures ARM et fidélité de l'import

[AzureRM 4.70.0](https://github.com/hashicorp/terraform-provider-azurerm/blob/v4.70.0/internal/services/storage/storage_account_resource.go#L2158-L2171) tenterait de lister les clés lors d’une lecture de son type storage_account. Les deux comptes suivent donc le chemin ARM direct [AzAPI 2.5.0](https://github.com/Azure/terraform-provider-azapi/blob/v2.5.0/docs/resources/resource.md#import), avec API 2023-05-01. Les huit attributions passent par AzAPI 2022-04-01 au niveau conteneur pour éviter la [lecture secondaire des définitions à l’échelle de l’abonnement](https://github.com/hashicorp/terraform-provider-azurerm/blob/v4.70.0/internal/services/authorization/role_assignment_resource.go#L295-L312). Le rôle personnalisé est relu dans son périmètre de création selon le [format d’import AzureRM](https://github.com/hashicorp/terraform-provider-azurerm/blob/v4.70.0/website/docs/r/role_definition.html.markdown#import). Les conteneurs sont identifiés par leurs ID ARM et les [deux politiques](https://github.com/hashicorp/terraform-provider-azurerm/blob/v4.70.0/website/docs/r/storage_container_immutability_policy.html.markdown) par le suffixe immutabilityPolicies/default.

Le corps AzAPI importé contient aussi les valeurs par défaut d’ARM. Le champ body est exclu des réécritures Terraform. Une lecture ARM indépendante par ID contrôle toutes les propriétés définies à l’amorçage et impose des préconditions bloquantes à chaque plan. Les paramètres supplémentaires que cet amorçage ne spécifie pas restent hors de ce contrôle. Tous les objets ont prevent_destroy. Les modifications et les créations sont aussi interdites par le contrôle du plan et par le rôle Reader de la tâche.

## Exécution privée dans Azure

Préparer un miroir local aux tâches Azure. Les sources officielles donnent les empreintes des archives Linux amd64.

| Archive | SHA-256 |
|---|---|
| [terraform-provider-azurerm_4.70.0_linux_amd64.zip](https://releases.hashicorp.com/terraform-provider-azurerm/4.70.0/terraform-provider-azurerm_4.70.0_SHA256SUMS) | `674e9289684754583b3b80c9cb65d054bd5f4556475ac50ffb7d7e3626f48f2f` |
| [terraform-provider-azapi_2.5.0_linux_amd64.zip](https://github.com/Azure/terraform-provider-azapi/releases/expanded_assets/v2.5.0) | `9bbddd9312a8e0819c2262d640a6852be64414347f068ffe4513c09b36b7cfe7` |

Injecter via l’environnement privé `ARM_SUBSCRIPTION_ID`, `ARM_TENANT_ID`, `ARM_CLIENT_ID` de tfplan et `TF_CLI_CONFIG_FILE` limitant les installations au miroir vérifié. Les quatre entrées ne contiennent aucun secret et ne sont jamais affichées.

| Variable | Provenance |
|---|---|
| TF_VAR_subscription_id | Même abonnement, UUID en minuscules |
| TF_VAR_test_principal_id | principalId de uai-trg31-test |
| TF_VAR_operator_object_id | ID de l’utilisateur initial des quatre grants User |
| TF_VAR_append_role_resource_id | ID ARM complet renvoyé par New-TrgRole |

Respecter exactement la casse initiale des entrées. Le calcul du GUID à partir de SHA-256 tient compte de l’ordre des octets de Guid(byte[]) sous .NET. Les ID sont vérifiés une seconde fois avec Python et UUID(bytes_le=…).

Dans une copie Azure éphémère à accès restreint, utiliser le dossier privé indiqué par `TRG_PRIVATE`. Garder les sorties détaillées privées. Aucun mode debug. Conserver les échecs selon la politique de l’opérateur.

```bash
set -euo pipefail
umask 077
: "${TRG_PRIVATE:?}" "${TF_CLI_CONFIG_FILE:?}" "${ARM_CLIENT_ID:?}"
export TF_IN_AUTOMATION=true TF_INPUT=false CHECKPOINT_DISABLE=1
export ARM_USE_MSI=true ARM_USE_AZUREAD=true ARM_USE_CLI=false
export TF_VAR_subscription_id="${ARM_SUBSCRIPTION_ID:?}"
python3 -I -B -S test_guard.py
terraform init -no-color >"$TRG_PRIVATE/init.log" 2>&1
terraform validate -no-color >"$TRG_PRIVATE/validate.log" 2>&1
terraform plan -lock-timeout=60s -no-color -out="$TRG_PRIVATE/plan" >"$TRG_PRIVATE/plan.log" 2>&1
terraform show -json "$TRG_PRIVATE/plan" 2>"$TRG_PRIVATE/show.log" | python3 -I -B -S guard.py new
```

Le contrôle exige 19 imports, aucune mutation, aucun changement différé et des vérifications satisfaites. Seul un opérateur autorisé peut ensuite appliquer ce même plan validé dans la même tâche et avec les mêmes restrictions. Une lecture de plan seule n’inscrit aucun import. Après import effectif, refaire un plan neuf avec les mêmes entrées et passer `repeat` au lieu de `new`. Ce mode exige zéro import et zéro mutation. Pour examiner une interruption partielle, omettre l’argument et consulter le nombre d’imports restants. Ne jamais convertir l’échec d’une lecture en autorisation de création ou de remplacement.
