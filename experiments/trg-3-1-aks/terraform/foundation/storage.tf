locals {
  storage_type = "Microsoft.Storage/storageAccounts@2023-05-01"
  grant_type   = "Microsoft.Authorization/roleAssignments@2022-04-01"
  storage_settings = {
    accessTier                   = "Hot"
    allowBlobPublicAccess        = false
    allowCrossTenantReplication  = false
    allowSharedKeyAccess         = false
    defaultToOAuthAuthentication = true
    minimumTlsVersion            = "TLS1_2"
    supportsHttpsTrafficOnly     = true
  }
  grant_ids = {
    for k, g in local.grants : k => "${local.container_ids[g.container]}/${local.authorization}/roleAssignments/${local.guids[k]}"
  }
}

# ARM GET, no azurerm_storage_account read (it issues an implicit ListKeys).
data "azapi_resource" "account" {
  for_each    = local.accounts
  type        = local.storage_type
  resource_id = local.account_ids[each.key]
  response_export_values = concat(
    ["kind", "sku.name", "properties.provisioningState"],
    [for k in keys(local.storage_settings) : "properties.${k}"]
  )
}

resource "azapi_resource" "account" {
  for_each  = local.accounts
  type      = local.storage_type
  name      = each.value
  location  = local.location
  parent_id = azurerm_resource_group.lab.id
  tags      = local.tags
  body = {
    sku        = { name = "Standard_LRS" }
    kind       = "StorageV2"
    properties = local.storage_settings
  }

  lifecycle {
    prevent_destroy = true
    # ARM adds defaults to the imported body. Never PUT them back. Verify the
    # whole bootstrap contract separately on an independent GET at every plan.
    ignore_changes = [body]
    precondition {
      condition = (
        data.azapi_resource.account[each.key].output.kind == "StorageV2" &&
        data.azapi_resource.account[each.key].output.sku.name == "Standard_LRS" &&
        data.azapi_resource.account[each.key].output.properties.provisioningState == "Succeeded" &&
        alltrue([for k, v in local.storage_settings : try(data.azapi_resource.account[each.key].output.properties[k], null) == v])
      )
      error_message = "Account drift or missing property in the storage bootstrap."
    }
  }
}

resource "azurerm_storage_container" "lab" {
  for_each              = local.containers
  name                  = each.value.name
  storage_account_id    = azapi_resource.account[each.value.account].id
  container_access_type = "private"

  lifecycle {
    prevent_destroy = true
    postcondition {
      condition     = lower(self.id) == lower(local.container_ids[each.key])
      error_message = "Expected an exact ARM container ID."
    }
  }
}

resource "azurerm_storage_container_immutability_policy" "evidence" {
  for_each                              = local.evidence
  storage_container_resource_manager_id = azurerm_storage_container.lab[each.key].id
  immutability_period_in_days            = 30
  locked                                 = false
  lifecycle {
    prevent_destroy = true
    postcondition {
      condition     = !self.locked && !self.protected_append_writes_all_enabled && !self.protected_append_writes_enabled && self.immutability_period_in_days == 30
      error_message = "Unexpected retention or protected append setting."
    }
  }
}

# Scope reads of individual role assignments to the exact container. Do not
# follow links to built-in definitions at subscription scope.
data "azapi_resource" "grant" {
  for_each    = local.grants
  type        = local.grant_type
  resource_id = local.grant_ids[each.key]
  response_export_values = [
    "properties.scope", "properties.roleDefinitionId", "properties.principalId", "properties.principalType",
    "properties.condition", "properties.conditionVersion", "properties.delegatedManagedIdentityResourceId"
  ]
}

resource "azapi_resource" "grant" {
  for_each  = local.grants
  type      = local.grant_type
  name      = local.guids[each.key]
  parent_id = azurerm_storage_container.lab[each.value.container].id
  body = {
    properties = {
      principalId      = each.value.principal
      principalType    = each.value.type
      roleDefinitionId = each.value.role
    }
  }
  depends_on = [azurerm_role_definition.append_verify, azurerm_user_assigned_identity.test]
  lifecycle {
    prevent_destroy = true
    ignore_changes  = [body]
    precondition {
      condition = (
        lower(data.azapi_resource.grant[each.key].output.properties.scope) == lower(local.container_ids[each.value.container]) &&
        lower(data.azapi_resource.grant[each.key].output.properties.roleDefinitionId) == lower(each.value.role) &&
        lower(data.azapi_resource.grant[each.key].output.properties.principalId) == lower(each.value.principal) &&
        data.azapi_resource.grant[each.key].output.properties.principalType == each.value.type &&
        alltrue([for k in ["condition", "conditionVersion", "delegatedManagedIdentityResourceId"] : try(data.azapi_resource.grant[each.key].output.properties[k], null) == null])
      )
      error_message = "Bootstrap role assignment mismatch."
    }
  }
}
