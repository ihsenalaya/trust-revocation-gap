variable "subscription_id" {
  type        = string
  nullable    = false
  description = "Subscription UUID used by the bootstrap, supplied privately."
  validation {
    condition     = can(regex("^[a-f0-9]{8}-([a-f0-9]{4}-){3}[a-f0-9]{12}$", var.subscription_id))
    error_message = "Expected a lowercase subscription UUID."
  }
}

variable "test_principal_id" {
  type        = string
  nullable    = false
  description = "Object ID (not client ID) of uai-trg31-test, exact bootstrap spelling."
  validation {
    condition     = can(regex("^[A-Fa-f0-9]{8}-([A-Fa-f0-9]{4}-){3}[A-Fa-f0-9]{12}$", var.test_principal_id))
    error_message = "Expected a principal UUID."
  }
}

variable "operator_object_id" {
  type        = string
  nullable    = false
  description = "Object ID of the user in the original grants, exact bootstrap spelling."
  validation {
    condition     = can(regex("^[A-Fa-f0-9]{8}-([A-Fa-f0-9]{4}-){3}[A-Fa-f0-9]{12}$", var.operator_object_id))
    error_message = "Expected an operator UUID."
  }
}

variable "append_role_resource_id" {
  type        = string
  nullable    = false
  description = "Exact ARM ID returned by New-TrgRole, including its scope and case."
}

locals {
  campaign       = "trg31aks-19d3b7b-261229"
  location       = "francecentral"
  group          = "rg-${local.campaign}"
  identity       = "uai-trg31-test"
  sub            = "/subscriptions/${var.subscription_id}"
  group_id       = "${local.sub}/resourceGroups/${local.group}"
  test_id        = "${local.group_id}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/${local.identity}"
  authorization  = "providers/Microsoft.Authorization"
  definitions    = "${local.authorization}/roleDefinitions"
  reader         = "${local.sub}/${local.definitions}/2a2b9908-6ea1-4ae2-8e65-a410df84e7d1"
  blob_actions   = "Microsoft.Storage/storageAccounts/blobServices/containers/blobs"
  tags           = {
    owner        = "trg31-research"
    campaign     = local.campaign
    purpose      = "isolated-lab"
    limitEUR     = "30"
    evidenceDays = "30"
    expiry       = "2027-01-05T22:00:00Z"
  }
  accounts = {
    a      = "trg31apr19d3b7b261229"
    b      = "trg31bpr19d3b7b261229"
  }
  containers   = {
    evidence_a = { account = "a", name = "evidence" }
    evidence_b = { account = "b", name = "evidence" }
    source     = { account = "a", name = "source" }
    state      = { account = "a", name = "state" }
  }
  account_ids = {
    for k, name in local.accounts : k => "${local.group_id}/providers/Microsoft.Storage/storageAccounts/${name}"
  }
  container_ids = {
    for k, c in local.containers : k => "${local.account_ids[c.account]}/blobServices/default/containers/${c.name}"
  }
  evidence = { for k, c in local.containers : k => c if c.name == "evidence" }
  grants   = merge(
    { for k, c in local.containers : "${k}_sp" => {
      container = k
      principal = var.test_principal_id
      type      = "ServicePrincipal"
      role      = c.name == "source" ? local.reader : var.append_role_resource_id
    } },
    { for k, c in local.containers : "${k}_user" => {
      container = k
      principal = var.operator_object_id
      type      = "User"
      role      = c.name == "source" ? var.append_role_resource_id : local.reader
    } }
  )
  # Matches the casing and exact UTF-8 input of New-TrgGuid.
  hashes = merge(
    { append = sha256("${local.group_id}/append-verify") },
    { for k, g in local.grants : k => sha256("${local.container_ids[g.container]}/${g.principal}/${g.role}") }
  )
  # Guid(byte[16]) reverses the byte order of the first three groups.
  guids = { for k, h in local.hashes : k => format(
    "%s%s%s%s-%s%s-%s%s-%s-%s",
    substr(h, 6, 2), substr(h, 4, 2), substr(h, 2, 2), substr(h, 0, 2),
    substr(h, 10, 2), substr(h, 8, 2), substr(h, 14, 2), substr(h, 12, 2),
    substr(h, 16, 4), substr(h, 20, 12)
  ) }
}

data "azurerm_client_config" "current" {}

resource "azurerm_resource_group" "lab" {
  name     = local.group
  location = local.location
  tags     = local.tags
  lifecycle {
    prevent_destroy = true
    precondition {
      condition = (
        data.azurerm_client_config.current.subscription_id == var.subscription_id &&
        length(distinct([lower(var.test_principal_id), lower(var.operator_object_id), lower(data.azurerm_client_config.current.object_id)])) == 3
      )
      error_message = "Expected a distinct planning identity and the bootstrap subscription."
    }
  }
}

resource "azurerm_user_assigned_identity" "test" {
  name                = local.identity
  location            = local.location
  resource_group_name = azurerm_resource_group.lab.name
  tags                = local.tags
  lifecycle {
    prevent_destroy = true
    postcondition {
      condition     = lower(self.principal_id) == lower(var.test_principal_id)
      error_message = "The test identity does not match the bootstrap."
    }
  }
}

resource "azurerm_role_definition" "append_verify" {
  role_definition_id = local.guids.append
  name               = "${local.campaign}-append-verify"
  description        = "TRG only append-verify"
  scope              = local.group_id
  assignable_scopes  = [local.group_id]
  permissions {
    actions          = []
    not_actions      = []
    data_actions     = ["${local.blob_actions}/read", "${local.blob_actions}/write"]
    not_data_actions = []
  }
  lifecycle {
    prevent_destroy = true
    precondition {
      condition     = contains([for s in [local.sub, local.group_id] : lower("${s}/${local.definitions}/${local.guids.append}")], lower(var.append_role_resource_id))
      error_message = "Unexpected role scope or GUID."
    }
  }
}
