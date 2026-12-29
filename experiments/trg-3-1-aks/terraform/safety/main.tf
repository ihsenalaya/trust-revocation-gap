terraform {
  required_version = "= 1.14.6"
  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "= 4.70.0" }
    azapi   = { source = "azure/azapi", version = "= 2.5.0" }
  }
  backend "azurerm" {
    use_azuread_auth = true
    container_name   = "tfstate"
    key              = "safety.tfstate"
  }
}
provider "azurerm" {
  features {}
  subscription_id                 = var.subscription_id
  resource_provider_registrations = "none"
  storage_use_azuread             = true
}
provider "azapi" {
  subscription_id           = var.subscription_id
  skip_provider_registration = true
}
variable "subscription_id" {
  type = string
}
variable "deadline" {
  type = string
}
locals {
  campaign = "trg31aks-19d3b7b-261229"
  rg       = "rg-${local.campaign}"
  root     = "/subscriptions/${var.subscription_id}/resourceGroups/${local.rg}"
  cluster  = "${local.root}/providers/Microsoft.ContainerService/managedClusters/aks-trg31-19d3b7b"
  storage  = "trg31apr19d3b7b261229"
  scope    = "${local.root}/providers/Microsoft.Storage/storageAccounts/${local.storage}/blobServices/default/containers/state"
  tags     = { owner = "trg31-research", campaign = local.campaign, deadline = var.deadline }
}
data "azurerm_resource_group" "lab" {
  name = local.rg
}
resource "azurerm_user_assigned_identity" "sentinel" {
  name                = "uai-trg31-stop"
  location            = "francecentral"
  resource_group_name = local.rg
  tags                = local.tags
  lifecycle {
    precondition {
      condition     = data.azurerm_resource_group.lab.tags["campaign"] == local.campaign && data.azurerm_resource_group.lab.tags["owner"] == "trg31-research" && lower(data.azurerm_resource_group.lab.id) == lower(local.root)
      error_message = "Mauvaise cible."
    }
  }
}
resource "azurerm_role_definition" "stop" {
  name              = "${local.campaign}-stop-only"
  scope             = local.root
  assignable_scopes = [local.root]
  permissions {
    actions = ["Microsoft.ContainerService/managedClusters/read", "Microsoft.ContainerService/managedClusters/stop/action"]
  }
}
# No cluster exists yet. The dedicated RG must contain no other AKS.
resource "azurerm_role_assignment" "stop" {
  principal_id       = azurerm_user_assigned_identity.sentinel.principal_id
  scope              = local.root
  role_definition_id = azurerm_role_definition.stop.role_definition_resource_id
}
resource "azurerm_role_assignment" "lease" {
  principal_id         = azurerm_user_assigned_identity.sentinel.principal_id
  scope                = local.scope
  role_definition_name = "Storage Blob Data Reader"
}
resource "azapi_resource" "guard" {
  type      = "Microsoft.Logic/workflows@2019-05-01"
  name      = "trg31-safe-stop"
  location  = "francecentral"
  parent_id = local.root
  tags      = local.tags
  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.sentinel.id]
  }
  body = {
    properties = {
      state      = "Enabled"
      definition = jsondecode(replace(file("${path.module}/watchdog.json"), "\"type\": \"ManagedServiceIdentity\"", "\"type\": \"ManagedServiceIdentity\", \"identity\": \"${azurerm_user_assigned_identity.sentinel.id}\""))
      parameters = {
        aks      = { value = local.cluster }
        campaign = { value = local.campaign }
        watchdog = { value = "https://${local.storage}.blob.core.windows.net/state/watchdog.json" }
        deadline = { value = var.deadline }
      }
    }
  }
  depends_on = [azurerm_role_assignment.stop, azurerm_role_assignment.lease]
  lifecycle {
    prevent_destroy = true
    precondition {
      condition = try(timecmp(var.deadline, timestamp()) > 0 && timecmp(var.deadline, timeadd(timestamp(), "72h")) <= 0 && timecmp(var.deadline, "2027-01-05T22:00:00Z") <= 0, false)
      error_message = "Échéance de tranche invalide ou hors accord."
    }
  }
}
