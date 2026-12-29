terraform {
  required_version = "= 1.14.6"
  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "= 4.70.0" }
    azapi   = { source = "azure/azapi", version = "= 2.5.0" }
  }
  backend "azurerm" {
    storage_account_name = "trg31apr19d3b7b261229"
    use_msi = true
    use_cli = false
    use_azuread_auth = true
    container_name   = "tfstate"
    key              = "safety.tfstate"
  }
}
provider "azurerm" {
  features {}
  use_msi = true
  use_cli = false
  subscription_id                 = var.subscription_id
  resource_provider_registrations = "none"
  storage_use_azuread             = true
}
provider "azapi" {
  use_msi = true
  use_cli = false
  disable_default_output = true
  subscription_id           = var.subscription_id
  skip_provider_registration = true
}
variable "subscription_id" {
  type = string
}
variable "armed" {
  type = bool
  default = false
}
variable "deadline" {
  type = string
  default = "2026-12-30T04:00:00Z"
}
locals {
  campaign = "trg31aks-19d3b7b-261229"
  rg       = "rg-${local.campaign}"
  root     = "/subscriptions/${var.subscription_id}/resourceGroups/${local.rg}"
  cluster  = "${local.root}/providers/Microsoft.ContainerService/managedClusters/aks-trg31-19d3b7b"
  storage  = "trg31apr19d3b7b261229"
  scope    = "${local.root}/providers/Microsoft.Storage/storageAccounts/${local.storage}/blobServices/default/containers/state"
  tags     = { owner = "trg31-research", campaign = local.campaign, purpose = "isolated-lab", limitEUR = "30", evidenceDays = "30", expiry = "2027-01-05T22:00:00Z" }
}
data "azurerm_resource_group" "lab" {
  name = local.rg
}
# Separation of duties. The workflow runner has no ability to assign roles.
# Identities and grants are established by administrative bootstrap, independently.
data "azurerm_user_assigned_identity" "sentinel" {
  name                = "uai-trg31-stop"
  resource_group_name = local.rg
  lifecycle {
    postcondition {
      condition = self.tags["campaign"] == local.campaign && self.tags["owner"] == "trg31-research" && lower(data.azurerm_resource_group.lab.id) == lower(local.root)
      error_message = "Identité de garde hors périmètre."
    }
  }
}

import {
  to = azapi_resource.guard
  id = "${local.root}/providers/Microsoft.Logic/workflows/trg31-safe-stop?api-version=2019-05-01"
}
resource "azapi_resource" "guard" {
  type      = "Microsoft.Logic/workflows@2019-05-01"
  name      = "trg31-safe-stop"
  location  = "francecentral"
  parent_id = local.root
  tags      = local.tags
  identity {
    type         = "UserAssigned"
    identity_ids = [data.azurerm_user_assigned_identity.sentinel.id]
  }
  body = {
    properties = {
      state      = var.armed ? "Enabled" : "Disabled"
      definition = jsondecode(replace(file("${path.module}/watchdog.json"), "\"type\": \"ManagedServiceIdentity\"", "\"type\": \"ManagedServiceIdentity\", \"identity\": \"${data.azurerm_user_assigned_identity.sentinel.id}\""))
      parameters = {
        aks      = { value = local.cluster }
        campaign = { value = local.campaign }
        watchdog = { value = "https://${local.storage}.blob.core.windows.net/state/watchdog.json" }
        deadline = { value = var.deadline }
      }
    }
  }
  lifecycle {
    prevent_destroy = true
    precondition {
      condition = !var.armed || try(timecmp(var.deadline, timestamp()) > 0 && timecmp(var.deadline, timeadd(timestamp(), "72h")) <= 0 && timecmp(var.deadline, "2027-01-05T22:00:00Z") <= 0, false)
      error_message = "Échéance de tranche invalide ou hors accord."
    }
  }
}
