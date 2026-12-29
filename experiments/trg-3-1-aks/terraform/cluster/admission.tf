locals {
  campaign    = "trg31aks-19d3b7b-261229"
  rg          = "rg-${local.campaign}"
  location    = "francecentral"
  aks         = "aks-trg31-19d3b7b"
  registry    = "trg31img19d3b7b261229"
  node_rg     = "rg-${local.campaign}-nodes"
  expires     = "2027-01-05T22:00:00Z"
  ver         = "1.35.10"
  vm          = "Standard_D4as_v7"
  network     = "vnet-${local.campaign}"
  vnet_cidr   = "10.182.0.0/20"
  subnet_cidr = "10.182.0.0/24"
  pod_cidr    = "10.184.0.0/16"
  svc_cidr    = "10.186.0.0/22"
  dns         = "10.186.0.10"
  primary     = "trg31apr19d3b7b261229"
  secondary   = "trg31bpr19d3b7b261229"
  tags = {
    owner        = "trg31-research"
    campaign     = local.campaign
    purpose      = "isolated-lab"
    limitEUR     = "30"
    evidenceDays = "30"
    expiry       = local.expires
  }
  root         = "/subscriptions/${var.subscription_id}/resourceGroups/${local.rg}"
  cluster_id   = "${local.root}/providers/Microsoft.ContainerService/managedClusters/${local.aks}"
  acr_id       = "${local.root}/providers/Microsoft.ContainerRegistry/registries/${local.registry}"
  collector_id = "${local.root}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/trg-collector"
  vnet_id      = "${local.root}/providers/Microsoft.Network/virtualNetworks/${local.network}"
  receipt      = try(jsondecode(file(var.admission_file)), null)
  money        = try(local.receipt.budget, null)
  permissions  = one(data.azurerm_role_definition.append.permissions)
  blob_actions = toset([
    "microsoft.storage/storageaccounts/blobservices/containers/blobs/read",
    "microsoft.storage/storageaccounts/blobservices/containers/blobs/write",
  ])
  checks = [
    "private_tfstate", "fresh_identity", "address_space_reserved", "no_external_link",
    "no_name_collision", "target_inventory", "version_available", "sku_available",
    "quota_approved", "acr_rbac_no_admin", "private_access_or_bootstrap", "rbac_review",
    "isolated_workloads", "clock", "storage_and_restore", "double_copy", "rollback",
    "cost_review", "watchdog", "sealed_plan",
  ]
}

data "azurerm_client_config" "current" {}
data "azurerm_subscription" "current" {}

data "azurerm_resource_group" "lab" {
  name = local.rg
}

# Évite toute demande de credentials d'administration au registre ou au stockage.
data "azurerm_resources" "registry" {
  name                = local.registry
  resource_group_name = local.rg
  type                = "Microsoft.ContainerRegistry/registries"
}

data "azurerm_role_definition" "append" {
  name  = "${local.campaign}-append-verify"
  scope = data.azurerm_resource_group.lab.id
}

resource "terraform_data" "admission" {
  input = {
    revision       = "19d3b7bb60a951c29bf20e89963715da3588b602"
    plan_sha256    = var.plan_sha256
    receipt_sha256 = var.admission_sha256
  }
  lifecycle {
    precondition {
      condition = try(
        filesha256(var.admission_file) == var.admission_sha256 &&
        local.receipt.schema == "trg.aks.admission/1" &&
        local.receipt.decision == "ADMIT" && local.receipt.campaign == local.campaign &&
        local.receipt.plan_sha256 == var.plan_sha256 &&
        alltrue([for k in local.checks : local.receipt.controls[k] == true]),
        false
      )
      error_message = "Reçu manquant, divergent, incomplet ou non admis."
    }
    precondition {
      condition = try(
        lower(data.azurerm_client_config.current.subscription_id) == lower(var.subscription_id) &&
        lower(data.azurerm_client_config.current.tenant_id) == lower(var.tenant_id) &&
        lower(data.azurerm_client_config.current.object_id) == lower(local.receipt.actor_id) &&
        lower(local.receipt.tenant_id) == lower(var.tenant_id) &&
        data.azurerm_subscription.current.state == "Enabled" &&
        lower(data.azurerm_resource_group.lab.id) == lower(local.root) &&
        lower(local.receipt.group_id) == lower(local.root) &&
        data.azurerm_resource_group.lab.location == local.location &&
        alltrue([for k, v in local.tags : data.azurerm_resource_group.lab.tags[k] == v]) &&
        lower(local.receipt.cluster_id) == lower(local.cluster_id) &&
        lower(local.receipt.network_id) == lower(local.vnet_id) &&
        lower(local.receipt.collector_id) == lower(local.collector_id) &&
        lower(local.receipt.registry_id) == lower(local.acr_id) &&
        lower(one(data.azurerm_resources.registry.resources).id) == lower(local.acr_id) &&
        one(data.azurerm_resources.registry.resources).location == local.location &&
        one(data.azurerm_resources.registry.resources).tags["campaign"] == local.campaign,
        false
      )
      error_message = "Identité de campagne, abonnement, tenant, acteur, groupe, registre ou cible incorrecte."
    }
    precondition {
      condition = try(
        local.receipt.compute.vm_size == local.vm && local.receipt.compute.node_count == 2 &&
        local.receipt.compute.max_pods == 110 && local.receipt.compute.kubernetes == local.ver &&
        local.receipt.compute.os_sku == "Ubuntu2404" && local.receipt.compute.tier == "Free" &&
        local.receipt.compute.os_disk_gib == 64 && local.receipt.compute.snat_ips == 1 &&
        local.receipt.compute.node_resource_group == local.node_rg &&
        local.receipt.network.vnet == local.vnet_cidr && local.receipt.network.nodes == local.subnet_cidr &&
        local.receipt.network.pods == local.pod_cidr && local.receipt.network.services == local.svc_cidr &&
        local.receipt.network.dns == local.dns,
        false
      )
      error_message = "Configuration AKS ou réservation de réseau non conforme au reçu."
    }
    precondition {
      condition = try(
        length(local.permissions.actions) == 0 &&
        toset([for a in local.permissions.data_actions : lower(a)]) == local.blob_actions &&
        length(local.permissions.not_data_actions) == 0 &&
        lower(one(data.azurerm_role_definition.append.assignable_scopes)) == lower(local.root) &&
        lower(local.receipt.append_role_id) == lower(data.azurerm_role_definition.append.id) &&
        local.receipt.bootstrap.enabled == var.bootstrap_command &&
        (var.bootstrap_command ? (
          can(regex("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$", lower(var.bootstrap_principal_id))) &&
          lower(var.bootstrap_principal_id) == lower(local.receipt.bootstrap.principal_id) &&
          local.receipt.bootstrap.temporary_only == true
        ) : var.bootstrap_principal_id == ""),
        false
      )
      error_message = "Rôle de stockage ou autorisation temporaire incompatible."
    }
    precondition {
      condition = try(
        local.money.spent_usd >= 0 && local.money.scheduled_usd > 0 && local.money.teardown_usd > 0 &&
        local.money.spent_usd + local.money.scheduled_usd + local.money.teardown_usd <= 75 &&
        local.money.forecast_total_eur > 0 &&
        (local.money.forecast_total_eur <= 30 || local.money.review_30_eur == true) &&
        local.money.used_seconds >= 0 && local.money.scheduled_seconds > 0 && local.money.teardown_seconds > 0 &&
        local.money.used_seconds + local.money.scheduled_seconds + local.money.teardown_seconds <= 259200 &&
        floor(local.money.scheduled_seconds) == local.money.scheduled_seconds &&
        floor(local.money.teardown_seconds) == local.money.teardown_seconds &&
        timecmp(local.receipt.started_at, local.receipt.issued_at) <= 0 &&
        timecmp(local.receipt.issued_at, plantimestamp()) <= 0 &&
        timecmp(plantimestamp(), local.receipt.valid_until) < 0 &&
        timecmp(local.receipt.valid_until, timeadd(local.receipt.issued_at, "15m")) <= 0 &&
        timecmp(local.receipt.stop_at, timeadd(local.receipt.started_at, "168h")) <= 0 &&
        timecmp(local.receipt.stop_at, local.expires) <= 0 &&
        timecmp(timeadd(local.receipt.valid_until, "${local.money.scheduled_seconds + local.money.teardown_seconds}s"), local.receipt.stop_at) <= 0,
        false
      )
      error_message = "Dépassement des plafonds, réserve insuffisante ou décision périmée."
    }
    precondition {
      condition     = try(timecmp(timestamp(), local.receipt.valid_until) < 0, false)
      error_message = "Reçu expiré au moment de la vérification effective."
    }
  }
}
