# Independent state and explicit prior approval. No cluster lifecycle, role assignment or VNet update.
terraform {
  required_version = "= 1.14.6"
  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "= 4.70.0" }
    azapi   = { source = "azure/azapi", version = "= 2.5.0" }
  }
  backend "azurerm" {
    storage_account_name = "trg31apr19d3b7b261229"
    container_name       = "tfstate"
    key                  = "private-path.tfstate"
    use_azuread_auth     = true
    use_msi              = true
    use_cli              = false
  }
}

variable "subscription_id" {
  type      = string
  sensitive = true
}
variable "tenant_id" {
  type      = string
  sensitive = true
}
variable "review_file" {
  type      = string
  sensitive = true
}
variable "review_sha256" {
  type      = string
  sensitive = true
  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.review_sha256)) && var.review_sha256 != "0000000000000000000000000000000000000000000000000000000000000000"
    error_message = "Missing independent authorization stamp."
  }
}
variable "launch_probe" {
  type    = bool
  default = false
}

provider "azurerm" {
  features {}
  subscription_id                 = var.subscription_id
  tenant_id                       = var.tenant_id
  use_msi                         = true
  use_cli                         = false
  storage_use_azuread             = true
  resource_provider_registrations = "none"
}
provider "azapi" {
  subscription_id           = var.subscription_id
  tenant_id                 = var.tenant_id
  use_msi                   = true
  use_cli                   = false
  skip_provider_registration = true
  disable_default_output    = true
}

locals {
  plan     = "40dd935611fa2681ed580c73b4cc63f888edd3c7f2c0ef5afe3dc652e774ce52"
  campaign = "trg31aks-19d3b7b-261229"
  rg       = "rg-${local.campaign}"
  region   = "francecentral"
  vnet     = "vnet-${local.campaign}"
  prefix   = "10.182.1.0/28"
  registry = "trg31img19d3b7b261229.azurecr.io"
  group_id = "/subscriptions/${var.subscription_id}/resourceGroups/${local.rg}"
  review   = jsondecode(file(var.review_file))
  tags = {
    campaign = local.campaign, owner = "trg31-research", purpose = "isolated-lab"
    limitEUR = "30", evidenceDays = "30", expiry = "2027-01-05T22:00:00Z"
  }
  # The exact destination /32 is reviewed after private endpoint allocation.
  rules = {
    "deny-in"     = ["100", "Inbound",  "*",   "*",   "*",                     "Deny"]
    "dns-udp"     = ["100", "Outbound", "Udp", "53",  "AzurePlatformDNS",      "Allow"]
    "dns-tcp"     = ["101", "Outbound", "Tcp", "53",  "AzurePlatformDNS",      "Allow"]
    "identity"    = ["102", "Outbound", "Tcp", "80",  "AzurePlatformIMDS",     "Allow"]
    "api-private" = ["103", "Outbound", "Tcp", "443", "${local.review.api_ip}/32", "Allow"]
    "registry"    = ["104", "Outbound", "Tcp", "443", "AzureContainerRegistry","Allow"]
    "layers"      = ["105", "Outbound", "Tcp", "443", "Storage.FranceCentral", "Allow"]
    "deny-out"    = ["200", "Outbound", "*",   "*",   "*",                     "Deny"]
  }
}

data "azurerm_client_config" "current" {}
data "azurerm_resource_group" "lab" {
  name = local.rg
}
data "azurerm_virtual_network" "target" {
  name                = local.vnet
  resource_group_name = local.rg
}

resource "terraform_data" "reviewed" {
  input = var.review_sha256
  lifecycle {
    precondition {
      condition = try(
        filesha256(var.review_file) == var.review_sha256 &&
        local.review.schema == "trg.aks.path/1" && local.review.campaign == local.campaign &&
        local.review.plan == local.plan && local.review.stage == (var.launch_probe ? "probe" : "network") &&
        local.review.scope_reviewed == true && local.review.cost_reviewed == true &&
        local.review.nat_authorized == true && local.review.external_stop == true &&
        alltrue([for k in ["amendment_sha256", "rbac_sha256", "inventory_sha256", "tariff_sha256", "cluster_uid_sha256"] :
          can(regex("^[a-f0-9]{64}$", local.review[k])) && local.review[k] != "0000000000000000000000000000000000000000000000000000000000000000"]) &&
        lower(local.review.group_id) == lower(local.group_id) &&
        lower(data.azurerm_client_config.current.tenant_id) == lower(var.tenant_id) &&
        lower(data.azurerm_client_config.current.subscription_id) == lower(var.subscription_id) &&
        lower(data.azurerm_client_config.current.object_id) == lower(local.review.actor_id) &&
        lower(data.azurerm_resource_group.lab.id) == lower(local.group_id) &&
        data.azurerm_resource_group.lab.location == local.region &&
        lower(data.azurerm_virtual_network.target.id) == lower("${local.group_id}/providers/Microsoft.Network/virtualNetworks/${local.vnet}") &&
        data.azurerm_virtual_network.target.location == local.region &&
        tolist(data.azurerm_virtual_network.target.address_space) == tolist(["10.182.0.0/20"]) &&
        alltrue([for k, v in local.tags : data.azurerm_resource_group.lab.tags[k] == v &&
        data.azurerm_virtual_network.target.tags[k] == v]) &&
        local.review.api_ip == cidrhost("10.182.0.0/24", tonumber(split(".", local.review.api_ip)[3])) &&
        tonumber(split(".", local.review.api_ip)[3]) >= 4 && tonumber(split(".", local.review.api_ip)[3]) < 255 &&
        local.review.retention_seconds >= 2592000 && local.review.continuing_cost_reviewed == true &&
        local.review.reserve_microusd >= 50000 * (ceil(local.review.retention_seconds / 3600) + 1) &&
        local.review.committed_microusd >= 0 &&
        local.review.committed_microusd + local.review.reserve_microusd <= 75000000 &&
        local.review.used_seconds >= 0 && local.review.additional_compute_seconds > 0 &&
        local.review.used_seconds + local.review.additional_compute_seconds <= 259200 &&
        timecmp(local.review.issued_at, plantimestamp()) <= 0 &&
        timecmp(plantimestamp(), local.review.valid_until) < 0 &&
        timecmp(local.review.valid_until, timeadd(local.review.issued_at, "15m")) <= 0 &&
        timecmp(local.review.valid_until, local.review.work_until) < 0 &&
        timecmp(local.review.work_until, local.tags.expiry) <= 0,
        false
      )
      error_message = "Private path requires an independent scope, inventory, safety and cost review."
    }
    precondition {
      condition     = try(timecmp(timestamp(), local.review.valid_until) < 0, false)
      error_message = "Approval expired."
    }
  }
}

resource "azurerm_user_assigned_identity" "probe" {
  name                = "uai-trg31-private"
  resource_group_name = local.rg
  location            = local.region
  tags                = local.tags
  depends_on          = [terraform_data.reviewed]
}

resource "azurerm_public_ip" "outbound" {
  name                = "pip-trg31-private-out"
  resource_group_name = local.rg
  location            = local.region
  allocation_method   = "Static"
  sku                 = "Standard"
  ip_version          = "IPv4"
  tags                = local.tags
  depends_on          = [terraform_data.reviewed]
}

resource "azurerm_nat_gateway" "outbound" {
  name                    = "nat-trg31-private-out"
  resource_group_name     = local.rg
  location                = local.region
  sku_name                = "Standard"
  idle_timeout_in_minutes = 4
  tags                    = local.tags
  depends_on              = [terraform_data.reviewed]
}

resource "azurerm_nat_gateway_public_ip_association" "outbound" {
  nat_gateway_id       = azurerm_nat_gateway.outbound.id
  public_ip_address_id = azurerm_public_ip.outbound.id
}

resource "azurerm_network_security_group" "probe" {
  name                = "nsg-trg31-private"
  resource_group_name = local.rg
  location            = local.region
  tags                = local.tags
  depends_on          = [terraform_data.reviewed]
  dynamic "security_rule" {
    for_each = toset(["deny-in", "dns-udp", "dns-tcp", "identity", "api-private", "registry", "layers", "deny-out"])
    content {
      name                       = security_rule.key
      priority                   = tonumber(local.rules[security_rule.key][0])
      direction                  = local.rules[security_rule.key][1]
      protocol                   = local.rules[security_rule.key][2]
      source_port_range          = "*"
      source_address_prefix      = "*"
      destination_port_range     = local.rules[security_rule.key][3]
      destination_address_prefix = local.rules[security_rule.key][4]
      access                     = local.rules[security_rule.key][5]
    }
  }
}

resource "azurerm_subnet" "probe" {
  name                            = "trg-private-aci"
  resource_group_name             = local.rg
  virtual_network_name            = data.azurerm_virtual_network.target.name
  address_prefixes                = [local.prefix]
  default_outbound_access_enabled = false
  depends_on                      = [terraform_data.reviewed]
  delegation {
    name = "aci"
    service_delegation {
      name    = "Microsoft.ContainerInstance/containerGroups"
      actions = ["Microsoft.Network/virtualNetworks/subnets/action"]
    }
  }
}

resource "azurerm_subnet_network_security_group_association" "probe" {
  subnet_id                 = azurerm_subnet.probe.id
  network_security_group_id = azurerm_network_security_group.probe.id
}

resource "azurerm_subnet_nat_gateway_association" "probe" {
  subnet_id      = azurerm_subnet.probe.id
  nat_gateway_id = azurerm_nat_gateway.outbound.id
  depends_on     = [azurerm_nat_gateway_public_ip_association.outbound, azurerm_subnet_network_security_group_association.probe]
}
