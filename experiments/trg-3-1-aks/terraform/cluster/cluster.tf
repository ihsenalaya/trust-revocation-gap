resource "azurerm_virtual_network" "lab" {
  name                = local.network
  location            = local.location
  resource_group_name = local.rg
  address_space       = [local.vnet_cidr]
  tags                = local.tags
  depends_on          = [terraform_data.admission]
}

resource "azurerm_subnet" "nodes" {
  name                            = "aks-nodes"
  resource_group_name             = local.rg
  virtual_network_name            = azurerm_virtual_network.lab.name
  address_prefixes                = [local.subnet_cidr]
  default_outbound_access_enabled = false
}

resource "azurerm_network_security_group" "nodes" {
  name                = "nsg-${local.campaign}"
  location            = local.location
  resource_group_name = local.rg
  tags                = local.tags
  depends_on          = [terraform_data.admission]

  security_rule {
    name                       = "deny-internet-inbound"
    priority                   = 300
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "Internet"
    destination_address_prefix = "*"
  }
}

resource "azurerm_subnet_network_security_group_association" "nodes" {
  subnet_id                 = azurerm_subnet.nodes.id
  network_security_group_id = azurerm_network_security_group.nodes.id
}

resource "azurerm_user_assigned_identity" "control" {
  name                = "trg31-aks-control"
  location            = local.location
  resource_group_name = local.rg
  tags                = local.tags
  depends_on          = [terraform_data.admission]
}

resource "azurerm_role_assignment" "network" {
  scope                            = azurerm_virtual_network.lab.id
  role_definition_name             = "Network Contributor"
  principal_id                     = azurerm_user_assigned_identity.control.principal_id
  principal_type                   = "ServicePrincipal"
  skip_service_principal_aad_check = true
}

resource "azurerm_kubernetes_cluster" "lab" {
  name                                = local.aks
  location                            = local.location
  resource_group_name                 = local.rg
  node_resource_group                 = local.node_rg
  dns_prefix                          = local.aks
  kubernetes_version                  = local.ver
  sku_tier                            = "Free"
  support_plan                        = "KubernetesOfficial"
  node_os_upgrade_channel             = "None"
  private_cluster_enabled             = true
  private_cluster_public_fqdn_enabled = false
  private_dns_zone_id                 = "System"
  local_account_disabled              = true
  role_based_access_control_enabled   = true
  run_command_enabled                 = var.bootstrap_command
  oidc_issuer_enabled                 = true
  workload_identity_enabled           = true
  tags                                = local.tags

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.control.id]
  }

  azure_active_directory_role_based_access_control {
    tenant_id          = var.tenant_id
    azure_rbac_enabled = true
  }

  default_node_pool {
    name                   = "system"
    vm_size                = local.vm
    node_count             = 2
    max_pods               = 110
    os_sku                 = "Ubuntu2404"
    orchestrator_version   = local.ver
    os_disk_type           = "Managed"
    os_disk_size_gb        = 64
    auto_scaling_enabled   = false
    node_public_ip_enabled = false
    vnet_subnet_id         = azurerm_subnet.nodes.id
    tags                   = local.tags
  }

  network_profile {
    network_plugin      = "azure"
    network_plugin_mode = "overlay"
    network_data_plane  = "cilium"
    network_policy      = "cilium"
    pod_cidr            = local.pod_cidr
    service_cidr        = local.svc_cidr
    dns_service_ip      = local.dns
    load_balancer_sku   = "standard"
    outbound_type       = "loadBalancer"
    load_balancer_profile {
      managed_outbound_ip_count = 1
    }
  }

  storage_profile {
    disk_driver_enabled = true
    file_driver_enabled = false
    blob_driver_enabled = false
  }

  lifecycle {
    postcondition {
      condition = (
        lower(self.id) == lower(local.cluster_id) && self.kubernetes_version == local.ver &&
        self.default_node_pool[0].os_sku == "Ubuntu2404" && self.default_node_pool[0].node_count == 2 &&
        self.private_cluster_enabled && !self.private_cluster_public_fqdn_enabled &&
        self.local_account_disabled && self.workload_identity_enabled &&
        self.network_profile[0].network_data_plane == "cilium" &&
        self.network_profile[0].network_plugin_mode == "overlay" &&
        self.run_command_enabled == var.bootstrap_command
      )
      error_message = "État ARM divergent. Suspendre les charges et vérifier le retour sûr."
    }
  }

  depends_on = [
    azurerm_role_assignment.network,
    azurerm_subnet_network_security_group_association.nodes
  ]
}

resource "azurerm_role_assignment" "pull" {
  scope                            = local.acr_id
  role_definition_name             = "AcrPull"
  principal_id                     = azurerm_kubernetes_cluster.lab.kubelet_identity[0].object_id
  principal_type                   = "ServicePrincipal"
  skip_service_principal_aad_check = true
}
