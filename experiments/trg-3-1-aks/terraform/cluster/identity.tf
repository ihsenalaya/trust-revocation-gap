resource "azurerm_user_assigned_identity" "collector" {
  name                = "trg-collector"
  location            = local.location
  resource_group_name = local.rg
  tags                = local.tags
  depends_on          = [terraform_data.admission]
}

resource "azurerm_federated_identity_credential" "collector" {
  name                      = "trg-collector-aks"
  user_assigned_identity_id = azurerm_user_assigned_identity.collector.id
  issuer                    = azurerm_kubernetes_cluster.lab.oidc_issuer_url
  audience                  = ["api://AzureADTokenExchange"]
  subject                   = "system:serviceaccount:trg-aks-system:trg-collector"
}

locals {
  storage = "${local.root}/providers/Microsoft.Storage/storageAccounts"
  append_scopes = {
    evidence_a = "${local.storage}/${local.primary}/blobServices/default/containers/evidence"
    evidence_b = "${local.storage}/${local.secondary}/blobServices/default/containers/evidence"
    state      = "${local.storage}/${local.primary}/blobServices/default/containers/state"
  }
}

resource "azurerm_role_assignment" "collector" {
  for_each                         = toset(["evidence_a", "evidence_b", "state"])
  scope                            = local.append_scopes[each.key]
  role_definition_id               = data.azurerm_role_definition.append.id
  principal_id                     = azurerm_user_assigned_identity.collector.principal_id
  principal_type                   = "ServicePrincipal"
  skip_service_principal_aad_check = true
}

resource "azurerm_role_assignment" "source" {
  scope                            = "${local.storage}/${local.primary}/blobServices/default/containers/source"
  role_definition_name             = "Storage Blob Data Reader"
  principal_id                     = azurerm_user_assigned_identity.collector.principal_id
  principal_type                   = "ServicePrincipal"
  skip_service_principal_aad_check = true
}

# Accès de démarrage temporaire. Aucun compte local ni autorisation de lecture des kubeconfigs.
resource "azurerm_role_definition" "invoke" {
  count       = var.bootstrap_command ? 1 : 0
  name        = "${local.campaign}-temporary-invoke"
  scope       = data.azurerm_resource_group.lab.id
  description = "Temporary private AKS bootstrap, orchestrator only."

  permissions {
    actions = [
      "Microsoft.ContainerService/managedClusters/read",
      "Microsoft.ContainerService/managedClusters/runcommand/action",
      "Microsoft.ContainerService/managedClusters/commandResults/read",
    ]
    not_actions = []
  }
  assignable_scopes = [data.azurerm_resource_group.lab.id]
  depends_on        = [terraform_data.admission]
}

resource "azurerm_role_assignment" "invoke" {
  count              = var.bootstrap_command ? 1 : 0
  scope              = azurerm_kubernetes_cluster.lab.id
  role_definition_id = azurerm_role_definition.invoke[0].role_definition_resource_id
  principal_id       = var.bootstrap_principal_id
  principal_type     = "ServicePrincipal"
}

# Separate Kubernetes data plane rights from ARM Run Command.
# The action list is checked against qualification/permissions.py in the Azure job.
locals {
  temp_prefix = "Microsoft.ContainerService/managedClusters/"
  temp_scopes = {
    inventory = [
      "namespaces/read", "nodes/read", "persistentvolumes/read", "persistentvolumeclaims/read",
      "pods/read", "replicationcontrollers/read", "apps/deployments/read", "apps/statefulsets/read",
      "apps/replicasets/read", "apps/daemonsets/read", "batch/jobs/read", "batch/cronjobs/read",
      "storage.k8s.io/storageclasses/read", "storage.k8s.io/csidrivers/read",
      "rbac.authorization.k8s.io/clusterroles/read", "rbac.authorization.k8s.io/clusterrolebindings/read",
    ]
    system = [
      "namespaces/write", "storage.k8s.io/storageclasses/write",
      "rbac.authorization.k8s.io/clusterroles/write", "rbac.authorization.k8s.io/clusterrolebindings/write",
      "rbac.authorization.k8s.io/clusterrolebindings/delete",
    ]
    collector = [
      "serviceaccounts/read", "rbac.authorization.k8s.io/roles/read", "rbac.authorization.k8s.io/rolebindings/read",
      "serviceaccounts/write", "pods/write", "persistentvolumeclaims/write",
      "rbac.authorization.k8s.io/roles/write", "rbac.authorization.k8s.io/rolebindings/write",
      "rbac.authorization.k8s.io/rolebindings/delete",
    ]
  }
}

resource "azurerm_role_definition" "qualification" {
  for_each    = var.bootstrap_command ? toset(keys(local.temp_scopes)) : toset([])
  name        = "${local.campaign}-temporary-${each.key}"
  scope       = data.azurerm_resource_group.lab.id
  description = "Transient TRG CSI preparation only"
  permissions {
    actions          = []
    data_actions     = [for name in local.temp_scopes[each.key] : "${local.temp_prefix}${name}"]
    not_actions      = []
    not_data_actions = []
  }
  assignable_scopes = [data.azurerm_resource_group.lab.id]
  depends_on        = [terraform_data.admission]
}

resource "azurerm_role_assignment" "qualification" {
  for_each           = azurerm_role_definition.qualification
  scope              = each.key == "collector" ? "${azurerm_kubernetes_cluster.lab.id}/namespaces/trg-aks-system" : azurerm_kubernetes_cluster.lab.id
  role_definition_id = each.value.role_definition_resource_id
  principal_id       = var.bootstrap_principal_id
  principal_type     = "ServicePrincipal"
}

output "cluster_name" {
  value = azurerm_kubernetes_cluster.lab.name
}

output "cluster_id" {
  value     = azurerm_kubernetes_cluster.lab.id
  sensitive = true
}

output "collector_client_id" {
  value     = azurerm_user_assigned_identity.collector.client_id
  sensitive = true
}

output "collector_principal_id" {
  value     = azurerm_user_assigned_identity.collector.principal_id
  sensitive = true
}

output "bootstrap_open" {
  value = azurerm_kubernetes_cluster.lab.run_command_enabled
}
