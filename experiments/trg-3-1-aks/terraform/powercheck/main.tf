terraform {
  required_version = "= 1.14.6"
}
locals {
  plan = jsondecode(file("empty.json"))
  watch = jsondecode(file("stop.json"))
  target = one([for r in local.plan.resources : r if r.type == "Microsoft.ContainerService/managedClusters"])
  cfg = local.target.properties
  pool = one(local.cfg.agentPoolProfiles)
  http = local.watch.actions.Watch.actions.Protect.actions.Stop.inputs
}
output "release" {
  value = { for name in ["empty.json", "stop.json"] : name => filesha256(name) }
  precondition {
    condition = (
      local.target.name == "aks-trg31-19d3b7b" && local.target.location == "francecentral" &&
      local.target.sku.tier == "Free" && local.cfg.apiServerAccessProfile.enablePrivateCluster &&
      !local.cfg.apiServerAccessProfile.enablePrivateClusterPublicFQDN &&
      local.cfg.apiServerAccessProfile.disableRunCommand && local.cfg.disableLocalAccounts &&
      local.cfg.enableRBAC && local.cfg.aadProfile.enableAzureRBAC && local.cfg.securityProfile.workloadIdentity.enabled &&
      local.cfg.networkProfile.networkDataplane == "cilium" && local.cfg.networkProfile.networkPluginMode == "overlay" &&
      local.cfg.kubernetesVersion == "1.35.10" && local.pool.count == 2 &&
      local.pool.osSKU == "Ubuntu2404" && !local.pool.enableNodePublicIP && !local.pool.enableAutoScaling &&
      local.pool.vmSize == "Standard_D4as_v7" && local.pool.mode == "System" &&
      local.pool.type == "VirtualMachineScaleSets" && length(local.plan.resources) == 5 &&
      local.watch.actions.Watch.limit.count == 95 && local.http.method == "POST" &&
      local.http.uri == "@concat('https://management.azure.com',parameters('target'),'/stop?api-version=2026-03-01')" &&
      local.http.authentication.type == "ManagedServiceIdentity" && !can(local.plan.outputs)
    )
    error_message = "Qualification privée non conforme."
  }
}
