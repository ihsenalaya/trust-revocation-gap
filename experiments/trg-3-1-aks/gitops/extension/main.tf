terraform {
  required_version = "= 1.14.6"
}
locals {
  extension = one(jsondecode(file("extension.json")).resources)
  pins      = one(jsondecode(file("pins.json")).resources)
  p         = local.pins.properties
  git       = local.p.gitRepository
  version   = "5ff2ccaba543f5bccb449c998c53150da004fab8"
  kill      = jsondecode(file("resume-stop.json"))
  body      = local.kill.actions.Watch.actions
  target    = "[resourceId('Microsoft.ContainerService/managedClusters', 'aks-trg31-19d3b7b')]"
}
output "release" {
  value = { for name in ["extension.json", "pins.json", "resume-stop.json"] : name => filesha256(name) }
  precondition {
    condition = (
      local.extension.type == "Microsoft.KubernetesConfiguration/extensions" &&
      local.extension.scope == local.target && local.pins.scope == local.target &&
      local.extension.properties.extensionType == "microsoft.flux" &&
      local.extension.properties.version == "1.26.7" && local.extension.properties.releaseTrain == "Stable" &&
      !local.extension.properties.autoUpgradeMinorVersion && local.extension.properties.configurationSettings["multiTenancy.enforce"] == "true" &&
      local.pins.type == "Microsoft.KubernetesConfiguration/fluxConfigurations" &&
      local.p.scope == "namespace" && local.p.namespace == "trg-aks-system" && local.p.sourceKind == "GitRepository" &&
      local.git.url == "https://github.com/ihsenalaya/trust-revocation-gap" &&
      local.git.repositoryRef.commit == local.version && length(keys(local.git.repositoryRef)) == 1 &&
      toset(keys(local.p.kustomizations)) == toset(["controller", "green"]) &&
      alltrue([for k,v in local.p.kustomizations : !v.force && !v.prune && v.wait &&
        v.path == "./experiments/trg-3-1-aks/gitops/manifests/${k}" && v.postBuild.substitute.TRG_REVISION == local.version]) &&
      local.body.Protect.actions.Stop.inputs.method == "POST" &&
      local.body.Protect.actions.Stop.inputs.uri == "@concat('https://management.azure.com',parameters('target'),'/stop?api-version=2026-03-01')" &&
      local.body.Check.inputs.method == "GET" && local.kill.actions.Watch.limit.timeout == "PT2H"
    )
    error_message = "Private GitOps qualification contract changed"
  }
}
