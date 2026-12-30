terraform {
  required_version = "= 1.14.6"
}
locals {
  q1        = one(jsondecode(file("q1.json")).resources)
  bench     = local.q1.properties.kustomizations.bench
  guard     = jsondecode(file("recovery-watch.json")).actions.Watch.actions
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
  value = { for name in ["extension.json", "pins.json", "resume-stop.json", "recovery-watch.json", "q1.json", "runq.ps1", "recover.ps1"] : name => filesha256(name) }
  precondition {
    condition = (
      local.q1.type == local.pins.type && local.q1.scope == local.target && local.q1.name == "trg31-q1" &&
      local.q1.properties.scope == "namespace" && local.q1.properties.namespace == "trg-q1" &&
      local.q1.properties.gitRepository.url == local.git.url && local.q1.properties.gitRepository.repositoryRef.commit == "73251c845e3697cd09d14cdaa73405c90557c45c" &&
      local.bench.postBuild.substitute.REVISION == local.q1.properties.gitRepository.repositoryRef.commit &&
      local.bench.path == "./experiments/trg-3-1-aks/first" && !local.bench.force && !local.bench.prune && length(keys(local.q1.properties.kustomizations)) == 1 &&
      local.guard.Protect.actions.Stop.inputs == local.body.Protect.actions.Stop.inputs &&
      local.guard.Check.inputs == local.body.Check.inputs && local.guard.NewReady.actions.Mark.inputs.name == "readyAt" &&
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
