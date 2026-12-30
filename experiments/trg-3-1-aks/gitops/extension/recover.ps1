param([ValidateSet("Status","TestRecovery")][string]$Action="Status",
    [ValidatePattern("^[a-z0-9]+$")][string]$Release="ddw")
. "$PSScriptRoot/../../infra/control.ps1"
. "$PSScriptRoot/../../control/review/region.ps1"
Assert-LabGroup
$here=$PSScriptRoot
. "$here/runq.ps1"
$target="$root/providers/Microsoft.ContainerService/managedClusters/$aks"
$wf="$root/providers/Microsoft.Logic/workflows/trg31-q-recovery-stop"
$old="$root/providers/Microsoft.Logic/workflows/trg31-q-empty-stop"
$id="$root/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai-trg31-stop"
$reg="$root/providers/Microsoft.ContainerRegistry/registries/$acr"
$api="2026-03-01"
$logic="2019-05-01"
$ext="$target/providers/Microsoft.KubernetesConfiguration/extensions/trg31-flux"
$pins="$target/providers/Microsoft.KubernetesConfiguration/fluxConfigurations/trg31-qualification"
$qcfg="$target/providers/Microsoft.KubernetesConfiguration/fluxConfigurations/trg31-q1"
$baseline=[IO.File]::ReadAllText("$here/../../evidence/aks-ready.json")|ConvertFrom-Json
function Read-TrgTarget {
 $c=Invoke-LabArm GET $target $api
 $p=$c.properties
 if($c.id -ine $target -or $c.tags.campaign -cne $campaign -or $c.tags.qualification -cne 'power-only-v1' -or
   $c.tags.owner -cne $tags.owner -or !$p.resourceUID -or (Get-TrgHash $p.resourceUID) -cne $baseline.cluster.uid_sha256){throw 'cluster identity'}
 if(!$p.apiServerAccessProfile.disableRunCommand -or !$p.apiServerAccessProfile.enablePrivateCluster -or $p.apiServerAccessProfile.enablePrivateClusterPublicFQDN -or
   !$p.disableLocalAccounts -or !$p.aadProfile.enableAzureRBAC -or !$p.securityProfile.workloadIdentity.enabled -or
   $p.agentPoolProfiles.Count -ne 1 -or $p.agentPoolProfiles[0].vmSize -cne $baseline.cluster.sku -or
   $p.agentPoolProfiles[0].enableNodePublicIP -ne $false -or $p.agentPoolProfiles[0].maxPods -ne 110 -or
   $p.agentPoolProfiles[0].nodeImageVersion -cne $baseline.cluster.image -or $p.networkProfile.networkDataplane -cne 'cilium' -or
   $p.networkProfile.networkPluginMode -cne 'overlay' -or $p.kubernetesVersion -cne $baseline.cluster.effective){throw 'configuration drift'}
 return $p
}
function Get-TrgExtensionState {
 $ex=Invoke-LabArm GET "$target/providers/Microsoft.KubernetesConfiguration/extensions" 2025-03-01
 $fc=Invoke-LabArm GET "$target/providers/Microsoft.KubernetesConfiguration/fluxConfigurations" 2025-04-01
 if($ex.nextLink -or $fc.nextLink -or @($ex.value|Where-Object {$_.id -ine $ext}).Count -or @($fc.value|Where-Object {$_.id -ine $pins -and $_.id -ine $qcfg}).Count){throw "foreign GitOps resource"}
 $a=if($ex.value.Count){$ex.value[0].properties}
 $b=($fc.value|Where-Object {$_.id -ieq $pins}).properties
 $source=[string]$b.gitRepository.repositoryRef.commit
 $result=[ordered]@{
  utc=[datetime]::UtcNow.ToString("o");extensions=$ex.value.Count;configurations=$fc.value.Count
  extension=$a.provisioningState;install=$a.installState;version=$a.version;actual=$a.currentVersion
  train=$a.releaseTrain;multi=$a.configurationSettings.'multiTenancy.enforce';auto=$a.autoUpgradeMinorVersion
  config=$b.provisioningState;health=$b.complianceState;namespace=$b.namespace;scope=$b.scope
  revision_match=($source -ceq "5ff2ccaba543f5bccb449c998c53150da004fab8")
  kustomizations=@($b.kustomizations.PSObject.Properties.Name|Where-Object {$_})
  objects=@($b.statuses|Where-Object {$_}|ForEach-Object {@{kind=$_.objectKind;state=$_.complianceState;reason=@($_.statusMessage|Where-Object {$_.reason -match '^[A-Za-z0-9]+$'}|ForEach-Object {$_.reason})}})
 }
 $result
}
function Confirm-TrgRecoveryGuard {
 $w=Invoke-LabArm GET $wf $logic
 if($w.tags.campaign -cne $campaign -or $w.properties.state -ne 'Enabled' -or $w.properties.parameters.identity.value -ine $id -or
   $w.properties.parameters.target.value -ine $target -or ([datetime]$w.properties.parameters.limit.value).ToUniversalTime() -ne ([datetime]$limit).ToUniversalTime() -or
   $w.properties.version -ne $watchVersion){throw 'guard drift'}
 $runs=(Invoke-LabArm GET "$wf/runs" $logic).value
 if($runs.Count -ne 1 -or $runs[0].properties.workflow.id -ine "$wf/versions/$watchVersion" -or $runs[0].properties.status -ne 'Running'){throw 'guard absent'}
 $acts=(Invoke-LabArm GET "$($runs[0].id)/actions" $logic).value
 if(($acts|Where-Object name -eq 'InitialRead').properties.status -ne 'Succeeded' -or ($acts|Where-Object name -eq 'Watch').properties.status -ne 'Running'){throw 'guard unready'}
}
function Publish-TrgSubstage([string]$Step){
 Confirm-TrgRecoveryGuard
 $reserve=if($Step -eq 'q1'){7}else{4}
 if((Get-Q1End) -lt [datetime]::UtcNow.AddMinutes($reserve)){throw 'not enough time'}
 $p=Read-TrgTarget
 if($p.powerState.code -ne "Running" -or $p.provisioningState -ne "Succeeded" -or $p.agentPoolProfiles[0].count -ne 2){throw 'not ready'}
 $before=Get-TrgExtensionState
 if($Step -ceq 'extension'){
  if($before.extensions -or $before.configurations){throw 'occupied'}
  $params=@{}; $expected="5606705610154485074"
 }elseif($Step -ceq 'pins'){
  if($before.extensions -ne 1 -or $before.configurations -or $before.extension -ne 'Succeeded' -or $before.version -ne '1.26.7' -or $before.auto -ne $false -or $before.multi -ne 'true'){throw 'unconfirmed extension'}
  $params=@{registry=@{value="$acr.azurecr.io"}}; $expected="10122898247803546096"
 }elseif($Step -ceq 'q1'){
  if($before.extensions -ne 1 -or $before.configurations -or $before.extension -ne 'Succeeded' -or
    $before.version -ne '1.26.7' -or ($before.actual -and $before.actual -ne '1.26.7') -or
    $before.auto -ne $false -or $before.multi -ne 'true'){throw 'unconfirmed extension'}
  $params=$q1Params; $expected="16968462794456001553"
  if((Get-Q1Receipt opening).n -or (Get-Q1Receipt result).n){throw 'existing attempt'}
 }else{throw 'step'}
 $t=[IO.File]::ReadAllText("$here/$Step.json")|ConvertFrom-Json -AsHashtable
 $req=@{properties=@{mode='Incremental';template=$t;parameters=$params}}
 $dep="$root/providers/Microsoft.Resources/deployments/trg31-q-$Step"
 $val=Invoke-LabArm POST "$dep/validate" 2022-09-01 $req
 if($val.properties.provisioningState -ne "Succeeded" -or [string]$val.properties.templateHash -cne $expected -or $val.properties.validatedResources.Count -ne 1){throw "deployment validation"}
 $res=Invoke-WebRequest -Method PUT -Uri "https://management.azure.com$($dep)?api-version=2022-09-01" -Headers ($hdr+@{'If-None-Match'='*'}) -ContentType 'application/json' -Body ($req|ConvertTo-Json -Compress -Depth 80) -SkipHttpErrorCheck -TimeoutSec 95 -MaximumRedirection 0
 if($res.StatusCode -notin 200,201,202){throw "deployment $Step failed HTTP $($res.StatusCode)"}
 [ordered]@{step=$Step;utc=[datetime]::UtcNow.ToString("o");response=$res.StatusCode}|ConvertTo-Json -Compress
}
$p=Read-TrgTarget
if($Action -eq 'Status'){
 [ordered]@{utc=[datetime]::UtcNow.ToString("o");power=$p.powerState.code;provisioning=$p.provisioningState;gitops=Get-TrgExtensionState}|ConvertTo-Json -Compress -Depth 7
 return
}
if($p.powerState.code -ne 'Stopped' -or $p.provisioningState -ne 'Succeeded'){throw 'must be stopped'}
$op=Invoke-LabArm GET "$target/operations/latest" $api
if($op.status -ne 'Succeeded' -or !$op.endTime){throw 'prior operation'}
$now=[datetime]::UtcNow
if($now -lt [datetime]'2026-12-30T00:00:00Z' -or $now.AddHours(3) -gt [datetime]'2027-01-05T22:00:00Z'){throw 'outside window'}
$last=(Invoke-LabArm GET "$old/runs" $logic).value
if($last.Count -ne 1 -or $last[0].properties.status -ne 'Succeeded' -or !$last[0].properties.endTime){throw 'first guard unfinished'}
$cutoff=$now.AddMinutes(-30)
if(([datetime]$last[0].properties.endTime).ToUniversalTime() -gt $cutoff -or ([datetime]$op.endTime).ToUniversalTime() -gt $cutoff){throw 'waiting for restart'}
$resources=Invoke-LabArm GET "$root/resources" 2021-04-01
if($resources.nextLink -or $resources.value.id -contains $wf -or @($resources.value|Where-Object {$_.type -match 'Microsoft.ContainerInstance|Microsoft.Compute|Microsoft.Web|Microsoft.App/'}).Count){throw "occupied"}
$oldDeploy=Invoke-LabArm GET "$root/providers/Microsoft.Resources/deployments" 2022-09-01
if($oldDeploy.nextLink -or @($oldDeploy.value|Where-Object {$_.name -in "trg31-q-extension","trg31-q-pins","trg31-q-q1"}).Count){throw "existing substage"}
$before=Get-TrgExtensionState
if($before.extensions -or $before.configurations){throw "existing extensions"}
$report=& "$here/../../terraform/powercheck/inventory.ps1"|ConvertFrom-Json
if($report.discrepancy -or $report.power -ne 'Stopped'){throw 'inconsistent network or state'}
$run=Invoke-LabArm GET "$reg/runs/$Release" 2019-06-01-preview
if($run.properties.status -ne 'Succeeded'){throw 'source validation failed'}
$link=(Invoke-LabArm POST "$reg/runs/$Release/listLogSasUrl" 2019-06-01-preview).logLink
if(([uri]$link).Scheme -ne 'https' -or !([uri]$link).Host.EndsWith('.blob.core.windows.net')){throw 'log endpoint'}
try{$bytes=(Invoke-WebRequest -Uri $link -MaximumRedirection 0).Content}catch{throw 'log read'}
if($bytes -is [byte[]]){$bytes=[Text.Encoding]::UTF8.GetString($bytes)}
$m=[regex]::Matches($bytes,'(?m)^BGCHECK_POWER (\{[^\n\r]+\})')
if($m.Count -ne 1){throw 'terraform release'}
$hashes=$m[0].Groups[1].Value|ConvertFrom-Json -AsHashtable
$stopFile="$here/../../first/recovery-watch.json"
foreach($file in 'extension.json','pins.json','recovery-watch.json','q1.json','runq.ps1','recover.ps1'){
 $src=if($file -eq 'recovery-watch.json'){$stopFile}else{"$here/$file"}
 if((Get-FileHash $src -Algorithm SHA256).Hash -ine $hashes[$file]){throw 'unverified release'}
}
$q1Params=Get-Q1Parameters
if((Get-Q1Receipt opening).n -or (Get-Q1Receipt result).n){throw 'existing Q1'}
$limit=[datetime]::UtcNow.AddMinutes(15).ToString('yyyy-MM-ddTHH:mm:ssZ')
$def=[IO.File]::ReadAllText($stopFile)|ConvertFrom-Json -AsHashtable
$w=Invoke-LabArm PUT $wf $logic @{location=$region;tags=@{owner="trg31-research";campaign=$campaign;qualification="power-recovery-01";expiry=$limit};identity=@{type='UserAssigned';userAssignedIdentities=@{$id=@{}}};properties=@{state='Enabled';definition=$def;parameters=@{target=@{value=$target};identity=@{value=$id};limit=@{value=$limit}}}}
$watchVersion=(Invoke-LabArm GET $wf $logic).properties.version
if(!$watchVersion){throw 'guard version'}
$null=Invoke-LabArm POST "$wf/triggers/manual/run" $logic @{}
Start-Sleep -Seconds 10
Confirm-TrgRecoveryGuard
[ordered]@{stage='armed';deadline=$limit;previous_stop_utc=$op.endTime;utc=[datetime]::UtcNow.ToString('o')}|ConvertTo-Json -Compress
try{
 $p=Read-TrgTarget
 if($p.powerState.code -ne 'Stopped' -or $p.provisioningState -ne 'Succeeded'){throw 'start race'}
 az aks start -n $aks -g $rgname --subscription $subid --no-wait --only-show-errors -o none
 if($LASTEXITCODE){throw 'start rejected'}
 $progress='starting'; $prior=''
 do{
   Start-Sleep -Seconds 25
   $p=Read-TrgTarget
   if($p.provisioningState -in 'Failed','Canceled'){throw 'failed start'}
   if($p.powerState.code -ne 'Running' -or $p.provisioningState -ne 'Succeeded'){continue}
   Confirm-TrgRecoveryGuard
   $st=Get-TrgExtensionState
   $finger="$progress $($st.extension) $($st.install) $($st.config) $($st.health)"
   if($finger -cne $prior){$prior=$finger;$st|ConvertTo-Json -Compress -Depth 6}
   if($progress -eq 'starting'){
      $observed=& "$here/../../terraform/powercheck/inventory.ps1"|ConvertFrom-Json
      $observed|ConvertTo-Json -Compress -Depth 5
      if($observed.discrepancy -or $observed.size -ne 2 -or $observed.pool -ne "Succeeded"){throw "restart inventory"}
      Publish-TrgSubstage extension
      $progress='extension'
   }elseif($st.extension -in 'Failed','Canceled' -or $st.config -in 'Failed','Canceled'){throw "GitOps failed"}
   elseif($progress -eq 'extension' -and $st.extension -eq 'Succeeded' -and (!$st.install -or $st.install -in 'Installed','Succeeded')){
      Publish-TrgSubstage q1
      $progress='acquiring'
      Wait-Q1Trial
      $progress='sealed';break
   }
 }while([datetime]::UtcNow -lt ([datetime]$limit).ToUniversalTime().AddMinutes(-1))
 [ordered]@{last=$progress;utc=[datetime]::UtcNow.ToString("o");in_matrix=$false}|ConvertTo-Json -Compress
 if($progress -ne 'sealed'){throw 'bounded window incomplete'}
}finally{
 & "$here/../../terraform/powercheck/control.ps1" -Action Stop
}
