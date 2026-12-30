param([ValidateSet("Publish","Arm")][string]$Action)
. "$PSScriptRoot/../../infra/control.ps1"
. "$PSScriptRoot/../../control/review/region.ps1"
$here=(Resolve-Path "$PSScriptRoot/../../gitops/extension").Path
. "$here/runq.ps1"
$acct="$root/providers/Microsoft.Automation/automationAccounts/aa-trg31-q1-19d3b7b"
$ver='2024-10-23';$logic='2019-05-01'
$Batch='q1-once-v9'
$rb="$acct/runbooks/$Batch"
$wf="$root/providers/Microsoft.Logic/workflows/trg31-q1-guard-07"
$target="$root/providers/Microsoft.ContainerService/managedClusters/$aks"
$reg="$root/providers/Microsoft.ContainerRegistry/registries/$acr"
$labels=@{owner=$tags.owner;campaign=$campaign;qualification='q1-only';expiry=$tags.expiry}
if(!$Action -or [datetime]::UtcNow -gt ([datetime]'2026-12-30T06:58:00Z').ToUniversalTime()){throw "outside registration window"}
$job=Invoke-LabArm GET "$reg/runs/dd14" 2019-06-01-preview
if($job.properties.status -ne 'Succeeded'){throw 'release'}
$link=(Invoke-LabArm POST "$reg/runs/dd14/listLogSasUrl" 2019-06-01-preview).logLink
if(([uri]$link).Scheme -ne 'https' -or !([uri]$link).Host.EndsWith('.blob.core.windows.net')){throw 'log endpoint'}
try{$bytes=(Invoke-WebRequest -Uri $link -MaximumRedirection 0).Content}catch{throw 'log read'}
if($bytes -is [byte[]]){$bytes=[Text.Encoding]::UTF8.GetString($bytes)}
$m=[regex]::Matches($bytes,'(?m)^BGCHECK_POWER (\{[^\n\r]+\})')
if($m.Count -ne 1){throw 'terraform release'}
$hashes=$m[0].Groups[1].Value|ConvertFrom-Json -AsHashtable
foreach($file in 'extension.json','q1.json','runq.ps1'){
 if((Get-FileHash "$here/$file" -Algorithm SHA256).Hash -ine $hashes[$file]){throw 'drift'}
}
$pre=& "$PSScriptRoot/setup.ps1"|ConvertFrom-Json
if($pre.target -ne 'Stopped' -or $pre.storage_read -ne 2){throw 'staging'}
$net=& "$PSScriptRoot/../../terraform/powercheck/inventory.ps1"|ConvertFrom-Json
if($net.discrepancy -or $net.power -ne 'Stopped'){throw 'network drift'}
$cl=Invoke-LabArm GET $target 2026-03-01
if((Get-TrgHash $cl.properties.resourceUID) -cne "91326d32e194cefeb1b8729295da2d84ebe3f88e5634ca247a77fa6c6c4ce1a5"){throw "cluster"}
$op=Invoke-LabArm GET "$target/operations/latest" 2026-03-01
if($op.status -ne "Succeeded" -or !$op.endTime -or ([datetime]$op.endTime).ToUniversalTime().AddMinutes(30) -gt ([datetime]'2026-12-30T07:19:00Z').ToUniversalTime()){throw 'restart time'}
$ex=Invoke-LabArm GET "$target/providers/Microsoft.KubernetesConfiguration/extensions" 2025-03-01
$fl=Invoke-LabArm GET "$target/providers/Microsoft.KubernetesConfiguration/fluxConfigurations" 2025-04-01
if($ex.value.Count -ne 1 -or $ex.nextLink -or $fl.nextLink -or $fl.value.Count -ne 2 -or @($fl.value|Where-Object name -eq 'trg31-qualification').Count -ne 1 -or ($fl.value|Where-Object name -eq 'trg31-qualification').properties.ociRepository.repositoryRef.digest -cne "sha256:157989abc4d788f8ae06617af7657bc2c5ca4703899d88c55a701a3f6838a099" -or $ex.value[0].name -ne 'trg31-flux' -or $ex.value[0].properties.version -ne '1.26.7'){throw 'deployment drift'}
$pin=($fl.value|Where-Object name -eq 'trg31-qualification').properties
if(@($fl.value|Where-Object name -eq 'trg31-q1').Count -ne 1){throw 'prior name'}
$prior=Invoke-LabArm GET "$target/providers/Microsoft.KubernetesConfiguration/fluxConfigurations/trg31-q1" 2025-04-01
$old=$prior.properties
if($prior.id -ine "$target/providers/Microsoft.KubernetesConfiguration/fluxConfigurations/trg31-q1" -or
  ([datetime]$prior.systemData.createdAt).ToUniversalTime().ToString("o") -cne "2026-12-30T06:37:16.9948482Z" -or
  $old.sourceKind -ne 'OCIRepository' -or $old.ociRepository.repositoryRef.digest -cne $pin.ociRepository.repositoryRef.digest -or
  $old.ociRepository.url -cne $pin.ociRepository.url -or !$old.ociRepository.useWorkloadIdentity -or $old.ociRepository.insecure -or $old.suspend -or
  $old.scope -ne 'namespace' -or $old.namespace -cne 'trg-q1' -or $old.kustomizations.bench.force -or $old.kustomizations.bench.prune -or
  $old.kustomizations.bench.path -cne './experiments/trg-3-1-aks/first' -or
  $old.provisioningState -ne 'Succeeded' -or $old.complianceState -ne 'Non-Compliant' -or
  !@($old.statuses.statusConditions|Where-Object {$_.message -match 'dry-run failed.*serviceaccount .* not found'}).Count){throw 'unexpected prior delivery'}
$updated=(Invoke-LabArm GET "$reg/runs/dd16" 2019-06-01-preview).properties
if($updated.status -ne 'Succeeded' -or $updated.outputImages.Count -ne 1 -or $updated.outputImages[0].repository -cne 'trg/q1-source' -or
  $updated.outputImages[0].digest -cne 'sha256:b5b1d2ab8fe9c15b9ebec5e5f29949898155c4aa82822e2bfefe2672a09eb2dd'){throw 'split artifact'}
if($pin.sourceKind -ne 'OCIRepository' -or $pin.ociRepository.url -cne "oci://$acr.azurecr.io/trg/q1-source" -or !$pin.ociRepository.useWorkloadIdentity -or $pin.ociRepository.insecure -or $pin.suspend -or $pin.provisioningState -notin 'Creating','Updating','Succeeded'){throw 'OCI transport'}
$build=(Invoke-LabArm GET "$reg/runs/dd15" 2019-06-01-preview).properties
if($build.status -ne 'Succeeded' -or $build.outputImages.Count -ne 1 -or $build.outputImages[0].digest -cne $pin.ociRepository.repositoryRef.digest){throw 'payload digest'}
$pull=& "$PSScriptRoot/../../infra/pull-decision.ps1"|ConvertFrom-Json
if(!$pull.verified){throw 'pull'}
if($ex.value[0].properties.provisioningState -notin 'Creating','Updating','Failed','Succeeded'){throw 'extension'}
if((Get-Q1Receipt opening).n -or (Get-Q1Receipt result).n){throw 'existing attempt'}
$guard=Invoke-LabArm GET $wf $logic
if($guard.properties.parameters.target.value -ine $target -or $guard.properties.parameters.identity.value -ine "$root/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai-trg31-stop" -or
   ([datetime]$guard.properties.parameters.limit.value).ToUniversalTime() -ne ([datetime]'2026-12-30T07:34:00Z').ToUniversalTime()){throw 'guard drift'}
function Canonical-Q1($node){
 if($node -is [System.Collections.IDictionary]){
   $r=[ordered]@{};foreach($k in ($node.Keys|Sort-Object)){$r[$k]=Canonical-Q1 $node[$k]};return $r
 }
 if($node -is [array]){return ,@($node|ForEach-Object {Canonical-Q1 $_})}
 $node
}
$actual=($guard.properties.definition|ConvertTo-Json -Compress -Depth 80)|ConvertFrom-Json -AsHashtable
$draft=[IO.File]::ReadAllText("$PSScriptRoot/guard.json")|ConvertFrom-Json -AsHashtable
if((Canonical-Q1 $actual|ConvertTo-Json -Compress -Depth 80) -cne (Canonical-Q1 $draft|ConvertTo-Json -Compress -Depth 80)){throw 'guard code'}
$params=Get-Q1Parameters
$t=[IO.File]::ReadAllText("$here/q1.json")|ConvertFrom-Json -AsHashtable
$bundle=[IO.File]::ReadAllText("$PSScriptRoot/../bundle/split.json")|ConvertFrom-Json -AsHashtable
$sets=$bundle.resources[0].properties.kustomizations
if($sets.Count -ne 2 -or $sets.accounts.path -cne './experiments/trg-3-1-aks/accounts' -or $sets.accounts.force -or $sets.accounts.prune -or !$sets.accounts.wait -or $sets.bench.dependsOn.Count -ne 1 -or $sets.bench.dependsOn[0] -cne 'accounts'){throw 'dependency'}
$test=($sets.bench|ConvertTo-Json -Depth 40)|ConvertFrom-Json -AsHashtable
$test.Remove('dependsOn')
if(($test|ConvertTo-Json -Compress -Depth 40) -cne ($t.resources[0].properties.kustomizations.bench|ConvertTo-Json -Compress -Depth 40)){throw 'trial change'}
$props=$bundle.resources[0].properties
if($props.namespace -cne 'trg-q1' -or $props.scope -ne 'namespace' -or $props.sourceKind -ne 'OCIRepository' -or !$props.ociRepository.useWorkloadIdentity -or $props.ociRepository.insecure -or $props.ociRepository.repositoryRef.digest -cne $updated.outputImages[0].digest){throw 'target'}
$props.ociRepository.url=$pin.ociRepository.url
$sub=$props.kustomizations.bench.postBuild.substitute
$sub.TRG_PRIMARY=$params.primary.value;$sub.TRG_SECONDARY=$params.secondary.value
$sub.TRG_PRIMARY_CLIENT_ID=$params.clientA.value;$sub.TRG_SECONDARY_CLIENT_ID=$params.clientB.value
$sub.AZURE_TENANT_ID=$azsub.tenantId
$sub.TRG_DECISION_IMAGE="$acr.azurecr.io/trg/decision@sha256:3d52f841d2f0a1f8a3a0c16d163f965bf5f7337858961f7d574c392769346fda"
if($sub.REVISION -cne "41e02950117a1a20d9262d3f2f96725760519d2d" -or $sub.Count -ne 7){throw 'pin'}
$cfg=[ordered]@{target=$target;guard=$wf;guardVersion=[string]$guard.properties.version;stores=$twin;request=@{properties=$props}}
$enc=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($cfg|ConvertTo-Json -Compress -Depth 40)))
$source=[IO.File]::ReadAllText("$PSScriptRoot/session.py").Replace('__ARM_BINDINGS__',$enc)
$uri="https://management.azure.com$rb/draft/content?api-version=$ver"
if($Action -eq 'Publish'){
 $check=Invoke-LabArm GET "$acct/runbooks" $ver
 if($check.nextLink -or $check.value.name -contains $Batch){throw 'already published'}
$def=@{location=$region;tags=$labels;properties=@{runbookType='Python';runtimeEnvironment='Python-3.10';description='One bounded AKS signed Q1 session and immediate stop';logVerbose=$false;logProgress=$false;draft=@{inEdit=$true}}}
$created=Invoke-LabArm PUT $rb $ver $def
if($created.tags.campaign -cne $campaign){throw 'code ownership'}
$uri="https://management.azure.com$rb/draft/content?api-version=$ver"
$bytes=[Text.Encoding]::UTF8.GetBytes($source)
$w=Invoke-WebRequest -Method PUT -Headers $hdr -Uri $uri -Body $bytes -ContentType 'text/plain; charset=utf-8' -MaximumRedirection 0 -SkipHttpErrorCheck
if ($w.StatusCode -notin @(200,201,202)){throw "draft $($w.StatusCode)"}
for($i=0;$i -lt 12;$i++){
 $get=Invoke-WebRequest -Method GET -Headers $hdr -Uri $uri -MaximumRedirection 0 -SkipHttpErrorCheck
 $str=if($get.Content -is [byte[]]){[Text.Encoding]::UTF8.GetString($get.Content)}else{[string]$get.Content}
 if ($get.StatusCode -eq 200 -and $str.Trim([char]0xfeff).Replace("`r","").Trim() -ceq $source.Trim()){break}
 Start-Sleep -Seconds 2
}
if ($i -eq 12){throw "draft mismatch $($get.StatusCode) $($str.Length) $($source.Length)"}
$null=Invoke-LabArm POST "$rb/publish" $ver
for($i=0;$i -lt 18;$i++){
 $pub=Invoke-LabArm GET $rb $ver
 if ($pub.properties.state -eq 'Published'){break}
 Start-Sleep -Seconds 2
}
if ($i -eq 18){throw 'publish timeout'}

 @{stage='published';utc=[datetime]::UtcNow.ToString('o');code_sha256=(Get-TrgHash $source);guard_sha256=(Get-FileHash "$PSScriptRoot/guard.json").Hash;git=$sub.REVISION}|ConvertTo-Json -Compress
 return
}
$pub=Invoke-LabArm GET $rb $ver
if($pub.properties.state -ne 'Published' -or $pub.tags.campaign -cne $campaign){throw 'unknown code'}
$get=Invoke-WebRequest -Method GET -Headers $hdr -Uri "https://management.azure.com$rb/content?api-version=$ver" -MaximumRedirection 0 -SkipHttpErrorCheck
$str=if($get.Content -is [byte[]]){[Text.Encoding]::UTF8.GetString($get.Content)}else{[string]$get.Content}
if ($get.StatusCode -ne 200 -or $str.Trim([char]0xfeff).Replace("`r","").Trim() -cne $source.Trim()){throw 'published content mismatch'}
$sch="resume-q1-20261230-g"
$jobs=Invoke-LabArm GET "$acct/jobSchedules" $ver
$expected=@('resume-q1-20261230/q1-once-v2','resume-q1-20261230-b/q1-once-v4','resume-q1-20261230-c/q1-once-v5','resume-q1-20261230-d/q1-once-v6','resume-q1-20261230-e/q1-once-v7','resume-q1-20261230-f/q1-once-v8')
if($jobs.nextLink -or $jobs.value.Count -ne 6 -or (Compare-Object $expected @($jobs.value|ForEach-Object {"$($_.properties.schedule.name)/$($_.properties.runbook.name)"}))){throw 'duplicate scheduler'}
$previous=Invoke-LabArm GET "$acct/jobs" $ver
if($previous.nextLink -or $previous.value.Count -ne 7 -or @($previous.value|Where-Object {$_.properties.status -ne 'Failed'}).Count -or (Compare-Object @('q1-once-v2','q1-once-v4','q1-once-v5','q1-once-v6','q1-once-v7','q1-once-v8','q1-once-v8b') @($previous.value.properties.runbook.name))){throw 'prior session'}
$null=Invoke-LabArm POST "$wf/triggers/manual/run" $logic @{}
Start-Sleep -Seconds 10
$run=(Invoke-LabArm GET "$wf/runs" $logic).value
if($run.Count -ne 1 -or $run[0].properties.status -ne 'Running' -or $run[0].properties.workflow.id -ine "$wf/versions/$($guard.properties.version)"){throw 'guard unready'}
$actions=(Invoke-LabArm GET "$($run[0].id)/actions" $logic).value
if(($actions|Where-Object name -eq 'InitialRead').properties.status -ne 'Succeeded' -or ($actions|Where-Object name -eq 'Watch').properties.status -ne 'Running'){throw 'observer'}
$def=Invoke-LabArm PUT "$acct/schedules/$sch" $ver @{properties=@{name=$sch;description='Single restart after safe time for TRG';startTime='2026-12-30T07:15:00Z';frequency='OneTime';timeZone='UTC'}}
if($def.properties.frequency -ne 'OneTime' -or !$def.properties.isEnabled){throw 'schedule'}
$link=Invoke-LabArm PUT "$acct/jobSchedules/$(New-TrgGuid "$campaign/$sch")" $ver @{properties=@{schedule=@{name=$sch};runbook=@{name=$Batch};parameters=@{}}}
if($link.properties.schedule.name -cne $sch -or $link.properties.runbook.name -cne $Batch){throw 'job not linked'}
@{stage='armed';utc=[datetime]::UtcNow.ToString('o');code_sha256=(Get-TrgHash $source);schedule=$def.properties.startTime;frequency=$def.properties.frequency;not_before='2026-12-30T07:19:00Z';guard='Running';absolute_limit='2026-12-30T07:44:00Z'}|ConvertTo-Json -Compress
