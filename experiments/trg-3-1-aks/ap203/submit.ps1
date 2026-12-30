param([ValidateSet("Publish","Arm")][string]$Action)
. "$PSScriptRoot/../infra/control.ps1"
. "$PSScriptRoot/../control/review/region.ps1"
$here=(Resolve-Path "$PSScriptRoot/../gitops/extension").Path
. "$here/runq.ps1"
$acct="$root/providers/Microsoft.Automation/automationAccounts/aa-trg31-q1-19d3b7b"
$ver='2024-10-23';$logic='2019-05-01'
$Batch='p5q-once'
$rb="$acct/runbooks/$Batch"
$wf="$root/providers/Microsoft.Logic/workflows/trg31-p5q-guard"
$target="$root/providers/Microsoft.ContainerService/managedClusters/$aks"
$reg="$root/providers/Microsoft.ContainerRegistry/registries/$acr"
$labels=@{owner=$tags.owner;campaign=$campaign;qualification='p5q';expiry=$tags.expiry}
if(!$Action -or [datetime]::UtcNow -gt ([datetime]'2026-12-30T12:38:00Z').ToUniversalTime()){throw "outside registration window"}
$pre=& "$PSScriptRoot/../p5q/setup.ps1"|ConvertFrom-Json
if($pre.target -ne 'Stopped' -or $pre.storage_read -ne 2){throw 'staging'}
$start=([datetime]$pre.start).ToUniversalTime()
$limit=([datetime]$pre.limit).ToUniversalTime()
$fmt="yyyy-MM-ddTHH:mm:ssZ"
$net=& "$PSScriptRoot/../terraform/powercheck/inventory.ps1"|ConvertFrom-Json
if($net.discrepancy -or $net.power -ne 'Stopped'){throw 'network drift'}
$cl=Invoke-LabArm GET $target 2026-03-01
if((Get-TrgHash $cl.properties.resourceUID) -cne "91326d32e194cefeb1b8729295da2d84ebe3f88e5634ca247a77fa6c6c4ce1a5"){throw "cluster"}
$op=Invoke-LabArm GET "$target/operations/latest" 2026-03-01
if($op.status -ne "Succeeded" -or !$op.endTime -or ([datetime]$op.endTime).ToUniversalTime().AddMinutes(30) -gt $start){throw 'restart time'}
$q=Get-Q1Receipt result
if($q.n -ne 2 -or $q.sha -cne 'af1ffcd6a522aeb8f2c753f7f1be8b2440821891288c75fa146238866d50999b' -or !$q.doc.completed -or !$q.doc.restore){throw 'prior trial'}
$ex=Invoke-LabArm GET "$target/providers/Microsoft.KubernetesConfiguration/extensions/trg31-flux" 2025-03-01
if($ex.properties.currentVersion -ne '1.26.7' -or $ex.properties.provisioningState -ne 'Succeeded'){throw 'extension'}
$fl=Invoke-LabArm GET "$target/providers/Microsoft.KubernetesConfiguration/fluxConfigurations" 2025-04-01
if($fl.nextLink -or $fl.value.Count -ne 10 -or @($fl.value|Where-Object {$_.properties.scope -ne 'namespace' -or $_.properties.complianceState -ne 'Compliant'}).Count){throw "configurations"}
$pin=($fl.value|Where-Object name -eq 'trg31-q1').properties
if($pin.namespace -ne 'trg-q1' -or $pin.ociRepository.url -cne "oci://$acr.azurecr.io/trg/q1-source" -or $pin.ociRepository.repositoryRef.digest -cne 'sha256:b5b1d2ab8fe9c15b9ebec5e5f29949898155c4aa82822e2bfefe2672a09eb2dd'){throw 'source'}
$driver=(Invoke-LabArm GET "$reg/runs/dd1u" 2019-06-01-preview).properties
$sourceRun=(Invoke-LabArm GET "$reg/runs/dd1t" 2019-06-01-preview).properties
foreach($build in $driver,$sourceRun){
 if($build.status -ne 'Succeeded' -or $build.outputImages.Count -ne 1){throw 'not built'}
}
if($driver.outputImages[0].repository -ne 'trg/p5-pilot' -or $sourceRun.outputImages[0].repository -ne 'trg/p5-bundle'){throw 'unexpected repository'}
$guard=Invoke-LabArm GET $wf $logic
if($guard.properties.parameters.target.value -ine $target -or $guard.properties.parameters.identity.value -ine "$root/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai-trg31-stop" -or
   ([datetime]$guard.properties.parameters.limit.value).ToUniversalTime() -ne $limit){throw 'guard drift'}
function Canonical-Q1($node){
 if($node -is [System.Collections.IDictionary]){
   $r=[ordered]@{};foreach($k in ($node.Keys|Sort-Object)){$r[$k]=Canonical-Q1 $node[$k]};return $r
 }
 if($node -is [array]){return ,@($node|ForEach-Object {Canonical-Q1 $_})}
 $node
}
$actual=($guard.properties.definition|ConvertTo-Json -Compress -Depth 80)|ConvertFrom-Json -AsHashtable
$draft=[IO.File]::ReadAllText("$PSScriptRoot/../first/cloud/guard.json")|ConvertFrom-Json -AsHashtable
if((Canonical-Q1 $actual|ConvertTo-Json -Compress -Depth 80) -cne (Canonical-Q1 $draft|ConvertTo-Json -Compress -Depth 80)){throw 'guard code'}
. "$PSScriptRoot/objects.ps1"
Assert-P5QFluxInventory -Inventory $fl -Registry "$acr.azurecr.io"
$done=& "$PSScriptRoot/../ap202/receipt.ps1"|ConvertFrom-Json
if($done.run -cne 'ap202' -or $done.open -ne 2 -or $done.sealed -ne 2 -or $done.sha -cnotmatch '^[a-f0-9]{64}$' -or $done.opening_sha -cnotmatch '^[a-f0-9]{64}$'){throw 'prior session unsealed'}
$prior=[ordered]@{opening=$done.opening_sha;result=$done.sha}
if($driver.outputImages[0].digest -cne 'sha256:caf88415b2032874faf39fea4bb1d6f18fc4f42b7812e761ddc90f855fab08df' -or $sourceRun.outputImages[0].digest -cne 'sha256:5a24c4cb1dc83806542079f54a3e550f86f9a71eb71fdd2c3fe6e927a774c286'){throw 'ACR pin'}
$revision='ae521513637a78c56ef45a47bd7898dcd7901c2e'
$lots=New-P5QFluxObjects -Registry "$acr.azurecr.io" -BundleDigest $sourceRun.outputImages[0].digest -PilotDigest $driver.outputImages[0].digest -Revision $revision -Parameters (Get-Q1Parameters) -TenantId $azsub.tenantId
$pilotRun=(Invoke-LabArm GET "$reg/runs/dd1w" 2019-06-01-preview).properties
$material=(Invoke-LabArm GET "$reg/runs/dd1v" 2019-06-01-preview).properties
if($pilotRun.status -ne 'Succeeded' -or $material.status -ne 'Succeeded' -or
   $pilotRun.outputImages.Count -ne 1 -or $material.outputImages.Count -ne 1 -or
   $pilotRun.outputImages[0].repository -cne 'trg/decision' -or $material.outputImages[0].repository -cne 'trg/q1-source'){throw 'A-P2 build'}
$params=Get-Q1Parameters
$t=[IO.File]::ReadAllText("$PSScriptRoot/pilot.json")|ConvertFrom-Json -AsHashtable
$props=$t.resources[0].properties
$task=$props.kustomizations.tcp
if($props.namespace -cne 'trg-q1' -or $props.scope -ne 'namespace' -or $props.sourceKind -ne 'OCIRepository' -or !$props.ociRepository.useWorkloadIdentity -or $props.ociRepository.insecure -or $props.ociRepository.repositoryRef.digest -cne $material.outputImages[0].digest -or $task.force -or $task.prune -or $task.path -ne './experiments/trg-3-1-aks/ap203/trg-q1' -or $props.kustomizations.Count -ne 1){throw 'scope'}
$props.ociRepository.url=$pin.ociRepository.url
$sub=$task.postBuild.substitute
$sub.TRG_PRIMARY=$params.primary.value;$sub.TRG_SECONDARY=$params.secondary.value
$sub.TRG_PRIMARY_CLIENT_ID=$params.clientA.value;$sub.TRG_SECONDARY_CLIENT_ID=$params.clientB.value
$sub.AZURE_TENANT_ID=$azsub.tenantId
if(!$sub.TRG_DECISION_IMAGE.Contains($pilotRun.outputImages[0].digest)){throw 'image'}
$sub.TRG_DECISION_IMAGE="$acr.azurecr.io/trg/decision@$($pilotRun.outputImages[0].digest)"
if($sub.REVISION -cne "75a05d815926af4a507e102b4836ce86e1dcb4fb" -or $sub.Count -ne 7){throw 'pin'}
$bp=([IO.File]::ReadAllText("$PSScriptRoot/bootstrap.json")|ConvertFrom-Json -AsHashtable).resources[0].properties
if($bp.namespace -cne 'trg31-ap203' -or $bp.scope -ne 'namespace' -or $bp.sourceKind -ne 'OCIRepository' -or
   $bp.ociRepository.repositoryRef.digest -cne $material.outputImages[0].digest -or $bp.kustomizations.bench.postBuild -or
   $bp.kustomizations.Count -ne 2 -or $bp.kustomizations.accounts.path -cne './experiments/trg-3-1-aks/ap203/trg31-ap203/accounts' -or
   $bp.kustomizations.bench.path -cne './experiments/trg-3-1-aks/ap203/trg31-ap203' -or $bp.kustomizations.bench.dependsOn[0] -cne 'accounts' -or
   $bp.kustomizations.accounts.force -or $bp.kustomizations.accounts.prune -or $bp.kustomizations.bench.prune -or $bp.kustomizations.bench.force -or
   !$bp.ociRepository.useWorkloadIdentity -or $bp.ociRepository.insecure){throw 'target pin'}
$bp.ociRepository.url=$pin.ociRepository.url
$cfg=[ordered]@{target=$target;pilot=@{properties=$props};install=@{properties=$bp};guard=$wf;guardVersion=[string]$guard.properties.version;start=$start.ToString($fmt);limit=$limit.ToString($fmt);stores=$twin;prior=$prior;uniform=$lots.uniform;adaptive=$lots.adaptive;request=$lots.request;registry="oci://$acr.azurecr.io"}
$enc=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($cfg|ConvertTo-Json -Compress -Depth 40)))
$source=[IO.File]::ReadAllText("$PSScriptRoot/session.py").Replace('__ARM_BINDINGS__',$enc)
$uri="https://management.azure.com$rb/draft/content?api-version=$ver"
if($Action -eq 'Publish'){
 $check=Invoke-LabArm GET "$acct/runbooks" $ver
 if($check.nextLink -or $check.value.name -contains $Batch){throw 'already published'}
$def=@{location=$region;tags=$labels;properties=@{runbookType='Python';runtimeEnvironment='Python-3.10';description='One bounded AKS pilot A and two isolated P5 qualifications and immediate stop';logVerbose=$false;logProgress=$false;draft=@{inEdit=$true}}}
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

 @{stage='published';utc=[datetime]::UtcNow.ToString('o');code_sha256=(Get-TrgHash $source);guard_sha256=(Get-FileHash "$PSScriptRoot/../first/cloud/guard.json").Hash;git=$revision;ap203=$sub.REVISION}|ConvertTo-Json -Compress
 return
}
$pub=Invoke-LabArm GET $rb $ver
if($pub.properties.state -ne 'Published' -or $pub.tags.campaign -cne $campaign){throw 'unknown code'}
$get=Invoke-WebRequest -Method GET -Headers $hdr -Uri "https://management.azure.com$rb/content?api-version=$ver" -MaximumRedirection 0 -SkipHttpErrorCheck
$str=if($get.Content -is [byte[]]){[Text.Encoding]::UTF8.GetString($get.Content)}else{[string]$get.Content}
if ($get.StatusCode -ne 200 -or $str.Trim([char]0xfeff).Replace("`r","").Trim() -cne $source.Trim()){throw 'published content mismatch'}
$sch="p5q-20261230"
$jobs=Invoke-LabArm GET "$acct/jobSchedules" $ver
$expected=@('resume-q1-20261230/q1-once-v2','resume-q1-20261230-b/q1-once-v4','resume-q1-20261230-c/q1-once-v5','resume-q1-20261230-d/q1-once-v6','resume-q1-20261230-e/q1-once-v7','resume-q1-20261230-f/q1-once-v8','resume-q1-20261230-g/q1-once-v9','p2a01-20261230/p2a01-once','p2a02-20261230/p2a02-once')
if($jobs.nextLink -or $jobs.value.Count -ne 9 -or (Compare-Object $expected @($jobs.value|ForEach-Object {"$($_.properties.schedule.name)/$($_.properties.runbook.name)"}))){throw 'duplicate scheduler'}
$previous=Invoke-LabArm GET "$acct/jobs" $ver
if($previous.nextLink -or $previous.value.Count -ne 14 -or @($previous.value|Where-Object {$_.properties.status -notin 'Failed','Completed'}).Count -or @($previous.value|Where-Object {$_.properties.runbook.name -eq 'ap202-once-b' -and $_.properties.status -eq 'Completed'}).Count -ne 1){throw 'prior session'}
if(@($previous.value|Where-Object {$_.properties.runbook.name -eq 'ap202-once' -and $_.properties.status -eq 'Failed'}).Count -ne 1){throw 'prior prestart'}
if([datetime]::UtcNow -lt $start.AddMinutes(-20)){throw 'too early'}
$null=Invoke-LabArm POST "$wf/triggers/manual/run" $logic @{}
Start-Sleep -Seconds 10
$run=(Invoke-LabArm GET "$wf/runs" $logic).value
if($run.Count -ne 1 -or $run[0].properties.status -ne 'Running' -or $run[0].properties.workflow.id -ine "$wf/versions/$($guard.properties.version)"){throw 'guard unready'}
$actions=(Invoke-LabArm GET "$($run[0].id)/actions" $logic).value
if(($actions|Where-Object name -eq 'InitialRead').properties.status -ne 'Succeeded' -or ($actions|Where-Object name -eq 'Watch').properties.status -ne 'Running'){throw 'observer'}
$job="$acct/jobs/$(New-TrgGuid "$campaign/$sch")"
$res=Invoke-LabArm PUT $job $ver @{properties=@{runbook=@{name=$Batch};parameters=@{}}}
if($res.properties.runbook.name -ne $Batch){throw 'not linked'}
@{stage='armed';utc=[datetime]::UtcNow.ToString('o');code_sha256=(Get-TrgHash $source);frequency='OneTime';status=$res.properties.status;not_before=$start.ToString($fmt);guard='Running';absolute_limit=$limit.AddMinutes(10).ToString($fmt)}|ConvertTo-Json -Compress -Depth 5
