param([Parameter(Mandatory)][ValidateSet("Check","Publish","Arm","Now")][string]$Action)
$ErrorActionPreference='Stop'
$priorGuard="hc"
$priorJob="hc-once-b"
. "$PSScriptRoot/../infra/control.ps1"
. "$PSScriptRoot/../control/review/region.ps1"
$here=(Resolve-Path "$PSScriptRoot/../gitops/extension").Path
. "$here/runq.ps1"
$acct="$root/providers/Microsoft.Automation/automationAccounts/aa-trg31-q1-19d3b7b"
$ver='2024-10-23';$logic='2019-05-01'
$Batch="hf-once"
$rb="$acct/runbooks/$Batch"
$wf="$root/providers/Microsoft.Logic/workflows/trg31-hc-guard"
$target="$root/providers/Microsoft.ContainerService/managedClusters/$aks"
$reg="$root/providers/Microsoft.ContainerRegistry/registries/$acr"
$labels=@{owner=$tags.owner;campaign=$campaign;qualification='hf';expiry=$tags.expiry}
if(!$Action -or [datetime]::UtcNow -gt ([datetime]'2026-12-31T12:00:00Z').ToUniversalTime()){throw "outside registration window"}
$pre=& "$PSScriptRoot/setup.ps1" -Apply:($Action -eq "Now") -CheckOnly:($Action -eq 'Check')|ConvertFrom-Json
if($pre.target -ne 'Stopped' -or $pre.storage_read -ne 2){throw 'staging'}
$start=([datetime]$pre.start).ToUniversalTime()
$limit=([datetime]$pre.limit).ToUniversalTime()
$fmt="yyyy-MM-ddTHH:mm:ssZ"
$net=& "$PSScriptRoot/../terraform/powercheck/inventory.ps1"|ConvertFrom-Json
if($net.discrepancy -or $net.power -ne 'Stopped'){throw 'network drift'}
$cl=Invoke-LabArm GET $target 2026-03-01
if((Get-TrgHash $cl.properties.resourceUID) -cne "91326d32e194cefeb1b8729295da2d84ebe3f88e5634ca247a77fa6c6c4ce1a5"){throw "cluster"}
$op=Invoke-LabArm GET "$target/operations/latest" 2026-03-01
if($op.status -ne "Succeeded" -or !$op.endTime -or ([datetime]$op.endTime).ToUniversalTime().AddMinutes(15) -gt $start){throw 'restart time'}
$q=Get-Q1Receipt result
if($q.n -ne 2 -or $q.sha -cne 'af1ffcd6a522aeb8f2c753f7f1be8b2440821891288c75fa146238866d50999b' -or !$q.doc.completed -or !$q.doc.restore){throw 'prior trial'}
$ex=Invoke-LabArm GET "$target/providers/Microsoft.KubernetesConfiguration/extensions/trg31-flux" 2025-03-01
if($ex.properties.currentVersion -ne '1.26.7' -or $ex.properties.provisioningState -ne 'Succeeded'){throw 'extension'}
$fl=Invoke-LabArm GET "$target/providers/Microsoft.KubernetesConfiguration/fluxConfigurations" 2025-04-01
if($fl.nextLink -or $fl.value.Count -ne 16 -or @($fl.value|Where-Object {$_.properties.scope -ne 'namespace' -or ($_.name -ne 'trg31-hc-read' -and $_.properties.complianceState -ne 'Compliant')}).Count){throw "configurations"}
$pin=($fl.value|Where-Object name -eq 'trg31-q1').properties
if($pin.namespace -ne 'trg-q1' -or $pin.ociRepository.url -cne "oci://$acr.azurecr.io/trg/q1-source" -or $pin.ociRepository.repositoryRef.digest -cne 'sha256:b5b1d2ab8fe9c15b9ebec5e5f29949898155c4aa82822e2bfefe2672a09eb2dd'){throw 'source'}
$images=[IO.File]::ReadAllText("$PSScriptRoot/../hc/images.json")|ConvertFrom-Json
$release=[IO.File]::ReadAllText("$PSScriptRoot/images.json")|ConvertFrom-Json
if($release.first -ne 1 -or $release.last -ne 1 -or $release.credit_420 -ne 0 -or
   $release.previous -cne $pre.previous -or $release.pilot.revision -cne '94b72d04437eb3f6ae45b2cf85ef1aff9601a7ee' -or
   $release.bundle.digest -cne 'sha256:0a6df258dde081c95c9ddba30d0d33be4383a36b6057e2f889699cbfefda25db' -or
   $release.pilot.digest -cne 'sha256:e3c750a1748769ba5b29eff0e0cda8d447a9a96d6ea9ec6732401cac14c3f827' -or
   $release.pins.operator_sha256 -cne '2746a57d4ed8881964cf5de03b09ce85d081656784e11b9aa6bac183a9d763a7'){throw 'HF digest'}
foreach($o in $release.bundle,$release.pilot){if($o.run -cnotmatch '^dd[0-9a-z]+$' -or $o.digest -cnotmatch '^sha256:[0-9a-f]{64}$'){throw 'build pin'}}
$driver=(Invoke-LabArm GET "$reg/runs/$($release.pilot.run)" 2019-06-01-preview).properties
$sourceRun=(Invoke-LabArm GET "$reg/runs/$($release.bundle.run)" 2019-06-01-preview).properties
foreach($build in $driver,$sourceRun){
 if($build.status -ne 'Succeeded' -or $build.outputImages.Count -ne 1){throw 'not built'}
}
if($driver.outputImages[0].repository -ne 'trg/hc-pilot' -or $sourceRun.outputImages[0].repository -ne 'trg/hc-bundle'){throw 'unexpected repository'}
$guard=Invoke-LabArm GET $wf $logic
$expectedGuardLimit=if($Action -eq 'Check'){([datetime]'2026-12-30T14:46:21Z').ToUniversalTime()}else{$limit}
if($guard.properties.parameters.target.value -ine $target -or $guard.properties.parameters.identity.value -ine "$root/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai-trg31-stop" -or
   ([datetime]$guard.properties.parameters.limit.value).ToUniversalTime() -ne $expectedGuardLimit){throw 'guard drift'}
function Canonical-Q1($node){
 if($node -is [System.Collections.IDictionary]){
   $r=[ordered]@{};foreach($k in ($node.Keys|Sort-Object)){$r[$k]=Canonical-Q1 $node[$k]};return $r
 }
 if($node -is [array]){return ,@($node|ForEach-Object {Canonical-Q1 $_})}
 $node
}
$actual=($guard.properties.definition|ConvertTo-Json -Compress -Depth 80)|ConvertFrom-Json -AsHashtable
$draft=[IO.File]::ReadAllText("$PSScriptRoot/../hc/guard.json")|ConvertFrom-Json -AsHashtable
if((Canonical-Q1 $actual|ConvertTo-Json -Compress -Depth 80) -cne (Canonical-Q1 $draft|ConvertTo-Json -Compress -Depth 80)){throw 'guard code'}
. "$PSScriptRoot/../hc/objects.ps1"
$recipe=@{Registry="$acr.azurecr.io";PilotDigest=$images.pilot.digest;Revision=$images.pilot.revision;Parameters=(Get-Q1Parameters);TenantId=$azsub.tenantId}
$previousLots=New-HCFluxObjects @recipe -First 2 -Last 4 -Until ([datetime]$pre.priorLimit).ToUniversalTime().ToString($fmt) -BundleDigest $images.bundle.digest
. "$PSScriptRoot/staging.ps1"
$done=& "$PSScriptRoot/../ap202/receipt.ps1"|ConvertFrom-Json
if($done.run -cne 'ap202' -or $done.open -ne 2 -or $done.sealed -ne 2 -or $done.sha -cnotmatch '^[a-f0-9]{64}$' -or $done.opening_sha -cnotmatch '^[a-f0-9]{64}$'){throw 'prior session unsealed'}
$prior=[ordered]@{opening=$done.opening_sha;result=$done.sha}
if($driver.outputImages[0].digest -cne $release.pilot.digest -or $sourceRun.outputImages[0].digest -cne $release.bundle.digest){throw 'ACR pin'}
$revision=$release.pilot.revision
$r=& "$PSScriptRoot/../h31/receipt.ps1"|ConvertFrom-Json
if($r.open -ne 2 -or $r.sealed -ne 2 -or $r.sha -cne $images.previous -or !$r.completed){throw 'H31 missing'}
$proof=& "$PSScriptRoot/../h31/review3.ps1" -Action Read|ConvertFrom-Json
if($proof.status -ne 'Completed' -or $proof.output.Count -ne 1 -or $proof.output[0].verdict -cne 'VERIFIED' -or $proof.output[0].verified_arms -ne 2 -or $proof.output[0].opening_sha -cne $r.opening_sha){throw 'H31 replay'}
$oldImages=Get-Content -Raw "$PSScriptRoot/../h31/images.json"|ConvertFrom-Json
. "$PSScriptRoot/../h31/objects.ps1"
$parent=New-H31FluxObjects -Registry "$acr.azurecr.io" -BundleDigest $oldImages.bundle.digest -PilotDigest $oldImages.pilot.digest -Revision $oldImages.pilot.revision -Parameters (Get-Q1Parameters) -TenantId $azsub.tenantId
$recipe.PilotDigest=$release.pilot.digest
$recipe.Revision=$release.pilot.revision
$lots=@(New-HCFluxObjects @recipe -First 1 -Last 1 -Until $limit.ToString($fmt) -BundleDigest $release.bundle.digest)
$partial=New-HCFluxObjects @recipe -First 1 -Last 1 -Until '2026-12-30T14:46:21Z' -BundleDigest $release.bundle.digest
$values=$partial.request.properties.kustomizations.collector.postBuild.substitute
foreach($k in @($values.Keys)){if($k -notin 'P5_IMAGE','REVISION','HC_UNTIL'){$values.Remove($k)}}
Assert-HFStaging -Inventory $fl -Registry "$acr.azurecr.io" -Previous $previousLots -Installed $partial
$repair=(Invoke-LabArm GET "$reg/runs/dd2a" 2019-06-01-preview).properties
if($repair.status -ne 'Succeeded' -or $repair.outputImages.Count -ne 1 -or $repair.outputImages[0].repository -cne 'trg/hc-bundle' -or
   $repair.outputImages[0].digest -cne 'sha256:9ae7ed8fc596b804d932796470006528bce310c53f4d52196fc3a1078d45508f'){throw 'reader artifact'}
$lots[0].request.properties.ociRepository.repositoryRef.digest=$repair.outputImages[0].digest
if ($lots[0].request.properties.kustomizations.collector.postBuild.substitute.Count -ne 9){throw 'incomplete bindings'}
$cfg=[ordered]@{first=[int]$pre.first;last=[int]$pre.last;previous=$pre.previous;previousBatchPin=$pre.previousBatchPin;h31=[ordered]@{uniform=$parent.uniform;adaptive=$parent.adaptive;request=$parent.request};target=$target;guard=$wf;guardVersion=[string]$guard.properties.version;start=$start.ToString($fmt);limit=$limit.ToString($fmt);stores=$twin;prior=$prior;previousLots=$previousLots;lots=$lots;registry="oci://$acr.azurecr.io"}
$enc=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($cfg|ConvertTo-Json -Compress -Depth 40)))
$source=[IO.File]::ReadAllText("$PSScriptRoot/resume.py").Replace('__ARM_BINDINGS__',$enc)
$uri="https://management.azure.com$rb/draft/content?api-version=$ver"
if($Action -eq 'Check'){@{preflight='read-only';start=$start.ToString($fmt);limit=$limit.ToString($fmt);at=[datetime]::UtcNow.ToString("o");status='staged'}|ConvertTo-Json -Compress;return}
if($Action -in "Publish","Now"){
 $check=Invoke-LabArm GET "$acct/runbooks" $ver
 if($check.nextLink){throw 'incomplete runbook list'}
 if($check.value.name -contains $Batch){
   $before=Invoke-LabArm GET $rb $ver
   $content=Invoke-WebRequest -Method GET -Headers $hdr -Uri "https://management.azure.com$rb/content?api-version=$ver" -MaximumRedirection 0
   $body=if($content.Content -is [byte[]]){[Text.Encoding]::UTF8.GetString($content.Content)}else{[string]$content.Content}
   if($Action -ne 'Now' -or $before.tags.campaign -cne $campaign -or $before.tags.qualification -cne 'hf' -or (Get-TrgHash ($body.Trim([char]0xfeff).Replace("`r",""))) -cne '252dd294a29bca8b6059bca1b30f738379cd6fdd69e38f456f336b9ba598c7bf'){throw 'runbook drift'}
 }else{
$def=@{location=$region;tags=$labels;properties=@{runbookType='Python';runtimeEnvironment='Python-3.10';description='One isolated HF control pair and immediate stop';logVerbose=$false;logProgress=$false;draft=@{inEdit=$true}}}
$created=Invoke-LabArm PUT $rb $ver $def
if($created.tags.campaign -cne $campaign){throw 'code ownership'}
 }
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

 if($Action -eq 'Publish'){@{stage='published';code_sha256=(Get-TrgHash $source)}|ConvertTo-Json -Compress;return}
}
$pub=Invoke-LabArm GET $rb $ver
if($pub.properties.state -ne 'Published' -or $pub.tags.campaign -cne $campaign){throw 'unknown code'}
$get=Invoke-WebRequest -Method GET -Headers $hdr -Uri "https://management.azure.com$rb/content?api-version=$ver" -MaximumRedirection 0 -SkipHttpErrorCheck
$str=if($get.Content -is [byte[]]){[Text.Encoding]::UTF8.GetString($get.Content)}else{[string]$get.Content}
if ($get.StatusCode -ne 200 -or $str.Trim([char]0xfeff).Replace("`r","").Trim() -cne $source.Trim()){throw 'published content mismatch'}
$sch="hf-20261230-d"
$jobs=Invoke-LabArm GET "$acct/jobSchedules" $ver
$expected=@('resume-q1-20261230/q1-once-v2','resume-q1-20261230-b/q1-once-v4','resume-q1-20261230-c/q1-once-v5','resume-q1-20261230-d/q1-once-v6','resume-q1-20261230-e/q1-once-v7','resume-q1-20261230-f/q1-once-v8','resume-q1-20261230-g/q1-once-v9','p2a01-20261230/p2a01-once','p2a02-20261230/p2a02-once')
if($jobs.nextLink -or $jobs.value.Count -ne 9 -or (Compare-Object $expected @($jobs.value|ForEach-Object {"$($_.properties.schedule.name)/$($_.properties.runbook.name)"}))){throw 'duplicate scheduler'}
$previous=Invoke-LabArm GET "$acct/jobs" $ver
if($previous.nextLink -or $previous.value.Count -ne 22 -or @($previous.value|Where-Object {$_.properties.status -notin 'Failed','Completed'}).Count -or @($previous.value|Where-Object {$_.properties.runbook.name -eq 'ap202-once-b' -and $_.properties.status -eq 'Completed'}).Count -ne 1){throw 'prior session'}
if(@($previous.value|Where-Object {$_.properties.runbook.name -eq 'ap202-once' -and $_.properties.status -eq 'Failed'}).Count -ne 1){throw 'prior prestart'}
if(@($previous.value|Where-Object {$_.properties.runbook.name -eq 'p5q-once' -and $_.properties.status -eq 'Failed'}).Count -ne 1){throw 'old job'}
if(@($previous.value|Where-Object {$_.properties.runbook.name -eq 'hq01-once' -and $_.properties.status -in 'Failed','Stopped'}).Count -ne 1){throw 'HQ01 active'}
if(@($previous.value|Where-Object {$_.properties.runbook.name -eq 'h31-once' -and $_.properties.status -eq 'Completed'}).Count -ne 1){throw 'H31 unfinished'}
if(@($previous.value|Where-Object {$_.properties.runbook.name -eq 'hc-once' -and $_.properties.status -eq 'Failed'}).Count -ne 1){throw 'unexpected initial HC state'}
if(@($previous.value|Where-Object {$_.properties.runbook.name -eq $priorJob -and $_.properties.status -eq 'Completed'}).Count -ne 1){throw 'previous batch unfinished'}
$old=Invoke-LabArm GET "$root/providers/Microsoft.Logic/workflows/trg31-$priorGuard-guard/runs" $logic
if($old.value.Count -ne 3 -or @($old.value|Where-Object {$_.properties.status -notin 'Succeeded','Cancelled','Canceled'}).Count){throw 'other guard'}
if([datetime]::UtcNow -lt $start.AddSeconds(-620)){throw 'too early'}
$null=Invoke-LabArm POST "$wf/triggers/manual/run" $logic @{}
Start-Sleep -Seconds 10
$all=(Invoke-LabArm GET "$wf/runs" $logic).value
if($all.Count -ne 4 -or @($all |Where-Object {$_.properties.status -in 'Succeeded','Cancelled','Canceled'}).Count -ne 3){throw 'guard overlap'}
$run=@($all|Where-Object {$_.properties.status -eq 'Running'})
if($run.Count -ne 1 -or $run[0].properties.status -ne 'Running' -or $run[0].properties.workflow.id -ine "$wf/versions/$($guard.properties.version)"){throw 'guard unready'}
$actions=(Invoke-LabArm GET "$($run[0].id)/actions" $logic).value
if(($actions|Where-Object name -eq 'InitialRead').properties.status -ne 'Succeeded' -or ($actions|Where-Object name -eq 'Watch').properties.status -ne 'Running'){throw 'observer'}
$job="$acct/jobs/$(New-TrgGuid "$campaign/$sch")"
$res=Invoke-LabArm PUT $job $ver @{properties=@{runbook=@{name=$Batch};parameters=@{}}}
if($res.properties.runbook.name -ne $Batch){throw 'not linked'}
@{stage='armed';utc=[datetime]::UtcNow.ToString('o');code_sha256=(Get-TrgHash $source);frequency='OneTime';status=$res.properties.status;not_before=$start.ToString($fmt);guard='Running';absolute_limit=$limit.ToString($fmt)}|ConvertTo-Json -Compress -Depth 5
