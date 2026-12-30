param([Parameter(Mandatory)][ValidateSet("Now","Publish","Arm")][string]$Action,
 [Parameter(Mandatory)][ValidateSet(5,20,35,50)][int]$From,
 [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{64}$')][string]$PreviousCode)
$ErrorActionPreference='Stop'
$segment='r'+$From.ToString('00')
$priorGuard='hc'
$priorJob='hf-once'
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
$labels=@{owner=$tags.owner;campaign=$campaign;qualification='hd';expiry=$tags.expiry}
if(!$Action -or [datetime]::UtcNow -gt ([datetime]'2026-12-31T12:00:00Z').ToUniversalTime()){throw "outside registration window"}
$pre=& "$PSScriptRoot/setup.ps1" -From $From -Apply:($Action -eq "Now")|ConvertFrom-Json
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
if($fl.nextLink -or $fl.value.Count -ne 16 -or @($fl.value|Where-Object {$_.properties.scope -ne 'namespace' -or $_.properties.complianceState -ne 'Compliant'}).Count){throw "configurations"}
$pin=($fl.value|Where-Object name -eq 'trg31-q1').properties
if($pin.namespace -ne 'trg-q1' -or $pin.ociRepository.url -cne "oci://$acr.azurecr.io/trg/q1-source" -or $pin.ociRepository.repositoryRef.digest -cne 'sha256:b5b1d2ab8fe9c15b9ebec5e5f29949898155c4aa82822e2bfefe2672a09eb2dd'){throw 'source'}
$images=[IO.File]::ReadAllText("$PSScriptRoot/../hc/images.json")|ConvertFrom-Json
$release=[IO.File]::ReadAllText("$PSScriptRoot/images.json")|ConvertFrom-Json
if($release.render.arms -ne 112 -or $release.render.first -ne 5 -or $release.render.last -ne 60 -or
   $release.pilot.revision -cne 'daa394cef165d4a6845ca2fd52baa6865ac00919' -or $release.pilot.digest -cne 'sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824' -or
   $release.pins.operator_sha256 -cne '2746a57d4ed8881964cf5de03b09ce85d081656784e11b9aa6bac183a9d763a7' -or
   $release.bundle.digest -cne 'sha256:20dabcb9998667057c48dc3d98183943740804b36f6c6938c9f883f8120a4957'){throw 'HD digest'}
foreach($o in $release.bundle,$release.pilot){if($o.run -cnotmatch '^dd[0-9a-z]+$' -or $o.digest -cnotmatch '^sha256:[0-9a-f]{64}$'){throw 'build pin'}}
$driver=(Invoke-LabArm GET "$reg/runs/$($release.pilot.run)" 2019-06-01-preview).properties
$sourceRun=(Invoke-LabArm GET "$reg/runs/$($release.bundle.run)" 2019-06-01-preview).properties
foreach($build in $driver,$sourceRun){
 if($build.status -ne 'Succeeded' -or $build.outputImages.Count -ne 1){throw 'not built'}
}
if($driver.outputImages[0].repository -ne 'trg/hc-pilot' -or $sourceRun.outputImages[0].repository -ne 'trg/hc-bundle'){throw 'unexpected repository'}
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
$draft=[IO.File]::ReadAllText("$PSScriptRoot/../hd/guard.json")|ConvertFrom-Json -AsHashtable
if((Canonical-Q1 $actual|ConvertTo-Json -Compress -Depth 80) -cne (Canonical-Q1 $draft|ConvertTo-Json -Compress -Depth 80)){throw 'guard code'}
. "$PSScriptRoot/../hc/objects.ps1"
$recipe=@{Registry="$acr.azurecr.io";PilotDigest=$release.pilot.digest;Revision=$release.pilot.revision;Parameters=(Get-Q1Parameters);TenantId=$azsub.tenantId}

if($From -eq 5){
 $hf=Get-Content -Raw "$PSScriptRoot/../hf/images.json" | ConvertFrom-Json
 $priorRecipe=$recipe.Clone()
 $priorRecipe.PilotDigest=$hf.pilot.digest
 $priorRecipe.Revision=$hf.pilot.revision
 $previousLots=New-HCFluxObjects @priorRecipe -First 1 -Last 1 -Until ([datetime]$pre.hf.until).ToUniversalTime().ToString($fmt) -BundleDigest $hf.bundle.digest
 $previousLots.request.properties.ociRepository.repositoryRef.digest='sha256:9ae7ed8fc596b804d932796470006528bce310c53f4d52196fc3a1078d45508f'
 . "$PSScriptRoot/../hf/staging.ps1"
 Assert-HFStaging -Inventory $fl -Registry "$acr.azurecr.io" -Previous $previousLots -Installed $previousLots
 $rp=($fl.value|Where-Object name -ceq "trg31-hc-read").properties
 if($rp.provisioningState -ne 'Succeeded' -or $rp.sourceSyncedCommitId -cne 'sha256:9ae7ed8fc596b804d932796470006528bce310c53f4d52196fc3a1078d45508f'){throw 'previous reader'} 
}else{
 $previousLots=New-HCFluxObjects @recipe -First ($From-3) -Last ($From-1) -Until ([datetime]$pre.priorLimit).ToUniversalTime().ToString($fmt) -BundleDigest $release.bundle.digest
 # Check the only new substitution against the previous signed receipt and
 # validate the remaining structure with the original HC checker, on a copy.
 $copy=$fl|ConvertTo-Json -Compress -Depth 80 |ConvertFrom-Json
 $sub=($copy.value | Where-Object name -ceq "trg31-hc-read").properties.kustomizations.collector.postBuild.substitute
 if($sub.HC_PREVIOUS_SHA256 -cne $pre.previousBatchPin){throw 'previous substitution mismatch'}
 $sub.PSObject.Properties.Remove('HC_PREVIOUS_SHA256')
 Assert-HCFluxInventory -Inventory $copy -Registry "$acr.azurecr.io" -Previous $previousLots
 $previousLots.request.properties.kustomizations.collector.postBuild.substitute['HC_PREVIOUS_SHA256']=$pre.previousBatchPin
}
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
$lots=@(for ($i=$From; $i -le $pre.last; $i+=3){
 $last=[Math]::Min(60,$i+2)
 $p=@($release.lots|Where-Object {$_.first -eq $i -and $_.last -eq $last})
 if ($p.Count -ne 1 -or $p[0].spec -cnotmatch '^[a-f0-9]{64}$' -or ($p[0].pairs.rank -join ',') -cne (($i..$last) -join ',')){throw 'unexpected batch'}
 $lot=New-HCFluxObjects @recipe -First $i -Last $last -Until $limit.ToString($fmt) -BundleDigest $release.bundle.digest
 $lot.request.properties.kustomizations.collector.postBuild.substitute['HC_PREVIOUS_SHA256']='__PREVIOUS__'
 $lot
})
$pre.hf.until=([datetime]$pre.hf.until).ToUniversalTime().ToString($fmt)
$cfg=[ordered]@{history=@($pre.history);hf=$pre.hf;first=[int]$pre.first;last=[int]$pre.last;previous=$pre.previous;previousBatchPin=$pre.previousBatchPin;h31=[ordered]@{uniform=$parent.uniform;adaptive=$parent.adaptive;request=$parent.request};target=$target;guard=$wf;guardVersion=[string]$guard.properties.version;start=$start.ToString($fmt);limit=$limit.ToString($fmt);stores=$twin;prior=$prior;previousLots=$previousLots;lots=$lots;registry="oci://$acr.azurecr.io"}
$enc=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($cfg|ConvertTo-Json -Compress -Depth 40)))
$source=[IO.File]::ReadAllText("$PSScriptRoot/session.py").Replace('__ARM_BINDINGS__',$enc)
$uri="https://management.azure.com$rb/draft/content?api-version=$ver"
if($Action -in "Publish","Now"){
 $before=Invoke-LabArm GET $rb $ver
 if($before.tags.campaign -cne $campaign -or $before.tags.qualification -cne 'hf' -or $before.properties.state -cne 'Published'){throw 'runbook identity'}
 $priorText=Invoke-WebRequest -Method GET -Headers $hdr -Uri "https://management.azure.com$rb/content?api-version=$ver" -MaximumRedirection 0
 $priorBody=if($priorText.Content -is [byte[]]){[Text.Encoding]::UTF8.GetString($priorText.Content)}else{[string]$priorText.Content}
 $priorBody=$priorBody.Trim([char]0xfeff).Replace("`r","")
 if((Get-TrgHash $priorBody) -cne $PreviousCode -and (Get-TrgHash ($priorBody.TrimEnd()+"`n")) -cne $PreviousCode){throw 'unexpected automation'}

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

 if($Action -eq 'Publish'){@{stage='published';code_sha256=(Get-TrgHash $source);git=$revision}|ConvertTo-Json -Compress;return}
}
$pub=Invoke-LabArm GET $rb $ver
if($pub.properties.state -ne 'Published' -or $pub.tags.campaign -cne $campaign){throw 'unknown code'}
$get=Invoke-WebRequest -Method GET -Headers $hdr -Uri "https://management.azure.com$rb/content?api-version=$ver" -MaximumRedirection 0 -SkipHttpErrorCheck
$str=if($get.Content -is [byte[]]){[Text.Encoding]::UTF8.GetString($get.Content)}else{[string]$get.Content}
if ($get.StatusCode -ne 200 -or $str.Trim([char]0xfeff).Replace("`r","").Trim() -cne $source.Trim()){throw 'published content mismatch'}
$sch="hg-$segment-20261230"
$jobs=Invoke-LabArm GET "$acct/jobSchedules" $ver
$expected=@('resume-q1-20261230/q1-once-v2','resume-q1-20261230-b/q1-once-v4','resume-q1-20261230-c/q1-once-v5','resume-q1-20261230-d/q1-once-v6','resume-q1-20261230-e/q1-once-v7','resume-q1-20261230-f/q1-once-v8','resume-q1-20261230-g/q1-once-v9','p2a01-20261230/p2a01-once','p2a02-20261230/p2a02-once')
if($jobs.nextLink -or $jobs.value.Count -ne 9 -or (Compare-Object $expected @($jobs.value|ForEach-Object {"$($_.properties.schedule.name)/$($_.properties.runbook.name)"}))){throw 'duplicate scheduler'}
$previous=Invoke-LabArm GET "$acct/jobs" $ver
if($previous.nextLink -or $previous.value.Count -ne (23+[int](($From-5)/15)) -or @($previous.value|Where-Object {$_.properties.status -notin 'Failed','Completed'}).Count -or @($previous.value|Where-Object {$_.properties.runbook.name -eq 'ap202-once-b' -and $_.properties.status -eq 'Completed'}).Count -ne 1){throw 'prior session'}
if(@($previous.value|Where-Object {$_.properties.runbook.name -eq 'ap202-once' -and $_.properties.status -eq 'Failed'}).Count -ne 1){throw 'prior prestart'}
if(@($previous.value|Where-Object {$_.properties.runbook.name -eq 'p5q-once' -and $_.properties.status -eq 'Failed'}).Count -ne 1){throw 'old job'}
if(@($previous.value|Where-Object {$_.properties.runbook.name -eq 'hq01-once' -and $_.properties.status -in 'Failed','Stopped'}).Count -ne 1){throw 'HQ01 active'}
if(@($previous.value|Where-Object {$_.properties.runbook.name -eq 'h31-once' -and $_.properties.status -eq 'Completed'}).Count -ne 1){throw 'H31 unfinished'}
if(@($previous.value|Where-Object {$_.properties.runbook.name -eq 'hc-once' -and $_.properties.status -eq 'Failed'}).Count -ne 1){throw 'unexpected initial HC state'}
if(@($previous.value|Where-Object {$_.properties.runbook.name -eq $priorJob -and $_.properties.status -eq 'Completed'}).Count -ne (1+[int](($From-5)/15))){throw 'previous batch unfinished'}
$old=Invoke-LabArm GET "$root/providers/Microsoft.Logic/workflows/trg31-$priorGuard-guard/runs" $logic
if($old.nextLink -or $old.value.Count -ne $pre.history.Count -or @($old.value|Where-Object {$_.properties.status -notin 'Cancelled','Canceled','Succeeded'}).Count){throw 'other guard'}
if([datetime]::UtcNow -lt $start.AddSeconds(-620)){throw 'too early'}
$null=Invoke-LabArm POST "$wf/triggers/manual/run" $logic @{}
Start-Sleep -Seconds 10
$all=(Invoke-LabArm GET "$wf/runs" $logic).value
if($all.Count -ne 1+$pre.history.Count){throw 'unexpected observer'}
$run=@($all|Where-Object {$_.properties.status -eq 'Running'})
if($run.Count -ne 1 -or $run[0].properties.status -ne 'Running' -or $run[0].properties.workflow.id -ine "$wf/versions/$($guard.properties.version)"){throw 'guard unready'}
$actions=(Invoke-LabArm GET "$($run[0].id)/actions" $logic).value
if(($actions|Where-Object name -eq 'InitialRead').properties.status -ne 'Succeeded' -or ($actions|Where-Object name -eq 'Watch').properties.status -ne 'Running'){throw 'observer'}
$job="$acct/jobs/$(New-TrgGuid "$campaign/$sch")"
$res=Invoke-LabArm PUT $job $ver @{properties=@{runbook=@{name=$Batch};parameters=@{}}}
if($res.properties.runbook.name -ne $Batch){throw 'not linked'}
@{stage='armed';guard_version=[string]$guard.properties.version;utc=[datetime]::UtcNow.ToString('o');code_sha256=(Get-TrgHash $source);frequency='OneTime';status=$res.properties.status;not_before=$start.ToString($fmt);guard='Running';absolute_limit=$limit.ToString($fmt)}|ConvertTo-Json -Compress -Depth 5
