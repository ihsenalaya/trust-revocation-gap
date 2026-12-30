# A stopped AKS and the exact still-active, previously armed guard are required.
param([ValidateSet("b","c","d")][string]$Revision="b")
$ErrorActionPreference='Stop'
. "$PSScriptRoot/../infra/control.ps1"
. "$PSScriptRoot/../control/review/region.ps1"
$here=(Resolve-Path "$PSScriptRoot/../gitops/extension").Path
. "$here/runq.ps1"
$acct="$root/providers/Microsoft.Automation/automationAccounts/aa-trg31-q1-19d3b7b"
$ver='2024-10-23';$logic='2019-05-01'
$Batch="hc-once-$Revision"
$rb="$acct/runbooks/$Batch"
$wf="$root/providers/Microsoft.Logic/workflows/trg31-hc-guard"
$target="$root/providers/Microsoft.ContainerService/managedClusters/$aks"
$reg="$root/providers/Microsoft.ContainerRegistry/registries/$acr"
$labels=@{owner=$tags.owner;campaign=$campaign;qualification='hc';expiry=$tags.expiry}
$frozen=Get-Content -Raw "$PSScriptRoot/../hc/publication.json"|ConvertFrom-Json
$start=([datetime]$frozen.setup.start).ToUniversalTime()
$limit=([datetime]$frozen.setup.limit).ToUniversalTime()
if([datetime]::UtcNow -gt $start.AddSeconds(90)){throw 'registration expired'}
$fmt="yyyy-MM-ddTHH:mm:ssZ"
$state=& "$PSScriptRoot/../hc/receipt.ps1"|ConvertFrom-Json
if($state.ranks.Count -ne 3 -or @($state.ranks|Where-Object {$_.open -or $_.sealed}).Count){throw "non vacant"}
$cl=Invoke-LabArm GET $target 2026-03-01
if((Get-TrgHash $cl.properties.resourceUID) -cne "91326d32e194cefeb1b8729295da2d84ebe3f88e5634ca247a77fa6c6c4ce1a5"){throw "cluster"}
$op=Invoke-LabArm GET "$target/operations/latest" 2026-03-01
if($op.status -ne "Succeeded" -or !$op.endTime -or ([datetime]$op.endTime).ToUniversalTime().AddMinutes(30) -gt $start){throw 'restart time'}
if($cl.properties.powerState.code -cne 'Stopped' -or $cl.properties.provisioningState -cne 'Succeeded' -or $cl.tags.campaign -cne $campaign -or $cl.tags.qualification -cne 'power-only-v1'){throw 'target'}
$images=[IO.File]::ReadAllText("$PSScriptRoot/../hc/images.json")|ConvertFrom-Json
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
$draft=[IO.File]::ReadAllText("$PSScriptRoot/../hc/guard.json")|ConvertFrom-Json -AsHashtable
if((Canonical-Q1 $actual|ConvertTo-Json -Compress -Depth 80) -cne (Canonical-Q1 $draft|ConvertTo-Json -Compress -Depth 80)){throw 'guard code'}
$revisionCode=$images.pilot.revision
$parent=Invoke-WebRequest -Method GET -Headers $hdr -Uri "https://management.azure.com$acct/runbooks/hc-once/content?api-version=$ver" -MaximumRedirection 0
$old=if($parent.Content -is [byte[]]){[Text.Encoding]::UTF8.GetString($parent.Content)}else{[string]$parent.Content}
$old=$old.Trim([char]0xfeff).Replace("`r","").Trim()
if((Get-TrgHash ($old+"`n")) -cne $frozen.published.code_sha256 -and (Get-TrgHash $old) -cne $frozen.published.code_sha256){throw 'unexpected original bytes'}
if($old -cnotmatch 'C=json.loads\(base64.b64decode\("([A-Za-z0-9+/=]+)"\)\)'){throw "bindings"}
$enc=$Matches[1]
$orig=[IO.File]::ReadAllText("$PSScriptRoot/../hc/session.py").Replace('__ARM_BINDINGS__',$enc)
if($orig.Trim() -cne $old){throw 'unexpected job template'}
$source=[IO.File]::ReadAllText("$PSScriptRoot/session-$Revision.py").Replace('__ARM_BINDINGS__',$enc)
$priorRuns=Invoke-LabArm GET "$acct/jobs" $ver
$expectedCount=18+([int][char]$Revision - 98)
if($priorRuns.nextLink -or $priorRuns.value.Count -ne $expectedCount -or @($priorRuns.value | Where-Object {$_.properties.status -notin 'Failed','Completed'}).Count){throw "concurrency"}
$earlier=@($priorRuns.value | Where-Object {$_.properties.runbook.name -match '^hc-once(-[bcd])?$'})
if($earlier.Count -ne $expectedCount-17 -or @($earlier|Where-Object {$_.properties.status -ne 'Failed'}).Count){throw "not a prestart failure"}
$g=(Invoke-LabArm GET "$wf/runs" $logic).value
if($g.Count -ne 1 -or $g[0].properties.status -ne 'Running' -or $g[0].properties.workflow.id -ine "$wf/versions/$($guard.properties.version)"){throw 'guard unready'}
$uri="https://management.azure.com$rb/draft/content?api-version=$ver"

 $check=Invoke-LabArm GET "$acct/runbooks" $ver
 if($check.nextLink -or $check.value.name -contains $Batch){throw 'already published'}
$def=@{location=$region;tags=$labels;properties=@{runbookType='Python';runtimeEnvironment='Python-3.10';description='One bounded AKS TRG 3.1 P5 continuation and immediate stop';logVerbose=$false;logProgress=$false;draft=@{inEdit=$true}}}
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

$pub=Invoke-LabArm GET $rb $ver
if($pub.properties.state -ne 'Published' -or $pub.tags.campaign -cne $campaign){throw 'unknown code'}
$get=Invoke-WebRequest -Method GET -Headers $hdr -Uri "https://management.azure.com$rb/content?api-version=$ver" -MaximumRedirection 0 -SkipHttpErrorCheck
$str=if($get.Content -is [byte[]]){[Text.Encoding]::UTF8.GetString($get.Content)}else{[string]$get.Content}
if ($get.StatusCode -ne 200 -or $str.Trim([char]0xfeff).Replace("`r","").Trim() -cne $source.Trim()){throw 'published content mismatch'}
$sch="hc-20261230-$Revision"
$jobs=Invoke-LabArm GET "$acct/jobSchedules" $ver
$expected=@('resume-q1-20261230/q1-once-v2','resume-q1-20261230-b/q1-once-v4','resume-q1-20261230-c/q1-once-v5','resume-q1-20261230-d/q1-once-v6','resume-q1-20261230-e/q1-once-v7','resume-q1-20261230-f/q1-once-v8','resume-q1-20261230-g/q1-once-v9','p2a01-20261230/p2a01-once','p2a02-20261230/p2a02-once')
if($jobs.nextLink -or $jobs.value.Count -ne 9 -or (Compare-Object $expected @($jobs.value|ForEach-Object {"$($_.properties.schedule.name)/$($_.properties.runbook.name)"}))){throw 'duplicate scheduler'}
$previous=Invoke-LabArm GET "$acct/jobs" $ver
if($previous.nextLink -or $previous.value.Count -ne $expectedCount -or @($previous.value|Where-Object {$_.properties.status -notin 'Failed','Completed'}).Count -or @($previous.value|Where-Object {$_.properties.runbook.name -eq 'ap202-once-b' -and $_.properties.status -eq 'Completed'}).Count -ne 1){throw 'prior session'}
if(@($previous.value|Where-Object {$_.properties.runbook.name -eq 'ap202-once' -and $_.properties.status -eq 'Failed'}).Count -ne 1){throw 'prior prestart'}
if(@($previous.value|Where-Object {$_.properties.runbook.name -eq 'p5q-once' -and $_.properties.status -eq 'Failed'}).Count -ne 1){throw 'old job'}
if(@($previous.value|Where-Object {$_.properties.runbook.name -eq 'hq01-once' -and $_.properties.status -in 'Failed','Stopped'}).Count -ne 1){throw 'HQ01 active'}
if(@($previous.value|Where-Object {$_.properties.runbook.name -eq 'h31-once' -and $_.properties.status -eq 'Completed'}).Count -ne 1){throw 'H31 unfinished'}
$old=Invoke-LabArm GET "$root/providers/Microsoft.Logic/workflows/trg31-h31-guard/runs" $logic
if($old.value.Count -ne 1 -or $old.value[0].properties.status -ne 'Succeeded'){throw 'other guard'}
if([datetime]::UtcNow -lt $start.AddSeconds(-620)){throw 'too early'}
$run=(Invoke-LabArm GET "$wf/runs" $logic).value
if($run.Count -ne 1 -or $run[0].properties.status -ne 'Running' -or $run[0].properties.workflow.id -ine "$wf/versions/$($guard.properties.version)"){throw 'guard unready'}
$actions=(Invoke-LabArm GET "$($run[0].id)/actions" $logic).value
if(($actions|Where-Object name -eq 'InitialRead').properties.status -ne 'Succeeded' -or ($actions|Where-Object name -eq 'Watch').properties.status -ne 'Running'){throw 'observer'}
$job="$acct/jobs/$(New-TrgGuid "$campaign/$sch")"
$res=Invoke-LabArm PUT $job $ver @{properties=@{runbook=@{name=$Batch};parameters=@{}}}
if($res.properties.runbook.name -ne $Batch){throw 'not linked'}
@{stage='armed';utc=[datetime]::UtcNow.ToString('o');code_sha256=(Get-TrgHash $source);frequency='OneTime';status=$res.properties.status;not_before=$start.ToString($fmt);guard='Running';absolute_limit=$limit.ToString($fmt)}|ConvertTo-Json -Compress -Depth 5
