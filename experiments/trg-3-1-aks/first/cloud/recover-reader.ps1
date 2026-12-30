. "$PSScriptRoot/../../infra/control.ps1"
. "$PSScriptRoot/../../control/review/region.ps1"
$here=(Resolve-Path "$PSScriptRoot/../../gitops/extension").Path
. "$here/runq.ps1"
$acct="$root/providers/Microsoft.Automation/automationAccounts/aa-trg31-q1-19d3b7b"
$ver='2024-10-23';$logic='2019-05-01'
$Batch='q1-once-v8b'
$rb="$acct/runbooks/$Batch"
$wf="$root/providers/Microsoft.Logic/workflows/trg31-q1-guard-06"
$target="$root/providers/Microsoft.ContainerService/managedClusters/$aks"
$reg="$root/providers/Microsoft.ContainerRegistry/registries/$acr"
$labels=@{owner=$tags.owner;campaign=$campaign;qualification='q1-only';expiry=$tags.expiry}

if([datetime]::UtcNow -gt ([datetime]'2026-12-30T06:29:00Z').ToUniversalTime()){throw "time"}
$lab=Invoke-LabArm GET $target 2026-03-01
if($lab.properties.powerState.code -ne 'Stopped' -or $lab.properties.provisioningState -ne 'Succeeded' -or $lab.tags.campaign -cne $campaign){throw 'cluster'}
$watch=(Invoke-LabArm GET "$wf/runs" $logic).value
if($watch.Count -ne 1 -or $watch[0].properties.status -ne 'Running'){throw 'guard'}
$priorJobs=Invoke-LabArm GET "$acct/jobs" $ver
$prior=@($priorJobs.value|Where-Object {$_.properties.runbook.name -eq 'q1-once-v8'})
if($priorJobs.nextLink -or $prior.Count -ne 1 -or $priorJobs.value.Count -ne 6 -or @($priorJobs.value|Where-Object {$_.properties.status -ne 'Failed'}).Count){throw "prior"}
$oldJob=$prior[0].id
$log=Invoke-WebRequest -Method GET -Headers $hdr -Uri "https://management.azure.com$oldJob/output?api-version=$ver" -MaximumRedirection 0
$text=if($log.Content -is [byte[]]){[Text.Encoding]::UTF8.GetString($log.Content)}else{[string]$log.Content}
if($text -notmatch '"reason":"suffix"' -or $text -match '"step":"start"'){throw 'not expected halt'}
$priorBook="$acct/runbooks/q1-once-v8"
$get=Invoke-WebRequest -Method GET -Headers $hdr -Uri "https://management.azure.com$priorBook/content?api-version=$ver" -MaximumRedirection 0
$old=if($get.Content -is [byte[]]){[Text.Encoding]::UTF8.GetString($get.Content)}else{[string]$get.Content}
if((Get-TrgHash ($old.Trim([char]0xfeff).Replace("`r","").Trim()+"`n")) -cne '3b4d239d67787736eda28a5a7c4bd5610c1c5d07ac2971c8bfb48b61b2985447'){throw 'pin'}
$enc=[regex]::Match($old,'b64decode\("([A-Za-z0-9+/=]+)"\)').Groups[1].Value
if(!$enc){throw 'bindings'}
if((Get-Q1Receipt opening).n -or (Get-Q1Receipt result).n){throw 'prior measurement'}
$source=[IO.File]::ReadAllText("$PSScriptRoot/session.py").Replace('__ARM_BINDINGS__',$enc)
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

$pub=Invoke-LabArm GET $rb $ver
if($pub.properties.state -ne 'Published' -or $pub.tags.campaign -cne $campaign){throw 'unknown code'}
$get=Invoke-WebRequest -Method GET -Headers $hdr -Uri "https://management.azure.com$rb/content?api-version=$ver" -MaximumRedirection 0 -SkipHttpErrorCheck
$str=if($get.Content -is [byte[]]){[Text.Encoding]::UTF8.GetString($get.Content)}else{[string]$get.Content}
if ($get.StatusCode -ne 200 -or $str.Trim([char]0xfeff).Replace("`r","").Trim() -cne $source.Trim()){throw 'published content mismatch'}

if([datetime]::UtcNow -gt ([datetime]'2026-12-30T06:29:30Z').ToUniversalTime()){throw "time"}
$run=Invoke-LabArm PUT "$acct/jobs/$(New-TrgGuid "$campaign/$Batch")" $ver @{properties=@{runbook=@{name=$Batch};parameters=@{}}}
@{at=[datetime]::UtcNow.ToString('o');code_sha256=(Get-TrgHash $source);scope='same window';job=$run.properties.status}|ConvertTo-Json -Compress
