param([ValidateSet("Run","Read","Schedule","Receipt","Follow")][string]$Action="Read",[switch]$Second,[switch]$OCI,[switch]$Live,[switch]$Split)
if(($Split -and ($OCI -or $Second -or $Live)) -or ($OCI -and $Second) -or ($Live -and ($OCI -or $Second))){throw 'one window only'}
$Batch="trg-q1-audit-v2"
. "$PSScriptRoot/../../infra/control.ps1"
. "$PSScriptRoot/../../control/review/region.ps1"
$src=Split-Path -Parent $PSScriptRoot
Assert-LabGroup
$acct="$root/providers/Microsoft.Automation/automationAccounts/aa-trg31-archive-19d3b7b"
$ver='2024-10-23'
$a=Invoke-LabArm GET $acct $ver
if ($a.tags.campaign -cne $campaign -or $a.tags.owner -cne $tags.owner -or $a.location -cne $region -or !$a.identity.principalId -or !$a.properties.disableLocalAuth -or $a.properties.publicNetworkAccess -ne $false){throw 'identity or configuration'}
$rb="$acct/runbooks/$Batch"
$job="$acct/jobs/$(New-TrgGuid "$campaign/$Batch")"
if($Action -eq 'Read'){
 $all=Invoke-LabArm GET "$acct/jobs" $ver
 if($all.nextLink){throw 'partial list'}
 $cut=([datetime]'2026-12-30T05:18:00Z').ToUniversalTime()
 $liveStart=([datetime]'2026-12-30T06:53:00Z').ToUniversalTime()
 $newStart=([datetime]'2026-12-30T07:44:00Z').ToUniversalTime()
 $third=([datetime]'2026-12-30T06:09:00Z').ToUniversalTime()
 $items=@($all.value|Where-Object {
  $ts=([datetime]$_.properties.creationTime).ToUniversalTime()
  $_.properties.runbook.name -eq $Batch -and $(if($Split){$ts -ge $newStart}elseif($Live){$ts -ge $liveStart -and $ts -lt $newStart}elseif($OCI){$ts -ge $third -and $ts -lt $liveStart}elseif($Second){$ts -ge $cut -and $ts -lt $third}else{$ts -lt $cut})
 })
 if(!$items.Count){@{status='Waiting';output=@()}|ConvertTo-Json -Compress;return}
 if($items.Count -ne 1){throw 'duplicate'}
 $job=$items[0].id
 if(!$job.StartsWith("$acct/jobs/",[StringComparison]::OrdinalIgnoreCase)){throw 'unrelated'}
 $j=Invoke-LabArm GET $job $ver
 $r=Invoke-WebRequest -Method GET -Headers $hdr -Uri "https://management.azure.com$job/output?api-version=$ver" -MaximumRedirection 0 -SkipHttpErrorCheck
 $raw=if ($r.Content -is [byte[]]){[Text.Encoding]::UTF8.GetString($r.Content)}else{[string]$r.Content}
 $lines=@($raw -split "\n"|Where-Object {$_ -match '^Q1(REVIEW|ERROR) ' -and $_ -notmatch 'https?://|/subscriptions|authorization|token|Bearer '}|ForEach-Object {
     if($_ -match '^Q1REVIEW (\{.*\})\s*$'){$Matches[1]|ConvertFrom-Json}
     if($_ -match '^Q1ERROR ([a-z_]+) ([A-Za-z]+) ([0-9]+)\s*$'){@{error=$Matches[1];type=$Matches[2];code=$Matches[3]}}
 })
 @{status=$j.properties.status;end=$j.properties.endTime;output=$lines}|ConvertTo-Json -Compress -Depth 10
 return
}
if($Action -in @('Receipt','Follow')){
 $which=if($Split -and $Action -eq 'Receipt'){'q1-review-20261230-e'}elseif($Live -and $Action -eq 'Receipt'){'q1-review-20261230-d'}elseif($OCI -and $Action -eq 'Receipt'){'q1-review-20261230-c'}elseif($Second){'q1-review-20261230-b'}else{'q1-review-20261230'}
 $s=Invoke-LabArm GET "$acct/schedules/$which" $ver
 $q=Invoke-LabArm GET "$acct/jobSchedules/$(New-TrgGuid "$campaign/$which")" $ver
 $pub=Invoke-LabArm GET $rb $ver
 if($q.properties.schedule.name -cne $which -or $q.properties.runbook.name -cne $Batch -or $s.properties.frequency -ne 'OneTime' -or $pub.properties.state -ne 'Published'){throw 'binding'}
 $get=Invoke-WebRequest -Method GET -Headers $hdr -Uri "https://management.azure.com$rb/content?api-version=$ver" -MaximumRedirection 0 -SkipHttpErrorCheck
 $str=if($get.Content -is [byte[]]){[Text.Encoding]::UTF8.GetString($get.Content)}else{[string]$get.Content}
 $source=[IO.File]::ReadAllText("$PSScriptRoot/audit.py").Replace('__LAB_STORES__',($twin|ConvertTo-Json -Compress))
 if ($get.StatusCode -ne 200 -or $str.Trim([char]0xfeff).Replace("`r","").Trim() -cne $source.Trim()){throw 'published content mismatch'}
 if($Action -eq 'Follow'){
 if(!$Split -or [datetime]::UtcNow -gt ([datetime]'2026-12-30T07:15:00Z').ToUniversalTime() -or
   (Get-TrgHash $source) -cne 'd7caa00b8679e256364fdef26888be0c8705c1e4850a908f55f2c00e7fdd72d0'){throw 'time or source'}
 $safety=& "$PSScriptRoot/../cloud/status.ps1" |ConvertFrom-Json
 if($safety.guard -ne 'Running' -or $safety.jobs.Count -ne 0 -or $safety.power -ne 'Stopped'){throw 'guard'}
 $sch='q1-review-20261230-e'
 $lookup=Invoke-LabArm GET "$acct/schedules" $ver
 if($lookup.nextLink -or $lookup.value.name -contains $sch){throw 'duplicate schedule'}
 $item=Invoke-LabArm PUT "$acct/schedules/$sch" $ver @{properties=@{name=$sch;description='Two-copy TRG review without AKS';startTime='2026-12-30T07:45:00Z';frequency='OneTime';timeZone='UTC'}}
 if($item.properties.frequency -ne 'OneTime' -or !$item.properties.isEnabled){throw 'schedule'}
 $link=Invoke-LabArm PUT "$acct/jobSchedules/$(New-TrgGuid "$campaign/$sch")" $ver @{properties=@{schedule=@{name=$sch};runbook=@{name=$Batch};parameters=@{}}}
 if($link.properties.schedule.name -cne $sch -or $link.properties.runbook.name -cne $Batch){throw 'job not linked'}

 $s=$item
 }
 @{utc=[datetime]::UtcNow.ToString('o');code_sha256=(Get-TrgHash $source);schedule=$s.properties.startTime;enabled=$s.properties.isEnabled;frequency=$s.properties.frequency;scope='q1-only';action='read-only';published_checked=$true}|ConvertTo-Json -Compress
 return
}
if($Action -eq 'Schedule' -and [datetime]::UtcNow -gt ([datetime]'2026-12-30T04:08:00Z').ToUniversalTime()){throw 'schedule window'}
$old=Invoke-LabArm GET "$acct/runbooks" $ver
if ($old.nextLink -or $old.value.name -contains $Batch){throw 'duplicate name'}

$read="/subscriptions/$subid/providers/Microsoft.Authorization/roleDefinitions/2a2b9908-6ea1-4ae2-8e65-a410df84e7d1"
foreach($base in $twin){
 $scope="$root/providers/Microsoft.Storage/storageAccounts/$base/blobServices/default/containers/trg-qualification-01"
 $c=Invoke-LabArm GET $scope 2023-05-01
 if($c.properties.metadata.purpose -ne 'trgq1' -or $c.properties.publicAccess -ne 'None'){throw 'isolation'}
 $acl=Invoke-LabArm GET "$scope/providers/Microsoft.Authorization/roleAssignments" 2022-04-01
 if($acl.nextLink){throw 'partial list'}
 if(!@($acl.value|Where-Object {$_.properties.principalId -eq $a.identity.principalId -and $_.properties.roleDefinitionId -ieq $read -and $_.properties.scope -ieq $scope}).Count){
  Grant-TrgRole $scope $a.identity.principalId $read ServicePrincipal
 }
}
$source=[IO.File]::ReadAllText("$PSScriptRoot/audit.py").Replace('__LAB_STORES__',($twin|ConvertTo-Json -Compress))
$def=@{location=$region;tags=@{owner=$tags.owner;campaign=$campaign;qualification="q1";expiry=$tags.expiry};properties=@{runbookType='Python';runtimeEnvironment='Python-3.10';description='Read-only twin Q1 verification';logVerbose=$false;logProgress=$false;draft=@{inEdit=$true}}}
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
$get=Invoke-WebRequest -Method GET -Headers $hdr -Uri "https://management.azure.com$rb/content?api-version=$ver" -MaximumRedirection 0 -SkipHttpErrorCheck
$str=if($get.Content -is [byte[]]){[Text.Encoding]::UTF8.GetString($get.Content)}else{[string]$get.Content}
if ($get.StatusCode -ne 200 -or $str.Trim([char]0xfeff).Replace("`r","").Trim() -cne $source.Trim()){throw 'published content mismatch'}
if($Action -eq 'Schedule'){
 $sch="q1-review-20261230"
 $lookup=Invoke-LabArm GET "$acct/schedules" $ver
 if($lookup.nextLink -or $lookup.value.name -contains $sch){throw 'duplicate schedule'}
 $item=Invoke-LabArm PUT "$acct/schedules/$sch" $ver @{properties=@{name=$sch;description='Two-copy TRG review without AKS';startTime='2026-12-30T04:28:00Z';frequency='OneTime';timeZone='UTC'}}
 if($item.properties.frequency -ne 'OneTime' -or !$item.properties.isEnabled){throw 'schedule'}
 $link=Invoke-LabArm PUT "$acct/jobSchedules/$(New-TrgGuid "$campaign/$sch")" $ver @{properties=@{schedule=@{name=$sch};runbook=@{name=$Batch};parameters=@{}}}
 if($link.properties.schedule.name -cne $sch -or $link.properties.runbook.name -cne $Batch){throw 'job not linked'}
 @{utc=[datetime]::UtcNow.ToString('o');code_sha256=(Get-TrgHash $source);schedule=$item.properties.startTime;frequency=$item.properties.frequency;scope='q1-only';action='read-only'}|ConvertTo-Json -Compress
 return
}
$res=Invoke-LabArm PUT $job $ver @{properties=@{runbook=@{name=$Batch};parameters=@{}}}
"$Batch status "+$res.properties.status
