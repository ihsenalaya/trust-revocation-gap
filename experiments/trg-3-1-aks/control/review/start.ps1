param([ValidatePattern('^review-trg-[0-9]{2}$')][string]$Batch)
. "$PSScriptRoot/../../infra/control.ps1"
$src=(Resolve-Path "$PSScriptRoot/../..").Path
. "$src/control/review/region.ps1"
. "$src/control/review/projection.ps1"
. "$src/control/new/rights.ps1"
Assert-LabGroup
$acct="$root/providers/Microsoft.Automation/automationAccounts/aa-trg31-archive-19d3b7b"
$ver='2024-10-23'
$a=Invoke-LabArm GET $acct $ver
if ($a.tags.campaign -cne $campaign -or $a.tags.owner -cne $tags.owner -or $a.location -cne $region -or !$a.identity.principalId -or !$a.properties.disableLocalAuth -or $a.properties.publicNetworkAccess -ne $false){throw 'identity or configuration'}
$rb="$acct/runbooks/$Batch"
$job="$acct/jobs/$(New-TrgGuid "$campaign/$Batch")"
$old=Invoke-LabArm GET "$acct/runbooks" $ver
if ($old.nextLink -or $old.value.name -contains $Batch){throw 'duplicate name'}
$shared=[IO.File]::ReadAllText("$src/retire/seal.py").Replace('__SCOPE_FROM_FHIR__',$subid).Replace('__TARGETS__','[]')
$bundle=Get-TrgBundle
$body=ConvertTo-Json -InputObject $bundle -Depth 60 -Compress
if ($body -match '(?i)Bearer |eyJ[A-Za-z0-9_-]+\.|AccountKey=|[?&]sig='){throw 'suspect control input'}
$input64=[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($body))
$source=$shared.Substring(0,$shared.IndexOf("failed=0"))+[IO.File]::ReadAllText("$src/control/review/assess.py").Replace('__TRG_REVIEW_B64__',$input64)
$def=@{location=$region;tags=$tags;properties=@{runbookType='Python';runtimeEnvironment='Python-3.10';description='Read-only TRG regional and budget assessment. Never admits compute.';logVerbose=$false;logProgress=$false;draft=@{inEdit=$true}}}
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
$res=Invoke-LabArm PUT $job $ver @{properties=@{runbook=@{name=$Batch};parameters=@{}}}
"$Batch status "+$res.properties.status
