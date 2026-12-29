param([ValidatePattern('^seal-trg-[0-9]{2}$')][string]$Batch,[ValidatePattern('^aci-trg31-[a-z0-9-]+$')][string[]]$Names)
. "$PSScriptRoot/../infra/control.ps1"
$src=Split-Path -Parent $PSScriptRoot
Assert-LabGroup
$acct="$root/providers/Microsoft.Automation/automationAccounts/aa-trg31-archive-19d3b7b"
$ver='2024-10-23'
$a=Invoke-LabArm GET $acct $ver
if ($a.tags.campaign -cne $campaign -or $a.tags.owner -cne $tags.owner -or $a.location -cne $region -or !$a.identity.principalId -or !$a.properties.disableLocalAuth -or $a.properties.publicNetworkAccess -ne $false){throw 'identity or configuration'}
$rb="$acct/runbooks/$Batch"
$job="$acct/jobs/$(New-TrgGuid "$campaign/$Batch")"
$old=Invoke-LabArm GET "$acct/runbooks" $ver
if ($old.nextLink -or $old.value.name -contains $Batch){throw 'duplicate name'}
$pin=[IO.File]::ReadAllText("$src/evidence/power.json") |ConvertFrom-Json
$jobs=@($pin.aci |Where-Object {!$Names -or $_.name -in $Names})
if (!$jobs.Count -or ($Names -and $Names.Count -ne $jobs.Count)){throw 'scope'}
foreach($j in $jobs){if($j.process -ne 'Terminated' -or $j.name -notmatch '^aci-trg31-[a-z0-9-]+$' -or $j.state -notin @('Failed','Succeeded','Stopped')){throw 'unsafe'}}
$wanted=ConvertTo-Json -InputObject $jobs -Depth 10 -Compress
if ($wanted -match "[^a-zA-Z0-9,_:+\-.""{}\[\]]"){throw 'unsafe identity'}
$source=[IO.File]::ReadAllText("$src/retire/seal.py").Replace('__SCOPE_FROM_FHIR__',$subid).Replace('__TARGETS__',("json.loads('"+$wanted+"')"))
$def=@{location=$region;tags=$tags;properties=@{runbookType='Python';runtimeEnvironment='Python-3.10';description='Archive the approved terminal jobs only';logVerbose=$false;logProgress=$false;draft=@{inEdit=$true}}}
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
"$Batch status "+$res.properties.status+" groups "+$jobs.Count
