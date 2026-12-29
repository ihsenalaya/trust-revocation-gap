param([string]$Batch)
. "$PSScriptRoot/../infra/control.ps1"
$src=Split-Path -Parent $PSScriptRoot
Assert-LabGroup
$acct="$root/providers/Microsoft.Automation/automationAccounts/aa-trg31-archive-19d3b7b"
$ver='2024-10-23'
$job="$acct/jobs/$(New-TrgGuid "$campaign/$Batch")"
$t=Invoke-LabArm GET $job $ver
if($t.properties.runbook.name -ne $Batch){throw 'scope'}
$ob=Invoke-WebRequest -Headers $hdr -Uri "https://management.azure.com$job/output?api-version=$ver" -SkipHttpErrorCheck
$out=if ($ob.Content -is [byte[]]){[Text.Encoding]::UTF8.GetString($ob.Content)}else{$ob.Content}
$lines=@($out -split "\n"| Where-Object {$_ -match '^TRG_(RECEIPT |REFUSE |COPIES )'})
@{state=$t.properties.status;start=$t.properties.startTime;end=$t.properties.endTime;lines=$lines;length=$out.Length;http=[int]$ob.StatusCode}|ConvertTo-Json -Compress -Depth 7
