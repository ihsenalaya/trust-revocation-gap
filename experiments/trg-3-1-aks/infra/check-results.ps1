param([ValidatePattern('^[a-z0-9]+$')]$Run)
. "$PSScriptRoot/control.ps1"
Assert-LabGroup
$reg="$root/providers/Microsoft.ContainerRegistry/registries/$acr"
$t=Invoke-LabArm GET "$reg/runs/$Run" 2019-06-01-preview
$t.properties|Select-Object runId,status,startTime,finishTime
if ($t.properties.status -in @('Failed','Succeeded','Error','Canceled','Timeout')){
 $logurl=(Invoke-LabArm POST "$reg/runs/$Run/listLogSasUrl" 2019-06-01-preview).logLink
 if(([uri]$logurl).Scheme -ne 'https' -or !([uri]$logurl).Host.EndsWith('.blob.core.windows.net')){throw 'log endpoint'}
 $bytes=(Invoke-WebRequest -Uri $logurl -MaximumRedirection 0).Content
 if($bytes -is [byte[]]){$bytes=[Text.Encoding]::UTF8.GetString($bytes)}
 $bytes -split "\n" | Where-Object {$_ -notmatch 'https?://|/subscriptions|[?&]sig=|azurecr.io/|token|key=|authorization'}|Where-Object {$_ -match '^(BGTRAFFIC |BGCHECK|BGPOLICY|BGVERIFY|BGSTOP|BGDIGEST|TOOL |Ran [0-9]|OK|TF_|FAILED|Traceback|[A-Za-z]+Error|Run ID|FAIL:|ERROR:)'}|Select-Object -Last 42 |ForEach-Object {$_.Substring(0,[Math]::Min($_.Length,2400))}
 $t.properties.outputImages|Select-Object repository,tag,digest
}
