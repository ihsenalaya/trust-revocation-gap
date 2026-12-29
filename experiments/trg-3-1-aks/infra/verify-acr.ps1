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
 $bytes -split "\n" | Where-Object { $_ -match '^TRG31_MULTITRUST tests=|^[a-f0-9]{64}  [a-z_-]+ $t.properties.outputImages |ForEach-Object {$_.repository+" "+$_.tag+" "+$_.digest};$t.properties.agentConfiguration.cpu
} }
 $t.properties.outputImages |ForEach-Object {$_.repository+" "+$_.tag+" "+$_.digest};$t.properties.agentConfiguration.cpu
}
