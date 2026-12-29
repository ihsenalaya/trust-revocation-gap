param([ValidatePattern('^aci-trg31-loss-[0-9]{2}$')][string]$Job)
. "$PSScriptRoot/control.ps1"
Assert-LabGroup
$wf="$root/providers/Microsoft.Logic/workflows/stop-$Job"
$cid="$root/providers/Microsoft.ContainerInstance/containerGroups/$Job"
$w=Invoke-LabArm GET $wf 2019-05-01
$r=Invoke-LabArm GET $cid 2023-05-01
if($w.tags.campaign -cne $campaign -or $r.tags.campaign -cne $campaign -or $w.properties.parameters.aci.value -cne $cid -or $w.properties.parameters.campaign.value -cne $campaign -or $w.properties.parameters.watchdog.value -cne "https://$($twin[0]).blob.core.windows.net/state/$Job.json" -or $r.properties.instanceView.state -ne 'Stopped'){throw 'unconfirmed stop'}
$bh=@{Authorization='Bearer '+(az account get-access-token --subscription $subid --resource https://storage.azure.com/ --query accessToken -o tsv --only-show-errors);'x-ms-version'='2023-11-03';'x-ms-date'=[DateTime]::UtcNow.ToString('R')}
$data=Invoke-WebRequest -Method GET -Uri $w.properties.parameters.watchdog.value -Headers $bh -MaximumRedirection 0
$hash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([byte[]]$data.Content)).ToLowerInvariant()
$lease=[Text.Encoding]::UTF8.GetString($data.Content)|ConvertFrom-Json
if($lease.phase -cne 'lost-heartbeat-test' -or $lease.campaign -cne $campaign -or $lease.stop -ne $false -or $lease.progress -ne 1 -or $lease.utcLimit -ne $lease.leaseUTC){throw 'lease'}
$attempts=@()
$kept=0
foreach ($run in (Invoke-LabArm GET "$wf/runs" 2019-05-01).value){
 if($run.properties.status -ne 'Succeeded'){throw 'unsettled protection'}
 $acts=(Invoke-LabArm GET "$($run.id)/actions" 2019-05-01).value
 $ok=@{}; foreach($a in $acts){if ($a.properties.status -eq 'Succeeded'){$ok[$a.name]=$a.properties}}
 if ($ok.Keep -and !$ok.Stop -and (($acts|Where-Object {$_.name -eq "Stop"}).properties.status -eq "Skipped")){$kept++}
 if (!$ok.Stop){continue}
 if (!$ok.ReadLease -or !$ok.Decode -or !$ok.Validate -or !$ok.Verify -or !$ok.ReadTarget){throw 'missing stop cause'}
 $confirmation=if($ok.Last){$ok.Last.endTime}else{$ok.Verify.endTime}
 $attempts+=@{request=$ok.Stop.startTime;confirmation=$confirmation}
}
if($attempts.Count -ne 1 -or $kept -lt 2){throw 'progress test incomplete'}
function ConvertTo-TrgUtc($t){([datetime]$t).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")}
$stop=([datetime]$attempts[0].request).ToUniversalTime()
$elapsed=($stop-([datetime]$lease.progressUTC).ToUniversalTime()).TotalSeconds
if($elapsed -lt 900 -or $elapsed -gt 1200 -or $stop -ge ([datetime]$lease.utcLimit).ToUniversalTime() -or $stop -ge ([datetime]$w.properties.parameters.deadline.value).ToUniversalTime()){throw "stop delay or cause"}
if($w.properties.state -eq 'Enabled'){ $null=Invoke-LabArm POST "$wf/disable" 2019-05-01 }
if((Invoke-LabArm GET $wf 2019-05-01).properties.state -ne 'Disabled'){throw 'workflow still active'}
@{target='ACI';scope='dedicated';reason='LOST_PROGRESS';last_progress_utc=ConvertTo-TrgUtc $lease.progressUTC;stop_utc=ConvertTo-TrgUtc $stop;confirmed_utc=ConvertTo-TrgUtc $attempts[0].confirmation;state='Stopped';verified=$true;kept=$kept;lease_sha256=$hash;watchdog='Disabled'}|ConvertTo-Json -Compress
