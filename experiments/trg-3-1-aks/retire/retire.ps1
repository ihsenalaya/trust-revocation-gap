param([ValidatePattern('^seal-trg-[0-9]{2}$')][string]$Batch,[Parameter(Mandatory)][string[]]$Names,[switch]$Apply)
. "$PSScriptRoot/../infra/control.ps1"
$src=Split-Path -Parent $PSScriptRoot
Assert-LabGroup
$acct="$root/providers/Microsoft.Automation/automationAccounts/aa-trg31-archive-19d3b7b"
$ver='2024-10-23'
$job="$acct/jobs/$(New-TrgGuid "$campaign/$Batch")"
$t=Invoke-LabArm GET $job $ver
if ($t.properties.runbook.name -ne $Batch -or $t.properties.status -ne 'Completed'){throw 'archive job not complete'}
$body=Invoke-WebRequest -Headers $hdr -Uri "https://management.azure.com$job/output?api-version=$ver" -MaximumRedirection 0
$out=if ($body.Content -is [byte[]]){[Text.Encoding]::UTF8.GetString($body.Content)}else{$body.Content}
$recs=@($out -split "\n" | Where-Object {$_ -match '^TRG_RECEIPT \{'} |ForEach-Object {$_.Substring(12)|ConvertFrom-Json})
$pin=[IO.File]::ReadAllText("$src/evidence/power.json") |ConvertFrom-Json
$token=az account get-access-token --subscription $subid --resource https://storage.azure.com/ --query accessToken -o tsv --only-show-errors
$bh=@{Authorization='Bearer '+$token;'x-ms-version'='2023-11-03'}
function Get-TrgDigest([byte[]]$Bytes){
 [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}
function Confirm-TrgBlob([string]$Url,[string]$Expected,[long]$Length){
 $o=Invoke-WebRequest -Method GET -Uri $Url -Headers ($bh+@{'x-ms-date'=[DateTime]::UtcNow.ToString('R')}) -MaximumRedirection 0
 if ($o.StatusCode -ne 200 -or $o.Headers['x-ms-server-encrypted'][0] -cne 'true' -or
      $o.Headers['x-ms-meta-sha256'][0] -cne $Expected -or ($Length -gt 0 -and $o.Content.Length -ne $Length) -or
      (Get-TrgDigest $o.Content) -cne $Expected){throw 'readback mismatch'}
 if ($Url.EndsWith('.json')){[Text.Encoding]::UTF8.GetString($o.Content)|ConvertFrom-Json}
}
if(!$Names.Count -or ($Names|Sort-Object -Unique).Count -ne $Names.Count){throw 'list'}
function Assert-TrgTerminal($j,$cid,$p,$proof){
 $props=$j.properties
 if($j.id -ine $cid -or $j.name -cne $p.name -or $j.tags.owner -cne $tags.owner -or $j.tags.campaign -cne $campaign -or $j.location -cne $region -or $j.tags.source -cne $p.source -or $props.volumes -or $props.initContainers -or $props.ipAddress -or $props.containers.Count -ne 1 -or $props.containers[0].name -cne 'runner' -or $props.restartPolicy -cne 'Never'){throw 'changed owner or group'}
 $c=$props.containers[0].properties
 $cur=$c.instanceView.currentState
 if($c.volumeMounts -or $c.image -cne $proof.image -or $cur.state -cne 'Terminated' -or $cur.exitCode -ne $p.exit -or $props.instanceView.state -cne $p.state -or $props.instanceView.state -notin @('Succeeded','Failed','Stopped') -or !$cur.finishTime -or $cur.finishTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') -cne ([datetime]$p.end).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') -or $cur.finishTime -ne $proof.container.currentState.finishTime -or $cur.startTime -ne $proof.container.currentState.startTime -or $c.instanceView.restartCount -ne $proof.container.restartCount){throw 'state changed'}
}
$verified=@()
foreach ($n in $Names){
 if($n -cnotmatch '^aci-trg31-[a-z0-9-]+$'){throw 'name'}
 $ref=@($pin.aci|Where-Object {$_.name -ceq $n}); $found=@($recs|Where-Object {$_.name -ceq $n})
 if($ref.Count -ne 1 -or $found.Count -ne 1){throw "unrecognized or unsealed $n"}
 $p=$ref[0];$r=$found[0]
 if($r.schema -cne 'trg.aci.archive/1' -or $r.state -cne $p.state -or $r.source -cne $p.source -or $r.exit -ne $p.exit -or $r.copies_verified -ne 2 -or $r.archive_sha256 -cnotmatch '^[a-f0-9]{64}$' -or $r.log_bytes -lt 1 -or $r.state_bytes -lt 1){throw 'archive scope'}
 $cid="$root/providers/Microsoft.ContainerInstance/containerGroups/$n"
 $wf="$root/providers/Microsoft.Logic/workflows/stop-$n"
 $guard=Invoke-LabArm GET $wf 2019-05-01
 if ($guard.properties.state -cne 'Disabled' -or $guard.tags.campaign -cne $campaign){throw 'active watchdog'}
 foreach($account in $twin){
   $u="https://$account.blob.core.windows.net/evidence/aci-archive-v1/$n/$($r.archive_sha256)"
   $m=Confirm-TrgBlob "$u/manifest.json" $r.archive_sha256 0
   foreach($key in @('name','state','source','exit','log_sha256','log_bytes','state_sha256','state_bytes','schema')){if ($m.$key -cne $r.$key){throw 'manifest mismatch'}}
   $proof=Confirm-TrgBlob "$u/state.json" $r.state_sha256 $r.state_bytes
   if($proof.scope -cne $n -or $proof.resource_sha256 -cne (Get-TrgDigest ([Text.Encoding]::UTF8.GetBytes($cid.ToLowerInvariant()))) -or $proof.state -cne $p.state){throw 'proof scope'}
   Confirm-TrgBlob "$u/runner.log" $r.log_sha256 $r.log_bytes
 }
 $log=(Invoke-LabArm GET "$cid/containers/runner/logs" 2023-05-01).content
 if ((Get-TrgDigest ([Text.Encoding]::UTF8.GetBytes($log))) -cne $r.log_sha256){throw 'log changed'}
 Assert-TrgTerminal (Invoke-LabArm GET $cid 2023-05-01) $cid $p $proof
 $verified+=@{ref=$p;cid=$cid;proof=$proof;archive=$r}
}
foreach ($v in $verified){
 $r=$v.archive
 if(!$Apply){"verified "+$r.name+" two copies "+$r.log_bytes;continue}
 Assert-TrgTerminal (Invoke-LabArm GET $v.cid 2023-05-01) $v.cid $v.ref $v.proof
 $null=Invoke-LabArm DELETE $v.cid 2023-05-01
 "retirement requested "+$r.name
}
