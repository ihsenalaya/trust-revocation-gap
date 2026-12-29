param([ValidatePattern('^aci-trg31-readback-[0-9]{2}$')][string]$Job,[ValidatePattern('^[0-9a-f]{64}$')][string]$Pin)
. "$PSScriptRoot/control.ps1"
Assert-LabGroup
$bh=@{Authorization='Bearer '+(az account get-access-token --subscription $subid --resource https://storage.azure.com/ --query accessToken -o tsv --only-show-errors);'x-ms-version'='2023-11-03'}

function Read-TrgBoth($key,$hash){
 if($key -notmatch '^[A-Za-z0-9_./-]+$' -or $key.Contains('..')){throw 'invalid key'}
 foreach($account in $twin){
  $res=Invoke-WebRequest -Method GET -Uri "https://$account.blob.core.windows.net/evidence/$key" -MaximumRedirection 0 -Headers ($bh+@{'x-ms-date'=[DateTime]::UtcNow.ToString('R')})
  if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([byte[]]$res.Content)).ToLowerInvariant() -cne $hash -or $res.Headers['x-ms-server-encrypted'][0] -ne 'true'){throw 'Remote divergence'}
 }
 [Text.Encoding]::UTF8.GetString($res.Content)
}

$key="checks/$Job"
$proof=(Read-TrgBoth "$key/report.json" $Pin)|ConvertFrom-Json
if($proof.task -cne $Job){throw 'wrong task'}
$checks=@{}
foreach($name in $proof.stages.psobject.properties.Name){
 $c=Read-TrgBoth "$key/$name.txt" $proof.stages.$name.sha256
 $checks[$name]=[regex]::Match($c,'Ran \d+ tests?').Value
 if($name -eq 'oci'){
  $ociPin=[regex]::Match($c,'OCI_SEALED ([a-f0-9]{64})').Groups[1].Value
  if(!$ociPin){throw 'no OCI receipt'}
  $images=(Read-TrgBoth "$key/oci.json" $ociPin)|ConvertFrom-Json
 }
}
if ($proof.clock_sha256){
 $clock=(Read-TrgBoth "$key/clock.json" $proof.clock_sha256)|ConvertFrom-Json
 $study=@{source=$clock.source;scope='preflight_aci_only';samples=$clock.samples.Count;SHA256=$proof.clock_sha256}
 $record=Read-TrgBoth "$key/clock.txt" $proof.stages.clock.sha256
 $study.report=[regex]::Match($record,'CLOCK_OK \d+ \d+ \d+').Value
}
@{scope='private Azure readback only';clock=$study;checks=$checks;sealed=$Pin;records=$proof;oci_sha256=$ociPin;output=$images}|ConvertTo-Json -Depth 16 -Compress
