. "$PSScriptRoot/../infra/control.ps1"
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

foreach($pin in @('92c3cc94ff5912e7c33a8534f7b1841b139502df704db1d61536f708f45ceebf','27a08bad2d6885ee2c2f1953496543ccba003ec3324bc3834815b6c10eebac4c')){
$material=Read-TrgBoth "aci-archive-v1/inventory/$pin/observed.json" $pin | ConvertFrom-Json
 $checks=@($material.checks.psobject.properties);$read=@($checks|Where-Object {$_.Value -ceq "READ"})
 if($material.region -cne "francecentral" -or $material.actor -cne "dedicated_automation"){throw 'wrong inventory'}
 "$pin $($read.Count)/$($checks.Count) $($material.items.'target-presence.json'.http) copies=2"
}
