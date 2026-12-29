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
$job='checks/aci-trg31-preflight-01'
$check=(Read-TrgBoth "$job/receipt.json" '9445d2da0f58f2c1586166b8902e7c5adc5e21a4703e6976c81e4a6ac3eca7f1')|ConvertFrom-Json
$log1=Read-TrgBoth "$job/storage.txt" $check.checks.storage.sha256
$log2=Read-TrgBoth "$job/plans.txt" $check.checks.plans.sha256
$job='checks/aci-trg31-preflight-02'
$check2=(Read-TrgBoth "$job/receipt.json" '43cab0bf73269b128b496f614e2232ee2dcaaa93e8814647906f7aa49825bf22')|ConvertFrom-Json
$coverage=''
$tests=@{}
foreach($name in $check2.artifacts.psobject.properties.Name){
 $content=Read-TrgBoth "$job/plan/$name" $check2.artifacts.$name
 if($name -eq 'coverage.csv'){$coverage=$content}
}
foreach($name in $check2.checks.psobject.properties.Name){
 $content=Read-TrgBoth "$job/$name.txt" $check2.checks.$name.sha256
 $tests[$name]=[regex]::Match($content,'Ran \d+ tests?').Value
}
@{first=$check;second=$check2;coverage=$coverage;tests=$tests;storage=$log1;failure=$log2} | ConvertTo-Json -Depth 20 -Compress
