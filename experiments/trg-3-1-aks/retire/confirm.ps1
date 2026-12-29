. "$PSScriptRoot/../infra/control.ps1"
$src=Split-Path -Parent $PSScriptRoot
Assert-LabGroup
$before=[IO.File]::ReadAllText("$src/evidence/power.json") |ConvertFrom-Json
$now=Invoke-LabArm GET "$root/resources" 2021-04-01
if($now.nextLink){throw 'inventory'}
foreach($item in $before.aci){
 $n=$item.name
 if($n -cnotmatch '^aci-trg31-[a-z0-9-]+$'){throw 'scope'}
 $cid="$root/providers/Microsoft.ContainerInstance/containerGroups/$n"
 $response=Invoke-WebRequest -Method GET -Headers $hdr -Uri "https://management.azure.com$($cid)?api-version=2023-05-01" -MaximumRedirection 0 -SkipHttpErrorCheck
 $absent=($response.StatusCode -eq 404 -and $now.value.id -notcontains $cid)
 "$n HTTP=$($response.StatusCode) confirmed_absent=$absent"
}
$usage=Invoke-LabArm GET "/subscriptions/$subid/providers/Microsoft.ContainerInstance/locations/francecentral/usages" 2023-05-01
$usage.value|Where-Object {$_.name.value -in @("ContainerGroups","StandardCores")}|ForEach-Object {$_.name.value+" "+$_.currentValue+"/"+$_.limit}
[datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
