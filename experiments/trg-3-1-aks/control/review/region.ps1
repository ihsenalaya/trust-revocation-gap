# Commandes de gestion en mémoire uniquement, session Azure FHIR vérifiée.
function Get-TrgRegional {
 Assert-LabGroup
 $subRoot="/subscriptions/$subid"
 $stamp=[DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
 $target="$root/providers/Microsoft.ContainerService/managedClusters/$aks"
 $seen=[Collections.Generic.List[object]]::new()
 function Get-VerifiedArmPage([string]$path,[switch]$CanMiss){
   if(!$path.StartsWith("$subRoot/") -or $path.Contains('..')){throw 'scope'}
   $x=Invoke-WebRequest -Method GET -Uri ("https://management.azure.com"+$path) -Headers $hdr -SkipHttpErrorCheck -MaximumRedirection 0 -TimeoutSec 90
   $raw=if ($x.Content -is [byte[]]){$x.Content}else{[Text.Encoding]::UTF8.GetBytes([string]$x.Content)}
   $id=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([byte[]]$raw)).ToLowerInvariant()
   $seen.Add(@{sha256=$id;http=[int]$x.StatusCode})
   if ($x.StatusCode -ne 200 -and !($CanMiss -and $x.StatusCode -eq 404)){throw "ARM $($x.StatusCode)"}
   $body=[Text.Encoding]::UTF8.GetString([byte[]]$raw)|ConvertFrom-Json -AsHashtable -DateKind String -Depth 80
   if($x.StatusCode -eq 404 -and $body.error.code -cne "ResourceGroupNotFound"){throw "unverified absence"}
   if($body.nextLink){throw 'partial results'}
   $body
 }
 function Get-IPv4Range([string]$cidr){
   $pair=$cidr.Split('/')
   if($pair.Length -ne 2){throw 'cidr'}
   $ip=[Net.IPAddress]::Parse($pair[0])
   if($ip.AddressFamily -ne 'InterNetwork'){throw 'unexpected address family'}
   $n=[int]$pair[1]
   if($n -lt 0 -or $n -gt 32){throw 'prefix'}
   $bytes=$ip.GetAddressBytes()
   [array]::Reverse($bytes)
   $number=[long][BitConverter]::ToUInt32($bytes,0)
   $block=[long]1 -shl (32-$n)
   if($number % $block){throw 'network base'}
   @($number,($number+$block-1))
 }
 $features=Get-VerifiedArmPage "$subRoot/providers/Microsoft.ContainerService/locations/francecentral/kubernetesVersions?api-version=2025-05-01"
 $versions=@($features.values |Where-Object {$_.version -eq '1.35'})
 $skuResult=Get-VerifiedArmPage ($subRoot+'/providers/Microsoft.Compute/skus?api-version=2021-07-01&$filter=location%20eq%20%27francecentral%27')
 $sku=@($skuResult.value|Where-Object {$_.name -ceq "Standard_D4as_v7" -and $_.resourceType -eq "virtualMachines"}|ForEach-Object {
  @{name=$_.name;family=$_.family;resourceType=$_.resourceType;locations=$_.locations;restrictions=$_.restrictions;capabilities=@($_.capabilities|Where-Object {$_.name -in @('MemoryGB','vCPUs','HyperVGenerations','CpuArchitectureType')})}
 })
 if ($sku.Count -ne 1 -or $versions.Count -ne 1){throw 'sku/version'}
 $q=@{}; $meters=@()
 foreach($item in @('compute','network')){
   $provider=if($item -eq 'compute'){'Microsoft.Compute'}else{'Microsoft.Network'}
   $api=if($item -eq 'compute'){'2024-07-01'}else{'2026-03-01'}
   $names=if($item -eq 'compute'){@('cores',$sku[0].family)}else{@('PublicIPAddresses','LoadBalancers')}
   $caps=Get-VerifiedArmPage "$subRoot/providers/$provider/locations/francecentral/usages?api-version=$api"
   $rows=@($caps.value|Where-Object {$_.name.value -in $names}|ForEach-Object {@{name=@{value=$_.name.value};currentValue=$_.currentValue;limit=$_.limit}})
   if($rows.Count -ne 2){throw "incomplete $item quota"}
   $q["quota-$item.json"]=@{location=$region;value=$rows;nextLink=$null}
   $meters+=$rows
 }
 $q['quota.json']=@{location=$region;value=$meters;nextLink=$null}
 $net=Get-VerifiedArmPage "$subRoot/providers/Microsoft.Network/virtualNetworks?api-version=2026-03-01"
 $requested=@{vnet='10.182.0.0/20';pods='10.184.0.0/16';services='10.186.0.0/22'}
 $counts=@{vnet=0;pods=0;services=0}
 $own=$false;$prefixes=0
 foreach ($n in $net.value){
   if($n.id -eq "$root/providers/Microsoft.Network/virtualNetworks/vnet-$campaign"){$own=$true}
   if(!$n.properties.addressSpace.addressPrefixes){throw 'empty ranges'}
   foreach($p in $n.properties.addressSpace.addressPrefixes){
     $prefixes+=1
     $ip=Get-IPv4Range $p
     foreach($key in $requested.Keys){
       $mine=Get-IPv4Range $requested[$key]
       if($ip[0] -le $mine[1] -and $ip[1] -ge $mine[0]){$counts[$key]+=1}
     }
   }
 }
 $q['network-overlap.json']=@{campaign=$campaign;requested=$requested;examined_networks=$net.value.Count;examined_prefixes=$prefixes;conflicts=$counts;own_network_present=$own;nextLink=$null}
 $ng=Get-VerifiedArmPage "$subRoot/resourceGroups/rg-$campaign-nodes?api-version=2022-09-01" -CanMiss
 if ($ng.error.code -cne 'ResourceGroupNotFound'){throw "existing node group"}
 $q['nodes-group.json']=@{http=404}
 $start='2026-12-29T22:00:00Z'
 $filter=[uri]::EscapeDataString("eventTimestamp ge '$start' and eventTimestamp le '$stamp' and resourceUri eq '$target'")
 $path=$subRoot+'/providers/Microsoft.Insights/eventtypes/management/values?api-version=2015-04-01&$filter='+$filter+'&$select=eventTimestamp,operationName,status,resourceId,eventDataId'
 $history=Get-VerifiedArmPage $path
 $ev=@($history.value|ForEach-Object {
   if($_.resourceId -ine $target -or !$_.eventDataId){throw 'history scope'}
   @{utc=$_.eventTimestamp;action=$_.operationName.value;status=$_.status.value;event_sha256=Get-TrgHash $_.eventDataId}
 })
 $q['target-history.json']=@{target_sha256=Get-TrgHash $target.ToLowerInvariant();start=$start;until=$stamp;events=$ev}
 $q['skus.json']=@{value=$sku;nextLink=$null}
 $q['versions.json']=@{location=$region;values=$versions}
 $alt=Get-VerifiedArmPage "$subRoot/providers/Microsoft.ContainerService/locations/francecentral/kubernetesVersions?api-version=2026-03-01"
 $cli=az aks get-versions -l francecentral --subscription $subid --only-show-errors -o json |ConvertFrom-Json -AsHashtable
 $cli35=@($cli.values|Where-Object {$_.version -eq '1.35'})
 $alt35=@($alt.values|Where-Object {$_.version -eq '1.35'})
 if($LASTEXITCODE -eq 0 -and $cli35.Count -eq 1 -and $alt35.Count -eq 1){
  $q['release.json']=@{minor="1.35";patch='1.35.10';ga='2026-03';eol='2027-03';region=$region;official="https://learn.microsoft.com/en-us/azure/aks/supported-kubernetes-versions";as_of=$stamp;rest_alt_version="2026-03-01";cli=$cli35[0];rest_alt=$alt35[0]}
 }
 $inv=Get-VerifiedArmPage "$root/resources?api-version=2021-04-01"
 $netobjs=@($inv.value|Where-Object {$_.type -match '^(Microsoft.Network/|Microsoft.ContainerService/|Microsoft.Compute/|Microsoft.ContainerInstance/|Microsoft.Web/|Microsoft.App/)'})
 if($netobjs.Count -or $own){throw 'separate live-topology review required'}
 $q['absence.json']=@{campaign=$campaign;as_of=$stamp;relevant_count=$netobjs.Count;group_http=200;requests=$seen.ToArray()}
 $q
}
function Get-TrgHash([string]$content){
 [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($content))).ToLowerInvariant()
}
