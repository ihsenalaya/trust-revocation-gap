param([ValidateSet("Validate","Arm","Create","Observe","Stop")][string]$Action="Observe",
      [ValidatePattern("^[a-z0-9]+$")][string]$Release="ddr")
. "$PSScriptRoot/../../infra/control.ps1"
. "$PSScriptRoot/../../control/review/region.ps1"
Assert-LabGroup
$wf="$root/providers/Microsoft.Logic/workflows/trg31-q-empty-stop"
$id="$root/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai-trg31-stop"
$target="$root/providers/Microsoft.ContainerService/managedClusters/$aks"
$dep="$root/providers/Microsoft.Resources/deployments/trg31-q-empty-01"
$reg="$root/providers/Microsoft.ContainerRegistry/registries/$acr"
$api="2026-03-01"; $logic="2019-05-01"
$now=[datetime]::UtcNow
$inventory=Invoke-LabArm GET "$root/resources" 2021-04-01
if($inventory.nextLink){throw "incomplete resources"}
$list=$inventory.value
function Test-Target($r){
 if($r.id -ine $target -or $r.tags.qualification -cne "power-only-v1" -or $r.tags.owner -cne "trg31-research" -or $r.tags.campaign -cne $campaign -or $r.location -ine $region){throw "ownership"}
}
function Test-Release {
 $run=Invoke-LabArm GET "$reg/runs/$Release" 2019-06-01-preview
 if($run.properties.status -ne 'Succeeded'){throw 'release unavailable'}
 $link=(Invoke-LabArm POST "$reg/runs/$Release/listLogSasUrl" 2019-06-01-preview).logLink
 if(([uri]$link).Scheme -ne 'https' -or !([uri]$link).Host.EndsWith('.blob.core.windows.net')){throw 'log endpoint'}
 try{$bytes=(Invoke-WebRequest -Uri $link -MaximumRedirection 0).Content}catch{throw 'log read'}
 if($bytes -is [byte[]]){$bytes=[Text.Encoding]::UTF8.GetString($bytes)}
 $m=[regex]::Matches($bytes,'(?m)^BGCHECK_POWER (\{[^\n\r]+\})')
 if($m.Count -ne 1){throw "no unique release"}
 $pins=$m[0].Groups[1].Value|ConvertFrom-Json -AsHashtable
 foreach($file in 'empty.json','stop.json'){
    if((Get-FileHash "$PSScriptRoot/$file" -Algorithm SHA256).Hash -ine $pins[$file]){throw 'changed release'}
 }
}
function Get-Watch {
 $w=Invoke-LabArm GET $wf $logic
 if($w.tags.owner -cne 'trg31-research' -or $w.tags.campaign -cne $campaign -or $w.properties.state -cne 'Enabled' -or
    $w.properties.parameters.identity.value -ine $id -or $w.properties.parameters.target.value -ine $target -or
    $w.identity.userAssignedIdentities.PSObject.Properties.Name -inotcontains $id){throw "watch identity"}
 $w
}
function Read-Exercise {
 $r=Invoke-LabArm GET $target $api
 Test-Target $r
 $p=$r.properties
 $pool=$p.agentPoolProfiles[0]
 [ordered]@{utc=[datetime]::UtcNow.ToString("o");power=$p.powerState.code;provisioning=$p.provisioningState;
 version=$p.kubernetesVersion;effective=$p.currentKubernetesVersion;private=$p.apiServerAccessProfile.enablePrivateCluster;
 public_dns=$p.apiServerAccessProfile.enablePrivateClusterPublicFQDN;no_local=$p.disableLocalAccounts;
 no_run=$p.apiServerAccessProfile.disableRunCommand;azure_rbac=$p.aadProfile.enableAzureRBAC;
 workload_identity=$p.securityProfile.workloadIdentity.enabled;
 plugin=$p.networkProfile.networkPlugin;mode=$p.networkProfile.networkPluginMode;dataplane=$p.networkProfile.networkDataplane;
 policy=$p.networkProfile.networkPolicy;tier=$r.sku.tier;nodes=$pool.count;sku=$pool.vmSize;os=$pool.osSKU;
 image=$pool.nodeImageVersion;node_public=$pool.enableNodePublicIP;pods=$pool.maxPods;profile=$pool.mode;uid_sha256=if($p.resourceUID){Get-TrgHash $p.resourceUID}else{$null}}
}
if($Action -eq 'Stop'){
 $x=Read-Exercise
 if($x.power -ne 'Stopped' -and $x.provisioning -ne 'Stopping'){
   az aks stop --subscription $subid --resource-group $rgname --name $aks --no-wait --only-show-errors -o none
   if($LASTEXITCODE){throw 'stop not acknowledged'}
 }
 for($i=0;$i -lt 40;$i++){
   $x=Read-Exercise
   if($x.power -eq 'Stopped' -and $x.provisioning -eq 'Succeeded'){$x|ConvertTo-Json -Compress;return}
   Start-Sleep -Seconds 15
 }
 throw "STOP_UNCONFIRMED"
}
if($Action -eq 'Observe'){
 if($list.id -contains $target){Read-Exercise|ConvertTo-Json -Compress}else{'ABSENT'}
 if($list.id -contains $wf){
  $w=Get-Watch
  $runs=(Invoke-LabArm GET "$wf/runs" $logic).value
  foreach($rr in $runs){
   [ordered]@{start=$rr.properties.startTime;state=$rr.properties.status;end=$rr.properties.endTime;deadline=$w.properties.parameters.limit.value}|ConvertTo-Json -Compress
  }
 }
 return
}
$tpl=[IO.File]::ReadAllText("$PSScriptRoot/empty.json")|ConvertFrom-Json -AsHashtable
$req=@{properties=@{mode='Incremental';template=$tpl}}
if($Action -eq 'Validate'){
 $r=Invoke-LabArm POST "$dep/validate" 2022-09-01 $req
 @{state=$r.properties.provisioningState;code=$r.error.code;count=$r.properties.validatedResources.count;digest=[string]$r.properties.templateHash}|ConvertTo-Json -Compress
 return
}
if($now -gt [datetime]'2027-01-05T19:00:00Z' -or $now -lt [datetime]'2026-12-29T22:00:00Z'){throw "outside campaign"}
Test-Release
if($list.id -contains $target -or $list.name -contains "trg31-aks-control"){throw "existing acquisition"}
$existing=Invoke-LabArm GET "$root/providers/Microsoft.Resources/deployments" 2022-09-01
if($existing.nextLink -or $existing.value.id -contains $dep){throw 'existing deployment'}
$identity=Invoke-LabArm GET $id 2023-01-31
if(!$identity.properties.principalId -or $identity.tags.campaign -cne $campaign){throw 'guard identity'}
$limit=$now.AddMinutes(17).ToString('yyyy-MM-ddTHH:mm:ssZ')
$def=[IO.File]::ReadAllText("$PSScriptRoot/stop.json")|ConvertFrom-Json -AsHashtable
if($Action -eq 'Arm'){
 if($list.id -contains $wf){throw 'guard already exists'}
 $w=Invoke-LabArm PUT $wf $logic @{location=$region;tags=@{owner="trg31-research";campaign=$campaign;qualification="power-only-v1";expiry=$limit};identity=@{type='UserAssigned';userAssignedIdentities=@{$id=@{}}};properties=@{state='Enabled';definition=$def;parameters=@{target=@{value=$target};identity=@{value=$id};limit=@{value=$limit}}}}
 $w=Get-Watch
 $null=Invoke-LabArm POST "$wf/triggers/manual/run" $logic @{}
 @{guard=$w.properties.state;limit=$w.properties.parameters.limit.value}|ConvertTo-Json -Compress
 return
}
if($Action -ne 'Create'){throw "invalid stage"}
$q=Get-TrgRegional
if($q['target-history.json'].events.Count -ne 0 -or $q['absence.json'].relevant_count -ne 0 -or $q['nodes-group.json'].http -ne 404){throw "prior resource"}
foreach($k in 'vnet','pods','services'){if($q['network-overlap.json'].conflicts[$k] -ne 0){throw 'network overlap'}}
foreach($v in @($q['versions.json'].values[0],$q['release.json'].cli,$q['release.json'].rest_alt)){
 if($v.version -ne '1.35' -or $v.isPreview -or !$v.patchVersions.Contains('1.35.10') -or $v.patchVersions['1.35.10'].isPreview -or $v.capabilities.supportPlan -notcontains 'KubernetesOfficial'){throw 'version unavailable'}
}
$s=$q['skus.json'].value[0]
if($s.restrictions.Count -or $s.name -ne 'Standard_D4as_v7'){throw "SKU unavailable"}
foreach($m in @('cores',$s.family,'PublicIPAddresses','LoadBalancers')){
 $metric=$q['quota.json'].value|Where-Object {$_.name.value -eq $m}
 $need=if($m -in 'cores',$s.family){8}else{1}
 if(!$metric -or $metric.limit-$metric.currentValue -lt $need){throw 'quota'}
}
$validation=Invoke-LabArm POST "$dep/validate" 2022-09-01 $req
if($validation.properties.provisioningState -ne "Succeeded" -or $validation.properties.validatedResources.Count -ne 5 -or [string]$validation.properties.templateHash -cne "12843485715839357260"){throw 'deployment preflight'}
$w=Get-Watch
function Get-QCanonical($item){
 if($item -is [Collections.IDictionary]){
  $res=[ordered]@{}
  foreach($key in ($item.Keys|Sort-Object)){$res[$key]=Get-QCanonical $item[$key]}
  return $res
 }
 if($item -is [array]){return ,@($item|ForEach-Object {Get-QCanonical $_})}
 $item
}
$actual=($w.properties.definition|ConvertTo-Json -Compress -Depth 80)|ConvertFrom-Json -AsHashtable
if((Get-QCanonical $def|ConvertTo-Json -Compress -Depth 80) -cne (Get-QCanonical $actual|ConvertTo-Json -Compress -Depth 80)){throw 'guard drift'}
$runs=(Invoke-LabArm GET "$wf/runs" $logic).value
if($runs.Count -ne 1 -or $runs[0].properties.status -ne 'Running'){throw 'no unique guard'}
$rr=$runs[0]
if($rr.properties.workflow.id -ine "$wf/versions/$($w.properties.version)"){throw 'guard version'}
$actions=(Invoke-LabArm GET "$($rr.id)/actions" $logic).value
$check=$actions|Where-Object {$_.name -ceq "InitialRead"}
if($check.properties.code -notin @('NotFound','ResourceNotFound','404') -or ($actions|Where-Object {$_.name -ceq 'Watch'}).properties.status -ne 'Running'){throw "guard missing or unreadable"}
$remaining=([datetime]$w.properties.parameters.limit.value).ToUniversalTime()-[datetime]::UtcNow
if($remaining.TotalMinutes -lt 12 -or $remaining.TotalMinutes -gt 17){throw "time window"}
# A single in-scope, incremental deployment. No update, no reused remote state.
$headers=$hdr+@{'If-None-Match'='*'}
$result=Invoke-WebRequest -Method PUT -Uri "https://management.azure.com$($dep)?api-version=2022-09-01" -Headers $headers -ContentType 'application/json' -Body ($req|ConvertTo-Json -Compress -Depth 80) -SkipHttpErrorCheck -TimeoutSec 100 -MaximumRedirection 0
if($result.StatusCode -notin 200,201,202){throw "ARM HTTP $($result.StatusCode) $((($result.Content|ConvertFrom-Json).error).code)"}
@{deployment='power-only-v1';utc=[datetime]::UtcNow.ToString('o');http=$result.StatusCode;guard=$rr.properties.status;limit=$w.properties.parameters.limit.value;validated=$validation.properties.validatedResources.Count;quota_ok=$true;overlap=0;run_command=$false}|ConvertTo-Json -Compress
