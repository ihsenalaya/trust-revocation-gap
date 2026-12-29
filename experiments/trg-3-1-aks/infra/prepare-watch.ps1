. "$PSScriptRoot/control.ps1"
$src=Split-Path -Parent $PSScriptRoot
Assert-LabGroup
$id="$root/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai-trg31-stop"
$path="$root/providers/Microsoft.Logic/workflows/trg31-safe-stop"
if((Invoke-LabArm GET "$root/resources" 2021-04-01).value.id -contains $path){throw 'existing safeguard'}
$definition=([IO.File]::ReadAllText("$src/terraform/safety/watchdog.json")).Replace('"type": "ManagedServiceIdentity"',('"type": "ManagedServiceIdentity", "identity": "'+$id+'"'))|ConvertFrom-Json -AsHashtable
$body=@{tags=$tags;location=$region;identity=@{type='UserAssigned';userAssignedIdentities=@{$id=@{}}};properties=@{state='Disabled';definition=$definition;parameters=@{campaign=@{value=$campaign};aks=@{value="$root/providers/Microsoft.ContainerService/managedClusters/$aks"};watchdog=@{value="https://$($twin[0]).blob.core.windows.net/state/watchdog.json"};deadline=@{value='2026-12-30T04:00:00Z'}}}}

$created=Invoke-LabArm PUT $path 2019-05-01 $body
if($created.properties.state -ne 'Disabled' -or $created.properties.parameters.aks.value -ne "$root/providers/Microsoft.ContainerService/managedClusters/$aks"){throw 'guard verification'}
"Safety deployed, disabled until launch"
