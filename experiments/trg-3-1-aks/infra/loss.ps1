param([ValidatePattern('^aci-trg31-loss-[0-9]{2}$')][string]$Job)
. "$PSScriptRoot/control.ps1"
$src=Split-Path -Parent $PSScriptRoot
Assert-LabGroup
$wf="$root/providers/Microsoft.Logic/workflows/stop-$Job"
$cid="$root/providers/Microsoft.ContainerInstance/containerGroups/$Job"
$existing=(Invoke-LabArm GET "$root/resources" 2021-04-01).value
if($existing.id -contains $cid -or $existing.id -contains $wf -or $existing.type -contains 'Microsoft.ContainerService/managedClusters'){throw "Refuse duplicate or concurrent AKS"}
$now=[DateTime]::UtcNow
$limit=$now.AddMinutes(23).ToString('yyyy-MM-ddTHH:mm:ssZ')
$definition=[IO.File]::ReadAllText("$src/infra/loss.json") |ConvertFrom-Json -AsHashtable
$definition.triggers.FiveMinutes.recurrence.startTime=$now.AddMinutes(5).ToString('yyyy-MM-ddTHH:mm:ssZ')
$body=@{location=$region;tags=($tags+@{hardStop=$limit});identity=@{type='SystemAssigned'};properties=@{state='Enabled';definition=$definition;parameters=@{campaign=@{value=$campaign};aci=@{value=$cid};watchdog=@{value="https://$($twin[0]).blob.core.windows.net/state/$Job.json"};deadline=@{value=$limit}}}}
$w=Invoke-LabArm PUT $wf 2019-05-01 $body
if(!$w.identity.principalId -or $w.properties.state -ne 'Enabled' -or $w.properties.parameters.aci.value -ne $cid){throw 'watchdog unavailable'}
$guid=New-TrgGuid "$root/stop-checks"
$role=Invoke-LabArm GET "$root/providers/Microsoft.Authorization/roleDefinitions/$guid" 2022-04-01
Grant-TrgRole $root $w.identity.principalId $role.id ServicePrincipal
$scope="$root/providers/Microsoft.Storage/storageAccounts/$($twin[0])/blobServices/default/containers/state"
Grant-TrgRole $scope $w.identity.principalId "/subscriptions/$subid/providers/Microsoft.Authorization/roleDefinitions/2a2b9908-6ea1-4ae2-8e65-a410df84e7d1" ServicePrincipal
$ident="$root/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai-trg31-test"
$u=Invoke-LabArm GET $ident 2023-01-31
$cmd=[IO.File]::ReadAllText("$src/infra/loss.py")
$vars=@{RUN=$Job;TRG_CAMPAIGN=$campaign;TRG_PRIMARY=$twin[0];AZURE_CLIENT_ID=$u.properties.clientId;HARD_STOP=$limit}
$v=@($vars.Keys|ForEach-Object { @{name=$_;value=$vars[$_]} })
if(([DateTime]::UtcNow-$now).TotalSeconds -gt 100){throw "provisioning too long"}
$img="mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545"
$container=@{name='runner';properties=@{image=$img;command=@('python3','-I','-B','-S','-c',$cmd);environmentVariables=$v;resources=@{requests=@{cpu=1;memoryInGB=1.5}}}}
$aci=@{location=$region;tags=($tags+@{hardStop=$limit});identity=@{type='UserAssigned';userAssignedIdentities=@{$ident=@{}}};properties=@{sku='Standard';osType='Linux';restartPolicy='Never';containers=@($container)}}
$resp=Invoke-LabArm PUT $cid 2023-05-01 $aci
"ACI "+$resp.properties.provisioningState+" limit "+$limit
