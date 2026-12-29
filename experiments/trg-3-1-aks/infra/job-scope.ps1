param([ValidatePattern('^aci-trg31-[a-z0-9-]{2,28}$')][string]$Job)
. "$PSScriptRoot/control.ps1"
$src=Split-Path -Parent $PSScriptRoot
Assert-LabGroup
$wf="$root/providers/Microsoft.Logic/workflows/stop-$Job"
$cid="$root/providers/Microsoft.ContainerInstance/containerGroups/$Job"
$w=Invoke-LabArm GET $wf 2019-05-01
if ($w.properties.state -ne 'Enabled' -or $w.tags.campaign -cne $campaign -or $w.properties.definition.actions.ReadTarget.inputs.uri -cne "https://management.azure.com$($cid)?api-version=2023-05-01"){throw 'watchdog mismatch'}
if((Invoke-LabArm GET "$root/resources" 2021-04-01).value.id -contains $cid){throw "Duplicate run"}
$ident="$root/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai-trg31-tfplan"
$u=Invoke-LabArm GET $ident 2023-01-31
$files=@(Get-ChildItem "$src/terraform" -File -Recurse | Where-Object {$_.Extension -eq '.tf' -or $_.Name -eq 'watchdog.json'} | ForEach-Object {$_.FullName.Substring($src.Length+1).Replace('\','/')})
$files+=@('infra/checkscope.py','qualification/permissions.py','control/facts.py','control/admit.py','control/clock.py')
$srcsha=Send-TrgInputs $files
"source $srcsha"
$vars=@{RUN=$Job;TRG_CAMPAIGN=$campaign;TRG_VERSION='aks-pre1';TRG_IDENTITY='aci';TRG_PRIMARY=$twin[0];TRG_SECONDARY=$twin[1];AZURE_CLIENT_ID=$u.properties.clientId;SOURCE_SHA=$srcsha;PYTHONDONTWRITEBYTECODE="1"}
$id=New-TrgGuid "$root/append-verify"
$role=Invoke-LabArm GET "$root/providers/Microsoft.Authorization/roleDefinitions/$id" 2022-04-01
$tester=Invoke-LabArm GET "$root/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai-trg31-test" 2023-01-31
$me=az ad signed-in-user show --only-show-errors --query id -o tsv
$vars+=@{ARM_SUBSCRIPTION_ID=$subid;ARM_TENANT_ID=$azsub.tenantId;TF_VAR_subscription_id=$subid;TF_VAR_tenant_id=$azsub.tenantId;TF_VAR_test_principal_id=$tester.properties.principalId;TF_VAR_operator_object_id=$me;TF_VAR_append_role_resource_id=$role.id}
$v=@($vars.Keys|ForEach-Object { @{name=$_;value=$vars[$_]} })
$cmd=[IO.File]::ReadAllText("$src/infra/checkscope.py")
$timeout=([datetime]$w.tags.hardStop).ToUniversalTime()
if(($timeout-[DateTime]::UtcNow).TotalMinutes -lt 12 -or ($timeout-[DateTime]::UtcNow).TotalMinutes -gt 23){throw 'deadline'}
$img="mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545"
$container=@{name='runner';properties=@{image=$img;command=@('python3','-I','-B','-S','-c',("import signal; signal.alarm(550)"+[char]10+$cmd));environmentVariables=$v;resources=@{requests=@{cpu=1;memoryInGB=2}}}}
$aci=@{location=$region;tags=($tags+@{source=$srcsha;hardStop=$timeout.ToString("yyyy-MM-ddTHH:mm:ssZ")});identity=@{type='UserAssigned';userAssignedIdentities=@{$ident=@{}}};properties=@{sku='Standard';osType='Linux';restartPolicy='Never';containers=@($container)}}
$resp=Invoke-LabArm PUT $cid 2023-05-01 $aci
"ACI "+$resp.properties.provisioningState
