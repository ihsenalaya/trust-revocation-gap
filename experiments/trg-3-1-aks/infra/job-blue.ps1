param([ValidatePattern('^aci-trg31-[a-z0-9-]{2,28}$')][string]$Job)
. "$PSScriptRoot/control.ps1"
$src=Split-Path -Parent $PSScriptRoot
Assert-LabGroup
$wf="$root/providers/Microsoft.Logic/workflows/stop-$Job"
$cid="$root/providers/Microsoft.ContainerInstance/containerGroups/$Job"
$w=Invoke-LabArm GET $wf 2019-05-01
if ($w.properties.state -ne 'Enabled' -or $w.tags.campaign -cne $campaign -or $w.properties.definition.actions.ReadTarget.inputs.uri -cne "https://management.azure.com$($cid)?api-version=2023-05-01"){throw 'watchdog mismatch'}
if((Invoke-LabArm GET "$root/resources" 2021-04-01).value.id -contains $cid){throw "Duplicate run"}
$ident="$root/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai-trg31-test"
$u=Invoke-LabArm GET $ident 2023-01-31
$files=@(Get-ChildItem "$src/qualification","$src/bufferimage","$src/storage" -File -Recurse | Where-Object {$_.Extension -in @('.py','.yaml','.cjs')} | ForEach-Object {$_.FullName.Substring($src.Length+1).Replace('\','/')})
$files+=@('infra/checkblue.py','control/clock.py','infra/oci.py')
$srcsha=Send-TrgInputs $files
"source $srcsha"
$vars=@{RUN=$Job;TRG_CAMPAIGN=$campaign;TRG_VERSION='aks-pre1';TRG_IDENTITY='aci';TRG_PRIMARY=$twin[0];TRG_SECONDARY=$twin[1];AZURE_CLIENT_ID=$u.properties.clientId;SOURCE_SHA=$srcsha;PYTHONDONTWRITEBYTECODE="1"}
$expected=@()
foreach($rid in @('dd7','dd8','dd9','dda')){
 $run=Invoke-LabArm GET "$root/providers/Microsoft.ContainerRegistry/registries/$acr/runs/$rid" 2019-06-01-preview
 if($run.properties.status -ne 'Succeeded'){throw 'run pending'}
 $o=$run.properties.outputImages[0]
 $expected+=,@($o.repository,$o.tag,$o.digest)
}
$vars+=@{EXPECTED=($expected|ConvertTo-Json -Compress);REGISTRY="$acr.azurecr.io"}
$v=@($vars.Keys|ForEach-Object { @{name=$_;value=$vars[$_]} })
$cmd=[IO.File]::ReadAllText("$src/infra/checkblue.py")
$timeout=([datetime]$w.tags.hardStop).ToUniversalTime()
if(($timeout-[DateTime]::UtcNow).TotalMinutes -lt 12 -or ($timeout-[DateTime]::UtcNow).TotalMinutes -gt 23){throw 'deadline'}
$img="mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545"
$container=@{name='runner';properties=@{image=$img;command=@('python3','-I','-B','-S','-c',("import signal; signal.alarm(550)"+[char]10+$cmd));environmentVariables=$v;resources=@{requests=@{cpu=1;memoryInGB=2}}}}
$aci=@{location=$region;tags=($tags+@{source=$srcsha;hardStop=$timeout.ToString("yyyy-MM-ddTHH:mm:ssZ")});identity=@{type='UserAssigned';userAssignedIdentities=@{$ident=@{}}};properties=@{sku='Standard';osType='Linux';restartPolicy='Never';containers=@($container)}}
$resp=Invoke-LabArm PUT $cid 2023-05-01 $aci
"ACI "+$resp.properties.provisioningState
