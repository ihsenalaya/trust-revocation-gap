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
$files=@('blob.py','collector.py','azure_probe.py','safety.py','orchestrate.py','test_storage.py','test_orchestrate.py','run_checks.sh')|ForEach-Object {"storage/$_"}
$files+=@('import_sources.py','build.py','test_plan.py','run_checks.sh')|ForEach-Object {"plans/$_"}
$files+=@('infra/check2.py','storage/test_live.py','storage/render.py','storage/monitor.py','storage/live.py','storage/volume.yaml','storage/deployment.yaml','storage/expand-rbac.yaml','storage/reserve.yaml','storage/job.yaml','plans/test_seal.py','plans/audit_seal.py')
$srcsha=Send-TrgInputs $files
"source $srcsha"
$vars=@{RUN=$Job;TRG_CAMPAIGN=$campaign;TRG_VERSION='aks-pre1';TRG_IDENTITY='aci';TRG_PRIMARY=$twin[0];TRG_SECONDARY=$twin[1];AZURE_CLIENT_ID=$u.properties.clientId;SOURCE_SHA=$srcsha;PYTHONDONTWRITEBYTECODE="1"}
$v=@($vars.Keys|ForEach-Object { @{name=$_;value=$vars[$_]} })
$cmd=[IO.File]::ReadAllText("$src/infra/check2.py")
$timeout=([datetime]$w.tags.hardStop).ToUniversalTime()
if(($timeout-[DateTime]::UtcNow).TotalMinutes -lt 12 -or ($timeout-[DateTime]::UtcNow).TotalMinutes -gt 23){throw 'deadline'}
$img="mcr.microsoft.com/azurelinux/base/python@sha256:8c6133f05d3247d5a6ae893737dc5a442c56c8315d5e6bdc2a05882696ef7545"
$container=@{name='runner';properties=@{image=$img;command=@('python3','-I','-B','-S','-c',("import signal; signal.alarm(550)"+[char]10+$cmd));environmentVariables=$v;resources=@{requests=@{cpu=1;memoryInGB=2}}}}
$aci=@{location=$region;tags=($tags+@{source=$srcsha;hardStop=$timeout.ToString("yyyy-MM-ddTHH:mm:ssZ")});identity=@{type='UserAssigned';userAssignedIdentities=@{$ident=@{}}};properties=@{sku='Standard';osType='Linux';restartPolicy='Never';containers=@($container)}}
$resp=Invoke-LabArm PUT $cid 2023-05-01 $aci
"ACI "+$resp.properties.provisioningState
