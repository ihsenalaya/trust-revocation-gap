# SPDX-License-Identifier: Apache-2.0
# The ARM submission is explicit. No cluster or GitOps operation.
param(
    [Parameter(Mandatory)][string]$Revision,
    [ValidateSet('bundle')][string]$Stage='bundle'
)
$ErrorActionPreference='Stop'
if ($Revision -cnotmatch '\A[0-9a-f]{40}\z' -or $Revision -ceq ('0'*40) -or $Stage -cne 'bundle') {
    throw 'HD commit pin'
}
. "$PSScriptRoot/../infra/control.ps1"
Assert-LabGroup
$reg="$root/providers/Microsoft.ContainerRegistry/registries/$acr"
$r=Invoke-LabArm GET $reg 2023-07-01
if ($r.id -ine $reg -or $r.tags.campaign -cne $campaign -or $r.sku.name -ne 'Basic' -or
    $r.properties.adminUserEnabled -or $r.properties.anonymousPullEnabled) {
    throw 'HD registry'
}
$base=Get-Content -Raw -Encoding utf8 -LiteralPath "$PSScriptRoot/../hc/images.json" | ConvertFrom-Json
$expected=@(
    @{artifact='operator';run='dd22';digest='sha256:0ddb7c1e71bb99825b0fdf38bc23e5cb110d26ec11493713621c193ddf6c1149'},
    @{artifact='pilot';run='dd23';digest='sha256:5650c38a9c430087c26d1368da3ead40f3f3f639a9808ae5293b25b20e88c408'},
    @{artifact='bundle';run='dd24';digest='sha256:3c9b04c9d20f06bdbab8bb184f92197a1c2ffc2bbcedd98ddc3ff8076feecdd0'}
)
foreach ($pin in $expected) {
    $entry=$base.($pin.artifact)
    if ($entry.run -cne $pin.run -or $entry.digest -cne $pin.digest -or
        $entry.repository -cne "trg/hc-$($pin.artifact)") { throw 'HD input pins' }
    $p=(Invoke-LabArm GET "$reg/runs/$($pin.run)" 2019-06-01-preview).properties
    if ($p.status -cne 'Succeeded' -or $p.outputImages.Count -ne 1 -or
        $p.outputImages[0].digest -cne $pin.digest) { throw 'HD source receipt' }
}
if ($base.pilot.revision -cne 'f83d35977e26197181588467abc2880632b45f7d') { throw 'HD pilot revision' }
$context='experiments/trg-3-1-aks'
$build=@{
    type='DockerBuildRequest'
    dockerFilePath='hd/bundle.Dockerfile'
    isPushEnabled=$true
    isNoCache=$true
    imageNames=@('trg/hc-bundle:{{.Run.ID}}')
    timeout=720
    platform=@{os='Linux';architecture='amd64'}
    sourceLocation="https://github.com/ihsenalaya/trust-revocation-gap.git#$($Revision):$context"
    arguments=@(@{name='REGISTRY';value="$acr.azurecr.io";isSecret=$false})
}
$result=Invoke-LabArm POST "$reg/scheduleRun" 2019-06-01-preview $build
$result.properties | Select-Object runId,status,createTime | ConvertTo-Json -Compress
