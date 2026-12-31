# Preserve every parent SA/RBAC, UID, network and schedule constraint.
function New-TRG32P3CPU {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet(15,17)][int]$Rank,
        [Parameter(Mandatory)][string]$Registry,
        [Parameter(Mandatory)][string]$PilotDigest,
        [Parameter(Mandatory)][string]$Revision,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Parameters,
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][string[]]$Nodes,
        [Parameter(Mandatory)][string]$Until,
        [string]$AksRoot=(Join-Path $PSScriptRoot '../../../trg-3-1-aks'),
        [ValidateRange(1,3)][int]$Attempt=1,
        [string]$Incident=''
    )
    $dir=Join-Path $PSScriptRoot '../confirmation'
    $render=Join-Path $dir render.ps1
    $baseBuild=Join-Path $dir build.json
    if ((Get-FileHash -LiteralPath $render).Hash -ine '0f64238e9e67e74e7abfa6fb75fbccad0a9ffb7604ed92069f6f6ad5b5b7be12' -or
        (Get-FileHash -LiteralPath $baseBuild).Hash -ine 'e4dc7b5d8cc1a0096b2e103641b842958b987a2f0243fbc8b9fcbc7990f3e382') { throw 'confirmation drift' }
    $basePins=[IO.File]::ReadAllText($baseBuild) | ConvertFrom-Json
    $pins=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'build.json')) | ConvertFrom-Json
    if ($PilotDigest -cnotmatch '^sha256:[0-9a-f]{64}$' -or $pins.image -cne $PilotDigest -or
        $pins.operator -cne $basePins.operator -or $PilotDigest -ceq $basePins.image) { throw 'cpu pins' }
    . $render
    $manifest=New-TRG32P3R -Rank $Rank -Registry $Registry -PilotDigest $basePins.image -Revision $Revision -Parameters $Parameters -TenantId $TenantId -Nodes $Nodes -Until $Until -AksRoot $AksRoot -Attempt $Attempt -Incident $Incident
    $role,$binding,$network,$pod=$manifest.items
    $old=$pod.metadata.name
    $name=$old.Replace("d32p3r-","d32p3cpu-")
    if ($old -ceq $name -or $manifest.items.Count -ne 4 -or $binding.roleRef.name -cne $old -or
        $network.spec.podSelector.matchLabels['trg31.io/direct88'] -cne $old -or
        $pod.metadata.labels['trg31.io/direct88'] -cne $old -or
        $pod.spec.containers[0].image -cne "$Registry/trg/d32-p3r@$($basePins.image)" -or
        $pod.spec.containers[0].volumeMounts[1].subPath -cne "$old-only") { throw 'confirmation layout' }
    foreach ($item in $manifest.items) {
        if ($item.metadata.name -cnotin @($old,$name)) {throw 'foreign object'}
        $item.metadata.name=$name
    }
    $binding.roleRef.name=$name
    $network.spec.podSelector.matchLabels['trg31.io/direct88']=$name
    $pod.metadata.labels['trg31.io/direct88']=$name
    $pod.spec.containers[0].image="$Registry/trg/d32-p3cpu@$PilotDigest"
    $pod.spec.containers[0].volumeMounts[1].subPath="$name-only"
    return $manifest
}
