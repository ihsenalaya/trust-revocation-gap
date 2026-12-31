# Local rendering tests only. No kubeconfig or cloud login.
param([Parameter(Mandatory)][string]$AksRoot)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'render.ps1')
$cpu=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'build.json')) | ConvertFrom-Json
$base=[IO.File]::ReadAllText((Join-Path $PSScriptRoot '../confirmation/build.json')) | ConvertFrom-Json
$cfg=@{
    Registry='testcpu.azurecr.io'
    Revision=('a'*40)
    Parameters=@{
        registry=@{value='testcpu.azurecr.io'}
        primary=@{value='teststorea'}
        secondary=@{value='teststoreb'}
        clientA=@{value=[guid]::NewGuid().ToString()}
        clientB=@{value=[guid]::NewGuid().ToString()}
    }
    TenantId=[guid]::NewGuid().ToString()
    Nodes=@('test-one','test-two')
    Until='2030-01-01T00:00:00Z'
    AksRoot=$AksRoot
}
foreach ($rank in 15,17) {
    $payload=New-TRG32P3CPU -Rank $rank -PilotDigest $cpu.image @cfg
    $expected='d32p3cpu-{0:00}-{0:00}' -f $rank
    foreach ($obj in $payload.items) {
        if ($obj.metadata.name -cne $expected) { throw 'scope' }
    }
    $role,$binding,$network,$pod=$payload.items
    $targetNames=@($role.rules | ForEach-Object { if($_.ContainsKey('resourceNames')) {$_.resourceNames} })
    if ($binding.roleRef.name -cne $expected -or $pod.spec.serviceAccountName -cne 'q1-collector' -or
        $pod.spec.containers[0].image -cne "testcpu.azurecr.io/trg/d32-p3cpu@$($cpu.image)" -or
        $pod.spec.containers[0].volumeMounts[1].subPath -cne "$expected-only" -or
        $network.spec.podSelector.matchLabels['trg31.io/direct88'] -cne $expected -or
        $targetNames.Count -lt 80 -or @($targetNames|Where-Object {$_ -cnotmatch "(^|-)pr-$rank(-[0-7][0-9])?$"}).Count -ne 0) {
        throw 'wrong inventory'
    }
}
$rejected=$false
try {
    $null=New-TRG32P3CPU -Rank 15 -PilotDigest $base.image @cfg
} catch { $rejected=$true }
if (-not $rejected) {throw 'accepted parent'}
'P3CPU manifests and negative case OK'
