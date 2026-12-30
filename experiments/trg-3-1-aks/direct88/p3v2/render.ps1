# Construction en mémoire seulement. Manifeste privé. Ne jamais journaliser.
function New-D88P3V2 {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateRange(3,32)][int]$First,
        [Parameter(Mandatory)][ValidateRange(3,32)][int]$Last,
        [Parameter(Mandatory)][string]$Registry,
        [Parameter(Mandatory)][string]$PilotDigest,
        [Parameter(Mandatory)][string]$Revision,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Parameters,
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][string[]]$Nodes,
        [Parameter(Mandatory)][string]$Until,
        [string]$Previous='',
        [ValidateRange(1,3)][int]$PriorAttempt=1,
        [ValidateRange(1,3)][int]$Attempt=1,
        [string]$Incident=''
    )
    if ($First -eq 3 -and ($PriorAttempt -ne 2 -or $Previous -ceq 'bfbae5193ac1c0ba9aba510bebee6c931ef8de506b89171bc62cbb8fff748683')) {
        throw 'P3v2 requires the verified rank 2 attempt 2'
    }
    . (Join-Path $PSScriptRoot '../p3fix/render.ps1')
    $manifest=New-D88P3Fix @PSBoundParameters
    $role,$binding,$network,$pod=$manifest.items
    $old=$pod.metadata.name
    $id=$old.Replace('d88p3fix-','d88p3v2-')
    if ($manifest.kind -ne 'List' -or $manifest.items.Count -ne 4 -or
        $old -eq $id -or $binding.roleRef.name -ne $old -or
        $pod.spec.containers[0].image -cne "$Registry/trg/d88-p3fix@$PilotDigest" -or
        $pod.spec.containers[0].volumeMounts[1].subPath -cne "$old-only") {throw 'P3Fix layout'}
    foreach ($item in $manifest.items) {
        if ($item.metadata.name -cne $old -and $item.metadata.name -cne $id) {throw 'role scope'}
        $item.metadata.name=$id
    }
    $binding.roleRef.name=$id
    $network.spec.podSelector.matchLabels['trg31.io/direct88']=$id
    $pod.metadata.labels['trg31.io/direct88']=$id
    $pod.spec.containers[0].image="$Registry/trg/d88-p3v2@$PilotDigest"
    $pod.spec.containers[0].volumeMounts[1].subPath="$id-only"
    return $manifest
}
