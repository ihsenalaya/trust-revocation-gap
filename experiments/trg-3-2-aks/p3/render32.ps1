# Private in-memory manifest from the hashed P3Fix renderer. No Azure operations.
function New-TRG32P3 {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet(13,15,17,20)][int]$Rank,
        [Parameter(Mandatory)][string]$Registry,
        [Parameter(Mandatory)][string]$PilotDigest,
        [Parameter(Mandatory)][string]$Revision,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Parameters,
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][string[]]$Nodes,
        [Parameter(Mandatory)][string]$Until,
        [string]$AksRoot=(Join-Path $PSScriptRoot '../../trg-3-1-aks'),
        [ValidateRange(1,3)][int]$Attempt=1,
        [string]$Incident=''
    )
    if ($PilotDigest -cne 'sha256:f6873d1276ec262acbd28a03d9b32525792f329f9fb2c567e9066f1a13e3c792') {throw 'unapproved image'}
    $prior=@{
        13='4a51e793dff9bde0feef958b12cb12355f005b81419b72b5cc40d582b9d8ed0c'
        15='29215d5e5c2ebfec448fd4361337d2063835ed0c18467a043aa284ffbea68953'
        17='acfcb852b83fd0a144f86cc90bd70b19ac632e632408f99c4ee3f7139dbcacaf'
        20='2f6518ac65e0ea19c63be15a412255286aa1fc8a1b9f2308f1be9a6759e0810f'
    }
    $source=Join-Path $AksRoot 'direct88/p3fix/render.ps1'
    if ((Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -cne '4E3FB43AF7486C8221F1E46F2DB02CE21D16A9239088F306D0EEC866169CF331') { throw 'P3Fix drift' }
    . $source
    $args32=@{
        First=$Rank;Last=$Rank;Registry=$Registry;PilotDigest=$PilotDigest;Revision=$Revision
        Parameters=$Parameters;TenantId=$TenantId;Nodes=$Nodes;Until=$Until
        Previous=$prior[$Rank];PriorAttempt=1;Attempt=$Attempt;Incident=$Incident
    }
    $manifest=New-D88P3Fix @args32
    $role,$binding,$network,$pod=$manifest.items
    $old=$pod.metadata.name
    $name=$old.Replace("d88p3fix-","d32p3-")
    if ($name -ceq $old -or $manifest.items.Count -ne 4 -or $binding.roleRef.name -cne $old -or
        $pod.spec.containers[0].image -cne "$Registry/trg/d88-p3fix@$PilotDigest" -or
        $pod.spec.containers[0].volumeMounts[1].subPath -cne "$old-only") { throw 'P3 layout' }
    foreach ($item in $manifest.items) {
        if ($item.metadata.name -cnotin @($old,$name)) {throw 'foreign object'}
        $item.metadata.name=$name
    }
    foreach ($rule in $role.rules) {
        if (@($rule.resources).Count -eq 1 -and $rule.resources[0] -ceq 'pods') {
            if ($rule.verbs.Count -ne 1 -or $rule.verbs[0] -cne 'list') {throw 'pod permissions'}
            $rule.verbs=@('get','list')
        }
        if ($rule.ContainsKey('resourceNames')) {
            $rule.resourceNames=@(foreach($resource in $rule.resourceNames){
                if ($resource -cnotmatch "(^|-)pf-$Rank(-[0-7][0-9])?$") {throw 'wrong target'}
                $resource.Replace('pf-','pg-')
            })
        }
    }
    $binding.roleRef.name=$name
    $network.spec.podSelector.matchLabels['trg31.io/direct88']=$name
    $pod.metadata.labels['trg31.io/direct88']=$name
    $pod.spec.containers[0].image="$Registry/trg/d32-p3@$PilotDigest"
    $pod.spec.containers[0].volumeMounts[1].subPath="$name-only"
    return $manifest
}
