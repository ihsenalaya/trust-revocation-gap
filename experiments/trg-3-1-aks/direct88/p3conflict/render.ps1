# Construction en mémoire seulement. Manifeste privé. Ne jamais journaliser.
function New-D88P3Conflict {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateRange(1,32)][int]$First,
        [Parameter(Mandatory)][ValidateRange(1,32)][int]$Last,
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
    if ($PilotDigest -cne 'sha256:c8427ab7cedfd1268f70d0dd4431ec46a408ee5c2d361a3f9836730c2cc0e70d') {throw 'P3Conflict ACR dd2k pin'}
    if ($First -ne 2 -or $Last -ne 2 -or $PriorAttempt -ne 1 -or $Previous -cne 'a0c3960069d3d7b824d6d9388dc25d7d0b5055b21c6ab8876681b998a55151a6'){throw 'P3Conflict requires the 80/2 control'}
    if ($Last -lt $First -or $Last-$First -ge 3 -or ($First -eq 1 -and ($Last -ne 1 -or $Previous)) -or
        ($First -gt 1 -and $Previous -cnotmatch '\A[0-9a-f]{64}\z') -or
        $Previous -cmatch '^0+$' -or $PilotDigest -cnotmatch '\Asha256:[a-f0-9]{64}\z' -or
        $Registry -cnotmatch '\A[a-z0-9]{5,50}\.azurecr\.io\z' -or $Registry -cne $Parameters.registry.value -or
        $Revision -cnotmatch '\A[a-f0-9]{40}\z' -or $Nodes.Count -ne 2 -or $Nodes[0] -eq $Nodes[1] -or
        @($Nodes|Where-Object {$_ -cnotmatch '\A[a-z0-9-]{1,63}\z'}).Count -or
        $Until -cnotmatch '\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\z') {throw 'd88p3conflict arguments'}
    if (($Attempt -eq 1 -and $Incident) -or ($Attempt -gt 1 -and ($First -ne $Last -or $Incident -cnotmatch '\A[a-f0-9]{64}\z'))){throw 'incident'}
    $hostsOrdered=@($Nodes | Sort-Object)
    $keys=@{
        REGISTRY=$Registry; REVISION=$Revision; TRG_PRIMARY=$Parameters.primary.value; TRG_SECONDARY=$Parameters.secondary.value
        TRG_PRIMARY_CLIENT_ID=$Parameters.clientA.value; TRG_SECONDARY_CLIENT_ID=$Parameters.clientB.value; AZURE_TENANT_ID=$TenantId
        P3_ATTEMPT=[string]$Attempt; P3_PRIOR_ATTEMPT=[string]$PriorAttempt; P3_INCIDENT=$Incident
        P3_FIRST=[string]$First; P3_LAST=[string]$Last; P3_NODES=($hostsOrdered -join ','); P3_UNTIL=$Until; P3_PREVIOUS=$Previous
    }
    foreach ($k in 'TRG_PRIMARY_CLIENT_ID','TRG_SECONDARY_CLIENT_ID','AZURE_TENANT_ID') {
        if ($keys[$k] -isnot [string] -or $keys[$k] -notmatch '\A[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\z'){throw 'identity'}
    }
    foreach ($k in 'TRG_PRIMARY','TRG_SECONDARY') {
        if ($keys[$k] -isnot [string] -or $keys[$k] -cnotmatch '\A[a-z0-9]{3,24}\z'){throw 'storage'}
    }
    if ($keys.TRG_PRIMARY -eq $keys.TRG_SECONDARY -or $keys.TRG_PRIMARY_CLIENT_ID -eq $keys.TRG_SECONDARY_CLIENT_ID){throw 'replicas'}
    $wave='d88p3conflict-{0:00}-{1:00}' -f $First,$Last
    if($Attempt -gt 1){$wave += ('-a{0:00}' -f $Attempt)}
    $ns='trg31-hc-a'
    $sizes=40,80,10,20,10,10,80,40,40,10,20,40,80,20,80,20,80,10,20,80,20,10,20,10,20,80,40,40,80,40,40,10
    $names=@(foreach($i in $First..$Last){for($j=0;$j -lt $sizes[$i-1];$j++){'pc-{0:00}-{1:00}' -f $i,$j}})
    $cms=@(foreach($i in $First..$Last){'trustgap-controlled-evidence-pc-{0:00}' -f $i})
    $channels=@(foreach($target in $names){"trg31-anchor-$target";"trg31-decision-$target"})
    $policies=@(foreach($target in $names){"trustgap-quarantine-$target"})
    $ata='artifacttrustassessments'
    $group='trust.trustgap.io'
    $network='networking.k8s.io'
    $rb='rbac.authorization.k8s.io'
    $meta=@{namespace=$ns;name=$wave}
    $role=@{apiVersion="$rb/v1";kind='Role';metadata=$meta;rules=@(
        @{apiGroups=@('');resources=@('pods');verbs=@('get','list')}
        @{apiGroups=@('');resources=@('pods/eviction');verbs=@('create')}
        @{apiGroups=@('apps');resources=@('replicasets');verbs=@('list')}
        @{apiGroups=@('apps');resources=@('deployments');verbs=@('list','create')}
        @{apiGroups=@('apps');resources=@('deployments');verbs=@('get','patch','delete');resourceNames=$names}
        @{apiGroups=@($group);resources=@($ata);verbs=@('list','create')}
        @{apiGroups=@($group);resources=@($ata);verbs=@('get','delete');resourceNames=$names}
        @{apiGroups=@($group);resources=@("$ata/status");verbs=@('get','update');resourceNames=$names}
        @{apiGroups=@('');resources=@('configmaps');verbs=@('create','list')}
        @{apiGroups=@('');resources=@('configmaps');verbs=@('get','delete');resourceNames=($channels+$cms)}
        @{apiGroups=@('');resources=@('configmaps');verbs=@('update');resourceNames=$channels}
        @{apiGroups=@($network);resources=@('networkpolicies');verbs=@('create','list')}
        @{apiGroups=@($network);resources=@('networkpolicies');verbs=@('get','update','delete');resourceNames=$policies}
    )}
    $bind=@{apiVersion="$rb/v1";kind='RoleBinding';metadata=$meta;roleRef=@{apiGroup=$rb;kind='Role';name=$wave}
            subjects=@(@{kind='ServiceAccount';namespace='trg-q1';name='q1-collector'})}
    $path=Join-Path $PSScriptRoot '../../first/objects.yaml'
    $objects=[IO.File]::ReadAllText($path).Replace([string][char]13,'') -split '\n---\n' | ForEach-Object {ConvertFrom-Json -AsHashtable -Depth 60 -InputObject $_}
    $pod=$objects|Where-Object {$_.kind -eq 'Pod' -and $_.metadata.name -eq 'q1-collector'}
    $np=$objects|Where-Object {$_.kind -eq 'NetworkPolicy' -and $_.metadata.name -eq 'q1-sink'}
    if ($pod.spec.serviceAccountName -ne 'q1-collector' -or $pod.spec.restartPolicy -ne 'Never' -or
        $pod.spec.volumes[2].persistentVolumeClaim.claimName -ne 'q1-evidence' -or $np.spec.egress.Count -ne 2){throw 'Q1 layout'}
    $labels=@{'trg31.io/direct88'=$wave}
    $np.metadata=@{name=$wave;namespace='trg-q1'}
    $np.spec.podSelector=@{matchLabels=$labels}
    $np.spec.ingress=@()
    $pod.metadata=@{namespace='trg-q1';name=$wave;labels=$labels}
    $spec=$pod.spec
    $spec.Remove('affinity')
    $spec.activeDeadlineSeconds=1920
    $spec.terminationGracePeriodSeconds=65
    $spec.securityContext.fsGroupChangePolicy='OnRootMismatch'
    $spec.volumes=@($spec.volumes[1],$spec.volumes[2])
    $c=$spec.containers[0]
    $c.image="$Registry/trg/d88-p3conflict@$PilotDigest"
    $c.command=@('python3','-I','-B','/p5/wave.py')
    $c.resources=@{requests=@{cpu='250m';memory='256Mi'};limits=@{cpu='1500m';memory='1Gi'}}
    $c.volumeMounts=@($c.volumeMounts[1],@{name='evidence';mountPath='/evidence';subPath="$wave-only"})
    $c.env=@($c.env | Where-Object name -eq 'POD_UID')
    foreach($k in $keys.Keys){$c.env+=@{name=$k;value=[string]$keys[$k]}}
    return [ordered]@{apiVersion='v1';kind='List';items=@($role,$bind,$np,$pod)}
}
