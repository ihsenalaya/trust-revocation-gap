# Dot sourcing defines a function only. No action on import.
function Invoke-TrgRecoveryStep {
    [CmdletBinding()]
    param([ValidateSet('Dry','Start','Fetch','Run','Release')][string]$Stage='Run',
          [Parameter(Mandatory)][string]$Root32,[Parameter(Mandatory)][string]$Directory,
          [Parameter(Mandatory)][string]$ClusterUID,[Parameter(Mandatory)][string]$NamespaceUID,
          [Parameter(Mandatory)][string]$Inventory,[string]$CopyA,[string]$CopyB,[string]$Python='python')
    $ErrorActionPreference='Stop'
    $src=Join-Path $Root32 'pilot/recovery'
    $case=Join-Path $Directory 'case.json';$script=Join-Path $Directory 'loop.sh'
    $req=Get-Content -Raw -LiteralPath $case|ConvertFrom-Json
    $inv=Get-Content -Raw -LiteralPath $Inventory|ConvertFrom-Json
    $cell=$req.metadata.labels.'trg32.io/cell'
    if ($cell -cnotmatch '^(old|new)[01]$' -or $inv.cluster_uid -cne $ClusterUID) {throw 'Scope'}
    $i=[int]$cell.Substring(3);$node=$inv.node_uids[$i];$boot=$inv.boots[$i]
    foreach ($u in @($ClusterUID,$NamespaceUID,$node,$boot)) {if ($u -cnotmatch '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'){throw 'UID'}}
    $pin=(Get-FileHash -LiteralPath $case).Hash.ToLowerInvariant()
    if ($req.spec.nodeSelector.'kubernetes.io/hostname' -cne $inv.nodes[$i] -or
        (Get-FileHash -LiteralPath $script).Hash -ne 'db64eff329ce159fa77653524ca4a5263a41513f177a42cabd1094917c610a0f') {throw 'Node or script'}
    $envStr="KUBE_SYSTEM_UID=$ClusterUID NS_UID=$NamespaceUID NODE_UID=$node BOOT_ID=$boot CASE_SHA256=$pin"
    $archive=Join-Path $Directory 'capture.private'
    $actions=if($Stage -eq 'Run') {@('start','fetch')}else {@($Stage.ToLowerInvariant())}
    foreach ($op in $actions) {
        $out=if($op -eq 'fetch'){$archive}else{Join-Path $Directory "$op.private"}
        if (Test-Path -LiteralPath $out) {throw 'Receipt exists. Do not retry a mutation.'}
        $files=@($case,$script);$cmd=$envStr
        if ($op -in @('fetch','release')) {
            $id=(Get-Content -Raw -LiteralPath (Join-Path $Directory 'start.private')|ConvertFrom-Json).uid
            if ($id -cnotmatch '^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$'){throw 'Pod UID'}
            $cmd+=" POD_UID=$id"
        }
        if ($op -eq 'release') {
            if (!$CopyA -or !$CopyB) {throw 'Expected two independently verified remote hashes'}
            $permit=Join-Path $Directory 'release.json'
            $digest='sha256:5af862c71d5767048d7d63c5ed5cd9519546edc4f3bd670007d6dd496f78937b'
            & $Python -I -B "$src/review.py" --case $case --archive $archive --copies $CopyA $CopyB --digest $digest --release $permit
            if ($LASTEXITCODE -ne 0) {throw 'Invalid receipt'}
            $cmd+=' RELEASE_SHA256='+(Get-FileHash -LiteralPath $permit).Hash.ToLowerInvariant()
            $files+=$permit
        }
        $reply=Invoke-TrgKubectl "$cmd bash loop.sh $op" @($files)
        $raw=($reply -join [char]10).Trim()
        $b=[Text.Encoding]::UTF8.GetBytes($raw)
        $f=[IO.File]::Open($out,'CreateNew','Write','None')
        try {$f.Write($b,0,$b.Length);$f.Flush($true)} finally {$f.Dispose()}
        $r=$raw|ConvertFrom-Json
        if (($op -eq 'fetch' -and ($r.case_sha256 -cne $pin -or $r.pod.metadata.uid -cne $id)) -or
            ($op -eq 'start' -and !$r.uid) -or ($op -eq 'dry' -and !$r.dry) -or ($op -eq 'release' -and !$r.removed)) {throw 'Receipt mismatch'}
        [pscustomobject]@{Cell=$cell;Action=$op;SHA256=(Get-FileHash -LiteralPath $out).Hash.ToLowerInvariant()}
    }
}
