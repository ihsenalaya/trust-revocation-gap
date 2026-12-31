# Operator-provided Invoke-TrgKubectl is the sole transport.
function Invoke-Trg10Close {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('Snapshot','Quiesce','Access','Inspect','Kept')][string]$Stage,
        [Parameter(Mandatory)][string]$Directory,
        [Parameter(Mandatory)][string]$ClusterUID,
        [Parameter(Mandatory)][string]$Root32,
        [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$CopyA,
        [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$CopyB,
        [string]$SnapA,[string]$SnapB,[string]$RetireA,[string]$RetireB,
        [string]$InventoryA,[string]$InventoryB,
        [string]$Python='python'
    )
    $ErrorActionPreference='Stop'
    $helper=Join-Path $PSScriptRoot 'withdraw.py'
    if ((Resolve-Path -LiteralPath (Join-Path $Root32 'pilot/renewal120/withdraw.py')).Path -ne $helper) {
        throw 'Reader path mismatch'
    }
    $mode=$Stage.ToLowerInvariant()
    $opts=@('-E','-P','-B',$helper,'--stage',$mode,'--directory',$Directory,'--cluster-uid',$ClusterUID,'--copies',$CopyA,$CopyB)
    if ($mode -ne 'snapshot') {
        if ($SnapA -notmatch '^[0-9a-f]{64}$' -or $SnapA -ne $SnapB) {throw 'Snapshot tar re-reads required'}
        $opts+=@('--snap',$SnapA,$SnapB)
    }
    if ($mode -eq 'access') {
        if ($RetireA -notmatch '^[0-9a-f]{64}$' -or $RetireA -ne $RetireB) {throw 'Retirement re-reads required'}
        $opts+=@('--retire',$RetireA,$RetireB)
    }
    if ($mode -eq 'kept') {
        if ($InventoryA -notmatch '^[0-9a-f]{64}$' -or $InventoryA -ne $InventoryB) {throw 'Inventory re-reads required'}
        $opts+=@('--inventory',$InventoryA,$InventoryB)
    }
    $raw=& $Python @opts
    if ($LASTEXITCODE -ne 0) {throw 'Verification failed before invocation'}
    $request=ConvertFrom-Json -InputObject ($raw -join [char]10) -AsHashtable
    if (-not $request.Command -or $request.Files.Count -lt 9) {throw 'Incomplete request'}
    $answer=Invoke-TrgKubectl $request.Command @($request.Files)
    $response=($answer -join [char]10).TrimEnd([char[]]@(13,10))
    if ([string]::IsNullOrWhiteSpace($response)) {throw 'Missing withdrawal response'}
    if ($mode -eq 'snapshot') {
        if ($response.Length -ge 460000 -or $response -cnotmatch '^[a-zA-Z0-9+/]+={0,2}$') {throw 'Malformed snapshot'}
        $bytes=[Convert]::FromBase64String($response)
        if ([Convert]::ToBase64String($bytes) -cne $response) {throw 'Snapshot encoding'}
    } else {
        $lines=@($response -split '\r?\n')
        foreach ($notice in ($lines | Select-Object -SkipLast 1)) {
            if ($notice -cnotmatch '^deployment(\.apps)?/(controller|source|target|client|witness|webhook|observer)$' -and
              -not ($mode -eq 'kept' -and $notice -cmatch '^C10 retained inventory, no unpin, no native retirement, no verified removal of cgroup$')) {
                throw 'Unexpected output, retain the transport log for independent verification'
            }
        }
        if ($mode -eq 'quiesce') {
            $proof=ConvertFrom-Json -InputObject $lines[-1] -AsHashtable
            if ($proof.retire_exit -ne 0 -or $proof.archives_sha256 -cne $CopyA) {throw 'No retirement proof'}
        }
        $bytes=[Text.Encoding]::UTF8.GetBytes($lines[-1]+[char]10)
    }
    $stream=[IO.File]::Open($request.File,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)} finally {$stream.Dispose()}
    $checked=& $Python @opts --finish
    if ($LASTEXITCODE -ne 0) {throw 'Receipt verification failed, response retained'}
    ConvertFrom-Json -InputObject ($checked -join [char]10)
}
