# Operator-provided Invoke-TrgKubectl is the sole transport.
function Confirm-TrgMixedKeptLines {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]]$Lines,[Parameter(Mandatory)][ValidateSet('C16','C17')][string]$Trial)
    $done='verified withdrawal of named permissions; no namespace, journal, state or Secret removed'
    $kept="$Trial retained inventory, no unpin, no native retirement, no verified removal of cgroup"
    # A single webhook scale-to-zero notice can precede the two proof lines.
    if ($Lines.Count -eq 3 -and $Lines[0] -ceq 'deployment.apps/webhook') {
        $Lines=$Lines[1..2]
    }
    if ($Lines.Count -ne 2 -or
       -not (($Lines[0] -ceq $done -and $Lines[1] -ceq $kept) -or
             ($Lines[1] -ceq $done -and $Lines[0] -ceq $kept))) {
        throw 'Unexpected kept receipt. Preserve raw output and inspect it without rerunning the action.'
    }
    # Keep the byte-identical final permission receipt expected by restore.py.
    return $done
}
function Invoke-TrgMixedClose {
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
    $helper=Join-Path $PSScriptRoot 'close_idle.py'
    if ((Resolve-Path -LiteralPath (Join-Path $Root32 'pilot/mixed16/audit/close_idle.py')).Path -ne $helper) {
        throw 'Reader path mismatch'
    }
    if ((Split-Path -Leaf $Directory) -notmatch '^trg32-pilot-c-(16|17)-run$') {throw 'Scope'}
    $trial='C'+$Matches[1]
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
        if ($mode -in @('quiesce','kept')) {
            $marker="trg32-permit-cleared:trg32-pilot-c-"+$trial.Substring(1)
            if (@($lines | Where-Object {$_ -ceq $marker}).Count -ne 1) {throw 'Permit receipt missing'}
            $lines=@($lines | Where-Object {$_ -cne $marker})
        }
        if ($mode -eq 'kept') {
            $lines=@(Confirm-TrgMixedKeptLines -Lines $lines -Trial $trial)
        } else {
            foreach ($notice in ($lines | Select-Object -SkipLast 1)) {
                if ($notice -cnotmatch '^deployment(\.apps)?/(controller|source|target-i16|target-i17|client|witness|webhook|observer)$') {
                    throw 'Unexpected output, retain the transport log for independent verification'
                }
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
    $proof=ConvertFrom-Json -InputObject ($checked -join [char]10)
    if ($mode -in @('quiesce','kept')) {
        $path=Join-Path (Split-Path -Parent $request.File) ('permit-'+$trial.ToLowerInvariant()+'.txt')
        $bytes=[Text.Encoding]::UTF8.GetBytes($marker+[char]10)
        $stream=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try {$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)} finally {$stream.Dispose()}
        $proof | Add-Member NoteProperty PermitFile $path
        $proof | Add-Member NoteProperty PermitSHA256 (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    $proof
}
function Restore-TrgMixedTemplates {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Directory,[Parameter(Mandatory)][string]$ClusterUID,
          [Parameter(Mandatory)][string]$PrefixA,[Parameter(Mandatory)][string]$PrefixB,[string]$Python='python')
    $ErrorActionPreference='Stop'
    if ($ClusterUID -notmatch '^[0-9a-f-]{36}$' -or $PrefixA -cnotmatch '^[0-9a-f]{64}$' -or $PrefixA -cne $PrefixB) {throw 'Scope'}
    $files=@('prefix.json','restore-input.json','end.json') | ForEach-Object {Join-Path $Directory $_}
    & $Python -E -P -B (Join-Path $PSScriptRoot 'restore.py') $Directory
    if($LASTEXITCODE -ne 0){throw 'Restore proof'}
    $file=Join-Path $Directory 'restored-mixed.json'
    if(Test-Path -LiteralPath $file){throw 'Already restored'}
    $body=(Get-FileHash -LiteralPath $files[1] -Algorithm SHA256).Hash.ToLowerInvariant()
    $end=(Get-FileHash -LiteralPath $files[2] -Algorithm SHA256).Hash.ToLowerInvariant()
    $command="KUBE_SYSTEM_UID=$ClusterUID PREFIX_A_SHA256=$PrefixA PREFIX_B_SHA256=$PrefixB BASIS_SHA256=$body END_SHA256=$end bash restore.sh"
    $reply=Invoke-TrgKubectl $command @($files+(Join-Path $PSScriptRoot 'restore.sh'))
    $raw=($reply -join [char]10).Trim()
    $obj=$raw|ConvertFrom-Json
    if($obj.prefix_sha256 -cne $PrefixA -or $obj.restored.Count -ne 6){throw 'Bad restore receipt'}
    $s=[IO.File]::Open($file,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{$bytes=[Text.Encoding]::UTF8.GetBytes($raw+[char]10);$s.Write($bytes,0,$bytes.Length);$s.Flush($true)} finally {$s.Dispose()}
    [pscustomobject]@{Stage='Restored';File=$file;SHA256=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()}
}
