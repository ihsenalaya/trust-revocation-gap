# Dot-source only. All live transport is injected by the operator.
function Invoke-TrgC05Close {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('Snapshot','Quiesce','Access')][string]$Stage,
        [Parameter(Mandatory)][string]$Directory,
        [Parameter(Mandatory)][string]$ClusterUID,
        [Parameter(Mandatory)][string]$Root32,
        [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$CopyA,
        [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$CopyB,
        [string]$SnapA,[string]$SnapB,[string]$RetireA,[string]$RetireB,
        [string]$Reassembled,
        [string]$Python='python'
    )
    $ErrorActionPreference='Stop'
    if (-not $Reassembled) {$Reassembled=Join-Path $Directory 'reassembled'}
    $helper=Join-Path $PSScriptRoot 'close_c05.py'
    $mode=$Stage.ToLowerInvariant()
    $opts=@('-I','-B',$helper,'--stage',$mode,'--directory',$Directory,'--root32',$Root32,
        '--reassembled',$Reassembled,'--cluster-uid',$ClusterUID,'--copies',$CopyA,$CopyB)
    if ($mode -ne 'snapshot') {
        if ($SnapA -notmatch '^[0-9a-f]{64}$' -or $SnapA -ne $SnapB) {throw 'Snapshot tar re-reads required'}
        $opts+=@('--snap',$SnapA,$SnapB)
    }
    if ($mode -eq 'access') {
        if ($RetireA -notmatch '^[0-9a-f]{64}$' -or $RetireA -ne $RetireB) {throw 'Both retire receipt re-reads required'}
        $opts+=@('--retire',$RetireA,$RetireB)
    }
    $raw=& $Python @opts
    if ($LASTEXITCODE -ne 0) {throw 'C05 local verification failed before invocation'}
    $request=ConvertFrom-Json -InputObject ($raw -join [char]10) -AsHashtable
    $attachments=[string[]]$request.Files
    if (-not $request.Command -or $attachments.Count -lt 9) {throw 'Incomplete request'}
    $answer=Invoke-TrgKubectl $request.Command @($attachments)
    $response=($answer -join [char]10).TrimEnd([char[]]@(13,10))
    if ([string]::IsNullOrWhiteSpace($response)) {throw 'No withdrawal response'}
    if ($mode -eq 'snapshot') {
        if ($response.Length -ge 460000 -or $response -cnotmatch '^[a-zA-Z0-9+/]+={0,2}$') {throw 'Malformed snapshot'}
        $bytes=[Convert]::FromBase64String($response)
        if ([Convert]::ToBase64String($bytes) -cne $response) {throw 'Snapshot encoding'}
    } else {
        # The command bridge may merge kubectl patch notices (stderr) into stdout.
        $lines=@($response -split '\r?\n')
        foreach ($notice in ($lines | Select-Object -SkipLast 1)) {
            if ($notice -cnotmatch '^deployment(\.apps)?/(controller|source|target|client|witness|webhook|observer)$') {
                throw 'Unexpected output, retain the transport log for manual verification'
            }
        }
        $bytes=[Text.Encoding]::UTF8.GetBytes($lines[-1]+[char]10)
    }
    $stream=[IO.File]::Open($request.File,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)} finally {$stream.Dispose()}
    $checked=& $Python @opts --finish
    if ($LASTEXITCODE -ne 0) {throw 'C05 local receipt verification failed, response retained'}
    ConvertFrom-Json -InputObject ($checked -join [char]10)
}
