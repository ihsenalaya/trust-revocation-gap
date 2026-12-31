# The caller supplies Invoke-TrgKubectl and both independent readback hashes.
function Invoke-TrgC05Inventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('Inspect','Access')][string]$Stage,
        [Parameter(Mandatory)][string]$Directory,
        [Parameter(Mandatory)][string]$ClusterUID,
        [Parameter(Mandatory)][string]$Root32,
        [Parameter(Mandatory)][string]$CopyA,
        [Parameter(Mandatory)][string]$CopyB,
        [Parameter(Mandatory)][string]$SnapA,
        [Parameter(Mandatory)][string]$SnapB,
        [string]$InventoryA,[string]$InventoryB,[string]$Python='python'
    )
    $ErrorActionPreference='Stop'
    $source=Join-Path $Root32 'pilot/direct/inspect05/render.py'
    if ((Resolve-Path -LiteralPath $source).Path -ne (Join-Path $PSScriptRoot 'render.py')) {throw 'Reader path mismatch'}
    $opts=@('-I','-B',$source,'--stage',$Stage.ToLowerInvariant(),'--directory',$Directory,'--cluster-uid',$ClusterUID,
            '--copies',$CopyA,$CopyB,'--snap',$SnapA,$SnapB)
    if ($Stage -eq 'Access') {
        if ($InventoryA -notmatch '^[a-f0-9]{64}$' -or $InventoryA -ne $InventoryB) {throw 'Inventory re-reads required'}
        $opts+=@('--inventory',$InventoryA,$InventoryB)
    }
    $raw=& $Python @opts
    if ($LASTEXITCODE -ne 0) {throw 'Preparation failed, not invoking'}
    $request=ConvertFrom-Json -InputObject ($raw -join [char]10) -AsHashtable
    if (-not $request.Command -or $request.Files.Count -lt 20) {throw 'Incomplete request'}
    $answer=Invoke-TrgKubectl $request.Command @($request.Files)
    $response=($answer -join [char]10).TrimEnd([char[]]@(13,10))
    if ([string]::IsNullOrWhiteSpace($response)) {throw 'No receipt'}
    $bytes=[Text.Encoding]::UTF8.GetBytes($response+[char]10)
    $stream=[IO.File]::Open($request.File,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)} finally {$stream.Dispose()}
    if ($Stage -eq 'Inspect') {
        $obj=ConvertFrom-Json -InputObject $response -AsHashtable
        if ($obj.retry -cne 'trg32-pilot-c-05' -or $obj.retirement -cne 'not-certified' -or
            $obj.probe.retained_inventory_verified -ne $true -or $obj.probe.pins_removed -ne $false) {
            throw 'Inventory inconclusive, retained. No permissions withdrawn.'
        }
    } elseif ($response -notmatch '(?m)^verified withdrawal of named permissions; no namespace, journal, state or Secret removed\s*$') {
        throw 'Withdrawal inconclusive, retain logs and check live objects'
    }
    [pscustomobject]@{File=$request.File; SHA256=(Get-FileHash -LiteralPath $request.File).Hash.ToLowerInvariant()
       Stage=$Stage; Retirement='not-certified'; HostPins='retained'}
}
