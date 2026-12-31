function Invoke-TrgDetachedSix {
    [CmdletBinding()]
    param(
       [Parameter(Mandatory)][string]$Directory,[Parameter(Mandatory)][string]$Root32,
       [Parameter(Mandatory)][ValidateSet("21","22")][string]$Trial,
       [Parameter(Mandatory)][string]$ClusterUID,[Parameter(Mandatory)][string]$Python,
       [Parameter(Mandatory)][string]$CopyA,[Parameter(Mandatory)][string]$CopyB,
       [Parameter(Mandatory)][string]$SnapA,[Parameter(Mandatory)][string]$SnapB,
       [Parameter(Mandatory)][string]$InventoryA,[Parameter(Mandatory)][string]$InventoryB,
       [Parameter(Mandatory)][ValidatePattern('^r[0-9]{2}$')][string]$Before,
       [Parameter(Mandatory)][ValidatePattern('^r[0-9]{2}$')][string]$After,
       [Parameter(Mandatory)][ValidatePattern('^r[0-9]{2}$')][string]$Id,
       [switch]$Apply)
    $ErrorActionPreference='Stop'
    if ((Resolve-Path "$Root32/audit/bpfs").Path -ine $PSScriptRoot -or $ClusterUID -cnotmatch '^[0-9a-f-]{36}$'){throw 'scope'}
    foreach($s in $CopyA,$CopyB,$SnapA,$SnapB,$InventoryA,$InventoryB){if ($s -cnotmatch '^[0-9a-f]{64}$'){throw 'copies'}}
    $path=Join-Path $Directory "six-$Trial-$Id"
    if(Test-Path $path){throw 'id exists'}
    $ok=& $Python -I -B "$PSScriptRoot/verify_release.py" --work $Directory --trial $Trial --before $Before --after $After --id $Id --cluster $ClusterUID --copies $CopyA $CopyB --snap $SnapA $SnapB --inventory $InventoryA $InventoryB
    if($LASTEXITCODE -ne 0 -or $ok -cne 'verified-six'){throw 'Local release evidence rejected'}
    if(!$Apply){return 'local checks only'}
    $cfg=Join-Path $path 'bpfs-scope.json'
    $file1=Join-Path $path 'links.py'
    $file2=Join-Path $path 'links_check.sh'
    $csha=(Get-FileHash $cfg).Hash.ToLowerInvariant()
    $code=(Get-FileHash $file1).Hash.ToLowerInvariant()
    $shell=(Get-FileHash $file2).Hash.ToLowerInvariant()
    $cmd="set -eu; sha256sum --quiet -c - <<'CHECK'" + [char]10 + "$csha  bpfs-scope.json"+[char]10+"$shell  links_check.sh"+[char]10+"$code  links.py"+[char]10+"CHECK"+[char]10+'rc=0; bash links_check.sh 2>stderr || rc=$?; echo rc-$rc;tail -c 640 stderr'
    $answer=Invoke-TrgKubectl $cmd @($cfg,$file1,$file2)
    $raw=($answer -join [char]10).Trim()
    [IO.File]::WriteAllText("$path/receipt.private",$raw)
    $lines=$raw -split '\r?\n'
    if($lines.Count -lt 3 -or $lines[1] -cne 'retired-six' -or $lines[2] -cne 'rc-0'){throw "Check receipt six-$Trial-$Id"}
    $q=$lines[0]|ConvertFrom-Json
    if(!$q.pod_removed -or $q.code -cne $code -or $q.probe.status -cne 'six-pins-removed' -or $q.probe.samples -ne 2 -or !$q.probe.detached -or $q.probe.remaining -ne 0){throw 'projection'}
    [pscustomobject]@{Trial=$Trial;Id=$Id;Status=$q.probe.status;PodRemoved=$q.pod_removed;ReceiptSHA256=(Get-FileHash "$path/receipt.private").Hash}
}
