# Withdrawal only. No eBPF retirement claim, no second exec on a terminated Pod.
function Complete-Trg19Withdrawal {
    param([string]$Directory,[string]$ClusterUID,[string]$Root32,
          [string]$CopyA,[string]$CopyB,[string]$SnapA,[string]$SnapB,
          [string]$InventoryA,[string]$InventoryB,[string]$Python,
          [switch]$Scan,[string]$PreviousA,[string]$PreviousB,[string]$Stage)
    $ErrorActionPreference='Stop'
    if($Stage -cne 'Kept' -or (Split-Path -Leaf $Directory) -cne 'trg32-pilot-c-19-run'){throw 'scope'}
    $log=Join-Path $Directory 'closure-Quiesce-1798737769821.private'
    $sha=(Get-FileHash $log).Hash.ToLowerInvariant()
    if($PreviousA -cne $sha -or $PreviousB -cne $sha -or $sha -cne '948973347551a40d3472c7f3a8e6b754809e559ab06ee14ef3f37f9a1f4484c8'){throw 'prior copies'}
    $markers=@(Get-Content $log | Where-Object {$_ -ceq 'trg32-permit-cleared:trg32-pilot-c-19'})
    if($markers.Count -ne 1 -or $CopyA -cne $CopyB -or $SnapA -cne $SnapB -or $InventoryA -cne $InventoryB){throw 'proof'}
    $helper=Join-Path $PSScriptRoot 'after_timeout19.py'
    $opts=@('-I','-B',$helper,'--stage','kept','--directory',$Directory,'--cluster-uid',$ClusterUID,'--copies',$CopyA,$CopyB,'--snap',$SnapA,$SnapB,'--inventory',$InventoryA,$InventoryB)
    if($Scan){$opts+="--rescan"}
    $raw=& $Python @opts
    if($LASTEXITCODE){throw 'precheck'}
    $q=ConvertFrom-Json -InputObject ($raw -join [char]10) -AsHashtable
    if(!$q.Command -or $q.Files.Count -lt 9 -or (Test-Path $q.File)){throw 'incomplete request or existing receipt'}
    $answer=Invoke-TrgKubectl $q.Command @($q.Files)
    $lines=($answer -join [char]10).TrimEnd([char[]]@(13,10)) -split '\r?\n'
    $s=Split-Path -Parent $q.File
    if($Scan) {
        $scanItem=$lines[-1]|ConvertFrom-Json
        if($scanItem.retry -cne 'trg32-pilot-c-19' -or $scanItem.hold.phase -cne 'Failed' -or !$scanItem.probe.retained_inventory_verified){throw 'inventory'}
        $items=@{(Join-Path $s 'inventory19b.json')=$lines[-1]}
    } else {
        $receipt=Confirm-TrgMixedKeptLines -Lines $lines -Trial C19
        $items=@{($q.File)=$receipt; (Join-Path $s 'permit-c19.txt')=$markers[0]}
    }
    foreach($path in $items.Keys){
      $b=[Text.Encoding]::UTF8.GetBytes($items[$path]+[char]10)
      $f=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
      try {$f.Write($b,0,$b.Length);$f.Flush($true)} finally {$f.Dispose()}
    }
    if($Scan){return}
    $check=& $Python @opts --finish
    if($LASTEXITCODE){throw 'finish'}
    $check
}
