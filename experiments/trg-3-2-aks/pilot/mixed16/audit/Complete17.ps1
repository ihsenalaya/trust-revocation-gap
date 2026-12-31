# Withdrawal only. No eBPF retirement claim, no second exec on a terminated Pod.
function Complete-Trg17Withdrawal {
    param([string]$Directory,[string]$ClusterUID,[string]$Root32,
          [string]$CopyA,[string]$CopyB,[string]$SnapA,[string]$SnapB,
          [string]$InventoryA,[string]$InventoryB,[string]$Python,
          [string]$PreviousA,[string]$PreviousB,[string]$Stage)
    $ErrorActionPreference='Stop'
    if($Stage -cne 'Kept' -or (Split-Path -Leaf $Directory) -cne 'trg32-pilot-c-17-run'){throw 'scope'}
    $log=Join-Path $Directory 'closure-Quiesce-1798732694934.private'
    $sha=(Get-FileHash $log).Hash.ToLowerInvariant()
    if($PreviousA -cne $sha -or $PreviousB -cne $sha -or $sha -cne '3a1261da3faf737ca247c332ba816b7b88537f806ac5fc6763c2284a99423061'){throw 'prior copies'}
    $markers=@(Get-Content $log | Where-Object {$_ -ceq 'trg32-permit-cleared:trg32-pilot-c-17'})
    if($markers.Count -ne 1 -or $CopyA -cne $CopyB -or $SnapA -cne $SnapB -or $InventoryA -cne $InventoryB){throw 'proof'}
    $helper=Join-Path $PSScriptRoot 'after_timeout17.py'
    $opts=@('-I','-B',$helper,'--stage','kept','--directory',$Directory,'--cluster-uid',$ClusterUID,'--copies',$CopyA,$CopyB,'--snap',$SnapA,$SnapB,'--inventory',$InventoryA,$InventoryB)
    $raw=& $Python @opts
    if($LASTEXITCODE){throw 'precheck'}
    $q=ConvertFrom-Json -InputObject ($raw -join [char]10) -AsHashtable
    if(!$q.Command -or $q.Files.Count -lt 9 -or (Test-Path $q.File)){throw 'incomplete request or existing receipt'}
    $answer=Invoke-TrgKubectl $q.Command @($q.Files)
    $lines=($answer -join [char]10).TrimEnd([char[]]@(13,10)) -split '\r?\n'
    $receipt=Confirm-TrgMixedKeptLines -Lines $lines -Trial C17
    $s=Split-Path -Parent $q.File
    $items=@{($q.File)=$receipt; (Join-Path $s 'permit-c17.txt')=$markers[0]}
    foreach($path in $items.Keys){
      $b=[Text.Encoding]::UTF8.GetBytes($items[$path]+[char]10)
      $f=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
      try {$f.Write($b,0,$b.Length);$f.Flush($true)} finally {$f.Dispose()}
    }
    $check=& $Python @opts --finish
    if($LASTEXITCODE){throw 'finish'}
    $check
}
