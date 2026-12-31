function Invoke-TrgLinks {
    [CmdletBinding()]
    param([string]$Directory,[string]$Root32,[ValidateSet('21','22')][string]$Trial,
       [ValidateSet('before','after')][string]$Phase,[string]$Registry,[ValidatePattern('^r[0-9]{2}$')][string]$Id)
    $ErrorActionPreference='Stop'
    if ((Resolve-Path "$Root32/audit/bpfs").Path -ine $PSScriptRoot -or $Registry -cnotmatch '^[a-z0-9]{5,50}\.azurecr\.io$' -or
      $Trial -cnotmatch '^2[12]$' -or $Phase -cnotmatch '^(before|after)$' -or $Id -cnotmatch '^r[0-9]{2}$'){throw 'scope'}
    $run="trg32-pilot-c-$Trial"
    $d=Join-Path $Directory "$run-run"
    $i=Get-Content "$d/inventory.json" -Raw|ConvertFrom-Json
    $v=Get-Content "$d/settings.json" -Raw|ConvertFrom-Json
    if($i.run -cne $run -or $v.run -cne $run -or $v.nodes[0] -cne $i.nodes[0] -or
       $v.images.agent -cne "$Registry/trg/idle32-agent@sha256:da2c7cadb9cc65499993fc877cfdc73933e844d80f018e8733a3cafcff441b30" -or
       $v.images.probe -cne "$Registry/trg/d32-probes@sha256:d6b8c659fea578c2cc87bffd9b1ca43561ff164f6f00b269dde957ccf299d51a"){throw 'prior inventory'}
    $file1=(Resolve-Path "$PSScriptRoot/links.py").Path
    $file2=(Resolve-Path "$PSScriptRoot/links_check.sh").Path
    $code=(Get-FileHash $file1).Hash.ToLowerInvariant()
    $shell=(Get-FileHash $file2).Hash.ToLowerInvariant()
    $path=Join-Path $Directory "links-$Trial-$Id"
    if(Test-Path $path){throw 'id exists'}
    [void][IO.Directory]::CreateDirectory($path)
    $cfg=Join-Path $path 'bpfs-scope.json'
    $spec=@{id=$Id;run=$run;phase=$Phase;node=$i.nodes[0];nodeuid=$i.node_uids[0];boot=$i.boots[0]
       cluster=$i.cluster_uid;system=$i.system_uid;protected=$i.namespace_uid;code=$code
       ata=$i.assessment_uid;workload=$i.workload_uid;probe=$v.images.probe.Split(':')[-1]
       journal=$i.journal_uid;agent=$v.images.agent
       image="$Registry/trg/hc-pilot@sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824"}
    if($Phase -eq "after"){
        $eligible=@()
        foreach($old in Get-ChildItem -LiteralPath $Directory -Filter "links-$Trial-r*" -Directory){
            $prior=Join-Path $old.FullName 'receipt.private'
            if(!(Test-Path -LiteralPath $prior)){continue}
            $lines=@(Get-Content -LiteralPath $prior)
            if($lines.Count -ne 3 -or $lines[1] -cne "links-complete" -or $lines[2] -cne "rc-0"){continue}
            $entry=$lines[0]|ConvertFrom-Json
            if($entry.code -ceq $code -and $entry.probe.phase -ceq 'before' -and $entry.probe.status -ceq 'attached' -and $entry.pod_removed -eq $true){$eligible+=$entry}
        }
        if($eligible.Count -eq 1){$spec.expected=$eligible[0].holder}
    }
    [IO.File]::WriteAllText($cfg,($spec|ConvertTo-Json -Depth 6 -Compress))
    $csha=(Get-FileHash $cfg).Hash.ToLowerInvariant()
    $cmd="set -eu; sha256sum --quiet -c - <<'CHECK'" + [char]10 + "$csha  bpfs-scope.json"+[char]10+"$shell  links_check.sh"+[char]10+"$code  links.py"+[char]10+"CHECK"+[char]10+'rc=0; bash links_check.sh 2>stderr || rc=$?; echo rc-$rc;tail -c 640 stderr'
    $answer=Invoke-TrgKubectl $cmd @($cfg,$file1,$file2)
    $raw=($answer -join [char]10).Trim()
    [IO.File]::WriteAllText("$path/receipt.private",$raw)
    $lines=$raw -split '\r?\n'
    if($lines.Count -lt 3 -or $lines[1] -cne 'links-complete' -or $lines[2] -cne 'rc-0'){throw "Check receipt links-$Trial-$Id"}
    $q=$lines[0]|ConvertFrom-Json
    if(!$q.pod_removed -or $q.code -cne $code -or $q.probe.phase -cne $Phase -or $q.probe.samples -ne 2){throw 'projection'}
    [pscustomobject]@{Trial=$Trial;Id=$Id;Phase=$Phase;Status=$q.probe.status;Grant=$q.probe.grant;Pending=$q.probe.pending;
        PodRemoved=$q.pod_removed;ReceiptSHA256=(Get-FileHash "$path/receipt.private").Hash}
}
