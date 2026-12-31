function Invoke-TrgBpfs {
    [CmdletBinding()]
    param([string]$Directory,[string]$Root32,[string]$NodesFile,
          [string]$ClusterUID,[string]$Registry,[ValidatePattern('^r[0-9]{2}$')][string]$Id)
    $ErrorActionPreference='Stop'
    if ((Resolve-Path "$Root32/audit/bpfs").Path -ine $PSScriptRoot -or $Registry -cnotmatch '^[a-z0-9]{5,50}\.azurecr\.io$' -or
        $ClusterUID -cnotmatch '^[0-9a-f-]{36}$' -or $Id -cnotmatch '^r[0-9]{2}$'){throw 'scope'}
    $old=Get-Content "$Directory/trg32-pilot-c-19-run/inventory.json" -Raw|ConvertFrom-Json
    $b=Get-Content "$Directory/trg32-pilot-c-20-run/inventory.json" -Raw|ConvertFrom-Json
    if($old.cluster_uid -cne $ClusterUID -or $b.cluster_uid -cne $ClusterUID -or $b.system_uid -cne $old.system_uid -or
       $old.system_uid -cnotmatch '^[0-9a-f-]{36}$' -or $old.run -cne 'trg32-pilot-c-19' -or $b.run -cne 'trg32-pilot-c-20'){throw 'prior inventory'}
    $prior=@(Get-Content "$Directory/node-inventory-round3.private" -Raw|ConvertFrom-Json|ForEach-Object {$_}|Select-Object n,uid,boot)
    $nodes=@(Get-Content $NodesFile -Raw|ConvertFrom-Json|ForEach-Object {$_}|Select-Object n,uid,boot)
    foreach($rows in @($prior,$nodes)){
        if ($rows.Count -ne 2){throw 'pair'}
        foreach($row in $rows){
            if($row.n -cnotmatch '^aks-[a-z0-9-]+$' -or $row.uid -cnotmatch '^[0-9a-f-]{36}$' -or $row.boot -cnotmatch '^[0-9a-f-]{36}$'){throw 'invalid node'}
        }
        foreach($x in 'n','uid','boot'){if($rows[0].$x -ceq $rows[1].$x){throw 'duplicate'}}
    }
    foreach($i in 0,1){if($prior[$i].uid -cne $old.node_uids[$i] -or $prior[$i].boot -cne $old.boots[$i] -or $prior[$i].n -cne $old.nodes[$i]){throw 'prior nodes'}}
    $file1=(Resolve-Path "$PSScriptRoot/bpfs_read.py").Path
    $file2=(Resolve-Path "$PSScriptRoot/bpfs_check.sh").Path
    $code=(Get-FileHash $file1).Hash.ToLowerInvariant()
    $shell=(Get-FileHash $file2).Hash.ToLowerInvariant()
    $path=Join-Path $Directory "bpfs-$Id"
    if(Test-Path $path){throw 'id exists'}
    [void][IO.Directory]::CreateDirectory($path)
    $cfg=Join-Path $path 'bpfs-scope.json'
    $spec=@{id=$Id;old=$prior;nodes=$nodes;cluster=$ClusterUID;system=$old.system_uid;code=$code
       image="$Registry/trg/hc-pilot@sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824"}
    [IO.File]::WriteAllText($cfg,($spec|ConvertTo-Json -Depth 6 -Compress))
    $csha=(Get-FileHash $cfg).Hash.ToLowerInvariant()
    $cmd="set -eu; sha256sum --quiet -c - <<'CHECK'" + [char]10 + "$csha  bpfs-scope.json"+[char]10+"$shell  bpfs_check.sh"+[char]10+"$code  bpfs_read.py"+[char]10+"CHECK"+[char]10+'rc=0; bash bpfs_check.sh 2>stderr || rc=$?; echo rc-$rc;tail -c 640 stderr'
    $answer=Invoke-TrgKubectl $cmd @($cfg,$file1,$file2)
    $raw=($answer -join [char]10).Trim()
    [IO.File]::WriteAllText("$path/receipt.private",$raw)
    $lines=$raw -split '\r?\n'
    if($lines.Count -lt 4 -or $lines[2] -cne 'bpfs-complete' -or $lines[3] -cne 'rc-0'){throw "Check receipt bpfs-$Id"}
    foreach($i in 0,1){
        $q=ConvertFrom-Json -InputObject $lines[$i]
        $changed=$prior.boot -cnotcontains $nodes[$i].boot
        if($q.node -ne $i -or !$q.pod_removed -or $q.boot_changed -ne $changed -or $q.code -cne $code -or $q.probe.samples -ne 2 -or
           $q.probe.paths -ne 22 -or $q.probe.absent + $q.probe.present.Count -ne 22){throw 'projection'}
        $lines[$i]
    }
}
