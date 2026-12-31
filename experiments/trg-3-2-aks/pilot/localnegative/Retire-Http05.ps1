# Local adaptation of the signed-name checks only. No mutation when dot-sourced.
function Invoke-TrgHttp05Journal {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Root,
        [Parameter(Mandatory)][ValidateSet("preserve","verify","release")][string]$Stage,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)]$Uids,
        [Parameter(Mandatory)][string]$Python,
        [byte[]]$Left,
        [byte[]]$Right,
        [switch]$CheckOnly
    )
    $ErrorActionPreference="Stop"
    $base=Get-Item -LiteralPath $Root -ErrorAction Stop
    $phase=$base.Name
    if(!$base.PSIsContainer -or $base.LinkType -or $base.Parent.LinkType){throw 'bad_root'}
    if($phase -ceq "qualification"){
        $pin="8c17428d8a13c1d4d2d29c310f3fc6606c3558a31e31ed51c9157967ed723061"
        $pattern='^nv32h-01-[12]-h5q$'
    }elseif($phase -ceq "comparison"){
        if($Stage -eq "release"){throw 'never_release_nominal'}
        $pin="f0f27942768fe1f712358468fe29f7d2888477ff18cf1f7be206ee475396fb16"
        $pattern='^nv32h-0[1-8]-[12]-h5$'
    }else{throw 'unknown_phase'}
    $sums=Join-Path $base.Parent.FullName "SHA256SUMS"
    if((Get-Item -LiteralPath $sums).LinkType -or (Get-FileHash -LiteralPath $sums).Hash.ToLowerInvariant() -cne $pin){throw 'edition_drift'}
    $locked=@{}
    foreach($line in [IO.File]::ReadAllLines($sums)){
        if($line -cnotmatch '^([a-f0-9]{64})  ([a-zA-Z0-9_/.-]+)$'){throw 'manifest'}
        $rel=$Matches[2]
        if(!$rel.StartsWith($phase+"/",[StringComparison]::Ordinal)){continue}
        if($rel.Contains("..") -or $locked.ContainsKey($rel)){throw 'path'}
        $locked[$rel]=$Matches[1]
    }
    $seen=0
    foreach($file in Get-ChildItem -LiteralPath $base.FullName -Recurse -Force){
        if($file.LinkType){throw 'symlink'}
        if($file.PSIsContainer){continue}
        $key=$phase+"/"+$file.FullName.Substring($base.FullName.Length+1).Replace("\","/")
        if(!$locked.ContainsKey($key) -or (Get-FileHash -LiteralPath $file.FullName).Hash.ToLowerInvariant() -cne $locked[$key]){throw 'edition_file'}
        $seen++
    }
    if($seen -lt 10 -or $seen -ne $locked.Count){throw 'edition_count'}
    $live=Join-Path $base.FullName 'edition/neuvector/live'
    $source=[IO.File]::ReadAllText((Join-Path $live 'retire.ps1'))
    $old='^nv32h-0[1-8]-[12]$'
    $bound='$s.phase -cnotin @("qualification","comparison")'
    $location='Join-Path $PSScriptRoot "retire_ticket.py"'
    foreach($s in @($old,$bound,$location)){
        if([regex]::Matches($source,[regex]::Escape($s)).Count -ne 1){throw 'unexpected_source'}
    }
    $helper=Join-Path $live 'retire_ticket.py'
    $source=$source.Replace($old,$pattern).Replace($bound,('$s.phase -cne "' + $phase + '"')).Replace($location,("'"+$helper.Replace("'","''")+"'"))
    . ([ScriptBlock]::Create($source))
    if($CheckOnly){return [pscustomobject]@{Phase=$phase;Pattern=$pattern;Files=$seen;Manifest=$pin}}
    $arguments=@{Stage=$Stage;Path=$Path;Uids=$Uids;Python=$Python}
    if($PSBoundParameters.ContainsKey("Left")){$arguments.Left=$Left}
    if($PSBoundParameters.ContainsKey("Right")){$arguments.Right=$Right}
    Invoke-TrgNvRetirementStep @arguments
}