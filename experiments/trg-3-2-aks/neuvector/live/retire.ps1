# Dot-source beside retire_ticket.py. Only ticket.json and the generated .sh are attached.
function Invoke-TrgNvRetirementStep {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet("preserve","verify","release")][string]$Stage,
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)]$Uids,
        [Parameter(Mandatory)][string]$Python,
        [byte[]]$Left,
        [byte[]]$Right
    )
    $ErrorActionPreference="Stop"
    $folder=(Get-Item -LiteralPath $Path -ErrorAction Stop).FullName
    $sealedFile=Join-Path $folder "journal.private.json"
    $stageDir=Join-Path $folder ("private-"+$Stage+"-"+[guid]::NewGuid().ToString("N"))
    $rootCheck=@([string]$Uids[0],[string]$Uids[3],[string]$Uids[2])
    $pattern='^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$'
    foreach($part in $rootCheck){ if($part -cnotmatch $pattern){ throw "scope_uid" } }
    if(($rootCheck|Select-Object -Unique).Count -ne 3){throw "scope_repeat"}
    $helper=Join-Path $PSScriptRoot "retire_ticket.py"
    if($Stage -eq "preserve"){
        if($Left -or $Right -or (Test-Path -LiteralPath $sealedFile)){throw "preserve_conflict"}
        $reply=& $Python -I -B $helper $Stage $folder $stageDir
    }else{
        if(!$Left -or !$Right -or [Object]::ReferenceEquals($Left,$Right)){throw "read_both_accounts"}
        $blob=@{left=[Convert]::ToBase64String($Left);right=[Convert]::ToBase64String($Right)} | ConvertTo-Json -Compress
        $reply=$blob | & $Python -I -B $helper $Stage $folder $stageDir
    }
    if($LASTEXITCODE -ne 0 -or !$reply){throw "local_$Stage"}
    $proof=$reply|ConvertFrom-Json -AsHashtable
    if($Stage -eq "verify"){
        if($proof.verified -ne $true -or $proof.sha256 -cne (Get-FileHash -LiteralPath $sealedFile).Hash.ToLowerInvariant()){throw "invalid_journal"}
        return [pscustomobject]$proof
    }
    $ticket=Join-Path $stageDir "ticket.json"
    $scriptFile=Join-Path $stageDir "$Stage.sh"
    $s=Get-Content -Raw -LiteralPath $ticket -Encoding utf8|ConvertFrom-Json -AsHashtable -Depth 40
    if($s.run -cnotmatch '^nv32h-0[1-8]-[12]$' -or $s.phase -cnotin @("qualification","comparison") -or
       ($Stage -eq "release" -and $s.phase -cne "qualification") -or $s.cluster -cne $rootCheck[0] -or
       $s.namespace -cne $rootCheck[1] -or $s.journal_namespace -cne $rootCheck[2] -or
       $s.status.node -cnotmatch $pattern -or $s.status.boot -cnotmatch $pattern){throw "retirement_scope"}
    $ticketHash=(Get-FileHash -LiteralPath $ticket).Hash.ToLowerInvariant()
    $scriptHash=(Get-FileHash -LiteralPath $scriptFile).Hash.ToLowerInvariant()
    if($ticketHash -cne $proof.ticket -or $scriptHash -cne $proof.script){throw "retirement_changed"}
    $shell="set -eu; printf '%s  %s\n' '$scriptHash' '$Stage.sh' '$ticketHash' 'ticket.json' | sha256sum --quiet -c -; "+
           "KUBE_SYSTEM_UID=$($rootCheck[0]) NS_UID=$($rootCheck[1]) JOURNAL_NS_UID=$($rootCheck[2]) NODE_UID=$($s.status.node) BOOT_ID=$($s.status.boot) bash $Stage.sh ticket.json"
    $privateReply=Invoke-TrgKubectl $shell @($scriptFile,$ticket)
    $lines=($privateReply -join [Environment]::NewLine) -split '\r?\n'
    $hasJournal=@($s.created|Where-Object {$_.ns -ceq "trg31-hc-u" -and $_.kind -ceq "ConfigMap" -and $_.name -ceq $s.run}).Count -eq 1
    $result=[ordered]@{Run=$s.run;Phase=$s.phase;HasJournal=$hasJournal;JournalPath=$null;SHA256=$null;Released=$false}
    if($Stage -eq "release"){
        if(!$hasJournal -or @($lines|Where-Object {$_ -ceq "Released old journal name, immutable archive preserved"}).Count -ne 1){throw "release_inconclusive"}
        $result.Released=$true
    }else{
        $encoded=@($lines|Where-Object {$_ -cmatch '^PRIVATE_JOURNAL_B64 '})
        if(!$hasJournal){
            if($encoded.Count -ne 0 -or @($lines|Where-Object {$_ -ceq "NO_JOURNAL_CREATED"}).Count -ne 1){throw "missing_journal_conflict"}
            return [pscustomobject]$result
        }
        if($encoded.Count -ne 1 -or $encoded[0] -cnotmatch '^PRIVATE_JOURNAL_B64 [A-Za-z0-9+/]+={0,2}$'){throw "private_journal_response"}
        $raw=[Convert]::FromBase64String($encoded[0].Substring("PRIVATE_JOURNAL_B64 ".Length))
        if(!$raw.Length -or $raw[-1] -ne 10){throw "truncated_journal"}
        $sink=[IO.File]::Open($sealedFile,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try{$sink.Write($raw,0,$raw.Length); $sink.Flush($true)} finally{$sink.Dispose()}
        if([Convert]::ToBase64String([IO.File]::ReadAllBytes($sealedFile)) -cne [Convert]::ToBase64String($raw)){throw "local_journal_write"}
    }
    $result.JournalPath=$sealedFile
    $result.SHA256=(Get-FileHash -LiteralPath $sealedFile).Hash.ToLowerInvariant()
    return [pscustomobject]$result
}

function Invoke-TrgNvPreserve {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path,[Parameter(Mandatory)]$Uids,[Parameter(Mandatory)][string]$Python)
    Invoke-TrgNvRetirementStep -Stage preserve @PSBoundParameters
}

function Test-TrgNvJournal {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path,[Parameter(Mandatory)]$Uids,[Parameter(Mandatory)][string]$Python,
          [Parameter(Mandatory)][byte[]]$Left,[Parameter(Mandatory)][byte[]]$Right)
    Invoke-TrgNvRetirementStep -Stage verify @PSBoundParameters
}

function Invoke-TrgNvRelease {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path,[Parameter(Mandatory)]$Uids,[Parameter(Mandatory)][string]$Python,
          [Parameter(Mandatory)][byte[]]$Left,[Parameter(Mandatory)][byte[]]$Right)
    Invoke-TrgNvRetirementStep -Stage release @PSBoundParameters
}
