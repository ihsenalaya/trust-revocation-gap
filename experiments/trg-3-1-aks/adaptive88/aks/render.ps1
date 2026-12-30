# Private manifests are emitted only to the caller's in-memory pipeline.
# Example: New-A88Manifest @opts | kubectl --context $Context create -f -
function New-A88Manifest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet("n120","n180","s120","s180")][string]$Block,
        [Parameter(Mandatory)][ValidatePattern('^[a-z0-9]{5,50}\.azurecr\.io$')][string]$Registry,
        [Parameter(Mandatory)][ValidatePattern('^sha256:[a-f0-9]{64}$')][string]$Digest,
        [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$Revision,
        [Parameter(Mandatory)][string]$Node,
        [Parameter(Mandatory)][string]$PreviousJson,
        [ValidateRange(1,99)][int]$Attempt=1,
        [string]$Python="python"
    )
    $manifest=$PreviousJson | & $Python -I -B "$PSScriptRoot/render.py" --block $Block --attempt $Attempt --registry $Registry --digest $Digest --node $Node --revision $Revision
    if($LASTEXITCODE -ne 0 -or !$manifest){throw "render"}
    $body=$manifest | ConvertFrom-Json -AsHashtable -Depth 60
    if($body.items.Count -ne 43 -or $body.items[-1].kind -ne "Pod" -or
       $body.items[-1].metadata.namespace -ne "trg-q1" -or
       $body.items[-1].spec.containers[0].image -cne "$Registry/trg/adaptive88@$Digest"){throw "shape"}
    return $manifest
}

# ReadBytes is a local script block accepting (replica index 0 or 1, blob name)
# and returning the exact bytes with unary comma, never a text conversion.
function Test-A88ReplicaPair {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet("n120","n180","s120","s180")][string]$Block,
        [Parameter(Mandatory)][ValidatePattern('^sha256:[a-f0-9]{64}$')][string]$Digest,
        [Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{40}$')][string]$Revision,
        [Parameter(Mandatory)][scriptblock]$ReadBytes,
        [ValidateRange(1,99)][int]$Attempt=1,
        [string]$Python="python"
    )
    $prefix="a88/a88-{0}-{1:00}/" -f $Block,$Attempt
    $copies=@(@{},@{})
    foreach($storeIndex in 0,1){
        $idx=& $ReadBytes $storeIndex ($prefix+"result.json")
        if($idx -isnot [byte[]]){throw "index"}
        $record=[Text.Encoding]::UTF8.GetString($idx)|ConvertFrom-Json -Depth 55
        if($record.completed -ne $true -or $record.attempts.Count -ne 3){throw "incomplete"}
        $copies[$storeIndex]["result.json"]=[Convert]::ToBase64String($idx)
        $paths=@("opening.json","clock-pre.json","clock.json")
        foreach($row in $record.attempts){
            if($row.attempt -cnotmatch '^hc[ua][0-9]{2}$' -or $row.parts.Count -notin 1..8){throw "arm"}
            $paths+=@("$($row.attempt)/plan.json","$($row.attempt)/result.json")
            foreach($part in $row.parts){
                if($part.name -cnotmatch '^evidence\.json\.gz(?:\.[0-9]{3})?$'){throw "parts"}
                $paths+="$($row.attempt)/$($part.name)"
            }
        }
        foreach($path in $paths){
            $bytes=& $ReadBytes $storeIndex ($prefix+$path)
            if($bytes -isnot [byte[]] -or $copies[$storeIndex].ContainsKey($path)){throw "read"}
            $copies[$storeIndex][$path]=[Convert]::ToBase64String($bytes)
        }
    }
    $report=ConvertTo-Json -InputObject $copies -Compress -Depth 6 | & $Python -I -B "$PSScriptRoot/review.py" $Block $Attempt $Digest $Revision
    if($LASTEXITCODE -ne 0 -or !$report){throw "replay"}
    return $report
}
