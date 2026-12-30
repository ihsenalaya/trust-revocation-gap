# Read a bounded rank range. No writes or trial execution.
param([Parameter(Mandatory)][ValidateRange(5,59)][int]$First,
 [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$Previous,
 [ValidateRange(5,60)][int]$Rank)
$ErrorActionPreference='Stop'
$hcManifest=[IO.File]::ReadAllText("$PSScriptRoot/images.json") | ConvertFrom-Json
$choices=@($hcManifest.lots | Where-Object { $_.first -eq $First })
if($choices.Count -ne 1 -or ($First-5)%3 -or $Previous -ceq ('0'*64)){throw 'HD scope'}
$hcRender=$choices[0]
$hcFirst=$First
$hcLast=[Math]::Min(60,($First+2))
$hcRevision=$hcManifest.driver.revision
$hcPrior=$Previous
if(-not $PSBoundParameters.ContainsKey('Rank')){$Rank=$hcLast}
if($Rank -lt $hcFirst -or $Rank -gt $hcLast -or $hcRender.last -ne $hcLast -or
   $hcRender.batch -cne ('r{0:00}-r{1:00}' -f $hcFirst,$hcLast) -or
   $hcRender.pairs.Count -ne $hcLast-$hcFirst+1 -or $hcRevision -cne 'f83d35977e26197181588467abc2880632b45f7d'){throw 'HD manifest'}
foreach($pair in $hcRender.pairs){
 $names=@($pair.strategy_order|ForEach-Object {
   $letter=if($_ -ceq 'Adaptive'){'a'}else{'u'}
   'hc{0}{1:00}' -f $letter,$pair.rank
 })
 if($pair.attempts){
   if(($pair.attempts -join ',') -cne ($names -join ',')){throw 'HD attempt binding'}
 }else{
   $pair | Add-Member -NotePropertyName attempts -NotePropertyValue $names
 }
}
. "$PSScriptRoot/../infra/control.ps1"
if($twin.Count -ne 2 -or $twin[0] -eq $twin[1]){throw 'HC replica identities'}

function Get-HCReceipt([int]$Number,[ValidateSet('opening','result')][string]$Kind){
    $tag='r{0:00}' -f $Number
    $copies=@(foreach($a in $twin){
        if($a -cnotmatch '\A[a-z0-9]{3,24}\z'){throw 'HC replica scope'}
        $uri="https://$a.blob.core.windows.net/trg-qualification-01/hc/$tag/$Kind.json"
        try{
            $response=Invoke-WebRequest -Method GET -Uri $uri -Headers ($bh+@{'x-ms-date'=[datetime]::UtcNow.ToString('R')}) -MaximumRedirection 0 -SkipHttpErrorCheck -TimeoutSec 12
        }catch{throw "HC $tag $Kind transport"}
        if($response.StatusCode -eq 404 -and $response.Headers['x-ms-error-code'] -contains 'BlobNotFound'){continue}
        if($response.StatusCode -ne 200 -or $response.Headers['x-ms-server-encrypted'] -notcontains 'true'){
            throw "HC $tag $Kind GET $($response.StatusCode)"
        }
        if($response.Content -is [byte[]]){[byte[]]$bytes=$response.Content}
        else{[byte[]]$bytes=$response.RawContentStream.ToArray()}
        if(!$bytes.Length -or $bytes.Length -gt 5MB){throw 'HC receipt size'}
        $sha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
        try{
            $doc=[Text.UTF8Encoding]::new($false,$true).GetString($bytes) | ConvertFrom-Json -Depth 64
        }catch{throw "HC $tag $Kind JSON"}
        if($doc.campaign -cne 'trg31-hc' -or $doc.schema -cne "trg.aks.hc.$Kind/1" -or
           $doc.rank -ne $Number -or $doc.version -cne 'AKS-3.1-multi' -or
           ($Kind -eq 'opening' -and $doc.revision -cne $hcRevision)){throw "HC $tag $Kind scope"}
        [pscustomobject]@{sha=$sha;doc=$doc}
    })
    if(!$copies.Count){return [pscustomobject]@{n=0;sha=$null;doc=$null}}
    if($copies.Count -eq 2 -and $copies[0].sha -cne $copies[1].sha){throw "HC $tag $Kind divergence"}
    [pscustomobject]@{n=$copies.Count;sha=$copies[0].sha;doc=$copies[0].doc}
}

function Get-HCField($Row,[string]$Key){
    $v=$Row.$Key
    if($null -ne $v -and ($v -isnot [string] -or $v -cnotmatch '\A[a-zA-Z0-9_]{1,96}\z')){
        throw 'HC unsafe diagnostic'
    }
    $v
}
function Get-HCArm($Arm){
    $out=[ordered]@{attempt=$Arm.attempt;strategy=$Arm.strategy;phase=(Get-HCField $Arm phase)
        acquisition_phase=(Get-HCField $Arm acquisition_phase);error=(Get-HCField $Arm error)}
    foreach($key in 'attempted','completed','archive_verified','measurement_started'){
        if($null -ne $Arm.$key){
            if($Arm.$key -isnot [bool]){throw 'HC arm flag'}
            $out[$key]=$Arm.$key
        }
    }
    foreach($key in 'requests','calls','detections','events','clock_samples'){
        if($null -ne $Arm.$key){$out[$key]=[long]$Arm.$key}
    }
    foreach($key in 'result_sha256','plan_sha256','compressed_sha256','arm_sha256'){
        if($null -ne $Arm.$key){
            if($Arm.$key -cnotmatch '\A[0-9a-f]{64}\z'){throw 'HC arm digest'}
            $out[$key]=$Arm.$key
        }
    }
    $out
}

# Reverse read order prevents a new opening from racing a predecessor still
# being published. Nothing is written and no token, UID or journal is returned.
$hcOpen=@{}
$hcResults=@{}
for($i=$hcLast;$i -ge $hcFirst;$i--){
    $hcResults[$i]=Get-HCReceipt $i result
    $hcOpen[$i]=Get-HCReceipt $i opening
}
$hcSession=$null
$hcEnd=0L
$hcExpected=$hcPrior
$hcCanOpen=$true
$hcRows=@(foreach($i in $hcFirst..$hcLast){
    $p=$hcRender.pairs[$i-$hcFirst]
    $tag='r{0:00}' -f $i
    if($p.rank -ne $i -or $p.pair -cnotmatch '\Ap5v3-(120|180)-(0[1-9]|[12][0-9]|30)\z' -or
       $p.attempts.Count -ne 2 -or ($p.strategy_order -join '/') -cnotin 'Adaptive/PeriodicUniform','PeriodicUniform/Adaptive'){
        throw "HC $tag pair"
    }
    $op=$hcOpen[$i]
    $res=$hcResults[$i]
    $x=[ordered]@{rank=$i;pair=$p.pair;open=$op.n;sealed=$res.n;opening_sha=$op.sha;sha=$res.sha
        completed=$null;phase=$null;error=$null;arms=@()}
    if($res.n -and $op.n -ne 2){throw "HC $tag missing dual opening"}
    if($op.n){
        if(!$hcCanOpen){throw "HC $tag predecessor incomplete"}
        $o=$op.doc
        $link=$o.predecessor
        $b=$o.batch
        if($b.first -ne $hcFirst -or $b.last -ne $hcLast -or $b.previous_sha256 -cne $hcPrior -or
           $link.sha256 -cne $hcExpected -or $link.rank -ne [Math]::Max(1,$i-1) -or
           $o.started.Count -ne 3 -or $o.started[0] -le $hcEnd -or $o.started[0] -gt $o.started[2]){
            throw "HC $tag chain"
        }
        if($i -eq 1){
            if($link.prefix -cne 'h31' -or $link.disposition -cne 'technical_before_measure' -or
               !(Get-HCField $link cause)){throw 'HC retry receipt'}
        }elseif($link.disposition -cne 'acquired' -or
                 ($link.prefix -cne ('hc/r{0:00}' -f ($i-1)) -and !($i -eq 2 -and $hcFirst -eq 2 -and $link.prefix -ceq 'h31'))){
            throw "HC $tag predecessor"
        }
        $session=ConvertTo-Json -InputObject @($b,$o.identity) -Compress -Depth 8
        if($null -eq $hcSession){$hcSession=$session}
        if($hcSession -cne $session){throw 'HC session discontinuity'}
        foreach($doc in @($o,$res.doc)){
            if($null -eq $doc){continue}
            if($doc.pair_id -cne $p.pair -or $doc.attempts.Count -ne 2){throw "HC $tag identity"}
            for($j=0;$j -lt 2;$j++){
                $a=$doc.attempts[$j]
                $suffix=if($p.strategy_order[$j] -ceq 'Adaptive'){'a'}else{'u'}
                $id='hc{0}{1:00}' -f $suffix,$i
                if($a.strategy -cne $p.strategy_order[$j] -or $a.attempt -cne $id -or
                   $p.attempts[$j] -cne $id -or $a.namespace -cne "trg31-hc-$suffix"){throw "HC $tag order"}
            }
        }
    }
    $hcCanOpen=$false
    if($res.n){
        $d=$res.doc
        foreach($key in 'batch','predecessor','started'){
            if((ConvertTo-Json -InputObject $o.$key -Depth 8 -Compress) -cne
               (ConvertTo-Json -InputObject $d.$key -Depth 8 -Compress)){throw "HC $tag binding"}
        }
        if($d.opening_sha256 -cne $op.sha -or $d.completed -isnot [bool] -or
           $d.ended.Count -ne 3 -or $d.ended[0] -le $o.started[2] -or $d.ended[2] -lt $d.ended[0]){
            throw "HC $tag result"
        }
        $x.phase=Get-HCField $d phase
        $x.error=Get-HCField $d error
        $x.completed=$d.completed
        $x.clock_samples=if($null -ne $d.clock_samples){[long]$d.clock_samples}else{$null}
        $x.span_ns=if($null -ne $d.span_ns){[long]$d.span_ns}else{$null}
        $x.arms=@(foreach($a in $d.attempts){Get-HCArm $a})
        if($d.completed){
            if($x.phase -cne 'close' -or $x.error){throw "HC $tag contradictory completion"}
            foreach($arm in $x.arms){
                if(!$arm.completed -or !$arm.attempted -or !$arm.measurement_started -or !$arm.archive_verified -or
                   $arm.phase -cne 'acquired' -or $arm.error -or $arm.events -ne 12 -or
                   !$arm.arm_sha256 -or !$arm.result_sha256){throw "HC $tag incomplete arm"}
            }
        }
        $hcCanOpen=$res.n -eq 2 -and $d.completed
        $hcExpected=$res.sha
        $hcEnd=$d.ended[2]
    }
    $x
})
$hcSelected=$hcRows[$Rank-$hcFirst]
$hcSummary=[ordered]@{at=[datetime]::UtcNow.ToString('o');run='hc';first=$hcFirst;last=$hcLast;ranks=$hcRows}
foreach($key in $hcSelected.Keys){$hcSummary[$key]=$hcSelected[$key]}
$hcSummary | ConvertTo-Json -Compress -Depth 8
