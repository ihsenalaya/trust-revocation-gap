$revision=([IO.File]::ReadAllText("$PSScriptRoot/images.json")|ConvertFrom-Json).pilot.revision
. "$PSScriptRoot/../infra/control.ps1"
$here=(Resolve-Path "$PSScriptRoot/../gitops/extension").Path
. "$here/runq.ps1"
function Get-P5Receipt([string]$name) {
 if($name -notin 'opening','result'){throw 'unexpected summary'}
 $summaries=@(foreach($a in $twin){
   $uri="https://$a.blob.core.windows.net/trg-qualification-01/h31/$name.json"
   $r=Invoke-WebRequest -Method GET -Uri $uri -Headers ($bh+@{'x-ms-date'=[datetime]::UtcNow.ToString('R')}) -MaximumRedirection 0 -SkipHttpErrorCheck -TimeoutSec 12
   if($r.StatusCode -eq 404 -and $r.Headers['x-ms-error-code'] -contains 'BlobNotFound'){continue}
   if($r.StatusCode -ne 200 -or $r.Headers['x-ms-server-encrypted'] -notcontains 'true'){throw "summary GET $($r.StatusCode)"}
   $raw=if($r.Content -is [string]){[Text.Encoding]::UTF8.GetBytes($r.Content)}else{$r.Content}
   $sha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([byte[]]$raw)).ToLowerInvariant()
   $doc=[Text.Encoding]::UTF8.GetString([byte[]]$raw)|ConvertFrom-Json
   if($doc.campaign -cne 'trg31-h31' -or $doc.schema -cne "trg.aks.h31.$name/1" -or ($name -eq 'opening' -and $doc.revision -cne $revision)){throw 'receipt scope'}
   [pscustomobject]@{sha=$sha;doc=$doc}
 })
 if($summaries.Count -eq 2 -and $summaries[0].sha -cne $summaries[1].sha){throw 'replica disagreement'}
 [pscustomobject]@{n=$summaries.Count;sha=$summaries[0].sha;doc=$summaries[0].doc}
}

$op=Get-P5Receipt opening
$res=Get-P5Receipt result
$x=[ordered]@{at=[datetime]::UtcNow.ToString('o');run='h31';open=$op.n;sealed=$res.n;opening_sha=$op.sha;sha=$res.sha}
if($res.n){
 $d=$res.doc
 if($d.attempts.Count -ne 2 -or $d.attempts[0].attempt -cne 'h31a01' -or $d.attempts[1].attempt -cne 'h31u01' -or $d.opening_sha256 -cne $x.opening_sha){throw 'unit'}
 function Safe-P5($row,$key){
   if($null -ne $row.$key -and $row.$key -cnotmatch '^[a-zA-Z0-9_]{1,96}$'){throw 'diagnostic'}
   $row.$key
 }
 $x.phase=Safe-P5 $d phase
 $x.error=Safe-P5 $d error
 $x.completed=$d.completed -eq $true
 $x.clock_samples=[long]$d.clock_samples
 $x.span_ns=[long]$d.span_ns
 $x.arms=@(foreach($a in $d.attempts){
   $y=[ordered]@{attempt=$a.attempt;strategy=(Safe-P5 $a strategy);phase=(Safe-P5 $a phase);acquisition_phase=(Safe-P5 $a acquisition_phase);error=(Safe-P5 $a error)}
   foreach($k in 'attempted','completed','archive_verified','measurement_started'){if($null -ne $a.$k){$y[$k]=$a.$k -eq $true}}
   foreach($k in 'requests','calls','detections','events','clock_samples'){if($null -ne $a.$k){$y[$k]=[long]$a.$k}}
   foreach($k in 'result_sha256','plan_sha256','compressed_sha256','arm_sha256'){if($a.$k -cmatch '^[0-9a-f]{64}$'){$y[$k]=$a.$k}}
   $y
 })
}
$x|ConvertTo-Json -Compress -Depth 7
