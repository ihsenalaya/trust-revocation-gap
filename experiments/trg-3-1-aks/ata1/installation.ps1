. "$PSScriptRoot/../infra/control.ps1"
$here=(Resolve-Path "$PSScriptRoot/../gitops/extension").Path
. "$here/runq.ps1"
function Get-BootstrapReceipt([string]$name) {
 if($name -notin 'opening','result'){throw 'unexpected summary'}
 $summaries=@(foreach($a in $twin){
   $uri="https://$a.blob.core.windows.net/trg-qualification-01/ata1/$name.json"
   $r=Invoke-WebRequest -Method GET -Uri $uri -Headers ($bh+@{'x-ms-date'=[datetime]::UtcNow.ToString('R')}) -MaximumRedirection 0 -SkipHttpErrorCheck -TimeoutSec 12
   if($r.StatusCode -eq 404 -and $r.Headers['x-ms-error-code'] -contains 'BlobNotFound'){continue}
   if($r.StatusCode -ne 200 -or $r.Headers['x-ms-server-encrypted'] -notcontains 'true'){throw "summary GET $($r.StatusCode)"}
   $raw=if($r.Content -is [string]){[Text.Encoding]::UTF8.GetBytes($r.Content)}else{$r.Content}
   $sha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([byte[]]$raw)).ToLowerInvariant()
   $doc=[Text.Encoding]::UTF8.GetString([byte[]]$raw)|ConvertFrom-Json
   if($doc.scope -cne 'ata1' -or ($name -eq 'opening' -and $doc.revision -cne '99200d8cb23879fb1824ec1b38c75fe722ae487f')){throw 'receipt scope'}
   [pscustomobject]@{sha=$sha;doc=$doc}
 })
 if($summaries.Count -eq 2 -and $summaries[0].sha -cne $summaries[1].sha){throw 'replica disagreement'}
 [pscustomobject]@{n=$summaries.Count;sha=$summaries[0].sha;doc=$summaries[0].doc}
}


$op=Get-BootstrapReceipt opening
$res=Get-BootstrapReceipt result
$x=[ordered]@{at=[datetime]::UtcNow.ToString('o');run='ata1';open=$op.n;sealed=$res.n;opening_sha=$op.sha;sha=$res.sha}
if($res.n){
 $d=$res.doc
 if($d.revision -cne '99200d8cb23879fb1824ec1b38c75fe722ae487f' -or $d.yaml_sha256 -cne '47fe2d0ec503eaa89a057fa280cb4b7ece9ca0dad7974590baf242c65a93b0fe'){throw 'bootstrap source'}
 $r=$d.receipt
 if($r.phase -cnotmatch '^[a-z0-9_]{1,60}$' -or ($r.reason -and $r.reason -cnotmatch '^[a-z0-9_]{1,60}$')){throw 'diagnostic'}
 $x.phase=$r.phase;$x.code=[int]$r.code;$x.reason=$r.reason
 $x.created=$r.created -eq $true;$x.dry_run=$r.dry_run -eq $true
 $x.established=$r.established -eq $true;$x.names_accepted=$r.names_accepted -eq $true
 $x.ok=$r.ok -eq $true;$x.elapsed_ms=[int]$r.elapsed_ms
 foreach($k in 'uid_sha256','rv_sha256','spec_sha256','json_sha256','yaml_sha256'){
    if($r.$k -and $r.$k -cnotmatch '^[0-9a-f]{64}$'){throw 'hash'}
    $x[$k]=$r.$k
 }
 $x.events=@(foreach($a in $r.events){
   if($a.phase -cnotmatch '^(lookup|dry_run|create|confirm)$'){throw 'operation'}
   [ordered]@{phase=$a.phase;code=[int]$a.code;before_utc_ns=[long]$a.before[1];after_utc_ns=[long]$a.after[1];duration_lo_ns=[long]$a.after[0]-[long]$a.before[2];duration_hi_ns=[long]$a.after[2]-[long]$a.before[0]}
 })
 if($x.ok -and (!$x.dry_run -or !$x.created -or !$x.established -or !$x.names_accepted -or !$x.uid_sha256 -or $x.json_sha256 -cne '9bada4c79e5187f3cdc2623246d78fe3231ce7a2ef418a2adcadedcfaa7f187e' -or
   $x.events[-1].phase -ne 'confirm' -or $x.events[-1].code -ne 200 -or @($x.events|Where-Object phase -eq 'create').Count -ne 1 -or
   @($x.events|Where-Object {$_.phase -eq 'create' -and $_.code -eq 201}).Count -ne 1)){throw 'contradictory receipt'}
}
$x|ConvertTo-Json -Compress -Depth 7
