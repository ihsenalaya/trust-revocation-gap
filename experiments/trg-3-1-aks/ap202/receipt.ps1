. "$PSScriptRoot/../infra/control.ps1"
$here=(Resolve-Path "$PSScriptRoot/../gitops/extension").Path
. "$here/runq.ps1"
function Get-P2Receipt([string]$name) {
 if($name -notin 'opening','result'){throw 'unexpected summary'}
 $summaries=@(foreach($a in $twin){
   $uri="https://$a.blob.core.windows.net/trg-qualification-01/ap202/$name.json"
   $r=Invoke-WebRequest -Method GET -Uri $uri -Headers ($bh+@{'x-ms-date'=[datetime]::UtcNow.ToString('R')}) -MaximumRedirection 0 -SkipHttpErrorCheck -TimeoutSec 12
   if($r.StatusCode -eq 404 -and $r.Headers['x-ms-error-code'] -contains 'BlobNotFound'){continue}
   if($r.StatusCode -ne 200 -or $r.Headers['x-ms-server-encrypted'] -notcontains 'true'){throw "summary GET $($r.StatusCode)"}
   $raw=if($r.Content -is [string]){[Text.Encoding]::UTF8.GetBytes($r.Content)}else{$r.Content}
   $sha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([byte[]]$raw)).ToLowerInvariant()
   $doc=[Text.Encoding]::UTF8.GetString([byte[]]$raw)|ConvertFrom-Json
   if($doc.retry_of -cne 'ap201' -or $doc.scope -cne 'aks-trg31-A-P2' -or ($name -eq 'opening' -and $doc.revision -cne '3802cff23f724d4f3b77b8640f7c8975f8eb5054')){throw 'receipt scope'}
   [pscustomobject]@{sha=$sha;doc=$doc}
 })
 if($summaries.Count -eq 2 -and $summaries[0].sha -cne $summaries[1].sha){throw 'replica disagreement'}
 [pscustomobject]@{n=$summaries.Count;sha=$summaries[0].sha;doc=$summaries[0].doc}
}

$op=Get-P2Receipt opening
$res=Get-P2Receipt result
$x=[ordered]@{at=[datetime]::UtcNow.ToString('o');run='ap202';retry_of='ap201';open=$op.n;sealed=$res.n;opening_sha=$op.sha;sha=$res.sha}
if($res.n){
 $d=$res.doc
 if($d.unit -cne 'trg31-pilot-A-P2' -or $d.run_id -cne 'ap202'){throw 'unit'}
 foreach($key in 'phase','error','unsealed'){
    if($d.$key){if($d.$key -cnotmatch '^[a-zA-Z0-9_]{1,54}$'){throw 'diagnostic'};$x[$key]=$d.$key}
 }
 $x.unit=$d.unit;$x.attempted=$d.attempted -eq $true;$x.completed=$d.completed -eq $true
 $x.parts=$d.parts.Count;$x.events=[long]$d.events;$x.marks=[long]$d.marked
 $x.baseline=[long]$d.baseline
 foreach($k in 'quarantine','grant','residual'){
   $t=$d.$k
   if($t){
     if($t.state -notin 'TRUSTED','REVOKED','DEGRADED','UNTRUSTED','Unknown'){throw 'phase'}
     $x[$k]=@{state=$t.state;policy=$t.policy -eq $true;label=$t.label -eq $true}
   }
 }
 $o=$d.observation
 if ($o){
    if($o.status -cnotin 'INCONCLUSIVE','PASS','FAIL' -or $o.reason -cnotmatch '^[a-zA-Z0-9_]{1,54}$'){throw 'verdict'}
    $x.native=$o.status;$x.reason=$o.reason;$x.witness=$o.witness_ok -eq $true
    $x.flows=[ordered]@{}
    foreach($name in 'in_new','in_keep','out_new','out_keep','win_new','win_keep','wout_new','wout_keep'){
       $f=$o.flows.$name
       if($null -eq $f){continue}
       $x.flows[$name]=[ordered]@{n=[int]$f.primary.n;ok=[int]$f.primary.by_status.ok;post=[int]$f.after_t0.n;post_ok=[int]$f.after_t0.by_status.ok;
          recovery=[int]$f.recovery.window.n;recovery_ok=[int]$f.recovery.window.by_status.ok;t4=[long[]]$f.t4_start_ns;confirm=[long[]]$f.t4_confirm_ns}
    }
 }
}
$x|ConvertTo-Json -Compress -Depth 7
