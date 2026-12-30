. "$PSScriptRoot/../infra/control.ps1"
$here=(Resolve-Path "$PSScriptRoot/../gitops/extension").Path
. "$here/runq.ps1"
function Get-P2Receipt([string]$name) {
 if($name -notin 'opening','result'){throw 'unexpected summary'}
 $summaries=@(foreach($a in $twin){
   $uri="https://$a.blob.core.windows.net/trg-qualification-01/p2c01/$name.json"
   $r=Invoke-WebRequest -Method GET -Uri $uri -Headers ($bh+@{'x-ms-date'=[datetime]::UtcNow.ToString('R')}) -MaximumRedirection 0 -SkipHttpErrorCheck -TimeoutSec 12
   if($r.StatusCode -eq 404 -and $r.Headers['x-ms-error-code'] -contains 'BlobNotFound'){continue}
   if($r.StatusCode -ne 200 -or $r.Headers['x-ms-server-encrypted'] -notcontains 'true'){throw "summary GET $($r.StatusCode)"}
   $raw=if($r.Content -is [string]){[Text.Encoding]::UTF8.GetBytes($r.Content)}else{$r.Content}
   $sha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([byte[]]$raw)).ToLowerInvariant()
   $doc=[Text.Encoding]::UTF8.GetString([byte[]]$raw)|ConvertFrom-Json
   if($doc.scope -cne 'aks-p2c01-signed-tcp' -or ($name -eq 'opening' -and $doc.revision -cne '40bdfae90296a13d3b589f6957e139257f6b3693')){throw 'receipt scope'}
   [pscustomobject]@{sha=$sha;doc=$doc}
 })
 if($summaries.Count -eq 2 -and $summaries[0].sha -cne $summaries[1].sha){throw 'replica disagreement'}
 [pscustomobject]@{n=$summaries.Count;sha=$summaries[0].sha;doc=$summaries[0].doc}
}

$op=Get-P2Receipt opening
$res=Get-P2Receipt result
$x=[ordered]@{at=[datetime]::UtcNow.ToString('o');run='p2c01';open=$op.n;sealed=$res.n;opening_sha=$op.sha;sha=$res.sha}
if($res.n){
 $d=$res.doc
 if($d.in_matrix -ne $false -or $d.causal -cne 'not_established'){throw 'scope'}
 $x.complete=$d.completed -eq $true
 $x.block=$d.block -eq $true
 $x.restore=$d.restore -eq $true
 $x.parts=$d.parts.Count
 $x.persisted=[int]$d.persisted_count;$x.events=[long]$d.events
 $x.marks=[long]$d.marked
 $x.anchors=@(foreach($a in $d.decisions){if($a -cnotin 'TRUSTED','REVOKED'){throw 'state'};$a})
 foreach($key in 'phase','error','unsealed'){
    if($d.$key){if($d.$key -cnotmatch '^[a-zA-Z0-9_]{1,54}$'){throw 'diagnostic'};$x[$key]=$d.$key}
 }
 $x.discovery=[ordered]@{}
 foreach($k in 'apis_status','trg_group','trg_status','artifacttrustassessments','cilium_group','cilium_status','ciliumnetworkpolicies','ciliumendpoints','ciliumclusterwidenetworkpolicies','ok'){
     $val=$d.discovery.$k
     if($null -eq $val -or $val -is [bool] -or $val -is [long] -or $val -is [int]){$x.discovery[$k]=$val}
 }
 if($d.observation){
   $o=$d.observation
   if($o.status -cnotin 'INCONCLUSIVE','PASS','FAIL' -or $o.reason -cnotmatch '^[a-zA-Z0-9_]{1,54}$'){throw 'verdict'}
   $x.native=$o.status
   $x.reason=$o.reason
   $x.witness=$o.witness_ok -eq $true
   $x.flows=[ordered]@{}
   foreach($flow in 'in_new','in_keep','out_new','out_keep','win_new','win_keep','wout_new','wout_keep'){
     $f=$o.flows.$flow
     if(!$f){continue}
     if($f.status -cnotin 'INCONCLUSIVE','PASS','FAIL'){throw 'verdict'}
     $x.flows[$flow]=[ordered]@{status=$f.status;n=[int]$f.samples.n;attempted=[int]$f.samples.attempted;ok=[int]$f.samples.by_status.ok;timeout=[int]$f.samples.by_status.timeout;
       policy=[int]$f.strictly_inside_patch_window.n;policy_ok=[int]$f.strictly_inside_patch_window.by_status.ok;policy_timeout=[int]$f.strictly_inside_patch_window.by_status.timeout;
       delayed=[int]$f.paired.late_response;lost=$f.persistent_lost -eq $true;five=[long[]]$f.first_five_timeouts_ticks;returned=[long[]]$f.first_five_recoveries_ticks;
       from_decision_ns=[long[]]$f.latency_bounds_ns.revocation_to_group_start}
   }
 }
}
$x|ConvertTo-Json -Compress -Depth 7
