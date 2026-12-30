$ErrorActionPreference='Stop'
. "$PSScriptRoot/../../infra/control.ps1"
$here=(Resolve-Path "$PSScriptRoot/../../gitops/extension").Path
. "$here/runq.ps1"
$op=Get-Q1Receipt opening
$res=Get-Q1Receipt result
$out=[ordered]@{utc=[datetime]::UtcNow.ToString("o");opened=$op.n;sealed=$res.n;opening_sha256=$op.sha;result_sha256=$res.sha}
if($res.n){
 $v=$res.doc
 if(!$op.n -or $v.in_matrix -ne $false -or $v.causal -cne 'not_established'){throw 'scope'}
 $out.complete=$v.completed -eq $true
 $out.events=[long]$v.events
 $out.parts=@($v.parts).Count
 $out.marks=[long]$v.marked
 foreach($k in 'phase','error','unsealed'){
    if($null -ne $v.$k){
     if($v.$k -cnotmatch '^[a-zA-Z0-9_]{1,54}$'){throw 'unknown code'}
     $out[$k]=$v.$k
    }
 }
 foreach($k in 'pre_ns','during_ns'){
    if($v.$k){
      $out[$k]=[ordered]@{}
      foreach($who in 'client','target','witness','collector'){
        if($null -eq $v.$k.$who){throw 'clock missing'}
        $out[$k][$who]=[long]$v.$k.$who
      }
    }
 }
 $out.applied=$v.block -eq $true
 $out.restored=$v.restore -eq $true
 $out.commands=@(foreach($d in $v.decisions){if($d -cnotin 'TRUSTED','REVOKED'){throw 'unknown state'};$d})
 if($v.observation){
   $x=$v.observation
   if($x.status -cnotin 'reachable','observed_loss','inconclusive'){throw 'unknown observation'}
   $out.native=$x.status
   $out.reasons=@(foreach($reason in $x.reasons){if($reason -cnotmatch '^[a-z_]{1,50}$'){throw 'diagnostic'};$reason})
   $out.flows=[ordered]@{}
   foreach($flow in 'target_new','witness_new','target_keep','witness_keep'){
     $f=$x.flows.$flow
     if(!$f){continue}
     $out.flows[$flow]=[ordered]@{
       baseline=[int]$f.baseline.complete;complete=[int]$f.blocked.complete
       successes=[int]$f.blocked.counts.ok;timeouts=[int]$f.blocked.counts.timeout
       original_attempts=[int]$f.carried_attempts;original_successes=[int]$f.carried_successes
       original_recovery=[int]$f.carried_recovery_successes
       post_five_successes=@($f.success_after_five).Count
       max_gap_ns=[long]$f.blocked.max_gap_ns
     }
     foreach($key in 'first_loss','last_success','last_sent_success','first_five','first_recovery_five'){
       if(!$f.$key){continue}
       $pt=if($key -match 'five$'){$f.$key.first}else{$f.$key}
       $out.flows[$flow][$key]=[ordered]@{
        number=[int]$pt.number
        start_from_patch_ns=[long[]]$pt.start_from_patch_ns
        end_from_patch_ns=[long[]]$pt.end_from_patch_ns
        response_from_patch_ns=[long[]]$pt.received_from_patch_ns
       }
     }
   }
 }
}
$out|ConvertTo-Json -Compress -Depth 9
