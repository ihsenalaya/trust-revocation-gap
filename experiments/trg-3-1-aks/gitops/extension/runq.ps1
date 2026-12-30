function Get-Q1Parameters {
 $rights=& "$here/../../first/identity.ps1" |ConvertFrom-Json
 if($rights.copies.Count -ne 2 -or $rights.retention_added -ne $false){throw 'spool identity'}
 $client=@(foreach($suffix in 'a','b'){
  $u=Invoke-LabArm GET "$root/providers/Microsoft.ManagedIdentity/userAssignedIdentities/trg-q1-copy-$suffix" 2023-01-31
  if(!$u.properties.clientId -or $u.tags.campaign -cne $campaign -or $u.tags.qualification -cne "q1"){throw "client identity"}
  $u.properties.clientId
 })
 if($client.Count -ne 2 -or $client[0] -eq $client[1] -or $twin[0] -eq $twin[1]){throw 'duplicate identity'}
 $r=Invoke-LabArm GET "$root/providers/Microsoft.ContainerRegistry/registries/$acr/runs/dd11" 2019-06-01-preview
 if($r.properties.status -ne 'Succeeded' -or $r.properties.outputImages.Count -ne 1 -or $r.properties.outputImages[0].digest -cne 'sha256:3d52f841d2f0a1f8a3a0c16d163f965bf5f7337858961f7d574c392769346fda'){throw 'image release'}
 return @{registry=@{value="$acr.azurecr.io"};primary=@{value=$twin[0]};secondary=@{value=$twin[1]};clientA=@{value=$client[0]};clientB=@{value=$client[1]}}
}
function Get-Q1Receipt([string]$name) {
 if($name -notin 'opening','result'){throw 'unexpected summary'}
 $summaries=@(foreach($a in $twin){
   $uri="https://$a.blob.core.windows.net/trg-qualification-01/q1/$name.json"
   $r=Invoke-WebRequest -Method GET -Uri $uri -Headers ($bh+@{'x-ms-date'=[datetime]::UtcNow.ToString('R')}) -MaximumRedirection 0 -SkipHttpErrorCheck -TimeoutSec 12
   if($r.StatusCode -eq 404 -and $r.Headers['x-ms-error-code'] -contains 'BlobNotFound'){continue}
   if($r.StatusCode -ne 200 -or $r.Headers['x-ms-server-encrypted'] -notcontains 'true'){throw "summary GET $($r.StatusCode)"}
   $raw=if($r.Content -is [string]){[Text.Encoding]::UTF8.GetBytes($r.Content)}else{$r.Content}
   $sha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([byte[]]$raw)).ToLowerInvariant()
   $doc=[Text.Encoding]::UTF8.GetString([byte[]]$raw)|ConvertFrom-Json
   if($doc.scope -cne 'aks-q1-trg31-signed' -or ($name -eq 'opening' -and $doc.revision -cne '41e02950117a1a20d9262d3f2f96725760519d2d')){throw 'receipt scope'}
   [pscustomobject]@{sha=$sha;doc=$doc}
 })
 if($summaries.Count -eq 2 -and $summaries[0].sha -cne $summaries[1].sha){throw 'replica disagreement'}
 [pscustomobject]@{n=$summaries.Count;sha=$summaries[0].sha;doc=$summaries[0].doc}
}
function Get-Q1End {
 $deadline=([datetime]$limit).ToUniversalTime()
 $rr=(Invoke-LabArm GET "$wf/runs" $logic).value[0]
 if($rr.properties.status -ne 'Running'){throw 'lost watch'}
 try{$marks=@((Invoke-LabArm GET "$($rr.id)/actions/Mark/repetitions" $logic).value|Where-Object {$_.properties.status -eq 'Succeeded'})}catch{return $deadline}
 if($marks.Count -gt 1){throw 'repeated progress'}
 if($marks.Count -eq 1){
  $extended=([datetime]$marks[0].properties.startTime).ToUniversalTime().AddMinutes(15)
  if($extended -lt $deadline.AddMinutes(10)){return $extended}
  return $deadline.AddMinutes(10)
 }
 return $deadline
}
function Wait-Q1Trial {
 $seen='';$start=[datetime]::UtcNow;$last=$start.AddMinutes(-3)
 $deadline=Get-Q1End
 do{
   Start-Sleep -Seconds 14
   if($last -lt [datetime]::UtcNow.AddSeconds(-50)){
    Confirm-TrgRecoveryGuard
    $p=Read-TrgTarget
    if($p.powerState.code -ne 'Running' -or $p.provisioningState -ne 'Succeeded'){throw 'power transition'}
    $deadline=Get-Q1End
    $last=[datetime]::UtcNow
   }
   $q=(Invoke-LabArm GET "$target/providers/Microsoft.KubernetesConfiguration/fluxConfigurations" 2025-04-01).value|Where-Object {$_.id -ieq $qcfg}
   $v=$q.properties
   if($q -and ($v.namespace -cne 'trg-q1' -or $v.scope -ine 'namespace' -or $v.gitRepository.repositoryRef.commit -cne '41e02950117a1a20d9262d3f2f96725760519d2d')){throw 'q1 source drift'}
   $opening=Get-Q1Receipt opening
   $receipt=Get-Q1Receipt result
   $finger="$($v.provisioningState) $($v.complianceState) $($opening.n) $($receipt.n) $deadline"
   if($finger -cne $seen){
      $seen=$finger
      [ordered]@{utc=[datetime]::UtcNow.ToString("o");phase='q1';gitops=$v.provisioningState;health=$v.complianceState;opening=$opening.n;replicas=$receipt.n;limit=$deadline.ToString("o")}|ConvertTo-Json -Compress
   }
   if($receipt.n -eq 2){
     $r=$receipt.doc
     if($r.in_matrix -ne $false -or ($r.completed -and $opening.n -ne 2)){throw 'unlinked result'}
     [ordered]@{trial='q1';sha256=$receipt.sha;opening_sha256=$opening.sha;utc=[datetime]::UtcNow.ToString('o')
       replicated=2;completed=$r.completed;phase=$r.phase;error=$r.error;pre_ns=$r.pre_ns;during_ns=$r.during_ns
       selection=$r.block;restore=$r.restore;decisions=$r.decisions;parts=$r.parts.Count;events=$r.events;reachability=$r.observation.status}|ConvertTo-Json -Compress -Depth 6
     if(!$r.completed){throw 'incomplete acquisition sealed'}
     return
   }
   if($v.provisioningState -in 'Failed','Canceled' -and !$opening.n){throw 'q1 deployment failed'}
   if(!$opening.n -and [datetime]::UtcNow -gt $start.AddMinutes(7)){throw 'no opening record, inspect GitOps'}
 }while([datetime]::UtcNow -lt $deadline.AddSeconds(-15))
 throw 'incomplete at boundary'
}
