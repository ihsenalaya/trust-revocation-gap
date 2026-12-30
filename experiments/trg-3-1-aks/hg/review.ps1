# One read-only HC evidence audit per HG lot. No AKS access and no raw data returned.
# Run:  ./hg/review.ps1 -Action Run -First 5 -SessionFirst 5 -SessionLast 19 -Previous <64 hex> -Until <UTC Z> -GuardVersion <launch receipt version>
# Read: ./hg/review.ps1 -Action Read -First 5
param(
    [ValidateSet('Run','Read')][string]$Action='Read',
    [Parameter(Mandatory)][ValidateRange(5,59)][int]$First,
    [int]$SessionFirst=0,
    [int]$SessionLast=0,
    [string]$Previous,
    [string]$Until,
    [string]$GuardVersion
)
$ErrorActionPreference='Stop'
if(($First-5)%3 -ne 0){throw 'HG lot start'}
$Last=[Math]::Min(60,($First+2))
$Batch='trg-hg-review-r{0:00}-r{1:00}-v1' -f $First,$Last
if($Action -eq 'Run'){
    if($GuardVersion -cnotmatch '\A[0-9]{1,64}\z'){throw 'HG launch guard version required'}
    if(!$SessionFirst){$SessionFirst=5+15*[int][Math]::Floor(($First-5)/15)}
    if(!$SessionLast){$SessionLast=[Math]::Min(60,($SessionFirst+14))}
    if($SessionFirst -lt 5 -or ($SessionFirst-5)%3 -ne 0 -or $SessionFirst -gt $First -or
       $SessionLast -lt $Last -or $SessionLast -gt 60 -or ($SessionLast-$SessionFirst) -ge 15 -or
       ($SessionLast -ne 60 -and ($SessionLast-4)%3 -ne 0) -or
       $Previous -cnotmatch '\A[a-f0-9]{64}\z' -or $Previous -ceq ('0'*64) -or
       $Until -cnotmatch '\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\z'){
        throw 'HG session parameters'
    }
}
. "$PSScriptRoot/../infra/control.ps1"
. "$PSScriptRoot/../control/review/region.ps1"
$src=Split-Path -Parent $PSScriptRoot
Assert-LabGroup
$acct="$root/providers/Microsoft.Automation/automationAccounts/aa-trg31-archive-19d3b7b"
$ver='2024-10-23'
$a=Invoke-LabArm GET $acct $ver
if ($a.tags.campaign -cne $campaign -or $a.tags.owner -cne $tags.owner -or $a.location -cne $region -or !$a.identity.principalId -or !$a.properties.disableLocalAuth -or $a.properties.publicNetworkAccess -ne $false){throw 'identity or configuration'}
$rb="$acct/runbooks/$Batch"
$job="$acct/jobs/$(New-TrgGuid "$campaign/$Batch")"
if($Action -eq 'Read'){
    $book=Invoke-LabArm GET $rb $ver
    $j=Invoke-LabArm GET $job $ver
    if($book.tags.campaign -cne $campaign -or $book.tags.owner -cne $tags.owner -or
       $book.tags.qualification -cne 'hg' -or $book.tags.reader -cnotmatch '\A[0-9a-f]{64}\z' -or
       $j.properties.runbook.name -cne $Batch){throw 'HG job scope'}
    $status=$j.properties.status
    $reply=[ordered]@{batch=$Batch;first=$First;last=$Last;status=$status;end=$j.properties.endTime
                      reader=$book.tags.reader;complete=$false;output=@()}
    if($status -in 'Completed','Failed','Stopped','Suspended'){
        $r=Invoke-WebRequest -Method GET -Headers $hdr -Uri "https://management.azure.com$job/output?api-version=$ver" -MaximumRedirection 0 -SkipHttpErrorCheck -TimeoutSec 60
        if($r.StatusCode -ne 200){throw "HG output $($r.StatusCode)"}
        $raw=if($r.Content -is [byte[]]){[Text.Encoding]::UTF8.GetString($r.Content)}else{[string]$r.Content}
        $next=$First
        $summary=$null
        $fault=$false
        $lines=@(foreach($line in ($raw -split "\n")){
            if($line -cnotmatch '^(Q1REVIEW|Q1ERROR|HC_SUMMARY) '){continue}
            if($line -match 'https?://|/subscriptions|authorization|token|Bearer |private.key|client.secret|access.key|signing_key|pod_uid|[a-z0-9]+\.blob\.core\.windows\.net'){
                throw 'HG unsafe output'
            }
            if($line -cmatch '^Q1ERROR (\d+) ([A-Za-z0-9_]{1,96}) ([A-Za-z0-9_]{1,96}) ([0-9]+)\s*$'){
                $fault=$true
                @{rank=[int]$Matches[1];error=$Matches[2];type=$Matches[3];code=[int]$Matches[4]}
                continue
            }
            if(!($line -cmatch '^(Q1REVIEW|HC_SUMMARY) (\{.*\})\s*$') -or $null -ne $summary -or $fault){
                throw 'HG record shape'
            }
            $type=$Matches[1]
            try{$data=$Matches[2] | ConvertFrom-Json -Depth 60}catch{throw 'HG invalid aggregate'}
            if($type -ceq 'Q1REVIEW'){
                if($next -gt $Last -or $data.rank -ne $next -or $data.verdict -cnotin 'INCONCLUSIVE','NO_RECEIPTS','VERIFIED'){throw 'HG review order'}
                if($data.verdict -ceq 'VERIFIED' -and (!$data.complete -or $data.verified_arms -ne 2 -or
                   $data.stratum -cne 'hg-start-anchored' -or $data.arms.Count -ne 2 -or
                   $data.sha -cnotmatch '\A[0-9a-f]{64}\z' -or $data.revision -cne 'daa394cef165d4a6845ca2fd52baa6865ac00919')){
                    throw 'HG incomplete rank'
                }
                if($data.verdict -ceq 'VERIFIED'){
                    foreach($arm in $data.arms){
                        $timing=$arm.multi.timing
                        if(!$arm.verified -or $timing.anchor -cne 'start' -or $timing.tau_ns -le 0 -or
                           $arm.strategy -cnotin 'Adaptive','PeriodicUniform'){throw 'HG arm provenance'}
                        foreach($level in 'High','Medium','Low'){
                            if($timing.periods_ns.$level -le 0 -or
                               $timing.classes.$level.n -ne $arm.classes.$level.gaps -or
                               $timing.classes.$level.over_tau -ne $arm.classes.$level.over_tau){throw 'HG timing coverage'}
                        }
                    }
                }
                $next+=1
            }else{
                $summary=$data
                if($summary.first -ne $First -or $summary.last -ne $Last -or
                   $summary.verdict -cnotin 'VERIFIED','INCOMPLETE'){throw 'HG summary identity'}
            }
            $data
        })
        if($status -ceq 'Completed' -and !$fault){
            if(!$summary){throw 'HG missing summary'}
            if($summary.guard_version -cnotmatch '\A[0-9]{1,64}\z' -or
               ($GuardVersion -and $summary.guard_version -cne $GuardVersion) -or
               $summary.stratum -cne 'hg-start-anchored' -or
               $summary.revision -cne 'daa394cef165d4a6845ca2fd52baa6865ac00919' -or
               $summary.driver_digest -cne 'sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824' -or
               $summary.operator_sha256 -cne '2746a57d4ed8881964cf5de03b09ce85d081656784e11b9aa6bac183a9d763a7'){throw 'HG provenance'}
            if($summary.verdict -ceq 'VERIFIED'){
                if($next -ne ($Last+1) -or $summary.verified_arms -ne (2*($Last-$First+1)) -or
                   ($summary.verified_ranks -join ',') -cne (($First..$Last) -join ',')){throw 'HG truncated output'}
                $reply.complete=$true
            }
        }
        $reply.output=$lines
    }
    $reply | ConvertTo-Json -Compress -Depth 15
    return
}
$old=Invoke-LabArm GET "$acct/runbooks" $ver
if ($old.nextLink -or $old.value.name -contains $Batch){throw 'duplicate name'}

$read="/subscriptions/$subid/providers/Microsoft.Authorization/roleDefinitions/2a2b9908-6ea1-4ae2-8e65-a410df84e7d1"
foreach($base in $twin){
 $scope="$root/providers/Microsoft.Storage/storageAccounts/$base/blobServices/default/containers/trg-qualification-01"
 $c=Invoke-LabArm GET $scope 2023-05-01
 if($c.properties.metadata.purpose -ne 'trgq1' -or $c.properties.publicAccess -ne 'None'){throw 'isolation'}
 $acl=Invoke-LabArm GET "$scope/providers/Microsoft.Authorization/roleAssignments" 2022-04-01
 if($acl.nextLink){throw 'partial list'}
 if(!@($acl.value|Where-Object {$_.properties.principalId -eq $a.identity.principalId -and $_.properties.roleDefinitionId -ieq $read -and $_.properties.scope -ieq $scope}).Count){
  throw 'missing reader'
 }
}
$spec=Get-Content -Raw -LiteralPath "$PSScriptRoot/images.json" | ConvertFrom-Json
$hd=Get-Content -Raw -LiteralPath "$PSScriptRoot/../hd/images.json" | ConvertFrom-Json
if($spec.variant -cne 'AKS-3.1-multi-start' -or
   $spec.bundle.run -cne $hd.bundle.run -or $spec.bundle.digest -cne $hd.bundle.digest -or
   $spec.bundle.repository -cne $hd.bundle.repository -or $spec.bundle.revision -cne $hd.bundle.revision -or
   $spec.layout_origin.driver -cne $hd.driver.driver -or $spec.layout_origin.revision -cne $hd.driver.revision -or
   $hd.bundle.run -cne 'dd25' -or $hd.bundle.repository -cne 'trg/hc-bundle' -or
   $hd.bundle.digest -cne 'sha256:20dabcb9998667057c48dc3d98183943740804b36f6c6938c9f883f8120a4957'){
    throw 'HG bundle pin'
}
if($spec.pilot.revision -cne 'daa394cef165d4a6845ca2fd52baa6865ac00919' -or $spec.pilot.run -cne 'dd29' -or
   $spec.pilot.repository -cne 'trg/hc-pilot' -or $spec.operator.repository -cne 'trg/hc-operator' -or
   $spec.operator.run -cne 'dd26' -or $spec.operator.revision -cne 'f79bb7cec6a0931e0cb0e83e212b68ce9b91071d' -or
   $spec.pilot.digest -cne 'sha256:156f6df2f9ad00bd1de901b26b542dbb51a731cc7dc96b78da4d288733c8e824' -or
   $spec.operator.digest -cne 'sha256:8509fa7e16acd39e62412a7f5372b3e50e258237bea91ec79bb61afd741fb65e' -or
   $spec.pins.operator_sha256 -cne '2746a57d4ed8881964cf5de03b09ce85d081656784e11b9aa6bac183a9d763a7' -or
   $spec.pins.runner_sha256 -cne 'd45c04e285676abda4b96df70e61d54584b790d9a620f428c1e29343c2496246' -or
   $spec.pins.lineage_sha256 -cne '8197bdea2f7aa38ca70995829203d70a5bddf313c8ef20df555b29498779bdae'){
    throw 'HG HC image pins'
}
# The sole HC workflow is reused. Do not silently substitute the most recent
# deadline for one observed by a previous session.
$wf="$root/providers/Microsoft.Logic/workflows/trg31-hc-guard"
$guard=Invoke-LabArm GET $wf 2019-05-01
if($guard.id -ine $wf){throw 'HG guard scope'}
if($guard.properties.version -ceq $GuardVersion){
    $bound=$guard
}else{
    $resource="$wf/versions/$GuardVersion"
    $bound=Invoke-LabArm GET $resource 2019-05-01
    if($bound.id -ine $resource){throw 'HG guard version resource'}
}
if($bound.properties.version -cne $GuardVersion){throw 'HG guard version'}
$gp=$bound.properties.parameters
$seed=$gp.seed.value
$deadline=([datetime]$gp.limit.value).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
if($guard.tags.campaign -cne $campaign -or $guard.tags.owner -cne $tags.owner -or
   $guard.tags.qualification -cne 'hc' -or $gp.first.value -ne $SessionFirst -or
   $gp.identity.value -ine "$root/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai-trg31-stop" -or
   $gp.target.value -ine "$root/providers/Microsoft.ContainerService/managedClusters/$aks" -or
   $seed -cnotmatch '\A[0-9a-f]{64}\z' -or $seed -ceq ('0'*64) -or $deadline -cne $Until -or
   ($SessionFirst -eq 5 -and $seed -cne '074155c3b2c418cb0f7110a46e9153d97064860e86c314b760ccaf3eb75aad18') -or
   ($First -eq $SessionFirst -and $seed -cne $Previous)){throw 'HG guard lineage'}
$guardKeys=@($gp.keys.value)
if($guardKeys.Count -ne ($SessionLast-$SessionFirst)){
    throw 'HG guard coverage'
}
for($n=0;$n -lt $guardKeys.Count;$n++){
    $tag='r{0:00}' -f ($SessionFirst+$n)
    if($guardKeys[$n] -cne "https://$($twin[0]).blob.core.windows.net/trg-qualification-01/hc/$tag/result.json"){
        throw 'HG guard route'
    }
}
$helper=[IO.File]::ReadAllText("$PSScriptRoot/independent.py").Replace('__LAB_STORES__',($twin|ConvertTo-Json -Compress))
$source=$helper.Replace('__HC_REVISION__',$spec.pilot.revision).Replace('__HC_PINS__',($spec.pins|ConvertTo-Json -Compress -Depth 10)).Replace('__HC_FIRST__',[string]$First).Replace('__HC_LAST__',[string]$Last).Replace('__HC_PREVIOUS_SHA256__',$Previous).Replace('__HC_UNTIL__',$Until)
$source=$source.Replace('__HD_SESSION_FIRST__',[string]$SessionFirst).Replace('__HD_SESSION_LAST__',[string]$SessionLast).Replace('__HD_SESSION_SEED__',$seed)
$source=$source.Replace('__HG_GUARD_VERSION__',$GuardVersion)
if($source -match '__(HC|HD|HG|LAB)_'){throw 'HG missing pin'}
$source=$source.Replace("`r","")
$reader=Get-TrgHash $source
$def=@{location=$region;tags=@{owner=$tags.owner;campaign=$campaign;qualification="hg";expiry=$tags.expiry;reader=$reader};properties=@{runbookType='Python';runtimeEnvironment='Python-3.10';description='P5 HG independent read-only signed evidence analysis';logVerbose=$false;logProgress=$false;draft=@{inEdit=$true}}}
$created=Invoke-LabArm PUT $rb $ver $def
if($created.tags.campaign -cne $campaign -or $created.tags.reader -cne $reader){throw 'code ownership'}
$uri="https://management.azure.com$rb/draft/content?api-version=$ver"
$bytes=[Text.Encoding]::UTF8.GetBytes($source)
$w=Invoke-WebRequest -Method PUT -Headers $hdr -Uri $uri -Body $bytes -ContentType 'text/plain; charset=utf-8' -MaximumRedirection 0 -SkipHttpErrorCheck
if ($w.StatusCode -notin @(200,201,202)){throw "draft $($w.StatusCode)"}
for($i=0;$i -lt 12;$i++){
 $get=Invoke-WebRequest -Method GET -Headers $hdr -Uri $uri -MaximumRedirection 0 -SkipHttpErrorCheck
 $str=if($get.Content -is [byte[]]){[Text.Encoding]::UTF8.GetString($get.Content)}else{[string]$get.Content}
 if ($get.StatusCode -eq 200 -and $str.Trim([char]0xfeff).Replace("`r","").Trim() -ceq $source.Replace("`r","").Trim()){break}
 Start-Sleep -Seconds 2
}
if ($i -eq 12){throw "draft mismatch $($get.StatusCode) $($str.Length) $($source.Length)"}
$null=Invoke-LabArm POST "$rb/publish" $ver
for($i=0;$i -lt 18;$i++){
 $pub=Invoke-LabArm GET $rb $ver
 if ($pub.properties.state -eq 'Published'){break}
 Start-Sleep -Seconds 2
}
if ($i -eq 18){throw 'publish timeout'}
$get=Invoke-WebRequest -Method GET -Headers $hdr -Uri "https://management.azure.com$rb/content?api-version=$ver" -MaximumRedirection 0 -SkipHttpErrorCheck
$str=if($get.Content -is [byte[]]){[Text.Encoding]::UTF8.GetString($get.Content)}else{[string]$get.Content}
if ($get.StatusCode -ne 200 -or $str.Trim([char]0xfeff).Replace("`r","").Trim() -cne $source.Replace("`r","").Trim()){throw 'published content mismatch'}
$res=Invoke-LabArm PUT $job $ver @{properties=@{runbook=@{name=$Batch};parameters=@{}}}
@{batch=$Batch;first=$First;last=$Last;status=$res.properties.status;reader=$reader;guard_version=$GuardVersion;utc=[datetime]::UtcNow.ToString("o")}|ConvertTo-Json -Compress
