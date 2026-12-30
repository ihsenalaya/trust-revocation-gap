# SPDX-License-Identifier: Apache-2.0
# Run only on an authorized Azure session. No management-plane call to AKS.
# .\hf\review.ps1 -Action Run -Until 'YYYY-MM-DDTHH:mm:ssZ'
# .\hf\review.ps1 -Action Read
param(
    [ValidateSet('Run','Read')][string]$Action='Read',
    [string]$Until
)
$ErrorActionPreference='Stop'
$phase='binding'
try {
    $Batch='trg-hf-review-r01-v1'
    $anchor='074155c3b2c418cb0f7110a46e9153d97064860e86c314b760ccaf3eb75aad18'
    $format='yyyy-MM-ddTHH:mm:ssZ'
    if($Action -eq 'Run' -or $Until) {
        $utc=[datetimeoffset]::MinValue
        if($Until -cnotmatch '\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\z' -or
           ![datetimeoffset]::TryParseExact($Until,$format,[Globalization.CultureInfo]::InvariantCulture,
              [Globalization.DateTimeStyles]::AssumeUniversal,[ref]$utc) -or
           $utc.UtcDateTime.ToString($format) -cne $Until){throw 'UTC'}
    }
    . "$PSScriptRoot/../infra/control.ps1"
    . "$PSScriptRoot/../control/review/region.ps1"
    $src=Split-Path -Parent $PSScriptRoot
    Assert-LabGroup
    $phase='identity'
    $acct="$root/providers/Microsoft.Automation/automationAccounts/aa-trg31-archive-19d3b7b"
    $ver='2024-10-23'
    $a=Invoke-LabArm GET $acct $ver
    if($a.tags.campaign -cne $campaign -or $a.tags.owner -cne $tags.owner -or
       $a.location -cne $region -or !$a.identity.principalId -or !$a.properties.disableLocalAuth -or
       $a.properties.publicNetworkAccess -ne $false){throw 'reader identity'}
    $rb="$acct/runbooks/$Batch"
    $job="$acct/jobs/$(New-TrgGuid "$campaign/$Batch")"
    $uri="https://management.azure.com$rb/content?api-version=$ver"
    function Read-HFText($url){
        $r=Invoke-WebRequest -Method GET -Headers $hdr -Uri $url -MaximumRedirection 0 -SkipHttpErrorCheck -TimeoutSec 60
        if($r.StatusCode -ne 200){throw 'GET'}
        if($r.Content -is [byte[]]){return [Text.Encoding]::UTF8.GetString($r.Content)}
        return [string]$r.Content
    }
    function Test-HFOwner($book){
        if($book.tags.campaign -cne $campaign -or $book.tags.owner -cne $tags.owner -or
           $book.tags.qualification -cne 'hf' -or $book.tags.reader -cnotmatch '\A[0-9a-f]{64}\z' -or
           $book.tags.previous -cne $anchor -or !$book.tags.until -or
           ($Until -and ([datetime]$book.tags.until).ToUniversalTime().ToString($format) -cne $Until)){
            throw 'ownership'
        }
    }
    if($Action -eq 'Read'){
        $phase='read'
        $book=Invoke-LabArm GET $rb $ver
        Test-HFOwner $book
        $j=Invoke-LabArm GET $job $ver
        if($j.properties.runbook.name -cne $Batch -or $book.properties.state -ne 'Published'){throw 'job'}
        $status=$j.properties.status
        $reply=[ordered]@{batch=$Batch;first=1;last=1;status=$status;end=$j.properties.endTime
                         reader=$book.tags.reader;complete=$false;hors_matrice=$true;credit_420=0;output=@()}
        if($status -in 'Completed','Stopped','Failed','Suspended'){
            $phase='published'
            $actual=Read-HFText $uri
            if((Get-TrgHash ($actual.Trim([char]0xfeff).Replace("`r","").Trim())) -cne $book.tags.reader){throw 'content'}
            $phase='output'
            $raw=Read-HFText "https://management.azure.com$job/output?api-version=$ver"
            $entry=$null
            $summary=$null
            $fault=$false
            $lines=@(foreach($row in ($raw -split "\n")){
                if($row -cnotmatch '^(Q1REVIEW|Q1ERROR|HF_SUMMARY) '){continue}
                if($row -match '://|/subscriptions|authorization|token|Bearer |private.key|client.secret|access.key|signing_key|pod_uid|[?&]sig=|\.windows\.net|\.azurecr\.io'){throw 'unsafe'}
                foreach($store in $twin){if($row.IndexOf([string]$store,[StringComparison]::OrdinalIgnoreCase) -ge 0){throw 'store'}}
                if($row -cmatch '^Q1ERROR 1 ([A-Za-z0-9_]{1,96}) ([A-Za-z0-9_]{1,96}) ([0-9]+)\s*$'){
                    $fault=$true
                    @{rank=1;error=$Matches[1];type=$Matches[2];code=[int]$Matches[3]}
                    continue
                }
                if(!($row -cmatch '^(Q1REVIEW|HF_SUMMARY) (\{.*\})\s*$') -or $fault -or $null -ne $summary){throw 'format'}
                $label=$Matches[1]
                $record=ConvertFrom-Json -InputObject $Matches[2] -Depth 60
                if($record.scope -cne 'hf' -or $record.hors_matrice -ne $true -or $record.main_series -ne $false -or
                   $record.credit_420 -ne 0 -or $record.stimulus_rank -ne 1 -or $record.preceding_rank -ne 4 -or
                   $record.previous -cne $anchor -or $record.copies_checked -ne 2){throw 'scope'}
                if($label -ceq 'Q1REVIEW'){
                    if($entry -or $record.rank -ne 1 -or $record.verdict -cnotin 'INCONCLUSIVE','NO_RECEIPTS','VERIFIED'){throw 'entry'}
                    $entry=$record
                }else{
                    $summary=$record
                    if(!$entry -or $record.first -ne 1 -or $record.last -ne 1 -or
                       $record.verdict -cnotin 'VERIFIED','INCOMPLETE' -or
                       ([datetime]$record.until).ToUniversalTime().ToString($format) -cne
                           ([datetime]$book.tags.until).ToUniversalTime().ToString($format)){throw 'summary'}
                }
                $record
            })
            if($status -ceq 'Completed'){
                if($fault -or !$summary -or $lines.Count -ne 2 -or
                   (($summary.verdict -ceq 'VERIFIED') -ne ($entry.verdict -ceq 'VERIFIED'))){throw 'truncated'}
                if($entry.verdict -ceq 'VERIFIED'){
                    if(!$entry.complete -or $entry.verified_arms -ne 2 -or $entry.pair -cne 'p5v3-120-07' -or
                       $entry.sha -cnotmatch '\A[a-f0-9]{64}\z' -or $summary.verified_arms -ne 2 -or
                       ($summary.verified_ranks -join ',') -cne '1' -or ($entry.arms.attempt -join ',') -cne 'hfa01,hfu01' -or
                       ($entry.arms.strategy -join ',') -cne 'Adaptive,PeriodicUniform' -or
                       @($entry.arms|Where-Object {!$_.verified -or $_.multi.timing.anchor -cne 'start'}).Count){throw 'proof'}
                    $reply.complete=$true
                }
            }
            $reply.output=$lines
        }
        $reply | ConvertTo-Json -Compress -Depth 24
        return
    }

    $phase='readers'
    $old=Invoke-LabArm GET "$acct/runbooks" $ver
    if($old.nextLink -or $old.value.name -contains $Batch){throw 'duplicate'}
    if(@($twin).Count -ne 2 -or $twin[0] -ieq $twin[1]){throw 'stores'}
    $read="/subscriptions/$subid/providers/Microsoft.Authorization/roleDefinitions/2a2b9908-6ea1-4ae2-8e65-a410df84e7d1"
    foreach($store in $twin){
        if($store -cnotmatch '\A[a-z0-9]{3,24}\z'){throw 'name'}
        $scope="$root/providers/Microsoft.Storage/storageAccounts/$store/blobServices/default/containers/trg-qualification-01"
        $c=Invoke-LabArm GET $scope 2023-05-01
        if($c.properties.metadata.purpose -ne 'trgq1' -or $c.properties.publicAccess -ne 'None'){throw 'isolation'}
        $acl=Invoke-LabArm GET "$scope/providers/Microsoft.Authorization/roleAssignments" 2022-04-01
        if($acl.nextLink -or !@($acl.value|Where-Object {
                $_.properties.principalId -eq $a.identity.principalId -and
                $_.properties.roleDefinitionId -ieq $read -and $_.properties.scope -ieq $scope -and
                !$_.properties.condition
            }).Count){throw 'reader grant'}
    }
    $phase='pins'
    $spec=Get-Content -Raw -LiteralPath "$PSScriptRoot/images.json" | ConvertFrom-Json
    if($spec.first -ne 1 -or $spec.last -ne 1 -or $spec.previous -cne $anchor -or
       $spec.pilot.revision -cnotmatch '\A[a-f0-9]{40}\z' -or $spec.pilot.digest -cnotmatch '\Asha256:[a-f0-9]{64}\z' -or
       $spec.pins.lineage_sha256 -cne '8197bdea2f7aa38ca70995829203d70a5bddf313c8ef20df555b29498779bdae' -or
       $spec.pins.operator_sha256 -ceq 'b621001d71ef5f8763471735b34376b952d5692209dd841d9dbf73b01d9edae7' -or
       $spec.pins.operator_sha256 -cnotmatch '\A[a-f0-9]{64}\z' -or $spec.pins.runner_sha256 -cnotmatch '\A[a-f0-9]{64}\z' -or
       $spec.pins.dual_sha256 -cnotmatch '\A[a-f0-9]{64}\z'){throw 'HF image'}
    # A reusable workflow may have a different deadline now. Bind the original
    # -Until to the HF opening, result and plans in the independent reader.
    $cfg=[ordered]@{first=1;last=1;previous=$anchor;until=$Until;stores=@($twin)
                    revision=$spec.pilot.revision;pins=$spec.pins}
    function ConvertTo-HFBytes([string]$Text){
        [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Text))
    }
    $helper=[IO.File]::ReadAllText("$PSScriptRoot/../hc/independent.py").Replace("`r","")
    $timing=[IO.File]::ReadAllText("$PSScriptRoot/timing.py").Replace("`r","")
    $timing+="`n"+[IO.File]::ReadAllText("$PSScriptRoot/delay.py").Replace("`r","")
    if(!$timing.Contains('def timing(rows,ops,reads,ctx,strategy,corrected):')){throw 'timing'}
    $source=[IO.File]::ReadAllText("$PSScriptRoot/overlay_review.py").Replace("`r","")
    $source=$source.Replace('__HF_READER_B64__',(ConvertTo-HFBytes $helper))
    $source=$source.Replace('__HF_TIMING_B64__',(ConvertTo-HFBytes $timing))
    $source=$source.Replace('__HF_BIND_B64__',(ConvertTo-HFBytes ($cfg|ConvertTo-Json -Compress -Depth 32))).Trim()
    if($source -match '__HF_(READER|TIMING|BIND)_B64__'){throw 'template'}
    $reader=Get-TrgHash $source
    $phase='draft'
    $def=@{location=$region;tags=@{owner=$tags.owner;campaign=$campaign;qualification='hf'
            expiry=$tags.expiry;reader=$reader;previous=$anchor;until=$Until}
        properties=@{runbookType='Python';runtimeEnvironment='Python-3.10'
            description='Independent off-matrix P5 HF diagnosis, no acquisition or AKS permissions'
            logVerbose=$false;logProgress=$false;draft=@{inEdit=$true}}}
    $book=Invoke-LabArm PUT $rb $ver $def
    Test-HFOwner $book
    if($book.tags.reader -cne $reader){throw 'reader pin'}
    $draft="https://management.azure.com$rb/draft/content?api-version=$ver"
    $bytes=[Text.Encoding]::UTF8.GetBytes($source)
    $w=Invoke-WebRequest -Method PUT -Headers $hdr -Uri $draft -Body $bytes -ContentType 'text/plain; charset=utf-8' -MaximumRedirection 0 -SkipHttpErrorCheck
    if($w.StatusCode -notin 200,201,202){throw 'draft'}
    for($i=0;$i -lt 12;$i++){
        $get=Invoke-WebRequest -Method GET -Headers $hdr -Uri $draft -MaximumRedirection 0 -SkipHttpErrorCheck
        $str=if($get.Content -is [byte[]]){[Text.Encoding]::UTF8.GetString($get.Content)}else{[string]$get.Content}
        if($get.StatusCode -eq 200 -and $str.Trim([char]0xfeff).Replace("`r","").Trim() -ceq $source){break}
        Start-Sleep -Seconds 2
    }
    if($i -eq 12){throw 'readback'}
    $phase='publish'
    $null=Invoke-LabArm POST "$rb/publish" $ver
    for($i=0;$i -lt 18;$i++){
        $pub=Invoke-LabArm GET $rb $ver
        if($pub.properties.state -eq 'Published'){break}
        Start-Sleep -Seconds 2
    }
    if($i -eq 18){throw 'timeout'}
    Test-HFOwner $pub
    $actual=Read-HFText $uri
    if($actual.Trim([char]0xfeff).Replace("`r","").Trim() -cne $source){throw 'published content'}
    $phase='submit'
    $res=Invoke-LabArm PUT $job $ver @{properties=@{runbook=@{name=$Batch};parameters=@{}}}
    if($res.properties.runbook.name -cne $Batch){throw 'job binding'}
    @{batch=$Batch;status=$res.properties.status;reader=$reader;until=$Until
      hors_matrice=$true;credit_420=0;utc=[datetime]::UtcNow.ToString('o')}|ConvertTo-Json -Compress
}catch{
    # Do not forward exceptions from request libraries or raw Automation output.
    throw ('HF '+$phase+' line '+$_.InvocationInfo.ScriptLineNumber)
}
