#Requires -Version 7.3
# Source-only recipe. The administrator must explicitly request the ARM write stage.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^p[0-9]{6}$')][string]$Batch,
    [Parameter(Mandatory)][string]$ArmedAt,
    [Parameter(Mandatory)][string]$ProvisioningUntil,
    [Parameter(Mandatory)][string]$StopAt,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$InitialSha256,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-f]{64}$')][string]$SourceSha256,
    [Parameter(Mandatory)][ValidateRange(0,897)][int]$StartCount,
    [Parameter(Mandatory)][ValidateRange(0,3)][int]$Allowance,
    [string]$ClusterUidSha256 = '',
    [switch]$ExpectCreation,
    [switch]$Install
)
$ErrorActionPreference = 'Stop'
if (-not (Get-Command -Name Assert-LabGroup -ErrorAction SilentlyContinue)) {
    . "$PSScriptRoot/../infra/control.ps1"
}
Assert-LabGroup
if ($azsub.name -cne 'FHIR' -or $azsub.state -cne 'Enabled' -or $azsub.environmentName -cne 'AzureCloud' -or
    $campaign -cne 'trg31aks-19d3b7b-261229' -or $region -cne 'francecentral' -or
    $root -cne "/subscriptions/$subid/resourceGroups/rg-trg31aks-19d3b7b-261229" -or
    $subid -cne $azsub.id -or $aks -cne 'aks-trg31-19d3b7b' -or -not $hdr.Authorization) {
    throw 'Wrong administrative scope'
}
function Get-TrgPowerDigest([byte[]]$Bytes) {
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}
function Read-TrgPowerDate([string]$Value) {
    [datetimeoffset]::ParseExact($Value,"yyyy-MM-dd'T'HH:mm:ss'Z'",[Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]::AssumeUniversal)
}
function Test-TrgPowerOwner($Item,[string]$Path) {
    if ($Item.id -ne $Path -or $Item.tags.campaign -cne $campaign -or $Item.tags.owner -cne 'trg31-research' -or
        $Item.tags.purpose -cne 'isolated-lab' -or $Item.location -cne $region) {throw 'Ownership mismatch'}
}
$clock = [DateTimeOffset]::UtcNow
$armed = Read-TrgPowerDate $ArmedAt
$startup = Read-TrgPowerDate $ProvisioningUntil
$cut = Read-TrgPowerDate $StopAt
if ($armed -lt (Read-TrgPowerDate '2026-12-29T22:00:00Z') -or
    $armed -lt $clock.AddSeconds(390) -or $armed -gt $clock.AddSeconds(540) -or
    $startup -lt $armed -or $startup -gt $armed.AddSeconds(900) -or
    $cut -lt $startup -or $cut -le $armed -or $cut -gt $armed.AddHours(2) -or
    $cut.AddSeconds(600) -gt (Read-TrgPowerDate '2027-01-05T22:00:00Z') -or $StartCount+$Allowance -gt 898 -or
    $Batch -cnotmatch '^p[0-9]{6}$' -or $InitialSha256 -cnotmatch '^[0-9a-f]{64}$' -or
    $InitialSha256 -eq ('0'*64) -or ($ExpectCreation -and ($ClusterUidSha256 -or $startup -eq $armed)) -or
    (-not $ExpectCreation -and $ClusterUidSha256 -cnotmatch '^[0-9a-f]{64}$')) {
    throw 'Invalid arming window or immutable inputs'
}
$bytes = [IO.File]::ReadAllBytes("$PSScriptRoot/watch.py")
if ((Get-TrgPowerDigest $bytes) -cne $SourceSha256) {throw 'Runbook source mismatch'}
$source = [Text.UTF8Encoding]::new($false,$true).GetString($bytes).Replace([string][char]13,'')
if ([regex]::Matches($source,'__TRG_POWER_CONFIG_B64__').Count -ne 1) {throw 'Template mismatch'}
$ver = '2024-10-23'
$acct = "$root/providers/Microsoft.Automation/automationAccounts/aa-trg31-stop-19d3b7b"
$guard = "$root/providers/Microsoft.ManagedIdentity/userAssignedIdentities/uai-trg31-stop"
$target = "$root/providers/Microsoft.ContainerService/managedClusters/aks-trg31-19d3b7b"
$agent = Invoke-LabArm GET $guard '2023-01-31'
Test-TrgPowerOwner $agent $guard
foreach ($value in @($subid,$azsub.tenantId,$agent.properties.clientId,$agent.properties.principalId)) {
    if ($value -cnotmatch '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' -or [guid]$value -eq [guid]::Empty) {
        throw 'Identity binding missing'
    }
}
if ($agent.properties.tenantId -ne $azsub.tenantId) {throw 'Identity tenant mismatch'}
$list = Invoke-LabArm GET "$root/resources" '2021-04-01'
if ($list.nextLink) {throw 'Incomplete inventory'}
$clusters = @($list.value | Where-Object {$_.type -eq 'Microsoft.ContainerService/managedClusters'})
if ($ExpectCreation) {
    if ($clusters.Count -ne 0) {throw 'Creation collides with existing target'}
} else {
    if ($clusters.Count -ne 1 -or $clusters[0].id -ne $target) {throw 'Missing or ambiguous target'}
    $current = Invoke-LabArm GET $target '2025-10-01'
    Test-TrgPowerOwner $current $target
    $hash = Get-TrgPowerDigest ([Text.Encoding]::ASCII.GetBytes($current.properties.resourceUID.ToLowerInvariant()))
    if ($hash -cne $ClusterUidSha256 -or $current.properties.nodeResourceGroup -cne "rg-$campaign-nodes") {
        throw 'Target incarnation mismatch'
    }
}
# This installer never creates an identity or grants any role.
if ($list.value.id -notcontains $acct) {
    if (-not $Install) {return 'Preflight only. Dedicated account would be required.'}
    $opts = @{location=$region;tags=$tags;identity=@{type='UserAssigned';userAssignedIdentities=@{$guard=@{}}};
        properties=@{sku=@{name='Basic'};disableLocalAuth=$true;publicNetworkAccess=$false}}
    $null = Invoke-LabArm PUT $acct $ver $opts
}
$account = Invoke-LabArm GET $acct $ver
Test-TrgPowerOwner $account $acct
$assigned = @($account.identity.userAssignedIdentities.PSObject.Properties)
if ($assigned.Count -ne 1 -or $assigned[0].Name -ne $guard -or
    $assigned[0].Value.principalId -ne $agent.properties.principalId -or
    $account.identity.type -ne 'UserAssigned' -or $account.properties.disableLocalAuth -ne $true -or
    $account.properties.publicNetworkAccess -ne $false -or $account.properties.state -ne 'Ok') {
    throw 'Unsafe Automation account'
}
$inventory = @{}
foreach ($part in @('runbooks','schedules','jobSchedules','jobs','runtimeEnvironments')) {
    $items = Invoke-LabArm GET "$acct/$part" $ver
    if ($items.nextLink) {throw 'Review pagination before deployment'}
    $inventory[$part] = @($items.value)
}
$runtimes = @($inventory.runtimeEnvironments | Where-Object {$_.name -ceq 'Python-3.10'})
if ($runtimes.Count -ne 1) {throw 'Python 3.10 runtime missing'}
foreach ($j in $inventory.jobs) {
    if ($j.properties.status -notin @('Completed','Stopped','Failed')) {throw 'Active or unverified job'}
}
foreach ($s in $inventory.schedules) {
    if ($s.properties.isEnabled -eq $true -and
        ($s.properties.frequency -ne 'OneTime' -or [DateTimeOffset]$s.properties.startTime -gt $clock)) {
        throw 'Overlapping schedule'
    }
}
$definitions = @()
foreach ($mode in @('rescue','watch')) {
    $name = "trg31-$Batch-$mode"
    $sid = New-TrgGuid "$campaign/$name/once"
    if ($inventory.runbooks.name -contains $name -or $inventory.schedules.name -contains $name -or
        $inventory.jobSchedules.name -contains $sid) {throw 'Existing batch. Never overwrite or replay.'}
    $binding = [ordered]@{
        subscription=$subid;tenant=$azsub.tenantId;client=$agent.properties.clientId;principal=$agent.properties.principalId
        campaign=$campaign;plan='40dd935611fa2681ed580c73b4cc63f888edd3c7f2c0ef5afe3dc652e774ce52'
        cluster_uid_sha256=$ClusterUidSha256;mode=$mode;armed_at=$ArmedAt;provisioning_until=$ProvisioningUntil
        stop_at=$StopAt;initial_sha256=$InitialSha256;start_count=$StartCount;allowance=$Allowance
    }
    $payload = [Text.Encoding]::UTF8.GetBytes(($binding | ConvertTo-Json -Compress))
    $content = $source.Replace('__TRG_POWER_CONFIG_B64__',[Convert]::ToBase64String($payload))
    $definitions += [pscustomobject]@{Name=$name;Schedule=$sid;Content=$content}
}
if (-not $Install) {return 'Preflight only. No ARM mutation.'}

# Both jobs are published and checked before any job schedule is linked.
foreach ($d in $definitions) {
    $rb = "$acct/runbooks/$($d.Name)"
    $cfg = @{location=$region;tags=$tags;properties=@{runbookType='Python';runtimeEnvironment='Python-3.10'
        description='Approved AKS stop only';logVerbose=$false;logProgress=$false;draft=@{inEdit=$true}}}
    $null = Invoke-LabArm PUT $rb $ver $cfg
    $created = Invoke-LabArm GET $rb $ver
    Test-TrgPowerOwner $created $rb
    $contentUri = "https://management.azure.com$rb/draft/content?api-version=$ver"
    $put = Invoke-WebRequest -Method PUT -Headers $hdr -Uri $contentUri -Body ([Text.Encoding]::UTF8.GetBytes($d.Content)) -ContentType 'text/plain; charset=utf-8' -MaximumRedirection 0 -TimeoutSec 30 -SkipHttpErrorCheck
    if ($put.StatusCode -notin @(200,201,202)) {throw 'Draft publication refused'}
    $match = $false
    for ($i=0; $i -lt 12; $i++) {
        $reply = Invoke-WebRequest -Method GET -Headers $hdr -Uri $contentUri -MaximumRedirection 0 -TimeoutSec 20 -SkipHttpErrorCheck
        $actual = if ($reply.Content -is [byte[]]) {[Text.Encoding]::UTF8.GetString($reply.Content)} else {$reply.Content}
        if ($reply.StatusCode -eq 200 -and $actual.Trim([char]0xfeff).Replace([string][char]13,'').Trim() -ceq $d.Content.Trim()) {
            $match = $true
            break
        }
        Start-Sleep -Seconds 2
    }
    if (-not $match) {throw 'Draft differs from approved source'}
    $null = Invoke-LabArm POST "$rb/publish" $ver
    for ($i=0; $i -lt 15; $i++) {
        $published = Invoke-LabArm GET $rb $ver
        if ($published.properties.state -eq 'Published') {break}
        Start-Sleep -Seconds 2
    }
    if ($i -eq 15) {throw 'Publication timeout'}
    Test-TrgPowerOwner $published $rb
}
foreach ($d in $definitions) {
    if ($armed -lt [DateTimeOffset]::UtcNow.AddSeconds(310)) {throw 'Insufficient margin. Do not start AKS.'}
    $path = "$acct/schedules/$($d.Name)"
    $cfg = @{name=$d.Name;properties=@{frequency='OneTime';startTime=$ArmedAt;timeZone='UTC'
        description='Single approved interval. No recurrence.'}}
    $null = Invoke-LabArm PUT $path $ver $cfg
    $check = Invoke-LabArm GET $path $ver
    if ($check.id -ne $path -or $check.properties.frequency -ne 'OneTime' -or
        [DateTimeOffset]$check.properties.startTime -ne $armed -or $check.properties.isEnabled -ne $true) {
        throw 'Unexpected schedule'
    }
}
foreach ($d in $definitions) {
    $path = "$acct/jobSchedules/$($d.Schedule)"
    $pair = @{properties=@{schedule=@{name=$d.Name};runbook=@{name=$d.Name};parameters=@{}}}
    $null = Invoke-LabArm PUT $path $ver $pair
    $check = Invoke-LabArm GET $path $ver
    if ($check.id -ne $path -or $check.properties.schedule.name -cne $d.Name -or
        $check.properties.runbook.name -cne $d.Name -or $check.properties.runOn) {
        throw 'Unexpected job binding'
    }
}
[pscustomobject]@{batch=$Batch;scheduled=2;start=$ArmedAt;stop=$StopAt;activationVerified=$false}
