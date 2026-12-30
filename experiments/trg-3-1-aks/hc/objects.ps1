# SPDX-License-Identifier: Apache-2.0
# Functions only. No cluster, ARM, Blob, build or job activity. No secret output.
# Azure Flux 2025-04-01. Use the same three HC resources on later batches.
#
# 1. Check the full list, including ten predecessors and H31. Supply -Previous
#    only if the previous HC resources already exist. Reconstruct that map
#    from the separately pinned build and deadline, never from the live list.
# 2. Require exclusive ownership and the previous dual result outside this
#    module. Do not overlap collectors. An old deadline and an old receipt
#    cannot authorize another start. Confirm named empty prefixes and rank-1
#    technical retry eligibility separately. Never revive a failed measurement.
# 3. Create the two arms once (If-None-Match: *). Later, replace ONLY their
#    owned configurations under the single-writer guard, with a fresh check
#    of the exact prior revision. Refuse uncertain writes. No prune or force.
# 4. Check -Installed $lots after BOTH arms reconcile, retaining -Previous
#    for the old reader if present. Then publish .request to trg31-hc-read.
#    Verify final state with -Previous $lots. Never alter the thirteen pins.
#    ARM compliance is not evidence that a pair has run or was admissible.

function New-HCFluxObjects {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Registry,
        [Parameter(Mandatory)][string]$BundleDigest,
        [Parameter(Mandatory)][string]$PilotDigest,
        [Parameter(Mandatory)][string]$Revision,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Parameters,
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][ValidateRange(1,60)][int]$First,
        [Parameter(Mandatory)][ValidateRange(1,60)][int]$Last,
        [Parameter(Mandatory)][string]$Until
    )
    if (($Last-$First) -notin 0,1,2) { throw 'hc range' }
    $when = [DateTimeOffset]::MinValue
    $fmt = "yyyy-MM-dd'T'HH:mm:ss'Z'"
    if (![DateTimeOffset]::TryParseExact($Until, $fmt,
            [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$when)) {
        throw 'hc UTC'
    }
    # Reuse the exact H31 identity, reference and account checks and Kustomize
    # flags. The only new substitution is the deadline. The ordered ranks and
    # the previous receipt hash are literals in the ACR-pinned bundle.
    . "$PSScriptRoot/../h31/objects.ps1"
    if ($BundleDigest -ceq 'sha256:97122cba9774a4fe7c94c25b688db6a899acb27dd4663b24cedf771b1c03df7f' -or
        $PilotDigest -ceq 'sha256:7d4183221df485ab665db7c2639910dd1e90fc9c66e7a442d327c0bc86fe5b3d') {
        throw 'hc stale H31 image'
    }
    $lots = New-H31FluxObjects -Registry $Registry -BundleDigest $BundleDigest -PilotDigest $PilotDigest -Revision $Revision -Parameters $Parameters -TenantId $TenantId
    $batch = 'r{0:00}-r{1:00}' -f $First,$Last
    $base = './experiments/trg-3-1-aks/hc'
    $ns = @{uniform='trg31-hc-u'; adaptive='trg31-hc-a'; request='trg-q1'}
    foreach ($key in $ns.Keys) {
        $p = $lots[$key].properties
        $p.namespace = $ns[$key]
        $p.ociRepository.url = "oci://$Registry/trg/hc-bundle"
        $ks = $p.kustomizations
        if ($key -ceq 'request') {
            $ks.collector.path = "$base/trg-q1/$batch"
            $sub = $ks.collector.postBuild.substitute
            $sub.P5_IMAGE = "$Registry/trg/hc-pilot@$PilotDigest"
            $sub['HC_UNTIL'] = $Until
        } else {
            $ks.accounts.path = "$base/$($ns[$key])/accounts"
            $ks.bench.path = "$base/$($ns[$key])/bench/$batch"
        }
    }
    return $lots
}

function Assert-HCFluxInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Inventory,
        [Parameter(Mandatory)][string]$Registry,
        [System.Collections.IDictionary]$Previous,
        [System.Collections.IDictionary]$Installed
    )
    $before = $PSBoundParameters.ContainsKey('Previous')
    $staged = $PSBoundParameters.ContainsKey('Installed')
    if ($Inventory.nextLink -or $Registry -cnotmatch '\A[a-z0-9]{5,50}\.azurecr\.io\z' -or
        ($before -and !$Previous) -or ($staged -and !$Installed)) { throw 'hc inventory scope' }
    . "$PSScriptRoot/../h31/objects.ps1"
    $firstTen = @()
    $tail = @{}
    foreach ($entry in $Inventory.value) {
        $name = $entry.name
        if ($name -isnot [string]) { throw 'hc inventory name' }
        if ($name -cmatch '\Atrg31-(?:hc|h31)-(?:u|a|read)\z') {
            if ($tail.ContainsKey($name)) { throw 'hc duplicate flux' }
            $tail[$name] = $entry.properties
        } else {
            $firstTen += $entry
        }
    }
    Assert-H31FluxInventory -Inventory @{value=$firstTen; nextLink=$null} -Registry $Registry
    $h31 = $tail['trg31-h31-read'].kustomizations.collector.postBuild.substitute
    $params = @{
        registry=@{value=$Registry}; primary=@{value=$h31.TRG_PRIMARY}; secondary=@{value=$h31.TRG_SECONDARY}
        clientA=@{value=$h31.TRG_PRIMARY_CLIENT_ID}; clientB=@{value=$h31.TRG_SECONDARY_CLIENT_ID}
    }
    $pins = @{
        BundleDigest='sha256:97122cba9774a4fe7c94c25b688db6a899acb27dd4663b24cedf771b1c03df7f'
        PilotDigest='sha256:7d4183221df485ab665db7c2639910dd1e90fc9c66e7a442d327c0bc86fe5b3d'
        Revision='2804b082d4c4b62751364893ca5f8816602b9efb'
        Parameters=$params; Registry=$Registry; TenantId=$h31.AZURE_TENANT_ID
    }
    $old = New-H31FluxObjects @pins

    function Get-HCKeys($obj) {
        if ($null -eq $obj) { return }
        if ($obj -is [System.Collections.IDictionary]) { return $obj.Keys }
        return $obj.PSObject.Properties.Name
    }
    function Confirm-HCResource($actual, $wanted) {
        $src = $actual.ociRepository
        $ref = $wanted.ociRepository
        if ($actual.scope -ine 'namespace' -or $actual.namespace -cne $wanted.namespace -or
            $actual.sourceKind -cne 'OCIRepository' -or $actual.suspend -or
            $actual.provisioningState -cne 'Succeeded' -or $actual.complianceState -cne 'Compliant' -or
            $src.insecure -or $src.useWorkloadIdentity -isnot [bool] -or !$src.useWorkloadIdentity -or
            $src.repositoryRef.tag -cne 'latest' -or $src.repositoryRef.semver -or
            $src.url -cne $ref.url -or $src.repositoryRef.digest -cne $ref.repositoryRef.digest -or
            $actual.sourceSyncedCommitId -cne $ref.repositoryRef.digest) { throw 'hc flux binding' }
        $parts = $actual.kustomizations
        $names = @(Get-HCKeys $parts)
        if ($names.Count -ne $wanted.kustomizations.Count) { throw 'hc kustomizations' }
        foreach ($key in $wanted.kustomizations.Keys) {
            $w = $wanted.kustomizations[$key]
            $p = $parts.$key
            if ($key -cnotin $names -or $p.path -cne $w.path -or
                $p.prune -isnot [bool] -or $p.prune -or $p.force -isnot [bool] -or $p.force -or
                [bool]$p.wait -ne $w.wait -or $p.postBuild.substituteFrom) { throw 'hc kustomization safety' }
            if ($key -ceq 'bench') {
                if (@($p.dependsOn).Count -ne 1 -or $p.dependsOn[0] -cne 'accounts') { throw 'hc accounts' }
            } elseif ($p.dependsOn) { throw 'hc dependency' }
            $sub = $p.postBuild.substitute
            $keys = @(Get-HCKeys $sub)
            $expected = $w.postBuild.substitute
            $expectedKeys = @(Get-HCKeys $expected)
            if ($keys.Count -ne $expectedKeys.Count) { throw 'hc substitution count' }
            foreach ($k in $keys) {
                if ($k -cnotin $expectedKeys) { throw 'hc unknown substitution' }
                $value = $sub.$k
                # Invoke-RestMethod can parse a UTC string into a DateTime.
                if ($k -ceq 'HC_UNTIL' -and $value -is [datetime]) {
                    $value = $value.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
                }
                if ($value -isnot [string] -or $value -cne $expected[$k]) { throw 'hc substitution drift' }
            }
        }
    }

    $suffixes = @{uniform='u'; adaptive='a'; request='read'}
    foreach ($key in $suffixes.Keys) {
        $name = 'trg31-h31-' + $suffixes[$key]
        Confirm-HCResource $tail[$name] $old[$key].properties
        $null = $tail.Remove($name)
    }
    $lastRank = 0
    $lastDigest = $null
    foreach ($stage in 'previous','installed') {
        if ($stage -eq 'previous') {
            if (!$before) { continue }
            $lots = $Previous
        } else {
            if (!$staged) { continue }
            $lots = $Installed
        }
        $reader = $lots.request.properties
        $k = $reader.kustomizations.collector
        if ($k.path -cnotmatch '\A\./experiments/trg-3-1-aks/hc/trg-q1/r(\d\d)-r(\d\d)\z') {
            throw 'hc path'
        }
        $startRank = [int]$Matches[1]
        $endRank = [int]$Matches[2]
        $digest = $reader.ociRepository.repositoryRef.digest
        if ($stage -eq 'installed' -and ($digest -ceq $lastDigest -or
            ($before -and $startRank -ne ($lastRank + 1)) -or (!$before -and $startRank -notin 1,2))) {
            throw 'hc nonconsecutive'
        }
        $sub = $k.postBuild.substitute
        $prefix = "$Registry/trg/hc-pilot@"
        if ($sub.P5_IMAGE -isnot [string] -or !$sub.P5_IMAGE.StartsWith($prefix,[StringComparison]::Ordinal)) {
            throw 'hc reader origin'
        }
        $paramsHC = @{
            Registry=$Registry; Parameters=$params; TenantId=$h31.AZURE_TENANT_ID
            First=$startRank; Last=$endRank; Until=$sub.HC_UNTIL
            BundleDigest=$digest; PilotDigest=$sub.P5_IMAGE.Substring($prefix.Length); Revision=$sub.REVISION
        }
        $canonical = New-HCFluxObjects @paramsHC
        foreach ($key in $suffixes.Keys) {
            $wanted = $canonical[$key].properties
            if (($lots[$key] | ConvertTo-Json -Compress -Depth 30) -cne
                ($canonical[$key] | ConvertTo-Json -Compress -Depth 30)) { throw 'hc caller binding' }
            # During staging only the two arms are new. The reader is
            # absent initially, or still points at the previous batch.
            if ($staged -and $stage -eq 'previous' -and $key -ne 'request') { continue }
            if ($staged -and $stage -eq 'installed' -and $key -eq 'request') { continue }
            $name = 'trg31-hc-' + $suffixes[$key]
            Confirm-HCResource $tail[$name] $wanted
            $null = $tail.Remove($name)
        }
        $lastRank = $endRank
        $lastDigest = $digest
    }
    if ($tail.Count) { throw 'hc extra flux' }
}
