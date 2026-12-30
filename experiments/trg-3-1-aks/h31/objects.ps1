# SPDX-License-Identifier: Apache-2.0
# Functions only. No ARM call, login, scheduler change, RBAC assignment or output
# of the parameters used by the private collector. Dot-source from submit.ps1.
#
# Before arming, validate the complete list with Assert-H31FluxInventory.
# PUT .uniform to trg31-h31-u and .adaptive to trg31-h31-a, each create-only.
# Wait for BOTH to be Succeeded + Compliant and recheck all pins immediately
# before the create-only PUT of .request to trg31-h31-read. This last barrier
# belongs to the caller: dependsOn only orders kustomizations in one resource.
# The optional -Installed $lots validates the complete intermediate list.
# All three bodies target Microsoft.KubernetesConfiguration API 2025-04-01.

function New-H31FluxObjects {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Registry,
        [Parameter(Mandatory)][string]$BundleDigest,
        [Parameter(Mandatory)][string]$PilotDigest,
        [Parameter(Mandatory)][string]$Revision,
        [Parameter(Mandatory)][System.Collections.IDictionary]$Parameters,
        [Parameter(Mandatory)][string]$TenantId
    )
    # Use the same caller-verified Get-Q1Parameters values as Q1 and AP202.
    # Accept individual ARM output digests, never a repository, tag or URL.
    if ($Registry -cnotmatch '\A[a-z0-9]{5,50}\.azurecr\.io\z' -or
        $Parameters.registry.value -cne $Registry) { throw 'h31 registry binding' }
    foreach ($pin in $BundleDigest,$PilotDigest) {
        if ($pin -cnotmatch '\Asha256:[a-f0-9]{64}\z' -or
            $pin -cmatch '^sha256:0+$') { throw 'h31 digest' }
    }
    if ($PilotDigest -ceq $BundleDigest -or
        $PilotDigest -ceq 'sha256:caf88415b2032874faf39fea4bb1d6f18fc4f42b7812e761ddc90f855fab08df' -or
        $BundleDigest -ceq 'sha256:5a24c4cb1dc83806542079f54a3e550f86f9a71eb71fdd2c3fe6e927a774c286' -or
        $Revision -cnotmatch '\A[a-f0-9]{40}\z' -or
        $Revision -cmatch '^0+$') { throw 'h31 source binding' }

    $primary = $Parameters.primary.value
    $secondary = $Parameters.secondary.value
    foreach ($account in $primary,$secondary) {
        if ($account -isnot [string] -or $account -cnotmatch '\A[a-z0-9]{3,24}\z') {
            throw 'h31 storage account'
        }
    }
    if ($primary -ceq $secondary) { throw 'h31 duplicate storage' }
    $clientA = [string]$Parameters.clientA.value
    $clientB = [string]$Parameters.clientB.value
    foreach ($identifier in $clientA,$clientB,$TenantId) {
        $guid = [guid]::Empty
        if (![guid]::TryParseExact($identifier, 'D', [ref]$guid) -or
            $guid -eq [guid]::Empty -or $identifier -ine $guid.ToString('D')) {
            throw 'h31 identity format'
        }
    }
    if ($clientA -ieq $clientB -or $TenantId -ieq $clientA -or $TenantId -ieq $clientB) {
        throw 'h31 duplicate identity'
    }

    $base = './experiments/trg-3-1-aks/h31'
    $lots = [ordered]@{}
    $namespaces = [ordered]@{uniform='trg31-h31-u'; adaptive='trg31-h31-a'; request='trg-q1'}
    foreach ($key in $namespaces.Keys) {
        $ns = $namespaces[$key]
        # Independent objects even though the three sources have the same digest.
        $properties = [ordered]@{
            scope = 'namespace'
            namespace = $ns
            sourceKind = 'OCIRepository'
            waitForReconciliation = $false
            ociRepository = [ordered]@{
                url = "oci://$Registry/trg/h31-bundle"
                repositoryRef = @{digest=$BundleDigest}
                syncIntervalInSeconds = 3600
                timeoutInSeconds = 120
                insecure = $false
                useWorkloadIdentity = $true
            }
            kustomizations = [ordered]@{}
        }
        $parts = $properties.kustomizations
        if ($key -ceq 'request') {
            # No storage or tenant substitutions in either of the two test namespaces.
            $parts['collector'] = [ordered]@{
                path = "$base/trg-q1"
                force = $false
                prune = $false
                wait = $false
                timeoutInSeconds = 120
                syncIntervalInSeconds = 3600
                retryIntervalInSeconds = 30
                postBuild = @{substitute=[ordered]@{
                    REVISION=$Revision
                    REGISTRY=$Registry
                    P5_IMAGE="$Registry/trg/h31-pilot@$PilotDigest"
                    TRG_PRIMARY=$primary
                    TRG_SECONDARY=$secondary
                    TRG_PRIMARY_CLIENT_ID=$clientA
                    TRG_SECONDARY_CLIENT_ID=$clientB
                    AZURE_TENANT_ID=$TenantId
                }}
            }
        } else {
            $parts['accounts'] = [ordered]@{
                path = "$base/$ns/accounts"
                force = $false
                prune = $false
                wait = $true
                timeoutInSeconds = 90
                syncIntervalInSeconds = 3600
                retryIntervalInSeconds = 30
            }
            # ATA status requires the later pilot. The pilot itself checks the
            # 12 running replicas and runtime identities before each arm.
            $parts['bench'] = [ordered]@{
                path = "$base/$ns/bench"
                dependsOn = @('accounts')
                force = $false
                prune = $false
                wait = $false
                timeoutInSeconds = 120
                syncIntervalInSeconds = 3600
                retryIntervalInSeconds = 30
                postBuild = @{substitute=@{REGISTRY=$Registry}}
            }
        }
        $lots[$key] = @{properties=$properties}
    }
    return $lots
}

function Assert-H31FluxInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Inventory,
        [Parameter(Mandatory)][string]$Registry,
        [System.Collections.IDictionary]$Installed
    )
    # Only the ten original configurations through AP202 may precede H31.
    # P5Q was cancelled before launch. The runbook also verifies blob absence.
    # A complete, successful list is required. The caller must handle pagination
    # safely before passing any merged list. No assumption of available quota.
    if ($Inventory.nextLink -or $Registry -cnotmatch '\A[a-z0-9]{5,50}\.azurecr\.io\z') {
        throw 'h31 inventory scope'
    }
    $expected = @{
        'trg31-qualification' = @('trg-aks-system','157989abc4d788f8ae06617af7657bc2c5ca4703899d88c55a701a3f6838a099',@{controller='gitops/manifests/controller';green='gitops/manifests/green'})
        'trg31-q1' = @('trg-q1','b5b1d2ab8fe9c15b9ebec5e5f29949898155c4aa82822e2bfefe2672a09eb2dd',@{accounts='accounts';bench='first'})
        'trg31-p2a01' = @('trg-q1','6e61f288fd78bbe1ef2932d16659a73180fc6239e212b81797defdfc6eabb5c0',@{tcp='p2first'})
        'trg31-p2a02' = @('trg-q1','4ab166556e5ec25b460b244c8a02992815b19e7a2ed5d87559b3cec730660e63',@{tcp='p2first'})
        'trg31-ata1' = @('trg-q1','1797547125ba6f8c6173d354dd9ad5f55916ac5a9294cbe348013273823e4567',@{accounts='ata1/accounts';bench='ata1/job'})
        'trg31-p2c01' = @('trg-q1','bb7b9739e2905ed6ffe91dcbacfc1c2979b473fae997e658e7c43f929329b8b5',@{tcp='p2first'})
        'trg31-ap201' = @('trg31-ap201','7d8dca912109df7cf68b3b3c8ca9df694ef4b37f9e33784da9c8da12265203c5',@{accounts='ap201/trg31-ap201/accounts';bench='ap201/trg31-ap201'})
        'trg31-ap201-read' = @('trg-q1','7d8dca912109df7cf68b3b3c8ca9df694ef4b37f9e33784da9c8da12265203c5',@{tcp='ap201/trg-q1'})
        'trg31-ap202' = @('trg31-ap202','d0537c39bc662d07c78d607ef6dcf5ce0e9448d9a76670c5eb63284813d8773f',@{accounts='ap202/trg31-ap202/accounts';bench='ap202/trg31-ap202'})
        'trg31-ap202-read' = @('trg-q1','d0537c39bc662d07c78d607ef6dcf5ce0e9448d9a76670c5eb63284813d8773f',@{tcp='ap202/trg-q1'})
    }
    if ($PSBoundParameters.ContainsKey('Installed')) {
        $digest = $Installed.request.properties.ociRepository.repositoryRef.digest
        if ($digest -cnotmatch '\Asha256:[a-f0-9]{64}\z' -or
            $Installed.uniform.properties.ociRepository.repositoryRef.digest -cne $digest -or
            $Installed.adaptive.properties.ociRepository.repositoryRef.digest -cne $digest) {
            throw 'h31 inconsistent bundle'
        }
        foreach ($ns in 'trg31-h31-u','trg31-h31-a') {
            $expected[$ns] = @($ns,$digest.Substring(7),@{accounts="h31/$ns/accounts";bench="h31/$ns/bench"})
        }
    }

    $items = @($Inventory.value)
    if ($items.Count -ne $expected.Count) { throw 'h31 inventory cardinality' }
    foreach ($item in $items) {
        $name = $item.name
        if ($name -isnot [string] -or $name -cnotin $expected.Keys) {
            throw 'h31 unrelated or repeated configuration'
        }
        $namespace,$hash,$paths = $expected[$name]
        $null = $expected.Remove($name)
        $isArm = $name -cin 'trg31-h31-u','trg31-h31-a'
        $repo = if ($isArm) { 'h31-bundle' } else { 'q1-source' }
        $p = $item.properties
        $oci = $p.ociRepository
        if ($p.scope -ine 'namespace' -or $p.namespace -cne $namespace -or
            $p.sourceKind -cne 'OCIRepository' -or $p.suspend -or
            $p.provisioningState -cne 'Succeeded' -or $p.complianceState -cne 'Compliant' -or
            $oci.url -cne "oci://$Registry/trg/$repo" -or $oci.repositoryRef.digest -cne "sha256:$hash" -or
            $oci.repositoryRef.tag -cne 'latest' -or $p.sourceSyncedCommitId -cne "sha256:$hash" -or $oci.repositoryRef.semver -or $oci.insecure -or
            $oci.useWorkloadIdentity -isnot [bool] -or !$oci.useWorkloadIdentity) {
            throw 'h31 source or readiness mismatch'
        }
        $parts = $p.kustomizations
        $keys = if ($parts -is [System.Collections.IDictionary]) { $parts.Keys } else { $parts.PSObject.Properties.Name }
        if (@($keys).Count -ne $paths.Count) { throw 'h31 kustomization count' }
        foreach ($key in $paths.Keys) {
            $part = $parts.$key
            if ($key -cnotin @($keys) -or $part.path -cne "./experiments/trg-3-1-aks/$($paths[$key])" -or
                $part.prune -isnot [bool] -or $part.prune -or $part.force -isnot [bool] -or $part.force) {
                throw 'h31 kustomization scope'
            }
            if ($key -ceq 'bench' -and (@($part.dependsOn).Count -ne 1 -or $part.dependsOn[0] -cne 'accounts')) {
                throw 'h31 accounts dependency'
            }
        }
        if ($isArm) {
            $sub = $parts.bench.postBuild.substitute
            $keys = if ($sub -is [System.Collections.IDictionary]) { $sub.Keys } else { $sub.PSObject.Properties.Name }
            if ($parts.accounts.postBuild -or $parts.accounts.dependsOn -or
                $parts.accounts.wait -isnot [bool] -or !$parts.accounts.wait -or
                $parts.bench.wait -isnot [bool] -or $parts.bench.wait -or $parts.bench.postBuild.substituteFrom -or
                @($keys).Count -ne 1 -or 'REGISTRY' -cnotin @($keys) -or $sub.REGISTRY -cne $Registry) {
                throw 'h31 unexpected workload substitutions'
            }
        }
    }
    if ($expected.Count) { throw 'h31 incomplete inventory' }
}
