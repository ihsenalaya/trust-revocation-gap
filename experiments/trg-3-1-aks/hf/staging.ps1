function Assert-HFStaging {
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
    function Confirm-HCResource($actual, $wanted, $pending=$false) {
        $src = $actual.ociRepository
        $ref = $wanted.ociRepository
        if ($actual.scope -ine 'namespace' -or $actual.namespace -cne $wanted.namespace -or
            $actual.sourceKind -cne 'OCIRepository' -or $actual.suspend -or
            (!$pending -and ($actual.provisioningState -cne 'Succeeded' -or $actual.complianceState -cne 'Compliant')) -or
            ($pending -and $actual.provisioningState -cnotin 'Updating','Succeeded') -or
            ($null -ne $actual.repositoryPublicKey -and $actual.repositoryPublicKey -cne '') -or
            $src.insecure -or $src.useWorkloadIdentity -isnot [bool] -or !$src.useWorkloadIdentity -or
            $src.repositoryRef.tag -cne 'latest' -or $src.repositoryRef.semver -or
            $src.url -cne $ref.url -or $src.repositoryRef.digest -cne $ref.repositoryRef.digest -or
            ($actual.sourceSyncedCommitId -cne $ref.repositoryRef.digest -and
             (!$pending -or $actual.sourceSyncedCommitId))) { throw 'hc flux binding' }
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
    if (!$staged -or !$before) { throw 'missing reference' }
    foreach ($key in $suffixes.Keys) {
        $name='trg31-hc-' + $suffixes[$key]
        $desired=if ($key -eq 'adaptive') { $Installed } else { $Previous }
        Confirm-HCResource $tail[$name] $desired[$key].properties ($key -eq 'adaptive')
        $null=$tail.Remove($name)
    }
    if ($tail.Count) { throw 'unexpected resource' }
}
