# Source uniquement. Charger après l'initialisation de la session ARM autorisée.
# Aucun appel au chargement, aucune écriture de fichier, de rôle ou de ressource.
function Get-TrgRights {
    [CmdletBinding()]
    param(
        [string]$TerraformPrincipal,
        [string]$BootstrapPrincipal,
        [string]$ReviewerPrincipal,
        [System.Collections.IDictionary]$TfstateAuth,
        [System.Collections.IDictionary]$BootstrapProof,
        [System.Collections.IDictionary]$GuardProof,
        [System.Collections.IDictionary]$DirectProof
    )
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $VerbosePreference = 'SilentlyContinue'
    $DebugPreference = 'SilentlyContinue'
    $guidPattern = '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
    $digestPattern = '^(?!0{64}$)[0-9a-f]{64}$'
    $sub = "/subscriptions/$subid"
    if ($subid -notmatch $guidPattern -or $campaign -cne 'trg31aks-19d3b7b-261229' -or
        $rgname -cne "rg-$campaign" -or $root -cne "$sub/resourceGroups/$rgname" -or
        $aks -cne 'aks-trg31-19d3b7b' -or $twin.Count -ne 2 -or
        $twin[0] -cne 'trg31apr19d3b7b261229' -or $twin[1] -cne 'trg31bpr19d3b7b261229' -or
        !$hdr.Authorization -or $PSVersionTable.PSVersion.Major -lt 7) { throw 'TRG_RIGHTS_CONTEXT' }
    foreach ($argId in @($TerraformPrincipal,$BootstrapPrincipal,$ReviewerPrincipal)) {
        if ($argId -and ($argId -notmatch $guidPattern -or $argId -eq [guid]::Empty.ToString())) {
            throw 'TRG_RIGHTS_ARGUMENT'
        }
    }
    $arm = 'https://management.azure.com'
    $api = '2022-04-01'
    $authz = 'Microsoft.Authorization'
    $roles = "$root/providers/$authz/roleDefinitions"
    $canonical = "$sub/providers/$authz/roleDefinitions"
    $appendGuid = New-TrgGuid "$root/append-verify"
    $stopGuid = New-TrgGuid "$root/stop-only"
    $appendId = "$canonical/$appendGuid"
    $prefix = 'Microsoft.ContainerService/managedClusters'
    $cluster = "$root/providers/$prefix/$aks"
    $namespace = "$cluster/namespaces/trg-aks-system"
    $store = "$root/providers/Microsoft.Storage/storageAccounts"
    $blob = 'Microsoft.Storage/storageAccounts/blobServices/containers/blobs'
    $names = [ordered]@{
        group=$root
        tfstate="$store/$($twin[0])/blobServices/default/containers/tfstate"
        state="$store/$($twin[0])/blobServices/default/containers/state"
        source="$store/$($twin[0])/blobServices/default/containers/source"
        evidence_a="$store/$($twin[0])/blobServices/default/containers/evidence"
        evidence_b="$store/$($twin[1])/blobServices/default/containers/evidence"
    }
    $monitor = [System.Diagnostics.Stopwatch]::StartNew()
    $audit = [ordered]@{started_utc=[DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'); reads=0; bytes=0}
    $signals = @{missing=@{}; inherited=@{}; unexpected=@{}; tfstate=@{}; administration=@{}; access=@{}; stop=@{}}
    $trace = [System.Collections.Generic.List[object]]::new()
    $roleCache = @{}
    $assignments = @{}
    $known = @{}
    $files = @{}

    function Add-TrgFinding([string]$Area,[string]$Code) {
        $signals[$Area][$Code] = 1 + [int]$signals[$Area][$Code]
    }
    function Get-TrgHash([string]$Text) {
        [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData(
            [System.Text.Encoding]::UTF8.GetBytes($Text))).ToLowerInvariant()
    }
    function Test-TrgAncestor([string]$Ancestor,[string]$Leaf) {
        return ($Ancestor -eq '/' -or $Ancestor -eq $Leaf -or
            $Leaf.StartsWith("$Ancestor/",[StringComparison]::OrdinalIgnoreCase) -or
            $Ancestor -match '^/providers/Microsoft.Management/managementGroups/[^/]+$')
    }
    function Read-TrgRightsObject {
        param([string]$Kind,[string]$Path,[string]$Version,[string]$Query='', [switch]$CanBeMissing)
        if (($Path -ne $root -and !$Path.StartsWith("$root/providers/",[StringComparison]::OrdinalIgnoreCase)) -or
            $Path -match '[?%#\\]' -or $Path.Contains('..') -or $audit.reads -ge 210 -or
            $monitor.Elapsed.TotalSeconds -ge 240) {throw 'TRG_RIGHTS_BOUND'}
        $code=0
        $entry=[ordered]@{kind=$Kind;status=0}
        $audit.reads++
        try {
            $uri=$arm+$Path+'?api-version='+$Version+$Query
            $r=Invoke-WebRequest -Method GET -Uri $uri -Headers $hdr -TimeoutSec 20 -MaximumRedirection 0 -SkipHttpErrorCheck -ErrorAction Stop
            $code=[int]$r.StatusCode
            if ($code -notin @(200,404)) {throw 'TRG_RIGHTS_READ'}
            $raw=$r.Content
            if ($raw -is [byte[]]) { $raw=[Text.Encoding]::UTF8.GetString($raw) }
            if ($raw -isnot [string] -or $raw.Length -gt 8388608) {throw 'TRG_RIGHTS_SIZE'}
            $audit.bytes += [Text.Encoding]::UTF8.GetByteCount($raw)
            if ($audit.bytes -gt 67108864) {throw 'TRG_RIGHTS_SIZE'}
            $serverDate=@($r.Headers['Date'])[0]
            $requestId=@($r.Headers['x-ms-request-id'])[0]
            if (!$requestId) {$requestId=@($r.Headers['x-ms-correlation-request-id'])[0]}
            if (!$serverDate -or !$requestId) {throw 'TRG_RIGHTS_HEADERS'}
            $stamp=[DateTimeOffset]::Parse([string]$serverDate,[Globalization.CultureInfo]::InvariantCulture)
            if ([Math]::Abs(([DateTimeOffset]::UtcNow-$stamp).TotalSeconds) -gt 60) {throw 'TRG_RIGHTS_TIME'}
            $entry['server_utc']=$stamp.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ')
            $entry['request_sha256']=Get-TrgHash ([string]$requestId)
            $entry['text_sha256']=Get-TrgHash $raw
            $result=ConvertFrom-Json -InputObject $raw -AsHashtable -Depth 60
            if ($result -isnot [System.Collections.IDictionary]) {throw 'TRG_RIGHTS_SHAPE'}
            if ($code -eq 404) {
                if ($CanBeMissing -and $result.error.code -ceq 'ResourceNotFound') {return $null}
                throw 'TRG_RIGHTS_ABSENT'
            }
            return $result
        } catch {throw 'TRG_RIGHTS_READ'} finally {
            $entry.status=$code
            $trace.Add($entry)
        }
    }
    function Read-TrgRightsList([string]$Kind,[string]$Scope,[string]$Collection,[bool]$AtScope) {
        $path="$Scope/providers/$authz/$Collection"
        $filter = if ($AtScope) {'&%24filter=atScope%28%29'} else {''}
        $query=$filter
        $seen=@{}
        $items=[System.Collections.Generic.List[object]]::new()
        do {
            if ($seen.ContainsKey($query) -or $seen.Count -ge 30) {throw 'TRG_RIGHTS_PAGES'}
            $seen[$query]=$true
            $page=Read-TrgRightsObject $Kind $path $api $query
            if ($page.value -isnot [array]) { throw 'TRG_RIGHTS_COLLECTION' }
            foreach ($value in $page.value) {
                if (!$value.id -or $value.properties -isnot [System.Collections.IDictionary]) {throw 'TRG_RIGHTS_ITEM'}
                $items.Add($value)
            }
            if (!$page.nextLink) {break}
            $url=[Uri]$page.nextLink
            if (!$url.IsAbsoluteUri -or $url.Scheme -cne 'https' -or $url.Authority -ne 'management.azure.com' -or
                $url.UserInfo -or $url.Fragment -or $url.AbsolutePath -ne $path -or $url.Query.Length -gt 8192) {
                throw 'TRG_RIGHTS_LINK'
            }
            $params=@{}
            foreach ($pair in $url.Query.Substring(1).Split('&')) {
                $part=$pair.Split('=',2)
                if ($part.Count -ne 2) {throw 'TRG_RIGHTS_QUERY'}
                $k=[Uri]::UnescapeDataString($part[0])
                if ($params.ContainsKey($k) -or $k -notin @('api-version','$filter','$skipToken','skipToken')) {throw 'TRG_RIGHTS_QUERY'}
                $params[$k]=[Uri]::UnescapeDataString($part[1])
            }
            if ($params['api-version'] -cne $api -or ($AtScope -and $params['$filter'] -ne 'atScope()') -or
                (!$AtScope -and $params.ContainsKey('$filter')) -or
                ($params.ContainsKey('$skipToken') -eq $params.ContainsKey('skipToken'))) {throw 'TRG_RIGHTS_FILTER'}
            $k = if ($params.ContainsKey('$skipToken')) {'$skipToken'} else {'skipToken'}
            if (!$params[$k]) { throw 'TRG_RIGHTS_SKIP' }
            $query = $filter + '&' + [Uri]::EscapeDataString($k) + '=' + [Uri]::EscapeDataString($params[$k])
        } while ($true)
        return ,$items.ToArray()
    }
    function Read-TrgRoleDefinition([string]$Id) {
        $guid=$Id.Split('/')[-1]
        if ($guid -notmatch $guidPattern -or $Id -notmatch '/providers/Microsoft.Authorization/roleDefinitions/[^/]+$') {
            throw 'TRG_RIGHTS_ID'
        }
        if (!$roleCache.ContainsKey($guid)) {
            $d=Read-TrgRightsObject 'role' "$roles/$guid" $api
            if ($d.name -ne $guid -or $d.id -notlike "*/providers/Microsoft.Authorization/roleDefinitions/$guid" -or
                $d.properties.permissions -isnot [array] -or !$d.properties.permissions.Count) {throw 'TRG_RIGHTS_DEFINITION'}
            foreach ($block in $d.properties.permissions) {
                foreach ($k in @('actions','notActions','dataActions','notDataActions')) {
                    if ($block[$k] -isnot [array]) {throw 'TRG_RIGHTS_GRANTS'}
                    foreach ($v in $block[$k]) {
                        if ($v -isnot [string] -or $v -notmatch '^[a-zA-Z0-9._*/-]+$') {throw 'TRG_RIGHTS_MASK'}
                    }
                }
                if ($block.condition -or $block.conditionVersion) {throw 'TRG_RIGHTS_CONDITION'}
            }
            $roleCache[$guid]=$d
        }
        $definition=$roleCache[$guid]
        if ($definition.id -ne $Id) {throw 'TRG_RIGHTS_SCOPE'}
        return $definition
    }
    function Test-TrgOperation($Definition,[string]$Operation,[switch]$Data) {
        $grants = if ($Data) {'dataActions'} else {'actions'}
        $except = if ($Data) {'notDataActions'} else {'notActions'}
        foreach ($block in $Definition.properties.permissions) {
            $match=$false
            foreach ($pattern in $block[$grants]) {if ($Operation -like $pattern) {$match=$true;break}}
            if (!$match) {continue}
            foreach ($pattern in $block[$except]) {if ($Operation -like $pattern) {$match=$false;break}}
            if ($match) {return $true}
        }
        return $false
    }
    function Test-TrgExact($Definition,[string[]]$Actions,[string[]]$Data) {
        $all=$Definition.properties.permissions
        if ($all.Count -ne 1 -or $all[0].notActions.Count -or $all[0].notDataActions.Count) {return $false}
        foreach ($pair in @(@{key='actions';expected=$Actions},@{key='dataActions';expected=$Data})) {
            $actual=$all[0][$pair.key]
            if ($actual.Count -ne $pair.expected.Count) {return $false}
            foreach ($wanted in $pair.expected) {if ($wanted -notin $actual) {return $false}}
        }
        return $true
    }
    function Test-TrgLocalRole($Definition,[string]$Name) {
        $p=$Definition.properties
        return ($p.type -ceq 'CustomRole' -and $p.roleName -ceq "$campaign-$Name" -and
            $p.assignableScopes.Count -eq 1 -and $p.assignableScopes[0] -eq $root)
    }

    try {
        $g=Read-TrgRightsObject 'group' $root '2022-09-01'
        if ($g.id -ne $root -or $g.tags.campaign -cne $campaign -or $g.tags.owner -cne 'trg31-research' -or
            $g.tags.purpose -cne 'isolated-lab' -or $g.location -cne 'francecentral' -or $g.tags.limitEUR -cne '30') {
            throw 'TRG_RIGHTS_GROUP'
        }
    } catch {throw 'TRG_RIGHTS_GROUP'}
    $identityPaths=[ordered]@{
        terraform='uai-trg31-tfplan'; guard='uai-trg31-stop'; test='uai-trg31-test'
        archive='aa-trg31-archive-19d3b7b'
    }
    foreach ($alias in $identityPaths.Keys) {
        try {
            if ($alias -eq 'archive') {
                $path="$root/providers/Microsoft.Automation/automationAccounts/$($identityPaths[$alias])"
                $obj=Read-TrgRightsObject 'automation' $path '2024-10-23'
                if ($obj.identity.type -ne 'SystemAssigned') {throw 'TRG_RIGHTS_IDENTITY'}
                $id=$obj.identity.principalId
            } else {
                $path="$root/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$($identityPaths[$alias])"
                $obj=Read-TrgRightsObject 'identity' $path '2023-01-31'
                $id=$obj.properties.principalId
            }
            if ($obj.id -ne $path -or $obj.tags.campaign -cne $campaign -or $obj.tags.owner -cne 'trg31-research' -or
                $id -notmatch $guidPattern -or $known.ContainsValue($id.ToLowerInvariant()) -or
                ($alias -eq 'terraform' -and $TerraformPrincipal -and $TerraformPrincipal -ne $id)) {throw 'TRG_RIGHTS_IDENTITY'}
            $known[$alias]=$id.ToLowerInvariant()
        } catch {Add-TrgFinding missing "identity_$alias"}
    }
    foreach ($entry in @(@{k='reviewer';v=$ReviewerPrincipal},@{k='operator';v=$BootstrapPrincipal})) {
        if (!$entry.v) {continue}
        if ($known.ContainsValue($entry.v.ToLowerInvariant())) {
            Add-TrgFinding unexpected 'principal_overlap'
        } else {$known[$entry.k]=$entry.v.ToLowerInvariant()}
    }

    $clusterState='unverified'
    try {
        $aksObj=Read-TrgRightsObject 'cluster' $cluster '2025-10-01' -CanBeMissing
        if ($null -eq $aksObj) {$clusterState='absent'}
        elseif ($aksObj.id -eq $cluster -and $aksObj.tags.campaign -ceq $campaign) {
            $clusterState='present'
            $names['cluster']=$cluster
            $names['namespace']=$namespace
        } else {throw 'TRG_RIGHTS_CLUSTER'}
    } catch {Add-TrgFinding missing 'cluster'}

    $appendVerified=$false
    $appendActions=@("$blob/read","$blob/write")
    $stopActions=@("$prefix/read","$prefix/stop/action")
    try {
        $def=Read-TrgRoleDefinition $appendId
        if (!(Test-TrgLocalRole $def 'append-verify') -or !(Test-TrgExact $def @() $appendActions)) {throw 'TRG_RIGHTS_APPEND'}
        $appendVerified=$true
    } catch {Add-TrgFinding missing 'append_definition'}

    $views=@{}
    foreach ($scopeKey in (@('all') + @($names.Keys))) {
        $scopePath=if ($scopeKey -eq 'all') {$root} else {$names[$scopeKey]}
        $filtered=$scopeKey -ne 'all'
        foreach ($kind in @('roleAssignments','denyAssignments')) {
            try {
                $label=$scopeKey+'_'+$kind
                $rows=Read-TrgRightsList $label $scopePath $kind $filtered
                if ($kind -eq 'denyAssignments') {
                    if ($rows.Count) {Add-TrgFinding missing 'deny_assignment_requires_review'}
                    continue
                }
                $views[$scopeKey]=@{}
                foreach ($assignment in $rows) {
                    $p=$assignment.properties
                    $rid=$assignment.id
                    $ownerScope=$p.scope
                    if (!$ownerScope -or $p.principalId -notmatch $guidPattern -or
                        $assignment.name -notmatch $guidPattern -or
                        $rid -ne ($ownerScope.TrimEnd('/')+"/providers/$authz/roleAssignments/"+$assignment.name) -or
                        $views[$scopeKey].ContainsKey($rid)) {throw 'TRG_RIGHTS_ASSIGNMENT'}
                    $isParent=Test-TrgAncestor $ownerScope $scopePath
                    if (!$isParent -and ($filtered -or !(Test-TrgAncestor $root $ownerScope))) {throw 'TRG_RIGHTS_ASSIGNMENT'}
                    if ($assignments.ContainsKey($rid)) {
                        $existing=$assignments[$rid]
                        foreach ($k in @('scope','roleDefinitionId','principalId','principalType','condition','conditionVersion','delegatedManagedIdentityResourceId')) {
                            if ($existing[$k] -ne $p[$k]) { throw 'TRG_RIGHTS_CHANGED' }
                        }
                    } else { $assignments[$rid]=$p }
                    $views[$scopeKey][$rid]=$true
                }
            } catch { Add-TrgFinding missing ($scopeKey+'_'+$kind) }
        }
    }
    foreach ($rid in $assignments.Keys) {
        foreach ($k in $names.Keys) {
            if ((Test-TrgAncestor $assignments[$rid].scope $names[$k]) -and
                (!$views.ContainsKey($k) -or !$views[$k].ContainsKey($rid))) {
                Add-TrgFinding missing 'inconsistent_inheritance'
            }
        }
    }

    $active=@{writer=@{};reader=@{};modifier=@{};invoker=@{};administrator=@{}}
    $guardNarrow=$false
    $guardWide=$false
    $guardReader=$false
    $tfDirect=$false
    $bootstrapSeen=@{}
    $seenCounts=@{}
    $permitted=@{}
    $blobReader='2a2b9908-6ea1-4ae2-8e65-a410df84e7d1'
    $blobContributor='ba92f5b4-2d11-453d-a403-e96b0029c9fe'
    $changes=@('write','delete','permanentDelete/action','move/action','add/action','tags/write',
               'manageOwnership/action','modifyPermissions/action','immutabilityPolicies/write','legalHold/action')
    $expectedBlob=@{
        tfstate=@{terraform=$blobContributor}
        state=@{test=$appendGuid;guard=$blobReader;reviewer=$blobReader}
        source=@{test=$blobReader;reviewer=$appendGuid}
        evidence_a=@{test=$appendGuid;archive=$appendGuid;reviewer=$blobReader}
        evidence_b=@{test=$appendGuid;archive=$appendGuid;reviewer=$blobReader}
    }
    $bootstrapRights=[ordered]@{
        invoke=@('read','runcommand/action','commandResults/read')
        inventory=@('namespaces/read','nodes/read','persistentvolumes/read','persistentvolumeclaims/read','pods/read',
                    'replicationcontrollers/read','apps/deployments/read','apps/statefulsets/read','apps/replicasets/read',
                    'apps/daemonsets/read','batch/jobs/read','batch/cronjobs/read','storage.k8s.io/storageclasses/read',
                    'storage.k8s.io/csidrivers/read','rbac.authorization.k8s.io/clusterroles/read',
                    'rbac.authorization.k8s.io/clusterrolebindings/read')
        system=@('namespaces/write','storage.k8s.io/storageclasses/write','rbac.authorization.k8s.io/clusterroles/write',
                 'rbac.authorization.k8s.io/clusterrolebindings/write','rbac.authorization.k8s.io/clusterrolebindings/delete')
        collector=@('serviceaccounts/read','rbac.authorization.k8s.io/roles/read','rbac.authorization.k8s.io/rolebindings/read',
                    'serviceaccounts/write','pods/write','persistentvolumeclaims/write','rbac.authorization.k8s.io/roles/write',
                    'rbac.authorization.k8s.io/rolebindings/write','rbac.authorization.k8s.io/rolebindings/delete')
    }

    foreach ($rid in $assignments.Keys) {
        $grant=$assignments[$rid]
        $where=$grant.scope
        $who=$grant.principalId.ToLowerInvariant()
        $label='other'
        foreach ($k in $known.Keys) {if ($who -eq $known[$k]) {$label=$k;break}}
        $location='child'
        $inherited=($where -ne $root -and (Test-TrgAncestor $where $root))
        if ($inherited) {$location='ancestor'}
        foreach ($k in $names.Keys) {if ($where -eq $names[$k]) {$location=$k;break}}
        $countKey=$location+'_'+$label
        $seenCounts[$countKey]=1+[int]$seenCounts[$countKey]
        if ($grant.condition -or $grant.conditionVersion -or $grant.delegatedManagedIdentityResourceId) {
            Add-TrgFinding missing 'conditional_or_delegated'
        }
        if ($grant.principalType -notin @('User','ServicePrincipal','Group','ForeignGroup')) {
            Add-TrgFinding missing 'unclassified_principal'
        }
        if ($label -in @('guard','test','archive','terraform','operator') -and $grant.principalType -ne 'ServicePrincipal') {
            Add-TrgFinding missing 'unexpected_principal_type'
        }
        try {
            $role=Read-TrgRoleDefinition $grant.roleDefinitionId
        } catch {
            Add-TrgFinding missing 'role_not_read'
            continue
        }
        $roleId=$role.name
        $isAdmin=$false
        $clusterApplies=Test-TrgAncestor $where $cluster
        $clusterData=$false
        foreach ($block in $role.properties.permissions) {
            foreach ($mask in $block.dataActions) {
                if ($mask -like "$prefix/*" -or "$prefix/pods/read" -like $mask -or "$prefix/pods/write" -like $mask) {
                    $clusterData=$true
                }
            }
        }
        if ($clusterApplies -and (Test-TrgOperation $role "$prefix/runcommand/action")) {
            $active.invoker[$who]=$true
            if ($label -ne 'operator' -or $where -ne $cluster) {Add-TrgFinding access 'unapproved_runcommand'}
        }
        if (($clusterApplies -or $where -eq $namespace) -and $clusterData -and $label -ne 'operator') {
            Add-TrgFinding access 'additional_kubernetes_access'
        }
        $changesControl=@()
        if (Test-TrgAncestor $where $names.tfstate) {
            $changesControl+=@('Microsoft.Storage/storageAccounts/blobServices/containers/write',
                               'Microsoft.Storage/storageAccounts/blobServices/containers/delete')
        }
        foreach ($account in $twin) {
            if (Test-TrgAncestor $where "$store/$account") {
                $changesControl+=@('Microsoft.Storage/storageAccounts/write','Microsoft.Storage/storageAccounts/listKeys/action',
                                   'Microsoft.Storage/storageAccounts/listServiceSas/action','Microsoft.Storage/storageAccounts/listAccountSas/action',
                                   'Microsoft.Storage/storageAccounts/blobServices/generateUserDelegationKey/action')
            }
        }
        if ($clusterApplies) {
            $changesControl+=@("$prefix/write","$prefix/delete","$prefix/listClusterAdminCredential/action")
        }
        if (Test-TrgAncestor $where "$root/providers/Microsoft.Logic/workflows/trg31-safe-stop") {
            $changesControl+=@('Microsoft.Logic/workflows/write','Microsoft.Logic/workflows/disable/action')
        }
        if (Test-TrgAncestor $where "$root/providers/Microsoft.Automation/automationAccounts/aa-trg31-archive-19d3b7b") {
            $changesControl+=@('Microsoft.Automation/automationAccounts/runbooks/write','Microsoft.Automation/automationAccounts/jobs/write')
        }
        foreach ($identityName in @('uai-trg31-test','uai-trg31-stop','uai-trg31-tfplan')) {
            if (Test-TrgAncestor $where "$root/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$identityName") {
                $changesControl+=@('Microsoft.ManagedIdentity/userAssignedIdentities/assign/action',
                                   'Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/write')
            }
        }
        $changesControl+=@("$authz/roleAssignments/write","$authz/roleDefinitions/write","$authz/roleAssignments/delete")
        foreach ($action in $changesControl) {
            if (Test-TrgOperation $role $action) {
                if ($label -eq 'terraform' -and $where -eq $names.tfstate -and $roleId -eq $blobContributor -and
                    $action -like 'Microsoft.Storage/storageAccounts/blobServices/containers/*') {continue}
                $isAdmin=$true
                $active.administrator[$who]=$true
            }
        }
        if ($isAdmin) {
            Add-TrgFinding administration ($location+'_control_plane')
            if ($inherited) {Add-TrgFinding inherited 'administrative_control'}
            else {Add-TrgFinding unexpected 'administrative_control'}
        }

        $blobRead=Test-TrgOperation $role "$blob/read" -Data
        $blobWrite=$false
        foreach ($verb in $changes) {
            if (Test-TrgOperation $role "$blob/$verb" -Data) {$blobWrite=$true;break}
        }
        $otherBlob=$false
        foreach ($block in $role.properties.permissions) {
            foreach ($mask in $block.dataActions) {
                if (($mask -like "$blob/*" -or "$blob/read" -like $mask -or "$blob/write" -like $mask) -and
                    !$blobWrite -and !$blobRead) {$otherBlob=$true}
            }
        }
        foreach ($k in $expectedBlob.Keys) {
            if (!(Test-TrgAncestor $where $names[$k])) {continue}
            if (!($blobRead -or $blobWrite -or $otherBlob)) {continue}
            $approved=($where -eq $names[$k] -and $expectedBlob[$k][$label] -eq $roleId)
            if ($k -eq 'tfstate') {
                if ($blobRead) {$active.reader[$who]=$true}
                if ($blobWrite) {$active.writer[$who]=$true}
                if ($otherBlob) {$active.modifier[$who]=$true}
                if ($approved -and $blobWrite -and $blobRead) {$tfDirect=$true}
                if (!$approved) {
                    if ($blobRead) {Add-TrgFinding tfstate 'unapproved_read'}
                    if ($blobWrite) {Add-TrgFinding tfstate 'unapproved_write_or_delete'}
                    if ($otherBlob) {Add-TrgFinding tfstate 'other_data_permission'}
                }
            }
            if (!$approved) {
                if ($inherited) {Add-TrgFinding inherited ($k+'_blob_data')}
                else {Add-TrgFinding unexpected ($k+'_blob_data')}
            } else {
                $permitted[$k+'_'+$label]=$true
                if ($label -eq 'guard' -and $k -eq 'state' -and $blobRead -and !$blobWrite -and !$otherBlob) {
                    $guardReader=$true
                }
            }
            if ($grant.principalType -in @('Group','ForeignGroup')) {Add-TrgFinding missing 'group_data_grant'}
        }

        if ($label -eq 'guard') {
            if ($where -eq $names.state -and $roleId -eq $blobReader) {continue}
            if ($roleId -eq $stopGuid -and (Test-TrgLocalRole $role 'stop-only') -and
                (Test-TrgExact $role $stopActions @())) {
                if ($where -eq $cluster) {$guardNarrow=$true}
                elseif ($clusterApplies) {$guardWide=$true; Add-TrgFinding stop 'stop_assignment_wider_than_cluster'}
                else {Add-TrgFinding stop 'wrong_stop_target'}
            } else {Add-TrgFinding stop 'extra_guard_role'}
        }
        if ($label -eq 'operator') {
            $matched=$false
            foreach ($name in $bootstrapRights.Keys) {
                if (!(Test-TrgLocalRole $role "temporary-$name")) {continue}
                $intended = if ($name -eq 'collector') {$namespace} else {$cluster}
                $ops=@(foreach ($item in $bootstrapRights[$name]) {"$prefix/$item"})
                $valid = if ($name -eq 'invoke') {Test-TrgExact $role $ops @()} else {Test-TrgExact $role @() $ops}
                if ($valid -and $where -eq $intended -and !$bootstrapSeen.ContainsKey($name)) {
                    $bootstrapSeen[$name]=$ops
                    $matched=$true
                }
            }
            if (!$matched) {Add-TrgFinding access 'operator_extra_grant'}
        }
        if ($grant.principalType -in @('Group','ForeignGroup') -and
            ($clusterData -or $isAdmin -or $active.invoker.ContainsKey($who))) {Add-TrgFinding missing 'group_access'}
    }

    if (!$guardReader) {Add-TrgFinding stop 'lease_reader_not_seen'}
    if (!$guardNarrow -and !$guardWide) {Add-TrgFinding stop 'stop_grant_not_seen'}
    if (!$tfDirect) {Add-TrgFinding tfstate 'tfstate_direct_contributor_not_seen'}
    foreach ($required in @('state_test','source_test','evidence_a_test','evidence_b_test','evidence_a_archive','evidence_b_archive')) {
        if (!$permitted.ContainsKey($required)) {Add-TrgFinding unexpected ('missing_'+$required)}
    }
    $complete=($signals.missing.Count -eq 0)
    $ctrlClean=($complete -and !$signals.administration.Count -and !$signals.access.Count)
    $tfAuthOk=($TfstateAuth -and $TfstateAuth.account -ceq $twin[0] -and $TfstateAuth.container -ceq 'tfstate' -and
        $TfstateAuth.authentication -ceq 'Entra' -and $known.terraform -and $TfstateAuth.principal_id -eq $known.terraform -and
        $TfstateAuth.evidence_sha256 -cmatch $digestPattern)
    $tfGood=($complete -and $tfDirect -and !$signals.tfstate.Count -and $active.writer.Count -eq 1 -and
        $active.writer.ContainsKey($known.terraform) -and $tfAuthOk)
    if ($appendVerified -and $known.guard -and $known.terraform -and $known.test) {
        $other=@($signals.unexpected.Keys)+@($signals.stop.Keys)+@($signals.access.Keys)
        $files['permissions.json']=[ordered]@{
            group_id=$root; append_role_id=$appendId; data_actions=$appendActions; actions=@()
            unexpected_grants=@($other | Sort-Object -Unique)
            unevaluated_assignments=@($signals.missing.Keys | Sort-Object)
            inherited_conflicts=@($signals.inherited.Keys | Sort-Object)
            tfstate_workload_access=@($signals.tfstate.Keys | Sort-Object)
            guard=$known.guard; test=$known.test; terraform=$known.terraform
        }
    }
    if ($guardNarrow -and $guardReader -and $ctrlClean -and !$signals.stop.Count -and $clusterState -eq 'present' -and
        $GuardProof -and $GuardProof.principal_id -eq $known.guard -and $GuardProof.cluster_id -eq $cluster -and
        $GuardProof.independent_authority -is [bool] -and $GuardProof.independent_authority -and
        $GuardProof.evidence_sha256 -cmatch $digestPattern) {
        $files['stop-rights.json']=[ordered]@{
            scope=$cluster; principal=$known.guard; actions=$stopActions; data_actions=@()
            inherited_conflicts=@(); lease_access='read'; independent_authority=$true
        }
    }
    if ($ctrlClean -and $clusterState -eq 'present' -and $known.operator -and $bootstrapSeen.Count -eq 4 -and
        $active.invoker.Count -eq 1 -and $active.invoker.ContainsKey($known.operator) -and
        $BootstrapProof -and $BootstrapProof.principal_id -eq $known.operator -and $BootstrapProof.cluster_id -eq $cluster -and
        $BootstrapProof.temporary_only -is [bool] -and $BootstrapProof.temporary_only -and
        $BootstrapProof.direct_route -is [bool] -and !$BootstrapProof.direct_route -and
        $BootstrapProof.evidence_sha256 -cmatch $digestPattern) {
        $files['access.json']=[ordered]@{
            cluster_id=$cluster; enabled=$true; temporary_only=$true; direct_route=$false
            principal_id=$known.operator; principal_type='ServicePrincipal'; effective_invokers=@($known.operator)
            allowed_actions=$bootstrapSeen.invoke
            allowed_data_actions=@($bootstrapSeen.inventory)+@($bootstrapSeen.system)+@($bootstrapSeen.collector)
            wildcards=@(); foreign_assignments=@()
        }
    } elseif ($ctrlClean -and !$active.invoker.Count -and !$bootstrapSeen.Count -and $DirectProof -and
        $DirectProof.cluster_id -eq $cluster -and $DirectProof.direct_route -is [bool] -and $DirectProof.direct_route -and
        $DirectProof.private_path_sha256 -cmatch $digestPattern) {
        $files['access.json']=[ordered]@{cluster_id=$cluster; enabled=$false; direct_route=$true
            private_path_sha256=$DirectProof.private_path_sha256; effective_invokers=@()}
    }
    $summary=[ordered]@{
        schema='trg.aks.rights/1'; started_utc=$audit.started_utc; ended_utc=[DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        cluster=$clusterState; reads=$audit.reads; definitions=$roleCache.Count; assignments=$assignments.Count
        administrative_principals=$active.administrator.Count; runcommand_principals=$active.invoker.Count
        tfstate_readers=$active.reader.Count; tfstate_writers_or_deleters=$active.writer.Count
        tfstate_other_data_principals=$active.modifier.Count; tfstate_direct=$tfDirect
        tfstate_auth=[bool]$tfAuthOk; stop_direct=$guardNarrow; stop_inherited=$guardWide; lease_reader=$guardReader
        append_exact=$appendVerified; reads_complete=$complete; findings=$signals; assignment_counts=$seenCounts
        authorizes_aks=$false
    }
    $proof=[ordered]@{summary=$summary; requests=$trace.ToArray()}
    if ($tfAuthOk) {$proof['tfstate_auth_sha256']=$TfstateAuth.evidence_sha256}
    if ($files.ContainsKey('stop-rights.json')) {$proof['guard_sha256']=$GuardProof.evidence_sha256}
    if ($files.ContainsKey('access.json') -and $files['access.json'].enabled) {
        $proof['bootstrap_sha256']=$BootstrapProof.evidence_sha256
    }
    $plain=ConvertTo-Json -InputObject $proof -Depth 20 -Compress
    $sum=Get-TrgHash $plain
    $tf=$null
    if ($tfGood) {
        $tf=[ordered]@{account=$twin[0]; container='tfstate'; authentication='Entra'
            effective_writers=@($known.terraform); evidence_sha256=$sum}
    }
    return [pscustomobject]@{files=$files; tfstate=$tf; proof=$plain; proof_sha256=$sum; diagnostic=$summary}
}
