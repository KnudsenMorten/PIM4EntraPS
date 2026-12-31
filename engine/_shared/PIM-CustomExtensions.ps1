<#
.SYNOPSIS
    PIM-CUSTOM-EXT-1 (ENTRA-PIM-NEW-2026-12 feature 5, owner 2026-12-19 "yes, put the first three in 3.1.104"): Microsoft's PIM
    custom extensions -- which exist, and which Entra role and PIM for Groups policies use them. READ ONLY: PIM Manager never
    creates, changes, links or removes an extension, and never writes a policy rule for one.

.DESCRIPTION
    Microsoft's facts (Microsoft Learn, read 2026-12-19; NOT yet read live):
      * List: GET /identityGovernance/privilegedAccess/customExtensions (beta; a v1.0 page exists too). Global cloud only.
        Application permission (least privileged): PrivilegedAccess-CustomExt.Read.All (id e7ebe2d9-6e26-487a-8286-191d623a6904).
        Header 'Prefer: include-unknown-enum-members' returns the resourceType values appRoles and applicationAuthorization.
        roleManagementCustomCalloutExtension: id, displayName, description, type (preApproval | postApproval | grant | revoke),
        resourceType (entraRoles | azureResources | entraGroups | appRoles | applicationAuthorization), customAttributes,
        isEnabled, endpointConfiguration, clientConfiguration, authenticationConfiguration.
      * Link: a rule '#microsoft.graph.unifiedRoleManagementPolicyCustomExtensionRule' in unifiedRoleManagementPolicy.rules, with
        customExtensionId and isEnabled (displayName, customAttributes read-only). Rule ids are not documented. The portal's
        "audit mode" has NO documented field: it is not shown.
      * Azure role settings link an extension through Azure Resource Manager in a shape Microsoft does not document: which Azure
        roles use an extension is NOT shown (the extension itself is listed).
      * Licence: Microsoft Entra ID Governance or Entra Suite (P2 alone is not enough).
    What is read (the engine, once a day, job 'custom-extensions'): the extension list; the Entra role policies of the tenant
    (one list, with their rules) and their role names; the member / owner policies of the groups whose activation settings PIM
    Manager manages (the policy ids of the last policy run's read, pim.Settings 'PolicyLiveValuesGroups'). Stored in pim.Settings
    'PimCustomExtensions'. The endpoint address and the authentication resource are NEVER stored or shown.
    A missing right is "not read: the right PrivilegedAccess-CustomExt.Read.All is missing" -- never a failed run.
    PS 5.1 + 7; no module; every Graph call goes through the caller's reader (-Get / -GetMany, default Invoke-PimGraph).
#>
$script:PimCustomExtLoaded = $true   # a statement before the first function: without one, Get-Help takes the text above as that function's help

function Get-PimCustomExtSettingName { <# PURE. LITERAL. #> return 'PimCustomExtensions' }
function Get-PimCustomExtRightName { <# PURE. LITERAL. Microsoft's least-privileged application permission for the list. #> return 'PrivilegedAccess-CustomExt.Read.All' }
function Get-PimCustomExtRightId { <# PURE. LITERAL. Its application permission id (Microsoft Graph permissions reference). #> return 'e7ebe2d9-6e26-487a-8286-191d623a6904' }
function Get-PimCustomExtRuleType { <# PURE. LITERAL. #> return '#microsoft.graph.unifiedRoleManagementPolicyCustomExtensionRule' }
function Get-PimCustomExtMaxGroupPolicies { <# PURE. LITERAL. At most this many group policies are read in one run (20 per batch). #> return 2000 }
function Get-PimCustomExtRightMissingText { <# PURE. #> return "not read: the right $(Get-PimCustomExtRightName) is missing" }

function Get-PimCustomExtProp {
    <# PURE. One property of a hashtable / ordered dictionary / PSObject; $null when absent. #>
    param([AllowNull()][object]$Object, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] }; return $null }
    $p = $Object.PSObject.Properties[$Name]; if ($p) { return $p.Value }
    return $null
}

function Test-PimCustomExtForbidden {
    <# PURE. Does a Graph error say the caller lacks the right (403 / Authorization_RequestDenied and friends)? #>
    param([AllowEmptyString()][AllowNull()][string]$Message)
    return [bool]("$Message" -match '(?i)\b403\b|Forbidden|Authorization_RequestDenied|AccessDenied|Insufficient privileges|InsufficientPrivileges|PermissionScopeNotGranted|MissingRole|does not have (the )?(required )?permission')
}

function Get-PimCustomExtFirstLine {
    <# PURE. The first line of an error text, at most 300 characters. #>
    param([AllowEmptyString()][AllowNull()][string]$Message)
    $l = (("$Message" -split "`n")[0]).Trim()
    if ($l.Length -gt 300) { $l = $l.Substring(0, 300) }
    return $l
}

function ConvertTo-PimCustomExtItem {
    <#
      PURE. One Graph roleManagementCustomCalloutExtension -> what PIM Manager keeps: id, name, description, stage (Microsoft's
      type), appliesTo (Microsoft's resourceType), enabled ($true / $false / $null = not said), timeoutMs, retries, attributes.
      The endpoint address and the authentication resource are left out on purpose (never stored, never shown).
    #>
    param([AllowNull()][object]$Extension)
    $cc = Get-PimCustomExtProp $Extension 'clientConfiguration'
    $en = Get-PimCustomExtProp $Extension 'isEnabled'
    $num = { param($v) $n = 0; if ($null -ne $v -and [int]::TryParse("$v", [ref]$n)) { $n } else { $null } }
    return [ordered]@{
        id          = "$(Get-PimCustomExtProp $Extension 'id')".Trim().ToLowerInvariant()
        name        = "$(Get-PimCustomExtProp $Extension 'displayName')".Trim()
        description = "$(Get-PimCustomExtProp $Extension 'description')".Trim()
        stage       = "$(Get-PimCustomExtProp $Extension 'type')".Trim()
        appliesTo   = "$(Get-PimCustomExtProp $Extension 'resourceType')".Trim()
        enabled     = $(if ($null -eq $en) { $null } else { [bool]$en })
        timeoutMs   = (& $num (Get-PimCustomExtProp $cc 'timeoutInMilliseconds'))
        retries     = (& $num (Get-PimCustomExtProp $cc 'maximumRetries'))
        attributes  = @(@(Get-PimCustomExtProp $Extension 'customAttributes') | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim() })
    }
}

function Get-PimCustomExtRuleLinks {
    <#
      PURE. The custom extension rules of ONE policy's rules: @( @{ extensionId; enabled; ruleId } ). A rule counts when its
      @odata.type is the custom extension rule, or when it carries a customExtensionId. An empty customExtensionId = no link.
    #>
    param([AllowNull()][object[]]$Rules)
    $t = Get-PimCustomExtRuleType
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($r in @($Rules | Where-Object { $null -ne $_ })) {
        $ot = "$(Get-PimCustomExtProp $r '@odata.type')"
        $ext = "$(Get-PimCustomExtProp $r 'customExtensionId')".Trim()
        if ($ot -ine $t -and -not $ext) { continue }
        if (-not $ext) { continue }
        $en = Get-PimCustomExtProp $r 'isEnabled'
        $out.Add([ordered]@{ extensionId = $ext.ToLowerInvariant(); enabled = $(if ($null -eq $en) { $null } else { [bool]$en }); ruleId = "$(Get-PimCustomExtProp $r 'id')" })
    }
    return $out.ToArray()
}

function New-PimCustomExtSnapshot {
    <#
      PURE. What is stored in pim.Settings 'PimCustomExtensions' from one run's reads:
        -Extensions   the Graph list ($null = not read; -ExtensionsError says why, -ExtensionsForbidden = the right is missing)
        -EntraPolicies @( @{ policyId; name; rules } ) ($null = not read, -EntraError)      -- every Entra role policy at '/'
        -GroupPolicies @( @{ policyId; name; kind member|owner; rules } ) ($null = not read, -GroupError); -GroupsSkipped =
                       how many group policies were not read (over the cap, or one read failed: -GroupsFailed)
      -> { schema; readUtc; state read|notRead; why; extensions[ { ...item; usedBy[ { kind entraRole|groupMember|groupOwner;
           name; policyId; enabled } ] } ]; unknownLinks[]; entraRoles{ state; why; policies }; groups{ state; why; policies;
           failed; skipped }; azure{ state notShown; why } }
      NEVER A GUESS: a part that was not read says so; "used by nothing" is said only for what was read.
    #>
    param([AllowNull()][object[]]$Extensions, [string]$ExtensionsError = '', [switch]$ExtensionsForbidden,
          [AllowNull()][object[]]$EntraPolicies, [string]$EntraError = '',
          [AllowNull()][object[]]$GroupPolicies, [string]$GroupError = '', [int]$GroupsFailed = 0, [int]$GroupsSkipped = 0,
          [datetime]$NowUtc = [datetime]::UtcNow)
    $o = [ordered]@{ schema = 1; readUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); state = 'read'; why = ''; right = (Get-PimCustomExtRightName)
                     extensions = @(); unknownLinks = @()
                     entraRoles = [ordered]@{ state = 'read'; why = ''; policies = 0 }
                     groups = [ordered]@{ state = 'read'; why = ''; policies = 0; failed = [int]$GroupsFailed; skipped = [int]$GroupsSkipped }
                     azure = [ordered]@{ state = 'notShown'; why = 'Microsoft does not document how an Azure role setting names its custom extension' } }
    if ($null -eq $Extensions) {
        $o.state = 'notRead'
        $o.why = $(if ($ExtensionsForbidden) { Get-PimCustomExtRightMissingText } else { "not read: $(if ("$ExtensionsError".Trim()) { Get-PimCustomExtFirstLine $ExtensionsError } else { 'the list could not be read' })" })
    }
    $items = [ordered]@{}
    foreach ($e in @($Extensions | Where-Object { $null -ne $_ })) {
        $it = ConvertTo-PimCustomExtItem -Extension $e
        if (-not $it.id) { continue }
        $it['usedBy'] = [System.Collections.Generic.List[object]]::new()
        $items[$it.id] = $it
    }
    $unknown = [ordered]@{}
    $link = {
        param($kind, $pol)
        foreach ($l in @(Get-PimCustomExtRuleLinks -Rules @(Get-PimCustomExtProp $pol 'rules'))) {
            $u = [ordered]@{ kind = $kind; name = "$(Get-PimCustomExtProp $pol 'name')"; policyId = "$(Get-PimCustomExtProp $pol 'policyId')"; enabled = $l.enabled }
            if ($items.Contains($l.extensionId)) { $items[$l.extensionId].usedBy.Add($u) }
            else {
                if (-not $unknown.Contains($l.extensionId)) { $unknown[$l.extensionId] = [ordered]@{ id = $l.extensionId; usedBy = [System.Collections.Generic.List[object]]::new() } }
                $unknown[$l.extensionId].usedBy.Add($u)
            }
        }
    }
    if ($null -eq $EntraPolicies) { $o.entraRoles.state = 'notRead'; $o.entraRoles.why = "not read: $(if ("$EntraError".Trim()) { Get-PimCustomExtFirstLine $EntraError } else { 'skipped' })" }
    else { foreach ($p in @($EntraPolicies | Where-Object { $null -ne $_ })) { $o.entraRoles.policies++; & $link 'entraRole' $p } }
    if ($null -eq $GroupPolicies) { $o.groups.state = 'notRead'; $o.groups.why = "not read: $(if ("$GroupError".Trim()) { Get-PimCustomExtFirstLine $GroupError } else { 'skipped' })" }
    else {
        foreach ($p in @($GroupPolicies | Where-Object { $null -ne $_ })) { $o.groups.policies++; & $link $(if ("$(Get-PimCustomExtProp $p 'kind')" -eq 'owner') { 'groupOwner' } else { 'groupMember' }) $p }
        if ($GroupsFailed -gt 0 -or $GroupsSkipped -gt 0) {
            $o.groups.state = 'partial'
            $o.groups.why = (@($(if ($GroupsFailed -gt 0) { "$GroupsFailed group policy(ies) could not be read" }), $(if ($GroupsSkipped -gt 0) { "$GroupsSkipped group policy(ies) over the limit of $(Get-PimCustomExtMaxGroupPolicies) were not read" })) | Where-Object { $_ }) -join '; '
        }
    }
    $o.extensions = @(foreach ($k in @($items.Keys)) { $x = $items[$k]; $x.usedBy = @($x.usedBy.ToArray()); $x })
    $o.unknownLinks = @(foreach ($k in @($unknown.Keys)) { $x = $unknown[$k]; $x.usedBy = @($x.usedBy.ToArray()); $x })
    return $o
}

function Read-PimCustomExtensions {
    <#
      READ ONLY (GET only). The reads of one run, through -Get (param($Path, $All, $Headers)) and -GetMany (param([string[]]$Paths)
      -> @( @{ path; ok; body; error } ), Invoke-PimGraphBatchGet's shape). -GroupPolicies: @( @{ policyId; name; kind } ) to read.
      Returns the parameters of New-PimCustomExtSnapshot as a hashtable.
    #>
    param([scriptblock]$Get, [scriptblock]$GetMany, [AllowEmptyCollection()][object[]]$GroupPolicies = @())
    if (-not $Get) { $Get = { param($p, $a, $h) if ($null -eq $h) { $h = @{} }; if ($a) { @(Invoke-PimGraph -All -Path $p -Headers $h) } else { Invoke-PimGraph -Path $p -Headers $h } } }
    if (-not $GetMany) {
        if ((Get-Command Invoke-PimGraphBatchGet -ErrorAction SilentlyContinue) -and -not $PSBoundParameters.ContainsKey('Get')) { $GetMany = { param([string[]]$ps) $all = Invoke-PimGraphBatchGet -Paths $ps; $all } }   # it returns its list in ONE piece: never @() around the call
        else { $GetMany = { param([string[]]$ps) @(foreach ($p in $ps) { try { @{ path = $p; ok = $true; body = (& $Get $p $false $null); error = '' } } catch { @{ path = $p; ok = $false; body = $null; error = "$($_.Exception.Message)" } } }) } }
    }
    $r = @{ Extensions = $null; ExtensionsError = ''; ExtensionsForbidden = $false; EntraPolicies = $null; EntraError = ''; GroupPolicies = $null; GroupError = ''; GroupsFailed = 0; GroupsSkipped = 0 }
    try { $r.Extensions = @(& $Get '/identityGovernance/privilegedAccess/customExtensions' $true @{ Prefer = 'include-unknown-enum-members' } | Where-Object { $null -ne $_ }) }
    catch { $m = "$($_.Exception.Message)"; $r.ExtensionsError = $m; $r.ExtensionsForbidden = (Test-PimCustomExtForbidden $m) }
    # The list was read and is empty: nothing can be linked -- no policy is read.
    if ($null -ne $r.Extensions -and -not @($r.Extensions).Count) { $r.EntraPolicies = @(); $r.GroupPolicies = @(); return $r }
    # ---- Entra roles: every role policy at the tenant (one list with its rules), named by its role
    try {
        $pols = @(& $Get "/policies/roleManagementPolicies?`$filter=scopeId eq '/' and scopeType eq 'DirectoryRole'&`$expand=rules" $true $null)
        $roleOf = @{}; $nameOf = @{}
        try { foreach ($a in @(& $Get "/policies/roleManagementPolicyAssignments?`$filter=scopeId eq '/' and scopeType eq 'DirectoryRole'" $true $null)) { $roleOf["$(Get-PimCustomExtProp $a 'policyId')".ToLowerInvariant()] = "$(Get-PimCustomExtProp $a 'roleDefinitionId')".ToLowerInvariant() } } catch { $roleOf = @{} }
        try { foreach ($d in @(& $Get "/roleManagement/directory/roleDefinitions?`$select=id,displayName" $true $null)) { $nameOf["$(Get-PimCustomExtProp $d 'id')".ToLowerInvariant()] = "$(Get-PimCustomExtProp $d 'displayName')" } } catch { $nameOf = @{} }
        $r.EntraPolicies = @(foreach ($p in @($pols | Where-Object { $null -ne $_ })) {
            $pid0 = "$(Get-PimCustomExtProp $p 'id')"; $rid = $roleOf[$pid0.ToLowerInvariant()]
            $nm = $(if ($rid -and $nameOf[$rid]) { $nameOf[$rid] } elseif ($rid) { "role $rid" } else { "policy $pid0" })
            @{ policyId = $pid0; name = $nm; rules = @(Get-PimCustomExtProp $p 'rules') }
        })
    } catch { $r.EntraError = "$($_.Exception.Message)"; $r.EntraPolicies = $null }
    # ---- PIM for Groups: the member / owner policies of the groups PIM Manager manages (read again now, by id)
    $want = @($GroupPolicies | Where-Object { $_ -and "$(Get-PimCustomExtProp $_ 'policyId')".Trim() })
    $max = Get-PimCustomExtMaxGroupPolicies
    if ($want.Count -gt $max) { $r.GroupsSkipped = $want.Count - $max; $want = @($want | Select-Object -First $max) }
    try {
        $res = @(); if ($want.Count) { $res = @(& $GetMany ([string[]]@($want | ForEach-Object { "/policies/roleManagementPolicies/$("$(Get-PimCustomExtProp $_ 'policyId')".Trim())?`$expand=rules" }))) }
        $gp = [System.Collections.Generic.List[object]]::new()
        for ($i = 0; $i -lt $want.Count; $i++) {
            $x = $(if ($i -lt $res.Count) { $res[$i] } else { $null })
            if (-not $x -or -not (Get-PimCustomExtProp $x 'ok')) { $r.GroupsFailed++; continue }
            $w = $want[$i]
            $gp.Add(@{ policyId = "$(Get-PimCustomExtProp $w 'policyId')"; name = "$(Get-PimCustomExtProp $w 'name')"; kind = "$(Get-PimCustomExtProp $w 'kind')"; rules = @(Get-PimCustomExtProp (Get-PimCustomExtProp $x 'body') 'rules') })
        }
        $r.GroupPolicies = @($gp.ToArray())
    } catch { $r.GroupError = "$($_.Exception.Message)"; $r.GroupPolicies = $null }
    return $r
}

function Get-PimCustomExtGroupPolicyIds {
    <#
      PURE. The member / owner policies of the groups PIM Manager manages, from the last policy run's read (pim.Settings
      'PolicyLiveValuesGroups', a JSON text or an object): @( @{ policyId; name; kind member|owner } ), each policy once.
    #>
    param([AllowNull()][object]$Snapshot)
    $s = $Snapshot
    foreach ($pass in 1, 2) { if ($s -is [string]) { $t = $s.Trim(); if (-not $t) { return @() }; try { $s = $t | ConvertFrom-Json } catch { return @() } } }
    $types = Get-PimCustomExtProp $s 'types'
    $seen = @{}
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($k in @(@{ t = 'groupMember'; kind = 'member' }, @{ t = 'groupOwner'; kind = 'owner' })) {
        foreach ($p in @(Get-PimCustomExtProp (Get-PimCustomExtProp $types $k.t) 'policies')) {
            $id = "$(Get-PimCustomExtProp $p 'policyId')".Trim()
            if (-not $id -or $seen.ContainsKey($id.ToLowerInvariant())) { continue }
            $seen[$id.ToLowerInvariant()] = $true
            $out.Add(@{ policyId = $id; name = "$(Get-PimCustomExtProp $p 'name')"; kind = $k.kind })
        }
    }
    return $out.ToArray()
}

function Invoke-PimCustomExtensionsJob {
    <#
      The scheduler handler for 'custom-extensions' (registered by tools\pim-scheduler\Start-PimScheduler.ps1; daily, read only
      towards the tenant). Reads, builds the snapshot, writes ONE settings row. A missing right, a missing licence or a failed
      read is said in the row and in the run's detail; it is never a failed run. -ReadSetting / -WriteSetting / -Get / -GetMany
      are the test seams. A plan (-WhatIf) writes nothing.
    #>
    param([object]$Job, [datetime]$NowUtc = [datetime]::UtcNow, [switch]$WhatIf, [scriptblock]$ReadSetting, [scriptblock]$WriteSetting, [scriptblock]$Get, [scriptblock]$GetMany)
    if (-not $ReadSetting) {
        if (-not (Get-Command Get-PimSetting -ErrorAction SilentlyContinue)) { throw '[custom-extensions] no settings store is wired in this process -- nothing was read' }
        $ReadSetting = { param($n) Get-PimSetting -Name $n }
    }
    if (-not $WriteSetting) {
        if (-not (Get-Command Set-PimSetting -ErrorAction SilentlyContinue)) { throw '[custom-extensions] no settings store is wired in this process -- nothing was read' }
        $WriteSetting = { param($n, $v) Set-PimSetting -Name $n -Value $v }
    }
    $gsnap = $null; try { $gsnap = & $ReadSetting 'PolicyLiveValuesGroups' } catch { $gsnap = $null }
    $args0 = @{ GroupPolicies = @(Get-PimCustomExtGroupPolicyIds -Snapshot $gsnap) }
    if ($Get) { $args0['Get'] = $Get }
    if ($GetMany) { $args0['GetMany'] = $GetMany }
    $reads = Read-PimCustomExtensions @args0
    $snap = New-PimCustomExtSnapshot -Extensions $reads.Extensions -ExtensionsError $reads.ExtensionsError -ExtensionsForbidden:([bool]$reads.ExtensionsForbidden) `
        -EntraPolicies $reads.EntraPolicies -EntraError $reads.EntraError -GroupPolicies $reads.GroupPolicies -GroupError $reads.GroupError `
        -GroupsFailed $reads.GroupsFailed -GroupsSkipped $reads.GroupsSkipped -NowUtc $NowUtc
    $used = @($snap.extensions | Where-Object { @($_.usedBy).Count }).Count
    $detail = $(if ($snap.state -ne 'read') { "custom-extensions: $($snap.why)" } else { "custom-extensions: $(@($snap.extensions).Count) extension(s), $used used by a policy read ($($snap.entraRoles.policies) Entra role, $($snap.groups.policies) group policy(ies))" })
    foreach ($part in @(@{ n = 'Entra roles'; v = $snap.entraRoles }, @{ n = 'groups'; v = $snap.groups })) { if ("$($part.v.state)" -ne 'read' -and "$($part.v.why)") { $detail += "; $($part.n): $($part.v.why)" } }
    if (@($snap.unknownLinks).Count) { $detail += "; $(@($snap.unknownLinks).Count) linked extension(s) not in the list" }
    if (-not $WhatIf) { [void](& $WriteSetting (Get-PimCustomExtSettingName) $snap) }
    return [pscustomobject]@{ ran = $true; whatIf = [bool]$WhatIf; detail = "$detail$(if ($WhatIf) { ' (what-if: nothing written)' })"; state = $snap.state }
}

function ConvertTo-PimCustomExtStamp {
    <#
      PURE. Review 3.1.103 D2: a stored time back as 'yyyy-MM-ddTHH:mm:ssZ' (UTC). PowerShell 7's ConvertFrom-Json turns the stored
      text into a [datetime] (local on some hosts); printed as it is, it lost its zone and the page showed it shifted. The same
      rule as ConvertTo-PimAzPimOnlyStamp (copied: this file loads alone). '' = none; text that is not a time is kept as it is.
    #>
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    $f = "yyyy-MM-dd'T'HH:mm:ss'Z'"; $ci = [Globalization.CultureInfo]::InvariantCulture
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime.ToString($f, $ci) }
    if ($Value -is [datetime]) { $d = $(if ($Value.Kind -eq [DateTimeKind]::Unspecified) { [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc) } else { $Value.ToUniversalTime() }); return $d.ToString($f, $ci) }
    $s = "$Value".Trim(); if (-not $s) { return '' }
    $o = [datetimeoffset]::MinValue
    if ([datetimeoffset]::TryParse($s, $ci, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$o)) { return $o.UtcDateTime.ToString($f, $ci) }
    return $s
}

function ConvertTo-PimCustomExtView {
    <#
      PURE. GET /api/custom-extensions from the stored row (a JSON text, an object, or $null = never read):
        { known; readUtc; state read|notRead|notYet; why; extensions[]; unknownLinks[]; entraRoles; groups; azure }
      Lists are always lists. Nothing here reads the tenant.
    #>
    param([AllowNull()][object]$Stored)
    $s = $Stored
    foreach ($pass in 1, 2) { if ($s -is [string]) { $t = $s.Trim(); if (-not $t) { $s = $null; break }; try { $s = $t | ConvertFrom-Json } catch { $s = $null; break } } }
    if ($null -eq $s -or $null -eq (Get-PimCustomExtProp $s 'state')) {
        return [ordered]@{ known = $false; readUtc = ''; state = 'notYet'; why = 'not read yet'; right = (Get-PimCustomExtRightName); extensions = @(); unknownLinks = @(); entraRoles = $null; groups = $null; azure = $null }
    }
    $L = { param($x) @(@($x) | Where-Object { $null -ne $_ }) }
    $ext = @(foreach ($e in (& $L (Get-PimCustomExtProp $s 'extensions'))) {
        [ordered]@{ id = "$(Get-PimCustomExtProp $e 'id')"; name = "$(Get-PimCustomExtProp $e 'name')"; description = "$(Get-PimCustomExtProp $e 'description')"
                    stage = "$(Get-PimCustomExtProp $e 'stage')"; appliesTo = "$(Get-PimCustomExtProp $e 'appliesTo')"; enabled = (Get-PimCustomExtProp $e 'enabled')
                    timeoutMs = (Get-PimCustomExtProp $e 'timeoutMs'); retries = (Get-PimCustomExtProp $e 'retries')
                    attributes = @(& $L (Get-PimCustomExtProp $e 'attributes')); usedBy = @(& $L (Get-PimCustomExtProp $e 'usedBy')) }
    })
    $unk = @(foreach ($u in (& $L (Get-PimCustomExtProp $s 'unknownLinks'))) { [ordered]@{ id = "$(Get-PimCustomExtProp $u 'id')"; usedBy = @(& $L (Get-PimCustomExtProp $u 'usedBy')) } })
    return [ordered]@{ known = $true; readUtc = (ConvertTo-PimCustomExtStamp (Get-PimCustomExtProp $s 'readUtc')); state = "$(Get-PimCustomExtProp $s 'state')"; why = "$(Get-PimCustomExtProp $s 'why')"
                       right = (Get-PimCustomExtRightName); extensions = $ext; unknownLinks = $unk
                       entraRoles = (Get-PimCustomExtProp $s 'entraRoles'); groups = (Get-PimCustomExtProp $s 'groups'); azure = (Get-PimCustomExtProp $s 'azure') }
}
