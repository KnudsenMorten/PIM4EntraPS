<#
  _revaudit.ps1 -- WHO MAY REVOKE WHAT (REQ 100.122 F4; owner decisions (15), (30), (34), (35), (36) of 2026-10-13).
  Dot-sourced by Open-PimManager.ps1. Called by POST /api/revoke (staging: preview and commit of the batch) and by
  POST /api/queue/commit (the commit of a staged revoke), with the SAME rule both times, for the person who makes the call.

  THE RULE, decided on the server from STORED rows (never from what the page sent beyond the ids that address the row):
    * a SuperAdmin revokes anything: managed or not, any scope, any level. Always a person's own action.
    * an assignment PIM Manager does NOT manage (an old manual assignment, an old-design leftover, a Drift "extra"):
      a SuperAdmin only -- at staging AND at commit. An Admin is refused, with the reason.
    * an assignment PIM Manager MANAGES: the person who has permission over the target, without a SuperAdmin:
        - inside his scope: his portal profile's ceiling (service / tier / level / Azure scope / departments / managed
          admins), judged on the STORED definition rows of the groups involved and the stored admin row;
        - and the target is not an admin at a MORE privileged level than the caller (level 0 = most privileged;
          a level-4 admin never revokes a level-0 or level-1 admin; the same level or a less privileged one is allowed).
    * a refused revoke is refused WHOLE, with the reason per row, whoever staged it.
    * OWNER DECISION d6a324be (2026-12-01): a DEPARTMENT ADMIN -- a delegated administrator of the delegated model (§79.9,
      Get-PimManagerDelegatedContext: ManagerAccess 'Delegated', or a Reader who owns a department) -- revokes and commits a
      MANAGED assignment inside HIS OWN scope, under exactly the rule above (profile ceiling + level), and only when EVERY
      group the assignment involves is a group he owns (the groups the page shows him; no group = an admin of his
      department). His scope is read on the server from the stored rows -- never from the page. A scope that cannot be read
      refuses (fail closed). Not managed / NOT KNOWN stay a SuperAdmin's. A commit of his may hold staged revokes only.
      A plain Reader (no department, no Delegated role) revokes and commits nothing.

  MANAGED / NOT MANAGED / NOT KNOWN -- three answers, never two:
    MANAGED      the row's identity (Get-PimActiveRowIdentity) is in the engine's 'managed-live' list. That alone is
                 enough: a row that is missing from the stored read, or a stored read that is older, never turns a
                 managed assignment into a not-managed one.
    NOT MANAGED  only on positive evidence: the list is complete, the row IS in the stored read, the list is at least
                 as new as that read, and the identity is not in the list.
    NOT KNOWN    everything else (no list yet, an incomplete list, a row that is not in the stored read, a list older
                 than the read, a row without the ids that identify it). It is refused for everybody but a SuperAdmin
                 and the refusal SAYS that the mark could not be established -- it is never reported as "not managed".
  An ACTIVE Azure assignment is removed by its roleAssignmentId, which is not part of the identity: the id the request
  carries must be the id of the stored row with that identity, or the request is refused.

  PURE functions take everything as parameters (tests/Test-PimRevokeRule.ps1); the readers at the end fetch the stored rows.
  No $script: defaults (a $script: default read from a child scope is $null): every constant is a function or a literal.
#>
Set-StrictMode -Off

function Get-PimRevauditDefinitionEntities {
    # The entities whose rows DEFINE a group (the same eight the delegated model reads).
    return @('PIM-Definitions-Roles', 'PIM-Definitions-Services', 'PIM-Definitions-Organization', 'PIM-Definitions-Tasks',
             'PIM-Definitions-Projects', 'PIM-Definitions-Processes', 'PIM-Definitions-CrossOrg', 'PIM-Definitions-Resources')
}

function Get-PimRevauditRowValue {
    # PURE. One field of a row (IDictionary or object), by name, case-insensitive, trimmed; '' when absent.
    param([AllowNull()][object]$Row, [string[]]$Names)
    if ($null -eq $Row) { return '' }
    foreach ($n in @($Names)) {
        if ($Row -is [System.Collections.IDictionary]) {
            foreach ($k in @($Row.Keys)) { if ("$k" -ieq $n -and "$($Row[$k])".Trim()) { return "$($Row[$k])".Trim() } }
        } else {
            $p = $Row.PSObject.Properties | Where-Object { "$($_.Name)" -ieq $n } | Select-Object -First 1
            if ($p -and "$($p.Value)".Trim()) { return "$($p.Value)".Trim() }
        }
    }
    return ''
}

function ConvertTo-PimRevauditUtc {
    # PURE. A stored time (text, or the [datetime] pwsh 7 makes of ISO text in JSON) -> a UTC [datetime], or $null.
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) {
        if ($Value.Kind -eq [DateTimeKind]::Local) { return $Value.ToUniversalTime() }
        return [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc)
    }
    $s = "$Value".Trim(); if (-not $s) { return $null }
    $d = [datetime]::MinValue
    $styles = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
    if ([datetime]::TryParse($s, [Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$d)) { return $d }
    return $null
}

function ConvertTo-PimRevauditRoleAssignmentId {
    # PURE. The Azure role-assignment id a revoke row addresses, normalised for comparison ('' when it names none).
    param([AllowNull()][object]$Row)
    $ra = Get-PimRevauditRowValue $Row @('roleAssignmentId')
    if (-not $ra) {
        $sc = (Get-PimRevauditRowValue $Row @('scope')).TrimEnd('/'); $nm = Get-PimRevauditRowValue $Row @('roleAssignmentName')
        if ($sc -and $nm) { $ra = "$sc/providers/Microsoft.Authorization/roleAssignments/$nm" }
    }
    return "$ra".Trim().TrimEnd('/').ToLowerInvariant()
}

function Test-PimRevauditRowEligible {
    # PURE. Does the row name an ELIGIBLE assignment (the engine then removes by principal + role + scope, not by an id)?
    param([AllowNull()][object]$Row)
    $t = Get-PimRevauditRowValue $Row @('assignmentType'); if (-not $t) { $t = Get-PimRevauditRowValue $Row @('memberType') }
    return [bool]($t -match '^(?i)elig')
}

function ConvertTo-PimRevauditRowFromQueueEntry {
    <#
      PURE. A pending queue entry of entity 'PIM-Action-Revoke' -> the revoke row it was staged from (the fields the rule
      reads), or $null when the entry is not a revoke / carries no readable payload.
    #>
    param([AllowNull()][object]$Entry)
    if ($null -eq $Entry -or "$($Entry.entity)" -ne 'PIM-Action-Revoke') { return $null }
    $p = $Entry.payload
    if ($p -is [string]) { try { $p = $p | ConvertFrom-Json } catch { $p = $null } }
    if ($null -eq $p) { return $null }
    $map = @{ 'entra-role-revoke' = 'entra-role'; 'azure-rbac-revoke' = 'azure-rbac'; 'group-assignment-revoke' = 'pim-for-groups' }
    $pt = (Get-PimRevauditRowValue $p @('type')).ToLowerInvariant()
    $row = [ordered]@{ id = "$($Entry.id)"; type = $(if ($map.ContainsKey($pt)) { $map[$pt] } else { '' }) }
    foreach ($f in @('principal', 'principalId', 'roleDefinitionId', 'directoryScopeId', 'roleAssignmentId', 'scope', 'groupId', 'accessId', 'assignmentType')) {
        $v = Get-PimRevauditRowValue $p @($f); if ($v) { $row[$f] = $v }
    }
    return $row
}

function Get-PimRevauditManagedMark {
    <#
      PURE. MANAGED / NOT MANAGED / NOT KNOWN for one revoke row (the file header says when which).
        -ManagedLive  @{ known; complete; computedUtc; set = HashSet[string] of lower-case identities; error }
        -Snapshot     @{ known; refreshedUtc; error; byIdentity = @{ identity -> @(stored rows) } }
      Returns @{ state = 'managed' | 'not-managed' | 'unknown' | 'mismatch'; why; identity; stored (the stored row or $null) }.
      'mismatch' = an active Azure assignment whose roleAssignmentId is not the stored row's.
    #>
    param([AllowNull()][object]$Row, [AllowNull()][hashtable]$ManagedLive, [AllowNull()][hashtable]$Snapshot)
    $out = @{ state = 'unknown'; why = ''; identity = ''; stored = $null }
    $id = ''
    if (Get-Command Get-PimActiveRowIdentity -ErrorAction SilentlyContinue) { try { $id = "$(Get-PimActiveRowIdentity -Row $Row)" } catch { $id = '' } }
    $id = $id.Trim().ToLowerInvariant()
    $out.identity = $id
    if (-not $id) { $out.why = 'the row does not carry the ids that identify an assignment (principal, role or group, scope)'; return $out }
    $snapKnown = [bool]($Snapshot -and $Snapshot.known)
    $storedList = @()
    if ($snapKnown -and $Snapshot.byIdentity -and $Snapshot.byIdentity.ContainsKey($id)) { $storedList = @($Snapshot.byIdentity[$id]) }
    $stored = if ($storedList.Count) { $storedList[0] } else { $null }
    # An ACTIVE Azure assignment is deleted by its roleAssignmentId: it must be the stored row's.
    $type = (Get-PimRevauditRowValue $Row @('type')).ToLowerInvariant()
    if ($type -eq 'azure-rbac' -and -not (Test-PimRevauditRowEligible -Row $Row)) {
        $want = ConvertTo-PimRevauditRoleAssignmentId -Row $Row
        if (-not $want) { $out.why = 'the row names no Azure role-assignment id'; return $out }
        if (-not $snapKnown) { $out.why = "the stored read of the tenant could not be used to check the Azure role-assignment id ($(if ($Snapshot) { $Snapshot.error } else { 'not read' }))"; return $out }
        if (-not $storedList.Count) { $out.why = 'the stored read of the tenant does not hold this Azure assignment, so its role-assignment id cannot be checked'; return $out }
        $hit = $null
        foreach ($s in $storedList) { if ((ConvertTo-PimRevauditRoleAssignmentId -Row $s) -eq $want) { $hit = $s; break } }
        if ($null -eq $hit) { $out.state = 'mismatch'; $out.why = 'the Azure role-assignment id in the request is not the one of the stored assignment for this principal, role and scope'; return $out }
        $stored = $hit
    }
    $out.stored = $stored
    if (-not $ManagedLive -or -not $ManagedLive.known) {
        $out.why = "the engine's list of the assignments PIM Manager manages is not available ($(if ($ManagedLive -and $ManagedLive.error) { $ManagedLive.error } else { 'not stored yet' }))"
        return $out
    }
    if ($ManagedLive.set -and $ManagedLive.set.Contains($id)) { $out.state = 'managed'; $out.why = "in the engine's list of managed assignments"; return $out }
    # Not in the list. NOT MANAGED only on positive evidence; any doubt = NOT KNOWN.
    if (-not [bool]$ManagedLive.complete) { $out.why = "the engine's last list of managed assignments is not complete, so a row that is missing from it proves nothing"; return $out }
    if (-not $snapKnown) { $out.why = "the stored read of the tenant is not available ($(if ($Snapshot) { $Snapshot.error } else { 'not read' }))"; return $out }
    if ($null -eq $stored) { $out.why = 'the assignment is not in the stored read of the tenant'; return $out }
    $mlAt = ConvertTo-PimRevauditUtc $ManagedLive.computedUtc; $snAt = ConvertTo-PimRevauditUtc $Snapshot.refreshedUtc
    if ($null -eq $mlAt -or $null -eq $snAt) { $out.why = 'the time of the list of managed assignments or of the stored read cannot be read'; return $out }
    if ($mlAt -lt $snAt) {
        $out.why = ("the list of managed assignments (as of {0:u}) is older than the stored read of the tenant (as of {1:u}), so a new managed assignment may not be in it yet" -f $mlAt, $snAt)
        return $out
    }
    $out.state = 'not-managed'; $out.why = "in the stored read of the tenant and not in the engine's complete list of managed assignments"
    return $out
}

function Get-PimRevauditEntraRoleFacets {
    # PURE. The facets of an Entra directory role (tier 0; privileged = L0, AU-scoped = L2, any other = L1).
    param([string]$RoleName, [bool]$AuScoped = $false)
    if (Get-Command Get-PimDelegatedEntraRoleFacets -ErrorAction SilentlyContinue) { return (Get-PimDelegatedEntraRoleFacets -RoleName $RoleName -AuScoped:$AuScoped -GroupTag '') }
    $priv = @('global administrator', 'privileged role administrator', 'privileged authentication administrator')
    $lvl = if ($priv -contains "$RoleName".Trim().ToLowerInvariant()) { 0 } elseif ($AuScoped) { 2 } else { 1 }
    return @{ service = 'entra'; workload = 'Entra-ID'; tier = 0; level = $lvl; plane = 'CP'; scope = ''; au = ''; groupTag = ''; name = "Entra role '$RoleName'"; kind = 'indirect' }
}

function Find-PimRevauditAdminRow {
    # PURE. The Account-Definitions-Admins row of a person named by UPN / user name ($null when none). A bare user name
    # matches UserName or the local part of UserPrincipalName.
    param([object[]]$Admins = @(), [string[]]$Names = @())
    $want = @(@($Names) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique)
    if (-not $want.Count) { return $null }
    foreach ($a in @($Admins)) {
        if ($null -eq $a) { continue }
        $upn = (Get-PimRevauditRowValue $a @('UserPrincipalName')).ToLowerInvariant(); $un = (Get-PimRevauditRowValue $a @('UserName')).ToLowerInvariant()
        foreach ($w in $want) {
            if (($upn -and $w -eq $upn) -or ($un -and $w -eq $un)) { return $a }
            if ($un -and $w.Contains('@') -and ($w -split '@')[0] -eq $un -and -not $upn) { return $a }
        }
    }
    return $null
}

function Get-PimRevauditAdminLevel {
    # PURE. The level of an admin row (0 = most privileged), or $null when it cannot be read.
    param([AllowNull()][object]$AdminRow)
    if ($null -eq $AdminRow) { return $null }
    if (Get-Command Get-PimAdminPrivilegeLevel -ErrorAction SilentlyContinue) { return (Get-PimAdminPrivilegeLevel -Row $AdminRow).level }
    $l = Get-PimRevauditRowValue $AdminRow @('Level')
    if ($l -match '^(?i)L?(\d+)$') { return [int]$Matches[1] }
    return $null
}

function Get-PimRevauditCallerLevel {
    <#
      PURE. The caller's own level (0 = most privileged), or $null when he has none: the MORE restrictive (the higher
      number) of his portal profile's levelMax and the level of his own admin row. Neither known = $null: since CODE REVIEW 1
      FIXES 2026-10-13 (decision 55) such a caller may NOT touch a target at L0 / L1 or of an unknown level
      (Get-PimRevauditLevelRefusal) -- it used to mean "no ceiling at all".
    #>
    param([AllowNull()][object]$Profile, [string]$Identity = '', [object[]]$Admins = @())
    $levels = New-Object System.Collections.Generic.List[int]
    if ($null -ne $Profile) {
        $lm = Get-PimRevauditRowValue $Profile @('levelMax'); $n = 0
        if ($lm -and [int]::TryParse($lm, [ref]$n)) { $levels.Add($n) }
    }
    $own = Find-PimRevauditAdminRow -Admins $Admins -Names @($Identity)
    $ol = Get-PimRevauditAdminLevel -AdminRow $own
    if ($null -ne $ol) { $levels.Add([int]$ol) }
    if (-not $levels.Count) { return $null }
    return [int](($levels | Measure-Object -Maximum).Maximum)
}

function Get-PimRevauditTargetFacts {
    <#
      PURE. What a revoke row is about, read from STORED rows:
        -Row          the STORED snapshot row (names, kinds) -- $null = nothing stored for it
        -Definitions  @{ lower group name -> definition row } of every defined group
        -Admins       the Account-Definitions-Admins rows
      Returns @{ known; type; principal; principalKind; adminRow; adminLevel; adminLevelUnreadable; principalGroup (def row);
                 containerGroup (def row, PIM for Groups); facets = @(hashtable); missing = @(texts); departments = @(lower);
                 adminDepartment (lower); groupDepartments = @(lower); targetLevel }.
    #>
    param([AllowNull()][object]$Row, [hashtable]$Definitions = @{}, [object[]]$Admins = @())
    $o = @{ known = $false; type = ''; principal = ''; principalKind = ''; adminRow = $null; adminLevel = $null; adminLevelUnreadable = $false
            principalGroup = $null; containerGroup = $null; facets = @(); missing = @(); departments = @(); targetLevel = $null
            adminDepartment = ''; groupDepartments = @() }
    if ($null -eq $Row) { return $o }
    $o.known = $true
    $o.type = (Get-PimRevauditRowValue $Row @('type')).ToLowerInvariant()
    $o.principal = Get-PimRevauditRowValue $Row @('principal')
    $o.principalKind = (Get-PimRevauditRowValue $Row @('principalKind')).ToLowerInvariant()
    $upn = Get-PimRevauditRowValue $Row @('principalUpn')
    $facets = New-Object System.Collections.Generic.List[hashtable]
    $missing = New-Object System.Collections.Generic.List[string]
    $deps = New-Object System.Collections.Generic.List[string]
    $haveFacets = [bool](Get-Command Get-PimGroupFacets -ErrorAction SilentlyContinue)
    $defOf = { param($name) $k = "$name".Trim().ToLowerInvariant(); if ($k -and $Definitions.ContainsKey($k)) { $Definitions[$k] } else { $null } }
    # the principal: a defined admin (a person), or a defined group
    if ($o.principalKind -eq 'group') {
        $o.principalGroup = & $defOf $o.principal
    } else {
        $o.adminRow = Find-PimRevauditAdminRow -Admins $Admins -Names @($upn, $o.principal)
        if ($o.adminRow) {
            $o.adminLevel = Get-PimRevauditAdminLevel -AdminRow $o.adminRow
            if ($null -eq $o.adminLevel) { $o.adminLevelUnreadable = $true }
            $d = Get-PimRevauditRowValue $o.adminRow @('Department'); if ($d) { $deps.Add($d.ToLowerInvariant()) }
        }
    }
    if ($o.principalGroup) { $d = Get-PimRevauditRowValue $o.principalGroup @('Department'); if ($d) { $deps.Add($d.ToLowerInvariant()) } }
    $scope = Get-PimRevauditRowValue $Row @('scope')
    switch ($o.type) {
        'pim-for-groups' {
            $o.containerGroup = & $defOf $scope
            if (-not $o.containerGroup) { $missing.Add("the group '$scope' has no stored definition, so its scope and level cannot be checked") }
            elseif ($haveFacets) { $facets.Add((Get-PimGroupFacets -Row $o.containerGroup -Base '')) }
            if ($o.containerGroup) { $d = Get-PimRevauditRowValue $o.containerGroup @('Department'); if ($d) { $deps.Add($d.ToLowerInvariant()) } }
            if ($o.principalGroup -and $haveFacets) { $facets.Add((Get-PimGroupFacets -Row $o.principalGroup -Base '')) }
        }
        'entra-role' {
            $ds = Get-PimRevauditRowValue $Row @('directoryScopeId')
            $facets.Add((Get-PimRevauditEntraRoleFacets -RoleName (Get-PimRevauditRowValue $Row @('role')) -AuScoped ([bool]($ds -and $ds -ne '/'))))
            if ($o.principalKind -eq 'group') {
                if (-not $o.principalGroup) { $missing.Add("the group '$($o.principal)' has no stored definition, so its scope and level cannot be checked") }
                elseif ($haveFacets) { $facets.Add((Get-PimGroupFacets -Row $o.principalGroup -Base '')) }
            }
        }
        'azure-rbac' {
            if ($o.principalKind -eq 'group' -and -not $o.principalGroup) { $missing.Add("the group '$($o.principal)' has no stored definition, so its scope and level cannot be checked") }
            $f = $null
            if ($o.principalGroup -and $haveFacets) { $f = Get-PimGroupFacets -Row $o.principalGroup -Base '' }
            if ($null -eq $f) { $f = @{ service = 'azure'; workload = 'Azure'; tier = $null; level = $null; plane = ''; scope = ''; au = ''; groupTag = ''; name = "Azure role at '$scope'"; kind = 'indirect' } }
            else { $f = $f.Clone(); $f.service = 'azure' }
            $f.scope = $scope      # where the role is held: the STORED assignment's own scope
            $facets.Add($f)
        }
        default { $missing.Add("the stored row has an unknown type '$($o.type)'") }
    }
    if (-not $haveFacets) { $missing.Add('the scope library is not loaded') }
    $o.facets = @($facets.ToArray()); $o.missing = @($missing.ToArray()); $o.departments = @($deps | Select-Object -Unique)
    $o.adminDepartment = $(if ($o.adminRow) { (Get-PimRevauditRowValue $o.adminRow @('Department')).ToLowerInvariant() } else { '' })
    $o.groupDepartments = @(@($o.containerGroup, $o.principalGroup) | Where-Object { $null -ne $_ } | ForEach-Object { (Get-PimRevauditRowValue $_ @('Department')).ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique)
    # the level the caller is compared with: the admin's own; for a group principal the group's own
    if ($o.adminRow) { $o.targetLevel = $o.adminLevel }
    elseif ($o.principalGroup -and $haveFacets) { $o.targetLevel = (Get-PimGroupFacets -Row $o.principalGroup -Base '').level }
    return $o
}

function Test-PimRevauditScope {
    # PURE. Is a managed row inside the caller's portal profile? Returns '' (in scope) or the reason it is not.
    param([AllowNull()][object]$Profile, [hashtable]$Facts)
    if ($null -eq $Profile) { return '' }     # no portal profile = the scope is not narrowed (the flat role gate applies)
    if (-not $Facts -or -not $Facts.known) { return 'it is not in the stored read of the tenant, so it cannot be placed inside your scope' }
    if (@($Facts.missing).Count) { return (@($Facts.missing) -join '; ') }
    if (-not (Get-Command Test-PimPortalCanManageGroup -ErrorAction SilentlyContinue)) { return 'the scope library is not loaded' }
    foreach ($f in @($Facts.facets)) {
        if (-not (Test-PimPortalCanManageGroup -Profile $Profile -Facets $f)) {
            return ("{0} (service {1}, T{2}, L{3}{4}) is outside your scope" -f $(if ("$($f.name)".Trim()) { $f.name } else { 'the assignment' }), $f.service, $f.tier, $f.level, $(if ("$($f.service)" -eq 'azure') { ", scope $($f.scope)" } else { '' }))
        }
    }
    # A profile that is limited to departments (a department owner's): EVERY group the assignment involves must belong
    # to one of them; when no group carries a department, the person must. (The delegated model's rule for a write.)
    $pd = @(@($Profile.departments) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    if ($pd.Count) {
        $gd = @(@($Facts.groupDepartments) | Where-Object { "$_" })
        if ($gd.Count) {
            $other = @($gd | Where-Object { $pd -notcontains "$_" })
            if ($other.Count) { return "the group belongs to department '$($other[0])', which is not one of your departments" }
        } else {
            $ad = "$($Facts.adminDepartment)"
            if (-not $ad -or $pd -notcontains $ad) { return 'neither the group nor the person belongs to one of your departments' }
        }
        return ''
    }
    # A profile that names the admins it manages (and is not limited to departments): the person must be one of them.
    $ma = @(@($Profile.managedAdmins) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    if ($Facts.adminRow -and $ma.Count -and $ma -notcontains '*') {
        $names = @(@((Get-PimRevauditRowValue $Facts.adminRow @('UserPrincipalName')), (Get-PimRevauditRowValue $Facts.adminRow @('UserName'))) | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() })
        if (-not @($names | Where-Object { $ma -contains $_ }).Count) { return "'$($Facts.principal)' is not one of the admins you manage" }
    }
    return ''
}

function Test-PimRevauditDelegatedOwnership {
    <#
      PURE. Decision d6a324be: is this managed assignment inside a DELEGATED caller's own scope, as the delegated model reads
      it (-Ownership = Get-PimManagerDelegatedContext().ownership = Get-PimDelegatedOwnership: groupTags / groupNames / admins
      he owns)? EVERY group the assignment involves (the group it is held in, the group that holds it) must be a group he
      owns -- the same groups the page shows him (Read-PimRows' delegated scope); an assignment that involves no defined group
      must be held by an admin of one of his departments. '' = his; otherwise the reason. Unreadable = refused (fail closed).
    #>
    param([AllowNull()][hashtable]$Ownership, [AllowNull()][hashtable]$Facts)
    if ($null -eq $Ownership) { return 'your delegated scope (the groups and admins you own) could not be read' }
    if (-not $Facts -or -not $Facts.known) { return 'it is not in the stored read of the tenant, so it cannot be placed inside your scope' }
    $tags = $Ownership.groupTags; $names = $Ownership.groupNames; $adms = $Ownership.admins
    $groups = @(@($Facts.containerGroup, $Facts.principalGroup) | Where-Object { $null -ne $_ })
    foreach ($g in $groups) {
        $t = (Get-PimRevauditRowValue $g @('GroupTag')).ToLowerInvariant(); $n = (Get-PimRevauditRowValue $g @('GroupName')).ToLowerInvariant()
        $own = [bool](($t -and $tags -and $tags.ContainsKey($t)) -or ($n -and $names -and $names.ContainsKey($n)))
        if (-not $own) { return "the group '$(Get-PimRevauditRowValue $g @('GroupName'))' is not one of the groups you own" }
    }
    if ($groups.Count) { return '' }
    if (-not $Facts.adminRow) { return "'$($Facts.principal)' is not held through a group you own, and is not an admin of one of your departments" }
    $keys = @(@((Get-PimRevauditRowValue $Facts.adminRow @('UserName')), (Get-PimRevauditRowValue $Facts.adminRow @('UserPrincipalName'))) | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() })
    if (-not @($keys | Where-Object { $adms -and $adms.ContainsKey($_) }).Count) { return "'$($Facts.principal)' is not an admin of one of your departments" }
    return ''
}

function Get-PimRevauditLevelRefusal {
    <#
      PURE. THE LEVEL RULE, in ONE place (CODE REVIEW 1 FIXES 2026-10-13, owner decisions (36), (52), (55)): a caller below
      SuperAdmin never acts on a target at a MORE privileged level (level 0 = most privileged). $null = allowed, else
      @{ code; reason }. Used by the revoke, the PUT commit's removals, Remove from PIM and Delete account.
        * the target is a defined admin whose level cannot be read -> refused (level-unknown), whoever asks
        * the caller has a level (his profile's levelMax / his own admin row): target level < his -> more-privileged
        * the caller has NO level (decision 55): he may not touch L0 or L1, nor a target whose level is not known
          (caller-level-unknown -- it needs a SuperAdmin, or a defined level for him); L2 and below as before
    #>
    param([AllowNull()][object]$CallerLevel, [AllowNull()][object]$TargetLevel, [bool]$TargetLevelUnreadable = $false, [string]$Who = 'the target', [string]$Verb = 'revoke')
    if ($TargetLevelUnreadable) {
        $cl = if ($null -ne $CallerLevel) { "your level L$CallerLevel" } else { 'your level' }
        return @{ code = 'level-unknown'; reason = "the level of '$Who' cannot be read from the admin's row, so it cannot be compared with $cl -- not done (set Level on the admin, or ask a SuperAdmin)" }
    }
    if ($null -eq $CallerLevel) {
        if ($null -eq $TargetLevel) {
            return @{ code = 'caller-level-unknown'; reason = "your own level is not defined (no portal profile level and no admin row of your own) and the level of '$Who' is not known either, so it cannot be shown to be level 2 or below -- a SuperAdmin can $Verb it, or define your level" }
        }
        if ([int]$TargetLevel -le 1) {
            return @{ code = 'caller-level-unknown'; reason = "'$Who' is level L$TargetLevel and your own level is not defined (no portal profile level and no admin row of your own) -- level 0 and level 1 need a caller with a defined level at or above it, or a SuperAdmin" }
        }
        return $null
    }
    if ($null -ne $TargetLevel -and [int]$TargetLevel -lt [int]$CallerLevel) {
        return @{ code = 'more-privileged'; reason = "'$Who' is level L$TargetLevel, more privileged than your level L$CallerLevel -- a level-$CallerLevel admin cannot $Verb it (ask an admin at level $TargetLevel or above, or a SuperAdmin)" }
    }
    return $null
}

function Test-PimRevauditAdminTarget {
    <#
      PURE. CODE REVIEW 1 FIXES 2026-10-13, owner decisions (52) + (55): may this caller DELETE (-Action delete) or REMOVE FROM
      PIM (-Action remove) this admin account? THE SAME RULE AS REVOKE: a SuperAdmin anything; otherwise the caller's scope
      (his portal profile: Test-PimPortalCanDeleteAdmin for a delete, Test-PimPortalCanManageAdmin for a remove) and the level
      rule (Get-PimRevauditLevelRefusal: the same or a less privileged level; no level of his own = not L0 / L1).
      -Caller @{ role; isSuperAdmin; identity; profile; level }. Returns @{ allowed; code; reason }.
    #>
    param([hashtable]$Caller, [AllowNull()][object]$AdminRow, [ValidateSet('delete', 'remove')][string]$Action = 'delete')
    $no = { param($c, $r) [pscustomobject]@{ allowed = $false; code = $c; reason = $r } }
    if ($null -eq $Caller) { return (& $no 'role' 'who is asking is not known') }
    if ([bool]$Caller.isSuperAdmin) { return [pscustomobject]@{ allowed = $true; code = 'superadmin'; reason = 'SuperAdmin' } }
    if ($null -eq $AdminRow) { return (& $no 'no-admin' 'the admin row was not found') }
    $role = "$($Caller.role)"
    $prof = $Caller.profile
    if ($role -ne 'Admin' -and $null -eq $prof) { return (& $no 'role' "an Admin role or a delegated profile is needed -- you are signed in as $(if ($role) { $role } else { 'Reader' })") }
    $name = Get-PimRevauditRowValue $AdminRow @('UserPrincipalName'); if (-not $name) { $name = Get-PimRevauditRowValue $AdminRow @('UserName') }
    # Fix round r619: the LEVEL rule is asked FIRST, so a more privileged target is refused as 'more-privileged' (with both
    # levels) whatever the profile says; the scope below still refuses everything outside it. Both must pass -- unchanged.
    $tl = Get-PimRevauditAdminLevel -AdminRow $AdminRow
    $lv = Get-PimRevauditLevelRefusal -CallerLevel $Caller.level -TargetLevel $tl -TargetLevelUnreadable ($null -eq $tl) -Who $name -Verb $(if ($Action -eq 'delete') { 'delete' } else { 'remove' })
    if ($lv) { return (& $no $lv.code $lv.reason) }
    if ($null -ne $prof) {
        if ($Action -eq 'delete') {
            if (-not (Get-Command Test-PimPortalCanDeleteAdmin -ErrorAction SilentlyContinue)) { return (& $no 'out-of-scope' 'the scope library is not loaded') }
            $sc = Test-PimPortalCanDeleteAdmin -Profile $prof -AdminRow $AdminRow
            if (-not $sc.allowed) { return (& $no 'out-of-scope' "outside your scope -- $($sc.reason)") }
        } else {
            if (-not (Get-Command Test-PimPortalCanManageAdmin -ErrorAction SilentlyContinue)) { return (& $no 'out-of-scope' 'the scope library is not loaded') }
            $short = Get-PimRevauditRowValue $AdminRow @('UserName')
            if (-not ((Test-PimPortalCanManageAdmin -Profile $prof -AdminName "$name") -or ($short -and (Test-PimPortalCanManageAdmin -Profile $prof -AdminName $short)))) { return (& $no 'out-of-scope' "outside your scope -- your profile may not act on '$name'") }
        }
    }
    return [pscustomobject]@{ allowed = $true; code = 'ok'; reason = "within your scope and level (L$(if ($null -ne $Caller.level) { $Caller.level } else { '?' }) -> L$tl)" }
}

function Test-PimRevauditAdminSponsor {
    <#
      PURE. Owner decision (52): "a dept manager should also be alow to propose a deletion of an consultant which he is the
      sponsor of". Is -Identity a SPONSOR of this admin? An owner of the admin's sponsor department (Department ->
      PIM-Definitions-Departments.Owners, -DepartmentOwners @{ lower department -> owners text }), or the admin row's own
      ManagerEmail. Names are compared case-insensitively, whole entries only.
    #>
    # Review round 1: -DepartmentOwners is the CALLER's view on a hosted Manager (owners bound to the caller's object id,
    # Get-PimManagerCallerDepartmentOwnerIndex), and -NoRowNames leaves out the row's own ManagerEmail there (a name bound to no
    # object id grants nothing on a hosted Manager). The local console passes neither: the name match, as before.
    param([string]$Identity = '', [AllowNull()][object]$AdminRow, [hashtable]$DepartmentOwners = @{}, [switch]$NoRowNames)
    $me = "$Identity".Trim().ToLowerInvariant()
    if (-not $me -or $me -eq '<unauthenticated>' -or $null -eq $AdminRow) { return $false }
    $names = New-Object System.Collections.Generic.List[string]
    $dep = (Get-PimRevauditRowValue $AdminRow @('Department')).ToLowerInvariant()
    if ($dep -and $DepartmentOwners -and $DepartmentOwners.ContainsKey($dep)) { foreach ($x in ("$($DepartmentOwners[$dep])" -split '[|;,]')) { if ("$x".Trim()) { $names.Add("$x".Trim().ToLowerInvariant()) } } }
    if (-not $NoRowNames) { foreach ($x in ((Get-PimRevauditRowValue $AdminRow @('ManagerEmail')) -split '[|;,]')) { if ("$x".Trim()) { $names.Add("$x".Trim().ToLowerInvariant()) } } }
    return ($names -contains $me)
}

function Get-PimRevauditAssignmentTargetFacts {
    <#
      PURE. CODE REVIEW 1 FIXES 2026-10-13 (decision 55): the facts of ONE assignment ROW of the configuration (a removed row
      or one marked Action = Remove in a PUT commit) in the shape Test-PimRevauditScope / the level rule read:
      the admin it names (Username / UserName / UserPrincipalName), the group it names (GroupTag, TargetGroupTag,
      SourceGroupTag -> the stored definition), or the Entra role (RoleDefinitionName) for a direct role row.
    #>
    param([AllowNull()][object]$Row, [hashtable]$Definitions = @{}, [object[]]$Admins = @())
    $o = @{ known = $true; type = 'assignment'; principal = ''; principalKind = ''; adminRow = $null; adminLevel = $null; adminLevelUnreadable = $false
            principalGroup = $null; containerGroup = $null; facets = @(); missing = @(); departments = @(); targetLevel = $null; adminDepartment = ''; groupDepartments = @() }
    $haveFacets = [bool](Get-Command Get-PimGroupFacets -ErrorAction SilentlyContinue)
    $facets = New-Object System.Collections.Generic.List[hashtable]; $missing = New-Object System.Collections.Generic.List[string]
    $who = Get-PimRevauditRowValue $Row @('Username', 'UserName', 'UserPrincipalName', 'PrincipalName')
    $o.principal = $who
    if ($who) {
        $o.adminRow = Find-PimRevauditAdminRow -Admins $Admins -Names @($who)
        if ($o.adminRow) { $o.adminLevel = Get-PimRevauditAdminLevel -AdminRow $o.adminRow; $o.adminLevelUnreadable = ($null -eq $o.adminLevel); $o.adminDepartment = (Get-PimRevauditRowValue $o.adminRow @('Department')).ToLowerInvariant() }
    }
    $byTag = @{}
    foreach ($d in $Definitions.Values) { $t = (Get-PimRevauditRowValue $d @('GroupTag')).ToLowerInvariant(); if ($t -and -not $byTag.ContainsKey($t)) { $byTag[$t] = $d } }
    $groups = New-Object System.Collections.Generic.List[object]
    foreach ($col in @('GroupTag', 'TargetGroupTag', 'SourceGroupTag')) {
        $t = Get-PimRevauditRowValue $Row @($col)
        if (-not $t) { continue }
        $def = $byTag[$t.ToLowerInvariant()]
        if (-not $def) { $missing.Add("the group '$t' has no stored definition, so its scope and level cannot be checked"); continue }
        $groups.Add($def)
        if ($haveFacets) { $facets.Add((Get-PimGroupFacets -Row $def -Base '')) }
    }
    if (-not $groups.Count -and -not $missing.Count) {
        $rn = Get-PimRevauditRowValue $Row @('RoleDefinitionName')
        if ($rn) { $facets.Add((Get-PimRevauditEntraRoleFacets -RoleName $rn -AuScoped ([bool](Get-PimRevauditRowValue $Row @('AdministrativeUnitTag'))))) }
        elseif (-not $o.adminRow) { $missing.Add('the row names no group, no role and no defined admin, so its scope and level cannot be checked') }
    }
    if (-not $haveFacets) { $missing.Add('the scope library is not loaded') }
    $o.facets = @($facets.ToArray()); $o.missing = @($missing.ToArray())
    # fix round r619: a generic List is turned into an ARRAY first -- @() over a List[object] throws "Argument types do not
    # match" in PowerShell 7 (the trap of BUG-262 / the admin-accounts 500)
    $groupsArr = [object[]]$groups.ToArray()
    $o.groupDepartments = @($groupsArr | ForEach-Object { (Get-PimRevauditRowValue $_ @('Department')).ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique)
    if ($o.adminRow) { $o.targetLevel = $o.adminLevel }
    elseif ($groups.Count -and $haveFacets) {
        $lv = @($groupsArr | ForEach-Object { (Get-PimGroupFacets -Row $_ -Base '').level } | Where-Object { $null -ne $_ } | ForEach-Object { [int]$_ })
        if ($lv.Count) { $o.targetLevel = [int](($lv | Measure-Object -Minimum).Minimum) }
    }
    return $o
}

function Test-PimRevauditAssignmentRemovals {
    <#
      PURE. CODE REVIEW 1 FIXES 2026-10-13, owner decision (55) "Same rule everywhere": the revoke rule's scope + level check
      for every assignment row a PUT commit REMOVES (a deleted row, or one marked Action = Remove). A SuperAdmin is not
      limited. -SkipScope: the caller's scope was already checked by the commit's own delegated-write rule (a delegated
      operator); the LEVEL rule still applies. Refused WHOLE. Returns @{ allowed; reason; refused; checked }.
    #>
    param([hashtable]$Caller, [object[]]$Rows = @(), [hashtable]$Definitions = @{}, [object[]]$Admins = @(), [switch]$SkipScope)
    $rows = @(@($Rows) | Where-Object { $null -ne $_ })
    if ($Caller -and [bool]$Caller.isSuperAdmin) { return [pscustomobject]@{ allowed = $true; reason = 'SuperAdmin'; refused = @(); checked = $rows.Count } }
    $refused = New-Object System.Collections.Generic.List[object]
    foreach ($r in $rows) {
        $f = Get-PimRevauditAssignmentTargetFacts -Row $r -Definitions $Definitions -Admins $Admins
        $who = if ($f.principal) { $f.principal } else { (@($r.PSObject.Properties | Where-Object { "$($_.Value)".Trim() } | Select-Object -First 2 | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ', ') }
        $grp = Get-PimRevauditRowValue $r @('GroupTag', 'TargetGroupTag', 'RoleDefinitionName')
        $label = if ($grp) { "$who -> $grp" } else { "$who" }
        if (-not $SkipScope -and $Caller -and $null -ne $Caller.profile) {
            $why = Test-PimRevauditScope -Profile $Caller.profile -Facts $f
            if ($why) { $refused.Add([ordered]@{ principal = $who; code = 'out-of-scope'; reason = "${label}: outside your scope -- $why" }); continue }
        }
        $lv = Get-PimRevauditLevelRefusal -CallerLevel $(if ($Caller) { $Caller.level } else { $null }) -TargetLevel $f.targetLevel -TargetLevelUnreadable ([bool]($f.adminRow -and $f.adminLevelUnreadable)) -Who $who -Verb 'remove'
        if ($lv) { $refused.Add([ordered]@{ principal = $who; code = $lv.code; reason = "${label}: $($lv.reason)" }) }
    }
    $n = $refused.Count
    $reason = if ($n) { ("Nothing was saved: {0} of {1} removed assignment(s) may not be removed by you. " -f $n, $rows.Count) + ((@($refused | Select-Object -First 5 | ForEach-Object { "$($_.reason)" })) -join ' | ') + $(if ($n -gt 5) { " | ... and $($n - 5) more" } else { '' }) } else { '' }
    return [pscustomobject]@{ allowed = ($n -eq 0); reason = $reason; refused = @($refused.ToArray()); checked = $rows.Count }
}

function Get-PimRevauditCaller {
    # The caller of THIS request, with his level read from the stored rows (-Admins), as the rule reads him:
    # @{ role; identity; isSuperAdmin; profile; level }. Never throws.
    param([object[]]$Admins = @())
    $role = $null; try { $role = Get-PimManagerRole } catch { $role = $null }
    $scope = $null; try { $scope = Get-PimManagerCallerScope } catch { $scope = $null }
    $c = @{ role = "$(if ($role) { $role.role })"; identity = "$(if ($role) { $role.identity })"; isSuperAdmin = [bool]($scope -and $scope.isSuperAdmin); profile = $(if ($scope) { $scope.profile } else { $null }); level = $null }
    if (-not $c.isSuperAdmin) { $c.level = Get-PimRevauditCallerLevel -Profile $c.profile -Identity $c.identity -Admins @($Admins) }
    return $c
}

function Test-PimRevauditRevoke {
    <#
      PURE. THE VERDICT for a batch of revoke rows (the file header states the rule).
        -Caller  @{ role; isSuperAdmin; identity; profile; level (int or $null) }
        -Items   @( @{ row (as requested); mark (Get-PimRevauditManagedMark); facts (Get-PimRevauditTargetFacts of mark.stored) } )
        -ManagedOnly  the request came from a view that shows managed assignments only: a row that is not established as
                      managed is refused for everybody, a SuperAdmin included.
      Returns @{ allowed; reason; refused = @( @{ id; principal; type; code; reason } ); checked; needsSuperAdmin }.
      Codes: not-managed | managed-unknown | stored-row-mismatch | out-of-scope | more-privileged | level-unknown | role.
    #>
    param([hashtable]$Caller, [object[]]$Items = @(), [bool]$ManagedOnly = $false)
    $refused = New-Object System.Collections.Generic.List[object]
    $role = "$($Caller.role)"; $isSuper = [bool]$Caller.isSuperAdmin
    $needsSuper = $false
    $add = {
        param($it, $code, $text)
        $r = $it.row
        $refused.Add([ordered]@{ id = (Get-PimRevauditRowValue $r @('id')); principal = (Get-PimRevauditRowValue $r @('principal', 'principalId')); type = (Get-PimRevauditRowValue $r @('type')); code = $code; reason = $text })
    }
    foreach ($it in @($Items)) {
        if ($null -eq $it) { continue }
        $m = $it.mark; $f = $it.facts
        $who = Get-PimRevauditRowValue $it.row @('principal', 'principalId'); if (-not $who) { $who = '(unknown principal)' }
        $what = Get-PimRevauditRowValue $it.row @('role', 'roleDefinitionId', 'groupId'); if ($m -and $m.stored) { $sw = Get-PimRevauditRowValue $m.stored @('role'); if ($sw) { $what = $sw } }
        $label = "$who -> $what"
        if ($isSuper) {
            if ($ManagedOnly -and (-not $m -or "$($m.state)" -ne 'managed')) { & $add $it 'not-managed' "${label}: this view revokes only what PIM Manager manages, and this assignment is not established as managed -- revoke it from Delegation overview (All privileged permissions)" }
            continue
        }
        # Decision d6a324be: a DELEGATED caller (department admin) is judged by the same rule, inside his own scope. His scope
        # comes from the delegated model on the server; when it cannot be read he is refused (fail closed), whatever the row.
        $isDeleg = ($role -eq 'Delegated')
        if ($isDeleg) {
            if ("$($Caller.scopeError)".Trim() -or $null -eq $Caller.profile -or $null -eq $Caller.ownership) {
                $se = if ("$($Caller.scopeError)".Trim()) { "$($Caller.scopeError)" } else { 'no delegated profile or ownership was found for you' }
                & $add $it 'scope-unknown' "${label}: your delegated scope cannot be established ($se), so nothing is revoked for you -- fail closed (an Admin with permission over it, or a SuperAdmin, can)"
                continue
            }
        } elseif ($role -ne 'Admin') { & $add $it 'role' "${label}: an Admin, a department admin inside his own scope, or a SuperAdmin is needed to revoke -- you are signed in as $(if ($role) { $role } else { 'Reader' })"; continue }
        $state = if ($m) { "$($m.state)" } else { 'unknown' }
        if ($state -eq 'mismatch') { & $add $it 'stored-row-mismatch' "${label}: $($m.why) -- nothing was staged for it; refresh the page and select the row again"; continue }
        if ($state -eq 'not-managed') {
            $needsSuper = $true
            & $add $it 'not-managed' "${label}: PIM Manager does not manage this assignment (an old manual assignment or a leftover), so only a SuperAdmin can revoke it -- you are signed in as $role"
            continue
        }
        if ($state -ne 'managed') {
            $needsSuper = $true
            & $add $it 'managed-unknown' "${label}: PIM Manager cannot establish right now whether it manages this assignment ($(if ($m) { $m.why } else { 'not checked' })). It is NOT counted as not managed. A SuperAdmin can revoke it now; for everybody else it works again after the next engine read"
            continue
        }
        # MANAGED: the caller's own permission over the target -- scope, then level. No SuperAdmin is asked for.
        # CODE REVIEW 1 FIXES 2026-10-13 (decision 55, "Same rule everywhere"): the facts are needed for EVERY caller below
        # SuperAdmin -- an Admin with no level of his own is still compared (he may not touch L0 / L1), so a target that
        # cannot be read is refused for him too (it used to pass unchecked).
        if (-not $f -or -not $f.known) {
            & $add $it 'managed-unknown' "${label}: PIM Manager manages this assignment, but it is not in the stored read of the tenant, so your scope and level cannot be checked against it. It works again after the next read of the tenant (a SuperAdmin can revoke it now)"
            continue
        }
        $why = Test-PimRevauditScope -Profile $Caller.profile -Facts $f
        if ($why) { & $add $it 'out-of-scope' "${label}: outside your scope -- $why"; continue }
        if ($isDeleg) {
            $ow = Test-PimRevauditDelegatedOwnership -Ownership $Caller.ownership -Facts $f
            if ($ow) { & $add $it 'out-of-scope' "${label}: outside your delegated scope -- $ow"; continue }
        }
        $lv = Get-PimRevauditLevelRefusal -CallerLevel $Caller.level -TargetLevel $f.targetLevel -TargetLevelUnreadable ([bool]($f.adminRow -and $f.adminLevelUnreadable)) -Who $who -Verb 'revoke'
        if ($lv) { if ($lv.code -ne 'more-privileged') { $needsSuper = $true }; & $add $it $lv.code "${label}: $($lv.reason)"; continue }
    }
    $n = $refused.Count
    $reason = ''
    if ($n) {
        $first = @($refused | Select-Object -First 5 | ForEach-Object { "$($_.reason)" })
        $reason = ("Nothing was {0}: {1} of {2} selected assignment(s) may not be revoked by you. " -f 'staged or committed', $n, @($Items).Count) + ($first -join ' | ') + $(if ($n -gt 5) { " | ... and $($n - 5) more" } else { '' })
    }
    return [pscustomobject]@{ allowed = ($n -eq 0); reason = $reason; refused = @($refused.ToArray()); checked = @($Items).Count; needsSuperAdmin = $needsSuper }
}

# ----------------------------------------------------------------------------------------------------------------------
# The readers (stored rows only: pim.TenantCache, pim.ActiveAssignmentRows, pim.Rows). Never the tenant.
# ----------------------------------------------------------------------------------------------------------------------
function Get-PimRevauditManagedLive {
    # The engine's list of managed assignments (pim.TenantCache 'managed-live'): @{ known; complete; computedUtc; set; error }.
    $o = @{ known = $false; complete = $false; computedUtc = $null; set = (New-Object 'System.Collections.Generic.HashSet[string]'); error = '' }
    if (-not (Get-Command Get-PimTenantCacheEntry -ErrorAction SilentlyContinue)) { $o.error = 'the cache reader is not loaded'; return $o }
    $ml = $null
    try { $ml = Get-PimTenantCacheEntry -Kind 'managed-live' } catch { $o.error = "$($_.Exception.Message)"; return $o }
    if ($null -eq $ml) {
        $e = ''; if (Get-Command Get-PimTenantCacheReadError -ErrorAction SilentlyContinue) { $e = "$(Get-PimTenantCacheReadError -Kind 'managed-live')" }
        $o.error = $(if ($e) { "it could not be read: $e" } else { 'not stored yet -- the engine writes it with its drift read' })
        return $o
    }
    foreach ($i in @($ml.identities)) { if ("$i".Trim()) { [void]$o.set.Add("$i".Trim().ToLowerInvariant()) } }
    $o.complete = [bool]$ml.complete; $o.computedUtc = $ml.computedUtc; $o.known = $true
    return $o
}

function Get-PimRevauditSnapshotRows {
    <#
      The STORED rows of the last read of the tenant for these principals, by identity:
      @{ known; refreshedUtc; error; byIdentity = @{ identity -> @(rows) } }. Table form: one indexed query per 200
      principal ids (never the whole generation); one-document form: the document's rows.
    #>
    param([string[]]$PrincipalIds = @())
    $o = @{ known = $false; refreshedUtc = $null; error = ''; byIdentity = @{} }
    if (-not (Get-Command Get-PimTenantCacheEntry -ErrorAction SilentlyContinue)) { $o.error = 'the cache reader is not loaded'; return $o }
    $hdr = $null
    try { $hdr = Get-PimTenantCacheEntry -Kind 'active-assignments' -HeaderOnly } catch { $o.error = "$($_.Exception.Message)"; return $o }
    if ($null -eq $hdr) {
        $e = ''; if (Get-Command Get-PimTenantCacheReadError -ErrorAction SilentlyContinue) { $e = "$(Get-PimTenantCacheReadError -Kind 'active-assignments')" }
        $o.error = $(if ($e) { "it could not be loaded: $e" } else { 'no read of the tenant is stored yet' })
        return $o
    }
    $o.refreshedUtc = $hdr.refreshedUtc
    $ids = @(@($PrincipalIds) | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Select-Object -Unique)
    $rows = New-Object System.Collections.Generic.List[object]
    $isTable = [bool]($hdr.PSObject.Properties['rowStore'] -and "$($hdr.rowStore)" -eq 'table')
    try {
        if ($isTable) {
            $cs = "$(Get-PimTenantCacheStoreCs)"
            $sid = [long]0; [void][long]::TryParse("$($hdr.snapshotId)", [ref]$sid)
            if (-not $cs.Trim() -or $sid -le 0 -or -not (Get-Command Invoke-PimSqlQuery -ErrorAction SilentlyContinue)) { throw 'the stored rows cannot be read (no store or no generation)' }
            for ($i = 0; $i -lt $ids.Count; $i += 200) {
                $chunk = @($ids[$i..([Math]::Min($i + 199, $ids.Count - 1))])
                $p = @{ s = $sid }; $names = New-Object System.Collections.Generic.List[string]
                for ($j = 0; $j -lt $chunk.Count; $j++) { $p["p$j"] = "$($chunk[$j])"; $names.Add("@p$j") }
                $sql = 'SELECT RowJson FROM pim.ActiveAssignmentRows WHERE SnapshotId = @s AND PrincipalId IN (' + ($names -join ',') + ')'
                foreach ($r in @(Invoke-PimSqlQuery -ConnectionString $cs -Sql $sql -Parameters $p)) {
                    $j2 = "$($r.RowJson)"; if ($j2.Trim()) { $rows.Add(($j2 | ConvertFrom-Json)) }
                }
            }
        } else {
            $set = @{}; foreach ($x in $ids) { $set[$x.ToLowerInvariant()] = $true }
            foreach ($r in @($hdr.rows)) { if ($null -ne $r -and $set.ContainsKey((Get-PimRevauditRowValue $r @('principalId')).ToLowerInvariant())) { $rows.Add($r) } }
        }
    } catch { $o.error = "the stored rows could not be read: $($_.Exception.Message)"; return $o }
    foreach ($r in $rows) {
        $k = ''; try { $k = "$(Get-PimActiveRowIdentity -Row $r)".Trim().ToLowerInvariant() } catch { $k = '' }
        if (-not $k) { continue }
        # plain ARRAYS as values (pwsh 7 throws on @() over a generic list read back out of a hashtable)
        if ($o.byIdentity.ContainsKey($k)) { $o.byIdentity[$k] = [object[]]($o.byIdentity[$k] + @($r)) } else { $o.byIdentity[$k] = [object[]]@($r) }
    }
    $o.known = $true
    return $o
}

function Get-PimRevauditDirectory {
    # The stored definitions the rule reads: @{ ok; error; definitions = @{ lower group name -> row }; admins = @(rows) }.
    # A read that fails is an ERROR (fail closed), never an empty set.
    $o = @{ ok = $false; error = ''; definitions = @{}; admins = @() }
    try {
        foreach ($e in (Get-PimRevauditDefinitionEntities)) {
            foreach ($x in @((Read-PimRows -BaseName $e -NoScope).rows)) {
                $n = Get-PimRevauditRowValue $x @('GroupName'); if ($n -and -not $o.definitions.ContainsKey($n.ToLowerInvariant())) { $o.definitions[$n.ToLowerInvariant()] = $x }
            }
        }
        $o.admins = @((Read-PimRows -BaseName 'Account-Definitions-Admins' -NoScope).rows)
        $o.ok = $true
    } catch { $o.error = "$($_.Exception.Message)" }
    return $o
}

function ConvertTo-PimRevauditCaller {
    <#
      PURE. The caller the revoke rule judges, from what the server read for THIS request:
        -Role   Get-PimManagerRole (role, identity)       -Scope  Get-PimManagerCallerScope (isSuperAdmin, portal profile)
        -DelegatedContext  Get-PimManagerDelegatedContext (decision d6a324be) -- given ONLY by the two revoke routes and the
                 queue read for a caller below Admin; $null = the caller is judged as before (an Admin / SuperAdmin / Reader).
      A delegated administrator becomes role 'Delegated' with the delegated model's profile + ownership. A ManagerAccess
      'Delegated' whose scope cannot be read stays 'Delegated' with scopeError set (refused, fail closed). An Admin or a
      SuperAdmin is never re-read as delegated. Returns @{ role; identity; isSuperAdmin; profile; ownership; level;
      scopeSource; scopeError }.
    #>
    param([AllowNull()][object]$Role, [AllowNull()][object]$Scope, [AllowNull()][object]$DelegatedContext = $null)
    $r = "$(if ($Role) { $Role.role })"
    $c = @{ role = $r; identity = "$(if ($Role) { $Role.identity })"; isSuperAdmin = [bool]($Scope -and $Scope.isSuperAdmin)
            profile = $(if ($Scope) { $Scope.profile } else { $null }); ownership = $null; level = $null; scopeSource = ''; scopeError = '' }
    if ($c.isSuperAdmin -or $r -in @('Admin', 'SuperAdmin') -or $null -eq $DelegatedContext) { return $c }
    if ([bool]$DelegatedContext.isDelegated) {
        $c.role = 'Delegated'; $c.profile = $DelegatedContext.profile; $c.ownership = $DelegatedContext.ownership
        $c.scopeSource = "$($DelegatedContext.source)"
        if ("$($DelegatedContext.identity)".Trim()) { $c.identity = "$($DelegatedContext.identity)" }
        return $c
    }
    if ($r -eq 'Delegated') {
        $c.profile = $null; $c.ownership = $null
        $c.scopeError = $(if ("$($DelegatedContext.reason)".Trim()) { "$($DelegatedContext.reason)" } else { 'the delegated scope could not be read' })
    }
    return $c
}

function Get-PimRevauditCallerAudit {
    # PURE. The caller's role and scope as the audit records them with a revoke / commit (decision d6a324be).
    param([AllowNull()][hashtable]$Caller)
    if ($null -eq $Caller) { return [ordered]@{ callerRole = ''; callerScope = '' } }
    $sc = 'no portal profile (role gate)'
    if ([bool]$Caller.isSuperAdmin) { $sc = 'whole tenant (SuperAdmin)' }
    elseif ($null -ne $Caller.profile) {
        $deps = @(@($Caller.profile.departments) | Where-Object { "$_".Trim() })
        $kind = if ("$($Caller.role)" -eq 'Delegated') { 'delegated profile' } else { 'portal profile' }
        $src = if ("$($Caller.scopeSource)".Trim()) { " ($($Caller.scopeSource))" } else { '' }
        $dt = if ($deps.Count) { "; departments: $($deps -join ', ')" } else { '' }
        $sc = "$kind$src$dt"
    }
    if ("$($Caller.scopeError)".Trim()) { $sc = "delegated scope unreadable: $($Caller.scopeError)" }
    return [ordered]@{ callerRole = "$($Caller.role)"; callerScope = $sc; callerLevel = $(if ($null -ne $Caller.level) { "L$($Caller.level)" } else { '' }) }
}

function Test-PimRevauditRequest {
    <#
      The verdict for the rows of ONE request, for the person who makes it (POST /api/revoke: preview and commit;
      Test-PimRevauditQueueCommit for the commit of staged entries). A SuperAdmin without -ManagedOnly is allowed without
      a single read. Anything that cannot be read refuses (fail closed) and says what could not be read.
      -DelegatedContext (decision d6a324be): the caller's delegated context, read by the route for a caller below Admin.
    #>
    param([object[]]$Rows = @(), [bool]$ManagedOnly = $false, [AllowNull()][object]$DelegatedContext = $null)
    $rows = @(@($Rows) | Where-Object { $null -ne $_ })
    $role = $null; try { $role = Get-PimManagerRole } catch { $role = $null }
    $scope = $null; try { $scope = Get-PimManagerCallerScope } catch { $scope = $null }
    $caller = ConvertTo-PimRevauditCaller -Role $role -Scope $scope -DelegatedContext $DelegatedContext
    if ($caller.isSuperAdmin -and -not $ManagedOnly) { return [pscustomobject]@{ allowed = $true; reason = 'SuperAdmin'; refused = @(); checked = $rows.Count; needsSuperAdmin = $false; caller = $caller } }
    if (-not $rows.Count) { return [pscustomobject]@{ allowed = $true; reason = 'no rows'; refused = @(); checked = 0; needsSuperAdmin = $false; caller = $caller } }
    $ml = Get-PimRevauditManagedLive
    $snap = Get-PimRevauditSnapshotRows -PrincipalIds @($rows | ForEach-Object { Get-PimRevauditRowValue $_ @('principalId') })
    $dir = @{ ok = $true; error = ''; definitions = @{}; admins = @() }
    if (-not $caller.isSuperAdmin) {
        $dir = Get-PimRevauditDirectory
        if (-not $dir.ok) {
            $msg = "Nothing was staged or committed: the stored definitions could not be read ($($dir.error)), so who may revoke these assignments cannot be decided. Try again; a SuperAdmin is not limited by this."
            return [pscustomobject]@{ allowed = $false; reason = $msg; refused = @([ordered]@{ id = ''; principal = ''; type = ''; code = 'definitions-unreadable'; reason = $msg }); checked = $rows.Count; needsSuperAdmin = $false; caller = $caller }
        }
        $caller.level = Get-PimRevauditCallerLevel -Profile $caller.profile -Identity $caller.identity -Admins @($dir.admins)
    }
    $items = New-Object System.Collections.Generic.List[object]
    foreach ($r in $rows) {
        $mark = Get-PimRevauditManagedMark -Row $r -ManagedLive $ml -Snapshot $snap
        $facts = Get-PimRevauditTargetFacts -Row $mark.stored -Definitions $dir.definitions -Admins @($dir.admins)
        $items.Add(@{ row = $r; mark = $mark; facts = $facts })
    }
    $v = Test-PimRevauditRevoke -Caller $caller -Items @($items.ToArray()) -ManagedOnly $ManagedOnly
    $v | Add-Member -NotePropertyName caller -NotePropertyValue $caller -Force
    return $v
}

function Test-PimRevauditQueueEntryIsGroupDelete {
    # PURE. Is this queue entry the Drift page's DELETE of a whole extra group (entity PIM-Action-GroupDelete / type group-delete)?
    param([AllowNull()][object]$Entry)
    if ($null -eq $Entry) { return $false }
    if ("$($Entry.entity)" -eq 'PIM-Action-GroupDelete') { return $true }
    $p = $Entry.payload
    if ($p -is [string]) { try { $p = $p | ConvertFrom-Json } catch { $p = $null } }
    return ((Get-PimRevauditRowValue $p @('type')) -eq 'group-delete')
}

function Test-PimRevauditQueueEntryIsMakeEligible {
    # PURE. MAKE-ELIGIBLE-1: is this queue entry a staged "make standing access eligible" (entity PIM-Action-MakeEligible / type make-eligible)?
    param([AllowNull()][object]$Entry)
    if ($null -eq $Entry) { return $false }
    # (Invardia ruling 2026-12-19 (3): its UNDO is a SuperAdmin's too -- entity PIM-Action-MakeEligibleUndo / type make-eligible-undo)
    if ("$($Entry.entity)" -in @('PIM-Action-MakeEligible', 'PIM-Action-MakeEligibleUndo')) { return $true }
    $p = $Entry.payload
    if ($p -is [string]) { try { $p = $p | ConvertFrom-Json } catch { $p = $null } }
    return ((Get-PimRevauditRowValue $p @('type')) -in @('make-eligible', 'make-eligible-undo'))
}

function Get-PimRevauditMakeEligibleReason {
    # PURE. MAKE-ELIGIBLE-1: '' = allowed; otherwise the reason. Only a SuperAdmin stages and commits it.
    param([bool]$IsSuperAdmin, [string]$Role = '', [string]$Stage = 'commit')
    if ($IsSuperAdmin) { return '' }
    $r = if ("$Role".Trim()) { "$Role".Trim() } else { 'Reader' }
    $what = if ($Stage -eq 'commit') { 'Nothing was committed' } else { 'Nothing was staged' }
    return "${what}: only a SuperAdmin can make standing access eligible -- you are signed in as $r."
}

function Get-PimRevauditGroupDeleteReason {
    # PURE. Decision (30): a whole group that is an EXTRA is not managed by PIM Manager -- deleting it is a SuperAdmin's,
    # at staging and at commit. '' = allowed; otherwise the reason.
    param([bool]$IsSuperAdmin, [string]$Role = '', [string]$Stage = 'stage')
    if ($IsSuperAdmin) { return '' }
    $r = if ("$Role".Trim()) { "$Role".Trim() } else { 'Reader' }
    if ($Stage -eq 'commit') { return "Nothing was committed: the deletion of a group PIM Manager does not manage (an extra on the Drift page) is committed by a SuperAdmin only -- you are signed in as $r." }
    return "Nothing was queued: a group PIM Manager does not manage (an extra on the Drift page) is deleted by a SuperAdmin only -- you are signed in as $r. Ask a SuperAdmin, or choose Import into PIM or Ignore."
}

function Get-PimRevauditGroupDeleteRefusal {
    # The same, for the person who makes this request.
    param([string]$Stage = 'stage')
    $role = $null; try { $role = Get-PimManagerRole } catch { $role = $null }
    $isSuper = $false; try { $isSuper = [bool](Test-PimManagerRoleAtLeast -Minimum 'SuperAdmin') } catch { $isSuper = $false }
    return (Get-PimRevauditGroupDeleteReason -IsSuperAdmin $isSuper -Role "$(if ($role) { $role.role })" -Stage $Stage)
}

function Test-PimRevauditQueueCommit {
    <#
      Decisions (34)-(36): the commit of a STAGED revoke is checked again, for the person who commits, from the stored
      rows as they are NOW. -Ids = the ids this commit would move; -Entries = the pending queue entries. Entries that are
      not a revoke are not this rule's. Returns the verdict; refused[].id is the QUEUE id.
    #>
    param([string[]]$Ids = @(), [object[]]$Entries = @(), [AllowNull()][object]$DelegatedContext = $null)
    $want = @{}; foreach ($i in @($Ids)) { if ("$i".Trim()) { $want["$i".Trim().ToLowerInvariant()] = $true } }
    $rows = New-Object System.Collections.Generic.List[object]
    $unreadable = New-Object System.Collections.Generic.List[object]
    # Decision d6a324be: a DELEGATED caller's commit may hold his staged REVOKES only -- any other entry (or an id that is
    # not a pending entry at all) refuses the WHOLE commit, with the entry and the reason. Nothing is committed in part.
    if ($null -ne $DelegatedContext) {
        $dRef = @(Get-PimRevauditDelegatedCommitRefusals -Ids @($Ids) -Entries @($Entries))
        if ($dRef.Count) {
            $msg = ("Nothing was committed: {0} of {1} selected entr{2} may not be committed by a department admin. " -f $dRef.Count, @($want.Keys).Count, $(if (@($want.Keys).Count -eq 1) { 'y' } else { 'ies' })) + ((@($dRef | Select-Object -First 5 | ForEach-Object { "$($_.reason)" })) -join ' | ')
            return [pscustomobject]@{ allowed = $false; reason = $msg; refused = $dRef; checked = @($want.Keys).Count; needsSuperAdmin = $false }
        }
    }
    # Decision (30): the DELETE of a whole extra group is a SuperAdmin's at commit too (its own commit stays as it is).
    $gd = @(@($Entries) | Where-Object { $null -ne $_ -and $want.ContainsKey("$($_.id)".Trim().ToLowerInvariant()) -and (Test-PimRevauditQueueEntryIsGroupDelete -Entry $_) })
    if ($gd.Count) {
        $why = Get-PimRevauditGroupDeleteRefusal -Stage 'commit'
        if ($why) {
            $ref = @($gd | ForEach-Object { [ordered]@{ id = "$($_.id)"; principal = "$(Get-PimRevauditRowValue $_.payload @('groupName'))"; type = 'group-delete'; code = 'not-managed'; reason = $why } })
            return [pscustomobject]@{ allowed = $false; reason = $why; refused = $ref; checked = $gd.Count; needsSuperAdmin = $true }
        }
    }
    # MAKE-ELIGIBLE-1 (3.1.104): standing access PIM does not define is made eligible by a SuperAdmin only -- at staging AND at commit.
    $meE = @(@($Entries) | Where-Object { $null -ne $_ -and $want.ContainsKey("$($_.id)".Trim().ToLowerInvariant()) -and (Test-PimRevauditQueueEntryIsMakeEligible -Entry $_) })
    if ($meE.Count) {
        $role = $null; try { $role = Get-PimManagerRole } catch { $role = $null }
        $isSuper = $false; try { $isSuper = [bool](Test-PimManagerRoleAtLeast -Minimum 'SuperAdmin') } catch { $isSuper = $false }
        $why = Get-PimRevauditMakeEligibleReason -IsSuperAdmin $isSuper -Role "$(if ($role) { $role.role })"
        if ($why) {
            $ref = @($meE | ForEach-Object { [ordered]@{ id = "$($_.id)"; principal = "$(Get-PimRevauditRowValue $_.payload @('principal'))"; type = 'make-eligible'; code = 'not-managed'; reason = $why } })
            return [pscustomobject]@{ allowed = $false; reason = $why; refused = $ref; checked = $meE.Count; needsSuperAdmin = $true }
        }
    }
    # ADMIN-TAKEOVER-1: a new one-time pass is judged for the person who COMMITS it too, from the rows as they are now.
    $passes = @(Get-PimRevauditQueuePasses -Entries @(@($Entries) | Where-Object { $null -ne $_ -and $want.ContainsKey("$($_.id)".Trim().ToLowerInvariant()) }))
    if ($passes.Count) {
        $lists = Get-PimRevauditPassLists -DelegatedContext $DelegatedContext
        $pRef = @(foreach ($p in $passes) {
            $pv = Test-PimRevauditPassRequest -Upn $(if ($p.upn) { $p.upn } else { '(no name)' }) -Lists $lists
            if ($pv.allowed -and ($pv.known -or $lists.caller.isSuperAdmin)) { continue }
            $why = $(if ($pv.allowed) { "'$($p.upn)' is not on the list of administrators any more. Ask a SuperAdmin." } else { "$($pv.reason)" })
            [ordered]@{ id = "$($p.id)"; principal = "$($p.upn)"; type = 'tap-reset'; code = $(if ($pv.allowed) { 'unknown' } else { "$($pv.code)" }); reason = $why }
        })
        if ($pRef.Count) {
            $msg = 'Nothing was committed. ' + (@($pRef | ForEach-Object { "$($_.reason)" } | Select-Object -Unique -First 3) -join ' ')
            return [pscustomobject]@{ allowed = $false; reason = $msg; refused = $pRef; checked = $passes.Count; needsSuperAdmin = $true; caller = $lists.caller }
        }
    }
    foreach ($e in @($Entries)) {
        if ($null -eq $e -or -not $want.ContainsKey("$($e.id)".Trim().ToLowerInvariant())) { continue }
        if ("$($e.entity)" -ne 'PIM-Action-Revoke') { continue }
        $row = ConvertTo-PimRevauditRowFromQueueEntry -Entry $e
        if ($null -eq $row -or -not "$($row.type)") { $unreadable.Add($e); continue }
        $rows.Add($row)
    }
    if (-not $rows.Count -and -not $unreadable.Count) { return [pscustomobject]@{ allowed = $true; reason = 'no staged revoke in this commit'; refused = @(); checked = 0; needsSuperAdmin = $false } }
    $v = Test-PimRevauditRequest -Rows @($rows.ToArray()) -DelegatedContext $DelegatedContext
    if ($unreadable.Count -and -not ($v.caller -and $v.caller.isSuperAdmin)) {
        $extra = @($unreadable | ForEach-Object { [ordered]@{ id = "$($_.id)"; principal = ''; type = ''; code = 'managed-unknown'; reason = "queue entry $($_.id): the staged revoke cannot be read, so it cannot be checked -- a SuperAdmin commits it, or discard it and stage it again" } })
        $all = @(@($v.refused) + $extra)
        $v = [pscustomobject]@{ allowed = $false; reason = ("Nothing was committed: {0} staged revoke(s) may not be committed by you. " -f $all.Count) + ((@($all | Select-Object -First 5 | ForEach-Object { "$($_.reason)" })) -join ' | '); refused = $all; checked = $v.checked + $unreadable.Count; needsSuperAdmin = $true; caller = $v.caller }
    }
    return $v
}

function Get-PimRevauditDelegatedCommitRefusals {
    <#
      PURE. Decision d6a324be: which of the ids a DELEGATED caller asks to commit are not his to commit at all, before the
      scope rule is asked -- an id that is not a pending queue entry, or a pending entry that is not a staged revoke
      (PIM-Action-Revoke). Returns @( @{ id; principal; type; code ('not-pending' | 'not-a-revoke'); reason } ).
    #>
    param([string[]]$Ids = @(), [object[]]$Entries = @())
    $byId = @{}
    foreach ($e in @($Entries)) { if ($null -ne $e -and "$($e.id)".Trim()) { $byId["$($e.id)".Trim().ToLowerInvariant()] = $e } }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($i in @(@($Ids) | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Select-Object -Unique)) {
        $e = $byId[$i.ToLowerInvariant()]
        if ($null -eq $e) {
            $out.Add([ordered]@{ id = $i; principal = ''; type = ''; code = 'not-pending'; reason = "queue entry ${i}: it is not a pending entry, so it cannot be checked against your scope" })
            continue
        }
        if ("$($e.entity)" -ne 'PIM-Action-Revoke') {
            $out.Add([ordered]@{ id = $i; principal = ''; type = "$($e.entity)"; code = 'not-a-revoke'; reason = "queue entry $i ($($e.entity)): a department admin commits only the revokes inside his own scope -- an Admin or a SuperAdmin commits this entry" })
        }
    }
    return @($out.ToArray())
}

function Get-PimRevauditQueueCommitMarks {
    <#
      Decision d6a324be, the page side of the commit rule (GET /api/queue): for a caller BELOW Admin, which PENDING entries
      may he commit? @{ lower queue id -> '' (his) | the reason he may not }. ONE verdict for all staged revokes (the same
      Test-PimRevauditRequest the commit asks); every other entry is not his. Never throws: a failure marks every entry
      with the reason (the server's commit stays the gate either way).
    #>
    param([object[]]$Entries = @(), [AllowNull()][object]$DelegatedContext = $null)
    $marks = @{}
    $pending = @(@($Entries) | Where-Object { $null -ne $_ -and "$($_.status)" -eq 'pending' })
    foreach ($r in @(Get-PimRevauditDelegatedCommitRefusals -Ids @($pending | ForEach-Object { "$($_.id)" }) -Entries $pending)) { $marks["$($r.id)".ToLowerInvariant()] = "$($r.reason)" }
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($e in $pending) {
        if ("$($e.entity)" -ne 'PIM-Action-Revoke' -or (Test-PimRevauditQueueEntryIsGroupDelete -Entry $e)) {
            if (-not $marks.ContainsKey("$($e.id)".ToLowerInvariant())) { $marks["$($e.id)".ToLowerInvariant()] = 'only a SuperAdmin commits this entry' }
            continue
        }
        $row = ConvertTo-PimRevauditRowFromQueueEntry -Entry $e
        if ($null -eq $row -or -not "$($row.type)") { $marks["$($e.id)".ToLowerInvariant()] = 'the staged revoke cannot be read, so it cannot be checked against your scope'; continue }
        $rows.Add($row)
    }
    if ($rows.Count) {
        try {
            $v = Test-PimRevauditRequest -Rows @($rows.ToArray()) -DelegatedContext $DelegatedContext
            $ref = @{}; foreach ($x in @($v.refused)) { $k = "$($x.id)".Trim().ToLowerInvariant(); if ($k) { $ref[$k] = "$($x.reason)" } }
            foreach ($row in $rows) {
                $k = "$($row.id)".ToLowerInvariant()
                if ($ref.ContainsKey($k)) { $marks[$k] = $ref[$k] }
                elseif (-not $v.allowed -and -not @($v.refused | Where-Object { "$($_.id)".Trim() }).Count) { $marks[$k] = "$($v.reason)" }   # refused as a whole (the stored rows unreadable)
                else { $marks[$k] = '' }
            }
        } catch {
            foreach ($row in $rows) { $marks["$($row.id)".ToLowerInvariant()] = "your scope could not be checked ($($_.Exception.Message))" }
        }
    }
    return $marks
}

function Select-PimRevauditDelegatedRows {
    <#
      PURE. Decision d6a324be, the page side of the revoke rule (GET /api/active-assignments for a department admin): the
      STORED rows inside his own scope -- his profile's ceiling (Test-PimRevauditScope) AND the groups / admins he owns
      (Test-PimRevauditDelegatedOwnership). A row that cannot be placed is NOT shown (never "kept because unknown"). Each kept
      row carries callerRevokeBlock = the level rule's reason ('' = nothing on the page's side; the server still decides
      managed / not managed and refuses at staging and at commit). -Caller as ConvertTo-PimRevauditCaller returns him.
    #>
    param([hashtable]$Caller, [object[]]$Rows = @(), [hashtable]$Definitions = @{}, [object[]]$Admins = @())
    if ($null -eq $Caller -or "$($Caller.role)" -ne 'Delegated' -or "$($Caller.scopeError)".Trim() -or $null -eq $Caller.profile -or $null -eq $Caller.ownership) { return @() }
    $kept = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $f = Get-PimRevauditTargetFacts -Row $r -Definitions $Definitions -Admins $Admins
        if (Test-PimRevauditScope -Profile $Caller.profile -Facts $f) { continue }
        if (Test-PimRevauditDelegatedOwnership -Ownership $Caller.ownership -Facts $f) { continue }
        $who = Get-PimRevauditRowValue $r @('principal', 'principalId')
        $lv = Get-PimRevauditLevelRefusal -CallerLevel $Caller.level -TargetLevel $f.targetLevel -TargetLevelUnreadable ([bool]($f.adminRow -and $f.adminLevelUnreadable)) -Who $who -Verb 'revoke'
        $why = if ($lv) { "$($lv.reason)" } else { '' }
        # a COPY carries the mark: the stored row object may be shared with another caller's answer
        if ($r -is [System.Collections.IDictionary]) { $c = [ordered]@{}; foreach ($k in @($r.Keys)) { $c[$k] = $r[$k] }; $c['callerRevokeBlock'] = $why }
        else { $c = $r.PSObject.Copy(); $c | Add-Member -NotePropertyName callerRevokeBlock -NotePropertyValue $why -Force }
        $kept.Add($c)
    }
    return @($kept.ToArray())
}

function Limit-PimRevauditDelegatedAnswer {
    <#
      Decision d6a324be: GET /api/active-assignments for a department admin -- the answer's rows are cut to the ones inside
      his own scope (his delegated profile AND the groups / admins he owns: Select-PimRevauditDelegatedRows, the revoke rule's
      own check). A row that cannot be placed is not shown; stored definitions that cannot be read show nothing (fail closed).
      Changes -Body in place (rows, portalFiltered, delegatedScope, delegatedScopeError).
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Body, [AllowNull()][object]$Scope, [Parameter(Mandatory)][object]$DelegatedContext)
    $dir = Get-PimRevauditDirectory
    $role = $null; try { $role = Get-PimManagerRole } catch { $role = $null }
    $caller = ConvertTo-PimRevauditCaller -Role $role -Scope $Scope -DelegatedContext $DelegatedContext
    if ($dir.ok) {
        $caller.level = Get-PimRevauditCallerLevel -Profile $caller.profile -Identity $caller.identity -Admins @($dir.admins)
        $Body['rows'] = @(Select-PimRevauditDelegatedRows -Caller $caller -Rows @($Body['rows']) -Definitions $dir.definitions -Admins @($dir.admins))
    } else {
        $Body['rows'] = @(); $Body['delegatedScopeError'] = "the stored definitions could not be read ($($dir.error)), so your scope cannot be placed -- nothing is shown"
    }
    $Body['portalFiltered'] = $true; $Body['delegatedScope'] = $true
}

function Get-PimRevauditRefusalBody {
    # PURE. The JSON body of a refusal (HTTP 403): the reason in words, and one entry per refused row.
    param([Parameter(Mandatory)][object]$Verdict, [string]$Stage = 'stage')
    $msg = "$($Verdict.reason)"
    if ($Stage -eq 'commit') { $msg = $msg -replace '^Nothing was staged or committed:', 'Nothing was committed:' } else { $msg = $msg -replace '^Nothing was staged or committed:', 'Nothing was staged:' }
    return [ordered]@{ ok = $false; error = $msg; revokeRefused = $true; stage = $Stage; needsSuperAdmin = [bool]$Verdict.needsSuperAdmin; refused = @($Verdict.refused); denied = @($Verdict.refused) }
}

function Write-PimRevauditRefusalAudit {
    # One audit event per refused row (who tried, what, why). Never throws: the refusal itself must reach the caller.
    param([Parameter(Mandatory)][object]$Verdict, [string]$Stage = 'stage')
    if (-not (Get-Command Write-PimManagerAuditEvent -ErrorAction SilentlyContinue)) { return }
    $ca = Get-PimRevauditCallerAudit -Caller $(if ($Verdict.PSObject.Properties['caller']) { $Verdict.caller } else { $null })
    foreach ($r in @($Verdict.refused)) {
        try {
            Write-PimManagerAuditEvent -Action $(if ("$($r.type)" -eq 'tap-reset') { "tap.refused.$Stage" } else { "revoke.refused.$Stage" }) -Target ("{0} | {1}" -f "$($r.principal)", "$($r.type)") -Result 'refused' `
                -After ([ordered]@{ id = "$($r.id)"; code = "$($r.code)"; reason = "$($r.reason)"; stage = $Stage; callerRole = "$($ca.callerRole)"; callerScope = "$($ca.callerScope)" })
        } catch { Write-Warning "[revoke] the refusal could not be audited: $($_.Exception.Message)" }
    }
}

# ----------------------------------------------------------------------------------------------------------------------
# ADMIN-TAKEOVER-1: a new one-time pass goes to the address on the administrator's row. Who may change where that mail goes,
# and who may ask for or commit a pass, follows THE SAME level rule as removing (Test-PimRevauditAdminTarget). Every road asks
# here: the edit form, the save page and everything that commits through it, the alert recipients, the pass and its commit.
# ----------------------------------------------------------------------------------------------------------------------
function Get-PimRevauditMailText {
    # PURE. The five fields that decide where mail about an administrator goes, as one text in one spelling: FALSE = blank,
    # capitals do not count.
    param([AllowNull()][object]$Row)
    $get = { param($n) if ($Row -is [System.Collections.IDictionary]) { "$($Row[$n])".Trim().ToLowerInvariant() } elseif ($Row -and $Row.PSObject.Properties[$n]) { "$($Row.PSObject.Properties[$n].Value)".Trim().ToLowerInvariant() } else { '' } }
    $t = foreach ($n in 'MailForwardAddress', 'ManagerEmail', 'ContactEmail') { $v = & $get $n; if ($v -match '^(false|no|0|none|n/a)$') { '' } else { $v } }
    return ((@($t) + $(if ((& $get 'ForwardMailsToContact') -match '^(true|yes|1)$') { 'on' } else { '' }) + (& $get 'Department')) -join "`n")
}

function Get-PimRevauditOwnerIndex {
    # PURE. Department rows -> @{ lower department -> owners text }: the same columns, in the same order, as the mail itself reads.
    param([AllowNull()][AllowEmptyCollection()][object[]]$Rows = @())
    $h = @{}
    foreach ($r in @(Sort-PimDepartmentLines -Rows $Rows)) {
        $n = Get-PimRevauditRowValue $r @('Department', 'DepartmentName', 'Name')
        if ($n) { $h[$n.ToLowerInvariant()] = Get-PimRevauditRowValue $r @('Owners', 'DeptOwner', 'DepartmentOwner', 'ManagerEmail') }
    }
    return $h
}

function Get-PimRevauditListText {
    # PURE. A list of addresses, or a department index, as one text that does not depend on order or capitals.
    param([AllowNull()][object]$List)
    if ($List -is [hashtable]) { return ((@($List.Keys) | Sort-Object | ForEach-Object { "$_=$("$($List[$_])".Trim().ToLowerInvariant())" }) -join "`n") }
    return ((@($List) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ } | Sort-Object -Unique) -join "`n")
}

function Compare-PimRevauditMailTargets {
    <#
      PURE. What a change does to every administrator (a person = all rows with the same UPN, so a second row or a row taken off
      and added again is seen too). One entry per person that changes: @{ name; rows (as stored before); fields (one of the five
      fields); moved (the mail goes to other addresses); gone (off the list); relevel (another level can be read); added (new);
      level (the strongest); unreadable; oldTo; newTo }. -FieldsOnly: moved / oldTo / newTo are not worked out.
      ONE-LINE-PER-ACCOUNT-1: a person is every line that means the same account, before and after. So a new line, or a line with another address, that
      means the account of a stored line is a change to that person, judged by the stored lines. -Shared = the stored lines of the managing company.
    #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$AdminsBefore = @(), [AllowNull()][AllowEmptyCollection()][object[]]$AdminsAfter = @(),
          [hashtable]$OwnersBefore = @{}, [hashtable]$OwnersAfter = @{}, [AllowNull()][AllowEmptyCollection()][string[]]$AlertsBefore = @(),
          [AllowNull()][AllowEmptyCollection()][string[]]$AlertsAfter = @(), [AllowNull()][AllowEmptyCollection()][object[]]$Shared = @(), [switch]$FieldsOnly)
    $val = { param($r, $n) if ($r -is [System.Collections.IDictionary]) { "$($r[$n])".Trim() } elseif ($r.PSObject.Properties[$n]) { "$($r.PSObject.Properties[$n].Value)".Trim() } else { '' } }
    $group = {
        param($list)
        $h = [ordered]@{}
        foreach ($r in @($list)) {
            if ($null -eq $r) { continue }
            $k = (& $val $r 'UserPrincipalName').ToLowerInvariant(); if (-not $k) { $k = (& $val $r 'UserName').ToLowerInvariant(); if ($k) { $k = "user:$k" } }
            if (-not $k) { continue }
            if (-not $h.Contains($k)) { $h[$k] = New-Object System.Collections.Generic.List[object] }
            $h[$k].Add($r)
        }
        return $h
    }
    $mailText = { param($list) ((@(foreach ($r in $list) { Get-PimRevauditMailText -Row $r }) | Sort-Object -Unique) -join "`n--`n") }
    $lvlText = { param($list) ((@(foreach ($r in $list) { "$(& $val $r 'Level')|$(& $val $r 'DisplayName')" }) | Sort-Object -Unique) -join "`n") }
    $levels = { param($list) @(foreach ($r in $list) { $l = Get-PimRevauditAdminLevel -AdminRow $r; if ($null -eq $l) { '?' } else { "$l" } }) | Sort-Object -Unique }
    $goesTo = {
        param($list, $owners, $alerts)
        @(foreach ($r in $list) { @((Get-PimAdminMailRecipientPlan -Row $r -DepartmentOwners $owners -AlertRecipients @($alerts)).recipients) }) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ } | Sort-Object -Unique
    }
    $around = (-not $FieldsOnly) -and ((Get-PimRevauditListText $OwnersBefore) -ne (Get-PimRevauditListText $OwnersAfter) -or (Get-PimRevauditListText $AlertsBefore) -ne (Get-PimRevauditListText $AlertsAfter))
    $was = & $group $AdminsBefore; $now = & $group $AdminsAfter
    $out = New-Object System.Collections.Generic.List[object]
    # the lines by the first part of the name, so each account is compared with its own few lines
    $byName = { param($list) $h = @{}; foreach ($r in @($list)) { $x = Get-PimAdminLineAccountName -Row $r; if ($x) { $x = $x.Split('@')[0]; if (-not $h.ContainsKey($x)) { $h[$x] = New-Object System.Collections.Generic.List[object] }; $h[$x].Add($r) } }; return $h }
    $wasBy = & $byName (@($AdminsBefore) + @($Shared)); $nowBy = & $byName (@($AdminsAfter) + @($Shared))
    # every line of the account: the ones under this address, and the others that mean the same account
    $all = { param($mine, $by, $n) $x = (ConvertTo-PimAdminAccountName -Name $n).Split('@')[0]; $mine; if ($by.ContainsKey($x)) { Select-PimAdminSameAccountLines -Rows $by[$x].ToArray() -Name $n | Where-Object { $mine -notcontains $_ } } }
    foreach ($k in @(@($was.Keys) + @($now.Keys | Where-Object { -not $was.Contains($_) }))) {
        $n = $k -replace '^user:', ''; $new = $null
        $b = @(if ($was.Contains($k)) { $was[$k].ToArray() }); $a = $(if ($now.Contains($k)) { $now[$k].ToArray() } else { $null })
        if (@(@($b) + @($a) | Where-Object { Get-PimAdminLineAccountName -Row $_ }).Count) {
            $b = @(& $all $b $wasBy $n); if ($null -ne $a) { $a = @(& $all $a $nowBy $n) }
        }
        if (-not $was.Contains($k)) {
            $new = @{ name = $n; rows = $now[$k].ToArray(); fields = $false; moved = $false; gone = $false; relevel = $false; added = $true; level = $null; unreadable = $false; oldTo = @(); newTo = @() }
            if (-not $b.Count) { $out.Add($new); continue }
        }
        $e = @{ name = $n; rows = $b; fields = $false; moved = $false; gone = ($null -eq $a); relevel = $false; added = $false; level = $null; unreadable = $false; oldTo = @(); newTo = @() }
        if (-not $e.gone) {
            $e.fields = (& $mailText $b) -cne (& $mailText $a)
            if ((& $lvlText $b) -cne (& $lvlText $a)) { $e.relevel = ((@(& $levels $b) -join ',') -ne (@(& $levels $a) -join ',')) }
            if (-not $FieldsOnly -and ($e.fields -or $around)) {
                $e.oldTo = @(& $goesTo $b $OwnersBefore $AlertsBefore); $e.newTo = @(& $goesTo $a $OwnersAfter $AlertsAfter)
                $e.moved = ((@($e.oldTo) -join ';') -ne (@($e.newTo) -join ';'))
            }
        }
        if (-not ($e.fields -or $e.moved -or $e.gone -or $e.relevel)) { if ($new) { $out.Add($new) }; continue }
        $lv = @(& $levels $b); $e.unreadable = ($lv -contains '?')
        $known = @($lv | Where-Object { $_ -ne '?' } | ForEach-Object { [int]$_ } | Sort-Object); if ($known.Count) { $e.level = $known[0] }
        $out.Add($e)
    }
    return $out.ToArray()
}

function Get-PimRevauditMailCaller {
    # The caller of this request as the level rule reads them, a delegated administrator included. When the profiles cannot be
    # read, scopeError is set: nobody but a SuperAdmin acts then.
    param([AllowNull()][AllowEmptyCollection()][object[]]$Admins = @(), [AllowNull()][object]$DelegatedContext = $null)
    $role = $null; try { $role = Get-PimManagerRole } catch { $role = $null }
    $scope = $null; try { $scope = Get-PimManagerCallerScope } catch { $scope = $null }
    $c = ConvertTo-PimRevauditCaller -Role $role -Scope $scope -DelegatedContext $DelegatedContext
    if ($c.isSuperAdmin) { return $c }
    if ("$($c.role)" -ne 'Delegated' -and (Get-Command Read-PimPortalProfiles -ErrorAction SilentlyContinue)) {
        try {
            [void]@(Read-PimPortalProfiles)
            if ((Get-Command Get-PimPortalProfileSource -ErrorAction SilentlyContinue) -and "$(Get-PimPortalProfileSource)" -eq 'sql-invalid') { $c.scopeError = 'the delegated profiles could not be read' }
        } catch { $c.scopeError = 'the delegated profiles could not be read' }
    }
    $c.level = Get-PimRevauditCallerLevel -Profile $c.profile -Identity $c.identity -Admins @($Admins)
    return $c
}

function Test-PimRevauditMailAct {
    <#
      PURE. May this caller do this to this person? -Act mail (change where their mail goes) | pass (a new one-time pass) |
      take-out (off the list) | level (write another level). The decision is Test-PimRevauditAdminTarget's; only the words are
      for the page. A person's own account: a pass yes, their own mail address no (that needs somebody else). -SkipScope: the
      caller's area was checked by the road itself. Returns @{ allowed; code; reason }.
    #>
    param([AllowNull()][hashtable]$Caller, [object[]]$Rows = @(), [ValidateSet('mail', 'pass', 'take-out', 'level')][string]$Act = 'mail', [switch]$SkipScope)
    $no = { param($c, $r) @{ allowed = $false; code = $c; reason = $r } }
    if ($Caller -and [bool]$Caller.isSuperAdmin) { return @{ allowed = $true; code = 'superadmin'; reason = '' } }
    $people = @(@($Rows) | Where-Object { $null -ne $_ })
    if ($null -eq $Caller -or -not $people.Count) { return (& $no 'not-known' 'It is not known who asks, or for whom. Ask a SuperAdmin.') }
    $who = Get-PimRevauditRowValue $people[0] @('UserPrincipalName', 'UserName')
    $do = switch ($Act) { 'mail' { 'change where their mail goes' } 'pass' { 'ask for a new one-time pass for them' } 'take-out' { 'take them off the list' } default { 'change their level' } }
    if ("$($Caller.scopeError)".Trim()) { return (& $no 'scope-unknown' "Your own area could not be read just now, so only a SuperAdmin may $do.") }
    if (Find-PimRevauditAdminRow -Admins $people -Names @("$($Caller.identity)")) {
        if ($Act -eq 'pass') { return @{ allowed = $true; code = 'own'; reason = '' } }
        if ($Act -eq 'take-out') { return (& $no 'own-account' "You can't take your own administrator account off the list. Ask another administrator at your level, or a SuperAdmin.") }
        return (& $no 'own-account' "You can't change where mail about your own administrator account goes. Ask another administrator at your level, or a SuperAdmin.")
    }
    $as = @{ role = "$($Caller.role)"; identity = "$($Caller.identity)"; isSuperAdmin = $false; profile = $Caller.profile; level = $Caller.level }
    if ($SkipScope) { $as.role = 'Admin'; $as.profile = $null }
    elseif ($null -ne $as.profile) {
        # the area first: somebody outside it is not named, and their level is not told
        foreach ($p in $people) {
            $names = @(@((Get-PimRevauditRowValue $p @('UserPrincipalName')), (Get-PimRevauditRowValue $p @('UserName'))) | Where-Object { $_ })
            if (-not @($names | Where-Object { Test-PimPortalCanManageAdmin -Profile $as.profile -AdminName $_ }).Count) { return (& $no 'out-of-scope' "This is about an administrator outside your area, so you may not $do. Ask a SuperAdmin.") }
        }
    }
    foreach ($p in $people) {
        $v = Test-PimRevauditAdminTarget -Caller $as -AdminRow $p -Action remove
        if ($v.allowed) { continue }
        $l = Get-PimRevauditAdminLevel -AdminRow $p
        $say = switch ("$($v.code)") {
            'more-privileged'      { "'$who' has a higher level ($l) than you ($($as.level)), so you may not $do. Ask an administrator at that level, or a SuperAdmin." }
            'caller-level-unknown' { "Your own level is not set and '$who' is at level $l, so you may not $do. Ask a SuperAdmin." }
            'level-unknown'        { "The level of '$who' can't be read, so only a SuperAdmin may $do." }
            'role'                 { "You need the Admin role to $do." }
            default                { "You may not $do. Ask a SuperAdmin." }
        }
        return (& $no "$($v.code)" $say)
    }
    return @{ allowed = $true; code = 'ok'; reason = '' }
}

function Get-PimRevauditAlertReceivers {
    # The alert recipients: the last ones who get mail about an administrator. THROWS when they cannot be read.
    [void](Get-PimManagerSetting -Name 'Alerting')
    return @(@((Get-PimAlertingConfig).recipients) + @(Get-PimRevauditAlertKnob) | Where-Object { "$_".Trim() })
}

function Get-PimRevauditAlertKnob {
    # The alert recipients set outside the alerts page: they get the same mail (Get-PimSafetyAlertRecipients).
    if (-not (Get-Command Get-PimSafetyKnob -ErrorAction SilentlyContinue)) { return }
    "$(@(Get-PimSafetyKnob -Name 'PIM_AlertRecipient') -join ';')" -split '[|;,]' | ForEach-Object { "$_".Trim() } | Where-Object { $_ }
}

function Test-PimRevauditMailGate {
    <#
      THE GATE of every road that can change where mail about an administrator goes. Give what the road changes: the administrator
      rows, the department rows or the alert recipients, before and after; the rest is read here. A SuperAdmin is never stopped.
      What cannot be read refuses (503). Returns { allowed; status; code; reason; refused; moved; caller; road; unread }.
      -moved = whose mail goes elsewhere: Send-PimRevauditMailNotice tells the old receivers once the change is saved.
    #>
    param([Parameter(Mandatory)][string]$Road, [AllowNull()][AllowEmptyCollection()][object[]]$AdminsBefore, [AllowNull()][AllowEmptyCollection()][object[]]$AdminsAfter,
          [AllowNull()][AllowEmptyCollection()][object[]]$DepartmentsBefore, [AllowNull()][AllowEmptyCollection()][object[]]$DepartmentsAfter,
          [AllowNull()][AllowEmptyCollection()][string[]]$AlertsAfter, [AllowNull()][object]$DelegatedContext = $null)
    $o = [pscustomobject]@{ allowed = $true; status = 200; code = 'no-change'; reason = ''; refused = @(); moved = @(); caller = $null; road = $Road; unread = $false }
    $byAdmins = $PSBoundParameters.ContainsKey('AdminsAfter'); $byDepts = $PSBoundParameters.ContainsKey('DepartmentsAfter')
    $people = @(); $ownB = @{}; $ownA = @{}; $alB = @(); $alA = @()
    if ($byAdmins) {
        $people = @(Compare-PimRevauditMailTargets -AdminsBefore $AdminsBefore -AdminsAfter $AdminsAfter -FieldsOnly)
        if (-not $people.Count) { return $o }
    } elseif ($byDepts) {
        $ownB = Get-PimRevauditOwnerIndex -Rows $DepartmentsBefore; $ownA = Get-PimRevauditOwnerIndex -Rows $DepartmentsAfter
        if ((Get-PimRevauditListText $ownB) -eq (Get-PimRevauditListText $ownA)) { return $o }
    }
    $central = @()
    try {
        if ($byAdmins) {
            $central = @((Read-PimRows -BaseName 'Account-Definitions-Admins-Central' -NoScope).rows)   # the caller may stand there themself
            if ($central.Count) { $people = @(Compare-PimRevauditMailTargets -AdminsBefore $AdminsBefore -AdminsAfter $AdminsAfter -Shared $central -FieldsOnly) }
        }
        if (-not $byAdmins) {
            $alB = @(Get-PimRevauditAlertReceivers); $alA = $(if ($byDepts) { $alB } else { @(@($AlertsAfter) + @(Get-PimRevauditAlertKnob) | Where-Object { "$_".Trim() }) })
            if (-not $byDepts) {
                if ((Get-PimRevauditListText $alB) -eq (Get-PimRevauditListText $alA)) { return $o }
                $ownB = Get-PimRevauditOwnerIndex -Rows @((Read-PimRows -BaseName 'PIM-Definitions-Departments' -NoScope).rows); $ownA = $ownB
            }
            $AdminsBefore = @(@((Read-PimRows -BaseName 'Account-Definitions-Admins' -NoScope).rows) + @((Read-PimRows -BaseName 'Account-Definitions-Admins-Central' -NoScope).rows))
            $people = @(Compare-PimRevauditMailTargets -AdminsBefore $AdminsBefore -AdminsAfter $AdminsBefore -OwnersBefore $ownB -OwnersAfter $ownA -AlertsBefore $alB -AlertsAfter $alA)
            if (-not $people.Count) { return $o }
        } elseif (@($people | Where-Object { $_.fields }).Count) {
            $alB = @(Get-PimRevauditAlertReceivers)
            $ownB = Get-PimRevauditOwnerIndex -Rows @((Read-PimRows -BaseName 'PIM-Definitions-Departments' -NoScope).rows)
            $people = @(Compare-PimRevauditMailTargets -AdminsBefore $AdminsBefore -AdminsAfter $AdminsAfter -OwnersBefore $ownB -OwnersAfter $ownB -AlertsBefore $alB -AlertsAfter $alB -Shared $central)
        }
    } catch {
        $o.unread = $true; $o.caller = Get-PimRevauditMailCaller -Admins $AdminsBefore -DelegatedContext $DelegatedContext
        if ($o.caller.isSuperAdmin) { $o.code = 'superadmin'; return $o }
        $o.allowed = $false; $o.status = 503; $o.code = 'list-unreadable'
        $o.reason = 'Nothing was saved. Who gets the mail about administrators could not be read just now. Try again in a few minutes, or ask a SuperAdmin.'
        $names = @($people | Where-Object { $_.fields } | ForEach-Object { $_.name }); if (-not $names.Count) { $names = @('administrators') }
        $o.refused = @($names | ForEach-Object { @{ who = $_; code = 'list-unreadable'; reason = $o.reason } })
        return $o
    }
    $o.caller = Get-PimRevauditMailCaller -Admins @(@($AdminsBefore) + $central) -DelegatedContext $DelegatedContext
    $o.moved = @($people | Where-Object { $_.moved })
    if ($o.caller.isSuperAdmin) { $o.code = 'superadmin'; return $o }
    $isDeleg = ("$($o.caller.role)" -eq 'Delegated')
    $ref = New-Object System.Collections.Generic.List[object]
    foreach ($p in $people) {
        if ($p.added) { continue }
        $v = $null
        if ($p.fields -or $p.moved) { $v = Test-PimRevauditMailAct -Caller $o.caller -Rows $p.rows -Act mail -SkipScope:$isDeleg }
        if ($p.gone) { $v = Test-PimRevauditMailAct -Caller $o.caller -Rows $p.rows -Act take-out -SkipScope }
        # the own level is judged below; another person's is never written down (or up) by somebody the level rule would stop
        if ($p.relevel -and (-not $v -or $v.allowed) -and -not (Find-PimRevauditAdminRow -Admins $p.rows -Names @("$($o.caller.identity)"))) { $v = Test-PimRevauditMailAct -Caller $o.caller -Rows $p.rows -Act level -SkipScope }
        if ($v -and -not $v.allowed) { $ref.Add(@{ who = $p.name; code = $v.code; reason = $v.reason }) }
    }
    if ($byAdmins) {
        # no level of one's own counts as level 2: that is what the level rule lets such a caller do
        $lvB = $(if ($null -ne $o.caller.level) { [int]$o.caller.level } else { 2 })
        $lvA = Get-PimRevauditCallerLevel -Profile $o.caller.profile -Identity $o.caller.identity -Admins @(@($AdminsAfter) + $central); if ($null -eq $lvA) { $lvA = 2 }
        if ([int]$lvA -lt $lvB) { $ref.Add(@{ who = "$($o.caller.identity)"; code = 'own-level'; reason = 'This change would give you a higher level yourself. Ask a SuperAdmin.' }) }
    }
    if ($ref.Count) {
        $o.allowed = $false; $o.status = 403; $o.refused = $ref.ToArray(); $o.code = "$($ref[0].code)"
        $say = @($o.refused | ForEach-Object { "$($_.reason)" } | Select-Object -Unique)
        $o.reason = 'Nothing was saved. ' + (@($say | Select-Object -First 3) -join ' ') + $(if ($say.Count -gt 3) { " And $($say.Count - 3) more like this." } else { '' })
    } else { $o.code = 'ok' }
    return $o
}

function Write-PimRevauditMailRefusal {
    # Answers a refusal of the gate and records it, one audit row per person. Returns the HTTP status.
    param([Parameter(Mandatory)][object]$Gate, [Parameter(Mandatory)][object]$Response, [string]$Base = '')
    $ca = Get-PimRevauditCallerAudit -Caller $Gate.caller
    foreach ($r in @($Gate.refused)) {
        try {
            Write-PimManagerAuditEvent -Action 'admin.mail.refused' -Target "$($r.who)" -Result 'refused' `
                -After ([ordered]@{ code = "$($r.code)"; reason = "$($r.reason)"; road = "$($Gate.road)"; callerRole = "$($ca['callerRole'])"; callerScope = "$($ca['callerScope'])"; callerLevel = "$($ca['callerLevel'])" })
        } catch { Write-Warning "[admin-mail] the refusal could not be audited: $($_.Exception.Message)" }
    }
    $b = [ordered]@{ ok = $false; error = "$($Gate.reason)"; gate = 'mail-level'; code = "$($Gate.code)"
                     refused = @($Gate.refused | ForEach-Object { [ordered]@{ who = $(if ("$($_.code)" -eq 'out-of-scope') { '' } else { "$($_.who)" }); code = "$($_.code)"; reason = "$($_.reason)" } }) }
    if ($Base) { $b['base'] = $Base }
    Write-JsonResponse -Response $Response -Status ([int]$Gate.status) -Body $b
    return [int]$Gate.status
}

function Send-PimRevauditMailNotice {
    <#
      After the save: tells the old receivers and the SuperAdmins that mail about an administrator now goes elsewhere (everybody a
      SuperAdmin moved; else only people at the caller's own level or above), and records it per person. Returns the sentence for
      the page ('' = nobody's mail moved). NEVER throws: the change stays saved.
    #>
    param([AllowNull()][object]$Gate)
    try {
        if ($null -eq $Gate) { return '' }
        if ($Gate.unread) {
            $say = 'Nobody was told by mail: who got this mail before could not be read. Tell them yourself.'
            Write-PimManagerAuditEvent -Action 'admin.mail.moved' -Target 'administrators' -Result 'ok' -After ([ordered]@{ road = "$($Gate.road)"; told = $false; note = $say })
            return $say
        }
        $cl = $Gate.caller.level; $byGroup = [ordered]@{}
        foreach ($p in @($Gate.moved)) {
            if (-not ($Gate.caller.isSuperAdmin -or $p.unreadable -or $null -eq $p.level -or $null -eq $cl -or [int]$p.level -le [int]$cl)) { continue }
            $k = "$(@($p.oldTo) -join ';')>$(@($p.newTo) -join ';')"
            if (-not $byGroup.Contains($k)) { $byGroup[$k] = New-Object System.Collections.Generic.List[object] }
            $byGroup[$k].Add($p)
        }
        $by = Get-PimManagerActorName; $notes = New-Object System.Collections.Generic.List[string]; $n = 0
        foreach ($k in @($byGroup.Keys)) {
            $g = $byGroup[$k].ToArray(); $n++
            $t = $(if ($n -le 50) { Send-PimManagerMailMovedNotice -People @($g | ForEach-Object { $_.name }) -OldReceivers @($g[0].oldTo) -NewReceivers @($g[0].newTo) -By $by }
                   else { @{ told = $false; queueId = ''; note = 'Not everybody was told by mail: more than 50 mails were needed. The audit has the full list.' } })
            if (-not $notes.Contains("$($t.note)")) { $notes.Add("$($t.note)") }
            foreach ($p in $g) {
                Write-PimManagerAuditEvent -Action 'admin.mail.moved' -Target "$($p.name)" -Result 'ok' -Before ([ordered]@{ to = @($p.oldTo) }) `
                    -After ([ordered]@{ to = @($p.newTo); by = $by; road = "$($Gate.road)"; level = $(if ($null -ne $p.level) { "L$($p.level)" } else { '' }); told = [bool]$t.told; handedOver = [bool]$t.handedOver; queueId = "$($t.queueId)"; note = "$($t.note)" })
            }
        }
        return ($notes.ToArray() -join ' ')
    } catch {
        Write-Warning "[admin-mail] the old receivers were not told: $($_.Exception.Message)"
        return 'It is not known whether everybody was told by mail. Tell them yourself.'
    }
}

function Get-PimRevauditPassLists {
    # Who asks, and every administrator (the managing tenant's too): read once per request. @{ ok; rows; caller }.
    param([AllowNull()][object]$DelegatedContext = $null)
    $l = @{ ok = $true; rows = @(); caller = $null }
    try { $l.rows = @(@((Read-PimRows -BaseName 'Account-Definitions-Admins' -NoScope).rows) + @((Read-PimRows -BaseName 'Account-Definitions-Admins-Central' -NoScope).rows)) }
    catch { $l.ok = $false; $l.rows = @() }
    $l.caller = Get-PimRevauditMailCaller -Admins $l.rows -DelegatedContext $DelegatedContext
    return $l
}

function Test-PimRevauditPassRequest {
    # May the caller have a new one-time pass made for -Upn? @{ allowed; known; status; code; reason }. An unknown account is
    # allowed here with known = $false: the route has its own answer for it, and gives the same one for 'out-of-scope'.
    param([Parameter(Mandatory)][string]$Upn, [Parameter(Mandatory)][hashtable]$Lists)
    # ONE-LINE-PER-ACCOUNT-1: more than one line means the account = no pass, for nobody; who is not allowed to ask is told that first, and no more
    $same = @(Select-PimAdminSameAccountLines -Rows @($Lists.rows) -Name $Upn)
    $mine = @(@($Lists.rows) | Where-Object { $null -ne $_ -and "$($_.UserPrincipalName)".Trim() -ieq "$Upn".Trim() }); $rows = @($mine + @($same | Where-Object { $mine -notcontains $_ }))
    $many = @{ allowed = $false; known = $true; status = 409; code = 'more-lines'; reason = (Get-PimAdminManyLinesPassText) }
    if (-not $Lists.ok) { return @{ allowed = $false; known = $false; status = 503; code = 'list-unreadable'; reason = 'The list of administrators could not be read just now. Nothing was changed. Try again, or contact support.' } }
    if ($Lists.caller.isSuperAdmin -and $same.Count -gt 1) { return $many }
    if ($Lists.caller.isSuperAdmin) { return @{ allowed = $true; known = [bool]$mine.Count; status = 200; code = 'superadmin'; reason = '' } }
    if (-not $mine.Count) { return @{ allowed = $true; known = $false; status = 200; code = 'unknown'; reason = '' } }
    $v = Test-PimRevauditMailAct -Caller $Lists.caller -Rows $rows -Act pass
    if ($v.allowed -and $same.Count -gt 1) { return $many }
    if ($v.allowed) {
        $em = Test-PimRevauditIsEmergency -Upn $Upn
        if ($em -eq 'yes') { return @{ allowed = $false; known = $true; status = 403; code = 'emergency-account'; reason = "'$Upn' is an emergency account. Only a SuperAdmin can have a new one-time pass made for it." } }
        if ($em) { return @{ allowed = $false; known = $true; status = 503; code = 'emergency-unreadable'; reason = "The list of emergency accounts could not be read just now, so it is not known whether '$Upn' is one. Nothing was changed. Try again in a few minutes, or ask a SuperAdmin." } }
    }
    return @{ allowed = [bool]$v.allowed; known = $true; status = $(if ($v.allowed) { 200 } else { 403 }); code = "$($v.code)"; reason = "$($v.reason)" }
}

function Test-PimRevauditIsEmergency {
    # Is this an emergency account? 'yes' | '' (no) | 'unread' (the list, or the object id that a listed id is compared with).
    param([Parameter(Mandatory)][string]$Upn)
    $u = "$Upn".Trim().ToLowerInvariant()
    try { $s = Get-PimBreakGlassAccountStatus -ConnectionString "$(Get-PimManagerStoreCs)" -NoCache } catch { return 'unread' }
    if ($null -eq $s -or -not $s.storeConfigured -or -not $s.storeOk) { return 'unread' }
    $list = @(@($s.accounts) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    if ($list -contains $u) { return 'yes' }
    if (-not @($list | Where-Object { $_ -notmatch '@' }).Count) { return '' }
    $id = Get-PimManagerStoredUserId -Upn $u
    if ($id -eq '-') { return '' }
    if (-not $id) { return 'unread' }
    return $(if ($list -contains $id) { 'yes' } else { '' })
}

function Set-PimRevauditPassBySuperAdmin {
    # A SuperAdmin commits: the waiting passes say so, for the engine, which reads the emergency accounts again. THROWS.
    param([Parameter(Mandatory)][string]$ConnectionString, [AllowEmptyCollection()][string[]]$Ids = @())
    foreach ($i in $Ids) {
        [void](Invoke-PimSqlNonQuery -ConnectionString $ConnectionString -Parameters @{ i = [guid]$i } `
            -Sql "UPDATE pim.ChangeQueue SET Payload = JSON_MODIFY(Payload, '$.bySuperAdmin', CAST(1 AS bit)) WHERE Id = @i AND Status = 'pending' AND Entity = 'PIM-Action-Tap'")
    }
}

function Write-PimRevauditPassRefusalAudit {
    param([Parameter(Mandatory)][string]$Upn, [Parameter(Mandatory)][hashtable]$Verdict, [AllowNull()][hashtable]$Caller)
    $ca = Get-PimRevauditCallerAudit -Caller $Caller
    try {
        Write-PimManagerAuditEvent -Action 'tap.reset.refused' -Target $Upn -Result 'refused' `
            -After ([ordered]@{ code = "$($Verdict.code)"; reason = "$($Verdict.reason)"; callerRole = "$($ca['callerRole'])"; callerScope = "$($ca['callerScope'])"; callerLevel = "$($ca['callerLevel'])" })
    } catch { Write-Warning "[tap] the refusal could not be audited: $($_.Exception.Message)" }
}

function Get-PimRevauditQueuePasses {
    # PURE. The queue entries that make a new one-time pass: @( @{ id; upn } ).
    param([AllowNull()][AllowEmptyCollection()][object[]]$Entries = @())
    foreach ($e in @($Entries)) {
        if ($null -eq $e) { continue }
        $p = $e.payload; if ($p -is [string]) { try { $p = $p | ConvertFrom-Json } catch { $p = $null } }
        if ("$($e.entity)" -ne 'PIM-Action-Tap' -and (Get-PimRevauditRowValue $p @('type')) -ne 'tap-reset') { continue }
        $u = Get-PimRevauditRowValue $p @('userPrincipalName'); if (-not $u) { $u = "$($e.key)".Trim() }
        @{ id = "$($e.id)"; upn = $u }
    }
}
