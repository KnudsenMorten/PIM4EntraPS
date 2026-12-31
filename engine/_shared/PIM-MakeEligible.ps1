<#
  PIM-MakeEligible.ps1 -- MAKE-ELIGIBLE-1 (3.1.104, feature 3 of the owner's 2026-12-19 list): standing (active) access that
  PIM Manager does NOT define is made ELIGIBLE in bulk -- Entra roles, Azure roles, PIM for Groups.

  WHY A QUEUE ACTION AND NOT A DEFINED LINE: every PIM line has a PIM group as its principal (group-centric delegation), so a
  standing assignment of a person (or of a foreign group) cannot become a line. One PIM DOES define is changed on its line
  (set it to Eligible) -- converting it here would be undone by the next engine run. So this is a one-time ACTION on the
  change queue, the revoke's sibling: queue type 'make-eligible', entity 'PIM-Action-MakeEligible'.

  Two halves:
    * PURE (the Manager): the lengths, the per-row refusal, the plan of one request (break-glass skipped, managed / not known
      refused, the approval target bound to exactly these rows + length), the queue payload.
    * ENGINE (Invoke-PimQueueMakeEligible, called by PIM-QueueActions.ps1 as the engine identity): principal kind (a person
      or a group only), never the install's SQL admin group; an ACTIVATION only = already eligible, nothing changed; else
      CREATE the eligible assignment, READ IT BACK, and only then remove the standing one through the existing revoke path
      (-RemoveActive). Never leaves a person without access in between: eligible not visible = nothing removed (retried);
      standing not removed = the person has both, reported (retried).
  ASCII only (PowerShell 5.1 reads a file without a BOM as ANSI). PS-LIST-1: no @() around a List[object].
#>
Set-StrictMode -Off

# ---------------------------------------------------------------------------------------------------------------------
# PURE
# ---------------------------------------------------------------------------------------------------------------------
function Get-PimMakeEligibleLengths {
    <# PURE. LITERAL. The lengths a person may choose (ISO 8601 duration -> the page's word). 'none' = no end date. #>
    [ordered]@{ 'P30D' = '30 days'; 'P90D' = '90 days'; 'P180D' = '180 days'; 'P365D' = '1 year'; 'none' = 'No end date' }
}

function Get-PimMakeEligibleDefaultLength {
    <# PURE. 365 days: inside Microsoft's default role settings for Entra roles, groups and Azure roles. #>
    'P365D'
}

function ConvertTo-PimMakeEligibleLength {
    <# PURE. A length as sent -> the canonical key of Get-PimMakeEligibleLengths, or '' when it is not one of them. #>
    param([AllowNull()][object]$Value)
    $v = "$Value".Trim()
    if (-not $v) { return '' }
    foreach ($k in @((Get-PimMakeEligibleLengths).Keys)) { if ($v -ieq $k) { return $k } }
    if ($v -match '^(?i)(no ?end( date)?|noExpiration|permanent)$') { return 'none' }
    return ''
}

function New-PimMakeEligibleScheduleInfo {
    <# PURE. The scheduleInfo of the eligible request: Graph (Entra roles, groups) or ARM (Azure) spelling. #>
    param([Parameter(Mandatory)][string]$Length, [ValidateSet('graph', 'arm')][string]$Api = 'graph', [datetime]$NowUtc = [datetime]::UtcNow)
    $start = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $len = ConvertTo-PimMakeEligibleLength $Length
    if (-not $len) { throw "unknown length '$Length'" }
    if ($len -eq 'none') {
        $exp = if ($Api -eq 'arm') { @{ type = 'NoExpiration' } } else { @{ type = 'noExpiration' } }
    } else {
        $exp = if ($Api -eq 'arm') { @{ type = 'AfterDuration'; duration = $len } } else { @{ type = 'afterDuration'; duration = $len } }
    }
    return @{ startDateTime = $start; expiration = $exp }
}

function ConvertTo-PimMakeEligibleUtcText {
    <# PURE. A time as stored (a [datetime] ConvertFrom-Json made, or text) -> 'yyyy-MM-ddTHH:mm:ssZ' UTC; '' when none / unreadable.
       Text goes through [datetimeoffset] (a '...Z' text parsed as [datetime] comes back LOCAL). #>
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [datetime]) {
        $d = if ($Value.Kind -eq [DateTimeKind]::Local) { $Value.ToUniversalTime() } else { [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc) }
        return $d.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    }
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    $s = "$Value".Trim(); if (-not $s) { return '' }
    $o = [datetimeoffset]::MinValue
    if ([datetimeoffset]::TryParse($s, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$o)) { return $o.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    return ''
}

function Get-PimMakeEligibleRowValue {
    # PURE. One field of a row (IDictionary or object), trimmed; '' when absent.
    param([AllowNull()][object]$Row, [string]$Name)
    if ($null -eq $Row) { return '' }
    if ($Row -is [System.Collections.IDictionary]) { if ($Row.Contains($Name)) { return "$($Row[$Name])".Trim() }; return '' }
    $p = $Row.PSObject.Properties[$Name]
    if ($p -and $null -ne $p.Value) { return "$($p.Value)".Trim() }
    return ''
}

function Get-PimMakeEligibleRowRefusal {
    <#
      PURE. $null when the row CAN be made eligible as far as the row itself says; otherwise @{ code; reason }.
      The managed mark and break-glass are decided by the plan, not here.
    #>
    param([AllowNull()][object]$Row)
    $v = { param($n) Get-PimMakeEligibleRowValue -Row $Row -Name $n }
    $no = { param($c, $r) [pscustomobject]@{ code = $c; reason = $r } }
    if ($null -eq $Row) { return (& $no 'no-row' 'empty row') }
    $type = (& $v 'type').ToLowerInvariant()
    if ($type -eq 'app-permission') { return (& $no 'read-only' "An app's API permission is not changed from PIM Manager.") }
    $st = (& $v 'state').ToLowerInvariant(); $at = (& $v 'assignmentType'); if (-not $at) { $at = (& $v 'memberType') }
    if ($st -eq 'eligible' -or $at -match '^(?i)elig') { return (& $no 'already-eligible' 'This assignment is eligible already.') }
    $kind = (& $v 'principalKind').ToLowerInvariant()
    if ($kind -eq 'deleted') { return (& $no 'principal-gone' 'The holder of this assignment no longer exists.') }
    if ($kind -and $kind -notin @('user', 'group')) { return (& $no 'not-a-person' 'An application or service identity cannot activate access, so its standing access is not made eligible.') }
    if (-not (& $v 'principalId')) { return (& $no 'no-ids' 'This row carries no principal id.') }
    switch ($type) {
        'entra-role' {
            if (-not (& $v 'roleDefinitionId')) { return (& $no 'no-ids' 'This row carries no role definition id.') }
        }
        'azure-rbac' {
            if (-not (& $v 'roleDefinitionId') -or -not (& $v 'scope')) { return (& $no 'no-ids' 'This Azure row carries no role definition id or scope.') }
            if (-not (& $v 'roleAssignmentId') -and -not (& $v 'roleAssignmentName')) { return (& $no 'no-ids' 'The stored read did not record the Azure role-assignment id of this assignment. Refresh, then try again.') }
        }
        'pim-for-groups' {
            if (-not (& $v 'groupId')) { return (& $no 'no-ids' 'This row carries no group id.') }
            $acc = (& $v 'accessId'); if ($acc -and $acc -notin @('member', 'owner')) { return (& $no 'no-ids' "Unknown group access '$acc'.") }
        }
        default { return (& $no 'unsupported' "Only Entra roles, Azure roles and PIM for Groups can be made eligible (this row is '$type').") }
    }
    return $null
}

function Get-PimMakeEligibleRowIdentity {
    <# PURE. The identity of one assignment in a stable, lower-case form (what the approval target is built from). #>
    param([AllowNull()][object]$Row)
    $v = { param($n) (Get-PimMakeEligibleRowValue -Row $Row -Name $n).ToLowerInvariant() }
    $rd = & $v 'roleDefinitionId'; if ($rd.Contains('/')) { $rd = $rd.Substring($rd.LastIndexOf('/') + 1) }
    $acc = & $v 'accessId'; if ((& $v 'type') -eq 'pim-for-groups' -and -not $acc) { $acc = 'member' }
    return (@((& $v 'type'), (& $v 'principalId'), $rd, (& $v 'directoryScopeId'), (& $v 'scope').TrimEnd('/'), (& $v 'groupId'), $acc) -join '|')
}

function Get-PimMakeEligibleApprovalTarget {
    <#
      PURE. The approval target of one request: 'make-eligible-' + the first 16 hex of SHA-256 over the sorted identities and
      the length. An approval is therefore bound to EXACTLY these assignments and this length: one row more, one row less or
      another length is another target, and the approval does not apply.
    #>
    param([object[]]$Rows = @(), [Parameter(Mandatory)][string]$Length)
    $ids = @(@($Rows) | Where-Object { $null -ne $_ } | ForEach-Object { Get-PimMakeEligibleRowIdentity -Row $_ } | Sort-Object -Unique)
    $text = (($ids -join "`n") + "`n" + (ConvertTo-PimMakeEligibleLength $Length))
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($text)) } finally { $sha.Dispose() }
    return ('make-eligible-' + (-join ($hash[0..7] | ForEach-Object { $_.ToString('x2') })))
}

function Get-PimMakeEligibleItemText {
    <# PURE. One assignment in the words the APPROVER reads (names first, never ids alone). #>
    param([AllowNull()][object]$Row)
    $v = { param($n) Get-PimMakeEligibleRowValue -Row $Row -Name $n }
    $who = & $v 'principal'; if (-not $who) { $who = & $v 'principalId' }
    $what = & $v 'role'; if (-not $what) { $what = & $v 'roleDefinitionId' }
    $where = & $v 'scope'
    $t = "$who -> $what"
    if ($where) { $t += " @ $where" }
    $t += " [$(& $v 'type')]"
    if ($t.Length -gt 200) { $t = $t.Substring(0, 197) + '...' }
    return $t
}

function New-PimMakeEligiblePayload {
    <# PURE. The queue payload of one row (type 'make-eligible'; kind = the row's type). #>
    param([Parameter(Mandatory)][object]$Row, [Parameter(Mandatory)][string]$Length, [string]$SourceRowId = '')
    $v = { param($n) Get-PimMakeEligibleRowValue -Row $Row -Name $n }
    $kind = (& $v 'type').ToLowerInvariant()
    $p = [ordered]@{ type = 'make-eligible'; kind = $kind; principalId = (& $v 'principalId'); principal = (& $v 'principal')
                     length = (ConvertTo-PimMakeEligibleLength $Length); role = (& $v 'role') }
    switch ($kind) {
        'entra-role' {
            $rd = & $v 'roleDefinitionId'; if ($rd.Contains('/')) { $rd = $rd.Substring($rd.LastIndexOf('/') + 1) }
            $p['roleDefinitionId'] = $rd
            $p['directoryScopeId'] = $(if (& $v 'directoryScopeId') { & $v 'directoryScopeId' } else { '/' })
        }
        'azure-rbac' {
            $scope = (& $v 'scope').TrimEnd('/')
            $p['scope'] = $scope
            $p['roleDefinitionId'] = & $v 'roleDefinitionId'
            $ra = & $v 'roleAssignmentId'
            if (-not $ra -and (& $v 'roleAssignmentName')) { $ra = "$scope/providers/Microsoft.Authorization/roleAssignments/$(& $v 'roleAssignmentName')" }
            $p['roleAssignmentId'] = $ra
        }
        'pim-for-groups' {
            $p['groupId'] = & $v 'groupId'
            $p['accessId'] = $(if (& $v 'accessId') { (& $v 'accessId').ToLowerInvariant() } else { 'member' })
            if (& $v 'scope') { $p['groupName'] = & $v 'scope' }
        }
    }
    $sid = if ("$SourceRowId".Trim()) { "$SourceRowId".Trim() } else { & $v 'id' }
    if ($sid) { $p['sourceRowId'] = $sid }
    # Invardia ruling 2026-12-19 (3): the standing assignment's end as the stored read had it ('' = no end) -- the undo gives it back
    $endRaw = if ($Row -is [System.Collections.IDictionary]) { if ($Row.Contains('end')) { $Row['end'] } else { $null } } elseif ($Row.PSObject.Properties['end']) { $Row.end } else { $null }
    $p['previousEnd'] = ConvertTo-PimMakeEligibleUtcText $endRaw
    return $p
}

function Get-PimMakeEligibleQueueKey {
    <# PURE. The change-queue key of one row: the assignment's identity + '|make-eligible' (two identical requests = the same key). #>
    param([Parameter(Mandatory)][object]$Row)
    return ((Get-PimMakeEligibleRowIdentity -Row $Row) + '|make-eligible')
}

function Get-PimMakeEligibleGlobalAdminRoleId { '62e90394-69f5-4237-9190-012177145e10' }   # PURE. LITERAL. Microsoft's built-in Global Administrator (template id)

function Test-PimMakeEligibleIsBreakGlass {
    # PURE. Is one principal (id and / or UPN) on the break-glass list? An unreadable-list marker = every one is (fail safe).
    param([string]$PrincipalId = '', [string]$Upn = '', [string[]]$BreakGlass = @())
    $bg = @(@($BreakGlass) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    if ($bg -contains '<break-glass-list-unreadable>') { return $true }
    return (($PrincipalId -and ($bg -contains $PrincipalId.Trim().ToLowerInvariant())) -or ($Upn -and ($bg -contains $Upn.Trim().ToLowerInvariant())))
}

function Get-PimMakeEligibleObjValue {
    # PURE. One property of an object or a hashtable ($null when it is not there).
    param([AllowNull()][object]$Obj, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $Obj) { return $null }
    if ($Obj -is [System.Collections.IDictionary]) { if ($Obj.Contains($Name)) { return $Obj[$Name] }; return $null }
    $p = $Obj.PSObject.Properties[$Name]; if ($p) { return $p.Value }
    return $null
}

function Get-PimMakeEligibleGaHolderUse {
    <#
      PURE. Self-review 3.1.103 point 12 (SECURITY): does ONE remaining standing Global Administrator count as a USABLE one?
      Only an ENABLED USER account counts (break-glass is taken out before). -> 'usable' | 'not-usable' | 'unknown'.
        a group (role-assignable or not), an application, a device, a deleted principal ('not-a-user')  -> not-usable
        a user whose account is disabled                                                                 -> not-usable
        a kind that was not read, or a user whose enabled state was not read                             -> unknown (fail safe:
        an unknown never counts; the caller refuses and retries when no usable one is established)
    #>
    param([AllowNull()][string]$Kind, [AllowNull()][object]$Enabled)
    $k = ("$Kind" -replace '^#?microsoft\.graph\.', '').Trim().ToLowerInvariant()
    if (-not $k) { return 'unknown' }
    if ($k -ne 'user') { return 'not-usable' }
    if ($null -eq $Enabled -or "$Enabled".Trim() -eq '') { return 'unknown' }
    if ($Enabled -is [bool]) { if ($Enabled) { return 'usable' }; return 'not-usable' }
    if ("$Enabled".Trim() -ieq 'true') { return 'usable' }
    if ("$Enabled".Trim() -ieq 'false') { return 'not-usable' }
    return 'unknown'
}

function Get-PimMakeEligibleStandingGaCount {
    <#
      PURE. Invardia ruling 2026-12-19 (2), the ENGINE's live count: how many USABLE principals hold Global Administrator STANDING
      at the tenant ('/') once -Converting no longer do -- break-glass accounts not counted.
        -Instances    roleAssignmentScheduleInstances of the role (assignmentType Assigned = standing, Activated = not)
        -Assignments  roleAssignments of the role with $expand=principal (the UPNs, the kind and the enabled state when sent; a
                      holder with no instance at all = a permanent assignment made outside PIM, standing)
        -PrincipalInfo  id -> @{ kind; enabled; upn } read for a holder whose kind / enabled state the expand did not give
      Self-review 3.1.103 point 12: only an enabled USER account counts (Get-PimMakeEligibleGaHolderUse); a group, a disabled
      account, or a holder whose kind / enabled state is not known does NOT count. -Detail -> @{ usable; unknown; unknownIds;
      notUsable } (the caller reads the unknown ones, then refuses and retries when still no usable one is established).
    #>
    param([object[]]$Instances = @(), [object[]]$Assignments = @(), [string[]]$BreakGlass = @(), [string[]]$Converting = @(),
          [hashtable]$PrincipalInfo = @{}, [switch]$Detail)
    $upn = @{}; $raIds = @{}; $kindOf = @{}; $enOf = @{}
    foreach ($a in @($Assignments)) {
        if ($null -eq $a) { continue }
        $id = "$($a.principalId)".Trim().ToLowerInvariant(); if (-not $id) { continue }
        if ("$($a.directoryScopeId)".Trim() -and "$($a.directoryScopeId)".Trim() -ne '/') { continue }
        $raIds[$id] = $true
        $pr = Get-PimMakeEligibleObjValue $a 'principal'
        if ($pr) {
            $pu = "$(Get-PimMakeEligibleObjValue $pr 'userPrincipalName')".Trim(); if ($pu) { $upn[$id] = $pu }
            $pt = "$(Get-PimMakeEligibleObjValue $pr '@odata.type')".Trim(); if ($pt) { $kindOf[$id] = $pt }
            $pe = Get-PimMakeEligibleObjValue $pr 'accountEnabled'; if ($null -ne $pe) { $enOf[$id] = $pe }
        }
    }
    $standing = @{}; $seen = @{}
    foreach ($i in @($Instances)) {
        if ($null -eq $i) { continue }
        $id = "$($i.principalId)".Trim().ToLowerInvariant(); if (-not $id) { continue }
        if ("$($i.directoryScopeId)".Trim() -and "$($i.directoryScopeId)".Trim() -ne '/') { continue }
        $seen[$id] = $true
        if ("$($i.assignmentType)" -ne 'Activated') { $standing[$id] = $true }
    }
    foreach ($id in @($raIds.Keys)) { if (-not $seen.ContainsKey($id)) { $standing[$id] = $true } }
    $conv = @(@($Converting) | ForEach-Object { "$_".Trim().ToLowerInvariant() })
    $info = @{}; foreach ($k in @(@($PrincipalInfo.Keys))) { $info["$k".Trim().ToLowerInvariant()] = $PrincipalInfo[$k] }
    $n = 0; $unk = [System.Collections.Generic.List[string]]::new(); $notU = 0
    foreach ($id in @($standing.Keys | Sort-Object)) {
        if ($conv -contains $id) { continue }
        $pi = $info[$id]
        $u = "$(Get-PimMakeEligibleObjValue $pi 'upn')".Trim(); if (-not $u) { $u = "$($upn[$id])" }
        if (Test-PimMakeEligibleIsBreakGlass -PrincipalId $id -Upn $u -BreakGlass @($BreakGlass)) { continue }
        $kd = "$(Get-PimMakeEligibleObjValue $pi 'kind')".Trim(); if (-not $kd) { $kd = "$($kindOf[$id])" }
        $en = Get-PimMakeEligibleObjValue $pi 'enabled'; if ($null -eq $en -and $enOf.ContainsKey($id)) { $en = $enOf[$id] }
        switch (Get-PimMakeEligibleGaHolderUse -Kind $kd -Enabled $en) {
            'usable'  { $n++ }
            'unknown' { $unk.Add($id) }
            default   { $notU++ }
        }
    }
    if ($Detail) { return [pscustomobject]@{ usable = $n; unknown = $unk.Count; unknownIds = $unk.ToArray(); notUsable = $notU } }
    return $n
}

function Get-PimMakeEligibleGaGroupIds {
    <#
      PURE. Review 3.1.103 S2: the ids (lower case) of the principals that hold Global Administrator, not eligible, at the tenant in
      the STORED read -- a group among them passes Global Administrator to its members. -StoredGaRows as Get-PimMakeEligibleGaBatchRefusal.
    #>
    param([AllowNull()][object[]]$StoredGaRows = @())
    $ga = Get-PimMakeEligibleGlobalAdminRoleId
    return @(@($StoredGaRows) | Where-Object {
        $null -ne $_ -and (Get-PimMakeEligibleRowValue $_ 'type') -eq 'entra-role' -and (Get-PimMakeEligibleRowValue $_ 'roleDefinitionId').ToLowerInvariant().EndsWith($ga) -and
        ((Get-PimMakeEligibleRowValue $_ 'directoryScopeId') -in @('', '/')) -and (Get-PimMakeEligibleRowValue $_ 'state') -ne 'eligible' } |
        ForEach-Object { (Get-PimMakeEligibleRowValue $_ 'principalId').ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique)
}

function Get-PimMakeEligibleGaBatchRefusal {
    <#
      PURE. The same rule at STAGING in the Manager (Invardia ruling 2026-12-19 (2)), from the STORED read: the batch's Global
      Administrator rows (tenant scope) are refused when, after them, no standing Global Administrator besides the break-glass
      accounts would remain. -StoredGaRows = every stored ACTIVE Global Administrator row ($null = could not be read: the batch's
      Global Administrator rows are refused). Returns the ids of the refused rows -> reason.
      The stored read cannot tell a standing assignment from an activation, so it may let through what the engine then refuses
      (the engine counts LIVE at execution and decides); it never refuses less than it should because of that.
      Self-review 3.1.103 point 12 (SECURITY): only a USABLE holder remains -- an enabled user account (Get-PimMakeEligibleGaHolderUse):
      the kind from -PrincipalInfo (the stored directory: id -> @{ kind; enabled; upn }) or the row's principalKind, the enabled
      state from -PrincipalInfo only. A group, a disabled account or a holder not known does not count; when no usable one is
      established but some holder is not known, the rows are refused as "could not be established" (fail safe).
    #>
    param([object[]]$BatchRows = @(), [AllowNull()][object[]]$StoredGaRows, [string[]]$BreakGlass = @(), [string]$ReadError = '',
          [AllowNull()][hashtable]$PrincipalInfo = $null)
    $ga = Get-PimMakeEligibleGlobalAdminRoleId
    $isGa = { param($r) $rd = (Get-PimMakeEligibleRowValue $r 'roleDefinitionId').ToLowerInvariant(); $ds = Get-PimMakeEligibleRowValue $r 'directoryScopeId'
              (Get-PimMakeEligibleRowValue $r 'type') -eq 'entra-role' -and $rd.EndsWith($ga) -and (-not $ds -or $ds -eq '/') }
    # review 3.1.103 S2: a PIM for Groups MEMBER row of a group that holds Global Administrator (a stored, not eligible Global
    # Administrator row at the tenant whose principal is that group) takes it from the member: counted like a Global Administrator row
    $isGrp = { param($r) (Get-PimMakeEligibleRowValue $r 'type') -eq 'pim-for-groups' -and (Get-PimMakeEligibleRowValue $r 'groupId') -and
               ((Get-PimMakeEligibleRowValue $r 'accessId') -eq '' -or (Get-PimMakeEligibleRowValue $r 'accessId') -ieq 'member') }
    $mine = @(@($BatchRows) | Where-Object { $null -ne $_ -and (& $isGa $_) })
    $grp = @(@($BatchRows) | Where-Object { $null -ne $_ -and (& $isGrp $_) })
    $out = @{}
    if (-not $mine.Count -and -not $grp.Count) { return $out }
    if ($null -eq $StoredGaRows -or "$ReadError".Trim()) {
        $rw = $(if ("$ReadError".Trim()) { $ReadError } else { 'not read' })
        foreach ($r in $mine) { $out["$(Get-PimMakeEligibleRowValue $r 'id')"] = "Whether a standing Global Administrator would remain could not be read ($rw). Nothing was staged for it." }
        foreach ($r in $grp) { $out["$(Get-PimMakeEligibleRowValue $r 'id')"] = "Whether this group holds Global Administrator could not be read ($rw). Nothing was staged for it." }
        return $out
    }
    $gaGroups = Get-PimMakeEligibleGaGroupIds -StoredGaRows $StoredGaRows
    $mine = @($mine) + @($grp | Where-Object { $gaGroups -contains (Get-PimMakeEligibleRowValue $_ 'groupId').ToLowerInvariant() })
    if (-not $mine.Count) { return $out }
    $conv = @($mine | ForEach-Object { (Get-PimMakeEligibleRowValue $_ 'principalId').ToLowerInvariant() })
    $info = @{}; if ($PrincipalInfo) { foreach ($k in @(@($PrincipalInfo.Keys))) { $info["$k".Trim().ToLowerInvariant()] = $PrincipalInfo[$k] } }
    $left = @{}; $unknown = @{}
    foreach ($s in @($StoredGaRows)) {
        if ($null -eq $s -or -not (& $isGa $s)) { continue }
        if ((Get-PimMakeEligibleRowValue $s 'state') -eq 'eligible') { continue }
        $id = (Get-PimMakeEligibleRowValue $s 'principalId').ToLowerInvariant(); if (-not $id -or $conv -contains $id) { continue }
        $pi = $info[$id]
        $u = Get-PimMakeEligibleRowValue $s 'principalUpn'; if (-not $u -and (Get-PimMakeEligibleRowValue $s 'principal') -match '@') { $u = Get-PimMakeEligibleRowValue $s 'principal' }
        $pu = "$(Get-PimMakeEligibleObjValue $pi 'upn')".Trim()
        if ((Test-PimMakeEligibleIsBreakGlass -PrincipalId $id -Upn $u -BreakGlass @($BreakGlass)) -or ($pu -and (Test-PimMakeEligibleIsBreakGlass -Upn $pu -BreakGlass @($BreakGlass)))) { continue }
        $kd = "$(Get-PimMakeEligibleObjValue $pi 'kind')".Trim(); if (-not $kd) { $kd = Get-PimMakeEligibleRowValue $s 'principalKind' }
        switch (Get-PimMakeEligibleGaHolderUse -Kind $kd -Enabled (Get-PimMakeEligibleObjValue $pi 'enabled')) {
            'usable'  { $left[$id] = $true }
            'unknown' { $unknown[$id] = $true }
        }
    }
    if ($left.Count -ge 1) { return $out }
    if ($unknown.Count -ge 1) {
        foreach ($r in $mine) { $out["$(Get-PimMakeEligibleRowValue $r 'id')"] = "Whether a usable standing Global Administrator (an enabled user account that is not a break-glass account) would remain could not be established. Nothing was staged for it." }
        return $out
    }
    foreach ($r in $mine) { $out["$(Get-PimMakeEligibleRowValue $r 'id')"] = 'This would leave no standing Global Administrator besides the break-glass accounts. Leave at least one of them out.' }
    return $out
}

function Get-PimMakeEligiblePreviewKey {
    <#
      PURE. Invardia ruling 2026-12-19 (1): the binding of a preview. SHA-256 over the person, the sorted identities of the rows
      the preview would stage and the length. The preview answers it; a commit or an approval request must send it back and is
      refused when the rows (or the length, or the person) are not exactly those of the preview. Nothing is written at preview.
    #>
    param([object[]]$Rows = @(), [string]$Length = '', [string]$Identity = '')
    $ids = @(@($Rows) | Where-Object { $null -ne $_ } | ForEach-Object { Get-PimMakeEligibleRowIdentity -Row $_ } | Sort-Object -Unique)
    $text = "make-eligible-preview`n$("$Identity".Trim().ToLowerInvariant())`n$(ConvertTo-PimMakeEligibleLength $Length)`n" + ($ids -join "`n")
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($text)) } finally { $sha.Dispose() }
    return (-join ($hash | ForEach-Object { $_.ToString('x2') }))
}

function Get-PimMakeEligiblePlan {
    <#
      PURE. The plan of ONE request.
        -Rows        the rows the page sent
        -Marks       aligned with -Rows: the server's managed mark per row (Get-PimRevauditManagedMark: state managed |
                     not-managed | unknown | mismatch, why, stored = the STORED row). Only 'not-managed' rows are made
                     eligible, and from the STORED row (never from what the page sent beyond the ids).
        -BreakGlass  the break-glass identifiers (Get-PimBreakGlassIdentifiers); '<break-glass-list-unreadable>' = every
                     row is held as break-glass (fail safe). -BreakGlassTest: the predicate (Test-PimRowIsBreakGlass).
        -Threshold   the bulk limit (more = a SuperAdmin's approval and a typed count).
      Returns @{ toConvert (rows: @{ id; row; payload; key; item }); count; refused; skipped; threshold; confirmRequired;
                 confirmSatisfied; approvalRequired; approvalTarget; length; lengthLabel; items }.
    #>
    #   -CheckGlobalAdmin + -StoredGaRows / -GaReadError: Invardia ruling (2) at staging (Get-PimMakeEligibleGaBatchRefusal).
    #   -Identity: the person; the plan's previewKey binds it (ruling (1), Get-PimMakeEligiblePreviewKey).
    param([object[]]$Rows = @(), [object[]]$Marks = @(), [string[]]$BreakGlass = @(), [scriptblock]$BreakGlassTest = $null,
          [int]$Threshold = 5, [string]$Length = '', [Nullable[int]]$ConfirmCount = $null,
          [switch]$CheckGlobalAdmin, [AllowNull()][object[]]$StoredGaRows = $null, [string]$GaReadError = '', [string]$Identity = '',
          [AllowNull()][hashtable]$GaPrincipalInfo = $null)   # self-review 3.1.103 point 12: id -> @{ kind; enabled; upn } (the stored directory)
    $len = ConvertTo-PimMakeEligibleLength $Length; if (-not $len) { $len = Get-PimMakeEligibleDefaultLength }
    $conv = [System.Collections.Generic.List[object]]::new()
    $ref = [System.Collections.Generic.List[object]]::new()
    $skip = [System.Collections.Generic.List[object]]::new()
    $seen = @{}
    $rowList = @($Rows)
    for ($i = 0; $i -lt $rowList.Count; $i++) {
        $r = $rowList[$i]
        if ($null -eq $r) { continue }
        $lab = [ordered]@{ id = (Get-PimMakeEligibleRowValue $r 'id'); principal = (Get-PimMakeEligibleRowValue $r 'principal'); type = (Get-PimMakeEligibleRowValue $r 'type') }
        $why = Get-PimMakeEligibleRowRefusal -Row $r
        if ($why) { $ref.Add(([ordered]@{ id = $lab.id; principal = $lab.principal; type = $lab.type; code = $why.code; reason = $why.reason })); continue }
        $m = if ($i -lt @($Marks).Count) { @($Marks)[$i] } else { $null }
        $state = if ($m) { "$($m.state)" } else { 'unknown' }
        if ($state -eq 'managed') { $ref.Add(([ordered]@{ id = $lab.id; principal = $lab.principal; type = $lab.type; code = 'managed'; reason = 'PIM Manager defines this assignment. Change its line to Eligible instead.' })); continue }
        if ($state -ne 'not-managed') {
            $mw = if ($m -and "$($m.why)".Trim()) { "$($m.why)" } else { 'the mark could not be established' }
            $ref.Add(([ordered]@{ id = $lab.id; principal = $lab.principal; type = $lab.type; code = $(if ($state -eq 'mismatch') { 'mismatch' } else { 'managed-unknown' }); reason = "Whether PIM Manager defines this assignment is not known ($mw). Nothing was staged for it." }))
            continue
        }
        $stored = if ($m -and $null -ne $m.stored) { $m.stored } else { $null }
        if ($null -eq $stored) { $ref.Add(([ordered]@{ id = $lab.id; principal = $lab.principal; type = $lab.type; code = 'not-stored'; reason = 'This assignment is not in the stored read of the tenant. Refresh, then try again.' })); continue }
        # the STORED row decides, with the page's id carried along (state / kind as the stored read says)
        $why2 = Get-PimMakeEligibleRowRefusal -Row $stored
        if ($why2) { $ref.Add(([ordered]@{ id = $lab.id; principal = $lab.principal; type = $lab.type; code = $why2.code; reason = $why2.reason })); continue }
        $bgHit = $false
        if ($BreakGlassTest) { try { $bgHit = [bool](& $BreakGlassTest $stored @($BreakGlass)) -or [bool](& $BreakGlassTest $r @($BreakGlass)) } catch { $bgHit = $true } }
        elseif (@($BreakGlass) -contains '<break-glass-list-unreadable>') { $bgHit = $true }
        if ($bgHit) { $skip.Add(([ordered]@{ id = $lab.id; principal = $lab.principal; type = $lab.type; reason = 'break-glass account (protected)' })); continue }
        $key = Get-PimMakeEligibleQueueKey -Row $stored
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $conv.Add(([pscustomobject]@{ id = $lab.id; row = $stored; key = $key; item = (Get-PimMakeEligibleItemText -Row $stored)
                                       payload = (New-PimMakeEligiblePayload -Row $stored -Length $len -SourceRowId $lab.id) }))
    }
    if ($CheckGlobalAdmin) {
        $batch = [System.Collections.Generic.List[object]]::new()
        foreach ($c in $conv) { $batch.Add(([pscustomobject]@{ id = $c.id; type = (Get-PimMakeEligibleRowValue $c.row 'type'); principalId = (Get-PimMakeEligibleRowValue $c.row 'principalId')
                                                               roleDefinitionId = (Get-PimMakeEligibleRowValue $c.row 'roleDefinitionId'); directoryScopeId = (Get-PimMakeEligibleRowValue $c.row 'directoryScopeId')
                                                               groupId = (Get-PimMakeEligibleRowValue $c.row 'groupId'); accessId = (Get-PimMakeEligibleRowValue $c.row 'accessId') })) }
        $gaRef = Get-PimMakeEligibleGaBatchRefusal -BatchRows $batch.ToArray() -StoredGaRows $StoredGaRows -BreakGlass @($BreakGlass) -ReadError $GaReadError -PrincipalInfo $GaPrincipalInfo
        if ($gaRef.Count) {
            $keep = [System.Collections.Generic.List[object]]::new()
            foreach ($c in $conv) {
                if ($gaRef.ContainsKey("$($c.id)")) { $ref.Add(([ordered]@{ id = $c.id; principal = (Get-PimMakeEligibleRowValue $c.row 'principal'); type = (Get-PimMakeEligibleRowValue $c.row 'type'); code = 'last-global-admin'; reason = $gaRef["$($c.id)"] })) }
                else { $keep.Add($c) }
            }
            $conv = $keep
        }
        # review 3.1.103 S2 + S3: a member entry of a group that holds Global Administrator says so in its payload -- the engine
        # counts it among the other Global Administrator changes of this install
        if ($null -ne $StoredGaRows -and -not "$GaReadError".Trim()) {
            $gaGroups = Get-PimMakeEligibleGaGroupIds -StoredGaRows $StoredGaRows
            foreach ($c in $conv) {
                if ((Get-PimMakeEligibleRowValue $c.row 'type') -ne 'pim-for-groups') { continue }
                if ("$($c.payload['accessId'])" -ine 'member') { continue }
                if ($gaGroups -contains "$($c.payload['groupId'])".ToLowerInvariant()) { $c.payload['groupHoldsGlobalAdmin'] = $true }
            }
        }
    }
    $n = $conv.Count
    $over = ($n -gt $Threshold)
    $okCount = if (-not $over) { $true } elseif ($null -eq $ConfirmCount) { $false } else { [int]$ConfirmCount -eq $n }
    $rowsForTarget = [System.Collections.Generic.List[object]]::new()
    foreach ($c in $conv) { $rowsForTarget.Add($c.row) }
    return [pscustomobject]@{
        toConvert        = $conv.ToArray()
        count            = $n
        refused          = $ref.ToArray()
        skipped          = $skip.ToArray()
        threshold        = $Threshold
        confirmRequired  = $over
        confirmSatisfied = $okCount
        approvalRequired = $over
        approvalTarget   = $(if ($n) { Get-PimMakeEligibleApprovalTarget -Rows $rowsForTarget.ToArray() -Length $len } else { '' })
        length           = $len
        lengthLabel      = "$((Get-PimMakeEligibleLengths)[$len])"
        items            = @(foreach ($c in $conv) { $c.item })
        previewKey       = $(if ($n) { Get-PimMakeEligiblePreviewKey -Rows $rowsForTarget.ToArray() -Length $len -Identity $Identity } else { '' })
    }
}

# ---------------------------------------------------------------------------------------------------------------------
# ENGINE
# ---------------------------------------------------------------------------------------------------------------------
function Get-PimMakeEligibleArmItems {
    # An ARM list answer -> its items (value, or the answer itself). $null stays $null.
    param([AllowNull()][object]$Answer)
    if ($null -eq $Answer) { return @() }
    if ($Answer.PSObject.Properties['value']) { return @($Answer.value | Where-Object { $null -ne $_ }) }
    return @(@($Answer) | Where-Object { $null -ne $_ })
}

function Get-PimMakeEligibleCreateErrorKind {
    <# PURE. What a refused eligible request means: exists | policy | denied | other. #>
    param([AllowEmptyString()][string]$Message)
    $m = "$Message"
    if ($m -match '(?i)RoleAssignmentExists|RoleEligibilityScheduleExists|already exists|ScheduleExists') { return 'exists' }
    if ($m -match '(?i)ExpirationRule|PolicyValidation|RoleAssignmentRequestPolicyValidationFailed|exceeds the maximum|duration.*not allowed|permanent.*not allowed') { return 'policy' }
    if ($m -match '(?i)\b403\b|AuthorizationFailed|Authorization_RequestDenied|Forbidden|InsufficientPermissions|does not have authorization') { return 'denied' }
    return 'other'
}

function Get-PimMakeEligibleManagedIdentity {
    <#
      PURE. The identity of the assignment a 'make-eligible' payload names, in EXACTLY the form of the engine's managed list
      (ConvertTo-PimManagedIdentity, PIM-ActiveAssignments.ps1 -- copied here so the queue drain needs no other file; the test
      ME26 proves the two agree):  g|principal|group|access   r|principal|roleGuid|directoryScope   a|principal|roleGuid|azureScope
      '' when a part is missing.
    #>
    param([AllowNull()][object]$Payload)
    $v = { param($n) Get-PimMakeEligibleRowValue -Row $Payload -Name $n }
    $p = (& $v 'principalId').ToLowerInvariant(); if (-not $p) { return '' }
    $guid = { param($x) $s = "$x".Trim().TrimEnd('/'); if ($s -match '([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$') { $Matches[1].ToLowerInvariant() } else { $s.ToLowerInvariant() } }
    switch ((& $v 'kind').ToLowerInvariant()) {
        'pim-for-groups' { $g = (& $v 'groupId').ToLowerInvariant(); if (-not $g) { return '' }; $a = (& $v 'accessId').ToLowerInvariant(); if (-not $a) { $a = 'member' }; return "g|$p|$g|$a" }
        'entra-role'     { $r = & $guid (& $v 'roleDefinitionId'); if (-not $r) { return '' }; $s = (& $v 'directoryScopeId').ToLowerInvariant(); if (-not $s) { $s = '/' }; return "r|$p|$r|$s" }
        'azure-rbac'     { $r = & $guid (& $v 'roleDefinitionId'); $s = (& $v 'scope').TrimEnd('/').ToLowerInvariant(); if (-not $r -or -not $s) { return '' }; return "a|$p|$r|$s" }
    }
    return ''
}

function Get-PimMakeEligibleDefinedRefusal {
    <#
      PURE. The EXECUTION-time check that PIM does NOT define the assignment (the coordinator's open point 3, 2026-12-19): the
      engine's own managed list (pim.TenantCache 'managed-live': the live assignments its converge matched to a definition).
        -List       the list as read ({ complete; computedUtc; identities[] }); $null = never stored
        -ReadError  the read failed (its message)
      Returns $null when the row may go on, else @{ terminal; reason }. FAIL CLOSED: a list that could not be read, is not
      stored or is not complete refuses the row (retried -- it can become readable); a row in the list, or one whose identity
      cannot be formed, is refused for good. Nothing is changed on any refusal.
    #>
    param([AllowNull()][object]$Payload, [AllowNull()][object]$List, [string]$ReadError = '')
    $no = { param($t, $r) [pscustomobject]@{ terminal = [bool]$t; reason = $r } }
    $id = Get-PimMakeEligibleManagedIdentity -Payload $Payload
    if (-not $id) { return (& $no $true 'the entry does not carry the ids that identify the assignment, so whether PIM defines it cannot be checked -- nothing was changed') }
    if ("$ReadError".Trim()) { return (& $no $false "whether PIM Manager defines this assignment could not be read ($((("$ReadError") -split "`n")[0])) -- nothing was changed; retried") }
    if ($null -eq $List) { return (& $no $false "the engine's list of the assignments PIM Manager defines is not stored yet -- nothing was changed; retried") }
    $ids = @(@($List.identities) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    if ($ids -contains $id) { return (& $no $true 'PIM Manager defines this assignment now. Change its line to Eligible instead. Nothing was changed.') }
    if ("$($List.complete)" -notmatch '^(?i)true$') { return (& $no $false "the engine's last list of the assignments PIM Manager defines is not complete, so it cannot prove that PIM does not define this one -- nothing was changed; retried") }
    return $null
}

function Get-PimMakeEligibleCreatedId {
    <#
      PURE. Self-review 3.1.103 point 13: the id of what a schedule request created, from its answer: Graph targetScheduleId
      (roleEligibility / roleAssignment / group requests), ARM properties.targetRoleEligibilityScheduleId /
      targetRoleAssignmentScheduleId (the last path part), else the request's own id / name. '' when the answer has none.
    #>
    param([AllowNull()][object]$Response)
    $r = @($Response | Where-Object { $null -ne $_ })[0]
    if ($null -eq $r) { return '' }
    $pr = Get-PimMakeEligibleObjValue $r 'properties'
    foreach ($c in @((Get-PimMakeEligibleObjValue $r 'targetScheduleId'), (Get-PimMakeEligibleObjValue $pr 'targetRoleEligibilityScheduleId'),
                     (Get-PimMakeEligibleObjValue $pr 'targetRoleAssignmentScheduleId'), (Get-PimMakeEligibleObjValue $r 'name'), (Get-PimMakeEligibleObjValue $r 'id'))) {
        $t = "$c".Trim().TrimEnd('/'); if ($t) { return ($t.Substring($t.LastIndexOf('/') + 1)).ToLowerInvariant() }
    }
    return ''
}

function Get-PimMakeEligibleActionState {
    <#
      PURE. Self-review 3.1.103 point 13: what an EARLIER try of this queue entry recorded about itself (payload.meState, saved
      through -SaveState before its read-back) -> @{ createdEligible; eligibleId; createdActive; activeId; end } (all empty when none).
      Review 3.1.103 D1: also previousEnd / previousEndRead (the standing access's end as the LIVE read had it at execution, ''
      = no end; previousEndRead = it WAS read) and removeIssued (the standing access's removal was asked for, after the read-back).
    #>
    param([AllowNull()][object]$Payload)
    $s = Get-PimMakeEligibleObjValue $Payload 'meState'
    if ($s -is [string] -and "$s".Trim()) { try { $s = $s | ConvertFrom-Json } catch { $s = $null } }
    $t = { param($n) "$(Get-PimMakeEligibleObjValue $s $n)".Trim() }
    return [pscustomobject]@{ createdEligible = ((& $t 'createdEligible') -match '^(?i)true$'); eligibleId = (& $t 'eligibleId').ToLowerInvariant()
                              createdActive = ((& $t 'createdActive') -match '^(?i)true$'); activeId = (& $t 'activeId').ToLowerInvariant(); end = (& $t 'end')
                              previousEndRead = ((& $t 'previousEndRead') -match '^(?i)true$'); previousEnd = (ConvertTo-PimMakeEligibleUtcText (Get-PimMakeEligibleObjValue $s 'previousEnd'))
                              removeIssued = ((& $t 'removeIssued') -match '^(?i)true$') }
}

function Test-PimMakeEligibleDirectStanding {
    <#
      PURE. Review 3.1.103 S1: is ONE live assignment instance a DIRECT, STANDING one -- memberType Direct (not through a group,
      not inherited from a scope above) and assignmentType Assigned (not an activation)? Graph (Entra roles, groups) or ARM
      (properties). A field not sent = not established = $false (fail closed).
    #>
    param([AllowNull()][object]$Item)
    if ($null -eq $Item) { return $false }
    $pr = Get-PimMakeEligibleObjValue $Item 'properties'
    $mt = "$(Get-PimMakeEligibleObjValue $Item 'memberType')".Trim(); if (-not $mt -and $pr) { $mt = "$(Get-PimMakeEligibleObjValue $pr 'memberType')".Trim() }
    $at = "$(Get-PimMakeEligibleObjValue $Item 'assignmentType')".Trim(); if (-not $at -and $pr) { $at = "$(Get-PimMakeEligibleObjValue $pr 'assignmentType')".Trim() }
    return ($mt -ieq 'Direct' -and $at -ieq 'Assigned')
}

function Get-PimMakeEligibleStandingEnd {
    <#
      PURE. Review 3.1.103 D1: the END of the standing access, from the live instances that are converted (endDateTime, Graph; or
      properties.endDateTime, ARM) -> @{ read; end }. end = 'yyyy-MM-ddTHH:mm:ssZ', '' = no end (none sent, or one of them has
      none: the latest wins). read = $false when there is no instance or an end was sent that cannot be read -- never "no end"
      from an unknown.
    #>
    param([object[]]$Items = @())
    $list = @(@($Items) | Where-Object { $null -ne $_ })
    if (-not $list.Count) { return [pscustomobject]@{ read = $false; end = '' } }
    $latest = $null
    foreach ($it in $list) {
        $pr = Get-PimMakeEligibleObjValue $it 'properties'
        $raw = Get-PimMakeEligibleObjValue $it 'endDateTime'; if ($null -eq $raw -and $pr) { $raw = Get-PimMakeEligibleObjValue $pr 'endDateTime' }
        if ($null -eq $raw -or "$raw".Trim() -eq '') { return [pscustomobject]@{ read = $true; end = '' } }
        $txt = ConvertTo-PimMakeEligibleUtcText $raw
        if (-not $txt) { return [pscustomobject]@{ read = $false; end = '' } }
        $d = ConvertTo-PimMakeEligibleUtcDate $txt
        if ($null -eq $latest -or $d -gt $latest) { $latest = $d }
    }
    return [pscustomobject]@{ read = $true; end = $latest.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
}

function Get-PimMakeEligibleScheduleWindow {
    <#
      PURE. Review 3.1.103 D3: the start and the end of ONE eligible schedule -> @{ start; end; endKnown } (UTC [datetime]; start
      $null = not sent; end $null with endKnown = no end). Graph: startDateTime / endDateTime, or scheduleInfo.startDateTime +
      scheduleInfo.expiration (noExpiration | afterDateTime endDateTime | afterDuration duration); ARM: properties.startDateTime /
      endDateTime (an ARM schedule with no end sends none). An end that is sent but cannot be read: endKnown = $false.
    #>
    param([AllowNull()][object]$Item)
    $pr = Get-PimMakeEligibleObjValue $Item 'properties'
    $si = Get-PimMakeEligibleObjValue $Item 'scheduleInfo'
    $ex = Get-PimMakeEligibleObjValue $si 'expiration'
    $startRaw = Get-PimMakeEligibleObjValue $Item 'startDateTime'
    if ($null -eq $startRaw -and $si) { $startRaw = Get-PimMakeEligibleObjValue $si 'startDateTime' }
    if ($null -eq $startRaw -and $pr) { $startRaw = Get-PimMakeEligibleObjValue $pr 'startDateTime' }
    $start = ConvertTo-PimMakeEligibleUtcDate $startRaw
    $endRaw = Get-PimMakeEligibleObjValue $Item 'endDateTime'
    if ($null -eq $endRaw -and $ex) { $endRaw = Get-PimMakeEligibleObjValue $ex 'endDateTime' }
    if ($null -eq $endRaw -and $pr) { $endRaw = Get-PimMakeEligibleObjValue $pr 'endDateTime' }
    if ($null -ne $endRaw -and "$endRaw".Trim()) {
        $end = ConvertTo-PimMakeEligibleUtcDate $endRaw
        return [pscustomobject]@{ start = $start; end = $end; endKnown = ($null -ne $end) }
    }
    $et = "$(Get-PimMakeEligibleObjValue $ex 'type')".Trim()
    if ($et -ieq 'afterDuration') {
        $du = "$(Get-PimMakeEligibleObjValue $ex 'duration')".Trim(); $end = $null
        if ($start -and $du) { try { $end = $start.Add([System.Xml.XmlConvert]::ToTimeSpan($du)) } catch { $end = $null } }
        return [pscustomobject]@{ start = $start; end = $end; endKnown = ($null -ne $end) }
    }
    return [pscustomobject]@{ start = $start; end = $null; endKnown = $true }
}

function Test-PimMakeEligibleEligibleCovers {
    <#
      PURE. Review 3.1.103 D3: does an eligible schedule that is there already give at least what the chosen length gives? Only
      when it is ACTIVE NOW (start <= now) and it ends no earlier than the chosen length would (or has no end; for 'No end date'
      only one with no end). 15 minutes of slack either way (the clocks of the request and of the read). Else a new one is made.
    #>
    param([AllowNull()][object]$Item, [Parameter(Mandatory)][string]$Length, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($null -eq $Item) { return $false }
    $len = ConvertTo-PimMakeEligibleLength $Length; if (-not $len) { return $false }
    $now = $NowUtc.ToUniversalTime(); $slack = [TimeSpan]::FromMinutes(15)
    $w = Get-PimMakeEligibleScheduleWindow -Item $Item
    if ($w.start -and $w.start -gt $now.Add($slack)) { return $false }
    if (-not $w.endKnown) { return $false }
    if ($null -eq $w.end) { return $true }
    if ($len -eq 'none') { return $false }
    $want = $now.Add([System.Xml.XmlConvert]::ToTimeSpan($len))
    return ($w.end -ge $want.Subtract($slack))
}

function Get-PimMakeEligibleOtherGaPrincipals {
    <#
      PURE. Review 3.1.103 S3: the principals that OTHER make-eligible entries of this install are taking out of standing Global
      Administrator -- an Entra Global Administrator entry at the tenant, or a PIM for Groups member entry whose group held Global
      Administrator at staging (payload.groupHoldsGlobalAdmin) -- that are pending / committed / applying, or applied in the last
      hour (-NowUtc). -Entries: rows of pim.ChangeQueue (status, payload as JSON text or object, appliedUtc). Lower-case ids, once.
    #>
    param([object[]]$Entries = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    $ga = Get-PimMakeEligibleGlobalAdminRoleId
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($e in @($Entries)) {
        if ($null -eq $e) { continue }
        $st = "$(Get-PimMakeEligibleObjValue $e 'status')".Trim().ToLowerInvariant()
        if ($st -eq 'applied') {
            $at = ConvertTo-PimMakeEligibleUtcDate (Get-PimMakeEligibleObjValue $e 'appliedUtc')
            if ($null -eq $at -or ($NowUtc.ToUniversalTime() - $at).TotalMinutes -gt 60) { continue }
        } elseif ($st -notin @('pending', 'committed', 'applying')) { continue }
        $p = Get-PimMakeEligibleObjValue $e 'payload'; if ($p -is [string]) { try { $p = $p | ConvertFrom-Json } catch { $p = $null } }
        if ((Get-PimMakeEligibleRowValue $p 'type') -ne 'make-eligible') { continue }
        $k = (Get-PimMakeEligibleRowValue $p 'kind').ToLowerInvariant()
        $rd = (Get-PimMakeEligibleRowValue $p 'roleDefinitionId').ToLowerInvariant(); $ds = Get-PimMakeEligibleRowValue $p 'directoryScopeId'
        $hit = ($k -eq 'entra-role' -and $rd.EndsWith($ga) -and (-not $ds -or $ds -eq '/')) -or
               ($k -eq 'pim-for-groups' -and (Get-PimMakeEligibleRowValue $p 'groupHoldsGlobalAdmin') -match '^(?i)true$' -and ((Get-PimMakeEligibleRowValue $p 'accessId') -eq '' -or (Get-PimMakeEligibleRowValue $p 'accessId') -ieq 'member'))
        if (-not $hit) { continue }
        $id = (Get-PimMakeEligibleRowValue $p 'principalId').ToLowerInvariant()
        if ($id -and -not $out.Contains($id)) { $out.Add($id) }
    }
    return $out.ToArray()
}

function Test-PimMakeEligibleOwnActive {
    <#
      PURE. Self-review 3.1.103 point 13 (a): is the standing access the undo finds at a retry the one an EARLIER try of this undo
      made? Only when that try recorded it (-State.createdActive), and an item (already filtered by principal, role and scope)
      has the same end date as the undo gives back (-EndText; '' = no end) and -- where both are known -- the recorded schedule id.
    #>
    param([object[]]$Items = @(), [Parameter(Mandatory)][object]$State, [string]$EndText = '')
    if (-not $State.createdActive) { return $false }
    $want = ConvertTo-PimMakeEligibleUtcText $EndText
    foreach ($it in @($Items)) {
        if ($null -eq $it) { continue }
        $pr = Get-PimMakeEligibleObjValue $it 'properties'
        $endRaw = Get-PimMakeEligibleObjValue $it 'endDateTime'; if ($null -eq $endRaw -and $pr) { $endRaw = Get-PimMakeEligibleObjValue $pr 'endDateTime' }
        $have = ConvertTo-PimMakeEligibleUtcText $endRaw
        if ($have -ne $want) { continue }
        $sid = ''
        foreach ($c in @((Get-PimMakeEligibleObjValue $it 'roleAssignmentScheduleId'), (Get-PimMakeEligibleObjValue $it 'assignmentScheduleId'), (Get-PimMakeEligibleObjValue $pr 'roleAssignmentScheduleId'))) {
            $x = "$c".Trim().TrimEnd('/'); if ($x) { $sid = $x.Substring($x.LastIndexOf('/') + 1).ToLowerInvariant(); break }
        }
        if ($State.activeId -and $sid -and $sid -ne $State.activeId) { continue }
        return $true
    }
    return $false
}

function Save-PimMakeEligibleActionState {
    <#
      Self-review 3.1.103 point 13: what the queue's -SaveState does -- writes -State into THIS entry's payload as meState
      (pim.ChangeQueue, only while the drain holds it: Status 'applying'). -Exec: TEST seam param($cs, $sql, $params) (default
      Invoke-PimSqlNonQuery). N2/N5 (3.1.103 review nits, fixed 3.1.104): a record that is NOT written THROWS -- no store, no or a
      bad entry id, no state, no SQL writer, or no row changed (the entry is not 'applying') -- so the caller's D1 guard keeps the
      standing access (retried) instead of removing it unrecorded. Before, these cases returned $false and the removal went on.
    #>
    param([string]$ConnectionString = '', [string]$EntryId = '', [AllowNull()][object]$State, [scriptblock]$Exec = $null)
    $cs = "$ConnectionString".Trim(); $gid = [guid]::Empty
    if (-not $cs) { throw 'the change could not be recorded: no store connection' }
    if ($null -eq $State) { throw 'the change could not be recorded: no state to record' }
    if (-not [guid]::TryParse("$EntryId".Trim(), [ref]$gid)) { throw "the change could not be recorded: the queue entry id '$EntryId' is not valid" }
    $sql = "UPDATE pim.ChangeQueue SET Payload = JSON_MODIFY(Payload, '$.meState', JSON_QUERY(@j)) WHERE Id = @id AND Status = 'applying' AND ISJSON(Payload) = 1;"
    $prm = @{ id = $gid; j = (ConvertTo-Json -InputObject $State -Compress -Depth 4) }
    if ($Exec) { $n = & $Exec $cs $sql $prm }
    elseif (-not (Get-Command Invoke-PimSqlNonQuery -ErrorAction SilentlyContinue)) { throw 'the change could not be recorded: no SQL writer in this process' }
    else { $n = Invoke-PimSqlNonQuery -ConnectionString $cs -Sql $sql -Parameters $prm }
    # a row count that says 0 = the entry is not this drain's 'applying' one (or its payload is no JSON): nothing was recorded
    if ($null -ne $n -and "$(@($n)[-1])" -match '^\d+$' -and [int]"$(@($n)[-1])" -eq 0) { throw 'the change could not be recorded: the queue entry is not being applied (no row changed)' }
    return $true
}

function Invoke-PimQueueMakeEligible {
    <#
      The ENGINE half of one 'make-eligible' entry, as the engine's own identity. Returns the queue's
      @{ ok; terminal; verification; detail }. Every refusal comes BEFORE the first write.
        -SaveState    param($State) -> records @{ createdEligible; eligibleId; createdUtc } in THIS queue entry (payload.meState)
                      right after the eligible request is made, BEFORE its read-back (self-review 3.1.103 point 13 (b)): a retry
                      that finds the eligible assignment then knows THIS action made it ("applied" with that id; the undo removes it).
        -Graph        param($Method, $Path, $Body, $All)  (the queue's invoker shape)
        -Arm          param($Method, $Path, $Body, $All)
        -RemoveActive param($RevokePayload) -> the queue's result of the ACTIVE revoke (Invoke-PimQueueAction with a
                      synthetic '<kind>-revoke' entry: the same paths, guards and read-back as Revoke).
        -IsProtectedGroup param($GroupId) -> $true for the install's SQL admin group (default Test-PimQueueProtectedSqlAdminGroup)
        -ReadBackDelaySec / -ReadBackTries: test seams.
        -ManagedLive  { } -> the engine's managed list as stored (pim.TenantCache 'managed-live'); throws when it cannot be read.
                      Default: read from -ConnectionString (else the process's store). Point 3: checked BEFORE any directory call.
        -BreakGlassAccounts { } -> the break-glass list (ids / UPNs); throws when it cannot be read. Default: the SQL list.
        -OtherConverting { } -> review 3.1.103 S3: the queue entries of this install (pim.ChangeQueue rows: status, payload,
                      appliedUtc) that may take OTHER principals out of standing Global Administrator; throws when they cannot be
                      read. Default: read from -ConnectionString (else the process's store). Read only for a Global Administrator check.
      Review 3.1.103 S1: the live read of the standing access FAILS CLOSED (unreadable = refused, retried, nothing written), and
      nothing is created unless the principal holds the role DIRECTLY and STANDING at the entry's scope now ("nothing to convert").
      D1: the end of that standing access is read here and recorded (meState previousEnd / previousEndRead) for the undo.
    #>
    param([Parameter(Mandatory)][object]$Payload, [string]$Justification = '',
          [Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][scriptblock]$Arm,
          [Parameter(Mandatory)][scriptblock]$RemoveActive, [scriptblock]$IsProtectedGroup = $null,
          [scriptblock]$ManagedLive = $null, [scriptblock]$BreakGlassAccounts = $null, [string]$ConnectionString = '',
          [int]$ReadBackDelaySec = 5, [int]$ReadBackTries = 4, [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$SaveState = $null,
          [scriptblock]$OtherConverting = $null)
    $v = { param($n) Get-PimMakeEligibleRowValue -Row $Payload -Name $n }
    $no = { param($why, $term, $ver) [pscustomobject]@{ ok = $false; terminal = [bool]$term; verification = $(if ($ver) { $ver } else { 'none' }); detail = "make-eligible: $why" } }
    $kind = (& $v 'kind').ToLowerInvariant()
    $prin = & $v 'principalId'
    $len = ConvertTo-PimMakeEligibleLength (& $v 'length')
    $label = if (& $v 'principal') { & $v 'principal' } else { $prin }
    $just = if ("$Justification".Trim()) { "$Justification".Trim() } else { 'made eligible via PIM Manager' }
    if ($kind -notin @('entra-role', 'azure-rbac', 'pim-for-groups')) { return (& $no "unknown kind '$kind' -- nothing was changed" $true) }
    if (-not $prin) { return (& $no 'the entry names no principal -- nothing was changed' $true) }
    if (-not $len) { return (& $no "the entry names no valid length ('$(& $v 'length')') -- nothing was changed" $true) }
    $notFound = { param($m) "$m" -match '(?i)Request_ResourceNotFound|ResourceNotFound|\b404\b|does not exist' }

    # 0. (coordinator 2026-12-19, open point 3) PIM must NOT define the assignment -- checked again at EXECUTION against the
    #    engine's own managed list. Not readable / not stored / not complete = refused (retried); defined = refused for good.
    $mlList = $null; $mlErr = ''
    try {
        if ($ManagedLive) { $mlList = & $ManagedLive }
        else {
            $cs = "$ConnectionString".Trim()
            if (-not $cs -and (Get-Command Resolve-PimBreakGlassStore -ErrorAction SilentlyContinue)) { $cs = "$((Resolve-PimBreakGlassStore).cs)".Trim() }
            if (-not $cs -or -not (Get-Command Get-PimSqlTenantCache -ErrorAction SilentlyContinue)) { throw 'no store is wired in this engine' }
            $mlList = Get-PimSqlTenantCache -ConnectionString $cs -Kind 'managed-live'
        }
    } catch { $mlErr = "$($_.Exception.Message)"; if (-not $mlErr) { $mlErr = 'the read failed' } }
    $defRef = Get-PimMakeEligibleDefinedRefusal -Payload $Payload -List $mlList -ReadError $mlErr
    if ($defRef) { return (& $no $defRef.reason $defRef.terminal) }

    # 1. the principal: a person or a group only (an application / service identity cannot activate: this also covers the
    #    engine's own identity and the Invardia Support app). 404 = gone; any other failure = retried.
    $o = $null
    try { $o = & $Graph 'GET' ("/directoryObjects/$prin`?`$select=id") $null $false }
    catch {
        if (& $notFound $_.Exception.Message) { return (& $no "$label no longer exists in the directory -- nothing was changed" $true) }
        return (& $no "the principal $label could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) -- nothing was changed; retried" $false)
    }
    $ot = ''
    if ($o) { $tp = $o.PSObject.Properties['@odata.type']; if ($o -is [System.Collections.IDictionary]) { $ot = "$($o['@odata.type'])" } elseif ($tp) { $ot = "$($tp.Value)" } }
    $ot = ($ot -replace '^#?microsoft\.graph\.', '').ToLowerInvariant()
    if ($ot -notin @('user', 'group')) {
        if ($ot) { return (& $no "$label is a $ot. An application or service identity cannot activate access, so its standing access is not made eligible -- nothing was changed" $true) }
        if ($o -isnot [System.Collections.IDictionary]) { $of = Get-PimRestObjectFault -Answer $o; if ($of) { return (& $no "$label could not be read ($of) -- nothing was changed; retried" $false) } }
        return (& $no "what kind of principal $label is could not be established -- nothing was changed" $true)
    }
    if ($kind -eq 'pim-for-groups') {
        $gid = & $v 'groupId'
        $prot = $false
        if ($IsProtectedGroup) { $prot = [bool](& $IsProtectedGroup $gid) }
        elseif (Get-Command Test-PimQueueProtectedSqlAdminGroup -ErrorAction SilentlyContinue) { $prot = [bool](Test-PimQueueProtectedSqlAdminGroup -GroupId $gid -GroupName (& $v 'groupName')) }
        else { return (& $no 'it could not be checked in this run whether the group is the SQL admin group of this installation (PIM-QueueActions.ps1 is not loaded) -- nothing was changed' $false) }   # GUARD-NOT-LOADED-1
        if ($prot) { return (& $no "the group is the SQL admin group of this installation -- its standing access is never changed by PIM; nothing was changed" $true) }
    }

    # 2. per kind: how the live standing access is read (S1: read whole, FAIL CLOSED), the eligible request, its read-back, and
    #    the revoke payload of the standing one
    $readInst = $null; $readLegacy = $null; $atScope = $null; $scopeWord = ''
    $readElig = $null; $create = $null; $revoke = $null; $what = ''
    switch ($kind) {
        'entra-role' {
            $rid = & $v 'roleDefinitionId'; if ($rid.Contains('/')) { $rid = $rid.Substring($rid.LastIndexOf('/') + 1) }
            $dsid = if (& $v 'directoryScopeId') { & $v 'directoryScopeId' } else { '/' }
            if (-not $rid) { return (& $no 'the entry names no role -- nothing was changed' $true) }
            $what = "the Entra role $(if (& $v 'role') { & $v 'role' } else { $rid })"
            $scopeWord = $(if ($dsid -eq '/') { 'the tenant' } else { "the scope $dsid" })
            $readInst = { @(@(& $Graph 'GET' ("/roleManagement/directory/roleAssignmentScheduleInstances?`$filter=principalId eq '$prin' and roleDefinitionId eq '$rid'") $null $true) | Where-Object { $_ -and ("$($_.directoryScopeId)" -eq '' -or "$($_.directoryScopeId)" -eq $dsid) }) }
            $atScope = { param($it) $s = "$($it.directoryScopeId)"; if (-not $s) { $s = '/' }; $s -eq $dsid }
            # a PERMANENT assignment made outside PIM (legacy) can have no schedule instance: read only when there is no instance at all
            $readLegacy = { @(@(& $Graph 'GET' ("/roleManagement/directory/roleAssignments?`$filter=principalId eq '$prin' and roleDefinitionId eq '$rid'") $null $true) | Where-Object { $_ -and $(if ("$($_.directoryScopeId)") { "$($_.directoryScopeId)" } else { '/' }) -eq $dsid }) }
            $readElig = { @(@(& $Graph 'GET' ("/roleManagement/directory/roleEligibilitySchedules?`$filter=principalId eq '$prin' and roleDefinitionId eq '$rid'") $null $true) | Where-Object { $_ -and ("$($_.directoryScopeId)" -eq '' -or "$($_.directoryScopeId)" -eq $dsid) }) }
            $create = { (& $Graph 'POST' '/roleManagement/directory/roleEligibilityScheduleRequests' ([ordered]@{ action = 'adminAssign'; principalId = $prin; roleDefinitionId = $rid; directoryScopeId = $dsid; justification = $just; scheduleInfo = (New-PimMakeEligibleScheduleInfo -Length $len -Api graph -NowUtc $NowUtc) }) $false) }
            $revoke = [ordered]@{ type = 'entra-role-revoke'; principalId = $prin; roleDefinitionId = $rid; directoryScopeId = $dsid; principal = (& $v 'principal'); assignmentType = 'Active' }
        }
        'pim-for-groups' {
            $gid = & $v 'groupId'; $acc = if (& $v 'accessId') { (& $v 'accessId').ToLowerInvariant() } else { 'member' }
            if (-not $gid) { return (& $no 'the entry names no group -- nothing was changed' $true) }
            $what = "the group $(if (& $v 'groupName') { & $v 'groupName' } else { $gid }) ($acc)"
            $scopeWord = 'that group'
            $readInst = { @(@(& $Graph 'GET' ("/identityGovernance/privilegedAccess/group/assignmentScheduleInstances?`$filter=groupId eq '$gid' and principalId eq '$prin'") $null $true) | Where-Object { $_ -and ("$($_.accessId)" -eq '' -or "$($_.accessId)" -ieq $acc) }) }
            $atScope = { param($it) "$($it.accessId)" -ieq $acc }
            $readElig = { @(@(& $Graph 'GET' ("/identityGovernance/privilegedAccess/group/eligibilitySchedules?`$filter=groupId eq '$gid' and principalId eq '$prin'") $null $true) | Where-Object { $_ -and ("$($_.accessId)" -eq '' -or "$($_.accessId)" -ieq $acc) }) }
            $create = { (& $Graph 'POST' '/identityGovernance/privilegedAccess/group/eligibilityScheduleRequests' ([ordered]@{ accessId = $acc; principalId = $prin; groupId = $gid; action = 'adminAssign'; justification = $just; scheduleInfo = (New-PimMakeEligibleScheduleInfo -Length $len -Api graph -NowUtc $NowUtc) }) $false) }
            $revoke = [ordered]@{ type = 'group-assignment-revoke'; principalId = $prin; groupId = $gid; accessId = $acc; principal = (& $v 'principal'); assignmentType = 'Active' }
        }
        'azure-rbac' {
            $scope = (& $v 'scope').TrimEnd('/'); $rdef = & $v 'roleDefinitionId'; $raId = & $v 'roleAssignmentId'
            if (-not $scope -or -not $rdef -or -not $raId) { return (& $no 'the entry needs the scope, the role and the role-assignment id -- nothing was changed' $true) }
            $guid = if ($rdef.Contains('/')) { $rdef.Substring($rdef.LastIndexOf('/') + 1) } else { $rdef }
            if (-not $rdef.Contains('/')) {
                $rdef = if ($scope -match '^(?i)(/subscriptions/[^/]+)') { "$($Matches[1])/providers/Microsoft.Authorization/roleDefinitions/$guid" } else { "$scope/providers/Microsoft.Authorization/roleDefinitions/$guid" }
            }
            $what = "the Azure role $(if (& $v 'role') { & $v 'role' } else { $guid }) at $scope"
            $match = { param($it) $it -and "$($it.properties.roleDefinitionId)" -match [regex]::Escape($guid) -and ("$($it.properties.scope)".TrimEnd('/') -eq '' -or "$($it.properties.scope)".TrimEnd('/') -ieq $scope) }
            $scopeWord = $scope
            # review 3.1.103 D6: every page ($All = $true)
            $readInst = { @(Get-PimMakeEligibleArmItems (& $Arm 'GET' ("$scope/providers/Microsoft.Authorization/roleAssignmentScheduleInstances?api-version=2020-10-01&`$filter=principalId eq '$prin'") $null $true) | Where-Object { & $match $_ }) }
            $atScope = { param($it) "$($it.properties.scope)".TrimEnd('/') -ieq $scope }
            $readElig = { @(Get-PimMakeEligibleArmItems (& $Arm 'GET' ("$scope/providers/Microsoft.Authorization/roleEligibilitySchedules?api-version=2020-10-01&`$filter=principalId eq '$prin'") $null $true) | Where-Object { & $match $_ }) }
            $create = { (& $Arm 'PUT' ("$scope/providers/Microsoft.Authorization/roleEligibilityScheduleRequests/$([guid]::NewGuid().ToString())?api-version=2020-10-01") ([ordered]@{ properties = [ordered]@{ principalId = $prin; roleDefinitionId = $rdef; requestType = 'AdminAssign'; justification = $just; scheduleInfo = (New-PimMakeEligibleScheduleInfo -Length $len -Api arm -NowUtc $NowUtc) } }) $false) }
            $revoke = [ordered]@{ type = 'azure-rbac-revoke'; roleAssignmentId = $raId; principalId = $prin; scope = $scope; roleDefinitionId = (& $v 'roleDefinitionId'); principal = (& $v 'principal'); assignmentType = 'Active' }
        }
    }
    $st0 = Get-PimMakeEligibleActionState -Payload $Payload
    # 2a. review 3.1.103 S1: the live standing access, read whole and FAIL CLOSED -- a read that fails changes nothing (retried); the
    #     group-only and activation-only answers come from a read that WORKED; and nothing is created unless the principal holds
    #     the role DIRECTLY and STANDING at the entry's scope now.
    $inst = @(); $direct = @()
    try { $inst = @(& $readInst) }
    catch { return (& $no "the standing access of $label to $what could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) -- nothing was changed; retried" $false) }
    $direct = @($inst | Where-Object { (Test-PimMakeEligibleDirectStanding -Item $_) -and (& $atScope $_) })
    if (-not $direct.Count -and $inst.Count) {
        $memberOf = { param($it) $m = "$($it.memberType)"; if (-not $m -and $it.properties) { $m = "$($it.properties.memberType)" }; $m }
        $typeOf = { param($it) $a = "$($it.assignmentType)"; if (-not $a -and $it.properties) { $a = "$($it.properties.assignmentType)" }; $a }
        if (@($inst | Where-Object { (& $memberOf $_) -in @('Inherited', 'Group') }).Count -eq $inst.Count) {
            return (& $no "$label holds $what only THROUGH A GROUP -- nothing was changed. Make the group's assignment eligible, or its membership." $true)
        }
        if (@($inst | Where-Object { (& $typeOf $_) -ieq 'Activated' -and (& $memberOf $_) -notin @('Inherited', 'Group') }).Count -eq $inst.Count) {
            return [pscustomobject]@{ ok = $true; verification = 'verified'; detail = "make-eligible: $label is eligible for $what already -- the active entry is an activation of it; nothing was changed" }
        }
    }
    $legacy = $false
    if (-not $direct.Count -and -not $inst.Count -and $readLegacy) {
        try { $direct = @(& $readLegacy); $legacy = [bool]$direct.Count }
        catch { return (& $no "the standing access of $label to $what could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) -- nothing was changed; retried" $false) }
    }
    if (-not $direct.Count) {
        # an EARLIER try of THIS entry saw its eligible assignment and asked for the removal (recorded): the standing access is gone
        # because of this change -- finish it, never "nothing to convert"
        if ($st0.removeIssued) {
            $still = @(); try { $still = @(& $readElig) } catch { return (& $no "the eligible assignment of $label for $what could not be read back ($((("$($_.Exception.Message)") -split "`n")[0])) -- retried" $false 'indeterminate') }
            if ($still.Count) {
                $eligE = if ($st0.createdEligible) { "made eligible ($((Get-PimMakeEligibleLengths)[$len]), in an earlier try of this change$(if ($st0.eligibleId) { "; id $($st0.eligibleId)" }))" } else { 'eligible already (kept as it is)' }
                return [pscustomobject]@{ ok = $true; verification = 'verified'; detail = "make-eligible: $label is $eligE for $what (read back); the standing access was removed: in an earlier try of this change (no standing access is left)" }
            }
            return [pscustomobject]@{ ok = $false; terminal = $false; verification = 'indeterminate'; detail = "make-eligible: the standing access of $label to $what is gone, but the eligible assignment is not visible -- retried" }
        }
        return (& $no "nothing to convert: $label has no standing $what at $scopeWord any more -- nothing was changed" $true)
    }
    # D1: the END of that standing access, as the live read has it now ('' = no end); a retry keeps what the first try read
    $endRd = Get-PimMakeEligibleStandingEnd -Items $(if ($legacy) { @() } else { $direct })
    if ($legacy) { $endRd = [pscustomobject]@{ read = $true; end = '' } }   # a permanent assignment made outside PIM has no end
    if ($st0.previousEndRead) { $endRd = [pscustomobject]@{ read = $true; end = $st0.previousEnd } }
    $stBase = [ordered]@{ previousEnd = "$($endRd.end)"; previousEndRead = [bool]$endRd.read }

    # 2b. Invardia ruling 2026-12-19 (2): never the LAST standing Global Administrator besides the break-glass accounts --
    #     counted LIVE, now. Not readable = refused (retried), never "fine". Review 3.1.103 S2: a PIM for Groups MEMBER entry of a
    #     group that holds Global Administrator (read live) takes it from the member too: counted the same way. S3: the principals of
    #     OTHER Global Administrator make-eligible entries of this install (waiting, or applied in the last hour) count as converted.
    $gaCheck = ($kind -eq 'entra-role' -and $rid -ieq (Get-PimMakeEligibleGlobalAdminRoleId) -and ($dsid -eq '/' -or -not $dsid))
    if (-not $gaCheck -and $kind -eq 'pim-for-groups' -and $acc -eq 'member') {
        $ga0 = Get-PimMakeEligibleGlobalAdminRoleId
        try {
            $gHold = @(@(& $Graph 'GET' ("/roleManagement/directory/roleAssignmentScheduleInstances?`$filter=principalId eq '$gid' and roleDefinitionId eq '$ga0'") $null $true) | Where-Object { $_ -and ("$($_.directoryScopeId)" -eq '' -or "$($_.directoryScopeId)" -eq '/') })
            if (-not $gHold.Count) { $gHold = @(@(& $Graph 'GET' ("/roleManagement/directory/roleAssignments?`$filter=principalId eq '$gid' and roleDefinitionId eq '$ga0'") $null $true) | Where-Object { $_ -and ("$($_.directoryScopeId)" -eq '' -or "$($_.directoryScopeId)" -eq '/') }) }
            $gaCheck = [bool]$gHold.Count
        } catch { return (& $no "whether the group holds Global Administrator could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) -- nothing was changed; retried" $false) }
    }
    if ($gaCheck) {
        $gaRef = $null
        try {
            $bgList = if ($BreakGlassAccounts) { @(& $BreakGlassAccounts) } else {
                if (-not (Get-Command Get-PimBreakGlassAccountStatus -ErrorAction SilentlyContinue)) { throw 'the break-glass list reader is not loaded' }
                $bgs = Get-PimBreakGlassAccountStatus -ConnectionString "$ConnectionString" -NoCache
                if (-not $bgs -or ($bgs.storeConfigured -and -not $bgs.readable)) { throw "the break-glass list could not be read$(if ($bgs) { " ($($bgs.why))" })" }
                @($bgs.protected)
            }
            # S3: the other entries (fail closed: not readable = refused, retried)
            $others = if ($OtherConverting) { @(& $OtherConverting) } else {
                $ocs = "$ConnectionString".Trim()
                if (-not $ocs -and (Get-Command Resolve-PimBreakGlassStore -ErrorAction SilentlyContinue)) { $ocs = "$((Resolve-PimBreakGlassStore).cs)".Trim() }
                if (-not $ocs -or -not (Get-Command Invoke-PimSqlQuery -ErrorAction SilentlyContinue)) { throw 'the other changes of this kind cannot be read (no store is wired in this engine)' }
                @(Invoke-PimSqlQuery -ConnectionString $ocs -Sql "SELECT Status AS status, Payload AS payload, AppliedUtc AS appliedUtc FROM pim.ChangeQueue WHERE Entity = N'PIM-Action-MakeEligible' AND ISJSON(Payload) = 1 AND (Status IN (N'pending', N'committed', N'applying') OR (Status = N'applied' AND AppliedUtc >= DATEADD(HOUR, -1, SYSUTCDATETIME())))" -Parameters @{})
            }
            $conv = @(@($prin) + @(Get-PimMakeEligibleOtherGaPrincipals -Entries $others -NowUtc $NowUtc) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique)
            $ga = Get-PimMakeEligibleGlobalAdminRoleId
            $gInst = @(& $Graph 'GET' ("/roleManagement/directory/roleAssignmentScheduleInstances?`$filter=roleDefinitionId eq '$ga'") $null $true)
            $gRa = @(& $Graph 'GET' ("/roleManagement/directory/roleAssignments?`$filter=roleDefinitionId eq '$ga'&`$expand=principal") $null $true)
            # self-review 3.1.103 point 12 (SECURITY): only a USABLE holder counts (an enabled user account, not break-glass).
            # A holder whose kind or enabled state the expand did not give is read by id; a 404 there = not a user. Stops at the first usable one.
            $gInfo = @{}
            $gaDet = Get-PimMakeEligibleStandingGaCount -Instances $gInst -Assignments $gRa -BreakGlass @($bgList) -Converting $conv -PrincipalInfo $gInfo -Detail
            foreach ($uid in @($gaDet.unknownIds)) {
                if ([int]$gaDet.usable -ge 1) { break }
                try {
                    $gu = & $Graph 'GET' ("/users/$uid`?`$select=id,accountEnabled,userPrincipalName") $null $false
                    $gInfo[$uid] = @{ kind = 'user'; enabled = (Get-PimMakeEligibleObjValue $gu 'accountEnabled'); upn = "$(Get-PimMakeEligibleObjValue $gu 'userPrincipalName')" }
                } catch { if (& $notFound $_.Exception.Message) { $gInfo[$uid] = @{ kind = 'not-a-user' } } }
                $gaDet = Get-PimMakeEligibleStandingGaCount -Instances $gInst -Assignments $gRa -BreakGlass @($bgList) -Converting $conv -PrincipalInfo $gInfo -Detail
            }
            if ([int]$gaDet.usable -lt 1) {
                if ([int]$gaDet.unknown -gt 0) { $gaRef = (& $no "whether a usable standing Global Administrator (an enabled user account that is not a break-glass account) would remain could not be established ($([int]$gaDet.unknown) holder(s) not read) -- nothing was changed; retried" $false) }
                else { $gaRef = (& $no "$label is the last standing Global Administrator besides the break-glass accounts$(if ($kind -eq 'pim-for-groups') { ' (through this group)' })$(if ($conv.Count -gt 1) { ', counting the other Global Administrator changes waiting or made in the last hour' }). PIM never leaves the tenant without one. Nothing was changed." $true) }
            }
        } catch { $gaRef = (& $no "whether a standing Global Administrator would remain could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) -- nothing was changed; retried" $false) }
        if ($gaRef) { return $gaRef }
    }

    # 3. the eligible assignment: kept when one is there that gives at least the chosen length NOW (review 3.1.103 D3), else created.
    #    Self-review 3.1.103 point 13 (b): one that an EARLIER try of THIS entry made (recorded in payload.meState before its
    #    read-back) is this action's own -- "made eligible", the undo removes it.
    $haveAll = @()
    try { $haveAll = @(& $readElig) }
    catch { return (& $no "the eligible assignments of $label for $what could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) -- nothing was changed; retried" $false) }
    $have = @($haveAll | Where-Object { Test-PimMakeEligibleEligibleCovers -Item $_ -Length $len -NowUtc $NowUtc })
    $created = $false; $earlier = $false; $createdId = ''
    if ($haveAll.Count -and $st0.createdEligible) { $created = $true; $earlier = $true; $createdId = $st0.eligibleId }
    if (-not $have.Count -and -not $earlier) {
        $resp = $null
        try { $resp = & $create; $created = $true }
        catch {
            $em = "$($_.Exception.Message)$(if ($_.ErrorDetails) { ' ' + $_.ErrorDetails.Message })"
            switch (Get-PimMakeEligibleCreateErrorKind -Message $em) {
                'exists' {
                    if ($st0.createdEligible) { $created = $true; $earlier = $true; $createdId = $st0.eligibleId }
                    elseif ($haveAll.Count) { return (& $no "$label is eligible for $what already, but that eligible assignment ends sooner than the chosen length ($((Get-PimMakeEligibleLengths)[$len])) or has not started yet, and Microsoft does not allow a second one. Nothing was changed. Extend it, or choose a shorter length." $true) }
                }
                'policy' { return (& $no "Microsoft's settings for $what do not allow an eligible assignment of that length ($((Get-PimMakeEligibleLengths)[$len])). Nothing was changed. Choose a shorter length. ($((($em -split "`n")[0]).Trim()))" $true) }
                'denied' { return (& $no "PIM has no right to give $label $what as eligible (for Azure it holds User Access Administrator only where it manages Azure). Nothing was changed. ($((($em -split "`n")[0]).Trim()))" $true) }
                default  { return (& $no "the eligible assignment of $label for $what was refused: $((($em -split "`n")[0]).Trim()) -- nothing was changed; retried" $false) }
            }
        }
        if ($created -and -not $earlier) {
            $createdId = Get-PimMakeEligibleCreatedId -Response $resp
            # recorded BEFORE the read-back: a retry (not visible yet, or the standing removal failed) knows it is this action's own
            if ($SaveState) { try { [void](& $SaveState ([ordered]@{ createdEligible = $true; eligibleId = $createdId; createdUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); previousEnd = $stBase.previousEnd; previousEndRead = $stBase.previousEndRead })) } catch { } }
        }
    }
    # 4. READ IT BACK -- the standing access is removed ONLY when the eligible one is seen (one that gives the chosen length; this
    #    action's own from an earlier try in any case)
    $seenOf = { param($items) if ($earlier) { @($items).Count -gt 0 } else { @(@($items) | Where-Object { Test-PimMakeEligibleEligibleCovers -Item $_ -Length $len -NowUtc $NowUtc }).Count -gt 0 } }
    $seen = [bool]$have.Count -or ($earlier -and [bool]$haveAll.Count)
    for ($i = 0; $i -lt [Math]::Max(1, $ReadBackTries) -and -not $seen; $i++) {
        if ($i -and $ReadBackDelaySec -gt 0) { Start-Sleep -Seconds $ReadBackDelaySec }
        try { $seen = [bool](& $seenOf @(& $readElig)) } catch { $seen = $false }
    }
    if (-not $seen) {
        return [pscustomobject]@{ ok = $false; terminal = $false; verification = 'indeterminate'
            detail = "make-eligible: the eligible assignment of $label for $what was asked for but is not visible yet -- the standing access is KEPT (nothing removed); retried" }
    }
    $elig = if ($created) { "made eligible ($((Get-PimMakeEligibleLengths)[$len])$(if ($earlier) { ', in an earlier try of this change' })$(if ($createdId) { "; id $createdId" }))" } else { 'eligible already (kept as it is)' }

    # D1: what this change knows is recorded BEFORE the standing access goes (the undo gives back exactly that end). A record that
    # cannot be written = nothing removed (retried): never an applied change the undo cannot give back the same.
    if ($SaveState) {
        $stNow = [ordered]@{ createdEligible = [bool]$created; eligibleId = $createdId; createdUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                             previousEnd = $stBase.previousEnd; previousEndRead = $stBase.previousEndRead; removeIssued = $true }
        try { [void](& $SaveState $stNow) }
        catch { return [pscustomobject]@{ ok = $false; terminal = $false; verification = 'indeterminate'; detail = "make-eligible: $label is $elig for $what (read back), but what this change did could not be recorded ($((("$($_.Exception.Message)") -split "`n")[0])) -- the standing access is KEPT (nothing removed); retried" } }
    }

    # 5. only now: remove the standing assignment through the revoke path (its own guards and read-back)
    $r = $null
    try { $r = & $RemoveActive ([pscustomobject]$revoke) } catch { $r = [pscustomobject]@{ ok = $false; terminal = $false; verification = 'none'; detail = "$($_.Exception.Message)" } }
    if ($r -and $r.ok) {
        return [pscustomobject]@{ ok = $true; verification = $(if ("$($r.verification)") { "$($r.verification)" } else { 'indeterminate' })
            detail = "make-eligible: $label is $elig for $what (read back); the standing access was removed: $($r.detail)" }
    }
    return [pscustomobject]@{ ok = $false; terminal = [bool]($r -and $r.terminal); verification = $(if ($r -and "$($r.verification)") { "$($r.verification)" } else { 'indeterminate' })
        detail = "make-eligible: $label is $elig for $what (read back), but the standing access was NOT removed yet -- $label has both, never neither: $(if ($r) { $r.detail } else { 'no answer' })" }
}

# ---------------------------------------------------------------------------------------------------------------------
# UNDO (Invardia ruling 2026-12-19 (3)): per row, for 30 days, from the change journal -- back to ACTIVE with the same scope and
# the same end date as before; a SuperAdmin's, audited, through the engine queue like the action itself.
# ---------------------------------------------------------------------------------------------------------------------
function Get-PimMakeEligibleUndoDays { 30 }   # PURE. LITERAL. Invardia ruling 2026-12-19 (3).

function ConvertTo-PimMakeEligibleUtcDate {
    # PURE. A stored time -> a UTC [datetime] or $null ('o' text without a zone = UTC, as the store writes it).
    param([AllowNull()][object]$Value)
    $t = ConvertTo-PimMakeEligibleUtcText $Value
    if (-not $t) { return $null }
    return [datetimeoffset]::Parse($t, [Globalization.CultureInfo]::InvariantCulture).UtcDateTime
}

function Get-PimMakeEligibleUndoPlan {
    <#
      PURE. May this journal entry be undone NOW, and with what payload? -Entry = the applied 'make-eligible' entry
      (pim.ChangeQueue), -Entries = the other queue entries (an undo already waiting or done). Returns
      @{ ok; status (HTTP); reason; payload }. Refused (nothing staged): not a make-eligible, not applied, more than 30 days ago,
      nothing was changed by it, an undo already waiting or done, an earlier end date that has passed.
    #>
    param([AllowNull()][object]$Entry, [object[]]$Entries = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    $no = { param($st, $why) [pscustomobject]@{ ok = $false; status = [int]$st; reason = $why; payload = $null } }
    if ($null -eq $Entry) { return (& $no 404 'There is no such entry in the change journal.') }
    $p = $Entry.payload; if ($p -is [string]) { try { $p = $p | ConvertFrom-Json } catch { $p = $null } }
    if ("$($Entry.entity)" -ne 'PIM-Action-MakeEligible' -or (Get-PimMakeEligibleRowValue $p 'type') -ne 'make-eligible') { return (& $no 400 'Only a "make eligible" can be undone here.') }
    if ("$($Entry.status)" -ne 'applied') { return (& $no 409 "Only an applied ""make eligible"" can be undone -- this one is $($Entry.status).") }
    $at = ConvertTo-PimMakeEligibleUtcDate $Entry.appliedUtc
    if ($null -eq $at) { return (& $no 409 'When it was applied cannot be read, so the 30 days cannot be checked. Nothing was staged.') }
    if (($NowUtc.ToUniversalTime() - $at).TotalDays -gt (Get-PimMakeEligibleUndoDays)) { return (& $no 409 "It was applied more than $(Get-PimMakeEligibleUndoDays) days ago and can no longer be undone here.") }
    $le = "$($Entry.lastError)"
    if ($le -notmatch 'the standing access was removed') { return (& $no 409 'This "make eligible" did not remove standing access, so there is nothing to undo.') }
    # the action made the eligible assignment: ONLY what a try of it recorded (payload.meState, written at apply time) says so --
    # review 3.1.103 S4: never a match on the detail text
    $ast = Get-PimMakeEligibleActionState -Payload $p
    $created = [bool]$ast.createdEligible
    foreach ($o in @($Entries)) {
        if ($null -eq $o) { continue }
        $op = $o.payload; if ($op -is [string]) { try { $op = $op | ConvertFrom-Json } catch { $op = $null } }
        if ((Get-PimMakeEligibleRowValue $op 'type') -ne 'make-eligible-undo' -or (Get-PimMakeEligibleRowValue $op 'originalQueueId') -ne "$($Entry.id)") { continue }
        if ("$($o.status)" -in @('pending', 'committed', 'applying')) { return (& $no 409 'An undo of this change is already waiting in Pending changes.') }
        if ("$($o.status)" -eq 'applied') { return (& $no 409 'This change was undone already.') }
    }
    # review 3.1.103 D1: the end comes ONLY from the live read at execution (meState previousEnd, previousEndRead). Not read (an
    # older entry, or unreadable then) = refused: never "no end date" from an unknown.
    if (-not $ast.previousEndRead) { return (& $no 409 'The earlier end date of this access was not read, so it cannot be given back the same. Nothing changed.') }
    $endTxt = $ast.previousEnd
    if ($endTxt -and (ConvertTo-PimMakeEligibleUtcDate $endTxt) -le $NowUtc.ToUniversalTime()) { return (& $no 409 "The standing access would have ended on $endTxt, which has passed. Nothing to give back.") }
    $u = [ordered]@{ type = 'make-eligible-undo'; originalQueueId = "$($Entry.id)"; appliedUtc = $at.ToString('yyyy-MM-ddTHH:mm:ssZ'); createdEligible = [bool]$created; previousEnd = $endTxt; previousEndRead = $true }
    if ($ast.eligibleId) { $u['eligibleId'] = $ast.eligibleId }
    foreach ($f in @('kind', 'principalId', 'principal', 'principalName', 'role', 'roleDefinitionId', 'directoryScopeId', 'scope', 'groupId', 'accessId', 'groupName', 'targetName', 'targetKind', 'length')) {
        $val = Get-PimMakeEligibleRowValue $p $f; if ($val) { $u[$f] = $val }
    }
    return [pscustomobject]@{ ok = $true; status = 202; reason = ''; payload = $u }
}

function Invoke-PimQueueMakeEligibleUndo {
    <#
      The ENGINE half of one 'make-eligible-undo' entry, as the engine's identity: the 30 days again; a person or a group only;
      "the state changed since" (standing access there again, or the eligible assignment the action made is gone) = refused;
      then the ACTIVE assignment with the same scope and end date as before, READ BACK, and only then the eligible one the action
      made is removed (-RemoveEligible: the eligible revoke path). An eligible assignment that was there BEFORE the action is
      kept. Never neither. Returns the queue's @{ ok; terminal; verification; detail }.
    #>
    param([Parameter(Mandatory)][object]$Payload, [string]$Justification = '',
          [Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][scriptblock]$RemoveEligible,
          [int]$ReadBackDelaySec = 5, [int]$ReadBackTries = 4, [datetime]$NowUtc = [datetime]::UtcNow,
          # self-review 3.1.103 point 13 (a): records @{ createdActive; activeId; end; createdUtc } in THIS undo entry right after the
          # active request is made, so a retry recognises that standing access as its own and goes on to remove the eligible one
          [scriptblock]$SaveState = $null)
    $v = { param($n) Get-PimMakeEligibleRowValue -Row $Payload -Name $n }
    $no = { param($why, $term, $ver) [pscustomobject]@{ ok = $false; terminal = [bool]$term; verification = $(if ($ver) { $ver } else { 'none' }); detail = "make-eligible-undo: $why" } }
    $kind = (& $v 'kind').ToLowerInvariant(); $prin = & $v 'principalId'
    $label = if (& $v 'principal') { & $v 'principal' } else { $prin }
    $just = if ("$Justification".Trim()) { "$Justification".Trim() } else { 'made active again via PIM Manager (undo)' }
    if ($kind -notin @('entra-role', 'azure-rbac', 'pim-for-groups') -or -not $prin) { return (& $no 'the entry does not name the assignment -- nothing was changed' $true) }
    $at = ConvertTo-PimMakeEligibleUtcDate (& $v 'appliedUtc')
    if ($null -eq $at -or ($NowUtc.ToUniversalTime() - $at).TotalDays -gt (Get-PimMakeEligibleUndoDays)) { return (& $no "the change is more than $(Get-PimMakeEligibleUndoDays) days old (or its time cannot be read) -- nothing was changed" $true) }
    # review 3.1.103 D1: only an end the action READ live (previousEndRead) is given back; an undo staged without it is refused
    if ("$(& $v 'previousEndRead')" -notmatch '^(?i)true$') { return (& $no 'the earlier end date of this access was not read, so it cannot be given back the same -- nothing was changed' $true) }
    $endTxt = ConvertTo-PimMakeEligibleUtcText (& $v 'previousEnd')
    if ($endTxt -and (ConvertTo-PimMakeEligibleUtcDate $endTxt) -le $NowUtc.ToUniversalTime()) { return (& $no "the earlier end date $endTxt has passed -- nothing was changed" $true) }
    $created = ("$(& $v 'createdEligible')" -match '^(?i)true$')
    try { $o = & $Graph 'GET' ("/directoryObjects/$prin`?`$select=id") $null $false }
    catch {
        if ("$($_.Exception.Message)" -match '(?i)Request_ResourceNotFound|ResourceNotFound|\b404\b|does not exist') { return (& $no "$label no longer exists -- nothing was changed" $true) }
        return (& $no "the principal could not be read -- nothing was changed; retried" $false)
    }
    $of = Get-PimRestObjectFault -Answer $o; if ($of) { return (& $no "$label could not be read ($of) -- nothing was changed; retried" $false) }
    $ot = ''; if ($o -is [System.Collections.IDictionary]) { $ot = "$($o['@odata.type'])" } elseif ($o -and $o.PSObject.Properties['@odata.type']) { $ot = "$($o.'@odata.type')" }
    if (($ot -replace '^#?microsoft\.graph\.', '').ToLowerInvariant() -notin @('user', 'group')) { return (& $no "$label is not a person or a group -- nothing was changed" $true) }
    $start = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $gExp = if ($endTxt) { @{ type = 'afterDateTime'; endDateTime = $endTxt } } else { @{ type = 'noExpiration' } }
    $aExp = if ($endTxt) { @{ type = 'AfterDateTime'; endDateTime = $endTxt } } else { @{ type = 'NoExpiration' } }
    $readActive = $null; $readElig = $null; $create = $null; $rmElig = $null; $what = ''
    switch ($kind) {
        'entra-role' {
            $rid = & $v 'roleDefinitionId'; if ($rid.Contains('/')) { $rid = $rid.Substring($rid.LastIndexOf('/') + 1) }
            $dsid = if (& $v 'directoryScopeId') { & $v 'directoryScopeId' } else { '/' }
            $what = "the Entra role $(if (& $v 'role') { & $v 'role' } else { $rid })"
            # review 3.1.103 D5: only DIRECT standing access counts (never through a group, never inherited, never an activation)
            $readActive = { @(@(& $Graph 'GET' ("/roleManagement/directory/roleAssignmentScheduleInstances?`$filter=principalId eq '$prin' and roleDefinitionId eq '$rid'") $null $true) | Where-Object { $_ -and (Test-PimMakeEligibleDirectStanding -Item $_) -and ("$($_.directoryScopeId)" -eq '' -or "$($_.directoryScopeId)" -eq $dsid) }) }
            $readElig = { @(@(& $Graph 'GET' ("/roleManagement/directory/roleEligibilitySchedules?`$filter=principalId eq '$prin' and roleDefinitionId eq '$rid'") $null $true) | Where-Object { $_ -and ("$($_.directoryScopeId)" -eq '' -or "$($_.directoryScopeId)" -eq $dsid) }) }
            $create = { (& $Graph 'POST' '/roleManagement/directory/roleAssignmentScheduleRequests' ([ordered]@{ action = 'adminAssign'; principalId = $prin; roleDefinitionId = $rid; directoryScopeId = $dsid; justification = $just; scheduleInfo = @{ startDateTime = $start; expiration = $gExp } }) $false) }
            $rmElig = [ordered]@{ type = 'entra-role-revoke'; principalId = $prin; roleDefinitionId = $rid; directoryScopeId = $dsid; principal = (& $v 'principal'); assignmentType = 'Eligible' }
        }
        'pim-for-groups' {
            $gid = & $v 'groupId'; $acc = if (& $v 'accessId') { (& $v 'accessId').ToLowerInvariant() } else { 'member' }
            $what = "the group $(if (& $v 'groupName') { & $v 'groupName' } else { $gid }) ($acc)"
            $readActive = { @(@(& $Graph 'GET' ("/identityGovernance/privilegedAccess/group/assignmentScheduleInstances?`$filter=groupId eq '$gid' and principalId eq '$prin'") $null $true) | Where-Object { $_ -and (Test-PimMakeEligibleDirectStanding -Item $_) -and ("$($_.accessId)" -eq '' -or "$($_.accessId)" -ieq $acc) }) }
            $readElig = { @(@(& $Graph 'GET' ("/identityGovernance/privilegedAccess/group/eligibilitySchedules?`$filter=groupId eq '$gid' and principalId eq '$prin'") $null $true) | Where-Object { $_ -and ("$($_.accessId)" -eq '' -or "$($_.accessId)" -ieq $acc) }) }
            $create = { (& $Graph 'POST' '/identityGovernance/privilegedAccess/group/assignmentScheduleRequests' ([ordered]@{ accessId = $acc; principalId = $prin; groupId = $gid; action = 'adminAssign'; justification = $just; scheduleInfo = @{ startDateTime = $start; expiration = $gExp } }) $false) }
            $rmElig = [ordered]@{ type = 'group-assignment-revoke'; principalId = $prin; groupId = $gid; accessId = $acc; principal = (& $v 'principal'); assignmentType = 'Eligible' }
        }
        'azure-rbac' {
            $scope = (& $v 'scope').TrimEnd('/'); $rdef = & $v 'roleDefinitionId'
            $guid = if ($rdef.Contains('/')) { $rdef.Substring($rdef.LastIndexOf('/') + 1) } else { $rdef }
            if (-not $rdef.Contains('/')) { $rdef = if ($scope -match '^(?i)(/subscriptions/[^/]+)') { "$($Matches[1])/providers/Microsoft.Authorization/roleDefinitions/$guid" } else { "$scope/providers/Microsoft.Authorization/roleDefinitions/$guid" } }
            $what = "the Azure role $(if (& $v 'role') { & $v 'role' } else { $guid }) at $scope"
            $match = { param($it) $it -and "$($it.properties.roleDefinitionId)" -match [regex]::Escape($guid) -and ("$($it.properties.scope)".TrimEnd('/') -eq '' -or "$($it.properties.scope)".TrimEnd('/') -ieq $scope) }
            # D6: every page ($All = $true); D5: DIRECT standing access only
            $readActive = { @(Get-PimMakeEligibleArmItems (& $Arm 'GET' ("$scope/providers/Microsoft.Authorization/roleAssignmentScheduleInstances?api-version=2020-10-01&`$filter=principalId eq '$prin'") $null $true) | Where-Object { (& $match $_) -and (Test-PimMakeEligibleDirectStanding -Item $_) }) }
            $readElig = { @(Get-PimMakeEligibleArmItems (& $Arm 'GET' ("$scope/providers/Microsoft.Authorization/roleEligibilitySchedules?api-version=2020-10-01&`$filter=principalId eq '$prin'") $null $true) | Where-Object { & $match $_ }) }
            $create = { (& $Arm 'PUT' ("$scope/providers/Microsoft.Authorization/roleAssignmentScheduleRequests/$([guid]::NewGuid().ToString())?api-version=2020-10-01") ([ordered]@{ properties = [ordered]@{ principalId = $prin; roleDefinitionId = $rdef; requestType = 'AdminAssign'; justification = $just; scheduleInfo = @{ startDateTime = $start; expiration = $aExp } } }) $false) }
            $rmElig = [ordered]@{ type = 'azure-rbac-revoke'; principalId = $prin; roleDefinitionId = $rdef; scope = $scope; principal = (& $v 'principal'); assignmentType = 'Eligible' }
        }
    }
    # the state must be the one the action left: no standing access, and the eligible one it made still there -- EXCEPT the standing
    # access an EARLIER try of THIS undo made (self-review 3.1.103 point 13 (a): recorded, same principal / role / scope, the same end
    # date and, where known, the same schedule id): then the undo goes on and removes the eligible one
    $ust = Get-PimMakeEligibleActionState -Payload $Payload
    $endWord = if ($endTxt) { "until $endTxt" } else { 'with no end date' }
    $own = $false
    try {
        $act = @(& $readActive)
        if ($act.Count) {
            if (Test-PimMakeEligibleOwnActive -Items $act -State $ust -EndText $endTxt) { $own = $true }
            else { return (& $no "$label has standing access to $what again -- the state changed since; nothing was changed" $true) }
        }
        if ($created -and -not @(& $readElig).Count) {
            if ($own) { return [pscustomobject]@{ ok = $true; verification = 'verified'; detail = "make-eligible-undo: $label has standing access to $what again ($endWord, read back, made by an earlier try of this undo); the eligible assignment is no longer there" } }
            return (& $no "the eligible assignment of $label for $what is no longer there -- the state changed since; nothing was changed" $true)
        }
    } catch { return (& $no "the current state could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) -- nothing was changed; retried" $false) }
    if (-not $own) {
        $resp = $null; $made = $false
        try { $resp = & $create; $made = $true }
        catch {
            $em = "$($_.Exception.Message)"
            switch (Get-PimMakeEligibleCreateErrorKind -Message $em) {
                'exists' { }
                'policy' { return (& $no "Microsoft's settings for $what do not allow this active assignment (the earlier end date). Nothing was changed. ($((($em -split "`n")[0]).Trim()))" $true) }
                'denied' { return (& $no "PIM has no right to give $label $what. Nothing was changed. ($((($em -split "`n")[0]).Trim()))" $true) }
                default  { return (& $no "the active assignment was refused: $((($em -split "`n")[0]).Trim()) -- nothing was changed; retried" $false) }
            }
        }
        # recorded BEFORE the read-back: a retry (not visible yet, or the eligible removal failed) knows this standing access is its own
        if ($made -and $SaveState) { try { [void](& $SaveState ([ordered]@{ createdActive = $true; activeId = (Get-PimMakeEligibleCreatedId -Response $resp); end = $endTxt; createdUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') })) } catch { } }
    }
    $seen = $false
    for ($i = 0; $i -lt [Math]::Max(1, $ReadBackTries) -and -not $seen; $i++) {
        if ($i -and $ReadBackDelaySec -gt 0) { Start-Sleep -Seconds $ReadBackDelaySec }
        try { $seen = (@(& $readActive).Count -gt 0) } catch { $seen = $false }
    }
    if (-not $seen) { return [pscustomobject]@{ ok = $false; terminal = $false; verification = 'indeterminate'; detail = "make-eligible-undo: the active assignment of $label for $what was asked for but is not visible yet -- the eligible one is KEPT; retried" } }
    if (-not $created) { return [pscustomobject]@{ ok = $true; verification = 'verified'; detail = "make-eligible-undo: $label has standing access to $what again ($endWord, read back); the eligible assignment that was there before is kept" } }
    $r = $null
    try { $r = & $RemoveEligible ([pscustomobject]$rmElig) } catch { $r = [pscustomobject]@{ ok = $false; terminal = $false; verification = 'none'; detail = "$($_.Exception.Message)" } }
    if ($r -and $r.ok) { return [pscustomobject]@{ ok = $true; verification = $(if ("$($r.verification)") { "$($r.verification)" } else { 'indeterminate' }); detail = "make-eligible-undo: $label has standing access to $what again ($endWord, read back); the eligible assignment was removed: $($r.detail)" } }
    return [pscustomobject]@{ ok = $false; terminal = [bool]($r -and $r.terminal); verification = 'indeterminate'
        detail = "make-eligible-undo: $label has standing access to $what again ($endWord, read back), but the eligible assignment was NOT removed yet -- retried: $(if ($r) { $r.detail } else { 'no answer' })" }
}
