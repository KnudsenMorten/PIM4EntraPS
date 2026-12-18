#Requires -Version 5.1
<#
  PIM4EntraPS -- THE SQL ADMIN GROUP (2026-09-15). Dot-sourced by Initialize-PimSqlAdminGroup.ps1,
  Deploy-PimUpdateJob.ps1 and New-PimHostingPrerequisites.ps1; offline-tested by
  tests/Test-PimSqlAdminGroup.ps1.

  Operator, 2026-09-15: "remember we have a sql admin group where the managed identity + the
  troubleshooting spn must be member, same as in internal. the managing and the managed test tenant must be similar, and the
  updater logic must handle this so we are ready to roll this out to ring 2 very soon".

  THE MODEL
    Azure SQL allows exactly ONE Entra admin. Giving it to ONE principal (the deploy SPN on public SQL, a
    SQL user-assigned identity on private SQL) meant every other identity that must administer the
    database -- the unattended updater's schema step, the Invardia Support app -- needed a
    contained user created by that one principal, and an environment whose admin was a secret-only app
    could not be fixed unattended at all (both test tenants, UPD-15). The admin is therefore a SECURITY GROUP,
    default 'grp-pim-sql-admins'. FRAMEWORK 12.23 P5 (PIM 100.156 B, 2026-10-16) made the Invardia Support app its only
    standing member; OPEN-01 (framework SECAUDIT-1a, 2026-11-05) takes that back: nothing here ADDS the Support app any
    more (-SupportAppId / -SupportObjectId only produce a note), and its one standing database right is the read-only user.
    A membership an earlier version gave is not removed here (100.116). For the length of an install:
      * the setup identity (the signed-in person or the SQL admin application; a build's certificate application with
        -SetupIdentityAppId) -- released again at the end of the install (Invoke-PimSqlAdminGroupSetupRelease)
      * the in-VNet SQL identity id-pim-sql-<token> on private SQL, so the in-cloud bootstrap still works
      * the previous admin, so converging never takes access away from whoever had it
    NOT members any more: the environment's user-assigned identity id-pim-<token> (it only pulls the image; added only
    when named explicitly) and the updater (OWNER DECISION d4a324be, 2026-12-01: "narrow to db_owner on PIM's database"
    -- Get-PimSqlAdminGroupKeepsUpdater, the ONE switch below, is $false). The updater reaches the store as its own
    contained user (db_owner on PIM's own database only); an EXISTING install whose updater is still a member leaves the
    group through Invoke-PimUpdaterAdminGroupExit (Deploy-PimUpdateJob): the db_owner user is granted AND read back first,
    only then is the membership removed and read back -- never the other way round.
    Contained users that exist keep working; nothing here drops one.

  GRAPH / ARM FACTS THIS HANDLES, EACH MEASURED LIVE ON both test tenants 2026-09-15
    1. GET /groups/{id}/members returned 0 items for SERVICE-PRINCIPAL members with an app-only token,
       while /groups/{id}/members/microsoft.graph.servicePrincipal listed them. Membership is read
       through the TYPED casts (servicePrincipal, user, group), unioned with the untyped list.
    2. Adding a member that is already there answers an error containing "already exist" -- success.
    3. PUT .../administrators/ActiveDirectory is asynchronous (202): the new admin is POLLED on read-back.
    4. A naive "keep the current admin as a member" step added the group to ITSELF when the admin already
       was the group. The plan refuses any member whose object id is the group's.

  SEC-32 -- THE GROUP IS ROLE-ASSIGNABLE (isAssignableToRole = true), because it IS tier 0.
    It is the SQL server's Entra admin, and the database holds the desired state the engine applies with its
    directory-role rights. A plain security group can be edited by any Groups Administrator / User Administrator /
    group owner: such a person adds themselves, rewrites desired state, and the engine then grants them Global
    Administrator -- tier 1 escalating to tier 0. Only Privileged Role Administrators / Global Administrators (or an
    app holding RoleManagement.ReadWrite.Directory) can change the members of a role-assignable group.
    * NEW group: created with isAssignableToRole = true. That property can ONLY be set at creation, and creating (and
      later adding members to) such a group needs Graph RoleManagement.ReadWrite.Directory on top of Group.Create /
      GroupMember.ReadWrite.All -- the deploy identity does NOT hold it (by operator decision, SEC-33). So an
      unattended deploy is REFUSED here (permissionDenied, "needs RoleManagement.ReadWrite.Directory"), never quietly
      given a plain group instead: the caller keeps the server's previous single-principal admin and prints the
      command to converge with a privileged identity.
    * EXISTING group that is NOT role-assignable: NOTHING is deleted or recreated automatically (the SQL admin and
      every member's access hang on it). It is detected on every run and reported LOUDLY as a SECURITY finding
      (result.securityFindings / notRoleAssignable), and the run otherwise proceeds as before.
      ONE-TIME MIGRATION (operator, as a Privileged Role Administrator; order matters, nobody loses access):
        1. create a NEW role-assignable security group, e.g. 'grp-pim-sql-admins-ra' (Entra admin center: Groups ->
           New group -> "Microsoft Entra roles can be assigned to the group" = Yes; or this helper's converge run by
           an identity that holds RoleManagement.ReadWrite.Directory, with -GroupName on the new name);
        2. add the SAME members as the old group (the managed identities, the updater, the Invardia Support app);
        3. make the NEW group the SQL Entra admin: Initialize-PimSqlAdminGroup.ps1 -GroupObjectId <new group id>
           (it keeps the previous admin as a member and reads the admin back);
        4. only after the read-back, delete the OLD group; pass the new name (-SqlAdminGroupName) on later deploys.
      Contained database users are keyed by SID, not by group, so none of them changes.

  No client-secret parameter anywhere in this file: the invokers take their tokens from PIM-Rest's ONE token client --
  the identity this process is set up for (a deploy's certificate or managed identity, the Invardia Support session, or
  the signed-in person's browser sign-in; framework 12.17) -- or mint one from a certificate in the local store.
  ASCII only: read by Windows PowerShell 5.1 on deploy hosts.
#>

Set-StrictMode -Off
. (Join-Path $PSScriptRoot '_PimSignInIdentity.ps1')   # IDENTITY-MOVE-1: the identity an app / job signs in as

$script:PimSqlAdminGroupDefaultName = 'grp-pim-sql-admins'
$script:PimSqlApi  = '2021-11-01'
$script:PimMiApi   = '2023-01-31'
$script:PimJobApi  = '2025-01-01'
$script:PimGraphBase = 'https://graph.microsoft.com/beta'

function Get-PimSqlAdminGroupKeepsUpdater {
    <#
      THE ONE SWITCH (PIM 100.156 B): does the updater's identity stay a member of the SQL admin group on a NEW install?
      $false since OWNER DECISION d4a324be (2026-12-01, as recommended: "UPDATER-SQL-ADMIN -- narrow to db_owner on PIM's
      database"): the updater is never added; it reaches the store as its own contained user (pim_updater + db_ddladmin +
      db_owner on PIM's OWN database only -- Get-PimSqlComponentAccess, Deploy-PimUpdateJob). Every caller (the
      prerequisites, Deploy-PimUpdateJob, Initialize-PimSqlAdminGroup) asks here.
      A literal in a FUNCTION, never a $script: variable (the child-scope trap: a $script: value is $null in a dot-sourcing
      caller's scope).
    #>
    return $false
}

function Get-PimUpdaterDbOwnerProofSql {
    <#
      PURE (d4a324be). READ-ONLY T-SQL that PROVES the updater's own database user: it exists under -DbUserName with the SID
      of the identity's app id (-Sid, '0x' + 32 hex) and is a member of db_owner in THIS database. One row: userExists,
      sidMatches, dbOwner (0/1). Run by the setup identity (an SQL admin), never by the updater. No write, no server scope.
    #>
    param([Parameter(Mandatory)][string]$DbUserName, [Parameter(Mandatory)][string]$Sid)
    if ("$DbUserName" -notmatch '^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,127}$') { throw "Get-PimUpdaterDbOwnerProofSql: '$DbUserName' is not a safe database user name." }
    if ("$Sid" -notmatch '^0x[0-9A-Fa-f]{32}$') { throw "Get-PimUpdaterDbOwnerProofSql: '$Sid' is not a 16-byte SID literal." }
    $n = "$DbUserName".Replace("'", "''")
    return ("SELECT CASE WHEN DATABASE_PRINCIPAL_ID(N'$n') IS NULL THEN 0 ELSE 1 END AS userExists, " +
            "CASE WHEN EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'$n' AND sid = $Sid) THEN 1 ELSE 0 END AS sidMatches, " +
            "CASE WHEN EXISTS (SELECT 1 FROM sys.database_role_members m JOIN sys.database_principals r ON r.principal_id = m.role_principal_id " +
            "JOIN sys.database_principals u ON u.principal_id = m.member_principal_id WHERE r.name = N'db_owner' AND u.name = N'$n' AND u.sid = $Sid) THEN 1 ELSE 0 END AS dbOwner;")
}

function Test-PimUpdaterDbOwnerProof {
    <#
      PURE (d4a324be). Judge the read-back of Get-PimUpdaterDbOwnerProofSql. ok only when the user exists, its SID is the
      updater identity's and it is in db_owner. A missing row is NOT a proof. Returns { ok; reason }.
    #>
    param([AllowNull()][object]$Row, [string]$DbUserName = 'the updater')
    if ($null -eq $Row) { return [pscustomobject]@{ ok = $false; reason = "the read-back of [$DbUserName] returned no row -- db_owner is NOT proven" } }
    if ("$($Row.userExists)" -ne '1') { return [pscustomobject]@{ ok = $false; reason = "database user [$DbUserName] does not exist -- db_owner is NOT proven" } }
    if ("$($Row.sidMatches)" -ne '1') { return [pscustomobject]@{ ok = $false; reason = "database user [$DbUserName] exists but with ANOTHER identity's SID -- db_owner is NOT proven" } }
    if ("$($Row.dbOwner)" -ne '1') { return [pscustomobject]@{ ok = $false; reason = "database user [$DbUserName] is NOT in db_owner -- db_owner is NOT proven" } }
    return [pscustomobject]@{ ok = $true; reason = "database user [$DbUserName] (its own SID) is in db_owner (read back)" }
}

function Get-PimUpdaterAdminGroupExitPlan {
    <#
      PURE (d4a324be). May the updater's identity leave the SQL admin group NOW?
        -KeepsUpdater : Get-PimSqlAdminGroupKeepsUpdater ($true = the switch keeps it: nothing to do)
        -Member       : is the updater's identity a member ($true / $false / $null = not readable)
        -Proof        : { ok; reason } -- its own db_owner user, granted AND read back in THIS run ($null = not proven)
      Returns { action = 'none' | 'remove' | 'keep'; reason }. FAIL SAFE: 'remove' ONLY with a proven db_owner user; an
      unproven grant or an unreadable membership KEEPS the membership (an updater without database rights cannot apply the
      schema, and that breaks every later update).
    #>
    param([bool]$KeepsUpdater, [AllowNull()][object]$Member, [AllowNull()][object]$Proof)
    if ($KeepsUpdater) { return [pscustomobject]@{ action = 'none'; reason = 'the switch keeps the updater in the SQL admin group -- nothing to do' } }
    if ($Member -eq $false) { return [pscustomobject]@{ action = 'none'; reason = 'the updater is not a member of the SQL admin group -- nothing to do' } }
    if ($null -eq $Member) { return [pscustomobject]@{ action = 'keep'; reason = 'the updater''s SQL admin group membership could not be read -- nothing removed' } }
    if ($null -eq $Proof -or -not [bool]$Proof.ok) {
        $why = if ($Proof -and "$($Proof.reason)".Trim()) { "$($Proof.reason)".Trim() } else { 'its own db_owner database user was not granted and read back in this run' }
        return [pscustomobject]@{ action = 'keep'; reason = "the updater STAYS in the SQL admin group: $why. Without that user it could not apply the schema, and every later update would fail" }
    }
    return [pscustomobject]@{ action = 'remove'; reason = "its own db_owner user is proven ($($Proof.reason)) -- the updater leaves the SQL admin group (owner decision d4a324be)" }
}

function Get-PimUpdaterAdminGroupMembership {
    <#
      READ-ONLY (d4a324be). Is the updater's identity a member of the SQL admin group? The group by its configured name, else
      the server's Entra admin read as a group (a RENAMED group, as Invoke-PimSqlAdminGroupSetupRelease does). Membership =
      the group's list (typed casts) OR the member's own side (checkMemberGroups: a role-assignable group's list can hide its
      members). Returns { groupId (''= no group); groupName; member ($true / $false / $null = not readable) }. Throws only
      when the group itself cannot be looked up.
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId,
          [Parameter(Mandatory)][string]$SqlResourceGroup, [Parameter(Mandatory)][string]$SqlServerName,
          [Parameter(Mandatory)][string]$UpdaterObjectId, [string]$GroupName = 'grp-pim-sql-admins')
    $oid = "$UpdaterObjectId".Trim()
    $flt = [uri]::EscapeDataString("displayName eq '$($GroupName.Replace("'", "''"))'")
    $grp = @((& $Graph -Method GET -Path ('/groups?$filter=' + $flt + '&$select=id,displayName')).value | Where-Object { $_ }) | Select-Object -First 1
    if (-not $grp) {
        $srvPath = "/subscriptions/$SubscriptionId/resourceGroups/$SqlResourceGroup/providers/Microsoft.Sql/servers/$SqlServerName"
        $adm = $null
        try { $adm = @((& $Arm -Method GET -Path "$srvPath/administrators?api-version=$($script:PimSqlApi)").value | Where-Object { $_ }) | Select-Object -First 1 } catch { $adm = $null }
        $sid = if ($adm) { "$($adm.properties.sid)".Trim() } else { '' }
        if (Test-PimSqlAdminGuid $sid) {
            try { $grp = & $Graph -Method GET -Path ("/groups/$sid" + '?$select=id,displayName') } catch { $grp = $null }
            if ($grp -and "$($grp.id)".Trim()) { if ("$($grp.displayName)".Trim()) { $GroupName = "$($grp.displayName)".Trim() } } else { $grp = $null }
        }
    }
    if (-not $grp) { return [pscustomobject]@{ groupId = ''; groupName = $GroupName; member = $false } }
    $gid = "$($grp.id)".Trim()
    $member = $null
    try {
        $ids = @(Get-PimGraphGroupMemberIds -Graph $Graph -GroupId $gid | ForEach-Object { "$_".ToLowerInvariant() })
        $side = Test-PimSqlAdminMemberSide -Graph $Graph -ObjectId $oid -GroupId $gid
        # ROLE-ASSIGNABLE-MEMBERS-READ-1: "not a member" ONLY from the member's side; a /members list that does not name it
        # (however many others it names) is no proof -- the group is role-assignable and its list can read short.
        $member = Get-PimSqlAdminMembershipVerdict -ListIds $ids -ObjectId $oid -MemberSide $side
    } catch { $member = $null }
    return [pscustomobject]@{ groupId = $gid; groupName = $GroupName; member = $member }
}

function Invoke-PimUpdaterAdminGroupExit {
    <#
      d4a324be MIGRATION (an EXISTING install whose updater is still a standing member of the SQL admin group). Run by the
      SETUP identity (Deploy-PimUpdateJob: the person / the Support-app session that runs the deploy) -- never by the
      updater: the group is ROLE-ASSIGNABLE, and changing its members needs a Privileged Role Administrator or
      RoleManagement.ReadWrite.Directory / the PIM-for-Groups assignment right, which the updater does not hold (framework G5a).
      ORDER (never reversed):
        1 read the membership (the group's list + the member's side, Remove-PimSqlAdminGroupMember's reads)
        2 -ProveDbOwner: a scriptblock returning { ok; reason } -- the caller's grant of the updater's db_owner user, READ
          BACK; called only when the updater is a member
        3 Get-PimUpdaterAdminGroupExitPlan: 'remove' only on a proven grant
        4 Remove-PimSqlAdminGroupMember, which reads the removal back
      Never throws. Returns { ok; action; member; proof; removed; kept; reason }. kept = the membership was left on purpose
      (fail safe) -- ok is $false then, so the caller REPORTS it.
    #>
    param(
        [Parameter(Mandatory)][scriptblock]$Graph,
        [Parameter(Mandatory)][scriptblock]$Arm,
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$SqlResourceGroup,
        [Parameter(Mandatory)][string]$SqlServerName,
        [AllowEmptyString()][string]$UpdaterObjectId,
        [Parameter(Mandatory)][scriptblock]$ProveDbOwner,
        [string]$GroupName = 'grp-pim-sql-admins',
        [string]$Label = 'the updater identity',
        [int]$PollSeconds = 5, [int]$PollCount = 24,
        [scriptblock]$Sleep = { param([int]$Seconds) Start-Sleep -Seconds $Seconds }
    )
    $out = [ordered]@{ ok = $true; action = 'none'; member = $null; proof = $null; removed = $false; kept = $false; reason = '' }
    $oid = "$UpdaterObjectId".Trim()
    if (-not (Test-PimSqlAdminGuid $oid)) { $out.ok = $false; $out.action = 'keep'; $out.kept = $true; $out.reason = 'the updater''s identity (object id) is not known -- its SQL admin group membership was not checked, nothing removed'; return [pscustomobject]$out }
    try {
        $ms = Get-PimUpdaterAdminGroupMembership -Graph $Graph -Arm $Arm -SubscriptionId $SubscriptionId -SqlResourceGroup $SqlResourceGroup `
                  -SqlServerName $SqlServerName -UpdaterObjectId $oid -GroupName $GroupName
        if (-not $ms.groupId) { $out.member = $false; $out.reason = "there is no SQL admin group '$GroupName' -- nothing to leave"; return [pscustomobject]$out }
        $gid = $ms.groupId; $GroupName = $ms.groupName
        $member = $ms.member
        $out.member = $member
        $proof = $null
        if ($member -eq $true) {
            try { $proof = & $ProveDbOwner } catch { $proof = [pscustomobject]@{ ok = $false; reason = "the db_owner read-back failed: $($_.Exception.Message)" } }
        }
        $out.proof = $proof
        $plan = Get-PimUpdaterAdminGroupExitPlan -KeepsUpdater ([bool](Get-PimSqlAdminGroupKeepsUpdater)) -Member $member -Proof $proof
        $out.action = $plan.action; $out.reason = $plan.reason
        if ($plan.action -eq 'keep') { $out.ok = $false; $out.kept = $true; return [pscustomobject]$out }
        if ($plan.action -ne 'remove') { return [pscustomobject]$out }
        $rm = Remove-PimSqlAdminGroupMember -Graph $Graph -MemberObjectId $oid -GroupObjectId $gid -GroupName $GroupName -Label $Label `
                 -PollSeconds $PollSeconds -PollCount $PollCount -Sleep $Sleep
        if ($rm.ok) {
            $out.removed = [bool]$rm.removed
            $out.reason = $(if ($rm.removed) { "$Label left '$GroupName' (read back); it reaches PIM's database as its own db_owner user" } else { "$Label was not a member of '$GroupName' -- nothing removed" })
        } else {
            $out.ok = $false; $out.kept = $true
            $out.reason = "$($rm.problem) -- $Label is STILL a member of '$GroupName' (its db_owner user is in place). A Privileged Role Administrator removes it (Entra admin center > Groups > $GroupName > Members), or re-run Deploy-PimUpdateJob.ps1 as one."
        }
    } catch {
        $out.ok = $false; $out.kept = $true; $out.action = 'keep'
        $out.reason = "the updater's SQL admin group membership could not be checked: $($_.Exception.Message) -- nothing removed"
    }
    return [pscustomobject]$out
}

function Test-PimSqlAdminGuid {
    param([AllowEmptyString()][AllowNull()][string]$Value)
    $g = [guid]::Empty
    return ([bool]"$Value".Trim() -and [guid]::TryParse("$Value".Trim(), [ref]$g))
}

function Test-PimSqlAdminPermissionError {
    <# PURE. Is this error text Graph/ARM refusing the CALLER (not a missing object)? #>
    param([AllowEmptyString()][string]$Text)
    return ("$Text" -match '(?i)Authorization_RequestDenied|Insufficient privileges|HTTP 403\b|AuthorizationFailed|\bForbidden\b')
}

function Get-PimSqlAdminGroupPlan {
    <#
      PURE. What converging an environment's SQL admin onto the group would change.
        -Group          : $null (absent) or { id; displayName }
        -CurrentMemberIds : object ids already in the group (typed-cast read)
        -DesiredMembers : @{ objectId; label } -- duplicates collapse, first label wins
        -CurrentAdmin   : $null (no Entra admin) or { sid; login; objectId } where objectId is the sid
                          resolved to a directory object ('' when it could not be resolved)
        -Mode           : converge     -- create the group if absent, add members, make it the admin
                          membersOnly  -- only add members, and only when the group already IS the admin
      Returns { mode; groupName; groupId; createGroup; add; present; refused; keepCurrentAdmin; adminIsGroup;
                setAdmin; blocked; changes; messages }.
    #>
    param(
        [string]$GroupName = 'grp-pim-sql-admins',
        [object]$Group,
        [AllowEmptyCollection()][string[]]$CurrentMemberIds = @(),
        [AllowEmptyCollection()][object[]]$DesiredMembers = @(),
        [object]$CurrentAdmin,
        [ValidateSet('converge', 'membersOnly')][string]$Mode = 'converge',
        [switch]$DoNotKeepCurrentAdmin
    )
    $msgs    = New-Object System.Collections.Generic.List[string]
    $add     = New-Object System.Collections.Generic.List[object]
    $present = New-Object System.Collections.Generic.List[object]
    $refused = New-Object System.Collections.Generic.List[object]
    $gid = if ($Group -and "$($Group.id)".Trim()) { "$($Group.id)".Trim() } else { '' }
    $adminSid = if ($CurrentAdmin) { "$($CurrentAdmin.sid)".Trim() } else { '' }
    $adminOid = if ($CurrentAdmin) { "$($CurrentAdmin.objectId)".Trim() } else { '' }
    $adminLogin = if ($CurrentAdmin) { "$($CurrentAdmin.login)".Trim() } else { '' }
    $adminIsGroup = [bool]($gid -and (($adminSid -and $adminSid -ieq $gid) -or ($adminOid -and $adminOid -ieq $gid)))
    $blocked = ''
    $keep = $null

    if ($Mode -eq 'membersOnly') {
        if (-not $gid) {
            $blocked = "the SQL admin group '$GroupName' does not exist -- nothing to join (Initialize-PimSqlAdminGroup.ps1 converges an environment onto it)"
        } elseif (-not $adminIsGroup) {
            $who = if ($adminLogin) { "'$adminLogin'" } elseif ($adminSid) { $adminSid } else { 'nobody' }
            $blocked = "'$GroupName' is not this SQL server's Entra admin (the admin is $who) -- membership would grant nothing, so none is added"
        }
        if ($blocked) {
            [void]$msgs.Add($blocked)
            return [pscustomobject]@{ mode = $Mode; groupName = $GroupName; groupId = $gid; createGroup = $false
                add = @(); present = @(); refused = @(); keepCurrentAdmin = $null; adminIsGroup = $adminIsGroup
                setAdmin = $false; blocked = $blocked; changes = 0; messages = @($msgs.ToArray()) }
        }
    }

    $wanted = New-Object System.Collections.Generic.List[object]
    foreach ($m in @($DesiredMembers)) { if ($null -ne $m) { [void]$wanted.Add($m) } }
    if ($Mode -eq 'converge' -and $CurrentAdmin -and -not $adminIsGroup -and -not $DoNotKeepCurrentAdmin) {
        if ($adminOid) {
            $keep = [pscustomobject]@{ objectId = $adminOid; label = "previous SQL admin ($(if ($adminLogin) { $adminLogin } else { $adminSid }))" }
            [void]$wanted.Add($keep)
        } else {
            $blocked = "the current SQL admin '$adminLogin' ($adminSid) could not be resolved to a directory object, so it cannot be kept as a member -- REFUSING to move the admin (it would lose access)"
            [void]$msgs.Add($blocked)
        }
    }

    $have = @{}
    foreach ($id in @($CurrentMemberIds)) { if ("$id".Trim()) { $have["$id".Trim().ToLowerInvariant()] = $true } }
    $seen = @{}
    foreach ($m in $wanted) {
        $oid = "$($m.objectId)".Trim()
        $label = if ("$($m.label)".Trim()) { "$($m.label)".Trim() } else { $oid }
        if (-not (Test-PimSqlAdminGuid $oid)) {
            [void]$refused.Add([pscustomobject]@{ objectId = $oid; label = $label; reason = 'not an object id' }); continue
        }
        $k = $oid.ToLowerInvariant()
        if ($seen.ContainsKey($k)) { continue }
        $seen[$k] = $true
        if ($gid -and $k -eq $gid.ToLowerInvariant()) {
            [void]$refused.Add([pscustomobject]@{ objectId = $oid; label = $label; reason = 'is the group itself -- a group is never made a member of itself' })
            continue
        }
        $entry = [pscustomobject]@{ objectId = $oid; label = $label }
        if ($have.ContainsKey($k)) { [void]$present.Add($entry) } else { [void]$add.Add($entry) }
    }
    foreach ($r in $refused) { [void]$msgs.Add("refused member $($r.label): $($r.reason)") }

    # SEC-32 (2026-10-04, as SI's Set-SISqlAdminGroup): an EXISTING group that is NOT role-assignable is never MADE the SQL
    # admin -- adopting it would hand tier-0 control to anyone who can edit a plain group. A group that already IS the
    # admin is still only reported (the access of every member hangs on it; migrating is the operator's one-time step).
    if (-not $blocked -and $Mode -eq 'converge' -and $gid -and -not $adminIsGroup -and $Group -and
        $Group.PSObject.Properties['isAssignableToRole'] -and $null -ne $Group.isAssignableToRole -and -not [bool]$Group.isAssignableToRole) {
        $blocked = "'$GroupName' ($gid) exists but is NOT role-assignable -- it is NOT made the SQL admin (anyone who can edit a plain group could take the store). Create a role-assignable group (a new name, or delete this one first) as a Privileged Role Administrator; the current admin stays."
        [void]$msgs.Add($blocked)
    }
    $create = ($Mode -eq 'converge' -and -not $gid)
    $setAdmin = ($Mode -eq 'converge' -and -not $adminIsGroup -and -not $blocked)
    if ($create)   { [void]$msgs.Add("create ROLE-ASSIGNABLE security group '$GroupName'") }
    foreach ($a in $add) { [void]$msgs.Add("add member $($a.label) ($($a.objectId))") }
    if ($setAdmin) { [void]$msgs.Add("make '$GroupName' the SQL server's Entra admin (was $(if ($adminLogin) { "'$adminLogin'" } else { 'none' }))") }
    $changes = [int]$create + $add.Count + [int]$setAdmin
    if (-not $changes -and -not $blocked) { [void]$msgs.Add("no changes -- '$GroupName' is the admin and holds every member") }
    return [pscustomobject]@{
        mode = $Mode; groupName = $GroupName; groupId = $gid; createGroup = $create
        add = @($add.ToArray()); present = @($present.ToArray()); refused = @($refused.ToArray())
        keepCurrentAdmin = $keep; adminIsGroup = $adminIsGroup; setAdmin = $setAdmin; blocked = $blocked
        changes = $changes; messages = @($msgs.ToArray())
    }
}

function Get-PimGraphGroupMemberIds {
    <#
      Object ids of a group's members, read through the TYPED casts (Graph fact 1: the untyped list
      returned 0 service principals app-only) and unioned with the untyped list. Follows paging.
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$GroupId)
    $ids = New-Object System.Collections.Generic.List[string]
    $seen = @{}
    foreach ($suffix in @('/microsoft.graph.servicePrincipal', '/microsoft.graph.user', '/microsoft.graph.group', '')) {
        $path = "/groups/$GroupId/members$suffix" + '?$select=id&$top=999'
        $guard = 0
        while ($path -and $guard -lt 50) {
            $guard++
            $page = & $Graph -Method GET -Path $path
            foreach ($o in @($page.value)) {
                $id = "$($o.id)".Trim()
                if ($id -and -not $seen.ContainsKey($id.ToLowerInvariant())) { $seen[$id.ToLowerInvariant()] = $true; [void]$ids.Add($id) }
            }
            $next = ''
            if ($page -and $page.PSObject.Properties['@odata.nextLink']) { $next = "$($page.'@odata.nextLink')" }
            $path = if ($next) { $next } else { '' }
        }
    }
    return @($ids.ToArray())
}

function Resolve-PimDirectoryObjectId {
    <#
      A SQL admin 'sid' is a directory object id, or for some applications their APP id. Try the object id
      first, then the app id. Returns '' when neither resolves.
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [AllowEmptyString()][string]$Sid)
    $s = "$Sid".Trim()
    if (-not (Test-PimSqlAdminGuid $s)) { return '' }
    try { $o = & $Graph -Method GET -Path ("/directoryObjects/$s" + '?$select=id'); if ("$($o.id)".Trim()) { return "$($o.id)".Trim() } } catch { }
    try { $o = & $Graph -Method GET -Path ("/servicePrincipals(appId='$s')" + '?$select=id'); if ("$($o.id)".Trim()) { return "$($o.id)".Trim() } } catch { }
    return ''
}

function Resolve-PimServicePrincipalObjectId {
    <# The service principal object id for an app id. Throws when it does not exist. #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$AppId)
    $o = & $Graph -Method GET -Path ("/servicePrincipals(appId='$("$AppId".Trim())')" + '?$select=id,displayName')
    if (-not "$($o.id)".Trim()) { throw "no service principal for app id $AppId" }
    return "$($o.id)".Trim()
}

function Resolve-PimSqlServerFromFqdn {
    <#
      The SQL server resource for an FQDN or bare name, searched across the subscription (the server may
      live in another resource group). Returns { id; name; resourceGroup } or $null.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$Server)
    $name = ("$Server".Trim() -replace '^tcp:', '' -replace ',\d+$', '').Split('.')[0].ToLowerInvariant()
    if (-not $name) { return $null }
    $list = & $Arm -Method GET -Path "/subscriptions/$SubscriptionId/providers/Microsoft.Sql/servers?api-version=$($script:PimSqlApi)"
    foreach ($s in @($list.value)) {
        if ("$($s.name)".ToLowerInvariant() -eq $name) {
            $rg = ''
            if ("$($s.id)" -match '(?i)/resourceGroups/([^/]+)/') { $rg = $Matches[1] }
            return [pscustomobject]@{ id = "$($s.id)"; name = "$($s.name)"; resourceGroup = $rg }
        }
    }
    return $null
}

function Invoke-PimSqlAdminGroup {
    <#
      Converge (or, -Mode membersOnly, join) an environment's SQL admin group. Reads everything first,
      plans with Get-PimSqlAdminGroupPlan, applies, then READS EVERYTHING BACK. Never throws for a Graph
      or ARM refusal -- returns { ok; applied; permissionDenied; problems } so a caller decides.
        -Graph / -Arm : scriptblocks param([string]$Method, [string]$Path, [object]$Body) that return the
                        parsed response and throw "<METHOD> <path> -> HTTP <code> : <detail>" on failure
        -Members      : @{ objectId; label }
    #>
    param(
        [Parameter(Mandatory)][scriptblock]$Graph,
        [Parameter(Mandatory)][scriptblock]$Arm,
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$SqlServerName,
        [Parameter(Mandatory)][string]$TenantId,
        [string]$GroupName = 'grp-pim-sql-admins',
        [string]$GroupObjectId,
        [AllowEmptyCollection()][object[]]$Members = @(),
        [ValidateSet('converge', 'membersOnly')][string]$Mode = 'converge',
        [switch]$DoNotKeepCurrentAdmin,
        [switch]$PlanOnly,
        [int]$PollSeconds = 5,
        [int]$PollCount = 36,
        [scriptblock]$Sleep = { param([int]$Seconds) Start-Sleep -Seconds $Seconds },
        # SQLADMIN-SUPPORT-NEVER-1 review 1: the Invardia Support app's KNOWN ids (client id / service principal object id) -- a member
        # with one of them is refused also without the tag or the display name
        [AllowEmptyCollection()][string[]]$SupportIds = @()
    )
    $problems = New-Object System.Collections.Generic.List[string]
    $notes    = New-Object System.Collections.Generic.List[string]
    $findings = New-Object System.Collections.Generic.List[string]   # SEC-32: security findings the operator acts on (not failures)
    $state    = @{ denied = $false; roleAssignable = $null }
    $srvPath  = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.Sql/servers/$SqlServerName"
    $result = {
        param($plan, $applied, $extra)
        $o = [ordered]@{
            ok = ($problems.Count -eq 0); applied = [bool]$applied; permissionDenied = [bool]$state.denied
            groupName = $GroupName; groupId = $(if ($plan) { "$($plan.groupId)" } else { '' })
            created = $false; added = @(); present = @(); refused = @(); adminChanged = $false
            adminBefore = ''; adminIsGroup = $false; adAuthOnlyBefore = $null; adAuthOnlyAfter = $null
            blocked = $(if ($plan) { "$($plan.blocked)" } else { '' }); plan = $plan
            roleAssignable = $state.roleAssignable; notRoleAssignable = ($state.roleAssignable -eq $false)
            securityFindings = @($findings.ToArray())
            problems = @($problems.ToArray()); notes = @($notes.ToArray())
        }
        foreach ($e in @($extra)) { if ($e) { foreach ($k in @($e.Keys)) { $o[$k] = $e[$k] } } }
        [pscustomobject]$o
    }
    $fail = {
        param([string]$What, $Err)
        $t = "$Err"
        if (Test-PimSqlAdminPermissionError $t) { $state.denied = $true }
        [void]$problems.Add("$What`: $t")
    }

    # ---- read: the group --------------------------------------------------------------------------
    $group = $null
    try {
        if ("$GroupObjectId".Trim()) {
            $group = & $Graph -Method GET -Path ("/groups/$("$GroupObjectId".Trim())" + '?$select=id,displayName,securityEnabled,isAssignableToRole')
            if ($group -and "$($group.displayName)".Trim()) { $GroupName = "$($group.displayName)".Trim() }
        } else {
            $flt = [uri]::EscapeDataString("displayName eq '$($GroupName.Replace("'", "''"))'")
            $found = @((& $Graph -Method GET -Path ('/groups?$filter=' + $flt + '&$select=id,displayName,securityEnabled,isAssignableToRole')).value | Where-Object { $_ })
            if ($found.Count -gt 1) {
                [void]$problems.Add("$($found.Count) groups are named '$GroupName' -- ambiguous; pass -GroupObjectId")
                return (& $result $null $false @{})
            }
            if ($found.Count -eq 1) { $group = $found[0] }
        }
        if ($group -and $group.PSObject.Properties['securityEnabled'] -and $group.securityEnabled -eq $false) {
            [void]$problems.Add("'$GroupName' ($($group.id)) is not a SECURITY group -- Azure SQL cannot use it as an admin")
            return (& $result $null $false @{})
        }
        # SEC-32: an EXISTING group that is not role-assignable is REPORTED, never deleted or recreated here (see the header).
        if ($group) {
            if ($group.PSObject.Properties['isAssignableToRole'] -and $null -ne $group.isAssignableToRole) {
                $state.roleAssignable = [bool]$group.isAssignableToRole
                if (-not $state.roleAssignable) {
                    [void]$findings.Add(("SECURITY FINDING: '$GroupName' ($($group.id)) is the SQL admin group but is NOT role-assignable -- any Groups " +
                        "Administrator, User Administrator or owner of it can add themselves, rewrite desired state and have the engine grant them " +
                        "Global Administrator (tier 1 -> tier 0). isAssignableToRole can only be set at creation: migrate ONCE, as a Privileged Role " +
                        "Administrator, to a new role-assignable group (the steps are in the header of tools/setup/_PimSqlAdminGroup.ps1). Nothing was changed."))
                }
            } else {
                [void]$notes.Add("could not read isAssignableToRole of '$GroupName' -- whether it is protected as tier 0 is NOT known")
            }
        }
    } catch { & $fail "read group '$GroupName'" $_.Exception.Message; return (& $result $null $false @{}) }

    # ---- read: the current Entra admin and AD-only -----------------------------------------------
    $admin = $null
    try {
        $list = & $Arm -Method GET -Path "$srvPath/administrators?api-version=$($script:PimSqlApi)"
        $a = @($list.value | Where-Object { $_ }) | Select-Object -First 1
        if ($a) {
            $sid = "$($a.properties.sid)".Trim()
            $oid = if ($group -and $sid -ieq "$($group.id)") { $sid } else { Resolve-PimDirectoryObjectId -Graph $Graph -Sid $sid }
            $admin = [pscustomobject]@{ sid = $sid; login = "$($a.properties.login)"; objectId = $oid }
        }
    } catch { & $fail "read the Entra admin of $SqlServerName" $_.Exception.Message; return (& $result $null $false @{}) }
    # 33.0 item 5 (2026-10-20): membersOnly, no -GroupObjectId and NO group under the configured name: the server's Entra
    # admin, when it IS a group, is read by its object id (the admin's sid) -- a RENAMED SQL admin group is still joined.
    # Only when the name finds nothing: a group that does carry the configured name stays the one used (today's behaviour),
    # and converge never adopts another group. A user / an application as admin answers 404 here -> blocked as before.
    if (-not $group -and $Mode -eq 'membersOnly' -and -not "$GroupObjectId".Trim() -and $admin -and (Test-PimSqlAdminGuid "$($admin.sid)")) {
        $byId = $null
        try { $byId = & $Graph -Method GET -Path ("/groups/$("$($admin.sid)".Trim())" + '?$select=id,displayName,securityEnabled,isAssignableToRole') } catch { $byId = $null }
        if ($byId -and "$($byId.id)".Trim() -and -not ($byId.PSObject.Properties['securityEnabled'] -and $byId.securityEnabled -eq $false)) {
            [void]$notes.Add("no group is named '$GroupName' -- the server's Entra admin group '$("$($byId.displayName)".Trim())' ($($byId.id)) is the SQL admin group (found by its id)")
            $group = $byId
            if ("$($byId.displayName)".Trim()) { $GroupName = "$($byId.displayName)".Trim() }
            $admin.objectId = "$($byId.id)".Trim()
            if ($byId.PSObject.Properties['isAssignableToRole'] -and $null -ne $byId.isAssignableToRole) { $state.roleAssignable = [bool]$byId.isAssignableToRole }
        }
    }
    $adOnlyBefore = $null
    try {
        $ao = & $Arm -Method GET -Path "$srvPath/azureADOnlyAuthentications/Default?api-version=$($script:PimSqlApi)"
        if ($ao -and $ao.properties -and $null -ne $ao.properties.azureADOnlyAuthentication) { $adOnlyBefore = [bool]$ao.properties.azureADOnlyAuthentication }
    } catch { [void]$notes.Add("Entra-only authentication could not be read before: $($_.Exception.Message)") }

    # ---- read: members ----------------------------------------------------------------------------
    $memberIds = @()
    if ($group) {
        try { $memberIds = @(Get-PimGraphGroupMemberIds -Graph $Graph -GroupId "$($group.id)") }
        catch { & $fail "read members of '$GroupName'" $_.Exception.Message; return (& $result $null $false @{}) }
        # ROLE-ASSIGNABLE-MEMBERS-READ-1: a desired member the list does not name is asked from ITS side (a role-assignable
        # group's /members can read short) -- so the plan sees it as present and never re-adds a member that is there
        $listSet = @{}; foreach ($x in $memberIds) { $listSet["$x".ToLowerInvariant()] = $true }
        foreach ($dm in @($Members | Where-Object { $_ -and "$($_.objectId)".Trim() })) {
            $dmo = "$($dm.objectId)".Trim().ToLowerInvariant()
            if ($listSet.ContainsKey($dmo) -or $dmo -eq "$($group.id)".Trim().ToLowerInvariant()) { continue }
            if ((Test-PimSqlAdminMemberSide -Graph $Graph -ObjectId $dmo -GroupId "$($group.id)") -eq $true) { $memberIds = @($memberIds) + @($dmo); $listSet[$dmo] = $true }
        }
    }

    $plan = Get-PimSqlAdminGroupPlan -GroupName $GroupName -Group $group -CurrentMemberIds $memberIds -DesiredMembers $Members `
                -CurrentAdmin $admin -Mode $Mode -DoNotKeepCurrentAdmin:$DoNotKeepCurrentAdmin
    $base = @{ adminBefore = $(if ($admin) { "$($admin.login)" } else { '' }); adminIsGroup = $plan.adminIsGroup; adAuthOnlyBefore = $adOnlyBefore
               present = @($plan.present); refused = @($plan.refused) }
    if ($Mode -eq 'converge' -and $plan.blocked) { [void]$problems.Add($plan.blocked) }
    if ($PlanOnly -or ($Mode -eq 'membersOnly' -and $plan.blocked)) { return (& $result $plan $false $base) }

    # ---- apply: the group -------------------------------------------------------------------------
    $gid = "$($plan.groupId)"
    $created = $false
    if ($plan.createGroup) {
        $nick = (($GroupName -replace '[^A-Za-z0-9]', '').ToLowerInvariant())
        if (-not $nick) { $nick = 'pimsqladmins' }
        try {
            # SEC-32: ROLE-ASSIGNABLE, so only Privileged Role Administrators can change who administers the store.
            # Settable ONLY here, at creation. Needs RoleManagement.ReadWrite.Directory on top of Group.Create.
            $g = & $Graph -Method POST -Path '/groups' -Body ([ordered]@{
                    displayName = $GroupName; mailEnabled = $false; mailNickname = $nick; securityEnabled = $true
                    isAssignableToRole = $true
                    description = 'PIM4EntraPS: Entra admin of the environment SQL server (the database job identity). Role-assignable: tier 0.' })
            $gid = "$($g.id)".Trim()
            if (-not $gid) { throw 'the create returned no id' }
            $created = $true
            $state.roleAssignable = $true
            # A new group is not readable everywhere at once; wait until it is before adding members.
            $seenGroup = $false
            for ($i = 0; $i -lt $PollCount; $i++) {
                try { $gr = & $Graph -Method GET -Path ("/groups/$gid" + '?$select=id'); if ("$($gr.id)" -ieq $gid) { $seenGroup = $true; break } } catch { }
                & $Sleep $PollSeconds
            }
            if (-not $seenGroup) { [void]$notes.Add("the new group $gid was not readable after $($PollCount * $PollSeconds)s -- continuing") }
        } catch {
            $why = "$($_.Exception.Message)"
            if (Test-PimSqlAdminPermissionError $why) {
                $why += ' -- creating a ROLE-ASSIGNABLE group needs Graph RoleManagement.ReadWrite.Directory in addition to Group.Create; a plain group is NOT created instead'
            }
            & $fail "create group '$GroupName'" $why
            return (& $result $plan $false @($base, @{ created = $false }))
        }
    }

    # ---- apply: members (Graph fact 2: "already exist" is success) -------------------------------
    $added = New-Object System.Collections.Generic.List[object]
    foreach ($m in @($plan.add)) {
        if ("$($m.objectId)" -ieq $gid) { continue }   # Graph fact 4, re-checked against a freshly created id
        # SQLADMIN-SUPPORT-NEVER-1 (decision 2e3e8e43): the Invardia Support app is NEVER added -- also not for the length of an
        # installation. A member that cannot be proven NOT to be it is not added either (its database work goes through the
        # installation's own database job).
        $isSup = Test-PimSqlAdminMemberIsSupportApp -Graph $Graph -ObjectId "$($m.objectId)" -KnownIds $SupportIds
        if ($isSup -ne $false) {
            & $fail "add $($m.label) ($($m.objectId)) to '$GroupName'" $(if ($isSup) { 'it is the Invardia Support app, which is never a member of the SQL admin group (its database work goes through the installation''s database job)' } else { 'it could not be proven not to be the Invardia Support app (the read failed) -- not added; run again' })
            continue
        }
        $ok = $false; $last = ''
        foreach ($d in @(0, 5, 10, 20)) {
            if ($d) { & $Sleep $d }
            try {
                [void](& $Graph -Method POST -Path "/groups/$gid/members/`$ref" -Body @{ '@odata.id' = "$($script:PimGraphBase)/directoryObjects/$($m.objectId)" })
                $ok = $true; break
            } catch {
                $last = "$($_.Exception.Message)"
                if ($last -match '(?i)already exist') { $ok = $true; break }
                if (Test-PimSqlAdminPermissionError $last) { break }
                if ($last -notmatch '(?i)HTTP 404\b|Request_ResourceNotFound|does not exist') { break }   # only replication lag is retried
            }
        }
        if (-not $ok -and $state.roleAssignable -eq $true -and (Test-PimSqlAdminPermissionError $last)) {
            $last += ' -- members of a ROLE-ASSIGNABLE group can only be changed with RoleManagement.ReadWrite.Directory (or by a Privileged Role Administrator)'
        }
        if ($ok) { [void]$added.Add($m) } else { & $fail "add $($m.label) ($($m.objectId)) to '$GroupName'" $last }
    }

    # ---- apply: the Entra admin (ARM fact 3: asynchronous) ---------------------------------------
    $adminChanged = $false
    if ($plan.setAdmin -and -not $problems.Count) {
        try {
            [void](& $Arm -Method PUT -Path "$srvPath/administrators/ActiveDirectory?api-version=$($script:PimSqlApi)" -Body ([ordered]@{
                        properties = [ordered]@{ administratorType = 'ActiveDirectory'; login = $GroupName; sid = $gid; tenantId = $TenantId } }))
            $adminChanged = $true
        } catch { & $fail "make '$GroupName' the Entra admin of $SqlServerName" $_.Exception.Message }
    } elseif ($plan.setAdmin) {
        [void]$notes.Add("the Entra admin was NOT moved to '$GroupName' because a member could not be added -- the previous admin keeps it")
    }

    # ---- read back ------------------------------------------------------------------------------
    $adminIsGroupAfter = [bool]$plan.adminIsGroup
    if ($gid -and ($adminChanged -or $plan.adminIsGroup)) {
        $adminIsGroupAfter = $false
        for ($i = 0; $i -lt $PollCount; $i++) {
            try {
                $cur = & $Arm -Method GET -Path "$srvPath/administrators/ActiveDirectory?api-version=$($script:PimSqlApi)"
                if ("$($cur.properties.sid)".Trim() -ieq $gid) { $adminIsGroupAfter = $true; break }
            } catch { }
            if (-not $adminChanged) { break }
            & $Sleep $PollSeconds
        }
        if (-not $adminIsGroupAfter) { [void]$problems.Add("read-back: the Entra admin of $SqlServerName is not '$GroupName' ($gid)$(if ($adminChanged) { " after $($PollCount * $PollSeconds)s" })") }
    }
    if ($gid) {
        try {
            # TRAP: a member ADDED seconds ago is not listed yet (Graph replication). Measured on a test tenant 2026-09-15: the
            # POST succeeded, the immediate read-back missed it, the deploy reported "is NOT a member" and fell
            # through to the contained-user step -- while a read a minute later listed it. So when this run added
            # members, the read-back polls (same bound as the admin read-back) before calling anything missing.
            $wantIds = @(@(@($plan.add) + @($plan.present)) | Where-Object { "$($_.objectId)" -ine $gid } | ForEach-Object { "$($_.objectId)".ToLowerInvariant() })
            $after = @(); $afterSet = @{}
            for ($i = 0; $i -lt [Math]::Max(1, $PollCount); $i++) {
                $after = @(Get-PimGraphGroupMemberIds -Graph $Graph -GroupId $gid)
                $afterSet = @{}; foreach ($x in $after) { $afterSet["$x".ToLowerInvariant()] = $true }
                # ROLE-ASSIGNABLE-MEMBERS-READ-1: a wanted member the list does not name is asked from ITS side before it is
                # called missing (a role-assignable group's /members can read short)
                foreach ($wid in @($wantIds | Where-Object { -not $afterSet.ContainsKey($_) })) {
                    if ((Test-PimSqlAdminMemberSide -Graph $Graph -ObjectId $wid -GroupId $gid) -eq $true) { $afterSet[$wid] = $true }
                }
                if (-not $added.Count -or -not @($wantIds | Where-Object { -not $afterSet.ContainsKey($_) }).Count) { break }
                & $Sleep $PollSeconds
            }
            foreach ($m in @(@($plan.add) + @($plan.present))) {
                if ("$($m.objectId)" -ieq $gid) { continue }
                if (-not $afterSet.ContainsKey("$($m.objectId)".ToLowerInvariant())) { [void]$problems.Add("read-back: $($m.label) ($($m.objectId)) is NOT a member of '$GroupName'") }
            }
            if ($afterSet.ContainsKey($gid.ToLowerInvariant())) { [void]$problems.Add("read-back: '$GroupName' is a member of ITSELF -- remove it") }
        } catch { [void]$problems.Add("read-back of the members of '$GroupName' failed: $($_.Exception.Message)") }
    }
    $adOnlyAfter = $null
    try {
        $ao2 = & $Arm -Method GET -Path "$srvPath/azureADOnlyAuthentications/Default?api-version=$($script:PimSqlApi)"
        if ($ao2 -and $ao2.properties -and $null -ne $ao2.properties.azureADOnlyAuthentication) { $adOnlyAfter = [bool]$ao2.properties.azureADOnlyAuthentication }
    } catch { }
    if ($adOnlyBefore -eq $true -and $adOnlyAfter -ne $true) { [void]$problems.Add("read-back: Entra-only authentication was ON before and is not ON now") }

    return (& $result $plan $true @($base, @{ groupId = $gid; created = $created; added = @($added.ToArray()); adminChanged = $adminChanged
                                               adminIsGroup = $adminIsGroupAfter; adAuthOnlyAfter = $adOnlyAfter }))
}

function Invoke-PimSqlAdminGroupStep {
    <#
      Resolve WHO belongs in the group for one environment, then Invoke-PimSqlAdminGroup. Used by the
      script and by both deploy scripts, so the member list cannot differ between them.
        environment identity : NEVER (PIM 100.156 B / framework 12.23 P5; NAMING-PROGRAMME-1 1b: the image-pull identity holds
                               AcrPull only -- -EnvironmentIdentityName still binds and is refused with a note)
        SQL identity         : -SqlAdminIdentityName, else id-pim-sqlsetup, else the one old id-pim-sql-<token> in the group (private SQL)
        updater identity     : -UpdateJobName's system-assigned identity, when the job exists AND
                               Get-PimSqlAdminGroupKeepsUpdater (the one switch) says so
        Invardia Support app : -SupportAppId / -SupportObjectId (old names -TroubleshootingAppId / -TroubleshootingObjectId still bind)
                               OPEN-01: NEVER added -- a note says so (no standing database administrator)
        setup identity       : -SetupIdentityAppId -- the application THIS setup runs as (a build), added for the setup
        extras               : -ExtraMembers @{ objectId; label } and -ExtraMemberObjectIds
      -NoDiscovery skips the two identity look-ups (a caller that knows exactly whom to add).
      Returns the Invoke-PimSqlAdminGroup result plus { members (resolved) }.
    #>
    param(
        [Parameter(Mandatory)][scriptblock]$Graph,
        [Parameter(Mandatory)][scriptblock]$Arm,
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$SqlServerName,
        [string]$SqlResourceGroup,
        [string]$GroupName = 'grp-pim-sql-admins',
        [string]$GroupObjectId,
        [string]$EnvironmentIdentityName,
        [string]$SqlAdminIdentityName,
        [string]$UpdateJobName = 'ca-pim-update',
        [Alias('TroubleshootingAppId')][string]$SupportAppId,
        [Alias('TroubleshootingObjectId')][string]$SupportObjectId,
        [string]$SetupIdentityAppId,
        [AllowEmptyCollection()][object[]]$ExtraMembers = @(),
        [AllowEmptyCollection()][string[]]$ExtraMemberObjectIds = @(),
        # review 1: more ids of the Invardia Support app the caller knows (the signed-in Support app's client id) -- refused as members
        [AllowEmptyCollection()][string[]]$RefuseIds = @(),
        [ValidateSet('converge', 'membersOnly')][string]$Mode = 'converge',
        [switch]$NoDiscovery,
        [switch]$DoNotKeepCurrentAdmin,
        [switch]$PlanOnly,
        [int]$PollSeconds = 5,
        [int]$PollCount = 36,
        [scriptblock]$Sleep = { param([int]$Seconds) Start-Sleep -Seconds $Seconds }
    )
    $members = New-Object System.Collections.Generic.List[object]
    $resolveProblems = New-Object System.Collections.Generic.List[string]
    $resolveNotes = New-Object System.Collections.Generic.List[string]
    $rgPath = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"

    if (-not $NoDiscovery) {
        $uamis = @()
        try { $uamis = @((& $Arm -Method GET -Path "$rgPath/providers/Microsoft.ManagedIdentity/userAssignedIdentities?api-version=$($script:PimMiApi)").value | Where-Object { $_ }) }
        catch { [void]$resolveProblems.Add("list the user-assigned identities in $ResourceGroup`: $($_.Exception.Message)") }
        $pick = {
            param([string]$Named, [string]$Pattern, [string]$NotPattern, [string]$What)
            if ("$Named".Trim()) {
                $hit = @($uamis | Where-Object { "$($_.name)" -ieq "$Named".Trim() })
                if (-not $hit.Count) { [void]$resolveProblems.Add("$What '$Named' was not found in $ResourceGroup"); return }
            } else {
                $hit = @($uamis | Where-Object { "$($_.name)" -match $Pattern -and (-not $NotPattern -or "$($_.name)" -notmatch $NotPattern) })
                if ($hit.Count -gt 1) { [void]$resolveNotes.Add("$($hit.Count) candidates for the $What ($(@($hit.name) -join ', ')) -- pass its name explicitly; none added"); return }
                if (-not $hit.Count) { [void]$resolveNotes.Add("no $What found in $ResourceGroup"); return }
            }
            $pid0 = "$($hit[0].properties.principalId)".Trim()
            if (-not $pid0) { [void]$resolveProblems.Add("$What '$($hit[0].name)' has no principalId"); return }
            [void]$members.Add([pscustomobject]@{ objectId = $pid0; label = "$What $($hit[0].name)" })
        }
        # PIM 100.156 B (framework 12.23 P5): the environment identity only pulls the image -- it is not discovered.
        # NAMING-PROGRAMME-1 (Invardia-agreed 2026-12-12, point 1b): it is NEVER added either, also not when named: the image-pull
        # identity (id-pim-pull; id-pim-<token> at an existing install) holds AcrPull on the registry and nothing else. A
        # membership it already holds is NOT removed here (RIGHTS-1 point 4: report, never remove) -- the note says so.
        if ("$EnvironmentIdentityName".Trim()) { [void]$resolveNotes.Add("-EnvironmentIdentityName '$("$EnvironmentIdentityName".Trim())' is NOT added: the image-pull identity only pulls the image (AcrPull on the registry, its only right). A membership it already holds is reported, never removed here.") }
        else { [void]$resolveNotes.Add('the image-pull identity (id-pim-pull / id-pim-<token>) is not a member (it only pulls the image)') }
        # The SQL setup identity: -SqlAdminIdentityName when named; else the standard id-pim-sqlsetup (a new install) FIRST, then
        # the ONE old id-pim-sql-<token> (an existing install, renamed only by the programme's rename run).
        if ("$SqlAdminIdentityName".Trim()) { & $pick $SqlAdminIdentityName '' '' 'SQL identity' }
        else {
            $sqlStdName = if (Get-Command Get-PimSqlSetupIdentityName -ErrorAction SilentlyContinue) { Get-PimSqlSetupIdentityName } else { 'id-pim-sqlsetup' }
            if (@($uamis | Where-Object { "$($_.name)" -ieq $sqlStdName }).Count) { & $pick $sqlStdName '' '' 'SQL identity' }
            else { & $pick '' '^(?i)id-pim-sql-[a-z0-9]+$' '' 'SQL identity' }
        }
    }
    if ("$UpdateJobName".Trim() -and -not (Get-PimSqlAdminGroupKeepsUpdater)) {
        [void]$resolveNotes.Add("$("$UpdateJobName".Trim()) is not a member: the updater reaches the store as its own contained user (pim_updater and db_ddladmin; an installation made before 3.1.97 may keep db_owner on PIM's database; owner decision d4a324be)")
    } elseif ("$UpdateJobName".Trim()) {
        # CR5 step 2 (PIM 100.149): the updater is ca-pim-update at every install made before the new names and
        # caj-pim-updater at a new one. The named job is read first (as always); only when it is NOT there and the name is
        # one of the updater role's names is the role's other name read (never anything else).
        $updNames = @("$UpdateJobName".Trim())
        if ((Get-Command Test-PimInstallNameIsRole -ErrorAction SilentlyContinue) -and (Test-PimInstallNameIsRole -Role updater -Name $UpdateJobName)) { $updNames = @(Get-PimInstallNameCandidates -Role updater -Preferred "$UpdateJobName".Trim()) }
        for ($ui = 0; $ui -lt $updNames.Count; $ui++) {
            $UpdateJobName = $updNames[$ui]
            try {
                $job = & $Arm -Method GET -Path "$rgPath/providers/Microsoft.App/jobs/$("$UpdateJobName".Trim())?api-version=$($script:PimJobApi)"
                # IDENTITY-MOVE-1 (3.0.67): a MOVED updater (signs in as id-pim-updater) is NEVER put in the SQL admin group --
                # SEC-09: the database job is the only standing member; its retired system identity is not re-added either.
                $updSi = Get-PimSignInIdentity -Resource $job
                if ("$($updSi.kind)" -eq 'user') { Write-Verbose "$UpdateJobName signs in as $($updSi.name): not a SQL admin group member" }
                elseif ("$($updSi.principalId)".Trim()) { [void]$members.Add([pscustomobject]@{ objectId = "$($updSi.principalId)".Trim(); label = "updater identity $UpdateJobName" }) }
                else { [void]$resolveProblems.Add("$UpdateJobName has no identity it signs in as ($($updSi.reason))") }
                break
            } catch {
                $m = "$($_.Exception.Message)"
                $notThere = ($m -match '(?i)HTTP 404\b|ResourceNotFound|was not found')
                if ($notThere -and $ui -lt ($updNames.Count - 1)) { continue }
                if ($notThere) { [void]$resolveNotes.Add("$($updNames[0]) does not exist yet -- Deploy-PimUpdateJob.ps1 adds its identity when it creates it") }
                else { [void]$resolveProblems.Add("read $UpdateJobName`: $m") }
            }
        }
    }
    # OPEN-01 (framework SECAUDIT-1a): the Invardia Support app is NEVER added -- not a standing SQL administrator. Its one
    # standing database right is the read-only user (Grant-PimSupportAccess / Grant-PimSupportSqlAccess); admin rights while a support session is open or a support ticket is active (closed after 8 hours at the latest; opened again while a ticket is active). Named here, it is said and left out (a membership an earlier version gave is not
    # removed by THIS step: the support session's close takes it back -- SECAUDIT-1a, owner 2026-12-04 -- or the customer's
    # Grant-PimSupportAccess.ps1 -Remove).
    if ("$SupportObjectId".Trim() -or "$SupportAppId".Trim()) {
        [void]$resolveNotes.Add('the Invardia Support app is not added to the SQL admin group (no standing database administrator; its read-only database user comes from Grant-PimSupportAccess.ps1)')
    }
    # The identity THIS setup runs as (a build's certificate application): a member for the length of the setup, like the
    # deploy identity of an install. Named by its application id; the caller decides whether it is released at the end.
    if ("$SetupIdentityAppId".Trim()) {
        try { [void]$members.Add([pscustomobject]@{ objectId = (Resolve-PimServicePrincipalObjectId -Graph $Graph -AppId $SetupIdentityAppId); label = "setup identity (app $("$SetupIdentityAppId".Trim()))" }) }
        catch { [void]$resolveProblems.Add("resolve the setup identity (app $SetupIdentityAppId): $($_.Exception.Message)") }
    }
    foreach ($x in @($ExtraMembers)) { if ($x) { [void]$members.Add($x) } }
    foreach ($x in @($ExtraMemberObjectIds)) { if ("$x".Trim()) { [void]$members.Add([pscustomobject]@{ objectId = "$x".Trim(); label = 'extra member' }) } }

    $sqlRg = if ("$SqlResourceGroup".Trim()) { "$SqlResourceGroup".Trim() } else { $ResourceGroup }
    $r = Invoke-PimSqlAdminGroup -Graph $Graph -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $sqlRg -SqlServerName $SqlServerName `
            -TenantId $TenantId -GroupName $GroupName -GroupObjectId $GroupObjectId -Members @($members.ToArray()) -Mode $Mode `
            -DoNotKeepCurrentAdmin:$DoNotKeepCurrentAdmin -PlanOnly:$PlanOnly -PollSeconds $PollSeconds -PollCount $PollCount -Sleep $Sleep `
            -SupportIds @(@("$SupportAppId", "$SupportObjectId") + @($RefuseIds) | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    $allProblems = @(@($resolveProblems.ToArray()) + @($r.problems))
    $r | Add-Member -NotePropertyName members -NotePropertyValue @($members.ToArray()) -Force
    $r.problems = $allProblems
    $r.notes = @(@($resolveNotes.ToArray()) + @($r.notes))
    $r.ok = ($allProblems.Count -eq 0)
    return $r
}

function Test-PimSqlAdminMemberIsSupportApp {
    <#
      READ-ONLY. Is the directory object -ObjectId the Invardia Support app? $true (its tag 'InvardiaSupport', or a display name
      starting 'Invardia Support' -- apps made before the tag) / $false (not a service principal: 404; or another one) /
      $null (the read failed -- not proven either way). -KnownIds (SQLADMIN-SUPPORT-NEVER-1 review 1): the Support app's known client id /
      object id -- a match is $true without a read (by object id) or by the service principal's appId (an untagged, renamed app).
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$ObjectId, [AllowEmptyCollection()][string[]]$KnownIds = @())
    $known = @(@($KnownIds) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    if ($known -contains "$ObjectId".Trim().ToLowerInvariant()) { return $true }
    try {
        $sp = & $Graph -Method GET -Path ("/servicePrincipals/$("$ObjectId".Trim())" + '?$select=id,appId,displayName,tags')
        if ($null -eq $sp) { return $false }
        if ("$($sp.appId)".Trim() -and $known -contains "$($sp.appId)".Trim().ToLowerInvariant()) { return $true }
        if (@($sp.tags) -contains 'InvardiaSupport') { return $true }
        return [bool]("$($sp.displayName)" -match '^(?i)Invardia Support')
    } catch {
        if ("$($_.Exception.Message)" -match '(?i)HTTP 404\b|Request_ResourceNotFound|does not exist') { return $false }
        return $null
    }
}

function Get-PimSetupAppSupportRefusal {
    <#
      SQLADMIN-SUPPORT-NEVER-1 review 2: may a setup run make the application -AppId the SQL server's administrator? Not when it is the
      Invardia Support app (its known client id -SupportAppId, its tag 'InvardiaSupport', its display name), and not when that cannot
      be READ -- the same rule as the MSP build's. One read, through -Graph param($Method, $Path, $Body). Never throws.
      Returns @{ refuse; checked; by; reason }.
    #>
    param([AllowNull()][scriptblock]$Graph, [Parameter(Mandatory)][string]$AppId, [AllowEmptyString()][string]$SupportAppId = '')
    $id = "$AppId".Trim()
    $no = { param($by) @{ refuse = $true; checked = $true; by = $by; reason = "The deploy identity $id is the Invardia Support app. It never becomes the administrator of your SQL server. Run this as your own deploy identity, or sign in and use -UseSignedInAccount." } }
    if ("$SupportAppId".Trim() -and "$SupportAppId".Trim() -ieq $id) { return (& $no 'id') }
    $sp = $null; $why = 'its service principal was not found'
    if (-not $Graph) { $why = 'no Microsoft Graph session' }
    else {
        try {
            $ans = & $Graph -Method 'GET' -Path ("/servicePrincipals?`$select=id,appId,displayName,tags&`$filter=" + [uri]::EscapeDataString("appId eq '$id'"))
            $sp = @(@($ans.value) | Where-Object { $_ -and "$($_.appId)" -ieq $id }) | Select-Object -First 1
        } catch { $why = (("$($_.Exception.Message)" -split "`n")[0]).Trim() }
    }
    if (-not $sp) { return @{ refuse = $true; checked = $false; by = 'unread'; reason = "It could not be checked whether the deploy identity $id is the Invardia Support app ($why). Let it read applications in Microsoft Graph, then run again." } }
    if (@($sp.tags) -contains 'InvardiaSupport') { return (& $no 'tag') }
    if ("$($sp.displayName)" -match '^(?i)Invardia Support') { return (& $no 'display name') }
    return @{ refuse = $false; checked = $true; by = ''; reason = '' }
}

function Get-PimSqlAdminMembershipVerdict {
    <#
      PURE. ROLE-ASSIGNABLE-MEMBERS-READ-1 (framework SUPPORT-SQL-JIT-1, "from the member's side", 2026-12-04, a test install): on a
      ROLE-ASSIGNABLE group, /groups/{id}/members can read 0 entries to the caller even when the member IS there. ONE verdict:
        the member side says member, or the list names it -> $true
        the member side says NOT a member                 -> $false
        the member side could not be read ($null)          -> $null (unknown) -- a list MISS is never "not a member"
    #>
    param([AllowNull()][string[]]$ListIds = @(), [Parameter(Mandatory)][string]$ObjectId, [AllowNull()][object]$MemberSide)
    $o = "$ObjectId".Trim().ToLowerInvariant()
    if ($MemberSide -eq $true -or @(@($ListIds) | ForEach-Object { "$_".ToLowerInvariant() }) -contains $o) { return $true }
    if ($MemberSide -is [bool] -and $MemberSide -eq $false) { return $false }
    return $null
}

function Test-PimSqlAdminMemberSide {
    <#
      3.0.53: is -ObjectId a member of -GroupId, read from the MEMBER's side (POST /directoryObjects/{id}/checkMemberGroups,
      transitive) -- the read a role-assignable group's own member list cannot hide. $true / $false; $null = not readable.
      TRANSITIVE matters on removal: a membership through a nested group still reads $true after the DIRECT one is removed,
      so a removal reads back "STILL a member" -- never a false "removed" (SQL admin rights are transitive too).
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$ObjectId, [Parameter(Mandatory)][string]$GroupId)
    try {
        $r = & $Graph -Method POST -Path "/directoryObjects/$ObjectId/checkMemberGroups" -Body @{ groupIds = @($GroupId) }
        return [bool](@(@($r.value) | ForEach-Object { "$_".ToLowerInvariant() }) -contains "$GroupId".ToLowerInvariant())
    } catch { return $null }
}

function Remove-PimSqlAdminGroupMember {
    <#
      SEC-39 -- take ONE identity OUT of the SQL admin group, and read it back. Used when an identity that only needs a
      least-privilege database user (the baseline publish job) was made a member by an earlier version: membership of
      the group is full server administration. The caller creates and VERIFIES the replacement access first.
      Never throws for a Graph refusal. Returns { ok; wasMember; removed; groupId; problem }.
        absent group / not a member -> ok, nothing written
      -OwnObjectId (OPEN-01 item 4, waits for the owner's decision; only Initialize-PimSqlAdminGroup -ReleaseOwnMembership
      passes it): the object id of the identity RUNNING this. Only when it EQUALS -MemberObjectId may a member that is the
      Invardia Support app be removed -- a build releasing its OWN temporary membership. Any other Support-app member is not
      removed by THIS generic step: the Support app is never a member (SQLADMIN-SUPPORT-NEVER-1), and any access it holds is taken
      out by the ONE reviewed close (Invoke-PimSupportSqlAdminGroupClose: a support session's close, the end of an installation it
      runs, or Grant-PimSupportAccess.ps1 -Remove).
    #>
    param(
        [Parameter(Mandatory)][scriptblock]$Graph,
        [Parameter(Mandatory)][string]$MemberObjectId,
        [string]$OwnObjectId = '',
        [string]$GroupName = 'grp-pim-sql-admins',
        [string]$GroupObjectId,
        [string]$Label = 'member',
        [int]$PollSeconds = 5,
        [int]$PollCount = 24,
        [scriptblock]$Sleep = { param([int]$Seconds) Start-Sleep -Seconds $Seconds }
    )
    $out = [ordered]@{ ok = $false; wasMember = $false; removed = $false; groupId = ''; problem = '' }
    $oid = "$MemberObjectId".Trim()
    if (-not (Test-PimSqlAdminGuid $oid)) { $out.problem = "'$MemberObjectId' is not an object id"; return [pscustomobject]$out }
    try {
        if ("$GroupObjectId".Trim()) { $grp = & $Graph -Method GET -Path ("/groups/$("$GroupObjectId".Trim())" + '?$select=id,displayName,isAssignableToRole') }
        else {
            $flt = [uri]::EscapeDataString("displayName eq '$($GroupName.Replace("'", "''"))'")
            $found = @((& $Graph -Method GET -Path ('/groups?$filter=' + $flt + '&$select=id,displayName,isAssignableToRole')).value | Where-Object { $_ })
            if ($found.Count -gt 1) { $out.problem = "$($found.Count) groups are named '$GroupName' -- ambiguous; pass -GroupObjectId"; return [pscustomobject]$out }
            $grp = if ($found.Count) { $found[0] } else { $null }
        }
        if (-not $grp -or -not "$($grp.id)".Trim()) { $out.ok = $true; return [pscustomobject]$out }
        $gid = "$($grp.id)".Trim(); $out.groupId = $gid
        $ids = @(Get-PimGraphGroupMemberIds -Graph $Graph -GroupId $gid | ForEach-Object { "$_".ToLowerInvariant() })
        # 3.0.53 (G3A-COPY-LEFTOVER, Invardia 2026-11-07): a ROLE-ASSIGNABLE group's own member list can come back EMPTY to the
        # caller (the Invardia Support app read 0 members at two test installs while the member side showed them) -- so the
        # MEMBER side (checkMemberGroups) is asked too, and "not a member" needs both to say so ($null = not readable).
        $side = Test-PimSqlAdminMemberSide -Graph $Graph -ObjectId $oid -GroupId $gid
        # ROLE-ASSIGNABLE-MEMBERS-READ-1: "not a member" only from the member's side; unread = not proven, never ok
        $verdict = Get-PimSqlAdminMembershipVerdict -ListIds $ids -ObjectId $oid -MemberSide $side
        if ($verdict -eq $false) { $out.ok = $true; return [pscustomobject]$out }
        if ($null -eq $verdict) { $out.problem = "$Label ($oid): the membership of '$GroupName' could not be read from the member's side (checkMemberGroups) -- a member list that does not name it is no proof; nothing was removed"; return [pscustomobject]$out }
        $out.wasMember = $true
        # This generic removal never takes the Invardia Support app out: that is the ONE reviewed close (the customer's
        # Grant-PimSupportAccess.ps1 -Remove, a support session's close, the end of an installation it runs -- it is never a
        # member, SQLADMIN-SUPPORT-NEVER-1). A member that is not a service principal
        # (a person) answers 404 here; anything that cannot be PROVEN not to be the Support app is left a member.
        $isSupport = Test-PimSqlAdminMemberIsSupportApp -Graph $Graph -ObjectId $oid
        $ownMembership = [bool]((Test-PimSqlAdminGuid "$OwnObjectId".Trim()) -and "$OwnObjectId".Trim() -ieq $oid)
        if ($isSupport -ne $false -and -not $ownMembership) {
            $out.problem = $(if ($isSupport) { "$Label ($oid) is the Invardia Support app -- PIM never removes it from '$GroupName' (the customer ends that access with Grant-PimSupportAccess.ps1 -Remove)" }
                             else { "$Label ($oid) could not be proven NOT to be the Invardia Support app -- it was not removed from '$GroupName'" })
            return [pscustomobject]$out
        }
        # 3.0.53: on a ROLE-ASSIGNABLE (PIM-managed) group the membership is a PIM-for-Groups assignment -- removed with
        # adminRemove (members/$ref is refused there without RoleManagement.ReadWrite.Directory). A direct member (adminRemove
        # refused / not an assignment) falls back to members/$ref as before.
        $viaPim = $false
        if ($grp.PSObject.Properties['isAssignableToRole'] -and $grp.isAssignableToRole -eq $true) {
            try {
                [void](& $Graph -Method POST -Path '/identityGovernance/privilegedAccess/group/assignmentScheduleRequests' -Body @{ accessId = 'member'; principalId = $oid; groupId = $gid; action = 'adminRemove'; justification = "PIM: $Label out of the SQL admin group (its own least-privilege database user is in place)" })
                $viaPim = $true
            } catch { $viaPim = $false }
        }
        if (-not $viaPim) {
            try { [void](& $Graph -Method DELETE -Path "/groups/$gid/members/$oid/`$ref") }
            catch { if ("$($_.Exception.Message)" -notmatch '(?i)HTTP 404\b|Request_ResourceNotFound|does not exist') { throw } }
        }
        for ($i = 0; $i -lt [Math]::Max(1, $PollCount); $i++) {
            $ids = @(Get-PimGraphGroupMemberIds -Graph $Graph -GroupId $gid | ForEach-Object { "$_".ToLowerInvariant() })
            $side = Test-PimSqlAdminMemberSide -Graph $Graph -ObjectId $oid -GroupId $gid
            # removed = the MEMBER's side says so (a short /members list after the removal is no proof)
            if ((Get-PimSqlAdminMembershipVerdict -ListIds $ids -ObjectId $oid -MemberSide $side) -eq $false) { $out.removed = $true; $out.ok = $true; return [pscustomobject]$out }
            & $Sleep $PollSeconds
        }
        $out.problem = "read-back: $Label ($oid) is STILL a member of '$GroupName' after the removal (or the member's side could not be read)"
    } catch {
        $m = "$($_.Exception.Message)"
        if (Test-PimSqlAdminPermissionError $m) { $m += ' -- removing a member needs GroupMember.ReadWrite.All (and, on a ROLE-ASSIGNABLE group, RoleManagement.ReadWrite.Directory)' }
        $out.problem = "remove $Label ($oid) from '$GroupName': $m"
    }
    return [pscustomobject]$out
}

function Get-PimSqlAdminGroupSetupReleasePlan {
    <#
      PURE (PIM 100.156 B, framework 12.23 P5). May the setup identity leave the SQL admin group now?
        -MemberObjectId : the setup identity (the signed-in person, or the SQL admin application's service principal)
        -CurrentAdmin   : the server's Entra admin { sid; login } ($null = none / unreadable)
        -GroupId        : the SQL admin group's object id ('' = no group)
      release = $true only when the group IS the server's admin (else membership grants nothing to take back) and the setup
      identity is NOT the admin itself (taking that away would leave the server without an administrator).
      Returns { release; reason }.
    #>
    param([AllowEmptyString()][string]$MemberObjectId, [object]$CurrentAdmin, [AllowEmptyString()][string]$GroupId)
    $oid = "$MemberObjectId".Trim()
    if (-not (Test-PimSqlAdminGuid $oid)) { return [pscustomobject]@{ release = $false; reason = 'no setup identity object id -- nothing to release' } }
    $sid = if ($CurrentAdmin) { "$($CurrentAdmin.sid)".Trim() } else { '' }
    if ($sid -and $sid -ieq $oid) { return [pscustomobject]@{ release = $false; reason = 'the setup identity IS the SQL server''s Entra admin (the SQL admin group could not be made the admin) -- it is not removed; a Privileged Role Administrator converges the server onto the group (Initialize-PimSqlAdminGroup.ps1)' } }
    if (-not "$GroupId".Trim()) { return [pscustomobject]@{ release = $false; reason = 'there is no SQL admin group -- nothing to release' } }
    if (-not $sid -or $sid -ine "$GroupId".Trim()) { return [pscustomobject]@{ release = $false; reason = 'the SQL admin group is not the server''s Entra admin -- membership grants nothing, nothing to release' } }
    return [pscustomobject]@{ release = $true; reason = 'the setup identity leaves the SQL admin group (setup identities only for the length of an install)' }
}

function Invoke-PimSqlAdminGroupSetupRelease {
    <#
      PIM 100.156 B (framework 12.23 P5): at the END of an install, take the setup identity out of the SQL admin group again
      and read it back -- no other member is touched (SECAUDIT-1a: the Invardia Support app is no standing member). Never throws; a Graph refusal (a role-
      assignable group needs RoleManagement.ReadWrite.Directory) leaves it a member and says so with the command to run.
      Returns { ok; released; skipped; reason }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId,
          [Parameter(Mandatory)][string]$SqlResourceGroup, [Parameter(Mandatory)][string]$SqlServerName, [AllowEmptyString()][string]$MemberObjectId,
          [string]$GroupName = 'grp-pim-sql-admins', [string]$Label = 'the setup identity', [string]$OwnObjectId = '',
          [int]$PollSeconds = 5, [int]$PollCount = 24, [scriptblock]$Sleep = { param([int]$Seconds) Start-Sleep -Seconds $Seconds })
    $out = [ordered]@{ ok = $true; released = $false; skipped = $true; reason = '' }
    try {
        $srvPath = "/subscriptions/$SubscriptionId/resourceGroups/$SqlResourceGroup/providers/Microsoft.Sql/servers/$SqlServerName"
        $adm = $null
        try { $adm = @((& $Arm -Method GET -Path "$srvPath/administrators?api-version=$($script:PimSqlApi)").value | Where-Object { $_ }) | Select-Object -First 1 } catch { $adm = $null }
        $cur = if ($adm) { [pscustomobject]@{ sid = "$($adm.properties.sid)"; login = "$($adm.properties.login)" } } else { $null }
        $flt = [uri]::EscapeDataString("displayName eq '$($GroupName.Replace("'", "''"))'")
        $grp = @((& $Graph -Method GET -Path ('/groups?$filter=' + $flt + '&$select=id,displayName')).value | Where-Object { $_ }) | Select-Object -First 1
        # 33.0 item 5 (2026-10-20): NO group under the configured name -> the admin's sid read above is tried as the group's
        # object id (the release needs the group to BE the server's admin anyway) -- a RENAMED group is still released. A
        # user / an application as admin answers 404 -> no group, nothing to release (as before). A group that does carry
        # the configured name stays the one used (today's behaviour).
        if (-not $grp -and $cur -and (Test-PimSqlAdminGuid "$($cur.sid)")) {
            try { $grp = & $Graph -Method GET -Path ("/groups/$("$($cur.sid)".Trim())" + '?$select=id,displayName') } catch { $grp = $null }
            if ($grp -and "$($grp.id)".Trim()) { if ("$($grp.displayName)".Trim()) { $GroupName = "$($grp.displayName)".Trim() } } else { $grp = $null }
        }
        $plan = Get-PimSqlAdminGroupSetupReleasePlan -MemberObjectId $MemberObjectId -CurrentAdmin $cur -GroupId $(if ($grp) { "$($grp.id)" } else { '' })
        $out.reason = $plan.reason
        if (-not $plan.release) { return [pscustomobject]$out }
        $out.skipped = $false
        $rm = Remove-PimSqlAdminGroupMember -Graph $Graph -MemberObjectId $MemberObjectId -GroupObjectId "$($grp.id)" -GroupName $GroupName -Label $Label `
                 -OwnObjectId $OwnObjectId -PollSeconds $PollSeconds -PollCount $PollCount -Sleep $Sleep
        if ($rm.ok) {
            $out.released = [bool]$rm.removed
            $out.reason = $(if ($rm.removed) { "$Label left '$GroupName' (read back)" } else { "$Label was not a member of '$GroupName' -- nothing to release" })
        } else {
            $out.ok = $false
            $out.reason = "$($rm.problem) -- $Label is STILL a member of '$GroupName'. A Privileged Role Administrator removes it (Entra admin center > Groups > $GroupName > Members)."
        }
    } catch {
        $out.ok = $false; $out.skipped = $false
        $out.reason = "the setup identity's SQL admin group membership could not be checked: $($_.Exception.Message)"
    }
    return [pscustomobject]$out
}

function Write-PimSqlAdminGroupReport {
    <# Print a result the same way from every caller. -Indent keeps it inside a deploy step. #>
    param([Parameter(Mandatory)][object]$Result, [string]$Indent = '    ')
    $p = $Result.plan
    if ($p) { foreach ($m in @($p.messages)) { Write-Host "$Indent$m" -ForegroundColor DarkGray } }
    foreach ($m in @($Result.members)) { if ($m) { Write-Host "$Indent  member wanted: $($m.label) ($($m.objectId))" -ForegroundColor DarkGray } }
    foreach ($n in @($Result.notes)) { Write-Host "$Indent$n" -ForegroundColor Yellow }
    if ($Result.applied) {
        if ($Result.created) { Write-Host "$Indent[CHANGED] created '$($Result.groupName)' ($($Result.groupId))" -ForegroundColor Green }
        foreach ($a in @($Result.added)) { Write-Host "$Indent[CHANGED] member $($a.label) ($($a.objectId))" -ForegroundColor Green }
        foreach ($a in @($Result.present)) { Write-Host "$Indent[OK] member $($a.label)" -ForegroundColor DarkGray }
        if ($Result.adminChanged) { Write-Host "$Indent[CHANGED] Entra admin '$($Result.adminBefore)' -> '$($Result.groupName)' (read back)" -ForegroundColor Green }
        elseif ($Result.adminIsGroup) { Write-Host "$Indent[OK] '$($Result.groupName)' is the Entra admin" -ForegroundColor DarkGray }
    }
    foreach ($x in @($Result.problems)) { Write-Host "$Indent[FAIL] $x" -ForegroundColor Red }
    # SEC-32: a finding is not a failure (nothing was changed), but it must not be missable in a deploy log.
    foreach ($x in @($Result.securityFindings)) {
        Write-Host "$Indent[SECURITY FINDING] $x" -ForegroundColor Red
    }
    if ($Result.permissionDenied) {
        Write-Host "${Indent}the identity running this was refused by Microsoft Graph or ARM. It needs Graph Group.Create + GroupMember.ReadWrite.All" -ForegroundColor Yellow
        Write-Host "${Indent}(or Group.ReadWrite.All), Directory.Read.All, and rights to set the SQL server's Entra admin -- and, because the group is" -ForegroundColor Yellow
        Write-Host "${Indent}ROLE-ASSIGNABLE, RoleManagement.ReadWrite.Directory to create it or change its members (or run it as a" -ForegroundColor Yellow
        Write-Host "${Indent}Privileged Role Administrator)." -ForegroundColor Yellow
    }
}

function New-PimSqlAdminGroupInvokers {
    <#
      Graph + ARM callers for one subscription's tenant. Two credential sources, never a secret:
        default                         -- the identity PIM-Rest is set up for in this process (no az, 100.41)
        -ClientId + -CertThumbprint     -- a certificate in the local store, via Get-PimRestToken
      The token's tenant is checked against -TenantId (or the subscription's tenant): on a host holding
      several logins the default context is frequently another directory.
      Returns { Graph; Arm; TenantId }.
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [string]$TenantId,
        [string]$ClientId,
        [string]$CertThumbprint
    )
    $decodeTid = {
        param([string]$Tok)
        try {
            $p = "$Tok".Split('.')[1].Replace('-', '+').Replace('_', '/'); while ($p.Length % 4) { $p += '=' }
            "$(([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)) | ConvertFrom-Json).tid)".Trim().ToLowerInvariant()
        } catch { '' }
    }
    $want = "$TenantId".Trim().ToLowerInvariant()
    if ("$ClientId".Trim() -or "$CertThumbprint".Trim()) {
        if (-not ("$ClientId".Trim() -and "$CertThumbprint".Trim() -and $want)) { throw 'New-PimSqlAdminGroupInvokers: certificate auth needs -TenantId, -ClientId and -CertThumbprint together.' }
        $rest = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-Rest.ps1'
        if (-not (Get-Command Get-PimRestToken -ErrorAction SilentlyContinue)) { . $rest }
        $graphTok = "$(Get-PimRestToken -Resource 'https://graph.microsoft.com' -TenantId $TenantId -ClientId $ClientId -CertThumbprint $CertThumbprint)"
        $armTok   = "$(Get-PimRestToken -Resource 'https://management.azure.com' -TenantId $TenantId -ClientId $ClientId -CertThumbprint $CertThumbprint)"
    } else {
        # 100.41 (no az): the identity PIM-Rest's ONE token client is set up for in this process (the signed-in person,
        # the Invardia Support app's REST session, or a certificate), pinned to the subscription's tenant.
        $rest = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-Rest.ps1'
        if (-not (Get-Command Get-PimRestToken -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $rest)) { . $rest }
        $graphTok = ''; $armTok = ''
        if (Get-Command Get-PimRestToken -ErrorAction SilentlyContinue) {
            if (-not $want -and (Get-Command Resolve-PimArmSubscriptionTenant -ErrorAction SilentlyContinue)) { $want = "$(Resolve-PimArmSubscriptionTenant -SubscriptionId $SubscriptionId)".Trim().ToLowerInvariant() }
            if (-not $want) { $want = "$($global:PIM_TenantId)".Trim().ToLowerInvariant() }
            if ($want) {
                try { $graphTok = "$(Get-PimRestToken -Resource 'https://graph.microsoft.com' -TenantId $want)" } catch { }
                try { $armTok   = "$(Get-PimRestToken -Resource 'https://management.azure.com' -TenantId $want)" } catch { }
            }
        } else {
            # Framework 12.17 (one connect path): there is no other token source. The published standalone
            # Initialize-PimSqlAdminGroup.ps1 inlines engine\_shared\PIM-Rest.ps1 + _PimSignedIn.ps1, so it never gets here.
            throw 'New-PimSqlAdminGroupInvokers: engine\_shared\PIM-Rest.ps1 is not loaded -- the token client is missing.'
        }
    }
    if (-not $graphTok -or -not $armTok) { throw "New-PimSqlAdminGroupInvokers: no Graph/ARM token for subscription $SubscriptionId (sign in first)." }
    foreach ($t in @($graphTok, $armTok)) {
        $tid = & $decodeTid $t
        if (-not $want -or $tid -ne $want) { throw "New-PimSqlAdminGroupInvokers: a token is for tenant '$tid', not '$want' -- REFUSING." }
    }
    $mk = {
        param([string]$Base, [string]$Token)
        {
            param([string]$Method = 'GET', [string]$Path, [object]$Body)
            $uri = if ($Path -match '^https://') { $Path } else { "$Base$Path" }
            $h = @{ Authorization = "Bearer $Token" }
            try {
                if ($Method -eq 'GET' -or $Method -eq 'DELETE') { return (Invoke-RestMethod -Method $Method -Uri $uri -Headers $h -UseBasicParsing) }
                $json = if ($null -eq $Body) { '{}' } else { $Body | ConvertTo-Json -Depth 20 -Compress }
                return (Invoke-RestMethod -Method $Method -Uri $uri -Headers $h -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($json)) -UseBasicParsing)
            } catch {
                $code = ''; try { $code = [int]$_.Exception.Response.StatusCode } catch { }
                $detail = "$($_.ErrorDetails.Message)"; if (-not $detail) { $detail = "$($_.Exception.Message)" }
                throw ("$Method $Path -> HTTP $code : $detail")
            }
        }.GetNewClosure()
    }
    return [pscustomobject]@{
        Graph = (& $mk 'https://graph.microsoft.com/beta' $graphTok)
        Arm   = (& $mk 'https://management.azure.com' $armTok)
        TenantId = $want
    }
}
