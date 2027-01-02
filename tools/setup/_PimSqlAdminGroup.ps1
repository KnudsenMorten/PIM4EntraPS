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
        3. make the NEW group the SQL Entra admin: Initialize-PimSqlAdminGroup.ps1 -GroupObjectId <new group id> -ReplaceAdministrator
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
        [scriptblock]$Sleep = { param([int]$Seconds) Start-Sleep -Seconds $Seconds },
        # NO-RIGHT-TAKEN-1 (3.1.118): without it a membership from an earlier version stays and is only said
        [switch]$TakeBack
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
        if ($member -eq $true -and -not $TakeBack) { $out.reason = "$Label is a member of '$GroupName' from an earlier version and stays there (PIM takes no right away by itself)"; return [pscustomobject]$out }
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

# ---- R1 SQLADMIN-REUSED-GROUP: an EXISTING group is made the SQL administrator only when every member and owner is known ------------
function Get-PimSqlAdminGroupStrangers {
    <# PURE. The members (or owners) in -MemberIds that nobody in -KnownIds accounts for (each once, the group's own id left out). #>
    param([AllowEmptyCollection()][string[]]$MemberIds = @(), [AllowEmptyCollection()][string[]]$KnownIds = @())
    $k = @{}; foreach ($x in @($KnownIds)) { if ("$x".Trim()) { $k["$x".Trim().ToLowerInvariant()] = $true } }
    return @(foreach ($m in @($MemberIds)) { $i = "$m".Trim(); if ($i -and -not $k.ContainsKey($i.ToLowerInvariant())) { $k[$i.ToLowerInvariant()] = $true; $i } })
}

function Format-PimPrintedName {
    <# PURE. A name from Microsoft Entra or Azure as it is printed: on one line, no control or direction characters, at most -Max long. #>
    param([AllowNull()][AllowEmptyString()][string]$Name, [int]$Max = 120)
    $n = ("$Name" -replace '[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+', ' ' -replace '\s{2,}', ' ').Trim()
    if ($n.Length -gt $Max) { $n = $n.Substring(0, $Max - 3).TrimEnd() + '...' }
    return $n
}

function ConvertTo-PimCommandText {
    <# PURE. A value inside a command that a person copies: single-quoted, every quote PowerShell reads as one (also the curly ones) doubled. #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    return "'" + ("$Value" -replace "['\u2018\u2019\u201A\u201B]", '$0$0') + "'"
}

function Get-PimSqlAdminMemberName {
    <# READ-ONLY. A member as a person reads it: name, sign-in name, what it is, id. A name that cannot be read is said; never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$ObjectId)
    $o = $null
    try { $o = & $Graph -Method GET -Path ("/directoryObjects/$ObjectId" + '?$select=id,displayName,userPrincipalName') } catch { $o = $null }
    $name = if ($o) { Format-PimPrintedName "$($o.displayName)" } else { '' }
    if (-not $name) { return "$ObjectId (its name could not be read)" }
    $upn = Format-PimPrintedName "$($o.userPrincipalName)"
    $what = switch -Regex ("$($o.'@odata.type')") { 'servicePrincipal' { 'an application'; break } '\.group$' { 'a group: everyone in it'; break } default { '' } }
    return "$name ($(@(@($upn, $what, $ObjectId) | Where-Object { $_ }) -join ', '))"
}

function Get-PimSqlAdminStrangersText {
    <#
      PURE. The text for a person: who is in the group, what it would mean, and how to go on. -Ids and -Names go together;
      -OwnerIds: which of them own the group, -MemberIds: which of them are in it (named only when there is an owner).
    #>
    param([Parameter(Mandatory)][string]$GroupName, [Parameter(Mandatory)][string]$SqlServerName, [AllowEmptyCollection()][string[]]$Names = @(), [AllowEmptyCollection()][string[]]$Ids = @(),
          [AllowEmptyCollection()][string[]]$MemberIds = @(), [AllowEmptyCollection()][string[]]$OwnerIds = @(), [string]$Command = '')
    $one = (@($Names).Count -eq 1); $own = [bool]@($OwnerIds).Count
    $many = "$(@($Names).Count) members"; $a = 'a member'; $who = @($Names); $extra = ''; $out = 'take them out of the group in Microsoft Entra'
    if ($own) {
        if (-not $one) { $who = @(for ($i = 0; $i -lt @($Names).Count; $i++) { "$(@($Names)[$i]), $(Get-PimSqlAdminPersonRole -IsMember (@($MemberIds) -contains @($Ids)[$i]) -IsOwner (@($OwnerIds) -contains @($Ids)[$i]))" }) }
        $many = "$(@($Names).Count) members or owners"; $a = Get-PimSqlAdminPersonRole -IsMember (@($MemberIds) -contains @($Ids)[0]) -IsOwner $true
        $extra = '. An owner can add themselves to the group at any time'; $out = 'take them out of the group in Microsoft Entra, as member and as owner,'
    }
    $gets = if ($one -and $own -and -not @($MemberIds).Count) { 'it can get' } elseif ($one) { 'it gets' } elseif ($own) { 'each of them gets or can get' } else { 'each of them gets' }
    return @{
        what = "the group '$GroupName' was already there and has $(if ($one) { $a } else { $many }) this installation did not add: $($who -join '; '). As administrator of the SQL server $SqlServerName, $gets full access to PIM's database$extra"
        next = "The group was NOT made the SQL administrator and nobody was removed. Check who they are, and whether they should have full access to PIM's database. Not right: $out and run the installation again. Right: run $Command -AcceptSqlAdminGroupMembers $((@($Ids) | ForEach-Object { "'$_'" }) -join ',') and then the installation again."
    }
}

function Get-PimSqlAdminPersonRole {
    <# PURE. 'a member' / 'an owner' / 'a member and an owner'. #>
    param([bool]$IsMember, [bool]$IsOwner)
    if ($IsMember -and $IsOwner) { return 'a member and an owner' }
    return $(if ($IsOwner) { 'an owner' } else { 'a member' })
}

function New-PimSqlAdminGroupGuide {
    <#
      What the guided installation tells the group step ($global:PimSqlAdminGroupGuide, set only while its deployment runs):
        ask   : { param($Question) } -> the person's answer; $null = nobody to ask (the step then stops)
        own   : '<group id>|<member id>' the installation added itself in an earlier run -- never asked about again
        added : the list the step adds to
    #>
    param([bool]$Interactive, [AllowEmptyCollection()][string[]]$Own = @(), [scriptblock]$Read = { param($Question) Read-Host "$Question [y/N]" })
    $l = New-Object System.Collections.Generic.List[string]; foreach ($x in @($Own)) { if ("$x".Trim()) { $l.Add("$x".Trim().ToLowerInvariant()) } }
    return @{ ask = $(if ($Interactive) { $Read } else { $null }); own = @($l.ToArray()); added = $l }
}

function Get-PimGraphGroupMemberIds {
    <#
      Object ids of a group's members, read through the TYPED casts (Graph fact 1: the untyped list
      returned 0 service principals app-only) and unioned with the untyped list. Follows paging. An answer without a list, or a list
      that does not end, THROWS, as for the owners: a member who was not read must never count as 'not there'.
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$GroupId)
    $ids = New-Object System.Collections.Generic.List[string]
    $seen = @{}
    foreach ($suffix in @('/microsoft.graph.servicePrincipal', '/microsoft.graph.user', '/microsoft.graph.group', '')) {
        $path = "/groups/$GroupId/members$suffix" + '?$select=id&$top=999'
        $guard = 0
        while ($path) {
            $guard++; if ($guard -gt 50) { throw "GET /groups/$GroupId/members : the list does not end" }
            $page = & $Graph -Method GET -Path $path
            $has = if ($page -is [System.Collections.IDictionary]) { $page.Contains('value') } else { [bool]($null -ne $page -and $page.PSObject.Properties['value']) }
            if (-not $has) { throw "GET /groups/$GroupId/members : the answer holds no list" }
            foreach ($o in @($page.value)) {
                $id = "$($o.id)".Trim()
                if ($id -and -not $seen.ContainsKey($id.ToLowerInvariant())) { $seen[$id.ToLowerInvariant()] = $true; [void]$ids.Add($id) }
            }
            $path = "$($page.'@odata.nextLink')".Trim()
        }
    }
    return @($ids.ToArray())
}

function Get-PimGraphGroupOwnerIds {
    <#
      Object ids of a group's OWNERS, read as the members are (the typed casts, unioned with the untyped list; every page).
      An owner can add themselves to the group, so an answer without a list, or a list that does not end, THROWS: it is never "no owner".
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$GroupId)
    $ids = [System.Collections.Generic.List[string]]::new(); $seen = @{}
    foreach ($suffix in @('/microsoft.graph.servicePrincipal', '/microsoft.graph.user', '')) {
        $path = "/groups/$GroupId/owners$suffix" + '?$select=id&$top=999'; $guard = 0
        while ($path) {
            $guard++; if ($guard -gt 50) { throw "GET /groups/$GroupId/owners : the list does not end" }
            $page = & $Graph -Method GET -Path $path
            $has = if ($page -is [System.Collections.IDictionary]) { $page.Contains('value') } else { [bool]($null -ne $page -and $page.PSObject.Properties['value']) }
            if (-not $has) { throw "GET /groups/$GroupId/owners : the answer holds no list" }
            foreach ($o in @($page.value)) {
                $id = "$($o.id)".Trim()
                if ($id -and -not $seen.ContainsKey($id.ToLowerInvariant())) { $seen[$id.ToLowerInvariant()] = $true; $ids.Add($id) }
            }
            $path = "$($page.'@odata.nextLink')".Trim()
        }
    }
    return @($ids.ToArray())
}

function Get-PimSqlAdminOwnersUnreadText {
    <# PURE. The owners could not be read: what that means and the way out (the same as for members). #>
    param([string]$GroupName, [string]$SqlServerName, [string]$Why)
    return "the owners of the group '$GroupName' could not be read ($Why), so nobody can say who else can add themselves to it. It was NOT made administrator of the SQL server $SqlServerName. Run it again as a Privileged Role Administrator, or give the installation a group name that is not in use."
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

# SQL-ADMIN-GROUP G3a: how long the members must have been in the group before it takes over the server, and where that is recorded.
$script:PimSqlAdminMoveWaitHours = 24
$script:PimSqlAdminMembersTag    = 'pim-sql-admin-members-added'
# who was administrator before the move ("<object id> <name>"): written before it, taken away when the database was opened after it
$script:PimSqlAdminBeforeTag     = 'pim-sql-admin-before'

function Get-PimSqlAdminMoveWait {
    <#
      May the administrator of an EXISTING installation's SQL server move to the group now? A sign-in token keeps the groups it was
      made with for up to about 24 hours, so an identity that got its membership just now would be locked out of the database.
        * no database on the server but 'master' = a new installation: nobody works there yet, no wait
        * else the members must have been in the group for 24 hours, by the record in the server's own tag "<group id> <UTC time>".
          No record, a record of another group, one from the future, or a member that is still to be added: the time starts now.
      A tag and not the group's description: moving the administrator already takes rights on the server, so no new right in
      Microsoft Entra is needed. Databases that cannot be read count as an existing installation; tags that cannot be read are a
      problem (the time would start again on every run).
      Returns @{ wait; record; until; problem } -- record = the time must be (re)written before anybody is added.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$ServerPath, [AllowEmptyString()][string]$GroupId,
          [bool]$MembersChange, [datetime]$NowUtc = ([datetime]::UtcNow))
    $o = @{ wait = $false; record = $false; until = $null; problem = '' }
    try {
        $dbs = & $Arm -Method GET -Path "$ServerPath/databases?api-version=$($script:PimSqlApi)"
        if ($dbs -and $dbs.PSObject.Properties['value'] -and -not @($dbs.value | Where-Object { $_ -and "$($_.name)" -ine 'master' }).Count) { return $o }
    } catch { Write-Verbose "the databases of the server could not be read: $($_.Exception.Message) -- treated as an existing installation" }
    $since = $null
    if (-not $MembersChange -and "$GroupId".Trim()) {
        try { $tags = & $Arm -Method GET -Path "$ServerPath/providers/Microsoft.Resources/tags/default?api-version=2021-04-01" }
        catch { $o.wait = $true; $o.problem = "$($_.Exception.Message)"; return $o }
        $v = ''; if ($tags -and $tags.properties -and $tags.properties.tags) { $v = "$($tags.properties.tags.$($script:PimSqlAdminMembersTag))".Trim() }
        $part = @($v -split '\s+')
        if ($part.Count -eq 2 -and $part[0] -ieq "$GroupId".Trim()) {
            $at = [datetimeoffset]::MinValue
            if ([datetimeoffset]::TryParse($part[1], [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$at) -and
                $at.UtcDateTime -le $NowUtc) { $since = $at.UtcDateTime }
        }
    }
    if ($null -eq $since) { $o.record = $true; $since = $NowUtc }
    $o.until = $since.AddHours($script:PimSqlAdminMoveWaitHours)
    $o.wait = ($NowUtc -lt $o.until)
    return $o
}

function Get-PimSqlAdminMoveWaitText {
    param([string]$GroupName, [string]$SqlServerName, [datetime]$Until)
    # rounded up to the next whole minute, so a run at the printed time is never seconds too early
    "'$GroupName' is not made administrator of the SQL server $SqlServerName yet. After somebody is added to a group it can take up to 24 hours before every " +
    "sign-in knows it, and moving earlier could lock PIM Manager out of its own database. Until then the present administrator stays and everything keeps " +
    "working. Run this again after $($Until.AddSeconds(59).ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)) UTC."
}

function Get-PimSqlAdminMoveBackCommand {
    <# PURE. The one line that puts the former administrator back (Azure Cloud Shell). '' when there was none. #>
    param([string]$SubscriptionId, [string]$ResourceGroup, [string]$SqlServerName, [AllowEmptyString()][string]$Before, [AllowEmptyString()][string]$BeforeId)
    $id = "$BeforeId".Trim(); if (-not $id) { return '' }
    $name = "$Before".Trim(); if (-not $name -or $name -match '["$`\\!]') { $name = $id }   # a name a shell would read as more than a name
    return "az sql server ad-admin create --subscription $SubscriptionId --resource-group `"$ResourceGroup`" --server-name $SqlServerName --display-name `"$name`" --object-id $id"
}

function Get-PimSqlAdminMoveBackText {
    # What a person does when PIM Manager cannot reach its database after the move. PIM does not move the administrator back by itself.
    param([string]$GroupName, [string]$SqlServerName, [AllowEmptyString()][string]$Before, [AllowEmptyString()][string]$BeforeId = '', [AllowEmptyString()][string]$Command = '')
    $old = $(if ("$Before".Trim()) { "'$("$Before".Trim())'$(if ("$BeforeId".Trim()) { " ($("$BeforeId".Trim()))" })" } else { 'an administrator of your own' })
    "After '$GroupName' has become administrator of the SQL server $($SqlServerName): open PIM Manager and see that it loads. If it cannot reach its database, put the " +
    "administrator back yourself: " + $(if ("$Command".Trim()) { "run this one line in Azure Cloud Shell: $Command -- or in the " } else { '' }) +
    "Azure portal > SQL servers > $SqlServerName > Microsoft Entra ID > Set admin > $old > Save. That works again within minutes, " +
    "no data is changed, and you need Owner or Contributor on the server. Then tell Invardia support."
}

function Test-PimSqlAdminOpensDatabase {
    <#
      SQL-ADMIN-GROUP G3a: after the group became administrator, is the database really opened through it? The installation's own database
      job is started once: it signs in as a member of the group, also on private SQL. Found by the script it runs and the server it
      names, never by a job name. The new administrator can take a moment to reach the database, so a failed run is tried again
      (three starts at most). Before a start: no other job of PIM Manager runs (waited for, 20 minutes at most), and the one check of
      SUPPORT-STEP-ONLY-1 says that the job is free.
      Returns @{ state = 'ok' | 'failed' | 'notstarted' | 'nojob'; reason }. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [Parameter(Mandatory)][string]$SqlServerName, [scriptblock]$Sleep = { param([int]$Seconds) Start-Sleep -Seconds $Seconds },
          [int]$Tries = 3, [int]$MaxPolls = 90)
    $jobsPath = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs"
    $rx = '(?i)["/:]' + [regex]::Escape($SqlServerName) + '[.",]'
    $job = $null; $others = @()
    if (-not (Get-Command Clear-PimSupportLegacyOwnerOnly -ErrorAction SilentlyContinue)) {
        . (Join-Path $PSScriptRoot '..\..\engine\_shared\PIM-SupportLegacyOwner.ps1')
    }
    try {
        $next = "$jobsPath`?api-version=$($script:PimJobApi)"
        for ($i = 0; $i -lt 20 -and $next; $i++) {
            $page = & $Arm -Method GET -Path $next
            $others += @($page.value | Where-Object { $_ -and ($_ | ConvertTo-Json -Depth 20 -Compress) -match 'PIM4EntraPS' } | ForEach-Object { "$($_.name)" })
            if (-not $job) { $job = @($page.value | Where-Object { $_ -and
                    (@($_.properties.template.containers | ForEach-Object { @($_.command) + @($_.args) }) -join ' ') -match 'dbinit-job-entry\.ps1' -and
                    ($_ | ConvertTo-Json -Depth 20 -Compress) -match $rx }) | Select-Object -First 1 }
            $next = "$($page.nextLink)" -replace '(?i)^https://management\.azure\.com(:443)?(?=/)', ''
        }
    } catch { return @{ state = 'notstarted'; reason = "the database job could not be looked up: $($_.Exception.Message)" } }
    if (-not $job) { return @{ state = 'nojob'; reason = "there is no database job for $SqlServerName in the resource group $ResourceGroup" } }
    $jp = "$jobsPath/$($job.name)"; $why = ''
    for ($t = 1; $t -le $Tries; $t++) {
        if ($t -gt 1) { & $Sleep 60 }
        # never beside another job of PIM Manager: this is a whole run of the database job, which may change the database's tables
        $busy = @()
        try {
            for ($i = 0; $i -le 40; $i++) {
                $busy = @($others | Where-Object { @((& $Arm -Method GET -Path "$jobsPath/$_/executions?api-version=$($script:PimJobApi)").value | Where-Object { $_ -and "$($_.properties.status)" -in @('Running', 'Processing') }).Count })
                if (-not $busy.Count) { break }
                if ($i -lt 40) { & $Sleep 30 }
            }
        } catch { return @{ state = 'notstarted'; reason = "whether another job of PIM Manager runs could not be read: $($_.Exception.Message)" } }
        if ($busy.Count) { return @{ state = 'notstarted'; reason = "the database job $($job.name) was not started, because $($busy -join ', ') still runs" } }
        $free = Clear-PimSupportLegacyOwnerOnly -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -JobName "$($job.name)" -WaitSeconds 600 -Sleep $Sleep
        if (-not $free.free) { return @{ state = 'notstarted'; reason = "the database job $($job.name) was not started: $($free.reason)" } }
        $run = ''
        try { $st = & $Arm -Method POST -Path "$jp/start?api-version=$($script:PimJobApi)" -Body @{}; $run = "$($st.name)".Trim(); if (-not $run) { $run = ("$($st.id)" -split '/')[-1] } }
        catch { $why = "the database job $($job.name) could not be started: $($_.Exception.Message)"; continue }
        if (-not $run) { $why = "the database job $($job.name) gave no run name"; continue }
        $state = ''
        for ($i = 0; $i -lt $MaxPolls; $i++) {
            & $Sleep 10
            try { $state = "$((& $Arm -Method GET -Path "$jp/executions/$run`?api-version=$($script:PimJobApi)").properties.status)".Trim() } catch { $state = '' }
            if ($state -in @('Succeeded', 'Failed', 'Degraded', 'Stopped')) { break }
        }
        if ($state -eq 'Succeeded') { return @{ state = 'ok'; reason = "the database job $($job.name) opened the database (run $run)" } }
        $why = "the database job $($job.name) run $run ended '$(if ($state) { $state } else { 'not finished' })'"
        if ($state -notin @('Failed', 'Degraded', 'Stopped')) { break }   # still going: no second run beside it
    }
    return @{ state = 'failed'; reason = $why }
}

function Write-PimSqlAdminBeforeRecord {
    <# Who is administrator now, written on the SQL server BEFORE the move ("<object id> <name>"). Throws when it cannot be written. #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$ServerPath, [string]$BeforeId, [AllowEmptyString()][string]$Before)
    $val = "$BeforeId $Before".Trim(); if ($val.Length -gt 256) { $val = $val.Substring(0, 256) }   # a tag's limit; the id stands first
    [void](& $Arm -Method PATCH -Path "$ServerPath/providers/Microsoft.Resources/tags/default?api-version=2021-04-01" -Body @{ operation = 'Merge'; properties = @{ tags = @{ $script:PimSqlAdminBeforeTag = $val } } })
}

function Confirm-PimSqlAdminAfterMove {
    <#
      After a move (-Moved), or when an earlier move was never shown to work (its record is still on the server): the database is opened
      through the new administrator -Who. Opened = the record goes. Returns @{ problem; note }, both '' when there was nothing to do.
      No database job here = a note: nothing can be started, and the record stays for a later run.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$JobResourceGroup,
          [Parameter(Mandatory)][string]$SqlServerName, [Parameter(Mandatory)][string]$Who, [bool]$Moved, [scriptblock]$Sleep = { param([int]$Seconds) Start-Sleep -Seconds $Seconds })
    $tagP = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.Sql/servers/$SqlServerName/providers/Microsoft.Resources/tags/default?api-version=2021-04-01"
    $tag = ''
    try { $tb = & $Arm -Method GET -Path $tagP; if ($tb -and $tb.properties -and $tb.properties.tags) { $tag = "$($tb.properties.tags.$($script:PimSqlAdminBeforeTag))".Trim() } }
    catch {
        if (-not $Moved) { return @{ problem = "it could not be read whether an earlier change of the administrator of $SqlServerName still has to be checked: $($_.Exception.Message). Run this again."; note = '' } }
    }
    if (-not $Moved -and -not $tag) { return @{ problem = ''; note = '' } }
    $bp = @($tag -split ' ', 2)
    $back = Get-PimSqlAdminMoveBackCommand -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -SqlServerName $SqlServerName -Before $(if ($bp.Count -gt 1) { $bp[1] } else { '' }) -BeforeId $bp[0]
    Write-Host "    opening the database with '$Who' as administrator (this can take some minutes) ..." -ForegroundColor DarkGray
    $op = Test-PimSqlAdminOpensDatabase -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $(if ("$JobResourceGroup".Trim()) { "$JobResourceGroup".Trim() } else { $ResourceGroup }) -SqlServerName $SqlServerName -Sleep $Sleep
    if ($op.state -eq 'ok') {
        if ($tag) { try { [void](& $Arm -Method PATCH -Path $tagP -Body @{ operation = 'Delete'; properties = @{ tags = @{ $script:PimSqlAdminBeforeTag = $tag } } }) } catch { Write-Verbose "the record of the former administrator stays: $($_.Exception.Message)" } }
        return @{ problem = ''; note = "checked after the change: $($op.reason)" }
    }
    $is = "'$Who' is now administrator of the SQL server $SqlServerName"
    if ($op.state -eq 'nojob') { return @{ problem = ''; note = "$is. It was NOT checked that the database opens with it: $($op.reason). Check it yourself: open PIM Manager and the page Admin accounts; it reads the database.$(if ($back) { " If it does not load, put the former administrator back in Azure Cloud Shell: $back" })"; unchecked = $true } }
    if ($op.state -eq 'notstarted') { return @{ problem = "$is, but it was not checked that the database opens with it: $($op.reason). Run this again; it only checks."; note = '' } }
    return @{ problem = "$is, but the database did not open with it: $($op.reason). Open PIM Manager and see that it loads.$(if ($back) { " If it does not, put the former administrator back in Azure Cloud Shell: $back" }) Otherwise run this again; it checks again."; note = '' }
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
        [AllowEmptyCollection()][string[]]$SupportIds = @(),
        # members and owners of an EXISTING group a person has checked and accepted (object ids), before the group becomes the SQL administrator
        [AllowEmptyCollection()][string[]]$AcceptMemberIds = @(),
        # who runs this: the signed-in person or the deploy identity (object ids) -- known as an owner of an existing group
        [AllowEmptyCollection()][string[]]$RunIdentityIds = @(),
        # where the installation's database job is, when that is another resource group than the SQL server's
        [string]$JobResourceGroup,
        [datetime]$NowUtc = ([datetime]::UtcNow),   # test seam
        # NO-RIGHT-TAKEN-1 (3.1.118): the server of an EXISTING installation holds one administrator, and that one stays. Only a person
        # who asks for it by name replaces it.
        [switch]$ReplaceAdministrator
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
            databaseUnchecked = $false            # the administrator was moved, and there was no database job to open the database with
            waiting = $false; waitUntil = $null   # G3a: the members are not 24 hours in the group yet, the administrator was left as it is
            adminBefore = ''; adminIsGroup = $false; adAuthOnlyBefore = $null; adAuthOnlyAfter = $null
            blocked = $(if ($plan) { "$($plan.blocked)" } else { '' }); plan = $plan; unexpectedMembers = @()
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
    # $GroupName is what is printed; $groupLogin is the name exactly as Microsoft Entra has it (the login of the administrator)
    $group = $null; $groupLogin = $GroupName
    try {
        if ("$GroupObjectId".Trim()) {
            $group = & $Graph -Method GET -Path ("/groups/$("$GroupObjectId".Trim())" + '?$select=id,displayName,securityEnabled,isAssignableToRole')
            if ($group -and "$($group.displayName)".Trim()) { $groupLogin = "$($group.displayName)".Trim(); $GroupName = Format-PimPrintedName $groupLogin }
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
            $admin = [pscustomobject]@{ sid = $sid; login = (Format-PimPrintedName "$($a.properties.login)"); objectId = $oid }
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
            [void]$notes.Add("no group is named '$GroupName' -- the server's Entra admin group '$(Format-PimPrintedName "$($byId.displayName)")' ($($byId.id)) is the SQL admin group (found by its id)")
            $group = $byId
            if ("$($byId.displayName)".Trim()) { $groupLogin = "$($byId.displayName)".Trim(); $GroupName = Format-PimPrintedName $groupLogin }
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
    if ($plan.setAdmin -and $admin -and -not $ReplaceAdministrator) {
        $was = Get-PimSqlAdminMoveWait -Arm $Arm -ServerPath $srvPath -GroupId "$($plan.groupId)" -MembersChange $true -NowUtc $NowUtc
        if ($was.until -or $was.problem) {   # a server with a database of its own = an existing installation
            $plan.setAdmin = $false; $plan.changes = [Math]::Max(0, [int]$plan.changes - 1)
            # it keeps its place, so it needs no membership -- and Microsoft Graph refuses a group (a customer's own) in a role-assignable one
            $stays = if ($plan.keepCurrentAdmin) { "$($plan.keepCurrentAdmin.objectId)" } else { '' }
            if ($stays -and @($plan.add | Where-Object { "$($_.objectId)" -ieq $stays -and "$($_.label)" -like 'previous SQL admin*' }).Count) {
                $plan.add = @($plan.add | Where-Object { "$($_.objectId)" -ine $stays }); $plan.changes = [Math]::Max(0, [int]$plan.changes - 1)
                $plan.messages = @(@($plan.messages) | Where-Object { "$_" -notlike 'add member previous SQL admin*' })
            }
            $plan.messages = @(@($plan.messages) | Where-Object { "$_" -notlike 'make * the SQL server''s Entra admin*' })
            [void]$notes.Add("the administrator of the SQL server $SqlServerName stays '$($admin.login)'. A server has one administrator, and an installation that works keeps the one it has.")
        }
    }
    $beforeId = $(if ($admin) { "$($admin.sid)".Trim() } else { '' })
    $backCmd = Get-PimSqlAdminMoveBackCommand -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -SqlServerName $SqlServerName -Before $(if ($admin) { "$($admin.login)" } else { '' }) -BeforeId $beforeId
    $base = @{ adminBefore = $(if ($admin) { "$($admin.login)" } else { '' }); adminIsGroup = $plan.adminIsGroup; adAuthOnlyBefore = $adOnlyBefore
               present = @($plan.present); refused = @($plan.refused) }
    if ($Mode -eq 'converge' -and $plan.blocked) { [void]$problems.Add($plan.blocked) }
    # an existing group that is about to become the SQL administrator: everyone in it, and everyone who owns it, is named first. A new
    # group, and a group that is the administrator already, ask nothing.
    $takeOver = [bool]($group -and $plan.setAdmin); $knownIds = @(); $knownOwners = @()
    if ($takeOver) {
        $ownerIds = @()
        try { $ownerIds = @(Get-PimGraphGroupOwnerIds -Graph $Graph -GroupId "$($group.id)") }
        catch {
            $ow = "$($_.Exception.Message)"; if (Test-PimSqlAdminPermissionError $ow) { $state.denied = $true }
            [void]$problems.Add((Get-PimSqlAdminOwnersUnreadText -GroupName $GroupName -SqlServerName $SqlServerName -Why $ow))
            return (& $result $plan $false $base)
        }
        # the Invardia Support app never belongs in this group: no answer and no accepted id lets it through
        $supRole = ''; $supId = ''; $supUnread = ''
        foreach ($x in @(@($memberIds) + @($ownerIds) | ForEach-Object { "$_".ToLowerInvariant() } | Select-Object -Unique)) {
            $isSup0 = Test-PimSqlAdminMemberIsSupportApp -Graph $Graph -ObjectId $x -KnownIds $SupportIds
            if ($isSup0 -eq $true) { $supId = $x; $supRole = Get-PimSqlAdminPersonRole -IsMember (@($memberIds) -contains $x) -IsOwner (@($ownerIds) -contains $x); break }
            if ($null -eq $isSup0 -and -not $supUnread) { $supUnread = $x }
        }
        if ($supId -or $supUnread) {
            $supTxt = if ($supId) { "the Invardia Support app is $supRole of the group '$GroupName', which was already there. It never belongs in the SQL admin group. The group was NOT made the SQL administrator and nobody was removed. Take the Invardia Support app out of the group in Microsoft Entra, as member and as owner, and run the installation again." }
                      else { "it could not be checked whether $(Get-PimSqlAdminMemberName -Graph $Graph -ObjectId $supUnread) in the group '$GroupName' is the Invardia Support app. The group was NOT made the SQL administrator and nobody was removed. Run it again." }
            $base['unexpectedMembers'] = @(@($supId, $supUnread) | Where-Object { $_ } | Select-Object -First 1)
            if ($PlanOnly) { [void]$notes.Add($supTxt) } else { [void]$problems.Add($supTxt); return (& $result $plan $false $base) }
        }
        $guide = $global:PimSqlAdminGroupGuide
        $gKey = "$($group.id)".Trim().ToLowerInvariant() + '|'
        $ownIds = @(@($guide.own) | Where-Object { "$_".StartsWith($gKey) } | ForEach-Object { "$_".Substring($gKey.Length) })
        $knownIds = @(@("$($group.id)") + @($plan.add | ForEach-Object { $_.objectId }) + @($plan.present | ForEach-Object { $_.objectId }) + $ownIds + @($AcceptMemberIds))
        $knownOwners = @(@($RunIdentityIds) + @($AcceptMemberIds))
        $strangeIn = @(Get-PimSqlAdminGroupStrangers -MemberIds $memberIds -KnownIds $knownIds)
        $strangeOwn = @(Get-PimSqlAdminGroupStrangers -MemberIds $ownerIds -KnownIds $knownOwners)
        $strange = @(Get-PimSqlAdminGroupStrangers -MemberIds @($strangeIn + $strangeOwn) -KnownIds @())
        if ($strange.Count) {
            # the installation's own resource group; the SQL server's is named too when it is another one
            $cmdRg = $(if ("$JobResourceGroup".Trim()) { "$JobResourceGroup".Trim() } else { $ResourceGroup })
            $cmdSqlRg = $(if ($cmdRg -ine $ResourceGroup) { " -SqlResourceGroup $(ConvertTo-PimCommandText $ResourceGroup)" } else { '' })
            $cmd = ".\tools\setup\Initialize-PimSqlAdminGroup.ps1 -SubscriptionId $SubscriptionId -TenantId $TenantId -ResourceGroup $(ConvertTo-PimCommandText $cmdRg)$cmdSqlRg -SqlServerName $(ConvertTo-PimCommandText $SqlServerName) -GroupObjectId $("$($group.id)".Trim())$(if ($ReplaceAdministrator) { ' -ReplaceAdministrator' })"   # the id: a name can be changed by others
            $st = Get-PimSqlAdminStrangersText -GroupName $GroupName -SqlServerName $SqlServerName -Names @($strange | ForEach-Object { Get-PimSqlAdminMemberName -Graph $Graph -ObjectId $_ }) -Ids $strange -MemberIds $strangeIn -OwnerIds $strangeOwn -Command $cmd
            $yes = $false
            if (-not $PlanOnly -and $guide -and $guide.ask) {
                Write-Host "    $($st.what)." -ForegroundColor Yellow
                try { $yes = ("$(& $guide.ask "Make this group the SQL administrator with these members$(if ($strangeOwn.Count) { ' and owners' })?")".Trim() -match '^(?i)(y|yes)$') } catch { $yes = $false }
            }
            if ($yes) { $knownIds = @($knownIds + $strangeIn); $knownOwners = @($knownOwners + $strangeOwn); [void]$notes.Add("$($strange.Count) member(s)$(if ($strangeOwn.Count) { ' or owner(s)' }) that were already in '$GroupName' were accepted by the person at the screen") }
            elseif ($PlanOnly) { [void]$notes.Add("$($st.what). $($st.next)"); $base['unexpectedMembers'] = @(@($base['unexpectedMembers']) + $strange | Where-Object { $_ } | Select-Object -Unique) }
            else { [void]$problems.Add("$($st.what). $($st.next)"); $base['unexpectedMembers'] = $strange; return (& $result $plan $false $base) }
        }
    }
    # ---- G3a: an existing installation's administrator moves only when the members have been in the group for 24 hours ----
    $moveWait = $null
    if ($plan.setAdmin -and ($PlanOnly -or -not $problems.Count)) {
        $moveWait = Get-PimSqlAdminMoveWait -Arm $Arm -ServerPath $srvPath -GroupId "$($plan.groupId)" -MembersChange ([bool]($plan.createGroup -or @($plan.add).Count)) -NowUtc $NowUtc
        if ($moveWait.problem) {
            $wt = "it could not be read since when the members are in the group '$GroupName' (a tag on the SQL server $SqlServerName). Nothing was changed. $($moveWait.problem)"
            if ($PlanOnly) { [void]$notes.Add($wt) } else { [void]$problems.Add($wt); return (& $result $plan $false $base) }
        } elseif ($moveWait.wait) {
            $base['waiting'] = $true; $base['waitUntil'] = $moveWait.until
            if ($PlanOnly) { [void]$notes.Add((Get-PimSqlAdminMoveWaitText -GroupName $GroupName -SqlServerName $SqlServerName -Until $moveWait.until)) }
        }
        if ($PlanOnly -and $moveWait.until) { [void]$notes.Add((Get-PimSqlAdminMoveBackText -GroupName $GroupName -SqlServerName $SqlServerName -Before "$($base.adminBefore)" -BeforeId $beforeId -Command $backCmd)) }
    }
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

    # ---- apply: the time the members were added, written and read back BEFORE anybody is added: a run that stops half-way then
    # never leaves a new member behind an old time ---------------------------------------------------
    if ($moveWait -and $moveWait.record) {
        $tagPath = "$srvPath/providers/Microsoft.Resources/tags/default?api-version=2021-04-01"
        $tagVal = "$gid $($NowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture))"
        try {
            [void](& $Arm -Method PATCH -Path $tagPath -Body @{ operation = 'Merge'; properties = @{ tags = @{ $script:PimSqlAdminMembersTag = $tagVal } } })
            $seenTag = ''
            for ($i = 0; $i -lt 3; $i++) {
                if ($i) { & $Sleep $PollSeconds }
                $seenTag = "$((& $Arm -Method GET -Path $tagPath).properties.tags.$($script:PimSqlAdminMembersTag))"
                if ($seenTag -ceq $tagVal) { break }
            }
            if ($seenTag -cne $tagVal) { throw 'the tag was written, but reading it back shows another value' }
        } catch {
            & $fail "record on the SQL server $SqlServerName when the members were added to '$GroupName' (nobody was added, the administrator is unchanged)" $_.Exception.Message
            return (& $result $plan $created @($base, @{ groupId = $gid; created = $created }))
        }
    }

    # ---- apply: members (Graph fact 2: "already exist" is success) -------------------------------
    $added = New-Object System.Collections.Generic.List[object]
    # SETUP-GAVE-IT-1: a member an earlier pass of this installation added, and whose note still counts: the note gets a new time
    foreach ($m in @($plan.present)) { if ($m -and (Test-PimSqlAdminGiven -GroupId $gid -ObjectId "$($m.objectId)")) { [void](Set-PimSqlAdminGiven -GroupId $gid -ObjectId "$($m.objectId)") } }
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
        # SETUP-GAVE-IT-1: only a membership that was READ as not there is noted as setup's own, and before it is given; a group this run
        # created had no members, so there it needs no read. Not readable, or there already (also through another group) = it counts as there
        # before, and setup never takes it back -- unless an earlier pass of this installation noted it (a note that still counts): it stays
        # noted, with a new time.
        $hadNote = Test-PimSqlAdminGiven -GroupId $gid -ObjectId "$($m.objectId)"
        $wasIn = Test-PimSqlAdminMemberSide -Graph $Graph -ObjectId "$($m.objectId)" -GroupId $gid
        $noted = $false
        if ($hadNote -or $created -or ($wasIn -is [bool] -and -not $wasIn)) { $noted = Set-PimSqlAdminGiven -GroupId $gid -ObjectId "$($m.objectId)" } else { [void](Set-PimSqlAdminGiven -GroupId $gid -ObjectId "$($m.objectId)" -Clear) }
        $ok = $false; $last = ''; $wasThere = $false; $tries = 0
        foreach ($d in @(0, 5, 10, 20)) {
            $tries++
            if ($d) { & $Sleep $d }
            try {
                [void](& $Graph -Method POST -Path "/groups/$gid/members/`$ref" -Body @{ '@odata.id' = "$($script:PimGraphBase)/directoryObjects/$($m.objectId)" })
                $ok = $true; break
            } catch {
                $last = "$($_.Exception.Message)"
                if ($last -match '(?i)already exist') { $ok = $true; $wasThere = $true; break }
                if (Test-PimSqlAdminPermissionError $last) { break }
                if ($last -notmatch '(?i)HTTP 404\b|Request_ResourceNotFound|does not exist') { break }   # only replication lag is retried
            }
        }
        # refused, or it was there already after all: not setup's own. Not after a second try (the first one may have added it), not in a group
        # this run created, and never when an earlier pass of this installation had noted it.
        if ($noted -and -not $hadNote -and (-not $ok -or ($wasThere -and $tries -eq 1 -and -not $created))) { [void](Set-PimSqlAdminGiven -GroupId $gid -ObjectId "$($m.objectId)" -Clear) }
        if (-not $ok -and $state.roleAssignable -eq $true -and (Test-PimSqlAdminPermissionError $last)) {
            $last += ' -- members of a ROLE-ASSIGNABLE group can only be changed with RoleManagement.ReadWrite.Directory (or by a Privileged Role Administrator)'
        }
        if ($ok) { [void]$added.Add($m); if ($global:PimSqlAdminGroupGuide) { $global:PimSqlAdminGroupGuide.added.Add("$gid|$($m.objectId)".ToLowerInvariant()) } } else { & $fail "add $($m.label) ($($m.objectId)) to '$GroupName'" $last }
    }

    # ---- apply: the Entra admin (ARM fact 3: asynchronous) ---------------------------------------
    $adminChanged = $false
    # The list of an existing group is trusted only when it shows the members that are known to be in it: a role-assignable group can
    # hide them from the caller, and a hidden member is never "nobody". Read again after the adds, so somebody added meanwhile is seen too.
    # The proof: every member added in this run and every wanted member that was there already. On a first run the members setup adds
    # itself are the proof. Without one known member nothing proves the list, and the group is not made administrator.
    if ($takeOver -and -not $problems.Count) {
        $proofIds = @(@($added.ToArray()) + @($plan.present) | Where-Object { $_ } | ForEach-Object { "$($_.objectId)".ToLowerInvariant() }); $seenIds = @(); $whole = $false; $readWhy = ''
        for ($i = 0; $i -lt [Math]::Max(1, $PollCount); $i++) {
            if ($i) { & $Sleep $PollSeconds }
            try { $seenIds = @(Get-PimGraphGroupMemberIds -Graph $Graph -GroupId $gid | ForEach-Object { "$_".ToLowerInvariant() }); $readWhy = '' } catch { $readWhy = " ($($_.Exception.Message))"; continue }
            $whole = [bool]($proofIds.Count -and -not @($proofIds | Where-Object { $seenIds -notcontains $_ }).Count)
            if ($whole -or (-not $added.Count -and $i -ge 2)) { break }   # nobody was added just now: three reads, then it is not a delay
        }
        # the owners once more, by the account that was just proven to see this group's members
        $seenOwners = @(); $ownWhy = ''
        if ($whole) {
            for ($i = 0; $i -lt 3; $i++) {
                if ($i) { & $Sleep $PollSeconds }
                try { $seenOwners = @(Get-PimGraphGroupOwnerIds -Graph $Graph -GroupId $gid); $ownWhy = ''; break } catch { $ownWhy = "$($_.Exception.Message)" }
            }
        }
        $late = @(Get-PimSqlAdminGroupStrangers -MemberIds @(@(Get-PimSqlAdminGroupStrangers -MemberIds $seenIds -KnownIds $knownIds) + @(Get-PimSqlAdminGroupStrangers -MemberIds $seenOwners -KnownIds $knownOwners)) -KnownIds @())
        if ($whole -and $ownWhy) {
            [void]$problems.Add((Get-PimSqlAdminOwnersUnreadText -GroupName $GroupName -SqlServerName $SqlServerName -Why $ownWhy))
        } elseif (-not $whole) {
            # The list shows members, but not one that Microsoft Entra itself calls a member: most often it is in the group only through another group.
            $through = @(if (-not $readWhy -and $seenIds.Count) { @($plan.present) | Where-Object { $_ -and $seenIds -notcontains "$($_.objectId)".ToLowerInvariant() } | ForEach-Object { Get-PimSqlAdminMemberName -Graph $Graph -ObjectId "$($_.objectId)" } })
            $next = 'Run it again as a Privileged Role Administrator, or give the installation a group name that is not in use.'
            if ($through.Count) {
                $it = $(if ($through.Count -eq 1) { 'it' } else { 'them' })
                $next = "In the group, but not in its own list of members: $($through -join '; '). Most often that means: in it only through another group. Add $it directly to the group and run this again. If that does not help: r$($next.Substring(1))"
            }
            [void]$problems.Add("Not all members of the group '$GroupName' could be read$readWhy, so it is not known who else is in it. It was NOT made administrator of the SQL server $SqlServerName. $next")
        } elseif ($late.Count) {
            [void]$problems.Add("somebody was added to the group '$GroupName' while this ran: $(@($late | ForEach-Object { Get-PimSqlAdminMemberName -Graph $Graph -ObjectId $_ }) -join '; '). It was NOT made administrator of the SQL server $SqlServerName. Run it again.")
            $base['unexpectedMembers'] = $late
        }
        if ($problems.Count) { return (& $result $plan $true @($base, @{ groupId = $gid; added = @($added.ToArray()) })) }
    }
    if ($plan.setAdmin -and -not $problems.Count -and $moveWait.wait) {
        [void]$notes.Add((Get-PimSqlAdminMoveWaitText -GroupName $GroupName -SqlServerName $SqlServerName -Until $moveWait.until))
    } elseif ($plan.setAdmin -and -not $problems.Count) {
        if ($moveWait.until) {
            # an existing installation: who is administrator now is written down, on the server and on the screen, BEFORE the move
            try {
                Write-PimSqlAdminBeforeRecord -Arm $Arm -ServerPath $srvPath -BeforeId $beforeId -Before "$($base.adminBefore)"
            } catch {
                & $fail "record on the SQL server $SqlServerName who its administrator is before the move (the administrator is unchanged)" $_.Exception.Message
                return (& $result $plan $true @($base, @{ groupId = $gid; created = $created; added = @($added.ToArray()) }))
            }
            [void]$notes.Add((Get-PimSqlAdminMoveBackText -GroupName $GroupName -SqlServerName $SqlServerName -Before "$($base.adminBefore)" -BeforeId $beforeId -Command $backCmd))
            if ($backCmd) { Write-Host "    administrator of $SqlServerName before the change: '$($base.adminBefore)' ($beforeId). To put it back, in Azure Cloud Shell: $backCmd" -ForegroundColor Yellow }
        }
        try {
            [void](& $Arm -Method PUT -Path "$srvPath/administrators/ActiveDirectory?api-version=$($script:PimSqlApi)" -Body ([ordered]@{
                        properties = [ordered]@{ administratorType = 'ActiveDirectory'; login = $groupLogin; sid = $gid; tenantId = $TenantId } }))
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
    # ---- the database is opened through the new administrator; a move whose check failed or never ran is checked again by the next run ----
    if ($Mode -eq 'converge' -and $gid -and $adminIsGroupAfter -and -not $problems.Count) {
        if (-not $adminChanged -or $moveWait.until) {
            $ck = Confirm-PimSqlAdminAfterMove -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -JobResourceGroup $JobResourceGroup -SqlServerName $SqlServerName -Who $GroupName -Moved $adminChanged -Sleep $Sleep
            if ($ck.note) { [void]$notes.Add($ck.note) }
            if ($ck['unchecked']) { $base['databaseUnchecked'] = $true }
            if ($ck.problem) { [void]$problems.Add($ck.problem) }
        }
    }
    if ($gid) {
        try {
            # TRAP: a member ADDED seconds ago is not listed yet (Graph replication). Measured on a test tenant 2026-09-15: the
            # POST succeeded, the immediate read-back missed it, the deploy reported "is NOT a member" and fell
            # through to the contained-user step -- while a read a minute later listed it. So when this run added
            # members, the read-back polls (same bound as the admin read-back) before calling anything missing.
            $wantIds = @(@(@($plan.add) + @($plan.present)) | Where-Object { "$($_.objectId)" -ine $gid } | ForEach-Object { "$($_.objectId)".ToLowerInvariant() })
            $after = @(); $afterSet = @{}; $readError = ''
            for ($i = 0; $i -lt [Math]::Max(1, $PollCount); $i++) {
                # a group made seconds ago answers 404 for a moment (seen 2026-12-24): read again until the limit, then it is a problem
                try { $after = @(Get-PimGraphGroupMemberIds -Graph $Graph -GroupId $gid); $readError = '' }
                catch { $readError = "$($_.Exception.Message)"; if ($i + 1 -lt [Math]::Max(1, $PollCount)) { & $Sleep $PollSeconds; continue }; throw }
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
        [AllowEmptyCollection()][string[]]$AcceptMemberIds = @(),
        # the signed-in person or the deploy identity this runs as (object ids): known as an owner of an existing group
        [AllowEmptyCollection()][string[]]$RunIdentityIds = @(),
        [ValidateSet('converge', 'membersOnly')][string]$Mode = 'converge',
        [switch]$NoDiscovery,
        [switch]$DoNotKeepCurrentAdmin, [switch]$ReplaceAdministrator,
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
        try { $setupOid = Resolve-PimServicePrincipalObjectId -Graph $Graph -AppId $SetupIdentityAppId; $RunIdentityIds = @(@($RunIdentityIds) + $setupOid); [void]$members.Add([pscustomobject]@{ objectId = $setupOid; label = "setup identity (app $("$SetupIdentityAppId".Trim()))" }) }
        catch { [void]$resolveProblems.Add("resolve the setup identity (app $SetupIdentityAppId): $($_.Exception.Message)") }
    }
    foreach ($x in @($ExtraMembers)) { if ($x) { [void]$members.Add($x) } }
    foreach ($x in @($ExtraMemberObjectIds)) { if ("$x".Trim()) { [void]$members.Add([pscustomobject]@{ objectId = "$x".Trim(); label = 'extra member' }) } }

    $sqlRg = if ("$SqlResourceGroup".Trim()) { "$SqlResourceGroup".Trim() } else { $ResourceGroup }
    $accept = @{}; if (@($AcceptMemberIds | Where-Object { "$_".Trim() }).Count) { $accept['AcceptMemberIds'] = @($AcceptMemberIds | Where-Object { "$_".Trim() }) }
    if (@($RunIdentityIds | Where-Object { "$_".Trim() }).Count) { $accept['RunIdentityIds'] = @($RunIdentityIds | Where-Object { "$_".Trim() }) }
    $r = Invoke-PimSqlAdminGroup @accept -Graph $Graph -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $sqlRg -SqlServerName $SqlServerName `
            -TenantId $TenantId -GroupName $GroupName -GroupObjectId $GroupObjectId -Members @($members.ToArray()) -Mode $Mode `
            -DoNotKeepCurrentAdmin:$DoNotKeepCurrentAdmin -ReplaceAdministrator:$ReplaceAdministrator -PlanOnly:$PlanOnly -PollSeconds $PollSeconds -PollCount $PollCount -Sleep $Sleep `
            -JobResourceGroup $ResourceGroup `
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

function Test-PimSqlAdminReach {
    <#
      NO-RIGHT-TAKEN-1 (3.1.118): setup keeps the administrator a server has. Can who runs this work in the database then?
        $true  = the administrator is one of -WhoIds, or a group with one of them in it (read from the member's side)
        $false = it is neither, read
        $null  = not readable (no administrator read, or the membership could not be read)
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [AllowNull()][object]$Admin, [AllowEmptyCollection()][AllowEmptyString()][string[]]$WhoIds = @(), [AllowEmptyString()][string]$ObjectId = '')
    $sid = if ($Admin) { "$($Admin.sid)".Trim() } else { '' }
    if (-not $sid) { return $null }
    if (@(@($WhoIds) + @($ObjectId) | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) -contains $sid) { return $true }
    if (-not "$ObjectId".Trim()) { return $null }
    return (Test-PimSqlAdminMemberSide -Graph $Graph -ObjectId "$ObjectId".Trim() -GroupId $sid)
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
      out by the ONE reviewed close (Invoke-PimSupportSqlAdminGroupClose: the end of the support access, the end of an installation it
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

function Get-PimSqlAdminGivenPath {
    <# SETUP-GAVE-IT-1: where setup notes, per user, that IT made -ObjectId a member of -GroupId. $env:PIM_SETUP_STATE_DIR = another folder. #>
    param([Parameter(Mandatory)][string]$GroupId, [Parameter(Mandatory)][string]$ObjectId)
    $base = "$env:PIM_SETUP_STATE_DIR".Trim()
    if (-not $base) { $base = [Environment]::GetFolderPath('LocalApplicationData'); if (-not "$base".Trim()) { $base = [IO.Path]::GetTempPath() }; $base = Join-Path $base 'PIM4EntraPS' }
    return (Join-Path $base ("setup-sqladmin-given-$("$GroupId".Trim())-$("$ObjectId".Trim()).json".ToLowerInvariant()))
}

function Set-PimSqlAdminGiven {
    <# SETUP-GAVE-IT-1: write the note (BEFORE the add) or, with -Clear, take it away. Returns $true when that is so afterwards. Never throws. #>
    param([Parameter(Mandatory)][string]$GroupId, [Parameter(Mandatory)][string]$ObjectId, [switch]$Clear, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $p = Get-PimSqlAdminGivenPath -GroupId $GroupId -ObjectId $ObjectId
        if ($Clear) { if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force -ErrorAction Stop }; return $true }
        $dir = Split-Path -Parent $p
        if (-not (Test-Path -LiteralPath $dir)) { [void](New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop) }
        [IO.File]::WriteAllText($p, (([ordered]@{ groupId = "$GroupId".Trim(); objectId = "$ObjectId".Trim(); givenAtUtc = $NowUtc.ToString('yyyyMMddHHmmss', [cultureinfo]::InvariantCulture) }) | ConvertTo-Json -Compress))
        return $true
    } catch { return $false }
}

function Test-PimSqlAdminGiven {
    <#
      SETUP-GAVE-IT-1: did setup give this membership itself, in the last -MaxHours? Only then does setup take it back. No note, a note that
      cannot be read, another group or member, or an older note = $false: the membership counts as one that was there before, and stays.
    #>
    param([Parameter(Mandatory)][string]$GroupId, [Parameter(Mandatory)][string]$ObjectId, [int]$MaxHours = 24, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $p = Get-PimSqlAdminGivenPath -GroupId $GroupId -ObjectId $ObjectId
        if (-not (Test-Path -LiteralPath $p)) { return $false }
        $n = [IO.File]::ReadAllText($p) | ConvertFrom-Json
        if ("$($n.groupId)" -ine "$GroupId".Trim() -or "$($n.objectId)" -ine "$ObjectId".Trim()) { return $false }
        $at = [datetime]::ParseExact("$($n.givenAtUtc)", 'yyyyMMddHHmmss', [cultureinfo]::InvariantCulture)
        $age = ($NowUtc - $at).TotalHours
        return [bool]($age -ge -0.25 -and $age -le $MaxHours)
    } catch { return $false }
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
    if ($sid -and $sid -ieq $oid) { return [pscustomobject]@{ release = $false; reason = 'the setup identity IS the SQL server''s Entra admin (the SQL admin group could not be made the admin) -- it is not removed; a Privileged Role Administrator converges the server onto the group (Initialize-PimSqlAdminGroup.ps1 -ReplaceAdministrator)' } }
    if (-not "$GroupId".Trim()) { return [pscustomobject]@{ release = $false; reason = 'there is no SQL admin group -- nothing to release' } }
    if (-not $sid -or $sid -ine "$GroupId".Trim()) { return [pscustomobject]@{ release = $false; reason = 'the SQL admin group is not the server''s Entra admin -- membership grants nothing, nothing to release' } }
    return [pscustomobject]@{ release = $true; reason = 'the setup identity leaves the SQL admin group (setup identities only for the length of an install)' }
}

function Write-PimSetupGivenAuditRows {
    <#
      SETUP-GAVE-IT-1: the ONE way setup writes what it gave itself into PIM's own audit log (pim.AuditEvents). -Rows = @{ Action; Target;
      After; Result }, written in that order. -SignedIn = the signed-in person; -ClientId + -CertThumbprint = that application, for the
      database only (put back afterwards); neither = whoever this session is. Throws when a row could not be written.
    #>
    param([Parameter(Mandatory)][object[]]$Rows, [Parameter(Mandatory)][string]$Actor, [string]$ConnectionString = '', [string]$SqlServerFqdn = '', [string]$SqlDatabase = 'PimPlatform',
          [string]$TenantId = '', [switch]$SignedIn, [string]$ClientId = '', [string]$CertThumbprint = '', [scriptblock]$Writer)
    $prev = $null
    try {
        if (-not $Writer) {
            $root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
            if (-not (Get-Command Get-PimRestToken -ErrorAction SilentlyContinue)) { $lib = Join-Path $root 'engine\_shared\PIM-Rest.ps1'; . $lib }
            if (-not (Get-Command Get-PimChangeQueueDdl -ErrorAction SilentlyContinue)) { $lib = Join-Path $root 'engine\_shared\PIM-ChangeQueue.ps1'; . $lib }
            if (-not (Get-Command Write-PimSqlAuditEvent -ErrorAction SilentlyContinue)) { $lib = Join-Path $root 'engine\_shared\PIM-SqlStore.ps1'; . $lib }
            if ($SignedIn) {
                if (-not (Get-Command Connect-PimSignedInSql -ErrorAction SilentlyContinue)) { $lib = Join-Path $PSScriptRoot '_PimSignedIn.ps1'; . $lib }
                [void](Connect-PimSignedInSql -TenantId $TenantId)
            } elseif ("$ClientId".Trim() -and "$CertThumbprint".Trim()) {
                $prev = @{}; foreach ($g in 'PIM_TenantId', 'PIM_SqlClientId', 'PIM_SqlCertThumbprint') { $prev[$g] = Get-Variable -Scope Global -Name $g -ValueOnly -ErrorAction SilentlyContinue }
                if ("$TenantId".Trim()) { $global:PIM_TenantId = "$TenantId".Trim() }
                $global:PIM_SqlClientId = "$ClientId".Trim(); $global:PIM_SqlCertThumbprint = "$CertThumbprint".Trim()
            }
            if (-not "$ConnectionString".Trim()) { $ConnectionString = Get-PimSqlConnectionString -Server $SqlServerFqdn -Database $SqlDatabase }
            $Writer = { param($Row) Write-PimSqlAuditEvent @Row }
        }
        foreach ($r in $Rows) {
            [void](& $Writer @{ ConnectionString = $ConnectionString; Actor = $Actor; ActorSource = 'setup'; Action = $r.Action; Target = $r.Target; After = $r.After; Result = $r.Result })
        }
    } finally { if ($prev) { foreach ($g in @($prev.Keys)) { Set-Variable -Scope Global -Name $g -Value $prev[$g] -WhatIf:$false } } }
}

function Write-PimSetupHostRuleAudit {
    <#
      SETUP-GAVE-IT-1: the two rows for setup's temporary database firewall rule 'AllowSetupHost': opened (ok) and being closed (started; the
      run's own output says how it ended). Called BEFORE the rule is removed, and only by a run that removes it and may do so.
      NEVER throws and never stops the close (an open rule is worse than a missing row): not written = one line says why. $true = both written.
      -NoDatabase = why this run cannot reach the database; it is then not tried.
      When a removal failed, the step or run that tries it again writes the pair again. That is right: each pair stands for an attempt that
      really is made, on a rule that really is there.
    #>
    param([Parameter(Mandatory)][string]$Server, [Parameter(Mandatory)][string]$Ip, [string]$Actor = '', [string]$NoDatabase = '', [string]$ConnectionString = '', [string]$SqlServerFqdn = '',
          [string]$SqlDatabase = 'PimPlatform', [string]$TenantId = '', [switch]$SignedIn, [string]$ClientId = '', [string]$CertThumbprint = '', [scriptblock]$Writer)
    $srv = ("$Server".Trim() -split '\.')[0]
    try {
        if ("$NoDatabase".Trim() -and -not $Writer) { throw "$NoDatabase" }
        if (-not (Get-Command Get-PimSetupHostRuleAuditRows -ErrorAction SilentlyContinue)) { $lib = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-SetupHostRule.ps1'; . $lib }
        $rows = @(Get-PimSetupHostRuleAuditRows -Server $srv -Ip $Ip)
        Write-PimSetupGivenAuditRows -Rows $rows -Actor $(if ("$Actor".Trim()) { "$Actor".Trim() } else { 'setup' }) -ConnectionString $ConnectionString -SqlServerFqdn $SqlServerFqdn -SqlDatabase $SqlDatabase `
            -TenantId $TenantId -SignedIn:$SignedIn -ClientId $ClientId -CertThumbprint $CertThumbprint -Writer $Writer
        return $true
    } catch {
        Write-Host "    the firewall rule 'AllowSetupHost' ($Ip) on ${srv}: its opening and closing are not in PIM's audit log: $((("$($_.Exception.Message)") -split "`n")[0].Trim())" -ForegroundColor Yellow
        return $false
    }
}

function Write-PimSetupHostRuleAuditBeforeRelease {
    <#
      SETUP-GAVE-IT-1: for a step that takes the setup identity out of the SQL admin group while a LATER step removes the rule: the rule's
      rows are written here, while the database still lets this run in. Only when the rule is there and setup wrote it on this computer.
      -Arm: param($Method, $Path), as New-PimSqlAdminGroupInvokers gives it. The other parameters: Write-PimSetupHostRuleAudit. NEVER throws;
      $true = both rows written.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$SqlResourceGroup, [Parameter(Mandatory)][string]$SqlServerName,
          [string]$Actor = '', [string]$NoDatabase = '', [string]$SqlDatabase = 'PimPlatform', [string]$TenantId = '', [string]$ClientId = '', [string]$CertThumbprint = '', [scriptblock]$Writer)
    $srv = ("$SqlServerName".Trim() -split '\.')[0]
    try {
        if (-not (Get-Command Test-PimSetupHostRuleOurs -ErrorAction SilentlyContinue)) { $lib = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-SetupHostRule.ps1'; . $lib }
        $ip = ''
        try { $ip = "$((& $Arm -Method GET -Path "/subscriptions/$SubscriptionId/resourceGroups/$SqlResourceGroup/providers/Microsoft.Sql/servers/$srv/firewallRules/AllowSetupHost?api-version=$($script:PimSqlApi)").properties.startIpAddress)".Trim() }
        catch { if ("$($_.Exception.Message)" -notmatch '(?i)\b404\b|NotFound') { throw } }
        if (-not $ip -or -not (Test-PimSetupHostRuleOurs -SubscriptionId $SubscriptionId -Server $srv -Ip $ip)) { return $false }
        return [bool](Write-PimSetupHostRuleAudit -Server $srv -Ip $ip -Actor $Actor -NoDatabase $NoDatabase -SqlServerFqdn "$srv.database.windows.net" -SqlDatabase $SqlDatabase -TenantId $TenantId `
                          -ClientId $ClientId -CertThumbprint $CertThumbprint -Writer $Writer)
    } catch {
        Write-Host "    the firewall rule 'AllowSetupHost' on ${srv} could not be read: its opening and closing are not in PIM's audit log: $((("$($_.Exception.Message)") -split "`n")[0].Trim())" -ForegroundColor Yellow
        return $false
    }
}

function Write-PimSqlAdminGivenAudit {
    <#
      SETUP-GAVE-IT-1: the two rows in PIM's own audit log, written while the setup identity can still reach the database, BEFORE it leaves
      the group: that setup made it a member, and that it is being taken out again (Result 'started'; the run's own output says how it ended).
      Throws when a row could not be written; the caller says so. The removal goes on: it only puts back what was there before setup.
    #>
    param([string]$ConnectionString = '', [string]$SqlServerFqdn = '', [string]$SqlDatabase = 'PimPlatform', [Parameter(Mandatory)][string]$Actor, [Parameter(Mandatory)][string]$GroupId, [Parameter(Mandatory)][string]$MemberObjectId,
          [string]$GroupName = 'grp-pim-sql-admins', [string]$TenantId = '', [switch]$SignedIn, [string]$ClientId = '', [string]$CertThumbprint = '', [scriptblock]$Writer)
    $what = [ordered]@{ group = $GroupName; groupId = $GroupId; member = $MemberObjectId; reason = 'setup needs the database only for the length of an installation or update' }
    $to = "group:$GroupName member:$MemberObjectId"
    $rows = @(@{ Action = 'setup.sqladmin.member-added'; Target = $to; After = $what; Result = 'ok' }, @{ Action = 'setup.sqladmin.member-removed'; Target = $to; After = $what; Result = 'started' })
    Write-PimSetupGivenAuditRows -Rows $rows -Actor $Actor -ConnectionString $ConnectionString -SqlServerFqdn $SqlServerFqdn -SqlDatabase $SqlDatabase -TenantId $TenantId -SignedIn:$SignedIn `
        -ClientId $ClientId -CertThumbprint $CertThumbprint -Writer $Writer
}

function Invoke-PimSqlAdminGroupSetupRelease {
    <#
      PIM 100.156 B (framework 12.23 P5): at the END of an install, take the setup identity out of the SQL admin group again -- only when
      setup itself gave it that membership (SETUP-GAVE-IT-1, Test-PimSqlAdminGiven); one that was there before, or may have been, stays --
      and read it back -- no other member is touched (SECAUDIT-1a: the Invardia Support app is no standing member). Never throws; a Graph refusal (a role-
      assignable group needs RoleManagement.ReadWrite.Directory) leaves it a member and says so with the command to run.
      Returns { ok; released; skipped; reason }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId,
          [Parameter(Mandatory)][string]$SqlResourceGroup, [Parameter(Mandatory)][string]$SqlServerName, [AllowEmptyString()][string]$MemberObjectId,
          [string]$GroupName = 'grp-pim-sql-admins', [string]$Label = 'the setup identity', [string]$OwnObjectId = '',
          [scriptblock]$Audit,   # param($GroupId, $GroupName): writes the rows before the removal (Write-PimSqlAdminGivenAudit); none = said in the reason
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
        # SETUP-GAVE-IT-1 (owner 2026-12-27: "no more removing of permissions as a start, only add"): setup takes back only what setup gave
        if (-not (Test-PimSqlAdminGiven -GroupId "$($grp.id)" -ObjectId $MemberObjectId)) {
            $out.reason = "$Label keeps the membership of '$GroupName' it has, if any: setup has no note that it gave it, so it counts as there before"
            return [pscustomobject]$out
        }
        $out.skipped = $false; $noRow = ' (not in PIM''s audit log: this run has no way to it)'
        if ($Audit) { try { [void](& $Audit "$($grp.id)" $GroupName); $noRow = '' } catch { $noRow = " (not in PIM's audit log: $((("$($_.Exception.Message)") -split "`n")[0].Trim()))" } }
        $rm = Remove-PimSqlAdminGroupMember -Graph $Graph -MemberObjectId $MemberObjectId -GroupObjectId "$($grp.id)" -GroupName $GroupName -Label $Label `
                 -OwnObjectId $OwnObjectId -PollSeconds $PollSeconds -PollCount $PollCount -Sleep $Sleep
        if ($rm.ok) {
            [void](Set-PimSqlAdminGiven -GroupId "$($grp.id)" -ObjectId $MemberObjectId -Clear)
            $out.released = [bool]$rm.removed
            $out.reason = $(if ($rm.removed) { "$Label left '$GroupName' (read back)$noRow" } else { "$Label was not a member of '$GroupName' -- nothing to release" })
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
      Returns { Graph; Arm; TenantId; RunAsObjectId } -- RunAsObjectId: who the Graph token is for (its oid claim; '' = not said).
    #>
    param(
        [Parameter(Mandatory)][string]$SubscriptionId,
        [string]$TenantId,
        [string]$ClientId,
        [string]$CertThumbprint
    )
    $decodeTid = {
        param([string]$Tok, [string]$Claim = 'tid')
        try {
            $p = "$Tok".Split('.')[1].Replace('-', '+').Replace('_', '/'); while ($p.Length % 4) { $p += '=' }
            "$(([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)) | ConvertFrom-Json).$Claim)".Trim().ToLowerInvariant()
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
            # NEXTLINK-HOST-PIN-1, written out: this block does not see the functions of the script. Azure also names other ports and its regions.
            if ($Path -match '^https?://' -and ([uri]$Path).GetLeftPart('Authority') -ine ([uri]$Base).GetLeftPart('Authority') -and
                -not ($Base -eq 'https://management.azure.com' -and $Path -match '^https://([a-z0-9-]+\.)*management\.azure\.com(:\d+)?/')) { throw 'the rest of the list is said to be at another address, and that is not asked: the list was not read' }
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
        RunAsObjectId = "$(& $decodeTid $graphTok 'oid')"
    }
}
