<#
.SYNOPSIS
  PIM REQUIREMENTS 100.116 (framework 4.1b) -- the Invardia Support app's STANDING access to the PIM database: its own
  database user, created from the application's CLIENT id in SID form, in the READ role pim_support_read (OPEN-01; before
  OPEN-01 this was the database owner role plus the SQL admin group membership -- both are now only read). Shared by the install (Grant-PimSupportAccess.ps1), the one-time script for existing installs
  (Grant-PimSupportSqlAccess.ps1) and the end-of-install check (Confirm-PimInstall.ps1).

  OPEN-01 (framework SECAUDIT-1a, 2026-11-05): the Support app's ONLY standing database right is its own user in the
  read role pim_support_read (PIM-SupportJit.ps1 Get-PimSupportJitReadOnlyRole); admin rights exist only inside an open
  support session. A NEW install (Grant-PimSupportAccess.ps1) and its check (Confirm-PimInstall.ps1) use that role, and
  so do the one-time script for an existing install (Grant-PimSupportSqlAccess.ps1, Invoke-PimSupportSqlReadOnlyUser
  below) and the job's 'standing' mode. Nothing here adds the Support app to db_owner or to the SQL admin group: the
  write statement takes the read role only (Get-PimSupportSqlUserSql refuses any other), and the group is only READ
  (Get-PimSupportSqlAdminGroupMember). A db_owner or a membership an earlier version gave is REPORTED, never kept as
  "in place" and never removed by a grant (its removal is a separate, owner-approved step). ONE exception (SECAUDIT-1a,
  owner 2026-12-04 "all must folow the framework"): when a support session CLOSES, Invoke-PimSupportSqlAdminGroupClose
  takes the Support app's own SQL admin group membership back and reads it back -- the close leaves NO admin.

.DESCRIPTION
  Why a database user and not only the group: membership of the SQL admin group has not given an APPLICATION a database
  sign-in on the servers this was measured on ("Login failed for user '<token-identified principal>'" with the group in
  the token). A contained user made from the client id needs no directory lookup and works at once.

  The user is looked up BY SID, never by name: one SID can exist once in a database, so an earlier grant under another
  name (Grant-PimSupportAccess -Level troubleshoot makes [invardia-support]) is found and reused, never duplicated.

  Two SQL facts this file is written around (measured, PIM REQUIREMENTS 100.116):
    * EXEC('...' + QUOTENAME(@n)) is a syntax error -- the statement is built in a variable first, then run;
    * joining text to a name column of sys.database_principals needs COLLATE DATABASE_DEFAULT.

  Nothing here signs in. Every caller hands in:
    -Arm   { param([string]$Method, [string]$Path, $Body) }  ARM, the path carries its api-version; throws "... HTTP <code> ..."
    -Graph { param([string]$Method, [string]$Path, $Body) }  Microsoft Graph v1.0
    -Sql   { param([string]$Query) }                         ONE scalar from the PIM database, a new sign-in each call
  Defaults are functions that return a literal (a $script: variable is $null in a child script scope).
#>

#Requires -Version 5.1

function Get-PimSupportSqlUserDefaultName { return 'invardia-support' }
# OPEN-01: the ONE role this file ever adds the Support app's user to -- the read role (the literal of
# PIM-SupportJit.ps1 Get-PimSupportJitReadOnlyRole; a literal here, so the job carries it without that file's order)
function Get-PimSupportSqlRoleName { return 'pim_support_read' }
# OPEN-01: the roles an EARLIER version gave the Support app's user -- read and reported, never added, never removed here
function Get-PimSupportSqlLegacyRoleNames { return @('db_owner', 'db_datareader') }
function Get-PimSupportSqlArmApi { return '2021-11-01' }
function Get-PimSupportSqlHostRuleName { return 'AllowSetupHost' }
function Get-PimSupportSqlScriptName { return 'Grant-PimSupportSqlAccess' }

function ConvertTo-PimSupportSqlSid {
    # PURE. The application's CLIENT id as a SQL SID literal: the GUID's bytes in ToByteArray order, as hex.
    param([Parameter(Mandatory)][string]$AppId)
    $t = "$AppId".Trim()
    if ($t -notmatch '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { throw "ConvertTo-PimSupportSqlSid: '$AppId' is not an application (client) id." }
    $g = [guid]$t
    if ($g -eq [guid]::Empty) { throw 'ConvertTo-PimSupportSqlSid: the empty id is not an application (client) id.' }
    return ('0x' + ((@($g.ToByteArray()) | ForEach-Object { $_.ToString('X2') }) -join ''))
}

function Test-PimSupportSqlNames {
    # PURE. Throws on a user or role name that is not safe to put into a statement: a fixed database role, or the support
    # read role pim_support_read (OPEN-01) -- nothing else.
    param([string]$DbUserName, [string]$Role)
    if ("$DbUserName" -notmatch '^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,127}$') { throw "'$DbUserName' is not a safe database user name." }
    if ("$Role" -cnotmatch '^(db_[a-z]{3,30}|pim_support_read)$') { throw "'$Role' is not a fixed database role or the support read role." }
}

function Get-PimSupportSqlUserSql {
    <#
      PURE. The statement that puts the Support app's database user in place. Idempotent:
        no principal has the SID -> CREATE USER [<name>] WITH SID = <sid>, TYPE = E
        the principal with that SID (whatever its name) is not in the role -> ALTER ROLE ... ADD MEMBER
      OPEN-01: the role is the read role and nothing else -- a write statement for db_owner (or any other role) is REFUSED.
    #>
    param([Parameter(Mandatory)][string]$AppId, [string]$DbUserName = (Get-PimSupportSqlUserDefaultName), [string]$Role = (Get-PimSupportSqlRoleName))
    Test-PimSupportSqlNames -DbUserName $DbUserName -Role $Role
    if ("$Role" -cne (Get-PimSupportSqlRoleName)) { throw "the Support app's database user is only ever added to $(Get-PimSupportSqlRoleName) -- not to '$Role'." }
    $sid = ConvertTo-PimSupportSqlSid -AppId $AppId
    $q = '[' + "$DbUserName".Replace(']', ']]') + ']'
    $l = New-Object System.Collections.Generic.List[string]
    $l.Add("IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE sid = $sid)")
    $l.Add("    CREATE USER $q WITH SID = $sid, TYPE = E;")
    $l.Add("DECLARE @n SYSNAME = (SELECT TOP 1 name FROM sys.database_principals WHERE sid = $sid);")
    $l.Add("IF @n IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sys.database_role_members m JOIN sys.database_principals r ON r.principal_id = m.role_principal_id JOIN sys.database_principals p ON p.principal_id = m.member_principal_id WHERE r.name = N'$Role' AND p.sid = $sid)")
    $l.Add('BEGIN')
    # the statement is built in a variable FIRST: EXEC('...' + QUOTENAME(@n)) is a syntax error
    $l.Add("    DECLARE @q NVARCHAR(600) = N'ALTER ROLE [$Role] ADD MEMBER ' + QUOTENAME(@n) + N';';")
    $l.Add('    EXEC sp_executesql @q;')
    $l.Add('END')
    return ($l -join "`r`n")
}

function Get-PimSupportSqlUserReadSql {
    <#
      PURE. ONE scalar that says what is there: '<in role 0|1>|<name taken by another id 0|1>|<name of the user with the SID>'.
      The name is last (it is the only free text) and carries COLLATE DATABASE_DEFAULT: a catalog name column cannot be
      joined to text without it.
    #>
    param([Parameter(Mandatory)][string]$AppId, [string]$DbUserName = (Get-PimSupportSqlUserDefaultName), [string]$Role = (Get-PimSupportSqlRoleName))
    Test-PimSupportSqlNames -DbUserName $DbUserName -Role $Role
    $sid = ConvertTo-PimSupportSqlSid -AppId $AppId
    $n = "$DbUserName".Replace("'", "''")
    return ("SELECT CAST((SELECT COUNT(*) FROM sys.database_role_members m JOIN sys.database_principals r ON r.principal_id = m.role_principal_id JOIN sys.database_principals p ON p.principal_id = m.member_principal_id WHERE r.name = N'$Role' AND p.sid = $sid) AS NVARCHAR(10))" +
            " + N'|' + CAST((SELECT COUNT(*) FROM sys.database_principals WHERE name = N'$n' AND (sid IS NULL OR sid <> $sid)) AS NVARCHAR(10))" +
            " + N'|' + ISNULL((SELECT TOP 1 name COLLATE DATABASE_DEFAULT FROM sys.database_principals WHERE sid = $sid), N'')")
}

function Get-PimSupportSqlUserDropSql {
    # PURE. Take the access back: drop the user that has the Support app's id, whatever its name. Nothing when there is none.
    param([Parameter(Mandatory)][string]$AppId)
    $sid = ConvertTo-PimSupportSqlSid -AppId $AppId
    return (@("DECLARE @n SYSNAME = (SELECT TOP 1 name FROM sys.database_principals WHERE sid = $sid);",
              'IF @n IS NOT NULL',
              'BEGIN',
              "    DECLARE @q NVARCHAR(600) = N'DROP USER ' + QUOTENAME(@n) + N';';",
              '    EXEC sp_executesql @q;',
              'END') -join "`r`n")
}

function ConvertFrom-PimSupportSqlUserRead {
    # PURE. The scalar of Get-PimSupportSqlUserReadSql -> @{ inRole; nameTaken; userName }. Anything else THROWS (no answer is never "absent").
    param([AllowNull()]$Raw)
    $t = "$Raw"
    if ($t -notmatch '^(\d+)\|(\d+)\|(.*)$') { throw 'the database did not answer the read of the Support app''s database user' }
    return @{ inRole = ([int]$Matches[1] -ge 1); nameTaken = ([int]$Matches[2] -ge 1); userName = "$($Matches[3])" }
}

function Invoke-PimSupportSqlUser {
    <#
      Put the Support app's database user in place through -Sql and READ IT BACK. Never throws.
      Returns { ok; existed; created; userName; inRole; role; problem }.
        -ReadOnly : read only (the check, a preview)
      A user of the wanted NAME that belongs to ANOTHER id is never dropped or reused: reported, nothing changed.
    #>
    param([Parameter(Mandatory)][scriptblock]$Sql, [Parameter(Mandatory)][string]$AppId,
          [string]$DbUserName = (Get-PimSupportSqlUserDefaultName), [string]$Role = (Get-PimSupportSqlRoleName), [switch]$ReadOnly)
    $o = [ordered]@{ ok = $false; existed = $false; created = $false; userName = ''; inRole = $false; role = $Role; problem = '' }
    try {
        $readSql = Get-PimSupportSqlUserReadSql -AppId $AppId -DbUserName $DbUserName -Role $Role
        $b = ConvertFrom-PimSupportSqlUserRead (& $Sql $readSql)
        $o.existed = [bool]$b.userName; $o.userName = $b.userName; $o.inRole = [bool]$b.inRole
        if ($o.existed -and $o.inRole) { $o.ok = $true; return [pscustomobject]$o }
        if ($ReadOnly) {
            $o.problem = if ($o.existed) { "the database user [$($o.userName)] of the Support app is not in $Role" } else { 'the Support app has no database user' }
            return [pscustomobject]$o
        }
        if (-not $o.existed -and $b.nameTaken) {
            $o.problem = "a database user named [$DbUserName] exists but belongs to ANOTHER id (an earlier Support app) -- nothing was changed. Run again with -DbUserName <another name>, or drop the old user first."
            return [pscustomobject]$o
        }
        [void](& $Sql (Get-PimSupportSqlUserSql -AppId $AppId -DbUserName $DbUserName -Role $Role))
        $a = ConvertFrom-PimSupportSqlUserRead (& $Sql $readSql)
        $o.userName = $a.userName; $o.inRole = [bool]$a.inRole
        $o.created = ([bool]$a.userName -and -not $o.existed)
        if ($a.userName -and $a.inRole) { $o.ok = $true }
        else { $o.problem = "read-back: $(if ($a.userName) { "the database user [$($a.userName)] is not in $Role" } else { 'no database user has the Support app''s id' }) after the statement ran" }
    } catch { $o.problem = (("$($_.Exception.Message)" -split "`n")[0]).Trim() }
    return [pscustomobject]$o
}

function Invoke-PimSupportSqlReadOnlyUser {
    <#
      OPEN-01 (framework SECAUDIT-1a): the Support app's ONE standing database right on an EXISTING install -- the same step
      a new install takes (Grant-PimSupportAccess.ps1): the support access module (PIM-SupportJit.ps1
      Invoke-PimSupportJitInstall) with a consent level, which makes the user from the client id (by SID; an existing user
      of the Support app is reused whatever its name) in the read role only; then READ BACK by SID. Never db_owner, never
      db_datareader, never the SQL admin group. What an EARLIER version gave (db_owner, db_datareader) is read and REPORTED
      (legacy; legacyOwner = db_owner held while no support session is open) -- never "in place", never removed here.
      -ConsentLevel troubleshoot | setup; '' = the level already recorded on this install (troubleshoot or setup), else
      troubleshoot -- a re-run keeps the level the customer recorded. Needs an owner-level -Sql sign-in.
      -ReadOnly: reads only (a preview, a check).
      Needs PIM-SupportJit.ps1 loaded. Never throws.
      Returns { ok; existed; created; userName; inRole; role; consented; legacy; legacyOwner; sessionOpen; problem }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Sql, [Parameter(Mandatory)][string]$AppId, [string]$DbUserName = (Get-PimSupportSqlUserDefaultName),
          [ValidateSet('', 'troubleshoot', 'setup')][string]$ConsentLevel = '', [string]$SetBy = '', [switch]$ReadOnly)
    $role = Get-PimSupportSqlRoleName
    $o = [ordered]@{ ok = $false; existed = $false; created = $false; userName = ''; inRole = $false; role = $role; consented = ''; legacy = @(); legacyOwner = $false; sessionOpen = $false; problem = '' }
    try {
        # the user of the Support app's id, whatever its name: the one every statement below uses. A user of the wanted NAME
        # that belongs to ANOTHER id is never dropped or reused: reported, nothing changed.
        $pre = ConvertFrom-PimSupportSqlUserRead (& $Sql (Get-PimSupportSqlUserReadSql -AppId $AppId -DbUserName $DbUserName -Role $role))
        if ("$($pre.userName)".Trim()) { $o.existed = $true; $DbUserName = "$($pre.userName)" }
        elseif ($pre.nameTaken) {
            $o.problem = "a database user named [$DbUserName] exists but belongs to ANOTHER id (an earlier Support app) -- nothing was changed. Run again with -DbUserName <another name>, or drop the old user first."
            return [pscustomobject]$o
        }
        $st = Get-PimSupportJitState -Sql $Sql
        if (-not $st.read -and $st.installed -ne $false) { throw "the support access state could not be read ($($st.problem))" }
        $consent = "$ConsentLevel".Trim().ToLowerInvariant()
        if (-not $consent) {
            $cur = ConvertTo-PimSupportJitLevel "$($st.consented)"
            # SUPPORT-CONSENT-READ-SPLIT-1: a recorded read (Read only) is kept as read -- a re-run never moves it up to troubleshoot
            $consent = if ($st.read -and $cur -in @('read', 'troubleshoot', 'setup')) { $cur } else { 'troubleshoot' }
        }
        $o.consented = $consent
        if (-not $ReadOnly) {
            $ji = Invoke-PimSupportJitInstall -Sql $Sql -SupportAppId $AppId -ConsentLevel $consent -UserName $DbUserName -SetBy $SetBy
            if (-not $ji.ok) { $o.problem = "the support access step: $(@($ji.problems) -join '; ')" }
            $st = Get-PimSupportJitState -Sql $Sql
        }
        $o.sessionOpen = [bool]($st.read -and $st.jitOpen)
        $a = Invoke-PimSupportSqlUser -Sql $Sql -AppId $AppId -DbUserName $DbUserName -Role $role -ReadOnly
        $o.userName = "$($a.userName)"; $o.inRole = [bool]$a.inRole
        $o.created = ([bool]$o.userName -and -not $o.existed)
        foreach ($lr in @(Get-PimSupportSqlLegacyRoleNames)) {
            $l = Invoke-PimSupportSqlUser -Sql $Sql -AppId $AppId -DbUserName $DbUserName -Role $lr -ReadOnly
            if ($l.inRole) { $o.legacy = @($o.legacy) + @($lr) }
        }
        $o.legacyOwner = [bool]((@($o.legacy) -contains 'db_owner') -and -not $o.sessionOpen)
        if (-not $o.problem -and -not $o.inRole) {
            $o.problem = if ($ReadOnly) { "$(if ($o.userName) { "the database user [$($o.userName)] of the Support app is not in $role" } else { 'the Support app has no database user' })" }
                         else { "read-back: $(if ($o.userName) { "the database user [$($o.userName)] is not in $role" } else { 'no database user has the Support app''s id' }) after the support access step ran" }
        }
        $o.ok = [bool](-not $o.problem -and $o.inRole)
    } catch { $o.problem = (("$($_.Exception.Message)" -split "`n")[0]).Trim() }
    return [pscustomobject]$o
}

function Get-PimSupportSqlLegacyText {
    # PURE. One plain line for what an EARLIER version left the Support app (-Legacy roles, -Member of the SQL admin group);
    # '' when nothing. Said, never added again, never removed by this step.
    param([string[]]$Legacy = @(), [bool]$Member = $false, [string]$GroupName = 'grp-pim-sql-admins', [bool]$SessionOpen = $false)
    $parts = New-Object System.Collections.Generic.List[string]
    foreach ($r in @($Legacy | Where-Object { "$_".Trim() })) {
        if ($r -eq 'db_owner' -and $SessionOpen) { continue }   # inside an open support session db_owner is the session's
        $parts.Add("in $r")
    }
    if ($Member) { $parts.Add("a member of the SQL admin group '$GroupName'") }
    if (-not $parts.Count) { return '' }
    return "from an earlier grant the Invardia Support app is still $($parts -join ', ') -- this run did not add it and left it as found. The next support session close or Grant-PimSupportAccess.ps1 -Remove takes it back."
}

function Get-PimSupportSqlAdminGroupMember {
    <#
      OPEN-01 (framework SECAUDIT-1a): READ whether the Support app's service principal is a member of the SQL admin group.
      Never writes, never throws. (Before OPEN-01 this added the membership; no code path adds it any more.)
      Returns { state; detail; spObjectId; spName; groupId }:
        member      a member (from an earlier version: reported by the caller, left as found)
        not-member  not a member (no standing administrator right)
        no-group    the group does not exist in this tenant
        no-sp       the application has no service principal here
        refused     the membership could not be read
      -GroupId (33.0 item 5, 2026-10-20): the group's object id when the caller knows it (the SQL server's Entra
      administrator, principalType Group: its sid IS the group's object id). The group is then read BY ID and its name
      may be anything (a renamed group is still found); the display-name filter is only the fallback when no id is
      given or the id does not read.
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$SupportAppId, [string]$GroupName = 'grp-pim-sql-admins', [string]$GroupId = '')
    $o = [ordered]@{ state = ''; detail = ''; spObjectId = ''; spName = ''; groupId = '' }
    try {
        # review round 2 M8: the app id must be a GUID, and the service principal is picked CLIENT-side by its appId (never the
        # first row of whatever the filter answered)
        $aidIn = "$SupportAppId".Trim()
        if ($aidIn -notmatch '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { $o.state = 'refused'; $o.detail = "'$aidIn' is not an application id"; return [pscustomobject]$o }
        $f = [uri]::EscapeDataString("appId eq '$aidIn'")
        $sp = @((& $Graph 'GET' "/servicePrincipals?`$select=id,appId,displayName&`$filter=$f" $null).value | Where-Object { $_ -and "$($_.appId)" -ieq $aidIn }) | Select-Object -First 1
        if (-not $sp -or -not "$($sp.id)".Trim()) { $o.state = 'no-sp'; $o.detail = "the application $SupportAppId has no service principal in this tenant"; return [pscustomobject]$o }
        $o.spObjectId = "$($sp.id)".Trim(); $o.spName = "$($sp.displayName)".Trim()
        $gid = ''
        # 33.0 item 5 (2026-10-20): by id first -- the name is configurable and may be renamed; the id never changes.
        # 3.1.81 review (2): WITH a GroupId the group is read by id ONLY. A failed read is 'refused' (unread) -- never a
        # fallback to the name, where a RENAMED group reads 'no-group' and a close would call that "nothing to take back".
        # Only Graph's own "not found" for that id is an answer: the group is gone (no-group).
        if ("$GroupId".Trim()) {
            try {
                $gById = & $Graph 'GET' "/groups/$([uri]::EscapeDataString("$GroupId".Trim()))?`$select=id,displayName" $null
                if ($gById -and "$($gById.id)".Trim()) { $gid = "$($gById.id)".Trim(); if ("$($gById.displayName)".Trim()) { $GroupName = "$($gById.displayName)".Trim() } }
                else { $o.state = 'refused'; $o.detail = "the SQL admin group $("$GroupId".Trim()) could not be read (an empty answer)"; return [pscustomobject]$o }
            } catch {
                $em = "$($_.Exception.Message)"
                if ($em -match '(?i)HTTP 404\b|Request_ResourceNotFound') { $o.state = 'no-group'; $o.detail = "the SQL admin group $("$GroupId".Trim()) does not exist in this tenant (not found by its id)"; return [pscustomobject]$o }
                $o.state = 'refused'; $o.detail = "the SQL admin group $("$GroupId".Trim()) could not be read: $((($em -split "`n")[0]).Trim())"; return [pscustomobject]$o
            }
        }
        if (-not $gid) {
            $gf = [uri]::EscapeDataString("displayName eq '$($GroupName.Replace("'", "''"))'")
            $grps = @((& $Graph 'GET' "/groups?`$select=id,displayName&`$filter=$gf" $null).value | Where-Object { $_ })
            if (-not $grps.Count) { $o.state = 'no-group'; $o.detail = "the group '$GroupName' does not exist in this tenant"; return [pscustomobject]$o }
            if ($grps.Count -gt 1) { $o.state = 'refused'; $o.detail = "$($grps.Count) groups are named '$GroupName' -- not changed"; return [pscustomobject]$o }
            $gid = "$($grps[0].id)".Trim()
        }
        $o.groupId = $gid
        # 2.4.649 (live 2026-10-18): GET /groups/{id}/members LEAVES OUT service principals the caller cannot read -- at 16
        # installs the Support app was a member while the list showed 0-1 members. ROLE-ASSIGNABLE-MEMBERS-READ-1 (framework
        # SUPPORT-SQL-JIT-1 "from the member's side", 2026-12-04, a test install): the MEMBER's side is the proof, both ways
        # (POST /servicePrincipals/{id}/checkMemberObjects reads, it changes nothing). The group's /members list can only ADD
        # a "member" -- a miss there is NEVER "not a member": when the member side cannot be read, the answer is 'refused'.
        # checkMemberObjects is TRANSITIVE (a membership through a nested group counts) -- right for SQL admin rights, which
        # are transitive too; on a close it means a nested membership reads back "still-member", never a false "removed".
        $sideErr = ''
        try {
            $cmo = & $Graph 'POST' "/servicePrincipals/$($o.spObjectId)/checkMemberObjects" @{ ids = @($gid) }
            $hit = @(@($cmo.value) | ForEach-Object { "$_".ToLowerInvariant() }) -contains $gid.ToLowerInvariant()
            if ($hit) { $o.state = 'member'; $o.detail = "already a member of '$GroupName' (read from the member's side)"; return [pscustomobject]$o }
            $o.state = 'not-member'; $o.detail = "not a member of '$GroupName' (read from the member's side)"; return [pscustomobject]$o
        } catch { $sideErr = (("$($_.Exception.Message)" -split "`n")[0]).Trim() }
        # review round 3 D5: the list fallback goes through the ONE page helper (the page cap, Graph v1.0 only, a page without
        # a list = a failed read)
        $ids = @(Get-PimSupportSqlGraphAll -Graph $Graph -Path "/groups/$gid/members?`$select=id&`$top=999" | ForEach-Object { "$($_.id)".Trim().ToLowerInvariant() })
        if ($ids -contains $o.spObjectId.ToLowerInvariant()) { $o.state = 'member'; $o.detail = "already a member of '$GroupName'"; return [pscustomobject]$o }
        # review round 3 D7 (as SI): a refusal for lack of rights says WHO can read it
        $needStep = if ($sideErr -match '(?i)\b403\b|Authorization_RequestDenied|Insufficient privileges') { ' -- this identity may not read it: the Support-app step is needed' } else { '' }
        $o.state = 'refused'; $o.detail = "the membership could not be read from the member's side ($sideErr) and the group's member list is no proof of 'not a member'$needStep"
    } catch { $o.state = 'refused'; $o.detail = "the group membership could not be read: $((("$($_.Exception.Message)" -split "`n")[0]).Trim())" }
    return [pscustomobject]$o
}

function Get-PimSupportSqlGraphAll {
    <#
      review round 2 B3 (SI and EPS page every list): GET -Path and every @odata.nextLink -> all the items. THROWS on a page it
      cannot read, and on an answer WITHOUT a 'value' (a null / a 204): a list read that is not complete is never "empty".
      -Graph { param($Method, $Path, $Body) } takes a path RELATIVE to https://graph.microsoft.com/v1.0.
      review round 3 (as EPS EPS-Graph SEC-AUDIT-1 S10 / SI Get-SIBaselineArmList): a nextLink is followed ONLY when it is
      https://graph.microsoft.com/v1.0/... -- any other host, scheme or version THROWS and nothing is sent there (the seams add
      the bearer token); it is then passed on as the relative path (the seams build "<base><path>"; Graph's own nextLink is
      ABSOLUTE). Returns the items WITHOUT the unary comma: a caller always wraps it in @(...) and pipes item by item.
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$Path, [int]$MaxPages = 100)
    $out = New-Object System.Collections.Generic.List[object]
    $next = $Path; $n = 0
    while ($next) {
        $n++; if ($n -gt $MaxPages) { throw "more than $MaxPages pages at $Path -- not read to the end" }
        $page = & $Graph 'GET' $next $null
        $has = if ($null -eq $page) { $false } elseif ($page -is [System.Collections.IDictionary]) { $page.Contains('value') } else { [bool]$page.PSObject.Properties['value'] }
        if (-not $has) { throw "no list in the answer of $(("$next" -split '\?')[0]) -- not read" }
        foreach ($x in @($page.value)) { if ($null -ne $x) { $out.Add($x) } }
        $nl = if ($page -is [System.Collections.IDictionary]) { "$($page['@odata.nextLink'])" } else { "$($page.'@odata.nextLink')" }
        $next = ConvertTo-PimSupportSqlGraphNextPath -NextLink $nl.Trim()
    }
    return $out.ToArray()
}

function ConvertTo-PimSupportSqlGraphNextPath {
    <# PURE. Graph's @odata.nextLink -> the path relative to v1.0; '' = no next page. Accepted: https://graph.microsoft.com/v1.0/...
       (Graph's own, absolute) or a path that starts with '/' (already relative). Anything else THROWS -- another host, http://,
       another port, another API version: a bearer token is never sent anywhere but Graph v1.0. #>
    param([AllowNull()][string]$NextLink)
    $nl = "$NextLink".Trim()
    if (-not $nl) { return '' }
    # review round 4 (B): no path traversal out of /v1.0 -- '/..' or its encoded form '%2e%2e' (any case) is refused
    if ($nl -match '(?i)/\.\.|%2e%2e') { throw "a Graph path with '..' ('$nl') -- not followed" }
    if ($nl.StartsWith('/') -and -not $nl.StartsWith('//')) { return $nl }
    $u = $null
    if (-not [uri]::TryCreate($nl, [UriKind]::Absolute, [ref]$u)) { throw "a nextLink that is not an absolute Graph URL ('$nl') -- not followed" }
    if ($u.Scheme -ne 'https' -or $u.Host -ine 'graph.microsoft.com' -or -not $u.IsDefaultPort) { throw "a nextLink to another host ('$($u.Scheme)://$($u.Authority)') -- not followed, nothing sent there" }
    if ($u.AbsolutePath -notmatch '^/v1\.0/') { throw "a nextLink outside Graph v1.0 ('$($u.AbsolutePath)') -- not followed" }
    return ($u.PathAndQuery.Substring(5))   # strip '/v1.0'
}

function Get-PimSupportSqlGroupSchedules {
    <#
      SUPPORT-SQL-JIT-1 "How to check" (framework 2026-12-04): a group's plain /members list does NOT show a PIM-for-Groups
      assignment, so the Support app's PIM-for-Groups state on the SQL admin group is READ: assignmentSchedules +
      assignmentScheduleInstances (active, member AND owner) and eligibilitySchedules, filtered on the group and the Support
      app's service principal. READ only, never throws. Returns @{ ok; items = @({ kind = assignment | eligibility; accessId;
      standing (no end date) }); error }. ok = $false when any of the three reads failed (then nothing is proven).
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$GroupId, [Parameter(Mandatory)][string]$SpObjectId)
    $o = [ordered]@{ ok = $true; items = @(); error = '' }
    # REVIEW-3182-MINORS A2: groupId ONLY -- Graph's principalId filter omits PIM-for-Groups schedules (measured 2026-09-14); the principal is matched in code below
    $f = [uri]::EscapeDataString("groupId eq '$GroupId'")
    $seen = @{}; $items = New-Object System.Collections.Generic.List[object]
    foreach ($ep in @(@{ ep = 'assignmentSchedules'; kind = 'assignment' }, @{ ep = 'assignmentScheduleInstances'; kind = 'assignment' }, @{ ep = 'eligibilitySchedules'; kind = 'eligibility' })) {
        try {
            $all = Get-PimSupportSqlGraphAll -Graph $Graph -Path "/identityGovernance/privilegedAccess/group/$($ep.ep)?`$filter=$f"   # every page (B3)
            foreach ($s in @(@($all) | Where-Object { $_ -and "$($_.principalId)" -ieq $SpObjectId -and "$($_.groupId)" -ieq $GroupId })) {
                $acc = "$($s.accessId)".Trim().ToLowerInvariant(); if (-not $acc) { $acc = 'member' }
                $end = "$($s.endDateTime)".Trim(); if (-not $end -and $s.scheduleInfo -and $s.scheduleInfo.expiration) { $end = "$($s.scheduleInfo.expiration.endDateTime)".Trim() }
                $noEnd = (-not $end) -or ($s.scheduleInfo -and "$($s.scheduleInfo.expiration.type)" -ieq 'noExpiration')
                $k = "$($ep.kind)|$acc"
                if (-not $seen.ContainsKey($k)) { $seen[$k] = $true; $items.Add([pscustomobject]@{ kind = $ep.kind; accessId = $acc; standing = [bool]$noEnd }) }
                elseif ($noEnd) { @($items | Where-Object { "$($_.kind)|$($_.accessId)" -eq $k })[0].standing = $true }
            }
        } catch { $o.ok = $false; $o.error = "$($ep.ep): $((("$($_.Exception.Message)" -split "`n")[0]).Trim())" }
    }
    $o.items = @($items.ToArray())
    return [pscustomobject]$o
}

function Remove-PimSupportSqlGroupSchedules {
    <#
      SECAUDIT-1a + SUPPORT-SQL-JIT-1 (review D 3): take back EVERY PIM-for-Groups assignment / eligibility the Support app holds on
      the SQL admin group (member AND owner -- an owner could add itself back), then READ BACK. An assignment: adminRemove; when
      that is refused, selfDeactivate (Graph allows it for a service principal -- it works when the caller IS the Support app,
      proven live 2026-12-04). An eligibility: adminRemove. Never throws. Returns @{ ok; removed (count); left (items still
      there); detail }. ok only when the read-back shows nothing left.
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$GroupId, [Parameter(Mandatory)][string]$SpObjectId,
          [int]$ReadBackTries = 6, [int]$PollSeconds = 10, [scriptblock]$Sleep = { param([int]$Seconds) Start-Sleep -Seconds $Seconds })
    $o = [ordered]@{ ok = $false; removed = 0; left = @(); detail = ''; readBack = $false }; $lastErr = ''
    $first = { param($e) (("$($e.Exception.Message)" -split "`n")[0]).Trim() }
    $now = Get-PimSupportSqlGroupSchedules -Graph $Graph -GroupId $GroupId -SpObjectId $SpObjectId
    if (-not $now.ok) { $o.detail = "the Support app's PIM-for-Groups assignments could not be read ($($now.error)) -- NOT proven closed"; return [pscustomobject]$o }
    if (-not @($now.items).Count) { $o.ok = $true; $o.detail = 'no PIM-for-Groups assignment or eligibility of the Support app (read)'; return [pscustomobject]$o }
    $errs = New-Object System.Collections.Generic.List[string]
    foreach ($it in @($now.items)) {
        $why = 'PIM: the support session closed -- the Invardia Support app leaves the SQL admin group (SECAUDIT-1a: no standing access)'
        if ($it.kind -eq 'eligibility') {
            try { [void](& $Graph 'POST' '/identityGovernance/privilegedAccess/group/eligibilityScheduleRequests' @{ accessId = $it.accessId; principalId = $SpObjectId; groupId = $GroupId; action = 'adminRemove'; justification = $why }); $o.removed++ }
            catch { $errs.Add("eligible $($it.accessId) adminRemove: $(& $first $_)") }
            continue
        }
        $done = $false
        try { [void](& $Graph 'POST' '/identityGovernance/privilegedAccess/group/assignmentScheduleRequests' @{ accessId = $it.accessId; principalId = $SpObjectId; groupId = $GroupId; action = 'adminRemove'; justification = $why }); $done = $true }
        catch { $errs.Add("$($it.accessId) adminRemove: $(& $first $_)") }
        if (-not $done) {
            try { [void](& $Graph 'POST' '/identityGovernance/privilegedAccess/group/assignmentScheduleRequests' @{ accessId = $it.accessId; principalId = $SpObjectId; groupId = $GroupId; action = 'selfDeactivate'; justification = $why }); $done = $true }
            catch { $errs.Add("$($it.accessId) selfDeactivate: $(& $first $_)") }
        }
        if ($done) { $o.removed++ }
    }
    for ($i = 0; $i -lt [Math]::Max(1, $ReadBackTries); $i++) {
        $back = Get-PimSupportSqlGroupSchedules -Graph $Graph -GroupId $GroupId -SpObjectId $SpObjectId
        if ($back.ok -and -not @($back.items).Count) { $o.ok = $true; $o.detail = "$($o.removed) PIM-for-Groups assignment(s) / eligibilit(y/ies) of the Support app taken back (read back)"; return [pscustomobject]$o }
        if ($back.ok) { $o.left = @($back.items); $o.readBack = $true } else { $lastErr = "$($back.error)" }
        if ($i -lt [Math]::Max(1, $ReadBackTries) - 1) { & $Sleep $PollSeconds }
    }
    # review round 2 M7: no read-back worked = NOT "still holds" -- it could not be read back
    if (-not $o.readBack) { $o.detail = "the Support app's PIM-for-Groups assignments could not be read back after the removal ($lastErr)$(if ($errs.Count) { " ($($errs -join '; '))" }) -- NOT proven closed"; return [pscustomobject]$o }
    $o.detail = "the Support app STILL holds $(@($o.left | ForEach-Object { "$($_.kind) $($_.accessId)" }) -join ', ') on the SQL admin group$(if ($errs.Count) { " ($($errs -join '; '))" })"
    return [pscustomobject]$o
}

function Get-PimSupportSqlGivingActions { <# PURE. Request actions that GIVE access -- only these are cancelled (never a pending removal) (literals). #> @('adminassign', 'selfactivate', 'adminextend', 'selfextend', 'adminrenew', 'selfrenew', 'adminupdate') }

function Test-PimSupportSqlRequestPending {
    <# PURE. Is a PIM-for-Groups request still able to GIVE access later? Pending (approval / provisioning / scheduled) or
       Granted with a start still in the future -- and its action gives access (a pending REMOVAL is never cancelled). #>
    param([AllowNull()]$Request, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not $Request) { return $false }
    if (@(Get-PimSupportSqlGivingActions) -notcontains "$($Request.action)".Trim().ToLowerInvariant()) { return $false }
    $st = "$($Request.status)".Trim()
    if ($st -match '(?i)^(PendingApproval|PendingProvisioning|PendingScheduleCreation|PendingAdminDecision|Scheduled|PendingApprovalProvisioning)$') { return $true }
    if ($st -ieq 'Granted') {
        $s = $null; try { $s = [datetimeoffset]::Parse("$($Request.scheduleInfo.startDateTime)", [Globalization.CultureInfo]::InvariantCulture).UtcDateTime } catch { $s = $null }
        return [bool]($s -and $s -gt $NowUtc)
    }
    return $false
}

function Stop-PimSupportSqlGroupRequests {
    <#
      review round 4 (D): the Support app's PENDING PIM-for-Groups requests on the SQL admin group (assignmentScheduleRequests +
      eligibilityScheduleRequests, every page): a request that would GIVE it access later (pending approval / provisioning,
      scheduled, granted but not started) is CANCELLED (POST .../{id}/cancel) and READ BACK. A pending removal is never touched.
      A read refused for lack of rights says the Support-app step is needed -- never "closed". Never throws.
      Returns @{ ok; cancelled; detail }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$GroupId, [Parameter(Mandatory)][string]$SpObjectId,
          [datetime]$NowUtc = [datetime]::UtcNow)
    $o = [ordered]@{ ok = $false; cancelled = 0; detail = '' }
    $first = { param($e) (("$($e.Exception.Message)" -split "`n")[0]).Trim() }
    # REVIEW-3182-MINORS A2: groupId ONLY -- Graph's principalId filter omits PIM-for-Groups schedules (measured 2026-09-14); the principal is matched in code below
    $f = [uri]::EscapeDataString("groupId eq '$GroupId'")
    $eps = @('assignmentScheduleRequests', 'eligibilityScheduleRequests')
    $readPending = {
        $out = New-Object System.Collections.Generic.List[object]
        foreach ($ep in $eps) {
            foreach ($r in @(Get-PimSupportSqlGraphAll -Graph $Graph -Path "/identityGovernance/privilegedAccess/group/$ep`?`$filter=$f")) {
                if ($r -and "$($r.principalId)" -ieq $SpObjectId -and "$($r.groupId)" -ieq $GroupId -and (Test-PimSupportSqlRequestPending -Request $r -NowUtc $NowUtc)) { $out.Add([pscustomobject]@{ ep = $ep; id = "$($r.id)" }) }
            }
        }
        return $out.ToArray()
    }
    $pend = $null
    try { $pend = @(& $readPending) }
    catch {
        $m = & $first $_
        $o.detail = "the Support app's pending PIM-for-Groups requests could not be read ($m)$(if ($m -match '(?i)\b403\b|Authorization_RequestDenied|Insufficient privileges|PermissionScopeNotGranted') { ' -- this identity may not read them: the Support-app step is needed' }) -- NOT proven closed"
        return [pscustomobject]$o
    }
    if (-not $pend.Count) { $o.ok = $true; $o.detail = 'no pending PIM-for-Groups request of the Support app (read)'; return [pscustomobject]$o }
    $errs = New-Object System.Collections.Generic.List[string]
    foreach ($p in $pend) {
        if ("$($p.id)" -notmatch '^[0-9A-Za-z-]{1,64}$') { $errs.Add("a request id that is not an id ('$($p.id)')"); continue }
        try { [void](& $Graph 'POST' "/identityGovernance/privilegedAccess/group/$($p.ep)/$($p.id)/cancel" $null); $o.cancelled++ }
        catch { $errs.Add("$($p.ep) $($p.id) cancel: $(& $first $_)") }
    }
    $left = $null
    try { $left = @(& $readPending) } catch { $o.detail = "the pending requests could not be read back after the cancel ($(& $first $_)) -- NOT proven closed"; return [pscustomobject]$o }
    if (-not $left.Count) { $o.ok = $true; $o.detail = "$($o.cancelled) pending PIM-for-Groups request(s) of the Support app cancelled (read back)"; return [pscustomobject]$o }
    $o.detail = "$($left.Count) pending PIM-for-Groups request(s) of the Support app are STILL pending after the cancel$(if ($errs.Count) { " ($($errs -join '; '))" })"
    return [pscustomobject]$o
}

function Invoke-PimSupportSqlAdminGroupClose {
    <#
      SECAUDIT-1a just-in-time CLOSE (owner 2026-12-04 "all must folow the framework"; the close-path bug found live
      2026-12-04: a setup-level support session left the Support app a MEMBER of the SQL admin group, and the session's close
      took back only the database role). The Support app holds NO standing SQL admin group membership: when a support
      session CLOSES, a membership found here is REMOVED -- the Support app's OWN service principal only (resolved from
      -SupportAppId, never a name, never another member) -- and READ BACK from the member side. Called ONLY by the close of a
      support session (Invoke-PimSupportSqlJobGrant: mode close, or consent close-admin / remove-user).
      Removal: on a ROLE-ASSIGNABLE group the membership is a PIM-for-Groups assignment (adminRemove); otherwise, or when that
      is refused, members/$ref. Never throws.
      3.1.82 review D (3): the close ALSO reads the Support app's PIM-for-Groups assignments (assignmentSchedules +
      assignmentScheduleInstances, member AND owner) and eligibilities on the group and takes every one back
      (Remove-PimSupportSqlGroupSchedules: adminRemove, else selfDeactivate; read back), and a plain OWNER entry (owners/$ref,
      read back) -- an owner could add itself back. Review C (7): 'no-group' found only by the default NAME (the server's
      administrator not read) = unread.
      Returns { ok; state = not-member | removed | still-member | no-group | no-sp | unread; spObjectId; groupId; detail;
        schedules; owner }. ok = $true only when the Support app is proven to hold NO membership, assignment, eligibility or
        ownership of the group now (not-member, removed, no-group, no-sp).
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$SupportAppId, [string]$GroupName = 'grp-pim-sql-admins',
          [string]$GroupId = '', [int]$ReadBackTries = 6, [int]$PollSeconds = 10, [scriptblock]$Sleep = { param([int]$Seconds) Start-Sleep -Seconds $Seconds },
          # optional: the SQL server, READ only (its Entra administrator's sid IS the group's id when it is a group); without
          # it, or when the read fails, the group is found by -GroupName
          [scriptblock]$Arm, [string]$SubscriptionId = '', [string]$ResourceGroup = '', [string]$SqlServerName = '',
          [string]$SqlResourceGroup = '')   # review round 2 M10: the SQL server's own resource group when it is not -ResourceGroup
    $o = [ordered]@{ ok = $false; state = 'unread'; spObjectId = ''; groupId = ''; detail = ''; schedules = $null; pending = $null; owner = '' }
    $first = { param($e) (("$($e.Exception.Message)" -split "`n")[0]).Trim() }
    # review C (7): was the group found through the SQL server's administrator (or a given id)? A 'no-group' found ONLY by the
    # default NAME (no administrator read) is not proof that there is no SQL admin group -- it may have been renamed.
    $adminRead = [bool]"$GroupId".Trim()
    if (-not "$GroupId".Trim() -and $Arm -and "$SubscriptionId".Trim() -and ("$ResourceGroup".Trim() -or "$SqlResourceGroup".Trim()) -and "$SqlServerName".Trim()) {
        try {
            $srv = ("$SqlServerName".Trim() -replace '^tcp:', '' -replace ',\d+$', '').Split('.')[0].ToLowerInvariant()
            $sv = & $Arm 'GET' "/subscriptions/$SubscriptionId/resourceGroups/$(if ("$SqlResourceGroup".Trim()) { "$SqlResourceGroup".Trim() } else { $ResourceGroup })/providers/Microsoft.Sql/servers/$srv`?api-version=$(Get-PimSupportSqlArmApi)" $null
            if ($sv) { $adminRead = $true }
            $ad = Get-PimSupportSqlAdminSnapshot -Server $sv
            if ($ad -and "$($ad['principalType'])" -ieq 'Group' -and "$($ad['sid'])".Trim()) { $GroupId = "$($ad['sid'])".Trim() }
        } catch { $GroupId = '' }   # the server may sit in another resource group: the group is then found by its name
    }
    try {
        $g = Get-PimSupportSqlAdminGroupMember -Graph $Graph -SupportAppId $SupportAppId -GroupName $GroupName -GroupId $GroupId
        $o.spObjectId = "$($g.spObjectId)"; $o.groupId = "$($g.groupId)"
        switch ("$($g.state)") {
            'not-member' { }
            'member'     { }
            'no-sp'      { $o.ok = $true; $o.state = 'no-sp'; $o.detail = "$($g.detail) -- no SQL admin group access to take back"; return [pscustomobject]$o }
            'no-group'   {
                if (-not $adminRead) { $o.state = 'unread'; $o.detail = "no group named '$GroupName' was found and the SQL server's administrator was not read -- a renamed SQL admin group cannot be ruled out: NOT proven closed. Give the group's object id (-GroupId), or the SQL server (-SqlServerName with its resource group) so its administrator can be read"; return [pscustomobject]$o }
                $o.ok = $true; $o.state = 'no-group'; $o.detail = "$($g.detail) -- no SQL admin group access to take back"; return [pscustomobject]$o
            }
            default      { $o.state = 'unread'; $o.detail = "the Support app's SQL admin group membership could not be read ($($g.detail)) -- NOT proven closed"; return [pscustomobject]$o }
        }
        $sp = "$($g.spObjectId)".Trim(); $gid = "$($g.groupId)".Trim()
        if ($sp -notmatch '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' -or $gid -notmatch '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') {
            $o.state = 'unread'; $o.detail = 'the Support app or the SQL admin group has no readable object id -- NOT proven closed'; return [pscustomobject]$o
        }
        $parts = New-Object System.Collections.Generic.List[string]; $removedAny = $false; $memberOk = $true
        # ---- (a) the membership (read from the member side; checkMemberObjects is TRANSITIVE: a membership through a nested
        # group also reads "member" -- the removal below takes only the DIRECT one, so such a case reads back "still-member",
        # never a false "removed")
        if ("$($g.state)" -eq 'member') {
            $assignable = $false
            try { $gr = & $Graph 'GET' "/groups/$gid`?`$select=id,isAssignableToRole" $null; $assignable = [bool]($gr -and $gr.isAssignableToRole -eq $true) } catch { $assignable = $false }
            $how = ''; $errs = New-Object System.Collections.Generic.List[string]
            if ($assignable) {
                try {
                    [void](& $Graph 'POST' '/identityGovernance/privilegedAccess/group/assignmentScheduleRequests' @{ accessId = 'member'; principalId = $sp; groupId = $gid; action = 'adminRemove'; justification = 'PIM: the support session closed -- the Invardia Support app leaves the SQL admin group (SECAUDIT-1a, just-in-time only)' })
                    $how = 'PIM-for-Groups adminRemove'
                } catch { $errs.Add("adminRemove: $(& $first $_)") }
            }
            if (-not $how) {
                try { [void](& $Graph 'DELETE' "/groups/$gid/members/$sp/`$ref" $null); $how = 'members/$ref' }
                catch {
                    if ("$($_.Exception.Message)" -match '(?i)HTTP 404\b|Request_ResourceNotFound|does not exist') { $how = 'members/$ref (already gone)' }
                    else { $errs.Add('member removal: ' + (& $first $_)) }
                }
            }
            # READ BACK from the member side: never "removed" from a request alone
            $gone = $false
            for ($i = 0; $i -lt [Math]::Max(1, $ReadBackTries); $i++) {
                $r = Get-PimSupportSqlAdminGroupMember -Graph $Graph -SupportAppId $SupportAppId -GroupName $GroupName -GroupId $gid
                if ("$($r.state)" -eq 'not-member') { $gone = $true; break }
                if ($i -lt [Math]::Max(1, $ReadBackTries) - 1) { & $Sleep $PollSeconds }
            }
            if ($gone) { $removedAny = $true; $parts.Add("the Invardia Support app LEFT the SQL admin group (via $how; read back)") }
            else {
                $memberOk = $false
                $o.state = 'still-member'
                $o.detail = "the Invardia Support app is STILL a member of the SQL admin group after the close$(if ($errs.Count) { " ($($errs -join '; '))" }) -- a Privileged Role Administrator removes it: Grant-PimSupportAccess.ps1 -Remove, or Entra admin center > Groups > $GroupName > Members"
            }
        } else { $parts.Add('the Invardia Support app is not a member of the SQL admin group (read)') }
        # ---- (b) review D (3), SUPPORT-SQL-JIT-1 "How to check": PIM-for-Groups assignments + eligibilities, member AND owner --
        $sc = Remove-PimSupportSqlGroupSchedules -Graph $Graph -GroupId $gid -SpObjectId $sp -ReadBackTries $ReadBackTries -PollSeconds $PollSeconds -Sleep $Sleep
        $o.schedules = $sc
        if ($sc.ok -and [int]$sc.removed -gt 0) { $removedAny = $true }
        if ($sc.ok) { $parts.Add($sc.detail) }
        # ---- (b2) review round 4 (D): PENDING requests that would give access later -- cancelled, read back
        $pq = Stop-PimSupportSqlGroupRequests -Graph $Graph -GroupId $gid -SpObjectId $sp
        $o.pending = $pq
        if ($pq.ok -and [int]$pq.cancelled -gt 0) { $removedAny = $true }
        if ($pq.ok) { $parts.Add($pq.detail) }
        # ---- (c) a plain OWNER of the group can add itself back: taken away too, read back
        $ownOk = $true
        try {
            # review round 2 B3 + M9: the group's /owners (EVERY page) AND the Support app's own ownedObjects (every page) -- an
            # owner list read from one side only is never the proof (the member list taught us that a role-assignable group's
            # list can read short)
            $isOwner = {
                $l1 = @(Get-PimSupportSqlGraphAll -Graph $Graph -Path "/groups/$gid/owners?`$select=id" | ForEach-Object { "$($_.id)".ToLowerInvariant() })
                $l2 = @(Get-PimSupportSqlGraphAll -Graph $Graph -Path "/servicePrincipals/$sp/ownedObjects?`$select=id" | ForEach-Object { "$($_.id)".ToLowerInvariant() })
                return [bool](($l1 -contains $sp.ToLowerInvariant()) -or ($l2 -contains $gid.ToLowerInvariant()))
            }
            if (& $isOwner) {
                try { [void](& $Graph 'DELETE' "/groups/$gid/owners/$sp/`$ref" $null) } catch { $o.owner = "owner removal: $(& $first $_)" }
                if (& $isOwner) { $ownOk = $false; if (-not $o.owner) { $o.owner = 'still an owner after the removal' } }
                else { $removedAny = $true; $parts.Add('the Invardia Support app is no longer an OWNER of the SQL admin group (read back)') }
            }
        } catch { $ownOk = $false; $o.owner = "the owners could not be read: $(& $first $_)" }
        if (-not $memberOk) { if (-not $sc.ok) { $o.detail += "; $($sc.detail)" }; if (-not $pq.ok) { $o.detail += "; $($pq.detail)" }; return [pscustomobject]$o }
        if (-not $sc.ok -or -not $ownOk -or -not $pq.ok) {
            $o.state = $(if (@($sc.left).Count -or ($o.owner -match 'still an owner') -or "$($pq.detail)" -match 'STILL pending') { 'still-member' } else { 'unread' })
            $o.detail = "the close did not prove the Support app has no SQL admin group access: $(@(@($(if (-not $sc.ok) { $sc.detail }), $(if (-not $pq.ok) { $pq.detail }), $o.owner) | Where-Object { "$_" }) -join '; ') -- a Privileged Role Administrator removes it: Grant-PimSupportAccess.ps1 -Remove"
            return [pscustomobject]$o
        }
        $o.ok = $true; $o.state = $(if ($removedAny) { 'removed' } else { 'not-member' }); $o.detail = ($parts -join '; ')
    } catch { $o.state = 'unread'; $o.detail = "the SQL admin group close stopped: $(& $first $_) -- NOT proven closed" }
    return [pscustomobject]$o
}

function Get-PimSupportSqlAdminSnapshot {
    # PURE. The server's Entra administrator EXACTLY as the server object carries it (only the properties that are there).
    param([AllowNull()]$Server)
    $a = $null
    if ($Server -and $Server.properties) { $a = $Server.properties.administrators }
    if (-not $a -or -not "$($a.sid)".Trim()) { return $null }
    $o = [ordered]@{}
    foreach ($k in 'administratorType', 'principalType', 'login', 'sid', 'tenantId') { if ($null -ne $a.$k -and "$($a.$k)" -ne '') { $o[$k] = "$($a.$k)" } }
    if ($null -ne $a.azureADOnlyAuthentication) { $o['azureADOnlyAuthentication'] = [bool]$a.azureADOnlyAuthentication }
    return $o
}

function Compare-PimSupportSqlAdmin {
    # PURE. The differences between the administrator that was read (-Want) and what is there now (-Have); none = the same.
    param([AllowNull()]$Want, [AllowNull()]$Have)
    $d = New-Object System.Collections.Generic.List[string]
    if (-not $Want) { return @() }
    if (-not $Have) { return @('the server has no Entra administrator now') }
    foreach ($k in @($Want.Keys)) {
        $w = "$($Want[$k])"; $h = "$($Have[$k])"
        $same = if ($k -eq 'login') { $w -ceq $h } else { $w -ieq $h }
        if (-not $same) { $d.Add("$k is '$h', was '$w'") }
    }
    return @($d.ToArray())
}

function Get-PimSupportSqlFixCommand {
    # PURE. The two lines a person runs for an existing install: the download, then the run (framework 12.10 item 11).
    param([string]$TenantId, [string]$SubscriptionId, [string]$ResourceGroup, [string]$SqlServerName, [string]$SupportAppId)
    $name = Get-PimSupportSqlScriptName
    $srv = ("$SqlServerName".Trim() -split '\.')[0]
    $run = ".\$name.ps1 -TenantId '$TenantId' -SubscriptionId '$SubscriptionId' -ResourceGroup '$ResourceGroup' -SqlServerName '$srv' -SupportAppId '$SupportAppId'"
    return @(Get-PimSupportScriptCommand -Script $name -Run @($run))
}

function Invoke-PimSupportSqlAccessGrant {
    <#
      The one-time step for an EXISTING install (PIM REQUIREMENTS 100.116, the method measured at a customer; OPEN-01
      read-only model, framework SECAUDIT-1a):
        1. read and keep the server's Entra administrator and the Entra-only setting; read the setup-host firewall rule
        2. READ whether the Support app is a member of the SQL admin group -- never added; a membership an earlier version
           gave is a WARNING (reported, left as found)
        3. open the install's own setup-host firewall rule (only when it is not there; a rule of another address stops the run)
        4. try a database sign-in as this session. Refused, and this session IS the Support app: make the Support app the
           server's administrator FOR THE STEP (PATCH of the server, the Entra-only setting sent back as read) and wait
           until a database sign-in answers
        5. the support access step (Invoke-PimSupportSqlReadOnlyUser): the user from the client id in pim_support_read
           only; read back. An earlier db_owner / db_datareader is a WARNING (reported, never kept as "in place")
        6. finally: put the administrator back EXACTLY as read and read it back; remove the firewall rule this run opened
           and read that back -- also after a failed step
        7. proof: a new database sign-in as the Support app (a Support session only; otherwise "not checked")
      -WhatIfOnly: steps 1 and 2 are READ, the rest is printed. Nothing is written.
      Never throws. Returns { ok; exit (0 done, 1 not done, 2 the administrator was NOT put back); whatIf; before; after; swapped;
      restored; ruleOpened; ruleClosed; group; user; proof; warnings; problems }.
    #>
    param(
        [Parameter(Mandatory)][scriptblock]$Arm,
        [scriptblock]$Graph,
        [scriptblock]$Sql,
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][string]$SubscriptionId,
        [Parameter(Mandatory)][string]$ResourceGroup,
        [Parameter(Mandatory)][string]$SqlServerName,
        [string]$SqlDatabase = 'PimPlatform',
        [Parameter(Mandatory)][string]$SupportAppId,
        [bool]$SessionIsSupportApp = $false,
        [string]$DbUserName = (Get-PimSupportSqlUserDefaultName),
        [string]$SqlAdminGroupName = 'grp-pim-sql-admins',
        [string]$HostIp = '',
        [int]$SignInWaitSeconds = 300,
        [int]$PollSeconds = 20,
        [int]$ReadBackTries = 36,
        [int]$FirewallWaitSeconds = 30,
        [scriptblock]$Sleep = { param([int]$Seconds) Start-Sleep -Seconds $Seconds },
        # can this machine open a TCP connection to <host>:<port>? (a private server's endpoint, from inside the network)
        [scriptblock]$Reach = { param([string]$HostName, [int]$Port)
            $c = New-Object System.Net.Sockets.TcpClient
            try { $t = $c.ConnectAsync($HostName, $Port); return ($t.Wait(8000) -and $c.Connected) } catch { return $false } finally { $c.Close() } },
        [string[]]$FixCommand = @(),
        # OPEN-01: the consent level recorded with the read-only user ('' = the level already recorded, else troubleshoot)
        [ValidateSet('', 'troubleshoot', 'setup')][string]$ConsentLevel = '',
        [switch]$WhatIfOnly
    )
    $role = Get-PimSupportSqlRoleName
    $rule = Get-PimSupportSqlHostRuleName
    $api = Get-PimSupportSqlArmApi
    $srv = ("$SqlServerName".Trim() -replace '^tcp:', '' -replace ',\d+$', '').Split('.')[0].ToLowerInvariant()
    $srvPath = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.Sql/servers/$srv"
    $warnings = New-Object System.Collections.Generic.List[string]
    $problems = New-Object System.Collections.Generic.List[string]
    $res = [ordered]@{ ok = $false; exit = 1; whatIf = [bool]$WhatIfOnly; before = $null; after = $null; swapped = $false; restored = $false
                       ruleOpened = $false; ruleClosed = $false; group = $null; user = $null; proof = @{ state = 'not-checked'; detail = '' }
                       warnings = @(); problems = @() }
    $say = { param([string]$m, [string]$c = 'Gray') Write-Host "  $m" -ForegroundColor $c }
    $first = { param($e) (("$($e.Exception.Message)" -split "`n")[0]).Trim() }
    $get = {
        param([string]$P)
        try { return (& $Arm 'GET' "$P`?api-version=$api" $null) }
        catch { if ("$($_.Exception.Message)" -match '(?i)HTTP 404\b|ResourceNotFound|was not found|NotFound') { return $null }; throw }
    }
    $adOnly = {
        $x = & $get "$srvPath/azureADOnlyAuthentications/Default"
        if ($x -and $x.properties -and $null -ne $x.properties.azureADOnlyAuthentication) { return [bool]$x.properties.azureADOnlyAuthentication }
        return $null
    }
    $ruleIp = { $x = & $get "$srvPath/firewallRules/$rule"; if ($x -and $x.properties) { return "$($x.properties.startIpAddress)".Trim() }; return '' }
    $show = {
        param([string]$Label, $Admin, $EntraOnly, [string]$RuleNow)
        & $say ("{0} administrator: {1}; Entra-only sign-in: {2}; firewall rule '{3}': {4}" -f $Label,
            $(if ($Admin) { "'$($Admin['login'])' ($(if ($Admin.Contains('principalType')) { $Admin['principalType'] } else { 'type not given' }), id $($Admin['sid']))" } else { 'none read' }),
            $(if ($null -eq $EntraOnly) { 'not read' } elseif ($EntraOnly) { 'on' } else { 'off' }), $rule, $(if ($RuleNow) { $RuleNow } else { 'not there' }))
    }
    $finish = {
        $res.warnings = @($warnings.ToArray()); $res.problems = @($problems.ToArray())
        $res.exit = if ($res.swapped -and -not $res.restored) { 2 } elseif ($problems.Count) { 1 } else { 0 }
        $res.ok = ($res.exit -eq 0)
        return [pscustomobject]$res
    }

    # ---- 1. read and keep -----------------------------------------------------------------------------------------
    $server = $null; $before = $null; $adOnlyBefore = $null; $ruleBefore = ''
    try {
        $server = & $get $srvPath
        if (-not $server) { $problems.Add("the SQL server '$srv' was not found in resource group '$ResourceGroup' (subscription $SubscriptionId)"); return (& $finish) }
        $before = Get-PimSupportSqlAdminSnapshot -Server $server
        $adOnlyBefore = & $adOnly
        $ruleBefore = & $ruleIp
    } catch { $problems.Add("the SQL server could not be read: $(& $first $_) -- nothing was changed"); return (& $finish) }
    $res.before = @{ admin = $before; entraOnly = $adOnlyBefore; rule = $ruleBefore }
    & $show 'before:' $before $adOnlyBefore $ruleBefore

    # ---- what stops the run BEFORE anything is changed (the group membership below is the first change) --------------
    # A PRIVATE server (public access off) is reached through its private endpoint from inside the network -- a firewall rule
    # does nothing there, so none is opened. Decided by REACHING it, not by the setting alone (a customer 2026-10-21: the run stopped
    # on a machine inside the network that reached the server on 1433 through the private endpoint).
    $private = ("$($server.properties.publicNetworkAccess)" -ieq 'Disabled')
    if ($private) {
        $fqdn = "$srv.database.windows.net"
        $reachable = $false; try { $reachable = [bool](& $Reach $fqdn 1433) } catch { $reachable = $false }
        if (-not $reachable) {
            $problems.Add("the SQL server $srv is private (public network access off) and $fqdn is not reachable on port 1433 from this machine. Run this script from a machine inside the PIM network (check: Test-NetConnection $fqdn -Port 1433). Nothing was changed.")
            return (& $finish)
        }
        & $say "the SQL server $srv is private and reachable from this machine on port 1433 (private endpoint) -- no firewall rule is needed" 'Green'
    }
    $ip = "$HostIp".Trim()
    if (-not $private -and $ruleBefore -and $ip -and $ruleBefore -ne $ip) {
        $problems.Add("the firewall rule '$rule' is already on $srv for another address ($ruleBefore) -- another setup run may be using it, so it is not changed. When no install is running: Azure portal > SQL server $srv > Networking > Firewall rules: delete '$rule', then run this script again. Nothing was changed.")
        return (& $finish)
    }
    if (-not $WhatIfOnly) {
        if (-not $Sql) { $problems.Add('no database session in this run -- nothing was changed'); return (& $finish) }
        if (-not $private -and -not $ruleBefore -and $ip -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { $problems.Add("this machine's public address is not known ('$ip') -- pass -SetupHostIp <address>. Nothing was changed."); return (& $finish) }
    }

    # ---- 2. the SQL admin group: READ only (OPEN-01 -- the Support app is never made a standing administrator) ------
    if ($Graph) {
        # 33.0 item 5 (2026-10-20): the administrator read in step 1 IS the group when it is one -- found by its id, not its name
        $admGid = if ($before -and "$($before['principalType'])" -ieq 'Group' -and "$($before['sid'])".Trim()) { "$($before['sid'])".Trim() } else { '' }
        $g = Get-PimSupportSqlAdminGroupMember -Graph $Graph -SupportAppId $SupportAppId -GroupName $SqlAdminGroupName -GroupId $admGid
        $res.group = $g
        switch ("$($g.state)") {
            'member'     { $warnings.Add((Get-PimSupportSqlLegacyText -Member $true -GroupName $SqlAdminGroupName)) }
            'not-member' { & $say "SQL admin group: the Invardia Support app is $($g.detail) (no standing administrator right; this run does not add it)" 'Green' }
            'no-group'   { & $say "SQL admin group: $($g.detail) -- nothing to read (this run never adds the Support app to it)" 'DarkGray' }
            'no-sp'      { $problems.Add("$($g.detail) -- create the Invardia Support app in this tenant first (Invardia's New-InvardiaSupportApp.ps1); nothing was changed"); return (& $finish) }
            default      { $warnings.Add("SQL admin group: $($g.detail). This run never adds the Support app to it; the database user below is its only standing database right.") }
        }
    } else { $warnings.Add('SQL admin group: not checked (no Microsoft Graph session in this run)') }

    $sid = ConvertTo-PimSupportSqlSid -AppId $SupportAppId
    if ($WhatIfOnly) {
        if ($private) { Write-Host "What if: no firewall rule -- the private server is reached from this machine through its private endpoint" }
        else { Write-Host "What if: open the firewall rule '$rule' on $srv for this machine's public address$(if ("$HostIp".Trim()) { " ($("$HostIp".Trim()))" })$(if ($ruleBefore) { " -- it is already there ($ruleBefore) and would be left as found" }), and remove it at the end" }
        Write-Host "What if: when the database refuses this sign-in and this run is the Invardia Support app's session: make the Invardia Support app the administrator of $srv for the step, then put $(if ($before) { "'$($before['login'])'" } else { 'the administrator' }) back exactly as read"
        Write-Host "What if: in the database $SqlDatabase, install the support access step with consent '$(if ($ConsentLevel) { $ConsentLevel } else { 'as recorded, else troubleshoot' })': the user [$DbUserName] from the Support app's client id (SID $sid) when no user has that id, in $role only (read-only); no database owner role and no SQL admin group membership is given"
        return (& $finish)
    }

    # ---- 3. the firewall rule -------------------------------------------------------------------------------------
    if ($private) { }    # reached through the private endpoint: no rule (decided above)
    elseif (-not $ruleBefore) {
        try {
            [void](& $Arm 'PUT' "$srvPath/firewallRules/$rule`?api-version=$api" @{ properties = @{ startIpAddress = $ip; endIpAddress = $ip } })
            $res.ruleOpened = $true
            if ((& $ruleIp) -ne $ip) { throw "the rule did not read back for $ip" }
            & $say "opened: firewall rule '$rule' = $ip on $srv (read back; removed again at the end)" 'Yellow'
            if ($FirewallWaitSeconds -gt 0) { & $Sleep $FirewallWaitSeconds }
        } catch { $problems.Add("the firewall rule '$rule' could not be opened: $(& $first $_)") }
    } else { & $say "firewall rule '$rule' ($ruleBefore) was already there -- used and left exactly as found" 'DarkGray' }

    # the support access step needs a database OWNER sign-in (it creates a role, signs procedures): this session's own right
    $ownerSql = "SELECT CASE WHEN IS_ROLEMEMBER(N'db_owner') = 1 OR USER_NAME() = N'dbo' THEN 1 ELSE 0 END"
    try {
        if (-not $problems.Count) {
            try {
                # ---- 4. a database sign-in as this session; the Support app as administrator for the step when refused
                $direct = $false; $why = ''
                try { $direct = ("$(& $Sql $ownerSql)".Trim() -eq '1'); if (-not $direct) { $why = "this sign-in is not a database owner in $SqlDatabase" } }
                catch { $direct = $false; $why = & $first $_ }
                if ($direct) { & $say "database sign-in: accepted with the database owner right -- the server's administrator is not touched" 'Green' }
                elseif (-not $SessionIsSupportApp) {
                    $problems.Add("the database refused this sign-in ($why). Sign in as a member of '$SqlAdminGroupName' (or the server's administrator), or have Invardia support run this script in its Support session. The server's administrator was not touched.")
                } elseif (-not $before) {
                    $problems.Add("the database refused the sign-in ($why) and the server's Entra administrator could not be read in full -- it could not be put back afterwards, so it is not changed.")
                } else {
                    $swapLogin = if ($res.group -and "$($res.group.spName)".Trim()) { "$($res.group.spName)".Trim() } else { 'Invardia Support' }
                    $swap = [ordered]@{ administratorType = 'ActiveDirectory'; principalType = 'Application'; login = $swapLogin; sid = "$SupportAppId".Trim().ToLowerInvariant(); tenantId = "$TenantId".Trim().ToLowerInvariant() }
                    if ($null -ne $adOnlyBefore) { $swap['azureADOnlyAuthentication'] = [bool]$adOnlyBefore } elseif ($before.Contains('azureADOnlyAuthentication')) { $swap['azureADOnlyAuthentication'] = [bool]$before['azureADOnlyAuthentication'] }
                    & $say "the database refused the sign-in ($why) -- making the Invardia Support app the administrator of $srv FOR THIS STEP (was '$($before['login'])')" 'Yellow'
                    $res.swapped = $true     # set BEFORE the call: a call that fails half-way is still put back
                    [void](& $Arm 'PATCH' "$srvPath`?api-version=$api" @{ properties = @{ administrators = $swap } })
                    $tries = [Math]::Max(1, [int][Math]::Ceiling($SignInWaitSeconds / [double][Math]::Max(1, $PollSeconds)))
                    $in = $false; $last = ''
                    for ($i = 1; $i -le $tries; $i++) {
                        try { [void](& $Sql 'SELECT 1'); $in = $true; break } catch { $last = & $first $_ }
                        & $Sleep $PollSeconds
                    }
                    if ($in) { & $say 'database sign-in as the Invardia Support app: accepted' 'Green' }
                    else { $problems.Add("the database did not accept the Invardia Support app's sign-in within $SignInWaitSeconds seconds ($last) -- the user was not created. Run the script again in a few minutes.") }
                }
                # ---- 5. the read-only user (OPEN-01): the support access step, read back; an earlier db_owner is REPORTED
                if (-not $problems.Count) {
                    $u = Invoke-PimSupportSqlReadOnlyUser -Sql $Sql -AppId $SupportAppId -DbUserName $DbUserName -ConsentLevel $ConsentLevel -SetBy 'Grant-PimSupportSqlAccess (existing installation)'
                    $res.user = $u
                    if ($u.ok) { & $say "database user [$($u.userName)] (the Support app's client id, SID $sid): $(if ($u.created) { 'created' } elseif ($u.existed) { 'was already there' } else { 'in place' }), in $role only (read back); support access consent '$($u.consented)'$(if ("$($u.consented)" -eq 'setup') { ' -- admin rights only inside an open setup support session, for at most 8 hours' })" 'Green' }
                    else { $problems.Add("the database user was not put in place: $($u.problem)") }
                    $lt = Get-PimSupportSqlLegacyText -Legacy @($u.legacy) -SessionOpen ([bool]$u.sessionOpen)
                    if ($lt) { $warnings.Add($lt) }
                }
            } catch { $problems.Add("the step stopped: $(& $first $_)") }
            finally {
                # ---- 6a. the administrator back EXACTLY as read, and read back -- also after a failed step
                if ($res.swapped) {
                    $body = @{ properties = @{ administrators = $before } }
                    $sent = $false; $sendErr = ''
                    foreach ($n in 1..3) {
                        try { [void](& $Arm 'PATCH' "$srvPath`?api-version=$api" $body); $sent = $true; break } catch { $sendErr = & $first $_; & $Sleep 5 }
                    }
                    $diff = @('not read back')
                    for ($i = 0; $i -lt [Math]::Max(1, $ReadBackTries); $i++) {
                        try {
                            $nowAdmin = Get-PimSupportSqlAdminSnapshot -Server (& $get $srvPath)
                            $diff = @(Compare-PimSupportSqlAdmin -Want $before -Have $nowAdmin)
                            if (-not $diff.Count -and $null -ne $adOnlyBefore) { $ao = & $adOnly; if ($ao -ne $adOnlyBefore) { $diff = @("Entra-only sign-in is '$ao', was '$adOnlyBefore'") } }
                        } catch { $diff = @("read-back failed: $(& $first $_)") }
                        if (-not $diff.Count) { break }
                        & $Sleep 5
                    }
                    if (-not $diff.Count) { $res.restored = $true; & $say "restored: the administrator of $srv is '$($before['login'])' again, exactly as read (read back)" 'Green' }
                    else {
                        $problems.Add("THE ADMINISTRATOR OF $srv WAS NOT PUT BACK ($($diff -join '; ')$(if (-not $sent) { "; the request failed: $sendErr" })). Put it back by hand NOW: Azure portal > SQL server $srv > Microsoft Entra ID > Set admin: '$($before['login'])' (id $($before['sid']))$(if ($null -ne $adOnlyBefore) { "; 'Support only Microsoft Entra authentication' = $(if ($adOnlyBefore) { 'on' } else { 'off' })" }).")
                    }
                }
            }
            # ---- 7. proof: a NEW database sign-in as the Support app, after the administrator is back
            if ($res.user -and $res.user.ok) {
                if (-not $SessionIsSupportApp) { $res.proof = @{ state = 'not-checked'; detail = 'this run is not the Invardia Support app''s session, so a sign-in as the Support app was not tried; the evidence is the user and its role, read back' } }
                elseif ($res.swapped -and -not $res.restored) { $res.proof = @{ state = 'not-checked'; detail = 'the administrator was not put back, so a sign-in now proves nothing' } }
                else {
                    try { $as = "$(& $Sql 'SELECT USER_NAME()')".Trim(); $res.proof = @{ state = 'proven'; detail = "a new database sign-in as the Invardia Support app answered (database user: $as)" } }
                    catch {
                        $res.proof = @{ state = 'failed'; detail = "a new database sign-in as the Invardia Support app was refused: $(& $first $_)" }
                        $warnings.Add("$($res.proof.detail). The user and its role are in place (read back); a new right can take a few minutes -- run the script again to check.")
                    }
                }
                & $say "proof: $($res.proof.detail)" $(if ($res.proof.state -eq 'proven') { 'Green' } else { 'Yellow' })
            }
        }
    } finally {
        # ---- 6b. the firewall rule this run opened: removed and read back -- also after a failed step
        if ($res.ruleOpened) {
            $left = $rule
            foreach ($n in 1..3) {
                try { try { [void](& $Arm 'DELETE' "$srvPath/firewallRules/$rule`?api-version=$api" $null) } catch { if ("$($_.Exception.Message)" -notmatch '(?i)HTTP 404\b|NotFound') { throw } }; $left = & $ruleIp } catch { $left = "not read: $(& $first $_)" }
                if (-not $left) { break }
                & $Sleep 5
            }
            if (-not $left) { $res.ruleClosed = $true; & $say "closed: firewall rule '$rule' removed from $srv (read back)" 'Green' }
            else { $problems.Add("the firewall rule '$rule' is STILL on $srv ($left) -- this machine keeps network access to the SQL server. Remove it: Azure portal > SQL server $srv > Networking > Firewall rules: delete '$rule'.") }
        }
    }
    try {
        $res.after = @{ admin = (Get-PimSupportSqlAdminSnapshot -Server (& $get $srvPath)); entraOnly = (& $adOnly); rule = (& $ruleIp) }
        & $show 'after: ' $res.after.admin $res.after.entraOnly $res.after.rule
    } catch { $warnings.Add("the state after the run could not be read: $(& $first $_)") }
    return (& $finish)
}
