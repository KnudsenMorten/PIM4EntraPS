# =================================================================================================
# PIM-UpdaterOldUser.ps1 -- UPDATER-OLD-USER-OWNER-1 (3.1.97): the database user of the OLD updater job (ca-pim-update) leaves
# db_owner and goes, once the updater signs in as another user.
#
# WHICH STEP DOES IT. The one-time support SQL job in mode consent (tools/setup/_PimSupportSqlJob.ps1), right after its install
# step. That job signs in as the database job's identity (the SQL server's Entra admin, or a member of the SQL admin group), so
# it may change db_owner; the updater may not, and never runs a statement of this file (Test-PimSqlAccess L2: the update path
# carries no security SQL -- this file is loaded by the job builder only).
# HOW IT STARTS AT AN EXISTING INSTALL. The grant of UPDATER-REVOKE-GRANT-IN-SETUP-1 is part of the support SQL text, so the
# support SQL version changed: the updater's next check reads support-sql 'differs' and starts that job by itself
# (SUPPORT-OBJECTS-REFRESH-1). Every later consent action runs the step again (idempotent: no such user = nothing to do).
#
# THE ORDER (Invardia 2026-12-15), each step only after the one before was read back:
#   1 the install step granted EXECUTE on [pimsupport].[usp_SupportRevoke] to pim_updater
#   2 the right is read AS the updater's own user -- not held = NOTHING is taken away
#   3 the old user leaves db_owner, read back
#   4 the old user is dropped through the rules of Get-PimDropUsersPlan (PIM-SqlBootstrap.ps1)
#   5 every member of db_owner is reported by name; one that is not expected is reported, never removed
# A refused or failed drop is reported, never fails the update, and undoes nothing before it.
#
# NEVER TOUCHED: any user but the ONE literal name below (id-pim-updater named by mistake = refused), a user that is not an Entra
# app, one that is not in PIM's own role pim_updater (so not one PIM made for the updater), the Support app's user, dbo, a signer.
#
# The functions ride into the job word for word (Get-PimSupportSqlJobFunctionNames). Needs PIM-SqlBootstrap.ps1. PS 5.1 + 7; ASCII.
# =================================================================================================
Set-StrictMode -Off

function Get-PimUpdaterOldUserName { <# PURE. LITERAL. The old updater job's database user -- the ONLY user this file ever changes. #> return 'ca-pim-update' }

function ConvertFrom-PimSqlUserSid {
    <# PURE. The app id a database user's SID carries (the reverse of ConvertTo-PimSqlSid); '' when it is not a 16-byte SID. #>
    param([AllowNull()][AllowEmptyString()][string]$Sid)
    $t = "$Sid".Trim()
    if ($t -notmatch '^0[xX][0-9A-Fa-f]{32}$') { return '' }
    $bytes = New-Object byte[] 16
    for ($i = 0; $i -lt 16; $i++) { $bytes[$i] = [Convert]::ToByte($t.Substring(2 + ($i * 2), 2), 16) }
    $g = New-Object System.Guid -ArgumentList (, $bytes)
    if ($g -eq [guid]::Empty) { return '' }
    return $g.ToString().ToLowerInvariant()
}

function Get-PimUpdaterOldUserUsersSql {
    <# PURE. The read of drop-old-users (Get-PimDropUsersReadQuery) as ONE JSON scalar. Read only. #>
    return "SELECT ($(Get-PimDropUsersReadQuery) FOR JSON PATH) AS result;"
}

function Get-PimUpdaterOldUserMembersSql {
    <# PURE. The members of ONE database role (name, SID, type) as ONE JSON scalar. Read only. #>
    param([Parameter(Mandatory)][ValidateSet('db_owner', 'pim_updater')][string]$Role)
    return ("SELECT (SELECT p.name, CONVERT(VARCHAR(200), p.sid, 1) AS sid, p.type FROM sys.database_role_members m " +
            "JOIN sys.database_principals r ON r.principal_id = m.role_principal_id JOIN sys.database_principals p ON p.principal_id = m.member_principal_id " +
            "WHERE r.name = N'$Role' ORDER BY p.name FOR JSON PATH) AS result;")
}

function Get-PimUpdaterRevokeRightProofSql {
    <# PURE. One scalar, 1 or 0: may -UserName run the signed revoke procedure? Asked AS that user, then back. Read only. #>
    param([Parameter(Mandatory)][string]$UserName)
    if ($UserName -notmatch '^[A-Za-z0-9_.-]{1,128}$') { throw "Get-PimUpdaterRevokeRightProofSql: '$UserName' is not a plain user name." }
    return "EXECUTE AS USER = N'$UserName'; DECLARE @held INT = HAS_PERMS_BY_NAME(N'[pimsupport].[usp_SupportRevoke]', N'OBJECT', N'EXECUTE'); REVERT; SELECT ISNULL(@held, 0) AS held;"
}

function Get-PimUpdaterOldUserOwnerDropSql {
    <# PURE. The ONE membership change: the old updater user, by its literal name AND its SID, out of db_owner. Takes no name. #>
    param([Parameter(Mandatory)][string]$Sid)
    if ($Sid -notmatch '^0[xX][0-9A-Fa-f]{32}$') { throw "Get-PimUpdaterOldUserOwnerDropSql: '$Sid' is not a 16-byte SID." }
    $n = Get-PimUpdaterOldUserName
    return "IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'$n' AND sid = $Sid AND type = 'E') AND IS_ROLEMEMBER(N'db_owner', N'$n') = 1 ALTER ROLE [db_owner] DROP MEMBER [$n];"
}

function Get-PimUpdaterOldUserPlan {
    <#
      PURE. What may be done about the old updater user.
      -UpdaterAppId: the app id the updater signs in to the database with (its own token), never a name found in the database.
      -OldJob: gone (the job ca-pim-update does not exist) | self (it is the updater job itself) | there | unknown.
      -Users: rows of Get-PimDropUsersReadQuery; -Owners / -UpdaterMembers: the members of db_owner / pim_updater.
      Returns { action = none | refused | remove; reason; updaterUser; updaterSid; oldSid; oldAppId; inOwner }.
    #>
    param([AllowEmptyString()][string]$UpdaterAppId = '', [AllowEmptyString()][string]$OldJob = '', [AllowEmptyString()][string]$SupportAppId = '', [object[]]$Users = @(),
          [object[]]$Owners = @(), [object[]]$UpdaterMembers = @(), [string]$OldName = (Get-PimUpdaterOldUserName))
    $p = [ordered]@{ action = 'none'; reason = ''; updaterUser = ''; updaterSid = ''; oldSid = ''; oldAppId = ''; inOwner = $false }
    if ($OldName -cne (Get-PimUpdaterOldUserName)) { $p.action = 'refused'; $p.reason = "'$OldName' is not the old updater user -- only $(Get-PimUpdaterOldUserName) is ever changed here"; return [pscustomobject]$p }
    try { $p.updaterSid = ConvertTo-PimSqlSid -AppId $UpdaterAppId } catch { $p.updaterSid = '' }
    if ($p.updaterSid) { $mine = @($Users | Where-Object { $_ -and "$($_.sid)" -ieq $p.updaterSid }) | Select-Object -First 1; if ($mine) { $p.updaterUser = "$($mine.name)" } }
    $old = @($Users | Where-Object { $_ -and "$($_.name)" -ceq $OldName }) | Select-Object -First 1
    if (-not $old) { $p.reason = "there is no database user $OldName"; return [pscustomobject]$p }
    $p.oldSid = "$($old.sid)"; $p.oldAppId = ConvertFrom-PimSqlUserSid -Sid "$($old.sid)"
    $p.inOwner = [bool]@($Owners | Where-Object { $_ -and "$($_.name)" -ceq $OldName }).Count
    if (-not $p.updaterSid) { $p.reason = 'the identity the updater signs in with is not known in this run'; return [pscustomobject]$p }
    if (-not $p.updaterUser) { $p.reason = 'the updater has no database user of its own here'; return [pscustomobject]$p }
    if ($p.updaterUser -ieq $OldName -or $p.updaterSid -ieq $p.oldSid) { $p.reason = "the updater signs in as $OldName itself"; return [pscustomobject]$p }
    if ("$OldJob" -notin @('gone', 'self')) { $p.reason = "the job $OldName is $(if ("$OldJob" -eq 'there') { 'still there beside the updater job' } else { 'not proven gone' })"; return [pscustomobject]$p }
    $p.action = 'refused'
    if ("$($old.type)" -cne 'E') { $p.reason = "$OldName is not an Entra app user"; return [pscustomobject]$p }
    if (-not $p.oldAppId) { $p.reason = "the SID of $OldName is not an app id"; return [pscustomobject]$p }
    if ("$SupportAppId".Trim() -and $p.oldAppId -ieq "$SupportAppId".Trim()) { $p.reason = "$OldName carries the Support app's id"; return [pscustomobject]$p }
    if (-not @($UpdaterMembers | Where-Object { $_ -and "$($_.sid)" -ieq $p.oldSid }).Count) { $p.reason = "$OldName is not in PIM's role pim_updater, so PIM did not make it for the updater"; return [pscustomobject]$p }
    $p.action = 'remove'; $p.reason = "the updater signs in as $($p.updaterUser)"
    return [pscustomobject]$p
}

function Get-PimDbOwnerReport {
    <#
      PURE. EVERY member of db_owner: { names; others }. Expected: dbo, the updater's own user, a signer of the support access
      procedures (a certificate user named pimsupport_signer*), and the Support app's user while its time-limited grant is open.
      others = everyone else, by name: reported, never removed.
    #>
    param([object[]]$Owners = @(), [AllowEmptyString()][string]$UpdaterSid = '', [AllowEmptyString()][string]$SupportSid = '', [bool]$SupportGrantOpen = $false)
    $all = @($Owners | Where-Object { $_ -and "$($_.name)" })
    $others = @($all | Where-Object {
        -not ("$($_.name)" -ceq 'dbo' -or
              ("$($_.type)" -ceq 'C' -and "$($_.name)" -clike 'pimsupport_signer*') -or
              ($UpdaterSid -and "$($_.sid)" -ieq $UpdaterSid) -or
              ($SupportGrantOpen -and $SupportSid -and "$($_.sid)" -ieq $SupportSid)) } | ForEach-Object { "$($_.name)" })
    return [pscustomobject]@{ names = @($all | ForEach-Object { "$($_.name)" }); others = $others }
}

function Invoke-PimUpdaterOldUserStep {
    <#
      The step (order and rules: the file header). -Sql { param($Query) } ONE scalar from PIM's database as the SQL admin identity;
      -Audit { param($Record) } one record per run. NEVER throws: every problem is a line.
      Returns { state = none | refused | not-proven | failed | kept | removed; ownerRemoved; userDropped; owners; others; lines }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Sql, [AllowEmptyString()][string]$UpdaterAppId = '', [AllowEmptyString()][string]$OldJob = '', [AllowEmptyString()][string]$SupportAppId = '',
          [string]$OldName = (Get-PimUpdaterOldUserName), [bool]$SupportGrantOpen = $false, [AllowNull()][scriptblock]$Audit = $null,
          # NO-RIGHT-TAKEN-1 (3.1.118): without it nothing is taken away and no user is dropped; the owners are still reported
          [switch]$TakeBack)
    $o = [ordered]@{ state = 'none'; ownerRemoved = $false; userDropped = $false; owners = @(); others = @(); lines = @() }
    $lines = New-Object System.Collections.Generic.List[string]
    $readRows = { param([string]$Text) $raw = "$(& $Sql $Text)".Trim(); if ($raw) { $raw | ConvertFrom-Json | ForEach-Object { $_ } } }
    $why = { param($e) (("$($e.Exception.Message)" -split "`n")[0]).Trim() }
    $updSid = ''; try { $updSid = ConvertTo-PimSqlSid -AppId $UpdaterAppId } catch { $updSid = '' }
    $supSid = ''; try { $supSid = ConvertTo-PimSqlSid -AppId $SupportAppId } catch { $supSid = '' }
    try {
        $users = @(& $readRows (Get-PimUpdaterOldUserUsersSql))
        if (-not $users.Count) { throw 'the database users could not be read' }
        $plan = Get-PimUpdaterOldUserPlan -UpdaterAppId $UpdaterAppId -OldJob $OldJob -SupportAppId $SupportAppId -OldName $OldName -Users $users `
                    -Owners @(& $readRows (Get-PimUpdaterOldUserMembersSql -Role 'db_owner')) -UpdaterMembers @(& $readRows (Get-PimUpdaterOldUserMembersSql -Role 'pim_updater'))
        if ($plan.action -ne 'remove') {
            $o.state = $plan.action
            $lines.Add("old updater user: nothing changed -- $($plan.reason)")
        } elseif (-not $TakeBack) {
            $o.state = 'kept'
            $lines.Add("old updater user: $OldName is not used any more ($($plan.reason)) and is left as it is -- PIM takes no right away by itself")
        } elseif ("$(& $Sql (Get-PimUpdaterRevokeRightProofSql -UserName $plan.updaterUser))".Trim() -ne '1') {
            # the updater's own right comes first: while it is not read back, nothing is taken from anyone
            $o.state = 'not-proven'
            $lines.Add("old updater user: nothing changed -- $($plan.updaterUser) may not run [pimsupport].[usp_SupportRevoke] yet")
        } else {
            $lines.Add("$($plan.updaterUser) may run [pimsupport].[usp_SupportRevoke] (read back as that user)")
            $out = $true
            if ($plan.inOwner) {
                [void](& $Sql (Get-PimUpdaterOldUserOwnerDropSql -Sid $plan.oldSid))
                if (@(& $readRows (Get-PimUpdaterOldUserMembersSql -Role 'db_owner') | Where-Object { "$($_.name)" -ceq $OldName }).Count) {
                    $out = $false; $o.state = 'failed'
                    $lines.Add("$OldName is STILL in db_owner after it was taken out -- the user is not dropped")
                } else { $o.ownerRemoved = $true; $lines.Add("$OldName left db_owner (read back)") }
            }
            if ($out) {
                $o.state = 'kept'
                $dp = Get-PimDropUsersPlan -AppIds @($plan.oldAppId) -Existing @(& $readRows (Get-PimUpdaterOldUserUsersSql)) -KeepSids @(@($plan.updaterSid, $supSid) | Where-Object { $_ })
                foreach ($r in @($dp.refused)) { $lines.Add("old updater user kept: $r") }
                foreach ($a in @($dp.absent)) { $o.state = 'removed'; $lines.Add("$OldName is already gone") }
                foreach ($n in @($dp.drop)) {
                    $st = "DROP USER [$n]"
                    if ($n -cne $OldName -or -not (Test-PimDropUsersSqlSafe -Statements @($st)).ok) { $lines.Add("old updater user kept: '$n' is not $OldName"); continue }
                    try {
                        [void](& $Sql $st)
                        if (@(& $readRows (Get-PimUpdaterOldUserUsersSql) | Where-Object { "$($_.name)" -ceq $OldName }).Count) { $lines.Add("old updater user kept: $OldName is still there after the drop") }
                        else { $o.userDropped = $true; $o.state = 'removed'; $lines.Add("$OldName dropped (read back)") }
                    } catch { $lines.Add("old updater user kept: it could not be dropped ($(& $why $_))") }   # e.g. it owns an object
                }
            }
        }
    } catch { $o.state = 'failed'; $lines.Add("old updater user: the step stopped ($(& $why $_))") }
    try {
        $now = @(& $readRows (Get-PimUpdaterOldUserMembersSql -Role 'db_owner'))
        $rep = Get-PimDbOwnerReport -Owners $now -UpdaterSid $updSid -SupportSid $supSid -SupportGrantOpen $SupportGrantOpen
        $o.owners = @($rep.names); $o.others = @($rep.others)
        $lines.Add("members of db_owner: $(if ($o.owners.Count) { $o.owners -join ', ' } else { 'none read' })")
        if ($o.others.Count) { $lines.Add("NOT expected in db_owner, left as they are: $($o.others -join ', ')") }
    } catch { $lines.Add("the members of db_owner could not be read ($(& $why $_))") }
    $o.lines = @($lines.ToArray())
    if ($Audit) {
        try {
            & $Audit ([pscustomobject][ordered]@{ action = 'database.old-updater-user'; target = "database user [$OldName]"; source = 'job'; state = $o.state; ownerRemoved = $o.ownerRemoved; userDropped = $o.userDropped
                                                   owners = ($o.owners -join ', '); notExpected = ($o.others -join ', '); result = $(if ($o.state -eq 'failed') { 'failed' } else { 'ok' }); detail = ($o.lines -join '; ') })
        } catch { $o.lines = @($o.lines) + "the audit record could not be written ($(& $why $_))" }
    }
    return [pscustomobject]$o
}
