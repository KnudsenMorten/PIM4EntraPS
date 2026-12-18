# =================================================================================================
# PIM-SqlBootstrap.ps1 -- the database's own setup, decided PURELY.
#
# WHY THIS EXISTS. A policy-restricted tenant creates Azure SQL with publicNetworkAccess
# disabled -- correct: SQL needs no inbound path from the internet. But the deploy used to connect
# to SQL from the DEPLOY HOST to create the contained users, and with the public endpoint closed
# there is no route for that connection. Making the deploy identity the Entra admin only made it
# worse: it handed administration to the one identity that cannot reach the server.
#
# The environment administers its own database instead. A one-shot Container Apps job runs INSIDE
# the VNet, reaches SQL over its private endpoint, and authenticates as the user-assigned managed
# identity that IS the server's Entra admin. Nothing public, no deploy host, no credential.
#
# THIS FILE HOLDS ONLY THE DECISIONS -- which principals must exist, what SID each one has, and the
# exact DDL. No connection, no token, no az. That is what makes it testable offline, and the SID
# arithmetic is the part that must not be wrong: a SID built the wrong way round creates a user that
# EXISTS, looks correct in every listing, and can never authenticate.
#
# PS 5.1 COMPATIBLE: no ?. / ??, no ternary.
# =================================================================================================

Set-StrictMode -Off

function ConvertTo-PimSqlSid {
    <#
      The SID of a contained user is its APP ID -- not the object id -- as a little-endian GUID
      byte string. Getting this wrong is silent: the CREATE USER succeeds and the login never does.
    #>
    [CmdletBinding()] param([Parameter(Mandatory)][AllowEmptyString()][string]$AppId)
    if (-not "$AppId".Trim()) { throw 'ConvertTo-PimSqlSid: empty appId -- refusing to build an empty SID.' }
    $g = [guid]"$AppId".Trim()
    return '0x' + (($g.ToByteArray() | ForEach-Object { $_.ToString('X2') }) -join '')
}

function New-PimSqlUserDdl {
    <#
      The idempotent create-or-repoint for one contained user.

      BUG-47 -- THIS IS NOT AN UNCONDITIONAL DROP + CREATE, AND MUST NOT BECOME ONE. The user
      holds db_ddladmin (it applies the schema), so once it creates a schema it OWNS that schema,
      and an owner cannot be dropped:
          "The database principal owns a schema in the database, and cannot be dropped."
      So: recreate ONLY when the SID actually differs -- which is exactly the case a rebuilt
      identity produces -- and hand any owned schema to dbo first so the drop can proceed. Role
      membership is applied guarded, because ALTER ROLE on an existing member is a no-op we should
      not rely on.

      Identical in shape to Grant-PimMiSql's host-side DDL on purpose: one behaviour, whichever
      side runs it.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$DbUserName,
        [Parameter(Mandatory)][string]$Sid,
        # PIM 100.156 B (framework 12.23 P3): NO default broad set any more -- the caller names the component's roles
        # (Get-PimSqlComponentAccess). A pim_<x> role that does not exist yet is created owned by dbo (this runs as admin).
        [string[]]$Roles = @()
    )
    if ("$DbUserName" -match "[\[\]']") { throw "New-PimSqlUserDdl: refusing a database user name containing brackets or quotes: '$DbUserName'" }
    if ("$Sid" -notmatch '^0x[0-9A-Fa-f]{32}$') { throw "New-PimSqlUserDdl: '$Sid' is not a 16-byte SID literal." }
    $lit = $DbUserName -replace "'", "''"
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name='$lit' AND sid = $Sid)")
    [void]$sb.AppendLine('BEGIN')
    [void]$sb.AppendLine("    IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name='$lit')")
    [void]$sb.AppendLine('    BEGIN')
    [void]$sb.AppendLine('        DECLARE @reassign NVARCHAR(MAX);')
    [void]$sb.AppendLine("        SELECT @reassign = STRING_AGG('ALTER AUTHORIZATION ON SCHEMA::' + QUOTENAME(s.name) + ' TO [dbo];', ' ')")
    [void]$sb.AppendLine('        FROM sys.schemas s JOIN sys.database_principals p ON s.principal_id = p.principal_id')
    [void]$sb.AppendLine("        WHERE p.name = '$lit';")
    [void]$sb.AppendLine('        IF @reassign IS NOT NULL EXEC sp_executesql @reassign;')
    [void]$sb.AppendLine("        DROP USER [$DbUserName];")
    [void]$sb.AppendLine('    END')
    [void]$sb.AppendLine("    CREATE USER [$DbUserName] WITH SID = $Sid, TYPE = E;")
    [void]$sb.AppendLine('END')
    foreach ($r in @($Roles | Where-Object { "$_".Trim() })) {
        if ("$r" -match "[\[\]']") { throw "New-PimSqlUserDdl: refusing a role name containing brackets or quotes: '$r'" }
        # an explicitly named fixed role (an operator / support principal) is kept as named -- a COMPONENT never gets one
        # by default any more (Get-PimSqlComponentAccess).
        if ("$r" -cmatch '^pim_[a-z]{2,30}$') { [void]$sb.AppendLine("IF DATABASE_PRINCIPAL_ID(N'$r') IS NULL EXEC(N'CREATE ROLE [$r] AUTHORIZATION [dbo];');") }
        [void]$sb.AppendLine("IF IS_ROLEMEMBER('$r','$lit') = 0 ALTER ROLE [$r] ADD MEMBER [$DbUserName];")
    }
    return $sb.ToString()
}

function Get-PimDbInitOldUpdaterSkip {
    <#
      PURE. UPDATER-OLD-USER-OWNER-1 (3.1.97 review): the database job's settings can still name the OLD updater job's user ca-pim-update
      (PIM_DBINIT_PRINCIPALS / PIM_DBINIT_SQL_ACCESS of an install that moved to id-pim-updater), and running them would make that user
      again, in db_owner. So once id-pim-updater is in the list OR in the database (-NewUserInDatabase), an entry with EXACTLY the old name
      is left out of both. Every other entry is returned as it is; without id-pim-updater nothing is left out.
      -Access: the parsed PIM_DBINIT_SQL_ACCESS ($null = not set). Returns { principals; access; skipped (bool); lines }.
    #>
    param([AllowEmptyCollection()][object[]]$Principals = @(), [AllowNull()][object]$Access = $null, [bool]$NewUserInDatabase = $false)
    $old = 'ca-pim-update'; $new = 'id-pim-updater'
    $ps = @($Principals | Where-Object { $null -ne $_ })
    $o = [ordered]@{ principals = $ps; access = $Access; skipped = $false; lines = @() }
    $accName = if ($Access) { "$($Access.updaterUserName)".Trim() } else { '' }
    if (-not ($NewUserInDatabase -or $accName -ieq $new -or @($ps | Where-Object { "$($_.name)".Trim() -ieq $new }).Count)) { return [pscustomobject]$o }
    $keep = @($ps | Where-Object { "$($_.name)".Trim() -ine $old })
    if ($keep.Count -ne $ps.Count) { $o.principals = $keep; $o.skipped = $true; $o.lines += "$old is left out: the updater's user here is $new" }
    if ($accName -ieq $old) {
        $c = [ordered]@{}; foreach ($p in $Access.PSObject.Properties) { if ($p.Name -notin @('updaterUserName', 'updaterAppId')) { $c[$p.Name] = $p.Value } }
        $o.access = [pscustomobject]$c; $o.skipped = $true; $o.lines += "the access model does not name ${old}: the updater's user here is $new"
    }
    return [pscustomobject]$o
}

function Get-PimSqlBootstrapPlan {
    <#
      PURE. Turns the principals an environment needs into an ordered list of {name, appId, sid,
      roles, ddl}, and reports what it REFUSED and why rather than dropping it.

      Principals: @( @{ name='ca-pim-manager'; appId='<guid>'; roles=@(...) }, ... )

      A PRINCIPAL WITH NO APP ID IS A PROBLEM, NEVER A SKIP. That is the case where a managed
      identity has not replicated to Graph yet, and silently omitting it produces a database that
      looks set up and an app that cannot log in.
    #>
    [CmdletBinding()] param([object[]]$Principals = @())
    $plan = @{ users = @(); problems = @() }
    foreach ($p in @($Principals)) {
        $name = "$($p.name)".Trim()
        $app  = "$($p.appId)".Trim()
        if (-not $name) { $plan.problems += 'a principal has no name'; continue }
        if (-not $app)  { $plan.problems += "no appId for '$name' -- refusing to build a SID from nothing"; continue }
        $sid = $null
        try { $sid = ConvertTo-PimSqlSid -AppId $app } catch { $plan.problems += "bad appId for '$name': $($_.Exception.Message)"; continue }
        $roles = @($p.roles | Where-Object { "$_".Trim() })
        # PIM 100.156 B: a principal without roles gets its COMPONENT's roles (Get-PimSqlComponentAccess, PIM-SqlAccess.ps1)
        # -- never the old db_datareader + db_datawriter + db_ddladmin. Catalog not loaded: a problem, never a guess.
        if (-not $roles.Count) {
            if (Get-Command Get-PimSqlComponentAccess -ErrorAction SilentlyContinue) { $roles = @((Get-PimSqlComponentAccess -DbUserName $name).roles) }
            else { $plan.problems += "no roles for '$name' and the access catalog (PIM-SqlAccess.ps1) is not loaded -- refusing to guess"; continue }
        }
        $ddl = $null
        try { $ddl = New-PimSqlUserDdl -DbUserName $name -Sid $sid -Roles $roles } catch { $plan.problems += "$name : $($_.Exception.Message)"; continue }
        # (a stale signinOwner flag on a principal is IGNORED: the retired sign-in front's schema signin is never created or
        # granted on any more -- SECURE-WEB-1 ONE STANDARD (a), 2026-11-19; only the updater's leftover clean-up drops it)
        $plan.users += @{ name = $name; appId = $app; sid = $sid; roles = $roles; ddl = $ddl }
    }
    return $plan
}

# ---- PIM item 21 (b) / framework 12.11c ruling (b): the OLD database users of moved roles are DROPPED by the database job -------
# ('drop-old-users', a REMOVAL step). Asked by app id (PIM_DBINIT_DROP_USERS = '["<app id>", ...]'), found by SID. REFUSED, never
# dropped: a SID a principal of this job's own list uses, a standard id-pim-* user, the Invardia Support app's user, a built-in user,
# an Entra GROUP (type X: the SQL admin group), a user that is not an Entra
# (external) user, a user that OWNS a schema, a user holding an explicit permission. The only statement: DROP USER [name].
function Get-PimDropUsersPlan {
    <# PURE. -AppIds asked; -Existing rows { name; sid ('0x..'); type ('E'/'X'/...); ownsSchema (int); explicitPerms (int) };
       -KeepSids the SIDs of this job's own principals. Returns @{ drop = @(names); refused = @('name: why'); absent = @(app ids) }. #>
    param([string[]]$AppIds = @(), [object[]]$Existing = @(), [string[]]$KeepSids = @())
    $out = [ordered]@{ drop = New-Object System.Collections.Generic.List[string]; refused = New-Object System.Collections.Generic.List[string]; absent = New-Object System.Collections.Generic.List[string] }
    $keep = @($KeepSids | ForEach-Object { "$_".ToUpperInvariant() })
    foreach ($a in @($AppIds | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Select-Object -Unique)) {
        $sid = $null; try { $sid = (ConvertTo-PimSqlSid -AppId $a).ToUpperInvariant() } catch { $out.refused.Add("${a}: not an app id"); continue }
        $row = @($Existing | Where-Object { "$($_.sid)".ToUpperInvariant() -eq $sid }) | Select-Object -First 1
        if (-not $row) { $out.absent.Add($a); continue }
        $n = "$($row.name)"
        if ($keep -contains $sid)                                      { $out.refused.Add("${n}: a principal of this job's own list uses it"); continue }
        if ($n -match '^(?i)id-pim-')                                  { $out.refused.Add("${n}: a standard id-pim-* user is never dropped here"); continue }
        if ($n -in @('dbo', 'guest', 'sys', 'INFORMATION_SCHEMA'))     { $out.refused.Add("${n}: a built-in user"); continue }
        if ($n -match '(?i)invardia-support')                         { $out.refused.Add("${n}: the Invardia Support app's user is never dropped here"); continue }
        if ("$($row.type)" -ne 'E')                                 { $out.refused.Add("${n}: not an Entra app / user (a group or a SQL user is never dropped here)"); continue }
        if ([int]$row.ownsSchema -gt 0)                                { $out.refused.Add("${n}: owns a schema -- move or drop the schema first"); continue }
        if ([int]$row.explicitPerms -gt 0)                             { $out.refused.Add("${n}: holds an explicit permission -- not dropped blindly"); continue }
        if ($n -notmatch '^[A-Za-z0-9_.-]{1,128}$')                    { $out.refused.Add("${n}: not a plain user name"); continue }
        $out.drop.Add($n)
    }
    return [pscustomobject]@{ drop = @($out.drop); refused = @($out.refused); absent = @($out.absent) }
}

function Get-PimDropUsersReadQuery {
    <# PURE. Every database user with its SID, type, whether it owns a schema and how many explicit permissions it holds (CONNECT
       excluded -- every user holds it). #>
    return ("SELECT dp.name, CONVERT(VARCHAR(100), dp.sid, 1) AS sid, dp.type, " +
            "(SELECT COUNT(*) FROM sys.schemas s WHERE s.principal_id = dp.principal_id) AS ownsSchema, " +
            "(SELECT COUNT(*) FROM sys.database_permissions p WHERE p.grantee_principal_id = dp.principal_id AND p.permission_name <> 'CONNECT') AS explicitPerms " +
            "FROM sys.database_principals dp WHERE dp.type IN ('E', 'X', 'S', 'U', 'G')")
}

function Test-PimDropUsersSqlSafe {
    <# PURE. Every statement is exactly DROP USER [plain name]. @{ ok; violations } #>
    param([string[]]$Statements = @())
    $bad = @(foreach ($s in @($Statements)) { $t = "$s".Trim(); if ($t -cnotmatch '^DROP USER \[[A-Za-z0-9_.-]{1,128}\]$') { $t } })
    return [pscustomobject]@{ ok = (-not $bad.Count); violations = $bad }
}

function Test-PimSqlBootstrapDdlSafe {
    <#
      THE BLAST-RADIUS GUARD. This bootstrap runs unattended, as a database ADMIN, against a
      customer's production store. Its legitimate footprint is tiny: principals and role
      membership. Nothing it does should ever touch a table, a row, or a schema's contents.

      "It only creates users" is a claim about today's code. This is the claim ENFORCED -- every
      statement about to be executed is checked, and anything data-destructive refuses the run
      rather than being executed and reported.

      ALLOWED, and nothing else:
        CREATE USER / DROP USER            -- the principal itself (drop only on a SID mismatch)
        ALTER ROLE ... ADD MEMBER          -- role membership
        ALTER AUTHORIZATION ON SCHEMA::    -- hand an owned schema to dbo so the drop can proceed.
                                              A permission change, NOT a content change.
        IF / BEGIN / END / SELECT / DECLARE / EXEC sp_executesql  -- the guards around them

      REFUSED: DROP TABLE, DROP SCHEMA, DROP DATABASE, TRUNCATE, DELETE, UPDATE, INSERT, MERGE,
      ALTER TABLE, sp_rename, and anything else that could change or remove DATA.

      Returns @{ ok; violations }.
    #>
    [CmdletBinding()] param([Parameter(Mandatory)][AllowEmptyString()][string]$Ddl)
    $bad = @(
        @{ rx = '(?i)\bDROP\s+TABLE\b';        why = 'DROP TABLE' }
        @{ rx = '(?i)\bDROP\s+SCHEMA\b';       why = 'DROP SCHEMA' }
        @{ rx = '(?i)\bDROP\s+DATABASE\b';     why = 'DROP DATABASE' }
        @{ rx = '(?i)\bDROP\s+COLUMN\b';       why = 'DROP COLUMN' }
        @{ rx = '(?i)\bTRUNCATE\b';            why = 'TRUNCATE' }
        @{ rx = '(?i)\bDELETE\s+FROM\b';       why = 'DELETE' }
        @{ rx = '(?i)\bUPDATE\s+\w';           why = 'UPDATE' }
        @{ rx = '(?i)\bINSERT\s+INTO\b';       why = 'INSERT' }
        @{ rx = '(?i)\bMERGE\b';               why = 'MERGE' }
        @{ rx = '(?i)\bALTER\s+TABLE\b';       why = 'ALTER TABLE' }
        # CREATE TABLE too, even though it destroys nothing. This guard's contract is "principals
        # and role membership, NOTHING ELSE", and the way it stops being true is by someone widening
        # the user path to also do a little schema work -- at which point the narrow guard silently
        # becomes the broad one. Schema work has its own guard (Test-PimSqlSchemaFileSafe) and its
        # own precondition (an empty store); it does not belong on this path at all.
        @{ rx = '(?i)\bCREATE\s+TABLE\b';      why = 'CREATE TABLE' }
        @{ rx = '(?i)\bsp_rename\b';           why = 'sp_rename' }
        @{ rx = '(?i)\bBACKUP\b|\bRESTORE\b';  why = 'BACKUP/RESTORE' }
    )
    $v = @()
    foreach ($b in $bad) { if ("$Ddl" -match $b.rx) { $v += $b.why } }
    return @{ ok = (@($v).Count -eq 0); violations = @($v) }
}

function Test-PimSqlSchemaFileSafe {
    <#
      THE SAME QUESTION, ASKED OF THE SHIPPED SCHEMA FILES.

      With a PRIVATE SQL server the base schema cannot be applied from the deploy host either --
      there is no route -- so the in-cloud bootstrap applies sql/platform-schema.sql as well
      (the only shipped base-schema file since sql/local-schema.sql was retired 2026-09-18,
      IMP-46). That is a bigger footprint than creating users, and it runs
      unattended against a customer's store, so it gets its own guard rather than inheriting the
      user-DDL one (which refuses CREATE TABLE and would be wrong here).

      THE REAL ENFORCEMENT IS NOT THIS FUNCTION -- IT IS "ONLY EVER APPLY TO AN EMPTY STORE",
      checked as a RUNTIME FACT by the job (zero tables in the 'pim' schema) before these files are
      executed. That is stronger than any regex, and it is what makes the shipped files safe:
      sql/platform-schema.sql line 91 carries
          IF COL_LENGTH('pim.CentralAdmins','TierLevel') IS NOT NULL
              ALTER TABLE pim.CentralAdmins DROP COLUMN TierLevel;
      which is a genuine data-destroying statement. It is inert on a store that has no such column,
      and the deploy-host path only ever ran these files when the tables were ABSENT -- an implicit
      precondition that the in-cloud path has to make explicit, because it would otherwise run them
      on every bootstrap, including against a populated customer database.

      SO WHAT THIS FUNCTION IS FOR: the verbs that are destructive EVEN ON AN EMPTY STORE, where
      the table count cannot protect anything. Dropping the database, dropping a schema, restoring
      over it, renaming objects -- none of those belongs in a shipped schema file at any time.

      REFUSED: DROP DATABASE, DROP SCHEMA, DROP TABLE, TRUNCATE, DELETE, UPDATE, MERGE, sp_rename,
               BACKUP / RESTORE DATABASE.
      ALLOWED: CREATE / ALTER of schemas, tables, indexes, views, procedures -- including
               ALTER TABLE ... DROP COLUMN, which can remove nothing from a store with no rows, and
               which the shipped upgrade path legitimately uses.
      INSERT is allowed, unlike in the user-DDL guard: a schema file legitimately seeds a lookup
      or a version row, and on an empty store that ADDS rather than overwrites.

      COMMENTS ARE STRIPPED FIRST. Without that, the (now retired) sql/local-schema.sql was refused for
      "BACKUP/RESTORE" because line 4 of its header prose contains the word "backup". A guard that
      fires on a comment gets switched off by the next person who hits it, and then protects nothing.

      Returns @{ ok; violations }.
    #>
    [CmdletBinding()] param([Parameter(Mandatory)][AllowEmptyString()][string]$Sql)
    $code = "$Sql" -replace '(?s)/\*.*?\*/', ' ' -replace '(?m)--.*$', ' '
    $bad = @(
        @{ rx = '(?i)\bDROP\s+TABLE\b';        why = 'DROP TABLE' }
        @{ rx = '(?i)\bDROP\s+SCHEMA\b';       why = 'DROP SCHEMA' }
        @{ rx = '(?i)\bDROP\s+DATABASE\b';     why = 'DROP DATABASE' }
        @{ rx = '(?i)\bTRUNCATE\b';            why = 'TRUNCATE' }
        @{ rx = '(?i)\bDELETE\s+FROM\b';       why = 'DELETE' }
        @{ rx = '(?i)\bUPDATE\s+\w';           why = 'UPDATE' }
        @{ rx = '(?i)\bMERGE\s+\w';            why = 'MERGE' }
        @{ rx = '(?i)\bsp_rename\b';           why = 'sp_rename' }
        @{ rx = '(?i)\bBACKUP\s+(DATABASE|LOG)\b|\bRESTORE\s+DATABASE\b'; why = 'BACKUP/RESTORE' }
    )
    $v = @()
    foreach ($b in $bad) { if ($code -match $b.rx) { $v += $b.why } }
    return @{ ok = (@($v).Count -eq 0); violations = @($v) }
}

function Get-PimSqlBootstrapVerifyQuery {
    # Read the result back. A bootstrap that does not verify is a claim.
    [CmdletBinding()] param([string[]]$Names = @())
    $safe = @($Names | Where-Object { "$_".Trim() } | ForEach-Object { "'" + ($_ -replace "'", "''") + "'" })
    if (-not $safe.Count) { return $null }
    return @"
SELECT p.name AS name, CONVERT(varchar(100), p.sid, 1) AS sid,
       ISNULL(STUFF((SELECT ',' + r.name FROM sys.database_role_members m
              JOIN sys.database_principals r ON r.principal_id = m.role_principal_id
              WHERE m.member_principal_id = p.principal_id ORDER BY r.name FOR XML PATH('')),1,1,''),'') AS roles
FROM sys.database_principals p
WHERE p.type IN ('E','X') AND p.name IN ($($safe -join ','))
"@
}
