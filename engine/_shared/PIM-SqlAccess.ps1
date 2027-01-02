# =================================================================================================
# PIM-SqlAccess.ps1 -- least-privilege database access per component (framework §12.23 P2-P4, P9;
# PIM 100.156). PURE: T-SQL text only -- no connection, no token -- so every decision is
# testable offline.
#
# THE MODEL
#   * One custom database role per component (pim_web, pim_engine, pim_updater, pim_asbuilt, pim_publish,
#     pim_downlink, pim_hybrid). Get-PimSqlAccessCatalog is the ONE list of what each role may do.
#   * ONE certificate-signed procedure, pimaccess.usp_ApplyAccess (OWN-PLACE-1; pim.usp_ApplyAccess only calls it), applies grants / revokes / roles / users -- and
#     NOTHING else: the role must be a pim_<name> custom role, the permission SELECT / INSERT / UPDATE / DELETE /
#     EXECUTE, the target an object or schema in pim / platform / pimdemo, never the procedure itself, never a
#     fixed db_* role. The updater may only EXECUTE it; it holds no security right of its own.
#   * The procedure is FROZEN (P9): its rules are general enough for every future release (a new role name only
#     has to match pim_<letters>), because a no-contact install has nobody who could re-sign a changed one.
#   * The certificate lives INSIDE the database: created once by an admin run (setup / the Support-app cut-over),
#     EXPIRY 2099, the private key removed right after signing -- nothing stored, rotated or maintained. Altering
#     the procedure drops the signature, so a tampered procedure has no rights at all.
#
# WHO RUNS WHAT
#   Get-PimSqlAccessAdminBatches   ONCE per install, by an admin (setup / Support app). Idempotent.
#   Get-PimSqlAccessApplyBatches   EVERY update, by the updater's own contained user -- no admin needed.
#
# PS 5.1 COMPATIBLE: no ?. / ??, no ternary.
# =================================================================================================

Set-StrictMode -Off

# The fixed lists are FUNCTIONS, never $script: variables: a function reads $script: from the script that RUNS it, not from this
# file. A deploy script started from a session that had this library loaded already (so it did not load it again) read every list
# as empty, and the access model was refused at a new install ("permission 'SELECT' is not one of").
function Get-PimSqlAccessMarker { <# PURE. LITERAL. #> return 'pim-access v2' }
# OWN-PLACE-1: the two signed procedures stand in a schema of their own. The database job makes them there and signs them; the update job may run
# them and may not change that schema. The two names in the schema pim stay for an earlier release: they only call these, and have no signature.
function Get-PimSqlAccessSignerPrefix { <# PURE. LITERAL. The signer of the access procedure in its own schema. #> return 'pimaccess_signer' }
function Get-PimSqlAccessSchemas { <# PURE. LITERAL. #> return @('pim', 'platform', 'pimdemo') }
function Get-PimSqlAccessPermissions { <# PURE. LITERAL. #> return @('SELECT', 'INSERT', 'UPDATE', 'DELETE', 'EXECUTE') }

function Get-PimSqlAccessCatalog {
    <#
      The ONE grant list per component role. Each grant: perm (one of the five), on ('SCHEMA::<s>' or '<schema>.<object>').
      Schema-level where the component owns the data (P3), object-level elsewhere. A missing object / schema is skipped
      when applied (an install without the optional table still converges).
      Step A keeps the engine / web / updater at schema level on pim; the per-component views over the generic tables
      (pim.Settings / pim.Rows) are step D (100.156).
    #>
    [CmdletBinding()] param()
    $crud = @('SELECT', 'INSERT', 'UPDATE', 'DELETE')
    $g = { param([string[]]$Perms, [string]$On) foreach ($p in $Perms) { [pscustomobject]@{ perm = $p; on = $On } } }
    return [ordered]@{
        pim_web = @(
            & $g $crud 'SCHEMA::pim'
            & $g @('SELECT') 'SCHEMA::platform'
            & $g @('INSERT', 'UPDATE') 'platform.Tenants'      # /api/msp/tenants (PIM-MspBuild)
            & $g $crud 'SCHEMA::pimdemo'                         # demo mode only (PIM-DemoData)
            & $g @('EXECUTE') 'pim.usp_RefreshStatistics'         # framework 12.27 SQL-STATS: after the Manager's tenant-list refresh (EXECUTE only, never ALTER)
            & $g @('EXECUTE') 'pim.usp_AccessGrantSet'            # DATA-PIM-001: the ONLY writer of pim.AccessGrant (Settings > Manager access); SELECT comes with SCHEMA::pim
            & $g @('EXECUTE') 'pim.usp_SettingSet'                 # DATA-IN-SQL-1 2b (DATA-PIM-003/004): Settings > Protection writes the governed settings (EXECUTE only)
        )
        pim_engine = @(
            & $g $crud 'SCHEMA::pim'
            & $g @('SELECT') 'SCHEMA::platform'
            & $g @('EXECUTE') 'pim.usp_AccessFacts'               # SETUPSTEPS-TRUTH (a): the heartbeat's supportSqlAccess dbUser
            & $g @('EXECUTE') 'pim.usp_RefreshStatistics'         # framework 12.27 SQL-STATS: after the engine run / tenant cache / snapshot (EXECUTE only, never ALTER)
            # SUPPORT-ADD-PERSON-1 (3.1.109): the engine carries out "add a person" that Invardia support signed, in one transaction
            # (Save-PimSupportChangeApplied) -- through the one writer. EXECUTE only: direct writes on the table stay DENIED to pim_engine.
            & $g @('EXECUTE') 'pim.usp_AccessGrantSet'
            & $g @('EXECUTE') 'pim.usp_DatabaseStats'             # framework 12.27 point 5 SQL-STATS-PROOF: the heartbeat's Database read (EXECUTE AS OWNER; no VIEW DATABASE STATE on the engine)
        )
        pim_updater = @(
            & $g $crud 'SCHEMA::pim'
            & $g @('SELECT', 'INSERT', 'UPDATE') 'SCHEMA::platform'   # Initialize-PimSqlStore ring-order migration
            & $g @('EXECUTE') 'pim.usp_AccessFacts'               # SETUPSTEPS-TRUTH (a): UpdateState.sqlAccess run2
            & $g @('EXECUTE') 'pim.usp_AccessGrantSet'            # DATA-PIM-001: the access migration (step 0-ag) writes through the one procedure
            & $g @('EXECUTE') 'pim.usp_SettingSet'                 # DATA-IN-SQL-1 point 3: the one-time import of an environment value (EXECUTE only)
        )
        pim_asbuilt = @(
            & $g @('SELECT') 'pim.vw_AsBuiltSettings'             # ASBUILT-NO-UPLOAD: the ONLY grant -- the job never reads the install key
        )
        pim_publish = @(
            & $g @('SELECT') 'pim.CentralAdmins'
            & $g @('SELECT') 'pim.Rows'
            & $g @('SELECT') 'pim.TenantRoleProjection'
            & $g @('SELECT') 'platform.Tenants'
            & $g @('SELECT') 'pim.vw_PublishJobControl'
            & $g @('SELECT', 'INSERT', 'UPDATE') 'pim.vw_PublishJobLastRun'
        )
        pim_downlink = @(
            & $g @('SELECT', 'INSERT', 'UPDATE') 'pim.Settings'
        )
        pim_hybrid = @(
            & $g @('SELECT', 'INSERT', 'UPDATE') 'pim.Settings'
            & $g @('SELECT') 'pim.Rows'
            # finding (p), 2026-11-30: hybrid-ad-apply records every AD account it creates / updates in the audit trail
            # (Write-PimAdminLifecycleAudit, engine/hybrid-ad/PIM-HybridAd.ps1) -- INSERT only, never read / change / delete
            & $g @('INSERT') 'pim.AuditEvents'
            # WORKER-OWN-LIST-1: the same work through the view and the procedures with fixed lists (PIM-WorkerStore.ps1). Both ways are in this
            # role, so a worker of any version works with it
            & $g @('SELECT') 'pim.vw_WorkerSettings'
            & $g @('SELECT') 'pim.vw_WorkerGoverned'
            & $g @('EXECUTE') 'pim.usp_WorkerSettingSet'
            & $g @('EXECUTE') 'pim.usp_WorkerCacheSet'
            & $g @('EXECUTE') 'pim.usp_WorkerAuditAdd'
        )
        pim_worker = @(
            # WORKER-OWN-LIST-1: only the new way. No right on a table but reading the rows (names and lines of the accounts and groups it works on)
            & $g @('SELECT') 'pim.Rows'
            & $g @('SELECT') 'pim.vw_WorkerSettings'
            & $g @('SELECT') 'pim.vw_WorkerGoverned'
            & $g @('EXECUTE') 'pim.usp_WorkerSettingSet'
            & $g @('EXECUTE') 'pim.usp_WorkerCacheSet'
            & $g @('EXECUTE') 'pim.usp_WorkerAuditAdd'
        )
    }
}

function Test-PimSqlAccessRoleName {
    <# The procedure's own rule, mirrored: pim_ + 2-30 lower-case letters. Never a fixed db_* role. #>
    [CmdletBinding()] param([AllowEmptyString()][string]$Role)
    return ("$Role" -cmatch '^pim_[a-z]{2,30}$')
}

function Test-PimSqlAccessGrant {
    <# PURE mirror of the procedure's checks, so a bad catalog entry fails offline, not in a customer database. #>
    [CmdletBinding()] param([string]$Role, [string]$Perm, [string]$On)
    $p = New-Object System.Collections.Generic.List[string]
    if (-not (Test-PimSqlAccessRoleName -Role $Role)) { [void]$p.Add("role '$Role' is not pim_<letters>") }
    if ("$Perm" -notin (Get-PimSqlAccessPermissions)) { [void]$p.Add("permission '$Perm' is not one of $((Get-PimSqlAccessPermissions) -join ', ')") }
    if ("$On" -match '^SCHEMA::([A-Za-z_]+)$') {
        if ($Matches[1] -notin (Get-PimSqlAccessSchemas)) { [void]$p.Add("schema '$($Matches[1])' is not a product schema") }
        if ("$Perm" -eq 'EXECUTE') { [void]$p.Add('EXECUTE on a whole schema is refused (it would reach the access procedure)') }
    } elseif ("$On" -match '^([A-Za-z_]+)\.([A-Za-z_][A-Za-z0-9_]*)$') {
        if ($Matches[1] -notin (Get-PimSqlAccessSchemas)) { [void]$p.Add("schema '$($Matches[1])' is not a product schema") }
        if ($Matches[2] -eq 'usp_ApplyAccess') { [void]$p.Add('the access procedure itself is never granted through itself') }
    } else { [void]$p.Add("target '$On' is neither SCHEMA::<schema> nor <schema>.<object>") }
    return [pscustomobject]@{ ok = ($p.Count -eq 0); problems = @($p.ToArray()) }
}

function Get-PimSqlAccessProcedureText {
    <#
      The frozen procedure. Every rule is checked INSIDE it (a signed module must not trust its caller); names are
      QUOTENAME'd; dynamic SQL runs under the signature. The marker line lets the admin batch tell whether the deployed
      text is this version without comparing whitespace.
    #>
    [CmdletBinding()] param()
    $m = (Get-PimSqlAccessMarker)
    return @"
CREATE OR ALTER PROCEDURE [pimaccess].[usp_ApplyAccess]
    @Action     NVARCHAR(10),
    @Role       SYSNAME = NULL,
    @Permission NVARCHAR(20) = NULL,
    @Target     NVARCHAR(300) = NULL,
    @UserName   SYSNAME = NULL,
    @AppId      UNIQUEIDENTIFIER = NULL,
    @What       NVARCHAR(10) = NULL
AS
BEGIN
    -- $m -- framework 12.23 P4/P9. FROZEN: general rules only; altering this procedure drops its signature.
    SET NOCOUNT ON; SET XACT_ABORT ON;
    DECLARE @s NVARCHAR(MAX), @sch SYSNAME, @obj SYSNAME, @t NVARCHAR(400), @sid VARBINARY(16);
    -- v2 (SI's real-SQL finding 1): a ddladmin-only caller cannot SEE grants or certificates, so the state is read
    -- HERE, under the signature. Read-only: facts (procedure + signer) or the grants held by pim_* roles.
    IF @Action = N'state'
    BEGIN
        IF @What = N'facts'
            SELECT 1 AS procExists, 1 AS procCurrent,
              (SELECT TOP 1 c.name FROM sys.crypt_properties cp JOIN sys.certificates c ON c.thumbprint = cp.thumbprint
                 WHERE cp.major_id = @@PROCID) AS signer,
              (SELECT TOP 1 c.expiry_date FROM sys.crypt_properties cp JOIN sys.certificates c ON c.thumbprint = cp.thumbprint
                 WHERE cp.major_id = @@PROCID) AS signerExpiry,
              (SELECT TOP 1 CASE WHEN c.pvt_key_encryption_type = 'NA' THEN 1 ELSE 0 END FROM sys.crypt_properties cp
                 JOIN sys.certificates c ON c.thumbprint = cp.thumbprint WHERE cp.major_id = @@PROCID) AS privateKeyRemoved;
        ELSE IF @What = N'grants'
            SELECT r.name AS role, dp.permission_name AS perm,
              CASE dp.class WHEN 3 THEN N'SCHEMA::' + SCHEMA_NAME(dp.major_id)
                            WHEN 1 THEN OBJECT_SCHEMA_NAME(dp.major_id) + N'.' + OBJECT_NAME(dp.major_id) END AS [on]
            FROM sys.database_permissions dp JOIN sys.database_principals r ON r.principal_id = dp.grantee_principal_id
            WHERE r.type = 'R' AND r.is_fixed_role = 0 AND r.name LIKE N'pim[_]%' AND dp.state IN ('G', 'W') AND dp.class IN (1, 3);
        ELSE THROW 51011, N'usp_ApplyAccess: state needs @What = facts or grants.', 1;
        RETURN;
    END
    IF @Role IS NULL OR LEN(@Role) < 6 OR LEN(@Role) > 34 OR LEFT(@Role, 4) COLLATE Latin1_General_BIN2 <> N'pim_'
       OR SUBSTRING(@Role, 5, 30) COLLATE Latin1_General_BIN2 LIKE N'%[^a-z]%'
        THROW 51001, N'usp_ApplyAccess: the role must be pim_<lower-case letters>.', 1;
    IF @Action = N'role'
    BEGIN
        -- v2 (SI's real-SQL finding 2): AUTHORIZATION [dbo] needs IMPERSONATE on dbo, which the signer never gets. A role
        -- created HERE is owned by the signer; the admin run creates every catalog role owned by dbo, and moves any
        -- signer-owned role to dbo before it ever drops an old signer.
        IF DATABASE_PRINCIPAL_ID(@Role) IS NULL
        BEGIN
            SET @s = N'CREATE ROLE ' + QUOTENAME(@Role) + N';';
            EXEC sys.sp_executesql @s;
        END
        RETURN;
    END
    IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = @Role AND type = 'R' AND is_fixed_role = 0)
        THROW 51002, N'usp_ApplyAccess: the role does not exist (run @Action = role first).', 1;
    IF @Action IN (N'grant', N'revoke')
    BEGIN
        IF @Permission IS NULL OR @Permission NOT IN (N'SELECT', N'INSERT', N'UPDATE', N'DELETE', N'EXECUTE')
            THROW 51003, N'usp_ApplyAccess: the permission must be SELECT, INSERT, UPDATE, DELETE or EXECUTE.', 1;
        IF @Target LIKE N'SCHEMA::%'
        BEGIN
            SET @sch = SUBSTRING(@Target, 9, 128);
            IF @sch NOT IN (N'pim', N'platform', N'pimdemo') THROW 51004, N'usp_ApplyAccess: not a product schema.', 1;
            IF @Permission = N'EXECUTE' THROW 51005, N'usp_ApplyAccess: EXECUTE on a whole schema is refused.', 1;
            IF SCHEMA_ID(@sch) IS NULL RETURN;   -- optional schema not present: nothing to grant
            SET @t = N'SCHEMA::' + QUOTENAME(@sch);
        END
        ELSE
        BEGIN
            SET @sch = PARSENAME(@Target, 2); SET @obj = PARSENAME(@Target, 1);
            IF @sch IS NULL OR @obj IS NULL OR PARSENAME(@Target, 3) IS NOT NULL
                THROW 51006, N'usp_ApplyAccess: the target must be schema.object or SCHEMA::schema.', 1;
            IF @sch NOT IN (N'pim', N'platform', N'pimdemo') THROW 51004, N'usp_ApplyAccess: not a product schema.', 1;
            IF @obj = N'usp_ApplyAccess' THROW 51007, N'usp_ApplyAccess: never granted through itself.', 1;
            IF OBJECT_ID(QUOTENAME(@sch) + N'.' + QUOTENAME(@obj)) IS NULL RETURN;   -- optional object not present
            SET @t = N'OBJECT::' + QUOTENAME(@sch) + N'.' + QUOTENAME(@obj);
        END
        IF @Action = N'grant' SET @s = N'GRANT ' + @Permission + N' ON ' + @t + N' TO ' + QUOTENAME(@Role) + N';';
        ELSE SET @s = N'REVOKE ' + @Permission + N' ON ' + @t + N' FROM ' + QUOTENAME(@Role) + N';';
        EXEC sys.sp_executesql @s;
        RETURN;
    END
    IF @Action = N'user'
    BEGIN
        IF @UserName IS NULL OR @AppId IS NULL OR LEN(@UserName) > 128 OR @UserName LIKE N'%[^A-Za-z0-9._@ -]%'
            THROW 51008, N'usp_ApplyAccess: a user needs a safe name and the application (client) id.', 1;
        SET @sid = CAST(@AppId AS VARBINARY(16));
        IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = @UserName AND (sid <> @sid OR type <> 'E'))
            THROW 51009, N'usp_ApplyAccess: another principal already has that name -- an admin must resolve it.', 1;
        IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = @UserName)
        BEGIN
            SET @s = N'CREATE USER ' + QUOTENAME(@UserName) + N' WITH SID = ' + CONVERT(NVARCHAR(40), @sid, 1) + N', TYPE = E;';
            EXEC sys.sp_executesql @s;
        END
        IF IS_ROLEMEMBER(@Role, @UserName) = 0
        BEGIN
            SET @s = N'ALTER ROLE ' + QUOTENAME(@Role) + N' ADD MEMBER ' + QUOTENAME(@UserName) + N';';
            EXEC sys.sp_executesql @s;
        END
        RETURN;
    END;
    THROW 51010, N'usp_ApplyAccess: unknown action (role, grant, revoke, user).', 1;
END
"@
}

function Get-PimSqlAccessOldNameText {
    <# PURE. OWN-PLACE-1: the name earlier releases call. It only calls the procedure in its own schema: no signature, so no right of its own. #>
    [CmdletBinding()] param()
    return @"
CREATE OR ALTER PROCEDURE [pim].[usp_ApplyAccess]
    @Action     NVARCHAR(10),
    @Role       SYSNAME = NULL,
    @Permission NVARCHAR(20) = NULL,
    @Target     NVARCHAR(300) = NULL,
    @UserName   SYSNAME = NULL,
    @AppId      UNIQUEIDENTIFIER = NULL,
    @What       NVARCHAR(10) = NULL
AS
BEGIN
    -- the name earlier releases call; the procedure itself is in the schema pimaccess
    SET NOCOUNT ON;
    EXEC [pimaccess].[usp_ApplyAccess] @Action = @Action, @Role = @Role, @Permission = @Permission, @Target = @Target, @UserName = @UserName, @AppId = @AppId, @What = @What;
END
"@
}

function Get-PimSqlAccessOwnPlaceSql {
    <#
      PURE. OWN-PLACE-1, the first of the admin batches: the schema of the two signed procedures (dbo's), the update job's role, and what that
      role may not do: change that schema or anything in it. The refusal has to stand on the schema
      itself, not on the procedures alone. Said again on every start; it takes nothing else away.
      Changing the schema is refused to everybody (public), as PIM's support schema does (Get-PimSupportJitRightsLines): dbo is not hit by it, and who
      runs these batches is dbo (the database job, and setup, through the server's administrator). Every other right that somebody has in the database
      stays as it is (NO-RIGHT-TAKEN-1); a trigger on the whole database is found by the look (dbTriggers).
      The refusal is about what stands in the schema. The two procedures name everything they use with its schema, nobody has EXECUTE on another thing
      there, and the look counts such a thing (ownOther) and stops the set-up.
    #>
    return (@(
        "IF SCHEMA_ID(N'pimaccess') IS NULL EXEC(N'CREATE SCHEMA [pimaccess] AUTHORIZATION [dbo];');"
        "IF DATABASE_PRINCIPAL_ID(N'pim_updater') IS NULL EXEC(N'CREATE ROLE [pim_updater] AUTHORIZATION [dbo];');"
        "EXEC(N'DENY ALTER ON SCHEMA::[pimaccess] TO [pim_updater];');"
        "EXEC(N'DENY ALTER ON SCHEMA::[pimaccess] TO [public];');"
    ) -join "`n")
}

function Get-PimSqlAccessSignedAsIsSql {
    <# PURE. A condition: that procedure in the own schema has exactly this release's text and is signed by the signer of that name, whose user is there. #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Text, [Parameter(Mandatory)][string]$SignerPrefix)
    return ("EXISTS (SELECT 1 FROM sys.sql_modules m WHERE m.object_id = OBJECT_ID(N'pimaccess.$Name') AND $(Get-PimSqlTextHashSql -Definition 'm.definition') = N'$(Get-PimSqlTextHash -Text $Text)') " +
            "AND EXISTS (SELECT 1 FROM sys.crypt_properties cp JOIN sys.certificates c ON c.thumbprint = cp.thumbprint WHERE cp.major_id = OBJECT_ID(N'pimaccess.$Name') AND c.name LIKE N'$($SignerPrefix.Replace('_', '[_]'))[_]%' AND DATABASE_PRINCIPAL_ID(c.name) IS NOT NULL)")
}

function Get-PimSqlAccessOldNameSql {
    <#
      PURE. The name in the schema pim, once the signed procedure stands in its own schema: written when its text is not this release's or it still
      has a signature (writing it takes the signature off), and then the signers of before this change go, when nothing is signed by them any more.
    #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Text, [Parameter(Mandatory)][string]$OldSignerPrefix)
    $like = "$($OldSignerPrefix.Replace('_', '[_]'))%"
    return @"
IF NOT EXISTS (SELECT 1 FROM sys.sql_modules m WHERE m.object_id = OBJECT_ID(N'pim.$Name') AND $(Get-PimSqlTextHashSql -Definition 'm.definition') = N'$(Get-PimSqlTextHash -Text $Text)')
   OR EXISTS (SELECT 1 FROM sys.crypt_properties cp WHERE cp.class = 1 AND cp.major_id = OBJECT_ID(N'pim.$Name'))
    EXEC sys.sp_executesql N'$($Text.Replace("'", "''"))';
DECLARE @old SYSNAME, @s NVARCHAR(MAX);
DECLARE oldc CURSOR LOCAL FAST_FORWARD FOR SELECT c.name FROM sys.certificates c WHERE c.name LIKE N'$like' AND NOT EXISTS (SELECT 1 FROM sys.crypt_properties cp WHERE cp.thumbprint = c.thumbprint);
OPEN oldc; FETCH NEXT FROM oldc INTO @old;
WHILE @@FETCH_STATUS = 0
BEGIN
    -- a role the procedure once made can belong to its signer: to dbo first
    SET @s = NULL;
    SELECT @s = STRING_AGG(CONVERT(NVARCHAR(MAX), N'ALTER AUTHORIZATION ON ROLE::' + QUOTENAME(r.name) + N' TO [dbo];'), N' ')
      FROM sys.database_principals r WHERE r.type = 'R' AND r.owning_principal_id = DATABASE_PRINCIPAL_ID(@old);
    IF @s IS NOT NULL EXEC sys.sp_executesql @s;
    IF DATABASE_PRINCIPAL_ID(@old) IS NOT NULL BEGIN SET @s = N'DROP USER ' + QUOTENAME(@old) + N';'; EXEC sys.sp_executesql @s; END
    SET @s = N'DROP CERTIFICATE ' + QUOTENAME(@old) + N';'; EXEC sys.sp_executesql @s;
    FETCH NEXT FROM oldc INTO @old;
END
CLOSE oldc; DEALLOCATE oldc;
"@
}

function ConvertTo-PimSqlAccessCall {
    <#
      PURE. A batch that calls one of the two procedures by its name in the schema pim, made to call the one in its own schema where that is there
      (asked in the same batch). So a call works before and after the database job has run.
    #>
    param([AllowEmptyString()][string]$Sql)
    $top = ''
    foreach ($x in @(@('usp_ApplyAccess', '@pimApply'), @('usp_AccessFacts', '@pimFacts'))) {
        if (-not $Sql.Contains("EXEC [pim].[$($x[0])]")) { continue }
        $Sql = $Sql.Replace("EXEC [pim].[$($x[0])]", "EXEC $($x[1])")
        $top += "DECLARE $($x[1]) NVARCHAR(100) = CASE WHEN OBJECT_ID(N'pimaccess.$($x[0])') IS NOT NULL THEN N'[pimaccess].[$($x[0])]' ELSE N'[pim].[$($x[0])]' END; "
    }
    return "$top$Sql"
}

function Get-PimSqlAccessKnownNamesSql {
    <#
      PURE. DATABASE-LOOK-1, the ONE answer to "which database users did PIM or its setup make", for every place that looks. Fills #known (name, sid;
      sid '' = by name):
        -UserNames        what this run makes or was told (the job's list of users, the update job's user)
        the names of this installation, from this run's environment and today's names (Get-PimSqlAccessInstallNameMap -NoRecord)
        the stored names  pim.Settings 'InstallNames'
        the support app   the name in PIM's own consent record
        the update job    the user it signs in with and those it signed in with before, by name AND SID (property on the schema pim)
        setup's mark      a user that Initialize-PimTenantStore.ps1 made (property on the user; before 3.1.124: its own default name)
    #>
    [CmdletBinding()] param([string[]]$UserNames = @())
    $all = [System.Collections.Generic.List[string]]::new()
    foreach ($n in @($UserNames)) { if ("$n".Trim()) { $all.Add("$n".Trim()) } }
    try { $map = Get-PimSqlAccessInstallNameMap -NoRecord; foreach ($k in @($map.Keys)) { foreach ($n in @($map[$k])) { if ("$n".Trim()) { $all.Add("$n".Trim()) } } } } catch { Write-Verbose "the names of this installation: $($_.Exception.Message)" }
    $v = (@("(N'')") + @($all | Sort-Object -Unique | ForEach-Object { "(N'$($_.Replace("'", "''"))')" })) -join ', '
    return @"
CREATE TABLE #known (name NVARCHAR(128) COLLATE DATABASE_DEFAULT, sid NVARCHAR(180) COLLATE DATABASE_DEFAULT);
INSERT INTO #known (name, sid) SELECT v.n, N'' FROM (VALUES $v) AS v(n);
DECLARE @known NVARCHAR(MAX);
IF OBJECT_ID(N'pim.Settings') IS NOT NULL SELECT @known = ValueJson FROM pim.Settings WHERE Name = N'InstallNames';
IF ISJSON(@known) = 1 INSERT INTO #known (name, sid) SELECT LEFT(j.value, 128), N'' FROM OPENJSON(@known) j WHERE j.type = 1;
IF OBJECT_ID(N'pimsupport.Consent') IS NOT NULL INSERT INTO #known (name, sid) SELECT UserName COLLATE DATABASE_DEFAULT, N'' FROM pimsupport.Consent WHERE Id = 1 UNION ALL SELECT p.name COLLATE DATABASE_DEFAULT, CONVERT(NVARCHAR(180), p.sid, 1) FROM pimsupport.Consent c JOIN sys.database_principals p ON p.sid = CAST(c.SupportAppId AS VARBINARY(16)) WHERE c.Id = 1;
SET @known = NULL;
SELECT @known = CONVERT(NVARCHAR(3700), value) FROM sys.extended_properties WHERE class = 3 AND major_id = SCHEMA_ID(N'pim') AND name = N'$(Get-PimSqlUpdaterUsersName)';
IF ISJSON(@known) = 1 INSERT INTO #known (name, sid) SELECT name, sid FROM OPENJSON(@known, N'`$.users') WITH (name NVARCHAR(128), sid NVARCHAR(180)) WHERE sid <> N'';
INSERT INTO #known (name, sid) SELECT p.name, CONVERT(NVARCHAR(180), p.sid, 1) FROM sys.database_principals p WHERE p.type NOT IN ('R', 'C') AND p.sid IS NOT NULL
   AND (p.name LIKE N'AutomateIT-Modern-%' OR EXISTS (SELECT 1 FROM sys.extended_properties e WHERE e.class = 4 AND e.major_id = p.principal_id AND e.name = N'$(Get-PimSqlSetupUserMarkName)'));
DELETE FROM #known WHERE ISNULL(name, N'') = N'';
"@
}

function Get-PimSqlSetupUserMarkName { <# PURE. LITERAL. The property on a database user that says: a setup script of PIM made it. #> return 'PIM_SetupUser' }

function Get-PimSqlStrongRoleList { <# PURE. LITERAL. The built-in roles that can change the whole database, as a list for SQL. #> return "N'db_owner', N'db_ddladmin', N'db_securityadmin', N'db_accessadmin'" }

function Get-PimSqlSetupUserMarkSql {
    <# PURE. ADMIN ONLY. Puts that property on one database user, once. #>
    param([Parameter(Mandatory)][string]$UserName)
    $n = $UserName.Replace("'", "''"); $m = Get-PimSqlSetupUserMarkName
    return "IF DATABASE_PRINCIPAL_ID(N'$n') IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sys.extended_properties WHERE class = 4 AND major_id = DATABASE_PRINCIPAL_ID(N'$n') AND name = N'$m') EXEC sys.sp_addextendedproperty @name = N'$m', @value = N'1', @level0type = N'USER', @level0name = N'$n';"
}

function Get-PimSqlSignedPlaceOtherSql {
    <# PURE. LITERAL. The condition on sys.objects for what stands in the schema of the signed procedures and is not one of the two as setup makes them. #>
    return "SCHEMA_NAME(schema_id) = N'pimaccess' AND NOT (type = 'P' AND name IN (N'usp_ApplyAccess', N'usp_AccessFacts') AND principal_id IS NULL)"
}

function Get-PimSqlAccessLookSql {
    <#
      PURE. DATABASE-LOOK-1: what the database set-up reads before its first change. Read only: it writes nothing and makes only its own
      temporary tables. One row of COUNTS, never a text, and in 'names' ([{ k; n }], for a member of a strong role also r = its strong roles 'a|b' and
      i = its SID, for who holds a right the rights 'a|b' and i; no i = a database role; at most 40) what the things PIM did not make are called: only for the
      customer's own page (Get-PimSqlDatabaseLookNotice), never for a log or a report. '...Other' = not made by PIM:
        signed / signedOther       procedures with a signature: PIM's are the two access procedures (either place, a text PIM shipped) and the
                                   support procedures, each by its own signer. Other = another signature in the schemas pim, pimaccess and pimsupport, a signature of
                                   one of PIM's signers on anything else, or one whose object or certificate is not known
        numbered                   procedures in those three schemas with more than one numbered version: PIM makes none
                                   (a signed or numbered procedure of the company's own in another schema, with its own certificate, is not counted and not named)
        dbTriggers                 triggers on the whole database: PIM makes none
        tableTriggers / ...Other   triggers on PIM's tables whose text PIM shipped (Get-PimSqlKnownTextHashes) / any other; ...Unread = no text
        strong / strongOther       members of db_owner, db_ddladmin, db_securityadmin, db_accessadmin: PIM's are dbo, the users PIM or its setup
                                   made (Get-PimSqlAccessKnownNamesSql, the names setup always uses, or a role of PIM) and the signers
        mayAlter                   users and roles that may change the two procedures (a role above, or a right on them or their schema)
        rightOther                 a right to change them, given to somebody who is not a signer of PIM
        ownOther                   the schema pimaccess belongs to somebody else, or something else stands in it
    #>
    [CmdletBinding()] param([string[]]$UserNames = @())
    $q = { param([string]$t) $t.Replace("'", "''") }
    $roles = (@(@((Get-PimSqlAccessCatalog).Keys) | ForEach-Object { "N'$_'" }) -join ', ')
    $signer = "c.name LIKE N'pim[_]access[_]signer%' OR c.name LIKE N'pimaccess[_]%signer%' OR c.name LIKE N'pim[_]facts[_]signer%' OR c.name LIKE N'pimsupport[_]signer%'"
    $signerG = $signer.Replace('c.name', 'g.name'); $signerP = $signer.Replace('c.name', 'p.name'); $signerX = $signer.Replace('c.name', 'x.cn')
    $places = "N'pim', N'pimaccess', N'pimsupport'"; $numbered = "sys.numbered_procedures WHERE ISNULL(OBJECT_SCHEMA_NAME(object_id) COLLATE DATABASE_DEFAULT, N'pim') IN ($places)"
    $sql = @"
SET NOCOUNT ON; SET LOCK_TIMEOUT 10000;
-- database-look-1
$(Get-PimSqlTextStateSql -Make)
$(Get-PimSqlTextStateSql)
$(Get-PimSqlAccessKnownNamesSql -UserNames $UserNames)
DECLARE @sees INT = CASE WHEN (ISNULL(IS_ROLEMEMBER(N'db_owner'), 0) = 1 OR USER_NAME() = N'dbo') AND HAS_PERMS_BY_NAME(NULL, N'DATABASE', N'VIEW DEFINITION') = 1 THEN 1 ELSE 0 END;
WITH sig AS (
    SELECT s.name COLLATE DATABASE_DEFAULT AS sn, o.name COLLATE DATABASE_DEFAULT AS n, c.name COLLATE DATABASE_DEFAULT AS cn, m.definition AS def
      FROM sys.crypt_properties cp LEFT JOIN sys.objects o ON o.object_id = cp.major_id LEFT JOIN sys.schemas s ON s.schema_id = o.schema_id
      LEFT JOIN sys.certificates c ON c.thumbprint = cp.thumbprint LEFT JOIN sys.sql_modules m ON m.object_id = cp.major_id WHERE cp.class = 1),
sigs AS (
    SELECT ISNULL(x.sn + N'.' + x.n, N'?') AS nm, CASE WHEN x.sn = N'pimsupport' AND x.n IN (N'usp_SupportGrant', N'usp_SupportRevoke', N'usp_SupportState', N'usp_SupportSqlVersion') AND x.cn LIKE N'pimsupport[_]signer%' THEN 1
                WHEN ((x.sn = N'pim' AND x.n = N'usp_ApplyAccess' AND x.cn LIKE N'pim[_]access[_]signer%') OR (x.sn = N'pim' AND x.n = N'usp_AccessFacts' AND x.cn LIKE N'pim[_]facts[_]signer%')
                   OR (x.sn = N'pimaccess' AND x.n = N'usp_ApplyAccess' AND x.cn LIKE N'pimaccess[_]signer%') OR (x.sn = N'pimaccess' AND x.n = N'usp_AccessFacts' AND x.cn LIKE N'pimaccess[_]facts[_]signer%'))
                 AND EXISTS (SELECT 1 FROM #hash k WHERE k.name = x.sn + N'.' + x.n AND k.h = $(Get-PimSqlTextHashSql -Definition 'x.def') COLLATE DATABASE_DEFAULT) THEN 1
                WHEN x.sn IS NULL OR x.n IS NULL OR x.cn IS NULL THEN 0 WHEN x.sn IN ($places) THEN 0 WHEN ($signerX) THEN 0 END AS ours
      FROM sig x),
mem AS (
    SELECT DISTINCT p.principal_id, CASE WHEN p.principal_id = 1 OR (p.type <> 'R' AND EXISTS (SELECT 1 FROM #known k WHERE k.name = p.name COLLATE DATABASE_DEFAULT AND (k.sid = N'' OR k.sid = CONVERT(NVARCHAR(180), p.sid, 1) COLLATE DATABASE_DEFAULT))) OR (p.type = 'C' AND ($signerP))
                 OR (p.type <> 'R' AND (p.name = N'invardia-support' OR p.name LIKE N'id-pim-%' OR p.name LIKE N'ca-pim-%' OR p.name LIKE N'caj-pim-%' OR p.name LIKE N'PIM4EntraPS-%'))
                 OR (p.type = 'R' AND p.name IN ($roles))
                 OR EXISTS (SELECT 1 FROM sys.database_role_members y JOIN sys.database_principals z ON z.principal_id = y.role_principal_id WHERE y.member_principal_id = p.principal_id AND z.name IN ($roles)) THEN 1 ELSE 0 END AS ours
      FROM sys.database_role_members m JOIN sys.database_principals r ON r.principal_id = m.role_principal_id JOIN sys.database_principals p ON p.principal_id = m.member_principal_id
     WHERE r.name IN ($(Get-PimSqlStrongRoleList))),
rgt AS (
    SELECT g.principal_id, CASE WHEN g.principal_id = 1 OR (g.type = 'C' AND ($signerG)) THEN 1 ELSE 0 END AS ours, CONVERT(NVARCHAR(400), p.permission_name COLLATE DATABASE_DEFAULT + N' on ' + CASE WHEN p.class = 3 THEN N'the schema ' + SCHEMA_NAME(p.major_id) COLLATE DATABASE_DEFAULT ELSE OBJECT_SCHEMA_NAME(p.major_id) COLLATE DATABASE_DEFAULT + N'.' + OBJECT_NAME(p.major_id) COLLATE DATABASE_DEFAULT END) AS t
      FROM sys.database_permissions p JOIN sys.database_principals g ON g.principal_id = p.grantee_principal_id
     WHERE p.state IN ('G', 'W') AND p.permission_name IN (N'ALTER', N'CONTROL', N'TAKE OWNERSHIP')
       AND ((p.class = 3 AND SCHEMA_NAME(p.major_id) IN (N'pim', N'pimaccess'))
         OR (p.class = 1 AND OBJECT_NAME(p.major_id) IN (N'usp_ApplyAccess', N'usp_AccessFacts') AND OBJECT_SCHEMA_NAME(p.major_id) IN (N'pim', N'pimaccess'))))
SELECT @sees AS sees,
    (SELECT COUNT(*) FROM sigs WHERE ours = 1) AS signed, (SELECT COUNT(*) FROM sigs WHERE ours = 0) AS signedOther,
    (SELECT COUNT(DISTINCT object_id) FROM $numbered) AS numbered,
    (SELECT COUNT(*) FROM sys.triggers WHERE parent_class = 0 AND is_ms_shipped = 0) AS dbTriggers,
    (SELECT COUNT(*) FROM #txt WHERE type IN (N'TR', N'TA') AND ok = 1) AS tableTriggers, (SELECT COUNT(*) FROM #txt WHERE type IN (N'TR', N'TA') AND ok = 0) AS tableTriggersOther,
    (SELECT COUNT(*) FROM #txt WHERE type IN (N'TR', N'TA') AND ok IS NULL) AS tableTriggersUnread,
    (SELECT COUNT(*) FROM mem WHERE ours = 1) AS strong, (SELECT COUNT(*) FROM mem WHERE ours = 0) AS strongOther,
    (SELECT COUNT(*) FROM (SELECT principal_id FROM mem UNION SELECT principal_id FROM rgt) z) AS mayAlter, (SELECT COUNT(DISTINCT principal_id) FROM rgt WHERE ours = 0) AS rightOther,
    (SELECT COUNT(*) FROM sys.schemas WHERE name = N'pimaccess' AND principal_id <> 1)
      + (SELECT COUNT(*) FROM sys.objects WHERE $(Get-PimSqlSignedPlaceOtherSql)) AS ownOther,
    (SELECT TOP 40 y.k, y.n, y.r, y.i FROM (
        SELECT N'signedOther' AS k, nm COLLATE DATABASE_DEFAULT AS n, CONVERT(NVARCHAR(400), NULL) AS r, CONVERT(NVARCHAR(180), NULL) AS i FROM sigs WHERE ours = 0
        UNION SELECT N'numbered', (OBJECT_SCHEMA_NAME(object_id) + N'.' + OBJECT_NAME(object_id)) COLLATE DATABASE_DEFAULT, NULL, NULL FROM $numbered
        UNION SELECT N'dbTriggers', name COLLATE DATABASE_DEFAULT, NULL, NULL FROM sys.triggers WHERE parent_class = 0 AND is_ms_shipped = 0
        UNION SELECT N'tableTriggersOther', (x.name + ISNULL(N' on the table ' + OBJECT_SCHEMA_NAME(t.parent_id) COLLATE DATABASE_DEFAULT + N'.' + OBJECT_NAME(t.parent_id) COLLATE DATABASE_DEFAULT, N'')) COLLATE DATABASE_DEFAULT, NULL, NULL FROM #txt x LEFT JOIN sys.triggers t ON t.object_id = x.id WHERE x.type IN (N'TR', N'TA') AND x.ok = 0
        UNION SELECT N'strongOther', p.name COLLATE DATABASE_DEFAULT, (SELECT STRING_AGG(CONVERT(NVARCHAR(400), r.name COLLATE DATABASE_DEFAULT), N'|') WITHIN GROUP (ORDER BY r.name) FROM sys.database_role_members m JOIN sys.database_principals r ON r.principal_id = m.role_principal_id
            WHERE m.member_principal_id = p.principal_id AND r.name IN ($(Get-PimSqlStrongRoleList))), CASE WHEN p.type <> 'R' THEN CONVERT(NVARCHAR(180), p.sid, 1) COLLATE DATABASE_DEFAULT END FROM mem JOIN sys.database_principals p ON p.principal_id = mem.principal_id WHERE mem.ours = 0
        UNION SELECT N'rightOther', p.name COLLATE DATABASE_DEFAULT, (SELECT STRING_AGG(x.t, N'|') WITHIN GROUP (ORDER BY x.t) FROM rgt x WHERE x.principal_id = p.principal_id), CASE WHEN p.type <> 'R' THEN CONVERT(NVARCHAR(180), p.sid, 1) COLLATE DATABASE_DEFAULT END
            FROM sys.database_principals p WHERE p.principal_id IN (SELECT principal_id FROM rgt WHERE ours = 0)
        UNION SELECT N'ownOther', (N'pimaccess.' + name) COLLATE DATABASE_DEFAULT, NULL, NULL FROM sys.objects WHERE $(Get-PimSqlSignedPlaceOtherSql)
      ) y ORDER BY y.k, y.n FOR JSON PATH) AS names;
"@
    return "EXEC sys.sp_executesql N'$(& $q $sql.Replace("`r`n", "`n"))';"   # its settings and its tables end with it
}

function Invoke-PimSqlAccessLook {
    <#
      DATABASE-LOOK-1. Runs Get-PimSqlAccessLookSql and judges it. Changes nothing, never throws. Returns { ok; goOn; read; reason; lines; counts; names; triggers }.
      ok only when everything was read and nothing is there that PIM did not make. goOn = nothing has to wait: everything was read, and at most database
      users, database roles and rights given by hand are there that PIM did not make; those are named and keep what they have. A trigger, a signature or a
      numbered version that is counted (Get-PimSqlAccessLookSql) or something in the schema of the signed procedures, or a look that was not made or did not see everything: goOn is false. The lines
      and the reason say how many, never who and never a text; names ({ k; n; r; i }) is for the customer's own page only. triggers = a trigger PIM did not make
      stands there, or that could not be read.
    #>
    [CmdletBinding()] param([AllowEmptyString()][string]$ConnectionString = '', [Parameter(Mandatory)][scriptblock]$Query, [string[]]$UserNames = @())
    $o = [ordered]@{ ok = $false; goOn = $false; read = $false; reason = ''; lines = @(); counts = [ordered]@{}; names = @(); triggers = $true }
    $n = [ordered]@{}
    try {
        $r = @(& $Query $ConnectionString (Get-PimSqlAccessLookSql -UserNames $UserNames))[0]
        if ($null -eq $r) { throw 'the database gave no answer' }
        foreach ($k in 'sees', 'signed', 'signedOther', 'numbered', 'dbTriggers', 'tableTriggers', 'tableTriggersOther', 'tableTriggersUnread', 'strong', 'strongOther', 'mayAlter', 'rightOther', 'ownOther') {
            $v = 0; if (-not [int]::TryParse("$($r.$k)", [ref]$v)) { throw "the answer has no figure for '$k'" }; $n[$k] = $v
        }
    } catch { $o.reason = "it could not be made ($((("$($_.Exception.Message)") -split "`n")[0]))"; $o.lines = @("database look: $($o.reason)"); return [pscustomobject]$o }
    foreach ($k in 'signedOther', 'numbered', 'dbTriggers', 'tableTriggersOther', 'strongOther', 'rightOther', 'ownOther') { $o.counts[$k] = $n[$k] }
    try { $o.names = @("$($r.names)" | ConvertFrom-Json | Where-Object { $_ -and "$($_.n)" } | ForEach-Object { $nm = [ordered]@{ k = "$($_.k)"; n = "$($_.n)" }; if ("$($_.r)") { $nm.r = "$($_.r)"; $nm.i = "$($_.i)" }; [pscustomobject]$nm }) } catch { $o.names = @() }
    $o.read = ($n.sees -eq 1 -and $n.tableTriggersUnread -eq 0)
    $o.triggers = (-not $o.read -or ($n.dbTriggers + $n.tableTriggersOther) -gt 0)
    $o.lines = @(
        "database look: signed procedures $($n.signed) ours, $($n.signedOther) not ours; numbered versions $($n.numbered); triggers on the database $($n.dbTriggers)"
        "database look: triggers on PIM's tables $($n.tableTriggers) ours, $($n.tableTriggersOther) not ours; members of the strong roles $($n.strong) ours, $($n.strongOther) not ours; $($n.mayAlter) may change the signed procedures")
    if (-not $o.read) { $o.reason = 'not everything could be read'; $o.lines += "database look: $($o.reason)"; return [pscustomobject]$o }
    $say = [ordered]@{ signedOther = 'signed procedure(s)'; numbered = 'procedure(s) with a numbered version'; dbTriggers = 'trigger(s) on the whole database'; tableTriggersOther = "trigger(s) on PIM's tables"
        ownOther = 'thing(s) in the schema of the signed procedures'; strongOther = 'member(s) of the strong database roles'; rightOther = 'right(s) to change the signed procedures' }
    $some = { param([string[]]$Keys) @(foreach ($k in $Keys) { if ($n[$k] -gt 0) { "$($n[$k]) $($say[$k])" } }) -join ', ' }
    $wait = & $some 'signedOther', 'numbered', 'dbTriggers', 'tableTriggersOther', 'ownOther'
    $pass = & $some 'strongOther', 'rightOther'
    $o.goOn = (-not $wait)
    if ($pass) { $o.reason = "PIM did not make: $pass. They keep what they have, and nothing waits for them"; $o.lines += "database look: $($o.reason)" }
    if ($wait) { $o.reason = "PIM did not make: $wait. Nothing is taken away; somebody has to look at it"; $o.lines += "database look: $($o.reason)" }
    if ($wait -or $pass) { return [pscustomobject]$o }
    $o.ok = $true
    return [pscustomobject]$o
}

function Open-PimSqlRecordWriter {
    <#
      DATABASE-LOOK-1. A connection of its own on which the database job, signed in as dbo, goes over to a user of this database with a small right and does
      not come back (WITH NO REVERT; the connection is never used again): the record is saved with the same right as when that part of PIM saves a
      setting itself. The user is one that is there: in PIM's web or engine role, or named by the caller; the ones without a strong
      role first. Before it is used it is read back who it is now, that it does not control the database or give roles, and that it may save a setting.
      Returns { ok; why; user; Get = { name }; Set = { name; json }; Close }. Not ok = nothing was written. Never throws.
    #>
    [CmdletBinding()] param([Parameter(Mandatory)][AllowEmptyString()][string]$ConnectionString, [string[]]$UserNames = @())
    $o = [ordered]@{ ok = $false; why = 'there is no user with a small right that may save a setting'; user = ''; Get = $null; Set = $null; Close = {} }
    $ask = { param($c0, $sql) $m = $c0.CreateCommand(); $m.CommandText = $sql; $m.CommandTimeout = 60; $rd = $m.ExecuteReader(); $rows = [System.Collections.Generic.List[object]]::new()
             try { while ($rd.Read()) { $h = [ordered]@{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $h[$rd.GetName($i)] = "$($rd.GetValue($i))" }; $rows.Add([pscustomobject]$h) } } finally { $rd.Close() }; $rows.ToArray() }
    $end = { param($c0) if ($c0) { try { $c0.GetType()::ClearPool($c0) } catch { Write-Verbose 'no pool to clear' }; try { $c0.Close() } catch { Write-Verbose 'closed already' } } }   # never back into a pool
    $csOwn = "$ConnectionString".TrimEnd(';') + ';Pooling=False'
    try {
        $in = (@(@($UserNames | Where-Object { "$_".Trim() } | ForEach-Object { "N'$("$_".Replace("'", "''"))'" }) + "N''") -join ', ')
        $c = $null; $names = @()
        try {
            $c = New-PimSqlConnection -ConnectionString $csOwn; $c.Open()
            $names = @(& $ask $c @"
SELECT TOP 5 p.name AS n FROM sys.database_principals p
 WHERE p.type IN ('E', 'S') AND p.principal_id > 4 AND (p.name IN ($in) OR EXISTS (SELECT 1 FROM sys.database_role_members m JOIN sys.database_principals r ON r.principal_id = m.role_principal_id WHERE m.member_principal_id = p.principal_id AND r.name IN (N'pim_web', N'pim_engine')))
 ORDER BY CASE WHEN EXISTS (SELECT 1 FROM sys.database_role_members m JOIN sys.database_principals r ON r.principal_id = m.role_principal_id WHERE m.member_principal_id = p.principal_id AND r.name IN (N'db_owner', N'db_ddladmin', N'db_securityadmin', N'db_accessadmin')) THEN 1 ELSE 0 END, p.principal_id;
"@ | ForEach-Object { "$($_.n)" })
        } finally { & $end $c }
        foreach ($n in $names) {
            $c = $null; $good = $false
            try {
                $c = New-PimSqlConnection -ConnectionString $csOwn; $c.Open()
                # a statement of its own, without parameters: with parameters it would end with that statement
                $m = $c.CreateCommand(); $m.CommandText = "EXECUTE AS USER = N'$($n.Replace("'", "''"))' WITH NO REVERT;"; [void]$m.ExecuteNonQuery()
                $r = @(& $ask $c "SELECT USER_NAME() AS u, HAS_PERMS_BY_NAME(NULL, N'DATABASE', N'CONTROL') AS ctl, HAS_PERMS_BY_NAME(NULL, N'DATABASE', N'ALTER ANY ROLE') AS rol, IS_ROLEMEMBER(N'db_owner') AS own, HAS_PERMS_BY_NAME(N'pim.Settings', N'OBJECT', N'SELECT') AS s, HAS_PERMS_BY_NAME(N'pim.Settings', N'OBJECT', N'INSERT') AS i, HAS_PERMS_BY_NAME(N'pim.Settings', N'OBJECT', N'UPDATE') AS w;")[0]
                $good = ("$($r.u)" -ceq $n -and "$($r.ctl)" -eq '0' -and "$($r.rol)" -eq '0' -and "$($r.own)" -eq '0' -and "$($r.s)" -eq '1' -and "$($r.i)" -eq '1' -and "$($r.w)" -eq '1')
            } catch { $o.why = "no user with a small right could be used ($((("$($_.Exception.Message)") -split "`n")[0]))" }
            if (-not $good) { & $end $c; continue }
            $o.ok = $true; $o.why = ''; $o.user = $n
            $o.Get = { param($name) $m = $c.CreateCommand(); $m.CommandText = 'SELECT ValueJson FROM pim.Settings WHERE Name = @n;'; [void]$m.Parameters.AddWithValue('@n', "$name"); $v = $m.ExecuteScalar(); if ($null -eq $v -or $v -is [DBNull]) { return $null }; return "$v" }.GetNewClosure()
            $o.Set = { param($name, $json) $st = Set-PimSqlSetting -ConnectionString $csOwn -Name "$name" -ValueJson "$json" -AsStatement; $m = $c.CreateCommand(); $m.CommandText = $st.sql
                       foreach ($k in $st.parameters.Keys) { [void]$m.Parameters.AddWithValue("@$k", $(if ($null -eq $st.parameters[$k]) { [DBNull]::Value } else { $st.parameters[$k] })) }; [void]$m.ExecuteNonQuery() }.GetNewClosure()
            $o.Close = { & $end $c }.GetNewClosure()
            break
        }
    } catch { $o.ok = $false; $o.why = "no user with a small right could be used ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    return [pscustomobject]$o
}

function Save-PimSqlDatabaseLook {
    <#
      DATABASE-LOOK-1. The database job keeps its look: { v; utc; ok; goOn; read; triggers; reason; held[]; counts; names[] }. -Held: the steps that waited for it, in plain
      words. Something waits for it = also ONE report a day to Invardia, with the counts and nothing else, or without them when not everything could be read (Register-PimAccessRefusalReport -Answer look).
      Everything went on (goOn: only users, roles or rights given by hand) = the record only, no report. Never throws;
      returns '' or why it was not kept. Seams: -Write, -Report.
      -SmallRight: a trigger PIM did not make stands there: both are written as a user with a small right, on a connection of their own
      (Open-PimSqlRecordWriter), or not at all: then only the log of the job says it, and the page keeps what it said before.
    #>
    [CmdletBinding()] param([Parameter(Mandatory)][AllowEmptyString()][string]$ConnectionString, [Parameter(Mandatory)][object]$Look, [string[]]$Held = @(), [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$Write = $null, [scriptblock]$Report = $null,
          [switch]$SmallRight, [string[]]$UserNames = @())
    $door = $null
    try {
        if ($SmallRight -and -not $Write) { $door = Open-PimSqlRecordWriter -ConnectionString $ConnectionString -UserNames $UserNames; if (-not $door.ok) { return "$($door.why). It stands in this log only" } }
        $doc = ConvertTo-Json -Compress -Depth 5 -InputObject ([ordered]@{ v = 1; utc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture); ok = [bool]$Look.ok; goOn = [bool]$Look.goOn; read = [bool]$Look.read; triggers = [bool]$Look.triggers
            reason = "$($Look.reason)"; held = @($Held | Where-Object { "$_" }); counts = $Look.counts; names = @($Look.names) })
        if ($Write) { & $Write $doc } elseif ($door) { & $door.Set (Get-PimSqlDatabaseLookName) $doc } else { Set-PimSqlSetting -ConnectionString $ConnectionString -Name (Get-PimSqlDatabaseLookName) -ValueJson $doc }
        if (-not $Look.ok -and -not $Look.goOn) {
            $send = $(if ([bool]$Look.read) { $Look.counts } else { $null })   # a look that saw only a part has no figures to send
            if ($Report) { & $Report $send }
            else {
                if (-not (Get-Command Register-PimTrustStaleReport -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-JobLanes.ps1') }
                $seam = @{}; if ($door) { $seam = @{ GetSetting = $door.Get; SetSetting = { param($n, $v) & $door.Set $n (ConvertTo-Json -InputObject $v -Depth 6 -Compress) }.GetNewClosure() } }
                $rp = Register-PimAccessRefusalReport -ConnectionString $ConnectionString -Answer 'look' -Counts $send @seam
                if (-not $rp.done) { return "the report was not made ($($rp.reason))" }
            }
        }
        return ''
    } catch { return ("$($_.Exception.Message)" -split "`n")[0] }
    finally { if ($door) { & $door.Close } }
}

function Get-PimSqlAccessOwnPlaceStateSql {
    <# PURE. OWN-PLACE-1, the read-back: is the schema dbo's, are the two refusals there, and has nothing in the schema pim a signature? One row. #>
    $no = { param([string]$where, [string]$who = 'pim_updater') "(SELECT COUNT(*) FROM sys.database_permissions p WHERE p.state = 'D' AND p.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'$who') AND $where)" }
    return "SELECT CASE WHEN EXISTS (SELECT 1 FROM sys.schemas WHERE name = N'pimaccess' AND principal_id = 1) THEN 1 ELSE 0 END AS placeOfDbo, " +
        "$(& $no "p.class = 3 AND p.major_id = SCHEMA_ID(N'pimaccess') AND p.permission_name = N'ALTER'") AS placeRefused, " +
        "$(& $no "p.class = 3 AND p.major_id = SCHEMA_ID(N'pimaccess') AND p.permission_name = N'ALTER'" 'public') AS placeRefusedAll, " +
        "(SELECT COUNT(*) FROM sys.crypt_properties cp WHERE cp.class = 1 AND cp.major_id = OBJECT_ID(N'pim.usp_ApplyAccess')) AS oldNameSigned;"
}

function Test-PimSqlAccessOwnPlaceState {
    <# PURE. Judge Get-PimSqlAccessOwnPlaceStateSql's row. No row = nothing is proven. Returns { ok; problems[] }. #>
    [CmdletBinding()] param([AllowNull()][object]$Row)
    if ($null -eq $Row) { return [pscustomobject]@{ ok = $false; problems = @('the read-back returned no row') } }
    $p = @(
        if ("$($Row.placeOfDbo)" -ne '1') { 'their schema is not there, or not dbo''s' }
        if ("$($Row.placeRefused)" -ne '1') { 'the update job is not refused to change their schema' }
        if ("$($Row.placeRefusedAll)" -ne '1') { 'not everybody is refused to change their schema' }
        if ("$($Row.oldNameSigned)" -ne '0') { 'the old name still has a signature' })
    return [pscustomobject]@{ ok = ($p.Count -eq 0); problems = $p }
}

function Get-PimSqlAccessAdminBatches {
    <#
      By an ADMIN (setup, the database job, or the Support-app cut-over). Idempotent: re-running changes nothing when the procedure in its own
      schema has this release's text and is signed. Batches, in order:
        1 the THREE product schemas pim / platform / pimdemo, dbo-owned (2.4.644: all of them, even empty -- the procedure can only ever grant
          on these three, so once they all exist at signing no product schema can come "later"), and OWN-PLACE-1: the schema pimaccess and
          what the update job's role may not do there (Get-PimSqlAccessOwnPlaceSql) -- before anything is made in it
        2 the procedure (only when missing, another text or not signed: what is signed next is always THIS text)
        3 sign it when unsigned: a NEW in-database certificate (EXPIRY 2099, random password generated inside SQL and
          never returned), a user from it with exactly the rights the procedure exercises, ADD SIGNATURE, then the
          private key REMOVED. Earlier signers of this name are dropped first. Then, on EVERY admin run (2.4.644
          TOP-UP), the CURRENT signer gets CONTROL on each product schema.
        4 the roles + EXECUTE on the procedure for the updater's role; then the name in the schema pim (Get-PimSqlAccessOldNameSql)
        5 -UpdaterUserName / -UpdaterAppId given: the updater's contained user, in pim_updater + db_ddladmin + db_owner
          (owner decision d4a324be: db_owner on PIM's own database replaces the standing SQL admin group membership)
    #>
    [CmdletBinding()]
    # -UpdaterNoDbOwner (NEW-INSTALL-UPDATER-ID-1, 3.1.97): the updater's user gets pim_updater + db_ddladmin and NOT db_owner -- a new
    # install. Not given = as before (d4a324be), so an existing install's admin run stays what it was. Never takes db_owner away.
    param([string]$UpdaterUserName = '', [string]$UpdaterAppId = '', [switch]$UpdaterNoDbOwner)
    $pfx = (Get-PimSqlAccessSignerPrefix)
    $text = (Get-PimSqlAccessProcedureText); $proc = $text.Replace("'", "''")
    $b = New-Object System.Collections.Generic.List[string]
    # 2.4.644 (live 2026-10-16, internal: pimdemo created AFTER run 1 signed -> 4 of 47 statements refused): every product
    # schema exists BEFORE the signing, so the signer gets CONTROL on all three (the cut-over too, which has no prerequisites).
    [void]$b.Add((Get-PimSqlStoreSchemaSql) + "`n" + (Get-PimSqlAccessOwnPlaceSql))
    [void]$b.Add(@"
IF NOT ($(Get-PimSqlAccessSignedAsIsSql -Name 'usp_ApplyAccess' -Text $text -SignerPrefix $pfx))
    EXEC sys.sp_executesql N'$proc';
"@)
    [void]$b.Add(@"
IF NOT EXISTS (SELECT 1 FROM sys.crypt_properties cp JOIN sys.certificates c ON c.thumbprint = cp.thumbprint
               WHERE cp.major_id = OBJECT_ID(N'pimaccess.usp_ApplyAccess') AND c.name LIKE N'$pfx%')
BEGIN
    DECLARE @old SYSNAME, @s NVARCHAR(MAX);
    DECLARE oldc CURSOR LOCAL FAST_FORWARD FOR SELECT name FROM sys.certificates WHERE name LIKE N'$pfx%';
    OPEN oldc; FETCH NEXT FROM oldc INTO @old;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        -- v2: a role the procedure created is owned by its signer -- hand it to dbo first, or the DROP USER fails.
        SET @s = NULL;
        SELECT @s = STRING_AGG(CONVERT(NVARCHAR(MAX), N'ALTER AUTHORIZATION ON ROLE::' + QUOTENAME(r.name) + N' TO [dbo];'), N' ')
          FROM sys.database_principals r WHERE r.type = 'R' AND r.owning_principal_id = DATABASE_PRINCIPAL_ID(@old);
        IF @s IS NOT NULL EXEC sys.sp_executesql @s;
        IF DATABASE_PRINCIPAL_ID(@old) IS NOT NULL BEGIN SET @s = N'DROP USER ' + QUOTENAME(@old) + N';'; EXEC sys.sp_executesql @s; END
        SET @s = N'DROP CERTIFICATE ' + QUOTENAME(@old) + N';'; EXEC sys.sp_executesql @s;
        FETCH NEXT FROM oldc INTO @old;
    END
    CLOSE oldc; DEALLOCATE oldc;
    DECLARE @cert SYSNAME = N'${pfx}_' + FORMAT(SYSUTCDATETIME(), 'yyyyMMddHHmmss');
    DECLARE @pw NVARCHAR(200) = CONVERT(NVARCHAR(36), NEWID()) + N'Pa1!' + CONVERT(NVARCHAR(36), NEWID());
    SET @s = N'CREATE CERTIFICATE ' + QUOTENAME(@cert) + N' ENCRYPTION BY PASSWORD = ' + QUOTENAME(@pw, '''')
           + N' WITH SUBJECT = ''PIM Manager access procedure signer'', EXPIRY_DATE = ''20991231'';';
    EXEC sys.sp_executesql @s;
    SET @s = N'CREATE USER ' + QUOTENAME(@cert) + N' FROM CERTIFICATE ' + QUOTENAME(@cert) + N';'; EXEC sys.sp_executesql @s;
    SET @s = N'GRANT CREATE ROLE, ALTER ANY ROLE, ALTER ANY USER, VIEW DEFINITION TO ' + QUOTENAME(@cert) + N';'; EXEC sys.sp_executesql @s;
    -- CONTROL on the product schemas follows in the top-up below (it runs for the current signer on every admin run, so a
    -- new signer gets it right after it is signed). Never on pimaccess: nobody gives a right there through the procedure.
    SET @s = N'ADD SIGNATURE TO [pimaccess].[usp_ApplyAccess] BY CERTIFICATE ' + QUOTENAME(@cert) + N' WITH PASSWORD = ' + QUOTENAME(@pw, '''') + N';';
    EXEC sys.sp_executesql @s;
    SET @s = N'ALTER CERTIFICATE ' + QUOTENAME(@cert) + N' REMOVE PRIVATE KEY;'; EXEC sys.sp_executesql @s;
END
-- 2.4.644 TOP-UP (PIM 100.156, live 2026-10-16: pimdemo was created AFTER run 1 signed the procedure, and 4 of 47 statements
-- were refused -- the signer held CONTROL only on the schemas that existed at signing). For the CURRENT signer, on EVERY
-- admin run (idempotent): CONTROL on each product schema. (Real SQL, test VM 2026-10-16: the five permissions at DATABASE scope, with
-- the grant option, do NOT let the signer grant on a schema -- "Cannot find the schema" -- so a schema-level right is the only one that
-- works, and batch 1 makes sure all three schemas exist before the signing.)
DECLARE @tsg SYSNAME, @ts NVARCHAR(MAX);
SELECT TOP 1 @tsg = c.name FROM sys.crypt_properties cp JOIN sys.certificates c ON c.thumbprint = cp.thumbprint
 WHERE cp.major_id = OBJECT_ID(N'pimaccess.usp_ApplyAccess') AND c.name LIKE N'$pfx%';
IF @tsg IS NOT NULL AND DATABASE_PRINCIPAL_ID(@tsg) IS NOT NULL
BEGIN
    SELECT @ts = STRING_AGG(CONVERT(NVARCHAR(MAX), N'GRANT CONTROL ON SCHEMA::' + QUOTENAME(name) + N' TO ' + QUOTENAME(@tsg) + N';'), N' ')
      FROM sys.schemas WHERE name IN (N'pim', N'platform', N'pimdemo');
    IF @ts IS NOT NULL EXEC sys.sp_executesql @ts;
END
"@)
    # v2: EVERY catalog role is created HERE, owned by dbo (the procedure cannot create a dbo-owned role). A role the
    # procedure created later is owned by its CALLER (a signature adds rights, not identity -- real SQL, VM 2026-10-15),
    # so every pim_* role not owned by dbo is handed to dbo here too.
    $roleLines = @(foreach ($r in (Get-PimSqlAccessCatalog).Keys) { "IF DATABASE_PRINCIPAL_ID(N'$r') IS NULL EXEC(N'CREATE ROLE [$r] AUTHORIZATION [dbo];');" })
    $ownLine = "DECLARE @own NVARCHAR(MAX); SELECT @own = STRING_AGG(CONVERT(NVARCHAR(MAX), N'ALTER AUTHORIZATION ON ROLE::' + QUOTENAME(name) + N' TO [dbo];'), N' ') FROM sys.database_principals WHERE type = 'R' AND is_fixed_role = 0 AND name LIKE N'pim[_]%' AND owning_principal_id <> 1; IF @own IS NOT NULL EXEC sys.sp_executesql @own;"
    [void]$b.Add((($roleLines -join "`n") + "`n" + $ownLine + "`n" + 'GRANT EXECUTE ON OBJECT::[pimaccess].[usp_ApplyAccess] TO [pim_updater];' + "`n" +
        (Get-PimSqlAccessOldNameSql -Name 'usp_ApplyAccess' -Text (Get-PimSqlAccessOldNameText) -OldSignerPrefix 'pim_access_signer') + "`n" + 'GRANT EXECUTE ON OBJECT::[pim].[usp_ApplyAccess] TO [pim_updater];'))
    if ("$UpdaterUserName" -and "$UpdaterAppId") {
        if ("$UpdaterUserName" -notmatch '^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,127}$') { throw "Get-PimSqlAccessAdminBatches: '$UpdaterUserName' is not a safe database user name." }
        $g = [guid]"$UpdaterAppId"
        $n = "$UpdaterUserName".Replace("'", "''"); $q = "[$("$UpdaterUserName".Replace(']', ']]'))]"
        $ownerLine = if ($UpdaterNoDbOwner) { '' } else { "`nIF IS_ROLEMEMBER('db_owner', N'$n') = 0 ALTER ROLE [db_owner] ADD MEMBER $q;" }
        [void]$b.Add(@"
EXEC [pimaccess].[usp_ApplyAccess] @Action = N'user', @Role = N'pim_updater', @UserName = N'$n', @AppId = '$g';
IF IS_ROLEMEMBER('db_ddladmin', N'$n') = 0 ALTER ROLE [db_ddladmin] ADD MEMBER $q;$ownerLine
"@)
    }
    return @($b.ToArray())
}

# ---- SCHEMA-OWNER-1 (3.1.109): PIM's OWN SCHEMAS BELONG TO dbo -------------------------------------------------------------------
# An install whose Manager made its own store (CREATE SCHEMA without an owner) has that database user as OWNER of the schema pim. The
# owner of a schema may alter every table in it and take back every refusal on it, whatever its role says. The step below hands PIM's
# own schemas (and PIM's own objects, roles and certificates) to dbo in ONE transaction: every right as it was, row by row, or nothing.
# Who runs it: Initialize-PimSqlStore (an updater that is db_owner, the admin database job) and Invoke-PimSqlAccessInstall. Anybody
# else gets one read and 'not-allowed'. It never fails its caller. docs REQUIREMENTS SCHEMA-OWNER-1.
function Get-PimSqlStoreSchemaSql {
    <# PURE. The store's own schemas, made as dbo's when they are not there. The database job runs it before it makes any user (SCHEMA-OWNER-1). #>
    return (@('pim', 'platform', 'pimdemo' | ForEach-Object { "IF SCHEMA_ID(N'$_') IS NULL EXEC(N'CREATE SCHEMA [$_] AUTHORIZATION [dbo];');" }) -join "`n")
}
function Get-PimSqlOwnedSchemas { <# PURE. LITERAL. The schemas PIM makes. #> return @('pim', 'platform', 'pimdemo', 'pimsupport', 'pimsupportread', 'pimaccess') }

function Get-PimSqlKnownObjects {
    <#
      PURE. LITERAL. Every object PIM made in its database, from the oldest customer version (2.4.274) to this one: '<kind> <schema>.<name>',
      kind U table, V view, P procedure, TR trigger, F function. What is not on it is REPORTED by the hand-over, and code that is not on it
      stops it. Names made at run time go by pattern (Get-PimSqlSchemaOwnerSql). A new table, view, procedure or trigger is added HERE
      (Test-PimSqlKnownObjects reads every CREATE in the shipped code and in the old releases' texts).
    #>
    $n = [System.Collections.Generic.List[string]]::new()
    foreach ($x in 'AccessGrant', 'AccessGrantHistory', 'ActiveAssignmentRows', 'ActiveAssignmentSnapshots', 'AuditEvents', 'Backups', 'CentralAdmins', 'ChangeAttribution', 'ChangeQueue', 'CommitApplied',
        'CommitJournal', 'ConfigBackupEntities', 'ConfigBackups', 'DirectoryLookupRequest', 'DirectoryPrincipal', 'ImpactActivations', 'LocalAdmins', 'LocalResources', 'ManagedKeys', 'Rows', 'Setting', 'SettingHistory',
        'Settings', 'SignedRequests', 'SignedTokenUse', 'SupportChangeRequests', 'SupportChangeUses', 'SupportQueryAudit', 'SupportQueryNonce', 'TenantCache', 'TenantRoleProjection') { $n.Add("U pim.$x") }
    foreach ($x in 'AuditEvents', 'Secrets', 'TenantApps', 'Tenants') { $n.Add("U platform.$x") }
    foreach ($x in 'Activity', 'Assignments', 'Meta', 'Principals', 'Tenants') { $n.Add("U pimdemo.$x") }
    foreach ($x in 'Consent', 'GrantMarker') { $n.Add("U pimsupport.$x") }
    foreach ($x in 'vw_AdminTenantTargets', 'vw_AsBuiltSettings', 'vw_PublishJobControl', 'vw_PublishJobLastRun', 'vw_WorkerGoverned', 'vw_WorkerSettings') { $n.Add("V pim.$x") }
    foreach ($x in 'SupportQueryAuditVisible', 'v_AccessMapCounts', 'v_AccessMapRows_export', 'v_Audit_export', 'v_AuditRecent', 'v_ChangeQueue_export', 'v_DefinitionCounts', 'v_EngineItemFailures', 'v_JobRunHistory',
        'v_JobRunHistory_export', 'v_OpenAlerts', 'v_PendingSummary', 'v_SchedulerState', 'v_SchemaVersion', 'v_SettingsSafe', 'v_UpdateFacts') { $n.Add("V pimsupportread.$x") }
    foreach ($x in 'usp_AccessFacts', 'usp_AccessGrantSet', 'usp_ApplyAccess', 'usp_AsBuiltUploadKey', 'usp_DatabaseStats', 'usp_RefreshStatistics', 'usp_SettingSet', 'usp_WorkerAuditAdd', 'usp_WorkerCacheSet', 'usp_WorkerSettingSet') { $n.Add("P pim.$x") }
    foreach ($x in 'usp_SupportGrant', 'usp_SupportRevoke', 'usp_SupportSqlVersion', 'usp_SupportState') { $n.Add("P pimsupport.$x") }
    $n.Add('P pimsupportread.usp_SupportQueryJournal')
    foreach ($x in 'usp_AccessFacts', 'usp_ApplyAccess') { $n.Add("P pimaccess.$x") }
    foreach ($x in 'TR_AuditEvents_AppendOnly', 'TR_CommitJournal_AppendOnly', 'TR_Setting_OneWriter', 'TR_SignedRequests_AppendOnly', 'TR_SupportChangeRequests_AppendOnly', 'TR_SupportChangeRequests_Received',
        'TR_SupportChangeUses_AppendOnly') { $n.Add("TR pim.$x") }
    return @($n.ToArray())
}

function Get-PimSqlKnownTextHashes {
    <#
      PURE. LITERAL. The SHA-256 of every text PIM's procedures, views and triggers ever had, from the oldest customer version (2.4.274) to
      this one: '<schema>.<name>' = hashes (Get-PimSqlTextHashSql says of what). Written from what SQL Server itself answers: a changed or
      new text makes Test-PimSqlKnownTextsRealSql red, and that suite prints the lines for this list.
    #>
    return @{
        #<known-texts>
        'pim.TR_AuditEvents_AppendOnly' = 'f1994c2237a1c8405fcf310d120eb015b803732bcfeb9549d32bcccd18988489', '644f781c200a448d91ee6b7ced2c4186d7920628cd4b9f2840c658c29af3e329'
        'pim.TR_CommitJournal_AppendOnly' = 'bd2457619353d366274691fdbd8cc32aa80076eab81714d170584205e628c898', '3a6b7c090bce7320dba5867313a95102fe382e62f2ba741bba7417b735514797'
        'pim.TR_Setting_OneWriter' = 'a1ded98d878853c93f758b9d5dbb8720c30c0a1a927750c8ffec5dcdd67d2c77'
        'pim.TR_SignedRequests_AppendOnly' = '84d82226dedce4f66dc5cf5d71f53298ff177d2c067d656b2c78700ce8fa6147', '164e6d59385d218ec544aba16733a874b79db2c89987a9a8c325b8735a1f17c6'
        'pim.TR_SupportChangeRequests_AppendOnly' = '00909dc30e7815dffbd01df7a3eaf0290f12fdc6918fbbf61da87adaaacff847'
        'pim.TR_SupportChangeRequests_Received' = '224158ffa0c008bbbb6c44543827a7c7559eb63a9a78cc1321a229e2f23695ba'
        'pim.TR_SupportChangeUses_AppendOnly' = 'd58821d82e76bbf5844ad51f08a97eaa7a7e7a4fb6c07a1429986b91585518a4'
        'pim.usp_AccessFacts' = '9dad57ce7fed640cfa0ede5069af3afa99f25b8ca73038ae5f22839022b809a8', 'b5e613924c366d68255eb07a65047ae65efe99e4c5b15eeebc75cb9c6f7f4a8c', 'a729bc8a4dffa92794a5ecc77de3916f5d9d8d52473f4f90a56b22278085bfbe'
        'pim.usp_AccessGrantSet' = '6e67e5d50db8bbcd71edcd5ebd28655c7bb0b24f355a951be8c77dbf7b91b7d5', 'dcff016397f3a9350f5ccf44743f4ea4122d4d098bbfa12e5b91669ad86d809c'
        'pim.usp_ApplyAccess' = 'a23911154a81d2c427dc25740ad24bf3d4a408555470efeef94891bc873dc3d8', 'cf66977dfcd0af9b4d0b87fb8a449b7f6b3b68baf63912c886d91cc5e5a3b8cb', '721a740ac08cd84bc776dc4ba890c1b5c9b1efe40e72d23a1cf6ce35077324ae'
        'pim.usp_AsBuiltUploadKey' = '58395aea4dc7ffcee01b69c7f34eee75cc35cebc0592f9e9aeb94c26e6f1190e'
        'pim.usp_DatabaseStats' = 'a74556964cc225e3698c8f2b9056b033d3c890c7eea9a7b346bcfcab8be49176'
        'pim.usp_RefreshStatistics' = '5d06849ab9a3767c4693dfdb19b9dbbc57b2d79cb3d77ff60b249571d2d26377'
        'pim.usp_SettingSet' = '983b88c06681ce199d3675e6cd9b76a8fd52423e2fb4eb7a69c30fbe10e52888'
        'pim.usp_WorkerAuditAdd' = '6d81d1fff0343f3948691a66bb7b0cda00669ad25ff2c25c9b474f11c6082eb9'
        'pim.usp_WorkerCacheSet' = '89fd58b5e51a5676687d9a912d01fb372a40d098d693593f20e7731dd8007e53'
        'pim.usp_WorkerSettingSet' = '0cb1b00fc18639866a28a635e793c1f4ded7c6d1ad574592b8f24ae48f6f82a9'
        'pim.vw_AdminTenantTargets' = 'fa312db115dc0ddc4b484cac222dbae9d9bd8baef7d27b6ddee5acffaeb1d7d6', 'a50709896f473806d2f3059c164118de24949e6df8969052a7b93dab0ac45c49', 'dc75481c66522034cf3a7a25d81eaecdeff56fa00ff92786083508372e0dd8b5'
        'pim.vw_AsBuiltSettings' = '8355474033af95fa7e17bd2486c4cbd184a504be8c6d0ad0c750fe0b99e718ec', '0a74cd17b1ae55caf1d03c23bc79062fdb12382a4eaa8e3890d113301edc72e4'
        'pim.vw_PublishJobControl' = '7e8a85620e4e3365ade8a8bae9037f910343ca1c8f19ee87163499274e5da90a', '44018dbaf34dda6d1c6f7b1b6e27ad7f70b5d465dd87ef3e7c4ead176f8b0b3e', '46f64ba4802c5c6cb7b111b1e8fdfc18ba59e04897963f839f93cd1e07115b18', 'e5b4ff77af1f0954aceb2be8bfc0b1d9d5a35f771e673f33b3504c56755fc436', '391235ca680f6bc5c6a55017ab2710337c1692898bc24adbab90b0a732bdab03'
        'pim.vw_PublishJobLastRun' = 'ff8cfd9fd88cbe605d32eae554cc20540d5607af8b3936875024669d852ad437'
        'pim.vw_WorkerGoverned' = '03ef4280189224bc36cbb1b7d4a4beca7c86e80352e8cfe424e7fd5a5479bbef'
        'pim.vw_WorkerSettings' = '64f2230729bd68569050d88546894a3cf6335cff52794d6197e55fe8b98ca22c'
        'pimaccess.usp_AccessFacts' = '77d85b39e2cfcf468c918040b32b5fd9d733b22b76dfcb9e358122a8f2e0a04d'
        'pimaccess.usp_ApplyAccess' = '3226e4ed75c69b21af36319347ad6964e92f139965df8fcd926e1f9fdae21209'
        'pimsupport.usp_SupportGrant' = '0db88463dbb9c2b6ee2c17d54ab580fdf07391ce3f669d2348c9c1d89d1e9a93', '6923fcee5d7695bcd30eb6a546c067a6599ed2430f28c2491c07cd472f3ffaf1', 'a2c4163d2851e3106219503fa58558e3e906321f039470a579ee144e1de67b05', 'ef83b4367f10df1dfde2405016827d81397ab7fe6683220ec877b8313dc5082b', '529fc57a5cb748f8b0a0d4c2179c206c16e06b69398d2918e2cc12b620edfed7'
        'pimsupport.usp_SupportRevoke' = '2311b05a3a7cc8ead8f787fd52ccb1528dcfe5c8b2ddb77c2859c67bce62a660', '98560d3b9edf15b83a2a4bc3f6c570ec4f63690c2186b38989b9072a2510c88f', 'd0df7c17f0b1b9abd8e71052ff26f0f71045b4460940fda7aee13c39a744ac3b', '3b8190469361489d8866b4488601593dffeb0ad03bb0eee5e6207b06a13214a7', '455e8116b47f581df1ad9e8a0f846b8952fd815237ada7aded6dc9b0f2e73d40', '6a2bee8f9e22a7bef2c0dd87dc9e52155f71b0aa24c39dec1c1ac65a281b5b64'
        'pimsupport.usp_SupportSqlVersion' = '7d3b01a046b88ade169faaa54bbe92989e64daeb7562884194c29c46a13f879d', '9e16b82c50ac49bfbbd694b8acdb74f4a963561d50de550cc984d5f6ab0aa1f0', 'ab3c12ae13a8b0ed18e687bc20a2cb207ccd9868ddcc67789b25732191350271', '024ef22097cd8ffb8e673041835bba1363fcf3df48890dfdca14b110afa15c08', '28a34771ba239d9655b8d7dffb18a60a40af46f54a7f784578c2c09785e09176'
        'pimsupport.usp_SupportState' = '5582738f2ef80bc4fd715769ddfa941468ae99661bdf08c8fa106de30ec3179c', '1de1919577681bde6af5b25ccdbd80187ae84c3f8c558ff1afb7e85faa58aa87', '30af6e090e9cbf63d1f5971c86975a47e58dd7d2244ae47f31e28d320e2e53e0', 'c48d10002f759e996efe098e26799aca330ef47302fbeb9c202c4171eb88fd3a', '9259aed0886593db344be1af160481a8851eb08bdc9a6b9392212fddaa7a3f0d', 'c22e8459cf1cb8ba0f38832feff03d0dc234550a317043d4a2f349f7758c5030', '61bb828fcf924ab3c71c74b93a5a7b28d1edbc6bc5d896c8419b19d26a6ff248', 'a4b206ae7ed8d67c590623e3945aaf41ec64d2035704b23d661b2b2599725909', '819920174afcd4020bd90cff5388f1c5ccfda0a5eb83ac9d8dc8d749441d26d7'
        'pimsupportread.SupportQueryAuditVisible' = '194d0ed1460befe4b5eeecc7d8fce73fcfa9828331942ceb6b2c21a502e54120'
        'pimsupportread.usp_SupportQueryJournal' = 'b1c1f3a0dba010191157182cee234f749a8ca93f7e0354838df8c7e79d4bc5bf'
        'pimsupportread.v_AccessMapCounts' = 'f9dddf959776483161fd78d2a45ebc34983b6fa991202280e703d7215a5a6acb'
        'pimsupportread.v_AccessMapRows_export' = '9dab2997b527d9e84b9f2105cc68871c5e6af497d8e7c373077e74d7f07e4ca9'
        'pimsupportread.v_Audit_export' = 'ffb0217b329d32fba2578ed8266b9864847e3b1728c010b4a7a2c744a3eabffb'
        'pimsupportread.v_AuditRecent' = '42eb2ecb79f84513d4ca7fd81683e9fe401798e8d09407aa58d5bc92a876d231'
        'pimsupportread.v_ChangeQueue_export' = 'ec5c4af08779bdc219c04469cc88c2aba28ff9870bce432b1678363349f98521'
        'pimsupportread.v_DefinitionCounts' = '4e0ef1f632436f47ee8a0e7524f467d0ab0d78affbcc1868b88fddb9b90d8b4d'
        'pimsupportread.v_EngineItemFailures' = 'b5a60694035d77951a3b487341e9f30005c3bf2ee4c5ad59572150eae7690703'
        'pimsupportread.v_JobRunHistory_export' = '7e61261c16f93d2b99894ffe8e97e04cb6a5825ed8baa6e68652f67a29d3fd26'
        'pimsupportread.v_JobRunHistory' = '6cf8887708d88e0ea4e041d6460d899ea0058002f5ace2f6fe09fd3544a19739'
        'pimsupportread.v_OpenAlerts' = 'dd81d9eb329734a795dd1eea1047a7a4676b6fb55bb6bd7a9070000ceacb8361'
        'pimsupportread.v_PendingSummary' = '4aedc812bf82bd5edf0ee080cc27196a73382379a8789f91ceea6f980c68d2b1'
        'pimsupportread.v_SchedulerState' = '266eca04de1449d1af0e11ac1a1887a190be786b4461ee432862b244ffb63b94'
        'pimsupportread.v_SchemaVersion' = 'b405ad8d7e3393c1f5548b30220c96ff9b4d87cbeddeacadec743677eb97cc20'
        'pimsupportread.v_SettingsSafe' = 'bb9c48abe5a35b91efbd8fb6f66357a388ab20575a5256a5682752c2e8d4112b'
        'pimsupportread.v_UpdateFacts' = '9e097aca8f8c26c98c98cd4285135a8664705fda24c528495869b0cfbe361c31'
        #</known-texts>
    }
}

function Get-PimSqlTextHashSql {
    <#
      PURE. A SQL expression: the hash of a module's text (-Definition, a column of sys.sql_modules). Only what cannot change its meaning is
      left out: a line end is LF, what stands before the first CREATE (SQL Server allows comments there), the spaces after it, white space at
      both ends -- and the reader's name in the support query's audit view, which is each install's own.
    #>
    param([Parameter(Mandatory)][string]$Definition)
    $lf = 'NCHAR(10)'; $d = "REPLACE($Definition, NCHAR(13) + $lf, $lf)"
    $t = "TRIM(N' ' + $lf FROM SUBSTRING($d, CHARINDEX(N'CREATE', $d) + 6, 1000000000))"
    $m = "N't.principal_name = N'''"; $a = "CHARINDEX($m, $t) + 21"
    $r = "CASE WHEN $t LIKE N'VIEW [[]pimsupportread].[[]SupportQueryAuditVisible]%' AND CHARINDEX($m, $t) > 0 AND CHARINDEX(N'''', $t, $a) > 0 THEN STUFF($t, $a, CHARINDEX(N'''', $t, $a) - ($a), N'?') ELSE $t END"
    return "LOWER(CONVERT(NVARCHAR(64), HASHBYTES('SHA2_256', CAST($r AS NVARCHAR(MAX))), 2))"
}

function Get-PimSqlProtectingTriggers {
    <# PURE. LITERAL. The triggers that protect a table, and the table each stands on. #>
    return [ordered]@{ 'TR_AuditEvents_AppendOnly' = 'AuditEvents'; 'TR_CommitJournal_AppendOnly' = 'CommitJournal'; 'TR_SupportChangeRequests_AppendOnly' = 'SupportChangeRequests'
        'TR_SupportChangeRequests_Received' = 'SupportChangeRequests'; 'TR_SupportChangeUses_AppendOnly' = 'SupportChangeUses'; 'TR_Setting_OneWriter' = 'Setting'; 'TR_SignedRequests_AppendOnly' = 'SignedRequests' }
}

function Get-PimSqlTextStateSql {
    <#
      PURE. Fills #txt (name, id, type, ok): every procedure, view, function and trigger in PIM's schemas, and whether its text is PIM's.
      ok = 1: its text is one PIM shipped, or it carries a VALID signature by one of PIM's signers whose private key is gone and that has a
      database user (only an administrator can make one). ok = 0: neither. ok = NULL: the text cannot be read. -Where: which schemas.
      -Make: the two tables it uses (once per batch).
      IS_OBJECTSIGNED: 1 = signed and valid, 0 = signed and not valid, NULL = not signed. Works in SQL Server and in Azure SQL Database
      (Test-PimAzureSqlNames: only names both have).
    #>
    param([string]$Where = '1 = 1', [switch]$Make)
    $in = (@(Get-PimSqlOwnedSchemas | ForEach-Object { "N'$_'" }) -join ', ')
    $h = Get-PimSqlKnownTextHashes
    $vals = (@(foreach ($k in ($h.Keys | Sort-Object)) { foreach ($x in @($h[$k])) { "(N'$k', N'$x')" } }) -join ', '); if (-not $vals) { $vals = "(N'', N'')" }
    if ($Make) {
        return "CREATE TABLE #txt (name NVARCHAR(300) COLLATE DATABASE_DEFAULT, id INT, type NVARCHAR(2) COLLATE DATABASE_DEFAULT, ok BIT NULL); " +
            "CREATE TABLE #hash (name NVARCHAR(300) COLLATE DATABASE_DEFAULT, h NVARCHAR(64) COLLATE DATABASE_DEFAULT); INSERT INTO #hash (name, h) SELECT v.n, v.h FROM (VALUES $vals) AS v(n, h);"
    }
    return @"
DELETE FROM #txt;
INSERT INTO #txt (name, id, type, ok)
SELECT x.name, x.id, x.type, CASE WHEN x.def IS NULL THEN NULL WHEN EXISTS (SELECT 1 FROM #hash k WHERE k.name = x.name AND k.h = $(Get-PimSqlTextHashSql -Definition 'x.def') COLLATE DATABASE_DEFAULT) THEN 1
         WHEN EXISTS (SELECT 1 FROM sys.certificates c
                       WHERE IS_OBJECTSIGNED('OBJECT', x.id, 'certificate', c.thumbprint) = 1 AND c.pvt_key_encryption_type = 'NA'
                         AND (c.name LIKE N'pim[_]access[_]signer%' OR c.name LIKE N'pimaccess[_]%signer%' OR c.name LIKE N'pim[_]facts[_]signer%' OR c.name LIKE N'pimsupport[_]signer%')
                         AND EXISTS (SELECT 1 FROM sys.database_principals u WHERE u.type = 'C' AND u.sid = c.sid)) THEN 1 ELSE 0 END
  FROM (SELECT s.name COLLATE DATABASE_DEFAULT + N'.' + o.name COLLATE DATABASE_DEFAULT AS name, o.object_id AS id, RTRIM(o.type) COLLATE DATABASE_DEFAULT AS type, m.definition AS def, s.schema_id
          FROM sys.objects o JOIN sys.schemas s ON s.schema_id = o.schema_id LEFT JOIN sys.sql_modules m ON m.object_id = o.object_id
         WHERE o.is_ms_shipped = 0 AND o.type IN ('P', 'V', 'TR', 'FN', 'IF', 'TF', 'PC', 'FS', 'FT', 'AF', 'TA') AND s.name IN ($in) AND NOT EXISTS (SELECT 1 FROM sys.tables l WHERE l.ledger_view_id = o.object_id)) x
 WHERE $Where;
"@
}

function Get-PimSqlHiddenFromMeSql {
    <#
      PURE. A SELECT, one row per refusal (n) that can hide code from the user that runs it. SQL Server leaves a hidden object out without a
      word, and HAS_PERMS_BY_NAME still says ALTER: measured, a small update job with VIEW DEFINITION refused on the schema read 0 of 16
      texts. PIM itself sets two of them: ALTER on its support access schema, refused to everybody, and on the schema of the two signed
      procedures, refused to the update job. They hide nothing PIM does not name (dbo owns both schemas), so they are left out here.
    #>
    $in = (@(Get-PimSqlOwnedSchemas | ForEach-Object { "N'$_'" }) -join ', ')
    return "SELECT DISTINCT N'refused on ' + CASE p.class WHEN 0 THEN N'the database' WHEN 3 THEN N'schema ' + ISNULL(SCHEMA_NAME(p.major_id), N'?') ELSE ISNULL(OBJECT_SCHEMA_NAME(p.major_id) + N'.' + OBJECT_NAME(p.major_id), N'an object') END AS n FROM sys.database_permissions p " +
        "WHERE p.state = 'D' AND p.permission_name IN (N'VIEW DEFINITION', N'ALTER', N'CONTROL') AND NOT (p.permission_name = N'ALTER' AND ISNULL(CASE p.class WHEN 3 THEN SCHEMA_NAME(p.major_id) WHEN 1 THEN OBJECT_SCHEMA_NAME(p.major_id) END, N'') IN (N'pimsupport', N'pimaccess')) AND (p.class IN (0, 1) OR (p.class = 3 AND ISNULL(SCHEMA_NAME(p.major_id), N'pim') IN ($in))) AND (p.grantee_principal_id = DATABASE_PRINCIPAL_ID() OR IS_ROLEMEMBER(USER_NAME(p.grantee_principal_id)) = 1)"
}

function Get-PimSqlRightsSeenName { <# PURE. LITERAL. The property on the schema pim that keeps the database job's answer about the rights. #> return 'PIM_DatabaseRights' }

function Get-PimSqlUpdaterUsersName { <# PURE. LITERAL. The property on the schema pim that keeps who the update job signs in as, and who it was before. #> return 'PIM_DatabaseUpdaters' }
function Get-PimSqlCodeInPlaceName { <# PURE. LITERAL. The property on the schema pim that keeps which of PIM's texts this release has in place. #> return 'PIM_DatabaseCode' }
function Get-PimSqlOldUpdaterYesName { <# PURE. LITERAL. pim.Settings: a SuperAdmin's yes to take the rights of ONE earlier user of the update job away. #> return 'OldUpdaterYes' }

function Get-PimSqlTextHash {
    <# PURE. What Get-PimSqlTextHashSql answers for the text SQL Server keeps of this batch; '' = there is no CREATE in it. #>
    param([AllowEmptyString()][string]$Text)
    $ws = [char[]]@(' ', "`n"); $t = "$Text".Replace("`r`n", "`n"); $i = $t.IndexOf('CREATE', [StringComparison]::OrdinalIgnoreCase); if ($i -lt 0) { return '' }
    $t = $t.Substring($i + 6).Trim($ws) -creplace '^OR ALTER', ''
    return (@([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::Unicode.GetBytes($t.Trim($ws))) | ForEach-Object { $_.ToString('x2') }) -join '')
}

function Get-PimSqlOwnTextHashes {
    <#
      PURE (reads PIM's own files). The hash of THIS release's text of PIM's procedures and triggers: { name; hash }. Only a text whose hash is
      also on the list of shipped texts is in it, so a text that is worked out wrongly here is left out, never compared. Views are not in it
      (they are written inside another batch).
    #>
    if ($script:PimSqlOwnTextHashes) { return $script:PimSqlOwnTextHashes }
    $known = Get-PimSqlKnownTextHashes; $mods = Get-PimSqlSchemaOwnerModules
    $script:PimSqlOwnTextHashes = @(foreach ($k in $mods.Keys) {
        if ($k -notlike 'pim.*') { continue }
        $h = Get-PimSqlTextHash -Text "$($mods[$k])"; if (-not $h) { continue }
        if (@($known[$k]) -contains $h) { [pscustomobject]@{ name = $k; hash = $h } }
    })
    return $script:PimSqlOwnTextHashes
}

function Get-PimSqlUpdaterUsersSql {
    <#
      PURE. UPDATER-TWO-USERS-1, a part of Get-PimSqlRightsCheckSql's batch. Who is the update job, and who was it before?
        #own      the record, a property on the schema pim (only who may ALTER that schema writes it): the current user of the update job, from
                  the update job's OWN sign-in, and the earlier ones. A new sign-in makes the one before it an earlier one.
        @curName  the current one; NULL = not known, and then everything is judged as if there was no record
        @left     the earlier ones that still have rights; @tell = the same, the first time only
      A record of before this version: an earlier one counts when it was there and PIM's own history has something the update job did under
      that name, before the current user was made. A name with another SID, or no longer in the role, counts for nothing.
      An earlier one is a finding AGAIN, on every run from then on (usedUtc, why), when the update job signs in with it again, or when one of
      PIM's texts that this release had in place is gone, off, older or not PIM's. Who did that is not in the database; the finding names
      every earlier user that could.
      KNOWN LIMITS: a view that is put back to an older text of PIM and a changed table are not seen here. Who may write the property can
      also change it.
    #>
    [CmdletBinding()] param()
    $q = { param([string]$t) $t.Replace("'", "''") }
    $pu = Get-PimSqlUpdaterUsersName; $pc = Get-PimSqlCodeInPlaceName
    $own = (@("(N'', N'')") + @(Get-PimSqlOwnTextHashes | ForEach-Object { "(N'$($_.name)', N'$($_.hash)')" })) -join ', '
    $utc = { param([string]$c) "DATEADD(MINUTE, -DATEPART(TZOFFSET, SYSDATETIMEOFFSET()), $c)" }
    # run apart: a database without the history, or with an older one, never stops the check
    $before = "INSERT INTO #own SELECT u.name, CONVERT(NVARCHAR(180), p.sid, 1), 0, N'', N'', N'', N'', N'', N'' FROM #upd u JOIN sys.database_principals p ON p.principal_id = u.id " +
        "CROSS JOIN (SELECT TOP 1 n.create_date AS made FROM #own c JOIN sys.database_principals n ON n.name COLLATE DATABASE_DEFAULT = c.name WHERE c.cur = 1) x " +
        "WHERE NOT EXISTS (SELECT 1 FROM #own o WHERE o.name = u.name) AND EXISTS (SELECT 1 FROM pim.AuditEvents a WHERE a.ActorSource = N'update' AND a.Actor = u.name AND a.Ts >= $(& $utc 'p.create_date') AND a.Ts < $(& $utc 'x.made'));"
    $keep = { param([string]$prop, [string]$var)
        "IF EXISTS (SELECT 1 FROM sys.extended_properties WHERE class = 3 AND major_id = SCHEMA_ID(N'pim') AND name = N'$prop') EXEC sys.sp_updateextendedproperty @name = N'$prop', @value = $var, @level0type = N'SCHEMA', @level0name = N'pim'; " +
        "ELSE EXEC sys.sp_addextendedproperty @name = N'$prop', @value = $var, @level0type = N'SCHEMA', @level0name = N'pim';" }
    return @"
DECLARE @own NVARCHAR(3700), @curName NVARCHAR(128), @code NVARCHAR(3700), @names NVARCHAR(3000), @back NVARCHAR(MAX), @left NVARCHAR(MAX), @tell NVARCHAR(MAX), @w NVARCHAR(MAX), @w1 NVARCHAR(3700), @noWrite BIT = 0,
        @me NVARCHAR(128) = USER_NAME(), @mySid NVARCHAR(180) = (SELECT CONVERT(NVARCHAR(180), sid, 1) FROM sys.database_principals WHERE principal_id = DATABASE_PRINCIPAL_ID());
CREATE TABLE #own (name NVARCHAR(128) COLLATE DATABASE_DEFAULT, sid NVARCHAR(180) COLLATE DATABASE_DEFAULT, cur BIT, sinceUtc NVARCHAR(30) COLLATE DATABASE_DEFAULT, lastUtc NVARCHAR(30) COLLATE DATABASE_DEFAULT, goneUtc NVARCHAR(30) COLLATE DATABASE_DEFAULT,
    usedUtc NVARCHAR(30) COLLATE DATABASE_DEFAULT, why NVARCHAR(500) COLLATE DATABASE_DEFAULT, toldUtc NVARCHAR(30) COLLATE DATABASE_DEFAULT);
CREATE TABLE #code (name NVARCHAR(300) COLLATE DATABASE_DEFAULT, own BIT);
BEGIN TRY
    SELECT @own = CONVERT(NVARCHAR(3700), value) FROM sys.extended_properties WHERE class = 3 AND major_id = SCHEMA_ID(N'pim') AND name = N'$pu';
    IF ISJSON(@own) = 1 INSERT INTO #own SELECT name, sid, cur, ISNULL(sinceUtc, N''), lastUtc, goneUtc, usedUtc, why, toldUtc FROM OPENJSON(@own, N'`$.users')
        WITH (name NVARCHAR(128), sid NVARCHAR(180), cur BIT, sinceUtc NVARCHAR(30), lastUtc NVARCHAR(30), goneUtc NVARCHAR(30), usedUtc NVARCHAR(30), why NVARCHAR(500), toldUtc NVARCHAR(30)) WHERE name <> N'' AND sid <> N'';
    IF @upd = 1 AND @mySid IS NOT NULL AND DATABASE_PRINCIPAL_ID() <> 1 AND ISNULL(IS_ROLEMEMBER(N'pim_updater'), 0) = 1
    BEGIN
        IF NOT EXISTS (SELECT 1 FROM #own WHERE name = @me AND sid = @mySid)
        BEGIN
            DELETE FROM #own WHERE name = @me;
            UPDATE #own SET cur = 0, goneUtc = @at WHERE cur = 1;
            INSERT INTO #own VALUES (@me, @mySid, 1, @at, @at, N'', N'', N'', N'');
        END;
        UPDATE #own SET lastUtc = @at WHERE name = @me;
        UPDATE #own SET usedUtc = @at, why = N'the update job signed in with it again' WHERE name = @me AND cur = 0;
    END
    ELSE IF @upd = 1 BEGIN DELETE FROM #own; SET @noWrite = 1; END;   -- it does not know itself: nothing in the record counts
    IF @full = 1
    BEGIN
        DELETE o FROM #own o WHERE NOT EXISTS (SELECT 1 FROM #upd u JOIN sys.database_principals p ON p.principal_id = u.id WHERE u.name = o.name AND CONVERT(NVARCHAR(180), p.sid, 1) = o.sid);
        IF OBJECT_ID(N'pim.AuditEvents') IS NOT NULL AND EXISTS (SELECT 1 FROM #own WHERE cur = 1) AND EXISTS (SELECT 1 FROM #upd u WHERE NOT EXISTS (SELECT 1 FROM #own o WHERE o.name = u.name))
        BEGIN BEGIN TRY EXEC sys.sp_executesql N'$(& $q $before)'; END TRY BEGIN CATCH IF XACT_STATE() <> 0 ROLLBACK TRANSACTION; END CATCH; END;
    END;
    SELECT @curName = name FROM #own WHERE cur = 1;
    IF @curName IS NULL BEGIN DELETE FROM #own; SET @noWrite = 1; END;
    -- PIM's texts that this release had in place: which of them is not so any more?
    INSERT INTO #code SELECT v.n, CASE WHEN $(Get-PimSqlTextHashSql -Definition 'm.definition') COLLATE DATABASE_DEFAULT = v.h THEN 1 ELSE 0 END FROM (VALUES $own) AS v(n, h) JOIN sys.sql_modules m ON m.object_id = OBJECT_ID(v.n) WHERE v.n <> N'' AND m.definition IS NOT NULL;
    SELECT @code = CONVERT(NVARCHAR(3700), value) FROM sys.extended_properties WHERE class = 3 AND major_id = SCHEMA_ID(N'pim') AND name = N'$pc';
    SET @names = CASE WHEN ISJSON(@code) = 1 AND @rel <> N'' AND JSON_VALUE(@code, N'`$.release') = @rel THEN ISNULL(JSON_VALUE(@code, N'`$.names'), N'') ELSE N'' END;
    SELECT @back = STRING_AGG(CONVERT(NVARCHAR(MAX), x.n), N', ') WITHIN GROUP (ORDER BY x.n) FROM (
        SELECT s.value COLLATE DATABASE_DEFAULT AS n FROM STRING_SPLIT(@names, N'|') s WHERE s.value <> N'' AND NOT EXISTS (SELECT 1 FROM #code c WHERE c.own = 1 AND c.name = s.value COLLATE DATABASE_DEFAULT)
           AND (EXISTS (SELECT 1 FROM #code c WHERE c.name = s.value COLLATE DATABASE_DEFAULT) OR NOT EXISTS (SELECT 1 FROM #bad WHERE t LIKE N'unread: %'))
        UNION SELECT SUBSTRING(t, 6, 300) FROM #bad WHERE t LIKE N'off: pim.%' AND CHARINDEX(N'|' + SUBSTRING(t, 6, 300) + N'|', @names) > 0
        UNION SELECT SUBSTRING(t, 10, 300) FROM #bad WHERE t LIKE N'changed: pim.%') x;
    IF @back IS NOT NULL UPDATE #own SET usedUtc = @at, why = N'PIM''s code in the database was changed after that (' + LEFT(@back, 300) + N')' WHERE cur = 0 AND usedUtc = N'';
    IF (@upd = 1 OR @full = 1) AND @rel <> N''
    BEGIN
        SELECT @w = N'|' + STRING_AGG(CONVERT(NVARCHAR(MAX), x.n), N'|') WITHIN GROUP (ORDER BY x.n) + N'|' FROM (SELECT name AS n FROM #code WHERE own = 1 UNION SELECT value COLLATE DATABASE_DEFAULT FROM STRING_SPLIT(@names, N'|') WHERE value <> N'') x;
        IF @w <> @names BEGIN SET @w1 = (SELECT 1 AS v, @rel AS release, @w AS names FOR JSON PATH, WITHOUT_ARRAY_WRAPPER); $(& $keep $pc '@w1') END;
    END;
    SELECT @left = (SELECT o.name, @curName AS now, CASE WHEN o.usedUtc <> N'' THEN o.why ELSE N'' END AS used,
            N'The database user ''' + o.name + N''' was the user of the update job before ''' + @curName + N'''. The update job does not use it any more' + CASE WHEN o.usedUtc = N'' THEN N', but it can still ' ELSE N'. After that: ' + o.why + N'. It can still ' END
            + CASE WHEN EXISTS (SELECT 1 FROM #str s WHERE s.name = o.name AND s.via = N'db_owner') THEN N'do everything in PIM Manager''s database' WHEN EXISTS (SELECT 1 FROM #str s WHERE s.name = o.name AND s.via = N'db_ddladmin') THEN N'change PIM Manager''s data, tables and code' ELSE N'change PIM Manager''s data' END
            + N'. PIM Manager takes no right away by itself. What to do: a SuperAdmin says yes under Jobs > Engine logs & errors, and only the rights of this user are taken away.' AS text
        FROM #own o WHERE o.cur = 0 ORDER BY o.name FOR JSON PATH);
    IF @upd = 1 OR @full = 1
    BEGIN
        SELECT @tell = (SELECT name FROM #own WHERE cur = 0 AND usedUtc = N'' AND toldUtc = N'' FOR JSON PATH);
        UPDATE #own SET toldUtc = @at WHERE cur = 0 AND usedUtc = N'' AND toldUtc = N'';
        SET @w = (SELECT 1 AS v, JSON_QUERY((SELECT name, sid, cur, sinceUtc, lastUtc, goneUtc, usedUtc, why, toldUtc FROM #own ORDER BY cur DESC, name FOR JSON PATH)) AS users FOR JSON PATH, WITHOUT_ARRAY_WRAPPER);
        IF LEN(@w) > 3700 THROW 51090, N'too many users of the update job to keep', 1;
        SET @w1 = @w;
        IF @noWrite = 0 AND @w1 <> ISNULL(@own, N'') BEGIN $(& $keep $pu '@w1') END;
    END;
END TRY
BEGIN CATCH
    -- not read or not kept: nothing in the record counts, everybody is judged as before
    IF XACT_STATE() <> 0 ROLLBACK TRANSACTION;
    DELETE FROM #own; SELECT @curName = NULL, @left = NULL, @tell = NULL;
END CATCH;
IF @curName IS NOT NULL SET @cur = ISNULL((SELECT MAX(id) FROM #upd WHERE name = @curName), CASE WHEN @curName = @me THEN DATABASE_PRINCIPAL_ID() END);
"@
}

function Get-PimSqlStoreRelease {
    <# The release of this copy of PIM (its VERSION file), '' when it cannot be read. #>
    try { return "$([IO.File]::ReadAllText((Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'VERSION')))".Trim() } catch { return '' }
}

function Get-PimSqlRightsCheckSql {
    <#
      PURE. SCHEMA-OWNER-1, a part of Get-PimSqlStoreCheckSql's batch: who can still get past the refusal on the access table? Into #bad:
        user:  a database user that can change PIM's database code (a built-in role, a right, ownership; also through a role), or that writes
               every table without being refused the access table; the one user that runs PIM Manager AND the update job (an old VM host)
              Also: a user that is in the roles of two parts where PIM itself never puts one user in both (PIM does: the pull job in
              pim_downlink and pim_engine, and the VM host above). Read by who sees every member
        right: a right on a schema of PIM or on the access table that is not on PIM's own list (Get-PimSqlAccessCatalog); INSERT, UPDATE,
               DELETE or EXECUTE on the whole database; EXECUTE on the procedure that writes the access table or the one that gives rights
        lacks: one of PIM's roles does not have a right that is on PIM's own list (-Lacks: Get-PimSqlAccessLacks, read through the signed
               procedure). A target that this installation does not have is no finding. The first step of an update run and the
               schema step give it back. -LacksUnread: the held rights could not be read
        refused: the stored names (-StoredNames: Get-PimSqlAccessStoredNames) put a user into a role, and that user is in another role of PIM.
               Invoke-PimSqlAccessConverge does not follow them; read by who sees every member, the small update job says the stored answer.
               -StoredNamesUnread: the settings table is there and could not be read
        waits: (update job) what it cannot see has not been read for this release
      Not reported: dbo, the CURRENT update job, the support session and the signers. The update job knows itself and leaves that for the
      database job (Get-PimSqlUpdaterUsersSql); without it: -UpdaterName, or the only member of pim_updater. An EARLIER user of the update
      job that PIM knows from its own record is no finding while it is not used any more. Anybody else in that role is reported on every run.
      WHO SEES WHAT (measured, Test-PimDatabaseRightsRealSql [M]): anybody sees the members of the built-in roles by name. A right given to
      somebody else and a member of PIM's own roles are left out without a word unless the reader is db_owner. So a reader that sees all of
      it answers itself, and one that is no update job leaves the answer, its time and release as a property on the schema pim: only who may
      ALTER that schema can write it. The small update job says what it sees itself and adds that answer. It counts only for the same
      release and only while it lists every member of a built-in role the update job sees; until then: waits.
      KNOWN LIMIT: somebody who has ALTER or CONTROL on the schema pim (and is in no built-in role) can write that answer again until the
      next run of the database job reads the rights itself.
    #>
    [CmdletBinding()] param([switch]$UpdateJob, [AllowEmptyString()][string]$Release = '', [AllowEmptyString()][string]$UpdaterName = '', [object[]]$Lacks = @(), [switch]$LacksUnread, [object[]]$StoredNames = @(), [switch]$StoredNamesUnread)
    $lk = (@("(N'', N'', N'', 0)") + @($Lacks | Where-Object { $_ } | ForEach-Object { "(N'$($_.role)', N'$($_.perm)', N'$($_.on)', $([int][bool]$_.onSeen))" })) -join ', '
    $sn = (@("(N'', N'')") + @($StoredNames | Where-Object { $_ } | ForEach-Object { "(N'$($_.role)', N'$("$($_.userName)".Replace("'", "''"))')" })) -join ', '
    $in = (@(Get-PimSqlOwnedSchemas | ForEach-Object { "N'$_'" }) -join ', '); $prop = Get-PimSqlRightsSeenName; $cur = "$UpdaterName".Replace("'", "''")
    $cat = Get-PimSqlAccessCatalog; $rel = "$Release".Replace("'", "''")
    $list = [System.Collections.Generic.List[string]]::new()
    foreach ($r in $cat.Keys) { foreach ($x in @($cat[$r])) { if ("$($x.on)" -like 'SCHEMA::*' -or "$($x.on)" -in 'pim.AccessGrant', 'pim.usp_AccessGrantSet', 'pim.usp_ApplyAccess') { $list.Add("(N'$r', N'$($x.perm)', N'$("$($x.on)" -replace '^SCHEMA::', 'schema ')')") } } }
    foreach ($s in @(Get-PimSqlOwnedSchemas)) { $list.Add("(N'pim_support_read', N'SELECT', N'schema $s')") }
    $roles = (@(@($cat.Keys) | ForEach-Object { "N'$_'" }) -join ', ')
    $strong = "N'db_owner', N'db_ddladmin', N'db_securityadmin'"
    return @"
DECLARE @full BIT = CASE WHEN ISNULL(IS_ROLEMEMBER(N'db_owner'), 0) = 1 OR USER_NAME() = N'dbo' THEN 1 ELSE 0 END, @upd BIT = $(if ($UpdateJob) { 1 } else { 0 }), @rel NVARCHAR(60) = N'$rel', @seen NVARCHAR(3700), @members NVARCHAR(3700), @updaters NVARCHAR(3700), @r NVARCHAR(MAX), @cur INT;
CREATE TABLE #str (id INT, name NVARCHAR(128) COLLATE DATABASE_DEFAULT, via NVARCHAR(400) COLLATE DATABASE_DEFAULT, direct BIT, may BIT);
WITH up AS (
    SELECT m.member_principal_id AS id, CONVERT(NVARCHAR(400), USER_NAME(m.role_principal_id)) AS via, 1 AS direct FROM sys.database_role_members m WHERE USER_NAME(m.role_principal_id) IN ($strong)
    UNION ALL SELECT m.member_principal_id, CONVERT(NVARCHAR(400), up.via + N' through the role ' + USER_NAME(m.role_principal_id)), 0 FROM sys.database_role_members m JOIN up ON up.id = m.role_principal_id WHERE LEN(up.via) < 250)
INSERT INTO #str SELECT id, ISNULL(USER_NAME(id), N'user ' + CONVERT(NVARCHAR(12), id)), via, direct, 0 FROM up WHERE id <> 1;
-- the current update job: this one, else the one of that name, else its role's only member (NULL = not known)
CREATE TABLE #upd (id INT, name NVARCHAR(128) COLLATE DATABASE_DEFAULT);
INSERT INTO #upd SELECT member_principal_id, USER_NAME(member_principal_id) FROM sys.database_role_members WHERE USER_NAME(role_principal_id) = N'pim_updater';
SET @cur = CASE WHEN @upd = 1 OR @full = 0 THEN DATABASE_PRINCIPAL_ID() ELSE COALESCE((SELECT principal_id FROM sys.database_principals WHERE name = N'$cur' AND type <> 'R'), (SELECT MAX(id) FROM #upd HAVING COUNT(*) = 1)) END;
$(Get-PimSqlUpdaterUsersSql)
-- who may: that one, the support session, the signers
CREATE TABLE #may (id INT PRIMARY KEY);
INSERT INTO #may SELECT p.principal_id FROM sys.database_principals p WHERE p.principal_id = 1 OR p.name = N'pim_updater' OR (p.name = N'invardia-support' AND p.type <> 'R')
    OR (p.type = 'C' AND (p.name LIKE N'pim[_]access[_]signer%' OR p.name LIKE N'pimaccess[_]%signer%' OR p.name LIKE N'pim[_]facts[_]signer%' OR p.name LIKE N'pimsupport[_]signer%'))
    OR p.principal_id = @cur;
UPDATE #str SET may = 1 WHERE id IN (SELECT id FROM #may) OR ((name = N'invardia-support' OR name LIKE N'pimsupport[_]signer%') AND NOT EXISTS (SELECT 1 FROM sys.database_principals p WHERE p.principal_id = #str.id AND p.type = 'R'));
UPDATE #str SET may = 1 WHERE name = @curName;
-- an earlier user of the update job: only for the roles PIM itself gave it, and only while it is not used any more
UPDATE s SET may = 1 FROM #str s JOIN #own o ON o.name = s.name WHERE o.cur = 0 AND o.usedUtc = N'' AND s.direct = 1 AND s.via IN (N'db_owner', N'db_ddladmin');
INSERT INTO #bad SELECT 1, N'user: ' + name + N' was the user of the update job before, and ' + why + N' (' + usedUtc + N')' FROM #own WHERE cur = 0 AND usedUtc <> N'';
INSERT INTO #bad SELECT DISTINCT 1, N'user: ' + name + N' can change PIM''s database code (' + via + N')' FROM #str WHERE may = 0 AND direct = 1;
INSERT INTO #bad SELECT DISTINCT 1, N'user: ' + USER_NAME(m.member_principal_id) + N' runs PIM Manager and the update job (one database user), so it can change PIM''s database code'
  FROM sys.database_role_members m WHERE USER_NAME(m.role_principal_id) = N'pim_updater'
   AND EXISTS (SELECT 1 FROM sys.database_role_members x WHERE x.member_principal_id = m.member_principal_id AND USER_NAME(x.role_principal_id) IN (N'pim_web', N'pim_engine'));
SELECT @members = N'|' + ISNULL(STRING_AGG(CONVERT(NVARCHAR(MAX), name), N'|') WITHIN GROUP (ORDER BY name), N'') + N'|' FROM (SELECT DISTINCT name FROM #str WHERE direct = 1 AND name <> N'invardia-support' AND name NOT LIKE N'pimsupport[_]signer%') x;
IF @full = 1 INSERT INTO #bad SELECT 1, N'user: ' + name + CASE WHEN @cur IS NULL THEN N' is one of several users in the update job''s role' ELSE N' is not the current user of the update job, and still in its role' END FROM #upd WHERE id <> ISNULL(@cur, -1) AND NOT EXISTS (SELECT 1 FROM #own o WHERE o.cur = 0 AND o.usedUtc = N'' AND o.name = #upd.name);
INSERT INTO #bad SELECT 3, N'lacks: ' + v.r + N' has no ' + v.p + N' on ' + REPLACE(v.t, N'SCHEMA::', N'schema ') FROM (VALUES $lk) AS v(r, p, t, ts)
 WHERE v.r <> N''
   AND (v.ts = 1 OR CASE WHEN v.t LIKE N'SCHEMA::%' THEN SCHEMA_ID(SUBSTRING(v.t, 9, 128)) ELSE OBJECT_ID(v.t) END IS NOT NULL);
IF $(if ($LacksUnread) { 1 } else { 0 }) = 1 INSERT INTO #bad SELECT 5, N'unread: the rights of PIM''s own roles';
IF $(if ($StoredNamesUnread) { 1 } else { 0 }) = 1 INSERT INTO #bad SELECT 5, N'unread: the stored names in pim.Settings';
IF @full = 1
BEGIN
    CREATE TABLE #rgt (t NVARCHAR(700) COLLATE DATABASE_DEFAULT);
    INSERT INTO #rgt SELECT DISTINCT N'user: ' + name + N' can change PIM''s database code (' + via + N')' FROM #str WHERE may = 0 AND direct = 0;
    INSERT INTO #rgt SELECT DISTINCT N'user: ' + USER_NAME(m.member_principal_id) + N' writes every table and is not refused the access table (db_datawriter)' FROM sys.database_role_members m
     WHERE USER_NAME(m.role_principal_id) = N'db_datawriter' AND m.member_principal_id NOT IN (SELECT id FROM #may) AND m.member_principal_id NOT IN (SELECT id FROM #str)
       AND NOT EXISTS (SELECT 1 FROM sys.database_role_members x WHERE x.member_principal_id = m.member_principal_id AND USER_NAME(x.role_principal_id) IN (N'pim_web', N'pim_engine', N'pim_updater', N'pim_hybrid'));
    INSERT INTO #rgt SELECT DISTINCT N'refused: ' + p.name + N' is in ' + x.l + N', the stored names say ' + v.r FROM (VALUES $sn) AS v(r, u)
      JOIN sys.database_principals p ON p.name = v.u AND p.type <> 'R'
     CROSS APPLY (SELECT STRING_AGG(CONVERT(NVARCHAR(400), USER_NAME(m.role_principal_id)), N', ') WITHIN GROUP (ORDER BY USER_NAME(m.role_principal_id)) AS l FROM sys.database_role_members m
                   WHERE m.member_principal_id = p.principal_id AND USER_NAME(m.role_principal_id) LIKE N'pim[_]%') x
     WHERE x.l IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sys.database_role_members m WHERE m.member_principal_id = p.principal_id AND USER_NAME(m.role_principal_id) = v.r);
    INSERT INTO #rgt SELECT N'user: ' + USER_NAME(x.id) + N' is in ' + x.l FROM (
        SELECT m.member_principal_id AS id, COUNT(*) AS n, STRING_AGG(CONVERT(NVARCHAR(400), r.name), N' and in ') WITHIN GROUP (ORDER BY r.name) AS l,
               SUM(CASE WHEN r.name IN (N'pim_web', N'pim_engine', N'pim_updater') THEN 0 ELSE 1 END) AS others, MAX(CASE WHEN r.name = N'pim_updater' THEN 1 ELSE 0 END) AS upd,
               SUM(CASE WHEN r.name IN (N'pim_downlink', N'pim_engine') THEN 1 ELSE 0 END) AS pull
          FROM sys.database_role_members m JOIN sys.database_principals r ON r.principal_id = m.role_principal_id WHERE r.name IN ($roles) GROUP BY m.member_principal_id) x
     WHERE x.n > 1 AND NOT (x.n = 2 AND x.pull = 2) AND NOT (x.upd = 1 AND x.others = 0);
    CREATE TABLE #prm (gee INT, perm NVARCHAR(128) COLLATE DATABASE_DEFAULT, st NVARCHAR(1) COLLATE DATABASE_DEFAULT, target NVARCHAR(400) COLLATE DATABASE_DEFAULT, strong BIT, listed BIT);
    INSERT INTO #prm
    SELECT p.grantee_principal_id, p.permission_name, p.state, x.target,
           CASE WHEN p.permission_name IN (N'CONTROL', N'ALTER', N'TAKE OWNERSHIP') OR (p.class = 0 AND p.permission_name LIKE N'ALTER ANY%') OR (p.class = 4 AND p.permission_name = N'IMPERSONATE') THEN 1 ELSE 0 END,
           CASE WHEN p.class = 3 OR (p.class = 1 AND OBJECT_SCHEMA_NAME(p.major_id) = N'pim' AND OBJECT_NAME(p.major_id) IN (N'AccessGrant', N'AccessGrantHistory'))
             OR (p.class = 0 AND p.permission_name IN (N'INSERT', N'UPDATE', N'DELETE', N'EXECUTE'))
             OR (p.class = 1 AND p.permission_name = N'EXECUTE' AND OBJECT_SCHEMA_NAME(p.major_id) = N'pim' AND OBJECT_NAME(p.major_id) IN (N'usp_AccessGrantSet', N'usp_ApplyAccess'))
             OR (p.class = 1 AND p.permission_name = N'EXECUTE' AND OBJECT_SCHEMA_NAME(p.major_id) = N'pimaccess' AND OBJECT_NAME(p.major_id) = N'usp_ApplyAccess') THEN 1 ELSE 0 END
      FROM sys.database_permissions p
     CROSS APPLY (SELECT CASE p.class WHEN 0 THEN N'the database' WHEN 1 THEN OBJECT_SCHEMA_NAME(p.major_id) + N'.' + OBJECT_NAME(p.major_id) WHEN 3 THEN N'schema ' + SCHEMA_NAME(p.major_id) WHEN 4 THEN N'user ' + USER_NAME(p.major_id) END COLLATE DATABASE_DEFAULT AS target) x
     WHERE p.state IN ('G', 'W') AND p.grantee_principal_id NOT IN (SELECT id FROM #may) AND x.target IS NOT NULL
       AND (p.class = 0 OR (p.class = 3 AND SCHEMA_NAME(p.major_id) IN ($in)) OR (p.class = 1 AND OBJECT_SCHEMA_NAME(p.major_id) IN ($in))
            OR (p.class = 4 AND (p.major_id IN (SELECT id FROM #may) OR p.major_id IN (SELECT id FROM #str) OR EXISTS (SELECT 1 FROM sys.database_principals t WHERE t.principal_id = p.major_id AND t.type = 'R'))));
    INSERT INTO #rgt SELECT DISTINCT N'user: ' + USER_NAME(gee) + N' can change PIM''s database code (' + perm + N' on ' + target + N')' FROM #prm WHERE strong = 1;
    INSERT INTO #rgt SELECT DISTINCT N'right: ' + USER_NAME(gee) + N' has ' + perm + N' on ' + target + CASE st WHEN N'W' THEN N' and may give it on' ELSE N'' END FROM #prm
     WHERE strong = 0 AND listed = 1 AND NOT (st = N'G' AND EXISTS (SELECT 1 FROM (VALUES $($list -join ', ')) AS v(g, p, t) WHERE v.g = USER_NAME(gee) COLLATE DATABASE_DEFAULT AND v.p = perm AND v.t = target));
    -- an owner: while a schema is not dbo's yet, 'owner' says it and the hand-over puts it right
    IF NOT EXISTS (SELECT 1 FROM #bad WHERE t LIKE N'owner: %')
        INSERT INTO #rgt SELECT DISTINCT N'user: ' + USER_NAME(o.id) + N' can change PIM''s database code (owns ' + o.n + N')' FROM (
            SELECT principal_id AS id, SCHEMA_NAME(schema_id) + N'.' + name AS n FROM sys.objects WHERE principal_id IS NOT NULL AND parent_object_id = 0 AND SCHEMA_NAME(schema_id) IN ($in) AND type IN ('P', 'V', 'FN', 'IF', 'TF', 'U')
            UNION ALL SELECT owning_principal_id, N'role ' + name FROM sys.database_principals WHERE type = 'R' AND is_fixed_role = 0 AND name IN ($roles)) o WHERE o.id NOT IN (SELECT id FROM #may);
    INSERT INTO #bad SELECT 2, t FROM #rgt;
    IF @upd = 0
    BEGIN TRY
        SELECT @r = ISNULL(STRING_AGG(CONVERT(NVARCHAR(MAX), t), N'; ') WITHIN GROUP (ORDER BY t), N'') FROM #rgt;
        IF LEN(@r) > 1500 SET @r = LEFT(@r, 1499 - CHARINDEX(N' ;', REVERSE(LEFT(@r, 1500)))) + N'; user: and more, all of them are in the log of the database job';   -- whole findings only
        SELECT @updaters = N'|' + ISNULL(STRING_AGG(CONVERT(NVARCHAR(MAX), name), N'|') WITHIN GROUP (ORDER BY name), N'') + N'|' FROM #upd;
        SET @seen = (SELECT 1 AS v, @rel AS release, @at AS atUtc, LEFT(@members, 700) AS members, LEFT(@updaters, 500) AS updaters, @r AS problems FOR JSON PATH, WITHOUT_ARRAY_WRAPPER);
        IF EXISTS (SELECT 1 FROM sys.extended_properties WHERE class = 3 AND major_id = SCHEMA_ID(N'pim') AND name = N'$prop')
            EXEC sys.sp_updateextendedproperty @name = N'$prop', @value = @seen, @level0type = N'SCHEMA', @level0name = N'pim';
        ELSE EXEC sys.sp_addextendedproperty @name = N'$prop', @value = @seen, @level0type = N'SCHEMA', @level0name = N'pim';
    END TRY
    BEGIN CATCH IF XACT_STATE() <> 0 ROLLBACK TRANSACTION; END CATCH;
    SET @seen = NULL;
END
ELSE
BEGIN
    SELECT @seen = CONVERT(NVARCHAR(3700), value) FROM sys.extended_properties WHERE class = 3 AND major_id = SCHEMA_ID(N'pim') AND name = N'$prop';
    IF ISNULL(ISJSON(@seen), 0) <> 1 SET @seen = NULL;
    -- one line per finding: together they are longer than a line may be
    INSERT INTO #bad SELECT 2, LEFT(value, 600) + N' (as the database job read it at ' + ISNULL(LEFT(JSON_VALUE(@seen, N'`$.atUtc'), 30), N'?') + N')' FROM STRING_SPLIT(REPLACE(ISNULL(JSON_VALUE(@seen, N'`$.problems'), N''), N'; ', NCHAR(1)), NCHAR(1)) WHERE value <> N'';
    -- who else is in the update job's own role: only this one knows which of them it is
    INSERT INTO #bad SELECT 1, N'user: ' + value + N' is not the current user of the update job, and still in its role' FROM STRING_SPLIT(ISNULL(JSON_VALUE(@seen, N'`$.updaters'), N''), N'|') WHERE value <> N'' AND value <> ISNULL(@curName, @me) COLLATE DATABASE_DEFAULT
       AND NOT EXISTS (SELECT 1 FROM #own o WHERE o.cur = 0 AND o.usedUtc = N'' AND o.name = value COLLATE DATABASE_DEFAULT);
    -- ... and an answer of before this one signed in for the first time: the database job looks once whether they are earlier users
    IF EXISTS (SELECT 1 FROM #own c JOIN STRING_SPLIT(ISNULL(JSON_VALUE(@seen, N'`$.updaters'), N''), N'|') s ON s.value <> N'' AND NOT EXISTS (SELECT 1 FROM #own o WHERE o.name = s.value COLLATE DATABASE_DEFAULT)
                WHERE c.cur = 1 AND ISNULL(JSON_VALUE(@seen, N'`$.atUtc'), N'') COLLATE DATABASE_DEFAULT < c.sinceUtc)
       OR ISNULL(ISJSON(@seen), 0) <> 1 OR @rel = N'' OR ISNULL(JSON_VALUE(@seen, N'`$.release'), N'') <> @rel OR ISNULL(JSON_VALUE(@seen, N'`$.v'), N'') <> N'1'
       OR EXISTS (SELECT 1 FROM #str WHERE direct = 1 AND name <> N'invardia-support' AND name NOT LIKE N'pimsupport[_]signer%' AND CHARINDEX(N'|' + name + N'|', ISNULL(JSON_VALUE(@seen, N'`$.members'), N'')) = 0)
        INSERT INTO #bad SELECT 6, N'waits: the rights of the database users, which the database job reads' + CASE WHEN ISJSON(@seen) = 1 THEN N' (last read at ' + ISNULL(JSON_VALUE(@seen, N'`$.atUtc'), N'?') + N' by release ' + ISNULL(JSON_VALUE(@seen, N'`$.release'), N'?') + N')' ELSE N'' END;
END;
"@
}

function Get-PimSqlStoreCheckSettingName { <# PURE. LITERAL. The record of the last look at the database's own protection. #> return 'DatabaseCheck' }

function Get-PimSqlStoreCheckSql {
    <#
      PURE. SCHEMA-OWNER-1. Reads, changes nothing it reads about: is the protection of PIM's own tables as PIM shipped it? One row:
        state   ok | found | not-all (this identity cannot see everything) | skip (not an updater or an administrator, or no PIM store here)
        problems  by name: owner (a PIM schema or access table that is not dbo's), missing / off (a protecting trigger), changed (a text PIM
                  never shipped), history (a table whose own history is off), user / right / refused / lacks / waits (Get-PimSqlRightsCheckSql), unread
        rights    who read the rights, and when
      -UpdateJob: the update job asks. It never gets 'skip': what it may not read is 'unread'. 'skip' is the answer for the Manager and the engine.
      The answer goes into pim.Settings 'DatabaseCheck' in the same batch: state, atUtc, problems, and 'found' = what was found on the way,
      newest first; 'notSeen' = the support access procedures, where this identity may not read them -- it stays there when it has been put right, and when the step after this one fails.
    #>
    [CmdletBinding()] param([switch]$UpdateJob, [AllowEmptyString()][string]$Release = '', [AllowEmptyString()][string]$UpdaterName = '', [object[]]$Lacks = @(), [switch]$LacksUnread, [object[]]$StoredNames = @(), [switch]$StoredNamesUnread)
    $q = { param([string]$t) $t.Replace("'", "''") }
    $skip = if ($UpdateJob) { "IF SCHEMA_ID(N'pim') IS NULL BEGIN SELECT N'not-all' AS state, N'unread: the schema pim' AS problems, N'' AS found, N'' AS rights; RETURN; END;" }
            else { "IF SCHEMA_ID(N'pim') IS NULL OR (ISNULL(IS_ROLEMEMBER(N'db_owner'), 0) <> 1 AND USER_NAME() <> N'dbo' AND ISNULL(IS_ROLEMEMBER(N'pim_updater'), 0) <> 1) BEGIN SELECT N'skip' AS state, N'' AS problems, N'' AS found, N'' AS rights; RETURN; END;" }
    $in = (@(Get-PimSqlOwnedSchemas | ForEach-Object { "N'$_'" }) -join ', '); $g = Get-PimSqlProtectingTriggers
    $gv = (@($g.Keys | ForEach-Object { "(N'$_', N'$($g[$_])')" }) -join ', '); $record = Get-PimSqlStoreCheckSettingName
    $sql = @"
SET NOCOUNT ON; SET LOCK_TIMEOUT 3000;
DECLARE @state NVARCHAR(20) = N'ok', @p NVARCHAR(MAX) = N'', @ns NVARCHAR(MAX) = N'', @rec NVARCHAR(MAX), @found NVARCHAR(MAX), @kept NVARCHAR(MAX), @at NVARCHAR(30) = CONVERT(NVARCHAR(19), SYSUTCDATETIME(), 126) + N'Z';
$skip
$(Get-PimSqlTextStateSql -Make)
$(Get-PimSqlTextStateSql)
CREATE TABLE #bad (o INT, t NVARCHAR(700) COLLATE DATABASE_DEFAULT);
INSERT INTO #bad SELECT 1, N'owner: ' + name FROM sys.schemas WHERE name IN ($in) AND principal_id <> 1;
INSERT INTO #bad SELECT 1, N'owner: ' + SCHEMA_NAME(schema_id) + N'.' + name FROM sys.objects WHERE principal_id <> 1 AND object_id IN (OBJECT_ID(N'pim.AccessGrant'), OBJECT_ID(N'pim.Setting'));
INSERT INTO #bad SELECT 2, CASE WHEN t.object_id IS NULL THEN N'missing: pim.' ELSE N'off: pim.' END + v.tr FROM (VALUES $gv) AS v(tr, tb)
  LEFT JOIN sys.triggers t ON t.name = v.tr AND t.parent_id = OBJECT_ID(N'pim.' + v.tb) WHERE OBJECT_ID(N'pim.' + v.tb) IS NOT NULL AND (t.object_id IS NULL OR t.is_disabled = 1);
INSERT INTO #bad SELECT 3, N'changed: ' + name FROM #txt WHERE ok = 0;
INSERT INTO #bad SELECT 4, N'history: pim.' + t.name FROM sys.tables t LEFT JOIN sys.tables h ON h.object_id = t.history_table_id
 WHERE t.object_id IN (OBJECT_ID(N'pim.AccessGrant'), OBJECT_ID(N'pim.Setting')) AND (t.temporal_type <> 2 OR ISNULL(h.name, N'') <> t.name + N'History');
IF ISNULL(HAS_PERMS_BY_NAME(NULL, N'DATABASE', N'VIEW DEFINITION'), 0) <> 1
    INSERT INTO #bad SELECT 5, N'unread: schema ' + s.name FROM sys.schemas s WHERE s.name IN ($in) AND (s.name NOT IN (N'pimsupport', N'pimaccess') OR s.principal_id <> 1) AND ISNULL(HAS_PERMS_BY_NAME(QUOTENAME(s.name), N'SCHEMA', N'VIEW DEFINITION'), 0) <> 1
       AND ISNULL(HAS_PERMS_BY_NAME(QUOTENAME(s.name), N'SCHEMA', N'ALTER'), 0) <> 1;   -- the small update job: ALTER shows it every object ...
INSERT INTO #bad SELECT 5, N'unread: ' + x.n FROM ($(Get-PimSqlHiddenFromMeSql)) x;                          -- ... unless something is refused to it
IF OBJECT_ID(N'pim.Settings') IS NULL AND ISNULL(IS_ROLEMEMBER(N'db_owner'), 0) <> 1 AND USER_NAME() <> N'dbo' INSERT INTO #bad SELECT 5, N'unread: pim.Settings';
$(Get-PimSqlRightsCheckSql -UpdateJob:$UpdateJob -Release $Release -UpdaterName $UpdaterName -Lacks $Lacks -LacksUnread:$LacksUnread -StoredNames $StoredNames -StoredNamesUnread:$StoredNamesUnread)
IF EXISTS (SELECT 1 FROM #bad WHERE o IN (5, 6)) SET @state = N'not-all';
-- the support access procedures and the two signed ones: a small update job may not read them. They are dbo's (else 'owner' above), so no runtime user can change
-- one; an administrator's run reads them. Said in the record, never as something that was looked at.
IF ISNULL(IS_ROLEMEMBER(N'db_owner'), 0) <> 1 AND USER_NAME() <> N'dbo'
BEGIN
    SELECT @ns = ISNULL(STRING_AGG(CONVERT(NVARCHAR(MAX), name), N'; '), N'') FROM #txt WHERE ok IS NULL AND EXISTS (SELECT 1 FROM sys.schemas s WHERE s.name IN (N'pimsupport', N'pimaccess') AND s.principal_id = 1 AND #txt.name LIKE s.name COLLATE DATABASE_DEFAULT + N'.%');
    IF @ns <> N'' DELETE FROM #txt WHERE ok IS NULL AND EXISTS (SELECT 1 FROM sys.schemas s WHERE s.name IN (N'pimsupport', N'pimaccess') AND s.principal_id = 1 AND #txt.name LIKE s.name COLLATE DATABASE_DEFAULT + N'.%');
END;
IF EXISTS (SELECT 1 FROM #txt WHERE ok IS NULL) BEGIN SET @state = N'not-all'; INSERT INTO #bad SELECT 5, N'unread: ' + name FROM #txt WHERE ok IS NULL; END;
SELECT @p = ISNULL(STRING_AGG(CONVERT(NVARCHAR(MAX), t), N'; ') WITHIN GROUP (ORDER BY o, t), N''), @kept = ISNULL(STRING_AGG(CONVERT(NVARCHAR(MAX), CASE WHEN o <> 6 THEN t END), N'; ') WITHIN GROUP (ORDER BY o, t), N'') FROM #bad;   -- 'waits' is no finding to keep
IF @state = N'ok' AND @p <> N'' SET @state = N'found';
IF OBJECT_ID(N'pim.Settings') IS NOT NULL
BEGIN TRY
    SELECT @rec = ValueJson FROM pim.Settings WHERE Name = N'$record';
    SET @found = CASE WHEN ISJSON(@rec) = 1 THEN ISNULL(JSON_VALUE(@rec, N'`$.found'), N'') ELSE N'' END;
    -- the same finding on the next run is one line, not a new one
    IF @kept <> N'' AND CHARINDEX(N'Z ' + LEFT(@kept, 900), @found) <> 21 - 1 SET @found = LEFT(@at + N' ' + LEFT(@kept, 900) + CASE WHEN @found = N'' THEN N'' ELSE N' | ' + @found END, 3900);
    SET @rec = (SELECT 1 AS v, @state AS state, @at AS atUtc, @p AS problems, @ns AS notSeen, @found AS found, JSON_QUERY(@left) AS oldUsers FOR JSON PATH, WITHOUT_ARRAY_WRAPPER);
    UPDATE pim.Settings SET ValueJson = @rec, UpdatedUtc = SYSUTCDATETIME() WHERE Name = N'$record';
    IF @@ROWCOUNT = 0 INSERT INTO pim.Settings (Name, ValueJson, UpdatedUtc) VALUES (N'$record', @rec, SYSUTCDATETIME());
END TRY
BEGIN CATCH
    IF XACT_STATE() <> 0 ROLLBACK TRANSACTION;
END CATCH;
SELECT @state AS state, @p AS problems, ISNULL(@found, N'') AS found, ISNULL(@left, N'') AS oldUsers, ISNULL(@tell, N'') AS tell,
       CASE WHEN @full = 1 THEN N'every right read by this job itself' WHEN ISJSON(@seen) = 1 THEN N'the members of the built-in roles read by this job itself, every other right by the database job at ' + ISNULL(JSON_VALUE(@seen, N'`$.atUtc'), N'?') ELSE N'' END AS rights;
"@
    return "EXEC sys.sp_executesql N'$(& $q $sql.Replace("`r`n", "`n"))';"
}

function Invoke-PimSqlStoreCheck {
    <#
      Runs Get-PimSqlStoreCheckSql. NEVER throws. Returns { state; problems; found; rights; oldUsers; lines }; state 'failed' = no answer. What is not
      'ok' is never good: 'not-all' and 'failed' say that nobody knows. It repairs nothing. -UpdateJob: the update job asks; never 'skip'.
    #>
    [CmdletBinding()] param([AllowEmptyString()][string]$ConnectionString = '', [Parameter(Mandatory)][scriptblock]$Query, [switch]$UpdateJob)
    # oldUsers: the earlier users of the update job that still have rights ({ name; now; used; text }); a line names each of them once, not on every run
    $o = [ordered]@{ state = 'failed'; problems = ''; found = ''; rights = ''; oldUsers = @(); lines = @() }; $tell = @()
    $noText = @(Get-PimSqlOwnTextMissing)
    if ($noText.Count -and -not $UpdateJob) { $o.state = 'skip'; return [pscustomobject]$o }   # the database job and the update job have every file
    try {
        if ($noText.Count) { throw "this copy of PIM does not have $($noText -join ', ')" }
        $un = ''; if (-not $UpdateJob) { try { $un = "$(@((Get-PimSqlAccessInstallNameMap)['pim_updater'])[0])" } catch { $un = '' } }
        # PIM's own roles against PIM's own list. Not read = said for the update job; an administrator reads everything, so no procedure there
        # means that the access model is not in this database (yet)
        $lack = @(); $lackNo = $false
        try {
            $st = Get-PimSqlAccessState -ConnectionString $ConnectionString -Query $Query
            if ("$($st.via)" -eq 'procedure' -and @($st.held).Count) { $lack = @(Get-PimSqlAccessLacks -Held @($st.held)) } else { $lackNo = [bool]$UpdateJob }
        } catch { $lackNo = $true }
        # no settings table or no record = no stored names; there, and not readable = unread
        $named = @(); $namedNo = $false; try { $named = @(Get-PimSqlAccessStoredNames -Json "$(@(& $Query $ConnectionString "IF OBJECT_ID(N'pim.Settings') IS NOT NULL SELECT ValueJson AS v FROM pim.Settings WHERE Name = N'InstallNames';")[0].v)") } catch { $namedNo = $true }
        # UPDATER-TWO-USERS-1: what the last look said about each earlier user stays, when this sign-in may not see it itself
        $said = @{}
        try { foreach ($u in @(("$(@(& $Query $ConnectionString "IF OBJECT_ID(N'pim.Settings') IS NOT NULL SELECT ValueJson AS v FROM pim.Settings WHERE Name = N'$(Get-PimSqlStoreCheckSettingName)';")[0].v)" | ConvertFrom-Json).oldUsers)) { if ($u -and $u.PSObject.Properties['keeps']) { $said["$($u.name)"] = "$($u.keeps)" } } } catch { $said = @{} }
        $r = @(& $Query $ConnectionString (Get-PimSqlStoreCheckSql -UpdateJob:$UpdateJob -Release (Get-PimSqlStoreRelease) -UpdaterName $un -Lacks $lack -LacksUnread:$lackNo -StoredNames $named -StoredNamesUnread:$namedNo))[0]
        if ($null -eq $r -or -not "$($r.state)") { throw 'the database gave no answer' }
        foreach ($k in 'state', 'problems', 'found', 'rights') { $o[$k] = "$($r.$k)" }
        if ("$($r.oldUsers)") { $o.oldUsers = @("$($r.oldUsers)" | ConvertFrom-Json | ForEach-Object { $_ }) }
        if ($o.oldUsers.Count) {
            foreach ($u in $o.oldUsers) {
                # keeps = why its rights stay ('' = a SuperAdmin's yes would be carried out). Not looked at = not in the record, and the page offers nothing
                $k = $null
                try { $lk = @(& $Query $ConnectionString (Get-PimSqlOldUpdaterRightsOffSql -UserName "$($u.name)" -LookOnly))[0]; if ($lk -and [int]$lk.sees -eq 1) { $k = "$($lk.refused)" } } catch { $k = $null }
                if ($null -eq $k -and $said.ContainsKey("$($u.name)")) { $k = $said["$($u.name)"] }
                if ($null -eq $k) { continue }
                $u | Add-Member -NotePropertyName keeps -NotePropertyValue $k -Force
                if ($k) { $u.text = ("$($u.text)" -replace '(?s) What to do: .*$', '') + " What to do: nothing. It keeps its rights, because $k." }
            }
            $js = (ConvertTo-Json -InputObject @($o.oldUsers) -Depth 5 -Compress).Replace("'", "''")
            [void]@(& $Query $ConnectionString "UPDATE pim.Settings SET ValueJson = JSON_MODIFY(ValueJson, '`$.oldUsers', JSON_QUERY(N'$js')) WHERE Name = N'$(Get-PimSqlStoreCheckSettingName)' AND ISJSON(ValueJson) = 1; SELECT 1 AS ok;")
        }
        if ("$($r.tell)") { $tell = @("$($r.tell)" | ConvertFrom-Json | ForEach-Object { "$($_.name)" }) }
        if ($UpdateJob -and $o.state -eq 'skip') { $o.state = 'not-all' }
    } catch { $o.problems = "$((("$($_.Exception.Message)") -split "`n")[0])" }
    $o.lines = @(switch ($o.state) {
        'found'   { "database check: not as PIM made it: $($o.problems)" }
        'not-all' { "database check: not everything could be read$(if ($o.problems) { ": $($o.problems)" })" }
        'failed'  { "database check: could not be made ($($o.problems))" }
        default   { }
    }; foreach ($u in @($o.oldUsers | Where-Object { $tell -contains "$($_.name)" })) { "database check: $($u.text)" })
    return [pscustomobject]$o
}

function Get-PimSqlOldUpdaterYes {
    <# The open yes of a SuperAdmin for an earlier user of the update job: { name; by; askedUtc; state = asked }. $null = none. THROWS when it cannot be read. #>
    [CmdletBinding()] param([Parameter(Mandatory)][string]$ConnectionString)
    $raw = "$(@(Invoke-PimSqlQuery -ConnectionString $ConnectionString -Sql "IF OBJECT_ID(N'pim.Settings') IS NOT NULL SELECT ValueJson AS v FROM pim.Settings WHERE Name = N'$(Get-PimSqlOldUpdaterYesName)';")[0].v)"
    if (-not $raw.Trim()) { return $null }
    $y = $raw | ConvertFrom-Json
    if ("$($y.state)" -cne 'asked' -or -not "$($y.name)") { return $null }
    if ($y.askedUtc -is [datetime]) { $y.askedUtc = $y.askedUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    return $y
}

function Get-PimSqlOldUpdaterRightsOffSql {
    <#
      PURE. One batch, one row { refused; took }. Takes ONE earlier user of the update job out of the roles an installation gave it, all or nothing. Refused,
      and nothing changed: PIM's own record does not know that user (name and SID) as an earlier one, the current user of the update job does not
      have its own rights, the page or the engine has no user of its own but this one (the user of the pull job is not the engine's), the update job signed in with the earlier one last, it has
      broad rights and none of the page or the engine (then the page or the engine may live on those), or something is signed in with it now or that can not be seen. The user itself, its other rights and everybody else stay.
    #>
    # -LookOnly: only the answer, nothing is changed; sees = 0: this sign-in may not see who is in which role, so its answer counts for nothing
    [CmdletBinding()] param([Parameter(Mandatory)][string]$UserName, [switch]$LookOnly)
    if ($UserName -notmatch '^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,127}$') { throw "Get-PimSqlOldUpdaterRightsOffSql: '$UserName' is not a safe database user name." }
    return @"
SET NOCOUNT ON; SET XACT_ABORT ON; SET LOCK_TIMEOUT 5000;
DECLARE @n NVARCHAR(128) = N'$UserName', @own NVARCHAR(3700), @no NVARCHAR(300) = N'', @took NVARCHAR(400) = N'', @s NVARCHAR(MAX);
SELECT @own = CONVERT(NVARCHAR(3700), value) FROM sys.extended_properties WHERE class = 3 AND major_id = SCHEMA_ID(N'pim') AND name = N'$(Get-PimSqlUpdaterUsersName)';
DECLARE @live INT = -1;   -- its open connections, -1 = this sign-in may not see them
IF HAS_PERMS_BY_NAME(DB_NAME(), N'DATABASE', N'VIEW DATABASE STATE') = 1
BEGIN TRY SELECT @live = COUNT(*) FROM sys.dm_exec_sessions s JOIN sys.database_principals p ON p.sid = s.security_id WHERE p.name = @n AND s.database_id = DB_ID() AND s.session_id <> @@SPID; END TRY BEGIN CATCH SET @live = -1; END CATCH;
CREATE TABLE #o (name NVARCHAR(128) COLLATE DATABASE_DEFAULT, cur BIT, lastUtc NVARCHAR(30) COLLATE DATABASE_DEFAULT);
IF ISJSON(@own) = 1 INSERT INTO #o SELECT o.name, o.cur, o.lastUtc FROM OPENJSON(@own, N'`$.users') WITH (name NVARCHAR(128), sid NVARCHAR(180), cur BIT, lastUtc NVARCHAR(30)) o
    JOIN sys.database_principals p ON p.name COLLATE DATABASE_DEFAULT = o.name COLLATE DATABASE_DEFAULT AND CONVERT(NVARCHAR(180), p.sid, 1) COLLATE DATABASE_DEFAULT = o.sid COLLATE DATABASE_DEFAULT WHERE p.type NOT IN ('R', 'C') AND p.principal_id > 4;
IF NOT EXISTS (SELECT 1 FROM #o WHERE name = @n AND cur = 0) SET @no = N'PIM Manager''s own record does not know it as an earlier user of the update job';
ELSE IF NOT EXISTS (SELECT 1 FROM #o WHERE cur = 1 AND IS_ROLEMEMBER(N'pim_updater', name) = 1 AND (IS_ROLEMEMBER(N'db_ddladmin', name) = 1 OR IS_ROLEMEMBER(N'db_owner', name) = 1)) SET @no = N'the current user of the update job does not have its own rights yet';
ELSE IF EXISTS (SELECT 1 FROM #o x JOIN #o c ON c.cur = 1 WHERE x.name = @n AND x.lastUtc > c.lastUtc) SET @no = N'the update job signed in with it last';
ELSE IF USER_NAME() = @n OR NOT EXISTS (SELECT 1 FROM sys.database_role_members WHERE role_principal_id = DATABASE_PRINCIPAL_ID(N'pim_web') AND member_principal_id <> DATABASE_PRINCIPAL_ID(@n)) SET @no = N'the page of PIM Manager does not have its own rights yet and may sign in with it';
ELSE IF NOT EXISTS (SELECT 1 FROM sys.database_role_members WHERE role_principal_id = DATABASE_PRINCIPAL_ID(N'pim_engine') AND member_principal_id <> DATABASE_PRINCIPAL_ID(@n)
    AND ISNULL(IS_ROLEMEMBER(N'pim_downlink', USER_NAME(member_principal_id)), 0) = 0 AND ISNULL(IS_ROLEMEMBER(N'pim_hybrid', USER_NAME(member_principal_id)), 0) = 0) SET @no = N'the engine of PIM Manager does not have its own rights yet and may sign in with it';
ELSE IF ISNULL(IS_ROLEMEMBER(N'pim_web', @n), 0) = 0 AND ISNULL(IS_ROLEMEMBER(N'pim_engine', @n), 0) = 0 AND (IS_ROLEMEMBER(N'db_owner', @n) = 1 OR IS_ROLEMEMBER(N'db_datareader', @n) = 1 OR IS_ROLEMEMBER(N'db_datawriter', @n) = 1)
    SET @no = N'it has broad rights in the whole database and none of the page or the engine, so it is not certain that nothing signs in with it any more';
ELSE IF @live < 0 SET @no = N'it can not be seen whether something is signed in with it';
ELSE IF @live > 0 SET @no = N'something is signed in with it at this moment';
ELSE IF $(if ($LookOnly) { '1 = 0' } else { '1 = 1' })
BEGIN
    SELECT @s = STRING_AGG(N'ALTER ROLE ' + QUOTENAME(r.name) + N' DROP MEMBER ' + QUOTENAME(@n) + N';', N' '), @took = ISNULL(STRING_AGG(r.name, N', '), N'')
      FROM sys.database_role_members m JOIN sys.database_principals r ON r.principal_id = m.role_principal_id
     WHERE m.member_principal_id = DATABASE_PRINCIPAL_ID(@n) AND r.name IN (N'pim_updater', N'db_ddladmin', N'db_owner', N'db_datareader', N'db_datawriter');
    IF @s IS NOT NULL BEGIN BEGIN TRANSACTION; EXEC sys.sp_executesql @s; COMMIT TRANSACTION; END;
    IF IS_ROLEMEMBER(N'pim_updater', @n) = 1 OR IS_ROLEMEMBER(N'db_ddladmin', @n) = 1 OR IS_ROLEMEMBER(N'db_owner', @n) = 1 THROW 51091, N'it is still in a role of the update job after it was taken out', 1;
END;
SELECT @no AS refused, @took AS took, CONVERT(INT, ISNULL(HAS_PERMS_BY_NAME(NULL, N'DATABASE', N'VIEW DEFINITION'), 0)) AS sees;
"@
}

function Invoke-PimSqlOldUpdaterYes {
    <#
      UPDATER-TWO-USERS-1. The DATABASE JOB carries out a SuperAdmin's yes (page Jobs > Engine logs & errors): the rights of the one earlier user of the
      update job that it names are taken away, and nobody else's. No yes = nothing is done. The answer is kept beside the yes and in the
      history. A step that failed is tried again by the next run of the job. NEVER throws. Returns { state = none | done | refused | failed; line }.
    #>
    [CmdletBinding()] param([Parameter(Mandatory)][string]$ConnectionString)
    $r = [ordered]@{ state = 'none'; line = '' }
    try {
        $y = Get-PimSqlOldUpdaterYes -ConnectionString $ConnectionString
        if (-not $y) { return [pscustomobject]$r }
        $a = @(Invoke-PimSqlQuery -ConnectionString $ConnectionString -Sql (Get-PimSqlOldUpdaterRightsOffSql -UserName "$($y.name)"))[0]
        if ($null -eq $a) { throw 'the database gave no answer' }
        if ("$($a.refused)") { $r.state = 'refused'; $r.line = "The rights of '$($y.name)' were not taken away: $($a.refused)." }
        else { $r.state = 'done'; $r.line = "The rights of '$($y.name)', an earlier user of the update job, were taken away$(if ("$($a.took)") { " ($($a.took))" }), as $($y.by) said yes." }
        Set-PimSqlSetting -ConnectionString $ConnectionString -Name (Get-PimSqlOldUpdaterYesName) -ValueJson (ConvertTo-Json -Compress -InputObject ([ordered]@{ name = "$($y.name)"; by = "$($y.by)"; askedUtc = "$($y.askedUtc)"; state = $r.state; text = $r.line; doneUtc = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }))
        Write-PimSqlAuditEvent -ConnectionString $ConnectionString -Actor 'job:dbinit' -ActorSource 'job' -Action 'database.old-updater-user' -Target "database user [$($y.name)]" -After ([ordered]@{ state = $r.state; took = "$($a.took)"; askedBy = "$($y.by)"; text = $r.line }) -Result $r.state
    } catch { $w = (("$($_.Exception.Message)") -split "`n")[0]; if ($r.state -eq 'none') { $r.state = 'failed'; $r.line = "The rights of an earlier user of the update job were not taken away: $w. The next run of this job tries it again." } else { $r.line += " The answer could not be kept: $w" } }
    return [pscustomobject]$r
}

function Get-PimSqlTriggersOnSql {
    <# PURE. Switches a protecting trigger that is off on again (run after the check has kept what it found). Nothing off = nothing done. #>
    $g = Get-PimSqlProtectingTriggers; $gv = (@($g.Keys | ForEach-Object { "(N'$_', N'$($g[$_])')" }) -join ', ')
    return "DECLARE @on NVARCHAR(MAX); SELECT @on = STRING_AGG(CONVERT(NVARCHAR(MAX), N'ENABLE TRIGGER pim.' + QUOTENAME(v.tr) + N' ON pim.' + QUOTENAME(v.tb) + N';'), N' ') FROM (VALUES $gv) AS v(tr, tb) JOIN sys.triggers t ON t.name = v.tr AND t.parent_id = OBJECT_ID(N'pim.' + v.tb) WHERE t.is_disabled = 1; IF @on IS NOT NULL EXEC sys.sp_executesql @on;"
}

function Write-PimSqlOwnTextAgain {
    <#
      ADMIN ONLY. Writes procedures or views of PIM again from this release's own text (Get-PimSqlSchemaOwnerModules), just before the caller runs them.
      Rights on them stay. One that is not in the database yet is left to the step that makes it. NEVER throws: '' = done, else why not.
    #>
    [CmdletBinding()] param([AllowEmptyString()][string]$ConnectionString = '', [Parameter(Mandatory)][string[]]$Names, [Parameter(Mandatory)][scriptblock]$Query, [Parameter(Mandatory)][scriptblock]$Exec)
    try {
        $mods = Get-PimSqlSchemaOwnerModules
        foreach ($n in $Names) {
            if (-not "$($mods[$n])".Trim()) { throw "this copy of PIM has no text for $n" }
            if ("$(@(& $Query $ConnectionString "SELECT CASE WHEN OBJECT_ID(N'$n') IS NULL THEN 0 ELSE 1 END AS n;")[0].n)" -eq '1') { & $Exec $ConnectionString "$($mods[$n])" }
        }
        return ''
    } catch { return ("$($_.Exception.Message)" -split "`n")[0] }
}

function Get-PimSqlOwnTextFiles {
    <# PURE. LITERAL. The files this release's own text of the database code comes from: a function each makes, and the file. #>
    return @(@('Get-PimPublishJobControlViewSql', 'PIM-JobCadence.ps1'), @('Get-SupportQueryJournalProcedureText', 'vendor/support-query/SupportQuery.ps1'), @('Get-PimSupportQueryViews', 'PIM-SupportQuery.ps1'),
            @('Get-PimAccessGrantProcedureText', 'PIM-AccessGrant.ps1'), @('Get-PimGovernedSettingProcedureSql', 'PIM-GovernedSettings.ps1'), @('Get-PimSqlRefreshStatisticsProcedureSql', 'PIM-SqlStore.ps1'),
            @('Get-PimAuditAppendOnlyTriggerSql', 'PIM-AuditRetention.ps1'), @('Get-PimCommitJournalTriggerSql', 'PIM-CommitJournal.ps1'), @('Get-PimSignedRequestTriggerSql', 'PIM-SignedRequests.ps1'), @('Get-PimAsBuiltViewSql', 'PIM-AsBuilt.ps1'),
            @('Get-PimWorkerSettingProcedureSql', 'PIM-WorkerStore.ps1'))
}

function Get-PimSqlOwnTextMissing {
    <#
      PURE (looks for files only). The files of Get-PimSqlOwnTextFiles (and the schema file) this copy of PIM does not carry, by name;
      nothing = it has them all. A copy without one (the import script, a single published file) cannot say what PIM's text is: it does
      not hand over, does not check and does not touch the records -- "I do not have this text" is never "this text was changed".
    #>
    foreach ($x in @(Get-PimSqlOwnTextFiles)) { if (-not (Get-Command $x[0] -ErrorAction SilentlyContinue) -and -not (Test-Path -LiteralPath (Join-Path $PSScriptRoot $x[1]))) { $x[1] } }
    if (-not (Test-Path -LiteralPath (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'sql/platform-schema.sql'))) { 'platform-schema.sql' }
}

function Get-PimSqlSchemaOwnerModules {
    <#
      PURE (reads PIM's own files). This release's text of every procedure, view and trigger PIM ships: '<schema>.<name>' = a batch that
      writes it. The hand-over uses it for a text that is neither one PIM shipped nor validly signed: whoever changed it had the owner's
      place, and the owner is dbo afterwards. What has no text here stops the hand-over. The support access procedures have none: they are
      signed when they are installed, and that step writes them.
    #>
    # (among them PIM-AsBuilt.ps1, PIM-SupportQuery.ps1 and the vendor's SupportQuery.ps1)
    foreach ($x in @(Get-PimSqlOwnTextFiles)) {
        if (-not (Get-Command $x[0] -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot $x[1]))) { . (Join-Path $PSScriptRoot $x[1]) }
    }
    $have = { param([string]$cmd) [bool](Get-Command $cmd -ErrorAction SilentlyContinue) }
    $m = [ordered]@{}
    foreach ($x in @(
            @('Get-PimAccessGrantProcedureText', 'pim.usp_AccessGrantSet'), @('Get-PimGovernedSettingProcedureSql', 'pim.usp_SettingSet'),
            @('Get-PimGovernedSettingWriterTriggerSql', 'pim.TR_Setting_OneWriter'), @('Get-PimSqlRefreshStatisticsProcedureSql', 'pim.usp_RefreshStatistics'),
            @('Get-PimSqlDatabaseStatsProcedureSql', 'pim.usp_DatabaseStats'), @('Get-PimSqlAccessProcedureText', 'pimaccess.usp_ApplyAccess'),
            @('Get-PimSqlAccessFactsProcedureText', 'pimaccess.usp_AccessFacts'), @('Get-PimSqlAccessOldNameText', 'pim.usp_ApplyAccess'), @('Get-PimSqlAccessFactsOldNameText', 'pim.usp_AccessFacts'), @('Get-PimAuditAppendOnlyTriggerSql', 'pim.TR_AuditEvents_AppendOnly'),
            @('Get-PimCommitJournalTriggerSql', 'pim.TR_CommitJournal_AppendOnly'), @('Get-PimSignedRequestTriggerSql', 'pim.TR_SignedRequests_AppendOnly'),
            @('Get-PimAsBuiltViewSql', 'pim.vw_AsBuiltSettings'), @('Get-PimWorkerSettingsViewSql', 'pim.vw_WorkerSettings'), @('Get-PimWorkerGovernedViewSql', 'pim.vw_WorkerGoverned'), @('Get-PimWorkerSettingProcedureSql', 'pim.usp_WorkerSettingSet'),
            @('Get-PimWorkerCacheProcedureSql', 'pim.usp_WorkerCacheSet'), @('Get-PimWorkerAuditProcedureSql', 'pim.usp_WorkerAuditAdd'))) {
        if (& $have $x[0]) { $m[$x[1]] = "$(& $x[0])" }
    }
    if (Get-Command Get-PimSupportChangeStoreSql -ErrorAction SilentlyContinue) {
        foreach ($t in @(Get-PimSupportChangeStoreSql)) { if ("$t" -match 'CREATE OR ALTER TRIGGER (pim\.\w+) ') { $m[$matches[1]] = "$t" } }
    }
    if (& $have 'Get-PimPublishJobControlViewSql') {
        foreach ($n in 'pim.vw_PublishJobControl', 'pim.vw_PublishJobLastRun') { $m[$n] = "$(Get-PimPublishJobControlViewSql)" }
    }
    $sf = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'sql/platform-schema.sql'
    if (Test-Path -LiteralPath $sf) {
        $b = @([IO.File]::ReadAllText($sf).Replace("`r`n", "`n") -split '(?im)^\s*GO\s*$' | Where-Object { $_ -match 'CREATE VIEW pim\.vw_AdminTenantTargets' })[0]
        if ($b) { $m['pim.vw_AdminTenantTargets'] = "$b".Trim().Replace('CREATE VIEW pim.', 'CREATE OR ALTER VIEW pim.') }
    }
    # the support query's own objects, exactly as the shared helper and PIM's list render them
    if (& $have 'Get-SupportQueryJournalProcedureText') {
        $m['pimsupportread.usp_SupportQueryJournal'] = "$(Get-SupportQueryJournalProcedureText -Product 'pim' -BaseSchema 'pim')"
        # the reader is the one identity that may run the journal
        $av = "$(Get-SupportQueryAuditViewText -Product 'pim' -BaseSchema 'pim' -ReaderPrincipal 'reader-name-here')".Replace("'", "''")
        $m['pimsupportread.SupportQueryAuditVisible'] = "DECLARE @r SYSNAME, @t NVARCHAR(MAX); SELECT @r = CASE WHEN COUNT(DISTINCT grantee_principal_id) = 1 THEN MIN(USER_NAME(grantee_principal_id)) END FROM sys.database_permissions WHERE class = 1 AND major_id = OBJECT_ID(N'pimsupportread.usp_SupportQueryJournal') AND permission_name = N'EXECUTE' AND state IN ('G', 'W');`n" +
            "IF @r IS NULL THROW 51024, N'who reads the support audit view is not known', 1; SET @t = REPLACE(N'$av', N'reader-name-here', REPLACE(@r, N'''', N'''''')); EXEC sys.sp_executesql @t;"
    }
    if (& $have 'Get-PimSupportQueryViews') {
        $sv = Get-PimSupportQueryViews; foreach ($k in $sv.Keys) { $m["pimsupportread.$k"] = "$($sv[$k])" }
    }
    return $m
}

function Get-PimSqlSchemaOwnerSql {
    <#
      PURE. One batch, one result row. Nothing to hand over = one read. Otherwise, as db_owner:
        1 LOOKS: everything in the database PIM does not know, by name (code, tables, views, database triggers, synonyms, users, role
          members, rights). look = all | found | not-all. A text under one of PIM's names
          that is not PIM's: written again in step 2, or it stops when this release has no text for it. Not everything seen, an old owner that is not in its PIM role, code PIM does not
          know in a schema whose owner changes, or any unknown database trigger = nothing is changed.
        2 HANDS OVER, in one transaction: the schemas, PIM's own objects with an owner of their own, PIM's roles and certificates. SQL Server
          drops the rights on what changes hands: every missing one is given again and the FULL list of rights (every class, GRANT / DENY,
          the grant option, columns) and of signatures is compared before / after, both ways. Any difference = rolled back.
      state: none | not-allowed | not-seen | no-role | module | locked | failed | handed. Waits at most three seconds for a lock.
      The rights' GRANTOR is not kept (dbo gives them again), nor a right dbo itself held (dbo has every right).
    #>
    [CmdletBinding()] param()
    $q = { param([string]$t) $t.Replace("'", "''") }
    $names = @(Get-PimSqlOwnedSchemas); $in = (@($names | ForEach-Object { "N'$_'" }) -join ', ')
    $roles = (@(@((Get-PimSqlAccessCatalog).Keys) | ForEach-Object { "N'$_'" }) -join ', ')
    # kind, schema and name apart: a list of names, never a statement on the demo schema (Assert-PimSqlDemoScope); no row is ever read
    $known = (@(Get-PimSqlKnownObjects | ForEach-Object { $k = $_ -split '[ .]', 3; "(N'$($k[0])', N'$($k[1])', N'$($k[2])')" }) -join ', ')
    $mods = Get-PimSqlSchemaOwnerModules
    $own = (@(@($mods.Keys) | ForEach-Object { "(N'$_')" }) -join ', '); if (-not $own) { $own = "(N'')" }
    # a text that is not PIM's own is written again (see Get-PimSqlTextStateSql); what is written once for two names is run for either
    $again = (@(foreach ($k in $mods.Keys) { "            IF EXISTS (SELECT 1 FROM #txt WHERE ok = 0 AND name = N'$k') EXEC sys.sp_executesql N'$(& $q $mods[$k])';" }) -join "`n")
    $texts = Get-PimSqlTextStateSql -Where 'x.schema_id IN (SELECT schema_id FROM #sch)'
    $trg = Get-PimSqlProtectingTriggers; $trOn = (@($trg.Keys | ForEach-Object { "(N'$_', N'$($trg[$_])')" }) -join ', ')
    $snap = { param([int]$run) "INSERT INTO #p (run, cls, maj, mnr, gee, perm, st) SELECT $run, class, major_id, minor_id, grantee_principal_id, permission_name, SUBSTRING(N'DWGR', MIN(CHARINDEX(state COLLATE DATABASE_DEFAULT, N'DWGR')), 1) FROM sys.database_permissions WHERE grantee_principal_id <> 1 GROUP BY class, major_id, minor_id, grantee_principal_id, permission_name; INSERT INTO #g (run, maj, thumb) SELECT $run, major_id, CONVERT(NVARCHAR(100), thumbprint, 1) FROM sys.crypt_properties;" }
    $record = Get-PimSqlSchemaOwnerSettingName
    $sql = @"
SET NOCOUNT ON; SET XACT_ABORT ON; SET LOCK_TIMEOUT 3000;
DECLARE @state NVARCHAR(20) = N'none', @look NVARCHAR(20) = N'', @detail NVARCHAR(2000) = N'', @unknown NVARCHAR(MAX) = N'', @stop NVARCHAR(MAX) = N'', @handed NVARCHAR(MAX) = N'', @written NVARCHAR(MAX) = N'', @rights INT = 0, @s NVARCHAR(MAX);
BEGIN TRY
    CREATE TABLE #sch (schema_id INT, name NVARCHAR(128) COLLATE DATABASE_DEFAULT, owner_id INT);
    CREATE TABLE #obj (kind NVARCHAR(20) COLLATE DATABASE_DEFAULT, id INT, name NVARCHAR(300) COLLATE DATABASE_DEFAULT, owner_id INT);
    CREATE TABLE #known (kind NVARCHAR(2) COLLATE DATABASE_DEFAULT, name NVARCHAR(300) COLLATE DATABASE_DEFAULT);
    INSERT INTO #known (kind, name) SELECT v.k, v.s + N'.' + v.n FROM (VALUES $known) AS v(k, s, n);
    INSERT INTO #sch SELECT schema_id, name, principal_id FROM sys.schemas WHERE name IN ($in) AND principal_id <> 1;
    -- PIM's own objects with an owner of their own; its roles; its certificates
    INSERT INTO #obj SELECT N'object', o.object_id, QUOTENAME(s.name) + N'.' + QUOTENAME(o.name), o.principal_id FROM sys.objects o JOIN sys.schemas s ON s.schema_id = o.schema_id
     WHERE o.principal_id <> 1 AND o.parent_object_id = 0 AND EXISTS (SELECT 1 FROM #known k WHERE k.name = s.name COLLATE DATABASE_DEFAULT + N'.' + o.name COLLATE DATABASE_DEFAULT);
    INSERT INTO #obj SELECT N'role', principal_id, QUOTENAME(name), owning_principal_id FROM sys.database_principals WHERE type = 'R' AND is_fixed_role = 0 AND name IN ($roles, N'pim_support_read') AND owning_principal_id <> 1;
    INSERT INTO #obj SELECT N'certificate', certificate_id, QUOTENAME(name), principal_id FROM sys.certificates WHERE principal_id <> 1 AND (name LIKE N'pim[_]access[_]signer%' OR name LIKE N'pimaccess[_]%signer%' OR name LIKE N'pim[_]facts[_]signer%' OR name LIKE N'pimsupport[_]signer%');
    SELECT @handed = ISNULL(STRING_AGG(CONVERT(NVARCHAR(MAX), x.n), N'; '), N'') FROM (SELECT N'schema ' + name AS n FROM #sch UNION ALL SELECT kind + N' ' + name FROM #obj) x;
    IF @handed = N'' SET @state = N'none';
    ELSE IF ISNULL(IS_ROLEMEMBER(N'db_owner'), 0) <> 1 AND USER_NAME() <> N'dbo'
        SELECT @state = N'not-allowed', @detail = N'this identity may not change an owner';
    ELSE
    BEGIN
        -- ---- 1. look ------------------------------------------------------------------------------------------------------------
        CREATE TABLE #unk (kind NVARCHAR(20) COLLATE DATABASE_DEFAULT, name NVARCHAR(600) COLLATE DATABASE_DEFAULT, stops BIT);
        CREATE TABLE #own (name NVARCHAR(300) COLLATE DATABASE_DEFAULT);
        INSERT INTO #own (name) VALUES $own;
        INSERT INTO #unk
        SELECT x.kind, x.name, CASE WHEN x.kind NOT IN (N'U', N'SYN', N'OTHER') AND x.schema_id IN (SELECT schema_id FROM #sch) THEN 1 ELSE 0 END
          FROM (SELECT o.schema_id, s.name COLLATE DATABASE_DEFAULT + N'.' + o.name COLLATE DATABASE_DEFAULT AS name,
                       CASE WHEN o.type = 'U' THEN N'U' WHEN o.type = 'V' THEN N'V' WHEN o.type IN ('P', 'PC', 'X', 'RF') THEN N'P' WHEN o.type IN ('FN', 'IF', 'TF', 'FS', 'FT', 'AF') THEN N'F'
                            WHEN o.type IN ('TR', 'TA') THEN N'TR' WHEN o.type = 'SN' THEN N'SYN' ELSE N'OTHER' END AS kind
                  FROM sys.objects o JOIN sys.schemas s ON s.schema_id = o.schema_id
                 WHERE o.is_ms_shipped = 0 AND o.type NOT IN ('C', 'D', 'F', 'PK', 'UQ', 'IT', 'S', 'EC', 'R')) x
         WHERE NOT EXISTS (SELECT 1 FROM #known k WHERE k.kind = x.kind AND k.name = x.name)
           AND NOT (x.kind = N'U' AND (x.name LIKE N'pim.MSSQL[_]TemporalHistoryFor[_]%' OR x.name LIKE N'pim.MSSQL[_]LedgerHistoryFor[_]%' OR x.name LIKE N'pim.MSSQL[_]DroppedLedger%'))
           AND NOT (x.kind = N'V' AND EXISTS (SELECT 1 FROM sys.tables l WHERE l.ledger_view_id = OBJECT_ID(x.name)));   -- the view SQL Server itself makes for a ledger table
        INSERT INTO #unk SELECT N'TRIGGER', N'database trigger ' + name, 1 FROM sys.triggers WHERE parent_class = 0 AND is_ms_shipped = 0;
        -- code that names who it runs as (its owner = dbo afterwards) and is not one of the texts written again below
        INSERT INTO #unk SELECT N'OWNER', s.name + N'.' + o.name + N' runs as its owner', 1 FROM sys.sql_modules m JOIN sys.objects o ON o.object_id = m.object_id JOIN sys.schemas s ON s.schema_id = o.schema_id
         WHERE m.execute_as_principal_id IS NOT NULL AND s.schema_id IN (SELECT schema_id FROM #sch) AND NOT EXISTS (SELECT 1 FROM #own w WHERE w.name = s.name COLLATE DATABASE_DEFAULT + N'.' + o.name COLLATE DATABASE_DEFAULT);
        -- code with a name of ours and a text that is not: written again below, or (no text of ours for it) it stops
        $(Get-PimSqlTextStateSql -Make)
        $texts
        INSERT INTO #unk SELECT N'TEXT', t.name + N' (its text is not PIM''s)', 1 FROM #txt t WHERE t.ok = 0 AND NOT EXISTS (SELECT 1 FROM #own w WHERE w.name = t.name) AND NOT EXISTS (SELECT 1 FROM #unk u WHERE u.name = t.name);
        INSERT INTO #unk SELECT N'SCHEMA', N'schema ' + s.name, 0 FROM sys.schemas s WHERE s.schema_id BETWEEN 5 AND 16383 AND s.name NOT IN ($in);
        INSERT INTO #unk SELECT N'TYPE', N'type ' + SCHEMA_NAME(t.schema_id) + N'.' + t.name, 0 FROM sys.types t WHERE t.is_user_defined = 1;
        CREATE TABLE #usr (id INT PRIMARY KEY, name NVARCHAR(128) COLLATE DATABASE_DEFAULT, isRole BIT, pimRole BIT, known BIT);
        INSERT INTO #usr
        SELECT p.principal_id, p.name, CASE WHEN p.type = 'R' THEN 1 ELSE 0 END, CASE WHEN p.type = 'R' AND p.name IN ($roles, N'pim_support_read') THEN 1 ELSE 0 END,
               CASE WHEN p.principal_id <= 4 OR p.is_fixed_role = 1 THEN 1
                    WHEN p.type = 'R' THEN CASE WHEN p.name IN ($roles, N'pim_support_read') THEN 1 ELSE 0 END
                    WHEN p.name LIKE N'id-pim-%' OR p.name LIKE N'ca-pim-%' OR p.name LIKE N'caj-pim-%' OR p.name = N'invardia-support' THEN 1
                    WHEN p.type = 'C' AND (p.name LIKE N'pim[_]access[_]signer%' OR p.name LIKE N'pimaccess[_]%signer%' OR p.name LIKE N'pim[_]facts[_]signer%' OR p.name LIKE N'pimsupport[_]signer%') THEN 1
                    WHEN EXISTS (SELECT 1 FROM sys.database_role_members m JOIN sys.database_principals r ON r.principal_id = m.role_principal_id WHERE m.member_principal_id = p.principal_id AND r.name IN ($roles, N'pim_support_read')) THEN 1
                    ELSE 0 END
          FROM sys.database_principals p;
        INSERT INTO #unk SELECT CASE WHEN isRole = 1 THEN N'ROLE' ELSE N'USER' END, CASE WHEN isRole = 1 THEN N'role ' ELSE N'user ' END + name, 0 FROM #usr WHERE known = 0;
        -- a member of a role: an unknown one, or one that has the whole database and is not an updater, the support app or its signer
        INSERT INTO #unk SELECT N'MEMBER', N'member ' + u.name + N' in ' + r.name, 0 FROM sys.database_role_members m JOIN #usr u ON u.id = m.member_principal_id JOIN #usr r ON r.id = m.role_principal_id
         WHERE u.id <> 1 AND (u.known = 0 OR (r.name IN (N'db_owner', N'db_securityadmin', N'db_accessadmin') AND u.name <> N'invardia-support' AND u.name NOT LIKE N'pimsupport[_]signer%' AND u.name NOT LIKE N'%pim-update%'
              AND NOT EXISTS (SELECT 1 FROM sys.database_role_members x WHERE x.member_principal_id = u.id AND x.role_principal_id = DATABASE_PRINCIPAL_ID(N'pim_updater'))));
        INSERT INTO #unk SELECT N'RIGHT', N'right of ' + g.name + N': ' + p.state_desc COLLATE DATABASE_DEFAULT + N' ' + p.permission_name COLLATE DATABASE_DEFAULT + N' on ' + x.target, 0
          FROM sys.database_permissions p JOIN #usr g ON g.id = p.grantee_principal_id
         CROSS APPLY (SELECT ISNULL(CASE p.class WHEN 0 THEN N'the database' WHEN 1 THEN OBJECT_SCHEMA_NAME(p.major_id) + N'.' + OBJECT_NAME(p.major_id) WHEN 3 THEN N'schema ' + SCHEMA_NAME(p.major_id) END,
                                     p.class_desc COLLATE DATABASE_DEFAULT + N' ' + CONVERT(NVARCHAR(12), p.major_id)) COLLATE DATABASE_DEFAULT AS target) x
         WHERE p.major_id >= 0 AND p.grantee_principal_id <> 1 AND NOT (p.state IN ('G', 'D') AND g.known = 1 AND (
                  (p.class = 0 AND (p.permission_name = N'CONNECT' OR (g.id = 0 AND p.permission_name LIKE N'VIEW ANY COLUMN%') OR (p.permission_name = N'VIEW DEFINITION' AND (g.name LIKE N'pim[_]%signer%' OR g.name LIKE N'pimaccess[_]%signer%' OR g.name LIKE N'id-pim-support-read%'))
                                    OR ((g.name LIKE N'pim[_]access[_]signer%' OR g.name LIKE N'pimaccess[_]signer%') AND p.permission_name IN (N'CREATE ROLE', N'ALTER ANY ROLE', N'ALTER ANY USER'))))
               OR (p.class IN (1, 3) AND p.state = 'D')
               OR (p.class = 3 AND p.permission_name = N'CONTROL' AND (g.name LIKE N'pim[_]access[_]signer%' OR g.name LIKE N'pimaccess[_]signer%') AND x.target IN (N'schema pim', N'schema platform', N'schema pimdemo'))
               OR (p.class = 3 AND g.pimRole = 1 AND p.permission_name IN (N'SELECT', N'INSERT', N'UPDATE', N'DELETE') AND x.target IN (N'schema pim', N'schema platform', N'schema pimdemo'))
               OR (p.class = 1 AND g.pimRole = 1 AND p.permission_name IN (N'SELECT', N'INSERT', N'UPDATE', N'DELETE', N'EXECUTE') AND x.target <> N'pimsupport.usp_SupportGrant'
                   AND (x.target NOT IN (N'pim.usp_ApplyAccess', N'pimaccess.usp_ApplyAccess') OR g.name = N'pim_updater') AND EXISTS (SELECT 1 FROM #known k WHERE k.name = x.target))
               OR (p.class = 1 AND p.permission_name = N'SELECT' AND x.target = N'pim.vw_AsBuiltSettings')
               OR (p.class = 1 AND g.name LIKE N'id-pim-support-read%' AND ((p.permission_name = N'SELECT' AND x.target LIKE N'pimsupportread.%') OR (p.permission_name = N'EXECUTE' AND x.target IN (N'pimsupport.usp_SupportState', N'pimsupportread.usp_SupportQueryJournal')))))) ;
        -- what else a user of the database owns: only reported
        INSERT INTO #unk SELECT N'OWNED', N'owned by ' + USER_NAME(o.principal_id) + N': ' + SCHEMA_NAME(o.schema_id) + N'.' + o.name, 0 FROM sys.objects o WHERE o.principal_id <> 1 AND o.parent_object_id = 0 AND o.object_id NOT IN (SELECT id FROM #obj WHERE kind = N'object');
        INSERT INTO #unk SELECT N'OWNED', N'owned by ' + USER_NAME(p.owning_principal_id) + N': role ' + p.name, 0 FROM sys.database_principals p WHERE p.type = 'R' AND p.is_fixed_role = 0 AND p.principal_id <> 0 AND p.owning_principal_id <> 1 AND p.principal_id NOT IN (SELECT id FROM #obj WHERE kind = N'role');
        INSERT INTO #unk SELECT N'OWNED', N'owned by ' + USER_NAME(c.principal_id) + N': certificate ' + c.name, 0 FROM sys.certificates c WHERE c.principal_id <> 1 AND c.certificate_id NOT IN (SELECT id FROM #obj WHERE kind = N'certificate');
        SELECT @unknown = ISNULL(STRING_AGG(CONVERT(NVARCHAR(MAX), CASE kind WHEN N'U' THEN N'table ' WHEN N'V' THEN N'view ' WHEN N'P' THEN N'procedure ' WHEN N'F' THEN N'function ' WHEN N'TR' THEN N'trigger ' WHEN N'SYN' THEN N'synonym ' WHEN N'OTHER' THEN N'object ' ELSE N'' END + name), N'; ') WITHIN GROUP (ORDER BY kind, name), N''),
               @stop = ISNULL(STRING_AGG(CONVERT(NVARCHAR(MAX), CASE WHEN stops = 1 THEN name END), N'; ') WITHIN GROUP (ORDER BY kind, name), N'') FROM #unk;
        SET @look = CASE WHEN @unknown = N'' THEN N'all' ELSE N'found' END;
        IF ISNULL(HAS_PERMS_BY_NAME(NULL, N'DATABASE', N'VIEW DEFINITION'), 0) <> 1
           OR EXISTS (SELECT 1 FROM sys.schemas s WHERE s.name IN ($in) AND ISNULL(HAS_PERMS_BY_NAME(QUOTENAME(s.name), N'SCHEMA', N'VIEW DEFINITION'), 0) <> 1)
           OR EXISTS (SELECT 1 FROM sys.objects o WHERE o.type IN ('P', 'V', 'FN', 'IF', 'TF', 'TR') AND o.is_ms_shipped = 0 AND o.schema_id IN (SELECT schema_id FROM #sch) AND OBJECT_DEFINITION(o.object_id) IS NULL)
           OR EXISTS ($(Get-PimSqlHiddenFromMeSql))
            SELECT @look = N'not-all', @state = N'not-seen', @detail = N'not everything in this database could be read';
        ELSE IF EXISTS (SELECT 1 FROM (SELECT owner_id FROM #sch UNION SELECT owner_id FROM #obj WHERE kind = N'object') x
                         WHERE NOT EXISTS (SELECT 1 FROM sys.database_role_members m JOIN sys.database_principals r ON r.principal_id = m.role_principal_id WHERE m.member_principal_id = x.owner_id AND r.name IN ($roles, N'db_owner')))
            SELECT @state = N'no-role', @detail = N'the owner of ' + (SELECT STRING_AGG(CONVERT(NVARCHAR(MAX), x.name), N', ') FROM (SELECT name, owner_id FROM #sch UNION ALL SELECT name, owner_id FROM #obj WHERE kind = N'object') x
                         WHERE NOT EXISTS (SELECT 1 FROM sys.database_role_members m JOIN sys.database_principals r ON r.principal_id = m.role_principal_id WHERE m.member_principal_id = x.owner_id AND r.name IN ($roles, N'db_owner'))) + N' is in no PIM role: its rights would be gone';
        ELSE IF @stop <> N''
            SELECT @state = N'module', @detail = N'code PIM does not know would run as dbo afterwards';
        ELSE
        BEGIN
            -- ---- 2. hand over ---------------------------------------------------------------------------------------------------
            CREATE TABLE #p (run TINYINT, cls TINYINT, maj INT, mnr INT, gee INT, perm NVARCHAR(128) COLLATE DATABASE_DEFAULT, st NCHAR(1) COLLATE DATABASE_DEFAULT);
            CREATE TABLE #g (run TINYINT, maj INT, thumb NVARCHAR(100) COLLATE DATABASE_DEFAULT);
            BEGIN TRANSACTION;
            $(& $snap 0)
            SET @s = N'';
            SELECT @s = @s + ISNULL(STRING_AGG(CONVERT(NVARCHAR(MAX), N'ALTER AUTHORIZATION ON ' + CASE kind WHEN N'role' THEN N'ROLE::' WHEN N'certificate' THEN N'CERTIFICATE::' ELSE N'OBJECT::' END + name + CASE kind WHEN N'object' THEN N' TO SCHEMA OWNER;' ELSE N' TO [dbo];' END), N' '), N'') FROM #obj;
            SELECT @s = @s + ISNULL(STRING_AGG(CONVERT(NVARCHAR(MAX), N' ALTER AUTHORIZATION ON SCHEMA::' + QUOTENAME(name) + N' TO [dbo];'), N''), N'') FROM #sch;
            EXEC sys.sp_executesql @s;
            /*after-owner*/
            $(& $snap 1)
            SET @s = NULL;
            SELECT @s = STRING_AGG(z.txt, N' ') WITHIN GROUP (ORDER BY z.o1, z.o2, z.maj, z.mnr, z.gee, z.perm), @rights = COUNT(*)
              FROM (SELECT x.maj, x.mnr, x.gee, x.perm, CASE WHEN x.mnr > 0 THEN 1 ELSE 0 END AS o1, CASE x.st WHEN N'D' THEN 1 WHEN N'R' THEN 2 ELSE 0 END AS o2, CONVERT(NVARCHAR(MAX), CASE x.st WHEN N'D' THEN N'DENY ' WHEN N'R' THEN N'REVOKE ' ELSE N'GRANT ' END + x.perm + CASE WHEN x.mnr > 0 THEN N' (' + QUOTENAME(COL_NAME(x.maj, x.mnr)) + N')' ELSE N'' END + N' ON '
                       + CASE x.cls WHEN 1 THEN N'OBJECT::' + QUOTENAME(OBJECT_SCHEMA_NAME(x.maj)) + N'.' + QUOTENAME(OBJECT_NAME(x.maj)) WHEN 3 THEN N'SCHEMA::' + QUOTENAME(SCHEMA_NAME(x.maj))
                              WHEN 4 THEN (SELECT CASE d.type WHEN 'R' THEN N'ROLE::' WHEN 'A' THEN N'APPLICATION ROLE::' ELSE N'USER::' END + QUOTENAME(d.name) FROM sys.database_principals d WHERE d.principal_id = x.maj)
                              WHEN 6 THEN (SELECT N'TYPE::' + QUOTENAME(SCHEMA_NAME(y.schema_id)) + N'.' + QUOTENAME(y.name) FROM sys.types y WHERE y.user_type_id = x.maj)
                              WHEN 10 THEN (SELECT N'XML SCHEMA COLLECTION::' + QUOTENAME(SCHEMA_NAME(y.schema_id)) + N'.' + QUOTENAME(y.name) FROM sys.xml_schema_collections y WHERE y.xml_collection_id = x.maj)
                              WHEN 25 THEN (SELECT N'CERTIFICATE::' + QUOTENAME(y.name) FROM sys.certificates y WHERE y.certificate_id = x.maj) END
                       + CASE x.st WHEN N'R' THEN N' FROM ' ELSE N' TO ' END + QUOTENAME(USER_NAME(x.gee)) + CASE x.st WHEN N'W' THEN N' WITH GRANT OPTION;' ELSE N';' END) AS txt
              FROM (SELECT cls, maj, mnr, gee, perm, st FROM #p WHERE run = 0 EXCEPT SELECT cls, maj, mnr, gee, perm, st FROM #p WHERE run = 1) x) z;
            IF @s IS NOT NULL EXEC sys.sp_executesql @s;
            -- PIM's own code: every text read again now that nobody else can change it
            $texts
$again
            SELECT @written = ISNULL(STRING_AGG(CONVERT(NVARCHAR(MAX), name), N'; '), N'') FROM #txt WHERE ok = 0;
            IF EXISTS (SELECT 1 FROM #txt t WHERE ISNULL(t.ok, 0) = 0 AND NOT EXISTS (SELECT 1 FROM #own w WHERE w.name = t.name)) THROW 51023, N'code whose text is not PIM''s would run as dbo afterwards', 1;
            SET @s = NULL;
            SELECT @s = STRING_AGG(CONVERT(NVARCHAR(MAX), N'ENABLE TRIGGER pim.' + QUOTENAME(v.tr) + N' ON pim.' + QUOTENAME(v.tb) + N';'), N' ') FROM (VALUES $trOn) AS v(tr, tb) JOIN sys.triggers t ON t.name = v.tr AND t.parent_id = OBJECT_ID(N'pim.' + v.tb) WHERE t.is_disabled = 1;
            IF @s IS NOT NULL BEGIN EXEC sys.sp_executesql @s; SET @written = @written + CASE WHEN @written = N'' THEN N'' ELSE N'; ' END + N'switched on:' + REPLACE(REPLACE(@s, N'ENABLE TRIGGER', N''), N';', N''); END;
            /*after-rights*/
            DELETE FROM #p WHERE run = 1; DELETE FROM #g WHERE run = 1;
            DELETE FROM #g WHERE maj IN (SELECT id FROM #txt WHERE ok = 0);   -- written again = its signature, which was not valid, is gone
            $(& $snap 1)
            IF EXISTS (SELECT cls, maj, mnr, gee, perm, st FROM #p WHERE run = 0 EXCEPT SELECT cls, maj, mnr, gee, perm, st FROM #p WHERE run = 1)
               OR EXISTS (SELECT cls, maj, mnr, gee, perm, st FROM #p WHERE run = 1 EXCEPT SELECT cls, maj, mnr, gee, perm, st FROM #p WHERE run = 0)
                THROW 51020, N'the rights are not the same after the hand-over', 1;
            IF EXISTS (SELECT maj, thumb FROM #g WHERE run = 0 EXCEPT SELECT maj, thumb FROM #g WHERE run = 1) OR EXISTS (SELECT maj, thumb FROM #g WHERE run = 1 EXCEPT SELECT maj, thumb FROM #g WHERE run = 0)
                THROW 51021, N'a signature is not the same after the hand-over', 1;
            IF EXISTS (SELECT 1 FROM sys.schemas s JOIN #sch x ON x.schema_id = s.schema_id WHERE s.principal_id <> 1) OR EXISTS (SELECT 1 FROM #obj x WHERE x.kind = N'object' AND OBJECTPROPERTY(x.id, 'OwnerId') <> 1)
                THROW 51022, N'an owner did not change', 1;
            IF EXISTS (SELECT 1 FROM #txt t JOIN sys.crypt_properties c ON c.major_id = t.id WHERE t.ok = 0) THROW 51025, N'a signature stands on a text that was written again', 1;
            COMMIT TRANSACTION;
            SET @state = N'handed';
        END
    END
END TRY
BEGIN CATCH
    IF XACT_STATE() <> 0 ROLLBACK TRANSACTION;
    SELECT @state = CASE WHEN ERROR_NUMBER() IN (1222, 1205) THEN N'locked' ELSE N'failed' END, @detail = LEFT(N'error ' + CONVERT(NVARCHAR(12), ERROR_NUMBER()) + N': ' + ERROR_MESSAGE(), 1000);
END CATCH
-- the record of the last try that had something to hand over (read by support; nothing decides from it)
IF @state NOT IN (N'none', N'not-allowed') AND OBJECT_ID(N'pim.Settings') IS NOT NULL
BEGIN TRY
    SET @s = (SELECT 1 AS v, @state AS state, @look AS look, CONVERT(NVARCHAR(30), SYSUTCDATETIME(), 126) + N'Z' AS atUtc, @detail AS detail, @handed AS handed, @rights AS rightsGivenAgain, @written AS writtenAgain, @unknown AS unknown, @stop AS stops FOR JSON PATH, WITHOUT_ARRAY_WRAPPER);
    UPDATE pim.Settings SET ValueJson = @s, UpdatedUtc = SYSUTCDATETIME() WHERE Name = N'$record';
    IF @@ROWCOUNT = 0 INSERT INTO pim.Settings (Name, ValueJson, UpdatedUtc) VALUES (N'$record', @s, SYSUTCDATETIME());
END TRY
BEGIN CATCH
    IF XACT_STATE() <> 0 ROLLBACK TRANSACTION;
END CATCH
SELECT @state AS state, @look AS look, @detail AS detail, @handed AS handed, @unknown AS unknown, @stop AS stops, @written AS written, @rights AS rights;
"@
    $sql = $sql.Replace("`r`n", "`n")
    # one sp_executesql: its SET options (and its lock time) end with it, on a connection the caller goes on using
    return "EXEC sys.sp_executesql N'$(& $q $sql)';"
}
function Get-PimSqlSchemaOwnerReadSql {
    <# PURE. One word: 'ok' = every schema of PIM is there and belongs to dbo; else which one does not, or why it cannot be said. #>
    $in = (@(Get-PimSqlOwnedSchemas | ForEach-Object { "N'$_'" }) -join ', ')
    return "SELECT CASE WHEN ISNULL(HAS_PERMS_BY_NAME(NULL, N'DATABASE', N'VIEW DEFINITION'), 0) <> 1 THEN N'this identity may not see every schema' WHEN SCHEMA_ID(N'pim') IS NULL OR SCHEMA_ID(N'platform') IS NULL THEN N'the schema pim or platform is not there' ELSE ISNULL((SELECT STRING_AGG(CONVERT(NVARCHAR(MAX), N'the schema ' + name + N' belongs to ' + ISNULL(USER_NAME(principal_id), N'?')), N', ') FROM sys.schemas WHERE name IN ($in) AND principal_id <> 1), N'ok') END AS answer;"
}

function Get-PimSqlSchemaOwnerSettingName { <# PURE. LITERAL. The record of the last hand-over that had something to do. #> return 'DatabaseSchemaOwner' }

function Get-PimSqlSchemaOwnerNotDboSql {
    <# PURE. Read only: PIM's schemas that are not dbo's, by name ('' = none). #>
    return "SELECT ISNULL(STRING_AGG(CONVERT(NVARCHAR(MAX), N'schema ' + name), N'; '), N'') AS handed FROM sys.schemas WHERE name IN ($((@(Get-PimSqlOwnedSchemas) | ForEach-Object { "N'$_'" }) -join ', ')) AND principal_id <> 1;"
}

function Invoke-PimSqlSchemaOwnerHandOver {
    <#
      Runs Get-PimSqlSchemaOwnerSql once. -Query: scriptblock (cs, sql) -> rows. NEVER throws, never fails its caller. Returns { ok (every PIM
      schema belongs to dbo); changed; state; look; detail; handed; unknown; stops; lines }. A read that gives no answer = state 'failed'.
    #>
    [CmdletBinding()] param([AllowEmptyString()][string]$ConnectionString = '', [Parameter(Mandatory)][scriptblock]$Query, [int]$PauseSeconds = 5)
    $o = [ordered]@{ ok = $false; changed = $false; state = 'failed'; look = ''; detail = ''; handed = ''; unknown = ''; stops = ''; written = ''; rights = 0; lines = @() }
    try {
        # a copy of PIM without its own texts: the owners are read, nothing is looked at, changed or recorded
        if (@(Get-PimSqlOwnTextMissing).Count) {
            $r = @(& $Query $ConnectionString (Get-PimSqlSchemaOwnerNotDboSql))[0]
            if ($null -eq $r) { throw 'the database gave no answer' }
            $o.handed = "$($r.handed)"; $o.state = $(if ($o.handed) { 'elsewhere' } else { 'none' }); $o.ok = -not $o.handed
            if ($o.handed) { $o.lines = @("database owner: $($o.handed) must belong to dbo; the database job of the installation does this step") }
            return [pscustomobject]$o
        }
        # somebody works in the database: it steps back at once (three seconds at most each), pauses, and tries three times in all
        foreach ($try in 1, 2, 3) {
            $r = @(& $Query $ConnectionString (Get-PimSqlSchemaOwnerSql))[0]
            if ($null -eq $r -or -not "$($r.state)") { throw 'the database gave no answer' }
            if ("$($r.state)" -ne 'locked' -or $try -eq 3) { break }
            Start-Sleep -Seconds $PauseSeconds
        }
        foreach ($k in 'state', 'look', 'detail', 'handed', 'unknown', 'stops', 'written') { $o[$k] = "$($r.$k)" }
        $o.rights = [int]"0$($r.rights)"
    } catch { $o.state = 'failed'; $o.detail = "$((("$($_.Exception.Message)") -split "`n")[0])" }
    $o.changed = ($o.state -eq 'handed'); $o.ok = ($o.state -in @('none', 'handed'))
    $l = [System.Collections.Generic.List[string]]::new()
    switch ($o.state) {
        'none'        { }
        'handed'      { $l.Add("database owner: handed to dbo: $($o.handed); $($o.rights) right(s) given again, every right and signature compared: the same") }
        'not-allowed' { $l.Add("database owner: $($o.handed) must belong to dbo; $($o.detail) -- the admin database job hands it over") }
        default       { $l.Add("database owner: NOT handed to dbo ($($o.state)): $($o.handed) -- $($o.detail); nothing was changed, the next run tries again") }
    }
    if ($o.changed -and $o.written) { $l.Add("database owner: written again with PIM's own text, or switched on: $($o.written)") }
    if ($o.stops) { $l.Add("database owner: this stops it: $($o.stops)") }
    if ($o.look -eq 'found') { $l.Add("database owner: PIM does not know (left as it is): $($o.unknown)") }
    elseif ($o.look -eq 'not-all') { $l.Add("database owner: not everything could be read; what was seen and PIM does not know: $(if ($o.unknown) { $o.unknown } else { 'nothing' })") }
    elseif ($o.look -eq 'all') { $l.Add('database owner: looked at everything, nothing PIM does not know') }
    $o.lines = @($l.ToArray())
    return [pscustomobject]$o
}

# ---- SETUPSTEPS-TRUTH (a) (Invardia grid check 2026-11-03): THE ACCESS FACTS -- a READ-ONLY signed procedure ------------------
# The engine's and the updater's least-privilege users may not see OTHER database users (no VIEW DEFINITION, by design), so
# the heartbeat's supportSqlAccess dbUser and the updater's run2 read null on every least-privilege install. [pim].[usp_AccessFacts]
# answers the FACTS only -- the Support app's user (exists, in db_owner) and how many named runtime users still hold
# db_datareader / db_datawriter -- as ONE scalar. It is signed by its OWN certificate (pim_facts_signer_*), whose user holds
# VIEW DEFINITION and nothing else (no role, no write right); the private key is removed after signing. Callers hold EXECUTE
# on it (catalog: pim_engine, pim_updater) -- never VIEW DEFINITION or any broader right. No dynamic SQL, no write: the three
# parameters are only COMPARED. Installed by an ADMIN run (Invoke-PimSqlAccessInstall: setup, the Support-app cut-over, the
# in-network admin job; or Invoke-PimSqlAccessFactsInstall alone through the Support app). Absent = the callers keep today's
# read (null = unknown). The caller's half lives in PIM-SetupSteps.ps1 (Read-PimAccessFacts).
function Get-PimSqlAccessFactsMarker { <# PURE. LITERAL. #> return 'pim-access-facts v2' }
function Get-PimSqlAccessFactsSignerPrefix { <# PURE. LITERAL. #> return 'pimaccess_facts_signer' }

function Get-PimSqlAccessFactsProcedureText {
    <# PURE. The read-only procedure. One scalar: 'v1|visible|sidUsers|sidInRole|namedSid|namedInRole|runtimeFound|broadUsers'. #>
    [CmdletBinding()] param()
    $m = (Get-PimSqlAccessFactsMarker)
    return @"
CREATE OR ALTER PROCEDURE [pimaccess].[usp_AccessFacts]
    @AppIds       NVARCHAR(4000) = NULL,
    @DbUserName   SYSNAME = NULL,
    @RuntimeUsers NVARCHAR(4000) = NULL,
    @VaSets       BIT = 0
AS
BEGIN
    -- $m -- SETUPSTEPS-TRUTH. READ ONLY: no dynamic SQL, no write. The parameters are only COMPARED (comma lists), never run.
    -- Signed by a certificate whose user holds VIEW DEFINITION only: a caller with EXECUTE gets these counts, never the principals.
    -- @VaSets = 1 (SQL-VA-BASELINE-1): the updater's role only gets the members of the high-impact roles and the signed modules.
    SET NOCOUNT ON;
    DECLARE @ids NVARCHAR(4000) = N',' + LOWER(REPLACE(ISNULL(@AppIds, N''), N' ', N'')) + N',';
    DECLARE @rt NVARCHAR(4000) = N',' + ISNULL(@RuntimeUsers, N'') + N',';
    -- visible: may this execution see OTHER database users? (an UNSIGNED -- re-created, tampered -- procedure cannot: 0 = not determined).
    -- The signer's own certificate user is visible only to a context that may see other principals: the signature's proof.
    DECLARE @visible INT = CASE WHEN EXISTS (SELECT 1 FROM sys.fn_my_permissions(NULL, N'DATABASE') WHERE permission_name IN (N'VIEW DEFINITION', N'ALTER ANY USER', N'CONTROL'))
                                  OR HAS_PERMS_BY_NAME(NULL, N'DATABASE', N'VIEW DEFINITION') = 1
                                  OR EXISTS (SELECT 1 FROM sys.database_principals WHERE type = 'C' AND name LIKE N'pimaccess[_]facts[_]signer%') THEN 1 ELSE 0 END;
    IF @VaSets = 1
    BEGIN
        IF ISNULL(IS_ROLEMEMBER(N'pim_updater'), 0) <> 1 OR @visible <> 1 BEGIN SELECT N'{"visible":0}' AS facts; RETURN; END
        SELECT (SELECT 1 AS visible,
            (SELECT CONVERT(VARCHAR(200), p.sid, 1) FROM sys.database_principals p WHERE p.principal_id = USER_ID()) AS meSid,
            (SELECT p.name AS name, CONVERT(VARCHAR(200), p.sid, 1) AS sid, RTRIM(p.type) AS type
               FROM sys.database_role_members m JOIN sys.database_principals p ON p.principal_id = m.member_principal_id
              WHERE m.role_principal_id = DATABASE_PRINCIPAL_ID(N'db_owner') ORDER BY p.name FOR JSON PATH, INCLUDE_NULL_VALUES) AS dbOwners,
            (SELECT r.name AS role, p.name AS name, CONVERT(VARCHAR(200), p.sid, 1) AS sid, RTRIM(p.type) AS type
               FROM sys.database_role_members m JOIN sys.database_principals r ON r.principal_id = m.role_principal_id
               JOIN sys.database_principals p ON p.principal_id = m.member_principal_id
              WHERE r.name IN (N'db_owner', N'db_securityadmin', N'db_accessadmin', N'db_backupoperator', N'db_ddladmin') ORDER BY r.name, p.name FOR JSON PATH, INCLUDE_NULL_VALUES) AS highImpact,
            (SELECT OBJECT_SCHEMA_NAME(o.object_id) AS [schema], o.name AS name, COALESCE(c.name, k.name) AS signer
               FROM sys.crypt_properties cp JOIN sys.objects o ON o.object_id = cp.major_id
               LEFT JOIN sys.certificates c ON c.thumbprint = cp.thumbprint LEFT JOIN sys.asymmetric_keys k ON k.thumbprint = cp.thumbprint
              WHERE cp.class = 1 ORDER BY OBJECT_SCHEMA_NAME(o.object_id), o.name FOR JSON PATH, INCLUDE_NULL_VALUES) AS signedModules
            FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES) AS facts;
        RETURN;
    END
    DECLARE @app TABLE (principal_id INT PRIMARY KEY);
    INSERT INTO @app (principal_id)
        SELECT p.principal_id FROM sys.database_principals p
         WHERE p.type IN ('E', 'X') AND DATALENGTH(p.sid) = 16 AND LEN(@ids) > 2
           AND CHARINDEX(N',' + LOWER(CONVERT(NVARCHAR(36), CAST(p.sid AS UNIQUEIDENTIFIER))) + N',', @ids) > 0;
    DECLARE @rtu TABLE (principal_id INT PRIMARY KEY);
    INSERT INTO @rtu (principal_id)
        SELECT p.principal_id FROM sys.database_principals p
         WHERE p.type NOT IN ('R', 'A', 'C', 'K') AND LEN(@rt) > 2 AND CHARINDEX(N',' + p.name + N',', @rt) > 0;
    SELECT N'v1'
      + N'|' + CAST(@visible AS NVARCHAR(10))
      + N'|' + CAST((SELECT COUNT(*) FROM @app) AS NVARCHAR(10))
      + N'|' + CAST((SELECT COUNT(*) FROM sys.database_role_members m JOIN @app a ON a.principal_id = m.member_principal_id
                      WHERE m.role_principal_id = DATABASE_PRINCIPAL_ID(N'db_owner')) AS NVARCHAR(10))
      + N'|' + ISNULL((SELECT TOP 1 CONVERT(NVARCHAR(100), p.sid, 1) FROM sys.database_principals p WHERE p.name = @DbUserName AND p.type IN ('E', 'X')), N'')
      + N'|' + CAST((SELECT COUNT(*) FROM sys.database_role_members m JOIN sys.database_principals p ON p.principal_id = m.member_principal_id
                      WHERE m.role_principal_id = DATABASE_PRINCIPAL_ID(N'db_owner') AND p.name = @DbUserName AND p.type IN ('E', 'X')) AS NVARCHAR(10))
      + N'|' + CAST((SELECT COUNT(*) FROM @rtu) AS NVARCHAR(10))
      + N'|' + CAST((SELECT COUNT(DISTINCT m.member_principal_id) FROM sys.database_role_members m JOIN @rtu u ON u.principal_id = m.member_principal_id
                      WHERE m.role_principal_id IN (DATABASE_PRINCIPAL_ID(N'db_datareader'), DATABASE_PRINCIPAL_ID(N'db_datawriter'))) AS NVARCHAR(10))
      AS facts;
END
"@
}

function Get-PimSqlAccessFactsOldNameText {
    <# PURE. OWN-PLACE-1: the name earlier releases call (see Get-PimSqlAccessOldNameText). #>
    [CmdletBinding()] param()
    return @"
CREATE OR ALTER PROCEDURE [pim].[usp_AccessFacts]
    @AppIds       NVARCHAR(4000) = NULL,
    @DbUserName   SYSNAME = NULL,
    @RuntimeUsers NVARCHAR(4000) = NULL,
    @VaSets       BIT = 0
AS
BEGIN
    -- the name earlier releases call; the procedure itself is in the schema pimaccess
    SET NOCOUNT ON;
    EXEC [pimaccess].[usp_AccessFacts] @AppIds = @AppIds, @DbUserName = @DbUserName, @RuntimeUsers = @RuntimeUsers, @VaSets = @VaSets;
END
"@
}

function Get-PimSqlAccessFactsInstallBatches {
    <#
      PURE. ADMIN ONLY (setup, the Support-app cut-over, the in-network admin job). Idempotent. Batches, in order:
        1 ONE batch, ONE transaction (FACTS-ONE-STEP-1: nobody ever meets a procedure without its signature, and a run that breaks off leaves
          the old one as it was): the schema and its refusals (OWN-PLACE-1), the procedure (only when missing, another text or not signed: what is
          signed next is always this text), and SIGN when it is not signed by a pimaccess_facts_signer certificate: earlier ones of that name
          (their users and certificates) dropped, a NEW certificate (EXPIRY 2099, random password made inside SQL, never returned), its user
          granted VIEW DEFINITION -- nothing else, no role --, ADD SIGNATURE, the private key REMOVED; then the name in the schema pim
        2 EXECUTE for the engine and the updater roles, on both names (the catalog grants the one in pim, so the updater's converge keeps it)
    #>
    [CmdletBinding()] param()
    $pfx = (Get-PimSqlAccessFactsSignerPrefix)
    $text = (Get-PimSqlAccessFactsProcedureText); $proc = $text.Replace("'", "''")
    $b = New-Object System.Collections.Generic.List[string]
    [void]$b.Add(@"
SET XACT_ABORT ON;
BEGIN TRANSACTION;
$(Get-PimSqlAccessOwnPlaceSql)
IF NOT ($(Get-PimSqlAccessSignedAsIsSql -Name 'usp_AccessFacts' -Text $text -SignerPrefix $pfx))
    EXEC sys.sp_executesql N'$proc';
IF NOT EXISTS (SELECT 1 FROM sys.crypt_properties cp JOIN sys.certificates c ON c.thumbprint = cp.thumbprint
               WHERE cp.major_id = OBJECT_ID(N'pimaccess.usp_AccessFacts') AND c.name LIKE N'$pfx%')
BEGIN
    DECLARE @oldf SYSNAME, @f NVARCHAR(MAX);
    -- an EARLIER signer of THIS procedure only (its certificate name): its certificate user goes with its certificate
    DECLARE oldf CURSOR LOCAL FAST_FORWARD FOR SELECT name FROM sys.certificates WHERE name LIKE N'$pfx%';
    OPEN oldf; FETCH NEXT FROM oldf INTO @oldf;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        IF DATABASE_PRINCIPAL_ID(@oldf) IS NOT NULL BEGIN SET @f = N'DROP USER ' + QUOTENAME(@oldf) + N';'; EXEC sys.sp_executesql @f; END
        SET @f = N'DROP CERTIFICATE ' + QUOTENAME(@oldf) + N';'; EXEC sys.sp_executesql @f;
        FETCH NEXT FROM oldf INTO @oldf;
    END
    CLOSE oldf; DEALLOCATE oldf;
    DECLARE @cert SYSNAME = N'${pfx}_' + FORMAT(SYSUTCDATETIME(), 'yyyyMMddHHmmss');
    DECLARE @pw NVARCHAR(200) = CONVERT(NVARCHAR(36), NEWID()) + N'Pa1!' + CONVERT(NVARCHAR(36), NEWID());
    SET @f = N'CREATE CERTIFICATE ' + QUOTENAME(@cert) + N' ENCRYPTION BY PASSWORD = ' + QUOTENAME(@pw, '''')
           + N' WITH SUBJECT = ''PIM Manager access facts signer (read only)'', EXPIRY_DATE = ''20991231'';';
    EXEC sys.sp_executesql @f;
    SET @f = N'CREATE USER ' + QUOTENAME(@cert) + N' FROM CERTIFICATE ' + QUOTENAME(@cert) + N';'; EXEC sys.sp_executesql @f;
    SET @f = N'GRANT VIEW DEFINITION TO ' + QUOTENAME(@cert) + N';'; EXEC sys.sp_executesql @f;
    SET @f = N'ADD SIGNATURE TO [pimaccess].[usp_AccessFacts] BY CERTIFICATE ' + QUOTENAME(@cert) + N' WITH PASSWORD = ' + QUOTENAME(@pw, '''') + N';';
    EXEC sys.sp_executesql @f;
    SET @f = N'ALTER CERTIFICATE ' + QUOTENAME(@cert) + N' REMOVE PRIVATE KEY;'; EXEC sys.sp_executesql @f;
END
$(Get-PimSqlAccessOldNameSql -Name 'usp_AccessFacts' -Text (Get-PimSqlAccessFactsOldNameText) -OldSignerPrefix 'pim_facts_signer')
COMMIT TRANSACTION;
"@)
    [void]$b.Add((@(foreach ($r in 'pim_engine', 'pim_updater') { foreach ($s in 'pimaccess', 'pim') { "IF DATABASE_PRINCIPAL_ID(N'$r') IS NOT NULL GRANT EXECUTE ON OBJECT::[$s].[usp_AccessFacts] TO [$r];" } }) -join "`n"))
    return @($b.ToArray())
}

function Get-PimSqlAccessFactsStateSql {
    <# PURE. READ-ONLY, for the admin run's read-back: one row -- the procedure, its version, its signer, the key, the signer's rights. #>
    [CmdletBinding()] param()
    $m = (Get-PimSqlAccessFactsMarker); $pfx = (Get-PimSqlAccessFactsSignerPrefix)
    $sig = "FROM sys.crypt_properties cp JOIN sys.certificates c ON c.thumbprint = cp.thumbprint WHERE cp.major_id = OBJECT_ID(N'pimaccess.usp_AccessFacts') AND c.name LIKE N'$pfx%'"
    return @"
DECLARE @sg SYSNAME = (SELECT TOP 1 c.name $sig);
DECLARE @sgId INT = DATABASE_PRINCIPAL_ID(@sg);
SELECT
  CASE WHEN OBJECT_ID(N'pimaccess.usp_AccessFacts') IS NULL THEN 0 ELSE 1 END AS procExists,
  CASE WHEN ISNULL(OBJECT_DEFINITION(OBJECT_ID(N'pimaccess.usp_AccessFacts')), N'') LIKE N'%$m%' THEN 1 ELSE 0 END AS procCurrent,
  @sg AS signer,
  (SELECT TOP 1 c.expiry_date $sig) AS signerExpiry,
  (SELECT TOP 1 CASE WHEN c.pvt_key_encryption_type = 'NA' THEN 1 ELSE 0 END $sig) AS privateKeyRemoved,
  (SELECT COUNT(*) FROM sys.database_permissions dp WHERE dp.grantee_principal_id = @sgId
      AND dp.class = 0 AND dp.state = 'G' AND dp.permission_name = 'VIEW DEFINITION') AS signerViewDefinition,
  (SELECT COUNT(*) FROM sys.database_permissions dp WHERE dp.grantee_principal_id = @sgId
      AND dp.state IN ('G', 'W') AND NOT (dp.class = 0 AND dp.permission_name IN ('VIEW DEFINITION', 'CONNECT'))) AS signerOtherRights,
  (SELECT COUNT(*) FROM sys.database_role_members rm WHERE rm.member_principal_id = @sgId) AS signerRoles;
"@
}

function Test-PimSqlAccessFactsInstalledState {
    <#
      PURE. Judge the facts procedure's read-back: exists, THIS version, signed by a pimaccess_facts_signer certificate (2099, no
      private key) whose user holds VIEW DEFINITION and NOTHING else (no other right, no role). Returns { ok; problems[] }.
    #>
    [CmdletBinding()] param([AllowNull()][object]$Facts)
    $p = New-Object System.Collections.Generic.List[string]
    if ($null -eq $Facts) { return [pscustomobject]@{ ok = $false; problems = @('the read-back returned no row -- nothing is proven') } }
    if ("$($Facts.procExists)" -ne '1') { [void]$p.Add('the access facts procedure does not exist') }
    if ("$($Facts.procCurrent)" -ne '1') { [void]$p.Add('the access facts procedure is not this version') }
    if ("$($Facts.signer)" -notlike "$((Get-PimSqlAccessFactsSignerPrefix))*") { [void]$p.Add('the access facts procedure is not signed') }
    if (-not $Facts.signerExpiry -or ([datetime]$Facts.signerExpiry).Year -lt 2099) { [void]$p.Add("the signer certificate expires before 2099 ($($Facts.signerExpiry))") }
    if ("$($Facts.privateKeyRemoved)" -ne '1') { [void]$p.Add('the signer certificate still holds its private key') }
    if ("$($Facts.signerViewDefinition)" -ne '1') { [void]$p.Add('the signer does not hold VIEW DEFINITION') }
    if ("$($Facts.signerOtherRights)" -ne '0' -or "$($Facts.signerRoles)" -ne '0') { [void]$p.Add("the signer holds more than VIEW DEFINITION ($($Facts.signerOtherRights) other right(s), $($Facts.signerRoles) role(s))") }
    return [pscustomobject]@{ ok = ($p.Count -eq 0); problems = @($p.ToArray()) }
}

function Get-PimSqlDatabaseLookThereSql {
    <# PURE. Read only. One row: how many of the things a look named are still there as they were then (a trigger that was changed since does not count). #>
    [CmdletBinding()] param([Parameter(Mandatory)][object[]]$Names, [Parameter(Mandatory)][datetime]$Utc)
    $in = (@($Names | ForEach-Object { "N'$("$($_.k)|$($_.n)".Replace("'", "''"))'" }) -join ', ')
    $at = "CONVERT(DATETIME2, N'$($Utc.AddSeconds(1).ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture))', 126)"
    return @"
SELECT COUNT(*) AS n FROM (
    SELECT N'dbTriggers|' + name COLLATE DATABASE_DEFAULT AS t FROM sys.triggers WHERE parent_class = 0 AND modify_date <= $at
    UNION ALL SELECT N'tableTriggersOther|' + name COLLATE DATABASE_DEFAULT + N' on the table ' + OBJECT_SCHEMA_NAME(parent_id) COLLATE DATABASE_DEFAULT + N'.' + OBJECT_NAME(parent_id) COLLATE DATABASE_DEFAULT FROM sys.triggers WHERE parent_class = 1 AND modify_date <= $at
    UNION ALL SELECT N'numbered|' + OBJECT_SCHEMA_NAME(object_id) COLLATE DATABASE_DEFAULT + N'.' + OBJECT_NAME(object_id) COLLATE DATABASE_DEFAULT FROM sys.numbered_procedures
    UNION ALL SELECT N'ownOther|pimaccess.' + name COLLATE DATABASE_DEFAULT FROM sys.objects WHERE $(Get-PimSqlSignedPlaceOtherSql)) x WHERE x.t IN ($in);
"@
}

function Get-PimSqlDatabaseLookHold {
    <#
      DATABASE-LOOK-1, for the update job: does the database job wait for what its last look found (-Record, pim.Settings 'DatabaseLook')? $null = no. Else
      { why; there }: why = how many of what, never a name; there = $true when this sign-in still sees one of those things as it was then, so another run of that
      job would wait for it too. Not seen, or not everything was read by that look = $false: a new look can have another answer.
      -TriggersOnly: only what also holds the steps that write data. Read only, never throws.
    #>
    [CmdletBinding()] param([AllowNull()][object]$Record, [AllowEmptyString()][string]$ConnectionString = '', [Parameter(Mandatory)][scriptblock]$Query, [switch]$TriggersOnly)
    try {
        if ($Record -is [string]) { $Record = $(if ($Record.Trim()) { $Record | ConvertFrom-Json } else { $null }) }
        if ($null -eq $Record -or [bool]$Record.ok -or [bool]$Record.goOn -or ($TriggersOnly -and -not [bool]$Record.triggers)) { return $null }
        $o = [pscustomobject]@{ why = "Its last look at the database: $("$($Record.reason)".TrimEnd('.'))"; there = $false }
    } catch { return $null }
    if (-not [bool]$Record.read) { return $o }
    try {
        $n = @($Record.names | Where-Object { $_ -and "$($_.k)" -in 'dbTriggers', 'tableTriggersOther', 'numbered', 'ownOther' })
        if ($n.Count) {
            $utc = $(if ($Record.utc -is [datetime]) { $Record.utc.ToUniversalTime() } else { [datetimeoffset]::Parse("$($Record.utc)", [Globalization.CultureInfo]::InvariantCulture).UtcDateTime })
            $o.there = ([int]@(& $Query $ConnectionString (Get-PimSqlDatabaseLookThereSql -Names $n -Utc $utc))[0].n -gt 0)
        }
    } catch { Write-Verbose "whether that is still there: $($_.Exception.Message)" }
    return $o
}

function Test-PimSqlAccessFactsBehind {
    <#
      SQL-VA-BASELINE-1: is the signed read procedure in the database an earlier version's (it has no @VaSets)? The update asks: going back
      to an older release writes the old text, and only the admin database job can write this version's again. Its parameters are visible to
      who may run it, its text is not. FACTS-ONE-STEP-1: also $true when it is this version and answers that it sees nothing (it has
      no signature). OWN-PLACE-1: also $true when it is there and not in its own schema yet.
      $false = this version, or not there. $null = could not be read, and a warning says so. Read only, never throws.
    #>
    [CmdletBinding()] param([AllowEmptyString()][string]$ConnectionString = '', [Parameter(Mandatory)][scriptblock]$Query)
    try {
        $r = @(& $Query $ConnectionString "SELECT CASE WHEN OBJECT_ID(N'pim.usp_AccessFacts') IS NOT NULL AND (OBJECT_ID(N'pimaccess.usp_AccessFacts') IS NULL OR NOT EXISTS (SELECT 1 FROM sys.parameters WHERE object_id = OBJECT_ID(N'pim.usp_AccessFacts') AND name = N'@VaSets')) THEN 1 ELSE 0 END AS factsBehind;")[0]
        if ("$($r.factsBehind)" -eq '1') { return $true }
        # asked only when it is there and this caller may run it; an answer without the figure is not known, never 'behind'
        $x = @(& $Query $ConnectionString "SELECT CASE WHEN HAS_PERMS_BY_NAME(N'pim.usp_AccessFacts', N'OBJECT', N'EXECUTE') = 1 THEN 1 ELSE 0 END AS mayRun;")[0]
        if ("$($x.mayRun)" -ne '1') { return $false }
        $f = "$(@(& $Query $ConnectionString (ConvertTo-PimSqlAccessCall -Sql "EXEC [pim].[usp_AccessFacts] @RuntimeUsers = N'';"))[0].facts)"
        return ($f -match '^v1\|0\|')
    } catch { Write-Warning "[access] could not read whether the access facts procedure is this version's: $((("$($_.Exception.Message)") -split "`n")[0])" }
    return $null
}

function Invoke-PimSqlAccessFactsInstall {
    <#
      ADMIN ONLY. The facts procedure's batches (Get-PimSqlAccessFactsInstallBatches), then the read-back
      (Test-PimSqlAccessFactsInstalledState). NEVER throws -- it is telemetry: a failure is returned, the caller's admin run
      goes on. -Query / -Exec: scriptblocks (cs, sql) on the caller's own admin connection. Returns { ok; signer; problems[] }.
    #>
    [CmdletBinding()]
    param([AllowEmptyString()][string]$ConnectionString = '', [Parameter(Mandatory)][scriptblock]$Query, [Parameter(Mandatory)][scriptblock]$Exec)
    try {
        foreach ($b in @(Get-PimSqlAccessFactsInstallBatches)) { & $Exec $ConnectionString $b }
        $f = @(& $Query $ConnectionString (Get-PimSqlAccessFactsStateSql))[0]
        $v = Test-PimSqlAccessFactsInstalledState -Facts $f
        return [pscustomobject]@{ ok = [bool]$v.ok; signer = "$(if ($f) { $f.signer })"; problems = @($v.problems) }
    } catch {
        return [pscustomobject]@{ ok = $false; signer = ''; problems = @("the access facts procedure was not installed: $(((("$($_.Exception.Message)") -split "`n")[0]).Trim())") }
    }
}

function Invoke-PimSqlAccessOwnPlace {
    <#
      ADMIN ONLY. OWN-PLACE-1 at an installation where the access model is there: both signed procedures in their own schema, the two refusals, the
      two names in the schema pim; then the read-back. It gives nobody a role and takes no role away. NEVER throws. Returns { ok; signer; problems[] }.
    #>
    [CmdletBinding()]
    param([AllowEmptyString()][string]$ConnectionString = '', [Parameter(Mandatory)][scriptblock]$Query, [Parameter(Mandatory)][scriptblock]$Exec)
    try {
        foreach ($b in @(Get-PimSqlAccessAdminBatches)) { & $Exec $ConnectionString $b }
        $facts = (Get-PimSqlAccessState -ConnectionString $ConnectionString -Query $Query).facts
        $pl = Test-PimSqlAccessOwnPlaceState -Row (@(& $Query $ConnectionString (Get-PimSqlAccessOwnPlaceStateSql))[0])
        $p = @(@((Test-PimSqlAccessInstalledState -Facts $facts).problems) + @($pl.problems) | Where-Object { $_ })
    } catch { $facts = $null; $p = @("the access procedure: $(((("$($_.Exception.Message)") -split "`n")[0]).Trim())") }
    $af = Invoke-PimSqlAccessFactsInstall -ConnectionString $ConnectionString -Query $Query -Exec $Exec
    $p = @($p + @($af.problems) | Where-Object { $_ })
    return [pscustomobject]@{ ok = ($p.Count -eq 0); signer = "$(if ($facts) { $facts.signer })"; problems = $p }
}

function Get-PimSqlAccessApplyBatches {
    <#
      EVERY update, run by the UPDATER's own contained user (pim_updater: EXECUTE on the procedure + db_ddladmin). No
      admin, no group, no Support app (P9). Converges: every catalog role exists, every catalog grant is applied, every
      -Users entry ({ userName; appId; role }) exists in its role. -Revoke takes extra grants back ({ role; perm; on }),
      computed by the caller from a read of sys.database_permissions against the catalog.
    #>
    [CmdletBinding()]
    param([System.Collections.IDictionary]$Catalog, [object[]]$Users = @(), [object[]]$Revoke = @())
    if (-not $Catalog) { $Catalog = Get-PimSqlAccessCatalog }
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($role in $Catalog.Keys) {
        if (-not (Test-PimSqlAccessRoleName -Role $role)) { throw "Get-PimSqlAccessApplyBatches: '$role' is not pim_<letters>." }
        [void]$lines.Add("EXEC [pim].[usp_ApplyAccess] @Action = N'role', @Role = N'$role';")
    }
    foreach ($role in $Catalog.Keys) {
        foreach ($gr in @($Catalog[$role])) {
            $t = Test-PimSqlAccessGrant -Role $role -Perm $gr.perm -On $gr.on
            if (-not $t.ok) { throw "Get-PimSqlAccessApplyBatches: $role $($gr.perm) $($gr.on): $($t.problems -join '; ')" }
            [void]$lines.Add("EXEC [pim].[usp_ApplyAccess] @Action = N'grant', @Role = N'$role', @Permission = N'$($gr.perm)', @Target = N'$($gr.on)';")
        }
    }
    foreach ($r in @($Revoke | Where-Object { $_ })) {
        $t = Test-PimSqlAccessGrant -Role $r.role -Perm $r.perm -On $r.on
        if (-not $t.ok) { throw "Get-PimSqlAccessApplyBatches: revoke $($r.role) $($r.perm) $($r.on): $($t.problems -join '; ')" }
        [void]$lines.Add("EXEC [pim].[usp_ApplyAccess] @Action = N'revoke', @Role = N'$($r.role)', @Permission = N'$($r.perm)', @Target = N'$($r.on)';")
    }
    foreach ($u in @($Users | Where-Object { $_ })) {
        if (-not (Test-PimSqlAccessRoleName -Role $u.role)) { throw "Get-PimSqlAccessApplyBatches: user $($u.userName): role '$($u.role)' is not pim_<letters>." }
        if ("$($u.userName)" -notmatch '^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,127}$') { throw "Get-PimSqlAccessApplyBatches: '$($u.userName)' is not a safe database user name." }
        $g = [guid]"$($u.appId)"
        [void]$lines.Add("EXEC [pim].[usp_ApplyAccess] @Action = N'user', @Role = N'$($u.role)', @UserName = N'$("$($u.userName)".Replace("'", "''"))', @AppId = '$g';")
    }
    return @($lines.ToArray())
}

function Get-PimSqlAccessStateSql {
    <#
      READ-ONLY. What the database holds today: the procedure (exists, this version, signed), the signer certificate's
      expiry + whether its private key is gone, and every grant held by a pim_* role -- so the updater can compute
      -Revoke and a cut-over can prove its result. Result sets: 1 = one row of facts, 2 = role / perm / on rows.
    #>
    [CmdletBinding()] param()
    $m = (Get-PimSqlAccessMarker)
    $at = "COALESCE(OBJECT_ID(N'pimaccess.usp_ApplyAccess'), OBJECT_ID(N'pim.usp_ApplyAccess'))"   # in its own schema, else in the schema pim
    return @"
SELECT
  CASE WHEN $at IS NULL THEN 0 ELSE 1 END AS procExists,
  CASE WHEN ISNULL(OBJECT_DEFINITION($at), N'') LIKE N'%$m%' THEN 1 ELSE 0 END AS procCurrent,
  (SELECT TOP 1 c.name FROM sys.crypt_properties cp JOIN sys.certificates c ON c.thumbprint = cp.thumbprint
     WHERE cp.major_id = $at) AS signer,
  (SELECT TOP 1 c.expiry_date FROM sys.crypt_properties cp JOIN sys.certificates c ON c.thumbprint = cp.thumbprint
     WHERE cp.major_id = $at) AS signerExpiry,
  (SELECT TOP 1 CASE WHEN c.pvt_key_encryption_type = 'NA' THEN 1 ELSE 0 END FROM sys.crypt_properties cp
     JOIN sys.certificates c ON c.thumbprint = cp.thumbprint WHERE cp.major_id = $at) AS privateKeyRemoved;
SELECT r.name AS role, dp.permission_name AS perm,
  CASE dp.class WHEN 3 THEN N'SCHEMA::' + SCHEMA_NAME(dp.major_id)
                WHEN 1 THEN OBJECT_SCHEMA_NAME(dp.major_id) + N'.' + OBJECT_NAME(dp.major_id) END AS [on]
FROM sys.database_permissions dp JOIN sys.database_principals r ON r.principal_id = dp.grantee_principal_id
WHERE r.type = 'R' AND r.is_fixed_role = 0 AND r.name LIKE N'pim[_]%' AND dp.state IN ('G', 'W') AND dp.class IN (1, 3);
"@
}

function Get-PimSqlAccessRevokeList {
    <#
      PURE. Grants a pim_* role holds that the catalog does not list -> what the updater revokes, so access CONVERGES
      (a catalog that shrinks takes rights back). Never touches EXECUTE on the procedure (that is the admin grant to
      pim_updater, outside the catalog by design) and never a role the catalog does not name.
    #>
    [CmdletBinding()] param([object[]]$Held = @(), [System.Collections.IDictionary]$Catalog)
    if (-not $Catalog) { $Catalog = Get-PimSqlAccessCatalog }
    $want = @{}
    foreach ($role in $Catalog.Keys) { foreach ($gr in @($Catalog[$role])) { $want["$role|$($gr.perm)|$($gr.on)".ToLowerInvariant()] = $true } }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($h in @($Held | Where-Object { $_ })) {
        if (-not $Catalog.Contains("$($h.role)")) { continue }
        if ("$($h.on)" -eq 'pim.usp_ApplyAccess' -or "$($h.on)" -like 'pimaccess.*') { continue }   # the database job gives these
        # ALIGN 2026-11-04 (internal's updater: "revoke pim_engine EXECUTE pimsupport.usp_SupportGrant: schema 'pimsupport' is
        # not a product schema" -> the whole converge threw, the sqlAccess verdict was never refreshed = "unknown"): a grant on a
        # schema OUTSIDE the product schemas belongs to another signed module (the support JIT, PIM-SupportJit.ps1, grants its
        # own procedures) -- the converge neither owns nor may revoke it, so it is left alone.
        $hs = if ("$($h.on)" -match '^SCHEMA::([A-Za-z_]+)$') { $Matches[1] } elseif ("$($h.on)" -match '^([A-Za-z_]+)\.') { $Matches[1] } else { '' }
        if ($hs -and $hs -notin (Get-PimSqlAccessSchemas)) { continue }
        if (-not $want.ContainsKey("$($h.role)|$($h.perm)|$($h.on)".ToLowerInvariant())) {
            [void]$out.Add([pscustomobject]@{ role = "$($h.role)"; perm = "$($h.perm)"; on = "$($h.on)" })
        }
    }
    return @($out.ToArray())
}

function ConvertFrom-PimSqlSidToAppId {
    <# PURE. A contained Entra user's SID ('0x' + 16 bytes, Guid.ToByteArray order) back to its app (client) id. #>
    [CmdletBinding()] param([AllowEmptyString()][string]$Sid)
    $h = "$Sid".Trim() -replace '^0x', ''
    if ($h -notmatch '^[0-9A-Fa-f]{32}$') { return $null }
    $bytes = New-Object byte[] 16
    for ($i = 0; $i -lt 16; $i++) { $bytes[$i] = [Convert]::ToByte($h.Substring($i * 2, 2), 16) }
    return ([guid]::new($bytes)).ToString()
}

function Get-PimSqlAccessComponentUsers {
    <#
      PURE. Which EXISTING contained Entra users belong in which component role. -Principals: rows { name; sid } of
      sys.database_principals type E. -NameMap: role -> database user name(s) of this install (from the install names,
      CR5). Only users that already exist are returned (their SID gives the app id); a missing one is the setup's or a
      new component's job, never guessed here.
    #>
    [CmdletBinding()] param([object[]]$Principals = @(), [System.Collections.IDictionary]$NameMap)
    $byName = @{}; foreach ($p in @($Principals | Where-Object { $_ })) { $byName["$($p.name)".ToLowerInvariant()] = $p }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($role in @(if ($null -ne $NameMap) { $NameMap.Keys })) {   # an empty map = nobody
        if (-not (Test-PimSqlAccessRoleName -Role $role)) { throw "Get-PimSqlAccessComponentUsers: '$role' is not pim_<letters>." }
        foreach ($n in @($NameMap[$role] | Where-Object { "$_" })) {
            $p = $byName["$n".ToLowerInvariant()]
            if (-not $p) { continue }
            $app = ConvertFrom-PimSqlSidToAppId -Sid "$($p.sid)"
            if (-not $app) { continue }
            [void]$out.Add([pscustomobject]@{ userName = "$($p.name)"; appId = $app; role = $role })
        }
    }
    return @($out.ToArray())
}

function Get-PimSqlAccessInstallNameMap {
    <# The install's database user names per component role (CR5 install names; today's names by default). #>
    # -NoRecord (setup, PIM 100.156 B): the names from the environment / today's defaults only -- no read of the store.
    [CmdletBinding()] param([switch]$NoRecord)
    $nr = [bool]$NoRecord
    # CR5 step 2 (PIM 100.149): THIS install's name first (element [0] is THE user), then every other name the role carries
    # at any install (today's / the CR5 name) -- so setup at a NEW install, which resolves without a record, still gives
    # ca-pim-web pim_web (never the engine's role by default) and caj-pim-updater pim_updater.
    $nm = { param($r, $d)
        $first = $d
        if (Get-Command Get-PimInstallName -ErrorAction SilentlyContinue) { try { if ($nr) { $first = (Get-PimInstallName -Role $r -NoRecord) } else { $first = (Get-PimInstallName -Role $r) } } catch { } }
        $all = @($first)
        if (Get-Command Get-PimInstallNameCandidates -ErrorAction SilentlyContinue) { try { $all = @(Get-PimInstallNameCandidates -Role $r -Preferred $first) } catch { } }
        return $all }
    return [ordered]@{
        pim_web      = @(& $nm 'web' 'ca-pim-manager')
        pim_engine   = @(& $nm 'engine' 'ca-pim-tick')
        pim_updater  = @(& $nm 'updater' 'ca-pim-update')
        pim_asbuilt  = @(& $nm 'asbuilt' 'caj-pim-asbuilt')
        pim_publish  = @(& $nm 'publish' 'ca-pim-publish')
        pim_downlink = @(& $nm 'downlink' 'ca-pim-downlink-s6')
    }
}

function Get-PimSqlAccessStoredNames {
    <#
      PURE. SCHEMA-OWNER-1. The user names that ONLY the stored record (-Json: pim.Settings 'InstallNames') gives a role: { role; userName }.
      A name that also comes from this run's environment, today's defaults or the known names is not in it.
    #>
    [CmdletBinding()] param([AllowEmptyString()][string]$Json = '')
    if (-not "$Json".Trim() -or -not (Get-Command Get-PimInstallName -ErrorAction SilentlyContinue)) { return }
    $rec = $null; try { $rec = $Json | ConvertFrom-Json; if ($rec -is [string]) { $rec = $rec | ConvertFrom-Json } } catch { $rec = $null }
    if ($null -eq $rec) { return }
    $known = Get-PimSqlAccessInstallNameMap -NoRecord
    foreach ($role in @($known.Keys)) {
        $n = "$(Get-PimInstallName -Role ($role -replace '^pim_', '') -Record $rec)"
        if (@($known[$role]) -notcontains $n) { [pscustomobject]@{ role = $role; userName = $n } }
    }
}

function Select-PimSqlAccessUsers {
    <#
      PURE. SCHEMA-OWNER-1. The stored record of names can be written by more than the update job, so its word alone moves nobody from one
      of PIM's roles into another. Of -Users (Get-PimSqlAccessComponentUsers):
        a name this run knows without the record (Get-PimSqlAccessInstallNameMap -NoRecord), a user that already is in that role, and a user
        that is in no role of PIM (a renamed or moved identity): go on
        a user that is in ANOTHER role of PIM, or whose roles could not be read (-Principals: pimRoles, rolesRead): refused
      Returns { users; refused (one line each) }. A membership that exists is never taken away.
    #>
    [CmdletBinding()] param([object[]]$Users = @(), [object[]]$Principals = @())
    $go = [System.Collections.Generic.List[object]]::new(); $no = [System.Collections.Generic.List[string]]::new()
    $known = Get-PimSqlAccessInstallNameMap -NoRecord
    $byName = @{}; foreach ($p in @($Principals | Where-Object { $_ })) { $byName["$($p.name)"] = $p }   # a hashtable key ignores case
    foreach ($u in @($Users | Where-Object { $_ })) {
        $p = $byName["$($u.userName)"]; $in = @("$($p.pimRoles)" -split '\|' | Where-Object { $_ } | Sort-Object)
        if (@($known["$($u.role)"]) -contains "$($u.userName)" -or $in -contains "$($u.role)") { $go.Add($u) }
        elseif ($in.Count) { $no.Add("refused: $($u.userName) is in $($in -join ', '), the stored names say $($u.role)") }
        elseif ("$($p.rolesRead)" -ne '1') { $no.Add("refused: which roles $($u.userName) is in could not be read, the stored names say $($u.role)") }
        else { $go.Add($u) }
    }
    return [pscustomobject]@{ users = @($go.ToArray()); refused = @($no.ToArray()) }
}

function Get-PimSqlComponentAccess {
    <#
      PURE (CR5 names via Get-PimInstallName when loaded). The ONE answer to "which database roles does this component's
      contained user get" for a NEW install (framework 12.23 P2/P3/P8, PIM 100.156 B). Setup, the in-network init job and
      the hybrid-worker grant all ask here, so the model cannot differ between them.
        web       pim_web                       engine    pim_engine (also every other ca-pim-* worker app)
        updater   pim_updater + db_ddladmin     asbuilt   pim_asbuilt
                  + db_owner (d4a324be)
        publish   pim_publish                   downlink  pim_downlink + pim_engine (ca-pim-downlink*; it runs the
                                                          managed tenant's engine apply as a child)
        hybrid    pim_hybrid                    vmhost    pim_web + pim_engine + pim_updater + db_ddladmin (the VM
                                                          runs the Manager AND the engine AND applies its own schema)
      NEVER db_datareader / db_datawriter. db_ddladmin only for the identities that apply the schema. db_owner ONLY for
      the updater -- OWNER DECISION d4a324be (2026-12-01, "UPDATER-SQL-ADMIN: narrow to db_owner on PIM's database"): the
      updater is no longer a standing member of the SQL admin group (full server administrator); its own contained user is
      db_owner of PIM's OWN database and nothing at server level.
      -Component wins; else the user name is matched against the install's names (Get-PimSqlAccessInstallNameMap).
      Returns { component; roles[] }.
    #>
    [CmdletBinding()]
    param([AllowEmptyString()][string]$DbUserName = '',
          [ValidateSet('', 'web', 'engine', 'updater', 'asbuilt', 'publish', 'downlink', 'hybrid', 'vmhost')][string]$Component = '',
          [System.Collections.IDictionary]$NameMap)
    $c = "$Component"
    if (-not $c) {
        if (-not $NameMap) { $NameMap = Get-PimSqlAccessInstallNameMap -NoRecord }
        $n = "$DbUserName".Trim()
        foreach ($role in $NameMap.Keys) {
            if (@($NameMap[$role] | Where-Object { "$_" -and "$_" -ieq $n }).Count) { $c = "$role" -replace '^pim_', ''; break }
        }
        if (-not $c -and $n -match '^(?i)caj?-pim-downlink') { $c = 'downlink' }
        if (-not $c) { $c = 'engine' }
    }
    $roles = switch ($c) {
        'web'      { @('pim_web') }
        'updater'  { @('pim_updater', 'db_ddladmin', 'db_owner') }   # d4a324be: db_owner on PIM's own database, never the admin group
        'asbuilt'  { @('pim_asbuilt') }
        'publish'  { @('pim_publish') }
        # the downlink job also runs the ENGINE APPLY of the managed tenant (Invoke-PimScenarioRun, a child of
        # downlink-job-entry.ps1), so it needs the engine's role beside its own (pim_downlink covers only the entry script).
        'downlink' { @('pim_downlink', 'pim_engine') }
        'hybrid'   { @('pim_hybrid') }
        'vmhost'   { @('pim_web', 'pim_engine', 'pim_updater', 'db_ddladmin') }
        default    { @('pim_engine') }
    }
    return [pscustomobject]@{ component = $c; roles = @($roles) }
}

function Get-PimSqlUpdaterLeastRoles {
    <#
      PURE. LITERAL. NEW-INSTALL-UPDATER-ID-1 (3.1.97, Invardia 2026-12-15): the database roles of id-pim-updater at a NEW install --
      pim_updater + db_ddladmin, NOT db_owner (d4a324be narrowed the updater down from SQL server admin; less is enough). The full
      update sequence is proven with exactly these two on real SQL (tests/Test-PimSqlAccessRealSql.ps1 section P). An existing
      install keeps what it has: Get-PimSqlComponentAccess 'updater' is unchanged and nothing takes db_owner away.
    #>
    return @('pim_updater', 'db_ddladmin')
}

function Get-PimSqlAccessPrerequisiteSql {
    <#
      PURE. What must exist BEFORE the admin batches sign the procedure, so the signer gets CONTROL on it: the platform
      schema (empty is fine -- the shipped schema fills it) and the demo tables (the web app has no DDL right in the
      model, so a first demo Enable must find them; PIM 100.156 run-2 note (a)). Idempotent. Admin only.
    #>
    [CmdletBinding()] param()
    $l = New-Object System.Collections.Generic.List[string]
    [void]$l.Add("IF SCHEMA_ID(N'platform') IS NULL EXEC(N'CREATE SCHEMA [platform] AUTHORIZATION [dbo];');")
    if (-not (Get-Command Get-PimDemoSchemaDdl -ErrorAction SilentlyContinue)) {
        $demo = Join-Path $PSScriptRoot 'PIM-DemoData.ps1'
        if (Test-Path -LiteralPath $demo) { . $demo }
    }
    if (Get-Command Get-PimDemoSchemaDdl -ErrorAction SilentlyContinue) {
        foreach ($s in ((Get-PimDemoSchemaDdl) -split "`r?`n" | Where-Object { "$_".Trim() })) { [void]$l.Add("$s") }
    } else {
        [void]$l.Add("IF SCHEMA_ID(N'pimdemo') IS NULL EXEC(N'CREATE SCHEMA [pimdemo] AUTHORIZATION [dbo];');")
    }
    return @($l.ToArray())
}

function Get-PimSqlAccessSetupGateSql {
    <#
      READ-ONLY. One row: is the procedure there (hasProc), and how many of the RUNTIME users (-UserNames: the web app and the
      engine of this install) hold a broad fixed role (broadUsers) -- the mark of an existing install never cut over. A
      support / extra user with broad roles does not count (a new install may declare one).
    #>
    [CmdletBinding()] param([string[]]$UserNames = @())
    $names = @($UserNames | Where-Object { "$_" -match '^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,127}$' } | ForEach-Object { "N'" + "$_".Replace("'", "''") + "'" })
    if (-not $names.Count) { $names = @("N''") }
    return @"
SELECT CASE WHEN OBJECT_ID(N'pim.usp_ApplyAccess') IS NULL THEN 0 ELSE 1 END AS hasProc,
  (SELECT COUNT(*) FROM sys.database_role_members m
     JOIN sys.database_principals r ON r.principal_id = m.role_principal_id
     JOIN sys.database_principals u ON u.principal_id = m.member_principal_id
    WHERE r.name IN (N'db_datareader', N'db_datawriter') AND u.name IN ($($names -join ', '))) AS broadUsers;
"@
}

function Test-PimSqlAccessSetupGate {
    <#
      PURE (PIM 100.156 B, framework 12.23 P8). May SETUP run the admin half of the model on this database?
        * the procedure is there already (a new install re-run, or an install the cut-over moved)  -> yes (idempotent)
        * no contained user holds db_datareader / db_datawriter (a NEW install)                    -> yes
        * otherwise: an EXISTING install that was never cut over                                   -> NO: it moves by the
          scripted Support-app cut-over (the customer told beforehand, the owner's yes per batch), never as a side effect
          of re-running a setup script. Nothing is changed; the install keeps its current model.
      Returns { install; reason }.
    #>
    [CmdletBinding()] param([object]$Row)
    if ($null -eq $Row) { return [pscustomobject]@{ install = $false; reason = 'the database could not be read -- the least-privilege model was NOT installed' } }
    if ("$($Row.hasProc)" -eq '1') { return [pscustomobject]@{ install = $true; reason = 'the access procedure is installed -- converging (idempotent)' } }
    if ([int]"$($Row.broadUsers)" -eq 0) { return [pscustomobject]@{ install = $true; reason = 'a new store (no user holds a broad role) -- installing the least-privilege model' } }
    return [pscustomobject]@{ install = $false; reason = ("an EXISTING install that was never cut over ($($Row.broadUsers) user(s) still hold db_datareader / db_datawriter) -- " +
                                                         'the model is NOT installed by setup; it moves by the Support-app cut-over. Nothing changed.') }
}

function Get-PimSqlAccessLacks {
    <#
      PURE. ACCESS-ROLLBACK-1. What does PIM's own list (Get-PimSqlAccessCatalog) give a role that -Held (Get-PimSqlAccessState) does not have?
      One entry per missing right: { role; perm; on; onSeen } -- onSeen = the held list names that target, so it exists. Whether another one
      exists, only the database can say (Get-PimSqlRightsCheckSql). A role always counts as existing: where the signed procedure is, every
      role of the list was made, and one that lost all its rights is not in the held list.
    #>
    [CmdletBinding()] param([object[]]$Held = @())
    $have = @{}; $ons = @{}   # a hashtable key ignores case
    foreach ($h in @($Held | Where-Object { $_ })) { $have["$($h.role)|$($h.perm)|$($h.on)"] = $true; $ons["$($h.on)"] = $true }
    $cat = Get-PimSqlAccessCatalog
    foreach ($r in $cat.Keys) { foreach ($x in @($cat[$r])) { if (-not $have.ContainsKey("$r|$($x.perm)|$($x.on)")) { [pscustomobject]@{ role = $r; perm = "$($x.perm)"; on = "$($x.on)"; onSeen = $ons.ContainsKey("$($x.on)") } } } }
}

function Test-PimSqlAccessWriteRightsLost {
    <#
      ACCESS-ROLLBACK-1: has one of PIM's roles lost its EXECUTE on the two write procedures (going back to an older release takes it away)?
      Asked through the signed procedure, which shows every kind of update job the whole list: a small one cannot see another role's rights,
      and one that is db_owner may always run them itself. $false = nothing lost, or it could not be read. Read only, never throws.
    #>
    [CmdletBinding()] param([AllowEmptyString()][string]$ConnectionString = '', [Parameter(Mandatory)][scriptblock]$Query)
    try {
        $st = Get-PimSqlAccessState -ConnectionString $ConnectionString -Query $Query
        if ("$($st.via)" -ne 'procedure' -or -not @($st.held).Count) { return $false }
        return [bool]@(Get-PimSqlAccessLacks -Held @($st.held) | Where-Object { $_.on -in 'pim.usp_AccessGrantSet', 'pim.usp_SettingSet' }).Count
    } catch { }
    return $false
}

function Invoke-PimSqlAccessConverge {
    <#
      Run by the UPDATER after the schema step (framework §12.23 P4/P9). Through the signed procedure ONLY:
        - not installed yet (no procedure / unsigned): changes NOTHING, returns applied = $false + the reason (the admin
          run -- setup or the Support-app cut-over -- installs it; the broad roles keep the install working meanwhile)
        - installed: every role + grant from the catalog, every existing component user into its role; extra
          grants are counted, and revoked only with -TakeBack. Additive to the fixed roles: the broad roles are dropped only by the admin cut-over's SECOND run (P8).
          SCHEMA-OWNER-1: a user that is in another role of PIM is not put into a role on the stored names' word alone
          (Select-PimSqlAccessUsers): said in the log and returned as 'refused'; no error. -NameMap empty = rights only, no user.
      Never throws for a missing model; a failing EXEC throws (the caller reports it and does not block the update).
      -Query / -Exec: scriptblocks (cs, sql) for tests; default Invoke-PimSqlQuery / Invoke-PimSqlNonQuery.
    #>
    [CmdletBinding()]
    # -ConnectionString may be EMPTY when -Query / -Exec carry the caller's own open connection (the admin run, the
    # Support-app cut-over): a Mandatory [string] refused '' and the admin run threw before converging (VM gate4, 2026-10-15).
    # -NoRevoke (DBINIT-STEP-FILTER, framework 8.18): ADD only -- no grant is taken away (the grants-only database job beside a
    # running PIM job: a grant the running job still uses is never revoked under it). Default: unchanged.
    # NO-RIGHT-TAKEN-1 (3.1.118): ADD only is the DEFAULT now. A right a role holds beyond the catalog stays and is returned as
    # 'extra' (said in the log). -TakeBack: a person asked for it by name; no setup, update or check passes it.
    param([AllowEmptyString()][string]$ConnectionString = '', [scriptblock]$Query, [scriptblock]$Exec, [System.Collections.IDictionary]$NameMap, [switch]$NoRevoke, [switch]$TakeBack)
    if (-not "$ConnectionString" -and (-not $Query -or -not $Exec)) { throw 'Invoke-PimSqlAccessConverge: no connection string and no -Query/-Exec -- nothing to run against.' }
    if (-not $Query) { $Query = { param($cs, $sql) Invoke-PimSqlQuery -ConnectionString $cs -Sql $sql } }
    if (-not $Exec) { $Exec = { param($cs, $sql) [void](Invoke-PimSqlNonQuery -ConnectionString $cs -Sql $sql) } }
    if ($null -eq $NameMap) { $NameMap = Get-PimSqlAccessInstallNameMap }   # an EMPTY one is an answer: nobody is put into a role
    # WHO this run is in the database (PIM 100.156: the proof that the updater converges as its OWN contained user, not as
    # dbo through the SQL admin group). Read-only, visible to every principal; never fails the converge.
    $runAs = ''; $dbOwner = $false
    try {
        $me = @(& $Query $ConnectionString "SELECT USER_NAME() AS userName, IS_ROLEMEMBER('db_owner') AS dbOwner;")[0]
        if ($me) { $runAs = "$($me.userName)"; $dbOwner = ("$($me.dbOwner)" -eq '1') }
    } catch { }
    $st = Get-PimSqlAccessState -ConnectionString $ConnectionString -Query $Query
    $facts = $st.facts
    if (-not $facts -or "$($facts.procExists)" -ne '1' -or -not "$($facts.signer)") {
        # A least-privilege caller sees no certificate in the catalog: an installed procedure WITHOUT the v2 state action
        # (marker v1) reads as unsigned here. Say so -- "not installed" would send support to the wrong fix.
        $why = if ($facts -and "$($facts.procExists)" -eq '1' -and "$($st.via)" -eq 'catalog' -and -not $dbOwner) {
            'the access procedure is installed but this identity cannot read its state (a procedure older than v2, or no EXECUTE on it) -- re-sign it with v2 (ops sqlaccess-cutover.ps1 through the Support app); nothing changed'
        } else { 'the access procedure is not installed yet -- an admin run (setup or the Support-app cut-over) installs it; nothing changed' }
        return [pscustomobject]@{ applied = $false; reason = $why; statements = 0; via = "$($st.via)"; runAs = $runAs; dbOwner = $dbOwner }
    }
    $held = @($st.held)
    # 🪤 Metadata visibility: a least-privilege updater (pim_updater + db_ddladmin, no ALTER ANY USER) sees ITSELF in
    # sys.database_principals, not the other components' users -- so after the updater leaves the SQL admin group this list
    # holds only the updater. Nothing is lost: the admin run (setup / the cut-over) converged every existing component user
    # into its role, and a user the UPDATER makes (the as-built reader) is passed with its app id. Reported as visibleUsers.
    # SCHEMA-OWNER-1: with the roles of PIM each one is in; rolesRead = this caller is shown them (every member, or itself)
    $principals = @(& $Query $ConnectionString @"
SELECT p.name, CONVERT(VARCHAR(40), p.sid, 1) AS sid,
       (SELECT STRING_AGG(CONVERT(NVARCHAR(MAX), USER_NAME(m.role_principal_id)), N'|') FROM sys.database_role_members m WHERE m.member_principal_id = p.principal_id AND USER_NAME(m.role_principal_id) LIKE N'pim[_]%') AS pimRoles,
       CASE WHEN ISNULL(IS_ROLEMEMBER(N'db_owner'), 0) = 1 OR USER_NAME() = N'dbo' OR p.principal_id = DATABASE_PRINCIPAL_ID() THEN 1 ELSE 0 END AS rolesRead
  FROM sys.database_principals p WHERE p.type = 'E';
"@)
    $sel = Select-PimSqlAccessUsers -Users @(Get-PimSqlAccessComponentUsers -Principals $principals -NameMap $NameMap) -Principals $principals
    $users = @($sel.users); $refused = @($sel.refused)
    if ($refused.Count) { Write-Host "[access] not put into a role: $($refused -join '; '). Nothing else is affected." -ForegroundColor Yellow }
    $extra = @(Get-PimSqlAccessRevokeList -Held $held)
    $revoke = @(if ($TakeBack -and -not $NoRevoke) { $extra })
    $all = @(Get-PimSqlAccessApplyBatches -Users $users -Revoke $revoke)
    # 2.4.644 (live 2026-10-16): a catalog grant the role ALREADY holds is converged -- it is not sent again, so it can never
    # be reported as refused (internal: 4 grants on SCHEMA::pimdemo were held -- an admin had applied them -- and still
    # logged as "4 of 47 refused"). The held list is what the state read returned (through the procedure: complete).
    $heldKey = @{}
    foreach ($h in $held) { if ($h -and "$($h.role)" -and "$($h.perm)" -and "$($h.on)") { $heldKey["grant|$($h.role)|$($h.perm)|$($h.on)".ToLowerInvariant()] = $true } }
    $lines = New-Object System.Collections.Generic.List[string]; $already = 0
    foreach ($l in $all) {
        if ($l -match "@Action = N'grant', @Role = N'([^']+)', @Permission = N'([^']+)', @Target = N'([^']+)';$" -and $heldKey.ContainsKey("grant|$($Matches[1])|$($Matches[2])|$($Matches[3])".ToLowerInvariant())) { $already++; continue }
        [void]$lines.Add($l)
    }
    # Every line is tried: one refusal (e.g. a schema the signer was never given a right on) must not leave the rest of the
    # catalog unapplied. Any refusal is then THROWN as one message (the caller reports it and never blocks the update).
    $failed = New-Object System.Collections.Generic.List[string]; $schemaRefused = $false
    foreach ($l in $lines) {
        try { & $Exec $ConnectionString (ConvertTo-PimSqlAccessCall -Sql $l) }
        catch {
            if ($l -match "@Target = N'SCHEMA::") { $schemaRefused = $true }
            [void]$failed.Add(("{0} -> {1}" -f ($l -replace '^EXEC \[pim\]\.\[usp_ApplyAccess\] ', ''), (("$($_.Exception.Message)" -split "`n")[0])))
        }
    }
    if ($failed.Count) {
        # A schema-level refusal on an install signed before 2.4.644: the signer has no right on a product schema created after
        # the signing. Say what fixes it (the next admin run tops the signer up -- no re-sign) instead of a bare refusal.
        $hint = if ($schemaRefused) { ' -- a product schema created after the procedure was signed: the signer holds no right on it until the next admin run (setup re-run / the Support-app cut-over) tops it up; nothing else is affected' } else { '' }
        throw ("{0} of {1} access statement(s) refused through the signed procedure (as {2}): {3}{4}" -f $failed.Count, $lines.Count, $(if ($runAs) { $runAs } else { '?' }), (@($failed.ToArray() | Select-Object -First 3) -join ' | '), $hint)
    }
    return [pscustomobject]@{ applied = $true; reason = ''; statements = $lines.Count; alreadyHeld = $already; users = @($users | ForEach-Object { "$($_.userName)->$($_.role)" }); refused = $refused; revoked = $revoke.Count; extra = ($extra.Count - $revoke.Count)
                              signer = "$($facts.signer)"; signerExpiry = $facts.signerExpiry; privateKeyRemoved = "$($facts.privateKeyRemoved)" -eq '1'
                              via = "$($st.via)"; runAs = $runAs; dbOwner = $dbOwner; visibleUsers = @($principals).Count }
}

function New-PimSqlAccessVerdict {
    <#
      PURE (§33.0 MORE TELEMETRY, field SqlAccess). The verdict the UPDATER records in UpdateState.sqlAccess after its access
      converge, so the heartbeat only READS it (the tick needs no right on the signed procedure):
        model                 least-privilege (the signed procedure is installed: run 1 happened) | broad (not installed)
        run1                  $true when the model is installed (the converge applied, or applied with some statements refused)
        run2                  $true when no RUNTIME user (web / engine) holds db_datareader / db_datawriter any more (the
                              cut-over's second run, framework 12.23 P8); $false when one does; $null when the updater cannot
                              see it (-BroadUsers $null: a least-privilege updater does not see the other users' roles)
                              SETUPSTEPS-TRUTH (a): -FactsRun2 -- the same answer read through the signed access facts
                              procedure (Get-PimAccessFactsRun2: $true / $false / $null) -- is used when -BroadUsers is not
                              known; absent / not determined = $null, never a guess
        updaterInAdminGroup   the converge ran as dbo (the updater is still in the SQL admin group); d4a324be: its OWN user
                              in db_owner is NOT the admin group (runAs = its own name decides; db_owner only when unnamed)
        checkedUtc            when
        run2Source            SQLACCESS-STORED (2026-11-05): 'live' = run2 was read in THIS run; 'stored' = the live read was
                              not possible (an updater that left the SQL admin group, no readable facts procedure) and run2
                              is the STORED cut-over record: -Previous (the last UpdateState.sqlAccess) said run 2 done;
                              '' = not determined (run2 $null)
        run2CheckedUtc        when run 2 was last READ live (a stored record keeps the time of the read it carries)
        run2Reason            why the live read was not possible (-Run2Reason), '' when it was read
      -Converge: what Invoke-PimSqlAccessConverge returned; -ErrorText: what it threw instead. Anything else = $null (no verdict).
      -Previous: the stored verdict (UpdateState.sqlAccess of the last run). ONLY a stored run2 = $true is carried, ONLY when
      the model is still least-privilege and this run could not read run 2 -- a live answer ($true / $false) always wins, a
      stored $false or $null is never carried (not done / not known stays unknown, never a guess).
    #>
    [CmdletBinding()] param([AllowNull()][object]$Converge = $null, [AllowEmptyString()][string]$ErrorText = '', [AllowNull()][object]$BroadUsers = $null,
                            [AllowNull()][object]$FactsRun2 = $null, [AllowNull()][object]$Previous = $null, [AllowEmptyString()][string]$Run2Reason = '',
                            [datetime]$NowUtc = [datetime]::UtcNow)
    $model = $null; $admin = $null
    if ($null -ne $Converge -and $Converge.PSObject.Properties['applied']) {
        $model = if ([bool]$Converge.applied) { 'least-privilege' } else { 'broad' }
        # d4a324be: the updater's OWN user is db_owner of PIM's database, so db_owner no longer means "in the SQL admin group".
        # A member of the server's Entra admin group signs in as dbo; its own contained user signs in under its own name.
        # The name decides when it is known; only an unnamed answer falls back to db_owner (records written before 3.x).
        if ($Converge.PSObject.Properties['runAs'] -and "$($Converge.runAs)".Trim()) { $admin = ("$($Converge.runAs)".Trim() -eq 'dbo') }
        elseif ($Converge.PSObject.Properties['dbOwner']) { $admin = [bool]$Converge.dbOwner }
    } elseif ("$ErrorText" -match 'refused through the signed procedure') {
        # the procedure IS installed and ran; some statements were refused (e.g. a schema the signer has no CONTROL on)
        $model = 'least-privilege'
        if ("$ErrorText" -match '\(as ([^)]+)\)') { $who = $Matches[1].Trim(); if ($who -and $who -ne '?') { $admin = ($who -eq 'dbo') } }
    }
    if (-not $model) { return $null }
    $run2 = $null; $bn = 0
    if ($null -ne $BroadUsers -and [int]::TryParse("$BroadUsers", [ref]$bn)) { $run2 = ($bn -eq 0) }
    elseif ($FactsRun2 -is [bool]) { $run2 = [bool]$FactsRun2 }
    $now = $NowUtc.ToUniversalTime().ToString('o')
    $src = ''; $r2At = ''; $why = ''
    if ($null -ne $run2) { $src = 'live'; $r2At = $now }
    elseif ($model -eq 'least-privilege' -and $null -ne $Previous) {
        $pf = { param($k) if ($Previous -is [System.Collections.IDictionary]) { if ($Previous.Contains($k)) { return $Previous[$k] }; return $null }
                if ($Previous.PSObject.Properties[$k]) { return $Previous.$k }; return $null }
        $pr2 = & $pf 'run2'
        $prDone = ($pr2 -is [bool] -and $pr2) -or ("$pr2" -match '^(?i:true|1)$')
        if ("$(& $pf 'model')" -eq 'least-privilege' -and $prDone) {
            $run2 = $true; $src = 'stored'
            $r2At = "$(& $pf 'run2CheckedUtc')".Trim(); if (-not $r2At) { $r2At = "$(& $pf 'checkedUtc')".Trim() }
        }
    }
    if ($src -ne 'live') { $why = "$Run2Reason".Trim(); if (-not $why) { $why = 'run 2 could not be read in this run' } }
    return [ordered]@{ model = $model; run1 = ($model -eq 'least-privilege'); run2 = $run2; updaterInAdminGroup = $admin; checkedUtc = $now
                       run2Source = $src; run2CheckedUtc = $r2At; run2Reason = $why }
}

function Test-PimSqlAccessInstalledState {
    <#
      PURE. Judge the read-back after an admin run: the procedure exists, is THIS version, is signed by a pimaccess_signer
      certificate that expires in 2099 or later and holds no private key. Returns { ok; problems[] }. A missing row fails.
    #>
    [CmdletBinding()] param([object]$Facts)
    $p = New-Object System.Collections.Generic.List[string]
    if ($null -eq $Facts) { return [pscustomobject]@{ ok = $false; problems = @('the read-back returned no row -- nothing is proven') } }
    if ("$($Facts.procExists)" -ne '1') { [void]$p.Add('the access procedure does not exist') }
    if ("$($Facts.procCurrent)" -ne '1') { [void]$p.Add('the access procedure is not this version') }
    if ("$($Facts.signer)" -notlike "$((Get-PimSqlAccessSignerPrefix))*") { [void]$p.Add('the access procedure is not signed in its own schema') }
    if (-not $Facts.signerExpiry -or ([datetime]$Facts.signerExpiry).Year -lt 2099) { [void]$p.Add("the signer certificate expires before 2099 ($($Facts.signerExpiry))") }
    if ("$($Facts.privateKeyRemoved)" -ne '1') { [void]$p.Add('the signer certificate still holds its private key') }
    return [pscustomobject]@{ ok = ($p.Count -eq 0); problems = @($p.ToArray()) }
}

function Invoke-PimSqlAccessInstall {
    <#
      The ADMIN run (framework §12.23 P4 / P8 run 1 / P9), shared by setup and the Support-app cut-over: the admin batches
      (procedure, certificate, signature, pim_updater + EXECUTE, the updater user), the read-back (Test-PimSqlAccessInstalledState),
      then ONE converge so every component user is in its role at once. ADDITIVE: no fixed-role membership is removed here
      (the broad roles go in the cut-over's SECOND run, after a green pipeline). Must run as an admin of the database.
      -Query / -Exec: scriptblocks (cs, sql) -- the caller's own connection (Support app, dbinit job, setup host).
      -WithPrerequisites (setup, PIM 100.156 B): first the platform schema + the demo tables (Get-PimSqlAccessPrerequisiteSql),
      so the signer gets CONTROL on every product schema and the web app never needs a DDL right. The cut-over omits it.
    #>
    [CmdletBinding()]
    param([string]$ConnectionString = '', [Parameter(Mandatory)][scriptblock]$Query, [Parameter(Mandatory)][scriptblock]$Exec,
          [string]$UpdaterUserName = '', [string]$UpdaterAppId = '', [switch]$UpdaterNoDbOwner, [System.Collections.IDictionary]$NameMap, [switch]$WithPrerequisites,
          # -KnownNames: the users the caller itself makes in this run, for the look (the rest it reads, Get-PimSqlAccessKnownNamesSql)
          [string[]]$KnownNames = @(),
          # -SetupGate (setup, PIM 100.156 B): first Test-PimSqlAccessSetupGate -- an existing install never cut over is
          # LEFT ALONE (returns { ok; skipped = $true; reason }), the cut-over owns it (framework 12.23 P8).
          [switch]$SetupGate)
    if ($SetupGate) {
        $gm = if ($NameMap) { $NameMap } else { Get-PimSqlAccessInstallNameMap -NoRecord }
        $g = Test-PimSqlAccessSetupGate -Row (@(& $Query $ConnectionString (Get-PimSqlAccessSetupGateSql -UserNames (@($gm['pim_web']) + @($gm['pim_engine']))))[0])
        if (-not $g.install) { return [pscustomobject]@{ ok = $true; skipped = $true; reason = $g.reason; signer = ''; signerExpiry = $null; converge = $null } }
    }
    # DATABASE-LOOK-1: what is there, read before the first change. A database user, a role or a right PIM did not make keeps what it has, and this goes on;
    # at anything else that is not PIM's nothing is changed here
    $look = Invoke-PimSqlAccessLook -ConnectionString $ConnectionString -Query $Query -UserNames @(@($UpdaterUserName) + @($KnownNames))
    foreach ($l in @($look.lines)) { Write-Host "[access] $l" }
    if (-not $look.goOn) { throw "the database look: $($look.reason) -- the access model was not changed" }
    # SCHEMA-OWNER-1: first how it is, before anything is put right
    foreach ($l in @((Invoke-PimSqlStoreCheck -ConnectionString $ConnectionString -Query $Query).lines)) { Write-Host "[access] $l" }
    if ($WithPrerequisites) { foreach ($p in @(Get-PimSqlAccessPrerequisiteSql)) { & $Exec $ConnectionString $p } }
    # SCHEMA-OWNER-1: PIM's schemas belong to dbo BEFORE anything is signed or granted (never in the grants-only run beside a PIM job)
    $own = Invoke-PimSqlSchemaOwnerHandOver -ConnectionString $ConnectionString -Query $Query
    foreach ($b in @(Get-PimSqlAccessAdminBatches -UpdaterUserName $UpdaterUserName -UpdaterAppId $UpdaterAppId -UpdaterNoDbOwner:$UpdaterNoDbOwner)) { & $Exec $ConnectionString $b }
    $facts = (Get-PimSqlAccessState -ConnectionString $ConnectionString -Query $Query).facts
    $v = Test-PimSqlAccessInstalledState -Facts $facts
    if (-not $v.ok) { throw "the access model did not install: $($v.problems -join '; ')" }
    $pl = Test-PimSqlAccessOwnPlaceState -Row (@(& $Query $ConnectionString (Get-PimSqlAccessOwnPlaceStateSql))[0])
    if (-not $pl.ok) { throw "the signed procedures are not in place: $($pl.problems -join '; ')" }
    # SETUPSTEPS-TRUTH (a): the read-only facts procedure, on the same admin connection, BEFORE the converge (so the converge
    # finds it and keeps its catalog EXECUTE grants). Telemetry: never throws, never fails the admin run (returned as accessFacts).
    $af = Invoke-PimSqlAccessFactsInstall -ConnectionString $ConnectionString -Query $Query -Exec $Exec
    # Framework 12.27 SQL-STATS: AUTO_UPDATE_STATISTICS_ASYNC ON + pim.usp_RefreshStatistics (WITH EXECUTE AS OWNER) -- both need
    # an admin (real SQL: the least-privilege updater may do neither), so the ADMIN run sets them, BEFORE the converge (which then
    # grants the job roles EXECUTE on the procedure). Telemetry: never throws, never fails the admin run (returned as statistics).
    $stats = $null
    if (Get-Command Initialize-PimSqlStatistics -ErrorAction SilentlyContinue) {
        try { $stats = Initialize-PimSqlStatistics -ConnectionString $ConnectionString -Query $Query -Exec $Exec -Admin }
        catch { Write-Warning "[access] statistics not set by the admin run: $($_.Exception.Message)" }
    }
    $conv = Invoke-PimSqlAccessConverge -ConnectionString $ConnectionString -Query $Query -Exec $Exec -NameMap $NameMap
    # the first cut-over puts the old owner in its role only now: a hand-over that waited for that is done here, and the rights once more
    if ($own.state -eq 'no-role') {
        $own = Invoke-PimSqlSchemaOwnerHandOver -ConnectionString $ConnectionString -Query $Query
        if ($own.changed) { $conv = Invoke-PimSqlAccessConverge -ConnectionString $ConnectionString -Query $Query -Exec $Exec -NameMap $NameMap }
    }
    foreach ($l in @($own.lines)) { Write-Host "[access] $l" }
    # Invardia's ruling 2026-12-27: direct writes on pim.AccessGrant are refused only AFTER the right to run its procedure is given (the converge
    # above) and read back (in the batch itself). Not set = said, never an error; the update job reports it and nothing waits for it.
    $refusal = 'unknown'
    try {
        if (-not (Get-Command Get-PimAccessGrantDenySql -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-AccessGrant.ps1') }
        $rfRow = @(& $Query $ConnectionString (Get-PimAccessGrantDenySql))[0]
        if ($rfRow -and "$($rfRow.denyState)".Trim()) { $refusal = "$($rfRow.denyState)" }
    } catch { $refusal = "not set: $((("$($_.Exception.Message)") -split "`n")[0])" }
    if ($refusal -notin @('applied', 'no-table')) { Write-Host "[access] direct writes to the access table are not refused yet ($refusal); nothing waits for it" }
    return [pscustomobject]@{ ok = $true; skipped = $false; reason = ''; accessRefusal = $refusal; schemaOwner = $own; signer = "$($facts.signer)"; signerExpiry = $facts.signerExpiry; converge = $conv; accessFacts = $af; statistics = $stats }
}

# ---- DBINIT-STEP-FILTER (framework 8.18 amended; PIM 3.0.51): THE GRANTS-ONLY ADMIN RUN, beside a running PIM job ------------
function Get-PimSqlAccessGrantsOnlySchemaSql {
    <# READ-ONLY. One row: the product schemas that are NOT there (a comma list; '' = all four exist). #>
    [CmdletBinding()] param()
    return "SELECT ISNULL((SELECT STRING_AGG(s.n, N',') FROM (VALUES (N'pim'), (N'platform'), (N'pimdemo'), (N'pimaccess')) AS s(n) WHERE SCHEMA_ID(s.n) IS NULL), N'') AS missing;"
}

function Test-PimSqlAccessResignNeeded {
    <#
      PURE. Would the admin batches re-create or re-sign the access procedure? Their own conditions: batch 2 (missing, or not this version)
      and batch 3 (not signed by a pimaccess_signer certificate, so also: not in its own schema yet). $null facts = not known ($null).
    #>
    [CmdletBinding()] param([AllowNull()][object]$Facts)
    if ($null -eq $Facts) { return $null }
    return (-not ("$($Facts.procExists)" -eq '1' -and "$($Facts.procCurrent)" -eq '1' -and "$($Facts.signer)" -like "$((Get-PimSqlAccessSignerPrefix))*"))
}

function Invoke-PimSqlAccessGrantsOnly {
    <#
      The ADMIN run of the access model reduced to the part that may run BESIDE a running PIM job (framework 8.18, PIM
      DBINIT-STEP-FILTER): roles, grants and users only. Compared with Invoke-PimSqlAccessInstall it
        * NEVER creates an object: the three product schemas must already be there (batch 1 is create-if-missing -- allowed
          only because they exist); a missing one -> skipped, nothing changed (the full run, between runs, creates it);
        * never touches a procedure the pipeline CALLS: no statistics procedure, no access facts procedure, no prerequisites
          (demo tables);
        * re-creates / re-signs the access procedure (only the updater and this job call it) ONLY when
          Get-PimSchemaQuiesceDbInitResign allows it: no Support session open (-SupportState, Get-PimSupportJitState). Held ->
          the admin batches do not run at all; the roles and grants still converge through the procedure that is there;
        * ADDS only (converge -NoRevoke): a grant a running job still uses is never taken away under it.
      -Query / -Exec: scriptblocks (cs, sql) on the caller's admin connection. Never a role removal (run 2 is not here).
      Returns { ok; skipped; reason; resign (none | done | held); resignReason; signer; signerExpiry; converge }.
    #>
    [CmdletBinding()]
    param([string]$ConnectionString = '', [Parameter(Mandatory)][scriptblock]$Query, [Parameter(Mandatory)][scriptblock]$Exec,
          [string]$UpdaterUserName = '', [string]$UpdaterAppId = '', [switch]$UpdaterNoDbOwner, [System.Collections.IDictionary]$NameMap,
          [AllowNull()][object]$SupportState = $null, [switch]$SetupGate)
    $o = [ordered]@{ ok = $true; skipped = $false; reason = ''; resign = 'none'; resignReason = ''; signer = ''; signerExpiry = $null; converge = $null }
    if ($SetupGate) {
        $gm = if ($NameMap) { $NameMap } else { Get-PimSqlAccessInstallNameMap -NoRecord }
        $g = Test-PimSqlAccessSetupGate -Row (@(& $Query $ConnectionString (Get-PimSqlAccessSetupGateSql -UserNames (@($gm['pim_web']) + @($gm['pim_engine']))))[0])
        if (-not $g.install) { $o.skipped = $true; $o.reason = $g.reason; return [pscustomobject]$o }
    }
    $sm = @(& $Query $ConnectionString (Get-PimSqlAccessGrantsOnlySchemaSql))[0]
    if ($null -eq $sm) { $o.skipped = $true; $o.reason = 'which product schemas exist could not be read -- nothing changed beside the run'; return [pscustomobject]$o }
    $miss = "$($sm.missing)".Trim()
    if ($miss) { $o.skipped = $true; $o.reason = "product schema(s) $miss not there yet -- creating them waits for the run end (the full run between runs); nothing changed"; return [pscustomobject]$o }
    $facts = (Get-PimSqlAccessState -ConnectionString $ConnectionString -Query $Query).facts
    $need = Test-PimSqlAccessResignNeeded -Facts $facts
    $rs = [pscustomobject]@{ allow = $false; reason = 'the re-sign rule (PIM-SchemaQuiesce.ps1) is not loaded -- no re-sign' }
    if (Get-Command Get-PimSchemaQuiesceDbInitResign -ErrorAction SilentlyContinue) { $rs = Get-PimSchemaQuiesceDbInitResign -Needed $need -SupportState $SupportState }
    $o.resignReason = "$($rs.reason)"
    if (-not $rs.allow) {
        # the admin batches would re-create / re-sign: none of them runs. The grants converge through what is there (an
        # unsigned / missing procedure -> the converge changes nothing and says so).
        $o.resign = 'held'
        $o.converge = Invoke-PimSqlAccessConverge -ConnectionString $ConnectionString -Query $Query -Exec $Exec -NameMap $NameMap -NoRevoke
        $o.signer = "$(if ($facts) { $facts.signer })"; $o.signerExpiry = $(if ($facts) { $facts.signerExpiry } else { $null })
        return [pscustomobject]$o
    }
    $o.resign = $(if ($need) { 'done' } else { 'none' })
    foreach ($b in @(Get-PimSqlAccessAdminBatches -UpdaterUserName $UpdaterUserName -UpdaterAppId $UpdaterAppId -UpdaterNoDbOwner:$UpdaterNoDbOwner)) { & $Exec $ConnectionString $b }
    $facts2 = (Get-PimSqlAccessState -ConnectionString $ConnectionString -Query $Query).facts
    $v = Test-PimSqlAccessInstalledState -Facts $facts2
    if (-not $v.ok) { throw "the access model did not install: $($v.problems -join '; ')" }
    $o.signer = "$($facts2.signer)"; $o.signerExpiry = $facts2.signerExpiry
    $o.converge = Invoke-PimSqlAccessConverge -ConnectionString $ConnectionString -Query $Query -Exec $Exec -NameMap $NameMap -NoRevoke
    return [pscustomobject]$o
}

function Get-PimSqlAccessState {
    <#
      The access state, read the way a LEAST-PRIVILEGE caller can see it (v2, SI's real-SQL finding 1: a ddladmin-only
      updater sees no grants and no certificates in the catalog views). First through the signed procedure
      (@Action = 'state'); when that is not possible (no procedure, the v1 procedure, no EXECUTE) the direct catalog read
      -- which an admin, or an updater still in the admin group, can see. Returns { facts; held; via }.
      OWN-PLACE-1: the procedure in its own schema where it is there, else in the schema pim (ConvertTo-PimSqlAccessCall).
    #>
    [CmdletBinding()] param([AllowEmptyString()][string]$ConnectionString = '', [Parameter(Mandatory)][scriptblock]$Query)
    try {
        $f = @(& $Query $ConnectionString (ConvertTo-PimSqlAccessCall -Sql "EXEC [pim].[usp_ApplyAccess] @Action = N'state', @What = N'facts';"))[0]
        if ($f -and "$($f.procExists)" -eq '1') {
            $h = @(& $Query $ConnectionString (ConvertTo-PimSqlAccessCall -Sql "EXEC [pim].[usp_ApplyAccess] @Action = N'state', @What = N'grants';"))
            return [pscustomobject]@{ facts = $f; held = $h; via = 'procedure' }
        }
    } catch { }
    $parts = (Get-PimSqlAccessStateSql) -split ';\s*\r?\nSELECT r\.name', 2
    $f = @(& $Query $ConnectionString ($parts[0] + ';'))[0]
    $h = @(& $Query $ConnectionString ('SELECT r.name' + $parts[1]))
    return [pscustomobject]@{ facts = $f; held = $h; via = 'catalog' }
}

# ---- framework §12.23 P8 EXCEPTION (owner 2026-10-18): PRIVATE SQL, NEVER CUT OVER -- THE UPDATER STARTS THE IN-NETWORK
# ADMIN RUN. The Support app has no route to a private database, so the install's own in-network admin job (ca-pim-dbinit)
# does run 1 (Invoke-PimSqlAccessInstall) and, on a LATER update, run 2 (Invoke-PimSqlAccessRun2). The updater only
# decides (Get-PimSqlAccessCutoverStep) and starts the job; it never runs admin SQL itself (Test-PimSqlAccess L4).

function Get-PimSqlAccessBroadRoles { <# PURE. LITERAL. #> return @('db_datareader', 'db_datawriter', 'db_ddladmin') }
function Get-PimSqlAccessRun2MinHours { <# PURE. LITERAL. #> return 12 }
function Get-PimSqlAccessFactsAskHours { <# PURE. LITERAL. #> return 24 }

function Get-PimSqlAccessSignerUtc {
    <# PURE. The UTC time the procedure was signed, from the signer's name (pimaccess_signer_yyyyMMddHHmmss, in an earlier release pim_access_signer_...); $null when unreadable. #>
    [CmdletBinding()] param([AllowEmptyString()][AllowNull()][string]$Signer)
    if ("$Signer" -notmatch '^(?:pim_access|pimaccess)_signer_(\d{14})$') { return $null }
    $d = [datetime]::MinValue
    if (-not [datetime]::TryParseExact($Matches[1], 'yyyyMMddHHmmss', [Globalization.CultureInfo]::InvariantCulture,
            ([Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal), [ref]$d)) { return $null }
    return $d
}

function Test-PimSqlAccessRunsGreenSince {
    <#
      PURE. Did the install's jobs run green since -SinceUtc? -Runs: the scheduler's JobRunHistory rows ({ name; status;
      startedUtc | startUtc }). Per job name, its LATEST run that started after -SinceUtc must not have failed, and at least
      -MinJobs different jobs must have run since. Returns { ok; reason; jobs }.
    #>
    [CmdletBinding()] param([object[]]$Runs = @(), [Parameter(Mandatory)][datetime]$SinceUtc, [int]$MinJobs = 3)
    $since = $SinceUtc.ToUniversalTime()
    $after = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($Runs | Where-Object { $_ })) {
        $s = "$($r.startedUtc)"; if (-not $s.Trim()) { $s = "$($r.startUtc)" }
        $t = [datetime]::MinValue
        if (-not [datetime]::TryParse($s, [Globalization.CultureInfo]::InvariantCulture, ([Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal), [ref]$t)) { continue }
        if ($t -le $since) { continue }
        [void]$after.Add([pscustomobject]@{ name = "$($r.name)"; status = "$($r.status)"; t = $t })
    }
    $latest = @($after | Group-Object name | ForEach-Object { @($_.Group | Sort-Object t)[-1] })
    $bad = @($latest | Where-Object { "$($_.status)" -match '(?i)fail|error' })
    if ($bad.Count) { return [pscustomobject]@{ ok = $false; jobs = $latest.Count; reason = "$($bad.Count) job(s) failed on their latest run since run 1: $((@($bad | ForEach-Object name) | Select-Object -First 5) -join ', ')" } }
    if ($latest.Count -lt $MinJobs) { return [pscustomobject]@{ ok = $false; jobs = $latest.Count; reason = "only $($latest.Count) job(s) ran since run 1 (at least $MinJobs needed)" } }
    return [pscustomobject]@{ ok = $true; jobs = $latest.Count; reason = "$($latest.Count) job(s) ran since run 1, none failed on its latest run" }
}

function Get-PimSqlAccessCutoverStep {
    <#
      PURE. Framework §12.23 P8 EXCEPTION: which in-network admin run, if any, should the UPDATER start now?
        -PrivateSql        the store's SQL server has public network access OFF (a public one keeps the Support-app cut-over)
        -AdminJobOk        the install's in-network admin job exists and runs THIS release's image
        -UpdaterIsAdmin    the updater reached the store as dbo / db_owner (still in the SQL admin group: it can see the model)
        -HasProc           the signed access procedure exists (run 1 done)
        -BroadUsers        how many runtime users (web / engine) still hold db_datareader / db_datawriter
        -SignerUtc         when run 1 signed the procedure; -RunsGreen: Test-PimSqlAccessRunsGreenSince since then
        SQLACCESS-STORED (2026-11-05) -- the access FACTS procedure on a private install already past the cut-over:
        -FactsPresent      Read-PimAccessFacts .present as the updater ($true / $false = not installed / $null = not read)
        -FactsVisible      it answered SIGNED (facts.visible); an unsigned one is re-signed by the same admin run
        -FactsAskedUtc     when the updater last asked the admin job for it (PIM_DBINIT_SQL_ACCESS factsAskedUtc), or $null
      Returns { step = 'run1' | 'run2' | 'facts' | 'none'; reason }. run 2 never in the same update as run 1: at least
      (Get-PimSqlAccessRun2MinHours) after the signing, and only on green runs since. 'facts': the updater has LEFT the SQL
      admin group, run 1 is done, and the read-only facts procedure is NOT installed (or unsigned) -- installs cut over before
      it existed lack it, so run 2 could no longer be read once the updater left the admin group (setupSteps
      sql-least-privilege 'unknown'). The admin job's run 1 again (Invoke-PimSqlAccessInstall: ADDITIVE, idempotent, installs
      the facts procedure; run2 false = nothing is dropped); at most once a day ((Get-PimSqlAccessFactsAskHours)).
    #>
    [CmdletBinding()]
    param([bool]$PrivateSql, [bool]$AdminJobOk, [bool]$UpdaterIsAdmin, [bool]$HasProc, [AllowNull()][object]$BroadUsers,
          [AllowNull()][object]$SignerUtc, [AllowNull()][object]$RunsGreen, [AllowNull()][object]$FactsPresent = $null,
          [bool]$FactsVisible = $false, [AllowNull()][object]$FactsAskedUtc = $null, [datetime]$NowUtc = [datetime]::UtcNow,
          [switch]$TakeBack)   # a person's own run only (NO-RIGHT-TAKEN-1): without it run 2 is never due
    $no = { param($why) [pscustomobject]@{ step = 'none'; reason = $why } }
    if (-not $PrivateSql) { return (& $no 'public SQL: an existing install moves by the Support-app cut-over') }
    if (-not $UpdaterIsAdmin -and $HasProc -and ($FactsPresent -eq $false -or ($FactsPresent -eq $true -and -not $FactsVisible))) {
        $what = $(if ($FactsPresent -eq $false) { 'not installed' } else { 'not signed' })
        if (-not $AdminJobOk) { return (& $no "the access facts procedure is $what, but the in-network admin job is missing or not on this release yet") }
        if ($null -ne $FactsAskedUtc) {
            $askH = [int](Get-PimSqlAccessFactsAskHours); if ($askH -lt 1) { $askH = 24 }   # literal floor: a $script: default can read $null in a child scope
            $ago = ($NowUtc.ToUniversalTime() - ([datetime]$FactsAskedUtc).ToUniversalTime()).TotalHours
            if ($ago -ge 0 -and $ago -lt $askH) { return (& $no ("the access facts procedure is $what; the admin job was asked {0:N1} h ago (at most once in {1} h)" -f $ago, $askH)) }
        }
        return [pscustomobject]@{ step = 'facts'; reason = "private SQL past the cut-over, the access facts procedure is $what (run 2 cannot be read without it): the admin run (run 1 again -- additive, nothing dropped) installs it through the in-network admin job" }
    }
    if (-not $UpdaterIsAdmin) { return (& $no 'the updater is not in the SQL admin group -- nothing to decide (the install is past the cut-over, or it cannot see the model)') }
    $bn = 0
    $broadKnown = ($null -ne $BroadUsers -and [int]::TryParse("$BroadUsers", [ref]$bn))
    if (-not $HasProc) {
        if (-not $AdminJobOk) { return (& $no 'run 1 is due, but the in-network admin job is missing or not on this release yet') }
        return [pscustomobject]@{ step = 'run1'; reason = 'private SQL, never cut over: run 1 (the signed procedure, the roles, the updater''s own user -- additive) through the in-network admin job' }
    }
    if (-not $broadKnown) { return (& $no 'run 1 is done; whether run 2 is due could not be read') }
    if ($bn -eq 0) { return (& $no 'run 1 and run 2 are done (no runtime user holds a broad role)') }
    if (-not $AdminJobOk) { return (& $no 'run 2 is due, but the in-network admin job is missing or not on this release yet') }
    if ($null -eq $SignerUtc) { return (& $no 'run 2 waits: the time of run 1 could not be read from the signer') }
    $age = ($NowUtc.ToUniversalTime() - ([datetime]$SignerUtc).ToUniversalTime()).TotalHours
    if ($age -lt (Get-PimSqlAccessRun2MinHours)) { return (& $no ("run 2 waits: run 1 is {0:N1} h old (at least {1} h)" -f $age, (Get-PimSqlAccessRun2MinHours))) }
    if ($null -eq $RunsGreen -or -not [bool]$RunsGreen.ok) { return (& $no ("run 2 waits: $(if ($RunsGreen) { $RunsGreen.reason } else { 'the run history could not be read' })")) }
    # NO-RIGHT-TAKEN-1 (3.1.118): no update takes the broad roles off the web app or the engine; only a person's own run does
    if (-not $TakeBack) { return (& $no 'the web app and the engine have the rights of their roles; the broad roles they also hold stay (PIM takes no right away by itself)') }
    return [pscustomobject]@{ step = 'run2'; reason = ("private SQL, run 1 done {0:N0} h ago and green since ({1}): run 2 (the broad roles off the web app and the engine) through the in-network admin job" -f $age, $RunsGreen.reason) }
}

function Get-PimSqlAccessRun2Plan {
    <#
      READ-ONLY. Run 2 (framework 12.23 P8: the broad roles off the RUNTIME users) -- its gates and what it would drop.
      Gates: the signed procedure present + current + signed; web in pim_web and engine in pim_engine, neither db_owner; the
      updater (when it has a user) in pim_updater + db_ddladmin; every web + engine catalog grant held whose object exists
      (pimdemo always). -Query (cs, sql): the caller's connection. Returns { ok; gates[]; drop[] ({role; member}); users }.
    #>
    [CmdletBinding()] param([AllowEmptyString()][string]$ConnectionString = '', [Parameter(Mandatory)][scriptblock]$Query, [System.Collections.IDictionary]$NameMap)
    if (-not $NameMap) { $NameMap = Get-PimSqlAccessInstallNameMap }
    $gates = New-Object System.Collections.Generic.List[object]
    $gate = { param($name, $ok, $detail) [void]$gates.Add([pscustomobject]@{ name = $name; ok = [bool]$ok; detail = "$detail" }) }
    $parts = (Get-PimSqlAccessStateSql) -split ';\s*\r?\nSELECT r\.name', 2
    $facts = @(& $Query $ConnectionString ($parts[0] + ';'))[0]
    $held = @(& $Query $ConnectionString ('SELECT r.name' + $parts[1]))
    & $gate 'signed procedure present + current' ($facts -and "$($facts.procExists)" -eq '1' -and "$($facts.procCurrent)" -eq '1' -and "$($facts.signer)") "signer $($facts.signer)"
    $webUser = "$(@($NameMap['pim_web'])[0])"; $engUser = "$(@($NameMap['pim_engine'])[0])"; $updUser = "$(@($NameMap['pim_updater'])[0])"
    $mem = @(& $Query $ConnectionString "SELECT r.name AS role, u.name AS member FROM sys.database_role_members m JOIN sys.database_principals r ON r.principal_id = m.role_principal_id JOIN sys.database_principals u ON u.principal_id = m.member_principal_id;")
    $in = { param($u, $r) [bool](@($mem | Where-Object { "$($_.member)" -ieq $u -and "$($_.role)" -ieq $r }).Count) }
    foreach ($p in @(@($webUser, 'pim_web'), @($engUser, 'pim_engine'))) {
        & $gate "$($p[0]) is in $($p[1])" (& $in $p[0] $p[1]) ''
        & $gate "$($p[0]) is NOT db_owner" (-not (& $in $p[0] 'db_owner')) 'db_owner is never taken away by run 2'
    }
    $updHas = [bool](@($mem | Where-Object { "$($_.member)" -ieq $updUser }).Count)
    if ($updHas) { & $gate "updater [$updUser] keeps db_ddladmin + is in pim_updater" ((& $in $updUser 'db_ddladmin') -and (& $in $updUser 'pim_updater')) '' }
    $cat = Get-PimSqlAccessCatalog
    $heldKey = @{}; foreach ($h in $held) { if ($h) { $heldKey["$($h.role)|$($h.perm)|$($h.on)".ToLowerInvariant()] = $true } }
    $gap = New-Object System.Collections.Generic.List[string]
    foreach ($role in 'pim_web', 'pim_engine') {
        foreach ($g in @($cat[$role])) {
            if ($heldKey.ContainsKey("$role|$($g.perm)|$($g.on)".ToLowerInvariant())) { continue }
            $on = "$($g.on)"
            $existsSql = if ($on -like 'SCHEMA::*') { "SELECT CASE WHEN SCHEMA_ID(N'{0}') IS NULL THEN 0 ELSE 1 END AS e;" -f ($on -replace '^SCHEMA::', '').Replace("'", "''") }
                         else { "SELECT CASE WHEN OBJECT_ID(N'{0}') IS NULL THEN 0 ELSE 1 END AS e;" -f $on.Replace("'", "''") }
            $exists = "$(@(& $Query $ConnectionString $existsSql)[0].e)" -eq '1'
            if ($exists -or $on -eq 'SCHEMA::pimdemo') { [void]$gap.Add("$role $($g.perm) $on") }
        }
    }
    & $gate 'every web + engine catalog grant held (pimdemo too)' (-not $gap.Count) ($gap -join '; ')
    $drop = @(foreach ($u in $webUser, $engUser) { foreach ($r in (Get-PimSqlAccessBroadRoles)) { if (& $in $u $r) { [pscustomobject]@{ role = $r; member = $u } } } })
    return [pscustomobject]@{ ok = (-not @($gates | Where-Object { -not $_.ok }).Count); gates = @($gates.ToArray()); drop = $drop; users = @($webUser, $engUser) }
}

function Get-PimSqlAccessRun2ProofSql {
    <# PURE. One row for -UserName, read AS that user: it reads + writes its store and can NOT create a table or hold a broad role. #>
    [CmdletBinding()] param([Parameter(Mandatory)][string]$UserName)
    if ("$UserName" -notmatch '^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,127}$') { throw "Get-PimSqlAccessRun2ProofSql: '$UserName' is not a safe database user name." }
    $n = "$UserName".Replace("'", "''")
    return ("EXECUTE AS USER = N'$n'; SELECT (SELECT COUNT(*) FROM pim.Settings) AS settingsRows, HAS_PERMS_BY_NAME(N'pim.Rows', N'OBJECT', N'INSERT') AS rowsInsert, " +
            "HAS_PERMS_BY_NAME(N'pim.Settings', N'OBJECT', N'UPDATE') AS settingsUpdate, HAS_PERMS_BY_NAME(NULL, N'DATABASE', N'CREATE TABLE') AS createTable, " +
            "IS_ROLEMEMBER(N'db_datareader') AS reader, IS_ROLEMEMBER(N'db_datawriter') AS writer, IS_ROLEMEMBER(N'db_ddladmin') AS ddl; REVERT;")
}

function Test-PimSqlAccessRun2Proof {
    <# PURE. Judge one proof row (Get-PimSqlAccessRun2ProofSql). Returns { ok; detail }. #>
    [CmdletBinding()] param([AllowNull()][object]$Row)
    if ($null -eq $Row) { return [pscustomobject]@{ ok = $false; detail = 'no proof row' } }
    $rows = 0; [void][int]::TryParse("$($Row.settingsRows)", [ref]$rows)
    $ok = ($rows -gt 0) -and "$($Row.rowsInsert)" -eq '1' -and "$($Row.settingsUpdate)" -eq '1' -and "$($Row.createTable)" -eq '0' -and
          "$($Row.reader)" -eq '0' -and "$($Row.writer)" -eq '0' -and "$($Row.ddl)" -eq '0'
    return [pscustomobject]@{ ok = [bool]$ok; detail = ("reads pim.Settings ($rows rows), INSERT pim.Rows $($Row.rowsInsert), UPDATE pim.Settings $($Row.settingsUpdate), CREATE TABLE $($Row.createTable), db_datareader $($Row.reader), db_datawriter $($Row.writer), db_ddladmin $($Row.ddl)") }
}

function Invoke-PimSqlAccessRun2 {
    <#
      The ADMIN run 2 (framework 12.23 P8), from inside: Get-PimSqlAccessRun2Plan; REFUSES (throws, nothing changed) unless
      every gate is green; drops the broad roles from the web app + engine; proves each user AS that user
      (Test-PimSqlAccessRun2Proof). A failed proof PUTS BACK every membership it dropped and throws -- an unattended run has
      nobody to roll it back, so it never leaves an install worse than it found it. Must run as an admin of the database.
      Returns { dropped[]; proofs[]; nothingToDo }.
    #>
    [CmdletBinding()]
    param([AllowEmptyString()][string]$ConnectionString = '', [Parameter(Mandatory)][scriptblock]$Query, [Parameter(Mandatory)][scriptblock]$Exec, [System.Collections.IDictionary]$NameMap)
    $plan = Get-PimSqlAccessRun2Plan -ConnectionString $ConnectionString -Query $Query -NameMap $NameMap
    $red = @($plan.gates | Where-Object { -not $_.ok })
    if ($red.Count) { throw ("run 2 REFUSED, nothing changed -- gate(s) red: " + (($red | ForEach-Object { "$($_.name)$(if ($_.detail) { " ($($_.detail))" })" }) -join '; ')) }
    if (-not @($plan.drop).Count) { return [pscustomobject]@{ dropped = @(); proofs = @(); nothingToDo = $true } }
    $q = { param($s) "[$("$s".Replace(']', ']]'))]" }
    $done = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($d in @($plan.drop)) {
            & $Exec $ConnectionString ("ALTER ROLE {0} DROP MEMBER {1};" -f (& $q $d.role), (& $q $d.member))
            [void]$done.Add($d)
        }
        $proofs = New-Object System.Collections.Generic.List[object]
        foreach ($u in @($plan.users)) {
            $pr = Test-PimSqlAccessRun2Proof -Row (@(& $Query $ConnectionString (Get-PimSqlAccessRun2ProofSql -UserName $u))[0])
            [void]$proofs.Add([pscustomobject]@{ user = $u; ok = $pr.ok; detail = $pr.detail })
        }
        $bad = @($proofs | Where-Object { -not $_.ok })
        if ($bad.Count) { throw ("run 2 proof FAILED: " + (($bad | ForEach-Object { "$($_.user): $($_.detail)" }) -join ' | ')) }
        return [pscustomobject]@{ dropped = @($done.ToArray()); proofs = @($proofs.ToArray()); nothingToDo = $false }
    } catch {
        $err = "$($_.Exception.Message)"
        $back = New-Object System.Collections.Generic.List[string]
        foreach ($d in @($done.ToArray())) {
            try { & $Exec $ConnectionString ("ALTER ROLE {0} ADD MEMBER {1};" -f (& $q $d.role), (& $q $d.member)); [void]$back.Add("$($d.member)->$($d.role)") } catch { }
        }
        throw ("$err -- PUT BACK $($back.Count) of $($done.Count) dropped membership(s)$(if ($back.Count) { ': ' + ($back -join ', ') }); the install is on the broad roles as before")
    }
}
