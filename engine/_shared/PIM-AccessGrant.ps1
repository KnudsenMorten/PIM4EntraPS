# =================================================================================================
# PIM-AccessGrant.ps1 -- DATA-PIM-001 (framework DATA-IN-SQL-1 point 2a; owner-approved DATA list; 3.1.107 security release).
#
# WHO MAY DO WHAT IN PIM MANAGER LIVES IN ONE TABLE: pim.AccessGrant.
#   * System-versioned (temporal): every change keeps its history in pim.AccessGrantHistory.
#   * Written ONLY through pim.usp_AccessGrantSet (add / change / remove / set one grant). The procedure holds the
#     last-SuperAdmin guard and writes the audit row (who, when, before, after) in the SAME transaction. Direct
#     INSERT / UPDATE / DELETE is DENIED to the runtime roles wherever the schema step holds the right to deny it.
#   * A grant is keyed by the person's Entra OBJECT ID + TENANT ID. A name, a mail address or a UPN never authorises:
#     DisplayName is for display only.
#   * Fail closed: an empty table, a missing table or a failed read = NO grant (Reader at most). There is no fallback to
#     an environment value, a file or code.
#   * No second approval (owner): every change is audited and raises an alert instead.
#   * Scale (DATA-IN-SQL-1 point 5): every list is paged (OFFSET / FETCH); the role check reads ONE person's row.
#
# The migration from the old sources (pim.Settings 'ManagerAccess' + the bound env lists) is Invoke-PimAccessGrantMigration,
# run by the updater on EVERY run (BEFORE the Manager rolls -- the roll waits until the table was in step once --, on a run
# that rolls nothing, in the converge). It is a MIRROR of its own rows (insert, update, end -- never delete; a row it did not
# write is never touched). Once the table was in step and the Manager reads it, the mirror only LOWERS or ENDS its own rows:
# it never adds, raises or re-activates anyone (a grant removed in the Manager is never brought back from the old list).
# pim.Settings 'ManagerAccess' and the PIM_* env names are LEFT in place (no longer read for a role; the list follows the table: a rollback finds the same roles).
#
# PS 5.1 COMPATIBLE (no ?. / ??, no ternary). ASCII only.
# =================================================================================================

Set-StrictMode -Off

function Get-PimAccessGrantMarker { <# PURE. LITERAL. The procedure's version line. #> return 'pim-accessgrant v2' }
function Get-PimAccessGrantScope { <# PURE. LITERAL. The one scope PIM Manager uses today. #> return 'manager' }
function Get-PimAccessGrantRoles { <# PURE. LITERAL. Lowest first. #> return @('Reader', 'Delegated', 'Admin', 'SuperAdmin') }
function Get-PimAccessGrantActions { <# PURE. LITERAL. #> return @('add', 'change', 'remove', 'set') }
function Get-PimAccessGrantPageSizeMax { <# PURE. LITERAL. #> return 500 }
function Get-PimAccessGrantMigrationSettingName { <# PURE. LITERAL. The migration's own record. #> return 'AccessGrantMigration' }
function Get-PimAccessGrantDefaultRoleSettingName { <# PURE. LITERAL. The default for every signed-in person (never above Reader). #> return 'HostedDefaultRole' }
function Get-PimAccessGrantAlertEvent { <# PURE. LITERAL. #> return 'access-grant-change' }

function Test-PimAccessGrantGuid { <# PURE. #> param([AllowNull()][AllowEmptyString()][string]$Value) return ("$Value".Trim() -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') }

function Get-PimAccessGrantField {
    <# PURE. A field of a hashtable or an object ($null when absent). #>
    param([AllowNull()][object]$Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] }; return $null }
    $p = $Object.PSObject.Properties[$Name]; if ($p) { return $p.Value }; return $null
}

function Get-PimAccessGrantRoleRank {
    <# PURE. Reader 0 / Delegated 1 / Admin 2 / SuperAdmin 3; anything else -1. #>
    param([AllowNull()][AllowEmptyString()][string]$Role)
    $i = [array]::IndexOf([string[]](Get-PimAccessGrantRoles), "$Role".Trim())
    return [int]$i
}

# ---- the schema ---------------------------------------------------------------------------------------------------

function Get-PimAccessGrantDdl {
    <#
      PURE. The table (temporal, with its history table) and its index. Idempotent: every statement is guarded. The
      business validity is ValidFrom / ValidTo; the system period columns are SysStartUtc / SysEndUtc (hidden).
      ONE grant per person per scope (UQ on Scope + tenant + object id).
    #>
    return @"
IF SCHEMA_ID('pim') IS NULL BEGIN BEGIN TRY EXEC ('CREATE SCHEMA pim AUTHORIZATION dbo'); END TRY BEGIN CATCH IF SCHEMA_ID('pim') IS NULL EXEC ('CREATE SCHEMA pim'); END CATCH END;
IF OBJECT_ID(N'pim.AccessGrant') IS NULL
CREATE TABLE pim.AccessGrant (
    GrantId            UNIQUEIDENTIFIER NOT NULL CONSTRAINT DF_pim_AccessGrant_GrantId DEFAULT NEWID(),
    Scope              NVARCHAR(40)     NOT NULL,
    PrincipalObjectId  UNIQUEIDENTIFIER NOT NULL,
    PrincipalTenantId  UNIQUEIDENTIFIER NOT NULL,
    DisplayName        NVARCHAR(256)    NULL,
    Role               NVARCHAR(20)     NOT NULL,
    ValidFrom          DATETIME2        NOT NULL CONSTRAINT DF_pim_AccessGrant_ValidFrom DEFAULT SYSUTCDATETIME(),
    ValidTo            DATETIME2        NULL,
    GrantedBy          NVARCHAR(256)    NOT NULL,
    Reason             NVARCHAR(400)    NULL,
    SysStartUtc        DATETIME2 GENERATED ALWAYS AS ROW START HIDDEN NOT NULL,
    SysEndUtc          DATETIME2 GENERATED ALWAYS AS ROW END HIDDEN NOT NULL,
    PERIOD FOR SYSTEM_TIME (SysStartUtc, SysEndUtc),
    CONSTRAINT PK_pim_AccessGrant PRIMARY KEY (GrantId),
    CONSTRAINT UQ_pim_AccessGrant_Principal UNIQUE (Scope, PrincipalTenantId, PrincipalObjectId),
    CONSTRAINT CK_pim_AccessGrant_Role CHECK (Role IN (N'Reader', N'Delegated', N'Admin', N'SuperAdmin')),
    CONSTRAINT CK_pim_AccessGrant_Scope CHECK (Scope = N'manager'),
    CONSTRAINT CK_pim_AccessGrant_Validity CHECK (ValidTo IS NULL OR ValidTo > ValidFrom)
) WITH (SYSTEM_VERSIONING = ON (HISTORY_TABLE = pim.AccessGrantHistory));
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_pim_AccessGrant_ScopeRole' AND object_id = OBJECT_ID(N'pim.AccessGrant'))
CREATE INDEX IX_pim_AccessGrant_ScopeRole ON pim.AccessGrant (Scope, Role) INCLUDE (PrincipalObjectId, PrincipalTenantId, ValidFrom, ValidTo);
"@
}

function Get-PimAccessGrantDenySql {
    <#
      PURE. ONLY THE PROCEDURE WRITES: direct INSERT / UPDATE / DELETE on pim.AccessGrant is DENIED to the runtime roles (an
      object DENY beats their schema-level GRANT on pim and any db_datawriter). The procedure keeps working through ownership
      chaining (procedure and table are both dbo's). Applied only where THIS identity may deny (CONTROL on the table: the
      setup run, or an updater in db_owner); elsewhere the result row says 'not-applied' and the caller says so -- never
      silent. While the schema or the table belongs to anybody but dbo it is NOT applied ('not-owner', SCHEMA-OWNER-1): that owner could
      take it back; the hand-over comes first. Returns one row: denyState = applied | not-applied | not-owner | no-table | no-execute.
      ONLY AFTER THE PROCEDURE RIGHT (Invardia's ruling 2026-12-27): the right to run pim.usp_AccessGrantSet of the web app, the engine and
      the updater is READ in the same batch first (given on the procedure or on schema pim, and not refused). One of these roles is there
      without it = 'no-execute': nothing is refused, because nobody could change access then. This batch gives no right itself; the
      converge does. A refusal that is there already stays as it is.
    #>
    return @"
DECLARE @st NVARCHAR(20) = N'no-table';
IF OBJECT_ID(N'pim.AccessGrant') IS NOT NULL
BEGIN
    IF ISNULL((SELECT principal_id FROM sys.schemas WHERE name = N'pim'), 0) <> 1 OR ISNULL(OBJECTPROPERTY(OBJECT_ID(N'pim.AccessGrant'), 'OwnerId'), 0) <> 1 SET @st = N'not-owner';
    ELSE IF HAS_PERMS_BY_NAME(N'pim.AccessGrant', N'OBJECT', N'CONTROL') = 1 AND EXISTS (
        SELECT 1 FROM sys.database_principals r
         WHERE r.type = 'R' AND r.name IN (N'pim_web', N'pim_engine', N'pim_updater')
           AND ISNULL((SELECT MAX(CASE WHEN p.state = 'D' THEN 2 WHEN p.state IN ('G', 'W') THEN 1 ELSE 0 END) FROM sys.database_permissions p
                        WHERE p.grantee_principal_id = r.principal_id AND p.permission_name = N'EXECUTE' AND p.minor_id = 0
                          AND ((p.class = 1 AND p.major_id = OBJECT_ID(N'pim.usp_AccessGrantSet')) OR (p.class = 3 AND p.major_id = SCHEMA_ID(N'pim')))), 0) <> 1)
        SET @st = N'no-execute';
    ELSE IF HAS_PERMS_BY_NAME(N'pim.AccessGrant', N'OBJECT', N'CONTROL') = 1
    BEGIN
        IF DATABASE_PRINCIPAL_ID(N'pim_web') IS NOT NULL     DENY INSERT, UPDATE, DELETE ON OBJECT::pim.AccessGrant TO [pim_web];
        IF DATABASE_PRINCIPAL_ID(N'pim_engine') IS NOT NULL  DENY INSERT, UPDATE, DELETE ON OBJECT::pim.AccessGrant TO [pim_engine];
        IF DATABASE_PRINCIPAL_ID(N'pim_updater') IS NOT NULL DENY INSERT, UPDATE, DELETE ON OBJECT::pim.AccessGrant TO [pim_updater];
        IF DATABASE_PRINCIPAL_ID(N'pim_hybrid') IS NOT NULL  DENY INSERT, UPDATE, DELETE ON OBJECT::pim.AccessGrant TO [pim_hybrid];
        SET @st = N'applied';
    END
    ELSE SET @st = N'not-applied';
END
SELECT @st AS denyState;
"@
}

function Get-PimAccessGrantOffSql {
    <#
      PURE. Which SuperAdmins can NOT sign in, as rows of @off (needs @now): Microsoft says the account is switched off or gone
      (pim.DirectoryPrincipal, kept by the engine), or PIM Manager's own list of administrators says so. A SuperAdmin nobody
      knows anything about counts as somebody who can. The one text for the procedure and for every reader. -When: only then.
    #>
    param([string]$When = '1 = 1')
    $offRow = "(JSON_VALUE(j.d, '$.AccountStatus') IN (N'Disabled', N'Revoked', N'Removed', N'Deleted')
             OR TRY_CONVERT(DATETIME2, ISNULL(NULLIF(JSON_VALUE(j.d, '$.AutoDisableDate'), N''), JSON_VALUE(j.d, '$.OffboardDate'))) <= @now)"
    $rows = "pim.Rows AS r CROSS APPLY (SELECT CASE WHEN ISJSON(r.DataJson) = 1 THEN r.DataJson END AS d) AS j"
    return @"
DECLARE @off TABLE (id UNIQUEIDENTIFIER NOT NULL);
    IF ($When) AND OBJECT_ID(N'pim.Rows') IS NOT NULL
        INSERT INTO @off SELECT g.PrincipalObjectId FROM pim.AccessGrant AS g CROSS JOIN $rows
         WHERE JSON_VALUE(j.d, '$.UserPrincipalName') = g.DisplayName AND g.Role = N'SuperAdmin' AND r.Entity = N'Account-Definitions-Admins' AND $offRow;
    IF ($When) AND OBJECT_ID(N'pim.DirectoryPrincipal') IS NOT NULL
    BEGIN
        INSERT INTO @off SELECT g.PrincipalObjectId FROM pim.AccessGrant AS g JOIN pim.DirectoryPrincipal AS p
            ON p.Kind = N'user' AND p.ObjectId = CONVERT(NVARCHAR(36), g.PrincipalObjectId)
         WHERE g.Role = N'SuperAdmin' AND p.AccountEnabled = 0;
        IF OBJECT_ID(N'pim.Rows') IS NOT NULL
            INSERT INTO @off SELECT g.PrincipalObjectId FROM pim.AccessGrant AS g JOIN pim.DirectoryPrincipal AS p
                ON p.Kind = N'user' AND p.ObjectId = CONVERT(NVARCHAR(36), g.PrincipalObjectId) CROSS JOIN $rows
             WHERE JSON_VALUE(j.d, '$.UserPrincipalName') = p.UserPrincipalName AND g.Role = N'SuperAdmin' AND r.Entity = N'Account-Definitions-Admins' AND $offRow;
    END
"@
}

function Get-PimAccessGrantSuperAdmins {
    <#
      The active SuperAdmins, and who of them can sign in. @{ ok; absent; all = @( @{ id; tenantId; name; usable } ); error }. NEVER
      throws. absent = this database has no table of its own for it yet: nobody is counted here.
    #>
    param([AllowEmptyString()][string]$ConnectionString = '', [scriptblock]$Query = $null)
    $o = [pscustomobject]@{ ok = $false; absent = $false; all = @(); error = '' }
    if (-not $Query) {
        if (-not "$ConnectionString".Trim()) { $o.error = 'no SQL store is connected'; return $o }
        $Query = { param($sql) @(Invoke-PimSqlQuery -ConnectionString $ConnectionString -Sql $sql) }
    }
    try {
        $sql = @"
SET NOCOUNT ON;
IF OBJECT_ID(N'pim.AccessGrant') IS NULL SELECT CONVERT(NVARCHAR(36), NULL) AS id, CONVERT(NVARCHAR(36), NULL) AS tid, N'' AS nm, 0 AS usable;
ELSE BEGIN
    DECLARE @now DATETIME2 = SYSUTCDATETIME();
    $(Get-PimAccessGrantOffSql)
    SELECT LOWER(CONVERT(NVARCHAR(36), PrincipalObjectId)) AS id, LOWER(CONVERT(NVARCHAR(36), PrincipalTenantId)) AS tid, DisplayName AS nm,
           CASE WHEN PrincipalObjectId IN (SELECT id FROM @off) THEN 0 ELSE 1 END AS usable
      FROM pim.AccessGrant WHERE Scope = N'manager' AND Role = N'SuperAdmin' AND ValidFrom <= @now AND (ValidTo IS NULL OR ValidTo > @now);
END
"@
        $rows = @(& $Query $sql | Where-Object { $_ })
        $o.absent = [bool](@($rows).Count -eq 1 -and -not "$($rows[0].id)".Trim())
        if (-not $o.absent) { $o.all = @($rows | ForEach-Object { [pscustomobject]@{ id = "$($_.id)"; tenantId = "$($_.tid)"; name = "$($_.nm)"; usable = [bool][int]"$($_.usable)" } }) }
        $o.ok = $true
    } catch { $o.error = "$((("$($_.Exception.Message)") -split "`n")[0])" }
    return $o
}

function Get-PimLastSuperAdminLoss {
    <#
      PURE. -Accounts (@( @{ key; id; upn } )) are to be switched off or deleted together: which of them may not, because nobody who
      can sign in would be SuperAdmin of PIM Manager any more? key -> the reason. -Supers: Get-PimAccessGrantSuperAdmins' answer. Not readable = all of them.
    #>
    param([Parameter(Mandatory)][object]$Supers, [AllowNull()][AllowEmptyCollection()][object[]]$Accounts = @())
    $out = @{}; $list = @($Accounts | Where-Object { $_ })
    if (-not $list.Count) { return $out }
    if (-not $Supers.ok) { foreach ($a in $list) { $out["$($a.key)"] = "who is SuperAdmin of PIM Manager could not be read ($($Supers.error)), so this account waits" }; return $out }
    $is = { param($a, $s) ("$($a.id)".Trim() -and "$($a.id)".Trim() -ieq $s.id) -or ("$($a.upn)".Trim() -and "$($a.upn)".Trim() -ieq "$($s.name)".Trim()) }
    $left = @($Supers.all | Where-Object { $s = $_; $s.usable -and -not @($list | Where-Object { & $is $_ $s }).Count })
    if ($left.Count) { return $out }
    foreach ($a in $list) {
        if (@($Supers.all | Where-Object { & $is $a $_ }).Count) { $out["$($a.key)"] = 'this is the last SuperAdmin of PIM Manager who can sign in. Add another SuperAdmin first (Settings > Manager access & roles)' }
    }
    return $out
}

function Get-PimAccessGrantProcedureText {
    <#
      PURE. pim.usp_AccessGrantSet -- THE ONLY WRITER of pim.AccessGrant. One grant per call:
        @Action add     a new grant (refused when the person already has one)
                change  the role / validity / reason of an existing grant (refused when there is none)
                remove  the grant is deleted (the history table keeps it)
                set     add or change, whichever applies (the importers and the first-install seed)
      Every rule is checked HERE (the caller is never trusted): the role word, a GUID object id + tenant id, a GrantedBy and an
      Actor. THE LAST-SUPERADMIN GUARD: a remove / a lower role / an end date on the last active SuperAdmin of the scope is
      refused (THROW 51102) -- the rows are locked (UPDLOCK, HOLDLOCK) so two removals at once cannot both pass. Counted are the
      people who can sign in (Get-PimAccessGrantOffSql), not the rows; and an end date in the future is refused when nobody
      else stays SuperAdmin after that day. The audit row
      (pim.AuditEvents: actor, action access.grant.<action>, target, before, after) is written in the SAME transaction: a
      change that is not audited does not happen. An unchanged 'set' / 'change' writes nothing and audits nothing.
      Result: one row { action (added | changed | removed | unchanged); beforeJson; afterJson; grantId }.
    #>
    $m = Get-PimAccessGrantMarker; $offSql = Get-PimAccessGrantOffSql -When "@oldRole = N'SuperAdmin'"
    return @"
CREATE OR ALTER PROCEDURE [pim].[usp_AccessGrantSet]
    @Action            NVARCHAR(10),
    @Scope             NVARCHAR(40) = N'manager',
    @PrincipalObjectId UNIQUEIDENTIFIER,
    @PrincipalTenantId UNIQUEIDENTIFIER,
    @DisplayName       NVARCHAR(256) = NULL,
    @Role              NVARCHAR(20) = NULL,
    @ValidFrom         DATETIME2 = NULL,
    @ValidTo           DATETIME2 = NULL,
    @GrantedBy         NVARCHAR(256) = NULL,
    @Reason            NVARCHAR(400) = NULL,
    @Actor             NVARCHAR(200),
    @ActorSource       NVARCHAR(100) = NULL,
    @CorrelationId     NVARCHAR(64) = NULL
AS
BEGIN
    -- $m -- DATA-PIM-001 (framework DATA-IN-SQL-1 point 2a): the ONLY writer of pim.AccessGrant.
    SET NOCOUNT ON; SET XACT_ABORT ON;
    IF @Action IS NULL OR @Action NOT IN (N'add', N'change', N'remove', N'set')
        THROW 51100, N'usp_AccessGrantSet: the action must be add, change, remove or set.', 1;
    IF @Scope IS NULL OR @Scope <> N'manager' THROW 51101, N'usp_AccessGrantSet: unknown scope.', 1;
    IF @PrincipalObjectId IS NULL OR @PrincipalTenantId IS NULL
        THROW 51103, N'usp_AccessGrantSet: a grant needs the person''s object id AND tenant id (a name never authorises).', 1;
    IF @PrincipalObjectId = '00000000-0000-0000-0000-000000000000' OR @PrincipalTenantId = '00000000-0000-0000-0000-000000000000'
        THROW 51103, N'usp_AccessGrantSet: an empty object id or tenant id is refused.', 1;
    IF @Actor IS NULL OR LEN(LTRIM(RTRIM(@Actor))) = 0 THROW 51104, N'usp_AccessGrantSet: who made the change (@Actor) is required.', 1;
    IF @Action <> N'remove'
    BEGIN
        IF @Role IS NULL OR @Role NOT IN (N'Reader', N'Delegated', N'Admin', N'SuperAdmin')
            THROW 51105, N'usp_AccessGrantSet: the role must be Reader, Delegated, Admin or SuperAdmin.', 1;
        IF @GrantedBy IS NULL OR LEN(LTRIM(RTRIM(@GrantedBy))) = 0 THROW 51106, N'usp_AccessGrantSet: GrantedBy is required.', 1;
    END
    DECLARE @now DATETIME2 = SYSUTCDATETIME();
    DECLARE @before NVARCHAR(MAX), @after NVARCHAR(MAX), @oldRole NVARCHAR(20), @oldTo DATETIME2, @gid UNIQUEIDENTIFIER, @done NVARCHAR(20) = N'unchanged';
    DECLARE @oldName NVARCHAR(256), @oldFrom DATETIME2, @oldReason NVARCHAR(400);
    BEGIN TRANSACTION;
    SELECT @gid = GrantId, @oldRole = Role, @oldTo = ValidTo, @oldName = DisplayName, @oldFrom = ValidFrom, @oldReason = Reason
      FROM pim.AccessGrant WITH (UPDLOCK, HOLDLOCK)
     WHERE Scope = @Scope AND PrincipalTenantId = @PrincipalTenantId AND PrincipalObjectId = @PrincipalObjectId;
    IF @gid IS NOT NULL
        SET @before = (SELECT GrantId AS grantId, Scope AS scope, PrincipalObjectId AS objectId, PrincipalTenantId AS tenantId, DisplayName AS displayName,
                              Role AS role, ValidFrom AS validFrom, ValidTo AS validTo, GrantedBy AS grantedBy, Reason AS reason
                         FROM pim.AccessGrant WHERE GrantId = @gid FOR JSON PATH, WITHOUT_ARRAY_WRAPPER);
    IF @Action = N'add' AND @gid IS NOT NULL BEGIN ROLLBACK TRANSACTION; THROW 51107, N'usp_AccessGrantSet: this person already has a grant (use change).', 1; END
    IF @Action IN (N'change', N'remove') AND @gid IS NULL BEGIN ROLLBACK TRANSACTION; THROW 51108, N'usp_AccessGrantSet: this person has no grant.', 1; END
    $offSql
    -- THE LAST-SUPERADMIN GUARD (never releasable): the last active SuperAdmin is never removed, lowered or ended.
    IF @gid IS NOT NULL AND @oldRole = N'SuperAdmin' AND (@oldTo IS NULL OR @oldTo > @now)
       AND (@Action = N'remove' OR ISNULL(@Role, N'') <> N'SuperAdmin' OR (@ValidTo IS NOT NULL AND @ValidTo <= @now))
       AND NOT EXISTS (SELECT 1 FROM pim.AccessGrant WITH (UPDLOCK, HOLDLOCK)
                        WHERE Scope = @Scope AND Role = N'SuperAdmin' AND GrantId <> @gid
                          AND ValidFrom <= @now AND (ValidTo IS NULL OR ValidTo > @now)
                          AND PrincipalObjectId NOT IN (SELECT id FROM @off))
    BEGIN
        ROLLBACK TRANSACTION;
        THROW 51102, N'usp_AccessGrantSet: refused -- this is the last SuperAdmin who can sign in. Add another SuperAdmin first.', 1;
    END
    -- an end date takes the role away on that day: somebody else must still have it then
    IF @oldRole = N'SuperAdmin' AND @Action <> N'remove' AND @ValidTo > @now AND (@oldTo IS NULL OR @ValidTo < @oldTo)
       AND NOT EXISTS (SELECT GrantId FROM pim.AccessGrant WITH (UPDLOCK, HOLDLOCK)
                        WHERE Scope = @Scope AND Role = N'SuperAdmin' AND GrantId <> @gid AND ValidFrom <= @now
                          AND (ValidTo IS NULL OR ValidTo > @ValidTo) AND PrincipalObjectId NOT IN (SELECT id FROM @off))
    BEGIN
        ROLLBACK TRANSACTION;
        THROW 51102, N'usp_AccessGrantSet: refused -- nobody else would be SuperAdmin after that day: this is the last SuperAdmin. Add another SuperAdmin first.', 1;
    END
    IF @Action = N'remove'
    BEGIN
        DELETE FROM pim.AccessGrant WHERE GrantId = @gid;
        SET @done = N'removed';
    END
    ELSE IF @gid IS NULL
    BEGIN
        SET @gid = NEWID();
        INSERT INTO pim.AccessGrant (GrantId, Scope, PrincipalObjectId, PrincipalTenantId, DisplayName, Role, ValidFrom, ValidTo, GrantedBy, Reason)
        VALUES (@gid, @Scope, @PrincipalObjectId, @PrincipalTenantId, @DisplayName, @Role, ISNULL(@ValidFrom, @now), @ValidTo, @GrantedBy, @Reason);
        SET @done = N'added';
    END
    ELSE IF @oldRole <> @Role OR ISNULL(@oldTo, '19000101') <> ISNULL(@ValidTo, '19000101')
         OR (@ValidFrom IS NOT NULL AND @ValidFrom <> @oldFrom)
         OR ISNULL(@oldName, N'') <> ISNULL(@DisplayName, ISNULL(@oldName, N''))
         OR ISNULL(@oldReason, N'') <> ISNULL(@Reason, ISNULL(@oldReason, N''))
    BEGIN
        UPDATE pim.AccessGrant
           SET Role = @Role, ValidTo = @ValidTo, ValidFrom = ISNULL(@ValidFrom, ValidFrom),
               DisplayName = ISNULL(@DisplayName, DisplayName), GrantedBy = @GrantedBy, Reason = ISNULL(@Reason, Reason)
         WHERE GrantId = @gid;
        SET @done = N'changed';
    END
    IF @done <> N'unchanged'
    BEGIN
        IF @done <> N'removed'
            SET @after = (SELECT GrantId AS grantId, Scope AS scope, PrincipalObjectId AS objectId, PrincipalTenantId AS tenantId, DisplayName AS displayName,
                                 Role AS role, ValidFrom AS validFrom, ValidTo AS validTo, GrantedBy AS grantedBy, Reason AS reason
                            FROM pim.AccessGrant WHERE GrantId = @gid FOR JSON PATH, WITHOUT_ARRAY_WRAPPER);
        INSERT INTO pim.AuditEvents (CorrelationId, Actor, ActorSource, Action, Target, BeforeJson, AfterJson, Result)
        VALUES (@CorrelationId, LEFT(@Actor, 200), @ActorSource, N'access.grant.' + @done,
                N'accessgrant:' + @Scope + N':' + LOWER(CONVERT(NVARCHAR(36), @PrincipalTenantId)) + N':' + LOWER(CONVERT(NVARCHAR(36), @PrincipalObjectId)),
                @before, @after, N'ok');
    END
    COMMIT TRANSACTION;
    SELECT @done AS action, @before AS beforeJson, @after AS afterJson, @gid AS grantId;
END
"@
}

function Get-PimAccessGrantProcedureBatch {
    <# PURE. The procedure, created only when missing or another version (the marker line decides). #>
    $m = Get-PimAccessGrantMarker
    $p = (Get-PimAccessGrantProcedureText).Replace("'", "''")
    return @"
IF OBJECT_ID(N'pim.usp_AccessGrantSet') IS NULL
   OR ISNULL(OBJECT_DEFINITION(OBJECT_ID(N'pim.usp_AccessGrantSet')), N'') NOT LIKE N'%$m%'
    EXEC sys.sp_executesql N'$p';
"@
}

function Initialize-PimAccessGrantStore {
    <#
      THE SCHEMA STEP (Initialize-PimSqlStore: the updater before every roll, setup). The table, the procedure and the
      DENY. Never throws: @{ ok; deny; lines }. ok=$false = the table or the procedure could not be created (said).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [scriptblock]$Exec = $null, [scriptblock]$Query = $null)
    if (-not $Exec) { $Exec = { param($sql) [void](Invoke-PimSqlNonQuery -ConnectionString $ConnectionString -Sql $sql) } }
    if (-not $Query) { $Query = { param($sql) @(Invoke-PimSqlQuery -ConnectionString $ConnectionString -Sql $sql) } }
    $o = @{ ok = $false; deny = ''; lines = ([System.Collections.Generic.List[string]]::new()) }
    try {
        & $Exec (Get-PimAccessGrantDdl)
        & $Exec (Get-PimAccessGrantProcedureBatch)
        $o.ok = $true
    } catch { $o.lines.Add("Manager access table (pim.AccessGrant) could not be created: $((("$($_.Exception.Message)") -split "`n")[0])") | Out-Null; return $o }
    try {
        $r = @(& $Query (Get-PimAccessGrantDenySql))
        $o.deny = if ($r.Count) { "$($r[0].denyState)" } else { 'unknown' }
    } catch { $o.deny = 'not-applied' }
    if ($o.deny -eq 'no-execute') { Write-Host '[store] Manager access table: the refusal of direct writes is not set yet -- the right to run pim.usp_AccessGrantSet comes first' }
    elseif ($o.deny -ne 'applied') { $o.lines.Add("Manager access table: direct writes are NOT denied by this run ($($o.deny)) -- the procedure is still the only writer PIM uses; the next run by an identity that may deny applies it") | Out-Null }
    return $o
}

function Get-PimAccessGrantDenyCheckSql {
    <#
      PURE. READ ONLY (no security statement, no write). Whether the refusal of direct writes on pim.AccessGrant is IN FORCE,
      read two ways so that both kinds of updater can prove it:
        * the catalog (sys.database_permissions, state 'D'): per runtime role the caller can SEE, how many of INSERT / UPDATE /
          DELETE on the table it is refused. A db_owner updater sees every role; a least-privilege one sees only itself.
        * the caller's OWN effective rights (HAS_PERMS_BY_NAME): it holds INSERT on the schema (pim.Settings) yet is refused all
          three on pim.AccessGrant = the object-level refusal is in force. The refusal of pim_updater and pim_web is applied
          by one and the same batch (Get-PimAccessGrantDenySql), so a least-privilege updater proves it for pim_web this way.
        * WHO OWNS IT (SCHEMA-OWNER-1): ownerDbo = 1 only when every schema of PIM and the table belong to dbo. Any other owner can take the
          refusal back. Every caller that may read the schema sees its owner in sys.schemas, the least-privilege updater too.
      One row: seeAll, hasTable, ownerDbo, selfInRole, selfSchemaWrite, selfWritable (0..3), roles ('name:refused,...').
    #>
    return @"
SET NOCOUNT ON;
SELECT
    CAST(ISNULL(HAS_PERMS_BY_NAME(NULL, N'DATABASE', N'VIEW DEFINITION'), 0) AS INT) AS seeAll,
    CASE WHEN OBJECT_ID(N'pim.AccessGrant') IS NULL THEN 0 ELSE 1 END AS hasTable,
    (SELECT CASE WHEN EXISTS (SELECT 1 FROM sys.schemas x WHERE x.name IN (N'pim', N'platform', N'pimdemo', N'pimsupport', N'pimsupportread') AND x.principal_id <> 1) THEN 0
                 WHEN s.principal_id IS NULL OR OBJECTPROPERTY(OBJECT_ID(N'pim.AccessGrant'), 'OwnerId') IS NULL THEN NULL
                 WHEN s.principal_id = 1 AND OBJECTPROPERTY(OBJECT_ID(N'pim.AccessGrant'), 'OwnerId') = 1 THEN 1 ELSE 0 END FROM sys.schemas s WHERE s.name = N'pim') AS ownerDbo,
    CAST(ISNULL(IS_ROLEMEMBER(N'pim_updater'), 0) AS INT) AS selfInRole,
    CAST(ISNULL(HAS_PERMS_BY_NAME(N'pim.Settings', N'OBJECT', N'INSERT'), 0) AS INT) AS selfSchemaWrite,
    CAST(ISNULL(HAS_PERMS_BY_NAME(N'pim.AccessGrant', N'OBJECT', N'INSERT'), 1) + ISNULL(HAS_PERMS_BY_NAME(N'pim.AccessGrant', N'OBJECT', N'UPDATE'), 1)
       + ISNULL(HAS_PERMS_BY_NAME(N'pim.AccessGrant', N'OBJECT', N'DELETE'), 1) AS INT) AS selfWritable,
    ISNULL((SELECT STRING_AGG(x.name + N':' + CAST(x.refused AS NVARCHAR(10)), N',')
              FROM (SELECT r.name, COUNT(p.permission_name) AS refused
                      FROM sys.database_principals r
                      LEFT JOIN sys.database_permissions p
                        ON p.grantee_principal_id = r.principal_id AND p.class = 1 AND p.minor_id = 0
                       AND p.major_id = OBJECT_ID(N'pim.AccessGrant') AND p.state = 'D'
                       AND p.permission_name IN (N'INSERT', N'UPDATE', N'DELETE')
                     WHERE r.type = 'R' AND r.name IN (N'pim_web', N'pim_engine', N'pim_updater', N'pim_hybrid')
                     GROUP BY r.name) x), N'') AS roles;
"@
}

function Test-PimAccessGrantCopyHoldsRoll {
    <#
      PURE. Does an access copy that is not complete HOLD the roll? Only while the Manager that runs is older than 3.1.109. From
      3.1.109 on the Manager uses the old access list by itself until the copy has run (ACCESS-UPGRADE-GAP-1), and so does every later
      one: holding protects nobody, and would shut the install out of every later version, also the one that repairs the copy
      (the same trap as ACCESS-ROLL-STUCK-1). The copy is said, reported and tried again. A version that is not known holds.
    #>
    param([AllowEmptyString()][string]$RunningVersion = '')
    $v = $null
    if (-not [version]::TryParse("$RunningVersion".Trim(), [ref]$v)) { return $true }
    return ($v -lt [version]'3.1.109')
}

function Test-PimAccessGrantDenyInForce {
    <#
      Is the refusal of direct writes on pim.AccessGrant verified IN FORCE for the web app's role (pim_web)? FAIL CLOSED: a
      read that fails, no table, or nothing that proves it = NOT verified. Proven by
        (a) the catalog: pim_web is visible and every visible runtime role is refused all three writes; or
        (b) the caller's own rights: a pim_updater member with schema INSERT that is refused all three on the table; or
        (c) a caller that sees every principal and finds NO runtime role at all (database access not cut over: nothing to refuse).
      None of them counts while the schema or the table does not belong to dbo (ownerDbo): the owner can take the refusal back, so the
      answer is 'allowed' (ownerOk = $false); an owner that is not known = 'unread' (SCHEMA-OWNER-1).
      -Query { param($sql) } -> rows. Never throws. Returns @{ ok; answer; how; missing; reason; ownerOk }. answer says WHICH one it is
      (Invardia's ruling, ACCESS-ROLL-STUCK-1):
        refused = proven in force (ok)
        allowed = the answer could be READ and says the refusal is missing: a caller that sees every principal finds a runtime
                  role without it, or the caller's own direct writes as a pim_updater member are allowed
        unread  = it could not be read or not be determined (also: a role is visible, but this caller may not see its rights)
    #>
    param([Parameter(Mandatory)][scriptblock]$Query)
    $o = @{ ok = $false; answer = 'unread'; how = ''; missing = @(); reason = ''; ownerOk = $null }
    $row = $null
    try { $row = @(& $Query (Get-PimAccessGrantDenyCheckSql)) | Select-Object -First 1 }
    catch { $o.reason = "the refusal of direct writes could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))"; return $o }
    if ($null -eq $row) { $o.reason = 'the refusal of direct writes could not be read (no answer)'; return $o }
    $f = { param($n) Get-PimAccessGrantField $row $n }
    if ("$(& $f 'hasTable')" -ne '1') { $o.reason = 'the access table does not exist yet'; return $o }
    $own = "$(& $f 'ownerDbo')".Trim()
    if ($own -eq '0') { $o.answer = 'allowed'; $o.ownerOk = $false; $o.reason = 'not in force: the database schema of the access table does not belong to dbo yet; the database job puts that right'; return $o }
    if ($own -ne '1') { $o.reason = 'not verified: who owns the access table could not be read'; return $o }
    $o.ownerOk = $true
    $roles = [ordered]@{}
    foreach ($p in ("$(& $f 'roles')" -split ',')) { $kv = "$p".Trim() -split ':'; if ($kv.Count -eq 2 -and $kv[0].Trim()) { $n = 0; [void][int]::TryParse($kv[1].Trim(), [ref]$n); $roles[$kv[0].Trim()] = $n } }
    $o.missing = @($roles.Keys | Where-Object { [int]$roles[$_] -lt 3 })
    $selfWrites = 0; [void][int]::TryParse("$(& $f 'selfWritable')", [ref]$selfWrites)
    $ownAllowed = ("$(& $f 'selfInRole')" -eq '1' -and $selfWrites -gt 0)
    if ($roles.Contains('pim_web')) {
        if (-not $o.missing.Count) { $o.ok = $true; $o.answer = 'refused'; $o.how = 'catalog'; $o.reason = "direct writes are refused to $(@($roles.Keys) -join ', ')"; return $o }
        if ("$(& $f 'seeAll')" -eq '1' -or $ownAllowed) { $o.answer = 'allowed'; $o.reason = "direct writes are NOT refused to $($o.missing -join ', ')"; return $o }
        $o.reason = "not verified: this job may not see the rights of $($o.missing -join ', ')"; return $o
    }
    if ("$(& $f 'selfInRole')" -eq '1' -and "$(& $f 'selfSchemaWrite')" -eq '1' -and "$(& $f 'selfWritable')" -eq '0') {
        $o.ok = $true; $o.answer = 'refused'; $o.how = 'self'; $o.reason = 'this job''s own direct writes to the table are refused (the same batch refuses them to the web app)'; return $o
    }
    if ("$(& $f 'seeAll')" -eq '1' -and $roles.Count -eq 0) {
        $o.ok = $true; $o.answer = 'refused'; $o.how = 'no-roles'; $o.reason = 'no runtime database role exists here (database access not cut over) -- nothing to refuse'; return $o
    }
    $agAdmin = 'an admin run (setup, the database job or the Support app) applies the refusal'
    if ($ownAllowed) { $o.answer = 'allowed'; $o.reason = "not verified: this job's own direct writes to the table are allowed -- $agAdmin"; return $o }
    $o.reason = "not verified: this job cannot see the web app's rights and its own rights do not prove the refusal -- $agAdmin"
    return $o
}

function Get-PimAccessGrantDenyJobSettingName { <# PURE. LITERAL. The record of the database job started for the refusal. #> return 'AccessGrantDenyJob' }
function Get-PimAccessGrantDenyJobMaxStarts { <# PURE. LITERAL. Starts per release: the first + two retries after a finished run. #> return 3 }

function Invoke-PimAccessGrantDenyJobStep {
    <#
      The refusal of direct writes to pim.AccessGrant is NOT proven and this updater cannot apply it: start the install's admin
      database job (its schema step applies the refusal as the SQL admin) -- AT MOST ONCE PER RELEASE, recorded in pim.Settings
      (Get-PimAccessGrantDenyJobSettingName: { version; job; execution; startedUtc; starts }):
        * a record of THIS release whose execution is still running (or whose state cannot be read) = NOT started again
        * a record of this release whose execution FINISHED (the refusal still not proven, or this step would not run) = a
          retry: Get-PimAccessGrantDenyJobMaxStarts starts per release at once, then at most one a day while it is not proven
        * no record / another release = the first start
      Every start passes -Gate first (same release, membership proven, no PIM job running). Seams: -GetRecord { } -> json;
      -SetRecord param($json); -ExecutionStatus param($execution) -> status; -Gate { } -> @{ start; reason }; -Start { } ->
      @{ ok; execution; reason }. Never throws. Returns @{ started; execution; state; line }.
    #>
    param([AllowEmptyString()][string]$Version = '', [string]$JobName = 'the database job',
          [Parameter(Mandatory)][scriptblock]$GetRecord, [Parameter(Mandatory)][scriptblock]$SetRecord, [Parameter(Mandatory)][scriptblock]$ExecutionStatus,
          [Parameter(Mandatory)][scriptblock]$Gate, [Parameter(Mandatory)][scriptblock]$Start, [datetime]$NowUtc = [datetime]::UtcNow,
          # what the start is for, in the log line; one count of starts for every reason
          [string]$Wait = 'waiting for the database job to apply the access-table refusal', [string]$Still = 'the refusal is still not proven',
          # -Held: the step waits for what the last look at the database found: one start per release, then at most one a day; with -StillThere none until it is gone
          [switch]$Held, [switch]$StillThere)
    $o = @{ started = $false; execution = ''; state = ''; line = '' }
    try {
        # without this release's version a start could not be recorded against it (it would repeat every run): never start
        if (-not "$Version".Trim()) { $o.state = 'no-version'; $o.line = "$wait; not started: this release's version is not known to this run"; return $o }
        # a record that cannot be READ is not "no record": a start now could repeat every run -- never start then
        $rec = $null
        try { $raw = & $GetRecord; if ("$raw".Trim()) { $rec = "$raw" | ConvertFrom-Json } }
        catch { $o.state = 'record-unreadable'; $o.line = "$wait; not started: its record could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))"; return $o }
        $starts = 0
        if ($rec -and "$(Get-PimAccessGrantField $rec 'version')" -eq "$Version" -and "$Version".Trim()) {
            [void][int]::TryParse("$(Get-PimAccessGrantField $rec 'starts')", [ref]$starts)
            $ex = "$(Get-PimAccessGrantField $rec 'execution')"
            $st = ''; try { $st = "$(& $ExecutionStatus $ex)".Trim() } catch { $st = '' }
            if ($st -notin @('Succeeded', 'Failed', 'Stopped', 'Degraded')) {
                $o.state = 'running'; $o.execution = $ex
                $o.line = "$wait ($JobName, started $(Get-PimAccessGrantField $rec 'startedUtc'), execution $ex is $(if ($st) { $st } else { 'not readable' }) -- not started again)"
                return $o
            }
            $last = $null; try { $last = [datetimeoffset]::Parse("$(ConvertTo-PimAccessGrantUtcText (Get-PimAccessGrantField $rec 'startedUtc'))", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime } catch { $last = $null }
            # after those, one start a day: what stood in the way may be gone. A start whose time cannot be read counts as just made
            if ($starts -ge $(if ($Held) { 1 } else { Get-PimAccessGrantDenyJobMaxStarts }) -and ($StillThere -or $null -eq $last -or ($NowUtc.ToUniversalTime() - $last).TotalHours -lt 24)) {
                $o.state = 'exhausted'
                $o.line = "$($wait): it ran $starts time(s) for this release (last: $st) and $Still -- it is started again $(if ($StillThere) { 'when that is gone, or with the next release' } elseif ($Held) { 'at most once a day, to look again' } else { 'at most once a day; an admin run through the Support app does it at once' })"
                return $o
            }
            $o.state = 'retry'
        } else { $starts = 0; $o.state = 'first' }
        $g = & $Gate
        if (-not $g -or -not $g.start) { $o.state = 'gated'; $o.line = "$wait; not started now: $(if ($g) { $g.reason } else { 'the start checks gave no answer' })"; return $o }
        $s = & $Start
        if (-not $s -or -not $s.ok) { $o.state = 'start-failed'; $o.line = "$wait; it could not be started ($(if ($s) { $s.reason } else { 'no answer' }))"; return $o }
        $o.started = $true; $o.execution = "$($s.execution)"; $starts++
        $nr = [ordered]@{ version = "$Version"; job = "$JobName"; execution = $o.execution; startedUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); starts = $starts }
        $recorded = $true; try { [void](& $SetRecord (ConvertTo-Json -InputObject $nr -Compress)) } catch { $recorded = $false }
        $o.line = "$wait (started $JobName, execution $($o.execution), start $starts for this release)$(if (-not $recorded) { ' -- the start could NOT be recorded' })"
        return $o
    } catch { $o.state = 'error'; $o.line = "$wait; not started ($((("$($_.Exception.Message)") -split "`n")[0]))"; return $o }
}

# ---- reading ------------------------------------------------------------------------------------------------------

function Select-PimAccessGrantActive {
    <#
      PURE. The ONE active grant of -ObjectId + -TenantId among -Rows (as read), or $null. Matching is on the two GUIDs only,
      case-insensitive -- never on a name. A row outside its validity (ValidFrom in the future, ValidTo passed) is no grant.
    #>
    param([AllowNull()][object[]]$Rows = @(), [AllowEmptyString()][string]$ObjectId = '', [AllowEmptyString()][string]$TenantId = '', [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not (Test-PimAccessGrantGuid $ObjectId) -or -not (Test-PimAccessGrantGuid $TenantId)) { return $null }
    $oid = "$ObjectId".Trim().ToLowerInvariant(); $tid = "$TenantId".Trim().ToLowerInvariant()
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        if ("$(Get-PimAccessGrantField $r 'PrincipalObjectId')".Trim().ToLowerInvariant() -ne $oid) { continue }
        if ("$(Get-PimAccessGrantField $r 'PrincipalTenantId')".Trim().ToLowerInvariant() -ne $tid) { continue }
        $role = "$(Get-PimAccessGrantField $r 'Role')".Trim()
        if ((Get-PimAccessGrantRoleRank $role) -lt 0) { continue }
        $vf = Get-PimAccessGrantField $r 'ValidFrom'; $vt = Get-PimAccessGrantField $r 'ValidTo'
        if ($vf -is [datetime] -and [datetime]::SpecifyKind($vf, [DateTimeKind]::Utc) -gt $NowUtc) { continue }
        if ($vt -is [datetime] -and [datetime]::SpecifyKind($vt, [DateTimeKind]::Utc) -le $NowUtc) { continue }
        return $r
    }
    return $null
}

function Find-PimAccessGrant {
    <#
      The active grant of ONE person (object id + tenant id) -- one indexed read, never the whole table.
      Returns @{ ok; found; role; displayName; grantId; error }. ok=$false = the read FAILED (the caller fails closed).
      A bad object id / tenant id = ok, not found (nobody is matched on anything else). -Query seam: param($sql, $params).
    #>
    param([AllowEmptyString()][string]$ConnectionString = '', [AllowEmptyString()][string]$ObjectId = '', [AllowEmptyString()][string]$TenantId = '',
          [string]$Scope = (Get-PimAccessGrantScope), [scriptblock]$Query = $null)
    $o = @{ ok = $false; found = $false; role = ''; displayName = ''; grantId = ''; error = '' }
    if (-not (Test-PimAccessGrantGuid $ObjectId) -or -not (Test-PimAccessGrantGuid $TenantId)) { $o.ok = $true; return $o }
    if (-not $Query) {
        if (-not "$ConnectionString".Trim()) { $o.error = 'no SQL store is connected'; return $o }
        $cs = $ConnectionString
        $Query = { param($sql, $p) @(Invoke-PimSqlQuery -ConnectionString $cs -Sql $sql -Parameters $p) }
    }
    try {
        $rows = @(& $Query @"
SELECT TOP (2) GrantId, PrincipalObjectId, PrincipalTenantId, DisplayName, Role, ValidFrom, ValidTo
  FROM pim.AccessGrant
 WHERE Scope = @scope AND PrincipalObjectId = @oid AND PrincipalTenantId = @tid
   AND ValidFrom <= SYSUTCDATETIME() AND (ValidTo IS NULL OR ValidTo > SYSUTCDATETIME());
"@ @{ scope = $Scope; oid = [guid]"$ObjectId".Trim(); tid = [guid]"$TenantId".Trim() })
        $hit = Select-PimAccessGrantActive -Rows $rows -ObjectId $ObjectId -TenantId $TenantId
        $o.ok = $true
        if ($hit) { $o.found = $true; $o.role = "$(Get-PimAccessGrantField $hit 'Role')".Trim(); $o.displayName = "$(Get-PimAccessGrantField $hit 'DisplayName')"; $o.grantId = "$(Get-PimAccessGrantField $hit 'GrantId')".ToLowerInvariant() }
    } catch { $o.ok = $false; $o.error = "$((("$($_.Exception.Message)") -split "`n")[0])" }
    return $o
}

function Get-PimAccessGrantPage {
    <#
      ONE page of grants (DATA-IN-SQL-1 point 5): ORDER BY DisplayName, GrantId with OFFSET / FETCH; -Top capped at 500.
      -Role filters to one role; -ActiveOnly to the grants in force now. Returns @{ ok; rows; total; offset; top; error }.
      THROWS nothing; ok=$false = the read failed (a caller about to write must not read that as "empty").
    #>
    param([AllowEmptyString()][string]$ConnectionString = '', [int]$Offset = 0, [int]$Top = 200, [string]$Role = '', [switch]$ActiveOnly,
          [string]$Scope = (Get-PimAccessGrantScope), [scriptblock]$Query = $null)
    $o = @{ ok = $false; rows = @(); total = 0; offset = [Math]::Max(0, $Offset); top = 0; error = '' }
    $o.top = [Math]::Min([Math]::Max(1, $Top), (Get-PimAccessGrantPageSizeMax))
    if ("$Role".Trim() -and (Get-PimAccessGrantRoleRank $Role) -lt 0) { $o.error = "unknown role '$Role'"; return $o }
    if (-not $Query) {
        if (-not "$ConnectionString".Trim()) { $o.error = 'no SQL store is connected'; return $o }
        $cs = $ConnectionString
        $Query = { param($sql, $p) @(Invoke-PimSqlQuery -ConnectionString $cs -Sql $sql -Parameters $p) }
    }
    $where = 'Scope = @scope'
    if ("$Role".Trim()) { $where += ' AND Role = @role' }
    if ($ActiveOnly) { $where += ' AND ValidFrom <= SYSUTCDATETIME() AND (ValidTo IS NULL OR ValidTo > SYSUTCDATETIME())' }
    $p = @{ scope = $Scope; off = [int]$o.offset; top = [int]$o.top }
    if ("$Role".Trim()) { $p['role'] = "$Role".Trim() }
    try {
        $cnt = @(& $Query "SELECT COUNT_BIG(*) AS n FROM pim.AccessGrant WHERE $where;" $p)
        $o.total = if ($cnt.Count) { [int64]"$($cnt[0].n)" } else { 0 }
        $o.rows = @(& $Query @"
SELECT GrantId, Scope, PrincipalObjectId, PrincipalTenantId, DisplayName, Role, ValidFrom, ValidTo, GrantedBy, Reason, SysStartUtc AS ChangedUtc
  FROM pim.AccessGrant WHERE $where
 ORDER BY DisplayName, GrantId OFFSET @off ROWS FETCH NEXT @top ROWS ONLY;
"@ $p)
        $o.ok = $true
    } catch { $o.error = "$((("$($_.Exception.Message)") -split "`n")[0])" }
    return $o
}

function Get-PimAccessGrantAll {
    <#
      Every grant, read page by page (the migration's compare and an export; never a role check). -MaxRows stops a runaway
      read. Returns @{ ok; rows; error }.
    #>
    param([AllowEmptyString()][string]$ConnectionString = '', [switch]$ActiveOnly, [int]$MaxRows = 100000, [scriptblock]$Query = $null)
    $all = [System.Collections.Generic.List[object]]::new()
    $off = 0; $page = Get-PimAccessGrantPageSizeMax
    while ($true) {
        $p = Get-PimAccessGrantPage -ConnectionString $ConnectionString -Offset $off -Top $page -ActiveOnly:$ActiveOnly -Query $Query
        if (-not $p.ok) { return @{ ok = $false; rows = @(); error = $p.error } }
        foreach ($r in @($p.rows)) { $all.Add($r) }
        if (@($p.rows).Count -lt $page -or $all.Count -ge $MaxRows) { break }
        $off += $page
    }
    return @{ ok = $true; rows = $all.ToArray(); error = '' }
}

function Get-PimAccessGrantCounts {
    <# Active grants per role (one GROUP BY). @{ ok; Reader; Delegated; Admin; SuperAdmin; total; error }. #>
    param([AllowEmptyString()][string]$ConnectionString = '', [scriptblock]$Query = $null, [string]$Scope = (Get-PimAccessGrantScope))
    $o = [ordered]@{ ok = $false; Reader = 0; Delegated = 0; Admin = 0; SuperAdmin = 0; total = 0; error = '' }
    if (-not $Query) {
        if (-not "$ConnectionString".Trim()) { $o.error = 'no SQL store is connected'; return $o }
        $cs = $ConnectionString
        $Query = { param($sql, $p) @(Invoke-PimSqlQuery -ConnectionString $cs -Sql $sql -Parameters $p) }
    }
    try {
        $rows = @(& $Query "SELECT Role, COUNT_BIG(*) AS n FROM pim.AccessGrant WHERE Scope = @scope AND ValidFrom <= SYSUTCDATETIME() AND (ValidTo IS NULL OR ValidTo > SYSUTCDATETIME()) GROUP BY Role;" @{ scope = $Scope })
        foreach ($r in $rows) { $k = "$($r.Role)"; if ($o.Contains($k)) { $o[$k] = [int]"$($r.n)"; $o.total += [int]"$($r.n)" } }
        $o.ok = $true
    } catch { $o.error = "$((("$($_.Exception.Message)") -split "`n")[0])" }
    return $o
}

function Get-PimAccessGrantKnownIds {
    <#
      Everybody who has a grant now, in force or run out, or had one before (pim.AccessGrantHistory). The database job asks: a person
      setup once named, and whose access ended or was taken away, is not given it back by an update. @{ ok; ids (lower case); error }.
    #>
    param([AllowEmptyString()][string]$ConnectionString = '', [scriptblock]$Query = $null, [string]$Scope = (Get-PimAccessGrantScope))
    $o = [ordered]@{ ok = $false; ids = @(); error = '' }
    if (-not $Query) {
        if (-not "$ConnectionString".Trim()) { $o.error = 'no SQL store is connected'; return $o }
        $cs = $ConnectionString
        $Query = { param($sql, $p) @(Invoke-PimSqlQuery -ConnectionString $cs -Sql $sql -Parameters $p) }
    }
    try {
        $rows = @(& $Query "SELECT DISTINCT PrincipalObjectId AS id FROM pim.AccessGrant FOR SYSTEM_TIME ALL WHERE Scope = @scope;" @{ scope = $Scope })
        $o.ids = @($rows | ForEach-Object { "$($_.id)".Trim().ToLowerInvariant() } | Where-Object { $_ })
        $o.ok = $true
    } catch { $o.error = "$((("$($_.Exception.Message)") -split "`n")[0])" }
    return $o
}

function Get-PimAccessGrantSupportMark {
    <#
      PURE. SUPPORT-ADD-PERSON-1 point 5: the mark the Access page shows for a grant Invardia support wrote:
      { by; reason; atUtc; ticket }, or $null for any other grant. atUtc = when the row was last written (ChangedUtc): GrantedBy is
      written with every change, so that is the moment support added or raised the person; ValidFrom keeps the first date when a
      role is raised. Not read = '' (the page then shows no date), never another date.
    #>
    param([AllowNull()][object]$Row)
    $by = "$(Get-PimAccessGrantField $Row 'GrantedBy')"; if ($by -notmatch '^(?i)support[: ]') { return $null }
    $reason = "$(Get-PimAccessGrantField $Row 'Reason')"; $at = Get-PimAccessGrantField $Row 'ChangedUtc'
    $tk = [regex]::Match($by, '\(ticket (SUP-[A-Za-z0-9-]{1,60})\)'); if (-not $tk.Success) { $tk = [regex]::Match($reason, '^support ticket (SUP-[A-Za-z0-9-]{1,60}):') }
    return [ordered]@{ by = $by; reason = $reason; atUtc = $(if ($at -is [datetime]) { [datetime]::SpecifyKind($at, [DateTimeKind]::Utc).ToString('yyyy-MM-ddTHH:mm:ssZ') } else { '' }); ticket = $(if ($tk.Success) { $tk.Groups[1].Value } else { '' }) }
}

function ConvertTo-PimAccessGrantEntry {
    <# PURE. A grant row -> the page / API shape { identity (display only); objectId; tenantId; role; validFrom; validTo; grantedBy; reason }. #>
    param([AllowNull()][object]$Row)
    if ($null -eq $Row) { return $null }
    $d = { param($v) if ($v -is [datetime]) { [datetime]::SpecifyKind($v, [DateTimeKind]::Utc).ToString('yyyy-MM-ddTHH:mm:ssZ') } elseif ($null -eq $v) { '' } else { "$v" } }
    return [ordered]@{
        identity = "$(Get-PimAccessGrantField $Row 'DisplayName')"; objectId = "$(Get-PimAccessGrantField $Row 'PrincipalObjectId')".ToLowerInvariant()
        tenantId = "$(Get-PimAccessGrantField $Row 'PrincipalTenantId')".ToLowerInvariant(); role = "$(Get-PimAccessGrantField $Row 'Role')"
        validFrom = (& $d (Get-PimAccessGrantField $Row 'ValidFrom')); validTo = (& $d (Get-PimAccessGrantField $Row 'ValidTo'))
        grantedBy = "$(Get-PimAccessGrantField $Row 'GrantedBy')"; reason = "$(Get-PimAccessGrantField $Row 'Reason')"
    }
}

function Get-PimAccessGrantModel {
    <#
      The ACTIVE grants in the old access-model shape { managerAccess = [{ identity (display only); role; objectId; tenantId }] },
      read page by page -- for the readers that used to read pim.Settings 'ManagerAccess' (who the SuperAdmins are, counts). A
      name in it NEVER authorises (the role check is Find-PimAccessGrant by object id + tenant id). THROWS when the table cannot
      be read: a caller must never read "could not read" as "nobody".
    #>
    param([AllowEmptyString()][string]$ConnectionString = '', [scriptblock]$Query = $null)
    $all = Get-PimAccessGrantAll -ConnectionString $ConnectionString -ActiveOnly -Query $Query
    if (-not $all.ok) { throw "the access table (pim.AccessGrant) could not be read: $($all.error)" }
    return [pscustomobject]@{ managerAccess = @($all.rows | ForEach-Object { $e = ConvertTo-PimAccessGrantEntry -Row $_; [pscustomobject]@{ identity = $e.identity; role = $e.role; objectId = $e.objectId; tenantId = $e.tenantId } }) }
}

function Resolve-PimAccessGrantDefaultRole {
    <#
      PURE. pim.Settings 'HostedDefaultRole' (the role of a signed-in person with NO grant) -> 'Reader' or 'None'. NEVER above
      Reader: Admin / SuperAdmin / Delegated / anything unknown is Reader, and capped=$true says so. Unset = Reader.
      Returns @{ role; capped; raw }.
    #>
    param([AllowNull()][object]$Value)
    $raw = $Value
    if ($raw -is [string]) { $t = "$raw".Trim(); if ($t.StartsWith('"')) { try { $raw = $t | ConvertFrom-Json } catch { } } }
    if ($null -ne $raw -and -not ($raw -is [string]) -and (Get-PimAccessGrantField $raw 'role')) { $raw = Get-PimAccessGrantField $raw 'role' }
    $s = "$raw".Trim()
    if (-not $s -or $s -ceq 'Reader') { return @{ role = 'Reader'; capped = $false; raw = $s } }
    if ($s -ceq 'None') { return @{ role = 'None'; capped = $false; raw = $s } }
    return @{ role = 'Reader'; capped = $true; raw = $s }
}

function Set-PimAccessNewInstallDefaultRole {
    <#
      SEC-104. Called right before the FIRST SuperAdmin of an install is written: on a NEW install a signed-in person without a role gets
      none (pim.Settings HostedDefaultRole = None). New = the access table never held a row (its history included), there is no old
      access list (pim.Settings ManagerAccess) and the setting was never written. An existing install keeps what it has, also
      when its first SuperAdmin is written again. Anything that cannot be read = not new. Never throws. -> @{ wrote; detail }.
    #>
    param([AllowEmptyString()][string]$ConnectionString = '', [scriptblock]$Query = $null, [scriptblock]$Read = $null, [scriptblock]$Write = $null)
    $cs = $ConnectionString; $name = Get-PimAccessGrantDefaultRoleSettingName
    if (-not $Query) { $Query = { param($sql) @(Invoke-PimSqlQuery -ConnectionString $cs -Sql $sql) } }
    if (-not $Read) { $Read = { param($n) Get-PimSqlSettingRaw -ConnectionString $cs -Name $n } }
    if (-not $Write) { $Write = { param($n, $json) Set-PimSqlSetting -ConnectionString $cs -Name $n -ValueJson $json } }
    try {
        $rows = @(& $Query 'SELECT COUNT_BIG(*) AS n FROM pim.AccessGrant FOR SYSTEM_TIME ALL;')
        if ($rows.Count -ne 1 -or "$($rows[0].n)" -notmatch '^\d+$') { return @{ wrote = $false; detail = 'who may look without a role: not changed (the access table''s history could not be read)' } }
        if ([long]"$($rows[0].n)" -gt 0) { return @{ wrote = $false; detail = 'who may look without a role: not changed (this is not a new installation)' } }
        if ("$(& $Read 'ManagerAccess')".Trim() -or "$(& $Read $name)".Trim()) { return @{ wrote = $false; detail = 'who may look without a role: not changed (it was decided before)' } }
        & $Write $name '"None"'
        if ("$(& $Read $name)".Trim() -cne '"None"') { return @{ wrote = $false; detail = 'who may look without a role: written, but it did not read back' } }
        return @{ wrote = $true; detail = 'a new installation: a signed-in person without a role gets no access (Settings > Manager access & roles changes it)' }
    } catch { return @{ wrote = $false; detail = "who may look without a role: not changed ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
}

# ---- writing (through the procedure only) -------------------------------------------------------------------------

function New-PimAccessGrantCall {
    <#
      PURE. The checks and the ONE call of pim.usp_AccessGrantSet for a grant change, for a caller that runs it itself (inside its
      own transaction). -> @{ ok; error; code; sql; parameters }.
    #>
    param([Parameter(Mandatory)][ValidateSet('add', 'change', 'remove', 'set')][string]$Action,
          [AllowEmptyString()][string]$ObjectId = '', [AllowEmptyString()][string]$TenantId = '', [string]$Role = '', [string]$DisplayName = '',
          [Nullable[datetime]]$ValidFrom = $null, [Nullable[datetime]]$ValidTo = $null, [string]$GrantedBy = '', [string]$Reason = '',
          [Parameter(Mandatory)][AllowEmptyString()][string]$Actor, [string]$ActorSource = '', [string]$CorrelationId = '')
    $o = @{ ok = $false; error = ''; code = 'invalid'; sql = ''; parameters = @{} }
    if (-not (Test-PimAccessGrantGuid $ObjectId) -or -not (Test-PimAccessGrantGuid $TenantId)) { $o.error = 'a grant needs the person''s Entra object id and tenant id (a name never authorises)'; return $o }
    if ($Action -ne 'remove' -and (Get-PimAccessGrantRoleRank $Role) -lt 0) { $o.error = "unknown role '$Role'"; return $o }
    if (-not "$Actor".Trim()) { $o.error = 'who makes the change is required'; return $o }
    if ($Action -ne 'remove' -and -not "$GrantedBy".Trim()) { $GrantedBy = "$Actor".Trim() }
    $o.parameters = @{ action = $Action; scope = (Get-PimAccessGrantScope); oid = [guid]"$ObjectId".Trim(); tid = [guid]"$TenantId".Trim()
            name = $(if ("$DisplayName".Trim()) { "$DisplayName".Trim() } else { $null }); role = $(if ($Action -ne 'remove') { "$Role".Trim() } else { $null })
            vfrom = $(if ($null -ne $ValidFrom) { ([datetime]$ValidFrom).ToUniversalTime() } else { $null }); vto = $(if ($null -ne $ValidTo) { ([datetime]$ValidTo).ToUniversalTime() } else { $null })
            by = $(if ("$GrantedBy".Trim()) { "$GrantedBy".Trim() } else { $null }); reason = $(if ("$Reason".Trim()) { "$Reason".Trim() } else { $null })
            actor = "$Actor".Trim(); asrc = $(if ("$ActorSource".Trim()) { "$ActorSource".Trim() } else { $null }); corr = $(if ("$CorrelationId".Trim()) { "$CorrelationId".Trim() } else { $null }) }
    $o.sql = @"
EXEC [pim].[usp_AccessGrantSet] @Action = @action, @Scope = @scope, @PrincipalObjectId = @oid, @PrincipalTenantId = @tid, @DisplayName = @name,
     @Role = @role, @ValidFrom = @vfrom, @ValidTo = @vto, @GrantedBy = @by, @Reason = @reason, @Actor = @actor, @ActorSource = @asrc, @CorrelationId = @corr;
"@
    $o.ok = $true; $o.code = ''
    return $o
}

function ConvertFrom-PimAccessGrantAnswer {
    <# PURE. The procedure's one answer row -> @{ ok; action; before; after; error; code }. #>
    param([AllowNull()][object]$Row)
    $o = @{ ok = $false; action = "$(Get-PimAccessGrantField $Row 'action')"; before = $null; after = $null; error = ''; code = '' }
    foreach ($k in @(@('before', 'beforeJson'), @('after', 'afterJson'))) {
        $t = "$(Get-PimAccessGrantField $Row $k[1])"; if ($t.Trim()) { try { $o[$k[0]] = $t | ConvertFrom-Json } catch { $o[$k[0]] = $t } }
    }
    $o.ok = [bool]$o.action
    if (-not $o.ok) { $o.code = 'sql'; $o.error = 'the procedure gave no answer' }
    return $o
}

function Get-PimAccessGrantErrorCode {
    <# PURE. What the procedure's error means: last-superadmin | invalid | sql. #>
    param([AllowEmptyString()][string]$Message)
    if ($Message -match '51102|last SuperAdmin') { return 'last-superadmin' }
    if ($Message -match '5110[013-8]') { return 'invalid' }
    return 'sql'
}

function Set-PimAccessGrant {
    <#
      ONE grant change through pim.usp_AccessGrantSet (the only writer). Checks the input first (a refusal costs no round
      trip), then calls the procedure, which checks again, applies the last-SuperAdmin guard and writes the audit row.
      Returns @{ ok; action (added | changed | removed | unchanged); before; after; error; code }. Never throws.
      code: 'last-superadmin' when the guard refused; 'invalid' for a refused input; 'sql' for anything else.
      -Exec seam: param($sql, $params) -> rows.
    #>
    param([AllowEmptyString()][string]$ConnectionString = '', [Parameter(Mandatory)][ValidateSet('add', 'change', 'remove', 'set')][string]$Action,
          [AllowEmptyString()][string]$ObjectId = '', [AllowEmptyString()][string]$TenantId = '', [string]$Role = '', [string]$DisplayName = '',
          [Nullable[datetime]]$ValidFrom = $null, [Nullable[datetime]]$ValidTo = $null, [string]$GrantedBy = '', [string]$Reason = '',
          [Parameter(Mandatory)][string]$Actor, [string]$ActorSource = '', [string]$CorrelationId = '', [scriptblock]$Exec = $null)
    $o = @{ ok = $false; action = ''; before = $null; after = $null; error = ''; code = '' }
    $call = New-PimAccessGrantCall -Action $Action -ObjectId $ObjectId -TenantId $TenantId -Role $Role -DisplayName $DisplayName -ValidFrom $ValidFrom -ValidTo $ValidTo `
                -GrantedBy $GrantedBy -Reason $Reason -Actor $Actor -ActorSource $ActorSource -CorrelationId $CorrelationId
    if (-not $call.ok) { $o.code = $call.code; $o.error = $call.error; return $o }
    if (-not $Exec) {
        if (-not "$ConnectionString".Trim()) { $o.code = 'sql'; $o.error = 'no SQL store is connected'; return $o }
        $cs = $ConnectionString
        $Exec = { param($sql, $p) @(Invoke-PimSqlQuery -ConnectionString $cs -Sql $sql -Parameters $p) }
    }
    try {
        $r = @(& $Exec $call.sql $call.parameters)
        $o = ConvertFrom-PimAccessGrantAnswer -Row $(if ($r.Count) { $r[0] } else { $null })
    } catch {
        $o.error = "$((("$($_.Exception.Message)") -split "`n")[0])"
        $o.code = Get-PimAccessGrantErrorCode -Message $o.error
    }
    return $o
}

function Get-PimAccessGrantChangeAlert {
    <#
      PURE. The alert text for one grant change (DATA-IN-SQL-1: no second approval -- every change is audited and alerted).
      Returns @{ title; detail; headline; action }. Names the person by display name + object id, never a secret.
    #>
    param([Parameter(Mandatory)][string]$Action, [string]$DisplayName = '', [string]$ObjectId = '', [string]$Before = '', [string]$After = '', [string]$Actor = '', [string]$Source = '')
    $who = if ("$DisplayName".Trim()) { "$DisplayName ($ObjectId)" } else { "$ObjectId" }
    $what = switch ($Action) { 'added' { "granted $After" } 'removed' { "removed (was $Before)" } default { "changed from $Before to $After" } }
    return @{
        title = "PIM Manager access changed: $who $what"
        detail = "Manager access for $who was $what by $Actor$(if ("$Source".Trim()) { " ($Source)" }). The change is in the audit trail (access.grant.$Action) and in the access table's history."
        headline = 'Who may use PIM Manager has changed.'
        action = 'Check that this change was expected. If it was not, open PIM Manager > Settings > Manager access & roles and correct it.'
    }
}

function ConvertTo-PimAccessGrantAlert {
    <# PURE. One APPLIED grant change (the procedure's answer) -> the alert text of Get-PimAccessGrantChangeAlert. #>
    param([Parameter(Mandatory)][hashtable]$Change, [string]$Actor = '', [string]$Source = '')
    $b = Get-PimAccessGrantField $Change 'before'; $a = Get-PimAccessGrantField $Change 'after'
    $name = "$(Get-PimAccessGrantField $a 'displayName')"; if (-not $name) { $name = "$(Get-PimAccessGrantField $b 'displayName')" }
    $oid = "$(Get-PimAccessGrantField $a 'objectId')"; if (-not $oid) { $oid = "$(Get-PimAccessGrantField $b 'objectId')" }
    return (Get-PimAccessGrantChangeAlert -Action "$(Get-PimAccessGrantField $Change 'action')" -DisplayName $name -ObjectId "$oid".ToLowerInvariant() `
                -Before "$(Get-PimAccessGrantField $b 'role')" -After "$(Get-PimAccessGrantField $a 'role')" -Actor $Actor -Source $Source)
}

function New-PimAccessGrantAlertQueueCall {
    <#
      PURE. ACCESS-ALERT-QUEUE-1: the alert of one grant change as ONE committed 'notify-mail' entry on the EXISTING queue
      (pim.ChangeQueue, Kind Action; the engine claims it before it sends, so it goes out once). No address travels with it:
      recipientsFrom = 'alerting' makes the ENGINE read who gets alerts when it sends (Invoke-PimQueueAlertNotice). ->
      @{ sql; parameters }; the statement answers one row, queued = 1.
    #>
    param([Parameter(Mandatory)][hashtable]$Alert, [string]$Actor = '', [datetime]$NowUtc = [datetime]::UtcNow, [guid]$Id = [guid]::NewGuid())
    $u = $NowUtc.ToUniversalTime(); $ci = [Globalization.CultureInfo]::InvariantCulture
    $who = "$Actor".Trim(); if ($who.Length -gt 200) { $who = $who.Substring(0, 200) }
    $evt = Get-PimAccessGrantAlertEvent
    $payload = [ordered]@{ type = 'notify-mail'; mailType = 'alert-notice'; recipientsFrom = 'alerting'; recipients = @(); attachments = @()
        event = $evt; raisedBy = $who; raisedUtc = $u.ToString('o', $ci)
        tokens = [ordered]@{ AlertTitle = "$($Alert.title)"; AlertEvent = $evt; AlertDetail = "$($Alert.detail) Changed $($u.ToString('yyyy-MM-dd HH:mm', $ci)) UTC."; AlertTab = 'settings'
            AlertHeadline = "$($Alert.headline)"; AlertAction = "$($Alert.action)"; AlertWho = 'Customer'; AlertStatus = 'Warning'; AlertProblem = "$($Alert.title)"; AlertTodo = "$($Alert.action)" } }
    return @{
        sql = @"
SET NOCOUNT ON;
INSERT INTO pim.ChangeQueue (Id, Entity, [Key], Op, Payload, EnqueuedUtc, [By], Status, Kind, Origin, Justification)
VALUES (@qid, 'PIM-Action-NotifyMail', @qkey, 'Update', @qpayload, SYSUTCDATETIME(), @qby, 'pending', 'Action', 'Authorised', @qjust);
UPDATE pim.ChangeQueue SET Status = 'committed', CommittedBy = @qby, CommittedUtc = SYSUTCDATETIME() WHERE Id = @qid AND Status = 'pending';
SELECT @@ROWCOUNT AS queued;
"@
        parameters = @{ qid = $Id; qkey = "alert-notice|$evt|$($Id.ToString('N').Substring(0, 8))"; qpayload = (ConvertTo-Json -InputObject $payload -Depth 8 -Compress); qby = $who
            qjust = "mail 'alert-notice' ($evt) raised with the change; the engine sends it" }
    }
}

function Invoke-PimAccessGrantTransaction {
    <#
      Runs -Work { param($Run) } in ONE transaction on one connection. $Run = { param($sql, $parameters) } -> the rows of every
      result set, read to the end (an error after the first set must throw). -Work returns @{ commit; result }: committed only
      when commit is $true, else rolled back. Returns result. THROWS when -Work, the store or the commit fails (nothing is kept).
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][scriptblock]$Work)
    $agtConn = New-PimSqlConnection -ConnectionString $ConnectionString
    $agtTx = $null; $agtDone = $false
    try {
        $agtConn.Open(); $agtTx = $agtConn.BeginTransaction()
        $agtRun = {
            param($sql, $parameters)
            if (Get-Command Assert-PimSqlDemoScope -ErrorAction SilentlyContinue) { Assert-PimSqlDemoScope -Sql $sql }
            $agtCmd = $agtConn.CreateCommand(); $agtCmd.Transaction = $agtTx; $agtCmd.CommandText = $sql
            foreach ($k in @($parameters.Keys)) { [void]$agtCmd.Parameters.AddWithValue("@$k", $(if ($null -eq $parameters[$k]) { [DBNull]::Value } else { $parameters[$k] })) }
            $agtRows = [System.Collections.Generic.List[object]]::new()
            $agtRd = $agtCmd.ExecuteReader()
            try {
                do {
                    while ($agtRd.Read()) { $o = [ordered]@{}; for ($i = 0; $i -lt $agtRd.FieldCount; $i++) { $o[$agtRd.GetName($i)] = $(if ($agtRd.IsDBNull($i)) { $null } else { $agtRd.GetValue($i) }) }; $agtRows.Add([pscustomobject]$o) }
                } while ($agtRd.NextResult())
            } finally { $agtRd.Close() }
            return $agtRows.ToArray()
        }
        $agtAns = & $Work $agtRun
        if ($agtAns.commit -eq $true) { $agtTx.Commit(); $agtDone = $true }
        return $agtAns.result
    } finally {
        if ($agtTx -and -not $agtDone) { try { $agtTx.Rollback() } catch { } }   # already rolled back by the procedure's own refusal
        if ($agtConn) { $agtConn.Close(); $agtConn.Dispose() }
    }
}

function Invoke-PimAccessGrantQueuedChange {
    <#
      ACCESS-ALERT-QUEUE-1 (framework DATA-IN-SQL-1 point 2a): one grant change AND its queued alert, both or neither -- for a
      process with no alert sender of its own (Set-PimManagerAccess.ps1, the database job, the installer). A change whose alert
      cannot be queued is NOT made (code 'alert'): a later run would find the grant there and never raise it. An unchanged or
      refused write queues nothing. -Grant = the parameters of Set-PimAccessGrant. Returns its result with .alert. Never throws.
      -Tx seam: param($Work) in place of Invoke-PimAccessGrantTransaction.
    #>
    param([AllowEmptyString()][string]$ConnectionString = '', [Parameter(Mandatory)][hashtable]$Grant, [scriptblock]$Tx = $null)
    $agqCs = $ConnectionString; $agqGrant = $Grant; $agqState = @{ applied = $false }
    if (-not $Tx) { $Tx = { param($Work) Invoke-PimAccessGrantTransaction -ConnectionString $agqCs -Work $Work } }
    try {
        $r = & $Tx {
            param($Run)
            $w = Set-PimAccessGrant @agqGrant -Exec $Run
            $w['alert'] = $null
            if ($w.ok -and "$($w.action)" -in @('added', 'changed', 'removed')) {
                $agqState.applied = $true
                $qc = New-PimAccessGrantAlertQueueCall -Alert (ConvertTo-PimAccessGrantAlert -Change $w -Actor "$($agqGrant.Actor)" -Source "$($agqGrant.ActorSource)") -Actor "$($agqGrant.Actor)"
                $qa = @(& $Run $qc.sql $qc.parameters)
                if (-not $qa.Count -or [int]"$(Get-PimAccessGrantField $qa[-1] 'queued')" -ne 1) { throw 'the queue did not take the alert' }
                $w['alert'] = @{ sent = $true; via = 'queue'; detail = 'queued; the engine sends it at its next run' }
            }
            return @{ commit = [bool]$w.ok; result = $w }
        }
        if ($r -isnot [hashtable]) { throw 'the store gave no answer' }
        return $r
    } catch {
        $why = "$((("$($_.Exception.Message)") -split "`n")[0])"
        return @{ ok = $false; action = ''; before = $null; after = $null; alert = $null; code = $(if ($agqState.applied) { 'alert' } else { 'sql' })
            error = $(if ($agqState.applied) { "nothing was changed: the alert for this change could not be put on the queue ($why)" } else { $why }) }
    }
}

function Get-PimAccessGrantAlertLine {
    <# PURE. What a script or job says about the alert of one grant change: @{ ok; text }; text '' = nothing changed, so no alert. #>
    param([AllowNull()][object]$Result)
    $act = "$(Get-PimAccessGrantField $Result 'action')"
    if (-not (Get-PimAccessGrantField $Result 'ok') -or $act -notin @('added', 'changed', 'removed')) { return @{ ok = $true; text = '' } }
    $al = Get-PimAccessGrantField $Result 'alert'
    if ((Get-PimAccessGrantField $al 'sent') -eq $true) { return @{ ok = $true; text = "alert: $(Get-PimAccessGrantField $al 'detail')" } }
    return @{ ok = $false; text = "NO ALERT was raised for this access change ($(if ($al) { Get-PimAccessGrantField $al 'detail' } else { 'no answer' })) -- it is in the audit trail" }
}

function Send-PimAccessGrantAlert {
    <#
      Raise the alert for one APPLIED grant change through the existing alert path: the Manager's Send-PimManagerAlert
      (queued for the engine to mail, -AlwaysSend) when loaded, else the engine / updater's Send-PimSafetyAlert. A process with
      neither queues it together with the change (Invoke-PimAccessGrantQueuedChange). -Send seam
      for tests: param($alert) -> result. Never throws; returns @{ sent; via; detail }.
    #>
    param([Parameter(Mandatory)][hashtable]$Change, [string]$Actor = '', [string]$Source = '', [scriptblock]$Send = $null)
    $res = @{ sent = $false; via = ''; detail = '' }
    try {
        $al = ConvertTo-PimAccessGrantAlert -Change $Change -Actor $Actor -Source $Source
        if ($Send) { $r = & $Send $al; $res.sent = $true; $res.via = 'seam'; $res.detail = "$r"; return $res }
        if (Get-Command Send-PimManagerAlert -ErrorAction SilentlyContinue) {
            $r = Send-PimManagerAlert -Event (Get-PimAccessGrantAlertEvent) -Title $al.title -Detail $al.detail -Headline $al.headline -Action $al.action -LinkTab 'settings' -DebounceMinutes 0 -AlwaysSend `
                     -Who 'Customer' -Status 'Warning' -Problem $al.title -Todo $al.action
            $res.sent = [bool]($r -and ($r.fired -or $r.queued)); $res.via = 'manager'; $res.detail = "$($r.reason)"; return $res
        }
        if (Get-Command Send-PimSafetyAlert -ErrorAction SilentlyContinue) {
            $r = Send-PimSafetyAlert -Title $al.title -Detail $al.detail -Event (Get-PimAccessGrantAlertEvent) -Tab 'settings' -DebounceMinutes 0 -Headline $al.headline -Action $al.action `
                     -Who 'Customer' -Status 'Warning' -Problem $al.title -Todo $al.action
            $res.sent = ("$($r.status)" -in @('sent', 'partial')); $res.via = 'engine'; $res.detail = "$($r.status)"; return $res
        }
        $res.detail = 'no alert sender is loaded in this runtime -- the change is in the audit trail'
    } catch { $res.detail = "the alert could not be raised: $((("$($_.Exception.Message)") -split "`n")[0])" }
    return $res
}

function Invoke-PimAccessGrantChange {
    <#
      One grant change + its alert: Set-PimAccessGrant, then (when something changed) Send-PimAccessGrantAlert. The audit
      row is written by the procedure itself. Returns the Set-PimAccessGrant result with .alert added. Never throws.
      ACCESS-ALERT-QUEUE-1: no alert sender loaded in this process = the alert goes on the engine's queue in the SAME transaction
      as the change (Invoke-PimAccessGrantQueuedChange). -Tx = that path's test seam.
    #>
    param([AllowEmptyString()][string]$ConnectionString = '', [Parameter(Mandatory)][string]$Action, [string]$ObjectId = '', [string]$TenantId = '',
          [string]$Role = '', [string]$DisplayName = '', [Nullable[datetime]]$ValidTo = $null, [string]$GrantedBy = '', [string]$Reason = '',
          [Parameter(Mandatory)][string]$Actor, [string]$ActorSource = '', [string]$CorrelationId = '', [scriptblock]$Exec = $null, [scriptblock]$Send = $null, [switch]$NoAlert, [scriptblock]$Tx = $null)
    $hasSender = [bool]($Send -or (Get-Command Send-PimManagerAlert -ErrorAction SilentlyContinue) -or (Get-Command Send-PimSafetyAlert -ErrorAction SilentlyContinue))
    if (-not $NoAlert -and -not $hasSender -and -not $Exec -and ($Tx -or "$ConnectionString".Trim())) {
        return (Invoke-PimAccessGrantQueuedChange -ConnectionString $ConnectionString -Tx $Tx -Grant @{ Action = $Action; ObjectId = $ObjectId; TenantId = $TenantId; Role = $Role; DisplayName = $DisplayName
                    ValidTo = $ValidTo; GrantedBy = $GrantedBy; Reason = $Reason; Actor = $Actor; ActorSource = $ActorSource; CorrelationId = $CorrelationId })
    }
    $r = Set-PimAccessGrant -ConnectionString $ConnectionString -Action $Action -ObjectId $ObjectId -TenantId $TenantId -Role $Role -DisplayName $DisplayName `
             -ValidTo $ValidTo -GrantedBy $GrantedBy -Reason $Reason -Actor $Actor -ActorSource $ActorSource -CorrelationId $CorrelationId -Exec $Exec
    $r['alert'] = $null
    if ($r.ok -and "$($r.action)" -in @('added', 'changed', 'removed') -and -not $NoAlert) {
        $r['alert'] = Send-PimAccessGrantAlert -Change $r -Actor $Actor -Source $ActorSource -Send $Send
    }
    return $r
}

function Set-PimAccessGrantsTogether {
    <#
      ACCESS-UPGRADE-GAP-1: the rows of the FIRST copy, all of them in ONE transaction or none. The first row the copy wrote ends the
      transition (the table alone decides from then on), so a copy written row by row leaves everybody not written yet without a role
      -- for a moment, or for good when one row fails or the run dies in between. -Grants: the plan's grants. Never throws.
      Returns @{ ok; written; error }.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [AllowEmptyCollection()][object[]]$Grants = @(), [Parameter(Mandatory)][string]$GrantedBy, [Parameter(Mandatory)][string]$Actor, [string]$ActorSource = '')
    $sgtGrants = $Grants; $sgtBy = $GrantedBy; $sgtActor = $Actor; $sgtSource = $ActorSource
    try {
        $r = Invoke-PimAccessGrantTransaction -ConnectionString $ConnectionString -Work {
            param($Run)
            $sgtN = 0
            foreach ($sgtG in @($sgtGrants)) {
                $sgtW = Set-PimAccessGrant -Action 'set' -ObjectId "$($sgtG.objectId)" -TenantId "$($sgtG.tenantId)" -Role "$($sgtG.role)" -DisplayName "$($sgtG.displayName)" `
                            -GrantedBy $sgtBy -Reason "copied into the access table from $($sgtG.source)" -Actor $sgtActor -ActorSource $sgtSource -Exec $Run
                if (-not $sgtW.ok) { return @{ commit = $false; result = @{ ok = $false; written = 0; error = "$($sgtG.objectId), $($sgtG.role): $($sgtW.error)" } } }
                if ("$($sgtW.action)" -in @('added', 'changed')) { $sgtN++ }
            }
            return @{ commit = $true; result = @{ ok = $true; written = $sgtN; error = '' } }
        }
        if ($r -isnot [hashtable]) { throw 'the store gave no answer' }
        return $r
    } catch { return @{ ok = $false; written = 0; error = "$((("$($_.Exception.Message)") -split "`n")[0])" } }
}

function Get-PimAccessGrantMapPlan {
    <#
      PURE. A whole access map as sent (-Wanted: { objectId; tenantId; role; displayName } -- the object ids ALREADY resolved
      by the server, never taken from a browser) against -Current (grant rows) -> the changes, in a safe ORDER: every add and
      every raise first, then the lowers, then the removes -- so a map that swaps one SuperAdmin for another never passes
      through "no SuperAdmin". Returns @{ changes = @(@{ action; objectId; tenantId; role; displayName }) ; superAdminsAfter }.
    #>
    param([AllowNull()][object[]]$Wanted = @(), [AllowNull()][object[]]$Current = @())
    $cur = @{}
    foreach ($c in @($Current | Where-Object { $_ })) { $cur["$(Get-PimAccessGrantField $c 'PrincipalTenantId')|$(Get-PimAccessGrantField $c 'PrincipalObjectId')".ToLowerInvariant()] = $c }
    $want = [ordered]@{}
    foreach ($w in @($Wanted | Where-Object { $_ })) {
        $k = "$(Get-PimAccessGrantField $w 'tenantId')|$(Get-PimAccessGrantField $w 'objectId')".ToLowerInvariant()
        if (-not (Test-PimAccessGrantGuid "$(Get-PimAccessGrantField $w 'objectId')") -or -not (Test-PimAccessGrantGuid "$(Get-PimAccessGrantField $w 'tenantId')")) { continue }
        if ($want.Contains($k) -and (Get-PimAccessGrantRoleRank "$(Get-PimAccessGrantField $want[$k] 'role')") -ge (Get-PimAccessGrantRoleRank "$(Get-PimAccessGrantField $w 'role')")) { continue }
        $want[$k] = $w
    }
    $up = [System.Collections.Generic.List[object]]::new(); $down = [System.Collections.Generic.List[object]]::new(); $rm = [System.Collections.Generic.List[object]]::new()
    foreach ($k in $want.Keys) {
        $w = $want[$k]; $role = "$(Get-PimAccessGrantField $w 'role')"
        if ((Get-PimAccessGrantRoleRank $role) -lt 0) { $role = 'Reader' }
        $ch = @{ objectId = "$(Get-PimAccessGrantField $w 'objectId')".ToLowerInvariant(); tenantId = "$(Get-PimAccessGrantField $w 'tenantId')".ToLowerInvariant(); role = $role; displayName = "$(Get-PimAccessGrantField $w 'displayName')" }
        if (-not $cur.ContainsKey($k)) { $ch['action'] = 'add'; $up.Add($ch); continue }
        $old = "$(Get-PimAccessGrantField $cur[$k] 'Role')"
        if ($old -ceq $role) { continue }
        $ch['action'] = 'change'
        if ((Get-PimAccessGrantRoleRank $role) -gt (Get-PimAccessGrantRoleRank $old)) { $up.Add($ch) } else { $down.Add($ch) }
    }
    foreach ($k in $cur.Keys) {
        if ($want.Contains($k)) { continue }
        $c = $cur[$k]
        $rm.Add(@{ action = 'remove'; objectId = "$(Get-PimAccessGrantField $c 'PrincipalObjectId')".ToLowerInvariant(); tenantId = "$(Get-PimAccessGrantField $c 'PrincipalTenantId')".ToLowerInvariant(); role = ''; displayName = "$(Get-PimAccessGrantField $c 'DisplayName')" })
    }
    $sa = @($want.Values | Where-Object { "$(Get-PimAccessGrantField $_ 'role')" -ceq 'SuperAdmin' }).Count
    return @{ changes = @(@($up.ToArray()) + @($down.ToArray()) + @($rm.ToArray())); superAdminsAfter = [int]$sa }
}

# ---- MIGRATION (the updater, BEFORE the Manager roll) -------------------------------------------------------------

function Get-PimAccessGrantMigrationPlan {
    <#
      PURE. What the old sources grant, as grants. The precedence is the OLD Manager's, exactly (so zero differences means
      nobody gains or loses anything; Resolve-PimAccessGrantTransitionRole decides one person the same way): the first
      ManagerAccess entry with the person's object id wins; a person with none there gets the highest of the Manager's own
      settings that NAMES them and in which they are BOUND (PIM_SuperAdmins + EnvSuperAdminBinding, then PIM_Admins, then
      PIM_DelegatedAdmins + EnvAdminBinding) -- bound but no longer named = nothing. A ManagerAccess entry WITHOUT an object id gave
      nobody a role yet: it is added last, only for a person who has none from the above.
      An entry that can never become a grant (no single person, the empty object id, a second entry of the same person) is left out
      and SAID (leftOut: its position in the list, never a name) -- it must not make the whole copy fail.
        -ManagerAccess   the entries (identity, role, objectId?)
        -Bound           identity(lower) -> objectId, for ManagerAccess entries bound THIS run (the binder's lookup)
        -EsbEntries / -EabEntries   the binding records' entries
        -SuperNames / -AdminNames / -DelegatedNames   the names in PIM_SuperAdmins / PIM_Admins / PIM_DelegatedAdmins (lower)
        -TenantId        the install's tenant (every imported grant is in it)
      Returns @{ grants = @(@{ objectId; tenantId; role; displayName; source }); unresolved = @(identities); bySource = @{}; leftOut = @(texts) }.
    #>
    param([AllowNull()][object[]]$ManagerAccess = @(), [hashtable]$Bound = @{}, [AllowNull()][object[]]$EsbEntries = @(), [AllowNull()][object[]]$EabEntries = @(),
          [string[]]$AdminNames = @(), [string[]]$DelegatedNames = @(), [Parameter(Mandatory)][string]$TenantId, [string[]]$SuperNames = @())
    $tid = "$TenantId".Trim().ToLowerInvariant()
    $empty = [guid]::Empty.ToString(); $left = [System.Collections.Generic.List[string]]::new(); $later = [System.Collections.Generic.List[object]]::new(); $pos = 0
    $out = [ordered]@{}; $unres = [System.Collections.Generic.List[string]]::new(); $by = @{ managerAccess = 0; envSuperAdmins = 0; envAdmins = 0; envDelegated = 0 }
    $add = { param($oid, $role, $name, $src)
        $k = "$oid".Trim().ToLowerInvariant()
        if (-not (Test-PimAccessGrantGuid $k) -or $k -eq $empty) { return }
        if ($out.Contains($k)) { return }   # the first source wins (the old Manager's order)
        $out[$k] = @{ objectId = $k; tenantId = $tid; role = $role; displayName = "$name".Trim(); source = $src }
        $by[$src]++
    }
    foreach ($e in @($ManagerAccess | Where-Object { $_ })) {
        $pos++
        $id = "$(Get-PimAccessGrantField $e 'identity')".Trim(); if (-not $id) { $left.Add("entry $pos has no sign-in name"); continue }
        $given = "$(Get-PimAccessGrantField $e 'role')".Trim(); $r = @(Get-PimAccessGrantRoles | Where-Object { $_ -eq $given })[0]   # any case, as the old Manager
        if (-not $r) { $r = 'Reader'; $left.Add("entry $pos has a role that does not exist: copied as Reader, which is what it gave") }
        $oid = "$(Get-PimAccessGrantField $e 'objectId')".Trim().ToLowerInvariant()
        if ($oid -eq $empty) { $left.Add("entry $pos has the empty object id"); continue }
        if (-not (Test-PimAccessGrantGuid $oid)) {
            if ($Bound -and $Bound.ContainsKey($id.ToLowerInvariant())) { $later.Add(@{ oid = "$($Bound[$id.ToLowerInvariant()])"; role = $r; name = $id }) }
            else { $unres.Add($id.ToLowerInvariant()); $left.Add("entry $pos has no valid object id and its sign-in name is not exactly one person") }
            continue
        }
        if ($out.Contains($oid)) { $left.Add("entry $pos is a second entry for object id ${oid}: the first one decides"); continue }
        & $add $oid $r $id 'managerAccess'
    }
    $sup = @($SuperNames | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    $adm = @($AdminNames | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    $del = @($DelegatedNames | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    foreach ($e in @($EsbEntries | Where-Object { $_ })) {
        if ("$(Get-PimAccessGrantField $e 'state')" -cne 'bound' -or $sup -notcontains "$(Get-PimAccessGrantField $e 'identity')".Trim().ToLowerInvariant()) { continue }
        & $add "$(Get-PimAccessGrantField $e 'objectId')" 'SuperAdmin' "$(Get-PimAccessGrantField $e 'identity')" 'envSuperAdmins'
    }
    $eab = @($EabEntries | Where-Object { $_ -and "$(Get-PimAccessGrantField $_ 'state')" -ceq 'bound' })
    foreach ($e in $eab) { $n = "$(Get-PimAccessGrantField $e 'identity')".Trim().ToLowerInvariant(); if ($adm -contains $n) { & $add "$(Get-PimAccessGrantField $e 'objectId')" 'Admin' $n 'envAdmins' } }
    foreach ($e in $eab) { $n = "$(Get-PimAccessGrantField $e 'identity')".Trim().ToLowerInvariant(); if ($del -contains $n) { & $add "$(Get-PimAccessGrantField $e 'objectId')" 'Delegated' $n 'envDelegated' } }
    foreach ($l in $later) { & $add $l.oid $l.role $l.name 'managerAccess' }
    return @{ grants = @($out.Values); unresolved = @($unres.ToArray() | Select-Object -Unique); bySource = $by; leftOut = @($left.ToArray()) }
}

function Get-PimAccessGrantOldListSeen {
    <#
      PURE. ACCESS-ROLLBACK-1: who has which role by the old list, as the update job leaves it behind (record field listSeen):
      object id -> '<role>:list' (a ManagerAccess entry) or '<role>:settings' (the Manager's own PIM_* names).
    #>
    param([AllowNull()][object[]]$Grants = @())
    $o = [ordered]@{}
    foreach ($g in @($Grants | Where-Object { $_ } | Sort-Object { "$($_.objectId)" })) { $o["$($g.objectId)".ToLowerInvariant()] = "$($g.role):$(if ("$($g.source)" -ceq 'managerAccess') { 'list' } else { 'settings' })" }
    return $o
}

function Get-PimAccessGrantLoweredSince {
    <#
      PURE. ACCESS-ROLLBACK-1: whose role the old list lowered or took away SINCE the update job last left it (-Seen, listSeen). This
      release never changes the list in between, so such a change was made while an earlier version ran, and it counts for the access
      table too, whoever wrote the row there. Only lower, never higher. A name that only left the PIM_* settings is not one (the copy
      ends its own rows for that). An empty list where people were before = not believed: held = $true, nobody is lowered.
      Returns @{ keys = @{ '<tenant>|<object id>' = $true }; held }.
    #>
    param([AllowNull()][object]$Seen, [AllowNull()][object[]]$Grants = @(), [int]$Entries = 0, [Parameter(Mandatory)][string]$TenantId)
    $r = @{ keys = @{}; held = $false }
    if ($null -eq $Seen) { return $r }
    $names = @(if ($Seen -is [System.Collections.IDictionary]) { $Seen.Keys } else { $Seen.PSObject.Properties | ForEach-Object { $_.Name } })
    $now = @{}; foreach ($g in @($Grants | Where-Object { $_ })) { $now["$($g.objectId)".ToLowerInvariant()] = $g }
    foreach ($n in $names) {
        $was = "$(Get-PimAccessGrantField $Seen $n)" -split ':'
        $wasRank = Get-PimAccessGrantRoleRank $was[0]
        if (-not (Test-PimAccessGrantGuid $n) -or $wasRank -lt 1) { continue }   # a Reader has nothing to lose (every signed-in person is one)
        $g = $now["$n".ToLowerInvariant()]
        $byList = [bool]($g -and "$($g.source)" -ceq 'managerAccess')
        if ("$($was[1])" -cne 'list' -and -not $byList) { continue }
        if ($g -and (Get-PimAccessGrantRoleRank "$($g.role)") -ge $wasRank) { continue }
        if ($Entries -lt 1) { $r.held = $true; $r.keys = @{}; return $r }
        $r.keys["$TenantId|$n".ToLowerInvariant()] = $true
    }
    return $r
}

function Get-PimAccessGrantOldListUpdate {
    <#
      PURE. ACCESS-ROLLBACK-1: the old list as it must be so that an EARLIER version (3.1.106 and before read only that list) gives everybody
      what the access table gives now. This release does not read it for a role once the copy has run. A person whose role there differs:
        removed / ended in the table  -> Reader (what every signed-in person is), never deleted: an entry also stops the PIM_* names
        another role in the table     -> that role
        only in the table             -> an entry with that role (Reader: none needed)
      A grant with an end date is never written higher than it is there (the old list has no end dates). Entries that are not one person, a row
      of another tenant and -HeldKeys are left as they are.
        -Value the stored value (parsed) or $null; -Grants what it gives (Get-PimAccessGrantMigrationPlan); -Bound as there; -Rows the table.
      Returns @{ changed; value; lowered; raised; added }.
    #>
    param([AllowNull()][object]$Value, [AllowNull()][object[]]$Grants = @(), [hashtable]$Bound = @{}, [AllowNull()][object[]]$Rows = @(),
          [Parameter(Mandatory)][string]$TenantId, [hashtable]$HeldKeys = @{}, [datetime]$NowUtc = [datetime]::UtcNow)
    $o = @{ changed = $false; value = $null; lowered = 0; raised = 0; added = 0 }
    $tid = "$TenantId".Trim().ToLowerInvariant()
    $old = @{}; foreach ($g in @($Grants | Where-Object { $_ })) { $old["$($g.objectId)".ToLowerInvariant()] = "$($g.role)" }
    $tab = @{}; $name = @{}
    foreach ($r in @($Rows | Where-Object { $_ })) {
        if ("$(Get-PimAccessGrantField $r 'PrincipalTenantId')".ToLowerInvariant() -ne $tid -or (Test-PimAccessGrantRowEnded -Row $r -NowUtc $NowUtc)) { continue }
        $k = "$(Get-PimAccessGrantField $r 'PrincipalObjectId')".ToLowerInvariant(); $role = "$(Get-PimAccessGrantField $r 'Role')"
        if ((Get-PimAccessGrantField $r 'ValidTo') -is [datetime] -and (Get-PimAccessGrantRoleRank $role) -gt (Get-PimAccessGrantRoleRank "$($old[$k])")) { $role = "$($old[$k])" }
        $tab[$k] = $role; $name[$k] = "$(Get-PimAccessGrantField $r 'DisplayName')".Trim()
    }
    $want = @{}
    foreach ($k in @(@($old.Keys) + @($tab.Keys) | Select-Object -Unique)) {
        if ($HeldKeys.ContainsKey("$tid|$k")) { continue }
        $w = "$($tab[$k])"; if (-not $w) { $w = 'Reader' }
        $h = "$($old[$k])"; if (-not $h) { $h = 'Reader' }
        if ($w -cne $h) { $want[$k] = $w }
    }
    if (-not $want.Count) { return $o }
    $src = @(if ($null -ne $Value -and -not ($Value -is [array]) -and $Value.PSObject.Properties['managerAccess']) { $Value.managerAccess } else { $Value }) | Where-Object { $_ }
    $have = @{}
    $list = @(foreach ($e in @($src)) {
        $k = "$(Get-PimAccessGrantField $e 'objectId')".Trim().ToLowerInvariant()
        if (-not (Test-PimAccessGrantGuid $k)) { $k = "$($Bound["$(Get-PimAccessGrantField $e 'identity')".Trim().ToLowerInvariant()])".ToLowerInvariant() }
        if ($k -and $want.ContainsKey($k) -and "$(Get-PimAccessGrantField $e 'identity')".Trim()) {   # an entry without a name gives nothing
            $n = [ordered]@{}; foreach ($p in $e.PSObject.Properties) { $n[$p.Name] = $p.Value }
            $n['role'] = $want[$k]; $n['objectId'] = $k; $have[$k] = $true; [pscustomobject]$n
        } else { $e }
    })
    foreach ($k in @($want.Keys | Sort-Object)) {
        if (-not $have.ContainsKey($k)) { $list += [pscustomobject][ordered]@{ identity = $(if ($name[$k]) { $name[$k] } else { $k }); role = $want[$k]; objectId = $k } }
        if ((Get-PimAccessGrantRoleRank $want[$k]) -lt (Get-PimAccessGrantRoleRank "$($old[$k])")) { $o.lowered++ } elseif ($have.ContainsKey($k)) { $o.raised++ } else { $o.added++ }
    }
    $o.changed = $true
    if ($null -ne $Value -and -not ($Value -is [array]) -and $Value.PSObject.Properties['managerAccess']) { $v = [ordered]@{}; foreach ($p in $Value.PSObject.Properties) { $v[$p.Name] = $p.Value }; $v['managerAccess'] = @($list); $o.value = [pscustomobject]$v }
    else { $o.value = [pscustomobject]@{ managerAccess = @($list) } }
    return $o
}

function Get-PimAccessGrantAppNames {
    <#
      PURE. The names in the Manager app's own settings PIM_SuperAdmins / PIM_Admins / PIM_DelegatedAdmins, from the app as ARM gives it.
      known = $false (with why): the app gave no containers, or a setting is kept as a secret (secretRef: ARM shows no value) -- that is
      "not known", never "empty". Returns @{ known; why; super; admins; delegated } (lower-case names).
    #>
    param([AllowNull()][object]$App)
    $o = @{ known = $false; why = ''; super = @(); admins = @(); delegated = @() }
    $cts = @(Get-PimAccessGrantField (Get-PimAccessGrantField (Get-PimAccessGrantField $App 'properties') 'template') 'containers') | Where-Object { $_ }
    if (-not @($cts).Count) { $o.why = 'the Manager app gave no settings'; return $o }
    $secret = [System.Collections.Generic.List[string]]::new()
    foreach ($c in @($cts)) { foreach ($e in @(Get-PimAccessGrantField $c 'env')) {
        $n = "$(Get-PimAccessGrantField $e 'name')"
        if ($n -cnotin @('PIM_SuperAdmins', 'PIM_Admins', 'PIM_DelegatedAdmins')) { continue }
        $v = "$(Get-PimAccessGrantField $e 'value')"
        if (-not $v.Trim() -and "$(Get-PimAccessGrantField $e 'secretRef')".Trim()) { $secret.Add($n); continue }
        $k = $(if ($n -ceq 'PIM_SuperAdmins') { 'super' } elseif ($n -ceq 'PIM_Admins') { 'admins' } else { 'delegated' })
        $o[$k] = @(@($o[$k]) + @(ConvertTo-PimEsbNames -Raw $v))
    } }
    if ($secret.Count) { $o.why = "$(@($secret | Select-Object -Unique) -join ', ') is kept as a secret and cannot be read"; return $o }
    $o.known = $true
    return $o
}

function Compare-PimAccessGrantImport {
    <#
      PURE. Row by row: every planned grant must be in -Rows (the table read back) with the same object id, tenant id and
      role. Returns @{ same; missing; differ; extra; differences = @(texts) }. 'extra' = rows the plan does not hold (the
      first-install seed, a grant made since) -- listed, not a difference.
    #>
    param([AllowNull()][object[]]$Planned = @(), [AllowNull()][object[]]$Rows = @())
    $have = @{}
    foreach ($r in @($Rows | Where-Object { $_ })) { $have["$(Get-PimAccessGrantField $r 'PrincipalTenantId')|$(Get-PimAccessGrantField $r 'PrincipalObjectId')".ToLowerInvariant()] = $r }
    $o = @{ same = 0; missing = 0; differ = 0; extra = 0; differences = ([System.Collections.Generic.List[string]]::new()) }
    $seen = @{}
    foreach ($p in @($Planned | Where-Object { $_ })) {
        $k = "$($p.tenantId)|$($p.objectId)".ToLowerInvariant(); $seen[$k] = $true
        if (-not $have.ContainsKey($k)) { $o.missing++; $o.differences.Add("missing: $($p.objectId) ($($p.role))") | Out-Null; continue }
        $hr = "$(Get-PimAccessGrantField $have[$k] 'Role')"
        if ($hr -cne "$($p.role)") { $o.differ++; $o.differences.Add("role differs: $($p.objectId) planned $($p.role), stored $hr") | Out-Null; continue }
        $o.same++
    }
    foreach ($k in $have.Keys) { if (-not $seen.ContainsKey($k)) { $o.extra++ } }
    $o.differences = @($o.differences.ToArray())
    return $o
}

function Resolve-PimAccessGrantBindAnswer {
    <#
      The binder's directory lookup (the SAME rule as the updater's env binder, PIM-EnvSuperAdminBind.ps1): GET
      /users/{upn}; nobody -> the name as a MAIL, a GUEST only, exactly one user. -Graph param($method, $path, $body).
      Returns Resolve-PimEsbAnswer's @{ ok; objectId; code }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$Name)
    if (-not (Test-PimEsbSignInName $Name)) { return @{ ok = $false; objectId = ''; code = 'not-a-sign-in-name' } }
    $ans = $null
    try { $ans = & $Graph 'GET' (Get-PimEsbLookupPath -Name $Name) $null }
    catch { $m = "$($_.Exception.Message)"; $ans = $(if ($m -match '(?i)\b404\b|NotFound|Request_ResourceNotFound') { $null } else { @{ error = 'lookup failed' } }) }
    if ($null -eq $ans) {
        try { $ans = & $Graph 'GET' (Get-PimEsbMailLookupPath -Name $Name) $null }
        catch { $m2 = "$($_.Exception.Message)"; $ans = $(if ($m2 -match '(?i)\b404\b|NotFound|Request_ResourceNotFound') { $null } else { @{ error = 'lookup failed' } }) }
    }
    return (Resolve-PimEsbAnswer -Name $Name -Answer $ans)
}

function Get-PimAccessGrantMirrorGrantedBy { <# PURE. LITERAL. GrantedBy of every row the copy (the mirror) writes: the rows it owns. #> return 'migration' }

function Get-PimAccessGrantCopyWrittenSql {
    <#
      PURE. Does pim.AccessGrant hold -- NOW or in its history table pim.AccessGrantHistory -- any row the copy wrote (GrantedBy
      'migration')? Both tables are out of the web role's reach for writes: the current one by the DENY of direct writes, the
      history one by system versioning itself (no INSERT / UPDATE / DELETE on a history table while versioning is on). One row:
      copyWritten = 1 | 0.
    #>
    return @"
SELECT CASE WHEN EXISTS (SELECT 1 FROM pim.AccessGrant WHERE GrantedBy = @by)
              OR EXISTS (SELECT 1 FROM pim.AccessGrantHistory WHERE GrantedBy = @by) THEN 1 ELSE 0 END AS copyWritten;
"@
}

function Set-PimAccessGrantCopyProof {
    <#
      COPY-PROOF-1 (security review 2026-12-24, M1). A copy that found NOBODY to copy (a new install: its first SuperAdmin is a
      'first-install' row, not the copy's) writes no row, so only pim.Settings said that it had run -- and pim_hybrid may write
      pim.Settings. This leaves the proof in the access table's HISTORY, which no runtime role can write: one row of nobody (a fixed
      object id that is no person, role Reader, valid for one day in the year 2000, so it never gives a role), written through the
      procedure as the copy's own (GrantedBy 'migration') and removed again. Called twice, or after a stop between the two: the same.
      Returns @{ ok; error }. Never throws. -Exec seam: Set-PimAccessGrant's.
    #>
    param([AllowEmptyString()][string]$ConnectionString = '', [Parameter(Mandatory)][AllowEmptyString()][string]$TenantId, [Parameter(Mandatory)][string]$Actor, [scriptblock]$Exec = $null)
    $nobody = 'c0b1ed00-0000-4000-8000-000000000109'
    $p = @{ ConnectionString = $ConnectionString; ObjectId = $nobody; TenantId = $TenantId; Actor = $Actor; ActorSource = 'update'; Exec = $Exec }
    $r = Set-PimAccessGrant @p -Action 'set' -Role 'Reader' -DisplayName '(nobody: proof that the access list was copied)' -GrantedBy (Get-PimAccessGrantMirrorGrantedBy) `
             -ValidFrom ([datetime]::new(2000, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)) -ValidTo ([datetime]::new(2000, 1, 2, 0, 0, 0, [DateTimeKind]::Utc)) `
             -Reason 'the access list was copied and named nobody who was not in the table already'
    if (-not $r.ok) { return @{ ok = $false; error = "$($r.error)" } }
    $r = Set-PimAccessGrant @p -Action 'remove'
    return @{ ok = [bool]$r.ok; error = "$($r.error)" }
}

function Get-PimAccessGrantAbsentSql {
    <#
      PURE. ACCESS-UPGRADE-GAP-1: is pim.AccessGrant (and its history) PROVEN not to exist? OBJECT_ID alone is no proof: it is also
      NULL for a caller that may not see the object -- so absent = 1 only for a caller with SELECT on the whole schema pim.
    #>
    return @"
SELECT CASE WHEN OBJECT_ID(N'pim.AccessGrant') IS NULL AND OBJECT_ID(N'pim.AccessGrantHistory') IS NULL
             AND HAS_PERMS_BY_NAME(N'pim', N'SCHEMA', N'SELECT') = 1 THEN 1 ELSE 0 END AS tableAbsent;
"@
}

function Test-PimAccessGrantCopyWritten {
    <#
      Has the copy EVER written a row into pim.AccessGrant (current rows or the history; Get-PimAccessGrantCopyWrittenSql)?
      This is the copy's proof that pim.Settings cannot fake or erase: the web role may write pim.Settings (its record
      'AccessGrantMigration' among them), but not the access table or its history. Returns @{ ok; written; absent; error } -- ok =
      $false: the check could not be made (the caller fails closed). -Query seam: param($sql, $params).
      absent = $true: the table is PROVEN not to exist (an install that comes from a release without it: the previous updater puts
      this release's Manager on before this release's own updater makes the table) -- then the copy has written nothing: ok.
    #>
    param([AllowEmptyString()][string]$ConnectionString = '', [scriptblock]$Query = $null)
    $o = @{ ok = $false; written = $false; absent = $false; error = '' }
    if (-not $Query) {
        if (-not "$ConnectionString".Trim()) { $o.error = 'no SQL store is connected'; return $o }
        $cs = $ConnectionString
        $Query = { param($sql, $p) @(Invoke-PimSqlQuery -ConnectionString $cs -Sql $sql -Parameters $p) }
    }
    try {
        $rows = @(& $Query (Get-PimAccessGrantCopyWrittenSql) @{ by = (Get-PimAccessGrantMirrorGrantedBy) })
        $v = if ($rows.Count) { "$(Get-PimAccessGrantField $rows[0] 'copyWritten')".Trim() } else { '' }
        if ($v -eq '1') { $o.ok = $true; $o.written = $true }
        elseif ($v -eq '0') { $o.ok = $true }
        else { $o.error = 'the access table gave no answer on the rows the copy wrote' }
    } catch {
        $o.ok = $false; $o.error = "$((("$($_.Exception.Message)") -split "`n")[0])"
        try {
            $ab = @(& $Query (Get-PimAccessGrantAbsentSql) @{})
            if ($ab.Count -and "$(Get-PimAccessGrantField $ab[0] 'tableAbsent')".Trim() -eq '1') { $o.ok = $true; $o.absent = $true; $o.error = '' }
            else {
                # the table may have been made between the two reads: ask it once more (still failing = the caller fails closed)
                $rows = @(& $Query (Get-PimAccessGrantCopyWrittenSql) @{ by = (Get-PimAccessGrantMirrorGrantedBy) })
                $v = if ($rows.Count) { "$(Get-PimAccessGrantField $rows[0] 'copyWritten')".Trim() } else { '' }
                if ($v -in @('0', '1')) { $o.ok = $true; $o.written = ($v -eq '1'); $o.error = '' }
            }
        } catch { }
    }
    return $o
}

function Get-PimAccessGrantMigrationPhase {
    <#
      PURE. Which source decides a Manager role (DATA-IN-SQL-1 "switch only after proven"), from the copy's own record
      (pim.Settings 'AccessGrantMigration'; -Raw as stored: text, a parsed object or $null) AND from the access table itself
      (-CopyWritten: the answer of Test-PimAccessGrantCopyWritten, @{ ok; written }). Returns @{ phase; reason }:
        'table'       the copy was in step once (state done, or everInStep), OR the access table holds -- now or in its
                      history -- a row the copy wrote -> pim.AccessGrant ALONE decides, for good. The table decides whatever
                      the record says: the web role may write pim.Settings, so a record that was removed or reset never
                      reopens the old access list once the copy has run.
        'transition'  no record yet, or a record that never reached done, AND no row the copy wrote (checked) -> the old access
                      list still applies beside the table (the first roll to this release is made by the previous updater,
                      which has no copy step)
        'unreadable'  the record could not be read (-ReadFailed) or is not a record, or the table could not be checked for the
                      copy's rows (-CopyWritten missing or not ok) -> no grant at all (fail closed)
      tableAbsent = $true (transition only): the table is proven not to exist yet, so a failed read of a grant means "nobody in it".
    #>
    param([AllowNull()][object]$Raw, [bool]$ReadFailed = $false, [AllowNull()][object]$CopyWritten = $null)
    $bad = @{ phase = 'unreadable'; reason = 'the access copy record is not readable' }
    if ($ReadFailed) { return @{ phase = 'unreadable'; reason = 'the access copy record could not be read' } }
    $reason = 'no access copy recorded yet'
    if (-not ($null -eq $Raw -or ($Raw -is [string] -and -not "$Raw".Trim()))) {
        $v = $Raw
        if ($v -is [string]) { try { $v = $v | ConvertFrom-Json -ErrorAction Stop } catch { return $bad } }
        if ($null -eq $v -or $v -is [string] -or $v -is [array] -or $v -is [ValueType]) { return $bad }
        if ("$(Get-PimAccessGrantField $v 'state')" -ceq 'done' -or "$(Get-PimAccessGrantField $v 'everInStep')" -match '(?i)^true$') { return @{ phase = 'table'; reason = '' } }
        $reason = 'the access copy has not completed yet'
    }
    # the record does not say the copy was in step: the access table decides whether the copy has run (fail closed on a doubt)
    if ($null -eq $CopyWritten -or -not (Get-PimAccessGrantField $CopyWritten 'ok')) { return @{ phase = 'unreadable'; reason = 'the access table could not be checked for the rows the copy wrote' } }
    if (Get-PimAccessGrantField $CopyWritten 'written') { return @{ phase = 'table'; reason = 'the access table holds rows the copy wrote' } }
    return @{ phase = 'transition'; reason = $reason; tableAbsent = [bool](Get-PimAccessGrantField $CopyWritten 'absent') }
}

function Get-PimAccessGrantStorePhase {
    <#
      ACCESS-UPGRADE-GAP-1: the same decision for a process that is not the Manager (the engine's role lookup): the copy's record and,
      only when that does not already decide, the access table. Never throws. Returns Get-PimAccessGrantMigrationPhase's answer.
      -GetSetting { param($name) } and -Query are the seams.
    #>
    param([AllowEmptyString()][string]$ConnectionString = '', [scriptblock]$GetSetting = $null, [scriptblock]$Query = $null)
    $raw = $null; $failed = $false; $cs = $ConnectionString
    try {
        if ($GetSetting) { $raw = & $GetSetting (Get-PimAccessGrantMigrationSettingName) }
        elseif (-not "$cs".Trim() -or -not (Get-Command Get-PimSqlSettingRaw -ErrorAction SilentlyContinue)) { $failed = $true }
        else { $raw = Get-PimSqlSettingRaw -ConnectionString $cs -Name (Get-PimAccessGrantMigrationSettingName) }
    } catch { $failed = $true }
    $v = Get-PimAccessGrantMigrationPhase -Raw $raw -ReadFailed $failed -CopyWritten @{ ok = $true; written = $false }
    if ("$($v.phase)" -ne 'transition') { return $v }
    return (Get-PimAccessGrantMigrationPhase -Raw $raw -ReadFailed $failed -CopyWritten (Test-PimAccessGrantCopyWritten -ConnectionString $cs -Query $Query))
}

function Test-PimAccessRefusalFirstSetPending {
    <#
      PURE. ACCESS-UPGRADE-GAP-1: on an install that has just got the access table, the refusal of direct writes was never set yet, and
      the database job sets it for the FIRST time. That is no finding while all of this holds: the copy started less than a day ago
      (-MigrationRecord: pim.Settings 'AccessGrantMigration', its firstRunUtc) and that job's first start is still to come, just made
      or running (-DenyJob: Invoke-PimAccessGrantDenyJobStep's answer; state first | gated | running). Anything else, or a doubt = $false.
    #>
    param([AllowNull()][object]$MigrationRecord, [AllowNull()][object]$DenyJob, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        if ($null -eq $DenyJob -or "$(Get-PimAccessGrantField $DenyJob 'state')" -notin @('first', 'gated', 'running')) { return $false }
        $r = $MigrationRecord; if ($r -is [string]) { if (-not "$r".Trim()) { return $false }; $r = $r | ConvertFrom-Json }
        $t = ConvertTo-PimAccessGrantUtcText (Get-PimAccessGrantField $r 'firstRunUtc'); if (-not $t) { return $false }
        $age = $NowUtc.ToUniversalTime() - [datetimeoffset]::Parse($t, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime
        return [bool]($age.TotalHours -ge -1 -and $age.TotalHours -lt 24)
    } catch { return $false }
}

function Get-PimAccessGrantTransitionCounts {
    <#
      PURE. Persons per role as the OLD access list gives them (each object id once, through Resolve-PimAccessGrantTransitionRole), for
      the log line that shows the change-over: comparable with Get-PimAccessGrantCounts. Hosted. Returns @{ ok; Reader; Delegated;
      Admin; SuperAdmin; total; error }.
    #>
    param([AllowNull()][object]$ManagerAccess, [AllowNull()][object]$EsbBinding, [AllowNull()][object]$EabBinding,
          [AllowNull()][string[]]$SuperNames = @(), [AllowNull()][string[]]$AdminNames = @(), [AllowNull()][string[]]$DelegatedNames = @())
    $o = [ordered]@{ ok = $false; Reader = 0; Delegated = 0; Admin = 0; SuperAdmin = 0; total = 0; error = '' }
    try {
        $cand = [System.Collections.Generic.List[object]]::new()
        $ma = $ManagerAccess
        if ($ma -is [string]) { $ma = if ($ma.Trim()) { $ma | ConvertFrom-Json -ErrorAction Stop } else { $null }; if ($ma -is [string]) { $ma = $ma | ConvertFrom-Json -ErrorAction Stop } }
        if ($null -ne $ma) {
            $inner = Get-PimAccessGrantField $ma 'managerAccess'
            foreach ($x in @(if (-not ($ma -is [array]) -and $null -ne $inner) { $inner } else { $ma })) { if ($null -ne $x) { $cand.Add($x) } }
        }
        foreach ($bd in @($EsbBinding, $EabBinding)) { if ($null -ne $bd -and "$bd".Trim()) { foreach ($x in @(ConvertFrom-PimEsbStored -Stored $bd)) { if ($null -ne $x) { $cand.Add($x) } } } }
        $seen = @{}
        foreach ($x in $cand) {
            $oid = "$(Get-PimAccessGrantField $x 'objectId')".Trim().ToLowerInvariant()
            if (-not (Test-PimAccessGrantGuid $oid) -or $seen.ContainsKey($oid)) { continue }
            $r = Resolve-PimAccessGrantTransitionRole -ManagerAccess $ma -EsbBinding $EsbBinding -EabBinding $EabBinding -SuperNames $SuperNames -AdminNames $AdminNames -DelegatedNames $DelegatedNames `
                    -Identity "$(Get-PimAccessGrantField $x 'identity')" -ObjectId $oid -Hosted $true
            if (-not $r.ok) { $o.error = "$($r.error)"; return $o }
            if ($r.found) { $seen[$oid] = $true; $o["$($r.role)"]++; $o.total++ }
        }
        $o.ok = $true
    } catch { $o.error = "$((("$($_.Exception.Message)") -split "`n")[0])" }
    return $o
}

function Resolve-PimAccessGrantTransitionRole {
    <#
      PURE. THE TRANSITION ONLY (Get-PimAccessGrantMigrationPhase = 'transition'): the role the previous release gave this
      person from the OLD access list, the way it gave it:
        1. pim.Settings 'ManagerAccess' (-ManagerAccess: text, an object or $null). Hosted: an entry matches on the request's
           verified object id ONLY, never on the sign-in name. The local console: on its object id, else on the name. The
           first entry that matches decides; a name that matches an entry bound to another object is no match.
        2. Hosted only: a person named in the Manager's own app settings (-SuperNames, then -AdminNames, then -DelegatedNames: the
           names in PIM_SuperAdmins / PIM_Admins / PIM_DelegatedAdmins) whose name is BOUND in pim.Settings 'EnvSuperAdminBinding'
           (-EsbBinding) / 'EnvAdminBinding' (-EabBinding) to the request's own object id. All three together, as the previous
           release did: a name in the settings alone, or a binding alone, gives nothing.
      Returns @{ ok; found; role; via; error }. ok = $false: the old list could not be read (the caller denies).
    #>
    param([AllowNull()][object]$ManagerAccess, [AllowNull()][object]$EsbBinding, [AllowEmptyString()][string]$Identity = '',
          [AllowEmptyString()][string]$ObjectId = '', [bool]$Hosted = $true, [AllowNull()][object]$EabBinding = $null,
          [AllowNull()][string[]]$SuperNames = @(), [AllowNull()][string[]]$AdminNames = @(), [AllowNull()][string[]]$DelegatedNames = @())
    $who = "$Identity".Trim().ToLowerInvariant()
    $oid = if (Test-PimAccessGrantGuid $ObjectId) { "$ObjectId".Trim().ToLowerInvariant() } else { '' }
    $ma = $null
    if ($null -ne $ManagerAccess -and -not ($ManagerAccess -is [string])) { $ma = $ManagerAccess }
    elseif ("$ManagerAccess".Trim()) {
        try { $ma = "$ManagerAccess" | ConvertFrom-Json -ErrorAction Stop; if ($ma -is [string]) { $ma = "$ma" | ConvertFrom-Json -ErrorAction Stop } }
        catch { return @{ ok = $false; found = $false; role = ''; via = ''; error = 'the old access list is not valid JSON' } }
    }
    if ($null -ne $ma) {
        $inner = Get-PimAccessGrantField $ma 'managerAccess'
        $entries = @(@(if (-not ($ma -is [array]) -and $null -ne $inner) { $inner } else { $ma }) | Where-Object { $null -ne $_ })
        foreach ($e in $entries) {
            if (-not "$(Get-PimAccessGrantField $e 'identity')".Trim()) { continue }
            $mt = Test-PimManagerAccessEntryMatch -Entry $e -Identity $who -ObjectId $oid -RequireObjectId:$Hosted
            if (-not $mt.match) { continue }
            $r = "$(Get-PimAccessGrantField $e 'role')".Trim()
            if ($r -notin @('Reader', 'Admin', 'SuperAdmin', 'Delegated')) { $r = 'Reader' }
            return @{ ok = $true; found = $true; role = $r; via = "ManagerAccess ($($mt.via))"; error = '' }
        }
    }
    if ($Hosted -and $who -and $oid) {
        if (@($SuperNames) -contains $who -and (Test-PimEsbGrant -Binding $EsbBinding -Identity $who -ObjectId $oid).grant) {
            return @{ ok = $true; found = $true; role = 'SuperAdmin'; via = 'EnvSuperAdminBinding (objectId)'; error = '' }
        }
        foreach ($er in @(if (@($AdminNames) -contains $who) { 'Admin' }; if (@($DelegatedNames) -contains $who) { 'Delegated' })) {
            if ((Test-PimEsbGrant -Binding $EabBinding -Identity $who -ObjectId $oid).grant) { return @{ ok = $true; found = $true; role = $er; via = 'EnvAdminBinding (objectId)'; error = '' } }
        }
    }
    return @{ ok = $true; found = $false; role = ''; via = ''; error = '' }
}

function ConvertTo-PimAccessGrantUtcText {
    <#
      PURE. A time as read back from a JSON record -> 'yyyy-MM-ddTHH:mm:ssZ' ('' when it is no time). PowerShell 7's
      ConvertFrom-Json turns an ISO text into a [datetime] (whose plain text is culture-formatted), PowerShell 5.1 keeps the
      text -- both come back as the same ISO UTC text, so a record never degrades from run to run.
    #>
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    if ($Value -is [datetime]) {
        $d = if ($Value.Kind -eq [DateTimeKind]::Unspecified) { [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc) } else { $Value.ToUniversalTime() }
        return $d.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    }
    $s = "$Value".Trim(); if (-not $s) { return '' }
    $dto = [datetimeoffset]::MinValue
    if ([datetimeoffset]::TryParse($s, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$dto)) { return $dto.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    return ''
}

function Test-PimAccessGrantRowEnded {
    <#
      PURE. A row whose ValidTo has passed at -NowUtc (ended). ValidFrom is NOT looked at: the copy never writes a future
      ValidFrom, and the database's clock sets it -- a row just written must not look "not yet valid" to this run's clock.
    #>
    param([AllowNull()][object]$Row, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($null -eq $Row) { return $true }
    $vt = Get-PimAccessGrantField $Row 'ValidTo'
    return ($vt -is [datetime] -and [datetime]::SpecifyKind($vt, [DateTimeKind]::Utc) -le $NowUtc)
}

function Register-PimAccessCopyReport {
    <#
      ACCESS-COPY-WARN-REPORT-1: the copy of who may use PIM Manager into the access table did not complete -> ONE warning a day for
      the heartbeat, through the updater's own register-once run report (Register-PimTrustStaleReport, PIM-JobLanes.ps1; the
      engine's uplink sends it to Invardia). Never a mail to the customer. -Overdue = not completed for more than a day: its own
      part, so support sees it. NEVER throws. Returns @{ done; reason }: done = registered now or already today; not done (the
      database cannot be reached) = the caller tries again later in the run. Seams: -GetSetting / -SetSetting.
    #>
    param([AllowEmptyString()][string]$ConnectionString = '', [bool]$Overdue = $false, [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$GetSetting = $null, [scriptblock]$SetSetting = $null)
    try {
        if (-not (Get-Command Register-PimTrustStaleReport -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ done = $false; reason = 'the run report is not loaded' } }
        $csR = $ConnectionString
        if (-not $GetSetting -and -not "$csR".Trim()) { return [pscustomobject]@{ done = $false; reason = 'not yet, no database connection' } }
        if (-not $GetSetting) { $GetSetting = { param($n) Get-PimSqlSettingRaw -ConnectionString $csR -Name $n } }
        if (-not $SetSetting) { $SetSetting = { param($n, $v) Set-PimSqlSetting -ConnectionString $csR -Name $n -ValueJson (ConvertTo-Json -InputObject $v -Depth 6 -Compress) } }
        $day = $NowUtc.ToUniversalTime().ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
        $part = $(if ($Overdue) { 'access-copy.over-a-day' } else { 'access-copy' })
        $r = Register-PimTrustStaleReport -Job 'pim-update' -Part $part -Code 'UPDATE-ACCESS-COPY-FAILED' -SinceUtc $day -NowUtc $NowUtc -GetSetting $GetSetting -SetSetting $SetSetting
        return [pscustomobject]@{ done = [bool]($r.registered -or "$($r.reason)" -eq 'already registered'); reason = "$(if ($r.registered) { 'registered' } else { $r.reason })" }
    } catch { return [pscustomobject]@{ done = $false; reason = "$((("$($_.Exception.Message)") -split "`n")[0])" } }
}

function Get-PimAccessRefusalUnreadLimit { <# PURE. LITERAL. Update runs in a row that could not read the refusal before it is a defect. #> return 3 }

function Get-PimAccessRefusalSetupFact {
    <#
      PURE. SCHEMA-OWNER-1. The run record's fact (UpdateState.setupFacts) from Test-PimAccessGrantDenyInForce, from the FIRST run on:
      dbCheck3 = ok | missing | unknown, dbCheck3Detail (neutral: a customer reads it), dbCheck3Utc. Read by the setup step
      sql-least-privilege and by the heartbeat's SqlAccess: while it is not ok, neither says "done".
    #>
    # -Check: Invoke-PimSqlStoreCheck of the same run (the triggers, the texts, the history, the owners): found = missing; not everything
    # seen, or no answer = unknown.
    param([AllowNull()]$Result, [datetime]$NowUtc = ([datetime]::UtcNow), [AllowNull()]$Check = $null)
    $st = if ($null -eq $Result) { 'unknown' } elseif ([bool]$Result.ok) { 'ok' } elseif ("$($Result.answer)" -eq 'allowed') { 'missing' } else { 'unknown' }
    # somebody who can still get past the refusal (user / right) = missing, also when not everything could be read
    if ($null -ne $Check) { if ("$($Check.state)" -eq 'found' -or "$($Check.problems)" -match '(^|; )(user|right): ') { $st = 'missing' } elseif ("$($Check.state)" -ne 'ok' -and $st -eq 'ok') { $st = 'unknown' } }
    $dt = switch ($st) { 'ok' { 'database check 3: ok' } 'missing' { 'database check 3: a step of the database upkeep is not finished yet; PIM Manager tries it again by itself' } default { 'database check 3: not confirmed, the next update run reads it again' } }
    return [ordered]@{ dbCheck3 = $st; dbCheck3Detail = $dt; dbCheck3Utc = $NowUtc.ToUniversalTime().ToString('o') }
}

function Update-PimAccessRefusalUnreadRuns {
    <#
      How many update runs IN A ROW could not read the refusal (this one included). Kept as one entry of the run report's own state
      (pim.Settings 'UplinkStallReports'): marked sent, so it is never sent itself and is kept as long as the other entries
      (60 days). -Answer unread = one more, counted once per -RunId; any other answer = the entry goes, 0. THROWS when the store
      cannot be read or written (the caller answers for it). Returns the count.
      -Owner: the other count, kept the same way (SCHEMA-OWNER-1): the runs in a row that found PIM's schema not owned by dbo (-Answer owner).
    #>
    param([string]$Answer, [AllowEmptyString()][string]$RunId = '', [datetime]$NowUtc = [datetime]::UtcNow, [Parameter(Mandatory)][scriptblock]$GetSetting, [Parameter(Mandatory)][scriptblock]$SetSetting, [switch]$Owner)
    $id = 'pim-update|access-refusal|unread-runs'; $counts = 'unread'; $step = 'access-refusal.unread-runs'; $cls = 'update-access-refusal-unread'
    if ($Owner) { $id = 'pim-update|database-owner|runs'; $counts = 'owner'; $step = 'database-owner.runs'; $cls = 'update-database-step-pending' }
    $name = Get-PimStallReportSettingName
    $st = & $GetSetting $name
    if ($st -is [string]) { $st = $(if ("$st".Trim()) { $st | ConvertFrom-Json } else { $null }) }
    $map = [ordered]@{}
    if ($st -is [System.Collections.IDictionary]) { foreach ($k in @($st.Keys)) { $map["$k"] = $st[$k] } }
    elseif ($null -ne $st) { foreach ($p in @($st.PSObject.Properties)) { $map["$($p.Name)"] = $p.Value } }
    $cur = $null; if ($map.Contains($id)) { $cur = $map[$id] }
    if ($Answer -ne $counts) {
        if ($null -ne $cur) { $map.Remove($id); [void](& $SetSetting $name ([pscustomobject]$map)) }
        return 0
    }
    $n = 0; if ($null -ne $cur) { [void][int]::TryParse("$(Get-PimAccessGrantField $cur 'runs')", [ref]$n) }
    if ($n -gt 0 -and $RunId -and "$(Get-PimAccessGrantField $cur 'lastRun')" -eq $RunId) { return $n }
    $n++; $at = $NowUtc.ToUniversalTime().ToString('o')
    $map[$id] = [pscustomobject][ordered]@{ id = $id; job = 'pim-update'; jobName = 'pim-update'; step = $step; trigger = 'source-stale'
        errorClass = $cls; minutes = 0; sinceUtc = ''; registeredUtc = $at; sentUtc = $at; runs = $n; lastRun = $RunId }
    [void](& $SetSetting $name ([pscustomobject]$map))
    return $n
}

function Register-PimAccessRefusalReport {
    <#
      ACCESS-ROLL-STUCK-1 (Invardia's ruling): the refusal of direct writes to the access table is not proven and the update goes on ->
      ONE report a day for the heartbeat while it lasts, on the same register-once channel as Register-PimAccessCopyReport:
        -Answer allowed = UPDATE-ACCESS-REFUSAL-MISSING, sent with one defect item (Reports[]; support acts)
        -Answer refused = nothing; any other answer = UPDATE-ACCESS-REFUSAL-UNREAD without an item. From the third update run in
          a row that could not read it (Update-PimAccessRefusalUnreadRuns): the part access-refusal.unread-3, WITH a defect item
        -Answer owner (SCHEMA-OWNER-1) = PIM's schema does not belong to dbo yet: nothing on update runs 1 and 2, from the third in a row
          UPDATE-DATABASE-STEP-PENDING, with a defect item. Never together with one of the two above.
        -Answer changed = the database's own protection is not as PIM made it (Invoke-PimSqlStoreCheck: a trigger, a text, a history, a user
          or a right that gets past the refusal), now or before this run put it right: from the FIRST run, once a day, its own part
          (database-check.found), the same code. Counts nothing.
        -Answer look = the look of the database job (DATABASE-LOOK-1) found something PIM did not make and steps wait for it: once a day, the same code, its own part, with
          -Counts in it and nothing else (database-look.m1.r0.d0.t0.s0.n0.p0; no counts = database-look.unread). Counts nothing.
        -Answer waits = refused, but that check could not read everything (the rights the database job reads, too): counted as unread, nothing
          on runs 1 and 2, from the third in a row the part access-refusal.unread-3.
      All are warnings, never a failed update run (Invardia's ruling). Each has its own part, so a report earlier the same day never
      hides another one. -RunId: the update run (a second check in one run is not counted again).
      Never a mail to the customer. NEVER throws. Returns @{ done; reason }: not done (the database cannot be reached) = the
      caller tries again later in the run. Seams: -GetSetting / -SetSetting.
    #>
    param([AllowEmptyString()][string]$ConnectionString = '', [AllowEmptyString()][string]$Answer = 'unread', [AllowEmptyString()][string]$RunId = '', [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$GetSetting = $null, [scriptblock]$SetSetting = $null, [AllowNull()][System.Collections.IDictionary]$Counts = $null)
    try {
        $waits = ($Answer -eq 'waits')
        if ($Answer -notin @('refused', 'allowed', 'owner', 'changed', 'look')) { $Answer = 'unread' }
        if (-not (Get-Command Register-PimTrustStaleReport -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ done = $false; reason = 'the run report is not loaded' } }
        $csR = $ConnectionString
        if (-not $GetSetting -and -not "$csR".Trim()) { return [pscustomobject]@{ done = $false; reason = 'not yet, no database connection' } }
        if (-not $GetSetting) { $GetSetting = { param($n) Get-PimSqlSettingRaw -ConnectionString $csR -Name $n } }
        if (-not $SetSetting) { $SetSetting = { param($n, $v) Set-PimSqlSetting -ConnectionString $csR -Name $n -ValueJson (ConvertTo-Json -InputObject $v -Depth 6 -Compress) } }
        $day = $NowUtc.ToUniversalTime().ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
        if ($Answer -in 'changed', 'look') {
            $part = 'database-check.found'
            if ($Answer -eq 'look') {
                $part = 'database-look.unread'
                if ($Counts -and @($Counts.Values | Where-Object { [int]$_ -gt 0 }).Count) { $part = 'database-look.' + (@(foreach ($x in @('m', 'strongOther'), @('r', 'rightOther'), @('d', 'dbTriggers'), @('t', 'tableTriggersOther'), @('s', 'signedOther'), @('n', 'numbered'), @('p', 'ownOther')) { "$($x[0])$([math]::Min(9999, [int]$Counts[$x[1]]))" }) -join '.') }
            }
            $r = Register-PimTrustStaleReport -Job 'pim-update' -Part $part -Code 'UPDATE-DATABASE-STEP-PENDING' -SinceUtc $day -NowUtc $NowUtc -GetSetting $GetSetting -SetSetting $SetSetting
            return [pscustomobject]@{ done = [bool]($r.registered -or "$($r.reason)" -eq 'already registered'); reason = "$(if ($r.registered) { 'registered' } else { $r.reason })" }
        }
        $unreadRuns = Update-PimAccessRefusalUnreadRuns -Answer $Answer -RunId $RunId -NowUtc $NowUtc -GetSetting $GetSetting -SetSetting $SetSetting
        $ownerRuns = Update-PimAccessRefusalUnreadRuns -Owner -Answer $Answer -RunId $RunId -NowUtc $NowUtc -GetSetting $GetSetting -SetSetting $SetSetting
        if ($Answer -eq 'owner' -and $ownerRuns -lt (Get-PimAccessRefusalUnreadLimit)) { return [pscustomobject]@{ done = $true; reason = "nothing to report yet (update run $ownerRuns in a row)" } }
        if ($Answer -eq 'refused') { return [pscustomobject]@{ done = $true; reason = 'nothing to report' } }
        if ($waits -and $unreadRuns -lt (Get-PimAccessRefusalUnreadLimit)) { return [pscustomobject]@{ done = $true; reason = "nothing to report yet (update run $unreadRuns in a row)" } }
        $seam = @{ SinceUtc = $day; NowUtc = $NowUtc; GetSetting = $GetSetting; SetSetting = $SetSetting }
        if ($Answer -eq 'owner') { $r = Register-PimTrustStaleReport -Job 'pim-update' -Part 'database-owner.open' -Code 'UPDATE-DATABASE-STEP-PENDING' @seam }
        elseif ($Answer -eq 'allowed') { $r = Register-PimTrustStaleReport -Job 'pim-update' -Part 'access-refusal.missing' -Code 'UPDATE-ACCESS-REFUSAL-MISSING' @seam }
        elseif ($unreadRuns -ge (Get-PimAccessRefusalUnreadLimit)) { $r = Register-PimTrustStaleReport -Job 'pim-update' -Part 'access-refusal.unread-3' -Code 'UPDATE-ACCESS-REFUSAL-UNREAD' @seam }
        else { $r = Register-PimTrustStaleReport -Job 'pim-update' -Part 'access-refusal.unread' -Code 'UPDATE-ACCESS-REFUSAL-UNREAD' @seam }
        return [pscustomobject]@{ done = [bool]($r.registered -or "$($r.reason)" -eq 'already registered'); reason = "$(if ($r.registered) { 'registered' } else { $r.reason })" }
    } catch { return [pscustomobject]@{ done = $false; reason = "$((("$($_.Exception.Message)") -split "`n")[0])" } }
}

function Invoke-PimAccessGrantMigration {
    <#
      THE UPDATER'S STEP (update-job-entry.ps1 step 0-ag: before the Manager roll, on a run that rolls nothing, and in the
      converge). A MIRROR of its own rows, re-synced on EVERY run. Until the table was in step ONCE, it copies everything
      (the Manager does not roll before: ok = $false). From then on the Manager reads ONLY the table, so the old list may
      only LOWER or END the copy's own rows: a person missing from the table, an ended row or a higher role is WITHHELD
      (counted notAdded / notRaised, said, not compared) -- a grant removed or lowered in the Manager never comes back
      from the old list or the environment. Each run:
        1. Reads pim.Settings 'ManagerAccess' and the binding records EnvSuperAdminBinding / EnvAdminBinding (+ the Manager's
           PIM_SuperAdmins / PIM_Admins / PIM_DelegatedAdmins names, -SuperNames / -AdminNames / -DelegatedNames: a binding counts only
           for a name that still stands there), and the table. Those names not known (-AdminNamesKnown $false) and never in step = the
           copy WAITS as a whole: nothing written, the old list still decides (Invardia's ruling 2026-12-24).
        2. Binds every ManagerAccess entry WITHOUT an object id by the binder's lookup (Resolve-PimAccessGrantBindAnswer).
        3. INSERTS a missing grant and UPDATES a changed one through the procedure ('set', GrantedBy 'migration'; audited by
           it); a grant that is already the same is not written (no round trip). Before the first time in step, an ENDED row
           of a person who is back in the old list is made active again ('set' clears ValidTo); after it, never.
        4. A grant the copy wrote (GrantedBy 'migration') whose person is no longer in the old list is ENDED (ValidTo = now,
           through -EndGrant: the procedure's 'change'), NEVER deleted -- the temporal history keeps every version. Held, not
           ended, when this run cannot know: the person's directory lookup failed (-> ok, held), or the Manager's admin names
           could not be read (-AdminNamesKnown $false: rows that came from one of the three settings, or whose person is bound in
           one, are held as they are: not ended and not lowered).
        5. A row the copy did NOT write (another GrantedBy) is never changed or ended by it: counted as kept. One exception: a person
           lowered or removed while an earlier version ran (ACCESS-ROLLBACK-1).
        6. Reads the table back (paged) and compares row by row: ZERO differences (nothing missing, no other role, nothing
           left active that should have ended), or the run is NOT in step.
        7. Records pim.Settings 'AccessGrantMigration' { v; state = done | failed; atUtc (first time in step); lastSyncUtc;
           everInStep; counts; differences } (times ISO UTC: ConvertTo-PimAccessGrantUtcText) and reads it back.
      ok = in step this run, OR in step before (everInStep): ok=$false = the Manager must NOT roll (its people would lose
      access). A later run that is not in step is said and recorded 'failed', but never holds a roll again.
      THE RECORD IS NOT TRUSTED ALONE (3.1.107 review round 2): the web role may write pim.Settings, but not the access table
      or its history. When the record does not say the copy was in step but the table holds -- now or in its history
      (-ReadCopyWritten: Test-PimAccessGrantCopyWritten) -- a row the copy wrote, the copy had run and its record is missing (a
      stop before it was written) or was changed: the run changes NO grant (never a first copy over an existing copy) and only
      puts the record back as "was in step once" (everInStep), so the next run is an ordinary one that can only lower or end.
      ok = $true there: the table decides (the Manager reads the same proof), so a changed record never holds a roll. A check
      that cannot be made stops the run as well (ok = $false before the copy was in step). A first copy that wrote rows records
      everInStep (the table decides from that moment on, Get-PimAccessGrantMigrationPhase), so the next run only lowers or
      ends. The record keeps the time of the first run that reached it (firstRunUtc); a run that is still not in step more than
      a day after it says so once in its lines and in warning (no alert, no block). pim.Settings
      'ManagerAccess' follows the table on every run in step (ACCESS-ROLLBACK-1, Get-PimAccessGrantOldListUpdate) and the PIM_* env
      names are LEFT in place: a rollback to a release that reads them gives everybody the role of the table. What such a release
      lowered or removed there is taken over by the next run (listSeen, Get-PimAccessGrantLoweredSince).
      Seams: -GetSetting param($n) -> raw text; -SetSetting param($n, $json); -Graph; -SetGrant param($grant) -> Set-PimAccessGrant
      result; -EndGrant param($grant + validTo) -> Set-PimAccessGrant result (absent = nothing is ended, said); -ReadGrants { }
      -> @{ ok; rows; error } (every row, ended ones too);
      -SetFirst param($grants) -> @{ ok; written; error }: the rows of a copy that was never in step, all or none
      (Set-PimAccessGrantsTogether; absent = one by one through -SetGrant);
      -ReadCopyWritten { } -> @{ ok; written; error } (Test-PimAccessGrantCopyWritten; absent = the current rows only);
      -MarkCopied { } -> @{ ok; error } (Set-PimAccessGrantCopyProof): called when the run is in step but the table and its history
      hold no row of the copy; not proven afterwards = the run is not in step (COPY-PROOF-1).
      NO MAIL (owner 2026-12-23: "Not relevant to send to customer"): the copy needs no action, so it raises no alert and
      queues no notify request; its result is the run's own lines (the update log / support details) only. -Alert is still
      accepted (an older updater passes it) but IGNORED: it is never called.
      Never throws. Returns @{ ok; done; state; counts; lines; warning }.
    #>
    param([Parameter(Mandatory)][scriptblock]$GetSetting, [Parameter(Mandatory)][scriptblock]$SetSetting, [Parameter(Mandatory)][scriptblock]$Graph,
          [Parameter(Mandatory)][scriptblock]$SetGrant, [Parameter(Mandatory)][scriptblock]$ReadGrants, [scriptblock]$EndGrant = $null, [scriptblock]$SetFirst = $null,
          # kept only so an older updater that passes it does not fail; ignored - the copy sends no mail (owner 2026-12-23)
          [scriptblock]$Alert = $null,
          [scriptblock]$ReadCopyWritten = $null, [scriptblock]$MarkCopied = $null, [AllowEmptyString()][string]$TenantId = '', [string[]]$AdminNames = @(), [string[]]$DelegatedNames = @(), [bool]$AdminNamesKnown = $true,
          [string[]]$SuperNames = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    $o = @{ ok = $false; done = $false; state = ''; counts = $null; lines = ([System.Collections.Generic.List[string]]::new()); warning = '' }
    $say = { param($t) $o.lines.Add("$t") | Out-Null }
    # the copy had run, but its record is missing or was changed: no grant is touched, the record is put back; the table decides
    $stopped = @{ v = $false }
    $stopChanged = {
        $o.state = 'failed'; $o.ok = $true; $o.done = $false; $stopped.v = $true
        & $say "Manager access: the copy had run before, but its own record is missing or was changed (the access table holds rows the copy wrote, but the record does not say the copy was in step) -- no grant was changed; the access table decides who may use PIM Manager"
        $st = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        $sf = ConvertTo-PimAccessGrantUtcText (Get-PimAccessGrantField $prev 'firstRunUtc'); if (-not $sf) { $sf = $st }
        try {
            & $SetSetting $recName (ConvertTo-Json -Depth 4 -Compress -InputObject ([ordered]@{ v = 1; state = 'failed'; lastSyncUtc = $st; firstRunUtc = $sf; everInStep = $true; tenantId = "$TenantId".Trim().ToLowerInvariant()
                                          note = 'the record was missing or changed after the copy had run: put back; the access table decides, the next run compares again' }))
            & $say 'Manager access: the record was put back; the next run compares again'
        } catch { & $say "Manager access: the record could not be put back ($((("$($_.Exception.Message)") -split "`n")[0])); the next run tries again" }
    }
    $prev = $null
    $recName = Get-PimAccessGrantMigrationSettingName
    $mine = Get-PimAccessGrantMirrorGrantedBy
    $keyOf = { param($r) "$(Get-PimAccessGrantField $r 'PrincipalTenantId')|$(Get-PimAccessGrantField $r 'PrincipalObjectId')".ToLowerInvariant() }
    $wasEverDone = $false
    $notYet = ' -- the old access list decides until it is; the next run tries again'
    try {
        # The copy's own record. "No record" (nothing stored) is a genuine first copy only while the access table holds no row
        # the copy wrote, now or in its history (checked below). A record that cannot be READ, or that is
        # not a record (not JSON, not an object), is NOT "never in step": this run stops here -- nothing is written, the record
        # is not rewritten, and ok stays $false (the Manager does not roll on a doubt; a later run reads it again).
        $pr = $null
        try { $pr = & $GetSetting $recName }
        catch { $o.state = 'failed'; & $say "Manager access NOT copied: the copy's own record could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) -- nothing was written; the next run tries again"; return $o }
        if ($null -ne $pr -and -not ($pr -is [string])) { $prev = $pr }
        elseif ("$pr".Trim()) {
            try { $prev = "$pr" | ConvertFrom-Json -ErrorAction Stop } catch { $prev = $null }
            if ($null -eq $prev -or $prev -is [string] -or $prev -is [array] -or $prev -is [ValueType]) {
                $o.state = 'failed'; & $say "Manager access NOT copied: the copy's own record is not readable (not a record) -- nothing was written and the record was left as it is; the next run tries again"; return $o
            }
        }
        $wasDone = [bool]($prev -and "$(Get-PimAccessGrantField $prev 'state')" -ceq 'done')
        # in step ONCE (this run or before) = the Manager reads the table: from then on the copy never adds, raises or re-activates
        $wasEverDone = [bool]($wasDone -or ($prev -and "$(Get-PimAccessGrantField $prev 'everInStep')" -match '(?i)^true$'))
        if ($wasEverDone) { $notYet = ' -- the table was in step before and decides; the next run tries again' }
        $o.ok = $wasEverDone
        if (-not $wasEverDone) {
            # the record does not say the copy was in step: the access table (now + its history, out of the web role's reach)
            # tells whether the copy has run. A row the copy wrote = the record was changed or removed -> stop.
            $cw = @{ ok = $true; written = $false; error = '' }
            if ($ReadCopyWritten) { try { $cw = & $ReadCopyWritten } catch { $cw = @{ ok = $false; written = $false; error = "$((("$($_.Exception.Message)") -split "`n")[0])" } } }
            if (-not $cw -or -not (Get-PimAccessGrantField $cw 'ok')) {
                $o.state = 'failed'
                & $say "Manager access NOT copied: the access table could not be checked for rows the copy wrote ($(if ($cw) { Get-PimAccessGrantField $cw 'error' } else { 'no answer' })) -- nothing was written; the next run tries again"
                return $o
            }
            if (Get-PimAccessGrantField $cw 'written') { & $stopChanged; return $o }
        }
        if (-not (Test-PimAccessGrantGuid $TenantId)) { $o.state = 'failed'; & $say "Manager access NOT copied: the install's tenant id is not known to this run$notYet"; return $o }
        if (-not $AdminNamesKnown -and -not $wasEverDone) {
            # who the three settings name is not known: a copy now would leave out people who have a role. Nothing is guessed.
            $wt = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
            $wf = ConvertTo-PimAccessGrantUtcText (Get-PimAccessGrantField $prev 'firstRunUtc'); if (-not $wf) { $wf = $wt }
            & $SetSetting $recName (ConvertTo-Json -Depth 4 -Compress -InputObject ([ordered]@{ v = 1; state = 'failed'; lastSyncUtc = $wt; firstRunUtc = $wf; everInStep = $false; tenantId = "$TenantId".Trim().ToLowerInvariant()
                                          note = 'waits: the people named in the settings of the Manager app could not be read; the old access list decides' }))
            $o.state = 'failed'; & $say "Manager access NOT copied: the people named in the Manager's own settings could not be read -- nothing was written and the old access list still decides$notYet"
            return $o
        }
        $maRaw = & $GetSetting 'ManagerAccess'
        $ma = @(); $v = $null
        if ("$maRaw".Trim()) {
            $v = "$maRaw" | ConvertFrom-Json -ErrorAction Stop
            if ($v -is [string]) { $v = "$v" | ConvertFrom-Json -ErrorAction Stop }
            $ma = @(if ($null -ne $v -and -not ($v -is [array]) -and $v.PSObject.Properties['managerAccess']) { $v.managerAccess } else { $v }) | Where-Object { $_ }
        }
        $esb = @(ConvertFrom-PimEsbStored -Stored (& $GetSetting (Get-PimEsbSettingName)))
        $eab = @(ConvertFrom-PimEsbStored -Stored (& $GetSetting (Get-PimEabSettingName)))
        # 1b. the table as it is now (every row, ended ones too): what the copy owns, what to leave alone
        $cur = & $ReadGrants
        if (-not $cur -or -not $cur.ok) { $o.state = 'failed'; & $say "Manager access NOT copied: the access table could not be read ($(if ($cur) { $cur.error } else { 'no answer' }))$notYet"; return $o }
        $curByKey = @{}
        foreach ($r in @($cur.rows | Where-Object { $_ })) { $curByKey[(& $keyOf $r)] = $r }
        if (-not $wasEverDone -and @($cur.rows | Where-Object { $_ -and "$(Get-PimAccessGrantField $_ 'GrantedBy')" -ceq $mine }).Count) { & $stopChanged; return $o }
        # 2. bind the unbound ManagerAccess entries (the binder's lookup; one read per name). A lookup that FAILED (not "nobody")
        #    holds that person's row as it is: this run cannot tell whether they are still in the list.
        $bound = @{}; $unbound = 0; $heldNames = [System.Collections.Generic.List[string]]::new()
        foreach ($e in $ma) {
            $id = "$(Get-PimAccessGrantField $e 'identity')".Trim(); if (-not $id) { continue }
            if (Test-PimAccessGrantGuid "$(Get-PimAccessGrantField $e 'objectId')") { continue }
            $unbound++
            $a = Resolve-PimAccessGrantBindAnswer -Graph $Graph -Name $id
            if ($a.ok) { $bound[$id.ToLowerInvariant()] = "$($a.objectId)" }
            elseif ("$($a.code)" -ceq 'lookup-failed') { $heldNames.Add($id.ToLowerInvariant()) }
        }
        $plan = Get-PimAccessGrantMigrationPlan -ManagerAccess $ma -Bound $bound -EsbEntries $esb -EabEntries $eab -SuperNames $SuperNames -AdminNames $AdminNames -DelegatedNames $DelegatedNames -TenantId $TenantId
        if (-not $wasEverDone) { foreach ($lo in @($plan.leftOut | Select-Object -First 20)) { & $say "Manager access: old list, $lo" } }   # once, for the first copy
        # the settings could not be read (only in step from here on): a row that came from them, or of a person bound in them, stays as it is
        $envOids = @{}; foreach ($be in @(@($esb) + @($eab))) { if ("$(Get-PimAccessGrantField $be 'state')" -ceq 'bound') { $envOids["$(Get-PimAccessGrantField $be 'objectId')".Trim().ToLowerInvariant()] = $true } }
        $envHeld = { param($hr) [bool](-not $AdminNamesKnown -and $hr -and ("$(Get-PimAccessGrantField $hr 'Reason')" -match 'from env(SuperAdmins|Admins|Delegated)$' -or $envOids.ContainsKey("$(Get-PimAccessGrantField $hr 'PrincipalObjectId')".ToLowerInvariant()))) }
        & $say ("Manager access: {0} grant(s) in the old list ({1} from ManagerAccess, {2} bound this run of {3} unbound; {4} SuperAdmin / {5} Admin / {6} Delegated from the bound Manager settings); {7} entr(y/ies) did not resolve to one person (they have no access in the old list either)" -f `
            @($plan.grants).Count, $plan.bySource.managerAccess, $bound.Count, $unbound, $plan.bySource.envSuperAdmins, $plan.bySource.envAdmins, $plan.bySource.envDelegated, @($plan.unresolved).Count)
        $planKeys = @{}; foreach ($g in @($plan.grants)) { $planKeys["$($g.tenantId)|$($g.objectId)".ToLowerInvariant()] = $true }
        # 2b. ACCESS-ROLLBACK-1: lowered or removed in the old list since this step last left it = while an earlier version ran: it counts,
        #     whoever wrote the row. Never when the names in the settings are not known, or somebody in the list could not be looked up.
        $since = @{ keys = @{}; held = $false }
        if ($wasEverDone -and $AdminNamesKnown -and -not $heldNames.Count) { $since = Get-PimAccessGrantLoweredSince -Seen (Get-PimAccessGrantField $prev 'listSeen') -Grants @($plan.grants) -Entries @($ma).Count -TenantId "$TenantId".Trim().ToLowerInvariant() }
        if ($since.held) { & $say 'Manager access: WARNING the old access list is empty although people were in it -- nobody was lowered or ended because of it' }
        if ($since.keys.Count) { & $say "Manager access: $($since.keys.Count) person(s) were lowered or removed while an earlier version of PIM Manager ran -- the access table follows" }
        # 3. insert the missing, update the changed (set = add or change); a grant already the same is not written.
        #    Once the table was in step (the Manager reads it), the old list may only LOWER or END the copy's own rows: a person
        #    missing from the table (perhaps removed in the Manager, whose removal deletes the row), an ended row, or a higher role
        #    is WITHHELD -- never granted from the old list or the environment again (fail closed). Said, counted, not compared.
        $held = 0; $heldKeys = @{}
        $written = 0; $failed = 0; $kept = 0; $keptKeys = @{}; $notAdded = 0; $notRaised = 0; $withheldKeys = @{}
        $firstRows = [System.Collections.Generic.List[object]]::new()   # a copy never in step: its rows go in together, all or none
        foreach ($g in @($plan.grants)) {
            $k = "$($g.tenantId)|$($g.objectId)".ToLowerInvariant()
            $row = $curByKey[$k]
            if ($row -and "$(Get-PimAccessGrantField $row 'GrantedBy')" -cne $mine -and -not $since.keys.ContainsKey($k)) { $kept++; $keptKeys[$k] = $true; continue }   # not the copy's row: left alone
            $rowEnded = (-not $row) -or (Test-PimAccessGrantRowEnded -Row $row -NowUtc $NowUtc)
            if ($wasEverDone -and $rowEnded) { $notAdded++; $withheldKeys[$k] = $true; continue }
            if ($wasEverDone -and (Get-PimAccessGrantRoleRank "$($g.role)") -gt (Get-PimAccessGrantRoleRank "$(Get-PimAccessGrantField $row 'Role')")) { $notRaised++; $withheldKeys[$k] = $true; continue }
            if (-not $rowEnded -and "$(Get-PimAccessGrantField $row 'Role')" -ceq "$($g.role)" -and
                "$(Get-PimAccessGrantField $row 'DisplayName')" -ceq "$($g.displayName)") { continue }
            if (& $envHeld $row) { $held++; $heldKeys[$k] = $true; continue }
            if ($SetFirst -and -not $wasEverDone) { $firstRows.Add($g); continue }
            $r = & $SetGrant $g
            if ($r -and $r.ok) { if ("$($r.action)" -in @('added', 'changed')) { $written++ } }
            else { $failed++; & $say "Manager access: one grant ($($g.objectId), $($g.role)) was NOT written: $(if ($r) { $r.error } else { 'no answer' })" }
        }
        if ($firstRows.Count) {
            $r = & $SetFirst $firstRows.ToArray()
            if ($r -and $r.ok) { $written += [int]$r.written }
            else { $failed += $firstRows.Count; & $say "Manager access: none of the $($firstRows.Count) grant(s) was written, the old access list still applies: $(if ($r) { $r.error } else { 'no answer' })" }
        }
        # 4. end (never delete) the copy's rows whose person left the old list -- after every add, so a swap never passes
        #    through "no SuperAdmin"
        $ended = 0; $endFailed = 0; $emptyHeld = 0
        foreach ($k in @($curByKey.Keys)) {
            $row = $curByKey[$k]
            if ($planKeys.ContainsKey($k)) { continue }
            if ("$(Get-PimAccessGrantField $row 'GrantedBy')" -cne $mine -and -not $since.keys.ContainsKey($k)) { continue }
            if (Test-PimAccessGrantRowEnded -Row $row -NowUtc $NowUtc) { continue }
            $nm = "$(Get-PimAccessGrantField $row 'DisplayName')".Trim().ToLowerInvariant()
            if (($nm -and $heldNames.Contains($nm)) -or (& $envHeld $row)) { $held++; $heldKeys[$k] = $true; continue }
            # EVERY-RIGHT-GOES-1: an old list without anybody in it is not an order to take everybody out (somebody from the settings is not in that list)
            if (@($ma).Count -lt 1 -and "$(Get-PimAccessGrantField $row 'Reason')" -notmatch 'from env(SuperAdmins|Admins|Delegated)$') { $emptyHeld++; $heldKeys[$k] = $true; continue }
            $eg = @{ objectId = "$(Get-PimAccessGrantField $row 'PrincipalObjectId')".ToLowerInvariant(); tenantId = "$(Get-PimAccessGrantField $row 'PrincipalTenantId')".ToLowerInvariant()
                     role = "$(Get-PimAccessGrantField $row 'Role')"; displayName = "$(Get-PimAccessGrantField $row 'DisplayName')"; validTo = $NowUtc; source = 'ended' }
            if (-not $EndGrant) { $endFailed++; & $say "Manager access: one grant ($($eg.objectId), $($eg.role)) is no longer in the old list but was NOT ended (no end writer in this run)"; continue }
            $r = & $EndGrant $eg
            if ($r -and $r.ok) { if ("$($r.action)" -in @('changed', 'removed')) { $ended++ } }
            else { $endFailed++; & $say "Manager access: one grant ($($eg.objectId), $($eg.role)) is no longer in the old list but was NOT ended: $(if ($r) { $r.error } else { 'no answer' })" }
        }
        if ($emptyHeld) { & $say "Manager access: WARNING the old access list is empty although $emptyHeld person(s) came from it -- nobody was ended because of it; a SuperAdmin takes somebody out in Settings > Manager access & roles" }
        if ($held) { & $say "Manager access: $held grant(s) held as they are this run (the directory lookup failed, or the Manager's admin names could not be read) -- the next run checks them again" }
        if ($kept) { & $say "Manager access: $kept grant(s) were not written by the copy and are left as they are" }
        if ($notAdded -or $notRaised) { & $say "Manager access: the access table decides who may use PIM Manager now -- $notAdded person(s) in the old list but not (or no longer) in the table were NOT added and $notRaised higher role(s) were NOT given from the old list; a SuperAdmin grants access in Settings > Manager access & roles" }
        # 5. read back + compare row by row (active rows only; rows the copy does not own, withheld and held rows are not compared)
        $rb = & $ReadGrants
        if (-not $rb -or -not $rb.ok) { $o.state = 'failed'; & $say "Manager access NOT in step: the access table could not be read back ($(if ($rb) { $rb.error } else { 'no answer' }))$notYet"; return $o }
        $active = @($rb.rows | Where-Object { $_ -and -not (Test-PimAccessGrantRowEnded -Row $_ -NowUtc $NowUtc) })
        $cmp = Compare-PimAccessGrantImport -Planned @($plan.grants | Where-Object { $pk = "$($_.tenantId)|$($_.objectId)".ToLowerInvariant(); -not $keptKeys.ContainsKey($pk) -and -not $withheldKeys.ContainsKey($pk) -and -not $heldKeys.ContainsKey($pk) }) -Rows $active
        $stale = @($active | Where-Object { "$(Get-PimAccessGrantField $_ 'GrantedBy')" -ceq $mine -and -not $planKeys.ContainsKey((& $keyOf $_)) -and -not $heldKeys.ContainsKey((& $keyOf $_)) })
        $diffs = @(@($cmp.differences) + @($stale | ForEach-Object { "still active, no longer in the old list: $(Get-PimAccessGrantField $_ 'PrincipalObjectId') ($(Get-PimAccessGrantField $_ 'Role'))" }))
        $counts = [ordered]@{ planned = @($plan.grants).Count; written = $written; failed = $failed; same = $cmp.same; missing = $cmp.missing; differ = $cmp.differ; extra = $cmp.extra
                              ended = $ended; endFailed = $endFailed; stale = $stale.Count; held = $held; kept = $kept; notAdded = $notAdded; notRaised = $notRaised
                              unresolved = @($plan.unresolved).Count; fromManagerAccess = $plan.bySource.managerAccess; fromEnvSuperAdmins = $plan.bySource.envSuperAdmins
                              fromEnvAdmins = $plan.bySource.envAdmins; fromEnvDelegated = $plan.bySource.envDelegated; boundThisRun = $bound.Count }
        $o.counts = $counts
        $state = if ($cmp.missing -eq 0 -and $cmp.differ -eq 0 -and $failed -eq 0 -and $endFailed -eq 0 -and $stale.Count -eq 0) { 'done' } else { 'failed' }
        # COPY-PROOF-1: in step, but no row of the copy in the table or its history = only pim.Settings would say so. Not proven = not in step.
        if ($state -eq 'done' -and $MarkCopied -and $ReadCopyWritten) {
            $cp = $null; $cpWhy = ''
            try {
                $cp = & $ReadCopyWritten
                if ((Get-PimAccessGrantField $cp 'ok') -and -not (Get-PimAccessGrantField $cp 'written')) {
                    $mk = & $MarkCopied; if (-not (Get-PimAccessGrantField $mk 'ok')) { $cpWhy = "$(Get-PimAccessGrantField $mk 'error')" }
                    $cp = & $ReadCopyWritten
                }
            } catch { $cp = $null; $cpWhy = "$((("$($_.Exception.Message)") -split "`n")[0])" }
            if (-not (Get-PimAccessGrantField $cp 'ok') -or -not (Get-PimAccessGrantField $cp 'written')) {
                $state = 'failed'
                & $say "Manager access: the proof that the copy ran could not be left in the access table's history ($(if ($cpWhy) { $cpWhy } else { "$(Get-PimAccessGrantField $cp 'error')" }))$notYet"
            }
        }
        # 6b. ACCESS-ROLLBACK-1: the old list follows the table, on every run that is in step -- this step runs right before every roll, also one
        #     back to an earlier version. Never read for a role by this release. A failed write is said; it never holds a roll.
        #     Somebody in the list could not be looked up = step 2b did not run: the list and what was seen of it stay as they are, or a removal
        #     made under the earlier version would be written over and never seen.
        $seen = Get-PimAccessGrantField $prev 'listSeen'
        if ($state -eq 'done' -and $heldNames.Count) { & $say "Manager access: the old list is not brought in step this run ($($heldNames.Count) name(s) in it could not be looked up) -- the next run does it" }
        elseif ($state -eq 'done' -and $AdminNamesKnown) {
            try {
                $ol = Get-PimAccessGrantOldListUpdate -Value $v -Grants @($plan.grants) -Bound $bound -Rows @($rb.rows) -TenantId $TenantId -HeldKeys $heldKeys -NowUtc $NowUtc
                $olGrants = @($plan.grants)
                if ($ol.changed) {
                    & $SetSetting 'ManagerAccess' (ConvertTo-Json -InputObject $ol.value -Depth 8 -Compress)
                    $ov = "$(& $GetSetting 'ManagerAccess')" | ConvertFrom-Json -ErrorAction Stop
                    $olGrants = @((Get-PimAccessGrantMigrationPlan -ManagerAccess @($ov.managerAccess) -Bound $bound -EsbEntries $esb -EabEntries $eab -SuperNames $SuperNames -AdminNames $AdminNames -DelegatedNames $DelegatedNames -TenantId $TenantId).grants)
                    $again = Get-PimAccessGrantOldListUpdate -Value $ov -Grants $olGrants -Bound $bound -Rows @($rb.rows) -TenantId $TenantId -HeldKeys $heldKeys -NowUtc $NowUtc
                    if ($again.changed) { throw 'it did not read back as written' }
                    & $say "Manager access: the old list, which only an earlier version reads, follows the access table: $($ol.lowered) lowered, $($ol.raised) raised, $($ol.added) added"
                }
                $seen = Get-PimAccessGrantOldListSeen -Grants $olGrants
            } catch { & $say "Manager access: WARNING the old list could not follow the access table ($((("$($_.Exception.Message)") -split "`n")[0])) -- going back to an earlier version would give the roles of before; the next run tries again" }
        }
        $nowTxt = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        $prevAt = ConvertTo-PimAccessGrantUtcText (Get-PimAccessGrantField $prev 'atUtc')
        $firstAt = if ($wasDone -and $state -eq 'done' -and $prevAt) { $prevAt } else { $nowTxt }
        # a first copy that wrote rows ends the transition (the table decides from then on: Get-PimAccessGrantMigrationPhase)
        $copyRows = [bool](@($rb.rows | Where-Object { $_ -and "$(Get-PimAccessGrantField $_ 'GrantedBy')" -ceq $mine }).Count -or $written -gt 0)
        $everInStep = [bool]($wasEverDone -or $state -eq 'done' -or $copyRows)
        $firstRun = ConvertTo-PimAccessGrantUtcText (Get-PimAccessGrantField $prev 'firstRunUtc'); if (-not $firstRun) { $firstRun = $nowTxt }
        $rec = [ordered]@{ v = 1; state = $state; atUtc = $firstAt; lastSyncUtc = $nowTxt; firstRunUtc = $firstRun; everInStep = $everInStep; tenantId = "$TenantId".Trim().ToLowerInvariant(); counts = $counts; listSeen = $seen
                           differences = @($diffs | Select-Object -First 50); note = 'the access table decides; pim.Settings ManagerAccess follows it for a rollback, the PIM_* env names are kept (never deleted); the copy only lowers or ends its own rows once in step' }
        & $SetSetting $recName (ConvertTo-Json -InputObject $rec -Depth 6 -Compress)
        $back = $null; try { $back = (& $GetSetting $recName) | ConvertFrom-Json } catch { $back = $null }
        if (-not $back -or "$(Get-PimAccessGrantField $back 'state')" -cne $state) { $o.state = 'failed'; & $say "Manager access: the copy's record did not read back$notYet"; return $o }
        $o.state = $state
        if ($state -eq 'done') {
            $o.ok = $true; $o.done = $true
            & $say ("Manager access copied into the access table and in step: {0} grant(s) compared row by row, zero differences ({1} written, {2} ended this run; {3} other grant(s) there)" -f $cmp.same, $written, $ended, $cmp.extra)
        } else {
            & $say ("Manager access NOT in step: {0} missing, {1} with another role, {2} not written, {3} not ended, {4} still active{5}" -f $cmp.missing, $cmp.differ, $failed, $endFailed, $stale.Count, $notYet)
            foreach ($d in @($diffs | Select-Object -First 10)) { & $say "  $d" }
        }
        return $o
    } catch {
        $o.state = 'failed'; $o.ok = [bool]$wasEverDone
        & $say "Manager access NOT copied: $((("$($_.Exception.Message)") -split "`n")[0])$notYet"
        return $o
    } finally {
        # the end signal of the transition: still not in step more than a day after the first run that reached the record
        # (firstRunUtc). One line + warning on this run's answer; no alert, no block. No time recorded yet = nothing said.
        try {
            if (-not $o.done -and -not $wasEverDone -and -not $stopped.v -and $prev) {
                $fr = ConvertTo-PimAccessGrantUtcText (Get-PimAccessGrantField $prev 'firstRunUtc')
                if ($fr) {
                    $frT = [datetimeoffset]::Parse($fr, [Globalization.CultureInfo]::InvariantCulture).UtcDateTime
                    $nowU = if ($NowUtc.Kind -eq [DateTimeKind]::Unspecified) { [datetime]::SpecifyKind($NowUtc, [DateTimeKind]::Utc) } else { $NowUtc.ToUniversalTime() }
                    if (($nowU - $frT).TotalHours -gt 24) {
                        $o.warning = 'the access copy has not completed for more than a day'
                        & $say "Manager access: WARNING $($o.warning) (first run $fr) -- the old access list still applies until it does"
                    }
                }
            }
        } catch { $null = $_ }
    }
}
