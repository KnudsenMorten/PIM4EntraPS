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
# pim.Settings 'ManagerAccess' and the PIM_* env names are LEFT in place (no longer read for a role; a rollback finds them).
#
# PS 5.1 COMPATIBLE (no ?. / ??, no ternary). ASCII only.
# =================================================================================================

Set-StrictMode -Off

function Get-PimAccessGrantMarker { <# PURE. LITERAL. The procedure's version line. #> return 'pim-accessgrant v1' }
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
IF SCHEMA_ID('pim') IS NULL EXEC ('CREATE SCHEMA pim');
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
      silent. Returns one row: denyState = applied | not-applied | no-table.
    #>
    return @"
DECLARE @st NVARCHAR(20) = N'no-table';
IF OBJECT_ID(N'pim.AccessGrant') IS NOT NULL
BEGIN
    IF HAS_PERMS_BY_NAME(N'pim.AccessGrant', N'OBJECT', N'CONTROL') = 1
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

function Get-PimAccessGrantProcedureText {
    <#
      PURE. pim.usp_AccessGrantSet -- THE ONLY WRITER of pim.AccessGrant. One grant per call:
        @Action add     a new grant (refused when the person already has one)
                change  the role / validity / reason of an existing grant (refused when there is none)
                remove  the grant is deleted (the history table keeps it)
                set     add or change, whichever applies (the importers and the first-install seed)
      Every rule is checked HERE (the caller is never trusted): the role word, a GUID object id + tenant id, a GrantedBy and an
      Actor. THE LAST-SUPERADMIN GUARD: a remove / a lower role / an end date on the last active SuperAdmin of the scope is
      refused (THROW 51102) -- the rows are locked (UPDLOCK, HOLDLOCK) so two removals at once cannot both pass. The audit row
      (pim.AuditEvents: actor, action access.grant.<action>, target, before, after) is written in the SAME transaction: a
      change that is not audited does not happen. An unchanged 'set' / 'change' writes nothing and audits nothing.
      Result: one row { action (added | changed | removed | unchanged); beforeJson; afterJson; grantId }.
    #>
    $m = Get-PimAccessGrantMarker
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
    -- THE LAST-SUPERADMIN GUARD (never releasable): the last active SuperAdmin is never removed, lowered or ended.
    IF @gid IS NOT NULL AND @oldRole = N'SuperAdmin' AND (@oldTo IS NULL OR @oldTo > @now)
       AND (@Action = N'remove' OR ISNULL(@Role, N'') <> N'SuperAdmin' OR (@ValidTo IS NOT NULL AND @ValidTo <= @now))
       AND NOT EXISTS (SELECT 1 FROM pim.AccessGrant WITH (UPDLOCK, HOLDLOCK)
                        WHERE Scope = @Scope AND Role = N'SuperAdmin' AND GrantId <> @gid
                          AND ValidFrom <= @now AND (ValidTo IS NULL OR ValidTo > @now))
    BEGIN
        ROLLBACK TRANSACTION;
        THROW 51102, N'usp_AccessGrantSet: refused -- this is the last SuperAdmin. Add another SuperAdmin first.', 1;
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
    if ($o.deny -ne 'applied') { $o.lines.Add("Manager access table: direct writes are NOT denied by this run ($($o.deny)) -- the procedure is still the only writer PIM uses; the next run by an identity that may deny applies it") | Out-Null }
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
      One row: seeAll, hasTable, selfInRole, selfSchemaWrite, selfWritable (0..3), roles ('name:refused,...').
    #>
    return @"
SET NOCOUNT ON;
SELECT
    CAST(ISNULL(HAS_PERMS_BY_NAME(NULL, N'DATABASE', N'VIEW DEFINITION'), 0) AS INT) AS seeAll,
    CASE WHEN OBJECT_ID(N'pim.AccessGrant') IS NULL THEN 0 ELSE 1 END AS hasTable,
    CAST(ISNULL(IS_ROLEMEMBER(N'pim_updater'), 0) AS INT) AS selfInRole,
    CAST(ISNULL(HAS_PERMS_BY_NAME(N'pim.Settings', N'OBJECT', N'INSERT'), 0) AS INT) AS selfSchemaWrite,
    CAST(ISNULL(HAS_PERMS_BY_NAME(N'pim.AccessGrant', N'OBJECT', N'INSERT'), 1) + ISNULL(HAS_PERMS_BY_NAME(N'pim.AccessGrant', N'OBJECT', N'UPDATE'), 1)
       + ISNULL(HAS_PERMS_BY_NAME(N'pim.AccessGrant', N'OBJECT', N'DELETE'), 1) AS INT) AS selfWritable,
    ISNULL((SELECT STRING_AGG(r.name + N':' + CAST((SELECT COUNT(*) FROM sys.database_permissions p
                                                    WHERE p.grantee_principal_id = r.principal_id AND p.class = 1 AND p.minor_id = 0
                                                      AND p.major_id = OBJECT_ID(N'pim.AccessGrant') AND p.state = 'D'
                                                      AND p.permission_name IN (N'INSERT', N'UPDATE', N'DELETE')) AS NVARCHAR(10)), N',')
              FROM sys.database_principals r
             WHERE r.type = 'R' AND r.name IN (N'pim_web', N'pim_engine', N'pim_updater', N'pim_hybrid')), N'') AS roles;
"@
}

function Test-PimAccessGrantDenyInForce {
    <#
      Is the refusal of direct writes on pim.AccessGrant verified IN FORCE for the web app's role (pim_web)? FAIL CLOSED: a
      read that fails, no table, or nothing that proves it = NOT verified. Proven by
        (a) the catalog: pim_web is visible and every visible runtime role is refused all three writes; or
        (b) the caller's own rights: a pim_updater member with schema INSERT that is refused all three on the table; or
        (c) a caller that sees every principal and finds NO runtime role at all (database access not cut over: nothing to refuse).
      -Query { param($sql) } -> rows. Never throws. Returns @{ ok; how; missing; reason }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Query)
    $o = @{ ok = $false; how = ''; missing = @(); reason = '' }
    $row = $null
    try { $row = @(& $Query (Get-PimAccessGrantDenyCheckSql)) | Select-Object -First 1 }
    catch { $o.reason = "the refusal of direct writes could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))"; return $o }
    if ($null -eq $row) { $o.reason = 'the refusal of direct writes could not be read (no answer)'; return $o }
    $f = { param($n) Get-PimAccessGrantField $row $n }
    if ("$(& $f 'hasTable')" -ne '1') { $o.reason = 'the access table does not exist yet'; return $o }
    $roles = [ordered]@{}
    foreach ($p in ("$(& $f 'roles')" -split ',')) { $kv = "$p".Trim() -split ':'; if ($kv.Count -eq 2 -and $kv[0].Trim()) { $n = 0; [void][int]::TryParse($kv[1].Trim(), [ref]$n); $roles[$kv[0].Trim()] = $n } }
    $o.missing = @($roles.Keys | Where-Object { [int]$roles[$_] -lt 3 })
    if ($roles.Contains('pim_web')) {
        if (-not $o.missing.Count) { $o.ok = $true; $o.how = 'catalog'; $o.reason = "direct writes are refused to $(@($roles.Keys) -join ', ')"; return $o }
        $o.reason = "direct writes are NOT refused to $($o.missing -join ', ')"; return $o
    }
    if ("$(& $f 'selfInRole')" -eq '1' -and "$(& $f 'selfSchemaWrite')" -eq '1' -and "$(& $f 'selfWritable')" -eq '0') {
        $o.ok = $true; $o.how = 'self'; $o.reason = 'this job''s own direct writes to the table are refused (the same batch refuses them to the web app)'; return $o
    }
    if ("$(& $f 'seeAll')" -eq '1' -and $roles.Count -eq 0) {
        $o.ok = $true; $o.how = 'no-roles'; $o.reason = 'no runtime database role exists here (database access not cut over) -- nothing to refuse'; return $o
    }
    $o.reason = 'not verified: this job cannot see the web app''s rights and its own direct writes to the table are not refused -- an admin run (setup, the database job or the Support app) applies the refusal'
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
          retry, at most Get-PimAccessGrantDenyJobMaxStarts starts per release; then it waits for an admin run
        * no record / another release = the first start
      Every start passes -Gate first (same release, membership proven, no PIM job running). Seams: -GetRecord { } -> json;
      -SetRecord param($json); -ExecutionStatus param($execution) -> status; -Gate { } -> @{ start; reason }; -Start { } ->
      @{ ok; execution; reason }. Never throws. Returns @{ started; execution; state; line }.
    #>
    param([AllowEmptyString()][string]$Version = '', [string]$JobName = 'the database job',
          [Parameter(Mandatory)][scriptblock]$GetRecord, [Parameter(Mandatory)][scriptblock]$SetRecord, [Parameter(Mandatory)][scriptblock]$ExecutionStatus,
          [Parameter(Mandatory)][scriptblock]$Gate, [Parameter(Mandatory)][scriptblock]$Start, [datetime]$NowUtc = [datetime]::UtcNow)
    $wait = 'waiting for the database job to apply the access-table refusal'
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
            if ($starts -ge (Get-PimAccessGrantDenyJobMaxStarts)) {
                $o.state = 'exhausted'
                $o.line = "$($wait): it ran $starts time(s) for this release (last: $st) and the refusal is still not proven -- an admin run through the Support app is needed"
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
        $o.line = "$wait (started $JobName, execution $($o.execution), start $starts of $(Get-PimAccessGrantDenyJobMaxStarts) for this release)$(if (-not $recorded) { ' -- the start could NOT be recorded' })"
        return $o
    } catch { $o.state = 'error'; $o.line = "$wait; not started ($((("$($_.Exception.Message)") -split "`n")[0]))"; return $o }
}

function New-PimAccessGrantMigrationMailPayload {
    <#
      PURE. The summary alert of the updater's access migration as ONE queued notify request (the path the Manager uses:
      pim.ChangeQueue, Kind Action, type 'notify-mail' -- the same shape as New-PimNotifyMailAction in PIM-Notify.ps1; the
      ENGINE sends it as its own identity). Template 'alert-notice', event Get-PimAccessGrantAlertEvent. The updater holds no
      mail right and sends nothing itself. The text says the list was COPIED (never "moved": the old list is left in place)
      and that the Manager reads the table from this update on; information only. Returns $null when there is no recipient.
    #>
    param([AllowNull()][object]$Counts, [AllowEmptyCollection()][string[]]$Recipients = @(), [string]$RaisedBy = 'update', [datetime]$NowUtc = [datetime]::UtcNow)
    $to = [System.Collections.Generic.List[string]]::new()
    foreach ($x in @($Recipients)) { $t = "$x".Trim(); if ($t -and -not @($to | Where-Object { $_ -ieq $t }).Count) { $to.Add($t) } }   # each address once, any case
    if (-not $to.Count) { return $null }
    $written = 0; [void][int]::TryParse("$(Get-PimAccessGrantField $Counts 'written')", [ref]$written)
    $title = 'PIM Manager access list copied to a new table'
    $tokens = [ordered]@{
        AlertTitle    = $title
        AlertEvent    = (Get-PimAccessGrantAlertEvent)
        AlertDetail   = ("The update copied the list of who may use PIM Manager into a new table. Entries copied and checked one by one: {0}, with no differences. From this update on, PIM Manager reads who may sign in and what they may do from that table; you see and change it under Settings > Manager access & roles. Nobody gained or lost access." -f $written)
        AlertTab      = 'settings'
        Instance      = 'update'
        WhenUtc       = $NowUtc.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') + ' UTC'
        AlertHeadline = 'The PIM Manager access list was copied to a new table. Nobody gained or lost access.'
        AlertAction   = 'Nothing to do.'
        AlertWho      = 'Customer'
        AlertStatus   = 'Information'
        AlertProblem  = $title
        AlertTodo     = 'Nothing to do.'
    }
    return [ordered]@{ type = 'notify-mail'; mailType = 'alert-notice'; tokens = $tokens; recipients = @($to.ToArray()); attachments = @()
                       event = (Get-PimAccessGrantAlertEvent); raisedBy = "$RaisedBy"; raisedUtc = $NowUtc.ToUniversalTime().ToString('o') }
}

function Send-PimAccessGrantMigrationAlert {
    <#
      Queue the migration's summary alert for the ENGINE to send: ONE notify request through -QueueMail param($payload) ->
      @{ queued; id; reason } (the updater: New-PimChange + Add-PimSqlQueueChange + Set-PimSqlQueueCommitted, as for its other
      admin mail). Sends no mail itself. Never throws; returns @{ queued; id; reason } -- a request that was not queued says why.
    #>
    param([AllowNull()][object]$Counts, [AllowEmptyCollection()][string[]]$Recipients = @(), [scriptblock]$QueueMail = $null, [string]$RaisedBy = 'update', [datetime]$NowUtc = [datetime]::UtcNow)
    $res = @{ queued = $false; id = ''; reason = '' }
    try {
        $pl = New-PimAccessGrantMigrationMailPayload -Counts $Counts -Recipients $Recipients -RaisedBy $RaisedBy -NowUtc $NowUtc
        if ($null -eq $pl) { $res.reason = 'no alert recipient is configured'; return $res }
        if (-not $QueueMail) { $res.reason = 'no mail queue in this process'; return $res }
        $q = & $QueueMail $pl
        $res.queued = ("$(Get-PimAccessGrantField $q 'queued')" -match '(?i)^true$'); $res.id = "$(Get-PimAccessGrantField $q 'id')"; $res.reason = "$(Get-PimAccessGrantField $q 'reason')"
        if (-not $res.queued -and -not $res.reason) { $res.reason = 'the queue did not take it (no reason given)' }
    } catch { $res.queued = $false; $res.reason = "$((("$($_.Exception.Message)") -split "`n")[0])" }
    return $res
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
SELECT GrantId, Scope, PrincipalObjectId, PrincipalTenantId, DisplayName, Role, ValidFrom, ValidTo, GrantedBy, Reason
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

# ---- writing (through the procedure only) -------------------------------------------------------------------------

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
    if (-not (Test-PimAccessGrantGuid $ObjectId) -or -not (Test-PimAccessGrantGuid $TenantId)) { $o.code = 'invalid'; $o.error = 'a grant needs the person''s Entra object id and tenant id (a name never authorises)'; return $o }
    if ($Action -ne 'remove' -and (Get-PimAccessGrantRoleRank $Role) -lt 0) { $o.code = 'invalid'; $o.error = "unknown role '$Role'"; return $o }
    if (-not "$Actor".Trim()) { $o.code = 'invalid'; $o.error = 'who makes the change is required'; return $o }
    if ($Action -ne 'remove' -and -not "$GrantedBy".Trim()) { $GrantedBy = "$Actor".Trim() }
    if (-not $Exec) {
        if (-not "$ConnectionString".Trim()) { $o.code = 'sql'; $o.error = 'no SQL store is connected'; return $o }
        $cs = $ConnectionString
        $Exec = { param($sql, $p) @(Invoke-PimSqlQuery -ConnectionString $cs -Sql $sql -Parameters $p) }
    }
    $p = @{ action = $Action; scope = (Get-PimAccessGrantScope); oid = [guid]"$ObjectId".Trim(); tid = [guid]"$TenantId".Trim()
            name = $(if ("$DisplayName".Trim()) { "$DisplayName".Trim() } else { $null }); role = $(if ($Action -ne 'remove') { "$Role".Trim() } else { $null })
            vfrom = $(if ($null -ne $ValidFrom) { ([datetime]$ValidFrom).ToUniversalTime() } else { $null }); vto = $(if ($null -ne $ValidTo) { ([datetime]$ValidTo).ToUniversalTime() } else { $null })
            by = $(if ("$GrantedBy".Trim()) { "$GrantedBy".Trim() } else { $null }); reason = $(if ("$Reason".Trim()) { "$Reason".Trim() } else { $null })
            actor = "$Actor".Trim(); asrc = $(if ("$ActorSource".Trim()) { "$ActorSource".Trim() } else { $null }); corr = $(if ("$CorrelationId".Trim()) { "$CorrelationId".Trim() } else { $null }) }
    try {
        $r = @(& $Exec @"
EXEC [pim].[usp_AccessGrantSet] @Action = @action, @Scope = @scope, @PrincipalObjectId = @oid, @PrincipalTenantId = @tid, @DisplayName = @name,
     @Role = @role, @ValidFrom = @vfrom, @ValidTo = @vto, @GrantedBy = @by, @Reason = @reason, @Actor = @actor, @ActorSource = @asrc, @CorrelationId = @corr;
"@ $p)
        $row = if ($r.Count) { $r[0] } else { $null }
        $o.action = "$(Get-PimAccessGrantField $row 'action')"
        foreach ($k in @(@('before', 'beforeJson'), @('after', 'afterJson'))) {
            $t = "$(Get-PimAccessGrantField $row $k[1])"; if ($t.Trim()) { try { $o[$k[0]] = $t | ConvertFrom-Json } catch { $o[$k[0]] = $t } }
        }
        $o.ok = [bool]$o.action
        if (-not $o.ok) { $o.code = 'sql'; $o.error = 'the procedure gave no answer' }
    } catch {
        $msg = "$((("$($_.Exception.Message)") -split "`n")[0])"
        $o.error = $msg
        $o.code = if ($msg -match '51102|last SuperAdmin') { 'last-superadmin' } elseif ($msg -match '5110[013-8]') { 'invalid' } else { 'sql' }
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

function Send-PimAccessGrantAlert {
    <#
      Raise the alert for one APPLIED grant change through the existing alert path: the Manager's Send-PimManagerAlert
      (queued for the engine to mail, -AlwaysSend) when loaded, else the engine / updater's Send-PimSafetyAlert. -Send seam
      for tests: param($alert) -> result. Never throws; returns @{ sent; via; detail }.
    #>
    param([Parameter(Mandatory)][hashtable]$Change, [string]$Actor = '', [string]$Source = '', [scriptblock]$Send = $null)
    $res = @{ sent = $false; via = ''; detail = '' }
    try {
        $b = Get-PimAccessGrantField $Change 'before'; $a = Get-PimAccessGrantField $Change 'after'
        $name = "$(Get-PimAccessGrantField $a 'displayName')"; if (-not $name) { $name = "$(Get-PimAccessGrantField $b 'displayName')" }
        $oid = "$(Get-PimAccessGrantField $a 'objectId')"; if (-not $oid) { $oid = "$(Get-PimAccessGrantField $b 'objectId')" }
        $al = Get-PimAccessGrantChangeAlert -Action "$(Get-PimAccessGrantField $Change 'action')" -DisplayName $name -ObjectId "$oid".ToLowerInvariant() `
                  -Before "$(Get-PimAccessGrantField $b 'role')" -After "$(Get-PimAccessGrantField $a 'role')" -Actor $Actor -Source $Source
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
    #>
    param([AllowEmptyString()][string]$ConnectionString = '', [Parameter(Mandatory)][string]$Action, [string]$ObjectId = '', [string]$TenantId = '',
          [string]$Role = '', [string]$DisplayName = '', [Nullable[datetime]]$ValidTo = $null, [string]$GrantedBy = '', [string]$Reason = '',
          [Parameter(Mandatory)][string]$Actor, [string]$ActorSource = '', [string]$CorrelationId = '', [scriptblock]$Exec = $null, [scriptblock]$Send = $null, [switch]$NoAlert)
    $r = Set-PimAccessGrant -ConnectionString $ConnectionString -Action $Action -ObjectId $ObjectId -TenantId $TenantId -Role $Role -DisplayName $DisplayName `
             -ValidTo $ValidTo -GrantedBy $GrantedBy -Reason $Reason -Actor $Actor -ActorSource $ActorSource -CorrelationId $CorrelationId -Exec $Exec
    $r['alert'] = $null
    if ($r.ok -and "$($r.action)" -in @('added', 'changed', 'removed') -and -not $NoAlert) {
        $r['alert'] = Send-PimAccessGrantAlert -Change $r -Actor $Actor -Source $ActorSource -Send $Send
    }
    return $r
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
      nobody gains or loses anything): a ManagerAccess entry with an object id wins; a person with none there gets the
      highest env list they are BOUND in (SuperAdmin from EnvSuperAdminBinding, then Admin, then Delegated from
      EnvAdminBinding, split by the Manager's PIM_Admins / PIM_DelegatedAdmins names).
        -ManagerAccess   the entries (identity, role, objectId?)
        -Bound           identity(lower) -> objectId, for ManagerAccess entries bound THIS run (the binder's lookup)
        -EsbEntries / -EabEntries   the binding records' entries
        -AdminNames / -DelegatedNames   the names in PIM_Admins / PIM_DelegatedAdmins (lower)
        -TenantId        the install's tenant (every imported grant is in it)
      Returns @{ grants = @(@{ objectId; tenantId; role; displayName; source }); unresolved = @(identities); bySource = @{} }.
    #>
    param([AllowNull()][object[]]$ManagerAccess = @(), [hashtable]$Bound = @{}, [AllowNull()][object[]]$EsbEntries = @(), [AllowNull()][object[]]$EabEntries = @(),
          [string[]]$AdminNames = @(), [string[]]$DelegatedNames = @(), [Parameter(Mandatory)][string]$TenantId)
    $tid = "$TenantId".Trim().ToLowerInvariant()
    $out = [ordered]@{}; $unres = [System.Collections.Generic.List[string]]::new(); $by = @{ managerAccess = 0; envSuperAdmins = 0; envAdmins = 0; envDelegated = 0 }
    $add = { param($oid, $role, $name, $src)
        $k = "$oid".Trim().ToLowerInvariant()
        if (-not (Test-PimAccessGrantGuid $k)) { return }
        if ($out.Contains($k)) { return }   # the first source wins (the old Manager's order)
        $out[$k] = @{ objectId = $k; tenantId = $tid; role = $role; displayName = "$name".Trim(); source = $src }
        $by[$src]++
    }
    foreach ($e in @($ManagerAccess | Where-Object { $_ })) {
        $id = "$(Get-PimAccessGrantField $e 'identity')".Trim(); if (-not $id) { continue }
        $r = "$(Get-PimAccessGrantField $e 'role')".Trim(); if ((Get-PimAccessGrantRoleRank $r) -lt 0) { $r = 'Reader' }
        $oid = "$(Get-PimAccessGrantField $e 'objectId')".Trim()
        if (-not (Test-PimAccessGrantGuid $oid) -and $Bound -and $Bound.ContainsKey($id.ToLowerInvariant())) { $oid = "$($Bound[$id.ToLowerInvariant()])" }
        if (-not (Test-PimAccessGrantGuid $oid)) { $unres.Add($id.ToLowerInvariant()); continue }
        & $add $oid $r $id 'managerAccess'
    }
    $adm = @($AdminNames | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    $del = @($DelegatedNames | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    foreach ($e in @($EsbEntries | Where-Object { $_ })) {
        if ("$(Get-PimAccessGrantField $e 'state')" -cne 'bound') { continue }
        & $add "$(Get-PimAccessGrantField $e 'objectId')" 'SuperAdmin' "$(Get-PimAccessGrantField $e 'identity')" 'envSuperAdmins'
    }
    $eab = @($EabEntries | Where-Object { $_ -and "$(Get-PimAccessGrantField $_ 'state')" -ceq 'bound' })
    foreach ($e in $eab) { $n = "$(Get-PimAccessGrantField $e 'identity')".Trim().ToLowerInvariant(); if ($adm -contains $n) { & $add "$(Get-PimAccessGrantField $e 'objectId')" 'Admin' $n 'envAdmins' } }
    foreach ($e in $eab) { $n = "$(Get-PimAccessGrantField $e 'identity')".Trim().ToLowerInvariant(); if ($del -contains $n) { & $add "$(Get-PimAccessGrantField $e 'objectId')" 'Delegated' $n 'envDelegated' } }
    return @{ grants = @($out.Values); unresolved = @($unres.ToArray() | Select-Object -Unique); bySource = $by }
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

function Test-PimAccessGrantCopyWritten {
    <#
      Has the copy EVER written a row into pim.AccessGrant (current rows or the history; Get-PimAccessGrantCopyWrittenSql)?
      This is the copy's proof that pim.Settings cannot fake or erase: the web role may write pim.Settings (its record
      'AccessGrantMigration' among them), but not the access table or its history. Returns @{ ok; written; error } -- ok =
      $false: the check could not be made (the caller fails closed). -Query seam: param($sql, $params).
    #>
    param([AllowEmptyString()][string]$ConnectionString = '', [scriptblock]$Query = $null)
    $o = @{ ok = $false; written = $false; error = '' }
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
    } catch { $o.ok = $false; $o.error = "$((("$($_.Exception.Message)") -split "`n")[0])" }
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
    return @{ phase = 'transition'; reason = $reason }
}

function Resolve-PimAccessGrantTransitionRole {
    <#
      PURE. THE TRANSITION ONLY (Get-PimAccessGrantMigrationPhase = 'transition'): the role the previous release gave this
      person from the OLD access list, the way it gave it:
        1. pim.Settings 'ManagerAccess' (-ManagerAccess: text, an object or $null). Hosted: an entry matches on the request's
           verified object id ONLY, never on the sign-in name. The local console: on its object id, else on the name. The
           first entry that matches decides; a name that matches an entry bound to another object is no match.
        2. Hosted only: a BOUND entry of pim.Settings 'EnvSuperAdminBinding' (-EsbBinding) for this sign-in name whose object
           id is the request's = SuperAdmin (the updater keeps that record in step with the Manager's SuperAdmin setting).
      An Admin / Delegated named only in the Manager's container settings is NOT resolved here: the record that binds them
      does not say which of the two lists named them, and an environment value is never read -- they keep the table's answer
      until the copy runs.
      Returns @{ ok; found; role; via; error }. ok = $false: the old list could not be read (the caller denies).
    #>
    param([AllowNull()][object]$ManagerAccess, [AllowNull()][object]$EsbBinding, [AllowEmptyString()][string]$Identity = '',
          [AllowEmptyString()][string]$ObjectId = '', [bool]$Hosted = $true)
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
        $g = Test-PimEsbGrant -Binding $EsbBinding -Identity $who -ObjectId $oid
        if ($g.grant) { return @{ ok = $true; found = $true; role = 'SuperAdmin'; via = 'EnvSuperAdminBinding (objectId)'; error = '' } }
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

function Invoke-PimAccessGrantMigration {
    <#
      THE UPDATER'S STEP (update-job-entry.ps1 step 0-ag: before the Manager roll, on a run that rolls nothing, and in the
      converge). A MIRROR of its own rows, re-synced on EVERY run. Until the table was in step ONCE, it copies everything
      (the Manager does not roll before: ok = $false). From then on the Manager reads ONLY the table, so the old list may
      only LOWER or END the copy's own rows: a person missing from the table, an ended row or a higher role is WITHHELD
      (counted notAdded / notRaised, said, not compared) -- a grant removed or lowered in the Manager never comes back
      from the old list or the environment. Each run:
        1. Reads pim.Settings 'ManagerAccess' and the binding records EnvSuperAdminBinding / EnvAdminBinding (+ the Manager's
           PIM_Admins / PIM_DelegatedAdmins names, -AdminNames / -DelegatedNames, to tell Admin from Delegated), and the table.
        2. Binds every ManagerAccess entry WITHOUT an object id by the binder's lookup (Resolve-PimAccessGrantBindAnswer).
        3. INSERTS a missing grant and UPDATES a changed one through the procedure ('set', GrantedBy 'migration'; audited by
           it); a grant that is already the same is not written (no round trip). Before the first time in step, an ENDED row
           of a person who is back in the old list is made active again ('set' clears ValidTo); after it, never.
        4. A grant the copy wrote (GrantedBy 'migration') whose person is no longer in the old list is ENDED (ValidTo = now,
           through -EndGrant: the procedure's 'change'), NEVER deleted -- the temporal history keeps every version. Held, not
           ended, when this run cannot know: the person's directory lookup failed (-> ok, held), or the Manager's admin names
           could not be read (-AdminNamesKnown $false: rows that came from PIM_Admins / PIM_DelegatedAdmins are held).
        5. A row the copy did NOT write (another GrantedBy) is never changed or ended by it: counted as kept.
        6. Reads the table back (paged) and compares row by row: ZERO differences (nothing missing, no other role, nothing
           left active that should have ended), or the run is NOT in step.
        7. Records pim.Settings 'AccessGrantMigration' { v; state = done | failed; atUtc (first time in step); lastSyncUtc;
           everInStep; counts; differences } (times ISO UTC: ConvertTo-PimAccessGrantUtcText) and reads it back.
      ok = in step this run, OR in step before (everInStep): ok=$false = the Manager must NOT roll (its people would lose
      access). A later run that is not in step is said and recorded 'failed', but never holds a roll again.
      THE RECORD IS NOT TRUSTED ALONE (3.1.107 review round 2): the web role may write pim.Settings, but not the access table
      or its history. When the record does not say the copy was in step but the table holds -- now or in its history
      (-ReadCopyWritten: Test-PimAccessGrantCopyWritten) -- a row the copy wrote, the record was changed or removed after the
      copy had run: the run STOPS, writes nothing and leaves the record as it is (never a first copy over an existing copy).
      ok = $true there: the table decides (the Manager reads the same proof), so a changed record never holds a roll. A check
      that cannot be made stops the run as well (ok = $false before the copy was in step). A first copy that wrote rows records
      everInStep (the table decides from that moment on, Get-PimAccessGrantMigrationPhase), so the next run only lowers or
      ends. The record keeps the time of the first run that reached it (firstRunUtc); a run that is still not in step more than
      a day after it says so once in its lines and in warning (no alert, no block). pim.Settings
      'ManagerAccess' and the PIM_* env names are LEFT in place (a rollback to the previous release reads them).
      Seams: -GetSetting param($n) -> raw text; -SetSetting param($n, $json); -Graph; -SetGrant param($grant) -> Set-PimAccessGrant
      result; -EndGrant param($grant + validTo) -> Set-PimAccessGrant result (absent = nothing is ended, said); -ReadGrants { }
      -> @{ ok; rows; error } (every row, ended ones too); -Alert param($summary) (raised once: the first time in step);
      -ReadCopyWritten { } -> @{ ok; written; error } (Test-PimAccessGrantCopyWritten; absent = the current rows only).
      Never throws. Returns @{ ok; done; state; counts; lines; warning }.
    #>
    param([Parameter(Mandatory)][scriptblock]$GetSetting, [Parameter(Mandatory)][scriptblock]$SetSetting, [Parameter(Mandatory)][scriptblock]$Graph,
          [Parameter(Mandatory)][scriptblock]$SetGrant, [Parameter(Mandatory)][scriptblock]$ReadGrants, [scriptblock]$EndGrant = $null, [scriptblock]$Alert = $null,
          [scriptblock]$ReadCopyWritten = $null, [AllowEmptyString()][string]$TenantId = '', [string[]]$AdminNames = @(), [string[]]$DelegatedNames = @(), [bool]$AdminNamesKnown = $true,
          [datetime]$NowUtc = [datetime]::UtcNow)
    $o = @{ ok = $false; done = $false; state = ''; counts = $null; lines = ([System.Collections.Generic.List[string]]::new()); warning = '' }
    $say = { param($t) $o.lines.Add("$t") | Out-Null }
    # the record was changed or removed after the copy had run: stop, write nothing, leave the record; the table decides
    $stopped = @{ v = $false }
    $stopChanged = {
        $o.state = 'failed'; $o.ok = $true; $o.done = $false; $stopped.v = $true
        & $say "Manager access NOT copied: the copy's own record was changed or removed after the copy had run (the access table holds rows the copy wrote, but the record does not say the copy was in step) -- nothing was written and the record was left as it is; the access table decides who may use PIM Manager"
    }
    $prev = $null
    $recName = Get-PimAccessGrantMigrationSettingName
    $mine = Get-PimAccessGrantMirrorGrantedBy
    $keyOf = { param($r) "$(Get-PimAccessGrantField $r 'PrincipalTenantId')|$(Get-PimAccessGrantField $r 'PrincipalObjectId')".ToLowerInvariant() }
    $wasEverDone = $false
    $notYet = ' -- the Manager does not roll until it is; the next run tries again'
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
        $maRaw = & $GetSetting 'ManagerAccess'
        $ma = @()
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
        $plan = Get-PimAccessGrantMigrationPlan -ManagerAccess $ma -Bound $bound -EsbEntries $esb -EabEntries $eab -AdminNames $AdminNames -DelegatedNames $DelegatedNames -TenantId $TenantId
        & $say ("Manager access: {0} grant(s) in the old list ({1} from ManagerAccess, {2} bound this run of {3} unbound; {4} SuperAdmin / {5} Admin / {6} Delegated from the bound Manager settings); {7} entr(y/ies) did not resolve to one person (they have no access in the old list either)" -f `
            @($plan.grants).Count, $plan.bySource.managerAccess, $bound.Count, $unbound, $plan.bySource.envSuperAdmins, $plan.bySource.envAdmins, $plan.bySource.envDelegated, @($plan.unresolved).Count)
        $planKeys = @{}; foreach ($g in @($plan.grants)) { $planKeys["$($g.tenantId)|$($g.objectId)".ToLowerInvariant()] = $true }
        # 3. insert the missing, update the changed (set = add or change); a grant already the same is not written.
        #    Once the table was in step (the Manager reads it), the old list may only LOWER or END the copy's own rows: a person
        #    missing from the table (perhaps removed in the Manager, whose removal deletes the row), an ended row, or a higher role
        #    is WITHHELD -- never granted from the old list or the environment again (fail closed). Said, counted, not compared.
        $written = 0; $failed = 0; $kept = 0; $keptKeys = @{}; $notAdded = 0; $notRaised = 0; $withheldKeys = @{}
        foreach ($g in @($plan.grants)) {
            $k = "$($g.tenantId)|$($g.objectId)".ToLowerInvariant()
            $row = $curByKey[$k]
            if ($row -and "$(Get-PimAccessGrantField $row 'GrantedBy')" -cne $mine) { $kept++; $keptKeys[$k] = $true; continue }   # not the copy's row: left alone
            $rowEnded = (-not $row) -or (Test-PimAccessGrantRowEnded -Row $row -NowUtc $NowUtc)
            if ($wasEverDone -and $rowEnded) { $notAdded++; $withheldKeys[$k] = $true; continue }
            if ($wasEverDone -and (Get-PimAccessGrantRoleRank "$($g.role)") -gt (Get-PimAccessGrantRoleRank "$(Get-PimAccessGrantField $row 'Role')")) { $notRaised++; $withheldKeys[$k] = $true; continue }
            if (-not $rowEnded -and "$(Get-PimAccessGrantField $row 'Role')" -ceq "$($g.role)" -and
                "$(Get-PimAccessGrantField $row 'DisplayName')" -ceq "$($g.displayName)") { continue }
            $r = & $SetGrant $g
            if ($r -and $r.ok) { if ("$($r.action)" -in @('added', 'changed')) { $written++ } }
            else { $failed++; & $say "Manager access: one grant ($($g.objectId), $($g.role)) was NOT written: $(if ($r) { $r.error } else { 'no answer' })" }
        }
        # 4. end (never delete) the copy's rows whose person left the old list -- after every add, so a swap never passes
        #    through "no SuperAdmin"
        $ended = 0; $endFailed = 0; $held = 0; $heldKeys = @{}
        foreach ($k in @($curByKey.Keys)) {
            $row = $curByKey[$k]
            if ($planKeys.ContainsKey($k)) { continue }
            if ("$(Get-PimAccessGrantField $row 'GrantedBy')" -cne $mine) { continue }
            if (Test-PimAccessGrantRowEnded -Row $row -NowUtc $NowUtc) { continue }
            $nm = "$(Get-PimAccessGrantField $row 'DisplayName')".Trim().ToLowerInvariant()
            $fromEnvAdm = ("$(Get-PimAccessGrantField $row 'Reason')" -match 'from env(Admins|Delegated)$')
            if (($nm -and $heldNames.Contains($nm)) -or (-not $AdminNamesKnown -and $fromEnvAdm)) { $held++; $heldKeys[$k] = $true; continue }
            $eg = @{ objectId = "$(Get-PimAccessGrantField $row 'PrincipalObjectId')".ToLowerInvariant(); tenantId = "$(Get-PimAccessGrantField $row 'PrincipalTenantId')".ToLowerInvariant()
                     role = "$(Get-PimAccessGrantField $row 'Role')"; displayName = "$(Get-PimAccessGrantField $row 'DisplayName')"; validTo = $NowUtc; source = 'ended' }
            if (-not $EndGrant) { $endFailed++; & $say "Manager access: one grant ($($eg.objectId), $($eg.role)) is no longer in the old list but was NOT ended (no end writer in this run)"; continue }
            $r = & $EndGrant $eg
            if ($r -and $r.ok) { if ("$($r.action)" -in @('changed', 'removed')) { $ended++ } }
            else { $endFailed++; & $say "Manager access: one grant ($($eg.objectId), $($eg.role)) is no longer in the old list but was NOT ended: $(if ($r) { $r.error } else { 'no answer' })" }
        }
        if ($held) { & $say "Manager access: $held grant(s) held as they are this run (the directory lookup failed, or the Manager's admin names could not be read) -- the next run checks them again" }
        if ($kept) { & $say "Manager access: $kept grant(s) were not written by the copy and are left as they are" }
        if ($notAdded -or $notRaised) { & $say "Manager access: the access table decides who may use PIM Manager now -- $notAdded person(s) in the old list but not (or no longer) in the table were NOT added and $notRaised higher role(s) were NOT given from the old list; a SuperAdmin grants access in Settings > Manager access & roles" }
        # 5. read back + compare row by row (active rows only; rows the copy does not own, withheld and held rows are not compared)
        $rb = & $ReadGrants
        if (-not $rb -or -not $rb.ok) { $o.state = 'failed'; & $say "Manager access NOT in step: the access table could not be read back ($(if ($rb) { $rb.error } else { 'no answer' }))$notYet"; return $o }
        $active = @($rb.rows | Where-Object { $_ -and -not (Test-PimAccessGrantRowEnded -Row $_ -NowUtc $NowUtc) })
        $cmp = Compare-PimAccessGrantImport -Planned @($plan.grants | Where-Object { $pk = "$($_.tenantId)|$($_.objectId)".ToLowerInvariant(); -not $keptKeys.ContainsKey($pk) -and -not $withheldKeys.ContainsKey($pk) }) -Rows $active
        $stale = @($active | Where-Object { "$(Get-PimAccessGrantField $_ 'GrantedBy')" -ceq $mine -and -not $planKeys.ContainsKey((& $keyOf $_)) -and -not $heldKeys.ContainsKey((& $keyOf $_)) })
        $diffs = @(@($cmp.differences) + @($stale | ForEach-Object { "still active, no longer in the old list: $(Get-PimAccessGrantField $_ 'PrincipalObjectId') ($(Get-PimAccessGrantField $_ 'Role'))" }))
        $counts = [ordered]@{ planned = @($plan.grants).Count; written = $written; failed = $failed; same = $cmp.same; missing = $cmp.missing; differ = $cmp.differ; extra = $cmp.extra
                              ended = $ended; endFailed = $endFailed; stale = $stale.Count; held = $held; kept = $kept; notAdded = $notAdded; notRaised = $notRaised
                              unresolved = @($plan.unresolved).Count; fromManagerAccess = $plan.bySource.managerAccess; fromEnvSuperAdmins = $plan.bySource.envSuperAdmins
                              fromEnvAdmins = $plan.bySource.envAdmins; fromEnvDelegated = $plan.bySource.envDelegated; boundThisRun = $bound.Count }
        $o.counts = $counts
        $state = if ($cmp.missing -eq 0 -and $cmp.differ -eq 0 -and $failed -eq 0 -and $endFailed -eq 0 -and $stale.Count -eq 0) { 'done' } else { 'failed' }
        $nowTxt = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        $prevAt = ConvertTo-PimAccessGrantUtcText (Get-PimAccessGrantField $prev 'atUtc')
        $firstAt = if ($wasDone -and $state -eq 'done' -and $prevAt) { $prevAt } else { $nowTxt }
        # a first copy that wrote rows ends the transition (the table decides from then on: Get-PimAccessGrantMigrationPhase)
        $copyRows = [bool](@($rb.rows | Where-Object { $_ -and "$(Get-PimAccessGrantField $_ 'GrantedBy')" -ceq $mine }).Count -or $written -gt 0)
        $everInStep = [bool]($wasEverDone -or $state -eq 'done' -or $copyRows)
        $firstRun = ConvertTo-PimAccessGrantUtcText (Get-PimAccessGrantField $prev 'firstRunUtc'); if (-not $firstRun) { $firstRun = $nowTxt }
        $rec = [ordered]@{ v = 1; state = $state; atUtc = $firstAt; lastSyncUtc = $nowTxt; firstRunUtc = $firstRun; everInStep = $everInStep; tenantId = "$TenantId".Trim().ToLowerInvariant(); counts = $counts
                           differences = @($diffs | Select-Object -First 50); note = 'the access table decides; pim.Settings ManagerAccess and the PIM_* env names are kept for a rollback (never deleted); the copy only lowers or ends its own rows once in step' }
        & $SetSetting $recName (ConvertTo-Json -InputObject $rec -Depth 6 -Compress)
        $back = $null; try { $back = (& $GetSetting $recName) | ConvertFrom-Json } catch { $back = $null }
        if (-not $back -or "$(Get-PimAccessGrantField $back 'state')" -cne $state) { $o.state = 'failed'; & $say "Manager access: the copy's record did not read back$notYet"; return $o }
        $o.state = $state
        if ($state -eq 'done') {
            $o.ok = $true; $o.done = $true
            & $say ("Manager access copied into the access table and in step: {0} grant(s) compared row by row, zero differences ({1} written, {2} ended this run; {3} other grant(s) there)" -f $cmp.same, $written, $ended, $cmp.extra)
            if ($Alert -and -not $wasEverDone -and $written -gt 0) { try { [void](& $Alert $counts) } catch { & $say "Manager access: the summary alert could not be raised ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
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
