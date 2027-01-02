# PIM4EntraPS -- just-in-time support access to the PIM database (framework SECAUDIT-1a item 4c, PIM SEC-92 / SEC-92 ALIGN).
#
# THE MODEL (4c, SI's #1021 design -- one text for every product):
#   * CONSENT, write-protected: [pimsupport].[Consent] holds the Support app's id (its SID is derived from it) and the level
#     the customer consented to (none | read | troubleshoot | setup -- OPEN-01 v2; v5 read is its own level, from Invardia's consent channel; v1's read /
#     owner are mapped to troubleshoot / setup, never widened). Only an owner-level principal writes it: the schema is dbo's,
#     no product role has DML on it, ALTER on the schema is DENIED to public. Never from the request, never from a table the
#     engine identity can update. The level granted = the LOWER of the requested and the consented level.
#     read / troubleshoot / setup = the STANDING read-only user in pim_support_read (SELECT on the schemas pim + platform only);
#     setup also = db_owner while a support session is open or a support ticket is active: each opening is closed after 8 h at
#     the latest, and opened again while a ticket is active; none = no Support database user at all.
#     v4 (framework SHARED-METHOD-1 pick 6, 2026-12-08): troubleshoot = READ-ONLY, never db_owner -- db_owner ONLY for
#     consent setup AND a setup support session (one opening: closed after 8 h at the latest); a troubleshoot session or a session above the consent never.
#     WHO DECIDES (framework "SUPPORT ACCESS" point 2): the UPDATER, from Invardia's consent channel, and the in-network
#     database job applies it -- never the engine (it only sweeps an ended grant).
#   * MARKERS: [pimsupport].[GrantMarker], ONE row per database per ROLE ADDED, written in the SAME transaction as the role
#     add: role, added, expires (maxUntil, 8 h after this opening at the latest), pre-existing (the role was already held), the grant id.
#     One OPEN marker per user + role (a filtered unique index); a new open moves its end later, never earlier. A table,
#     not an extended property: one row per role, a history that stays after the revoke (RevokedUtc / RevokedBy /
#     LastError / Attempts), and readable by a signed procedure without any right on the user itself.
#   * REVOKE = the markers: ONLY roles whose marker says the grant added them (not pre-existing), THEN the Support app's
#     open sessions in this database are ended. Never a DROP of the user; never the read-only user, the engines' / web /
#     updater users or the admin group.
#   * SIGNED PROCEDURES that take NO principal parameter: usp_SupportGrant (@Level, @Hours, @Reason, @Ticket, @OpenedBy, @UntilUtc),
#     usp_SupportRevoke (@Mode expired | all, @Source) and usp_SupportState (none). Signed by an in-database certificate
#     whose user is a db_owner member, private key removed after signing, ALTER on the procedures and the schema DENIED to
#     public (altering a signed procedure drops its signature anyway). So the engine and the web app -- never db_owner --
#     can sweep (and the engine can grant, 4b) through EXECUTE alone.
#   * INSTALLING them is ONE support-session step per existing install (Get-PimSupportJitInstallBatches, run by an
#     owner-level sign-in: the one-time job's 'install' mode or a database owner's session). The updater cannot.
#   * THE SWEEP (Invoke-PimSupportJitSweep = usp_SupportRevoke @Mode = expired) runs in every place that runs regularly:
#     every run of the grant job, the heartbeat (uplink) job, the hosted Manager. Idempotent; every revoke audited (-Audit);
#     LOUD (Write-Warning + problems) on any failure; a failed revoke stays open and is retried by every sweeper.
#   * Until the step is run on an install, nothing here exists there: the sweep and the state say 'not installed' and
#     today's standing access stays (SECAUDIT-1a item 4).
#
# Nothing here signs in. Every caller hands in -Sql { param([string]$Query) } -- ONE scalar from the PIM database. The
# procedures answer ONE JSON scalar each. The grant job carries these functions word for word
# (_PimSupportSqlJob.ps1 Get-PimSupportSqlJobFunctionNames), so the job, the heartbeat and the Manager run one implementation.
# PS 5.1 + 7 (no ?. / ??; JSON times are read whether ConvertFrom-Json kept them as text (5.1) or made them [datetime] (7)).
Set-StrictMode -Off

function Get-PimSupportJitSchemaName { <# PURE. The schema of the support-access objects (a literal). #> return 'pimsupport' }
# v2 (OPEN-01, Invardia consent channel 2026-11-04): levels none | troubleshoot | setup, the read-only role pim_support_read,
# one opening ends after 8 hours at the latest, an exact end (@UntilUtc). A new mark re-creates (and re-signs) every procedure of an install on v1.
# v3 -- SUPERSEDED by v4 (kept as history only; the v3 rule is NOT in force): usp_SupportGrant took @SessionLevel and, under
# consent troubleshoot OR setup, a support session at or BELOW the consent opened db_owner. v4 withdrew that for troubleshoot.
# v4 (framework SHARED-METHOD-1 pick 6, settled 2026-12-08: "Troubleshoot = READ-ONLY (PIM), never db_owner"): @SessionLevel
# stays, but db_owner ONLY for consent setup AND a setup session; a troubleshoot session / consent is read only.
# v5 (SUPPORT-CONSENT-READ-SPLIT-1, 3.1.92): the consent table also holds 'read' (Read only; the CHECK grows through the
# migration in Get-PimSupportJitTableSql), and usp_SupportGrant refuses the admin access for consent read in TWO places (the
# level decision and the admin block) -- defence in depth beside the updater. The new mark re-creates + re-signs the
# procedures on every install still on v4 (the consent job's install step runs on every consent action).
# v6 (SUPPORT-OBJECTS-REFRESH-1, 3.1.93): the v5 objects unchanged, plus usp_SupportState answers its own module mark
# (moduleMark) -- the updater reads it with the EXECUTE it already holds (no VIEW DEFINITION) and starts the consent job's install
# step when it is older than the running code's, with no consent change (the updater's refresh decision -- SUPPORT-OBJECTS-REFRESH-1).
# A v5 install answers no moduleMark = older: the step re-creates + re-signs the three procedures once, then they read v6.
# The updater keeps its own copy of this literal; a test keeps the two equal (SUPPORT-OBJECTS-REFRESH-1).
function Get-PimSupportJitVersionMark { <# PURE. The version line every procedure carries (a literal). #> return 'pim-support-jit v6' }
function Get-PimSupportJitSignerPrefix { <# PURE. The name prefix of the signing certificate (a literal). #> return 'pimsupport_signer' }
function Get-PimSupportJitProcedureNames { <# PURE. The three signed procedures (literals). #> return @('usp_SupportGrant', 'usp_SupportRevoke', 'usp_SupportState') }
# SUPPORT-SQL-VERSION-1 (3.1.93, Invardia ruling 2026-12-13, one way for all products): a FOURTH signed procedure that answers
# ONLY the release's SHA-256 of the support SQL text (a constant: no parameter, no table). EXECUTE for the updater's role only.
function Get-PimSupportJitSqlVersionProcedureName { <# PURE. The version procedure (a literal). #> return 'usp_SupportSqlVersion' }
function Get-PimSupportJitAdminRole { <# PURE. The role a setup-level grant adds while the support access is open (a literal). #> return 'db_owner' }
# framework "SUPPORT ACCESS" point 1: the standing read role is <product>_support_read -- SELECT on the product schemas only
function Get-PimSupportJitReadOnlyRole { <# PURE. The standing read-only role (a literal). #> return 'pim_support_read' }
function Get-PimSupportJitReadSchemas { <# PURE. The ONLY schemas the read role may SELECT from (literals). #> return @('pim', 'platform') }
function Get-PimSupportJitLegacyReadOnlyRole { <# PURE. The read-only role of v1, taken away by the migration (a literal). #> return 'db_datareader' }
function Get-PimSupportJitDefaultHours { <# PURE. The default length of a grant (a literal). #> return 8 }
function Get-PimSupportJitMaxHours { <# PURE. The longest a grant may run: 8 h from its open (framework point 1, a literal). #> return 8 }
function Get-PimSupportJitNotSetUpText { <# PURE. The plain state of an install without the support-session step (a literal). #> return 'time-limited support access is not set up on this install' }
function Get-PimSupportJitLevels { <# PURE. The consent levels, lowest first (literals; Invardia's consent channel; v5 + read). #> return @('none', 'read', 'troubleshoot', 'setup') }

function ConvertTo-PimSupportJitLevel {
    <#
      PURE. A level as this module uses it: none | read | troubleshoot | setup. v5 (SUPPORT-CONSENT-READ-SPLIT-1): read is
      its own level (Read only = the standing read-only user, never admin) -- no longer folded into troubleshoot. The v1 word
      owner is MAPPED, never widened: owner -> setup (admin only while a setup access is open). Anything else -> ''.
    #>
    param([AllowNull()][string]$Level)
    $l = "$Level".Trim().ToLowerInvariant()
    switch ($l) { 'owner' { return 'setup' } }
    if ($l -in @(Get-PimSupportJitLevels)) { return $l }
    return ''
}

function Get-PimSupportJitLowerLevel {
    # PURE. The LOWER of two levels (none < read < troubleshoot < setup; v1 owner mapped); anything unknown counts as none. The
    # procedure decides the same.
    param([AllowNull()][string]$Requested, [AllowNull()][string]$Consented)
    $lv = @(Get-PimSupportJitLevels)
    $a = [Array]::IndexOf($lv, (ConvertTo-PimSupportJitLevel $Requested)); $b = [Array]::IndexOf($lv, (ConvertTo-PimSupportJitLevel $Consented))
    if ($a -lt 0 -or $b -lt 0) { return 'none' }
    return $lv[[Math]::Min($a, $b)]
}

function Test-PimSupportJitSessionWithinConsent {
    # PURE. May a support session at -Session open the admin access (db_owner) under the consent -Consent? Framework
    # SHARED-METHOD-1 pick 6 (settled 2026-12-08): "Troubleshoot = READ-ONLY (PIM), never db_owner (least privilege)" --
    # ONLY consent setup AND session setup. A troubleshoot session or consent, a session above the consent, none, read, an
    # unknown word, empty = $false. usp_SupportGrant (v4) decides the same.
    param([AllowNull()][string]$Session, [AllowNull()][string]$Consent)
    $s = "$Session".Trim().ToLowerInvariant(); $c = "$Consent".Trim().ToLowerInvariant()
    return ($s -eq 'setup' -and $c -eq 'setup')
}

function Test-PimSupportJitUserName {
    # PURE. A database user name this file puts into a statement (the same rule as _PimSupportSqlAccess.ps1).
    param([AllowNull()][string]$Name)
    return [bool]("$Name" -match '^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,127}$')
}

function ConvertTo-PimSupportJitText {
    # PURE. Free text for a marker (reason, ticket, who opened it): safe characters only, at most -Max characters.
    param([AllowNull()][string]$Text, [int]$Max = 120)
    $t = (("$Text" -replace '[^A-Za-z0-9 ._@:#/()+,-]', ' ') -replace '\s+', ' ').Trim()
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max).Trim() }
    return $t
}

function Format-PimSupportJitUtc {
    # PURE. A time as the heartbeat and the audit carry it: yyyy-MM-ddTHH:mm:ssZ (UTC, invariant culture).
    param([Parameter(Mandatory)][datetime]$Utc)
    return $Utc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
}

function Get-PimSupportGrantAuditAction {
    <# PURE. SUPPORT-EXTEND-AUDIT-1 (3.1.99): the audit action of one usp_SupportGrant answer. A grant that was already open and only got a
       later end is support.access.extend; everything else (a new grant, a failed one) is support.access.open, as before. #>
    param([AllowNull()]$Grant)
    if ($Grant -and [bool]$Grant.ok -and [bool]$Grant.extended) { return 'support.access.extend' }
    return 'support.access.open'
}

function ConvertFrom-PimSupportJitUtc {
    # PURE. A time from a procedure's answer -> a UTC [datetime], or $null. Text yyyy-MM-ddTHH:mm:ss[.fff]Z (5.1 keeps the
    # text) or a [datetime] (7's ConvertFrom-Json makes one). Never the local culture, never a guess.
    param([AllowNull()]$Value)
    if ($Value -is [datetime]) { if ($Value.Kind -eq [DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc) }; return $Value.ToUniversalTime() }
    $d = [datetime]::MinValue
    $styles = [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal
    $fmts = [string[]]@('yyyy-MM-ddTHH:mm:ssZ', 'yyyy-MM-ddTHH:mm:ss.fffZ', 'yyyy-MM-ddTHH:mm:ss.fffffffZ')
    if ([datetime]::TryParseExact("$Value".Trim(), $fmts, [Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$d)) { return $d }
    return $null
}

function ConvertTo-PimSupportJitSqlText {
    # PURE. A value as an N'...' literal (quotes doubled), or NULL.
    param([AllowNull()][string]$Text)
    if ($null -eq $Text -or "$Text" -eq '') { return 'NULL' }
    return "N'" + "$Text".Replace("'", "''") + "'"
}

# ======================================================================================================== the SQL objects
function Get-PimSupportJitTableSql {
    # PURE. The consent table (one row) and the marker table (one row per role added), dbo's schema. Idempotent.
    $s = Get-PimSupportJitSchemaName
    return @"
IF SCHEMA_ID(N'$s') IS NULL EXEC(N'CREATE SCHEMA [$s] AUTHORIZATION [dbo];');
IF OBJECT_ID(N'[$s].[Consent]') IS NULL
    CREATE TABLE [$s].[Consent] (
        Id           TINYINT          NOT NULL CONSTRAINT PK_PimSupportConsent PRIMARY KEY CONSTRAINT CK_PimSupportConsent_One CHECK (Id = 1),
        SupportAppId UNIQUEIDENTIFIER NOT NULL,
        UserName     SYSNAME          NOT NULL,
        ConsentLevel NVARCHAR(20)     NOT NULL CONSTRAINT CK_PimSupportConsent_Level CHECK (ConsentLevel IN (N'none', N'read', N'troubleshoot', N'setup')),
        SetUtc       DATETIME2(0)     NOT NULL,
        SetBy        NVARCHAR(120)    NOT NULL);
IF OBJECT_ID(N'[$s].[GrantMarker]') IS NULL
BEGIN
    CREATE TABLE [$s].[GrantMarker] (
        MarkerId    INT IDENTITY(1, 1) NOT NULL CONSTRAINT PK_PimSupportGrantMarker PRIMARY KEY,
        GrantId     UNIQUEIDENTIFIER   NOT NULL,
        UserSid     VARBINARY(85)      NOT NULL,
        RoleName    SYSNAME            NOT NULL,
        AddedUtc    DATETIME2(0)       NOT NULL,
        ExpiresUtc  DATETIME2(0)       NOT NULL,
        PreExisting BIT                NOT NULL,
        Reason      NVARCHAR(120)      NULL,
        Ticket      NVARCHAR(40)       NULL,
        OpenedBy    NVARCHAR(120)      NULL,
        RevokedUtc  DATETIME2(0)       NULL,
        RevokedBy   NVARCHAR(20)       NULL,
        Attempts    INT                NOT NULL CONSTRAINT DF_PimSupportGrantMarker_Attempts DEFAULT (0),
        LastError   NVARCHAR(400)      NULL);
    CREATE UNIQUE INDEX UX_PimSupportGrantMarker_Open ON [$s].[GrantMarker] (UserSid, RoleName) WHERE RevokedUtc IS NULL;
END
-- SUPPORT-CONNECTION-LEFT-1 (3.1.121): the role is taken back, and a connection of this user from before this time may still be open and
-- keep the right. NULL = nothing left to cut. In the clock of the server, as login_time in sys.dm_exec_sessions.
IF COL_LENGTH(N'[$s].[GrantMarker]', N'CutBefore') IS NULL ALTER TABLE [$s].[GrantMarker] ADD CutBefore DATETIME2(3) NULL;
-- MIGRATION v1 -> v2 (OPEN-01): the consent words none | read | owner become none | troubleshoot | setup, MAPPED, never
-- widened (read -> troubleshoot, owner -> setup). The column grows to hold them. Dynamic SQL: the batch compiles on either shape.
IF COL_LENGTH(N'[$s].[Consent]', N'ConsentLevel') < 40
BEGIN
    IF OBJECT_ID(N'[$s].[CK_PimSupportConsent_Level]', N'C') IS NOT NULL EXEC(N'ALTER TABLE [$s].[Consent] DROP CONSTRAINT [CK_PimSupportConsent_Level];');
    EXEC(N'ALTER TABLE [$s].[Consent] ALTER COLUMN ConsentLevel NVARCHAR(20) NOT NULL;');
    EXEC(N'UPDATE [$s].[Consent] SET ConsentLevel = CASE ConsentLevel WHEN N''read'' THEN N''troubleshoot'' WHEN N''owner'' THEN N''setup'' WHEN N''troubleshoot'' THEN N''troubleshoot'' WHEN N''setup'' THEN N''setup'' ELSE N''none'' END;');
    EXEC(N'ALTER TABLE [$s].[Consent] ADD CONSTRAINT [CK_PimSupportConsent_Level] CHECK (ConsentLevel IN (N''none'', N''troubleshoot'', N''setup''));');
END
-- MIGRATION v2 -> v5 (SUPPORT-CONSENT-READ-SPLIT-1): the CHECK also allows 'read' (Read only), so the database records it as
-- itself instead of troubleshoot. Only the allowed words grow; no row changes. Idempotent: skipped once the CHECK names 'read'.
IF OBJECT_ID(N'[$s].[Consent]') IS NOT NULL
   AND NOT EXISTS (SELECT 1 FROM sys.check_constraints WHERE parent_object_id = OBJECT_ID(N'[$s].[Consent]') AND name = N'CK_PimSupportConsent_Level' AND definition LIKE N'%''read''%')
BEGIN
    IF OBJECT_ID(N'[$s].[CK_PimSupportConsent_Level]', N'C') IS NOT NULL EXEC(N'ALTER TABLE [$s].[Consent] DROP CONSTRAINT [CK_PimSupportConsent_Level];');
    EXEC(N'ALTER TABLE [$s].[Consent] ADD CONSTRAINT [CK_PimSupportConsent_Level] CHECK (ConsentLevel IN (N''none'', N''read'', N''troubleshoot'', N''setup''));');
END
"@
}

function Get-PimSupportJitTokenTables {
    <# PURE. LITERAL. 3.1.92 release review (SECURITY-BASELINE-1 point 2 / PRIVATE-SUPPORT-READ-1 3e): the tables that hold a
       sign-in token, a token's hash or a signed-request nonce -- the standing read role holds an explicit DENY SELECT on each
       (its schema SELECT on pim never reaches them). #>
    return @('SignedRequests', 'SignedTokenUse')
}

function Get-PimSupportJitWriteDeniedTables { <# PURE. LITERAL. R8-01 (review round 1): the support tables the standing read role -- so the Support user, also while it is db_owner in an open window -- may never INSERT / UPDATE / DELETE: its own grant markers (a revoked or deleted marker would keep db_owner past the close) and the consent row. #> return @('Consent', 'GrantMarker') }
function Get-PimSupportJitWithdrawnBy {
    <# PURE. LITERAL. R8-02 (review round 1): the SetBy of a consent row the CUSTOMER withdrew (Grant-PimSupportAccess -Remove). The
       state procedure answers withdrawn = 1 for consent none with this SetBy, and the updater then never re-creates the Support
       user from Invardia's channel; a later consent none keeps it (the install MERGE); only a new grant by the customer
       (Grant-PimSupportAccess with a level) records another level and ends it. #>
    return 'customer withdrawal (support access -Remove)'   # no word the state procedure's read-only check refuses
}
function Get-PimSupportJitWriteDeniedRights { <# PURE. LITERAL. R8-01: the DML rights denied on each of Get-PimSupportJitWriteDeniedTables. #> return @('INSERT', 'UPDATE', 'DELETE') }

function Get-PimSupportJitReadRoleSql {
    <#
      PURE. The standing read role (framework "SUPPORT ACCESS" point 1): pim_support_read, owned by dbo, SELECT on the
      product schemas pim + platform and NOTHING else (a right it holds on anything else stays and is reported by name). Idempotent; run
      only by the support-session step (an owner-level sign-in) -- never by the engine or the updater.
      3.1.92 release review: plus an explicit DENY SELECT on pim's token tables (Get-PimSupportJitTokenTables: the raw sign-in
      tokens of pim.SignedRequests, the claims of pim.SignedTokenUse) -- a DENY beats the schema GRANT.
      R8-01 (review round 1): plus an explicit DENY INSERT, UPDATE, DELETE on [pimsupport].[GrantMarker] and [pimsupport].[Consent]
      (Get-PimSupportJitWriteDeniedTables): a DENY on the role binds its member also while it is a db_owner member (only dbo and
      sysadmin pass a DENY), so the Support user cannot revoke or delete its own marker in the window; a db_owner that takes one back is found by the updater's state read (markerDenies) and the step runs again.
    #>
    $r = Get-PimSupportJitReadOnlyRole
    $l = New-Object System.Collections.Generic.List[string]
    $l.Add("IF DATABASE_PRINCIPAL_ID(N'$r') IS NULL EXEC(N'CREATE ROLE [$r] AUTHORIZATION [dbo];');")
    foreach ($sc in @(Get-PimSupportJitReadSchemas)) {
        $l.Add("IF SCHEMA_ID(N'$sc') IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sys.database_permissions WHERE class = 3 AND major_id = SCHEMA_ID(N'$sc') AND grantee_principal_id = DATABASE_PRINCIPAL_ID(N'$r') AND permission_name = N'SELECT' AND state = 'G') EXEC(N'GRANT SELECT ON SCHEMA::[$sc] TO [$r];');")
    }
    $s = Get-PimSupportJitSchemaName
    # NO-RIGHT-TAKEN-1 (3.1.118): any other right the role holds stays; the state procedure names it (roleExtra) and it is a security finding
    foreach ($tt in @(Get-PimSupportJitTokenTables)) {
        $l.Add("IF OBJECT_ID(N'pim.$tt') IS NOT NULL EXEC(N'DENY SELECT ON OBJECT::[pim].[$tt] TO [$r];');")
    }
    # R8-01: the Support user may never write its own grant markers or the consent row (also not while it is db_owner)
    $wr = (@(Get-PimSupportJitWriteDeniedRights)) -join ', '
    foreach ($wt in @(Get-PimSupportJitWriteDeniedTables)) {
        $l.Add("IF OBJECT_ID(N'[$s].[$wt]') IS NOT NULL EXEC(N'DENY $wr ON OBJECT::[$s].[$wt] TO [$r];');")
    }
    return ($l -join "`n")
}

function Get-PimSupportJitProcedureText {
    <#
      PURE. The three procedures. NO principal parameter: the Support app comes from [Consent]. Every rule is checked INSIDE
      (a signed module never trusts its caller); names are QUOTENAME'd; each answers ONE JSON scalar.
    #>
    param([Parameter(Mandatory)][ValidateSet('usp_SupportGrant', 'usp_SupportRevoke', 'usp_SupportState')][string]$Name)
    $s = Get-PimSupportJitSchemaName; $m = Get-PimSupportJitVersionMark
    $tin = (@(Get-PimSupportJitTokenTables) | ForEach-Object { "N'$_'" }) -join ', '
    $win = (@(Get-PimSupportJitWriteDeniedTables) | ForEach-Object { "N'$_'" }) -join ', '
    $wNeed = @(Get-PimSupportJitWriteDeniedTables).Count * @(Get-PimSupportJitWriteDeniedRights).Count
    $t = @{}
    $t['usp_SupportGrant'] = @"
CREATE OR ALTER PROCEDURE [$s].[usp_SupportGrant]
    @Level    NVARCHAR(20),
    @Hours    INT,
    @Reason   NVARCHAR(120) = NULL,
    @Ticket   NVARCHAR(40)  = NULL,
    @OpenedBy NVARCHAR(120) = NULL,
    @UntilUtc DATETIME2(0)  = NULL,
    @SessionLevel NVARCHAR(20) = NULL
AS
BEGIN
    -- $m -- framework SECAUDIT-1a 4c + "SUPPORT ACCESS" points 1-2. NO principal parameter: the Support app and its
    -- consented level come from [$s].[Consent] (written only by the support-session step, from Invardia's answer).
    -- @Level troubleshoot = the STANDING read-only user (pim_support_read) only; @Level setup = that + db_owner until the
    -- end, at most 8 h after the open -- never longer, also when an open grant is extended. WHEN db_owner is given:
    --   @SessionLevel NULL (a manual grant): only under consent setup (as v2).
    --   @SessionLevel troubleshoot | setup (the support session's level; v4, framework SHARED-METHOD-1 pick 6 2026-12-08:
    --   troubleshoot = READ-ONLY, never db_owner): ONLY consent setup AND session setup; a troubleshoot session, or a
    --   session above the consent, gets the read-only user only.
    --   v5 (SUPPORT-CONSENT-READ-SPLIT-1): consent read (Read only) = the read-only user only, whatever is asked and whatever
    --   session is open -- refused in the level decision AND again at the admin block (defence in depth beside the updater).
    SET NOCOUNT ON; SET XACT_ABORT ON;
    DECLARE @app UNIQUEIDENTIFIER, @user SYSNAME, @consent NVARCHAR(20), @sid VARBINARY(16), @granted NVARCHAR(20),
            @now DATETIME2(0) = SYSUTCDATETIME(), @until DATETIME2(0), @grant UNIQUEIDENTIFIER = NEWID(), @s NVARCHAR(400),
            @pre BIT, @added INT = 0, @extended INT = 0;
    SELECT @app = SupportAppId, @user = UserName, @consent = ConsentLevel FROM [$s].[Consent] WHERE Id = 1;
    IF @app IS NULL OR @consent IS NULL OR @consent NOT IN (N'read', N'troubleshoot', N'setup')
        THROW 51101, N'usp_SupportGrant: no consent to support access is recorded in this database.', 1;
    IF @Level IS NULL OR @Level NOT IN (N'troubleshoot', N'setup') THROW 51102, N'usp_SupportGrant: the level must be troubleshoot or setup.', 1;
    IF @Hours IS NULL OR @Hours < 1 OR @Hours > 8 THROW 51103, N'usp_SupportGrant: the hours must be 1 to 8.', 1;
    IF DATABASE_PRINCIPAL_ID(N'pim_support_read') IS NULL THROW 51105, N'usp_SupportGrant: the read role pim_support_read is missing -- run the support-session step.', 1;
    IF @SessionLevel IS NOT NULL AND @SessionLevel NOT IN (N'troubleshoot', N'setup') THROW 51107, N'usp_SupportGrant: the session level must be troubleshoot or setup.', 1;
    -- the admin access only when asked (@Level setup) AND consent setup AND (no session level, or a setup session);
    -- troubleshoot is read only, never db_owner (least privilege); v5: consent read is read only FIRST, before any other branch
    SET @granted = CASE WHEN @consent = N'read' THEN N'read'
                        WHEN @Level = N'setup' AND @SessionLevel IS NULL AND @consent = N'setup' THEN N'setup'
                        WHEN @Level = N'setup' AND @SessionLevel = N'setup' AND @consent = N'setup' THEN N'setup'
                        ELSE N'troubleshoot' END;
    SET @until = DATEADD(HOUR, @Hours, @now);
    IF @UntilUtc IS NOT NULL
    BEGIN
        IF @UntilUtc <= @now THROW 51106, N'usp_SupportGrant: the end lies in the past.', 1;
        IF @UntilUtc < @until SET @until = @UntilUtc;
    END
    SET @sid = CAST(@app AS VARBINARY(16));
    -- the STANDING read-only user first (4a: it exists before any admin right is given)
    IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE sid = @sid)
    BEGIN
        IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = @user)
            THROW 51104, N'usp_SupportGrant: another principal already has the Support user''s name -- an owner must resolve it.', 1;
        SET @s = N'CREATE USER ' + QUOTENAME(@user) + N' WITH SID = ' + CONVERT(NVARCHAR(40), @sid, 1) + N', TYPE = E;';
        EXEC sys.sp_executesql @s;
    END
    SELECT @user = name FROM sys.database_principals WHERE sid = @sid;
    IF ISNULL(IS_ROLEMEMBER(N'pim_support_read', @user), 0) = 0
    BEGIN SET @s = N'ALTER ROLE [pim_support_read] ADD MEMBER ' + QUOTENAME(@user) + N';'; EXEC sys.sp_executesql @s; END
    -- v5 defence in depth: the admin block runs ONLY under consent setup, checked again here (never under read / troubleshoot)
    IF @granted = N'setup' AND @consent = N'setup'
    BEGIN
        -- ONE marker per role added, in the SAME transaction as the role add; a new open extends the open marker -- to at
        -- most 8 h after that marker was opened
        BEGIN TRANSACTION;
        IF EXISTS (SELECT 1 FROM [$s].[GrantMarker] WITH (UPDLOCK, HOLDLOCK) WHERE UserSid = @sid AND RoleName = N'db_owner' AND RevokedUtc IS NULL)
        BEGIN
            SELECT @grant = GrantId, @pre = PreExisting FROM [$s].[GrantMarker] WHERE UserSid = @sid AND RoleName = N'db_owner' AND RevokedUtc IS NULL;
            UPDATE [$s].[GrantMarker]
               SET ExpiresUtc = CASE WHEN (CASE WHEN ExpiresUtc > @until THEN ExpiresUtc ELSE @until END) > DATEADD(HOUR, 8, AddedUtc)
                                     THEN DATEADD(HOUR, 8, AddedUtc) ELSE (CASE WHEN ExpiresUtc > @until THEN ExpiresUtc ELSE @until END) END
             WHERE UserSid = @sid AND RoleName = N'db_owner' AND RevokedUtc IS NULL;
            IF @pre = 0 AND IS_ROLEMEMBER(N'db_owner', @user) = 0
            BEGIN SET @s = N'ALTER ROLE [db_owner] ADD MEMBER ' + QUOTENAME(@user) + N';'; EXEC sys.sp_executesql @s; SET @added = 1; END
            SET @extended = 1;
        END
        ELSE
        BEGIN
            SET @pre = CASE WHEN IS_ROLEMEMBER(N'db_owner', @user) = 1 THEN 1 ELSE 0 END;
            INSERT INTO [$s].[GrantMarker] (GrantId, UserSid, RoleName, AddedUtc, ExpiresUtc, PreExisting, Reason, Ticket, OpenedBy)
                VALUES (@grant, @sid, N'db_owner', @now, @until, @pre, LEFT(@Reason, 120), LEFT(@Ticket, 40), LEFT(@OpenedBy, 120));
            IF @pre = 0
            BEGIN SET @s = N'ALTER ROLE [db_owner] ADD MEMBER ' + QUOTENAME(@user) + N';'; EXEC sys.sp_executesql @s; SET @added = 1; END
        END
        COMMIT TRANSACTION;
    END
    SELECT (SELECT CASE WHEN @granted = N'setup' THEN @grant END AS grantId, @granted AS level, @Level AS requested, @consent AS consented, @SessionLevel AS sessionLevel,
                   @user AS userName, @added AS rolesAdded, @extended AS extended, ISNULL(@pre, 0) AS preExisting,
                   CONVERT(NVARCHAR(20), (SELECT MAX(ExpiresUtc) FROM [$s].[GrantMarker] WHERE UserSid = @sid AND RevokedUtc IS NULL), 126) + N'Z' AS untilUtc,
                   CASE WHEN IS_ROLEMEMBER(N'pim_support_read', @user) = 1 THEN 1 ELSE 0 END AS readOnly,
                   CASE WHEN IS_ROLEMEMBER(N'db_owner', @user) = 1 THEN 1 ELSE 0 END AS inOwner
            FOR JSON PATH, WITHOUT_ARRAY_WRAPPER) AS result;
END
"@
    $t['usp_SupportRevoke'] = @"
CREATE OR ALTER PROCEDURE [$s].[usp_SupportRevoke]
    @Mode   NVARCHAR(10),
    @Source NVARCHAR(20) = NULL
AS
BEGIN
    -- $m -- framework SECAUDIT-1a 4c. NO principal parameter: only the users the open markers name are touched.
    SET NOCOUNT ON;
    IF @Mode IS NULL OR @Mode NOT IN (N'expired', N'all') THROW 51111, N'usp_SupportRevoke: the mode must be expired or all.', 1;
    DECLARE @now DATETIME2(0) = SYSUTCDATETIME(), @id INT, @sid VARBINARY(85), @role SYSNAME, @pre BIT, @user SYSNAME,
            @s NVARCHAR(400), @err NVARCHAR(400), @spid INT, @ended INT = 0;
    DECLARE @done TABLE (MarkerId INT, GrantId UNIQUEIDENTIFIER, RoleName SYSNAME, UserName SYSNAME NULL, ExpiresUtc DATETIME2(0),
                         PreExisting BIT, Removed BIT, Error NVARCHAR(400) NULL);
    DECLARE @sids TABLE (UserSid VARBINARY(85) PRIMARY KEY);
    DECLARE m CURSOR LOCAL FAST_FORWARD FOR
        SELECT MarkerId, UserSid, RoleName, PreExisting FROM [$s].[GrantMarker]
         WHERE RevokedUtc IS NULL AND (@Mode = N'all' OR ExpiresUtc <= @now);
    OPEN m; FETCH NEXT FROM m INTO @id, @sid, @role, @pre;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        SET @user = (SELECT name FROM sys.database_principals WHERE sid = @sid); SET @err = NULL;
        BEGIN TRY
            BEGIN TRANSACTION;
            -- ONLY a role the grant ADDED (not pre-existing), and only the role the marker names
            IF @pre = 0 AND @user IS NOT NULL AND @role = N'db_owner' AND IS_ROLEMEMBER(@role, @user) = 1
            BEGIN SET @s = N'ALTER ROLE ' + QUOTENAME(@role) + N' DROP MEMBER ' + QUOTENAME(@user) + N';'; EXEC sys.sp_executesql @s; END
            UPDATE [$s].[GrantMarker] SET RevokedUtc = @now, RevokedBy = LEFT(ISNULL(@Source, N'unknown'), 20), Attempts = Attempts + 1, LastError = NULL,
                   CutBefore = CASE WHEN @pre = 0 THEN SYSDATETIME() END
             WHERE MarkerId = @id;
            COMMIT TRANSACTION;
            IF NOT EXISTS (SELECT 1 FROM @sids WHERE UserSid = @sid) INSERT INTO @sids (UserSid) VALUES (@sid);
        END TRY
        BEGIN CATCH
            IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
            SET @err = LEFT(ERROR_MESSAGE(), 400);
            UPDATE [$s].[GrantMarker] SET Attempts = Attempts + 1, LastError = @err WHERE MarkerId = @id;
        END CATCH
        INSERT INTO @done (MarkerId, GrantId, RoleName, UserName, ExpiresUtc, PreExisting, Removed, Error)
            SELECT MarkerId, GrantId, RoleName, @user, ExpiresUtc, PreExisting, CASE WHEN @err IS NULL AND @pre = 0 THEN 1 ELSE 0 END, @err
              FROM [$s].[GrantMarker] WHERE MarkerId = @id;
        FETCH NEXT FROM m INTO @id, @sid, @role, @pre;
    END
    CLOSE m; DEALLOCATE m;
    -- THEN end the Support app's open sessions in this database: a session opened before the end never keeps the right.
    -- Whether this signature may SEE other sessions is said, not assumed: Azure SQL Database shows the database's sessions
    -- with VIEW DATABASE STATE (db_owner has it); a SQL Server instance only with VIEW SERVER STATE (a server right). A
    -- session that could not be ended, or sessions that could not be seen, are reported -- never silently "0 ended".
    DECLARE @canSee BIT = CASE WHEN EXISTS (SELECT 1 FROM fn_my_permissions(NULL, N'SERVER') WHERE permission_name = N'VIEW SERVER STATE')
                                 OR (CONVERT(INT, SERVERPROPERTY('EngineEdition')) IN (5, 8) AND EXISTS (SELECT 1 FROM fn_my_permissions(NULL, N'DATABASE') WHERE permission_name = N'VIEW DATABASE STATE'))
                               THEN 1 ELSE 0 END;
    DECLARE @notEnded INT = 0, @killErr NVARCHAR(400) = NULL, @lg NVARCHAR(256), @olg NVARCHAR(256);
    DECLARE @killed TABLE (SessionId INT, LoginName NVARCHAR(256), OriginalLogin NVARCHAR(256));
    -- also what an earlier close could not cut: a connection from before that close, of a user with no open grant now
    DECLARE @left TABLE (UserSid VARBINARY(85) PRIMARY KEY, CutBefore DATETIME2(3));
    INSERT INTO @left (UserSid, CutBefore)
        SELECT g.UserSid, MAX(g.CutBefore) FROM [$s].[GrantMarker] g WHERE g.CutBefore IS NOT NULL
           AND NOT EXISTS (SELECT 1 FROM [$s].[GrantMarker] o WHERE o.UserSid = g.UserSid AND o.RevokedUtc IS NULL) GROUP BY g.UserSid;
    DECLARE k CURSOR LOCAL FAST_FORWARD FOR
        SELECT es.session_id, es.login_name, es.original_login_name FROM sys.dm_exec_sessions es
         WHERE es.session_id <> @@SPID AND es.is_user_process = 1
           AND EXISTS (SELECT 1 FROM @sids x WHERE x.UserSid = es.original_security_id OR x.UserSid = es.security_id)
        UNION
        SELECT es.session_id, es.login_name, es.original_login_name FROM sys.dm_exec_sessions es
         WHERE es.session_id <> @@SPID AND es.is_user_process = 1
           AND EXISTS (SELECT 1 FROM @left x WHERE es.login_time <= x.CutBefore AND (x.UserSid = es.original_security_id OR x.UserSid = es.security_id));
    OPEN k; FETCH NEXT FROM k INTO @spid, @lg, @olg;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        BEGIN TRY SET @s = N'KILL ' + CAST(@spid AS NVARCHAR(10)) + N';'; EXEC (@s); SET @ended = @ended + 1; INSERT INTO @killed VALUES (@spid, @lg, @olg); END TRY
        BEGIN CATCH SET @notEnded = @notEnded + 1; SET @killErr = LEFT(ERROR_MESSAGE(), 400); END CATCH
        FETCH NEXT FROM k INTO @spid, @lg, @olg;
    END
    CLOSE k; DEALLOCATE k;
    -- nothing is left only when the connections could be seen and every one was ended; else the next run tries again
    IF @canSee = 1 AND @notEnded = 0 UPDATE [$s].[GrantMarker] SET CutBefore = NULL WHERE CutBefore IS NOT NULL AND UserSid IN (SELECT UserSid FROM @left);
    SELECT (SELECT (SELECT COUNT(*) FROM [$s].[GrantMarker] g WHERE g.CutBefore IS NOT NULL AND g.UserSid IN (SELECT UserSid FROM @left)) AS cutPending, @Mode AS mode, (SELECT COUNT(*) FROM @done) AS found, @ended AS sessionsEnded, @notEnded AS sessionsNotEnded,
                   @canSee AS sessionsChecked, @killErr AS sessionError,
                   (SELECT SessionId AS id, LoginName AS login, OriginalLogin AS originalLogin FROM @killed FOR JSON PATH) AS endedSessions,
                   (SELECT GrantId AS grantId, RoleName AS role, UserName AS userName, CONVERT(NVARCHAR(20), ExpiresUtc, 126) + N'Z' AS expiresUtc,
                           PreExisting AS preExisting, Removed AS removed FROM @done WHERE Error IS NULL FOR JSON PATH) AS revoked,
                   (SELECT GrantId AS grantId, RoleName AS role, UserName AS userName, CONVERT(NVARCHAR(20), ExpiresUtc, 126) + N'Z' AS expiresUtc,
                           Error AS error FROM @done WHERE Error IS NOT NULL FOR JSON PATH) AS failed,
                   (SELECT RoleName AS role, CONVERT(NVARCHAR(20), ExpiresUtc, 126) + N'Z' AS expiresUtc FROM [$s].[GrantMarker]
                     WHERE RevokedUtc IS NULL FOR JSON PATH) AS [open]
            FOR JSON PATH, WITHOUT_ARRAY_WRAPPER) AS result;
END
"@
    $t['usp_SupportState'] = @"
CREATE OR ALTER PROCEDURE [$s].[usp_SupportState]
AS
BEGIN
    -- $m -- framework SECAUDIT-1a 4c. Read-only. NO parameter at all.
    SET NOCOUNT ON;
    DECLARE @app UNIQUEIDENTIFIER, @consent NVARCHAR(20), @sid VARBINARY(16), @user SYSNAME, @setBy NVARCHAR(120);
    SELECT @app = SupportAppId, @consent = ConsentLevel, @setBy = SetBy FROM [$s].[Consent] WHERE Id = 1;
    IF @app IS NOT NULL BEGIN SET @sid = CAST(@app AS VARBINARY(16)); SELECT @user = name FROM sys.database_principals WHERE sid = @sid; END
    -- SUPPORT-CONNECTION-LEFT-1: a grant is closed, and a connection from before may still hold the right. cutPending = grants of which that is
    -- not settled; connectionsLeft = how many such connections there are, left out when this signature may not see them.
    DECLARE @pending INT = 0, @connections INT = 0;
    SELECT @pending = COUNT(*) FROM [$s].[GrantMarker] g WHERE g.CutBefore IS NOT NULL
       AND NOT EXISTS (SELECT 1 FROM [$s].[GrantMarker] o WHERE o.UserSid = g.UserSid AND o.RevokedUtc IS NULL);
    IF @pending > 0
    BEGIN
        IF EXISTS (SELECT 1 FROM fn_my_permissions(NULL, N'SERVER') WHERE permission_name = N'VIEW SERVER STATE')
           OR (CONVERT(INT, SERVERPROPERTY('EngineEdition')) IN (5, 8) AND EXISTS (SELECT 1 FROM fn_my_permissions(NULL, N'DATABASE') WHERE permission_name = N'VIEW DATABASE STATE'))
            SELECT @connections = COUNT(*) FROM sys.dm_exec_sessions es WHERE es.session_id <> @@SPID AND es.is_user_process = 1
               AND EXISTS (SELECT 1 FROM [$s].[GrantMarker] g WHERE es.login_time <= g.CutBefore AND (g.UserSid = es.original_security_id OR g.UserSid = es.security_id)
                              AND NOT EXISTS (SELECT 1 FROM [$s].[GrantMarker] o WHERE o.UserSid = g.UserSid AND o.RevokedUtc IS NULL));
        ELSE SET @connections = NULL;
    END
    -- v2: readOnly = the standing read role pim_support_read; appId + userExists (does the Support user exist at all) and
    -- legacyReader (still in v1's db_datareader) let the updater decide from facts, never from a guess.
    -- v6 (SUPPORT-OBJECTS-REFRESH-1): moduleMark = this module's own version line, a constant (the updater compares it).
    SELECT (SELECT ISNULL(@consent, N'none') AS consented,
                   @pending AS cutPending, @connections AS connectionsLeft,
                   N'$m' AS moduleMark,
                   CONVERT(NVARCHAR(36), @app) AS appId,
                   -- R8-02: the customer withdrew the support access here (the support access script, -Remove): never re-created from the channel
                   CASE WHEN @consent = N'none' AND @setBy = N'$(Get-PimSupportJitWithdrawnBy)' THEN 1 ELSE 0 END AS withdrawn,
                   CASE WHEN @user IS NOT NULL THEN 1 ELSE 0 END AS userExists,
                   CASE WHEN @user IS NOT NULL AND IS_ROLEMEMBER(N'pim_support_read', @user) = 1 THEN 1 ELSE 0 END AS readOnly,
                   CASE WHEN @user IS NOT NULL AND IS_ROLEMEMBER(N'db_datareader', @user) = 1 THEN 1 ELSE 0 END AS legacyReader,
                   CASE WHEN @user IS NOT NULL AND IS_ROLEMEMBER(N'db_owner', @user) = 1 THEN 1 ELSE 0 END AS inOwner,
                   (SELECT COUNT(*) FROM [$s].[GrantMarker] WHERE RevokedUtc IS NULL) AS openMarkers,
                   (SELECT COUNT(*) FROM [$s].[GrantMarker] WHERE RevokedUtc IS NULL AND ExpiresUtc <= SYSUTCDATETIME()) AS expiredOpen,
                   (SELECT COUNT(*) FROM [$s].[GrantMarker] mk WHERE mk.RevokedUtc IS NULL AND mk.PreExisting = 0
                       AND NOT EXISTS (SELECT 1 FROM sys.database_role_members rm JOIN sys.database_principals r ON r.principal_id = rm.role_principal_id
                                       JOIN sys.database_principals p ON p.principal_id = rm.member_principal_id WHERE r.name COLLATE DATABASE_DEFAULT = mk.RoleName AND p.sid = mk.UserSid)) AS halfDone,
                   CONVERT(NVARCHAR(20), (SELECT MAX(ExpiresUtc) FROM [$s].[GrantMarker] WHERE RevokedUtc IS NULL), 126) + N'Z' AS jitUntil,
                   CONVERT(NVARCHAR(20), (SELECT MIN(AddedUtc) FROM [$s].[GrantMarker] WHERE RevokedUtc IS NULL), 126) + N'Z' AS jitOpenedUtc,
                   (SELECT COUNT(*) FROM [$s].[GrantMarker] WHERE AddedUtc >= DATEADD(HOUR, -24, SYSUTCDATETIME())) AS opened24h,
                   (SELECT COUNT(*) FROM [$s].[GrantMarker] WHERE RevokedUtc >= DATEADD(HOUR, -24, SYSUTCDATETIME())) AS closed24h,
                   -- 3.1.96: what an updater without db_owner cannot read itself -- the token tables and how many the read role is kept out
                   -- of, its own right on the close procedure, and who is in db_owner (names; me = the caller)
                   (SELECT COUNT(*) FROM sys.objects tt WHERE tt.schema_id = SCHEMA_ID(N'pim') AND tt.type = 'U' AND tt.name IN ($tin)) AS tokenTables,
                   (SELECT COUNT(*) FROM sys.database_permissions td WHERE td.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'pim_support_read') AND td.class = 1 AND td.permission_name = N'SELECT'
                       AND td.state = 'D' AND OBJECT_SCHEMA_NAME(td.major_id) = N'pim' AND OBJECT_NAME(td.major_id) IN ($tin)) AS tokenDenies,
                   -- R8-01: the read role's write denies on the markers + the consent ($wNeed when all in place)
                   (SELECT COUNT(*) FROM sys.database_permissions wd WHERE wd.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'pim_support_read') AND wd.class = 1 AND wd.state = 'D'
                       AND OBJECT_SCHEMA_NAME(wd.major_id) = N'$s' AND OBJECT_NAME(wd.major_id) IN ($win)) AS markerDenies,
                   $wNeed AS markerDeniesNeeded,
                   CASE WHEN DATABASE_PRINCIPAL_ID(N'pim_updater') IS NULL THEN NULL
                        WHEN EXISTS (SELECT 1 FROM sys.database_permissions ur WHERE ur.class = 1 AND ur.major_id = OBJECT_ID(N'[$s].[usp_SupportRevoke]') AND ur.permission_name = N'EXECUTE'
                                        AND ur.state IN ('G', 'W') AND ur.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'pim_updater')) THEN 1 ELSE 0 END AS updaterMayRevoke,
                   (SELECT op.name AS name, op.type AS type, CASE WHEN op.sid = @sid THEN 1 ELSE 0 END AS support, CASE WHEN op.principal_id = DATABASE_PRINCIPAL_ID() THEN 1 ELSE 0 END AS me
                      FROM sys.database_role_members om JOIN sys.database_principals og ON og.principal_id = om.role_principal_id JOIN sys.database_principals op ON op.principal_id = om.member_principal_id
                     WHERE og.name = N'db_owner' ORDER BY op.name FOR JSON PATH) AS dbOwners,
                   @user AS userName,
                   -- 3.1.118: rights nobody planned, by name -- reported, never taken back. Who may run a support procedure and should not;
                   -- what the read role holds beyond reading the product schemas (a right on one column passes a deny on its table)
                   (SELECT USER_NAME(xe.grantee_principal_id) AS name, OBJECT_NAME(xe.major_id) AS obj FROM sys.database_permissions xe
                     WHERE xe.class = 1 AND xe.permission_name = N'EXECUTE' AND xe.state IN ('G', 'W') AND OBJECT_SCHEMA_NAME(xe.major_id) = N'$s'
                       AND NOT (OBJECT_NAME(xe.major_id) IN (N'usp_SupportRevoke', N'usp_SupportState') AND USER_NAME(xe.grantee_principal_id) IN (N'pim_engine', N'pim_web', N'pim_updater'))
                       AND NOT (OBJECT_NAME(xe.major_id) = N'usp_SupportSqlVersion' AND USER_NAME(xe.grantee_principal_id) = N'pim_updater')
                       AND NOT (OBJECT_NAME(xe.major_id) = N'usp_SupportState' AND USER_NAME(xe.grantee_principal_id) LIKE N'id-pim-support-read%') FOR JSON PATH) AS execExtra,
                   (SELECT xr.permission_name AS perm, CASE xr.class WHEN 0 THEN N'the database' WHEN 3 THEN N'schema ' + SCHEMA_NAME(xr.major_id)
                           ELSE OBJECT_SCHEMA_NAME(xr.major_id) + N'.' + OBJECT_NAME(xr.major_id) END AS obj, COL_NAME(xr.major_id, NULLIF(xr.minor_id, 0)) AS col
                      FROM sys.database_permissions xr
                     WHERE xr.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'pim_support_read') AND xr.state IN ('G', 'W') AND xr.class IN (0, 1, 3) AND xr.permission_name <> N'CONNECT'
                       AND NOT (xr.class = 3 AND xr.permission_name = N'SELECT' AND SCHEMA_NAME(xr.major_id) IN (N'pim', N'platform')) FOR JSON PATH) AS roleExtra,
                   -- real SQL (test VM 2026-11-02): the schema deny does not stop a DDL-admin member from making a NEW object in this
                   -- schema. Such an object is never signed and nobody may run it -- but it is REPORTED, never left unseen.
                   (SELECT COUNT(*) FROM sys.objects o WHERE o.schema_id = SCHEMA_ID(N'$s') AND o.type IN ('U', 'V', 'P', 'PC', 'FN', 'IF', 'TF', 'TR', 'SN')
                       AND o.name NOT IN (N'Consent', N'GrantMarker', N'usp_SupportGrant', N'usp_SupportRevoke', N'usp_SupportState', N'usp_SupportSqlVersion')) AS foreignObjects
            FOR JSON PATH, WITHOUT_ARRAY_WRAPPER) AS result;
END
"@
    return $t[$Name]
}

function Get-PimSupportJitExecuteGrants {
    <#
      PURE. Who may EXECUTE which support procedure, one GRANT per line -- the ONE list. It is part of the support SQL text
      (Get-PimSupportJitSqlText), so a right added here changes the support SQL version and reaches every existing install through
      the refresh (SUPPORT-OBJECTS-REFRESH-1). usp_SupportGrant is granted to nobody: only the owner-level job opens.
      UPDATER-REVOKE-GRANT-IN-SETUP-1 (3.1.97, owner decision 4d0824ec): the updater also runs the signed revoke (its sweep of ended
      support grants, PIM-UpdaterSupportSweep.ps1) -- that one procedure, through its role pim_updater, never through db_owner.
    #>
    $s = Get-PimSupportJitSchemaName; $vp = Get-PimSupportJitSqlVersionProcedureName
    return @(@(
        @('pim_engine', 'usp_SupportRevoke'), @('pim_engine', 'usp_SupportState'),
        @('pim_web', 'usp_SupportRevoke'), @('pim_web', 'usp_SupportState'),
        @('pim_updater', 'usp_SupportRevoke'), @('pim_updater', 'usp_SupportState'),
        # SUPPORT-SQL-VERSION-1: the version procedure -- the UPDATER only (framework naming-standard.json id-pim-updater sql rights)
        @('pim_updater', $vp)
    ) | ForEach-Object { "IF DATABASE_PRINCIPAL_ID(N'$($_[0])') IS NOT NULL GRANT EXECUTE ON OBJECT::[$s].[$($_[1])] TO [$($_[0])];" })
}

function Get-PimSupportJitRightsLines {
    <#
      PURE. EVERY right the install step sets on the support objects, one statement each -- what the last two install batches
      run AND part of the hashed support SQL text, so a change of any of them reaches every install (3.1.97 review).
        objects  the three procedures, the two tables, the schema: ALTER denied to public; their EXECUTE grants. The engine's v1 right on the
                 open and any other grantee stay (NO-RIGHT-TAKEN-1) and are reported by name (Get-PimSupportJitState, execExtra)
        version  the version procedure: ALTER denied to public, EXECUTE for the updater's role only -- any other grantee is reported
    #>
    param([Parameter(Mandatory)][ValidateSet('objects', 'version')][string]$Part)
    $s = Get-PimSupportJitSchemaName; $vp = Get-PimSupportJitSqlVersionProcedureName
    $grants = @(Get-PimSupportJitExecuteGrants)
    if ($Part -eq 'objects') {
        return @(@(@(Get-PimSupportJitProcedureNames) + @('Consent', 'GrantMarker') | ForEach-Object { "DENY ALTER ON OBJECT::[$s].[$_] TO [public];" }) +
                 @("DENY ALTER ON SCHEMA::[$s] TO [public];") + @($grants | Where-Object { -not $_.Contains("[$vp]") }))
    }
    # the version procedure is made in the SAME batch: its rights run as dynamic SQL, after it is there
    return @(@("EXEC(N'DENY ALTER ON OBJECT::[$s].[$vp] TO [public];');") +
             @($grants | Where-Object { $_.Contains("[$vp]") } | ForEach-Object { "EXEC(N'$($_.Replace("'", "''"))');" }))
}

function Get-PimSupportJitSqlText {
    <#
      PURE. SUPPORT-SQL-VERSION-1: THE support SQL text whose SHA-256 is this release's support SQL version -- the schema + the two
      tables with their migrations (Get-PimSupportJitTableSql), the read role (Get-PimSupportJitReadRoleSql), the three signed
      procedures (Get-PimSupportJitProcedureText, in Get-PimSupportJitProcedureNames order) and, from 3.1.97, every right the step
      sets (Get-PimSupportJitRightsLines), each with LF line ends (the same text whatever line ends the file was checked
      out with), joined by one LF. The version procedure itself is NOT part of it (it carries the hash).
    #>
    $parts = @((Get-PimSupportJitTableSql), (Get-PimSupportJitReadRoleSql)) + @(Get-PimSupportJitProcedureNames | ForEach-Object { Get-PimSupportJitProcedureText -Name $_ }) + @(Get-PimSupportJitRightsLines -Part objects) + @(Get-PimSupportJitRightsLines -Part version)
    return ((@($parts) | ForEach-Object { "$_".Replace("`r`n", "`n").Replace("`r", "`n") }) -join "`n")
}

function Get-PimSupportJitSqlHash {
    <# PURE. SUPPORT-SQL-VERSION-1: the SHA-256 (64 lower-case hex) of -Text (UTF-8); no -Text = this release's support SQL text
       (Get-PimSupportJitSqlText). Stable for the same text, another value for any change of it. #>
    param([AllowNull()][object]$Text = $null)
    $t = if ($PSBoundParameters.ContainsKey('Text') -and $null -ne $Text) { "$Text" } else { Get-PimSupportJitSqlText }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $bytes = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($t)) } finally { $sha.Dispose() }
    return ((@($bytes) | ForEach-Object { $_.ToString('x2') }) -join '')
}

function Get-PimSupportJitSqlVersionProcedureText {
    <#
      PURE. SUPPORT-SQL-VERSION-1: [pimsupport].[usp_SupportSqlVersion] -- NO parameter, reads NO table; its body is ONLY one
      constant SELECT of the release's SHA-256 of the support SQL text (-Hash, default this release's). Signed with the other
      three; EXECUTE for the updater's role only (Get-PimSupportJitInstallBatches). A -Hash that is not 64 lower-case hex throws.
    #>
    param([string]$Hash = '')
    if (-not "$Hash") { $Hash = Get-PimSupportJitSqlHash }
    if ("$Hash" -cnotmatch '^[0-9a-f]{64}$') { throw "Get-PimSupportJitSqlVersionProcedureText: '$Hash' is not a SHA-256 (64 lower-case hex)." }
    $s = Get-PimSupportJitSchemaName; $v = Get-PimSupportJitSqlVersionProcedureName
    return "CREATE OR ALTER PROCEDURE [$s].[$v]`nAS`n    SELECT N'$Hash' AS supportSqlVersion;`n"
}

function Get-PimSupportJitInstallBatches {
    <#
      PURE. THE SUPPORT-SESSION STEP (4c: one per existing install; the updater cannot), run by an OWNER-LEVEL sign-in.
      Idempotent. Batches, in order:
        1 the schema + the two tables
        2 the consent (the customer's level for this Support app), written here and nowhere else
        3 the STANDING read-only user of the Support app (4a: before any admin right is made just-in-time)
        4 the three procedures (only when missing or another version -- re-creating one drops its signature)
        5 the rights on them (Get-PimSupportJitRightsLines): ALTER on the procedures and on the schema DENIED to public; EXECUTE for the engine role (revoke, state: the
          heartbeat sweeps), the web role (revoke, state: the Manager sweeps) and the updater role (revoke: it sweeps too; state: it
          decides from Invardia's consent channel). v2 (OPEN-01): the ENGINE no longer opens anything -- it is not granted the grant
          procedure (one it still holds is reported by name); only this owner-level job path opens (framework "SUPPORT ACCESS" point 2).
        6 LAST, ALL OR NOTHING (one transaction, 3.1.97 review): SIGN when any is unsigned or the version is not this release's --
          earlier signers out (3.1.98: every signature an earlier signer made is dropped before its certificate), a NEW certificate (random password made inside SQL, never returned), its user a db_owner member, the
          version procedure made, ADD SIGNATURE to all four, the private key REMOVED, the version procedure's rights. So the version
          answers this release only when everything before it and the signing is in place; a failure anywhere leaves the old answer,
          which the updater reads as 'differs' and tries again.
      v2 (OPEN-01): the read role pim_support_read (SELECT on pim + platform, nothing else) is made in batch 1; a v1 consent
      (read / owner) is MAPPED to troubleshoot / setup, never widened, and the v1 read-only role db_datareader stays
      where the Support user still holds it (reported, NO-RIGHT-TAKEN-1). Consent none: every open grant is closed (the signed revoke)
      and the Support user is REMOVED (no Support database user at all).
    #>
    # -KeepRecordedConsent (CONSENT-KEPT-1, security review 3.1.97): a run opened by the Invardia Support app -- the consent row is
    # INSERTED when there is none, never UPDATED (the consent level is the customer's; Invoke-PimSupportJitInstall refuses a different
    # level before any batch runs)
    # -KeepWithdrawal: a run on Invardia's answer (the update job's). A withdrawal by the customer always wins: the consent row stays as it is and
    # the batch THROWS, so the step ends before the Support user is made. The check and
    # the consent row are one batch, the Support user is made in the next one. A withdrawal stays on record at every moment, and
    # each run of the update job goes by it.
    param([Parameter(Mandatory)][string]$SupportAppId, [Parameter(Mandatory)][ValidateSet('none', 'troubleshoot', 'setup', 'read', 'owner')][string]$ConsentLevel,
          [string]$UserName = 'invardia-support', [string]$SetBy = '', [switch]$KeepRecordedConsent, [switch]$KeepWithdrawal)
    $g = [guid]::Empty
    if (-not [guid]::TryParse("$SupportAppId".Trim(), [ref]$g) -or $g -eq [guid]::Empty) { throw "Get-PimSupportJitInstallBatches: '$SupportAppId' is not an application (client) id." }
    if (-not (Test-PimSupportJitUserName -Name $UserName)) { throw "Get-PimSupportJitInstallBatches: '$UserName' is not a safe database user name." }
    $ConsentLevel = ConvertTo-PimSupportJitLevel $ConsentLevel
    $s = Get-PimSupportJitSchemaName; $m = Get-PimSupportJitVersionMark; $pfx = Get-PimSupportJitSignerPrefix
    $ro = Get-PimSupportJitReadOnlyRole; $legacy = Get-PimSupportJitLegacyReadOnlyRole
    $procs = @(Get-PimSupportJitProcedureNames)
    $b = New-Object System.Collections.Generic.List[string]
    [void]$b.Add((Get-PimSupportJitTableSql) + "`n" + (Get-PimSupportJitReadRoleSql))
    $by = ConvertTo-PimSupportJitSqlText -Text (ConvertTo-PimSupportJitText -Text $SetBy -Max 120)
    if ($by -eq 'NULL') { $by = "N'support-session step'" }
    $keepW = [bool]($KeepWithdrawal -and $ConsentLevel -ne 'none'); $wd = "t.ConsentLevel = N'none' AND t.SetBy = N'$(Get-PimSupportJitWithdrawnBy)'"
    [void]$b.Add(@"
MERGE [$s].[Consent] AS t
USING (SELECT CAST(1 AS TINYINT) AS Id, CAST('$g' AS UNIQUEIDENTIFIER) AS SupportAppId, $(ConvertTo-PimSupportJitSqlText -Text $UserName) AS UserName, N'$ConsentLevel' AS ConsentLevel) AS v ON t.Id = v.Id
$(if (-not $KeepRecordedConsent) { "WHEN MATCHED$(if ($keepW) { " AND NOT ($wd)" }) THEN UPDATE SET SupportAppId = v.SupportAppId, UserName = v.UserName, ConsentLevel = v.ConsentLevel, SetUtc = SYSUTCDATETIME(), SetBy = CASE WHEN v.ConsentLevel = N'none' AND t.ConsentLevel = N'none' AND t.SetBy = N'$(Get-PimSupportJitWithdrawnBy)' THEN t.SetBy ELSE $by END`n" })WHEN NOT MATCHED THEN INSERT (Id, SupportAppId, UserName, ConsentLevel, SetUtc, SetBy) VALUES (v.Id, v.SupportAppId, v.UserName, v.ConsentLevel, SYSUTCDATETIME(), $by);
$(if ($keepW) { "IF EXISTS (SELECT 1 FROM [$s].[Consent] t WHERE t.Id = 1 AND $wd) THROW 51122, 'the customer withdrew the support access here: only a new consent given by the customer brings it back. Nothing was changed.', 1;" })
"@)
    if ($ConsentLevel -ne 'none') {
        $q = '[' + "$UserName".Replace(']', ']]') + ']'
        [void]$b.Add(@"
-- [pimsupport] the Support app's STANDING read-only user (4a: before any admin right is made just-in-time)
DECLARE @sid VARBINARY(16) = CAST(CAST('$g' AS UNIQUEIDENTIFIER) AS VARBINARY(16)), @n SYSNAME, @q NVARCHAR(400);
IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE sid = @sid)
    CREATE USER $q WITH SID = 0x$((@($g.ToByteArray()) | ForEach-Object { $_.ToString('X2') }) -join ''), TYPE = E;
SELECT @n = name FROM sys.database_principals WHERE sid = @sid;
IF @n IS NOT NULL AND ISNULL(IS_ROLEMEMBER(N'$ro', @n), 0) = 0 BEGIN SET @q = N'ALTER ROLE [$ro] ADD MEMBER ' + QUOTENAME(@n) + N';'; EXEC sys.sp_executesql @q; END
-- NO-RIGHT-TAKEN-1 (3.1.118): the read role of an earlier version ([$legacy]) stays where the user is in it; nothing gives it anew
"@)
    }
    # SUPPORT-SQL-VERSION-1: a procedure is re-created when it is missing, on another version line, OR when the installed version
    # procedure does not answer THIS release's hash (a text change without a new version line is re-created too); the version
    # procedure goes LAST (after the three), so it answers the new hash only once they are in place
    $vp = Get-PimSupportJitSqlVersionProcedureName; $h = Get-PimSupportJitSqlHash
    foreach ($p in $procs) {
        $txt = (Get-PimSupportJitProcedureText -Name $p).Replace("'", "''")
        [void]$b.Add(@"
IF OBJECT_ID(N'[$s].[$p]') IS NULL OR ISNULL(OBJECT_DEFINITION(OBJECT_ID(N'[$s].[$p]')), N'') NOT LIKE N'%$m%' OR ISNULL(OBJECT_DEFINITION(OBJECT_ID(N'[$s].[$vp]')), N'') NOT LIKE N'%$h%'
    EXEC sys.sp_executesql N'$txt';
"@)
    }
    $vtxt = (Get-PimSupportJitSqlVersionProcedureText -Hash $h).Replace("'", "''")
    [void]$b.Add((@(Get-PimSupportJitRightsLines -Part objects) -join "`n"))
    $procs = @($procs) + @($vp)     # signed, ALTER denied: all four
    $unsigned = @($procs | ForEach-Object { "NOT EXISTS (SELECT 1 FROM sys.crypt_properties cp JOIN sys.certificates c ON c.thumbprint = cp.thumbprint WHERE cp.major_id = OBJECT_ID(N'[$s].[$_]') AND c.name LIKE N'$pfx%')" }) -join "`n   OR "
    $signLines = @($procs | ForEach-Object { "    SET @s = N'ADD SIGNATURE TO [$s].[$_] BY CERTIFICATE ' + QUOTENAME(@cert) + N' WITH PASSWORD = ' + QUOTENAME(@pw, '''') + N';'; EXEC sys.sp_executesql @s;" }) -join "`n"
    $verRights = @(Get-PimSupportJitRightsLines -Part version) -join "`n"
    [void]$b.Add(@"
SET XACT_ABORT ON;
BEGIN TRANSACTION;
IF ISNULL(OBJECT_DEFINITION(OBJECT_ID(N'[$s].[$vp]')), N'') NOT LIKE N'%$h%'
   OR $unsigned
BEGIN
    DECLARE @old SYSNAME, @s NVARCHAR(MAX), @tp VARBINARY(32), @sig NVARCHAR(MAX);
    DECLARE oldc CURSOR LOCAL FAST_FORWARD FOR SELECT name FROM sys.certificates WHERE name LIKE N'$pfx%';
    OPEN oldc; FETCH NEXT FROM oldc INTO @old;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        -- 3.1.98 (SIGNER-DROP-1, live 2026-12-18): EVERY signature the earlier signer made goes FIRST -- on an install that is
        -- still signed by it (the version procedure is not re-created until below; any object of any schema), DROP CERTIFICATE
        -- is otherwise refused ("one or more entities are either signed or encrypted using it") and the whole step rolls back
        SET @tp = (SELECT thumbprint FROM sys.certificates WHERE name = @old);
        DECLARE sigc CURSOR LOCAL STATIC FOR
            SELECT N'DROP ' + CASE WHEN cp.crypt_type = 'CPVC' THEN N'COUNTER ' ELSE N'' END + N'SIGNATURE FROM '
                 + QUOTENAME(OBJECT_SCHEMA_NAME(cp.major_id)) + N'.' + QUOTENAME(OBJECT_NAME(cp.major_id))
                 + N' BY CERTIFICATE ' + QUOTENAME(@old) + N';'
              FROM sys.crypt_properties cp
             WHERE cp.class = 1 AND cp.thumbprint = @tp AND cp.crypt_type IN ('SPVC', 'CPVC');
        OPEN sigc; FETCH NEXT FROM sigc INTO @sig;
        WHILE @@FETCH_STATUS = 0
        BEGIN
            EXEC sys.sp_executesql @sig;
            FETCH NEXT FROM sigc INTO @sig;
        END
        CLOSE sigc; DEALLOCATE sigc;
        -- an EARLIER signer of these procedures only (its certificate name): its user leaves db_owner and goes with it
        IF DATABASE_PRINCIPAL_ID(@old) IS NOT NULL
        BEGIN
            IF IS_ROLEMEMBER(N'db_owner', @old) = 1 BEGIN SET @s = N'ALTER ROLE [db_owner] DROP MEMBER ' + QUOTENAME(@old) + N';'; EXEC sys.sp_executesql @s; END
            SET @s = N'DROP USER ' + QUOTENAME(@old) + N';'; EXEC sys.sp_executesql @s;
        END
        SET @s = N'DROP CERTIFICATE ' + QUOTENAME(@old) + N';'; EXEC sys.sp_executesql @s;
        FETCH NEXT FROM oldc INTO @old;
    END
    CLOSE oldc; DEALLOCATE oldc;
    DECLARE @cert SYSNAME = N'${pfx}_' + FORMAT(SYSUTCDATETIME(), 'yyyyMMddHHmmss');
    DECLARE @pw NVARCHAR(200) = CONVERT(NVARCHAR(36), NEWID()) + N'Pa1!' + CONVERT(NVARCHAR(36), NEWID());
    SET @s = N'CREATE CERTIFICATE ' + QUOTENAME(@cert) + N' ENCRYPTION BY PASSWORD = ' + QUOTENAME(@pw, '''')
           + N' WITH SUBJECT = ''PIM Manager support access procedure signer'', EXPIRY_DATE = ''20991231'';';
    EXEC sys.sp_executesql @s;
    SET @s = N'CREATE USER ' + QUOTENAME(@cert) + N' FROM CERTIFICATE ' + QUOTENAME(@cert) + N';'; EXEC sys.sp_executesql @s;
    SET @s = N'ALTER ROLE [db_owner] ADD MEMBER ' + QUOTENAME(@cert) + N';'; EXEC sys.sp_executesql @s;
    EXEC sys.sp_executesql N'$vtxt';
$signLines
    SET @s = N'ALTER CERTIFICATE ' + QUOTENAME(@cert) + N' REMOVE PRIVATE KEY;'; EXEC sys.sp_executesql @s;
END
$verRights
COMMIT TRANSACTION;
SET XACT_ABORT OFF;
"@)
    if ($ConsentLevel -eq 'none') {
        # consent none: NO Support database user at all -- every open grant closed through the signed revoke (only roles a
        # grant added; the Support app's sessions ended), then the user removed (its role memberships go with it)
        [void]$b.Add("EXEC [$s].[usp_SupportRevoke] @Mode = N'all', @Source = N'consent-none';")
        [void]$b.Add(@"
-- [pimsupport] consent none: the Support app's database user is removed
DECLARE @sid VARBINARY(16) = CAST(CAST('$g' AS UNIQUEIDENTIFIER) AS VARBINARY(16)), @n SYSNAME, @q NVARCHAR(400);
SELECT @n = name FROM sys.database_principals WHERE sid = @sid AND type IN ('E', 'X', 'S', 'U');
-- the Support app's OWN open sessions in this database end first (also the read-only user's, which the signed revoke does not
-- touch when no grant was open): a session opened before the removal never keeps reading. A session that cannot be ended
-- does not stop the removal.
IF @n IS NOT NULL
BEGIN
    DECLARE @ks INT, @kq NVARCHAR(40);
    DECLARE kc CURSOR LOCAL FAST_FORWARD FOR
        SELECT es.session_id FROM sys.dm_exec_sessions es
         WHERE es.session_id <> @@SPID AND es.is_user_process = 1 AND (es.original_security_id = @sid OR es.security_id = @sid);
    OPEN kc; FETCH NEXT FROM kc INTO @ks;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        BEGIN TRY SET @kq = N'KILL ' + CAST(@ks AS NVARCHAR(10)) + N';'; EXEC (@kq); END TRY BEGIN CATCH END CATCH
        FETCH NEXT FROM kc INTO @ks;
    END
    CLOSE kc; DEALLOCATE kc;
END
IF @n IS NOT NULL BEGIN SET @q = N'DROP USER ' + QUOTENAME(@n) + N';'; EXEC sys.sp_executesql @q; END
"@)
    }
    return @($b.ToArray())
}

function Get-PimSupportJitUninstallBatches {
    <#
      PURE. THE UNDO of the support-session step, run by the same OWNER-LEVEL sign-in. Batches, in order:
        1 REFUSED while any grant is open (close it first: usp_SupportRevoke @Mode = all) -- an undo never leaves a role
          that a marker would have taken back
        2 the denies taken back (ALTER on the procedures, the tables, the schema), the three procedures and the two tables
          dropped
        3 the signer: its certificate user leaves db_owner and goes, the certificate goes
        4 the schema, when nothing else is in it
      The Support app's user and its read-only access STAY (4a: the standing read-only path is never removed by this).
    #>
    $s = Get-PimSupportJitSchemaName; $pfx = Get-PimSupportJitSignerPrefix
    $objs = @(Get-PimSupportJitProcedureNames) + @((Get-PimSupportJitSqlVersionProcedureName), 'GrantMarker', 'Consent')
    $b = New-Object System.Collections.Generic.List[string]
    # every statement that names an object of the schema runs as dynamic SQL: on a database without them (a second undo, a
    # never-installed one) the batch must still compile -- real SQL (test VM 2026-11-02)
    [void]$b.Add(@"
DECLARE @open INT = 0;
IF OBJECT_ID(N'[$s].[GrantMarker]') IS NOT NULL
    EXEC sys.sp_executesql N'SELECT @o = COUNT(*) FROM [$s].[GrantMarker] WHERE RevokedUtc IS NULL;', N'@o INT OUTPUT', @o = @open OUTPUT;
IF @open > 0
    THROW 51121, N'uninstall: a time-limited support access is still open -- close it first (usp_SupportRevoke @Mode = all); nothing was changed.', 1;
"@)
    $l = New-Object System.Collections.Generic.List[string]
    foreach ($o in $objs) { $l.Add("IF OBJECT_ID(N'[$s].[$o]') IS NOT NULL EXEC(N'REVOKE ALTER ON OBJECT::[$s].[$o] FROM [public];');") }
    $l.Add("IF SCHEMA_ID(N'$s') IS NOT NULL EXEC(N'REVOKE ALTER ON SCHEMA::[$s] FROM [public];');")
    foreach ($p in @(Get-PimSupportJitProcedureNames) + @(Get-PimSupportJitSqlVersionProcedureName)) { $l.Add("IF OBJECT_ID(N'[$s].[$p]') IS NOT NULL EXEC(N'DROP PROCEDURE [$s].[$p];');") }
    $l.Add("IF OBJECT_ID(N'[$s].[GrantMarker]') IS NOT NULL EXEC(N'DROP TABLE [$s].[GrantMarker];');")
    $l.Add("IF OBJECT_ID(N'[$s].[Consent]') IS NOT NULL EXEC(N'DROP TABLE [$s].[Consent];');")
    [void]$b.Add($l -join "`r`n")
    [void]$b.Add(@"
DECLARE @old SYSNAME, @x NVARCHAR(MAX);
DECLARE oldc CURSOR LOCAL FAST_FORWARD FOR SELECT name FROM sys.certificates WHERE name LIKE N'$pfx%';
OPEN oldc; FETCH NEXT FROM oldc INTO @old;
WHILE @@FETCH_STATUS = 0
BEGIN
    -- the SIGNER of these procedures only (its certificate name): its user leaves db_owner and goes with it
    IF DATABASE_PRINCIPAL_ID(@old) IS NOT NULL
    BEGIN
        IF IS_ROLEMEMBER(N'db_owner', @old) = 1 BEGIN SET @x = N'ALTER ROLE [db_owner] DROP MEMBER ' + QUOTENAME(@old) + N';'; EXEC sys.sp_executesql @x; END
        SET @x = N'DROP USER ' + QUOTENAME(@old) + N';'; EXEC sys.sp_executesql @x;
    END
    SET @x = N'DROP CERTIFICATE ' + QUOTENAME(@old) + N';'; EXEC sys.sp_executesql @x;
    FETCH NEXT FROM oldc INTO @old;
END
CLOSE oldc; DEALLOCATE oldc;
"@)
    [void]$b.Add("IF SCHEMA_ID(N'$s') IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sys.objects WHERE schema_id = SCHEMA_ID(N'$s')) EXEC(N'DROP SCHEMA [$s];');")
    return @($b.ToArray())
}

function Get-PimSupportJitInstallFactsSql {
    # PURE. ONE read-only JSON scalar: is the step in place? (procedures current + signed by the signer, the private key
    # removed, the signer a db_owner member, ALTER denied to public on each, the consent level, the read-only user).
    $s = Get-PimSupportJitSchemaName; $m = Get-PimSupportJitVersionMark; $pfx = Get-PimSupportJitSignerPrefix
    $per = @(Get-PimSupportJitProcedureNames | ForEach-Object {
        "(SELECT N'$_' AS name, CASE WHEN ISNULL(OBJECT_DEFINITION(OBJECT_ID(N'[$s].[$_]')), N'') LIKE N'%$m%' THEN 1 ELSE 0 END AS [current]," +
        " (SELECT TOP 1 c.name FROM sys.crypt_properties cp JOIN sys.certificates c ON c.thumbprint = cp.thumbprint WHERE cp.major_id = OBJECT_ID(N'[$s].[$_]') AND c.name LIKE N'$pfx%') AS signer," +
        " (SELECT TOP 1 CASE WHEN c.pvt_key_encryption_type = 'NA' THEN 1 ELSE 0 END FROM sys.crypt_properties cp JOIN sys.certificates c ON c.thumbprint = cp.thumbprint WHERE cp.major_id = OBJECT_ID(N'[$s].[$_]')) AS privateKeyRemoved," +
        " (SELECT TOP 1 CASE WHEN IS_ROLEMEMBER(N'db_owner', c.name) = 1 THEN 1 ELSE 0 END FROM sys.crypt_properties cp JOIN sys.certificates c ON c.thumbprint = cp.thumbprint WHERE cp.major_id = OBJECT_ID(N'[$s].[$_]')) AS signerOwner," +
        " CASE WHEN EXISTS (SELECT 1 FROM sys.database_permissions dp WHERE dp.class = 1 AND dp.major_id = OBJECT_ID(N'[$s].[$_]') AND dp.permission_name = N'ALTER' AND dp.state = 'D' AND dp.grantee_principal_id = 0) THEN 1 ELSE 0 END AS alterDenied" +
        " FOR JSON PATH, WITHOUT_ARRAY_WRAPPER)"
    })
    $r = Get-PimSupportJitReadOnlyRole
    $in = (@(Get-PimSupportJitReadSchemas) | ForEach-Object { "N'$_'" }) -join ', '
    $tin = (@(Get-PimSupportJitTokenTables) | ForEach-Object { "N'$_'" }) -join ', '
    $win = (@(Get-PimSupportJitWriteDeniedTables) | ForEach-Object { "N'$_'" }) -join ', '
    # by the permission TYPE codes (INSERT = IN, UPDATE = UP, DELETE = DL): this read-back names no DML word (T14)
    $wDeny = "(dp.class = 1 AND dp.type IN (N'IN', N'UP', N'DL') AND dp.state = 'D' AND OBJECT_SCHEMA_NAME(dp.major_id) = N'$s' AND OBJECT_NAME(dp.major_id) IN ($win))"
    $sidOf = "(SELECT TOP 1 CAST(SupportAppId AS VARBINARY(16)) FROM [$s].[Consent] WHERE Id = 1)"
    # SUPPORT-SQL-VERSION-1: the version procedure -- answers this release's hash, signed by the signer, ALTER denied, and EXECUTE
    # for nobody but the updater's role (an older read-back without these fields is not judged)
    $vp = Get-PimSupportJitSqlVersionProcedureName; $h = Get-PimSupportJitSqlHash
    $vSql = " CASE WHEN ISNULL(OBJECT_DEFINITION(OBJECT_ID(N'[$s].[$vp]')), N'') LIKE N'%$h%' THEN 1 ELSE 0 END AS sqlVersionCurrent," +
            " CASE WHEN EXISTS (SELECT 1 FROM sys.crypt_properties cp JOIN sys.certificates c ON c.thumbprint = cp.thumbprint WHERE cp.major_id = OBJECT_ID(N'[$s].[$vp]') AND c.name LIKE N'$pfx%') THEN 1 ELSE 0 END AS sqlVersionSigned," +
            " CASE WHEN EXISTS (SELECT 1 FROM sys.database_permissions dp WHERE dp.class = 1 AND dp.major_id = OBJECT_ID(N'[$s].[$vp]') AND dp.permission_name = N'ALTER' AND dp.state = 'D' AND dp.grantee_principal_id = 0) THEN 1 ELSE 0 END AS sqlVersionAlterDenied," +
            " (SELECT COUNT(*) FROM sys.database_permissions dp WHERE dp.class = 1 AND dp.major_id = OBJECT_ID(N'[$s].[$vp]') AND dp.permission_name = N'EXECUTE' AND dp.state IN ('G', 'W') AND dp.grantee_principal_id <> ISNULL(DATABASE_PRINCIPAL_ID(N'pim_updater'), -1)) AS sqlVersionOtherExecute,"
    return ("SELECT (SELECT ISNULL((SELECT ConsentLevel FROM [$s].[Consent] WHERE Id = 1), N'none') AS consented," + $vSql +
            " CASE WHEN DATABASE_PRINCIPAL_ID(N'$r') IS NULL THEN 0 ELSE 1 END AS readRole," +
            " (SELECT COUNT(*) FROM sys.database_permissions dp WHERE dp.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'$r') AND dp.class = 3 AND dp.permission_name = N'SELECT' AND dp.state = 'G' AND SCHEMA_NAME(dp.major_id) IN ($in)) AS readRoleSchemas," +
            " (SELECT COUNT(*) FROM sys.database_permissions dp WHERE dp.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'$r') AND NOT (dp.class = 3 AND dp.permission_name = N'SELECT' AND dp.state = 'G' AND SCHEMA_NAME(dp.major_id) IN ($in)) AND NOT (dp.class = 1 AND dp.permission_name = N'SELECT' AND dp.state = 'D' AND OBJECT_SCHEMA_NAME(dp.major_id) = N'pim' AND OBJECT_NAME(dp.major_id) IN ($tin)) AND NOT $wDeny) AS readRoleOther," +
            " (SELECT COUNT(*) FROM sys.database_permissions dp WHERE dp.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'$r') AND $wDeny) AS readRoleWriteDenies," +
            " (SELECT COUNT(*) FROM sys.database_permissions dp WHERE dp.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'$r') AND dp.class = 1 AND dp.permission_name = N'SELECT' AND dp.state = 'D' AND OBJECT_SCHEMA_NAME(dp.major_id) = N'pim' AND OBJECT_NAME(dp.major_id) IN ($tin)) AS readRoleTokenDenies," +
            " (SELECT COUNT(*) FROM sys.objects o WHERE o.schema_id = SCHEMA_ID(N'pim') AND o.type = 'U' AND o.name IN ($tin)) AS tokenTables," +
            " (SELECT COUNT(*) FROM sys.schemas WHERE name IN ($in)) AS productSchemas," +
            " CASE WHEN EXISTS (SELECT 1 FROM sys.database_principals WHERE sid = $sidOf) THEN 1 ELSE 0 END AS userExists," +
            " CASE WHEN EXISTS (SELECT 1 FROM sys.database_principals p WHERE p.sid = $sidOf AND IS_ROLEMEMBER(N'$r', p.name) = 1) THEN 1 ELSE 0 END AS readOnly," +
            " CASE WHEN EXISTS (SELECT 1 FROM sys.database_principals p WHERE p.sid = $sidOf AND IS_ROLEMEMBER(N'$(Get-PimSupportJitLegacyReadOnlyRole)', p.name) = 1) THEN 1 ELSE 0 END AS legacyReader," +
            " CASE WHEN EXISTS (SELECT 1 FROM sys.database_permissions dp WHERE dp.class = 1 AND dp.major_id = OBJECT_ID(N'[$s].[usp_SupportGrant]') AND dp.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'pim_engine') AND dp.state IN ('G', 'W')) THEN 1 ELSE 0 END AS engineMayOpen," +
            " (SELECT COUNT(*) FROM sys.objects o WHERE o.schema_id = SCHEMA_ID(N'$s') AND o.type IN ('U', 'V', 'P', 'PC', 'FN', 'IF', 'TF', 'TR', 'SN') AND o.name NOT IN (N'Consent', N'GrantMarker', N'usp_SupportGrant', N'usp_SupportRevoke', N'usp_SupportState', N'usp_SupportSqlVersion')) AS foreignObjects," +
            " JSON_QUERY(N'[' + " + ($per -join " + N',' + ") + " + N']') AS procedures FOR JSON PATH, WITHOUT_ARRAY_WRAPPER) AS result")
}

# ======================================================================================================== the callers
function ConvertFrom-PimSupportJitAnswer {
    # PURE. A procedure's ONE JSON scalar -> an object. Anything else THROWS (no answer is never "nothing open").
    param([AllowNull()]$Raw)
    $t = "$Raw".Trim()
    if (-not $t.StartsWith('{')) { throw 'the database did not answer the support access procedure' }
    return ($t | ConvertFrom-Json)
}

function Get-PimSupportJitFirstLine { param($e) return (("$($e.Exception.Message)" -split "`n")[0]).Trim() }

function Test-PimSupportJitNotInstalled {
    # PURE. Is this error the procedure (or its schema) missing on this install -- the support-session step not run yet?
    param([AllowNull()][string]$Message)
    return [bool]("$Message" -match '(?i)Could not find stored procedure|Msg 2812|Invalid object name .pimsupport')
}

function Invoke-PimSupportJitGrant {
    <#
      Open (or extend) the support access through the SIGNED procedure. Never throws. -Level troubleshoot | setup (v1 read /
      owner are mapped), -Hours 1-8; -UntilUtc: an exact end (the earlier of it and -Hours wins, inside the procedure too).
      Returns { ok; level; requested; consented; grantId; untilUtc; rolesAdded; extended; preExisting; readOnly; inOwner;
      installed; problem }. The procedure decides the level (the LOWER of requested and consented); nothing here can widen it.
      -SessionLevel troubleshoot | setup (v3/v4): the support session's level -- the procedure (v4, SHARED-METHOD-1 pick 6)
      opens db_owner only for a setup session under consent setup; troubleshoot is read only; '' = not sent (a manual
      grant: consent setup only, as v2).
    #>
    param([Parameter(Mandatory)][scriptblock]$Sql, [ValidateSet('troubleshoot', 'setup', 'read', 'owner')][string]$Level = 'setup', [int]$Hours = (Get-PimSupportJitDefaultHours),
          [string]$Reason = '', [string]$Ticket = '', [string]$OpenedBy = '', [AllowNull()][object]$UntilUtc = $null,
          [ValidateSet('', 'troubleshoot', 'setup')][string]$SessionLevel = '')
    $Level = ConvertTo-PimSupportJitLevel $Level
    # a REQUEST for read asks the read-only user only -- the procedure's request word for that is troubleshoot (never admin)
    if ($Level -eq 'read') { $Level = 'troubleshoot' }
    $SessionLevel = "$SessionLevel".Trim().ToLowerInvariant()
    $o = [ordered]@{ ok = $false; level = ''; requested = $Level; consented = ''; grantId = ''; untilUtc = ''; rolesAdded = 0; extended = $false; preExisting = $false
                     readOnly = $false; inOwner = $false; installed = $true; problem = '' }
    try {
        if ($Hours -lt 1 -or $Hours -gt (Get-PimSupportJitMaxHours)) { $o.problem = "the support access may last 1 to $(Get-PimSupportJitMaxHours) hours -- nothing was changed"; return [pscustomobject]$o }
        $untilSql = 'NULL'
        if ($null -ne $UntilUtc -and "$UntilUtc".Trim()) {
            $uu = ConvertFrom-PimSupportJitUtc $UntilUtc
            if (-not $uu) { $o.problem = "the end '$UntilUtc' is not a UTC time -- nothing was changed"; return [pscustomobject]$o }
            $untilSql = "'" + $uu.ToString('yyyy-MM-ddTHH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) + "'"
        }
        $s = Get-PimSupportJitSchemaName
        $q = "EXEC [$s].[usp_SupportGrant] @Level = N'$Level', @Hours = $([int]$Hours), @Reason = $(ConvertTo-PimSupportJitSqlText (ConvertTo-PimSupportJitText $Reason 120)), @Ticket = $(ConvertTo-PimSupportJitSqlText (ConvertTo-PimSupportJitText $Ticket 40)), @OpenedBy = $(ConvertTo-PimSupportJitSqlText (ConvertTo-PimSupportJitText $OpenedBy 120)), @UntilUtc = $untilSql$(if ($SessionLevel) { ", @SessionLevel = N'$SessionLevel'" });"
        $a = ConvertFrom-PimSupportJitAnswer (& $Sql $q)
        $o.level = "$($a.level)"; $o.consented = "$($a.consented)"; $o.grantId = "$($a.grantId)"
        $u = ConvertFrom-PimSupportJitUtc $a.untilUtc; $o.untilUtc = if ($u) { Format-PimSupportJitUtc -Utc $u } else { '' }
        $o.rolesAdded = [int]$a.rolesAdded; $o.extended = ([int]$a.extended -eq 1); $o.preExisting = ([int]$a.preExisting -eq 1)
        $o.readOnly = ([int]$a.readOnly -eq 1); $o.inOwner = ([int]$a.inOwner -eq 1)
        $why = @()
        if (-not $o.readOnly) { $why += "the Support app's user is not in $(Get-PimSupportJitReadOnlyRole)" }
        if ($o.level -eq 'setup' -and -not $o.inOwner) { $why += "the Support app's user is not in $(Get-PimSupportJitAdminRole)" }
        if ($o.level -eq 'setup' -and -not $o.untilUtc) { $why += 'no end is recorded for the admin access' }
        if ($why.Count) { $o.problem = "read-back: $($why -join '; ')" } else { $o.ok = $true }
    } catch {
        $o.problem = Get-PimSupportJitFirstLine $_
        if (Test-PimSupportJitNotInstalled $o.problem) { $o.installed = $false; $o.problem = "$(Get-PimSupportJitNotSetUpText) (the support-session step sets it up) -- nothing was changed" }
    }
    return [pscustomobject]$o
}

function Invoke-PimSupportJitRevoke {
    <#
      Close the support access through the SIGNED procedure: -Mode expired (THE SWEEP: every marker past its end) or all
      (support closed: every open marker). Never throws. -Source names who did it (job | heartbeat | manager | script).
      -Audit { param($Record) } gets ONE record per marker closed or failed: { action = support.access.revoke |
      support.access.close; target; source; role; grantId; expiresUtc; preExisting; roleRemoved; result ok|failed; detail }.
      LOUD (Write-Warning + problems): a marker that could not be closed, a call that failed, an audit that could not be
      written. 'Not set up' (the procedures missing on this install) is NOT loud: no grant can exist where they do not -- it is
      a plain state (Get-PimSupportJitNotSetUpText), and only a real failure once they are installed is loud.
      Returns { ok; installed; mode; found; revoked; failed; sessionsEnded; open; jitOpen; jitUntil; problems }.
    #>
    [CmdletBinding()]
    param([AllowNull()][scriptblock]$Sql, [ValidateSet('expired', 'all')][string]$Mode = 'expired', [string]$Source = 'unknown', [AllowNull()][scriptblock]$Audit = $null, [switch]$Quiet)
    $problems = New-Object System.Collections.Generic.List[string]
    $res = [ordered]@{ ok = $false; installed = $null; mode = $Mode; found = 0; revoked = @(); failed = @(); sessionsEnded = 0; open = @(); jitOpen = $null; jitUntil = ''; problems = @() }
    $loud = { param([string]$m) $problems.Add($m); Write-Warning "[support-access] $m" }
    $finish = { $res.problems = @($problems.ToArray()); $res.ok = [bool]($null -ne $res.installed -and -not @($res.failed).Count -and -not $problems.Count); return [pscustomobject]$res }
    if (-not $Sql) { & $loud "no database session in this $Source run -- the support access was not checked and an ended grant, if any, was NOT taken back"; return (& $finish) }
    $src = ConvertTo-PimSupportJitText -Text $Source -Max 20
    $a = $null
    try { $a = ConvertFrom-PimSupportJitAnswer (& $Sql "EXEC [$(Get-PimSupportJitSchemaName)].[usp_SupportRevoke] @Mode = N'$Mode', @Source = $(ConvertTo-PimSupportJitSqlText $src);") }
    catch {
        $m = Get-PimSupportJitFirstLine $_
        if (Test-PimSupportJitNotInstalled $m) { $res.installed = $false; $res.jitOpen = $false; return (& $finish) }
        & $loud "the support access could not be closed in this $Source run ($m) -- an ended grant, if any, was NOT taken back; every run tries again"
        return (& $finish)
    }
    $res.installed = $true
    $act = if ($Mode -eq 'all') { 'support.access.close' } else { 'support.access.revoke' }
    $fmt = { param($v) $d = ConvertFrom-PimSupportJitUtc $v; if ($d) { Format-PimSupportJitUtc -Utc $d } else { '' } }
    $res.found = [int]$a.found; $res.sessionsEnded = [int]$a.sessionsEnded
    $rv = @(@($a.revoked) | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ grantId = "$($_.grantId)"; role = "$($_.role)"; userName = "$($_.userName)"; expiresUtc = (& $fmt $_.expiresUtc); preExisting = ([int]$_.preExisting -eq 1); roleRemoved = ([int]$_.removed -eq 1) } })
    $fl = @(@($a.failed) | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ grantId = "$($_.grantId)"; role = "$($_.role)"; userName = "$($_.userName)"; expiresUtc = (& $fmt $_.expiresUtc); error = "$($_.error)" } })
    $op = @(@($a.open) | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ role = "$($_.role)"; expiresUtc = (& $fmt $_.expiresUtc) } })
    $res.revoked = $rv; $res.failed = $fl; $res.open = $op
    foreach ($r in $rv) {
        $rec = [pscustomobject][ordered]@{ action = $act; target = "database user [$($r.userName)]"; source = $src; role = $r.role; grantId = $r.grantId; expiresUtc = $r.expiresUtc
                                          preExisting = $r.preExisting; roleRemoved = $r.roleRemoved; sessionsEnded = $res.sessionsEnded; result = 'ok'; detail = '' }
        if ($Audit) { try { & $Audit $rec } catch { & $loud "the audit record of the revoke of $($r.role) for database user [$($r.userName)] could not be written: $(Get-PimSupportJitFirstLine $_)" } }
        if (-not $Quiet) { Write-Host "  [support-access] closed: $($r.role) of database user [$($r.userName)]$(if ($r.preExisting) { ' (held before the grant: kept)' } else { ' taken back' }); the read-only access stays" -ForegroundColor Green }
    }
    foreach ($f in $fl) {
        $rec = [pscustomobject][ordered]@{ action = $act; target = "database user [$($f.userName)]"; source = $src; role = $f.role; grantId = $f.grantId; expiresUtc = $f.expiresUtc
                                          preExisting = $null; roleRemoved = $false; sessionsEnded = $res.sessionsEnded; result = 'failed'; detail = $f.error }
        if ($Audit) { try { & $Audit $rec } catch { & $loud "the audit record of the failed revoke for database user [$($f.userName)] could not be written: $(Get-PimSupportJitFirstLine $_)" } }
        & $loud "$($f.role) of database user [$($f.userName)] (end $($f.expiresUtc)) could NOT be taken back by this $Source run ($($f.error)) -- THE ACCESS IS STILL IN PLACE; every run tries again"
    }
    # the sessions: a role taken back while the Support app's session stays open is NOT ended in that session (SQL Server
    # keeps a session's role memberships until it reconnects) -- so sessions that could not be seen or ended are LOUD
    $res.sessionsNotEnded = 0; $res.sessionsChecked = $null
    $res.endedSessions = @(@($a.endedSessions) | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ id = [int]$_.id; login = "$($_.login)"; originalLogin = "$($_.originalLogin)" } })
    if ($a.PSObject.Properties['sessionsNotEnded']) { $res.sessionsNotEnded = [int]$a.sessionsNotEnded }
    if ($a.PSObject.Properties['sessionsChecked']) { $res.sessionsChecked = ([int]$a.sessionsChecked -eq 1) }
    if (@($rv | Where-Object { $_.roleRemoved }).Count) {
        if ($res.sessionsChecked -eq $false) { & $loud "this $Source run could not see the Support app's open database sessions (no right to see other sessions) -- a session opened before the end may keep the admin right until it reconnects" }
        if ($res.sessionsNotEnded -gt 0) { & $loud "$($res.sessionsNotEnded) open database session(s) of the Support app could NOT be ended in this $Source run ($("$($a.sessionError)".Trim())) -- they may keep the admin right until they reconnect" }
    } elseif ($a.PSObject.Properties['cutPending'] -and [int]$a.cutPending -gt 0) {
        # SUPPORT-CONNECTION-LEFT-1: closed by an earlier run that could not cut every open session, and this run could not either
        & $loud "support access was taken back earlier, and an open database session of the Support app from before could NOT be ended in this $Source run $(if ($res.sessionsNotEnded -gt 0) { "($("$($a.sessionError)".Trim()))" } else { '(no right to see other sessions)' }) -- it may keep the admin right until it reconnects; every run tries again"
    }
    $still = @(@($op | ForEach-Object { $_.expiresUtc }) | Where-Object { $_ } | Sort-Object)
    $res.jitOpen = [bool]($op.Count -gt 0)
    $res.jitUntil = if ($still.Count) { "$($still[-1])" } else { '' }
    return (& $finish)
}

function Invoke-PimSupportJitSweep {
    <# THE SWEEP: Invoke-PimSupportJitRevoke -Mode expired. Every regular runner calls this (job, heartbeat, Manager). #>
    [CmdletBinding()]
    param([AllowNull()][scriptblock]$Sql, [string]$Source = 'unknown', [AllowNull()][scriptblock]$Audit = $null, [switch]$Quiet)
    return (Invoke-PimSupportJitRevoke -Sql $Sql -Mode 'expired' -Source $Source -Audit $Audit -Quiet:$Quiet)
}

function Get-PimSupportJitState {
    <#
      The state through the SIGNED read procedure (the engine / web identities may not see other users themselves). Never
      throws. Returns { installed; read; consented; readOnly; inOwner; jitOpen; jitUntil; openMarkers; expiredOpen; halfDone;
      opened24h; closed24h; connectionsLeft; problem }. read = $false + problem: not determined (never a guess).
      connectionsLeft: open connections that keep a right already taken back; $null = there may be some, they cannot be seen.
    #>
    param([AllowNull()][scriptblock]$Sql)
    $o = [ordered]@{ installed = $null; read = $false; consented = ''; appId = ''; userExists = $null; readOnly = $null; legacyReader = $null; inOwner = $null; jitOpen = $null; jitUntil = ''; openMarkers = 0; expiredOpen = 0
                     halfDone = 0; opened24h = 0; closed24h = 0; foreignObjects = 0; connectionsLeft = 0; problem = '' }
    if (-not $Sql) { $o.problem = 'no database session'; return [pscustomobject]$o }
    try {
        $a = ConvertFrom-PimSupportJitAnswer (& $Sql "EXEC [$(Get-PimSupportJitSchemaName)].[usp_SupportState];")
        $o.installed = $true; $o.read = $true; $o.consented = "$($a.consented)"
        $o.readOnly = ([int]$a.readOnly -eq 1); $o.inOwner = ([int]$a.inOwner -eq 1)
        # v2 fields; a v1 procedure (not yet re-installed) does not send them -> not determined ($null), never a guess
        if ($a.PSObject.Properties['appId']) { $o.appId = "$($a.appId)".Trim().ToLowerInvariant() }
        if ($a.PSObject.Properties['userExists']) { $o.userExists = ([int]$a.userExists -eq 1) }
        if ($a.PSObject.Properties['legacyReader']) { $o.legacyReader = ([int]$a.legacyReader -eq 1) }
        if ($a.PSObject.Properties['withdrawn'] -and $null -ne $a.withdrawn) { $o['withdrawn'] = ([int]$a.withdrawn -eq 1) }
        if ($a.PSObject.Properties['jitOpenedUtc']) { $ou = ConvertFrom-PimSupportJitUtc $a.jitOpenedUtc; $o['jitOpenedUtc'] = if ($ou) { Format-PimSupportJitUtc -Utc $ou } else { '' } }
        $o.openMarkers = [int]$a.openMarkers; $o.expiredOpen = [int]$a.expiredOpen; $o.halfDone = [int]$a.halfDone
        $o.opened24h = [int]$a.opened24h; $o.closed24h = [int]$a.closed24h
        if ($a.PSObject.Properties['foreignObjects']) { $o.foreignObjects = [int]$a.foreignObjects }
        if ($a.PSObject.Properties['cutPending'] -and [int]$a.cutPending -gt 0) { $o.connectionsLeft = $(if ($a.PSObject.Properties['connectionsLeft'] -and $null -ne $a.connectionsLeft) { [int]$a.connectionsLeft } else { $null }) }
        $o.jitOpen = ($o.openMarkers -gt 0)
        $u = ConvertFrom-PimSupportJitUtc $a.jitUntil; $o.jitUntil = if ($u -and $o.jitOpen) { Format-PimSupportJitUtc -Utc $u } else { '' }
    } catch {
        $m = Get-PimSupportJitFirstLine $_
        if (Test-PimSupportJitNotInstalled $m) { $o.installed = $false; $o.jitOpen = $false; $o.problem = (Get-PimSupportJitNotSetUpText) } else { $o.problem = $m }
    }
    return [pscustomobject]$o
}

function Get-PimSupportJitStateSummary {
    # PURE. One line for a run record / the uplink detail: what was opened, closed, swept, and what needs a look.
    param([AllowNull()]$Sweep, [AllowNull()]$State)
    $p = New-Object System.Collections.Generic.List[string]
    if (($Sweep -and $Sweep.installed -eq $false) -or ($State -and $State.installed -eq $false)) { return "support access: $(Get-PimSupportJitNotSetUpText) (standing access as before)" }
    if ($Sweep) { $p.Add("swept $(@($Sweep.revoked).Count)$(if (@($Sweep.failed).Count) { ", FAILED $(@($Sweep.failed).Count)" })") }
    if ($State -and $State.read) {
        $p.Add("opened $($State.opened24h) / closed $($State.closed24h) in 24 h")
        $p.Add($(if ($State.jitOpen) { "open until $($State.jitUntil)" } else { 'none open' }))
        if ($State.halfDone) { $p.Add("$($State.halfDone) half-done") }
        if ([int]$State.connectionsLeft -gt 0) { $p.Add("$($State.connectionsLeft) open connection(s) from before the end NOT cut") }
        if ($State.foreignObjects) { $p.Add("$($State.foreignObjects) UNEXPECTED object(s) in the support schema") }
        if ($State.consented -and $State.consented -ne 'none' -and -not $State.readOnly) { $p.Add('the read-only access is MISSING') }
    }
    return ('support access: ' + ($p -join '; '))
}

function Test-PimSupportJitNeedsLook {
    # PURE. Does the sweep / state need a person (an uplink WARNING)? A failed revoke, an error, a half-done grant, an open
    # grant past its end, or a consenting install without its read-only access (4a).
    param([AllowNull()]$Sweep, [AllowNull()]$State)
    if ($Sweep -and (@($Sweep.failed).Count -or @($Sweep.problems).Count)) { return $true }
    if ($State -and $State.read -and ($State.halfDone -gt 0 -or $State.expiredOpen -gt 0 -or $State.foreignObjects -gt 0 -or [int]$State.connectionsLeft -gt 0)) { return $true }
    if ($State -and $State.read -and $State.consented -and $State.consented -ne 'none' -and -not $State.readOnly) { return $true }
    return $false
}

function Get-PimSupportJitRecordedConsentSql {
    <# PURE. CONSENT-KEPT-1: the consent level recorded for this installation, as one value -- '' when none is recorded yet (no table,
       no row). Reads only; the table is named through sp_executesql so a database without it answers '' instead of failing. #>
    $s = Get-PimSupportJitSchemaName
    return "IF OBJECT_ID(N'[$s].[Consent]') IS NULL SELECT CAST(N'' AS NVARCHAR(20)) ELSE EXEC sys.sp_executesql N'SELECT ISNULL((SELECT TOP 1 ConsentLevel FROM [$s].[Consent] WHERE Id = 1), N'''')';"
}

function Get-PimSupportJitWithdrawnSql {
    <# PURE. Did the customer withdraw the support access here? One value: '1' = yes, '0' = no (also when nothing is recorded yet). Reads only. #>
    $s = Get-PimSupportJitSchemaName
    return "IF OBJECT_ID(N'[$s].[Consent]') IS NULL SELECT N'0' ELSE EXEC sys.sp_executesql N'SELECT CASE WHEN EXISTS (SELECT 1 FROM [$s].[Consent] WHERE Id = 1 AND ConsentLevel = N''none'' AND SetBy = N''$(Get-PimSupportJitWithdrawnBy)'') THEN N''1'' ELSE N''0'' END AS withdrawnHere';"
}

function Read-PimSupportJitWithdrawn {
    <# Get-PimSupportJitWithdrawnSql through -Sql. Never throws. $true | $false | $null = could not be read (never taken for "no"). #>
    param([AllowNull()][scriptblock]$Sql)
    if (-not $Sql) { return $null }
    try { $a = "$(& $Sql (Get-PimSupportJitWithdrawnSql))".Trim() } catch { return $null }
    if ($a -eq '1') { return $true }; if ($a -eq '0') { return $false }
    return $null
}

function Test-PimSupportJitConsentKept {
    <# PURE. CONSENT-KEPT-1 (security review 3.1.97): may a run opened by the Invardia Support app record -Asked? Only when nothing is
       recorded yet (-Recorded '') or it is the level already recorded -- it never changes a recorded level.
       -> @{ refused; recorded; asked }. #>
    param([AllowEmptyString()][AllowNull()][string]$Recorded = '', [AllowEmptyString()][AllowNull()][string]$Asked = '')
    $r = "$Recorded".Trim().ToLowerInvariant(); if ($r) { $rl = ConvertTo-PimSupportJitLevel $r; if ($rl) { $r = $rl } }
    $a = "$Asked".Trim().ToLowerInvariant(); if ($a) { $al = ConvertTo-PimSupportJitLevel $a; if ($al) { $a = $al } }
    return @{ refused = [bool]($r -and $a -ne $r); recorded = $r; asked = $a }
}

function Invoke-PimSupportJitInstall {
    <#
      THE SUPPORT-SESSION STEP: run Get-PimSupportJitInstallBatches through -Sql (an OWNER-LEVEL sign-in) and READ IT BACK
      (Get-PimSupportJitInstallFactsSql). Never throws. Returns { ok; consented; procedures; problems }. ok only when every
      procedure is current, signed by the signer, its private key removed, the signer a db_owner member and ALTER denied.
    #>
    # -KeepRecordedConsent (CONSENT-KEPT-1): a run opened by the Invardia Support app -- the recorded consent level is READ first; a
    # different one asked is REFUSED before anything runs ("the consent level is the customer's"), and the consent row is insert-only
    # -KeepWithdrawal: see Get-PimSupportJitInstallBatches
    param([Parameter(Mandatory)][scriptblock]$Sql, [Parameter(Mandatory)][string]$SupportAppId, [Parameter(Mandatory)][ValidateSet('none', 'troubleshoot', 'setup', 'read', 'owner')][string]$ConsentLevel,
          [string]$UserName = 'invardia-support', [string]$SetBy = '', [switch]$KeepRecordedConsent, [switch]$KeepWithdrawal)
    $ConsentLevel = ConvertTo-PimSupportJitLevel $ConsentLevel     # v1 owner -> setup, never widened; v5: read recorded as read
    $problems = New-Object System.Collections.Generic.List[string]
    $o = [ordered]@{ ok = $false; consented = ''; procedures = @(); readOnly = $false; userExists = $false; sqlVersion = ''; problems = @(); findings = @(); consentKept = $false }
    $finds = New-Object System.Collections.Generic.List[string]     # NO-RIGHT-TAKEN-1 (3.1.118): a right too many is a finding, never a failed step
    if ($KeepRecordedConsent) {
        $rec = $null
        try { $rec = "$(& $Sql (Get-PimSupportJitRecordedConsentSql))" } catch { $rec = $null; $problems.Add("the recorded consent level could not be read ($(Get-PimSupportJitFirstLine $_)) -- nothing was changed") }
        if ($null -ne $rec) {
            $kc = Test-PimSupportJitConsentKept -Recorded $rec -Asked $ConsentLevel
            if ($kc.refused) { $o.consented = $kc.recorded; $o.consentKept = $true; $problems.Add("the consent level is the customer's: set it in PIM Manager. This installation recorded '$($kc.recorded)'; the Invardia Support app never changes it (asked: '$($kc.asked)') -- nothing was changed") }
        }
        if ($problems.Count) { $o.problems = @($problems.ToArray()); return [pscustomobject]$o }
    }
    try {
        $i = 0
        foreach ($bt in @(Get-PimSupportJitInstallBatches -SupportAppId $SupportAppId -ConsentLevel $ConsentLevel -UserName $UserName -SetBy $SetBy -KeepRecordedConsent:$KeepRecordedConsent -KeepWithdrawal:$KeepWithdrawal)) {
            $i++
            try { [void](& $Sql $bt) } catch { $problems.Add("step $i of the installation was refused: $(Get-PimSupportJitFirstLine $_)"); break }
        }
        $f = ConvertFrom-PimSupportJitAnswer (& $Sql (Get-PimSupportJitInstallFactsSql))
        $o.consented = "$($f.consented)"
        $o.procedures = @(@($f.procedures) | Where-Object { $_ })
        foreach ($n in @(Get-PimSupportJitProcedureNames)) {
            $p = @($o.procedures | Where-Object { "$($_.name)" -eq $n }) | Select-Object -First 1
            if (-not $p) { $problems.Add("$n is not there"); continue }
            if ([int]$p.current -ne 1) { $problems.Add("$n is not this version") }
            if (-not "$($p.signer)".StartsWith((Get-PimSupportJitSignerPrefix))) { $problems.Add("$n is not signed") }
            if ([int]$p.privateKeyRemoved -ne 1) { $problems.Add("the private key of the signer of $n is still there") }
            if ([int]$p.signerOwner -ne 1) { $problems.Add("the signer of $n is not a db_owner member") }
            if ([int]$p.alterDenied -ne 1) { $problems.Add("ALTER on $n is not denied") }
        }
        # SUPPORT-SQL-VERSION-1: the version procedure answers this release's hash, signed, ALTER denied, EXECUTE the updater's only
        # (a read-back without these fields -- an older one -- is not judged here)
        if ($f.PSObject.Properties['sqlVersionCurrent']) {
            $vpn = Get-PimSupportJitSqlVersionProcedureName
            $o['sqlVersion'] = $(if ([int]$f.sqlVersionCurrent -eq 1) { Get-PimSupportJitSqlHash } else { '' })
            if ([int]$f.sqlVersionCurrent -ne 1) { $problems.Add("$vpn does not answer this release's support SQL version") }
            if ([int]$f.sqlVersionSigned -ne 1) { $problems.Add("$vpn is not signed") }
            if ([int]$f.sqlVersionAlterDenied -ne 1) { $problems.Add("ALTER on $vpn is not denied") }
            if ([int]$f.sqlVersionOtherExecute -gt 0) { $finds.Add("$([int]$f.sqlVersionOtherExecute) principal(s) other than the updater may run $vpn") }
        }
        if ($o.consented -ne $ConsentLevel) { $problems.Add("the consent reads back as '$($o.consented)', not '$ConsentLevel'") }
        # v2 (OPEN-01): the read role exactly as agreed, and the Support user as the consent says
        if ($f.PSObject.Properties['readRole']) {
            $ro = Get-PimSupportJitReadOnlyRole
            $o.readOnly = ([int]$f.readOnly -eq 1); $o.userExists = ([int]$f.userExists -eq 1)
            if ([int]$f.readRole -ne 1) { $problems.Add("the read role $ro is not there") }
            elseif ([int]$f.readRoleSchemas -ne [int]$f.productSchemas) { $problems.Add("the read role $ro does not hold SELECT on every product schema ($([int]$f.readRoleSchemas) of $([int]$f.productSchemas))") }
            if ([int]$f.readRoleOther -gt 0) { $finds.Add("the read role $ro holds $([int]$f.readRoleOther) right(s) beyond SELECT on the product schemas") }
            # 3.1.92 release review: every token table that exists carries the read role's DENY SELECT (a fact an older read-back
            # does not return is not judged here)
            if ($f.PSObject.Properties['tokenTables'] -and [int]$f.readRoleTokenDenies -lt [int]$f.tokenTables) { $problems.Add("database check 1: $([int]$f.readRoleTokenDenies) of $([int]$f.tokenTables) in place. Run the support access step again; if it stays, Invardia support corrects it") }
            # R8-01 (review round 1): the read role -- so the Support user, also as db_owner -- may not write the grant markers or the
            # consent row (a fact an older read-back does not return is not judged here)
            $wNeed = @(Get-PimSupportJitWriteDeniedTables).Count * @(Get-PimSupportJitWriteDeniedRights).Count
            if ($f.PSObject.Properties['readRoleWriteDenies'] -and [int]$f.readRoleWriteDenies -lt $wNeed) { $problems.Add("the read role $ro may write the support markers or the consent ($([int]$f.readRoleWriteDenies) of $wNeed write denies in place)") }
            if ([int]$f.engineMayOpen -eq 1) { $finds.Add('the engine may still open the support access (EXECUTE on usp_SupportGrant)') }
            if ($ConsentLevel -eq 'none' -and $o.userExists) { $problems.Add('consent none, but the Support app''s database user is still there') }
            if ($ConsentLevel -ne 'none' -and -not $o.readOnly) { $problems.Add("the Support app's database user is not in $ro") }
            if ($ConsentLevel -ne 'none' -and [int]$f.legacyReader -eq 1) { $finds.Add("the Support app's database user is still in $(Get-PimSupportJitLegacyReadOnlyRole) (v1)") }
        }
        if ($f.PSObject.Properties['foreignObjects'] -and [int]$f.foreignObjects -gt 0) { $problems.Add("$([int]$f.foreignObjects) object(s) in the support schema that this step did not make -- an owner must look at and remove them") }
    } catch { $problems.Add((Get-PimSupportJitFirstLine $_)) }
    $o.findings = @($finds.ToArray())
    $o.problems = @($problems.ToArray()); $o.ok = ($problems.Count -eq 0)
    return [pscustomobject]$o
}
