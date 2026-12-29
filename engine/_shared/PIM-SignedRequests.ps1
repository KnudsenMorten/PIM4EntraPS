<#
  SIGNED REQUESTS -- a change carries the signed-in user's token, and the engine can verify it before it acts.

  WHAT THIS FILE DOES
  * THE SIGNATURE STORE (pim.SignedRequests, append-only): for every Manager write that leads to an outside change, the
    signed-in user's Entra token AS THE MANAGER RECEIVED IT (Easy Auth's X-MS-TOKEN-AAD-ID-TOKEN; on /mcp the verified
    bearer), the key id it names, the time the Manager received + checked it (CapturedUtc) and the Manager's own check of
    it. Keyed by the change journal's commit id (pim.CommitJournal.CommitId). Requester and approver each their own row.
      - a Review & Save commit (grid, departments, workloads, undo) and a backup restore: written IN THE COMMIT'S OWN
        TRANSACTION by the journal writer (Add-PimCommitJournalRowTx -> Add-PimSignedRequestRowsTx), from the journal
        context's .signatures -- the committer's token, plus the token each colleague captured when they STAGED a change
        the commit carries (CommitId 'stage:<entity>'), plus a maker/checker approver's (CommitId 'approval:<id>');
      - a change-queue entry: the requester's token when it is enqueued, the approver's when it is committed -- under the
        commit id the engine's drain journals it with (the queue id without dashes).
    The insert is guarded (IF OBJECT_ID + TRY/CATCH): a store without the table, or a refused insert, NEVER fails the
    commit -- the engine then reports "no signed token was captured".
  * THE ENGINE CHECK (Test-PimEngineSignedRequest, called by the orchestrator right before a handler acts): the commit that
    asked for the change (Resolve-PimEngineChangeCommit) is verified -- signature against the tenant's PUBLISHED signing
    keys (fetched over REST from the OpenID metadata; a key that is no longer published fails
    closed), issuer (this tenant), audience (the job's own configuration, PIM_SIGNED_REQUEST_AUDIENCE), iat <= captured <= exp, the user (the
    token's user IS the person the journal names) and the role (Admin / SuperAdmin -- Delegated may initiate -- from PIM's
    own role store, pim.Settings ManagerAccess). Requester and approver each need their own verified token.
  * THE MODE (pim.Settings 'SignedRequests'.mode): off | observe | enforce, DEFAULT OFF.
      off      nothing is captured, nothing is checked, nothing is read beyond the already-hydrated settings -- no
               behaviour change for any install;
      observe  captured + checked; the change is APPLIED AS TODAY and "would have refused: <reason>" is written to the
               engine log (the run's log on Jobs > Engine logs & errors), to the change's audit row, and counted
               (pim.Settings 'SignedRequestStats', the heartbeat's SignedRequests field) -- never a failed run;
      enforce  built, reached ONLY when the setting says exactly 'enforce': a change whose commit does not verify is NOT
               applied (held as a skipped item, the reason logged). Enforce refuses exactly what observe reports -- the
               same verdict function decides both.
    No such setting = off. The mode must be a TEXT with one of the three words; anything else that is stored (also an empty text, null,
    0, false, a list) is 'unreadable': PIM Manager refuses changes and the engine lets them wait until a mode is saved again. Never
    written over. An EMPTY setting (NULL, blank, {}) is off only when neither PIM's own record nor its audit trail names observe or
    enforce as the last mode (the update run then stores "off" there once); else something emptied it: 'unreadable' too.
    ONE reader: Get-PimSignedRequestStored + Get-PimSignedRequestConfig.
  * DERIVED CHANGES (SIGNED-REQ-DERIVED-1): a change no commit names itself but that a provider derives from stored rows
    (pimDerivedFrom on the desired item) is judged by the signed state of EVERY row it comes from -- that row's latest
    commit verifies AND the row still hashes as that commit wrote it, or the adoption covers the row. See the block above
    Test-PimEngineSignedRequest.
  * ADOPTION OF EXISTING DESIRED STATE: one SuperAdmin-signed adoption record (Role 'adoption') carries a manifest of every
    stored row's SHA-256 (computed in SQL, HASHBYTES over pim.Rows.DataJson) at the moment of adoption. A change whose row
    still hashes exactly as adopted (or a removal of a row already gone when adopted, by a commit made before it) is
    covered by the adoption; anything changed afterwards needs its own signed commit.

  WHAT A VERIFIED TOKEN SHOWS: the named person was signed in when the change was made. The tenant's own sign-in policies apply.

  PS 5.1 + 7: no ?. / ?? / ternary. REST / .NET only (System.Security.Cryptography via PIM-HostedAuth.ps1's verifier).
  Tests: tests/Test-PimSignedRequests.ps1 (a locally generated RSA key + a self-built JWKS; no tenant, no network).
#>

Set-StrictMode -Off

# The JWT parser and the token validation (Microsoft.IdentityModel, PIM-TokenValidation.ps1 through PIM-HostedAuth.ps1) live
# in ONE place; the engine loads it here.
if (-not (Get-Command Invoke-PimTokenValidation -ErrorAction SilentlyContinue)) {
    $__srAuth = Join-Path $PSScriptRoot 'PIM-HostedAuth.ps1'
    if (Test-Path -LiteralPath $__srAuth) { . $__srAuth }
}
# DATA-PIM-001: the role of a signer is read from pim.AccessGrant (Find-PimAccessGrant) -- loaded here so the engine has it.
if (-not (Get-Command Find-PimAccessGrant -ErrorAction SilentlyContinue)) {
    $__srAg = Join-Path $PSScriptRoot 'PIM-AccessGrant.ps1'
    if (Test-Path -LiteralPath $__srAg) { . $__srAg }
}

# =====================================================================================================================
# THE STORE
# =====================================================================================================================

function Get-PimSignedRequestDdl {
    @"
IF OBJECT_ID('pim.SignedRequests') IS NULL
CREATE TABLE pim.SignedRequests (
    Id            BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_pim_SignedRequests PRIMARY KEY,
    CommitId      NVARCHAR(100) NOT NULL,
    Role          NVARCHAR(20)  NOT NULL,
    [Identity]    NVARCHAR(200) NOT NULL,
    TokenKind     NVARCHAR(10)  NOT NULL,
    Token         NVARCHAR(MAX) NOT NULL,
    Kid           NVARCHAR(200) NULL,
    CapturedUtc   DATETIME2     NOT NULL,
    ManagerCheck  NVARCHAR(400) NULL,
    Route         NVARCHAR(200) NULL,
    Manifest      NVARCHAR(MAX) NULL,
    Reason        NVARCHAR(400) NULL,
    WrittenUtc    DATETIME2     NOT NULL CONSTRAINT DF_SignedRequests_Ts DEFAULT SYSUTCDATETIME()
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_pim_SignedRequests_Commit')
CREATE INDEX IX_pim_SignedRequests_Commit ON pim.SignedRequests (CommitId, Role);
"@
}

function Get-PimSignedRequestTriggerSql {
    @"
CREATE OR ALTER TRIGGER pim.TR_SignedRequests_AppendOnly ON pim.SignedRequests
INSTEAD OF UPDATE, DELETE
AS
BEGIN
    SET NOCOUNT ON;
    THROW 51011, 'pim.SignedRequests is append-only: a captured signature is never changed or deleted.', 1;
END
"@
}

function Get-PimSignedTokenUseDdl {
    <#
      PURE. SECURITY-BASELINE-1 v4 point 2 (3.1.92 release review): ONE token backs ONE request.
        * pim.SignedTokenUse -- the CLAIM store: the SHA-256 of every token a non-GET request (or a support-change nonce /
          requestId) used, its PRIMARY KEY = the one atomic claim (Request-PimSignedTokenClaim); ExpiresUtc = the token's own
          end (a claim past it + the skew is pruned: an expired token is refused by its validation anyway).
        * pim.SignedRequests.TokenSha256 -- a PERSISTED hash of the stored token + its index, so the engine's ReusedFrom depth
          check matches a hash, never an NVARCHAR(MAX) scan (the ASCII bytes of a JWT = its UTF-8 bytes).
      Additive and idempotent (the updater's schema step). The DDL that names the new column runs through EXEC, so the batch
      compiles on a store without it.
    #>
    @"
IF OBJECT_ID('pim.SignedTokenUse') IS NULL
CREATE TABLE pim.SignedTokenUse (
    TokenSha256     BINARY(32)    NOT NULL CONSTRAINT PK_pim_SignedTokenUse PRIMARY KEY,
    Kind            NVARCHAR(20)  NOT NULL,
    FirstRequestId  NVARCHAR(200) NULL,
    AtUtc           DATETIME2     NOT NULL CONSTRAINT DF_SignedTokenUse_At DEFAULT SYSUTCDATETIME(),
    ExpiresUtc      DATETIME2     NOT NULL
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_pim_SignedTokenUse_Expires')
CREATE INDEX IX_pim_SignedTokenUse_Expires ON pim.SignedTokenUse (ExpiresUtc);
IF OBJECT_ID('pim.SignedRequests') IS NOT NULL AND COL_LENGTH(N'pim.SignedRequests', N'TokenSha256') IS NULL
EXEC(N'ALTER TABLE pim.SignedRequests ADD TokenSha256 AS CONVERT(BINARY(32), HASHBYTES(''SHA2_256'', CONVERT(VARCHAR(MAX), Token))) PERSISTED;');
IF OBJECT_ID('pim.SignedRequests') IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_pim_SignedRequests_TokenSha')
EXEC(N'CREATE INDEX IX_pim_SignedRequests_TokenSha ON pim.SignedRequests (TokenSha256) INCLUDE (TokenKind, CommitId);');
"@
}

function Get-PimSignedTokenReadDenySql {
    <# PURE. Fix round 2 (review B): the read role's DENY SELECT on pim's token tables, applied by the UPDATER's schema step
       (db_owner) right after the claim store exists -- independent of the support consent step. Only when the role
       pim_support_read exists (no role = nothing to deny); idempotent (a DENY already there is not repeated); then ONE row read
       back: role (0 | 1), tables (the token tables that exist), denies (the role's DENY SELECT on them). #>
    @"
SET NOCOUNT ON;
IF DATABASE_PRINCIPAL_ID(N'pim_support_read') IS NOT NULL
BEGIN
    IF OBJECT_ID(N'pim.SignedRequests') IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sys.database_permissions WHERE class = 1 AND major_id = OBJECT_ID(N'pim.SignedRequests') AND grantee_principal_id = DATABASE_PRINCIPAL_ID(N'pim_support_read') AND permission_name = N'SELECT' AND state = 'D')
        DENY SELECT ON OBJECT::[pim].[SignedRequests] TO [pim_support_read];
    IF OBJECT_ID(N'pim.SignedTokenUse') IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sys.database_permissions WHERE class = 1 AND major_id = OBJECT_ID(N'pim.SignedTokenUse') AND grantee_principal_id = DATABASE_PRINCIPAL_ID(N'pim_support_read') AND permission_name = N'SELECT' AND state = 'D')
        DENY SELECT ON OBJECT::[pim].[SignedTokenUse] TO [pim_support_read];
END
$(Get-PimSignedTokenDenyStateSql)
"@
}

function Get-PimSignedTokenDenyStateSql {
    <# PURE. Read-only: ONE row, what is in place now (role, tables, denies) -- nothing is changed. #>
    $t = "N'SignedRequests', N'SignedTokenUse'"
    return @"
SELECT CASE WHEN DATABASE_PRINCIPAL_ID(N'pim_support_read') IS NULL THEN 0 ELSE 1 END AS role,
       (SELECT COUNT(*) FROM sys.objects WHERE schema_id = SCHEMA_ID(N'pim') AND type = 'U' AND name IN ($t)) AS tables,
       (SELECT COUNT(*) FROM sys.database_permissions WHERE grantee_principal_id = DATABASE_PRINCIPAL_ID(N'pim_support_read') AND class = 1 AND permission_name = N'SELECT' AND state = 'D' AND OBJECT_SCHEMA_NAME(major_id) = N'pim' AND OBJECT_NAME(major_id) IN ($t)) AS denies;
"@
}

function Get-PimSignedTokenDenyOwnerProbeSql {
    <# PURE. TOKEN-DENY-EVERY-RUN-1 (3.1.93): ONE read-only row -- does THIS identity hold db_owner on PIM's database (the right the
       DENY needs)? An updater without it leaves the DENY to the support SQL step. No statement that changes anything. #>
    return "SELECT CASE WHEN IS_ROLEMEMBER(N'db_owner') = 1 OR USER_NAME() = N'dbo' THEN 1 ELSE 0 END AS dbOwner;"
}

function Get-PimSignedSafeError {
    <# PURE. A database error in words a customer may read: never the server's own text (it can name an object). #>
    param([AllowNull()][object]$ErrorRecord)
    $e = if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ErrorRecord.Exception } else { $ErrorRecord }
    $num = ''; $txt = "$ErrorRecord"; $depth = 0
    while ($null -ne $e -and $depth -lt 8) {
        $txt += " $($e.Message)"
        if (-not $num -and $e.PSObject.Properties['Number'] -and "$($e.Number)" -match '^-?\d+$') { $num = "$($e.Number)" }
        $e = $e.InnerException; $depth++
    }
    if ($txt -match '(?i)time-?out|timed out') { return 'the database did not answer in time' }
    if ($txt -match '(?i)permission|denied') { return 'the database refused the read' }
    if ($num) { return "database error $num" }
    return 'the database could not be read'
}

function Get-PimSignedTokenDenyElsewhere {
    <#
      PURE. An updater without db_owner: the support SQL step sets the read role's DENY (PIM-SupportJit.ps1 Get-PimSupportJitReadRoleSql),
      and this is what the signed state procedure read back -- { state = ok | missing | n/a | unknown; tables; denies; text }. Only
      -StateJson with both counts is proof; anything else is 'not confirmed', never ok. -ErrorText: why it could not be read; no such
      procedure = no support access here, so no read role. SUPERSEDED (3.1.97, owner decision 4d0824ec): "missing ... db_owner" -- the
      updater is not meant to hold db_owner.
    #>
    param([AllowNull()][AllowEmptyString()][string]$StateJson = '', [AllowNull()][AllowEmptyString()][string]$ErrorText = '')
    $o = @{ state = 'unknown'; tables = 0; denies = 0; text = 'database check 1: not confirmed, the support access step does it' }
    if ("$ErrorText" -match '(?i)Could not find stored procedure|Msg 2812|Invalid object name .pimsupport') { $o.state = 'n/a'; $o.text = 'database check 1: nothing to check here'; return $o }
    $a = $null; if ("$StateJson".Trim().StartsWith('{')) { try { $a = "$StateJson" | ConvertFrom-Json } catch { $a = $null } }
    if ($null -eq $a -or -not $a.PSObject.Properties['tokenTables'] -or -not $a.PSObject.Properties['tokenDenies']) { return $o }
    $o.tables = [int]$a.tokenTables; $o.denies = [int]$a.tokenDenies
    if ($o.denies -lt $o.tables) { $o.state = 'missing'; $o.text = "database check 1: $($o.denies) of $($o.tables) in place, the support access step does it on its next run" }
    else { $o.state = 'ok'; $o.text = "database check 1: ok ($($o.denies) of $($o.tables))" }
    return $o
}

function Set-PimSignedTokenReadDeny {
    <# Fix round 2 (review B): runs Get-PimSignedTokenReadDenySql and judges its read-back. -> @{ ok; role; tables; denies; line;
       state; detail; dbOwner }.
       ok only when the role is absent (nothing to deny) or every token table that exists carries its DENY; a failed run or
       read-back is NOT ok and said (never "ok"). Never throws. Seam: -Query { param($sql) -> rows }.
       TOKEN-DENY-EVERY-RUN-1 (3.1.93): FIRST a read-only probe (Get-PimSignedTokenDenyOwnerProbeSql): an updater WITHOUT db_owner
       sends no DENY at all and reads the state through the signed state procedure (3.1.97, Get-PimSignedTokenDenyElsewhere: not read =
       'not confirmed'; setupFacts tokenDeny / tokenDenyDetail / tokenDenyDbOwner, the heartbeat's setup step live-rights-updater). A
       probe that answers nothing readable is not judged (the DENY is tried as before). state = ok | missing | n/a | unknown. #>
    param([string]$ConnectionString = '', [scriptblock]$Query = $null)
    $r = { param($ok, $role, $tb, $dn, $line, $state, $own) @{ ok = $ok; role = $role; tables = $tb; denies = $dn; line = $line; state = $state; detail = "$line"; dbOwner = $own } }
    # The words are neutral on purpose (Invardia 2026-12-15): the run log and the setup step are read by customers. What
    # "database check 1" is, and what to do, stands in Invardia's internal note only.
    $own = $null
    try {
        if (-not $Query) {
            if (-not "$ConnectionString".Trim()) { return (& $r $false $null 0 0 'database check 1: not done, no database' 'unknown' $null) }
            $csD = "$ConnectionString"
            $Query = { param($sql) @(Invoke-PimSqlQuery -ConnectionString $csD -Sql $sql) }
        }
        try {
            $pr = @(& $Query (Get-PimSignedTokenDenyOwnerProbeSql))
            if ($pr.Count -and $null -ne $pr[0] -and $pr[0].PSObject.Properties['dbOwner'] -and "$($pr[0].dbOwner)" -match '^[01]$') { $own = ("$($pr[0].dbOwner)" -eq '1') }
        } catch { $own = $null }
        if ($own -eq $false) {
            # nothing is sent. What is in place is READ: the signed state procedure first; one that is older, or could not be read,
            # leaves the read of the catalog, where only a full, positive answer counts (this user may not see everything there).
            $sj = ''; $se = ''
            try { $sr = @(& $Query 'EXEC [pimsupport].[usp_SupportState];'); if ($sr.Count -and $null -ne $sr[0]) { $sj = "$($sr[0].result)" } } catch { $se = "$($_.Exception.Message)" }
            $el = Get-PimSignedTokenDenyElsewhere -StateJson $sj -ErrorText $se
            if ($el.state -eq 'unknown') {
                try {
                    $st = @(& $Query (Get-PimSignedTokenDenyStateSql)); $sRo = 0; $sTb = 0; $sDn = 0
                    if ($st.Count -and $null -ne $st[0]) { [void][int]::TryParse("$($st[0].role)", [ref]$sRo); [void][int]::TryParse("$($st[0].tables)", [ref]$sTb); [void][int]::TryParse("$($st[0].denies)", [ref]$sDn) }
                    if ($sRo -eq 1 -and $sTb -gt 0 -and $sDn -ge $sTb) { $el = @{ state = 'ok'; tables = $sTb; denies = $sDn; text = "database check 1: ok ($sDn of $sTb)" } }
                } catch { }
            }
            return (& $r ($el.state -in @('ok', 'n/a')) $null $el.tables $el.denies $el.text $el.state $false)
        }
        $rows = @(& $Query (Get-PimSignedTokenReadDenySql))
        $ro = 0; $tb = 0; $dn = 0
        if ($rows.Count -and $null -ne $rows[0]) { [void][int]::TryParse("$($rows[0].role)", [ref]$ro); [void][int]::TryParse("$($rows[0].tables)", [ref]$tb); [void][int]::TryParse("$($rows[0].denies)", [ref]$dn) }
        if (-not $rows.Count -or $null -eq $rows[0]) { return (& $r $false $null 0 0 'database check 1: no answer, not confirmed' 'unknown' $own) }
        if ($ro -ne 1) { return (& $r $true $false $tb 0 'database check 1: nothing to check here' 'n/a' $own) }
        if ($dn -lt $tb) { return (& $r $false $true $tb $dn "database check 1: $dn of $tb in place, tried again on the next update run" 'missing' $own) }
        return (& $r $true $true $tb $dn "database check 1: ok ($dn of $tb)" 'ok' $own)
    } catch {
        return (& $r $false $null 0 0 "database check 1: not done ($(Get-PimSignedSafeError $_)), tried again on the next update run" 'unknown' $own)
    }
}
function Get-PimSignedTokenDenySetupFact {
    <# PURE. TOKEN-DENY-EVERY-RUN-1: the run record's facts (UpdateState.setupFacts) from Set-PimSignedTokenReadDeny's answer:
       tokenDeny = ok | missing | n/a | unknown, tokenDenyDetail (the read-back line, <= 200, no server text beyond the first
       line), tokenDenyDbOwner = $true | $false | $null. No answer = nothing (the last record is carried). #>
    param([AllowNull()]$Result)
    $o = [ordered]@{}
    if ($null -eq $Result) { return $o }
    $st = "$($Result.state)".Trim().ToLowerInvariant(); if ($st -notin @('ok', 'missing', 'n/a', 'unknown')) { $st = 'unknown' }
    $dt = "$($Result.detail)".Trim(); if ($dt.Length -gt 200) { $dt = $dt.Substring(0, 197) + '...' }
    $o['tokenDeny'] = $st; $o['tokenDenyDetail'] = $dt; $o['tokenDenyDbOwner'] = $Result.dbOwner
    return $o
}

# ---- SUPPORT-READ-VIEW-CHECK-1 (3.1.97): no view, function or synonym leads to the two tables ----------------------------------------------------
# No object of the product is built on them, so any is reported as database check 2. Every schema is looked at.
function Get-PimSignedTokenViewProbeSql {
    <# PURE. One read-only row: canRead (may this identity see every view's text? without it the catalog hides views, and a count of
       0 proves nothing) and noText (views whose text cannot be read: encrypted). #>
    return @"
SELECT CASE WHEN IS_ROLEMEMBER(N'db_owner') = 1 OR USER_NAME() = N'dbo' OR HAS_PERMS_BY_NAME(DB_NAME(), N'DATABASE', N'VIEW DEFINITION') = 1 THEN 1 ELSE 0 END AS canRead,
       (SELECT COUNT(*) FROM sys.objects v LEFT JOIN sys.sql_modules m ON m.object_id = v.object_id WHERE v.type IN ('V', 'IF', 'TF', 'FN') AND v.is_ms_shipped = 0 AND m.definition IS NULL) AS noText;
"@
}

function Get-PimSignedTokenViewListSql {
    <# PURE. Read-only: one row per view, function or synonym (viewName) that leads to a token table, also through a synonym -- by SQL Server's own dependency record, or by its text
       with the brackets taken out ('pim.SignedRequests'; a view that only holds the setting name 'SignedRequests' is not one). #>
    return @"
SELECT QUOTENAME(SCHEMA_NAME(v.schema_id)) + N'.' + QUOTENAME(v.name) AS viewName
FROM sys.objects v LEFT JOIN sys.sql_modules m ON m.object_id = v.object_id
WHERE v.type IN ('V', 'IF', 'TF', 'FN') AND v.is_ms_shipped = 0 AND (
      EXISTS (SELECT 1 FROM sys.sql_expression_dependencies d WHERE d.referencing_id = v.object_id AND (d.referenced_entity_name IN (N'SignedRequests', N'SignedTokenUse')
              OR EXISTS (SELECT 1 FROM sys.synonyms y WHERE PARSENAME(y.base_object_name, 1) IN (N'SignedRequests', N'SignedTokenUse') AND (y.object_id = d.referenced_id OR y.name = d.referenced_entity_name))))
   OR REPLACE(REPLACE(m.definition, N'[', N''), N']', N'') LIKE N'%pim.SignedRequests%'
   OR REPLACE(REPLACE(m.definition, N'[', N''), N']', N'') LIKE N'%pim.SignedTokenUse%')
UNION ALL
SELECT QUOTENAME(SCHEMA_NAME(y.schema_id)) + N'.' + QUOTENAME(y.name) FROM sys.synonyms y WHERE PARSENAME(y.base_object_name, 1) IN (N'SignedRequests', N'SignedTokenUse')
ORDER BY 1;
"@
}

function Test-PimSignedTokenViews {
    <# Run by the UPDATER on every run. -> @{ ok; state (ok | missing | unknown); count; names; line; detail }. ok ONLY when the
       identity may read every view's text and no view names a token table; a view that does, or a view whose text is hidden =
       'missing'; a read that failed or was not allowed = 'unknown', never ok. Never throws. Seam: -Query { param($sql) -> rows }. #>
    param([string]$ConnectionString = '', [scriptblock]$Query = $null)
    # neutral words (Invardia 2026-12-15): .line and .detail reach the run log and the setup step, which customers read. The
    # reason and the query that names the views are in Invardia's internal note; .names never leaves this result.
    $r = { param($ok, $state, $count, $names, $text) @{ ok = $ok; state = $state; count = $count; names = @($names); line = "$text"; detail = "$text" } }
    try {
        if (-not $Query) {
            if (-not "$ConnectionString".Trim()) { return (& $r $false 'unknown' $null @() 'database check 2: not done, no database') }
            $csV = "$ConnectionString"
            $Query = { param($sql) @(Invoke-PimSqlQuery -ConnectionString $csV -Sql $sql) }
        }
        $pr = @(& $Query (Get-PimSignedTokenViewProbeSql))
        $noText = 0
        if (-not $pr.Count -or $null -eq $pr[0] -or -not [int]::TryParse("$($pr[0].noText)", [ref]$noText)) { return (& $r $false 'unknown' $null @() 'database check 2: not done, no answer') }
        if ("$($pr[0].canRead)" -ne '1') { return (& $r $false 'unknown' $null @() 'database check 2: not done, the updater has no right to do it') }
        $names = @(@(& $Query (Get-PimSignedTokenViewListSql)) | Where-Object { $null -ne $_ } | ForEach-Object { "$($_.viewName)" })
        $n = $names.Count
        if ($n -gt 0) { return (& $r $false 'missing' $n $names 'The database needs a correction (check 2). Invardia support does it.') }
        if ($noText -gt 0) { return (& $r $false 'missing' $noText @() 'The database needs a correction (check 2). Invardia support does it.') }
        return (& $r $true 'ok' 0 @() 'database check 2: ok')
    } catch {
        return (& $r $false 'unknown' $null @() "database check 2: not done ($(Get-PimSignedSafeError $_))")
    }
}

function Get-PimSignedTokenViewSetupFact {
    <# PURE. The run record's facts (UpdateState.setupFacts) from Test-PimSignedTokenViews: dbCheck2 = ok | missing | unknown,
       dbCheck2Count, dbCheck2Detail (<= 200, neutral), dbCheck2Utc (when it was read). No answer = unknown. #>
    param([AllowNull()]$Result, [datetime]$NowUtc = ([datetime]::UtcNow))
    $o = [ordered]@{}
    $st = if ($null -eq $Result) { 'unknown' } else { "$($Result.state)".Trim().ToLowerInvariant() }
    if ($st -notin @('ok', 'missing', 'unknown')) { $st = 'unknown' }
    $dt = if ($null -eq $Result) { 'database check 2: not done' } else { "$($Result.detail)".Trim() }
    if ($dt.Length -gt 200) { $dt = $dt.Substring(0, 197) + '...' }
    $o['dbCheck2'] = $st; $o['dbCheck2Count'] = $(if ($null -eq $Result) { $null } else { $Result.count }); $o['dbCheck2Detail'] = $dt
    $o['dbCheck2Utc'] = $NowUtc.ToUniversalTime().ToString('o')
    return $o
}

function Initialize-PimSignedRequestStore {
    <# The schema step (Initialize-PimSqlStore, run by the updater / setup) only. Never throws: a store without the table
       still opens; the Manager then captures nothing and the engine reports every change as unsigned (observe) or holds
       it (enforce). Returns @{ ok; detail }. #>
    param([Parameter(Mandatory)][string]$ConnectionString)
    try {
        [void](Invoke-PimSqlNonQuery -ConnectionString $ConnectionString -Sql (Get-PimSignedRequestDdl))
        [void](Invoke-PimSqlNonQuery -ConnectionString $ConnectionString -Sql (Get-PimSignedRequestTriggerSql))
        # 3.1.92 (SECURITY-BASELINE-1 v4 point 2): the token claim store + the stored token's hash column
        [void](Invoke-PimSqlNonQuery -ConnectionString $ConnectionString -Sql (Get-PimSignedTokenUseDdl))
        # SUPPORT-CHANGE-SIGNED-1 point 6: the evidence of a support change + the engine's record of its one use
        foreach ($__scSql in @(Get-PimSupportChangeStoreSql)) { [void](Invoke-PimSqlNonQuery -ConnectionString $ConnectionString -Sql $__scSql) }
        return [pscustomobject]@{ ok = $true; detail = 'signed requests: ready' }
    } catch {
        Write-Warning "[signed-requests] not ready ($(Get-PimSignedSafeError $_)). Changes have no sign-in proof until the next update run completes it"
        return [pscustomobject]@{ ok = $false; detail = "signed requests: not ready ($(Get-PimSignedSafeError $_))" }
    }
}

# ---- SUPPORT-CHANGE-SIGNED-1 point 6: what the engine verifies a support change from ------------------------------------------------

function Get-PimSupportChangeStoreSql {
    <#
      PURE. The statements of the two tables, one batch each (idempotent, the updater's schema step):
        pim.SupportChangeRequests  the signed request and the received body bytes of every change the Invardia Support app asked for,
                                   kept in the change's own transaction. ReceivedUtc is written by the DATABASE: the INSTEAD OF INSERT
                                   trigger puts its own clock in, whatever the caller sent.
        pim.SupportChangeUses      the engine's record: one nonce and one requestId = one change (primary key + unique index).
      Both append-only.
    #>
    $ao = { param($t, $tr) "CREATE OR ALTER TRIGGER pim.$tr ON pim.$t`nINSTEAD OF UPDATE, DELETE`nAS`nBEGIN`n    SET NOCOUNT ON;`n    THROW 51012, 'pim.$t is append-only: the evidence of a support change is never changed or deleted.', 1;`nEND" }
    return @(
        @"
IF OBJECT_ID('pim.SupportChangeRequests') IS NULL
CREATE TABLE pim.SupportChangeRequests (
    Id             BIGINT IDENTITY(1,1) NOT NULL CONSTRAINT PK_pim_SupportChangeRequests PRIMARY KEY,
    CommitId       NVARCHAR(100) NOT NULL,
    AppId          NVARCHAR(64)  NOT NULL,
    SignedRequest  NVARCHAR(MAX) NOT NULL,
    BodyB64        NVARCHAR(MAX) NOT NULL,
    ReceivedUtc    DATETIME2     NOT NULL CONSTRAINT DF_SupportChangeRequests_Ts DEFAULT SYSUTCDATETIME()
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_pim_SupportChangeRequests_Commit')
CREATE INDEX IX_pim_SupportChangeRequests_Commit ON pim.SupportChangeRequests (CommitId);
IF OBJECT_ID('pim.SupportChangeUses') IS NULL
CREATE TABLE pim.SupportChangeUses (
    Nonce          NVARCHAR(32)  NOT NULL CONSTRAINT PK_pim_SupportChangeUses PRIMARY KEY,
    RequestId      NVARCHAR(36)  NOT NULL CONSTRAINT UQ_pim_SupportChangeUses_Request UNIQUE,
    CommitId       NVARCHAR(100) NOT NULL,
    AtUtc          DATETIME2     NOT NULL CONSTRAINT DF_SupportChangeUses_At DEFAULT SYSUTCDATETIME()
);
"@
        (& $ao 'SupportChangeRequests' 'TR_SupportChangeRequests_AppendOnly')
        (& $ao 'SupportChangeUses' 'TR_SupportChangeUses_AppendOnly')
        @"
CREATE OR ALTER TRIGGER pim.TR_SupportChangeRequests_Received ON pim.SupportChangeRequests
INSTEAD OF INSERT
AS
BEGIN
    SET NOCOUNT ON;
    INSERT INTO pim.SupportChangeRequests (CommitId, AppId, SignedRequest, BodyB64, ReceivedUtc)
    SELECT CommitId, AppId, SignedRequest, BodyB64, SYSUTCDATETIME() FROM inserted;
END
"@
    )
}

function New-PimSupportChangeEvidence {
    <# PURE. What the web app keeps of a VERIFIED support request: the header as received + the exact body bytes. #>
    param([string]$Header = '', [AllowNull()][byte[]]$BodyBytes, [string]$AppId = '')
    if ($null -eq $BodyBytes) { $BodyBytes = [byte[]]@() }
    return [pscustomobject]@{ appId = "$AppId".Trim().ToLowerInvariant(); signedRequest = "$Header".Trim(); bodyB64 = [Convert]::ToBase64String([byte[]]$BodyBytes) }
}

function New-PimSupportChangeApprovalEvidence {
    <# PURE. SUPPORT-APPROVED-VERIFIED-1: what is kept with a support change that a person of this install approved: a pointer to the signed request, which was
       kept when it ARRIVED ('action:<requestId>'), and the object id of the person who approved it (in the column that holds the application's id for a signed
       request). The pointer proves nothing itself: the engine verifies the request it points to and that person's role. The database writes its time. #>
    param([Parameter(Mandatory)][string]$RequestId, [AllowEmptyString()][string]$ApproverObjectId = '')
    $rid = "$RequestId".Trim().ToLowerInvariant()
    if ($rid -notmatch '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$') { throw 'an approved support change names the signed request it came from -- nothing was saved' }
    $by = "$ApproverObjectId".Trim().ToLowerInvariant()
    if ($by -notmatch '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$') { throw 'an approved support change names the person who approved it -- nothing was saved' }
    return [pscustomobject]@{ appId = $by; signedRequest = "approved:$rid"; bodyB64 = '' }
}

$script:PimSupportChangeInsertSql = 'INSERT INTO pim.SupportChangeRequests (CommitId, AppId, SignedRequest, BodyB64) SELECT @sc, @sa, @sr, @sb WHERE NOT EXISTS (SELECT 1 FROM pim.SupportChangeRequests WHERE CommitId = @sc);'

function Add-PimSupportChangeEvidenceTx {
    <#
      The evidence of one support commit, on the CALLER's connection + transaction. THROWS when it cannot be kept: the change then
      rolls back with it -- without its evidence the engine would never carry it out. Test seam: $global:PIM_SupportChangeStore.
    #>
    param([AllowNull()][object]$Connection, [AllowNull()][object]$Transaction, [Parameter(Mandatory)][string]$CommitId, [Parameter(Mandatory)][object]$Evidence)
    if ($global:PIM_SupportChangeStore -is [hashtable]) {
        if (-not $global:PIM_SupportChangeStore.ContainsKey($CommitId)) { $global:PIM_SupportChangeStore[$CommitId] = [pscustomobject]@{ CommitId = $CommitId; AppId = $Evidence.appId; SignedRequest = $Evidence.signedRequest; BodyB64 = $Evidence.bodyB64; ReceivedUtc = [datetime]::UtcNow } }
        return
    }
    $cmd = $Connection.CreateCommand(); if ($Transaction) { $cmd.Transaction = $Transaction }
    $cmd.CommandText = $script:PimSupportChangeInsertSql
    [void]$cmd.Parameters.AddWithValue('@sc', $CommitId); [void]$cmd.Parameters.AddWithValue('@sa', "$($Evidence.appId)")
    [void]$cmd.Parameters.AddWithValue('@sr', "$($Evidence.signedRequest)"); [void]$cmd.Parameters.AddWithValue('@sb', "$($Evidence.bodyB64)")
    [void]$cmd.ExecuteNonQuery()
}

function Add-PimSupportChangeEvidenceForJournalTx {
    <# Called by both journal writers: the context's .supportChange (a support commit only), once per transaction. Throws with the write. #>
    param([AllowNull()][object]$Connection, [AllowNull()][object]$Transaction, [AllowNull()][object]$Context)
    if ($null -eq $Context -or -not $Context.PSObject.Properties['supportChange'] -or $null -eq $Context.supportChange) { return }
    $m = if ($Context.PSObject.Properties['__supportTx']) { $Context.__supportTx } else { $null }
    if ($null -ne $m -and [object]::ReferenceEquals($m, $Transaction)) { return }
    Add-PimSupportChangeEvidenceTx -Connection $Connection -Transaction $Transaction -CommitId "$($Context.commitId)" -Evidence $Context.supportChange
    if ($null -ne $Transaction) { $Context | Add-Member -NotePropertyName '__supportTx' -NotePropertyValue $Transaction -Force }
}

function Save-PimSupportChangeEvidence {
    <# The evidence of a queued engine action (id 'action:<requestId>'), on its own connection, BEFORE the action is queued. Throws. #>
    param([string]$ConnectionString = '', [Parameter(Mandatory)][string]$CommitId, [Parameter(Mandatory)][object]$Evidence)
    if ($global:PIM_SupportChangeStore -is [hashtable]) { Add-PimSupportChangeEvidenceTx -CommitId $CommitId -Evidence $Evidence; return }
    [void](Invoke-PimSqlNonQuery -ConnectionString $ConnectionString -Sql $script:PimSupportChangeInsertSql -Parameters @{ sc = $CommitId; sa = "$($Evidence.appId)"; sr = "$($Evidence.signedRequest)"; sb = "$($Evidence.bodyB64)" })
}

function Repair-PimSignedRequestEmptySetting {
    <# 3.1.97, the schema step and every update run: a 'SignedRequests' row that is there but EMPTY (Test-PimSignedRequestEmptySetting:
       NULL or blank, {}; an older settings restore wrote such) is set to off, with its audit row and PIM's own record in the same
       transaction, and only when the row is still the one that was read. A damaged text is never touched. Off only when neither
       PIM's own record nor the audit trail names observe or enforce (Resolve-PimSignedEmptyRow); without a record also not when this
       was done before. A normal run never gets as far as the trail. -AskTrail: ONLY the update run, before it rolls -- without it
       nothing kept = nothing done. A trail that does not answer: ok $false, failedRuns counted in 'SignedRequestsTrail' (with the
       first time), and mustHold = $true when there is no record of PIM's own (the update then keeps the old version).
       -> @{ ok; corrected; line; mustHold; failedRuns; firstFailUtc }. Never throws. Seam: -Query { param($sql, $params, $sec) -> rows }. #>
    param([string]$ConnectionString = '', [scriptblock]$Query = $null, [switch]$AskTrail, [int]$TrailTimeoutSec = 300)
    try {
        if (-not $Query) { $csQ = "$ConnectionString"; $Query = New-PimSignedSqlQuerySeam }
        $cur = @(& $Query "SELECT ValueJson, CASE WHEN ValueJson IS NULL THEN 1 ELSE 0 END AS IsNul, CONVERT(NVARCHAR(33), UpdatedUtc, 126) AS RowUtc, (SELECT ValueJson FROM pim.Settings WHERE Name = @rn) AS RecordJson, (SELECT ValueJson FROM pim.Settings WHERE Name = @tn) AS TrailJson FROM pim.Settings WHERE Name = N'SignedRequests'" @{ rn = (Get-PimSignedModeRecordName); tn = (Get-PimSignedModeTrailName) })
        $done = @{ ok = $true; corrected = $false; line = ''; mustHold = $false; failedRuns = 0; firstFailUtc = '' }
        if (-not $cur.Count -or $null -eq $cur[0] -or -not (Test-PimSignedRequestEmptySetting "$($cur[0].ValueJson)")) { return $done }
        $recTxt = "$($cur[0].RecordJson)"; $rowUtc = "$($cur[0].RowUtc)"
        try { $er = Resolve-PimSignedEmptyRow -Query $Query -RecordText $recTxt -RowUtc $rowUtc -TrailJson "$($cur[0].TrailJson)" -AskTrail:$AskTrail -TimeoutSec $TrailTimeoutSec }
        catch {
            # count it for THIS row (no answer kept), so the third run in a row can be reported once
            $fn = 1; $ff = [datetime]::UtcNow.ToString('o')
            try {
                $pk = "$($cur[0].TrailJson)" | ConvertFrom-Json
                if ((Test-PimSignedSameRowUtc $pk.rowUtc $rowUtc) -and -not "$($pk.was)") {
                    $fn = 1 + [int]$pk.failedRuns
                    # pwsh 7 reads the kept time back as a [datetime]: written again as the same ISO text
                    if ($pk.firstFailUtc -is [datetime]) { $ff = $pk.firstFailUtc.ToUniversalTime().ToString('o') } elseif ("$($pk.firstFailUtc)") { $ff = "$($pk.firstFailUtc)" }
                }
            } catch { }
            if ($rowUtc.Trim()) { try { [void](& $Query "MERGE pim.Settings AS t USING (SELECT @n AS Name, @v AS V) AS s ON t.Name = s.Name WHEN MATCHED THEN UPDATE SET ValueJson = s.V, UpdatedUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, ValueJson, UpdatedUtc) VALUES (s.Name, s.V, SYSUTCDATETIME());" @{ n = (Get-PimSignedModeTrailName); v = ([ordered]@{ rowUtc = $rowUtc; was = ''; failedRuns = $fn; firstFailUtc = $ff } | ConvertTo-Json -Compress) }) } catch { } }
            return @{ ok = $false; corrected = $false; mustHold = (-not $recTxt.Trim()); failedRuns = $fn; firstFailUtc = $ff
                      line = "signed requests: the setting is empty and the audit trail could not be read ($(Get-PimSignedSafeError $_)); tried again on the next update run" }
        }
        if (-not $er.known -or $er.named -or ($er.corrected -and -not $recTxt.Trim())) { return $done }
        $now = [datetime]::UtcNow
        $val = [ordered]@{ mode = 'off'; audiences = @(); tenantId = ''; setBy = 'PIM update'; setUtc = $now.ToString('o'); reason = 'the setting was empty'; previousMode = ''; observeSinceUtc = '' } | ConvertTo-Json -Compress
        $rows = @(& $Query @"
SET NOCOUNT ON; SET XACT_ABORT ON;
DECLARE @n INT = 0;
BEGIN TRAN;
IF ISNULL((SELECT ValueJson FROM pim.Settings WITH (UPDLOCK, HOLDLOCK) WHERE Name = @rn), N'') COLLATE Latin1_General_BIN2 = @rec
BEGIN
    UPDATE pim.Settings SET ValueJson = @v, UpdatedUtc = SYSUTCDATETIME() WHERE Name = N'SignedRequests'
       AND ((@nul = 1 AND ValueJson IS NULL) OR (@nul = 0 AND ValueJson COLLATE Latin1_General_BIN2 = @old AND DATALENGTH(ValueJson) = DATALENGTH(@old)));
    SET @n = @@ROWCOUNT;
    IF @n > 0
    BEGIN
        INSERT INTO pim.AuditEvents (Actor, ActorSource, Action, Target, AfterJson, Result) VALUES (N'PIM update', N'update', N'signedrequests.empty-setting', N'signed-requests', @v, N'ok');
        UPDATE pim.Settings SET ValueJson = @r, UpdatedUtc = SYSUTCDATETIME() WHERE Name = @rn;
        IF @@ROWCOUNT = 0 INSERT INTO pim.Settings (Name, ValueJson, UpdatedUtc) VALUES (@rn, @r, SYSUTCDATETIME());
    END
END
COMMIT;
SELECT @n AS corrected;
"@ @{ v = $val; nul = [int]"$($cur[0].IsNul)"; old = "$($cur[0].ValueJson)"; rec = $recTxt; rn = (Get-PimSignedModeRecordName); r = (New-PimSignedModeRecord -Mode 'off' -NowUtc $now) })
        $n = 0
        if (-not $rows.Count -or $null -eq $rows[0] -or -not [int]::TryParse("$($rows[0].corrected)", [ref]$n)) { return @{ ok = $false; corrected = $false; mustHold = $false; failedRuns = 0; firstFailUtc = ''; line = 'signed requests: the setting was not checked, no answer' } }
        return @{ ok = $true; corrected = ($n -gt 0); mustHold = $false; failedRuns = 0; firstFailUtc = ''; line = $(if ($n -gt 0) { 'signed requests: the setting was empty, it is off now' } else { '' }) }
    } catch { return @{ ok = $false; corrected = $false; mustHold = $false; failedRuns = 0; firstFailUtc = ''; line = "signed requests: the setting was not checked ($(Get-PimSignedSafeError $_))" } }
}

function Invoke-PimSignedRequestTokenMigration {
    <#
      SEC-100 interim (Invardia decided 2026-12-10): EVERY stored raw token in pim.SignedRequests is replaced IN PLACE by its
      claims + SHA-256 (ConvertTo-PimSignedRequestInterimToken -- the shape new captures write). NO ROW IS DELETED: every request
      stays recorded. Runs on every install from the updater's schema step (after its quiesce; the updater is db_owner): the
      append-only trigger is disabled for this one UPDATE inside ONE transaction and enabled again before the commit. ONE audit
      event per install when anything was replaced (signedrequests.token-migration, the count). 3.1.92: a raw ID token (TokenKind
      id, no scope) is the verifiable evidence and is KEPT; a raw access token is replaced in every mode, enforce included (a
      change signed only by it is then refused in enforce with its reason, never in silence). Nothing to replace = a no-op.
      Never throws. Seams: -Query { param($sql, $params) rows }, -Apply { param($pairs) replaced count }, -Mode, -Audit.
      Returns @{ ok; replaced; skipped; line }.
    #>
    param([string]$ConnectionString = '', [scriptblock]$Query = $null, [scriptblock]$Apply = $null, [AllowNull()][object]$Mode = $null,
          [scriptblock]$Audit = $null)
    $pfx = Get-PimSignedRequestInterimPrefix
    try {
        if (-not $Query) {
            if (-not "$ConnectionString".Trim()) { return @{ ok = $false; replaced = 0; skipped = $false; line = 'database check 3: not done, no database' } }
            $csQ = "$ConnectionString"
            $Query = { param($sql, $params) @(Invoke-PimSqlQuery -ConnectionString $csQ -Sql $sql -Parameters $params) }
        }
        # only said in the audit row: a mode that cannot be read never stops the correction
        $mode = 'unreadable'
        try { $mode = (Get-PimSignedRequestConfig -Value $(if ($null -ne $Mode) { $Mode } else { Get-PimSignedRequestStored -Query $Query })).mode } catch { $mode = 'unreadable' }
        $rows = @(& $Query "IF OBJECT_ID('pim.SignedRequests') IS NOT NULL SELECT Id, TokenKind, Token FROM pim.SignedRequests WHERE Token NOT LIKE @p" @{ p = "$pfx%" })
        # 3.1.92 (OWNER-ANSWERS-1 point 2): a raw ID TOKEN (TokenKind id, no scope) is the verifiable evidence and stays -- never
        # a bearer here. Every other raw token (an access token: a bearer the API accepts) is replaced, IN EVERY MODE (framework
        # §12.11f item 2: "an access token already stored is purged"; enforce now verifies the ID token instead).
        $isEvidence = { param($r) if ("$($r.TokenKind)".Trim().ToLowerInvariant() -ne 'id') { return $false }; $jp = Get-PimJwtParts -Token "$($r.Token)"; return ($null -ne $jp -and -not "$($jp.payload.scp)".Trim()) }
        $raw = @($rows | Where-Object { $_ -and "$($_.Token)".Trim() -and -not (Test-PimSignedRequestInterim -Token "$($_.Token)") -and -not (& $isEvidence $_) })
        if (-not $raw.Count) { return @{ ok = $true; replaced = 0; skipped = $false; line = 'database check 3: ok, nothing to correct' } }
        $pairs = @($raw | ForEach-Object { [pscustomobject]@{ Id = [long]"$($_.Id)"; Token = (ConvertTo-PimSignedRequestInterimToken -Token "$($_.Token)") } })
        if (-not $Apply) {
            $csA = "$ConnectionString"
            $Apply = {
                param($list)
                $c = New-PimSqlConnection -ConnectionString $csA; $c.Open(); $tx = $null; $n = 0
                try {
                    $tx = $c.BeginTransaction()
                    $run = { param($sql) $cmd = $c.CreateCommand(); $cmd.Transaction = $tx; $cmd.CommandText = $sql; [void]$cmd.ExecuteNonQuery() }
                    & $run 'DISABLE TRIGGER pim.TR_SignedRequests_AppendOnly ON pim.SignedRequests'
                    foreach ($x in @($list)) {
                        $cmd = $c.CreateCommand(); $cmd.Transaction = $tx
                        $cmd.CommandText = 'UPDATE pim.SignedRequests SET Token = @t WHERE Id = @i AND Token NOT LIKE @p'
                        [void]$cmd.Parameters.AddWithValue('@t', "$($x.Token)"); [void]$cmd.Parameters.AddWithValue('@i', [long]$x.Id); [void]$cmd.Parameters.AddWithValue('@p', "$pfx%")
                        $n += [int]$cmd.ExecuteNonQuery()
                    }
                    & $run 'ENABLE TRIGGER pim.TR_SignedRequests_AppendOnly ON pim.SignedRequests'
                    $tx.Commit(); $tx = $null
                    return $n
                } finally {
                    if ($null -ne $tx) { try { $tx.Rollback() } catch { } }   # a rollback also undoes the DISABLE TRIGGER
                    try { $c.Close(); $c.Dispose() } catch { }
                }
            }
        }
        $done = [int](& $Apply $pairs)
        $evt = [ordered]@{ replaced = $done; found = $raw.Count; mode = $mode; note = 'corrected in place; no row deleted' }
        # 3.1.88 review A (blocker): the ONE audit row is REQUIRED (Invardia 2026-12-10) -- "audited" is said only when it was
        # written; a missing / failed audit writer is said and the result is not ok (the rewrite itself is done and not redone)
        $audited = $false; $audErr = ''
        if ($Audit) { try { & $Audit $evt; $audited = $true } catch { $audErr = ((("$($_.Exception.Message)") -split "`n")[0]) } }
        elseif (Get-Command Write-PimAuditEvent -ErrorAction SilentlyContinue) { try { Write-PimAuditEvent -Action 'signedrequests.database-check-3' -Target 'database check 3' -After $evt -Actor 'updater'; $audited = $true } catch { $audErr = ((("$($_.Exception.Message)") -split "`n")[0]) } }
        else { $audErr = 'no audit writer is loaded' }
        if (-not $audited) {
            return @{ ok = $false; replaced = $done; skipped = $false; line = "database check 3: $done corrected (no row deleted), but the audit row was NOT written ($(Get-PimSignedSafeError $audErr))" }
        }
        return @{ ok = $true; replaced = $done; skipped = $false; line = "database check 3: $done corrected (no row deleted; audited)" }
    } catch {
        return @{ ok = $false; replaced = 0; skipped = $false; line = "database check 3: did NOT run ($(Get-PimSignedSafeError $_)), tried again on the next update run" }
    }
}

# =====================================================================================================================
# THE MODE
# =====================================================================================================================

function ConvertTo-PimSignedRequestMode {
    <# PURE. off | observe | enforce, each only as a TEXT spelled so (any case). Anything else -- another word, an empty text, a number,
       true / false, null, a list (also one that holds a known word), an object -- = 'unreadable' with .unknown set: never off, never
       observe. Returns @{ mode; unknown; raw }. #>
    param([AllowNull()][object]$Value)
    $raw = "$Value".Trim()
    if ($Value -is [string] -and $raw.ToLowerInvariant() -in @('off', 'observe', 'enforce')) { return @{ mode = $raw.ToLowerInvariant(); unknown = $false; raw = $raw } }
    return @{ mode = 'unreadable'; unknown = $true; raw = $raw }
}

function Test-PimSignedRequestEmptySetting {
    <# PURE. Is a 'SignedRequests' setting that IS there empty: NULL, blank or {}? Anything else is not: an object without a mode, or
       with an empty one, holds something and is damaged. #>
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $true }
    $o = $Value
    if ($o -is [string]) {
        if (-not $o.Trim()) { return $true }
        if (-not $o.Trim().StartsWith('{')) { return $false }
        try { $o = $o | ConvertFrom-Json } catch { return $false }
        if ($null -eq $o) { return $false }
    }
    if ($o -is [array] -or $o -is [valuetype]) { return $false }
    if ($o -is [System.Collections.IDictionary]) { return ($o.Count -eq 0) }
    return (@($o.PSObject.Properties).Count -eq 0)
}

function Get-PimSignedRequestConfig {
    <#
      PURE given -Value: pim.Settings['SignedRequests'] ({ mode; audiences[]; tenantId } -- the stored text or the parsed object)
      -> @{ mode; unknown; audiences; tenantId; raw }. $null = there is no such setting = off; an empty one (blank, {}:
      Test-PimSignedRequestEmptySetting) = off too, when Get-PimSignedRequestStored gives it out as empty. A setting that holds
      anything else and no usable mode = 'unreadable' (3.1.97).
    #>
    param([AllowNull()][object]$Value, [string[]]$ExtraAudiences = @())
    $o = $Value; $broken = $false; $empty = Test-PimSignedRequestEmptySetting $Value
    if ($empty -and $o -is [string] -and -not $o.Trim()) { $o = [pscustomobject]@{ mode = '' } }
    if ($o -is [string]) {
        # a list with one object would unroll to that object: only an object counts
        if ($o.Trim().StartsWith('{')) { try { $o = $o | ConvertFrom-Json } catch { $broken = $true } } else { $broken = $true }
    } elseif ($o -is [array]) { $broken = $true }
    if ($broken) { $o = [pscustomobject]@{ mode = '' } }
    $get = { param($n) if ($null -eq $o) { $null } elseif ($o -is [System.Collections.IDictionary]) { $o[$n] } elseif ($o.PSObject.Properties[$n]) { $o.$n } else { $null } }
    $h = @{ v = $null }   # the mode EXACTLY as stored: & $get would unroll a list of one to its word
    if ($o -is [System.Collections.IDictionary]) { $h.v = $o['mode'] } elseif ($null -ne $o -and $o.PSObject.Properties['mode']) { $h.v = $o.PSObject.Properties['mode'].Value }
    $m = if ($null -eq $o -or $empty) { @{ mode = 'off'; unknown = $false; raw = '' } } else { ConvertTo-PimSignedRequestMode -Value $h.v }
    $aud = New-Object System.Collections.Generic.List[string]
    foreach ($a in @(@(& $get 'audiences') + @($ExtraAudiences))) { foreach ($p in @("$a" -split '[,;]+')) { $t = $p.Trim(); if ($t -and -not $aud.Contains($t)) { $aud.Add($t) } } }
    return @{ mode = $m.mode; unknown = $m.unknown; raw = $m.raw; audiences = @($aud.ToArray()); tenantId = "$(& $get 'tenantId')".Trim() }
}

function Get-PimSignedRequestStored {
    <# The stored 'SignedRequests' setting EXACTLY as it is: $null = no such row (never set); else its text, '' for an empty one --
       with ONE exception: an EMPTY one (Test-PimSignedRequestEmptySetting) reads as 'emptied' (no usable mode: something other than
       PIM emptied it) when PIM's own record names observe or enforce, when the audit trail's answer KEPT for this row does, or when
       neither a record nor a kept answer exists (an install from before 3.1.97: its update run asks the trail BEFORE anything
       rolls). Never reads the audit trail itself. THROWS when it cannot be read -- the caller never reads that as "never set".
       Seam: -Query { param($sql, $params, $timeoutSec) -> rows }. #>
    param([string]$ConnectionString = '', [scriptblock]$Query = $null)
    if (-not $Query) { $csQ = "$ConnectionString"; $Query = New-PimSignedSqlQuerySeam }
    $rows = @(& $Query "SELECT ValueJson, CONVERT(NVARCHAR(33), UpdatedUtc, 126) AS RowUtc, (SELECT ValueJson FROM pim.Settings WHERE Name = N'$(Get-PimSignedModeRecordName)') AS RecordJson, (SELECT ValueJson FROM pim.Settings WHERE Name = N'$(Get-PimSignedModeTrailName)') AS TrailJson FROM pim.Settings WHERE Name = N'SignedRequests'" @{})
    if (-not $rows.Count) {
        # review 1 (SIGNED-MODE-DAMAGED-1): the row DELETED while PIM's own record names observe or enforce (or cannot be read) is not
        # "never set" -- it reads as 'emptied' (no usable mode), exactly like an emptied row. No record, or one that says off = never set.
        $recRows = @(& $Query "SELECT ValueJson FROM pim.Settings WHERE Name = N'$(Get-PimSignedModeRecordName)'" @{})
        if ($recRows.Count -and (Get-PimSignedRecordSays "$($recRows[0].ValueJson)") -eq 'set') { return 'emptied' }
        return $null
    }
    $txt = "$($rows[0].ValueJson)"
    if (-not (Test-PimSignedRequestEmptySetting $txt)) { return $txt }
    $rec = "$($rows[0].RecordJson)"
    $res = Resolve-PimSignedEmptyRow -Query $Query -RecordText $rec -RowUtc "$($rows[0].RowUtc)" -TrailJson "$($rows[0].TrailJson)"
    if ($res.named -or (-not $res.known -and -not $rec.Trim())) { return 'emptied' }
    return $txt
}

function New-PimSignedSqlQuerySeam {
    <# { param($sql, $params, $timeoutSec) -> rows } on the store in the CALLER's $csQ (a plain block, read where it runs: never
       .GetNewClosure(), which would not see a function defined in a script); a timeout of its own when one is given. #>
    return { param($sql, $params, $sec)
        $a = @{ ConnectionString = $csQ; Sql = $sql; Parameters = $(if ($params) { $params } else { @{} }) }
        if ([int]$sec -gt 0 -and (Get-Command Invoke-PimSqlQuery).Parameters.ContainsKey('CommandTimeoutSec')) { $a['CommandTimeoutSec'] = [int]$sec }
        @(Invoke-PimSqlQuery @a) }
}

function Get-PimSignedModeTrailName { <# PURE. LITERAL. Where the audit trail's answer for the empty row is kept. #> return 'SignedRequestsTrail' }
function Get-PimSignedModeTrailFrom { <# PURE. LITERAL. No mode row is older: signed requests came after this day. #> return [datetime]::new(2026, 10, 1, 0, 0, 0, [DateTimeKind]::Utc) }
function Get-PimSignedModeTrailIndexSql {
    <# PURE. The filtered index the trail read uses (the schema step creates it, as the updater, db_owner): only the mode rows, so
       the read is one row whatever the size of the audit table. ONLINE (default): PIM Manager's audit rows go on while it is built;
       -Offline only when the database refuses an online build. The SET options a filtered index needs are set on this connection
       (every PIM writer uses SqlClient, which has them on). #>
    param([switch]$Offline, [switch]$LowPriority)
    # DQ review 1 (3.1.97): ONLINE with WAIT_AT_LOW_PRIORITY -- it never queues PIM Manager's audit writes behind its schema lock; when
    # the lock is not free in 5 minutes it gives up itself (ABORT_AFTER_WAIT = SELF) and the next day tries again
    $with = if ($Offline) { 'ONLINE = OFF' } elseif ($LowPriority) { 'ONLINE = ON (WAIT_AT_LOW_PRIORITY (MAX_DURATION = 5 MINUTES, ABORT_AFTER_WAIT = SELF))' } else { 'ONLINE = ON' }
    return "SET QUOTED_IDENTIFIER ON; SET ANSI_NULLS ON; SET ANSI_PADDING ON; SET ANSI_WARNINGS ON; SET ARITHABORT ON; SET CONCAT_NULL_YIELDS_NULL ON; SET NUMERIC_ROUNDABORT OFF; IF OBJECT_ID(N'pim.AuditEvents') IS NOT NULL AND NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_pim_AuditEvents_SignedMode' AND object_id = OBJECT_ID(N'pim.AuditEvents')) CREATE INDEX IX_pim_AuditEvents_SignedMode ON pim.AuditEvents (Ts DESC, Id DESC) INCLUDE (Action, Result) WHERE Action IN (N'signedrequests.mode', N'signedrequests.mode-outside', N'signedrequests.empty-setting') WITH ($with);"
}

function Get-PimSignedModeTrailIndexStateName { <# PURE. LITERAL. Where a failed build of the trail index is recorded. #> return 'SignedRequestsTrailIndex' }

function Invoke-PimSignedModeTrailIndex {
    <# The ONE-TIME build of the trail index (Get-PimSignedModeTrailIndexSql), from the schema step. COST (DATABASE-CHECKS.md): one read
       of pim.AuditEvents, online; it waits for its lock at LOW priority (5 minutes, then it gives up itself) and its own run is limited
       to -TimeoutSec. A FAILED build is recorded ('SignedRequestsTrailIndex' { failedUtc; error }) and NOT tried again the same UTC day:
       a large install pays the scan at most once a day until it succeeds. Order: online at low priority; a database that does not
       know WAIT_AT_LOW_PRIORITY -> plain online; one that refuses online -> offline. Never throws.
       Seams: -Run { param($sql) } (throws on failure), -GetSetting { param($n) } (raw text), -SetSetting { param($n, $json) }.
       -> @{ built; skipped; line } #>
    param([Parameter(Mandatory)][scriptblock]$Run, [scriptblock]$GetSetting = $null, [scriptblock]$SetSetting = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    $name = Get-PimSignedModeTrailIndexStateName; $now = $NowUtc.ToUniversalTime()
    $st = $null; if ($GetSetting) { try { $raw = & $GetSetting $name; if ("$raw".Trim()) { $st = "$raw" | ConvertFrom-Json } } catch { $st = $null } }
    $failedAt = $null
    if ($st -and $st.failedUtc) { if ($st.failedUtc -is [datetime]) { $failedAt = $st.failedUtc.ToUniversalTime() } else { $t = [datetimeoffset]::MinValue; if ([datetimeoffset]::TryParse("$($st.failedUtc)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$t)) { $failedAt = $t.UtcDateTime } } }
    if ($failedAt -and $failedAt.Date -eq $now.Date) { return @{ built = $false; skipped = $true; line = "the index of the sign-in proof mode rows failed at $($failedAt.ToString('HH:mm'))Z today -- not tried again before tomorrow" } }
    $err = ''
    foreach ($v in @(@{ LowPriority = $true }, @{ }, @{ Offline = $true })) {
        try { [void](& $Run (Get-PimSignedModeTrailIndexSql @v)); $err = ''; break }
        catch {
            $err = "$((("$($_.Exception.Message)") -split "`n")[0])"
            # review 2 (3.1.97): another run builds it right now (SQL 1912, whose text also says "online index operation"), or has just
            # made it (1913). Not a database that refuses ONLINE: never on to the offline build, which would hold the audit writes.
            if ($err -match '(?i)conflicts with another concurrent operation|index or statistics with (the )?name .+ already exists') {
                return @{ built = $false; skipped = $true; line = 'the index of the sign-in proof mode rows is being made by another run -- left to it' }
            }
            if ($v.LowPriority -and $err -match '(?i)WAIT_AT_LOW_PRIORITY|syntax') { continue }   # this database does not know it
            if (-not $v.Offline -and -not $v.LowPriority -and $err -match '(?i)online') { continue }                               # it refuses an online build
            if ($v.LowPriority -and $err -match '(?i)online') { continue }
            break
        }
    }
    if (-not $err) {
        if ($st -and $SetSetting) { try { & $SetSetting $name '{"failedUtc":"","error":""}' } catch { } }
        return @{ built = $true; skipped = $false; line = '' }
    }
    if ($SetSetting) { try { & $SetSetting $name (([ordered]@{ failedUtc = $now.ToString('o'); error = $err }) | ConvertTo-Json -Compress) } catch { } }
    return @{ built = $false; skipped = $false; line = "the index of the sign-in proof mode rows could not be created ($err) -- tried again tomorrow" }
}

function Get-PimSignedRecordSays {
    <# PURE. What PIM's own record of the mode (its text) says about a setting that is empty now:
         off  the last mode PIM knew was off;
         set  it names observe or enforce -- also as what it was before a change made outside PIM --, an unknown word, or the record
              itself cannot be read;
         ask  it does not know: no record, or only 'not readable'.
       Off and ask: a kept answer of the audit trail is used too (empty = off only when NEITHER names observe or enforce). #>
    param([AllowNull()][string]$RecordText)
    if (-not "$RecordText".Trim()) { return 'ask' }
    $r = ConvertFrom-PimSignedModeRecord $RecordText
    if ($null -eq $r) { return 'set' }
    $words = @($r.mode); if ($r.pending) { $words += $r.pending }; if ($null -ne $r.outside) { $words += $r.outside.was }
    if (@($words | Where-Object { $_ -notin @('off', 'not readable') }).Count) { return 'set' }
    if ($null -ne $r.outside) { return $(if ($r.outside.was -eq 'off') { 'off' } else { 'ask' }) }
    return $(if (@($words | Where-Object { $_ -ne 'off' }).Count) { 'ask' } else { 'off' })
}

function Resolve-PimSignedEmptyRow {
    <# Does something name observe or enforce as the last mode of a setting that is EMPTY now? -> @{ named; known; was; corrected }.
       PIM's record names it = named. Else the audit trail's answer KEPT for this row ('SignedRequestsTrail', keyed by the row's own
       UpdatedUtc). Nothing kept: -AskTrail (ONLY the update run, before it rolls) reads the trail (Get-PimSignedModeTrail, one
       row on its filtered index, -TimeoutSec of its own) and keeps the answer; without it known = $false (the caller decides).
       THROWS when the trail is asked and does not answer. #>
    param([Parameter(Mandatory)][scriptblock]$Query, [string]$RecordText = '', [string]$RowUtc = '', [string]$TrailJson = '', [switch]$AskTrail, [int]$TimeoutSec = 300)
    if ((Get-PimSignedRecordSays $RecordText) -eq 'set') { return @{ named = $true; known = $true; was = ''; corrected = $false } }
    $t = Get-PimSignedModeTrailKept -TrailJson $TrailJson -RowUtc $RowUtc
    if ($null -eq $t) {
        if (-not $AskTrail) { return @{ named = $false; known = $false; was = ''; corrected = $false } }
        $t = Get-PimSignedModeTrail -Query $Query -TimeoutSec $TimeoutSec
        if ("$RowUtc".Trim()) {
            $kj = [ordered]@{ rowUtc = "$RowUtc".Trim(); was = $t.was; corrected = [bool]$t.corrected; readUtc = [datetime]::UtcNow.ToString('o') } | ConvertTo-Json -Compress
            try { [void](& $Query "MERGE pim.Settings AS t USING (SELECT @n AS Name, @v AS V) AS s ON t.Name = s.Name WHEN MATCHED THEN UPDATE SET ValueJson = s.V, UpdatedUtc = SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, ValueJson, UpdatedUtc) VALUES (s.Name, s.V, SYSUTCDATETIME());" @{ n = (Get-PimSignedModeTrailName); v = $kj }) } catch { }
        }
    }
    return @{ named = ($t.was -in @('observe', 'enforce', 'not known')); known = $true; was = $t.was; corrected = $t.corrected }
}

function Get-PimSignedModeTrailKept {
    <# PURE. The trail's answer kept for THIS row -> @{ was; corrected } or $null (none, another row's, or a failed read's count). #>
    param([string]$TrailJson = '', [string]$RowUtc = '')
    if (-not "$RowUtc".Trim() -or -not "$TrailJson".Trim()) { return $null }
    try { $k = "$TrailJson" | ConvertFrom-Json } catch { return $null }
    if (-not (Test-PimSignedSameRowUtc $k.rowUtc $RowUtc) -or "$($k.was)" -notin @('off', 'none', 'observe', 'enforce', 'not known')) { return $null }
    return @{ was = "$($k.was)"; corrected = [bool]$k.corrected }
}

function Test-PimSignedSameRowUtc {
    <# PURE. Is a kept row time the row's own (-B, the text SQL gives)? pwsh 7's ConvertFrom-Json turns the kept ISO text into a
       [datetime], so "$value" no longer reads as it was written: compared by ticks, a text that is no time by its exact text. #>
    param([AllowNull()][object]$A, [AllowNull()][object]$B)
    $tk = { param($v) if ($v -is [datetime]) { return $v.Ticks }; $d = [datetime]::MinValue
        if ("$v".Trim() -and [datetime]::TryParse("$v".Trim(), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$d)) { return $d.Ticks }; return $null }
    if (-not "$B".Trim() -or $null -eq $A) { return $false }
    $ta = & $tk $A; $tb = & $tk $B
    if ($null -ne $ta -and $null -ne $tb) { return ($ta -eq $tb) }
    return ("$A".Trim() -ceq "$B".Trim())
}

function Get-PimSignedModeTrail {
    <# The last mode PIM's AUDIT TRAIL knows, for a setting that is empty. -> @{ was; corrected }: was = off | observe | enforce |
       none (no mode row: never set, or pruned by the audit retention) | not known (the newest row cannot be read); corrected = the
       newest row is the update run's own "empty = off".
       COST: the mode rows only (a SuperAdmin's saved mode, a change seen outside PIM, the "empty = off"), newest first from the day
       signed requests came, through the filtered index IX_pim_AuditEvents_SignedMode (Get-PimSignedModeTrailIndexSql): one row,
       however big the table. Asked only by the update run. THROWS when the trail cannot be read. #>
    param([Parameter(Mandatory)][scriptblock]$Query, [int]$TimeoutSec = 300)
    $acts = @('signedrequests.mode', 'signedrequests.mode-outside', 'signedrequests.empty-setting')
    # DQ review 1 (3.1.97): a REFUSED mode row is no mode -- left out IN the read, so 20 refused rows never hide an older saved one
    $raw = @(& $Query "SELECT TOP (20) Action, Result, AfterJson FROM pim.AuditEvents WHERE Action IN (N'signedrequests.mode', N'signedrequests.mode-outside', N'signedrequests.empty-setting') AND NOT (Action = N'signedrequests.mode' AND ISNULL(Result, N'') <> N'ok') AND Ts >= @from ORDER BY Ts DESC, Id DESC" @{ from = (Get-PimSignedModeTrailFrom) } $TimeoutSec |
              Where-Object { $_ })
    $rows = @($raw | Where-Object { "$($_.Action)" -in $acts -and -not ("$($_.Action)" -eq 'signedrequests.mode' -and "$($_.Result)" -and "$($_.Result)" -ne 'ok') } | Select-Object -First 1)
    # a full answer of rows that are all no mode cannot say there is none: an older saved mode may sit behind them
    if (-not $rows.Count -and $raw.Count -ge 20) { return @{ was = 'not known'; corrected = $false } }
    if (-not $rows.Count) { return @{ was = 'none'; corrected = $false } }
    $r = $rows[0]; $a = "$($r.Action)"
    if ($a -eq 'signedrequests.empty-setting') { return @{ was = 'off'; corrected = $true } }
    $o = $null; try { $o = "$($r.AfterJson)" | ConvertFrom-Json } catch { $o = $null }
    if ($null -eq $o) { return @{ was = 'not known'; corrected = $false } }
    $w = { param($n) if ($o.PSObject.Properties[$n] -and $o.$n -is [string]) { $o.$n.Trim().ToLowerInvariant() } else { '' } }
    if ($a -eq 'signedrequests.mode') { $m = & $w 'mode'; return @{ was = $(if ($m -in @('off', 'observe', 'enforce')) { $m } else { 'not known' }); corrected = $false } }
    # a change seen outside PIM: either of its words naming observe or enforce counts, the new one first
    $now = & $w 'now'; $was = & $w 'was'
    foreach ($x in $now, $was) { if ($x -in @('observe', 'enforce')) { return @{ was = $x; corrected = $false } } }
    if ($now -eq 'off' -or $was -eq 'off') { return @{ was = 'off'; corrected = $false } }
    return @{ was = 'not known'; corrected = $false }
}

function Get-PimSignedRequestText {
    <# PURE. LITERAL. The customer-visible signed-request texts, EXACTLY as Invardia approved them (2026-12-12, lane K ruling).
       Change one only with a new approval. 'write-refused' = the first sentence of 'enforce-unavailable' + 'reload'. #>
    param([ValidateSet('enforce-unavailable', 'interim', 'reload', 'write-refused', 'token-reused', 'mode-unreadable', 'not-recorded')][string]$Name)
    switch ($Name) {
        'mode-unreadable'     { return 'PIM Manager could not read its sign-in proof setting, so nothing was changed. Try again in a minute.' }
        'not-recorded'        { return 'PIM Manager could not record this change, so nothing was changed. Try again in a minute.' }
        'token-reused'        { return 'This sign-in was already used for another change. It was recorded, not run.' }
        'enforce-unavailable' { return 'Enforce needs a sign-in that can be verified. Switch it on from PIM Manager in the browser. A change made from a script or MCP cannot be verified. Observe stays available.' }
        'interim'             { return 'Not verifiable (interim): this request did not carry a verified browser sign-in (script or MCP caller). It was recorded, not run.' }
        'reload'              { return 'Reload the page and try again.' }
        'write-refused'       { return 'Enforce needs a sign-in that can be verified. Reload the page and try again.' }
    }
}

function New-PimSignedRequestSettingValue {
    <#
      PURE. The new pim.Settings 'SignedRequests' record a SuperAdmin asked for: -Mode off | observe | enforce (nothing else is
      stored), a reason of >= 10 characters, and for ENFORCE an explicit -ConfirmEnforce (enforce holds every change whose
      commit does not verify -- it is never reached by accident). -Audiences: the Manager's own sign-in audiences (Easy Auth
      client id, the MCP API); empty keeps the stored ones. Returns @{ ok; status; error; value }.
      ENFORCE-SAFE-WAY-1 (3.1.97): the switch TO enforce also needs -EnforceCheck (Get-PimSignedEnforceCheck's answer) with
      ok = $true; not given = refused (409, its .error says what is missing). Saving enforce while it IS on is no switch.
      observeSinceUtc = since when observe runs without a break: kept on observe -> observe, new on every other way into observe.
    #>
    param([AllowNull()][object]$Previous, [string]$Mode = '', [string[]]$Audiences = @(), [string]$TenantId = '', [string]$By = '',
          [string]$Reason = '', [bool]$ConfirmEnforce = $false, [datetime]$NowUtc = ([datetime]::UtcNow), [bool]$EnforceAvailable = $false,
          [AllowNull()][object]$EnforceCheck = $null)
    $m = "$Mode".Trim().ToLowerInvariant()
    if ($m -notin @('off', 'observe', 'enforce')) { return @{ ok = $false; status = 400; error = "mode must be off, observe or enforce (got '$Mode')"; value = $null } }
    if ("$Reason".Trim().Length -lt 10) { return @{ ok = $false; status = 400; error = 'a reason of at least 10 characters is required'; value = $null } }
    $prev = Get-PimSignedRequestConfig -Value $Previous
    # the switch TO enforce is locked in this version; an install that has it keeps it, and can lower it
    if ($m -eq 'enforce' -and $prev.mode -ne 'enforce') { $lock = Get-PimSignedEnforceLock; if ($lock) { return @{ ok = $false; status = 409; error = $lock; value = $null } } }
    # OWNER-ANSWERS-1 point 2 (3.1.92; SEC-100 / SECURITY-BASELINE-1 point 2): enforce needs VERIFIABLE evidence. The Manager
    # sets -EnforceAvailable only when the request that switches enforce on itself carries the browser sign-in's ID token and
    # that token verifies (Test-PimSignedRequestIdTokenEvidence) -- proof that this install stores verifiable evidence.
    if ($m -eq 'enforce' -and -not $EnforceAvailable) { return @{ ok = $false; status = 409; error = (Get-PimSignedRequestText -Name 'enforce-unavailable'); value = $null } }
    if ($m -eq 'enforce' -and -not $ConfirmEnforce) { return @{ ok = $false; status = 400; error = 'enforce holds every change whose signed request does not verify -- send confirmEnforce: true to switch it on'; value = $null } }
    # 3.1.97: lowering the mode needs the same proof as every other write, decided here too.
    if ($m -ne 'enforce' -and $prev.mode -in @('enforce', 'unreadable') -and -not $EnforceAvailable) { return @{ ok = $false; status = 409; error = (Get-PimSignedRequestText -Name 'write-refused'); value = $null } }
    if ($m -eq 'enforce' -and $prev.mode -ne 'enforce' -and -not ($null -ne $EnforceCheck -and $EnforceCheck.ok -eq $true)) {
        $ecErr = if ($null -ne $EnforceCheck) { "$($EnforceCheck.error)".Trim() } else { '' }
        if (-not $ecErr) { $ecErr = (Get-PimSignedEnforceCheck -Setting $Previous -History $null -SetupFacts $null -NowUtc $NowUtc).error }
        return @{ ok = $false; status = 409; error = $ecErr; value = $null }
    }
    $obsSince = Get-PimSignedObserveSince -Setting $Previous
    $obsText = if ($m -eq 'off') { '' } elseif ($null -ne $obsSince) { $obsSince.ToString('o') } elseif ($m -eq 'observe') { (ConvertTo-PimSignedUtc $NowUtc).ToString('o') } else { '' }
    $aud = @(@($Audiences) | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Select-Object -Unique)
    if (-not $aud.Count) { $aud = @($prev.audiences) }
    $tid = "$TenantId".Trim(); if (-not $tid) { $tid = "$($prev.tenantId)" }
    return @{ ok = $true; status = 200; error = ''; value = [ordered]@{ mode = $m; audiences = @($aud); tenantId = $tid; setBy = "$By"; setUtc = $NowUtc.ToString('o')
                                                                       reason = "$Reason".Trim(); previousMode = "$($prev.mode)"; observeSinceUtc = $obsText } }
}

function Get-PimSignedRequestSettingValue {
    <# The stored 'SignedRequests' setting, from the already-hydrated settings ($global:PIM_NamingConventions -- no SQL read),
       else ONE read when a store is given and nothing was hydrated. Never throws ($null = off). #>
    param([string]$ConnectionString = '', [string]$Name = 'SignedRequests')
    if ($global:PIM_SignedRequestSettingSeam -is [hashtable]) { return $global:PIM_SignedRequestSettingSeam[$Name] }
    if ($global:PIM_NamingConventions -is [hashtable]) {
        if ($global:PIM_NamingConventions.ContainsKey($Name)) { return $global:PIM_NamingConventions[$Name] }
        if ($global:PIM_NamingConventions.Count -gt 0) { return $null }
    }
    if ("$ConnectionString".Trim() -and (Get-Command Get-PimSqlSetting -ErrorAction SilentlyContinue)) {
        try { return (Get-PimSqlSetting -ConnectionString $ConnectionString -Name $Name) } catch { Write-Warning "[signed-requests] the '$Name' setting could not be read (treated as off): $($_.Exception.Message)" }
    }
    return $null
}

# =====================================================================================================================
# ENFORCE-SAFE-WAY-1 (3.1.97; Invardia 2026-12-15 after decision 922d8fc5): THE WAY INTO ENFORCE
#   Enforce can be switched on only after 7 days of observe, in a row, in which EVERY person's change carried a sign-in proof,
#   and while database check 2 is clean. Decided HERE, for every caller of POST /api/signed-requests/mode. No
#   exemption: what cannot be read is a refusal with its reason.
#   What is looked at (both must be clean):
#     * the change journal (pim.CommitJournal): every commit that names a person (initiator / approver) needs a signature row
#       of THAT person that the Manager verified as the sign-in's ID token, and whose token backs no earlier change -- what the
#       engine would accept in enforce;
#     * every write without a proof (settings, staging, approvals, queued actions ... -- most are in no journal): the Manager
#       writes an audit row 'signedrequests.no-proof' BEFORE it runs one, so a restart or another replica never loses it; a
#       write its route then refused is taken back with a second row, and a commit it made is not counted again.
# =====================================================================================================================

function Get-PimSignedProofWindowDays   { <# PURE. LITERAL. Days of observe without one unproven change before enforce. #> return 7 }
function Get-PimSignedTokenViewMaxHours { <# PURE. LITERAL. How old the updater's view check may be when enforce is switched on. #> return 48 }
function Get-PimSignedNoProofAction     { <# PURE. LITERAL. The audit action of a person's write that arrived without a sign-in token. #> return 'signedrequests.no-proof' }
function Get-PimSignedNoProofEndAction  { <# PURE. LITERAL. What became of such a write: done = false (refused by its route, nothing changed) or the commits it made. #> return 'signedrequests.no-proof-end' }
function Get-PimSignedProofCheckPrefix  { <# PURE. LITERAL. How ManagerCheck starts when the Manager verified the sign-in's ID token (New-PimManagerSignedRequestCapture). #> return 'verified by the Manager on receipt (the sign-in''s ID token' }

function ConvertTo-PimSignedUtc {
    <# PURE. A stored time (DATETIME2 = UTC without a kind, an ISO text, a JSON date) as UTC; $null when it is none. #>
    param([AllowNull()][object]$Value)
    if ($null -eq $Value -or $Value -is [DBNull]) { return $null }
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime }
    if ($Value -is [datetime]) { if ($Value.Kind -eq [DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc) }; return $Value.ToUniversalTime() }
    $o = [datetimeoffset]::MinValue
    if ([datetimeoffset]::TryParse("$Value".Trim(), [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]'AssumeUniversal,AdjustToUniversal', [ref]$o)) { return $o.UtcDateTime }
    return $null
}

function Get-PimSignedObserveSince {
    <# PURE. Since when the stored setting is on OBSERVE without a break (its observeSinceUtc); $null when it is not on observe, or
       the start was never recorded (a setting stored before 3.1.97): observe is then saved once more. #>
    param([AllowNull()][object]$Setting)
    $c = Get-PimSignedRequestConfig -Value $Setting
    if ($c.mode -ne 'observe' -or $c.unknown) { return $null }
    $o = $Setting; if ($o -is [string]) { try { $o = $o | ConvertFrom-Json } catch { return $null } }
    $v = if ($o -is [System.Collections.IDictionary]) { $o['observeSinceUtc'] } elseif ($null -ne $o -and $o.PSObject.Properties['observeSinceUtc']) { $o.observeSinceUtc } else { $null }
    return (ConvertTo-PimSignedUtc $v)
}

function Test-PimSignedRequestProof {
    <# PURE. Is this signature (a stored row, or a capture) a sign-in PROOF: an ID token the Manager verified for its caller, backing
       no earlier change? A script's or MCP's bearer, or a token that was not verified, is none. #>
    param([AllowNull()][object]$Signature)
    if ($null -eq $Signature) { return $false }
    if ("$($Signature.TokenKind)".Trim().ToLowerInvariant() -ne 'id') { return $false }
    if (-not "$($Signature.ManagerCheck)".Trim().StartsWith((Get-PimSignedProofCheckPrefix), [StringComparison]::Ordinal)) { return $false }
    return (-not "$($Signature.ReusedFrom)".Trim())
}

function Get-PimSignedProofSource {
    <# PURE. What made this signature's request, from what the Manager wrote when it VERIFIED it (ManagerCheck): mcp | script | page;
       '' when it does not say -- never a guess. #>
    param([AllowNull()][object]$Signature)
    $c = if ($null -eq $Signature) { '' } else { "$($Signature.ManagerCheck)".Trim() }
    if ($c -match '^verified by the Manager on receipt \(MCP bearer\b') { return 'mcp' }
    if ($c -match '^verified by the Manager on receipt \(bearer\b') { return 'script' }
    if ($c -match '^verified by the Manager on receipt \((access-token|id-token-fallback)\b' -or $c.StartsWith((Get-PimSignedProofCheckPrefix), [StringComparison]::Ordinal)) { return 'page' }
    return ''
}

function Get-PimSignedMissSource {
    <# PURE. What made a write that arrived with NO token: mcp (its route), script (it sent an Authorization header), page (a browser:
       Sec-Fetch-Mode is set by browsers only, a page script cannot set it); '' = not known. #>
    param([string]$Route = '', [bool]$HasAuthorization = $false, [string]$FetchMode = '')
    if ("$Route" -match '(?i)\s/mcp$') { return 'mcp' }
    if ($HasAuthorization) { return 'script' }
    if ("$FetchMode".Trim()) { return 'page' }
    return ''
}

function Format-PimSignedMadeBy {
    <# PURE. "Made by: a script, MCP, PIM Manager's web page, not known." -- only what applies; '' for an empty list. #>
    param([string[]]$Sources = @())
    $t = [ordered]@{ script = 'a script'; mcp = 'MCP'; page = "PIM Manager's web page"; unknown = 'not known' }
    $l = @(foreach ($k in $t.Keys) { if (@($Sources) -contains $k) { $t[$k] } })
    if (-not $l.Count) { return '' }
    return "Made by: $($l -join ', ')."
}

function Measure-PimSignedProofGaps {
    <# PURE. -Commits: journal rows { CommitId; InitiatedBy; ApprovedBy; AtUtc }. -Signatures: { CommitId; Identity; TokenKind;
       ManagerCheck; ReusedFrom }. -Covered: commit ids a Manager record already counts (never counted twice). -> @{ changes (commits that name a person); missing (of them, without a proof of every person
       they name); lastMissingUtc; sources (what made the missing ones: script | mcp | page | unknown) }. #>
    param([object[]]$Commits = @(), [object[]]$Signatures = @(), [string[]]$Covered = @())
    $have = @{}; $seen = @{}; $skip = @{}; foreach ($x in @($Covered)) { if ("$x".Trim()) { $skip["$x".Trim().ToLowerInvariant()] = $true } }
    foreach ($s in @($Signatures)) {
        if ($null -eq $s) { continue }
        $sk = ("{0}|{1}" -f "$($s.CommitId)".Trim(), "$($s.Identity)".Trim()).ToLowerInvariant()
        if (Test-PimSignedRequestProof $s) { $have[$sk] = $true }
        $src = Get-PimSignedProofSource $s; if ($src) { $seen[$sk] = $src }
    }
    $all = @{}; $bad = @{}; $last = $null; $by = @{}
    foreach ($c in @($Commits)) {
        if ($null -eq $c) { continue }
        $cid = "$($c.CommitId)".Trim().ToLowerInvariant()
        if ($skip.ContainsKey($cid)) { continue }
        foreach ($who in @("$($c.InitiatedBy)".Trim(), "$($c.ApprovedBy)".Trim())) {
            if (-not (Test-PimSignedRequestPerson -Actor $who)) { continue }
            $all[$cid] = $true; $hk = "$cid|$($who.ToLowerInvariant())"
            if ($have.ContainsKey($hk)) { continue }
            $bad[$cid] = $true; $by[$(if ($seen.ContainsKey($hk)) { $seen[$hk] } else { 'unknown' })] = $true
            $at = ConvertTo-PimSignedUtc $c.AtUtc
            if ($null -ne $at -and ($null -eq $last -or $at -gt $last)) { $last = $at }
        }
    }
    return @{ changes = $all.Count; missing = $bad.Count; lastMissingUtc = $last; sources = @($by.Keys) }
}

function Get-PimSignedProofHistorySql {
    <# PURE. The three reads of the window (@f = its start). No IF OBJECT_ID on purpose: a missing table must FAIL the read. #>
    param([ValidateSet('commits', 'signatures', 'misses', 'covered')][string]$Part)
    switch ($Part) {
        'commits' { return @"
SELECT CommitId, InitiatedBy, ApprovedBy, MAX(CommittedUtc) AS AtUtc FROM pim.CommitJournal
WHERE CommittedUtc >= @f AND (InitiatedBy LIKE N'%@%' OR ApprovedBy LIKE N'%@%')
GROUP BY CommitId, InitiatedBy, ApprovedBy
"@ }
        'signatures' { return @"
SELECT s.CommitId, s.[Identity], s.TokenKind, s.ManagerCheck,
       (SELECT TOP 1 p.CommitId FROM pim.SignedRequests p
         WHERE p.TokenSha256 = s.TokenSha256 AND p.Id < s.Id AND p.CommitId <> s.CommitId AND p.CommitId NOT LIKE N'stage:%' AND p.CommitId NOT LIKE N'approval:%'
         ORDER BY p.Id) AS ReusedFrom
FROM pim.SignedRequests s
WHERE s.CommitId IN (SELECT j.CommitId FROM pim.CommitJournal j WHERE j.CommittedUtc >= @f)
"@ }
        'misses' { return @"
SELECT COUNT(*) AS n, MAX(Ts) AS LastUtc, COUNT(CASE WHEN m.Src = N'script' THEN 1 END) AS nScript, COUNT(CASE WHEN m.Src = N'mcp' THEN 1 END) AS nMcp, COUNT(CASE WHEN m.Src = N'page' THEN 1 END) AS nPage
FROM (SELECT a.Ts, CASE WHEN ISJSON(a.AfterJson) = 1 THEN JSON_VALUE(a.AfterJson, '$.source') END AS Src FROM pim.AuditEvents a
      WHERE a.Action = @a AND a.Ts >= @f AND NOT EXISTS (
            SELECT 1 FROM pim.AuditEvents e WHERE e.Action = @e AND e.Ts >= @f AND e.CorrelationId = a.CorrelationId AND ISNULL(a.CorrelationId, N'') <> N''
               AND CASE WHEN ISJSON(e.AfterJson) = 1 THEN JSON_VALUE(e.AfterJson, '$.done') END = N'false')) m
"@ }
        # the commits such a write made: it is counted there already
        'covered' { return @"
SELECT DISTINCT c.[value] AS CommitId FROM pim.AuditEvents e
CROSS APPLY OPENJSON(CASE WHEN ISJSON(e.AfterJson) = 1 THEN e.AfterJson ELSE N'{}' END, '$.commits') c
WHERE e.Action = @e AND e.Ts >= @f
"@ }
    }
}

function Get-PimSignedProofHistory {
    <# The proof history since -FromUtc -> @{ ok; error; changes; missing; lastMissingUtc; sources }. ok $false = it could not be
       read (the reason in .error, in words a customer may read) -- never "nothing was missing". Never throws.
       Seam: -Query { param($sql, $params) -> rows }. #>
    param([string]$ConnectionString = '', [Parameter(Mandatory)][datetime]$FromUtc, [scriptblock]$Query = $null)
    $no = { param($e) @{ ok = $false; error = "$e"; changes = 0; missing = 0; lastMissingUtc = $null; sources = @() } }
    try {
        if (-not $Query) {
            if (-not "$ConnectionString".Trim()) { return (& $no 'no database') }
            $csH = "$ConnectionString"
            $Query = { param($sql, $params) @(Invoke-PimSqlQuery -ConnectionString $csH -Sql $sql -Parameters $params) }
        }
        $from = $FromUtc.ToUniversalTime()
        $cm = @(& $Query (Get-PimSignedProofHistorySql -Part commits) @{ f = $from })
        $sg = @(& $Query (Get-PimSignedProofHistorySql -Part signatures) @{ f = $from })
        $ms = @(& $Query (Get-PimSignedProofHistorySql -Part misses) @{ f = $from; a = (Get-PimSignedNoProofAction); e = (Get-PimSignedNoProofEndAction) })
        $cv = @(@(& $Query (Get-PimSignedProofHistorySql -Part covered) @{ f = $from; e = (Get-PimSignedNoProofEndAction) }) | Where-Object { $null -ne $_ } | ForEach-Object { "$($_.CommitId)" })
        $n = 0
        if ($ms.Count -ne 1 -or $null -eq $ms[0] -or -not [int]::TryParse("$($ms[0].n)", [ref]$n)) { return (& $no 'the database gave no answer') }
        $g = Measure-PimSignedProofGaps -Commits $cm -Signatures $sg -Covered $cv
        $last = $g.lastMissingUtc; $lm = ConvertTo-PimSignedUtc $ms[0].LastUtc
        if ($null -ne $lm -and ($null -eq $last -or $lm -gt $last)) { $last = $lm }
        $by = @{}; foreach ($k in @($g.sources)) { $by["$k"] = $true }
        $named = 0; foreach ($pair in @(@('script', 'nScript'), @('mcp', 'nMcp'), @('page', 'nPage'))) { $v = 0; [void][int]::TryParse("$($ms[0].($pair[1]))", [ref]$v); if ($v -gt 0) { $by[$pair[0]] = $true; $named += $v } }
        if ($n -gt $named) { $by['unknown'] = $true }
        return @{ ok = $true; error = ''; changes = ([int]$g.changes + $n); missing = ([int]$g.missing + $n); lastMissingUtc = $last; sources = @($by.Keys) }
    } catch { return (& $no (Get-PimSignedSafeError $_)) }
}
function Save-PimSignedProofMiss {
    <# Records ONE person's write that had no sign-in proof, BEFORE it runs (an audit row, so it survives a restart). -CorrelationId
       ties it to what became of it (Save-PimSignedProofMissEnd). -> $true when it was written. Never throws.
       Seam: -Write { param($action, $target, $actor, $after, $correlationId) }. #>
    param([string]$ConnectionString = '', [string]$Actor = '', [string]$Route = '', [scriptblock]$Write = $null,
          [string]$Source = '', [switch]$Refused, [string]$Reason = '', [string]$CorrelationId = '')   # -Source: what made it; -Refused: enforce did not do it
    $t = "$Route".Trim(); if (-not $t) { $t = '(no route)' }; if ($t.Length -gt 400) { $t = $t.Substring(0, 400) }
    $who = "$Actor".Trim(); if (-not $who) { $who = 'unknown' }
    $rs = "$Reason".Trim(); if ($rs.Length -gt 300) { $rs = $rs.Substring(0, 300) }
    $after = [ordered]@{ why = $(if ($Refused) { 'this change had no sign-in proof (refused)' } else { 'this change had no sign-in proof (observe: recorded, not refused)' }); reason = $rs; source = $(if ("$Source".Trim()) { "$Source".Trim() } else { 'unknown' }) }
    try {
        if ($Write) { [void](& $Write (Get-PimSignedNoProofAction) $t $who $after $CorrelationId); return $true }
        if (-not "$ConnectionString".Trim() -or -not (Get-Command Write-PimSqlAuditEvent -ErrorAction SilentlyContinue)) { return $false }
        [void](Write-PimSqlAuditEvent -ConnectionString $ConnectionString -Actor $who -ActorSource 'signed-requests' -Action (Get-PimSignedNoProofAction) -Target $t -After $after -Result $(if ($Refused) { 'refused' } else { 'recorded' }) -CorrelationId $CorrelationId)
        return $true
    } catch { Write-Warning "[signed-requests] a change without a sign-in proof could not be recorded: $(Get-PimSignedSafeError $_)"; return $false }
}

function Save-PimSignedProofMissEnd {
    <# What became of a recorded write: -Done $false = its route refused it, nothing changed (it no longer counts); -Commits = the
       commits it made (they are not counted again). A row that cannot be written leaves the count as it is, never lower. #>
    param([string]$ConnectionString = '', [string]$Actor = '', [string]$Route = '', [Parameter(Mandatory)][string]$CorrelationId, [bool]$Done = $true, [string[]]$Commits = @())
    $t = "$Route".Trim(); if (-not $t) { $t = '(no route)' }; if ($t.Length -gt 400) { $t = $t.Substring(0, 400) }
    $who = "$Actor".Trim(); if (-not $who) { $who = 'unknown' }
    try {
        [void](Write-PimSqlAuditEvent -ConnectionString $ConnectionString -Actor $who -ActorSource 'signed-requests' -Action (Get-PimSignedNoProofEndAction) -Target $t -After ([ordered]@{ done = $Done; commits = @($Commits) }) -Result $(if ($Done) { 'ok' } else { 'refused' }) -CorrelationId $CorrelationId)
        return $true
    } catch { Write-Warning "[signed-requests] what became of a change without a sign-in proof could not be recorded: $(Get-PimSignedSafeError $_)"; return $false }
}

function Get-PimSignedNoProofReason {
    <# PURE. Why THIS write has no verified sign-in proof, in its own words; '' = it has one (Test-PimSignedRequestProof). -Capture:
       what the Manager kept of the request ($null = nothing arrived); -CaptureError: the check itself could not run. #>
    param([AllowNull()][object]$Capture, [string]$CaptureError = '')
    if ($null -eq $Capture -or -not "$($Capture.token)".Trim()) {
        if ("$CaptureError".Trim()) { return 'the sign-in could not be checked' }
        return 'no sign-in token arrived with this change'
    }
    if (Test-PimSignedRequestProof $Capture) { return '' }
    switch (Get-PimSignedProofSource $Capture) {
        'mcp'    { return 'an MCP client''s token is no sign-in proof' }
        'script' { return 'a script''s token is no sign-in proof' }
    }
    $m = [regex]::Match("$($Capture.managerCheck)", 'SHA-256 kept: (.+)$')
    if ($m.Success) { return $m.Groups[1].Value.Trim() }
    return 'the sign-in token was not verified'
}

function Get-PimSignedEnforceLock {
    <# PURE. LITERAL. Why enforce cannot be switched on in this version, whatever else is met ('' = it can). Asked by
       Get-PimSignedEnforceCheck and by New-PimSignedRequestSettingValue; a stored enforce stays as it is. #>
    return 'This is not available yet.'
}

function Get-PimSignedEnforceCheck {
    <# PURE. May signed requests be switched to enforce NOW: the lock first, then the conditions (Get-PimSignedEnforceConditions). Same
       parameters, same answer. #>
    param([AllowNull()][object]$Setting, [AllowNull()][object]$History, [AllowNull()][object]$SetupFacts, [datetime]$NowUtc = ([datetime]::UtcNow))
    $lock = Get-PimSignedEnforceLock
    if ($lock) { return [ordered]@{ ok = $false; error = $lock; observeSinceUtc = ''; madeBy = @(); changes = $null; missing = $null; lastMissingUtc = ''; earliestUtc = '' } }
    return (Get-PimSignedEnforceConditions -Setting $Setting -History $History -SetupFacts $SetupFacts -NowUtc $NowUtc)
}

function Get-PimSignedEnforceConditions {
    <#
      PURE. ENFORCE-SAFE-WAY-1 (2): are the conditions for enforce met NOW? -Setting: the stored 'SignedRequests';
      -History: Get-PimSignedProofHistory for the last 7 days; -SetupFacts: the updater's record (UpdateState.setupFacts).
      -> @{ ok; error (says everything that is missing, plain words); observeSinceUtc; changes; missing; lastMissingUtc;
      earliestUtc ('' when it cannot be said) }. Anything absent or unreadable = not ok.
    #>
    param([AllowNull()][object]$Setting, [AllowNull()][object]$History, [AllowNull()][object]$SetupFacts, [datetime]$NowUtc = ([datetime]::UtcNow))
    $days = Get-PimSignedProofWindowDays; $now = $NowUtc.ToUniversalTime()
    $iso = { param($d) if ($null -eq $d) { '' } else { $d.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [System.Globalization.CultureInfo]::InvariantCulture) } }
    $say = { param($d) $d.ToString('yyyy-MM-dd HH:mm', [System.Globalization.CultureInfo]::InvariantCulture) + ' UTC' }
    $why = New-Object System.Collections.Generic.List[string]
    $cfg = Get-PimSignedRequestConfig -Value $Setting
    $since = Get-PimSignedObserveSince -Setting $Setting
    $readable = ($null -ne $History -and $History.ok -eq $true)
    $missing = $null; $lastMiss = $null; $earliest = $null
    if ($cfg.mode -ne 'observe' -or $cfg.unknown) { $why.Add("Signed requests are not on observe. Switch observe on first. Enforce is possible after $days days.") }
    elseif ($null -eq $since) { $why.Add("The start of observe is not recorded. Switch observe on again to start the $days days.") }
    else {
        if ($readable) { $missing = [int]$History.missing; $lastMiss = ConvertTo-PimSignedUtc $History.lastMissingUtc }
        if ($since.AddDays($days) -gt $now) { $why.Add("Observe runs since $(& $say $since). It must run $days days.") }
        if (-not $readable) {
            $e = if ($null -ne $History) { "$($History.error)".Trim().TrimEnd('.') } else { '' }; if (-not $e) { $e = 'no answer' }; if ($e.Length -gt 200) { $e = $e.Substring(0, 197) + '...' }
            $why.Add("The changes of the last $days days could not be read: $e.")
        } else {
            $made = Format-PimSignedMadeBy -Sources @($History.sources)
            if ($missing -gt 0) { $why.Add("Changes without a sign-in proof in the last $days days: $missing.$(if ($null -ne $lastMiss) { " The last one: $(& $say $lastMiss)." })$(if ($made) { " $made" })") }
            # a missing proof starts the days again (one whose time is not known counts as now)
            $start = $since
            if ($missing -gt 0) { $m0 = if ($null -ne $lastMiss) { $lastMiss } else { $now }; if ($m0 -gt $start) { $start = $m0 } }
            $earliest = $start.AddDays($days)
            if ($earliest -gt $now) { $why.Add("Earliest switch: $(& $say $earliest.AddSeconds(59)), if every change until then has a sign-in proof.") }
        }
    }
    # SUPPORT-READ-VIEW-CHECK-1: the updater's own check, fresh
    $g = { param($n) if ($null -eq $SetupFacts) { $null } elseif ($SetupFacts -is [System.Collections.IDictionary]) { $SetupFacts[$n] } elseif ($SetupFacts.PSObject.Properties[$n]) { $SetupFacts.$n } else { $null } }
    $vs = "$(& $g 'dbCheck2')".Trim().ToLowerInvariant(); $va = ConvertTo-PimSignedUtc (& $g 'dbCheck2Utc')
    if ($vs -eq 'missing') { $why.Add('A setting in the database must be corrected first. Invardia support does it for you.') }
    elseif ($vs -ne 'ok' -or $null -eq $va -or $va -lt $now.AddHours(-(Get-PimSignedTokenViewMaxHours)) -or $va -gt $now.AddMinutes(10)) { $why.Add('The database check is missing or too old. The next update run does it.') }
    $ok = ($why.Count -eq 0)
    return [ordered]@{ ok = $ok; error = $(if ($ok) { '' } else { 'Enforce cannot be switched on yet. ' + ($why.ToArray() -join ' ') }); observeSinceUtc = (& $iso $since)
                       madeBy = $(if ($readable -and $missing -gt 0) { @($History.sources | Sort-Object) } else { @() })
                       changes = $(if ($readable) { [int]$History.changes } else { $null }); missing = $missing; lastMissingUtc = (& $iso $lastMiss); earliestUtc = (& $iso $earliest) }
}

function Get-PimSignedProofAlertEvent { <# PURE. LITERAL. The alert event of a missing sign-in proof: its own switch, so switching the break-glass mails off never silences it. #> return 'sign-in-proof' }

function Get-PimSignedProofAlertPlan {
    <# PURE. Invardia 2026-12-15: at most ONE mail a day on observe, at most one an HOUR on enforce (the first at once). -State: the
       stored 'SignedProofAlertState' { observeUtc; enforceUtc } = when each mode last mailed. -> @{ due; nextUtc; lastUtc }. #>
    param([string]$Mode = '', [AllowNull()][object]$State = $null, [datetime]$NowUtc = ([datetime]::UtcNow))
    $m = "$Mode".Trim().ToLowerInvariant(); $now = $NowUtc.ToUniversalTime()
    if ($m -notin @('observe', 'enforce')) { return @{ due = $false; nextUtc = $null; lastUtc = $null } }
    $o = $State; if ($o -is [string]) { try { $o = $o | ConvertFrom-Json } catch { $o = $null } }
    $f = "${m}Utc"; $v = if ($o -is [System.Collections.IDictionary]) { $o[$f] } elseif ($null -ne $o -and $o.PSObject.Properties[$f]) { $o.$f } else { $null }
    $last = ConvertTo-PimSignedUtc $v
    if ($null -eq $last -or $last -gt $now.AddMinutes(10)) { return @{ due = $true; nextUtc = $now; lastUtc = $null } }
    $next = $last.AddHours($(if ($m -eq 'observe') { 24 } else { 1 }))
    return @{ due = ($next -le $now); nextUtc = $next; lastUtc = $last }
}

function Get-PimSignedProofAlert {
    <# PURE. ENFORCE-SAFE-WAY-1 (3): the mail of -Count changes without a sign-in proof since -FromUtc. Observe = information (they were
       done); enforce = the customer acts (they were refused). Nothing counted, or mode off = none. #>
    # -TimeZoneId: the zone PIM's mails show their times in (Get-PimMailTimeZoneId); none configured = UTC, said as UTC.
    param([string]$Mode = '', [int]$Count = 0, [datetime]$FromUtc = ([datetime]::UtcNow), [string]$TimeZoneId = '')
    $m = "$Mode".Trim().ToLowerInvariant()
    if ($m -notin @('observe', 'enforce') -or $Count -lt 1) { return @{ send = $false } }
    $since = $FromUtc.ToUniversalTime().ToString('yyyy-MM-dd HH:mm', [System.Globalization.CultureInfo]::InvariantCulture) + ' UTC'
    if (Get-Command Format-PimMailWhen -ErrorAction SilentlyContinue) { $w = Format-PimMailWhen -Value $FromUtc.ToUniversalTime() -TimeZoneId $TimeZoneId; if ($w) { $since = $w } }
    $num = "Number of such changes since ${since}: $Count"
    return @{ send = $true; event = (Get-PimSignedProofAlertEvent); status = $(if ($m -eq 'enforce') { "Needs customer's action" } else { 'Information' })
              title = 'A change had no sign-in proof'
              detail = "Signed requests are on, but a change arrived without a sign-in proof. $num"
              problem = $(if ($m -eq 'enforce') { "A change arrived without a sign-in proof and was refused. $num" } else { "A change arrived without a sign-in proof. It was still done, because signed requests are on observe. $num" })
              todo = 'Check in Azure that the token store of the app''s sign-in is on. A change from a script or MCP has no proof' }
}
# ---- MODE-CHANGED-OUTSIDE-1 (3.1.97): a change of the mode that PIM did not make -----------------------------------------
function Get-PimSignedModeRecordName { <# PURE. LITERAL. The setting that holds the last mode PIM itself recorded. #> return 'SignedRequestsRecorded' }
function Get-PimSignedModeWord { <# PURE. A stored setting's mode in the words of the alert. #> param([AllowNull()][object]$Stored) $m = "$((Get-PimSignedRequestConfig -Value $Stored).mode)"; if ($m -eq 'unreadable') { return 'not readable' }; return $m }
function Get-PimSignedModeChangedText {
    <# PURE. The alert's sentence (Invardia 2026-12-15). A setting that is not readable now has its own sentence (Invardia
       2026-12-16, until the 3.1.98 settings card: no text asks a SuperAdmin to set it); what it was is only in the audit row. #>
    param([string]$Was, [string]$Now)
    if ($Now -eq 'not readable') { return 'The sign-in proof setting is not readable. PIM Manager waits with changes until it is readable again.' }
    return "The sign-in proof setting was changed outside PIM Manager. It was $Was, it is now $Now."
}
function Get-PimSignedModeChangedTodo {
    <# PURE. What to do, after Get-PimSignedModeChangedText. -Where mail | page. Until the 3.1.98 settings card, a setting that is not
       readable is repaired by Invardia support. #>
    param([string]$Now, [ValidateSet('mail', 'page')][string]$Where = 'mail')
    if ($Now -eq 'not readable') { return $(if ($Where -eq 'mail') { 'Contact Invardia support with this mail.' } else { 'Contact Invardia support.' }) }
    return "Look in the database's audit log in Azure, if it is on$(if ($Where -eq 'page') { '.' })"
}

function ConvertFrom-PimSignedModeRecord {
    <# PURE. The record { mode; pending; utc; outside { was; now; seenUtc; told } } as a hashtable, or $null (none, or not usable). #>
    param([AllowNull()][object]$Record)
    $o = $Record; if ($o -is [string]) { try { $o = $o | ConvertFrom-Json } catch { $o = $null } }
    if ($null -eq $o -or $o -is [array] -or -not $o.PSObject.Properties['mode'] -or -not "$($o.mode)".Trim()) { return $null }
    $out = $null
    if ($o.PSObject.Properties['outside'] -and $null -ne $o.outside) { $out = @{ was = "$($o.outside.was)"; now = "$($o.outside.now)"; seenUtc = (ConvertTo-PimSignedUtc $o.outside.seenUtc); told = [bool]$o.outside.told } }
    return @{ mode = "$($o.mode)"; pending = $(if ($o.PSObject.Properties['pending']) { "$($o.pending)" } else { '' }); utc = $(if ($o.PSObject.Properties['utc']) { ConvertTo-PimSignedUtc $o.utc } else { $null }); outside = $out }
}

function New-PimSignedModeRecord {
    <# PURE. The record as JSON. -Pending: the mode that is still stored while PIM's own change is being written. #>
    param([Parameter(Mandatory)][string]$Mode, [string]$Pending = '', [AllowNull()][object]$Outside = $null, [datetime]$NowUtc = ([datetime]::UtcNow))
    $r = [ordered]@{ mode = $Mode; pending = $Pending; utc = $NowUtc.ToUniversalTime().ToString('o'); outside = $null }
    if ($null -ne $Outside) { $r.outside = [ordered]@{ was = "$($Outside.was)"; now = "$($Outside.now)"; seenUtc = $(if ($Outside.seenUtc -is [datetime]) { $Outside.seenUtc.ToString('o') } else { '' }); told = [bool]$Outside.told } }
    return ($r | ConvertTo-Json -Depth 4 -Compress)
}

function Get-PimSignedModeWatchPlan {
    <# PURE. What an engine run does with the stored mode (-Now: Get-PimSignedModeWord) and PIM's own record. -> @{ action; was; now;
       record (what to store, '' = nothing) }:
         start    no record yet: the mode found is the start, nothing is sent (a damaged setting is 'changed': told once, with
                  -Was = what the audit trail knows, '' = not known);
         same     it is what PIM recorded, or PIM's own change is being written (younger than 10 minutes);
         settle   PIM's own change ended: the record says so, nothing is sent;
         readable the record says 'not readable' and the setting is readable again: recorded, an audit row, NO mail;
         changed  the stored mode is not what PIM recorded: told once;
         tell     a change that was found but whose alert did not get through (10 minutes ago or more). #>
    param([Parameter(Mandatory)][string]$Now, [AllowNull()][object]$Record = $null, [datetime]$NowUtc = ([datetime]::UtcNow), [string]$Was = '')
    $r = ConvertFrom-PimSignedModeRecord $Record; $t = $NowUtc.ToUniversalTime()
    if ($null -eq $r -and $Now -eq 'not readable') { return @{ action = 'changed'; was = $Was; now = $Now; record = (New-PimSignedModeRecord -Mode $Now -Outside @{ was = $Was; now = $Now; seenUtc = $t; told = $false } -NowUtc $t) } }
    if ($null -eq $r) { return @{ action = 'start'; was = ''; now = $Now; record = (New-PimSignedModeRecord -Mode $Now -NowUtc $t) } }
    if ($Now -ceq $r.mode) {
        if ($null -ne $r.outside -and -not $r.outside.told -and ($null -eq $r.outside.seenUtc -or $r.outside.seenUtc -le $t.AddMinutes(-10))) {
            $o = @{ was = $r.outside.was; now = $r.outside.now; seenUtc = $t; told = $false }
            return @{ action = 'tell'; was = $o.was; now = $o.now; record = (New-PimSignedModeRecord -Mode $r.mode -Outside $o -NowUtc $t) }
        }
        if ($r.pending) { return @{ action = 'settle'; was = ''; now = $Now; record = (New-PimSignedModeRecord -Mode $Now -NowUtc $t) } }
        return @{ action = 'same'; was = ''; now = $Now; record = '' }
    }
    if ($r.mode -eq 'not readable' -and $Now -ne 'not readable' -and -not $r.pending) { return @{ action = 'readable'; was = 'not readable'; now = $Now; record = (New-PimSignedModeRecord -Mode $Now -NowUtc $t) } }
    if ($r.pending -and $Now -ceq $r.pending) {
        if ($null -ne $r.utc -and $r.utc -gt $t.AddMinutes(-10)) { return @{ action = 'same'; was = ''; now = $Now; record = '' } }
        return @{ action = 'settle'; was = ''; now = $Now; record = (New-PimSignedModeRecord -Mode $Now -NowUtc $t) }
    }
    return @{ action = 'changed'; was = $r.mode; now = $Now; record = (New-PimSignedModeRecord -Mode $Now -Outside @{ was = $r.mode; now = $Now; seenUtc = $t; told = $false } -NowUtc $t) }
}

function Invoke-PimSignedModeWatch {
    <# MODE-CHANGED-OUTSIDE-1: once per engine run. Compares the stored mode with the last one PIM recorded; a difference = one row in
       PIM's audit trail and one alert. Never puts the mode back, never says who. One winner between runs (the record is written only
       when it is still the one read; it is read BEFORE the mode, so PIM's own change in between is never taken for another's).
       -> the action ('' = not done: no database, or it did not answer). Never throws. #>
    param([string]$ConnectionString = '', [datetime]$NowUtc = ([datetime]::UtcNow))
    try {
        $cs = "$ConnectionString".Trim(); if (-not $cs) { $cs = "$(Get-PimSignedRequestStoreCs)".Trim() }
        if (-not $cs -or -not (Get-Command Set-PimSqlSettingIfUnchanged -ErrorAction SilentlyContinue)) { return '' }
        $name = Get-PimSignedModeRecordName
        $raw = Get-PimSqlSettingRaw -ConnectionString $cs -Name $name
        $sv = Get-PimSignedRequestStored -ConnectionString $cs
        # what it was, for the audit row only: the trail's answer the reader kept; never '' (that is a mode that was never set)
        $was = 'not known'
        if ($sv -ceq 'emptied') { try { $tw = "$((Get-PimSqlSettingRaw -ConnectionString $cs -Name (Get-PimSignedModeTrailName) | ConvertFrom-Json).was)"; if ($tw -in @('observe', 'enforce')) { $was = $tw } } catch { $was = 'not known' } }
        $p = Get-PimSignedModeWatchPlan -Now (Get-PimSignedModeWord $sv) -Record $raw -NowUtc $NowUtc -Was $was
        if (-not $p.record) { return $p.action }
        # a process without the mail sender leaves it to the next run that has one (the tick job)
        if ($p.action -in @('changed', 'tell') -and -not (Get-Command Send-PimJobAlertViaNotify -ErrorAction SilentlyContinue)) { return 'left' }
        if ([int](Set-PimSqlSettingIfUnchanged -ConnectionString $cs -Name $name -NewValueJson $p.record -ExpectedValueJson $raw) -lt 1) { return 'same' }
        if ($p.action -eq 'readable') {
            # readable again (support set it): one audit row, no mail; the Get Started line goes with the record's 'outside'
            [void](Write-PimSqlAuditEvent -ConnectionString $cs -Actor 'PIM engine' -ActorSource 'signed-requests' -Action 'signedrequests.mode-readable' -Target 'signed-requests' -After ([ordered]@{ was = 'not readable'; now = $p.now }) -Result 'recorded')
            return $p.action
        }
        if ($p.action -notin @('changed', 'tell')) { return $p.action }
        $text = Get-PimSignedModeChangedText -Was $p.was -Now $p.now
        Write-Warning "[signed-requests] $text"
        [void](Write-PimSqlAuditEvent -ConnectionString $cs -Actor 'PIM engine' -ActorSource 'signed-requests' -Action 'signedrequests.mode-outside' -Target 'signed-requests' -After ([ordered]@{ was = $p.was; now = $p.now; note = $text }) -Result 'recorded')
        $title = $(if ($p.now -eq 'not readable') { 'The sign-in proof setting is not readable.' } else { 'The sign-in proof setting was changed outside PIM Manager' })
        $todo = Get-PimSignedModeChangedTodo -Now $p.now -Where mail
        [void](Send-PimJobAlertViaNotify -Event (Get-PimSignedProofAlertEvent) -Title $title -Detail $text -LinkTab 'settings' -DebounceMinutes 0 `
                    -Who 'Customer' -Status "Needs customer's action" -Problem $text -Todo $todo)
        $told = New-PimSignedModeRecord -Mode $p.now -Outside @{ was = $p.was; now = $p.now; seenUtc = $NowUtc.ToUniversalTime(); told = $true } -NowUtc $NowUtc
        [void](Set-PimSqlSettingIfUnchanged -ConnectionString $cs -Name $name -NewValueJson $told -ExpectedValueJson $p.record)
        return $p.action
    } catch { Write-Warning "[signed-requests] the sign-in proof setting could not be compared with PIM's own record: $(Get-PimSignedSafeError $_)"; return '' }
}
# =====================================================================================================================
# CAPTURE (the Manager side)
# =====================================================================================================================

function Get-PimSignedRequestTokenKid {
    <# PURE. The key id a token's header names ('' when unreadable). #>
    param([string]$Token)
    if (-not "$Token".Trim() -or -not (Get-Command Get-PimJwtParts -ErrorAction SilentlyContinue)) { return '' }
    $j = Get-PimJwtParts -Token $Token
    if ($null -eq $j) { return '' }
    return "$($j.header.kid)".Trim()
}

# ---- What is stored of a token: a bearer is kept as its claims + SHA-256 only ('pim-interim-v1:' + JSON). A browser
# request also keeps the sign-in's ID token once the Manager verified it for the caller; the engine verifies that one.
function Get-PimSignedRequestInterimPrefix { <# PURE. LITERAL. #> return 'pim-interim-v1:' }

function Test-PimSignedRequestInterim {
    <# PURE. Is a stored token value the SEC-100 interim form (claims + SHA-256, no raw token)? #>
    param([AllowNull()][string]$Token)
    return "$Token".Trim().StartsWith((Get-PimSignedRequestInterimPrefix), [StringComparison]::Ordinal)
}

function ConvertTo-PimSignedRequestInterimToken {
    <#
      PURE. A raw token -> 'pim-interim-v1:' + JSON { sha256 (hex, lower, of the token's UTF-8 bytes); claims { iss, aud, tid, oid,
      sub, preferred_username, upn, unique_name, email, iat, nbf, exp, scp, azp, appid, ver, kid, alg } } -- the claims that prove
      who asked and when, never the signature part. An interim value is returned unchanged; '' stays ''; a value that is not a JWT
      keeps its SHA-256 with no claims.
    #>
    param([AllowNull()][string]$Token)
    $t = "$Token".Trim()
    if (-not $t) { return '' }
    if (Test-PimSignedRequestInterim -Token $t) { return $t }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $hex = (-join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($t)) | ForEach-Object { $_.ToString('x2') })) } finally { $sha.Dispose() }
    $claims = [ordered]@{}
    $j = $null; if (Get-Command Get-PimJwtParts -ErrorAction SilentlyContinue) { try { $j = Get-PimJwtParts -Token $t } catch { $j = $null } }
    if ($null -ne $j) {
        $pl = $j.payload
        $get = { param($n) if ($null -eq $pl) { $null } elseif ($pl -is [System.Collections.IDictionary]) { $pl[$n] } elseif ($pl.PSObject.Properties[$n]) { $pl.$n } else { $null } }
        foreach ($n in @('iss', 'aud', 'tid', 'oid', 'sub', 'preferred_username', 'upn', 'unique_name', 'email', 'iat', 'nbf', 'exp', 'scp', 'azp', 'appid', 'ver')) {
            $v = & $get $n; if ($null -ne $v -and "$v".Trim()) { $claims[$n] = $v }
        }
        if ("$($j.header.kid)".Trim()) { $claims['kid'] = "$($j.header.kid)".Trim() }
        if ("$($j.header.alg)".Trim()) { $claims['alg'] = "$($j.header.alg)".Trim() }
    }
    return ((Get-PimSignedRequestInterimPrefix) + (ConvertTo-Json -InputObject ([ordered]@{ sha256 = $hex; claims = $claims }) -Compress -Depth 4))
}

function ConvertFrom-PimSignedRequestInterimToken {
    <# PURE. An interim value -> @{ sha256; claims } ($null when it is not one or cannot be read). #>
    param([AllowNull()][string]$Token)
    if (-not (Test-PimSignedRequestInterim -Token $Token)) { return $null }
    try { return ("$Token".Trim().Substring((Get-PimSignedRequestInterimPrefix).Length) | ConvertFrom-Json) } catch { return $null }
}

function New-PimSignedRequestCapture {
    <#
      PURE. One captured signature: @{ role; identity; tokenKind (id | access); token; kid; capturedUtc; managerCheck; route }.
      $null when there is no token (nothing to keep -- the engine reports the change as unsigned).
      SEC-100: .token is the claims + SHA-256 form (ConvertTo-PimSignedRequestInterimToken), never the raw token -- except with
      -KeepRawToken for an ID TOKEN (the verifiable evidence: the Manager passes it only for the sign-in's ID token it verified,
      Test-PimSignedRequestIdTokenEvidence). An ACCESS token (a bearer the API accepts) is NEVER kept raw, -KeepRawToken or
      not (framework §12.11f item 2 / SECURITY-BASELINE-1 point 2: never a token the API accepts as a bearer).
    #>
    param([string]$Token = '', [string]$Identity = '', [string]$Role = '', [ValidateSet('id', 'access')][string]$TokenKind = 'id',
          [string]$Route = '', [string]$ManagerCheck = '', [datetime]$NowUtc = ([datetime]::UtcNow), [switch]$KeepRawToken)
    $t = "$Token".Trim()
    if (-not $t) { return $null }
    $cut = { param($s, $n) $x = "$s".Trim(); if ($x.Length -gt $n) { $x.Substring(0, $n) } else { $x } }
    $kept = if ($KeepRawToken -and $TokenKind -eq 'id') { $t } else { ConvertTo-PimSignedRequestInterimToken -Token $t }
    return [pscustomobject]@{
        role = (& $cut $Role 20); identity = (& $cut $Identity 200); tokenKind = $TokenKind; token = $kept
        kid = (& $cut (Get-PimSignedRequestTokenKid -Token $t) 200)
        capturedUtc = [datetime]::SpecifyKind($NowUtc.ToUniversalTime(), [DateTimeKind]::Utc)
        managerCheck = (& $cut $ManagerCheck 400); route = (& $cut $Route 200)
    }
}

function Test-PimSignedRequestIdTokenEvidence {
    <#
      PURE given -Jwks. OWNER-ANSWERS-1 point 2 / SECURITY-BASELINE-1 point 2 (3.1.92): is THIS request's sign-in ID token (the
      Container Apps token store's X-MS-TOKEN-AAD-ID-TOKEN -- the platform sets it, a client-sent copy never reaches the app)
      verifiable evidence for the caller the Manager already verified? Checks, the first failure is the reason:
        a token; a JWT; an ID token (no scp, not an application's: idtyp app / no user); signature RS256 + issuer (this tenant) +
        audience (the app's BARE client id: allowedAudiences' api://<id> stripped) by Microsoft.IdentityModel; not expired at
        -NowUtc (300 s skew; iat not in the future); tid = this tenant; oid = -CallerOid (the verified caller of THIS request,
        required -- a token of another person is never kept).
      Only an ok result is kept RAW (New-PimSignedRequestCapture -KeepRawToken): an ID token is never accepted as a bearer here
      (an Authorization bearer needs the API's scp). Returns @{ ok; reason; user }.
    #>
    param([string]$Token = '', [AllowNull()][object]$Jwks = $null, [string[]]$ExpectedIssuers = @(), [string[]]$ExpectedAudiences = @(),
          [string]$CallerOid = '', [string]$TenantId = '', [datetime]$NowUtc = ([datetime]::UtcNow), [int]$ClockSkewSeconds = 300)
    $no = { param($r) return @{ ok = $false; reason = "$r"; user = '' } }
    $t = "$Token".Trim()
    if (-not $t) { return (& $no 'the request carries no sign-in ID token (X-MS-TOKEN-AAD-ID-TOKEN)') }
    $j = Get-PimJwtParts -Token $t
    if ($null -eq $j) { return (& $no 'the sign-in ID token is not a well-formed JWT') }
    if ("$($j.payload.scp)".Trim()) { return (& $no 'the token carries a scope (an access token is never kept as evidence)') }
    if (-not "$CallerOid".Trim()) { return (& $no 'the caller of this request has no verified object id -- nothing to match the ID token to') }
    $aud = @(@($ExpectedAudiences | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | ForEach-Object { if ($_ -match '^api://(.+)$') { $Matches[1] } else { $_ } }) | Select-Object -Unique)
    if (-not (Get-Command Invoke-PimTokenValidation -ErrorAction SilentlyContinue)) { return (& $no 'the token library is not loaded (fail closed)') }
    $vv = Invoke-PimTokenValidation -Token $t -Jwks $Jwks -ExpectedIssuers $ExpectedIssuers -ExpectedAudiences $aud -NoLifetime
    if (-not $vv.valid) { return (& $no "the sign-in ID token does not verify: $($vv.reason)") }
    $pl = $vv.payload
    $now = [datetime]::SpecifyKind($NowUtc.ToUniversalTime(), [DateTimeKind]::Utc)
    if ("$($pl.exp)".Trim() -notmatch '^\d+$' -or ([datetimeoffset]::FromUnixTimeSeconds([int64]"$($pl.exp)")).UtcDateTime.AddSeconds($ClockSkewSeconds) -lt $now) { return (& $no 'the sign-in ID token has expired (the page renews it)') }
    if ("$($pl.iat)".Trim() -notmatch '^\d+$' -or ([datetimeoffset]::FromUnixTimeSeconds([int64]"$($pl.iat)")).UtcDateTime.AddSeconds(-$ClockSkewSeconds) -gt $now) { return (& $no 'the sign-in ID token carries no issued-at, or one in the future') }
    if (Get-Command Get-PimJwtAppOnlyReason -ErrorAction SilentlyContinue) { $ao = Get-PimJwtAppOnlyReason -Payload $pl; if ($ao) { return (& $no $ao) } }
    if ("$TenantId".Trim() -and "$($pl.tid)".Trim() -ine "$TenantId".Trim()) { return (& $no "the ID token's tid '$($pl.tid)' is not this tenant") }
    if ("$($pl.oid)".Trim().ToLowerInvariant() -ne "$CallerOid".Trim().ToLowerInvariant()) { return (& $no "the ID token's object id is not the verified caller's") }
    return @{ ok = $true; reason = 'verified'; user = (Get-PimSignedRequestTokenUser -Payload $pl) }
}

function Copy-PimSignedRequestCapture {
    <# PURE. The same capture under another role (a capture is reused as committer / requester / approver). #>
    param([AllowNull()][object]$Capture, [string]$Role)
    if ($null -eq $Capture) { return $null }
    $c = [pscustomobject]@{}
    foreach ($p in $Capture.PSObject.Properties) { $c | Add-Member -NotePropertyName $p.Name -NotePropertyValue $p.Value -Force }
    $c | Add-Member -NotePropertyName role -NotePropertyValue "$Role" -Force
    return $c
}

function Get-PimSignedRequestAmbient {
    <# The signature the Manager captured for the request it is serving now ($null outside a signed-in write, or mode off). #>
    return $global:PIM_SignedRequestCapture
}

$script:PimSignedRequestInsertSql = @"
DECLARE @sx NVARCHAR(4000) = NULL;
IF OBJECT_ID(N'pim.SignedRequests') IS NOT NULL
BEGIN
    BEGIN TRY
        INSERT INTO pim.SignedRequests (CommitId, Role, [Identity], TokenKind, Token, Kid, CapturedUtc, ManagerCheck, Route, Manifest, Reason)
        SELECT @sc, @sr, @si, @sk, @st, @sd, @su, @sm, @sp, @sf, @sn
        WHERE NOT EXISTS (SELECT 1 FROM pim.SignedRequests WHERE CommitId = @sc AND Role = @sr AND [Identity] = @si AND CapturedUtc = @su);
    END TRY
    BEGIN CATCH
        SET @sx = ERROR_MESSAGE();
    END CATCH
END
ELSE SET @sx = N'pim.SignedRequests does not exist (the updater creates it)';
SELECT @sx;
"@

function Get-PimSignedRequestInsertParameters {
    <# PURE. The parameter map of one insert (values cut to the column sizes, so a long value never fails a commit). #>
    param([Parameter(Mandatory)][string]$CommitId, [Parameter(Mandatory)][object]$Signature)
    $cut = { param($s, $n) $x = "$s"; if ($x.Length -gt $n) { $x.Substring(0, $n) } else { $x } }
    $nul = { param($s) if ("$s".Trim()) { "$s" } else { $null } }
    $cap = $Signature.capturedUtc
    if (-not ($cap -is [datetime])) { $cap = [datetime]::UtcNow }
    $mf = $null; if ($Signature.PSObject.Properties['manifest'] -and $null -ne $Signature.manifest) { $mf = "$($Signature.manifest)" }
    $rs = $null; if ($Signature.PSObject.Properties['reason'] -and "$($Signature.reason)".Trim()) { $rs = (& $cut "$($Signature.reason)" 400) }
    return [ordered]@{
        sc = (& $cut $CommitId 100); sr = (& $cut "$($Signature.role)" 20); si = (& $cut "$($Signature.identity)" 200)
        sk = $(if ("$($Signature.tokenKind)" -eq 'access') { 'access' } else { 'id' }); st = "$($Signature.token)"
        sd = (& $nul (& $cut "$($Signature.kid)" 200)); su = $cap; sm = (& $nul (& $cut "$($Signature.managerCheck)" 400))
        sp = (& $nul (& $cut "$($Signature.route)" 200)); sf = $mf; sn = $rs
    }
}

function Add-PimSignedRequestRowsTx {
    <#
      Writes the given signatures for one commit on the CALLER's connection + transaction (the journal writer's), so they
      commit with the change. NEVER throws: the insert is guarded in SQL (IF OBJECT_ID + TRY/CATCH) and a client-side error
      is reported, not raised -- a signature must never fail the commit it describes. Returns the number attempted.
    #>
    param([Parameter(Mandatory)][object]$Connection, [AllowNull()][object]$Transaction, [Parameter(Mandatory)][string]$CommitId, [object[]]$Signatures = @())
    $n = 0
    foreach ($s in @($Signatures)) {
        if ($null -eq $s -or -not "$($s.token)".Trim()) { continue }
        try {
            $cmd = $Connection.CreateCommand(); if ($Transaction) { $cmd.Transaction = $Transaction }
            $cmd.CommandText = $script:PimSignedRequestInsertSql
            $p = Get-PimSignedRequestInsertParameters -CommitId $CommitId -Signature $s
            foreach ($k in $p.Keys) { [void]$cmd.Parameters.AddWithValue("@$k", $(if ($null -eq $p[$k]) { [DBNull]::Value } else { $p[$k] })) }
            $err = $cmd.ExecuteScalar()
            $n++
            if ($null -ne $err -and -not ($err -is [DBNull]) -and "$err".Trim()) { Write-Warning "[signed-requests] the signature of $($s.identity) on commit $CommitId was NOT kept: $(Get-PimSignedSafeError $err)" }
        } catch { Write-Warning "[signed-requests] the signature of $($s.identity) on commit $CommitId was NOT kept: $(Get-PimSignedSafeError $_)" }
    }
    return $n
}

function Add-PimSignedRequestRowsForJournalTx {
    <#
      Called by Add-PimCommitJournalRowTx after each journal row: the journal context's .signatures are written ONCE per
      transaction (a commit written in several transactions writes them in each; the insert de-duplicates).
    #>
    param([Parameter(Mandatory)][object]$Connection, [AllowNull()][object]$Transaction, [AllowNull()][object]$Context)
    if ($null -eq $Context -or -not $Context.PSObject.Properties['signatures']) { return }
    $sigs = @(@($Context.signatures) | Where-Object { $null -ne $_ })
    if (-not $sigs.Count) { return }
    $marker = if ($Context.PSObject.Properties['__signedTx']) { $Context.__signedTx } else { $null }
    if ($null -ne $marker -and [object]::ReferenceEquals($marker, $Transaction)) { return }
    if ($null -ne $Transaction) { $Context | Add-Member -NotePropertyName '__signedTx' -NotePropertyValue $Transaction -Force }
    if ($global:PIM_SignedRequestStore -is [System.Collections.Generic.List[object]]) {
        foreach ($s in $sigs) { Add-PimSignedRequestToSeam -CommitId "$($Context.commitId)" -Signature $s }
        return
    }
    [void](Add-PimSignedRequestRowsTx -Connection $Connection -Transaction $Transaction -CommitId "$($Context.commitId)" -Signatures $sigs)
}

function Add-PimSignedRequestToSeam {
    # Test seam: $global:PIM_SignedRequestStore (a List[object]) holds the rows in the stored shape.
    param([string]$CommitId, [object]$Signature)
    $p = Get-PimSignedRequestInsertParameters -CommitId $CommitId -Signature $Signature
    foreach ($r in $global:PIM_SignedRequestStore) { if ("$($r.CommitId)" -eq $p.sc -and "$($r.Role)" -eq $p.sr -and "$($r.Identity)" -eq $p.si -and $r.CapturedUtc -eq $p.su) { return } }
    $global:PIM_SignedRequestStore.Add([pscustomobject]@{ Id = $global:PIM_SignedRequestStore.Count + 1; CommitId = $p.sc; Role = $p.sr; Identity = $p.si; TokenKind = $p.sk; Token = $p.st
        Kid = $p.sd; CapturedUtc = $p.su; ManagerCheck = $p.sm; Route = $p.sp; Manifest = $p.sf; Reason = $p.sn })
}

function Save-PimSignedRequestRows {
    <#
      Writes signatures for one commit on their OWN connection (a change-queue entry, a staged change, an approval, an
      adoption -- writes that are not a journaled commit). Best-effort: NEVER throws; returns @{ ok; written; error }.
    #>
    param([string]$ConnectionString = '', [Parameter(Mandatory)][string]$CommitId, [object[]]$Signatures = @())
    $sigs = @(@($Signatures) | Where-Object { $null -ne $_ -and "$($_.token)".Trim() })
    if (-not $sigs.Count) { return @{ ok = $true; written = 0; error = '' } }
    if ($global:PIM_SignedRequestStore -is [System.Collections.Generic.List[object]]) {
        foreach ($s in $sigs) { Add-PimSignedRequestToSeam -CommitId $CommitId -Signature $s }
        return @{ ok = $true; written = $sigs.Count; error = '' }
    }
    if (-not "$ConnectionString".Trim() -or -not (Get-Command New-PimSqlConnection -ErrorAction SilentlyContinue)) { return @{ ok = $false; written = 0; error = 'no SQL store' } }
    $c = $null
    try {
        $c = New-PimSqlConnection -ConnectionString $ConnectionString
        $c.Open()
        $n = Add-PimSignedRequestRowsTx -Connection $c -Transaction $null -CommitId $CommitId -Signatures $sigs
        return @{ ok = $true; written = $n; error = '' }
    } catch {
        Write-Warning "[signed-requests] the signature(s) for $CommitId were NOT kept: $(Get-PimSignedSafeError $_)"
        return @{ ok = $false; written = 0; error = "$($_.Exception.Message)" }
    } finally { if ($c) { try { $c.Close(); $c.Dispose() } catch { } } }
}

function Save-PimSignedRequestForQueue {
    <#
      A change-queue entry: the request's ambient signature, kept under the commit id the engine's drain journals the
      entry with (Invoke-PimSqlCommit: the queue id without dashes). -Role requester (enqueue) | approver (commit).
      No ambient signature (mode off, an engine job, the downlink) = nothing written. Never throws.
    #>
    param([string]$ConnectionString = '', [Parameter(Mandatory)][string]$QueueId, [ValidateSet('requester', 'approver')][string]$Role = 'requester')
    $amb = Get-PimSignedRequestAmbient
    if ($null -eq $amb) { return $null }
    $cid = "$QueueId".Trim().Replace('-', '')
    if (-not $cid) { return $null }
    return (Save-PimSignedRequestRows -ConnectionString $ConnectionString -CommitId $cid -Signatures @(Copy-PimSignedRequestCapture -Capture $amb -Role $Role))
}

function Test-PimSignedRequestHolderCommit {
    <# PURE. A staging ('stage:<entity>') or approval ('approval:<id>') row only HOLDS a capture until a commit carries a copy of
       it under its own id -- it never owns a token (ONE-TOKEN-ONE-ROW). #>
    param([string]$CommitId)
    return ("$CommitId" -like 'stage:*' -or "$CommitId" -like 'approval:*')
}

function Get-PimSignedRequestReuseOwner {
    <#
      PURE. ONE-TOKEN-ONE-ROW (Invardia 2026-12-12, framework §12.11f item 2: "one ID token backs ONE request row"): the commit id
      of the EARLIER request (lower Id, ANOTHER commit id, not a staging / approval holder) whose row carries the same raw ID
      token as -Row -- '' when none (the first use, a copy inside the same commit, or an interim / access row). The SQL read in
      Get-PimSignedRequestRows computes the same in the store.
    #>
    param([Parameter(Mandatory)][object]$Row, [object[]]$AllRows = @())
    $t = "$($Row.Token)".Trim()
    if ("$($Row.TokenKind)".Trim() -ne 'id' -or -not $t -or (Test-PimSignedRequestInterim -Token $t)) { return '' }
    $myId = 0L; [void][long]::TryParse("$($Row.Id)", [ref]$myId)
    $bestId = [long]::MaxValue; $best = ''
    foreach ($p in @($AllRows)) {
        if ($null -eq $p) { continue }
        $rid = 0L; if (-not [long]::TryParse("$($p.Id)", [ref]$rid)) { continue }
        if ($rid -ge $myId -or $rid -ge $bestId) { continue }
        if ("$($p.TokenKind)".Trim() -ne 'id' -or "$($p.Token)".Trim() -ne $t) { continue }
        if ("$($p.CommitId)" -eq "$($Row.CommitId)" -or (Test-PimSignedRequestHolderCommit -CommitId "$($p.CommitId)")) { continue }
        $bestId = $rid; $best = "$($p.CommitId)"
    }
    return $best
}

function Get-PimSignedRequestTokenUse {
    <#
      ONE-TOKEN-ONE-ROW, the Manager's side: the commit id of a stored request row (not a staging / approval holder) that already
      carries this raw ID token -- '' when none, or when the store cannot be read (the engine still refuses a reuse; this check
      only answers the person at once). Test seam: $global:PIM_SignedRequestStore.
    #>
    param([string]$ConnectionString = '', [string]$Token = '')
    $t = "$Token".Trim()
    if (-not $t -or (Test-PimSignedRequestInterim -Token $t)) { return '' }
    if ($global:PIM_SignedRequestStore -is [System.Collections.Generic.List[object]]) {
        # .ToArray(), never @($list): wrapping the List[object] seam threw "Argument types do not match" on the runner
        foreach ($p in $global:PIM_SignedRequestStore.ToArray()) { if ("$($p.TokenKind)" -eq 'id' -and "$($p.Token)".Trim() -eq $t -and -not (Test-PimSignedRequestHolderCommit -CommitId "$($p.CommitId)")) { return "$($p.CommitId)" } }
        return ''
    }
    if (-not "$ConnectionString".Trim() -or -not (Get-Command Invoke-PimSqlQuery -ErrorAction SilentlyContinue)) { return '' }
    try {
        # 3.1.92: matched on the persisted TokenSha256 (indexed), never an NVARCHAR(MAX) scan
        $r = @(Invoke-PimSqlQuery -ConnectionString $ConnectionString -Parameters @{ t = $t } -Sql @"
IF OBJECT_ID('pim.SignedRequests') IS NOT NULL
SELECT TOP 1 CommitId FROM pim.SignedRequests WHERE TokenKind = N'id' AND TokenSha256 = CONVERT(BINARY(32), HASHBYTES('SHA2_256', CONVERT(VARCHAR(MAX), @t))) AND CommitId NOT LIKE N'stage:%' AND CommitId NOT LIKE N'approval:%' ORDER BY Id
"@)
        if ($r.Count -and $r[0]) { return "$($r[0].CommitId)" }
    } catch { Write-Warning "[signed-requests] an earlier use of this sign-in could not be checked: $(Get-PimSignedSafeError $_)" }
    return ''
}

function Get-PimSignedRequestWriteGate {
    <#
      PURE. ONE-TOKEN-ONE-ROW (Invardia 2026-12-12): may this browser WRITE go on? The page asks the platform for a fresh sign-in
      token (/.auth/refresh, no prompt) before each write; -RefreshFailed = it said that failed (X-PIM-Signin-Refresh: failed);
      -UsedBy = a stored request already carries this request's ID token. ENFORCE: either one refuses the write (409, the
      approved text + "Reload the page and try again."). OBSERVE / OFF: never refused here -- the engine records it as today.
      Returns @{ refuse; status; error; why }.
    #>
    param([string]$Mode = 'off', [bool]$RefreshFailed = $false, [string]$UsedBy = '')
    $why = if ($RefreshFailed) { 'the sign-in refresh before this write failed' } elseif ("$UsedBy".Trim()) { "the sign-in token already backs commit $("$UsedBy".Trim())" } else { '' }
    if ("$Mode" -eq 'enforce' -and $why) { return @{ refuse = $true; status = 409; error = (Get-PimSignedRequestText -Name 'write-refused'); why = $why } }
    return @{ refuse = $false; status = 200; error = ''; why = $why }
}

# ---- SECURITY-BASELINE-1 v4 point 2 (3.1.92 release review): ONE token backs ONE request -- the atomic claim --------------------
function Get-PimSignedTokenSha256Hex {
    <# PURE. 64 lower-case hex: the SHA-256 of a raw token's UTF-8 bytes; for a stored interim value ('pim-interim-v1:') the
       SHA-256 it carries (the same value: the interim form keeps the raw token's hash). '' when there is nothing to hash. #>
    param([AllowNull()][string]$Token)
    $t = "$Token".Trim()
    if (-not $t) { return '' }
    if (Test-PimSignedRequestInterim -Token $t) {
        $ic = ConvertFrom-PimSignedRequestInterimToken -Token $t
        $h = if ($null -ne $ic) { "$($ic.sha256)".Trim().ToLowerInvariant() } else { '' }
        if ($h -cmatch '^[0-9a-f]{64}$') { return $h }
        return ''
    }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return (-join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($t)) | ForEach-Object { $_.ToString('x2') })) } finally { $sha.Dispose() }
}

function Get-PimSignedTokenExpiryUtc {
    <# PURE. The token's own end (its exp claim -- raw JWT or interim claims), UTC; $null when it carries none. #>
    param([AllowNull()][string]$Token)
    $t = "$Token".Trim(); if (-not $t) { return $null }
    $exp = $null
    if (Test-PimSignedRequestInterim -Token $t) { $ic = ConvertFrom-PimSignedRequestInterimToken -Token $t; if ($ic -and $ic.claims -and $ic.claims.PSObject.Properties['exp']) { $exp = "$($ic.claims.exp)" } }
    elseif (Get-Command Get-PimJwtParts -ErrorAction SilentlyContinue) { $j = $null; try { $j = Get-PimJwtParts -Token $t } catch { $j = $null }; if ($j -and $j.payload) { $exp = "$($j.payload.exp)" } }
    if ("$exp".Trim() -notmatch '^\d{1,12}$') { return $null }
    return ([datetimeoffset]::FromUnixTimeSeconds([int64]"$exp".Trim())).UtcDateTime
}

# ONE statement claims the token: the INSERT reads the key under UPDLOCK + HOLDLOCK (a second request with the same token waits,
# then finds it), and the PRIMARY KEY is the backstop (a duplicate key, 2627 / 2601, is a claim lost -- never an error). Expired
# claims (past the token's end + 10 min) are pruned first, a bounded batch. Answers ONE row: claimed 1 | 0, firstRequest.
$script:PimSignedTokenClaimSql = @"
SET NOCOUNT ON;
DECLARE @n INT = 0, @first NVARCHAR(200) = NULL;
DELETE TOP (200) FROM pim.SignedTokenUse WHERE ExpiresUtc < DATEADD(MINUTE, -10, SYSUTCDATETIME());
BEGIN TRY
    INSERT INTO pim.SignedTokenUse (TokenSha256, Kind, FirstRequestId, ExpiresUtc)
    SELECT CONVERT(BINARY(32), @h, 2), @k, @r, @e
    WHERE NOT EXISTS (SELECT 1 FROM pim.SignedTokenUse WITH (UPDLOCK, HOLDLOCK) WHERE TokenSha256 = CONVERT(BINARY(32), @h, 2));
    SET @n = @@ROWCOUNT;
END TRY
BEGIN CATCH
    IF ERROR_NUMBER() NOT IN (2627, 2601) THROW;
    SET @n = 0;
END CATCH
IF @n = 0 SELECT @first = FirstRequestId FROM pim.SignedTokenUse WHERE TokenSha256 = CONVERT(BINARY(32), @h, 2);
SELECT @n AS claimed, @first AS firstRequest;
"@

function Request-PimSignedTokenClaim {
    <#
      SECURITY-BASELINE-1 v4 point 2 (3.1.92 release review): claims ONE token (or a support-change nonce / requestId) atomically
      -- its SHA-256 recorded ONCE in pim.SignedTokenUse ($script:PimSignedTokenClaimSql: one INSERT ... WHERE NOT EXISTS
      WITH (UPDLOCK, HOLDLOCK), the primary key as the backstop). -Kind request | support-change. -RequestRef: what used it
      first (the route, or the support requestId). -ExpiresUtc: the token's own end (default: its exp claim, else now + 24 h).
      -> @{ ok (the store answered); claimed (this request is the FIRST use); firstRequest; error }. NEVER throws: a store that
      cannot be written answers ok $false (the caller's mode decides -- enforce refuses, fail closed).
      Seams: -Query { param($sql, $params) -> rows } ; $global:PIM_SignedTokenUseStore (a hashtable: hash -> request) for tests.
    #>
    param([string]$ConnectionString = '', [string]$Token = '', [string]$Sha256Hex = '', [ValidateSet('request', 'support-change')][string]$Kind = 'request',
          [string]$RequestRef = '', [AllowNull()][object]$ExpiresUtc = $null, [scriptblock]$Query = $null)
    $h = "$Sha256Hex".Trim().ToLowerInvariant(); if (-not $h) { $h = Get-PimSignedTokenSha256Hex -Token $Token }
    if ($h -cnotmatch '^[0-9a-f]{64}$') { return @{ ok = $false; claimed = $false; firstRequest = ''; error = 'nothing to claim (no token)' } }
    $exp = if ($ExpiresUtc -is [datetime]) { $ExpiresUtc.ToUniversalTime() } else { Get-PimSignedTokenExpiryUtc -Token $Token }
    if ($null -eq $exp) { $exp = [datetime]::UtcNow.AddHours(24) }
    $ref = "$RequestRef"; if ($ref.Length -gt 160) { $ref = $ref.Substring(0, 160) }
    if ($global:PIM_SignedTokenUseStore -is [hashtable] -and -not $Query) {
        if ($global:PIM_SignedTokenUseStore.ContainsKey($h)) { return @{ ok = $true; claimed = $false; firstRequest = "$($global:PIM_SignedTokenUseStore[$h])"; error = '' } }
        $global:PIM_SignedTokenUseStore[$h] = $ref
        return @{ ok = $true; claimed = $true; firstRequest = ''; error = '' }
    }
    try {
        if (-not $Query) {
            if (-not "$ConnectionString".Trim() -or -not (Get-Command Invoke-PimSqlQuery -ErrorAction SilentlyContinue)) { return @{ ok = $false; claimed = $false; firstRequest = ''; error = 'no SQL store to claim the token in' } }
            $csC = "$ConnectionString"
            $Query = { param($sql, $params) @(Invoke-PimSqlQuery -ConnectionString $csC -Sql $sql -Parameters $params) }
        }
        # a claim whose answer did not arrive is asked ONCE more. It may have been stored all the same, so each call marks its claim
        # with its own random id: on the second try a claim with THAT id is this call's own; any other one is a use before it.
        $mine = "$ref [$([guid]::NewGuid().ToString('N'))]"; $err = ''
        foreach ($try in 1, 2) {
            if ($try -eq 2) { Start-Sleep -Milliseconds 500 }
            try { $rows = @(& $Query $script:PimSignedTokenClaimSql @{ h = $h; k = $Kind; r = $mine; e = [datetime]::SpecifyKind($exp, [DateTimeKind]::Utc) }) }
            catch { $err = Get-PimSignedSafeError $_; continue }
            if (-not $rows.Count -or $null -eq $rows[0]) { $err = 'the claim store gave no answer'; continue }
            $c = 0; [void][int]::TryParse("$($rows[0].claimed)", [ref]$c); $by = "$($rows[0].firstRequest)"
            if ($c -eq 1 -or ($try -eq 2 -and $by -ceq $mine)) { return @{ ok = $true; claimed = $true; firstRequest = ''; error = '' } }
            return @{ ok = $true; claimed = $false; firstRequest = ($by -replace ' \[[0-9a-f]{32}\]$', ''); error = '' }
        }
        return @{ ok = $false; claimed = $false; firstRequest = ''; error = $err }
    } catch {
        return @{ ok = $false; claimed = $false; firstRequest = ''; error = (Get-PimSignedSafeError $_) }
    }
}

function Get-PimSignedTokenClaimGate {
    <#
      PURE. What a non-GET request does with its claim (Request-PimSignedTokenClaim's answer), by the signed-request mode:
        off      never asked (nothing claimed, nothing refused) -- as before;
        observe  a replay or a claim the store could not take is RECORDED (record = the audit action), never refused;
        enforce  a replay = 401 'token-reused', a claim the store could not take = 503 'token-claim-unavailable' (fail
                 closed) -- nothing of the request is done; the text is the approved 'write-refused' ("... Reload the page
                 and try again.").
      -> @{ refuse; status; code; error; record (audit action or ''); why }.
    #>
    param([string]$Mode = 'off', [AllowNull()][object]$Claim = $null)
    $m = "$Mode".Trim().ToLowerInvariant()
    $ok = @{ refuse = $false; status = 200; code = ''; error = ''; record = ''; why = '' }
    if ($m -eq 'off') { return $ok }
    # only a clear "first use" goes on without a word; no answer at all, or a mode that is not observe, is judged as in enforce
    if ($null -eq $Claim) { $Claim = @{ ok = $false; claimed = $false; firstRequest = ''; error = 'no answer' } }
    if ($m -ne 'observe') { $m = 'enforce' }
    if ($Claim.ok -eq $true -and $Claim.claimed -eq $true) { return $ok }
    if ($Claim.ok) {
        $why = "the token was already used$(if ("$($Claim.firstRequest)".Trim()) { " by $("$($Claim.firstRequest)".Trim())" })"
        # the customer-visible text is Invardia's approved 'write-refused' (no new wording); the page renews its sign-in and
        # sends the write ONCE more on code 'token-reused'
        if ($m -eq 'enforce') { return @{ refuse = $true; status = 401; code = 'token-reused'; error = (Get-PimSignedRequestText -Name 'write-refused'); record = 'signedrequests.token-reused'; why = $why } }
        return @{ refuse = $false; status = 200; code = 'token-reused'; error = ''; record = 'signedrequests.token-reused'; why = "$why (observe: recorded, not refused)" }
    }
    $why = "the token claim could not be recorded ($("$($Claim.error)".Trim()))"
    if ($m -eq 'enforce') { return @{ refuse = $true; status = 503; code = 'token-claim-unavailable'; error = (Get-PimSignedRequestText -Name 'write-refused'); record = 'signedrequests.token-claim-failed'; why = $why } }
    return @{ refuse = $false; status = 200; code = 'token-claim-unavailable'; error = ''; record = 'signedrequests.token-claim-failed'; why = "$why (observe: recorded, not refused)" }
}

function Get-PimSignedRequestModeMail {
    <#
      PURE. ENFORCE-NO-LOCKOUT-1: the alert mail of a stored mode change (-Setting = New-PimSignedRequestSettingValue's value).
      Sent when the change LEAVES enforce (enforce -> observe / off). Every other change: send = $false (audited only, as before).
      The wording is customer-visible: OK'd by Invardia 2026-12-15.
      -> @{ send; event; title; detail; problem; todo }.
    #>
    param([AllowNull()][object]$Setting = $null, [string]$By = '')
    $none = @{ send = $false; event = ''; title = ''; detail = ''; problem = ''; todo = '' }
    if ($null -eq $Setting) { return $none }
    $g = { param($n) if ($Setting -is [System.Collections.IDictionary]) { "$($Setting[$n])" } elseif ($Setting.PSObject.Properties[$n]) { "$($Setting.$n)" } else { '' } }
    $prev = (& $g 'previousMode').Trim().ToLowerInvariant(); $now = (& $g 'mode').Trim().ToLowerInvariant()
    if ($prev -cne 'enforce' -or $now -ceq 'enforce') { return $none }
    $who = "$By".Trim(); if (-not $who) { $who = (& $g 'setBy').Trim() }; if (-not $who) { $who = 'a SuperAdmin' }
    $why = (& $g 'reason').Trim()
    # customer-visible wording OK'd by Invardia 2026-12-15 (ENFORCE-NO-LOCKOUT-1)
    $means = if ($now -ceq 'off') { 'Changes are no longer checked for a sign-in proof' } else { 'Changes without a valid sign-in proof are now logged, not refused' }
    $title = "Signed requests lowered from enforce to $now"
    $detail = "Changed by $who; reason: $why"
    return @{ send = $true; event = 'break-glass'; title = $title; detail = $detail
              problem = "Signed requests were lowered from enforce to $now by $who. $means"
              todo = 'Check that this was intended. If not, switch enforce on again' }
}

function Get-PimSignedRequestCaptureAlert {
    <#
      PURE. ENFORCE-NO-LOCKOUT-1 (2): the Get Started alert "enforce is on but no sign-in token arrives". Shown ONLY when the
      mode is enforce AND no capture arrives: THIS (page) request carries no verifiable sign-in ID token (-ThisRequestEvidenceOk
      false), or the newest write that came without a capture is newer than the newest capture (-LastMissUtc > -LastCaptureUtc;
      both in this process). Mode off / observe = never shown. -> @{ shown; mode; reason }.
    #>
    param([string]$Mode = '', [bool]$ThisRequestEvidenceOk = $false, [AllowNull()][object]$LastCaptureUtc = $null, [AllowNull()][object]$LastMissUtc = $null)
    $m = "$Mode".Trim().ToLowerInvariant()
    if ($m -cne 'enforce') { return @{ shown = $false; mode = $m; reason = '' } }
    if (-not $ThisRequestEvidenceOk) { return @{ shown = $true; mode = $m; reason = 'this page request carries no verifiable sign-in token' } }
    if ($LastMissUtc -is [datetime] -and ($LastCaptureUtc -isnot [datetime] -or $LastMissUtc.ToUniversalTime() -gt $LastCaptureUtc.ToUniversalTime())) {
        return @{ shown = $true; mode = $m; reason = 'the latest change arrived without a sign-in token' }
    }
    return @{ shown = $false; mode = $m; reason = '' }
}

function Get-PimSignedRequestRows {
    <#
      The stored signatures of the given commit ids: 'commitId' -> rows (oldest first). Test seam: $global:PIM_SignedRequestStore.
      THROWS when the store cannot be read (the caller decides: the engine treats it as "not verifiable").
    #>
    param([string]$ConnectionString = '', [string[]]$CommitIds = @())
    $want = @{}; foreach ($i in @($CommitIds)) { if ("$i".Trim()) { $want["$i".Trim()] = $true } }
    $out = @{}
    if (-not $want.Count) { return $out }
    $rows = @()
    if ($global:PIM_SignedRequestStore -is [System.Collections.Generic.List[object]]) {
        # plain loops + an ordered table per copy (Add-Member on a copied row failed with "Argument types do not match")
        $all = @($global:PIM_SignedRequestStore.ToArray())
        $copies = New-Object System.Collections.Generic.List[object]
        foreach ($r0 in $all) {
            if ($null -eq $r0 -or -not $want.ContainsKey("$($r0.CommitId)")) { continue }
            $h = [ordered]@{}
            foreach ($pp in $r0.PSObject.Properties) { $h[$pp.Name] = $pp.Value }
            $h['ReusedFrom'] = [string](Get-PimSignedRequestReuseOwner -Row $r0 -AllRows $all)
            $copies.Add([pscustomobject]$h)
        }
        $rows = @($copies.ToArray())
    } else {
        if (-not "$ConnectionString".Trim()) { throw 'no SQL store to read the signatures from' }
        $json = ConvertTo-Json -InputObject @($want.Keys) -Compress
        # ONE-TOKEN-ONE-ROW (Invardia 2026-12-12): ReusedFrom = the earlier request (another commit; a staging / approval holder
        # never owns) whose row already carries this raw ID token -- the same rule as Get-PimSignedRequestReuseOwner.
        # 3.1.92 (release review): matched on the persisted, indexed TokenSha256 -- never an NVARCHAR(MAX) scan; a store whose
        # schema step has not added the column yet is read with the token comparison once (the next updater run adds it)
        $rsql = { param($match) @"
IF OBJECT_ID('pim.SignedRequests') IS NOT NULL
SELECT s.Id, s.CommitId, s.Role, s.[Identity], s.TokenKind, s.Token, s.Kid, s.CapturedUtc, s.ManagerCheck, s.Route, s.Reason,
       (SELECT TOP 1 p.CommitId FROM pim.SignedRequests p
         WHERE s.TokenKind = N'id' AND p.TokenKind = N'id' AND s.Token NOT LIKE N'pim-interim-v1:%' AND $match
           AND p.Id < s.Id AND p.CommitId <> s.CommitId AND p.CommitId NOT LIKE N'stage:%' AND p.CommitId NOT LIKE N'approval:%'
         ORDER BY p.Id) AS ReusedFrom
FROM pim.SignedRequests s
WHERE s.CommitId IN (SELECT [value] FROM OPENJSON(@j)) ORDER BY s.Id
"@ }
        try { $rows = @(Invoke-PimSqlQuery -ConnectionString $ConnectionString -Parameters @{ j = $json } -Sql (& $rsql 'p.TokenSha256 = s.TokenSha256')) }
        catch {
            if ("$($_.Exception.Message)" -notmatch 'TokenSha256') { throw }
            $rows = @(Invoke-PimSqlQuery -ConnectionString $ConnectionString -Parameters @{ j = $json } -Sql (& $rsql 'p.Token = s.Token'))
        }
    }
    foreach ($r in $rows) {
        $k = "$($r.CommitId)"
        if (-not $out.ContainsKey($k)) { $out[$k] = New-Object System.Collections.Generic.List[object] }
        $out[$k].Add($r)
    }
    $res = @{}; foreach ($k in @($out.Keys)) { $res[$k] = @($out[$k].ToArray()) }
    return $res
}

function Get-PimSignedRequestLatestFor {
    <#
      The newest signature per identity kept under ONE commit id (a staged change 'stage:<entity>', an approval
      'approval:<id>'), for the given identities: identity(lower) -> row. Never throws (empty on a read failure).
    #>
    param([string]$ConnectionString = '', [Parameter(Mandatory)][string]$CommitId, [string[]]$Identities = @())
    $want = @{}; foreach ($i in @($Identities)) { if ("$i".Trim()) { $want["$i".Trim().ToLowerInvariant()] = $true } }
    $out = @{}
    if (-not $want.Count) { return $out }
    try {
        $m = Get-PimSignedRequestRows -ConnectionString $ConnectionString -CommitIds @($CommitId)
        foreach ($r in @($m[$CommitId])) {
            $k = "$($r.Identity)".Trim().ToLowerInvariant()
            if ($want.ContainsKey($k)) { $out[$k] = $r }
        }
    } catch { Write-Warning "[signed-requests] the signatures for $CommitId could not be read: $(Get-PimSignedSafeError $_)" }
    return $out
}

function ConvertFrom-PimSignedRequestRow {
    <# PURE. A stored row -> a capture object (to copy a staged / approval signature onto the commit that carries it). #>
    param([AllowNull()][object]$Row, [string]$Role)
    if ($null -eq $Row -or -not "$($Row.Token)".Trim()) { return $null }
    $cap = $Row.CapturedUtc
    if ($cap -is [datetime]) { $cap = [datetime]::SpecifyKind($cap, [DateTimeKind]::Utc) } else { $cap = [datetime]::UtcNow }
    return [pscustomobject]@{ role = "$Role"; identity = "$($Row.Identity)"; tokenKind = $(if ("$($Row.TokenKind)" -eq 'access') { 'access' } else { 'id' })
                              token = "$($Row.Token)"; kid = "$($Row.Kid)"; capturedUtc = $cap
                              managerCheck = "$($Row.ManagerCheck)"; route = "carried from $($Row.CommitId)" }
}

# =====================================================================================================================
# VERIFICATION (pure given the key set, the pins and the role map)
# =====================================================================================================================

function Get-PimOpenIdSigningKeys {
    <#
      The tenant's PUBLISHED signing keys, over REST from its OpenID metadata: GET
      https://login.microsoftonline.com/<tenant>/v2.0/.well-known/openid-configuration -> jwks_uri -> GET the key set.
      -Fetch: param($uri) -> the parsed JSON (test seam; default Invoke-RestMethod). Never throws: @{ ok; jwks; jwksUri; error }.
      🔒 Fails closed: no key set = no token verifies.
    #>
    param([string]$TenantId = '', [scriptblock]$Fetch = $null)
    $t = "$TenantId".Trim()
    if (-not $t) { return @{ ok = $false; jwks = $null; jwksUri = ''; error = 'no tenant id -- the signing keys cannot be fetched' } }
    if ($null -eq $Fetch -and $global:PIM_SignedRequestKeyFetchSeam -is [scriptblock]) { $Fetch = $global:PIM_SignedRequestKeyFetchSeam }   # tests
    if ($null -eq $Fetch) { $Fetch = { param($u) Invoke-RestMethod -Method GET -Uri $u -TimeoutSec 20 -ErrorAction Stop } }
    $meta = "https://login.microsoftonline.com/$t/v2.0/.well-known/openid-configuration"
    try {
        $m = & $Fetch $meta
        $ju = "$($m.jwks_uri)".Trim()
        if (-not $ju) { return @{ ok = $false; jwks = $null; jwksUri = ''; error = "the OpenID metadata ($meta) names no jwks_uri" } }
        if ($ju -notmatch '^https://login\.microsoftonline\.com/') { return @{ ok = $false; jwks = $null; jwksUri = $ju; error = "the OpenID metadata names a key set outside login.microsoftonline.com ($ju) -- refused" } }
        $k = & $Fetch $ju
        if ($null -eq $k -or -not $k.keys -or @($k.keys).Count -eq 0) { return @{ ok = $false; jwks = $null; jwksUri = $ju; error = "the key set at $ju is empty" } }
        return @{ ok = $true; jwks = $k; jwksUri = $ju; error = '' }
    } catch { return @{ ok = $false; jwks = $null; jwksUri = ''; error = "the signing keys could not be fetched: $($_.Exception.Message)" } }
}

function Get-PimSignedRequestRoleKey {
    <# PURE. DATA-PIM-001: the role-map key of a person = "<object id>|<tenant id>" (lower-case); '' when either is not a GUID. #>
    param([AllowEmptyString()][string]$ObjectId = '', [AllowEmptyString()][string]$TenantId = '')
    $g = '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'
    if ("$ObjectId".Trim() -notmatch $g -or "$TenantId".Trim() -notmatch $g) { return '' }
    return ("$ObjectId".Trim() + '|' + "$TenantId".Trim()).ToLowerInvariant()
}

function Get-PimSignedRequestRoleMap {
    <#
      PURE. PIM's own role store as a lookup: "<oid>|<tid>" -> Reader | Delegated | Admin | SuperAdmin. DATA-PIM-001 (framework
      DATA-IN-SQL-1 point 2a): the source is pim.AccessGrant ONLY -- -Grants are its rows (PrincipalObjectId, PrincipalTenantId,
      Role, ValidFrom / ValidTo); a row outside its validity is no role. Never a name, never an environment list. Unknown role
      words are skipped (no role).
    #>
    param([AllowNull()][object[]]$Grants = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    $map = @{}
    foreach ($r in @($Grants)) {
        if ($null -eq $r) { continue }
        $k = Get-PimSignedRequestRoleKey -ObjectId "$($r.PrincipalObjectId)" -TenantId "$($r.PrincipalTenantId)"
        if (-not $k) { continue }
        $role = "$($r.Role)".Trim(); if ($role -notin @('Reader', 'Admin', 'SuperAdmin', 'Delegated')) { continue }
        if ($r.ValidFrom -is [datetime] -and [datetime]::SpecifyKind($r.ValidFrom, [DateTimeKind]::Utc) -gt $NowUtc) { continue }
        if ($r.ValidTo -is [datetime] -and [datetime]::SpecifyKind($r.ValidTo, [DateTimeKind]::Utc) -le $NowUtc) { continue }
        $map[$k] = $role
    }
    return $map
}

function Resolve-PimSignedRequestRole {
    <#
      DATA-PIM-001: the role of ONE person for the token check -- -RoleMap first (the run's cache, "<oid>|<tid>" keys), else
      -Lookup param($oid, $tid) -> role ('' = none), cached into -RoleMap. A failed lookup = no role (fail closed).
    #>
    param([hashtable]$RoleMap = @{}, [string]$ObjectId = '', [string]$TenantId = '', [scriptblock]$Lookup = $null)
    $k = Get-PimSignedRequestRoleKey -ObjectId $ObjectId -TenantId $TenantId
    if (-not $k) { return '' }
    if ($RoleMap -and $RoleMap.ContainsKey($k)) { return "$($RoleMap[$k])" }
    if (-not $Lookup) { return '' }
    $role = ''; try { $role = "$(& $Lookup $ObjectId $TenantId)".Trim() } catch { $script:PimSignedRoleReadError = "$((("$($_.Exception.Message)") -split "`n")[0])"; return '' }
    if ($RoleMap -ne $null) { $RoleMap[$k] = $role }
    return $role
}

function Get-PimSignedRequestTokenUser {
    <# PURE. The user a parsed token names (preferred_username, upn, unique_name, email). #>
    param([AllowNull()][object]$Payload)
    if ($null -eq $Payload) { return '' }
    foreach ($c in @('preferred_username', 'upn', 'unique_name', 'email')) { $v = "$($Payload.$c)".Trim(); if ($v) { return $v } }
    return ''
}

function Test-PimSignedRequestToken {
    <#
      PURE. Verifies ONE captured signature for ONE person in ONE position. Checks, in order (the first failure is the reason):
        a token; well-formed; the key set is there; the key id is PUBLISHED (a request older than the published keys fails
        closed); the RS256 signature, issuer + audience (Microsoft.IdentityModel); iat <= captured <= exp (clock skew); the token's
        user IS -ExpectedUser; that person's role -- by the token's OBJECT ID + TENANT ID (DATA-PIM-001; never the name) in -RoleMap,
        else -RoleLookup -- is one of -AllowedRoles.
      Returns @{ ok; reason; user; kid; role }.
    #>
    param([AllowNull()][object]$Signature, [AllowNull()][object]$Jwks, [string[]]$ExpectedIssuers = @(), [string[]]$ExpectedAudiences = @(),
          [string]$ExpectedUser = '', [string[]]$AllowedRoles = @('Admin', 'SuperAdmin'), [hashtable]$RoleMap = @{}, [int]$ClockSkewSeconds = 300, [scriptblock]$RoleLookup = $null)
    $no = { param($r, $u = '', $k = '') return @{ ok = $false; reason = $r; user = $u; kid = $k; role = '' } }
    if ($null -eq $Signature -or -not "$($Signature.Token)".Trim()) { return (& $no 'no signed token was captured') }
    # SEC-100 interim: claims + SHA-256 only -- not verifiable until the sign-in front forwards the ID token (own count in observe)
    if (Test-PimSignedRequestInterim -Token "$($Signature.Token)") {
        $ic = ConvertFrom-PimSignedRequestInterimToken -Token "$($Signature.Token)"
        $iu = ''; $ik = ''
        if ($null -ne $ic -and $null -ne $ic.claims) { $iu = Get-PimSignedRequestTokenUser -Payload $ic.claims; if ($ic.claims.PSObject.Properties['kid']) { $ik = "$($ic.claims.kid)" } }
        $r = & $no (Get-PimSignedRequestText -Name 'interim') "$iu" $ik
        $r['interim'] = $true
        return $r
    }
    # ONE-TOKEN-ONE-ROW (Invardia 2026-12-12): an ID token already backing an EARLIER request (another commit) is never proof
    # for a second one -- refused in enforce, recorded (would refuse) in observe. ReusedFrom comes from Get-PimSignedRequestRows.
    # The text is Invardia's EXACT approved sentence; the earlier commit goes in its own field (reusedFrom), never in the sentence.
    if ($Signature.PSObject.Properties['ReusedFrom'] -and "$($Signature.ReusedFrom)".Trim()) {
        $ru = & $no (Get-PimSignedRequestText -Name 'token-reused')
        $ru['reusedFrom'] = "$($Signature.ReusedFrom)".Trim()
        return $ru
    }
    $jwt = Get-PimJwtParts -Token "$($Signature.Token)"
    if ($null -eq $jwt) { return (& $no 'the captured token is not a well-formed JWT') }
    $kid = "$($jwt.header.kid)".Trim()
    if ($null -eq $Jwks -or -not $Jwks.keys -or @($Jwks.keys).Count -eq 0) { return (& $no "the tenant's published signing keys are not available -- nothing can be verified (fail closed)" '' $kid) }
    if (-not $kid) { return (& $no 'the token names no key id' '' '') }
    $published = @(@($Jwks.keys) | Where-Object { $_ -and "$($_.kid)".Trim() -eq $kid })
    if (-not $published.Count) { return (& $no "the signing key '$kid' is not (any longer) published by the tenant -- a request older than the published keys fails closed" '' $kid) }
    $iss = @($ExpectedIssuers | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    $aud = @($ExpectedAudiences | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    if (-not $iss.Count) { return (& $no 'no issuer is pinned (the tenant id is unknown to the engine)' '' $kid) }
    if (-not $aud.Count) { return (& $no "no audience is pinned (this job's configuration names no sign-in audience)" '' $kid) }
    # AUTH-MODERN-1: the Manager signs with the token it VERIFIED -- since 3.1.26 the ACCESS token (the browser's, a script's
    # bearer, MCP); a v1 access token names the app as api://<id>. An ID token carries no scp.
    $kind = "$($Signature.TokenKind)".Trim().ToLowerInvariant()
    if ($kind -eq 'access') { $aud = @(@($aud) + @($aud | Where-Object { $_ -notmatch '^api://' } | ForEach-Object { "api://$_" }) + @($aud | Where-Object { $_ -match '^api://' } | ForEach-Object { $_.Substring(6) }) | Select-Object -Unique) }
    # 3.1.92: an ID token's audience is the app's BARE client id (allowedAudiences holds api://<id> only) -- the bare form too
    else { $aud = @(@($aud) + @($aud | Where-Object { $_ -match '^api://' } | ForEach-Object { $_.Substring(6) }) | Select-Object -Unique) }
    # the signature (RS256), issuer and audience by Microsoft.IdentityModel (framework decision c5704c10); the LIFETIME is judged
    # below at the CAPTURE time (the engine acts later than the person asked), not at the engine's own clock
    if (-not (Get-Command Invoke-PimTokenValidation -ErrorAction SilentlyContinue)) { return (& $no 'the token library is not loaded -- nothing can be verified (fail closed)' '' $kid) }
    $vv = Invoke-PimTokenValidation -Token "$($Signature.Token)" -Jwks $Jwks -ExpectedIssuers $iss -ExpectedAudiences $aud -NoLifetime
    if (-not $vv.valid) { $cls = if ("$($vv.reason)" -match 'InvalidIssuer') { 'claims: issuer' } elseif ("$($vv.reason)" -match 'InvalidAudience') { 'claims: audience' } else { 'signature:' }; return (& $no "$cls $($vv.reason)" '' $kid) }
    $pl = $vv.payload
    # the time line: iat <= captured <= exp
    $cap = $Signature.CapturedUtc
    if (-not ($cap -is [datetime])) { $tmp = [datetime]::MinValue; if ([datetime]::TryParse("$cap", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$tmp)) { $cap = $tmp } else { return (& $no 'the capture time is unreadable' '' $kid) } }
    $cap = [datetime]::SpecifyKind($cap, [DateTimeKind]::Utc)
    $iatRaw = "$($pl.iat)".Trim(); $expRaw = "$($pl.exp)".Trim()
    if ($iatRaw -notmatch '^\d+$') { return (& $no 'the token carries no issued-at (iat)' '' $kid) }
    if ($expRaw -notmatch '^\d+$') { return (& $no 'the token carries no expiry (exp)' '' $kid) }
    $iat = ([datetimeoffset]::FromUnixTimeSeconds([int64]$iatRaw)).UtcDateTime
    $exp = ([datetimeoffset]::FromUnixTimeSeconds([int64]$expRaw)).UtcDateTime
    if ($cap -lt $iat.AddSeconds(-$ClockSkewSeconds)) { return (& $no ("captured {0:o}, before the token was issued ({1:o})" -f $cap, $iat) '' $kid) }
    if ($cap -gt $exp.AddSeconds($ClockSkewSeconds)) { return (& $no ("captured {0:o}, after the token expired ({1:o})" -f $cap, $exp) '' $kid) }
    if ("$($pl.nbf)".Trim() -match '^\d+$' -and $cap -lt ([datetimeoffset]::FromUnixTimeSeconds([int64]"$($pl.nbf)")).UtcDateTime.AddSeconds(-$ClockSkewSeconds)) { return (& $no 'captured before the token was valid (nbf)' '' $kid) }
    if ($kind -eq 'access') {
        # a delegated scope (user_impersonation, or mcp.access from earlier MCP setups) -- an access token without scp is an
        # application's and is never a person's signature; tid = this tenant
        $scp = @("$($pl.scp)".Trim() -split '\s+' | Where-Object { $_ })
        if (-not $scp.Count) { return (& $no 'the access token carries no delegated scope (an application token is never a person''s signature)' '' $kid) }
        if (-not @($scp | Where-Object { $_ -in @('user_impersonation', 'mcp.access') }).Count) { return (& $no "the access token's scope '$($scp -join ' ')' is not this app's (user_impersonation)" '' $kid) }
        $tidPin = ''; foreach ($i in $iss) { if ("$i" -match '([0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12})') { $tidPin = $Matches[1]; break } }
        if ($tidPin -and "$($pl.tid)".Trim() -ine $tidPin) { return (& $no "the access token's tid '$($pl.tid)' is not this tenant" '' $kid) }
    }
    $jwt = [pscustomobject]@{ header = $jwt.header; payload = $pl }
    # SEC-89: a signed change is a PERSON's -- an application's token is refused for what it is.
    if (Get-Command Get-PimJwtAppOnlyReason -ErrorAction SilentlyContinue) {
        $appOnly = Get-PimJwtAppOnlyReason -Payload $jwt.payload
        if ($appOnly) { return (& $no $appOnly '' $kid) }
    }
    $user = Get-PimSignedRequestTokenUser -Payload $jwt.payload
    if (-not $user) { return (& $no 'the token names no user' '' $kid) }
    if ("$ExpectedUser".Trim() -and $user.ToLowerInvariant() -ne "$ExpectedUser".Trim().ToLowerInvariant()) {
        return (& $no "the token is for '$user', the change names '$("$ExpectedUser".Trim())'" $user $kid)
    }
    # DATA-PIM-001: the role is looked up by the VERIFIED token's oid + tid -- the name above only ties the token to the change
    $tokOid = "$($jwt.payload.oid)".Trim(); $tokTid = "$($jwt.payload.tid)".Trim()
    $script:PimSignedRoleReadError = ''
    $role = Resolve-PimSignedRequestRole -RoleMap $RoleMap -ObjectId $tokOid -TenantId $tokTid -Lookup $RoleLookup
    if (-not $role -and $script:PimSignedRoleReadError) {
        # not read is not "no role": never verified now, and never remembered as a refusal
        if ($global:PIM_SignedRequestRun -is [hashtable]) { $global:PIM_SignedRequestRun['roleUnread'] = $true }
        return @{ ok = $false; reason = "the role of '$user' could not be read yet ($($script:PimSignedRoleReadError)) -- the change waits for the next run"; user = $user; kid = $kid; role = '' }
    }
    if ($AllowedRoles -notcontains $role) {
        $has = if ($role) { "holds '$role'" } else { 'holds no role' }
        return @{ ok = $false; reason = ("'$user' $has in PIM's role store; this needs " + (@($AllowedRoles) -join ' / ')); user = $user; kid = $kid; role = $role }
    }
    return @{ ok = $true; reason = 'verified'; user = $user; kid = $kid; role = $role }
}

function Test-PimSignedRequestPerson {
    <# PURE. Is this journal actor a PERSON (a sign-in name) -- not a job ('system:...', 'engine', 'msp-downlink')? #>
    param([string]$Actor)
    $a = "$Actor".Trim()
    return [bool]($a -and $a -match '@' -and $a -notmatch '^(?i)system')
}

function Get-PimSignedRequestRolesFor {
    <# PURE. Who may hold which position: an initiator Delegated / Admin / SuperAdmin, an approver Admin / SuperAdmin, an
       adoption SuperAdmin only. #>
    param([ValidateSet('requester', 'approver', 'adoption')][string]$Position)
    switch ($Position) {
        'requester' { return @('Delegated', 'Admin', 'SuperAdmin') }
        'approver'  { return @('Admin', 'SuperAdmin') }
        default     { return @('SuperAdmin') }
    }
}

function Get-PimSignedRequestCommitVerdict {
    <#
      PURE given -Verify. Does this commit carry a verified token for EVERY person it names? -Commit: { CommitId; InitiatedBy;
      ApprovedBy } (the journal row the engine resolved). -Signatures: the commit's stored rows. -Verify: param($sig, $user,
      $position) -> Test-PimSignedRequestToken's result.
        the initiator (when a person) needs a verified token as requester; the approver (when named and a person) needs one
        as approver; a commit naming NO person (a job's proposal nobody approved) is refused -- nothing was signed.
      Returns @{ ok; reason; signedBy = @(users) }.
    #>
    param([Parameter(Mandatory)][object]$Commit, [object[]]$Signatures = @(), [Parameter(Mandatory)][scriptblock]$Verify)
    $sigs = @(@($Signatures) | Where-Object { $null -ne $_ })
    $need = New-Object System.Collections.Generic.List[object]
    $ini = "$($Commit.InitiatedBy)".Trim(); $apv = "$($Commit.ApprovedBy)".Trim()
    if (Test-PimSignedRequestPerson -Actor $ini) { $need.Add(@{ user = $ini; position = 'requester' }) }
    if ($apv -and (Test-PimSignedRequestPerson -Actor $apv) -and $apv.ToLowerInvariant() -ne $ini.ToLowerInvariant()) { $need.Add(@{ user = $apv; position = 'approver' }) }
    if (-not $need.Count) { return @{ ok = $false; reason = "no person is named on commit $($Commit.CommitId) (initiator '$ini') -- nothing was signed"; signedBy = @() } }
    $signed = New-Object System.Collections.Generic.List[string]
    foreach ($n in $need) {
        if (-not $sigs.Count) { return @{ ok = $false; reason = "no signed token was captured for commit $($Commit.CommitId) ($($n.position) $($n.user))"; signedBy = @($signed.ToArray()) } }
        # the person's own captures first (the token decides who it is, the stored name only orders the tries)
        $mine = @($sigs | Where-Object { "$($_.Identity)".Trim().ToLowerInvariant() -eq "$($n.user)".ToLowerInvariant() })
        $others = @($sigs | Where-Object { "$($_.Identity)".Trim().ToLowerInvariant() -ne "$($n.user)".ToLowerInvariant() })
        $first = $null; $okOne = $null
        foreach ($s in @($mine + $others)) {
            $v = & $Verify $s "$($n.user)" "$($n.position)"
            if ($v.ok) { $okOne = $v; break }
            if ($null -eq $first) { $first = $v }
        }
        if ($null -eq $okOne) {
            # ONE-TOKEN-ONE-ROW: a reuse is said in Invardia's EXACT sentence; the earlier commit rides in reusedFrom (own field)
            if ($first -and "$($first.reusedFrom)".Trim()) { return @{ ok = $false; reason = "$($first.reason)"; reusedFrom = "$($first.reusedFrom)".Trim(); signedBy = @($signed.ToArray()) } }
            $why = if ($first) { "$($first.reason)" } else { 'no signed token' }
            if (-not $mine.Count) { $why = "no signed token was captured for the $($n.position) $($n.user)" + $(if ($first) { " (the token kept: $($first.reason))" } else { '' }) }
            return @{ ok = $false; reason = "$($n.position) $($n.user): $why"; signedBy = @($signed.ToArray()) }
        }
        $signed.Add("$($okOne.user)")
    }
    return @{ ok = $true; reason = 'verified'; signedBy = @($signed.ToArray()) }
}

function ConvertTo-PimSignedRequestRowRef {
    # PURE. 'entity|key' (lower) -- the manifest key of one stored row.
    param([string]$Entity, [string]$Key)
    return ("{0}|{1}" -f "$Entity".Trim(), "$Key".Trim()).ToLowerInvariant()
}

function Test-PimSignedRequestAdoptionCovers {
    <#
      PURE. Does a VERIFIED adoption cover this change? -Adoption: { adoptedUtc; manifest = @{ 'entity|key' = hash } }.
      -Refs: the stored rows the item maps to (@{ entity; key }). -RowHashes: the CURRENT hash per 'entity|key'.
        covered when one ref's current hash equals its adopted hash (the row is exactly as adopted), or -- for a Remove -- the
        ref is gone now, was not in the adopted state either, and the commit that removed it is not newer than the adoption.
      Returns @{ ok; reason }.
    #>
    param([AllowNull()][object]$Adoption, [string]$Op = '', [object[]]$Refs = @(), [hashtable]$RowHashes = @{}, [AllowNull()][object]$Commit = $null)
    if ($null -eq $Adoption) { return @{ ok = $false; reason = 'no verified adoption of the existing desired state' } }
    $mf = $Adoption.manifest
    $refs = @(@($Refs) | Where-Object { $_ })
    if (-not $refs.Count) { return @{ ok = $false; reason = 'the change maps to no stored row, so the adoption cannot cover it' } }
    foreach ($r in $refs) {
        $k = ConvertTo-PimSignedRequestRowRef -Entity "$($r.entity)" -Key "$($r.key)"
        $cur = if ($RowHashes.ContainsKey($k)) { "$($RowHashes[$k])" } else { '' }
        $was = if ($mf -is [hashtable] -and $mf.ContainsKey($k)) { "$($mf[$k])" } else { '' }
        if ($cur -and $was -and $cur -eq $was) { return @{ ok = $true; reason = 'the row is exactly as adopted' } }
        if ("$Op" -match '^(?i)remove$' -and -not $cur -and -not $was) {
            $cu = $null; if ($Commit -and $Commit.CommittedUtc -is [datetime]) { $cu = [datetime]::SpecifyKind($Commit.CommittedUtc, [DateTimeKind]::Utc) }
            if ($null -eq $Commit -or ($cu -and $cu -le $Adoption.adoptedUtc)) { return @{ ok = $true; reason = 'removed before the adoption' } }
        }
    }
    return @{ ok = $false; reason = 'the row changed after the adoption (or was never adopted) and no signed commit names it' }
}

function ConvertFrom-PimSignedRequestManifest {
    <# PURE. The stored manifest text ({ 'entity|key': hash }) -> hashtable (keys lower). Empty on anything unreadable. #>
    param([AllowNull()][string]$Text)
    $h = @{}
    if (-not "$Text".Trim()) { return $h }
    try {
        $o = $Text | ConvertFrom-Json
        foreach ($p in $o.PSObject.Properties) { $h["$($p.Name)".ToLowerInvariant()] = "$($p.Value)" }
    } catch { }
    return $h
}

function Get-PimSignedRequestRowHashSql {
    # The ONE definition of a row's hash -- used by the adoption (the manifest) and by the engine (the current state).
    return "SELECT Entity, [Key], CONVERT(VARCHAR(64), HASHBYTES('SHA2_256', ISNULL(DataJson, N'')), 2) AS H FROM pim.Rows"
}

function Get-PimSignedRequestRowHashes {
    <# The current hash of every stored row: 'entity|key' (lower) -> hash. Test seam: $global:PIM_SignedRequestRowHashSeam
       (the same hashtable). THROWS on a read failure. #>
    param([string]$ConnectionString = '')
    if ($global:PIM_SignedRequestRowHashSeam -is [hashtable]) { return $global:PIM_SignedRequestRowHashSeam }
    if (-not "$ConnectionString".Trim()) { throw 'no SQL store to read the row hashes from' }
    $h = @{}
    foreach ($r in @(Invoke-PimSqlQuery -ConnectionString $ConnectionString -Sql (Get-PimSignedRequestRowHashSql))) { $h[(ConvertTo-PimSignedRequestRowRef -Entity "$($r.Entity)" -Key "$($r.Key)")] = "$($r.H)" }
    return $h
}

function Get-PimSignedRequestAdoptionRows {
    <# Every adoption record (newest first). Test seam: $global:PIM_SignedRequestStore. THROWS on a read failure. #>
    param([string]$ConnectionString = '')
    if ($global:PIM_SignedRequestStore -is [System.Collections.Generic.List[object]]) {
        return @(@($global:PIM_SignedRequestStore | Where-Object { "$($_.Role)" -eq 'adoption' }) | Sort-Object { [long]$_.Id } -Descending)
    }
    if (-not "$ConnectionString".Trim()) { throw 'no SQL store to read the adoption from' }
    return @(Invoke-PimSqlQuery -ConnectionString $ConnectionString -Sql @"
IF OBJECT_ID('pim.SignedRequests') IS NOT NULL
SELECT Id, CommitId, Role, [Identity], TokenKind, Token, Kid, CapturedUtc, ManagerCheck, Route, Manifest, Reason FROM pim.SignedRequests
WHERE Role = 'adoption' ORDER BY Id DESC
"@)
}

function New-PimSignedRequestAdoption {
    <#
      The adoption of the EXISTING desired state (a SuperAdmin, signed in, from the Manager): one record under
      'adoption:<guid>' holding the SuperAdmin's captured token and the manifest of every stored row's hash NOW.
      -Capture: the SuperAdmin's capture. -Hashes: param() -> the row-hash map (test seam; default the store read).
      Returns @{ ok; commitId; rows; error }. Never throws.
    #>
    param([string]$ConnectionString = '', [AllowNull()][object]$Capture, [string]$Reason = '', [scriptblock]$Hashes = $null)
    if ($null -eq $Capture -or -not "$($Capture.token)".Trim()) { return @{ ok = $false; commitId = ''; rows = 0; error = 'no signed token on this request -- an adoption must be signed (turn the token store on, sign in again)' } }
    if ("$Reason".Trim().Length -lt 10) { return @{ ok = $false; commitId = ''; rows = 0; error = 'a reason of at least 10 characters is required' } }
    try {
        $h = if ($Hashes) { & $Hashes } else { Get-PimSignedRequestRowHashes -ConnectionString $ConnectionString }
        $ordered = [ordered]@{}; foreach ($k in @($h.Keys | Sort-Object)) { $ordered[$k] = "$($h[$k])" }
        $id = 'adoption:' + [guid]::NewGuid().ToString('N')
        $sig = Copy-PimSignedRequestCapture -Capture $Capture -Role 'adoption'
        $sig | Add-Member -NotePropertyName manifest -NotePropertyValue (ConvertTo-Json -InputObject $ordered -Compress -Depth 3) -Force
        $sig | Add-Member -NotePropertyName reason -NotePropertyValue "$Reason".Trim() -Force
        $w = Save-PimSignedRequestRows -ConnectionString $ConnectionString -CommitId $id -Signatures @($sig)
        if (-not $w.ok) { return @{ ok = $false; commitId = $id; rows = 0; error = "$($w.error)" } }
        return @{ ok = $true; commitId = $id; rows = $ordered.Count; error = '' }
    } catch { return @{ ok = $false; commitId = ''; rows = 0; error = "$($_.Exception.Message)" } }
}

# =====================================================================================================================
# THE ENGINE CHECK
# =====================================================================================================================

function Get-PimSignedRequestStoreCs {
    if ("$($global:PIM_EngineSqlCs)".Trim()) { return "$($global:PIM_EngineSqlCs)" }
    if ("$($global:PIM_SqlConnectionString)".Trim()) { return "$($global:PIM_SqlConnectionString)" }
    if (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue) { try { return "$(Get-PimSqlSettingsConnectionString)" } catch { } }
    return ''
}

function Test-PimSignedRequestSelfCheckNeeded {
    <# Are signed requests on (observe / enforce)? Only then does the engine verify tokens -- and must prove the library first. Never throws. #>
    try {
        $rd = Read-PimSignedRequestModeSetting -ConnectionString (Get-PimSignedRequestStoreCs)
        return (-not $rd.ok -or (Get-PimSignedRequestConfig -Value $rd.value).mode -ne 'off')
    } catch { return $true }   # unreadable = assume on: proving the library costs a second, skipping it could hide a broken one
}

function Invoke-PimSignedRequestSelfCheck {
    <#
      WEB-AUTH-SELF-CHECK-1: the engine's start-up proof of the token library (Test-PimIdentityModelSelfCheck, PIM-TokenValidation.ps1),
      ONCE per process (kept in $global:PIM_SignedRequestSelfCheck). @{ ok; passed; line }. Not ok = the job entry exits 1, and
      Initialize-PimSignedRequestRun verifies nothing (every check fails closed).
    #>
    param([switch]$Force)
    if (-not $Force -and $global:PIM_SignedRequestSelfCheck -is [hashtable]) { return $global:PIM_SignedRequestSelfCheck }
    $r = if (Get-Command Test-PimIdentityModelSelfCheck -ErrorAction SilentlyContinue) { Test-PimIdentityModelSelfCheck }
         else { @{ ok = $false; passed = 0; line = '[auth] token library self-check FAILED: PIM-TokenValidation.ps1 is not loaded -- refusing to verify (fail closed)' } }
    $global:PIM_SignedRequestSelfCheck = $r
    return $r
}
function Get-PimSignedModeReadWaits { <# PURE. LITERAL. Seconds before each further try of the engine's read of the mode (4 tries in all). #> return @(1, 3, 6) }
function Get-PimSignedRunHeld {
    <# How many changes THIS run held because the sign-in proof setting could not be read (0 = none). -RunId: the run's id. #>
    param([string]$RunId = '')
    $s = $global:PIM_SignedRequestRun
    if (-not ($s -is [hashtable]) -or "$($s.mode)" -ne 'unreadable' -or "$($s.run)" -ne "$RunId") { return 0 }
    return [int]$s.held
}
function Get-PimSignedModeHeldText  { <# PURE. LITERAL. Why the engine holds every change while the mode cannot be read. #> return 'the sign-in proof setting could not be read' }

function Read-PimSignedRequestModeSetting {
    <#
      The ENGINE's read of the stored 'SignedRequests' setting -> @{ ok; value; error }. "Never set" (ok, $null = off) and "could not
      be read" (ok = $false, also a stored row without a usable mode) are two answers. The store itself is asked, and asked again
      after short waits: the settings the run loaded earlier cannot tell a missing row from an empty or a failed one.
      No store at all (an offline run) = never set.
    #>
    param([string]$ConnectionString = '')
    $judge = { param($v) if ((Get-PimSignedRequestConfig -Value $v).mode -eq 'unreadable') { return @{ ok = $false; value = $null; error = 'the stored setting holds no usable mode' } }; return @{ ok = $true; value = $v; error = '' } }
    if ($global:PIM_SignedRequestSettingSeam -is [hashtable]) { return (& $judge $global:PIM_SignedRequestSettingSeam['SignedRequests']) }
    if (-not "$ConnectionString".Trim()) { return (& $judge $(if ($global:PIM_NamingConventions -is [hashtable]) { $global:PIM_NamingConventions['SignedRequests'] } else { $null })) }
    $err = ''
    foreach ($w in @(0) + @(Get-PimSignedModeReadWaits)) {
        if ($w -gt 0) { Start-Sleep -Seconds $w }
        try { $txt = Get-PimSignedRequestStored -ConnectionString $ConnectionString } catch { $err = Get-PimSignedSafeError $_; continue }
        return (& $judge $txt)
    }
    return @{ ok = $false; value = $null; error = $err }
}

function Initialize-PimSignedRequestRun {
    <#
      Once per engine run (keyed by the job's correlation id): the mode; when not off, the pins, the published keys, the role
      map and the verified adoption. Mode off returns at once -- nothing fetched, nothing read beyond the hydrated settings.
      -Fetch: the key fetch seam (Get-PimOpenIdSigningKeys). Returns the run state (also kept in $global:PIM_SignedRequestRun).
    #>
    param([scriptblock]$Fetch = $null, [switch]$Force)
    $corr = "$($global:PIM_JobCorrelationId)"
    $st = $global:PIM_SignedRequestRun
    # one mode for the whole run, also for a run without an id (Invoke-PimEngine starts each of those afresh)
    if (-not $Force -and $st -is [hashtable] -and "$($st.run)" -eq $corr) { return $st }
    $cs = Get-PimSignedRequestStoreCs
    $extra = @("$env:PIM_SIGNED_REQUEST_AUDIENCE" -split '[,;]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $rd = Read-PimSignedRequestModeSetting -ConnectionString $cs
    if (-not $rd.ok) {
        # every change of this run waits; nothing is judged, counted or remembered, the next run asks afresh
        $st = @{ run = $corr; mode = 'unreadable'; atUtc = [datetime]::UtcNow; held = 0; counts = @{}; runCounts = @{}; reasons = @{}; judged = $null; judgedDirty = $false; lines = (New-Object System.Collections.Generic.List[string]) }
        $st.lines.Add("signed requests: $(Get-PimSignedModeHeldText) ($($rd.error)). Every change of this run waits; the next run tries again")
        Write-Warning "[signed-requests] $(Get-PimSignedModeHeldText) ($($rd.error)). Every change of this run waits; the next run tries again"
        $global:PIM_SignedRequestRun = $st
        return $st
    }
    $cfg = Get-PimSignedRequestConfig -Value $rd.value
    # 3.1.97: the audiences and the tenant come from THIS job's own configuration only. What the database names is
    # compared and a difference is said; it is never used.
    $st = @{ run = $corr; mode = $cfg.mode; unknown = $cfg.unknown; raw = $cfg.raw; audiences = @($extra); issuers = @(); jwks = $null; keysError = ''
             roleMap = @{}; sigs = @{}; verdicts = @{}; tokenChecks = @{}; adoption = $null; adoptionNote = ''; rowHashes = $null
             counts = @{ checked = 0; verified = 0; wouldRefuse = 0; refused = 0; adopted = 0; derived = 0 }; reasons = @{}
             runCounts = @{ checked = 0; verified = 0; wouldRefuse = 0; refused = 0; adopted = 0; remembered = 0; derived = 0 }; lines = (New-Object System.Collections.Generic.List[string])
             judged = $null; judgedDirty = $false; originJournal = @{}; rowHashesFailed = $false }
    $global:PIM_SignedRequestRun = $st
    if ($st.mode -eq 'off') { return $st }
    $tid = "$env:PIM_TenantId".Trim()
    if (-not $tid) { $tid = "$($global:PIM_TenantId)".Trim() }
    $bare = { param($l) @(@($l) | ForEach-Object { "$_".Trim().ToLowerInvariant() -replace '^api://', '' } | Where-Object { $_ } | Select-Object -Unique) }
    $ownAud = & $bare $extra
    if (-not @($extra).Count) { $st.lines.Add('signed requests: cannot verify, this job''s configuration names no sign-in audience (the next update run sets it)') }
    elseif (@(& $bare $cfg.audiences | Where-Object { $ownAud -notcontains $_ }).Count) { $st.lines.Add('signed requests: the stored setting names another sign-in audience than this job''s configuration. The job''s own is used') }
    if ($cfg.tenantId -and $tid -and $cfg.tenantId -ine $tid) { $st.lines.Add('signed requests: the stored setting names another tenant than this job''s configuration. The job''s own is used') }
    if ($tid -and (Get-Command Get-PimHostedDefaultIssuers -ErrorAction SilentlyContinue)) { $st.issuers = @(Get-PimHostedDefaultIssuers -TenantId $tid) }
    # WEB-AUTH-SELF-CHECK-1: no verification on an unproven token library -- every check then fails closed (no key set)
    $sc = Invoke-PimSignedRequestSelfCheck
    if (-not $sc.ok) { $st.jwks = $null; $st.keysError = "$($sc.line)"; $st.lines.Add("signed requests: $($sc.line)"); return $st }
    $k = Get-PimOpenIdSigningKeys -TenantId $tid -Fetch $Fetch
    $st.jwks = $k.jwks; $st.keysError = "$($k.error)"
    # DATA-PIM-001: roles come from pim.AccessGrant, ONE person at a time (by the verified token's oid + tid), cached for the run.
    # A failed read = no role (fail closed). Never pim.Settings ManagerAccess, never an environment list.
    $st.roleMap = @{}
    # NOT a closure (GetNewClosure would hide the engine's script-scope functions): the store is resolved when it is called
    # ACCESS-UPGRADE-GAP-1: a read that FAILED, or nobody found while the access copy has not run yet, is not "holds no role": it throws,
    # the change waits (still not applied) and the outcome is not remembered (Test-PimSignedRequestJudgedFinal).
    $st.roleLookup = { param($oid, $tid) if (-not (Get-Command Find-PimAccessGrant -ErrorAction SilentlyContinue)) { return '' }; $f = Find-PimAccessGrant -ConnectionString (Get-PimSignedRequestStoreCs) -ObjectId $oid -TenantId $tid; if ($f.ok -and $f.found) { return "$($f.role)" }; if (-not $f.ok) { throw 'the access table could not be read' }; if ("$((Get-PimAccessGrantStorePhase -ConnectionString (Get-PimSignedRequestStoreCs)).phase)" -ne 'table') { throw 'Manager access is not copied into the access table yet' }; return '' }
    # the newest adoption that VERIFIES (a SuperAdmin's token) -- an older one stays a fallback
    try {
        foreach ($a in @(Get-PimSignedRequestAdoptionRows -ConnectionString $cs)) {
            $v = Test-PimSignedRequestToken -Signature $a -Jwks $st.jwks -ExpectedIssuers $st.issuers -ExpectedAudiences $st.audiences `
                    -ExpectedUser "$($a.Identity)" -AllowedRoles (Get-PimSignedRequestRolesFor -Position adoption) -RoleMap $st.roleMap -RoleLookup $st.roleLookup
            if ($v.ok) {
                $au = $a.CapturedUtc; if ($au -is [datetime]) { $au = [datetime]::SpecifyKind($au, [DateTimeKind]::Utc) } else { $au = [datetime]::MinValue }
                $st.adoption = @{ commitId = "$($a.CommitId)"; by = "$($v.user)"; adoptedUtc = $au; manifest = (ConvertFrom-PimSignedRequestManifest -Text "$($a.Manifest)") }
                break
            }
            if (-not $st.adoptionNote) { $st.adoptionNote = "adoption $($a.CommitId) by $($a.Identity) does not verify: $($v.reason)" }
        }
    } catch { $st.adoptionNote = "the adoption could not be read: $(Get-PimSignedSafeError $_)" }
    if ($st.adoptionNote) { $st.lines.Add("signed requests: $($st.adoptionNote)") }
    if ($st.keysError) { $st.lines.Add("signed requests: $($st.keysError) -- every change is unverifiable this run") }
    return $st
}

function Get-PimSignedRequestRunSignatures {
    # The run's signature cache for one commit (one read per commit per run). A read failure = no signatures (unverifiable).
    param([hashtable]$State, [string]$CommitId)
    if ($State.sigs.ContainsKey($CommitId)) { return @($State.sigs[$CommitId]) }
    $rows = @()
    try { $m = Get-PimSignedRequestRows -ConnectionString (Get-PimSignedRequestStoreCs) -CommitIds @($CommitId); if ($m.ContainsKey($CommitId)) { $rows = @($m[$CommitId]) } }
    catch { Write-Warning "[signed-requests] the signatures of commit $CommitId could not be read (treated as unsigned): $(Get-PimSignedSafeError $_)" }
    $State.sigs[$CommitId] = $rows
    return $rows
}

# ---------------------------------------------------------------------------------------------------------------------
# SIGNED-REQ-STUCK-1: a commit's refusal is judged ONCE. A change the engine plans on every run (its handler does not land
# it -- e.g. a create the handler declines) used to be re-judged and re-logged every 5 minutes for the same commit. The
# refusal is remembered in pim.Settings 'SignedRequestJudged' keyed by the commit, the people it names, the change, the mode
# and the adoption in force; the next run takes the remembered outcome without re-reading or re-checking anything and logs
# nothing (observe: applied as today; enforce: still held, never applied). A NEW commit, another approver, a new adoption or
# a mode switch is a new key -- judged afresh. Not remembered (judged again next run): a change no commit names, and a
# verdict that could not be reached (no published keys / no audience / no issuer pinned / the check errored).
# ---------------------------------------------------------------------------------------------------------------------

function Get-PimSignedRequestJudgedKey {
    <# PURE. The remembered-refusal key of one change; '' when it may not be remembered (no commit names it). #>
    param([AllowNull()][object]$Commit, [string]$Scope = '', [string]$Op = '', [string]$Key = '', [string]$Mode = '', [string]$AdoptionId = '')
    if ($null -eq $Commit -or -not "$($Commit.CommitId)".Trim() -or "$($Commit.via)" -eq 'attribution') { return '' }
    return (@("$($Commit.CommitId)".Trim(), "$($Commit.InitiatedBy)".Trim(), "$($Commit.ApprovedBy)".Trim(), "$Scope".Trim(), "$Op".Trim(), "$Key".Trim(), "$Mode".Trim(), "$AdoptionId".Trim()) -join '|').ToLowerInvariant()
}

function Test-PimSignedRequestJudgedFinal {
    <# PURE. May this refusal be remembered? Only a verdict the check actually reached: never a run without the published
       keys, a missing audience / issuer pin (configuration, fixed by an admin) or a check that errored. #>
    param([string]$Reason = '', [hashtable]$State = $null)
    if ($State -and ($null -eq $State.jwks -or "$($State.keysError)".Trim())) { return $false }
    if ($State -and $State['roleUnread']) { return $false }   # a role could not be read in this run (ACCESS-UPGRADE-GAP-1)
    return ((Get-PimSignedRequestReasonClass -Reason $Reason) -notin @('keys-unavailable', 'no-audience', 'no-issuer', 'check-error'))
}

function Get-PimSignedRequestJudged {
    <# The remembered refusals (key -> @{ judgedUtc; reason; mode }), read ONCE per run into the run state. Test seam:
       $global:PIM_SignedRequestSettingSeam['SignedRequestJudged']. A read failure = nothing remembered (judged again). #>
    param([Parameter(Mandatory)][hashtable]$State)
    if ($State.judged -is [hashtable]) { return $State.judged }
    $h = @{}
    $raw = $null
    try {
        if ($global:PIM_SignedRequestSettingSeam -is [hashtable]) { $raw = $global:PIM_SignedRequestSettingSeam['SignedRequestJudged'] }
        else { $cs = Get-PimSignedRequestStoreCs; if ($cs -and (Get-Command Get-PimSqlSetting -ErrorAction SilentlyContinue)) { $raw = Get-PimSqlSetting -ConnectionString $cs -Name 'SignedRequestJudged' } }
    } catch { Write-Warning "[signed-requests] the remembered outcomes could not be read (each change is judged again): $($_.Exception.Message)"; $raw = $null }
    $o = $raw; if ($o -is [string]) { try { $o = $o | ConvertFrom-Json } catch { $o = $null } }
    $items = $null
    if ($o -is [System.Collections.IDictionary]) { $items = $o['items'] } elseif ($o -and $o.PSObject.Properties['items']) { $items = $o.items }
    # PS 7 ConvertFrom-Json turns an ISO time into a [datetime]: kept as the round-trip string so the newest-first cut sorts right
    $ju = { param($x) if ($x -is [datetime]) { $x.ToUniversalTime().ToString('o') } else { "$x" } }
    if ($items -is [System.Collections.IDictionary]) { foreach ($k in @($items.Keys)) { $v = $items[$k]; $h["$k"] = @{ judgedUtc = (& $ju $v.judgedUtc); reason = "$($v.reason)"; mode = "$($v.mode)" } } }
    elseif ($items) { foreach ($p in $items.PSObject.Properties) { $h["$($p.Name)"] = @{ judgedUtc = (& $ju $p.Value.judgedUtc); reason = "$($p.Value.reason)"; mode = "$($p.Value.mode)" } } }
    $State.judged = $h
    return $h
}

function ConvertTo-PimSignedRequestJudgedValue {
    <# PURE. The stored record: { v = 1; items = { key = { judgedUtc; reason; mode } } }, the newest -Max (500) kept. #>
    param([hashtable]$Judged = @{}, [int]$Max = 500)
    $items = [ordered]@{}
    foreach ($k in @(@($Judged.Keys) | Sort-Object { "$($Judged[$_].judgedUtc)" } -Descending | Select-Object -First $Max)) {
        $r = "$($Judged[$k].reason)"; if ($r.Length -gt 400) { $r = $r.Substring(0, 400) }
        $items["$k"] = [ordered]@{ judgedUtc = "$($Judged[$k].judgedUtc)"; reason = $r; mode = "$($Judged[$k].mode)" }
    }
    return [ordered]@{ v = 1; items = $items }
}

function Save-PimSignedRequestJudged {
    <# Writes the run's NEW remembered refusals to pim.Settings 'SignedRequestJudged' (only when something new was judged).
       Never throws. #>
    param([hashtable]$State = $null)
    if ($null -eq $State) { $State = $global:PIM_SignedRequestRun }
    if (-not ($State -is [hashtable]) -or -not $State.judgedDirty -or -not ($State.judged -is [hashtable])) { return $false }
    try {
        $val = ConvertTo-PimSignedRequestJudgedValue -Judged $State.judged
        if ($global:PIM_SignedRequestSettingSeam -is [hashtable]) { $global:PIM_SignedRequestSettingSeam['SignedRequestJudged'] = ($val | ConvertTo-Json -Depth 6 -Compress) }
        else {
            $cs = Get-PimSignedRequestStoreCs
            if (-not $cs -or -not (Get-Command Set-PimSqlSetting -ErrorAction SilentlyContinue)) { return $false }
            Set-PimSqlSetting -ConnectionString $cs -Name 'SignedRequestJudged' -Value $val
        }
        $State.judgedDirty = $false
        return $true
    } catch { Write-Warning "[signed-requests] the judged outcomes were not saved (they are judged again next run): $($_.Exception.Message)"; return $false }
}

# ---------------------------------------------------------------------------------------------------------------------
# SIGNED-REQ-DERIVED-1 (found at internal 2026-11-15, observe mode): a change the engine DERIVES from a definition row (a
# group joining the administrative unit its definition names, an owner its definition lists) is keyed by what it reads live
# (auId|groupId, GroupName|OwnerId) -- no commit names that key, so every such change read "no commit names this change"
# and ENFORCE would have refused legitimate work. The provider now carries the stored row(s) the change comes from on the
# desired item (pimDerivedFrom = @(@{ entity; key }), New-PimEngineDerivedOrigin), and a change no commit names directly is
# judged by the SIGNED STATE OF EVERY ROW IT COMES FROM:
#   * the row's latest journal row written by a PIM commit (any age, not the 30-day attribution window) names the commit;
#     that commit must verify exactly as a direct one does (Get-PimSignedRequestCommitVerdict -- requester + approver);
#   * the row must still hold EXACTLY what that commit wrote: SHA-256 of the journal's AfterJson = SHA-256 of pim.Rows
#     DataJson now (the one hash definition, HASHBYTES in SQL). A row changed afterwards -- a direct SQL write, a 'system'
#     write nobody signed -- is refused ("the row changed after its signed commit");
#   * else the verified adoption covers the row when it hashes exactly as adopted;
#   * else refused. EVERY origin must pass (fail closed). A change with no origin and no commit stays refused as before.
# A change some commit names DIRECTLY keeps today's verdict unchanged (derived judging is only the no-commit case).
# Observe also logs each derived change that verifies ("verified through the row it comes from").
# ---------------------------------------------------------------------------------------------------------------------

function Get-PimSignedRequestOriginJournalSql {
    # The latest journal row a PIM COMMIT (Source not '' / 'system', Test-PimCommitJournalIsPimCommit) wrote per origin row,
    # with the hash of the row it wrote -- the same HASHBYTES definition as Get-PimSignedRequestRowHashSql.
    return @"
IF OBJECT_ID('pim.CommitJournal') IS NOT NULL
SELECT j.Entity, j.[Key], j.Id, j.CommitId, j.CommittedUtc, j.Op, j.InitiatedBy, j.ApprovedBy, j.Source,
       CONVERT(VARCHAR(64), HASHBYTES('SHA2_256', ISNULL(j.AfterJson, N'')), 2) AS H
FROM OPENJSON(@j) WITH (e NVARCHAR(100) '$.e', k NVARCHAR(400) '$.k') w
CROSS APPLY (SELECT TOP 1 c.Entity, c.[Key], c.Id, c.CommitId, c.CommittedUtc, c.Op, c.InitiatedBy, c.ApprovedBy, c.Source, c.AfterJson
             FROM pim.CommitJournal c
             WHERE c.Entity = w.e AND c.[Key] = w.k AND LOWER(LTRIM(RTRIM(ISNULL(c.Source, N'')))) NOT IN (N'', N'system')
             ORDER BY c.Id DESC) j
"@
}

function Get-PimSignedRequestOriginJournal {
    <#
      The latest PIM-commit journal row of each origin row: -Refs @(@{ entity; key }) -> 'entity|key' (lower) -> { Id;
      CommitId; CommittedUtc; Op; InitiatedBy; ApprovedBy; Source; H }. Read once per key per run (-State .originJournal).
      Test seam: $global:PIM_SignedRequestOriginJournalSeam (the same map). THROWS on a read failure (the caller's verdict is
      then "the check could not run" -- never a pass).
    #>
    param([object[]]$Refs = @(), [hashtable]$State = $null)
    $cache = $null
    if ($State) { if (-not ($State.originJournal -is [hashtable])) { $State.originJournal = @{} }; $cache = $State.originJournal }
    $want = [ordered]@{}
    foreach ($r in @($Refs)) {
        if ($null -eq $r) { continue }
        $k = ConvertTo-PimSignedRequestRowRef -Entity "$($r.entity)" -Key "$($r.key)"
        if ($cache -and $cache.ContainsKey($k)) { continue }
        $want[$k] = [ordered]@{ e = "$($r.entity)".Trim(); k = "$($r.key)".Trim() }
    }
    $got = @{}
    if ($want.Count) {
        if ($global:PIM_SignedRequestOriginJournalSeam -is [hashtable]) {
            foreach ($k in @($want.Keys)) { if ($global:PIM_SignedRequestOriginJournalSeam.ContainsKey($k)) { $got[$k] = $global:PIM_SignedRequestOriginJournalSeam[$k] } }
        } elseif ($global:PIM_SignedRequestOriginJournalSeam -is [scriptblock]) {
            $sm = & $global:PIM_SignedRequestOriginJournalSeam @($want.Keys)
            if ($sm -is [hashtable]) { foreach ($k in @($want.Keys)) { if ($sm.ContainsKey($k)) { $got[$k] = $sm[$k] } } }
        } else {
            $cs = Get-PimSignedRequestStoreCs
            if (-not "$cs".Trim()) { throw 'no SQL store to read the change journal from' }
            $json = ConvertTo-Json -InputObject @($want.Values) -Compress -Depth 3
            foreach ($row in @(Invoke-PimSqlQuery -ConnectionString $cs -Parameters @{ j = $json } -Sql (Get-PimSignedRequestOriginJournalSql))) {
                $got[(ConvertTo-PimSignedRequestRowRef -Entity "$($row.Entity)" -Key "$($row.Key)")] = $row
            }
        }
        if ($cache) { foreach ($k in @($want.Keys)) { $cache[$k] = $(if ($got.ContainsKey($k)) { $got[$k] } else { $null }) } }
    }
    $out = @{}
    foreach ($r in @($Refs)) {
        if ($null -eq $r) { continue }
        $k = ConvertTo-PimSignedRequestRowRef -Entity "$($r.entity)" -Key "$($r.key)"
        $v = if ($cache) { $cache[$k] } elseif ($got.ContainsKey($k)) { $got[$k] } else { $null }
        if ($null -ne $v) { $out[$k] = $v }
    }
    return $out
}

function Get-PimSignedRequestDerivedOrigins {
    <# PURE. The usable origins of a derived change: @(@{ entity; key }) with both set, de-duplicated (lower). #>
    param([object[]]$Origins = @())
    $seen = @{}; $out = New-Object System.Collections.Generic.List[object]
    foreach ($o in @($Origins)) {
        if ($null -eq $o) { continue }
        $e = if ($o -is [System.Collections.IDictionary]) { "$($o['entity'])" } else { "$($o.entity)" }
        $k = if ($o -is [System.Collections.IDictionary]) { "$($o['key'])" } else { "$($o.key)" }
        if (-not $e.Trim() -or -not $k.Trim()) { continue }
        $rk = ConvertTo-PimSignedRequestRowRef -Entity $e -Key $k
        if ($seen.ContainsKey($rk)) { continue }
        $seen[$rk] = $true
        $out.Add(@{ entity = $e.Trim(); key = $k.Trim() })
    }
    return @($out.ToArray())
}

function Test-PimSignedRequestOrigin {
    <#
      PURE given the inputs. One origin row of a derived change. -Ref @{ entity; key }; -Journal: its latest PIM-commit journal
      row (or $null); -RowHashes: the current row hashes; -CommitVerdict: Get-PimSignedRequestCommitVerdict's answer for that
      journal row's commit (ConvertTo-PimSignedRequestOriginCommit; $null when there is no journal row); -Adoption: the
      verified adoption (or $null).
      Returns @{ ok; via ('signed commit' | 'adoption' | ''); reason; commitId; ref }.
    #>
    param([Parameter(Mandatory)][object]$Ref, [AllowNull()][object]$Journal, [hashtable]$RowHashes = @{}, [AllowNull()][object]$CommitVerdict = $null, [AllowNull()][object]$Adoption = $null)
    $rk = ConvertTo-PimSignedRequestRowRef -Entity "$($Ref.entity)" -Key "$($Ref.key)"
    $label = "$($Ref.entity)|$($Ref.key)"
    $cur = if ($RowHashes.ContainsKey($rk)) { "$($RowHashes[$rk])" } else { '' }
    if (-not $cur) { return @{ ok = $false; via = ''; reason = "the row it comes from ($label) is not in the store"; commitId = ''; ref = $label } }
    $cid = ''; $why = ''
    if ($null -ne $Journal -and "$($Journal.CommitId)".Trim()) {
        $cid = "$($Journal.CommitId)".Trim()
        $cv = $CommitVerdict
        if ($null -eq $cv) { $cv = @{ ok = $false; reason = 'the commit was not checked'; signedBy = @() } }
        if ($cv.ok) {
            if ("$($Journal.H)".Trim() -and "$($Journal.H)".Trim().ToUpperInvariant() -eq $cur.Trim().ToUpperInvariant()) {
                return @{ ok = $true; via = 'signed commit'; reason = "$label signed by $(@($cv.signedBy) -join ', ') (commit $cid)"; commitId = $cid; ref = $label }
            }
            $why = "the row changed after its signed commit $cid (it no longer holds what that commit wrote)"
        } else { $why = "commit ${cid}: $($cv.reason)" }
    } else { $why = 'no signed commit made this row' }
    if ($null -ne $Adoption) {
        $ad = Test-PimSignedRequestAdoptionCovers -Adoption $Adoption -Op 'Update' -Refs @(@{ entity = "$($Ref.entity)"; key = "$($Ref.key)" }) -RowHashes $RowHashes -Commit $null
        if ($ad.ok) { return @{ ok = $true; via = 'adoption'; reason = "$label $($ad.reason) (adoption $($Adoption.commitId) by $($Adoption.by))"; commitId = $cid; ref = $label } }
        $why = "$why; $($ad.reason)"
    } else { $why = "$why; no verified adoption of the existing desired state" }
    return @{ ok = $false; via = ''; reason = "$label -- $why"; commitId = $cid; ref = $label }
}

function ConvertTo-PimSignedRequestOriginCommit {
    # PURE. An origin's journal row -> the commit shape Get-PimSignedRequestCommitVerdict reads. $null without a commit id.
    param([AllowNull()][object]$Journal)
    if ($null -eq $Journal -or -not "$($Journal.CommitId)".Trim()) { return $null }
    $cu = $Journal.CommittedUtc; if ($cu -is [datetime]) { $cu = [datetime]::SpecifyKind($cu, [DateTimeKind]::Utc) }
    return [pscustomobject]@{ CommitId = "$($Journal.CommitId)".Trim(); InitiatedBy = "$($Journal.InitiatedBy)"; ApprovedBy = "$($Journal.ApprovedBy)"; CommittedUtc = $cu; via = 'journal' }
}

function Get-PimSignedRequestDerivedJudgedKey {
    <# PURE. The remembered-refusal key of a DERIVED change: every origin's latest commit journal row + current hash. '' when
       an origin has no journal row (no commit made it: judged again next run, as a change no commit names). #>
    param([object[]]$Origins = @(), [hashtable]$Journal = @{}, [hashtable]$RowHashes = @{}, [string]$Scope = '', [string]$Op = '', [string]$Key = '', [string]$Mode = '', [string]$AdoptionId = '')
    $parts = New-Object System.Collections.Generic.List[string]
    foreach ($o in @($Origins | Sort-Object { ConvertTo-PimSignedRequestRowRef -Entity "$($_.entity)" -Key "$($_.key)" })) {
        $rk = ConvertTo-PimSignedRequestRowRef -Entity "$($o.entity)" -Key "$($o.key)"
        $j = if ($Journal.ContainsKey($rk)) { $Journal[$rk] } else { $null }
        if ($null -eq $j -or -not "$($j.Id)".Trim()) { return '' }
        $parts.Add("$rk@$($j.Id)@$(if ($RowHashes.ContainsKey($rk)) { $RowHashes[$rk] })")
    }
    if (-not $parts.Count) { return '' }
    return (@('derived', ($parts -join ','), "$Scope".Trim(), "$Op".Trim(), "$Key".Trim(), "$Mode".Trim(), "$AdoptionId".Trim()) -join '|').ToLowerInvariant()
}

function Test-PimEngineSignedRequest {
    <#
      THE ENGINE CHECK for one change, right before its handler acts. -Commit: Resolve-PimEngineChangeCommit's answer (or
      $null); -Refs: Get-PimEngineItemStoreRefs; -Scope / -Key: the change (the remembered-refusal key, SIGNED-REQ-STUCK-1).
      -Origins (SIGNED-REQ-DERIVED-1): the stored rows a DERIVED change comes from (Get-PimEngineItemDerivedOrigins); used only
      when no commit names the change directly and the op is not a Remove -- then EVERY origin must be signed (or adopted).
      Returns @{ mode; ok; refuse; reason; commitId; via; remembered; judgedUtc; derivedFrom }:
        mode off              -> ok, nothing checked (and nothing counted);
        observe / unknown     -> ok = the verdict; refuse = $false ALWAYS (applied as today, reported when not ok);
        enforce               -> refuse = -not ok.
        remembered = $true    -> this commit's refusal of this change was judged on an earlier run (judgedUtc): nothing is
                                 read or checked again, the stored reason is returned.
      Never throws: a fault in the check itself is a verdict "the check could not run: ..." (refused only in enforce).
    #>
    param([AllowNull()][object]$Commit, [object[]]$Refs = @(), [string]$Op = '', [hashtable]$State = $null, [string]$Scope = '', [string]$Key = '', [object[]]$Origins = @())
    if ($null -eq $State) { $State = Initialize-PimSignedRequestRun }
    if ($State.mode -eq 'off') { return @{ mode = 'off'; ok = $true; refuse = $false; reason = ''; commitId = ''; via = ''; remembered = $false; judgedUtc = ''; derivedFrom = @() } }
    $ok = $false; $reason = ''; $cid = ''; $via = ''; $reusedFrom = ''
    $derivedFrom = @()
    $jk = ''
    try {
        $jk = Get-PimSignedRequestJudgedKey -Commit $Commit -Scope $Scope -Op $Op -Key $Key -Mode "$($State.mode)" -AdoptionId $(if ($null -ne $State.adoption) { "$($State.adoption.commitId)" } else { '' })
        if ($jk) {
            $jm = Get-PimSignedRequestJudged -State $State
            if ($jm.ContainsKey($jk)) {
                return @{ mode = $State.mode; ok = $false; refuse = ($State.mode -eq 'enforce'); reason = "$($jm[$jk].reason)"; commitId = "$($Commit.CommitId)".Trim(); via = ''
                          remembered = $true; judgedUtc = "$($jm[$jk].judgedUtc)"; derivedFrom = @() }
            }
        }
    } catch { $jk = '' }
    try {
        $verify = {
            param($sig, $user, $position)
            $ck = "{0}|{1}|{2}" -f "$($sig.Id)", "$user".ToLowerInvariant(), $position
            if ($State.tokenChecks.ContainsKey($ck)) { return $State.tokenChecks[$ck] }
            $r = Test-PimSignedRequestToken -Signature $sig -Jwks $State.jwks -ExpectedIssuers $State.issuers -ExpectedAudiences $State.audiences `
                    -ExpectedUser $user -AllowedRoles (Get-PimSignedRequestRolesFor -Position $position) -RoleMap $State.roleMap -RoleLookup $State.roleLookup
            $State.tokenChecks[$ck] = $r
            return $r
        }   # PLAIN, never .GetNewClosure() (TEST-STALE-3 / Test-PimHybridWorker L19): a closure runs in a new module that
            # cannot see this file's functions when the scheduler dot-sources it at script scope; $State resolves up the call
            # stack (Get-PimSignedRequestCommitVerdict declares no $State of its own).
        $journal = ($Commit -and "$($Commit.CommitId)".Trim() -and "$($Commit.via)" -ne 'attribution')
        # SIGNED-REQ-DERIVED-1: no commit names the change itself, but the provider says which stored rows it comes from
        $orig = @()
        if (-not $journal -and "$Op" -notmatch '^(?i)remove$') { $orig = @(Get-PimSignedRequestDerivedOrigins -Origins @($Origins)) }
        if ($journal) {
            $cid = "$($Commit.CommitId)".Trim()
            $vk = "{0}|{1}|{2}" -f $cid, "$($Commit.InitiatedBy)".ToLowerInvariant(), "$($Commit.ApprovedBy)".ToLowerInvariant()
            if ($State.verdicts.ContainsKey($vk)) { $cv = $State.verdicts[$vk] }
            else { $cv = Get-PimSignedRequestCommitVerdict -Commit $Commit -Signatures @(Get-PimSignedRequestRunSignatures -State $State -CommitId $cid) -Verify $verify; $State.verdicts[$vk] = $cv }
            if ($cv.ok) { $ok = $true; $via = 'signed commit'; $reason = "signed by $(@($cv.signedBy) -join ', ')" }
            else { $reason = "$($cv.reason)"; if ($cv -is [hashtable] -and "$($cv['reusedFrom'])".Trim()) { $reusedFrom = "$($cv['reusedFrom'])".Trim() } }
        } elseif ($orig.Count) {
            if ($State.rowHashesFailed) { throw "the stored rows' hashes could not be read this run" }
            if ($null -eq $State.rowHashes) { $State.rowHashes = Get-PimSignedRequestRowHashes -ConnectionString (Get-PimSignedRequestStoreCs) }
            $oj = Get-PimSignedRequestOriginJournal -Refs $orig -State $State
            $djk = Get-PimSignedRequestDerivedJudgedKey -Origins $orig -Journal $oj -RowHashes $State.rowHashes -Scope $Scope -Op $Op -Key $Key -Mode "$($State.mode)" -AdoptionId $(if ($null -ne $State.adoption) { "$($State.adoption.commitId)" } else { '' })
            if ($djk) {
                $jk = $djk
                $jm = Get-PimSignedRequestJudged -State $State
                if ($jm.ContainsKey($djk)) {
                    return @{ mode = $State.mode; ok = $false; refuse = ($State.mode -eq 'enforce'); reason = "$($jm[$djk].reason)"; commitId = ''; via = ''
                              remembered = $true; judgedUtc = "$($jm[$djk].judgedUtc)"; derivedFrom = @() }
                }
            }
            $res = New-Object System.Collections.Generic.List[object]
            foreach ($o in $orig) {
                $ork = ConvertTo-PimSignedRequestRowRef -Entity "$($o.entity)" -Key "$($o.key)"
                $oRow = if ($oj.ContainsKey($ork)) { $oj[$ork] } else { $null }
                $oc = ConvertTo-PimSignedRequestOriginCommit -Journal $oRow
                $ocv = $null
                if ($oc) {
                    $vk = "{0}|{1}|{2}" -f $oc.CommitId, "$($oc.InitiatedBy)".ToLowerInvariant(), "$($oc.ApprovedBy)".ToLowerInvariant()
                    if ($State.verdicts.ContainsKey($vk)) { $ocv = $State.verdicts[$vk] }
                    else { $ocv = Get-PimSignedRequestCommitVerdict -Commit $oc -Signatures @(Get-PimSignedRequestRunSignatures -State $State -CommitId $oc.CommitId) -Verify $verify; $State.verdicts[$vk] = $ocv }
                }
                $res.Add((Test-PimSignedRequestOrigin -Ref $o -Journal $oRow -RowHashes $State.rowHashes -CommitVerdict $ocv -Adoption $State.adoption))
            }
            $derivedFrom = @($res.ToArray() | ForEach-Object { [ordered]@{ row = "$($_.ref)"; commitId = "$($_.commitId)"; ok = [bool]$_.ok; via = "$($_.via)" } })
            $bad = @($res.ToArray() | Where-Object { -not $_.ok })
            $cid = "$(@(@($bad) + @($res.ToArray()) | Where-Object { "$($_.commitId)" } | Select-Object -First 1 | ForEach-Object { $_.commitId }))"
            if (-not $bad.Count) { $ok = $true; $via = 'derived'; $reason = 'derived from ' + (@($res.ToArray() | ForEach-Object { "$($_.reason)" }) -join '; ') }
            else { $reason = 'derived from a row that is not signed: ' + (@($bad | ForEach-Object { "$($_.reason)" }) -join '; ') }
        } else { $reason = 'no commit names this change' }
        if (-not $ok -and -not $orig.Count) {
            # the adoption of the existing desired state may cover it
            if ($null -ne $State.adoption) {
                if ($null -eq $State.rowHashes) {
                    try { $State.rowHashes = Get-PimSignedRequestRowHashes -ConnectionString (Get-PimSignedRequestStoreCs) }
                    catch { $State.rowHashes = @{}; $State.rowHashesFailed = $true; $State.lines.Add("signed requests: the stored rows' hashes could not be read -- the adoption covers nothing this run: $($_.Exception.Message)") }
                }
                $ad = Test-PimSignedRequestAdoptionCovers -Adoption $State.adoption -Op $Op -Refs @($Refs) -RowHashes $State.rowHashes -Commit $(if ($journal) { $Commit } else { $null })
                if ($ad.ok) { $ok = $true; $via = 'adoption'; $reason = "$($ad.reason) (adoption $($State.adoption.commitId) by $($State.adoption.by))" }
                else { $reason = "$reason; $($ad.reason)" }
            } else { $reason = "$reason; no verified adoption of the existing desired state" }
        }
    } catch { $ok = $false; $reason = "the check could not run: $($_.Exception.Message)" }
    # SIGNED-REQ-STUCK-1: a reached refusal of a commit is remembered -- the next run does not judge it again
    if (-not $ok -and $jk -and (Test-PimSignedRequestJudgedFinal -Reason $reason -State $State)) {
        try {
            $jm = Get-PimSignedRequestJudged -State $State
            $jm[$jk] = @{ judgedUtc = [datetime]::UtcNow.ToString('o'); reason = $reason; mode = "$($State.mode)" }
            $State.judgedDirty = $true
        } catch { }
    }
    return @{ mode = $State.mode; ok = $ok; refuse = ($State.mode -eq 'enforce' -and -not $ok); reason = $reason; commitId = $cid; via = $via; remembered = $false; judgedUtc = ''; derivedFrom = @($derivedFrom)
              reusedFrom = $(if ($ok) { '' } else { $reusedFrom }) }
}

function Get-PimSignedRequestReasonClass {
    # PURE. A short class of a reason, for the counts (never the user names).
    param([string]$Reason)
    $r = "$Reason"
    # SIGNED-REQ-DERIVED-1: the origin's own state first (these phrases are unique to a derived change)
    if ($r -match 'the row changed after its signed commit') { return 'origin-changed' }
    if ($r -match 'is not in the store') { return 'origin-missing' }
    if ($r -match 'no signed commit made this row') { return 'origin-no-commit' }
    # ONE-TOKEN-ONE-ROW (2026-12-12): a token already backing another request
    if ($r -match 'already used for another change') { return 'token-reused' }
    # "nothing captured for this person" first: its text may quote why ANOTHER person's token did not fit
    if ($r -match 'no signed token was captured') { return 'not-captured' }
    if ($r -match 'not \(any longer\) published') { return 'key-not-published' }
    if ($r -match 'signing keys are not available') { return 'keys-unavailable' }
    if ($r -match 'signature:') { return 'bad-signature' }
    if ($r -match 'no audience is pinned') { return 'no-audience' }
    if ($r -match 'no issuer is pinned') { return 'no-issuer' }
    if ($r -match 'claims: issuer') { return 'wrong-issuer' }
    if ($r -match 'claims: audience') { return 'wrong-audience' }
    if ($r -match 'after the token expired') { return 'captured-after-exp' }
    if ($r -match 'before the token was issued') { return 'captured-before-iat' }
    if ($r -match 'the token is for') { return 'wrong-user' }
    if ($r -match "in PIM's role store") { return 'wrong-role' }
    if ($r -match 'could not be read yet') { return 'check-error' }
    if ($r -match 'no signed token was captured') { return 'not-captured' }
    if ($r -match 'no person is named') { return 'no-person' }
    if ($r -match 'no commit names this change') { return 'no-commit' }
    if ($r -match 'could not run') { return 'check-error' }
    # SEC-100 interim: LAST -- any real failure named beside it wins (a genuinely unsigned change is still 'would refuse')
    if ($r -match 'not verifiable \(interim\)') { return 'interim-unverifiable' }
    return 'other'
}

function Add-PimSignedRequestObservation {
    <#
      Records one checked change in the run state: the counts, the reason class and -- for a change that does not verify --
      ONE log line ("would have refused" in observe, "REFUSED" in enforce) that the engine prints and the run log carries.
      Returns the line ('' for a verified change).
    #>
    param([Parameter(Mandatory)][hashtable]$Verdict, [string]$Scope = '', [string]$Op = '', [string]$Key = '', [hashtable]$State = $null)
    if ($null -eq $State) { $State = $global:PIM_SignedRequestRun }
    if ($null -eq $State -or "$($Verdict.mode)" -eq 'off') { return '' }
    # SIGNED-REQ-STUCK-1: judged on an earlier run -- not counted again, no line (its one line was written when it was judged)
    if ($Verdict.remembered) { if ($State.runCounts -is [hashtable]) { $State.runCounts['remembered'] = 1 + [int]$State.runCounts['remembered'] }; return '' }
    # .counts = not yet saved (Save-PimSignedRequestStats empties it); .runCounts = this run, for its log line
    $bump = { param($n) foreach ($c in @($State.counts, $State.runCounts)) { if ($c -is [hashtable]) { $c[$n] = 1 + [int]$c[$n] } } }
    & $bump 'checked'
    if ($Verdict.ok) {
        & $bump 'verified'; if ("$($Verdict.via)" -eq 'adoption') { & $bump 'adopted' }
        if ("$($Verdict.via)" -ne 'derived') { return '' }
        # SIGNED-REQ-DERIVED-1: the linkage is LOGGED (observe and enforce) so it can be proven before enforce is switched on
        & $bump 'derived'
        $dl = ("signed request verified through the row it comes from: {0} {1} {2} -- {3}" -f $Scope, $Op, $Key, "$($Verdict.reason)")
        if ($State.lines.Count -lt 200) { $State.lines.Add($dl) } elseif ($State.lines.Count -eq 200) { $State.lines.Add('signed requests: more changes did not verify -- see the counts') }
        return $dl
    }
    $cls = Get-PimSignedRequestReasonClass -Reason "$($Verdict.reason)"
    $State.reasons[$cls] = 1 + [int]$State.reasons[$cls]
    # SEC-100 interim (Invardia 2026-12-10): a row kept as claims + SHA-256 only is 'not verifiable (interim)' -- its own count,
    # never 'would refuse' (observe keeps working without noise); enforce cannot be switched on while rows are interim
    # 3.1.97: a job without an audience or tenant of its own: 'cannot verify' has its own count
    # (an adopted row names no commit: its adoption is counted the same way)
    $noAnchor = ($State.ContainsKey('audiences') -and (-not @($State.audiences).Count -or -not @($State.issuers).Count))
    if (($cls -in @('interim-unverifiable', 'no-audience', 'no-issuer') -or ($noAnchor -and $cls -eq 'no-commit')) -and -not $Verdict.refuse) {
        & $bump 'notVerifiable'
        $nvl = ("signed request $(if ($cls -eq 'interim-unverifiable') { 'not verifiable (interim -- applied as today)' } else { 'cannot verify (this job names no sign-in audience -- applied as today)' }): {0} {1} {2}{3}" -f $Scope, $Op, $Key, $(if ("$($Verdict.commitId)") { " (commit $($Verdict.commitId))" } else { '' }))
        if ($State.lines.Count -lt 200) { $State.lines.Add($nvl) }
        return $nvl
    }
    # the change's STATE in plain words (SIGNED-REQ-STUCK-1): applied or held, and that it is judged once per commit
    $once = if ("$($Verdict.commitId)") { '; judged once for this commit' } else { '' }
    if ("$($Verdict.reason)" -match 'could not be read yet') { $once = '; checked again on the next run' }   # ACCESS-UPGRADE-GAP-1: not remembered
    if ($Verdict.refuse) { & $bump 'refused'; $word = "REFUSED (not applied) -- $(if ($once -match 'next run') { 'the change waits' } else { 'the change is HELD until a new signed commit asks for it' })$once" }
    else { & $bump 'wouldRefuse'; $word = "would have refused (observe mode: the change IS applied as today$once)" }
    $line = ("signed request {0}: {1} {2} {3}{4} -- {5}" -f $word, $Scope, $Op, $Key, $(if ("$($Verdict.commitId)") { " (commit $($Verdict.commitId))" } else { '' }), "$($Verdict.reason)")
    if ($State.lines.Count -lt 200) { $State.lines.Add($line) } elseif ($State.lines.Count -eq 200) { $State.lines.Add('signed requests: more changes did not verify -- see the counts') }
    return $line
}

function Get-PimSignedRequestRunLogLines {
    <# The run's signed-request lines + a count line, for the run log (Jobs > Engine logs & errors); CONSUMED (cleared). #>
    $st = $global:PIM_SignedRequestRun
    if (-not ($st -is [hashtable]) -or "$($st.mode)" -eq 'off') { return @() }
    if ("$($st.mode)" -eq 'unreadable') { $ul = @($st.lines.ToArray()); $st.lines.Clear(); return $ul }
    $c = $st.runCounts
    if ([int]$c.checked -eq 0 -and $st.lines.Count -eq 0) { return @() }
    $out = @(("signed requests ({0}): {1} change(s) checked, {2} verified ({3} by the adoption), {4} would have been refused, {5} refused{6}{7}" -f $st.mode, [int]$c.checked, [int]$c.verified, [int]$c.adopted, [int]$c.wouldRefuse, [int]$c.refused,
                $(if ([int]$c.remembered -gt 0) { ", $([int]$c.remembered) judged on an earlier run (not checked again$(if ($st.mode -eq 'enforce') { '; still held' } else { '' }))" } else { '' }),
                $(if ([int]$c.derived -gt 0) { ", $([int]$c.derived) verified through the signed row it comes from" } else { '' }) +
                $(if ([int]$c.notVerifiable -gt 0) { ", $([int]$c.notVerifiable) not verifiable (interim: claims + SHA-256 kept)" } else { '' })))
    $out += @($st.lines.ToArray())
    $st.lines.Clear()
    foreach ($k in @($c.Keys)) { $c[$k] = 0 }
    return $out
}

function ConvertTo-PimSignedRequestSinceText {
    <# PURE. The stored 'since' of the totals as ISO UTC text; '' = none or not readable. A [datetime] (PowerShell 7's ConvertFrom-Json
       makes one), ISO text, or the text 'MM/dd/yyyy HH:mm:ss' the totals were stored with until 3.1.97 (always that order, UTC). #>
    param([AllowNull()][object]$Value)
    $d = [datetimeoffset]::MinValue; $inv = [Globalization.CultureInfo]::InvariantCulture; $st = [Globalization.DateTimeStyles]::AssumeUniversal
    if ($Value -is [datetime]) { $u = $(if ($Value.Kind -eq [DateTimeKind]::Local) { $Value.ToUniversalTime() } else { $Value }); return $u.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", $inv) }
    $t = "$Value".Trim()
    if (($t -match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?(Z|[+-]\d{2}:\d{2})$' -and [datetimeoffset]::TryParse($t, $inv, $st, [ref]$d)) -or
        ($t -match '^\d{2}/\d{2}/\d{4} \d{2}:\d{2}:\d{2}$' -and [datetimeoffset]::TryParseExact($t, 'MM/dd/yyyy HH:mm:ss', $inv, $st, [ref]$d))) { return $d.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", $inv) }
    return ''
}

function Merge-PimSignedRequestStats {
    <# PURE. The stored totals ('SignedRequestStats') + this run's counts -> the new record. #>
    param([AllowNull()][object]$Previous, [Parameter(Mandatory)][hashtable]$State, [datetime]$NowUtc = ([datetime]::UtcNow))
    $num = { param($o, $n) if ($null -eq $o) { 0 } elseif ($o -is [System.Collections.IDictionary]) { [int]$o[$n] } elseif ($o.PSObject.Properties[$n]) { [int]$o.$n } else { 0 } }
    $p = $Previous; if ($p -is [string]) { try { $p = $p | ConvertFrom-Json } catch { $p = $null } }
    if ($p -is [System.Collections.IDictionary]) { try { $p = $p | ConvertTo-Json -Depth 6 | ConvertFrom-Json } catch { $p = $null } }
    $pt = $null; if ($p -and $p.PSObject.Properties['totals']) { $pt = $p.totals }
    $since = if ($p -and "$($p.sinceUtc)".Trim() -and "$($p.mode)" -eq "$($State.mode)") { $sx = ConvertTo-PimSignedRequestSinceText $p.sinceUtc; if ($sx) { $sx } else { "$($p.sinceUtc)" } } else { $NowUtc.ToUniversalTime().ToString('o') }
    if ($p -and "$($p.mode)" -ne "$($State.mode)") { $pt = $null }
    $reasons = [ordered]@{}
    if ($p -and $p.PSObject.Properties['reasons'] -and "$($p.mode)" -eq "$($State.mode)") { foreach ($q in $p.reasons.PSObject.Properties) { $reasons[$q.Name] = [int]$q.Value } }
    foreach ($k in @($State.reasons.Keys)) { $reasons[$k] = [int]$reasons[$k] + [int]$State.reasons[$k] }
    $c = $State.counts
    return [ordered]@{
        mode = "$($State.mode)"; sinceUtc = $since; updatedUtc = $NowUtc.ToString('o')
        lastRun = [ordered]@{ run = "$($State.run)"; checked = [int]$c.checked; verified = [int]$c.verified; adopted = [int]$c.adopted; wouldRefuse = [int]$c.wouldRefuse; refused = [int]$c.refused; derived = [int]$c.derived; notVerifiable = [int]$c.notVerifiable }
        totals = [ordered]@{ checked = (& $num $pt 'checked') + [int]$c.checked; verified = (& $num $pt 'verified') + [int]$c.verified; wouldRefuse = (& $num $pt 'wouldRefuse') + [int]$c.wouldRefuse; refused = (& $num $pt 'refused') + [int]$c.refused
                             derived = (& $num $pt 'derived') + [int]$c.derived; notVerifiable = (& $num $pt 'notVerifiable') + [int]$c.notVerifiable }
        reasons = $reasons
    }
}

function Save-PimSignedRequestStats {
    <# The counts of this run added to pim.Settings 'SignedRequestStats' (the telemetry source). Mode off / nothing checked =
       nothing written. Never throws. Test seam: $global:PIM_SignedRequestSettingSeam (the record is kept there). #>
    param([hashtable]$State = $null)
    if ($null -eq $State) { $State = $global:PIM_SignedRequestRun }
    # SIGNED-REQ-STUCK-1: the refusals judged this pass are remembered first (independent of the counts)
    if ($State -is [hashtable] -and "$($State.mode)" -eq 'unreadable') { return $false }
    if ($State -is [hashtable] -and "$($State.mode)" -ne 'off') { [void](Save-PimSignedRequestJudged -State $State) }
    if (-not ($State -is [hashtable]) -or "$($State.mode)" -eq 'off' -or [int]$State.counts.checked -eq 0) { return $false }
    try {
        if ($global:PIM_SignedRequestSettingSeam -is [hashtable]) {
            $global:PIM_SignedRequestSettingSeam['SignedRequestStats'] = (Merge-PimSignedRequestStats -Previous $global:PIM_SignedRequestSettingSeam['SignedRequestStats'] -State $State)
        } else {
            $cs = Get-PimSignedRequestStoreCs
            if (-not $cs -or -not (Get-Command Set-PimSqlSetting -ErrorAction SilentlyContinue)) { return $false }
            $prev = Get-PimSqlSetting -ConnectionString $cs -Name 'SignedRequestStats'
            Set-PimSqlSetting -ConnectionString $cs -Name 'SignedRequestStats' -Value (Merge-PimSignedRequestStats -Previous $prev -State $State)
        }
        # counted once: the next pass of the same run adds only what it checks itself
        foreach ($k in @($State.counts.Keys)) { $State.counts[$k] = 0 }
        $State.reasons = @{}
        return $true
    } catch { Write-Warning "[signed-requests] the counts were not saved: $($_.Exception.Message)"; return $false }
}

function Get-PimSignedRequestHeartbeatValue {
    <# PURE. The heartbeat's SignedRequests field: { mode; checked; wouldRefuse; refused; sinceUtc } -- $null when off (the
       field is then left out, so an install that never switched it on sends exactly what it sent before). #>
    param([AllowNull()][object]$Setting, [AllowNull()][object]$Stats)
    $cfg = Get-PimSignedRequestConfig -Value $Setting
    if ($cfg.mode -in @('off', 'unreadable')) { return $null }
    $s = $Stats; if ($s -is [string]) { try { $s = $s | ConvertFrom-Json } catch { $s = $null } }
    if ($s -is [System.Collections.IDictionary]) { try { $s = $s | ConvertTo-Json -Depth 6 | ConvertFrom-Json } catch { $s = $null } }
    $t = $null; if ($s -and $s.PSObject.Properties['totals'] -and "$($s.mode)" -eq $cfg.mode) { $t = $s.totals }
    $n = { param($n) if ($t -and $t.PSObject.Properties[$n]) { [int]$t.$n } else { 0 } }
    return [pscustomobject][ordered]@{ mode = $cfg.mode; checked = (& $n 'checked'); wouldRefuse = (& $n 'wouldRefuse'); refused = (& $n 'refused')
                                       sinceUtc = $(if ($t) { ConvertTo-PimSignedRequestSinceText $s.sinceUtc } else { '' }) }
}
