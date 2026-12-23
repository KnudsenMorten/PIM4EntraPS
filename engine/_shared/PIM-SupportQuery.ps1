#Requires -Version 5.1
<#
  PIM-SupportQuery.ps1 -- PRIVATE-SUPPORT-READ-1 v4 (framework, owner 2026-12-09: "we could run sql queries in secure method for
  troubleshooting" / "design it as shared helper" / "choose best design, all use it"; owner decisions 15f4b90b + 48ae1150).
  PIM's OWN half of the support read path of a PRIVATE install (SQL public access off). The verifier, the journal, the caps and
  the result post are the SHARED helper (engine/_shared/vendor/support-query/SupportQuery.ps1, vendored byte for byte, never
  changed here). This file supplies only what point 10 leaves to the product:

    * the fixed names (job caj-pim-support-query, queue pim-support-query, identity id-pim-support-read, read schema
      pimsupportread, base schema pim) -- LITERALS, never read from a request, a setting or the environment;
    * the 15 dbo-owned views of pimsupportread (11 inline + 4 *_export; point 3 a-i) and the query pack that names them
      (engine/_shared/support-query/pim-support-query-pack.json, each query's viewSha256 computed at BUILD time). Metadata
      only (3d/3e): the views over JSON settings that can name people (run history, failing items, alert feed) project
      codes, scope, counts, result, timestamps and durations with OPENJSON ... WITH and never return the raw ValueJson;
    * the admin deploy of the read schema (the helper's journal SQL VERBATIM + the views + the reader user + its rights:
      SELECT on the views, EXECUTE on the journal procedure + the signed read-only state procedure, VIEW DEFINITION, DENY on
      PIM's base schemas) and its read-back -- run by the database job (step support-read), never by a runtime identity:
      in engine/_shared/PIM-SupportQueryDeploy.ps1, which the updater never loads (no security statement on the update path);
    * the job's wiring: ONE message from the queue (the message text IS the signed JSON { envelopeB64, signature, keyId },
      XML-unescaped only, never base64-decoded -- v4), the install's OWN stored state (install id, environment id, recorded
      consent level, the Support app id) read through the read identity, the helper run, the result posted with the job's
      managed-identity token (no install key, no SAS, no secret);
    * the registration of the read identity's object id with Invardia (PUT /api/support/pim-manager/query-identity, install
      key + install id, body { objectId }) by setup AND update (v3 point 13);
    * the converge of the queue, the identity and the event-triggered job (setup with grants; the updater reports a missing
      grant, never writes one).

  NOTHING here opens the network: no firewall rule, no public access, no private-endpoint change -- the read runs INSIDE the
  install, where the route already is (rule 11e). Every seam (-Http / -Arm / -Sql / -Grant ...) is a scriptblock; the PURE
  functions have none. PS 5.1 + 7 syntax (the job itself runs on 7: the helper needs 7.2). ASCII only.
#>
Set-StrictMode -Off

# ---- the fixed names (LITERALS) -------------------------------------------------------------------------------------------
function Get-PimSupportQueryNames {
    <# PURE. LITERAL. Every name of the support read path; the helper's own formats give the same (Test-PimSupportQuery Q1). #>
    return [ordered]@{
        product         = 'pim'                       # the envelope's product (Invardia's short code) and the helper's -Product
        routeProduct    = 'pim-manager'               # the catalogue id on Invardia's registration route
        jobName         = 'caj-pim-support-query'     # helper JobNameFormat caj-{product}-support-query
        queueName       = 'pim-support-query'         # framework point 1: <p>-support-query
        identityName    = 'id-pim-support-read'       # helper IdentityNameFormat; ALSO its database user name (the ledger records the login)
        readSchema      = 'pimsupportread'            # helper ReadSchemaFormat {product}supportread
        baseSchema      = 'pim'                       # PIM's base schema: the journal tables live here (DENY for the reader)
        stateProcedure  = 'pimsupport.usp_SupportState'   # the signed READ-ONLY state procedure (the Support app id + the support module's state)
        dbinitEnv       = 'PIM_DBINIT_SUPPORT_READ'    # the database job's setting that asks for the step (JSON { clientId })
        dbinitStep      = 'support-read'               # the database job's step id (class schema: never beside a run)
        registrationSetting = 'SupportQueryIdentity'   # pim.Settings: the last oid registered with Invardia (the updater's record)
        entryPath       = '/app/PIM4EntraPS/tools/pim-engine/support-query-job-entry.ps1'
        acaApiVersion   = '2025-01-01'                 # the first Container Apps jobs api that takes an identity on a scale rule
        jobTimeoutSec   = 900                          # ONE job serves inline (120 s) and export (15 min): the platform stops it at 15 min;
                                                       # an inline run is bounded by the helper's 30 s statement + 30 s journal timeouts
                                                       # and logged when it passes Get-PimSupportQueryInlineBudgetSec
    }
}
function Get-PimSupportQueryInlineBudgetSec { <# PURE. LITERAL. Framework point 1: an inline query's job time; the entry exits after it. #> return 120 }
function Get-PimSupportQueryRoleIds {
    <# PURE. Microsoft's built-in role definition ids (Learn: built-in roles, Storage / Containers). #>
    return [ordered]@{
        Sender    = 'c6a89b2d-59bc-44d0-9896-0f6e12d7b80a'   # Storage Queue Data Message Sender    -- the Invardia Support app, on THIS queue only
        Processor = '8a0f0c08-91a1-4084-bc3d-661d67233fed'   # Storage Queue Data Message Processor -- id-pim-support-read (read + delete the message)
        Reader    = '19e7f393-937e-4f77-808e-94535e297925'   # Storage Queue Data Reader            -- id-pim-support-read (KEDA counts the messages)
        AcrPull   = '7f951dda-4ed3-4680-a7ca-43fe172d538d'   # AcrPull                              -- id-pim-support-read (pulls its own image)
    }
}
function Get-PimSupportQueryHelperPath { <# The vendored helper (byte for byte; tests/Test-PimSupportQueryVendor.ps1). #> return (Join-Path $PSScriptRoot 'vendor/support-query/SupportQuery.ps1') }
$script:PimSupportQueryHere = $PSScriptRoot
function Get-PimSupportQueryPackPath {
    <# The query pack shipped INSIDE the image (its SHA-256 is a build-time literal in tools/pim-engine/support-query-job-entry.ps1). #>
    $h = if ($script:PimSupportQueryHere) { $script:PimSupportQueryHere } else { $PSScriptRoot }
    return (Join-Path $h 'support-query/pim-support-query-pack.json')
}
function Test-PimSupportQueryGuid { param([AllowNull()][AllowEmptyString()][string]$Value) return ("$Value".Trim() -match '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' -and "$Value".Trim() -ne '00000000-0000-0000-0000-000000000000') }
function Test-PimSupportQueryStorageAccountName { param([AllowEmptyString()][AllowNull()][string]$Name) return ("$Name" -cmatch '^[a-z0-9]{3,24}$') }

# ---- consent: PIM's recorded level -> the helper's level -------------------------------------------------------------------
function ConvertTo-PimSupportQueryConsent {
    <#
      PURE. The install's OWN recorded SUPPORT-ACCESS-1 level (Invardia's word as the updater recorded it: none | read |
      troubleshoot | setup) -> the helper's level (off | metadata | troubleshoot). read = metadata (framework v4 point 1: "the
      read (metadata) level"); troubleshoot and setup = troubleshoot; none = off; anything else (empty, unknown, not a string)
      = '' (not known: the helper refuses 'consent'). Never widens: an unknown word is never a level.
    #>
    param([AllowNull()]$Level)
    if ($null -eq $Level -or $Level -isnot [string]) { return '' }
    switch -CaseSensitive ("$Level".Trim().ToLowerInvariant()) {
        'none'         { return 'off' }
        'off'          { return 'off' }
        'read'         { return 'metadata' }
        'troubleshoot' { return 'troubleshoot' }
        'setup'        { return 'troubleshoot' }
        default        { return '' }
    }
}
function Get-PimSupportQueryRecordedConsent {
    <#
      PURE. The updater's record (pim.Settings 'SupportConsentState', written by the updater's consent step on every run: its
      'consent' is Invardia's level word) -> the helper's level. A record that is not readable, has no consent, or was written
      more than -MaxAgeHours ago (the updater stopped -- the level can no longer be trusted) = '' (not known -> refused).
    #>
    param([AllowNull()]$Record, [datetime]$NowUtc = [datetime]::UtcNow, [int]$MaxAgeHours = 48)
    $r = $Record
    if ($r -is [string]) { $t = "$r".Trim(); if (-not $t.StartsWith('{')) { return '' }; try { $r = $t | ConvertFrom-Json } catch { return '' } }
    if ($null -eq $r) { return '' }
    $c = $null; $at = $null
    if ($r -is [System.Collections.IDictionary]) { if ($r.Contains('consent')) { $c = $r['consent'] }; if ($r.Contains('atUtc')) { $at = $r['atUtc'] } }
    else { if ($r.PSObject.Properties['consent']) { $c = $r.consent }; if ($r.PSObject.Properties['atUtc']) { $at = $r.atUtc } }
    $when = $null
    if ($at -is [datetime]) { $when = $at.ToUniversalTime() }
    elseif ("$at" -match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$') { $o = [datetimeoffset]::MinValue; if ([datetimeoffset]::TryParse("$at", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$o)) { $when = $o.UtcDateTime } }
    if ($null -eq $when) { return '' }
    if (($NowUtc.ToUniversalTime() - $when).TotalHours -gt $MaxAgeHours) { return '' }
    return (ConvertTo-PimSupportQueryConsent "$c")
}

# ---- the views (point 3 a-i) ---------------------------------------------------------------------------------------------
function Get-PimSupportQuerySettingsAllowList {
    <#
      PURE. LITERAL. Point 3 c: the ONLY pim.Settings names v_SettingsSafe shows -- non-secret settings by NAME. Never ApiKeys,
      the raw licence, the install key, a mail sender / webhook / secret / key / token / password, personal lists (portal
      admins), RFA requests. InstallId, InvardiaEnvironmentId and SupportConsentState are here because the JOB reads its own
      install values and recorded level through this view (point 10: from the install's stored state, never the environment).
    #>
    return @('InstallId', 'InvardiaEnvironmentId', 'SupportConsentState', 'EnvironmentName', 'Scenario', 'FeatureGates', 'JobSchedule',
             'MailMode', 'AuditRetentionMonths', 'ConfigBackupRetentionDays', 'NamingConventions', 'InstallNames', 'ReleaseWave',
             'WakeQueue', 'CutoverState', 'TenantObjectCounts', 'WorkloadPrereqs')
}
function Get-PimSupportQueryDenySchemas {
    <# PURE. LITERAL. PIM's base schemas: the reader holds an explicit DENY there (point 3 a). pimsupport keeps EXECUTE (the state procedure). #>
    # the internal demo schema is not named here: no engine file may name it (Test-PimImpactCounters F5); the reader holds no
    # grant there and no pimsupportread view reads it, so it has no path to it either way
    return @('pim', 'platform', 'pimsupport', 'dbo')
}
function Get-PimSupportQueryViews {
    <#
      PURE. LITERAL. The 15 views of [pimsupportread] (owner decision 15f4b90b: PIM's view list), name -> its EXACT source text.
      Each text starts with its CREATE line (so sys.sql_modules stores exactly this text; the job's viewSha256 check compares
      it) and uses LF only. Every view: metadata only (no payload, no Before / After JSON, no names or UPNs -- principals as
      Entra object ids only), last-N in the view, the published copy (the newest COMPLETED access-map snapshot), no function
      or synonym (the hash covers the view's own text only). Settings only through the allow-list (v_SettingsSafe) or a fixed
      name; a long JSON value is cut at 60000 characters (ValueCut = 1) so one row always fits the inline cap. The run history
      (v_JobRunHistory + its export), the failing items (v_EngineItemFailures) and the alert feed (v_OpenAlerts) NEVER return
      ValueJson: they are projected with OPENJSON ... WITH to metadata columns only (job / code / scope / status / counts /
      timestamps / durations) -- no item key or label, no alert title / detail / recipients, no run log or detail text (3d/3e).
    #>
    $s = 'pimsupportread'
    $allow = (@(Get-PimSupportQuerySettingsAllowList) | ForEach-Object { "N'$_'" }) -join ', '
    $set = {
        param($name, $where)
        @"
CREATE OR ALTER VIEW [$s].[$name]
AS
SELECT s.Name, LEFT(s.ValueJson, 60000) AS ValueJson, CASE WHEN LEN(s.ValueJson) > 60000 THEN 1 ELSE 0 END AS ValueCut, s.UpdatedUtc
FROM [pim].[Settings] AS s
WHERE $where;
"@
    }
    # PRIVATE-SUPPORT-READ-1 3d/3e: the run history, the failing items and the alert feed are
    # PROJECTED to metadata columns (OPENJSON ... WITH: codes, scope, counts, result, timestamps, durations) -- never the raw
    # ValueJson, which carries item labels / keys, alert titles + texts + recipients and run logs naming users, UPNs, groups.
    # Every WITH column is nvarchar (a malformed old record never breaks the read); a value that is not a JSON array (or the
    # alert feed's object) reads as no rows.
    $runCols = "RunId nvarchar(64) N'`$.runId', JobName nvarchar(128) N'`$.name', JobType nvarchar(64) N'`$.type', JobScope nvarchar(128) N'`$.scope', Status nvarchar(20) N'`$.status', Ok nvarchar(8) N'`$.ok', Held nvarchar(8) N'`$.held', HeldCount nvarchar(12) N'`$.heldCount', Warning nvarchar(8) N'`$.warning', WarningKind nvarchar(64) N'`$.warningKind', StartedUtc nvarchar(40) N'`$.startedUtc', FinishedUtc nvarchar(40) N'`$.finishedUtc', DurationMs nvarchar(24) N'`$.durationMs', Version nvarchar(40) N'`$.version'"
    $runSel = 's.Name, j.RunId, j.JobName, j.JobType, j.JobScope, j.Status, j.Ok, j.Held, j.HeldCount, j.Warning, j.WarningKind, j.StartedUtc, j.FinishedUtc, j.DurationMs, j.Version, s.UpdatedUtc'
    $runFrom = @"
FROM [pim].[Settings] AS s
CROSS APPLY OPENJSON(CASE WHEN ISJSON(s.ValueJson) = 1 AND LEFT(LTRIM(s.ValueJson), 1) = N'[' THEN s.ValueJson ELSE N'[]' END)
  WITH ($runCols) AS j
WHERE s.Name = N'JobRunHistory' OR s.Name LIKE N'JobRunHistory.%'
"@
    $v = [ordered]@{}
    $v['v_JobRunHistory'] = @"
CREATE OR ALTER VIEW [$s].[v_JobRunHistory]
AS
SELECT TOP (200) $runSel
$runFrom
ORDER BY j.StartedUtc DESC;
"@
    # the scheduler state and the update facts are projected too -- their JSON (UpdateState's
    # setupFacts *Detail texts, an update-now 'by', ...) may name a person. Two levels of OPENJSON (key, sub key), the JSON type
    # and length always, a VALUE only for a fixed allow-list of metadata keys (status, kind, ring, version, outcome, times, ...)
    # -- never a detail / text / by / name. OUTER APPLY: every setting row appears once even with no entries (the job's export
    # gate reads Name + UpdatedUtc of the SchedulerLease rows).
    $metaKeys = (@('status', 'state', 'kind', 'ring', 'version', 'outcome', 'mode', 'result', 'ok', 'enabled', 'hold', 'phase', 'job', 'type', 'runid', 'seq',
                   'count', 'tsutc', 'startedutc', 'finishedutc', 'nextutc', 'lastutc', 'atutc', 'recordedutc', 'configuredutc', 'expiresutc', 'untilutc',
                   'sinceutc', 'checkedutc', 'digest') | ForEach-Object { "N'$_'" }) -join ', '
    $meta = {
        param($name, $where)
        @"
CREATE OR ALTER VIEW [$s].[$name]
AS
SELECT TOP (500) s.Name, a.[key] AS EntryKey, b.[key] AS SubKey, COALESCE(b.[type], a.[type]) AS ValueType,
  LEN(COALESCE(b.[value], a.[value])) AS ValueLength,
  CASE WHEN COALESCE(b.[type], a.[type]) IN (1, 2, 3) AND LOWER(COALESCE(b.[key], a.[key])) IN ($metaKeys) THEN LEFT(COALESCE(b.[value], a.[value]), 64) END AS MetaValue,
  s.UpdatedUtc
FROM [pim].[Settings] AS s
OUTER APPLY OPENJSON(CASE WHEN ISJSON(s.ValueJson) = 1 THEN s.ValueJson ELSE N'{}' END) AS a
OUTER APPLY OPENJSON(CASE WHEN a.[type] IN (4, 5) THEN a.[value] ELSE N'{}' END) AS b
WHERE $where
ORDER BY s.Name, a.[key], b.[key];
"@
    }
    $v['v_SchedulerState'] = & $meta 'v_SchedulerState' "s.Name IN (N'SchedulerState', N'SchedulerTriggers', N'SchedulerLease') OR s.Name LIKE N'SchedulerState.%' OR s.Name LIKE N'SchedulerTriggers.%' OR s.Name LIKE N'SchedulerLease.%'"
    $v['v_EngineItemFailures'] = @"
CREATE OR ALTER VIEW [$s].[v_EngineItemFailures]
AS
SELECT TOP (200) f.Scope, f.Entity, f.Op, f.Code, f.Severity, f.Retryable, f.FirstSeenUtc, f.LastSeenUtc, f.Occurrences, s.UpdatedUtc
FROM [pim].[Settings] AS s
CROSS APPLY OPENJSON(CASE WHEN ISJSON(s.ValueJson) = 1 AND LEFT(LTRIM(s.ValueJson), 1) = N'[' THEN s.ValueJson ELSE N'[]' END)
  WITH (Scope nvarchar(128) N'`$.scope', Entity nvarchar(64) N'`$.entity', Op nvarchar(20) N'`$.op', Code nvarchar(64) N'`$.code', Severity nvarchar(20) N'`$.severity', Retryable nvarchar(8) N'`$.retryable', FirstSeenUtc nvarchar(40) N'`$.firstSeenUtc', LastSeenUtc nvarchar(40) N'`$.lastSeenUtc', Occurrences nvarchar(12) N'`$.count') AS f
WHERE s.Name = N'EngineItemFailures'
ORDER BY f.LastSeenUtc DESC;
"@
    $v['v_OpenAlerts'] = @"
CREATE OR ALTER VIEW [$s].[v_OpenAlerts]
AS
SELECT TOP (200) a.AlertId, a.Ts, a.AlertEvent, a.SendState, a.Sent, a.Fired, a.WhatIf, s.UpdatedUtc
FROM [pim].[Settings] AS s
CROSS APPLY OPENJSON(CASE WHEN ISJSON(s.ValueJson) = 1 AND LEFT(LTRIM(s.ValueJson), 1) = N'{' THEN s.ValueJson ELSE N'{}' END, N'`$.alerts')
  WITH (AlertId nvarchar(64) N'`$.id', Ts nvarchar(40) N'`$.ts', AlertEvent nvarchar(64) N'`$.event', SendState nvarchar(20) N'`$.sendState', Sent nvarchar(12) N'`$.sent', Fired nvarchar(8) N'`$.fired', WhatIf nvarchar(8) N'`$.whatIf') AS a
WHERE s.Name = N'AlertFeed'
ORDER BY a.Ts DESC;
"@
    $v['v_SettingsSafe'] = & $set 'v_SettingsSafe' "s.Name IN ($allow)"
    $v['v_PendingSummary'] = @"
CREATE OR ALTER VIEW [$s].[v_PendingSummary]
AS
SELECT N'queue' AS Section, q.Entity, q.Op, q.Kind, q.Status, COUNT_BIG(*) AS Items, MIN(q.EnqueuedUtc) AS OldestUtc, MAX(q.EnqueuedUtc) AS NewestUtc,
  CAST(NULL AS nvarchar(64)) AS CommitId, CAST(NULL AS nvarchar(40)) AS ChangeSource
FROM [pim].[ChangeQueue] AS q
GROUP BY q.Entity, q.Op, q.Kind, q.Status
UNION ALL
SELECT N'journal' AS Section, j.Entity, j.Op, CAST(NULL AS nvarchar(20)) AS Kind, CAST(NULL AS nvarchar(20)) AS Status, CAST(1 AS bigint) AS Items,
  j.CommittedUtc AS OldestUtc, j.CommittedUtc AS NewestUtc, j.CommitId, j.Source AS ChangeSource
FROM (SELECT TOP (50) c.Entity, c.Op, c.CommittedUtc, c.CommitId, c.Source FROM [pim].[CommitJournal] AS c ORDER BY c.Id DESC) AS j;
"@
    $v['v_SchemaVersion'] = @"
CREATE OR ALTER VIEW [$s].[v_SchemaVersion]
AS
SELECT sc.name AS SchemaName, t.name AS TableName, t.create_date AS CreatedUtc, t.modify_date AS ModifiedUtc,
  (SELECT COUNT_BIG(*) FROM sys.columns AS c WHERE c.object_id = t.object_id) AS ColumnCount
FROM sys.tables AS t
JOIN sys.schemas AS sc ON sc.schema_id = t.schema_id
WHERE sc.name IN (N'pim', N'platform', N'pimsupport');
"@
    $v['v_UpdateFacts'] = & $meta 'v_UpdateFacts' "s.Name IN (N'UpdateState', N'CustomerTrustState', N'ImageReleaseRecord')"
    $v['v_AccessMapCounts'] = @"
CREATE OR ALTER VIEW [$s].[v_AccessMapCounts]
AS
SELECT sn.SnapshotId, sn.CompletedUtc, r.Kind, r.PrincipalKind, r.State, r.Managed, COUNT_BIG(*) AS Items
FROM [pim].[ActiveAssignmentSnapshots] AS sn
JOIN [pim].[ActiveAssignmentRows] AS r ON r.SnapshotId = sn.SnapshotId
WHERE sn.SnapshotId = (SELECT MAX(x.SnapshotId) FROM [pim].[ActiveAssignmentSnapshots] AS x WHERE x.CompletedUtc IS NOT NULL)
GROUP BY sn.SnapshotId, sn.CompletedUtc, r.Kind, r.PrincipalKind, r.State, r.Managed;
"@
    $v['v_DefinitionCounts'] = @"
CREATE OR ALTER VIEW [$s].[v_DefinitionCounts]
AS
SELECT r.Entity, COUNT_BIG(*) AS Items, MAX(r.UpdatedUtc) AS LastUpdatedUtc
FROM [pim].[Rows] AS r
GROUP BY r.Entity;
"@
    $v['v_AuditRecent'] = @"
CREATE OR ALTER VIEW [$s].[v_AuditRecent]
AS
SELECT TOP (200) a.Id, a.Ts, a.RunId, a.CorrelationId, a.ActorSource, a.Action, a.Result, a.WhatIf
FROM [pim].[AuditEvents] AS a
ORDER BY a.Id DESC;
"@
    # ---- the four *_export views (point 3 i): the same column rules, only the row limit differs
    $v['v_AccessMapRows_export'] = @"
CREATE OR ALTER VIEW [$s].[v_AccessMapRows_export]
AS
SELECT r.SnapshotId, r.Seq, r.Kind, r.PrincipalId, r.PrincipalKind, r.GroupId, r.Role, r.Scope, r.StartUtc, r.EndUtc, r.Managed, r.OwnKind, r.State
FROM [pim].[ActiveAssignmentRows] AS r
WHERE r.SnapshotId = (SELECT MAX(x.SnapshotId) FROM [pim].[ActiveAssignmentSnapshots] AS x WHERE x.CompletedUtc IS NOT NULL);
"@
    $v['v_Audit_export'] = @"
CREATE OR ALTER VIEW [$s].[v_Audit_export]
AS
SELECT a.Id, a.Ts, a.RunId, a.CorrelationId, a.ActorSource, a.Action, a.Result, a.WhatIf
FROM [pim].[AuditEvents] AS a;
"@
    $v['v_JobRunHistory_export'] = @"
CREATE OR ALTER VIEW [$s].[v_JobRunHistory_export]
AS
SELECT $runSel
$runFrom;
"@
    $v['v_ChangeQueue_export'] = @"
CREATE OR ALTER VIEW [$s].[v_ChangeQueue_export]
AS
SELECT q.Id, q.Entity, q.Op, q.Kind, q.Origin, q.Status, q.EnqueuedUtc, q.CommittedUtc
FROM [pim].[ChangeQueue] AS q;
"@
    $out = [ordered]@{}
    foreach ($k in $v.Keys) { $out[$k] = ("$($v[$k])".Replace("`r`n", "`n")).TrimEnd("`n") + "`n" }
    return $out
}

# ---- the admin deploy: engine/_shared/PIM-SupportQueryDeploy.ps1 (the database job only -- the update path carries no security
# statement, Test-PimSqlAccess L2)
function ConvertTo-PimSupportQueryDbInitAsk {
    <# PURE. The database job's setting PIM_DBINIT_SUPPORT_READ (JSON { clientId }) -> @{ asked; ok; clientId; reason }. #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    $t = "$Value".Trim()
    if (-not $t) { return [pscustomobject]@{ asked = $false; ok = $true; clientId = ''; reason = '' } }
    $o = $null; try { $o = $t | ConvertFrom-Json } catch { $o = $null }
    $cid = if ($o -and $o.PSObject.Properties['clientId']) { "$($o.clientId)".Trim() } else { '' }
    if (-not (Test-PimSupportQueryGuid $cid)) { return [pscustomobject]@{ asked = $true; ok = $false; clientId = ''; reason = "$((Get-PimSupportQueryNames).dbinitEnv) carries no client id of the read identity" } }
    return [pscustomobject]@{ asked = $true; ok = $true; clientId = $cid.ToLowerInvariant(); reason = '' }
}

# ---- the job (inside the install) ---------------------------------------------------------------------------------------
function ConvertFrom-PimSupportQueryQueueXml {
    <#
      PURE. The queue service's GET messages answer -> @(@{ id; popReceipt; text; insertionTime; dequeueCount }). v4 WIRE FORMAT:
      the MessageText IS the signed JSON { envelopeB64, signature, keyId }; the only decoding is the XML escaping the REST API
      adds (HtmlDecode). NEVER a base64 layer: a base64-encoded text stays base64 and the helper refuses it ('keyId').
    #>
    param([AllowEmptyString()][string]$Xml)
    $res = New-Object System.Collections.Generic.List[object]
    foreach ($m in [regex]::Matches("$Xml", '(?s)<QueueMessage>(.*?)</QueueMessage>')) {
        $b = $m.Groups[1].Value
        $g = { param($tag) $mm = [regex]::Match($b, "(?s)<$tag>([^<]*)</$tag>"); if ($mm.Success) { [System.Net.WebUtility]::HtmlDecode($mm.Groups[1].Value) } else { '' } }
        $dc = 0; [void][int]::TryParse((& $g 'DequeueCount'), [ref]$dc)
        $res.Add([pscustomobject]@{ id = (& $g 'MessageId'); popReceipt = (& $g 'PopReceipt'); text = (& $g 'MessageText'); insertionTime = (& $g 'InsertionTime'); dequeueCount = $dc })
    }
    return @($res.ToArray())
}
function Receive-PimSupportQueryMessage {
    <#
      Takes ONE message from the install's queue pim-support-query and DELETES it at once (one request = one execution; a
      message left behind would start another). -Http { param($method, $uri, $headers, $body) -> @{ Status; Body } } and -Token
      { -> storage bearer } are seams (the read identity's own token: Storage Queue Data Message Processor on THIS queue only).
      Returns @{ found; text; id; deleted } ($found false = another execution took it). Throws when the queue cannot be read.
    #>
    param([Parameter(Mandatory)][string]$StorageAccount, [Parameter(Mandatory)][scriptblock]$Http, [Parameter(Mandatory)][scriptblock]$Token)
    if (-not (Test-PimSupportQueryStorageAccountName $StorageAccount)) { throw "support query: '$StorageAccount' is not a storage account name" }
    $base = "https://$StorageAccount.queue.core.windows.net/$((Get-PimSupportQueryNames).queueName)/messages"
    $h = @{ Authorization = "Bearer $("$(& $Token)".Trim())"; 'x-ms-version' = '2021-08-06' }
    # visibilitytimeout 960 s: longer than the job's 15 min, so no second execution sees it before the delete
    $r = & $Http 'GET' "$base`?numofmessages=1&visibilitytimeout=960" $h $null
    if ([int]$r.Status -ge 300) { throw "support query queue: HTTP $($r.Status)" }
    $m = @(ConvertFrom-PimSupportQueryQueueXml -Xml "$($r.Body)") | Where-Object { "$($_.id)".Trim() } | Select-Object -First 1
    if (-not $m) { return [pscustomobject]@{ found = $false; text = ''; id = ''; deleted = $false } }
    $del = $false
    try {
        $d = & $Http 'DELETE' "$base/$([uri]::EscapeDataString("$($m.id)"))?popreceipt=$([uri]::EscapeDataString("$($m.popReceipt)"))" $h $null
        $del = ([int]$d.Status -lt 300 -or [int]$d.Status -eq 404)
    } catch { $del = $false }
    return [pscustomobject]@{ found = $true; text = "$($m.text)"; id = "$($m.id)"; deleted = $del }
}
function Get-PimSupportQueryInstallState {
    <#
      PURE. The install's OWN stored state, as the read identity read it: -SettingsRows (v_SettingsSafe rows: Name, ValueJson)
      and -SupportState (the ONE JSON scalar of [pimsupport].[usp_SupportState]). -> @{ installId; environmentId; consent
      (the helper's level); appId (the Support app = the result post's audience); problems }. Nothing here comes from the
      request, the environment or the job-start override.
    #>
    param([AllowNull()][object[]]$SettingsRows, [AllowNull()]$SupportState, [datetime]$NowUtc = [datetime]::UtcNow)
    $o = [ordered]@{ installId = ''; environmentId = ''; consent = ''; appId = ''; problems = @() }
    $p = New-Object System.Collections.Generic.List[string]
    $val = @{}
    foreach ($r in @($SettingsRows | Where-Object { $null -ne $_ })) {
        $nm = if ($r -is [System.Collections.IDictionary]) { "$($r['Name'])" } else { "$($r.Name)" }
        $vj = if ($r -is [System.Collections.IDictionary]) { $r['ValueJson'] } else { $r.ValueJson }
        $val[$nm] = $vj
    }
    $str = { param($raw) $t = "$raw".Trim(); if ($t.StartsWith('"')) { try { $t = "$($t | ConvertFrom-Json)" } catch { } }; $t.Trim().ToLowerInvariant() }
    $iid = & $str $val['InstallId']; if (Test-PimSupportQueryGuid $iid) { $o.installId = $iid } else { $p.Add('the install id is not recorded') }
    $eid = & $str $val['InvardiaEnvironmentId']; if (Test-PimSupportQueryGuid $eid) { $o.environmentId = $eid } else { $p.Add('the Invardia environment id is not recorded') }
    # The level comes from the signed state procedure's 'consented' ([pimsupport].[Consent], written only by the owner-level support
    # step) -- never from pim.Settings SupportConsentState, which the runtime identities can write (Invardia ruling 2026-12-23).
    # Not readable / no such word = '' (not known: the helper refuses 'consent').
    $st = "$SupportState".Trim()
    $sj = $null
    if ($st.StartsWith('{')) { try { $sj = $st | ConvertFrom-Json } catch { $sj = $null } }
    if ($sj -and $sj.PSObject.Properties['consented'] -and $sj.consented -is [string] -and "$($sj.consented)".Trim().ToLowerInvariant() -cin @('none', 'read', 'troubleshoot', 'setup')) {
        $o.consent = ConvertTo-PimSupportQueryConsent "$($sj.consented)"
    }
    if (-not $o.consent) { $p.Add('the recorded support level is not known') }
    if ($sj -and $sj.PSObject.Properties['appId'] -and (Test-PimSupportQueryGuid "$($sj.appId)")) { $o.appId = "$($sj.appId)".Trim().ToLowerInvariant() }
    if (-not $o.appId) { $p.Add('the Support app id is not recorded (the result cannot be posted)') }
    $o.problems = @($p.ToArray())
    return [pscustomobject]$o
}
function Get-PimSupportQueryExportState {
    <#
      PURE. Export gates (point 4 b), from what the read identity sees -- $null = NOT KNOWN (the helper then refuses 'busy'):
        dataWrite      an engine run holds the scheduler lease (a SchedulerLease* row of v_SchedulerState written in the
                       last -LeaseMinutes) -> $true; rows read and none fresh -> $false; not read -> $null
        exportRunning  the customer-facing audit view shows an export 'claim' in the last 15 min without its 'final' -> $true
    #>
    param([AllowNull()][object[]]$SchedulerRows, [AllowNull()][object[]]$AuditRows, [datetime]$NowUtc = [datetime]::UtcNow, [int]$LeaseMinutes = 15)
    $now = $NowUtc.ToUniversalTime()
    $dw = $null
    if ($null -ne $SchedulerRows) {
        $dw = $false
        foreach ($r in @($SchedulerRows | Where-Object { $null -ne $_ })) {
            if ("$($r.Name)" -notlike 'SchedulerLease*') { continue }
            $u = $r.UpdatedUtc; if ($u -isnot [datetime]) { $dw = $null; break }
            if (($now - ([datetime]::SpecifyKind($u, [DateTimeKind]::Utc))).TotalMinutes -le $LeaseMinutes) { $dw = $true }
        }
    }
    $ex = $null
    if ($null -ne $AuditRows) {
        $ex = $false
        $claims = @{}; $finals = @{}
        foreach ($a in @($AuditRows | Where-Object { $null -ne $_ })) {
            $rid = "$($a.RequestId)"
            if ("$($a.Phase)" -eq 'final') { $finals[$rid] = $true }
            elseif ("$($a.Phase)" -eq 'claim' -and $a.AtUtc -is [datetime] -and ($now - ([datetime]::SpecifyKind($a.AtUtc, [DateTimeKind]::Utc))).TotalMinutes -le 15) { $claims[$rid] = $true }
        }
        foreach ($k in $claims.Keys) { if (-not $finals.ContainsKey($k)) { $ex = $true } }
    }
    return [pscustomobject]@{ dataWrite = $dw; exportRunning = $ex }
}
# ---- the HARD 120 s inline budget (framework point 1) ---------------------------------------------
function Get-PimSupportQueryRequestHint {
    <#
      PURE (needs the helper's ConvertFrom-SupportQueryBase64). UNTRUSTED: READS -- never verifies -- the message's envelope:
      its requestId (a GUID) and whether its query is an EXPORT query of the pack -> @{ requestId; mode 'inline' | 'export' }.
      Used ONLY to pick the watchdog's budget and to address a 'timeout' refusal: the helper verifies everything, and
      Invardia accepts a post only for a request naming this install. Anything unreadable = 'inline' (the SHORTER budget, never the longer).
    #>
    param([AllowNull()][AllowEmptyString()][string]$Text, [AllowNull()]$Pack)
    $o = [ordered]@{ requestId = ''; mode = 'inline' }
    try {
        $m = "$Text" | ConvertFrom-Json -ErrorAction Stop
        $b = ConvertFrom-SupportQueryBase64 "$($m.envelopeB64)"
        if ($b) {
            $e = [System.Text.Encoding]::UTF8.GetString($b) | ConvertFrom-Json -ErrorAction Stop
            $g = [guid]::Empty; if ($e.requestId -is [string] -and [guid]::TryParseExact($e.requestId, 'D', [ref]$g)) { $o.requestId = $g.ToString('D') }
            if ($Pack) { foreach ($q in @($Pack['queries'])) { if ($q -and [string]$q['name'] -ceq "$($e.query)" -and $q['export'] -eq $true) { $o.mode = 'export' } } }
        }
    } catch { }
    return [pscustomobject]$o
}
function Test-PimSupportQueryInlineOverBudget {
    <# PURE. An INLINE (or not-known) run past its budget -> $true: its result is never posted, the refusal 'timeout' is. An export keeps the platform's 900 s. #>
    param([AllowNull()][AllowEmptyString()][string]$Mode, [double]$ElapsedSec, [int]$BudgetSec = (Get-PimSupportQueryInlineBudgetSec))
    return ("$Mode" -cne 'export' -and $ElapsedSec -gt $BudgetSec)
}
function Get-PimSupportQueryWatchMarker {
    <# PURE. The ONE line the job prints for the entry's watchdog (parent process): mode, requestId, the post audience (the Support app id -- not a secret). #>
    param([string]$Mode, [string]$RequestId, [string]$Audience)
    return ("PIMSQ-WATCH mode={0} request={1} audience={2}" -f $(if ("$Mode" -ceq 'export') { 'export' } else { 'inline' }), "$RequestId", "$Audience")
}
function Get-PimSupportQueryChildBudgetSec { <# PURE. LITERAL. The CHILD refuses an inline run at 110 s on the PARENT's clock, so the parent's stop at 120 s never lands mid-post. #> return 110 }
function Get-PimSupportQueryPostingMarker {
    <# PURE. The line the child prints RIGHT BEFORE it posts an outcome -- once the parent has seen it, the parent never posts a second outcome for that request. #>
    param([string]$RequestId)
    return ("PIMSQ-POSTING request={0}" -f "$RequestId")
}
function Test-PimSupportQueryPostingMarker {
    <# PURE. Is this log line the child's posting marker? #>
    param([AllowNull()][AllowEmptyString()][string]$Line)
    return [bool]([regex]::IsMatch("$Line", 'PIMSQ-POSTING request=([0-9a-fA-F-]{36})?\s*$'))
}
function Get-PimSupportQueryWatchdogAction {
    <#
      PURE. What the PARENT does when it stops an inline run at its budget.
        posting seen            -> 'none'  (the child had started posting: never a second outcome)
        a requestId known       -> 'post'  (post the refusal 'timeout'; the audience from the marker, else read by the parent)
        nothing known           -> 'none'  (no request was taken: nothing to answer)
    #>
    param([AllowNull()]$Mark, [bool]$PostingSeen = $false)
    if ($PostingSeen) { return 'none' }
    if ($Mark -and "$($Mark.requestId)".Trim()) { return 'post' }
    return 'none'
}
function Get-PimSupportQueryParentStartUtc {
    <# PURE. The parent's start time handed to the child (PIM_SQ_PARENT_START_UTC, round-trip UTC) -- $null when it
       is missing, unreadable, in the future or older than 20 min (the child then keeps its own clock). #>
    param([AllowNull()][AllowEmptyString()][string]$Value, [datetime]$NowUtc = [datetime]::UtcNow)
    $o = [datetimeoffset]::MinValue
    if (-not "$Value".Trim() -or -not [datetimeoffset]::TryParse("$Value".Trim(), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$o)) { return $null }
    $t = $o.UtcDateTime; $n = $NowUtc.ToUniversalTime()
    if ($t -gt $n.AddSeconds(5) -or ($n - $t).TotalMinutes -gt 20) { return $null }
    return $t
}
function ConvertFrom-PimSupportQueryWatchMarker {
    <# PURE. A log line -> @{ mode; requestId; audience } or $null when it is not the marker (strict: GUIDs only). #>
    param([AllowNull()][AllowEmptyString()][string]$Line)
    $m = [regex]::Match("$Line", 'PIMSQ-WATCH mode=(inline|export) request=([0-9a-fA-F-]{36})? audience=([0-9a-fA-F-]{36})?\s*$')
    if (-not $m.Success) { return $null }
    return [pscustomobject]@{ mode = $m.Groups[1].Value; requestId = $m.Groups[2].Value; audience = $m.Groups[3].Value }
}
function Invoke-PimSupportQueryJob {
    <#
      The job's whole run (tools/pim-engine/support-query-job-entry.ps1 wires the real seams). Needs the helper loaded.
        1 ONE message from pim-support-query, deleted at once (Receive-PimSupportQueryMessage); none = exit 0;
        2 a SQL session AS the read identity (-OpenSql -> the helper's seam: New-SupportQuerySqlSession);
        3 the install's OWN stored state through that session (v_SettingsSafe: install id, environment id, the recorded level;
          [pimsupport].[usp_SupportState]: the Support app id) -- never the request, the environment or an override;
        4 the export gates (v_SchedulerState lease rows, the customer audit view) -- unread = $null = busy;
        5 Invoke-SupportQueryRequest with the message text AS IS (no base64 decode), the pack + its build-time SHA-256;
        6 the result / refusal posted with the job's managed-identity token for the Support app (-Post: Send-SupportQueryOutcome).
      The run never logs a row, a token or the request; only the requestId, the outcome code and the trusted flag.
      Returns @{ exitCode; outcome; refused; trusted; posted; lines }.
    #>
    param([Parameter(Mandatory)][string]$StorageAccount, [Parameter(Mandatory)][scriptblock]$Http, [Parameter(Mandatory)][scriptblock]$StorageToken,
          [Parameter(Mandatory)][scriptblock]$OpenSql, [Parameter(Mandatory)][scriptblock]$Post,
          [Parameter(Mandatory)][string]$PackPath, [Parameter(Mandatory)][string]$PackSha256,
          [datetime]$NowUtc = [datetime]::UtcNow, [AllowNull()][AllowEmptyString()][string]$JobExecution = $env:CONTAINER_APP_JOB_EXECUTION_NAME,
          [System.Collections.IDictionary]$Limits, [scriptblock]$Say, [scriptblock]$Elapsed, [int]$InlineBudgetSec = (Get-PimSupportQueryInlineBudgetSec))
    if (-not $Say) { $Say = { param($m) Write-Host $m } }
    # the inline budget's clock (seam -Elapsed { -> seconds }): from the start of this run
    # a PLAIN scriptblock (Test-PimHybridWorker L19: no .GetNewClosure() in engine code): it is invoked only inside this
    # function, so it reads $sw through the normal scope chain
    if (-not $Elapsed) { $sw = [System.Diagnostics.Stopwatch]::StartNew(); $Elapsed = { $sw.Elapsed.TotalSeconds } }
    $n = Get-PimSupportQueryNames
    $res = [ordered]@{ exitCode = 0; outcome = 'none'; refused = $null; trusted = $false; posted = 0; lines = @() }
    $lines = New-Object System.Collections.Generic.List[string]
    $log = { param($m) $lines.Add($m); & $Say $m }
    $msg = $null
    try { $msg = Receive-PimSupportQueryMessage -StorageAccount $StorageAccount -Http $Http -Token $StorageToken }
    catch { & $log "support query: the queue could not be read -- $((("$($_.Exception.Message)") -split "`n")[0])"; $res.exitCode = 1; $res.lines = @($lines.ToArray()); return [pscustomobject]$res }
    if (-not $msg.found) { & $log 'support query: no message on the queue (another execution took it) -- nothing run'; $res.lines = @($lines.ToArray()); return [pscustomobject]$res }
    & $log "support query: message $($msg.id) taken$(if (-not $msg.deleted) { ' (NOT deleted -- it may start one more execution, which the journal nonce refuses)' })"
    # the watchdog learns the request AT ONCE (the audience follows after the state read) -- a stop before the
    # state read can still be answered with 'timeout'
    $packHint = $null; try { $packHint = ConvertFrom-SupportQueryJsonBytes -Bytes ([System.IO.File]::ReadAllBytes($PackPath)) } catch { $packHint = $null }
    $hint = Get-PimSupportQueryRequestHint -Text "$($msg.text)" -Pack $packHint
    & $Say (Get-PimSupportQueryWatchMarker -Mode $hint.mode -RequestId $hint.requestId -Audience '')
    $sql = $null
    try {
        try { $sql = & $OpenSql } catch { $sql = $null; & $log "support query: no SQL session as $($n.identityName) ($((("$($_.Exception.Message)") -split "`n")[0]))" }
        $state = $null; $sched = $null; $audit = $null
        if ($sql) {
            $rd = { param($kind, $text) $x = & $sql @{ Op = 'Rows'; Kind = $kind; Text = $text; Parameters = @(); TimeoutSeconds = 30 }; return , @($x | Where-Object { $null -ne $_ }) }
            $setRows = $null; $ss = $null
            $names = (@('InstallId', 'InvardiaEnvironmentId', 'SupportConsentState') | ForEach-Object { "N'$_'" }) -join ', '
            try { $setRows = & $rd 'InstallState' "SELECT Name, ValueJson FROM [$($n.readSchema)].[v_SettingsSafe] WHERE Name IN ($names);" } catch { $setRows = $null }
            try { $ssr = & $rd 'SupportState' "EXEC [pimsupport].[usp_SupportState];"; if (@($ssr).Count) { $f = $ssr[0]; $ss = "$(@($f.PSObject.Properties)[0].Value)" } } catch { $ss = $null }
            $state = Get-PimSupportQueryInstallState -SettingsRows $setRows -SupportState $ss -NowUtc $NowUtc
            try { $sched = & $rd 'SchedulerState' "SELECT Name, UpdatedUtc FROM [$($n.readSchema)].[v_SchedulerState];" } catch { $sched = $null }
            try { $audit = & $rd 'AuditVisible' "SELECT TOP (200) RequestId, Phase, AtUtc FROM [$($n.readSchema)].[SupportQueryAuditVisible] ORDER BY AuditId DESC;" } catch { $audit = $null }
        }
        if (-not $state) { $state = [pscustomobject]@{ installId = ''; environmentId = ''; consent = ''; appId = ''; problems = @('no SQL session') } }
        foreach ($pp in @($state.problems)) { & $log "support query: $pp" }
        # the watchdog's marker (the entry's parent process stops an inline run at the budget and posts 'timeout'): read, never
        # trusted -- it only picks the budget and the refusal's address
        & $Say (Get-PimSupportQueryWatchMarker -Mode $hint.mode -RequestId $hint.requestId -Audience "$($state.appId)")
        $gate = Get-PimSupportQueryExportState -SchedulerRows $sched -AuditRows $audit -NowUtc $NowUtc
        $install = [ordered]@{ product = $n.product; environmentId = $state.environmentId; installId = $state.installId; jobName = $n.jobName; baseSchema = $n.baseSchema; readerPrincipal = $n.identityName }
        $seam = if ($sql) { $sql } else { { param($op) throw 'support-query: no SQL session as the read identity' } }
        $args0 = @{ Request = "$($msg.text)"; Install = $install; PackPath = $PackPath; PackSha256 = $PackSha256; ConsentLevel = "$($state.consent)"; Sql = $seam
                    DataWriteInProgress = $gate.dataWrite; ExportInProgress = $gate.exportRunning; InBusinessHours = $false
                    Now = [DateTimeOffset]::new($NowUtc.ToUniversalTime()); JobExecution = $JobExecution }
        if ($Limits) { $args0['Limits'] = $Limits }
        $out = Invoke-SupportQueryRequest @args0
        # HARD inline budget (framework point 1: 120 s): an inline result ready only after the budget is NEVER posted -- the
        # refusal 'timeout' is (no partial result; trusted as the run's own nonce claim was)
        $took = [double](& $Elapsed)
        if (-not $out.Refused -and "$($out.Mode)" -ceq 'inline' -and (Test-PimSupportQueryInlineOverBudget -Mode 'inline' -ElapsedSec $took -BudgetSec $InlineBudgetSec)) {
            & $log ("support query: the inline run took {0} s (budget {1} s) -- its result is NOT posted, the refusal 'timeout' is" -f [int]$took, $InlineBudgetSec)
            $out = New-SupportQueryRefusedOutcome -RequestId $out.RequestId -Code 'timeout' -Reason 'the inline job time elapsed - no partial result' -Trusted ([bool]$out.Trusted)
        }
        $res.outcome = $(if ($out.Refused) { 'refused' } else { "$($out.Mode)" }); $res.refused = $out.Refused; $res.trusted = [bool]$out.Trusted
        & $log ("support query: request {0} -> {1} (trusted {2})" -f $(if ($out.RequestId) { $out.RequestId } else { '(no readable id)' }), $(if ($out.Refused) { "refused '$($out.Refused)'" } else { "$($out.Mode) result" }), [bool]$out.Trusted)
        if (-not $state.appId) { & $log 'support query: NOT posted -- the Support app id (the token audience) is not recorded'; $res.exitCode = 1 }
        else {
            # the posting marker goes out RIGHT BEFORE the post -- the parent then never posts a second outcome
            & $Say (Get-PimSupportQueryPostingMarker -RequestId "$($out.RequestId)")
            try { $res.posted = [int](& $Post $out $state.appId); & $log "support query: posted ($($res.posted) call(s))" }
            catch { & $log "support query: the post failed -- $((("$($_.Exception.Message)") -split "`n")[0])"; $res.exitCode = 1 }
        }
    } finally {
        if ($sql) { try { [void](& $sql @{ Op = 'Close' }) } catch { } }
    }
    $res.lines = @($lines.ToArray())
    return [pscustomobject]$res
}

# ---- the registration of the read identity's oid with Invardia (v3 point 13) ---------------------------------------------
function Register-PimSupportQueryIdentity {
    <#
      PUT <base>/api/support/pim-manager/query-identity, headers X-Invardia-Install-Key + X-Invardia-Install-Id, body
      { "objectId": "<oid of id-pim-support-read>" } -- the ONLY object id ever sent is the one -ObjectId names (setup / the
      updater read it from the identity itself over ARM). One oid per environment + product + install; only this install
      replaces it (a re-made identity, IDENTITY-MOVE-1). -Http { param($method, $uri, $headers, $bodyJson) -> @{ status; body } }.
      Never throws. Returns @{ ok; registered; replaced; status; reason }.
    #>
    param([AllowEmptyString()][string]$BaseUrl, [AllowEmptyString()][string]$InstallKey, [AllowEmptyString()][string]$InstallId,
          [AllowEmptyString()][string]$ObjectId, [Parameter(Mandatory)][scriptblock]$Http)
    $o = [ordered]@{ ok = $false; registered = $false; replaced = $false; status = 0; reason = '' }
    $b = "$BaseUrl".Trim().TrimEnd('/'); if (-not $b) { $b = 'https://invardia.com' }
    if ($b -notmatch '^https://[A-Za-z0-9.-]+(:\d{1,5})?$') { $o.reason = 'the Invardia base URL is not https://<host>'; return [pscustomobject]$o }
    if (-not "$InstallKey".Trim()) { $o.reason = 'no install key on this install'; return [pscustomobject]$o }
    if (-not (Test-PimSupportQueryGuid $InstallId)) { $o.reason = 'the install id is not recorded'; return [pscustomobject]$o }
    if (-not (Test-PimSupportQueryGuid $ObjectId)) { $o.reason = 'the read identity''s object id was not read'; return [pscustomobject]$o }
    $uri = "$b/api/support/$((Get-PimSupportQueryNames).routeProduct)/query-identity"
    $h = @{ 'X-Invardia-Install-Key' = "$InstallKey".Trim(); 'X-Invardia-Install-Id' = "$InstallId".Trim().ToLowerInvariant() }
    $body = '{"objectId":"' + "$ObjectId".Trim().ToLowerInvariant() + '"}'
    try {
        $r = & $Http 'PUT' $uri $h $body
        $o.status = [int]$r.status
        if ($o.status -eq 200) {
            $rb = $r.body; if ($rb -is [string] -and "$rb".Trim().StartsWith('{')) { try { $rb = "$rb" | ConvertFrom-Json } catch { $rb = $null } }
            $o.registered = [bool]($rb -and $rb.PSObject.Properties['registered'] -and $rb.registered -eq $true)
            $o.replaced = [bool]($rb -and $rb.PSObject.Properties['replaced'] -and $rb.replaced -eq $true)
            $o.ok = $o.registered
            $o.reason = $(if ($o.ok) { "registered$(if ($o.replaced) { ' (replaced the earlier oid)' })" } else { 'Invardia answered 200 without registered: true' })
        } else {
            $o.reason = switch ($o.status) { 401 { 'the install key was refused (401)' } 403 { 'the install key is another product''s (403)' } 404 { 'Invardia does not know the product (404)' } 422 { 'Invardia refused the body (422)' } default { "HTTP $($o.status)" } }
        }
    } catch { $o.reason = ((("$($_.Exception.Message)") -split "`n")[0]) }
    return [pscustomobject]$o
}

# ---- the job, the queue, the identity (setup / updater) --------------------------------------------------------------------
function Get-PimSupportQueryField {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] }; return $null }
    $p = $Object.PSObject.Properties[$Name]; if ($p) { return $p.Value }; return $null
}
function Get-PimSupportQueryJobSpec {
    <#
      PURE. The job's ARM body. From the engine job (-EngineJob, its ARM GET) it takes ONLY the environment, workload profile,
      image (or -Image), location and the registry SERVER -- never an env value, a secret or the engine's identity: the job runs
      as id-pim-support-read ALONE (-Identity @{ resourceId; clientId }), pulls its image with that identity, and carries no
      secret. EVENT trigger: the azure-queue rule on pim-support-query, its account by accountName, as id-pim-support-read
      (no key, no connection string); parallelism 1, no retry, replica timeout 900 s; no ingress (a job has none).
      Env (the job's own stored definition -- no start override exists: nobody holds a job-start right): the storage account,
      the read identity's client id (for its tokens), the SQL server + database. Returns @{ ok; reason; resource; image }.
    #>
    param([Parameter(Mandatory)]$EngineJob, [Parameter(Mandatory)][string]$StorageAccount, [Parameter(Mandatory)][hashtable]$Identity, [string]$Image = '')
    $n = Get-PimSupportQueryNames
    $no = { param($why) return @{ ok = $false; reason = $why; resource = $null; image = '' } }
    if (-not (Test-PimSupportQueryStorageAccountName $StorageAccount)) { return (& $no "'$StorageAccount' is not a storage account name") }
    if ("$($Identity.resourceId)" -notmatch "(?i)/providers/Microsoft\.ManagedIdentity/userAssignedIdentities/$([regex]::Escape($n.identityName))$") { return (& $no "the read identity is not $($n.identityName)") }
    if (-not (Test-PimSupportQueryGuid "$($Identity.clientId)")) { return (& $no 'the read identity has no readable client id') }
    $props = Get-PimSupportQueryField $EngineJob 'properties'
    $cfg = Get-PimSupportQueryField $props 'configuration'
    $c0 = @(Get-PimSupportQueryField (Get-PimSupportQueryField $props 'template') 'containers')[0]
    if (-not $c0) { return (& $no 'the engine job declares no container') }
    $img = if ("$Image".Trim()) { "$Image".Trim() } else { "$(Get-PimSupportQueryField $c0 'image')".Trim() }
    if (-not $img) { return (& $no 'the engine job has no image') }
    $envId = "$(Get-PimSupportQueryField $props 'environmentId')".Trim(); if (-not $envId) { $envId = "$(Get-PimSupportQueryField $props 'managedEnvironmentId')".Trim() }
    if (-not $envId) { return (& $no 'the engine job names no Container Apps environment') }
    $sqlServer = ''; $sqlDb = ''
    foreach ($e in @(Get-PimSupportQueryField $c0 'env')) {
        $en = "$(Get-PimSupportQueryField $e 'name')"
        if ($en -eq 'PIM_SqlServer') { $sqlServer = "$(Get-PimSupportQueryField $e 'value')".Trim() }
        if ($en -eq 'PIM_SqlDatabase') { $sqlDb = "$(Get-PimSupportQueryField $e 'value')".Trim() }
    }
    if ($sqlServer -notmatch '^[a-z0-9-]+\.database\.(windows\.net|usgovcloudapi\.net|chinacloudapi\.cn)$') { return (& $no 'the engine job names no Azure SQL server (PIM_SqlServer)') }
    if (-not $sqlDb) { $sqlDb = 'PimPlatform' }
    $regs = New-Object System.Collections.Generic.List[object]
    foreach ($rg0 in @(Get-PimSupportQueryField $cfg 'registries')) {
        if (-not $rg0) { continue }
        $srv = "$(Get-PimSupportQueryField $rg0 'server')".Trim()
        if ($srv) { $regs.Add([ordered]@{ server = $srv; identity = "$($Identity.resourceId)" }) }
    }
    $envList = @(
        [ordered]@{ name = 'PIM_SUPPORT_QUERY_STORAGE'; value = "$StorageAccount" }
        [ordered]@{ name = 'PIM_SUPPORT_QUERY_CLIENT_ID'; value = "$($Identity.clientId)".ToLowerInvariant() }
        [ordered]@{ name = 'PIM_SqlServer'; value = $sqlServer }
        [ordered]@{ name = 'PIM_SqlDatabase'; value = $sqlDb }
    )
    $config = [ordered]@{
        triggerType        = 'Event'
        replicaTimeout     = [int]$n.jobTimeoutSec
        replicaRetryLimit  = 0
        eventTriggerConfig = [ordered]@{
            parallelism = 1; replicaCompletionCount = 1
            scale = [ordered]@{ minExecutions = 0; maxExecutions = 1; pollingInterval = 30
                rules = @([ordered]@{ name = 'support-query-queue'; type = 'azure-queue'; identity = "$($Identity.resourceId)"
                    metadata = [ordered]@{ accountName = "$StorageAccount"; queueName = $n.queueName; queueLength = '1' } }) }
        }
        registries         = @($regs.ToArray())
    }
    $p2 = [ordered]@{ environmentId = $envId; configuration = $config
        template = [ordered]@{ containers = @([ordered]@{ name = $n.jobName; image = $img; command = @('pwsh'); args = @('-NoProfile', '-File', $n.entryPath); env = $envList; resources = [ordered]@{ cpu = 0.5; memory = '1Gi' } }) } }
    $wp = "$(Get-PimSupportQueryField $props 'workloadProfileName')".Trim(); if ($wp) { $p2['workloadProfileName'] = $wp }
    $ua = [ordered]@{}; $ua["$($Identity.resourceId)"] = @{}
    $resource = [ordered]@{ location = "$(Get-PimSupportQueryField $EngineJob 'location')"; tags = @{ 'pim-component' = 'support-query' }
                            identity = [ordered]@{ type = 'UserAssigned'; userAssignedIdentities = $ua }; properties = $p2 }
    return @{ ok = $true; reason = ''; resource = $resource; image = $img }
}
function Get-PimSupportQueryJobDrift {
    <# PURE. What differs between the job as it is (-Job, ARM GET) and the spec -- @() = current. #>
    param($Job, [Parameter(Mandatory)][hashtable]$Spec)
    $why = New-Object System.Collections.Generic.List[string]
    $props = Get-PimSupportQueryField $Job 'properties'; $cfg = Get-PimSupportQueryField $props 'configuration'
    $c0 = @(Get-PimSupportQueryField (Get-PimSupportQueryField $props 'template') 'containers')[0]
    $want = $Spec.resource.properties.template.containers[0]
    if ("$(Get-PimSupportQueryField $cfg 'triggerType')" -ne 'Event') { $why.Add("trigger $(Get-PimSupportQueryField $cfg 'triggerType') -> Event") }
    if ([int](Get-PimSupportQueryField $cfg 'replicaTimeout') -ne [int]$Spec.resource.properties.configuration.replicaTimeout) { $why.Add('replica timeout') }
    if ("$(Get-PimSupportQueryField $c0 'image')" -ne "$($want.image)") { $why.Add("image -> $($want.image)") }
    if ((@(Get-PimSupportQueryField $c0 'args') -join ' ') -ne (@($want.args) -join ' ')) { $why.Add('entry -> the support-query entry') }
    $rule = @(Get-PimSupportQueryField (Get-PimSupportQueryField (Get-PimSupportQueryField $cfg 'eventTriggerConfig') 'scale') 'rules')[0]
    $md = Get-PimSupportQueryField $rule 'metadata'
    $wr = $Spec.resource.properties.configuration.eventTriggerConfig.scale.rules[0]
    if ("$(Get-PimSupportQueryField $rule 'type')" -ne 'azure-queue' -or "$(Get-PimSupportQueryField $md 'queueName')" -ne "$($wr.metadata.queueName)" -or "$(Get-PimSupportQueryField $md 'accountName')" -ne "$($wr.metadata.accountName)") { $why.Add("queue rule -> $($wr.metadata.accountName)/$($wr.metadata.queueName)") }
    if ("$(Get-PimSupportQueryField $rule 'identity')" -ine "$($wr.identity)") { $why.Add('queue rule identity -> the read identity') }
    $ids = Get-PimSupportQueryField (Get-PimSupportQueryField $Job 'identity') 'userAssignedIdentities'
    # @( ) around the whole if: an if-statement's ONE key would otherwise be assigned as a bare string ([0] = its first character)
    $idKeys = @(if ($ids -is [System.Collections.IDictionary]) { $ids.Keys | ForEach-Object { "$_" } } elseif ($ids) { $ids.PSObject.Properties | ForEach-Object { $_.Name } })
    $wantId = @($Spec.resource.identity.userAssignedIdentities.Keys)[0]
    if ($idKeys.Count -ne 1 -or "$($idKeys[0])" -ine "$wantId") { $why.Add('identity -> the read identity ONLY') }
    $have = @{}; foreach ($e in @(Get-PimSupportQueryField $c0 'env')) { if ($e) { $have["$(Get-PimSupportQueryField $e 'name')"] = "$(Get-PimSupportQueryField $e 'value')$(Get-PimSupportQueryField $e 'secretRef')" } }
    $bad = @(foreach ($e in @($want.env)) { $k = "$($e.name)"; if (-not $have.ContainsKey($k) -or $have[$k] -cne "$($e.value)") { $k } })
    $wantNames = @($want.env | ForEach-Object { "$($_.name)" })
    $bad += @($have.Keys | Where-Object { $wantNames -notcontains $_ })
    if ($bad.Count) { $why.Add("env ($(@($bad | Select-Object -First 5) -join ', '))") }
    return @($why.ToArray())
}
function Get-PimSupportQueryDefaultStorageAccountName {
    <# PURE. The install's PIM storage account default name -- the as-built / wake rule ('stpimab' + 12 hex of SHA-256(sub/rg)), copied here so this file loads on its own. #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $hx = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(("$SubscriptionId/$ResourceGroup").ToLowerInvariant())))).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() }
    return ('stpimab' + $hx.Substring(0, 12))
}
function Invoke-PimSupportQueryConverge {
    <#
      The support read path's Azure side on an install, idempotent, every step read back. Run by setup (Deploy-PimSupportQueryJob.ps1,
      with -Grant) and by the in-cloud updater (no -Grant: it may create the queue, the identity and the job with Contributor on
      the resource group, it may NOT write role assignments -- a missing one is REPORTED). In order:
        1 the engine job (its image, environment, registry server, SQL server) -- missing = nothing done;
        2 the storage account (-StorageAccount, else the as-built job's, else the default name): must exist and allow NO shared key;
        3 the queue pim-support-query (created when missing, read back);
        4 the identity id-pim-support-read (created when missing in the engine job's location, read back: principalId + clientId);
        5 the job caj-pim-support-query (Get-PimSupportQueryJobSpec; created when missing, re-written when it drifts, read back);
        6 the rights, each on ONE resource only: id-pim-support-read = Storage Queue Data Message Processor + Storage Queue Data
          Reader on THIS queue, AcrPull on the install's registry (when the job pulls from one in this resource group). With -Grant
          { param($scope, $principalId, $roleId) } a missing one is granted and read back; without, REPORTED.
      NOTHING here changes a network setting, a firewall rule or a private endpoint. -Arm { param($method, $path, $body) } (path
      WITH api-version; a GET of an absent resource may throw or return $null). NEVER throws.
      Returns @{ lines; changed; warnings; state = ok|missing; rights = ok|missing|unknown; account; reader = @{ principalId; clientId; resourceId } }
      (reader = the USER-ASSIGNED read identity id-pim-support-read -- never a system identity).
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [Parameter(Mandatory)][string]$EngineJob, [string]$StorageAccount = '', [string]$AsBuiltJob = '', [string]$Image = '',
          [Parameter(Mandatory)][scriptblock]$Arm, [scriptblock]$Grant = $null, [scriptblock]$BeforeWrite = $null,
          [string]$FixHint = 'run tools/setup/Deploy-PimSupportQueryJob.ps1 as an Owner / User Access Administrator of the resource group (or through the Invardia Support app)')
    $n = Get-PimSupportQueryNames
    $lines = New-Object System.Collections.Generic.List[object]
    $add = { param($id, $level, $text) $lines.Add([pscustomobject]@{ id = $id; level = $level; text = "support query: $text" }) }
    $get = { param($p) try { & $Arm 'GET' $p $null } catch { $null } }
    $state = 'missing'; $rights = 'unknown'; $acct = ''; $ident = @{ principalId = ''; clientId = ''; resourceId = '' }
    # never $rg: a caller's script block (-BeforeWrite) runs below this function and would read THIS value where it means the group's name
    $rgIdPath = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
    $aca = "api-version=$($n.acaApiVersion)"; $st = 'api-version=2023-01-01'; $az = 'api-version=2022-04-01'; $mi = 'api-version=2023-01-31'
    $finish = {
        $arr = @($lines.ToArray())
        return [pscustomobject]@{ lines = $arr; changed = @($arr | Where-Object { $_.level -eq 'changed' }).Count; warnings = @($arr | Where-Object { $_.level -eq 'warn' }).Count
                                  state = $state; rights = $rights; account = $acct; reader = $ident }
    }
    try {
        # ---- 1. the engine job
        $eng = & $get "$rgIdPath/providers/Microsoft.App/jobs/$EngineJob`?$aca"
        if (-not $eng) { & $add 'sq' 'warn' "the engine job '$EngineJob' could not be read -- the support read path was not converged"; return (& $finish) }
        # ---- 2. the storage account
        $acct = "$StorageAccount".Trim()
        if (-not $acct -and "$AsBuiltJob".Trim()) {
            $ab = & $get "$rgIdPath/providers/Microsoft.App/jobs/$("$AsBuiltJob".Trim())`?$aca"
            foreach ($c in @(Get-PimSupportQueryField (Get-PimSupportQueryField (Get-PimSupportQueryField $ab 'properties') 'template') 'containers')) { foreach ($e in @(Get-PimSupportQueryField $c 'env')) { if ("$(Get-PimSupportQueryField $e 'name')" -eq 'PIM_ASBUILT_STORAGE') { $acct = "$(Get-PimSupportQueryField $e 'value')".Trim() } } }
        }
        if (-not (Test-PimSupportQueryStorageAccountName $acct)) { $acct = Get-PimSupportQueryDefaultStorageAccountName -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup }
        $saPath = "$rgIdPath/providers/Microsoft.Storage/storageAccounts/$acct"
        $sa = & $get "$saPath`?$st"
        if (-not $sa) { & $add 'sq-storage' 'warn' "the storage account $acct does not exist yet (the as-built step creates it) -- the support query queue waits for it"; return (& $finish) }
        if ((Get-PimSupportQueryField (Get-PimSupportQueryField $sa 'properties') 'allowSharedKeyAccess') -ne $false) { & $add 'sq-storage' 'warn' "the storage account $acct allows shared-key access -- the queue is created only on an Entra-only account"; return (& $finish) }
        # ---- 3. the queue
        $qn = $n.queueName
        $qPath = "$saPath/queueServices/default/queues/$qn"
        $q = & $get "$qPath`?$st"
        if (-not $q) {
            try { [void](& $Arm 'PUT' "$qPath`?$st" @{ properties = @{} }) } catch { & $add 'sq-queue' 'warn' "the queue $acct/$qn could not be created: $((("$($_.Exception.Message)") -split "`n")[0])"; return (& $finish) }
            $q = & $get "$qPath`?$st"
            if (-not $q) { & $add 'sq-queue' 'warn' "the queue $acct/$qn does not read back after the create -- the next run retries"; return (& $finish) }
            & $add 'sq-queue' 'changed' "queue $acct/$qn created (Entra-only account, no shared key)"
        } else { & $add 'sq-queue' 'info' "queue $acct/$qn present" }
        # ---- 4. the read identity
        $idPath = "$rgIdPath/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$($n.identityName)"
        $idr = & $get "$idPath`?$mi"
        if (-not $idr) {
            try { [void](& $Arm 'PUT' "$idPath`?$mi" ([ordered]@{ location = "$(Get-PimSupportQueryField $eng 'location')"; tags = @{ 'pim-component' = 'support-query' } })) }
            catch { & $add 'sq-identity' 'warn' "the identity $($n.identityName) could not be created: $((("$($_.Exception.Message)") -split "`n")[0])"; return (& $finish) }
            $idr = & $get "$idPath`?$mi"
            if (-not $idr) { & $add 'sq-identity' 'warn' "the identity $($n.identityName) does not read back after the create -- the next run retries"; return (& $finish) }
            & $add 'sq-identity' 'changed' "identity $($n.identityName) created (no role, no Graph permission: its rights are the queue + its database user)"
        } else { & $add 'sq-identity' 'info' "identity $($n.identityName) present" }
        $ip = Get-PimSupportQueryField $idr 'properties'
        $ident = @{ principalId = "$(Get-PimSupportQueryField $ip 'principalId')".Trim().ToLowerInvariant(); clientId = "$(Get-PimSupportQueryField $ip 'clientId')".Trim().ToLowerInvariant(); resourceId = $idPath }
        if (-not (Test-PimSupportQueryGuid $ident.principalId) -or -not (Test-PimSupportQueryGuid $ident.clientId)) { & $add 'sq-identity' 'warn' "the identity $($n.identityName) has no readable principal / client id yet -- the next run retries"; return (& $finish) }
        # ---- 5. the job
        $jn = $n.jobName
        $spec = Get-PimSupportQueryJobSpec -EngineJob $eng -StorageAccount $acct -Identity $ident -Image $Image
        if (-not $spec.ok) { & $add 'sq-job' 'warn' "job $jn not converged -- $($spec.reason)"; return (& $finish) }
        $job = & $get "$rgIdPath/providers/Microsoft.App/jobs/$jn`?$aca"
        $why = @(if ($job) { Get-PimSupportQueryJobDrift -Job $job -Spec $spec })
        if (-not $job -or $why.Count) {
            $body = $spec.resource
            if ($BeforeWrite -and $job) {
                try { $body = & $BeforeWrite $jn $spec.resource }
                catch { & $add 'sq-job' 'warn' "job $jn not updated -- $((("$($_.Exception.Message)") -split "`n")[0])"; return (& $finish) }
            }
            try { [void](& $Arm 'PUT' "$rgIdPath/providers/Microsoft.App/jobs/$jn`?$aca" $body) }
            catch { & $add 'sq-job' 'warn' "job $jn not $(if ($job) { 'updated' } else { 'created' }): $((("$($_.Exception.Message)") -split "`n")[0]) -- the next run retries"; return (& $finish) }
            $back = & $get "$rgIdPath/providers/Microsoft.App/jobs/$jn`?$aca"
            $left = @(if ($back) { Get-PimSupportQueryJobDrift -Job $back -Spec $spec } else { 'not readable' })
            if ($left.Count) { & $add 'sq-job' 'warn' "job $jn written but does not read back as planned ($($left -join '; ')) -- the next run retries"; return (& $finish) }
            & $add 'sq-job' 'changed' "job $jn $(if ($job) { "updated ($($why -join '; '))" } else { 'created' }) -- event trigger on $acct/$qn, image $($spec.image), as $($n.identityName) only; read back"
        } else { & $add 'sq-job' 'info' "job $jn current ($($spec.image))" }
        $state = 'ok'
        # ---- 6. the rights, each on ONE resource only
        $ids = Get-PimSupportQueryRoleIds
        $need = New-Object System.Collections.Generic.List[object]
        $need.Add(@{ scope = $qPath; role = 'Storage Queue Data Message Processor'; id = $ids.Processor; what = "$acct/$qn"; why = 'the job reads and deletes the message' })
        $need.Add(@{ scope = $qPath; role = 'Storage Queue Data Reader'; id = $ids.Reader; what = "$acct/$qn"; why = 'the platform counts the messages to start the job' })
        foreach ($rgy in @($spec.resource.properties.configuration.registries)) {
            $srv = "$($rgy.server)".Trim().ToLowerInvariant()
            if ($srv -match '^([a-z0-9]{5,50})\.azurecr\.io$') {
                $acrPath = "$rgIdPath/providers/Microsoft.ContainerRegistry/registries/$($Matches[1])"
                if (& $get "$acrPath`?api-version=2023-07-01") { $need.Add(@{ scope = $acrPath; role = 'AcrPull'; id = $ids.AcrPull; what = $srv; why = 'the job pulls its own image' }) }
                else { & $add 'sq-acr' 'info' "the registry $srv is not in $ResourceGroup -- its AcrPull for $($n.identityName) is not managed here" }
            }
        }
        $missing = 0; $unknown = 0
        $holds = {
            param($scope, $oid, $roleId)
            $ra = & $get ("$scope/providers/Microsoft.Authorization/roleAssignments?`$filter=principalId%20eq%20%27{0}%27&{1}" -f [uri]::EscapeDataString($oid), $az)
            if ($null -eq $ra) { return $null }
            return (@(@(Get-PimSupportQueryField $ra 'value') | Where-Object { $_ -and ("$(Get-PimSupportQueryField (Get-PimSupportQueryField $_ 'properties') 'roleDefinitionId')" -split '/')[-1] -ieq $roleId -and "$(Get-PimSupportQueryField (Get-PimSupportQueryField $_ 'properties') 'principalId')" -ieq $oid }).Count -gt 0)
        }
        foreach ($nd in $need) {
            $tag = "sq-right-$($nd.id.Substring(0, 8))"
            $h = & $holds $nd.scope $ident.principalId $nd.id
            if ($h -eq $true) { & $add $tag 'info' "$($n.identityName) holds '$($nd.role)' on $($nd.what) ($($nd.why))"; continue }
            if ($Grant) {
                try { [void](& $Grant $nd.scope $ident.principalId $nd.id) } catch { }
                $h = & $holds $nd.scope $ident.principalId $nd.id
                if ($h -eq $true) { & $add $tag 'changed' "'$($nd.role)' granted to $($n.identityName) on $($nd.what) only; read back"; continue }
            }
            if ($null -eq $h) { $unknown++ } else { $missing++ }
            & $add $tag 'warn' "$($n.identityName) has no '$($nd.role)' on $($nd.what) ($($nd.why)) -- MISSING; $FixHint"
        }
        $rights = if ($missing) { 'missing' } elseif ($unknown) { 'unknown' } else { 'ok' }
    } catch { & $add 'sq' 'warn' "converge stopped: $((("$($_.Exception.Message)") -split "`n")[0])"; $state = 'missing' }
    return (& $finish)
}

# ---- SUPPORT-READ-DEPLOY-EXISTING-1 (3.1.93) -- THE READ PATH ON AN EXISTING INSTALL, PICKED UP WITHIN THE HOUR ----------------
# Live 2026-12-13/14: the converge above made the queue + the identity, then caj-pim-support-query was refused (HTTP 400: no
# AcrPull yet -- the updater may not grant roles). Invardia granted the three rights (decision 15f4b90b), but the converge ran
# ONLY in a full update, so nothing made the job until the next roll. Now the updater's 15-minute check (and the nightly run
# with nothing to roll) READS the path at most once an hour and runs the converge when the job is MISSING and the read
# identity's rights READ ok -- never a role write (no -Grant here; a missing right is REPORTED: heartbeat Update.supportQuery
# 'waiting-grant'). The record (pim.Settings 'SupportQueryPath') is the updater's; the heartbeat only reads it.
function Get-PimSupportQueryPathSetting { <# PURE. LITERAL. pim.Settings: the updater's last read of the support read path (heartbeat Update.supportQuery + the hourly quick converge). #> return 'SupportQueryPath' }
function Get-PimSupportQueryQuickIntervalMinutes { <# PURE. LITERAL. The quick check reads the path (and may converge it) at most once in this many minutes. #> return 60 }
function Get-PimSupportQueryPathWords { <# PURE. LITERAL. Invardia's closed vocabulary of Update.supportQuery.job (HEARTBEAT-FIELDS v8). #> return @('present', 'waiting-grant', 'off') }

function ConvertTo-PimSupportQueryReason {
    <# PURE. A reason as plain text for the heartbeat: printable ASCII only, white space collapsed, at most 200 characters. #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $t = (("$Text" -replace '[^\x20-\x7E]', ' ') -replace '\s+', ' ').Trim()
    if ($t.Length -gt 200) { $t = $t.Substring(0, 197).TrimEnd() + '...' }
    return $t
}

function Get-PimSupportQueryPathState {
    <#
      PURE. The heartbeat's Update.supportQuery from what the updater read -> @{ job; reason }:
        off            the recorded support level is none (Invardia's word; the path is not used)
        present        caj-pim-support-query exists (its rights, when not ok, are named in the reason)
        waiting-grant  the job is not there and the read identity's rights READ missing -- it cannot be created until Invardia's
                       Support app grants them (never granted by the updater)
        ''             anything else (the job missing with its rights ok or not readable, or not read): NOT a word of the closed
                       list -- the key is left out of the heartbeat, never a guess and never 'ok' for a path that is not deployed
      -Job present | missing | unknown; -Rights ok | missing | unknown; -Missing the role names that read missing; -Detail a
      plain reason for the '' case.
    #>
    param([AllowEmptyString()][string]$Job = '', [AllowEmptyString()][string]$Rights = '', [AllowEmptyString()][AllowNull()][string]$SupportLevel = '',
          [AllowNull()][string[]]$Missing = @(), [AllowEmptyString()][AllowNull()][string]$Detail = '')
    $miss = @(@($Missing) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim() -replace '^Storage Queue Data ', '' })   # short: the reason has 200 characters
    if ("$SupportLevel".Trim().ToLowerInvariant() -eq 'none') { return @{ job = 'off'; reason = 'the support level is none -- the support read path is not used' } }
    if ("$Job" -eq 'present') {
        return @{ job = 'present'; reason = $(if ("$Rights" -eq 'missing') { ConvertTo-PimSupportQueryReason "missing for id-pim-support-read (Invardia support grants it): $($miss -join ', ')" } elseif ("$Rights" -eq 'unknown') { 'the read identity''s rights could not be read' } else { '' }) }
    }
    if ("$Job" -in @('missing', 'unknown') -and "$Rights" -eq 'missing') {
        return @{ job = 'waiting-grant'; reason = (ConvertTo-PimSupportQueryReason "missing for id-pim-support-read (Invardia support grants it): $($miss -join ', ')") }
    }
    return @{ job = ''; reason = (ConvertTo-PimSupportQueryReason "$Detail") }
}

function Get-PimSupportQueryReadiness {
    <#
      READ ONLY. Is caj-pim-support-query there, and does id-pim-support-read hold its three rights (Storage Queue Data Message
      Processor + Storage Queue Data Reader on THIS queue, AcrPull on the install's registry in this resource group -- the same
      list Invoke-PimSupportQueryConverge step 6 reads)? Only GETs: never a PUT, never a role assignment.
      -Arm { param($method, $path, $body) } (path WITH api-version; an absent resource may throw "HTTP 404" or return $null).
      Returns @{ job = present | missing | unknown; rights = ok | missing | unknown; missing = @(role on what); reason }.
      NEVER throws.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$EngineJob,
          [string]$StorageAccount = '', [string]$AsBuiltJob = '', [Parameter(Mandatory)][scriptblock]$Arm)
    $n = Get-PimSupportQueryNames
    $o = [ordered]@{ job = 'unknown'; rights = 'unknown'; missing = @(); reason = '' }
    # @{ ok; value }: ok $false = the read FAILED (not "absent"); an absent resource = ok $true, value $null
    $read = {
        param($p)
        try { return @{ ok = $true; value = (& $Arm 'GET' $p $null) } }
        catch { if ("$($_.Exception.Message)" -match '(?i)HTTP 404\b|ResourceNotFound|NotFound|ResourceGroupNotFound') { return @{ ok = $true; value = $null } }; return @{ ok = $false; value = $null; error = ((("$($_.Exception.Message)") -split "`n")[0]) } }
    }
    $fin = { return [pscustomobject]$o }
    try {
        $rgIdPath = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup"
        $aca = "api-version=$($n.acaApiVersion)"; $st = 'api-version=2023-01-01'; $az = 'api-version=2022-04-01'; $mi = 'api-version=2023-01-31'
        $j = & $read "$rgIdPath/providers/Microsoft.App/jobs/$($n.jobName)`?$aca"
        if (-not $j.ok) { $o.reason = "the job $($n.jobName) could not be read ($($j.error))"; return (& $fin) }
        $o.job = $(if ($j.value) { 'present' } else { 'missing' })
        $eng = & $read "$rgIdPath/providers/Microsoft.App/jobs/$EngineJob`?$aca"
        if (-not $eng.value) { $o.reason = "the engine job '$EngineJob' could not be read -- the rights were not read"; return (& $fin) }
        $acct = "$StorageAccount".Trim()
        if (-not $acct -and "$AsBuiltJob".Trim()) {
            $ab = & $read "$rgIdPath/providers/Microsoft.App/jobs/$("$AsBuiltJob".Trim())`?$aca"
            foreach ($c in @(Get-PimSupportQueryField (Get-PimSupportQueryField (Get-PimSupportQueryField $ab.value 'properties') 'template') 'containers')) { foreach ($e in @(Get-PimSupportQueryField $c 'env')) { if ("$(Get-PimSupportQueryField $e 'name')" -eq 'PIM_ASBUILT_STORAGE') { $acct = "$(Get-PimSupportQueryField $e 'value')".Trim() } } }
        }
        if (-not (Test-PimSupportQueryStorageAccountName $acct)) { $acct = Get-PimSupportQueryDefaultStorageAccountName -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup }
        $qPath = "$rgIdPath/providers/Microsoft.Storage/storageAccounts/$acct/queueServices/default/queues/$($n.queueName)"
        $q = & $read "$qPath`?$st"
        if (-not $q.value) { $o.reason = "the queue $acct/$($n.queueName) is $(if ($q.ok) { 'not made yet (the next full update makes it)' } else { 'not readable' }) -- the rights were not read"; return (& $fin) }
        $idr = & $read "$rgIdPath/providers/Microsoft.ManagedIdentity/userAssignedIdentities/$($n.identityName)`?$mi"
        $oid = "$(Get-PimSupportQueryField (Get-PimSupportQueryField $idr.value 'properties') 'principalId')".Trim().ToLowerInvariant()
        if (-not (Test-PimSupportQueryGuid $oid)) { $o.reason = "the identity $($n.identityName) is $(if ($idr.ok -and -not $idr.value) { 'not made yet (the next full update makes it)' } else { 'not readable' }) -- the rights were not read"; return (& $fin) }
        $ids = Get-PimSupportQueryRoleIds
        $need = New-Object System.Collections.Generic.List[object]
        $need.Add(@{ scope = $qPath; role = 'Storage Queue Data Message Processor'; id = $ids.Processor; what = "$acct/$($n.queueName)" })
        $need.Add(@{ scope = $qPath; role = 'Storage Queue Data Reader'; id = $ids.Reader; what = "$acct/$($n.queueName)" })
        foreach ($rgy in @(Get-PimSupportQueryField (Get-PimSupportQueryField (Get-PimSupportQueryField $eng.value 'properties') 'configuration') 'registries')) {
            $srv = "$(Get-PimSupportQueryField $rgy 'server')".Trim().ToLowerInvariant()
            if ($srv -match '^([a-z0-9]{5,50})\.azurecr\.io$') {
                $acrPath = "$rgIdPath/providers/Microsoft.ContainerRegistry/registries/$($Matches[1])"
                $acr = & $read "$acrPath`?api-version=2023-07-01"
                if ($acr.value) { $need.Add(@{ scope = $acrPath; role = 'AcrPull'; id = $ids.AcrPull; what = $srv }) }
            }
        }
        $miss = New-Object System.Collections.Generic.List[string]; $unknown = 0
        foreach ($nd in $need) {
            $ra = & $read ("$($nd.scope)/providers/Microsoft.Authorization/roleAssignments?`$filter=principalId%20eq%20%27{0}%27&{1}" -f [uri]::EscapeDataString($oid), $az)
            if (-not $ra.ok -or $null -eq $ra.value) { $unknown++; continue }
            $held = @(@(Get-PimSupportQueryField $ra.value 'value') | Where-Object { $_ -and ("$(Get-PimSupportQueryField (Get-PimSupportQueryField $_ 'properties') 'roleDefinitionId')" -split '/')[-1] -ieq $nd.id -and "$(Get-PimSupportQueryField (Get-PimSupportQueryField $_ 'properties') 'principalId')" -ieq $oid }).Count -gt 0
            if (-not $held) { $miss.Add("$($nd.role) on $($nd.what)") }
        }
        $o.missing = @($miss.ToArray())
        $o.rights = $(if ($miss.Count) { 'missing' } elseif ($unknown) { 'unknown' } else { 'ok' })
        $o.reason = $(if ($miss.Count) { "id-pim-support-read is missing $($miss -join ', ')" } elseif ($unknown) { "$unknown of the read identity's rights could not be read" } else { 'the read identity holds its rights' })
    } catch { $o.reason = "the read stopped: $((("$($_.Exception.Message)") -split "`n")[0])" }
    return (& $fin)
}

function Invoke-PimSupportQueryQuickCheck {
    <#
      The 15-minute check's part of SUPPORT-READ-DEPLOY-EXISTING-1 (also the nightly run with nothing to roll). NEVER throws.
        -Record        the last record (pim.Settings SupportQueryPath: { job; reason; checkedUtc; attemptUtc }), $null = none
        -SupportLevel  Invardia's recorded support level word (none | read | troubleshoot | setup | '')
        -Readiness     { } -> Get-PimSupportQueryReadiness's shape (READ ONLY)
        -Converge      { } -> Invoke-PimSupportQueryConverge's shape (the updater's own converge WITHOUT -Grant)
      Rules: nothing at all (no read) while the last read is younger than -IntervalMinutes; support level none = 'off' (no
      Azure read); the job there = 'present' (nothing done); the job missing + the rights READ ok + no attempt within the
      interval = the converge runs ONCE; the rights missing = 'waiting-grant' (no converge, no grant -- the updater may not
      grant roles). Returns @{ checked; ran; record ($null = nothing to write); line ('' = quiet) }.
    #>
    param([AllowNull()]$Record, [AllowEmptyString()][AllowNull()][string]$SupportLevel = '', [Parameter(Mandatory)][scriptblock]$Readiness,
          [Parameter(Mandatory)][scriptblock]$Converge, [datetime]$NowUtc = [datetime]::UtcNow, [int]$IntervalMinutes = (Get-PimSupportQueryQuickIntervalMinutes))
    $now = $NowUtc.ToUniversalTime()
    $out = [ordered]@{ checked = $false; ran = $false; record = $null; line = '' }
    try {
        $r = $Record
        if ($r -is [string]) { $t = "$r".Trim(); $r = $null; if ($t.StartsWith('{')) { try { $r = $t | ConvertFrom-Json } catch { $r = $null } } }
        $__sqToUtc = { param($v) if ($null -eq $v) { return $null }; if ($v -is [datetime]) { if ($v.Kind -eq [DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($v, [DateTimeKind]::Utc) }; return $v.ToUniversalTime() }; $x = [datetimeoffset]::MinValue; if ([datetimeoffset]::TryParse("$v", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$x)) { return $x.UtcDateTime }; return $null }
        $lastChecked = & $__sqToUtc (Get-PimSupportQueryField $r 'checkedUtc')
        $lastAttempt = & $__sqToUtc (Get-PimSupportQueryField $r 'attemptUtc')
        if ($lastChecked -and $lastChecked -le $now -and ($now - $lastChecked).TotalMinutes -lt $IntervalMinutes) { return [pscustomobject]$out }
        $out.checked = $true
        $fmt = { param($d) if ($null -eq $d) { return '' }; return ([datetime]$d).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
        $rec = [ordered]@{ job = ''; reason = ''; checkedUtc = (& $fmt $now); attemptUtc = (& $fmt $lastAttempt) }
        if ("$SupportLevel".Trim().ToLowerInvariant() -eq 'none') {
            $ps = Get-PimSupportQueryPathState -SupportLevel 'none'
            $rec.job = $ps.job; $rec.reason = $ps.reason; $out.record = [pscustomobject]$rec
            return [pscustomobject]$out
        }
        $rd = & $Readiness
        $job = "$($rd.job)"; $rights = "$($rd.rights)"
        $due = (-not $lastAttempt) -or $lastAttempt -gt $now -or ($now - $lastAttempt).TotalMinutes -ge $IntervalMinutes
        if ($job -eq 'missing' -and $rights -eq 'ok' -and $due) {
            $out.ran = $true
            $rec.attemptUtc = (& $fmt $now)
            $cv = $null; try { $cv = & $Converge } catch { $cv = [pscustomobject]@{ state = 'missing'; rights = 'unknown'; lines = @([pscustomobject]@{ level = 'warn'; text = "support query: the converge stopped: $((("$($_.Exception.Message)") -split "`n")[0])" }) } }
            $warn = @(@($cv.lines) | Where-Object { $_ -and "$($_.level)" -eq 'warn' } | ForEach-Object { "$($_.text)" }) | Select-Object -First 1
            if ("$($cv.state)" -eq 'ok') {
                $ps = Get-PimSupportQueryPathState -Job 'present' -Rights "$($cv.rights)" -SupportLevel $SupportLevel -Missing @($rd.missing)
                $out.line = "support query (15-minute check): the job was missing and the read identity's rights read ok -- caj-pim-support-query made and read back (rights $($cv.rights))"
            } else {
                $ps = Get-PimSupportQueryPathState -Job 'missing' -Rights $rights -SupportLevel $SupportLevel -Detail "the converge did not make caj-pim-support-query: $warn"
                $out.line = "support query (15-minute check): the job was missing and the rights read ok, but the converge did not make it -- $warn; the next try is after $IntervalMinutes min"
            }
        } else {
            $detail = $(if ($job -eq 'missing' -and $rights -eq 'ok') { "caj-pim-support-query is missing; the last converge attempt was at $(& $fmt $lastAttempt) -- the next one is due $IntervalMinutes min after it" } else { "$($rd.reason)" })
            $ps = Get-PimSupportQueryPathState -Job $job -Rights $rights -SupportLevel $SupportLevel -Missing @($rd.missing) -Detail $detail
        }
        $rec.job = "$($ps.job)"; $rec.reason = "$($ps.reason)"
        $out.record = [pscustomobject]$rec
    } catch { $out.line = "support query (15-minute check): not checked ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    return [pscustomobject]$out
}
