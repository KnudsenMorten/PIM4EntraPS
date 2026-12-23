<#
  DATA-IN-SQL-1 points 2b + 3 (framework, owner 2026-12-22; Invardia rulings 2026-12-22) -- THE GOVERNED SETTINGS.
  Findings DATA-PIM-003 (the safety knobs) and DATA-PIM-004 (the doors).

  WHAT THIS IS
    The settings that can SILENCE a control (a guard, a door, who is paged) used to be read from the process environment
    of a container (PIM_AccountDisableEnabled, PIM_DisableMaxCount, PIM_RemoveMaxCount, PIM_TestTenantIds,
    PIM_AlertRecipient, PIM_API_APPS_OPEN, PIM_MCP_OPEN, PIM_HOSTED_ID_TOKEN_FALLBACK). Anybody who could edit the
    container could change them, nothing recorded who did, and nothing paged anybody. They now live in ONE table:

      pim.Setting (Scope, ScopeId, Key, ValueJson, ChangedBy, Reason, ChangedUtc), SYSTEM-VERSIONED into
      pim.SettingHistory -- every earlier value is kept by the database itself.

    * written ONLY by the stored procedure pim.usp_SettingSet, which writes the audit row (pim.AuditEvents,
      Action 'setting.change', who / when / before / after / reason) in the SAME transaction. A trigger refuses every
      other INSERT / UPDATE / DELETE (the procedure marks its session; nothing else in PIM does).
    * the code ships the list of keys (Get-PimGovernedSettingCatalog), each with a safe default AND the value a FAILED
      read gives (failSafe) -- a read that fails never opens a door or raises a cap.
    * a change that WEAKENS a control (account disable on, a higher cap, a tenant added to the test list, an alert
      recipient removed, a door opened -- a door alerts on every change) raises a safety alert (Send-PimGovernedSettingAlert).
    * NO second approval (owner 2026-12-22: "all are preapproved"; Invardia ruling): audit + alert instead.

  WHY A NEW TABLE AND NOT SYSTEM_VERSIONING ON pim.Settings (decided 2026-12-22; the reasons follow here)
    pim.Settings is a key/value store with ~40 writers, among them the scheduler lease (a compare-and-set every tick), the
    job-run history (about 2 MB) and holds of up to 145 KB rewritten by the engine. Versioning it would copy each of those
    writes into a history table forever, and "written only by one procedure" cannot be true of it without rewriting
    every writer. The governed keys are few, change rarely and need the one-writer rule -- so they get their own table.
    Every existing pim.Settings reader keeps working unchanged.

  READ ORDER of Get-PimGovernedSettingState -Key:
      1. $global:PIM_<Key> (or the definition's own global name) -- an IN-PROCESS value. Nothing in the product sets it
         from outside (no file, no environment); a test or an in-process caller may. It is never read from the
         environment.
      2. the store cache $global:PIM_GovernedSettings, filled by Update-PimGovernedSettingCache (the engine through
         Import-PimSettingsFromStore; the Manager with a 15 s cache):
           read OK + a row with a value   -> that value            (source 'store')
           read OK + no row / null value  -> the shipped default   (source 'default')
           read FAILED                    -> the failSafe value    (source 'failsafe')
      3. no store read in this process at all -> the shipped default (source 'default').
    The ENVIRONMENT IS NEVER READ for a value: an env value set in production is ignored (DATA-IN-SQL-1 point 1). The
    one environment read in this file is the COPY (Import-PimGovernedSettingsFromEnvironment, point 3), run by the updater,
    which copies the environment values into the store, audited, and keeps its own rows in step on every run -- tighter
    only: a change that would weaken a protection is never copied (a SuperAdmin weakens one on the Settings page).

  Windows PowerShell 5.1 and pwsh 7. ASCII only. Functions only: nothing runs at load. Literals come from functions.
#>

Set-StrictMode -Off

function Get-PimGovernedSettingScope   { 'install' }
function Get-PimGovernedSettingScopeId { 'self' }
function Get-PimGovernedSettingAuditAction { 'setting.change' }
function Get-PimGovernedSettingCacheSeconds { 15 }

function Get-PimGovernedSettingCatalog {
    <#
      PURE. LITERALS. Every governed key. Fields:
        key         the row key in pim.Setting
        (the finding of each group is named in the comment above it, never in a field: no rule id in a shipped text)
        kind        'knob' (a safety knob of the engine) | 'door' (a surface of PIM Manager)
        type        'flag'   true / false / not set (not set = the default of the kind of tenant)
                    'bool'   true / false
                    'count'  a whole number >= 0, or not set
                    'ids'    a list of tenant ids (GUIDs, lower case)
                    'emails' a list of mail addresses
        default     the value when nothing is stored (what the code did with nothing set)
        failSafe    the value a FAILED store read gives
        global      the in-process variable a test / an in-process caller may set ($global:<name>)
        legacyEnv   the environment names the ONE-TIME import copies from (never read for a value)
        weakens     what makes a change WEAKER: 'on' | 'higher' | 'added' | 'removed'
        alertOn     'weaken' (alert when the change weakens) | 'change' (alert on every change)
        label/help  what the Settings page says
    #>
    $disableCap = 3; $removeCap = 5
    if (Get-Command Get-PimGuardLimitCatalog -ErrorAction SilentlyContinue) {
        try {
            foreach ($g in @(Get-PimGuardLimitCatalog)) {
                if ("$($g.guardId)" -eq 'engine.disable-guard') { $disableCap = [int]$g.default }
                if ("$($g.guardId)" -eq 'engine.remove-budget') { $removeCap = [int]$g.default }
            }
        } catch { }
    }
    @(
        # DATA-PIM-003: the safety KNOBS of the engine. A weakening change alerts.
        [ordered]@{ key = 'AccountDisableEnabled'; kind = 'knob'; type = 'flag'; default = $null; failSafe = $false
                    global = 'PIM_AccountDisableEnabled'; legacyEnv = @('PIM_AccountDisableEnabled'); weakens = 'on'; alertOn = 'weaken'
                    label = 'Account disable'; help = 'On: the engine may disable admin accounts (inside the account-disable limit). Off: it disables none. Not set: on in a test tenant, off in a production tenant. A failed read counts as OFF.' }
        [ordered]@{ key = 'DisableMaxCount'; kind = 'knob'; type = 'count'; default = $null; failSafe = $disableCap
                    global = 'PIM_DisableMaxCount'; legacyEnv = @('PIM_DisableMaxCount'); weakens = 'higher'; alertOn = 'weaken'
                    label = 'Lower the account-disable limit to'; help = "Can only LOWER the limit set on Operations > Guards (0 stops every disable). Not set: the Guards limit applies. A failed read applies the shipped limit ($disableCap)." }
        [ordered]@{ key = 'RemoveMaxCount'; kind = 'knob'; type = 'count'; default = $null; failSafe = $removeCap
                    global = 'PIM_RemoveMaxCount'; legacyEnv = @('PIM_RemoveMaxCount'); weakens = 'higher'; alertOn = 'weaken'
                    label = 'Lower the removal budget to'; help = "Can only LOWER the removal budget set on Operations > Guards (0 stops every removal). Not set: the Guards budget applies. A failed read applies the shipped budget ($removeCap)." }
        [ordered]@{ key = 'TestTenantIds'; kind = 'knob'; type = 'ids'; default = @(); failSafe = @()
                    global = 'PIM_TestTenantIds'; legacyEnv = @('PIM_TestTenantIds'); weakens = 'added'; alertOn = 'weaken'
                    label = 'Test tenants'; help = 'Tenant ids that count as TEST: destructive features default ON there. Empty: every tenant is production. A failed read counts no tenant as test.' }
        [ordered]@{ key = 'AlertRecipient'; kind = 'knob'; type = 'emails'; default = @(); failSafe = @()
                    global = 'PIM_AlertRecipient'; legacyEnv = @('PIM_AlertRecipient'); weakens = 'removed'; alertOn = 'weaken'
                    label = 'Also page these addresses when a guard trips'; help = 'Added to the Alerting recipients. A failed read pages the Alerting recipients only.' }
        # DATA-PIM-004: the DOORS of PIM Manager (framework 12.35 API-DOOR-1 / MCP-DOOR-1, AUTH-MODERN-1). Every change alerts.
        [ordered]@{ key = 'ApiAppsOpen'; kind = 'door'; type = 'bool'; default = $false; failSafe = $false
                    global = 'PIM_ApiAppsOpen'; legacyEnv = @('PIM_API_APPS_OPEN'); weakens = 'on'; alertOn = 'change'
                    label = 'REST application API (/api/app)'; help = 'Closed (the default): every /api/app call answers 404. A failed read counts as CLOSED.' }
        [ordered]@{ key = 'McpOpen'; kind = 'door'; type = 'bool'; default = $false; failSafe = $false
                    global = 'PIM_McpOpen'; legacyEnv = @('PIM_MCP_OPEN'); weakens = 'on'; alertOn = 'change'
                    label = 'MCP server (/mcp)'; help = 'Closed (the default): /mcp answers 404. A failed read counts as CLOSED.' }
        [ordered]@{ key = 'HostedIdTokenFallback'; kind = 'door'; type = 'bool'; default = $true; failSafe = $true
                    global = 'PIM_HostedIdTokenFallback'; legacyEnv = @('PIM_HOSTED_ID_TOKEN_FALLBACK'); weakens = 'on'; alertOn = 'change'
                    label = 'Sign-in: accept the ID token when no access token is present'; help = 'On (the shipped default) for an install whose sign-in does not request the API scope yet. A failed read keeps the shipped default (on).' }
    )
}

function Get-PimGovernedSettingDefinition {
    <# PURE. The definition of -Key, also by its global name (PIM_AccountDisableEnabled) or a legacy env name. $null when unknown. #>
    param([Parameter(Mandatory)][string]$Key)
    $k = "$Key".Trim()
    foreach ($d in @(Get-PimGovernedSettingCatalog)) {
        if ("$($d.key)" -ieq $k -or "$($d.global)" -ieq $k -or (@($d.legacyEnv) | Where-Object { "$_" -ieq $k })) { return $d }
    }
    return $null
}

function ConvertTo-PimGovernedSettingValue {
    <#
      PURE. One raw value -> @{ ok; set; value; error } for -Definition. set = $false: "not set" (null / blank / empty list).
      -ForWrite is strict (a flag / bool must be a real boolean, a count a whole number, every list entry well formed);
      without it the reading is lenient the way the old readers were (the words true / 1 / yes / on).
    #>
    param([Parameter(Mandatory)][object]$Definition, [AllowNull()][object]$Value, [switch]$ForWrite)
    $d = $Definition
    $bad = { param($why) [pscustomobject]@{ ok = $false; set = $false; value = $null; error = "$why" } }
    $unset = [pscustomobject]@{ ok = $true; set = $false; value = $null; error = '' }
    if ($null -eq $Value) { return $unset }
    if ($Value -is [string] -and -not $Value.Trim()) { return $unset }
    switch ("$($d.type)") {
        { $_ -in @('flag', 'bool') } {
            if ($Value -is [bool]) { return [pscustomobject]@{ ok = $true; set = $true; value = [bool]$Value; error = '' } }
            if ($ForWrite) { return (& $bad 'true or false (a JSON boolean) is required') }
            $s = "$Value".Trim().ToLowerInvariant()
            if ($s -in @('1', 'true', 'yes', 'y', 'on', 'enable', 'enabled')) { return [pscustomobject]@{ ok = $true; set = $true; value = $true; error = '' } }
            if ($s -in @('0', 'false', 'no', 'n', 'off', 'disable', 'disabled')) { return [pscustomobject]@{ ok = $true; set = $true; value = $false; error = '' } }
            return (& $bad "'$s' is neither true nor false")
        }
        'count' {
            $n = 0
            if ($Value -is [int] -or $Value -is [long]) { $n = [long]$Value }
            elseif ($Value -is [double] -or $Value -is [decimal]) { if ([math]::Floor([double]$Value) -ne [double]$Value) { return (& $bad 'a whole number is required') }; $n = [long]$Value }
            elseif ($ForWrite) { return (& $bad 'a whole number (a JSON number) is required') }
            elseif (-not [long]::TryParse("$Value".Trim(), [ref]$n)) { return (& $bad "'$Value' is not a whole number") }
            if ($n -lt 0) { if ($ForWrite) { return (& $bad 'must be 0 or more') }; $n = 0 }   # a negative read counts as 0, the stricter reading
            if ($n -gt 100000) { return (& $bad 'the number is too large') }
            return [pscustomobject]@{ ok = $true; set = $true; value = [int]$n; error = '' }
        }
        { $_ -in @('ids', 'emails') } {
            $items = New-Object System.Collections.Generic.List[string]
            $src = if ($Value -is [string]) { @("$Value" -split '[,;|\s]+') } else { @($Value) }
            foreach ($x in $src) {
                if ($null -eq $x) { continue }
                if ($ForWrite -and -not ($x -is [string])) { return (& $bad 'every entry must be text') }
                $t = "$x".Trim().ToLowerInvariant()
                if (-not $t) { continue }
                # a read keeps an entry as it is written (the old readers compared text); a WRITE takes well-formed entries only
                if ("$($d.type)" -eq 'ids') {
                    $gid = [guid]::Empty
                    if ([guid]::TryParse($t, [ref]$gid)) { $t = $gid.ToString() } elseif ($ForWrite) { return (& $bad "'$t' is not a tenant id (a GUID)") }
                } elseif ($ForWrite -and $t -notmatch '^[^@\s<>"'',;]+@[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$') { return (& $bad "'$t' is not an e-mail address") }
                if (-not $items.Contains($t)) { $items.Add($t) }
            }
            if ($items.Count -gt 50) { return (& $bad 'at most 50 entries') }
            if ($items.Count -eq 0) { return $unset }
            return [pscustomobject]@{ ok = $true; set = $true; value = @($items.ToArray()); error = '' }
        }
    }
    return (& $bad "unknown type '$($d.type)'")
}

function ConvertTo-PimGovernedSettingJson {
    <# PURE. A checked value -> the exact JSON text stored; $null for "not set". A list is always a JSON array. #>
    param([Parameter(Mandatory)][object]$Definition, [AllowNull()][object]$Value)
    if ($null -eq $Value) { return $null }
    switch ("$($Definition.type)") {
        { $_ -in @('flag', 'bool') } { if ([bool]$Value) { return 'true' } else { return 'false' } }
        'count' { return ([int]$Value).ToString([Globalization.CultureInfo]::InvariantCulture) }
        default {
            $a = @(@($Value) | Where-Object { "$_".Trim() })
            if ($a.Count -eq 0) { return $null }
            return ('[' + (@($a | ForEach-Object { ConvertTo-Json -InputObject "$_" -Compress }) -join ',') + ']')
        }
    }
}

function ConvertFrom-PimGovernedSettingJson {
    <#
      PURE. Stored JSON text -> @{ ok; set; value; error } (ConvertTo-PimGovernedSettingValue of the parsed value). A switch
      (flag / bool) counts from the store ONLY as a real JSON boolean -- what the one writer stores; the text "true", 1 or
      "on" in a row is NOT usable (the fail-safe value applies), so a hand-made row cannot open a door.
    #>
    param([Parameter(Mandatory)][object]$Definition, [AllowNull()][object]$Json)
    if ($null -eq $Json -or $Json -is [System.DBNull] -or -not "$Json".Trim()) { return [pscustomobject]@{ ok = $true; set = $false; value = $null; error = '' } }
    $v = $null
    try { $v = ConvertFrom-Json -InputObject "$Json" } catch { return [pscustomobject]@{ ok = $false; set = $false; value = $null; error = 'the stored value is not JSON' } }
    $strict = ("$($Definition.type)" -in @('flag', 'bool'))
    return (ConvertTo-PimGovernedSettingValue -Definition $Definition -Value $v -ForWrite:$strict)
}

function Test-PimGovernedSettingWeakens {
    <#
      PURE. Does the change -Before -> -After (typed values, $null = not set) WEAKEN the control? -> @{ weakens; why }.
        on       now true where it was not (for a flag: an explicit OFF that is cleared weakens too -- not set may mean on)
        higher   a cap that is raised, or removed (not set = no lowering at all)
        added    an entry added to the list
        removed  an entry removed from the list
    #>
    param([Parameter(Mandatory)][object]$Definition, [AllowNull()][object]$Before, [AllowNull()][object]$After)
    $d = $Definition
    switch ("$($d.weakens)") {
        'on' {
            if ($After -eq $true -and $Before -ne $true) { return [pscustomobject]@{ weakens = $true; why = "$($d.key) switched ON" } }
            if ("$($d.type)" -eq 'flag' -and $Before -eq $false -and $null -eq $After) { return [pscustomobject]@{ weakens = $true; why = "$($d.key): the explicit OFF was cleared (not set is ON in a test tenant)" } }
        }
        'higher' {
            if ($null -ne $Before -and $null -eq $After) { return [pscustomobject]@{ weakens = $true; why = "$($d.key): the lower limit of $Before was removed" } }
            if ($null -ne $Before -and $null -ne $After -and [int]$After -gt [int]$Before) { return [pscustomobject]@{ weakens = $true; why = "$($d.key) raised from $Before to $After" } }
        }
        'added' {
            $b = @(@($Before) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().ToLowerInvariant() })
            $new = @(@($After) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $b -notcontains $_ })
            if ($new.Count) { return [pscustomobject]@{ weakens = $true; why = "$($d.key): added $($new -join ', ')" } }
        }
        'removed' {
            $a = @(@($After) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().ToLowerInvariant() })
            $gone = @(@($Before) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $a -notcontains $_ })
            if ($gone.Count) { return [pscustomobject]@{ weakens = $true; why = "$($d.key): removed $($gone -join ', ')" } }
        }
    }
    return [pscustomobject]@{ weakens = $false; why = '' }
}

# ---- the SQL ----------------------------------------------------------------------------------------------------------
function Get-PimGovernedSettingTableDdl {
    <# PURE. The temporal table + its history table. Idempotent (IF OBJECT_ID ... IS NULL). One batch. #>
@"
IF SCHEMA_ID('pim') IS NULL EXEC ('CREATE SCHEMA pim');
IF OBJECT_ID('pim.Setting') IS NULL
BEGIN
    CREATE TABLE pim.Setting (
        Scope       NVARCHAR(20)  NOT NULL CONSTRAINT DF_pim_Setting_Scope DEFAULT N'install',
        ScopeId     NVARCHAR(100) NOT NULL CONSTRAINT DF_pim_Setting_ScopeId DEFAULT N'self',
        [Key]       NVARCHAR(200) NOT NULL,
        ValueJson   NVARCHAR(MAX) NULL,
        ChangedBy   NVARCHAR(200) NOT NULL,
        Reason      NVARCHAR(400) NOT NULL,
        ChangedUtc  DATETIME2     NOT NULL CONSTRAINT DF_pim_Setting_Changed DEFAULT SYSUTCDATETIME(),
        ValidFrom   DATETIME2 GENERATED ALWAYS AS ROW START HIDDEN NOT NULL,
        ValidTo     DATETIME2 GENERATED ALWAYS AS ROW END HIDDEN NOT NULL,
        PERIOD FOR SYSTEM_TIME (ValidFrom, ValidTo),
        CONSTRAINT PK_pim_Setting PRIMARY KEY (Scope, ScopeId, [Key]),
        CONSTRAINT CK_pim_Setting_Scope CHECK (Scope IN (N'install'))
    ) WITH (SYSTEM_VERSIONING = ON (HISTORY_TABLE = pim.SettingHistory));
END
"@
}

function Get-PimGovernedSettingWriterTriggerSql {
    <# PURE. The one-writer guard: an AFTER trigger that refuses any write not made by pim.usp_SettingSet. Its own batch. #>
@"
CREATE OR ALTER TRIGGER pim.TR_Setting_OneWriter ON pim.Setting
AFTER INSERT, UPDATE, DELETE
AS
BEGIN
    SET NOCOUNT ON;
    IF ISNULL(TRY_CONVERT(INT, SESSION_CONTEXT(N'pim_setting_writer')), 0) <> 1
        THROW 51100, 'pim.Setting is written only by pim.usp_SettingSet: nothing was changed.', 1;
END
"@
}

function Get-PimGovernedSettingProcedureSql {
    <#
      PURE. pim.usp_SettingSet -- THE ONE WRITER. One transaction: read the value before (locked), write the row (or
      nothing when it is byte-for-byte unchanged), write the audit row (pim.AuditEvents, Action 'setting.change'), and
      return @changed / @beforeJson / @afterJson. ChangedBy and Reason are required. @ValueJson NULL = not set.
      Its own batch (CREATE OR ALTER keeps the grants).
    #>
    $act = Get-PimGovernedSettingAuditAction
@"
CREATE OR ALTER PROCEDURE pim.usp_SettingSet
    @Scope NVARCHAR(20), @ScopeId NVARCHAR(100), @Key NVARCHAR(200), @ValueJson NVARCHAR(MAX),
    @ChangedBy NVARCHAR(200), @Reason NVARCHAR(400), @ActorSource NVARCHAR(100) = NULL
AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    -- DATA-IN-SQL-1 marker v1
    IF @ChangedBy IS NULL OR LTRIM(RTRIM(@ChangedBy)) = N'' THROW 51101, 'pim.usp_SettingSet: ChangedBy is required.', 1;
    IF @Reason IS NULL OR LTRIM(RTRIM(@Reason)) = N'' THROW 51102, 'pim.usp_SettingSet: Reason is required.', 1;
    IF @Key IS NULL OR LTRIM(RTRIM(@Key)) = N'' THROW 51103, 'pim.usp_SettingSet: Key is required.', 1;
    IF @ValueJson IS NOT NULL AND ISJSON(@ValueJson) = 0 AND TRY_CONVERT(FLOAT, @ValueJson) IS NULL AND @ValueJson NOT IN (N'true', N'false')
        THROW 51104, 'pim.usp_SettingSet: ValueJson is not JSON.', 1;
    DECLARE @before NVARCHAR(MAX) = NULL, @had BIT = 0;
    BEGIN TRANSACTION;
        SELECT @before = ValueJson, @had = 1 FROM pim.Setting WITH (UPDLOCK, HOLDLOCK)
         WHERE Scope = @Scope AND ScopeId = @ScopeId AND [Key] = @Key;
        IF @had = 1 AND ((@before IS NULL AND @ValueJson IS NULL)
                         OR (@before IS NOT NULL AND @ValueJson IS NOT NULL AND CAST(@before AS VARBINARY(MAX)) = CAST(@ValueJson AS VARBINARY(MAX))))
        BEGIN
            COMMIT TRANSACTION;
            SELECT CAST(0 AS BIT) AS changed, @before AS beforeJson, @ValueJson AS afterJson, CAST(1 AS BIT) AS existed;
            RETURN;
        END
        EXEC sp_set_session_context N'pim_setting_writer', 1;
        IF @had = 1
            UPDATE pim.Setting SET ValueJson = @ValueJson, ChangedBy = @ChangedBy, Reason = @Reason, ChangedUtc = SYSUTCDATETIME()
             WHERE Scope = @Scope AND ScopeId = @ScopeId AND [Key] = @Key;
        ELSE
            INSERT pim.Setting (Scope, ScopeId, [Key], ValueJson, ChangedBy, Reason, ChangedUtc)
            VALUES (@Scope, @ScopeId, @Key, @ValueJson, @ChangedBy, @Reason, SYSUTCDATETIME());
        EXEC sp_set_session_context N'pim_setting_writer', NULL;
        INSERT pim.AuditEvents (Actor, ActorSource, Action, Target, BeforeJson, AfterJson, Result)
        VALUES (@ChangedBy, @ActorSource, N'$act', @Key,
                N'{"value":' + ISNULL(@before, N'null') + N',"existed":' + CASE WHEN @had = 1 THEN N'true' ELSE N'false' END + N'}',
                N'{"value":' + ISNULL(@ValueJson, N'null') + N',"reason":"' + STRING_ESCAPE(@Reason, 'json') + N'"}',
                N'ok');
    COMMIT TRANSACTION;
    SELECT CAST(1 AS BIT) AS changed, @before AS beforeJson, @ValueJson AS afterJson, @had AS existed;
END
"@
}

function Initialize-PimGovernedSettingStore {
    <#
      Creates the table, the one-writer trigger and the procedure. Idempotent. NEVER throws (a store must still open):
      the result says what is in place. -Exec { param($sql) } is the test seam.
    #>
    param([AllowEmptyString()][string]$ConnectionString = '', [scriptblock]$Exec = $null)
    $run = if ($Exec) { $Exec } else { $csI = $ConnectionString; { param($sql) [void](Invoke-PimSqlNonQuery -ConnectionString $csI -Sql $sql) } }
    $done = New-Object System.Collections.Generic.List[string]; $err = ''
    foreach ($step in @(@('table', (Get-PimGovernedSettingTableDdl)), @('trigger', (Get-PimGovernedSettingWriterTriggerSql)), @('procedure', (Get-PimGovernedSettingProcedureSql)))) {
        try { & $run $step[1]; $done.Add($step[0]) }
        catch { $err = "$($step[0]): " + ((("$($_.Exception.Message)") -split "`n")[0]).Trim(); break }
    }
    if ($err) { Write-Warning "[store] the protection settings table pim.Setting is not complete -- $err. The governed settings read their fail-safe values until it is." }
    return [pscustomobject]@{ ok = (-not $err); done = @($done.ToArray()); error = $err }
}

function Read-PimGovernedSettingRows {
    <# The stored rows of this install: hashtable Key -> ValueJson text ($null for a row with no value). THROWS when the store cannot be read. -Query { param($sql, $params) } is the test seam. #>
    param([AllowEmptyString()][string]$ConnectionString = '', [scriptblock]$Query = $null)
    $sql = 'SELECT [Key], ValueJson FROM pim.Setting WHERE Scope = @s AND ScopeId = @sid;'
    $p = @{ s = (Get-PimGovernedSettingScope); sid = (Get-PimGovernedSettingScopeId) }
    $rows = if ($Query) { @(& $Query $sql $p) } else { @(Invoke-PimSqlQuery -ConnectionString $ConnectionString -Sql $sql -Parameters $p) }
    $out = @{}
    foreach ($r in $rows) { if ($null -ne $r) { $out["$($r.Key)"] = $(if ($null -eq $r.ValueJson -or $r.ValueJson -is [System.DBNull]) { $null } else { "$($r.ValueJson)" }) } }
    return $out
}

function Update-PimGovernedSettingCache {
    <#
      Read the governed rows into $global:PIM_GovernedSettings = @{ ok; rows; atUtc; error }. NEVER throws: a failed read
      is recorded as ok = $false, which makes every governed key read its failSafe value until the next good read.
    #>
    param([AllowEmptyString()][string]$ConnectionString = '', [scriptblock]$Query = $null)
    $c = @{ ok = $false; rows = @{}; atUtc = [datetime]::UtcNow; error = '' }
    try {
        if (-not $Query -and -not "$ConnectionString".Trim()) { throw 'no store connection' }
        $c.rows = Read-PimGovernedSettingRows -ConnectionString $ConnectionString -Query $Query
        $c.ok = $true
    } catch {
        $c.error = ((("$($_.Exception.Message)") -split "`n")[0]).Trim()
        Write-Warning "[settings] the governed settings (pim.Setting) could not be read ($($c.error)) -- every one of them reads its fail-safe value."
    }
    $global:PIM_GovernedSettings = $c
    return $c
}

function Get-PimGovernedSettingState {
    <#
      The value of -Key in THIS process and where it comes from: @{ key; value; source; set; error }.
        source 'process' | 'store' | 'default' | 'failsafe'. See the read order at the top of this file.
      -ConnectionString + -MaxAgeSeconds: refresh the cache first when it is older than that (the Manager's 15 s cache).
      THROWS on a key that is not in the catalog (a programming error).
    #>
    param([Parameter(Mandatory)][string]$Key, [string]$ConnectionString = '', [int]$MaxAgeSeconds = -1)
    $d = Get-PimGovernedSettingDefinition -Key $Key
    if ($null -eq $d) { throw "Get-PimGovernedSettingState: '$Key' is not a governed setting (engine/_shared/PIM-GovernedSettings.ps1)" }
    $mk = { param($v, $src, $set, $err) [pscustomobject]@{ key = "$($d.key)"; value = $v; source = $src; set = [bool]$set; error = "$err"; default = $d.default; failSafe = $d.failSafe } }
    if ("$($d.global)") {
        $g = Get-Variable -Name "$($d.global)" -Scope Global -ValueOnly -ErrorAction SilentlyContinue
        $gc = ConvertTo-PimGovernedSettingValue -Definition $d -Value $g
        if ($gc.ok -and $gc.set) { return (& $mk $gc.value 'process' $true '') }
    }
    if ($MaxAgeSeconds -ge 0 -and "$ConnectionString".Trim()) {
        $c0 = $global:PIM_GovernedSettings
        $stale = (-not ($c0 -is [System.Collections.IDictionary])) -or (-not ($c0['atUtc'] -is [datetime])) -or (([datetime]::UtcNow - [datetime]$c0['atUtc']).TotalSeconds -ge $MaxAgeSeconds)
        if ($stale) { [void](Update-PimGovernedSettingCache -ConnectionString $ConnectionString) }
    }
    $c = $global:PIM_GovernedSettings
    if (-not ($c -is [System.Collections.IDictionary])) { return (& $mk $d.default 'default' $false '') }   # no store read in this process
    if (-not [bool]$c['ok']) { return (& $mk $d.failSafe 'failsafe' $false "the store could not be read: $($c['error'])") }
    $rows = $c['rows']
    if (-not ($rows -is [System.Collections.IDictionary]) -or -not $rows.Contains("$($d.key)")) { return (& $mk $d.default 'default' $false '') }
    $sv = ConvertFrom-PimGovernedSettingJson -Definition $d -Json $rows["$($d.key)"]
    if (-not $sv.ok) { return (& $mk $d.failSafe 'failsafe' $false "the stored value is not usable: $($sv.error)") }
    if (-not $sv.set) { return (& $mk $d.default 'default' $false '') }
    return (& $mk $sv.value 'store' $true '')
}

function Get-PimGovernedSettingValue {
    <# The typed value of -Key (see Get-PimGovernedSettingState). For a list wrap the call in @( ). #>
    param([Parameter(Mandatory)][string]$Key, [string]$ConnectionString = '', [int]$MaxAgeSeconds = -1)
    return (Get-PimGovernedSettingState -Key $Key -ConnectionString $ConnectionString -MaxAgeSeconds $MaxAgeSeconds).value
}

function Send-PimGovernedSettingAlert {
    <#
      Raise the safety alert for one governed change. NEVER throws. Through Send-PimSafetyAlert (PIM-DisableGuard.ps1:
      the alert recipients + the alert feed) when it is loaded; else the change is recorded in the alert feed only
      (New-PimAlertRecord / Write-PimAlertFeedSql) and the result says it was not mailed. -Send { param($title, $detail) }
      is the test seam. Returns @{ raised; status; detail }.
    #>
    param([Parameter(Mandatory)][object]$Definition, [AllowNull()][object]$Before, [AllowNull()][object]$After,
          [string]$ChangedBy = '', [string]$Reason = '', [string]$Why = '', [string]$ConnectionString = '', [scriptblock]$Send = $null)
    $d = $Definition
    $fmt = { param($v) if ($null -eq $v) { 'not set' } elseif ($v -is [bool]) { if ($v) { 'on' } else { 'off' } } else { (@($v) -join ', ') } }
    $title = "Protection setting changed: $($d.label)"
    $detail = ("{0} ({1}) was changed from '{2}' to '{3}' by {4}. Reason: {5}.{6}" -f $d.label, $d.key, (& $fmt $Before), (& $fmt $After), $(if ($ChangedBy) { $ChangedBy } else { 'an unknown actor' }), $(if ($Reason) { $Reason } else { '-' }), $(if ($Why) { " This weakens a control: $Why." } else { '' }))
    try {
        if ($Send) { $r = & $Send $title $detail; return [pscustomobject]@{ raised = $true; status = "$(if ($r -and $r.status) { $r.status } else { 'sent' })"; detail = $detail } }
        if (Get-Command Send-PimSafetyAlert -ErrorAction SilentlyContinue) {
            $r = Send-PimSafetyAlert -Title $title -Detail $detail -Event 'setting-change' -Tab 'settings' -SwallowScope 'governed-setting-alert' -DebounceMinutes 0 `
                     -Headline 'A protection setting of PIM Manager was changed.' -Action 'Check that the change was intended. Every change is in the audit trail (setting.change).' `
                     -Who 'A SuperAdmin' -Problem $detail -Todo 'Confirm the change, or set it back on the Settings page.'
            return [pscustomobject]@{ raised = $true; status = "$($r.status)"; detail = $detail }
        }
        if ("$ConnectionString".Trim() -and (Get-Command New-PimAlertRecord -ErrorAction SilentlyContinue) -and (Get-Command Write-PimAlertFeedSql -ErrorAction SilentlyContinue)) {
            $sr = [ordered]@{ event = 'setting-change'; fired = $true; sent = 0; recipients = @(); reason = 'the mail sender is not loaded in this process' }
            [void](Write-PimAlertFeedSql -ConnectionString $ConnectionString -Record (New-PimAlertRecord -Event 'setting-change' -Title $title -Detail $detail -LinkTab 'settings' -SendResult $sr -Instance 'manager'))
            return [pscustomobject]@{ raised = $true; status = 'recorded'; detail = $detail }
        }
        Write-Warning "[settings] $title -- the alert could not be raised in this process (no sender, no feed): $detail"
        return [pscustomobject]@{ raised = $false; status = 'no-sender'; detail = $detail }
    } catch {
        Write-Warning "[settings] $title -- the alert failed: $($_.Exception.Message)"
        return [pscustomobject]@{ raised = $false; status = 'failed'; detail = $detail }
    }
}

function Set-PimGovernedSetting {
    <#
      THE WRITER (the only one): checks -Value against the definition (strict), writes it through pim.usp_SettingSet
      (which writes the audit row), reads the cache again, and raises the alert when the change weakens the control
      (a door: on every change). -Reset writes "not set". NEVER throws; returns
        @{ ok; changed; key; before; after; weakens; why; alert; error }.
      -ChangedBy and -Reason are required (the procedure refuses without them).
      Seams: -Exec { param($sql, $params) -> rows } replaces SQL; -Send replaces the alert sender.
    #>
    param([Parameter(Mandatory)][string]$Key, [AllowNull()][object]$Value, [switch]$Reset,
          [Parameter(Mandatory)][string]$ChangedBy, [Parameter(Mandatory)][string]$Reason, [string]$ActorSource = '',
          [string]$ConnectionString = '', [scriptblock]$Exec = $null, [scriptblock]$Send = $null, [switch]$NoAlert)
    $res = [ordered]@{ ok = $false; changed = $false; key = $Key; before = $null; after = $null; weakens = $false; why = ''; alert = $null; error = '' }
    $d = Get-PimGovernedSettingDefinition -Key $Key
    if ($null -eq $d) { $res.error = "'$Key' is not a governed setting"; return [pscustomobject]$res }
    $res.key = "$($d.key)"
    if (-not "$ChangedBy".Trim() -or -not "$Reason".Trim()) { $res.error = 'who changes it and why are both required'; return [pscustomobject]$res }
    $json = $null; $typed = $null
    if (-not $Reset) {
        $c = ConvertTo-PimGovernedSettingValue -Definition $d -Value $Value -ForWrite
        if (-not $c.ok) { $res.error = "$($c.error)"; return [pscustomobject]$res }
        if ($c.set) { $typed = $c.value; $json = ConvertTo-PimGovernedSettingJson -Definition $d -Value $c.value }
    }
    $sql = 'EXEC pim.usp_SettingSet @Scope = @s, @ScopeId = @sid, @Key = @k, @ValueJson = @v, @ChangedBy = @by, @Reason = @why, @ActorSource = @src;'
    $p = @{ s = (Get-PimGovernedSettingScope); sid = (Get-PimGovernedSettingScopeId); k = "$($d.key)"; v = $json; by = "$ChangedBy".Trim(); why = "$Reason".Trim(); src = $(if ("$ActorSource".Trim()) { "$ActorSource".Trim() } else { $null }) }
    $row = $null
    try {
        $rows = if ($Exec) { @(& $Exec $sql $p) } else { @(Invoke-PimSqlQuery -ConnectionString $ConnectionString -Sql $sql -Parameters $p) }
        $row = @($rows | Where-Object { $null -ne $_ })[0]
    } catch { $res.error = "not saved: " + ((("$($_.Exception.Message)") -split "`n")[0]).Trim(); return [pscustomobject]$res }
    if ($null -eq $row) { $res.error = 'not saved: the procedure returned no result'; return [pscustomobject]$res }
    $bv = ConvertFrom-PimGovernedSettingJson -Definition $d -Json $row.beforeJson
    $res.before = $(if ($bv.ok -and $bv.set) { $bv.value } else { $null })
    $res.after = $typed
    $res.changed = [bool]$row.changed
    $res.ok = $true
    # the cache of this process reads the new value at once
    if ($global:PIM_GovernedSettings -is [System.Collections.IDictionary] -and [bool]$global:PIM_GovernedSettings['ok'] -and $global:PIM_GovernedSettings['rows'] -is [System.Collections.IDictionary]) {
        $global:PIM_GovernedSettings['rows']["$($d.key)"] = $json
    }
    if ($res.changed) {
        $w = Test-PimGovernedSettingWeakens -Definition $d -Before $res.before -After $res.after
        $res.weakens = [bool]$w.weakens; $res.why = "$($w.why)"
        if (-not $NoAlert -and ($res.weakens -or "$($d.alertOn)" -eq 'change')) {
            $res.alert = Send-PimGovernedSettingAlert -Definition $d -Before $res.before -After $res.after -ChangedBy $ChangedBy -Reason $Reason -Why $res.why -ConnectionString $ConnectionString -Send $Send
        }
    }
    return [pscustomobject]$res
}

# ---- DATA-IN-SQL-1 point 3: the copy from an environment, kept in step on every run (never weaker) -------------------
function Get-PimGovernedSettingMirrorActor { <# PURE. LITERAL. ChangedBy of every row the copy writes: the rows it owns. #> 'system:updater' }

function Read-PimGovernedSettingOwners {
    <# Who last wrote each stored row of this install: hashtable Key -> ChangedBy. THROWS when the store cannot be read. -Query { param($sql, $params) } is the test seam. #>
    param([AllowEmptyString()][string]$ConnectionString = '', [scriptblock]$Query = $null)
    $sql = 'SELECT [Key], ChangedBy FROM pim.Setting WHERE Scope = @s AND ScopeId = @sid;'
    $p = @{ s = (Get-PimGovernedSettingScope); sid = (Get-PimGovernedSettingScopeId) }
    $rows = if ($Query) { @(& $Query $sql $p) } else { @(Invoke-PimSqlQuery -ConnectionString $ConnectionString -Sql $sql -Parameters $p) }
    $out = @{}
    foreach ($r in $rows) { if ($null -ne $r) { $out["$($r.Key)"] = "$($r.ChangedBy)" } }
    return $out
}

function Import-PimGovernedSettingsFromEnvironment {
    <#
      Run by the updater (step 2-ds) on EVERY run. The knobs and doors read ONLY pim.Setting (an environment value is never
      read for a value); the copy keeps its OWN rows in step with the environments, idempotent, but only ever TIGHTER once a
      row exists: a change that would weaken a protection is withheld (said, counted 'withheld') -- only a SuperAdmin on the
      Settings page weakens one (audited, alerted). For every governed key:
        * set in one of -Sources, no row yet          -> INSERTED through pim.usp_SettingSet (ChangedBy 'system:updater',
                                                          the Reason names the variable and the source: the audit row)
        * set, a row the copy wrote, another value     -> UPDATED the same way when it does not weaken; else withheld
        * set, a row the copy wrote, the same value    -> nothing written
        * NOT set anywhere, a row the copy wrote       -> CLEARED to "not set" (never deleted: pim.SettingHistory keeps the
                                                          old value) -- only when every source was read (-SourcesComplete)
                                                          and clearing does not weaken; else withheld
        * a row written by anybody else                -> never touched (the line says so)
        * who wrote the rows cannot be read            -> a row that exists is not touched this run (new keys still copied)
      Every write is read back and compared. Two sources that disagree: the value that APPLIED BEFORE wins -- an engine knob
      takes the engine job's value (role 'engine'), a door the Manager app's (role 'manager'); otherwise the first listed --
      and a WARNING is recorded in the result (warnings[] and a line; no alert, no block). A value
      that is not usable is NOT copied (the row stays as it is). NEVER throws: a failed copy is said (ok = $false) and
      nothing else is affected. Returns @{ ok; imported; updated; cleared; kept; skipped; withheld; warnings[]; lines[] }.
        -Sources  @( @{ name = 'the PIM Manager app'; role = 'manager'; values = @{ PIM_API_APPS_OPEN = '1'; ... } }, ... ) in
                  priority order after the role rule (role: 'engine' | 'manager' | absent).
      Seams: -ReadRows { } -> hashtable Key -> json; -ReadOwners { } -> hashtable Key -> ChangedBy (with -ReadRows and no
      -ReadOwners, who wrote a row is unknown: existing rows are not touched); -Exec as Set-PimGovernedSetting.
    #>
    param([object[]]$Sources = @(), [string]$ConnectionString = '', [scriptblock]$ReadRows = $null, [scriptblock]$Exec = $null,
          [scriptblock]$ReadOwners = $null, [bool]$SourcesComplete = $true)
    $out = [ordered]@{ ok = $true; imported = 0; updated = 0; cleared = 0; kept = 0; skipped = 0; withheld = 0; warnings = @(); lines = @() }
    $lines = New-Object System.Collections.Generic.List[string]
    $warn = [System.Collections.Generic.List[string]]::new()
    $mine = Get-PimGovernedSettingMirrorActor
    $rows = $null
    try { $rows = if ($ReadRows) { & $ReadRows } else { Read-PimGovernedSettingRows -ConnectionString $ConnectionString } }
    catch { $out.ok = $false; $lines.Add("governed settings: the store could not be read, nothing copied this run ($((("$($_.Exception.Message)") -split "`n")[0]))"); $out.lines = @($lines.ToArray()); return [pscustomobject]$out }
    if (-not ($rows -is [System.Collections.IDictionary])) { $rows = @{} }
    $owners = $null
    try { $owners = if ($ReadOwners) { & $ReadOwners } elseif (-not $ReadRows) { Read-PimGovernedSettingOwners -ConnectionString $ConnectionString } else { $null } }
    catch { $owners = $null; $out.ok = $false; $lines.Add("governed settings: who wrote the stored values could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) -- values already in the table are not re-synced this run") }
    if ($null -ne $owners -and -not ($owners -is [System.Collections.IDictionary])) { $owners = $null }
    $readBack = { param($k) $rb = if ($ReadRows) { & $ReadRows } else { Read-PimGovernedSettingRows -ConnectionString $ConnectionString }; $rb[$k] }
    foreach ($d in @(Get-PimGovernedSettingCatalog)) {
        $key = "$($d.key)"
        $has = $rows.Contains($key)
        $cur = if ($has) { $rows[$key] } else { $null }
        $own = if ($null -ne $owners -and $owners.Contains($key)) { "$($owners[$key])" } else { '' }
        $isMine = ($has -and $own -ceq $mine)
        $found = @()
        # The value that APPLIED BEFORE wins: an engine knob was read by the engine job from its own environment, a door by the
        # Manager app from its own. A source marked with that role is taken first, whatever order the sources were listed in;
        # the rest keep their order. (A source without a role: the listed order alone, as before.)
        $wantRole = if ("$($d.kind)" -eq 'door') { 'manager' } else { 'engine' }
        $ordered = @(@($Sources | Where-Object { $null -ne $_ -and "$(Get-PimGovernedSourceRole $_)" -eq $wantRole }) + @($Sources | Where-Object { $null -ne $_ -and "$(Get-PimGovernedSourceRole $_)" -ne $wantRole }))
        foreach ($s in $ordered) {
            if ($null -eq $s) { continue }
            $vals = $s.values
            foreach ($en in @($d.legacyEnv)) {
                $v = $null
                if ($vals -is [System.Collections.IDictionary]) { if ($vals.Contains($en)) { $v = $vals[$en] } } elseif ($vals -and $vals.PSObject.Properties[$en]) { $v = $vals.PSObject.Properties[$en].Value }
                if ($null -ne $v -and "$v".Trim()) { $found += [pscustomobject]@{ source = "$($s.name)"; env = $en; raw = "$v".Trim() } }
            }
        }
        # Two environments that hold DIFFERENT values for one setting: a warning in the result, every run it is so (no alert,
        # no block) -- the value that applied before is the one copied.
        if ($found.Count -gt 1) {
            $fz = @($found | ForEach-Object { $o0 = ConvertTo-PimGovernedSettingValue -Definition $d -Value $_.raw; if ($o0.ok -and $o0.set) { ConvertTo-PimGovernedSettingJson -Definition $d -Value $o0.value } else { "unusable:$($_.raw)" } } | Select-Object -Unique)
            if ($fz.Count -gt 1) {
                $wtxt = "governed settings: WARNING $key is set to different values in $(@($found | ForEach-Object { "$($_.env) in $($_.source)" }) -join ', ') -- $($found[0].source) is used (it applied this setting before); align the others"
                $warn.Add($wtxt); $lines.Add($wtxt)
            }
        }
        if (-not $found.Count) {
            # no longer set in any environment: the copy's row is cleared (not set), never deleted
            if (-not ($isMine -and $null -ne $cur -and "$cur".Trim())) { continue }
            if (-not $SourcesComplete) { $out.skipped++; $lines.Add("governed settings: $key is not set in the environments read this run, but not every environment could be read -- the copy is not cleared this run"); continue }
            $cb = ConvertFrom-PimGovernedSettingJson -Definition $d -Json $cur
            $wk = Test-PimGovernedSettingWeakens -Definition $d -Before $(if ($cb.ok -and $cb.set) { $cb.value } else { $null }) -After $null
            if ($wk.weakens) { $out.skipped++; $out.withheld++; $lines.Add("governed settings: $key is no longer set in any environment, but clearing it would weaken a protection ($($wk.why)) -- NOT cleared; the stored value decides (a SuperAdmin changes it on the Settings page)"); continue }
            $w = Set-PimGovernedSetting -Key $key -Reset -ChangedBy $mine -Reason "copy kept in step: $(@($d.legacyEnv) -join ' / ') is no longer set in any environment (cleared; the history keeps the old value)" -ActorSource 'env-import' `
                     -ConnectionString $ConnectionString -Exec $Exec -NoAlert
            if (-not $w.ok) { $out.ok = $false; $lines.Add("governed settings: $key was NOT cleared ($($w.error)) -- the next run tries again"); continue }
            $back = $null; try { $back = & $readBack $key } catch { $back = 'unreadable' }
            if ($null -ne $back -and "$back".Trim()) { $out.ok = $false; $lines.Add("governed settings: $key was cleared but reads back as '$back' -- the next run tries again"); continue }
            $out.cleared++
            $lines.Add("governed settings: $key cleared in the store (no environment sets it any more), audited; read back equal")
            continue
        }
        if ($has -and -not $isMine) {
            $out.skipped++
            if ($null -ne $owners) { $out.kept++; $lines.Add("governed settings: $key was set by $(if ($own) { $own } else { 'somebody else' }), not by the copy -- left as it is") }
            continue
        }
        $first = $found[0]
        $cv = ConvertTo-PimGovernedSettingValue -Definition $d -Value $first.raw
        if (-not $cv.ok -or -not $cv.set) { $out.skipped++; $lines.Add("governed settings: $($first.env) in $($first.source) is not usable ($($cv.error)) -- NOT imported; $key $(if ($has) { 'keeps its stored copy' } else { 'keeps its default' })"); continue }
        $want = ConvertTo-PimGovernedSettingJson -Definition $d -Value $cv.value
        if ($has -and "$cur" -ceq "$want") { $out.skipped++; continue }   # in step
        if ($has) {
            # the store decides (the environment is never read for a value): a change in an environment may TIGHTEN the copy's
            # row, never weaken it -- otherwise editing a container would silently open a door or raise a cap again
            $cb = ConvertFrom-PimGovernedSettingJson -Definition $d -Json $cur
            $wk = Test-PimGovernedSettingWeakens -Definition $d -Before $(if ($cb.ok -and $cb.set) { $cb.value } else { $null }) -After $cv.value
            if ($wk.weakens) { $out.skipped++; $out.withheld++; $lines.Add("governed settings: $($first.env) in $($first.source) would weaken a protection ($($wk.why)) -- NOT copied; the stored value decides (a SuperAdmin changes it on the Settings page)"); continue }
        }
        $differ = @($found | Where-Object { $o = ConvertTo-PimGovernedSettingValue -Definition $d -Value $_.raw; (ConvertTo-PimGovernedSettingJson -Definition $d -Value $o.value) -cne $want })
        $why = if ($has) { "copy kept in step: $($first.env) in $($first.source) changed (settings move to the database)" } else { "copy of $($first.env) from $($first.source) (settings move to the database)" }
        $w = Set-PimGovernedSetting -Key $key -Value $(if ("$($d.type)" -in @('flag', 'bool')) { [bool]$cv.value } else { $cv.value }) -ChangedBy $mine -Reason $why -ActorSource 'env-import' `
                 -ConnectionString $ConnectionString -Exec $Exec -NoAlert
        if (-not $w.ok) { $out.ok = $false; $lines.Add("governed settings: $key was NOT copied from $($first.env) ($($w.error)) -- the next run tries again"); continue }
        $back = $null; try { $back = & $readBack $key } catch { $back = $null }
        $same = ("$back" -ceq "$want")
        if (-not $same) { $out.ok = $false }
        if ($has) { $out.updated++ } else { $out.imported++ }
        $lines.Add(("governed settings: {0} {1} = {2} from {3} ({4}) in the store, audited; {5}{6}" -f $key, $(if ($has) { 'updated' } else { 'imported' }), $want, $first.env, $first.source,
            $(if ($same) { 'read back equal -- the stored value decides, the environment value is not read' } else { "read back DIFFERS ('$back')" }),
            $(if ($differ.Count) { "; NOTE: $(@($differ | ForEach-Object { "$($_.env) in $($_.source)" }) -join ', ') held another value" } else { '' })))
    }
    $out.warnings = @($warn.ToArray())
    $out.lines = @($lines.ToArray())
    return [pscustomobject]$out
}

function Get-PimGovernedSourceRole {
    <# PURE. The role of one import source: 'engine' (the engine job), 'manager' (the PIM Manager app) or '' (any other). #>
    param([AllowNull()][object]$Source)
    if ($null -eq $Source) { return '' }
    $r = if ($Source -is [System.Collections.IDictionary]) { if ($Source.Contains('role')) { $Source['role'] } else { $null } } elseif ($Source.PSObject.Properties['role']) { $Source.role } else { $null }
    $t = "$r".Trim().ToLowerInvariant()
    if ($t -in @('engine', 'manager')) { return $t }
    return ''
}

function Get-PimEnvironmentValueMap {
    <# PURE. The PIM_* name/value pairs of one container (ARM app or job object: properties.template.containers[].env, plain values only). #>
    param([AllowNull()][object]$Resource)
    $m = @{}
    if ($null -eq $Resource -or $null -eq $Resource.properties -or $null -eq $Resource.properties.template) { return $m }
    foreach ($c in @($Resource.properties.template.containers)) {
        foreach ($e in @($c.env)) { if ($e -and "$($e.name)" -like 'PIM_*' -and "$($e.value)".Trim() -and -not $m.ContainsKey("$($e.name)")) { $m["$($e.name)"] = "$($e.value)".Trim() } }
    }
    return $m
}

# ---- the "imported once" marker of the one-time environment imports (pim.Settings 'EnvImportDone') -------------------
function Get-PimEnvImportMarkerName { 'EnvImportDone' }

function Read-PimEnvImportMarker {
    <# The names already imported: hashtable name -> UTC text. THROWS when the store cannot be read. -GetSetting { param($n) } is the test seam. #>
    param([string]$ConnectionString = '', [scriptblock]$GetSetting = $null)
    $v = if ($GetSetting) { & $GetSetting (Get-PimEnvImportMarkerName) } else { Get-PimSqlSetting -ConnectionString $ConnectionString -Name (Get-PimEnvImportMarkerName) }
    if ($v -is [string]) { if ("$v".Trim()) { try { $v = $v | ConvertFrom-Json } catch { $v = $null } } else { $v = $null } }
    $m = @{}
    if ($v -is [System.Collections.IDictionary]) { foreach ($k in @($v.Keys)) { $m["$k"] = "$($v[$k])" } }
    elseif ($null -ne $v) { foreach ($p in @($v.PSObject.Properties)) { $m["$($p.Name)"] = "$($p.Value)" } }
    return $m
}

function Add-PimEnvImportMarker {
    <# Record -Names as imported (read, add, write). THROWS on a store error. -GetSetting / -SetSetting { param($n, $json) } are the test seams. #>
    param([string]$ConnectionString = '', [string[]]$Names = @(), [scriptblock]$GetSetting = $null, [scriptblock]$SetSetting = $null)
    $m = Read-PimEnvImportMarker -ConnectionString $ConnectionString -GetSetting $GetSetting
    $now = [datetime]::UtcNow.ToString('o')
    foreach ($n in @($Names)) { if ("$n".Trim() -and -not $m.ContainsKey("$n")) { $m["$n"] = $now } }
    $o = [ordered]@{}; foreach ($k in @($m.Keys | Sort-Object)) { $o[$k] = $m[$k] }
    $json = ConvertTo-Json -InputObject $o -Compress
    if ($SetSetting) { & $SetSetting (Get-PimEnvImportMarkerName) $json } else { Set-PimSqlSetting -ConnectionString $ConnectionString -Name (Get-PimEnvImportMarkerName) -ValueJson $json }
}

function Get-PimEnvImportSourceValue {
    <# PURE. The first non-blank value of -Name in -Sources (priority order) -> @{ found; source; value; others[] } (others: sources holding ANOTHER value). #>
    param([object[]]$Sources = @(), [Parameter(Mandatory)][string]$Name)
    $hits = @()
    foreach ($s in @($Sources)) {
        if ($null -eq $s) { continue }
        $vals = $s.values; $v = $null
        if ($vals -is [System.Collections.IDictionary]) { if ($vals.Contains($Name)) { $v = $vals[$Name] } } elseif ($vals -and $vals.PSObject.Properties[$Name]) { $v = $vals.PSObject.Properties[$Name].Value }
        if ($null -ne $v -and "$v".Trim()) { $hits += [pscustomobject]@{ source = "$($s.name)"; value = "$v".Trim() } }
    }
    if (-not $hits.Count) { return [pscustomobject]@{ found = $false; source = ''; value = ''; others = @() } }
    $others = @($hits | Select-Object -Skip 1 | Where-Object { $_.value -cne $hits[0].value } | ForEach-Object { $_.source })
    return [pscustomobject]@{ found = $true; source = $hits[0].source; value = $hits[0].value; others = $others }
}

# ---- DATA-PIM-002: the ONE-TIME import of an environment value into pim.Settings ------------------------------------
function Get-PimEnvImportStoreSettingNames {
    <#
      PURE. LITERALS. The pim.Settings names whose reader took PIM_<Name> from the process environment until DATA-PIM-002
      (Get-PimFeatureSettingSource, Get-PimAdminLifecycleSetting, Get-PimPolicySetting, Get-PimReconcileRemovalMode,
      Test-PimAdminMailboxForwardingEnabled, Test-PimIntakeConfigured). The two discovery auto-import names are NOT here: they
      were never read from the environment (PIM-FeatureSettings.ps1).
    #>
    $feature = @()
    if (Get-Command Get-PimFeatureSettingCatalog -ErrorAction SilentlyContinue) {
        $feature = @(Get-PimFeatureSettingCatalog | Where-Object { "$($_.name)" -notlike 'DiscoveryAutoImport*' } | ForEach-Object { "$($_.name)" })
    } else {
        $feature = @('ApprovalRequestTtlHours', 'BreakGlassChangeTtlHours', 'OwnerExtendMaxDays', 'RequireGroupOwners', 'StaleGroupDays', 'RequiredAuthMethods',
                     'TapCreateLeadHours', 'TapReissueUntilOnboarded', 'AdminMailboxForwarding', 'DiscoveryNotifyRecipients', 'IntakeEnabled', 'AccessPackagesEnabled')
    }
    $lifecycle = @('EnableAutomaticOffboarding', 'EnableGroupRetirement', 'ConfigVariant', 'GroupPrefix', 'OffboardCleanupMode', 'TapDeliveryChannels')
    $policy = @('ReconcileRemovalMode', 'PawEnforcement', 'PawEnforcementForSuperAdmin', 'PawPolicy', 'PawSignals', 'PawDetection', 'EnforcePaw', 'JobSchedule',
                'SupportFunctions', 'RemoveTypeLeftovers', 'ReachPolicy', 'NarrowDeltaMembershipReads', 'NarrowDeltaGroupMembersReads', 'LifecycleDateFields',
                'IntakeAutoApplyTypes', 'GraphBatchReads', 'EscalationPolicy', 'EnforcedBaselineTags', 'DelegationPlane', 'AzResPolicyVerifyDelaySeconds',
                'AzResPolicyPatchCooldownSeconds', 'ApproverMatrix')
    return @(@($feature) + $lifecycle + $policy | Select-Object -Unique)
}

function ConvertTo-PimEnvImportStoreJson {
    <#
      PURE. An environment text -> the JSON text stored in pim.Settings, as the store's reader takes it: a feature setting
      is converted to its type (the Settings page's own format: a JSON boolean / number / array / string), so a switch like
      AdminMailboxForwarding (store = JSON boolean only) keeps working; anything else is stored as the JSON string it was
      read as. @{ ok; json; error }.
    #>
    param([Parameter(Mandatory)][string]$Name, [AllowEmptyString()][string]$Text)
    $d = $null
    if (Get-Command Get-PimFeatureSettingDefinition -ErrorAction SilentlyContinue) { $d = Get-PimFeatureSettingDefinition -Name $Name }
    if ($null -eq $d) { return [pscustomobject]@{ ok = $true; json = (ConvertTo-Json -InputObject "$Text" -Compress); error = '' } }
    $c = ConvertTo-PimFeatureSettingValue -Definition $d -Value $Text
    if (-not $c.valid -or -not $c.set) { return [pscustomobject]@{ ok = $false; json = $null; error = "$(if ($c.error) { $c.error } else { 'empty' })" } }
    $json = switch ("$($d.type)") {
        'bool' { if ([bool]$c.value) { 'true' } else { 'false' } }
        'int'  { ([int]$c.value).ToString([Globalization.CultureInfo]::InvariantCulture) }
        'list' { '[' + (@(@($c.value) | ForEach-Object { ConvertTo-Json -InputObject "$_" -Compress }) -join ',') + ']' }
        default { ConvertTo-Json -InputObject "$($c.value)" -Compress }
    }
    return [pscustomobject]@{ ok = $true; json = $json; error = '' }
}

function Import-PimStoreSettingsFromEnvironment {
    <#
      DATA-PIM-002 / DATA-IN-SQL-1 point 3 -- run by the updater (step 2-ds). For every name of Get-PimEnvImportStoreSettingNames:
      when PIM_<Name> is set in one of -Sources and pim.Settings holds NO value for it, the value is written ONCE
      (Set-PimSqlSetting), read back and compared, recorded in the audit trail (pim.AuditEvents, Action 'setting.env-import',
      Actor 'system:updater', the variable and its source) and in the marker pim.Settings 'EnvImportDone' -- so a value a
      SuperAdmin later resets is never imported again. A name the store already holds is never touched (the store decides;
      the env value is ignored). NEVER throws. Returns @{ ok; imported; skipped; lines[] } (one line per imported value).
      Seams: -GetRaw { param($n) -> raw text or $null }, -SetJson { param($n, $json) }, -Audit { param($name, $after) },
      -GetSetting / -SetSetting (the marker).
    #>
    param([object[]]$Sources = @(), [string]$ConnectionString = '', [scriptblock]$GetRaw = $null, [scriptblock]$SetJson = $null, [scriptblock]$Audit = $null,
          [scriptblock]$GetSetting = $null, [scriptblock]$SetSetting = $null)
    $out = [ordered]@{ ok = $true; imported = 0; skipped = 0; lines = @() }
    $lines = New-Object System.Collections.Generic.List[string]
    if (-not $GetRaw) { $csG = $ConnectionString; $GetRaw = { param($n) Get-PimSqlSettingRaw -ConnectionString $csG -Name $n } }
    if (-not $SetJson) { $csS = $ConnectionString; $SetJson = { param($n, $j) Set-PimSqlSetting -ConnectionString $csS -Name $n -ValueJson $j } }
    if (-not $Audit) { $csA = $ConnectionString; $Audit = { param($n, $after) Write-PimSqlAuditEvent -ConnectionString $csA -Actor 'system:updater' -ActorSource 'env-import' -Action 'setting.env-import' -Target $n -Before $null -After $after } }
    $marker = $null
    try { $marker = Read-PimEnvImportMarker -ConnectionString $ConnectionString -GetSetting $GetSetting }
    catch { $out.ok = $false; $lines.Add("settings: the store could not be read, nothing imported this run ($((("$($_.Exception.Message)") -split "`n")[0]))"); $out.lines = @($lines.ToArray()); return [pscustomobject]$out }
    $done = New-Object System.Collections.Generic.List[string]
    foreach ($n in @(Get-PimEnvImportStoreSettingNames)) {
        $envName = "PIM_$n"
        $hit = Get-PimEnvImportSourceValue -Sources $Sources -Name $envName
        if (-not $hit.found) { continue }
        if ($marker.ContainsKey($envName)) { $out.skipped++; continue }
        try {
            $raw = & $GetRaw $n
            $cur = $null; if ($null -ne $raw -and "$raw".Trim()) { try { $cur = "$raw" | ConvertFrom-Json } catch { $cur = "$raw" } }
            $blank = ($null -eq $cur) -or ($cur -is [string] -and -not $cur.Trim())
            if (-not $blank) { $out.skipped++; continue }   # the store holds a value: the store decides
            $cv = ConvertTo-PimEnvImportStoreJson -Name $n -Text $hit.value
            if (-not $cv.ok) { $out.skipped++; $lines.Add("settings: $envName in $($hit.source) is not usable ($($cv.error)) -- NOT imported; $n keeps its default"); continue }
            & $SetJson $n $cv.json
            $back = & $GetRaw $n
            $same = ("$back" -ceq "$($cv.json)")
            if (-not $same) { $out.ok = $false; $lines.Add("settings: $n was written from $envName but reads back as '$back' -- NOT recorded as imported; the next run tries again"); continue }
            & $Audit $n ([ordered]@{ value = $cv.json; env = $envName; source = "$($hit.source)"; rule = 'one-time import: settings live in the database' })
            $done.Add($envName)
            $out.imported++
            $lines.Add(("settings: imported {0} = {1} from {2} ({3}) into pim.Settings once, audited; read back equal -- the environment value is ignored from now on{4}" -f $n, $cv.json, $envName, $hit.source,
                $(if (@($hit.others).Count) { "; NOTE: $(@($hit.others) -join ', ') held another value" } else { '' })))
        } catch { $out.ok = $false; $lines.Add("settings: $n was NOT imported from $envName ($((("$($_.Exception.Message)") -split "`n")[0])) -- the next run tries again") }
    }
    if ($done.Count) {
        try { Add-PimEnvImportMarker -ConnectionString $ConnectionString -Names @($done.ToArray()) -GetSetting $GetSetting -SetSetting $SetSetting }
        catch { $out.ok = $false; $lines.Add("settings: the import marker could not be written ($((("$($_.Exception.Message)") -split "`n")[0])) -- the imported values stay; a value reset later may be imported again") }
    }
    $out.lines = @($lines.ToArray())
    return [pscustomobject]$out
}
