<#
  PIM-WorkerStore.ps1 -- WORKER-OWN-LIST-1: what the server worker (the hybrid worker, scheduler instance hybrid / hybridsrv) reads and writes
  in the store, through a view and three procedures with fixed lists.

    pim.vw_WorkerSettings      the settings the worker reads                    (Get-PimWorkerSettingReadNames)
    pim.vw_WorkerGoverned      the protection settings it goes by (pim.Setting) (Get-PimWorkerGovernedNames)
    pim.usp_WorkerSettingSet   the settings the worker writes                   (Get-PimWorkerSettingWriteNames), also "only when nobody changed it"
    pim.usp_WorkerCacheSet     the three lists it collects in Active Directory  (Get-PimWorkerCacheKinds)
    pim.usp_WorkerAuditAdd     its lines in the audit log, marked as the worker's

  Every name on a list is a whole name: no beginning of a name and no pattern. They run as the caller; the tables belong to the same owner.
  The way this process takes (Get-PimWorkerStoreWay):
    old    the database has them not, this identity may not use them, or the engine is of a version that does not know them: the tables, as before
    both   it may use them, the engine knows them, and it may use the tables too: what is on the lists goes the new way, the rest the old way, and is noted
    exact  only the new way
  What was refused is noted and goes with the worker's heartbeat to Health.
#>

function Get-PimWorkerRoleName { <# PURE. LITERAL. The role with exactly these rights. #> return 'pim_worker' }

function Get-PimWorkerJobNames { <# PURE. LITERAL. #> return @('hybrid-ad-apply', 'hybrid-ad-groups', 'hybrid-ad-servers', 'hybrid-ad-sync', 'hybrid-ad-sync-servers', 'hybrid-ad-changes') }

function Get-PimWorkerCacheKinds {
    <# PURE. LITERAL. The lists the worker collects and the pages show. It reads none of them back. #>
    return @('ad-servers', 'ad-servers-inventory', 'ad-cleanup-candidates')
}

function Get-PimWorkerSettingWriteNames {
    <#
      PURE. LITERAL. The settings the worker writes, by their whole name. A setting the engine or the page decides on about access is never on it
      (Get-PimWorkerSettingNeverNames): the worker has a record of its own for that, and the engine reads it for what it is.
    #>
    $n = [System.Collections.Generic.List[string]]::new()
    # its own runs
    foreach ($i in 'hybrid', 'hybridsrv') { foreach ($b in 'SchedulerState', 'SchedulerLease', 'SchedulerLocks', 'JobScope') { $n.Add("$b.$i") } }
    foreach ($j in Get-PimWorkerJobNames) { $n.Add("JobRunOutput:$j") }
    foreach ($x in 'HybridWorkerHeartbeat', 'JobRunHistory', 'LogRepeatSeen', 'GraphRetryCounts', 'UplinkStallReports') { $n.Add($x) }
    # what it keeps about Active Directory ('.decisions' is written on the page)
    foreach ($j in 'hybrid-ad-sync', 'hybrid-ad-sync-servers') { foreach ($b in @(0..31) + @('waiting', 'pass')) { $n.Add("HybridAdSyncMemory.$j.$b") } }
    foreach ($x in 'HybridAdSyncLive', 'AdServerAutoGroups', 'AdServerAutoGroupsWaiting', 'AdServerAutoGroupsProgress', 'AdCleanupResult', 'AdCleanupLocalAdmin') { $n.Add($x) }
    # its own part of what others keep too
    foreach ($x in 'AdminAccountKnownAd', 'GuardHoldsWorker', 'GuardReleasesUsed') { $n.Add($x) }
    # what it said and mailed
    foreach ($x in 'AdminAccountSeen', 'AdminTapHeld', 'EmergencyAccountHeld', 'GuardTrips', 'LeaverHoldMail', 'AlertFeed', 'AlertReceipts', 'MailSendProof', 'MailSenderProbe') { $n.Add($x) }
    return @($n.ToArray())
}

function Get-PimWorkerSettingReadNames {
    <# PURE. LITERAL. The settings the worker reads: what it writes, and what people and the engine set for it. No key of the installation and no API key. #>
    if ($script:PimWorkerReadNames) { return $script:PimWorkerReadNames }
    $n = [System.Collections.Generic.List[string]]::new()
    foreach ($x in Get-PimWorkerSettingWriteNames) { $n.Add($x) }
    # names of accounts and groups
    foreach ($x in 'NamingConventions', 'AdminAccountDisplayNameSuffix', 'AdminAccountPattern', 'AdminAccountPatternHighPriv', 'AdminAccountUpnSuffix', 'EnvironmentSuffixes', 'PathAdmins', 'PathAdminsL0T0',
        'PimGroupAuPattern', 'PimGroupPattern', 'ResourceGroupPattern', 'ConfigVariant') { $n.Add($x) }
    # Active Directory: where, how, and what a SuperAdmin approved
    foreach ($x in 'HybridAdAccountSuffix', 'HybridAdCleanupApproval', 'HybridAdCleanupOus', 'HybridAdCloudSuffix', 'HybridAdCredentialMode', 'HybridAdCredentialPasswordSecret', 'HybridAdCredentialUserSecret',
        'HybridAdCredentialVault', 'HybridAdEndTimeAsUtc', 'HybridAdGmsaName', 'HybridAdGroupMarker', 'HybridAdGroupPattern', 'HybridAdGroupsOu', 'HybridAdProtectedMembers', 'HybridAdServerActiveDays',
        'HybridAdServerAdminsGroup', 'HybridAdServerAutoGroupMaxPerRun', 'HybridAdServerAutoGroupOus', 'HybridAdServerAutoGroupsApproval', 'HybridAdServerExcludeOus', 'HybridAdServerGroupFormat',
        'HybridAdServerNameExclude', 'HybridAdServerNameInclude', 'HybridAdServerSearchOus', 'HybridAdSyncBatchSize', 'HybridAdSyncLiveWatch', 'HybridAdSyncParallel',
        'HybridAdSyncMemory.hybrid-ad-sync.decisions', 'HybridAdSyncMemory.hybrid-ad-sync-servers.decisions', 'DiscoveryDecisions') { $n.Add($x) }
    # who is protected, and what the guards say
    foreach ($x in 'BreakGlassAccounts', 'BreakGlassAccountIds', 'EmergencyAccountsForWorker', 'StandingGlobalAdmins', 'AdminAccountKnown', 'AdminOffboardState', 'GuardHolds', 'GuardReleases', 'GuardLeaverFirstTime', 'GuardLimits', 'GuardStrict',
        'GuardAlertMail', 'RemoveRowAbsentSeen', 'EngineItemFailures') { $n.Add($x) }
    # when it runs
    foreach ($x in 'FeatureGates', 'License', 'JobSchedule', 'SchedulerTickJobId', 'SchedulerTriggers', 'RunWaits', 'PlatformStoppedRuns', 'AutoExtendOutlook') { $n.Add($x) }
    $n.Add('ForceCancelledRuns')   # the run history is shared: a run that an update stopped gets that cause, whoever closes its line
    $n.Add('Scenario')             # a single tenant or a managing one: some jobs of the schedule exist only in a managing tenant
    # mail
    foreach ($x in 'EmailControls', 'MailMode', 'MailSender', 'SmtpRelay', 'MailTemplates', 'MailNotifications', 'Alerting', 'AlertRecipient', 'ManagerUrl', 'TimeZone', 'EnvironmentName', 'IntakeEnabled', 'TapCreateLeadHours',
        'MailSenderProbeMailbox', 'MailSenderProbeRfa', 'MailSenderSetupCheck', 'RfaSettings', 'InvardiaConnect', 'InvardiaEnvironmentId', 'InvardiaInstallKeySource') { $n.Add($x) }
    $script:PimWorkerReadNames = @($n.ToArray() | Select-Object -Unique)
    return $script:PimWorkerReadNames
}

function Get-PimWorkerGovernedNames {
    <#
      PURE. LITERAL. The protection settings (pim.Setting) the worker goes by. It writes none of them. Every other one has its fail-safe value in the worker
      (Update-PimGovernedSettingCache, 'only').
        AccountDisableEnabled   may an account be switched off at all
        DisableMaxCount         how many accounts at most in one run
        RemoveMaxCount          how many people at most are taken out of groups in one run
        TestTenantIds           is this a test tenant: the default of the switch above
        AlertRecipient          who gets a mail beside the list on the page
    #>
    return @('AccountDisableEnabled', 'DisableMaxCount', 'RemoveMaxCount', 'TestTenantIds', 'AlertRecipient')
}

function Get-PimWorkerSettingNeverNames {
    <# PURE. LITERAL. Never on the worker's write list: the engine, the page or the updater decides by them. tests/Test-PimSqlAccess.ps1 A10d looks. #>
    return @('AdminAccountKnown', 'AdminOffboardState', 'BreakGlassAccounts', 'BreakGlassAccountIds', 'EmergencyAccountsForWorker', 'EmergencyListLooked', 'EmergencyListUnknownSince', 'EmergencyUnnamedGuard', 'StandingGlobalAdmins', 'GuardHolds', 'GuardReleases', 'GuardApprovals', 'GuardLimits', 'GuardStrict', 'GuardLeaverFirstTime',
        'HybridAdServerAutoGroupsApproval', 'HybridAdCleanupApproval', 'ServerGroupsWritten', 'SupportConsentState', 'SchedulerTriggers', 'FeatureGates', 'NamingConventions', 'License', 'InvardiaInstallKey', 'ApiKeys', 'ManagerAccess', 'PortalAdmins')
}

function ConvertTo-PimWorkerSqlList { <# PURE. #> param([Parameter(Mandatory)][string[]]$Names) foreach ($x in $Names) { if ($x -cnotmatch '^[A-Za-z0-9.:_-]{1,200}$') { throw "'$x' is not a name for the worker's list" } }; return (@($Names | ForEach-Object { "N'$_'" }) -join ', ') }

function Get-PimWorkerSettingsViewSql {
    <# PURE. The settings the worker reads. #>
    return "CREATE OR ALTER VIEW pim.vw_WorkerSettings AS`nSELECT Name, ValueJson, UpdatedUtc FROM pim.Settings`nWHERE Name IN ($(ConvertTo-PimWorkerSqlList -Names (Get-PimWorkerSettingReadNames)))"
}

function Get-PimWorkerGovernedViewSql {
    <# PURE. The protection settings the worker reads, of this installation. #>
    return "CREATE OR ALTER VIEW pim.vw_WorkerGoverned AS`nSELECT [Key], ValueJson FROM pim.Setting`nWHERE Scope = N'install' AND ScopeId = N'self' AND [Key] IN ($(ConvertTo-PimWorkerSqlList -Names (Get-PimWorkerGovernedNames)))"
}

function Get-PimWorkerSettingProcedureSql {
    <#
      PURE. Writes one setting of the worker's list. @OnlyIfUnchanged = 1: only when the stored value is still @Was (or has the fingerprint @WasPrint, for
      the long run history); looked at and written in one transaction, on a locked row. Answers how many rows it wrote. The same value is not written again.
    #>
    return @"
CREATE OR ALTER PROCEDURE pim.usp_WorkerSettingSet
    @Name NVARCHAR(200), @Value NVARCHAR(MAX) = NULL, @OnlyIfUnchanged BIT = 0, @Was NVARCHAR(MAX) = NULL, @WasPrint CHAR(64) = NULL
AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    IF @Name IS NULL OR @Name COLLATE Latin1_General_BIN2 NOT IN ($(ConvertTo-PimWorkerSqlList -Names (Get-PimWorkerSettingWriteNames)))
        THROW 51030, N'usp_WorkerSettingSet: this setting is not on the list of the worker.', 1;
    DECLARE @now NVARCHAR(MAX) = NULL, @there BIT = 0, @written INT = 0, @go BIT = 1;
    BEGIN TRANSACTION;
    SELECT @now = ValueJson, @there = 1 FROM pim.Settings WITH (UPDLOCK, HOLDLOCK) WHERE Name = @Name;
    IF @OnlyIfUnchanged = 1
        SET @go = CASE WHEN @WasPrint IS NOT NULL THEN CASE WHEN CONVERT(CHAR(64), HASHBYTES('SHA2_256', @now), 2) = @WasPrint THEN 1 ELSE 0 END
                       WHEN @Was IS NULL THEN CASE WHEN @now IS NULL THEN 1 ELSE 0 END
                       WHEN CAST(@now AS VARBINARY(MAX)) = CAST(@Was AS VARBINARY(MAX)) THEN 1 ELSE 0 END;
    ELSE IF @there = 1 AND ((@now IS NULL AND @Value IS NULL) OR CAST(@now AS VARBINARY(MAX)) = CAST(@Value AS VARBINARY(MAX))) SET @go = 0;
    IF @go = 1 AND @there = 1
    BEGIN
        UPDATE pim.Settings SET ValueJson = @Value, UpdatedUtc = SYSUTCDATETIME() WHERE Name = @Name;
        SET @written = @@ROWCOUNT;
    END
    ELSE IF @go = 1
    BEGIN
        INSERT INTO pim.Settings (Name, ValueJson, UpdatedUtc) VALUES (@Name, @Value, SYSUTCDATETIME());
        SET @written = @@ROWCOUNT;
    END
    COMMIT TRANSACTION;
    SELECT @written AS written;
END
"@
}

function Get-PimWorkerCacheProcedureSql {
    <# PURE. Writes one of the lists the worker collects. #>
    return @"
CREATE OR ALTER PROCEDURE pim.usp_WorkerCacheSet
    @Kind NVARCHAR(64), @Value NVARCHAR(MAX) = NULL, @RefreshedUtc DATETIME2 = NULL
AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    IF @Kind IS NULL OR @Kind COLLATE Latin1_General_BIN2 NOT IN ($(ConvertTo-PimWorkerSqlList -Names (Get-PimWorkerCacheKinds)))
        THROW 51031, N'usp_WorkerCacheSet: this list is not on the list of the worker.', 1;
    BEGIN TRANSACTION;
    UPDATE pim.TenantCache WITH (UPDLOCK, HOLDLOCK) SET ValueJson = @Value, RefreshedUtc = @RefreshedUtc, UpdatedUtc = SYSUTCDATETIME() WHERE Kind = @Kind;
    IF @@ROWCOUNT = 0 INSERT INTO pim.TenantCache (Kind, ValueJson, RefreshedUtc, UpdatedUtc) VALUES (@Kind, @Value, @RefreshedUtc, SYSUTCDATETIME());
    COMMIT TRANSACTION;
END
"@
}

function Get-PimWorkerAuditPrefix { <# PURE. LITERAL. How a line of the worker begins in ActorSource: the engine tells its own history from the worker's by it. #> return 'worker: ' }

function Get-PimWorkerAuditProcedureSql {
    <# PURE. Adds one line to the audit log. The time is the database's, and ActorSource always begins with the worker's mark. #>
    return @"
CREATE OR ALTER PROCEDURE pim.usp_WorkerAuditAdd
    @Actor NVARCHAR(200), @Action NVARCHAR(100), @Target NVARCHAR(400), @ActorSource NVARCHAR(100) = NULL, @RunId NVARCHAR(64) = NULL,
    @CorrelationId NVARCHAR(64) = NULL, @BeforeJson NVARCHAR(MAX) = NULL, @AfterJson NVARCHAR(MAX) = NULL, @Result NVARCHAR(100) = N'ok', @WhatIf BIT = 0
AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    INSERT INTO pim.AuditEvents (RunId, CorrelationId, Actor, ActorSource, Action, Target, BeforeJson, AfterJson, Result, WhatIf)
    VALUES (@RunId, @CorrelationId, @Actor, LEFT(N'$(Get-PimWorkerAuditPrefix)' + ISNULL(@ActorSource, N''), 100), @Action, @Target, @BeforeJson, @AfterJson, ISNULL(@Result, N'ok'), ISNULL(@WhatIf, 0));
END
"@
}

function Initialize-PimWorkerStore {
    <# The schema step makes the view and the procedures. NEVER throws: without them the worker goes the old way. -Exec { param($sql) } is the test seam. #>
    param([AllowEmptyString()][string]$ConnectionString = '', [scriptblock]$Exec = $null)
    $run = if ($Exec) { $Exec } else { $wsCs = $ConnectionString; { param($sql) [void](Invoke-PimSqlNonQuery -ConnectionString $wsCs -Sql $sql) } }
    try {
        foreach ($t in (Get-PimWorkerSettingsViewSql), (Get-PimWorkerSettingProcedureSql), (Get-PimWorkerCacheProcedureSql), (Get-PimWorkerAuditProcedureSql), (Get-PimWorkerGovernedViewSql)) { & $run $t }
        return [pscustomobject]@{ ok = $true; error = '' }
    } catch {
        $e = ((("$($_.Exception.Message)") -split "`n")[0]).Trim()
        Write-Warning "[store] the server worker's own view and procedures are not complete: $e. The worker reads and writes as before."
        return [pscustomobject]@{ ok = $false; error = $e }
    }
}

# ---- the worker's side ------------------------------------------------------------------------------------------------------

function Get-PimWorkerStoreProbeSql {
    <# PURE. One row: may this identity use the new way (newWay), and may it use the table (oldWay)? #>
    return "SELECT CASE WHEN ISNULL(HAS_PERMS_BY_NAME(N'pim.vw_WorkerSettings', N'OBJECT', N'SELECT'), 0) = 1 AND ISNULL(HAS_PERMS_BY_NAME(N'pim.usp_WorkerSettingSet', N'OBJECT', N'EXECUTE'), 0) = 1 " +
        "AND ISNULL(HAS_PERMS_BY_NAME(N'pim.usp_WorkerCacheSet', N'OBJECT', N'EXECUTE'), 0) = 1 AND ISNULL(HAS_PERMS_BY_NAME(N'pim.usp_WorkerAuditAdd', N'OBJECT', N'EXECUTE'), 0) = 1 THEN 1 ELSE 0 END AS newWay, " +
        "CASE WHEN ISNULL(HAS_PERMS_BY_NAME(N'pim.Settings', N'OBJECT', N'SELECT'), 0) = 1 AND ISNULL(HAS_PERMS_BY_NAME(N'pim.Settings', N'OBJECT', N'UPDATE'), 0) = 1 THEN 1 ELSE 0 END AS oldWay;"
}

function Get-PimWorkerRecordsFirstVersion { <# PURE. LITERAL. The first version whose engine reads the worker's own records and writes EmergencyAccountsForWorker with its version and count. #> return '3.1.124' }

function Get-PimWorkerEngineSql {
    <# PURE. One row for the server worker: the engine's record of the emergency accounts (list), which database this is (db), and the version (v) and the start (at) of the last run that was not one of the worker's own jobs. #>
    param([Parameter(Mandatory)][ValidateSet('pim.Settings', 'pim.vw_WorkerSettings')][string]$From)
    $own = ConvertTo-PimWorkerSqlList -Names (Get-PimWorkerJobNames)
    return "SELECT (SELECT ValueJson FROM $From WHERE Name = N'$(Get-PimWorkerEmergencyListName)') AS list, $(Get-PimEmergencyDatabaseIdSql) AS db, r.v, r.at FROM (SELECT 1 AS one) o OUTER APPLY (SELECT TOP 1 j.v, j.at FROM $From s CROSS APPLY OPENJSON(CASE WHEN ISJSON(s.ValueJson) = 1 THEN s.ValueJson ELSE N'[]' END) " +
        "WITH (name NVARCHAR(200) '$.name', type NVARCHAR(200) '$.type', v NVARCHAR(40) '$.version', at NVARCHAR(40) '$.startedUtc') j WHERE s.Name = N'JobRunHistory' AND j.v LIKE N'[0-9]%' AND ISNULL(j.name, N'') NOT IN ($own) AND ISNULL(j.type, N'') NOT IN ($own) ORDER BY j.at DESC) r;"
}

function Get-PimWorkerEngineState {
    <#
      PURE. Which engine does the server worker work beside? -Row: the answer to Get-PimWorkerEngineSql ($null = not read). Returns { state; list }:
        new    its record is there, complete, not old and written by a version that knows the worker's records, and no earlier version ran after it
        old    the last run of the engine was of an earlier version (it went back, or is not updated yet): the worker does everything as before
        quiet  neither: the record is missing, old or damaged beside an engine that writes it, or nothing is known about the engine
      list = the judged record (Test-PimWorkerEmergencyList).
    #>
    param([AllowNull()][object]$Row, [datetime]$NowUtc = [datetime]::UtcNow)
    $num = { param($v) if ("$v" -match '^(\d+)\.(\d+)\.(\d+)') { [version]::new([int]$Matches[1], [int]$Matches[2], [int]$Matches[3]) } }
    $o = [pscustomobject]@{ state = 'quiet'; list = [pscustomobject]@{ ok = $false; state = ''; accounts = @(); writtenUtc = $null; engine = ''; reason = 'the list of emergency accounts could not be read.' } }
    if ($null -eq $Row) { return $o }
    $o.list = Test-PimWorkerEmergencyList -Raw $Row.list -Db "$($Row.db)" -NowUtc $NowUtc
    $first = & $num (Get-PimWorkerRecordsFirstVersion); $last = & $num $Row.v
    $byOld = $null -ne $last -and $last -lt $first
    if ($o.list.ok -and $byOld) {
        # an earlier version ran: before the record was written (the engine was updated since), or after it (it went back)?
        $at = [datetimeoffset]::MinValue
        $byOld = -not ([datetimeoffset]::TryParse("$($Row.at)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$at) -and $at.UtcDateTime -lt $o.list.writtenUtc)
    }
    if ($byOld) { $o.state = 'old' } elseif ($o.list.ok -and (& $num $o.list.engine) -ge $first) { $o.state = 'new' }
    return $o
}

function Get-PimWorkerStoreWay {
    <#
      'old' | 'both' | 'exact' for this process; 'old' for every process that is not the server worker. 'both' only while the engine is 'new'
      (Get-PimWorkerEngineState): an engine that does not know the worker's records would not see what is in them. A worker that may not use the
      tables has only 'exact'. Asked again every 15 minutes, because an update can bring the new way while a lane runs, and a way back can end it. A question that
      is not answered = the way it had, or 'old'; it is asked again a minute later. -Query { param($cs, $sql) } is the test seam.
    #>
    param([AllowEmptyString()][string]$ConnectionString = '', [scriptblock]$Query = $null)
    if ("$env:PIM_SCHED_INSTANCE".Trim() -notlike 'hybrid*' -or -not "$ConnectionString".Trim()) { return 'old' }
    $c = $global:PIM_WorkerStoreWay
    if ($c -is [hashtable] -and $c.cs -ceq $ConnectionString -and [datetime]::UtcNow -lt $c.untilUtc) { return $c.way }
    $was = if ($c -is [hashtable] -and $c.cs -ceq $ConnectionString) { $c.way } else { 'old' }
    if (-not $Query) { $Query = { param($cs, $sql) Invoke-PimSqlQuery -ConnectionString $cs -Sql $sql } }
    try {
        $r = @(& $Query $ConnectionString (Get-PimWorkerStoreProbeSql))[0]
        $way = if ([int]$r.newWay -ne 1) { 'old' } elseif ([int]$r.oldWay -ne 1) { 'exact' }
               elseif ((Get-PimWorkerEngineState -Row (@(& $Query $ConnectionString (Get-PimWorkerEngineSql -From 'pim.vw_WorkerSettings'))[0])).state -eq 'new') { 'both' } else { 'old' }
        $global:PIM_WorkerStoreWay = @{ cs = $ConnectionString; way = $way; untilUtc = [datetime]::UtcNow.AddMinutes(15) }
        return $way
    } catch {
        $global:PIM_WorkerStoreWay = @{ cs = $ConnectionString; way = $was; untilUtc = [datetime]::UtcNow.AddMinutes(1) }
        return $was
    }
}

function Test-PimWorkerOwnRecords { <# Does this process keep the worker's own records (AdminAccountKnownAd, GuardHoldsWorker, GuardReleasesUsed)? #> param([AllowEmptyString()][string]$ConnectionString = '') return ((Get-PimWorkerStoreWay -ConnectionString $ConnectionString) -ne 'old') }

function Add-PimWorkerStoreNote {
    <# Something the database did not give the worker: kept in this process, and sent with the next heartbeat. -What read | write | list | row | audit. #>
    param([Parameter(Mandatory)][ValidateSet('read', 'write', 'list', 'row', 'audit')][string]$What, [Parameter(Mandatory)][string]$Name, [switch]$DoneOldWay)
    if ($global:PIM_WorkerStoreNotes -isnot [hashtable]) { $global:PIM_WorkerStoreNotes = @{} }
    $k = "${What}|$Name"
    if (-not $global:PIM_WorkerStoreNotes.ContainsKey($k)) { $global:PIM_WorkerStoreToSay = $true; Write-Warning "[worker] '$Name' is not among what the server worker may $(if ($What -eq 'read') { 'read' } else { 'write' }) in the database$(if ($DoneOldWay) { '; it was done with its earlier right' } else { ', so it was refused' })" }
    $global:PIM_WorkerStoreNotes[$k] = [ordered]@{ what = $What; name = $Name; refused = (-not $DoneOldWay); atUtc = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ') }
}

function Get-PimWorkerSettingSource {
    <# From where the worker reads this setting: the view, or the table when it may. No -Name = the view when there is one. THROWS when it may not read it. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Name = '')
    $way = Get-PimWorkerStoreWay -ConnectionString $ConnectionString
    if ($way -eq 'old') { return 'pim.Settings' }
    if (-not $Name -or (Get-PimWorkerSettingReadNames) -contains $Name) { return 'pim.vw_WorkerSettings' }
    Add-PimWorkerStoreNote -What 'read' -Name $Name -DoneOldWay:($way -eq 'both')
    if ($way -eq 'both') { return 'pim.Settings' }
    throw "the setting '$Name' is not on the list of what the server worker reads"
}

function Invoke-PimWorkerSettingWrite {
    <#
      Writes one setting the new way: @{ done; written }. done = $false: the caller writes it the old way (there is no new way, or the setting is not on the
      list and the worker may use the table). THROWS when it is refused, or the write fails.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Name, [AllowNull()][object]$ValueJson, [switch]$OnlyIfUnchanged, [AllowNull()][object]$Was, [AllowNull()][object]$WasPrint)
    $way = Get-PimWorkerStoreWay -ConnectionString $ConnectionString
    if ($way -eq 'old') { return @{ done = $false; written = 0 } }
    $db = { param($v) if ($null -eq $v) { [DBNull]::Value } else { "$v" } }
    try {
        $r = Invoke-PimSqlScalar -ConnectionString $ConnectionString -Sql 'EXEC pim.usp_WorkerSettingSet @Name = @n, @Value = @v, @OnlyIfUnchanged = @o, @Was = @w, @WasPrint = @p;' `
            -Parameters @{ n = $Name; v = (& $db $ValueJson); o = [int][bool]$OnlyIfUnchanged; w = (& $db $Was); p = (& $db $WasPrint) }
        return @{ done = $true; written = $(if ($null -eq $r -or $r -is [DBNull]) { 0 } else { [int]$r }) }
    } catch {
        if ("$($_.Exception.Message)" -notmatch 'not on the list of the worker|permission was denied') { throw }
        Add-PimWorkerStoreNote -What 'write' -Name $Name -DoneOldWay:($way -eq 'both')
        if ($way -eq 'both') { return @{ done = $false; written = 0 } }
        throw
    }
}

function Invoke-PimWorkerCacheWrite {
    <# Writes one collected list the new way. $true = done; $false = the caller writes it the old way. THROWS when it is refused, or the write fails. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [Parameter(Mandatory)][string]$Kind, [AllowNull()][object]$ValueJson, [Parameter(Mandatory)][datetime]$RefreshedUtc)
    $way = Get-PimWorkerStoreWay -ConnectionString $ConnectionString
    if ($way -eq 'old') { return $false }
    if ((Get-PimWorkerCacheKinds) -cnotcontains $Kind) {
        Add-PimWorkerStoreNote -What 'list' -Name $Kind -DoneOldWay:($way -eq 'both')
        if ($way -eq 'both') { return $false }
        throw "the list '$Kind' is not on the list of what the server worker writes"
    }
    [void](Invoke-PimSqlNonQuery -ConnectionString $ConnectionString -CommandTimeoutSec 180 -Sql 'EXEC pim.usp_WorkerCacheSet @Kind = @k, @Value = @v, @RefreshedUtc = @r;' `
            -Parameters @{ k = $Kind; v = $(if ($null -eq $ValueJson) { [DBNull]::Value } else { "$ValueJson" }); r = $RefreshedUtc.ToUniversalTime() })
    return $true
}

function Get-PimWorkerStoreReport {
    <#
      For the heartbeat: { way; notes[]; emergency } per scheduler instance. -Old: the stored 'store' map; the notes of the other lanes of this instance stay
      24 hours after they were last seen, at most 40. PURE over what it gets.
    #>
    param([AllowNull()][object]$Old, [Parameter(Mandatory)][string]$Instance, [string]$Way = 'old', [AllowNull()][hashtable]$Notes, [AllowNull()][object]$Emergency, [datetime]$NowUtc = [datetime]::UtcNow)
    $iso = { param($v) if ($v -is [datetime]) { $v.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { "$v" } }
    $out = [ordered]@{}; $mine = [ordered]@{}; $em = $Emergency
    if ($Old) {
        foreach ($p in @($Old.PSObject.Properties)) {
            if ($p.Name -ne $Instance) { $out[$p.Name] = $p.Value; continue }
            foreach ($x in @($p.Value.notes)) { if ($x -and "$($x.name)") { $mine["$($x.what)|$($x.name)"] = [ordered]@{ what = "$($x.what)"; name = "$($x.name)"; refused = [bool]$x.refused; atUtc = (& $iso $x.atUtc) } } }
            if ($null -eq $em) { $em = $p.Value.emergency }   # another lane of this instance looked at the list
        }
    }
    if ($Notes) { foreach ($k in $Notes.Keys) { $mine[$k] = $Notes[$k] } }
    $keep = @(foreach ($x in $mine.Values) {
            $at = [datetimeoffset]::MinValue; [void][datetimeoffset]::TryParse("$($x.atUtc)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$at)
            if (($NowUtc.ToUniversalTime() - $at.UtcDateTime).TotalHours -lt 24) { $x }
        })
    $out[$Instance] = [ordered]@{ way = $Way; notes = @($keep | Sort-Object { "$($_.atUtc)" } -Descending | Select-Object -First 40); emergency = $em }
    return $out
}

function Get-PimWorkerStoreNotices {
    <# PURE. The lines of Health for the stored heartbeat (text or object): what the database refused the worker, and an emergency list it could not use. #>
    param([AllowNull()][object]$Heartbeat, [datetime]$NowUtc = [datetime]::UtcNow)
    $hb = $Heartbeat   # the store keeps the heartbeat as text in a text: the stored line needs two turns, a value that was read already one
    foreach ($turn in 1, 2) { if ($hb -is [string]) { $hb = if ($hb.Trim()) { $hb | ConvertFrom-Json } else { $null } } }
    if ($null -eq $hb -or -not $hb.PSObject.Properties['store'] -or $null -eq $hb.store) { return }
    $fresh = { param($v)   # said for 24 hours after it was last seen
        $at = if ($v -is [datetime]) { $v.ToUniversalTime() } else { $t = [datetimeoffset]::MinValue; [void][datetimeoffset]::TryParse("$v", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$t); $t.UtcDateTime }
        ($NowUtc.ToUniversalTime() - $at).TotalHours -lt 24 }
    $no = [System.Collections.Generic.List[string]]::new(); $why = ''
    foreach ($p in @($hb.store.PSObject.Properties)) {
        foreach ($x in @($p.Value.notes)) { if ($x -and [bool]$x.refused -and (& $fresh $x.atUtc) -and -not $no.Contains("$($x.name)")) { $no.Add("$($x.name)") } }
        if ($p.Value.emergency -and $p.Value.emergency.ok -eq $false -and (& $fresh $p.Value.emergency.atUtc) -and -not $why) { $why = "$($p.Value.emergency.reason)" }
    }
    if ($no.Count) {
        [ordered]@{ id = 'worker-store-refused'; sev = 'amber'; tab = 'jobs'; blocking = $false
            text = "The server worker was refused in the database for: $(@($no | Select-Object -First 5) -join ', ')$(if ($no.Count -gt 5) { " and $($no.Count - 5) more" }). That part of its work was not done." }
    }
    if ($why) {
        [ordered]@{ id = 'worker-emergency-list'; sev = 'amber'; tab = 'jobs'; blocking = $false
            text = "The server worker switches nobody off in Active Directory: $why What to do: look at the page Emergency access. If the list there is gone or damaged, a SuperAdmin names the emergency accounts again. If it is right, the next run of the engine writes it for the worker." }
    }
}

# ---- the emergency accounts, written by the engine for the worker -----------------------------------------------------------

function Get-PimWorkerEmergencyListName { <# PURE. LITERAL. { v; writtenUtc; engine = the version that wrote it; db = the database it was made in; state = named | empty; count; accounts = @(names and ids) } #> return 'EmergencyAccountsForWorker' }
function Get-PimWorkerEmergencyListMaxHours { <# PURE. LITERAL. An older list is not used. #> return 24 }

function Get-PimWorkerOwnVersion { <# The version of this program; '' = not known. #> try { return [IO.File]::ReadAllText((Join-Path $PSScriptRoot '../../VERSION')).Trim() } catch { return '' } }

function Save-PimWorkerEmergencyList {
    <#
      The engine, at its tick: the emergency accounts as it uses them itself, with the time, its version, the database and how many there are. Whether the list
      is named or empty is the shared answer (Get-PimEmergencyListState), and it is written down too: the worker goes by it. 'unknown', or an answer that
      doesn't fit the names = nothing is written, so the worker's copy gets old. Written again when it changed, by another version, or after an hour. -State { state }, -Status { readable; protected }, -Version and
      -Read / -Write are test seams. NEVER throws.
    #>
    param([Parameter(Mandatory)][string]$ConnectionString, [datetime]$NowUtc = [datetime]::UtcNow, [AllowNull()][object]$State = $null, [AllowNull()][object]$Status = $null, [string]$Version = '', [scriptblock]$Read = $null, [scriptblock]$Write = $null)
    try {
        $n = Get-PimWorkerEmergencyListName
        if (-not $Read) { $Read = { param($cs, $name) Get-PimSqlSettingRaw -ConnectionString $cs -Name $name } }
        if (-not "$(& $Read $ConnectionString 'HybridWorkerHeartbeat')".Trim()) { return $false }   # no server worker ever ran here
        if (-not $Version) { $Version = Get-PimWorkerOwnVersion }
        if (-not $Version) { throw 'the version of this program is not known' }
        if (-not $State) { $State = Get-PimEmergencyListState -ConnectionString $ConnectionString -NoCache }
        if ("$($State.state)" -cnotin 'named', 'empty') { return $false }
        if (-not $Status) { $Status = Get-PimBreakGlassAccountStatus -ConnectionString $ConnectionString -NoCache }   # as the state above: read now
        if (-not $Status.readable) { return $false }
        if (-not $Write) { $Write = { param($cs, $name, $json) Set-PimSqlSetting -ConnectionString $cs -Name $name -ValueJson $json } }
        $acc = @($Status.protected | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Sort-Object -Unique)
        if (("$($State.state)" -ceq 'named') -ne ($acc.Count -gt 0)) { return $false }
        $db = "$(Invoke-PimSqlScalar -ConnectionString $ConnectionString -Sql "SELECT $(Get-PimEmergencyDatabaseIdSql);")"
        if (-not $db) { throw 'the database did not say which one it is' }
        $old = Test-PimWorkerEmergencyList -Raw (& $Read $ConnectionString $n) -Db $db -NowUtc $NowUtc
        if ($old.ok -and $old.engine -ceq $Version -and (@($old.accounts) -join '|') -ceq ($acc -join '|') -and ($NowUtc.ToUniversalTime() - $old.writtenUtc).TotalMinutes -lt 60) { return $false }
        [void](& $Write $ConnectionString $n (ConvertTo-Json -InputObject ([ordered]@{ v = 1; writtenUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); engine = $Version; db = $db; state = "$($State.state)"; count = $acc.Count; accounts = $acc }) -Compress))
        return $true
    } catch { Write-Warning "[engine] the emergency accounts were not written for the server worker: $((("$($_.Exception.Message)") -split "`n")[0]). After $(Get-PimWorkerEmergencyListMaxHours) hours it switches nobody off."; return $false }
}

function Test-PimWorkerEmergencyList {
    <#
      PURE. The stored text -> { ok; state; accounts; writtenUtc; engine; reason }. ok = the engine wrote it in this database (-Db), not longer ago than a
      day, there are as many accounts as it says, and that fits what it says about the list: named or empty. Missing, damaged, old, from the future or
      from another database = not ok, with the reason in plain words.
    #>
    param([AllowNull()][object]$Raw, [AllowEmptyString()][string]$Db = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $r = [pscustomobject]@{ ok = $false; state = ''; accounts = @(); writtenUtc = $null; engine = ''; reason = '' }
    if (-not "$Raw".Trim()) { $r.reason = 'the engine has not written the list of emergency accounts yet.'; return $r }
    $count = -1
    try {
        $o = "$Raw" | ConvertFrom-Json -ErrorAction Stop
        $r.accounts = @($o.accounts | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().ToLowerInvariant() })
        # the field itself: PowerShell gives every single object a Count of 1, also one without that field
        $n = $o.PSObject.Properties['count']; if ($n -and "$($n.Value)" -match '^\d{1,6}$') { $count = [int]$n.Value }
        $r.engine = "$($o.engine)"; $r.state = "$($o.state)"; $from = "$($o.db)"
        $r.writtenUtc = if ($o.writtenUtc -is [datetime]) { $o.writtenUtc.ToUniversalTime() } else { [datetimeoffset]::Parse("$($o.writtenUtc)", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime }
    } catch { $r.accounts = @(); $r.writtenUtc = $null; $r.reason = 'the list of emergency accounts could not be understood.'; return $r }
    $age = ($NowUtc.ToUniversalTime() - $r.writtenUtc).TotalHours
    if ($count -lt 0 -or -not $r.engine) { $r.reason = 'the list of emergency accounts does not say how many there are or which version wrote it.' }
    elseif ($count -ne $r.accounts.Count) { $r.reason = "the list of emergency accounts has $($r.accounts.Count) name(s), and it should have $count." }
    elseif ($r.state -cnotin 'named', 'empty' -or ($r.state -ceq 'named') -ne ($count -gt 0)) { $r.reason = 'the list of emergency accounts does not say whether one is named, or that does not fit the names on it.' }
    elseif (-not $from -or $from -cne $Db) { $r.reason = 'the list of emergency accounts was written in another database; this one was restored or copied.' }
    elseif ($age -gt (Get-PimWorkerEmergencyListMaxHours)) { $r.reason = "the list of emergency accounts was last written $([math]::Floor($age)) hours ago by the engine." }
    elseif ($age -lt -0.25) { $r.reason = 'the list of emergency accounts has a time in the future.' }
    else { $r.ok = $true }
    return $r
}

function Read-PimWorkerEngineState {
    <# The server worker: beside which engine it works, read now, whatever rights the worker has (Get-PimWorkerEngineState). $null = this is another process. NEVER throws. #>
    param([AllowEmptyString()][string]$ConnectionString = '', [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$Query = $null)
    if ("$env:PIM_SCHED_INSTANCE".Trim() -notlike 'hybrid*' -or -not "$ConnectionString".Trim()) { return $null }
    if (-not $Query) { $Query = { param($cs, $sql) Invoke-PimSqlQuery -ConnectionString $cs -Sql $sql } }
    $row = $null
    try { $row = @(& $Query $ConnectionString (Get-PimWorkerEngineSql -From $(if ((Get-PimWorkerStoreWay -ConnectionString $ConnectionString) -eq 'old') { 'pim.Settings' } else { 'pim.vw_WorkerSettings' })))[0] }
    catch { Write-Warning "[worker] the list of emergency accounts could not be read: $((("$($_.Exception.Message)") -split "`n")[0])" }
    return (Get-PimWorkerEngineState -Row $row -NowUtc $NowUtc)
}

function Test-PimWorkerBesideEarlierEngine {
    <# The server worker beside an engine, and so a page, of a version that does not know the worker's records: what only the newer page shows is not held then. #>
    param([AllowEmptyString()][string]$ConnectionString = '')
    $e = Read-PimWorkerEngineState -ConnectionString $ConnectionString
    return [bool]($e -and $e.state -eq 'old')
}

function Get-PimWorkerEmergencyAnswer {
    <#
      The server worker's answer for Get-PimEmergencyListState: is an emergency account named? { state = named | empty | unknown; count; why; readUtc; code },
      from the engine's record. $null = this process asks the setting itself (another process, or beside an earlier engine). NEVER throws.
    #>
    param([AllowEmptyString()][string]$ConnectionString = '')
    $l = Get-PimWorkerEmergencyList -ConnectionString $ConnectionString
    if ($null -eq $l) { return $null }
    return [pscustomobject]@{ state = $(if ($l.ok) { "$($l.state)" } else { 'unknown' }); count = @($l.accounts).Count; why = "$($l.reason)".TrimEnd('.'); readUtc = [datetime]::UtcNow.ToString('o'); code = $(if ($l.ok) { '' } else { 'unread' }) }
}

function Get-PimWorkerEmergencyList {
    <#
      The server worker: the list the engine wrote, read now, whatever rights the worker has. $null = as before (the caller reads the setting itself): this
      is another process, or the engine is of a version that does not write the list. The answer goes with the heartbeat to Health. NEVER throws.
    #>
    param([AllowEmptyString()][string]$ConnectionString = '', [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$Query = $null)
    $e = Read-PimWorkerEngineState -ConnectionString $ConnectionString -NowUtc $NowUtc -Query $Query
    if ($null -eq $e) { return $null }
    $ok = $e.state -ne 'quiet'; $why = $(if ($ok) { '' } else { "$($e.list.reason)" })
    if (-not $ok -and -not $why) { $why = 'the list of emergency accounts was not written by a version that is known here.' }
    if ($global:PIM_WorkerEmergencyState -isnot [System.Collections.IDictionary] -or "$($global:PIM_WorkerEmergencyState.reason)" -cne $why) { $global:PIM_WorkerStoreToSay = $true }
    $global:PIM_WorkerEmergencyState = [ordered]@{ ok = $ok; reason = $why; atUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
    if ($e.state -eq 'old') { return $null }
    $e.list.ok = $ok; $e.list.reason = $why
    return $e.list
}

# the shared answer whether the list of emergency accounts is named, empty or not known
if (-not (Get-Command Get-PimEmergencyListState -ErrorAction SilentlyContinue)) { $__wrkEm = Join-Path $PSScriptRoot 'PIM-EmergencyListState.ps1'; if (Test-Path -LiteralPath $__wrkEm) { . $__wrkEm }; Remove-Variable __wrkEm -ErrorAction SilentlyContinue }
