<#
  PIM-EmergencyListState.ps1 -- EMERGENCY-UNNAMED-1: the ONE answer to "is an emergency account named here?"

    Get-PimEmergencyListState -ConnectionString <cs> [-NoCache]  -> { state; count; why; readUtc; code }
        named    read, with at least one account
        empty    read, and it is on record in THIS database that the list was looked at and is empty
        unknown  not readable, half read, not there, or no record of this database. Protects as a list that can't be read.
      code says why it is unknown: unread | half | damaged | not-looked | other-db | gone. Never throws.

    Update-PimEmergencyListRecord    the ENGINE only: writes the record, once, after a read that proves itself complete.
    Get-PimEmergencyListMarkStatement  the record as a statement, for the save of the list (same transaction).
    Get-PimEmergencyUnknownNotice    the line on Home when it is not known for more than an hour. Since when is in 'EmergencyListUnknownSince'
                                     { atUtc; run }; run = a run of the engine looked and could not settle it. Gone as soon as it is known.

  THE RECORD is pim.Settings 'EmergencyListLooked': { state; count; version; tenant; atUtc; by; db }. 'db' is the server's name with the moment the
  database was created (sys.databases.create_date): Microsoft documents that renaming an Azure SQL database leaves that moment as it is, and that a
  restore or a copy always makes a new database. physical_database_name is NOT used: it also changes when the database gets another size.
  The record has a second home in the audit log (which only grows), so a list that goes together with its record is not taken for one that never was.

  WHAT IS NEVER RECORDED AS EMPTY by itself: a list that was there (the record says 'named', or the audit log or the engine's notes know of accounts)
  and is gone now. An empty list that somebody saved ('[]') is a list that is there.
#>
Set-StrictMode -Off
if ($null -eq $script:PimEmergencyListCache) { $script:PimEmergencyListCache = $null }

function Get-PimEmergencyListMarkName { <# PURE. LITERAL. #> 'EmergencyListLooked' }
function Clear-PimEmergencyListCache { [CmdletBinding()] param() $script:PimEmergencyListCache = $null }

function Get-PimEmergencyUnknownName { <# PURE. LITERAL. #> 'EmergencyListUnknownSince' }

function Set-PimEmergencyUnknownNote {
    <# Since when it is not known, kept from the first time. -Run: a run of the engine says so. -Known: the note goes. Returns the note as text. THROWS when it cannot be written. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [switch]$Run, [switch]$Known, [datetime]$NowUtc = [datetime]::UtcNow)
    $p = @{ n = (Get-PimEmergencyUnknownName) }
    if ($Known) { [void](Invoke-PimSqlNonQuery -ConnectionString $ConnectionString -Sql 'DELETE FROM pim.Settings WHERE Name = @n;' -Parameters $p); return '' }
    $p.at = $NowUtc.ToUniversalTime().ToString('o'); $p.run = [int][bool]$Run
    return "$(Invoke-PimSqlScalar -ConnectionString $ConnectionString -Parameters $p -Sql @'
SET NOCOUNT ON;
INSERT INTO pim.Settings (Name, ValueJson, UpdatedUtc) SELECT @n, CONCAT(N'{"atUtc":"', @at, N'","run":', CASE WHEN @run = 1 THEN N'true' ELSE N'false' END, N'}'), SYSUTCDATETIME()
 WHERE NOT EXISTS (SELECT 1 FROM pim.Settings WITH (UPDLOCK, HOLDLOCK) WHERE Name = @n);
IF @run = 1 UPDATE pim.Settings SET ValueJson = JSON_MODIFY(ValueJson, '$.run', CAST(1 AS bit)), UpdatedUtc = SYSUTCDATETIME() WHERE Name = @n AND ISJSON(ValueJson) = 1 AND ISNULL(JSON_VALUE(ValueJson, '$.run'), N'') <> N'true';
SELECT ValueJson FROM pim.Settings WHERE Name = @n;
'@)"
}

function Test-PimEmergencyUnknownLong {
    <# PURE. Is it time to say it? After an hour. Is only the first run after an update, a restore or a copy still to come, then after 26 hours: every
       installation has had its daily run by then. #>
    param([AllowEmptyString()][string]$NoteText, [string]$Code = '', [datetime]$NowUtc = [datetime]::UtcNow)
    try { $n = ConvertFrom-Json $NoteText; $at = if ($n.atUtc -is [datetime]) { $n.atUtc.ToUniversalTime() } else { [datetimeoffset]::Parse("$($n.atUtc)", [Globalization.CultureInfo]::InvariantCulture).UtcDateTime } } catch { return $true }   # a note that can't be read hides nothing
    $wait = if ($Code -in 'not-looked', 'other-db' -and -not $n.run) { 26 } else { 1 }
    return (($NowUtc.ToUniversalTime() - $at).TotalHours -gt $wait)
}

function Get-PimEmergencyUnknownNotice {
    <# The line on Home, or $null. The page asks only while it is not known. THROWS when the note cannot be read or written. #>
    param([Parameter(Mandatory)][string]$ConnectionString, [string]$Code = '', [string]$Why = '', [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not (Test-PimEmergencyUnknownLong -NoteText (Set-PimEmergencyUnknownNote -ConnectionString $ConnectionString -NowUtc $NowUtc) -Code $Code -NowUtc $NowUtc)) { return $null }
    return [ordered]@{ id = 'emergency-unknown'; sev = 'red'; tab = 'emergency'; blocking = $false
        text = "PIM Manager does not know which accounts are your emergency accounts$(if ($Why) { ": $($Why.TrimEnd('.'))" }). Until it does, it switches nobody off. On the page Emergency access, name your emergency accounts, or save the empty list if you have none." }
}

function Get-PimEmergencyDatabaseIdSql {
    <# PURE. What tells this database apart from a restored or copied one, as an expression. NULL when the database does not show itself. #>
    return "(SELECT CONCAT(@@SERVERNAME, N'|', CONVERT(varchar(33), d.create_date, 126)) FROM sys.databases d WHERE d.name = DB_NAME() AND d.create_date IS NOT NULL)"
}

function Get-PimEmergencyListReadSql {
    <# PURE. ONE statement: the list, the record, a setting that every installation has (without NamingConventions no run starts), how many of them the
       database counts, and which database this is. So a read that came back in part can be seen. #>
    $names = "N'BreakGlassAccounts', N'$(Get-PimEmergencyListMarkName)', N'NamingConventions'"
    return @"
SELECT x.DbId, x.Expected, s.Name, CASE WHEN s.Name = N'NamingConventions' THEN CASE WHEN LEN(s.ValueJson) > 2 THEN N'1' END ELSE s.ValueJson END AS ValueJson
FROM (SELECT $(Get-PimEmergencyDatabaseIdSql) AS DbId, (SELECT COUNT(*) FROM pim.Settings WHERE Name IN ($names)) AS Expected) x
LEFT JOIN pim.Settings s ON s.Name IN ($names)
"@
}

function Resolve-PimEmergencyListState {
    <#
      PURE. -Rows: what Get-PimEmergencyListReadSql gave. Returns the answer plus what the engine needs to write the record:
        list      absent | empty | named | damaged
        listRaw / markRaw   the texts as stored ($null = no such line)
        mark      the record, $null = none, or damaged      ours = it belongs to this database
        complete  the read proves itself: the setting that must exist came back, the numbers match, and the database is known
    #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$Rows, [datetime]$NowUtc = [datetime]::UtcNow)
    $o = [ordered]@{ state = 'unknown'; count = 0; why = ''; readUtc = $NowUtc.ToUniversalTime().ToString('o'); code = 'unread'; list = 'absent'; listRaw = $null; markRaw = $null; mark = $null; markDamaged = $false; ours = $false; complete = $false; db = '' }
    $rows = @($Rows | Where-Object { $null -ne $_ })
    if (-not $rows.Count) { $o.why = 'the list of emergency accounts could not be read (the database gave no answer)'; return [pscustomobject]$o }
    $named = @($rows | Where-Object { "$($_.Name)" }); $o.db = "$($rows[0].DbId)"
    $get = { param($n) @($named | Where-Object { "$($_.Name)" -eq $n })[0] }
    $l = & $get 'BreakGlassAccounts'; $m = & $get (Get-PimEmergencyListMarkName); $a = & $get 'NamingConventions'
    if ($l -and "$($l.ValueJson)".Trim()) {
        $o.listRaw = "$($l.ValueJson)"
        try { $n = @(ConvertTo-PimBreakGlassList -Value $o.listRaw).Count; $o.count = $n; $o.list = if ($n) { 'named' } else { 'empty' } } catch { $o.list = 'damaged' }
    }
    if ($m) {
        $o.markRaw = if ($null -ne $m.ValueJson) { "$($m.ValueJson)" }
        try { $o.mark = if ("$($o.markRaw)".Trim()) { $o.markRaw | ConvertFrom-Json -ErrorAction Stop } } catch { $o.mark = $null }
        if ($o.mark -and "$($o.mark.state)" -notin 'named', 'empty') { $o.mark = $null }
        $o.markDamaged = ($null -eq $o.mark)
        $o.ours = [bool]($o.mark -and $o.db -and "$($o.mark.db)" -ceq $o.db)
    }
    $whole = ($named.Count -eq [int]$rows[0].Expected)
    $o.complete = [bool]($whole -and $o.db -and $a -and "$($a.ValueJson)" -eq '1' -and $o.list -ne 'damaged')
    if ($o.list -eq 'damaged') { $o.code = 'damaged'; $o.why = 'the list of emergency accounts is damaged' }
    elseif ($o.list -eq 'named') { $o.state = 'named'; $o.code = '' }
    elseif (-not $whole) { $o.code = 'half'; $o.why = 'the list of emergency accounts was read only in part' }
    elseif ($o.mark -and "$($o.mark.state)" -eq 'named') { $o.code = 'gone'; $o.why = 'the list of emergency accounts was there before, and is gone now. A SuperAdmin names the emergency accounts again on the page Emergency access' }
    elseif ($o.markDamaged) { $o.code = 'gone'; $o.why = 'the record of the list of emergency accounts is damaged. A SuperAdmin names the emergency accounts again on the page Emergency access' }
    elseif (-not $o.mark) { $o.code = 'not-looked'; $o.why = 'it is not on record yet whether an emergency account is named. The next run of the engine looks' }
    elseif (-not $o.ours) { $o.code = 'other-db'; $o.why = 'the database was restored or copied, and it is not on record yet whether an emergency account is named here. The next run of the engine looks' }
    else { $o.state = 'empty'; $o.code = '' }
    return [pscustomobject]$o
}

function Read-PimEmergencyListFacts {
    <# The one read. Never throws: not read = the state 'unknown' with the reason. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$ConnectionString)
    if (-not "$ConnectionString".Trim()) { $r = Resolve-PimEmergencyListState -Rows @(); $r.why = 'the list of emergency accounts could not be read (no database is set)'; return $r }
    try { return (Resolve-PimEmergencyListState -Rows @(Invoke-PimSqlQuery -ConnectionString $ConnectionString -Sql (Get-PimEmergencyListReadSql))) }
    catch { $r = Resolve-PimEmergencyListState -Rows @(); $r.why = "the list of emergency accounts could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))"; return $r }
}

function Get-PimEmergencyListState {
    <# See the top of this file. An answer of the database is kept for 60 seconds per connection (a read that failed is not); -NoCache reads now.
       WORKER-OWN-LIST-1: the server worker gets the answer the engine wrote down for it (Get-PimWorkerEmergencyAnswer). #>
    [CmdletBinding()] param([Parameter(Mandatory)][AllowEmptyString()][string]$ConnectionString, [switch]$NoCache)
    $c = $script:PimEmergencyListCache
    if ($NoCache -or -not $c -or $c.cs -cne $ConnectionString -or ([datetime]::UtcNow - $c.at).TotalSeconds -ge 60) {
        $f = if (Get-Command Get-PimWorkerEmergencyAnswer -ErrorAction SilentlyContinue) { Get-PimWorkerEmergencyAnswer -ConnectionString $ConnectionString }
        if (-not $f) { $f = Read-PimEmergencyListFacts -ConnectionString $ConnectionString }
        $c = [pscustomobject]@{ cs = $ConnectionString; at = [datetime]::UtcNow; answer = [pscustomobject]@{ state = $f.state; count = $f.count; why = $f.why; readUtc = $f.readUtc; code = $f.code } }
        $script:PimEmergencyListCache = if ($f.code -in 'unread', 'half') { $null } else { $c }
    }
    return $c.answer
}

function Get-PimEmergencyListVersion {
    <# The version of this program, for the record. '' = not known. #>
    try { return "$(Get-Content -LiteralPath (Join-Path $PSScriptRoot '../../VERSION') -Raw -ErrorAction Stop)".Trim() } catch { return '' }
}

function Get-PimEmergencyListMarkStatement {
    <# PURE. The record as a statement: @{ sql; parameters }. The database itself writes in which database it stands. -Name of the parameters start with el. #>
    param([Parameter(Mandatory)][ValidateSet('named', 'empty')][string]$State, [int]$Count = 0, [string]$By = 'save', [string]$Tenant = "$($global:PIM_TenantId)", [string]$Version = (Get-PimEmergencyListVersion), [datetime]$NowUtc = [datetime]::UtcNow)
    $doc = ConvertTo-Json -Compress -InputObject ([ordered]@{ state = $State; count = $Count; version = $Version; tenant = "$Tenant".Trim().ToLowerInvariant(); atUtc = $NowUtc.ToUniversalTime().ToString('o'); by = $By })
    return @{
        sql = @"
DECLARE @elNew NVARCHAR(MAX) = JSON_MODIFY(@elDoc, '$.db', $(Get-PimEmergencyDatabaseIdSql));
UPDATE pim.Settings SET ValueJson = @elNew, UpdatedUtc = SYSUTCDATETIME() WHERE Name = @elName;
IF @@ROWCOUNT = 0 INSERT INTO pim.Settings (Name, ValueJson, UpdatedUtc) VALUES (@elName, @elNew, SYSUTCDATETIME());
DELETE FROM pim.Settings WHERE Name = N'$(Get-PimEmergencyUnknownName)';
"@
        parameters = @{ elDoc = $doc; elName = (Get-PimEmergencyListMarkName) }
    }
}

function Get-PimEmergencyListTraceSql {
    <# PURE. How many traces say that this database once had a list, or a record of it: only asked when there is no record. A record that another
       database left in the audit log (a copy brings it along) does not count. #>
    return @"
SELECT (SELECT COUNT(*) FROM pim.AuditEvents WHERE WhatIf = 0 AND (Action IN (N'breakglass.accounts.set', N'breakglass.accounts.found')
          OR (Action = N'settings.write' AND Target = N'setting:BreakGlassAccounts')
          OR (Action = N'breakglass.list.looked' AND ISNULL(JSON_VALUE(AfterJson, '$.db'), N'') = $(Get-PimEmergencyDatabaseIdSql))))
     + (SELECT COUNT(*) FROM pim.Settings WHERE Name IN (N'BreakGlassAccountIds', N'EmergencyAccountsLook') AND LEN(ValueJson) > 2)
"@
}

function Update-PimEmergencyListRecord {
    <#
      THE ENGINE, at the start of a run. Writes the record when there is none, when it belongs to another database or company, or when it says less than
      the list does. Nothing to write = one read and no more. Nothing is written after a read that doesn't prove itself complete, nor for a list that
      was there and is gone. The write goes through only when the list and the record are still what was read. Never throws. Returns { state; wrote; why }.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$ConnectionString, [string]$Tenant = "$($global:PIM_TenantId)", [switch]$NoWrite)
    $f = Read-PimEmergencyListFacts -ConnectionString $ConnectionString
    $out = [pscustomobject]@{ state = $f.state; wrote = $false; why = $f.why }
    $tenantNow = "$Tenant".Trim().ToLowerInvariant()
    $same = $f.ours -and (-not $tenantNow -or "$($f.mark.tenant)" -eq $tenantNow)
    $want = if ($f.list -eq 'named') { 'named' } else { 'empty' }
    if ($same -and "$($f.mark.state)" -eq $want) { return $out }
    if ($NoWrite) { return $out }
    if (-not $f.complete) { if ($f.code -ne 'unread') { $out.why = "whether an emergency account is named was not written down: the read did not prove itself complete ($(if ($f.why) { $f.why } else { 'a setting that must be there did not come back' }))" }; return $out }
    if ($f.list -eq 'absent') {
        if ($f.markDamaged -or ($f.mark -and "$($f.mark.state)" -ne 'empty')) { return $out }   # it was there and is gone
        if (-not $f.mark) {
            try { $traces = Invoke-PimSqlScalar -ConnectionString $ConnectionString -Sql (Get-PimEmergencyListTraceSql) } catch { $traces = $null }
            if ($null -eq $traces -or $traces -is [DBNull]) { $out.why = 'whether an emergency account was ever named could not be read, so nothing was written down'; return $out }
            if ([int]$traces -gt 0) {
                $out.why = 'an emergency account was named here before, and the list is gone now. A SuperAdmin names the emergency accounts again on the page Emergency access'
                return $out
            }
        }
    }
    if (-not $tenantNow) { try { $org = Invoke-PimGraph -Path '/organization?$select=id'; $tenantNow = "$(@(if ($org.value) { $org.value } else { $org })[0].id)".Trim().ToLowerInvariant() } catch { $tenantNow = '' } }
    if (-not $tenantNow) { $out.why = 'whether an emergency account is named was not written down: it is not known which company this is'; return $out }
    try {
        $m = Get-PimEmergencyListMarkStatement -State $want -Count $f.count -By 'engine' -Tenant $tenantNow
        $sql = @"
SET NOCOUNT ON; SET XACT_ABORT ON;
DECLARE @elDone INT = 0;
BEGIN TRANSACTION;
IF ISNULL((SELECT ValueJson FROM pim.Settings WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'BreakGlassAccounts'), N'') = @elList
   AND ISNULL((SELECT ValueJson FROM pim.Settings WITH (UPDLOCK, HOLDLOCK) WHERE Name = @elName), N'') = @elWas
   AND $(Get-PimEmergencyDatabaseIdSql) = @elDb
BEGIN
$($m.sql)
INSERT INTO pim.AuditEvents (Actor, ActorSource, Action, Target, AfterJson, Result) VALUES (N'engine', N'engine', N'breakglass.list.looked', @elName, @elNew, N'ok');
SET @elDone = 1;
END
COMMIT TRANSACTION;
SELECT @elDone;
"@
        $p = $m.parameters; $p.elList = "$($f.listRaw)"; $p.elWas = "$($f.markRaw)"; $p.elDb = $f.db
        $out.wrote = ([int](Invoke-PimSqlScalar -ConnectionString $ConnectionString -Sql $sql -Parameters $p) -eq 1)
        Clear-PimEmergencyListCache
        if (Get-Command Clear-PimBreakGlassCache -ErrorAction SilentlyContinue) { Clear-PimBreakGlassCache }
        if ($out.wrote) { $out.state = $want; $out.why = '' } else { $out.why = 'the list of emergency accounts was changed at the same moment; the next run looks again' }
    } catch { $out.why = "whether an emergency account is named could not be written down ($((("$($_.Exception.Message)") -split "`n")[0])); the next run tries again" }
    return $out
}

function Confirm-PimEmergencyListRecord {
    <# What a run of the engine calls: the record is made when it is due, and what could not be written down is said in the log. Never throws. #>
    param([string]$ConnectionString = '', [switch]$NoWrite)
    try {
        $cs = "$ConnectionString"
        if (-not $cs.Trim() -and (Get-Command Resolve-PimBreakGlassStore -ErrorAction SilentlyContinue)) { $cs = "$((Resolve-PimBreakGlassStore).cs)" }
        if (-not $cs.Trim()) { return }
        $r = Update-PimEmergencyListRecord -ConnectionString $cs -NoWrite:$NoWrite
        if ($r.wrote) { Write-Host "  [break-glass] written down: $(if ($r.state -eq 'named') { 'an emergency account is named' } else { 'the list of emergency accounts was read, and it is empty' })" -ForegroundColor DarkCyan }
        elseif ("$($r.why)" -and $r.state -ne 'empty') { Write-Warning "  [break-glass] $($r.why). Until then every account is treated as an emergency account." }
        if (-not $NoWrite) {   # since when it is not known: Home says so after an hour
            try { [void](Set-PimEmergencyUnknownNote -ConnectionString $cs -Run -Known:($r.state -ne 'unknown')) } catch { Write-Warning "  [break-glass] since when the emergency accounts are not known was not noted ($((("$($_.Exception.Message)") -split "`n")[0]))" }
        }
    } catch { Write-Warning "  [break-glass] whether an emergency account is named was not looked at ($((("$($_.Exception.Message)") -split "`n")[0]))" }
}
