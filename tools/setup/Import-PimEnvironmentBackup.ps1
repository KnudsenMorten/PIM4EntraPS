<#
.SYNOPSIS
    Bring an environment's PIM configuration back from its backup into ANOTHER running environment: definitions
    (pim.Rows), settings (pim.Settings), the audit trail (pim.AuditEvents) and the commit undo snapshots (pim.Backups).

.DESCRIPTION
    Use it when an environment is replaced, rebuilt or lost and its configuration must continue in another one. Operator
    2026-10-04, after the internal environment was deleted without an export: "everything into the internal environment, keep the audit
    trail too".

    1. Restore the backup's BACPAC into a scratch database the operator can read, e.g.
         SqlPackage /a:Import /sf:PimPlatform.bacpac /tsn:.\SQLEXPRESS /tdn:PimRestore_old /ttsc:true
       and pass it as -SourceConnectionString.
    2. Run WITHOUT -Apply. You get the plan: rows to insert / already present per entity, every setting's action, the
       audit rows and snapshots to append, the change-queue items NOT carried over. The rules are in
       _PimEnvironmentImport.ps1 (tested offline by tests/Test-PimEnvironmentImport.ps1).
    3. Run with -Apply. In order:
       a. every target setting this run will touch is written to -BackupDir FIRST;
       b. 🔒 the engine is PAUSED (FeatureGates.gates.'scheduler.jobs' = false), so no tick applies half an import. While it is paused, no new
          feature version of PIM Manager is installed either; security updates still are. To keep this
          exact version while you restore, set the update hold as well (PIM_UPDATE_HOLD=1 on the update job);
       c. settings, rows, snapshots, audit rows, then one 'environment.import' audit row (with the source range);
       d. the engine stays PAUSED. You review the result (Manager: the Access / Delegations pages), then switch it back
          on yourself: Settings > Features > Scheduled jobs, or -ResumeEngine. The first runs after that are the
          engine taking over what the old environment managed.
    A row the target already has is never overwritten. A re-run inserts nothing twice: rows by key, snapshots by id, the
    audit trail by the import marker.

.PARAMETER SourceConnectionString
    The restored backup database (read only).
.PARAMETER TargetServer / -TargetDatabase / -TargetTenantId / -ClientId / -CertThumbprint
    The running environment's store. Signed in with an Entra token for Azure SQL from PIM-Rest's one token client, in
    that tenant (no az, no module -- PIM 100.41, framework 12.17): -ClientId + -CertThumbprint = a certificate
    identity in the store's SQL admin group; without them the Invardia Support app's session, else the person signs in
    in the browser (a member of the store's SQL admin group). Windows PowerShell 5.1 is recommended for the SQL login:
    pwsh 7 dropped the same login twice on the build host.
.PARAMETER SourceLabel
    Names the source in the audit marker (e.g. 'the internal environment 2026-10-02 19:01 BACPAC').
.PARAMETER FromTenantId
    Only for a backup that is not of the target company (or when the script can't see whose it is): the tenant id of the company the backup is
    from. Without it such a backup is refused and nothing is written. Who receives alerts and mail then stays as it is in the target.
.PARAMETER BringBack
    The plan names every person and every right that comes in, and apart from those what was removed in the target on purpose since the backup was
    made. What was removed stays away. To bring it back too, give the code that the plan shows below that list, together with -Apply. The code stands
    for exactly that list: when the list has changed, nothing is written and you look at the plan again.
    When the target's change history can't be read or does not reach back to the date of the copy, every person and right that is not there now is in
    that list too, because it may have been removed there before. An empty target needs no code.
.PARAMETER Apply / -ResumeEngine
    -Apply writes (and pauses the engine). -ResumeEngine only switches the scheduled jobs back on.
.EXAMPLE
    .\Import-PimEnvironmentBackup.ps1 -SourceConnectionString 'Server=.\SQLEXPRESS;Database=PimRestore_old;Integrated Security=True;TrustServerCertificate=True' `
        -TargetServer <sql-server>.database.windows.net -TargetTenantId <tenant> -SourceLabel 'old env 2026-10-02'
#>
[CmdletBinding()]
param(
    [string]$SourceConnectionString = '',
    [Parameter(Mandatory)][string]$TargetServer,
    [string]$TargetDatabase = 'PimPlatform',
    [Parameter(Mandatory)][string]$TargetTenantId,
    [string]$ClientId = '',
    [string]$CertThumbprint = '',
    [string]$SourceLabel = 'backup',
    [string]$BackupDir = (Join-Path ([IO.Path]::GetTempPath()) 'pim-import-backup'),
    [string]$FromTenantId = '',
    [string]$BringBack = '',
    [switch]$Apply,
    [switch]$ResumeEngine
)
#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '_PimEnvironmentImport.ps1')
function Say($m, $c = 'Gray') { Write-Host "[import] $m" -ForegroundColor $c }

# ---- connections -------------------------------------------------------------------------------------------------
# 100.41 (framework 12.17 NO-AZ): the SQL token comes from PIM-Rest's one token client, pinned to -TargetTenantId.
$solRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (-not (Get-Command Get-PimRestToken -ErrorAction SilentlyContinue)) { . (Join-Path $solRoot 'engine\_shared\PIM-Rest.ps1') }
if (-not (Get-Command Invoke-PimSetupArm -ErrorAction SilentlyContinue)) { . (Join-Path $solRoot 'engine\_shared\PIM-ArmSetup.ps1') }
if (-not "$($global:PIM_SetupRestMode)".Trim() -or "$($global:PIM_TenantId)".Trim().ToLowerInvariant() -ne "$TargetTenantId".Trim().ToLowerInvariant()) {
    $cn = @{ TenantId = "$TargetTenantId".Trim() }
    if ("$ClientId".Trim() -and "$CertThumbprint".Trim()) { $cn.ClientId = "$ClientId".Trim(); $cn.CertThumbprint = "$CertThumbprint".Trim() }
    [void](Connect-PimSetupRest @cn)
}
$tok = ''
try { $tok = "$(Get-PimRestToken -Resource 'https://database.windows.net/' -TenantId "$TargetTenantId".Trim())".Trim() } catch { Say "SQL token: $($_.Exception.Message)" 'Yellow' }
if (-not $tok) { throw "no Azure SQL token for tenant $TargetTenantId (sign in with an identity in the store's SQL admin group: -ClientId/-CertThumbprint, the Invardia Support app, or the browser)" }
$tgt = New-Object System.Data.SqlClient.SqlConnection "Server=tcp:$TargetServer,1433;Database=$TargetDatabase;Encrypt=True;TrustServerCertificate=False;Connection Timeout=30"
$tgt.AccessToken = $tok; $tgt.Open()
function Invoke-Sql {
    param([System.Data.SqlClient.SqlConnection]$Conn, [string]$Sql, [hashtable]$P = @{}, [System.Data.SqlClient.SqlTransaction]$Tx = $null, [switch]$NonQuery)
    $cmd = $Conn.CreateCommand(); $cmd.CommandText = $Sql; $cmd.CommandTimeout = 300; if ($Tx) { $cmd.Transaction = $Tx }
    foreach ($k in $P.Keys) { $v = $P[$k]; [void]$cmd.Parameters.AddWithValue("@$k", $(if ($null -eq $v) { [DBNull]::Value } else { $v })) }
    if ($NonQuery) { return $cmd.ExecuteNonQuery() }
    $t = New-Object System.Data.DataTable; $t.Load($cmd.ExecuteReader()); return ,$t
}
$me = (Invoke-Sql $tgt 'SELECT USER_NAME() u').Rows[0].u
Say "target $TargetServer/$TargetDatabase as $me" 'Cyan'

function Set-EngineJobs([bool]$On) {
    $cur = "$((Invoke-Sql $tgt "SELECT ValueJson FROM pim.Settings WHERE Name='FeatureGates'").Rows | ForEach-Object { $_.ValueJson })"
    $o = if ($cur.Trim()) { $cur | ConvertFrom-Json } else { [pscustomobject]@{ gates = [pscustomobject]@{} } }
    if (-not $o.PSObject.Properties['gates']) { $o | Add-Member -NotePropertyName gates -NotePropertyValue ([pscustomobject]@{}) }
    $o.gates | Add-Member -NotePropertyName 'scheduler.jobs' -NotePropertyValue $On -Force
    $j = $o | ConvertTo-Json -Depth 10 -Compress
    [void](Invoke-Sql $tgt "MERGE pim.Settings AS t USING (SELECT @n AS Name) s ON t.Name=s.Name WHEN MATCHED THEN UPDATE SET ValueJson=@v, UpdatedUtc=SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, ValueJson, UpdatedUtc) VALUES (@n, @v, SYSUTCDATETIME());" @{ n = 'FeatureGates'; v = $j } -NonQuery)
    $back = "$((Invoke-Sql $tgt "SELECT ValueJson FROM pim.Settings WHERE Name='FeatureGates'").Rows[0].ValueJson)" | ConvertFrom-Json
    if ([bool]$back.gates.'scheduler.jobs' -ne $On) { throw "the engine switch did not read back as $On" }
    # this is no person's setting in PIM Manager -- a person's earlier mark of 'scheduler.jobs' (who set it, when) is taken away
    [void](Invoke-Sql $tgt "UPDATE pim.Settings SET ValueJson = JSON_MODIFY(ValueJson, '$.keys.""scheduler.jobs""', NULL), UpdatedUtc = SYSUTCDATETIME() WHERE Name = 'UpdateSwitchMarks' AND ISJSON(ValueJson) = 1" -NonQuery)
}

if ($ResumeEngine) {
    Set-EngineJobs $true
    [void](Invoke-Sql $tgt "INSERT pim.AuditEvents (Actor, ActorSource, Action, Target, AfterJson, Result) VALUES (@a, 'setup', 'environment.import.resume', 'FeatureGates scheduler.jobs', @j, 'ok')" @{ a = "$me"; j = '{"scheduler.jobs":true}' } -NonQuery)
    Say "scheduled jobs are ON again -- the engine takes over on its next tick" 'Green'
    $tgt.Close(); return
}
if (-not $SourceConnectionString) { throw '-SourceConnectionString is required (the restored backup database)' }
$src = New-Object System.Data.SqlClient.SqlConnection $SourceConnectionString; $src.Open()

# ---- IMPORT-COMPANY-1: whose backup is this? ---------------------------------------------------------------------
$found = @(); $unread = ''
try {
    if (-not [int](Invoke-Sql $src "SELECT CASE WHEN OBJECT_ID('pim.AccessGrant') IS NULL THEN 0 ELSE 1 END b").Rows[0].b) { throw 'it is from before PIM Manager kept that' }
    $found = @((Invoke-Sql $src 'SELECT DISTINCT LOWER(CONVERT(NVARCHAR(36), PrincipalTenantId)) t FROM pim.AccessGrant').Rows | ForEach-Object { "$($_.t)" })
} catch { $unread = "$($_.Exception.Message)" }
$company = Get-PimImportCompanyCheck -Found $found -Target $TargetTenantId -Said $FromTenantId -Unread $unread
Say $company.text $(if ($company.ok) { 'Gray' } else { 'Yellow' })
if (-not $company.ok -and $Apply) {
    $src.Close(); $tgt.Close()
    throw "nothing was taken over: $($company.text)"
}

# ---- read both sides ---------------------------------------------------------------------------------------------
$sRows = @((Invoke-Sql $src 'SELECT Entity, [Key], DataJson, UpdatedUtc FROM pim.Rows').Rows)
$tRows = @((Invoke-Sql $tgt 'SELECT Entity, [Key] FROM pim.Rows').Rows)
$rowPlan = Get-PimImportRowPlan -Source $sRows -Target $tRows
# IMPORT-NAMES-1: what was removed in the target on purpose is named and stays away, unless the yes (-BringBack) is for exactly those names.
$removedHere = $null; $since = ''; $whyNot = ''; $copyDay = ''; $reaches = $false; $fromTheStart = $false
try {
    if (-not [int](Invoke-Sql $tgt "SELECT CASE WHEN OBJECT_ID('pim.CommitJournal') IS NULL THEN 0 ELSE 1 END b").Rows[0].b) { throw 'the target keeps no history of its changes' }
    $removedHere = @{}
    foreach ($r in (Invoke-Sql $tgt "SELECT Entity, [Key], InitiatedBy, CommittedUtc FROM (SELECT Entity, [Key], Op, InitiatedBy, CommittedUtc, ROW_NUMBER() OVER (PARTITION BY Entity, [Key] ORDER BY Id DESC) AS n FROM pim.CommitJournal) x WHERE n = 1 AND Op = N'Remove'").Rows) {
        $removedHere["$($r.Entity)|$($r.Key)".ToLowerInvariant()] = @{ by = "$($r.InitiatedBy)"; when = ([datetime]$r.CommittedUtc).ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) }
    }
    # since when the history knows: since its table is there, or an older entry of a database that was put back
    $h = (Invoke-Sql $tgt @"
SELECT (SELECT DATEADD(MINUTE, DATEDIFF(MINUTE, GETDATE(), GETUTCDATE()), create_date) FROM sys.tables WHERE object_id = OBJECT_ID('pim.CommitJournal')) AS made,
       (SELECT DATEADD(MINUTE, DATEDIFF(MINUTE, GETDATE(), GETUTCDATE()), create_date) FROM sys.tables WHERE object_id = OBJECT_ID('pim.Rows')) AS store,
       (SELECT MIN(CommittedUtc) FROM pim.CommitJournal) AS firstChange, (SELECT MIN(UpdatedUtc) FROM pim.Rows) AS firstLine
"@).Rows[0]
    if ($h.made -is [DBNull] -or $h.store -is [DBNull]) { throw 'it could not be read since when the target keeps the history of its changes' }
    $made = [datetime]$h.made; $sinceUtc = $made
    if ($h.firstChange -isnot [DBNull] -and [datetime]$h.firstChange -lt $sinceUtc) { $sinceUtc = [datetime]$h.firstChange }
    $since = $sinceUtc.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)
    # made together with the target itself, and nothing in the target is older: then it knows every removal there ever was here
    $fromTheStart = ($made - [datetime]$h.store).TotalMinutes -lt 60 -and $sinceUtc -ge $made.AddMinutes(-60) -and ($h.firstLine -is [DBNull] -or [datetime]$h.firstLine -ge $made.AddMinutes(-60))
    $c = (Invoke-Sql $src 'SELECT (SELECT MAX(UpdatedUtc) FROM pim.Rows) AS a, (SELECT MAX(Ts) FROM pim.AuditEvents) AS b').Rows[0]
    $copyUtc = [datetime]::MinValue; foreach ($x in $c.a, $c.b) { if ($x -isnot [DBNull] -and [datetime]$x -gt $copyUtc) { $copyUtc = [datetime]$x } }
    $copyDay = $copyUtc.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture)
    $reaches = $fromTheStart -or $sinceUtc -le $copyUtc
} catch { $removedHere = $null; $reaches = $false; $whyNot = "$($_.Exception.Message)" }
# an empty installation: nobody and no right is here, and none was removed. Then there is nothing to bring back.
$isPersonOrRight = { param($e) "$e" -like 'Account-Definitions-*' -or "$e" -like 'PIM-Assignments-*' }
$empty = -not @($tRows | Where-Object { & $isPersonOrRight $_.Entity }).Count -and ($null -eq $removedHere -or -not @($removedHere.Keys | Where-Object { & $isPersonOrRight $_ }).Count)
if ($empty -and $null -eq $removedHere) { $removedHere = @{} }
$live = @{}; foreach ($r in $tRows) { $live["$($r.Entity)|$($r.Key)".ToLowerInvariant()] = $true }
$split = Split-PimImportRemovedHere -Rows $rowPlan.insert -Removed $removedHere -LiveKeys $live -NotKnown:(-not $reaches -and -not $empty)
$sSet = @{}; foreach ($r in (Invoke-Sql $src 'SELECT Name, ValueJson FROM pim.Settings').Rows) { $sSet["$($r.Name)"] = "$($r.ValueJson)" }
$tSet = @{}; foreach ($r in (Invoke-Sql $tgt 'SELECT Name, ValueJson FROM pim.Settings').Rows) { $tSet["$($r.Name)"] = "$($r.ValueJson)" }
$setPlan = @(foreach ($n in @($sSet.Keys | Sort-Object)) { Get-PimImportSettingAction -Name $n -SourceJson $sSet[$n] -TargetJson $(if ($tSet.ContainsKey($n)) { $tSet[$n] } else { '' }) -SameCompany:(-not $company.other) })
if ($company.other) { foreach ($s in @($setPlan | Where-Object { $_.name -in 'Alerting', 'EmailControls' -and $_.action -notin 'same', 'skip' })) { $s.action = 'skip'; $s.note = 'who receives mail here stays as it is' } }
$held = @($split.held | ForEach-Object { @{ label = $_.label; why = $_.why } })
$mayOpen = @()
foreach ($s in $setPlan) { foreach ($p in @(Get-PimImportSettingPeople -Name $s.name -SourceJson $sSet[$s.name] -TargetJson $(if ($tSet.ContainsKey($s.name)) { $tSet[$s.name] } else { '' }))) { if ($empty) { $mayOpen += "$($s.name)|$p" } else { $held += @{ label = "$($s.name)|$p"; why = 'may open PIM Manager again; not in the list of the target' } } } }
$code = $(if ($held.Count) { Get-PimImportBringBackCode -Labels @($held | ForEach-Object { $_.label }) } else { '' })
$back = [bool]"$BringBack".Trim()
if ($back -and "$BringBack".Trim() -ine $code) {
    $src.Close(); $tgt.Close()
    throw "nothing was written: the code '$("$BringBack".Trim())' is not the code of the list of what was removed here. $(if ($code) { 'The list has changed or the code is wrong. Run the script without -Apply, look at the names, and use the code it shows.' } else { 'There is nothing in that list now: leave -BringBack out.' })"
}
if (-not $back -and $held.Count) {
    $rowPlan.insert = @($split.come)
    foreach ($h in $split.held) { $rowPlan.perEntity["$($h.row.Entity)"].insert-- }
    foreach ($s in $setPlan) { if (@($held | Where-Object { $_.label -like "$($s.name)|*" }).Count -and $s.action -in 'copy', 'union') { $s.action = 'skip'; $s.note = 'the people in it are named below' } }
}
# TAKEN-BACK-HERE-1: which rights of the managing company were taken back is not known, so none of them comes in
$noNotes = @($setPlan | Where-Object { $_.action -eq 'stop' })
$stopped = @(if ($noNotes.Count) { $rowPlan.insert | Where-Object { "$($_.Entity)" -eq 'PIM-Assignments-Admins' -and "$((ConvertFrom-PimImportJson "$($_.DataJson)").Owner)".Trim() -ieq 'MSP' } })
if ($stopped.Count) { $rowPlan.insert = @($rowPlan.insert | Where-Object { $stopped -notcontains $_ }); $rowPlan.perEntity['PIM-Assignments-Admins'].insert -= $stopped.Count }
$audit = (Invoke-Sql $src 'SELECT COUNT(*) c, MIN(Ts) mn, MAX(Ts) mx, MIN(Id) idmin, MAX(Id) idmax FROM pim.AuditEvents').Rows[0]
$marker = "import:$SourceLabel|audit:$($audit.idmin)-$($audit.idmax)"
$already = [int](Invoke-Sql $tgt "SELECT COUNT(*) c FROM pim.AuditEvents WHERE Action='environment.import' AND Target=@t" @{ t = $marker }).Rows[0].c
$hasBackups = [bool](Invoke-Sql $tgt "SELECT CASE WHEN OBJECT_ID('pim.Backups') IS NULL THEN 0 ELSE 1 END b").Rows[0].b
$sSnap = @((Invoke-Sql $src 'SELECT Id, Entity, TakenUtc, [By], Reason, RowCount2, BodyJson FROM pim.Backups').Rows)
$tSnapIds = @{}; if ($hasBackups) { foreach ($r in (Invoke-Sql $tgt 'SELECT Id FROM pim.Backups').Rows) { $tSnapIds["$($r.Id)"] = $true } }
$newSnap = @($sSnap | Where-Object { -not $tSnapIds.ContainsKey("$($_.Id)") })
$queue = @((Invoke-Sql $src 'SELECT Status, COUNT(*) c FROM pim.ChangeQueue GROUP BY Status').Rows)

# ---- the plan ------------------------------------------------------------------------------------------------------
Say "=== PLAN: $SourceLabel -> $TargetServer ===" 'Cyan'
Say ("rows: {0} to insert, {1} already in the target (left alone)" -f $rowPlan.insert.Count, $rowPlan.conflict.Count)
foreach ($e in @($rowPlan.perEntity.Keys | Sort-Object)) { Say ("  {0,-40} insert {1,4}  present {2,4}" -f $e, $rowPlan.perEntity[$e].insert, $rowPlan.perEntity[$e].conflict) }
# who comes in and who gets a right, by name: the first ones here, everybody in a file
$comes = @(@($rowPlan.insert | Where-Object { & $isPersonOrRight $_.Entity } | ForEach-Object { "$($_.Entity)|$($_.Key)" }) + $mayOpen | Sort-Object)
$listFile = ''
if ($comes.Count -or $held.Count) {
    New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null
    $listFile = Join-Path $BackupDir "pim-import-names-$([datetime]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')).txt"
    $text = @("People and rights that come in ($($comes.Count)):") + $comes + @('', "$(if ($back) { 'Removed here or not known, and brought in' } else { 'Removed here or not known, and NOT brought in' }) ($($held.Count)):") + @($held | ForEach-Object { "$($_.label)   ($($_.why))" })
    [IO.File]::WriteAllLines($listFile, [string[]]$text, (New-Object System.Text.UTF8Encoding $false))
}
Say ("people and rights that come in: {0}" -f $comes.Count)
foreach ($x in @($comes | Select-Object -First 20)) { Say "  $x" }
if ($comes.Count -gt 20) { Say "  and $($comes.Count - 20) more, all in $listFile" }
if ($empty) { Say 'nobody and no right is in the target yet, so nothing is brought back' }
elseif ($whyNot) { Say "what was removed here could not be read ($whyNot): a person or right that is not here now comes in only with your yes" 'Yellow' }
elseif ($fromTheStart) { Say "what was removed here is known since $since, the day this installation was made" }
elseif ($reaches) { Say "what was removed here is known since $since; the copy is from $copyDay" }
else { Say "what was removed here is known since $since only, and the copy is older ($copyDay): a person or right that is not here now may have been removed before, so it comes in only with your yes" 'Yellow' }
if ($held.Count) {
    Say ("{0}: {1}" -f $(if ($back) { 'removed here or not known, and BROUGHT IN with your yes' } else { 'removed here or not known, NOT brought in' }), $held.Count) 'Yellow'
    foreach ($x in @($held | Select-Object -First 20)) { Say "  $($x.label)   ($($x.why))" 'Yellow' }
    if ($held.Count -gt 20) { Say "  and $($held.Count - 20) more, all in $listFile" 'Yellow' }
    if (-not $back) { Say "to bring back exactly these too: -Apply -BringBack $code" 'Yellow' }
}
if ($listFile) { Say "the whole list: $listFile" }
foreach ($n in $noNotes) { Say "NOT brought in: $($n.name) ($($n.note)). So $($stopped.Count) right(s) of the managing company stay out too: $((@($stopped | ForEach-Object { $_.Key } | Select-Object -First 20)) -join ', ')" 'Yellow' }
foreach ($a in 'copy', 'merge', 'union', 'replace', 'skip') {
    $l = @($setPlan | Where-Object { $_.action -eq $a })
    if ($l.Count) { Say ("settings {0,-8} {1,3}: {2}" -f $a, $l.Count, (($l | ForEach-Object { if ($_.note -and $a -eq 'union') { "$($_.name) ($($_.note))" } else { $_.name } }) -join ', ')) }
}
Say ("settings same      {0,3}" -f @($setPlan | Where-Object { $_.action -eq 'same' }).Count)
Say ("audit: {0} rows {1} .. {2} -- {3}" -f $audit.c, $audit.mn, $audit.mx, $(if ($already) { 'ALREADY IMPORTED (marker found) -- skipped' } else { 'appended as they are, plus one environment.import row' }))
Say ("undo snapshots: {0} new of {1}{2}" -f $newSnap.Count, $sSnap.Count, $(if (-not $hasBackups) { ' (the target has no pim.Backups table yet -- it is created with the Manager''s own definition)' }))
Say ("change queue NOT carried over: {0}" -f (($queue | ForEach-Object { "$($_.Status) $($_.c)" }) -join ', '))
if (-not $Apply) { Say 'plan only -- run again with -Apply to write (it pauses the engine first)' 'Yellow'; $src.Close(); $tgt.Close(); return }

# ---- apply ---------------------------------------------------------------------------------------------------------
New-Item -ItemType Directory -Force -Path $BackupDir | Out-Null
$stamp = [datetime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
$bk = Join-Path $BackupDir "pim-settings-before-import-$stamp.json"
$touched = @($setPlan | Where-Object { $_.action -in 'copy', 'merge', 'union', 'replace' } | ForEach-Object { $_.name }) + 'FeatureGates'
$before = [ordered]@{}; foreach ($n in $touched) { $before[$n] = $(if ($tSet.ContainsKey($n)) { $tSet[$n] } else { $null }) }
($before | ConvertTo-Json -Depth 4) | Set-Content -LiteralPath $bk -Encoding UTF8
Say "target settings before the import: $bk" 'DarkGray'

Set-EngineJobs $false
Say 'engine PAUSED (FeatureGates scheduler.jobs = false) -- it stays paused until you resume it. Until then no new feature version of PIM Manager is installed; security updates still are. To keep this exact version while you restore, set the update hold as well (PIM_UPDATE_HOLD=1 on the update job)' 'Yellow'

if (-not $hasBackups -and $newSnap.Count) {
    # The Manager creates pim.Backups on first use; a target that never used it has none. SAME DDL as
    # engine/_shared/PIM-CommitBackup.ps1 Initialize-PimBackupStore (Test-PimEnvironmentImport pins the two together).
    [void](Invoke-Sql $tgt @"
IF SCHEMA_ID('pim') IS NULL BEGIN BEGIN TRY EXEC ('CREATE SCHEMA pim AUTHORIZATION dbo'); END TRY BEGIN CATCH IF SCHEMA_ID('pim') IS NULL EXEC ('CREATE SCHEMA pim'); END CATCH END;
IF OBJECT_ID('pim.Backups') IS NULL
CREATE TABLE pim.Backups (
    Id        NVARCHAR(200) NOT NULL PRIMARY KEY,
    Entity    NVARCHAR(100) NOT NULL,
    TakenUtc  DATETIME2     NOT NULL CONSTRAINT DF_Backups_Taken DEFAULT SYSUTCDATETIME(),
    [By]      NVARCHAR(256) NULL,
    Reason    NVARCHAR(400) NULL,
    RowCount2 INT           NOT NULL CONSTRAINT DF_Backups_RowCount DEFAULT 0,
    BodyJson  NVARCHAR(MAX) NULL
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_pim_Backups_Entity_Taken' AND object_id = OBJECT_ID('pim.Backups'))
CREATE INDEX IX_pim_Backups_Entity_Taken ON pim.Backups (Entity, TakenUtc);
"@ -NonQuery)
    $hasBackups = $true
    Say 'created pim.Backups (the Manager''s own definition) for the undo snapshots' 'DarkGray'
}

$tx = $tgt.BeginTransaction()
try {
    foreach ($s in @($setPlan | Where-Object { $_.action -in 'copy', 'merge', 'union', 'replace' })) {
        if ($s.name -eq 'FeatureGates') {
            # keep the pause: the imported gates are merged, but scheduler.jobs stays false until -ResumeEngine
            $fo = $s.valueJson | ConvertFrom-Json; if ($fo.PSObject.Properties['gates']) { $fo.gates | Add-Member -NotePropertyName 'scheduler.jobs' -NotePropertyValue $false -Force }
            $s.valueJson = $fo | ConvertTo-Json -Depth 10 -Compress
        }
        [void](Invoke-Sql $tgt "MERGE pim.Settings AS t USING (SELECT @n AS Name) s ON t.Name=s.Name WHEN MATCHED THEN UPDATE SET ValueJson=@v, UpdatedUtc=SYSUTCDATETIME() WHEN NOT MATCHED THEN INSERT (Name, ValueJson, UpdatedUtc) VALUES (@n, @v, SYSUTCDATETIME());" @{ n = $s.name; v = $s.valueJson } -Tx $tx -NonQuery)
    }
    foreach ($r in $rowPlan.insert) {
        [void](Invoke-Sql $tgt "IF NOT EXISTS (SELECT 1 FROM pim.Rows WHERE Entity=@e AND [Key]=@k) INSERT pim.Rows (Entity, [Key], DataJson, UpdatedUtc) VALUES (@e, @k, @d, SYSUTCDATETIME())" @{ e = "$($r.Entity)"; k = "$($r.Key)"; d = "$($r.DataJson)" } -Tx $tx -NonQuery)
    }
    if ($hasBackups) {
        foreach ($b in $newSnap) {
            [void](Invoke-Sql $tgt "IF NOT EXISTS (SELECT 1 FROM pim.Backups WHERE Id=@i) INSERT pim.Backups (Id, Entity, TakenUtc, [By], Reason, RowCount2, BodyJson) VALUES (@i, @e, @t, @b, @r, @c, @j)" @{ i = "$($b.Id)"; e = "$($b.Entity)"; t = $b.TakenUtc; b = "$($b.By)"; r = "$($b.Reason)"; c = $b.RowCount2; j = "$($b.BodyJson)" } -Tx $tx -NonQuery)
        }
    }
    $nAudit = 0
    if (-not $already) {
        foreach ($a in (Invoke-Sql $src 'SELECT Ts, RunId, CorrelationId, Actor, ActorSource, Action, Target, BeforeJson, AfterJson, Result, WhatIf FROM pim.AuditEvents ORDER BY Id').Rows) {
            [void](Invoke-Sql $tgt "INSERT pim.AuditEvents (Ts, RunId, CorrelationId, Actor, ActorSource, Action, Target, BeforeJson, AfterJson, Result, WhatIf) VALUES (@ts, @ri, @ci, @ac, @as, @an, @tg, @bj, @aj, @rs, @wi)" @{
                ts = $a.Ts; ri = $a.RunId; ci = $a.CorrelationId; ac = $a.Actor; as = $a.ActorSource; an = $a.Action; tg = $a.Target; bj = $a.BeforeJson; aj = $a.AfterJson; rs = $a.Result; wi = $a.WhatIf } -Tx $tx -NonQuery)
            $nAudit++
        }
        $after = [ordered]@{ source = $SourceLabel; fromTenant = $company.from; rowsInserted = $rowPlan.insert.Count; rowsPresent = $rowPlan.conflict.Count; auditAppended = $nAudit; auditRange = "$($audit.mn) .. $($audit.mx)"; snapshots = $newSnap.Count; leftOut = $(if ($back) { 0 } else { $held.Count })
                             settings = [ordered]@{ copy = @($setPlan | ? { $_.action -eq 'copy' } | % { $_.name }); merge = @($setPlan | ? { $_.action -eq 'merge' } | % { $_.name }); union = @($setPlan | ? { $_.action -eq 'union' } | % { $_.name }); replace = @($setPlan | ? { $_.action -eq 'replace' } | % { $_.name }); skip = @($setPlan | ? { $_.action -eq 'skip' } | % { $_.name }) }
                             settingsBackupFile = $bk; enginePaused = $true }
        [void](Invoke-Sql $tgt "INSERT pim.AuditEvents (Actor, ActorSource, Action, Target, AfterJson, Result) VALUES (@a, 'setup', 'environment.import', @t, @j, 'ok')" @{ a = "$me"; t = $marker; j = ($after | ConvertTo-Json -Depth 6 -Compress) } -Tx $tx -NonQuery)
    }
    if ($held.Count) {
        $names = [ordered]@{ source = $SourceLabel; count = $held.Count; code = $code; names = @($held | Select-Object -First 200 | ForEach-Object { $_.label }); list = $listFile }
        [void](Invoke-Sql $tgt "INSERT pim.AuditEvents (Actor, ActorSource, Action, Target, AfterJson, Result) VALUES (@a, 'setup', @n, @t, @j, @r)" @{ a = "$me"; n = $(if ($back) { 'environment.import.brought-back' } else { 'environment.import.left-out' }); t = $marker; j = ($names | ConvertTo-Json -Depth 4 -Compress); r = $(if ($back) { 'ok' } else { 'refused' }) } -Tx $tx -NonQuery)
    }
    $tx.Commit()
} catch { try { $tx.Rollback() } catch { }; Say "FAILED -- rolled back, the target is as before (the engine stays PAUSED): $($_.Exception.Message)" 'Red'; throw }

# ---- verify --------------------------------------------------------------------------------------------------------
$miss = 0; $tKeys = @{}; foreach ($r in (Invoke-Sql $tgt 'SELECT Entity, [Key] FROM pim.Rows').Rows) { $tKeys["$($r.Entity)|$($r.Key)".ToLowerInvariant()] = $true }
$out = @{}; if (-not $back) { foreach ($h in $held) { $out["$($h.label)".ToLowerInvariant()] = $true } }
$stay = @{}; foreach ($h in $stopped) { $stay["$($h.Entity)|$($h.Key)".ToLowerInvariant()] = $true }   # kept out by name above, so not missing
foreach ($r in $sRows) { if ($out.ContainsKey("$($r.Entity)|$($r.Key)".ToLowerInvariant()) -or $stay.ContainsKey("$($r.Entity)|$($r.Key)".ToLowerInvariant())) { continue }; if (-not $tKeys.ContainsKey("$($r.Entity)|$($r.Key)".ToLowerInvariant())) { $miss++ } }
$imp = [int](Invoke-Sql $tgt "SELECT COUNT(*) c FROM pim.AuditEvents WHERE Action='environment.import' AND Target=@t" @{ t = $marker }).Rows[0].c
if ($out.Count) { Say ("left out because it was removed here or that is not known: {0} (see {1})" -f $out.Count, $listFile) 'Yellow' }
Say ("verified: every source row that comes in is in the target ({0} missing), import marker {1}, engine paused" -f $miss, $(if ($imp) { 'present' } else { 'MISSING' })) $(if ($miss -or -not $imp) { 'Red' } else { 'Green' })
Say 'NEXT: review in the Manager, then resume the engine: Settings > Features > Scheduled jobs, or this script -ResumeEngine' 'Yellow'
$src.Close(); $tgt.Close()
if ($miss -or -not $imp) { exit 1 }
