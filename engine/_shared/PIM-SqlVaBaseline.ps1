<#
.SYNOPSIS
    SQL-VA-BASELINE-1 (framework; 3.1.118): Defender for SQL flags PIM's OWN members and signed procedures in three checks -- VA1258
    (database owners), VA2108 (members of the high-impact database roles) and VA2129 (signed modules). The updater records a
    baseline for them, and ONLY for an exact match.

.DESCRIPTION
    The first version (2026-12-22) was taken back: it read the members, the grant record and the Support state from a pim.Settings
    row, and the Manager or an open Support session can write such a row -- a forged one could have put a strange database owner in
    the baseline. So NOTHING is read from a stored row any more:
      live sets   the signed, read-only procedure [pim].[usp_AccessFacts] @VaSets = 1, asked NOW, answered to the updater's role
                  only. An altered procedure loses its signature and answers visible = 0: nothing is recorded.
      the updater the caller itself, as that procedure sees it (its SID), never a stored name.
      db_owner?   whether this install gave the updater db_owner (an install made before 3.1.97) comes from the database job's own
                  definition over ARM (PIM_DBINIT_SQL_ACCESS updaterDbOwner). Not readable = nothing is recorded.
      expected    the access code of THIS signed release (Get-PimSqlVaExpectedSet) -- never a list somebody can change.
      Support     an open session makes the Support app a database owner. ANY owner PIM did not put there stops the whole run, also
                  for the two other checks. The Support app is never in the expected set.
    One scan row = one live entry: the counts must be equal, no two rows may be the same entry. Every write is audited first (no audit
    row = no write). Log lines say how many, never who; the audit row holds the names.
    ARM (Microsoft.Sql, express configuration): GET <db>/sqlVulnerabilityAssessments/default/scans[/<id>/scanResults/<rule>];
    PUT <db>/sqlVulnerabilityAssessments/default/baselines/default/rules/<rule> -- the ONE-RULE baseline, so every other rule keeps
    what it has. Contributor on the install's resource group covers it (the updater has it): no new right.
#>
#Requires -Version 5.1
Set-StrictMode -Off

function Get-PimSqlVaChecks { <# PURE. LITERAL. #> return @('VA1258', 'VA2108', 'VA2129') }
function Get-PimSqlVaHighImpactRoles { <# PURE. LITERAL. The fixed database roles VA2108 reports. #> return @('db_owner', 'db_securityadmin', 'db_accessadmin', 'db_backupoperator', 'db_ddladmin') }
function Get-PimSqlVaArmApiVersion { <# PURE. LITERAL. #> return '2025-01-01' }
function Get-PimSqlVaLiveCall { <# PURE. LITERAL. The one read. #> return "DECLARE @pimFacts NVARCHAR(100) = CASE WHEN OBJECT_ID(N'pimaccess.usp_AccessFacts') IS NOT NULL THEN N'[pimaccess].[usp_AccessFacts]' ELSE N'[pim].[usp_AccessFacts]' END; EXEC @pimFacts @VaSets = 1;" }
function Get-PimSqlVaAccessSignerPrefix { <# PURE. LITERAL. The signer of pim.usp_ApplyAccess before it got its own schema (PIM-SqlAccess.ps1). #> return 'pim_access_signer' }
# The support module's names, copied: the updater never loads that module (its SQL holds security statements); the test proves them equal.
function Get-PimSqlVaSupportSchemaName { <# PURE. LITERAL. #> return 'pimsupport' }
function Get-PimSqlVaSupportSignerPrefix { <# PURE. LITERAL. #> return 'pimsupport_signer' }
function Get-PimSqlVaSupportProcedureNames { <# PURE. LITERAL. #> return @('usp_SupportGrant', 'usp_SupportRevoke', 'usp_SupportState', 'usp_SupportSqlVersion') }

function ConvertTo-PimSqlVaSidKey {
    <# PURE. A SID as upper-case hex with 0x; '' when it is not hex. #>
    param([AllowNull()][AllowEmptyString()][string]$Sid)
    $h = "$Sid".Trim() -replace '^0[xX]', ''
    if ($h -notmatch '^[0-9A-Fa-f]+$') { return '' }
    return '0x' + $h.ToUpperInvariant()
}

function ConvertFrom-PimSqlVaLive {
    <# PURE. The procedure's answer (JSON) -> { ok; reason; meSid; dbOwners[]; highImpact[]; signedModules[] }. Never throws. #>
    param([AllowNull()][AllowEmptyString()][string]$Json)
    $no = { param($why) [pscustomobject]@{ ok = $false; reason = $why; meSid = ''; dbOwners = @(); highImpact = @(); signedModules = @() } }
    $j = $null; try { $j = "$Json" | ConvertFrom-Json } catch { $j = $null }
    if ($null -eq $j -or -not $j.PSObject.Properties['visible']) { return (& $no 'the database did not answer the question') }
    if ("$($j.visible)" -ne '1') { return (& $no 'the signed procedure cannot see the members (not signed, or this is not the updater)') }
    $me = ConvertTo-PimSqlVaSidKey -Sid "$($j.meSid)"
    if (-not $me) { return (& $no 'the database did not say who asks') }
    $list = { param($v) [object[]]@(@($v) | Where-Object { $null -ne $_ }) }
    $o = & $list $j.dbOwners; $h = & $list $j.highImpact; $m = & $list $j.signedModules
    if (-not @($o | Where-Object { "$($_.name)" -eq 'dbo' }).Count) { return (& $no 'the list of database owners is not complete') }   # dbo is always one
    return [pscustomobject]@{ ok = $true; reason = ''; meSid = $me; dbOwners = @($o); highImpact = @($h); signedModules = @($m) }
}

function Get-PimSqlVaUpdaterOwnerFromJob {
    <#
      PURE. Did this install make its updater a database owner? From the database job's OWN definition (ARM), never a stored row.
      $true / $false; $null = not known (no such job, or not a database job): then nothing is recorded.
    #>
    param([AllowNull()][object]$Job)
    $env = @(@($Job.properties.template.containers) | Where-Object { $_ } | Select-Object -First 1 | ForEach-Object { $_.env } | Where-Object { $_ })
    if (-not @($env | Where-Object { "$($_.name)" -like 'PIM_DBINIT_*' }).Count) { return $null }
    $raw = "$(@($env | Where-Object { "$($_.name)" -eq 'PIM_DBINIT_SQL_ACCESS' } | ForEach-Object { $_.value })[0])".Trim()
    if (-not $raw) { return $true }   # an install made before 3.1.97: owner decision d4a324be
    $a = $null; try { $a = $raw | ConvertFrom-Json } catch { return $null }
    if ($null -eq $a) { return $null }
    return (-not ($a.PSObject.Properties['updaterDbOwner'] -and $a.updaterDbOwner -is [bool] -and -not $a.updaterDbOwner))
}

function Get-PimSqlVaExpectedSet {
    <# PURE. Who and what PIM's access code put in the three checks at an install like this. { roles = role -> @{ dbo; sids; certPrefix }; modules }. #>
    param([Parameter(Mandatory)][string]$UpdaterSid, [Parameter(Mandatory)][bool]$UpdaterDbOwner)
    $roles = @{}
    foreach ($r in Get-PimSqlVaHighImpactRoles) { $roles[$r] = @{ dbo = $false; sids = @(); certPrefix = '' } }
    $roles['db_owner'].dbo = $true; $roles['db_owner'].certPrefix = (Get-PimSqlVaSupportSignerPrefix)
    $own = if ($UpdaterDbOwner) { @((Get-PimSqlComponentAccess -Component 'updater').roles) } else { @(Get-PimSqlUpdaterLeastRoles) }
    foreach ($r in $own) { if ($roles.ContainsKey("$r")) { $roles["$r"].sids = @(ConvertTo-PimSqlVaSidKey -Sid $UpdaterSid) } }
    # OWN-PLACE-1: the two access procedures, by their place in the schema pim (the first two) and in their own schema
    $mods = @{ 'pim.usp_applyaccess' = (Get-PimSqlVaAccessSignerPrefix); 'pim.usp_accessfacts' = 'pim_facts_signer'
               'pimaccess.usp_applyaccess' = (Get-PimSqlAccessSignerPrefix); 'pimaccess.usp_accessfacts' = (Get-PimSqlAccessFactsSignerPrefix) }
    foreach ($p in Get-PimSqlVaSupportProcedureNames) { $mods["$(Get-PimSqlVaSupportSchemaName).$p".ToLowerInvariant()] = (Get-PimSqlVaSupportSignerPrefix) }
    return [pscustomobject]@{ roles = $roles; modules = $mods }
}

function Test-PimSqlVaMemberExpected {
    <# PURE. One live member { name; sid; type } against one role's expectation. #>
    param([AllowNull()][object]$Expect, [Parameter(Mandatory)][object]$Entry)
    if (-not $Expect) { return $false }
    $t = "$($Entry.type)".Trim(); $s = ConvertTo-PimSqlVaSidKey -Sid "$($Entry.sid)"
    if ($Expect.dbo -and "$($Entry.name)" -ceq 'dbo') { return $true }
    if ($s -and $t -in @('E', 'X') -and @($Expect.sids) -contains $s) { return $true }
    return ($t -eq 'C' -and $Expect.certPrefix -and "$($Entry.name)" -match "^$([regex]::Escape($Expect.certPrefix))_\d{14}$")
}

function Get-PimSqlVaEntries {
    <# PURE. The live entries of one check: { key; cells = what a scan row must hold; expected }. #>
    param([Parameter(Mandatory)][string]$Check, [Parameter(Mandatory)][object]$Live, [Parameter(Mandatory)][object]$Expected)
    switch ($Check) {
        'VA1258' { foreach ($e in $Live.dbOwners) { [pscustomobject]@{ key = "$($e.name)"; who = $e; role = ''; module = ''; expected = (Test-PimSqlVaMemberExpected -Expect $Expected.roles['db_owner'] -Entry $e) } } }
        'VA2108' { foreach ($e in $Live.highImpact) { [pscustomobject]@{ key = "$($e.role)|$($e.name)"; who = $e; role = "$($e.role)"; module = ''; expected = (Test-PimSqlVaMemberExpected -Expect $Expected.roles["$($e.role)"] -Entry $e) } } }
        'VA2129' {
            foreach ($e in $Live.signedModules) {
                $k = "$($e.schema).$($e.name)"; $pfx = "$($Expected.modules[$k.ToLowerInvariant()])"
                [pscustomobject]@{ key = $k; who = $null; role = ''; module = $e; expected = [bool]($pfx -and "$($e.signer)" -match "^$([regex]::Escape($pfx))_\d{14}$") }
            }
        }
    }
}

function Test-PimSqlVaRowIsEntry {
    <# PURE. Is this scan row (its cells) that live entry? The column order of a rule is not documented, so cells are matched by value. #>
    param([Parameter(Mandatory)][string]$Check, [string[]]$Cells = @(), [Parameter(Mandatory)][object]$Entry)
    $has = { param($v) "$v" -and @($Cells | Where-Object { $_ -ieq "$v" }).Count -gt 0 }
    if ($Check -eq 'VA2129') {
        $s = "$($Entry.module.schema)"; $n = "$($Entry.module.name)"
        return [bool]((& $has "$s.$n") -or (& $has "[$s].[$n]") -or ((& $has $s) -and (& $has $n)))
    }
    if ($Check -eq 'VA2108' -and -not (& $has $Entry.role)) { return $false }
    if (& $has $Entry.who.name) { return $true }
    $sid = ConvertTo-PimSqlVaSidKey -Sid "$($Entry.who.sid)"
    return [bool]($sid -and @($Cells | Where-Object { (ConvertTo-PimSqlVaSidKey -Sid $_) -eq $sid }).Count)
}

function ConvertTo-PimSqlVaRows {
    <# PURE. A scan result's rows as string arrays, unchanged in order and text. #>
    param([AllowNull()][object]$Rows)
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($r in @($Rows)) { if ($null -ne $r) { $out.Add([string[]]@(@($r) | ForEach-Object { "$_" })) } }
    return , $out.ToArray()
}

function Get-PimSqlVaBaselineDecision {
    <#
      PURE. -> { blocked; reason; checks[] = { rule; record; reason; rows; principals[] } }.
        blocked  the live answer is not usable | the job's record is not known | a database owner PIM did not put there
        record   every live entry is PIM's own AND the scan's rows and the live entries are the same set, one row for one entry
      Without -ScanResults only "blocked" is decided, so nothing is asked of ARM when nothing can be recorded.
    #>
    param([AllowNull()][object]$Live, [AllowNull()][object]$UpdaterDbOwner, [System.Collections.IDictionary]$ScanResults)
    $out = [pscustomobject]@{ blocked = $true; reason = ''; checks = @() }
    if (-not $Live -or -not $Live.ok) { $out.reason = "$(if ($Live) { $Live.reason } else { 'the database was not asked' })"; return $out }
    if ($UpdaterDbOwner -isnot [bool]) { $out.reason = "the database job's own record could not be read"; return $out }
    $exp = Get-PimSqlVaExpectedSet -UpdaterSid $Live.meSid -UpdaterDbOwner $UpdaterDbOwner
    $strange = @(Get-PimSqlVaEntries -Check 'VA1258' -Live $Live -Expected $exp | Where-Object { -not $_.expected })
    if ($strange.Count) { $out.reason = "$($strange.Count) database owner(s) PIM did not put there (an open Support session is one)"; return $out }
    $out.blocked = $false
    if ($null -eq $ScanResults) { return $out }
    $out.checks = @(foreach ($rule in Get-PimSqlVaChecks) {
        $c = [pscustomobject]@{ rule = $rule; record = $false; reason = ''; rows = @(); principals = @() }
        $sr = $ScanResults[$rule]; $p = if ($sr -and $sr.PSObject.Properties['properties']) { $sr.properties } else { $sr }
        $ent = @(Get-PimSqlVaEntries -Check $rule -Live $Live -Expected $exp); $rows = @(); if ($p) { $rows = ConvertTo-PimSqlVaRows -Rows $p.queryResults }
        $extra = @($ent | Where-Object { -not $_.expected })
        if (-not $p) { $c.reason = 'the scan result was not read' }
        elseif (-not $rows.Count) { $c.reason = 'the latest scan has no rows for it' }
        elseif ($extra.Count) { $c.reason = "$($extra.Count) entr$(if ($extra.Count -eq 1) { 'y' } else { 'ies' }) PIM did not put there -- it stays a finding" }
        elseif (@($ent | ForEach-Object { $_.key.ToLowerInvariant() } | Select-Object -Unique).Count -ne $ent.Count) { $c.reason = 'two live entries cannot be told apart' }
        elseif ($rows.Count -ne $ent.Count) { $c.reason = "the scan has $($rows.Count) row(s), the database $($ent.Count)" }
        else {
            $taken = @{}; $bad = 0
            foreach ($r in $rows) {
                $cells = [string[]]@($r | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
                $hit = @($ent | Where-Object { Test-PimSqlVaRowIsEntry -Check $rule -Cells $cells -Entry $_ })
                if ($hit.Count -ne 1 -or $taken[$hit[0].key]) { $bad++ } else { $taken[$hit[0].key] = $true }
            }
            $bl = @(); if ($p.PSObject.Properties['baselineAdjustedResult'] -and $p.baselineAdjustedResult -and $p.baselineAdjustedResult.baseline) { $bl = ConvertTo-PimSqlVaRows -Rows $p.baselineAdjustedResult.baseline.expectedResults }
            $txt = { param($x) (@($x | ForEach-Object { $_ -join "`t" }) | Sort-Object) -join "`n" }
            if ($bad) { $c.reason = "$bad scan row(s) are not one live entry each" }
            elseif ($bl.Count -and (& $txt $bl) -ceq (& $txt $rows)) { $c.reason = 'already the baseline' }
            else { $c.record = $true; $c.rows = $rows; $c.reason = "$($rows.Count) row(s), all PIM's own" }
            $c.principals = @($ent | ForEach-Object { $_.key })
        }
        $c
    })
    return $out
}

function Invoke-PimSqlVaBaselineStep {
    <#
      The updater's step. TOUCHES ARM through -Arm { param($method, $path, $body) } and SQL only through -ReadLive { } (the procedure's
      answer) and -Audit { param($rule, $after, $result) }, which is written BEFORE each PUT. NEVER throws.
      Returns { recorded[]; lines[] = { level; text } }.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [AllowEmptyString()][string]$SqlServer,
          [AllowEmptyString()][string]$SqlDatabase = '', [Parameter(Mandatory)][string]$DbInitJob, [Parameter(Mandatory)][scriptblock]$Arm,
          [Parameter(Mandatory)][scriptblock]$ReadLive, [Parameter(Mandatory)][scriptblock]$Audit, [AllowEmptyString()][string]$Version = '')
    $lines = [System.Collections.Generic.List[object]]::new(); $rec = [System.Collections.Generic.List[string]]::new()
    $add = { param($level, $text) $lines.Add([pscustomobject]@{ level = $level; text = "SQL vulnerability baseline: $text" }) }
    $done = { [pscustomobject]@{ recorded = $rec.ToArray(); lines = $lines.ToArray() } }
    $first = { param($e) (("$($e.Exception.Message)" -split "`n")[0]).Trim() }
    try {
        $srv = ("$SqlServer".Trim() -replace '^tcp:', '' -replace ',\d+$', '').Split('.')[0].ToLowerInvariant()
        $db = "$SqlDatabase".Trim(); if (-not $srv -or -not $db) { & $add 'info' 'no SQL server or database named -- nothing recorded'; return (& $done) }
        $live = $null
        try { $live = ConvertFrom-PimSqlVaLive -Json "$(& $ReadLive)" }
        catch {
            $m = & $first $_
            if ($m -match '(?i)@VaSets|too many arguments|could not find stored procedure') { & $add 'info' "the database job has not brought the signed procedure to this version yet -- nothing recorded" }
            else { & $add 'warn' "the database could not be asked ($m) -- nothing recorded" }
            return (& $done)
        }
        $rgPath = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers"
        $owner = $null; try { $owner = Get-PimSqlVaUpdaterOwnerFromJob -Job (& $Arm 'GET' "$rgPath/Microsoft.App/jobs/$DbInitJob`?api-version=2025-01-01" $null) } catch { $owner = $null }
        $gate = Get-PimSqlVaBaselineDecision -Live $live -UpdaterDbOwner $owner
        if ($gate.blocked) { & $add 'info' "$($gate.reason) -- nothing recorded this run"; return (& $done) }
        $va = "$rgPath/Microsoft.Sql/servers/$srv/databases/$db/sqlVulnerabilityAssessments/default"; $api = "api-version=$(Get-PimSqlVaArmApiVersion)"
        $scans = $null; try { $scans = & $Arm 'GET' "$va/scans`?$api" $null } catch { & $add 'info' "the scans were not read ($(& $first $_)) -- nothing recorded"; return (& $done) }
        $when = { param($s) foreach ($t in "$($s.properties.endTime)", "$($s.properties.startTime)") { try { return ([datetimeoffset]::Parse($t, [Globalization.CultureInfo]::InvariantCulture)).UtcDateTime } catch { } }; return [datetime]::MinValue }
        $last = @(@($scans.value) | Where-Object { $_ } | Sort-Object -Property @{ Expression = { & $when $_ } } -Descending)[0]
        if (-not $last) { & $add 'info' 'no scan yet -- nothing recorded'; return (& $done) }
        $scanId = "$($last.properties.scanId)".Trim(); if (-not $scanId) { $scanId = "$($last.name)".Trim() }
        if ($scanId -notmatch '^[A-Za-z0-9_-]{1,100}$') { & $add 'warn' 'the newest scan has no usable id -- nothing recorded'; return (& $done) }
        $results = @{}
        foreach ($rule in Get-PimSqlVaChecks) { try { $results[$rule] = & $Arm 'GET' "$va/scans/$scanId/scanResults/$rule`?$api" $null } catch { $results[$rule] = $null } }
        foreach ($c in @((Get-PimSqlVaBaselineDecision -Live $live -UpdaterDbOwner $owner -ScanResults $results).checks)) {
            if (-not $c.record) { & $add 'info' "$($c.rule) not recorded -- $($c.reason)"; continue }
            $after = [ordered]@{ check = $c.rule; principals = @($c.principals); version = "$Version"; scanId = $scanId; rows = @($c.rows).Count }
            try { & $Audit $c.rule $after 'started' } catch { & $add 'warn' "$($c.rule) not recorded -- its audit row could not be written ($(& $first $_))"; continue }
            $res = 'ok'
            try { [void](& $Arm 'PUT' "$va/baselines/default/rules/$($c.rule)`?$api" ([ordered]@{ properties = [ordered]@{ latestScan = $false; results = $c.rows } })); $rec.Add($c.rule); & $add 'changed' "$($c.rule) recorded -- $($c.reason)" }
            catch { $res = 'failed'; & $add 'warn' "$($c.rule) not recorded -- the write was refused ($(& $first $_))" }
            try { & $Audit $c.rule $after $res } catch { & $add 'warn' "$($c.rule): the audit row of the result could not be written ($(& $first $_))" }
        }
    } catch { & $add 'warn' "not checked ($(& $first $_))" }
    return (& $done)
}
