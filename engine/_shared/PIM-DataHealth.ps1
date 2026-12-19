<#
.SYNOPSIS
  HEALTH-KIND-1 (framework 12.11d HEALTH v2; every identified product since HEALTH-ALL-1), PIM 3.1.99: PIM's data health verdict as the uplink
  Kind 'health' -- once a day and when the state changes. Counts only: never a name, an id, a UPN or a value.

.DESCRIPTION
  The uplink job asks PIM's OWN records (read-only, no Graph, no ARM):
    store               the PIM database answered
    active-assignments  the newest snapshot of who holds what: rows expected / stored; a part that was not read is NOT CHECKED
    convergence         what PIM manages in the tenant against what has not reached it for over an hour
    drift               the newest drift read: defined items missing in the tenant or different there; a scope not read is NOT CHECKED
    coverage            the newest coverage read: the sources read; one that failed is NOT CHECKED
  A source whose newest read is older than 36 hours, failed, or was never made is NOT CHECKED with its reason: never counted as 0
  missing and never as healthy.
  STATE (framework): Unhealthy after THREE anomalous cycles in a row, Healthy after ONE good one. A cycle that could not check
  everything is no good cycle and no anomalous one: it changes neither the state nor the count. Nothing but the store
  checked = NO record (Invardia shows Unknown after 48 hours) -- a product never sends "Unknown", and Healthy would be a guess.
  notCheckedSources (DATAHEALTH-NAMED-1) goes only with PIM_UPLINK_HEALTHNAMES = 1: off until Invardia says it is live.
  MARGINS are fixed (framework HEALTH, clarified 2026-12-19): active assignments 3 %, convergence and drift 5 %, each at least 5 records.
  store and coverage are not judged by a margin: their margin is null.
  COST: four small reads of pim.TenantCache / pim.ActiveAssignmentSnapshots / pim.ManagedKeys a day. The only write is the state.
  PS 5.1 + 7; no module. Needs PIM-Uplink.ps1 (its readers).
#>
#Requires -Version 5.1

$script:PimDataHealthLoaded = $true   # a statement before the first function: without one, Get-Help takes the text above as that function's help

function Get-PimDataHealthStateName { <# PURE. LITERAL. #> return 'DataHealthState' }
function Get-PimDataHealthMaxAgeHours { <# PURE. LITERAL. An older read is not checked (newest-over-36h). #> return 36 }

function Test-PimDataHealthOn {
    <# PURE. PIM_UPLINK_HEALTH = 0/false/off/no switches the record off; anything else = on (it follows the Invardia support link itself). #>
    param([AllowNull()][string]$Value)
    return -not [bool]("$Value".Trim() -match '^(?i)(0|false|off|no)$')
}
function Test-PimDataHealthNamesOn { <# PURE. PIM_UPLINK_HEALTHNAMES: only 1/true/on/yes sends notCheckedSources. #> param([AllowNull()][string]$Value) return [bool]("$Value".Trim() -match '^(?i)(1|true|on|yes)$') }

function Get-PimDataHealthSql {
    <# PURE. The read-only statements: 'managed' (one number), 'drift' and 'coverage' (one small row per scope / source). #>
    param([Parameter(Mandatory)][ValidateSet('managed', 'drift', 'coverage')][string]$Part)
    if ($Part -eq 'managed') { return 'SELECT COUNT_BIG(*) AS n FROM pim.ManagedKeys' }
    $v = { param($p) "CASE WHEN s.[type] = 5 THEN JSON_VALUE(s.[value], '$.$p') END" }
    $doc = { param($k) "FROM (SELECT CASE WHEN ISJSON(ValueJson) = 1 THEN ValueJson END AS j, RefreshedUtc FROM pim.TenantCache WHERE Kind = N'$k') d" }
    if ($Part -eq 'drift') {
        return "SELECT d.RefreshedUtc AS readUtc, JSON_VALUE(d.j, '$.lastRun.trusted') AS trusted, $(& $v 'scope') AS name, $(& $v 'desired') AS desired, $(& $v 'missing') AS missing, $(& $v 'changed') AS changed, " +
               "$(& $v 'checked') AS checked, $(& $v 'skippedFeature') AS skipped, $(& $v 'carried') AS carried $(& $doc 'drift') OUTER APPLY OPENJSON(d.j, '$.scopes') s"
    }
    return "SELECT d.RefreshedUtc AS readUtc, JSON_VALUE(d.j, '$.lastRun.trusted') AS trusted, N'read' AS part, $(& $v 'workload') AS name $(& $doc 'coverage-report') CROSS APPLY OPENJSON(d.j, '$.sources') s WHERE $(& $v 'read') = N'true' " +
           "UNION ALL SELECT d.RefreshedUtc, NULL, N'failed', $(& $v 'workload') $(& $doc 'coverage-report') CROSS APPLY OPENJSON(d.j, '$.sourcesFailedThisRun') s"
}

function Get-PimDataHealthVerdict {
    <# PURE. One checked source -> the framework's item. Anomalous = missing + different over the margin (percent of sampled, at least -Minimum).
       Neither given = not judged by a margin (store: it answered; coverage: which sources were read): margin null says so. #>
    param([Parameter(Mandatory)][string]$Source, [long]$Sampled, [long]$Missing = 0, [long]$Different = 0, [int]$Percent = 0, [int]$Minimum = 0)
    $s = [math]::Max(0L, $Sampled); $m = [math]::Max(0L, $Missing); $d = [math]::Max(0L, $Different)
    $allowed = [math]::Max([double]$Minimum, $s * $Percent / 100.0)
    return [pscustomobject][ordered]@{ source = $Source; sampled = $s; found = [math]::Max(0L, $s - $m); missing = $m; fieldMismatches = $d
                                       margin = $(if ($Percent -or $Minimum) { [pscustomobject][ordered]@{ percent = $Percent; minimum = $Minimum } } else { $null }); verdict = $(if (($m + $d) -gt $allowed) { 'anomalous' } else { 'ok' }) }
}

function Get-PimDataHealthFacts {
    <#
      Reads every source on its own -> @{ sources = [checked items]; notChecked = [ { source; reason } ] }. -Query { param($sql) rows } (a
      throw = that source is not checked, read-error), -GetSetting { param($n) }, -Runs the job run history ($null = not read). Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Query, [Parameter(Mandatory)][scriptblock]$GetSetting, [AllowNull()][object[]]$Runs = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    # every local starts with __dh: the seams read THEIR variables through dynamic scope
    $__dhNow = $NowUtc.ToUniversalTime(); $__dhOk = [System.Collections.Generic.List[object]]::new(); $__dhNo = [System.Collections.Generic.List[object]]::new()
    $__dhSkip = { param($src, $why) $id = ("$src".ToLowerInvariant() -replace '[^a-z0-9.-]', '-').Trim('-', '.'); if ($id.Length -gt 60) { $id = $id.Substring(0, 60) }
        if ($id -and -not @($__dhNo | Where-Object { $_.source -eq $id }).Count) { $__dhNo.Add([pscustomobject][ordered]@{ source = $id; reason = $why }) } }
    $__dhOld = { param($at) $t = ConvertTo-PimUplinkUtc $at; ($null -eq $t) -or (($__dhNow - $t).TotalHours -gt (Get-PimDataHealthMaxAgeHours)) }
    $__dhNum = { param($v) $n = 0L; if ($null -ne $v -and $v -isnot [System.DBNull] -and [long]::TryParse("$v", [ref]$n) -and $n -ge 0) { $n } else { 0L } }
    $__dhManaged = $null
    try { $__dhManaged = & $__dhNum (Get-PimUplinkField (@(& $Query (Get-PimDataHealthSql -Part managed)) | Select-Object -First 1) 'n'); $__dhOk.Add((Get-PimDataHealthVerdict -Source 'store' -Sampled 1)) } catch { & $__dhSkip 'store' 'read-error' }
    try {
        $__dhRow = @(& $Query (Get-PimUplinkSnapshotSql)) | Select-Object -First 1
        $__dhAt = Get-PimUplinkField $__dhRow 'lastCompleteUtc'
        if ($null -eq (ConvertTo-PimUplinkUtc $__dhAt)) { & $__dhSkip 'active-assignments' 'not-enough-runs' }
        elseif (& $__dhOld $__dhAt) { & $__dhSkip 'active-assignments' 'newest-over-36h' }
        else {
            $__dhPv = Get-PimUplinkField (@(& $Query (Get-PimUplinkSnapshotPartsSql)) | Select-Object -First 1) 'n'
            $__dhParts = ConvertFrom-PimUplinkSnapshotParts -Value $(if ($null -eq $__dhPv -or $__dhPv -is [System.DBNull]) { $null } else { "$__dhPv" })
            if ($null -eq $__dhParts) { & $__dhSkip 'active-assignments' 'read-error' }
            else {
                foreach ($__dhP in @($__dhParts.unread)) { & $__dhSkip "active-assignments.$__dhP" 'read-error' }
                # a generation still being written has no complete row count yet: the parts above speak for it
                if ("$(Get-PimUplinkField $__dhRow 'state')" -eq 'complete') {
                    $__dhE = & $__dhNum (Get-PimUplinkField $__dhRow 'expected'); $__dhC = & $__dhNum (Get-PimUplinkField $__dhRow 'collected')
                    $__dhOk.Add((Get-PimDataHealthVerdict -Source 'active-assignments' -Sampled $__dhE -Missing ($__dhE - $__dhC) -Percent 3 -Minimum 5))
                }
            }
        }
    } catch { & $__dhSkip 'active-assignments' 'read-error' }
    try {
        $__dhLast = $null
        foreach ($__dhR in @($Runs)) { if ($null -ne $__dhR -and "$($__dhR.name)" -eq 'verify-convergence') { $__dhF = ConvertTo-PimUplinkUtc $__dhR.finishedUtc; if ($null -ne $__dhF -and ($null -eq $__dhLast -or $__dhF -gt $__dhLast)) { $__dhLast = $__dhF } } }
        if ($null -eq $Runs -or $null -eq $__dhManaged) { & $__dhSkip 'convergence' 'read-error' }
        elseif ($null -eq $__dhLast) { & $__dhSkip 'convergence' 'not-enough-runs' }
        elseif (& $__dhOld $__dhLast) { & $__dhSkip 'convergence' 'newest-over-36h' }
        else {
            $__dhCv = New-PimUplinkConvergenceField -State (& $GetSetting 'ConvergenceState') -NowUtc $__dhNow
            if ($null -eq $__dhCv) { & $__dhSkip 'convergence' 'not-enough-runs' }
            else { $__dhOk.Add((Get-PimDataHealthVerdict -Source 'convergence' -Sampled ([long]$__dhManaged + [long]$__dhCv.persistent) -Missing ([long]$__dhCv.persistent) -Percent 5 -Minimum 5)) }
        }
    } catch { & $__dhSkip 'convergence' 'read-error' }
    try {
        $__dhRows = @(& $Query (Get-PimDataHealthSql -Part drift))
        if (-not $__dhRows.Count) { & $__dhSkip 'drift' 'not-enough-runs' }
        elseif (& $__dhOld (Get-PimUplinkField $__dhRows[0] 'readUtc')) { & $__dhSkip 'drift' 'newest-over-36h' }
        elseif ("$(Get-PimUplinkField $__dhRows[0] 'trusted')" -eq 'false') { & $__dhSkip 'drift' 'run-failed' }
        else {
            $__dhS = 0L; $__dhM = 0L; $__dhX = 0L; $__dhN = 0
            foreach ($__dhR in $__dhRows) {
                $__dhName = "$(Get-PimUplinkField $__dhR 'name')".Trim(); if (-not $__dhName -or "$(Get-PimUplinkField $__dhR 'skipped')".Trim()) { continue }   # its feature is off: not part of this install
                if ("$(Get-PimUplinkField $__dhR 'checked')" -ne 'true' -or "$(Get-PimUplinkField $__dhR 'carried')" -eq 'true') { & $__dhSkip "drift.$__dhName" 'read-error'; continue }
                $__dhN++; $__dhS += & $__dhNum (Get-PimUplinkField $__dhR 'desired'); $__dhM += & $__dhNum (Get-PimUplinkField $__dhR 'missing'); $__dhX += & $__dhNum (Get-PimUplinkField $__dhR 'changed')
            }
            if ($__dhN) { $__dhOk.Add((Get-PimDataHealthVerdict -Source 'drift' -Sampled $__dhS -Missing $__dhM -Different $__dhX -Percent 5 -Minimum 5)) }
        }
    } catch { & $__dhSkip 'drift' 'read-error' }
    try {
        $__dhRows = @(& $Query (Get-PimDataHealthSql -Part coverage)); $__dhRead = @($__dhRows | Where-Object { "$(Get-PimUplinkField $_ 'part')" -eq 'read' })
        if (-not $__dhRows.Count) { & $__dhSkip 'coverage' 'not-enough-runs' }
        elseif (& $__dhOld (Get-PimUplinkField $__dhRows[0] 'readUtc')) { & $__dhSkip 'coverage' 'newest-over-36h' }
        elseif (@($__dhRead | Where-Object { "$(Get-PimUplinkField $_ 'trusted')" -eq 'false' }).Count) { & $__dhSkip 'coverage' 'run-failed' }
        else {
            foreach ($__dhR in @($__dhRows | Where-Object { "$(Get-PimUplinkField $_ 'part')" -eq 'failed' })) { & $__dhSkip "coverage.$(Get-PimUplinkField $__dhR 'name')" 'read-error' }
            if ($__dhRead.Count) { $__dhOk.Add((Get-PimDataHealthVerdict -Source 'coverage' -Sampled $__dhRead.Count)) }
        }
    } catch { & $__dhSkip 'coverage' 'read-error' }
    return @{ sources = [object[]]$__dhOk.ToArray(); notChecked = [object[]]$__dhNo.ToArray() }
}

function Test-PimDataHealthDue {
    <# PURE. Once per daily cycle (23 h 30 min: the hourly job drifts); a refused record is tried again a day later. No state = due. #>
    param([AllowNull()][object]$State, [datetime]$NowUtc = [datetime]::UtcNow)
    foreach ($k in 'cycleUtc', 'refusedUtc') { $t = ConvertTo-PimUplinkUtc (Get-PimUplinkField $State $k); if ($null -ne $t -and ($NowUtc.ToUniversalTime() - $t).TotalHours -lt 23.5) { return $false } }
    return $true
}

function Update-PimDataHealthState {
    <#
      PURE. The framework's state machine over one cycle. -State the stored one ($null = the first cycle: Healthy from now).
      -> @{ state; sinceUtc; consecutive; anomalous; complete; changed }, or $null when nothing but the store was checked.
    #>
    param([AllowNull()][object]$State, [Parameter(Mandatory)][hashtable]$Facts, [datetime]$NowUtc = [datetime]::UtcNow)
    $now = $NowUtc.ToUniversalTime()
    if (-not @($Facts.sources | Where-Object { $_.source -ne 'store' }).Count) { return $null }
    $st = "$(Get-PimUplinkField $State 'state')"; $since = ConvertTo-PimUplinkUtc (Get-PimUplinkField $State 'sinceUtc'); $n = 0; [void][int]::TryParse("$(Get-PimUplinkField $State 'consecutive')", [ref]$n)
    if ($st -notin @('Healthy', 'Unhealthy') -or $null -eq $since) { $st = 'Healthy'; $since = $now; $n = 0 }
    $bad = [bool]@($Facts.sources | Where-Object { $_.verdict -eq 'anomalous' }).Count; $whole = -not @($Facts.notChecked).Count
    if ($bad) { $n++ } elseif ($whole) { $n = 0 }
    $new = $(if ($bad -and $n -ge 3) { 'Unhealthy' } elseif (-not $bad -and $whole) { 'Healthy' } else { $st })
    $chg = ($new -cne $st); if ($chg) { $since = $now }
    return @{ state = $new; sinceUtc = $since; consecutive = $n; anomalous = $bad; complete = $whole; changed = $chg }
}

function New-PimDataHealthRecord {
    <# PURE. The Kind 'health' record (framework 12.11d). PIM holds no data out: dataOut.held = false, no overrides; no report checks. -Names: notCheckedSources too. #>
    param([Parameter(Mandatory)][hashtable]$Next, [Parameter(Mandatory)][hashtable]$Facts, [string]$Product = 'pim-manager', [string]$Version = '', [string]$TenantId = '', [bool]$Names = $false,
          [datetime]$StartedUtc, [datetime]$NowUtc = [datetime]::UtcNow)
    $iso = { param([datetime]$d) $d.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
    $cy = [ordered]@{ id = "pim-$($NowUtc.ToUniversalTime().ToString('yyyyMMddTHHmmssZ'))"; startedUtc = (& $iso $StartedUtc); finishedUtc = (& $iso $NowUtc); anomalous = [bool]$Next.anomalous
                      consecutiveAnomalous = [int]$Next.consecutive; complete = [bool]$Next.complete; notChecked = [int]@($Facts.notChecked).Count }
    if ($Names -and @($Facts.notChecked).Count) { $cy['notCheckedSources'] = [object[]]@($Facts.notChecked | Select-Object -First 50) }
    $o = [ordered]@{ Schema = 2; Kind = 'health'; Product = $Product }
    if ("$Version".Trim() -match '^[0-9A-Za-z.+-]{1,50}$') { $o['Version'] = "$Version".Trim() }
    if ("$TenantId".Trim() -match '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$') { $o['tenantId'] = "$TenantId".Trim().ToLowerInvariant() }
    $o['sentUtc'] = (& $iso $NowUtc); $o['LastSeenUtc'] = (& $iso $NowUtc); $o['state'] = "$($Next.state)"; $o['since'] = (& $iso $Next.sinceUtc); $o['cycle'] = [pscustomobject]$cy
    $o['sources'] = [object[]]@($Facts.sources); $o['reports'] = [object[]]@(); $o['dataOut'] = [pscustomobject][ordered]@{ held = $false; overrides = [object[]]@() }
    return [pscustomobject]$o
}
