<#
.SYNOPSIS
  RELEASE-CONTROL point 5 (a) (framework 12.11e; HEARTBEAT-FIELDS v7, live at Invardia since 2026-12-12), PIM 3.1.99: the daily release
  evidence -- how many guards tripped and how many changes the engine itself made SINCE the install took its code version,
  against the same length of time BEFORE it. Counts only: never a name, an id or a value, and no verdict (Invardia judges).

.DESCRIPTION
  ReleaseEvidence { version; sinceUtc; windowHours; guardTrips { sinceRelease; beforeRelease };
                    ownChanges { sinceRelease; beforeRelease; byKind [ { kind; sinceRelease; beforeRelease } ] }; checkedUtc }
    version     the CODE version x.y.z (an image patch x.y.z.N changes nothing here)
    sinceUtc    when this install was first seen on that version (pim.Settings 'ReleaseEvidenceState'): the uplink runs at once on
                a new version, and the code that writes the state comes with the version it names
    windows     W = 24 hours (less in the first day: the whole hours since the release, at least 1)
                after = [checked - W, checked], before = [since - W, since]
    guardTrips  audit rows guard.event.trip / guard.trip (its name before 3.1.97); every trip counts, a run that waited for another run (result skipped) is not one
    ownChanges  audit rows engine.<scope>.<verb> the engine wrote with result ok, not a plan; kind = the scope (a product word)
  UNKNOWN IS NEVER 0: an audit trail that starts after the before window began says nothing about "before" = no field.
  COST: once a day (and once an hour after a release), one read of pim.AuditEvents over two windows of at most 24 hours
  (IX_pim_AuditEvents_Ts), grouped by action. Read-only; the only write is the state.
  PS 5.1 + 7; no module.
#>
#Requires -Version 5.1

$script:PimReleaseEvidenceLoaded = $true   # a statement before the first function: without one, Get-Help takes the text above as that function's help

function Get-PimReleaseEvidenceStateName { <# PURE. LITERAL. #> return 'ReleaseEvidenceState' }
function Get-PimReleaseEvidenceWindowHours { <# PURE. LITERAL. #> return 24 }

function ConvertTo-PimReleaseEvidenceUtc {
    <# PURE. A stored time (text or the [datetime] ConvertFrom-Json makes of it) -> UTC [datetime], or $null. #>
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { if ($Value.Kind -eq [DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc) }; return $Value.ToUniversalTime() }
    $t = [datetimeoffset]::MinValue
    if ("$Value".Trim() -and [datetimeoffset]::TryParse("$Value", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$t)) { return $t.UtcDateTime }
    return $null
}

function Get-PimReleaseEvidencePlan {
    <#
      PURE. What to do now -> $null (no code version) or @{ version; sinceUtc; isNew; due; windowHours }.
      isNew = the version was not recorded yet: since = now, to be saved. due = a new count is wanted: none kept for this
      version and an hour has passed; the kept one is a day old; or it was taken in the first day and that day is over.
    #>
    param([AllowNull()][object]$State, [AllowEmptyString()][string]$Version = '', [datetime]$NowUtc = [datetime]::UtcNow)
    if ("$Version".Trim() -notmatch '^(\d{1,9}\.\d{1,9}\.\d{1,9})(\.\d{1,9})?$') { return $null }
    $ver = $Matches[1]; $now = $NowUtc.ToUniversalTime()
    $since = $null; if ($null -ne $State -and "$($State.version)" -eq $ver) { $since = ConvertTo-PimReleaseEvidenceUtc $State.sinceUtc }
    if ($null -eq $since -or $since -gt $now) { return @{ version = $ver; sinceUtc = $now; isNew = $true; due = $false; windowHours = 0 } }
    $day = [double](Get-PimReleaseEvidenceWindowHours); $age = ($now - $since).TotalHours
    $last = ConvertTo-PimReleaseEvidenceUtc $State.countedUtc   # also when that count could not say "before": asked again a day later, not every hour
    $due = if ($age -lt 1) { $false } elseif ($null -eq $last) { $true } else { ($now - $last).TotalHours -ge $day -or ($age -ge $day -and ($last - $since).TotalHours -lt $day) }
    return @{ version = $ver; sinceUtc = $since; isNew = $false; due = [bool]$due; windowHours = [int][math]::Max(1, [math]::Min($day, [math]::Floor($age))) }
}

function Get-PimReleaseEvidenceSql {
    <# PURE. One row per action (after / before counts) + the trail's oldest row; read-only. The times are literals made here from [datetime]s. #>
    param([Parameter(Mandatory)][datetime]$SinceUtc, [Parameter(Mandatory)][datetime]$CheckedUtc, [Parameter(Mandatory)][int]$WindowHours)
    $f = { param([datetime]$d) "CONVERT(datetime2, '$($d.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff", [Globalization.CultureInfo]::InvariantCulture))', 126)" }
    $a0 = $CheckedUtc.AddHours(-$WindowHours); if ($a0 -lt $SinceUtc) { $a0 = $SinceUtc }
    $after = "Ts >= $(& $f $a0) AND Ts <= $(& $f $CheckedUtc)"; $before = "Ts >= $(& $f $SinceUtc.AddHours(-$WindowHours)) AND Ts < $(& $f $SinceUtc)"
    return "SELECT Action AS action, SUM(CASE WHEN $after THEN 1 ELSE 0 END) AS afterCount, SUM(CASE WHEN $before THEN 1 ELSE 0 END) AS beforeCount, NULL AS firstUtc FROM pim.AuditEvents " +
           "WHERE (($after) OR ($before)) AND ((Action IN (N'guard.event.trip', N'guard.trip') AND ISNULL(Result, N'') <> N'skipped') OR (Action LIKE N'engine.%' AND ActorSource = N'engine' AND Result = N'ok' AND WhatIf = 0)) GROUP BY Action " +
           "UNION ALL SELECT N'(first)', 0, 0, MIN(Ts) FROM pim.AuditEvents"
}

function New-PimReleaseEvidenceValue {
    <# PURE. The rows of Get-PimReleaseEvidenceSql -> the field's value, or $null when the trail does not reach back to the start of the before
       window (or says nothing): "before" is then unknown, never 0. At most 20 kinds, the ones with the most changes. #>
    param([AllowNull()][object[]]$Rows, [Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][datetime]$SinceUtc, [Parameter(Mandatory)][datetime]$CheckedUtc, [Parameter(Mandatory)][int]$WindowHours)
    $max = 1000000; $iso = { param([datetime]$d) $d.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
    $first = $null; $gA = 0L; $gB = 0L; $cA = 0L; $cB = 0L; $kinds = @{}
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        $act = "$($r.action)"
        if ($act -eq '(first)') { if ($r.firstUtc -isnot [System.DBNull]) { $first = ConvertTo-PimReleaseEvidenceUtc $r.firstUtc }; continue }
        $a = [long]$r.afterCount; $b = [long]$r.beforeCount
        if ($act -in @('guard.event.trip', 'guard.trip')) { $gA += $a; $gB += $b; continue }
        # only the engine's own change rows: engine.<scope>.create | update | remove (never engine.remove.budget.exceeded and the like)
        if ($act -notmatch '^engine\.([a-z0-9-]{1,40})\.(create|update|remove)$') { continue }
        $k = $Matches[1]; $cA += $a; $cB += $b
        if (-not $kinds.ContainsKey($k)) { $kinds[$k] = @{ a = 0L; b = 0L } }
        $kinds[$k].a += $a; $kinds[$k].b += $b
    }
    if ($null -eq $first -or $first -gt $SinceUtc.ToUniversalTime().AddHours(-$WindowHours)) { return $null }
    $cut = { param([long]$n) [int][math]::Min([long]$max, $n) }
    $own = [ordered]@{ sinceRelease = (& $cut $cA); beforeRelease = (& $cut $cB) }
    $bk = [System.Collections.Generic.List[object]]::new()
    foreach ($k in @($kinds.Keys | Sort-Object @{ Expression = { $kinds[$_].a + $kinds[$_].b }; Descending = $true }, @{ Expression = { $_ } } | Select-Object -First 20)) {
        $bk.Add([pscustomobject][ordered]@{ kind = $k; sinceRelease = (& $cut $kinds[$k].a); beforeRelease = (& $cut $kinds[$k].b) })
    }
    if ($bk.Count) { $own['byKind'] = [object[]]$bk.ToArray() }
    return [pscustomobject][ordered]@{ version = $Version; sinceUtc = (& $iso $SinceUtc); windowHours = $WindowHours
        guardTrips = [pscustomobject][ordered]@{ sinceRelease = (& $cut $gA); beforeRelease = (& $cut $gB) }; ownChanges = [pscustomobject]$own; checkedUtc = (& $iso $CheckedUtc) }
}

function Get-PimReleaseEvidence {
    <#
      The heartbeat's ReleaseEvidence now, or $null (left out). Seams: -GetSetting { param($n) }, -SetSetting { param($n, $v) },
      -Query { param($sql) rows }. A kept count is repeated until the next is due. A state that cannot be read or saved, or a
      failed read of the trail THROWS: the caller leaves the field out, and nothing is recorded on a guess.
    #>
    param([Parameter(Mandatory)][scriptblock]$GetSetting, [Parameter(Mandatory)][scriptblock]$SetSetting, [Parameter(Mandatory)][scriptblock]$Query,
          [AllowEmptyString()][string]$Version = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $reName = Get-PimReleaseEvidenceStateName
    $reState = & $GetSetting $reName; if ($reState -is [string]) { $reState = $(if ($reState.Trim()) { $reState | ConvertFrom-Json } else { $null }) }
    $rePlan = Get-PimReleaseEvidencePlan -State $reState -Version $Version -NowUtc $NowUtc
    if ($null -eq $rePlan) { return $null }
    $reSave = { param($val, $at) & $SetSetting $reName ([pscustomobject][ordered]@{ version = $rePlan.version; sinceUtc = $rePlan.sinceUtc.ToString('o'); countedUtc = "$at"; value = $val }) }
    if ($rePlan.isNew) { & $reSave $null ''; return $null }
    if (-not $rePlan.due) { return $reState.value }
    $reNow = $NowUtc.ToUniversalTime()
    $reRows = @(& $Query (Get-PimReleaseEvidenceSql -SinceUtc $rePlan.sinceUtc -CheckedUtc $reNow -WindowHours $rePlan.windowHours))
    $reVal = New-PimReleaseEvidenceValue -Rows $reRows -Version $rePlan.version -SinceUtc $rePlan.sinceUtc -CheckedUtc $reNow -WindowHours $rePlan.windowHours
    & $reSave $reVal $reNow.ToString('o')
    return $reVal
}
