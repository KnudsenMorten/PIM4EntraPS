<#
.SYNOPSIS
    SECAUDIT-1a 4a (framework, owner-decided; PIM 104.8) -- the Invardia Support app's LEGACY standing db_owner
    is removed DELIBERATELY, as the last step of the switch to just-in-time support access, and only after both proofs at
    THIS install. This file is the UPDATER's half and the shared literals: it decides, starts the database job and reads the
    result back. It carries NO security statement (tests\Test-PimSqlAccess.ps1 L2 -- this file is on the update path); the
    statements are in engine\_shared\PIM-SupportLegacyOwnerSql.ps1, loaded ONLY by the database job.

.DESCRIPTION
    THE RULE (framework SECAUDIT-1a, rule 4a NEVER-LOSE-SQL-ACCESS + 4c): the Support app's database user holds db_owner ONLY
    while the support access is open: a support session or an active ticket (the signed procedures of the support SQL access job, [pimsupport].[GrantMarker]). The JIT
    revoke / sweep never removes a db_owner no marker added -- so an install that still holds the OLD standing db_owner keeps
    it until THIS step removes it. 3.1.45 (Invardia ruling 2026-11-17, option B "remove, then prove, else restore"): at such an
    install every JIT grant records PreExisting = 1 and is never taken back, so a proof recorded BEFORE the removal can never
    exist (the 3.1.44 P2 deadlock). The database job therefore, in one step (engine\_shared\PIM-SupportLegacyOwnerSql.ps1):
      preconditions  P1 the read-only user is a direct member of pim_support_read; no unrevoked marker of its SID (no open
                     session); the signed procedures are there; the recorded consent is setup (the signed grant gives
                     db_owner only then -- never widened, never gone around)
      remove         the direct db_owner membership (one guarded statement)
      prove          ONE grant + take-back through the SAME signed procedures the support SQL access job uses, read back
      else restore   exactly what was removed is put back, read back, reported (sql-support-owner-failed)
    Never while a support session is open; never any other principal or role. The user is found BY SID from the app id.

    WHO: the database job (caj-pim-dbinit / ca-pim-dbinit, its identity in the SQL admin group). The updater (pim_updater +
    db_ddladmin) cannot change db_owner membership. A role REMOVAL waits for the run end (framework 8.18 SCHEMA-QUIESCE-818:
    class 'removal', never in a grants-only run) -- so the updater starts the database job (without PIM_DBINIT_STEPS), only after the job
    roll, only when no PIM job runs, only on a job that is on this release and whose identity reads back as a member of the
    SQL admin group (the same gates as the access cut-over and the support consent job).

    THE UPDATER (Invoke-PimSupportLegacyOwnerUpdaterStep, after the web-identity trim, step 2h-bis):
      trim says the Support user holds db_owner outside a session ('held')
        -> read-only user NOT in place (P1, from [pimsupport].[usp_SupportState]) = nothing started, reported once
        -> the job's last answer (pim.Settings SupportLegacyOwner) was 'not yet' less than a day ago = wait
        -> else: PIM_DBINIT_SUPPORT_LEGACY_OWNER = {"appId": ..., "only": "support-legacy-owner"} on the database job, ONE
           execution, waited for (bounded), the job's answer read, the state READ BACK through the signed state procedure
      SUPPORT-STEP-ONLY-1: "only" = that start runs this one step and nothing else of the job. It is taken off the job's
        settings again after the run; a job of an older release does not know it and is not started.
      'removed' + read back (inOwner false, readOnly true) -> ONE note to Invardia (fix-request channel, code
        sql-support-owner-removed), then quiet: the trim no longer reports SQL-SUPPORT-OWNER (the user holds no db_owner)
      a precondition missing -> ONE fix request per item (sql-support-owner-proof: p1 / module / consent); a failed proof
        (restored) -> one (sql-support-owner-failed); restore-pending (the restore could not finish) -> the job is started
        again on the next run until the membership is back
    Every line is an INFO line (internal support hygiene, TRIM-INTERNAL-1): never a customer mail, never a failed update.
    PIM_SUPPORT_LEGACY_OWNER on the updater job: report (default, and every other word) | off | remove.
    NO-RIGHT-TAKEN-1 (3.1.118): what the Support app holds in a database today STAYS; nothing gives it that anew. Only the exact word
    'remove', set by a person, starts the removal. A membership an earlier run could not put back is still put back.

    ASCII only; PS 5.1 + 7; no modules, no az.
#>
#Requires -Version 5.1
Set-StrictMode -Off

function Get-PimSupportLegacyOwnerSettingName { <# PURE. LITERAL. The database job's answer (pim.Settings). #> return 'SupportLegacyOwner' }
function Get-PimSupportLegacyOwnerNotesSettingName { <# PURE. LITERAL. What the updater already told Invardia (pim.Settings). #> return 'SupportLegacyOwnerNotes' }
function Get-PimSupportLegacyOwnerEnvName { <# PURE. LITERAL. The database job's setting that asks for the step. #> return 'PIM_DBINIT_SUPPORT_LEGACY_OWNER' }
function Get-PimSupportLegacyOwnerStepId { <# PURE. LITERAL. The database job's step id (class removal). #> return 'support-legacy-owner' }
function Get-PimSupportLegacyOwnerOnlyMinutes { <# PURE. LITERAL. SUPPORT-STEP-ONLY-1: a start for this step alone counts this long after it was asked. #> return 20 }
function Get-PimSupportLegacyOwnerOnlyGraceMinutes { <# PURE. LITERAL. SUPPORT-STEP-ONLY-1: this long after the ask its own start may still be on the way (the setting is written, read back, then started). #> return 5 }
function Get-PimSupportLegacyOwnerRetryHours { <# PURE. LITERAL. A 'not yet' answer of the job is asked again after this. #> return 24 }
function Get-PimSupportLegacyOwnerFixJob { <# PURE. LITERAL. The uplink job the notes are filed under (the updater's run). #> return 'pim-update' }
function Get-PimSupportLegacyOwnerNoteText { <# PURE. LITERAL. The note to Invardia after the read-back. #> return 'legacy standing db_owner removed and a JIT add + take-back proved (SECAUDIT-1a 4a), read back' }

function Test-PimSupportLegacyOwnerAppId {
    <# PURE. Is this an application (client) id (a non-empty GUID)? #>
    param([AllowNull()][AllowEmptyString()][string]$AppId)
    $t = "$AppId".Trim()
    if ($t -notmatch '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { return $false }
    return ([guid]$t -ne [guid]::Empty)
}

function ConvertTo-PimSupportLegacyOwnerAsk {
    <#
      PURE. The database job's setting -> @{ ok; asked; appId; reason; only }. Unset = not asked (ok, nothing to do). JSON
      {"appId":"<guid>", "askedUtc": "..."} or a bare app id. Anything else = REFUSED (nothing is read or changed).
      SUPPORT-STEP-ONLY-1: "only":"support-legacy-owner" beside them = this start runs that step and nothing else. only = $true
      whenever the setting carries the word, also when it cannot be read; it is ok only with exactly that step name and asked
      within the last 20 minutes (Get-PimSupportLegacyOwnerOnlyMinutes). only and not ok = the job runs NOTHING, never every step.
    #>
    param([AllowNull()][AllowEmptyString()][string]$Value, [datetime]$NowUtc = [datetime]::UtcNow)
    $o = [ordered]@{ ok = $true; asked = $false; appId = ''; reason = ''; only = $false; takeBack = $false }
    $v = "$Value".Trim()
    if (-not $v) { $o.reason = 'not asked'; return [pscustomobject]$o }
    $jo = $null; if ($v.StartsWith('{')) { try { $jo = $v | ConvertFrom-Json } catch { $jo = $null } }
    if ($v -match '(?i)"\s*only\s*"' -or ($jo -and $jo.PSObject.Properties['only'])) {
        $o.only = $true
        $step = $null; if ($jo -and $jo.PSObject.Properties['only']) { $step = $jo.only }
        $why = ''
        if ($step -isnot [string] -or $step -cne (Get-PimSupportLegacyOwnerStepId)) { $why = "names no step this job may run on its own ('$step'; it knows '$(Get-PimSupportLegacyOwnerStepId)')" }
        else {
            $at = ConvertFrom-PimSupportLegacyOwnerUtc $jo.askedUtc
            $max = Get-PimSupportLegacyOwnerOnlyMinutes
            if ($null -eq $at) { $why = 'does not say when it was asked' }
            elseif ([Math]::Abs(($NowUtc.ToUniversalTime() - $at).TotalMinutes) -gt $max) { $why = "was asked at $($at.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)), more than $max minutes from now: left over from an earlier start; the next update takes it off" }
        }
        if ($why) { $o.ok = $false; $o.reason = "$(Get-PimSupportLegacyOwnerEnvName) asks for one step only, but $why -- nothing was read or changed"; return [pscustomobject]$o }
    }
    $id = ''
    if ($v.StartsWith('{')) { try { $j = $v | ConvertFrom-Json; if ($j.PSObject.Properties['appId']) { $id = "$($j.appId)".Trim() }; $o.takeBack = [bool]($j.PSObject.Properties['takeBack'] -and $j.takeBack -is [bool] -and $j.takeBack) } catch { $id = '' } }
    else { $id = $v }
    if (-not (Test-PimSupportLegacyOwnerAppId $id)) { $o.ok = $false; $o.reason = "$(Get-PimSupportLegacyOwnerEnvName) does not name the Support app's id -- nothing was read or changed"; return [pscustomobject]$o }
    $o.asked = $true; $o.appId = $id.ToLowerInvariant()
    return [pscustomobject]$o
}

function ConvertTo-PimSupportLegacyOwnerSid {
    <# PURE. The app (client) id as a SQL SID literal: the GUID's bytes in ToByteArray order, hex (the same SID every Support-app path uses). #>
    param([Parameter(Mandatory)][string]$AppId)
    if (-not (Test-PimSupportLegacyOwnerAppId $AppId)) { throw "ConvertTo-PimSupportLegacyOwnerSid: '$AppId' is not an application (client) id." }
    return ('0x' + ((@(([guid]"$AppId".Trim()).ToByteArray()) | ForEach-Object { $_.ToString('X2') }) -join ''))
}

function Get-PimSupportLegacyOwnerField {
    param([AllowNull()]$Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] }; return $null }
    if ($Object.PSObject.Properties[$Name]) { return $Object.$Name }
    return $null
}

function ConvertFrom-PimSupportLegacyOwnerUtc {
    <# PURE. An ISO time (text, or a [datetime] from PS 7's ConvertFrom-Json) -> UTC [datetime] or $null. #>
    param([AllowNull()]$Value)
    if ($Value -is [datetime]) { if ($Value.Kind -eq [DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc) }; return $Value.ToUniversalTime() }
    $d = [datetime]::MinValue
    if ([datetime]::TryParse("$Value".Trim(), [Globalization.CultureInfo]::InvariantCulture, ([Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal), [ref]$d)) { return $d }
    return $null
}

function Get-PimSupportLegacyOwnerRecordAt {
    <# PURE. The job answer's time as yyyy-MM-ddTHH:mm:ssZ ('' when none) -- one spelling whatever ConvertFrom-Json made of it. #>
    param([AllowNull()]$Record)
    $d = ConvertFrom-PimSupportLegacyOwnerUtc (Get-PimSupportLegacyOwnerField $Record 'atUtc')
    if ($null -eq $d) { return '' }
    return $d.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
}

function ConvertTo-PimSupportLegacyOwnerRecord {
    <# PURE. The stored answer of the database job (pim.Settings value, text or object) -> an object, or $null. #>
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [string]) { if (-not "$Value".Trim().StartsWith('{')) { return $null }; try { $Value = $Value | ConvertFrom-Json } catch { return $null } }
    if ($Value -is [string]) { try { $Value = $Value | ConvertFrom-Json } catch { return $null } }
    if (-not "$(Get-PimSupportLegacyOwnerField $Value 'state')".Trim()) { return $null }
    return $Value
}

function Get-PimSupportLegacyOwnerUpdaterDecision {
    <#
      PURE. What the updater does this run. -SupportOwner: the web-identity trim's database verdict (held | clean | in-session
      | n/a | unread). -State: ConvertFrom-PimSupportConsentState of [pimsupport].[usp_SupportState] ($null = not read).
      -Record: the database job's last answer. -Notes: what was already told to Invardia (keys). -Mode on | off.
      Returns @{ action = nothing | note | report-p1 | wait | start; reason }.
    #>
    param([AllowEmptyString()][string]$SupportOwner = '', [AllowNull()]$State = $null, [AllowNull()]$Record = $null, [AllowNull()]$Notes = $null,
          [AllowEmptyString()][string]$Mode = 'on', [datetime]$NowUtc = [datetime]::UtcNow)
    $o = { param($a, $r) [pscustomobject]@{ action = $a; reason = $r } }
    $m = "$Mode".Trim().ToLowerInvariant()
    if ($m -in @('off', '0', 'false', 'no')) { return (& $o 'nothing' 'switched off (PIM_SUPPORT_LEGACY_OWNER=off) -- nothing read or started') }
    $rs = "$(Get-PimSupportLegacyOwnerField $Record 'state')".Trim()
    $noteKey = "removed|$(Get-PimSupportLegacyOwnerRecordAt $Record)"
    $told = $false
    if ($Notes) { $told = [bool]($null -ne (Get-PimSupportLegacyOwnerField $Notes $noteKey)) }
    # a restore the job could not finish comes first: the job is started again whatever the trim says (it waits for an open grant itself)
    if ($rs -eq 'restore-pending' -and "$SupportOwner".Trim().ToLowerInvariant() -in @('held', 'clean')) { return (& $o 'start' 'the database job could not finish putting the db_owner membership back -- it is started again to finish it') }
    switch ("$SupportOwner".Trim().ToLowerInvariant()) {
        'clean' {
            if ($rs -eq 'removed' -and -not $told) { return (& $o 'note' 'the legacy standing db_owner was removed by the database job and the Support user holds no db_owner now -- Invardia is told once') }
            return (& $o 'nothing' 'the Support user holds no db_owner')
        }
        'held' { }
        'in-session' { return (& $o 'nothing' 'a support session is open -- the just-in-time path owns the db_owner; nothing is touched') }
        default { return (& $o 'nothing' "the Support user's db_owner was not judged this run ($SupportOwner) -- nothing is touched") }
    }
    if ($m -cne 'remove') { return (& $o 'nothing' 'the Support user holds a standing db_owner from an earlier version; it stays (PIM takes no right away by itself)') }
    if ($null -eq $State -or -not [bool](Get-PimSupportLegacyOwnerField $State 'read')) { return (& $o 'nothing' 'the support access state could not be read -- nothing is started') }
    if ((Get-PimSupportLegacyOwnerField $State 'jitOpen') -eq $true) { return (& $o 'nothing' 'a support session is open -- the just-in-time path owns the db_owner; nothing is touched') }
    if ((Get-PimSupportLegacyOwnerField $State 'readOnly') -ne $true) { return (& $o 'report-p1' "the Support app's read-only user is not in place (proof 1) -- the standing db_owner stays") }
    # LEGACY-FAST-1: only a real 'not yet' waits a day (a precondition missing, a failed proof, a refusal); an answer of
    # 'open-session' (the session has since ended -- checked above) is tried again at once
    if ($rs -in @('proof-missing', 'failed', 'refused')) {
        $at = ConvertFrom-PimSupportLegacyOwnerUtc (Get-PimSupportLegacyOwnerField $Record 'atUtc')
        if ($null -ne $at -and ($NowUtc.ToUniversalTime() - $at).TotalHours -lt (Get-PimSupportLegacyOwnerRetryHours)) {
            return (& $o 'wait' "the database job answered '$rs' at $($at.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)) -- asked again after $(Get-PimSupportLegacyOwnerRetryHours) h")
        }
    }
    return (& $o 'start' 'the database job removes the standing db_owner, proves one add + take-back through the signed procedures, else puts it back')
}

function Get-PimSupportLegacyOwnerReportParts {
    <# PURE. The job's answer -> the fix-request items it opens: @(@{ part; code }) (never the same item twice: the caller remembers them). #>
    param([AllowNull()]$Record)
    $rs = "$(Get-PimSupportLegacyOwnerField $Record 'state')".Trim()
    $out = New-Object System.Collections.Generic.List[object]
    switch ($rs) {
        'removed' { $out.Add(@{ part = 'sql-support-owner.removed'; code = 'sql-support-owner-removed' }) }
        'proof-missing' { foreach ($p in @(Get-PimSupportLegacyOwnerField $Record 'missing')) { if ("$p" -in @('p1', 'module', 'consent')) { $out.Add(@{ part = "sql-support-owner.$p"; code = 'sql-support-owner-proof' }) } } }
        'failed' { $out.Add(@{ part = 'sql-support-owner.failed'; code = 'sql-support-owner-failed' }) }
        'restore-pending' { $out.Add(@{ part = 'sql-support-owner.failed'; code = 'sql-support-owner-failed' }) }
        'refused' { $out.Add(@{ part = 'sql-support-owner.failed'; code = 'sql-support-owner-failed' }) }
    }
    return @($out.ToArray())
}

function Get-PimSupportLegacyOwnerAttemptSettingName { <# PURE. LITERAL. When the updater last tried to start the step (pim.Settings). #> return 'SupportLegacyOwnerAttempt' }
function Get-PimSupportLegacyOwnerFastRetryMinutes { <# PURE. LITERAL. The 15-minute gate tries a pending removal again at most this often. #> return 60 }

function Get-PimSupportLegacyOwnerQuickDecision {
    <#
      PURE. LEGACY-FAST-1 (3.1.49, live finding: the step ran only in FULL update runs, and at the installs every full run
      happened while a support session was open): should THIS 15-minute (quick) run take the full path, so that step 2h-bis
      runs now? Reads only what is RECORDED (no call, nothing written): the last trim's record (pim.Settings WebIdentityTrim:
      a reported 'sql-support-owner|' item = the Support user held db_owner outside a session), the job's last answer
      (pim.Settings SupportLegacyOwner), this run's support consent read (-JitOpen: $true / $false / $null), the last attempt.
        -TrimRecord / -Record / -Attempt  the stored values (object, hashtable or JSON text; $null = none)
        -JitOpen        a support session is open now ($true), none ($false), not read ($null)
        -Expedite / -Hold / -OtherRunning  the same guards as the other 15-minute retries; -Mode the step's switch
      Returns @{ retry; reason; line }:
        reason legacy-owner-pending (retry) | nothing | off | expedite | hold | session-open | session-unknown | proof-wait
               | recent-attempt | busy | unreadable-runs
      line '' for 'nothing' (an install with nothing pending says nothing extra and costs nothing).
    #>
    param([AllowNull()]$TrimRecord = $null, [AllowNull()]$Record = $null, [AllowNull()]$Attempt = $null, [AllowNull()][object]$JitOpen = $null,
          [bool]$Expedite = $false, [bool]$Hold = $false, [AllowNull()][object]$OtherRunning = $false, [AllowEmptyString()][string]$Mode = 'on',
          [datetime]$NowUtc = [datetime]::UtcNow)
    $o = { param($r, $why, $l = '') [pscustomobject]@{ retry = ($r -eq 'legacy-owner-pending'); reason = $r; line = $(if ($l) { "update retry: the Support app's legacy db_owner -- $l" } else { '' }) } }
    $js = { param($v) if ($v -is [string]) { if ("$v".Trim().StartsWith('{')) { try { $v | ConvertFrom-Json } catch { $null } } else { $null } } else { $v } }
    $now = $NowUtc.ToUniversalTime()
    # what is pending -- read from the records only
    $tr = & $js $TrimRecord; $held = $false
    $rep = Get-PimSupportLegacyOwnerField $tr 'reported'
    if ($rep) { $names = if ($rep -is [System.Collections.IDictionary]) { @($rep.Keys) } else { @($rep.PSObject.Properties | ForEach-Object { $_.Name }) }; $held = [bool](@($names | Where-Object { "$_" -like 'sql-support-owner|*' }).Count) }
    $rec = ConvertTo-PimSupportLegacyOwnerRecord $Record
    $rs = "$(Get-PimSupportLegacyOwnerField $rec 'state')".Trim()
    $pending = $false; $waitDay = $false
    if ("$Mode".Trim().ToLowerInvariant() -cne 'remove') { $held = $false }   # NO-RIGHT-TAKEN-1: a standing right is no pending work
    if ($rs -eq 'restore-pending') { $pending = $true }
    elseif ($held -and ($rs -in @('', 'open-session', 'no-answer', 'not-started'))) { $pending = $true }
    elseif ($held -and $rs -in @('proof-missing', 'failed', 'refused')) { $pending = $true; $waitDay = $true }
    if (-not $pending) { return (& $o 'nothing' '') }   # removed / clean / nothing held: no line, no cost
    $m = "$Mode".Trim().ToLowerInvariant()
    if ($m -in @('off', '0', 'false', 'no')) { return (& $o 'off' '' 'pending, but the step is switched off (PIM_SUPPORT_LEGACY_OWNER=off)') }
    if ($Expedite) { return (& $o 'expedite' '' 'pending; an update-now signal takes its own path') }
    if ($waitDay) {
        $at = ConvertFrom-PimSupportLegacyOwnerUtc (Get-PimSupportLegacyOwnerField $rec 'atUtc')
        if ($null -ne $at -and ($now - $at).TotalHours -lt (Get-PimSupportLegacyOwnerRetryHours)) { return (& $o 'proof-wait' '' "the database job answered '$rs' at $($at.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)) -- asked again after $(Get-PimSupportLegacyOwnerRetryHours) h (not from this 15-minute run)") }
    }
    if ($JitOpen -eq $true) { return (& $o 'session-open' '' 'pending, but a support session is open now -- the just-in-time path owns it; tried again on a later 15-minute run') }
    if ($null -eq $JitOpen) { return (& $o 'session-unknown' '' 'pending, but whether a support session is open could not be read this run -- not tried now') }
    $att = ConvertFrom-PimSupportLegacyOwnerUtc (Get-PimSupportLegacyOwnerField (& $js $Attempt) 'atUtc')
    if ($null -ne $att -and ($now - $att).TotalMinutes -lt (Get-PimSupportLegacyOwnerFastRetryMinutes)) { return (& $o 'recent-attempt' '' "pending; the last attempt was at $($att.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)) -- tried again after $(Get-PimSupportLegacyOwnerFastRetryMinutes) min") }
    if ($Hold) { return (& $o 'hold' '' 'pending, but this environment is HELD (PIM_UPDATE_HOLD=1); not tried') }
    if ($OtherRunning -is [bool] -and $OtherRunning) { return (& $o 'busy' '' 'pending, but another updater execution is running; not tried now (never two at once)') }
    if (-not ($OtherRunning -is [bool])) { return (& $o 'unreadable-runs' '' 'pending, but the updater''s executions could not be read; not tried now (never two at once)') }
    return (& $o 'legacy-owner-pending' '' "$(if ($rs -eq 'restore-pending') { 'a restore is pending' } elseif ($rs) { "the last answer was '$rs'" } else { 'never tried yet' }) and no support session is open now -- this 15-minute run takes the full path once (no roll unless one is due anyway)")
}

function Get-PimDbInitSupportOnlyClearNames {
    <#
      PURE. SUPPORT-STEP-ONLY-1: which of this process's settings the database job puts aside in a start for the support step
      alone: EVERY PIM_DBINIT_* setting (one added later too) and the vault of the first SuperAdmin, but not the ask itself,
      the identity it signs in with and the dry run.
    #>
    param([AllowNull()][string[]]$Names = @())
    $keep = @((Get-PimSupportLegacyOwnerEnvName), 'PIM_DBINIT_MI_CLIENT_ID', 'PIM_DBINIT_WHATIF')
    return @(@($Names) | Where-Object { ("$_" -like 'PIM_DBINIT_*' -or "$_" -ieq 'PIM_KeyVaultId') -and $keep -notcontains "$_" })
}

function Test-PimSupportLegacyOwnerJobKnowsOnly {
    <#
      PURE. SUPPORT-STEP-ONLY-1: does the database job know a start for one step only? A job of an older release does not and
      would run every step. -JobTag = the version its image names; -Version = the release of the code that asks (which knows it).
      Yes only when both can be read and the job is that release or newer. @{ ok; reason }.
    #>
    param([AllowNull()][AllowEmptyString()][string]$JobTag, [AllowNull()][AllowEmptyString()][string]$Version)
    $rx = '^(\d+\.\d+\.\d+)(?:[.-].*)?$'
    $jv = $null; $mv = $null
    if ("$JobTag".Trim() -match $rx) { $jv = [version]$Matches[1] }
    if ("$Version".Trim() -match $rx) { $mv = [version]$Matches[1] }
    if ($null -eq $mv) { return [pscustomobject]@{ ok = $false; reason = 'the release of this updater is not known -- the database job is not started for the support step alone' } }
    if ($null -eq $jv) { return [pscustomobject]@{ ok = $false; reason = "the release of the database job could not be read ('$("$JobTag".Trim())') -- it is not started for the support step alone" } }
    if ($jv -lt $mv) { return [pscustomobject]@{ ok = $false; reason = "the database job runs $jv, older than this updater ($mv), and does not know a start for one step only -- it is not started" } }
    return [pscustomobject]@{ ok = $true; reason = '' }
}

function Get-PimSupportLegacyOwnerJobAsk {
    <# PURE. The ask on a database job's definition (its one container that carries it), '' when there is none. #>
    param([AllowNull()][object]$Job)
    foreach ($c in @($Job.properties.template.containers)) { foreach ($e in @($c.env)) { if ($e -and "$($e.name)" -eq (Get-PimSupportLegacyOwnerEnvName)) { return "$($e.value)" } } }
    return ''
}

function ConvertTo-PimSupportLegacyOwnerPlainAsk {
    <# PURE. The ask without "only" (what the job's normal start carries); '' when it names no app. #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    $j = $null; try { $j = "$Value" | ConvertFrom-Json } catch { $j = $null }
    if (-not $j -or -not (Test-PimSupportLegacyOwnerAppId "$($j.appId)")) { return '' }
    $p = [ordered]@{ appId = "$($j.appId)".Trim().ToLowerInvariant() }
    $at = ConvertFrom-PimSupportLegacyOwnerUtc $j.askedUtc
    if ($null -ne $at) { $p['askedUtc'] = $at.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
    return (ConvertTo-Json -Compress -InputObject $p)
}

function Clear-PimSupportLegacyOwnerOnly {
    <#
      SUPPORT-STEP-ONLY-1: THE ONE check before the database job is started for anything else (the updater, the access cut-over,
      setup, the support tools, the identity mover): does a start for the support step alone still stand on its settings?
        no                       free
        yes, no run is active    taken off (one write), READ BACK, free: the start then runs all it is for
        yes, a run is active, or it was asked a moment ago and may be about to start: waited for (-WaitSeconds), else NOT free
        cannot be read / written / does not read back: NOT free, with the reason
      A caller that gets free = $false does not start the job and says why. No database job at all (404) = free.
      -Arm { param($method, $path, $body) } (paths carry their api-version); -SetEnv (sub, rg, job, values) = the caller's own
      writer, else the definition is written through -Arm. Returns @{ free; changed; reason }. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [scriptblock]$SetEnv = $null, [Parameter(Mandatory)][string]$SubscriptionId,
          [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$JobName, [int]$WaitSeconds = 0, [int]$PollSeconds = 15,
          [scriptblock]$Sleep = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    $o = [ordered]@{ free = $false; changed = $false; reason = '' }
    if (-not $Sleep) { $Sleep = { param($s) Start-Sleep -Seconds $s } }
    $jobRoot = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$JobName"
    $apiQ = 'api-version=2025-01-01'; $waited = 0
    $what = 'a start for the support step alone stands on the database job'
    try {
        while ($true) {
            $job = $null
            try { $job = & $Arm 'GET' "$jobRoot`?$apiQ" $null }
            catch { if ("$($_.Exception.Message)" -match '(?i)\b404\b|NotFound') { $o.free = $true; return [pscustomobject]$o }; throw }
            if (-not $job) { $o.reason = "the settings of the database job '$JobName' could not be read"; return [pscustomobject]$o }
            $v = Get-PimSupportLegacyOwnerJobAsk -Job $job
            $now = $NowUtc.ToUniversalTime().AddSeconds($waited)
            if (-not (ConvertTo-PimSupportLegacyOwnerAsk -Value $v -NowUtc $now).only) { $o.free = $true; return [pscustomobject]$o }
            $exs = & $Arm 'GET' "$jobRoot/executions?$apiQ" $null
            $listed = $(if ($exs -is [System.Collections.IDictionary]) { $exs.Contains('value') } else { [bool]($exs -and $exs.PSObject.Properties['value']) })
            if (-not $listed) { $o.reason = "$what, and whether it runs could not be read"; return [pscustomobject]$o }
            $active = @(@($exs.value) | Where-Object { $_ -and "$($_.properties.status)" -notin @('Succeeded', 'Failed', 'Stopped', 'Degraded') })
            $at = $null; try { $at = ConvertFrom-PimSupportLegacyOwnerUtc ("$v" | ConvertFrom-Json).askedUtc } catch { $at = $null }
            $busy = ''
            if ($active.Count) { $busy = "$what and the job runs now ($("$($active[0].name)"))" }
            elseif ($null -ne $at -and [Math]::Abs(($now - $at).TotalMinutes) -lt (Get-PimSupportLegacyOwnerOnlyGraceMinutes)) { $busy = "$what; it was asked a moment ago and may be about to run" }
            if (-not $busy) { break }
            if ($waited -ge $WaitSeconds) { $o.reason = "$busy -- try again in a few minutes"; return [pscustomobject]$o }
            & $Sleep $PollSeconds; $waited += $PollSeconds
        }
        $plain = ConvertTo-PimSupportLegacyOwnerPlainAsk $v
        try {
            if ($SetEnv) { $vals = [ordered]@{}; $vals[(Get-PimSupportLegacyOwnerEnvName)] = $plain; [void](& $SetEnv $SubscriptionId $ResourceGroup $JobName $vals) }
            else {
                foreach ($c in @($job.properties.template.containers)) { foreach ($e in @($c.env)) { if ($e -and "$($e.name)" -eq (Get-PimSupportLegacyOwnerEnvName)) { $e.value = $plain } } }
                [void](& $Arm 'PATCH' "$jobRoot`?$apiQ" @{ properties = @{ template = $job.properties.template } })
            }
        } catch { $o.reason = "$what and could not be taken off ($((("$($_.Exception.Message)") -split "`n")[0].Trim())) -- the next PIM Manager update takes it off"; return [pscustomobject]$o }
        # READ BACK: gone, and the write has settled (a start right after it is refused otherwise)
        for ($i = 0; $i -lt 12; $i++) {
            $b = & $Arm 'GET' "$jobRoot`?$apiQ" $null
            if ($b -and "$($b.properties.provisioningState)" -notin @('InProgress', 'Updating', 'Pending')) {
                if ((ConvertTo-PimSupportLegacyOwnerAsk -Value (Get-PimSupportLegacyOwnerJobAsk -Job $b)).only) { break }
                $o.free = $true; $o.changed = $true; $o.reason = 'an earlier start for the support step alone was still on the database job -- taken off, read back'
                return [pscustomobject]$o
            }
            & $Sleep 5
        }
        $o.reason = "$what; it was taken off, but that does not read back"
    } catch { $o.free = $false; $o.reason = "the database job's settings could not be read ($((("$($_.Exception.Message)") -split "`n")[0].Trim()))" }
    return [pscustomobject]$o
}

function Assert-PimDbInitJobFree {
    <#
      SUPPORT-STEP-ONLY-1: the same check for setup and the support tools: waits up to 10 minutes for a running support step, and
      THROWS a plain text when the job may not be started. Returns what was done ('' = nothing stood in the way).
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [Parameter(Mandatory)][string]$JobName, [int]$WaitSeconds = 600, [scriptblock]$Sleep = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    $f = Clear-PimSupportLegacyOwnerOnly -Arm $Arm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -JobName $JobName -WaitSeconds $WaitSeconds -Sleep $Sleep -NowUtc $NowUtc
    if (-not $f.free) { throw "'$JobName' was NOT started: $($f.reason)." }
    return "$($f.reason)"
}

function Invoke-PimSupportLegacyOwnerJobRun {
    <#
      Set the database job's setting (one write, read back by the setter), start ONE execution, wait for it (bounded).
      SUPPORT-STEP-ONLY-1: the start is for this step alone ("only"). Before anything is written the job must be on a release that
      knows it (-JobTag, -Version); right before the start the job is read again: still that release, exactly this ask. Anything
      else = not started and said, never a start of every step. After the run the setting is put back without "only".
      Never throws. -Arm (method, path, body); -SetEnv (sub, rg, job, values); -Start (sub, rg, job) -> @{ ok; execution; reason };
      -JobTag { param($job) } the version a job's image names; -Version this updater's release; -Sleep (seconds).
      Returns @{ started; execution; status; reason; note }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][scriptblock]$SetEnv, [Parameter(Mandatory)][scriptblock]$Start,
          [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$JobName,
          [Parameter(Mandatory)][string]$AppId, [scriptblock]$JobTag = $null, [AllowEmptyString()][string]$Version = '',
          [scriptblock]$Sleep = $null, [int]$WaitSeconds = 900, [int]$PollSeconds = 20, [datetime]$NowUtc = [datetime]::UtcNow,
          [switch]$TakeBack)   # NO-RIGHT-TAKEN-1: only a person's 'remove'; without it the job finishes an open restore and takes nothing
    $o = [ordered]@{ started = $false; execution = ''; status = ''; reason = ''; note = '' }
    $wrote = $false; $ended = $false; $plain = ''
    if (-not $Sleep) { $Sleep = { param($s) Start-Sleep -Seconds $s } }
    try {
        if (-not (Test-PimSupportLegacyOwnerAppId $AppId)) { $o.reason = 'the Support app id is not known -- nothing started'; return [pscustomobject]$o }
        $jobPath = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$JobName`?api-version=2025-01-01"
        $knows = { param($jb) $jt = ''; if ($jb -and $JobTag) { $jt = "$(& $JobTag $jb)" }; Test-PimSupportLegacyOwnerJobKnowsOnly -JobTag $jt -Version $Version }
        $k = & $knows (& $Arm 'GET' $jobPath $null)
        if (-not $k.ok) { $o.reason = $k.reason; return [pscustomobject]$o }
        $askO = [ordered]@{ appId = "$AppId".Trim().ToLowerInvariant(); askedUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
        $plain = ConvertTo-Json -Compress -InputObject $askO   # what stays on the job afterwards never carries a person's 'remove'
        if ($TakeBack) { $askO['takeBack'] = [bool]$TakeBack }
        $askO['only'] = Get-PimSupportLegacyOwnerStepId
        $ask = ConvertTo-Json -Compress -InputObject $askO
        $vals = [ordered]@{}; $vals[(Get-PimSupportLegacyOwnerEnvName)] = $ask
        $wrote = $true; $sw = [Diagnostics.Stopwatch]::StartNew()
        [void](& $SetEnv $SubscriptionId $ResourceGroup $JobName $vals)
        $j2 = & $Arm 'GET' $jobPath $null
        $k = & $knows $j2
        if (-not $k.ok) { $o.reason = $k.reason; return [pscustomobject]$o }
        if ((Get-PimSupportLegacyOwnerJobAsk -Job $j2) -cne $ask) { $o.reason = 'the ask for the support step alone does not read back on the database job -- nothing started'; return [pscustomobject]$o }
        # the others wait only Get-PimSupportLegacyOwnerOnlyGraceMinutes for this start to appear, and the start itself may wait two minutes
        if ($sw.Elapsed.TotalSeconds -gt 120) { $o.reason = 'setting the ask for the support step alone took too long -- nothing started'; return [pscustomobject]$o }
        $st = & $Start $SubscriptionId $ResourceGroup $JobName
        if (-not $st -or -not $st.ok) { $o.reason = "the database job could not be started ($("$($st.reason)"))"; return [pscustomobject]$o }
        $o.started = $true; $o.execution = "$($st.execution)"
        $base = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$JobName/executions/$($o.execution)?api-version=2025-01-01"
        $waited = 0
        while ($waited -lt $WaitSeconds) {
            & $Sleep $PollSeconds; $waited += $PollSeconds
            $ex = $null; try { $ex = & $Arm 'GET' $base $null } catch { $ex = $null }
            $s = if ($ex) { "$($ex.properties.status)" } else { '' }
            if ($s -in @('Succeeded', 'Failed', 'Stopped', 'Degraded')) { $o.status = $s; $ended = $true; break }
        }
        if (-not $o.status) { $o.status = "still running after $WaitSeconds s" }
    } catch { $o.reason = ((("$($_.Exception.Message)") -split "`n")[0]).Trim() }
    finally {
        # put back without "only", so the job's normal start is what it was. A run that has not ended keeps it: Clear-PimSupportLegacyOwnerOnly
        if ($wrote -and ($ended -or -not $o.started)) {
            $back = [ordered]@{}; $back[(Get-PimSupportLegacyOwnerEnvName)] = $plain
            try { [void](& $SetEnv $SubscriptionId $ResourceGroup $JobName $back) }
            catch { $o.note = "the ask for the support step alone could not be taken off the database job ($((("$($_.Exception.Message)") -split "`n")[0].Trim())) -- a later update takes it off before it starts the job" }
        } elseif ($wrote) { $o.note = 'the database job still runs -- a later update takes the ask for the support step alone off before it starts the job' }
    }
    return [pscustomobject]$o
}

function Invoke-PimSupportLegacyOwnerUpdaterStep {
    <#
      The updater's step. Never throws; never a warning line (internal hygiene); never fails the update.
        -SupportOwner / -SupportAppId   the web-identity trim's database verdict and the Support app id it read
        -ReadState      { } -> ConvertFrom-PimSupportConsentState of the signed state procedure ($null = no database session)
        -GetSetting     { param($name) } / -SetSetting { param($name, $value) }   pim.Settings
        -Gate           { } -> @{ start; reason }  the job on this release + its identity a member + no PIM job running
        -RunJob         { param($appId) } -> Invoke-PimSupportLegacyOwnerJobRun's answer
        -FixRequest     { param($part, $code, $since) } -> @{ registered; reason }
      Returns @{ state; action; reason; removed; readBack; reported = @(); lines = @(@{ level; text }) }.
    #>
    param([AllowEmptyString()][string]$SupportOwner = '', [AllowEmptyString()][string]$SupportAppId = '',
          [scriptblock]$ReadState = $null, [scriptblock]$GetSetting = $null, [scriptblock]$SetSetting = $null,
          [scriptblock]$Gate = $null, [scriptblock]$RunJob = $null, [scriptblock]$FixRequest = $null,
          [AllowEmptyString()][string]$Mode = 'on', [datetime]$NowUtc = [datetime]::UtcNow)
    $res = [ordered]@{ state = ''; action = ''; reason = ''; removed = $false; readBack = $false; reported = @(); lines = @() }
    $lines = New-Object System.Collections.Generic.List[object]
    $say = { param($lv, $t) $lines.Add(@{ level = $lv; text = "support db_owner: $t" }) }
    $short = { param($e) ((("$($e.Exception.Message)") -split "`n")[0]).Trim() }
    try { do {
        $readRec = { $r = $null; if ($GetSetting) { try { $r = ConvertTo-PimSupportLegacyOwnerRecord (& $GetSetting (Get-PimSupportLegacyOwnerSettingName)) } catch { $r = $null } }; $r }
        $notes = $null; $notesOk = $false
        if ($GetSetting) { try { $notes = & $GetSetting (Get-PimSupportLegacyOwnerNotesSettingName); if ($notes -is [string]) { $notes = $(if ("$notes".Trim()) { $notes | ConvertFrom-Json } else { $null }) }; $notesOk = $true } catch { $notes = $null } }
        $rec = & $readRec
        $state = $null
        if ("$SupportOwner".Trim().ToLowerInvariant() -eq 'held' -and $ReadState) { try { $state = & $ReadState } catch { $state = $null } }
        $d = Get-PimSupportLegacyOwnerUpdaterDecision -SupportOwner $SupportOwner -State $state -Record $rec -Notes $notes -Mode $Mode -NowUtc $NowUtc
        $res.action = $d.action; $res.reason = $d.reason
        # ONE note / fix request per item, remembered here (never sent again on the next run)
        $nb = @{ v = $notes }   # a holder: the closure below updates what was told for the rest of this run
        $tell = {
            param($part, $code, $since, $key)
            if ($nb.v -and $null -ne (Get-PimSupportLegacyOwnerField $nb.v $key)) { return }
            $fr = $null
            if ($FixRequest) { try { $fr = & $FixRequest $part $code $since } catch { $fr = @{ registered = $false; reason = (& $short $_) } } }
            $res.reported += @{ part = $part; code = $code; registered = [bool](Get-PimSupportLegacyOwnerField $fr 'registered'); reason = "$(Get-PimSupportLegacyOwnerField $fr 'reason')" }
            if ($notesOk -and $SetSetting) {
                $m = [ordered]@{}
                if ($nb.v) { $names = if ($nb.v -is [System.Collections.IDictionary]) { @($nb.v.Keys) } else { @($nb.v.PSObject.Properties | ForEach-Object { $_.Name }) }; foreach ($n in $names) { $m["$n"] = Get-PimSupportLegacyOwnerField $nb.v "$n" } }
                $m[$key] = $NowUtc.ToUniversalTime().ToString('o')
                try { [void](& $SetSetting (Get-PimSupportLegacyOwnerNotesSettingName) $m) } catch { & $say 'info' "what was told to support could not be stored ($(& $short $_)) -- it may be told again" }
                $nb.v = [pscustomobject]$m
            }
        }
        switch ($d.action) {
            'nothing' { $res.state = $(if ("$SupportOwner".Trim().ToLowerInvariant() -eq 'clean') { 'clean' } else { 'n/a' }); & $say 'info' $d.reason }
            'note' {
                $res.state = 'removed'; $res.removed = $true; $res.readBack = $true
                & $tell 'sql-support-owner.removed' 'sql-support-owner-removed' "$(Get-PimSupportLegacyOwnerRecordAt $rec)" "removed|$(Get-PimSupportLegacyOwnerRecordAt $rec)"
                & $say 'changed' "$(Get-PimSupportLegacyOwnerNoteText) -- told to PIM Manager support (internal)"
            }
            'report-p1' {
                $res.state = 'proof-missing'
                & $tell 'sql-support-owner.p1' 'sql-support-owner-proof' '' 'missing|p1'
                & $say 'info' "$($d.reason); reported to PIM Manager support (internal, once)"
            }
            'wait' {
                $res.state = 'waiting'
                foreach ($p in @(Get-PimSupportLegacyOwnerReportParts -Record $rec)) { & $tell $p.part $p.code '' "missing|$(($p.part -split '\.')[-1])" }
                & $say 'info' $d.reason
            }
            'start' {
                if (-not (Test-PimSupportLegacyOwnerAppId $SupportAppId)) { $res.state = 'n/a'; & $say 'info' 'the Support app id is not known this run -- nothing started'; break }
                # LEGACY-FAST-1: the attempt is recorded (started or not), so the 15-minute gate tries again at most once an hour
                if ($SetSetting) { try { [void](& $SetSetting (Get-PimSupportLegacyOwnerAttemptSettingName) ([ordered]@{ atUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) })) } catch { } }
                $g = $null; if ($Gate) { try { $g = & $Gate } catch { $g = @{ start = $false; reason = (& $short $_) } } } else { $g = @{ start = $false; reason = 'no database job gate in this process' } }
                if (-not $g.start) { $res.state = 'not-started'; & $say 'info' "the database job is not started this run: $($g.reason) -- the standing db_owner stays; the next update asks again"; break }
                if (-not $RunJob) { $res.state = 'not-started'; & $say 'info' 'no job starter in this process -- nothing started'; break }
                $run = & $RunJob $SupportAppId
                if ("$($run.note)".Trim()) { & $say 'info' "$($run.note)" }
                if (-not $run.started) { $res.state = 'not-started'; & $say 'info' "the database job was not started: $($run.reason) -- the standing db_owner stays"; break }
                & $say 'info' "database job execution $($run.execution): $($run.status)"
                $rec2 = & $readRec
                $rs = "$(Get-PimSupportLegacyOwnerField $rec2 'state')"
                $fresh = $false
                $at2 = ConvertFrom-PimSupportLegacyOwnerUtc (Get-PimSupportLegacyOwnerField $rec2 'atUtc')
                if ($null -ne $at2 -and $at2 -ge $NowUtc.ToUniversalTime().AddMinutes(-5)) { $fresh = $true }
                if (-not $rec2 -or -not $fresh) { $res.state = 'no-answer'; & $say 'info' "the database job left no answer of this run (status $($run.status)) -- the next update looks again"; break }
                $res.state = $rs
                if ($rs -eq 'removed') {
                    # READ BACK through the signed state procedure, as the updater: no db_owner, the read-only user intact
                    $s2 = $null; if ($ReadState) { try { $s2 = & $ReadState } catch { $s2 = $null } }
                    if ($s2 -and [bool](Get-PimSupportLegacyOwnerField $s2 'read') -and (Get-PimSupportLegacyOwnerField $s2 'inOwner') -eq $false -and (Get-PimSupportLegacyOwnerField $s2 'readOnly') -eq $true) {
                        $res.removed = $true; $res.readBack = $true
                        & $tell 'sql-support-owner.removed' 'sql-support-owner-removed' "$(Get-PimSupportLegacyOwnerRecordAt $rec2)" "removed|$(Get-PimSupportLegacyOwnerRecordAt $rec2)"
                        & $say 'changed' "$(Get-PimSupportLegacyOwnerNoteText) -- told to PIM Manager support (internal)"
                    } else {
                        $res.state = 'read-back-open'
                        & $say 'info' 'the database job says removed, but the read-back through the support state did not confirm it yet -- the next update reads it again'
                    }
                } else {
                    foreach ($p in @(Get-PimSupportLegacyOwnerReportParts -Record $rec2)) { & $tell $p.part $p.code '' "missing|$(($p.part -split '\.')[-1])" }
                    & $say 'info' "the standing db_owner stays: $("$(Get-PimSupportLegacyOwnerField $rec2 'reason')".Trim())"
                }
            }
        }
    } while ($false) } catch { $res.state = 'failed'; & $say 'info' "not checked ($(& $short $_)) -- the update is unaffected" }
    $res.lines = @($lines.ToArray())
    return [pscustomobject]$res
}
