<#
.SYNOPSIS
  §95.3 -- PIM's status telemetry (job 'uplink'): a HEARTBEAT every hour and one RUN report per job that ran, sent to the
  Invardia-hosted uplink through the FRAMEWORK client (sync/_AitUplink.ps1 Schema 2; a byte-identical copy ships as
  engine/_shared/AitUplink.framework.ps1 because sync/ is never in the container -- Test-PimUplink pins the copy).
  Contract: Invardia's telemetry uplink (owner decisions 2026-10-03); framework §8.

.DESCRIPTION
  WHO SENDS WHAT
    * no install key   -> ANONYMOUS: the public community code; no tenant, no host, no error text; error CLASS and bucketed
                          counts only; a random TelemetryInstallId (its OWN id -- never the licence request's InstallId,
                          which travels next to the tenant id, so the two cannot be joined at Invardia).
    * PIM_UPLINK_KEY   -> IDENTIFIED (Pro / trial): the per-install key Invardia issued, delivered as a Container Apps
                          secret (secretref) -> environment variable. The key proves the environment; the tenant in the
                          body is only compared for mismatch. Error text shortened + redacted before it leaves.
  WHEN
    * heartbeat: every hour (owner 2026-10-12, PIM 100.103; was 4 h, 24 h before). Identified only: InstallRole
      single | managing | managed (+ ManagingTenantId) and the setup Controls, each with checkedUtc and, for unknown, a
      reason (lane repfix, additive -- see Test-PimUplinkAdditiveEnabled). Identified only (PIM 100.36): Counts { sqlUsedMb, sqlMaxMb } -- the store's allocated data
      pages and max size, MB (Get-PimUplinkSqlSpace); a failed / empty read leaves both out, never a 0.
      Identified only (PIM 100.128): the adoption counts in Counts (managedAdmins ... hybridServers, Get-PimUplinkAdoptionCounts)
      -- COUNT queries on the store, run once per heartbeat; an unreadable source leaves its key out, never a 0.
      Identified only (PIM 100.56, framework 8.9): Endpoints [ { kind; url; label? } ] -- the Manager, the RFA portal, the
      access request API, the MCP server, each only where it exists (Get-PimUplinkEndpoints); a guard record's Link is a deep
      link into that Manager (Get-PimGuardLink, PIM-Guard.ps1).
    * run: per job NAME, the newest finished run since the last send; Outcome = failed if ANY run of it failed since,
      warning if one was held, else ok. One report per job per cycle -- never one per run: rfa-sync runs every tick and
      Invardia allows 30 POSTs a minute per IP (shared behind a NAT): at most 20 per cycle, 2.5 s apart,
      the first failure stops the cycle, and each job keeps its own watermark so nothing is skipped or sent twice.
    * skipped / unimplemented / running runs are not reported (nothing ran), and the uplink job never reports itself.
    * setup (PIM 100.10, framework 8.7): identified only, feature 'telemetry.setup', daily + on every change -- the control
      list, permission counts (+ Get Started steps / findings with PIM_UPLINK_SETUP_EXTENDED=1). PIM-UplinkSetup.ps1.
    * guards (PIM 100.102): the IDENTIFIED heartbeat carries ActiveGuards -- what the guards hold right now ([] = nothing;
      left out when the state could not be read) -- and a guard that was reported and is no longer held gets ONE Kind
      'guard' record with GuardOutcome 'cleared' (ClearedUtc, ClearedBy only where the stored state proves it).
      The set of reported guards is UplinkState.guardsReported.
    * alerts (OPEN-17, framework 8.19 ALERT, owner 2026-11-04): break-glass used (critical), drift found + new uncovered roles /
      groups (warning) as Kind 'alert' -- numeric Measured only, no names; IDENTIFIED installs only. Registered where
      the finding is mailed, sent here (PIM-UplinkAlert.ps1). PIM_UPLINK_ALERTS=0 = off; a 400 / 422 holds them 24 h.
    * every record carries Ring: PIM_UPDATE_RING, else the ring recorded in pim.Settings['UpdateState'] (Resolve-PimUplinkRing).
  🔒 Gated by the feature 'telemetry.uplink', which is ON by default (defaultEnabled=$true in PIM-FeatureCatalog.ps1;
     owner decision 2026-10-04, framework UPDATE-1.4) and depends on 'scheduler.jobs'. Switching it off sends ONE opt-out.
  🔒 A failed send never fails anything else: the job keeps its watermark (the runs are sent on the next cycle) and the
     next heartbeat is not skipped. PIM 100.75 (a managed-tenant install 2026-10-11: a managed install sent NOTHING and the Jobs page was
     green): a send that failed, or an install that should be identified but sends anonymously (no / a malformed install
     key on a licensed install), is a WARNING run (amber on the Jobs page, one alert mail a day at most) -- never a failed
     run (framework 12.18 / 12.21: a telemetry problem is not an engine failure). Get-PimUplinkDeliveryWarning decides.
#>
#Requires -Version 5.1

if (-not (Get-Command Get-PimTimeSortKey -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-DateSafe.ps1') }   # Get-PimTimeSortKey: times are sorted as times
if (-not (Get-Command Get-PimUplinkSwitchText -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-GovernedSettings.ps1') }   # DATA-PIM-011: the report switches live in pim.Setting
$script:PimUplinkProduct = 'pim-manager'
# Invardia's limit (2026-10-04): 30 POSTs per MINUTE per client IP -- and several installs behind one NAT share it. So at most
# 20 reports per cycle, ~2.5 s apart (the job passes -PauseMs 2500), and the cycle STOPS at the first failure (a 429 says
# wait): what was not sent keeps its per-job watermark and goes next cycle. UPLINK-ROUNDS-84: the 20 is ONE ROUND -- the
# hourly job sends up to Get-PimUplinkMaxRounds rounds, Get-PimUplinkRoundWaitSeconds apart (see below).
# PIM 100.158 (a): in the 4-hour release window the job runs every 15 minutes instead of hourly -- the SAME per-cycle budget
# (20 reports, 2.5 s apart, stop at the first failure) applies to every run, so a minute never carries more than before.
$script:PimUplinkMaxRunsPerCycle = 20
# UPLINK-ROUNDS-84 (framework 8.4 as clarified by Invardia 2026-11-05: "~20 POSTs per cycle" is the RATE GUARD, not a cap):
# the hourly job sends in ROUNDS -- the heartbeat first, then up to Get-PimUplinkMaxRounds rounds of at most 20 POSTs, at
# least Get-PimUplinkRoundWaitSeconds apart, only while something is left; the first failure still stops the whole cycle.
# Both are LITERALS in functions (child-scope safe, never a $script: variable).
function Get-PimUplinkMaxRounds { <# PURE. Rounds of <= 20 POSTs per cycle (a literal). #> return 5 }
function Get-PimUplinkRoundWaitSeconds { <# PURE. The wait between two rounds, seconds (a literal; > 60 s so a minute never holds two rounds). #> return 65 }

function Invoke-PimUplinkRoundWait {
    <#
      UPLINK-ROUNDS-84 (coordinator 2026-11-05): the wait between two rounds of the SCHEDULED uplink. The tick runs its jobs one
      after another, so 4 x 65 s here would hold back every job after the uplink in that tick (committed queue actions
      included). So the wait first calls -Hook (the tick's $global:PIM_BetweenScopesHook, its queue pickup -- the same hook the
      engine calls between scopes, §70.22) when it is a scriptblock -- guarded: a throw is one warning, never a broken uplink --
      and then sleeps only what is LEFT of -Seconds, so the gap between two rounds is never shorter than -Seconds.
      Seams: -Sleep { param($Milliseconds) } (default Start-Sleep), -Elapsed { param($Stopwatch) } -> seconds since the wait
      began (default the stopwatch). Returns @{ hookCalled; hookFailed; sleptMs; waitedSec }.
    #>
    [CmdletBinding()] param([int]$Seconds, [AllowNull()][object]$Hook = $null, [AllowNull()][scriptblock]$Sleep = $null, [AllowNull()][scriptblock]$Elapsed = $null)
    $__uwSw = [Diagnostics.Stopwatch]::StartNew()
    $__uwOut = @{ hookCalled = $false; hookFailed = $false; sleptMs = 0; waitedSec = 0.0 }
    $__uwNow = { if ($Elapsed) { [double](& $Elapsed $__uwSw) } else { $__uwSw.Elapsed.TotalSeconds } }
    if ($Hook -is [scriptblock]) {
        $__uwOut.hookCalled = $true
        try { $null = @(& $Hook) } catch { $__uwOut.hookFailed = $true; try { Write-Warning "[uplink] the queue pickup between rounds failed (the uplink goes on): $($_.Exception.Message)" } catch { } }
    }
    $__uwLeft = [int][Math]::Ceiling(([double]$Seconds - (& $__uwNow)) * 1000.0)
    if ($__uwLeft -gt 0) {
        if ($Sleep) { $null = & $Sleep $__uwLeft } else { Start-Sleep -Milliseconds $__uwLeft }
        $__uwOut.sleptMs = $__uwLeft
    }
    $__uwOut.waitedSec = [double](& $__uwNow)
    return $__uwOut
}
# PIM 100.158 (CR3): the release-control library (pure) -- loaded here, at file level, so its functions outlive any one call.
if (-not (Get-Command Get-PimReleaseModeWindow -ErrorAction SilentlyContinue)) { $__pimRcLib = Join-Path $PSScriptRoot 'PIM-ReleaseControl.ps1'; if (Test-Path -LiteralPath $__pimRcLib) { . $__pimRcLib } }
# FLEET-SETUPSTEPS (framework contract with Invardia, 2026-11-03): the setupSteps builder (pure) -- loaded at file level too.
if (-not (Get-Command New-PimSetupSteps -ErrorAction SilentlyContinue)) { $__pimSsLib = Join-Path $PSScriptRoot 'PIM-SetupSteps.ps1'; if (Test-Path -LiteralPath $__pimSsLib) { . $__pimSsLib } }
# OPEN-13 (framework "Pipeline.longRun on the heartbeat"): the Pipeline builder (pure) -- loaded at file level too.
if (-not (Get-Command New-PimUplinkPipelineField -ErrorAction SilentlyContinue)) { $__pimPlLib2 = Join-Path $PSScriptRoot 'PIM-PipelineLongRun.ps1'; if (Test-Path -LiteralPath $__pimPlLib2) { . $__pimPlLib2 } }

function Get-PimUplinkJobId {
    <# PURE. The stable Job id Invardia stores: 'pim-' + the job TYPE (one-off trigger names collapse onto their type). #>
    param([AllowNull()][object]$Run)
    $t = "$($Run.type)".Trim().ToLowerInvariant()
    if (-not $t) { $t = "$($Run.name)".Trim().ToLowerInvariant() }
    $t = ($t -replace '[^a-z0-9.-]', '-').Trim('-')
    if (-not $t) { return '' }
    return "pim-$t"
}

function Get-PimUplinkRunOutcome {
    <# PURE. ok | warning | failed | '' (not reportable: skipped, unimplemented, still running, nothing ran). #>
    param([AllowNull()][object]$Run)
    $st = "$($Run.status)".Trim().ToLowerInvariant()
    # PIM 100.166 (b): a run a person CANCELLED is a deliberate act, not an outcome of the product -- not reported.
    if ($st -in @('running', 'skipped', 'unimplemented', 'outofscope', 'disabled', 'cancelled', '')) { return '' }
    # §95.2o: an INTERRUPTED run (the scheduler restarted for an update, the platform stopped the execution) is not a
    # product failure -- reported as a warning, never as a failed run (Invardia fix request d0217f96).
    # 2.4.646 (Invardia fix request 68125df6: pim-gen-0010 platform-timeout, 8 hits on 4 installs, every one at an update roll --
    # internal's full-reconcile 2026-10-15 23:07 carries interruptedCause 'update'): a run the PRODUCT stopped on purpose -- the
    # update restarted the scheduler ('update'), the roll / a person stopped the execution ('stopped'), the Manager restarted
    # during its Run now ('manager') -- is a planned act like a cancelled run: not reported. A crash / out of memory ('failed'),
    # a lost record ('unrecorded', RUN-NO-RESULT) and an unknown cause stay a warning.
    if ($st -eq 'interrupted') {
        $ic = ''; if ($Run.PSObject.Properties['interruptedCause']) { $ic = "$($Run.interruptedCause)".Trim().ToLowerInvariant() }
        # UPLINK-CAUSES / UPDATE-NOW point 7 (framework 2026-11-30): a run a FORCED update stopped is reported -- a WARNING with
        # ErrorClass force-cancelled (never failed, never an alert / ticket / fix request; Invardia checks the force order).
        if ($ic -eq 'force-cancelled') { return 'warning' }
        if ($ic -in @('update', 'stopped', 'manager')) { return '' }
        # PLATFORM-EVENT-NOTICE-1 (framework v1, 3.1.105): Azure stopped it (its own record says so) -- a WARNING of class
        # PLATFORM-EVENT carrying the plain notice; a job that runs every 15 minutes or more often simply runs again and is not
        # reported (point 6)
        if ($ic -eq 'platform') {
            $piv = 0; if ($Run.PSObject.Properties['intervalMinutes']) { try { $piv = [int]$Run.intervalMinutes } catch { $piv = 0 } }
            if ($piv -gt 0 -and $piv -le 15) { return '' }
            return 'warning'
        }
        return 'warning'
    }
    # §100.45: a THROTTLED run (Microsoft rate-limited it, nothing applied, retried) is normal -- a warning with ErrorClass
    # 'throttled', never a failed run, so it never opens a fix request (owner 2026-10-10). Checked before ok: it carries ok=false.
    if ($st -eq 'throttled') { return 'warning' }
    if ($st -eq 'failed' -or ($Run.PSObject.Properties['ok'] -and -not [bool]$Run.ok)) { return 'failed' }
    if ($Run.PSObject.Properties['held'] -and [bool]$Run.held) { return 'warning' }
    if ($st -eq 'held') { return 'warning' }
    if ($st -eq 'warning') { return 'warning' }   # PIM 100.75: a run that declared a warning about itself
    return 'ok'
}

function Get-PimUplinkWarningClass {
    <#
      PURE. MAILS-TRUE-1 / TELEMETRY-LIVE-1219 point 1 (3.1.103): the class of a WARNING run report -- never none.
        1. the class the run declared itself (warningClass, e.g. AA-PARTIAL-READ, UPDATE-WAITING, UPDATE-BUILD-TRANSIENT)
        2. the first catalogue class the run's text names in brackets ([ENDED-UNKNOWN], [AA-SOURCE-STALE] ...)
        3. an interruption nothing explains: ENDED-UNKNOWN (framework UPLINK-CAUSES: the one name for a run that ended
           without a reason from Azure); any other declared warning: RUN-WARNING (a warning PIM has not given its own class)
    #>
    param([AllowNull()][object]$Run, [string]$Kind = 'warning', [string]$NoteText = '')
    $shape = '^[A-Z][A-Z0-9]*(-[A-Z0-9]+)+$'
    if ($Run -and $Run.PSObject.Properties['warningClass']) { $wc = "$($Run.warningClass)".Trim().ToUpperInvariant(); if ($wc -match $shape) { return $wc } }
    $known = @{}
    if (Get-Command Get-PimFailureCatalogCodes -ErrorAction SilentlyContinue) { try { foreach ($c in @(Get-PimFailureCatalogCodes)) { $known["$c"] = $true } } catch { } }
    $det = ''; if ($Run -and $Run.PSObject.Properties['detail']) { $det = "$($Run.detail)" }
    foreach ($m in [regex]::Matches("$NoteText $det", '\[([A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+)\]')) {
        $c = $m.Groups[1].Value
        if ($c -ne 'UNCLASSIFIED' -and ($known.Count -eq 0 -or $known.ContainsKey($c))) { return $c }
    }
    if ("$Kind".Trim().ToLowerInvariant() -eq 'interrupted') { return 'ENDED-UNKNOWN' }
    return 'RUN-WARNING'
}

function Get-PimUplinkSecondUtc {
    <#
      PURE. MAILS-TRUE-1 / TELEMETRY-LIVE-1219 (3.1.103, "the repeat"): a run's finish time or a stored watermark as a UTC
      [datetime] cut to the WHOLE second, or $null. Both sides of every watermark compare go through this. Why: the updater's run
      time is ISO text with 7 decimals, while its stored watermark came back from ConvertFrom-Json as a [datetime] and was turned
      into text without the fraction -- so the run was always "later" than its own watermark and went out again at every check.
      Never [datetime]"...Z" (that is LOCAL time): ConvertTo-PimUplinkUtc reads text, a [datetime] or a [datetimeoffset].
    #>
    param([AllowNull()][object]$Value)
    $u = ConvertTo-PimUplinkUtc $Value
    if ($null -eq $u) { return $null }
    return [datetime]::new($u.Ticks - ($u.Ticks % [TimeSpan]::TicksPerSecond), [DateTimeKind]::Utc)
}

function ConvertTo-PimUplinkMarkText {
    <# PURE. A watermark as stored: 'yyyy-MM-ddTHH:mm:ssZ' (whole second, UTC), or '' when it cannot be read. #>
    param([AllowNull()][object]$Value)
    $s = Get-PimUplinkSecondUtc $Value
    if ($null -eq $s) { return '' }
    return $s.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
}

function ConvertTo-PimUplinkFullMarkText {
    <#
      PURE. Review 3.1.103 D7: a watermark at FULL precision, 'yyyy-MM-ddTHH:mm:ss.fffffffZ' (UTC), or '' when it cannot be read.
      Kept beside the whole-second mark (jobMarksFull next to jobMarks): a second run of a job that ended LATER in the same second
      as the one sent is not lost, and the run that was sent is not sent again (the same ticks are not later than themselves).
    #>
    param([AllowNull()][object]$Value)
    $u = ConvertTo-PimUplinkUtc $Value
    if ($null -eq $u) { return '' }
    return $u.ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", [Globalization.CultureInfo]::InvariantCulture)
}

function Test-PimUplinkRunAfterMark {
    <#
      PURE. Review 3.1.103 D7: did a run that finished at -FinishedUtc finish AFTER its job's watermark? -FullMark (full precision,
      when stored) compares at full ticks; else -WholeMark compares at whole seconds (the marks stored before the full mark existed,
      MAILS-TRUE-1 "the repeat"). No mark at all = after.
    #>
    param([AllowNull()][object]$FinishedUtc, [AllowNull()][object]$WholeMark, [AllowNull()][object]$FullMark)
    $fin = ConvertTo-PimUplinkUtc $FinishedUtc
    if ($null -eq $fin) { return $false }
    $full = $null; if ($null -ne $FullMark -and "$FullMark".Trim()) { $full = ConvertTo-PimUplinkUtc $FullMark }
    if ($full) { return ($fin.Ticks -gt $full.Ticks) }
    $whole = Get-PimUplinkSecondUtc $WholeMark
    if ($whole) { return ((Get-PimUplinkSecondUtc $fin) -gt $whole) }
    return $true
}

function Get-PimUplinkRunPlan {
    <#
      PURE. From the job run history (any order) and the watermarks, ALL run reports due, failures first, then oldest first:
      @{ reports = @( @{ job; outcome; durationMs; errorText; finishedUtc; runCount } ); watermarkUtc = <newest finishedUtc seen> }
      A run counts when it FINISHED after its job's own watermark (-SinceByJob['pim-<type>']), else after -SinceUtc.
      ONE WATERMARK PER JOB, not one for all: a cycle may send only some reports (the rate limit), and a single watermark
      would then skip the jobs that were not sent. The 'uplink' job itself is left out (it would report itself forever).
    #>
    param([object[]]$Runs = @(), [AllowNull()][object]$SinceUtc, [hashtable]$SinceByJob = @{},
          # RUN-MONITOR-STALE-1 (framework, Invardia LIVE 2026-11-15): never a run that ended before this (the cycle passes now - 24 h);
          # a full backlog drain waits for Invardia's confirmed suppression of old replayed runs
          [AllowNull()][object]$NotBeforeUtc = $null,
          # review 3.1.103 D7: the full-precision watermark per job (jobMarksFull); where it is there, it decides at full ticks
          [hashtable]$SinceByJobFull = @{})
    $since = $null; try { if ($SinceUtc) { $since = ConvertTo-PimUplinkUtc $SinceUtc } } catch { $since = $null }
    $sinceSec = Get-PimUplinkSecondUtc $since   # MAILS-TRUE-1 "the repeat": watermarks compare at whole seconds
    $notBefore = $null; try { if ($NotBeforeUtc) { $notBefore = ([datetime]$NotBeforeUtc).ToUniversalTime() } } catch { $notBefore = $null }
    $byJob = [ordered]@{}
    $newest = $since
    # PIM 100.143 RUN-NO-RESULT: a run whose execution ended without its record (closed 'interrupted', cause 'unrecorded') is
    # a WARNING with that class -- never "failed, unclassified". TWO in a row of the same job (by name, the run before it of
    # that job, any watermark) are FAILED with that class: the rule the Jobs view applies (Get-PimJobsStatus).
    $isNoResult = { param($x) "$($x.status)".Trim().ToLowerInvariant() -eq 'interrupted' -and $x.PSObject.Properties['interruptedCause'] -and "$($x.interruptedCause)".Trim().ToLowerInvariant() -eq 'unrecorded' }
    $isForce = { param($x) "$($x.status)".Trim().ToLowerInvariant() -eq 'interrupted' -and $x.PSObject.Properties['interruptedCause'] -and "$($x.interruptedCause)".Trim().ToLowerInvariant() -eq 'force-cancelled' }
    $noResultTwice = @{}
    $byName = @{}
    foreach ($x in @($Runs | Where-Object { $_ -and "$($_.finishedUtc)".Trim() -and "$($_.status)".Trim().ToLowerInvariant() -notin @('running', 'skipped', 'unimplemented', 'outofscope', 'disabled', '') })) {
        $nm = "$($x.name)"; if (-not $byName.ContainsKey($nm)) { $byName[$nm] = New-Object System.Collections.Generic.List[object] }; $byName[$nm].Add($x)
    }
    foreach ($nm in @($byName.Keys)) {
        $seq = @($byName[$nm] | Sort-Object { Get-PimTimeSortKey $_.startedUtc })
        for ($k = 1; $k -lt $seq.Count; $k++) { if ((& $isNoResult $seq[$k]) -and (& $isNoResult $seq[$k - 1])) { $noResultTwice["$($seq[$k].runId)"] = $true } }
    }
    foreach ($r in @($Runs | Where-Object { $_ })) {
        # MAILS-TRUE-1 "the repeat" (3.1.103): the finish time through ConvertTo-PimUplinkUtc (a [datetime] from ConvertFrom-Json
        # is taken as it is, never printed and parsed back), and the watermark compare at WHOLE seconds on both sides.
        $fin = $null; try { $fin = ConvertTo-PimUplinkUtc $r.finishedUtc } catch { $fin = $null }
        if (-not $fin) { continue }
        $job = Get-PimUplinkJobId -Run $r
        if (-not $job -or $job -eq 'pim-uplink') { continue }
        $js = $sinceSec
        if ($SinceByJob -and $SinceByJob.ContainsKey($job)) { $jm = Get-PimUplinkSecondUtc $SinceByJob[$job]; if ($jm) { $js = $jm } }
        $jf = $null; if ($SinceByJobFull -and $SinceByJobFull.ContainsKey($job)) { $jf = $SinceByJobFull[$job] }
        # review 3.1.103 D7: the full-precision mark (when stored) at full ticks, else the whole-second one
        if (($js -or $jf) -and -not (Test-PimUplinkRunAfterMark -FinishedUtc $fin -WholeMark $js -FullMark $jf)) { continue }
        if ($notBefore -and $fin -lt $notBefore) { continue }   # RUN-MONITOR-STALE-1: older than 24 h = history, never sent
        $out = Get-PimUplinkRunOutcome -Run $r
        if (-not $out) { continue }
        if ("$($r.runId)".Trim() -and $noResultTwice.ContainsKey("$($r.runId)")) { $out = 'failed' }   # 100.143: the second in a row
        if (-not $newest -or $fin -gt $newest) { $newest = $fin }
        if (-not $byJob.Contains($job)) { $byJob[$job] = @{ job = $job; latest = $r; latestFin = $fin; failed = $null; held = $false; throttled = $null; noResult = $null; forceCancelled = $null; count = 0 } }
        $e = $byJob[$job]; $e.count++
        if ($fin -gt $e.latestFin) { $e.latest = $r; $e.latestFin = $fin }
        if ($out -eq 'failed' -and (-not $e.failed -or $fin -gt (ConvertTo-PimUplinkUtc $e.failed.finishedUtc))) { $e.failed = $r }
        if ($out -eq 'warning') {
            $e.held = $true
            # PIM 100.99: WHICH kind of warning (for Outcome / ActionBy) -- the one that needs a person wins, then the newest.
            $stx = "$($r.status)".Trim().ToLowerInvariant()
            $wk = 'held'; $rank = 4
            if ($stx -eq 'warning') { $wk = 'warning'; $rank = 3 } elseif ($stx -eq 'throttled') { $wk = 'throttled'; $rank = 2 } elseif ($stx -eq 'interrupted') { $wk = 'interrupted'; $rank = 1 }
            if (-not $e.ContainsKey('kindRank') -or $rank -gt [int]$e.kindRank -or ($rank -eq [int]$e.kindRank -and $fin -gt $e.kindFin)) { $e.kind = $wk; $e.kindRank = $rank; $e.kindRun = $r; $e.kindFin = $fin }
        }
        if ("$($r.status)".Trim().ToLowerInvariant() -eq 'throttled' -and (-not $e.throttled -or $fin -gt (ConvertTo-PimUplinkUtc $e.throttled.finishedUtc))) { $e.throttled = $r }
        if ($out -eq 'warning' -and (& $isNoResult $r) -and (-not $e.noResult -or $fin -gt (ConvertTo-PimUplinkUtc $e.noResult.finishedUtc))) { $e.noResult = $r }
        if ($out -eq 'warning' -and (& $isForce $r) -and (-not $e.forceCancelled -or $fin -gt (ConvertTo-PimUplinkUtc $e.forceCancelled.finishedUtc))) { $e.forceCancelled = $r }
    }
    $reports = New-Object System.Collections.Generic.List[object]
    # Failures first (they matter most when the rate limit leaves some for the next cycle), then the oldest first.
    $order = @($byJob.Keys | Sort-Object @{ Expression = { if ($byJob[$_].failed) { 0 } else { 1 } } }, @{ Expression = { $byJob[$_].latestFin } }, @{ Expression = { $_ } })
    foreach ($k in $order) {
        $e = $byJob[$k]
        $outcome = if ($e.failed) { 'failed' } elseif ($e.held) { 'warning' } else { 'ok' }
        # A failure is reported WITH the failing run's text, even when a later run of the same job succeeded.
        $src = if ($e.failed) { $e.failed } else { $e.latest }
        $dur = $null; if ($src.PSObject.Properties['durationMs']) { $dur = $src.durationMs }
        $txt = if ($outcome -eq 'failed') { "$($src.detail)" } else { '' }
        # §100.45: a warning because Microsoft throttled the job carries ErrorClass THROTTLED (and the throttled run's text).
        # PIM 100.143: a warning because a run's record was lost carries ErrorClass RUN-NO-RESULT (throttling, if any, wins);
        # a failure that IS the second RUN-NO-RESULT in a row carries it too (never left to the text classifier).
        # THROTTLE-TRUE-WORDS-1 (3.1.97): ErrorClass stays THROTTLED for both kinds (framework 12.18, Telemetry: the one class of
        # this status); causeClass = what it really was, for the catalogue code and Reports[] (their customer sentence must be true)
        $cls = ''; $trueCls = ''
        if ($outcome -eq 'warning' -and $e.throttled) {
            $cls = 'THROTTLED'; $txt = "$($e.throttled.detail)"
            if ($e.throttled.PSObject.Properties['transientKind'] -and "$($e.throttled.transientKind)" -eq 'service') { $trueCls = 'SERVICE-ERROR' }
        }
        elseif ($outcome -eq 'warning' -and $e.noResult) { $cls = 'RUN-NO-RESULT'; $txt = "$($e.noResult.detail)" }
        # UPLINK-CAUSES: a warning whose kind is a force-cancelled interruption -> ErrorClass force-cancelled
        elseif ($outcome -eq 'warning' -and $e.forceCancelled -and $e.ContainsKey('kind') -and "$($e.kind)" -eq 'interrupted') { $cls = 'FORCE-CANCELLED'; $txt = "$($e.forceCancelled.detail)" }
        if ($outcome -eq 'failed' -and (& $isNoResult $src)) { $cls = 'RUN-NO-RESULT' }
        # PIM 100.99 (additive; the keys above are unchanged): kind = failed | held | warning | throttled | interrupted | '',
        # noteText = what that run said (a held run's detail, a declared warning's summary), warningKind, updateAction.
        $kind = ''; $note = ''; $wkind = ''
        if ($outcome -eq 'failed') { $kind = 'failed'; $note = $txt }
        elseif ($outcome -eq 'warning' -and $e.ContainsKey('kind')) {
            $kind = "$($e.kind)"; $kr = $e.kindRun
            if ($kind -eq 'warning') {
                if ($kr.PSObject.Properties['warningKind']) { $wkind = "$($kr.warningKind)" }
                if ($kr.PSObject.Properties['warningSummary'] -and "$($kr.warningSummary)".Trim()) { $note = "$($kr.warningSummary)" } else { $note = "$($kr.detail)" }
            } elseif ($kind -in @('held', 'throttled')) { $note = "$($kr.detail)" }
        }
        # MAILS-TRUE-1 / TELEMETRY-LIVE-1219 point 1 (3.1.103): EVERY warning carries a class, so it carries a code too (the 162
        # snapshot warnings went out with neither, and Invardia skipped them as 'no-class'). A held run keeps its hold classes.
        if ($outcome -eq 'warning' -and -not $cls -and $kind -in @('warning', 'interrupted')) { $cls = Get-PimUplinkWarningClass -Run $e.kindRun -Kind $kind -NoteText $note }
        $ua = ''; if ($src.PSObject.Properties['updateAction']) { $ua = "$($src.updateAction)" }
        # 2.4.646 (Invardia StepsOk): the providers of the reported run that ran clean, and -- on a FAILED report only -- the
        # first that failed (Invardia keys a step ticket on Job + FailedStep + ErrorClass and resolves it on an ok run whose
        # StepsOk names it). Absent on runs recorded before 2.4.646 and on non-engine jobs: nothing is sent then.
        $sok = @(); if ($src.PSObject.Properties['stepsOk']) { $sok = @(@($src.stepsOk) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim() }) }
        $fst = ''; if ($outcome -eq 'failed' -and $src.PSObject.Properties['failedSteps']) { $fst = "$(@(@($src.failedSteps) | Where-Object { "$_".Trim() })[0])".Trim() }
        # RUN-MONITOR-STALE-1: EndedUtc = the reported run's OWN end (the failing run's for a failure), never the send time
        $endedUtc = $e.latestFin.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"); try { $srcEnd = ConvertTo-PimUplinkUtc $src.finishedUtc; if ($srcEnd) { $endedUtc = $srcEnd.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) } } catch { }
        $rpt = @{ job = $e.job; outcome = $outcome; durationMs = $dur; errorText = $txt; errorClass = $cls; finishedUtc = $e.latestFin.ToString('o'); endedUtc = $endedUtc; runCount = $e.count
                  kind = $kind; noteText = $note; warningKind = $wkind; updateAction = $ua; stepsOk = $sok; failedStep = $fst }
        if ($trueCls) { $rpt['causeClass'] = $trueCls }
        # MAILS-TRUE-1 "the repeat": the reported run's OWN id (Invardia RunId, RUN_ID_PATTERN) where the run names one for it
        # (the updater's run record), so Invardia can drop a repeat of the same run
        if ($src.PSObject.Properties['reportRunId'] -and "$($src.reportRunId)".Trim() -match '^[A-Za-z0-9._:-]{1,80}$') { $rpt['runId'] = "$($src.reportRunId)".Trim() }
        # BUILD-TRANSIENT-1: the failing run's TRANSIENT-RETRY-1 statement (the updater's run only), with the failure it explains
        if ($outcome -eq 'failed' -and $src.PSObject.Properties['retry'] -and $null -ne $src.retry) { $rpt['retry'] = $src.retry }
        # TRANSIENT-RETRY-1 (3.1.103): a RETRIED try is a warning that carries its Retry statement (only the last try is failed)
        elseif ($outcome -eq 'warning' -and $kind -eq 'warning' -and $e.kindRun -and $e.kindRun.PSObject.Properties['retry'] -and $null -ne $e.kindRun.retry) { $rpt['retry'] = $e.kindRun.retry }
        [void]$reports.Add($rpt)
    }
    $wm = $null; if ($newest) { $wm = ([datetime]$newest).ToString('o') }
    $arr = $reports.ToArray()
    return @{ reports = $arr; watermarkUtc = $wm }
}

function Select-PimStallReportsDue {
    <#
      PURE. STALL-1: the stall run reports to send now (pim.Settings 'UplinkStallReports', registered by the tick's check):
      not sent yet, registered in the last 48 h, a known trigger and a pim-<...> job id; oldest first.
    #>
    param([AllowNull()][object]$State, [datetime]$NowUtc = [datetime]::UtcNow)
    $st = $State
    if ($st -is [string]) { $st = $(if ("$st".Trim()) { try { $st | ConvertFrom-Json } catch { $null } } else { $null }) }
    if ($null -eq $st) { return @() }
    $vals = if ($st -is [System.Collections.IDictionary]) { @($st.Values) } else { @($st.PSObject.Properties | ForEach-Object { $_.Value }) }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($e in $vals) {
        if ($null -eq $e) { continue }
        if ("$(Get-PimUplinkField $e 'sentUtc')".Trim()) { continue }
        if ("$(Get-PimUplinkField $e 'trigger')" -notin @('no-progress', 'over-2x-usual', 'source-stale')) { continue }   # source-stale: TRUST-1 point 8 (Register-PimTrustStaleReport)
        if ("$(Get-PimUplinkField $e 'job')" -notmatch '^pim-[a-z0-9-]{1,56}$') { continue }
        $at = ConvertTo-PimUplinkUtc (Get-PimUplinkField $e 'registeredUtc')
        # TRUST-1 round 4 item 13: a source-stale fix request is sent whenever it gets its turn -- it never expires unsent
        if (-not $at -or ("$(Get-PimUplinkField $e 'trigger')" -ne 'source-stale' -and ($NowUtc.ToUniversalTime() - $at).TotalHours -gt 48)) { continue }
        $out.Add($e)
    }
    return @($out.ToArray() | Sort-Object { Get-PimTimeSortKey (Get-PimUplinkField $_ 'registeredUtc') })
}

function Test-PimStallReportNamesCause {
    <#
      PURE. Does a register-once report carry its cause as ONE Reports[] item (framework 8.16)? Invardia opens a fix request from such an
      item, also on a warning. Yes: a stalled run (both triggers); the updater's finding that a database protection must be put
      back; that check not read in three update runs in a row; a step of the database's upkeep not done in three in a row. Every other finding of the updater on this channel: no.
    #>
    param([AllowNull()][object]$Entry)
    $trig = "$(Get-PimUplinkField $Entry 'trigger')"
    if ($trig -in @('no-progress', 'over-2x-usual')) { return $true }
    if ($trig -ne 'source-stale') { return $false }
    $cls = "$(Get-PimUplinkField $Entry 'errorClass')".ToLowerInvariant()
    return ($cls -in @('update-access-refusal-missing', 'update-database-step-pending') -or ($cls -eq 'update-access-refusal-unread' -and "$(Get-PimUplinkField $Entry 'step')" -eq 'access-refusal.unread-3'))
}

function New-PimStallRunReportRecord {
    <#
      PURE. STALL-1: one stall entry -> a Kind 'run' record (New-AitUplinkReport, -Common = the cycle's Mode / Product /
      Version / Ring / InstallId / TenantId / Now): Job the entry's pim-<type>, Outcome warning, ErrorClass run-stalled,
      FailedStep the engine scope's StepsOk id (the name the job's next OK run lists, so Invardia's runOkProves resolves
      it; none when no scope is known), Counts { stalledMinutes }, and ErrorText one line with the
      job, the trigger and the minutes -- nothing a customer typed (the job is a shipped name or pim-<type>).
    #>
    param([Parameter(Mandatory)][object]$Entry, [Parameter(Mandatory)][hashtable]$Common)
    $job = "$(Get-PimUplinkField $Entry 'job')"; $jn = "$(Get-PimUplinkField $Entry 'jobName')"; $step = "$(Get-PimUplinkField $Entry 'step')"
    $trig = "$(Get-PimUplinkField $Entry 'trigger')"; $min = 0; [void][int]::TryParse("$(Get-PimUplinkField $Entry 'minutes')", [ref]$min)
    if ($trig -notin @('no-progress', 'over-2x-usual', 'source-stale') -or $job -notmatch '^pim-[a-z0-9-]{1,56}$') { return $null }
    # TRUST-1 point 8: a part not read for a week -> ONE run report with its stable code (lower case) and the part as FailedStep
    if ($trig -eq 'source-stale') {
        $cls = "$(Get-PimUplinkField $Entry 'errorClass')".ToLowerInvariant(); if ($cls -notmatch '^[a-z0-9-]{1,40}$') { return $null }
        if ($step -notmatch '^[a-z0-9][a-z0-9.-]{0,59}$') { return $null }
        $stxt = "source not read for more than a week (TRUST-1 point 8): job $job, part $step (not read since $(Get-PimUplinkField $Entry 'sinceUtc')). Its last findings stay listed with their date; nothing was resolved."
        # SUP-2026-00743 (support fix 0b0ee693): a REFUSED approved right is not a week-stale source -- it is registered with
        # no since-date, so the generic sentence above read "(not read since )". Own words, the right named per part.
        if ($cls -eq 'coverage-right-missing') {
            $right = switch -Regex ($step) { '^power-?bi$' { 'the Entra role Fabric Administrator plus the Fabric admin API settings (Initialize-PimWorkloadPrereqs.ps1 -Workload PowerBI -GrantFabricAdministrator)' } '^azure$' { 'Reader at the subscriptions / tenant root' } default { 'the right its approved rights list names for this part' } }
            $stxt = "coverage right missing (pim-src-0104): job $job, part $step -- the source answered 401 / 403 on a part never read before while its feature is on; it needs $right. The right is on PIM's approved list and is granted on the customer side. That part is not read; its findings are not shown; nothing was changed."
        }
        # WEB-TRIM-1 (PIM 102): the same register-once channel carries a right of the internet-facing web identity
        # that the updater found outside its approved set and may not remove itself (engine\_shared\PIM-WebIdentityTrim.ps1)
        if ($cls -eq 'web-identity-excess') { $stxt = "the internet-facing web identity holds a right outside its approved set that the updater may not remove: job $job, item $step. Remove it through the Support app; the update run lists it." }
        if ($cls -eq 'sql-support-owner') { $stxt = "the Support app's database user holds db_owner that no open session and no active ticket explains: job $job, item $step. The updater may not change db_owner membership; the database job removes it once both proofs hold (SECAUDIT-1a 4a)." }
        # SECAUDIT-1a 4a (PIM 104.8): the database job's removal of the Support app's legacy standing db_owner
        if ($cls -eq 'sql-support-owner-removed') { $stxt = "legacy standing db_owner removed and a JIT add + take-back proved (SECAUDIT-1a 4a), read back: job $job, item $step. The Support app's read-only user stays; db_owner comes only through the access of an open support session or an active ticket." }
        if ($cls -eq 'sql-support-owner-proof') { $stxt = "the Support app's legacy standing db_owner stays (SECAUDIT-1a 4a): job $job, item $step (p1 = the read-only user is not in pim_support_read, module = time-limited support access is not set up, consent = the recorded support consent is not setup, so the signed grant cannot prove an add + take-back)." }
        if ($cls -eq 'sql-support-owner-failed') { $stxt = "the removal of the Support app's legacy standing db_owner did not complete (SECAUDIT-1a 4a): job $job, item $step. Nothing else was changed; the update run lists why." }
        # ROLL-HUNG-1 (3.1.60): the updater's quiesce found a run hung by the exact rule (Register-PimRollHungReport)
        if ($cls -eq 'update-run-hung-stopped') { $stxt = "pipeline stuck: a job run sat Running more than 10x its usual length and at least 120 min with no log line since it started; the updater stopped that one run, read back Stopped and rolled: job $job, item $step (started $(Get-PimUplinkField $Entry 'sinceUtc')). Find out why the run hung." }
        if ($cls -eq 'update-run-hung-stop-failed') { $stxt = "pipeline stuck: a job run is hung (more than 10x its usual length, at least 120 min, no log line since it started) and the updater could NOT stop it; the roll stays held: job $job, item $step (started $(Get-PimUplinkField $Entry 'sinceUtc')). Stop it through the Support app and check the updater's rights." }
        # STUCK-RUN-TELEMETRY-1 (3.1.74): the updater's 15-minute run stopped a run the platform never started
        # NEVER-STARTED-RESTART-1 (SUP-2026-01221): the item's last part says what the self-heal did after the stop
        if ($cls -eq 'update-run-never-started') { $nsDid = $(if ($step -match '\.restarted$') { 'stopped that one run, read back Stopped and started the job once again (self-heal: once per run, at most 2 an hour per job)' } elseif ($step -match '\.restart-notstarted$') { "stopped that one run and read back Stopped; it was itself the updater's one restart of an earlier never-started run, so it was NOT started again (left to the platform)" } else { 'stopped that one run and read back Stopped' }); $stxt = "pipeline stuck: a job run sat Running at least 10 min that the platform never started (scheduled onto a node, no container created or started -- a pulled image alone is not a start -- and no log line); the updater ${nsDid}: job $job, item $step (started $(Get-PimUplinkField $Entry 'sinceUtc')). A platform fault, not PIM code -- watch for a repeat on this install." }
        # DEPLOY-3 (3.1.93, Invardia 2026-12-14): the updater could not move itself to the new version (Register-PimTrustStaleReport)
        if ($cls -eq 'update-self-stamp-deferred') { $stxt = "the updater could not move itself to the new version: job $job, item $step (run started $(Get-PimUplinkField $Entry 'sinceUtc')). The update itself completed and the install is healthy; the update job keeps its previous image and tries again on its next run. Two runs in a row = check the job's write rights / a provisioning lock." }
        # DATA-PIM-011 (3.1.109): the update job's settings copy, and a mail that was not sent (Register-PimTrustStaleReport)
        if ($cls -eq 'update-settings-copy-failed') { $stxt = "the updater could not copy its own settings (hold, window, nightly time and days) to the database: job $job, item $step (day $(Get-PimUplinkField $Entry 'sinceUtc')). The update is not affected -- the update job's own values decide; it tries again on its next run and the update run lists why. At most one report a day." }
        # ACCESS-COPY-WARN-REPORT-1 (3.1.109): the copy of who may use PIM Manager (Register-PimAccessCopyReport)
        if ($cls -eq 'update-access-copy-failed') { $stxt = "the updater could not complete the copy of who may use PIM Manager into the access table: job $job, item $step (day $(Get-PimUplinkField $Entry 'sinceUtc')$(if ($step -match 'over-a-day') { '; not completed for more than a day' })). It tries again on every run; before the first complete copy the new version waits. The update run lists why. At most one report a day." }
        # ACCESS-ROLL-STUCK-1 (3.1.109): the refusal of direct writes to the access table (Register-PimAccessRefusalReport)
        if ($cls -eq 'update-access-refusal-missing') { $stxt = "security finding: the refusal of direct writes to the access table (who may use PIM Manager) is NOT in force: job $job, item $step (day $(Get-PimUplinkField $Entry 'sinceUtc')). The update itself is not held by it. The updater starts the database job, which sets the refusal again (three starts per release at once, then one a day), and every later run checks again. No customer action; still reported the next day = run the database job through the Support app. At most one report a day." }
        if ($cls -eq 'update-database-step-pending') { $stxt = "security finding: PIM's database schemas do not all belong to dbo, seen in at least three update runs in a row: job $job, item $step (day $(Get-PimUplinkField $Entry 'sinceUtc')). Their owner can take the refusal of direct writes to the access table (who may use PIM Manager) back. The update itself is not held by it. The database job hands them over and says why it did not (its log, and pim.Settings 'DatabaseSchemaOwner': state, detail, unknown, stops); three starts per release at once, then one a day. No customer action. At most one report a day." }
        if ($cls -eq 'update-database-step-pending' -and $step -match 'database-check') { $stxt = "security finding: the protection of PIM's own tables in the database is or was not as PIM made it (a protecting trigger missing or switched off, a procedure, view or trigger with a text PIM never shipped, or a table whose history is off): job $job, item $step (day $(Get-PimUplinkField $Entry 'sinceUtc')). pim.Settings 'DatabaseCheck' names each one: 'problems' = now, 'found' = with the time, also what was put right since. Find out who changed it. The update itself is not held by it. At most one report a day." }
        # DATABASE-LOOK-1: counts only (Register-PimAccessRefusalReport -Answer look); the names are on the customer's own page
        if ($cls -eq 'update-database-step-pending' -and $step -match '^database-look\.') {
            $lk = if ($step -match '\.m(\d+)\.r(\d+)\.d(\d+)\.t(\d+)\.s(\d+)\.n(\d+)\.p(\d+)$') { "found something PIM did not make: $($matches[1]) member(s) of the strong roles, $($matches[2]) right(s) on the signed procedures, $($matches[3]) trigger(s) on the database, $($matches[4]) trigger(s) on PIM's tables, $($matches[5]) signed procedure(s), $($matches[6]) numbered procedure(s), $($matches[7]) thing(s) in the schema of the signed procedures" } else { 'could not see everything in the database' }
            # only members and rights: nothing waited for them (Invoke-PimSqlAccessLook, goOn)
            $lkNext = if ($step -match '\.d0\.t0\.s0\.n0\.p0$') { "Everything went on, and nothing was taken away. The customer's Health page names each one." } else { "The steps that make users, give rights and sign wait$(if ($step -notmatch '\.d0\.t0\.') { ', and those that write data' }); the rest goes on. The customer's Health page says what it is and what to do; support helps to find out whose it is." }
            $stxt = "the database job ${lk}: job $job, item $step (day $(Get-PimUplinkField $Entry 'sinceUtc')). $lkNext At most one report a day."
        }
        if ($cls -eq 'update-access-refusal-unread') { $stxt = "the updater could not read whether direct writes to the access table (who may use PIM Manager) are refused: job $job, item $step (day $(Get-PimUplinkField $Entry 'sinceUtc')$(if ($step -eq 'access-refusal.unread-3') { '; not read in at least three update runs in a row' })). This does not say they are allowed. The update itself is not held by it; every later run checks again and the update run says why. At most one report a day." }
        if ($cls -eq 'mail-settings-unread') { $stxt = "a mail was NOT sent because the mail settings could not be read from the database: item $step (the mail's type; day $(Get-PimUplinkField $Entry 'sinceUtc')). Mail goes on when the settings can be read again; this mail is not sent again by itself. Check if the customer missed something. At most one report per mail type and day." }
        return (Add-PimUplinkRunReportCode -Record (New-AitUplinkReport -Kind run @Common -Job $job -Outcome 'warning' -ErrorClass $cls -ErrorText $stxt -FailedStep $step) -ErrorClass $cls)
    }
    if ($jn -notmatch '^[a-z0-9-]{1,60}$') { $jn = $job }
    # the engine scope's StepsOk id (ConvertTo-PimRunStepId shape) or none -- set by New-PimStallReportEntry, never an area
    if ($step -notmatch '^[a-z0-9][a-z0-9.-]{0,59}$') { $step = '' }
    $what = if ($trig -eq 'no-progress') { "$min min without progress" } else { "running $min min, more than twice its usual length" }
    $txt = "run stalled ($trig): job $jn$(if ($step) { ", step $step" }), $what. The run keeps going; nothing was stopped."
    return (Add-PimUplinkRunReportCode -Record (New-AitUplinkReport -Kind run @Common -Job $job -Outcome 'warning' -ErrorClass 'run-stalled' -ErrorText $txt -FailedStep $step -Counts @{ stalledMinutes = $min }) -ErrorClass 'run-stalled')
}

function Add-PimUplinkEndedUtc {
    <#
      PURE. RUN-MONITOR-STALE-1 (framework: "sent on EVERY run record"): EndedUtc (ISO 8601 Z, to the second) on a Kind 'run' record.
      A BASE field: it does not follow the additive switch or its 24 h hold (Invardia takes it leniently since 2026-11-15). -EndedUtc =
      the run's OWN end; a time that cannot be read = the key is left out, never the send time. The record is returned.
    #>
    param([AllowNull()][object]$Record, [AllowNull()][object]$EndedUtc)
    if ($null -eq $Record) { return $null }
    $at = ConvertTo-PimUplinkUtc $EndedUtc
    if ($null -ne $at) { $Record | Add-Member -NotePropertyName 'EndedUtc' -NotePropertyValue $at.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) -Force }
    return $Record
}

function Get-PimStallReportEndedUtc {
    <#
      PURE. RUN-MONITOR-STALE-1 for a register-once run report (UplinkStallReports). A stalled run has not ended: its EndedUtc is when
      the stall was FOUND (registeredUtc), so a report drained late never reads as a new incident. A 'source-stale' report
      (TRUST-1 point 8 and the updater's own findings) describes a state that stays until somebody fixes it and never
      expires unsent: -NowUtc, what Invardia reads from the record today -- with the old date it would be stored without a
      ticket and the fix request lost. registeredUtc not readable = $null (the key is left out).
    #>
    param([Parameter(Mandatory)][object]$Entry, [datetime]$NowUtc = [datetime]::UtcNow)
    if ("$(Get-PimUplinkField $Entry 'trigger')" -eq 'source-stale') { return $NowUtc.ToUniversalTime() }
    return (ConvertTo-PimUplinkUtc (Get-PimUplinkField $Entry 'registeredUtc'))
}

function Add-PimUplinkRunReportCode {
    <#
      PURE. RUN-REPORT-CATALOGUE-CODE-1 (3.1.93, Invardia run monitor task 3d3cf7e0): a register-once run report (stall,
      trust-stale, hung-stopped, hung-stop-failed, never-started, self-stamp, web-identity / SQL support-owner) carries Code =
      the catalogue code of its class (Get-PimFailureCodeInfo -- an unknown class gets UNCLASSIFIED's, never none), beside the
      unchanged ErrorClass. The record is returned ($null stays $null); without the catalogue loaded it goes without Code.
    #>
    param([AllowNull()][object]$Record, [string]$ErrorClass = '')
    if ($null -eq $Record) { return $null }
    if ((Get-Command Get-PimFailureCodeInfo -ErrorAction SilentlyContinue) -and "$ErrorClass".Trim()) {
        $code = "$((Get-PimFailureCodeInfo -Class "$ErrorClass".Trim()).code)"
        if ($code -match '^pim-[a-z]+-[0-9]{4}$') { $Record | Add-Member -NotePropertyName 'Detail' -NotePropertyValue ([ordered]@{ Code = $code }) -Force }   # Invardia 2026-12-14: Detail.Code (runtickets.ts reads r.detail?.Code)
    }
    return $Record
}

function Save-PimStallReportMarks {
    <# STALL-1: sentUtc on each -Ids entry, on a FRESH read (a stall registered during the cycle is kept). '' or the reason. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$GetSetting, [Parameter(Mandatory)][scriptblock]$SetSetting, [string[]]$Ids = @(), [datetime]$SentUtc = [datetime]::UtcNow)
    try {
        if (-not @($Ids).Count) { return '' }
        $st = & $GetSetting 'UplinkStallReports'
        if ($st -is [string]) { $st = $(if ("$st".Trim()) { $st | ConvertFrom-Json } else { $null }) }
        if ($null -eq $st) { return '' }
        $map = [ordered]@{}
        $keys = if ($st -is [System.Collections.IDictionary]) { @($st.Keys) } else { @($st.PSObject.Properties | ForEach-Object { $_.Name }) }
        foreach ($k in $keys) {
            $v = if ($st -is [System.Collections.IDictionary]) { $st[$k] } else { $st.$k }
            if (@($Ids) -contains "$k" -and $null -ne $v) {
                $c = [ordered]@{}; if ($v -is [System.Collections.IDictionary]) { foreach ($x in $v.Keys) { $c["$x"] = $v[$x] } } else { foreach ($p in $v.PSObject.Properties) { $c[$p.Name] = $p.Value } }
                $c['sentUtc'] = $SentUtc.ToUniversalTime().ToString('o'); $v = [pscustomobject]$c
            }
            $map["$k"] = $v
        }
        & $SetSetting 'UplinkStallReports' ([pscustomobject]$map)
        return ''
    } catch { return "stall report marks not saved: $($_.Exception.Message)" }
}

function Test-PimUplinkBacklogOn {
    <#
      PURE. UPLINK-ROUNDS-84: the UplinkBacklog heartbeat field's own switch, PIM_UPLINK_UPLINKBACKLOG. ON by default (Invardia
      confirmed the field deployed, 2026-11-05, shape { pending; oldestUtc; checkedUtc }): unset / empty / anything else = on;
      only 0 / false / off / no switches it off (the structured fields' rule).
    #>
    param([AllowNull()][string]$Value)
    return -not [bool]("$Value".Trim() -match '^(?i)(0|false|off|no)$')
}

function Get-PimUplinkBacklog {
    <#
      PURE. UPLINK-ROUNDS-84 / framework 8.4: UplinkBacklog { pending; oldestUtc; checkedUtc } for the heartbeat.
        pending   = the reportable runs that had FINISHED before the PREVIOUS cycle started (-PreviousCycleUtc) and are still
                    unsent now, i.e. still beyond their job's watermark (-SinceByJob['pim-<type>'], else the floor -SinceUtc)
                    -- what the previous cycle should have sent and did not. Counted in RUNS (one report folds a job's runs).
        oldestUtc = finishedUtc of the oldest of them; $null when pending is 0.
        checkedUtc = -NowUtc.
      The same filter as Get-PimUplinkRunPlan: not reportable (skipped / running / cancelled ...) and the uplink job itself
      never count. No previous cycle (the first one) = 0 / null: nothing was due yet.
    #>
    param([object[]]$Runs = @(), [AllowNull()][object]$SinceUtc, [hashtable]$SinceByJob = @{}, [AllowNull()][object]$PreviousCycleUtc, [datetime]$NowUtc = [datetime]::UtcNow,
          [hashtable]$SinceByJobFull = @{})   # review 3.1.103 D7: the full-precision marks (jobMarksFull), as Get-PimUplinkRunPlan
    $since = ConvertTo-PimUplinkUtc $SinceUtc
    $prev = $null; try { if ($PreviousCycleUtc -is [datetime]) { $prev = ([datetime]$PreviousCycleUtc).ToUniversalTime() } elseif ("$PreviousCycleUtc".Trim()) { $prev = ([datetime]"$PreviousCycleUtc").ToUniversalTime() } } catch { $prev = $null }
    $n = 0; $oldest = $null
    if ($prev) {
        foreach ($r in @($Runs | Where-Object { $_ })) {
            $fin = $null; try { $fin = ConvertTo-PimUplinkUtc $r.finishedUtc } catch { $fin = $null }
            if (-not $fin -or $fin -ge $prev) { continue }
            $job = Get-PimUplinkJobId -Run $r
            if (-not $job -or $job -eq 'pim-uplink') { continue }
            # MAILS-TRUE-1 "the repeat": the same whole-second compare as Get-PimUplinkRunPlan (else a sent run stays pending)
            $js = Get-PimUplinkSecondUtc $since
            if ($SinceByJob -and $SinceByJob.ContainsKey($job)) { $jm = Get-PimUplinkSecondUtc $SinceByJob[$job]; if ($jm) { $js = $jm } }
            $jf = $null; if ($SinceByJobFull -and $SinceByJobFull.ContainsKey($job)) { $jf = $SinceByJobFull[$job] }
            if (($js -or $jf) -and -not (Test-PimUplinkRunAfterMark -FinishedUtc $fin -WholeMark $js -FullMark $jf)) { continue }   # review 3.1.103 D7
            if (-not (Get-PimUplinkRunOutcome -Run $r)) { continue }
            $n++
            if (-not $oldest -or $fin -lt $oldest) { $oldest = $fin }
        }
    }
    return [pscustomobject][ordered]@{ pending = [int]$n; oldestUtc = $(if ($n -gt 0 -and $oldest) { $oldest.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") } else { $null }); checkedUtc = $NowUtc.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") }
}

# Owner 2026-10-12, relayed by Invardia (PIM 100.103: "telemetry must include this more frequent"; his choice in Invardia's
# wizard: heartbeat "Hourly") -- every HOUR (was every 4 h since 2026-10-10, 24 h before). Invardia allows 30 POSTs a minute
# per IP; one heartbeat an hour is far inside that. The job 'uplink' itself runs every 60 minutes from a 5-minute tick, so
# two runs are 60 minutes apart give or take a tick: the heartbeat is due from 50 minutes after the last one (a strict
# 60 would skip every other run and make it two-hourly).
$script:PimUplinkHeartbeatHours = 1
function Get-PimUplinkHeartbeatHours { <# PURE. The heartbeat interval in hours -- a literal (child-scope safe). #> return 1 }

function Get-PimUplinkDocsVersion {
    <#
      DOCS-FRESH (framework ALIGN-AUTO-ALL item 3): the version the shipped docs name as live -- engine/docs-version.txt (one
      line, moved with VERSION by the release step). Returns the version when the file holds a clean 3- or 4-part version,
      else '' (a missing / empty / malformed file = the heartbeat leaves docsVersion out). Never throws.
      -Path / -Text are test seams.
    #>
    param([string]$Path = '', [AllowNull()][string]$Text = $null)
    try {
        $t = $Text
        # a [string] parameter turns a $null default into '' -- so "-Text not given" is read from the BOUND parameters (runner proof)
        if (-not $PSBoundParameters.ContainsKey('Text')) {
            # the file next to THIS library's folder: engine/_shared/PIM-Uplink.ps1 -> engine/docs-version.txt. The defining file
            # of this function, not $PSScriptRoot (inside a function that is not reliably the library's folder -- runner proof)
            $lib = "$($MyInvocation.MyCommand.ScriptBlock.File)"; if (-not $lib) { $lib = "$((Get-Command Get-PimUplinkDocsVersion -ErrorAction SilentlyContinue).ScriptBlock.File)" }
            $p = if ("$Path".Trim()) { $Path } elseif ($lib) { Join-Path (Split-Path -Parent (Split-Path -Parent $lib)) 'docs-version.txt' } else { '' }
            if (-not $p) { return '' }
            if (-not (Test-Path -LiteralPath $p)) { return '' }
            $t = [IO.File]::ReadAllText($p)
        }
        $v = "$t".Trim()
        if ($v -match '^\d{1,4}\.\d{1,6}\.\d{1,6}(\.\d{1,6})?$') { return $v }
    } catch { }
    return ''
}
function Test-PimFrameworkReleaseText {
    <# PURE. FRAMEWORK-RELEASE-1 point 5: 'YYYY.MM.DD' or 'YYYY.MM.DD.N' (N 1..999), a real calendar day from 2020 on. #>
    param([AllowNull()][string]$Text)
    if ("$Text" -cnotmatch '^(\d{4}\.\d{2}\.\d{2})(\.[1-9]\d{0,2})?$') { return $false }
    $d = [datetime]::MinValue
    return [bool]([datetime]::TryParseExact($Matches[1], 'yyyy.MM.dd', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$d) -and $d.Year -ge 2020 -and $d.Year -le 2100)
}

function Get-PimFrameworkRelease {
    <# FRAMEWORK-RELEASE-1 point 5: the framework release this build is built to -- engine/framework-release.txt (one line, moved by hand in the
       commit that reads the newer rules; shipped in the image, named in the release commit and on the heartbeat). A missing or
       bad file = '' (the field is left out, never a guessed release). -Path: the test seam. Never throws. #>
    param([string]$Path = '')
    try {
        $p = $(if ("$Path".Trim()) { $Path } else { Join-Path (Split-Path -Parent $PSScriptRoot) 'framework-release.txt' })
        if (-not (Test-Path -LiteralPath $p)) { return '' }
        $v = [IO.File]::ReadAllText($p).Trim()
        if (Test-PimFrameworkReleaseText -Text $v) { return $v }
    } catch { }
    return ''
}

function Get-PimSharedComponentVersions {
    <# FRAMEWORK-RELEASE-1 (drift control D3): the shared components this build carries, { '<component>' = '<version>' } from the VERSION file of
       each folder under engine/_shared/vendor (Invardia's own ids: image-update, customer-trust, support-query). At most 10. A
       folder without a readable version is left out; none = $null. -Root: the test seam. Never throws. #>
    param([string]$Root = '')
    $o = [ordered]@{}
    try {
        $r = $(if ("$Root".Trim()) { $Root } else { Join-Path $PSScriptRoot 'vendor' })
        foreach ($d in @(Get-ChildItem -LiteralPath $r -Directory -ErrorAction Stop | Sort-Object Name)) {
            if ($o.Count -ge 10) { break }
            $f = Join-Path $d.FullName 'VERSION'; $n = "$($d.Name)"
            if ($n -cnotmatch '^[a-z][a-z0-9-]{1,49}$' -or -not (Test-Path -LiteralPath $f)) { continue }
            $v = "$(@([IO.File]::ReadAllLines($f))[0])".Trim()
            if ($v -cmatch '^[0-9A-Za-z][0-9A-Za-z.+-]{0,39}$') { $o[$n] = $v }
        }
    } catch { return $null }
    if (-not $o.Count) { return $null }
    return [pscustomobject]$o
}

function Get-PimUplinkHeartbeatDue {
    <#
      PURE. True when no heartbeat was sent in the last interval (less the tick's slack) -- or ever. The slack is 10 minutes,
      or a third of the interval when that is less: hourly = due from 50 minutes (as before); the 15-minute release-mode
      interval (PIM 100.158 (a)) = due from 10 minutes, so a job run 15 minutes after the last one sends it.
    #>
    param([AllowNull()][object]$LastHeartbeatUtc, [datetime]$NowUtc = [datetime]::UtcNow, [double]$Hours = (Get-PimUplinkHeartbeatHours))
    if (-not $Hours -or $Hours -le 0) { $Hours = 1 }
    $slack = [Math]::Min(10, ($Hours * 60) / 3)
    try { if ("$LastHeartbeatUtc") { return ($NowUtc.ToUniversalTime() -ge ([datetime]"$LastHeartbeatUtc").ToUniversalTime().AddMinutes(($Hours * 60) - $slack)) } } catch { }
    return $true
}

# ---- UPLINK-SLOT-1 (c): the first report after an update goes out AT ONCE ------------------------------------------------
# UplinkState records the version of the last LANDED heartbeat (lastHeartbeatVersion) and the version of the last cycle
# (lastCycleVersion). On the first tick on a new version the uplink job is due at once (the scheduler's due-now resolver,
# Get-PimUplinkDueNowAfterUpdate) and its cycle sends the heartbeat whatever the hourly cadence says -- ONE extra send; after
# it the normal cadence. Same version = nothing extra. A state that names no version yet (written before this rule) is
# not treated as a change: it starts the record with its next heartbeat.
function Get-PimUplinkStateValue {
    # PURE. One field of the stored UplinkState (an object or a dictionary), as trimmed text; '' when absent.
    param([AllowNull()][object]$State, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $State) { return '' }
    if ($State -is [System.Collections.IDictionary]) { if ($State.Contains($Name)) { return "$($State[$Name])".Trim() }; return '' }
    if ($State -is [string]) { return '' }
    $p = $State.PSObject.Properties[$Name]
    if ($p) { return "$($p.Value)".Trim() }
    return ''
}
function Test-PimUplinkHeartbeatVersionChanged {
    # PURE. True when the running -Version differs from the version of the last landed heartbeat. No version, no state or no
    # recorded version = $false (never an extra send on a doubt).
    param([AllowNull()][object]$State, [string]$Version = '')
    $v = "$Version".Trim(); if (-not $v) { return $false }
    $last = Get-PimUplinkStateValue -State $State -Name 'lastHeartbeatVersion'
    if (-not $last) { return $false }
    return ($last -ne $v)
}
function Test-PimUplinkVersionReportDue {
    # PURE. The scheduler side: the version changed (Test-PimUplinkHeartbeatVersionChanged) AND no uplink cycle has run on
    # this version yet (lastCycleVersion) -- so the job is due at once ONCE per version, never on every tick.
    param([AllowNull()][object]$State, [string]$Version = '')
    if (-not (Test-PimUplinkHeartbeatVersionChanged -State $State -Version $Version)) { return $false }
    return ((Get-PimUplinkStateValue -State $State -Name 'lastCycleVersion') -ne "$Version".Trim())
}
function Get-PimUplinkDueNowAfterUpdate {
    <#
      The scheduler's due-now resolver for the job 'uplink' (registered in Start-PimScheduler.ps1). Reads UplinkState once and
      the running version; $true only while telemetry is on and Test-PimUplinkVersionReportDue says so. NEVER throws: $false.
      -GetState / -Version are test seams.
    #>
    param([datetime]$NowUtc = [datetime]::UtcNow, [AllowNull()][scriptblock]$GetState = $null, [AllowNull()][object]$Version = $null)
    try {
        if (-not ((Get-Command Test-PimFeatureAvailable -ErrorAction SilentlyContinue) -and (Test-PimFeatureAvailable -Key 'telemetry.uplink' -Quiet))) { return $false }
        $ver = ''
        if ($null -ne $Version) { $ver = "$Version".Trim() }
        elseif (Get-Command Get-PimRunningVersion -ErrorAction SilentlyContinue) { $ver = "$(Get-PimRunningVersion)".Trim() }
        if (-not $ver) { return $false }
        $st = $null
        if ($GetState) { $st = & $GetState }
        else {
            if (-not (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue)) { return $false }
            $cs = Get-PimSqlSettingsConnectionString
            if (-not $cs) { return $false }
            $st = Get-PimSqlSetting -ConnectionString $cs -Name 'UplinkState'
        }
        if ($st -is [string]) { try { $st = $st | ConvertFrom-Json } catch { $st = $null } }
        return [bool](Test-PimUplinkVersionReportDue -State $st -Version $ver)
    } catch { return $false }
}

function Get-PimUplinkReleaseWindow {
    <#
      PIM 100.158 (a): the release window NOW (PIM-ReleaseControl.ps1 Get-PimReleaseModeWindow over the engine's Strict start,
      Get-PimGuardStrictState), or $null -- outside it, without the libraries, or when it cannot be read. NEVER throws.
    #>
    param([datetime]$NowUtc = [datetime]::UtcNow, [AllowNull()][object]$StrictState = $null)
    try {
        if (-not (Get-Command Get-PimReleaseModeWindow -ErrorAction SilentlyContinue)) { return $null }
        $s = $StrictState
        if ($null -eq $s) { if (-not (Get-Command Get-PimGuardStrictState -ErrorAction SilentlyContinue)) { return $null }; $s = Get-PimGuardStrictState }
        return (Get-PimReleaseModeWindow -StrictState $s -NowUtc $NowUtc)
    } catch { return $null }
}

function Get-PimUplinkCadenceMinutes {
    <#
      PIM 100.158 (a) -- the scheduler's cadence override for the job 'uplink' (Register-PimJobCadenceResolver in
      Start-PimScheduler.ps1): 15 inside the release window while telemetry is on (only ever SHORTER than the job's own
      interval), else 0 = the job keeps its own interval (hourly). NEVER throws: 0 on any doubt.
    #>
    param([AllowNull()][object]$Job, [datetime]$NowUtc = [datetime]::UtcNow, [AllowNull()][object]$StrictState = $null)
    try {
        if (-not ((Get-Command Test-PimFeatureAvailable -ErrorAction SilentlyContinue) -and (Test-PimFeatureAvailable -Key 'telemetry.uplink' -Quiet))) { return 0 }
        if (-not (Get-Command Get-PimReleaseModeJobMinutes -ErrorAction SilentlyContinue)) { return 0 }
        $iv = 60; if ($Job -and $Job.PSObject.Properties['intervalMinutes']) { try { $iv = [int]$Job.intervalMinutes } catch { $iv = 60 } }
        $s = $StrictState
        if ($null -eq $s) { if (-not (Get-Command Get-PimGuardStrictState -ErrorAction SilentlyContinue)) { return 0 }; $s = Get-PimGuardStrictState }
        return [int](Get-PimReleaseModeJobMinutes -StrictState $s -NowUtc $NowUtc -IntervalMinutes $iv)
    } catch { return 0 }
}

function ConvertTo-PimScopeRunFacts {
    <# PURE. PIM 100.158 (c): the run history as facts for Update-PimScopeStability -- @{ job = 'pim-<type>'; outcome; finishedUtc }. #>
    param([AllowNull()][object[]]$Runs = @())
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($Runs | Where-Object { $_ })) {
        $oc = Get-PimUplinkRunOutcome -Run $r
        if (-not $oc -or -not "$($r.finishedUtc)".Trim()) { continue }
        # the stamp as it is (a [datetime] under PowerShell 7's ConvertFrom-Json): Update-PimScopeStability reads either form
        $out.Add(@{ job = (Get-PimUplinkJobId -Run $r); outcome = $oc; finishedUtc = $r.finishedUtc })
    }
    return [object[]]$out.ToArray()
}

function Get-PimUplinkEdition {
    <# PURE. community | pro | trial, from the licence verdict for THIS tenant (a Pro-Trial sku is 'trial'). #>
    param([AllowNull()][object]$License, [bool]$ProHere)
    if (-not $ProHere) { return 'community' }
    if ("$($License.Sku)".Trim() -match '(?i)trial') { return 'trial' }
    return 'pro'
}

function Get-PimUplinkLicenceState {
    <#
      PURE. valid | grace | expired | none | waiting | unreadable (Invardia's closed list, framework HEARTBEAT-FIELDS).
      HB-LICENCESTATE-2 (framework HEARTBEAT-FIELDS changed 2026-12-07): 'waiting' = the install waits for its licence (not
      activated / not delivered yet): the licence starts later (Get-PimLicense NotYetValid), or NO licence is stored while a
      licence request is in flight at Invardia (pim.Settings 'LicenceRequestState' status Pending / Approved -- the job pulls
      it). 'unreadable' = it holds a licence it cannot read: Get-PimLicense Invalid (the store could not be read, the
      signature failed, another product's licence, a licence that cannot be parsed). Everything else that is not valid /
      grace / expired = none (no licence and nothing asked; a Rejected / Error / Community request state).
    #>
    param([AllowNull()][object]$License, [AllowNull()][object]$LicenceRequestState = $null)
    $rq = ''
    if ($LicenceRequestState -is [System.Collections.IDictionary]) { if ($LicenceRequestState.Contains('status')) { $rq = "$($LicenceRequestState['status'])".Trim() } }
    elseif ($LicenceRequestState -and $LicenceRequestState.PSObject.Properties['status']) { $rq = "$($LicenceRequestState.status)".Trim() }
    switch ("$($License.Status)") {
        'Valid'       { return 'valid' }
        'Grace'       { return 'grace' }
        'Expired'     { return 'expired' }
        'Invalid'     { return 'unreadable' }
        'NotYetValid' { return 'waiting' }
        default       { if ($rq -in @('Pending', 'Approved')) { return 'waiting' }; return 'none' }
    }
}

function Get-PimUplinkGraceUntil {
    <#
      PURE. HB-LICENCESTATE-2 (framework HEARTBEAT-FIELDS 2026-12-07, SOFT top-level GraceUntil): the last day of the
      install's own grace period as yyyy-MM-dd -- ONLY when the heartbeat's LicenceState is 'grace' AND the licence read is
      in its grace (Get-PimLicense Grace, GraceUntil = ValidTo + graceDays). '' otherwise: a valid / expired / waiting
      licence never sends it, and a carried 'grace' (a partial heartbeat) with no licence read sends no invented date.
    #>
    param([AllowNull()][object]$License, [AllowNull()][string]$LicenceState)
    if ("$LicenceState" -ne 'grace' -or "$($License.Status)" -ne 'Grace' -or -not $License.PSObject.Properties['GraceUntil'] -or $null -eq $License.GraceUntil) { return '' }
    try { return ([datetime]$License.GraceUntil).ToString('yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture) } catch { return '' }
}

function Resolve-PimUplinkHeartbeatEdition {
    <#
      PURE. POSTUPDATE-HB-PARTIAL-1 (2026-12-07; same family as STRAY-COMMUNITY-HB): the edition + licence state a heartbeat
      sends. A FULL heartbeat (the tick's own job) sends its own verdict (Get-PimUplinkEdition / Get-PimUplinkLicenceState),
      exactly as before. A PARTIAL one (-Partial: the updater's post-update heartbeat, which runs in another process with
      fewer facts) never sends a WEAKER edition than the last full heartbeat that landed: its verdict 'community' while
      UplinkState.lastFullEdition says pro / trial = the stored edition + licence state are carried (the next full heartbeat,
      within the hour, says the truth again). No stored full value = its own verdict (never invented).
      COMMUNITY-TEXT-1: a licence that could not be READ (License.Unread) is no verdict either: the last full edition is carried
      the same way, with this heartbeat's own licence state ('unreadable').
      Returns @{ edition; licenceState; carried }.
    #>
    param([AllowNull()][object]$License, [bool]$ProHere, [AllowNull()][object]$State, [bool]$Partial = $false,
          # HB-LICENCESTATE-2: pim.Settings 'LicenceRequestState' (a request in flight + no licence = 'waiting'); $null = none
          [AllowNull()][object]$LicenceRequestState = $null)
    $ed = Get-PimUplinkEdition -License $License -ProHere $ProHere
    $ls = Get-PimUplinkLicenceState -License $License -LicenceRequestState $LicenceRequestState
    $unread = [bool]($License -and $License.PSObject.Properties['Unread'] -and $License.Unread)
    if (($Partial -or $unread) -and $ed -eq 'community') {
        $lastEd = (Get-PimUplinkStateValue -State $State -Name 'lastFullEdition').ToLowerInvariant()
        if ($lastEd -in @('pro', 'trial')) {
            $lastLs = (Get-PimUplinkStateValue -State $State -Name 'lastFullLicenceState').ToLowerInvariant()
            if ($unread -or $lastLs -notin @('valid', 'grace', 'expired', 'none', 'waiting', 'unreadable')) { $lastLs = $ls }
            return @{ edition = $lastEd; licenceState = $lastLs; carried = $true }
        }
    }
    return @{ edition = $ed; licenceState = $ls; carried = $false }
}

function Get-PimUplinkErrorClass {
    <#
      The failure catalog code for a failed run's text, lower-cased by the framework. Invardia's ErrorClass list is closed by
      SHAPE ([a-z0-9-]{1,40}, packages/core uplink.ts); the catalog codes are its values.
      🔴 100.34 (Invardia triage 2026-10-09: 11 of 12 PIM fix requests titled "unclassified"). A failed run's text is the
      job SUMMARY (Format-PimFailureSummary: "3 item(s) failed: 2x <title> [WORKLOAD-RESOURCE-MISSING]; 1x ..."), not a raw
      error, so the catalog's raw-error rules matched nothing and every classified failure went up as UNCLASSIFIED. The
      code the engine already put in brackets wins -- the first known one, which is the largest group (the summary is
      sorted by count); UNCLASSIFIED only when the engine itself said so or nothing is known. A convergence verdict is
      CONVERGENCE. Only then is the raw text classified.
    #>
    param([string]$Text)
    if (-not "$Text".Trim()) { return '' }
    $known = @{}
    if (Get-Command Get-PimFailureCatalogCodes -ErrorAction SilentlyContinue) { try { foreach ($c in @(Get-PimFailureCatalogCodes)) { $known["$c"] = $true } } catch { } }
    foreach ($m in [regex]::Matches("$Text", '\[([A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+)\]')) {
        $code = $m.Groups[1].Value
        if ($code -ne 'UNCLASSIFIED' -and $known.ContainsKey($code)) { return $code }
    }
    if ("$Text" -match '(?i)CONVERGENCE FAILURE') { return 'CONVERGENCE' }
    if (Get-Command Get-PimFailureClassification -ErrorAction SilentlyContinue) {
        try { $c = "$((Get-PimFailureClassification -Message $Text).code)"; if ($c) { return $c } } catch { }
    }
    return 'UNCLASSIFIED'
}

function Get-PimUplinkJobKind {
    <#
      PURE. RUN-REPORT-CATALOGUE-CODE-1 (3.1.93): the kind of a job (its uplink id pim-<type>, or the bare type) for the
      fallback code of a failed run: hybrid-ad (hybrid-ad-*) | updates (the updater's own run pim-update) | the Jobs page group
      (Get-PimJobGroup, PIM-JobLanes.ps1: engine | reports | updates | maintenance); engine-* = engine when that is not loaded;
      anything else = maintenance (the Jobs page's own default).
    #>
    param([string]$Job)
    $t = ("$Job".Trim().ToLowerInvariant() -replace '^pim-', '')
    if (-not $t) { return 'maintenance' }
    if ($t -like 'hybrid-ad*') { return 'hybrid-ad' }
    if ($t -eq 'update') { return 'updates' }
    if (Get-Command Get-PimJobGroup -ErrorAction SilentlyContinue) {
        $g = ''; try { $g = "$(Get-PimJobGroup -Type $t)".Trim().ToLowerInvariant() } catch { $g = '' }
        if ($g -in @('engine', 'reports', 'updates', 'maintenance')) { return $g }
    }
    if ($t -like 'engine-*') { return 'engine' }
    return 'maintenance'
}

function Get-PimUplinkRunReportCode {
    <#
      PURE. RUN-REPORT-CATALOGUE-CODE-1 (3.1.93, Invardia run monitor tasks 3d3cf7e0 / e85a55bb / e2b96a6a): the catalogue code
      ^pim-[a-z]+-[0-9]{4}$ a run report sends as its Code (Invardia reads detail.Code first). '' for a run with nothing to
      code (ok, a declared warning about itself) or when the catalogue is not loaded.
        failed   the run's own class when it is a known one (never UNCLASSIFIED) -> its code; else the fallback code of
                 its job kind (JOB-FAILED-<KIND>, pim-job-01xx)
        warning  the first cause the run names (Get-PimUplinkCauseClasses: THROTTLED, RUN-NO-RESULT, a hold, the generic
                 platform-timeout of an interruption ...) -> its code
    #>
    param([string]$Outcome = '', [string]$ErrorClass = '', [string]$Job = '', [string]$Kind = '', [string]$Text = '', [string]$NoteText = '')
    if (-not (Get-Command Get-PimFailureCodeInfo -ErrorAction SilentlyContinue)) { return '' }
    $o = "$Outcome".Trim().ToLowerInvariant()
    if ($o -notin @('failed', 'warning')) { return '' }
    $ec = "$ErrorClass".Trim().ToUpperInvariant()
    if ($ec -and $ec -ne 'UNCLASSIFIED') { $i = Get-PimFailureCodeInfo -Class $ec; if ($i.known) { return "$($i.code)" } }
    if ($o -eq 'failed') { return "$((Get-PimFailureCodeInfo -Class ('JOB-FAILED-' + (Get-PimUplinkJobKind -Job $Job).ToUpperInvariant())).code)" }
    $first = @(Get-PimUplinkCauseClasses -Outcome $o -Kind $Kind -Text $Text -NoteText $NoteText -ErrorClass $ErrorClass) | Select-Object -First 1
    if (-not "$first".Trim()) { return '' }
    $info = if ("$first" -like 'GENERIC:*') { Get-PimFailureCodeInfo -Class '' -CauseClass ("$first".Substring(8)) } else { Get-PimFailureCodeInfo -Class "$first" }
    return "$($info.code)"
}

function Get-PimUplinkFixKind {
    <#
      100.34. customer-config | product-defect for an ErrorClass, from the failure catalog (Get-PimFailureFixKind). Invardia
      raises a fix request only for product defects and shows customer-config items to support. '' for a run with no class.
    #>
    param([string]$ErrorClass)
    $c = "$ErrorClass".Trim(); if (-not $c) { return '' }
    if (Get-Command Get-PimFailureFixKind -ErrorAction SilentlyContinue) { try { return "$(Get-PimFailureFixKind -Code $c)" } catch { } }
    return 'product-defect'
}

function Test-PimUplinkFixKindEnabled {
    <#
      100.34 (Invardia 2026-10-09: the §8.4 run report gets an optional FixKind, absent = product-defect). Invardia's side is
      LIVE (6f2dce4, migration 046: a customer-config report opens NO fix request, it shows as "Needs customer action"), so
      the field is ON by default from 2.4.539; PIM_UPLINK_FIXKIND = 0 / false / off / no switches it off (escape hatch).
      The class itself (ErrorClass) is sent either way.
    #>
    param([AllowNull()][string]$Value = (Get-PimUplinkSwitchText -Name 'FIXKIND'))
    return -not [bool]("$Value".Trim() -match '^(?i)(0|false|off|no)$')
}

# ---------------------------------------------------------------------------------------------------------------------
# LANE repfix (owner's night order 2026-10-12): the ADDITIVE fields. PIM 100.99 / 100.111 Outcome + ActionBy, 100.115
# Solution, 100.103 Controls on the heartbeat, InstallRole / ManagingTenantId (agreed with Invardia 2026-10-12), and the
# updater's own run report. One switch for all of them: PIM_UPLINK_ADDITIVE = 0 / false / off / no sends the records exactly
# as before this lane. Invardia refuses a WHOLE report on one field it does not know, so a record that is refused as
# invalid is sent ONCE more in its old form, and the additive fields then stay off for 24 hours
# (UplinkState.additiveRefusedUtc) -- telemetry never goes silent because the platform is one release behind.
# ---------------------------------------------------------------------------------------------------------------------
function Test-PimUplinkAdditiveEnabled {
    <# PURE. ON by default; PIM_UPLINK_ADDITIVE = 0 / false / off / no switches every additive field off. #>
    param([AllowNull()][string]$Value = (Get-PimUplinkSwitchText -Name 'ADDITIVE'))
    return -not [bool]("$Value".Trim() -match '^(?i)(0|false|off|no)$')
}

function Test-PimUplinkTrustFieldsOn {
    <#
      PURE. TRUST-1 round 5 (Invardia 2026-11-13): ONE switch for the trust fields Invardia's schema does not hold yet -- the
      top-level CountsAsOf and Security.domains[] collectionUtc / partNotRead. Invardia took both LIVE as SOFT fields
      (2026-11-13), so the switch is ON BY DEFAULT for the TRUST-1 release: PIM_UPLINK_TRUSTFIELDS = 0 / false / off / no is
      the ROLLBACK (today's closed shape). OFF never sends a wrong number either: a snapshot key / Security domain whose part
      has no data this run is LEFT OUT.
    #>
    param([AllowNull()][string]$Value = (Get-PimUplinkSwitchText -Name 'TRUSTFIELDS'))
    return -not [bool]("$Value".Trim() -match '^(?i)(0|false|off|no)$')
}

function Test-PimUplinkAdditiveHeld {
    <# PURE. True while the additive fields are held back: Invardia refused them less than 24 hours ago. #>
    param([AllowNull()][object]$RefusedUtc, [datetime]$NowUtc = [datetime]::UtcNow)
    $t = ConvertTo-PimUplinkUtc $RefusedUtc
    if (-not $t) { return $false }
    return (($NowUtc.ToUniversalTime() - $t).TotalHours -lt 24)   # literal: one retry a day
}

function Test-PimUplinkValidationRefusal {
    <# PURE. Did Invardia refuse the record's CONTENT (HTTP 400 / 422, "invalid", a field list)? A 401 / 403 / 429 / 5xx / no network is not that. #>
    param([AllowNull()][string]$Reason)
    $r = "$Reason"
    if (-not $r.Trim()) { return $false }
    if ($r -match '(?i)\b(401|403|429|5\d\d)\b|Too ?Many ?Requests|Unauthori[sz]ed|Forbidden') { return $false }
    return [bool]($r -match '(?i)\b(400|422)\b|Unprocessable|Bad ?Request|\binvalid\b|fields:')
}

# ---------------------------------------------------------------------------------------------------------------------
# 2.4.644 BUG "one refused field trips every hold" (live 2026-10-16 18:14:57Z on internal): a 422 naming ONLY SqlAccess.model
# also set the release-control and cause holds, because the first layer to see the refusal ($postRc) held its own group
# without asking WHICH field was refused. Invardia's 422 names its fields (the sender appends "[fields: a, b.c]"), so each
# hold now acts only on a named field of ITS group, and inside the additive group only the named top-level field(s) are
# dropped and held. A refusal that names nothing (an older Invardia, an unparsable answer) keeps the old fail-safe cascade.
# ---------------------------------------------------------------------------------------------------------------------
function Get-PimUplinkRefusedFields {
    <#
      PURE. The TOP-LEVEL record fields a refusal names: "...[fields: SqlAccess.model, Jobs[0].name, wave]" -> SqlAccess, Jobs,
      wave (unique, in order). A leading "$." / "/" (a JSON path / pointer) is ignored. Nothing named = an empty list.
    #>
    param([AllowNull()][string]$Reason)
    $out = New-Object System.Collections.Generic.List[string]
    # to the end of the line: a path may carry its own brackets (Jobs[0].name); text after the list ends the last name below
    $m = [regex]::Match("$Reason", '(?i)\bfields:\s*([^\r\n]*)')
    if (-not $m.Success) { return @() }
    foreach ($p in ($m.Groups[1].Value -split ',')) {
        $t = ("$p".Trim().Trim('"', "'", ' ', '[', '(', ')') -replace '^\$\.?', '') -replace '^/+', ''
        $top = ($t -split '[./\[\]\s"'')]', 2)[0].Trim()
        if ($top -match '^[A-Za-z_][A-Za-z0-9_]{0,63}$' -and -not ($out -contains $top)) { $out.Add($top) }
    }
    return @($out)
}

function Get-PimUplinkReleaseControlFieldNames { <# PURE. The release-control group (a literal). #> return @('wave', 'releaseMode') }
function Get-PimUplinkCauseFieldNames { <# PURE. The cause group (a literal). #> return @('Reports', 'Capabilities', 'Licences') }

function Resolve-PimUplinkRefusalSplit {
    <#
      PURE. Which hold(s) a refusal that NAMES its fields trips, and what to drop from the record:
        rc        a named field is wave / releaseMode                -> drop every release-control field on the record (-Rc)
        causes    a named field is Reports / Capabilities / Licences -> drop every cause field on the record (-Causes)
        additive  the named fields that are on the record's additive list (-Additive) -> drop ONLY those
      -> @{ named = <the refusal names fields>; act = <named AND something to drop>; rc; causes (bool); additive; drop; fields }
      act = $false means "do as before": the caller keeps the old fail-safe cascade (nothing named, or nothing it names is
      one of the record's optional fields -- e.g. a core field).
    #>
    param([AllowNull()][string]$Reason, [AllowNull()][object[]]$Additive = @(), [AllowNull()][object[]]$Causes = @(), [AllowNull()][object[]]$Rc = @(),
          [AllowNull()][object[]]$Fields = @())
    # the sender's Fields (Invardia's answer, Send-PimUplinkRecord) win; else the "[fields: ...]" of the reason text
    $fl = @(@($Fields) | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    $named = if ($fl.Count) { @(Get-PimUplinkRefusedFields -Reason "fields: $($fl -join ', ')") } else { @(Get-PimUplinkRefusedFields -Reason $Reason) }
    $o = @{ named = [bool]$named.Count; act = $false; rc = $false; causes = $false; additive = @(); drop = @(); fields = $named }
    if (-not $named.Count) { return $o }
    $rcG = @(Get-PimUplinkReleaseControlFieldNames); $cG = @(Get-PimUplinkCauseFieldNames)
    $o.rc = [bool](@($named | Where-Object { $rcG -contains $_ }).Count)
    $o.causes = [bool](@($named | Where-Object { $cG -contains $_ }).Count)
    # in the order Invardia named them, spelled as on the record
    $recAdd = @(@($Additive) | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    $add = @(foreach ($nf in $named) { $hit = @($recAdd | Where-Object { $_ -eq $nf }) | Select-Object -First 1; if ($hit) { "$hit" } })
    $o.additive = $add
    $drop = @()
    if ($o.rc) { $drop += @(@($Rc) | Where-Object { "$_".Trim() } | ForEach-Object { "$_" }) }
    if ($o.causes) { $drop += @(@($Causes) | Where-Object { "$_".Trim() } | ForEach-Object { "$_" }) }
    $drop += $add
    $o.drop = @($drop | Select-Object -Unique)
    $o.act = [bool]$o.drop.Count
    return $o
}

function ConvertTo-PimUplinkHeldFieldList {
    <# PURE. The stored per-field additive hold ("SqlAccess,Security" or a list) as a clean list of names; nothing = @(). #>
    param([AllowNull()][object]$Value)
    return @(@(@($Value) | ForEach-Object { "$_" -split ',' }) | ForEach-Object { "$_".Trim() } | Where-Object { $_ -match '^[A-Za-z_][A-Za-z0-9_]{0,63}$' } | Select-Object -Unique)
}

# ---------------------------------------------------------------------------------------------------------------------
# §33.0 BUG (2026-10-16: internal held the cause fields from 2026-10-15 23:39Z and NOTHING said which record was refused or
# why -- no run message, no console line, and Invardia keeps no refused bodies). Each of the three holds (additive / cause /
# release-control) now records WHAT was refused beside its ...RefusedUtc: the record kind, the job (a run) or the guard id,
# the HTTP status and Invardia's answer (scrubbed, at most 1000). One Write-Warning names it; the run message names it, and
# every later cycle while the hold lasts says so. Additive and fail-safe: a failure here never stops a record or a hold.
# ---------------------------------------------------------------------------------------------------------------------
function New-PimUplinkRefusalInfo {
    <#
      PURE. What Invardia refused: @{ utc; kind; job; status; reason } from the refused record and the sender's -Reason.
        kind    the record's Kind (heartbeat | run | guard | setup ...; a guard 'cleared' record = guard-cleared), else 'record'
        job     a run's Job, a guard's GuardId, else ''
        status  the HTTP status in the reason (422, 400 ...), 0 when it names none
        reason  the answer, secrets scrubbed (-AccessCode, an install key, a bearer token / JWT; the framework redact), <= 1000
    #>
    param([AllowNull()][object]$Record, [AllowNull()][string]$Reason, [datetime]$NowUtc = [datetime]::UtcNow, [AllowNull()][string]$AccessCode = '')
    $kind = ("$(Get-PimUplinkField $Record 'Kind')".Trim().ToLowerInvariant() -replace '[^a-z0-9-]+', '-').Trim('-')
    if (-not $kind) { $kind = 'record' }
    if ($kind -eq 'guard' -and "$(Get-PimUplinkField $Record 'GuardOutcome')" -eq 'cleared') { $kind = 'guard-cleared' }
    $job = "$(Get-PimUplinkField $Record 'Job')".Trim()
    if (-not $job -and $kind -like 'guard*') { $job = "$(Get-PimUplinkField $Record 'GuardId')".Trim() }
    if ($job.Length -gt 80) { $job = $job.Substring(0, 80) }
    $r = "$Reason".Trim()
    $status = 0
    if ($r -match '\((\d{3})\)') { $status = [int]$Matches[1] }                                   # 5.1: "(422) Unprocessable Entity"
    elseif ($r -match '(?i)status code[^0-9]{0,40}(\d{3})\b') { $status = [int]$Matches[1] }      # 7: "status code does not indicate success: 422"
    elseif ($r -match '\b([45]\d\d)\b') { $status = [int]$Matches[1] }
    if ("$AccessCode".Trim()) { $r = $r.Replace("$AccessCode".Trim(), '***') }
    $r = $r -replace '(?i)\binv-[a-z0-9]{12,}', 'inv-***' -replace '(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+', 'Bearer ***' -replace 'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*', '***'
    if (Get-Command ConvertTo-AitUplinkRedacted -ErrorAction SilentlyContinue) { try { $r = "$(ConvertTo-AitUplinkRedacted -Text $r)" } catch { } }
    if ($r.Length -gt 1000) { $r = $r.Substring(0, 997) + '...' }
    return [ordered]@{ utc = $NowUtc.ToUniversalTime().ToString('o'); kind = $kind; job = $job; status = $status; reason = $r }
}

function Format-PimUplinkRefusalLine {
    <# PURE. The one sentence that names a refusal: "Invardia refused the <what> on a <kind> record (job x): HTTP 422 -- <reason>". #>
    param([string]$What, [AllowNull()][object]$Info)
    if ($null -eq $Info) { return "Invardia refused the $What" }
    $j = "$(Get-PimUplinkField $Info 'job')"; $s = "$(Get-PimUplinkField $Info 'status')"; $why = "$(Get-PimUplinkField $Info 'reason')"
    return ("Invardia refused the {0} on a {1} record{2}: {3}{4}" -f $What, "$(Get-PimUplinkField $Info 'kind')", $(if ($j) { " (job $j)" } else { '' }),
            $(if ($s -and $s -ne '0') { "HTTP $s" } else { 'no HTTP status' }), $(if ($why) { " -- $why" } else { '' }))
}

function Set-PimUplinkRefusalState {
    <#
      The ...RefusedKind / ...RefusedJob / ...RefusedStatus / ...RefusedReason of one hold (-Prefix 'causesRefused' etc.) into the
      new UplinkState: this cycle's refusal (-Info), else -- while the hold lasts (-Carry) -- the previous state's values, so the
      reason stays readable for the whole 24 h. Nothing is written while the hold was never set (the state stays as before).
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$State, [Parameter(Mandatory)][string]$Prefix, [AllowNull()][object]$Info,
          [AllowNull()][object]$Previous, [bool]$Carry = $false)
    $map = [ordered]@{ Kind = 'kind'; Job = 'job'; Status = 'status'; Reason = 'reason' }
    foreach ($k in $map.Keys) {
        $n = "$Prefix$k"
        if ($null -ne $Info) { $State[$n] = Get-PimUplinkField $Info $map[$k] }
        elseif ($Carry -and $null -ne $Previous) { $pv = Get-PimUplinkField $Previous $n; if ($null -ne $pv) { $State[$n] = $pv } }
    }
}

function Format-PimUplinkHeldNote {
    <#
      PURE. While a hold lasts (not refused THIS cycle): "; the <what> are held until <utc> (Invardia refused them <utc> on a
      <kind> record (job x): HTTP 422)" -- from the stored state (-Prefix), so every uplink run of the 24 h says it, whichever
      caller set it (the hourly job, the alert flush before a customer mail). A hold stored before this build has no reason.
    #>
    param([string]$What, [string]$Prefix, [AllowNull()][object]$State, [AllowNull()][object]$RefusedUtc)
    $t = ConvertTo-PimUplinkUtc $RefusedUtc
    if (-not $t) { return '' }
    $until = $t.AddHours(24).ToString('yyyy-MM-dd HH:mm') + 'Z'; $at = $t.ToString('yyyy-MM-dd HH:mm:ss') + 'Z'
    $kind = "$(Get-PimUplinkField $State "${Prefix}Kind")"
    if (-not $kind) { return "; the $What are held until $until (Invardia refused them at $at; what was refused was not recorded)" }
    $j = "$(Get-PimUplinkField $State "${Prefix}Job")"; $s = "$(Get-PimUplinkField $State "${Prefix}Status")"
    return "; the $What are held until $until (Invardia refused them at $at on a $kind record$(if ($j) { " (job $j)" }): $(if ($s -and $s -ne '0') { "HTTP $s" } else { 'no HTTP status' }))"
}

function Get-PimUplinkFailureCodes {
    <#
      PURE. The catalog classes a failed run's text names AS FAILURES, largest group first (the order of the text):
      the bracketed codes of the "N item(s) failed: ..." part. The "WAITING" and "NEEDS APPROVAL" parts are cut off first
      (those items are not failures), a bracketed word that is not a catalog class is ignored, UNCLASSIFIED is kept.
    #>
    param([string]$Text)
    $t = "$Text"
    if (-not $t.Trim()) { return @() }
    foreach ($cut in @('\d+ item\(s\) WAITING', '(ALSO )?NEEDS APPROVAL')) {
        $m = [regex]::Match($t, $cut)
        if ($m.Success) { $t = $t.Substring(0, $m.Index) }
    }
    $known = @{}
    if (Get-Command Get-PimFailureCatalogCodes -ErrorAction SilentlyContinue) { try { foreach ($c in @(Get-PimFailureCatalogCodes)) { $known["$c"] = $true } } catch { } }
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($m in [regex]::Matches($t, '\[([A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*)\]')) {
        $code = $m.Groups[1].Value
        if ($known.ContainsKey($code) -and -not $out.Contains($code)) { $out.Add($code) }
    }
    return $out.ToArray()
}

function Get-PimUplinkOutcomeAction {
    <#
      PURE. PIM 100.99 / 100.111 -- the owner's closed list at Invardia (Error / Needs customer's action / Warning / Held
      back / OK / Not checked) as two fields on every run report:
        Outcome   ok | warning | held | failed          ActionBy   customer | product-team | none | unknown
      THE RULES (from what the run already says about itself; nothing is read):
        ok                                                   -> ok      / none
        Microsoft throttled it, or the run was interrupted   -> warning / none          (retried by itself)
        a safety check held a change set (held run)          -> held    / customer      (an approver of the tenant decides)
        the run declared a warning about itself              -> warning / customer when its kind starts with 'customer', else unknown
        FAILED, and its text names failure classes:
          every class is a hold (REMOVE-BUDGET-HELD, *-MASS-HOLD)             -> held    / customer
          every class is customer-config, and one of those items is a REMOVAL
          that did not happen (-NotRemoved: the access is still there)         -> failed  / customer   (stays red)
          every class is customer-config AND the text is an item summary
          ("N item(s) failed: ...") or a customer-configuration convergence   -> warning / customer   (the job did its work)
          every class is customer-config, the job itself stopped on it        -> failed  / customer
          any class is a product fault                                         -> failed  / product-team
          else (UNCLASSIFIED among them)                                       -> failed  / unknown
        FAILED without a named class: the class of the raw text decides -- customer-config -> failed / customer,
          UNCLASSIFIED / none -> failed / unknown, anything else -> failed / product-team.
      failed = the job could not do its work. held is never a failure. Returns @{ outcome; actionBy; codes }.
      NOT decided by the owner, so NOT built: "more than a share of a scope's items = failed" and the repeat after N days.
    #>
    param([string]$LegacyOutcome = 'ok', [string]$Kind = '', [string]$Text = '', [string]$ErrorClass = '', [string]$WarningKind = '',
          # how many currently-failing items of the run's classes are REMOVALS (op Remove in 'EngineItemFailures')
          [int]$NotRemoved = 0)
    $lo = "$LegacyOutcome".Trim().ToLowerInvariant(); $k = "$Kind".Trim().ToLowerInvariant()
    $r = [ordered]@{ outcome = 'ok'; actionBy = 'none'; codes = @() }
    if ($lo -eq 'ok' -or -not $lo) { return [pscustomobject]$r }
    if ($lo -eq 'warning') {
        $r.outcome = 'warning'
        if ($k -eq 'held') { $r.outcome = 'held'; $r.actionBy = 'customer' }
        elseif ($k -eq 'warning') { $r.actionBy = $(if ("$WarningKind".Trim() -match '^(?i)customer') { 'customer' } else { 'unknown' }) }
        elseif ($k -in @('throttled', 'interrupted')) { $r.actionBy = 'none' }
        else { $r.actionBy = 'unknown' }
        return [pscustomobject]$r
    }
    $r.outcome = 'failed'; $r.actionBy = 'unknown'
    $codes = @(Get-PimUplinkFailureCodes -Text $Text)
    $r.codes = $codes
    if ($codes.Count) {
        $kinds = @($codes | ForEach-Object { if ("$_" -eq 'UNCLASSIFIED') { 'unknown' } else { Get-PimUplinkFixKind -ErrorClass "$_" } })
        $allCustomer = (@($kinds | Where-Object { $_ -ne 'customer-config' }).Count -eq 0)
        if ($allCustomer) {
            $r.actionBy = 'customer'
            $allHold = (@($codes | Where-Object { "$_" -notin @('REMOVE-BUDGET-HELD', 'EMERGENCY-ACCOUNT-KEPT', 'EMERGENCY-LIST-NOT-READ') -and "$_" -notmatch '-MASS-HOLD$' }).Count -eq 0)
            if ($allHold) { $r.outcome = 'held' }
            # the owner's condition (100.99): a REMOVAL that did not happen -- the access is still there -- stays failed
            elseif ($NotRemoved -gt 0) { $r.outcome = 'failed' }
            elseif ("$Text" -match '\d+ item\(s\) failed:' -or "$Text" -match '(?i)CONVERGENCE FAILURE \(customer configuration\)') { $r.outcome = 'warning' }
        }
        elseif (@($kinds | Where-Object { $_ -eq 'product-defect' }).Count) { $r.actionBy = 'product-team' }
        return [pscustomobject]$r
    }
    $cls = "$ErrorClass".Trim().ToUpperInvariant()
    if (-not $cls -or $cls -eq 'UNCLASSIFIED') { return [pscustomobject]$r }
    $r.actionBy = $(if ((Get-PimUplinkFixKind -ErrorClass $cls) -eq 'customer-config') { 'customer' } else { 'product-team' })
    return [pscustomobject]$r
}

function Get-PimUplinkGuardOutcomeAction {
    <#
      PURE. PIM 100.99 / 100.111 for a GUARD record, from its own GuardOutcome and Action text (nothing else is known):
        cleared                              -> ok      / none
        halted | refused | held | skipped    -> held    / customer   (a safety check paused a change on purpose; a person in
                                                                     the tenant reviews, approves or releases it)
        warning                              -> warning / unknown
      An Action text that starts with "Nothing to do" makes ActionBy 'none' (PIM 100.104: the text starts with who acts); one that starts
      with "Invardia support" makes it 'product-team' (UPDATER-HEAL-1: the customer has nothing to do, Invardia has).
      A guard is never 'failed'. Returns @{ outcome; actionBy }.
    #>
    param([string]$GuardOutcome = '', [string]$ActionText = '')
    $g = "$GuardOutcome".Trim().ToLowerInvariant()
    if ($g -eq 'cleared') { return [pscustomobject]@{ outcome = 'ok'; actionBy = 'none' } }
    $o = 'warning'; $a = 'unknown'
    if ($g -in @('halted', 'refused', 'held', 'skipped')) { $o = 'held'; $a = 'customer' }
    if ("$ActionText".Trim() -match '^(?i)nothing to do\b') { $a = 'none' }
    elseif ("$ActionText".Trim() -match '^(?i)invardia support\b') { $a = 'product-team' }
    return [pscustomobject]@{ outcome = $o; actionBy = $a }
}

function Get-PimUplinkInstallRole {
    <#
      PURE. The heartbeat's InstallRole (agreed with Invardia 2026-10-12): single | managing | managed, from the product's
      OWN scenario role (PIM-ScenarioProfile.ps1: 'single', 'msp-master', 'msp-managed'). Any other / no role = '' -- the
      field is then LEFT OUT (never guessed). ManagingTenantId only for a managed installation, only when it is a GUID and
      not this tenant's own id. Returns @{ role; managingTenantId }.
    #>
    param([AllowNull()][string]$ScenarioRole, [AllowNull()][string]$ManagingTenantId = '', [AllowNull()][string]$TenantId = '')
    $role = ''
    switch ("$ScenarioRole".Trim().ToLowerInvariant()) {
        'single'      { $role = 'single' }
        'msp-master'  { $role = 'managing' }
        'msp-managed' { $role = 'managed' }
    }
    $mt = ''
    if ($role -eq 'managed') {
        $c = "$ManagingTenantId".Trim().Trim('"').ToLowerInvariant()
        if ($c -match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' -and $c -ne "$TenantId".Trim().ToLowerInvariant()) { $mt = $c }
    }
    return [pscustomobject]@{ role = $role; managingTenantId = $mt }
}

function Resolve-PimUplinkScenarioRole {
    <#
      The product's own role for InstallRole: the STORED scenario (pim.Settings 'Scenario', read through -GetSetting: an id,
      or { scenario: <id> }) resolved by the product's scenario table (Get-PimScenario -> role 'single' | 'msp-master' |
      'msp-managed'). '' when nothing is stored, the id is not a supported scenario, the table is not loaded or the read
      threw -- Get-PimActiveScenario's "safest default: single tenant" is a default to RUN with, not a fact to REPORT.
      -Lookup { param($Id) } is the test seam (default: Get-PimScenario). Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$GetSetting, [scriptblock]$Lookup = $null)
    try {
        $raw = & $GetSetting 'Scenario'
        $id = ''
        if ($raw -is [string]) {
            $t = $raw.Trim().Trim('"')
            if ($t.StartsWith('{')) { try { $id = "$(Get-PimUplinkField ($t | ConvertFrom-Json) 'scenario')" } catch { $id = '' } } else { $id = $t }
        } elseif ($null -ne $raw) { $id = "$(Get-PimUplinkField $raw 'scenario')" }
        $id = "$id".Trim()
        if (-not $id) { return '' }
        $sc = $null
        if ($Lookup) { $sc = & $Lookup $id }
        elseif (Get-Command Get-PimScenario -ErrorAction SilentlyContinue) { $sc = Get-PimScenario -Id $id }
        if ($null -eq $sc) { return '' }
        return "$(Get-PimUplinkField $sc 'role')".Trim().ToLowerInvariant()
    } catch { return '' }
}

function ConvertTo-PimUplinkHeartbeatControls {
    <#
      PURE. PIM 100.103 (owner 2026-10-12: "an unknown status which is yellow is bad" / "telemetry must include this more
      frequent"). The setup controls for the IDENTIFIED heartbeat: EVERY declared control (the same list and the same
      evaluation as the Kind=setup report -- Get-PimSetupControlCatalog / Get-PimSetupControlStates), each
        { id; state ok|missing|wrong|unknown; value? (enum controls only); checkedUtc; reason? (unknown only:
          not-due-yet | no-recent-check | not-readable | not-applicable) }.
      A control the evaluation did not return is 'unknown' / 'not-readable' (never left out). Empty when the setup library
      is not loaded or the facts are missing -- the heartbeat then carries no Controls.
    #>
    param([AllowNull()][object]$Facts, [switch]$Extended, [datetime]$NowUtc = [datetime]::UtcNow)
    $out = New-Object System.Collections.Generic.List[object]
    if ($null -eq $Facts -or -not (Get-Command Get-PimSetupControlStates -ErrorAction SilentlyContinue)) { return $out.ToArray() }
    try {
        $nowText = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        $got = @{}; foreach ($c in @(Get-PimSetupControlStates -Facts $Facts -Extended:$Extended)) { if ($c) { $got["$($c.id)"] = $c } }
        foreach ($c in @(Get-PimSetupControlCatalog -Extended:$Extended)) {
            $e = $got["$($c.id)"]
            $state = 'unknown'; if ($e -and "$($e.state)" -in @('ok', 'missing', 'wrong', 'unknown')) { $state = "$($e.state)" }
            $o = [ordered]@{ id = "$($c.id)"; state = $state }
            if ($e -and $c.Contains('enum') -and (@($c.enum) -contains "$(Get-PimUplinkField $e 'value')")) { $o['value'] = "$(Get-PimUplinkField $e 'value')" }
            $ck = "$(Get-PimUplinkField $e 'checkedUtc')".Trim()
            $o['checkedUtc'] = $(if ($ck -match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$') { $ck } else { $nowText })
            if ($state -eq 'unknown') {
                $rs = "$(Get-PimUplinkField $e 'reason')".Trim().ToLowerInvariant()
                if ($rs -notin @('not-due-yet', 'no-recent-check', 'not-readable', 'not-applicable')) { $rs = 'not-readable' }
                $o['reason'] = $rs
            }
            $out.Add([pscustomobject]$o)
        }
    } catch { return @() }
    # Unrolled on purpose (like Select-PimUplinkEndpoints): every caller wraps the call in @().
    return $out.ToArray()
}

function ConvertTo-PimUplinkUpdateRun {
    <#
      PURE. PIM 100.103 (b): the updater records EVERY run -- also "nothing to do" -- in pim.Settings 'UpdateState'
      (update-job-entry.ps1 Send-PimUpdateOutcome, kind 'run'). This turns that record into a run the plan reports as job
      'pim-update' (ONE report per updater run: the plan's per-job watermark is the record's own time):
        outcome ok / ahead                      -> completed          failed -> failed (with its error text)
        attention / waiting / skipped           -> a warning the run declared about itself (kind 'customer': the text says
                                                   what the operator of the environment decides)
      updateAction = none | built | rolled | schema | failed ('none' = nothing to do). $null when there is no run record
      (a deploy record only), no time, or an outcome outside the list.
    #>
    param([AllowNull()][object]$UpdateState)
    try {
        if ($null -eq $UpdateState) { return $null }
        if ("$(Get-PimUplinkField $UpdateState 'kind')".Trim().ToLowerInvariant() -ne 'run') { return $null }
        $ts = ConvertTo-PimUplinkUtc (Get-PimUplinkField $UpdateState 'tsUtc')
        if (-not $ts) { return $null }
        $oc = "$(Get-PimUplinkField $UpdateState 'outcome')".Trim().ToLowerInvariant()
        $act = "$(Get-PimUplinkField $UpdateState 'action')".Trim().ToLowerInvariant()
        if ($act -notin @('none', 'built', 'rolled', 'schema', 'failed')) { $act = '' }
        $err = "$(Get-PimUplinkField $UpdateState 'error')".Trim()
        $dur = 0; [void][int]::TryParse("$(Get-PimUplinkField $UpdateState 'durationSec')", [ref]$dur)
        $status = ''; $ok = $true; $warn = $false
        if ($oc -in @('ok', 'ahead')) { $status = 'completed' }
        elseif ($oc -eq 'failed') { $status = 'failed'; $ok = $false }
        elseif ($oc -in @('attention', 'waiting', 'skipped')) { $status = 'warning'; $warn = $true }
        else { return $null }
        $detail = $err
        if (-not $detail -and $status -eq 'completed') { $detail = $(if ($act -eq 'none' -or -not $act) { 'update: nothing to do' } else { "update: $act" }) }
        $o = [pscustomobject]@{ name = 'update'; type = 'update'; status = $status; ok = $ok; held = $false; warning = $warn
            warningKind = $(if ($warn) { 'customer-update' } else { '' }); warningSummary = $(if ($warn) { $err } else { '' })
            detail = $detail; durationMs = ([int64]$dur * 1000); finishedUtc = $ts.ToString('o'); updateAction = $act }
        # MAILS-TRUE-1 "the repeat": the record's own runId travels as the report's RunId (Invardia can drop a repeat of it)
        $urid = "$(Get-PimUplinkField $UpdateState 'runId')".Trim()
        if ($urid -match '^[A-Za-z0-9._:-]{1,80}$') { $o | Add-Member -NotePropertyName 'reportRunId' -NotePropertyValue $urid -Force }
        # BUILD-TRANSIENT-1: a FAILED run that recorded Invardia's TRANSIENT-RETRY-1 statement carries it (the report's Retry).
        if ($status -eq 'failed') {
            $ri = ConvertTo-PimUplinkRetryInfo -Value (Get-PimUplinkField $UpdateState 'retry')
            if ($null -ne $ri) {
                $o | Add-Member -NotePropertyName 'retry' -NotePropertyValue $ri -Force
                # TELEMETRY-LIVE-1219 / TRANSIENT-RETRY-1 (3.1.103): a RETRIED try (transient, the updater WILL try again) is a
                # WARNING with its Retry; only the last try (willRetry false) is failed. Its class: what the text says, else the
                # transient build class.
                if ($ri.transient -eq $true -and $ri.willRetry -eq $true) {
                    $o.status = 'warning'; $o.ok = $true; $o.warning = $true; $o.warningKind = 'retry'; $o.warningSummary = $err
                    $rc = ''; try { $rc = "$(Get-PimUplinkErrorClass -Text $err)" } catch { $rc = '' }
                    if (-not $rc -or $rc -in @('UNCLASSIFIED', 'CONVERGENCE')) { $rc = 'UPDATE-BUILD-TRANSIENT' }
                    $o | Add-Member -NotePropertyName 'warningClass' -NotePropertyValue $rc -Force
                }
            }
        }
        # MAILS-TRUE-1 (3.1.103): every warning has a class -- an update that waits (waiting / skipped) or needs a decision
        # (attention) says so, unless its text names a more exact one
        if ($status -eq 'warning' -and -not $o.PSObject.Properties['warningClass']) {
            $rc = ''; try { $rc = "$(Get-PimUplinkErrorClass -Text $err)" } catch { $rc = '' }
            if (-not $rc -or $rc -in @('UNCLASSIFIED', 'CONVERGENCE')) { $rc = $(if ($oc -eq 'attention') { 'UPDATE-ATTENTION' } else { 'UPDATE-WAITING' }) }
            $o | Add-Member -NotePropertyName 'warningClass' -NotePropertyValue $rc -Force
        }
        return $o
    } catch { return $null }
}

function ConvertTo-PimUplinkRetryInfo {
    <#
      PURE. BUILD-TRANSIENT-1 / Invardia TRANSIENT-RETRY-1 (packages/core uplink.ts RetryInfo): a recorded retry statement as
      the exact object the run report carries, or $null (no statement, or no boolean transient -- Invardia then has no retry
      info either):
        [ordered]@{ transient = <bool>; willRetry = <bool|null>; cause = <RETRY_CAUSES|null>; attempt = <int >= 1|null>;
                    priorVersion = <string|null>; priorHealthy = <bool|null> }
    #>
    param([AllowNull()][object]$Value)
    try {
        $v = $Value
        if ($v -is [string]) { if (-not "$v".Trim()) { return $null }; $v = $v | ConvertFrom-Json -ErrorAction Stop }
        if ($null -eq $v) { return $null }
        $tr = Get-PimUplinkField $v 'transient'
        if (-not ($tr -is [bool])) { return $null }
        $wr = Get-PimUplinkField $v 'willRetry'; if (-not ($wr -is [bool])) { $wr = $null }
        $ca = "$(Get-PimUplinkField $v 'cause')".Trim().ToLowerInvariant()
        if ($ca -notin @('arm-409', 'image-pull-timeout', 'queue-start-timeout', 'request-timeout', 'throttled', 'server-error', 'other')) { $ca = $null }
        $at = 0; $atv = $null; if ([int]::TryParse("$(Get-PimUplinkField $v 'attempt')", [ref]$at) -and $at -ge 1) { $atv = [int]$at }
        $pv = "$(Get-PimUplinkField $v 'priorVersion')".Trim(); if ($pv -notmatch '^[0-9A-Za-z.+-]{1,50}$') { $pv = $null }
        $ph = Get-PimUplinkField $v 'priorHealthy'; if (-not ($ph -is [bool])) { $ph = $null }
        $o = [ordered]@{ transient = [bool]$tr; willRetry = $wr; cause = $ca; attempt = $atv; priorVersion = $pv; priorHealthy = $ph }
        # TELEMETRY-LIVE-1219 (3.1.103): RETRY-TRY-1 'of' (tries in all) and RETRY-NEXTTRY-1 'nextTryUtc' (ISO Z), only when recorded
        $of = 0; if ([int]::TryParse("$(Get-PimUplinkField $v 'of')", [ref]$of) -and $of -ge 1 -and $of -le 1000) { $o['of'] = [int]$of }
        $nt = ConvertTo-PimUplinkUtc (Get-PimUplinkField $v 'nextTryUtc')
        if ($null -ne $nt) { $o['nextTryUtc'] = $nt.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
        return [pscustomobject]$o
    } catch { return $null }
}

function Get-PimUplinkConsentAction {
    <#
      PURE. Invardia PRO-UPDATE-PLATFORM §11: ONE report when the customer switches telemetry off ('optout'), ONE when it is
      switched on again ('optin'). -State = UplinkState; its 'consent' is the last switch position that was DELIVERED
      ('on' / 'off'). A state written before consent existed, by a cycle that sent, counts as 'on'.
        on  -> off  : 'optout'      off -> on : 'optin'
        never on, off : ''  -- nothing was ever sent, so there is nothing to opt out of (no call to invardia.com at all)
        first time on : ''  -- starting is not an opt-in
    #>
    param([AllowNull()][object]$State, [bool]$Enabled)
    $prev = ''
    if ($State) {
        if ($State.PSObject.Properties['consent'] -and "$($State.consent)".Trim()) { $prev = "$($State.consent)".Trim().ToLowerInvariant() }
        elseif ($State.PSObject.Properties['mode'] -and "$($State.mode)" -in @('anonymous', 'identified')) { $prev = 'on' }
    }
    if ($Enabled -and $prev -eq 'off') { return 'optin' }
    if (-not $Enabled -and $prev -eq 'on') { return 'optout' }
    return ''
}

function New-PimUplinkConsentReport {
    <#
      PURE. The optout / optin record: Schema 2, the Kind and the identity fields only (Product, Version, Ring, and the
      InstallId when anonymous / ClaimedTenantId when identified). Built HERE, not by the framework's New-AitUplinkReport,
      whose Kind list is heartbeat / run / install: sync/ ships to every customer with release discipline, and PIM's copy of
      it must stay byte-identical (Test-PimUplink). Invardia's server lists both kinds (packages/core uplink.ts KINDS).
      $null when an anonymous report has no install id (the server would refuse it).
    #>
    param([Parameter(Mandatory)][ValidateSet('optout', 'optin')][string]$Kind, [Parameter(Mandatory)][ValidateSet('anonymous', 'identified')][string]$Mode,
          [string]$Version = '', [AllowNull()][object]$Ring, [string]$InstallId = '', [string]$TenantId = '', [datetime]$Now = [datetime]::UtcNow)
    $iid = "$InstallId".Trim().ToLowerInvariant()
    if ($Mode -eq 'anonymous' -and $iid -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { return $null }
    $o = [ordered]@{ Schema = 2; Kind = $Kind; Product = $script:PimUplinkProduct }
    $ver = "$Version".Trim(); if ($ver -match '^[0-9A-Za-z.+-]{1,50}$') { $o['Version'] = $ver }
    $rp = 0; if ($null -ne $Ring -and "$Ring" -ne '' -and [int]::TryParse("$Ring", [ref]$rp) -and $rp -ge 0 -and $rp -le 10) { $o['Ring'] = $rp }
    if ($Mode -eq 'anonymous') { $o['InstallId'] = $iid } elseif ("$TenantId".Trim()) { $o['ClaimedTenantId'] = "$TenantId".Trim() }
    $o['LastSeenUtc'] = $Now.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
    return [pscustomobject]$o
}

# ---- INV-S16 (Invardia 2026-11-01) -- the install's LASTING id on every IDENTIFIED record -------------------------------
# pim.Settings 'InstallId' (Resolve-PimInvardiaInstallId, PIM-LicenceRequest.ps1): the same id the manifest pull, the licence
# knock and the support (MCP) call send as X-Invardia-Install-Id. NEVER on an anonymous record (that one keeps its own
# TelemetryInstallId, so the two cannot be joined), and not on the Kind 'setup' report, whose field list Invardia keeps closed.
function Get-PimUplinkLastingInstallId {
    <# The lasting id for the identified records ('' = none / not readable -> left out). Creates it once when it may write. #>
    param([scriptblock]$GetSetting, [scriptblock]$SetSetting, [scriptblock]$CreateSetting)
    if (-not (Get-Command Resolve-PimInvardiaInstallId -ErrorAction SilentlyContinue)) { return '' }
    try { return "$(Resolve-PimInvardiaInstallId -GetSetting $GetSetting -SetSetting $SetSetting -CreateSetting $CreateSetting)" } catch { return '' }
}

function Add-PimUplinkInstallId {
    <#
      PURE (sets one field). -Record with InstallId = -InstallId (a GUID, lower-cased), for an identified record. Unchanged
      when the id is not a GUID, when the record is a Kind 'setup' report, or when it is $null.
    #>
    param([AllowNull()][object]$Record, [AllowNull()][string]$InstallId = '')
    if ($null -eq $Record) { return $Record }
    $iid = "$InstallId".Trim().ToLowerInvariant()
    if ($iid -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { return $Record }
    if ($Record -is [System.Collections.IDictionary]) {
        if ("$($Record['Kind'])" -eq 'setup') { return $Record }
        $Record['InstallId'] = $iid; return $Record
    }
    $kp = $Record.PSObject.Properties['Kind']
    if ($kp -and "$($kp.Value)" -eq 'setup') { return $Record }
    $Record | Add-Member -NotePropertyName InstallId -NotePropertyValue $iid -Force
    return $Record
}

# PIM 100.36 (owner via Invardia 2026-10-09: "telemetry must collect available sql db space remaining in health telemetry"):
# allocated data pages (ROWS files) and the database's max size, both MB. Azure SQL; on a server without a max size
# (MaxSizeInBytes NULL / -1) nothing is reported.
$script:PimUplinkSqlSpaceQuery = @'
SELECT CAST(DATABASEPROPERTYEX(DB_NAME(), 'MaxSizeInBytes') AS bigint) / 1048576 AS maxMb,
       (SELECT SUM(CAST(FILEPROPERTY(name, 'SpaceUsed') AS bigint)) * 8 / 1024 FROM sys.database_files WHERE type_desc = 'ROWS') AS usedMb
'@

function Get-PimUplinkSqlSpace {
    <#
      PIM 100.36. The heartbeat's SQL space numbers: @{ sqlUsedMb; sqlMaxMb } (integers, MB), or $null. -Query { } runs the SQL
      above and returns its row (the job binds Invoke-PimSqlQuery with the store's MI connection; tests pass a stub). A query
      that throws, returns nothing, or a value that is missing / not a number / not positive (max) = $null: BOTH keys are
      then left out -- never a 0, never a guess. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Query)
    try {
        $row = @(& $Query) | Select-Object -First 1
        if ($null -eq $row) { return $null }
        $u = Get-PimUplinkField $row 'usedMb'; $m = Get-PimUplinkField $row 'maxMb'
        $ui = [int64]0; $mi = [int64]0
        if ($null -eq $u -or $null -eq $m -or $u -is [DBNull] -or $m -is [DBNull]) { return $null }
        if (-not [int64]::TryParse("$u", [ref]$ui) -or -not [int64]::TryParse("$m", [ref]$mi)) { return $null }
        if ($ui -lt 0 -or $mi -le 0) { return $null }
        return @{ sqlUsedMb = $ui; sqlMaxMb = $mi }
    } catch { return $null }
}

# PIM 100.128 (owner via Invardia 2026-10-13: "selling points of adoption") -- the ADOPTION counts of the IDENTIFIED heartbeat,
# for Invardia's back-office dashboard. Whole numbers per install, from PIM's OWN SQL store only (no Graph / ARM read), one
# scalar COUNT per key, computed only when a heartbeat is due (hourly). A key whose source cannot be read (the query throws,
# the table is not there, the result is NULL / not a number / negative) is LEFT OUT -- never a 0. Anonymous mode sends none.
# The heartbeat's other keys (sqlUsedMb, sqlMaxMb, users, guests, servicePrincipals, groups, usersTotal, usersDisabled = 8)
# plus these 13 = 21, under the framework's 40-key cap (sync/_AitUplink.ps1).
# §33.0 MORE TELEMETRY (owner 2026-10-16 via Invardia: "add relevant. i want data"; Invardia accepted the flat keys the same
# day): 12 more -- activity (activations24h / 7d, approvalsPending), standing access (permanentPrivilegedAssignments,
# permanentGlobalAdmins, privilegedGuests, privilegedSpns, roleAssignmentsOutsidePim), hygiene (assignmentsExpiring7d) and
# drift / convergence (driftItems, unconvergedItems, convergenceFailures24h) = 33. Same rule: unreadable = left out, never 0.
# The 40-key ceiling is guarded IN CODE before the record is built (Limit-PimUplinkCounts).
# §33.0 MORE TELEMETRY round 2 (2.4.645 candidate, owner "add relevant. i want data"): 7 more = 40, the cap exactly --
# policy quality (rolesWithoutApproval, rolesWithoutMfaOnActivation, maxActivationHours: the per-role summary the
# EntraRolePolicies live read persists, pim.Settings 'RolePolicySummary'), hygiene (accessReviewsOverdue: open review
# campaigns past due, pim.Settings 'AccessReviewCampaigns'; breakGlassAccounts: the list the guards protect), activity
# (approvalMedianMin30d: PIM's own maker / checker requests, requested -> decided) and platform (graphThrottled24h: Graph 429
# retries the background jobs recorded, pim.Settings 'GraphRetryCounts'). And roleAssignmentsOutsidePim is now available
# without a Manager page read: the snapshot job (and the drift job, after it rewrites the managed list) computes the marks.
function Get-PimUplinkAdoptionCountKeys {
    <# PURE. Every adoption key, in the order the heartbeat builds them (a literal: child-scope safe). #>
    return @('managedAdmins', 'managedGroups', 'delegations', 'privilegedRoles', 'eligibleAssignments', 'activeAssignments',
             'azureRoleAssignments', 'activations30d', 'approvals30d', 'accessReviewsCompleted30d', 'managedTenants',
             'hybridAdGroups', 'hybridServers',
             'activations24h', 'activations7d', 'approvalsPending', 'permanentPrivilegedAssignments', 'permanentGlobalAdmins',
             'privilegedGuests', 'privilegedSpns', 'roleAssignmentsOutsidePim', 'assignmentsExpiring7d', 'driftItems',
             'unconvergedItems', 'convergenceFailures24h',
             'rolesWithoutApproval', 'rolesWithoutMfaOnActivation', 'maxActivationHours', 'accessReviewsOverdue',
             'approvalMedianMin30d', 'breakGlassAccounts', 'graphThrottled24h', 'apiAppsNoTokenType', 'signInsIdTokenOnly',
             'portalLimitsReachedDay')
}

function Get-PimUplinkCountsKeyMax {
    <# PURE. Invardia refuses a WHOLE record whose Counts has more than 60 keys (60 since 2026-12-19, confirmed by Invardia 2026-12-27; 40 before). A literal. #>
    return 60
}

function Get-PimUplinkCountsPriority {
    <#
      PURE. Every Counts key the heartbeat may carry, MOST important first (a literal: child-scope safe). Above the cap the
      keys at the END go first; a key not in this list ranks below every listed key (alphabetical among themselves).
      §33.0 round 2: an explicit order by value (Test-PimUplink MT29 pins it to be exactly the 8 + adoption keys) -- the
      size of the install and its standing / unprotected access first, the derivable or short-window numbers last.
      3.1.118: 43 keys, below the cap of 60: nothing is left out today.
    #>
    return @('sqlUsedMb', 'sqlMaxMb', 'users', 'guests', 'servicePrincipals', 'groups', 'usersTotal', 'usersDisabled',
             'managedAdmins', 'managedGroups', 'delegations', 'privilegedRoles', 'eligibleAssignments', 'activeAssignments',
             'permanentGlobalAdmins', 'permanentPrivilegedAssignments', 'roleAssignmentsOutsidePim', 'privilegedGuests', 'privilegedSpns',
             'rolesWithoutApproval', 'rolesWithoutMfaOnActivation', 'breakGlassAccounts',
             'activations30d', 'activations24h', 'activations7d', 'approvalsPending', 'approvals30d',
             'accessReviewsOverdue', 'accessReviewsCompleted30d', 'assignmentsExpiring7d', 'azureRoleAssignments',
             'apiAppsNoTokenType', 'signInsIdTokenOnly', 'portalLimitsReachedDay', 'managedTenants', 'hybridAdGroups', 'hybridServers', 'maxActivationHours', 'graphThrottled24h',
             'convergenceFailures24h', 'driftItems', 'unconvergedItems', 'approvalMedianMin30d')
}

function Limit-PimUplinkCounts {
    <#
      The HARD CAP: a Counts map with at most Get-PimUplinkCountsKeyMax keys. Above it the lowest-priority keys
      (Get-PimUplinkCountsPriority, unknown keys last, then alphabetical) are dropped -- deterministic, the same keys every
      heartbeat -- and ONE Write-Warning names them. $null / empty in = the same out. Never throws.
    #>
    [CmdletBinding()] param([AllowNull()][hashtable]$Counts)
    if ($null -eq $Counts -or $Counts.Count -eq 0) { return $Counts }
    $max = Get-PimUplinkCountsKeyMax
    if ($Counts.Count -le $max) { return $Counts }
    try {
        $prio = @(Get-PimUplinkCountsPriority)
        $rank = @{}; for ($i = 0; $i -lt $prio.Count; $i++) { if (-not $rank.ContainsKey($prio[$i])) { $rank[$prio[$i]] = $i } }
        $ordered = @(@($Counts.Keys) | Sort-Object @{ Expression = { if ($rank.ContainsKey("$_")) { [int]$rank["$_"] } else { [int]::MaxValue } } }, @{ Expression = { "$_" } })
        $keep = @($ordered | Select-Object -First $max)
        $drop = @($ordered | Select-Object -Skip $max)
        $out = @{}; foreach ($k in $keep) { $out["$k"] = $Counts[$k] }
        Write-Warning ("[uplink] the heartbeat's Counts had {0} keys, more than Invardia accepts ({1}) -- left out: {2}" -f $Counts.Count, $max, ($drop -join ', '))
        return $out
    } catch {
        $out = @{}; foreach ($k in @(@($Counts.Keys) | Sort-Object | Select-Object -First $max)) { $out["$k"] = $Counts[$k] }
        return $out
    }
}

function Get-PimUplinkSettingJsonSql {
    <#
      PURE. A T-SQL prelude that reads pim.Settings[<Name>] into @v (JSON text) and @has (1 = the row exists). A value stored
      DOUBLE-encoded (a JSON string whose text is the JSON -- Set-PimSetting with pre-serialised text: ConvergenceState,
      ApprovalRequests, legacy JobRunHistory) is decoded once, inside SQL. Nothing leaves SQL but the caller's scalar.
    #>
    param([Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9.]+$')][string]$Name)
    return "DECLARE @has BIT = CASE WHEN EXISTS (SELECT 1 FROM pim.Settings WHERE Name = N'$Name') THEN 1 ELSE 0 END; DECLARE @v NVARCHAR(MAX) = (SELECT ValueJson FROM pim.Settings WHERE Name = N'$Name'); IF @v IS NOT NULL AND ISJSON(@v) = 0 AND ISJSON(N'[' + @v + N']') = 1 SET @v = (SELECT TOP 1 [value] FROM OPENJSON(N'[' + @v + N']') WHERE [type] = 1);"
}

function Get-PimUplinkConvergenceFailures {
    <#
      PURE. convergenceFailures24h: FAILED verify-convergence runs (Get-PimUplinkRunOutcome = failed: an interrupted or
      throttled run is not one) that finished in the last 24 hours, from the job run history. NOTE the history keeps the
      newest 10 runs per job (PimRunHistoryMax), so at the job's 30-minute cadence this sees ~5 hours at most.
    #>
    param([AllowNull()][object[]]$Runs, [datetime]$NowUtc = [datetime]::UtcNow)
    $cut = $NowUtc.ToUniversalTime().AddHours(-24)
    $n = 0
    foreach ($r in @($Runs)) {
        if ($null -eq $r) { continue }
        $t = "$($r.type)".Trim().ToLowerInvariant(); if (-not $t) { $t = "$($r.name)".Trim().ToLowerInvariant() }
        if ($t -ne 'verify-convergence') { continue }
        $fin = ConvertTo-PimUplinkUtc $r.finishedUtc
        if (-not $fin -or $fin -lt $cut) { continue }
        if ((Get-PimUplinkRunOutcome -Run $r) -eq 'failed') { $n++ }
    }
    return [long]$n
}

function Get-PimUplinkMarksCurrentSql {
    <#
      PURE. §33.0 round 2: a T-SQL CONDITION, true only when the MANAGED marks of snapshot <SnapshotExpr> are CURRENT: they
      were computed (MarksKey set) AFTER the engine's managed list (pim.TenantCache 'managed-live') was last written, and that
      list is COMPLETE. Marks computed with no list, a partial list or an older list are not believed (unknown -> false).
    #>
    param([Parameter(Mandatory)][string]$SnapshotExpr)
    return "ISNULL((SELECT CASE WHEN s.MarksKey IS NOT NULL AND s.MarksUtc >= ml.UpdatedUtc THEN 1 ELSE 0 END FROM pim.ActiveAssignmentSnapshots s CROSS JOIN (SELECT UpdatedUtc FROM pim.TenantCache WHERE Kind = N'managed-live' AND (CASE WHEN ISJSON(ValueJson) = 1 THEN JSON_VALUE(ValueJson, '$.complete') END) = N'true') ml WHERE s.SnapshotId = $SnapshotExpr), 0) = 1"
}

function Get-PimUplinkRolePolicySummaryMaxAgeHours { <# PURE. delta-policies runs every 30 min; older than this = stale = left out. #> return 26 }

function Get-PimUplinkRolePolicySummarySql {
    <#
      PURE. One scalar over pim.Settings 'RolePolicySummary' (Save-PimRolePolicySummary): field <Field> as bigint, only when
      the summary says complete = true and its computedUtc is within Get-PimUplinkRolePolicySummaryMaxAgeHours. No row,
      not JSON, incomplete, stale or a missing field = NULL = the key is left out.
    #>
    param([Parameter(Mandatory)][ValidateSet('withoutApproval', 'withoutMfa', 'maxActivationHours', 'roles')][string]$Field)
    $h = Get-PimUplinkRolePolicySummaryMaxAgeHours
    return "$(Get-PimUplinkSettingJsonSql -Name 'RolePolicySummary') SELECT CASE WHEN @v IS NULL OR ISJSON(@v) = 0 THEN NULL WHEN ISNULL(JSON_VALUE(@v, '$.complete'), N'') <> N'true' THEN NULL WHEN ISNULL(TRY_CONVERT(datetimeoffset, JSON_VALUE(@v, '$.computedUtc')), CAST('0001-01-01' AS datetimeoffset)) < DATEADD(hour, -$h, SYSDATETIMEOFFSET()) THEN NULL ELSE TRY_CAST(JSON_VALUE(@v, '$.$Field') AS bigint) END AS n"
}

function Get-PimUplinkSnapshotKeyParts {
    <# PURE. LITERAL. TRUST-1 round 3 item 4: which active-assignments PARTS (surfaces) each snapshot-based Counts key counts. #>
    return [ordered]@{
        activeAssignments              = @{ parts = @('entra-role', 'azure-rbac') }
        azureRoleAssignments           = @{ parts = @('azure-rbac'); absentToo = $true }
        permanentPrivilegedAssignments = @{ parts = @('entra-role') }
        permanentGlobalAdmins          = @{ parts = @('entra-role') }
        privilegedGuests               = @{ parts = @('entra-role', 'azure-rbac', 'pim-for-groups') }
        privilegedSpns                 = @{ parts = @('entra-role', 'azure-rbac', 'pim-for-groups') }
        roleAssignmentsOutsidePim      = @{ parts = @('entra-role', 'azure-rbac') }
        assignmentsExpiring7d          = @{ parts = @('entra-role', 'azure-rbac', 'pim-for-groups', 'app-permission') }
    }
}

function Get-PimUplinkSnapshotPartsExpr {
    <#
      PURE. TRUST-1 round 5 (G2 / G7 / H9): the SQL expression over pim.TenantCache.ValueJson (active-assignments) that gives the
      header's part lists as ONE JSON text {"u":[partsUnread],"a":[partsAbsent],"c":[{"s":<carried surface>}],"t":"<lastRun.trusted>"}.
      H9 (the cheaper read, chosen): ONLY a TABLE-form header is parsed -- it is small (the rows are in pim.ActiveAssignmentRows).
      The form is told from the first 40 characters (LIKE, no JSON parse); a ONE-DOCUMENT snapshot (up to 22 MB) is never
      parsed here and answers {"doc":true} -- the snapshot-based keys then hold (their rows are in no table generation of that
      document). The LIKE comes BEFORE ISJSON on purpose: ISJSON validates the whole text.
    #>
    return @'
CASE WHEN LEFT(ValueJson, 40) NOT LIKE N'{"rowStore":"table"%' THEN N'{"doc":true}' WHEN ISJSON(ValueJson) = 1 THEN CONCAT(N'{"u":', ISNULL(JSON_QUERY(ValueJson, '$.partsUnread'), N'[]'), N',"a":', ISNULL(JSON_QUERY(ValueJson, '$.partsAbsent'), N'[]'), N',"c":', ISNULL((SELECT JSON_VALUE(c.[value], '$.surface') AS s FROM OPENJSON(ValueJson, '$.carried') c WHERE c.[type] = 5 FOR JSON PATH), N'[]'), N',"t":"', ISNULL(JSON_VALUE(ValueJson, '$.lastRun.trusted'), N''), N'"}') END
'@.Trim()
}

function Get-PimUplinkSnapshotPartsSql {
    <#
      PURE. TRUST-1 round 4 item 15: the stored active-assignments header's part lists, read ONCE per heartbeat (not one per
      Counts key), as ONE scalar (Get-PimUplinkSnapshotPartsExpr: {"u","a","c","t"} or {"doc":true}); no header = no row (NULL).
    #>
    return "SELECT $(Get-PimUplinkSnapshotPartsExpr) AS n FROM pim.TenantCache WHERE Kind = N'active-assignments'"
}

function ConvertFrom-PimUplinkSnapshotParts {
    <#
      PURE. The scalar of Get-PimUplinkSnapshotPartsSql -> @{ unread = [string[]]; absent = [string[]] }. No header at all (NULL)
      = empty lists (each key's own query decides: no complete generation = NULL). Round 5: unread = partsUnread (missing /
      stale) + every CARRIED surface (G7: not read this run) + EVERY part when the newest run was not trusted (G2:
      lastRun.trusted = false -- nothing of the kept generation was read this time). A one-document header ({"doc":true}) or a
      text that does not parse = $null = every snapshot-based key held (fail-safe, G9).
    #>
    param([AllowNull()][object]$Value)
    $o = @{ unread = [string[]]@(); absent = [string[]]@() }
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return $o }
    if ($Value -isnot [string] -or -not "$Value".Trim().StartsWith('{')) { return $null }
    try {
        $j = "$Value" | ConvertFrom-Json
        if ($j.PSObject.Properties['doc']) { return $null }
        $u = [System.Collections.Generic.List[string]]::new()
        foreach ($x in @(@($j.u) + @(@($j.c) | ForEach-Object { if ($null -ne $_ -and $_.PSObject.Properties['s']) { $_.s } }))) { if ("$x".Trim() -and -not $u.Contains("$x".Trim())) { $u.Add("$x".Trim()) } }
        if ($j.PSObject.Properties['t'] -and "$($j.t)" -eq 'false') { foreach ($p in 'entra-role', 'azure-rbac', 'pim-for-groups', 'app-permission') { if (-not $u.Contains($p)) { $u.Add($p) } } }
        $o.unread = $u.ToArray(); $o.absent = [string[]]@(@($j.a) | Where-Object { "$_".Trim() })
    } catch { return $null }
    return $o
}

function Test-PimUplinkSnapshotKeyHeld {
    <#
      PURE. TRUST-1 round 3 item 4 / round 4 item 15 (Invardia: an unreported key is "-", never 0 -- the fleet dashboard SUMS the
      values): is a snapshot-based Counts key LEFT OUT -- one of the parts it counts has no data this run (partsUnread: missing,
      or stale past Get-PimTrustCarryMaxAgeDays); azureRoleAssignments also while Azure is not part of the install (partsAbsent).
      -Parts: ConvertFrom-PimUplinkSnapshotParts; $null = the lists could not be READ = every snapshot key held (fail-safe).
    #>
    param([Parameter(Mandatory)][string]$Key, [AllowNull()][hashtable]$Parts)
    $map = Get-PimUplinkSnapshotKeyParts
    if (-not $map.Contains($Key)) { return $false }
    if ($null -eq $Parts) { return $true }
    $kp = $map[$Key]
    foreach ($s in @($kp.parts)) { if (@($Parts.unread) -contains $s) { return $true }; if ($kp.absentToo -and @($Parts.absent) -contains $s) { return $true } }
    return $false
}

function Get-PimUplinkAdoptionQueries {
    <#
      PURE. key -> one scalar SQL statement (column n). -MspMaster adds managedTenants (a managing install's registry);
      -HybridAd adds hybridAdGroups + hybridServers (the hybrid worker's own records). Every JSON read is guarded by ISJSON
      (JSON_VALUE over text that is not JSON throws, and SQL Server does not promise to short-circuit an AND). A source that
      exists but holds nothing answers NULL where "nothing recorded" is not the same as "none" (no complete active-assignments
      snapshot, no hybrid-worker record) -- NULL = the key is left out.
    #>
    param([switch]$MspMaster, [switch]$HybridAd)
    $j = { param($p) "CASE WHEN ISJSON(DataJson) = 1 THEN LTRIM(RTRIM(JSON_VALUE(DataJson, '$.$p'))) END" }
    $defs = "N'PIM-Definitions-Roles', N'PIM-Definitions-Services', N'PIM-Definitions-Organization', N'PIM-Definitions-Tasks', N'PIM-Definitions-Departments', N'PIM-Definitions-Processes', N'PIM-Definitions-Projects', N'PIM-Definitions-CrossOrg'"
    $snap = "(SELECT MAX(SnapshotId) FROM pim.ActiveAssignmentSnapshots WHERE State = N'complete')"
    $q = [ordered]@{
        # admin rows defined in PIM (Account-Definitions-Admins), not AccountStatus = Deleted
        managedAdmins        = "SELECT COUNT_BIG(*) AS n FROM pim.Rows WHERE Entity = N'Account-Definitions-Admins' AND UPPER(ISNULL($(& $j 'AccountStatus'), N'')) <> N'DELETED'"
        # PIM groups defined (the eight group-definition entities, by GroupName, retired groups excluded) -- the engine's own list
        managedGroups        = "SELECT COUNT_BIG(DISTINCT LOWER(g)) AS n FROM (SELECT $(& $j 'GroupName') AS g, $(& $j 'Lifecycle') AS l FROM pim.Rows WHERE Entity IN ($defs)) x WHERE ISNULL(g, N'') <> N'' AND LOWER(ISNULL(l, N'')) NOT LIKE N'retire%'"
        # delegation rows of every kind (PIM-Assignments-*), not Action = Remove
        delegations          = "SELECT COUNT_BIG(*) AS n FROM pim.Rows WHERE Entity LIKE N'PIM-Assignments-%' AND UPPER(ISNULL($(& $j 'Action'), N'')) <> N'REMOVE'"
        # distinct Entra roles that a (non-Remove) delegation row grants: role -> group, role -> group in an AU, role -> user
        privilegedRoles      = "SELECT COUNT_BIG(DISTINCT LOWER(r)) AS n FROM (SELECT COALESCE(NULLIF($(& $j 'RoleDefinitionName'), N''), $(& $j 'RoleName')) AS r, $(& $j 'Action') AS a FROM pim.Rows WHERE Entity IN (N'PIM-Assignments-Roles-Groups', N'PIM-Assignments-Roles-AUs', N'PIM-Assignments-Roles-Direct')) x WHERE ISNULL(r, N'') <> N'' AND UPPER(ISNULL(a, N'')) <> N'REMOVE'"
        # eligible assignments PIM manages, confirmed in the tenant by the engine (the active-assignments read holds ACTIVE ones only)
        eligibleAssignments  = "SELECT COUNT_BIG(*) AS n FROM pim.ManagedKeys WHERE [Key] LIKE N'%|eligible'"
        # the active ROLE assignments of the last complete tenant-wide read: Entra roles + Azure RBAC. 2.4.650 (owner 2026-10-18,
        # wizard "Roles only + groups separate"): PIM-for-Groups memberships are NOT role assignments -- at schools they are ~98%
        # of the rows (one install 514k), so the fleet showed 837k "active assignments" for ~17k real ones. The group
        # memberships stay visible per kind in the Security record (domains: pim-for-groups).
        activeAssignments    = "SELECT CASE WHEN $snap IS NULL THEN NULL ELSE (SELECT COUNT_BIG(*) FROM pim.ActiveAssignmentRows WHERE SnapshotId = $snap AND State = N'active' AND Kind IN (N'entra-role', N'azure-rbac')) END AS n"
        azureRoleAssignments = "SELECT CASE WHEN $snap IS NULL THEN NULL ELSE (SELECT COUNT_BIG(*) FROM pim.ActiveAssignmentRows WHERE SnapshotId = $snap AND State = N'active' AND Kind = N'azure-rbac') END AS n"
        # the activation ledger (pim.ImpactActivations: every time-bound active assignment the snapshot job saw, once) -- by start
        activations30d       = "SELECT COUNT_BIG(*) AS n FROM pim.ImpactActivations WHERE StartUtc >= DATEADD(day, -30, SYSUTCDATETIME())"
        # approval decisions in the audit trail (approved / denied requests, approved mass-change holds) -- the Dashboard's rule
        approvals30d         = "SELECT COUNT_BIG(*) AS n FROM pim.AuditEvents WHERE Ts >= DATEADD(day, -30, SYSUTCDATETIME()) AND (Action IN (N'approval.request.approved', N'approval.request.denied') OR Action LIKE N'%.policy.masschange.approved')"
        # review decisions in the audit trail (access-review decision, company-review answer, owner keep / remove / extend)
        accessReviewsCompleted30d = "SELECT COUNT_BIG(*) AS n FROM pim.AuditEvents WHERE Ts >= DATEADD(day, -30, SYSUTCDATETIME()) AND Action IN (N'access-review.decision', N'company-review.answer', N'owner.keep', N'owner.remove', N'owner.extend')"
        # §33.0 MORE TELEMETRY -- the activation ledger by start, the last day / week
        activations24h       = "SELECT COUNT_BIG(*) AS n FROM pim.ImpactActivations WHERE StartUtc >= DATEADD(hour, -24, SYSUTCDATETIME())"
        activations7d        = "SELECT COUNT_BIG(*) AS n FROM pim.ImpactActivations WHERE StartUtc >= DATEADD(day, -7, SYSUTCDATETIME())"
        # PIM's own maker / checker queue (pim.Settings 'ApprovalRequests', a JSON array; status Pending). No row = an empty
        # queue (Get-PimApprovalRequests reads it the same way); a value that is not JSON = left out.
        approvalsPending     = "$(Get-PimUplinkSettingJsonSql -Name 'ApprovalRequests') SELECT CASE WHEN @v IS NULL THEN CAST(0 AS bigint) WHEN ISJSON(@v) = 0 THEN NULL ELSE (SELECT COUNT_BIG(*) FROM OPENJSON(@v) j WHERE j.[type] = 5 AND UPPER(ISNULL(CASE WHEN j.[type] = 5 THEN JSON_VALUE(j.[value], '$.status') END, N'')) = N'PENDING') END AS n"
        # standing access from the last COMPLETE active-assignments snapshot: Entra role assignments with no end date
        permanentPrivilegedAssignments = "SELECT CASE WHEN $snap IS NULL THEN NULL ELSE (SELECT COUNT_BIG(*) FROM pim.ActiveAssignmentRows WHERE SnapshotId = $snap AND State = N'active' AND Kind = N'entra-role' AND EndUtc IS NULL) END AS n"
        # ... of the Global Administrator role (template id 62e90394-...): the row's managed identity r|<principal>|<role>|<scope>
        permanentGlobalAdmins = "SELECT CASE WHEN $snap IS NULL THEN NULL ELSE (SELECT COUNT_BIG(*) FROM pim.ActiveAssignmentRows WHERE SnapshotId = $snap AND State = N'active' AND Kind = N'entra-role' AND EndUtc IS NULL AND IdentityKey LIKE N'r|%|62e90394-69f5-4237-9190-012177145e10|%') END AS n"
        # distinct guests (#EXT# in the UPN -- counted IN SQL, no UPN leaves) / service principals holding any active assignment
        privilegedGuests     = "SELECT CASE WHEN $snap IS NULL THEN NULL ELSE (SELECT COUNT_BIG(DISTINCT LOWER(PrincipalId)) FROM pim.ActiveAssignmentRows WHERE SnapshotId = $snap AND State = N'active' AND Kind <> N'app-permission' AND PrincipalUpn LIKE N'%#EXT#%' AND ISNULL(PrincipalId, N'') <> N'') END AS n"
        privilegedSpns       = "SELECT CASE WHEN $snap IS NULL THEN NULL ELSE (SELECT COUNT_BIG(DISTINCT LOWER(PrincipalId)) FROM pim.ActiveAssignmentRows WHERE SnapshotId = $snap AND State = N'active' AND Kind <> N'app-permission' AND PrincipalKind = N'servicePrincipal' AND ISNULL(PrincipalId, N'') <> N'') END AS n"
        # rows not managed by PIM (Managed = 0) -- only once the snapshot's marks were computed (MarksKey set), else unknown
        # §33.0 round 2: only while the marks are CURRENT (Get-PimUplinkMarksCurrentSql: computed, from a COMPLETE managed
        # list, after that list was last written) -- marks from no list / an older list would count managed rows as outside
        # 2.4.650: ROLE assignments only (Entra roles + Azure RBAC), as the key says -- not group memberships (see activeAssignments)
        roleAssignmentsOutsidePim = "SELECT CASE WHEN $snap IS NULL OR NOT $(Get-PimUplinkMarksCurrentSql -SnapshotExpr $snap) THEN NULL ELSE (SELECT COUNT_BIG(*) FROM pim.ActiveAssignmentRows WHERE SnapshotId = $snap AND State = N'active' AND Managed = 0 AND Kind IN (N'entra-role', N'azure-rbac')) END AS n"
        assignmentsExpiring7d = "SELECT CASE WHEN $snap IS NULL THEN NULL ELSE (SELECT COUNT_BIG(*) FROM pim.ActiveAssignmentRows WHERE SnapshotId = $snap AND State = N'active' AND EndUtc >= SYSUTCDATETIME() AND EndUtc < DATEADD(day, 7, SYSUTCDATETIME())) END AS n"
        # the drift document's own total (pim.TenantCache kind 'drift'); no document = left out. TRUST-1 gap 2 (i): ONLY from a
        # FULLY CHECKED drift run -- ok = true (no scope failed) and no scope NOT CHECKED for a data reason (a scope whose
        # feature is off for this install, skippedFeature set, is not part of this install's check and does not count -- point 7)
        # and no scope CARRIED from an earlier run (gap 4) -- else NULL = left out: the total of a partial run is not today's drift.
        # Round 5 G2: and NOT while the newest run failed (lastRun.trusted = false: the kept document is not today's either).
        driftItems           = "SELECT CASE WHEN d.j IS NULL THEN NULL WHEN ISNULL(CASE WHEN ISJSON(d.j) = 1 THEN JSON_VALUE(d.j, '$.ok') END, N'') <> N'true' THEN NULL WHEN ISNULL(CASE WHEN ISJSON(d.j) = 1 THEN JSON_VALUE(d.j, '$.lastRun.trusted') END, N'') = N'false' THEN NULL WHEN EXISTS (SELECT 1 FROM OPENJSON(d.j, '$.scopes') s WHERE s.[type] = 5 AND ((ISNULL(CASE WHEN s.[type] = 5 THEN JSON_VALUE(s.[value], '$.checked') END, N'false') <> N'true' AND ISNULL(CASE WHEN s.[type] = 5 THEN JSON_VALUE(s.[value], '$.skippedFeature') END, N'') = N'') OR ISNULL(CASE WHEN s.[type] = 5 THEN JSON_VALUE(s.[value], '$.carried') END, N'false') = N'true')) THEN NULL ELSE TRY_CAST(CASE WHEN ISJSON(d.j) = 1 THEN JSON_VALUE(d.j, '$.total') END AS bigint) END AS n FROM (SELECT CASE WHEN ISJSON(ValueJson) = 1 THEN ValueJson END AS j FROM pim.TenantCache WHERE Kind = N'drift') d"
        # items verify-convergence holds as not yet converged (pim.Settings 'ConvergenceState' firstSeen map); never ran = left out
        unconvergedItems     = "$(Get-PimUplinkSettingJsonSql -Name 'ConvergenceState') SELECT CASE WHEN @has = 0 OR @v IS NULL OR ISJSON(@v) = 0 THEN NULL ELSE (SELECT COUNT_BIG(*) FROM OPENJSON(@v, '$.firstSeen')) END AS n"
        # §33.0 round 2 -- policy quality from the per-role summary the EntraRolePolicies live read persists
        # (pim.Settings 'RolePolicySummary', Save-PimRolePolicySummary): only a COMPLETE read of the last 26 hours
        rolesWithoutApproval        = (Get-PimUplinkRolePolicySummarySql -Field 'withoutApproval')
        rolesWithoutMfaOnActivation = (Get-PimUplinkRolePolicySummarySql -Field 'withoutMfa')
        maxActivationHours          = (Get-PimUplinkRolePolicySummarySql -Field 'maxActivationHours')
        # open access-review campaigns past their due date (pim.Settings 'AccessReviewCampaigns', the access-review-cycle
        # job's own document). No row = no campaign ever started = 0; a value that is not JSON = left out.
        accessReviewsOverdue = "$(Get-PimUplinkSettingJsonSql -Name 'AccessReviewCampaigns') SELECT CASE WHEN @v IS NULL THEN CAST(0 AS bigint) WHEN ISJSON(@v) = 0 THEN NULL ELSE (SELECT COUNT_BIG(*) FROM OPENJSON(@v, '$.campaigns') c WHERE c.[type] = 5 AND LOWER(ISNULL(CASE WHEN c.[type] = 5 THEN JSON_VALUE(c.[value], '$.status') END, N'')) = N'open' AND TRY_CONVERT(datetimeoffset, CASE WHEN c.[type] = 5 THEN JSON_VALUE(c.[value], '$.dueUtc') END) < SYSDATETIMEOFFSET()) END AS n"
        # the median minutes from requested to decided of PIM's own maker / checker requests (pim.Settings 'ApprovalRequests')
        # decided in the last 30 days; nothing decided = left out (no median of nothing)
        approvalMedianMin30d = "$(Get-PimUplinkSettingJsonSql -Name 'ApprovalRequests') SELECT CASE WHEN @v IS NULL OR ISJSON(@v) = 0 THEN NULL ELSE (SELECT TOP 1 CAST(ROUND(PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY d.m) OVER (), 0) AS bigint) FROM (SELECT DATEDIFF(second, x.r, x.dd) / 60.0 AS m FROM (SELECT TRY_CONVERT(datetimeoffset, CASE WHEN j.[type] = 5 THEN JSON_VALUE(j.[value], '$.requestedUtc') END) AS r, TRY_CONVERT(datetimeoffset, CASE WHEN j.[type] = 5 THEN JSON_VALUE(j.[value], '$.decidedUtc') END) AS dd FROM OPENJSON(@v) j) x WHERE x.r IS NOT NULL AND x.dd IS NOT NULL AND x.dd >= x.r AND x.dd >= DATEADD(day, -30, SYSDATETIMEOFFSET())) d) END AS n"
        # Graph 429 retries recorded by the background jobs (pim.Settings 'GraphRetryCounts' hourly buckets, Save-PimRestRetryCounts)
        # in the last 24 hours. The record is written only when a retry was counted, so no row = none recorded = 0 (as an empty
        # approval queue is 0); a value that is not JSON = left out. Scope: the tick's job processes (not the Manager's calls).
        graphThrottled24h    = "$(Get-PimUplinkSettingJsonSql -Name 'GraphRetryCounts') SELECT CASE WHEN @v IS NULL THEN CAST(0 AS bigint) WHEN ISJSON(@v) = 0 THEN NULL ELSE ISNULL((SELECT SUM(ISNULL(TRY_CAST(CASE WHEN h.[type] = 5 THEN JSON_VALUE(h.[value], '$.r429') END AS bigint), 0)) FROM OPENJSON(@v, '$.hours') h WHERE TRY_CONVERT(datetimeoffset, h.[key]) >= DATEADD(hour, -24, SYSDATETIMEOFFSET())), CAST(0 AS bigint)) END AS n"
    }

    # TOKEN-FINDINGS-3118 (3): the allowed applications that called the request API without the claim idtyp today or yesterday (pim.Settings
    # 'RfaTokenTypes', written by rfa-sync). No record (no request portal), not JSON, or not read since yesterday = LEFT OUT, never 0:
    # Invardia turns the warning into a refusal only when every installation has reported 0 for 14 days.
    $q['apiAppsNoTokenType'] = "$(Get-PimUplinkSettingJsonSql -Name 'RfaTokenTypes') SELECT CASE WHEN @v IS NULL OR ISJSON(@v) = 0 THEN NULL WHEN ISNULL(TRY_CONVERT(date, JSON_VALUE(@v, '$.checkedDay')), '19000101') < CAST(DATEADD(day, -1, SYSUTCDATETIME()) AS date) THEN NULL WHEN JSON_QUERY(@v, '$.without') IS NULL THEN NULL ELSE (SELECT COUNT_BIG(*) FROM OPENJSON(@v, '$.without')) END AS n"
    # DEV-PIM-CALLER-FACTS: people the ID token had to vouch for on the last day anyone signed in (pim.Settings 'SignInTokenTypes', written by
    # the Manager). Nobody signed in since the update, or not readable = LEFT OUT, never 0. An unused install keeps its last number.
    $q['signInsIdTokenOnly'] = "$(Get-PimUplinkSettingJsonSql -Name 'SignInTokenTypes') SELECT CASE WHEN @v IS NULL THEN NULL WHEN ISJSON(@v) = 0 THEN NULL WHEN TRY_CONVERT(date, JSON_VALUE(@v, '$.day')) IS NULL THEN NULL ELSE TRY_CAST(JSON_VALUE(@v, '$.people') AS bigint) END AS n"
    # RFA-PIN-LOG-1: limits and locks the request portal reached on the last whole day (pim.Settings 'RfaLimitsReached', written by rfa-sync).
    # No request portal, not read since yesterday, or the day was not counted from its start = LEFT OUT, never 0.
    $q['portalLimitsReachedDay'] = "$(Get-PimUplinkSettingJsonSql -Name 'RfaLimitsReached') SELECT CASE WHEN @v IS NULL THEN NULL WHEN ISJSON(@v) = 0 THEN NULL WHEN ISNULL(TRY_CONVERT(date, JSON_VALUE(@v, '$.checkedDay')), '19000101') < CAST(DATEADD(day, -1, SYSUTCDATETIME()) AS date) THEN NULL ELSE TRY_CAST(JSON_VALUE(@v, '$.count') AS bigint) END AS n"
    if ($MspMaster) { $q['managedTenants'] = 'SELECT COUNT_BIG(*) AS n FROM platform.Tenants WHERE Enabled = 1' }
    if ($HybridAd) {
        # the AD groups the worker keeps in sync: its sync memory (pim.Settings 'HybridAdSyncMemory.<job>.<bucket>', '$.g' = one
        # entry per AD group). No memory record at all = the worker never ran = left out.
        $q['hybridAdGroups'] = "SELECT CASE WHEN COUNT(*) = 0 THEN NULL ELSE COUNT_BIG(DISTINCT j.[key]) END AS n FROM pim.Settings s OUTER APPLY OPENJSON(CASE WHEN ISJSON(s.ValueJson) = 1 THEN s.ValueJson END, '$.g') j WHERE s.Name LIKE N'HybridAdSyncMemory.%'"
        # the servers the worker lists (pim.TenantCache 'ad-servers' items); no list = left out
        $q['hybridServers']  = "SELECT (SELECT COUNT_BIG(*) FROM OPENJSON(CASE WHEN ISJSON(t.ValueJson) = 1 THEN t.ValueJson END, '$.items')) AS n FROM pim.TenantCache t WHERE t.Kind = N'ad-servers' AND ISJSON(t.ValueJson) = 1"
    }
    return $q
}

function Get-PimUplinkAdoptionCounts {
    <#
      PIM 100.128. Runs each adoption query on its own (one unreadable source never hides the others) and returns
      @{ key = [long] } with ONLY the readable keys ($null when none was). -Query { param($Name, $Sql) } returns the scalar
      (the job binds Invoke-PimSqlScalar on the store's MI connection; tests pass a stub over seeded data). A throw, NULL /
      DBNull, a non-number or a negative = that key LEFT OUT. Never throws.
      -Runs (§33.0 MORE TELEMETRY): the job run history the caller READ (Get-PimJobRunHistory) -> convergenceFailures24h
      (Get-PimUplinkConvergenceFailures). $null = the history could not be read = that key left out.
      -BreakGlassAccounts (§33.0 round 2): the number of entries on the break-glass list the guards protect, as the caller
      READ it (Get-PimUplinkBreakGlassCount); $null = unreadable = left out.
    #>
    param([Parameter(Mandatory)][scriptblock]$Query, [switch]$MspMaster, [switch]$HybridAd, [AllowNull()][object[]]$Runs = $null, [datetime]$NowUtc = [datetime]::UtcNow,
          [AllowNull()][object]$BreakGlassAccounts = $null)
    $out = @{}
    if ($null -ne $Runs) { try { $out['convergenceFailures24h'] = [long](Get-PimUplinkConvergenceFailures -Runs $Runs -NowUtc $NowUtc) } catch { } }
    if ($null -ne $BreakGlassAccounts) { $bgN = 0L; if ([long]::TryParse("$BreakGlassAccounts", [ref]$bgN) -and $bgN -ge 0) { $out['breakGlassAccounts'] = $bgN } }
    try {
        $qs = Get-PimUplinkAdoptionQueries -MspMaster:$MspMaster -HybridAd:$HybridAd
        # TRUST-1 round 4 item 15: the snapshot header's part lists, read ONCE (not per key); a key whose part has no data this run is
        # LEFT OUT (never 0 -- Test-PimUplinkSnapshotKeyHeld). Round 5 G9: a read of the lists that FAILS = $parts = $null = EVERY
        # snapshot-based key held (fail-safe; the other keys still go) -- never "no lists, each key decides".
        $parts = $null
        try { $pv = & $Query 'snapshotParts' (Get-PimUplinkSnapshotPartsSql); $pv = @($pv) | Select-Object -First 1; if ($null -ne $pv -and $pv -isnot [string] -and $pv -isnot [ValueType] -and $pv -isnot [System.DBNull]) { $pv = Get-PimUplinkField $pv 'n' }; $parts = ConvertFrom-PimUplinkSnapshotParts -Value $pv } catch { $parts = $null }
        foreach ($k in @($qs.Keys)) {
            if (Test-PimUplinkSnapshotKeyHeld -Key "$k" -Parts $parts) { continue }
            $v = $null
            try { $v = & $Query "$k" "$($qs[$k])" } catch { continue }
            $v = @($v) | Select-Object -First 1
            if ($null -ne $v -and -not ($v -is [System.DBNull]) -and -not ($v -is [string]) -and -not ($v -is [ValueType])) { $v = Get-PimUplinkField $v 'n' }
            if ($null -eq $v -or $v -is [System.DBNull]) { continue }
            $n = 0L
            if (-not [long]::TryParse("$v", [System.Globalization.NumberStyles]::Integer, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$n) -or $n -lt 0) { continue }
            $out["$k"] = $n
        }
    } catch { }
    if ($out.Count -eq 0) { return $null }
    return $out
}

function Get-PimUplinkBreakGlassCount {
    <#
      §33.0 round 2. breakGlassAccounts: how many entries the break-glass list holds -- what the guards protect (the SQL list
      unioned with the legacy setting, Get-PimBreakGlassAccountStatus). A count only; no entry leaves. $null when the list
      cannot be read (a store that should be there and was not read) or the reader is not loaded. Never throws.
      -Status: test seam (the verdict object).
    #>
    param([AllowNull()][object]$Status = $null)
    try {
        if ($null -eq $Status) {
            if (-not (Get-Command Get-PimBreakGlassAccountStatus -ErrorAction SilentlyContinue)) { return $null }
            $Status = Get-PimBreakGlassAccountStatus
        }
        if ($null -eq $Status) { return $null }
        if ([bool](Get-PimUplinkField $Status 'storeConfigured') -and -not [bool](Get-PimUplinkField $Status 'storeOk')) { return $null }
        $acc = @(@(Get-PimUplinkField $Status 'accounts') | Where-Object { $null -ne $_ -and "$_".Trim() -and "$_" -notmatch '^\s*<' })
        return [long]$acc.Count
    } catch { return $null }
}

function Get-PimUplinkField {
    # A property of a PSCustomObject / DataRow-like object or a dictionary, $null when absent (PIM-Uplink.ps1 stands alone).
    param([AllowNull()][object]$Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] }; return $null }
    $p = $Object.PSObject.Properties[$Name]; if ($p) { return $p.Value }
    return $null
}

# PIM 100.56 / framework §8.9 ENDPOINTS (owner 2026-10-10, via Invardia: "it would be great that the url for the customers env
# is included in the email so i dont have to find it"): the IDENTIFIED heartbeat carries Endpoints [ { kind; url; label? } ].
# Invardia (packages/core endpoints.ts) refuses the WHOLE report on one bad entry -- so PIM checks every entry to the same rules
# first and leaves a bad one out: kind from the closed list and at most once, https, a DNS host, no user / password, no query
# string or fragment (secrets travel there), no white space / quotes, at most 400 characters, at most 12 entries; label at most
# 60 characters without control characters or < >. PIM adds: never an '.internal.' host (an internal Container Apps environment
# is unreachable from Invardia), never localhost / an IP / a single-label or .local name.
$script:PimUplinkEndpointKinds = @('manager', 'portal', 'api', 'activator', 'mcp', 'webapp')
$script:PimUplinkMaxEndpoints = 12

function ConvertTo-PimUplinkEndpointUrl {
    <# PURE. The url as sent (trailing '/' removed), or '' when Invardia would refuse it or it is not reachable from outside. #>
    param([AllowNull()][object]$Url)
    if ($Url -isnot [string]) { return '' }
    $s = $Url.Trim().TrimEnd('/')
    if (-not $s -or $s.Length -gt 400 -or $s -notmatch '^(?i)https://') { return '' }
    foreach ($ch in $s.ToCharArray()) { if ([int]$ch -le 32 -or [int]$ch -gt 126 -or '"''<>\`{}|^?#'.IndexOf($ch) -ge 0) { return '' } }
    $u = $null
    if (-not [Uri]::TryCreate($s, [UriKind]::Absolute, [ref]$u)) { return '' }
    if ($u.Scheme -ne 'https' -or -not $u.Host -or "$($u.UserInfo)" -or "$($u.Query)" -or "$($u.Fragment)") { return '' }
    $h = $u.Host.ToLowerInvariant()
    if ($u.HostNameType -ne [UriHostNameType]::Dns -or $h -notmatch '\.' -or $h -match '(^|\.)internal(\.|$)' -or $h -match '(^|\.)localhost$' -or $h -match '\.local$') { return '' }
    return $s
}

function Select-PimUplinkEndpoints {
    <#
      PURE. The Endpoints list as sent: each entry { kind; url; label? } (a dictionary or an object) checked; a bad entry is LEFT
      OUT (never sent -- one bad entry refuses Invardia's whole report); a kind already listed is left out (first wins); at most
      -Max (12). Returns an array of [pscustomobject] (empty when nothing is valid). Never throws.
    #>
    param([AllowNull()][object[]]$Endpoints = @(), [int]$Max = $script:PimUplinkMaxEndpoints)
    $out = New-Object System.Collections.Generic.List[object]
    if ($Max -le 0 -or $Max -gt 12) { $Max = 12 }
    foreach ($e in @($Endpoints)) {
        if ($null -eq $e -or $out.Count -ge $Max) { continue }
        try {
            $k = "$(Get-PimUplinkField $e 'kind')".Trim().ToLowerInvariant()
            if ($k -notin @('manager', 'portal', 'api', 'activator', 'mcp', 'webapp')) { continue }   # literal: child-scope safe
            if (@($out | Where-Object { $_.kind -eq $k }).Count) { continue }
            $url = ConvertTo-PimUplinkEndpointUrl (Get-PimUplinkField $e 'url')
            if (-not $url) { continue }
            $o = [ordered]@{ kind = $k; url = $url }
            $lab = Get-PimUplinkField $e 'label'
            if ($lab -is [string] -and $lab.Trim() -and $lab.Trim().Length -le 60 -and $lab -notmatch '[\x00-\x1f<>]') { $o['label'] = $lab.Trim() }
            $out.Add([pscustomobject]$o)
        } catch { continue }
    }
    # Unrolled on purpose: every caller wraps the call in @(); 'return , $arr' would nest the list inside one element.
    return $out.ToArray()
}

function ConvertTo-PimUplinkResourceGroup {
    <# PURE. ENDPOINTS (HEARTBEAT-FIELDS v14): a resource group name as Invardia takes it (Azure's own rule: 1-90 letters, digits, . _ - ( ), not
       ending in '.'), else '' (left out). An ARM path gives its group. #>
    param([AllowNull()][object]$Value)
    $s = "$Value".Trim()
    if ($s -match '(?i)^/subscriptions/[^/]+/resourceGroups/([^/]+)') { $s = $Matches[1] }
    if ($s -notmatch '^[A-Za-z0-9._()-]{1,90}$' -or $s.EndsWith('.')) { return '' }
    return $s
}

function Get-PimUplinkResourceGroup {
    <# ENDPOINTS: the install's own resource group from what it ALREADY records (no ARM read in the tick): the updater's last run record
       (UpdateState.setupFacts.resourceGroup), else the install facts (pim.Settings 'AsBuiltInstallFacts'). '' = not known. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$GetSetting, [AllowNull()][object]$UpdateState = $null)
    try { $v = ConvertTo-PimUplinkResourceGroup (Get-PimUplinkField (Get-PimUplinkField (ConvertFrom-PimUplinkStoredValue $UpdateState) 'setupFacts') 'resourceGroup'); if ($v) { return $v } } catch { }
    try { return (ConvertTo-PimUplinkResourceGroup (Get-PimUplinkField (ConvertFrom-PimUplinkStoredValue (& $GetSetting 'AsBuiltInstallFacts')) 'resourceGroup')) } catch { return '' }
}

function New-PimUplinkEndpoints {
    <#
      PURE. What PIM has, as the §8.9 list: the hosted Manager (kind manager), the RFA portal (kind portal, label 'RFA portal')
      when the broker is deployed, the access request API on that broker (kind api, <portal>/api/v1) when 'api.broker' is on,
      the MCP server on the Manager (kind mcp, <manager>/mcp) when 'mcp.server' is on. The Activator backend is an app
      registration -- no url; PIM has no web app. A missing / unusable url leaves that entry (and what hangs off it) out.
    #>
    param([string]$ManagerUrl = '', [string]$RfaPortalUrl = '', [bool]$ApiEnabled = $false, [bool]$McpEnabled = $false)
    $m = ConvertTo-PimUplinkEndpointUrl "$ManagerUrl".Trim().Trim('"')
    $p = ConvertTo-PimUplinkEndpointUrl "$RfaPortalUrl".Trim().Trim('"')
    $c = New-Object System.Collections.Generic.List[object]
    if ($m) { $c.Add(@{ kind = 'manager'; url = $m; label = 'PIM Manager' }) }
    if ($p) { $c.Add(@{ kind = 'portal'; url = $p; label = 'RFA portal' }) }
    if ($p -and $ApiEnabled) { $c.Add(@{ kind = 'api'; url = "$p/api/v1"; label = 'Access request API' }) }
    if ($m -and $McpEnabled) { $c.Add(@{ kind = 'mcp'; url = "$m/mcp"; label = 'MCP server' }) }
    return @(Select-PimUplinkEndpoints -Endpoints $c.ToArray())
}

function Get-PimUplinkEndpoints {
    <#
      PIM 100.56. The environment's endpoints from what it ALREADY records -- no ARM read in the tick:
        manager  pim.Settings 'ManagerUrl' (the hosted Manager writes its own public address there on its first signed-in
                 request: the custom hostname when one is set, else the ingress FQDN -- R25-14 / §80.1), else the mail-link
                 resolver Get-PimPortalBaseUrl, else env PIM_MANAGER_URL;
        portal   pim.Settings 'RfaSettings'.portalUrl (written by Deploy-PimRfaBroker / Settings > RFA broker & API);
        api/mcp  the features 'api.broker' / 'mcp.server' (-FeatureOn { param($Key) } -> bool; default Test-PimFeatureAvailable).
      Never throws: anything unreadable is left out.
    #>
    param([Parameter(Mandatory)][scriptblock]$GetSetting, [scriptblock]$FeatureOn = $null)
    $mgr = ''; $portal = ''; $api = $false; $mcp = $false
    try { $v = & $GetSetting 'ManagerUrl'; if ($v -is [string]) { $mgr = $v.Trim().Trim('"') } } catch { }
    if (-not $mgr -and (Get-Command Get-PimPortalBaseUrl -ErrorAction SilentlyContinue)) { try { $mgr = "$(Get-PimPortalBaseUrl)" } catch { } }
    if (-not $mgr -and "$env:PIM_MANAGER_URL".Trim()) { $mgr = "$env:PIM_MANAGER_URL".Trim() }
    try {
        $rs = & $GetSetting 'RfaSettings'
        if ($rs -is [string] -and $rs.Trim().StartsWith('{')) { $rs = $rs | ConvertFrom-Json }
        $pu = Get-PimUplinkField $rs 'portalUrl'; if ($pu -is [string]) { $portal = $pu.Trim() }
    } catch { }
    if (-not $FeatureOn) { $FeatureOn = { param($k) [bool]((Get-Command Test-PimFeatureAvailable -ErrorAction SilentlyContinue) -and (Test-PimFeatureAvailable -Key $k -Quiet)) } }
    try { $api = [bool](& $FeatureOn 'api.broker') } catch { $api = $false }
    try { $mcp = [bool](& $FeatureOn 'mcp.server') } catch { $mcp = $false }
    return @(New-PimUplinkEndpoints -ManagerUrl $mgr -RfaPortalUrl $portal -ApiEnabled $api -McpEnabled $mcp)
}

# PIM 100.102 GUARD TELEMETRY: CLEARED + ACTIVE NOW (owner 2026-10-12, looking at Invardia's health view of a customer hours
# after the guard was cleared: "status in invardia is not updated correctly ... i cannot trust the data ... it must be
# telemetry based"). PIM only ever said that a guard TRIPPED. Invardia's contract (same endpoint, Schema 2, both optional):
#   1. the IDENTIFIED heartbeat carries ActiveGuards [ { id; outcome; severity; sinceUtc? } ] -- what is held RIGHT NOW. The
#      list IS the state at Invardia ([] = nothing is held; the field left out = nothing changes). A malformed list (an
#      unknown outcome / severity, a duplicate id, more than 50 items) makes Invardia refuse the WHOLE heartbeat with 422, so
#      New-PimUplinkActiveGuards makes that impossible: unique ids, values from the closed lists only, at most 50.
#   2. a guard that was reported and is no longer held gets ONE Kind 'guard' record with GuardOutcome 'cleared'
#      (New-PimUplinkGuardClearedRecord), ClearedUtc = now and ClearedBy only where the stored state proves it.
# READ-ONLY: nothing here changes what a guard does, or when a hold is recorded or cleared.
# The state is the install's own: pim.Settings 'GuardHolds' { holds: [...] } (PIM-GuardRelease.ps1) and the policy change sets
# held for approval, pim.Settings '<prefix>MassHold' (PIM-EngineProviders.ps1). The setting names are literals here (this file
# stands alone; Test-PimUplink pins them to the engine's own specs).
$script:PimUplinkMaxActiveGuards = 50

function Get-PimUplinkGuardId {
    <# PURE. A guard id as sent: lower-case, ^[a-z0-9][a-z0-9.-]{0,99}$ -- or '' (never sent). #>
    param([AllowNull()][object]$Value)
    $id = "$Value".Trim().ToLowerInvariant()
    if ($id -cnotmatch '^[a-z0-9][a-z0-9.-]{0,99}$') { return '' }
    return $id
}

function ConvertTo-PimUplinkUtc {
    <# PURE. A stored time (ISO text, or the DateTime PowerShell 7's ConvertFrom-Json makes of it) as a UTC [datetime], or $null. #>
    param([AllowNull()][object]$Value)
    try {
        if ($null -eq $Value) { return $null }
        if ($Value -is [datetime]) { if ($Value.Kind -eq [DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc) }; return $Value.ToUniversalTime() }
        if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime }
        $s = "$Value".Trim(); if (-not $s) { return $null }
        return [datetimeoffset]::Parse($s, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal).UtcDateTime
    } catch { return $null }
}

function ConvertTo-PimUplinkGuardOutcome {
    <#
      PURE. Invardia's closed list: halted | refused | held | skipped | warning. A value from the list is kept; anything else
      is mapped to the nearest one (a word that starts like one of them), else -Default (a hold = 'held'). Never sent raw.
    #>
    param([AllowNull()][object]$Value, [string]$Default = 'held')
    $v = "$Value".Trim().ToLowerInvariant()
    if ($v -in @('halted', 'refused', 'held', 'skipped', 'warning')) { return $v }
    if ($v -match '^(halt|stop|abort|block)') { return 'halted' }
    if ($v -match '^(refus|den|reject)') { return 'refused' }
    if ($v -match '^(hold|pend|wait)') { return 'held' }
    if ($v -match '^skip') { return 'skipped' }
    if ($v -match '^warn') { return 'warning' }
    $d = "$Default".Trim().ToLowerInvariant()
    if ($d -in @('halted', 'refused', 'held', 'skipped', 'warning')) { return $d }
    return 'held'
}

function ConvertTo-PimUplinkGuardSeverity {
    <#
      PURE. Invardia's closed list: critical | warning. A value from the list is kept; a word that means one of them is
      mapped; anything else follows the outcome exactly like a trip record does (halted / refused = critical, else warning).
    #>
    param([AllowNull()][object]$Value, [string]$Outcome = 'held')
    $v = "$Value".Trim().ToLowerInvariant()
    if ($v -in @('critical', 'warning')) { return $v }
    if ($v -match '^(crit|fatal|error|high)') { return 'critical' }
    if ($v -match '^(warn|info|low|medium|notice)') { return 'warning' }
    if ("$Outcome".Trim().ToLowerInvariant() -in @('halted', 'refused')) { return 'critical' }
    return 'warning'
}

function ConvertTo-PimUplinkGuardTripMap {
    <# PURE. pim.Settings 'GuardTrips' (an object, a dictionary or JSON text) as a hashtable guard id -> its trip entry. #>
    param([AllowNull()][object]$Trips)
    $m = @{}
    if ($null -eq $Trips) { return $m }
    $src = $Trips
    if ($src -is [string]) { try { $src = $src | ConvertFrom-Json } catch { return $m } }
    if ($null -eq $src) { return $m }
    $items = if ($src -is [System.Collections.IDictionary]) { @($src.Values) } else { @($src.PSObject.Properties | ForEach-Object { $_.Value }) }
    foreach ($e in $items) {
        if ($null -eq $e) { continue }
        $id = Get-PimUplinkGuardId (Get-PimUplinkField $e 'guardId')
        if ($id) { $m[$id] = $e }
    }
    return $m
}

function New-PimUplinkActiveGuards {
    <#
      PURE. PIM 100.102. The heartbeat's ActiveGuards from the install's own state:
        -Holds      the entries of pim.Settings 'GuardHolds' (guardId, scope, firstSeenUtc, ...). ONE item per GUARD ID: a guard
                    holding in several scopes is one item, its sinceUtc the EARLIEST first-seen of its holds.
        -MassHolds  the policy change sets held for approval: @{ provider; heldUtc } per '<prefix>MassHold' record that is set.
                    id = 'engine.policy-mass-change.<provider>' -- the catalog's guard id (Get-PimGuardReleaseCatalog) plus the
                    provider, which is exactly the GuardId of that hold's trip record, so Invardia sees ONE guard, not two.
        -Waits      pim.Settings 'RunWaits', the runs that wait for a run still going: @{ guardId; sinceUtc; alerts }. 'warning' for the
                    first 24 hours, 'held' from then on (severity 'warning'). Invardia clears a guard, and resolves its ticket, when ONE
                    heartbeat leaves it out: a 'held' wait has its place like a hold, a 'warning' wait has no ticket and comes last.
        -Trips      pim.Settings 'GuardTrips': the guard's own trip gives outcome + severity; without one a hold is
                    'held' / 'warning'. Every value goes through the closed lists (ConvertTo-PimUplinkGuardOutcome / -Severity).
      An id that does not fit ^[a-z0-9][a-z0-9.-]{0,99}$ and the ids that are no longer guards (PIM 100.72) are left out.
      Unique by id, at most -Max (50): the holds and the held waits, earliest sinceUtc first, then the younger waits; if ever more, ONE warning.
      -AllIds: only the ids, every one of them (no limit, no warning): what is active also when the list has no room for it.
      Returns an array of [pscustomobject] { id; outcome; severity; sinceUtc? } (empty = nothing is held). An internal error
      THROWS (after one warning): the cycle then treats the state as unknown and sends NO ActiveGuards -- never a wrong list.
    #>
    param([AllowNull()][object[]]$Holds = @(), [AllowNull()][object[]]$MassHolds = @(), [AllowNull()][object]$Trips = $null, [int]$Max = 50, [AllowNull()][object[]]$Waits = @(),
          [datetime]$NowUtc = [datetime]::UtcNow, [switch]$AllIds)
    $out = New-Object System.Collections.Generic.List[object]
    if ($Max -le 0 -or $Max -gt 50) { $Max = 50 }   # literal ceiling: Invardia refuses the whole heartbeat above 50
    try {
        $notGuards = @('manager.commit.delta-guard', 'manager.commit.uplink-readonly', 'manager.commit.replication-gate', 'engine.ledger-unreadable', 'msp.licence')
        $tripBy = ConvertTo-PimUplinkGuardTripMap $Trips
        $by = @{}   # id -> ticks of the earliest first-seen (-1 = unknown)
        $add = {
            param($id, $when)
            if (-not $id -or $id -in $notGuards) { return }
            $t = [long]-1; if ($null -ne $when) { $t = [long]$when.Ticks }
            if (-not $by.ContainsKey($id)) { $by[$id] = $t; return }
            $cur = [long]$by[$id]
            if ($t -ge 0 -and ($cur -lt 0 -or $t -lt $cur)) { $by[$id] = $t }
        }
        foreach ($h in @($Holds)) {
            if ($null -eq $h) { continue }
            & $add (Get-PimUplinkGuardId (Get-PimUplinkField $h 'guardId')) (ConvertTo-PimUplinkUtc (Get-PimUplinkField $h 'firstSeenUtc'))
        }
        foreach ($m in @($MassHolds)) {
            if ($null -eq $m) { continue }
            $prov = ("$(Get-PimUplinkField $m 'provider')".Trim().ToLowerInvariant() -replace '[^a-z0-9-]', '')
            if (-not $prov) { continue }
            & $add (Get-PimUplinkGuardId "engine.policy-mass-change.$prov") (ConvertTo-PimUplinkUtc (Get-PimUplinkField $m 'heldUtc'))
        }
        $waitId = @{}   # id -> the outcome of that wait
        $heldFrom = $NowUtc.ToUniversalTime().AddHours(-24)   # LITERAL, the same as Get-PimRunWaitAlertHours (PIM-JobLanes.ps1; pinned by Test-PimUplink)
        foreach ($w in @($Waits)) {
            if ($null -eq $w) { continue }
            $wid = Get-PimUplinkGuardId (Get-PimUplinkField $w 'guardId'); if (-not $wid -or $by.ContainsKey($wid)) { continue }
            $wSince = ConvertTo-PimUplinkUtc (Get-PimUplinkField $w 'sinceUtc'); $wAlerts = 0; [void][int]::TryParse("$(Get-PimUplinkField $w 'alerts')", [ref]$wAlerts)
            & $add $wid $wSince
            $waitId[$wid] = $(if (($null -ne $wSince -and $wSince -le $heldFrom) -or ($null -eq $wSince -and $wAlerts -gt 0)) { 'held' } else { 'warning' })
        }
        if ($AllIds) { return @($by.Keys | ForEach-Object { "$_" }) }
        $rows = New-Object System.Collections.Generic.List[object]
        foreach ($id in @($by.Keys)) {
            $t = [long]$by[$id]
            $rows.Add([pscustomobject]@{ id = "$id"; ticks = $t; sort = $(if ($t -ge 0) { $t } else { [long]::MaxValue }); wait = "$($waitId["$id"])" })
        }
        $sorted = @($rows.ToArray() | Sort-Object @{ Expression = { if ($_.wait -eq 'warning') { 1 } else { 0 } } }, @{ Expression = { $_.sort } }, @{ Expression = { $_.id } })
        if ($sorted.Count -gt $Max) {
            Write-Warning ("[uplink] {0} guards hold right now -- the heartbeat lists {1}: those held longest (Invardia accepts at most {1})." -f $sorted.Count, $Max)
        }
        $seen = @{}
        foreach ($r in $sorted) {
            if ($out.Count -ge $Max) { break }
            if ($seen.ContainsKey($r.id)) { continue }
            $seen[$r.id] = $true
            $trip = $null; if ($tripBy.ContainsKey($r.id)) { $trip = $tripBy[$r.id] }
            $oc = ConvertTo-PimUplinkGuardOutcome -Value (Get-PimUplinkField $trip 'outcome') -Default 'held'
            $sv = ConvertTo-PimUplinkGuardSeverity -Value (Get-PimUplinkField $trip 'severity') -Outcome $oc
            if ($r.wait) { $oc = $r.wait; $sv = 'warning' }
            $o = [ordered]@{ id = $r.id; outcome = $oc; severity = $sv }
            if ($r.ticks -ge 0) { $o['sinceUtc'] = ([datetime]::new([long]$r.ticks, [DateTimeKind]::Utc)).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
            $out.Add([pscustomobject]$o)
        }
    } catch { Write-Warning "[uplink] the active guards could not be listed: $($_.Exception.Message)"; throw }
    # Unrolled on purpose (like Select-PimUplinkEndpoints): every caller wraps the call in @().
    return $out.ToArray()
}

function Read-PimUplinkSettingObject {
    <#
      PURE. A pim.Settings value as an object: @{ ok; value }. A value comes back parsed, as JSON text, or as JSON text
      inside a JSON string (a record written with Set-PimSetting -Value <json text>); '' / $null = nothing stored (ok, $null).
      ok = $false when it is text that does not parse -- the caller then does NOT know the state.
    #>
    param([AllowNull()][object]$Value)
    $v = $Value
    for ($i = 0; $i -lt 2; $i++) {
        if ($v -isnot [string]) { break }
        $s = $v.Trim()
        if (-not $s) { return @{ ok = $true; value = $null } }
        try { $v = $s | ConvertFrom-Json -ErrorAction Stop } catch { return @{ ok = $false; value = $null } }
    }
    if ($v -is [string]) { if (-not $v.Trim()) { return @{ ok = $true; value = $null } }; return @{ ok = $false; value = $null } }
    return @{ ok = $true; value = $v }
}

function Get-PimUplinkGuardState {
    <#
      PIM 100.102. What the guards hold right now, read through -GetSetting { param($Name) } (pim.Settings). READ-ONLY.
      Returns @{ known; holds; massHolds; waits; trips; releases; error }:
        known      $false when 'GuardHolds', a '<prefix>MassHold' record, 'RunWaits' or 'GuardTrips' could not be read (the store threw) or
                   a hold record is text that does not parse. The heartbeat then carries NO ActiveGuards and no guard is
                   reported cleared: "I do not know" must never be sent as "nothing is held".
        holds      the 'GuardHolds' entries      massHolds  @{ provider; heldUtc } per policy hold record that is set
        waits      the runs that wait for a run still going ('RunWaits'): @{ guardId; sinceUtc; alerts }
        trips      'GuardTrips' as stored        releases   the 'GuardReleases' entries, or $null when they could not be read
      Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$GetSetting)
    $st = @{ known = $false; holds = @(); massHolds = @(); waits = @(); trips = $null; releases = $null; error = '' }
    try {
        $h = Read-PimUplinkSettingObject (& $GetSetting 'GuardHolds')
        if (-not $h.ok) { $st.error = "pim.Settings 'GuardHolds' is not readable"; return $st }
        $holds = New-Object System.Collections.Generic.List[object]
        # WORKER-OWN-LIST-1: the server worker's own holds, where it has a record of its own
        $hw = Read-PimUplinkSettingObject (& $GetSetting 'GuardHoldsWorker')
        if (-not $hw.ok) { $st.error = "pim.Settings 'GuardHoldsWorker' is not readable"; return $st }
        $join = [bool](Get-Command Join-PimGuardHolds -ErrorAction SilentlyContinue)
        foreach ($x in $(if ($join) { @(Join-PimGuardHolds -Shared $h.value -Own $hw.value) } else { @(Get-PimUplinkField $h.value 'holds') })) { if ($null -ne $x) { $holds.Add($x) } }
        $mass = New-Object System.Collections.Generic.List[object]
        # LITERALS (child-scope safe): the three policy breaker providers and their hold record (PIM-EngineProviders.ps1).
        $records = [ordered]@{ 'groupspolicies' = 'GroupsPolicyMassHold'; 'entrarolepolicies' = 'EntraRolePolicyMassHold'; 'azrespolicies' = 'AzResPolicyMassHold' }
        foreach ($prov in @($records.Keys)) {
            $m = Read-PimUplinkSettingObject (& $GetSetting $records[$prov])
            if (-not $m.ok) { $st.error = "pim.Settings '$($records[$prov])' is not readable"; return $st }
            if ($null -ne $m.value -and "$(Get-PimUplinkField $m.value 'planHash')".Trim()) {
                $mass.Add([pscustomobject]@{ provider = "$prov"; heldUtc = (Get-PimUplinkField $m.value 'heldUtc') })
            }
        }
        $rw = Read-PimUplinkSettingObject (& $GetSetting 'RunWaits')
        if (-not $rw.ok) { $st.error = "pim.Settings 'RunWaits' is not readable"; return $st }
        $waits = [System.Collections.Generic.List[object]]::new()
        if ($null -ne $rw.value) {
            foreach ($wv in $(if ($rw.value -is [System.Collections.IDictionary]) { @($rw.value.Values) } else { @($rw.value.PSObject.Properties | ForEach-Object { $_.Value }) })) {
                if ($null -ne $wv -and "$(Get-PimUplinkField $wv 'guardId')") { $waits.Add([pscustomobject]@{ guardId = "$(Get-PimUplinkField $wv 'guardId')"; sinceUtc = (Get-PimUplinkField $wv 'sinceUtc'); alerts = (Get-PimUplinkField $wv 'alerts') }) }
            }
        }
        $st.trips = & $GetSetting 'GuardTrips'
        $st.holds = $holds.ToArray(); $st.massHolds = $mass.ToArray(); $st.waits = $waits.ToArray(); $st.known = $true
    } catch { $st.known = $false; $st.error = "the guard state could not be read: $($_.Exception.Message)"; return $st }
    try {
        $r = Read-PimUplinkSettingObject (& $GetSetting 'GuardReleases')
        if ($r.ok) {
            $rl = New-Object System.Collections.Generic.List[object]
            $list = @(Get-PimUplinkField $r.value 'releases'); if ($join) { $list = @(Join-PimGuardReleaseUses -Releases $list -Used (Read-PimUplinkSettingObject (& $GetSetting 'GuardReleasesUsed')).value) }
            foreach ($x in $list) { if ($null -ne $x -and $null -eq (Get-PimUplinkField $x 'change')) { $rl.Add($x) } }   # a changed limit released no list
            $st.releases = $rl.ToArray()
        }
    } catch { $st.releases = $null }
    return $st
}

function ConvertTo-PimUplinkGuardReported {
    <#
      PURE. UplinkState.guardsReported (an object or a dictionary: guard id -> { sinceUtc; hold }) as a hashtable
      id -> @{ sinceUtc (ISO text or ''); hold (bool) }. The set of guards last reported to Invardia as tripped / active.
    #>
    param([AllowNull()][object]$Value)
    $m = @{}
    if ($null -eq $Value) { return $m }
    $names = if ($Value -is [System.Collections.IDictionary]) { @($Value.Keys) } else { @($Value.PSObject.Properties | ForEach-Object { $_.Name }) }
    foreach ($n in $names) {
        $id = Get-PimUplinkGuardId $n
        if (-not $id) { continue }
        $v = Get-PimUplinkField $Value "$n"
        $u = ConvertTo-PimUplinkUtc (Get-PimUplinkField $v 'sinceUtc')
        $hold = $false; try { $hold = [bool](Get-PimUplinkField $v 'hold') } catch { $hold = $false }
        $m[$id] = @{ sinceUtc = $(if ($u) { $u.ToString('o') } else { '' }); hold = $hold }
    }
    return $m
}

function Get-PimUplinkGuardClearedBy {
    <#
      PURE. PIM 100.102. How a reported guard got clear -- ONLY what the stored state proves; '' = not provable (the record
      then carries no ClearedBy, which Invardia allows):
        'released'  a guard release of THIS guard was CONSUMED (pim.Settings 'GuardReleases', status consumed) at or after
                    -SinceUtc (the guard's last trip, else when it was first reported).
        'passed'    -WasHold (this install saw the guard in 'GuardHolds') and no release of it was used: the engine removes a
                    hold in exactly two ways -- a release, or the same guard running on a writing run and allowing it.
        ''          the releases could not be read; an "until" release of the guard was used (it has no consumed time);
                    a consumed release that cannot be placed in time; the trip is older than 6 days (ended releases are kept
                    7 days, so "no release" is no longer provable); a guard that never had a 'GuardHolds' entry (a policy
                    change set held for approval, a refusal at one moment).
      'undone' is NEVER sent: a plan that was withdrawn and a plan that shrank inside the limit leave the same state.
    #>
    param([string]$GuardId = '', [bool]$WasHold = $false, [AllowNull()][object[]]$Releases = $null, [bool]$ReleasesKnown = $false,
          [AllowNull()][object]$SinceUtc = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $id = Get-PimUplinkGuardId $GuardId
        if (-not $id -or -not $ReleasesKnown) { return '' }
        $since = ConvertTo-PimUplinkUtc $SinceUtc
        $mine = @(@($Releases) | Where-Object { $null -ne $_ -and (Get-PimUplinkGuardId (Get-PimUplinkField $_ 'guardId')) -eq $id })
        $ambiguous = $false
        foreach ($r in $mine) {
            $status = "$(Get-PimUplinkField $r 'status')".Trim().ToLowerInvariant()
            if ($status -eq 'consumed') {
                $c = ConvertTo-PimUplinkUtc (Get-PimUplinkField $r 'consumedUtc')
                if ($null -ne $since -and $null -ne $c -and $c -ge $since) { return 'released' }
                if ($null -eq $since -or $null -eq $c) { $ambiguous = $true }
                continue
            }
            $used = 0; [void][int]::TryParse("$(Get-PimUplinkField $r 'usedCount')", [ref]$used)
            if ($used -gt 0) { $ambiguous = $true }
        }
        if ($ambiguous -or -not $WasHold) { return '' }
        if ($null -eq $since -or ($NowUtc.ToUniversalTime() - $since).TotalDays -gt 6) { return '' }
        return 'passed'
    } catch { return '' }
}

function New-PimUplinkGuardClearedRecord {
    <#
      PURE. PIM 100.102. The record that says a guard is CLEAR again: Schema 2, Kind 'guard', Product, GuardId,
      GuardOutcome 'cleared', ClearedUtc (this install's own time), ClearedBy only when it is released | undone | passed
      (anything else is left out -- Invardia would drop it), Job as on the trip record, and the identity exactly like a trip
      record (the claimed tenant when identified, else the install id). No Severity. $null for an id that cannot be sent.
    #>
    param([Parameter(Mandatory)][string]$GuardId, [ValidateSet('anonymous', 'identified')][string]$Mode = 'anonymous',
          [string]$Product = 'pim-manager', [string]$Version = '', [AllowNull()][object]$Ring, [string]$InstallId = '', [string]$TenantId = '',
          [string]$ClearedBy = '', [string]$Job = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $gid = Get-PimUplinkGuardId $GuardId
    if (-not $gid) { return $null }
    $o = [ordered]@{ Schema = 2; Kind = 'guard'; Product = $Product }
    $ver = "$Version".Trim(); if ($ver -match '^[0-9A-Za-z.+-]{1,50}$') { $o['Version'] = $ver }
    $rp = 0; if ($null -ne $Ring -and "$Ring" -ne '' -and [int]::TryParse("$Ring", [ref]$rp) -and $rp -ge 0 -and $rp -le 10) { $o['Ring'] = $rp }
    $o['GuardId'] = $gid; $o['GuardOutcome'] = 'cleared'
    $cb = "$ClearedBy".Trim().ToLowerInvariant()
    if ($cb -in @('released', 'undone', 'passed')) { $o['ClearedBy'] = $cb }
    $ts = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    $o['ClearedUtc'] = $ts
    $j = ("$Job".Trim().ToLowerInvariant() -replace '[^a-z0-9.-]', '-') -replace '^[^a-z0-9]+', ''; if ($j.Length -gt 60) { $j = $j.Substring(0, 60) }; if ($j) { $o['Job'] = $j }
    if ($Mode -eq 'identified') { if ("$TenantId".Trim()) { $o['ClaimedTenantId'] = "$TenantId".Trim() } } else { $o['InstallId'] = "$InstallId" }
    $o['LastSeenUtc'] = $ts
    return [pscustomobject]$o
}

function Send-PimUplinkRecord {
    <#
      §100.39 (framework §12.6b): the framework's Send-AitUplink, WITH the response body. Send-AitUplink throws the body away
      (`$null = Invoke-RestMethod ...`), and sync/_AitUplink.ps1 ships to every customer with no review step, so it is NOT
      changed: this wrapper calls it unchanged -- same https / credential guards, headers, timeout, never-throw -- and a
      function-local Invoke-RestMethod (PowerShell resolves commands through the caller's scopes; both files are dot-sourced,
      not modules) hands the call to the real cmdlet and keeps what it returned. Returns Send-AitUplink's
      { Status; Reason; Sent } + Body (the parsed JSON response, or $null). Never throws.
      -Transport is a test seam: { <Invoke-RestMethod's arguments> } -> the response. Default = the real cmdlet.
    #>
    # -InstallId (INV-S16): the install's LASTING id for an IDENTIFIED record -> header X-Invardia-Install-Id, the same value the
    # record carries; only a GUID is sent, '' / anything else = no header (sync/_AitUplink.ps1 stays unchanged: the header is
    # added here, in the function-local Invoke-RestMethod, to the headers Send-AitUplink built).
    param([Parameter(Mandatory)][object]$Record, [AllowNull()][string]$Endpoint, [AllowNull()][string]$AccessCode, [scriptblock]$Transport = $null,
          [AllowNull()][string]$InstallId = '')
    $box = @{ body = $null; err = '' }
    $xport = if ($Transport) { $Transport } else { { Microsoft.PowerShell.Utility\Invoke-RestMethod @args } }
    $s16 = "$InstallId".Trim().ToLowerInvariant()
    if ($s16 -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { $s16 = '' }
    # 2.4.551: keep the ERROR body too -- Invardia's 422 is {error:'invalid', fields:[...]} and names the refused field; it was lost.
    function Invoke-RestMethod {
        # the only dictionary Send-AitUplink passes is its own per-call -Headers table (the body is a JSON string): the key is
        # added to THAT table in place, so $args (and its parameter names) are splatted exactly as before
        if ($s16) { foreach ($x in $args) { if ($x -is [System.Collections.IDictionary]) { $x['X-Invardia-Install-Id'] = $s16 } } }
        try { $resp = & $xport @args; $box.body = $resp; $resp } catch { try { $box.err = "$($_.ErrorDetails.Message)" } catch { }; throw }
    }
    $r = $null
    try { $r = Send-AitUplink -Record $Record -Endpoint $Endpoint -AccessCode $AccessCode } catch { $r = [pscustomobject]@{ Status = 'failed'; Reason = "uplink POST failed: $($_.Exception.Message)"; Sent = $false } }
    $reason = "$($r.Reason)"
    $refFields = @()
    if ("$($r.Status)" -ne 'ok' -and "$($box.err)".Trim()) {
        $detail = "$($box.err)".Trim()
        # 2.4.644: the refused field names also as a FIELD of the answer (Fields), so a hold need not parse the text
        try { $ej = $detail | ConvertFrom-Json -ErrorAction Stop; if ($ej.fields) { $refFields = @(@($ej.fields) | ForEach-Object { "$_".Trim() } | Where-Object { $_ }); $detail = "fields: $(@($ej.fields) -join ', ')" } } catch { }
        if ($detail.Length -gt 300) { $detail = $detail.Substring(0, 300) }
        $reason = "$reason [$detail]"
    }
    $o = [ordered]@{ Status = "$($r.Status)"; Reason = $reason; Sent = [bool]$r.Sent; Body = $null }
    if ($refFields.Count) { $o['Fields'] = [string[]]$refFields }
    if ("$($r.Status)" -eq 'ok') { $o['Body'] = $box.body }
    return [pscustomobject]$o
}

function Get-PimUplinkSupersededBy {
    <#
      PURE. §100.39 / framework §12.6b: the licence id in a heartbeat response's `supersededBy`, or '' -- an object, a
      dictionary or JSON text; anything malformed (no field, not a string, not an id shape) is ''. Never throws.
    #>
    param([AllowNull()][object]$Body)
    try {
        if ($null -eq $Body) { return '' }
        if ($Body -is [string]) { if (-not $Body.Trim().StartsWith('{')) { return '' }; $Body = $Body | ConvertFrom-Json -ErrorAction Stop }
        $v = Get-PimUplinkField $Body 'supersededBy'
        if ($v -isnot [string]) { return '' }
        $v = $v.Trim()
        if ($v -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$') { return '' }
        return $v
    } catch { return '' }
}

function Get-PimUplinkEnvironmentId {
    <#
      PURE. PIM 100.167 (lane G, framework 8.16 "Order and links"): Invardia's id of THIS environment in an answer body
      (`environmentId`, a GUID; the uplink report answer or the install-key claim answer), lower-case, or ''. Invardia does not
      send it yet (2026-10-15: the uplink answer carries only supersededBy, the claim answer only the environment HANDLE) --
      read the moment it does, so the customer mail links the environment's own portal page. Never throws.
    #>
    param([AllowNull()][object]$Body)
    try {
        if ($null -eq $Body) { return '' }
        if ($Body -is [string]) { if (-not $Body.Trim().StartsWith('{')) { return '' }; $Body = $Body | ConvertFrom-Json -ErrorAction Stop }
        $v = Get-PimUplinkField $Body 'environmentId'
        if ($v -isnot [string]) { return '' }
        $v = $v.Trim().ToLowerInvariant()
        if ($v -notmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { return '' }
        return $v
    } catch { return '' }
}

# ---------------------------------------------------------------------------------------------------------------------
# PIM 100.70 / framework 8.14 ENV-NAME-MASTER: Invardia is the master of the environment name a product SHOWS. The uplink
# job reads it with the install key once per due IDENTIFIED heartbeat and caches it in pim.Settings 'InvardiaEnvironment';
# Get-PimEnvironmentDisplayName (PIM-EnvironmentName.ps1) prefers it for display. A name is never a key.
# ---------------------------------------------------------------------------------------------------------------------
function Get-PimInvardiaEnvironmentRoute { <# PURE. The route on the uplink host (a literal). #> return '/api/enrollments/environment' }
function Get-PimInvardiaEnvironmentKeyHeader { <# PURE. The header this route reads the install key from (NOT X-Ait-Uplink-Code: that answered 401). #> return 'X-Invardia-Install-Key' }
function Get-PimInvardiaEnvironmentSetting { <# PURE. The pim.Settings name of the cache (a literal). #> return 'InvardiaEnvironment' }

function Test-PimUplinkEnvironmentNameOn {
    # PURE. PIM_UPLINK_ENVNAME: ON by default (an additive read, nothing is sent); 0 / false / off / no = off.
    param([AllowNull()][string]$Value = (Get-PimUplinkSwitchText -Name 'ENVNAME'))
    return -not [bool]("$Value".Trim() -match '^(?i)(0|false|off|no)$')
}

function Get-PimInvardiaEnvironmentUrl {
    <# PURE. https://<the uplink endpoint's host>/api/enrollments/environment; '' when the endpoint is not https. #>
    param([AllowNull()][string]$Endpoint)
    $ep = "$Endpoint".Trim()
    if ($ep -notmatch '^https://') { return '' }
    try { $u = [uri]$ep; if (-not $u.IsAbsoluteUri -or $u.Scheme -ne 'https' -or -not $u.Authority) { return '' }; return "https://$($u.Authority)$(Get-PimInvardiaEnvironmentRoute)" } catch { return '' }
}

function ConvertTo-PimInvardiaEnvironmentText {
    <# PURE. One value from Invardia's answer: the key never in it, control characters / angle brackets out, at most -Max. #>
    param([AllowNull()][object]$Value, [AllowNull()][string]$Key = '', [int]$Max = 120)
    if ($null -eq $Value) { return '' }
    if ($Value -isnot [string]) {
        # customer / managedBy may come as { name } (the framework shape) or as plain text
        $nm = $null; try { if ($Value -is [System.Collections.IDictionary]) { if ($Value.Contains('name')) { $nm = $Value['name'] } } elseif ($Value.PSObject.Properties['name']) { $nm = $Value.name } } catch { }
        if ($nm -isnot [string]) { if ($Value -is [ValueType]) { $Value = "$Value" } else { return '' } } else { $Value = $nm }
    }
    $s = "$Value"
    $k = "$Key".Trim(); if ($k) { $s = $s.Replace($k, '[redacted]') }
    $s = ($s -replace '[\x00-\x1F\x7F<>]', ' ' -replace '\s+', ' ').Trim()
    if ($Max -gt 0 -and $s.Length -gt $Max) { $s = $s.Substring(0, $Max).Trim() }
    return $s
}

function Invoke-PimInvardiaEnvironmentHttp {
    <#
      The real GET (the default transport): one Invoke-WebRequest, no retry, no redirect, -TimeoutSec. @{ Status; Body };
      an HTTP error answer = its status with an empty body; no answer at all (timeout, DNS) = throws (the caller catches).
    #>
    param([Parameter(Mandatory)][string]$Uri, [Parameter(Mandatory)][hashtable]$Headers, [int]$TimeoutSec = 15)
    if ($Uri -notmatch '^https://') { throw 'refused: https only' }
    try {
        $w = Microsoft.PowerShell.Utility\Invoke-WebRequest -Method GET -Uri $Uri -Headers $Headers -TimeoutSec $TimeoutSec -UseBasicParsing -MaximumRedirection 0 -ErrorAction Stop
        return @{ Status = [int]$w.StatusCode; Body = "$($w.Content)" }
    } catch {
        $sc = 0; try { if ($_.Exception.Response) { $sc = [int]$_.Exception.Response.StatusCode } } catch { $sc = 0 }
        if ($sc -gt 0) { return @{ Status = $sc; Body = '' } }
        throw
    }
}

function Get-PimInvardiaEnvironment {
    <#
      PIM 100.70 / framework 8.14: GET https://<uplink host>/api/enrollments/environment with the install key in the header
      X-Invardia-Install-Key -> { environmentId, environmentName, kind, handle, tenantId, customer, managedBy, displayName }.
      Returns @{ Ok; Status; Value (displayName, environmentName, customer, managedBy, kind, handle -- capped + stripped);
      Reason (one line; the key is never in it) }. https only; no key = no call. Never throws.
      -Transport: { param($Uri, $Headers, $TimeoutSec) } -> @{ Status = <int>; Body = <text> } (a test seam; default = one
      Invoke-WebRequest, 15 s, no retry).
    #>
    param([AllowNull()][string]$Key, [AllowNull()][string]$Endpoint, [AllowNull()][scriptblock]$Transport = $null, [int]$TimeoutSec = 15)
    $k = "$Key".Trim()
    if (-not $k) { return @{ Ok = $false; Status = 0; Value = $null; Reason = 'no install key -- not read' } }
    $url = Get-PimInvardiaEnvironmentUrl -Endpoint $Endpoint
    if (-not $url) { return @{ Ok = $false; Status = 0; Value = $null; Reason = 'refused: the uplink endpoint must be https' } }
    $hdr = @{ (Get-PimInvardiaEnvironmentKeyHeader) = $k; Accept = 'application/json' }
    $xport = if ($Transport) { $Transport } else { { param($Uri, $Headers, $TimeoutSec) Invoke-PimInvardiaEnvironmentHttp -Uri $Uri -Headers $Headers -TimeoutSec $TimeoutSec } }
    $r = $null
    try { $r = & $xport $url $hdr $TimeoutSec }
    catch { return @{ Ok = $false; Status = 0; Value = $null; Reason = "failed: $(ConvertTo-PimInvardiaEnvironmentText -Value "$($_.Exception.Message)" -Key $k -Max 200)" } }
    $status = 0; try { $status = [int]$(if ($r -is [System.Collections.IDictionary]) { $r['Status'] } else { $r.Status }) } catch { $status = 0 }
    if ($status -lt 200 -or $status -ge 300) { return @{ Ok = $false; Status = $status; Value = $null; Reason = "HTTP $status" } }
    $raw = $(if ($r -is [System.Collections.IDictionary]) { $r['Body'] } else { $r.Body })
    $b = $null
    try { if ($raw -is [string]) { if ($raw.Trim().StartsWith('{')) { $b = $raw | ConvertFrom-Json -ErrorAction Stop } } elseif ($null -ne $raw) { $b = $raw } } catch { $b = $null }
    if ($null -eq $b) { return @{ Ok = $false; Status = $status; Value = $null; Reason = "HTTP $status without a JSON answer" } }
    $f = { param($n) $v = $null; try { $v = Get-PimUplinkField $b $n } catch { $v = $null }; $v }
    $dn = ConvertTo-PimInvardiaEnvironmentText -Value (& $f 'displayName') -Key $k -Max 120
    $en = ConvertTo-PimInvardiaEnvironmentText -Value (& $f 'environmentName') -Key $k -Max 120
    if (-not $dn) { $dn = $en }
    if (-not $dn) { return @{ Ok = $false; Status = $status; Value = $null; Reason = "HTTP $status without a displayName" } }
    $val = [ordered]@{ displayName = $dn; environmentName = $en
                       customer = (ConvertTo-PimInvardiaEnvironmentText -Value (& $f 'customer') -Key $k -Max 120)
                       managedBy = (ConvertTo-PimInvardiaEnvironmentText -Value (& $f 'managedBy') -Key $k -Max 120)
                       kind = (ConvertTo-PimInvardiaEnvironmentText -Value (& $f 'kind') -Key $k -Max 40)
                       handle = (ConvertTo-PimInvardiaEnvironmentText -Value (& $f 'handle') -Key $k -Max 80) }
    return @{ Ok = $true; Status = $status; Value = $val; Reason = "HTTP $status" }
}

function Update-PimInvardiaEnvironmentCache {
    <#
      PIM 100.70: read Invardia's environment name and cache it in pim.Settings 'InvardiaEnvironment' = { displayName,
      environmentName, customer, managedBy, kind, handle, readUtc }. A good answer replaces the cache -- written only when a
      field changed or the cached readUtc is older than 24 h (an unchanged hourly read writes nothing). ANY failure KEEPS
      the last good value (never cleared). No key / the switch off = no call. Returns @{ called; ok; changed; line } --
      one quiet line; never throws, never fails the caller.
    #>
    param([Parameter(Mandatory)][scriptblock]$GetSetting, [Parameter(Mandatory)][scriptblock]$SetSetting, [AllowNull()][string]$Key,
          [AllowNull()][string]$Endpoint, [AllowNull()][scriptblock]$Transport = $null, [bool]$Enabled = (Test-PimUplinkEnvironmentNameOn),
          [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        if (-not $Enabled) { return @{ called = $false; ok = $false; changed = $false; line = 'environment name: off (PIM_UPLINK_ENVNAME)' } }
        if (-not "$Key".Trim()) { return @{ called = $false; ok = $false; changed = $false; line = 'environment name: no install key -- the configured name stays' } }
        $g = Get-PimInvardiaEnvironment -Key $Key -Endpoint $Endpoint -Transport $Transport
        if (-not $g.Ok) { return @{ called = ($g.Status -ne 0 -or "$($g.Reason)" -like 'failed:*'); ok = $false; changed = $false; line = "environment name not read from Invardia ($($g.Reason)) -- the last one kept" } }
        $name = Get-PimInvardiaEnvironmentSetting
        $prev = $null; try { $prev = & $GetSetting $name; if ($prev -is [string] -and $prev.Trim().StartsWith('{')) { $prev = $prev | ConvertFrom-Json } } catch { $prev = $null }
        $same = $false; $fresh = $false
        if ($prev -and $prev -isnot [string]) {
            $same = $true
            foreach ($fn in @($g.Value.Keys)) { if ("$(Get-PimUplinkField $prev $fn)" -cne "$($g.Value[$fn])") { $same = $false; break } }
            $pr = ConvertTo-PimUplinkUtc (Get-PimUplinkField $prev 'readUtc')
            $fresh = [bool]($pr -and ($NowUtc.ToUniversalTime() - $pr).TotalHours -lt 24)
        }
        if ($same -and $fresh) { return @{ called = $true; ok = $true; changed = $false; line = "environment name from Invardia: $($g.Value.displayName) (unchanged)" } }
        $rec = [ordered]@{}; foreach ($fn in @($g.Value.Keys)) { $rec[$fn] = $g.Value[$fn] }; $rec['readUtc'] = $NowUtc.ToUniversalTime().ToString('o')
        & $SetSetting $name ([pscustomobject]$rec)
        return @{ called = $true; ok = $true; changed = (-not $same); line = "environment name from Invardia: $($g.Value.displayName)" }
    } catch { return @{ called = $false; ok = $false; changed = $false; line = "environment name not read ($(ConvertTo-PimInvardiaEnvironmentText -Value "$($_.Exception.Message)" -Key $Key -Max 200)) -- the last one kept" } }
}

# ---------------------------------------------------------------------------------------------------------------------
# PIM 100.167 / framework 8.16 UPLINK-CAUSES (owner 2026-10-15: "across all solutions" / "each solution
# cause drop cause at least" / "or define errorcodes" / "but more context in free text is needed"). Behind the feature
# 'telemetry.causes' -- 3.1.99: OFF = ids only (Code, CauseClass, Action), no Detail, no Capabilities / Licences (Test-PimErrorCodes D7).
#   run record  Reports[] (max 20): one item per cause the run names -- Report (the job id), Code (pim-<area>-<nnnn>),
#               CauseClass, Action, FixedIn, RunMs; identified only: Detail (max 500, secret-scrubbed, INTERNAL).
#   heartbeat   Capabilities (closed keys, booleans; a key PIM cannot judge cheaply is left out) + Licences (the tenant's
#               subscribedSkus skuPartNumber ids) -- identified only, from ONE Graph read per heartbeat; a refused read
#               leaves both out (never a guess).
#   a refusal   Invardia refuses a whole record on a field it does not know: a record refused for its content goes ONCE more
#               without Reports / Capabilities / Licences, and they stay off for 24 h (UplinkState.causesRefusedUtc).
# ---------------------------------------------------------------------------------------------------------------------
function Get-PimUplinkCapabilityKeys {
    <# PURE. framework 8.16: the CLOSED Capabilities keys (SI's list + PIM's additions). #>
    return @('defenderXdr', 'defenderVulnMgmt', 'mdi', 'intune', 'entraP2Pim', 'cmdb', 'sentinel', 'dataLake',
             'azureRbac', 'exchangeOnline', 'powerBi', 'hybridAd', 'tapPolicy')
}

function ConvertTo-PimUplinkTokenScrubbed {
    <#
      PURE. 2026-10-21 (internal, 15:41:59Z): Invardia refused a run record with 422 [fields: Reports.Detail] -- the text
      LOOKED LIKE A SECRET: a run of 40+ characters from [A-Za-z0-9+/_~.-] with upper case, lower case AND 4+ digits (a
      token / base64 / trace-id fragment in an engine error). The cause fields were then held for 24 h. Invardia's rule
      (packages/core/src/reportcauses.ts), mirrored: such a run becomes '[token]'; control characters become spaces.
      Over-eager is fine here -- Detail is informational, and a scrubbed id is never worth a refused record.
    #>
    param([AllowNull()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return "$Text" }
    $x = [regex]::Replace($Text, '[\x00-\x1F\x7F]', ' ')
    return [regex]::Replace($x, '[A-Za-z0-9+/_~.\-]{40,}', {
        param($m)
        $v = $m.Value
        if ($v -cmatch '[A-Z]' -and $v -cmatch '[a-z]' -and ([regex]::Matches($v, '[0-9]')).Count -ge 4) { return '[token]' }
        return $v
    })
}

function ConvertTo-PimUplinkPersonRedacted {
    <#
      PURE. R6-09 (review round 1; Invardia ruling: REDACT): no UPN, e-mail address or person name leaves the install in a run
      record's free text (ErrorText, Solution, Reports.Detail), not even in identified mode -- an object id or a count stays.
        * every e-mail address / UPN                                  -> [user]
        * a quoted account name after "user" (user 'adm-x' not found) -> user '[user]'
        * the subject of a delegation label (Get-PimFailureItemLabel) when it is a person, not a group / principal id:
          "user <name> -> ...", "<name> -> member of group", "<name> -> Azure role" -> [user] (a "group <name>" or
          "principal <id>" / "unresolved principal <id>" stays)
      Over-eager is fine: the text is informational; Invardia keeps the code, the class and the counts.
    #>
    param([AllowNull()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return "$Text" }
    $t = [regex]::Replace($Text, "[A-Za-z0-9._%+'\-]+@[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}", '[user]')
    $t = [regex]::Replace($t, "(?i)\b(user)\s+'[^'\r\n]{1,200}'", "`$1 '[user]'")
    $t = [regex]::Replace($t, '(?i)\buser (?!\[user\])[^\r\n;|]{1,200}? -> ', 'user [user] -> ')
    $tok = '(?!(?i:group|principal|unresolved)\b)[^\s;:|>\[\]()]+'
    $t = [regex]::Replace($t, "(?<!(?i:\bgroup|\bprincipal|\buser) )(?<![^\s;:|(\[])(?:$tok ){0,3}$tok(?= -> (?i:member of group|Azure role)\b)", '[user]')
    return $t
}

function Get-PimUplinkCauseItemMax { <# PURE. framework 8.16: at most 20 Reports items, Detail at most 500 characters. #> return 20 }

function ConvertTo-PimUplinkCauseId {
    <# PURE. A value as an uplink id ^[a-z0-9-]{1,60}$ (lower case, other characters -> '-'), or '' when nothing is left. #>
    param([AllowNull()][string]$Value)
    $v = ("$Value".Trim().ToLowerInvariant() -replace '[^a-z0-9-]+', '-').Trim('-')
    if ($v.Length -gt 60) { $v = $v.Substring(0, 60).Trim('-') }
    return $v
}

function Get-PimUplinkCauseClasses {
    <#
      PURE. The catalog classes a run names, in the order of its text: every bracketed known class (failures, then the
      WAITING / NEEDS APPROVAL parts -- each item is a cause the owner wants to see), UNCLASSIFIED kept. When the text names
      none: -ErrorClass (RUN-NO-RESULT, CONVERGENCE, THROTTLED, a classified raw error), else for a failed run UNCLASSIFIED.
      A held run without a class -> its provider's hold class (the cycle's own rule), else the generic held-for-approval code.
    #>
    param([string]$Outcome = '', [string]$Kind = '', [string]$Text = '', [string]$NoteText = '', [string]$ErrorClass = '')
    $o = "$Outcome".Trim().ToLowerInvariant(); $k = "$Kind".Trim().ToLowerInvariant()
    if ($o -notin @('failed', 'warning')) { return @() }
    $known = @{}
    if (Get-Command Get-PimFailureCatalogCodes -ErrorAction SilentlyContinue) { try { foreach ($c in @(Get-PimFailureCatalogCodes)) { $known["$c"] = $true } } catch { } }
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($m in [regex]::Matches("$Text $NoteText", '\[([A-Z][A-Z0-9]*(?:-[A-Z0-9]+)*)\]')) {
        $c = $m.Groups[1].Value
        if ($known.ContainsKey($c) -and -not $out.Contains($c)) { $out.Add($c) }
    }
    if ($out.Count) { return $out.ToArray() }
    $ec = "$ErrorClass".Trim().ToUpperInvariant()
    if ($ec) { return @($ec) }
    if ($o -eq 'failed') { return @('UNCLASSIFIED') }
    if ($k -eq 'held') {
        if ("$NoteText" -match 'GroupsPolicies') { return @('GROUP-POLICY-MASS-HOLD') }
        if ("$NoteText" -match 'EntraRolePolicies') { return @('ENTRA-POLICY-MASS-HOLD') }
        if ("$NoteText" -match 'AzResPolicies') { return @('AZ-POLICY-MASS-HOLD') }
        return @('GENERIC:held-for-approval')
    }
    if ($k -eq 'throttled') { return @('THROTTLED') }
    if ($k -eq 'interrupted') { return @('GENERIC:platform-timeout') }
    return @()   # a declared warning about itself (e.g. telemetry not delivered) is no engine cause
}

function New-PimUplinkCauseReports {
    <#
      PURE. framework 8.16: the Reports[] items of ONE run report (the cycle's plan entry -Plan: job, outcome, kind,
      durationMs, errorText, noteText, errorClass). Nothing for an ok run. Every item: Report, Code, CauseClass, Action,
      FixedIn (only when known), RunMs (when known). -Identified adds Detail: the run text's part that names the cause + the
      first engine message of that cause (-EngineFailures), through -Redact, at most 500 characters -- INTERNAL (owner,
      support, the solution's worker); a customer mail uses the catalogue's customerText only.
    #>
    param([Parameter(Mandatory)][object]$Plan, [string]$ErrorClass = '', [AllowNull()][object[]]$EngineFailures = @(),
          [bool]$Identified = $false, [scriptblock]$Redact = { param($t, $max) $x = "$t".Trim(); if ($x.Length -gt $max) { $x = $x.Substring(0, $max - 3) + '...' }; $x })
    $g = { param($n) if ($Plan -is [System.Collections.IDictionary]) { if ($Plan.Contains($n)) { $Plan[$n] } } elseif ($Plan.PSObject.Properties[$n]) { $Plan.$n } }
    $classes = @(Get-PimUplinkCauseClasses -Outcome "$(& $g 'outcome')" -Kind "$(& $g 'kind')" -Text "$(& $g 'errorText')" -NoteText "$(& $g 'noteText')" -ErrorClass $ErrorClass)
    if (-not $classes.Count) { return @() }
    $report = ConvertTo-PimUplinkCauseId "$(& $g 'job')"
    if (-not $report) { $report = 'pim-run' }
    $ms = $null; $dm = & $g 'durationMs'; $n0 = 0L; if ($null -ne $dm -and [long]::TryParse("$dm", [ref]$n0) -and $n0 -ge 0) { $ms = $n0 }
    $text = "$(& $g 'errorText') $(& $g 'noteText')"
    $items = New-Object System.Collections.Generic.List[object]
    foreach ($cls in $classes) {
        if ($items.Count -ge (Get-PimUplinkCauseItemMax)) { break }
        $isGeneric = "$cls" -like 'GENERIC:*'
        $info = if ($isGeneric) { Get-PimFailureCodeInfo -Class '' -CauseClass ("$cls".Substring(8)) } else { Get-PimFailureCodeInfo -Class "$cls" }
        $it = [ordered]@{ Report = $report; Code = "$($info.code)"; CauseClass = "$($info.causeClass)"; Action = "$($info.action)" }
        if ("$($info.fixedIn)".Trim()) { $it['FixedIn'] = "$($info.fixedIn)".Trim() }
        if ($null -ne $ms) { $it['RunMs'] = $ms }
        if ($Identified) {
            $parts = New-Object System.Collections.Generic.List[string]
            if (-not $isGeneric) {
                $seg = [regex]::Match($text, '[^;:\r\n]{0,200}\[' + [regex]::Escape("$cls") + '\]')
                if ($seg.Success) { $parts.Add($seg.Value.Trim()) }
                $ef = @(@($EngineFailures) | Where-Object { $null -ne $_ -and "$($_.code)".Trim().ToUpperInvariant() -eq "$cls" -and "$($_.message)".Trim() }) | Select-Object -First 1
                if ($ef) { $parts.Add((("$($ef.message)" -split "`r?`n")[0]).Trim()) }
            }
            if (-not $parts.Count) { $first = (("$text" -split "`r?`n") | Where-Object { "$_".Trim() } | Select-Object -First 1); if ($first) { $parts.Add("$first".Trim()) } }
            # R6-09: no UPN / person name in Detail, whatever -Redact the caller passed
            $d = ''; if ($parts.Count) { $d = & $Redact (ConvertTo-PimUplinkPersonRedacted -Text ($parts -join ' | ')) 500 }
            if ("$d".Trim()) { $it['Detail'] = "$d" }
        }
        $items.Add([pscustomobject]$it)
    }
    return $items.ToArray()
}

function Get-PimUplinkTenantCapabilities {
    <#
      PURE. framework 8.16 heartbeat: the tenant's subscribedSkus (-Skus: skuPartNumber, capabilityStatus, servicePlans
      [{ servicePlanName; provisioningStatus }]) -> @{ capabilities (ordered: closed key -> bool); licences (ids) }.
      Only a SKU in use (capabilityStatus Enabled / Warning) counts; a plan switched off for the tenant does not.
      Keys PIM judges from the licences: entraP2Pim, intune, defenderXdr, mdi, exchangeOnline, powerBi -- false only when
      the list WAS read and no plan grants it. -HybridAd $true adds hybridAd = true (the product's own hybrid feature is on).
      azureRbac, tapPolicy and SI's keys are never guessed: left out. -Skus $null (not read) = no licence-based key at all.
    #>
    param([AllowNull()][object[]]$Skus, [AllowNull()][object]$HybridAd = $null)
    $caps = [ordered]@{}; $lic = New-Object System.Collections.Generic.List[string]
    if ($null -ne $Skus) {
        $plans = New-Object System.Collections.Generic.List[string]
        foreach ($s in @($Skus)) {
            if ($null -eq $s) { continue }
            $st = "$($s.capabilityStatus)".Trim()
            if ($st -and $st -notin @('Enabled', 'Warning')) { continue }
            $pn = "$($s.skuPartNumber)".Trim()
            if ($pn -match '^[A-Za-z0-9_.+-]{1,60}$' -and -not $lic.Contains($pn) -and $lic.Count -lt 50) { $lic.Add($pn) }
            foreach ($p in @($s.servicePlans)) {
                if ($null -eq $p) { continue }
                if ("$($p.provisioningStatus)".Trim() -eq 'Disabled') { continue }
                $n = "$($p.servicePlanName)".Trim().ToUpperInvariant(); if ($n -and -not $plans.Contains($n)) { $plans.Add($n) }
            }
        }
        $has = { param([string[]]$pat) foreach ($x in $plans) { foreach ($q in $pat) { if ($x -like $q) { return $true } } }; return $false }
        $caps['entraP2Pim'] = [bool](& $has @('AAD_PREMIUM_P2'))
        $caps['intune'] = [bool](& $has @('INTUNE_A*'))
        $caps['defenderXdr'] = [bool](& $has @('WINDEFATP', 'MDE_LITE', 'ATP_ENTERPRISE', 'THREAT_INTELLIGENCE', 'MTP', 'ATA'))
        $caps['mdi'] = [bool](& $has @('ATA'))
        $caps['exchangeOnline'] = [bool](& $has @('EXCHANGE_S_STANDARD*', 'EXCHANGE_S_ENTERPRISE*', 'EXCHANGE_S_DESKLESS*'))
        $caps['powerBi'] = [bool](& $has @('BI_AZURE_P*', 'POWER_BI_*'))
    }
    if ($HybridAd -eq $true) { $caps['hybridAd'] = $true }
    return [pscustomobject]@{ capabilities = $caps; licences = @($lic.ToArray()) }
}

# =====================================================================================================================
# §33.0 MORE TELEMETRY (owner 2026-10-16 via Invardia: "add relevant. i want data" / "also pim per domain"; Invardia
# accepted all 8 names + shapes the same day; ON by default since 2.4.644 -- Invardia live 1.0.500, SqlAccess.model rule widened 2026-10-16) -- the STRUCTURED heartbeat fields:
#   Security        { collectionUtc; domains: [ { domain; eligibleAssignments; activeAssignments; permanentAssignments;
#                     outsidePim; privilegedPrincipals; guestsPrivileged; spnsPrivileged; assignmentsExpiring7d;
#                     activations30d } ] }  -- the last COMPLETE active-assignments snapshot; at most 12 domains
#   Collections     [ { kind; state; lastCompleteUtc; lastAttemptUtc; expected; collected; note } ]
#   Jobs            [ { name; state; lastStartUtc; lastEndUtc; durationMs; prevDurationMs; nextRunUtc; failStreak;
#                     throttled24h } ]  -- enabled PRODUCT jobs only, at most 60
#   Convergence     { unconverged; persistent; oldestFirstSeenUtc }
#   Mail            { mode; engine: { ok; atUtc }; manager: { ok; atUtc }; sender?; restriction? (verified|pending|not-verified|failed); drift? }  (ONE-SENDER-1)
#   UpdatePending   { approvedVersion; lastBuiltVersion; hold; waitingSinceUtc }   -- from UpdateState
#                   + { signal; raisedAt; startedUtc } (framework 8.18 UPDATE-NOW, pim.Settings 'UpdateNowState') -- ON by
#                   default since UPDATE-NOW-HEAD; PIM_UPLINK_UPDATENOWFIELDS = 0/false/off/no switches them off
#   SqlAccess       { model; run1; run2; updaterInAdminGroup; checkedUtc }        -- the updater's verdict in UpdateState
#   FeaturesChanged [ '<area>.<name>:<on|off>' ]  -- at most 40, only features that differ from their catalog default
#   BuildPool       { tier; count; building; checkedUtc }  -- BUILDPOOL-11G, the updater's read in UpdateState; left out
#                   entirely on an install with no build pool (a public install)
#   Update          { lastUpdaterRunUtc; lastUpdaterResult }  -- UPD-07 (framework ALIGN-AUTO-ALL item 2): the updater's last
#                   run from UpdateState, EXACTLY these two keys of Invardia's closed Update shape; left out when no run is
#                   recorded. Until Invardia adds Update to PIM's contract it is dropped there alone (soft, named in Dropped).
#                   3.1.72 K1 (TELEMETRY-SAME-1): plus installed / available when each is a valid version (soft).
#                   UPDATE-HOLD-REPORT-1: plus hold / holdFirstSeenUtc / days (Get-PimUplinkUpdateHold, soft).
#   Database        { tier; dtu; maxSizeMb; usedMb; peakLogWritePct1h; minutesAtLimit1h; statsAsync; statsStalePct;
#                   statsRefreshedUtc }  -- SQL-STATS-PROOF (framework 12.27 point 5, the SI / EPS shape): every key SOFT, an
#                   unreadable one is left out; nothing readable = no Database at all (New-PimUplinkDatabaseField)
# ONE switch per field, ON by default (2.4.644): PIM_UPLINK_<FIELD> (PIM_UPLINK_SECURITY, ..._COLLECTIONS, ..._JOBS,
# ..._CONVERGENCE, ..._MAIL, ..._UPDATEPENDING, ..._SQLACCESS, ..._FEATURESCHANGED) = 0 / false / off / no switches it off.
# IDENTIFIED heartbeat only; additive (Invardia refuses its content -> the heartbeat goes once more without the field(s)
# its 422 names, held 24 h -- UplinkState.additiveRefusedUtc + additiveRefusedFields; a 422 naming no field = every
# additive field, as before). 🔒 PRIVACY: no UPN, display name, group / role NAME,
# host or address in any field -- counts, product job names, closed codes and times only. A field whose source cannot be
# read is LEFT OUT, never a guess.
# =====================================================================================================================
function Get-PimUplinkStateFieldNames {
    <# PURE. The structured fields, in the order the heartbeat adds them (a literal: child-scope safe). #>
    # FirstAdminSeed (FIRST-SUPERADMIN-1, Invardia's contract accepts it as a SOFT key, deployed 2026-11-20)
    return @('Security', 'Collections', 'Jobs', 'Convergence', 'Mail', 'UpdatePending', 'SqlAccess', 'FeaturesChanged', 'SignIn', 'BuildPool', 'Update', 'Database', 'FirstAdminSeed', 'GroupsRecord')
}

function Get-PimUplinkStateFieldSwitch {
    <# PURE. The name one structured field's switch had in the environment: PIM_UPLINK_<FIELD, upper case>. Its entry in the setting 'UplinkBlocks' is <field, lower case>=off (Get-PimUplinkSwitchText). #>
    param([Parameter(Mandatory)][string]$Field)
    return "PIM_UPLINK_$("$Field".Trim().ToUpperInvariant())"
}

function Test-PimUplinkStateFieldOn {
    <# PURE. ON by default (2.4.644, Invardia live 1.0.500): unset / empty / anything else = on; only 0 / false / off / no switches a field off. #>
    param([AllowNull()][string]$Value)
    return -not [bool]("$Value".Trim() -match '^(?i)(0|false|off|no)$')
}

function Get-PimUplinkStateFieldSwitches {
    <# Field -> on? from the stored switches (Get-PimUplinkSwitchText); -Values @{ <Field> = '<text>' } replaces them (tests). #>
    param([AllowNull()][hashtable]$Values = $null)
    $out = [ordered]@{}
    foreach ($f in (Get-PimUplinkStateFieldNames)) {
        $v = ''
        if ($null -ne $Values) { if ($Values.ContainsKey($f)) { $v = "$($Values[$f])" } }
        else { $v = Get-PimUplinkSwitchText -Name $f }
        $out[$f] = (Test-PimUplinkStateFieldOn -Value $v)
    }
    return $out
}

function ConvertTo-PimUplinkIso {
    <# PURE. A stored time as ISO-8601 UTC text, or $null (sent as JSON null). #>
    param([AllowNull()][object]$Value)
    $t = ConvertTo-PimUplinkUtc $Value
    if ($t) { return $t.ToString('o') }
    return $null
}

function ConvertTo-PimUplinkCount {
    <# PURE. A whole number >= 0 as [long], or $null. #>
    param([AllowNull()][object]$Value)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return $null }
    if ($Value -is [bool]) { return $null }
    $n = 0L
    if ([long]::TryParse("$Value", [System.Globalization.NumberStyles]::Integer, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$n) -and $n -ge 0) { return $n }
    return $null
}

function Get-PimUplinkSupportLevels {
    <# PURE. SUPPORT-ACCESS-1: the consent levels the updater applies, for the heartbeat's SupportLevels. A copy of the
       updater's Get-PimSupportConsentLevels (the engine never loads the consent library); Test-PimSupportConsent keeps them equal. #>
    return @('none', 'read', 'troubleshoot', 'setup')
}

function New-PimUplinkSupportSessionsState {
    <# PURE. SUPPORT-SESSIONS-EVERY-HB-1: { state; atUtc; readUtc } -- state read | not-read | never-recorded; atUtc = when the updater
       last recorded the list (the record's atUtc; left out when it has none readable), readUtc = this heartbeat's read. #>
    param([ValidateSet('read', 'not-read', 'never-recorded')][string]$State, [AllowNull()][object]$Record = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    $fmt = "yyyy-MM-dd'T'HH:mm:ss'Z'"
    $o = [ordered]@{ state = $State }
    if ($State -eq 'read') { $at = ConvertTo-PimUplinkUtc (Get-PimUplinkField $Record 'atUtc'); if ($at) { $o['atUtc'] = $at.ToString($fmt, [Globalization.CultureInfo]::InvariantCulture) } }
    $o['readUtc'] = $NowUtc.ToUniversalTime().ToString($fmt, [Globalization.CultureInfo]::InvariantCulture)
    return [pscustomobject]$o
}

function ConvertTo-PimUplinkSupportSessionItem {
    <# PURE. SUPPORT-SESSIONID-1 (framework SUPPORT-ACCESS-1 pt 3, 2026-12-11): one heartbeat SupportSessions item from the
       updater's stored session, plus sessionId (the supportConsent.sessionId the session was opened for) LOWERCASED; a missing /
       malformed id (not a guid, the empty guid) is LEFT OUT, never made up. A session reported closed with its id closes
       Invardia's record. (The engine never loads the consent library: its own copy of the checks.)
       HEARTBEAT-TRUTH-1 (3.1.99): ONLY the keys Invardia's contract knows, and every time as ISO UTC. A time stored as
       'MM/dd/yyyy HH:mm:ss' (what PowerShell 7 makes of a date put into a text; always that order, UTC in PIM's containers) is read
       back; any other text is not guessed. $null = this item cannot be sent (opened / until missing or unreadable, a closed time that is
       there but unreadable, a level outside the list). A closed time AFTER the session's end was never a real one (the close of a
       later session was written on it): closedUtc goes as null. -Estimate: that session also carries closedEstimatedUtc = its
       end (HB-TRUTH-1, review 3.1.99: HEARTBEAT-FIELDS "send only once Invardia says live" -- an opt-in, sent only while
       PIM_UPLINK_CLOSEDESTIMATE is 1/true/on/yes, off by default, Test-PimUplinkOptInOn). #>
    param([AllowNull()]$Session, [bool]$Estimate = $false)
    if ($null -eq $Session) { return $null }
    $g = { param($n) if ($Session -is [System.Collections.IDictionary]) { if ($Session.Contains($n)) { $Session[$n] } } elseif ($Session.PSObject.Properties[$n]) { $Session.$n } }
    $utc = { param($v)
        if ($v -is [datetime]) { if ($v.Kind -eq [DateTimeKind]::Local) { return $v.ToUniversalTime() }; return [datetime]::SpecifyKind($v, [DateTimeKind]::Utc) }
        $t = "$v".Trim(); $d = [datetimeoffset]::MinValue; $inv = [Globalization.CultureInfo]::InvariantCulture; $st = [Globalization.DateTimeStyles]::AssumeUniversal
        if ($t -match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,7})?)?(Z|[+-]\d{2}:\d{2})$' -and [datetimeoffset]::TryParse($t, $inv, $st, [ref]$d)) { return $d.UtcDateTime }
        if ($t -match '^\d{2}/\d{2}/\d{4} \d{2}:\d{2}:\d{2}$' -and [datetimeoffset]::TryParseExact($t, 'MM/dd/yyyy HH:mm:ss', $inv, $st, [ref]$d)) { return $d.UtcDateTime }
        return $null }
    $iso = { param($d) $d.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
    $o1 = & $utc (& $g 'openedUtc'); $u1 = & $utc (& $g 'untilUtc'); $lv = "$(& $g 'level')".Trim().ToLowerInvariant()
    if ($null -eq $o1 -or $null -eq $u1 -or $lv -notin @('troubleshoot', 'setup')) { return $null }
    $cRaw = & $g 'closedUtc'; $c1 = & $utc $cRaw; $e1 = & $utc (& $g 'closedEstimatedUtc')
    if ("$cRaw".Trim() -and $null -eq $c1) { return $null }
    if ($null -ne $c1 -and $c1 -gt $u1) { $c1 = $null; $e1 = $u1 }
    $o = [ordered]@{ openedUtc = (& $iso $o1); untilUtc = (& $iso $u1); closedUtc = $(if ($null -ne $c1) { & $iso $c1 } else { $null }); level = $lv }
    if ($Estimate -and $null -eq $c1 -and $null -ne $e1) { $o['closedEstimatedUtc'] = (& $iso $e1) }
    foreach ($k in 'reason', 'ticket', 'openedBy') { $o[$k] = "$(& $g $k)" }
    $sid = & $g 'sessionId'
    if ($sid -is [string]) {
        $s = $sid.Trim().ToLowerInvariant()
        if ($s -match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' -and $s -ne '00000000-0000-0000-0000-000000000000') { $o['sessionId'] = $s }
    }
    return [pscustomobject]$o
}

function ConvertFrom-PimUplinkStoredValue {
    <# PURE. A pim.Settings value as an object: a JSON text (also a double-encoded one) is parsed; $null / unparsable = $null. #>
    param([AllowNull()][object]$Value)
    $v = $Value
    for ($i = 0; $i -lt 2 -and $v -is [string]; $i++) {
        $s = "$v".Trim(); if (-not $s) { return $null }
        try { $v = $s | ConvertFrom-Json } catch { return $null }
    }
    return $v
}

# ---- Security ----------------------------------------------------------------------------------------------------
function Get-PimUplinkSecurityDomains {
    <# PURE. Every domain Invardia accepts (extensible: a new one = an entry here + its kind below). A literal. #>
    return @('entraRoles', 'azureRoles', 'pimGroups', 'adminUnits', 'intune', 'defender', 'entraAppRoles', 'powerBi', 'hybridAd')
}

function Get-PimUplinkSecurityDomainMax { <# PURE. At most 12 domains per heartbeat (Invardia). #> return 12 }

function Get-PimUplinkSecurityKinds {
    <#
      PURE. The domains PIM fills TODAY: the active-assignments snapshot row Kind -> domain, and the engine scopes whose
      typed ledger keys (pim.ManagedKeys, '...|eligible') are that domain's eligible assignments (verified provider scopes:
      EntraRoles / RolesAUs / EntraRolesDirect = Entra roles, AzRes = Azure roles, AdminMembers / GroupMembers = PIM for Groups).
    #>
    return @(
        [ordered]@{ kind = 'entra-role';     domain = 'entraRoles'; scopes = @('EntraRoles', 'RolesAUs', 'EntraRolesDirect') }
        [ordered]@{ kind = 'azure-rbac';     domain = 'azureRoles'; scopes = @('AzRes') }
        [ordered]@{ kind = 'pim-for-groups'; domain = 'pimGroups';  scopes = @('AdminMembers', 'GroupMembers') }
    )
}

function Get-PimUplinkSecuritySubKinds {
    <#
      PURE. §33.0 round 2: domains that are a FILTERED part of a kind the snapshot already reads COMPLETELY (a literal).
      adminUnits = the Entra role assignments scoped to an administrative unit: the snapshot's Entra role read
      (/roleManagement/directory/roleAssignmentSchedules, unfiltered) returns every directory scope, and the row's identity
      r|<principal>|<role>|<directoryScopeId> carries '/administrativeunits/<id>' (ConvertTo-PimManagedIdentity, lower-case);
      the eligible ones PIM manages are the RolesAUs scope's ledger keys. A SUBSET of entraRoles -- never added on top of it.
      Not filled (no complete read PIM holds): intune, defender, powerBi (pim.TenantCache holds their ROLE CATALOGS /
      workspaces, not assignments), entraAppRoles (not read), hybridAd (the worker's AD group sync, not role assignments).
    #>
    return @(
        [ordered]@{ kind = 'admin-unit'; domain = 'adminUnits'; parent = 'entra-role'; identityLike = 'r|%|%|/administrativeunits/%'; scopes = @('RolesAUs') }
    )
}

function Get-PimUplinkSecurityNoScheduleDomains {
    <# PURE. Domains whose snapshot rows carry NO end date (Azure Resource Graph returns none): permanent / expiring cannot be
       told apart there, so those two numbers are left out of that domain rather than counting every row as permanent. #>
    return @('azureRoles')
}

function Get-PimUplinkSecuritySql {
    <#
      PURE. ONE read-only batch over the last COMPLETE snapshot: one row per known kind (a kind with no active row still gets
      its row), the counts computed IN SQL -- no principal, UPN or name ever leaves the store. No complete snapshot = no row
      at all (the field is then left out).
    #>
    $kinds = @(Get-PimUplinkSecurityKinds)
    $vals = (@($kinds | ForEach-Object { "(N'$($_.kind)')" }) -join ', ')
    $elig = (@($kinds | ForEach-Object { "(k.Kind = N'$($_.kind)' AND m.Scope IN ($((@($_.scopes) | ForEach-Object { "N'$_'" }) -join ', ')))" }) -join ' OR ')
    # §33.0 round 2: a SUB-domain is a filtered view of its parent kind's rows (one aggregate row, always present). Its
    # activations30d is NULL (left out): the activation ledger's key carries the scope's display name, not its id.
    $sub = ''
    foreach ($sk in @(Get-PimUplinkSecuritySubKinds)) {
        $sel = (@($sk.scopes) | ForEach-Object { "N'$_'" }) -join ', '
        $w = "a.SnapshotId = @s AND a.State = N'active' AND a.Kind = N'$($sk.parent)' AND a.IdentityKey LIKE N'$($sk.identityLike)'"
        $sub += @"

UNION ALL
SELECT N'$($sk.kind)' AS kind, @c AS collectionUtc, @mk AS marksKnown,
  (SELECT COUNT_BIG(*) FROM pim.ManagedKeys m WHERE m.[Key] LIKE N'%|eligible' AND m.Scope IN ($sel)) AS eligibleAssignments,
  COUNT_BIG(a.Seq) AS activeAssignments,
  ISNULL(SUM(CASE WHEN a.EndUtc IS NULL THEN 1 ELSE 0 END), 0) AS permanentAssignments,
  ISNULL(SUM(CASE WHEN a.Managed = 0 THEN 1 ELSE 0 END), 0) AS outsidePim,
  COUNT(DISTINCT LOWER(NULLIF(a.PrincipalId, N''))) AS privilegedPrincipals,
  COUNT(DISTINCT CASE WHEN a.PrincipalUpn LIKE N'%#EXT#%' THEN LOWER(NULLIF(a.PrincipalId, N'')) END) AS guestsPrivileged,
  COUNT(DISTINCT CASE WHEN a.PrincipalKind = N'servicePrincipal' THEN LOWER(NULLIF(a.PrincipalId, N'')) END) AS spnsPrivileged,
  ISNULL(SUM(CASE WHEN a.EndUtc >= SYSUTCDATETIME() AND a.EndUtc < DATEADD(day, 7, SYSUTCDATETIME()) THEN 1 ELSE 0 END), 0) AS assignmentsExpiring7d,
  CAST(NULL AS bigint) AS activations30d
FROM pim.ActiveAssignmentRows a WHERE $w
"@
    }
    return @"
SET NOCOUNT ON;
DECLARE @s BIGINT = (SELECT MAX(SnapshotId) FROM pim.ActiveAssignmentSnapshots WHERE State = N'complete');
IF @s IS NULL RETURN;
DECLARE @c DATETIME2 = (SELECT CompletedUtc FROM pim.ActiveAssignmentSnapshots WHERE SnapshotId = @s);
DECLARE @mk INT = CASE WHEN $(Get-PimUplinkMarksCurrentSql -SnapshotExpr '@s') THEN 1 ELSE 0 END;
SELECT k.Kind AS kind, @c AS collectionUtc, @mk AS marksKnown,
  (SELECT COUNT_BIG(*) FROM pim.ManagedKeys m WHERE m.[Key] LIKE N'%|eligible' AND ($elig)) AS eligibleAssignments,
  COUNT_BIG(a.Seq) AS activeAssignments,
  SUM(CASE WHEN a.Seq IS NOT NULL AND a.EndUtc IS NULL THEN 1 ELSE 0 END) AS permanentAssignments,
  SUM(CASE WHEN a.Seq IS NOT NULL AND a.Managed = 0 THEN 1 ELSE 0 END) AS outsidePim,
  COUNT(DISTINCT LOWER(NULLIF(a.PrincipalId, N''))) AS privilegedPrincipals,
  COUNT(DISTINCT CASE WHEN a.PrincipalUpn LIKE N'%#EXT#%' THEN LOWER(NULLIF(a.PrincipalId, N'')) END) AS guestsPrivileged,
  COUNT(DISTINCT CASE WHEN a.PrincipalKind = N'servicePrincipal' THEN LOWER(NULLIF(a.PrincipalId, N'')) END) AS spnsPrivileged,
  SUM(CASE WHEN a.EndUtc >= SYSUTCDATETIME() AND a.EndUtc < DATEADD(day, 7, SYSUTCDATETIME()) THEN 1 ELSE 0 END) AS assignmentsExpiring7d,
  (SELECT COUNT_BIG(*) FROM pim.ImpactActivations i WHERE i.Kind = k.Kind AND i.StartUtc >= DATEADD(day, -30, SYSUTCDATETIME())) AS activations30d
FROM (VALUES $vals) k(Kind)
LEFT JOIN pim.ActiveAssignmentRows a ON a.SnapshotId = @s AND a.State = N'active' AND a.Kind = k.Kind
GROUP BY k.Kind
$sub;
"@
}

function Get-PimUplinkSecurityHeaderSql {
    <# PURE. TRUST-1 round 4 item 3: the active-assignments header's part lists (one JSON text, Get-PimUplinkSnapshotPartsSql's shape) and per-part read times; read-only, one row or none. #>
    # round 5 H9: the read times only from a TABLE-form header (small); a one-document snapshot is not parsed (parts = {"doc":true})
    # (nested CASE, never AND: SQL Server does not promise to short-circuit an AND, and ISJSON validates the whole text)
    $v = { param($p) "CASE WHEN LEFT(ValueJson, 40) LIKE N'{`"rowStore`":`"table`"%' THEN CASE WHEN ISJSON(ValueJson) = 1 THEN JSON_VALUE(ValueJson, '$p') END END" }
    return "SELECT $(Get-PimUplinkSnapshotPartsExpr) AS parts, $(& $v '$.entraReadUtc') AS e, $(& $v '$.azureReadUtc') AS z, $(& $v '$.groupsReadUtc') AS g, $(& $v '$.appPermissionsReadUtc') AS p FROM pim.TenantCache WHERE Kind = N'active-assignments'"
}

function New-PimUplinkSecurityField {
    <#
      PURE. Security from the rows of Get-PimUplinkSecuritySql: { collectionUtc; domains = [ ... ] }, or $null (no complete
      snapshot = no rows). A number that is not a whole number >= 0 is left out of its domain; outsidePim only once the
      snapshot's marks were computed; permanent / expiring not for a domain without end dates.
    #>
    param([AllowNull()][object[]]$Rows, [AllowNull()][object]$Header = $null, [switch]$HeaderUnreadable, [bool]$TrustFields = (Test-PimUplinkTrustFieldsOn))
    $rows = @(@($Rows) | Where-Object { $null -ne $_ -and -not ($_ -is [System.DBNull]) })
    if (-not $rows.Count) { return $null }
    $map = @{}; foreach ($k in @(Get-PimUplinkSecurityKinds) + @(Get-PimUplinkSecuritySubKinds)) { $map["$($k.kind)"] = "$($k.domain)" }
    # TRUST-1 round 4 item 3: the same gate as Counts -- a domain whose PART (surface) has no data this run (partsUnread: missing
    # or stale; round 5: carried, or the newest run not trusted) or is not part of the install (partsAbsent) is HELD; each
    # domain's collectionUtc is its part's READ time (a carried part keeps its own), the generation's CompletedUtc only for a
    # header without per-part times. -Header: the row of Get-PimUplinkSecurityHeaderSql ($null = no header row).
    # Round 5 G9: -HeaderUnreadable (the header read FAILED) or a header whose lists cannot be used = EVERY domain held.
    # Round 5 (Invardia): collectionUtc / partNotRead are SOFT fields of Security.domains[] (live 2026-11-13). -TrustFields OFF (the rollback; ON is the default, Test-PimUplinkTrustFieldsOn) sends
    # exactly today's shape -- domain + the metric ints, no collectionUtc / partNotRead -- and a HELD domain is LEFT OUT of
    # domains entirely. ON = the round-4 shape (collectionUtc per domain; a held domain stays with partNotRead and no snapshot metric).
    $surfOf = @{}; foreach ($k in @(Get-PimUplinkSecurityKinds)) { $surfOf["$($k.kind)"] = "$($k.kind)" }; foreach ($k in @(Get-PimUplinkSecuritySubKinds)) { $surfOf["$($k.kind)"] = "$($k.parent)" }
    $hp = ConvertFrom-PimUplinkSnapshotParts -Value $(if ($null -ne $Header) { "$(Get-PimUplinkField $Header 'parts')" } else { $null })
    $allHeld = [bool]$HeaderUnreadable -or ($null -ne $Header -and $null -eq $hp)
    if ($null -eq $hp) { $hp = @{ unread = [string[]]@(); absent = [string[]]@() } }
    $readOf = @{ 'entra-role' = (Get-PimUplinkField $Header 'e'); 'azure-rbac' = (Get-PimUplinkField $Header 'z'); 'pim-for-groups' = (Get-PimUplinkField $Header 'g'); 'app-permission' = (Get-PimUplinkField $Header 'p') }
    $snapMetrics = @('activeAssignments', 'permanentAssignments', 'outsidePim', 'privilegedPrincipals', 'guestsPrivileged', 'spnsPrivileged', 'assignmentsExpiring7d')
    $allowed = @(Get-PimUplinkSecurityDomains); $noSched = @(Get-PimUplinkSecurityNoScheduleDomains)
    $collected = $null; $domains = New-Object System.Collections.Generic.List[object]
    foreach ($r in $rows) {
        $dom = $map["$(Get-PimUplinkField $r 'kind')"]
        if (-not $dom -or $allowed -notcontains $dom) { continue }
        if ($domains.Count -ge (Get-PimUplinkSecurityDomainMax)) { break }
        if ($null -eq $collected) { $collected = ConvertTo-PimUplinkIso (Get-PimUplinkField $r 'collectionUtc') }
        $marks = ("$(Get-PimUplinkField $r 'marksKnown')" -match '^(1|True)$')
        $d = [ordered]@{ domain = $dom }
        $surf = "$($surfOf["$(Get-PimUplinkField $r 'kind')"])"
        $held = $allHeld -or (($null -ne $Header) -and (@($hp.unread) -contains $surf -or @($hp.absent) -contains $surf))
        if (-not $TrustFields) { if ($held) { continue } }
        elseif ($null -ne $Header -or $allHeld) {
            $rt = ConvertTo-PimUplinkIso $readOf[$surf]
            $d['collectionUtc'] = $(if ($rt) { $rt } else { ConvertTo-PimUplinkIso (Get-PimUplinkField $r 'collectionUtc') })
            if ($held) { $d['partNotRead'] = $true }
        }
        foreach ($f in 'eligibleAssignments', 'activeAssignments', 'permanentAssignments', 'outsidePim', 'privilegedPrincipals', 'guestsPrivileged', 'spnsPrivileged', 'assignmentsExpiring7d', 'activations30d') {
            if ($held -and $snapMetrics -contains $f) { continue }
            if ($f -eq 'outsidePim' -and -not $marks) { continue }
            if ($f -in @('permanentAssignments', 'assignmentsExpiring7d') -and $noSched -contains $dom) { continue }
            $n = ConvertTo-PimUplinkCount (Get-PimUplinkField $r $f)
            if ($null -ne $n) { $d[$f] = $n }
        }
        $domains.Add([pscustomobject]$d)
    }
    if (-not $domains.Count) { return $null }
    return [pscustomobject][ordered]@{ collectionUtc = $collected; domains = [object[]]$domains.ToArray() }
}

# ---- Collections -------------------------------------------------------------------------------------------------
function Get-PimUplinkCollectionKinds {
    <# PURE. Collection kind -> the product job that collects it (a literal). #>
    return [ordered]@{
        directory = 'tenant-cache'; activeAssignments = 'active-assignments-snapshot'; drift = 'drift-snapshot'
        entraDiscovery = 'discovery-entra'; azureDiscovery = 'discovery-azure'; powerbi = 'discovery-powerbi'
        defender = 'discovery-defender'; intune = 'discovery-intune'; hybridAd = 'hybrid-ad-sync'
    }
}

function Get-PimUplinkSnapshotSql {
    <# PURE. The newest active-assignments snapshot (any state) + the newest complete one; read-only, one row or none. #>
    return @'
SET NOCOUNT ON;
DECLARE @l BIGINT = (SELECT MAX(SnapshotId) FROM pim.ActiveAssignmentSnapshots);
IF @l IS NULL RETURN;
SELECT s.State AS state, s.StartedUtc AS startedUtc, s.RowsExpected AS expected,
       (SELECT COUNT_BIG(*) FROM pim.ActiveAssignmentRows r WHERE r.SnapshotId = @l) AS collected,
       (SELECT MAX(CompletedUtc) FROM pim.ActiveAssignmentSnapshots WHERE State = N'complete') AS lastCompleteUtc
FROM pim.ActiveAssignmentSnapshots s WHERE s.SnapshotId = @l;
'@
}

function Get-PimUplinkCountsAsOfSql {
    <#
      PURE. TRUST-1 gap 1 addition (a) (Invardia 2026-11-12) + review finding 7: WHEN the data behind the snapshot-based Counts
      was READ -- the stored header's per-part read times (entraReadUtc / azureReadUtc / groupsReadUtc; a part carried from an
      earlier read keeps ITS read time, a part never read is ''), with the last COMPLETE generation's CompletedUtc as the
      fallback for a header written before the per-part times. kept = 1 when a part is carried (the header's 'carried' list) or
      the newest read was not stored at all (lastRun.trusted = false). Read-only; no complete generation = no row. Round 5 H9: only
      a TABLE-form header is read (a one-document snapshot is never parsed per heartbeat; no row = CountsAsOf left out).
    #>
    return @'
SET NOCOUNT ON;
DECLARE @s BIGINT = (SELECT MAX(SnapshotId) FROM pim.ActiveAssignmentSnapshots WHERE State = N'complete');
IF @s IS NULL RETURN;
SELECT (SELECT CompletedUtc FROM pim.ActiveAssignmentSnapshots WHERE SnapshotId = @s) AS asOfUtc,
       h.e AS entraReadUtc, h.a AS azureReadUtc, h.g AS groupsReadUtc,
       CASE WHEN ISNULL(h.lr, N'') = N'false' OR ISNULL(h.cc, 0) > 0 OR ISNULL(h.pt, N'') = N'true' OR ISNULL(h.mc, 0) > 0 OR ISNULL(h.uc, 0) > 0 THEN 1 ELSE 0 END AS kept,
       h.uj AS partsUnread, h.aj AS partsAbsent
FROM (SELECT CASE WHEN ISJSON(t.ValueJson) = 1 THEN JSON_VALUE(t.ValueJson, '$.entraReadUtc') END AS e,
             CASE WHEN ISJSON(t.ValueJson) = 1 THEN JSON_VALUE(t.ValueJson, '$.azureReadUtc') END AS a,
             CASE WHEN ISJSON(t.ValueJson) = 1 THEN JSON_VALUE(t.ValueJson, '$.groupsReadUtc') END AS g,
             CASE WHEN ISJSON(t.ValueJson) = 1 THEN JSON_VALUE(t.ValueJson, '$.lastRun.trusted') END AS lr,
             (SELECT COUNT(*) FROM OPENJSON(CASE WHEN ISJSON(t.ValueJson) = 1 THEN t.ValueJson END, '$.carried')) AS cc,
             CASE WHEN ISJSON(t.ValueJson) = 1 THEN JSON_VALUE(t.ValueJson, '$.partial') END AS pt,
             (SELECT COUNT(*) FROM OPENJSON(CASE WHEN ISJSON(t.ValueJson) = 1 THEN t.ValueJson END, '$.missing')) AS mc,
             (SELECT COUNT(*) FROM OPENJSON(CASE WHEN ISJSON(t.ValueJson) = 1 THEN t.ValueJson END, '$.partsUnread')) AS uc,
             CASE WHEN ISJSON(t.ValueJson) = 1 THEN JSON_QUERY(t.ValueJson, '$.partsUnread') END AS uj,
             CASE WHEN ISJSON(t.ValueJson) = 1 THEN JSON_QUERY(t.ValueJson, '$.partsAbsent') END AS aj
      FROM pim.TenantCache t WHERE t.Kind = N'active-assignments' AND LEFT(t.ValueJson, 40) LIKE N'{"rowStore":"table"%') h;
'@
}

function New-PimUplinkCountsAsOfField {
    <#
      PURE. The row of Get-PimUplinkCountsAsOfSql -> CountsAsOf for the IDENTIFIED heartbeat (additive), so Invardia never shows
      an old count as today's: { activeAssignmentsUtc = the OLDEST read time of the parts activeAssignments counts (Entra roles,
      Azure); entraReadUtc; azureReadUtc; groupsReadUtc (null = never read: unknown); activeAssignmentsKept }. A header without
      per-part times = the generation's CompletedUtc. No row / no readable time = $null.
    #>
    param([AllowNull()][object]$Row)
    if ($null -eq $Row -or $Row -is [System.DBNull]) { return $null }
    $iso = { param($v) $t = ConvertTo-PimUplinkUtc $v; if ($t) { $t.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) } else { $null } }
    $done = & $iso (Get-PimUplinkField $Row 'asOfUtc')
    $e = & $iso (Get-PimUplinkField $Row 'entraReadUtc'); $a = & $iso (Get-PimUplinkField $Row 'azureReadUtc'); $g = & $iso (Get-PimUplinkField $Row 'groupsReadUtc')
    # round 3 item 4: never the oldest time of only the parts that WERE read -- a counted part with no data this run (partsUnread,
    # or an empty read time on a header that has the per-part times) leaves activeAssignmentsUtc null (unknown); a part this
    # install does not have (partsAbsent: Azure on an Entra-only tenant) is not counted
    $lst = { param($j) $o = @(); if ("$j".Trim()) { try { $o = @(@("$j" | ConvertFrom-Json) | ForEach-Object { @($_) } | Where-Object { "$_".Trim() } | ForEach-Object { "$_" }) } catch { $o = @() } }; $o }
    $unread = & $lst (Get-PimUplinkField $Row 'partsUnread'); $absentP = & $lst (Get-PimUplinkField $Row 'partsAbsent')
    $eRaw = Get-PimUplinkField $Row 'entraReadUtc'; $aRaw = Get-PimUplinkField $Row 'azureReadUtc'
    $perPart = ($null -ne $eRaw -and $eRaw -isnot [System.DBNull]) -or ($null -ne $aRaw -and $aRaw -isnot [System.DBNull])
    $countAz = ($absentP -notcontains 'azure-rbac')
    $gap = ($unread -contains 'entra-role') -or ($countAz -and $unread -contains 'azure-rbac') -or ($perPart -and (-not $e -or ($countAz -and -not $a)))
    $parts = @(@($e, $(if ($countAz) { $a })) | Where-Object { $_ } | Sort-Object)
    $at = if ($gap) { $null } elseif ($parts.Count) { $parts[0] } else { $done }
    if (-not $at -and -not $gap) { return $null }
    $kept = ("$(Get-PimUplinkField $Row 'kept')" -match '^(1|True)$')
    return [pscustomobject][ordered]@{ activeAssignmentsUtc = $at; entraReadUtc = $e; azureReadUtc = $a; groupsReadUtc = $g; activeAssignmentsKept = [bool]$kept }
}

function New-PimUplinkTrustHoldField {
    <#
      PURE. TRUST-1 round 6 (Invardia SI #1237 wire, packages/core/src/heartbeatstate.ts DataOut): the data-out entry of the
      snapshot-based data while it is HELD for a trust reason -- { output = 'active-assignments'; phase = 'held'; lastResult =
      'held'; heldReason = 'untrusted'; heldSinceUtc (the first held heartbeat in a row); newestTrustedUtc (the newest TRUSTED
      collection: CountsAsOf.activeAssignmentsUtc, null = unknown) }. Held = the part lists could not be read (-Parts $null), a
      counted part is unread this run, or CountsAsOf says the counts were kept. -State: { heldSinceUtc } of the previous
      heartbeat. Returns @{ entry ($null = not held, or the trust fields OFF); state ({ heldSinceUtc } or $null = clear) }.
      🔴 NOT SENT: Invardia's PIM_HEARTBEAT_CONTRACT has no DataOut field, and an unknown field refuses the record
      (parseHeartbeatState: "another product's field") -- sent only once Invardia adds DataOut to the pim-manager contract.
    #>
    param([AllowNull()][object]$CountsAsOf, [AllowNull()][hashtable]$Parts, [AllowNull()][object]$State = $null, [datetime]$NowUtc = [datetime]::UtcNow,
          [bool]$TrustFields = (Test-PimUplinkTrustFieldsOn), [switch]$PartsUnreadable)
    $iso = { param($v) $t = ConvertTo-PimUplinkUtc $v; if ($t) { $t.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) } else { $null } }
    $kept = ($null -ne $CountsAsOf -and [bool](Get-PimUplinkField $CountsAsOf 'activeAssignmentsKept'))
    $held = [bool]$PartsUnreadable -or ($null -ne $Parts -and @($Parts.unread).Count -gt 0) -or $kept
    if (-not $TrustFields -or -not $held) { return @{ entry = $null; state = $null } }
    $since = & $iso (Get-PimUplinkField $State 'heldSinceUtc'); if (-not $since) { $since = & $iso $NowUtc }
    $e = [ordered]@{ output = 'active-assignments'; phase = 'held'; lastResult = 'held'; heldReason = 'untrusted'; heldSinceUtc = $since
                     newestTrustedUtc = (& $iso (Get-PimUplinkField $CountsAsOf 'activeAssignmentsUtc')) }
    return @{ entry = [pscustomobject]$e; state = [pscustomobject]@{ heldSinceUtc = $since } }
}

function Get-PimUplinkCountsAsOf {
    <# -Query { param($sql) rows } (read-only) -> New-PimUplinkCountsAsOfField of its first row, or $null. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Query)
    try { $row = @(& $Query (Get-PimUplinkCountsAsOfSql)) | Select-Object -First 1; return (New-PimUplinkCountsAsOfField -Row $row) }
    catch { Write-Warning "[uplink] CountsAsOf could not be read: $($_.Exception.Message)"; return $null }
}

function Get-PimUplinkRunsByName {
    <# PURE. Run history -> @{ name = @(runs newest first by startedUtc) }. #>
    param([AllowNull()][object[]]$Runs)
    $by = @{}
    foreach ($r in @($Runs)) {
        if ($null -eq $r) { continue }
        $n = "$($r.name)".Trim(); if (-not $n) { continue }
        if (-not $by.ContainsKey($n)) { $by[$n] = New-Object System.Collections.Generic.List[object] }
        $by[$n].Add($r)
    }
    $out = @{}
    foreach ($k in @($by.Keys)) { $out[$k] = @($by[$k].ToArray() | Sort-Object @{ Expression = { $t = ConvertTo-PimUplinkUtc $_.startedUtc; if ($t) { $t } else { [datetime]::MinValue } } } -Descending) }
    return $out
}

function Get-PimUplinkCollectionNote {
    <# PURE. The closed note code of a run: throttled | permission | $null. Only the code leaves -- never the run's text. #>
    param([AllowNull()][object]$Run)
    if ($null -eq $Run) { return $null }
    $st = "$($Run.status)".Trim().ToLowerInvariant()
    # THROTTLE-TRUE-WORDS-1: a Microsoft service that did not answer is no rate limit; the closed list has no word for it = $null
    if ($st -eq 'throttled' -and $Run.PSObject.Properties['transientKind'] -and "$($Run.transientKind)" -eq 'service') { return $null }
    if ($st -eq 'throttled' -or "$($Run.detail)" -match '(?i)\b429\b|TooManyRequests|throttl') { return 'throttled' }
    if ((Get-PimUplinkRunOutcome -Run $Run) -eq 'failed' -and "$($Run.detail)" -match '(?i)\b403\b|Forbidden|Authorization_RequestDenied|Insufficient privileges|AuthorizationFailed|permission') { return 'permission' }
    return $null
}

function New-PimUplinkCollectionsField {
    <#
      PURE. Collections: one item per kind (Get-PimUplinkCollectionKinds) from the job run history; activeAssignments also
      from the snapshot table (-Snapshot: the row of Get-PimUplinkSnapshotSql, expected / collected). state: running (a run
      in progress) | never (no run recorded) | complete (newest run ok) | partial (newest a warning: throttled / held /
      interrupted) | failed. note: throttled | permission | no-worker (hybridAd: the hybrid worker is not seen) | $null.
      -HybridAdOn $false = no hybridAd item (nothing to collect). Times ISO UTC or null.
    #>
    param([AllowNull()][object[]]$Runs, [AllowNull()][object]$Snapshot = $null, [AllowNull()][object]$HybridWorkerState = $null,
          [bool]$HybridAdOn = $false, [bool]$SnapshotRead = $false)
    $by = Get-PimUplinkRunsByName -Runs $Runs
    $kinds = Get-PimUplinkCollectionKinds
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($kind in @($kinds.Keys)) {
        if ($kind -eq 'hybridAd' -and -not $HybridAdOn) { continue }
        $runs = @(); if ($by.ContainsKey($kinds[$kind])) { $runs = @($by[$kinds[$kind]]) }
        $latest = $runs | Select-Object -First 1
        $fin = @($runs | Where-Object { "$($_.finishedUtc)".Trim() -and "$($_.status)".Trim().ToLowerInvariant() -ne 'running' })
        $newestFin = $fin | Select-Object -First 1
        $okRun = @($fin | Where-Object { (Get-PimUplinkRunOutcome -Run $_) -eq 'ok' }) | Select-Object -First 1
        $state = 'never'
        if ($latest -and ("$($latest.status)".Trim().ToLowerInvariant() -eq 'running' -or -not "$($latest.finishedUtc)".Trim())) { $state = 'running' }
        elseif ($newestFin) {
            $o = Get-PimUplinkRunOutcome -Run $newestFin
            $state = switch ($o) { 'ok' { 'complete' } 'warning' { 'partial' } 'failed' { 'failed' } default { if ($okRun) { 'complete' } else { 'never' } } }
        }
        $note = Get-PimUplinkCollectionNote -Run $newestFin
        $item = [ordered]@{ kind = $kind; state = $state; lastCompleteUtc = $(if ($okRun) { ConvertTo-PimUplinkIso $okRun.finishedUtc } else { $null })
                            lastAttemptUtc = $(if ($latest) { ConvertTo-PimUplinkIso $latest.startedUtc } else { $null }); expected = $null; collected = $null; note = $note }
        if ($kind -eq 'activeAssignments' -and $SnapshotRead -and $null -ne $Snapshot) {
            $item.expected = ConvertTo-PimUplinkCount (Get-PimUplinkField $Snapshot 'expected')
            $item.collected = ConvertTo-PimUplinkCount (Get-PimUplinkField $Snapshot 'collected')
            $lc = ConvertTo-PimUplinkIso (Get-PimUplinkField $Snapshot 'lastCompleteUtc'); if ($lc) { $item.lastCompleteUtc = $lc }
            $la = ConvertTo-PimUplinkIso (Get-PimUplinkField $Snapshot 'startedUtc')
            if ($la -and (-not $item.lastAttemptUtc -or (ConvertTo-PimUplinkUtc $la) -gt (ConvertTo-PimUplinkUtc $item.lastAttemptUtc))) { $item.lastAttemptUtc = $la }
            if ($state -eq 'never' -and $lc) { $item.state = 'complete' }
        }
        if ($kind -eq 'hybridAd' -and $null -ne $HybridWorkerState -and "$(Get-PimUplinkField $HybridWorkerState 'state')" -eq 'not seen') { $item.note = 'no-worker' }
        $out.Add([pscustomobject]$item)
    }
    return $out.ToArray()   # callers wrap in @() (an empty list then stays a list)
}

# ---- LastRun + Published (TELEMETRY-SAME-1, Invardia 2026-11-26: the contract is LIVE) ---------------------------------
# Every product sends the same core blocks. The EXACT keys (Invardia heartbeatstate.ts, SI's LastRun):
#   LastRun   { runId (<= 80, [A-Za-z0-9._:-]); kind full|manual|scheduled|resume; version (the run's own, else null --
#               LASTRUN-VERSION-1); firstOfModel (soft bool); startedUtc; endedUtc; totalSec (int);
#               result complete|cancelled|failed|partial; collectionUtc (ISO); steps [{ step (slug <= 60); startedUtc; sec (int);
#               result ok|failed|skipped|cancelled }] at most 20 }
#   Published { collectionId (int, required); collectionUtc (ISO, required); publishedUtc (ISO, required); copiedUtc;
#               newestCompleteUtc }
# Both SOFT: a block whose data is unknown is LEFT OUT, an invalid value is never sent (the block, or the one optional key,
# goes without it). Each has its own switch PIM_UPLINK_LASTRUN / PIM_UPLINK_PUBLISHED (ON by default; 0/off/false/no = off).
function Get-PimUplinkLastRunKinds       { <# PURE. LITERAL. LastRun.kind (Invardia's closed list). #> return @('full', 'manual', 'scheduled', 'resume') }
function Get-PimUplinkLastRunResults     { <# PURE. LITERAL. LastRun.result (Invardia's closed list). #> return @('complete', 'cancelled', 'failed', 'partial') }
function Get-PimUplinkLastRunStepResults { <# PURE. LITERAL. LastRun.steps[].result (Invardia's closed list). #> return @('ok', 'failed', 'skipped', 'cancelled') }
function Get-PimUplinkLastRunStepsMax    { <# PURE. LITERAL. At most 20 steps (Invardia). #> return 20 }

function Test-PimUplinkCoreBlockOn {
    <# PURE. LastRun / Published: ON unless PIM_UPLINK_<NAME> is 0 / false / off / no (-Value: that variable's text). #>
    param([AllowNull()][string]$Value)
    return -not [bool]("$Value".Trim() -match '^(?i)(0|false|off|no)$')
}

function ConvertTo-PimUplinkIsoSecond {
    <# PURE. A stored time as 'yyyy-MM-ddTHH:mm:ssZ' (UTC), or $null. #>
    param([AllowNull()][object]$Value)
    $t = ConvertTo-PimUplinkUtc $Value
    if ($t) { return $t.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
    return $null
}

function ConvertTo-PimUplinkLastRunResult {
    <#
      PURE. One finished engine run record -> LastRun.result, or $null (the run says nothing that maps -- never a guess):
        completed / warning   complete (partial when the handler said its data is not whole: trusted = false)
        failed (or ok=false)  failed
        cancelled/interrupted cancelled
        throttled             partial (it stopped part-way and is retried)
    #>
    param([AllowNull()][object]$Run)
    if ($null -eq $Run) { return $null }
    $st = "$($Run.status)".Trim().ToLowerInvariant()
    if ($st -in @('cancelled', 'interrupted')) { return 'cancelled' }
    if ($st -eq 'throttled') { return 'partial' }
    if ($st -eq 'failed' -or ($Run.PSObject.Properties['ok'] -and $null -ne $Run.ok -and -not [bool]$Run.ok)) { return 'failed' }
    if ($st -in @('completed', 'warning')) {
        if ($Run.PSObject.Properties['trusted'] -and $null -ne $Run.trusted -and -not [bool]$Run.trusted) { return 'partial' }
        return 'complete'
    }
    return $null
}

function Get-PimUplinkFinishedEngineRunEnd {
    <#
      PURE. A FINISHED engine run (engine-delta / engine-full / msp-pull) of the run history -> its end time (UTC), else $null:
      a run that did nothing -- running / skipped / held / queued / unimplemented / out of scope / disabled -- is not "a run
      that ended" (Get-PimPipelineLastEnded's rule). The one test both LastRun and its firstOfModel use.
    #>
    param([AllowNull()][object]$Run)
    if ($null -eq $Run) { return $null }
    if ("$($Run.type)".Trim() -notin @('engine-delta', 'engine-full', 'msp-pull')) { return $null }
    $st = "$($Run.status)".Trim().ToLowerInvariant()
    if ($st -in @('', 'running', 'skipped', 'held', 'queued', 'unimplemented', 'outofscope', 'disabled')) { return $null }
    if ($Run.PSObject.Properties['held'] -and [bool]$Run.held) { return $null }
    return (ConvertTo-PimUplinkUtc $Run.finishedUtc)
}

function Get-PimUplinkRunVersion {
    <#
      PURE. LASTRUN-VERSION-1: LastRun.version = the version on the run's OWN record (written when the run started), when it
      fits Invardia's version shape ([0-9A-Za-z.+-]{1,50}); else $null. NEVER the installed version: a record from a build
      before the field (or with a value that does not fit) cannot be compared by version, and says so with null.
    #>
    param([AllowNull()][object]$Run)
    if ($null -eq $Run -or -not $Run.PSObject.Properties['version']) { return $null }
    $v = "$($Run.version)".Trim()
    if ($v -cmatch '^[0-9A-Za-z.+-]{1,50}$') { return $v }
    return $null
}

function Get-PimUplinkFirstOfModel {
    <#
      PURE. LASTRUN-VERSION-1 / PERF-REGRESS-1 point 1: is -Run the FIRST finished engine run on a new data model?
      Each engine run record carries 'modelMark' (Get-PimDataModelMark: the store's column fingerprint, read when the run
      STARTED). The run is compared with the PREVIOUS finished engine run of the history (the newest one that ended before it):
        $true   both marks known and different -- a schema step changed the model between the two runs
        $false  both marks known and the same
        $null   unknown (no key is sent): -Run ended OK without doing work (ran = false), -Run or the previous run has no mark (a build before
                the field, a mark that could not be read), or there is no previous finished engine run
      Never a guessed true.
    #>
    param([AllowNull()][object]$Run, [AllowNull()][object[]]$Runs)
    # a run that ended OK but did no work (ran = false: a cadence skip, a scope another run already covered) is no run on
    # the model; a FAILED run did run on it (its handler threw before it could say ran)
    $didNothing = { param($x) ($x.PSObject.Properties['ran'] -and $null -ne $x.ran -and -not [bool]$x.ran -and -not ($x.PSObject.Properties['ok'] -and $null -ne $x.ok -and -not [bool]$x.ok)) }
    if ($null -eq $Run) { return $null }
    if (& $didNothing $Run) { return $null }
    $end = Get-PimUplinkFinishedEngineRunEnd -Run $Run; if ($null -eq $end) { return $null }
    $mine = if ($Run.PSObject.Properties['modelMark']) { "$($Run.modelMark)".Trim() } else { '' }
    if (-not $mine) { return $null }
    $prev = $null; $prevEnd = $null
    foreach ($r in @($Runs)) {
        if ($null -eq $r -or [object]::ReferenceEquals($r, $Run)) { continue }
        if ("$($r.runId)".Trim() -and "$($r.runId)" -eq "$($Run.runId)") { continue }
        if (& $didNothing $r) { continue }
        $e = Get-PimUplinkFinishedEngineRunEnd -Run $r
        if ($null -eq $e -or $e -ge $end) { continue }
        if ($null -eq $prevEnd -or $e -gt $prevEnd) { $prev = $r; $prevEnd = $e }
    }
    if ($null -eq $prev) { return $null }
    $theirs = if ($prev.PSObject.Properties['modelMark']) { "$($prev.modelMark)".Trim() } else { '' }
    if (-not $theirs) { return $null }
    return ($mine -ne $theirs)
}

function Test-PimUplinkWholeFullRun {
    <#
      PURE. LASTRUN-FULL-1 (Invardia 2026-12-19): did this run do the WHOLE full reconcile? The daily job's type (engine-full) over
      scope All, whoever started it, ended 'complete', with no failed step and no scope left unchecked. Anything else = $false: a
      delta, the drift check, a run over some scopes, a run that stopped half way.
    #>
    param([AllowNull()][object]$Run)
    if ($null -eq $Run -or "$($Run.type)".Trim() -ne 'engine-full' -or "$($Run.scope)".Trim() -ine 'All') { return $false }
    if ($null -eq (Get-PimUplinkFinishedEngineRunEnd -Run $Run) -or (ConvertTo-PimUplinkLastRunResult -Run $Run) -ne 'complete') { return $false }
    if ($Run.PSObject.Properties['ran'] -and $null -ne $Run.ran -and -not [bool]$Run.ran) { return $false }
    foreach ($f in 'failedSteps', 'notCheckedScopes') { if ($Run.PSObject.Properties[$f] -and @(@($Run.$f) | Where-Object { "$_".Trim() }).Count) { return $false } }
    return $true
}

function New-PimUplinkLastRunField {
    <#
      PURE. LastRun = the LAST FINISHED engine run (engine-delta / engine-full / msp-pull) of the run history -- the same run
      Pipeline.lastEndedUtc names (Get-PimPipelineLastEnded's rule: a run that did nothing -- skipped / held / queued /
      unimplemented / out of scope / disabled -- is not "a run that ended"). The run's OWN record only:
        runId       the Container Apps execution name when plain, else the engine's run id (its correlation id); [A-Za-z0-9._:-]{1,80}
        kind        full (an engine-full run over every scope, WHOEVER started it: PERF-REGRESS-1 measures it; also a scheduled one
                    over some scopes) | manual (any other trigger: Run now, a commit, a queue pickup) | scheduled
                    ('resume' is never sent: PIM does not resume a run, it starts a new one)
        startedUtc / endedUtc   the record's own times; totalSec = its durationMs (else end - start), a whole number
        result      ConvertTo-PimUplinkLastRunResult
        steps       the record's stepTimes (the engine scopes in run order with their start + length, Get-PimEngineRunSteps),
                    at most 20; a step whose values do not fit Invardia's shape is left out; none recorded = no 'steps' key
        collectionUtc  NOT sent: an engine run reads Entra live while it applies, it does not work from one stored
                    collection, and a key is never invented
        version     LASTRUN-VERSION-1 (framework PERF-REGRESS-1 point 1, RUN-HISTORY-1): the PIM version THAT run started under
                    (its record's 'version', Get-PimUplinkRunVersion) -- ALWAYS sent; a record without one (an older build)
                    sends null, NEVER the installed version
        firstOfModel  soft (Get-PimUplinkFirstOfModel): true only on the first finished engine run on a new data model, false
                    when known not to be; unknown = no key (Invardia: not sent = not a first run) -- never a guessed true
      No finished engine run, or a run id / time / result that does not fit = $null (LastRun left out).
      -Run (LASTRUN-BY-VERSION-1): build the item for THAT run of -Runs instead of the newest one (firstOfModel still compares
      it with -Runs); a -Run that is not a finished engine run = $null.
    #>
    param([AllowNull()][object[]]$Runs, [AllowNull()][object]$Run = $null)
    $best = $null; $bestEnd = $null
    if ($null -ne $Run) {
        $bestEnd = Get-PimUplinkFinishedEngineRunEnd -Run $Run
        if ($null -ne $bestEnd) { $best = $Run }
    } else {
        foreach ($r in @($Runs)) {
            $e = Get-PimUplinkFinishedEngineRunEnd -Run $r
            if ($null -eq $e) { continue }
            if ($null -eq $bestEnd -or $e -gt $bestEnd) { $best = $r; $bestEnd = $e }
        }
    }
    if ($null -eq $best) { return $null }
    $rid = ''
    foreach ($c in @($(if ($best.PSObject.Properties['execution']) { "$($best.execution)" } else { '' }), "$($best.runId)")) { $v = "$c".Trim(); if ($v -match '^[A-Za-z0-9._:-]{1,80}$') { $rid = $v; break } }
    if (-not $rid) { return $null }
    $s = ConvertTo-PimUplinkUtc $best.startedUtc
    if ($null -eq $s -or $s -gt $bestEnd) { return $null }
    $res = ConvertTo-PimUplinkLastRunResult -Run $best
    if ($res -notin (Get-PimUplinkLastRunResults)) { return $null }
    $trig = ($best.PSObject.Properties['trigger'] -and "$($best.trigger)" -match '^(?i)true$')
    # FULL-RUN-REPORT-1: no recorded scope = All (the scheduler's own rule); a started run over some scopes is not a full run
    $allScopes = ("$($best.scope)".Trim() -in @('', 'All'))
    $kind = if ("$($best.type)".Trim() -eq 'engine-full' -and ($allScopes -or -not $trig)) { 'full' } elseif ($trig) { 'manual' } else { 'scheduled' }
    $tot = $null
    if ($best.PSObject.Properties['durationMs']) { $dm = ConvertTo-PimUplinkCount $best.durationMs; if ($null -ne $dm) { $tot = [long][Math]::Round($dm / 1000.0) } }
    if ($null -eq $tot) { $tot = [long][Math]::Round(($bestEnd - $s).TotalSeconds) }
    if ($tot -lt 0 -or $tot -gt [int]::MaxValue) { return $null }
    $o = [ordered]@{ runId = $rid; kind = $kind; version = (Get-PimUplinkRunVersion -Run $best) }
    $fom = Get-PimUplinkFirstOfModel -Run $best -Runs $Runs
    if ($null -ne $fom) { $o['firstOfModel'] = [bool]$fom }
    $o['startedUtc'] = (ConvertTo-PimUplinkIsoSecond $s); $o['endedUtc'] = (ConvertTo-PimUplinkIsoSecond $bestEnd); $o['totalSec'] = [int]$tot; $o['result'] = $res
    $steps = New-Object System.Collections.Generic.List[object]
    if ($best.PSObject.Properties['stepTimes']) {
        foreach ($x in @($best.stepTimes)) {
            if ($null -eq $x -or $steps.Count -ge (Get-PimUplinkLastRunStepsMax)) { continue }
            $sn = "$(Get-PimUplinkField $x 'step')".Trim().ToLowerInvariant()
            if ($sn -notmatch '^[a-z0-9][a-z0-9-]{0,59}$') { continue }
            $sa = ConvertTo-PimUplinkIsoSecond (Get-PimUplinkField $x 'startedUtc'); if (-not $sa) { continue }
            $sv = Get-PimUplinkField $x 'sec'; if ($sv -is [bool]) { continue }
            $sc = ConvertTo-PimUplinkCount $sv; if ($null -eq $sc -or $sc -gt [int]::MaxValue) { continue }
            $sr = "$(Get-PimUplinkField $x 'result')".Trim().ToLowerInvariant(); if ($sr -notin (Get-PimUplinkLastRunStepResults)) { continue }
            $steps.Add([pscustomobject][ordered]@{ step = $sn; startedUtc = $sa; sec = [int]$sc; result = $sr })
        }
    }
    if ($steps.Count) { $o['steps'] = [object[]]$steps.ToArray() }
    return [pscustomobject]$o
}

function Get-PimUplinkLastRunByVersionMax   { <# PURE. LITERAL. LastRunByVersion: at most 5 items (framework HEARTBEAT-FIELDS). #> return 5 }
function Test-PimUplinkLastFullLive { <# PURE. LITERAL. LASTFULL-STEPS-1: does Invardia's server read LastRunByVersion[].lastFull? Not yet: it drops the field and names it. Sent from the version after it says live. #> return $false }
function Get-PimUplinkLastRunByVersionHours { <# PURE. LITERAL. Only runs that ENDED in the last 24 h (framework HEARTBEAT-FIELDS). #> return 24 }

function New-PimUplinkLastRunByVersionField {
    <#
      PURE. LASTRUN-BY-VERSION-1 (framework HEARTBEAT-FIELDS v6 'LastRunByVersion', PERF-REGRESS-1, RELEASE-KPI-GATE-1):
      per RECORDED version (the version the run STARTED under, Get-PimUplinkRunVersion) the newest FINISHED engine run, with ANY
      result (complete / failed / cancelled / partial), that ended in the last 24 h -- so an install that took V and V+1 within
      hours still shows how V's last run ended (LastRun holds only the newest run, which at a roll can be the old image's last
      run). Invardia ruling 2026-12-12: the framework text, any result -- the gate counts a 'complete' item, a failed one is
      reported as failed (EPS and ScheduleIT build it the same way). Each item EXACTLY LastRun's shape (New-PimUplinkLastRunField
      -Run) WITHOUT 'steps' (the rule: the gate reads result + version only; 5 step lists could push the heartbeat over 48 KB).
        counted       a finished engine run (Get-PimUplinkFinishedEngineRunEnd) whose result maps to LastRun's closed list, with a
                      version on its own record, ended in the window; a FAILED run counts even when it says ran = false (its
                      handler threw before it could say ran -- Get-PimUplinkFirstOfModel's rule)
        not counted   a running / held / queued / skipped run (not finished), an OK run that did no work (ran = false: a cadence
                      skip), a status that maps to no result, a run without a recorded version (never the installed version), a
                      run that ended more than 24 h ago or in the future
        order         newest version first (numeric x.y.z[.w]; a version that does not parse sorts last), then newest end first
        lastFull      LASTRUN-FULL-1 (Invardia 2026-12-19): on the item, { runId, startedUtc, endedUtc, totalSec } of the newest WHOLE
                      full-reconcile on that version that ended in the window (Test-PimUplinkWholeFullRun); none = no key. The item's
                      own run is the newest of ANY kind, so a delta minutes later would hide that the full run was done
        limits        one item per version (ordinal), at most 5
      None counted = $null (the field is left out).
    #>
    param([AllowNull()][object[]]$Runs, [datetime]$NowUtc = [datetime]::UtcNow)
    $now = $NowUtc.ToUniversalTime(); $since = $now.AddHours(-(Get-PimUplinkLastRunByVersionHours))
    $pick = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    $pickFull = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    foreach ($r in @($Runs)) {
        if ($null -eq $r) { continue }
        $e = Get-PimUplinkFinishedEngineRunEnd -Run $r
        if ($null -eq $e -or $e -lt $since -or $e -gt $now.AddMinutes(5)) { continue }
        if ((ConvertTo-PimUplinkLastRunResult -Run $r) -notin (Get-PimUplinkLastRunResults)) { continue }
        # an OK run that did no work proves nothing; a FAILED run did run (the same test as Get-PimUplinkFirstOfModel)
        $lbFailed = ($r.PSObject.Properties['ok'] -and $null -ne $r.ok -and -not [bool]$r.ok)
        if ($r.PSObject.Properties['ran'] -and $null -ne $r.ran -and -not [bool]$r.ran -and -not $lbFailed) { continue }
        $v = Get-PimUplinkRunVersion -Run $r
        if (-not $v) { continue }
        if (-not $pick.ContainsKey($v) -or $e -gt $pick[$v].end) { $pick[$v] = [pscustomobject]@{ run = $r; end = $e } }
        if ((-not $pickFull.ContainsKey($v) -or $e -gt $pickFull[$v].end) -and (Test-PimUplinkWholeFullRun -Run $r)) { $pickFull[$v] = [pscustomobject]@{ run = $r; end = $e } }
    }
    if ($pick.Count -eq 0) { return $null }
    $rows = foreach ($k in @($pick.Keys)) {
        $num = [version]'0.0'; $parsed = $false
        $m = [regex]::Match($k, '^\d+(\.\d+){1,3}')
        if ($m.Success) { try { $num = [version]$m.Value; $parsed = $true } catch { } }
        [pscustomobject]@{ version = $k; parsed = $parsed; num = $num; end = $pick[$k].end; run = $pick[$k].run }
    }
    $items = New-Object System.Collections.Generic.List[object]
    foreach ($row in @($rows | Sort-Object -Property @{ Expression = { $_.parsed }; Descending = $true }, @{ Expression = { $_.num }; Descending = $true }, @{ Expression = { $_.end }; Descending = $true })) {
        if ($items.Count -ge (Get-PimUplinkLastRunByVersionMax)) { break }
        $full = New-PimUplinkLastRunField -Runs $Runs -Run $row.run
        if ($null -eq $full -or "$($full.result)" -notin (Get-PimUplinkLastRunResults) -or "$($full.version)" -cne $row.version) { continue }
        $o = [ordered]@{}
        foreach ($p in $full.PSObject.Properties) { if ($p.Name -ne 'steps') { $o[$p.Name] = $p.Value } }
        if ((Test-PimUplinkLastFullLive) -and $pickFull.ContainsKey($row.version)) {
            $lf = New-PimUplinkLastRunField -Runs $Runs -Run $pickFull[$row.version].run
            if ($null -ne $lf) { $o['lastFull'] = [pscustomobject][ordered]@{ runId = $lf.runId; startedUtc = $lf.startedUtc; endedUtc = $lf.endedUtc; totalSec = $lf.totalSec } }
        }
        $items.Add([pscustomobject]$o)
    }
    if ($items.Count -eq 0) { return $null }
    return ,([object[]]$items.ToArray())
}

# ---- FULL-RUN-REPORT-1 (3.1.109): a finished full run is LastRun until a heartbeat that carried it was accepted ----------------
# LastRun is one run, and Invardia keeps its run history (with steps) from it, by runId. A full run that ended just before a short
# run was replaced by it before the next hourly heartbeat and never arrived. pim.Settings 'UplinkFullRunsAccepted' = an object
# { <runId>: <endedUtc> } of the full runs that arrived; a lost or doubled write only sends a run once more (same runId).
function Get-PimUplinkFullRunsAcceptedName { <# PURE. LITERAL. #> return 'UplinkFullRunsAccepted' }
function Get-PimUplinkFullRunWaitHours { <# PURE. LITERAL. A full run that ended longer ago is not sent in place of the newest run any more. #> return 24 }

function ConvertTo-PimUplinkFullRunsAccepted {
    <# PURE. The stored value -> a hashtable runId -> endedUtc text. Nothing stored / unreadable text = empty (a run is sent once more). #>
    param([AllowNull()][object]$Stored)
    $map = @{}; $o = ConvertFrom-PimUplinkStoredValue $Stored
    if ($null -eq $o -or $o -is [ValueType]) { return $map }
    $keys = if ($o -is [System.Collections.IDictionary]) { @($o.Keys) } else { @($o.PSObject.Properties | ForEach-Object { $_.Name }) }
    foreach ($k in $keys) { $at = ConvertTo-PimUplinkIsoSecond (Get-PimUplinkField $o "$k"); if ("$k" -and $at) { $map["$k"] = $at } }
    return $map
}

function Get-PimUplinkFullRunsWaiting {
    <#
      PURE. The finished full runs (LastRun.kind 'full') Invardia has not accepted yet, OLDEST end first, in LastRun's shape. Not one:
      an accepted run, a run that did no work (ran = false, not failed), one that ended more than 24 h ago, in the future, or
      before telemetry (last) started (UplinkState.runWatermarkUtc); while an opt-out still stands (consent 'off') = none.
    #>
    param([AllowNull()][object[]]$Runs, [hashtable]$Accepted = @{}, [AllowNull()][object]$State, [datetime]$NowUtc = [datetime]::UtcNow)
    if ((Get-PimUplinkStateValue -State $State -Name 'consent') -eq 'off') { return @() }
    $now = $NowUtc.ToUniversalTime(); $since = $now.AddHours(-(Get-PimUplinkFullRunWaitHours))
    $floor = ConvertTo-PimUplinkUtc (Get-PimUplinkField $State 'runWatermarkUtc'); if ($null -ne $floor -and $floor -gt $since) { $since = $floor }
    $wait = foreach ($r in @($Runs)) {
        if ($null -eq $r -or "$($r.type)".Trim() -ne 'engine-full') { continue }
        $e = Get-PimUplinkFinishedEngineRunEnd -Run $r
        if ($null -eq $e -or $e -lt $since -or $e -gt $now.AddMinutes(5)) { continue }
        $bad = ($r.PSObject.Properties['ok'] -and $null -ne $r.ok -and -not [bool]$r.ok)
        if ($r.PSObject.Properties['ran'] -and $null -ne $r.ran -and -not [bool]$r.ran -and -not $bad) { continue }
        $item = New-PimUplinkLastRunField -Runs $Runs -Run $r
        if ($null -eq $item -or $item.kind -ne 'full' -or $Accepted.ContainsKey($item.runId)) { continue }
        [pscustomobject]@{ end = $e; item = $item }
    }
    return @(@($wait) | Where-Object { $null -ne $_ } | Sort-Object -Property end | ForEach-Object { $_.item })
}

function Resolve-PimUplinkLastRunToSend {
    <#
      What this heartbeat carries: @{ LastRun; LastRunByVersion }. A full run is waiting = LastRun is the OLDEST of them, else the
      newest run (-LastRun) as before. A full run still waiting behind it is left out of LastRunByVersion: its items have no steps,
      and Invardia keeps the first copy of a runId, so the steps would be lost. The accepted runs or the state cannot be read =
      both as given. Never throws.
    #>
    param([AllowNull()][object[]]$Runs, [AllowNull()][object]$LastRun, [AllowNull()][object[]]$LastRunByVersion, [Parameter(Mandatory)][scriptblock]$GetSetting, [datetime]$NowUtc = [datetime]::UtcNow)
    $out = @{ LastRun = $LastRun; LastRunByVersion = $LastRunByVersion }
    try {
        $acc = ConvertTo-PimUplinkFullRunsAccepted -Stored (& $GetSetting (Get-PimUplinkFullRunsAcceptedName))
        $wait = @(Get-PimUplinkFullRunsWaiting -Runs $Runs -Accepted $acc -State (ConvertFrom-PimUplinkStoredValue (& $GetSetting 'UplinkState')) -NowUtc $NowUtc)
        if (-not $wait.Count) { return $out }
        $later = @($wait | Select-Object -Skip 1 | ForEach-Object { $_.runId })
        $keep = @(@($LastRunByVersion) | Where-Object { $null -ne $_ -and $later -notcontains $_.runId })
        return @{ LastRun = $wait[0]; LastRunByVersion = $(if ($keep.Count) { [object[]]$keep } else { $null }) }
    } catch { Write-Warning "[uplink] the full runs still to report could not be read: $($_.Exception.Message)"; return $out }
}

function Add-PimUplinkFullRunAccepted {
    <# -LastRun = the block on a heartbeat Invardia accepted: a full run is recorded as arrived, beside the ones already there (read
       again here, so another sender's mark stays); entries older than two waiting windows go. Not a full run, or already there = no
       write. A failure = one warning, and the run is sent once more. #>
    param([Parameter(Mandatory)][scriptblock]$GetSetting, [Parameter(Mandatory)][scriptblock]$SetSetting, [AllowNull()][object]$LastRun, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($null -eq $LastRun -or "$($LastRun.kind)" -ne 'full' -or -not "$($LastRun.runId)") { return }
    try {
        $acc = ConvertTo-PimUplinkFullRunsAccepted -Stored (& $GetSetting (Get-PimUplinkFullRunsAcceptedName))
        if ($acc.ContainsKey("$($LastRun.runId)")) { return }
        $acc["$($LastRun.runId)"] = "$($LastRun.endedUtc)"
        $cut = $NowUtc.ToUniversalTime().AddHours(-2 * (Get-PimUplinkFullRunWaitHours)); $save = [ordered]@{}
        foreach ($k in @($acc.Keys | Sort-Object)) { $at = ConvertTo-PimUplinkUtc $acc[$k]; if ($null -ne $at -and $at -ge $cut) { $save[$k] = $acc[$k] } }
        & $SetSetting (Get-PimUplinkFullRunsAcceptedName) ([pscustomobject]$save)
    } catch { Write-Warning "[uplink] the reported full run could not be recorded -- it is sent once more: $($_.Exception.Message)" }
}

function Get-PimUplinkPublishedSql {
    <#
      PURE. Published's source: the newest COMPLETE active-assignment generation (pim.ActiveAssignmentSnapshots, State
      'complete') -- the last complete directory read the Manager shows (its pages serve the newest complete generation). One
      row or none; read-only.
    #>
    return @'
SET NOCOUNT ON;
SELECT TOP (1) s.SnapshotId AS collectionId, s.StartedUtc AS startedUtc, s.CompletedUtc AS completedUtc
FROM pim.ActiveAssignmentSnapshots s WHERE s.State = N'complete' AND s.CompletedUtc IS NOT NULL ORDER BY s.SnapshotId DESC;
'@
}

function New-PimUplinkPublishedField {
    <#
      PURE. The row of Get-PimUplinkPublishedSql -> Published { collectionId; collectionUtc; publishedUtc; newestCompleteUtc }:
        collectionId       the generation's SnapshotId (a whole number 1 .. 2^53-1)
        collectionUtc      when that read STARTED (the time the data was collected)
        publishedUtc       when it was COMPLETED = when the Manager started to show it
        newestCompleteUtc  the newest complete generation's completion -- the same generation in PIM (the Manager shows the
                           newest complete one)
        copiedUtc          NOT sent: PIM publishes in place (no copy step), and a key is never invented
      No row, or an id / time that does not fit (a completion before its start) = $null (Published left out).
    #>
    param([AllowNull()][object]$Row)
    if ($null -eq $Row -or $Row -is [System.DBNull]) { return $null }
    $idV = Get-PimUplinkField $Row 'collectionId'
    if ($idV -is [bool]) { return $null }
    $id = ConvertTo-PimUplinkCount $idV
    if ($null -eq $id -or $id -lt 1 -or $id -gt 9007199254740991) { return $null }
    $s = ConvertTo-PimUplinkUtc (Get-PimUplinkField $Row 'startedUtc'); $c = ConvertTo-PimUplinkUtc (Get-PimUplinkField $Row 'completedUtc')
    if ($null -eq $s -or $null -eq $c -or $c -lt $s) { return $null }
    return [pscustomobject][ordered]@{ collectionId = [long]$id; collectionUtc = (ConvertTo-PimUplinkIsoSecond $s); publishedUtc = (ConvertTo-PimUplinkIsoSecond $c); newestCompleteUtc = (ConvertTo-PimUplinkIsoSecond $c) }
}

function Get-PimUplinkPublished {
    <# -Query { param($sql) rows } (read-only) -> New-PimUplinkPublishedField of its first row, or $null. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Query)
    try { $row = @(& $Query (Get-PimUplinkPublishedSql)) | Select-Object -First 1; return (New-PimUplinkPublishedField -Row $row) }
    catch { Write-Warning "[uplink] Published could not be read: $($_.Exception.Message)"; return $null }
}

function Test-PimUplinkCoreBlockJson {
    <#
      PURE. The block as it would leave (-Json: the heartbeat's JSON text) holds -Name as an OBJECT, and LastRun.steps (when
      present) as a JSON ARRAY (the ActiveGuards lesson: PS 5.1 can write a list as {"value":[..]}). LastRunByVersion
      (LASTRUN-BY-VERSION-1) is the one ARRAY block: it must leave as a JSON array of objects, never a single object.
    #>
    param([Parameter(Mandatory)][string]$Json, [Parameter(Mandatory)][string]$Name, [AllowNull()][object]$Value)
    if ($Name -eq 'LastRunByVersion') { return $Json.Contains('"LastRunByVersion":[{') }
    if (-not $Json.Contains("`"${Name}`":{")) { return $false }
    if ($Name -eq 'LastRun' -and $null -ne $Value -and $Value.PSObject.Properties['steps'] -and -not $Json.Contains('"steps":[')) { return $false }
    return $true
}

# ---- Jobs --------------------------------------------------------------------------------------------------------
function Get-PimUplinkJobsMax { <# PURE. At most 60 items (Invardia). #> return 60 }

function Get-PimUplinkJobState {
    <# PURE. A run's closed state: ok | failed | warning | throttled | held | interrupted | skipped. #>
    param([AllowNull()][object]$Run)
    $st = "$($Run.status)".Trim().ToLowerInvariant()
    if ($st -in @('skipped', 'unimplemented', 'outofscope', 'disabled', 'cancelled')) { return 'skipped' }
    if ($st -in @('throttled', 'interrupted', 'held', 'warning')) { return $st }
    $o = Get-PimUplinkRunOutcome -Run $Run
    if ($o -eq 'failed') { return 'failed' }
    if ($o -eq 'warning') { return 'warning' }
    return 'ok'
}

function New-PimUplinkJobsField {
    <#
      PURE. Jobs: one item per ENABLED job of -Schedule whose name is a PRODUCT job (-ProductNames: the shipped catalog,
      Get-PimDefaultJobSchedule) -- a name a customer typed never leaves. At most 60, by name. -StateJobs: the scheduler
      state's job list (nextRunUtc). failStreak = finished FAILED runs in a row, newest first; throttled24h = throttled runs
      that finished in the last 24 hours (the history keeps the newest 10 per job).
    #>
    param([AllowNull()][object[]]$Schedule, [AllowNull()][object[]]$Runs, [AllowNull()][string[]]$ProductNames,
          [AllowNull()][object[]]$StateJobs = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    $prod = @{}; foreach ($n in @($ProductNames)) { if ("$n".Trim()) { $prod["$n".Trim().ToLowerInvariant()] = $true } }
    $next = @{}; foreach ($sj in @($StateJobs)) { if ($null -ne $sj -and "$($sj.name)".Trim()) { $next["$($sj.name)".Trim().ToLowerInvariant()] = $sj.nextRunUtc } }
    $by = Get-PimUplinkRunsByName -Runs $Runs
    $cut = $NowUtc.ToUniversalTime().AddHours(-24)
    $seen = @{}
    $items = New-Object System.Collections.Generic.List[object]
    foreach ($j in @(@($Schedule) | Where-Object { $null -ne $_ } | Sort-Object { "$($_.name)" })) {
        $name = "$($j.name)".Trim(); $lk = $name.ToLowerInvariant()
        if (-not $name -or -not $prod.ContainsKey($lk) -or $seen.ContainsKey($lk)) { continue }
        if ($j.PSObject.Properties['enabled'] -and -not [bool]$j.enabled) { continue }
        if ($items.Count -ge (Get-PimUplinkJobsMax)) { break }
        $seen[$lk] = $true
        $runs = @(); if ($by.ContainsKey($name)) { $runs = @($by[$name]) }
        $latest = $runs | Select-Object -First 1
        $fin = @($runs | Where-Object { "$($_.finishedUtc)".Trim() -and "$($_.status)".Trim().ToLowerInvariant() -ne 'running' })
        $state = 'never'
        if ($latest -and ("$($latest.status)".Trim().ToLowerInvariant() -eq 'running' -or -not "$($latest.finishedUtc)".Trim())) { $state = 'running' }
        elseif ($fin.Count) { $state = Get-PimUplinkJobState -Run $fin[0] }
        $streak = 0; foreach ($f in $fin) { if ((Get-PimUplinkJobState -Run $f) -eq 'failed') { $streak++ } elseif ((Get-PimUplinkJobState -Run $f) -eq 'skipped') { continue } else { break } }
        $thr = @($fin | Where-Object { "$($_.status)".Trim().ToLowerInvariant() -eq 'throttled' -and ($t = ConvertTo-PimUplinkUtc $_.finishedUtc) -and $t -ge $cut }).Count
        $dur = { param($r) if ($null -eq $r -or -not $r.PSObject.Properties['durationMs']) { $null } else { ConvertTo-PimUplinkCount $r.durationMs } }
        $nx = $null
        if ($j.PSObject.Properties['nextRunUtc'] -and "$($j.nextRunUtc)".Trim()) { $nx = ConvertTo-PimUplinkIso $j.nextRunUtc }
        elseif ($next.ContainsKey($lk)) { $nx = ConvertTo-PimUplinkIso $next[$lk] }
        $items.Add([pscustomobject][ordered]@{
            name = $name; state = $state
            lastStartUtc = $(if ($latest) { ConvertTo-PimUplinkIso $latest.startedUtc } else { $null })
            lastEndUtc = $(if ($fin.Count) { ConvertTo-PimUplinkIso $fin[0].finishedUtc } else { $null })
            durationMs = $(if ($fin.Count) { & $dur $fin[0] } else { $null })
            prevDurationMs = $(if ($fin.Count -gt 1) { & $dur $fin[1] } else { $null })
            nextRunUtc = $nx; failStreak = [long]$streak; throttled24h = [long]$thr
        })
    }
    return $items.ToArray()   # callers wrap in @()
}

# ---- Convergence / Mail / UpdatePending / SqlAccess / FeaturesChanged -------------------------------------------
function New-PimUplinkConvergenceField {
    <#
      PURE. Convergence from pim.Settings 'ConvergenceState' (its firstSeen map: item key -> first seen unconverged):
      unconverged = the items, persistent = those unconverged for 60 minutes or more (the verify-convergence grace, a
      literal), oldestFirstSeenUtc. Only counts and a time leave -- the item keys name groups and people. No state = $null.
    #>
    param([AllowNull()][object]$State, [datetime]$NowUtc = [datetime]::UtcNow)
    $st = ConvertFrom-PimUplinkStoredValue $State
    if ($null -eq $st) { return $null }
    $fs = Get-PimUplinkField $st 'firstSeen'
    $vals = @()
    if ($fs -is [System.Collections.IDictionary]) { $vals = @($fs.Values) } elseif ($null -ne $fs) { $vals = @($fs.PSObject.Properties | ForEach-Object { $_.Value }) }
    $now = $NowUtc.ToUniversalTime(); $n = 0; $p = 0; $oldest = $null
    foreach ($v in $vals) {
        $n++
        $t = ConvertTo-PimUplinkUtc $v
        if (-not $t) { continue }
        if (($now - $t).TotalMinutes -ge 60) { $p++ }
        if (-not $oldest -or $t -lt $oldest) { $oldest = $t }
    }
    return [pscustomobject][ordered]@{ unconverged = [long]$n; persistent = [long]$p; oldestFirstSeenUtc = $(if ($oldest) { $oldest.ToString('o') } else { $null }) }
}

function ConvertTo-PimUplinkMailMode {
    <# PURE. The stored MailMode -> none | sharedMailbox | smtp (absent / unknown = sharedMailbox, every install's default). #>
    param([AllowNull()][object]$Value)
    switch -regex ("$Value".Trim().Trim('"')) {
        '^(?i)(none|off)$'                     { return 'none' }
        '^(?i)(smtp|smtprelay|relay)$'         { return 'smtp' }
    }
    return 'sharedMailbox'
}

function New-PimUplinkMailField {
    <#
      PURE. Mail { mode; engine; manager } from pim.Settings 'MailMode' and 'MailSendProof' (each identity's last REAL send:
      { ok; at; reason; mode; sender }). Only ok + the time leave per identity -- never the reason text or a host. (ONE-SENDER-1:
      the ONE sender address leaves as Mail.sender, by Invardia's contract 4bf16e37.)
      An identity with no proof = null.
      MAIL-OFF-1 (2026-11-17): mode 'none' = mail switched off ON PURPOSE ("not set up (on purpose)") -> engine and manager are
      ALWAYS null: { mode = 'none'; engine = null; manager = null }. A proof stored before mail was switched off (e.g. an
      ok=false from a send attempt while no sender existed) never leaves, so a deliberate "no mail" is never "Mail does not work".
    #>
    # ONE-SENDER-1 point D (Invardia 2026-11-25; Invardia's side LIVE, commit 4bf16e37): + restriction = verified | pending |
    # not-verified | failed (the daily Graph probe of every sending identity, pim.Settings 'MailSenderProbe'), sender (the
    # ONE sender, pim.Settings 'MailSender') and drift (a component sends as another mailbox, or the setup check was made for
    # another one). All three optional/soft: no probe record yet -> restriction / drift left out; mode none -> unchanged.
    # 3.1.69 review: -SmtpRelay (pim.Settings 'SmtpRelay') -- in SMTP mode the relay's own From is the sender, and a different
    # MailSender is drift (even before any probe record exists)
    param([AllowNull()][object]$MailMode, [AllowNull()][object]$Proof, [AllowNull()][object]$Probe, [AllowNull()][object]$MailSender, [AllowNull()][object]$SetupCheck, [AllowNull()][object]$SmtpRelay)
    $mm = $MailMode; if ($mm -is [string] -and "$mm".Trim().StartsWith('"')) { try { $mm = $mm | ConvertFrom-Json } catch { } }
    $mode = ConvertTo-PimUplinkMailMode $mm
    if ($mode -eq 'none') { return [pscustomobject][ordered]@{ mode = 'none'; engine = $null; manager = $null } }
    $pr = ConvertFrom-PimUplinkStoredValue $Proof
    $snd = "$MailSender".Trim().Trim('"')   # stored as a JSON string ("x@y") or plain text -- only the address leaves
    $relayDrift = $false
    if ($mode -eq 'smtp') {
        $rf = "$(Get-PimUplinkField (ConvertFrom-PimUplinkStoredValue $SmtpRelay) 'from')".Trim()
        if (-not $rf -and $SmtpRelay -isnot [string]) { $rf = "$(Get-PimUplinkField $SmtpRelay 'from')".Trim() }
        if ($rf -and $snd -and $rf -ine $snd) { $relayDrift = $true }
        if ($rf) { $snd = $rf }   # the address mail really goes out as
    }
    $one = {
        param($role)
        $x = Get-PimUplinkField $pr $role
        if ($null -eq $x) { return $null }
        $ok = Get-PimUplinkField $x 'ok'
        if ($null -eq $ok) { return $null }
        # A proof taken with another mode or another sender says nothing about today's settings (same rule as the
        # Manager's own check, Get-PimMailSendProofVerdict): not proven = null, never a stale ok or a stale failure.
        $xm = "$(Get-PimUplinkField $x 'mode')".Trim().Trim('"'); $xs = "$(Get-PimUplinkField $x 'sender')".Trim()
        if ($xm -and (ConvertTo-PimUplinkMailMode $xm) -ne $mode) { return $null }
        if ($xs -and $snd -and $xs -ine $snd) { return $null }
        [pscustomobject][ordered]@{ ok = [bool]("$ok" -match '^(?i)(true|1)$'); atUtc = (ConvertTo-PimUplinkIso (Get-PimUplinkField $x 'at')) }
    }
    $o = [ordered]@{ mode = $mode; engine = (& $one 'engine'); manager = (& $one 'manager') }
    if ($snd) { $o['sender'] = $snd }
    $pb = ConvertFrom-PimUplinkStoredValue $Probe
    $rs = "$(Get-PimUplinkField $pb 'restriction')".Trim()
    if ($rs -in @('verified', 'pending', 'not-verified', 'failed')) {
        $o['restriction'] = $rs
        $drift = ("$(Get-PimUplinkField $pb 'drift')" -match '^(?i)(true|1)$')
        $pbS = "$(Get-PimUplinkField $pb 'sender')".Trim()
        if ($snd -and $pbS -and $pbS -ine $snd) { $drift = $true }   # the probe was taken for another sender than today's
        $sc = ConvertFrom-PimUplinkStoredValue $SetupCheck
        $scS = "$(Get-PimUplinkField $sc 'sender')".Trim()
        if ($snd -and $scS -and $scS -ine $snd) { $drift = $true }   # the mail-sender setup was made for another mailbox
        $o['drift'] = [bool]($drift -or $relayDrift)
    } elseif ($relayDrift) { $o['drift'] = $true }
    return [pscustomobject]$o
}

function New-PimUplinkUpdatePendingField {
    <# PURE. UpdatePending from the environment's UpdateState record (what the ring approved, what was last built, the hold, waiting since). #>
    param([AllowNull()][object]$UpdateState)
    $us = ConvertFrom-PimUplinkStoredValue $UpdateState
    if ($null -eq $us) { return $null }
    $s = { param($k) $v = "$(Get-PimUplinkField $us $k)".Trim(); if ($v -and $v.Length -le 40 -and $v -match '^[0-9A-Za-z.+-]+$') { $v } else { $null } }
    $h = Get-PimUplinkField $us 'hold'
    return [pscustomobject][ordered]@{
        approvedVersion = (& $s 'approvedVersion'); lastBuiltVersion = (& $s 'lastBuiltVersion')
        hold = $(if ($null -eq $h) { $false } else { [bool]("$h" -match '^(?i)(true|1)$') })
        waitingSinceUtc = (ConvertTo-PimUplinkIso (Get-PimUplinkField $us 'waitingSinceUtc'))
    }
}

function Get-PimUplinkUpdaterResultList { <# PURE. The closed list of lastUpdaterResult (Invardia heartbeatstate.ts, SI_HEARTBEAT_CONTRACT.Update). #> return @('succeeded', 'failed', 'nothing-to-do') }

function ConvertTo-PimUplinkUpdaterResult {
    <#
      PURE. UPD-07: one update run's recorded outcome + action (pim.Settings 'UpdateState', New-PimUpdateStateRecord) -> the
      closed lastUpdaterResult, or $null when the run says nothing that maps (never a guess):
        failed                   outcome failed, or attention (the run stopped and cannot go on alone -- the vendor telemetry
                                 maps it to failed too), or action failed
        succeeded                outcome ok and the run CHANGED something (action built / rolled / schema)
        nothing-to-do            outcome ok with action none, ahead (newer than the ring approves), waiting (the install key
                                 not claimed yet, or a running job deferred the schema step), skipped
    #>
    param([AllowNull()][string]$Outcome, [AllowNull()][string]$Action)
    $o = "$Outcome".Trim().ToLowerInvariant(); $a = "$Action".Trim().ToLowerInvariant()
    if ($o -in @('failed', 'attention') -or $a -eq 'failed') { return 'failed' }
    if ($o -eq 'ok' -and $a -in @('built', 'rolled', 'schema')) { return 'succeeded' }
    if ($o -eq 'ok' -and $a -in @('', 'none')) { return 'nothing-to-do' }
    if ($o -in @('ahead', 'waiting', 'skipped')) { return 'nothing-to-do' }
    return $null
}

function ConvertTo-PimUplinkVersionText {
    <#
      PURE. 3.1.72 K1 (TELEMETRY-SAME-1): a version as Invardia's Update.installed / Update.available take it -- 'x.y.z' or
      'x.y.z.n' -- from a version, a tag ('v3.1.72') or an image reference ('reg.azurecr.io/pim-manager:3.1.72', '@sha256:..'
      dropped: the updater records ToVersion as the image it rolled). '' when it is anything else (empty, 'latest', a digest
      only, two parts, five parts): the key is then LEFT OUT, never a wrong value. Small on purpose (the uplink does not load
      PIM-UpdateState.ps1's ConvertTo-PimUpdateStateVersion in every process).
    #>
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    if (-not ($Value -is [string] -or $Value -is [version])) { return '' }
    $s = "$Value".Trim()
    if (-not $s) { return '' }
    if ($s.Contains('@')) { $s = ($s -split '@')[0] }
    if ($s -match '[:/]') { $s = ($s -split ':')[-1] }
    $s = $s -replace '^(?i)v', ''
    if ($s -cnotmatch '^\d{1,9}\.\d{1,9}\.\d{1,9}(\.\d{1,9})?$') { return '' }
    return $s
}

function Get-PimUplinkUpdateVersions {
    <#
      PURE. 3.1.72 K1 (TELEMETRY-SAME-1, Invardia 2026-11-26 decision (b)): the two version keys of the heartbeat's Update block,
      from the updater's OWN run record (pim.Settings 'UpdateState', New-PimUpdateStateRecord), each only when it is a valid
      version (ConvertTo-PimUplinkVersionText) -- otherwise the key is left out:
        installed  = lastSuccessVersion: the version the last SUCCESSFUL update run left this install on (a roll records the
                     image it rolled to; a quiet run the version it found running; a failed run carries the previous one on;
                     caj-pim-secupdate records its swap in the same key, secupdate-job-entry.ps1 step 6)
        available  = approvedVersion: what this install's ring offered on the updater's last read (Invardia's signed manifest
                     / the ring channel, $script:PimRingApproved); a held install records none = left out
      Returns an ordered dictionary with 0, 1 or 2 keys. The deployment's record (kind 'deploy', no run yet) = none.
    #>
    param([AllowNull()][object]$UpdateState)
    $o = [ordered]@{}
    $us = ConvertFrom-PimUplinkStoredValue $UpdateState
    if ($null -eq $us -or "$(Get-PimUplinkField $us 'kind')".Trim() -ieq 'deploy') { return $o }
    $inst = ConvertTo-PimUplinkVersionText (Get-PimUplinkField $us 'lastSuccessVersion')
    if ($inst) { $o['installed'] = $inst }
    $avail = ConvertTo-PimUplinkVersionText (Get-PimUplinkField $us 'approvedVersion')
    if ($avail) { $o['available'] = $avail }
    return $o
}

function New-PimUplinkUpdateField {
    <#
      PURE. UPD-07 (framework ALIGN-AUTO-ALL item 2, "the updater reaches every install"): Update { lastUpdaterRunUtc;
      lastUpdaterResult } -- EXACTLY these two keys of Invardia's Update shape (heartbeatstate.ts SI_HEARTBEAT_CONTRACT.Update,
      the shape SI and EPS send; the contract is CLOSED, so no other key ever goes). The source is the updater's own run record
      (pim.Settings 'UpdateState', written by every exit path of the update run -- Send-PimUpdateOutcome). The heartbeat only
      reads it (no ARM, no Graph).
        lastUpdaterRunUtc  the run's tsUtc, ISO-8601 UTC 'yyyy-MM-ddTHH:mm:ssZ'
        lastUpdaterResult  succeeded | failed | nothing-to-do (ConvertTo-PimUplinkUpdaterResult); $null (JSON null) when the
                           record's outcome maps to none of them
      UPDATE-TRACK (clarified 2026-12-15): a 15-minute check that finds nothing opens no run -- its time (UpdateState.lastCheckUtc)
      is lastUpdaterRunUtc with 'nothing-to-do' when it is the newer one. A FAILED run stays the last word until a run ends well.
      No record, the deployment's record (kind 'deploy': no update run yet) or a record without a readable run time = $null:
      the field is LEFT OUT, never a guessed run.
      3.1.72 K1 (TELEMETRY-SAME-1, Invardia decision (b)): after the two run keys, installed + available from the same record
      (Get-PimUplinkUpdateVersions), each only when it is a valid version x.y.z / x.y.z.n -- else that key is left out.
    #>
    param([AllowNull()][object]$UpdateState)
    $us = ConvertFrom-PimUplinkStoredValue $UpdateState
    if ($null -eq $us) { return $null }
    if ("$(Get-PimUplinkField $us 'kind')".Trim() -ieq 'deploy') { return $null }
    $at = ConvertTo-PimUplinkUtc (Get-PimUplinkField $us 'tsUtc')
    if (-not $at) { return $null }
    $res = ConvertTo-PimUplinkUpdaterResult -Outcome "$(Get-PimUplinkField $us 'outcome')" -Action "$(Get-PimUplinkField $us 'action')"
    $ck = ConvertTo-PimUplinkUtc (Get-PimUplinkField $us 'lastCheckUtc')
    if ($ck -and $ck -gt $at -and $res -in @('succeeded', 'nothing-to-do')) { $at = $ck; $res = 'nothing-to-do' }
    $o = [ordered]@{ lastUpdaterRunUtc = $at.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture); lastUpdaterResult = $res }
    # 3.1.72 K1 (TELEMETRY-SAME-1): Update.installed / Update.available -- SOFT, each only when it is a valid version
    # (Get-PimUplinkUpdateVersions); PIM_UPLINK_UPDATEVERSIONS=0/off leaves both out (rollback switch).
    if ("$(Get-PimUplinkSwitchText -Name 'UPDATEVERSIONS')" -notmatch '^(?i)(0|off|false|no)$') {
        $uvs = Get-PimUplinkUpdateVersions -UpdateState $us
        foreach ($uvk in @($uvs.Keys)) { $o[$uvk] = $uvs[$uvk] }
    }
    # IMAGE-PRUNE CONTRACT point 5 (Invardia e1de70b7, 2026-11-12): Update.imagePrune -- the last clean-up's totals.
    # PIM_UPLINK_IMAGEPRUNE=0/off leaves it out; no (valid) record = left out.
    if ("$(Get-PimUplinkSwitchText -Name 'IMAGEPRUNE')" -notmatch '^(?i)(0|off|false|no)$') {
        $ip = ConvertTo-PimUplinkImagePrune -Value (Get-PimUplinkField $us 'imagePrune')
        if ($null -ne $ip) { $o['imagePrune'] = $ip }
    }
    # SEC-LANE-1 (Invardia 2e20fb60, 2026-11-14): Update.runningImages -- the images the install's apps / jobs run, as the
    # updater read them (UpdateState.runningImages). PIM_UPLINK_RUNNINGIMAGES=0/off leaves it out; none readable = left out.
    if ("$(Get-PimUplinkSwitchText -Name 'RUNNINGIMAGES')" -notmatch '^(?i)(0|off|false|no)$') {
        $ri = ConvertTo-PimUplinkRunningImages -Value (Get-PimUplinkField $us 'runningImages')
        if ($null -ne $ri) { $o['runningImages'] = @($ri) }
    }
    # SHARED-IMAGE-JOB-ADOPT-1 (HEARTBEAT-FIELDS): Update.imageUpdate* -- what Invardia's shared image-update job at this install
    # says about itself, as the updater read it (UpdateState.imageUpdate). PIM_UPLINK_IMAGEUPDATE=0/off leaves them out.
    if ("$(Get-PimUplinkSwitchText -Name 'IMAGEUPDATE')" -notmatch '^(?i)(0|off|false|no)$') {
        $iuf = ConvertTo-PimUplinkImageUpdate -Value (Get-PimUplinkField $us 'imageUpdate')
        foreach ($iuk in @($iuf.Keys)) { $o[$iuk] = $iuf[$iuk] }
    }
    # SEC-PATCH-PIPELINE-1 point 6 (Invardia 2026-11-26, TELEMETRY-SAME-1 shape, live): Update.revisions -- the updater's last
    # read of the apps' revision mode (UpdateState.revisions, Save-PimUpdaterRevisions). PIM_UPLINK_REVISIONS=0/off leaves it
    # out; no (valid) record = left out (soft).
    if ("$(Get-PimUplinkSwitchText -Name 'REVISIONS')" -notmatch '^(?i)(0|off|false|no)$') {
        $rv = ConvertTo-PimUplinkRevisions -Value (Get-PimUplinkField $us 'revisions')
        if ($null -ne $rv) { $o['revisions'] = $rv }
    }
    # RING-AUTHORITY-1 point 4(d) (framework, owner 2026-11-30): Update.ringSource -- 'record' when the last update run's ring
    # came from /head (it follows Invardia's record), 'own' when it used PIM_UPDATE_RING on a fallback. It is how Invardia
    # knows PIM's updater has switched (UPD-09 ring-mismatch). CLOSED values: anything else (a Community install, a run that
    # never asked) = left out. PIM_UPLINK_RINGSOURCE=0/off leaves it out (rollback switch).
    if ("$(Get-PimUplinkSwitchText -Name 'RINGSOURCE')" -notmatch '^(?i)(0|off|false|no)$') {
        $rsv = "$(Get-PimUplinkField $us 'updateRingSource')".Trim().ToLowerInvariant()
        if ($rsv -in @('record', 'own')) { $o['ringSource'] = $rsv }
    }
    # INSTALL-MON-STUCK-1: Update.hungStops -- OFF (PIM_UPLINK_HUNGSTOPS = 1 switches it on) until Invardia says it is live
    if (Test-PimUplinkOptInOn -Name 'HUNGSTOPS') { $hst = ConvertTo-PimUplinkHungStops -Value (Get-PimUplinkField $us 'hungStops'); if ($null -ne $hst) { $o['hungStops'] = $hst } }
    # UPDATE-HOLD-REPORT-1: Update.hold / holdFirstSeenUtc / days from the same record; what cannot be read is left out.
    $uh = Get-PimUplinkUpdateHold -UpdateState $us
    foreach ($uhk in @($uh.Keys)) { $o[$uhk] = $uh[$uhk] }
    return [pscustomobject]$o
}

function Test-PimUplinkOptInOn {
    <# A heartbeat field Invardia has NOT said is live: sent only when its switch says on (Get-PimUplinkSwitchText); not named or anything else = off. #>
    param([Parameter(Mandatory)][string]$Name)
    return [bool]((Get-PimUplinkSwitchText -Name $Name) -match '^(?i)(1|true|on|yes)$')
}

function ConvertTo-PimUplinkHungStops {
    <# PURE. UpdateState.hungStops (New-PimRollHungStopRecord) -> Invardia's Update.hungStops [<= 5, newest first] { job; execution; startUtc; stoppedUtc;
       ranMinutes; usualMinutes; readBack; ok; error (<= 300, scrubbed); kind }. A record without a plain job / execution is left out, an
       empty value drops its key; none = $null. #>
    param([AllowNull()][object]$Value)
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($h in @($Value)) {
        if ($null -eq $h -or $out.Count -ge 5) { continue }
        $job = "$(Get-PimUplinkField $h 'job')".Trim(); $ex = "$(Get-PimUplinkField $h 'execution')".Trim()
        if ($job -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$' -or $ex -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$') { continue }
        $it = [ordered]@{ job = $job; execution = $ex }
        foreach ($k in 'startUtc', 'stoppedUtc') { $t = ConvertTo-PimUplinkUtc (Get-PimUplinkField $h $k); if ($t) { $it[$k] = $t.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) } }
        foreach ($k in 'ranMinutes', 'usualMinutes') { $n = 0.0; $v = Get-PimUplinkField $h $k; if ("$v".Trim() -and [double]::TryParse("$v", [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$n) -and $n -ge 0) { $it[$k] = [math]::Round($n, 1) } }
        $rb = "$(Get-PimUplinkField $h 'readBack')".Trim(); if ($rb -match '^[A-Za-z0-9 ._-]{1,40}$') { $it['readBack'] = $rb }
        $okV = Get-PimUplinkField $h 'ok'; if ($okV -is [bool]) { $it['ok'] = $okV }
        $er = "$(Get-PimUplinkField $h 'error')"; if (Get-Command ConvertTo-AitUplinkRedacted -ErrorAction SilentlyContinue) { $er = "$(ConvertTo-AitUplinkRedacted -Text $er)" }
        $er = (("$er" -replace '[\x00-\x1f<>]', ' ') -replace '\s+', ' ').Trim(); if ($er.Length -gt 300) { $er = $er.Substring(0, 300).Trim() }; if ($er) { $it['error'] = $er }
        $kd = "$(Get-PimUplinkField $h 'kind')"; if ($kd -in @('hung', 'never-started')) { $it['kind'] = $kd }
        $out.Add([pscustomobject]$it)
    }
    if (-not $out.Count) { return $null }
    return , ([object[]]$out.ToArray())
}

function New-PimUplinkWarningsField {
    <# PURE. HEARTBEAT-FIELDS Warnings [<= 20] { code; sinceUtc }: the open causes of the currently failing items (pim.Settings 'EngineItemFailures'), each
       catalogue code once, since its oldest item. Nothing failing = $null. OFF until Invardia's PIM contract takes it. #>
    param([AllowNull()][object[]]$Failures)
    $by = [ordered]@{}
    foreach ($f in @($Failures)) {
        if ($null -eq $f -or -not "$(Get-PimUplinkField $f 'code')".Trim()) { continue }
        $c = "$((Get-PimFailureCodeInfo -Class "$(Get-PimUplinkField $f 'code')").code)"; if ($c -notmatch '^pim-[a-z]+-[0-9]{4}$') { continue }
        $t = ConvertTo-PimUplinkUtc (Get-PimUplinkField $f 'firstSeenUtc')
        if (-not $by.Contains($c)) { $by[$c] = $t } elseif ($null -ne $t -and ($null -eq $by[$c] -or $t -lt $by[$c])) { $by[$c] = $t }
    }
    if (-not $by.Count) { return $null }
    $o = @(foreach ($c in @($by.Keys | Select-Object -First 20)) { $i = [ordered]@{ code = $c }; if ($null -ne $by[$c]) { $i['sinceUtc'] = $by[$c].ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }; [pscustomobject]$i })
    return , ([object[]]$o)
}

function New-PimUplinkSourcesField {
    <# PURE. HEARTBEAT-FIELDS Sources [ { source graph | azure; lastGoodUtc } ]: when PIM last read each whole, from the active-assignments header
       (-Header: the row of Get-PimUplinkSecurityHeaderSql). A source with no read time is left out; none = $null. OFF until Invardia's PIM contract takes it. #>
    param([AllowNull()][object]$Header)
    $o = [System.Collections.Generic.List[object]]::new()
    foreach ($p in @('graph', 'e'), @('azure', 'z')) { $t = ConvertTo-PimUplinkUtc (Get-PimUplinkField $Header $p[1]); if ($null -ne $t) { $o.Add([pscustomobject][ordered]@{ source = $p[0]; lastGoodUtc = $t.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }) } }
    if (-not $o.Count) { return $null }
    return , ([object[]]$o.ToArray())
}

function Get-PimUplinkUpdateHold {
    <#
      PURE. UPDATE-HOLD-REPORT-1: three keys of the heartbeat's Update block, from the updater's run record (pim.Settings
      'UpdateState'). The settings sit on the updater job and no other process sees them, so the record is the only source:
        hold              true / false: PIM_UPDATE_HOLD=1 as the last run saw it (the as-built page reads the same key)
        holdFirstSeenUtc  the first run that saw this hold; $null (JSON null) when not held
        days              the code update days in plain words (UpdateState.updateDays), at most 60 characters
      What cannot be read is LEFT OUT: no true / false recorded = no hold and no holdFirstSeenUtc (never false); held without a
      readable time = no holdFirstSeenUtc; no text, a longer one or one with other signs = no days (never 'every day', never cut).
      UpdatePending.hold is another field and is not touched. Returns an ordered dictionary with 0 to 3 keys.
    #>
    param([AllowNull()][object]$UpdateState)
    $o = [ordered]@{}
    $us = ConvertFrom-PimUplinkStoredValue $UpdateState
    if ($null -eq $us) { return $o }
    $h = Get-PimUplinkField $us 'hold'
    if ($h -is [bool]) {
        $o['hold'] = $h
        if (-not $h) { $o['holdFirstSeenUtc'] = $null }
        else {
            $seen = ConvertTo-PimUplinkUtc (Get-PimUplinkField $us 'holdFirstSeenUtc')
            if ($seen) { $o['holdFirstSeenUtc'] = $seen.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
        }
    }
    $d = Get-PimUplinkField $us 'updateDays'
    if ($d -is [string] -and $d.Trim().Length -le 60 -and $d.Trim() -match '^[A-Za-z][A-Za-z0-9 ,]*$') { $o['days'] = $d.Trim() }
    return $o
}

function Get-PimUplinkSupportQuerySetting { <# PURE. LITERAL. The updater's support read path record (= Get-PimSupportQueryPathSetting; PIM-Uplink.ps1 stands alone). #> return 'SupportQueryPath' }

function ConvertTo-PimUplinkSupportQuery {
    <#
      PURE. SUPPORT-READ-DEPLOY-EXISTING-1 / HEARTBEAT-FIELDS v8: Invardia's Update.supportQuery, EXACTLY { job; reason? } --
      job from the closed list present | waiting-grant | off (anything else, also '' = the updater could not say = $null: left
      out, never a guess and never 'ok'); reason plain printable text, at most 200 characters, left out when empty. A record
      older than -MaxAgeHours (checkedUtc) or without a readable time = $null (the updater stopped reading it).
    #>
    param([AllowNull()][object]$Value, [datetime]$NowUtc = [datetime]::UtcNow, [int]$MaxAgeHours = 48)
    $v = ConvertFrom-PimUplinkStoredValue $Value
    if ($null -eq $v) { return $null }
    $job = "$(Get-PimUplinkField $v 'job')".Trim().ToLowerInvariant()
    if ($job -cnotin @('present', 'waiting-grant', 'off')) { return $null }
    $at = ConvertTo-PimUplinkUtc (Get-PimUplinkField $v 'checkedUtc')
    if (-not $at -or ($NowUtc.ToUniversalTime() - $at).TotalHours -gt $MaxAgeHours) { return $null }
    $o = [ordered]@{ job = $job }
    $rs = (("$(Get-PimUplinkField $v 'reason')" -replace '[^\x20-\x7E]', ' ') -replace '\s+', ' ').Trim()
    if ($rs.Length -gt 200) { $rs = $rs.Substring(0, 197).TrimEnd() + '...' }
    if ($rs) { $o['reason'] = $rs }
    return [pscustomobject]$o
}

# ---- HEARTBEAT-WORKER-METADATA-BLOCK-1 (framework HEARTBEAT-FIELDS v4, live on Invardia 1.0.1805) ----------------------------
# WorkerMetadataBlock = [<= 20, unique worker] { worker; state applied | missing | failed | not-used; reason? (<= 200, the
# Alerts.object allow-list); atUtc } -- per hybrid worker server, its OWN read-back of the VM-token block (Install-PimHybridWorker
# Invoke-PimImdsRuleStep -> bin\metadata-block.json -> the worker heartbeat pim.Settings 'HybridWorkerHeartbeat'.metadataBlock).
# A CLOSED security item: exactly these keys. A bad item is left out ALONE here (Invardia would drop it too); no hybrid worker /
# none reported = the field is left out (never an invented 'missing'). Identified heartbeat only. PIM_UPLINK_WORKERMETADATABLOCK=0 = off.
function Get-PimUplinkWorkerMetadataBlockStates { <# PURE. LITERAL. Invardia's closed list. #> return @('applied', 'missing', 'failed', 'not-used') }
function Get-PimUplinkWorkerMetadataBlockMax { <# PURE. LITERAL. At most 20 items. #> return 20 }
function Test-PimUplinkWorkerMetadataBlockOn {
    <# PURE. PIM_UPLINK_WORKERMETADATABLOCK: ON by default (Invardia live 1.0.1805); 0 / false / off / no = off. #>
    param([AllowNull()][string]$Value = (Get-PimUplinkSwitchText -Name 'WORKERMETADATABLOCK'))
    return -not [bool]("$Value".Trim() -match '^(?i)(0|false|off|no)$')
}
function ConvertTo-PimUplinkAllowListText {
    <# PURE. Plain text inside the Alerts.object allow-list (letters, digits, spaces and . , : ; - _ / ( ) [ ] ' # @ + = %), <= -Max; '' = none. #>
    param([AllowNull()][object]$Text, [int]$Max = 200)
    $t = ("$Text" -replace "[^\p{L}\p{N} .,:;\-_/()\[\]'#@+=%]", ' ') -replace '\s+', ' '
    $t = $t.Trim()
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max).TrimEnd() }
    return $t
}
function New-PimUplinkWorkerMetadataBlockField {
    <#
      PURE. The worker heartbeat (pim.Settings 'HybridWorkerHeartbeat', text or object) -> [object[]] of items, or $null (no
      worker heartbeat, no 'metadataBlock', or no valid item = left out). Per item, SOFT: a bad worker name, a state outside the
      list, an unreadable time or a repeated worker (case-insensitive) is left out alone. Reported more than 30 days ago = out.
    #>
    param([AllowNull()][object]$Heartbeat, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $hb = ConvertFrom-PimUplinkStoredValue $Heartbeat
        $mb = Get-PimUplinkField $hb 'metadataBlock'
        if ($null -eq $mb) { return $null }
        $pairs = @(if ($mb -is [System.Collections.IDictionary]) { foreach ($k in @($mb.Keys)) { [pscustomobject]@{ Name = "$k"; Value = $mb[$k] } } }
                   else { foreach ($p in @($mb.PSObject.Properties)) { [pscustomobject]@{ Name = "$($p.Name)"; Value = $p.Value } } })
        $seen = @{}; $items = New-Object System.Collections.Generic.List[object]
        # ORDINAL order (deterministic on every host and culture): of two names that differ only in case the first wins
        [string[]]$names = @($pairs | ForEach-Object { "$($_.Name)" }); [Array]::Sort($names, [StringComparer]::Ordinal)
        $byName = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
        foreach ($p in $pairs) { if (-not $byName.ContainsKey("$($p.Name)")) { $byName["$($p.Name)"] = $p } }
        foreach ($p in @(foreach ($nm in $names) { $byName[$nm] })) {
            $w = "$($p.Name)".Trim()
            if ($w -cnotmatch '^[A-Za-z0-9._-]{1,63}$' -or $seen.ContainsKey($w.ToLowerInvariant())) { continue }
            $st = "$(Get-PimUplinkField $p.Value 'state')".Trim()
            if ((Get-PimUplinkWorkerMetadataBlockStates) -cnotcontains $st) { continue }
            $at = ConvertTo-PimUplinkUtc (Get-PimUplinkField $p.Value 'atUtc')
            if ($null -eq $at -or $at -gt $NowUtc.ToUniversalTime().AddMinutes(10) -or ($NowUtc.ToUniversalTime() - $at).TotalDays -gt 30) { continue }
            $it = [ordered]@{ worker = $w; state = $st }
            $rs = ConvertTo-PimUplinkAllowListText (Get-PimUplinkField $p.Value 'reason') -Max 200
            if ($rs) { $it['reason'] = $rs }
            $it['atUtc'] = $at.ToString('yyyy-MM-ddTHH:mm:ssZ')
            $seen[$w.ToLowerInvariant()] = $true
            $items.Add([pscustomobject]$it)
            if ($items.Count -ge (Get-PimUplinkWorkerMetadataBlockMax)) { break }
        }
        if ($items.Count -eq 0) { return $null }
        return [object[]]$items.ToArray()
    } catch { return $null }
}

# ---- HEARTBEAT-V5-FIELDS-1 (framework HEARTBEAT-FIELDS v5 + UPDATE-1.4 + ONE-SENDER-1 D; LIVE at Invardia since 2026-12-12) ----
# (a) Telemetry { enabled; changedUtc } -- the install's own telemetry switch: enabled = true on every identified heartbeat (it is
#     sent, so the switch is on), changedUtc = when it last changed, from UplinkState.telemetryChangedUtc (the first cycle ever =
#     telemetry started; an opt-in that landed; an opt-out that landed). Not known (an install from before 3.1.93 that never
#     changed it since) = left out ("null when unknown"), never an invented time. The opt-out itself is reported by the one
#     'optout' record (its field list is closed), so enabled = false is never put on a heartbeat.
# (b) Mail.senders [<= 10, unique identity] { identity; restriction restricted | unrestricted | unknown; checkedUtc } -- per
#     sending identity from the daily sender check (pim.Settings 'MailSenderProbe'.identities): identity = the identity's
#     install name (engine -> the engine job, rfa -> the request app; a plain name, never a mailbox), restriction: verified ->
#     restricted; the other mailbox ALLOWED (a tenant-wide Mail.Send) -> unrestricted; anything else -> unknown. An identity
#     without a check time is left out alone; a list that cannot be built is left out (Mail kept).
# ONE switch for both, ON by default: PIM_UPLINK_V5FIELDS = 0 / false / off / no leaves both out.
function Test-PimUplinkV5FieldsOn {
    <# PURE. PIM_UPLINK_V5FIELDS: ON by default (Invardia: HEARTBEAT-FIELDS v5 live since 2026-12-12, 1.0.1861); 0 / false / off / no = off. #>
    param([AllowNull()][string]$Value = (Get-PimUplinkSwitchText -Name 'V5FIELDS'))
    return -not [bool]("$Value".Trim() -match '^(?i)(0|false|off|no)$')
}
function New-PimUplinkTelemetryField {
    <# PURE. -ChangedUtc = when the switch last changed (UplinkState.telemetryChangedUtc) -> [pscustomobject]{ enabled = $true; changedUtc } or $null (unknown / unreadable). #>
    param([AllowNull()][object]$ChangedUtc)
    $t = ConvertTo-PimUplinkUtc $ChangedUtc
    if ($null -eq $t) { return $null }
    return [pscustomobject][ordered]@{ enabled = $true; changedUtc = $t.ToString('yyyy-MM-ddTHH:mm:ssZ') }
}
function Get-PimUplinkMailSenderIdentityNames {
    <# PURE. The probe's roles -> the identity's install name (Get-PimInstallName when loaded, else today's default names). #>
    $n = @{ engine = 'ca-pim-tick'; rfa = 'ca-pim-rfa' }
    if (Get-Command Get-PimInstallName -ErrorAction SilentlyContinue) {
        foreach ($pair in @(@('engine', 'engine'), @('rfa', 'requests'))) {
            try { $v = "$(Get-PimInstallName -Role $pair[1])".Trim(); if ($v) { $n[$pair[0]] = $v } } catch { }
        }
    }
    return $n
}
function New-PimUplinkMailSendersField {
    <#
      PURE. pim.Settings 'MailSenderProbe' -> [object[]] Mail.senders, or $null (no record / no identity / nothing valid). -Names
      role -> identity name (Get-PimUplinkMailSenderIdentityNames). An identity name outside ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$
      (an '@' included), a repeated identity (case-insensitive) or a missing / unreadable check time = that item left out.
    #>
    param([AllowNull()][object]$Probe, [AllowNull()][hashtable]$Names = $null)
    try {
        $pb = ConvertFrom-PimUplinkStoredValue $Probe
        if ($null -eq $pb) { return $null }
        if ($null -eq $Names) { $Names = Get-PimUplinkMailSenderIdentityNames }
        $seen = @{}; $items = New-Object System.Collections.Generic.List[object]
        foreach ($i in @(Get-PimUplinkField $pb 'identities')) {
            if ($null -eq $i) { continue }
            $role = "$(Get-PimUplinkField $i 'role')".Trim().ToLowerInvariant()
            $idn = $(if ($role -and $Names.ContainsKey($role)) { "$($Names[$role])".Trim() } else { '' })
            if ($idn -cnotmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$' -or $seen.ContainsKey($idn.ToLowerInvariant())) { continue }
            $at = ConvertTo-PimUplinkUtc (Get-PimUplinkField $i 'at')
            if ($null -eq $at) { continue }
            $rs = "$(Get-PimUplinkField $i 'restriction')".Trim()
            $pv = "$(Get-PimUplinkField $i 'probeVerdict')".Trim()
            $r = $(if ($pv -ceq 'allowed') { 'unrestricted' } elseif ($rs -ceq 'verified') { 'restricted' } else { 'unknown' })
            $seen[$idn.ToLowerInvariant()] = $true
            $items.Add([pscustomobject][ordered]@{ identity = $idn; restriction = $r; checkedUtc = $at.ToString('yyyy-MM-ddTHH:mm:ssZ') })
            if ($items.Count -ge 10) { break }
        }
        if ($items.Count -eq 0) { return $null }
        return [object[]]$items.ToArray()
    } catch { return $null }
}

function ConvertTo-PimUplinkRevisions {
    <#
      PURE. Invardia's Update.revisions (SEC-PATCH-PIPELINE-1 point 6, TELEMETRY-SAME-1), EXACTLY { single: bool (every
      container app read is Single with latest 100 %); activeRevisions: int (the HIGHEST active count on any one app; 1 = good);
      apps: int (apps read); readUtc: ISO }. NO app names. Anything invalid -- a missing / non-boolean single, a negative or
      non-whole count, apps 0, an unreadable time -- = $null (the key is left out, never a guess).
    #>
    param([AllowNull()][object]$Value)
    $v = ConvertFrom-PimUplinkStoredValue $Value
    if ($null -eq $v) { return $null }
    $sg = Get-PimUplinkField $v 'single'
    if ($sg -is [bool]) { $single = $sg } elseif ("$sg" -match '^(?i)(true|false)$') { $single = ("$sg" -match '^(?i)true$') } else { return $null }
    $ar = Get-PimUplinkField $v 'activeRevisions'; $ap = Get-PimUplinkField $v 'apps'
    if ($ar -is [bool] -or $ap -is [bool]) { return $null }
    $arN = ConvertTo-PimUplinkCount $ar; $apN = ConvertTo-PimUplinkCount $ap
    if ($null -eq $arN -or $null -eq $apN -or $apN -lt 1 -or $arN -gt 1000 -or $apN -gt 1000) { return $null }
    $t = ConvertTo-PimUplinkUtc (Get-PimUplinkField $v 'readUtc'); if (-not $t) { return $null }
    return [pscustomobject][ordered]@{ single = [bool]$single; activeRevisions = [int]$arN; apps = [int]$apN
                                       readUtc = $t.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
}

function ConvertTo-PimUplinkRunningImages {
    <#
      PURE. Invardia's Update.runningImages shape (heartbeatstate.ts, SEC-LANE-1), EXACTLY these keys per item:
        { component (req, a-z0-9._-, max 80); repo (a-z0-9._/-, max 80); digest ('sha256:' + 64 hex); dotnet (x.y.z); readUtc;
          baseRepo + baseDigest (the Microsoft image it sits on, from the shared image-update job; both or neither) }
      at most 40, component unique. A key whose value does not fit is left out of that item (never a guess); an item without
      a valid component is dropped. Nothing valid = $null (the field is left out).
    #>
    param([AllowNull()][object]$Value)
    try {
        if ($null -eq $Value) { return $null }
        $items = New-Object System.Collections.Generic.List[object]; $seen = @{}
        foreach ($r in @($Value)) {
            if ($null -eq $r) { continue }
            $comp = "$(Get-PimUplinkField $r 'component')".Trim().ToLowerInvariant()
            if ($comp -notmatch '^[a-z0-9][a-z0-9._-]{0,79}$' -or $seen.ContainsKey($comp)) { continue }
            $seen[$comp] = $true
            $it = [ordered]@{ component = $comp }
            $repo = "$(Get-PimUplinkField $r 'repo')".Trim().ToLowerInvariant(); if ($repo -match '^[a-z0-9][a-z0-9._/-]{0,79}$') { $it['repo'] = $repo }
            $dg = "$(Get-PimUplinkField $r 'digest')".Trim().ToLowerInvariant(); if ($dg -match '^sha256:[0-9a-f]{64}$') { $it['digest'] = $dg }
            $dn = "$(Get-PimUplinkField $r 'dotnet')".Trim(); if ($dn -match '^\d+\.\d+\.\d+$') { $it['dotnet'] = $dn }
            $at = ConvertTo-PimUplinkUtc (Get-PimUplinkField $r 'readUtc')
            if ($at) { $it['readUtc'] = $at.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
            $bRepo = "$(Get-PimUplinkField $r 'baseRepo')".Trim(); $bDg = "$(Get-PimUplinkField $r 'baseDigest')".Trim()
            $cm = "$(Get-PimUplinkField $r 'commit')".Trim(); if ($cm -cmatch '^[0-9a-f]{7,40}$') { $it['commit'] = $cm }   # HEARTBEAT-FIELDS v10: the commit the image was built from
            if ($bRepo -cmatch '^mcr\.microsoft\.com/[a-z0-9][a-z0-9._/-]{0,79}$' -and $bDg -cmatch '^sha256:[0-9a-f]{64}$') { $it['baseRepo'] = $bRepo; $it['baseDigest'] = $bDg }
            $items.Add([pscustomobject]$it)
            if ($items.Count -ge 40) { break }
        }
        if (-not $items.Count) { return $null }
        # the comma keeps ONE item an array (the contract is an array; a bare object would be refused by its shape)
        return , @($items.ToArray())
    } catch { return $null }
}

function ConvertTo-PimUplinkImageUpdate {
    <#
      PURE. Invardia's Update.imageUpdate* fields (HEARTBEAT-FIELDS) from UpdateState.imageUpdate -> [ordered], EMPTY when there is
      nothing valid: imageUpdatePhase / imageUpdateResult (closed lists), imageUpdateSequence (a whole number above 0),
      imageUpdateError / imageUpdateWarning (at most 200 characters, no markup, no line break), imageUpdateTool (x.y.z). A value
      that does not fit is left out, never changed into another.
    #>
    param([AllowNull()][object]$Value)
    $o = [ordered]@{}
    if ($null -eq $Value) { return $o }
    $ph = "$(Get-PimUplinkField $Value 'imageUpdatePhase')"; if ($ph -cin @('building', 'swapping', 'proving', 'rollingback', 'done')) { $o['imageUpdatePhase'] = $ph }
    $rs = "$(Get-PimUplinkField $Value 'imageUpdateResult')"
    if ($rs -cin @('applied', 'building', 'waiting', 'nothing-new', 'nothing-to-move', 'rolled-back', 'dropped', 'retry', 'failed', 'auth-failed', 'not-listed')) { $o['imageUpdateResult'] = $rs }
    $sq = 0; if ([int]::TryParse("$(Get-PimUplinkField $Value 'imageUpdateSequence')", [ref]$sq) -and $sq -gt 0) { $o['imageUpdateSequence'] = $sq }
    foreach ($k in 'imageUpdateError', 'imageUpdateWarning') {
        $t = ("$(Get-PimUplinkField $Value $k)" -replace '[\u0000-\u001f\u007f]+', ' ' -replace '[<>]', '' -replace '\s{2,}', ' ').Trim()
        if ($t.Length -gt 200) { $t = $t.Substring(0, 199) + '~' }
        if ($t) { $o[$k] = $t }
    }
    $tv = "$(Get-PimUplinkField $Value 'imageUpdateTool')"; if ($tv -match '^\d+\.\d+\.\d+$') { $o['imageUpdateTool'] = $tv }
    return $o
}

function ConvertTo-PimUplinkImagePrune {
    <#
      PURE. Invardia's Update.imagePrune shape, EXACTLY these keys (SI + PIM, Invardia e1de70b7):
        { done: bool; deleted: int; atUtc: ISO UTC; version: string; repos: [ { repo; before; kept; children; deleted; left; failed } ] }
      repo lower-case a-z0-9._/- (max 80), at most 20 repos, every count a whole number >= 0 ('left' not read back = 0 is NOT
      sent as a fact: such a repo is left out). The source is UpdateState.imagePrune, written by the updater after its clean-up
      (update-job-entry step 3b). Anything that does not fit = $null (the field is left out; Invardia's check is soft too).
    #>
    param([AllowNull()][object]$Value)
    try {
        if ($null -eq $Value) { return $null }
        $at = ConvertTo-PimUplinkUtc (Get-PimUplinkField $Value 'atUtc')
        if (-not $at) { return $null }
        $ver = "$(Get-PimUplinkField $Value 'version')".Trim()
        if (-not $ver -or $ver.Length -gt 50) { return $null }
        $n = { param($o, $k) $v = Get-PimUplinkField $o $k; $i = 0L; if ($null -eq $v -or -not [long]::TryParse("$v", [ref]$i) -or $i -lt 0) { return $null }; return [int]$i }
        $del = & $n $Value 'deleted'; if ($null -eq $del) { return $null }
        $repos = New-Object System.Collections.Generic.List[object]
        foreach ($r in @(Get-PimUplinkField $Value 'repos')) {
            if ($null -eq $r) { continue }
            $name = "$(Get-PimUplinkField $r 'repository')".Trim().ToLowerInvariant()
            if (-not $name) { $name = "$(Get-PimUplinkField $r 'repo')".Trim().ToLowerInvariant() }
            if ($name -notmatch '^[a-z0-9._/-]{1,80}$') { continue }
            $before = & $n $r 'total'; if ($null -eq $before) { $before = & $n $r 'before' }
            $vals = @{ kept = (& $n $r 'kept'); children = (& $n $r 'children'); deleted = (& $n $r 'deleted'); left = (& $n $r 'left'); failed = (& $n $r 'failed') }
            if ($null -eq $before -or @($vals.Values | Where-Object { $null -eq $_ }).Count) { continue }
            $repos.Add([pscustomobject][ordered]@{ repo = $name; before = $before; kept = $vals.kept; children = $vals.children; deleted = $vals.deleted; left = $vals.left; failed = $vals.failed })
            if ($repos.Count -ge 20) { break }
        }
        $done = [bool]("$(Get-PimUplinkField $Value 'done')" -match '^(?i)(true|1)$')
        return [pscustomobject][ordered]@{ done = $done; deleted = $del; atUtc = $at.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture); version = $ver; repos = @($repos.ToArray()) }
    } catch { return $null }
}

function New-PimUplinkSqlAccessField {
    <#
      PURE. SqlAccess from UpdateState.sqlAccess -- the verdict the UPDATER records after its access converge
      (New-PimSqlAccessVerdict, PIM-SqlAccess.ps1). The heartbeat only reads it, so the tick needs no right on the signed
      procedure. Not recorded yet = $null.
    #>
    param([AllowNull()][object]$UpdateState)
    $us = ConvertFrom-PimUplinkStoredValue $UpdateState
    $sa = Get-PimUplinkField $us 'sqlAccess'
    if ($null -eq $sa) { return $null }
    $m = "$(Get-PimUplinkField $sa 'model')".Trim()
    if ($m -notin @('least-privilege', 'broad')) { return $null }
    $b = { param($k) $v = Get-PimUplinkField $sa $k; if ($null -eq $v) { $null } else { [bool]("$v" -match '^(?i)(true|1)$') } }
    # SCHEMA-OWNER-1 (3.1.109): the web app's rights are not fully reduced while database check 3 is missing (run 2 = no), and not
    # known to be while it could not be read
    $r2 = & $b 'run2'
    switch ("$(Get-PimUplinkField (Get-PimUplinkField $us 'setupFacts') 'dbCheck3')".Trim().ToLowerInvariant()) { 'missing' { $r2 = $false } 'unknown' { if ($r2) { $r2 = $null } } }
    return [pscustomobject][ordered]@{ model = $m; run1 = (& $b 'run1'); run2 = $r2; updaterInAdminGroup = (& $b 'updaterInAdminGroup')
                                       checkedUtc = (ConvertTo-PimUplinkIso (Get-PimUplinkField $sa 'checkedUtc')) }
}

function New-PimUplinkSignInField {
    <#
      PURE. Framework 8.17 SignIn { layer, version } from UpdateState.signIn -- the layer the UPDATER read from the running
      Manager app (Get-PimSignInLayer). The heartbeat only reads it (the tick reads no ARM). Closed list: signin-front /
      easyauth / none; version only for signin-front (a short dotted number), else null. Not recorded / unknown = $null.
    #>
    param([AllowNull()][object]$UpdateState)
    $us = ConvertFrom-PimUplinkStoredValue $UpdateState
    $si = Get-PimUplinkField $us 'signIn'
    if ($null -eq $si) { return $null }
    $layer = "$(Get-PimUplinkField $si 'layer')".Trim().ToLowerInvariant()
    if ($layer -notin @('signin-front', 'easyauth', 'none')) { return $null }
    $ver = $null
    if ($layer -eq 'signin-front') { $v = "$(Get-PimUplinkField $si 'version')".Trim(); if ($v -match '^\d{1,4}(\.\d{1,6}){1,3}$') { $ver = $v } }
    return [pscustomobject][ordered]@{ layer = $layer; version = $ver }
}

function New-PimUplinkBuildPoolField {
    <#
      PURE. BUILDPOOL-11G (framework rule 11g) BuildPool { tier; count; building; checkedUtc } from UpdateState.buildPool --
      what the UPDATER read of the registry build pool (Invoke-PimAcrBuildPoolConverge). The heartbeat only reads it (the
      tick reads no ARM). tier 'S1'..'S3' (a string), count a whole number >= 0, building a bool, checkedUtc ISO-8601 UTC.
      Not recorded (an install with no pool) or not in that shape = $null: the field is left out.
    #>
    param([AllowNull()][object]$UpdateState)
    $us = ConvertFrom-PimUplinkStoredValue $UpdateState
    $bp = Get-PimUplinkField $us 'buildPool'
    if ($null -eq $bp) { return $null }
    $tier = "$(Get-PimUplinkField $bp 'tier')".Trim().ToUpperInvariant()
    if ($tier -notmatch '^S[1-3]$') { return $null }
    $cnt = ConvertTo-PimUplinkCount (Get-PimUplinkField $bp 'count')
    if ($null -eq $cnt) { return $null }
    $bv = Get-PimUplinkField $bp 'building'
    $bld = $(if ($bv -is [bool]) { $bv } elseif ("$bv" -match '^(?i)(true|1)$') { $true } elseif ("$bv" -match '^(?i)(false|0)$') { $false } else { $null })
    if ($null -eq $bld) { return $null }
    $at = ConvertTo-PimUplinkUtc (Get-PimUplinkField $bp 'checkedUtc')
    if (-not $at) { return $null }
    return [pscustomobject][ordered]@{ tier = $tier; count = [int]$cnt; building = [bool]$bld; checkedUtc = $at.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") }
}

function Get-PimUplinkFeaturesChangedMax { <# PURE. At most 40 ids (Invardia). #> return 40 }

function New-PimUplinkFeaturesChangedField {
    <#
      PURE. FeaturesChanged: '<area>.<name>:<on|off>' for every feature whose resolved gate differs from its catalog
      default (-Gates: key -> enabled; -Catalog: the feature catalog). Closed ids only (the catalog's own keys; a key without
      a dot gets the area 'feature'), sorted, at most 40. Nothing changed = an empty list.
    #>
    param([AllowNull()][System.Collections.IDictionary]$Gates, [AllowNull()][object[]]$Catalog)
    if ($null -eq $Gates -or $null -eq $Catalog) { return $null }
    $ids = New-Object System.Collections.Generic.List[string]
    foreach ($f in @($Catalog)) {
        $key = "$(Get-PimUplinkField $f 'key')".Trim().ToLowerInvariant()
        if (-not $key -or -not $Gates.Contains("$(Get-PimUplinkField $f 'key')")) { continue }
        $def = [bool](Get-PimUplinkField $f 'defaultEnabled'); $now = [bool]$Gates["$(Get-PimUplinkField $f 'key')"]
        if ($def -eq $now) { continue }
        $id = ($key -replace '[^a-z0-9.-]', '-'); if ($id -notmatch '\.') { $id = "feature.$id" }
        if ($id -notmatch '^[a-z0-9-]+\.[a-z0-9.-]+$') { continue }
        $ids.Add("${id}:$(if ($now) { 'on' } else { 'off' })")
    }
    return @($ids.ToArray() | Sort-Object | Select-Object -First (Get-PimUplinkFeaturesChangedMax))   # callers wrap in @(): nothing changed = []
}

# ---------------------------------------------------------------------------------------------------------------------
# SQL-STATS-PROOF (framework 12.27 point 5; Invardia's contract, owner-approved, the SAME shape SI and EPS send -- one
# contract, PRO-COMMUNITY-SAME): the IDENTIFIED heartbeat's Database object, so Invardia can SEE that statistics are kept
# fresh and how close the database runs to its tier's limits. EXACTLY these keys, every one SOFT (unreadable = left out,
# never a guess, never a failed heartbeat):
#   tier               DATABASEPROPERTYEX(DB_NAME(), 'ServiceObjective')            e.g. 'Basic', 'S0', 'GP_S_Gen5_1'
#   dtu                the DTU of a DTU tier (Get-PimUplinkDtuForTier, a literal map); vCore / pool / unknown = left out
#   maxSizeMb          DATABASEPROPERTYEX(DB_NAME(), 'MaxSizeInBytes') / 1 MB
#   usedMb             SUM(FILEPROPERTY(name, 'SpaceUsed')) of the ROWS files, MB
#   peakLogWritePct1h  MAX(avg_log_write_percent) over the last hour, sys.dm_db_resource_stats (0-100)
#   minutesAtLimit1h   the minutes of the last hour in which cpu / data io / log write / memory reached >= 99 % (0-60)
#   statsAsync         sys.databases.is_auto_update_stats_async_on for DB_ID()
#   statsStalePct      share (0-100) of the pim-schema user-table statistics whose modification_counter > 20 % of rows + 500
#                      (the SAME rule pim.usp_RefreshStatistics refreshes by), sys.dm_db_stats_properties
#   statsRefreshedUtc  the last successful post-write refresh (pim.Settings 'StatisticsRefreshedUtc', written by
#                      Invoke-PimSqlStatisticsRefresh)
# THE READ: pim.usp_DatabaseStats (WITH EXECUTE AS OWNER, created by the ADMIN run; the engine holds EXECUTE on it and
# nothing else -- the DMVs need VIEW DATABASE STATE, which no runtime identity holds). Not there yet / EXECUTE not granted
# yet = the same reads DIRECTLY, each on its own: the base facts always work; the resource and statistics reads only with
# the right, else those keys are left out.
# ---------------------------------------------------------------------------------------------------------------------
function Get-PimUplinkDatabaseKeys {
    <# PURE. The closed key list of Database, in order (a literal). Nothing else ever goes. #>
    return @('tier', 'dtu', 'maxSizeMb', 'usedMb', 'peakLogWritePct1h', 'minutesAtLimit1h', 'statsAsync', 'statsStalePct', 'statsRefreshedUtc')
}

function Get-PimUplinkDatabasePinned {
    <#
      PURE. OPEN-27 (Invardia 2026-11-20): Database.pinned from the updater's run record UpdateState.setupFacts.sqlTier
      (Get-PimSqlTierFact): 'pinned-below' = $true; ok / raised / below = $false; anything else (n/a, unknown, not recorded)
      = $null -- the key is left out (never a guessed value).
    #>
    param([AllowNull()][object]$UpdateState)
    $us = ConvertFrom-PimUplinkStoredValue $UpdateState
    $sf = Get-PimUplinkField $us 'setupFacts'
    $t = "$(Get-PimUplinkField $sf 'sqlTier')".Trim().ToLowerInvariant()
    if ($t -eq 'pinned-below') { return $true }
    if ($t -in @('ok', 'raised', 'below')) { return $false }
    return $null
}

function Get-PimUplinkDatabaseProcSql { <# PURE. The one statement of the read (a literal). #> return 'EXEC pim.usp_DatabaseStats;' }

function Get-PimUplinkDatabaseBaseSql {
    <# PURE. READ-ONLY. The direct fallback, base half: needs no right beyond CONNECT (the SQL space read has used it since 100.36). #>
    return @"
SELECT CAST(DATABASEPROPERTYEX(DB_NAME(), 'ServiceObjective') AS NVARCHAR(60)) AS tier,
       CAST(DATABASEPROPERTYEX(DB_NAME(), 'MaxSizeInBytes') AS BIGINT) / 1048576 AS maxSizeMb,
       (SELECT SUM(CAST(FILEPROPERTY(name, 'SpaceUsed') AS BIGINT)) * 8 / 1024 FROM sys.database_files WHERE type_desc = 'ROWS') AS usedMb,
       (SELECT CAST(is_auto_update_stats_async_on AS INT) FROM sys.databases WHERE database_id = DB_ID()) AS statsAsync
"@
}

function Get-PimUplinkDatabaseLoadSql {
    <# PURE. READ-ONLY. The direct fallback, load half (VIEW DATABASE STATE): the last hour of sys.dm_db_resource_stats (15-second rows). #>
    return @"
SELECT COUNT(*) AS loadIntervals, MAX(avg_log_write_percent) AS peakLogWritePct1h,
       COUNT(DISTINCT CASE WHEN avg_cpu_percent >= 99 OR avg_data_io_percent >= 99 OR avg_log_write_percent >= 99 OR avg_memory_usage_percent >= 99
                           THEN DATEDIFF(MINUTE, DATEADD(HOUR, -1, SYSUTCDATETIME()), end_time) END) AS minutesAtLimit1h
FROM sys.dm_db_resource_stats WHERE end_time > DATEADD(HOUR, -1, SYSUTCDATETIME())
"@
}

function Get-PimUplinkDatabaseStatsSql {
    <# PURE. READ-ONLY. The direct fallback, statistics half: one row per pim user-table statistic (rows / modifications NULL = not readable). #>
    return @"
SELECT sp.rows AS [rows], sp.modification_counter AS modifications
FROM sys.stats s
JOIN sys.tables t ON t.object_id = s.object_id
OUTER APPLY sys.dm_db_stats_properties(s.object_id, s.stats_id) sp
WHERE t.schema_id = SCHEMA_ID(N'pim') AND t.is_ms_shipped = 0
"@
}

function ConvertTo-PimUplinkDbNumber {
    <# PURE. A number (int / decimal / double / invariant text) as [double], or $null (null, DBNull, bool, text, NaN). #>
    param([AllowNull()][object]$Value)
    if ($null -eq $Value -or $Value -is [System.DBNull] -or $Value -is [bool]) { return $null }
    $d = 0.0
    if (-not [double]::TryParse("$(if ($Value -is [System.IFormattable]) { $Value.ToString($null, [Globalization.CultureInfo]::InvariantCulture) } else { $Value })", [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$d)) { return $null }
    if ([double]::IsNaN($d) -or [double]::IsInfinity($d)) { return $null }
    return $d
}

function Get-PimUplinkDtuForTier {
    <# PURE. The DTUs of an Azure SQL DTU service objective (a literal map); a vCore / pool / unknown objective = $null. #>
    param([AllowNull()][string]$Tier)
    $map = @{ 'basic' = 5; 's0' = 10; 's1' = 20; 's2' = 50; 's3' = 100; 's4' = 200; 's6' = 400; 's7' = 800; 's9' = 1600; 's12' = 3000
              'p1' = 125; 'p2' = 250; 'p4' = 500; 'p6' = 1000; 'p11' = 1750; 'p15' = 4000 }
    $k = "$Tier".Trim().ToLowerInvariant()
    if ($map.ContainsKey($k)) { return [int]$map[$k] }
    return $null
}

function Test-PimUplinkStatisticStale {
    <#
      PURE. The stale rule, the SAME as pim.usp_RefreshStatistics: modification_counter > (rows * 20 / 100) + 500, with SQL's
      integer division. $null when either number is unreadable (the statistic has never been built, or no right to read it).
    #>
    param([AllowNull()][object]$Rows, [AllowNull()][object]$Modifications)
    $r = ConvertTo-PimUplinkDbNumber $Rows; $m = ConvertTo-PimUplinkDbNumber $Modifications
    if ($null -eq $r -or $null -eq $m -or $r -lt 0 -or $m -lt 0) { return $null }
    return [bool]([long]$m -gt ([math]::Floor([long]$r * 20 / 100) + 500))
}

function Get-PimUplinkStatsStaleCounts {
    <# PURE. Per-statistic rows (rows, modifications) -> @{ statsTotal; statsReadable; statsStale } (Test-PimUplinkStatisticStale). #>
    param([AllowNull()][object[]]$Rows)
    $t = 0; $rd = 0; $st = 0
    foreach ($x in @($Rows)) {
        if ($null -eq $x) { continue }
        $t++
        $s = Test-PimUplinkStatisticStale -Rows (Get-PimUplinkField $x 'rows') -Modifications (Get-PimUplinkField $x 'modifications')
        if ($null -eq $s) { continue }
        $rd++; if ($s) { $st++ }
    }
    return [ordered]@{ statsTotal = $t; statsReadable = $rd; statsStale = $st }
}

function ConvertTo-PimUplinkStatsStalePct {
    <#
      PURE. statsStalePct = stale / readable * 100 as a WHOLE number 0-100, a half rounded UP (12.5 -> 13, 12.4 -> 12) --
      the same contract as EPS 2.1.9 (one contract for both products; [math]::Round alone rounds a half to even). Nothing
      readable (no statistic, or none the identity may read) = $null: left out -- an unreadable database is never reported
      as "0 % stale".
    #>
    param([AllowNull()][object]$Readable, [AllowNull()][object]$Stale)
    $r = ConvertTo-PimUplinkDbNumber $Readable; $s = ConvertTo-PimUplinkDbNumber $Stale
    if ($null -eq $r -or $null -eq $s -or $r -le 0 -or $s -lt 0 -or $s -gt $r) { return $null }
    # decimal arithmetic: 1/8 * 100 is exactly 12.5, never 12.4999... in a double
    return [int][math]::Round((100 * [decimal]$s) / [decimal]$r, 0, [MidpointRounding]::AwayFromZero)
}

function New-PimUplinkDatabaseField {
    <#
      PURE. The Database object from -Facts (the read: tier, maxSizeMb, usedMb, statsAsync, loadIntervals, peakLogWritePct1h,
      minutesAtLimit1h, statsReadable, statsStale) and -RefreshedUtc (pim.Settings 'StatisticsRefreshedUtc'). Only the keys of
      Get-PimUplinkDatabaseKeys, in that order; a key whose value is missing or out of range is LEFT OUT; nothing at all = $null.
        peakLogWritePct1h / minutesAtLimit1h  only when the hour holds at least one resource row (no rows = not read, never 0)
        minutesAtLimit1h                      an integer, at most 60 (the minute buckets of an hour can touch 61)
    #>
    param([AllowNull()][object]$Facts, [AllowNull()][object]$RefreshedUtc = $null)
    $o = [ordered]@{}
    $n = { param($k) ConvertTo-PimUplinkDbNumber (Get-PimUplinkField $Facts $k) }
    $tier = "$(Get-PimUplinkField $Facts 'tier')".Trim()
    if ($tier -match '^[A-Za-z0-9._-]{1,40}$') {
        $o['tier'] = $tier
        $dtu = Get-PimUplinkDtuForTier -Tier $tier; if ($null -ne $dtu) { $o['dtu'] = $dtu }
    }
    $mx = & $n 'maxSizeMb'; if ($null -ne $mx -and $mx -gt 0) { $o['maxSizeMb'] = [long][math]::Floor($mx) }
    $us = & $n 'usedMb';    if ($null -ne $us -and $us -ge 0) { $o['usedMb'] = [long][math]::Floor($us) }
    $iv = & $n 'loadIntervals'
    if ($null -ne $iv -and $iv -gt 0) {
        $pk = & $n 'peakLogWritePct1h'; if ($null -ne $pk -and $pk -ge 0 -and $pk -le 100) { $o['peakLogWritePct1h'] = [double][math]::Round($pk, 1) }
        $mi = & $n 'minutesAtLimit1h';  if ($null -ne $mi -and $mi -ge 0) { $o['minutesAtLimit1h'] = [int][math]::Min([double]60, [math]::Floor([double]$mi)) }
    }
    $sa = Get-PimUplinkField $Facts 'statsAsync'
    if ($sa -is [bool]) { $o['statsAsync'] = $sa }
    elseif ("$sa".Trim() -match '^(1|(?i:true))$') { $o['statsAsync'] = $true }
    elseif ("$sa".Trim() -match '^(0|(?i:false))$') { $o['statsAsync'] = $false }
    $pct = ConvertTo-PimUplinkStatsStalePct -Readable (Get-PimUplinkField $Facts 'statsReadable') -Stale (Get-PimUplinkField $Facts 'statsStale')
    if ($null -ne $pct) { $o['statsStalePct'] = $pct }
    # the stored value is a JSON string ("..."), already parsed text, or a [datetime] (PowerShell 7's ConvertFrom-Json)
    $rv = $RefreshedUtc; if ($rv -is [string]) { $rv = "$rv".Trim().Trim('"') }
    $at = ConvertTo-PimUplinkUtc $rv
    if ($at) { $o['statsRefreshedUtc'] = $at.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
    if (-not $o.Count) { return $null }
    return [pscustomobject]$o
}

function Get-PimUplinkDatabaseFacts {
    <#
      The read behind Database. -Query { param($sql) rows } (read-only; the job binds Invoke-PimSqlQuery on the store's own
      connection). First pim.usp_DatabaseStats (one row, every value); when that fails (not created yet, EXECUTE not granted
      yet) the three direct reads, EACH ON ITS OWN, so one refused read leaves only its keys out. Never throws. Returns an
      ordered map of the facts it could read, plus 'source' = procedure | direct | none.
    #>
    param([Parameter(Mandatory)][scriptblock]$Query)
    $f = [ordered]@{}
    $copy = { param($row, [string[]]$keys) foreach ($k in $keys) { $v = Get-PimUplinkField $row $k; if ($null -ne $v -and $v -isnot [System.DBNull]) { $f[$k] = $v } } }
    $all = @('tier', 'maxSizeMb', 'usedMb', 'statsAsync', 'loadIntervals', 'peakLogWritePct1h', 'minutesAtLimit1h', 'statsTotal', 'statsReadable', 'statsStale')
    $row = $null
    try { $row = @(& $Query (Get-PimUplinkDatabaseProcSql)) | Select-Object -First 1 } catch { $row = $null; Write-Verbose "[uplink] Database: pim.usp_DatabaseStats not read ($((("$($_.Exception.Message)") -split "`n")[0])) -- the direct reads" }
    if ($null -ne $row) { & $copy $row $all; $f['source'] = 'procedure'; return $f }
    try { $b = @(& $Query (Get-PimUplinkDatabaseBaseSql)) | Select-Object -First 1; if ($null -ne $b) { & $copy $b @('tier', 'maxSizeMb', 'usedMb', 'statsAsync') } } catch { Write-Verbose "[uplink] Database: the base facts were not read: $($_.Exception.Message)" }
    try { $l = @(& $Query (Get-PimUplinkDatabaseLoadSql)) | Select-Object -First 1; if ($null -ne $l) { & $copy $l @('loadIntervals', 'peakLogWritePct1h', 'minutesAtLimit1h') } } catch { Write-Verbose "[uplink] Database: the resource stats were not read (no VIEW DATABASE STATE): $($_.Exception.Message)" }
    try { $c = Get-PimUplinkStatsStaleCounts -Rows ([object[]]@(& $Query (Get-PimUplinkDatabaseStatsSql))); foreach ($k in @($c.Keys)) { $f[$k] = $c[$k] } } catch { Write-Verbose "[uplink] Database: the statistics were not read: $($_.Exception.Message)" }
    $f['source'] = $(if ($f.Count) { 'direct' } else { 'none' })
    return $f
}

function Get-PimUplinkStateFields {
    <#
      The structured fields that are SWITCHED ON and readable: an ordered map field -> value. -Switches: field -> on
      (Get-PimUplinkStateFieldSwitches). Every source is a seam: -GetSetting { param($Name) } (pim.Settings), -Query
      { param($Sql) } (rows; read-only), -Runs (the job run history; $null = not read), -Schedule / -ProductJobNames /
      -StateJobs (the jobs), -UpdateState, -Gates / -Catalog (the features), -HybridAdOn / -HybridWorkerState. Each field
      is built on its own: a source that throws leaves THAT field out, never the others. Never throws.
    #>
    [CmdletBinding()] param([AllowNull()][System.Collections.IDictionary]$Switches, [scriptblock]$GetSetting = $null, [scriptblock]$Query = $null,
          [AllowNull()][object[]]$Runs = $null, [AllowNull()][object[]]$Schedule = $null, [AllowNull()][string[]]$ProductJobNames = $null,
          [AllowNull()][object[]]$StateJobs = @(), [AllowNull()][object]$UpdateState = $null, [bool]$UpdateStateRead = $false,
          [AllowNull()][System.Collections.IDictionary]$Gates = $null, [AllowNull()][object[]]$Catalog = $null,
          [bool]$HybridAdOn = $false, [AllowNull()][object]$HybridWorkerState = $null, [datetime]$NowUtc = [datetime]::UtcNow,
          # framework 8.18: UpdatePending's { signal; raisedAt; startedUtc } -- ON by default (UPDATE-NOW-HEAD);
          # PIM_UPLINK_UPDATENOWFIELDS = 0/false/off/no is the off-switch (the same rule as Test-PimUpdateNowFieldsOn)
          [bool]$UpdateNowFields = (-not [bool]((Get-PimUplinkSwitchText -Name 'UPDATENOWFIELDS') -match '^(?i)(0|false|off|no)$')),
          # TRUST-1 round 5: Security's per-domain collectionUtc / partNotRead -- ON by default, PIM_UPLINK_TRUSTFIELDS=0 = rollback (Test-PimUplinkTrustFieldsOn)
          [bool]$TrustFields = (Test-PimUplinkTrustFieldsOn))
    # every local here starts with __sf (or is $out): a caller's seam scriptblock reads ITS variables through dynamic
    # scope, and a local named like one of them would shadow it (a test stub returned $null that way)
    $out = [ordered]@{}
    if ($null -eq $Switches) { return $out }
    $__sfOn = { param($f) $Switches.Contains($f) -and [bool]$Switches[$f] }
    if ((& $__sfOn 'Security') -and $Query) {
        try {
            $__sfSecRows = @(& $Query (Get-PimUplinkSecuritySql))
            # TRUST-1 round 4 item 3: the header's part lists + read times, ONE small read (unreadable = $null = as before)
            # round 5 G9: a header read that FAILS holds every domain (never "as before"); the trust-field switch decides the shape
            $__sfHdr = $null; $__sfHdrBad = $false; try { $__sfHdr = @(& $Query (Get-PimUplinkSecurityHeaderSql)) | Select-Object -First 1 } catch { $__sfHdr = $null; $__sfHdrBad = $true }
            $__sfV = New-PimUplinkSecurityField -Rows $__sfSecRows -Header $__sfHdr -HeaderUnreadable:$__sfHdrBad -TrustFields $TrustFields; if ($null -ne $__sfV) { $out['Security'] = $__sfV } }
        catch { Write-Warning "[uplink] Security could not be read: $($_.Exception.Message)" }
    }
    if ((& $__sfOn 'Collections') -and $null -ne $Runs) {
        try {
            $__sfSnapRow = $null; $__sfSnapOk = $false
            if ($Query) { try { $__sfSnapRow = @(& $Query (Get-PimUplinkSnapshotSql)) | Select-Object -First 1; $__sfSnapOk = $true } catch { $__sfSnapOk = $false } }
            $out['Collections'] = [object[]]@(New-PimUplinkCollectionsField -Runs $Runs -Snapshot $__sfSnapRow -SnapshotRead $__sfSnapOk -HybridAdOn $HybridAdOn -HybridWorkerState $HybridWorkerState)
        } catch { Write-Warning "[uplink] Collections could not be built: $($_.Exception.Message)" }
    }
    if ((& $__sfOn 'Jobs') -and $null -ne $Runs -and $null -ne $Schedule -and $null -ne $ProductJobNames) {
        try { $out['Jobs'] = [object[]]@(New-PimUplinkJobsField -Schedule $Schedule -Runs $Runs -ProductNames $ProductJobNames -StateJobs $StateJobs -NowUtc $NowUtc) }
        catch { Write-Warning "[uplink] Jobs could not be built: $($_.Exception.Message)" }
    }
    if ((& $__sfOn 'Convergence') -and $GetSetting) {
        try { $__sfV = New-PimUplinkConvergenceField -State (& $GetSetting 'ConvergenceState') -NowUtc $NowUtc; if ($null -ne $__sfV) { $out['Convergence'] = $__sfV } }
        catch { Write-Warning "[uplink] Convergence could not be read: $($_.Exception.Message)" }
    }
    if ((& $__sfOn 'Mail') -and $GetSetting) {
        # ONE-SENDER-1 point D: + the daily sender check (restriction), the ONE sender and the drift flag
        try { $out['Mail'] = New-PimUplinkMailField -MailMode (& $GetSetting 'MailMode') -Proof (& $GetSetting 'MailSendProof') -Probe (& $GetSetting 'MailSenderProbe') -MailSender (& $GetSetting 'MailSender') -SetupCheck (& $GetSetting 'MailSenderSetupCheck') -SmtpRelay (& $GetSetting 'SmtpRelay') }
        catch { Write-Warning "[uplink] Mail could not be read: $($_.Exception.Message)" }
        # HEARTBEAT-V5-FIELDS-1 (b): Mail.senders per sending identity -- SOFT, left out alone (Mail kept); mode none = never;
        # PIM_UPLINK_V5FIELDS=0 leaves it out (Test-PimUplinkV5FieldsOn, ON by default: Invardia live since 2026-12-12)
        if ($out.Contains('Mail') -and $null -ne $out['Mail'] -and "$($out['Mail'].mode)" -ne 'none' -and (Test-PimUplinkV5FieldsOn)) {
            try { $__sfMs = New-PimUplinkMailSendersField -Probe (& $GetSetting 'MailSenderProbe'); if ($null -ne $__sfMs) { $out['Mail'] | Add-Member -NotePropertyName 'senders' -NotePropertyValue ([object[]]$__sfMs) -Force } }
            catch { Write-Warning "[uplink] Mail.senders could not be built: $($_.Exception.Message)" }
        }
    }
    if ((& $__sfOn 'UpdatePending') -and $UpdateStateRead) {
        try {
            $__sfV = New-PimUplinkUpdatePendingField -UpdateState $UpdateState
            # framework 8.18 UPDATE-NOW: { signal; raisedAt; startedUtc } from pim.Settings 'UpdateNowState' (written by the
            # updater's 15-minute check) -- ON by default, PIM_UPLINK_UPDATENOWFIELDS=0 switches them off. Unreadable = the
            # three are left out, UpdatePending goes as before.
            if ($null -ne $__sfV -and $UpdateNowFields -and $GetSetting) {
                try {
                    # loaded HERE, in this function's scope, when the caller has not (the tick does not load the updater's files)
                    if (-not (Get-Command New-PimUpdateNowPendingFields -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-UpdateNow.ps1') }
                    $__sfUn = New-PimUpdateNowPendingFields -State (& $GetSetting 'UpdateNowState') -NowUtc $NowUtc
                    foreach ($__sfK in @($__sfUn.Keys)) { $__sfV | Add-Member -NotePropertyName $__sfK -NotePropertyValue $__sfUn[$__sfK] -Force }
                } catch { Write-Warning "[uplink] the update-now fields could not be read: $($_.Exception.Message)" }
            }
            if ($null -ne $__sfV) { $out['UpdatePending'] = $__sfV }
        } catch { Write-Warning "[uplink] UpdatePending could not be built: $($_.Exception.Message)" }
    }
    if ((& $__sfOn 'SqlAccess') -and $UpdateStateRead) {
        try { $__sfV = New-PimUplinkSqlAccessField -UpdateState $UpdateState; if ($null -ne $__sfV) { $out['SqlAccess'] = $__sfV } } catch { Write-Warning "[uplink] SqlAccess could not be built: $($_.Exception.Message)" }
    }
    if ((& $__sfOn 'FeaturesChanged') -and $null -ne $Gates -and $null -ne $Catalog) {
        try { $out['FeaturesChanged'] = [string[]]@(New-PimUplinkFeaturesChangedField -Gates $Gates -Catalog $Catalog) } catch { Write-Warning "[uplink] FeaturesChanged could not be built: $($_.Exception.Message)" }
    }
    if ((& $__sfOn 'SignIn') -and $UpdateStateRead) {
        # framework 8.17 (Invardia validator live 2026-10-20 22:30Z, soft); PIM_UPLINK_SIGNIN=0 switches it off
        try { $__sfV = New-PimUplinkSignInField -UpdateState $UpdateState; if ($null -ne $__sfV) { $out['SignIn'] = $__sfV } } catch { Write-Warning "[uplink] SignIn could not be built: $($_.Exception.Message)" }
    }
    if ((& $__sfOn 'Update') -and $UpdateStateRead) {
        # UPD-07 (framework ALIGN-AUTO-ALL item 2); PIM_UPLINK_UPDATE=0 switches it off; no update run recorded = left out
        try {
            $__sfV = New-PimUplinkUpdateField -UpdateState $UpdateState
            # SUPPORT-READ-DEPLOY-EXISTING-1 / HEARTBEAT-FIELDS v8 (3.1.93): Update.supportQuery { job present | waiting-grant | off;
            # reason? } -- SOFT, from the UPDATER's record (pim.Settings SupportQueryPath); unreadable / stale / not a closed word =
            # left out (never 'ok' for a path that is not deployed). PIM_UPLINK_SUPPORTQUERY=0/off leaves it out (rollback switch).
            if ($null -ne $__sfV -and $GetSetting -and "$(Get-PimUplinkSwitchText -Name 'SUPPORTQUERY')" -notmatch '^(?i)(0|off|false|no)$') {
                try { $__sfSq = ConvertTo-PimUplinkSupportQuery -Value (& $GetSetting (Get-PimUplinkSupportQuerySetting)) -NowUtc $NowUtc; if ($null -ne $__sfSq) { $__sfV | Add-Member -NotePropertyName 'supportQuery' -NotePropertyValue $__sfSq -Force } }
                catch { Write-Warning "[uplink] Update.supportQuery could not be read: $($_.Exception.Message)" }
            }
            if ($null -ne $__sfV) { $out['Update'] = $__sfV }
        } catch { Write-Warning "[uplink] Update could not be built: $($_.Exception.Message)" }
    }
    if ((& $__sfOn 'BuildPool') -and $UpdateStateRead) {
        # BUILDPOOL-11G (framework rule 11g); PIM_UPLINK_BUILDPOOL=0 switches it off; no pool recorded = left out
        try { $__sfV = New-PimUplinkBuildPoolField -UpdateState $UpdateState; if ($null -ne $__sfV) { $out['BuildPool'] = $__sfV } } catch { Write-Warning "[uplink] BuildPool could not be built: $($_.Exception.Message)" }
    }
    if ((& $__sfOn 'Database') -and $Query) {
        # SQL-STATS-PROOF (framework 12.27 point 5); PIM_UPLINK_DATABASE=0 switches it off; every key soft, nothing readable = left out
        try {
            $__sfRef = $null; if ($GetSetting) { try { $__sfRef = & $GetSetting 'StatisticsRefreshedUtc' } catch { $__sfRef = $null } }
            $__sfV = New-PimUplinkDatabaseField -Facts (Get-PimUplinkDatabaseFacts -Query $Query) -RefreshedUtc $__sfRef
            # OPEN-27 (Invardia 2026-11-20): pinned = the tier is held by a pim-sql-tier-pin tag below the product tier (the
            # UPDATER's recorded fact; the heartbeat reads no ARM) -- Invardia's sizing check skips a pinned tier
            if ($null -ne $__sfV) { $__sfPin = Get-PimUplinkDatabasePinned -UpdateState $UpdateState; if ($null -ne $__sfPin) { $__sfV | Add-Member -NotePropertyName 'pinned' -NotePropertyValue ([bool]$__sfPin) -Force } }
            if ($null -ne $__sfV) { $out['Database'] = $__sfV }
        } catch { Write-Warning "[uplink] Database could not be built: $($_.Exception.Message)" }
    }
    if ((& $__sfOn 'FirstAdminSeed') -and $GetSetting) {
        # FIRST-SUPERADMIN-1: { state; atUtc } from pim.Settings FirstAdminSeed + ManagerAccess (no SuperAdmin = 'pending'); a read
        # that fails leaves the key out (soft); PIM_UPLINK_FIRSTADMINSEED=0 switches it off. No name, no object id on the wire.
        try {
            # loaded HERE, in this function's scope, when the caller has not
            if (-not (Get-Command Get-PimFirstAdminHeartbeatField -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-FirstAdminSeed.ps1') }
            $__sfFaRecOk = $true; $__sfFaRec = $null; try { $__sfFaRec = & $GetSetting 'FirstAdminSeed' } catch { $__sfFaRecOk = $false }
            # DATA-PIM-001: "a SuperAdmin exists" = an ACTIVE SuperAdmin grant in pim.AccessGrant (one COUNT, read-only; no name, no
            # object id). No -Query seam or a failed read = not readable (the key is left out). pim.Settings ManagerAccess is not read.
            $__sfFaAccOk = $false; $__sfFaAcc = $null
            if ($Query) {
                try {
                    $__sfFaN = @(& $Query "SELECT COUNT_BIG(*) AS n FROM pim.AccessGrant WHERE Scope = N'manager' AND Role = N'SuperAdmin' AND ValidFrom <= SYSUTCDATETIME() AND (ValidTo IS NULL OR ValidTo > SYSUTCDATETIME());")
                    $__sfFaCount = if ($__sfFaN.Count) { [int]"$($__sfFaN[0].n)" } else { 0 }
                    $__sfFaAcc = [pscustomobject]@{ managerAccess = @(for ($__sfI = 0; $__sfI -lt [Math]::Min($__sfFaCount, 1); $__sfI++) { [pscustomobject]@{ identity = 'access-grant'; role = 'SuperAdmin' } }) }
                    $__sfFaAccOk = $true
                } catch { $__sfFaAccOk = $false }
            }
            # the updater's leftover-grant finding (step 2h-ter, UpdateState.setupFacts.firstAdminGrant) -> the soft key
            # leftoverGrant (true = reported, false = checked and none left, left out when not checked); state is untouched
            $__sfFaGrant = ''; try { $__sfFaGrant = "$(Get-PimUplinkField (Get-PimUplinkField (ConvertFrom-PimUplinkStoredValue $UpdateState) 'setupFacts') 'firstAdminGrant')".Trim() } catch { $__sfFaGrant = '' }
            $__sfV = Get-PimFirstAdminHeartbeatField -Record $__sfFaRec -Access $__sfFaAcc -RecordReadable $__sfFaRecOk -AccessReadable $__sfFaAccOk -LeftoverGrant $__sfFaGrant
            # DATA-PIM-001: the env SuperAdmin list grants nothing any more (the updater moved its bound names into pim.AccessGrant,
            # counted above), so the soft field settingSuperAdmins is no longer sent.
            if ($null -ne $__sfV) { $out['FirstAdminSeed'] = $__sfV }
        } catch { Write-Warning "[uplink] FirstAdminSeed could not be built: $($_.Exception.Message)" }
    }
    if ((& $__sfOn 'GroupsRecord') -and $GetSetting) {
        # GROUP-SAME-NAME-1: { done; atUtc } -- did the groups job have its first full pass (since 2.4.672 it writes down its groups then), and when. No name, no
        # id, no count. Not readable = left out (soft); PIM_UPLINK_GROUPSRECORD=0 switches it off.
        try {
            $__sfV = & $GetSetting 'GroupObjectPins'; if ($__sfV -is [string] -and "$__sfV".Trim()) { $__sfV = "$__sfV" | ConvertFrom-Json -ErrorAction Stop }
            $__sfGr = [ordered]@{ done = [bool]"$__sfV".Trim() }
            $__sfAt = ConvertTo-PimUplinkMarkText $(if ($__sfV -is [System.Collections.IDictionary]) { $__sfV['migratedUtc'] } elseif ($__sfV) { $__sfV.migratedUtc })
            if ($__sfGr.done -and $__sfAt) { $__sfGr['atUtc'] = $__sfAt }
            $out['GroupsRecord'] = [pscustomobject]$__sfGr
        } catch { Write-Warning "[uplink] GroupsRecord could not be read: $($_.Exception.Message)" }
    }
    return $out
}

function Get-PimUplinkBundleKindFields {
    <#
      PURE. R4-05 (review round 1, Invardia: SOFT heartbeat fields) -- which signed bundle the managed tenant's LAST successful pull
      read: @{ bundleKind = 'tenant' | 'shared' | 'disabled'; bundleKindAtUtc = ISO-8601 UTC } from pim.Settings 'DownlinkBundleKind'
      ({ kind; atUtc }, written by the downlink job). $null (= both left out) when the install is not an MSP managed tenant, nothing
      is recorded, the record does not read, the kind is not one of the three (an unknown value is never sent) or its time is
      not a time.
    #>
    param([AllowNull()][object]$Stored, [AllowEmptyString()][string]$ScenarioRole = '')
    if ("$ScenarioRole".Trim() -ne 'msp-managed' -or $null -eq $Stored) { return $null }
    $rec = $Stored
    if ($rec -is [string]) { if (-not "$rec".Trim()) { return $null }; try { $rec = "$rec" | ConvertFrom-Json } catch { return $null } }
    $k = ''; $at = $null
    if ($rec -is [System.Collections.IDictionary]) { $k = "$($rec['kind'])"; $at = $rec['atUtc'] }
    elseif ($rec.PSObject.Properties['kind']) { $k = "$($rec.kind)"; if ($rec.PSObject.Properties['atUtc']) { $at = $rec.atUtc } }
    $k = $k.Trim()
    if ($k -cnotin @('tenant', 'shared', 'disabled')) { return $null }
    $iso = ConvertTo-PimUplinkIsoSecond -Value $at
    if (-not $iso) { return $null }
    return [ordered]@{ bundleKind = $k; bundleKindAtUtc = $iso }
}

function Add-PimUplinkRuleFields {
    <#
      The rules' own heartbeat fields (-Fields: name -> { } builder) on the IDENTIFIED heartbeat -Record. Each builder runs on its own:
      $null, a throw or a value that does not read as the agreed JSON (an object or a text; every list inside an array -- the
      Windows PowerShell 5.1 trap) leaves THAT field out. A field's switch PIM_UPLINK_<FIELD> = 0/false/off/no leaves it out
      (Test-PimUplinkStateFieldOn). Returns the names on the record (the additive hold). Never throws.
    #>
    param([Parameter(Mandatory)][object]$Record, [AllowNull()][System.Collections.IDictionary]$Fields)
    # every local starts with __rf: a builder reads ITS variables through dynamic scope
    $__rfAdded = [System.Collections.Generic.List[string]]::new()
    if ($null -eq $Fields) { return [string[]]@() }
    foreach ($__rfName in @($Fields.Keys)) {
        try {
            if (-not (Test-PimUplinkStateFieldOn -Value (Get-PimUplinkSwitchText -Name "$__rfName"))) { continue }
            $__rfAll = @(& $Fields[$__rfName] | Where-Object { $null -ne $_ })
            # a LIST field: its builder answers @{ list = [object[]] } (a bare list would come back as its first item)
            $__rfVal = $(if ($__rfAll.Count -and $__rfAll[0] -is [hashtable] -and $__rfAll[0].ContainsKey('list')) { if (@($__rfAll[0].list).Count) { , ([object[]]@($__rfAll[0].list)) } } else { $__rfAll | Select-Object -First 1 })
            if ($null -eq $__rfVal) { continue }
            $Record | Add-Member -NotePropertyName "$__rfName" -NotePropertyValue $__rfVal -Force
            $__rfTxt = ''; try { $__rfTxt = "$($Record | ConvertTo-Json -Depth 6 -Compress)" } catch { $__rfTxt = '' }
            $__rfOwn = ''; try { $__rfOwn = "$(ConvertTo-Json -InputObject $__rfVal -Depth 6 -Compress)" } catch { $__rfOwn = '' }
            if ($__rfTxt -cmatch "`"$([regex]::Escape("$__rfName"))`":(\{|`"|\[\{)" -and $__rfOwn -notmatch '"value":\[.*\],"Count":\d') { $__rfAdded.Add("$__rfName") }
            else { $Record.PSObject.Properties.Remove("$__rfName"); Write-Warning "[uplink] $__rfName could not be written as the agreed JSON -- the heartbeat goes without it." }
        } catch { try { $Record.PSObject.Properties.Remove("$__rfName") } catch { }; Write-Warning "[uplink] $__rfName could not be built: $($_.Exception.Message)" }
    }
    return [string[]]$__rfAdded.ToArray()
}

function Add-PimUplinkStateFields {
    <#
      Adds the structured fields of -Fields (Get-PimUplinkStateFields) to the heartbeat -Record, each PROVEN in the record's
      own JSON text before it leaves (the ActiveGuards lesson: Windows PowerShell 5.1 can write a list as {"value":[..]}):
      a list field must read as a JSON array, Security's domains too -- else that field is removed with one warning. Only
      the declared names are taken. Returns the names that went on the record (the caller passes them to the additive hold).
    #>
    param([Parameter(Mandatory)][object]$Record, [AllowNull()][System.Collections.IDictionary]$Fields)
    $added = New-Object System.Collections.Generic.List[string]
    if ($null -eq $Fields) { return [string[]]@() }
    $lists = @('Collections', 'Jobs', 'FeaturesChanged')
    foreach ($f in (Get-PimUplinkStateFieldNames)) {
        if (-not $Fields.Contains($f) -or $null -eq $Fields[$f]) { continue }
        $val = $Fields[$f]
        if ($lists -contains $f) { $val = [object[]]@($val) }
        $Record | Add-Member -NotePropertyName $f -NotePropertyValue $val -Force
        $txt = ''; try { $txt = "$($Record | ConvertTo-Json -Depth 6 -Compress)" } catch { $txt = '' }
        $ok = [bool]$txt
        if ($ok -and $lists -contains $f) { $ok = $txt.Contains("`"${f}`":[") }
        if ($ok -and $f -eq 'Security') { $ok = $txt.Contains('"domains":[') }
        # HEARTBEAT-V5-FIELDS-1: Mail.senders must read as a JSON list -- else IT alone is left out, Mail kept
        if ($ok -and $f -eq 'Mail' -and $val.PSObject.Properties['senders'] -and -not $txt.Contains('"senders":[{')) {
            $val.PSObject.Properties.Remove('senders'); Write-Warning '[uplink] Mail.senders could not be written as a JSON list -- the heartbeat goes without it.'
        }
        if ($ok) { $added.Add($f) }
        else { $Record.PSObject.Properties.Remove($f); Write-Warning "[uplink] $f could not be written as the agreed JSON -- the heartbeat goes without it." }
    }
    return [string[]]$added.ToArray()
}

# ---------------------------------------------------------------------------------------------------------------------
# PIM 100.116 / framework 4.1b (owner 2026-10-18, via Invardia): supportSqlAccess on the IDENTIFIED heartbeat -- does the
# Invardia Support app hold BOTH halves of its standing database access on this install?
#   group   member of the SQL admin group (the SQL server's Entra administrator when that is a group and can be read, else
#           the install's SQL admin group by name), checked from the MEMBER's side (checkMemberObjects): a group's own
#           member list hides the service principals the caller cannot read -- that produced a false alarm on 2026-10-18.
#   dbUser  a database principal whose SID is the Support app's client id (SID form), in db_owner.
# DETECT + ALERT ONLY (owner decision): nothing here adds or removes anything; healedUtc is ALWAYS null (Invardia repairs).
# SEC-92 ALIGN (framework SECAUDIT-1a 4c): the ONE exception is the job's separate SWEEP (Invoke-PimSupportJitSweep, through the
# SIGNED procedure): it takes back only roles a time-limited grant ADDED whose marker has passed its end -- never the standing
# access, never the user.
# null = not determined (a read error, no right to see it) -- never a guess, never false on doubt.
# Every read is the engine's own identity, already granted: Graph reads, one ARM read, one SQL scalar. No new right.
# ---------------------------------------------------------------------------------------------------------------------
function Get-PimUplinkSupportTag { <# PURE. The tag Invardia's New-InvardiaSupportApp puts on what it creates (a literal). #> return 'InvardiaSupport' }
function Get-PimUplinkSupportDbUserDefaultName { <# PURE. Grant-PimSupportAccess's default database user name (a literal). #> return 'invardia-support' }
function Get-PimUplinkSupportSqlAccessBudgetSec { <# PURE. The most the whole check may take (a literal); later reads are skipped = null. #> return 45 }

function Test-PimUplinkSupportSqlAccessOn {
    <# PURE. PIM_Telemetry_SupportSqlAccess: ON by default (it only reads); 0 / false / off / no = off. #>
    param([AllowNull()][string]$Value = (Get-PimUplinkSwitchText -Name 'SupportSqlAccess'))
    return -not [bool]("$Value".Trim() -match '^(?i)(0|false|off|no)$')
}

function Test-PimUplinkSupportAppSp {
    <# PURE. Is this service principal the Invardia Support app? Its tag; or (apps made before the tag) its display name. #>
    param([AllowNull()][object]$Sp)
    if ($null -eq $Sp) { return $false }
    if (@($Sp.tags) -contains (Get-PimUplinkSupportTag)) { return $true }
    return [bool]("$($Sp.displayName)" -match '^(?i)Invardia Support')
}

function ConvertTo-PimUplinkSupportSid {
    # PURE. An application (client) id as a SQL SID literal (the GUID's bytes in ToByteArray order) -- the form
    # Grant-PimSupportSqlAccess creates the user from. Not an id = ''.
    param([AllowNull()][string]$AppId)
    $g = [guid]::Empty
    if (-not [guid]::TryParse("$AppId".Trim(), [ref]$g) -or $g -eq [guid]::Empty) { return '' }
    return ('0x' + ((@($g.ToByteArray()) | ForEach-Object { $_.ToString('X2') }) -join ''))
}

function ConvertFrom-PimUplinkSupportSid {
    # PURE. A SID as SQL returns it from CONVERT(NVARCHAR, sid, 1) ('0x' + 32 hex) -> the application id; else ''.
    param([AllowNull()][string]$Sid)
    if ("$Sid".Trim() -notmatch '^(0x)?([0-9a-fA-F]{32})$') { return '' }
    $hex = $Matches[2]; $b = New-Object byte[] 16
    for ($i = 0; $i -lt 16; $i++) { $b[$i] = [Convert]::ToByte($hex.Substring($i * 2, 2), 16) }
    return ([guid]::new([byte[]]$b)).ToString()
}

function Get-PimUplinkSupportDbUserSql {
    <#
      PURE. ONE read-only scalar: '<visible>|<users with a Support SID>|<of them in db_owner>|<SID of the user named -DbUserName>|<that user in db_owner>'
        visible  1 when this sign-in may see OTHER database users (VIEW DEFINITION or ALTER ANY USER on the database; db_owner
                 has both). 0 = metadata visibility shows it only itself and the roles -- every count below would read 0, so
                 the caller answers null, never false.
      -AppIds: the Support app ids Microsoft Graph named (none = the SID columns read 0). -DbUserName: the name
      Grant-PimSupportAccess gives the user (an external user, type E / X) -- its SID names the app when Graph could not.
    #>
    param([string[]]$AppIds = @(), [string]$DbUserName = (Get-PimUplinkSupportDbUserDefaultName))
    if ("$DbUserName" -notmatch '^[A-Za-z0-9][A-Za-z0-9 ._@-]{0,127}$') { throw "'$DbUserName' is not a safe database user name." }
    $sids = @(@($AppIds) | ForEach-Object { ConvertTo-PimUplinkSupportSid $_ } | Where-Object { $_ } | Select-Object -Unique)
    $inSid = if ($sids.Count) { "p.sid IN ($($sids -join ', '))" } else { '1 = 0' }
    $n = "$DbUserName".Replace("'", "''")
    $role = "FROM sys.database_role_members m JOIN sys.database_principals r ON r.principal_id = m.role_principal_id JOIN sys.database_principals p ON p.principal_id = m.member_principal_id WHERE r.name = N'db_owner'"
    return ("SELECT CAST(CASE WHEN HAS_PERMS_BY_NAME(DB_NAME(), N'DATABASE', N'VIEW DEFINITION') = 1 OR HAS_PERMS_BY_NAME(DB_NAME(), N'DATABASE', N'ALTER ANY USER') = 1 THEN 1 ELSE 0 END AS NVARCHAR(10))" +
            " + N'|' + CAST((SELECT COUNT(*) FROM sys.database_principals p WHERE $inSid) AS NVARCHAR(10))" +
            " + N'|' + CAST((SELECT COUNT(*) $role AND $inSid) AS NVARCHAR(10))" +
            " + N'|' + ISNULL((SELECT TOP 1 CONVERT(NVARCHAR(100), p.sid, 1) FROM sys.database_principals p WHERE p.name = N'$n' AND p.type IN ('E', 'X')), N'')" +
            " + N'|' + CAST((SELECT COUNT(*) $role AND p.name = N'$n' AND p.type IN ('E', 'X')) AS NVARCHAR(10))")
}

function ConvertFrom-PimUplinkSupportDbUserRead {
    # PURE. The scalar of Get-PimUplinkSupportDbUserSql -> @{ visible; sidUsers; sidInRole; namedAppId; namedExists; namedInRole }. Anything else THROWS.
    param([AllowNull()]$Raw)
    if ("$Raw" -notmatch '^([01])\|(\d+)\|(\d+)\|((0x)?[0-9A-Fa-f]*)\|(\d+)$') { throw 'the database did not answer the read of the Support app''s database user' }
    $sid = "$($Matches[4])"
    return @{ visible = ($Matches[1] -eq '1'); sidUsers = [int]$Matches[2]; sidInRole = [int]$Matches[3]
              namedExists = [bool]$sid; namedAppId = (ConvertFrom-PimUplinkSupportSid $sid); namedInRole = [int]$Matches[6] }
}

function Resolve-PimUplinkSupportDbUser {
    <#
      PURE. The dbUser answer from the database read (-Read, ConvertFrom-PimUplinkSupportDbUserRead; $null = not read) and what
      Graph said (-GraphKnown: the Support app lookup answered; -AppIds: the ids it named). Returns @{ value = $true|$false|$null; reason }.
        not read / not visible                 -> null (never false on doubt)
        a user with a Support SID is db_owner  -> true
        Graph answered: none of its ids is a db_owner user -> false (the user named -DbUserName counts only when it carries
                                                  one of those ids, or when Graph named no Support app at all)
        Graph did not answer: the user named -DbUserName decides; no such user -> null (it may exist under another name)
    #>
    param([AllowNull()][hashtable]$Read, [bool]$GraphKnown = $false, [string[]]$AppIds = @())
    if ($null -eq $Read) { return @{ value = $null; reason = 'the PIM database could not be read' } }
    if (-not $Read.visible) { return @{ value = $null; reason = 'the engine''s database user may not see other database users (no VIEW DEFINITION) -- not determined; no right is added for it' } }
    if ([int]$Read.sidInRole -ge 1) { return @{ value = $true; reason = 'a database user made from the Support app''s client id is in db_owner' } }
    $ids = @(@($AppIds) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    $namedIsSupport = [bool]($Read.namedExists -and ((-not $GraphKnown) -or (-not $ids.Count) -or ($ids -contains "$($Read.namedAppId)".ToLowerInvariant())))
    if ($namedIsSupport -and [int]$Read.namedInRole -ge 1) { return @{ value = $true; reason = "the Support app's database user is in db_owner" } }
    if ($namedIsSupport) { return @{ value = $false; reason = "the Support app's database user exists but is NOT in db_owner" } }
    if ($GraphKnown) {
        if ([int]$Read.sidUsers -ge 1) { return @{ value = $false; reason = "the Support app's database user exists but is NOT in db_owner" } }
        return @{ value = $false; reason = 'no database user is made from the Support app''s client id' }
    }
    return @{ value = $null; reason = 'the Support app''s client id is not known (Microsoft Graph did not answer) and no database user of the default name exists -- not determined' }
}

function Resolve-PimUplinkSupportGroupMember {
    <#
      PURE. The group answer. -GroupId: the SQL admin group ('' = not found; $null = could not be read). -SpsKnown: the
      Support app lookup answered; -Checks: one per Support service principal { ok; member } (checkMemberObjects).
      Returns @{ value = $true|$false|$null; reason }.
    #>
    param([AllowNull()][string]$GroupId, [bool]$GroupKnown = $false, [bool]$SpsKnown = $false, [object[]]$Checks = @())
    if (-not $GroupKnown) { return @{ value = $null; reason = 'the SQL admin group could not be read' } }
    if (-not "$GroupId".Trim()) { return @{ value = $false; reason = 'the SQL admin group does not exist in this tenant' } }
    if (-not $SpsKnown) { return @{ value = $null; reason = 'the Invardia Support app could not be looked up' } }
    $c = @(@($Checks) | Where-Object { $null -ne $_ })
    if (-not $c.Count) { return @{ value = $false; reason = 'the Invardia Support app has no service principal in this tenant' } }
    if (@($c | Where-Object { $_.ok -and $_.member }).Count) { return @{ value = $true; reason = 'the Invardia Support app is a member of the SQL admin group' } }
    if (@($c | Where-Object { -not $_.ok }).Count) { return @{ value = $null; reason = 'the Support app''s group memberships could not be read' } }
    return @{ value = $false; reason = 'the Invardia Support app is NOT a member of the SQL admin group' }
}

function Read-PimUplinkSupportGroupOwner {
    <#
      SUPPORT-IN-SQL-GROUP-FAULT-1. Does the service principal -SpId own the group -GroupId? Asked from the OWNER's side (ownedObjects): the
      group's own list hides service principals the caller cannot read, and that would read as "no owner". Read whole (at most 20 pages) or
      not at all. Returns @{ ok; owner; reason }; ok = $false = not known. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Graph, [Parameter(Mandatory)][string]$SpId, [Parameter(Mandatory)][string]$GroupId, [scriptblock]$InTime = { $true })
    try {
        $path = "/servicePrincipals/$($SpId.Trim())/ownedObjects?`$select=id&`$top=100"
        for ($i = 0; $i -lt 20; $i++) {
            if (-not (& $InTime)) { return @{ ok = $false; owner = $false; reason = 'no time left' } }
            $r = & $Graph 'GET' $path $null
            $has = if ($r -is [System.Collections.IDictionary]) { $r.Contains('value') } else { [bool]($null -ne $r -and $r.PSObject.Properties['value']) }
            if (-not $has -or $null -eq $r.value) { return @{ ok = $false; owner = $false; reason = 'the answer has no list' } }
            if (@(@($r.value) | Where-Object { $_ -and "$($_.id)".Trim() -ieq $GroupId.Trim() }).Count) { return @{ ok = $true; owner = $true; reason = '' } }
            $next = "$(Get-PimUplinkField $r '@odata.nextLink')".Trim()
            if (-not $next) { return @{ ok = $true; owner = $false; reason = '' } }
            $path = $next -replace '^https://[^/]+/(beta|v1\.0)', ''
        }
        return @{ ok = $false; owner = $false; reason = 'more than 20 pages' }
    } catch { return @{ ok = $false; owner = $false; reason = ((("$($_.Exception.Message)") -split "`n")[0]).Trim() } }
}

function Resolve-PimUplinkSupportSqlGroup {
    <#
      PURE. SUPPORT-IN-SQL-GROUP-FAULT-1: is the Invardia Support app in the SQL admin group, as a member OR as an owner? -Member: the group
      answer ($true / $false / $null). -OwnerNeeded: there is a group and an app to ask about. -Owners: one per service principal @{ ok; owner }.
      inGroup = $true when one of the two is; $false only when both were read as "no"; else $null (never "fine" on a failed read).
    #>
    param([AllowNull()][object]$Member, [bool]$OwnerNeeded = $false, [object[]]$Owners = @(), [datetime]$CheckedUtc = [datetime]::UtcNow)
    $o = @($Owners | Where-Object { $null -ne $_ }); $roles = @(); $own = $null
    if (@($o | Where-Object { $_.ok -and $_.owner }).Count) { $own = $true }
    elseif ($OwnerNeeded) { if ($o.Count -and -not @($o | Where-Object { -not $_.ok }).Count) { $own = $false } }
    elseif ($Member -is [bool] -and -not $Member) { $own = $false }   # no group, or no Support app in this tenant
    if ($Member -is [bool] -and $Member) { $roles += 'member' }
    if ($own -eq $true) { $roles += 'owner' }
    $in = if ($roles.Count) { $true } elseif ($Member -is [bool] -and $own -is [bool]) { $false } else { $null }
    return [pscustomobject]@{ supportSqlGroup = $true; inGroup = $in; roles = @($roles); checkedUtc = $CheckedUtc.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
}

function New-PimUplinkSupportSqlAccessField {
    <#
      PURE. The field: { group; dbUser; [readOnly]; [jitOpen]; [jitUntil]; checkedUtc; healedUtc = null } -- only $true / $false /
      $null go through for group / dbUser; healedUtc is ALWAYS null. SEC-92 ALIGN (framework SECAUDIT-1a, Invardia accepts them):
      the OPTIONAL fields go on ONLY when known, after dbUser, in this order --
        readOnly  the Support app's database user is in the standing read-only role (pim_support_read since OPEN-01 v2:
                  SELECT on the schemas pim + platform only; a v1 install reports db_datareader until its updater migrates it)
        jitOpen   a time-limited admin grant is still recorded on a database user after this cycle's sweep (open, or past its
                  end and NOT taken back -- jitUntil then lies before checkedUtc, which is how Invardia sees a stuck revoke)
        jitUntil  the latest end among them (yyyy-MM-ddTHH:mm:ssZ); only with jitOpen = true
    #>
    param([AllowNull()][object]$Group, [AllowNull()][object]$DbUser, [datetime]$CheckedUtc = [datetime]::UtcNow,
          [AllowNull()][object]$ReadOnly = $null, [AllowNull()][object]$JitOpen = $null, [AllowNull()][string]$JitUntil = '')
    $b = { param($v) if ($v -is [bool]) { [bool]$v } else { $null } }
    $o = [ordered]@{ group = (& $b $Group); dbUser = (& $b $DbUser) }
    if ($ReadOnly -is [bool]) { $o['readOnly'] = [bool]$ReadOnly }
    if ($JitOpen -is [bool]) {
        $o['jitOpen'] = [bool]$JitOpen
        if ($JitOpen -and "$JitUntil" -match '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') { $o['jitUntil'] = "$JitUntil" }
    }
    $o['checkedUtc'] = $CheckedUtc.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"); $o['healedUtc'] = $null
    return [pscustomobject]$o
}

function Test-PimUplinkSupportSqlAccessJson {
    <# PURE. Is the record's JSON text carrying supportSqlAccess EXACTLY in the agreed shape (the optional fields only in their place)? #>
    param([AllowNull()][string]$Text)
    return [bool]("$Text" -match '"supportSqlAccess":\{"group":(true|false|null),"dbUser":(true|false|null)(,"readOnly":(true|false))?(,"jitOpen":(true|false)(,"jitUntil":"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")?)?,"checkedUtc":"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z","healedUtc":null\}')
}

function Add-PimUplinkSupportSqlAccessField {
    <#
      Puts supportSqlAccess on the heartbeat -Record and PROVES the record's JSON text (the scopeStability / Controls lesson)
      before it leaves: not exactly the agreed shape = the field is removed with one warning. Never throws. Returns $true when it went on.
    #>
    param([Parameter(Mandatory)][object]$Record, [AllowNull()][object]$Value)
    if ($null -eq $Value) { return $false }
    try {
        $Record | Add-Member -NotePropertyName 'supportSqlAccess' -NotePropertyValue $Value -Force
        $t = ''; try { $t = "$($Record | ConvertTo-Json -Depth 6 -Compress)" } catch { $t = '' }
        if (Test-PimUplinkSupportSqlAccessJson -Text $t) { return $true }
        $Record.PSObject.Properties.Remove('supportSqlAccess')
        Write-Warning '[uplink] supportSqlAccess could not be written in the agreed form -- the heartbeat goes without it.'
    } catch { try { $Record.PSObject.Properties.Remove('supportSqlAccess') } catch { } }
    return $false
}

function Get-PimUplinkSupportSqlAccess {
    <#
      The check itself, READ-ONLY, every seam injected; NEVER throws; time-bounded (-BudgetSec: a read that would start
      after it is skipped, its answer null). Returns @{ field; reasons[]; sqlGroup } -- sqlGroup (Resolve-PimUplinkSupportSqlGroup: member or
      owner) is for the setup step support-not-sql-admin; it is NOT part of the field, whose form Invardia has fixed.
        -Graph { param($Method, $Path, $Body) }  Microsoft Graph v1.0 (GET, and the read-only POST checkMemberObjects)
        -Arm   { param($Method, $Path) }          ARM GET (the path carries its api-version); $null = not read
        -Sql   { param($Query) }                  ONE scalar from the PIM database; $null = not read
        -ServerPath   /subscriptions/../providers/Microsoft.Sql/servers/<name> ('' = the administrator is not read)
        -GroupName    the install's SQL admin group (customer-settable; default grp-pim-sql-admins)
        -JitState     SEC-92 ALIGN: the support access state after this run's sweep (Get-PimSupportJitState through the SIGNED
                      read procedure, engine/_shared/PIM-SupportJit.ps1) -> readOnly / jitOpen / jitUntil. Not read / not
                      installed / $null =
                      the optional fields stay off the heartbeat (not known).
    #>
    param([AllowNull()][scriptblock]$Graph, [AllowNull()][scriptblock]$Arm, [AllowNull()][scriptblock]$Sql,
          [string]$ServerPath = '', [string]$GroupName = 'grp-pim-sql-admins', [string]$DbUserName = (Get-PimUplinkSupportDbUserDefaultName),
          [datetime]$NowUtc = [datetime]::UtcNow, [int]$BudgetSec = (Get-PimUplinkSupportSqlAccessBudgetSec), [AllowNull()][object]$JitState = $null)
    $reasons = New-Object System.Collections.Generic.List[string]
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $inTime = { $sw.Elapsed.TotalSeconds -lt $BudgetSec }
    $first = { param($e) (("$($e.Exception.Message)" -split "`n")[0]).Trim() }
    $group = $null; $dbUser = $null; $sqlGroup = $null
    $readOnly = $null; $jitOpen = $null; $jitUntil = ''
    if ($JitState -and $JitState.installed -eq $false) { $jitOpen = $false }   # not set up on this install: nothing can be open (readOnly / jitUntil not sent)
    elseif ($JitState -and $JitState.read -and $JitState.installed) {
        if ($JitState.readOnly -is [bool]) { $readOnly = [bool]$JitState.readOnly }
        if ($JitState.jitOpen -is [bool]) { $jitOpen = [bool]$JitState.jitOpen; $jitUntil = "$($JitState.jitUntil)" }
    }
    try {
        # 1. the Support app's service principal(s): by its tag, else by its name (apps made before the tag)
        $sps = @(); $spsKnown = $false
        if ($Graph -and (& $inTime)) {
            try {
                $sel = '$select=id,appId,displayName,tags'
                $f = [uri]::EscapeDataString("tags/any(t:t eq '$(Get-PimUplinkSupportTag)')")
                $sps = @(@((& $Graph 'GET' "/servicePrincipals?`$filter=$f&$sel" $null).value) | Where-Object { Test-PimUplinkSupportAppSp $_ })
                if (-not $sps.Count -and (& $inTime)) {
                    $f2 = [uri]::EscapeDataString("startswith(displayName,'Invardia Support')")
                    $sps = @(@((& $Graph 'GET' "/servicePrincipals?`$filter=$f2&$sel" $null).value) | Where-Object { Test-PimUplinkSupportAppSp $_ })
                }
                $spsKnown = $true
            } catch { $reasons.Add("the Support app lookup: $(& $first $_)") }
        }
        $appIds = @($sps | ForEach-Object { "$($_.appId)".Trim() } | Where-Object { $_ })
        # 2. dbUser: ONE scalar from the PIM database
        # SETUPSTEPS-TRUTH (a): FIRST through the read-only SIGNED procedure [pim].[usp_AccessFacts] (EXECUTE only -- its
        # signature sees the other users, the engine's own user does not). Not installed / unsigned / not answered = today's
        # direct read below (which answers null = not determined on a least-privilege install). Never a guess.
        $read = $null
        if ($Sql -and (& $inTime) -and (Get-Command Read-PimAccessFacts -ErrorAction SilentlyContinue)) {
            $af = Read-PimAccessFacts -Scalar $Sql -AppIds $appIds -DbUserName $DbUserName
            if ($af.present -eq $true -and $af.facts -and $af.facts.visible) { $read = $af.facts }
            elseif ($af.present -ne $false -and "$($af.reason)") { $reasons.Add("dbUser: $($af.reason) -- the direct read is used") }
        }
        if ($null -eq $read -and $Sql -and (& $inTime)) {
            try { $read = ConvertFrom-PimUplinkSupportDbUserRead (& $Sql (Get-PimUplinkSupportDbUserSql -AppIds $appIds -DbUserName $DbUserName)) }
            catch { $read = $null; $reasons.Add("the database read: $(& $first $_)") }
        }
        $du = Resolve-PimUplinkSupportDbUser -Read $read -GraphKnown $spsKnown -AppIds $appIds
        $dbUser = $du.value; if ($null -eq $dbUser -or -not $dbUser) { $reasons.Add("dbUser: $($du.reason)") }
        # the app the database user names, when Graph found none by tag / name: its service principal by app id
        if ($spsKnown -and -not $sps.Count -and $read -and "$($read.namedAppId)" -and $Graph -and (& $inTime)) {
            try {
                $f3 = [uri]::EscapeDataString("appId eq '$($read.namedAppId)'")
                $sps = @(@((& $Graph 'GET' "/servicePrincipals?`$filter=$f3&`$select=id,appId,displayName,tags" $null).value) | Where-Object { $_ -and "$($_.id)".Trim() })
            } catch { $spsKnown = $false; $reasons.Add("the Support app by its database user's id: $(& $first $_)") }
        }
        # 3. the group: the SQL server's Entra administrator when it is a group, else the install's group by name
        $gid = $null; $gKnown = $false
        if ("$ServerPath".Trim() -and $Arm -and (& $inTime)) {
            try {
                $srv = & $Arm 'GET' "$("$ServerPath".Trim())?api-version=2021-11-01"
                $adm = if ($srv -and $srv.properties) { $srv.properties.administrators } else { $null }
                if ($adm -and "$($adm.principalType)" -ieq 'Group' -and "$($adm.sid)".Trim()) { $gid = "$($adm.sid)".Trim(); $gKnown = $true }
            } catch { $reasons.Add("the SQL server's administrator: $(& $first $_) -- the group is looked up by name") }
        }
        if (-not $gKnown -and $Graph -and (& $inTime)) {
            try {
                $gf = [uri]::EscapeDataString("displayName eq '$("$GroupName".Replace("'", "''"))'")
                $gs = @(@((& $Graph 'GET' "/groups?`$filter=$gf&`$select=id,displayName" $null).value) | Where-Object { $_ -and "$($_.id)".Trim() })
                if ($gs.Count -eq 1) { $gid = "$($gs[0].id)".Trim(); $gKnown = $true }
                elseif (-not $gs.Count) { $gid = ''; $gKnown = $true }
                else { $reasons.Add("$($gs.Count) groups are named '$GroupName'") }
            } catch { $reasons.Add("the SQL admin group: $(& $first $_)") }
        }
        # 4. membership from the MEMBER's side (a read: checkMemberObjects changes nothing)
        $checks = New-Object System.Collections.Generic.List[object]
        if ($gKnown -and "$gid" -and $spsKnown) {
            foreach ($sp in $sps) {
                if (-not (& $inTime)) { $checks.Add([pscustomobject]@{ ok = $false; member = $false }); continue }
                try {
                    $r = & $Graph 'POST' "/servicePrincipals/$("$($sp.id)".Trim())/checkMemberObjects" @{ ids = @($gid) }
                    $checks.Add([pscustomobject]@{ ok = $true; member = [bool](@(@($r.value) | Where-Object { "$_".Trim() -ieq $gid }).Count) })
                } catch { $checks.Add([pscustomobject]@{ ok = $false; member = $false }); $reasons.Add("checkMemberObjects: $(& $first $_)") }
            }
        }
        $gr = Resolve-PimUplinkSupportGroupMember -GroupId $gid -GroupKnown $gKnown -SpsKnown $spsKnown -Checks @($checks.ToArray())
        $group = $gr.value; if ($null -eq $group -or -not $group) { $reasons.Add("group: $($gr.reason)") }
        # 5. ownership of the same group (SUPPORT-IN-SQL-GROUP-FAULT-1): an owner can make itself a member at any moment
        $askOwn = [bool]($gKnown -and "$gid" -and (-not $spsKnown -or @($sps).Count)); $owners = [System.Collections.Generic.List[object]]::new()
        if ($askOwn -and $Graph -and $spsKnown) {
            foreach ($sp in $sps) {
                $ow = Read-PimUplinkSupportGroupOwner -Graph $Graph -SpId "$($sp.id)" -GroupId $gid -InTime $inTime
                $owners.Add([pscustomobject]$ow); if (-not $ow.ok) { $reasons.Add("owner of the SQL admin group: not read ($($ow.reason))") }
            }
        }
        $sqlGroup = Resolve-PimUplinkSupportSqlGroup -Member $group -OwnerNeeded $askOwn -Owners @($owners.ToArray()) -CheckedUtc $NowUtc
        if ($sqlGroup.inGroup) { $reasons.Add("SECURITY: the Invardia Support app is $($sqlGroup.roles -join ' and ') of the SQL admin group and may never be; Invardia looks at it") }
    } catch { $reasons.Add("the check stopped: $(& $first $_)") }
    if (-not (& $inTime)) { $reasons.Add("the check took longer than $BudgetSec s -- what was not read is null") }
    return @{ field = (New-PimUplinkSupportSqlAccessField -Group $group -DbUser $dbUser -CheckedUtc $NowUtc -ReadOnly $readOnly -JitOpen $jitOpen -JitUntil $jitUntil); reasons = @($reasons.ToArray()); sqlGroup = $sqlGroup }
}

function Get-PimUplinkSqlServerPath {
    <# PURE. The SQL server's ARM path from the subscription, resource group and the server (FQDN, tcp:..,1433 or a bare name); '' when any is missing. #>
    param([AllowNull()][string]$SubscriptionId, [AllowNull()][string]$ResourceGroup, [AllowNull()][string]$Server)
    $srv = ("$Server".Trim() -replace '^(?i)tcp:', '' -replace ',\d+$', '').Split('.')[0].Trim().ToLowerInvariant()
    if (-not "$SubscriptionId".Trim() -or -not "$ResourceGroup".Trim() -or $srv -notmatch '^[a-z0-9][a-z0-9-]{0,62}$') { return '' }
    return "/subscriptions/$("$SubscriptionId".Trim())/resourceGroups/$("$ResourceGroup".Trim())/providers/Microsoft.Sql/servers/$srv"
}

function Invoke-PimUplinkCycle {
    <#
      One cycle with every seam injected (tests run it offline):
        -GetSetting { param($Name) } / -SetSetting { param($Name, $Value) } -- pim.Settings
        -Send { param($Record, $Endpoint, $AccessCode) }                     -- returns @{ Status; Reason; Body? } (Send-PimUplinkRecord)
          §100.39: a heartbeat response carrying `supersededBy: <licenceId>` is stored in pim.Settings 'LicenceSupersededBy'
          (a plain string); the licence-request job (every 30 min) then knocks with currentLicenceId (PIM-LicenceRequest.ps1).
        -Runs <job run history>  -License <Get-PimLicense>  -ProHere <bool>
      Returns @{ ran; mode; sent; failed; heartbeat; message }.
    #>
    param([Parameter(Mandatory)][scriptblock]$GetSetting, [Parameter(Mandatory)][scriptblock]$SetSetting, [Parameter(Mandatory)][scriptblock]$Send,
          [bool]$Enabled = $false, [string]$InstallKey = '', [string]$Version = '', [AllowNull()][object]$Ring, [object[]]$Runs = @(),
          [AllowNull()][object]$License, [bool]$ProHere = $false, [string]$TenantId = '', [string]$RuntimeIdentity = 'mi-container',
          [datetime]$NowUtc = [datetime]::UtcNow, [int]$MaxPerCycle = $script:PimUplinkMaxRunsPerCycle, [int]$PauseMs = 0,
          # PIM 100.10 / framework 8.7 UPLINK-SETUP: the Kind=setup report (identified mode only; daily + on change).
          [bool]$SetupEnabled = $false, [AllowNull()][object]$SetupFacts = $null, [bool]$SetupExtended = $false,
          # PIM 100.36: @{ sqlUsedMb; sqlMaxMb } (Get-PimUplinkSqlSpace) -> the IDENTIFIED heartbeat's Counts; $null = left out.
          [AllowNull()][hashtable]$SqlSpace = $null,
          # framework 8.11 ASSET-COUNTS (owner 2026-10-10): @{ users; guests; servicePrincipals } the tick recorded
          # (pim.Settings 'TenantObjectCounts') -> the IDENTIFIED heartbeat's Counts; a missing / non-number key is left out.
          [AllowNull()][hashtable]$AssetCounts = $null,
          # PIM 100.128: { } -> @{ key = [long] } (Get-PimUplinkAdoptionCounts). INVOKED ONLY when the IDENTIFIED heartbeat is
          # due (once an hour), never otherwise; its keys join the heartbeat's Counts (an existing key is never overwritten).
          [AllowNull()][scriptblock]$AdoptionCounts = $null,
          # PIM 100.56 / framework 8.9 ENDPOINTS: [ { kind; url; label? } ] (Get-PimUplinkEndpoints) -> the IDENTIFIED heartbeat's
          # Endpoints, checked entry by entry (Select-PimUplinkEndpoints); the manager url is also the base of every guard's Link.
          [AllowNull()][object[]]$Endpoints = @(),
          # ENDPOINTS / HEARTBEAT-FIELDS v14 (3.1.99): the install's own resource group (Get-PimUplinkResourceGroup) -> ResourceGroup on the
          # IDENTIFIED heartbeat and, with Endpoints, on the setup report. Additive; '' or a bad name = left out.
          [string]$ResourceGroup = '',
          # PIM 100.34: send FixKind unless PIM_UPLINK_FIXKIND is 0/false/off/no (ON by default -- Invardia live 6f2dce4).
          [bool]$FixKind = (Test-PimUplinkFixKindEnabled),
          # Lane repfix (2026-10-12) -- the ADDITIVE fields, ON unless PIM_UPLINK_ADDITIVE is 0/false/off/no, and held back for
          # 24 h after Invardia refused them (UplinkState.additiveRefusedUtc): Outcome ok|warning|held|failed + ActionBy on
          # every run and guard record (100.99 / 100.111), Solution (100.115), InstallRole / ManagingTenantId and Controls
          # on the identified heartbeat (100.103), the updater's own run report (job 'pim-update').
          [bool]$Additive = (Test-PimUplinkAdditiveEnabled),
          # the product's own scenario role ('single' | 'msp-master' | 'msp-managed'; anything else = InstallRole left out)
          [string]$ScenarioRole = '', [string]$ManagingTenantId = '',
          # the currently-failing items (pim.Settings 'EngineItemFailures'): their own names fill the Solution text
          [AllowNull()][object[]]$EngineFailures = @(),
          # the updater's last run as a run (ConvertTo-PimUplinkUpdateRun), or $null
          [AllowNull()][object]$UpdateRun = $null,
          # the heartbeat interval (a product constant: one hour). A parameter only so a test can keep an older timeline.
          [double]$HeartbeatHours = (Get-PimUplinkHeartbeatHours),
          # PIM 100.167 / framework 8.16 UPLINK-CAUSES: Reports[] on run records, Capabilities + Licences on the identified
          # heartbeat. 3.1.99: the job passes it ON for every identified install (the rule: a failure without a cause is itself a defect).
          [bool]$Causes = $false,
          # feature 'telemetry.causes': $false = the causes go as ids only (Code, CauseClass, Action) -- no Detail line, no licence read,
          # no Capabilities / Licences
          [bool]$CauseDetail = $true,
          # { } -> the tenant's subscribedSkus (skuPartNumber, capabilityStatus, servicePlans); invoked ONLY when the identified
          # heartbeat is due and -Causes is on; a throw = Capabilities / Licences left out.
          [AllowNull()][scriptblock]$LicenceProbe = $null,
          # $true when the product's hybrid AD feature is on (Capabilities.hybridAd); anything else = left out
          [AllowNull()][object]$HybridAd = $null,
          # PIM 100.158 / framework 12.11e CR3: wave + releaseMode on the IDENTIFIED heartbeat (PIM-ReleaseControl.ps1,
          # Get-PimReleaseControlHeartbeatFields: only the keys that are known). Its own switch (PIM_Telemetry_ReleaseControl,
          # AUTO = rings 0-3) and its own 24-hour hold after a refusal (UplinkState.releaseControlRefusedUtc).
          [bool]$ReleaseControl = $false,
          [AllowNull()][System.Collections.IDictionary]$ReleaseControlFields = $null,
          # PIM 100.158 (c): Testing / Stable per engine scope (ConvertTo-PimScopeStabilityField: [ { id; state; sinceUtc;
          # version; goodDays } ]) -> the IDENTIFIED heartbeat's `scopeStability`, an ADDITIVE field (a refusal naming it holds
          # just it for 24 h). $null = left out -- the job passes it only while PIM_Telemetry_ScopeStability is on (OFF by default).
          [AllowNull()][object[]]$ScopeStability = $null,
          # OPEN-13 / framework "Pipeline.longRun on the heartbeat": Pipeline (New-PimUplinkPipelineField) on EVERY identified
          # heartbeat -- running + longRun, or the last run's outcome + lastEndedUtc, or idle -> ADDITIVE (a refusal naming it
          # holds just it for 24 h). $null = left out (the run history was not read, or PIM_UPLINK_PIPELINE is off -- AUTO = rings 0-3).
          [AllowNull()][object]$Pipeline = $null,
          # PIM 100.116 / framework 4.1b: { } -> the supportSqlAccess value (New-PimUplinkSupportSqlAccessField). INVOKED ONLY
          # when the IDENTIFIED heartbeat is due and the additive fields are on; $null = left out.
          [AllowNull()][scriptblock]$SupportSqlAccess = $null,
          # SUPPORT-SESSIONS-EVERY-HB-1: { } -> the updater's stored pim.Settings 'SupportConsentState' (THROWS when it cannot be
          # read), INVOKED on every IDENTIFIED heartbeat: SupportSessions + SupportSessionsState { state; atUtc; readUtc } from it.
          # $null = the old source (the setup facts, only while the setup report is on).
          [AllowNull()][scriptblock]$SupportConsent = $null,
          # §33.0 MORE TELEMETRY: { } -> the switched-on structured fields (Get-PimUplinkStateFields: field -> value). INVOKED
          # ONLY when the IDENTIFIED heartbeat is due and the additive fields are on; $null = none.
          [AllowNull()][scriptblock]$StateFields = $null,
          # 3.1.99: the framework rules' own heartbeat fields, field name -> { } (one builder per rule, so one rule can be taken out
          # alone). INVOKED ONLY when the IDENTIFIED heartbeat is due and the additive fields are on; each on its own: $null / a throw
          # = that field left out, never the heartbeat (Add-PimUplinkRuleFields). $null = none.
          [AllowNull()][System.Collections.IDictionary]$RuleFields = $null,
          # HEALTH-KIND-1 (framework 12.11d, 3.1.99): { } -> the checked sources (Get-PimDataHealthFacts) -> one Kind 'health' record a day,
          # IDENTIFIED only. $null = none.
          [AllowNull()][scriptblock]$DataHealth = $null,
          # TRUST-1 gap 1 (a): { } -> CountsAsOf (Get-PimUplinkCountsAsOf: when the snapshot-based Counts were read, and whether
          # the newest read was kept back). INVOKED ONLY when the IDENTIFIED heartbeat is due and the additive fields are on;
          # $null / a throw = left out.
          [AllowNull()][scriptblock]$CountsAsOf = $null,
          # TELEMETRY-SAME-1 (Invardia 2026-11-26, LIVE): LastRun (New-PimUplinkLastRunField: the last finished engine run) and
          # { } -> Published (Get-PimUplinkPublished: the last complete directory read the Manager shows), on the IDENTIFIED
          # heartbeat, ADDITIVE (a refusal naming one holds just it for 24 h). $null / a throw = left out (soft).
          [AllowNull()][object]$LastRun = $null,
          # LASTRUN-BY-VERSION-1 (framework HEARTBEAT-FIELDS 'LastRunByVersion'): New-PimUplinkLastRunByVersionField's items (the
          # newest complete run per version, last 24 h); identified heartbeat only, soft: $null / empty / not 1..5 unique
          # versions = left out, never the heartbeat.
          [AllowNull()][object[]]$LastRunByVersion = $null,
          [AllowNull()][scriptblock]$Published = $null,
          # INV-S16: { param($Name, $Value) } an insert that never replaces a value (Add-PimSqlSettingIfAbsent), used ONCE to
          # create the install's lasting id; $null = -SetSetting. The id rides on every IDENTIFIED record (Add-PimUplinkInstallId).
          [AllowNull()][scriptblock]$CreateSetting = $null,
          # PIM 100.70 / framework 8.14 ENV-NAME-MASTER: after a landed IDENTIFIED heartbeat, Invardia's environment name is
          # read with the install key and cached in pim.Settings 'InvardiaEnvironment' (Update-PimInvardiaEnvironmentCache).
          # Its own switch (PIM_UPLINK_ENVNAME, ON by default). -EnvironmentTransport: the GET (Get-PimInvardiaEnvironment
          # -Transport); $null = NO read at all (the job passes the real one; an offline test passes a stub or nothing).
          [bool]$EnvironmentName = (Test-PimUplinkEnvironmentNameOn),
          [AllowNull()][scriptblock]$EnvironmentTransport = $null,
          # UPLINK-ROUNDS-84: rounds of at most -MaxPerCycle POSTs (round 1 holds the opt-in / heartbeat / setup report as
          # before), at most -MaxRounds per cycle, -RoundWaitSec between two rounds (never before the first, never after the
          # last, never when nothing is left). 1 = one round (the cycle as it was; the default here, so a direct caller never
          # waits); the hourly job passes Get-PimUplinkMaxRounds / Get-PimUplinkRoundWaitSeconds.
          [int]$MaxRounds = 1, [int]$RoundWaitSec = (Get-PimUplinkRoundWaitSeconds),
          # the wait seam: { param($Seconds) } -- $null = Start-Sleep. Tests pass a recorder, so nothing sleeps.
          [AllowNull()][scriptblock]$RoundSleep = $null,
          # UPLINK-ROUNDS-84: UplinkBacklog { pending; oldestUtc; checkedUtc } on the IDENTIFIED heartbeat (additive), its own
          # switch PIM_UPLINK_UPLINKBACKLOG -- ON by default (Invardia deployed the field); 0/false/off/no = off (Test-PimUplinkBacklogOn).
          [bool]$UplinkBacklog = (Test-PimUplinkBacklogOn -Value (Get-PimUplinkSwitchText -Name 'UPLINKBACKLOG')),
          # OPEN-17 / framework 8.19 ALERT: the security findings in pim.Settings 'UplinkAlerts' (PIM-UplinkAlert.ps1) go as Kind
          # 'alert' records. $null = Test-PimUplinkAlertsOn (PIM_UPLINK_ALERTS, ON by default) when PIM-UplinkAlert.ps1 is
          # loaded, else off. A content refusal holds them 24 h (UplinkState.alertsRefusedUtc) and never stops the cycle.
          [AllowNull()][object]$Alerts = $null,
          # UPLINK-QUIET (owner 2026-11-10): count this cycle in UplinkState.failedCycles (cycles in a row with a report that
          # was not delivered; a fully delivered cycle resets it to 0). $false = carry the stored count unchanged -- a FLUSH
          # before an alert mail is not one of the job's cycles.
          [bool]$CountFailedCycle = $true,
          # 3.1.72 K2 (framework UPLINK-SLOT-1 "the post-update heartbeat must not wait for its slot"): the heartbeat goes in
          # THIS cycle whatever the cadence says -- set ONLY by Send-PimUplinkPostUpdateHeartbeat (the updater's / the security
          # image job's last step after a roll). $false = the cadence + the version rule, exactly as before.
          [bool]$ForceHeartbeat = $false,
          # ENGINE-STOPPED-NOTICE-1: "Engine" on this heartbeat; -KeepHeartbeatClock: this one does not count as the hourly one
          [AllowNull()][object]$EngineFact = $null, [bool]$KeepHeartbeatClock = $false,
          # POSTUPDATE-HB-PARTIAL-1 (2026-12-07): this cycle runs with PARTIAL facts (set ONLY by Invoke-PimUplinkJob -PostUpdate:
          # the updater's process reads no supportSqlAccess, no permission snapshot, no licence probe). Such a heartbeat never
          # sends a weaker fact than the last full one: setupSteps is LEFT OUT (Invardia apps/front/src/uplink.ts: "the
          # heartbeat's setupSteps replace the stored list (not sent = kept)" -- a list with support-sql 'not read' would
          # replace the full one), and the edition never drops below the last full heartbeat's (Resolve-PimUplinkHeartbeatEdition).
          # $false = every field exactly as before.
          [bool]$PartialFacts = $false)
    $NowUtc = $NowUtc.ToUniversalTime()
    $envNameRead = $null
    $endpoint = "$(& $GetSetting 'UplinkEndpoint')".Trim()
    $sender = Resolve-AitUplinkSender -Enabled $Enabled -InstallKey $InstallKey -Endpoint $endpoint
    if ($sender.Mode -eq 'disabled') {
        # §11 opt-out: switched OFF after it was on -> ONE 'optout' report (with the credential telemetry used), then silence.
        $st0 = & $GetSetting 'UplinkState'
        if ((Get-PimUplinkConsentAction -State $st0 -Enabled $false) -ne 'optout') { return @{ ran = $false; mode = 'disabled'; sent = 0; failed = 0; heartbeat = $false; message = "telemetry is off (feature 'telemetry.uplink')" } }
        $cred = Resolve-AitUplinkSender -Enabled $true -InstallKey $InstallKey -Endpoint $endpoint
        $rec = New-PimUplinkConsentReport -Kind optout -Mode $cred.Mode -Version $Version -Ring $Ring -InstallId "$(& $GetSetting 'TelemetryInstallId')" -TenantId $TenantId -Now $NowUtc
        $optId = ''
        if ($rec -and $cred.Mode -eq 'identified') { $optId = Get-PimUplinkLastingInstallId -GetSetting $GetSetting -SetSetting $SetSetting -CreateSetting $CreateSetting; $rec = Add-PimUplinkInstallId -Record $rec -InstallId $optId }
        $ok = $true; $why = ''
        # INV-S16: the same lasting id as X-Invardia-Install-Id on the identified call ('' = no header)
        if ($rec) { $r = & $Send $rec $cred.Endpoint $cred.AccessCode $optId; $ok = ("$($r.Status)" -eq 'ok'); $why = "$($r.Reason)" }
        $msg = if ($ok) { "telemetry is off -- the opt-out was reported to Invardia; nothing else is sent" } else { "telemetry is off -- the opt-out report was NOT delivered ($why); it is retried next cycle, nothing else is sent" }
        $ns = [ordered]@{}; if ($st0) { foreach ($pp in $st0.PSObject.Properties) { $ns[$pp.Name] = $pp.Value } }
        if ($ok) { $ns['consent'] = 'off'; $ns['consentUtc'] = $NowUtc.ToString('o'); $ns['telemetryChangedUtc'] = $NowUtc.ToString('o') }   # HEARTBEAT-V5-FIELDS-1 (a): the switch changed
        $ns['lastCycleUtc'] = $NowUtc.ToString('o'); $ns['lastResult'] = $msg; $ns['lastFailed'] = $(if ($ok) { 0 } else { 1 })
        & $SetSetting 'UplinkState' ([pscustomobject]$ns)
        return @{ ran = $true; mode = 'disabled'; sent = $(if ($ok -and $rec) { 1 } else { 0 }); failed = $(if ($ok) { 0 } else { 1 }); heartbeat = $false; consent = $(if ($ok) { 'optout' } else { '' }); message = $msg; reasons = @($(if (-not $ok) { "optout: $why" })) }
    }
    $iid = "$(& $GetSetting 'TelemetryInstallId')".Trim()
    if ($iid -notmatch '^[0-9a-fA-F-]{36}$') { $iid = [guid]::NewGuid().ToString(); & $SetSetting 'TelemetryInstallId' $iid }
    $state = & $GetSetting 'UplinkState'
    $lastHb = if ($state -and $state.PSObject.Properties['lastHeartbeatUtc']) { $state.lastHeartbeatUtc } else { $null }
    # HEARTBEAT-V5-FIELDS-1 (a): when the telemetry switch last changed -- carried in UplinkState.telemetryChangedUtc; the FIRST
    # cycle ever (no state at all) = telemetry started now; an opt-in that lands below sets it again. Unknown = '' (left out).
    $telChanged = $null
    try {
        $telChanged = ConvertTo-PimUplinkUtc (Get-PimUplinkField $state 'telemetryChangedUtc')
        if ($null -eq $telChanged -and $null -eq $state) { $telChanged = $NowUtc }
    } catch { $telChanged = $null }
    # POSTUPDATE-HB-PARTIAL-1: the edition this cycle's heartbeat + setup report send; a partial cycle never drops below the
    # last full heartbeat's. $fullEdOut = what a landed FULL identified heartbeat records (else the stored value is carried).
    # HB-LICENCESTATE-2: the licence request state ('waiting' = no licence yet, a request in flight); a failed read = none
    $lrState = $null; try { $lrState = & $GetSetting 'LicenceRequestState' } catch { $lrState = $null }
    $edRes = Resolve-PimUplinkHeartbeatEdition -License $License -ProHere $ProHere -State $state -Partial $PartialFacts -LicenceRequestState $lrState
    $fullEdOut = $null
    # UPLINK-SLOT-1 (c): a heartbeat on a new version goes at once (whatever the hourly cadence); the version it reports is
    # recorded when it lands (lastHeartbeatVersion), the version of every cycle in lastCycleVersion.
    $hbVerChanged = Test-PimUplinkHeartbeatVersionChanged -State $state -Version $Version
    $hbVerOut = Get-PimUplinkStateValue -State $state -Name 'lastHeartbeatVersion'
    # The FLOOR: the first cycle starts it at NOW-24h, so switching telemetry on reports the last day, not the whole history.
    # It never moves after that; each job then has its own watermark (jobMarks) that moves only when ITS report landed.
    $floor = if ($state -and $state.PSObject.Properties['runWatermarkUtc'] -and "$($state.runWatermarkUtc)") { $state.runWatermarkUtc } else { $NowUtc.AddHours(-24).ToString('o') }
    $marks = @{}
    if ($state -and $state.PSObject.Properties['jobMarks'] -and $state.jobMarks) {
        # MAILS-TRUE-1 "the repeat" (3.1.103): ConvertFrom-Json gives a stored mark back as a [datetime]; "$($p.Value)" printed it
        # as MM/dd/yyyy HH:mm:ss (fraction cut, local reading). Each mark is read through ConvertTo-PimUplinkUtc instead and kept
        # as 'yyyy-MM-ddTHH:mm:ssZ' (a mark that cannot be read stays as it was stored).
        $markText = { param($v) $mt = ConvertTo-PimUplinkMarkText $v; if ($mt) { $mt } else { "$v" } }
        if ($state.jobMarks -is [System.Collections.IDictionary]) { foreach ($k in $state.jobMarks.Keys) { $marks["$k"] = & $markText $state.jobMarks[$k] } }
        else { foreach ($p in $state.jobMarks.PSObject.Properties) { $marks["$($p.Name)"] = & $markText $p.Value } }
    }
    # review 3.1.103 D7: the full-precision mark per job beside it (jobMarksFull; absent on a state written before = whole seconds)
    $marksFull = @{}
    if ($state -and $state.PSObject.Properties['jobMarksFull'] -and $state.jobMarksFull) {
        $fullText = { param($v) ConvertTo-PimUplinkFullMarkText $v }
        if ($state.jobMarksFull -is [System.Collections.IDictionary]) { foreach ($k in $state.jobMarksFull.Keys) { $ft = & $fullText $state.jobMarksFull[$k]; if ($ft) { $marksFull["$k"] = $ft } } }
        else { foreach ($p in $state.jobMarksFull.PSObject.Properties) { $ft = & $fullText $p.Value; if ($ft) { $marksFull["$($p.Name)"] = $ft } } }
    }
    # PIM 100.56: the checked endpoints -- IDENTIFIED only (an anonymous Community install names no host). Best-effort.
    $eps = @(); $mgrBase = ''
    if ($sender.Mode -eq 'identified') {
        try { $eps = @(Select-PimUplinkEndpoints -Endpoints @($Endpoints)) } catch { $eps = @() }
        $mgrBase = "$(@($eps | Where-Object { $_.kind -eq 'manager' } | Select-Object -First 1).url)"
    }
    # PIM 100.102: what the guards hold RIGHT NOW (read-only). $guardsKnown = $false (the store threw / a hold record does not
    # parse) = "I do not know": no ActiveGuards on the heartbeat and no guard is reported cleared this cycle.
    $gState = Get-PimUplinkGuardState -GetSetting $GetSetting
    $guardsKnown = [bool]$gState.known
    $activeNow = @(); $activeIds = @{}; $holdIds = @{}; $tripBy = @{}
    if ($guardsKnown) {
        try {
            $activeNow = @(New-PimUplinkActiveGuards -Holds $gState.holds -MassHolds $gState.massHolds -Trips $gState.trips -Waits $gState.waits -NowUtc $NowUtc)
            foreach ($a in @(New-PimUplinkActiveGuards -Holds $gState.holds -MassHolds $gState.massHolds -Waits $gState.waits -NowUtc $NowUtc -AllIds)) { $activeIds["$a"] = $true }   # also one the list has no room for: it is not cleared
            foreach ($h in @($gState.holds)) { $hid = Get-PimUplinkGuardId (Get-PimUplinkField $h 'guardId'); if ($hid) { $holdIds[$hid] = $true } }
            $tripBy = ConvertTo-PimUplinkGuardTripMap $gState.trips
        } catch { $guardsKnown = $false; $activeNow = @(); $activeIds = @{}; $holdIds = @{}; $tripBy = @{} }
    }
    $clearedSent = 0
    # The guards last reported to Invardia as tripped / active: UplinkState.guardsReported { <guard id>: { sinceUtc; hold } }.
    # A state written before 100.102 has none: it starts from every guard whose trip record was sent (GuardTrips lastSentUtc),
    # so a guard that is long clear here and still open at Invardia gets its 'cleared' record on the first cycle.
    $hadReported = [bool]($state -and $state.PSObject.Properties['guardsReported'])
    $reported = @{}
    if ($hadReported) { $reported = ConvertTo-PimUplinkGuardReported $state.guardsReported }
    elseif ($guardsKnown) {
        foreach ($tid0 in @($tripBy.Keys)) {
            $ls = ConvertTo-PimUplinkUtc (Get-PimUplinkField $tripBy[$tid0] 'lastSentUtc')
            if ($ls) { $reported["$tid0"] = @{ sinceUtc = $ls.ToString('o'); hold = $false } }
        }
    }
    $reportedAtStart = @{}; foreach ($rs0 in @($reported.Keys)) { $reportedAtStart["$rs0"] = $true }
    $common = @{ Mode = $sender.Mode; Product = $script:PimUplinkProduct; Version = $Version; Ring = $Ring; InstallId = $iid; TenantId = $TenantId; Now = $NowUtc }
    $sent = 0; $failed = 0; $why = @(); $supNote = ''; $hbSent = $false; $stopped = $false; $budget = [Math]::Max(1, $MaxPerCycle)
    # INV-S16: the install's LASTING id (pim.Settings 'InstallId', created once, kept) on every IDENTIFIED record -- never the
    # anonymous TelemetryInstallId, and nothing at all in anonymous mode. '' (the store could not give one) = left out.
    $lastingId = ''
    if ($sender.Mode -eq 'identified') { $lastingId = Get-PimUplinkLastingInstallId -GetSetting $GetSetting -SetSetting $SetSetting -CreateSetting $CreateSetting }
    $post = { param($rec) if ($sent -gt 0 -and $PauseMs -gt 0) { Start-Sleep -Milliseconds $PauseMs }; & $Send (Add-PimUplinkInstallId -Record $rec -InstallId $lastingId) $sender.Endpoint $sender.AccessCode $lastingId }
    # UPLINK-ROUNDS-84: may ONE more record go? Called just before each run / guard record, so a round is only opened for a
    # record that is really left. Round 1 counts every POST so far (opt-in, heartbeat, setup -- as before); when a round is
    # full and another may start, it waits -RoundWaitSec (the seam) and opens it. $rounds is a hashtable: the scriptblock
    # runs in a child scope and changes it by reference.
    $rounds = @{ n = 1; base = 0; waits = 0; max = [Math]::Max(1, $MaxRounds) }
    $roomNext = {
        if (($sent - $rounds.base) -lt $budget) { return $true }
        if ($rounds.n -ge $rounds.max) { return $false }
        if ($RoundWaitSec -gt 0) { if ($RoundSleep) { $null = & $RoundSleep $RoundWaitSec } else { Start-Sleep -Seconds $RoundWaitSec } }
        $rounds.n++; $rounds.waits++; $rounds.base = $sent
        return $true
    }
    # Lane repfix: the additive fields. $postAdd sends a record that carries some (-names); when Invardia refuses its CONTENT
    # (400 / 422) the same record goes ONCE more in its old form (-legacy: the old value of a field that existed before; a
    # field that did not exist is removed) and, when that lands, the additive fields are off for the rest of this cycle and
    # for 24 hours. A refusal for any other reason (429, 5xx, no network) is returned as it is.
    $addPrev = $null; if ($state -and $state.PSObject.Properties['additiveRefusedUtc']) { $addPrev = $state.additiveRefusedUtc }
    $addHeld = Test-PimUplinkAdditiveHeld -RefusedUtc $addPrev -NowUtc $NowUtc
    # 2.4.644: a hold of NAMED additive fields only (UplinkState.additiveRefusedFields, e.g. "SqlAccess"): the other additive
    # fields keep going, only those are left out for the 24 h. No list stored = the whole group is held (as before).
    $addPrevFields = @(); if ($addHeld -and $state -and $state.PSObject.Properties['additiveRefusedFields']) { $addPrevFields = @(ConvertTo-PimUplinkHeldFieldList $state.additiveRefusedFields) }
    $addPartial = [bool]($addHeld -and $addPrevFields.Count)
    $addState = @{ on = ([bool]$Additive -and (-not $addHeld -or $addPartial)); refusedNow = $false; reason = ''; info = $null
                   held = @($addPrevFields); fields = @(); whole = $false }
    # §33.0 BUG (2026-10-16): WHAT a hold refused (New-PimUplinkRefusalInfo) + one console line. Never stops the record or the hold.
    $noteRefusal = {
        param($st, $what, $rec, $reason)
        try {
            if ($null -eq $st.info) { $st.info = New-PimUplinkRefusalInfo -Record $rec -Reason "$reason" -NowUtc $NowUtc -AccessCode "$($sender.AccessCode)" }
            Write-Warning "[uplink] $(Format-PimUplinkRefusalLine -What $what -Info $st.info) -- sent without them, held 24 h"
        } catch { try { Write-Warning "[uplink] Invardia refused the $what -- what was refused could not be recorded: $($_.Exception.Message)" } catch { } }
    }
    # 2.4.644: the additive fields under a per-field hold leave the record BEFORE its first send (their old value back, else
    # removed); returns the additive names still on the record. Every layer calls it first -- idempotent.
    $stripHeld = {
        param($rec, $names, $legacy)
        $nm = @(@($names) | Where-Object { "$_".Trim() } | ForEach-Object { "$_" })
        if ($null -eq $rec -or -not @($addState.held).Count -or -not $nm.Count) { return $nm }
        $keep = @()
        foreach ($n in $nm) {
            if (@($addState.held) -contains $n) {
                if ($legacy -and $legacy.ContainsKey("$n")) { $rec | Add-Member -NotePropertyName "$n" -NotePropertyValue $legacy["$n"] -Force }
                else { $rec.PSObject.Properties.Remove("$n") }
            } else { $keep += $n }
        }
        return $keep
    }
    $addWhat = { param($f) if (@($f).Count) { "new report fields ($(@($f) -join ', '))" } else { 'new report fields' } }
    # 2.4.644: a refusal that NAMES its fields (Resolve-PimUplinkRefusalSplit) -- each hold acts only on a named field of ITS
    # group (release-control: wave / releaseMode; causes: Reports / Capabilities / Licences; additive: the named ones only),
    # the record goes ONCE more without exactly those, and that answer is returned (never a loop). $null = nothing named that
    # this record carries -> the caller does as before (the fail-safe cascade).
    $postNamed = {
        param($rec, $r1, $names, $legacy, $cnames, $rnames)
        $rf = @(); try { if ($r1 -is [System.Collections.IDictionary]) { if ($r1.Contains('Fields')) { $rf = @($r1['Fields']) } } elseif ($r1.PSObject.Properties['Fields']) { $rf = @($r1.Fields) } } catch { $rf = @() }
        $sp = $null; try { $sp = Resolve-PimUplinkRefusalSplit -Reason "$($r1.Reason)" -Fields $rf -Additive @($names) -Causes @($cnames) -Rc @($rnames) } catch { $sp = $null }
        if ($null -eq $sp -or -not $sp.act) { return $null }
        foreach ($n in @($sp.drop)) {
            if ($legacy -and $legacy.ContainsKey("$n") -and @($sp.additive) -contains "$n") { $rec | Add-Member -NotePropertyName "$n" -NotePropertyValue $legacy["$n"] -Force }
            else { $rec.PSObject.Properties.Remove("$n") }
        }
        if ($sp.rc) { $rcState.on = $false; $rcState.refusedNow = $true; $rcState.reason = "$($r1.Reason)"; & $noteRefusal $rcState 'release-control fields (wave / releaseMode)' $rec $r1.Reason }
        if ($sp.causes) { $causeState.on = $false; $causeState.refusedNow = $true; $causeState.reason = "$($r1.Reason)"; & $noteRefusal $causeState 'cause fields (Reports / Capabilities / Licences)' $rec $r1.Reason }
        if (@($sp.additive).Count) {
            $addState.refusedNow = $true; $addState.reason = "$($r1.Reason)"
            $addState.fields = @(@($addState.fields) + @($sp.additive) | Select-Object -Unique)
            $addState.held = @(@($addState.held) + @($sp.additive) | Select-Object -Unique)   # the rest of this cycle leaves them out too
            & $noteRefusal $addState (& $addWhat $sp.additive) $rec $r1.Reason
        }
        return (& $post $rec)
    }
    $postAdd = {
        param($rec, $names, $legacy)
        $nm = @(& $stripHeld $rec $names $legacy)
        $r1 = & $post $rec
        if ("$($r1.Status)" -eq 'ok' -or $null -eq $rec -or -not $nm.Count -or -not (Test-PimUplinkValidationRefusal "$($r1.Reason)")) { return $r1 }
        $rN = & $postNamed $rec $r1 $nm $legacy @() @()
        if ($null -ne $rN) { return $rN }
        foreach ($n in $nm) {
            if ($legacy -and $legacy.ContainsKey("$n")) { $rec | Add-Member -NotePropertyName "$n" -NotePropertyValue $legacy["$n"] -Force }
            else { $rec.PSObject.Properties.Remove("$n") }
        }
        $r2 = & $post $rec
        if ("$($r2.Status)" -eq 'ok') { $addState.on = $false; $addState.refusedNow = $true; $addState.whole = $true; $addState.reason = "$($r1.Reason)"; & $noteRefusal $addState 'new report fields' $rec $r1.Reason }
        return $r2
    }
    # PIM 100.167 / framework 8.16: the cause fields (Reports / Capabilities / Licences) -- their own switch and their own
    # 24-hour hold after a refusal (UplinkState.causesRefusedUtc), so a refusal of them never turns the additive fields off.
    # $postCause: the record goes as built; refused for its CONTENT while it carries cause fields (-cnames) -> a refusal that
    # names its fields is split by group ($postNamed); one that names nothing removes them, holds them 24 h, and the record
    # goes on through $postAdd (which handles the additive fields as before).
    $causePrev = $null; if ($state -and $state.PSObject.Properties['causesRefusedUtc']) { $causePrev = $state.causesRefusedUtc }
    $causeHeld = Test-PimUplinkAdditiveHeld -RefusedUtc $causePrev -NowUtc $NowUtc
    $causeState = @{ on = ([bool]$Causes -and -not $causeHeld); refusedNow = $false; reason = ''; info = $null }
    $postCause = {
        param($rec, $names, $legacy, $cnames)
        $cn = @(@($cnames) | Where-Object { "$_".Trim() })
        if (-not $cn.Count -or $null -eq $rec) { return (& $postAdd $rec $names $legacy) }
        $nm = @(& $stripHeld $rec $names $legacy)
        $r1 = & $post $rec
        if ("$($r1.Status)" -eq 'ok' -or -not (Test-PimUplinkValidationRefusal "$($r1.Reason)")) { return $r1 }
        $rN = & $postNamed $rec $r1 $nm $legacy $cn @()
        if ($null -ne $rN) { return $rN }
        foreach ($n in $cn) { $rec.PSObject.Properties.Remove("$n") }
        $causeState.on = $false; $causeState.refusedNow = $true; $causeState.reason = "$($r1.Reason)"
        & $noteRefusal $causeState 'cause fields (Reports / Capabilities / Licences)' $rec $r1.Reason
        return (& $postAdd $rec $nm $legacy)
    }
    # PIM 100.158 CR3: the release-control fields (wave / releaseMode) -- their own hold. $postRc sends a heartbeat that carries
    # them (-rnames); refused for its CONTENT -> a refusal that names its fields is split by group ($postNamed: a 422 naming
    # only SqlAccess.model never holds wave / releaseMode); one that names nothing removes them, holds them 24 h, and the
    # heartbeat goes on through $postCause (the old fail-safe cascade).
    $rcPrev = $null; if ($state -and $state.PSObject.Properties['releaseControlRefusedUtc']) { $rcPrev = $state.releaseControlRefusedUtc }
    $rcHeld = Test-PimUplinkAdditiveHeld -RefusedUtc $rcPrev -NowUtc $NowUtc
    $rcState = @{ on = ([bool]$ReleaseControl -and -not $rcHeld); refusedNow = $false; reason = ''; info = $null }
    $postRc = {
        param($rec, $names, $legacy, $cnames, $rnames)
        $rn = @(@($rnames) | Where-Object { "$_".Trim() })
        if (-not $rn.Count -or $null -eq $rec) { return (& $postCause $rec $names $legacy $cnames) }
        $nm = @(& $stripHeld $rec $names $legacy)
        $r1 = & $post $rec
        if ("$($r1.Status)" -eq 'ok' -or -not (Test-PimUplinkValidationRefusal "$($r1.Reason)")) { return $r1 }
        $rN = & $postNamed $rec $r1 $nm $legacy @(@($cnames) | Where-Object { "$_".Trim() }) $rn
        if ($null -ne $rN) { return $rN }
        foreach ($n in $rn) { $rec.PSObject.Properties.Remove("$n") }
        $rcState.on = $false; $rcState.refusedNow = $true; $rcState.reason = "$($r1.Reason)"
        & $noteRefusal $rcState 'release-control fields (wave / releaseMode)' $rec $r1.Reason
        return (& $postCause $rec $nm $legacy $cnames)
    }
    $isId = ($sender.Mode -eq 'identified')
    # R6-09 (Invardia ruling: REDACT): no UPN / e-mail / person name in any free text of a record (ConvertTo-PimUplinkPersonRedacted)
    $redact ={ param($t, $max) $x = "$t".Trim(); if (Get-Command ConvertTo-AitUplinkRedacted -ErrorAction SilentlyContinue) { $x = ConvertTo-AitUplinkRedacted -Text $x }; $x = (ConvertTo-PimUplinkTokenScrubbed -Text (ConvertTo-PimUplinkPersonRedacted -Text $x)).Trim(); if ($x.Length -gt $max) { $x = $x.Substring(0, $max - 3) + '...' }; $x }
    # §11 opt-in: switched back ON after an opt-out -> ONE 'optin' report FIRST. Until it lands nothing else is sent (Invardia
    # still has this environment as opted out), and nothing from the opted-out period is ever sent: the floor restarts NOW.
    $consent = 'on'
    # UPLINK-ROUNDS-84: what UplinkBacklog counts -- the same runs the plan below sees (the updater's own run included while
    # the additive fields are on). $null = the field was not built this cycle.
    $backlogVal = $null
    $blRuns = @($Runs); if ($addState.on -and $null -ne $UpdateRun) { $blRuns = @($blRuns) + @($UpdateRun) }
    if ((Get-PimUplinkConsentAction -State $state -Enabled $true) -eq 'optin') {
        $oi = New-PimUplinkConsentReport -Kind optin -Mode $sender.Mode -Version $Version -Ring $Ring -InstallId $iid -TenantId $TenantId -Now $NowUtc
        $r = & $post $oi
        if ("$($r.Status)" -eq 'ok') { $sent++; $floor = $NowUtc.ToString('o'); $marks = @{}; $marksFull = @{}; $lastHb = $null; $telChanged = $NowUtc }   # HEARTBEAT-V5-FIELDS-1 (a): switched on again
        else { $failed++; $stopped = $true; $consent = 'off'; $why += "optin: $($r.Reason)" }
    }
    if (-not $stopped -and ($ForceHeartbeat -or $hbVerChanged -or (Get-PimUplinkHeartbeatDue -LastHeartbeatUtc $lastHb -NowUtc $NowUtc -Hours $HeartbeatHours))) {
        # PIM 100.36: the SQL space, identified heartbeat only, both numbers or neither (never a 0 / a guess).
        $hbCounts = $null
        if ($sender.Mode -eq 'identified' -and $SqlSpace -and $SqlSpace.ContainsKey('sqlUsedMb') -and $SqlSpace.ContainsKey('sqlMaxMb') -and
            $null -ne $SqlSpace['sqlUsedMb'] -and $null -ne $SqlSpace['sqlMaxMb'] -and [int64]$SqlSpace['sqlMaxMb'] -gt 0) {
            $hbCounts = @{ sqlUsedMb = [int64]$SqlSpace['sqlUsedMb']; sqlMaxMb = [int64]$SqlSpace['sqlMaxMb'] }
        }
        if ($sender.Mode -eq 'identified' -and $AssetCounts) {
            foreach ($k in 'users', 'guests', 'servicePrincipals', 'groups', 'usersTotal', 'usersDisabled') {
                $n = 0L
                if ($AssetCounts.ContainsKey($k) -and $null -ne $AssetCounts[$k] -and [long]::TryParse("$($AssetCounts[$k])", [ref]$n) -and $n -ge 0) {
                    if ($null -eq $hbCounts) { $hbCounts = @{} }
                    $hbCounts[$k] = $n
                }
            }
        }
        if ($sender.Mode -eq 'identified' -and $AdoptionCounts) {
            # PIM 100.128: computed here, once per heartbeat; a failure leaves every adoption key out, never the heartbeat.
            $ad = $null; try { $ad = & $AdoptionCounts } catch { $ad = $null }
            $ad = @($ad | Where-Object { $_ -is [System.Collections.IDictionary] }) | Select-Object -First 1
            if ($ad) {
                foreach ($k in (Get-PimUplinkAdoptionCountKeys)) {
                    $n = 0L
                    if ($ad.Contains($k) -and $null -ne $ad[$k] -and [long]::TryParse("$($ad[$k])", [ref]$n) -and $n -ge 0) {
                        if ($null -eq $hbCounts) { $hbCounts = @{} }
                        if (-not $hbCounts.ContainsKey($k)) { $hbCounts[$k] = $n }
                    }
                }
            }
        }
        # §33.0 MORE TELEMETRY: the 40-key ceiling, enforced HERE (a record above it is refused WHOLE by Invardia) -- the
        # lowest-priority keys are dropped, deterministically, with one warning (Limit-PimUplinkCounts).
        $hbCounts = Limit-PimUplinkCounts -Counts $hbCounts
        $hb = New-AitUplinkReport -Kind heartbeat @common -Edition $edRes.edition -Hosting 'container' `
                -RuntimeIdentity $RuntimeIdentity -LicenceState $edRes.licenceState -Counts $hbCounts
        # §100.39 / framework §12.6b: the IDENTIFIED heartbeat names the installed licence (Invardia 1.0.230: optional `LicenceId`,
        # a GUID; a bad value refuses the whole report) so Invardia can answer `supersededBy`. Anonymous never carries it.
        $lid = if ($License) { "$($License.LicenseId)".Trim().ToLowerInvariant() } else { '' }
        if ($hb -and $sender.Mode -eq 'identified' -and $lid -match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') {
            $hb | Add-Member -NotePropertyName 'LicenceId' -NotePropertyValue $lid -Force
        }
        # HB-LICENCESTATE-2 (framework HEARTBEAT-FIELDS 2026-12-07): the SOFT top-level GraceUntil (yyyy-MM-dd) goes WITH
        # LicenceState 'grace' only, on the IDENTIFIED heartbeat (Invardia keeps it for identified heartbeats only; a bad value
        # is dropped alone there, never the heartbeat). A valid / expired / waiting licence never sends it.
        if ($hb -and $sender.Mode -eq 'identified') {
            $gu = Get-PimUplinkGraceUntil -License $License -LicenceState "$($edRes.licenceState)"
            if ($gu) { $hb | Add-Member -NotePropertyName 'GraceUntil' -NotePropertyValue $gu -Force }
        }
        if ($hb -and $sender.Mode -eq 'identified' -and $eps.Count) { $hb | Add-Member -NotePropertyName 'Endpoints' -NotePropertyValue ([object[]]$eps) -Force }
        # DOCS-FRESH (framework ALIGN-AUTO-ALL item 3; Invardia's PIM contract: top-level docsVersion, type version): the version the
        # shipped docs name as live (engine/docs-version.txt, moved with VERSION by the release step). Only a clean 3/4-part
        # version is sent -- anything else leaves the field out (a bad value must never cost the heartbeat). IDENTIFIED only: an
        # anonymous report that carries it is refused whole (422).
        if ($hb -and $sender.Mode -eq 'identified') { $dv = Get-PimUplinkDocsVersion; if ($dv) { $hb | Add-Member -NotePropertyName 'docsVersion' -NotePropertyValue $dv -Force } }
        # PIM 100.102: ActiveGuards -- the IDENTIFIED heartbeat (sent with the install key) ALWAYS carries it once the state was
        # read ([] = nothing is held), and NEVER when it was not read -- under PowerShell 7 (Test-PimUplink reads the JSON text).
        # DECISION (owner side, 2026-10-12): under Windows PowerShell 5.1 the field is NOT sent. WHY: 5.1's ConvertTo-Json writes
        # the list as {"value":[..],"Count":n} through the framework sender -- four forms tried on the test VM that day (a
        # New-Object array + Add-Member, a .NET array + Add-Member, a .NET array as a note property, an ArrayList as a note
        # property) -- and Invardia refuses the WHOLE heartbeat on a malformed list. WHAT HAPPENS: the heartbeat goes without
        # the field (the contract: left out = nothing changes) with ONE warning; the 'cleared' records go on both hosts.
        # Every hosted engine runs PowerShell 7 (containers); 5.1 is the test host and old layouts only.
        $agOnHb = $false
        if ($hb -and $sender.Mode -eq 'identified' -and $guardsKnown) {
            if ($PSVersionTable.PSVersion.Major -lt 6) {
                Write-Warning '[uplink] ActiveGuards is not sent from this host (Windows PowerShell 5.1 cannot write it as a JSON array) -- the heartbeat goes without it.'
            } else {
                $agItems = New-Object System.Collections.ArrayList
                foreach ($agOne in $activeNow) { [void]$agItems.Add($agOne) }
                $hb.PSObject.Properties.Add([System.Management.Automation.PSNoteProperty]::new('ActiveGuards', $agItems))
                # PROVE the text before it leaves (the same serialisation as the send): a JSON array, else the field is left
                # out (= nothing changes at Invardia; never a bad list).
                $agText = { param($rec) $t = ''; try { $t = "$($rec | ConvertTo-Json -Depth 6 -Compress)" } catch { $t = '' }; [bool]($t.Contains('"ActiveGuards":[')) }
                $agOnHb = [bool](& $agText $hb)
                if (-not $agOnHb) {
                    $hb.PSObject.Properties.Remove('ActiveGuards')
                    Write-Warning '[uplink] ActiveGuards could not be written as a JSON array -- the heartbeat goes without it.'
                }
            }
        }
        # Lane repfix (additive, IDENTIFIED heartbeat only): InstallRole single | managing | managed (+ ManagingTenantId for a
        # managed installation, when known) and the setup Controls with EVERY heartbeat (PIM 100.103), each with checkedUtc and,
        # for unknown, its reason. Controls ride the setup report's own switch (-SetupEnabled) and its id list (-SetupExtended).
        $hbAdd = @()
        if ($hb -and $isId -and $addState.on) {
            try {
                $ir = Get-PimUplinkInstallRole -ScenarioRole $ScenarioRole -ManagingTenantId $ManagingTenantId -TenantId $TenantId
                if ("$($ir.role)") {
                    $hb | Add-Member -NotePropertyName 'InstallRole' -NotePropertyValue "$($ir.role)" -Force; $hbAdd += 'InstallRole'
                    if ("$($ir.managingTenantId)") { $hb | Add-Member -NotePropertyName 'ManagingTenantId' -NotePropertyValue "$($ir.managingTenantId)" -Force; $hbAdd += 'ManagingTenantId' }
                }
            } catch { }
            # framework §12.11a MAIL-3 item 4 / PIM 100.145: EnvironmentName = the name the Manager header shows (pim.Settings
            # 'EnvironmentName'), so Invardia shows the same name as the mail subjects. Left out when none is set (never the
            # tenant id); additive, so a platform that does not know it yet takes the heartbeat without it.
            try {
                $envSet = & $GetSetting 'EnvironmentName'
                $envHb = if ($envSet -is [string]) { $envSet } elseif ($envSet -and $envSet.PSObject.Properties['name']) { "$($envSet.name)" } else { '' }
                $envHb = ("$envHb" -replace '\s+', ' ').Trim()
                if ($envHb.Length -gt 100) { $envHb = $envHb.Substring(0, 100).Trim() }
                if ($envHb) { $hb | Add-Member -NotePropertyName 'EnvironmentName' -NotePropertyValue $envHb -Force; $hbAdd += 'EnvironmentName' }
            } catch { }
            $rgHb = ConvertTo-PimUplinkResourceGroup $ResourceGroup
            # HB-TRUTH-1 (review 3.1.99; HEARTBEAT-FIELDS v14 "send only once Invardia says live"): ResourceGroup is an opt-in like
            # Engine / hungStops / Warnings / Sources -- sent only while PIM_UPLINK_RESOURCEGROUP is 1/true/on/yes; off by default
            if ($rgHb -and (Test-PimUplinkOptInOn -Name 'RESOURCEGROUP')) { $hb | Add-Member -NotePropertyName 'ResourceGroup' -NotePropertyValue $rgHb -Force; $hbAdd += 'ResourceGroup' }
            # TRUST-1 gap 1 (a) (Invardia 2026-11-12): CountsAsOf { activeAssignmentsUtc; activeAssignmentsKept } -- the snapshot-based
            # Counts carry WHEN they were read, and say so when the newest read was not whole and the previous one was kept, so
            # Invardia never shows an old count as today's. Additive (a refusal naming it holds just it 24 h); unreadable = left out.
            # Round 5 (Invardia, live as a soft field): only while PIM_UPLINK_TRUSTFIELDS is on (Test-PimUplinkTrustFieldsOn, ON by default; 0 = rollback).
            if ($CountsAsOf -and (Test-PimUplinkTrustFieldsOn)) {
                try {
                    $caoV = & $CountsAsOf
                    $caoV = @($caoV | Where-Object { $null -ne $_ -and $_.PSObject.Properties['activeAssignmentsUtc'] }) | Select-Object -First 1
                    if ($caoV) { $hb | Add-Member -NotePropertyName 'CountsAsOf' -NotePropertyValue $caoV -Force; $hbAdd += 'CountsAsOf' }
                } catch { Write-Warning "[uplink] CountsAsOf could not be built: $($_.Exception.Message)" }
            }
            # framework §12.11b GUARD-STRICT item 5 (CR4): GuardMode on the identified heartbeat, so Invardia shows it; additive
            # (a refusal drops it for 24 h); left out when the mode cannot be read. The contract (Invardia 2026-10-14): the plain
            # word "normal", and while Strict the OBJECT { mode = "Strict"; until = <UTC>; startedBy = <the release version> } --
            # so the page and mails say until when and after which release.
            try {
                if (Get-Command Get-PimGuardStrictState -ErrorAction SilentlyContinue) {
                    $gmS = Get-PimGuardStrictState
                    if (-not "$($gmS.readError)".Trim()) {
                        $gmV = if ($gmS.active) { [pscustomobject][ordered]@{ mode = 'Strict'; until = "$($gmS.untilUtc)"; startedBy = "$($gmS.version)" } } else { 'normal' }
                        $hb | Add-Member -NotePropertyName 'GuardMode' -NotePropertyValue $gmV -Force; $hbAdd += 'GuardMode'
                    }
                }
            } catch { }
            # framework §12.11f item 2 / PIM 100.144a: SignedRequests { mode; checked; wouldRefuse; refused; sinceUtc } -- the
            # observe-only counts for telemetry. Additive, IDENTIFIED heartbeat only, and LEFT OUT while the mode is off (an
            # install that never switched it on sends exactly what it sent before).
            try {
                if (Get-Command Get-PimSignedRequestHeartbeatValue -ErrorAction SilentlyContinue) {
                    $srHb = Get-PimSignedRequestHeartbeatValue -Setting (& $GetSetting 'SignedRequests') -Stats (& $GetSetting 'SignedRequestStats')
                    if ($null -ne $srHb) { $hb | Add-Member -NotePropertyName 'SignedRequests' -NotePropertyValue $srHb -Force; $hbAdd += 'SignedRequests' }
                }
            } catch { }
            # WEBAPP-ONDEMAND-1 point 4 (owner 2026-12-04 via Invardia: "make sure all solutions report it daily"): Sizing
            # { countedUtc; webAppAlwaysOn; items: [ the web app (kind 'app'), the engine job (kind 'job', ENGINE-SIZE-1) ] } -- the shared
            # soft block (Invardia heartbeatstate.ts SIZING), from the UPDATER's recorded fact (pim.Settings WebAppSizingFact; the
            # heartbeat reads no ARM). No fact = no Sizing (never invented). Every identified heartbeat (hourly). Its own switch
            # (PIM_UPLINK_SIZING, ON by default); additive (a refusal naming it holds just it 24 h); PROVEN in the text before it leaves.
            try {
                if (-not (Get-Command New-PimUplinkSizingField -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-WebAppSizing.ps1') }
                if (Test-PimUplinkSizingOn) {
                    $szSet = $null; try { $szSet = & $GetSetting 'WebAppAlwaysOn' } catch { $szSet = $null }   # the setting (point 4); unreadable = the tag / minReplicas
                    # WEBAPP-IDLE-PROOF-1 (HEARTBEAT-FIELDS v9, live on Invardia 1.0.1831): + webAppAlwaysOnSource and the updater's
                    # daily idle reading (pim.Settings WebAppIdleFact); each SOFT, left out alone on any doubt; an unreadable
                    # reading = no webAppIdleHours24h, Sizing kept. PIM_UPLINK_WEBAPPIDLE=0 leaves both out (rollback switch).
                    $szIdle = $null; try { $szIdle = & $GetSetting (Get-PimWebAppIdleSettingName) } catch { $szIdle = $null }
                    $szIdleOn = ("$(Get-PimUplinkSwitchText -Name 'WEBAPPIDLE')" -notmatch '^(?i)(0|off|false|no)$')
                    $szEng = $null; try { $szEng = & $GetSetting (Get-PimEngineSizingSettingName) } catch { $szEng = $null }   # ENGINE-SIZE-1; unreadable = the web app alone
                    $szHb = New-PimUplinkSizingField -Fact (& $GetSetting (Get-PimWebAppSizingSettingName)) -Setting $szSet -IdleFact $szIdle -NowUtc $NowUtc -IdleFields $szIdleOn -EngineFact $szEng
                    if ($null -ne $szHb) {
                        $hb | Add-Member -NotePropertyName 'Sizing' -NotePropertyValue $szHb -Force
                        $szText = ''; try { $szText = "$($hb | ConvertTo-Json -Depth 6 -Compress)" } catch { $szText = '' }
                        $szOk = $szText.Contains('"Sizing":{') -and (-not $szHb.PSObject.Properties['items'] -or $szText.Contains('"items":[{'))
                        if ($szOk) { $hbAdd += 'Sizing' }
                        else { $hb.PSObject.Properties.Remove('Sizing'); Write-Warning '[uplink] Sizing could not be written as the agreed JSON -- the heartbeat goes without it.' }
                    }
                }
            } catch { try { $hb.PSObject.Properties.Remove('Sizing') } catch { } }
            # CUSTOMER-TRUST-LAYER-1 (owner 2026-12-09; Invardia's uplink accepts it since back office 1.0.1726): TrustLayer
            # { enabled; certs[<=10] { subject; thumbprint (SHA-256); notAfter }; notMounted[<=40]; invalidBlocks; readUtc; state
            # (ok | unreadable); reason (<= 200, only when unreadable) } from the
            # UPDATER's recorded fact (pim.Settings CustomerTrustState; the heartbeat reads no ARM, no vault). Not set = enabled
            # false with empty lists; no fact yet = left out (never invented). NEVER the PEM (a fact carrying one is refused whole).
            # ONE switch, ON by default: PIM_UPLINK_TRUSTLAYER=0 leaves it out. PROVEN as JSON (arrays) before it leaves.
            try {
                if (-not (Get-Command New-PimUplinkTrustLayerField -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-CustomerTrustState.ps1') }
                if (Test-PimUplinkTrustLayerOn) {
                    $tlHb = New-PimUplinkTrustLayerField -Fact (& $GetSetting (Get-PimCustomerTrustStateSettingName))
                    if ($null -ne $tlHb) {
                        $hb | Add-Member -NotePropertyName 'TrustLayer' -NotePropertyValue ([pscustomobject]$tlHb) -Force
                        $tlText = ''; try { $tlText = "$($hb | ConvertTo-Json -Depth 6 -Compress)" } catch { $tlText = '' }
                        $tlOk = $tlText.Contains('"TrustLayer":{') -and $tlText.Contains('"certs":[') -and $tlText.Contains('"notMounted":[') -and $tlText -notmatch '(?i)-----BEGIN|PRIVATE KEY'
                        if ($tlOk) { $hbAdd += 'TrustLayer' }
                        else { $hb.PSObject.Properties.Remove('TrustLayer'); Write-Warning '[uplink] TrustLayer could not be written as the agreed JSON -- the heartbeat goes without it.' }
                    }
                }
            } catch { try { $hb.PSObject.Properties.Remove('TrustLayer') } catch { } }
            # HEARTBEAT-WORKER-METADATA-BLOCK-1 (HEARTBEAT-FIELDS v4, live on Invardia 1.0.1805): WorkerMetadataBlock [<= 20]
            # { worker; state; reason?; atUtc } from each hybrid worker's OWN read-back, carried by its heartbeat (pim.Settings
            # HybridWorkerHeartbeat.metadataBlock). No worker / none reported = left out. ONE switch, ON by default:
            # PIM_UPLINK_WORKERMETADATABLOCK=0 leaves it out. PROVEN as a JSON list before it leaves; additive.
            try {
                if (Test-PimUplinkWorkerMetadataBlockOn) {
                    $wmHw = $null; try { $wmHw = & $GetSetting 'HybridWorkerHeartbeat' } catch { $wmHw = $null }
                    $wmHb = New-PimUplinkWorkerMetadataBlockField -Heartbeat $wmHw -NowUtc $NowUtc
                    if ($null -ne $wmHb -and @($wmHb).Count) {
                        $hb | Add-Member -NotePropertyName 'WorkerMetadataBlock' -NotePropertyValue ([object[]]@($wmHb)) -Force
                        $wmText = ''; try { $wmText = "$($hb | ConvertTo-Json -Depth 6 -Compress)" } catch { $wmText = '' }
                        if ($wmText.Contains('"WorkerMetadataBlock":[{')) { $hbAdd += 'WorkerMetadataBlock' }
                        else { $hb.PSObject.Properties.Remove('WorkerMetadataBlock'); Write-Warning '[uplink] WorkerMetadataBlock could not be written as a JSON list -- the heartbeat goes without it.' }
                    }
                }
            } catch { try { $hb.PSObject.Properties.Remove('WorkerMetadataBlock') } catch { } }
            # HEARTBEAT-V5-FIELDS-1 (a) (HEARTBEAT-FIELDS v5 / UPDATE-1.4, live on Invardia since 2026-12-12): Telemetry
            # { enabled = true; changedUtc } -- the switch is on (this heartbeat is sent) and when it last changed; unknown =
            # left out. PIM_UPLINK_V5FIELDS=0 leaves it out (and Mail.senders). Identified heartbeat only; additive.
            try {
                if (Test-PimUplinkV5FieldsOn) {
                    $telHb = New-PimUplinkTelemetryField -ChangedUtc $telChanged
                    if ($null -ne $telHb) { $hb | Add-Member -NotePropertyName 'Telemetry' -NotePropertyValue $telHb -Force; $hbAdd += 'Telemetry' }
                }
            } catch { try { $hb.PSObject.Properties.Remove('Telemetry') } catch { } }
            if ($SetupEnabled -and $null -ne $SetupFacts) {
                $ctl = @(); try { $ctl = @(ConvertTo-PimUplinkHeartbeatControls -Facts $SetupFacts -Extended:$SetupExtended -NowUtc $NowUtc) } catch { $ctl = @() }
                if ($ctl.Count) {
                    # the same form as Endpoints (a JSON array under Windows PowerShell 5.1 too, Test-PimUplink AG18b); the
                    # text is PROVEN before it leaves -- not an array = the field is left out, never a bad list
                    $hb | Add-Member -NotePropertyName 'Controls' -NotePropertyValue ([object[]]$ctl) -Force
                    $ctlText = ''; try { $ctlText = "$($hb | ConvertTo-Json -Depth 6 -Compress)" } catch { $ctlText = '' }
                    if ($ctlText.Contains('"Controls":[{')) { $hbAdd += 'Controls' }
                    else { $hb.PSObject.Properties.Remove('Controls'); Write-Warning '[uplink] Controls could not be written as a JSON array -- the heartbeat goes without it.' }
                }
            }
            # §33.0 MORE TELEMETRY: the structured fields (Security, Collections, Jobs, Convergence, Mail, UpdatePending,
            # SqlAccess, FeaturesChanged) -- each behind its own switch (ON by default, 0/false/off/no = off), built ONCE per due identified
            # heartbeat by -StateFields, additive (a refusal naming one holds just that one 24 h; naming none holds them all). A throw = none of them.
            if ($StateFields) {
                $sfMap = $null; try { $sfMap = & $StateFields } catch { $sfMap = $null; Write-Warning "[uplink] the structured fields could not be built: $($_.Exception.Message)" }
                $sfMap = @($sfMap | Where-Object { $_ -is [System.Collections.IDictionary] }) | Select-Object -First 1
                if ($sfMap) { try { foreach ($sfn in @(Add-PimUplinkStateFields -Record $hb -Fields $sfMap)) { $hbAdd += $sfn } } catch { Write-Warning "[uplink] the structured fields could not be added: $($_.Exception.Message)" } }
            }
            foreach ($rfn in @(Add-PimUplinkRuleFields -Record $hb -Fields $RuleFields)) { $hbAdd += $rfn }
            # PIM 100.158 (c) / framework 12.11e item 3: scopeStability -- a JSON array, PROVEN in the text before it leaves (the
            # Controls form, an array under Windows PowerShell 5.1 too); not an array = left out, never a bad list.
            if ($null -ne $ScopeStability -and @($ScopeStability).Count) {
                try {
                    $hb | Add-Member -NotePropertyName 'scopeStability' -NotePropertyValue ([object[]]@($ScopeStability)) -Force
                    $ssText = ''; try { $ssText = "$($hb | ConvertTo-Json -Depth 6 -Compress)" } catch { $ssText = '' }
                    if ($ssText.Contains('"scopeStability":[{')) { $hbAdd += 'scopeStability' }
                    else { $hb.PSObject.Properties.Remove('scopeStability'); Write-Warning '[uplink] scopeStability could not be written as a JSON array -- the heartbeat goes without it.' }
                } catch { try { $hb.PSObject.Properties.Remove('scopeStability') } catch { } }
            }
            # PIM 100.116 / framework 4.1b: supportSqlAccess { group; dbUser; checkedUtc; healedUtc = null } -- READ-ONLY, built
            # ONCE per due identified heartbeat by -SupportSqlAccess (time-bounded, never throws), PROVEN in the text before it
            # leaves (Add-PimUplinkSupportSqlAccessField); additive (a refusal naming it holds just it for 24 h).
            if ($SupportSqlAccess) {
                # two objects may come back: the field, and who is in the SQL admin group (for the setup step only, never sent as it is)
                $ssaVal = $null; $ssaGrp = $null; try { $ssaVal = & $SupportSqlAccess } catch { $ssaVal = $null; Write-Warning "[uplink] supportSqlAccess could not be built: $($_.Exception.Message)" }
                $ssaGrp = @($ssaVal | Where-Object { $null -ne $_ -and $_.PSObject.Properties['supportSqlGroup'] }) | Select-Object -First 1
                $ssaVal = @($ssaVal | Where-Object { $null -ne $_ -and $_.PSObject.Properties['healedUtc'] }) | Select-Object -First 1
                if ($ssaVal) { try { if (Add-PimUplinkSupportSqlAccessField -Record $hb -Value $ssaVal) { $hbAdd += 'supportSqlAccess' } } catch { } }
            }
            # FLEET-SETUPSTEPS (framework contract, agreed with Invardia 2026-11-03; the same field from SI, PIM and EPS):
            # setupSteps [ { key; title; state; since; how; checkedAt; detail } ] -- one entry per one-time install step, from the
            # updater's facts (UpdateState.setupFacts / sqlAccess / signIn / enginePermissions) + this heartbeat's own reads
            # (Controls, supportSqlAccess). ON by default (PIM_UPLINK_SETUPSTEPS=0 = off); additive (a refusal naming it holds
            # just it 24 h); PROVEN as a JSON array before it leaves (Add-PimUplinkSetupStepsField).
            # POSTUPDATE-HB-PARTIAL-1: NOT on a partial (post-update) heartbeat -- Invardia keeps the stored list when none is sent.
            if ($null -ne $SetupFacts -and -not $PartialFacts -and (Get-Command New-PimSetupSteps -ErrorAction SilentlyContinue) -and (Test-PimUplinkSetupStepsOn)) {
                try {
                    $stCtl = @(); try { $stCtl = @(Get-PimSetupControlStates -Facts $SetupFacts) } catch { $stCtl = @() }
                    $stUs = ConvertFrom-PimUplinkStoredValue (Get-PimUplinkField $SetupFacts 'UpdateState')
                    $stSsa = $(if ($SupportSqlAccess) { $ssaVal } else { $null }); $stSag = $(if ($SupportSqlAccess) { $ssaGrp } else { $null })
                    $stSteps = @(New-PimSetupSteps -Facts @{ Updater = (Get-PimUplinkField $stUs 'setupFacts'); UpdateState = $stUs; Controls = $stCtl
                                                             SupportSqlAccess = $stSsa; SupportSqlGroup = $stSag; Permissions = (Get-PimUplinkField $SetupFacts 'Permissions'); NowUtc = $NowUtc
                                                             SupportConsent = (Get-PimUplinkField $SetupFacts 'SupportConsentState')
                                                             Tickets = (Get-PimUplinkField $SetupFacts 'SetupStepTickets') })
                    if (Add-PimUplinkSetupStepsField -Record $hb -Steps $stSteps) { $hbAdd += 'setupSteps' }
                } catch { Write-Warning "[uplink] setupSteps could not be built: $($_.Exception.Message)" }
            }
            # SUPPORT-ACCESS-1 pts 2 + 3 (framework, 2026-12-04): SupportLevels = the consent levels the UPDATER applies (Invardia
            # sends 'read' only to an install that lists it), SupportSessions = the support sessions the updater's own job opened
            # (pim.Settings SupportConsentState.sessions), newest first, at most 20. Information only; additive.
            # SUPPORT-SESSIONS-EVERY-HB-1: on EVERY identified heartbeat from the CURRENT record (-SupportConsent), with when the updater
            # recorded it (atUtc) and when this heartbeat read it (readUtc): a list that stopped moving can be seen. Not readable /
            # never recorded = SupportSessions LEFT OUT and SupportSessionsState says which -- never an old or an empty list.
            if ($null -ne $SupportConsent -or $null -ne $SetupFacts) {
                try {
                    $scState = 'read'; $scRecHb = $null; $scRaw = $null
                    if ($null -ne $SupportConsent) { try { $scRaw = & $SupportConsent; $scRecHb = ConvertFrom-PimUplinkStoredValue $scRaw } catch { $scState = 'not-read'; Write-Warning "[uplink] the support sessions could not be read: $($_.Exception.Message)" } }
                    else { $scRaw = Get-PimUplinkField $SetupFacts 'SupportConsentState'; $scRecHb = ConvertFrom-PimUplinkStoredValue $scRaw }
                    # DQ review 1: a row that is THERE but does not parse is not-read, never "never recorded" (nothing there = never recorded)
                    if ($scState -eq 'read' -and $null -ne $scRaw -and "$scRaw".Trim() -and ($null -eq $scRecHb -or $scRecHb -is [string])) { $scState = 'not-read' }
                    if ($scState -eq 'read' -and ($null -eq $scRecHb -or $scRecHb -is [string] -or -not $scRecHb.PSObject.Properties['sessions'])) { $scState = 'never-recorded' }
                    $ssList = @(); if ($scState -eq 'read') { $ssList = @(@($scRecHb.sessions) | Where-Object { $null -ne $_ } | Select-Object -First 20) }
                    # SUPPORT-SESSIONID-1: each item carries the session's sessionId, lowercase; a missing / malformed one is left out
                    $ssHave = $ssList.Count; $ssEst = Test-PimUplinkOptInOn -Name 'CLOSEDESTIMATE'   # HB-TRUTH-1 (review 3.1.99): opt-in, off by default, until Invardia says live
                    $ssList = @($ssList | ForEach-Object { ConvertTo-PimUplinkSupportSessionItem $_ -Estimate $ssEst } | Where-Object { $null -ne $_ })
                    # HEARTBEAT-TRUTH-1: one item Invardia cannot read makes it refuse the WHOLE list, so that one is left out here, and said
                    if ($ssHave -gt $ssList.Count) { Write-Warning "[uplink] $($ssHave - $ssList.Count) of $ssHave support sessions are not in this heartbeat: a stored time or level of them cannot be read. The stored record is unchanged." }
                    # PROVEN as JSON arrays before they count (review 3.1.81: the 5.1 one-entry trap, as for Controls / Sizing)
                    $slProbe = ConvertTo-Json -InputObject ([pscustomobject]@{ SupportLevels = [object[]]@(Get-PimUplinkSupportLevels); SupportSessions = [object[]]$ssList }) -Depth 5 -Compress
                    if ($slProbe -match '"SupportLevels":\[' -and $slProbe -match '"SupportSessions":\[') {
                        $hb | Add-Member -NotePropertyName 'SupportLevels' -NotePropertyValue ([object[]]@(Get-PimUplinkSupportLevels)) -Force; $hbAdd += 'SupportLevels'
                        if ($scState -eq 'read') { $hb | Add-Member -NotePropertyName 'SupportSessions' -NotePropertyValue ([object[]]$ssList) -Force; $hbAdd += 'SupportSessions' }
                    } elseif ($scState -eq 'read') { $scState = 'not-read' }   # DQ review 1: the list was left out, so it was not read -- never 'read'
                    if ($null -ne $SupportConsent) {
                        $hb | Add-Member -NotePropertyName 'SupportSessionsState' -NotePropertyValue (New-PimUplinkSupportSessionsState -State $scState -Record $scRecHb -NowUtc $NowUtc) -Force; $hbAdd += 'SupportSessionsState'
                    }
                } catch { Write-Warning "[uplink] SupportLevels / SupportSessions could not be built: $($_.Exception.Message)" }
            }
            # UPLINK-ROUNDS-84 / framework 8.4: UplinkBacklog { pending; oldestUtc; checkedUtc } -- PURE from the run history,
            # the job watermarks and when the PREVIOUS cycle started (UplinkState.lastCycleStartUtc, else lastCycleUtc: the
            # same value, the cycle's -NowUtc). Its own switch (ON by default, PIM_UPLINK_UPLINKBACKLOG=0 = off); additive (a refusal naming it holds just it).
            if ($UplinkBacklog) {
                try {
                    $blPrev = $null
                    if ($state -and $state.PSObject.Properties['lastCycleStartUtc'] -and "$($state.lastCycleStartUtc)") { $blPrev = $state.lastCycleStartUtc }
                    elseif ($state -and $state.PSObject.Properties['lastCycleUtc'] -and "$($state.lastCycleUtc)") { $blPrev = $state.lastCycleUtc }
                    $backlogVal = Get-PimUplinkBacklog -Runs $blRuns -SinceUtc $floor -SinceByJob $marks -SinceByJobFull $marksFull -PreviousCycleUtc $blPrev -NowUtc $NowUtc
                    $hb | Add-Member -NotePropertyName 'UplinkBacklog' -NotePropertyValue $backlogVal -Force; $hbAdd += 'UplinkBacklog'
                } catch { $backlogVal = $null; try { $hb.PSObject.Properties.Remove('UplinkBacklog') } catch { }; Write-Warning "[uplink] UplinkBacklog could not be built: $($_.Exception.Message)" }
            }
            # ENGINE-STOPPED-NOTICE-1: from the update job only. ON by default since 3.1.119 (ENGINE-REPORT-ON-1; without it nobody is told of a stopped engine); a stored engine=off stays off
            if ($null -ne $EngineFact -and (Test-PimUplinkStateFieldOn -Value (Get-PimUplinkSwitchText -Name 'ENGINE'))) { $hb | Add-Member -NotePropertyName 'Engine' -NotePropertyValue ([pscustomobject]$EngineFact) -Force; $hbAdd += 'Engine' }
            # OPEN-13 / framework "Pipeline.longRun on the heartbeat": the run going now (+ the product's own judgement of its
            # length, REPORT ONLY: action is always 'none'), or the last run's outcome + when it ended. Additive (a refusal naming
            # it holds just it 24 h); an object with a state from Invardia's closed list, PROVEN in the text -- else left out.
            if ($null -ne $Pipeline) {
                try {
                    $hb | Add-Member -NotePropertyName 'Pipeline' -NotePropertyValue $Pipeline -Force
                    $plText = ''; try { $plText = "$($hb | ConvertTo-Json -Depth 6 -Compress)" } catch { $plText = '' }
                    # STALL-1: the stall lists must read as JSON arrays (the ActiveGuards lesson) -- else they alone are left out
                    if ($Pipeline.PSObject.Properties['stalledSteps'] -and -not $plText.Contains('"stalledSteps":[')) {
                        try { $Pipeline.PSObject.Properties.Remove('stalledSteps') } catch { }
                        Write-Warning '[uplink] Pipeline.stalledSteps could not be written as a JSON list -- the heartbeat goes without it.'
                        $plText = ''; try { $plText = "$($hb | ConvertTo-Json -Depth 6 -Compress)" } catch { $plText = '' }
                    }
                    if ($Pipeline.PSObject.Properties['runningSteps'] -and -not $plText.Contains('"runningSteps":[{')) {
                        try { $Pipeline.PSObject.Properties.Remove('runningSteps') } catch { }
                        Write-Warning '[uplink] Pipeline.runningSteps could not be written as a JSON list -- the heartbeat goes without it.'
                        $plText = ''; try { $plText = "$($hb | ConvertTo-Json -Depth 6 -Compress)" } catch { $plText = '' }
                    }
                    $plState = "$(if ($Pipeline.PSObject.Properties['state']) { $Pipeline.state })"
                    if ($plText.Contains('"Pipeline":{') -and $plState -in @('running', 'idle', 'failed', 'succeeded', 'stopped')) { $hbAdd += 'Pipeline' }
                    else { $hb.PSObject.Properties.Remove('Pipeline'); Write-Warning '[uplink] Pipeline could not be written as the agreed JSON -- the heartbeat goes without it.' }
                } catch { try { $hb.PSObject.Properties.Remove('Pipeline') } catch { } }
            }
            # TELEMETRY-SAME-1 (Invardia 2026-11-26, LIVE): LastRun + Published -- each PROVEN in the record's JSON text before it
            # leaves (an object; LastRun.steps an array), else that block alone is left out. Soft: unknown = no block.
            # LASTRUN-BY-VERSION-1: LastRunByVersion rides the same proof (a JSON array of objects); more than 5 items or a
            # repeated version drops the field alone (the rule), never the heartbeat.
            $lrbvList = @(@($LastRunByVersion) | Where-Object { $null -ne $_ })
            $lrbvOk = ($lrbvList.Count -ge 1 -and $lrbvList.Count -le (Get-PimUplinkLastRunByVersionMax))
            $lrbvSeen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
            foreach ($lrbvItem in $lrbvList) {
                $lrbvV = "$(if ($lrbvItem.PSObject.Properties['version']) { $lrbvItem.version })"
                if (-not $lrbvV -or -not $lrbvSeen.Add($lrbvV) -or $lrbvItem.PSObject.Properties['steps']) { $lrbvOk = $false }
            }
            if ($null -ne $LastRunByVersion -and @($LastRunByVersion).Count -and -not $lrbvOk) { Write-Warning '[uplink] LastRunByVersion does not fit the agreed shape (1..5 items, one per version, no steps) -- the heartbeat goes without it.' }
            $coreBlocks = [ordered]@{ LastRun = $LastRun; LastRunByVersion = $null; Published = $null }
            if ($lrbvOk) { $coreBlocks['LastRunByVersion'] = [object[]]$lrbvList }
            if ($Published) { try { $coreBlocks['Published'] = & $Published } catch { $coreBlocks['Published'] = $null; Write-Warning "[uplink] Published could not be built: $($_.Exception.Message)" } }
            foreach ($cbName in @($coreBlocks.Keys)) {
                $cbVal = $coreBlocks[$cbName]
                if ($null -eq $cbVal) { continue }
                try {
                    $hb | Add-Member -NotePropertyName $cbName -NotePropertyValue $cbVal -Force
                    $cbText = ''; try { $cbText = "$($hb | ConvertTo-Json -Depth 6 -Compress)" } catch { $cbText = '' }
                    if ($cbText -and (Test-PimUplinkCoreBlockJson -Json $cbText -Name $cbName -Value $cbVal)) { $hbAdd += $cbName }
                    else { $hb.PSObject.Properties.Remove($cbName); Write-Warning "[uplink] $cbName could not be written as the agreed JSON -- the heartbeat goes without it." }
                } catch { try { $hb.PSObject.Properties.Remove($cbName) } catch { } }
            }
        }
        # PIM 100.167 / framework 8.16: Capabilities + Licences -- identified only, the cause switch on, ONE probe per heartbeat.
        # Licences go as a JSON array, PROVEN in the text before it leaves (the ActiveGuards lesson): not an array = left out.
        $hbCause = @()
        if ($hb -and $isId -and $causeState.on -and $CauseDetail) {
            # a name of its own: the probe is a plain scriptblock read through dynamic scope -- a local '$skus' here would
            # shadow a caller's '$skus' inside it (the test's stub returned $null that way)
            $tenantSkuList = $null
            if ($LicenceProbe) { try { $tenantSkuList = @(& $LicenceProbe) } catch { $tenantSkuList = $null } }
            try {
                $tc = Get-PimUplinkTenantCapabilities -Skus $tenantSkuList -HybridAd $HybridAd
                if (@($tc.capabilities.Keys).Count) { $hb | Add-Member -NotePropertyName 'Capabilities' -NotePropertyValue ([pscustomobject]$tc.capabilities) -Force; $hbCause += 'Capabilities' }
                if (@($tc.licences).Count) {
                    $hb | Add-Member -NotePropertyName 'Licences' -NotePropertyValue ([object[]]@($tc.licences)) -Force
                    $lt = ''; try { $lt = "$($hb | ConvertTo-Json -Depth 6 -Compress)" } catch { $lt = '' }
                    if ($lt.Contains('"Licences":[')) { $hbCause += 'Licences' } else { $hb.PSObject.Properties.Remove('Licences') }
                }
            } catch { Write-Warning "[uplink] Capabilities / Licences could not be built: $($_.Exception.Message)" }
        }
        # PIM 100.158 CR3: wave / releaseMode -- identified only, the switch on, only the keys that are known (a key with $null
        # = recorded and none, sent as JSON null); lower-case names, as SI sends them.
        $hbRc = @()
        if ($hb -and $isId -and $rcState.on -and $null -ne $ReleaseControlFields) {
            foreach ($rk in @('wave', 'releaseMode')) {
                if ($ReleaseControlFields.Contains($rk)) { $hb | Add-Member -NotePropertyName $rk -NotePropertyValue $ReleaseControlFields[$rk] -Force; $hbRc += $rk }
            }
        }
        $r = & $postRc $hb $hbAdd @{} $hbCause $hbRc
        if ("$($r.Status)" -eq 'ok') { $sent++; $hbSent = $true; if (-not $KeepHeartbeatClock) { $lastHb = $NowUtc.ToString('o') }; if ("$Version".Trim()) { $hbVerOut = "$Version".Trim() } } else { $failed++; $stopped = $true; $why += "heartbeat: $($r.Reason)" }
        # FULL-RUN-REPORT-1: read from the record AS IT LANDED (a refused LastRun was taken off it, so it is not accepted)
        if ("$($r.Status)" -eq 'ok' -and $hb) { Add-PimUplinkFullRunAccepted -GetSetting $GetSetting -SetSetting $SetSetting -LastRun (Get-PimUplinkField $hb 'LastRun') -NowUtc $NowUtc }
        # POSTUPDATE-HB-PARTIAL-1: a landed FULL identified heartbeat records the edition it sent (a partial one never does)
        if ("$($r.Status)" -eq 'ok' -and $isId -and -not $PartialFacts) { $fullEdOut = @{ edition = "$($edRes.edition)"; licenceState = "$($edRes.licenceState)" } }
        if ("$($r.Status)" -eq 'ok' -and $agOnHb) {
            foreach ($a in $activeNow) { if (-not $reported.ContainsKey("$($a.id)")) { $reported["$($a.id)"] = @{ sinceUtc = $NowUtc.ToString('o'); hold = $false } } }
        }
        # §100.39: Invardia re-issued the installed licence -> keep its successor's id for the licence-request job. Only a
        # well-formed id is kept; a missing / malformed answer changes nothing; nothing here can fail the cycle.
        if ("$($r.Status)" -eq 'ok') {
            try {
                $sup = ''; if ($r -is [System.Collections.IDictionary]) { if ($r.Contains('Body')) { $sup = Get-PimUplinkSupersededBy -Body $r['Body'] } }
                           elseif ($r.PSObject.Properties['Body']) { $sup = Get-PimUplinkSupersededBy -Body $r.Body }
                if ($sup) {
                    $prevSup = ''; try { $pv = & $GetSetting 'LicenceSupersededBy'; if ($pv -is [string]) { $prevSup = $pv.Trim() } } catch { }
                    if ($prevSup -ne $sup) { & $SetSetting 'LicenceSupersededBy' $sup }
                    $supNote = "; Invardia re-issued the licence (superseded by $sup) -- the licence request asks for it"
                }
            } catch { $supNote = "" }
            # PIM 100.167 (lane G): Invardia's id of this environment, when its answer carries one -> pim.Settings
            # 'InvardiaEnvironmentId' (the customer alert mail links the environment's portal page with it). Written only
            # when it changes; a missing / malformed answer changes nothing.
            try {
                $envBody = $null; if ($r -is [System.Collections.IDictionary]) { if ($r.Contains('Body')) { $envBody = $r['Body'] } } elseif ($r.PSObject.Properties['Body']) { $envBody = $r.Body }
                $envId = Get-PimUplinkEnvironmentId -Body $envBody
                if ($envId) {
                    $prevEnv = ''; try { $pe = & $GetSetting 'InvardiaEnvironmentId'; if ($pe -is [string]) { $prevEnv = $pe.Trim().ToLowerInvariant() } } catch { }
                    if ($prevEnv -ne $envId) { & $SetSetting 'InvardiaEnvironmentId' $envId }
                }
            } catch { }
            # PIM 100.70 / framework 8.14: Invardia's environment NAME (display only), read once per landed identified
            # heartbeat with the install key; a failure keeps the last good value and never fails the cycle.
            if ($isId -and $EnvironmentName -and $EnvironmentTransport) {
                try { $envNameRead = Update-PimInvardiaEnvironmentCache -GetSetting $GetSetting -SetSetting $SetSetting -Key $InstallKey -Endpoint $sender.Endpoint -Transport $EnvironmentTransport -Enabled $true -NowUtc $NowUtc } catch { $envNameRead = $null }
                if ($envNameRead) { Write-Host "  [uplink] $($envNameRead.line)" -ForegroundColor DarkGray }
            }
        }
    }
    # PIM 100.10 (framework 8.7): the SETUP report -- identified only (anonymous Community sends nothing of this), its own
    # switch, once a day and on every change of state. Its state (UplinkSetupState) moves only when the report landed.
    $setupSent = $false
    if (-not $stopped -and $SetupEnabled -and $sender.Mode -eq 'identified' -and $null -ne $SetupFacts -and (Get-Command New-PimSetupReport -ErrorAction SilentlyContinue)) {
        $sst = $null; try { $sst = & $GetSetting 'UplinkSetupState' } catch { $sst = $null }
        if ($sst -is [string]) { try { $sst = $sst | ConvertFrom-Json } catch { $sst = $null } }
        $prevSince = $null; if ($sst -and $sst.PSObject.Properties['since']) { $prevSince = $sst.since }
        $edition = "$($edRes.edition)"   # POSTUPDATE-HB-PARTIAL-1: the heartbeat's edition (a partial cycle never weaker)
        $rep = New-PimSetupReport -Facts $SetupFacts -Product $script:PimUplinkProduct -Version $Version -Ring $Ring -Edition $edition -Extended:$SetupExtended -PreviousSince $prevSince -NowUtc $NowUtc
        if (Get-PimSetupReportDue -State $sst -Fingerprint $rep.fingerprint -NowUtc $NowUtc) {
            # ENDPOINTS (v14): the setup report names the install's URLs and its resource group too. Additive: a refusal sends it once
            # more without them, held 24 h; the list is PROVEN as a JSON array first. Not part of the fingerprint: the hourly heartbeat
            # carries a change. HB-TRUTH-1 (review 3.1.99): the resource group only while PIM_UPLINK_RESOURCEGROUP is on (opt-in, off
            # by default, until Invardia says the field is live).
            $srAdd = @()
            if ($addState.on) {
                if ($eps.Count) {
                    $rep.record | Add-Member -NotePropertyName 'Endpoints' -NotePropertyValue ([object[]]$eps) -Force
                    $srT = ''; try { $srT = "$($rep.record | ConvertTo-Json -Depth 6 -Compress)" } catch { $srT = '' }
                    if ($srT.Contains('"Endpoints":[{')) { $srAdd += 'Endpoints' } else { $rep.record.PSObject.Properties.Remove('Endpoints') }
                }
                $srRg = ConvertTo-PimUplinkResourceGroup $ResourceGroup
                if ($srRg -and (Test-PimUplinkOptInOn -Name 'RESOURCEGROUP')) { $rep.record | Add-Member -NotePropertyName 'ResourceGroup' -NotePropertyValue $srRg -Force; $srAdd += 'ResourceGroup' }
            }
            $r = & $postAdd $rep.record $srAdd @{}
            if ("$($r.Status)" -eq 'ok') {
                $sent++; $setupSent = $true
                & $SetSetting 'UplinkSetupState' ([pscustomobject][ordered]@{ lastSentUtc = $NowUtc.ToString('o'); fingerprint = $rep.fingerprint; extended = [bool]$SetupExtended; since = [pscustomobject]$rep.since })
            } else { $failed++; $stopped = $true; $why += "setup: $($r.Reason)" }
        }
    }
    # HEALTH-KIND-1 (framework 12.11d): PIM's data health verdict, once a daily cycle (the state can only change in one), as its own
    # record. Its state (pim.Settings DataHealthState) moves only when the record landed. A CONTENT refusal holds it a day and never
    # stops the cycle; a transport failure stops it like any record. Nothing checkable = nothing sent, never "Healthy".
    if (-not $stopped -and $isId -and $DataHealth -and (Get-Command Update-PimDataHealthState -ErrorAction SilentlyContinue)) {
        $dhName = Get-PimDataHealthStateName; $dhOld = $null; $dhRead = $true
        try { $dhOld = ConvertFrom-PimUplinkStoredValue (& $GetSetting $dhName) } catch { $dhRead = $false }
        if ($dhRead -and (Test-PimDataHealthDue -State $dhOld -NowUtc $NowUtc)) {
            $dhRec = $null; $dhNext = $null
            try {
                $dhFacts = @(& $DataHealth) | Where-Object { $_ -is [hashtable] } | Select-Object -First 1
                if ($dhFacts) { $dhNext = Update-PimDataHealthState -State $dhOld -Facts $dhFacts -NowUtc $NowUtc }
                if ($dhNext) { $dhRec = New-PimDataHealthRecord -Next $dhNext -Facts $dhFacts -Product $script:PimUplinkProduct -Version $Version -TenantId $TenantId -StartedUtc $NowUtc -NowUtc $NowUtc -Names (Test-PimDataHealthNamesOn -Value (Get-PimUplinkSwitchText -Name 'HEALTHNAMES')) }
            } catch { $dhRec = $null; Write-Warning "[uplink] the data health record could not be built: $($_.Exception.Message)" }
            if ($dhRec) {
                $r = & $post $dhRec
                $dhSave = [ordered]@{ state = "$($dhNext.state)"; sinceUtc = $dhNext.sinceUtc.ToString('o'); consecutive = [int]$dhNext.consecutive; cycleUtc = $NowUtc.ToString('o'); refusedUtc = '' }
                if ("$($r.Status)" -eq 'ok') { $sent++; try { & $SetSetting $dhName ([pscustomobject]$dhSave) } catch { $why += "data health state not saved: $($_.Exception.Message)" } }
                elseif (Test-PimUplinkValidationRefusal "$($r.Reason)") {
                    $dhHeld = [ordered]@{}; foreach ($dhK in 'state', 'sinceUtc', 'consecutive', 'cycleUtc') { $dhHeld[$dhK] = Get-PimUplinkField $dhOld $dhK }; $dhHeld['refusedUtc'] = $NowUtc.ToString('o')
                    try { & $SetSetting $dhName ([pscustomobject]$dhHeld) } catch { }
                    Write-Warning "[uplink] Invardia refused the data health record ($($r.Reason)) -- tried again in a day"
                }
                else { $failed++; $stopped = $true; $why += "health: $($r.Reason)" }
            }
        }
    }
    # PIM 100.103 (b): the updater's own run ("nothing to do" included) is one more run -- job 'pim-update', additive.
    $planRuns = @($Runs)
    if ($addState.on -and $null -ne $UpdateRun) { $planRuns = @($planRuns) + @($UpdateRun) }
    $plan = Get-PimUplinkRunPlan -Runs $planRuns -SinceUtc $floor -SinceByJob $marks -NotBeforeUtc $NowUtc.AddHours(-24) -SinceByJobFull $marksFull
    $left = 0
    foreach ($p in @($plan.reports)) {
        # STOP at the first failure (a 429 says "wait") and when the last round is full: the rest keep their watermark.
        # UPLINK-ROUNDS-84: a full round that is not the last waits and opens the next ($roomNext).
        if ($stopped -or -not (& $roomNext)) { $left++; continue }
        # PIM 100.143: a class the plan already knows (RUN-NO-RESULT) wins; otherwise a failure's text is classified.
        $cls = if ($p.ContainsKey('errorClass') -and "$($p.errorClass)") { "$($p.errorClass)" } elseif ($p.outcome -eq 'failed') { Get-PimUplinkErrorClass -Text $p.errorText } else { '' }
        $clsCause = if ($p.ContainsKey('causeClass') -and "$($p.causeClass)") { "$($p.causeClass)" } else { $cls }   # THROTTLE-TRUE-WORDS-1
        # R6-09: the run's ErrorText carries no UPN / person name (the class above is read from the raw text)
        $rec = New-AitUplinkReport -Kind run @common -Job $p.job -Outcome $p.outcome -DurationMs $p.durationMs -ErrorClass $cls -ErrorText (ConvertTo-PimUplinkPersonRedacted -Text "$($p.errorText)") `
                 -Counts @{ runs = $p.runCount } -FailedStep $(if ($p.ContainsKey('failedStep')) { "$($p.failedStep)" } else { '' })
        # RUN-MONITOR-STALE-1: the run's own end on EVERY run record, whatever the additive switch or its hold says
        $rec = Add-PimUplinkEndedUtc -Record $rec -EndedUtc $(if ($p.ContainsKey('endedUtc')) { $p.endedUtc })
        # MAILS-TRUE-1 "the repeat": the run's own id (Invardia takes RunId on an identified Kind 'run' leniently: another shape is
        # ignored, never refused) -- identified only, like every other field that names a run
        if ($rec -and $sender.Mode -eq 'identified' -and $p.ContainsKey('runId') -and "$($p.runId)" -match '^[A-Za-z0-9._:-]{1,80}$') { $rec | Add-Member -NotePropertyName 'RunId' -NotePropertyValue "$($p.runId)" -Force }
        # 2.4.646 (Invardia StepsOk, accepted since 2026-10-16, lenient): the providers that ran clean -- identified only (an
        # anonymous record has none; Invardia ignores it there), at most 50, the step id shape.
        if ($rec -and $sender.Mode -eq 'identified' -and $p.ContainsKey('stepsOk')) {
            $sokIds = @(@($p.stepsOk) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ -match '^[a-z0-9][a-z0-9.-]{0,59}$' } | Select-Object -Unique | Select-Object -First 50)
            if ($sokIds.Count) { $rec | Add-Member -NotePropertyName 'StepsOk' -NotePropertyValue @($sokIds) -Force }
        }
        # 100.34: fixKind beside the class -- added HERE, not in the framework client (sync/_AitUplink.ps1 must stay
        # byte-identical), and only behind PIM_UPLINK_FIXKIND until Invardia's schema has the field.
        # §100.45: only a FAILED report carries FixKind -- a throttled warning is not a defect to fix, so it never opens one.
        if ($rec -and $cls -and $FixKind -and $p.outcome -eq 'failed') { $rec | Add-Member -NotePropertyName 'FixKind' -NotePropertyValue (Get-PimUplinkFixKind -ErrorClass $cls) -Force }
        # Lane repfix (additive): Outcome ok | warning | held | failed + ActionBy by Get-PimUplinkOutcomeAction (100.99 /
        # 100.111), what a held / warning run said (ErrorText, identified), UpdateAction on the updater's run, and the
        # customer-ready Solution of the class (100.115, identified: it names the item). -legacy = the record as it was.
        $addNames = @(); $addLegacy = @{}
        # RUN-REPORT-CATALOGUE-CODE-1 (3.1.93): every failed / warning run report carries Code = a catalogue code (Invardia's
        # run monitor reads detail.Code first): the run's own class, else the fallback of its job kind -- never none. Additive:
        # a refusal of it sends the record once more without it (the $postAdd cascade); the additive switch / hold applies.
        # identified only: an anonymous record carries no Detail (the cause ids only -- Test-PimErrorCodes E8)
        if ($rec -and $addState.on -and $sender.Mode -eq 'identified') {
            $rcCode = ''
            try { $rcCode = Get-PimUplinkRunReportCode -Outcome "$($p.outcome)" -ErrorClass $clsCause -Job "$($p.job)" -Kind "$($p.kind)" -Text "$($p.errorText)" -NoteText "$($p.noteText)" } catch { $rcCode = '' }
            if ($rcCode -match '^pim-[a-z]+-[0-9]{4}$') { $rec | Add-Member -NotePropertyName 'Detail' -NotePropertyValue ([ordered]@{ Code = $rcCode }) -Force; $addNames += 'Detail' }   # Invardia 2026-12-14: Detail.Code
        }
        if ($rec -and $addState.on) {
            try {
                # a removal that did not happen keeps the run failed: the currently-failing REMOVE items of the run's classes
                $notRemoved = 0
                if ("$($p.outcome)" -eq 'failed') {
                    $runCodes = @(Get-PimUplinkFailureCodes -Text "$($p.errorText)")
                    $notRemoved = @(@($EngineFailures) | Where-Object { $null -ne $_ -and "$($_.op)".Trim() -match '^(?i)remove' -and ($runCodes -contains "$($_.code)".Trim().ToUpperInvariant()) }).Count
                }
                $oa = Get-PimUplinkOutcomeAction -LegacyOutcome "$($p.outcome)" -Kind "$($p.kind)" -Text "$($p.errorText)" -ErrorClass $cls -WarningKind "$($p.warningKind)" -NotRemoved $notRemoved
                if ("$($oa.outcome)" -ne "$($rec.Outcome)") {
                    $addLegacy['Outcome'] = "$($rec.Outcome)"
                    $rec | Add-Member -NotePropertyName 'Outcome' -NotePropertyValue "$($oa.outcome)" -Force; $addNames += 'Outcome'
                }
                $rec | Add-Member -NotePropertyName 'ActionBy' -NotePropertyValue "$($oa.actionBy)" -Force; $addNames += 'ActionBy'
                if ("$($p.updateAction)" -in @('none', 'built', 'rolled', 'schema', 'failed')) { $rec | Add-Member -NotePropertyName 'UpdateAction' -NotePropertyValue "$($p.updateAction)" -Force; $addNames += 'UpdateAction' }
                $solCode = "$cls".Trim().ToUpperInvariant()
                if (-not $solCode -and "$($p.kind)" -eq 'held') {
                    # a policy change set held for approval names its provider, not a class: the class of that hold
                    if ("$($p.noteText)" -match 'GroupsPolicies') { $solCode = 'GROUP-POLICY-MASS-HOLD' } elseif ("$($p.noteText)" -match 'EntraRolePolicies') { $solCode = 'ENTRA-POLICY-MASS-HOLD' } elseif ("$($p.noteText)" -match 'AzResPolicies') { $solCode = 'AZ-POLICY-MASS-HOLD' }
                    if ($solCode) { $rec | Add-Member -NotePropertyName 'ErrorClass' -NotePropertyValue $solCode.ToLowerInvariant() -Force; $addNames += 'ErrorClass' }
                }
                if ($isId) {
                    # BUILD-TRANSIENT-1 / Invardia TRANSIENT-RETRY-1 (identified Kind 'run' only): the updater's own statement that
                    # this failure is a passing infra fault it retries -- Invardia holds the alert while transient, willRetry is
                    # not false and attempt < 3. Additive: a refusal of it strips it like every other additive field.
                    # TRANSIENT-RETRY-1 (3.1.103): a retried try goes as Outcome warning WITH its Retry; only the last try is failed
                    if ("$($p.outcome)" -in @('failed', 'warning') -and $p.ContainsKey('retry') -and $null -ne $p.retry) {
                        $rec | Add-Member -NotePropertyName 'Retry' -NotePropertyValue $p.retry -Force; $addNames += 'Retry'
                    }
                    if (-not $rec.PSObject.Properties['ErrorText'] -and "$($p.noteText)".Trim()) {
                        $nt = & $redact "$($p.noteText)" 8000
                        if ($nt) { $rec | Add-Member -NotePropertyName 'ErrorText' -NotePropertyValue $nt -Force; $addNames += 'ErrorText' }
                    }
                    if ($solCode -and (Get-Command Get-PimFailureSolution -ErrorAction SilentlyContinue)) {
                        $labels = @(@($EngineFailures) | Where-Object { $null -ne $_ -and "$($_.code)".Trim().ToUpperInvariant() -eq $solCode } |
                                    ForEach-Object { if ("$($_.label)".Trim()) { "$($_.label)".Trim() } else { "$($_.key)".Trim() } } | Where-Object { $_ })
                        # R6-09: a label that names a person (a UPN, a user's name) goes as [user]; group / role labels stay
                        $sol = Get-PimFailureSolution -Code $solCode -Items @($labels | ForEach-Object { ConvertTo-PimUplinkPersonRedacted -Text "$_" })
                        if ($sol) { $st0 = & $redact "$($sol.text)" 2000; if ($st0) { $rec | Add-Member -NotePropertyName 'Solution' -NotePropertyValue $st0 -Force; $addNames += 'Solution' } }
                    }
                }
            } catch { Write-Warning "[uplink] the additive fields of $($p.job) could not be built: $($_.Exception.Message)" }
        }
        # PIM 100.167 / framework 8.16: Reports[] -- every cause the run names, with its stable code (the cause switch on).
        $runCause = @()
        if ($rec -and $causeState.on) {
            try {
                $ci = @(New-PimUplinkCauseReports -Plan $p -ErrorClass $clsCause -EngineFailures $EngineFailures -Identified ($isId -and $CauseDetail) -Redact $redact)
                if ($ci.Count) {
                    $rec | Add-Member -NotePropertyName 'Reports' -NotePropertyValue ([object[]]$ci) -Force
                    $rt = ''; try { $rt = "$($rec | ConvertTo-Json -Depth 6 -Compress)" } catch { $rt = '' }
                    if ($rt.Contains('"Reports":[{')) { $runCause += 'Reports' }
                    else { $rec.PSObject.Properties.Remove('Reports'); Write-Warning "[uplink] Reports of $($p.job) could not be written as a JSON array -- the record goes without it." }
                }
            } catch { Write-Warning "[uplink] the causes of $($p.job) could not be built: $($_.Exception.Message)" }
        }
        $r = & $postCause $rec $addNames $addLegacy $runCause
        if ("$($r.Status)" -eq 'ok') { $sent++; $mk = ConvertTo-PimUplinkMarkText $p.finishedUtc; $marks[$p.job] = $(if ($mk) { $mk } else { $p.finishedUtc }); $mkf = ConvertTo-PimUplinkFullMarkText $p.finishedUtc; if ($mkf) { $marksFull[$p.job] = $mkf } }
        else { $failed++; $stopped = $true; $left++; $why += "$($p.job): $($r.Reason)" }
    }
    # STALL-1 (Invardia decision 2026-11-10): ONE run report per stall (registered by the tick's check, PIM-JobLanes.ps1
    # Register-PimStallRunReport) -- Outcome warning, ErrorClass run-stalled, FailedStep the step; Invardia's run monitor
    # opens the ticket from it and resolves it on the next OK run of the same job + step. IDENTIFIED only (an anonymous
    # record opens no ticket and carries no text). Same budget and stop-at-first-failure as the runs; sent = marked.
    $stallSent = 0
    if (-not $stopped -and $sender.Mode -eq 'identified' -and (Get-Command Select-PimStallReportsDue -ErrorAction SilentlyContinue)) {
        $sdue = @(); try { $sdue = @(Select-PimStallReportsDue -State (& $GetSetting 'UplinkStallReports') -NowUtc $NowUtc) } catch { $sdue = @() }
        $sIds = @()
        foreach ($se in $sdue) {
            if ($stopped -or -not (& $roomNext)) { $left++; continue }
            $srec = $null; try { $srec = New-PimStallRunReportRecord -Entry $se -Common $common } catch { $srec = $null }
            if (-not $srec) { continue }
            $srec = Add-PimUplinkEndedUtc -Record $srec -EndedUtc (Get-PimStallReportEndedUtc -Entry $se -NowUtc $NowUtc)   # RUN-MONITOR-STALE-1
            # RUN-REPORT-CATALOGUE-CODE-1: Code is an additive field -- a refusal of it sends the record once more without it;
            # with the additive fields off / held the record goes as before (no Code)
            if ($srec.PSObject.Properties['Detail'] -and (-not $addState.on -or $sender.Mode -ne 'identified')) { $srec.PSObject.Properties.Remove('Detail') }   # anonymous: no Detail (E8)
            # UPLINK-CAUSES: a STALLED run's record names its cause in Reports[] (code + cause class), as every other report does. Only the
            # two stall triggers and the updater's access-table finding (Test-PimStallReportNamesCause): its other findings on this channel
            # are no run. The cause switch and its own hold apply.
            $sCause = @()
            if ($causeState.on -and (Test-PimStallReportNamesCause -Entry $se)) {
                try {
                    $sci = @(New-PimUplinkCauseReports -Plan @{ job = "$($srec.Job)"; outcome = 'warning'; kind = 'warning'; errorText = "$($srec.ErrorText)" } -ErrorClass "$($srec.ErrorClass)" -Identified ($isId -and $CauseDetail) -Redact $redact)
                    if ($sci.Count) {
                        $srec | Add-Member -NotePropertyName 'Reports' -NotePropertyValue ([object[]]$sci) -Force
                        $srt = ''; try { $srt = "$($srec | ConvertTo-Json -Depth 6 -Compress)" } catch { $srt = '' }
                        if ($srt.Contains('"Reports":[{')) { $sCause += 'Reports' } else { $srec.PSObject.Properties.Remove('Reports') }
                    }
                } catch { Write-Warning "[uplink] the cause of the stall report $($srec.Job) could not be built: $($_.Exception.Message)" }
            }
            $r = & $postCause $srec @(if ($srec.PSObject.Properties['Detail']) { 'Detail' }) @{} $sCause
            if ("$($r.Status)" -eq 'ok') { $sent++; $stallSent++; $sIds += "$($se.id)" }
            else { $failed++; $stopped = $true; $left++; $why += "stall report $($se.job): $($r.Reason)" }
        }
        if ($sIds.Count) { $mk = Save-PimStallReportMarks -GetSetting $GetSetting -SetSetting $SetSetting -Ids $sIds -SentUtc $NowUtc; if ($mk) { $why += $mk } }
    }
    # GUARD-1 (framework, 2026-10-04): every guard whose last trip is newer than its last send goes as a Kind 'guard' record
    # (PIM-Guard.ps1). Invardia opens / updates the support ticket from it. Same budget and stop-at-first-failure as the runs.
    $guardsSent = 0
    $dueIds = @{}   # PIM 100.102: guards whose newest trip is not sent yet -- never reported 'cleared' in the same cycle
    if (Get-Command Select-PimGuardTelemetryDue -ErrorAction SilentlyContinue) {
        $gs = $null; try { $gs = & $GetSetting 'GuardTrips' } catch { $gs = $null }
        if ($gs -is [string]) { try { $gs = $gs | ConvertFrom-Json } catch { $gs = $null } }
        $dueList = @(); try { $dueList = @(Select-PimGuardTelemetryDue -State $gs) } catch { $dueList = @() }
        foreach ($e in $dueList) { $did = Get-PimUplinkGuardId (Get-PimUplinkField $e 'guardId'); if ($did) { $dueIds[$did] = $true } }
        if (-not $stopped) {
            foreach ($e in $dueList) {
                if ($stopped -or -not (& $roomNext)) { $left++; continue }
                $rec = New-PimGuardUplinkRecord -Entry $e -Mode $sender.Mode -Product $script:PimUplinkProduct -Version $Version -Ring $Ring -InstallId $iid -TenantId $TenantId -ManagerUrl $mgrBase
                if (-not $rec) { continue }
                # a wait that was reported as held ended, and the next one of the same job began before that could be said: first the end
                $cfId = "$($rec.GuardId)"
                if ("$(Get-PimUplinkField $e 'clearFirst')" -eq 'True' -and $reportedAtStart.ContainsKey($cfId)) {
                    $cfRec = New-PimUplinkGuardClearedRecord -GuardId $cfId -Mode $sender.Mode -Product $script:PimUplinkProduct -Version $Version -Ring $Ring -InstallId $iid -TenantId $TenantId `
                                -Job "$(Get-PimUplinkField $e 'job')" -NowUtc $NowUtc
                    $cfNames = @()
                    if ($addState.on) {
                        $cfRec | Add-Member -NotePropertyName 'Outcome' -NotePropertyValue 'ok' -Force
                        $cfRec | Add-Member -NotePropertyName 'ActionBy' -NotePropertyValue 'none' -Force
                        $cfNames = @('Outcome', 'ActionBy')
                    }
                    $r = & $postAdd $cfRec $cfNames @{}
                    if ("$($r.Status)" -ne 'ok') { $failed++; $stopped = $true; $left++; $why += "guard $cfId cleared: $($r.Reason)"; continue }
                    $sent++; $clearedSent++; $reported.Remove($cfId)
                    if (-not (& $roomNext)) { $left++; continue }
                }
                # Lane repfix (additive): Outcome + ActionBy on the guard record (Get-PimUplinkGuardOutcomeAction); the
                # existing GuardOutcome / Severity are unchanged beside them.
                $gNames = @()
                if ($addState.on) {
                    $ga = Get-PimUplinkGuardOutcomeAction -GuardOutcome "$($rec.GuardOutcome)" -ActionText "$(Get-PimUplinkField $e 'actionText')"
                    $rec | Add-Member -NotePropertyName 'Outcome' -NotePropertyValue "$($ga.outcome)" -Force
                    $rec | Add-Member -NotePropertyName 'ActionBy' -NotePropertyValue "$($ga.actionBy)" -Force
                    $gNames = @('Outcome', 'ActionBy')
                }
                $r = & $postAdd $rec $gNames @{}
                if ("$($r.Status)" -eq 'ok') {
                    $sent++; $guardsSent++; $e | Add-Member -NotePropertyName lastSentUtc -NotePropertyValue $NowUtc.ToString('o') -Force
                    if ("$(Get-PimUplinkField $e 'clearFirst')" -eq 'True') { $e | Add-Member -NotePropertyName clearFirst -NotePropertyValue $false -Force }
                    # reported as tripped: it gets its 'cleared' record on a later cycle, once it is no longer held
                    if (-not $reported.ContainsKey("$($rec.GuardId)")) { $reported["$($rec.GuardId)"] = @{ sinceUtc = $NowUtc.ToString('o'); hold = $false } }
                }
                else { $failed++; $stopped = $true; $left++; $why += "guard $($e.guardId): $($r.Reason)" }
            }
            if ($guardsSent) {
                # the marks go on the record as it is NOW: what another run wrote while these were being sent is kept
                try {
                    $gsNow = & $GetSetting 'GuardTrips'; if ($gsNow -is [string]) { $gsNow = $gsNow | ConvertFrom-Json }
                    if ($null -ne $gsNow -and $gsNow -isnot [System.Collections.IDictionary]) {
                        foreach ($se in $dueList) {
                            if ("$($se.lastSentUtc)" -ne $NowUtc.ToString('o')) { continue }
                            $np = $gsNow.PSObject.Properties["$($se.guardId)"]
                            if ($np -and $null -ne $np.Value) {
                                $np.Value | Add-Member -NotePropertyName lastSentUtc -NotePropertyValue $NowUtc.ToString('o') -Force
                                if ("$(Get-PimUplinkField $np.Value 'clearFirst')" -eq 'True' -and "$(Get-PimUplinkField $np.Value 'recordUtc')" -eq "$(Get-PimUplinkField $se 'recordUtc')") { $np.Value | Add-Member -NotePropertyName clearFirst -NotePropertyValue $false -Force }
                            }
                        }
                        $gs = $gsNow
                    }
                } catch { Write-Verbose "[uplink] the guards' record was not read again: $($_.Exception.Message)" }
            }
            if ($guardsSent) { try { & $SetSetting 'GuardTrips' $gs } catch { $why += "guard send marks not saved: $($_.Exception.Message)" } }
        }
    }
    # PIM 100.102: ONE 'cleared' record per guard that was reported (tripped / active) and is not held any more. Only when
    # the state was read. Same budget and stop-at-first-failure as above; a record that did not land keeps its id for the
    # next cycle (never lost), a record that landed drops it (never sent twice). A run that still waits is in $activeIds.
    if ($guardsKnown) {
        foreach ($hid in @($holdIds.Keys)) { if ($reported.ContainsKey("$hid")) { $reported["$hid"].hold = $true } }
        foreach ($cid in @($reported.Keys | Sort-Object)) {
            if ($activeIds.ContainsKey("$cid") -or $dueIds.ContainsKey("$cid")) { continue }
            if ($stopped -or -not (& $roomNext)) { $left++; continue }
            $trip = $null; if ($tripBy.ContainsKey("$cid")) { $trip = $tripBy["$cid"] }
            $since = Get-PimUplinkField $trip 'lastSeenUtc'
            if (-not (ConvertTo-PimUplinkUtc $since)) { $since = $reported["$cid"].sinceUtc }
            $by = Get-PimUplinkGuardClearedBy -GuardId "$cid" -WasHold ([bool]$reported["$cid"].hold) -Releases $gState.releases -ReleasesKnown ($null -ne $gState.releases) -SinceUtc $since -NowUtc $NowUtc
            $rec = New-PimUplinkGuardClearedRecord -GuardId "$cid" -Mode $sender.Mode -Product $script:PimUplinkProduct -Version $Version -Ring $Ring -InstallId $iid -TenantId $TenantId `
                     -ClearedBy $by -Job "$(Get-PimUplinkField $trip 'job')" -NowUtc $NowUtc
            if (-not $rec) { $reported.Remove("$cid"); continue }
            $cNames = @()
            if ($addState.on) {   # lane repfix: a guard that is clear again = ok, nobody has to act
                $rec | Add-Member -NotePropertyName 'Outcome' -NotePropertyValue 'ok' -Force
                $rec | Add-Member -NotePropertyName 'ActionBy' -NotePropertyValue 'none' -Force
                $cNames = @('Outcome', 'ActionBy')
            }
            $r = & $postAdd $rec $cNames @{}
            if ("$($r.Status)" -eq 'ok') { $sent++; $clearedSent++; $reported.Remove("$cid") }
            else { $failed++; $stopped = $true; $left++; $why += "guard $cid cleared: $($r.Reason)" }
        }
    }
    # OPEN-17 / framework 8.19 ALERT (identified installs only): every DUE security finding (PIM-UplinkAlert.ps1: break-glass used, drift found, new
    # uncovered roles / groups) goes as ONE Kind 'alert' record -- numbers only, never a name. AFTER the runs and guards, same
    # budget. A transport failure (429 / 5xx / no network) stops the cycle like any record; a CONTENT refusal (400 / 422 --
    # e.g. an Invardia that does not take PIM's alerts yet) holds the alerts 24 h and the rest of the cycle goes on.
    $alertsSent = 0; $alRefusedNow = $false; $alNote = ''
    $alPrev = $null; if ($state -and $state.PSObject.Properties['alertsRefusedUtc']) { $alPrev = $state.alertsRefusedUtc }
    $alHeld = Test-PimUplinkAdditiveHeld -RefusedUtc $alPrev -NowUtc $NowUtc
    $alOn = $false
    try {
        if ($null -ne $Alerts) { $alOn = [bool]$Alerts } elseif (Get-Command Test-PimUplinkAlertsOn -ErrorAction SilentlyContinue) { $alOn = [bool](Test-PimUplinkAlertsOn) }
        if ($alOn -and -not (Get-Command New-PimUplinkAlertRecord -ErrorAction SilentlyContinue)) { $alOn = $false }
    } catch { $alOn = $false }
    # IDENTIFIED ONLY (owner 2026-11-01; Invardia refuses Kind 'alert' from an anonymous sender): an anonymous install sends
    # no alert record at all -- no POST, no hold, no refusal.
    if ($sender.Mode -ne 'identified') { $alOn = $false }
    if ($alOn -and -not $alHeld -and -not $stopped) {
        $alDue = @()
        try { $alDue = @(Select-PimUplinkAlertsDue -State (& $GetSetting 'UplinkAlerts') -NowUtc $NowUtc) } catch { $alDue = @(); $alNote = "alerts not read: $($_.Exception.Message)" }
        $alSentIds = @()
        foreach ($ae in $alDue) {
            if ($stopped -or $alRefusedNow) { break }
            if (-not (& $roomNext)) { $left++; continue }
            $arec = $null
            try { $arec = New-PimUplinkAlertRecord -Entry $ae -Mode 'identified' -Product $script:PimUplinkProduct -Version $Version -Ring $Ring -TenantId $TenantId -ManagerUrl $mgrBase } catch { $arec = $null }
            if (-not $arec) { continue }
            $r = & $post $arec
            if ("$($r.Status)" -eq 'ok') { $sent++; $alertsSent++; $alSentIds += "$($arec.AlertId)" }
            elseif (Test-PimUplinkValidationRefusal "$($r.Reason)") {
                $alRefusedNow = $true
                $alNote = "Invardia refused the alert record $($arec.AlertId) ($($r.Reason)) -- alerts held 24 h"
                try { Write-Warning "[uplink] $alNote" } catch { }
            }
            else { $failed++; $stopped = $true; $left++; $why += "alert $($arec.AlertId): $($r.Reason)" }
        }
        if ($alSentIds.Count) { $mk = Save-PimUplinkAlertMarks -GetSetting $GetSetting -SetSetting $SetSetting -AlertIds $alSentIds -SentUtc $NowUtc; if ($mk) { $why += $mk } }
    }
    $msg = "$($sender.Mode): $sent sent$(if ($stallSent) { " ($stallSent stall report(s))" })$(if ($guardsSent) { " ($guardsSent guard record(s))" })$(if ($clearedSent) { " ($clearedSent guard(s) reported clear)" })$(if ($alertsSent) { " ($alertsSent alert record(s))" })$(if ($alRefusedNow -or $alNote) { "; $alNote" } elseif ($alOn -and $alHeld) { '; alert records held (Invardia refused them less than 24 h ago)' })$(if ($setupSent) { ' (setup report)' })$(if ($rounds.n -gt 1) { " in $($rounds.n) rounds" })$(if ($failed) { ", $failed failed -- $(@($why | Select-Object -First 3) -join '; ')" })$(if ($left) { ", $left left for the next cycle" })$supNote"
    # §33.0 BUG (2026-10-16): the refusal names its record (kind, job, HTTP status, Invardia's answer), and while a hold lasts
    # every cycle says so, whichever caller set it. A failure to build the text keeps the plain sentence.
    $refText = { param($st, $what) $t = ''; try { if ($null -ne $st.info) { $t = " ($(Format-PimUplinkRefusalLine -What $what -Info $st.info))" } } catch { $t = '' }; $t }
    # 2.4.644: the per-field additive hold -- which fields it holds now (this cycle's named ones + a hold still running); a
    # whole-group refusal (nothing named) wins and stores no list (= every additive field held, as before).
    $addFieldsOut = @()
    if (-not $addState.whole) {
        if ($addState.refusedNow) { $addFieldsOut = @(@($(if ($addPartial) { $addPrevFields })) + @($addState.fields) | Where-Object { "$_" } | Select-Object -Unique) }
        elseif ($addPartial) { $addFieldsOut = @($addPrevFields) }
    }
    if ($addState.refusedNow -and $addState.whole) { $msg += "; Invardia refused the new report fields -- sent in the old form, tried again in 24 h$(& $refText $addState 'new report fields')" }
    elseif ($addState.refusedNow) { $msg += "; Invardia refused $(@($addState.fields) -join ', ') -- sent without $(if (@($addState.fields).Count -eq 1) { 'it' } else { 'them' }) (the other new report fields still go), tried again in 24 h$(& $refText $addState (& $addWhat $addState.fields))" }
    if ($causeState.refusedNow) { $msg += "; Invardia refused the cause fields (Reports / Capabilities / Licences) -- sent without them, tried again in 24 h$(& $refText $causeState 'cause fields')" }
    if ($rcState.refusedNow) { $msg += "; Invardia refused the release-control fields (wave / releaseMode) -- sent without them, tried again in 24 h$(& $refText $rcState 'release-control fields')" }
    try {
        if (-not $addState.refusedNow -and $addHeld) { $msg += Format-PimUplinkHeldNote -What (& $addWhat $addPrevFields) -Prefix 'additiveRefused' -State $state -RefusedUtc $addPrev }
        if (-not $causeState.refusedNow -and $causeHeld) { $msg += Format-PimUplinkHeldNote -What 'cause fields (Reports / Capabilities / Licences)' -Prefix 'causesRefused' -State $state -RefusedUtc $causePrev }
        if (-not $rcState.refusedNow -and $rcHeld) { $msg += Format-PimUplinkHeldNote -What 'release-control fields (wave / releaseMode)' -Prefix 'releaseControlRefused' -State $state -RefusedUtc $rcPrev }
    } catch { }
    $newState = [ordered]@{ mode = $sender.Mode; lastHeartbeatUtc = $lastHb; runWatermarkUtc = $floor; jobMarks = [pscustomobject]$marks; jobMarksFull = [pscustomobject]$marksFull
                            consent = $consent; lastCycleUtc = $NowUtc.ToString('o'); lastResult = $msg
                            # UPLINK-ROUNDS-84: when this cycle STARTED (its -NowUtc) -- the next heartbeat's UplinkBacklog
                            # counts the runs that had finished before it and are still unsent
                            lastCycleStartUtc = $NowUtc.ToString('o')
                            # PIM 100.75: read by the end-of-install verify (Confirm-PimInstall 'telemetry')
                            lastFailed = $failed }
    # UPLINK-QUIET: cycles in a row with a report that was not delivered (Get-PimUplinkDeliveryWarning turns the job amber
    # only from the third). Kept beside lastFailed; a fully delivered cycle resets it.
    $newState['failedCycles'] = Get-PimUplinkFailedCycles -State $state -Failed $failed -Count $CountFailedCycle
    # UPLINK-SLOT-1 (c): the version of the last LANDED heartbeat, and of this cycle (so the scheduler makes the job due at
    # once only ONCE per version). Left out while there is none (the state stays as before).
    if ($hbVerOut) { $newState['lastHeartbeatVersion'] = $hbVerOut }
    # HEARTBEAT-V5-FIELDS-1 (a): when the telemetry switch last changed (carried; left out while unknown)
    if ($null -ne $telChanged) { $newState['telemetryChangedUtc'] = $telChanged.ToUniversalTime().ToString('o') }
    # POSTUPDATE-HB-PARTIAL-1: the edition + licence state of the last landed FULL identified heartbeat (carried otherwise;
    # left out while there is none -- a partial heartbeat then sends its own verdict, never an invented one)
    $lfEd = if ($fullEdOut) { $fullEdOut.edition } else { Get-PimUplinkStateValue -State $state -Name 'lastFullEdition' }
    $lfLs = if ($fullEdOut) { $fullEdOut.licenceState } else { Get-PimUplinkStateValue -State $state -Name 'lastFullLicenceState' }
    if ($lfEd) { $newState['lastFullEdition'] = $lfEd; if ($lfLs) { $newState['lastFullLicenceState'] = $lfLs } }
    $cycVer = "$Version".Trim(); if (-not $cycVer) { $cycVer = Get-PimUplinkStateValue -State $state -Name 'lastCycleVersion' }
    if ($cycVer) { $newState['lastCycleVersion'] = $cycVer }
    # PIM 100.102: the reported set. Left out while it was never started AND the state could not be read (so the first
    # readable cycle still starts it from the sent trip records).
    if ($hadReported -or $guardsKnown) {
        $repOut = [ordered]@{}
        foreach ($rid0 in @($reported.Keys | Sort-Object)) { $repOut["$rid0"] = [pscustomobject][ordered]@{ sinceUtc = "$($reported["$rid0"].sinceUtc)"; hold = [bool]$reported["$rid0"].hold } }
        $newState['guardsReported'] = [pscustomobject]$repOut
    }
    # Lane repfix: when Invardia refused the additive fields (kept for 24 h, then they are tried again).
    if ($addState.refusedNow) { $newState['additiveRefusedUtc'] = $NowUtc.ToString('o') }
    elseif ($addHeld) { $apu = ConvertTo-PimUplinkUtc $addPrev; if ($apu) { $newState['additiveRefusedUtc'] = $apu.ToString('o') } }
    # 2.4.644: the hold names the fields it holds ("SqlAccess" / "SqlAccess,Security"); absent = the whole additive group.
    if ($newState.Contains('additiveRefusedUtc') -and $addFieldsOut.Count) { $newState['additiveRefusedFields'] = (@($addFieldsOut) -join ',') }
    # PIM 100.167: the cause fields' own hold (left out entirely while the switch was never refused -- the state stays as before)
    if ($causeState.refusedNow) { $newState['causesRefusedUtc'] = $NowUtc.ToString('o') }
    elseif ($causeHeld) { $cpu = ConvertTo-PimUplinkUtc $causePrev; if ($cpu) { $newState['causesRefusedUtc'] = $cpu.ToString('o') } }
    # OPEN-17: the alert records' own hold (left out while never refused)
    if ($alRefusedNow) { $newState['alertsRefusedUtc'] = $NowUtc.ToString('o') }
    elseif ($alHeld) { $alpu = ConvertTo-PimUplinkUtc $alPrev; if ($alpu) { $newState['alertsRefusedUtc'] = $alpu.ToString('o') } }
    # PIM 100.158: the release-control fields' own hold (left out while never refused)
    if ($rcState.refusedNow) { $newState['releaseControlRefusedUtc'] = $NowUtc.ToString('o') }
    elseif ($rcHeld) { $rpu = ConvertTo-PimUplinkUtc $rcPrev; if ($rpu) { $newState['releaseControlRefusedUtc'] = $rpu.ToString('o') } }
    # §33.0 BUG (2026-10-16): beside each hold, WHAT was refused (...RefusedKind / Job / Status / Reason) -- this cycle's, else
    # the stored one while the hold lasts. A failure here never stops the state (the hold itself is written above).
    try { Set-PimUplinkRefusalState -State $newState -Prefix 'additiveRefused' -Info $(if ($addState.refusedNow) { $addState.info }) -Previous $state -Carry ([bool]$addHeld) } catch { Write-Warning "[uplink] the additive refusal record was not saved: $($_.Exception.Message)" }
    try { Set-PimUplinkRefusalState -State $newState -Prefix 'causesRefused' -Info $(if ($causeState.refusedNow) { $causeState.info }) -Previous $state -Carry ([bool]$causeHeld) } catch { Write-Warning "[uplink] the cause refusal record was not saved: $($_.Exception.Message)" }
    try { Set-PimUplinkRefusalState -State $newState -Prefix 'releaseControlRefused' -Info $(if ($rcState.refusedNow) { $rcState.info }) -Previous $state -Carry ([bool]$rcHeld) } catch { Write-Warning "[uplink] the release-control refusal record was not saved: $($_.Exception.Message)" }
    & $SetSetting 'UplinkState' ([pscustomobject]$newState)
    return @{ ran = $true; mode = $sender.Mode; sent = $sent; failed = $failed; left = $left; heartbeat = $hbSent; setup = $setupSent; message = $msg; reasons = @($why)
              rounds = [int]$rounds.n; roundWaits = [int]$rounds.waits; uplinkBacklog = $backlogVal
              additive = [bool]$addState.on; additiveRefused = [bool]$addState.refusedNow; additiveHeldFields = @($addFieldsOut)
              causes = [bool]$causeState.on; causesRefused = [bool]$causeState.refusedNow
              releaseControl = [bool]$rcState.on; releaseControlRefused = [bool]$rcState.refusedNow
              guardsCleared = $clearedSent; activeGuards = $(if ($guardsKnown) { $activeNow.Count } else { -1 })
              alertsSent = $alertsSent; alertsRefused = [bool]$alRefusedNow
              environmentName = $envNameRead; failedCycles = [int]$newState['failedCycles'] }
}

function Get-PimUplinkFailedCycles {
    <#
      PURE. UPLINK-QUIET (owner 2026-11-10): the number of uplink cycles IN A ROW with a report that was not delivered.
        -State   the previous UplinkState (its failedCycles; missing / unreadable = 0)
        -Failed  this cycle's failed count
        -Count   $false = this is not one of the job's cycles (a flush before an alert mail): the stored count, unchanged
      A failed cycle = previous + 1; a fully delivered cycle (failed 0) = 0. Never throws.
    #>
    param([AllowNull()][object]$State, [int]$Failed = 0, [bool]$Count = $true)
    $prev = 0
    try {
        $v = $null
        if ($State -is [System.Collections.IDictionary]) { if ($State.Contains('failedCycles')) { $v = $State['failedCycles'] } }
        elseif ($null -ne $State -and $State.PSObject.Properties['failedCycles']) { $v = $State.failedCycles }
        $n = 0; if ($null -ne $v -and [int]::TryParse("$v", [ref]$n) -and $n -gt 0) { $prev = $n }
    } catch { $prev = 0 }
    if (-not $Count) { return [int]$prev }
    if ($Failed -gt 0) { return [int]($prev + 1) }
    return 0
}

function Get-PimUplinkDeliveryWarning {
    <#
      PURE. PIM 100.75 (a managed-tenant install 2026-10-11: NO telemetry arrived at Invardia and nobody could see why -- the
      uplink job never threw, so every run was recorded green). Is this uplink run a WARNING, and what does it say?
        -Enabled         the feature 'telemetry.uplink'                 (off -> never a warning; the opt-out is its own report)
        -Cycle           Invoke-PimUplinkCycle's result                 (mode, failed, reasons)
        -StoredKeyRaw    pim.Settings 'InvardiaInstallKey' as stored    ('' = none stored)
        -ResolvedKey     Resolve-PimInvardiaInstallKey                  ('' = none usable: missing or malformed)
        -LicenceRegistered  a Pro / trial / MSP licence is registered for this tenant
        -ClaimState      pim.Settings 'InstallKeyClaimState'            (the install-key job's last answer, named in the text)
      Returns @{ warning; kind; reason; note; summary }:
        kind     send-failed | key-malformed | key-missing | not-identified (joined with '+' when several hold)
        reason   "telemetry not delivered: <Invardia's 422 field list / the transport error>" and / or the key sentence
        note     the key sentence alone (shown in the run detail even when nothing else is wrong)
        summary  a STABLE sentence per kind (no counts, no times) -- the alert's text, so the alert path's identical-alert
                 debounce (1440 min) sends it at most once a day while it lasts
      A telemetry problem is never a failed run (framework 12.18 / 12.21). Never throws.
      UPLINK-QUIET (owner 2026-11-10: a single-tenant customer got a WARNING mail for ONE refused cycle while Invardia was
      deploying; the next cycle delivered everything):
        * a cycle with undelivered reports is a WARNING (kind send-failed) only from -WarnAfterFailedCycles cycles IN A ROW
          (the cycle's failedCycles, UplinkState; a fully delivered cycle resets it). Fewer = no warning, only
          info "1 report could not be delivered; it is retried next cycle" for the run detail. A cycle without failedCycles
          (an older caller) is judged as before.
        * send-failed NEVER adds a sentence to the summary, so it never mails the customer (Get-PimJobFailureAlert mails a
          warning only through its summary). Invardia sees the missing heartbeat on its own side. key-malformed /
          key-missing / not-identified keep their summary and their once-a-day mail.
    #>
    param([bool]$Enabled, [AllowNull()][object]$Cycle, [string]$StoredKeyRaw = '', [string]$ResolvedKey = '',
          [bool]$LicenceRegistered = $false, [AllowNull()][object]$ClaimState = $null,
          # literal default, never a $script: value (a $script: default is $null in a child scope)
          [int]$WarnAfterFailedCycles = 3)
    $out = [ordered]@{ warning = $false; kind = ''; reason = ''; note = ''; summary = ''; info = ''; failedCycles = 0 }
    try {
        if (-not $Enabled -or $null -eq $Cycle) { return [pscustomobject]$out }
        $mode = "$(Get-PimUplinkField $Cycle 'mode')".Trim()
        if ($mode -eq 'disabled') { return [pscustomobject]$out }
        $failed = 0; try { $failed = [int](Get-PimUplinkField $Cycle 'failed') } catch { $failed = 0 }
        $reasons = @(@(Get-PimUplinkField $Cycle 'reasons') | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim() })
        $raw = "$StoredKeyRaw".Trim().Trim('"'); $key = "$ResolvedKey".Trim()
        $kinds = New-Object System.Collections.Generic.List[string]
        $texts = New-Object System.Collections.Generic.List[string]
        $sums  = New-Object System.Collections.Generic.List[string]
        if ($failed -gt 0) {
            $fcRaw = Get-PimUplinkField $Cycle 'failedCycles'
            $fc = -1; $fcN = 0; if ($null -ne $fcRaw -and [int]::TryParse("$fcRaw", [ref]$fcN)) { $fc = [Math]::Max(1, $fcN) }
            $out.failedCycles = [Math]::Max(0, $fc)
            $why = if ($reasons.Count) { @($reasons | Select-Object -First 3) -join '; ' } else { "$failed report(s) were refused or could not be sent" }
            if ($fc -ge 0 -and $fc -lt [Math]::Max(1, $WarnAfterFailedCycles)) {
                # UPLINK-QUIET: a passing failure -- the run is ok; the detail says what happens next
                $out.info = $(if ($failed -eq 1) { '1 report could not be delivered; it is retried next cycle' } else { "$failed reports could not be delivered; they are retried next cycle" })
            } else {
                $kinds.Add('send-failed')
                $texts.Add($(if ($fc -ge 0) { "telemetry not delivered ($fc cycles in a row): $why" } else { "telemetry not delivered: $why" }))
                # no summary sentence: a delivery failure is never mailed to the customer (UPLINK-QUIET)
            }
        }
        $claim = ''
        if ($ClaimState) {
            $ca = "$(Get-PimUplinkField $ClaimState 'action')".Trim(); $cm = "$(Get-PimUplinkField $ClaimState 'message')".Trim()
            if ($ca -and $ca -ne 'claimed') { $claim = " (the last claim: $ca$(if ($cm) { " -- $cm" }))" }
        }
        if (-not $key) {
            if ($raw) {
                $kinds.Add('key-malformed')
                $out.note = "an install key is stored but it is not a valid Invardia install key -- telemetry is anonymous; the engine claims one every 6 h$claim"
                $sums.Add('The Invardia support link is anonymous: the stored install key is not valid.')
            } elseif ($LicenceRegistered) {
                $kinds.Add('key-missing')
                $out.note = "no install key stored -- telemetry is anonymous; the engine claims one every 6 h$claim"
                $sums.Add('The Invardia support link is anonymous: no install key is stored for this licensed install.')
            }
        } elseif ($mode -and $mode -ne 'identified') {
            $kinds.Add('not-identified')
            $out.note = "an install key is stored but telemetry ran '$mode' -- Invardia cannot tell which environment sent it"
            $sums.Add('The Invardia support link is not identified although an install key is stored.')
        }
        if ($out.note) { $texts.Add($out.note) }
        if ($kinds.Count) {
            $out.warning = $true
            $out.kind = ($kinds.ToArray() -join '+')
            $out.reason = ($texts.ToArray() -join ' | ')
            $out.summary = ($sums.ToArray() -join ' ')
        }
    } catch { }
    return [pscustomobject]$out
}

function Invoke-PimUplinkJob {
    <#
      Job 'uplink' (hourly). Inert unless the feature 'telemetry.uplink' is ON. Key: pim.Settings 'InvardiaInstallKey' (never
      a file in the image, never returned by any API). Settings: UplinkState (shown on the Jobs page through
      the run detail), TelemetryInstallId, UplinkEndpoint (optional; default Invardia's).
    #>
    param([object]$Job, [datetime]$NowUtc = [datetime]::UtcNow, [switch]$WhatIf,
          # PIM 100.167 (lane G, framework 8.16 "Order and links"): a FLUSH before a customer alert mail -- the job's own
          # cycle (same watermarks, so nothing is sent twice), a smaller budget and no pause between records.
          # 0 / -1 = the hourly job's own values.
          # 3.1.72 K2: the POST-UPDATE heartbeat (Send-PimUplinkPostUpdateHeartbeat, run in the updater / the security image
          # job, NOT the tick): the heartbeat goes in this cycle whatever the cadence (-ForceHeartbeat on the cycle), named with
          # -Version (the version the install now runs -- the process itself still runs the image it started on). OFF sends
          # NOTHING here (never the opt-out: that is the tick's job). Nothing that acts AS the engine runs in the other process:
          # no permission snapshot refresh, no support-access sweep, no supportSqlAccess / licence probe.
          [switch]$PostUpdate, [string]$Version = '',
          # ENGINE-STOPPED-NOTICE-1 (3.1.99): the update job's 15-minute report on the engine (PIM-EngineStopped.ps1 'field'), with
          # -PostUpdate. It does not move the hourly heartbeat's clock: the engine's own, full heartbeat goes when it is due.
          [AllowNull()][object]$EngineFact = $null,
          [int]$MaxPerCycle = 0, [int]$PauseMs = -1)
    $on = [bool]((Get-Command Test-PimFeatureAvailable -ErrorAction SilentlyContinue) -and (Test-PimFeatureAvailable -Key 'telemetry.uplink' -Quiet))
    if ($PostUpdate -and -not $on) { return [pscustomobject]@{ ran = $false; whatIf = [bool]$WhatIf; detail = "post-update heartbeat: not sent -- Invardia support link is off (feature 'telemetry.uplink')" } }
    # §11: OFF still runs ONE check -- an install that was on and is now off reports its opt-out once (Invoke-PimUplinkCycle).
    # Never on = nothing is sent and nothing is called; no SQL store while off = nothing to check, quietly.
    $offDetail = "Invardia support link: off (feature 'telemetry.uplink')"  # SUPPORT-LINK-1 point 1: the shown name; the job stays 'uplink'
    if (-not (Get-Command New-AitUplinkReport -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'AitUplink.framework.ps1') }
    $cs = $null
    if (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue) { try { $cs = Get-PimSqlSettingsConnectionString } catch { $cs = $null } }
    if (-not $cs) { if (-not $on) { return [pscustomobject]@{ ran = $false; whatIf = [bool]$WhatIf; detail = $offDetail } }; throw '[uplink] no SQL store -- the telemetry state cannot be read' }
    # SEC-92 ALIGN (framework SECAUDIT-1a 4c): EVERY run of this job SWEEPS -- every time-limited support grant past its end
    # is taken back through the SIGNED procedure (the engine needs EXECUTE only, never db_owner), audited (pim.AuditEvents,
    # actor engine:uplink), LOUD when it cannot (a warning line + a WARNING run: the run report carries it to Invardia). The
    # state after it (read-only access, open grants, opened / closed in 24 h, half-done grants) goes into this run's report
    # and, on the identified heartbeat, into supportSqlAccess. An install without the support-session step: 'not installed'.
    # SUPPORT-ENDS-FIRST-1: it goes BEFORE every reason to return or to stop. Ended support access is taken back also where nothing is sent:
    # no connection to Invardia (Community), no licence, the support link off, or a report that fails.
    $jitSweep = $null; $jitState = $null
    if ("$cs".Trim() -and (Get-Command Invoke-PimSupportJitSweep -ErrorAction SilentlyContinue) -and (Get-Command Invoke-PimSqlScalar -ErrorAction SilentlyContinue) -and -not $PostUpdate) {
        $jitQ = { param($q) Invoke-PimSqlScalar -ConnectionString $cs -Sql $q }
        $jitAud = $null
        if (Get-Command Write-PimAuditEvent -ErrorAction SilentlyContinue) { $jitAud = { param($a) Write-PimAuditEvent -Action "$($a.action)" -Target "$($a.target)" -After $a -Result "$($a.result)" -Actor 'engine:uplink' } }
        try { $jitSweep = Invoke-PimSupportJitSweep -Sql $jitQ -Source 'heartbeat' -Audit $jitAud -Quiet } catch { $jitSweep = $null; Write-Warning "[uplink] support access sweep stopped: $($_.Exception.Message)" }
        try { $jitState = Get-PimSupportJitState -Sql $jitQ } catch { $jitState = $null }
        if ($jitSweep) { foreach ($jw in @($jitSweep.problems)) { Write-Host "  [uplink] support access: $jw" -ForegroundColor Yellow } }
        # SUPPORT-ENDS-FIRST-1: the page asks whether this job can end support access. A run that could not is written down, and cleared
        # by the first run that can (the update job does the same: UpdaterSupportSweepProblem). 'null' = no problem.
        $jitWhy = $(if (-not $jitSweep) { 'the support access sweep stopped' } else { "$(@($jitSweep.problems) -join '; ')".Trim() })
        if (-not $WhatIf) {
            try {
                $jitWas = Get-PimSqlSettingRaw -ConnectionString $cs -Name 'UplinkSupportSweepProblem'
                $jitNow = $(if ($jitWhy) { ConvertTo-Json -InputObject $jitWhy -Compress } else { 'null' })
                if ("$jitWas" -cne $jitNow -and ($jitWhy -or "$jitWas".Trim())) { Set-PimSqlSetting -ConnectionString $cs -Name 'UplinkSupportSweepProblem' -ValueJson $jitNow }
            } catch { Write-Warning "[uplink] the result of the support access sweep could not be written down: $($_.Exception.Message)" }
        }
    }
    # SUPPORT-CLOSE-READ-1: is the Support app still in the group that administers the SQL server? Every hour from the end of a support session
    # until one complete reading is clean, then once a day (PIM-SupportGroup.ps1, GET only, the rights the engine holds for its own work). Not in
    # the update job (it holds no such right), not in a flush before a mail, not in a what-if. The block SupportGroup is sent only while its own
    # setting (pim.Settings SupportGroupReport) is on; off by default, until Invardia says it is live.
    # The block is the ONLY way out: this run's detail, warning and stored output say nothing about the reading, also while the block is on.
    $sgRep = $null; $sgSend = $false; $sgOnlyEnd = [bool]($Job -and $Job.PSObject.Properties['onlySupportEnd'] -and $Job.onlySupportEnd)
    if ("$cs".Trim() -and -not $PostUpdate -and -not $WhatIf -and $MaxPerCycle -le 0 -and (Get-Command Invoke-PimSupportGroupJobStep -ErrorAction SilentlyContinue)) {
        if ($on -and -not $sgOnlyEnd) { $sgSend = Test-PimSupportGroupSendOn -ConnectionString $cs }
        $sgRep = Invoke-PimSupportGroupJobStep -ConnectionString $cs -AppIds @($(if ($jitState) { "$($jitState.appId)" })) `
                     -AppIdUnread ([bool](-not $jitState -or ($jitState.installed -ne $false -and (-not $jitState.read -or (-not "$($jitState.appId)".Trim() -and $jitState.userExists -ne $false))))) -SendBlock $sgSend -NowUtc $NowUtc
    }
    # what a run that sends nothing says about it: only when something was taken back, or needs a look
    $jitLook = [bool](($jitSweep -or $jitState) -and (Test-PimSupportJitNeedsLook -Sweep $jitSweep -State $jitState))
    $jitQuiet = {
        param([string]$Text)
        $did = [bool]($jitSweep -and @($jitSweep.revoked).Count)
        if ($did -or $jitLook) { $Text += " -- $(Get-PimSupportJitStateSummary -Sweep $jitSweep -State $jitState)" }
        [pscustomobject]@{ ran = $did; whatIf = [bool]$WhatIf; detail = $Text; warning = $jitLook
                           warningKind = $(if ($jitLook) { 'support-access' } else { '' }); warningSummary = $(if ($jitLook) { 'support access needs a look' } else { '' }) }
    }
    # The scheduled jobs, or this job, are switched off: only the end of support access goes on (Get-PimJobThatAlwaysGoesOn).
    if ($Job -and $Job.PSObject.Properties['onlySupportEnd'] -and $Job.onlySupportEnd) { return (& $jitQuiet 'Only the end of support access was looked at: the scheduled jobs, or this job, are switched off') }
    # DATA-PIM-011: which parts may be sent, read from the store now. Not readable = none of the switchable parts goes this time.
    [void](Update-PimUplinkSwitchCache -ConnectionString "$cs")
    # PLAIN scriptblocks, never .GetNewClosure() (Test-PimHybridWorker L19): they read $cs / $WhatIf through dynamic scope.
    # the sign-in proof setting has ONE reader (it tells a damaged value from off); a failed read leaves its field out
    $get = { param($n) if ($n -eq 'SignedRequests' -and (Get-Command Get-PimSignedRequestStored -ErrorAction SilentlyContinue)) { return (Get-PimSignedRequestStored -ConnectionString $cs) }; Get-PimSqlSetting -ConnectionString $cs -Name $n }
    $set = { param($n, $v) if (-not $WhatIf) { Set-PimSqlSetting -ConnectionString $cs -Name $n -Value $v } }
    # INV-S16: the install's lasting id (Resolve-PimInvardiaInstallId lives in PIM-LicenceRequest.ps1), created with an insert
    # that never replaces a value, so the uplink and the licence-request job can never keep two different ids.
    if (-not (Get-Command Resolve-PimInvardiaInstallId -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-LicenceRequest.ps1') }
    # OPEN-17 / framework 8.19: the alert records (pim.Settings 'UplinkAlerts') -- loaded here too, so the cycle sends them
    # whichever process runs the job. Missing file = no alert records, nothing else changes.
    if (-not (Get-Command Select-PimUplinkAlertsDue -ErrorAction SilentlyContinue)) { $alLib = Join-Path $PSScriptRoot 'PIM-UplinkAlert.ps1'; if (Test-Path -LiteralPath $alLib) { . $alLib } }
    $create = { param($n, $v) if (-not $WhatIf) { if (Get-Command Invoke-PimSqlNonQuery -ErrorAction SilentlyContinue) { [void](Add-PimSqlSettingIfAbsent -ConnectionString $cs -Name $n -Value $v) } else { Set-PimSqlSetting -ConnectionString $cs -Name $n -Value $v } } }
    # §100.39: Send-PimUplinkRecord = the framework's Send-AitUplink, unchanged, plus the response body (supersededBy).
    $send = { param($rec, $ep, $code, $iid = '') if ($WhatIf) { @{ Status = 'ok'; Reason = 'what-if' } } else { Send-PimUplinkRecord -Record $rec -Endpoint $ep -AccessCode $code -InstallId "$iid" } }
    $sol = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $verFile = Join-Path $sol 'VERSION'
    $ver = if (Test-Path -LiteralPath $verFile) { "$(Get-Content -Raw -LiteralPath $verFile)".Trim() } elseif ($env:PIM_VERSION) { "$env:PIM_VERSION" } else { '' }
    if ($PostUpdate) {
        # K2: the version the install runs AFTER the roll; never this process's own (older) VERSION file. No valid one = nothing.
        $ver = ConvertTo-PimUplinkVersionText "$Version"
        if (-not $ver) { return [pscustomobject]@{ ran = $false; whatIf = [bool]$WhatIf; detail = "post-update heartbeat: not sent -- no valid version ('$Version')" } }
    }
    $tid = ''; if (Get-Command Resolve-PimLicenseTenantId -ErrorAction SilentlyContinue) { try { $tid = "$(Resolve-PimLicenseTenantId)" } catch { } }
    $lic = $null; try { $lic = Get-PimLicense } catch { $lic = $null }
    # STRAY-COMMUNITY-HB (Invardia back-office review 2026-12-06; PIM 3.1.80-3.1.82 Pro installs sent a daily heartbeat marked
    # Community): the licence is verified from THIS job's own store ($cs above) when the process-wide reader found none --
    # the updater's post-update heartbeat read "Missing" because its process has no PIM_SqlConnectionString / PIM_EngineSqlCs.
    if ((-not $lic -or "$($lic.Status)" -in @('Missing', 'Invalid')) -and (Get-Command Get-PimLicense -ErrorAction SilentlyContinue)) {
        try { $ownLic = & $get 'License'; if ($ownLic -and -not ($ownLic -is [string])) { $ownLic = ConvertTo-Json -InputObject $ownLic -Depth 6 -Compress }
              if ("$ownLic".Trim()) { $lic = Get-PimLicense -LicenseText "$ownLic" } } catch { }
    }
    $proHere = $false; if ($lic -and (Get-Command Test-PimLicenseIsProForTenant -ErrorAction SilentlyContinue)) { try { $proHere = [bool](Test-PimLicenseIsProForTenant -License $lic -TenantId $tid).pro } catch { } }
    if (-not (Get-Command Resolve-PimUplinkRing -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-UplinkSetup.ps1') }
    # 100.10 (Invardia 2026-10-09: "update level unknown" for every PIM install -- Reports.Ring empty): PIM_UPDATE_RING is set on
    # the UPDATE job only, and this job runs in the tick job. The environment's own record (UpdateState) carries the ring too.
    $us = $null; $usRead = $false; try { $us = & $get 'UpdateState'; if ($us -is [string]) { $us = $us | ConvertFrom-Json }; $usRead = $true } catch { $us = $null }
    $ring = Resolve-PimUplinkRing -EnvRing "$env:PIM_UPDATE_RING" -UpdateState $us
    $rid = if ($env:IDENTITY_ENDPOINT -or $env:MSI_ENDPOINT) { 'mi-container' } else { 'spn-certificate' }
    $runs = @(); $runsRead = $false; if (Get-Command Get-PimJobRunHistory -ErrorAction SilentlyContinue) { try { $runs = @(Get-PimJobRunHistory); $runsRead = $true } catch { $runs = @() } }
    # DATA-PIM-011: the install key is read from the store only; a key only this process's environment holds is copied there first
    if (-not (Get-Command Resolve-PimInvardiaInstallKey -ErrorAction SilentlyContinue)) { $ikLib = Join-Path $PSScriptRoot 'PIM-InvardiaUpdate.ps1'; if (Test-Path -LiteralPath $ikLib) { . $ikLib } }
    if (-not $WhatIf -and (Get-Command Copy-PimInstallKeyFromEnvironment -ErrorAction SilentlyContinue)) {
        $ikC = Copy-PimInstallKeyFromEnvironment -ConnectionString "$cs"
        if ("$($ikC.line)") { Write-Host "  [uplink] $($ikC.line)" -ForegroundColor $(if ($ikC.state -eq 'copied') { 'DarkGray' } else { 'Yellow' }) }
    }
    $key = if (Get-Command Resolve-PimInvardiaInstallKey -ErrorAction SilentlyContinue) { Resolve-PimInvardiaInstallKey -GetSetting $get } else { '' }
    # COMMUNITY-CLAIM-ON-YES (owner rule 2026-11-11): a Community install that is not connected to Invardia sends NOTHING --
    # no heartbeat, no run report, not even the anonymous one or an opt-out. Pro (licence / install edition / key) unchanged.
    if (-not (Get-Command Get-PimCommunityContactGate -ErrorAction SilentlyContinue)) { $ccLib = Join-Path $PSScriptRoot 'PIM-InvardiaUpdate.ps1'; if (Test-Path -LiteralPath $ccLib) { . $ccLib } }
    if (Get-Command Get-PimCommunityContactGate -ErrorAction SilentlyContinue) {
        # a licence held = a Pro sign: the stored file, or the licence this host reads (any status but Missing)
        $ccLic = $false; try { $ccLic = [bool]("$(& $get 'License')".Trim()) } catch { $ccLic = $false }
        if (-not $ccLic -and $lic -and "$($lic.Status)".Trim() -and "$($lic.Status)" -ne 'Missing') { $ccLic = $true }
        $ccEd = ''; try { $ccEdV = & $get 'InstallEdition'; if ($ccEdV -is [string]) { $ccEd = $ccEdV } } catch { $ccEd = '' }
        $ccGate = Get-PimCommunityContactGate -HasKey ([bool]"$key".Trim()) -ProHere $proHere -HasLicenceFile $ccLic -InstallEdition $ccEd -Choice (Get-PimCommunityConnectChoice -GetSetting $get)
        if (-not $ccGate.allowed) { return (& $jitQuiet $(if ($on) { "Invardia support link: nothing sent -- $($ccGate.reason)" } else { $offDetail })) }
    }
    # 100.10: the setup report -- its own switch (feature 'telemetry.setup', ON by default; it only ever sends with an install key).
    $setupOn = [bool]((Get-Command Test-PimFeatureAvailable -ErrorAction SilentlyContinue) -and (Test-PimFeatureAvailable -Key 'telemetry.setup' -Quiet))
    # SETUPSTEPS-TRUTH (b): the ENGINE refreshes pim.Settings 'PermissionSnapshot' when it is older than 24 h (Microsoft Graph
    # reads of its OWN app roles -- it holds Application.Read.All -- and the Manager's builder; NO ARM: rootReader is carried
    # from the last real check, see Update-PimEnginePermissionSnapshot). BEFORE the setup facts, so this heartbeat sends it.
    # PIM_UPLINK_PERMSNAPSHOT=0 = off. Time-bounded (15 s a call, no retry, 30 s in all); never throws, never fails the run.
    if ($on -and -not $WhatIf -and (Get-Command Update-PimEnginePermissionSnapshot -ErrorAction SilentlyContinue) -and (Test-PimEnginePermissionSnapshotOn) -and (Get-Command Invoke-PimRest -ErrorAction SilentlyContinue) -and -not $PostUpdate) {
        $psPrevTo = $global:PIM_RestTimeoutSec
        try {
            $psAppId = "$($global:PIM_RuntimeAppId)".Trim(); if (-not $psAppId) { $psAppId = "$($env:AZURE_CLIENT_ID)".Trim() }
            if (-not $psAppId -and (Get-Command Get-PimRestToken -ErrorAction SilentlyContinue) -and (Get-Command Get-PimTokenAppId -ErrorAction SilentlyContinue)) { try { $psAppId = "$(Get-PimTokenAppId -Token "$(Get-PimRestToken -Resource graph)")" } catch { $psAppId = '' } }
            # the ONE permission map (the Manager's and the updater's); the scheduler does not load it for the tick otherwise
            if (-not (Get-Command Get-PimRequiredGraphCapabilities -ErrorAction SilentlyContinue)) { $psLib = Join-Path $PSScriptRoot 'PIM-PermissionHealth.ps1'; if (Test-Path -LiteralPath $psLib) { . $psLib } }
            $psReq = @(); if (Get-Command Get-PimRequiredGraphCapabilities -ErrorAction SilentlyContinue) { try { $psReq = @(Get-PimRequiredGraphCapabilities) } catch { $psReq = @() } }
            $global:PIM_RestTimeoutSec = 15
            $psGraph = { param($P) Invoke-PimRest -Method GET -Url "https://graph.microsoft.com/beta$P" -Resource 'graph' -MaxRetry 0 -All }
            $psR = Update-PimEnginePermissionSnapshot -GetSetting $get -SetSetting $set -Graph $psGraph -AppId $psAppId -Required $psReq -NowUtc $NowUtc
            if ($psR.due) { Write-Host "  [uplink] permission snapshot: $($psR.reason)" -ForegroundColor $(if ($psR.refreshed) { 'DarkGray' } else { 'Yellow' }) }
        } catch { Write-Warning "[uplink] the permission snapshot was not refreshed: $($_.Exception.Message)" }
        finally { $global:PIM_RestTimeoutSec = $psPrevTo }
    }
    $facts = $null
    if ($on -and $setupOn -and "$key".Trim()) {
        $msp = ''; $down = $null
        try { if (Get-Command Get-PimActiveScenario -ErrorAction SilentlyContinue) { $sc = Get-PimActiveScenario; if ("$($sc.role)" -eq 'msp-managed') { $msp = 'Slave' } elseif ("$($sc.role)" -eq 'msp-master') { $msp = 'Master' } } } catch { }
        try { if ($msp -eq 'Slave' -and (Get-Command Test-PimFeatureEnabled -ErrorAction SilentlyContinue)) { $down = [bool](Test-PimFeatureEnabled -Key 'msp.downlink') } } catch { $down = $null }
        try { $facts = Get-PimSetupFacts -GetSetting $get -Runs $runs -License $lic -ProHere $proHere -InstallKey $key -MspRole $msp -DownlinkOn $down -NowUtc $NowUtc } catch { $facts = $null }
    }
    # 100.36: the SQL space for the IDENTIFIED heartbeat (the store's own MI connection); a failed read = both numbers left out.
    $sqlSpace = $null
    if ($on -and "$key".Trim() -and (Get-Command Invoke-PimSqlQuery -ErrorAction SilentlyContinue)) {
        $spaceSql = $script:PimUplinkSqlSpaceQuery
        $sqlSpace = Get-PimUplinkSqlSpace -Query { Invoke-PimSqlQuery -ConnectionString $cs -Sql $spaceSql }
    }
    # framework 8.11 ASSET-COUNTS: what the tick's tenant-cache refresh recorded (members / guests / service principals).
    $assets = $null
    try {
        $tc = & $get 'TenantObjectCounts'; if ($tc -is [string] -and "$tc".Trim()) { $tc = $tc | ConvertFrom-Json }
        if ($tc) {
            $assets = @{ users = $tc.Members; guests = $tc.Guests; servicePrincipals = $tc.ServicePrincipals; groups = $tc.Groups }
            # 100.128 (owner via Invardia 2026-10-13: the dashboard's Users = ALL user objects): usersTotal = every user
            # incl. disabled and guests; usersDisabled = total - enabled members - guests. Left out unless all three are numbers.
            $assets['usersTotal'] = $tc.Users
            $tu = 0L; $tm = 0L; $tg = 0L
            if ([long]::TryParse("$($tc.Users)", [ref]$tu) -and [long]::TryParse("$($tc.Members)", [ref]$tm) -and [long]::TryParse("$($tc.Guests)", [ref]$tg) -and ($tu - $tm - $tg) -ge 0) { $assets['usersDisabled'] = $tu - $tm - $tg }
        }
    } catch { $assets = $null }
    # PIM 100.56 / framework 8.9: the endpoints from what the environment already records (identified only; no ARM read).
    $endpoints = @()
    if ($on -and "$key".Trim()) { try { $endpoints = @(Get-PimUplinkEndpoints -GetSetting $get) } catch { $endpoints = @() } }
    $instRg = ''; if ($on -and "$key".Trim()) { $instRg = Get-PimUplinkResourceGroup -GetSetting $get -UpdateState $us }   # ENDPOINTS (v14)
    # Lane repfix (additive, identified): the product's own role (the STORED scenario; unknown = left out), the managing
    # tenant of a managed installation (pim.Settings 'MspManagingTenantId' -- left out while nothing has recorded it), the
    # currently-failing items (their names fill the Solution text) and the updater's last run as a run of its own.
    $scRole = ''; $mgTid = ''; $engFails = @(); $updRun = $null
    if ($on -and "$key".Trim()) {
        $scRole = Resolve-PimUplinkScenarioRole -GetSetting $get
        if ($scRole -eq 'msp-managed') { try { $mgTid = "$(& $get 'MspManagingTenantId')".Trim() } catch { $mgTid = '' } }
    }
    # PIM 100.128: the adoption counts -- a PLAIN scriptblock (dynamic scope: $cs / $adMsp / $adHy), invoked by the cycle ONLY
    # when the identified heartbeat is due, so the COUNT queries run once an hour at most. Identified only (needs the key).
    $adoption = $null
    if ($on -and "$key".Trim() -and (Get-Command Invoke-PimSqlScalar -ErrorAction SilentlyContinue)) {
        $adMsp = ($scRole -eq 'msp-master')
        $adHy = $true
        try { if (Get-Command Test-PimFeatureAvailable -ErrorAction SilentlyContinue) { $adHy = [bool](Test-PimFeatureAvailable -Key 'hybrid.ad' -Quiet) } } catch { $adHy = $false }
        # §33.0 MORE TELEMETRY: convergenceFailures24h from the run history this job already read ($null = not read = left out)
        $adRuns = $null; if ($runsRead) { $adRuns = [object[]]@($runs) }   # never `= if {}`: an empty list would unroll to $null
        # §33.0 round 2: breakGlassAccounts from the guards' own list reader, read inside the block (once per due heartbeat)
        $adoption = { Get-PimUplinkAdoptionCounts -Query { param($n, $s) Invoke-PimSqlScalar -ConnectionString $cs -Sql $s } -MspMaster:$adMsp -HybridAd:$adHy -Runs $adRuns -NowUtc $NowUtc -BreakGlassAccounts (Get-PimUplinkBreakGlassCount) }
    }
    # TRUST-1 gap 1 (a): CountsAsOf -- a PLAIN scriptblock (dynamic scope: $caoJobCs, a name nothing in the cycle shadows), invoked
    # by the cycle only when the identified heartbeat is due and the additive fields are on.
    # Round 5 (Invardia, live as a soft field): CountsAsOf only while PIM_UPLINK_TRUSTFIELDS is on (ON by default; 0 = rollback).
    $countsAsOfSb = $null
    if ($adoption -and (Test-PimUplinkTrustFieldsOn) -and (Get-Command Invoke-PimSqlQuery -ErrorAction SilentlyContinue)) {
        $caoJobCs = $cs
        $countsAsOfSb = { Get-PimUplinkCountsAsOf -Query { param($sql) @(Invoke-PimSqlQuery -ConnectionString $caoJobCs -Sql $sql) } }
    }
    if ($on) {
        try { $ef = & $get 'EngineItemFailures'; if ($ef -is [string] -and "$ef".Trim()) { $ef = $ef | ConvertFrom-Json }; $engFails = @(@($ef) | Where-Object { $null -ne $_ }) } catch { $engFails = @() }
        $updRun = ConvertTo-PimUplinkUpdateRun -UpdateState $us
    }
    # PIM 100.167 / framework 8.16: the cause fields. UPLINK-CAUSES (3.1.99): every failed report of an identified install carries its
    # code and cause class -- no switch takes them off, the post-update flush included; the feature 'telemetry.causes' decides the
    # short technical line (Detail) and the licence names (Capabilities / Licences).
    # The licence probe is a PLAIN scriptblock (dynamic scope), invoked by the cycle only when the identified heartbeat is due.
    $causesOn = [bool]($on -and "$key".Trim())
    $causeDetail = [bool]($causesOn -and (Get-Command Test-PimFeatureAvailable -ErrorAction SilentlyContinue) -and (Test-PimFeatureAvailable -Key 'telemetry.causes' -Quiet) -and -not $PostUpdate)
    $licProbe = $null; $hyAd = $null
    if ($causeDetail) {
        if (Get-Command Invoke-PimGraph -ErrorAction SilentlyContinue) { $licProbe = { @(Invoke-PimGraph -Path '/subscribedSkus?$select=skuPartNumber,capabilityStatus,servicePlans' -All) } }
        try { if ([bool](Test-PimFeatureAvailable -Key 'hybrid.ad' -Quiet)) { $hyAd = $true } } catch { $hyAd = $null }
    }
    $cyc = @{}
    if ($MaxPerCycle -gt 0) { $cyc['MaxPerCycle'] = $MaxPerCycle }
    if ($PostUpdate) { $cyc['ForceHeartbeat'] = $true }   # 3.1.72 K2: the post-update heartbeat never waits for its slot
    if ($sgRep -and $sgSend) { $cyc['ForceHeartbeat'] = $true }   # SUPPORT-CLOSE-READ-1: a reading exists only in the run that made it
    # POSTUPDATE-HB-PARTIAL-1 (2026-12-07): ...and it carries partial facts -- no setupSteps (Invardia keeps the stored list),
    # never an edition below the last full heartbeat's (Invoke-PimUplinkCycle -PartialFacts)
    if ($PostUpdate) { $cyc['PartialFacts'] = $true }
    if ($PostUpdate -and $null -ne $EngineFact) { $cyc['EngineFact'] = $EngineFact; $cyc['KeepHeartbeatClock'] = $true }
    # UPLINK-ROUNDS-84: the scheduled job sends in rounds (up to 5 x 20 POSTs, 65 s apart: at most ~9 min, inside the 15-minute
    # release-window cadence and the tick's 7-day run limit). A FLUSH before an alert mail (-MaxPerCycle) and -WhatIf: one round.
    if ($MaxPerCycle -le 0 -and -not $WhatIf) { $cyc['MaxRounds'] = (Get-PimUplinkMaxRounds); $cyc['RoundWaitSec'] = (Get-PimUplinkRoundWaitSeconds) }
    # ...and while it waits between rounds it runs the tick's queue pickup ($global:PIM_BetweenScopesHook, set by the tick; the
    # engine calls it between scopes, §70.22), then sleeps only the rest of the wait. Read AT the wait (a PLAIN scriptblock, no
    # .GetNewClosure(): the hook resolves the tick's variables through dynamic scope). The cycle itself never reads a global.
    if ($cyc.ContainsKey('MaxRounds')) { $cyc['RoundSleep'] = { param($Seconds) $null = Invoke-PimUplinkRoundWait -Seconds $Seconds -Hook $global:PIM_BetweenScopesHook } }
    $pause = if ($WhatIf) { 0 } elseif ($PauseMs -ge 0) { $PauseMs } else { 2500 }
    # PIM 100.158 / framework 12.11e CR3: wave (what the updater was served, pim.Settings 'ReleaseWave') + releaseMode (the
    # 4-hour window after an engine-changing release, from the engine's Strict start). PIM_Telemetry_ReleaseControl: ON by
    # default on every ring since Invardia confirmed the fields (2026-10-16); 0/off/false/no = off. Identified only.
    $rcOn = $false; $rcFields = $null
    if (-not (Get-Command Test-PimReleaseControlFieldsOn -ErrorAction SilentlyContinue)) { $rcLib = Join-Path $PSScriptRoot 'PIM-ReleaseControl.ps1'; if (Test-Path -LiteralPath $rcLib) { . $rcLib } }
    $rcStrict = $null
    if ($on) { try { if (Get-Command Get-PimGuardStrictState -ErrorAction SilentlyContinue) { $rcStrict = Get-PimGuardStrictState } } catch { $rcStrict = $null } }
    if ($on -and "$key".Trim()) {
        if (Get-Command Test-PimReleaseControlFieldsOn -ErrorAction SilentlyContinue) {
            $rcOn = [bool](Test-PimReleaseControlFieldsOn -Value (Get-PimUplinkSwitchText -Name 'ReleaseControl'))
            if ($rcOn) {
                $rcWave = $null; try { $rcWave = & $get 'ReleaseWave' } catch { $rcWave = $null }
                try { $rcFields = Get-PimReleaseControlHeartbeatFields -WaveRecord $rcWave -StrictState $rcStrict -NowUtc $NowUtc } catch { $rcFields = $null }
            }
        }
    }
    # PIM 100.158 (a) / framework 12.11e item 3: inside the 4-hour release window the heartbeat goes every 15 minutes (the
    # scheduler runs this job every 15 minutes then, Get-PimUplinkCadenceMinutes); outside it, hourly exactly as before.
    # A FLUSH (-MaxPerCycle) keeps the same rule. The per-cycle budget is unchanged.
    $rmWin = $null; if ($on) { $rmWin = Get-PimUplinkReleaseWindow -NowUtc $NowUtc -StrictState $rcStrict }
    if ($null -ne $rmWin -and (Get-Command Get-PimReleaseModeEveryMinutes -ErrorAction SilentlyContinue)) { $cyc['HeartbeatHours'] = [double](Get-PimReleaseModeEveryMinutes) / 60.0 }
    # PIM 100.158 (c): Testing / Stable per engine scope -- KEPT on every cycle of an identified install (pim.Settings
    # 'ScopeStability'; the code hashed again only when VERSION changed), SENT only while PIM_Telemetry_ScopeStability is on
    # (OFF by default until Invardia confirms the field). Best-effort: a failure here never fails the run or the heartbeat.
    # FIXED 2026-11-27 (3.1.72 review A3): NOT in -PostUpdate -- the other process (the updater) never runs ScopeStability nor
    # writes pim.Settings 'ScopeStability' under the new version (that is engine state; the tick's next run on the new
    # version does it). The post-update heartbeat sends no ScopeStability field.
    $ssField = $null
    if ($on -and "$key".Trim() -and (Get-Command Update-PimScopeStability -ErrorAction SilentlyContinue) -and -not $PostUpdate) {
        try {
            $ssPrev = $null; try { $ssPrev = & $get 'ScopeStability' } catch { $ssPrev = $null }
            $ssHashes = $null
            if (Test-PimScopeStabilityRehash -State $ssPrev -Version $ver) { $ssHashes = Get-PimScopeCodeHashes -SolutionRoot $sol }
            $ssFacts = $null; if ($runsRead) { $ssFacts = ConvertTo-PimScopeRunFacts -Runs $runs }
            $ssNew = Update-PimScopeStability -State $ssPrev -Hashes $ssHashes -Version $ver -RunFacts $ssFacts -NowUtc $NowUtc
            $ssOldText = ''; try { $ssOldText = "$((ConvertTo-PimScopeStabilityState -State $ssPrev) | ConvertTo-Json -Depth 6 -Compress)" } catch { $ssOldText = '' }
            $ssNewText = "$($ssNew | ConvertTo-Json -Depth 6 -Compress)"
            if ($ssNew.scopes.Count -and $ssNewText -ne $ssOldText) { & $set 'ScopeStability' ([pscustomobject]$ssNew) }
            if (Test-PimScopeStabilityOn -Value (Get-PimUplinkSwitchText -Name 'ScopeStability')) { $ssField = ConvertTo-PimScopeStabilityField -State $ssNew }
        } catch { Write-Warning "[uplink] the scope stability record was not updated: $($_.Exception.Message)"; $ssField = $null }
    }
    # §33.0 MORE TELEMETRY: the structured fields -- each ON unless its own PIM_UPLINK_<FIELD> switch is 0/false/off/no; identified only.
    # A PLAIN scriptblock (dynamic scope; every name it reads starts with sfJob so nothing in the cycle can shadow it),
    # invoked by the cycle ONLY when the identified heartbeat is due.
    $stateSb = $null
    $sfJobSw = Get-PimUplinkStateFieldSwitches
    if ($on -and "$key".Trim() -and @($sfJobSw.Values | Where-Object { $_ }).Count) {
        $sfJobCs = $cs; $sfJobGet = $get; $sfJobUs = $us; $sfJobUsRead = [bool]$usRead; $sfJobNow = $NowUtc
        $sfJobRuns = $null; if ($runsRead) { $sfJobRuns = [object[]]@($runs) }
        $stateSb = {
            $sfQ = $null; if (Get-Command Invoke-PimSqlQuery -ErrorAction SilentlyContinue) { $sfQ = { param($sql) @(Invoke-PimSqlQuery -ConnectionString $sfJobCs -Sql $sql) } }
            $sfSched = $null; $sfProd = $null; $sfStateJobs = @()
            if ($sfJobSw['Jobs']) {
                try { if (Get-Command Get-PimJobSchedule -ErrorAction SilentlyContinue) { $sfSched = [object[]]@(Get-PimJobSchedule) } } catch { $sfSched = $null }
                try { if (Get-Command Get-PimDefaultJobSchedule -ErrorAction SilentlyContinue) { $sfProd = [string[]]@(Get-PimDefaultJobSchedule | ForEach-Object { "$($_.name)" }) } } catch { $sfProd = $null }
                try { if (Get-Command Get-PimSchedulerState -ErrorAction SilentlyContinue) { $sfSs = Get-PimSchedulerState; if ($sfSs -and $sfSs.jobs) { $sfStateJobs = [object[]]@($sfSs.jobs) } } } catch { $sfStateJobs = @() }
            }
            $sfGates = $null; $sfCat = $null
            if ($sfJobSw['FeaturesChanged'] -and (Get-Command Get-PimFeatureGateState -ErrorAction SilentlyContinue)) { try { $sfGates = (Get-PimFeatureGateState).gates; $sfCat = [object[]]@(Get-PimFeatureCatalog) } catch { $sfGates = $null; $sfCat = $null } }
            $sfHyOn = $false; try { if (Get-Command Test-PimFeatureAvailable -ErrorAction SilentlyContinue) { $sfHyOn = [bool](Test-PimFeatureAvailable -Key 'hybrid.ad' -Quiet) } } catch { $sfHyOn = $false }
            $sfHw = $null; if ($sfHyOn -and (Get-Command Get-PimHybridWorkerJobStatus -ErrorAction SilentlyContinue)) { try { $sfHw = Get-PimHybridWorkerJobStatus -Type 'hybrid-ad-sync' -NowUtc $sfJobNow } catch { $sfHw = $null } }
            Get-PimUplinkStateFields -Switches $sfJobSw -GetSetting $sfJobGet -Query $sfQ -Runs $sfJobRuns -Schedule $sfSched -ProductJobNames $sfProd -StateJobs $sfStateJobs `
                -UpdateState $sfJobUs -UpdateStateRead $sfJobUsRead -Gates $sfGates -Catalog $sfCat -HybridAdOn $sfHyOn -HybridWorkerState $sfHw -NowUtc $sfJobNow
        }
    }
    # 3.1.99: the rules' own fields (Add-PimUplinkRuleFields) -- PLAIN scriptblocks (dynamic scope; every name they read starts with
    # rfJob, so nothing in the cycle can shadow it), invoked by the cycle ONLY when the identified heartbeat is due.
    $rfJob = [ordered]@{}; $rfJobCs = $cs; $rfJobNow = $NowUtc; $rfJobGet = $get; $rfJobSet = $set; $rfJobVer = $ver; $rfJobUs = $us
    $rfJobQ = $null; if (Get-Command Invoke-PimSqlQuery -ErrorAction SilentlyContinue) { $rfJobQ = { param($sql) @(Invoke-PimSqlQuery -ConnectionString $rfJobCs -Sql $sql) } }
    # HEALTH-KIND-1: the daily data health verdict (PIM-DataHealth.ps1). Not in the post-update process: it keeps a state.
    $dhSb = $null
    if ($on -and "$key".Trim() -and $rfJobQ -and -not $PostUpdate) {
        if (-not (Get-Command Get-PimDataHealthFacts -ErrorAction SilentlyContinue)) { $dhLib = Join-Path $PSScriptRoot 'PIM-DataHealth.ps1'; if (Test-Path -LiteralPath $dhLib) { . $dhLib } }
        if ((Get-Command Get-PimDataHealthFacts -ErrorAction SilentlyContinue) -and (Test-PimDataHealthOn -Value (Get-PimUplinkSwitchText -Name 'HEALTH'))) {
            $rfJobRuns = $null; if ($runsRead) { $rfJobRuns = [object[]]@($runs) }
            $dhSb = { Get-PimDataHealthFacts -Query $rfJobQ -GetSetting $rfJobGet -Runs $rfJobRuns -NowUtc $rfJobNow }
        }
    }

    # RELEASE-CONTROL 5 (a): the daily release evidence (PIM-ReleaseEvidence.ps1). Not in the post-update process: it keeps a state.
    if ($rfJobQ -and -not $PostUpdate) {
        if (-not (Get-Command Get-PimReleaseEvidence -ErrorAction SilentlyContinue)) { $reLib = Join-Path $PSScriptRoot 'PIM-ReleaseEvidence.ps1'; if (Test-Path -LiteralPath $reLib) { . $reLib } }
        if (Get-Command Get-PimReleaseEvidence -ErrorAction SilentlyContinue) { $rfJob['ReleaseEvidence'] = { Get-PimReleaseEvidence -GetSetting $rfJobGet -SetSetting $rfJobSet -Query $rfJobQ -Version $rfJobVer -NowUtc $rfJobNow } }
    }

    # R4-05 (review round 1, Invardia soft fields): which bundle the LAST successful pull of a managed tenant read -- bundleKind +
    # bundleKindAtUtc, both or neither (Get-PimUplinkBundleKindFields: not managed / nothing recorded / an unknown value = left out)
    $rfJobBk = $null
    if ($on -and "$key".Trim()) { try { $rfJobBk = Get-PimUplinkBundleKindFields -Stored (& $rfJobGet 'DownlinkBundleKind') -ScenarioRole $scRole } catch { $rfJobBk = $null } }
    if ($rfJobBk) {
        $rfJob['bundleKind'] = { "$($rfJobBk['bundleKind'])" }
        $rfJob['bundleKindAtUtc'] = { "$($rfJobBk['bundleKindAtUtc'])" }
    }

    # FRAMEWORK-RELEASE-1 point 5: the framework release this build is built to, and the shared components it carries
    $rfJob['FrameworkRelease'] = { $rfFr = Get-PimFrameworkRelease; if ($rfFr) { $rfFr } }
    $rfJob['SharedComponents'] = { Get-PimSharedComponentVersions }

    # HEARTBEAT-FIELDS Sources / Warnings: OFF (PIM_UPLINK_SOURCES / PIM_UPLINK_WARNINGS = 1 switches one on) until Invardia's PIM contract takes them
    $rfJobFails = $engFails
    if (Test-PimUplinkOptInOn -Name 'Warnings') { $rfJob['Warnings'] = { $rfW = New-PimUplinkWarningsField -Failures $rfJobFails; if ($null -ne $rfW) { @{ list = $rfW } } } }
    if ($rfJobQ -and (Test-PimUplinkOptInOn -Name 'Sources')) { $rfJob['Sources'] = { $rfS = New-PimUplinkSourcesField -Header (@(& $rfJobQ (Get-PimUplinkSecurityHeaderSql)) | Select-Object -First 1); if ($null -ne $rfS) { @{ list = $rfS } } } }

    # SUPPORT-CLOSE-READ-1: what THIS run read in the group that administers the SQL server, from memory (never from the store). OFF until Invardia takes it
    if ($sgRep -and $sgSend) { $rfJobSg = $sgRep.block; $rfJob['SupportGroup'] = { $rfJobSg } }

    # LICENCE-USAGE-1: the managed admins against the licence's cap
    $rfJobLic = $lic; $rfJobTid = $tid
    if ($rfJobQ -and (Get-Command New-PimUplinkLicenceUsageField -ErrorAction SilentlyContinue)) { $rfJob['LicenceUsage'] = { New-PimUplinkLicenceUsageField -License $rfJobLic -TenantId $rfJobTid -Rows @(& $rfJobQ (Get-PimUplinkLicenceUsageSql)) -RowsRead $true -NowUtc $rfJobNow } }

    # PIM 100.116 / framework 4.1b: supportSqlAccess -- ON by default (it only reads; PIM_Telemetry_SupportSqlAccess = 0/off/
    # false/no switches it off); identified only. A PLAIN scriptblock (dynamic scope; every name it reads starts with ssaJob),
    # invoked by the cycle ONLY when the identified heartbeat is due. The engine's OWN identity (Invoke-PimRest: the managed
    # identity in a container), the PIM database connection this job already uses -- no new right. Time-bounded: no retry on
    # 429 / 5xx, each call at most 15 s (twice on a timeout), the whole check at most Get-PimUplinkSupportSqlAccessBudgetSec.
    # The state of the support access after this run's sweep ($jitState, read at the start of the job) goes along in supportSqlAccess.
    $ssaSb = $null
    if ($on -and "$key".Trim() -and (Test-PimUplinkSupportSqlAccessOn) -and (Get-Command Invoke-PimRest -ErrorAction SilentlyContinue) -and -not $PostUpdate) {
        $ssaJobCs = $cs; $ssaJobNow = $NowUtc; $ssaJobJit = $jitState
        $ssaJobGroup = 'grp-pim-sql-admins'
        try { if (Get-Command Get-PimInstallName -ErrorAction SilentlyContinue) { $ssaJobGroup = "$(Get-PimInstallName -Role sqlAdminGroup)".Trim() } elseif ("$($env:PIM_SQL_ADMIN_GROUP)".Trim()) { $ssaJobGroup = "$($env:PIM_SQL_ADMIN_GROUP)".Trim() } } catch { }
        if (-not $ssaJobGroup) { $ssaJobGroup = 'grp-pim-sql-admins' }
        # This file reads NO ARM (Test-PimUplink EP18; PIM-SupportGroup.ps1 reads the administrator), so the group is
        # the install's SQL admin group BY NAME (the name the install recorded; the -Arm seam stays for a caller that may).
        $ssaSb = {
            $ssaJobPrevTo = $global:PIM_RestTimeoutSec
            try {
                $global:PIM_RestTimeoutSec = 15
                $ssaG = { param($M, $P, $B) Invoke-PimRest -Method $M -Url "https://graph.microsoft.com/beta$P" -Body $B -Resource 'graph' -MaxRetry 0 }
                $ssaQ = $null; if (Get-Command Invoke-PimSqlScalar -ErrorAction SilentlyContinue) { $ssaQ = { param($q) Invoke-PimSqlScalar -ConnectionString $ssaJobCs -Sql $q } }
                $ssaR = Get-PimUplinkSupportSqlAccess -Graph $ssaG -Arm $null -Sql $ssaQ -ServerPath '' -GroupName $ssaJobGroup -NowUtc $ssaJobNow -JitState $ssaJobJit
                foreach ($ssaWhy in @($ssaR.reasons)) { Write-Host "  [uplink] supportSqlAccess: $ssaWhy" -ForegroundColor DarkGray }
                $ssaR.field
                if ($ssaR.sqlGroup) { $ssaR.sqlGroup }
            } finally { $global:PIM_RestTimeoutSec = $ssaJobPrevTo }
        }
    }
    # PIM 100.70 / framework 8.14: the real GET for Invardia's environment name (one call per landed identified heartbeat,
    # 15 s, no retry); -WhatIf = no read at all.
    $envNameXport = $null
    if (-not $WhatIf) { $envNameXport = { param($Uri, $Headers, $TimeoutSec) Invoke-PimInvardiaEnvironmentHttp -Uri $Uri -Headers $Headers -TimeoutSec $TimeoutSec } }
    # OPEN-13 / framework "Pipeline.longRun on the heartbeat": the engine run going now and its length against its usual one,
    # else the last run's outcome + when it ended, else idle (PIM-PipelineLongRun.ps1) -- on EVERY identified heartbeat, from
    # the run history this job already read (not read = no field) + the scheduler locks' progress marks (one
    # pim.Settings read). REPORT ONLY: nothing is stopped. PIM_UPLINK_PIPELINE (AUTO = rings 0-3); identified only.
    $plField = $null
    if ($on -and "$key".Trim() -and $runsRead -and (Get-Command New-PimUplinkPipelineField -ErrorAction SilentlyContinue) -and (Test-PimUplinkPipelineOn -Value (Get-PimUplinkSwitchText -Name 'PIPELINE') -Ring $ring)) {
        try {
            $plProg = $null; $plLocks = $null; $plUnread = ''
            if (Get-Command Get-PimSchedulerLocksRaw -ErrorAction SilentlyContinue) {
                try { $plRaw = Get-PimSchedulerLocksRaw; if ("$($plRaw.Backend)" -eq 'error') { $plUnread = "$($plRaw.Error)" } else { $plLocks = $plRaw.Map; $plProg = Get-PimLongRunProgressMap -Map $plLocks } } catch { $plProg = $null; $plLocks = $null }
            }
            # STALL-1 (framework 8.18 "STALLED is not died"): every live run that is stalled NOW (no progress for 60 min, or
            # more than twice its usual length) -> Pipeline.stalledSteps (Invardia's Fleet display; its contract is closed, so
            # only { step; sinceUtc; lastProgressUtc }). A state, not an event: on every heartbeat while the stall lasts, gone
            # once the run moves on or ends. The TICKET comes from the stall's one run report (the tick's check registers it,
            # the cycle sends it). REPORT ONLY -- nothing is stopped.
            $plStall = $null
            if ($null -ne $plLocks -and (Get-Command Get-PimStalledRuns -ErrorAction SilentlyContinue)) {
                try {
                    $plAlive = @{}; try { $plAlive = Get-PimAliveExpiredExecutions -Map $plLocks -NowUtc $NowUtc } catch { $plAlive = @{} }
                    $plNames = @(); try { if (Get-Command Get-PimDefaultJobSchedule -ErrorAction SilentlyContinue) { $plNames = [string[]]@(Get-PimDefaultJobSchedule | ForEach-Object { "$($_.name)" }) } } catch { $plNames = @() }
                    $plStall = New-PimUplinkStalledFields -Stalled @(Get-PimStalledRuns -Map $plLocks -NowUtc $NowUtc -Runs $runs -AliveExecutions $plAlive) -ProductJobNames $plNames
                    if ($null -ne $plStall) { foreach ($sr in @($plStall.stalledSteps)) { Write-Host ("  [uplink] stalled: {0} since {1}; reported, not stopped" -f $sr.step, $sr.sinceUtc) -ForegroundColor Yellow } }
                } catch { $plStall = $null; Write-Warning "[uplink] the stalled runs could not be read: $($_.Exception.Message)" }
            }
            # PROGRESS-TICK-1 + TELEMETRY-SAME-1: the step, its done / total and the expected end, from the same locks
            $plSteps = $null; if ($null -ne $plLocks -and (Test-PimPipelineProgressOn -Value (Get-PimUplinkSwitchText -Name 'PROGRESS'))) { try { $plSteps = Get-PimLongRunStepMap -Map $plLocks } catch { $plSteps = $null } }
            # LOCKS-NOT-UNDERSTOOD-1: a Pipeline without stalledSteps reads as "no run stands still". The locks not read = that is not known = no
            # Pipeline in this heartbeat, as when the runs could not be read.
            if ($plUnread) { Write-Host "  [uplink] Pipeline is left out of this heartbeat: whether a run stands still is not known ($plUnread)" -ForegroundColor Yellow }
            else { $plField = New-PimUplinkPipelineField -Runs $runs -UpdateState $us -Progress $plProg -NowUtc $NowUtc -Stalled $plStall -StepMap $plSteps }
            $plNormal = Get-PimPipelineNormalRunMinutes -Runs $runs   # HEARTBEAT-FIELDS v15
            if ($plField -and $null -ne $plNormal) { $plField | Add-Member -NotePropertyName 'normalRunMinutes' -NotePropertyValue ([int]$plNormal) -Force }
            if ($plField -and $plField.PSObject.Properties['longRun'] -and "$($plField.longRun.state)" -ne 'ok') {
                Write-Host ("  [uplink] long run: {0} has run {1} min, usual {2} min ({3}x) -- {4}; reported, not stopped" -f $plField.step, $plField.longRun.ageMin, $plField.longRun.usualMin, $plField.longRun.ratio, $plField.longRun.state) -ForegroundColor Yellow
            }
        } catch { $plField = $null; Write-Warning "[uplink] Pipeline could not be built: $($_.Exception.Message)" }
    }
    # TELEMETRY-SAME-1 (Invardia 2026-11-26, LIVE): LastRun from the run history this job already read (not read = no block);
    # Published = a PLAIN scriptblock (dynamic scope: $pubJobCs, a name nothing in the cycle shadows), invoked by the cycle only
    # when the identified heartbeat is due. PIM_UPLINK_LASTRUN / PIM_UPLINK_PUBLISHED = 0/off switch one off. Identified only.
    # LASTRUN-BY-VERSION-1: LastRunByVersion from the same run history (the newest complete run per version, last 24 h); its own
    # off switch PIM_UPLINK_LASTRUNBYVERSION (ON by default, like LastRun).
    $lastRunField = $null; $publishedSb = $null; $lastRunByVersionField = $null
    if ($on -and "$key".Trim()) {
        if ($runsRead -and (Test-PimUplinkCoreBlockOn -Value (Get-PimUplinkSwitchText -Name 'LASTRUN'))) { try { $lastRunField = New-PimUplinkLastRunField -Runs $runs } catch { $lastRunField = $null; Write-Warning "[uplink] LastRun could not be built: $($_.Exception.Message)" } }
        if ($runsRead -and (Test-PimUplinkCoreBlockOn -Value (Get-PimUplinkSwitchText -Name 'LASTRUNBYVERSION'))) { try { $lastRunByVersionField = New-PimUplinkLastRunByVersionField -Runs $runs -NowUtc $NowUtc } catch { $lastRunByVersionField = $null; Write-Warning "[uplink] LastRunByVersion could not be built: $($_.Exception.Message)" } }
        if ((Test-PimUplinkCoreBlockOn -Value (Get-PimUplinkSwitchText -Name 'PUBLISHED')) -and (Get-Command Invoke-PimSqlQuery -ErrorAction SilentlyContinue)) {
            $pubJobCs = $cs
            $publishedSb = { Get-PimUplinkPublished -Query { param($sql) @(Invoke-PimSqlQuery -ConnectionString $pubJobCs -Sql $sql) } }
        }
    }
    # FULL-RUN-REPORT-1: a full run Invardia has not accepted yet goes first (only while LastRun is sent at all)
    if ($null -ne $lastRunField) {
        $lrSend = Resolve-PimUplinkLastRunToSend -Runs $runs -LastRun $lastRunField -LastRunByVersion $lastRunByVersionField -GetSetting $get -NowUtc $NowUtc
        $lastRunField = $lrSend.LastRun; $lastRunByVersionField = $lrSend.LastRunByVersion
    }
    $r = Invoke-PimUplinkCycle -GetSetting $get -SetSetting $set -CreateSetting $create -Send $send -Enabled $on -InstallKey $key -Version $ver -Ring $ring `
            -Runs $runs -License $lic -ProHere $proHere -TenantId $tid -RuntimeIdentity $rid -NowUtc $NowUtc -PauseMs $pause @cyc `
            -SetupEnabled $setupOn -SetupFacts $facts -SetupExtended (Test-PimUplinkSetupExtended) -SqlSpace $sqlSpace -AssetCounts $assets -Endpoints $endpoints -ResourceGroup $instRg -AdoptionCounts $adoption `
            -ScenarioRole $scRole -ManagingTenantId $mgTid -EngineFailures $engFails -UpdateRun $updRun -Causes $causesOn -CauseDetail $causeDetail -LicenceProbe $licProbe -HybridAd $hyAd `
            -SupportConsent { & $get 'SupportConsentState' } `
            -ReleaseControl $rcOn -ReleaseControlFields $rcFields -ScopeStability $ssField -StateFields $stateSb -RuleFields $rfJob -DataHealth $dhSb -SupportSqlAccess $ssaSb -Pipeline $plField -CountsAsOf $countsAsOfSb -LastRun $lastRunField -LastRunByVersion $lastRunByVersionField -Published $publishedSb `
            -EnvironmentName (Test-PimUplinkEnvironmentNameOn) -EnvironmentTransport $envNameXport -CountFailedCycle (($MaxPerCycle -le 0) -and -not $PostUpdate)
    # PIM 100.75: a failed send / an install that should be identified but is anonymous = a WARNING run (never a failure).
    $rawKey = ''; try { $rawKey = "$(& $get 'InvardiaInstallKey')".Trim() } catch { $rawKey = '' }
    $claimSt = $null; try { $claimSt = & $get 'InstallKeyClaimState'; if ($claimSt -is [string]) { $claimSt = $claimSt | ConvertFrom-Json } } catch { $claimSt = $null }
    $licReg = [bool]$proHere
    if (-not $licReg -and $lic) { try { $licReg = [bool]("$($lic.Status)" -in @('Valid', 'Grace')) } catch { } }
    $w = Get-PimUplinkDeliveryWarning -Enabled $on -Cycle $r -StoredKeyRaw $rawKey -ResolvedKey "$key" -LicenceRegistered $licReg -ClaimState $claimSt
    $detail = "Invardia support link: $($r.message)"  # SUPPORT-LINK-1 point 1 (the Jobs page detail a customer reads)
    if ($w.warning) { $detail += " -- WARNING: $($w.reason)" }
    # UPLINK-QUIET: fewer than 3 failed cycles in a row = an ok run; the detail says it is retried
    if ("$($w.info)".Trim()) { $detail += " -- $($w.info)" }
    # SEC-92 ALIGN: every open / close / sweep reaches Invardia in this run's report; one that needs a look is a WARNING run
    if ($jitSweep -or $jitState) {
        $detail += " -- $(Get-PimSupportJitStateSummary -Sweep $jitSweep -State $jitState)"
        if (Test-PimSupportJitNeedsLook -Sweep $jitSweep -State $jitState) {
            $w = [pscustomobject]@{ warning = $true; kind = $(if ($w.warning) { "$($w.kind)+support-access" } else { 'support-access' }); summary = $(if ($w.warning -and "$($w.summary)".Trim()) { "$($w.summary); support access needs a look" } else { 'support access needs a look' }); reason = "$($w.reason)" }
            $detail += ' -- WARNING: support access needs a look'
        }
    }
    # SUPPORT-CLOSE-READ-1: only whether the block arrived is kept, for the page; nothing of the reading in this run's result. Without this
    # installation's key a heartbeat names nobody and carries no block: then nothing arrived
    if ($sgRep -and $sgSend -and $r.heartbeat -and "$($r.mode)" -eq 'identified' -and @($r.additiveHeldFields) -notcontains 'SupportGroup') { Update-PimSupportGroupKept -ConnectionString $cs -Reading $sgRep -ToInvardia $true -Sent $true }
    # OPEN-01: the UPDATER's last decision from Invardia's consent channel (pim.Settings SupportConsentState) reaches Invardia
    # in this run's report. Information only: the engine reads it, it never applies consent (framework "SUPPORT ACCESS" point 2).
    try {
        $scRec = & $get 'SupportConsentState'; if ($scRec -is [string] -and "$scRec".Trim().StartsWith('{')) { $scRec = "$scRec" | ConvertFrom-Json }
        if ($scRec -and "$($scRec.action)") {
            $detail += " -- support consent ($($scRec.atUtc)): $($scRec.consent), session $($scRec.session) -> $($scRec.action)$(if ("$($scRec.action)" -ne 'nothing') { " $($scRec.result)" })"
            if ("$($scRec.result)" -in @('failed', 'pending')) { $detail += " ($("$($scRec.detail)".Trim()))" }
        }
    } catch { }
    [pscustomobject]@{ ran = [bool]$r.ran; whatIf = [bool]$WhatIf; detail = $detail
                       warning = [bool]$w.warning; warningKind = "$($w.kind)"; warningSummary = "$($w.summary)"; heartbeat = [bool]$r.heartbeat }
}

# ---- 3.1.72 K2 -- THE POST-UPDATE HEARTBEAT (framework UPLINK-SLOT-1: "after an update the install's first report goes out AT
# ONCE, not on the next cadence tick") ---------------------------------------------------------------------------------------
# The heartbeat is the tick's hourly job; after a roll Invardia waited up to ~60 min for the new version (3.1.71 ring-1 smoke,
# Invardia 2026-11-27). The updater (tools/pim-engine/update-job-entry.ps1, normal + image-only path) calls THIS as its LAST
# step after a successful roll (⛔ SUPERSEDED 2026-11-27, SEC-PATCH-PIPELINE-1 pt 8: "and the security image job
# (secupdate-job-entry.ps1, after its swap)" -- that job is deleted): ONE heartbeat through the
# uplink job's own code (Invoke-PimUplinkJob -PostUpdate: the same records, the same UplinkState watermarks, a flush budget
# of 5 records, one round, no pause -- the alert flush's shape), named with the version the install now runs.
function Get-PimUplinkPostUpdateDecision {
    <# PURE. Does this run send the post-update heartbeat? ONLY when it moved the Manager (the web app) to a new image and the
       Manager is not unhealthy (-Healthy $false). Nothing rolled (already on the image: a quiet run, the follow-up run on the
       new updater) = none -- the hourly heartbeat stays as it is. @{ send; reason } #>
    param([bool]$ManagerRolled = $false, [AllowNull()][object]$Healthy = $null)
    if (-not $ManagerRolled) { return @{ send = $false; reason = 'nothing rolled in this run (the Manager was already on the image)' } }
    if ($Healthy -is [bool] -and -not $Healthy) { return @{ send = $false; reason = 'the Manager is not healthy on the new image' } }
    return @{ send = $true; reason = 'the Manager rolled to a new image in this run' }
}

function Get-PimUplinkJobLibraries {
    <# PURE. LITERAL. The engine/_shared files the uplink job reads through (the tick loads them); file -> one function it
       defines, so a file already loaded in the calling process is not loaded twice. #>
    return [ordered]@{
        'PIM-FeatureCatalog.ps1'  = 'Test-PimFeatureAvailable'      # telemetry.uplink / telemetry.setup (+ PIM-License.ps1: Get-PimLicense)
        'PIM-Scheduler.ps1'       = 'Get-PimJobRunHistory'          # run history, schedule, scheduler state
        'PIM-JobLanes.ps1'        = 'Get-PimSchedulerLocksRaw'      # locks (Pipeline, stalled runs, the uplink-running check)
        'PIM-JobAlert.ps1'        = 'Test-PimUplinkJobRunningNow'   # the uplink job running now in the tick = it sends itself
        'PIM-UplinkSetup.ps1'     = 'Get-PimSetupFacts'
        'PIM-ScenarioProfile.ps1' = 'Get-PimActiveScenario'
        'PIM-LicenceRequest.ps1'  = 'Resolve-PimInvardiaInstallId'
        'PIM-InvardiaUpdate.ps1'  = 'Get-PimCommunityContactGate'
        'PIM-GuardLimits.ps1'     = 'Get-PimGuardStrictState'
        'PIM-ReleaseControl.ps1'  = 'Get-PimReleaseModeWindow'
        'PIM-UplinkAlert.ps1'     = 'Select-PimUplinkAlertsDue'
        'PIM-FailureCatalog.ps1'  = 'Get-PimFailureCodeInfo'        # UPLINK-CAUSES: the codes of the post-update flush's reports
    }
}

function Send-PimUplinkPostUpdateHeartbeat {
    <#
      3.1.72 K2. ONE heartbeat at once after a successful roll. BOUNDED: never throws, never changes the caller's outcome or
      exit code -- every failure is ONE line (-Log) and @{ sent = $false }. Skipped, with its line: no valid -Version, the
      uplink job running in the tick right now (it reports itself; the next tick on the new version sends at once anyway,
      UPLINK-SLOT-1 c), telemetry off (nothing is sent; never an opt-out from here).
      -Version: the version (or the image) the install runs NOW. -By: 'updater' (the line only).
      FIXED 2026-11-27 (3.1.72 review A5 + B5): the cycle holds the uplink job's OWN single-writer lock 'job:uplink' (the same
      Request-PimAreaLocks the tick takes for the uplink job, PIM-Scheduler.ps1; own slot, no lane cap), released at the end;
      a lock that cannot be taken (the tick's uplink holds it, or the lock store cannot be read) = NOT sent, one line -- two
      cycles never write UplinkState at once. The job runs with -CountFailedCycle $false (Invoke-PimUplinkJob -PostUpdate): a
      post-update send that fails never counts as a failed hourly cycle.
      Seams: -Job { param($Version) } (default Invoke-PimUplinkJob -PostUpdate -Version $Version -MaxPerCycle 5 -PauseMs 0),
      -Running { } (default Test-PimUplinkJobRunningNow), -Load { } (default: Get-PimUplinkJobLibraries, dot-sourced HERE so the
      job below sees them), -Lock { } -> @{ ok; reason } and -Unlock { } (default: Request-PimAreaLocks / Remove-PimAreaLocks on
      'job:uplink'), -Log { param($Line) }. Returns @{ sent; reason }.
    #>
    param([AllowEmptyString()][string]$Version = '', [string]$By = 'updater', [AllowNull()][object]$EngineFact = $null, [AllowNull()][scriptblock]$Job = $null,
          [AllowNull()][scriptblock]$Running = $null, [AllowNull()][scriptblock]$Load = $null, [AllowNull()][scriptblock]$Log = $null,
          [AllowNull()][scriptblock]$Lock = $null, [AllowNull()][scriptblock]$Unlock = $null)
    $puOut = [ordered]@{ sent = $false; reason = '' }
    $puHeld = $false
    $puOwner = "post-update:${By}:$(if ("$($env:CONTAINER_APP_JOB_EXECUTION_NAME)".Trim()) { "$($env:CONTAINER_APP_JOB_EXECUTION_NAME)".Trim() } else { [guid]::NewGuid().ToString('N').Substring(0, 12) })"
    $puRunId = [guid]::NewGuid().ToString('N')
    $puSay = { param($l) try { if ($Log) { & $Log $l } else { Write-Host "  $l" -ForegroundColor DarkGray } } catch { } }
    try {
        $puVer = ConvertTo-PimUplinkVersionText "$Version"
        if (-not $puVer) { $puOut.reason = "no valid version ('$Version')"; & $puSay "post-update heartbeat ($By): not sent -- $($puOut.reason)"; return [pscustomobject]$puOut }
        if ($Load) { . $Load }
        else {
            $puLibs = Get-PimUplinkJobLibraries
            foreach ($puLib in @($puLibs.Keys)) {
                if (Get-Command $puLibs[$puLib] -ErrorAction SilentlyContinue) { continue }
                $puPath = Join-Path $PSScriptRoot $puLib
                if (Test-Path -LiteralPath $puPath) { . $puPath }
            }
        }
        $puRun = $false
        try { $puRun = [bool]$(if ($Running) { & $Running } elseif (Get-Command Test-PimUplinkJobRunningNow -ErrorAction SilentlyContinue) { Test-PimUplinkJobRunningNow } else { $false }) } catch { $puRun = $false }
        if ($puRun) { $puOut.reason = 'the uplink job is running in the tick now -- its next run on the new version reports at once'; & $puSay "post-update heartbeat ($By): not sent -- $($puOut.reason)"; return [pscustomobject]$puOut }
        # 3.1.72 review A5 + B5: the uplink's single-writer lock for the whole cycle; not taken = not sent
        $puLk = $null
        try {
            if ($Lock) { $puLk = & $Lock }
            elseif (Get-Command Request-PimAreaLocks -ErrorAction SilentlyContinue) {
                $puLr = Request-PimAreaLocks -Owner $puOwner -Areas @('job:uplink') -Job 'uplink' -RunId $puRunId -NowUtc ([datetime]::UtcNow) -TtlMinutes 15 -Cap 0
                $puLk = @{ ok = [bool]$puLr.ok; reason = $(if ($puLr.conflict) { "the uplink lock (job:uplink) is held by $("$($puLr.conflict.job)" -replace '^job:', '')" } elseif (-not $puLr.ok) { "the uplink lock (job:uplink) cannot be taken: $($puLr.error)" } else { '' }) }
            } else { $puLk = @{ ok = $false; reason = 'the lock store (PIM-JobLanes.ps1) is not loaded -- the uplink lock cannot be taken' } }
        } catch { $puLk = @{ ok = $false; reason = "the uplink lock (job:uplink) cannot be taken: $((("$($_.Exception.Message)") -split "`n")[0])" } }
        $puLk = @($puLk) | Where-Object { $null -ne $_ } | Select-Object -Last 1
        if (-not ($puLk -and $puLk.ok)) { $puOut.reason = "$(if ($puLk -and "$($puLk.reason)") { $puLk.reason } else { 'the uplink lock (job:uplink) cannot be taken' }) -- the tick's next uplink run on the new version reports"; & $puSay "post-update heartbeat ($By): not sent -- $($puOut.reason)"; return [pscustomobject]$puOut }
        $puHeld = $true
        $puR = if ($Job) { & $Job $puVer } else { Invoke-PimUplinkJob -PostUpdate -Version $puVer -MaxPerCycle 5 -PauseMs 0 -EngineFact $EngineFact }
        $puR = @($puR) | Where-Object { $null -ne $_ } | Select-Object -Last 1
        $puOut.sent = [bool]($puR -and $puR.PSObject.Properties['heartbeat'] -and $puR.heartbeat)
        $puOut.reason = "$(if ($puR -and $puR.PSObject.Properties['detail']) { $puR.detail } else { 'no answer' })"
        & $puSay "post-update heartbeat ($By): $(if ($puOut.sent) { "sent for $puVer" } else { 'not sent' }) -- $($puOut.reason)"
    } catch {
        $puOut.sent = $false; $puOut.reason = "$((("$($_.Exception.Message)") -split "`n")[0])"
        & $puSay "post-update heartbeat ($By): not sent -- $($puOut.reason) (the update is not affected)"
    } finally {
        if ($puHeld) {
            try { if ($Unlock) { [void](& $Unlock) } elseif (Get-Command Remove-PimAreaLocks -ErrorAction SilentlyContinue) { [void](Remove-PimAreaLocks -Owner $puOwner -RunId $puRunId) } } catch { & $puSay "post-update heartbeat ($By): the uplink lock was not released ($((("$($_.Exception.Message)") -split "`n")[0])) -- it lapses after 15 min" }
        }
    }
    return [pscustomobject]$puOut
}
