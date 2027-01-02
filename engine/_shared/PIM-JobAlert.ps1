<#
  PIM-JobAlert.ps1 -- "a failed job run raises an alert", wherever the run happened.

  ALERT-01. Before this, `engine-failure` had exactly two producers, and both were
  Manager REQUEST paths: POST /api/jobs/run (a human clicking Run on the Jobs tab)
  and the "send a test alert" button. PIM-Scheduler.ps1 -- which owns
  Invoke-PimSchedulerTick and actually runs due jobs -- never called
  Send-PimManagerAlert at all.

  So a job that failed on a SCHEDULED tick raised nothing. Alerting worked when you
  were already watching and was silent when you were not, which is the exact inverse
  of what "Email notifications for engine-failure" promises.

  THE FIX IS WHERE, NOT WHAT. The alert now fires from Write-PimJobRunRecord -- the
  single choke point every route to a finished run passes through (tick, trigger,
  force-start) -- instead of from one call site in one handler. Alerting stops being
  a property of HOW the job was launched.

  TWO THINGS THIS DELIBERATELY DOES NOT DO:

  1. It does not alert on 'skipped' or 'unimplemented'. BUG-92 and BUG-114 both came
     from collapsing those into 'failed'; BUG-92 put six job types permanently red on
     a healthy deployment. Re-making that mistake here would turn it into recurring
     EMAIL to the operator every tick, which is worse than a red count in a tab.
     Only status 'failed' is alert-worthy.

  2. It never throws. It is called after the run record is already persisted, so an
     alerting failure must not lose the run history or break the tick. Losing an
     alert is bad; losing the record of the run is worse.

  PS 5.1-safe (no ternary, no ??). The decision half is PURE and time-injectable so
  it can be tested without a mail path, a store, or a clock.
#>

Set-StrictMode -Off
# 100.40 (f) / framework 12.16: the Alerting event defaults + the person-set read (Get-PimJobAlertingConfig).
if (-not (Get-Command Get-PimSettingEffective -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-SettingDefaults.ps1') }

# ---------------------------------------------------------------------------
# PURE: is this finished run alert-worthy, and what should the alert say?
# ---------------------------------------------------------------------------
function Get-PimJobFailureAlert {
    <#
      Input is the run record Write-PimJobRunRecord just built (or anything with the
      same shape). Output:
        @{ fire; event; title; detail; dedupeScope }
      No I/O, no clock -- so the caller's tests do not need either.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Run)

    $out = [ordered]@{ fire = $false; event = 'engine-failure'; title = ''; detail = ''; reason = '' }

    $status = "$(Get-PimJobAlertField -Item $Run -Name 'status')".Trim().ToLowerInvariant()
    $name   = "$(Get-PimJobAlertField -Item $Run -Name 'name')".Trim()
    $type   = "$(Get-PimJobAlertField -Item $Run -Name 'type')".Trim()
    $detail = "$(Get-PimJobAlertField -Item $Run -Name 'detail')".Trim()
    $scope  = "$(Get-PimJobAlertField -Item $Run -Name 'scope')".Trim()
    # UPLINK-QUIET: the label a person reads ('uplink' -> 'Invardia support link'); the job's own name decides everything else
    $label  = Get-PimJobAlertDisplayName -Run $Run

    # §100.45: THROTTLED (Microsoft rate-limited / was unavailable, nothing applied) is NORMAL and retried by the next run --
    # never mailed, EXCEPT the one run where the streak crossed the "PIM cannot handle it" line (throttleAlert, set by
    # Set-PimRunThrottleState): then ONE mail that the job is STUCK, not that it failed.
    if ($status -eq 'throttled') {
        $esc = Get-PimJobAlertField -Item $Run -Name 'throttleAlert'
        if (-not ($null -ne $esc -and [bool]$esc) -or -not $name) {
            $out.reason = if ("$(Get-PimJobAlertField -Item $Run -Name 'transientKind')" -eq 'service') { 'a Microsoft service did not answer, retried on the next run, not alerted' } else { 'throttled by Microsoft -- retried on the next run, not alerted' }
            return $out
        }
        $n = 0; try { $n = [int](Get-PimJobAlertField -Item $Run -Name 'throttleCount') } catch { $n = 0 }
        $since = "$(Get-PimJobAlertField -Item $Run -Name 'throttleSinceUtc')".Trim()
        $out.fire  = $true
        $sw = Get-PimThrottleStuckWords -Run $Run
        $out.title = "Job '$label' is STUCK: $($sw.title) for $n run(s) in a row"
        $bits = New-Object System.Collections.Generic.List[string]
        $bits.Add("$($sw.every) since $since, so the job has not completed for that long. PIM retries it on every run; this mail is sent once per streak.")
        if ($detail) { $bits.Add("Last answer: $detail") }
        if ($type)   { $bits.Add("type=$type") }
        if ($scope)  { $bits.Add("scope=$scope") }
        $out.detail = ($bits.ToArray() -join ' ')
        return $out
    }
    # PIM 100.75: a WARNING run (the uplink: telemetry not delivered / anonymous on a licensed install) is NOT a failure
    # (framework 12.18 / 12.21) -- but someone must learn of it, ONCE A DAY at most. The alert's title and detail are the
    # run's STABLE summary (no counts, no times), so the identical-alert debounce (Invoke-PimJobRunAlert, 1440 min) holds
    # every repeat for a day; the changing specifics (Invardia's field list, the transport error) go in the mail's headline.
    if ($status -eq 'warning') {
        $sum = "$(Get-PimJobAlertField -Item $Run -Name 'warningSummary')".Trim()
        # UPLINK-QUIET (owner 2026-11-10): telemetry to Invardia not delivered is NEVER mailed to the customer -- Invardia sees
        # the missing heartbeat on its own side. Only a warning whose every kind is 'send-failed'; another kind beside it
        # (key-missing ...) still mails through its own summary sentence.
        $wk = @("$(Get-PimJobAlertField -Item $Run -Name 'warningKind')".Split('+') | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ })
        if ($wk.Count -and -not @($wk | Where-Object { $_ -ne 'send-failed' }).Count) { $out.reason = 'telemetry to Invardia not delivered -- shown on the Jobs page, never mailed to the customer'; return $out }
        if (-not $name -or -not $sum) { $out.reason = 'warning without a summary -- shown on the Jobs page, not mailed'; return $out }
        $out.fire  = $true
        $out.title = "Job '$label' WARNING"
        $out.detail = "$sum$(if ($type) { " type=$type" })"
        return $out
    }
    # ONLY a real failure -- or a HOLD (71.13): a safety breaker stopped a change set and it needs an
    # operator's approval, so someone must be told. 'skipped' (out of scope for this deployment) and
    # 'unimplemented' (a placeholder handler) are neither -- see the header.
    if ($status -notin @('failed', 'held')) {
        $out.reason = "status '$status' is not a failure"
        return $out
    }
    if (-not $name) {
        $out.reason = 'run record has no job name'
        return $out
    }
    # Held only by the administrator check: that check mails by itself (who waits, and what to do), so the job sends no second mail.
    if ($status -eq 'held' -and $detail -match '\[(LAST-GLOBAL-ADMIN|ADMIN-CHECK-RETRY|EMERGENCY-UNNAMED)\]' -and $detail -notmatch '(?i)PlanHash\s+[0-9a-f]{64}') {
        $out.reason = 'held by the administrator check, which sends its own mail'
        return $out
    }

    $out.fire  = $true
    $out.title = if ($status -eq 'held') { "Job '$label' HELD -- needs approval" } else { "Job '$label' FAILED" }
    $bits = New-Object System.Collections.Generic.List[string]
    if ($detail) { $bits.Add($detail) }
    if ($type)   { $bits.Add("type=$type") }
    if ($scope)  { $bits.Add("scope=$scope") }
    # The trigger flag is what tells an operator whether anyone was watching -- a
    # scheduled failure at 03:00 reads very differently from one they just clicked.
    $trigRaw = Get-PimJobAlertField -Item $Run -Name 'trigger'
    $isTrigger = $false
    if ($null -ne $trigRaw) { $isTrigger = [bool]$trigRaw }
    if ($isTrigger) { $bits.Add('(triggered run)') } else { $bits.Add('(scheduled run)') }
    $out.detail = ($bits.ToArray() -join ' ')
    return $out
}

function Get-PimThrottleStuckWords {
    <# PURE. THROTTLE-TRUE-WORDS-1: the words of the one STUCK mail by what the streak was (throttleStreakKind, else the run's own
       transientKind): throttled = only rate limits; service = a Microsoft service did not answer; mixed = both. #>
    param([Parameter(Mandatory)][object]$Run)
    $k = "$(Get-PimJobAlertField -Item $Run -Name 'throttleStreakKind')".Trim().ToLowerInvariant()
    if (-not $k) { $k = "$(Get-PimJobAlertField -Item $Run -Name 'transientKind')".Trim().ToLowerInvariant() }
    switch ($k) {
        'service' { return @{ title = 'a Microsoft service did not answer'; every = 'A Microsoft service did not answer in any run'; problem = 'a Microsoft service does not answer'
                              todo = 'Nothing now, PIM Manager keeps retrying. If it lasts, check the Microsoft service health' } }
        'mixed'   { return @{ title = 'Microsoft throttled it or did not answer'; every = 'Microsoft throttled or did not answer every run'; problem = 'Microsoft throttles it or does not answer'
                              todo = 'Nothing now, PIM Manager keeps retrying. If it lasts, check the Microsoft service health' } }
    }
    return @{ title = 'Microsoft has throttled it'; every = 'Microsoft throttled every run'; problem = 'Microsoft keeps throttling it'
              todo = 'Nothing now, PIM Manager keeps retrying. If it lasts, spread the job schedule on the Jobs page' }
}

function Get-PimJobAlertMailParts {
    <#
      The mail parts for a job alert: @{ title; headline; detailHtml; actionHtml; skip }. Never throws.
      * FAILED -> the run's detail, HTML-encoded; the next step in words.
      * HELD   -> each held plan named in the run's detail ("-Provider <p> -PlanHash <h>"), read back from its hold
                  record (Get-PimPolicyMassHold) and rendered by Format-PimPolicyHoldMail. When every one of those
                  plans was ALREADY mailed by the engine's own hold alert in this process ($global:PimPolicyHoldAlerted,
                  set by Write-PimPolicyMassHoldAlert), skip = $true: one mail per hold, not two for the same event.
    #>
    param([Parameter(Mandatory)][object]$Alert, [object]$Run)
    $enc = { param($t) [System.Net.WebUtility]::HtmlEncode("$t") }
    $status = "$(Get-PimJobAlertField -Item $Run -Name 'status')".Trim().ToLowerInvariant()
    # UPLINK-QUIET: every sentence below names the job by its label ('uplink' -> 'Invardia support link')
    $name   = Get-PimJobAlertDisplayName -Run $Run
    # PIM 100.105: who / status / problem / todo are the alert table's own rows (plain text, one line each). "Held back" only
    # for a change a safety check paused on purpose, "Error" only for a job that could not do its work.
    $out = [ordered]@{ title = "$($Alert.title)"; headline = ''; detailHtml = (& $enc "$($Alert.detail)"); actionHtml = ''; skip = $false
                       who = 'Not known'; status = 'Warning'; problem = ''; todo = '' }
    if ($status -eq 'throttled') {
        $out.who = 'Customer'; $out.status = 'Warning'
        $sw = Get-PimThrottleStuckWords -Run $Run
        $out.problem = "The job '$name' has not completed for a long time: $($sw.problem)"
        $out.todo = $sw.todo
        $out.headline = "The job '$name' is stuck: $($sw.problem), so it has not completed for a long time."
        $out.actionHtml = 'Nothing is broken in your setup and PIM keeps retrying. If it does not recover, spread the job cadence (Jobs &rsaquo; Job schedule) or check the Microsoft service health. Open the PIM Manager, <b>Jobs &rsaquo; Engine logs &amp; errors</b>, for the runs.'
        return [pscustomobject]$out
    }
    if ($status -eq 'warning') {
        $out.who = 'Not known'; $out.status = 'Warning'
        $out.problem = "The job '$name' ran, but with a warning"
        $out.todo = 'Open the Jobs page: the job is shown amber with the reason'
        # PIM 100.75: the specifics (they change from run to run) are in the headline -- not part of the debounce key.
        # SUPPORT-CLOSE-READ-1: what follows about the end of support access (the SQL admin group, the last support decision) is Invardia's: cut, always at the end
        $said = "$(Get-PimJobAlertField -Item $Run -Name 'detail')" -replace '(?s) -- (SQL admin group|support consent \().*$', ''
        $out.headline = "The job '$name' ran, but needs a look: $(& $enc $said)"
        $out.actionHtml = 'Open the PIM Manager, <b>Jobs</b>: the job is shown amber with the reason. This mail is sent at most once a day while it lasts and stops by itself when the job runs clean.'
        return [pscustomobject]$out
    }
    if ($status -ne 'held') {
        $out.who = 'Not known'; $out.status = 'Error'
        # PIM 100.135: plain words, no "FAILED" -- the mail builder adds how many items and each cause with its fix
        $out.problem = "The job '$name' could not finish"
        $out.todo = 'Open Jobs > Engine logs & errors: every failing item is listed with its cause and, where there is one, a fix'
        $out.headline = "The job '$name' could not finish."
        $out.actionHtml = 'Open the PIM Manager, <b>Jobs &rsaquo; Engine logs &amp; errors</b>: every failing item is listed there with its cause and, where there is one, a fix.'
        return [pscustomobject]$out
    }
    $out.who = 'Customer'; $out.status = 'Held back'
    $out.problem = "The job '$name' held back a change set: it waits for approval, nothing was changed"
    $out.todo = 'Open Jobs > Engine logs & errors: approve the held change there, or correct what asked for it'
    try {
        $held = @([regex]::Matches("$($Alert.detail)", '-Provider\s+(\w+)\s+-PlanHash\s+([0-9a-fA-F]{64})') | ForEach-Object { [pscustomobject]@{ provider = $_.Groups[1].Value; hash = $_.Groups[2].Value.ToLowerInvariant() } })
        if ($held.Count) {
            $sentAlready = $global:PimPolicyHoldAlerted
            if ($sentAlready -is [hashtable] -and -not @($held | Where-Object { -not $sentAlready.ContainsKey($_.hash) }).Count) {
                $out.skip = $true; return [pscustomobject]$out
            }
            if ((Get-Command Get-PimPolicyMassHold -ErrorAction SilentlyContinue) -and (Get-Command Format-PimPolicyHoldMail -ErrorAction SilentlyContinue)) {
                $parts = @()
                foreach ($h in $held) {
                    $rec = $null; try { $rec = Get-PimPolicyMassHold -Provider $h.provider } catch { $rec = $null }
                    if ($rec -and "$($rec.planHash)".ToLowerInvariant() -eq $h.hash) { $parts += Format-PimPolicyHoldMail -Hold $rec -Provider $h.provider }
                }
                if ($parts.Count) {
                    $out.headline   = (@($parts | ForEach-Object { $_.headline }) -join ' ')
                    $out.detailHtml = (@($parts | ForEach-Object { $_.detailHtml }) -join '<br><hr>')
                    $out.actionHtml = (@($parts | ForEach-Object { $_.actionHtml }) -join '<br>')
                    $out.title      = "Job '$name': " + (@($parts | ForEach-Object { $_.subject }) -join '; ')
                    $out.problem    = 'Held for approval, nothing was changed: ' + (@($parts | ForEach-Object { "$($_.subject)" -replace '\s+held\s+--\s+needs approval\s*$', '' }) -join ', ')
                    $out.todo       = 'Open Approvals: approve the change set held now, or change the setting if it is not intended'
                    return [pscustomobject]$out
                }
            }
        }
    } catch { }
    $out.headline = "The job '$name' is held: a change set needs your approval before it is applied."
    $out.actionHtml = 'Open the PIM Manager, <b>Jobs &rsaquo; Engine logs &amp; errors</b>: the held change is shown there setting by setting, with the button to approve it.'
    return [pscustomobject]$out
}

function Get-PimJobAlertDisplayName {
    <# The job's label for a person (Get-PimJobDisplayName, PIM-JobLanes.ps1: 'uplink' -> 'Invardia support link'); the
       run's own name when that is not loaded or has no label. Never throws. #>
    param([object]$Run)
    $n = "$(Get-PimJobAlertField -Item $Run -Name 'name')".Trim()
    $t = "$(Get-PimJobAlertField -Item $Run -Name 'type')".Trim()
    try { if (Get-Command Get-PimJobDisplayName -ErrorAction SilentlyContinue) { $l = "$(Get-PimJobDisplayName -Name $n -Type $t)".Trim(); if ($l) { return $l } } } catch { }
    return $n
}

function Get-PimJobAlertField {
    # Tolerant field read -- run records are PSCustomObjects in-process and
    # dictionaries after a store round-trip. PSObject.Properties does NOT see
    # dictionary keys, so check IDictionary first (same rule as the alerting config).
    param([object]$Item, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $Item) { return $null }
    if ($Item -is [System.Collections.IDictionary]) {
        if ($Item.Contains($Name)) { return $Item[$Name] }
        return $null
    }
    $p = $Item.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    return $null
}

# ---------------------------------------------------------------------------
# DISPATCH: raise the alert through whatever sender THIS process has.
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# SETTLING (operator 2026-09-26: "dont send false alarms alerts or alerts during a commit where things are not fully rolled
# out, then it is better to wait until fx all groups are created etc"). A commit is applied over several engine runs --
# groups first, then memberships, owners and policies -- and an item that fails between them is not a problem yet. For
# $script:PimAlertSettleMinutes after the last change to the desired state, failure and drift alerts are HELD (logged, not
# mailed). A failure that is still there after the window is mailed then (it was never sent, so no debounce holds it).
# ALERT-NOT-HELD-LONG-1: only a job that BEGAN to fail within those minutes waits. A job that fails for longer did not fail
# because of the last save, so people who save all day do not keep it quiet. What waits is written on the run, and the next
# tick after the window mails it when the job still fails (Send-PimHeldJobAlerts): a daily job has no next run to do that.
# A HOLD (a safety breaker waiting for approval) is never delayed: the rollout itself waits for it.
# ---------------------------------------------------------------------------
$script:PimAlertSettleMinutes = 45

function Test-PimAlertSettling {
    # PURE. Is a commit at $LastChangeUtc still rolling out at $NowUtc? -FailingSinceUtc = when the trouble began: older than the window = no longer.
    param([AllowNull()][object]$LastChangeUtc, [datetime]$NowUtc = [datetime]::UtcNow, [int]$SettleMinutes = $script:PimAlertSettleMinutes, [AllowNull()][object]$FailingSinceUtc)
    if ($null -eq $LastChangeUtc -or $SettleMinutes -le 0) { return $false }
    if ($FailingSinceUtc -is [datetime] -and ($NowUtc.ToUniversalTime() - $FailingSinceUtc.ToUniversalTime()).TotalMinutes -ge $SettleMinutes) { return $false }
    $lc = ([datetime]$LastChangeUtc).ToUniversalTime()
    $age = ($NowUtc.ToUniversalTime() - $lc).TotalMinutes
    return ($age -ge 0 -and $age -lt $SettleMinutes)
}

function Test-PimJobAlertWaits {
    <#
      Does the alert of this failed run wait for a save that is still being carried out? @{ waits; change }. A hold, a throttled streak, a
      warning and a critical job (the end of an emergency) never wait: see the notes in Invoke-PimJobRunAlert.
    #>
    param([Parameter(Mandatory)][object]$Run)
    $o = @{ waits = $false; change = $null }
    if ("$(Get-PimJobAlertField -Item $Run -Name 'type')".Trim().ToLowerInvariant() -in @(Get-PimAlertCriticalJobTypes)) { return $o }
    if ("$(Get-PimJobAlertField -Item $Run -Name 'status')".Trim().ToLowerInvariant() -in @('held', 'throttled', 'warning')) { return $o }
    $since = Get-PimJobAlertField -Item $Run -Name 'failSinceUtc'
    if (-not "$since".Trim()) { $since = Get-PimJobAlertField -Item $Run -Name 'startedUtc' }
    $since = $(if (Get-Command Get-PimUtcStamp -ErrorAction SilentlyContinue) { Get-PimUtcStamp $since } else { $null })
    $o.change = Get-PimLastDesiredChangeUtc
    $o.waits = [bool](Test-PimAlertSettling -LastChangeUtc $o.change -FailingSinceUtc $since)
    return $o
}

function Set-PimRunAlertHeld {
    <# ALERT-NOT-HELD-LONG-1. Writes on the run that its alert still has to go out (or no longer has to). NEVER throws. #>
    param([Parameter(Mandatory)][object]$Run, [bool]$Held)
    if ($Run -is [System.Collections.IDictionary] -or -not "$(Get-PimJobAlertField -Item $Run -Name 'runId')".Trim() -or -not (Get-Command Add-PimJobRunRecord -ErrorAction SilentlyContinue)) { return }
    try {
        $Run | Add-Member -NotePropertyName alertHeld -NotePropertyValue $Held -Force
        [void](Add-PimJobRunRecord -Run $Run -Attempts 16)
    } catch { Write-Warning "[alert] it could not be written down that the alert of '$(Get-PimJobAlertField -Item $Run -Name 'name')' waits: $($_.Exception.Message)" }
}

function Send-PimHeldJobAlerts {
    <#
      ALERT-NOT-HELD-LONG-1. Once per tick: a job whose alert waited, whose time is over and which STILL fails is mailed now, by the same
      road (and the same once a day) as every alert. A job that is well again is not mailed. Returns the names. NEVER throws.
    #>
    param()
    $told = New-Object System.Collections.Generic.List[string]
    try {
        if (-not (Get-Command Get-PimJobRunHistory -ErrorAction SilentlyContinue)) { return @() }
        $all = @(Get-PimJobRunHistory)
        foreach ($n in @($all | Where-Object { $_.PSObject.Properties['alertHeld'] -and [bool]$_.alertHeld } | ForEach-Object { "$($_.name)" } | Select-Object -Unique)) {
            $last = @($all | Where-Object { "$($_.name)" -eq $n -and "$($_.finishedUtc)".Trim() -and "$($_.status)" -notin @('running', 'skipped', 'unimplemented', 'interrupted', 'cancelled') })[0]
            if (-not $last -or "$($last.status)" -ne 'failed' -or -not ($last.PSObject.Properties['alertHeld'] -and [bool]$last.alertHeld)) { continue }
            if ((Test-PimJobAlertWaits -Run $last).waits) { continue }
            Set-PimRunAlertHeld -Run $last -Held $false   # first: another engine that looks now does not mail it too
            [void](Invoke-PimJobRunAlert -Run $last)
            $told.Add($n)
        }
    } catch { Write-Warning "[alert] the alerts that waited could not be looked at: $($_.Exception.Message)" }
    return @($told.ToArray())
}

function Get-PimLastDesiredChangeUtc {
    <#
      The last change to the desired state: the newest stored row (pim.Rows.UpdatedUtc), committed queued action
      (pim.ChangeQueue.CommittedUtc) or committed row deletion (the 'delete-rows' audit event). $null when unknown.
      Never throws -- an unknown last change never HOLDS an alert (fail open: an alert too many beats a silent failure).
    #>
    param([string]$ConnectionString)
    $cs = $ConnectionString
    if (-not "$cs".Trim() -and (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue)) { try { $cs = Get-PimSqlSettingsConnectionString } catch { $cs = $null } }
    if (-not "$cs".Trim() -or -not (Get-Command Invoke-PimSqlScalar -ErrorAction SilentlyContinue)) { return $null }
    $sql = @"
SELECT MAX(t) FROM (
  SELECT MAX(UpdatedUtc) AS t FROM pim.Rows
  UNION ALL SELECT MAX(CommittedUtc) FROM pim.ChangeQueue WHERE COL_LENGTH('pim.ChangeQueue','CommittedUtc') IS NOT NULL
  UNION ALL SELECT MAX(Ts) FROM pim.AuditEvents WHERE Action IN ('delete-rows','queue.commit','delegated.commit')
) x
"@
    try { $v = Invoke-PimSqlScalar -ConnectionString $cs -Sql $sql; if ($v -is [datetime]) { return [datetime]::SpecifyKind($v, 'Utc') } } catch { }
    return $null
}

# ---------------------------------------------------------------------------
# PIM 100.167 (lane G) / framework 8.16 UPLINK-CAUSES "Order and links" (owner 2026-10-15: the customer's
# failure mail and the owner know the same cause at the same time; known defects with a fix and licence gaps do not mail the
# customer as alerts):
#   1. FIRST the run record goes to Invardia (the uplink job's own cycle, flushed: same watermarks, never twice), THEN the
#      customer mail. Invardia down / no key / telemetry off = the mail goes anyway (never held for the uplink).
#   2. The mail names each cause's stable code + the catalogue's ONE customer sentence (Get-PimFailureCustomerText -- the
#      same words as errors.json and Invardia's page per code) + a link to the environment's page in the portal.
#   3. NO customer alert when EVERY cause of a failed / warning run is a licence gap or missing data (missing-licence,
#      no-data-source), Microsoft throttling, or a product defect already fixed in the running version (fixedIn <= it):
#      those show on the Jobs page only. A HELD run (a change waiting for an approver in the tenant) is NOT quiet: that
#      mail IS the approval request (memory: mass changes are held for the tenant's SuperAdmin).
# ---------------------------------------------------------------------------
function Get-PimJobAlertCauses {
    <#
      PURE. The causes a finished run names, each with its stable code and customer sentence: @( @{ class; code; causeClass;
      whoActs; fixedIn; action; customerText } ), at most 5, in the order of the run's text. Classes: every bracketed catalog
      class in the run's detail ([ENTRA-ROLE-UNRESOLVED]); none -> CONVERGENCE for a convergence failure, else the catalog's
      classification of the text (Get-PimFailureClassification) for a FAILED run. Without the catalog loaded: none.
    #>
    param([Parameter(Mandatory)][object]$Run)
    if (-not (Get-Command Get-PimFailureCustomerText -ErrorAction SilentlyContinue)) { return @() }
    $status = "$(Get-PimJobAlertField -Item $Run -Name 'status')".Trim().ToLowerInvariant()
    $detail = "$(Get-PimJobAlertField -Item $Run -Name 'detail')"
    $known = @{}
    if (Get-Command Get-PimFailureCatalogCodes -ErrorAction SilentlyContinue) { foreach ($k in @(Get-PimFailureCatalogCodes)) { $known["$k"] = $true } }
    $classes = New-Object System.Collections.Generic.List[string]
    foreach ($m in [regex]::Matches($detail, '\[([A-Z][A-Z0-9]*(?:-[A-Z0-9]+)+)\]')) {
        $c = $m.Groups[1].Value
        if ($known.ContainsKey($c) -and -not $classes.Contains($c)) { $classes.Add($c) }
    }
    if (-not $classes.Count -and $detail -match '(?i)CONVERGENCE FAILURE') { $classes.Add('CONVERGENCE') }
    if (-not $classes.Count -and $status -eq 'failed' -and "$detail".Trim() -and (Get-Command Get-PimFailureClassification -ErrorAction SilentlyContinue)) {
        try { $cl = Get-PimFailureClassification -Message $detail; if ("$($cl.code)".Trim()) { $classes.Add("$($cl.code)".Trim().ToUpperInvariant()) } } catch { }
    }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($c in $classes) {
        if ($out.Count -ge 5) { break }
        try { $out.Add((Get-PimFailureCustomerText -Class $c)) } catch { }
    }
    return @($out.ToArray())
}

function Test-PimJobAlertCustomerQuiet {
    <#
      PURE. Rule 3: is this alert one the customer is NOT mailed about? @{ quiet; reason }. Quiet only for a FAILED or WARNING
      run whose every cause (at least one) is missing-licence / no-data-source / throttled, or a fix that is already in the
      running version (fixedIn <= -RunningVersion; an unreadable version never makes it quiet). A HELD run is never quiet, nor
      a critical job: while it fails approval can still be off, whatever the cause.
    #>
    param([Parameter(Mandatory)][object]$Run, [object[]]$Causes = @(), [string]$RunningVersion = '')
    if ("$(Get-PimJobAlertField -Item $Run -Name 'type')".Trim().ToLowerInvariant() -in @(Get-PimAlertCriticalJobTypes)) { return [pscustomobject]@{ quiet = $false; reason = '' } }
    $status = "$(Get-PimJobAlertField -Item $Run -Name 'status')".Trim().ToLowerInvariant()
    $cs = @(@($Causes) | Where-Object { $null -ne $_ })
    if ($status -notin @('failed', 'warning') -or -not $cs.Count) { return [pscustomobject]@{ quiet = $false; reason = '' } }
    $run = $null; [void][version]::TryParse("$RunningVersion".Trim(), [ref]$run)
    $why = New-Object System.Collections.Generic.List[string]
    foreach ($c in $cs) {
        $cc = "$($c.causeClass)".Trim().ToLowerInvariant()
        if ($cc -in @('missing-licence', 'no-data-source')) { $why.Add("$($c.code) does not apply in this tenant"); continue }
        if ($cc -eq 'throttled') { $why.Add("$($c.code) is Microsoft throttling (retried)"); continue }
        $fx = $null
        if ("$($c.fixedIn)".Trim() -and $null -ne $run -and [version]::TryParse("$($c.fixedIn)".Trim(), [ref]$fx) -and $fx -le $run) { $why.Add("$($c.code) is fixed in $($c.fixedIn)"); continue }
        return [pscustomobject]@{ quiet = $false; reason = '' }
    }
    return [pscustomobject]@{ quiet = $true; reason = ('not mailed to the customer: ' + (@($why.ToArray()) -join '; ') + ' -- shown on the Jobs page') }
}

function Get-PimJobAlertPortalLink {
    <#
      The customer's page at Invardia: https://portal.invardia.com/#/environments/<id> when this environment knows its
      Invardia id (pim.Settings 'InvardiaEnvironmentId', written from Invardia's answers), else '' -- no line at all
      (UPLINK-CAUSES, Invardia 2026-12-11: never the portal's front page, as SI and ScheduleIT). -EnvironmentId: a test seam. Never throws.
    #>
    param([AllowNull()][string]$EnvironmentId = $null)
    $id = $EnvironmentId
    if ($null -eq $id) {
        $id = ''
        try {
            $cs = $null; if (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue) { $cs = Get-PimSqlSettingsConnectionString }
            if ($cs -and (Get-Command Get-PimSqlSetting -ErrorAction SilentlyContinue)) { $v = Get-PimSqlSetting -ConnectionString $cs -Name 'InvardiaEnvironmentId'; if ($v -is [string]) { $id = $v } }
        } catch { $id = '' }
    }
    $id = "$id".Trim().ToLowerInvariant()
    if ($id -match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { return "https://portal.invardia.com/#/environments/$id" }
    return ''   # UPLINK-CAUSES (Invardia 2026-12-11, one way for all): no known environment id = no portal line, never the front page
}

function Add-PimJobAlertCodes {
    <#
      PURE. Rule 2: the mail parts with the causes' codes. The problem row names the code(s) in one line; the details start
      with one calm line per cause (the code, the catalogue's sentence, "About this error" -> Invardia's page per code); the
      action ends with the environment's page in the portal. Without causes the parts are returned unchanged.
    #>
    param([Parameter(Mandatory)][object]$Mail, [object[]]$Causes = @(), [string]$PortalLink = '')
    $cs = @(@($Causes) | Where-Object { $null -ne $_ -and "$($_.code)".Trim() })
    if (-not $cs.Count) { return $Mail }
    $enc = { param($t) [System.Net.WebUtility]::HtmlEncode("$t") }
    $codes = @($cs | ForEach-Object { "$($_.code)" } | Select-Object -Unique)
    $lines = foreach ($c in $cs) {
        $code = "$($c.code)"
        ('<b>{0}</b> &ndash; {1} <a href="https://invardia.com/docs/pim/errors/{0}/">About this error</a>' -f (& $enc $code), (& $enc "$($c.customerText)"))
    }
    $Mail.detailHtml = ((@($lines) -join '<br>') + $(if ("$($Mail.detailHtml)".Trim()) { '<br><br>' + "$($Mail.detailHtml)" } else { '' }))
    $label = if ($codes.Count -eq 1) { 'error code' } else { 'error codes' }
    if ("$($Mail.problem)".Trim()) { $Mail.problem = "$($Mail.problem) ($label $($codes -join ', '))" }
    # UPLINK-CAUSES: the owner's own line (2026-10-16, the same in SI and ScheduleIT), the environment's page only; no link = no line
    if ("$PortalLink".Trim()) { $Mail.actionHtml = ("$($Mail.actionHtml)".Trim() + ' See details and history: <a href="' + (& $enc $PortalLink) + '">' + (& $enc $PortalLink) + '</a>').Trim() }
    return $Mail
}

function Test-PimUplinkJobRunningNow {
    <# Is the uplink job running right now in another execution (a live 'job:uplink' lock)? Then IT sends the run. Never throws.
       $null = not known, the locks could not be read (LOCKS-NOT-UNDERSTOOD-1): never an answer of "no". #>
    param([datetime]$NowUtc = [datetime]::UtcNow)
    try {
        if (-not (Get-Command Get-PimSchedulerLocksRaw -ErrorAction SilentlyContinue) -or -not (Get-Command Test-PimAreaLockLive -ErrorAction SilentlyContinue)) { return $false }
        $lk = Get-PimSchedulerLocksRaw; $map = $lk.Map
        if ("$($lk.Backend)" -eq 'error') { return $null }
        if ($null -eq $map) { return $false }
        foreach ($k in @($map.Keys)) { $l = $map[$k]; if ($l -and "$($l.job)" -eq 'job:uplink' -and (Test-PimAreaLockLive -Lock $l -NowUtc $NowUtc)) { return $true } }
    } catch { return $null }
    return $false
}

function Invoke-PimJobAlertUplinkFirst {
    <#
      Rule 1: send the finished run to Invardia BEFORE its customer mail -- the uplink job's own cycle, flushed (at most 5
      records, no pause; the same per-job watermarks, so a run is never sent twice). Skipped (the mail still goes): no uplink
      in this process, the uplink job is running right now (it sends the run itself), or more than 6 flushes in 10 minutes in
      this process (Invardia's rate limit is shared). -Flush: test seam (default Invoke-PimUplinkJob -MaxPerCycle 5 -PauseMs 0).
      Returns @{ flushed; reason }. Never throws.
    #>
    param([object]$Run, [scriptblock]$Flush, [datetime]$NowUtc = [datetime]::UtcNow)
    $out = [ordered]@{ flushed = $false; reason = '' }
    try {
        if ($null -eq $script:PimAlertUplinkFlushTimes) { $script:PimAlertUplinkFlushTimes = New-Object System.Collections.Generic.List[datetime] }
        $now = $NowUtc.ToUniversalTime()
        # literal limits, not $script: defaults (the BUG-79-6b trap: a $script: default is $null in a child script)
        $recent = @($script:PimAlertUplinkFlushTimes | Where-Object { ($now - $_).TotalMinutes -lt 10 })
        $script:PimAlertUplinkFlushTimes = New-Object System.Collections.Generic.List[datetime]; foreach ($t in $recent) { $script:PimAlertUplinkFlushTimes.Add($t) }
        if ($recent.Count -ge 6) { $out.reason = 'six flushes in 10 minutes already -- the hourly uplink sends it'; return [pscustomobject]$out }
        if (-not $Flush) {
            if (-not (Get-Command Invoke-PimUplinkJob -ErrorAction SilentlyContinue)) { $out.reason = 'no uplink in this process'; return [pscustomobject]$out }
            $busy = Test-PimUplinkJobRunningNow -NowUtc $now
            if ($null -eq $busy) { $out.reason = 'it is not known whether the uplink job is running now, because the job locks could not be read -- the hourly uplink sends this run'; return [pscustomobject]$out }
            if ($busy) { $out.reason = 'the uplink job is running now and sends this run'; return [pscustomobject]$out }
            $Flush = { Invoke-PimUplinkJob -MaxPerCycle 5 -PauseMs 0 }
        }
        $script:PimAlertUplinkFlushTimes.Add($now)
        $r = & $Flush
        $out.flushed = $true; $out.reason = "$(if ($r -and $r.PSObject.Properties['detail']) { $r.detail } else { 'flushed' })"
    } catch { $out.flushed = $false; $out.reason = "the uplink flush failed: $((("$($_.Exception.Message)") -split "`n")[0])" }
    return [pscustomobject]$out
}

function Get-PimAlertGroupOfRun {
    <#
      HYBRID-WORKER-NO-CREDENTIAL-1 (3.1.115): a hybrid worker that cannot work in Active Directory fails every one of its jobs
      for ONE reason, so it is ONE mail per installation, not one per job. $null for every other failure (they mail on their
      own, as before). Else @{ tag; jobs = the names of the jobs whose newest run failed for this reason (this run's included);
      sinceUtc = when the first of them began to fail, $null = not known }. -History: the run history (default: the stored one).
    #>
    param([Parameter(Mandatory)][object]$Run, [object[]]$History = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    $tag = '[HYBRID-WORKER-NO-CREDENTIAL]'
    $isHit = { param($r) "$(Get-PimJobAlertField -Item $r -Name 'status')".Trim() -eq 'failed' -and "$(Get-PimJobAlertField -Item $r -Name 'detail')".Contains($tag) }
    if (-not (& $isHit $Run)) { return $null }
    if ($null -eq $History) { $History = @(); if (Get-Command Get-PimJobRunHistory -ErrorAction SilentlyContinue) { try { $History = @(Get-PimJobRunHistory) } catch { $History = @() } } }
    $seen = @{ "$(Get-PimJobAlertField -Item $Run -Name 'name')" = $true }
    $hits = [System.Collections.Generic.List[object]]::new(); $hits.Add($Run)
    foreach ($h in @($History)) {   # newest first
        $n = "$(Get-PimJobAlertField -Item $h -Name 'name')".Trim()
        $fin = Get-PimUtcStamp (Get-PimJobAlertField -Item $h -Name 'finishedUtc')
        if (-not $n -or $seen.ContainsKey($n) -or $null -eq $fin) { continue }
        if ("$(Get-PimJobAlertField -Item $h -Name 'status')" -in @('running', 'skipped', 'unimplemented', 'interrupted', 'cancelled')) { continue }
        $seen[$n] = $true
        if ((& $isHit $h) -and $fin -ge $NowUtc.ToUniversalTime().AddDays(-1)) { $hits.Add($h) }   # a job that no longer runs does not count
    }
    $since = $null
    foreach ($h in $hits) {
        $s = Get-PimUtcStamp (Get-PimJobAlertField -Item $h -Name 'failSinceUtc'); if ($null -eq $s) { $s = Get-PimUtcStamp (Get-PimJobAlertField -Item $h -Name 'startedUtc') }
        if ($null -ne $s -and ($null -eq $since -or $s -lt $since)) { $since = $s }
    }
    return @{ tag = $tag; sinceUtc = $since; jobs = @($hits | ForEach-Object { Get-PimJobAlertDisplayName -Run $_ } | Sort-Object -Unique) }
}

function Get-PimAlertGroupMailState {
    <#
      Was the group (Get-PimAlertGroupOfRun) already mailed? 'mailed' = a mail with its tag went out after it began to fail and
      within -DebounceMinutes; 'new' = none did; 'unknown' = the alert feed cannot be read here (then it mails like any other).
      A mail that could not be delivered does not count (Test-PimAlertDebounced's rule).
    #>
    param([Parameter(Mandatory)][hashtable]$Group, [int]$DebounceMinutes = 1440, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        if ($DebounceMinutes -le 0 -or -not (Get-Command Read-PimAlertFeedSql -ErrorAction SilentlyContinue) -or -not (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue)) { return 'unknown' }
        $cs = Get-PimSqlSettingsConnectionString
        if (-not $cs) { return 'unknown' }
        $from = $NowUtc.ToUniversalTime().AddMinutes(-1 * $DebounceMinutes)
        if ($null -ne $Group.sinceUtc -and $Group.sinceUtc -gt $from) { $from = $Group.sinceUtc }
        foreach ($r in @(Read-PimAlertFeedSql -ConnectionString $cs)) {
            if ($null -eq $r -or -not "$(Get-PimJobAlertField -Item $r -Name 'detail')".Contains("$($Group.tag)")) { continue }
            if ("$(Get-PimJobAlertField -Item $r -Name 'failed')".Trim() -in @('true', '1', 'yes')) { continue }
            $ts = Get-PimUtcStamp (Get-PimJobAlertField -Item $r -Name 'ts')
            if ($null -ne $ts -and $ts -ge $from) { return 'mailed' }
        }
        return 'new'
    } catch { return 'unknown' }
}

function Get-PimPersonNotFoundAlert {
    <#
      PERSON-NOT-FOUND-1: one mail per person who has no account in Microsoft Entra ID, not one per run or per job. $null = this run is about
      something else, or about something else AS WELL (it mails as every other run). Else @{ due = the people nobody was mailed about
      yet; waits = how many are not found for less than Get-PimConvergenceGraceMinutes (no mail yet); alert; mail }. due empty = no mail now. A person is known by the name and the time the engine first saw it, so
      a person who is found again and then gone again is a new mail, and a second person has a mail of their own.
        -Run    a warning run whose rows are ALL this finding, or the convergence check failing for this finding only
        -Items  the items that fail now (default: Get-PimEngineItemFailures)     -Feed  the alerts sent (default: the stored ones)
      Nothing to read them from = $null: then the run mails as every other run.
    #>
    param([Parameter(Mandatory)][object]$Run, [object[]]$Items = $null, [object[]]$Feed = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    $st = "$(Get-PimJobAlertField -Item $Run -Name 'status')".Trim().ToLowerInvariant()
    if ($st -eq 'warning') { if ("$(Get-PimJobAlertField -Item $Run -Name 'warningSummary')" -notmatch '^\s*(\d+) row\(s\) could not be applied \(everything else was done\): \1x [^\[\]]*\[PERSON-NOT-FOUND\]') { return $null } }
    elseif ($st -eq 'failed') { if ("$(Get-PimJobAlertField -Item $Run -Name 'detail')" -notmatch 'CONVERGENCE FAILURE \(customer configuration\) -- \d+ assignments? cannot be made: [^\[\]]*\[PERSON-NOT-FOUND\]\. Item\(s\): ') { return $null } }
    else { return $null }
    try {
        if ($null -eq $Items) { if (-not (Get-Command Get-PimEngineItemFailures -ErrorAction SilentlyContinue)) { return $null }; $Items = @(Get-PimEngineItemFailures) }
        if ($null -eq $Feed) {
            if (-not (Get-Command Read-PimAlertFeedSql -ErrorAction SilentlyContinue) -or -not (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue)) { return $null }
            $cs = Get-PimSqlSettingsConnectionString; if (-not $cs) { return $null }
            $Feed = @(Read-PimAlertFeedSql -ConnectionString $cs)
        }
        $people = [ordered]@{}
        foreach ($f in @($Items)) {
            if ($null -eq $f -or "$(Get-PimJobAlertField -Item $f -Name 'code')".Trim() -ne 'PERSON-NOT-FOUND') { continue }
            $n = "$(Get-PimJobAlertField -Item (Get-PimJobAlertField -Item $f -Name 'row') -Name 'Username')".Trim(); if (-not $n) { continue }
            $at = Get-PimUtcStamp (Get-PimJobAlertField -Item $f -Name 'firstSeenUtc'); $k = $n.ToLowerInvariant()
            if (-not $people.Contains($k)) { $people[$k] = @{ name = $n; at = $at } }
            elseif ($null -ne $at -and ($null -eq $people[$k].at -or $at -lt $people[$k].at)) { $people[$k].at = $at }
        }
        if (-not $people.Count) { return $null }
        $said = @(foreach ($r in @($Feed)) {
            if ($null -eq $r -or "$(Get-PimJobAlertField -Item $r -Name 'failed')".Trim() -in @('true', '1', 'yes')) { continue }
            $dt = [System.Net.WebUtility]::HtmlDecode("$(Get-PimJobAlertField -Item $r -Name 'detail')"); if ($dt.Contains('[PERSON-NOT-FOUND]')) { $dt.ToLowerInvariant() }
        }) -join "`n"
        $due = [System.Collections.Generic.List[string]]::new(); $waits = 0
        foreach ($p in $people.Values) {
            if (Test-PimWithinConvergenceGrace -Since $p.at -NowUtc $NowUtc) { $waits++; continue }   # no time to read = due
            $t = "$($p.name) (not found since $(if ($null -ne $p.at) { $p.at.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) + ' UTC' } else { 'an unknown time' }))"; $tl = $t.ToLowerInvariant()
            if (-not ($said.Contains(": $tl") -or $said.Contains("; $tl"))) { $due.Add($t) }
        }
    } catch { Write-Verbose "[alert] the people without an account were not read: $($_.Exception.Message)"; return $null }
    if (-not $due.Count) { return @{ due = @(); waits = $waits; alert = $null; mail = $null } }
    $now = @($due.ToArray() | Select-Object -First 40)   # the rest are mailed by the next run
    $one = ($now.Count -eq 1)
    $title = $(if ($one) { 'A person with access in PIM Manager has no account in Microsoft Entra ID' } else { "$($now.Count) people with access in PIM Manager have no account in Microsoft Entra ID" })
    $text = "[PERSON-NOT-FOUND] Microsoft Entra ID has no account for: $($now -join '; ')."
    $mail = [pscustomobject]@{
        title = $title; detailHtml = [System.Net.WebUtility]::HtmlEncode($text); skip = $false; who = 'Customer'; status = 'Warning'
        headline = "PIM Manager cannot give $(if ($one) { 'this person' } else { 'these people' }) the access assigned to them, because Microsoft Entra ID has no account with that name: it was deleted, got a new sign-in name, or is misspelled in the row. Everything else is applied."
        problem = $title
        todo = 'Remove the assignments of the person in PIM Manager, or restore the account in Microsoft Entra ID'
        actionHtml = 'If the person has left, open <b>Advanced View (grid)</b>, remove the assignments of that person and commit. If the person should keep the access, restore the account in the Entra admin center (possible for 30 days after it was deleted), or correct the name in the row. You get one mail per person, also if it lasts. It turns OK by itself on the next run.'
    }
    return @{ due = $due.ToArray(); waits = $waits; alert = [pscustomobject]@{ fire = $true; event = 'engine-failure'; title = $title; detail = $text; reason = '' }; mail = $mail }
}

function New-PimSharedLockCreate {
    <# Makes a machine-wide lock that every service account of this server may take. On Windows its access list says so: signed-in accounts may
       take and release it, nothing more; the account that makes it owns it. #>
    param([Parameter(Mandatory)][string]$Name)
    if ("$([Environment]::OSVersion.Platform)" -ne 'Win32NT') { return (New-Object System.Threading.Mutex($false, $Name)) }
    $sec = New-Object System.Security.AccessControl.MutexSecurity
    $sec.SetSecurityDescriptorSddlForm("D:(A;;0x100001;;;AU)(A;;0x1F0001;;;$([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value))")   # 0x100001 = wait for it + release it
    $isNew = $false
    if ('System.Threading.MutexAcl' -as [type]) { return ([System.Threading.MutexAcl]::Create($false, $Name, [ref]$isNew, $sec)) }   # PowerShell 7
    return (New-Object System.Threading.Mutex($false, $Name, [ref]$isNew, $sec))                                                     # Windows PowerShell 5.1
}

function Get-PimSharedLock {
    <# The machine-wide lock -Name, for jobs that run as different service accounts on one server: opened when it is there, made when it is not.
       $null = it cannot be had; the caller goes on without it. -Open / -Create: test seams. #>
    param([Parameter(Mandatory)][string]$Name,
          [scriptblock]$Open = { param($n) [System.Threading.Mutex]::OpenExisting($n) }, [scriptblock]$Create = { param($n) New-PimSharedLockCreate -Name $n })
    foreach ($try in 1..2) {   # twice: another job may make it between the two steps
        try { return (& $Open $Name) } catch { Write-Verbose "lock ${Name}: not opened ($($_.Exception.Message))" }
        try { return (& $Create $Name) } catch { Write-Verbose "lock ${Name}: not made ($($_.Exception.Message))" }
    }
    return $null
}

function Invoke-PimJobRunAlert {
    <#
      Called from Write-PimJobRunRecord for every finished run. Returns the sender
      that handled it ('manager' / 'notify' / 'none') for the caller's diagnostics.

      Two processes run jobs and they are NOT the same:
        * the Manager (Open-PimManager.ps1) has Send-PimManagerAlert -- the full
          path: per-event toggles, debounce, outbound webhook, audit event, and the
          recorded-send feed. When it is loaded, it wins; there is no reason to have
          a second implementation take over inside the process that owns the first.
        * the SCHEDULER (Start-PimScheduler.ps1 / the ca-pim-tick Job) does not. It
          already loads PIM-Notify.ps1 so the digest jobs can send mail, so it has a
          delivery path -- it just never had alerting logic on top of it. That is
          what Send-PimJobAlertViaNotify below is.

      NEVER throws.
    #>
    [CmdletBinding()]
    # 2026-09-26: an IDENTICAL failure (same job, same detail) is re-mailed at most once a day while it lasts -- a job on a
    # 5-minute tick that keeps failing the same way sent one mail an hour. A NEW or DIFFERENT failure still mails at once.
    param([Parameter(Mandatory)][object]$Run, [int]$DebounceMinutes = 1440,
          # PIM 100.167 (lane G) test seams: the uplink flush (default Invoke-PimUplinkJob), the running version (default
          # Get-PimRunningVersion) and Invardia's environment id (default pim.Settings 'InvardiaEnvironmentId').
          [scriptblock]$UplinkFlush, [string]$RunningVersion = '', [AllowNull()][string]$PortalEnvironmentId = $null)

    $groupLock = $null; $groupOwned = $false
    try {
        $d = Get-PimJobFailureAlert -Run $Run
        if (-not $d.fire) { return 'none' }
        # ALERT-QUIET-1: a failure below the line (1-2 in a row, a job that runs more often than daily) is recorded, not mailed
        $bq = Test-PimAlertBelowFailureThreshold -Run $Run
        if ($bq.quiet) {
            Write-Host ("[alert] '{0}': {1}" -f (Get-PimJobAlertField -Item $Run -Name 'name'), $bq.reason) -ForegroundColor DarkGray
            return 'below-threshold'
        }
        # SETTLING: a failure during a commit's rollout is held, not mailed (a HOLD is never delayed).
        # §100.45: nor is a THROTTLED streak's one "stuck" mail (it is decided on the crossing run only; held = lost).
        # PIM 100.75: nor a WARNING (telemetry not delivered has nothing to do with a commit's rollout; its debounce is a day).
        # The end of an emergency (a critical job) waits for nobody: approval is still off while it fails.
        $wait = Test-PimJobAlertWaits -Run $Run
        if ($wait.waits) {
            Write-Host ("[alert] '{0}' failed while the commit of {1:u} is still rolling out -- not mailed now; mailed if it still fails after {2} minutes" -f (Get-PimJobAlertField -Item $Run -Name 'name'), $wait.change, $script:PimAlertSettleMinutes) -ForegroundColor DarkYellow
            Set-PimRunAlertHeld -Run $Run -Held $true
            return 'settling'
        }

        # 2026-09-21 (operator: "this email is impossible to read" / "this email needs more details, which policies and
        # what is the change"): the mail body is HTML and tokens go in RAW -- so the plain detail is ENCODED (its
        # '<you>' vanished as a tag), and a HELD run carries the held plan itself: which policies, each setting
        # current -> new, and how to approve (Format-PimPolicyHoldMail, the same text as the engine's hold alert).
        # PIM 100.167 (lane G) rule 3: a licence gap, missing data, throttling or a defect already fixed in this version is
        # not mailed to the customer -- the Jobs page shows it (and Invardia has the run record).
        $causes = @(Get-PimJobAlertCauses -Run $Run)
        $rv = "$RunningVersion".Trim()
        if (-not $rv -and (Get-Command Get-PimRunningVersion -ErrorAction SilentlyContinue)) { try { $rv = "$(Get-PimRunningVersion)".Trim() } catch { $rv = '' } }
        $quiet = Test-PimJobAlertCustomerQuiet -Run $Run -Causes $causes -RunningVersion $rv
        if ($quiet.quiet) {
            Write-Host ("[alert] '{0}': {1}" -f (Get-PimJobAlertField -Item $Run -Name 'name'), $quiet.reason) -ForegroundColor DarkGray
            return 'quiet'
        }

        # one mail per hybrid worker that cannot work in AD: its jobs are named together, and the others stay quiet
        $mailRun = $Run
        $group = Get-PimAlertGroupOfRun -Run $Run
        if ($group) {
            # its jobs run side by side in their own processes: one at a time asks "mailed already?" and mails
            # (they run as two service accounts, so the lock is one both may take)
            $groupLock = Get-PimSharedLock -Name 'Global\PimHybridWorkerAlert'
            if ($groupLock) { try { $groupOwned = $groupLock.WaitOne([TimeSpan]::FromSeconds(120)) } catch [System.Threading.AbandonedMutexException] { $groupOwned = $true } }
            $state = Get-PimAlertGroupMailState -Group $group -DebounceMinutes $DebounceMinutes
            if ($state -eq 'mailed') {
                Write-Host ("[alert] '{0}': the mail about this hybrid worker already went out -- not mailed again" -f (Get-PimJobAlertField -Item $Run -Name 'name')) -ForegroundColor DarkGray
                return 'grouped'
            }
            if ($state -eq 'new') { $DebounceMinutes = 0 }   # decided here: the same words after a recovery are a new failure
            $mailRun = [pscustomobject]@{ name = ($group.jobs -join ', '); type = ''; scope = ''; status = 'failed'; trigger = (Get-PimJobAlertField -Item $Run -Name 'trigger'); detail = (Get-PimJobAlertField -Item $Run -Name 'detail') }
            $d = Get-PimJobFailureAlert -Run $mailRun
        }

        # PERSON-NOT-FOUND-1: one mail per person without an account, whichever job sees it first
        $person = Get-PimPersonNotFoundAlert -Run $Run
        if ($person -and -not $person.due.Count) {
            Write-Host ("[alert] '{0}': nobody new without an account in Microsoft Entra ID -- not mailed{1}" -f (Get-PimJobAlertField -Item $Run -Name 'name'), $(if ($person.waits) { " ($($person.waits) not found for less than $(Get-PimConvergenceGraceMinutes) minutes)" } else { '' })) -ForegroundColor DarkGray
            return 'grouped'
        }
        if ($person) { $d = $person.alert; $mail = $person.mail; $causes = @($causes | Where-Object { "$($_.class)" -eq 'PERSON-NOT-FOUND' }) }
        else { $mail = Get-PimJobAlertMailParts -Alert $d -Run $mailRun }
        if ($mail.skip) { return 'none' }
        # rule 2: each cause's code + the catalogue's sentence + the environment's page at Invardia
        if ($causes.Count) { $mail = Add-PimJobAlertCodes -Mail $mail -Causes $causes -PortalLink (Get-PimJobAlertPortalLink -EnvironmentId $PortalEnvironmentId) }
        # rule 1: the run record goes to Invardia BEFORE the mail (a skipped / failed flush never holds the mail)
        $up = Invoke-PimJobAlertUplinkFirst -Run $Run -Flush $UplinkFlush
        if (-not $up.flushed) { Write-Verbose ("[alert] run record not sent ahead of the mail: {0}" -f $up.reason) }
        # §33.0 BUG (2026-10-16): this flush is the uplink cycle too -- a hold it sets (Invardia refused fields) is named on the
        # console of THIS process, not only in UplinkState (the hourly uplink run then says it is held, and what was refused).
        if ($up.flushed -and "$($up.reason)" -match 'tried again in 24 h') { Write-Warning ("[alert] the uplink flush ahead of the mail for '{0}': {1}" -f (Get-PimJobAlertField -Item $Run -Name 'name'), $up.reason) }

        if (Get-Command Send-PimManagerAlert -ErrorAction SilentlyContinue) {
            # PIM 100.105: the alert table's rows -- only the ones this sender declares (Get-PimAlertMailArgs)
            $am = @{}; if (Get-Command Get-PimAlertMailArgs -ErrorAction SilentlyContinue) { $am = Get-PimAlertMailArgs -Command 'Send-PimManagerAlert' -Who $mail.who -Status $mail.status -Problem $mail.problem -Todo $mail.todo }
            [void](Send-PimManagerAlert -Event $d.event -Title $mail.title -Detail $mail.detailHtml -Headline $mail.headline -Action $mail.actionHtml -LinkTab 'jobs' -DebounceMinutes $DebounceMinutes @am)
            return 'manager'
        }
        if (Get-Command Send-PimJobAlertViaNotify -ErrorAction SilentlyContinue) {
            $am = @{}; if (Get-Command Get-PimAlertMailArgs -ErrorAction SilentlyContinue) { $am = Get-PimAlertMailArgs -Command 'Send-PimJobAlertViaNotify' -Who $mail.who -Status $mail.status -Problem $mail.problem -Todo $mail.todo }
            $r = Send-PimJobAlertViaNotify -Event $d.event -Title $mail.title -Detail $mail.detailHtml -Headline $mail.headline -Action $mail.actionHtml -DebounceMinutes $DebounceMinutes @am
            # the list of people could not be read: this alert is tried again by the next tick, also when the job itself runs once a day
            if ("$($global:PIM_LastJobAlertResult.reason)".StartsWith((Get-PimAlertListUnreadText))) { Set-PimRunAlertHeld -Run $Run -Held $true }
            if ($r) { return 'notify' }
            return 'none'
        }
        return 'none'
    } catch {
        # Deliberately swallowed: the run record is already persisted by the time we
        # get here. An alerting fault must not take the tick down or lose history.
        Write-Warning ("job-failure alert could not be raised: {0}" -f $_.Exception.Message)
        return 'none'
    } finally { if ($groupLock) { if ($groupOwned) { try { $groupLock.ReleaseMutex() } catch { Write-Verbose 'the alert lock was already free' } }; $groupLock.Dispose() } }
}

function Get-PimAlertListUnreadText { <# PURE. LITERAL. The start of the reason of an alert that waits because nobody can say who gets it. #> return 'the list of people who get alerts could not be read' }
function Get-PimAlertSeriousEvents { <# PURE. LITERAL. The alerts that go to the SuperAdmins when nobody else gets them. #> return @('engine-failure', 'break-glass', 'sign-in-proof', 'database-job') }

function Get-PimAlertSuperAdmins {
    <# The SuperAdmins of PIM Manager who can sign in, as mail addresses. @{ to; why }: why = what could not be read. NEVER throws. #>
    param([AllowEmptyString()][string]$ConnectionString = '', [string[]]$Except = @())
    $o = @{ to = @(); why = '' }
    if (-not "$ConnectionString".Trim()) { return $o }
    try {
        if (-not (Get-Command Get-PimAccessGrantSuperAdmins -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-AccessGrant.ps1') }
        $sa = Get-PimAccessGrantSuperAdmins -ConnectionString $ConnectionString
        if (-not $sa.ok) { $o.why = "the SuperAdmins could not be read ($($sa.error))"; return $o }
        $o.to = @($sa.all | Where-Object { $_.usable } | ForEach-Object { "$($_.name)".Trim() } | Where-Object { $_ -match '^[^@\s]+@[^@\s]+\.[^@\s]+$' -and $_ -notmatch '#EXT#' -and $_ -notin $Except } | Select-Object -Unique)
    } catch { $o.why = "the SuperAdmins could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    return $o
}

function Get-PimAlertReceivers {
    <#
      ALERT-FINDS-SOMEBODY-1. THE ONE PLACE that answers who gets an alert (Send-PimJobAlertViaNotify, Send-PimSafetyAlert, Send-PimManagerAlert).
        @{ to; superAdmins; reason; known }
      -Set = the people who are set. Nobody is set, and it is a serious alert = the SuperAdmins. -Unread = the list could not be read: that is
      not "nobody": the first try waits (reason = Get-PimAlertListUnreadText), a next try of a serious alert goes to the SuperAdmins.
      to empty = nobody gets it, and reason says why. known = that is in the list of alerts already (one line a day, not one per run).
    #>
    param([AllowEmptyCollection()][string[]]$Set = @(), [AllowEmptyString()][string]$Unread = '', [switch]$Serious, [string]$Key = '', [AllowEmptyString()][string]$ConnectionString = '', [AllowNull()][object[]]$Feed)
    $o = @{ to = @(@($Set) | Where-Object { "$_".Trim() }); superAdmins = $false; reason = ''; known = $false }
    if ($o.to.Count) { return $o }
    if ($null -eq $Feed) { $Feed = @(); if ("$ConnectionString".Trim() -and (Get-Command Read-PimAlertFeedSql -ErrorAction SilentlyContinue)) { try { $Feed = @(Read-PimAlertFeedSql -ConnectionString $ConnectionString) } catch { $Feed = @() } } }
    $since = [datetime]::UtcNow.AddDays(-1)
    $before = @($Feed | Where-Object { $_ -and $Key -and (Get-PimUtcStamp (Get-PimJobAlertField -Item $_ -Name 'ts')) -ge $since -and
            (Get-PimAlertDedupeKey -Event "$($_.event)" -Title "$($_.title)" -Detail "$($_.detail)") -eq $Key } | ForEach-Object { "$($_.reason)" })
    $o.reason = $(if ("$Unread".Trim()) { Get-PimAlertListUnreadText } else { 'nobody is set to receive alerts' })
    $waits = "$Unread".Trim() -and -not @($before | Where-Object { $_.StartsWith($o.reason) }).Count
    if ($Serious -and -not $waits) {
        $sa = Get-PimAlertSuperAdmins -ConnectionString $ConnectionString
        if ($sa.to.Count) { $o.to = $sa.to; $o.superAdmins = $true; return $o }
        if ($sa.why) { $o.reason += ", and $($sa.why)" }
    }
    $o.known = @($before | Where-Object { $_ -eq $o.reason }).Count -gt 0
    return $o
}

function Get-PimJobAlertingConfig {
    <#
      The alerting config as the SCHEDULER sees it -- read from the SAME
      pim.Settings['Alerting'] value the Manager's Get-PimAlertingConfig reads, so
      the two cannot disagree about who is notified or which events are on.
      Returns @{ recipients=@(); events=@{}; }; events default ON, matching the Manager.
    #>
    [CmdletBinding()]
    param([string]$ConnectionString)

    # 'coverage' (REQ-I + REQ-U): NEW gaps / orphans / unmanaged privileged groups found by the 'coverage' job.
    # §79.1: 'target-missing' -- delegation targets (Azure scopes / roles, Entra roles) that no longer exist ('target-check' job).
    $catalog = @('engine-failure','drift','expiring-access','break-glass','coverage','target-missing','pending-uncommitted','customer-ca-cert','sign-in-proof','database-job')   # 'customer-ca-cert': CUSTOMER-TRUST-LAYER-1 ('trust-check' job)
    # 'pending-uncommitted': §79.2 ('data-quality' removed, PIM 100.151)
    $events = @{}
    foreach ($e in $catalog) { $events[$e] = $true }
    # 100.40 (f): the PRODUCT default per event from the one table (PIM-SettingDefaults.ps1), also when no row is stored
    if (Get-Command Get-PimAlertEventDefaults -ErrorAction SilentlyContinue) { $evDef = Get-PimAlertEventDefaults; foreach ($e in $catalog) { if ($evDef.Contains($e)) { $events[$e] = [bool]$evDef[$e] } } }
    $out = [ordered]@{ recipients = @(); events = $events; unread = '' }   # unread: why the list could not be read; '' = it was read (or there is none)

    $cs = $ConnectionString
    if (-not "$cs".Trim() -and (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue)) {
        try { $cs = Get-PimSqlSettingsConnectionString } catch { $cs = $null }
    }
    if (-not "$cs".Trim()) { return $out }
    if (-not (Get-Command Get-PimSqlSetting -ErrorAction SilentlyContinue)) { return $out }

    $raw = $null
    try { $raw = Get-PimSqlSetting -ConnectionString $cs -Name 'Alerting' } catch { $out.unread = "$((("$($_.Exception.Message)") -split "`n")[0])"; return $out }
    if (-not $raw) { return $out }
    if ($raw -is [string]) { try { $raw = $raw | ConvertFrom-Json } catch { $out.unread = 'what is stored is damaged'; return $out } }

    $rec = Get-PimJobAlertField -Item $raw -Name 'recipients'
    # support fix a3a3205c (SUP-2026-01113, 2026-12-15): an entry the Manager stored pipe-joined ("a@x|b@y", its list format) is TWO
    # recipients -- split each entry on | ; , (the same separators as Split-PimMailRecipients), never sent as one address
    if ($rec) { $out.recipients = @(@($rec) | ForEach-Object { "$_" -split '[|;,]' } | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) }
    $ev = Get-PimJobAlertField -Item $raw -Name 'events'
    # 100.40 (f) / framework 12.16: the events = the product default with what a PERSON switched laid over it (an old whole
    # row by the migration rule), so a changed product default reaches an install whose Alerting page was saved.
    if (Get-Command Get-PimSettingEffective -ErrorAction SilentlyContinue) {
        try { $ev = (Get-PimSettingEffective -Name 'Alerting' -Stored $raw)['events'] } catch { }
    }
    if ($ev) {
        foreach ($e in $catalog) {
            $v = Get-PimJobAlertField -Item $ev -Name $e
            if ($null -ne $v) { $out.events[$e] = [bool]$v }
        }
    }
    return $out
}

function Send-PimJobAlertViaNotify {
    <#
      The scheduler-side sender: honour the event toggle, debounce against the SAME
      feed the Manager uses, deliver through Send-PimNotifyMail, and record the
      recorded-send proof to the SAME store (pim.Settings['AlertFeed']).

      This is intentionally the LEAN path -- no outbound webhook, no Manager audit
      event -- because those need Manager-only state. What it does NOT do is keep a
      private notion of who is notified or where the proof goes: config key, feed
      store and record shape are all shared with the Manager, so the two senders
      cannot drift on the things that matter. Returns $true when it handled the alert -- that is NOT "a mail went out":
      MAIL-COUNT-TRUE-1: what really happened is in $global:PIM_LastJobAlertResult (PIM-MailCount.ps1 reads it).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Event,
        [string]$Title,
        [string]$Detail,
        [int]$DebounceMinutes = 60,
        [string]$Headline = '',
        [string]$Action = '',
        # §79.3: the Manager page the mail links to (drift, coverage, admins ...). 'jobs' keeps every earlier caller as it was.
        [ValidatePattern('^[a-z0-9-]+$')][string]$LinkTab = 'jobs',
        # PIM 100.105: the alert mail's own rows -- who acts (Customer / PIM Manager team / Not known), the status (Error /
        # Warning / Held back / Needs customer's action), the problem and what to do in ONE plain line each, and the
        # findings as @(@{ kind; name }). Wording only: none of them is part of the debounce key or changes who is mailed.
        [string]$Who = '', [string]$Status = '', [string]$Problem = '', [string]$Todo = '', [object[]]$Findings = @()
    )
    $__tell = { param([hashtable]$w) $c = @{ sent = 0; held = 0; failed = 0; off = 0; repeat = 0; reason = '' }; foreach ($k in $w.Keys) { $c[$k] = $w[$k] }; $global:PIM_LastJobAlertResult = $c }
    $global:PIM_LastJobAlertResult = $null
    if (-not (Get-Command Send-PimNotifyMail -ErrorAction SilentlyContinue)) { & $__tell @{ failed = 1; reason = 'the mail sender is not loaded' }; return $false }

    $cs = $null
    if (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue) {
        try { $cs = Get-PimSqlSettingsConnectionString } catch { $cs = $null }
    }
    $cfg = Get-PimJobAlertingConfig -ConnectionString $cs
    if (-not ($cfg.events.ContainsKey($Event) -and $cfg.events[$Event])) { & $__tell @{ off = 1; reason = 'the event is switched off on the Alerting page' }; return $false }
    $key = $(if (Get-Command Get-PimAlertDedupeKey -ErrorAction SilentlyContinue) { Get-PimAlertDedupeKey -Event $Event -Title $Title -Detail $Detail } else { '' })
    $serious = $Event -in @(Get-PimAlertSeriousEvents)
    $plan = Get-PimAlertReceivers -Set @($cfg.recipients) -Unread "$($cfg.unread)" -Serious:$serious -Key $key -ConnectionString "$cs"
    # what every record of this alert says about who got it
    $keep = {
        param([hashtable]$w)
        if (-not $cs -or -not (Get-Command New-PimAlertRecord -ErrorAction SilentlyContinue) -or -not (Get-Command Write-PimAlertFeedSql -ErrorAction SilentlyContinue)) { return }
        try {
            $result = @{ event = $Event; fired = $true } + $w
            [void](Write-PimAlertFeedSql -ConnectionString $cs -Record (New-PimAlertRecord -Event $Event -Title $Title -Detail $Detail -LinkTab $LinkTab -SendResult $result -Instance 'scheduler'))
            if ($turn) { Set-PimAlertReceipt -ConnectionString $cs -Key $key -Done }
        } catch {
            # Same as the Manager's feed write: the alert went out, the record did not. Warn rather
            # than fail -- turning a delivered alert into an error would be worse -- but do not let
            # the audit trail disagree with reality in silence.
            Write-Warning "[jobalert] '$Event' was raised but NOT recorded in the alert feed ($($_.Exception.Message))."
        }
    }
    $turn = $null; $had = @()
    if (-not $plan.to.Count) {
        # ALERT-FINDS-SOMEBODY-1: nobody gets it = it is in the list of alerts, with the reason. 'failed' = it does not count as told, so a next run tries again.
        $unread = "$($plan.reason)".StartsWith((Get-PimAlertListUnreadText))
        if (-not $plan.known) { & $keep @{ sent = 0; recipients = @(); reason = "$($plan.reason)"; failed = $true } }
        & $__tell $(if ($unread) { @{ failed = 1; reason = "$($plan.reason)" } } else { @{ held = 1; reason = "$($plan.reason)" } })
        return $unread
    }

    # Debounce against the shared feed so a job failing every 5 minutes does not mail
    # every 5 minutes. Best-effort: no store means no debounce, not no alert. ALERT-NOT-TWICE-1: who was refused is still tried again.
    if ($DebounceMinutes -gt 0 -and $cs -and
        (Get-Command Get-PimAlertTurn -ErrorAction SilentlyContinue) -and
        (Get-Command Read-PimAlertFeedSql   -ErrorAction SilentlyContinue)) {
        try {
            $turn = Get-PimAlertTurn -ConnectionString $cs -Key $key -To @($plan.to) -DebounceMinutes $DebounceMinutes
            if ($turn.nothing) {
                $feed = @(Read-PimAlertFeedSql -ConnectionString $cs)
                # the same alert a moment ago (newest first): did THAT one go out?
                $__was = @($feed | Where-Object { $_ -and (Get-PimAlertDedupeKey -Event "$($_.event)" -Title "$($_.title)" -Detail "$($_.detail)") -eq $key })[0]
                if ($__was -and "$($__was.sent)".Trim() -eq '0') {
                    $__why = "$($__was.reason)"
                    $__hold = (Get-Command Test-PimMailHoldReason -ErrorAction SilentlyContinue) -and (Test-PimMailHoldReason -Reason $__why)
                    & $__tell $(if ($__hold) { @{ held = 1; reason = $__why } } else { @{ failed = 1; reason = "the same mail was refused earlier: $__why" } })
                } else { & $__tell @{ repeat = 1 } }
                return $true
            }
            $had = @($turn.had)
        } catch { $turn = $null }
    }

    $tokens = @{
        AlertTitle  = $(if ("$Title".Trim()) { $Title } else { $Event })
        AlertEvent  = $Event
        AlertDetail = "$Detail"
        AlertTab    = $LinkTab
        TenantName  = "$($global:PIM_TenantName)"
        Instance    = 'scheduler'
        AlertHeadline = $(if ("$Headline".Trim()) { "$Headline" } else { 'PIM Manager raised an alert.' })
        AlertAction   = $(if ("$Action".Trim()) { "$Action" } else { "Open the PIM Manager and review the $LinkTab view." })
        WhenUtc     = [datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss') + ' UTC'
        # PIM 100.105: the four words of the alert table (empty = the mail's safe default) and its findings
        AlertWho = "$Who"; AlertStatus = "$Status"; AlertProblem = "$Problem"; AlertTodo = "$Todo"; AlertFindings = @($Findings)
    }
    $sent = 0; $lastReason = ''; $heldN = 0; $failedN = 0; $refused = @(); $went = $false; $asked = [bool]($turn -and ($turn.recorded -or $had.Count)); $say = @{}   # somebody has it already = the SuperAdmins need not step in
    # MAIL-2 item 2: each recipient's Notifications -- this alert on/off and their severity floor, read at send time.
    $open = @($(if ($turn) { $turn.tell })); $alertRcpts = @($(if ($turn) { $turn.to } else { $plan.to }))
    if ($alertRcpts.Count -and (Get-Command Get-PimMailNotificationPrefsFromStore -ErrorAction SilentlyContinue) -and (Get-Command Select-PimNotificationRecipients -ErrorAction SilentlyContinue)) {
        $alertRcpts = @((Select-PimNotificationRecipients -Prefs (Get-PimMailNotificationPrefsFromStore) -Recipients $alertRcpts -Type $Event -Kind 'alert').keep)
        if (-not $alertRcpts.Count -and -not $had.Count -and -not $open.Count) { & $__tell @{ off = 1; reason = 'every recipient switched this alert off' }; return $true }   # handled: every recipient switched this alert off (or it is below their floor)
    }
    $now = $alertRcpts
    while ($true) {
        foreach ($rcpt in $now) {
            $why = ''; $n = $failedN
            if ($turn) { $say["$rcpt"] = 'asked'; Set-PimAlertReceipt -ConnectionString $cs -Key $key -Say $say; $say = @{} }
            try { $r = Send-PimNotifyMail -Type 'alert-notice' -Tokens $tokens -Recipient $rcpt; if ($r.sent) { $sent++; $say["$rcpt"] = 'got'; continue }; $why = "$($r.reason)" }
            catch { $why = "$($_.Exception.Message)" }
            if ($why) { $lastReason = $why }
            if ((Get-Command Test-PimMailHoldReason -ErrorAction SilentlyContinue) -and (Test-PimMailHoldReason -Reason $why)) { $heldN++ }
            elseif ((Get-Command Test-PimMailNotKnown -ErrorAction SilentlyContinue) -and (Test-PimMailNotKnown -Reason $why)) { $open += "$rcpt" }
            else { $failedN++ }
            $say["$rcpt"] = $(if ($open -contains "$rcpt") { 'open' } else { 'no' })
            if ($failedN -gt $n) { $refused += "$rcpt" }
        }
        # ALERT-FINDS-SOMEBODY-1: everybody who is set was refused (they have left, the address is wrong) = the SuperAdmins get it
        if ($asked -or -not $serious -or $sent -or $heldN -or $open.Count -or -not $failedN) { break }
        $asked = $true
        $now = @((Get-PimAlertSuperAdmins -ConnectionString "$cs" -Except $alertRcpts).to)
        if (-not $now.Count) { break }
        $alertRcpts = @($alertRcpts) + $now; $went = $true
    }
    $toAdmins = [bool]($plan.superAdmins -or ($went -and $sent))
    if ($turn -and $say.Count) { Set-PimAlertReceipt -ConnectionString $cs -Key $key -Say $say }
    if (($sent -or $had.Count) -and $refused.Count) { $lastReason = "not delivered to $($refused -join ', '): $lastReason" }
    if ($open.Count) { $lastReason = $(if ($refused.Count) { "$lastReason; " }) + "$($open -join ', '): $(Get-PimMailNotKnownText)" }
    $all = $sent + $had.Count
    & $__tell $(if ($turn -and $turn.recorded -and -not ($sent + $heldN + $failedN + $open.Count)) { @{ repeat = 1 } } else { @{ sent = $sent; held = $heldN; failed = ($failedN + $open.Count); reason = $lastReason } })
    # the list of alerts names the one who is still refused already: nothing new to put in it
    if ($turn -and $turn.recorded -and -not $all -and -not $open.Count) { Set-PimAlertReceipt -ConnectionString $cs -Key $key -Done; return $true }

    # Record the proof in the shared feed, so a scheduled-run alert is as auditable
    # as a GUI one. Without this the tick would notify people with no record of it.
    # 'failed' (nothing delivered, a real fault, not a hold): the debounce skips it, so the next run tries again. Not when it is not known
    # whether one of them has it: then a next try could be the second mail. Recipients: after their Notifications (R6-06).
    & $keep @{ sent = $all; recipients = @($had) + @($(if ($turn) { $turn.tell })) + @($alertRcpts); reason = "$lastReason"; refused = @($refused); toSuperAdmins = $toAdmins; failed = ($all -eq 0 -and $failedN -gt 0 -and -not $open.Count) }
    return $true
}

# ---------------------------------------------------------------------------
# §100.45 THROTTLED STREAK: when is throttling something PIM "cannot handle"?
# ---------------------------------------------------------------------------
# Owner 2026-10-10: "it is not to alert me about, except if you cannot handle it, but this is normal". Generous defaults:
# 12 throttled runs in a row OR 6 hours without a completed run. Both are settings in pim.Settings['Alerting']
# (throttledAfterRuns / throttledAfterHours), the same value that holds the recipients and event switches.
$script:PimThrottledAfterRunsDefault  = 12
$script:PimThrottledAfterHoursDefault = 6

function Get-PimThrottleAlertThresholds {
    <# @{ afterRuns; afterHours } from pim.Settings['Alerting'] (throttledAfterRuns / throttledAfterHours), else the defaults.
       A missing / unreadable / non-positive value keeps its default. Never throws. #>
    param([AllowNull()][object]$Alerting)
    $out = [ordered]@{ afterRuns = $script:PimThrottledAfterRunsDefault; afterHours = [double]$script:PimThrottledAfterHoursDefault }
    $raw = $Alerting
    if ($null -eq $raw) {
        try {
            $cs = $null
            if (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue) { $cs = Get-PimSqlSettingsConnectionString }
            if ("$cs".Trim() -and (Get-Command Get-PimSqlSetting -ErrorAction SilentlyContinue)) { $raw = Get-PimSqlSetting -ConnectionString $cs -Name 'Alerting' }
        } catch { $raw = $null }
    }
    if ($raw -is [string]) { try { $raw = $raw | ConvertFrom-Json } catch { $raw = $null } }
    $r = 0; $h = 0.0
    try { if ([int]::TryParse("$(Get-PimJobAlertField -Item $raw -Name 'throttledAfterRuns')", [ref]$r) -and $r -gt 0) { $out.afterRuns = $r } } catch { }
    try { if ([double]::TryParse("$(Get-PimJobAlertField -Item $raw -Name 'throttledAfterHours')", [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$h) -and $h -gt 0) { $out.afterHours = $h } } catch { }
    return [pscustomobject]$out
}

function Get-PimThrottleStreak {
    <#
      PURE. The throttled streak a new THROTTLED run belongs to. -Previous = the job's previous finished run that says
      something about its health (the caller steps over running / skipped / unimplemented / interrupted), or $null.
      Returns @{ count; sinceUtc; stuck; alert; kind }:
        count    -- throttled runs in a row, this one included (the previous record carries its own count)
        sinceUtc -- when the streak started (the first throttled run's start)
        stuck    -- count >= -AfterRuns, or the streak is -AfterHours old: PIM is not handling it
        alert    -- stuck NOW and not already stuck on the previous run: the ONE run that mails. The next completed run
                    ends the streak by itself (no acknowledgement -- the self-heal rule).
        kind     -- throttled | service | mixed: what every run of the streak was (a run without a transientKind = throttled)
    #>
    param([AllowNull()][object]$Previous, [Parameter(Mandatory)][object]$Run, [int]$AfterRuns = $script:PimThrottledAfterRunsDefault,
          [double]$AfterHours = $script:PimThrottledAfterHoursDefault)
    $styles = [System.Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal'
    $parse = { param($v) if ($v -is [datetime]) { return $v.ToUniversalTime() }; $d = [datetime]::MinValue; if ("$v".Trim() -and [datetime]::TryParse("$v", [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$d)) { return $d }; return $null }
    $start = & $parse (Get-PimJobAlertField -Item $Run -Name 'startedUtc')
    $end   = & $parse (Get-PimJobAlertField -Item $Run -Name 'finishedUtc')
    if ($null -eq $end) { $end = $start }
    $count = 1; $since = $start; $prevStuck = $false
    $kindOf = { param($o, $names) foreach ($nm in $names) { $kv = "$(Get-PimJobAlertField -Item $o -Name $nm)".Trim().ToLowerInvariant(); if ($kv) { return $kv } }; return 'throttled' }
    $kind = & $kindOf $Run @('transientKind')
    $prevSt = "$(Get-PimJobAlertField -Item $Previous -Name 'status')".Trim().ToLowerInvariant()
    if ($Previous -and $prevSt -eq 'throttled') {
        $pc = 0; try { $pc = [int](Get-PimJobAlertField -Item $Previous -Name 'throttleCount') } catch { $pc = 0 }
        $count = [Math]::Max(1, $pc) + 1
        $ps = & $parse (Get-PimJobAlertField -Item $Previous -Name 'throttleSinceUtc')
        if ($null -eq $ps) { $ps = & $parse (Get-PimJobAlertField -Item $Previous -Name 'startedUtc') }
        if ($null -ne $ps) { $since = $ps }
        $pst = Get-PimJobAlertField -Item $Previous -Name 'throttleStuck'
        $prevStuck = ($null -ne $pst -and [bool]$pst)
        if ((& $kindOf $Previous @('throttleStreakKind', 'transientKind')) -ne $kind) { $kind = 'mixed' }
    }
    $ageH = 0.0; if ($null -ne $since -and $null -ne $end) { $ageH = ($end - $since).TotalHours }
    $stuck = ($count -ge [Math]::Max(1, $AfterRuns)) -or ($AfterHours -gt 0 -and $ageH -ge $AfterHours)
    return [pscustomobject]@{
        count    = [int]$count
        sinceUtc = $(if ($null -ne $since) { $since.ToString('o') } else { '' })
        stuck    = [bool]$stuck
        alert    = [bool]($stuck -and -not $prevStuck)
        kind     = "$kind"
    }
}

# ---------------------------------------------------------------------------
# ALERT-QUIET-1 (framework ALERT-MAIL-1 point 2, agreed 2026-12-06; owner: "I only want to have mail with 3-5 recurring
# failed events"): a FAILED job mails only from its 3rd failed run in a row; a job that runs daily or rarer mails on the first;
# a critical job mails at once. Below the line the run is still RECORDED (run history, Jobs page, uplink run report) -- only
# the mail is held. Literals as functions (a $script: value read from another script scope is $null).
# ---------------------------------------------------------------------------
function Get-PimAlertFailRunsInRow       { <# PURE. LITERAL. A failing job mails from this many failed runs in a row. #> return 3 }
function Get-PimAlertDailyJobMinutes     { <# PURE. LITERAL. A job whose interval is at least this many minutes mails on the first failure. #> return 1440 }
function Get-PimAlertCriticalJobTypes    { <# PURE. LITERAL. Job types whose failure always mails at once. #> return @('emergency-override', 'break-glass') }

function Get-PimFailureStreak {
    <#
      PURE. The failure streak a FAILED run belongs to. -Previous = the job's previous finished run that says something about
      its health (the caller steps over running / skipped / unimplemented / interrupted / cancelled), or $null.
      -> @{ count; sinceUtc }: failed runs in a row, this one included; when the streak started. A completed / warning / held /
      throttled previous run ends the streak (a throttled run is Microsoft's, it has its own streak).
    #>
    param([AllowNull()][object]$Previous, [Parameter(Mandatory)][object]$Run)
    $count = 1; $since = "$(Get-PimJobAlertField -Item $Run -Name 'startedUtc')"
    if ($Previous -and "$(Get-PimJobAlertField -Item $Previous -Name 'status')".Trim().ToLowerInvariant() -eq 'failed') {
        $pc = 0; try { $pc = [int](Get-PimJobAlertField -Item $Previous -Name 'failCount') } catch { $pc = 0 }
        $count = [Math]::Max(1, $pc) + 1
        $ps = "$(Get-PimJobAlertField -Item $Previous -Name 'failSinceUtc')".Trim()
        if (-not $ps) { $ps = "$(Get-PimJobAlertField -Item $Previous -Name 'startedUtc')".Trim() }
        if ($ps) { $since = $ps }
    }
    return [pscustomobject]@{ count = [int]$count; sinceUtc = "$since" }
}

function Test-PimAlertBelowFailureThreshold {
    <#
      PURE. ALERT-QUIET-1: is this run's mail HELD because the failure is below the line? -> @{ quiet; reason }.
      Only a 'failed' run is ever held. Never held: a daily-or-rarer job (intervalMinutes >= 1440), a critical job type, a
      record without a streak (failCount missing = an older writer: mailed as before), or the streak at / over the line.
    #>
    param([Parameter(Mandatory)][object]$Run)
    $out = [ordered]@{ quiet = $false; reason = '' }
    if ("$(Get-PimJobAlertField -Item $Run -Name 'status')".Trim().ToLowerInvariant() -ne 'failed') { return [pscustomobject]$out }
    if ("$(Get-PimJobAlertField -Item $Run -Name 'type')".Trim().ToLowerInvariant() -in @(Get-PimAlertCriticalJobTypes)) { return [pscustomobject]$out }
    $iv = 0; try { $iv = [int](Get-PimJobAlertField -Item $Run -Name 'intervalMinutes') } catch { $iv = 0 }
    if ($iv -ge (Get-PimAlertDailyJobMinutes)) { return [pscustomobject]$out }
    $fc = Get-PimJobAlertField -Item $Run -Name 'failCount'
    if ($null -eq $fc -or "$fc".Trim() -eq '') { return [pscustomobject]$out }
    $n = 0; try { $n = [int]$fc } catch { return [pscustomobject]$out }
    $line = Get-PimAlertFailRunsInRow
    if ($n -ge $line) { return [pscustomobject]$out }
    $out.quiet = $true
    $out.reason = "failed $n time(s) in a row -- recorded, mailed from the ${line}rd failed run in a row"
    return [pscustomobject]$out
}
