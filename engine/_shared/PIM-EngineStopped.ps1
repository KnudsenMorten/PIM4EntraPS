<#
  PIM-EngineStopped.ps1 -- ENGINE-STOPPED-NOTICE-1 step 1 (3.1.99, owner decision 87590017, 2026-12-17). The UPDATE JOB looks at the engine
  job on every 15-minute check and reports what it sees to Invardia; Invardia judges and mails the customer's contact. PIM sends no mail
  for it and keeps no alarm of its own: the engine is what stands still, so nothing here goes through the engine.

  The report = the heartbeat's "Engine" (sent by the update job itself, engine/_shared/PIM-Uplink.ps1 Send-PimUplinkPostUpdateHeartbeat):
    { state; reason; lastCompletedUtc; lastCompletedRun; runningSinceUtc; everyMinutes; checkedUtc; mailBy }
    state    running  a run is going, or one ended well inside the limit
             stopped  no run ended well for 60 minutes (12 x the engine's own interval when that is longer), and none is going
             planned  the same, with a reason that is no fault (update-running / switched-off / demo / new-install = under a day old)
             unknown  something needed for the answer could not be read -- never a stop (reason not-readable)
    reason   no-run | every-run-fails | update-running | switched-off | not-readable | new-install | demo
  A LONG run and a HANGING one. A run going counts as working while it is inside the job's own run limit (replicaTimeout) and nothing
  shows that it hangs. It hangs when (1) the 15-minute scan right before this one found that it never started, or is silent far past its
  usual length, and could not stop it (a run it did stop is no longer going), or (2) the run's own progress mark (its locks) has not moved
  for 60 minutes. A run without a mark, or with one that cannot be read, counts as working.
  START ONCE: the first check that finds "stopped, nothing was started" starts the engine once itself. One start per stop (the stop is
  named by the last run that ended well), stored BEFORE the start, so two checks never both start it.

  PURE parts take everything as parameters; Invoke-PimEngineStoppedCheck only takes seams. ASCII. PS 5.1 + 7.
#>
#Requires -Version 5.1
Set-StrictMode -Off
if (-not (Get-Command ConvertTo-PimUpdateNowUtc -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-UpdateNow.ps1') }

function Get-PimEngineStoppedSettingName { <# PURE. LITERAL. { lastCompletedUtc; lastCompletedRun; startedFor; startedUtc; startedRun } #> return 'EngineCheck' }
function Get-PimEngineStoppedMinutes     { <# PURE. LITERAL. No completed run for this long = stopped. #> return 60 }
function Get-PimEngineStoppedIntervals   { <# PURE. LITERAL. ...or for this many of the engine's own intervals, when that is longer. #> return 12 }
function Get-PimEngineAfterUpdateMinutes { <# PURE. LITERAL. The time after an update or an image swap that counts as planned. #> return 60 }
function Get-PimEngineSwapMaxMinutes     { <# PURE. LITERAL. An image swap that is "going" for longer no longer explains a stop. #> return 180 }

function Get-PimEngineEveryMinutes {
    <# PURE. The engine job's interval from its cron: '*/5 * * * *' = 5, '* * * * *' = 1, '7 * * * *' = 60; anything else = $null (left out). #>
    param([AllowNull()][AllowEmptyString()][string]$Cron)
    $c = ("$Cron".Trim() -replace '\s+', ' ')
    if ($c -match '^\*/([1-9]\d?) \* \* \* \*$' -and [int]$Matches[1] -le 59) { return [int]$Matches[1] }
    if ($c -eq '* * * * *') { return 1 }
    if ($c -match '^[0-5]?\d \* \* \* \*$') { return 60 }
    return $null
}

function Get-PimEngineLimitMinutes {
    <# PURE. How long without a completed run is a stop: 60 minutes, or 12 intervals when that is longer. #>
    param([AllowNull()][object]$EveryMinutes)
    $n = 0; if ($null -ne $EveryMinutes) { [void][int]::TryParse("$EveryMinutes", [ref]$n) }
    return [int][math]::Max((Get-PimEngineStoppedMinutes), ($n * (Get-PimEngineStoppedIntervals)))
}

function Get-PimEngineHangingRuns {
    <#
      PURE. The executions that count as hanging: -NotStopped (the scan's stopFailed entries, each with .execution) and, from the lock map
      (-Locks), every execution whose progress mark (the newest of progressUtc and acquiredUtc over ALL its locks) is 60 minutes old or
      more. An execution with a lock whose times cannot be read is never called hanging. -> string[]
    #>
    param([AllowNull()][object[]]$NotStopped = @(), [AllowNull()][System.Collections.IDictionary]$Locks, [datetime]$NowUtc = [datetime]::UtcNow, [int]$Minutes = 60)
    $out = @(@($NotStopped) | Where-Object { $_ -and "$($_.execution)".Trim() } | ForEach-Object { "$($_.execution)".Trim() })
    $mark = @{}; $unsure = @{}
    if ($Locks) {
        foreach ($k in @($Locks.Keys)) {
            $x = "$(Get-PimUpdateNowField $Locks[$k] 'execution')".Trim(); if (-not $x) { continue }
            $times = @(@('progressUtc', 'acquiredUtc') | ForEach-Object { ConvertTo-PimUpdateNowUtc (Get-PimUpdateNowField $Locks[$k] $_) } | Where-Object { $null -ne $_ })
            if (-not $times.Count) { $unsure[$x] = 1; continue }
            foreach ($t in $times) { if (-not $mark.ContainsKey($x) -or $t -gt $mark[$x]) { $mark[$x] = $t } }
        }
    }
    foreach ($x in @($mark.Keys)) { if (-not $unsure.ContainsKey($x) -and ($NowUtc.ToUniversalTime() - $mark[$x]).TotalMinutes -ge $Minutes) { $out += $x } }
    return @($out | Select-Object -Unique)
}

function Get-PimEngineRunFacts {
    <#
      PURE. What the engine job's executions say. -Executions: ConvertTo-PimUpdateNowExecutions' list ($null = not readable). -Stored: the
      setting (the newest completed run seen before -- Azure keeps only so many executions). -RunLimitSeconds: the job's replicaTimeout
      (0 = not known: a run is then never too long). -> @{ readable; lastCompletedUtc; lastCompletedRun; runningSinceUtc; started; failed }
        started / failed   runs that started / that ended without success inside the last -WindowMinutes (a hanging run is neither)
    #>
    param([AllowNull()][object[]]$Executions, [AllowNull()][object]$Stored, [string[]]$Hanging = @(), [int]$RunLimitSeconds = 0, [int]$WindowMinutes = 60, [datetime]$NowUtc = [datetime]::UtcNow)
    $o = @{ readable = $false; lastCompletedUtc = $null; lastCompletedRun = ''; runningSinceUtc = $null; running = $false; started = 0; failed = 0 }
    if ($null -eq $Executions) { return $o }
    $now = $NowUtc.ToUniversalTime(); $o.readable = $true
    $sAt = ConvertTo-PimUpdateNowUtc (Get-PimUpdateNowField $Stored 'lastCompletedUtc')
    if ($null -ne $sAt -and $sAt -le $now.AddMinutes(5)) { $o.lastCompletedUtc = $sAt; $o.lastCompletedRun = "$(Get-PimUpdateNowField $Stored 'lastCompletedRun')" }
    foreach ($e in @($Executions | Where-Object { $null -ne $_ })) {
        $st = "$($e.status)".Trim(); $from = ConvertTo-PimUpdateNowUtc $e.startUtc; $to = ConvertTo-PimUpdateNowUtc $e.endUtc
        if ($st -eq 'Succeeded') {
            $at = if ($null -ne $to) { $to } else { $from }
            if ($null -eq $at) { $o.readable = $false; continue }   # it ended well, and nobody can say when: no stop on that
            if ($null -eq $o.lastCompletedUtc -or $at -gt $o.lastCompletedUtc) { $o.lastCompletedUtc = $at; $o.lastCompletedRun = "$($e.name)" }
        }
        elseif ($st -match '^(Running|Processing|Unknown)$') {
            if ($Hanging -contains "$($e.name)") { continue }
            if ($null -ne $from -and $RunLimitSeconds -gt 0 -and ($now - $from).TotalSeconds -gt $RunLimitSeconds) { continue }
            $o.running = $true
            if ($null -ne $from -and ($null -eq $o.runningSinceUtc -or $from -lt $o.runningSinceUtc)) { $o.runningSinceUtc = $from }
        }
        if ($null -ne $from -and ($now - $from).TotalMinutes -le $WindowMinutes) {
            $o.started++
            if ($st -match '^(Failed|Degraded|Stopped)$') { $o.failed++ }
        }
    }
    return $o
}

function Get-PimEnginePlannedReason {
    <#
      PURE. Why a standing engine is no fault. -Facts (every key must be there; $null = not readable):
        updaterRunning (bool)  schemaHold (bool)  updateEndedUtc ('' = none)  swapPhase ('' = none)  swapUtc ('' = none)
        jobsOff (bool)  suspended (bool)  demo (bool)  installedUtc
      Updates on hold is NOT a reason: the engine runs on while updates are held.
      -> @{ known; planned; reason; why }. known $false = something could not be read and nothing else explains it: not a stop.
    #>
    param([AllowNull()][System.Collections.IDictionary]$Facts, [datetime]$NowUtc = [datetime]::UtcNow)
    $now = $NowUtc.ToUniversalTime(); $missing = @()
    $yes = { param($r, $w) @{ known = $true; planned = $true; reason = $r; why = $w } }
    $ago = { param($v) $t = ConvertTo-PimUpdateNowUtc $v; if ($null -eq $t) { $null } else { ($now - $t).TotalMinutes } }
    if ($null -eq $Facts) { return @{ known = $false; planned = $false; reason = ''; why = 'nothing about the installation could be read' } }
    $get = { param($k) if ($Facts.Contains($k)) { $Facts[$k] } else { $null } }
    $after = Get-PimEngineAfterUpdateMinutes
    if ((& $get 'updaterRunning') -eq $true) { return (& $yes 'update-running' 'an update is running') }
    if ((& $get 'schemaHold') -eq $true) { return (& $yes 'update-running' 'the database is being updated') }
    $m = & $ago (& $get 'updateEndedUtc'); if ($null -ne $m -and $m -ge -5 -and $m -le $after) { return (& $yes 'update-running' 'an update ended less than an hour ago') }
    $m = & $ago (& $get 'swapUtc')
    if ($null -ne $m -and $m -ge -5 -and ($m -le $after -or ("$(& $get 'swapPhase')" -in @('swapping', 'proving', 'rollingback') -and $m -le (Get-PimEngineSwapMaxMinutes)))) { return (& $yes 'update-running' 'the image is being changed, or was less than an hour ago') }
    if ((& $get 'jobsOff') -eq $true) { return (& $yes 'switched-off' 'the scheduled jobs are switched off') }
    if ((& $get 'suspended') -eq $true) { return (& $yes 'switched-off' 'the engine job is suspended, or has no schedule') }
    if ((& $get 'demo') -eq $true) { return (& $yes 'demo' 'this is a demo installation') }
    $m = & $ago (& $get 'installedUtc'); if ($null -ne $m -and $m -lt 1440) { return (& $yes 'new-install' 'the installation is less than a day old') }
    foreach ($k in 'updaterRunning', 'schemaHold', 'updateEndedUtc', 'swapPhase', 'swapUtc', 'jobsOff', 'suspended', 'demo', 'installedUtc') { if ($null -eq (& $get $k)) { $missing += $k } }
    if ($missing.Count) { return @{ known = $false; planned = $false; reason = ''; why = "could not be read: $($missing -join ', ')" } }
    return @{ known = $true; planned = $false; reason = ''; why = '' }
}

function Resolve-PimEngineState {
    <#
      PURE. The report. -Facts: Get-PimEngineRunFacts. -Planned: Get-PimEnginePlannedReason's answer, asked only when it matters
      (a scriptblock). -> @{ field (ordered: Invardia's keys, only the known ones); why; startNow }
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Facts, [scriptblock]$Planned, [AllowNull()][object]$EveryMinutes, [datetime]$NowUtc = [datetime]::UtcNow)
    $now = $NowUtc.ToUniversalTime(); $limit = Get-PimEngineLimitMinutes -EveryMinutes $EveryMinutes
    $state = ''; $reason = ''; $why = ''
    if (-not $Facts.readable) { $state = 'unknown'; $reason = 'not-readable'; $why = 'the engine''s runs could not be read' }
    if ($Facts.running) { $state = 'running'; $reason = ''; $why = 'a run is going' }
    elseif ($null -ne $Facts.lastCompletedUtc -and ($now - $Facts.lastCompletedUtc).TotalMinutes -le $limit) { $state = 'running'; $reason = ''; $why = 'a run ended well inside the limit' }
    if (-not $state) {
        $p = $null; try { $p = & $Planned } catch { $p = $null }
        if ($null -eq $p) { $p = @{ known = $false; planned = $false; reason = ''; why = 'the planned reasons could not be read' } }
        if ($p.planned) { $state = 'planned'; $reason = "$($p.reason)"; $why = "$($p.why)" }
        elseif (-not $p.known) { $state = 'unknown'; $reason = 'not-readable'; $why = "$($p.why)" }
        elseif ($Facts.started -gt 0 -and $Facts.failed -eq $Facts.started) { $state = 'stopped'; $reason = 'every-run-fails'; $why = "$($Facts.failed) run(s) started, none ended well" }
        else { $state = 'stopped'; $reason = 'no-run'; $why = $(if ($Facts.started) { 'a run started, but none ended well or is working' } else { 'no run was started' }) }
    }
    $f = [ordered]@{ state = $state }
    if ($reason) { $f['reason'] = $reason }
    if ($null -ne $Facts.lastCompletedUtc) { $f['lastCompletedUtc'] = ConvertTo-PimUpdateNowIso $Facts.lastCompletedUtc }
    if ("$($Facts.lastCompletedRun)".Trim()) { $f['lastCompletedRun'] = "$($Facts.lastCompletedRun)" }
    if ($state -eq 'running' -and $Facts.running -and $null -ne $Facts.runningSinceUtc) { $f['runningSinceUtc'] = ConvertTo-PimUpdateNowIso $Facts.runningSinceUtc }
    if ($null -ne $EveryMinutes) { $f['everyMinutes'] = [int]$EveryMinutes }
    $f['checkedUtc'] = ConvertTo-PimUpdateNowIso $now
    $f['mailBy'] = 'invardia'   # step 2 (a later release): 'install' where the update job has the mail right
    return @{ field = $f; why = $why; startNow = [bool]($state -eq 'stopped' -and $reason -eq 'no-run' -and -not $Facts.started) }
}

function Invoke-PimEngineStoppedCheck {
    <#
      One check. Seams: -ReadJob { } (ARM GET of the engine job), -ReadExecutions { } (ARM GET of its executions), -ReadLocks { } (the lock
      map), -ReadPlanned { param($Job) } (the facts of Get-PimEnginePlannedReason), -GetSetting / -SetSetting (the stored record),
      -Start { } -> @{ ok; execution; reason }. NEVER throws. -> @{ field; lines[]; started }
    #>
    param([Parameter(Mandatory)][scriptblock]$ReadJob, [Parameter(Mandatory)][scriptblock]$ReadExecutions, [scriptblock]$ReadLocks, [Parameter(Mandatory)][scriptblock]$ReadPlanned,
          [Parameter(Mandatory)][scriptblock]$GetSetting, [Parameter(Mandatory)][scriptblock]$SetSetting, [Parameter(Mandatory)][scriptblock]$Start,
          [AllowNull()][object[]]$NotStopped = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    $lines = @(); $started = $false
    $job = $null; try { $job = & $ReadJob } catch { $lines += "the engine job could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    $cfg = Get-PimUpdateNowField (Get-PimUpdateNowField $job 'properties') 'configuration'
    $every = Get-PimEngineEveryMinutes -Cron "$(Get-PimUpdateNowField (Get-PimUpdateNowField $cfg 'scheduleTriggerConfig') 'cronExpression')"
    $limitSec = 0; [void][int]::TryParse("$(Get-PimUpdateNowField $cfg 'replicaTimeout')", [ref]$limitSec)
    # an empty list is an answer (nothing ran); only no answer is "not readable"
    $ex = $null; try { $raw = & $ReadExecutions; if ($null -ne $raw) { $ex = @(ConvertTo-PimUpdateNowExecutions -Items $raw) } } catch { $ex = $null; $lines += "the engine's runs could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    $rec = $null; $recRead = $false; try { $rec = ConvertFrom-PimUpdateNowStored (& $GetSetting); $recRead = $true } catch { $lines += "the stored record could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))" }
    $locks = $null; if ($ReadLocks) { try { $locks = & $ReadLocks } catch { $locks = $null } }
    $hang = @(Get-PimEngineHangingRuns -NotStopped $NotStopped -Locks $locks -NowUtc $NowUtc)
    $facts = Get-PimEngineRunFacts -Executions $ex -Stored $rec -Hanging $hang -RunLimitSeconds $limitSec -WindowMinutes (Get-PimEngineLimitMinutes -EveryMinutes $every) -NowUtc $NowUtc
    $r = Resolve-PimEngineState -Facts $facts -EveryMinutes $every -NowUtc $NowUtc -Planned { Get-PimEnginePlannedReason -Facts (& $ReadPlanned $job) -NowUtc $NowUtc }
    if ($r.field.state -ne 'running') { $lines += "the engine: $($r.field.state)$(if ($r.field.Contains('reason')) { " ($($r.field.reason))" }) -- $($r.why); the last run that ended well: $(if ($r.field.Contains('lastCompletedUtc')) { $r.field.lastCompletedUtc } else { 'not known' })" }
    # what the next check must still know: the newest completed run, and which stop this job already started the engine for
    $new = [ordered]@{ lastCompletedUtc = "$($r.field['lastCompletedUtc'])"; lastCompletedRun = "$($r.field['lastCompletedRun'])"
                       startedFor = "$(Get-PimUpdateNowField $rec 'startedFor')"; startedUtc = (ConvertTo-PimUpdateNowIso (Get-PimUpdateNowField $rec 'startedUtc')); startedRun = "$(Get-PimUpdateNowField $rec 'startedRun')" }
    $stop = $(if ($new.lastCompletedRun) { $new.lastCompletedRun } else { 'none' })
    $save = $recRead -and (("$(Get-PimUpdateNowField $rec 'lastCompletedRun')" -cne $new.lastCompletedRun) -or ((ConvertTo-PimUpdateNowIso (Get-PimUpdateNowField $rec 'lastCompletedUtc')) -cne $new.lastCompletedUtc))
    $go = $r.startNow -and $recRead -and $new.startedFor -cne $stop
    if ($go) { $new.startedFor = $stop; $new.startedUtc = (ConvertTo-PimUpdateNowIso $NowUtc); $new.startedRun = ''; $save = $true }
    if ($save) { try { $null = & $SetSetting ([pscustomobject]$new) } catch { $go = $false; $lines += "the record could not be stored ($((("$($_.Exception.Message)") -split "`n")[0]))$(if ($r.startNow) { ' -- the engine is not started' })" } }
    if ($go) {
        $s = $null; try { $s = & $Start } catch { $s = @{ ok = $false; execution = ''; reason = "$((("$($_.Exception.Message)") -split "`n")[0])" } }
        $started = [bool]($s -and $s.ok)
        $lines += $(if ($started) { "the engine: started once by the update job$(if ("$($s.execution)") { " ($($s.execution))" })" } else { "the engine: could not be started by the update job ($($s.reason))" })
        if ($started -and "$($s.execution)") { $new.startedRun = "$($s.execution)"; try { $null = & $SetSetting ([pscustomobject]$new) } catch { } }
    }
    return @{ field = $r.field; lines = @($lines); started = $started }
}
