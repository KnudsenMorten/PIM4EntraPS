<#
  PIM4EntraPS -- job LANES: per-area locks instead of one tick-wide lease (§95.2o, operator 2026-10-07).

  Measured on a customer environment 2026-10-07: the whole tick ran under ONE lease, so a 30-minute full reconcile made
  every 5-minute tick skip ("another runner holds the lease"), a "Run now" pressed meanwhile waited the whole time, and a
  job that had failed BEFORE the fix stayed red while the fix ran. Operator: "why can we only have one job run at the same
  time, it makes no sense" / "i wi let you decide what to build".

  What this file decides:
    * AREAS -- what a job writes. Every engine scope belongs to ONE area (groups / admins / entra-roles / policies / azure /
      workloads / reviews); the other jobs that write the tenant name theirs; every job also holds 'job:<name>' so the same
      job never runs twice at once. Two runs on the same area never run side by side; runs on different areas do.
    * LOCKS -- one pim.Settings row ('SchedulerLocks', per scheduler instance) holding { areas: { <area>: { owner, job,
      runId, acquiredUtc, expiresUtc, execution } } }, changed only by a compare-and-set (like the trigger list). A lock
      expires at its TTL unless the run renews it (the engine's per-item heartbeat does). A lock whose execution the
      platform reports ENDED is taken over at once (the BUG-268 rule, per area).
    * CAP -- at most $script:PimLaneCapDefault runs side by side (Graph throttling, CPU, SQL); PIM_SCHED_MAX_PARALLEL (1-8).
    * A multi-area engine run (the daily full reconcile, a trigger over 'All') holds only 'job:<name>' plus the ONE area
      of the scope it is on: the engine asks the scope gate before each scope (Invoke-PimScopeGate).
    * The EXECUTION TIME LIMIT -- a job that will not fit in what is left of this execution waits for the next one instead
      of being killed half-way (which is what left runs 'running' until a later tick closed them as interrupted).
    * Why a run was INTERRUPTED (Get-PimInterruptedRunVerdict): an update restart or a platform stop is not a product
      failure; a crash or a time-limit kill is. An execution that ended Succeeded without the run's result (RUN-NO-RESULT,
      PIM 100.143) is interrupted: once is not a failure, twice in a row is.

  Every pure function takes its inputs as parameters (time injected) and is tested offline: tests/Test-PimJobLanes.ps1.
#>

Set-StrictMode -Off
if (-not (Get-Command Get-PimTimeSortKey -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-DateSafe.ps1') }   # Get-PimTimeSortKey: times are sorted as times

$script:PimLocksSettingName      = 'SchedulerLocks'
$script:PimLocksMemory           = $null     # in-memory lock document (one process: tests, a single local tick)
$script:PimLaneCapDefault        = 4
$script:PimScopeGateWaitSeconds  = 900       # how long a multi-area run waits for the area its next scope needs
$script:PimScopeGatePollSeconds  = 10
$script:PimLockGraceMinutes      = 3         # a 'running' record whose owner holds no lock is closed after this
$script:PimHeldAreas             = @{}       # area -> runId, held by THIS process
$script:PimExecStatusCache       = @{}       # execution -> platform status, per tick
$script:PimDeadLockOwners        = @{}       # owner -> @{ execution; status } taken over this tick
$script:PimScopeGateCtx          = $null
# PIM 100.166 (c) NO-PROGRESS REPORT (owner 2026-10-15 via SI: "report on no progress, keep running"; "a log gap is not a
# hang" -- logs lag 10-20 min and some reads are silent ~25 min). A live run whose progress mark has not moved for this long
# is REPORTED once per stall (Jobs page line + one warning mail, debounced a day); it is never stopped or failed.
$script:PimNoProgressMinutes     = 60

# One area per engine scope (provider scope, lower case). A scope missing here is its own area 'engine:<scope>' -- never
# shared with anything, so an unknown provider can never run beside the provider it might collide with... except itself.
$script:PimEngineScopeAreas = [ordered]@{
    'administrativeunits' = 'groups'; 'groups' = 'groups'; 'administrativeunitmembers' = 'groups'; 'groupowners' = 'groups'
    'groupmembers' = 'groups'; 'groupretirement' = 'groups'
    'admins' = 'admins'; 'admintap' = 'admins'; 'adminmembers' = 'admins'; 'adminoffboarding' = 'admins'; 'hybridadprovisioning' = 'admins'
    'entraroles' = 'entra-roles'; 'rolesaus' = 'entra-roles'; 'entrarolesdirect' = 'entra-roles'
    'groupspolicies' = 'policies'; 'entrarolepolicies' = 'policies'
    'azres' = 'azure'; 'azrespolicies' = 'azure'
    'defenderxdrroles' = 'workloads'; 'intuneroles' = 'workloads'; 'entraapprole' = 'workloads'; 'workloadconnectors' = 'workloads'
    'accessreviews' = 'reviews'
}
# The shipped scope GROUPS (Get-PimEngineScopeAliasMap), for a process that has not loaded the engine (the Manager).
$script:PimScopeGroupAreas = @{
    'adminaccounts' = @('admins'); 'entraroleassignments' = @('entra-roles'); 'pimpolicies' = @('policies')
    'groupscreatemodifypolicy' = @('groups'); 'groupsassignment' = @('groups'); 'workloads' = @('workloads')
}
# Jobs that are not engine runs but WRITE something an engine area owns, or must never overlap another writer.
$script:PimJobTypeAreas = @{
    'emergency-override' = @('policies')        # turns approval off / restores it on group policies
    'queue-apply'        = @('queue')           # committed queue actions (TAP re-issue, revoke, ...)
    'servicenow-intake'  = @('queue')
    'msp-pull'           = @('msp')
    'rfa-sync'           = @('admins')          # RFA windows: admin access on / off
    'company-review'     = @('admins')          # consultant lifecycle
    'access-review-cycle'= @('reviews')
    'hybrid-ad-apply'    = @('hybrid-ad'); 'hybrid-ad-groups' = @('hybrid-ad'); 'hybrid-ad-sync' = @('hybrid-ad'); 'hybrid-ad-changes' = @('hybrid-ad')
    'hybrid-ad-servers'  = @('hybrid-servers'); 'hybrid-ad-sync-servers' = @('hybrid-servers')
}
# Jobs page groups (operator 2026-10-07: "if the gui layout for the job queue can be improved").
$script:PimJobGroupByType = @{
    'engine-delta' = 'Engine'; 'engine-full' = 'Engine'; 'queue-apply' = 'Engine'; 'emergency-override' = 'Engine'; 'msp-pull' = 'Engine'
    'hybrid-ad-apply' = 'Engine'; 'hybrid-ad-groups' = 'Engine'; 'hybrid-ad-sync' = 'Engine'; 'hybrid-ad-changes' = 'Engine'
    'hybrid-ad-servers' = 'Engine'; 'hybrid-ad-sync-servers' = 'Engine'; 'rfa-sync' = 'Engine'
    'reminders' = 'Reports'; 'escalations' = 'Reports'; 'daily-summary' = 'Reports'; 'tier-report' = 'Reports'
    'owner-review' = 'Reports'; 'autoextend-report' = 'Reports'; 'mgmt-report' = 'Reports'; 'coverage' = 'Reports'; 'target-check' = 'Reports'; 'azure-pim-only' = 'Reports'; 'database-job-check' = 'Reports'; 'pending-check' = 'Reports'; 'trust-check' = 'Reports'; 'workload-prereqs' = 'Reports'; 'policy-defaults' = 'Reports'; 'custom-extensions' = 'Reports'
    'licence-request' = 'Updates'; 'licence-check' = 'Updates'; 'uplink' = 'Updates'; 'install-key' = 'Updates'; 'enrolled-tenants' = 'Updates'
}

function Get-PimJobGroup {
    # PURE. Engine / Maintenance / Reports / Updates -- the section of the Jobs page a job type is listed under.
    param([string]$Type)
    $t = "$Type".Trim().ToLowerInvariant()
    if ($script:PimJobGroupByType.ContainsKey($t)) { return $script:PimJobGroupByType[$t] }
    return 'Maintenance'
}

# UPLINK-QUIET (owner 2026-11-10, wizard "Rename + no customer mail"): the name a PERSON sees for a job type, where it differs
# from the job's own name. Customers read "uplink" as the MSP tenant link; the job is PIM Manager's link to Invardia support.
# The job's name and type stay 'uplink' everywhere else (schedules, SQL keys, run records, Invardia's job ids).
$script:PimJobDisplayNameByType = @{
    'uplink' = 'Invardia support link'
}

function Get-PimJobDisplayName {
    # PURE. The label shown for a job (Jobs page, alert mails): its type's display name, else the job's own name.
    param([string]$Name, [string]$Type)
    $t = "$Type".Trim().ToLowerInvariant(); if (-not $t) { $t = "$Name".Trim().ToLowerInvariant() }
    if ($t -and $script:PimJobDisplayNameByType.ContainsKey($t)) { return $script:PimJobDisplayNameByType[$t] }
    return "$Name"
}

function Get-PimEngineScopeArea {
    # PURE. The area one engine scope writes.
    param([string]$Scope)
    $k = "$Scope".Trim().ToLowerInvariant()
    if (-not $k) { return '' }
    if ($script:PimEngineScopeAreas.Contains($k)) { return $script:PimEngineScopeAreas[$k] }
    return "engine:$k"
}

function Get-PimSingleWriterJobTypes { <# PURE. LITERAL. TRUST-1 round 4 item 1: jobs whose every run (scheduled, Run now, trigger) shares one lock. UPLINK-SLOT-1: the uplink too (two uplinks never run at once). #> return @('active-assignments-snapshot', 'drift-snapshot', 'coverage', 'uplink') }

# ---- UPLINK-SLOT-1 (found at internal 2026-11-15; framework 8.4: the uplink / heartbeat is never starved by product work) ---
# After an update three executions each ran a first-run-after-update pass side by side, filled the 4 slots, and the uplink
# waited behind them for hours. Two rules:
#   * OWN SLOT -- a job of these types never counts against the lane cap and never waits for it. Its single-writer lock
#     ('job:uplink', Get-PimSingleWriterJobTypes) still keeps two uplinks from ever running at once.
#   * FIRST-RUN LEASE -- the first scheduled engine-delta run on a new version (delta-skip code 'version': every step is read
#     for real once) holds the lease area below. Only ONE such run goes at a time across executions; the others wait (they
#     stay due, hold no slot). The lease is an ordinary lock: it expires at its TTL unless the run's heartbeat renews it,
#     and a holder whose execution the platform reports ENDED is taken over at once -- it never sticks.
function Get-PimOwnSlotJobTypes { <# PURE. LITERAL. UPLINK-SLOT-1: job types with their OWN slot (outside the lane cap). #> return @('uplink') }
# ---- LOOKUP-SLOT-1 (owner 2026-11-25, internal: New admin "still looking this up" -- "a big stability bug", "it must also work
# in env with 1 mio users") ---------------------------------------------------------------------------------------------------
# The web app reads the directory from PIM's SQL only; a name not stored yet is a 'tenant-cache' TRIGGER with scope
# 'directory-lookup' that the engine answers (exact reads, at most 200 per run -- never a tenant-wide list). It used to wait
#   * for a free slot (4 long runs in a big tenant = minutes to hours), and
#   * for the scheduled full 'tenant-cache' refresh, because its Run-now name is 'tenant-cache' = the same lock job:tenant-cache.
# Now the on-demand lookup has its OWN single-writer lock (job:directory-lookup: two lookup runs never overlap) and its OWN
# slot (never counts against, never waits for, the lane cap) -- the UPLINK-SLOT-1 pattern for one bounded, small job.
function Get-PimOwnSlotTriggerScopes { <# PURE. LITERAL. LOOKUP-SLOT-1: 'tenant-cache' scopes with their own lock + slot. #> return @('directory-lookup') }
function Test-PimOwnSlotTrigger {
    # PURE. LOOKUP-SLOT-1: is -Job a 'tenant-cache' run of an own-slot scope (the on-demand directory lookup)?
    param([object]$Job)
    if ($null -eq $Job) { return $false }
    $type = "$($Job.type)".Trim().ToLowerInvariant()
    $scope = if ($Job.PSObject.Properties['scope']) { "$($Job.scope)".Trim().ToLowerInvariant() } else { '' }
    return ($type -eq 'tenant-cache' -and $scope -and ($scope -in @(Get-PimOwnSlotTriggerScopes)))
}
function Test-PimOwnSlotArea {
    # PURE. True for a lock area that belongs to an own-slot job ('job:uplink', 'job:directory-lookup'): such a lock never takes a slot.
    param([string]$Area)
    $a = "$Area".Trim().ToLowerInvariant()
    foreach ($t in @(Get-PimOwnSlotJobTypes)) { if ($a -eq "job:$t") { return $true } }
    foreach ($s in @(Get-PimOwnSlotTriggerScopes)) { if ($a -eq "job:$s") { return $true } }
    return $false
}
function Get-PimFirstRunLeaseArea { <# PURE. LITERAL. UPLINK-SLOT-1 (b): the lock area of the first run after an update. #> return 'first-run-after-update' }
function Test-PimFirstRunLeaseNeeded {
    # PURE. UPLINK-SLOT-1 (b): a delta-skip verdict that says "run, because the running version differs from the last run's"
    # = this is a first run after an update, and it must hold the first-run lease. Anything else (skip, any other code,
    # no verdict) = no lease.
    param([AllowNull()][object]$Verdict)
    if ($null -eq $Verdict) { return $false }
    if ($Verdict.PSObject.Properties['skip'] -and [bool]$Verdict.skip) { return $false }
    return ("$($Verdict.code)" -eq 'version')
}

function Get-PimJobAreas {
    <#
      PURE-ish (uses Resolve-PimEngineScope when the engine is loaded, else the shipped scope groups). What ONE job writes:
        @{ job = 'job:<name>'; areas = @(<area>...); perScope = <bool> }
      perScope: an engine run over more than one area takes them one at a time, as it reaches each scope.
    #>
    param([Parameter(Mandatory)][object]$Job)
    $name = "$($Job.name)".Trim(); $type = "$($Job.type)".Trim().ToLowerInvariant()
    $set = New-Object System.Collections.Generic.List[string]
    $add = { param($a) if ("$a".Trim() -and -not $set.Contains("$a")) { $set.Add("$a") } }
    if ($type -in @('engine-delta', 'engine-full')) {
        $keys = @()
        if (Get-Command Get-PimEngineJobScopeKeys -ErrorAction SilentlyContinue) { try { $keys = @(Get-PimEngineJobScopeKeys -Job $Job) } catch { $keys = @() } }
        if ($keys.Count) { foreach ($k in $keys) { & $add (Get-PimEngineScopeArea -Scope $k) } }
        else {
            $sc = if ($Job.PSObject.Properties['scope'] -and "$($Job.scope)".Trim()) { "$($Job.scope)" } else { 'All' }
            foreach ($p in @("$sc" -split ',')) {
                $pk = "$p".Trim().ToLowerInvariant(); if (-not $pk) { continue }
                if ($pk -eq 'all') { foreach ($v in @($script:PimEngineScopeAreas.Values | Select-Object -Unique)) { & $add $v } }
                elseif ($script:PimScopeGroupAreas.ContainsKey($pk)) { foreach ($v in $script:PimScopeGroupAreas[$pk]) { & $add $v } }
                else { & $add (Get-PimEngineScopeArea -Scope $pk) }
            }
        }
    } elseif ($script:PimJobTypeAreas.ContainsKey($type)) {
        foreach ($v in $script:PimJobTypeAreas[$type]) { & $add $v }
    }
    $areas = @($set.ToArray() | Sort-Object)
    # TRUST-1 round 4 item 1: the three snapshot jobs write ONE stored document each -- their scheduled run, a Run now and a
    # TRIGGER ('trigger:<type>:All', no -JobName) take the SAME lock, 'job:<scheduled name>' (the shipped name = the type), so
    # two runs of one of them never write at the same time. Every other job keeps 'job:<its name>'.
    $jobKey = if ($type -in (Get-PimSingleWriterJobTypes)) { "job:$type" } else { "job:$name" }
    # LOOKUP-SLOT-1: the on-demand directory lookup has its own lock, whatever name its trigger carries ('tenant-cache')
    $ownTrig = Test-PimOwnSlotTrigger -Job $Job
    if ($ownTrig) { $jobKey = "job:$("$($Job.scope)".Trim().ToLowerInvariant())" }
    # UPLINK-SLOT-1: ownSlot = this job never counts against, and never waits for, the lane cap.
    return [pscustomobject]@{ job = $jobKey; areas = $areas; perScope = [bool]($type -in @('engine-delta', 'engine-full') -and $areas.Count -gt 1); ownSlot = [bool](($type -in @(Get-PimOwnSlotJobTypes)) -or $ownTrig) }
}

function Get-PimLaneCap {
    $c = 0
    if ([int]::TryParse("$($env:PIM_SCHED_MAX_PARALLEL)".Trim(), [ref]$c) -and $c -ge 1) { return [Math]::Min(8, $c) }
    return $script:PimLaneCapDefault
}

function Test-PimAreaLockLive {
    # PURE. A lock is live until its expiry. An expiry that cannot be READ is live (fail closed, the BUG-02 rule).
    param([object]$Lock, [Parameter(Mandatory)][datetime]$NowUtc)
    if (-not $Lock -or -not "$($Lock.owner)".Trim()) { return $false }
    $exp = [datetime]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal
    $raw = if ($Lock.expiresUtc -is [datetime]) { $Lock.expiresUtc.ToUniversalTime().ToString('o') } else { "$($Lock.expiresUtc)" }
    if ([datetime]::TryParse($raw, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$exp)) { return ($NowUtc.ToUniversalTime() -lt $exp.ToUniversalTime()) }
    return $true
}

# ---- PIM 100.166 (c3): a lock past its TTL whose execution is still RUNNING is NOT dead --------------------------------
# With the 7-day run limit (framework 12.24) one step can be silent longer than the 15-min lock TTL -- one long SQL
# statement, a Graph page loop with no heartbeat in between. Before this, the next tick swept such a lock away, took its
# areas over and closed the run's 'running' record while the run was still working: two writers on one area.
# DESIGN (SI's rule, 2026-10-15: "heartbeat for dead, report for slow, a person for stop"): a lock whose TTL has passed is
# still HELD while the platform reports its execution Running / Processing (the per-tick cached execution-status read the
# lanes already use, Get-PimLockHolderStatus; the tick's identity holds 'Reader' on its own job, BUG-268). An execution
# that ENDED keeps the TTL rule. NO ANSWER is not "ended" (LOCK-NO-ANSWER-1): the lock is held one more lock time, the
# platform is asked again at every try, and only then the lock is free. A slow run is never stopped here;
# the no-progress report (100.166 c) names it.
# WHY NOT a background heartbeat (a timer / runspace renewing the lock row during long calls): it adds a second writer
# with its own SQL token and connection racing the main thread's compare-and-set on the same row, and it would keep a
# truly HUNG process looking alive forever. The status guard is read-only, adds no writer, cannot deadlock, and it
# answers the actual question -- is that execution still there? -- instead of trusting a timer.
$script:PimLockAliveStatuses = @('Running', 'Processing')
$script:PimLockNoAnswerMinutes = 15   # LOCK-NO-ANSWER-1: one more lock time, never without end

function Test-PimAreaLockHeld {
    <#
      PURE. A lock is HELD when it is live by its TTL (Test-PimAreaLockLive), or -- past its TTL -- when the execution it
      names is in -AliveExecutions (execution name -> status, from Get-PimAliveExpiredExecutions). Without -AliveExecutions
      this is exactly Test-PimAreaLockLive.
    #>
    param([object]$Lock, [Parameter(Mandatory)][datetime]$NowUtc, [hashtable]$AliveExecutions = @{})
    if (Test-PimAreaLockLive -Lock $Lock -NowUtc $NowUtc) { return $true }
    if (-not $Lock -or -not "$($Lock.owner)".Trim() -or -not $AliveExecutions -or -not $AliveExecutions.Count) { return $false }
    $e = if ($Lock.PSObject.Properties['execution']) { "$($Lock.execution)".Trim() } else { '' }
    return [bool]($e -and $AliveExecutions.ContainsKey($e))
}

function Get-PimAliveExpiredExecutions {
    <#
      The executions named by locks that are PAST their TTL but whose execution the platform still reports Running /
      Processing: @{ <execution> = <status> }. -Status: param([string]$Execution) -> status ('' = unknown); default
      Get-PimLockHolderStatus (cached per tick, '' for this process's own execution). Never throws. Unknown = 'no answer', and
      alive for one more lock time after the lock ran out (LOCK-NO-ANSWER-1); after that not alive.
    #>
    param([System.Collections.IDictionary]$Map, [Parameter(Mandatory)][datetime]$NowUtc, [scriptblock]$Status)
    $out = @{}
    if ($null -eq $Map) { return $out }
    foreach ($k in @($Map.Keys)) {
        $l = $Map[$k]
        if (-not $l -or -not "$($l.owner)".Trim() -or (Test-PimAreaLockLive -Lock $l -NowUtc $NowUtc)) { continue }
        $e = if ($l.PSObject.Properties['execution']) { "$($l.execution)".Trim() } else { '' }
        if (-not $e -or $out.ContainsKey($e)) { continue }
        $st = ''
        try { $st = if ($Status) { "$(& $Status $e)".Trim() } else { "$(Get-PimLockHolderStatus -Execution $e)".Trim() } } catch { $st = '' }
        if ($st -in $script:PimLockAliveStatuses) { $out[$e] = $st }
        elseif (-not $st -and (Test-PimAreaLockLive -Lock $l -NowUtc $NowUtc.AddMinutes(-$script:PimLockNoAnswerMinutes))) { $out[$e] = 'no answer' }
    }
    return $out
}

function ConvertFrom-PimLocksJson {
    # The stored lock document -> an ordered hashtable area -> lock object. Accepts JSON text (once or twice encoded) or a parsed object.
    # -Strict (LOCKS-NOT-UNDERSTOOD-1): a document that is there and cannot be understood throws, so nobody takes it for "nothing is taken".
    param([AllowNull()][object]$Value, [switch]$Strict)
    $map = [ordered]@{}
    $o = $Value; $no = 'the stored list cannot be understood'
    if ($o -is [string]) { $s = "$o".Trim(); if (-not $s) { return $map }; try { $o = $s | ConvertFrom-Json } catch { if ($Strict) { throw $no }; return $map }; if ($o -is [string]) { try { $o = $o | ConvertFrom-Json } catch { if ($Strict) { throw $no }; return $map } } }
    if ($null -eq $o) { return $map }
    if ($Strict -and -not ($o -is [pscustomobject] -and (-not @($o.PSObject.Properties).Count -or ($o.PSObject.Properties['areas'] -and ($null -eq $o.areas -or $o.areas -is [pscustomobject]))))) { throw $no }
    if (-not $o.PSObject.Properties['areas'] -or $null -eq $o.areas) { return $map }
    foreach ($p in $o.areas.PSObject.Properties) { if ($p.Value) { $map[$p.Name] = $p.Value } }
    return $map
}

function ConvertTo-PimLocksJson {
    param([System.Collections.IDictionary]$Map)
    $o = [ordered]@{}
    foreach ($k in @($Map.Keys | Sort-Object)) { $o[$k] = $Map[$k] }
    return (ConvertTo-Json -InputObject ([pscustomobject]@{ areas = [pscustomobject]$o }) -Depth 6 -Compress)
}

function Get-PimSchedulerLocksRaw {
    # @{ Raw; Map; Backend = sql | read | memory | error; Cs; Name; Error }. 'read' = no compare-and-set store in this process (a
    # Manager without SQL coordinates): the locks can be SHOWN, never written.
    # R3-01 (review round 1): with SQL configured, a lock read that FAILS is Backend 'error' -- fail CLOSED: nothing may be
    # taken, renewed or released, and a reader must not take the empty map for "nobody holds a lock". It used to fall through
    # to the in-memory document: the job then "took" its locks in this process alone and ran beside the real holder (two
    # writers), and the stale-close saw no live owner and closed the live run's 'running' record.
    $name = Get-PimSchedulerSettingName -Base $script:PimLocksSettingName
    $cs = Get-PimSchedulerLeaseStoreCs
    $csFailed = ($script:PimLeaseStoreCsFailed -eq $true)
    if ($cs -or $csFailed) {
        $err = ''
        if (-not $cs) { $err = 'the SQL connection string could not be resolved' }
        elseif ((Get-Command Get-PimSqlSettingRaw -ErrorAction SilentlyContinue) -and (Get-Command Set-PimSqlSettingIfUnchanged -ErrorAction SilentlyContinue)) {
            try {
                $raw = Get-PimSqlSettingRaw -ConnectionString $cs -Name $name
                $map = $null
                try { $map = ConvertFrom-PimLocksJson -Value $raw -Strict }
                catch {
                    # LOCKS-NOT-UNDERSTOOD-1: not understood is not free. It heals by itself: a lock that is not renewed lasts minutes, so a list
                    # nobody has written for an hour says nothing about today, and a new one is started.
                    $from = if (Get-Command Get-PimSqlSettingSource -ErrorAction SilentlyContinue) { Get-PimSqlSettingSource -ConnectionString $cs -Name $name } else { 'pim.Settings' }
                    $old = Invoke-PimSqlScalar -ConnectionString $cs -Sql "SELECT DATEDIFF(minute, UpdatedUtc, SYSUTCDATETIME()) FROM $from WHERE Name = @n" -Parameters @{ n = $name }
                    if ($null -eq $old -or $old -is [DBNull] -or [int]$old -lt 60) { throw "$($_.Exception.Message); a new list is started when it is an hour old" }
                    Write-Warning '[lanes] the list of job locks could not be understood and is more than an hour old -- a new list is started.'
                    $map = [ordered]@{}
                }
                return @{ Raw = $raw; Map = $map; Backend = 'sql'; Cs = $cs; Name = $name; Error = '' }
            } catch { $err = "$($_.Exception.Message)"; Write-Verbose "[lanes] lock read failed: $err" }
        } else { $err = 'the SQL setting functions are not loaded in this process' }
        return @{ Raw = $null; Map = [ordered]@{}; Backend = 'error'; Cs = $cs; Name = $name; Error = "the job locks could not be read: $err" }
    }
    if (-not $cs -and (Get-Command Get-PimSetting -ErrorAction SilentlyContinue) -and -not "$($script:PimLocksMemory)".Trim()) {
        try { $v = Get-PimSetting -Name $name; if ($null -ne $v) { return @{ Raw = $null; Map = (ConvertFrom-PimLocksJson -Value $v); Backend = 'read'; Cs = $null; Name = $name } } } catch { }
    }
    return @{ Raw = $script:PimLocksMemory; Map = (ConvertFrom-PimLocksJson -Value $script:PimLocksMemory); Backend = 'memory'; Cs = $null; Name = $name }
}

function Update-PimSchedulerLocks {
    <#
      Change the lock document by ONE compare-and-set (retried). -Mutate gets (map, ctx), changes the map in place and
      returns $true to write ($false = nothing to write). Returns $true when the change landed (or none was needed), $false
      when it could not be written -- never a silent overwrite.
    #>
    param([Parameter(Mandatory)][scriptblock]$Mutate, [hashtable]$Ctx = @{}, [int]$Attempts = 8)
    $readErr = ''
    for ($i = 0; $i -lt $Attempts; $i++) {
        $cur = Get-PimSchedulerLocksRaw
        if ($cur.Backend -eq 'read') { $Ctx['readOnly'] = $true; return $false }
        # R3-01: the store could not be read -- never decide on an empty map; retry, then give up (fail closed)
        if ($cur.Backend -eq 'error') { $readErr = "$($cur.Error)"; Start-Sleep -Milliseconds (40 * ($i + 1)); continue }
        $map = $cur.Map
        $write = [bool](& $Mutate $map $Ctx)
        if (-not $write) { return $true }
        $json = ConvertTo-PimLocksJson -Map $map
        if ($cur.Backend -eq 'memory') { $script:PimLocksMemory = $json; return $true }
        $n = 0
        try { $n = Set-PimSqlSettingIfUnchanged -ConnectionString $cur.Cs -Name $cur.Name -NewValueJson $json -ExpectedValueJson $cur.Raw } catch { $n = 0 }
        if ($n -ge 1) { return $true }
        $readErr = ''
        Start-Sleep -Milliseconds (40 * ($i + 1))
    }
    if ($readErr) {
        $Ctx['storeError'] = $readErr
        Write-Warning "[lanes] $readErr (all $Attempts attempts) -- nothing was taken, renewed or released."
        return $false
    }
    Write-Warning "[lanes] the job locks changed under every one of $Attempts attempts -- this change was NOT saved."
    return $false
}

function Get-PimLockHolderStatus {
    # The platform's status for the execution a lock names ('' = unknown). Cached per tick; never for this process's own execution.
    param([string]$Execution)
    $e = "$Execution".Trim()
    if (-not $e -or $e -eq (Get-PimSchedulerExecutionName)) { return '' }
    if ($script:PimExecStatusCache.ContainsKey($e)) { return $script:PimExecStatusCache[$e] }
    $s = ''
    try { $s = "$(Get-PimSchedulerExecutionStatus -ExecutionName $e)".Trim() } catch { $s = '' }
    $script:PimExecStatusCache[$e] = $s
    return $s
}

function Get-PimLockConflict {
    # PURE. The first lock in -Map on one of -Areas held by another run, or $null. Same owner + same run = no conflict.
    # PIM 100.166 (c3): -AliveExecutions -- a lock past its TTL whose execution is still Running counts as held.
    param([System.Collections.IDictionary]$Map, [string[]]$Areas, [string]$Owner, [string]$RunId = '', [Parameter(Mandatory)][datetime]$NowUtc,
          [hashtable]$AliveExecutions = @{})
    foreach ($a in @($Areas)) {
        if (-not $Map.Contains($a)) { continue }
        $l = $Map[$a]
        if (-not (Test-PimAreaLockHeld -Lock $l -NowUtc $NowUtc -AliveExecutions $AliveExecutions)) { continue }
        if ("$($l.owner)" -eq "$Owner" -and (-not "$RunId".Trim() -or -not "$($l.runId)".Trim() -or "$($l.runId)" -eq "$RunId")) { continue }
        return [pscustomobject]@{ area = "$a"; job = "$($l.job)"; owner = "$($l.owner)"; runId = "$($l.runId)"; sinceUtc = $(if ($l.acquiredUtc -is [datetime]) { $l.acquiredUtc.ToUniversalTime().ToString('o') } else { "$($l.acquiredUtc)" }); execution = "$($l.execution)" }
    }
    return $null
}

function Get-PimLiveLockOwners {
    # PURE. The distinct owners holding a live lock in -Map (PIM 100.166 c3: or a lock past its TTL whose execution is in
    # -AliveExecutions -- that owner's run is still working, its 'running' record must not be closed).
    # UPLINK-SLOT-1: -SlotsOnly = only the owners that take a SLOT (a lock on an own-slot area, 'job:uplink', takes none) --
    # the lane cap counts these; closing 'running' records still sees every owner (no switch).
    param([System.Collections.IDictionary]$Map, [Parameter(Mandatory)][datetime]$NowUtc, [hashtable]$AliveExecutions = @{}, [switch]$SlotsOnly)
    $o = New-Object System.Collections.Generic.List[string]
    foreach ($k in @($Map.Keys)) {
        if ($SlotsOnly -and (Test-PimOwnSlotArea -Area "$k")) { continue }
        $l = $Map[$k]; if ((Test-PimAreaLockHeld -Lock $l -NowUtc $NowUtc -AliveExecutions $AliveExecutions) -and -not $o.Contains("$($l.owner)")) { $o.Add("$($l.owner)") }
    }
    return @($o.ToArray())
}

function Request-PimAreaLocks {
    <#
      Take ALL of -Areas for one run, or none. Returns @{ ok; conflict; capReached; busy; error; readOnly }.
      * a live lock of another run on one of the areas -> conflict (the job waits; nothing is taken)
      * a lock whose execution the platform reports ENDED is removed first (BUG-268 per area), its owner remembered so the
        tick closes that owner's 'running' records
      * -Cap > 0: refused while -Cap other owners already hold locks and this owner holds none (the lane cap)
    #>
    param([Parameter(Mandatory)][string]$Owner, [Parameter(Mandatory)][string[]]$Areas, [string]$Job = '', [string]$RunId = '',
          [datetime]$NowUtc = [datetime]::UtcNow, [int]$TtlMinutes = 15, [int]$Cap = 0,
          # PIM 100.166 (c3) test seam: param([string]$Execution) -> the platform status; default Get-PimLockHolderStatus
          [scriptblock]$AliveStatus)
    $ctx = @{ ok = $false; conflict = $null; capReached = $false; busy = 0; error = ''; readOnly = $false }
    $ttl = [Math]::Max(1, $TtlMinutes)
    $wrote = Update-PimSchedulerLocks -Ctx $ctx -Mutate {
        param($map, $c)
        $c.ok = $false; $c.conflict = $null; $c.capReached = $false
        $changed = $false
        # PIM 100.166 (c3): a lock past its TTL is swept ONLY when its execution is not reported Running -- a silent long step
        # (one long SQL statement) keeps its areas; unknown status = today's TTL rule.
        $alive = Get-PimAliveExpiredExecutions -Map $map -NowUtc $NowUtc -Status $AliveStatus
        foreach ($k in @($map.Keys)) { if (-not (Test-PimAreaLockHeld -Lock $map[$k] -NowUtc $NowUtc -AliveExecutions $alive)) { $map.Remove($k); $changed = $true } }
        $conf = Get-PimLockConflict -Map $map -Areas $Areas -Owner $Owner -RunId $RunId -NowUtc $NowUtc -AliveExecutions $alive
        while ($conf -and "$($conf.execution)".Trim()) {
            $st = if ($AliveStatus) { try { "$(& $AliveStatus "$($conf.execution)")".Trim() } catch { '' } } else { Get-PimLockHolderStatus -Execution $conf.execution }
            if (-not (Test-PimSchedulerLeaseHolderGone -Lease ([pscustomobject]@{ execution = $conf.execution }) -Status $st)) { break }
            $dead = "$($conf.owner)"
            foreach ($k in @($map.Keys)) { if ("$($map[$k].owner)" -eq $dead) { $map.Remove($k) } }
            $script:PimDeadLockOwners[$dead] = @{ execution = "$($conf.execution)"; status = $st }
            $changed = $true
            $conf = Get-PimLockConflict -Map $map -Areas $Areas -Owner $Owner -RunId $RunId -NowUtc $NowUtc -AliveExecutions $alive
        }
        if ($conf) { $c.conflict = $conf; return $changed }
        if ($Cap -gt 0) {
            # UPLINK-SLOT-1: a run of an own-slot job (the uplink) takes no slot -- it is neither counted here nor counts as "mine"
            $others = @(Get-PimLiveLockOwners -Map $map -NowUtc $NowUtc -AliveExecutions $alive -SlotsOnly | Where-Object { $_ -ne $Owner })
            $mine = @($map.Keys | Where-Object { "$($map[$_].owner)" -eq $Owner -and -not (Test-PimOwnSlotArea -Area "$_") }).Count
            if (-not $mine -and $others.Count -ge $Cap) { $c.capReached = $true; $c.busy = $others.Count; return $changed }
        }
        $exec = Get-PimSchedulerExecutionName
        foreach ($a in @($Areas)) {
            $l = [ordered]@{ owner = $Owner; job = $Job; runId = $RunId; acquiredUtc = $NowUtc.ToUniversalTime().ToString('o'); expiresUtc = $NowUtc.ToUniversalTime().AddMinutes($ttl).ToString('o') }
            if ($exec) { $l['execution'] = $exec }
            $map[$a] = [pscustomobject]$l
        }
        $c.ok = $true
        return $true
    }
    # readOnly = this process has no compare-and-set store (it can only SHOW the locks); storeError = R3-01, the store could
    # not be read (fail closed). Every other not-ok result is a conflict, the lane cap, or a compare-and-set given up.
    if (-not $wrote) { $ctx.ok = $false; if (-not $ctx.conflict -and -not $ctx.capReached) { $ctx.error = $(if ("$($ctx['storeError'])".Trim()) { "$($ctx['storeError'])" } else { 'the job locks could not be written' }) } }
    if ($ctx.ok) { foreach ($a in @($Areas)) { $script:PimHeldAreas[$a] = $RunId } }
    return [pscustomobject]$ctx
}

function Remove-PimAreaLocks {
    # Release this owner's locks: all of them, those of -RunId, or only -Areas; -Except keeps the named ones.
    param([Parameter(Mandatory)][string]$Owner, [string]$RunId = '', [string[]]$Areas = @(), [string[]]$Except = @())
    $ok = Update-PimSchedulerLocks -Mutate {
        param($map, $c)
        $changed = $false
        foreach ($k in @($map.Keys)) {
            $l = $map[$k]
            if ("$($l.owner)" -ne $Owner) { continue }
            if ("$RunId".Trim() -and "$($l.runId)" -ne $RunId) { continue }
            if (@($Areas).Count -and $k -notin @($Areas)) { continue }
            if ($k -in @($Except)) { continue }
            $map.Remove($k); $changed = $true
        }
        return $changed
    }
    foreach ($k in @($script:PimHeldAreas.Keys)) {
        if ("$RunId".Trim() -and "$($script:PimHeldAreas[$k])" -ne $RunId) { continue }
        if (@($Areas).Count -and $k -notin @($Areas)) { continue }
        if ($k -in @($Except)) { continue }
        $script:PimHeldAreas.Remove($k)
    }
    return $ok
}

function Update-PimAreaLocks {
    # Renew every lock this owner holds. @{ ok; lost } -- lost = an area this process holds is now another owner's.
    # PIM 100.166 (c): -ProgressUtc = the run's last progress mark; written as 'progressUtc' on this owner's locks (never
    # moved back), so another execution can see a run that is alive but not moving.
    param([Parameter(Mandatory)][string]$Owner, [datetime]$NowUtc = [datetime]::UtcNow, [int]$TtlMinutes = 15,
          [AllowNull()][object]$ProgressUtc = $null)
    $prog = $null; if ($null -ne $ProgressUtc) { $prog = Get-PimNoProgressStamp $ProgressUtc }
    $ctx = @{ lost = @() }
    $ok = Update-PimSchedulerLocks -Ctx $ctx -Mutate {
        param($map, $c)
        $c.lost = @(); $changed = $false
        foreach ($a in @($script:PimHeldAreas.Keys)) {
            if ($map.Contains($a) -and "$($map[$a].owner)" -ne $Owner -and (Test-PimAreaLockLive -Lock $map[$a] -NowUtc $NowUtc)) { $c.lost += $a }
        }
        foreach ($k in @($map.Keys)) {
            $l = $map[$k]
            if ("$($l.owner)" -ne $Owner) { continue }
            $n = [ordered]@{}; foreach ($p in $l.PSObject.Properties) { $n[$p.Name] = $p.Value }
            $n['expiresUtc'] = $NowUtc.ToUniversalTime().AddMinutes([Math]::Max(1, $TtlMinutes)).ToString('o')
            if ($null -ne $prog) {
                $had = $null; if ($n.Contains('progressUtc')) { $had = Get-PimNoProgressStamp $n['progressUtc'] }
                if ($null -eq $had -or $prog -gt $had) { $n['progressUtc'] = $prog.ToString('o') }
            }
            $map[$k] = [pscustomobject]$n; $changed = $true
        }
        return $changed
    }
    return [pscustomobject]@{ ok = [bool]$ok; lost = @($ctx.lost) }
}

# ---- PIM 100.166 (c): the NO-PROGRESS report -- report, keep running ----------------------------------------------------
function Get-PimNoProgressStamp {
    # PURE. A lock time field (ISO text or [datetime]) -> UTC [datetime], or $null when it cannot be read.
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    $d = [datetime]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal
    if ([datetime]::TryParse("$Value", [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$d)) { return $d.ToUniversalTime() }
    return $null
}

function Get-PimRunProgressState {
    <#
      PURE. One live run, seen through its lock (any of its areas: they are renewed together). Its progress mark is the
      newer of 'progressUtc' (the engine's last item / page / scope, written at lock renewal) and 'acquiredUtc' (the start).
      @{ noProgress; sinceUtc; minutes; reportDue; text }:
        noProgress  the lock is live and the mark has not moved for -ThresholdMinutes or more
        reportDue   noProgress and this stall was not reported yet ('noProgressReportedUtc' older than the mark, or none)
      A lock that is not live (ended, expired) is never "no progress" -- the run is over, the report clears itself.
    #>
    # PIM 100.166 (c3): -AliveExecutions -- a lock past its TTL whose execution is still Running is a live run (a silent
    # long step is exactly the case to report).
    param([AllowNull()][object]$Lock, [Parameter(Mandatory)][datetime]$NowUtc, [int]$ThresholdMinutes = 0, [hashtable]$AliveExecutions = @{})
    $th = if ($ThresholdMinutes -gt 0) { $ThresholdMinutes } else { [int]$script:PimNoProgressMinutes }
    $out = [ordered]@{ noProgress = $false; sinceUtc = ''; minutes = 0; reportDue = $false; text = '' }
    if (-not $Lock -or -not (Test-PimAreaLockHeld -Lock $Lock -NowUtc $NowUtc -AliveExecutions $AliveExecutions)) { return [pscustomobject]$out }
    $acq = Get-PimNoProgressStamp $(if ($Lock.PSObject.Properties['acquiredUtc']) { $Lock.acquiredUtc })
    $prg = Get-PimNoProgressStamp $(if ($Lock.PSObject.Properties['progressUtc']) { $Lock.progressUtc })
    $mark = $acq; if ($null -ne $prg -and ($null -eq $mark -or $prg -gt $mark)) { $mark = $prg }
    if ($null -eq $mark) { return [pscustomobject]$out }
    $min = [int][Math]::Floor(($NowUtc.ToUniversalTime() - $mark).TotalMinutes)
    $out.sinceUtc = $mark.ToString('o'); $out.minutes = [Math]::Max(0, $min)
    if ($min -lt $th) { return [pscustomobject]$out }
    $out.noProgress = $true
    $rep = Get-PimNoProgressStamp $(if ($Lock.PSObject.Properties['noProgressReportedUtc']) { $Lock.noProgressReportedUtc })
    $out.reportDue = [bool]($null -eq $rep -or $rep -lt $mark)
    # One calm line (owner 2026-10-13): what, that nothing is wrong yet, that it clears itself.
    $out.text = "No progress for $min min -- the run keeps going; this clears itself when it moves on or ends."
    return [pscustomobject]$out
}

function Get-PimNoProgressRuns {
    <#
      PURE. The live runs in a lock map, one entry per run (owner + runId), each with its Get-PimRunProgressState.
      -ExceptOwner: leave this process's own runs out (a tick reports OTHER executions; its own run is busy, not stalled).
    #>
    param([System.Collections.IDictionary]$Map, [Parameter(Mandatory)][datetime]$NowUtc, [string]$ExceptOwner = '', [int]$ThresholdMinutes = 0,
          [hashtable]$AliveExecutions = @{})
    $seen = @{}; $out = New-Object System.Collections.Generic.List[object]
    if ($null -eq $Map) { return @() }
    foreach ($k in @($Map.Keys | Sort-Object)) {
        $l = $Map[$k]
        if (-not $l -or -not (Test-PimAreaLockHeld -Lock $l -NowUtc $NowUtc -AliveExecutions $AliveExecutions)) { continue }
        if ("$ExceptOwner".Trim() -and "$($l.owner)" -eq "$ExceptOwner") { continue }
        $key = "$($l.owner)|$($l.runId)"
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $st = Get-PimRunProgressState -Lock $l -NowUtc $NowUtc -ThresholdMinutes $ThresholdMinutes -AliveExecutions $AliveExecutions
        $out.Add([pscustomobject]@{ owner = "$($l.owner)"; runId = "$($l.runId)"; job = ("$($l.job)" -replace '^job:', ''); area = "$k"; state = $st })
    }
    return @($out.ToArray())
}

# ---- STALL-1 (framework 8.18 "STALLED is not died", Invardia 2026-11-10) ---------------------------------------------
# Two triggers, one report: (a) no progress for 60 min (above), (b) a run going MORE THAN TWICE its usual length, where
# usual = the LONGEST of its job's last 10 SUCCESSFUL runs (fewer than 3 = this trigger is off for that job), never below a
# 30-minute floor so a short job does not flap (STALL-TUNE-1). Either is reported ONCE per stall (log line + one warning mail, marked on
# the run's locks) and is on the heartbeat (Pipeline.stalledSteps, the Fleet display) while it lasts; the ticket comes from ONE run report per stall. PIM 100.166 (c) (owner
# 2026-10-15 "report on no progress, keep running"): NOTHING here stops, cancels, restarts, fails or releases a run.
# Literals as functions (a $script: value read from another script scope is $null, and -gt $null is TRUE).
function Get-PimNoProgressThresholdMinutes { <# PURE. LITERAL. #> return 60 }
function Get-PimOverUsualFactor            { <# PURE. LITERAL. Over this many times the usual length = stalled. #> return 2 }
# STALL-TUNE-1 (2026-11-11, first live report SUP-2026-00483 at internal: delta-policies ran 18 min, reported at 13 min as
# "over twice its usual" -- the MEDIAN was pulled down by the many quick delta runs that skip their work when nothing changed):
# usual = the LONGEST of the last successful runs, and the floor is 30 min. A run is reported only when it takes over twice
# as long as ANY recent good run and at least 30 min.
function Get-PimOverUsualFloorMinutes      { <# PURE. LITERAL. The over-usual limit is never below this. #> return 30 }
function Get-PimOverUsualHistoryRuns       { <# PURE. LITERAL. The usual length = the longest of this many newest successful runs. #> return 10 }
function Get-PimOverUsualMinRuns           { <# PURE. LITERAL. Fewer successful runs than this = no usual = the trigger is off. #> return 3 }
function Get-PimStalledRunsMax             { <# PURE. LITERAL. At most this many stalled runs on one heartbeat (Invardia: stalledSteps max 12). #> return 12 }

function Test-PimRunSucceeded {
    <# PURE. A FINISHED run record that SUCCEEDED: status completed (or succeeded / success / ok), ok not false, not held,
       a finish time. A warning, a failure, a skip, an interruption or a running record is not. #>
    param([AllowNull()][object]$Run)
    if ($null -eq $Run) { return $false }
    if ("$($Run.status)".Trim().ToLowerInvariant() -notin @('completed', 'succeeded', 'success', 'ok')) { return $false }
    if ($Run.PSObject.Properties['ok'] -and $null -ne $Run.ok -and -not [bool]$Run.ok) { return $false }
    if ($Run.PSObject.Properties['held'] -and [bool]$Run.held) { return $false }
    return ($null -ne (Get-PimNoProgressStamp $(if ($Run.PSObject.Properties['finishedUtc']) { $Run.finishedUtc })))
}

function Get-PimRunDurationMinutes {
    <# PURE. A finished run's length in minutes: durationMs when > 0, else finishedUtc - startedUtc; $null when neither. #>
    param([AllowNull()][object]$Run)
    if ($null -eq $Run) { return $null }
    $ms = 0.0
    if ($Run.PSObject.Properties['durationMs'] -and [double]::TryParse("$($Run.durationMs)", [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$ms) -and $ms -gt 0) { return [double]$ms / 60000.0 }
    $s = Get-PimNoProgressStamp $(if ($Run.PSObject.Properties['startedUtc']) { $Run.startedUtc })
    $f = Get-PimNoProgressStamp $(if ($Run.PSObject.Properties['finishedUtc']) { $Run.finishedUtc })
    if ($null -ne $s -and $null -ne $f -and $f -gt $s) { return [double]($f - $s).TotalMinutes }
    return $null
}

function Get-PimUsualRunMinutes {
    <# PURE. The usual length of a job: the LONGEST (minutes) of its newest -Last (10) SUCCESSFUL runs in -Runs (the run
       history the scheduler keeps); $null when it has fewer than -MinRuns (3) -- no usual, the over-usual trigger is off. #>
    param([AllowNull()][object[]]$Runs, [Parameter(Mandatory)][AllowEmptyString()][string]$Job, [int]$Last = 0, [int]$MinRuns = 0)
    $n = if ($Last -gt 0) { $Last } else { Get-PimOverUsualHistoryRuns }
    $least = if ($MinRuns -gt 0) { $MinRuns } else { Get-PimOverUsualMinRuns }
    $j = "$Job".Trim(); if (-not $j) { return $null }
    $ok = @(@($Runs) | Where-Object { $null -ne $_ -and "$($_.name)".Trim() -eq $j -and (Test-PimRunSucceeded -Run $_) } |
            Sort-Object { $t = Get-PimNoProgressStamp $_.startedUtc; if ($t) { $t } else { [datetime]::MinValue } } -Descending)
    $d = New-Object System.Collections.Generic.List[double]
    foreach ($r in $ok) {
        if ($d.Count -ge $n) { break }
        $m = Get-PimRunDurationMinutes -Run $r
        if ($null -ne $m -and $m -gt 0) { $d.Add([double]$m) }
    }
    if ($d.Count -lt $least) { return $null }
    # STALL-TUNE-1: the LONGEST recent good run, not the median (quick skip runs pulled the median down -> false reports)
    return [double](@($d.ToArray() | Measure-Object -Maximum).Maximum)
}

function Get-PimStalledRuns {
    <#
      PURE. The live runs in a lock map (one entry per owner + runId, over ALL its locks) that are STALLED by either trigger:
        no-progress    its newest progress mark (progressUtc / acquiredUtc over its locks) is -ThresholdMinutes (60) old
        over-2x-usual  it has run longer than max(2 x usual, 10 min), usual = Get-PimUsualRunMinutes of its job from -Runs
      Each: { owner; runId; job; type; step (the lock AREA); scope (the engine scope's StepsOk id, '' = none recorded);
      state 'stalled'; trigger; minutes (without progress); runMinutes; usualMinutes;
      limitMinutes; sinceUtc (when it stalled); lastProgressUtc ($null = none since it started); startedUtc; noProgress;
      overUsual; reportDue; markNoProgress; markOverUsual; text }. A run that is not stalled is not listed; a lock that is not
      held (ended / expired, unless -AliveExecutions says its execution still runs) is never stalled -- it clears itself.
      step = the area the run works on now (its newest non-'job:' lock), else its job. -ExceptOwner: leave this process's
      own runs out. -Runs: the run history (a 'running' record of the run gives its type and start).
      reportDue: no-progress -> 'noProgressReportedUtc' (max over its locks) missing or older than the progress mark;
                 over-2x-usual (only when it is NOT also no-progress) -> 'overUsualReportedUtc' missing or older than its start.
    #>
    param([System.Collections.IDictionary]$Map, [Parameter(Mandatory)][datetime]$NowUtc, [AllowNull()][object[]]$Runs = @(),
          [string]$ExceptOwner = '', [hashtable]$AliveExecutions = @{}, [int]$ThresholdMinutes = 0)
    if ($null -eq $Map) { return @() }
    $now = $NowUtc.ToUniversalTime()
    $th = if ($ThresholdMinutes -gt 0) { $ThresholdMinutes } else { Get-PimNoProgressThresholdMinutes }
    $iso = { param($d) if ($null -eq $d) { $null } else { $d.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'") } }
    $prop = { param($o, $k) if ($null -ne $o -and $o.PSObject.Properties[$k]) { $o.$k } else { $null } }
    $byRun = [ordered]@{}
    foreach ($k in @($Map.Keys | Sort-Object)) {
        $l = $Map[$k]
        if (-not $l -or -not (Test-PimAreaLockHeld -Lock $l -NowUtc $now -AliveExecutions $AliveExecutions)) { continue }
        if ("$ExceptOwner".Trim() -and "$($l.owner)" -eq "$ExceptOwner") { continue }
        $key = "$($l.owner)|$($l.runId)"
        if (-not $byRun.Contains($key)) { $byRun[$key] = New-Object System.Collections.Generic.List[object] }
        $byRun[$key].Add([pscustomobject]@{ area = "$k"; lock = $l })
    }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($key in @($byRun.Keys)) {
        $items = @($byRun[$key].ToArray())
        $first = $items[0].lock
        $job = ("$($first.job)" -replace '^job:', '').Trim()
        $runId = "$($first.runId)"
        $start = $null; $mark = $null; $prog = $null; $npRep = $null; $ouRep = $null; $stepArea = ''; $stepAcq = $null
        foreach ($it in $items) {
            $a = Get-PimNoProgressStamp (& $prop $it.lock 'acquiredUtc')
            $p = Get-PimNoProgressStamp (& $prop $it.lock 'progressUtc')
            $nr = Get-PimNoProgressStamp (& $prop $it.lock 'noProgressReportedUtc')
            $orp = Get-PimNoProgressStamp (& $prop $it.lock 'overUsualReportedUtc')
            if ($null -ne $a -and ($null -eq $start -or $a -lt $start)) { $start = $a }
            foreach ($t in @($a, $p)) { if ($null -ne $t -and ($null -eq $mark -or $t -gt $mark)) { $mark = $t } }
            if ($null -ne $p -and ($null -eq $prog -or $p -gt $prog)) { $prog = $p }
            if ($null -ne $nr -and ($null -eq $npRep -or $nr -gt $npRep)) { $npRep = $nr }
            if ($null -ne $orp -and ($null -eq $ouRep -or $orp -gt $ouRep)) { $ouRep = $orp }
            if ($it.area -notlike 'job:*' -and ($null -eq $stepAcq -or ($null -ne $a -and $a -gt $stepAcq))) { $stepArea = $it.area; $stepAcq = $a }
        }
        # the engine scope the run is on (Set-PimRunCurrentScope writes it on every lock of the owner; any one names it)
        $scope = ''
        foreach ($it in $items) { $sv = "$(& $prop $it.lock 'scope')".Trim(); if ($sv) { $scope = ConvertTo-PimStallScopeId $sv; break } }
        if ($null -eq $mark) { continue }
        # the run's own 'running' record (engine types write one): its type and its real start
        $rec = $null
        foreach ($r in @($Runs)) { if ($null -ne $r -and "$runId".Trim() -and "$($r.runId)" -eq $runId) { $rec = $r; break } }
        $type = "$(& $prop $rec 'type')".Trim()
        if (-not $type) { foreach ($r in @($Runs)) { if ($null -ne $r -and "$($r.name)".Trim() -eq $job -and "$($r.type)".Trim()) { $type = "$($r.type)".Trim(); break } } }
        $rs = Get-PimNoProgressStamp (& $prop $rec 'startedUtc'); if ($null -ne $rs -and ($null -eq $start -or $rs -lt $start)) { $start = $rs }
        if ($null -eq $start) { $start = $mark }
        $minNp = [int][Math]::Max(0, [Math]::Floor(($now - $mark).TotalMinutes))
        $runMin = [int][Math]::Max(0, [Math]::Floor(($now - $start).TotalMinutes))
        $noProg = [bool]($minNp -ge $th)
        $usual = Get-PimUsualRunMinutes -Runs $Runs -Job $job
        $limit = $null; $over = $false
        if ($null -ne $usual) {
            $limit = [Math]::Max([double](Get-PimOverUsualFloorMinutes), [double](Get-PimOverUsualFactor) * [double]$usual)
            $over = [bool](($now - $start).TotalMinutes -gt $limit)
        }
        if (-not $noProg -and -not $over) { continue }
        $npDue = [bool]($noProg -and ($null -eq $npRep -or $npRep -lt $mark))
        # ALERT-QUIET-1 (framework ALERT-MAIL-1 point 2, 2026-12-06): a long run is REPORTED (run report + mail) only once it has
        # run 60 min; from the 30-min floor until then it is listed here (heartbeat stalledSteps), not reported
        $ouDue = [bool]($over -and $runMin -ge (Get-PimNoProgressThresholdMinutes) -and ($null -eq $ouRep -or $ouRep -lt $start))
        $trigger = if ($noProg) { 'no-progress' } else { 'over-2x-usual' }
        $usualR = if ($null -ne $usual) { [Math]::Round([double]$usual, 1) } else { $null }
        $text = if ($noProg) { "No progress for $minNp min -- the run keeps going; this clears itself when it moves on or ends." }
                else { "Running for $runMin min, over twice its usual $usualR min -- the run keeps going; this clears itself when it ends." }
        $step = ("$stepArea".ToLowerInvariant() -replace '[^a-z0-9-]', '-').Trim('-')
        $out.Add([pscustomobject][ordered]@{
            owner = "$($first.owner)"; runId = $runId; job = $job; type = $type; step = $step; scope = $scope; state = 'stalled'; trigger = $trigger
            minutes = $minNp; runMinutes = $runMin; usualMinutes = $usualR; limitMinutes = $(if ($null -ne $limit) { [Math]::Round([double]$limit, 1) } else { $null })
            sinceUtc = $(if ($noProg) { & $iso $mark } else { & $iso $start.AddMinutes([double]$limit) })
            lastProgressUtc = (& $iso $prog); startedUtc = (& $iso $start)
            noProgress = $noProg; overUsual = $over
            reportDue = [bool]($(if ($noProg) { $npDue } else { $ouDue }))
            markNoProgress = [bool]($noProg -and $npDue); markOverUsual = [bool]($over -and ($ouDue -or ($noProg -and $npDue)))
            text = $text
        })
    }
    return @($out.ToArray())
}

# ---- STALL-1 run report (Invardia decision 2026-11-10): Invardia's run monitor opens tickets from RUN REPORTS ------------
# When a stall STARTS (the once-per-stall point of the check below, both triggers) ONE run report is registered in
# pim.Settings 'UplinkStallReports'; the uplink cycle (PIM-Uplink.ps1) sends it as Kind 'run': Outcome warning, ErrorClass
# run-stalled (catalogue RUN-STALLED, opens a ticket), FailedStep = the step, the message = job + trigger + minutes. Invardia
# resolves the ticket itself on the next OK run of the same job + step. Report only -- nothing is stopped.
function Get-PimStallReportSettingName { <# PURE. LITERAL. #> return 'UplinkStallReports' }

# STALL-1 (coordinator decision 2026-11-10: "fix it on PIM's side"): the FailedStep of a stall report is the SAME name the
# job's later OK run lists in StepsOk -- the engine SCOPE id (ConvertTo-PimRunStepId: groups, entraroles, azres, ...), never
# a lock AREA (entra-roles, azure, ...). The engine records the scope it starts on the run's locks ('scope'); only the job
# types whose OK report carries StepsOk (Get-PimEngineRunStepTypes) send it; any other run sends no FailedStep (the job's
# ticket, resolved by its next OK run).
function Get-PimEngineRunStepTypes { <# PURE. LITERAL. The run types whose OK report carries StepsOk (Add-PimRunStepFields / Get-PimEngineJobOkSteps). #> return @('engine-delta', 'engine-full') }

function ConvertTo-PimStallScopeId {
    <# PURE. An engine scope -> its StepsOk id: EXACTLY ConvertTo-PimRunStepId (PIM-Scheduler.ps1), kept here so the lanes
       file stands alone ('' when nothing is left). #>
    param([AllowNull()][string]$Scope)
    $s = ("$Scope".Trim().ToLowerInvariant() -replace '[^a-z0-9.-]', '-') -replace '^[^a-z0-9]+', ''
    if ($s.Length -gt 60) { $s = $s.Substring(0, 60) }
    return $s
}

function Get-PimRunProgressTickMinutes { <# PURE. LITERAL. PROGRESS-TICK-1: a loop that goes on writes its done / total every 3 minutes. #> return 3 }

function Format-PimRunProgress {
    <# PURE. PROGRESS-TICK-1: the step's own words, 'changes 161 of 266' / 'reads 412 done' (no total known = what it has done, never a
       guessed total). Product words and numbers only. '' = nothing done yet. #>
    param([AllowNull()][object]$Done, [AllowNull()][object]$Total = $null, [string]$Unit = 'changes')
    $d = 0L; if (-not [long]::TryParse("$Done", [ref]$d) -or $d -le 0) { return '' }
    $u = $(if ("$Unit" -eq 'reads') { 'reads' } else { 'changes' })
    $t = 0L; if ($null -ne $Total -and [long]::TryParse("$Total", [ref]$t) -and $t -ge $d) { return "$u $d of $t" }
    return "$u $d done"
}

# ---- PLATFORM-EVENT-NOTICE-1 point 5 (framework v1, 3.1.105): silence is reported --------------------------------------------
# A run that writes no progress line for 15 minutes says "still working" and what it is doing, so a stopped run and a slow one
# look different. The line comes from a WATCH beside the run (its own runspace, .NET only), because a step stuck inside one slow
# call writes nothing itself. A progress line (Set-PimRunProgress) or a scope start (Set-PimRunCurrentScope) resets the clock.
function Get-PimRunSilenceMinutes { <# PURE. LITERAL. #> return 15 }

function Format-PimStillWorkingLine {
    <# PURE. The "still working" line: the job, what it is doing, and for how long nothing was said. #>
    param([string]$JobName = '', [string]$Doing = '', [double]$SilentMinutes = 15)
    $what = if ("$Doing".Trim()) { "$Doing".Trim() } else { 'its current step' }
    $job = if ("$JobName".Trim()) { "$JobName".Trim() } else { 'the run' }
    return ("  [still working] {0}: {1} -- no progress line for {2} min; the run is alive and goes on" -f $job, $what, [int][Math]::Floor($SilentMinutes))
}

function Test-PimRunSilenceDue {
    <# PURE. The watch's rule: due when nothing was said for -Minutes (default 15). #>
    param([AllowNull()][object]$LastUtc, [datetime]$NowUtc = [datetime]::UtcNow, [int]$Minutes = (Get-PimRunSilenceMinutes))
    if ($LastUtc -isnot [datetime]) { return $false }
    return (($NowUtc.ToUniversalTime() - $LastUtc.ToUniversalTime()).TotalMinutes -ge $Minutes)
}

function Set-PimRunSilenceMark {
    <# A progress line or a scope start: the watch's clock starts again (-Doing = what the run does now). Never throws. #>
    param([string]$Doing = '', [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $s = $script:PimRunSilenceSync; if ($null -eq $s) { return }
        $s['lastUtc'] = $NowUtc.ToUniversalTime(); if ("$Doing".Trim()) { $s['doing'] = "$Doing".Trim() }
    } catch { }
}

function Start-PimRunSilenceWatch {
    <# Starts the watch for one job run; returns the handle for Stop-PimRunSilenceWatch ($null when it could not start -- the run
       goes on without it). -Minutes / -CheckSeconds are for tests. #>
    param([string]$JobName = '', [int]$Minutes = (Get-PimRunSilenceMinutes), [int]$CheckSeconds = 30)
    try {
        $sync = [hashtable]::Synchronized(@{ lastUtc = [datetime]::UtcNow; doing = ''; job = "$JobName"; stop = $false; said = 0 })
        $script:PimRunSilenceSync = $sync
        $ps = [powershell]::Create()
        $fmt = ${function:Format-PimStillWorkingLine}.ToString()
        [void]$ps.AddScript({
            param($sync, $minutes, $checkSeconds, $fmt)
            $format = [scriptblock]::Create($fmt)
            while (-not $sync['stop']) {
                for ($i = 0; $i -lt $checkSeconds -and -not $sync['stop']; $i++) { Start-Sleep -Seconds 1 }
                if ($sync['stop']) { break }
                $now = [datetime]::UtcNow; $last = [datetime]$sync['lastUtc']
                if (($now - $last).TotalMinutes -ge $minutes) {
                    [Console]::Out.WriteLine((& $format -JobName "$($sync['job'])" -Doing "$($sync['doing'])" -SilentMinutes ($now - $last).TotalMinutes))
                    $sync['lastUtc'] = $now; $sync['said'] = [int]$sync['said'] + 1
                }
            }
        }).AddArgument($sync).AddArgument($Minutes).AddArgument($CheckSeconds).AddArgument($fmt)
        $h = $ps.BeginInvoke()
        return @{ ps = $ps; handle = $h; sync = $sync }
    } catch { Write-Verbose "[progress] the silence watch did not start: $($_.Exception.Message)"; return $null }
}

function Stop-PimRunSilenceWatch {
    <# Ends the watch of one job run. Never throws. #>
    param([AllowNull()][object]$Watch)
    try {
        if ($null -eq $Watch) { return }
        $Watch.sync['stop'] = $true
        try { [void]$Watch.handle.AsyncWaitHandle.WaitOne(3000) } catch { }
        try { if (-not $Watch.handle.IsCompleted) { $Watch.ps.Stop() } } catch { }
        try { $Watch.ps.Dispose() } catch { }
        if ([object]::ReferenceEquals($script:PimRunSilenceSync, $Watch.sync)) { $script:PimRunSilenceSync = $null }
    } catch { }
}

function Set-PimRunProgress {
    <#
      PROGRESS-TICK-1 (framework UPDATE-SAFETY-1): a long loop says how far it is. Called once per item / per page; costs nothing
      between two writes: the count is kept in memory and, every Get-PimRunProgressTickMinutes while it MOVES, written as 'progress' +
      'progressUtc' on this run's locks and as one line in the run's own log. A loop shorter than that writes nothing. A count
      that does not move writes nothing either, so the stall clock keeps counting.
      -Unit changes: the items the engine applies (-Total known). -Unit reads: answered calls and pages (no total) -- left
      out while the changes are moving, they say more. A no-op outside a guarded tick. Never throws. Returns $true when written.
    #>
    param([Parameter(Mandatory)][long]$Done, [AllowNull()][object]$Total = $null, [string]$Unit = 'changes', [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $hb = $global:PIM_LeaseHeartbeat
        if ($null -eq $hb -or -not ($hb.PSObject.Properties['locks'] -and $hb.locks) -or -not "$($hb.owner)".Trim()) { return $false }
        $now = $NowUtc.ToUniversalTime(); $every = [double](Get-PimRunProgressTickMinutes)
        $p = $null; if ($hb.PSObject.Properties['progress']) { $p = $hb.progress }
        if ($null -ne $p -and "$($p.unit)" -ne $Unit) {
            if ($Unit -eq 'reads' -and ($now - $p.movedUtc).TotalMinutes -lt $every) { return $false }
            $p = $null
        }
        if ($null -eq $p) { $p = [pscustomobject]@{ unit = $Unit; done = 0L; sinceUtc = $now; movedUtc = $now }; $hb | Add-Member -NotePropertyName progress -NotePropertyValue $p -Force }
        if ($Done -le [long]$p.done) { return $false }
        $p.done = $Done; $p.movedUtc = $now
        if (($now - $p.sinceUtc).TotalMinutes -lt $every) { return $false }
        $text = Format-PimRunProgress -Done $Done -Total $Total -Unit $Unit
        if (-not $text) { return $false }
        $p.sinceUtc = $now   # the next write in 3 minutes, also when this one fails (a busy store never slows the loop)
        $owner = "$($hb.owner)"
        $ok = Update-PimSchedulerLocks -Mutate {
            param($m, $c)
            $ch = $false
            foreach ($k in @($m.Keys)) {
                $l = $m[$k]
                if ("$($l.owner)" -ne $owner) { continue }
                $n = [ordered]@{}; foreach ($q in $l.PSObject.Properties) { $n[$q.Name] = $q.Value }
                $n['progress'] = $text
                $had = Get-PimNoProgressStamp $(if ($n.Contains('progressUtc')) { $n['progressUtc'] })
                if ($null -eq $had -or $now -gt $had) { $n['progressUtc'] = $now.ToString('o') }
                $m[$k] = [pscustomobject]$n; $ch = $true
            }
            return $ch
        }
        Write-Host ("  [progress] {0}{1}" -f $(if ($hb.PSObject.Properties['scope'] -and "$($hb.scope)") { "$($hb.scope): " } else { '' }), $text) -ForegroundColor DarkGray
        Set-PimRunSilenceMark -Doing ("{0}{1}" -f $(if ($hb.PSObject.Properties['scope'] -and "$($hb.scope)") { "$($hb.scope): " } else { '' }), $text) -NowUtc $now   # PLATFORM-EVENT-NOTICE-1 point 5
        return [bool]$ok
    } catch { return $false }
}

function Add-PimRunReadTick {
    <# PROGRESS-TICK-1: one more answered call / page of this tick (Invoke-PimRest). In memory; never throws. #>
    param([datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $hb = $global:PIM_LeaseHeartbeat; if ($null -eq $hb) { return }
        $n = 1L; if ($hb.PSObject.Properties['reads']) { $n = 1L + [long]$hb.reads }
        $hb | Add-Member -NotePropertyName reads -NotePropertyValue $n -Force
        [void](Set-PimRunProgress -Done $n -Unit 'reads' -NowUtc $NowUtc)
    } catch { Write-Verbose "[progress] a read was not counted: $($_.Exception.Message)" }
}

function Set-PimRunCurrentScope {
    <#
      Called by the engine as it STARTS a scope (Invoke-PimEngine, after the scope gate). Records the scope's StepsOk id on
      this tick's locks ('scope') and in the in-memory heartbeat state -- written at once (one compare-and-set per scope
      change, not at the next renewal: a run that hangs right after a scope start must still name it). Not progress, not a
      renewal, never a stop. A no-op outside a guarded tick (no heartbeat state). Never throws.
      TELEMETRY-SAME-1 (Pipeline progress): + when this scope started ('scopeStartedUtc') and how many of the run's scopes are
      done (-Done / -Total: 'scopesDone' / 'scopesTotal'; -1 = not known, left out); the last scope's 'progress' is taken off.
    #>
    param([AllowNull()][string]$Scope, [int]$Done = -1, [int]$Total = -1, [datetime]$NowUtc = [datetime]::UtcNow)
    try {
        $hb = $global:PIM_LeaseHeartbeat
        if ($null -eq $hb -or -not ($hb.PSObject.Properties['locks'] -and $hb.locks) -or -not "$($hb.owner)".Trim()) { return $false }
        $id = ConvertTo-PimStallScopeId $Scope
        if (-not $id) { return $false }
        Set-PimRunSilenceMark -Doing "checking $id" -NowUtc $NowUtc   # PLATFORM-EVENT-NOTICE-1 point 5: a scope start is a progress line
        # always written (one compare-and-set per scope start, a handful per run): a remembered "unchanged" would leave the
        # NEXT job of the same tick without its scope when it starts on the same one
        $owner = "$($hb.owner)"
        $ok = Update-PimSchedulerLocks -Mutate {
            param($m, $c)
            $ch = $false
            foreach ($k in @($m.Keys)) {
                $l = $m[$k]
                if ("$($l.owner)" -ne $owner) { continue }
                $n = [ordered]@{}; foreach ($p in $l.PSObject.Properties) { $n[$p.Name] = $p.Value }
                $n['scope'] = $id; $n['scopeStartedUtc'] = $NowUtc.ToUniversalTime().ToString('o')
                foreach ($x in 'progress', 'scopesDone', 'scopesTotal') { if ($n.Contains($x)) { $n.Remove($x) } }
                if ($Done -ge 0 -and $Total -ge $Done) { $n['scopesDone'] = $Done; $n['scopesTotal'] = $Total }
                $m[$k] = [pscustomobject]$n; $ch = $true
            }
            return $ch
        }
        # the in-memory heartbeat state names it too (once it is on the locks)
        if ($ok) { $hb | Add-Member -NotePropertyName scope -NotePropertyValue $id -Force }
        $hb | Add-Member -NotePropertyName progress -NotePropertyValue $null -Force; $hb | Add-Member -NotePropertyName reads -NotePropertyValue 0L -Force   # a new step counts from 0
        return [bool]$ok
    } catch { return $false }
}
function Get-PimStallReportClass       { <# PURE. LITERAL. The ErrorClass of a stall report (catalogue RUN-STALLED). #> return 'run-stalled' }

function ConvertTo-PimStallWord {
    <# PURE. A lower-case [a-z0-9-] word of at most 60 characters ('' = none). #>
    param([AllowNull()][object]$Value)
    $s = (("$Value".Trim().ToLowerInvariant() -replace '[^a-z0-9-]', '-') -replace '-{2,}', '-').Trim('-')
    if ($s.Length -gt 60) { $s = $s.Substring(0, 60).Trim('-') }
    return $s
}

function New-PimStallReportEntry {
    <#
      PURE. One stalled run (Get-PimStalledRuns) -> the entry the uplink sends as a run report:
        { id; job; jobName; step; trigger; minutes; sinceUtc; registeredUtc; sentUtc }
      job      the uplink Job id 'pim-<type>' (the id every run report of that job carries, so its next OK run resolves the
               ticket); the type from the run's record, else the run history, else -Schedule; none = 'pim-job'
      jobName  a SHIPPED job name (-ProductJobNames), else 'pim-<type>' -- never a name a customer typed
      step     the ENGINE SCOPE id the run is on (its StepsOk name, e.g. entraroles), for an engine-delta / engine-full run
               only; '' when none is known (no FailedStep: the ticket is then the job's). NEVER a lock area.
      minutes  without progress (no-progress) or the run's length (over-2x-usual)
      id       runId + trigger + when it stalled: one entry per stall
    #>
    param([Parameter(Mandatory)][object]$Stall, [AllowNull()][object[]]$Runs = @(), [AllowNull()][object[]]$Schedule = @(),
          [AllowNull()][string[]]$ProductJobNames = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    $name = "$($Stall.job)".Trim()
    $type = "$($Stall.type)".Trim()
    if (-not $type) { foreach ($s in @($Schedule)) { if ($null -ne $s -and "$($s.name)".Trim() -eq $name -and "$($s.type)".Trim()) { $type = "$($s.type)".Trim(); break } } }
    $tw = ConvertTo-PimStallWord $type
    $job = if ($tw) { "pim-$tw" } else { 'pim-job' }
    $prod = @{}; foreach ($n in @($ProductJobNames)) { if ("$n".Trim()) { $prod["$n".Trim().ToLowerInvariant()] = $true } }
    $jobName = if ($name -and $prod.ContainsKey($name.ToLowerInvariant())) { ConvertTo-PimStallWord $name } else { $job }
    $min = if ("$($Stall.trigger)" -eq 'no-progress') { [int]$Stall.minutes } else { [int]$Stall.runMinutes }
    $since = "$($Stall.sinceUtc)"
    # the step = the engine SCOPE id the run is on (what its OK report lists in StepsOk), only for a run type whose OK
    # report carries StepsOk -- never the lock AREA; none known = '' (no FailedStep: the job's ticket)
    $step = ''
    $sc = if ($Stall.PSObject.Properties['scope']) { ConvertTo-PimStallScopeId "$($Stall.scope)" } else { '' }
    if ($sc -and $sc -match '^[a-z0-9][a-z0-9.-]{0,59}$' -and $type.ToLowerInvariant() -in (Get-PimEngineRunStepTypes)) { $step = $sc }
    return [pscustomobject][ordered]@{
        id = ("{0}|{1}|{2}" -f "$($Stall.runId)", "$($Stall.trigger)", $since); job = $job; jobName = $jobName
        step = $step; trigger = "$($Stall.trigger)"; minutes = [Math]::Max(0, $min); sinceUtc = $since
        registeredUtc = $NowUtc.ToUniversalTime().ToString('o'); sentUtc = ''
    }
}

function Register-PimStallRunReport {
    <#
      Records ONE stall run report (New-PimStallReportEntry) in pim.Settings 'UplinkStallReports' for the uplink cycle; an
      entry with the same id is kept as it is (never sent twice); entries older than 48 h are dropped. NEVER throws, never
      sends. -GetSetting / -SetSetting: seams (default Get-PimSetting / Set-PimSetting). Returns @{ registered; id; reason }.
    #>
    param([Parameter(Mandatory)][object]$Stall, [AllowNull()][object[]]$Runs = @(), [datetime]$NowUtc = [datetime]::UtcNow,
          [scriptblock]$GetSetting = $null, [scriptblock]$SetSetting = $null)
    $res = [ordered]@{ registered = $false; id = ''; reason = '' }
    try {
        if (-not $GetSetting) { $GetSetting = { param($n) if (Get-Command Get-PimSetting -ErrorAction SilentlyContinue) { Get-PimSetting -Name $n } } }
        if (-not $SetSetting) { $SetSetting = { param($n, $v) if (Get-Command Set-PimSetting -ErrorAction SilentlyContinue) { [void](Set-PimSetting -Name $n -Value $v) } else { throw 'no settings store is loaded in this process' } } }
        $sched = @(); $names = @()
        if (Get-Command Get-PimDefaultJobSchedule -ErrorAction SilentlyContinue) { try { $sched = @(Get-PimDefaultJobSchedule); $names = [string[]]@($sched | ForEach-Object { "$($_.name)" }) } catch { $sched = @(); $names = @() } }
        $e = New-PimStallReportEntry -Stall $Stall -Runs $Runs -Schedule $sched -ProductJobNames $names -NowUtc $NowUtc
        $res.id = $e.id
        $st = & $GetSetting (Get-PimStallReportSettingName)
        if ($st -is [string]) { $st = $(if ("$st".Trim()) { $st | ConvertFrom-Json } else { $null }) }
        $map = [ordered]@{}
        if ($null -ne $st) {
            $names2 = if ($st -is [System.Collections.IDictionary]) { @($st.Keys) } else { @($st.PSObject.Properties | ForEach-Object { $_.Name }) }
            foreach ($k in $names2) {
                $v = if ($st -is [System.Collections.IDictionary]) { $st[$k] } else { $st.$k }
                $at = Get-PimNoProgressStamp $(if ($null -ne $v -and $v.PSObject.Properties['registeredUtc']) { $v.registeredUtc })
                # TRUST-1 round 4 item 13 + round 6 F6: a source-stale entry is kept until sent AND, sent or not, for 60 days -- the list is
                # what tells "already asked for" (Register-PimTrustStaleReport), so a part stale for weeks never opens a second request
                $unsentStale = ($null -ne $v -and "$($v.trigger)" -eq 'source-stale' -and (-not "$($v.sentUtc)".Trim() -or ($null -ne $at -and ($NowUtc.ToUniversalTime() - $at).TotalDays -le 60)))
                if ($unsentStale -or ($null -ne $at -and ($NowUtc.ToUniversalTime() - $at).TotalHours -le 48)) { $map["$k"] = $v }
            }
        }
        if ($map.Contains($e.id)) { $res.reason = 'already registered'; return [pscustomobject]$res }
        $map[$e.id] = $e
        & $SetSetting (Get-PimStallReportSettingName) ([pscustomobject]$map)
        $res.registered = $true
    } catch { $res.registered = $false; $res.reason = "$($_.Exception.Message)" }
    return [pscustomobject]$res
}

function Get-PimTrustCarryMaxAgeDays { <# PURE. LITERAL. Framework TRUST-1 point 8: a part carried longer than this is STALE (Invardia may change it). #> return 7 }

function Register-PimTrustStaleReport {
    <#
      Framework TRUST-1 point 8 (Invardia 2026-11-13): a part of a job's data that has not been read for Get-PimTrustCarryMaxAgeDays
      opens ONE fix request -- through the same register-once / sent-once run report as a stalled run (pim.Settings
      'UplinkStallReports', Select-PimStallReportsDue -> New-PimStallRunReportRecord): Outcome warning, ErrorClass <code> (e.g.
      coverage-source-stale), FailedStep the part. The id is job | part | source-stale | since, so the SAME stale part is never
      registered twice; the caller registers it only on the run where the part BECOMES stale. NEVER throws, never sends.
      -Job: the uplink job id (pim-<type>). -Part: [a-z0-9.-]. -Code: the stable code. Returns @{ registered; id; reason }.
    #>
    param([Parameter(Mandatory)][string]$Job, [Parameter(Mandatory)][string]$Part, [Parameter(Mandatory)][string]$Code, [string]$SinceUtc = '',
          [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$GetSetting = $null, [scriptblock]$SetSetting = $null)
    $res = [ordered]@{ registered = $false; id = ''; reason = '' }
    try {
        if (-not $GetSetting) { $GetSetting = { param($n) if (Get-Command Get-PimSetting -ErrorAction SilentlyContinue) { Get-PimSetting -Name $n } } }
        if (-not $SetSetting) { $SetSetting = { param($n, $v) if (Get-Command Set-PimSetting -ErrorAction SilentlyContinue) { [void](Set-PimSetting -Name $n -Value $v) } else { throw 'no settings store is loaded in this process' } } }
        $part = ("$Part".ToLowerInvariant() -replace '[^a-z0-9.-]', '-').Trim('-'); if ($part.Length -gt 60) { $part = $part.Substring(0, 60) }
        $cls = "$Code".ToLowerInvariant()
        if ($Job -notmatch '^pim-[a-z0-9-]{1,56}$' -or -not $part -or $cls -notmatch '^[a-z0-9-]{1,40}$') { $res.reason = 'job / part / code not in the agreed shape'; return [pscustomobject]$res }
        $e = [pscustomobject][ordered]@{ id = ("{0}|{1}|source-stale|{2}" -f $Job, $part, "$SinceUtc"); job = $Job; jobName = $Job; step = $part; trigger = 'source-stale'
            errorClass = $cls; minutes = 0; sinceUtc = "$SinceUtc"; registeredUtc = $NowUtc.ToUniversalTime().ToString('o'); sentUtc = '' }
        $res.id = $e.id
        # the next map from what is stored: entries of the last 48 h, and every UNSENT source-stale entry (round 4 item 13: a
        # fix request never expires before it went out). '' = this entry is there already.
        $merge = {
            param($st)
            if ($st -is [string]) { $st = $(if ("$st".Trim()) { $st | ConvertFrom-Json } else { $null }) }
            $map = [ordered]@{}
            if ($null -ne $st) {
                $names2 = if ($st -is [System.Collections.IDictionary]) { @($st.Keys) } else { @($st.PSObject.Properties | ForEach-Object { $_.Name }) }
                foreach ($k in $names2) {
                    $v = if ($st -is [System.Collections.IDictionary]) { $st[$k] } else { $st.$k }
                    if ($null -eq $v) { continue }
                    $at = Get-PimNoProgressStamp $(if ($v.PSObject.Properties['registeredUtc']) { $v.registeredUtc })
                    # round 6 F6: kept until sent, and (sent or not) 60 days -- "already registered" is read from this list, never a header flag
                    $unsentStale = ("$($v.trigger)" -eq 'source-stale' -and (-not "$($v.sentUtc)".Trim() -or ($null -ne $at -and ($NowUtc.ToUniversalTime() - $at).TotalDays -le 60)))
                    if ($unsentStale -or ($null -ne $at -and ($NowUtc.ToUniversalTime() - $at).TotalHours -le 48)) { $map["$k"] = $v }
                }
            }
            if ($map.Contains($e.id)) { return '' }
            $map[$e.id] = $e
            return [pscustomobject]$map
        }
        # round 4 item 15: the same compare-and-set as the other shared pim.Settings list writer (Update-PimJobTriggerList): read
        # the raw value, write only while it is unchanged, retry -- a stall report registered at the same moment is never lost.
        # A test (seams) or a process without the SQL settings store keeps the plain read / write.
        $casCs = ''; if (Get-Command Get-PimSchedulerLeaseStoreCs -ErrorAction SilentlyContinue) { try { $casCs = "$(Get-PimSchedulerLeaseStoreCs)" } catch { $casCs = '' } }
        if (-not $PSBoundParameters.ContainsKey('GetSetting') -and $casCs -and (Get-Command Get-PimSqlSettingRaw -ErrorAction SilentlyContinue) -and (Get-Command Set-PimSqlSettingIfUnchanged -ErrorAction SilentlyContinue)) {
            for ($i = 0; $i -lt 8; $i++) {
                $raw = Get-PimSqlSettingRaw -ConnectionString $casCs -Name (Get-PimStallReportSettingName)
                $parsed = $null; if ("$raw".Trim()) { try { $parsed = $raw | ConvertFrom-Json } catch { $parsed = $null } }
                $next = & $merge $parsed
                if ("$next" -eq '') { $res.reason = 'already registered'; return [pscustomobject]$res }
                $json = $next | ConvertTo-Json -Depth 6 -Compress
                if ([int](Set-PimSqlSettingIfUnchanged -ConnectionString $casCs -Name (Get-PimStallReportSettingName) -NewValueJson $json -ExpectedValueJson $raw) -gt 0) { $res.registered = $true; return [pscustomobject]$res }
            }
            $res.reason = 'the stall report list kept changing -- not registered this run (the next run registers it)'; return [pscustomobject]$res
        }
        $next = & $merge (& $GetSetting (Get-PimStallReportSettingName))
        if ("$next" -eq '') { $res.reason = 'already registered'; return [pscustomobject]$res }
        & $SetSetting (Get-PimStallReportSettingName) $next
        $res.registered = $true
    } catch { $res.registered = $false; $res.reason = "$($_.Exception.Message)" }
    return [pscustomobject]$res
}

function Invoke-PimNoProgressCheck {
    <#
      Once per tick: every OTHER live run that is STALLED (Get-PimStalledRuns: no progress for 60 min, or -- STALL-1 (b) --
      running more than twice its usual length) is REPORTED -- one log line and one warning mail (the job alert's warning
      class, Invoke-PimJobRunAlert: identical-alert debounce, a day) -- and the report is MARKED on that run's locks
      ('noProgressReportedUtc' / 'overUsualReportedUtc'), so the next ticks stay quiet until the run moves again (a new
      stall is a new report) or ends (its locks go, the report goes with them). NOTHING is stopped, cancelled, restarted,
      failed, released or retried here (PIM 100.166 (c)). Never throws. Returns the runs it reported.
      -Alert: test seam, param($run) -- default Invoke-PimJobRunAlert. -Runs: the run history when the tick has read it already ($null =
      Get-PimJobRunHistory; unreadable = no history = only the no-progress trigger). -GetSetting / -SetSetting: test seams
      for the stall run report's store (default pim.Settings through Get-PimSetting / Set-PimSetting).
    #>
    param([string]$Owner = '', [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$Alert,
          # PIM 100.166 (c3): a run past its lock TTL whose execution is still Running is reported too (test seam: -AliveStatus)
          [scriptblock]$AliveStatus, [AllowNull()][object[]]$Runs = $null, [scriptblock]$GetSetting = $null, [scriptblock]$SetSetting = $null)
    $reported = New-Object System.Collections.Generic.List[object]
    try {
        $lk = Get-PimSchedulerLocksRaw; $map = $lk.Map
        if ("$($lk.Backend)" -eq 'error') {   # LOCKS-NOT-UNDERSTOOD-1: not read is not "no run stands still"
            Write-Host "[scheduler] it is not known whether a run stands still: $($lk.Error). The next turn looks again." -ForegroundColor DarkYellow
            return @()
        }
        $alive = Get-PimAliveExpiredExecutions -Map $map -NowUtc $NowUtc -Status $AliveStatus
        $hist = $Runs
        if ($null -eq $hist) { $hist = @(); if (Get-Command Get-PimJobRunHistory -ErrorAction SilentlyContinue) { try { $hist = @(Get-PimJobRunHistory) } catch { $hist = @() } } }
        $due = @(Get-PimStalledRuns -Map $map -NowUtc $NowUtc -Runs $hist -ExceptOwner $Owner -AliveExecutions $alive | Where-Object { $_.reportDue })
        foreach ($r in $due) {
            # Mark first: a mark that cannot be written means another tick is reporting it (or the store is busy) -- no mail.
            $runKey = "$($r.owner)|$($r.runId)"; $markNp = [bool]$r.markNoProgress; $markOu = [bool]$r.markOverUsual
            $marked = Update-PimSchedulerLocks -Mutate {
                param($m, $c)
                $ch = $false
                foreach ($k in @($m.Keys)) {
                    $l = $m[$k]
                    if ("$($l.owner)|$($l.runId)" -ne $runKey) { continue }
                    $n = [ordered]@{}; foreach ($p in $l.PSObject.Properties) { $n[$p.Name] = $p.Value }
                    if ($markNp) { $n['noProgressReportedUtc'] = $NowUtc.ToUniversalTime().ToString('o') }
                    if ($markOu) { $n['overUsualReportedUtc'] = $NowUtc.ToUniversalTime().ToString('o') }
                    $m[$k] = [pscustomobject]$n; $ch = $true
                }
                return $ch
            }
            if (-not $marked) { continue }
            Write-Host ("[scheduler] job '{0}' (run {1}): {2}" -f $r.job, $r.runId, $r.text) -ForegroundColor DarkYellow
            # STALL-1 (Invardia decision 2026-11-10): ONE uplink RUN REPORT per stall (warning, ErrorClass run-stalled) --
            # registered HERE, before the mail, so the mail's uplink flush (Invoke-PimJobAlertUplinkFirst) sends it at once;
            # else the hourly uplink cycle does. Best effort: a failed registration never holds the mail.
            $reg = Register-PimStallRunReport -Stall $r -Runs $hist -NowUtc $NowUtc -GetSetting $GetSetting -SetSetting $SetSetting
            if (-not $reg.registered) { Write-Verbose "[scheduler] stall run report not registered: $($reg.reason)" }
            # The alert's summary is STABLE (no minutes, no times) so the day-long identical-alert debounce holds every repeat.
            $run = if ($r.trigger -eq 'no-progress') {
                [pscustomobject]@{ name = $r.job; type = 'no-progress'; status = 'warning'; runId = $r.runId
                    warningSummary = 'a run has made no progress for over an hour; it keeps running and nothing was stopped'
                    detail = $r.text }
            } else {
                [pscustomobject]@{ name = $r.job; type = 'over-usual'; status = 'warning'; runId = $r.runId
                    warningSummary = 'a run has taken more than twice its usual time; it keeps running and nothing was stopped'
                    detail = $r.text }
            }
            try { if ($Alert) { [void](& $Alert $run) } elseif (Get-Command Invoke-PimJobRunAlert -ErrorAction SilentlyContinue) { [void](Invoke-PimJobRunAlert -Run $run) } }
            catch { Write-Verbose "[scheduler] stall alert: $($_.Exception.Message)" }
            $reported.Add($r)
        }
    } catch { Write-Verbose "[scheduler] stall check skipped: $($_.Exception.Message)" }
    return @($reported.ToArray())
}

# ---- GUARD-1.2 point 5: a run that waits for a run that is still going -------------------------------------------------
# The Jobs page shows such a run (what it waits for, since when). Each wait is also recorded ONCE where it begins and once where
# it ends, and after 24 hours it is a guard like any other (mail, once a day). The scheduler asks for a job every few minutes, so
# the open waits are kept in pim.Settings 'RunWaits' (job -> since when, what for, how many alerts), written by compare-and-set:
# one execution records a wait, however many ask, and a restart keeps its start. Nothing here decides when a job runs.
function Get-PimRunWaitSettingName  { <# PURE. LITERAL. #> return 'RunWaits' }
function Get-PimRunWaitAlertHours   { <# PURE. LITERAL. GUARD-1.2 point 5: a wait this long is a guard like any other; then once per this time. #> return 24 }
function Get-PimRunWaitGapHours     { <# PURE. LITERAL. A wait nobody asked about for this long has ended (the job was run, removed or switched off elsewhere). #> return 6 }

function Get-PimRunWaitGuardId {
    <# PURE. One guard id per job: every job has its own mail, record and support case. #>
    param([string]$Name)
    $s = ("$Name".Trim().ToLowerInvariant() -replace '[^a-z0-9.-]', '-'); if (-not $s) { $s = 'job' }
    if ($s.Length -gt 75) { $s = $s.Substring(0, 75) }
    return "scheduler.run-waiting.$s"
}

function Test-PimRunWaitCounts {
    <#
      PURE. Is this conflict (Request-PimAreaLocks) a run that waits? Always when ANOTHER job holds the area. When the job's own
      lock is held, the run that is going may be the very one that was due or asked for (it is recorded when it ends):
        a scheduled job   waits once its running run has gone on longer than the job's interval -- then a run was skipped
        a requested run   waits when the running run started before it was asked for
    #>
    param([Parameter(Mandatory)][object]$Job, [Parameter(Mandatory)][object]$Conflict, [string]$JobArea = '', [datetime]$NowUtc = [datetime]::UtcNow)
    if ("$($Conflict.area)" -ne "$JobArea") { return $true }
    $since = Get-PimUtcStamp $Conflict.sinceUtc
    if ($null -eq $since) { return $true }
    $asked = if ($Job.PSObject.Properties['requestedUtc']) { Get-PimUtcStamp $Job.requestedUtc } else { $null }
    if ($null -ne $asked) { return ($since -lt $asked) }
    $iv = 0; if ($Job.PSObject.Properties['intervalMinutes']) { [void][int]::TryParse("$($Job.intervalMinutes)", [ref]$iv) }
    return (($NowUtc.ToUniversalTime() - $since).TotalMinutes -ge $iv)
}

function Update-PimRunWaitState {
    <#
      PURE. The open waits after one job was asked. -Step: waiting = a run holds its area; slot = it waits for a free slot (keeps
      an open wait, never begins one); run = it starts now (its wait has ended).
      Returns @{ state; changed; started; alert; entry; ended = @(@{ name; guardId; sinceUtc; waitingFor }) }. alert = the wait has
      lasted 24 hours, or 24 hours since its last alert. A wait not asked about for 6 hours has ended; the next one starts new.
      An entry whose start cannot be read is dropped: it never becomes an alert.
    #>
    param([AllowNull()][object]$State, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][ValidateSet('waiting', 'slot', 'run')][string]$Step,
          [string]$WaitingFor = '', [string]$Area = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $now = $NowUtc.ToUniversalTime(); $iso = $now.ToString('o'); $key = "$Name".Trim().ToLowerInvariant()
    $r = @{ state = [ordered]@{}; changed = $false; started = $false; alert = $false; entry = $null; ended = @() }
    $ended = [System.Collections.Generic.List[object]]::new()
    $pairs = [System.Collections.Generic.List[object]]::new()
    if ($State -is [System.Collections.IDictionary]) { foreach ($k in @($State.Keys)) { $pairs.Add(@{ k = "$k"; v = $State[$k] }) } }
    elseif ($null -ne $State -and $State -isnot [string]) { foreach ($p in $State.PSObject.Properties) { $pairs.Add(@{ k = $p.Name; v = $p.Value }) } }
    foreach ($p in $pairs) {
        $v = $p.v; $since = Get-PimUtcStamp $v.sinceUtc; $ask = Get-PimUtcStamp $v.askedUtc
        if ($null -eq $since -or $null -eq $ask) { $r.changed = $true; continue }
        $n = 0; [void][int]::TryParse("$($v.alerts)", [ref]$n); $al = Get-PimUtcStamp $v.alertedUtc
        $e = [ordered]@{ guardId = "$($v.guardId)"; sinceUtc = $since.ToString('o'); askedUtc = $ask.ToString('o'); waitingFor = "$($v.waitingFor)"; area = "$($v.area)"
                         alerts = $n; alertedUtc = $(if ($null -ne $al) { $al.ToString('o') } else { '' }) }
        if (($now - $ask).TotalHours -ge (Get-PimRunWaitGapHours) -or ($p.k -eq $key -and $Step -eq 'run')) {
            $ended.Add([pscustomobject]@{ name = $p.k; guardId = $e.guardId; sinceUtc = $e.sinceUtc; waitingFor = $e.waitingFor }); $r.changed = $true; continue
        }
        $r.state[$p.k] = $e
    }
    $r.ended = $ended.ToArray()
    $mine = $(if ($r.state.Contains($key)) { $r.state[$key] } else { $null })
    if ($Step -eq 'waiting' -and $null -eq $mine) {
        $mine = [ordered]@{ guardId = (Get-PimRunWaitGuardId -Name $key); sinceUtc = $iso; askedUtc = $iso; waitingFor = "$WaitingFor"; area = "$Area"; alerts = 0; alertedUtc = '' }
        $r.state[$key] = $mine; $r.started = $true; $r.changed = $true
    } elseif ($null -ne $mine -and $Step -ne 'run') {
        $from = Get-PimUtcStamp $(if ($mine.alertedUtc) { $mine.alertedUtc } else { $mine.sinceUtc })
        if ($Step -eq 'waiting' -and ($now - $from).TotalHours -ge (Get-PimRunWaitAlertHours)) {
            $mine.alerts = [int]$mine.alerts + 1; $mine.alertedUtc = $iso; $r.alert = $true
        }
        # asked about: written once an hour, not at every ask
        if ($r.alert -or ($now - (Get-PimUtcStamp $mine.askedUtc)).TotalMinutes -ge 60) {
            $mine.askedUtc = $iso; if ($Step -eq 'waiting') { $mine.waitingFor = "$WaitingFor"; $mine.area = "$Area" }; $r.changed = $true
        }
    }
    $r.entry = $mine
    return $r
}

function Get-PimRunWaitText {
    <# PURE. The words of a wait: @{ title; action; detail }. -Hours 0 = it began, else how long it has lasted. #>
    param([string]$Name, [string]$Type = '', [string]$WaitingFor = '', [string]$SinceUtc = '', [int]$Hours = 0)
    $say = { param($n, $t) if ("$n" -match '^trigger:([^:]+)(:(.+))?$') { "the requested run $($Matches[1])$(if ($Matches[3] -and $Matches[3] -ne 'All') { " ($($Matches[3]))" })" } else { Get-PimJobDisplayName -Name $n -Type $t } }
    $me = & $say $Name $Type; $Me1 = $me.Substring(0, 1).ToUpperInvariant() + $me.Substring(1)
    if (-not "$me".StartsWith('the ')) { $Me1 = $me }
    $self = ("$WaitingFor".Trim() -ieq "$Name".Trim() -or -not "$WaitingFor".Trim())
    $who = $(if ($self) { 'its previous run' } else { & $say $WaitingFor '' })
    if ($Hours -le 0) {
        return @{ title = "$Me1 waits until $who has finished"; detail = ''; action = 'Nothing to do. The run starts by itself when the other run has finished' }
    }
    $at = Get-PimUtcStamp $SinceUtc; $atS = $(if ($null -ne $at) { $at.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) + ' UTC' } else { '' })
    return @{
        title  = "$Me1 has not started for $Hours hours: it waits until $who has finished"
        detail = "$Me1 could not start$(if ($atS) { " since $atS" }), because $who is still going. PIM Manager never runs the two at the same time. The waiting run has changed nothing, and nothing was lost."
        action = "Open Jobs in PIM Manager and look at the run that is still going$(if (-not $self) { " ($who)" }). If it makes no progress, press Cancel run there; the waiting run then starts by itself"
    }
}

function Invoke-PimRunWaitStep {
    <#
      Called where the scheduler asked for a job: -Step as in Update-PimRunWaitState. Keeps the open waits and passes the start, the
      24-hour alert and the end of a wait to the guard code (Invoke-PimGuardTrip / Clear-PimGuardTripHeld). Returns the transition or
      $null. NEVER throws; a store that cannot be read or written = nothing is recorded and nobody is alerted. A mail that was not
      sent is tried again an hour later. Seams (tests): -SendMail / -Audit as in Invoke-PimGuardTrip.
    #>
    param([Parameter(Mandatory)][string]$Name, [string]$Type = '', [Parameter(Mandatory)][ValidateSet('waiting', 'slot', 'run')][string]$Step,
          [string]$WaitingFor = '', [string]$Area = '', [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$SendMail = $null, [scriptblock]$Audit = $null)
    try {
        if (-not ${function:Invoke-PimGuardTrip} -or -not (Get-PimCasStore)) { return $null }
        # the names below are read inside the functions that call these blocks, so each has the prefix rw
        $rwName = $Name; $rwStep = $Step; $rwFor = $WaitingFor; $rwArea = $Area; $rwNow = $NowUtc.ToUniversalTime(); $rwBox = @{ r = $null }
        $rwSaved = Update-PimCasSetting -Name (Get-PimRunWaitSettingName) -Mutate {
            param($cur)
            $rwBox.r = Update-PimRunWaitState -State $cur -Name $rwName -Step $rwStep -WaitingFor $rwFor -Area $rwArea -NowUtc $rwNow
            if ($rwBox.r.changed) { [pscustomobject]$rwBox.r.state } else { $null }
        }
        $rwR = $rwBox.r
        if (-not $rwSaved.ok -or $null -eq $rwR -or -not $rwR.changed) { return $rwR }
        # the guards' record: only this guard's own entry is written, over whatever another execution wrote meanwhile
        $rwGet = { param($rwN) $rwCs = Get-PimCasStore; ConvertFrom-PimStoredJsonValue -Raw (Get-PimSqlSettingRaw -ConnectionString $rwCs.Cs -Name $rwN) }
        $rwSet = {
            param($rwN, $rwV)
            $rwW = Update-PimCasSetting -Name $rwN -Depth 12 -Mutate {
                param($cur)
                $rwAll = [ordered]@{}; if ($null -ne $cur -and $cur -isnot [string]) { foreach ($rwP in $cur.PSObject.Properties) { $rwAll[$rwP.Name] = $rwP.Value } }
                $rwAll[$rwId] = $rwV.PSObject.Properties[$rwId].Value
                [pscustomobject]$rwAll
            }
            if (-not $rwW.ok) { throw 'the record of the guards could not be written' }
        }
        foreach ($rwE in @($rwR.ended)) {
            $rwId = "$($rwE.guardId)"; if (-not $rwId) { continue }
            [void](Clear-PimGuardTripHeld -GuardId $rwId -NowUtc $rwNow -GetSetting $rwGet -SetSetting $rwSet)
            $rwMin = [int][Math]::Max(0, [Math]::Floor(($rwNow - (Get-PimUtcStamp $rwE.sinceUtc)).TotalMinutes))
            $rwAfter = @{ guardId = $rwId; outcome = 'cleared'; job = "$($rwE.name)"; waitingFor = "$($rwE.waitingFor)"; waitSinceUtc = "$($rwE.sinceUtc)"; waitedMinutes = $rwMin }
            try {
                if ($Audit) { & $Audit ([pscustomobject]$rwAfter) }
                elseif (Get-Command Write-PimAuditEvent -ErrorAction SilentlyContinue) { Write-PimAuditEvent -Action 'guard.event.clear' -Target $rwId -After $rwAfter }
                elseif (Get-Command Write-PimManagerAuditEvent -ErrorAction SilentlyContinue) { Write-PimManagerAuditEvent -Action 'guard.event.clear' -Target $rwId -After $rwAfter }
            } catch { Write-Verbose "[scheduler] the end of a wait was not audited: $($_.Exception.Message)" }
        }
        if ($rwR.started -or $rwR.alert) {
            $rwId = "$($rwR.entry.guardId)"
            $rwMin = [int][Math]::Max(0, [Math]::Floor(($rwNow - (Get-PimUtcStamp $rwR.entry.sinceUtc)).TotalMinutes))
            $rwTx = Get-PimRunWaitText -Name $rwName -Type $Type -WaitingFor $rwR.entry.waitingFor -SinceUtc $rwR.entry.sinceUtc -Hours $(if ($rwR.alert) { [int][Math]::Floor($rwMin / 60.0) } else { 0 })
            $rwT = Invoke-PimGuardTrip -GuardId $rwId -Outcome $(if ($rwR.alert) { 'held' } else { 'warning' }) -Area "$($rwR.entry.area)" -Job $rwName -Title $rwTx.title -Detail $rwTx.detail -ActionText $rwTx.action `
                    -Measured @{ waitedMinutes = $rwMin } -Thresholds @{ alertAfterHours = (Get-PimRunWaitAlertHours) } -HeldCount 0 -NowUtc $rwNow `
                    -WaitAlerts ([int]$rwR.entry.alerts) -WaitSinceUtc $rwR.entry.sinceUtc -WaitingFor $rwR.entry.waitingFor `
                    -GetSetting $rwGet -SetSetting $rwSet -SendMail $SendMail -Audit $Audit
            if ($rwR.alert -and (($rwT.mailDue -and -not $rwT.mailed) -or "$($rwT.detail)" -match 'not recorded')) {
                [void](Update-PimCasSetting -Name (Get-PimRunWaitSettingName) -Mutate {
                    param($cur)
                    $rwK = "$rwName".Trim().ToLowerInvariant(); $rwP = $(if ($null -ne $cur) { $cur.PSObject.Properties[$rwK] } else { $null })
                    if (-not $rwP) { return $null }
                    $rwP.Value.alerts = [Math]::Max(0, [int]$rwP.Value.alerts - 1)
                    $rwP.Value.alertedUtc = $rwNow.AddHours(1 - (Get-PimRunWaitAlertHours)).ToString('o')
                    $cur
                })
            }
        }
        return $rwR
    } catch { Write-Verbose "[scheduler] the wait of $Name was not recorded: $($_.Exception.Message)"; return $null }
}

function Get-PimJobLaneState {
    <#
      For the Manager (Jobs page, Run now): is this job free to start, or what is it waiting for?
      @{ conflict = @{ area; job; sinceUtc } | $null; capReached; busy; live = <owners>; unread }. -Map: a lock map already read.
      unread = why it is not known what is being worked on ('' = known): nothing starts then, and nothing is called free.
    #>
    param([Parameter(Mandatory)][object]$Job, [System.Collections.IDictionary]$Map, [datetime]$NowUtc = [datetime]::UtcNow)
    $unread = ''
    if ($null -eq $Map) { $r = Get-PimSchedulerLocksRaw; $Map = $r.Map; if ("$($r.Backend)" -eq 'error') { $unread = "$($r.Error)" } }
    $a = Get-PimJobAreas -Job $Job
    $want = @($a.job) + $(if ($a.perScope) { @() } else { @($a.areas) })
    $conf = Get-PimLockConflict -Map $Map -Areas $want -Owner '' -NowUtc $NowUtc
    $live = @(Get-PimLiveLockOwners -Map $Map -NowUtc $NowUtc -SlotsOnly)
    $cap = Get-PimLaneCap
    # UPLINK-SLOT-1: an own-slot job (the uplink) never waits for a free slot
    return [pscustomobject]@{ conflict = $conf; capReached = [bool](-not $conf -and -not $a.ownSlot -and $live.Count -ge $cap); busy = $live.Count; cap = $cap; live = $live; areas = @($a.areas); unread = $unread }
}

function Get-PimCoveringCleanRun {
    <#
      PURE. A failed engine run is HEALED when a later CLEAN run -- of any job -- reconciled every scope the failed job runs,
      and started after the failed run ended (so it saw the state the failure left). Returns that run, or $null.
      Only records that carry 'scopes' (written since this build) can heal; a run that was not clean carries none.
    #>
    param([Parameter(Mandatory)][object]$FailedRun, [string[]]$ScopeKeys = @(), [object[]]$History = @())
    $want = @(@($ScopeKeys) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    if (-not $want.Count) { return $null }
    $fEnd = Get-PimUtcStamp $FailedRun.finishedUtc
    if ($null -eq $fEnd) { $fEnd = Get-PimUtcStamp $FailedRun.startedUtc }
    if ($null -eq $fEnd) { return $null }
    foreach ($h in @($History)) {
        if (-not $h -or "$($h.runId)" -eq "$($FailedRun.runId)") { continue }
        if ("$($h.status)" -ne 'completed' -or -not [bool]$h.ok) { continue }
        if (-not $h.PSObject.Properties['scopes']) { continue }
        $hs = @(@($h.scopes) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
        if (-not $hs.Count) { continue }
        $hStart = Get-PimUtcStamp $h.startedUtc
        if ($null -eq $hStart -or $hStart -lt $fEnd) { continue }
        if (@($want | Where-Object { $_ -notin $hs }).Count) { continue }
        return $h
    }
    return $null
}

# ---- the scope gate: a multi-area engine run holds ONE area at a time -------------------------------------------------
function Invoke-PimScopeGate {
    <#
      Called by Invoke-PimEngine before each scope ($global:PIM_ScopeGateHook). Holds the area this scope writes, releasing
      the area of the previous scope first, so the run never holds two areas and never waits while holding one (no
      deadlock). Waits up to $script:PimScopeGateWaitSeconds for an area another run holds; then the scope is reported NOT
      CHECKED (the run itself is not failed -- the next run does it). Returns @{ ok; detail }.
    #>
    param([Parameter(Mandatory)][string]$Scope)
    $g = $script:PimScopeGateCtx
    if (-not $g) { return [pscustomobject]@{ ok = $true; detail = '' } }
    $area = Get-PimEngineScopeArea -Scope $Scope
    if ($area -eq $g.current) { return [pscustomobject]@{ ok = $true; detail = '' } }
    if ($g.current) { [void](Remove-PimAreaLocks -Owner $g.owner -RunId $g.runId -Areas @($g.current)); $g.current = '' }
    $deadline = [datetime]::UtcNow.AddSeconds([Math]::Max(0, $script:PimScopeGateWaitSeconds))
    $said = $false
    while ($true) {
        $r = Request-PimAreaLocks -Owner $g.owner -Areas @($area) -Job $g.job -RunId $g.runId -NowUtc ([datetime]::UtcNow) -TtlMinutes $g.ttl
        if ($r.ok) { $g.current = $area; return [pscustomobject]@{ ok = $true; detail = '' } }
        $who = if ($r.conflict) { "$($r.conflict.job)" -replace '^job:', '' } else { 'the lock store' }
        if (-not $said) { Write-Host ("[lanes] {0}: scope {1} waits for {2} (area {3})" -f $g.job, $Scope, $who, $area) -ForegroundColor DarkYellow; $said = $true }
        if ([datetime]::UtcNow -ge $deadline) {
            return [pscustomobject]@{ ok = $false; detail = ("waited {0} min for {1} (area {2}); the next run checks it" -f [Math]::Round($script:PimScopeGateWaitSeconds / 60.0), $who, $area) }
        }
        try { [void](Invoke-PimSchedulerLeaseHeartbeat -Waiting) } catch { Write-Verbose "[lanes] heartbeat while waiting: $($_.Exception.Message)" }
        Start-Sleep -Seconds ([Math]::Max(1, $script:PimScopeGatePollSeconds))
    }
}

# ---- the execution time limit ----------------------------------------------------------------------------------------
function Get-PimSchedulerTimeLimitSeconds {
    # The tick job's replica timeout: PIM_SCHED_TIME_LIMIT_SECONDS, else the 7-day run limit inside a Container Apps job
    # execution (framework 12.24 JOB-RUN-LIMIT, owner 2026-10-15: no product-chosen cap -- the planner defers a job only when
    # it would not fit inside 7 days), else 0 = no limit (a VM / workstation loop).
    $v = 0
    if ([int]::TryParse("$($env:PIM_SCHED_TIME_LIMIT_SECONDS)".Trim(), [ref]$v) -and $v -gt 0) { return $v }
    if ((Get-PimSchedulerExecutionName)) { return 604800 }
    return 0
}

function Get-PimJobDurationEstimateSeconds {
    # PURE. How long this job's last finished run took (seconds); a full reconcile with no history is assumed 35 minutes.
    param([Parameter(Mandatory)][object]$Job, [object[]]$History = @())
    $n = "$($Job.name)"
    $last = @(@($History) | Where-Object { $_ -and "$($_.name)" -eq $n -and "$($_.status)" -in @('completed', 'held') -and $_.PSObject.Properties['durationMs'] } | Select-Object -First 1)
    if ($last.Count) { return [int][Math]::Ceiling([double]$last[0].durationMs / 1000.0) }
    if ("$($Job.type)" -eq 'engine-full') { return 2100 }
    return 0
}

function Test-PimJobFitsExecution {
    <#
      PURE. Does a job of -EstimateSeconds fit in what is left of this execution? A fresh execution (under 90 s in) always
      starts it -- a job longer than a whole execution must still run somewhere -- and no limit (0) means it always fits.
    #>
    param([int]$ElapsedSeconds, [int]$LimitSeconds, [int]$EstimateSeconds)
    if ($LimitSeconds -le 0) { return $true }
    if ($ElapsedSeconds -lt 90) { return $true }
    $need = [int][Math]::Ceiling($EstimateSeconds * 1.2) + 120
    return (($ElapsedSeconds + $need) -le $LimitSeconds)
}

# ---- why a run never reported back -----------------------------------------------------------------------------------
function Get-PimRunningVersion {
    if ($null -ne $script:PimRunningVersionCache) { return $script:PimRunningVersionCache }
    $v = ''
    try { $f = Join-Path $PSScriptRoot '..\..\VERSION'; if (Test-Path -LiteralPath $f) { $v = "$(Get-Content -Raw -LiteralPath $f)".Trim() } } catch { $v = '' }
    if (-not $v -and "$($env:PIM_VERSION)".Trim()) { $v = "$($env:PIM_VERSION)".Trim() }
    $script:PimRunningVersionCache = $v
    return $v
}

# ---- LASTRUN-VERSION-1 (framework PERF-REGRESS-1 point 1): the data model a run STARTED on ----------------------------
# Every engine run record carries 'modelMark' = a short fingerprint of the store's data model (every column of every table
# in schema pim: table, column, type, length, precision, scale, nullability) read when the run STARTS. The heartbeat's
# LastRun.firstOfModel compares it with the previous finished engine run's mark (New-PimUplinkLastRunField). The runtime
# identities hold CRUD on SCHEMA::pim (PIM-SqlAccess), so every pim column is visible to them: the mark changes only when
# a schema step really changed the model. Read live every time (never cached): a long-lived Manager must not stamp a run
# with the model it saw before an update's schema step.
function Get-PimDataModelMarkSql {
    <# PURE. LITERAL. Read-only: the columns of every table in schema pim. #>
    return @'
SET NOCOUNT ON;
SELECT t.name AS t, c.name AS c, TYPE_NAME(c.user_type_id) AS ty, c.max_length AS ml, c.precision AS pr, c.scale AS sc, c.is_nullable AS nu
FROM sys.columns c JOIN sys.tables t ON t.object_id = c.object_id JOIN sys.schemas s ON s.schema_id = t.schema_id
WHERE s.name = N'pim';
'@
}

function ConvertTo-PimDataModelMark {
    <#
      PURE. The rows of Get-PimDataModelMarkSql -> 'm1-' + 16 hex characters (SHA-256 of the sorted, case-folded column lines),
      or '' when there is nothing to mark (no rows, or a row without a table / column name) -- '' is "unknown", never a mark.
      The order of the rows does not matter (the lines are sorted ordinally).
    #>
    param([AllowNull()][object[]]$Rows)
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($r in @($Rows)) {
        if ($null -eq $r -or $r -is [System.DBNull]) { continue }
        $t = "$($r.t)".Trim(); $c = "$($r.c)".Trim()
        if (-not $t -or -not $c) { return '' }
        $lines.Add(("{0}|{1}|{2}|{3}|{4}|{5}|{6}" -f $t, $c, "$($r.ty)".Trim(), "$($r.ml)", "$($r.pr)", "$($r.sc)", $(if ("$($r.nu)" -match '^(?i)(1|true)$') { '1' } else { '0' })).ToLowerInvariant())
    }
    if (-not $lines.Count) { return '' }
    $arr = $lines.ToArray(); [Array]::Sort($arr, [StringComparer]::Ordinal)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $h = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($arr -join "`n"))) } finally { $sha.Dispose() }
    return 'm1-' + (-join @($h[0..7] | ForEach-Object { $_.ToString('x2') }))
}

function Get-PimDataModelMark {
    <#
      The store's data model mark NOW (ConvertTo-PimDataModelMark), or '' when it cannot be read (no store, a read that
      failed) -- never throws, never delays a run by more than one small read. -Query (a test seam): { param($sql) rows }.
    #>
    param([scriptblock]$Query)
    try {
        $q = $Query
        if (-not $q) {
            if (-not (Get-Command Invoke-PimSqlQuery -ErrorAction SilentlyContinue)) { return '' }
            $st = Get-PimCasStore; if (-not $st -or -not "$($st.Cs)".Trim()) { return '' }
            $mmCs = "$($st.Cs)"
            # a store this process cannot sign in to (no token source loaded, no password / integrated login in the string --
            # New-PimSqlConnection's own rule) is not tried: a connect that can only fail must not delay the run it marks
            if (-not (Get-Command Get-PimRestToken -ErrorAction SilentlyContinue) -and $mmCs -notmatch '(?i)Integrated\s*Security' -and $mmCs -notmatch '(?i)(^|;)\s*(Password|Pwd)\s*=') { return '' }
            $q ={ param($sql) @(Invoke-PimSqlQuery -ConnectionString $mmCs -Sql $sql) }
        }
        return (ConvertTo-PimDataModelMark -Rows @(& $q (Get-PimDataModelMarkSql)))
    } catch { Write-Verbose "[scheduler] data model mark not read: $($_.Exception.Message)"; return '' }
}

# ---- UPLINK-CAUSES / UPDATE-NOW point 7 (framework 2026-11-30): a run a FORCED update stopped -----------------------------
# UPDATE-NOW v4 (Invardia 2026-12-23): a forced update no longer stops any run, so the updater writes nothing here any more; the
# reader stays for a record an older updater wrote (it ages out in 24 h).
# The updater (before v4) recorded the executions it stopped in ONE pim.Settings value; the scheduler closes a
# 'running' record of such an execution as interrupted, cause 'force-cancelled' (never 'update' / 'stopped', which are not
# reported), and the uplink reports it as a WARNING with ErrorClass force-cancelled and a Reports[] item of that CauseClass
# (FORCE-CANCELLED, pim-upd-0110) -- never a failure, alert, ticket or fix request. Kept 24 h: Invardia believes the class only
# with a force order of the last 24 h.
function Get-PimForceCancelledSettingName { <# PURE. LITERAL. #> return 'ForceCancelledRuns' }

function Merge-PimForceCancelledRecord {
    <# PURE. -Previous (the stored record or $null) + -Stopped (the stopped[] names of the force stop before UPDATE-NOW v4; " (already ended)"
       entries are not runs this force stopped) -> @{ items = @(@{ execution; atUtc }) } of the last 24 h, newest first, at most 50. #>
    param([AllowNull()][object]$Previous, [string[]]$Stopped = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    $now = $NowUtc.ToUniversalTime(); $cut = $now.AddHours(-24)
    $list = New-Object System.Collections.Generic.List[object]; $seen = @{}
    foreach ($s in @($Stopped)) {
        $n = "$s".Trim(); if (-not $n -or $n -match '\(already ended\)$' -or $seen.ContainsKey($n.ToLowerInvariant())) { continue }
        $seen[$n.ToLowerInvariant()] = $true; $list.Add([ordered]@{ execution = $n; atUtc = $now.ToString('o') })
    }
    $prev = @(); if ($null -ne $Previous) { $prev = @(if ($Previous -is [System.Collections.IDictionary]) { $Previous['items'] } else { $Previous.items }) }
    foreach ($p in @($prev | Where-Object { $_ })) {
        $n = "$($p.execution)".Trim(); $at = $null; try { $at = ([datetimeoffset]::Parse("$($p.atUtc)")).UtcDateTime } catch { $at = $null }
        if (-not $n -or $null -eq $at -or $at -lt $cut -or $seen.ContainsKey($n.ToLowerInvariant())) { continue }
        $seen[$n.ToLowerInvariant()] = $true; $list.Add([ordered]@{ execution = $n; atUtc = $at.ToString('o') })
    }
    return @{ items = @($list | Select-Object -First 50) }
}

function Get-PimForceCancelledExecutions {
    <# PURE. The stored record -> the execution names a forced update stopped in the last 24 h (lower case). #>
    param([AllowNull()][object]$Record, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($null -eq $Record) { return @() }
    $cut = $NowUtc.ToUniversalTime().AddHours(-24)
    $items = @(if ($Record -is [System.Collections.IDictionary]) { $Record['items'] } else { $Record.items })
    return @(foreach ($i in @($items | Where-Object { $_ })) {
        $at = $null; try { $at = ([datetimeoffset]::Parse("$($i.atUtc)")).UtcDateTime } catch { $at = $null }
        if ("$($i.execution)".Trim() -and $null -ne $at -and $at -ge $cut) { "$($i.execution)".Trim().ToLowerInvariant() }
    })
}

function Get-PimForceCancelledVerdict {
    <# PURE. A 'running' record whose execution a forced update stopped -> the verdict @{ status; cause; detail }, else $null. #>
    param([Parameter(Mandatory)][object]$Run, [string]$Execution = '', [string[]]$ForceCancelled = @())
    $exec = if ("$Execution".Trim()) { "$Execution".Trim() } elseif ($Run.PSObject.Properties['execution']) { "$($Run.execution)".Trim() } else { '' }
    if (-not $exec -or @($ForceCancelled) -notcontains $exec.ToLowerInvariant()) { return $null }
    $started = Get-PimUtcStamp $Run.startedUtc
    $at = if ($null -ne $started) { $started.ToString('HH:mm') + ' UTC' } else { "$($Run.startedUtc)" }
    return [pscustomobject]@{ status = 'interrupted'; cause = 'force-cancelled'
        detail = "interrupted: a forced update stopped the execution '$exec' while this run (started $at) was in progress [FORCE-CANCELLED]; it runs again on the new version" }
}

# ---- PLATFORM-EVENT-NOTICE-1 (framework v1, owner 2026-12-22): Azure, not PIM, stopped a run ---------------------------------
# The updater (which already reads the job environment's Log Analytics workspace, update-job-entry.ps1) reads the PLATFORM'S OWN
# record -- the Container Apps system log -- for the executions of the last hours and keeps the ones Azure stopped in ONE
# pim.Settings value (PlatformStoppedRuns, 24 h, like ForceCancelledRuns). The scheduler then closes -- or re-labels, when it
# closed it first -- such a run as interrupted with cause 'platform' and a plain notice; the job is due again at once, ONCE, and after a
# second stop in a row it waits for its normal turn (point 4); the uplink sends it as a warning of class PLATFORM-EVENT. No record = no platform cause: the run keeps its own
# verdict ('unknown' says "no cause was recorded"). Never a guess (point 1).
function Get-PimPlatformEventSettingName { <# PURE. LITERAL. #> return 'PlatformStoppedRuns' }

function ConvertTo-PimPlatformEventKind {
    <# PURE. One Container Apps system-log row (Reason_s, Log_s) -> 'eviction' | 'maintenance' | 'outage' | '' (not a platform stop).
       Only the platform's own words decide; a container that exited by itself (ProcessExited, ContainerTerminated with an exit
       code) is NOT a platform event. #>
    param([string]$Reason = '', [string]$Log = '')
    $t = "$Reason $Log"
    if ($t -match '(?i)\bevict') { return 'eviction' }
    if ($t -match '(?i)\b(node|host|platform|planned)\s*(maintenance|upgrade|reboot)|\bmaintenance\b|\bdrain(ed|ing)?\b|\bpreempt') { return 'maintenance' }
    if ($t -match '(?i)\b(service|platform|regional)\s+(outage|incident|degradation)\b') { return 'outage' }
    return ''
}

function Get-PimPlatformEventExecution {
    <# PURE. A replica name (<execution>-<suffix>) and the PIM job names -> @{ execution; job } it belongs to, or $null (not a
       replica of a PIM job). The execution is the replica name without its last part, as the system log query of
       Get-PimUpdaterReplicaStartCounts reads it (ReplicaName_s startswith '<execution>-'). #>
    param([string]$Replica = '', [string[]]$Jobs = @())
    $r = "$Replica".Trim().ToLowerInvariant(); if (-not $r) { return $null }
    $job = ''
    foreach ($j in @($Jobs)) { $n = "$j".Trim().ToLowerInvariant(); if ($n -and $r.StartsWith("$n-") -and $n.Length -gt $job.Length) { $job = $n } }
    if (-not $job) { return $null }
    $cut = $r.LastIndexOf('-'); if ($cut -le $job.Length) { return $null }   # <job>-<execution suffix>-<replica suffix>
    return @{ execution = $r.Substring(0, $cut); job = $job }
}

function ConvertTo-PimPlatformEventRows {
    <# PURE. Log Analytics rows [TimeGenerated, ReplicaName_s, Reason_s, Log_s] + the PIM job names -> @(@{ execution; atUtc; kind;
       job }), one per execution (its first platform row), only the rows ConvertTo-PimPlatformEventKind calls a platform stop. #>
    param([object[]]$Rows = @(), [string[]]$Jobs = @())
    $seen = @{}
    foreach ($row in @($Rows | Where-Object { $_ })) {
        $c = @($row); if ($c.Count -lt 4) { continue }
        $kind = ConvertTo-PimPlatformEventKind -Reason "$($c[2])" -Log "$($c[3])"; if (-not $kind) { continue }
        $x = Get-PimPlatformEventExecution -Replica "$($c[1])" -Jobs $Jobs; if (-not $x) { continue }
        $at = $null; try { $at = ([datetimeoffset]::Parse("$($c[0])")).UtcDateTime } catch { $at = $null }
        if ($null -eq $at) { continue }
        if ($seen.ContainsKey($x.execution) -and $seen[$x.execution].atUtc -le $at) { continue }
        $seen[$x.execution] = @{ execution = $x.execution; atUtc = $at; kind = $kind; job = $x.job }
    }
    return @($seen.Values | Sort-Object { $_.atUtc })
}
function Merge-PimPlatformEventRecord {
    <# PURE. -Previous (the stored record or $null) + -Events (@{ execution; atUtc; kind; job }) -> @{ items } of the last 24 h,
       newest first, at most 50, one per execution (the first kind seen wins). #>
    param([AllowNull()][object]$Previous, [object[]]$Events = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    $now = $NowUtc.ToUniversalTime(); $cut = $now.AddHours(-24)
    $list = New-Object System.Collections.Generic.List[object]; $seen = @{}
    $prev = @(); if ($null -ne $Previous) { $prev = @(if ($Previous -is [System.Collections.IDictionary]) { $Previous['items'] } else { $Previous.items }) }
    foreach ($e in @(@($Events) + @($prev) | Where-Object { $_ })) {
        $g = { param($o, $k) if ($o -is [System.Collections.IDictionary]) { "$($o[$k])" } elseif ($o.PSObject.Properties[$k]) { "$($o.$k)" } else { '' } }
        $n = (& $g $e 'execution').Trim().ToLowerInvariant(); $kind = (& $g $e 'kind').Trim().ToLowerInvariant()
        $at = $null; try { $at = ([datetimeoffset]::Parse((& $g $e 'atUtc'))).UtcDateTime } catch { $at = $null }
        if (-not $n -or $kind -notin @('eviction', 'maintenance', 'outage') -or $null -eq $at -or $at -lt $cut -or $seen.ContainsKey($n)) { continue }
        $seen[$n] = $true
        $list.Add([ordered]@{ execution = $n; atUtc = $at.ToString('o'); kind = $kind; job = (& $g $e 'job').Trim() })
    }
    return @{ items = @($list | Sort-Object { $_.atUtc } -Descending | Select-Object -First 50) }
}

function Get-PimPlatformEvents {
    <# PURE. The stored record -> @{ <execution lower> = @{ kind; atUtc } } of the last 24 h. #>
    param([AllowNull()][object]$Record, [datetime]$NowUtc = [datetime]::UtcNow)
    $map = @{}
    if ($null -eq $Record) { return $map }
    $cut = $NowUtc.ToUniversalTime().AddHours(-24)
    foreach ($i in @(@(if ($Record -is [System.Collections.IDictionary]) { $Record['items'] } else { $Record.items }) | Where-Object { $_ })) {
        $at = $null; try { $at = ([datetimeoffset]::Parse("$($i.atUtc)")).UtcDateTime } catch { $at = $null }
        $n = "$($i.execution)".Trim().ToLowerInvariant()
        if ($n -and $null -ne $at -and $at -ge $cut -and "$($i.kind)" -in @('eviction', 'maintenance', 'outage')) { $map[$n] = @{ kind = "$($i.kind)"; atUtc = $at } }
    }
    return $map
}

function Get-PimPlatformEventNotice {
    <# PURE. The customer's words (framework point 2): what happened and when, that it was the platform (not their setup, not
       PIM Manager), what was not done, and when it picks up again. No ids, no log codes. #>
    param([ValidateSet('eviction', 'maintenance', 'outage')][string]$Kind = 'eviction', [AllowNull()][object]$AtUtc = $null,
          [string]$JobTitle = 'this job', [string]$NotDone = '', [string]$PicksUp = 'on its next turn, within a few minutes')
    $when = if ($AtUtc -is [datetime]) { ' at ' + $AtUtc.ToUniversalTime().ToString('HH:mm') + ' UTC' } else { '' }
    $what = switch ($Kind) {
        'eviction'    { 'Microsoft Azure moved PIM Manager''s work to other hardware' }
        'maintenance' { 'Microsoft Azure stopped PIM Manager''s work for planned platform maintenance' }
        'outage'      { 'a Microsoft Azure service problem stopped PIM Manager''s work' }
    }
    $nd = if ("$NotDone".Trim()) { " Not done in that run: $("$NotDone".Trim().TrimEnd('.'))." } else { " The rest of $JobTitle was not done in that run." }
    return "$what$when, and $JobTitle stopped before it finished. This was Azure, not your setup and not PIM Manager.$nd It picks up again by itself $("$PicksUp".Trim().TrimEnd('.')). [PLATFORM-EVENT]"
}

function Get-PimPlatformEventVerdict {
    <# PURE. A 'running' (or just closed) record whose execution Azure stopped -> @{ status = interrupted; cause = platform;
       detail; platformKind }, else $null. -Events = Get-PimPlatformEvents. The words say what happens next and when (Get-PimPlatformNextStart):
       -Stops: how often in a row (Get-PimPlatformStopsInRow); -FinishedUtc: when the run was closed; -SlotUtc: the stored next turn of the job;
       -StartedAgainUtc: the job already began again after it. The third stop in a row of the daily full run has the status failed, so it is
       reported as a failed run. #>
    param([Parameter(Mandatory)][object]$Run, [string]$Execution = '', [hashtable]$Events = @{}, [string]$JobTitle = '', [int]$Stops = 1,
          [datetime]$FinishedUtc = [datetime]::UtcNow, [AllowNull()][object]$SlotUtc = $null, [AllowNull()][object]$StartedAgainUtc = $null)
    $exec = if ("$Execution".Trim()) { "$Execution".Trim() } elseif ($Run.PSObject.Properties['execution']) { "$($Run.execution)".Trim() } else { '' }
    if (-not $exec -or -not $Events -or -not $Events.ContainsKey($exec.ToLowerInvariant())) { return $null }
    $ev = $Events[$exec.ToLowerInvariant()]
    $title = if ("$JobTitle".Trim()) { "$JobTitle".Trim() } elseif ($Run.PSObject.Properties['name'] -and "$($Run.name)".Trim()) { "the job '$("$($Run.name)".Trim())'" } else { 'this job' }
    $iv = 0; if ($Run.PSObject.Properties['intervalMinutes']) { try { $iv = [int]$Run.intervalMinutes } catch { $iv = 0 } }
    $full = Test-PimDailyFullRun -Job $Run
    $asked = ($Run.PSObject.Properties['trigger'] -and [bool]$Run.trigger)   # a "Run now" or a change: it stays in the queue until it is done
    $at = $FinishedUtc
    $when = if ($iv -gt 0 -and $iv -le 15) { 'on its next turn, within a few minutes' }
            elseif ($asked) { 'within a few minutes. It waits in the queue, so it is started again until it is done' }
            elseif ($Stops -le 1) { 'within a few minutes. If Azure stops it then as well, ' + $(if ($full) { 'it is started once more after an hour' } else { 'it waits for its next normal turn' }) }
            else {
                $st = Get-PimUtcStamp $Run.startedUtc; if ($null -eq $st) { $st = $FinishedUtc }
                $at = Get-PimPlatformNextStart -Full:$full -Stops $Stops -IntervalMinutes $iv -StartedUtc $st -FinishedUtc $FinishedUtc -SlotUtc $SlotUtc
                if ($full -and $Stops -eq 2) { 'once more after an hour. If Azure stops it then as well, it waits for its next normal turn' }
                elseif ($full) { "on its next normal turn. Azure stopped it $Stops times in a row, so it is not started before that, and this run counts as failed" }
                else { 'on its next normal turn. It was already started again once, so it is not started before that' }
            }
    $say = { param($t) ([datetime]$t).ToUniversalTime().ToString('d MMMM HH:mm', [System.Globalization.CultureInfo]::InvariantCulture) + ' UTC' }
    # the reason came only after the job had begun again: what follows is said at that later run
    $when = if ($null -ne $StartedAgainUtc) { "within a few minutes. It was started again on $(& $say $StartedAgainUtc)" } else { "$when. Next start: about $(& $say $at)" }
    return [pscustomobject]@{ status = $(if ($full -and -not $asked -and $Stops -ge 3) { 'failed' } else { 'interrupted' }); cause = 'platform'; platformKind = "$($ev.kind)"
        detail = (Get-PimPlatformEventNotice -Kind "$($ev.kind)" -AtUtc $ev.atUtc -JobTitle $title -PicksUp $when) }
}

function Test-PimPlatformStopIsSecond {
    <# PURE. PLATFORM-EVENT-NOTICE-1 point 4: was -Run, which Azure stopped, itself the start after an earlier stop by Azure? Yes when it is marked
       platformRetry, or when the run before it was stopped by Azure and it began before the normal turn after that one: Azure's record comes
       minutes later, so the start after a stop often has no mark yet. Runs that ended without a known reason in between are passed over. #>
    param([Parameter(Mandatory)][object]$Run, [object[]]$Runs = @(), [int]$IntervalMinutes = 0)
    if ($Run.PSObject.Properties['platformRetry'] -and [bool]$Run.platformRetry) { return $true }
    $iv = $IntervalMinutes; if ($iv -le 0 -and $Run.PSObject.Properties['intervalMinutes']) { try { $iv = [int]$Run.intervalMinutes } catch { $iv = 0 } }
    $start = if ($Run.PSObject.Properties['startedUtc']) { Get-PimUtcStamp $Run.startedUtc } else { $null }
    if ($iv -le 15 -or $null -eq $start) { return $false }
    $before = @(Get-PimFinishedRunsOfJob -Name "$($Run.name)" -Instance "$($Run.PSObject.Properties['instance'].Value)" -Runs $Runs | Where-Object { $_.at -le $start -and $_.cause -notin @('stopped', 'crashed', 'unknown') })
    if (-not $before.Count -or $before[0].cause -ne 'platform') { return $false }
    return ($start -lt $before[0].at.AddMinutes($iv).AddSeconds(-60))   # a job may start 60 seconds before its slot (Test-PimJobDue)
}

function Test-PimDailyFullRun {
    <# PURE. The daily full run (it does the removals): the one job with a third start after an hour (Invardia, 30 December 2026). #>
    param([AllowNull()][object]$Job)
    return ("$($Job.name)" -eq 'full-reconcile')
}

function Get-PimPlatformStopsInRow {
    <# PURE. How often in a row Azure stopped the job, up to and with -Run (1 = the first time). A start at the normal turn begins again at 1. #>
    param([Parameter(Mandatory)][object]$Run, [object[]]$Runs = @(), [int]$IntervalMinutes = 0)
    $n = 1; $cur = $Run
    while ($n -lt 10 -and (Test-PimPlatformStopIsSecond -Run $cur -Runs $Runs -IntervalMinutes $IntervalMinutes)) {
        $n++; $start = Get-PimUtcStamp $cur.startedUtc
        $before = @(Get-PimFinishedRunsOfJob -Name "$($Run.name)" -Instance "$($Run.PSObject.Properties['instance'].Value)" -Runs $Runs | Where-Object { $_.run -ne $cur -and $_.at -le $start -and $_.cause -notin @('stopped', 'crashed', 'unknown') })
        if (-not $before.Count -or $before[0].cause -ne 'platform') { break }
        $cur = $before[0].run
    }
    return $n
}

function Get-PimPlatformNextStart {
    <# PURE. When a job that Azure stopped twice or more in a row starts next: its normal turn. That is the end of the stopped run + the interval
       (SCHED-1), or its stored slot (-SlotUtc) when that came after the stopped run began. The daily full run (-Full) starts once more an hour
       after its second stop; that hour, when it is still stored at the third stop, is no normal turn. #>
    param([switch]$Full, [int]$Stops, [int]$IntervalMinutes, [datetime]$StartedUtc, [datetime]$FinishedUtc, [AllowNull()][object]$SlotUtc = $null)
    $hour = $FinishedUtc.AddMinutes(60); $turn = $FinishedUtc.AddMinutes($IntervalMinutes)
    $slot = if ($null -ne $SlotUtc) { Get-PimUtcStamp $SlotUtc } else { $null }
    if ($Full -and $Stops -ge 3 -and $null -ne $slot -and [Math]::Abs(($slot - $hour).TotalMinutes) -le 2) { $slot = $null }
    if ($null -ne $slot -and $slot -gt $StartedUtc.AddSeconds(60)) { $turn = $slot }
    if ($Full -and $Stops -eq 2 -and $hour -lt $turn) { return $hour }
    return $turn
}

function Get-PimFinishedRunsOfJob {
    <# PURE. The finished runs of one job on one scheduler, the newest first: @{ run; at; cause }. #>
    param([string]$Name, [string]$Instance = '', [object[]]$Runs = @())
    $l = @(foreach ($r in @($Runs)) {
        if (-not $r -or "$($r.name)" -ne $Name -or "$($r.status)" -eq 'running' -or "$($r.PSObject.Properties['instance'].Value)".Trim() -ne "$Instance".Trim()) { continue }
        $at = if ($r.PSObject.Properties['finishedUtc']) { Get-PimUtcStamp $r.finishedUtc } else { $null }
        if ($null -ne $at) { [pscustomobject]@{ run = $r; at = $at; cause = "$($r.PSObject.Properties['interruptedCause'].Value)".Trim() } }
    })
    return @($l | Sort-Object at -Descending)
}

function Get-PimPlatformStopToWaitFor {
    <# PURE. Azure stopped this job twice or more in a row and nothing went well since -> @{ startedUtc; finishedUtc; stops } of its newest run: when
       the job starts next is counted from there (Get-PimPlatformNextStart). Otherwise $null. #>
    param([Parameter(Mandatory)][string]$Name, [object[]]$Runs = @(), [Parameter(Mandatory)][int]$IntervalMinutes, [string]$Instance = '')
    $fin = @(Get-PimFinishedRunsOfJob -Name $Name -Instance $Instance -Runs $Runs)
    $known = @($fin | Where-Object { $_.cause -notin @('stopped', 'crashed', 'unknown') })
    if (-not $known.Count -or $known[0].cause -ne 'platform') { return $null }
    if (-not (Test-PimPlatformStopIsSecond -Run $known[0].run -Runs $Runs -IntervalMinutes $IntervalMinutes)) { return $null }
    $start = Get-PimUtcStamp $fin[0].run.startedUtc
    if ($null -eq $start) { return $null }
    # a later run that began at the normal turn and broke for another reason is no matter of Azure
    if ($fin[0].run -ne $known[0].run -and $start -ge $known[0].at.AddMinutes($IntervalMinutes).AddSeconds(-60)) { return $null }
    return @{ startedUtc = $start; finishedUtc = $fin[0].at; stops = (Get-PimPlatformStopsInRow -Run $known[0].run -Runs $Runs -IntervalMinutes $IntervalMinutes) }
}

function Update-PimRunsForPlatformEvents {
    <# PURE. The run-history records + -Events -> @{ runs; changed }: a record ALREADY closed as interrupted / failed by a cause that
       does not explain it (stopped, crashed, unknown) whose execution Azure stopped gets cause 'platform' and the plain notice.
       A run closed for a cause PIM knows (update, force-cancelled, manager, time-limit, unrecorded) keeps it. Last 24 h only.
       -SlotOf: param($name) -> the stored next turn of a job, for the words. #>
    param([object[]]$Runs = @(), [hashtable]$Events = @{}, [datetime]$NowUtc = [datetime]::UtcNow, [AllowNull()][scriptblock]$SlotOf = $null)
    $changed = 0; $cut = $NowUtc.ToUniversalTime().AddHours(-24); $hit = @()
    $out = @(foreach ($r in @($Runs)) {
        if ($r -and $Events -and $Events.Count -and "$($r.status)" -in @('interrupted', 'failed')) {
            $ic = if ($r.PSObject.Properties['interruptedCause']) { "$($r.interruptedCause)".Trim() } else { '' }
            $fin = if ($r.PSObject.Properties['finishedUtc']) { Get-PimUtcStamp $r.finishedUtc } else { $null }
            if ($ic -in @('stopped', 'crashed', 'unknown') -and $null -ne $fin -and $fin -ge $cut) {
                $v = Get-PimPlatformEventVerdict -Run $r -Events $Events
                if ($v) {
                    $r | Add-Member -NotePropertyName status -NotePropertyValue 'interrupted' -Force
                    $r | Add-Member -NotePropertyName detail -NotePropertyValue "$($v.detail)" -Force
                    $r | Add-Member -NotePropertyName interruptedCause -NotePropertyValue 'platform' -Force
                    $r | Add-Member -NotePropertyName platformKind -NotePropertyValue "$($v.platformKind)" -Force
                    $changed++; $hit += $r
                }
            }
        }
        $r
    })
    # how many stops in a row it was, and whether the job began again meanwhile, is known only when all have their cause
    foreach ($r in $hit) {
        $end = Get-PimUtcStamp $r.finishedUtc
        $later = @($out | Where-Object { $_ -and "$($_.name)" -eq "$($r.name)" -and "$($_.runId)" -ne "$($r.runId)" -and "$($_.PSObject.Properties['instance'].Value)" -eq "$($r.PSObject.Properties['instance'].Value)" } |
                   ForEach-Object { Get-PimUtcStamp $_.startedUtc } | Where-Object { $null -ne $_ -and $_ -ge $end } | Sort-Object)
        $slot = $null; if ($SlotOf) { $slot = & $SlotOf "$($r.name)" }
        # nothing began since: a first stop is started again now
        $n = Get-PimPlatformStopsInRow -Run $r -Runs $out
        $v = Get-PimPlatformEventVerdict -Run $r -Events $Events -Stops $n -FinishedUtc $(if ($n -eq 1) { $NowUtc } else { $end }) -SlotUtc $slot -StartedAgainUtc $(if ($later.Count) { $later[0] } else { $null })
        $r.detail = "$($v.detail)"; $r.status = "$($v.status)"
    }
    return @{ runs = $out; changed = $changed }
}

function Get-PimPlatformStopNotice {
    <# PURE. PLATFORM-EVENT-NOTICE-1 point 3: the install's notice -- the runs of the last 24 h Azure stopped (cause platform, a job
       slower than every 15 minutes) -> $null, or @{ count; atUtc; text } with the newest run's plain words (the tag taken off). #>
    param([object[]]$Runs = @(), [datetime]$NowUtc = [datetime]::UtcNow)
    $cut = $NowUtc.ToUniversalTime().AddHours(-24)
    $hits = @(foreach ($r in @($Runs | Where-Object { $_ })) {
        if (-not $r.PSObject.Properties['interruptedCause'] -or "$($r.interruptedCause)".Trim() -ne 'platform') { continue }
        $iv = 0; if ($r.PSObject.Properties['intervalMinutes']) { try { $iv = [int]$r.intervalMinutes } catch { $iv = 0 } }
        if ($iv -gt 0 -and $iv -le 15) { continue }
        $fin = if ($r.PSObject.Properties['finishedUtc']) { Get-PimUtcStamp $r.finishedUtc } else { $null }
        if ($null -eq $fin -or $fin -lt $cut) { continue }
        [pscustomobject]@{ at = $fin; detail = "$($r.detail)" }
    })
    if (-not $hits.Count) { return $null }
    $newest = @($hits | Sort-Object at -Descending)[0]
    $text = ("$($newest.detail)" -replace '\s*\[PLATFORM-EVENT\]\s*$', '').Trim()
    if ($hits.Count -gt 1) { $text += " ($($hits.Count) runs in the last 24 hours.)" }
    return @{ count = $hits.Count; atUtc = $newest.at; text = $text }
}

function Test-PimPlatformRetryDue {
    <# PURE. Point 4: the job's newest finished run was stopped by the platform and is not itself the retry -> due at once (one
       retry). The retry run carries platformRetry = $true, so a second platform stop waits (Set-PimPlatformStopWait). #>
    param([AllowNull()][object]$LastRun)
    if ($null -eq $LastRun) { return $false }
    $ic = if ($LastRun.PSObject.Properties['interruptedCause']) { "$($LastRun.interruptedCause)".Trim() } else { '' }
    if ($ic -ne 'platform') { return $false }
    if ($LastRun.PSObject.Properties['platformRetry'] -and [bool]$LastRun.platformRetry) { return $false }
    return $true
}

function Get-PimInterruptedRunVerdict {
    <#
      PURE. A 'running' record whose run will never report back: what happened, and is it a product failure?
      Returns @{ status = interrupted | failed; cause; detail }.
        update        -- the record was written by another VERSION: the scheduler restarted for an update. Not a failure.
        stopped       -- the platform reports the execution Stopped (a roll, a manual stop, a retry the platform removed).
        manager       -- a Run now inside the Manager, and the Manager restarted.
        time-limit    -- the execution Failed after running for the whole time limit: the job is longer than one execution.
        crashed       -- the execution Failed earlier (out of memory, a crash).
        unrecorded    -- the execution Succeeded but this run's result was never written. Failure class RUN-NO-RESULT
                         (PIM 100.143): 'interrupted', not 'failed' -- the job ran, only its record was lost (the run-history
                         write lost every compare-and-set to another execution), and the next turn runs it again. Like
                         'unknown': not counted as a failure once; two in a row are (Get-PimJobsStatus, the uplink).
        unknown       -- nothing says why. Not counted as a failure once; two in a row are (Get-PimJobsStatus).
    #>
    param([Parameter(Mandatory)][object]$Run, [string]$CurrentVersion = '', [string]$PlatformStatus = '', [string]$Execution = '',
          [datetime]$NowUtc = [datetime]::UtcNow, [int]$TimeLimitSeconds = 0)
    $started = Get-PimUtcStamp $Run.startedUtc
    $at = if ($null -ne $started) { $started.ToString('HH:mm') + ' UTC' } else { "$($Run.startedUtc)" }
    $rv = if ($Run.PSObject.Properties['version']) { "$($Run.version)".Trim() } else { '' }
    $exec = if ("$Execution".Trim()) { "$Execution".Trim() } elseif ($Run.PSObject.Properties['execution']) { "$($Run.execution)".Trim() } else { '' }
    $execTxt = if ($exec) { " '$exec'" } else { '' }
    $ps = "$PlatformStatus".Trim()
    if ($rv -and "$CurrentVersion".Trim() -and $rv -ne "$CurrentVersion".Trim()) {
        return [pscustomobject]@{ status = 'interrupted'; cause = 'update'
            detail = "interrupted by the update to $($CurrentVersion.Trim()): the scheduler restarted while this run (started $at on $rv) was in progress. Nothing is wrong with the job; it runs again on its next turn." }
    }
    if ($ps -eq 'Stopped') {
        return [pscustomobject]@{ status = 'interrupted'; cause = 'stopped'
            detail = "interrupted: the platform stopped the execution$execTxt (an update roll or a manual stop) while this run (started $at) was in progress; it runs again on its next turn" }
    }
    if ($ps -eq 'Failed') {
        # TELEMETRY-LIVE-1219 / framework UPLINK-CAUSES (3.1.103): job-time-limit's clock starts when the SCRIPT starts (the
        # execution's process, scriptStartedUtc on the running record), not when this run inside it started; an older record
        # without it keeps the run's own start
        $clock = $started
        if ($Run.PSObject.Properties['scriptStartedUtc']) { $ss = Get-PimUtcStamp $Run.scriptStartedUtc; if ($null -ne $ss -and ($null -eq $clock -or $ss -lt $clock)) { $clock = $ss } }
        $ran = if ($null -ne $clock) { ($NowUtc.ToUniversalTime() - $clock).TotalSeconds } else { 0 }
        if ($TimeLimitSeconds -gt 0 -and $ran -ge ($TimeLimitSeconds - 60)) {
            return [pscustomobject]@{ status = 'failed'; cause = 'time-limit'
                detail = ("stopped at the execution time limit ({0} min): the run started {1} and took longer than one execution allows{2} [JOB-TIME-LIMIT]" -f [Math]::Round($TimeLimitSeconds / 60.0), $at, $(if ($exec) { " ('$exec')" } else { '' })) }
        }
        # Azure said Failed and gave no reason: ended-unknown (the ONE name for it, framework UPLINK-CAUSES) -- never too-large
        # on a guess (too-large only when Azure says out of memory). The words stay, the size check reads them.
        return [pscustomobject]@{ status = 'failed'; cause = 'crashed'
            detail = "interrupted: the execution$execTxt ended in Failed while this run (started $at) was in progress -- its container stopped (out of memory or a crash); it runs again on its next turn [ENDED-UNKNOWN]" }
    }
    if ($ps -eq 'Succeeded') {
        # PIM 100.143: the [RUN-NO-RESULT] tag is the failure class (PIM-FailureCatalog.ps1) the uplink sends -- never UNCLASSIFIED.
        return [pscustomobject]@{ status = 'interrupted'; cause = 'unrecorded'
            detail = "the execution$execTxt finished without recording this run's result (started $at) [RUN-NO-RESULT]; it runs again on its next turn -- one such run is not a failure, two in a row show as failing" }
    }
    $own = if ($Run.PSObject.Properties['owner']) { "$($Run.owner)".Trim() } else { '' }
    if (-not $own -and "$($Run.reason)" -eq 'force-start') {
        return [pscustomobject]@{ status = 'interrupted'; cause = 'manager'
            detail = "interrupted: the Manager restarted while it ran this job (Run now, started $at); run it again" }
    }
    return [pscustomobject]@{ status = 'interrupted'; cause = 'unknown'
        detail = "interrupted: the run started $at and its execution ended before it reported back (no cause was recorded). It runs again on its next turn; two interruptions in a row show as failing. [ENDED-UNKNOWN]" }
}

# ---- the run-history ring and the scheduler state, by compare-and-set ------------------------------------------------
# Runs now go side by side, so a read-modify-write of one pim.Settings value LOSES records: execution A reads the ring, B
# writes its finished run, A writes the ring it read -- B's result is gone and its 'running' record is back, to be closed
# later as "interrupted". Every change to these two values is therefore one compare-and-set on the SQL row.
function ConvertFrom-PimStoredJsonValue {
    param([AllowNull()][object]$Raw)
    if ($null -eq $Raw) { return $null }
    $s = "$Raw".Trim(); if (-not $s) { return $null }
    $o = $s | ConvertFrom-Json
    if ($o -is [string]) { $t = "$o".Trim(); if ($t.StartsWith('[') -or $t.StartsWith('{')) { $o = $t | ConvertFrom-Json } }
    return ,$o
}

function Get-PimCasStore {
    # @{ Cs } when this process can compare-and-set pim.Settings, else $null.
    # A connection string that comes from Key Vault (PIM_SqlConnStringVault) is kept for 10 minutes: the Jobs page reads
    # the ring, the state, the locks and the triggers per request, and each must not be a vault call.
    $cs = $null
    if (-not "$($global:PIM_SqlConnectionString)".Trim() -and "$($global:PIM_SqlConnStringVault)".Trim() -and $script:PimCasCsCache -and ([datetime]::UtcNow - $script:PimCasCsCache.at).TotalMinutes -lt 10) { $cs = $script:PimCasCsCache.cs }
    if (-not $cs) {
        $cs = Get-PimSchedulerLeaseStoreCs
        if ($cs -and "$($global:PIM_SqlConnStringVault)".Trim()) { $script:PimCasCsCache = @{ cs = $cs; at = [datetime]::UtcNow } }
    }
    if ($cs -and (Get-Command Get-PimSqlSettingRaw -ErrorAction SilentlyContinue) -and (Get-Command Set-PimSqlSettingIfUnchanged -ErrorAction SilentlyContinue)) { return @{ Cs = $cs } }
    return $null
}

function Update-PimCasSetting {
    <#
      Read -Name raw, hand the parsed value to -Mutate (it RETURNS the new value, or $null for "no change"), write it only if
      the row is unchanged since the read; retried. -Fallback supplies the current value when the row is empty (a value an
      older writer stored through Set-PimSetting). Returns @{ ok; value }.
    #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][scriptblock]$Mutate, [scriptblock]$Fallback, [int]$Attempts = 8, [int]$Depth = 10)
    $st = Get-PimCasStore
    if (-not $st) { return @{ ok = $false; value = $null; noStore = $true } }
    for ($i = 0; $i -lt $Attempts; $i++) {
        $raw = $null
        try { $raw = Get-PimSqlSettingRaw -ConnectionString $st.Cs -Name $Name } catch { Write-Warning "[scheduler] $Name could not be READ for an update ($($_.Exception.Message))"; return @{ ok = $false; value = $null } }
        $cur = $null
        if ("$raw".Trim()) { try { $cur = ConvertFrom-PimStoredJsonValue -Raw $raw } catch { $cur = $null } }
        elseif ($Fallback) { try { $cur = & $Fallback } catch { $cur = $null } }
        $new = & $Mutate $cur
        if ($null -eq $new) { return @{ ok = $true; value = $cur } }
        $json = ConvertTo-Json -InputObject $new -Depth $Depth -Compress
        if ("$raw" -eq $json) { return @{ ok = $true; value = $new } }
        $n = 0
        try { $n = Set-PimSqlSettingIfUnchanged -ConnectionString $st.Cs -Name $Name -NewValueJson $json -ExpectedValueJson $raw } catch { $n = 0 }
        if ($n -ge 1) { return @{ ok = $true; value = $new } }
        # PIM 100.143: a RANDOM part on top of the growing wait. Two executions that lost to each other used to wait exactly
        # the same 40/80/120... ms and collide again on every attempt (live 2026-10-14 07:05 UTC: two overlapping ticks,
        # the run-history ring changed under all 8 attempts and a finished run's record was lost).
        Start-Sleep -Milliseconds ((40 * ($i + 1)) + (Get-Random -Minimum 0 -Maximum (60 * ($i + 1))))
    }
    Write-Warning "[scheduler] $Name changed under every one of $Attempts attempts -- this change was NOT saved."
    return @{ ok = $false; value = $null }
}

function Merge-PimSchedulerStateJobs {
    <#
      PURE. The stored scheduler state with THIS execution's job stamps merged in: a job this execution RAN takes its own
      stamps; a job another execution ran later (newer lastRunUtc in the store) keeps the store's; jobs this execution did
      not list are kept. -LastWatermark '' keeps the stored one.
    #>
    param([AllowNull()][object]$Current, [object[]]$Jobs = @(), [string[]]$RanNames = @(), [string]$LastWatermark = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $byName = [ordered]@{}
    if ($Current -and $Current.PSObject.Properties['jobs'] -and $Current.jobs) { foreach ($c in @($Current.jobs)) { if ($c -and "$($c.name)".Trim()) { $byName["$($c.name)"] = $c } } }
    $ran = @{}; foreach ($n in @($RanNames)) { if ("$n".Trim()) { $ran["$n"] = $true } }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($j in @($Jobs)) {
        if (-not $j) { continue }
        $n = "$($j.name)"; $c = if ($byName.Contains($n)) { $byName[$n] } else { $null }
        if ($ran.ContainsKey($n) -or -not $c) { $out.Add($j) }
        else {
            $cs = Get-PimUtcStamp $c.lastRunUtc; $js = Get-PimUtcStamp $j.lastRunUtc
            if ($null -ne $cs -and ($null -eq $js -or $cs -gt $js)) { $out.Add($c) } else { $out.Add($j) }
        }
        if ($byName.Contains($n)) { $byName.Remove($n) }
    }
    foreach ($k in @($byName.Keys)) { $out.Add($byName[$k]) }
    $wm = if ("$LastWatermark".Trim()) { "$LastWatermark" } elseif ($Current -and $Current.PSObject.Properties['lastWatermark']) { "$($Current.lastWatermark)" } else { '' }
    return [pscustomobject]@{ jobs = @($out.ToArray()); lastWatermark = $wm; updatedUtc = $NowUtc.ToUniversalTime().ToString('o') }
}

function Save-PimSchedulerJobStamps {
    # Persist the stamps of the jobs this execution ran (merged, compare-and-set). Without a CAS store: the old full save.
    param([object[]]$Jobs = @(), [string[]]$RanNames = @(), [string]$LastWatermark = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $name = Get-PimSchedulerSettingName -Base 'SchedulerState'
    $r = Update-PimCasSetting -Name $name -Fallback { $s = $script:PimSchedState; if ($null -eq $s -and (Get-Command Get-PimSetting -ErrorAction SilentlyContinue)) { try { $v = Get-PimSetting -Name $name; if ($v -is [string]) { $s = $v | ConvertFrom-Json } else { $s = $v } } catch { } }; $s } -Mutate {
        param($cur) Merge-PimSchedulerStateJobs -Current $cur -Jobs $Jobs -RanNames $RanNames -LastWatermark $LastWatermark -NowUtc $NowUtc }
    if ($r.noStore) {
        $merged = Merge-PimSchedulerStateJobs -Current (Get-PimSchedulerState) -Jobs $Jobs -RanNames $RanNames -LastWatermark $LastWatermark -NowUtc $NowUtc
        Save-PimSchedulerState -State $merged
        return $true
    }
    if ($r.ok -and $r.value) { $script:PimSchedState = $r.value }
    if (-not $r.ok) { Write-Warning "[scheduler] SchedulerState did NOT persist for $(@($RanNames) -join ', '). The job may look due on the next tick." }
    return [bool]$r.ok
}

# ---- PIM 100.166 (b) CANCEL THE RUNNING RUN (owner wizard 2026-10-15; SI #700's model) -----------------------------------
# "Heartbeat for dead, report for slow, a PERSON for stop" (framework 12.24): with a 7-day run limit nothing ever stops a
# slow run by the clock, so a person must be able to. A SuperAdmin presses "Cancel the running run" on the Jobs page: the
# platform stops the run's execution (ARM POST <job>/executions/<name>/stop), then its record becomes 'cancelled' -- FINAL:
# never closed as interrupted, never retried, never resumed, never counted as a failure (ok stays $true: nothing broke), and
# a late write by the dying run cannot turn it back (Add-PimJobRunRecord keeps a cancelled record). The job runs again on its
# next normal turn, as a NEW run. Other jobs of the same execution stop with it; the scheduler closes those the normal way
# (platform Stopped = interrupted, runs again). The Manager never runs the engine (section 22): it only asks the platform.
$script:PimJobCancelApi = '2025-01-01'
$script:PimJobCancelLooks = 6   # CANCEL-IS-READ-BACK-1: how often a run that was asked to stop is read before the page says that it still works

function Get-PimJobCancelTarget {
    <#
      PURE. Which run would "Cancel the running run" on -Name stop? -History: the run-history ring (any order).
      -TickJobId: the engine job's ARM resource id. Returns @{ ok; code; message; run; execution; jobId; jobName }.
        not-running    no 'running' record for the job
        no-execution   the run is not inside a Container Apps job execution (a VM / workstation loop) -- cannot be stopped here
        not-configured the engine job's resource id is unknown (SchedulerTickJobId / PIM_TickJobId)
        other-job      the execution belongs to another job than the engine job
        ok             the newest running record, its execution, and the job it runs in
    #>
    param([Parameter(Mandatory)][string]$Name, [object[]]$History = @(), [string]$TickJobId = '')
    $out = [ordered]@{ ok = $false; code = ''; message = ''; run = $null; execution = ''; jobId = ''; jobName = '' }
    $running = @(@($History) | Where-Object { $_ -and "$($_.name)" -eq "$Name" -and "$($_.status)" -eq 'running' -and -not "$($_.finishedUtc)".Trim() } |
        Sort-Object { Get-PimTimeSortKey $_.startedUtc } -Descending)
    if (-not $running.Count) { $out.code = 'not-running'; $out.message = "Nothing is running for $Name right now."; return [pscustomobject]$out }
    $run = $running[0]; $out.run = $run
    $exec = if ($run.PSObject.Properties['execution']) { "$($run.execution)".Trim() } else { '' }
    if (-not $exec) { $out.code = 'no-execution'; $out.message = "This run of $Name is not in a container job, so it cannot be stopped from here."; return [pscustomobject]$out }
    $out.execution = $exec
    if ("$TickJobId" -notmatch '(?i)^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.App/jobs/([^/]+)$') {
        $out.code = 'not-configured'; $out.message = 'The engine job is not known to this Manager (pim.Settings SchedulerTickJobId), so the run cannot be stopped from here.'
        return [pscustomobject]$out
    }
    $jn = $Matches[1]
    if ($exec -notmatch ('^(?i)' + [regex]::Escape($jn) + '-[a-z0-9]+$')) {
        $out.code = 'other-job'; $out.message = "This run of $Name runs in '$exec', not in the engine job, so it cannot be stopped from here."
        return [pscustomobject]$out
    }
    $out.ok = $true; $out.code = 'ok'; $out.jobId = "$TickJobId"; $out.jobName = $jn
    return [pscustomobject]$out
}

function New-PimCancelledRunRecord {
    <# PURE. The 'running' record -Run as a FINAL 'cancelled' record: by whom, when, and why it is final. #>
    param([Parameter(Mandatory)][object]$Run, [string]$By = '', [datetime]$NowUtc = [datetime]::UtcNow, [string]$Note = '')
    $o = [ordered]@{}
    foreach ($p in @($Run.PSObject.Properties)) { $o[$p.Name] = $p.Value }
    $now = $NowUtc.ToUniversalTime()
    $who = if ("$By".Trim()) { "$By".Trim() } else { 'a SuperAdmin' }
    $st = Get-PimUtcStamp "$($Run.startedUtc)"
    $o['status'] = 'cancelled'
    $o['ok'] = $true                 # nothing broke: a person stopped it on purpose -- never a failed run
    $o['cancelled'] = $true
    $o['final'] = $true              # never retried, never resumed; the job's next normal turn is a NEW run
    $o['cancelledBy'] = $who
    $o['cancelledUtc'] = $now.ToString('o')
    $o['finishedUtc'] = $now.ToString('o')
    $o['durationMs'] = $(if ($null -ne $st) { [int64][Math]::Max([double]0, ($now - $st).TotalMilliseconds) } else { [int64]0 })
    $o['detail'] = ("cancelled by {0} at {1} UTC -- stopped on purpose; it is not retried and runs again only on its next normal turn{2}" -f $who, $now.ToString('HH:mm'), $(if ("$Note".Trim()) { ". $Note" } else { '' }))
    return [pscustomobject]$o
}

function Invoke-PimJobCancel {
    <#
      Cancel the running run of -Name. I/O injected:
        -Arm      param($Method, $Path) -> the ARM answer; THROWS on an HTTP error (the message carries the status)
        -History  the run-history ring (default: Get-PimJobRunHistory)
        -Job      the job's schedule entry (its interval) -- a scheduled run's next turn is set from it
      Order: the platform stops the execution FIRST; only a stop that landed (or an execution that had already ended, 404)
      makes the record 'cancelled' -- a refused stop changes nothing, so a run that keeps going is never shown cancelled.
      CANCEL-IS-READ-BACK-1: after the stop the execution is READ (a few times, some seconds). Still working = nothing is written
      as cancelled and its locks stay; the record only notes who asked, and it becomes cancelled when the run has ended
      (Close-PimStaleRunningRecords). An error on the stop while the execution has stopped = cancelled. A run whose own end is
      already in the history keeps that end.
      Then the cancelled run's area locks are released (its execution is gone). Never throws.
      Returns @{ ok; code; status; message; moreInfo; run; execution; alsoStopped[] }.
        code: cancelled | stopping | finished | not-running | no-execution | not-configured | other-job | not-allowed | error | not-recorded
    #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][scriptblock]$Arm, [object[]]$History, [string]$TickJobId = '',
          [string]$By = '', [datetime]$NowUtc = [datetime]::UtcNow, [object]$Job)
    $res = [ordered]@{ ok = $false; code = ''; status = ''; message = ''; moreInfo = ''; run = $null; execution = ''; alsoStopped = @() }
    try {
        $hist = if ($PSBoundParameters.ContainsKey('History')) { @($History) } else { @(Get-PimJobRunHistory) }
        $t = Get-PimJobCancelTarget -Name $Name -History $hist -TickJobId $TickJobId
        if (-not $t.ok) { $res.code = $t.code; $res.message = $t.message; return [pscustomobject]$res }
        $run = $t.run; $exec = $t.execution; $res.execution = $exec
        $note = ''; $said = $null; $isOver = $false
        # what Azure says about the execution now ('' = no answer)
        $look = { $s = ''; try { $a = @(& $Arm 'GET' ('{0}/executions/{1}?api-version={2}' -f $t.jobId, $exec, $script:PimJobCancelApi)) | Select-Object -Last 1; if ($a -and $a.PSObject.Properties['properties'] -and $a.properties) { $s = "$($a.properties.status)".Trim() } } catch { $s = '' }; $s }
        $over = { param($s) Test-PimSchedulerLeaseHolderGone -Lease ([pscustomobject]@{ execution = $exec }) -Status $s }
        try { $said = @(& $Arm 'POST' ('{0}/executions/{1}/stop?api-version={2}' -f $t.jobId, $exec, $script:PimJobCancelApi)) | Select-Object -Last 1 }
        catch {
            $m = "$($_.Exception.Message)"
            if ($m -match '(?i)\b403\b|AuthorizationFailed|forbidden') {
                $res.code = 'not-allowed'
                $res.message = 'PIM Manager is not allowed to stop the engine run. Nothing was changed.'
                $res.moreInfo = ("The Manager's identity needs the action Microsoft.App/jobs/stop/action on the engine job (scope: that job only). Without it the run keeps going and finishes by itself. Platform answer: {1}" -f $t.jobName, $m.Substring(0, [Math]::Min(200, $m.Length)))
                return [pscustomobject]$res
            }
            if ($m -match '(?i)\b404\b|NotFound') { $note = 'Its execution had already ended'; $isOver = $true }
            elseif (& $over (& $look)) { $isOver = $true }   # the answer was an error, but the run has stopped
            else {
                $res.code = 'error'
                $res.message = 'The engine run could not be stopped. Nothing was changed.'
                $res.moreInfo = "Platform answer: $($m.Substring(0, [Math]::Min(300, $m.Length)))"
                return [pscustomobject]$res
            }
        }
        # NEVER RESUMED: the next tick must not start the same work again at once. A trigger run's trigger is removed only when
        # its run ENDS (so it would be drained again); a scheduled run's slot is stamped only when it ends (so it would look
        # due). Both are done here, as the run's end: the trigger(s) it was draining go, the job's next turn = now + interval.
        $noResume = {
            $resumeNote = ''
            $isTrig = [bool]($run.PSObject.Properties['trigger'] -and [bool]$run.trigger)
            try {
                if ($isTrig) {
                    $rs = Get-PimUtcStamp "$($run.startedUtc)"
                    [void](Update-PimJobTriggerList -Mutate {
                        param($cur)
                        @($cur) | Where-Object {
                            $tq = Get-PimUtcStamp "$($_.requestedUtc)"
                            -not ("$($_.type)" -eq "$($run.type)" -and "$($_.scope)" -eq "$($run.scope)" -and ($null -eq $rs -or $null -eq $tq -or $tq -le $rs)) } })
                } elseif ($Job) {
                    $jc = $Job.PSObject.Copy()
                    $nr = (Get-PimNextRunAfterRun -Job $jc -ScheduledUtc $NowUtc -StartedUtc $NowUtc -FinishedUtc $NowUtc.ToUniversalTime()).ToString('o')
                    foreach ($kv in @(@('lastRunUtc', "$($run.startedUtc)"), @('lastFinishedUtc', $NowUtc.ToUniversalTime().ToString('o')), @('nextRunUtc', $nr))) { $jc | Add-Member -NotePropertyName $kv[0] -NotePropertyValue $kv[1] -Force }
                    [void](Save-PimSchedulerJobStamps -Jobs @($jc) -RanNames @("$Name") -NowUtc $NowUtc)
                }
            } catch { $resumeNote = " (its next turn could not be set: $($_.Exception.Message))" }
            $resumeNote
        }
        if (-not $isOver -and $said -and $said.PSObject.Properties['status']) { $isOver = [bool](& $over "$($said.status)") }
        if (-not $isOver) {
            $st = ''
            for ($i = 0; $i -lt $script:PimJobCancelLooks; $i++) {
                if ($i) { Start-Sleep -Milliseconds 1500 }
                $st = & $look
                if ($st -notin $script:PimLockAliveStatuses) { break }
            }
            if ($st -in $script:PimLockAliveStatuses) {
                $who = $(if ("$By".Trim()) { "$By".Trim() } else { 'a SuperAdmin' }); $at = $NowUtc.ToUniversalTime().ToString('o'); $askedId = "$($run.runId)"
                Update-PimJobRunHistory -Attempts 16 -Mutate {
                    param($all)
                    ,@(@($all) | ForEach-Object {
                            if ("$($_.runId)" -eq $askedId -and "$($_.status)" -eq 'running') { $_ | Add-Member -NotePropertyName stopAskedBy -NotePropertyValue $who -Force; $_ | Add-Member -NotePropertyName stopAskedUtc -NotePropertyValue $at -Force }
                            $_ })
                }
                [void](& $noResume)
                $res.code = 'stopping'; $res.run = $run
                $res.message = "Azure was asked to stop the run of $Name, but it still works. It is not cancelled yet."
                $res.moreInfo = 'No other run begins on its work meanwhile. This page shows it as cancelled when it has ended. If it still works in a few minutes, press Cancel again.'
                return [pscustomobject]$res
            }
        }
        $cancelled = New-PimCancelledRunRecord -Run $run -By $By -NowUtc $NowUtc -Note $note
        $rid = "$($run.runId)"
        $also = @(@($hist) | Where-Object { $_ -and "$($_.status)" -eq 'running' -and "$($_.runId)" -ne $rid -and $_.PSObject.Properties['execution'] -and "$($_.execution)" -eq $exec } | ForEach-Object { "$($_.name)" } | Select-Object -Unique)
        $script:PimRunHistoryWriteOk = $true
        $seen = @{ end = $null }
        Update-PimJobRunHistory -Attempts 16 -Mutate {
            param($all)
            $all = @($all)
            # the run wrote its own end while Cancel was at work: that end is the truth, it is not written over
            $seen.end = @($all | Where-Object { "$($_.runId)" -eq $rid -and "$($_.status)" -ne 'running' -and "$($_.finishedUtc)".Trim() }) | Select-Object -First 1
            if ($seen.end) { return $null }
            ,@(@($cancelled) + @($all | Where-Object { "$($_.runId)" -ne $rid }))
        }
        $res.run = $cancelled; $res.alsoStopped = $also
        if ($seen.end) {
            $res.ok = $true; $res.code = 'finished'; $res.status = "$($seen.end.status)"; $res.run = $seen.end
            $res.message = "The run of $Name ended by itself before it was stopped, so it is not cancelled. The page shows how it ended."
            if ($also.Count) { $res.moreInfo = "Stopped with it (they run again on their next turn): $($also -join ', ')." }
            return [pscustomobject]$res
        }
        if (-not $script:PimRunHistoryWriteOk) {
            $res.code = 'not-recorded'; $res.status = 'cancelled'
            $res.message = "The run of $Name was stopped, but it could not be recorded as cancelled yet."
            $res.moreInfo = 'The scheduler closes it as interrupted by the platform stop; it then runs again on its next turn.'
            return [pscustomobject]$res
        }
        $resumeNote = "$(& $noResume)"
        $own = if ($run.PSObject.Properties['owner']) { "$($run.owner)".Trim() } else { '' }
        # The whole execution is gone, so are its locks. A release that does not land is SAID: the locks then expire by
        # their own TTL (or the next run finds their execution ended and takes them over) -- the job is only delayed.
        $lockNote = ''
        if ($own) {
            $relOk = $false
            try { $relOk = [bool](Remove-PimAreaLocks -Owner $own) } catch { $relOk = $false; $lockNote = " (its locks were not released: $($_.Exception.Message) -- they expire by themselves)" }
            if (-not $relOk -and -not $lockNote) { $lockNote = ' (its locks were not released -- they expire by themselves)' }
        }
        $res.ok = $true; $res.code = 'cancelled'; $res.status = 'cancelled'
        $res.message = "The run of $Name was cancelled. It runs again on its next normal turn."
        $res.moreInfo = ("Stopped execution {0}. The run is recorded as cancelled by {1}: it is final -- not retried, not resumed, not a failure{2}.{3}" -f $exec, "$($cancelled.cancelledBy)", "$resumeNote$lockNote", $(if ($also.Count) { " Also stopped with it (they run again on their next turn): $($also -join ', ')." } else { '' }))
        return [pscustomobject]$res
    } catch {
        $res.code = 'error'; $res.message = 'The run could not be cancelled. Nothing was changed.'; $res.moreInfo = "$($_.Exception.Message)"
        return [pscustomobject]$res
    }
}
