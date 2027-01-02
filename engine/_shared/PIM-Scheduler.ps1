# IMP-02: the locale-safe stamp reader. Loaded defensively so this file stays correct
# when a test dot-sources it on its own (PIM-Functions.psm1 also loads it up front).
if (-not (Get-Command Get-PimTimeSortKey -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-DateSafe.ps1') }
# §100.46: Write-PimLogOnce / Write-PimStartupLine (quiet only in the tick; everywhere else they print as before).
if (-not (Get-Command Write-PimLogOnce -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'PIM-LogOnce.ps1'))) { . (Join-Path $PSScriptRoot 'PIM-LogOnce.ps1') }
<#
  PIM4EntraPS -- scheduler / job runner.

  The always-on container's job engine. A PURE due-calculation core (fully testable, time injected) + a pluggable
  handler registry + a thin loop the container runs. Drives the existing job logic
  (lifecycle reminders/escalations, change-queue apply, engine Full/Delta, MSP pull).
  No PowerShell modules; single-runner via a SQL/state lease.

  Design:
    * schedule  = array of jobs { name; type; intervalMinutes; enabled; nextRunUtc? }
    * Get-PimDueJobs / Test-PimJobDue / Get-PimNextRunUtc   -- pure, tested offline
    * Register-PimJobHandler / Invoke-PimScheduledJob       -- dispatch by type
    * Invoke-PimSchedulerTick                               -- run all due jobs once
    * Start-PimScheduler                                    -- the loop (container)
  State (last/next run) + the single-runner lease persist via the settings store when
  available (SQL pim.Settings), else a JSON file, else in-memory.
#>

Set-StrictMode -Off
if (-not (Get-Command Send-PimJobAlertCounted -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-MailCount.ps1') }   # MAIL-COUNT-TRUE-1

# Job types. The on-demand TRIGGER fires on COMMIT ONLY (Request-PimCommit), or when the
# monitor detects an already-COMMITTED change in SQL -> 'engine-delta' recomputes +
# reconciles that scope. **Queuing a change does NOT trigger anything** (it just stages
# rows in the queue); the engine recalculates only at commit time.
# NOTE (operator correction 2026-06-18): the UPDATE (code / SQL-schema / Manager-GUI roll) is
# DELIBERATELY NOT a scheduler job type. The engine + scheduler are for engine runs / slave DATA
# downlink ONLY. The standalone update mechanism -- tools/setup/Invoke-PimUpdate.ps1, run by
# VisualCron / Task Scheduler (tools/setup/Register-PimSyncSchedule.ps1) or the bootstrap
# post-sync deploy hook (sync/_SyncDeploy.ps1) -- owns code+schema+GUI updates. Do NOT re-add a
# 'sync-automateit' / 'update' job type here; that re-couples the update to the scheduler.
# The rule: the update is SEPARATE from the PIM engine + job-scheduler.
$script:PimJobTypes    = @('emergency-override','queue-apply','engine-delta','engine-full','msp-pull','reminders','escalations','discovery','scheduled-creation','daily-summary','tier-report','servicenow-intake','tenant-cache','verify-convergence','hybrid-ad-apply','active-assignments-snapshot','drift-snapshot')
# 🔒 TICK-ONLY job types: their REAL handler is registered only by tools/pim-scheduler/Start-PimScheduler.ps1 (the
# Manager initialises the same defaults, which are placeholders). "Run now" in the Manager QUEUES these for the tick
# instead of running a placeholder in the web process. Operator, 2026-09-14, on verify-convergence: Run now recorded
# "not implemented" and the job went red. A type added to Start-PimScheduler's registrations belongs here too --
# tests/Test-PimJobsRunLogs.ps1 derives that set from the script and fails when this list falls behind.
$script:PimTickOnlyJobTypes = @('emergency-override','engine-delta','engine-full','msp-pull','active-assignments-snapshot','drift-snapshot','verify-convergence','discovery')
# REQ-I + REQ-U (Coverage & gaps page): 'coverage' compares the tenant caches with pim.Rows and stores the report in
# pim.TenantCache 'coverage-report' (engine/coverage/PIM-Coverage.ps1). Its real handler is registered only by
# Start-PimScheduler (it may read Power BI / Graph), so it is tick-only: Run now QUEUES it.
$script:PimJobTypes += 'coverage'
$script:PimTickOnlyJobTypes += 'coverage'
# §79.1 (operator 2026-09-25): 'target-check' asks the tenant whether the Azure scopes and roles the delegation rows point at
# still exist, and reports the ones that do not (engine/_shared/PIM-TargetCheck.ps1). Tick-only like 'coverage' (ARM + Graph).
$script:PimJobTypes += 'target-check'
$script:PimTickOnlyJobTypes += 'target-check'
# §79.2 (operator 2026-09-25): 'pending-check' reports staged changes and queued actions nobody committed (PIM-PendingCheck.ps1).
$script:PimJobTypes += 'pending-check'
$script:PimTickOnlyJobTypes += 'pending-check'
# CUSTOMER-TRUST-LAYER-1 (owner 2026-12-09): 'trust-check' warns 30 / 14 / 7 days before the customer CA certificate expires and at
# expiry, once per threshold, from the updater's recorded fact (PIM-CustomerTrustState.ps1). Reports only. Not set = nothing.
$script:PimJobTypes += 'trust-check'
$script:PimTickOnlyJobTypes += 'trust-check'
# AZ-PIM-ONLY-1 (3.1.104, design agreed with Invardia 2026-12-19): 'azure-pim-only' reads, once a day, whether each subscription
# the store defines is in Microsoft's PIM-only mode (Azure Policy, Audit or Deny) and whether Deny would refuse the engine's right
# there; stores it in pim.Settings 'AzurePimOnlyMode' (PIM-AzurePimOnlyMode.ps1). READ ONLY. Every edition (it warns about
# something that can stop PIM Manager itself). Tick-only like 'target-check' (ARM): Run now QUEUES it.
$script:PimJobTypes += 'azure-pim-only'
$script:PimTickOnlyJobTypes += 'azure-pim-only'
# DB-JOB-ALERT-1 (3.1.116): 'database-job-check' says when the database setup job was started or changed outside an update
# (PIM-DbJobWatch.ps1). READ ONLY towards Azure. Every edition. Tick-only like 'azure-pim-only' (ARM): Run now QUEUES it.
$script:PimJobTypes += 'database-job-check'
$script:PimTickOnlyJobTypes += 'database-job-check'
# §95.2 (2026-10-04): 'licence-request' asks Invardia for this install's licence and installs the signed file (PIM-LicenceRequest.ps1).
# Inert unless the feature 'licence.autoRequest' is ON (ON by default since the owner's decision 2026-10-05; switchable).
$script:PimJobTypes += 'licence-request'
$script:PimTickOnlyJobTypes += 'licence-request'
# §95.3 (2026-10-04): 'uplink' sends PIM's status telemetry (a heartbeat every hour + one run report per job) to the Invardia-hosted
# uplink through the framework client (PIM-Uplink.ps1). Gated by the feature 'telemetry.uplink' -- ON by default (PIM-FeatureCatalog.ps1).
# PIM 100.75: a failed send / an anonymous licensed install returns warning=$true -> run status 'warning' (amber, never failed).
$script:PimJobTypes += 'uplink'
$script:PimTickOnlyJobTypes += 'uplink'
# §95.4 (2026-10-04): 'install-key' claims this Pro install's Invardia install key with its licence + real tenant
# (PIM-InvardiaUpdate.ps1). Inert unless the feature 'updates.invardia' is ON (it ships OFF).
$script:PimJobTypes += 'install-key'
$script:PimTickOnlyJobTypes += 'install-key'
# UPLINK-ENROL / PIM 99 (2026-10-08): 'enrolled-tenants' -- the MANAGING tenant reports its bundle facts to Invardia, reads the
# managed tenants enrolled with its company's enrollment key and allows their pull subnets on its bundle store
# (engine/msp/PIM-InvardiaEnrollment.ps1). On by default on a managing tenant only (Disable-PimUnconfiguredIntegrationJobs).
$script:PimJobTypes += 'enrolled-tenants'
$script:PimTickOnlyJobTypes += 'enrolled-tenants'
# §97.1 (owner 2026-10-08: "we dont support certificates ... does the engine not have the necessary permissions for this"):
# 'workload-prereqs' -- the engine checks every API-checkable workload prerequisite AS ITSELF and records it in pim.Settings
# 'WorkloadPrereqs' (engine/_shared/PIM-WorkloadPrereqSelfCheck.ps1). Read-only towards the tenant. Tick-only: 'Check again' QUEUES it.
$script:PimJobTypes += 'workload-prereqs'
$script:PimTickOnlyJobTypes += 'workload-prereqs'
# PIM 100.93: 'policy-defaults' is the tenant CROSS-CHECK of the shipped Microsoft-default table (templates/policy/
# microsoft-defaults.json -- what "Microsoft default" means, the same in every tenant). It reads this tenant's untouched
# policies per policy type and records what they say + matchesShipped in pim.Settings 'MicrosoftPolicyDefaults'; a mismatch
# is reported and never changes what is written
# (engine/_shared/PIM-PolicyChoices.ps1). Read-only towards the tenant. Tick-only: Run now QUEUES it.
$script:PimJobTypes += 'policy-defaults'
$script:PimTickOnlyJobTypes += 'policy-defaults'
# PIM-CUSTOM-EXT-1 (3.1.104, ENTRA-PIM-NEW-2026-12 feature 5): 'custom-extensions' reads Microsoft's PIM custom extensions and which
# Entra role / PIM for Groups policies use them, into pim.Settings 'PimCustomExtensions' (engine/_shared/PIM-CustomExtensions.ps1).
# Read-only towards the tenant; a missing right is said, never a failed run. Tick-only: Run now QUEUES it.
$script:PimJobTypes += 'custom-extensions'
$script:PimTickOnlyJobTypes += 'custom-extensions'
# AUDIT-1.3 (2026-10-05): 'audit-retention' deletes audit rows older than AuditRetentionMonths (min 13; unset = keep every
# row, which is the default) through the append-only trigger's one door, and records audit.retention (PIM-AuditRetention.ps1).
$script:PimJobTypes += 'audit-retention'
$script:PimTickOnlyJobTypes += 'audit-retention'
# CONFIG-1.3 / PIM §96.3 (2026-10-06): 'config-backup' takes the daily configuration backup into pim.ConfigBackups (or records
# "no change") and prunes past ConfigBackupRetentionDays (default 90; pinned kept) -- PIM-ConfigBackup.ps1. SQL only.
$script:PimJobTypes += 'config-backup'
$script:PimTickOnlyJobTypes += 'config-backup'
# s98.3 (owner-approved 2026-10-29): 'demo-baseline-restore' puts the live demo environment back to the configuration backup
# pinned + labelled 'demo-baseline', once a day at 02:00 UTC (PIM-DemoBaselineRestore.ps1). INERT unless pim.Settings
# DemoMode is on AND the demo-environment proof holds; rows through the restore commit (journal Source 'restore', the
# mass-change check in force), settings through the settings restore (never DemoMode / DemoGuestGroup / ManagerAccess /
# EnvironmentName / the deny list).
$script:PimJobTypes += 'demo-baseline-restore'
$script:PimTickOnlyJobTypes += 'demo-baseline-restore'
# 2026-10-05: 'licence-check' -- this managing / managed tenant's Pro licence no longer covers MSP (refused) or is in grace.
# PIM 100.72 (4): telemetry, not a guard -- the run is a WARNING (Jobs page + run telemetry). A single tenant is not checked.
$script:PimJobTypes += 'licence-check'
$script:PimTickOnlyJobTypes += 'licence-check'
# PIM 100.151 (owner 2026-10-14: "i have not asked for a data health model for pim ... i dont see the relevance"): the
# 'data-quality' job and its mail are REMOVED. A schedule an install stored with it drops it (Get-PimRetiredJobNames).
# REQ-AR-2 (operator 2026-09-26): 'access-review-cycle' starts the per-DEPARTMENT access review campaigns the review rules
# make due (PIM-AccessReviewCycle.ps1). Checks every 6 h; the cadence per department is the rule's cadenceDays.
$script:PimJobTypes += 'access-review-cycle'
$script:PimTickOnlyJobTypes += 'access-review-cycle'
# §82 (operator 2026-10-02, Pro): 'rfa-sync' takes in RFA requests from the RFA store, enables / ends the windows and
# publishes the eligibility list (engine/rfa/PIM-RfaSync.ps1); 'company-review' runs the consultant lifecycle's company
# reviews (engine/consultant-lifecycle/PIM-CompanyReviewJob.ps1). Both are inert until configured (store / companies).
$script:PimJobTypes += 'rfa-sync'
$script:PimTickOnlyJobTypes += 'rfa-sync'
$script:PimJobTypes += 'company-review'
$script:PimTickOnlyJobTypes += 'company-review'
# §79.7 (operator 2026-09-25): 'owner-review' mails each department's owners their people to Keep / Extend / Remove (PIM-OwnerPortal.ps1).
$script:PimJobTypes += 'owner-review'
$script:PimTickOnlyJobTypes += 'owner-review'# §83 (operator 2026-10-01: "i need to have a monthly report, where i can see the auto-extend upcoming"; "owners approve,
# silence means extend"): 'autoextend-report' mails each department's owners the permissions that will be auto-extended in
# the coming month (Deny on the owner page lets one end), and the administrators the whole list (Alerting 'expiring-access').
$script:PimJobTypes += 'autoextend-report'
$script:PimTickOnlyJobTypes += 'autoextend-report'
# MGMT-REPORT (owner 2026-10-29, Pro): 'mgmt-report' builds the monthly management report (PowerPoint) for the last full month
# once, stores it (pim.TenantCache 'mgmt-report') and mails it to its recipients (engine/_shared/PIM-MgmtReport.ps1). INERT until
# pim.Settings 'ManagementReport' monthly.enabled is on (owner: default OFF, a setting turns it on). Pro 'reports.management'.
$script:PimJobTypes += 'mgmt-report'
$script:PimTickOnlyJobTypes += 'mgmt-report'
# §80.2 PIMHYBRIDWRK (operator 2026-09-29): the PIM-for-AD replacement -- 'hybrid-ad-groups' mirrors the AD-marked PIM
# groups to AD, 'hybrid-ad-sync' puts their ACTIVE PIM members into the AD groups (PIM-HybridAdGroups.ps1). Like
# 'hybrid-ad-apply' they only act on a hybrid worker; everywhere else they report that one is required.
$script:PimJobTypes += 'hybrid-ad-groups'
$script:PimJobTypes += 'hybrid-ad-sync'
$script:PimJobTypes += 'hybrid-ad-servers'   # §80.2 server onboarding (local Administrators, add only)
# 2026-10-04 lanes (operator: critical groups must reach AD within 20-30 s even with 10,000 servers): the per-server groups
# sync in their own continuous loop, and AD accounts + AD groups run the moment their definitions change.
$script:PimJobTypes += 'hybrid-ad-sync-servers'
$script:PimJobTypes += 'hybrid-ad-changes'
$script:PimHybridWorkerJobTypes = @('hybrid-ad-apply', 'hybrid-ad-groups', 'hybrid-ad-sync', 'hybrid-ad-sync-servers', 'hybrid-ad-changes', 'hybrid-ad-servers')
function Get-PimHybridWorkerJobTypes { @($script:PimHybridWorkerJobTypes) }
# PIM 100.139: the text a hybrid job shows while the feature is off (Jobs page, run record, Settings > Hybrid AD).
$script:PimHybridAdOffText = 'switched off under Features'
function Test-PimHybridAdFeatureOff {
    <#
      PIM 100.139 (owner 2026-10-13: "hybrid worker should be a feature to turn on (off by default)"). $true when the feature
      'hybrid.ad' (On-premises Active Directory) is switched OFF -- and, with -Type, only for a hybrid worker job type (any
      other type: $false). The KILL SWITCH only (Test-PimFeatureEnabled): the Pro licence keeps its own, unchanged gate.
      A process without the feature catalog loaded answers $false (the behaviour before 100.139); a gate read that THROWS
      answers $true -- "cannot tell" never starts a writer in on-premises AD.
    #>
    param([string]$Type = '')
    if ("$Type".Trim() -and "$Type".Trim().ToLowerInvariant() -notin $script:PimHybridWorkerJobTypes) { return $false }
    if (-not (Get-Command Test-PimFeatureEnabled -ErrorAction SilentlyContinue)) { return $false }
    try { return (-not [bool](Test-PimFeatureEnabled -Key 'hybrid.ad')) } catch { return $true }
}
# §80.2: a SCHEDULER INSTANCE. The hybrid worker runs its own scheduler next to the container tick against the SAME store.
# Sharing the one lease, the one SchedulerState and the one JobScope record, it would (a) fight the tick for the lease,
# (b) advance every job it does not run (out-of-scope still stamps next-run) and (c) overwrite the scope the Manager
# shows. $env:PIM_SCHED_INSTANCE (Start-PimScheduler -Instance) gives it '<name>.<instance>' copies of those three.
# Unset = the one shared scheduler, exactly as before.
function Get-PimSchedulerInstance {
    $i = "$env:PIM_SCHED_INSTANCE".Trim().ToLowerInvariant()
    if (-not $i) { return '' }
    if ($i -notmatch '^[a-z0-9][a-z0-9-]{0,31}$') { throw "PIM_SCHED_INSTANCE '$i' is not a valid instance name (a-z, 0-9, '-', max 32) -- refusing to fall back to the shared scheduler state" }
    return $i
}
function Get-PimSchedulerSettingName {
    param([Parameter(Mandatory)][string]$Base)
    $i = Get-PimSchedulerInstance
    if ($i) { return "$Base.$i" } else { return $Base }
}
function Get-PimHybridWorkerHostsSettleMinutes { <# PURE. LITERAL. A hosts map younger than this may miss a worker host that has not reported yet (a worker reports every 5 minutes by default). #> return 60 }
function Get-PimHybridWorkerHostsSince {
    <# PURE. HYBRID-WORKER-NOT-MANAGED-1: since when the heartbeat's hosts map has stood without a break: the stored 'hostsSince'
       while the stored heartbeat still carries its map; else (no heartbeat, a broken one, or one a worker older than 3.1.93 wrote
       without the map) NOW -- the wait starts again. ISO UTC text. #>
    param([AllowNull()][object]$Old, [datetime]$NowUtc = [datetime]::UtcNow)
    $now = $NowUtc.ToUniversalTime().ToString('o')
    try {
        if ($null -eq $Old -or -not $Old.PSObject.Properties['hosts'] -or $null -eq $Old.hosts -or -not @($Old.hosts.PSObject.Properties).Count -or -not $Old.PSObject.Properties['hostsSince']) { return $now }
        $v = $Old.hostsSince
        $at = if ($v -is [datetime]) { $v.ToUniversalTime() } else { [datetimeoffset]::Parse("$v", [Globalization.CultureInfo]::InvariantCulture).UtcDateTime }
        if ($at -gt $NowUtc.ToUniversalTime()) { return $now }
        return $at.ToString('o')
    } catch { return $now }
}
function Get-PimHybridWorkerHostsMerged {
    <#
      PURE. HYBRID-WORKER-NOT-MANAGED-1 (3.1.93): the heartbeat's 'hosts' map (host name -> last seen UTC) after this write: the
      stored map (and the stored 'host' of a heartbeat written before the map existed), this -HostName stamped now, entries
      older than 30 days dropped, at most the 20 newest kept. Never throws.
    #>
    param([AllowNull()][object]$Old, [string]$HostName = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $m = @{}
    try {
        if ($Old -and $Old.PSObject.Properties['hosts'] -and $Old.hosts) {
            foreach ($p in @($Old.hosts.PSObject.Properties)) { $m["$($p.Name)"] = $(if ($p.Value -is [datetime]) { $p.Value.ToUniversalTime().ToString('o') } else { "$($p.Value)" }) }
        }
        if ($Old -and $Old.PSObject.Properties['host'] -and "$($Old.host)".Trim() -and -not $m.ContainsKey("$($Old.host)".Trim())) {
            $u = if ($Old.PSObject.Properties['updatedUtc']) { $Old.updatedUtc } else { '' }
            $m["$($Old.host)".Trim()] = $(if ($u -is [datetime]) { $u.ToUniversalTime().ToString('o') } else { "$u" })
        }
    } catch { }
    if ("$HostName".Trim()) { $m["$HostName".Trim()] = $NowUtc.ToUniversalTime().ToString('o') }
    $cut = $NowUtc.ToUniversalTime().AddDays(-30)
    $rows = @(foreach ($k in @($m.Keys)) {
        $at = $null; try { if ("$($m[$k])".Trim()) { $at = ([datetime]::Parse("$($m[$k])", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)) } } catch { $at = $null }
        if ($null -eq $at -or $at -lt $cut) { continue }
        [pscustomobject]@{ name = $k; at = $at; text = $at.ToString('o') }
    })
    $out = [ordered]@{}
    foreach ($r in @($rows | Sort-Object at -Descending | Select-Object -First 20 | Sort-Object name)) { $out[$r.name] = $r.text }
    return $out
}
function Get-PimHybridWorkerMetadataBlockMerged {
    <#
      PURE. HEARTBEAT-WORKER-METADATA-BLOCK-1: the 'metadataBlock' map host -> { state; reason; atUtc } of the worker heartbeat.
      The OLD map's entries are kept for hosts still in -Hosts (the merged worker host map, 30 days); THIS host's entry is
      replaced by -Record (bin\metadata-block.json as read) when that carries a state; else its old entry stays. Times are
      re-saved as ISO text (pwsh 7 reads them back as [datetime]). At most 20 hosts.
    #>
    param([AllowNull()][object]$Old, [string]$HostName = '', [AllowNull()][object]$Record = $null, [AllowNull()][System.Collections.IDictionary]$Hosts = $null)
    $iso = { param($v) if ($v -is [datetime]) { $v.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { "$v" } }
    $m = [ordered]@{}
    try {
        if ($Old -and $Old.PSObject.Properties['metadataBlock'] -and $Old.metadataBlock) {
            foreach ($p in @($Old.metadataBlock.PSObject.Properties)) {
                if ($null -ne $Hosts -and -not $Hosts.Contains("$($p.Name)")) { continue }
                $v = $p.Value; if ($null -eq $v) { continue }
                $m["$($p.Name)"] = [ordered]@{ state = "$($v.state)"; reason = "$($v.reason)"; atUtc = (& $iso $v.atUtc) }
            }
        }
    } catch { }
    $h = "$HostName".Trim()
    if ($h -and $null -ne $Record) {
        $st = ''; try { $st = "$($Record.state)".Trim() } catch { $st = '' }
        if ($st) { $m[$h] = [ordered]@{ state = $st; reason = "$($Record.reason)"; atUtc = (& $iso $Record.atUtc) } }
    }
    $out = [ordered]@{}
    foreach ($k in @($m.Keys | Sort-Object | Select-Object -First 20)) { $out[$k] = $m[$k] }
    return $out
}
function Get-PimHybridWorkerWayOutMerged {
    <#
      PURE. NO-GATEWAY-1: the 'wayOut' map host -> what that worker wrote down at its last test (bin\way-out.json, after every
      update). Like metadataBlock: the entries of hosts still in -Hosts stay, THIS host's is replaced by -Record when it has a state.
    #>
    param([AllowNull()][object]$Old, [string]$HostName = '', [AllowNull()][object]$Record = $null, [AllowNull()][System.Collections.IDictionary]$Hosts = $null)
    $one = { param($r) $o = [ordered]@{}; foreach ($k in 'state', 'kind', 'how', 'by', 'setUtc', 'sql', 'text', 'atUtc', 'lastOkUtc') { $v = $r.$k; $o[$k] = $(if ($v -is [datetime]) { $v.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { "$v" }) }; $o }
    $m = [ordered]@{}
    if ($Old -and $Old.PSObject.Properties['wayOut'] -and $Old.wayOut) {
        foreach ($p in @($Old.wayOut.PSObject.Properties)) { if ($null -ne $p.Value -and ($null -eq $Hosts -or $Hosts.Contains("$($p.Name)"))) { $m["$($p.Name)"] = & $one $p.Value } }
    }
    $h = "$HostName".Trim()
    if ($h -and $null -ne $Record -and "$($Record.state)".Trim()) { $m[$h] = & $one $Record }
    $out = [ordered]@{}; foreach ($k in @($m.Keys | Sort-Object | Select-Object -First 20)) { $out[$k] = $m[$k] }
    return $out
}
function Get-PimHybridWorkerWayOut {
    <# NO-GATEWAY-1: for Settings > Hybrid Active Directory, one entry per worker: which way out, who chose it and when, and the last test. An empty list when no worker has written one. #>
    param([object]$Heartbeat = $null)
    $hb = $Heartbeat
    if ($null -eq $hb -and (Get-Command Get-PimSetting -ErrorAction SilentlyContinue)) { try { $raw = Get-PimSetting -Name 'HybridWorkerHeartbeat'; $hb = if ($raw -is [string]) { $raw | ConvertFrom-Json } else { $raw } } catch { $hb = $null } }
    $m = Get-PimHybridWorkerWayOutMerged -Old $hb
    foreach ($h in $m.Keys) { $e = [ordered]@{ host = $h }; foreach ($k in $m[$h].Keys) { $e[$k] = $m[$h][$k] }; $e }
}
function Save-PimHybridWorkerHeartbeat {
    # Written by the 'hybrid' instance every tick: tells the main tick that the hybrid jobs have an owner.
    # PER JOB ('seen': type -> last seen UTC): the worker runs TWO processes -- the 5-minute scheduler (hybrid-ad-apply,
    # hybrid-ad-groups) and the continuous hybrid-ad-sync loop -- and a single 'jobs' list would let each one erase the
    # other's claim. Each writer refreshes only its own types (read-merge-write; a lost race heals on the next write).
    # -PlanOnly: the writer runs with -WhatIf (the worker's plan-only mode) -- shown in the Manager next to the job.
    param([string[]]$Scope, [datetime]$NowUtc = [datetime]::UtcNow, [switch]$PlanOnly)
    # 2.4.467: 'hybrid*' -- server onboarding runs as its OWN gMSA (tier split, operator 2026-09-30) in its own scheduler
    # instance 'hybridsrv', and it claims its job exactly like the 'hybrid' instance does.
    if ((Get-PimSchedulerInstance) -notlike 'hybrid*' -or -not (Get-Command Set-PimSetting -ErrorAction SilentlyContinue)) { return }
    try {
        $seen = [ordered]@{}; $plan = [ordered]@{}; $old = $null
        if (Get-Command Get-PimSetting -ErrorAction SilentlyContinue) {
            try { $raw = Get-PimSetting -Name 'HybridWorkerHeartbeat' }
            catch { Write-Warning "[scheduler] hybrid worker heartbeat not written this tick: the stored one could not be read ($((("$($_.Exception.Message)") -split "`n")[0])) -- writing it now would lose the other worker hosts"; return }
            try {
                $old = if ($raw -is [string]) { $raw | ConvertFrom-Json } else { $raw }
                if ($old -and $old.PSObject.Properties['seen'] -and $old.seen) { foreach ($p in $old.seen.PSObject.Properties) { $seen[$p.Name] = $(if ($p.Value -is [datetime]) { $p.Value.ToUniversalTime().ToString('o') } else { "$($p.Value)" }) } }   # pwsh 7 reads an ISO stamp back as [datetime]; "$()" would re-save it as '10/01/2026 14:38:52' (seen live 2026-10-02)
                if ($old -and $old.PSObject.Properties['planOnly'] -and $old.planOnly) { foreach ($p in $old.planOnly.PSObject.Properties) { $plan[$p.Name] = [bool]$p.Value } }
            } catch { }
        }
        foreach ($t in @($Scope)) { if ("$t".Trim()) { $k = "$t".Trim().ToLowerInvariant(); $seen[$k] = $NowUtc.ToUniversalTime().ToString('o'); $plan[$k] = [bool]$PlanOnly } }
        # HYBRID-WORKER-NOT-MANAGED-1 (3.1.93): every host that runs a worker lane (a worker host is Tier 0; the server
        # onboarding job leaves each one out) -- merged, not replaced: the 'hybrid' and 'hybridsrv' lanes may run on two hosts
        $hosts = Get-PimHybridWorkerHostsMerged -Old $old -HostName "$env:COMPUTERNAME" -NowUtc $NowUtc
        $payload = [ordered]@{ owner = (Resolve-PimSchedulerOwner); host = "$env:COMPUTERNAME"; hosts = $hosts; hostsSince = (Get-PimHybridWorkerHostsSince -Old $old -NowUtc $NowUtc); seen = $seen; planOnly = $plan; updatedUtc = $NowUtc.ToUniversalTime().ToString('o') }
        # HW-SELFTEST (framework rule 2026-11-08): the last self-update result of this worker (ok / rolled-back / failed, the
        # version running, the failed version), written by the SYSTEM update task to bin\update-result.json
        $upr = "$env:PIM_HybridWorkerUpdateResultPath".Trim()
        if ($upr -and (Test-Path -LiteralPath $upr)) { try { $u = Get-Content -LiteralPath $upr -Raw | ConvertFrom-Json; $payload['update'] = [ordered]@{ state = "$($u.state)"; version = "$($u.version)"; failedVersion = "$($u.failedVersion)"; detail = "$($u.detail)"; utc = $(if ($u.utc -is [datetime]) { $u.utc.ToUniversalTime().ToString('o') } else { "$($u.utc)" }) } } catch { } }
        # HEARTBEAT-WORKER-METADATA-BLOCK-1: the worker's own read-back of the VM-token block (bin\metadata-block.json, written by
        # Install-PimHybridWorker's Invoke-PimImdsRuleStep as SYSTEM) per worker host -- merged like 'hosts'; a host that never
        # wrote one has no entry (the uplink then leaves it out). An unreadable file keeps the host's last entry.
        try {
            $mbp = "$env:PIM_HybridWorkerMetadataBlockPath".Trim()
            if (-not $mbp -and $upr) { $mbp = Join-Path (Split-Path -Parent $upr) 'metadata-block.json' }
            $mbFile = $null
            if ($mbp -and (Test-Path -LiteralPath $mbp)) { try { $mbFile = Get-Content -LiteralPath $mbp -Raw | ConvertFrom-Json } catch { $mbFile = $null } }
            $mb = Get-PimHybridWorkerMetadataBlockMerged -Old $old -HostName "$env:COMPUTERNAME" -Record $mbFile -Hosts $hosts
            if ($mb.Count) { $payload['metadataBlock'] = $mb }
        } catch { }
        # NO-GATEWAY-1: the worker's last test of its way out (bin\way-out.json, beside update-result.json), merged per host
        try {
            $woFile = $null; $wop = if ($upr) { Join-Path (Split-Path -Parent $upr) 'way-out.json' } else { '' }
            if ($wop -and (Test-Path -LiteralPath $wop)) { try { $woFile = Get-Content -LiteralPath $wop -Raw | ConvertFrom-Json } catch { $woFile = $null } }
            $wo = Get-PimHybridWorkerWayOutMerged -Old $old -HostName "$env:COMPUTERNAME" -Record $woFile -Hosts $hosts
            if ($wo.Count) { $payload['wayOut'] = $wo }
        } catch { }
        # WORKER-OWN-LIST-1: what the database refused this worker, and whether it could use the list of emergency accounts
        if (Get-Command Get-PimWorkerStoreReport -ErrorAction SilentlyContinue) {
            $payload['store'] = Get-PimWorkerStoreReport -Old $(if ($old) { $old.store } else { $null }) -Instance (Get-PimSchedulerInstance) -Way $(if ($global:PIM_WorkerStoreWay) { $global:PIM_WorkerStoreWay.way } else { 'old' }) -Notes $global:PIM_WorkerStoreNotes -Emergency $global:PIM_WorkerEmergencyState -NowUtc $NowUtc
        }
        Set-PimSetting -Name 'HybridWorkerHeartbeat' -Value ($payload | ConvertTo-Json -Depth 7 -Compress)
        $global:PIM_WorkerStoreToSay = $false
    } catch { Write-Warning "[scheduler] hybrid worker heartbeat did not persist: $($_.Exception.Message)" }
}
function Get-PimHybridWorkerDelegation {
    <#
      On the MAIN scheduler (no instance): a hybrid job type is handed to the hybrid worker when its heartbeat is fresh
      (-FreshMinutes, default 180) and names the type. Returns the detail text, or $null (run it here -- which reports
      "hybrid worker required"). The hybrid instance itself never delegates.
    #>
    param([Parameter(Mandatory)][string]$Type, [datetime]$NowUtc = [datetime]::UtcNow, [int]$FreshMinutes = 180, [object]$Heartbeat = $null)
    $t = "$Type".Trim().ToLowerInvariant()
    if ($t -notin $script:PimHybridWorkerJobTypes -or (Get-PimSchedulerInstance)) { return $null }
    $hb = $Heartbeat
    if ($null -eq $hb) {
        if (-not (Get-Command Get-PimSetting -ErrorAction SilentlyContinue)) { return $null }
        try { $raw = Get-PimSetting -Name 'HybridWorkerHeartbeat'; if ($raw -is [string]) { $hb = $raw | ConvertFrom-Json } else { $hb = $raw } } catch { return $null }
    }
    if (-not $hb) { return $null }
    if ($hb.PSObject.Properties['seen'] -and $hb.seen) {
        # per-job heartbeat: THIS type's own last-seen decides
        $p = $hb.seen.PSObject.Properties | Where-Object { $_.Name -ieq $t } | Select-Object -First 1
        if (-not $p) { return $null }
        $at = Get-PimUtcStamp "$($p.Value)"
        if ($null -eq $at -or ($NowUtc.ToUniversalTime() - $at).TotalMinutes -gt $FreshMinutes) { return $null }
        return ("runs on the hybrid worker {0} (last seen {1:yyyy-MM-dd HH:mm} UTC)" -f $(if ("$($hb.host)".Trim()) { $hb.host } else { $hb.owner }), $at)
    }
    if (-not "$($hb.updatedUtc)".Trim()) { return $null }
    $at = Get-PimUtcStamp $hb.updatedUtc
    if ($null -eq $at -or ($NowUtc.ToUniversalTime() - $at).TotalMinutes -gt $FreshMinutes) { return $null }
    $jobs = @(@($hb.jobs) | ForEach-Object { "$_".Trim().ToLowerInvariant() })
    if ($jobs.Count -and $t -notin $jobs) { return $null }
    return ("runs on the hybrid worker {0} (last seen {1:yyyy-MM-dd HH:mm} UTC)" -f $(if ("$($hb.host)".Trim()) { $hb.host } else { $hb.owner }), $at)
}
function Get-PimHybridWorkerJobStatus {
    <#
      §80.2 -- for the Manager's Jobs view: the hybrid worker as seen by ONE hybrid job type. Returns $null for a non-hybrid
      type, else @{ host; lastSeenUtc; minutesAgo; fresh; planOnly; state } -- state = 'live' | 'plan-only' | 'not seen'
      (fresh = seen within -FreshMinutes: 10 for the continuous hybrid-ad-sync, 90 for the hourly jobs).
    #>
    param([Parameter(Mandatory)][string]$Type, [datetime]$NowUtc = [datetime]::UtcNow, [object]$Heartbeat = $null)
    $t = "$Type".Trim().ToLowerInvariant()
    if ($t -notin $script:PimHybridWorkerJobTypes) { return $null }
    $hb = $Heartbeat
    if ($null -eq $hb -and (Get-Command Get-PimSetting -ErrorAction SilentlyContinue)) {
        try { $raw = Get-PimSetting -Name 'HybridWorkerHeartbeat'; $hb = if ($raw -is [string]) { $raw | ConvertFrom-Json } else { $raw } } catch { $hb = $null }
    }
    $fresh = if ($t -in 'hybrid-ad-sync', 'hybrid-ad-sync-servers', 'hybrid-ad-changes') { 10 } else { 90 }   # the continuous lanes beat every 5 min
    $out = [ordered]@{ host = ''; lastSeenUtc = ''; minutesAgo = $null; fresh = $false; planOnly = $false; state = 'not seen' }
    if (-not $hb -or -not $hb.PSObject.Properties['seen'] -or -not $hb.seen) { return [pscustomobject]$out }
    $p = $hb.seen.PSObject.Properties | Where-Object { $_.Name -ieq $t } | Select-Object -First 1
    if (-not $p) { return [pscustomobject]$out }
    $at = Get-PimUtcStamp "$($p.Value)"
    if ($null -eq $at) { return [pscustomobject]$out }
    $out.host = "$(if ("$($hb.host)".Trim()) { $hb.host } else { $hb.owner })"
    $out.lastSeenUtc = $at.ToString('o')
    $out.minutesAgo = [int][math]::Floor(($NowUtc.ToUniversalTime() - $at).TotalMinutes)
    $out.fresh = ($out.minutesAgo -le $fresh)
    if ($hb.PSObject.Properties['planOnly'] -and $hb.planOnly) { $q = $hb.planOnly.PSObject.Properties | Where-Object { $_.Name -ieq $t } | Select-Object -First 1; if ($q) { $out.planOnly = [bool]$q.Value } }
    $out.state = if (-not $out.fresh) { 'not seen' } elseif ($out.planOnly) { 'plan-only' } else { 'live' }
    return [pscustomobject]$out
}
function Get-PimTickOnlyJobTypes { @($script:PimTickOnlyJobTypes) }
$script:PimJobHandlers = @{}      # type -> scriptblock(job, nowUtc, whatIf)
$script:PimSchedState  = $null    # in-memory fallback for state

# ---- schedule (config-driven, overridable) --------------------------------
function Get-PimDefaultJobSchedule {
    # PHASE-SPLIT delta: each domain (entra / groups / azure / workloads) is its own
    # job with its own cadence, so a change in one domain is detected + committed fast
    # without waiting for a whole-tenant pass, and domains run independently (and can be
    # parallelized). The 'scope' maps onto the engine's existing -Scope. A daily
    # engine-full does the whole-tenant reconcile. Split finer (per-tenant in MSP, or
    # per-workload) by overriding 'JobSchedule' in config -- nothing here is hardcoded.
    # 'scope' = the engine's existing -Scope token, so each phase is just
    # `PIM-Engine -Scope <scope> -Mode Delta`. Phases map to what the engine does today:
    # admin accounts, group deployment, group assignments, PIM enablement/delegation
    # (Entra roles / Azure resources / AUs), and PIM policies -- each with its own
    # cadence so a change commits fast without a whole-tenant pass. Override 'JobSchedule'
    # in config to split finer (per workload, per customer tenant in MSP) or coarser.
    @(
        # 🔴 BUG-185 (§33.28): the break-glass (emergency) override. FIRST, and due on EVERY tick (interval 1), so an
        # activation is applied on the very next run -- the Manager kicks the tick on activate -- and an expired override
        # has its linked approval policy restored before anything else runs. Invoke-PimEmergencyOverrideStep
        # (PIM-EngineProviders.ps1); with no override it reports "no emergency override is active" and writes nothing.
        [pscustomobject]@{ name='emergency-override'; type='emergency-override'; intervalMinutes=1;  enabled=$true  }
        [pscustomobject]@{ name='queue-apply';        type='queue-apply';  intervalMinutes=5;    enabled=$true  }
        # BUG-137: 'AdminAccounts' = Admins + AdminMembers. AdminMembers (which admins hold which
        # PIM group) was reached by NOTHING but the daily full-reconcile, so an admin assignment
        # saved in the Manager could sit unapplied for up to 24h -- the same "I saved it and
        # nothing happened" symptom as the delegation bug, with a ceiling instead of forever.
        [pscustomobject]@{ name='delta-admins';       type='engine-delta'; scope='AdminAccounts';           intervalMinutes=5 ;   enabled=$true  }
        # AdminTap is its OWN provider (order 35), NOT part of the Admins scope -- so without a job
        # here nothing ever ran it except the daily `full-reconcile` (scope All). Measured in a test tenant:
        # four accounts created at 18:22 with CreateTAP=TRUE all had TAP=none, and would have kept
        # it until 06:05 the next morning. No error anywhere -- the TAP, and therefore the
        # tap-delivery mail, just silently did not happen for ~12 hours. Paired with delta-admins'
        # cadence so a newly-created admin gets its TAP on the next pass, not the next day.
        [pscustomobject]@{ name='delta-admin-tap';    type='engine-delta'; scope='AdminTap';                intervalMinutes=10;   enabled=$true  }
        # 🔴 BUG-134 -- THESE TWO CARRIED v1 CSV-ENGINE SCOPE NAMES THE REST ENGINE NEVER REGISTERED.
        # 'GroupsAssignment' and 'GroupsCreateModifyPolicy' resolved to NO PROVIDER, so both jobs
        # were permanent no-ops that reported SUCCESS on every tick. delta-groups-assign is the job
        # that nests a PIM-ROLE group into its permission groups -- i.e. EVERY DELEGATION authored
        # in the Manager was committed to pim.Rows, shown correctly on the Access map, and never
        # applied to Entra until the daily full-reconcile (scope All) happened to sweep it up.
        # Measured on the internal environment 2026-09-12; see Get-PimEngineScopeAliasMap.
        # 🪤 Correcting this default alone repairs only deployments that have never persisted a
        # JobSchedule. Every environment whose cadences were touched in the GUI keeps its own copy
        # of the broken names -- which is why the real repair is the resolve-time alias map, and
        # this change is just making the shipped default honest.
        # 'GroupsAssignment' was a pure misnomer -> the provider is 'GroupMembers', named here now.
        # 'GroupsCreateModifyPolicy' / 'Workloads' stay: they are genuine SCOPE GROUPS (one job,
        # several providers -- group+owners+AU-membership; Defender+Intune+app-role) and the alias
        # map is what expands them. Both are asserted by the release gate, so neither can rot.
        [pscustomobject]@{ name='delta-groups-assign';type='engine-delta'; scope='GroupMembers';            intervalMinutes=5 ;   enabled=$true  }
        [pscustomobject]@{ name='delta-groups-deploy';type='engine-delta'; scope='GroupsCreateModifyPolicy';intervalMinutes=10;   enabled=$true  }
        # BUG-137: both widened to scope GROUPS so the providers that only the daily reconcile
        # reached now run on the job that already covers their domain -- 'PimPolicies' adds
        # EntraRolePolicies (policy on an Entra role), 'EntraRoleAssignments' adds RolesAUs
        # (role scoped to an AU) and EntraRolesDirect (v1-style direct assignment).
        [pscustomobject]@{ name='delta-policies';     type='engine-delta'; scope='PimPolicies';             intervalMinutes=30;   enabled=$true  }
        [pscustomobject]@{ name='delta-pim-entra';    type='engine-delta'; scope='EntraRoleAssignments';    intervalMinutes=10;   enabled=$true  }
        [pscustomobject]@{ name='delta-pim-azure';    type='engine-delta'; scope='AzRes';                   intervalMinutes=15;   enabled=$true  }
        # Azure resource role POLICIES (ARM roleManagementPolicies), verified against the current policy
        # template and PATCHed where they differ. Operator, 2026-09-12: "azure policies must be on like
        # entra and pim for groups". So it copies delta-policies above: same type, same 30-minute cadence,
        # enabled, no feature gate (GroupsPolicies/EntraRolePolicies carry no `feature` key). It is its own
        # row because the 'PimPolicies' scope group lives in PIM-EngineCore.ps1.
        [pscustomobject]@{ name='delta-pim-azure-policies'; type='engine-delta'; scope='AzResPolicies';       intervalMinutes=30;   enabled=$true  }
        [pscustomobject]@{ name='delta-pim-au';       type='engine-delta'; scope='AdministrativeUnits';     intervalMinutes=15;   enabled=$true  }
        # 'Workloads' = DefenderXdrRoles + IntuneRoles + EntraAppRole + WorkloadConnectors (the v1 dispatcher
        # over PIM-Assignments-Workloads). Gated by connectors.workload, which is on whenever those rows exist.
        [pscustomobject]@{ name='delta-workloads';    type='engine-delta'; scope='Workloads';               intervalMinutes=30;   enabled=$true  }
        [pscustomobject]@{ name='escalations';        type='escalations';     intervalMinutes=60;   enabled=$true  }
        [pscustomobject]@{ name='discovery-entra';    type='discovery'; scope='Entra';   intervalMinutes=1440; enabled=$true  }
        [pscustomobject]@{ name='discovery-azure';    type='discovery'; scope='Azure';   intervalMinutes=1440; enabled=$true  }
        [pscustomobject]@{ name='discovery-powerbi';  type='discovery'; scope='PowerBI'; intervalMinutes=1440; enabled=$true  }
        # REQ-U wave 2 (design point 6): the WORKLOAD role catalogs. Each reads the live role definitions (Defender XDR: Graph
        # beta, every role with its full action strings; Intune: v1.0, built-in + custom), stores pim.TenantCache kind
        # 'workload-roles:<service>' (the Coverage page reads it), and reports roles / Defender action namespaces no pack
        # knows. A catalog that could NOT be read FAILS the job. Invoke-PimWorkloadRoleDiscoveryJob (PIM-WorkloadRoles.ps1).
        [pscustomobject]@{ name='discovery-defender'; type='discovery'; scope='Defender'; service='defender'; intervalMinutes=1440; enabled=$true  }
        [pscustomobject]@{ name='discovery-intune';   type='discovery'; scope='Intune';   service='intune';   intervalMinutes=1440; enabled=$true  }
        [pscustomobject]@{ name='reminders';          type='reminders';       intervalMinutes=720;  enabled=$true  }
        # §13 / #8 (2026-09-12): REPORT ONLY -- which admin rows wait for their ProvisionDate and which
        # TAPs wait for their lead window, read from SQL. Creation itself is delta-admins (Admins
        # holds a row back until due) and delta-admin-tap; this job used to read a global nothing set.
        [pscustomobject]@{ name='scheduled-creation'; type='scheduled-creation'; intervalMinutes=30; enabled=$true  }
        # #12 (2026-09-12, v1 parity): OFFBOARDING on its own cadence, without a global -Prune. The
        # provider is per admin and gated inside (automatic offboarding opt-in, removal budget, the
        # account-disable circuit breaker, break-glass), so the job itself is safe to leave enabled:
        # in a protected tenant with the opt-in unset it processes nothing and says so.
        [pscustomobject]@{ name='admin-offboarding';  type='engine-delta'; scope='AdminOffboarding';        intervalMinutes=30;   enabled=$true  }
        # #12: on-premises AD accounts (TargetPlatform=AD). Applies only on a HYBRID WORKER -- a host
        # with the ActiveDirectory module and an AD credential (v1's condition); everywhere else it
        # reports that a hybrid worker is required, instead of planning in silence.
        [pscustomobject]@{ name='hybrid-ad-apply';    type='hybrid-ad-apply';  intervalMinutes=60; enabled=$true  }
        # §80.2 PIM-for-AD replacement: the group mirror hourly (v1 ran it with the baseline). The membership sync does NOT
        # run on this cadence on a hybrid worker: it runs CONTINUOUSLY there (Start-PimScheduler -ContinuousJob, v1's endless
        # PIM-Sync-ID-AD loop -- operator 2026-09-29 "otherwise people loose 5 min"). This entry is only what the MAIN tick
        # reports every 5 minutes: delegated while the loop's heartbeat is fresh, "hybrid worker required" when it is not.
        [pscustomobject]@{ name='hybrid-ad-groups';   type='hybrid-ad-groups'; intervalMinutes=60; enabled=$true  }
        [pscustomobject]@{ name='hybrid-ad-sync';     type='hybrid-ad-sync';   intervalMinutes=5;  enabled=$true  }
        # 2026-10-04 lanes: like hybrid-ad-sync these run CONTINUOUSLY on the hybrid worker; the entries are what the main tick
        # reports (delegated while the lane's heartbeat is fresh).
        [pscustomobject]@{ name='hybrid-ad-sync-servers'; type='hybrid-ad-sync-servers'; intervalMinutes=5; enabled=$true }
        [pscustomobject]@{ name='hybrid-ad-changes';  type='hybrid-ad-changes'; intervalMinutes=5; enabled=$true }
        # §80.2 server onboarding (v1 AD-ManageLocalAdministratorsGroupMembership.ps1): lists AD servers for Discovery and puts
        # each DEFINED per-server group into that server's local Administrators (add only). Hourly: a new server is offered in
        # Discovery within the hour, and a committed group lands on its server at the next run after the mirror created it.
        [pscustomobject]@{ name='hybrid-ad-servers';  type='hybrid-ad-servers'; intervalMinutes=60; enabled=$true  }
        # 🔴 OFF BY DEFAULT (operator, 2026-09-10: "it must be disabled by default").
        # This job can ONLY ever no-op until ServiceNow intake is ENABLED (setting IntakeEnabled; the drop store is SQL, BUG-211), which
        # is a deliberate integration nobody gets by accident. Shipped enabled, it put a permanent
        # row in every customer's Jobs list for an integration they do not have -- the same
        # complaint that produced BUG-92 ("i see references to failed jobs including servicenow, i
        # dont have any servicenow"). BUG-92 fixed how it was REPORTED (out-of-scope is not a
        # failure); it left the job switched on, so the row never went away.
        # 🔑 A default that can only ever do nothing should be off: a deployment that configures
        # the drop store turns it on, and every other deployment stops carrying it.
        [pscustomobject]@{ name='servicenow-intake';  type='servicenow-intake'; intervalMinutes=10;   enabled=$false }  # poll the store-and-forward drop store (enabled when the IntakeEnabled setting is on)
        [pscustomobject]@{ name='daily-summary';      type='daily-summary';   intervalMinutes=1440; enabled=$true  }
        [pscustomobject]@{ name='tier-report';        type='tier-report';     intervalMinutes=1440; enabled=$true  }
        # Tenant-list cache refresh: pull entra-roles / AUs / PIM-* groups / Azure
        # scopes + RBAC roles into the per-instance cache so role-name validation,
        # the autocomplete pickers, and the role-permission drill-down stay fresh
        # WITHOUT relying on a Manager restart. 12h cadence keeps it inside the
        # 24h freshness window the GUI badge + validator use. The Manager process
        # is read-only on this cache; the SCHEDULER owns the refresh.
        [pscustomobject]@{ name='tenant-cache';       type='tenant-cache';    intervalMinutes=720;  enabled=$true  }
        # §70.1b option 2 (2026-09-13): the Revoke tab / "Review current delegations" / Home expiring-access read.
        # It used to run LIVE on the Manager's single request loop (140-170 s under Graph throttling) and froze
        # every user. It now runs HERE and lands in pim.TenantCache kind 'active-assignments'; the Manager only
        # reads that row, and its Refresh button queues a trigger for this job. Operator: a delay of a few hours
        # is acceptable -> every 120 min, editable on the Jobs page like every other job.
        [pscustomobject]@{ name='active-assignments-snapshot'; type='active-assignments-snapshot'; intervalMinutes=120; enabled=$true }
        # Drift page (operator, 2026-09-14: "why is this option not its own page and automatically run"): the live-vs-desired
        # plan (every scope, Full, Prune, WhatIf -- NO writes) used to run inside GET /api/drift on the Manager's one request
        # loop. It runs HERE and lands in pim.TenantCache kind 'drift'; the Drift page reads it and 'Check now' queues a trigger.
        # §70.22: every 4 h, not hourly -- the plan re-reads the whole tenant and holds the tick lease meanwhile (measured: a full
        # engine pass is 10-25 min on internal). The Drift page's Check now queues a run on demand.
        [pscustomobject]@{ name='drift-snapshot'; type='drift-snapshot'; intervalMinutes=240; enabled=$true }
        # REQ-I + REQ-U (operator 2026-09-19: "see the difference between existing permission groups fx. against entra roles
        # ... show gaps/missing roles"): the Coverage & gaps page. Reads caches + pim.Rows (cheap), so every 12 h -- the same
        # cadence as the tenant-cache job it mostly reads. Check now on the page queues a run on demand.
        [pscustomobject]@{ name='coverage'; type='coverage'; intervalMinutes=720; enabled=$true }
        # §79.1: daily -- do the delegations still point at Azure resources and roles that exist? Reports only (§74); cadence
        # and on/off on the Jobs page (the schedule is SuperAdmin), mail under Alerting > 'target-missing'.
        [pscustomobject]@{ name='target-check'; type='target-check'; intervalMinutes=1440; enabled=$true }
        # AZ-PIM-ONLY-1: daily -- Microsoft's PIM-only mode per defined subscription (read only; the Discovery & gaps panel and
        # the Home warning read what it stores). Every edition.
        [pscustomobject]@{ name='azure-pim-only'; type='azure-pim-only'; intervalMinutes=1440; enabled=$true }
        # DB-JOB-ALERT-1: every 15 minutes -- was the database setup job started or changed outside an update? Reads only.
        [pscustomobject]@{ name='database-job-check'; type='database-job-check'; intervalMinutes=15; enabled=$true }
        # §79.2: daily -- staged changes / queued actions older than a day that nobody committed. On/off + cadence on the Jobs
        # page (SuperAdmin schedule); mail under Alerting > 'pending-uncommitted'.
        [pscustomobject]@{ name='pending-check'; type='pending-check'; intervalMinutes=1440; enabled=$true }
        # CUSTOMER-TRUST-LAYER-1: every 6 h -- the customer CA certificate's expiry warnings (30 / 14 / 7 days, at expiry); inert when not set.
        [pscustomobject]@{ name='trust-check'; type='trust-check'; intervalMinutes=360; enabled=$true }
        # §95.2: every 30 min (Invardia's poll interval); inert until 'licence.autoRequest' is ON. Does nothing while the licence is
        # valid for more than 30 days.
        [pscustomobject]@{ name='licence-request'; type='licence-request'; intervalMinutes=30; enabled=$true }
        # §95.3: hourly; inert until 'telemetry.uplink' is ON. One report per job that ran, a heartbeat every 4 h.
        [pscustomobject]@{ name='uplink'; type='uplink'; intervalMinutes=60; enabled=$true }
        # §95.4: every 6 h; inert until 'updates.invardia' is ON. Asks only while this install has no key and a Pro licence.
        [pscustomobject]@{ name='install-key'; type='install-key'; intervalMinutes=360; enabled=$true }
        # UPLINK-ENROL: daily (+ Run now on the Jobs page). Switched off below unless this environment is a managing tenant.
        [pscustomobject]@{ name='enrolled-tenants'; type='enrolled-tenants'; intervalMinutes=1440; enabled=$true }
        # §97.1: daily -- the workload prerequisites, checked by the engine itself (Check again on the prerequisite chips = Run now).
        [pscustomobject]@{ name='workload-prereqs'; type='workload-prereqs'; intervalMinutes=1440; enabled=$true }
        # PIM 100.93: daily -- checks the shipped Microsoft-default table against this tenant's untouched policies (read-only).
        [pscustomobject]@{ name='policy-defaults'; type='policy-defaults'; intervalMinutes=1440; enabled=$true }
        # PIM-CUSTOM-EXT-1: daily -- Microsoft's PIM custom extensions and the policies that use them (read-only).
        [pscustomobject]@{ name='custom-extensions'; type='custom-extensions'; intervalMinutes=1440; enabled=$true }
        [pscustomobject]@{ name='audit-retention'; type='audit-retention'; intervalMinutes=1440; enabled=$true }
        # CONFIG-1.3: daily (SCHED-1: the cadence counts from the job's finish); "Back up now" on Backups & restore runs one on demand.
        [pscustomobject]@{ name='config-backup'; type='config-backup'; intervalMinutes=1440; enabled=$true }
        # s98.3: hourly CHECK, one ACT a day -- the first run at or after atHourUtc:00 UTC (02:00) that has not acted on that
        # slot yet. Inert (one setting read) unless DemoMode is on; refused unless the environment is proven the demo one.
        [pscustomobject]@{ name='demo-baseline-restore'; type='demo-baseline-restore'; intervalMinutes=60; enabled=$true; atHourUtc=2 }
        [pscustomobject]@{ name='licence-check'; type='licence-check'; intervalMinutes=60; enabled=$true }
        # REQ-AR-2: no-op until review rules are saved and enabled (Settings > Access reviews); Pro 'reviews.campaigns'.
        [pscustomobject]@{ name='access-review-cycle'; type='access-review-cycle'; intervalMinutes=360; enabled=$true }
        # §82: every tick (the tick runs every 5 min); inert until the RFA portal is deployed + enabled (Pro 'rfa.portal').
        [pscustomobject]@{ name='rfa-sync'; type='rfa-sync'; intervalMinutes=1; enabled=$true }
        # §82: every 6 h; inert until a company is defined (Pro 'consultants.review'). The cadence per company is its own.
        [pscustomobject]@{ name='company-review'; type='company-review'; intervalMinutes=360; enabled=$true }
        # §79.7: every 90 days -- each department's owners get their people to Keep / Extend / Remove on My people. OFF by
        # default: it mails people outside IT, so a SuperAdmin turns it on (and sets the cadence) on the Jobs page.
        [pscustomobject]@{ name='owner-review'; type='owner-review'; intervalMinutes=129600; enabled=$false }
        # §83: every 30 days -- the auto-extensions of the coming month to each department's owners (+ the administrators).
        # ON by default (operator: "i need to have a monthly report"); no answer = extended, so it never takes access away.
        [pscustomobject]@{ name='autoextend-report'; type='autoextend-report'; intervalMinutes=43200; enabled=$true }
        # MGMT-REPORT: every 6 h a CHECK (one setting read while the monthly report is off); on, the first run on or after the
        # 1st builds the last month's report once (the stored month decides), so a missed tick only delays it.
        [pscustomobject]@{ name='mgmt-report'; type='mgmt-report'; intervalMinutes=360; enabled=$true }
        # 🔑 THE TRUST JOB (operator, 2026-09-12: "it is critical that we can trust that the
        # delegation is actual deployed into the platform"). Every other job makes a FAILURE
        # visible; this one makes SUCCESS provable. It re-reads LIVE from the tenant and diffs it
        # against DESIRED in pim.Rows -- writing nothing -- and reports how many delegations the
        # Manager shows that Entra does not actually hold. BUG-134 is exactly the case where
        # nothing errored and nothing was deployed, so "no job failed" was never the same claim.
        # Cached per scope and invalidated by a DESIRED-STATE HASH (see Get-PimConvergenceScopePlan),
        # so a fresh commit is re-verified immediately while an unchanged clean scope is not
        # re-read every cycle. An item is only a FAILURE once it stays unconverged past the grace
        # window -- a delegation committed 30s ago is legitimately not applied yet.
        [pscustomobject]@{ name='verify-convergence'; type='verify-convergence'; intervalMinutes=30; enabled=$true }
        [pscustomobject]@{ name='full-reconcile';     type='engine-full';  scope='All';      intervalMinutes=1440; enabled=$true  }
        [pscustomobject]@{ name='msp-pull';           type='msp-pull';        intervalMinutes=240;  enabled=$false }  # MSP deployments only
        # NOTE: NO 'sync-automateit' / update job here by design (operator correction 2026-06-18).
        # Code/SQL-schema/Manager-GUI updates are a STANDALONE mechanism run OUTSIDE the engine +
        # scheduler -- tools/setup/Invoke-PimUpdate.ps1, scheduled by VisualCron / Task Scheduler
        # (Register-PimSyncSchedule.ps1) or fired by the bootstrap post-sync deploy hook. The
        # scheduler stays for engine runs / slave data downlink only.
    )
}
function Disable-PimUnconfiguredIntegrationJobs {
    <#
      🔴 AN OPTIONAL INTEGRATION IS OFF UNLESS ITS INTEGRATION IS CONFIGURED -- in EVERY deployment,
      not just new ones (operator, 2026-09-10: "optional and must be disabled by default in all
      deployments").

      🪤 CHANGING THE DEFAULT WAS NOT ENOUGH, and this is the trap. Get-PimJobSchedule returns the
      STORED JobSchedule when there is one and only falls back to the default -- so every
      environment that had ever persisted a schedule (which is every environment whose cadences
      have been touched in the GUI) kept servicenow-intake switched on, and a new default would
      never reach it. The fix has to live where the schedule is RESOLVED, or it reaches only the
      deployments that did not need it.

      servicenow-intake polls the SQL drop store (pim.Settings IntakeRequests) once IntakeEnabled is on (BUG-211: no file).
      Without it the handler can only ever return no-op, so "enabled" is not a preference an
      operator can meaningfully hold -- it is a row in the Jobs list for an integration they do not
      have. That produced BUG-92's complaint ("i see references to failed jobs including
      servicenow, i dont have any servicenow"); BUG-92 fixed how it was REPORTED and left it on.
      🔑 It re-enables itself the moment the drop store IS configured, which is what makes this a
      capability gate rather than a hardcoded refusal.
    #>
    param([object[]]$Schedule)
    $out = @()
    foreach ($j in @($Schedule)) {
        if ($j -and "$($j.type)" -eq 'servicenow-intake' -and -not ($(if (Get-Command Test-PimIntakeConfigured -ErrorAction SilentlyContinue) { Test-PimIntakeConfigured } else { "$($global:PIM_IntakeEnabled)".Trim() -match '^(?i)(true|1|yes|on)$' }))) {
            # Copy, never mutate the caller's object: the stored schedule is also what the GUI
            # renders, and silently rewriting it here would make the GUI disagree with the store.
            $c = $j.PSObject.Copy()
            try { $c.enabled = $false } catch { }
            $out += $c
            continue
        }
        # UPLINK-ENROL: 'enrolled-tenants' only has work on a MANAGING tenant (it manages the bundle store's network rules);
        # everywhere else it is off, whatever the stored schedule says -- same capability gate as servicenow-intake.
        if ($j -and "$($j.type)" -eq 'enrolled-tenants' -and -not (Test-PimSchedulerManagingTenant)) {
            $c = $j.PSObject.Copy()
            try { $c.enabled = $false } catch { }
            $out += $c
            continue
        }
        $out += $j
    }
    @($out)
}

function Test-PimSchedulerManagingTenant {
    # Is this environment a MANAGING tenant (scenario role msp-master)? $false when the scenario cannot be resolved.
    # $global:PIM_SchedulerManagingTenantOverride (bool) is the offline test seam.
    if ($null -ne $global:PIM_SchedulerManagingTenantOverride) { return [bool]$global:PIM_SchedulerManagingTenantOverride }
    # The tick does not dot-source the scenario profile (it carries the downlink), so a missing function is LOADED here,
    # into this call's scope, from the file next to this one -- never a gate that silently stays off.
    $sc = $null
    try { $sc = Get-PimActiveScenario }
    catch [System.Management.Automation.CommandNotFoundException] {
        $sp = Join-Path $PSScriptRoot 'PIM-ScenarioProfile.ps1'
        try { if (Test-Path -LiteralPath $sp) { . $sp; $sc = Get-PimActiveScenario } } catch { $sc = $null }
    }
    catch { $sc = $null }
    return [bool]($sc -and "$($sc.role)" -eq 'msp-master')
}

function Invoke-PimEnrollSignalTickStep {
    <#
      framework 8.15 ENROLL-SIGNAL (PIM 100.74, owner 2026-10-11): the managing tenant's per-tick managed-changes check.
      Gate: a MANAGING tenant (Test-PimSchedulerManagingTenant, the same gate as 'enrolled-tenants'), the enrollment module
      loaded, and the 'enrolled-tenants' job not switched off in the schedule (an operator who turned the job off manages the
      bundle store's network by hand -- the signal respects that).
      Returns a tick result ONLY when it allowed something (one line, a real event); $null otherwise. Unchanged / 404 = no
      line at all (the module logs "managed-changes check active" at most once a day through Write-PimLogOnce); an error =
      ONE warning line (Write-PimLogOnce -Level Warning: again only when it changes or once a day), never a throw.
      Seams (tests): -Check { } -> the Signal result; -IsManaging { } -> bool; -Warn { param($m) }.
    #>
    param([object[]]$Jobs = @(), [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$Check, [scriptblock]$IsManaging, [scriptblock]$Warn)
    try {
        $mgr = if ($IsManaging) { [bool](& $IsManaging) } else { Test-PimSchedulerManagingTenant }
        if (-not $mgr) { return $null }
        $ej = @(@($Jobs) | Where-Object { $_ -and "$($_.type)" -eq 'enrolled-tenants' })
        if ($ej.Count -and @($ej | Where-Object { $_.enabled -ne $false }).Count -eq 0) { return $null }
        if (-not $Check) {
            if (-not (Get-Command Invoke-PimEnrolledTenantsJob -ErrorAction SilentlyContinue)) { return $null }
            $lo = { param($k, $m) if (Get-Command Write-PimLogOnce -ErrorAction SilentlyContinue) { Write-PimLogOnce -Key $k -Message "[scheduler] $m" -ForegroundColor DarkGray } }
            $Check = { Invoke-PimEnrolledTenantsJob -Mode Signal -NowUtc $NowUtc -LogOnce $lo }
        }
        $r = & $Check
    } catch { $r = [pscustomobject]@{ changed = $false; added = @(); detail = ''; warning = "managed-changes check failed: $((("$($_.Exception.Message)") -split "`n")[0])" } }
    if (-not $r) { return $null }
    if ("$($r.warning)".Trim()) {
        $wm = "[scheduler] enroll-signal: $("$($r.warning)".Trim())"
        if ($Warn) { & $Warn $wm }
        elseif (Get-Command Write-PimLogOnce -ErrorAction SilentlyContinue) { Write-PimLogOnce -Key 'sched.enroll-signal.warning' -Message $wm -Level Warning }
        else { Write-Warning $wm }
        return $null
    }
    if ([bool]$r.changed -and @($r.added).Count) {
        return [pscustomobject]@{ name = 'enroll-signal'; type = 'enroll-signal'; ok = $true; ran = $true; detail = "$($r.detail)" }
    }
    return $null
}

function Merge-PimJobSchedule {
    <#
      🔴 BUG-136 -- THE SCHEDULER AND THE GUI DISAGREED ABOUT WHAT A STORED SCHEDULE *IS*, AND
      THAT DISAGREEMENT IS WHY A SHIPPED FIX COULD NEVER REACH AN EXISTING CUSTOMER.

      The Manager has always treated the two halves correctly
      (Get-PimManagerEffectiveSchedule): the shipped default list is the CATALOG -- it owns each
      job's name, type and SCOPE -- and the stored 'JobSchedule' setting supplies only the two
      things an operator can actually set in the GUI, `enabled` and `intervalMinutes`. The GUI
      then writes a FULL snapshot back, stale `scope` included.

      Get-PimJobSchedule took that snapshot WHOLESALE. So the moment anyone touched a cadence in
      the Jobs tab, that environment froze its own private copy of every job's scope, and:
        * a corrected scope name in the shipped default could never reach it  (BUG-134's repair),
        * a NEWLY ADDED job could never reach it either -- it simply was not in the snapshot,
        * and the GUI kept rendering the catalog, so the Jobs tab showed a job the scheduler was
          not running, with no indication anywhere that the two lists had diverged.
      Three separate defects in this file have now each had to route around this
      (Disable-PimUnconfiguredIntegrationJobs, the BUG-134 alias map, and this). It is the trap
      itself that needed fixing.

      🔑 ONE MERGE, SHARED SEMANTICS: the catalog wins for identity (name/type/scope), the store
      wins for the operator's choices (enabled/intervalMinutes). The scheduler now resolves the
      SAME list the GUI renders, which is what "GUI-state == actual-behavior" was supposed to
      mean, and a released fix reaches every deployment by rolling the image.

      🪤 A stored job with NO catalog entry is KEPT, not dropped -- a hand-authored job, or one
      retired from the catalog, must not vanish silently (that would be this same bug pointing
      the other way). It is kept and then checked by Test-PimJobScopeBinding, so if it names a
      scope nothing serves, the boot report says so instead of ticking green.
    #>
    param([object[]]$Stored, [object[]]$Catalog)
    $cat = @($Catalog); if (-not $cat.Count) { $cat = @(Get-PimDefaultJobSchedule) }
    $storedByName = @{}
    foreach ($s in @($Stored)) { if ($s -and "$($s.name)".Trim()) { $storedByName["$($s.name)"] = $s } }
    $out = New-Object System.Collections.Generic.List[object]
    $seen = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
    foreach ($d in $cat) {
        if (-not $d) { continue }
        [void]$seen.Add("$($d.name)")
        # Copy the CATALOG row (it owns name/type/scope and any future field), then apply only
        # the operator-owned overrides. Never mutate the caller's object.
        $e = $d.PSObject.Copy()
        if ($storedByName.ContainsKey("$($d.name)")) {
            $ov = $storedByName["$($d.name)"]
            if ("$($d.type)" -eq 'emergency-override') { $out.Add($e); continue }   # never slower and never off: an emergency always ends
            if ($ov.PSObject.Properties['enabled'])         { try { $e.enabled = [bool]$ov.enabled } catch { } }
            if ($ov.PSObject.Properties['intervalMinutes']) { try { $e.intervalMinutes = [int]$ov.intervalMinutes } catch { } }
        }
        $out.Add($e)
    }
    $retired = @(Get-PimRetiredJobNames)
    foreach ($s in @($Stored)) {
        # PIM 100.151: a job the PRODUCT retired on purpose (Get-PimRetiredJobNames) is dropped from a stored schedule -- it
        # has no handler any more and must not show as an "unimplemented" job on the Jobs page. Every other stored job
        # without a catalog entry is still KEPT (see above).
        if ($s -and "$($s.name)".Trim() -and -not $seen.Contains("$($s.name)") -and $retired -notcontains "$($s.name)".Trim().ToLowerInvariant()) { $out.Add($s) }
    }
    @($out.ToArray())
}

function Get-PimRetiredJobNames {
    # PURE. LITERAL. Jobs the product removed on purpose; a stored schedule that still names one drops it.
    #   data-quality -- PIM 100.151 (owner 2026-10-14): the data-quality check and its mail are removed.
    return @('data-quality')
}

function Get-PimJobSchedule {
    # Resolution order: stored overrides (SQL pim.Settings, else the in-process mirror) merged
    # ONTO the shipped catalog -- see Merge-PimJobSchedule for why this is a merge and not a
    # replacement. Falls back to the catalog alone when nothing is stored.
    $stored = $null
    if (Get-Command Get-PimPolicySetting -ErrorAction SilentlyContinue) {
        $stored = Get-PimPolicySetting -Name 'JobSchedule' -Default $null
    }
    if (-not $stored -and $global:PIM_JobSchedule) { $stored = @($global:PIM_JobSchedule) }
    $merged = Merge-PimJobSchedule -Stored @($stored) -Catalog (Get-PimDefaultJobSchedule)
    @(Disable-PimUnconfiguredIntegrationJobs -Schedule $merged)
}

function Test-PimJobScopeBinding {
    <#
      🔴 BUG-134 RUNTIME GATE -- "IS EVERY ENGINE JOB ACTUALLY BOUND TO A PROVIDER?"

      The release gate (tests/Test-PimJobScopeBinding.ps1) proves the SHIPPED schedule binds. It
      cannot prove anything about a deployment's STORED schedule, and the stored one is what runs:
      Get-PimJobSchedule prefers pim.Settings 'JobSchedule', so a customer whose cadences were
      edited in the GUI carries their own copy of every scope name -- including the broken ones
      this bug shipped, and including any hand-edit. That is the population that silently lost
      their delegations, so the check has to exist at runtime too, against the resolved list.

      PURE: takes the schedule, returns a verdict. The caller decides how loud to be.
      Returns @{ ok; checked; unbound = @(@{ name; scope; detail }) }.
    #>
    param([object[]]$Schedule)
    $jobs = @(@($Schedule) | Where-Object { $_ -and "$($_.type)" -in @('engine-delta','engine-full') })
    $unbound = New-Object System.Collections.Generic.List[object]
    if (-not (Get-Command Resolve-PimEngineScope -ErrorAction SilentlyContinue)) {
        # The engine core isn't loaded (Manager-only / unit-test host) -- we cannot answer, and
        # "cannot answer" must never be reported as "all bound". That conflation is this bug.
        return [pscustomobject]@{ ok = $true; checked = 0; unbound = @(); indeterminate = $true }
    }
    foreach ($j in $jobs) {
        $scope = if ($j.PSObject.Properties['scope'] -and "$($j.scope)".Trim()) { "$($j.scope)" } else { 'All' }
        $r = Resolve-PimEngineScope -Scope $scope
        if (-not $r.ok) { $unbound.Add([pscustomobject]@{ name = "$($j.name)"; scope = $scope; detail = "$($r.detail)" }) }
    }
    [pscustomobject]@{ ok = ($unbound.Count -eq 0); checked = $jobs.Count; unbound = $unbound.ToArray(); indeterminate = $false }
}

function Get-PimConvergenceVerdict {
    <#
      🔑 "HOW DO I KNOW THE DELEGATION IS ACTUALLY DEPLOYED?" -- the attestation, not a promise.

      Operator, 2026-09-12: *"it is critical that we can trust that the delegation is actual
      deployed into the platform - otherwise customer will not trust it. how do you control this
      desired state ... so it matches the actual delegation in pim"*.

      Everything else in this file makes a FAILURE visible. That is necessary and not sufficient:
      it proves no job reported an error, which is not the same claim as "what the Manager shows
      is what Entra holds". BUG-134 is precisely a case where nothing errored and nothing was
      deployed. Trust needs a POSITIVE measurement taken from the tenant.

      The engine already computes it, exactly, for free: `-Mode Full -WhatIf` over an assignment
      scope re-reads LIVE from Graph, diffs it against DESIRED in pim.Rows, and returns
      `create` = desired-but-not-present-live. That number IS the unconverged delegation count.
      WhatIf means the verification itself writes nothing.

      🪤 ">0 is not automatically a fault." A delegation committed 30 seconds ago is legitimately
      not applied yet -- failing on first sight would cry wolf on every normal commit, and an
      alarm that is usually wrong is an alarm nobody reads (BUG-92's lesson). So an item is only a
      FAILURE once it has stayed unconverged past $GraceMinutes, measured from when this verdict
      FIRST saw it. New items are reported and carried; persistent ones fail the job.

      PURE: no Graph, no SQL, no clock of its own. Takes the current unconverged keys, the
      previous state and 'now'; returns the verdict plus the state to persist for the next run.
      Returns @{ ok; total; new; persistent; items; state }.
    #>
    param(
        [string[]]$Unconverged = @(),        # stable keys, e.g. "GroupMembers|role-ciooffice|perm-x"
        [hashtable]$Previous   = @{},        # key -> ISO8601 first-seen
        [datetime]$NowUtc      = [datetime]::UtcNow,
        [int]$GraceMinutes     = (Get-PimConvergenceGraceMinutes),
        # Keys belonging to a scope we FAILED to verify this run. We did not observe them, so they
        # are not counted as a measurement -- but their clocks must keep running. Dropping them
        # would reset the age of every finding in a scope that cannot be verified, and repeated
        # Graph throttling is exactly when verification fails: an environment that can never
        # complete a check would then never raise a convergence failure either.
        [string[]]$Unverifiable = @()
    )
    $now  = $NowUtc.ToUniversalTime()
    $prev = if ($Previous -is [hashtable]) { $Previous } else { @{} }
    $state = @{}
    $persistent = New-Object System.Collections.Generic.List[object]
    $fresh      = New-Object System.Collections.Generic.List[object]
    foreach ($k in @($Unconverged)) {
        $key = "$k".Trim()
        if (-not $key) { continue }
        # Carry the ORIGINAL first-seen forward; only a key absent from $Previous starts its clock
        # now. Resetting the clock on every observation would mean nothing ever became persistent.
        $firstSeen = $now
        if ($prev.ContainsKey($key)) { try { $firstSeen = ([datetime]$prev[$key]).ToUniversalTime() } catch { $firstSeen = $now } }
        $state[$key] = $firstSeen.ToString('o')
        $ageMin = [int][Math]::Floor(($now - $firstSeen).TotalMinutes)
        $row = [pscustomobject]@{ key = $key; firstSeenUtc = $firstSeen.ToString('o'); ageMinutes = $ageMin }
        if ($ageMin -ge $GraceMinutes) { $persistent.Add($row) } else { $fresh.Add($row) }
    }
    # Carry the clocks of an unverifiable scope's prior findings, without counting them above.
    foreach ($k in @($Unverifiable)) {
        $key = "$k".Trim()
        if ($key -and -not $state.ContainsKey($key) -and $prev.ContainsKey($key)) { $state[$key] = $prev[$key] }
    }
    # Keys that converged since last time simply drop out of $state -- the record of an item that
    # is now correct is the absence of a finding, not a growing history.
    [pscustomobject]@{
        ok         = ($persistent.Count -eq 0)
        total      = @($Unconverged).Count
        new        = $fresh.Count
        persistent = $persistent.Count
        items      = @($persistent.ToArray() + $fresh.ToArray())
        state      = $state
    }
}

function ConvertTo-PimPlainMap {
    # ConvertFrom-Json yields PSCustomObject, not hashtable, and the convergence helpers index by
    # key. One level deep is all these maps are. A $null / already-hashtable input round-trips.
    param([object]$Object)
    if ($null -eq $Object) { return @{} }
    if ($Object -is [hashtable]) { return $Object }
    $h = @{}
    if ($Object -is [System.Management.Automation.PSCustomObject]) {
        foreach ($p in $Object.PSObject.Properties) { $h[$p.Name] = $p.Value }
    }
    $h
}

function Get-PimConvergenceState {
    <#
      Convergence state (per-scope cache + per-item first-seen) lives in its OWN setting rather
      than inside SchedulerState. SchedulerState is rewritten wholesale by every tick's job
      bookkeeping, so folding another writer into it would lose one side of a concurrent write --
      and the thing we would lose is the first-seen clock that decides whether an unapplied
      delegation is "just committed" or "broken". Same store chain as the run history.
    #>
    $v = $null
    if (Get-Command Get-PimSetting -ErrorAction SilentlyContinue) {
        try { $v = Get-PimSetting -Name 'ConvergenceState' } catch { return [pscustomobject]@{ cache = @{}; firstSeen = @{}; unread = $true } }   # the caller writes nothing back
    }
    if (-not $v) { return [pscustomobject]@{ cache = @{}; firstSeen = @{} } }
    try { if ($v -is [string]) { $v = "$v" | ConvertFrom-Json } } catch { return [pscustomobject]@{ cache = @{}; firstSeen = @{} } }
    [pscustomobject]@{
        cache     = (ConvertTo-PimPlainMap $v.cache)
        firstSeen = (ConvertTo-PimPlainMap $v.firstSeen)
    }
}

function Save-PimConvergenceState {
    param([hashtable]$Cache = @{}, [hashtable]$FirstSeen = @{})
    $json = ([pscustomobject]@{ cache = $Cache; firstSeen = $FirstSeen } | ConvertTo-Json -Depth 8)
    if (Get-Command Set-PimSetting -ErrorAction SilentlyContinue) {
        try { Set-PimSetting -Name 'ConvergenceState' -Value $json | Out-Null; return $true }
        catch { Write-Warning "[verify] ConvergenceState did NOT persist ($($_.Exception.Message)). Every finding will look NEW on the next run, so nothing will ever age into a failure." }
    }
    $false
}

function Get-PimConvergenceScopePlan {
    <#
      🔑 CACHE THE VERIFICATION, so proving "it really is deployed" does not cost a full tenant
      re-read every cycle (operator, 2026-09-12: *"cache the result, so you dont have to run every
      hour all checks"*).

      A verification of scope S is still VALID if nothing that could change the answer has changed:
        * the DESIRED side is unchanged -- `desiredHash` is a hash of that scope's pim.Rows, so any
          Manager commit touching it changes the hash and forces a re-check. This is the signal
          that matters: a new delegation must be verified promptly, not on the next slow cycle.
        * the cached result was CLEAN -- an unconverged scope is always re-checked, regardless of
          age or hash, because that is the one we are waiting to see turn green.
        * the cache is younger than $MaxAgeMinutes -- a live-side change (someone edits a group in
          the portal) is invisible to the desired hash, so a clean scope is still re-read
          periodically. This is the backstop that keeps the cache honest rather than merely cheap.

      🪤 A cache whose only invalidation is AGE would answer the wrong question: it would go stale
      exactly when the operator most needs the truth -- in the minutes after they commit. Hashing
      the desired side is what makes "cached" safe to trust here.

      PURE: decides, does not measure. Returns one row per scope with {scope; verify; reason}.
    #>
    param(
        [object[]]$Scopes = @(),      # @{ scope; desiredHash }
        [hashtable]$Cache = @{},      # scope -> @{ desiredHash; checkedUtc; unconverged }
        [datetime]$NowUtc = [datetime]::UtcNow,
        [int]$MaxAgeMinutes = 720     # 12h backstop for a scope that looks clean and unchanged
    )
    $now = $NowUtc.ToUniversalTime()
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($s in @($Scopes)) {
        if (-not $s) { continue }
        $name = "$($s.scope)".Trim(); if (-not $name) { continue }
        $hash = "$($s.desiredHash)"
        $c = $null
        if ($Cache -is [hashtable] -and $Cache.ContainsKey($name)) { $c = $Cache[$name] }
        $verify = $true; $reason = 'no cached result'
        if ($c) {
            $cachedHash = "$($c.desiredHash)"
            $unconv = 0; try { $unconv = [int]$c.unconverged } catch { $unconv = 0 }
            $age = [int]::MaxValue
            try { $age = [int][Math]::Floor(($now - ([datetime]$c.checkedUtc).ToUniversalTime()).TotalMinutes) } catch { $age = [int]::MaxValue }
            if ($unconv -gt 0)              { $verify = $true;  $reason = "last result had $unconv unconverged item(s)" }
            elseif ($cachedHash -ne $hash)  { $verify = $true;  $reason = 'desired state changed since last check' }
            elseif ($age -ge $MaxAgeMinutes){ $verify = $true;  $reason = "cache is ${age}m old (max ${MaxAgeMinutes}m)" }
            else                            { $verify = $false; $reason = "cached clean ${age}m ago, desired unchanged" }
        }
        $out.Add([pscustomobject]@{ scope = $name; verify = $verify; reason = $reason })
    }
    @($out.ToArray())
}

function Write-PimJobScopeBindingReport {
    # Report the verdict ONCE per process, at boot, in a form an operator cannot read as healthy.
    param([object[]]$Schedule)
    if ($script:PimJobBindingReported) { return }
    $v = Test-PimJobScopeBinding -Schedule $Schedule
    if ($v.indeterminate) { return }          # engine core not loaded here; nothing to claim
    $script:PimJobBindingReported = $true
    if ($v.ok) {
        $__bm = "[scheduler] job->provider binding OK ($($v.checked) engine job(s) all resolve)"
        if (Get-Command Write-PimStartupLine -ErrorAction SilentlyContinue) { Write-PimStartupLine -Message $__bm -ForegroundColor DarkGray } else { Write-Host $__bm -ForegroundColor DarkGray }
        return
    }
    foreach ($u in $v.unbound) {
        Write-Host "[scheduler] [!] JOB '$($u.name)' IS A NO-OP -- $($u.detail)" -ForegroundColor Red
        Write-Warning "[scheduler] job '$($u.name)' (scope '$($u.scope)') binds to NO engine provider. It will do nothing on every tick. Fix the 'JobSchedule' setting or the alias map; do not treat its green ticks as work done."
    }
}

# ---- cold-boot settings hydration (GUI-state == actual-behavior fix) -------
# Get-PimJobSchedule resolves 'JobSchedule' via Get-PimPolicySetting, which reads
# $global:PIM_NamingConventions. In the MANAGER that bag is hydrated from SQL pim.Settings
# at boot, so a GUI-saved cadence is honoured. A COLD-booted scheduler / one-shot tick
# never ran that boot path, so without this it would silently fall back to the DEFAULT
# schedule and ignore the persisted cadence. Import-PimSchedulerSettingsFromStore loads
# pim.Settings into $global:PIM_NamingConventions (incl. JobSchedule + EmailControls) once
# per process so a freshly-booted scheduler honours the persisted source of truth. FAIL-
# SAFE: a store-read failure leaves the in-process schedule as-is (the default), never
# crashes a tick. No-op when no SQL store is configured (file/in-memory deployments).
function Import-PimSchedulerSettingsFromStore {
    param([switch]$Force)
    if ($script:PimSchedSettingsHydrated -and -not $Force) { return $false }
    if (-not (Get-Command Import-PimSettingsFromStore -ErrorAction SilentlyContinue)) { return $false }
    $n = -1
    try { $n = Import-PimSettingsFromStore } catch { $n = -1 }
    if ($n -ge 0) {
        # Loaded = pim.Setting was read too, is PROVEN not to be there, or is closed to this identity (the hybrid worker's role: asking again changes
        # nothing). Any other failed read is made again at the next tick.
        $g = $global:PIM_GovernedSettings
        $script:PimSchedSettingsHydrated = [bool](-not ($g -is [System.Collections.IDictionary]) -or $g['ok'] -or $g['absent'] -eq $true -or "$($g['error'])" -match '(?i)permission was denied')
        if ($n -gt 0) { Write-Host "[scheduler] hydrated $n setting(s) from pim.Settings (JobSchedule/EmailControls honoured from the GUI source of truth)" -ForegroundColor DarkCyan }
        return $true
    }
    return $false   # store unreachable -> keep current/default schedule (fail-safe), retry next boot/tick
}

# ---- pure due-calculation core (testable) ---------------------------------
function Get-PimNextRunUtc {
    param([Parameter(Mandatory)][object]$Job, [Parameter(Mandatory)][datetime]$FromUtc)
    $iv = [int]$Job.intervalMinutes; if ($iv -le 0) { $iv = 60 }
    return $FromUtc.ToUniversalTime().AddMinutes($iv)
}
# 🔴 A JOB MISSED ITS SLOT BY ONE SECOND, AND THEN BY HALF AN HOUR (measured on internal,
# 2026-09-12). delta-pim-au was due at 19:30:21; the 19:30 tick started at 19:30:20, so the strict
# `now -ge next` said "not yet". The 19:35 tick was lease-skipped (the 19:30 tick was still running),
# so the job ran ~30 minutes late and the Jobs view read "last run 24m ago, next run 8m ago".
# 🔑 A tick is a coarse clock -- it fires every few minutes and its start jitters by seconds -- so
# "due" must mean "due by the time this tick is running", not "due to the millisecond".
# The tolerance is 60 seconds -- the literal default of -ToleranceSeconds on Test-PimJobDue,
# Get-PimNextRunAfterRun and Resolve-PimSchedulerJobs (a literal, not a script variable, so a
# caller in another scope can never silently get 0).

function Get-PimNextRunAfterRun {
    <#
      PURE: the next slot after a scheduled run.
      🔴 THE OLD STAMP WAS "TICK START + INTERVAL". A tick runs its due jobs one after another, so a
      job could start 13 minutes after the tick did while its next slot was still counted from the
      tick -- and the next slot drifted every time a tick ran long.
      🔑 Anchor on the SLOT the run was scheduled for, so cadence does not drift:
            next = max(slot + interval, actualStart + interval - tolerance)
      The second term stops a job that started very late (a long tick, a skipped lease) from being
      due again moments after it finished. Minus the tolerance so the tick one interval later still
      catches it, instead of missing it by the seconds the previous tick took to reach the job.
    #>
    param([Parameter(Mandatory)][object]$Job, [Parameter(Mandatory)][datetime]$ScheduledUtc,
          [Parameter(Mandatory)][datetime]$StartedUtc, [int]$ToleranceSeconds = 60,
          [AllowNull()][Nullable[datetime]]$FinishedUtc = $null)
    # 🔴 SCHED-1 (operator 2026-10-04, CRITICAL: "fix the job scheduler ... so its cadence starts x min when job finishes.
    # otherwise a job will start before it is finished ... sample: job take 8 min to complete and cadence is 5 min").
    # The cadence is the REST between two runs: next = FINISHED + interval. A job that runs 8 minutes on a 5-minute cadence
    # starts at T, ends at T+8, and is next due at T+13 -- never at T+5 while it is still running, and never back to back.
    # (Framework contract SCHED-1 -- the same rule in every solution's scheduler.)
    if ($null -ne $FinishedUtc) { return Get-PimNextRunUtc -Job $Job -FromUtc ([datetime]$FinishedUtc) }
    $fromSlot  = Get-PimNextRunUtc -Job $Job -FromUtc $ScheduledUtc
    $fromStart = (Get-PimNextRunUtc -Job $Job -FromUtc $StartedUtc).AddSeconds(-$ToleranceSeconds)
    if ($fromSlot -ge $fromStart) { return $fromSlot }
    return $fromStart
}

function Resolve-PimSchedulerJobs {
    <#
      PURE: the job list a tick runs.
      🔴 THE TICK RAN ON A SNAPSHOT OF OLD CADENCES (measured on internal, 2026-09-12). With no job
      list passed, Invoke-PimSchedulerTick used SchedulerState.jobs -- the list the PREVIOUS tick
      saved, intervals included -- and only fell back to Get-PimJobSchedule when there was no state.
      State always exists after the first tick, so the catalog cadence change in 30ef4130
      (entra 20->10, azure/au 30->15, workloads 60->30) and every interval an operator saved in the
      Jobs tab never reached the runner. The Jobs tab showed the new cadence; the tick kept the old.
      🔑 The EFFECTIVE schedule (catalog + stored JobSchedule overrides, Get-PimJobSchedule) decides
      WHAT runs and HOW OFTEN. State contributes only what it is actually the record of: when each
      job last ran and when it is next due, joined by name. A job in state but not in the schedule is
      dropped -- the schedule no longer runs it.
      When the cadence changed, or the stored next slot is further out than one new interval, the
      next slot is re-derived: last run + new interval (or now + new interval when it never ran,
      whichever is sooner than the stored slot).
    #>
    param([object[]]$Schedule, [object[]]$StateJobs, [datetime]$NowUtc = [datetime]::UtcNow,
          [int]$ToleranceSeconds = 60)
    $now = $NowUtc.ToUniversalTime()
    $sched = @(@($Schedule) | Where-Object { $_ -and "$($_.name)".Trim() })
    if (-not $sched.Count) { return @(@($StateJobs) | Where-Object { $_ }) }   # nothing resolvable: keep running what we have
    $stateByName = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($s in @($StateJobs)) { if ($s -and "$($s.name)".Trim()) { $stateByName["$($s.name)"] = $s } }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($d in $sched) {
        $e = $d.PSObject.Copy()   # never mutate the schedule the GUI also renders
        foreach ($p in @('lastRunUtc', 'nextRunUtc', 'lastFinishedUtc')) { if ($e.PSObject.Properties[$p]) { $e.PSObject.Properties.Remove($p) } }
        $sj = $null; [void]$stateByName.TryGetValue("$($d.name)", [ref]$sj)
        if ($sj) {
            foreach ($p in @('lastRunUtc', 'nextRunUtc', 'lastFinishedUtc')) {
                if ($sj.PSObject.Properties[$p] -and "$($sj.$p)".Trim()) { $e | Add-Member -NotePropertyName $p -NotePropertyValue "$($sj.$p)" -Force }
            }
            $iv = 0; try { $iv = [int]$e.intervalMinutes } catch { }
            if ($iv -le 0) { $iv = 60 }
            $next = $null; if ($e.PSObject.Properties['nextRunUtc']) { $next = Get-PimUtcStamp $e.nextRunUtc }
            $last = $null; if ($e.PSObject.Properties['lastRunUtc']) { $last = Get-PimUtcStamp $e.lastRunUtc }
            $oldIv = $null
            if ($sj.PSObject.Properties['intervalMinutes'] -and "$($sj.intervalMinutes)".Trim()) { try { $oldIv = [int]$sj.intervalMinutes } catch { } }
            $changed = ($null -ne $oldIv -and $oldIv -ne $iv)
            $tooFar  = ($null -ne $next -and $next -gt $now.AddMinutes($iv).AddSeconds($ToleranceSeconds))
            if ($null -ne $next -and ($changed -or $tooFar)) {
                # SCHED-1: from when the last run FINISHED (older state has only its start)
                $fin = $null; if ($e.PSObject.Properties['lastFinishedUtc']) { $fin = Get-PimUtcStamp $e.lastFinishedUtc }
                if ($null -ne $fin) { $nr = $fin.AddMinutes($iv) }
                elseif ($null -ne $last) { $nr = $last.AddMinutes($iv) }
                else { $nr = $now.AddMinutes($iv); if ($next -lt $nr) { $nr = $next } }
                $e.nextRunUtc = $nr.ToString('o')
                $why = if ($changed) { "cadence $oldIv -> $iv min" } else { "stored next slot was further out than one $iv-min interval" }
                Write-Host "[scheduler] '$($d.name)': $why -- next run re-derived to $($e.nextRunUtc)" -ForegroundColor DarkCyan
            }
        }
        $out.Add($e)
    }
    @($out.ToArray())
}

function Test-PimJobDue {
    param([Parameter(Mandatory)][object]$Job, [Parameter(Mandatory)][datetime]$NowUtc,
          [int]$ToleranceSeconds = 60)
    $en = $true; if ($Job.PSObject.Properties['enabled']) { $en = [bool]$Job.enabled }
    if (-not $en) { return $false }
    $next = $null
    if ($Job.PSObject.Properties['nextRunUtc'] -and "$($Job.nextRunUtc)".Trim()) {
        $next = Get-PimUtcStamp $Job.nextRunUtc   # IMP-02; unreadable -> treated as never scheduled (due)
    }
    if ($null -eq $next) { return $true }                 # never scheduled -> due
    # Tolerant: due when the slot falls within this tick (see the tolerance note above Get-PimNextRunAfterRun).
    return ($NowUtc.ToUniversalTime().AddSeconds($ToleranceSeconds) -ge $next)
}
function Get-PimDueJobs {
    param([object[]]$Jobs, [Parameter(Mandatory)][datetime]$NowUtc)
    if (-not $Jobs) { $Jobs = Get-PimJobSchedule }
    @(@($Jobs) | Where-Object { Test-PimJobDue -Job $_ -NowUtc $NowUtc })
}

# ---- cadence overrides (PIM 100.158 (a)) ------------------------------------
# A job TYPE may run more often for a while without anyone changing its interval: the uplink job runs every 15 minutes for
# the 4 hours after an engine-changing release (framework 12.11e item 3), then hourly again. A resolver per type answers the
# minutes for NOW (0 = no override). The override only ever SHORTENS the wait: the stored / catalog interval is never
# changed (the Jobs page keeps showing the operator's cadence), only the next slot is pulled in and the next slot after a
# run is counted with the shorter value. A resolver that throws = no override (a tick never fails because of one).
$script:PimJobCadenceResolvers = @{}
function Register-PimJobCadenceResolver {
    param([Parameter(Mandatory)][string]$Type, [Parameter(Mandatory)][scriptblock]$Resolver)
    $script:PimJobCadenceResolvers["$Type".ToLowerInvariant()] = $Resolver
}
function Get-PimJobCadenceOverrides {
    <# The override minutes per job NAME for the given jobs, from the registered resolvers: @{ <name> = <minutes> }. NEVER throws. #>
    param([object[]]$Jobs, [datetime]$NowUtc = [datetime]::UtcNow)
    $out = @{}
    if (-not $script:PimJobCadenceResolvers -or -not $script:PimJobCadenceResolvers.Count) { return $out }
    foreach ($j in @($Jobs | Where-Object { $_ -and "$($_.name)".Trim() })) {
        $rs = $script:PimJobCadenceResolvers["$($j.type)".ToLowerInvariant()]
        if (-not $rs) { continue }
        $m = 0; try { $m = [int](@(& $rs $j $NowUtc) | Select-Object -Last 1) } catch { $m = 0 }
        if ($m -gt 0) { $out["$($j.name)"] = $m }
    }
    return $out
}
function Set-PimJobCadenceOverride {
    <#
      PURE. The jobs with their overrides applied (copies; the input is never changed): a job with an override m (enabled,
      1 <= m < its interval) carries cadenceOverrideMinutes = m, and a next slot further out than its last finish (else its last
      start) + m is pulled in to that time. Every other job is returned as it is.
    #>
    param([object[]]$Jobs, [hashtable]$Overrides = @{})
    if (-not $Overrides -or -not $Overrides.Count) { return @($Jobs) }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($j in @($Jobs)) {
        if (-not $j -or -not $Overrides.ContainsKey("$($j.name)")) { $out.Add($j); continue }
        $m = 0; try { $m = [int]$Overrides["$($j.name)"] } catch { $m = 0 }
        $iv = 60; try { $iv = [int]$j.intervalMinutes } catch { $iv = 60 }; if ($iv -le 0) { $iv = 60 }
        $en = $true; if ($j.PSObject.Properties['enabled']) { $en = [bool]$j.enabled }
        if (-not $en -or $m -le 0 -or $m -ge $iv) { $out.Add($j); continue }
        $e = $j.PSObject.Copy()
        $e | Add-Member -NotePropertyName cadenceOverrideMinutes -NotePropertyValue $m -Force
        $base = $null
        if ($e.PSObject.Properties['lastFinishedUtc']) { $base = Get-PimUtcStamp $e.lastFinishedUtc }
        if ($null -eq $base -and $e.PSObject.Properties['lastRunUtc']) { $base = Get-PimUtcStamp $e.lastRunUtc }
        $next = $null; if ($e.PSObject.Properties['nextRunUtc']) { $next = Get-PimUtcStamp $e.nextRunUtc }
        if ($null -ne $base -and $null -ne $next -and $next -gt $base.AddMinutes($m)) { $e.nextRunUtc = $base.AddMinutes($m).ToString('o') }
        $out.Add($e)
    }
    @($out.ToArray())
}
function Get-PimJobCadenceOverrideMinutes {
    <# PURE. The override a resolved job carries for this tick (Set-PimJobCadenceOverride), else 0. #>
    param([AllowNull()][object]$Job)
    if ($null -eq $Job -or -not $Job.PSObject.Properties['cadenceOverrideMinutes']) { return 0 }
    $m = 0; try { $m = [int]$Job.cadenceOverrideMinutes } catch { $m = 0 }
    if ($m -lt 0) { $m = 0 }
    return $m
}

# ---- due NOW (UPLINK-SLOT-1 (c)) ---------------------------------------------
# A job TYPE may be due at once, whatever its cadence, for ONE run: the uplink on the first tick on a new version, so the
# install's first report after an update goes out at once (one extra send; then its normal cadence). A resolver per type
# answers $true for NOW. It never changes the interval; the run's own stamps then count the next slot as usual. A resolver
# that throws = not due now (a tick never fails because of one).
$script:PimJobDueNowResolvers = @{}
function Register-PimJobDueNowResolver {
    param([Parameter(Mandatory)][string]$Type, [Parameter(Mandatory)][scriptblock]$Resolver)
    $script:PimJobDueNowResolvers["$Type".ToLowerInvariant()] = $Resolver
}
function Get-PimJobDueNowNames {
    <# The names of the given jobs whose registered resolver says "due now". NEVER throws. #>
    param([object[]]$Jobs, [datetime]$NowUtc = [datetime]::UtcNow)
    $out = New-Object System.Collections.Generic.List[string]
    if (-not $script:PimJobDueNowResolvers -or -not $script:PimJobDueNowResolvers.Count) { return @() }
    foreach ($j in @($Jobs | Where-Object { $_ -and "$($_.name)".Trim() })) {
        $rs = $script:PimJobDueNowResolvers["$($j.type)".ToLowerInvariant()]
        if (-not $rs) { continue }
        # COVERAGE-AFTER-COMMIT-1: the whole job list rides along as a 3rd argument (a resolver may look at another job's
        # stamps); a resolver with param($job, $now) simply ignores it.
        $d = $false; try { $d = [bool](@(& $rs $j $NowUtc @($Jobs)) | Select-Object -Last 1) } catch { $d = $false }
        if ($d -and -not $out.Contains("$($j.name)")) { $out.Add("$($j.name)") }
    }
    return @($out.ToArray())
}
function Set-PimJobDueNow {
    <#
      PURE. The jobs with "due now" applied (copies; the input is never changed): an ENABLED job named in -Names whose next
      slot is later than -NowUtc gets nextRunUtc = -NowUtc and dueNow = $true. A disabled job stays off; every other job is
      returned as it is.
    #>
    param([object[]]$Jobs, [string[]]$Names = @(), [Parameter(Mandatory)][datetime]$NowUtc)
    if (-not @($Names).Count) { return @($Jobs) }
    $now = $NowUtc.ToUniversalTime()
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($j in @($Jobs)) {
        if (-not $j -or @($Names) -notcontains "$($j.name)") { $out.Add($j); continue }
        $en = $true; if ($j.PSObject.Properties['enabled']) { $en = [bool]$j.enabled }
        if (-not $en) { $out.Add($j); continue }
        $next = $null; if ($j.PSObject.Properties['nextRunUtc']) { $next = Get-PimUtcStamp $j.nextRunUtc }
        if ($null -eq $next -or $next -le $now) { $out.Add($j); continue }
        $e = $j.PSObject.Copy()
        $e.nextRunUtc = $now.ToString('o')
        $e | Add-Member -NotePropertyName dueNow -NotePropertyValue $true -Force
        $out.Add($e)
    }
    @($out.ToArray())
}
function Set-PimPlatformRetryJobs {
    <# PLATFORM-EVENT-NOTICE-1 point 4. The jobs with the one retry applied: an enabled job (interval over 15 min) whose newest
       finished run Azure stopped (Test-PimPlatformRetryDue) is due now and carries platformRetry = $true. -History is for tests
       (default: the run history). NEVER throws: no history = the jobs as they are.
       -ReadAgain: -History was read a moment ago for something else. It is enough to see that there is nothing to start again; before a job IS
       started again the history is read anew and decides alone, because another execution may have started it meanwhile. #>
    param([object[]]$Jobs, [Parameter(Mandatory)][datetime]$NowUtc, [AllowNull()][object[]]$History = $null, [switch]$ReadAgain)
    $hist = $History
    if ($null -eq $hist) { $hist = @(); try { $hist = @(Get-PimJobRunHistory) } catch { $hist = @() } }
    if (-not @($hist).Count) { return @($Jobs) }
    $names = @(Get-PimPlatformRetryNames -Jobs $Jobs -NowUtc $NowUtc -History $hist)
    if (-not $names.Count) { return @($Jobs) }
    if ($ReadAgain) { return @(Set-PimPlatformRetryJobs -Jobs $Jobs -NowUtc $NowUtc) }
    $out = @(Set-PimJobDueNow -Jobs $Jobs -Names $names -NowUtc $NowUtc | ForEach-Object {
        if ($_ -and $names -contains "$($_.name)") { $e = $_.PSObject.Copy(); $e | Add-Member -NotePropertyName platformRetry -NotePropertyValue $true -Force; $e } else { $_ } })
    Write-Host ("[scheduler] started again once after Azure stopped its last run: {0}" -f ($names -join ', ')) -ForegroundColor Cyan
    return $out
}
function Get-PimPlatformRetryNames {
    <# PURE. The names of the jobs that -History says are to be started again once, because Azure stopped their newest run in the last 24 hours. #>
    param([object[]]$Jobs, [Parameter(Mandatory)][datetime]$NowUtc, [object[]]$History = @())
    $hist = @($History); $cut = $NowUtc.ToUniversalTime().AddHours(-24)
    $names = New-Object System.Collections.Generic.List[string]
    foreach ($j in @($Jobs | Where-Object { $_ -and "$($_.name)".Trim() })) {
        $iv = 0; try { $iv = [int]$j.intervalMinutes } catch { $iv = 0 }
        if ($iv -gt 0 -and $iv -le 15) { continue }
        if ($j.PSObject.Properties['platformWait'] -and $j.platformWait) { continue }   # stopped twice in a row (Set-PimPlatformStopWait)
        # a run of this job still open (the retry itself, or another execution's run) -> never a second start
        if (@(@($hist) | Where-Object { $_ -and "$($_.name)" -eq "$($j.name)" -and "$($_.status)" -eq 'running' -and -not "$($_.finishedUtc)".Trim() }).Count) { continue }
        $last = @(@($hist) | Where-Object { $_ -and "$($_.name)" -eq "$($j.name)" -and "$($_.status)" -ne 'running' -and "$($_.finishedUtc)".Trim() } |
                  Sort-Object { Get-PimUtcStamp $_.finishedUtc } -Descending) | Select-Object -First 1
        if ((Test-PimPlatformRetryDue -LastRun $last) -and (Get-PimUtcStamp $last.finishedUtc) -ge $cut) { $names.Add("$($j.name)") }
    }
    return @($names.ToArray())
}
function Set-PimPlatformStopWait {
    <# PLATFORM-EVENT-NOTICE-1 point 4: "a second stop waits for the normal turn". A run that is cut off never saves when its job is due next, so its
       slot stays in the past and the job would start again at every tick, without end. A job that Azure stopped twice or more in a row
       (Get-PimPlatformStopToWaitFor) carries platformWait = $true, and its next start is its normal turn; the daily full run starts once more an
       hour after its second stop (Get-PimPlatformNextStart, the same rule as the words on the Jobs page).
       -Save: the new time is stored, so the Jobs page shows it. -History was read a moment ago; before a time is moved it is read anew and decides
       alone. NEVER throws for one job: on a doubt the job stays as it is. #>
    param([object[]]$Jobs, [Parameter(Mandatory)][datetime]$NowUtc, [AllowNull()][object[]]$History = $null, [switch]$Save)
    $again = ($null -ne $History); $hist = $History
    if (-not $again) { $hist = @(); try { $hist = @(Get-PimJobRunHistory) } catch { $hist = @() } }
    $moved = New-Object System.Collections.Generic.List[object]
    $out = @(foreach ($j in @($Jobs)) {
        $stop = $null; $iv = 0; try { $iv = [int]$j.intervalMinutes } catch { $iv = 0 }
        if ($j -and $iv -gt 15) { try { $stop = Get-PimPlatformStopToWaitFor -Name "$($j.name)" -Runs $hist -IntervalMinutes $iv -Instance (Get-PimSchedulerInstance) } catch { $stop = $null } }
        if (-not $stop) { $j; continue }
        $e = $j.PSObject.Copy(); $e | Add-Member -NotePropertyName platformWait -NotePropertyValue $true -Force
        $next = if ($e.PSObject.Properties['nextRunUtc']) { Get-PimUtcStamp $e.nextRunUtc } else { $null }
        $open = @(@($hist) | Where-Object { $_ -and "$($_.name)" -eq "$($j.name)" -and "$($_.status)" -eq 'running' -and -not "$($_.finishedUtc)".Trim() }).Count
        $turn = Get-PimPlatformNextStart -Full:(Test-PimDailyFullRun -Job $e) -Stops $stop.stops -IntervalMinutes $iv -StartedUtc $stop.startedUtc -FinishedUtc $stop.finishedUtc -SlotUtc $next
        if (-not $open -and ($null -eq $next -or [Math]::Abs(($turn - $next).TotalSeconds) -gt 60)) {
            foreach ($kv in @(@('lastRunUtc', $stop.startedUtc), @('lastFinishedUtc', $stop.finishedUtc), @('nextRunUtc', $turn))) { $e | Add-Member -NotePropertyName $kv[0] -NotePropertyValue $kv[1].ToString('o') -Force }
            $moved.Add($e)
        }
        $e
    })
    if (-not $moved.Count) { return $out }
    if ($again) { return @(Set-PimPlatformStopWait -Jobs $Jobs -NowUtc $NowUtc -Save:$Save) }
    if ($Save) { [void](Save-PimSchedulerJobStamps -Jobs @($moved.ToArray()) -RanNames @($moved | ForEach-Object { "$($_.name)" }) -NowUtc $NowUtc) }
    Write-Host ("[scheduler] Azure stopped it more than once in a row, so it waits: {0}" -f (@($moved | ForEach-Object { "$($_.name) ($($_.nextRunUtc))" }) -join ', ')) -ForegroundColor DarkYellow
    return $out
}
function Get-PimTickJobOrder {
    <#
      PURE. UPLINK-SLOT-1: the order the scheduled block of a tick goes through its jobs -- the own-slot jobs (the uplink)
      FIRST, then every other job in its own order. The list itself is never changed (it is what the tick persists).
    #>
    param([object[]]$Jobs)
    $own = @(Get-PimOwnSlotJobTypes)
    $first = @(@($Jobs) | Where-Object { $_ -and ("$($_.type)".Trim().ToLowerInvariant() -in $own) })
    $rest  = @(@($Jobs) | Where-Object { -not ($_ -and ("$($_.type)".Trim().ToLowerInvariant() -in $own)) })
    return @($first + $rest)
}

# ---- COVERAGE-AFTER-COMMIT-1 (owner 2026-11-16) --------------------------------
# "and these gaps are old": the Overview said "Coverage check: 44 gap(s)" hours after the owner committed the gaps, because
# 'tenant-cache' and 'coverage' run every 720 min. A commit / queue-apply that APPLIED at least one change now writes ONE
# request (pim.Settings 'CoverageRefreshRequest' = { requestedUtc; reason; applied }); the due-now resolvers of the two jobs
# (registered in Start-PimScheduler.ps1) read it:
#   * 'tenant-cache' is due now while its last scheduled run finished BEFORE the request;
#   * 'coverage' is due now only once 'tenant-cache' finished AFTER the request (so it never compares an old cache), and
#     while its own last run finished before the request. No enabled 'tenant-cache' job = 'coverage' does not wait for it.
# Both are evaluated at the START of a tick, so the cache refresh and the coverage run land in two following ticks, in
# that order. A commit that applied nothing writes nothing (no extra Graph load). A request older than
# Get-PimCoverageRefreshMaxAgeHours is ignored (a job that keeps failing never stays "due now" for ever).
function Get-PimCoverageRefreshSettingName { 'CoverageRefreshRequest' }
function Get-PimCoverageRefreshMaxAgeHours { 24 }
function Request-PimCoverageRefreshAfterCommit {
    <#
      Best effort, NEVER throws: { ok; requested; error }. -Applied < 1 = nothing is written (requested = $false).
      -Writer: test seam (param($cs, $json)).
    #>
    param([int]$Applied = 0, [string]$Reason = '', [string]$ConnectionString = '', [datetime]$NowUtc = [datetime]::UtcNow, [scriptblock]$Writer = $null)
    if ($Applied -lt 1) { return [pscustomobject]@{ ok = $true; requested = $false; error = '' } }
    try {
        $json = ConvertTo-Json -Compress -InputObject ([ordered]@{
            requestedUtc = (Get-PimUtcStamp $NowUtc).ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
            reason = "$Reason"; applied = [int]$Applied })
        if (-not $Writer) {
            if (-not "$ConnectionString".Trim() -and "$($global:PIM_SqlConnectionString)".Trim()) { $ConnectionString = "$($global:PIM_SqlConnectionString)" }
            if (-not "$ConnectionString".Trim() -and (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue)) { try { $ConnectionString = "$(Get-PimSqlSettingsConnectionString)" } catch { } }
            if (-not "$ConnectionString".Trim()) { return [pscustomobject]@{ ok = $false; requested = $false; error = 'no SQL store' } }
            if (-not (Get-Command Set-PimSqlSetting -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ ok = $false; requested = $false; error = 'Set-PimSqlSetting is not loaded' } }
            $Writer = { param($cs, $j) Set-PimSqlSetting -ConnectionString $cs -Name (Get-PimCoverageRefreshSettingName) -ValueJson $j }
        }
        [void](& $Writer $ConnectionString $json)
        return [pscustomobject]@{ ok = $true; requested = $true; error = '' }
    } catch { return [pscustomobject]@{ ok = $false; requested = $false; error = "$($_.Exception.Message)" } }
}
function Test-PimCoverageRefreshDueNow {
    <#
      PURE. Is -Job ('tenant-cache' or 'coverage') due now because of -Request ({ requestedUtc })? -Jobs: the tick's job list
      (to read the tenant-cache job's stamps for 'coverage'). Any other type, no request, an unreadable or too old request,
      a disabled job = $false.
    #>
    param([AllowNull()][object]$Job, [object[]]$Jobs = @(), [AllowNull()][object]$Request, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($null -eq $Job -or $null -eq $Request) { return $false }
    $type = "$($Job.type)".Trim().ToLowerInvariant()
    if ($type -notin @('tenant-cache', 'coverage')) { return $false }
    if ($Job.PSObject.Properties['enabled'] -and -not [bool]$Job.enabled) { return $false }
    $req = $null; if ($Request.PSObject.Properties['requestedUtc']) { $req = Get-PimUtcStamp $Request.requestedUtc }
    if ($null -eq $req) { return $false }
    $now = Get-PimUtcStamp $NowUtc
    if ($req -gt $now.AddMinutes(5) -or $req -lt $now.AddHours(-1 * (Get-PimCoverageRefreshMaxAgeHours))) { return $false }
    $finOf = {
        param($j)
        $f = $null
        if ($j.PSObject.Properties['lastFinishedUtc']) { $f = Get-PimUtcStamp $j.lastFinishedUtc }
        if ($null -eq $f -and $j.PSObject.Properties['lastRunUtc']) { $f = Get-PimUtcStamp $j.lastRunUtc }
        $f
    }
    $own = & $finOf $Job
    if ($null -ne $own -and $own -ge $req) { return $false }   # already ran after the request
    if ($type -eq 'tenant-cache') { return $true }
    # 'coverage': wait for a tenant-cache run that finished after the request (when such a job is enabled)
    $tc = @(@($Jobs) | Where-Object { $_ -and "$($_.type)".Trim().ToLowerInvariant() -eq 'tenant-cache' -and -not ($_.PSObject.Properties['enabled'] -and -not [bool]$_.enabled) })
    if (-not $tc.Count) { return $true }
    foreach ($t in $tc) { $tf = & $finOf $t; if ($null -ne $tf -and $tf -ge $req) { return $true } }
    return $false
}
function Get-PimCoverageRefreshDueNow {
    <#
      The due-now resolver of 'tenant-cache' and 'coverage' (Start-PimScheduler.ps1). Reads the request once per tick clock
      (both resolvers of one tick share the read). NEVER throws: $false. -GetRequest: test seam.
    #>
    param([AllowNull()][object]$Job, [object[]]$Jobs = @(), [datetime]$NowUtc = [datetime]::UtcNow, [AllowNull()][scriptblock]$GetRequest = $null)
    try {
        $key = $NowUtc.ToUniversalTime().ToString('o')
        $req = $null
        if ($GetRequest) { $req = & $GetRequest }
        elseif ($script:PimCoverageRefreshReqCache -and "$($script:PimCoverageRefreshReqCache.key)" -eq $key) { $req = $script:PimCoverageRefreshReqCache.value }
        else {
            $cs = ''
            if ("$($global:PIM_SqlConnectionString)".Trim()) { $cs = "$($global:PIM_SqlConnectionString)" }
            elseif (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue) { $cs = "$(Get-PimSqlSettingsConnectionString)" }
            if ($cs -and (Get-Command Get-PimSqlSetting -ErrorAction SilentlyContinue)) { $req = Get-PimSqlSetting -ConnectionString $cs -Name (Get-PimCoverageRefreshSettingName) }
            $script:PimCoverageRefreshReqCache = @{ key = $key; value = $req }
        }
        if ($req -is [string]) { try { $req = $req | ConvertFrom-Json } catch { $req = $null } }
        return [bool](Test-PimCoverageRefreshDueNow -Job $Job -Jobs @($Jobs) -Request $req -NowUtc $NowUtc)
    } catch { return $false }
}

# ---- handler registry -----------------------------------------------------
function Register-PimJobHandler {
    param([Parameter(Mandatory)][string]$Type, [Parameter(Mandatory)][scriptblock]$Handler)
    $script:PimJobHandlers["$Type".ToLowerInvariant()] = $Handler
}
function Get-PimJobHandler { param([string]$Type) $script:PimJobHandlers["$Type".ToLowerInvariant()] }
function Get-PimJobHandlerTypes { @($script:PimJobHandlers.Keys) }

function Select-PimJobHandlers {
    # Worker-container scoping: keep ONLY the named job types, drop the rest. Lets one
    # image run as any subset of workers (manager+all-in-one, or split engine /
    # connector / delta-queue / discovery containers) purely via $env:PIM_SCHED_JOBS.
    # No filter (empty) = run everything.
    param([string[]]$Only)
    $keep = @($Only | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().ToLowerInvariant() })
    if ($keep.Count -eq 0) { $script:PimJobScope = $null; return @($script:PimJobHandlers.Keys) }
    # BUG-92: REMEMBER the scope, do not just delete the handlers.
    # Deleting alone left the dispatcher unable to tell "this worker is not supposed to run
    # that job" from "that job has no implementation" -- both surfaced as
    # no-handler-registered, which is recorded as status='failed'. On this deployment that put
    # SIX job types on the Overview permanently in red, including servicenow-intake for a
    # customer with no ServiceNow: "i see references to failed jobs including servicenow, i
    # dont have any servicenow". 390 of 863 recorded runs were this.
    # 🔑 Excluding a job by design and reporting it as broken must not be the same code path.
    $script:PimJobScope = $keep
    foreach ($t in @($script:PimJobHandlers.Keys)) { if ($t -notin $keep) { [void]$script:PimJobHandlers.Remove($t) } }
    return @($script:PimJobHandlers.Keys)
}

function Get-PimJobScope {
    # The job types this worker is scoped to run ($env:PIM_SCHED_JOBS), or $null for "all".
    if ($script:PimJobScope) { return @($script:PimJobScope) }
    return $null
}

# 🔴 BUG-112. The RUNNER knows its scope; the MANAGER renders the Jobs view. They are different
# processes -- on this deployment, different machines entirely: the jobs run from VisualCron on
# the management box out of the synced tree, while the GUI is a container. The Manager therefore
# has no $env:PIM_SCHED_JOBS of its own and could only INFER scope from run history, which is
# stale for any job whose cadence is 12-24h.
# So the runner PUBLISHES its scope to the shared store on every tick, and the Manager reads it.
# A fact, written once by the process that knows it, instead of guessed by the one that does not.
function Save-PimJobScopeToStore {
    param([string[]]$Scope)
    if (-not (Get-Command Set-PimSetting -ErrorAction SilentlyContinue)) { return }
    try {
        $payload = [ordered]@{
            scope      = @($Scope)          # empty array = this worker runs everything
            owner      = (Resolve-PimSchedulerOwner)
            updatedUtc = ([datetime]::UtcNow.ToString('o'))
        }
        Set-PimSetting -Name (Get-PimSchedulerSettingName -Base 'JobScope') -Value ($payload | ConvertTo-Json -Depth 4 -Compress)
    } catch {
        # Never let publishing telemetry break a tick -- the worst case is the GUI keeps
        # showing what it showed before.
        Write-Verbose "could not publish job scope: $($_.Exception.Message)"
    }
}

function Get-PimPersistedJobScope {
    # The scope the RUNNER last published, lower-cased. $null = unknown or "runs everything",
    # which both mean "do not suppress anything" -- the safe direction: a job wrongly shown as
    # failing is noise, but a REAL failure hidden because we guessed the scope is a defect.
    if (-not (Get-Command Get-PimSetting -ErrorAction SilentlyContinue)) { return $null }
    try {
        $raw = Get-PimSetting -Name 'JobScope'
        if (-not $raw) { return $null }
        # 🔴 B1-class (2026-09-10): Get-PimSetting returns the value ALREADY JSON-PARSED, so the
        # first parse threw on a PSCustomObject and this whole function returned $null from the
        # catch -- i.e. "this worker has no declared scope", which switches the Jobs view's
        # out-of-scope muting OFF for every job. The store was fine; the reader broke it.
        $o = if ($raw -is [string]) { "$raw" | ConvertFrom-Json } else { $raw }
        if ($o -is [string]) { $o = "$o" | ConvertFrom-Json }
        $s = @($o.scope | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim().ToLowerInvariant() })
        if ($s.Count -eq 0) { return $null }
        return $s
    } catch { return $null }
}

function Test-PimJobInScope {
    # BUG-92: is this job type this worker's responsibility at all? No scope set = run everything.
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Type)
    $scope = Get-PimJobScope
    if (-not $scope) { return $true }
    return ("$Type".Trim().ToLowerInvariant() -in $scope)
}

function Send-PimDigestJobMail {
    <#
      Deliver a digest job's mail (daily-summary / tier-report) and report ONLY what happened.
      ran=$true requires at least one mail actually handed over; no recipients, no mail path, or
      every send refused (kill switch, disabled email feature, allowlist, no sender) is ran=$false
      with the reason -- the old handlers counted a digest nobody received as a successful run.
    #>
    param([Parameter(Mandatory)][string]$Type, [Parameter(Mandatory)][hashtable]$Tokens, [string]$What = '', [object]$Result, [switch]$WhatIf,
          # MAIL-2 (framework §12.11): the tokens for ONE audience (soc|posture|manager) -- each recipient's blue button leads
          # to the page for their audience. Absent = -Tokens for everyone.
          [scriptblock]$TokensForAudience,
          # MAIL-2 item 3: files attached to every copy (the print-ready report when the report is set to 'PDF attached').
          [object[]]$Attachments = @())
    $rc = if (Get-Command Get-PimDigestRecipients -ErrorAction SilentlyContinue) { Get-PimDigestRecipients -Kind $Type } else { [pscustomobject]@{ recipients = @(); source = 'none' } }
    $rcpts = @(@($rc.recipients) | Where-Object { "$_".Trim() })
    if (-not $rcpts.Count) {
        return [pscustomobject]@{ ran=$false; noRecipients=$true; whatIf=[bool]$WhatIf; result=$Result
            detail=("{0} built ({1}) but NOT sent -- no recipients: add them under Settings > Alerting" -f $Type, $What) }
    }
    # MAIL-2 item 2: each recipient's Notifications (on/off per report) -- read at SEND time from SQL, so a switch in the GUI
    # applies to the next mail. A recipient with no stored preference gets everything, as before.
    $sel = $null
    if ((Get-Command Get-PimMailNotificationPrefsFromStore -ErrorAction SilentlyContinue) -and (Get-Command Select-PimNotificationRecipients -ErrorAction SilentlyContinue)) {
        $sel = Select-PimNotificationRecipients -Prefs (Get-PimMailNotificationPrefsFromStore) -Recipients $rcpts -Type $Type -Kind 'report'
        $offTxt = if (@($sel.skipped).Count) { " ({0} switched off in their notifications)" -f @($sel.skipped).Count } else { '' }
        $rcpts = @($sel.keep)
        if (-not $rcpts.Count) {
            return [pscustomobject]@{ ran=$false; noRecipients=$true; switchedOff=$true; whatIf=[bool]$WhatIf; result=$Result
                detail=("{0} built ({1}) but NOT sent -- every recipient has switched this report off{2}" -f $Type, $What, $offTxt) }
        }
    }
    $tokCache = @{}
    if (-not (Get-Command Send-PimNotifyMail -ErrorAction SilentlyContinue)) {
        return [pscustomobject]@{ ran=$false; whatIf=[bool]$WhatIf; result=$Result
            detail=("{0} built ({1}) but NOT sent -- the mail path (Send-PimNotifyMail) is not loaded in this process" -f $Type, $What) }
    }
    $sent = 0; $would = 0; $refused = New-Object System.Collections.Generic.List[string]
    foreach ($r in $rcpts) {
        $res = $null
        try {
            $tk = $Tokens
            if ($TokensForAudience) {
                $aud = 'manager'
                if ($sel -and $sel.prefs.ContainsKey("$r".Trim().ToLowerInvariant())) { $aud = "$($sel.prefs["$r".Trim().ToLowerInvariant()].audience)" }
                if (-not $tokCache.ContainsKey($aud)) { $tokCache[$aud] = (& $TokensForAudience $aud) }
                $tk = $tokCache[$aud]
            }
            # splatted: the offline suites stub Send-PimNotifyMail without -Attachments
            $sendArgs = @{ Type = $Type; Tokens = $tk; Recipient = "$r"; WhatIf = [bool]$WhatIf }
            if (@($Attachments | Where-Object { $_ }).Count) { $sendArgs['Attachments'] = @($Attachments | Where-Object { $_ }) }
            $res = Send-PimNotifyMail @sendArgs
        }
        catch { $res = @{ sent = $false; reason = "$($_.Exception.Message)" } }
        if ("$($res.sent)" -match '(?i)^true$') { $sent++ }
        elseif ("$($res.reason)" -eq 'whatif') { $would++ }
        else { $refused.Add(("{0}: {1}" -f $r, $res.reason)) }
    }
    $refTxt = if ($refused.Count) { " refused: " + ($refused.ToArray() -join '; ') } else { '' }
    if ($WhatIf) {
        return [pscustomobject]@{ ran=$false; whatIf=$true; result=$Result
            detail=("whatif:{0} -- would send to {1} of {2} recipient(s) ({3}){4}" -f $Type, $would, $rcpts.Count, $What, $refTxt) }
    }
    if ($sent -eq 0) {
        return [pscustomobject]@{ ran=$false; sent=0; recipients=$rcpts.Count; whatIf=$false; result=$Result
            detail=("{0} built ({1}) but NOT sent --{2}" -f $Type, $What, $refTxt) }
    }
    # MAIL-2 item 6: "last sent" for the central report view (Settings > Reports). Best-effort -- never fails the run.
    if (Get-Command Save-PimMailReportLastSent -ErrorAction SilentlyContinue) { Save-PimMailReportLastSent -Type $Type -Sent $sent -Recipients $rcpts.Count }
    return [pscustomobject]@{ ran=$true; sent=$sent; recipients=$rcpts.Count; whatIf=$false; result=$Result
        detail=("{0} sent={1}/{2} ({3}){4}" -f $Type, $sent, $rcpts.Count, $What, $refTxt) }
}

function Initialize-PimDefaultJobHandlers {
    # Wire handlers to the EXISTING logic where it's present; otherwise a clearly
    # logged no-op stub (so a tick never crashes and the gap is visible). Real engine
    # handlers are registered by the launcher/container as the REST engine matures.
    Register-PimJobHandler -Type 'reminders' -Handler {
        param($job,$now,$whatIf)
        # 🔴 HOLLOW JOB (found 2026-09-12). This reported ran=true with "upcoming=0 renew=0" on every
        # tick for as long as it existed: it read $global:PIM_LifecycleItems, which NOTHING sets, so
        # the calendar was always built over an empty list. "0 upcoming" was never a measurement.
        # Now the items come from the DESIRED rows in SQL (Get-PimLifecycleItemsFromStore): admin
        # OffboardDate (71.21: NOT a delete date -- PIM never deletes an account), plus any assignment row with an explicit
        # lifecycle date. Three honest outcomes: cannot read the store -> unimplemented; nothing in the
        # window -> ran=false "nothing due"; something due -> ran=true, and the 'expiring-access' alert
        # is raised (debounced daily) through the scheduler's notify path, to the Alerting recipients.
        if (-not (Get-Command Build-PimLifecycleCalendar -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ ran=$false; detail='no-handler:Build-PimLifecycleCalendar' } }
        if (-not (Get-Command Get-PimLifecycleItemsFromStore -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ ran=$false; detail='no-handler:Get-PimLifecycleItemsFromStore' } }
        $src = Get-PimLifecycleItemsFromStore -NowUtc $now
        if (-not $src.ok) {
            return [pscustomobject]@{ ran=$false; unimplemented=$true; whatIf=[bool]$whatIf
                detail=("unimplemented:reminders -- {0} (cannot answer, not 'nothing due')" -f $src.error) }
        }
        $horizon = 30
        $cal = Build-PimLifecycleCalendar -Items @($src.items) -NowUtc $now -HorizonDays $horizon -KeyField 'Id' -NotifyLog @{}
        $upcoming = @($cal.upcoming | Where-Object { [int]$_.daysLeft -ge 0 })
        $overdue  = @($cal.upcoming | Where-Object { [int]$_.daysLeft -lt 0 })
        $renewals = @($cal.renewals)
        $readTxt = (@($src.read.Keys | ForEach-Object { "$($_)=$($src.read[$_])" }) -join ' ')
        $bad = if ([int]$src.unparseable -gt 0) { " unparseable-dates=$($src.unparseable)" } else { '' }
        if (($upcoming.Count + $overdue.Count) -eq 0) {
            return [pscustomobject]@{ ran=$false; nothingDue=$true; whatIf=[bool]$whatIf; calendar=$cal
                detail=("nothing due -- {0} lifecycle date(s) in SQL, none within {1} days (rows read: {2}){3}" -f @($src.items).Count, $horizon, $readTxt, $bad) }
        }
        $alert = 'not-sent'; $mc = New-PimMailCount
        $lines = @(@($upcoming + $overdue) | Sort-Object { [int]$_.daysLeft } | Select-Object -First 12 | ForEach-Object {
            $it = $_.item
            "{0} {1}: {2} ({3} day(s))" -f "$($it.Kind)", "$($it.UserName)", ([datetime]$_.expiryUtc).ToUniversalTime().ToString('yyyy-MM-dd'), [int]$_.daysLeft })
        if ($whatIf) { $alert = 'whatif' }
        elseif (Get-Command Send-PimJobAlertViaNotify -ErrorAction SilentlyContinue) {
            # PIM 100.105: the alert table's rows -- the product works; the customer extends what is still needed. One row per date.
            $am = @{}; if (Get-Command Get-PimAlertMailArgs -ErrorAction SilentlyContinue) { $am = Get-PimAlertMailArgs -Command 'Send-PimJobAlertViaNotify' -Who 'Customer' -Status "Needs customer's action" `
                -Problem ("{0} access date(s) end within {1} days or have passed" -f ($upcoming.Count + $overdue.Count), $horizon) `
                -Todo 'Open the Accounts page and extend the dates that are still needed; the rest ends on its date' `
                -Findings @(@($upcoming + $overdue) | Sort-Object { [int]$_.daysLeft } | Select-Object -First 12 | ForEach-Object { @{ kind = $(if ([int]$_.daysLeft -lt 0) { 'Date has passed' } else { 'Ends soon' }); name = ("{0} {1}: {2} ({3} day(s))" -f "$($_.item.Kind)", "$($_.item.UserName)", ([datetime]$_.expiryUtc).ToUniversalTime().ToString('yyyy-MM-dd'), [int]$_.daysLeft) } }) }
            # MAIL-COUNT-TRUE-1: what went out, not "handled"
            $mc = Send-PimJobAlertCounted -Alert (@{ Event = 'expiring-access'; Title = ("{0} access lifecycle date(s) due within {1} days" -f ($upcoming.Count + $overdue.Count), $horizon); Detail = ($lines -join '; '); DebounceMinutes = 1440; LinkTab = 'accounts' } + $am)
            $alert = if ($mc.sent) { 'raised' } elseif ($mc.repeat) { 'raised earlier' } elseif ($mc.off) { 'switched off' } else { 'NOT raised' }
        }
        return (Complete-PimJobMailResult -Job 'reminders' -Count $mc -Result ([pscustomobject]@{ ran=$true; whatIf=[bool]$whatIf; calendar=$cal; upcoming=$upcoming.Count; overdue=$overdue.Count
            detail=("upcoming={0} overdue={1} renew={2} alert={3} -- from SQL ({4}){5}" -f $upcoming.Count, $overdue.Count, $renewals.Count, $alert, $readTxt, $bad) }))
    }
    Register-PimJobHandler -Type 'escalations' -Handler {
        param($job,$now,$whatIf)
        # 🔴 BUG-191 (§33.28) -- HOLLOW JOB, the same defect 'reminders' had. It read $global:PIM_LifecycleItems
        # (nothing sets it), resolved recipients through $global:PIM_LifecycleRecipientResolver (nothing sets it)
        # and kept its notify log in a process global (lost with every cron process) -- so it reported
        # ran=true "escalations-due=0" every hour over an empty list. Now:
        #   * items   -- the DESIRED rows in SQL (Get-PimLifecycleItemsFromStore), exactly as 'reminders';
        #   * log     -- pim.Settings['LifecycleEscalationLog'], so a stage is sent once and re-sent only on the
        #                policy's reminder interval, across processes;
        #   * send    -- Send-PimLifecycleEscalations with its default resolver (sponsor / Alerting recipients),
        #                every result READ; a stage that reached nobody FAILS the job instead of reading "done".
        # Cannot read the store -> unimplemented (cannot answer), never "nothing due".
        # 🔴 2.4.371 LIVE MAIL SAFETY (BUG-191 follow-up; 2.4.370 ran this hourly on ring 1, unattended):
        #   (a) it honours the Alerting event toggle 'expiring-access' (the same event the 'reminders' job and the
        #       Manager raise for this mail). OFF -> nothing is read, sent or recorded; the job succeeds, "event disabled".
        #   (b) the kill switch, the 'alerting.email' feature being off, a recipient not on the allowlist and no sender
        #       are DELIBERATE operator states (Test-PimMailHoldReason): reported as skipped with the reason, never a
        #       failed job, and the stage is NOT recorded -- it goes out once mail is enabled.
        #   (c) NO FIRST-RUN STORM. Until pim.Settings['LifecycleEscalationBaseline'] exists, the run records every stage
        #       that is ALREADY due as notified without sending (Add-PimLifecycleEscalationSeed), then writes the marker.
        #       After that only NEW stage transitions (and the capped reminder, PIM-Lifecycle.ps1) are mailed.
        #   One summary line per run (due / sent / skipped / seeded / failed), so the run is visible in the tick log --
        #   on ring 1 the 2.4.370 job printed nothing of its own.
        $say = { param([string]$t) Write-Host ("[scheduler] escalations: " + $t) }
        foreach ($fn in 'Build-PimLifecycleCalendar','Get-PimLifecycleItemsFromStore','Send-PimLifecycleEscalations','Get-PimLifecycleEscalationLog',
                        'Get-PimLifecycleEscalationBaseline','Add-PimLifecycleEscalationSeed','Test-PimMailHoldReason','Get-PimJobAlertingConfig') {
            if (-not (Get-Command $fn -ErrorAction SilentlyContinue)) { & $say "not run -- $fn is not loaded"; return [pscustomobject]@{ ran=$false; detail="no-handler:$fn" } }
        }
        # (a) the event toggle, read from the SAME pim.Settings['Alerting'] the Manager writes.
        $acs = $null
        if (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue) { try { $acs = Get-PimSqlSettingsConnectionString } catch { $acs = $null } }
        $acfg = Get-PimJobAlertingConfig -ConnectionString $acs
        $evOn = $true
        if ($acfg -and $acfg.events -is [System.Collections.IDictionary] -and $acfg.events.Contains('expiring-access')) { $evOn = [bool]$acfg.events['expiring-access'] }
        if (-not $evOn) {
            & $say "event disabled -- the Alerting event 'expiring-access' is OFF; nothing sent, nothing recorded"
            return [pscustomobject]@{ ran=$false; eventDisabled=$true; whatIf=[bool]$whatIf
                detail="event disabled -- the Alerting event 'expiring-access' is switched off, so no escalation mail is sent" }
        }
        $src = Get-PimLifecycleItemsFromStore -NowUtc $now
        if (-not $src.ok) {
            & $say "cannot answer -- $($src.error)"
            return [pscustomobject]@{ ran=$false; unimplemented=$true; whatIf=[bool]$whatIf
                detail=("unimplemented:escalations -- {0} (cannot answer, not 'nothing due')" -f $src.error) }
        }
        $logMap = $null
        try { $logMap = Get-PimLifecycleEscalationLog }
        catch { & $say 'FAILED -- the escalation log could not be read; nothing sent'; throw "[scheduler] escalations: the escalation log (pim.Settings 'LifecycleEscalationLog') could not be read, so NOTHING was sent -- sending without it would repeat every stage: $($_.Exception.Message)" }
        $baseline = $null
        try { $baseline = Get-PimLifecycleEscalationBaseline }
        catch { & $say 'FAILED -- the escalation baseline could not be read; nothing sent'; throw "[scheduler] escalations: the escalation baseline (pim.Settings 'LifecycleEscalationBaseline') could not be read, so NOTHING was sent -- without it a first run would mail every stage already due: $($_.Exception.Message)" }
        $cal = Build-PimLifecycleCalendar -Items @($src.items) -NowUtc $now -KeyField 'Id' -NotifyLog $logMap
        $due = @($cal.escalations)
        # (c) first run after the upgrade: baseline, do not mail.
        if ($null -eq $baseline) {
            $seed = Add-PimLifecycleEscalationSeed -Calendar $cal -NotifyLog $logMap
            if ($whatIf) {
                & $say ("whatif -- would seed the baseline: {0} already-due stage(s) would NOT be mailed" -f $seed.seeded)
                return [pscustomobject]@{ ran=$false; whatIf=$true; seeded=[int]$seed.seeded; calendar=$cal
                    detail=("whatif: baseline not yet seeded -- would record {0} already-due stage(s) without mailing them" -f $seed.seeded) }
            }
            try {
                Save-PimLifecycleEscalationLog -Log $seed.notifyLog -NowUtc $now
                Save-PimLifecycleEscalationBaseline -NowUtc $now -Seeded ([int]$seed.seeded)   # AFTER the log: a lost marker only re-seeds
            } catch { & $say 'FAILED -- the baseline could not be saved; nothing sent'; throw "[scheduler] escalations: the first-run baseline could NOT be saved, so NOTHING was sent (sending without it would mail every stage already due): $($_.Exception.Message)" }
            $d = ("baseline seeded: {0} already-due stage(s) not mailed -- from the next run only NEWLY due stages are mailed ({1} lifecycle date(s) in SQL)" -f $seed.seeded, @($src.items).Count)
            & $say ("due={0} sent=0 skipped=0 seeded={0} -- {1}" -f $seed.seeded, $d)
            return [pscustomobject]@{ ran=$true; seeded=[int]$seed.seeded; sent=0; calendar=$cal; whatIf=$false; detail=$d }
        }
        if (-not $due.Count) {
            & $say ("due=0 sent=0 skipped=0 seeded=0 -- nothing due ({0} lifecycle date(s) in SQL)" -f @($src.items).Count)
            return [pscustomobject]@{ ran=$false; nothingDue=$true; calendar=$cal; whatIf=[bool]$whatIf
                detail=("nothing due -- {0} lifecycle date(s) in SQL, no escalation stage crossed" -f @($src.items).Count) }
        }
        $send = Send-PimLifecycleEscalations -Calendar $cal -NotifyLog $logMap -WhatIf:$whatIf
        $sentN  = @($send.results | Where-Object { $_.sent }).Count
        $held   = @($send.results | Where-Object { (-not $_.sent) -and $_.PSObject.Properties['held'] -and $_.held })
        $failed = @($send.results | Where-Object { (-not $_.sent) -and -not ($_.PSObject.Properties['held'] -and $_.held) -and "$($_.reason)" -ne 'whatif' })
        if (-not $whatIf) {
            try { Save-PimLifecycleEscalationLog -Log $send.notifyLog -NowUtc $now }
            catch { & $say "FAILED -- $sentN sent but the log could not be saved"; throw "[scheduler] escalations: $sentN mail(s) sent, but the escalation log could NOT be saved -- the next run will send them AGAIN: $($_.Exception.Message)" }
        }
        $heldWhy = @($held | ForEach-Object { "$($_.reason)" } | Select-Object -Unique) -join ', '
        $detail = ("escalations-due={0} sent={1} skipped={2}{3} failed={4} -- from SQL" -f $due.Count, $sentN, $held.Count, $(if ($held.Count) { " ($heldWhy; not recorded, sent once mail is enabled)" } else { '' }), $failed.Count)
        if ($whatIf) { $detail = "whatif: $detail" }
        & $say ("due={0} sent={1} skipped={2} seeded=0 failed={3}{4}" -f $due.Count, $sentN, $held.Count, $failed.Count, $(if ($held.Count) { " (skipped: $heldWhy)" } else { '' }))
        if ($failed.Count -and -not $whatIf) {
            $why = @($failed | Select-Object -First 5 | ForEach-Object { "$($_.key)/$($_.symbol)$(if ($_.recipient) { " -> $($_.recipient)" }): $($_.reason)" }) -join '; '
            throw "[scheduler] escalations: $detail. Not delivered: $why"
        }
        if ($sentN -eq 0 -and $held.Count -and -not $whatIf) {
            return [pscustomobject]@{ ran=$false; skipped=$true; skippedReason=$heldWhy; held=$held.Count; sent=0; calendar=$cal; whatIf=$false; detail=$detail }
        }
        return [pscustomobject]@{ ran=$true; detail=$detail; calendar=$cal; sent=$sentN; held=$held.Count; whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'scheduled-creation' -Handler {
        param($job,$now,$whatIf)
        # §13 / #8 (2026-09-12). 🔴 THIS USED TO REPORT ran=true OVER NOTHING: it read a global
        # (PIM_ScheduledAdminRows) that no code in the product ever set, so every tick said
        # "create-due=0 tap-due=0" while future-dated admins were in fact created IMMEDIATELY by
        # delta-admins (the Admins provider ignored ProvisionDate).
        # 🔑 Now the Admins provider holds a row back until its ProvisionDate is due, and AdminTap
        # holds a TAP back until its lead window -- so creation needs no job of its own. This job is
        # the honest REPORT of what is waiting, read from SQL, and it creates nothing.
        if (Get-Command Get-PimScheduledAdminCreationReport -ErrorAction SilentlyContinue) {
            $rep = Get-PimScheduledAdminCreationReport -NowUtc $now
            if (-not $rep.ok) { return [pscustomobject]@{ ran=$false; detail="scheduled-creation: cannot report -- $($rep.reason)"; whatIf=[bool]$whatIf } }
            $next = if ($rep.next) { " next=$($rep.next.upn) at $(([datetime]$rep.next.provisionUtc).ToString('yyyy-MM-dd HH:mm')) UTC" } else { '' }
            return [pscustomobject]@{ ran=$true; reportOnly=$true; pending=@($rep.pending).Count; tapDeferred=@($rep.tapDeferred).Count
                detail=("scheduled-creation (report only; delta-admins creates each row when due): pending={0}{1} tap-deferred={2}" -f @($rep.pending).Count, $next, @($rep.tapDeferred).Count)
                whatIf=[bool]$whatIf }
        }
        return [pscustomobject]@{ ran=$false; unimplemented=$true; detail='unimplemented:scheduled-creation (the engine providers are not loaded on this worker)'; whatIf=[bool]$whatIf }
    }
    # #12 (2026-09-12): on-premises AD provisioning, applied only on a hybrid worker -- see
    # Invoke-PimHybridAdWorkerJob (PIM-HybridAd.ps1). On a host that cannot write AD it returns
    # unimplemented + requiresHybridWorker with the number of AD rows waiting; on a hybrid worker that is a FAILED run
    # (ConvertTo-PimHybridWorkerRefusal).
    Register-PimJobHandler -Type 'hybrid-ad-apply' -Handler {
        param($job,$now,$whatIf)
        if (-not (Get-Command Invoke-PimHybridAdWorkerJob -ErrorAction SilentlyContinue)) {
            return [pscustomobject]@{ ran=$false; unimplemented=$true; detail='unimplemented:hybrid-ad-apply (the on-premises AD part is not in this installation)'; whatIf=[bool]$whatIf }
        }
        # the same machine-wide AD-write lock the changes lane takes (Invoke-PimHybridAdWriteLocked) -- never both at once
        if (Get-Command Invoke-PimHybridAdWriteLocked -ErrorAction SilentlyContinue) { Invoke-PimHybridAdWriteLocked -Action { Invoke-PimHybridAdWorkerJob -NowUtc $now -WhatIf:$whatIf } }
        else { Invoke-PimHybridAdWorkerJob -NowUtc $now -WhatIf:$whatIf }
    }
    # §80.2: the PIM-for-AD replacement (PIM-HybridAdGroups.ps1) -- group mirror + JIT membership, hybrid worker only.
    Register-PimJobHandler -Type 'hybrid-ad-groups' -Handler {
        param($job,$now,$whatIf)
        if (-not (Get-Command Invoke-PimHybridAdGroupsJob -ErrorAction SilentlyContinue)) {
            return [pscustomobject]@{ ran=$false; unimplemented=$true; detail='unimplemented:hybrid-ad-groups (the on-premises AD part is not in this installation)'; whatIf=[bool]$whatIf }
        }
        # PIM 100.123 (lane adclean): with PIM-HybridAdCleanup.ps1 loaded the mirror is followed, under the same AD-write lock,
        # by the reviewed clean-up (report the old PIM groups; delete exactly the list a SuperAdmin approved).
        if ((Get-Command Invoke-PimHybridAdGroupsJobWithCleanup -ErrorAction SilentlyContinue) -and (Get-Command Invoke-PimHybridAdWriteLocked -ErrorAction SilentlyContinue)) {
            return (Invoke-PimHybridAdWriteLocked -Action { Invoke-PimHybridAdGroupsJobWithCleanup -NowUtc $now -WhatIf:$whatIf })
        }
        if (Get-Command Invoke-PimHybridAdWriteLocked -ErrorAction SilentlyContinue) { Invoke-PimHybridAdWriteLocked -Action { Invoke-PimHybridAdGroupsJob -NowUtc $now -WhatIf:$whatIf } }
        else { Invoke-PimHybridAdGroupsJob -NowUtc $now -WhatIf:$whatIf }
    }
    Register-PimJobHandler -Type 'hybrid-ad-sync' -Handler {
        param($job,$now,$whatIf)
        if (-not (Get-Command Invoke-PimHybridAdSyncJob -ErrorAction SilentlyContinue)) {
            return [pscustomobject]@{ ran=$false; unimplemented=$true; detail='unimplemented:hybrid-ad-sync (the on-premises AD part is not in this installation)'; whatIf=[bool]$whatIf }
        }
        # 'critical': every mirrored group except the per-server ones -- while the server lane runs (else all of them)
        Invoke-PimHybridAdSyncJob -NowUtc $now -WhatIf:$whatIf -Lane critical
    }
    Register-PimJobHandler -Type 'hybrid-ad-sync-servers' -Handler {
        param($job,$now,$whatIf)
        if (-not (Get-Command Invoke-PimHybridAdSyncJob -ErrorAction SilentlyContinue)) {
            return [pscustomobject]@{ ran=$false; unimplemented=$true; detail='unimplemented:hybrid-ad-sync-servers (the on-premises AD part is not in this installation)'; whatIf=[bool]$whatIf }
        }
        Invoke-PimHybridAdSyncJob -NowUtc $now -WhatIf:$whatIf -Lane servers
    }
    Register-PimJobHandler -Type 'hybrid-ad-changes' -Handler {
        param($job,$now,$whatIf)
        if (-not (Get-Command Invoke-PimHybridAdChangesJob -ErrorAction SilentlyContinue)) {
            return [pscustomobject]@{ ran=$false; unimplemented=$true; detail='unimplemented:hybrid-ad-changes (the on-premises AD part is not in this installation)'; whatIf=[bool]$whatIf }
        }
        Invoke-PimHybridAdChangesJob -NowUtc $now -WhatIf:$whatIf
    }
    Register-PimJobHandler -Type 'hybrid-ad-servers' -Handler {
        param($job,$now,$whatIf)
        if (-not (Get-Command Invoke-PimHybridAdServersJob -ErrorAction SilentlyContinue)) {
            return [pscustomobject]@{ ran=$false; unimplemented=$true; detail='unimplemented:hybrid-ad-servers (the on-premises AD part is not in this installation)'; whatIf=[bool]$whatIf }
        }
        # PIM 100.123 (lane adclean): with PIM-HybridAdServerDiscovery.ps1 loaded the job runs through the customer's discovery
        # filters, defines the groups of new servers in the OUs a SuperAdmin named, and does the approved clean-up's server step.
        if (Get-Command Invoke-PimHybridAdServersJobWithDiscovery -ErrorAction SilentlyContinue) { return (Invoke-PimHybridAdServersJobWithDiscovery -NowUtc $now -WhatIf:$whatIf) }
        Invoke-PimHybridAdServersJob -NowUtc $now -WhatIf:$whatIf
    }
    Register-PimJobHandler -Type 'verify-convergence' -Handler {
        param($job,$now,$whatIf)
        # The REAL handler is wired by tools/pim-scheduler/Start-PimScheduler.ps1, which is the
        # process that carries the engine + providers. Here (Manager-only host, offline tests) it
        # DECLARES itself unimplemented rather than recording a completed no-op -- BUG-114's rule,
        # and doubly so for the one job whose whole purpose is to be believed.
        [pscustomobject]@{ ran=$false; unimplemented=$true
            detail='unimplemented:verify-convergence (wired by Start-PimScheduler, which loads the engine providers)'
            whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'active-assignments-snapshot' -Handler {
        param($job,$now,$whatIf)
        # §70.1b option 2. The REAL handler is registered by tools/pim-scheduler/Start-PimScheduler.ps1
        # (Register-PimActiveAssignmentsSnapshotHandler, engine/_shared/PIM-ActiveAssignments.ps1). 🔒 It is
        # deliberately NOT wired here: the Manager calls this initializer too (Invoke-PimJobForceStart), and a
        # live 140-170 s tenant read on the Manager's one request loop is precisely the freeze this job removes.
        [pscustomobject]@{ ran=$false; unimplemented=$true
            detail='unimplemented:active-assignments-snapshot (wired by Start-PimScheduler; the Manager never runs the live read)'
            whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'emergency-override' -Handler {
        param($job,$now,$whatIf)
        # BUG-185. The REAL handler is registered by tools/pim-scheduler/Start-PimScheduler.ps1 (it needs the engine
        # providers and the Graph write path). Here (the Manager, offline tests) it declares itself unimplemented.
        [pscustomobject]@{ ran=$false; unimplemented=$true
            detail='unimplemented:emergency-override (wired by Start-PimScheduler, which loads the engine providers)'
            whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'drift-snapshot' -Handler {
        param($job,$now,$whatIf)
        # Drift page (2026-09-14). The REAL handler is registered by tools/pim-scheduler/Start-PimScheduler.ps1
        # (Register-PimDriftSnapshotHandler, engine/_shared/PIM-DriftSnapshot.ps1). 🔒 Deliberately NOT wired here: the Manager
        # initialises these handlers too, and a full engine plan over every scope on its one request loop is the freeze this removes.
        [pscustomobject]@{ ran=$false; unimplemented=$true
            detail='unimplemented:drift-snapshot (wired by Start-PimScheduler; the Manager never runs the drift plan)'
            whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'owner-review' -Handler {
        param($job,$now,$whatIf)
        # §79.7: the REAL handler is registered by tools/pim-scheduler/Start-PimScheduler.ps1 (Invoke-PimOwnerReviewJob).
        [pscustomobject]@{ ran=$false; unimplemented=$true
            detail='unimplemented:owner-review (wired by Start-PimScheduler)'
            whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'autoextend-report' -Handler {
        param($job,$now,$whatIf)
        # §83: the REAL handler is registered by tools/pim-scheduler/Start-PimScheduler.ps1 (Invoke-PimAutoExtendReportJob).
        [pscustomobject]@{ ran=$false; unimplemented=$true
            detail='unimplemented:autoextend-report (wired by Start-PimScheduler)'
            whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'mgmt-report' -Handler {
        param($job,$now,$whatIf)
        # MGMT-REPORT: the REAL handler is registered by tools/pim-scheduler/Start-PimScheduler.ps1 (Invoke-PimMgmtReportMonthlyJob).
        [pscustomobject]@{ ran=$false; unimplemented=$true
            detail='unimplemented:mgmt-report (wired by Start-PimScheduler)'
            whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'rfa-sync' -Handler {
        param($job,$now,$whatIf)
        # §82: the REAL handler is registered by tools/pim-scheduler/Start-PimScheduler.ps1 (Invoke-PimRfaSyncJob).
        [pscustomobject]@{ ran=$false; unimplemented=$true
            detail='unimplemented:rfa-sync (wired by Start-PimScheduler)'
            whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'company-review' -Handler {
        param($job,$now,$whatIf)
        # §82: the REAL handler is registered by tools/pim-scheduler/Start-PimScheduler.ps1 (Invoke-PimCompanyReviewJob).
        [pscustomobject]@{ ran=$false; unimplemented=$true
            detail='unimplemented:company-review (wired by Start-PimScheduler)'
            whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'access-review-cycle' -Handler {
        param($job,$now,$whatIf)
        # REQ-AR-2: the REAL handler is registered by tools/pim-scheduler/Start-PimScheduler.ps1 (Invoke-PimAccessReviewCycleJob).
        [pscustomobject]@{ ran=$false; unimplemented=$true
            detail='unimplemented:access-review-cycle (wired by Start-PimScheduler)'
            whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'licence-check' -Handler {
        param($job,$now,$whatIf)
        # GUARD-1: the REAL handler is registered by tools/pim-scheduler/Start-PimScheduler.ps1 (Invoke-PimLicenceCheckJob).
        [pscustomobject]@{ ran=$false; unimplemented=$true
            detail='unimplemented:licence-check (wired by Start-PimScheduler)'
            whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'audit-retention' -Handler {
        param($job,$now,$whatIf)
        # AUDIT-1.3: the REAL handler is registered by tools/pim-scheduler/Start-PimScheduler.ps1 (Invoke-PimAuditRetentionJob).
        [pscustomobject]@{ ran=$false; unimplemented=$true
            detail='unimplemented:audit-retention (wired by Start-PimScheduler)'
            whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'config-backup' -Handler {
        param($job,$now,$whatIf)
        # CONFIG-1.3: the REAL handler is registered by tools/pim-scheduler/Start-PimScheduler.ps1 (Invoke-PimConfigBackupJob).
        [pscustomobject]@{ ran=$false; unimplemented=$true
            detail='unimplemented:config-backup (wired by Start-PimScheduler)'
            whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'demo-baseline-restore' -Handler {
        param($job,$now,$whatIf)
        # s98.3: the REAL handler is registered by tools/pim-scheduler/Start-PimScheduler.ps1 (Invoke-PimDemoBaselineRestoreJob).
        [pscustomobject]@{ ran=$false; unimplemented=$true
            detail='unimplemented:demo-baseline-restore (wired by Start-PimScheduler)'
            whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'install-key' -Handler {
        param($job,$now,$whatIf)
        # §95.4: the REAL handler is registered by tools/pim-scheduler/Start-PimScheduler.ps1 (Invoke-PimInstallKeyJob).
        [pscustomobject]@{ ran=$false; unimplemented=$true
            detail='unimplemented:install-key (wired by Start-PimScheduler)'
            whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'policy-defaults' -Handler {
        param($job,$now,$whatIf)
        # PIM 100.93: the REAL handler is registered by tools/pim-scheduler/Start-PimScheduler.ps1 (Invoke-PimPolicyDefaultsJob) --
        # it reads Graph / ARM as the engine, which never runs on the Manager's request loop.
        [pscustomobject]@{ ran=$false; unimplemented=$true
            detail='unimplemented:policy-defaults (wired by Start-PimScheduler; the Manager only queues it)'
            whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'custom-extensions' -Handler {
        param($job,$now,$whatIf)
        # PIM-CUSTOM-EXT-1: the REAL handler is registered by tools/pim-scheduler/Start-PimScheduler.ps1 (Invoke-PimCustomExtensionsJob) --
        # it reads Graph as the engine, which never runs on the Manager's request loop.
        [pscustomobject]@{ ran=$false; unimplemented=$true
            detail='unimplemented:custom-extensions (wired by Start-PimScheduler; the Manager only queues it)'
            whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'workload-prereqs' -Handler {
        param($job,$now,$whatIf)
        # §97.1: the REAL handler is registered by tools/pim-scheduler/Start-PimScheduler.ps1 (Invoke-PimWorkloadPrereqSelfCheckJob) --
        # it reads Graph / ARM / Fabric as the engine, which never runs on the Manager's request loop.
        [pscustomobject]@{ ran=$false; unimplemented=$true
            detail='unimplemented:workload-prereqs (wired by Start-PimScheduler; the Manager only queues it)'
            whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'enrolled-tenants' -Handler {
        param($job,$now,$whatIf)
        # UPLINK-ENROL: the REAL handler is registered by tools/pim-scheduler/Start-PimScheduler.ps1 (Invoke-PimEnrolledTenantsJob).
        [pscustomobject]@{ ran=$false; unimplemented=$true
            detail='unimplemented:enrolled-tenants (wired by Start-PimScheduler)'
            whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'uplink' -Handler {
        param($job,$now,$whatIf)
        # §95.3: the REAL handler is registered by tools/pim-scheduler/Start-PimScheduler.ps1 (Invoke-PimUplinkJob).
        [pscustomobject]@{ ran=$false; unimplemented=$true
            detail='unimplemented:uplink (wired by Start-PimScheduler)'
            whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'licence-request' -Handler {
        param($job,$now,$whatIf)
        # §95.2: the REAL handler is registered by tools/pim-scheduler/Start-PimScheduler.ps1 (Invoke-PimLicenceRequestJob).
        [pscustomobject]@{ ran=$false; unimplemented=$true
            detail='unimplemented:licence-request (wired by Start-PimScheduler)'
            whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'pending-check' -Handler {
        param($job,$now,$whatIf)
        # §79.2: the REAL handler is registered by tools/pim-scheduler/Start-PimScheduler.ps1 (Invoke-PimPendingCheckJob).
        [pscustomobject]@{ ran=$false; unimplemented=$true
            detail='unimplemented:pending-check (wired by Start-PimScheduler)'
            whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'trust-check' -Handler {
        param($job,$now,$whatIf)
        # CUSTOMER-TRUST-LAYER-1: the REAL handler is registered by tools/pim-scheduler/Start-PimScheduler.ps1 (Invoke-PimCustomerTrustCheckJob).
        [pscustomobject]@{ ran=$false; unimplemented=$true
            detail='unimplemented:trust-check (wired by Start-PimScheduler)'
            whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'database-job-check' -Handler {
        param($job,$now,$whatIf)
        # DB-JOB-ALERT-1: the REAL handler is registered by tools/pim-scheduler/Start-PimScheduler.ps1 (Invoke-PimDbJobWatchJob).
        [pscustomobject]@{ ran=$false; unimplemented=$true
            detail='unimplemented:database-job-check (wired by Start-PimScheduler)'
            whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'azure-pim-only' -Handler {
        param($job,$now,$whatIf)
        # AZ-PIM-ONLY-1: the REAL handler is registered by tools/pim-scheduler/Start-PimScheduler.ps1 (Invoke-PimAzPimOnlyJob,
        # engine/_shared/PIM-AzurePimOnlyMode.ps1) -- it reads ARM, which never runs on the Manager's request loop.
        [pscustomobject]@{ ran=$false; unimplemented=$true
            detail='unimplemented:azure-pim-only (wired by Start-PimScheduler)'
            whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'target-check' -Handler {
        param($job,$now,$whatIf)
        # §79.1: the REAL handler is registered by tools/pim-scheduler/Start-PimScheduler.ps1 (Invoke-PimTargetCheckJob,
        # engine/_shared/PIM-TargetCheck.ps1) -- it reads ARM + Graph, which never runs on the Manager's request loop.
        [pscustomobject]@{ ran=$false; unimplemented=$true
            detail='unimplemented:target-check (wired by Start-PimScheduler; the Manager never runs the target check)'
            whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'coverage' -Handler {
        param($job,$now,$whatIf)
        # REQ-I + REQ-U (Coverage & gaps page). The REAL handler is registered by tools/pim-scheduler/Start-PimScheduler.ps1
        # (Invoke-PimCoverageJob, engine/coverage/PIM-Coverage.ps1). Deliberately NOT wired here: the Manager initialises these
        # handlers too, and the job reads Power BI / Graph, which never runs on the Manager's request loop.
        [pscustomobject]@{ ran=$false; unimplemented=$true
            detail='unimplemented:coverage (wired by Start-PimScheduler; the Manager never computes the coverage report)'
            whatIf=[bool]$whatIf }
    }
    Register-PimJobHandler -Type 'queue-apply' -Handler {
        param($job,$now,$whatIf)
        # 🔴 BUG-135 -- THIS HANDLER HAS NEVER APPLIED ANYTHING, AND SAID `ran=$true` EVERY 5 MINUTES.
        # It checked that Get-PimQueueApplyPlan was LOADED and returned success on the strength of
        # that. It never read pim.ChangeQueue, never built a plan, never wrote a row. Found while
        # tracing BUG-134: the same "a step that cannot work reports success" class, in the job an
        # operator is most likely to read as proof their commit was applied.
        # 🔑 WHAT ACTUALLY DRAINS WHAT, measured 2026-09-12 -- do not "repair" this by auto-applying:
        #   * The Manager's Commit writes desired state STRAIGHT to pim.Rows
        #     (Invoke-PimManagerSafeCommit). It does NOT use pim.ChangeQueue, so a delegation does
        #     not depend on this job -- the engine-delta scopes are what push pim.Rows to Entra.
        #   * pim.ChangeQueue is the DISCOVERY PROPOSAL inbox ("propose-don't-auto-map, never
        #     auto-delete"). Draining it automatically would auto-import every discovered scope --
        #     the exact behaviour the discovery design refuses. So the honest state of this job is
        #     "nothing to do here", NOT "applied".
        #   * Invoke-PimSqlCommit (PIM-SqlStore.ps1) is the drainer, and it has NO CALLERS.
        # Declared unimplemented via the BUG-114 pattern so it shows as a gap in the Jobs list
        # instead of a green tick. Wiring a reviewed drain is tracked separately -- it is a
        # behaviour change and needs the review UI, not a silent switch-on here.
        # ✅ §65 -- THIS NOW DRAINS, and what it drains is precisely defined:
        #   * ONLY Status='committed'. A 'pending' entry is one nobody selected, and applying it
        #     would be the auto-import the discovery design refuses -- BUG-135's rule, now carried
        #     by the schema instead of by this job refusing to do anything at all.
        #   * DesiredState entries land in pim.Rows (Invoke-PimSqlCommit).
        #   * Action entries are applied against the directory by the engine's own applier.
        # 🪤 STILL NEVER REPORT ran=$true ON A PATH THAT CANNOT WORK. Without SQL, or without the
        # drain loaded, this declares itself rather than counting a no-op as a success -- that
        # conflation IS BUG-134/BUG-135.
        if (-not (Get-Command Invoke-PimSqlCommit -ErrorAction SilentlyContinue)) {
            return [pscustomobject]@{ ran=$false; detail='no-handler:Invoke-PimSqlCommit' }
        }
        if (-not $global:PIM_SqlConnectionString) {
            return [pscustomobject]@{ ran=$false; unimplemented=$true
                detail='unimplemented:queue-apply -- no SQL connection string in this host, so the queue cannot be read (this is "cannot answer", not "nothing to do")'
                whatIf=[bool]$whatIf }
        }
        $cs = $global:PIM_SqlConnectionString
        $pending = $null
        try { $pending = @(Get-PimSqlQueue -ConnectionString $cs -Status 'pending').Count } catch { $pending = $null }

        if ($whatIf) {
            $c = $null
            try { $c = @(Get-PimSqlQueue -ConnectionString $cs -Status 'committed').Count } catch { $c = $null }
            return [pscustomobject]@{ ran=$false; whatIf=$true; pendingProposals=$pending; committed=$c
                detail="whatif:queue-apply -- would drain $c committed entr(ies); $pending awaiting operator commit" }
        }

        $ds = $null; $act = $null; $errDetail = ''
        # 'Scheduled jobs' is off: only the confirmed removals go on (Get-PimJobThatAlwaysGoesOn)
        $onlyRemovals = [bool]($job.PSObject.Properties['onlyRemovals'] -and $job.onlyRemovals)
        try { if (-not $onlyRemovals) { $ds = Invoke-PimSqlCommit -ConnectionString $cs -AppliedBy 'scheduler' } }
        catch { $errDetail = "desired-state drain failed: $($_.Exception.Message)" }
        if (Get-Command Invoke-PimQueueActionDrain -ErrorAction SilentlyContinue) {
            try { $act = Invoke-PimQueueActionDrain -ConnectionString $cs -AppliedBy 'scheduler' -OnlyRemovals:$onlyRemovals }
            catch { $errDetail = ("$errDetail action drain failed: $($_.Exception.Message)").Trim() }
        }

        $applied  = [int]$ds.applied  + [int]$act.applied
        $failed   = [int]$ds.failed   + [int]$act.failed
        $retrying = [int]$ds.retrying + [int]$act.retrying
        # §70.1b option 2: an ASSIGNMENT REVOKE that was actually applied makes the stored active-assignments
        # snapshot stale -- queue one refresh (deduped) so the Revoke tab catches up on a following tick instead of
        # waiting out the 2-hour cadence. Only revokes: a TAP reset or a session revoke changes no assignment.
        $revokesApplied = @(@($act.results) | Where-Object { $_ -and "$($_.outcome)" -eq 'applied' -and "$($_.type)" -in @('entra-role-revoke','group-assignment-revoke','azure-rbac-revoke','make-eligible','make-eligible-undo') }).Count
        # DELEGATION-SCOPE-1 split cadence (owner 2026-11-11): the snapshot reads Azure only nightly -- PIM changing an Azure
        # assignment (a committed PIM-Assignments-Azure-Resources row, an applied Azure revoke) sets the 'refresh Azure' mark
        # so the next runs read Azure again (Request-PimActiveAssignmentsAzureRefresh), and queues one snapshot run.
        $azChanged = @(@($ds.results) | Where-Object { $_ -and "$($_.outcome)" -eq 'applied' -and "$($_.entity)" -eq 'PIM-Assignments-Azure-Resources' }).Count +
                     @(@($act.results) | Where-Object { $_ -and "$($_.outcome)" -eq 'applied' -and ("$($_.type)" -eq 'azure-rbac-revoke' -or ("$($_.type)" -in @('make-eligible', 'make-eligible-undo') -and "$($_.kind)" -eq 'azure-rbac')) }).Count
        if ($azChanged -gt 0 -and (Get-Command Request-PimActiveAssignmentsAzureRefresh -ErrorAction SilentlyContinue)) {
            $azm = Request-PimActiveAssignmentsAzureRefresh -ConnectionString $cs -Reason "queue-apply:azure-changes-applied=$azChanged"
            if (-not $azm.ok) { Write-Warning "[scheduler] could not set the 'refresh Azure' mark after $azChanged Azure change(s): $($azm.error)" }
            if ($revokesApplied -eq 0) {
                try { [void](Add-PimJobTrigger -Type 'active-assignments-snapshot' -Scope 'All' -Reason "queue-apply:azure-changes-applied=$azChanged") }
                catch { Write-Warning "[scheduler] could not queue an active-assignments refresh after $azChanged Azure change(s): $($_.Exception.Message)" }
            }
        }
        if ($revokesApplied -gt 0) {
            try { [void](Add-PimJobTrigger -Type 'active-assignments-snapshot' -Scope 'All' -Reason "queue-apply:revokes-applied=$revokesApplied") }
            catch { Write-Warning "[scheduler] could not queue an active-assignments refresh after $revokesApplied applied revoke(s): $($_.Exception.Message)" }
        }
        # AR-ENGINE-1 (3.0.71): the Manager shows access reviews from the engine's record (tenant-cache kind 'access-reviews'),
        # so an APPLIED decision / reviewer change queues one refresh of that record only (scope 'access-reviews', deduped)
        # -- the page shows the decision on a following tick instead of after the 12-hour tenant-cache cadence.
        $arApplied = @(@($act.results) | Where-Object { $_ -and "$($_.outcome)" -eq 'applied' -and "$($_.type)" -in @('access-review-decision','access-review-reviewers') }).Count
        if ($arApplied -gt 0) {
            try { [void](Add-PimJobTrigger -Type 'tenant-cache' -Scope 'access-reviews' -Reason "queue-apply:access-review-actions-applied=$arApplied" -JobName 'tenant-cache') }
            catch { Write-Warning "[scheduler] could not queue an access-review record refresh after $arApplied applied access-review action(s): $($_.Exception.Message)" }
        }
        # COVERAGE-AFTER-COMMIT-1 (owner 2026-11-16): >= 1 applied change = 'tenant-cache' then 'coverage' due now on the
        # following ticks (Request-PimCoverageRefreshAfterCommit). 0 applied = nothing. Best effort: never fails the apply.
        if ($applied -gt 0) {
            try {
                $covReq = Request-PimCoverageRefreshAfterCommit -Applied $applied -ConnectionString $cs -Reason "queue-apply:applied=$applied"
                if (-not $covReq.ok) { Write-Warning "[scheduler] the coverage refresh after $applied applied change(s) was not requested: $($covReq.error)" }
            } catch { Write-Warning "[scheduler] the coverage refresh after $applied applied change(s) was not requested: $($_.Exception.Message)" }
        }
        # 🔑 A FAILED ENTRY IS REPORTED, NOT SWALLOWED. The whole point of §65.8 is that a queued
        # action whose failure nobody sees is worse than a synchronous one that throws.
        # JOB-SAYS-WHAT-FAILED-1: a list that could not be carried out = the job failed. A change that was refused for good = a warning, and it is named.
        $sum = "queue-apply: applied=$applied failed=$failed retrying=$retrying; $pending awaiting operator commit"
        if ($errDetail) { throw "The list of confirmed changes could not be read or carried out, so what is on it still waits: $errDetail ($sum)" }
        $left = @(@(@($ds.results) + @($act.results)) | Where-Object { $_ -and "$($_.outcome)" -in @('failed', 'unrecorded', 'committed', 'held') })
        $name = { param($x) if ($x.PSObject.Properties['what'] -and "$($x.what)".Trim()) { "$($x.what)" } else { "$($x.entity) $($x.key)" } }
        $lines = @($left | Select-Object -First 5 | ForEach-Object {
            $why = if ($_.PSObject.Properties['detail'] -and "$($_.detail)".Trim()) { "$($_.detail)" } else { "$($_.error)" }
            if ($why.Length -gt 300) { $why = $why.Substring(0, 300) + '...' }
            "$(& $name $_) ($(switch ("$($_.outcome)") { 'committed' { 'tried again' } 'held' { 'on hold' } default { 'not done' } }): $why)" })
        if ($left.Count -gt 5) { $lines += "and $($left.Count - 5) more" }
        $o = [pscustomobject]@{ ran=$true; applied=$applied; failed=$failed; retrying=$retrying
            pendingProposals=$pending
            detail=($sum + $(if ($lines.Count) { " -- $($lines -join '; ')" } else { '' }))
            whatIf=$false }
        $bad = @($left | Where-Object { "$($_.outcome)" -in @('failed', 'unrecorded') })
        if ($bad.Count) {
            $names = @($bad | Select-Object -First 5 | ForEach-Object { & $name $_ }); if ($bad.Count -gt 5) { $names += "and $($bad.Count - 5) more" }
            $o | Add-Member -NotePropertyMembers ([ordered]@{ warning = $true; warningKind = 'change-not-done'
                warningSummary = "PIM Manager could not carry out: $($names -join '; '). The reason is with the change in Pending changes, where it can be started again." })
        }
        $o
    }
    # (1) Daily summary of delegation/assignment changes -- read this month's audit jsonl,
    # fold into a 24h digest, render + send to the configured digest recipients.
    # 🔴 HOLLOW (found 2026-09-12): it read only output/audit/*.jsonl, a FILE the hosted runtime never
    # writes (the audit trail is pim.AuditEvents), and sent to $global:PIM_DigestRecipients, which
    # nothing sets -- so it recorded ran=true, "changes=0 recipients=0", every day, and never mailed.
    # Now: events from the SQL audit trail, a Manager commit counted by what it changed, recipients
    # from pim.Settings['Alerting']. ran=true only when a digest was actually handed to the mailer.
    $script:PimDailySummaryCore = {
        param($job,$now,$whatIf)
        if (-not (Get-Command Get-PimDailySummary -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ ran=$false; detail='no-handler:Get-PimDailySummary' } }
        if (-not (Get-Command Get-PimDailySummaryEventsFromStore -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ ran=$false; detail='no-handler:Get-PimDailySummaryEventsFromStore' } }
        $src = Get-PimDailySummaryEventsFromStore -NowUtc $now
        if (-not $src.ok) {
            return [pscustomobject]@{ ran=$false; unimplemented=$true; whatIf=[bool]$whatIf
                detail=("unimplemented:daily-summary -- {0} (cannot answer, not 'nothing due')" -f $src.error) }
        }
        # MAIL-2 / §100.5: the DAILY CHANGES report -- one row per changed row (before -> after), safety events too, risky first.
        $rep = if (Get-Command Get-PimDailyChangesReport -ErrorAction SilentlyContinue) { Get-PimDailyChangesReport -Events @($src.events) -NowUtc $now } else { $null }
        $sum = if ($rep) { $rep.summary } else { Get-PimDailySummary -Events @($src.events) -NowUtc $now }
        $total = if ($rep) { [int]$rep.total } else { [int]$sum.totalChanges }
        if ($total -eq 0) {
            return [pscustomobject]@{ ran=$false; nothingDue=$true; whatIf=[bool]$whatIf; summary=$sum
                detail=("nothing due -- 0 delegation/assignment changes in the last 24h ({0} audit event(s) read from {1})" -f @($src.events).Count, $src.source) }
        }
        $tl = "$($global:PIM_TenantLabel)"
        if (-not $rep) {
            return (Send-PimDigestJobMail -Type 'daily-summary' -WhatIf:$whatIf -Result $sum -Tokens (ConvertTo-PimDailySummaryTokens -Summary $sum -TenantLabel $tl) `
                        -What ("changes={0} (admins={1} delegations={2} removals={3}; {4} audit event(s) from {5})" -f $sum.totalChanges, @($sum.admins).Count, @($sum.delegations).Count, @($sum.removals).Count, @($src.events).Count, $src.source))
        }
        $base = if (Get-Command Get-PimPortalBaseUrl -ErrorAction SilentlyContinue) { Get-PimPortalBaseUrl } else { '' }
        $envI = if (Get-Command Get-PimMailEnvironmentInfo -ErrorAction SilentlyContinue) { Get-PimMailEnvironmentInfo -PortalBase $base } else { @{} }
        # MAIL-2 item 3: 'PDF attached' -> the report as a PDF (PIM-ReportPdf.ps1: page numbers, date and environment on every page).
        # SUPERSEDED (3.1.97): a print-ready HTML page was attached.
        $att = @(); $pdfNote = ''
        $prefs = if (Get-Command Get-PimMailNotificationPrefsFromStore -ErrorAction SilentlyContinue) { Get-PimMailNotificationPrefsFromStore } else { $null }
        if ($prefs -and "$($prefs.reports['daily-summary'].attach)" -eq 'pdf') {
            $pdf = New-PimReportPdfAttachment -Payload (Get-PimDailyChangesPdfPayload -Report $rep) -BaseName 'daily-changes' -Environment $envI -HomeUrl $base -NowUtc $now
            $att = @($pdf.attachments); if ($pdf.note) { $pdfNote = "; $($pdf.note)" }
        }
        $dcRep = $rep; $dcTl = $tl; $dcBase = $base; $dcEnv = $envI
        # no GetNewClosure: a closure is bound to a new module scope and cannot see functions loaded into PIM-Functions.psm1;
        # the block runs inside Send-PimDigestJobMail, which this handler calls, so the dc* variables resolve by scope.
        $tfa = { param($aud) ConvertTo-PimDailyChangesTokens -Report $dcRep -TenantLabel $dcTl -Audience $aud -PortalBase $dcBase -Environment $dcEnv }
        return (Send-PimDigestJobMail -Type 'daily-summary' -WhatIf:$whatIf -Result $sum -Tokens (& $tfa 'manager') -TokensForAudience $tfa -Attachments $att `
                    -What ("changes={0} risky={1} people={2} (admins={3} delegations={4} removals={5}; {6} audit event(s) from {7}{8})" -f $rep.total, @($rep.risky).Count, $rep.actorCount, @($sum.admins).Count, @($sum.delegations).Count, @($sum.removals).Count, @($src.events).Count, $src.source, $pdfNote))
    }
    # §100.57: the Get Started reminder (MAIL-2 item 8) is no longer sent by this job -- it is part of the pending-actions
    # reminder the TICK sends (PIM-PendingReminders.ps1, Invoke-PimPendingReminder), so a Get Started step is never mailed
    # twice and the cadence follows the PendingReminders setting.
    Register-PimJobHandler -Type 'daily-summary' -Handler {
        param($job,$now,$whatIf)
        # ONE-SENDER-1 point D (Invardia 2026-11-25): the DAILY Graph probe of every sending identity rides on this daily job
        # (no new job, no standing loop) -- pim.Settings 'MailSenderProbe'; never fatal, never in -WhatIf
        if (-not $whatIf -and (Get-Command Invoke-PimMailSenderProbeScheduled -ErrorAction SilentlyContinue)) { try { [void](Invoke-PimMailSenderProbeScheduled -NowUtc $now -Force) } catch { Write-Warning "[scheduler] the sender check did not run: $($_.Exception.Message)" } }
        return (& $script:PimDailySummaryCore $job $now $whatIf)
    }
    # (2) Tier 0/1 report. 🔴 HOLLOW (found 2026-09-12): it read $global:PIM_TierReportAssignments
    # and $global:PIM_TierReportRecipients, which nothing sets -- "users=0 recipients=0", ran=true.
    # Now: admin -> PIM group assignments from SQL with each grant's tier/level from its definition
    # row and its live state from the verify-convergence result; recipients from Alerting.
    Register-PimJobHandler -Type 'tier-report' -Handler {
        param($job,$now,$whatIf)
        if (-not (Get-Command Get-PimTierZeroOneReport -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ ran=$false; detail='no-handler:Get-PimTierZeroOneReport' } }
        $rows = @(); $srcTxt = 'injected'; $liveTxt = ''; $calc = $null
        if ($null -ne $global:PIM_TierReportAssignments) { $rows = @($global:PIM_TierReportAssignments) }
        else {
            if (-not (Get-Command Get-PimTierReportAssignmentsFromStore -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ ran=$false; detail='no-handler:Get-PimTierReportAssignmentsFromStore' } }
            $src = Get-PimTierReportAssignmentsFromStore
            if (-not $src.ok) {
                return [pscustomobject]@{ ran=$false; unimplemented=$true; whatIf=[bool]$whatIf
                    detail=("unimplemented:tier-report -- {0} (cannot answer, not 'nothing due')" -f $src.error) }
            }
            $rows = @($src.rows); $srcTxt = "SQL PIM-Assignments-Admins rows=$($src.read)"
            $notLive = @($rows | Where-Object { "$($_.Live)" -eq 'not-deployed' }).Count
            $liveTxt = if ($src.live -and "$($src.live.checkedUtc)".Trim()) { "; live verified $($src.live.checkedUtc) unconverged=$($src.live.unconverged) not-deployed-grants=$notLive" } else { "; live: no convergence result yet" }
        }
        # TIER-REPORT-TRUE-1 (3.1.116): the same calculation as Reports > Tier impact, with what is not known. A list a launcher hands in
        # holds direct memberships only: who is in it is true, "nobody" is not.
        if ($srcTxt -eq 'injected') {
            $calc = [pscustomobject]@{ ok = $true; rows = @(Get-PimTierZeroOneReport -Assignments $rows); complete = $false; notKnown = [string[]]@('This report was made from a list of direct memberships. Access through a group in a group is not in it.'); error = '' }
        } else {
            $calc = Get-PimTierReportFromStore -NowUtc $now
            # the calculation could not be made: the mail still goes out and says so (rows = the direct memberships, as far as they were read)
            if (-not $calc.ok) { $calc = [pscustomobject]@{ ok = $true; rows = @(Get-PimTierZeroOneReport -Assignments $rows); complete = $false; notKnown = [string[]]@(@($calc.notKnown) + 'Access through a group in a group is not in this report.'); error = "$($calc.error)" } }
        }
        $rep = @($calc.rows)
        if ($rows.Count -eq 0 -and $rep.Count -eq 0) {
            return [pscustomobject]@{ ran=$false; nothingDue=$true; whatIf=[bool]$whatIf
                detail=("nothing due -- no admin assignments to report ({0})" -f $srcTxt) }
        }
        $trKnown = @{ Complete = [bool]$calc.complete; NotKnown = @($calc.notKnown) }
        if (-not $calc.complete) { $liveTxt += "; not known: $(@($calc.notKnown).Count) part(s)" }
        $t0 = @($rep | Where-Object { [int]$_.highestTier -eq 0 }).Count
        # MAIL-2: the designed report per audience, and the report as a PDF when it is set to 'PDF attached'.
        $trTfa = $null; $trAtt = @(); $trNote = ''
        if (Get-Command ConvertTo-PimTierReportDesignedTokens -ErrorAction SilentlyContinue) {
            $trRep = $rep; $trTl = "$($global:PIM_TenantLabel)"; $trNow = $now
            $trBase = if (Get-Command Get-PimPortalBaseUrl -ErrorAction SilentlyContinue) { Get-PimPortalBaseUrl } else { '' }
            $trEnv = if (Get-Command Get-PimMailEnvironmentInfo -ErrorAction SilentlyContinue) { Get-PimMailEnvironmentInfo -PortalBase $trBase } else { @{} }
            $trTfa = { param($aud) ConvertTo-PimTierReportDesignedTokens @trKnown -Report $trRep -TenantLabel $trTl -Audience $aud -PortalBase $trBase -Environment $trEnv -NowUtc $trNow }
            $trPrefs = if (Get-Command Get-PimMailNotificationPrefsFromStore -ErrorAction SilentlyContinue) { Get-PimMailNotificationPrefsFromStore } else { $null }
            if ($trPrefs -and "$($trPrefs.reports['tier-report'].attach)" -eq 'pdf') {
                $trPdf = New-PimReportPdfAttachment -Payload (Get-PimTierReportPdfPayload -Report $trRep @trKnown) -BaseName 'tier-report' -Environment $trEnv -HomeUrl $trBase -NowUtc $trNow
                $trAtt = @($trPdf.attachments); if ($trPdf.note) { $trNote = "; $($trPdf.note)" }
            }
        }
        $trTokens = if ($trTfa) { & $trTfa 'manager' } else { ConvertTo-PimTierReportTokens @trKnown -Report $rep -TenantLabel "$($global:PIM_TenantLabel)" }
        $trArgs = @{}; if ($trTfa) { $trArgs['TokensForAudience'] = $trTfa; $trArgs['Attachments'] = $trAtt }
        return (Send-PimDigestJobMail -Type 'tier-report' -WhatIf:$whatIf -Result $rep @trArgs `
                    -Tokens $trTokens `
                    -What ("users={0} (T0={1} T1={2}) from {3}{4}{5}" -f $rep.Count, $t0, ($rep.Count - $t0), $srcTxt, $liveTxt, $trNote))
    }
    # (4) ServiceNow intake poll -- read the store-and-forward drop store, route each
    # pending record (approve -> approval request/mail; auto-apply -> change queue). The
    # poll itself never mutates; routing decisions are returned for the caller/engine to apply.
    Register-PimJobHandler -Type 'servicenow-intake' -Handler {
        param($job,$now,$whatIf)
        # 🔴 BUG-211 (§33.28): this polled a JSONL FILE and returned ran=$true with routing decisions NOTHING acted on.
        # Invoke-PimIntakeProcess (PIM-Notifications.ps1) reads the SQL drop store (pim.Settings 'IntakeRequests'),
        # turns every accepted request into a PENDING, de-duplicated proposal in pim.ChangeQueue (never auto-committed),
        # marks every record with its outcome, and THROWS when the store or the queue cannot be reached.
        if (-not (Get-Command Invoke-PimIntakeProcess -ErrorAction SilentlyContinue)) { return [pscustomobject]@{ ran=$false; unimplemented=$true; detail='unimplemented:servicenow-intake (PIM-Notifications.ps1 is not loaded on this worker)'; whatIf=[bool]$whatIf } }
        if ((Get-Command Test-PimIntakeConfigured -ErrorAction SilentlyContinue) -and -not (Test-PimIntakeConfigured)) {
            return [pscustomobject]@{ ran=$false; outOfScope=$true; detail='ServiceNow intake is not enabled (setting IntakeEnabled)'; whatIf=[bool]$whatIf }
        }
        $r = Invoke-PimIntakeProcess -NowUtc $now -WhatIf:$whatIf
        $r | Add-Member -NotePropertyName whatIf -NotePropertyValue ([bool]$whatIf) -Force
        return $r
    }
    # Tenant-list cache refresh. The real refresher (Invoke-PimTenantListRefresh)
    # lives in tools/pim-manager/_tenantSync.ps1; the scheduler launcher dot-sources
    # it so this default handler drives it. When it isn't loaded (e.g. a worker that
    # doesn't carry the Manager files, or the offline unit tests) the handler is a
    # clearly-logged no-op -- a tick never crashes and the gap is visible.
    Register-PimJobHandler -Type 'tenant-cache' -Handler {
        param($job,$now,$whatIf)
        if (-not (Get-Command Invoke-PimTenantListRefresh -ErrorAction SilentlyContinue)) {
            # BUG-114: as above -- declare it, or it records as a completed no-op.
            return [pscustomobject]@{ ran=$false; unimplemented=$true; detail='unimplemented:tenant-cache (dot-source tools/pim-manager/_tenantSync.ps1 to wire Invoke-PimTenantListRefresh)'; whatIf=[bool]$whatIf }
        }
        # WhatIf = intent only; the live refresh writes the per-instance cache files.
        if ($whatIf) { return [pscustomobject]@{ ran=$true; detail='tenant-cache refresh (whatif: no write)'; whatIf=$true } }
        # WEB-GRAPH-MIN-1 (3.0.69): the web app queues this job (Refresh lists, an admin "Import"); a trigger scoped
        # 'admin-import' reads only the accounts asked for. Any other scope = every list.
        $tcScope = if ($job -and $job.PSObject.Properties['scope'] -and "$($job.scope)".Trim()) { "$($job.scope)".Trim() } else { 'All' }
        $r = if ((Get-Command Invoke-PimTenantListRefresh).Parameters.ContainsKey('Scope')) { Invoke-PimTenantListRefresh -Quiet -Scope $tcScope } else { Invoke-PimTenantListRefresh -Quiet }
        $counts = @()
        if ($r.results) { foreach ($k in $r.results.Keys) { $counts += ("{0}={1}" -f $k, $(if (-not $r.results[$k].ok) { 'ERR' } elseif ($r.results[$k].skipped) { 'skipped' } else { $r.results[$k].count })) } }
        if ($r.ok) {
            return [pscustomobject]@{ ran=$true; detail=("tenant-cache refreshed " + ($counts -join ' ')); result=$r; whatIf=$false }
        }
        # Another refresh holding the single-flight lock is a skip; anything else is a FAILED refresh (IMP-49 b:
        # it used to read ok when every step had failed, and was then recorded as a skip).
        if ("$($r.reason)" -eq 'in-progress') { return [pscustomobject]@{ ran=$false; detail='tenant-cache refresh skipped: another refresh is in progress'; result=$r; whatIf=$false } }
        throw ("[scheduler] tenant-cache refresh FAILED: " + ("$($r.reason)").Trim() + " (" + ($counts -join ' ') + ")")
    }
    # 🔒 msp-pull IS NOT A TICK JOB (operator 2026-09-18, the pull cadence). The managed tenant's pull is its OWN Container
    # Apps job (ca-pim-downlink-s6, tools/pim-engine/downlink-job-entry.ps1) with its own cadence, set in the Manager's Job
    # schedule (DownlinkSchedule, PIM-JobCadence.ps1). This row only exists in the catalog; the tick must never run a
    # second pull, and must never record one as done. It records a SKIP that names where the pull really runs.
    Register-PimJobHandler -Type 'msp-pull' -Handler {
        param($job,$now,$whatIf)
        [pscustomobject]@{ ran=$false; outOfScope=$true; whatIf=[bool]$whatIf
            detail='not run by the scheduler tick: the managed-tenant pull is its own job (ca-pim-downlink-s6, the Data Definition Updater); its cadence, last result and Run pull now are on the Job schedule page (Managed-tenant pull)' }
    }
    foreach ($t in 'engine-delta','engine-full') {
        Register-PimJobHandler -Type $t -Handler {
            param($job,$now,$whatIf)
            # The container/launcher registers the real engine handler; until then,
            # the runner records intent (incl. the -Scope phase) rather than touching the
            # legacy entrypoints. Real handler: PIM-Engine -Scope $job.scope -Mode Delta.
            $scope = if ($job.PSObject.Properties['scope']) { "$($job.scope)" } else { 'All' }
            # 🔴 BUG-114 -- `unimplemented` is a FOURTH outcome, and it must say so.
            # This placeholder returns ran=$false, and the dispatcher sets ok=$true because the
            # DISPATCH succeeded -- so before this flag the record was status='completed' and the
            # Jobs view rendered it as amber **"no-op"**. That is the single most misleading word
            # available: "no-op" means "there was nothing to do", which is the answer an operator
            # most wants to be true, while the truth is "nobody has implemented this". A daily
            # full-reconcile said "no-op" for months and looked healthy doing it.
            [pscustomobject]@{ ran=$false; unimplemented=$true; detail="unimplemented:$($job.type) scope=$scope (no real handler registered on this worker)"; whatIf=[bool]$whatIf }
        }
    }
    # discovery: a default handler that drives the REAL sweep (Invoke-PimDiscoveryJobSweep)
    # via the seam wired by Register-PimDiscoveryHandler. Until the launcher supplies the
    # live enumerator + store readers, it is a clearly-logged no-op (never crashes, the
    # gap is visible) -- mirroring the tenant-cache handler.
    Register-PimJobHandler -Type 'discovery' -Handler {
        param($job,$now,$whatIf)
        $scope = if ($job.PSObject.Properties['scope']) { "$($job.scope)" } else { 'All' }
        # BUG-114: same shape as the engine-* placeholder above -- a registered handler that
        # cannot do the work still yields ok=$true, so without this flag it recorded as a
        # completed "no-op" run rather than as an unwired capability.
        [pscustomobject]@{ ran=$false; unimplemented=$true; detail="unimplemented:discovery scope=$scope (call Register-PimDiscoveryHandler with the live enumerator/store seams)"; whatIf=[bool]$whatIf }
    }
    # NOTE: NO 'sync-automateit' / update handler is registered here by design (operator
    # correction 2026-06-18). The UPDATE is a STANDALONE mechanism (tools/setup/Invoke-PimUpdate.ps1)
    # invoked by VisualCron / Task Scheduler / the bootstrap post-sync deploy hook -- it is NEVER
    # triggered or run by the engine or the in-container scheduler. The former
    # Register-PimSyncAutomateItHandler seam (which shelled the update orchestrator with -Apply from
    # a scheduler tick) was REMOVED to enforce that separation. Do not re-introduce it.
}

function Register-PimDiscoveryHandler {
    <#
      Wire the REAL discovery handler. The container/launcher (which has the live
      REST enumerators + the desired/definition store reader loaded) calls this with
      the seams the PURE sweep needs, so the in-container scheduler can run the three
      'discovery' jobs (Entra / Azure / PowerBI) on their cadence. The handler maps
      the job's -Scope to Invoke-PimDiscoveryJobSweep (PIM-Discovery.ps1):

        -GetDiscovered  : scriptblock(scope) -> the live enumerated items for a scope
                          (e.g. Get-PimLiveAzureScopes / Get-PimLivePowerBiWorkspaces)
        -GetExisting    : scriptblock(scope) -> current definition rows for a scope
        -EnqueueChange  : scriptblock(change) -> push a fresh change-queue record
                          (e.g. Add-PimChangeToQueue against the queue file / SQL)
        -GetAutoImportRules : optional scriptblock(scope) -> Azure auto-import rules
        -AutoImportPowerBI  : opt PowerBI auto-import on (default OFF -> propose only)

      A WhatIf tick computes + reports but writes nothing (no enqueue, no handled-set).
      The Entra discovery scope is the role-CATALOG delta (Invoke-PimRoleCatalogJobSweep
      over Get-PimRoleCatalogDelta) -- a different shape from the scope sweep -- so when
      a -GetLiveRoles seam is supplied the Entra-scope job catalogs new built-in roles;
      with no -GetLiveRoles seam it degrades to a clear "scope not wired" no-op (kept
      explicit rather than silently doing nothing). §8.
    #>
    param(
        [Parameter(Mandatory)][scriptblock]$GetDiscovered,
        [Parameter(Mandatory)][scriptblock]$GetExisting,
        [Parameter(Mandatory)][scriptblock]$EnqueueChange,
        [scriptblock]$GetAutoImportRules,
        [scriptblock]$GetLiveRoles,
        [switch]$AutoImportPowerBI
    )
    if (-not (Get-Command Invoke-PimDiscoveryJobSweep -ErrorAction SilentlyContinue)) {
        throw "Invoke-PimDiscoveryJobSweep not loaded (the discovery part must be loaded before the discovery handler is wired)."
    }
    $script:PimDiscoveryGetDiscovered  = $GetDiscovered
    $script:PimDiscoveryGetExisting    = $GetExisting
    $script:PimDiscoveryEnqueueChange  = $EnqueueChange
    $script:PimDiscoveryGetAutoRules   = $GetAutoImportRules
    $script:PimDiscoveryGetLiveRoles   = $GetLiveRoles
    $script:PimDiscoveryAutoImportPbi  = [bool]$AutoImportPowerBI
    Register-PimJobHandler -Type 'discovery' -Handler {
        param($job,$now,$whatIf)
        $scope = if ($job.PSObject.Properties['scope']) { "$($job.scope)" } else { 'All' }

        # REQ-U wave 2 (design point 6): the WORKLOAD role catalogs (Defender XDR / Intune). A job whose service -- or
        # scope -- is Defender / Intune stores pim.TenantCache 'workload-roles:<service>' + mails what no pack knows
        # (Invoke-PimWorkloadRoleDiscoveryJob). This REPLACES queueing them to PIM-Catalog-ServiceRoles, which nothing
        # ever read. A catalog that could NOT be read fails the run (it is stored as not checked first).
        $wlSvc = if ($job.PSObject.Properties['service'] -and "$($job.service)".Trim()) { "$($job.service)".Trim().ToLowerInvariant() } else { '' }
        if (-not $wlSvc -and $scope -in @('Defender', 'Intune')) { $wlSvc = $scope.ToLowerInvariant() }
        if ($wlSvc -in @('defender', 'intune')) {
            if (-not (Get-Command Invoke-PimWorkloadRoleDiscoveryJob -ErrorAction SilentlyContinue)) {
                return [pscustomobject]@{ ran=$false; unimplemented=$true; detail="unimplemented:discovery service '$wlSvc' (PIM-WorkloadRoles.ps1 is not loaded on this worker)"; whatIf=[bool]$whatIf }
            }
            $wr = Invoke-PimWorkloadRoleDiscoveryJob -Service $wlSvc -NowUtc $now -WhatIf:([bool]$whatIf)
            if ($wr -and $wr.PSObject.Properties['notRead'] -and $wr.notRead) {
                $what = if ($wr.PSObject.Properties['notReadWhat'] -and "$($wr.notReadWhat)") { "$($wr.notReadWhat)" } else { 'role catalog' }
                throw "$what for '$wlSvc' NOT READ -- $($wr.reason) (stored as not checked in pim.TenantCache)"
            }
            return [pscustomobject]@{ ran=[bool]$wr.ran; unimplemented=[bool]($wr.PSObject.Properties['unimplemented'] -and $wr.unimplemented); detail="$($wr.detail)"; result=$wr; whatIf=[bool]$whatIf }
        }

        # ENTRA scope = the role-CATALOG delta (new built-in roles), a different shape
        # from the Azure/PowerBI scope sweep. Wired only when -GetLiveRoles was supplied.
        if ($scope -eq 'Entra') {
            if (-not $script:PimDiscoveryGetLiveRoles) {
                return [pscustomobject]@{ ran=$false; detail="discovery scope 'Entra' not wired (no -GetLiveRoles seam supplied)"; whatIf=[bool]$whatIf }
            }
            $service = if ($job.PSObject.Properties['service'] -and "$($job.service)") { "$($job.service)" } else { 'entra' }
            $live = @(& $script:PimDiscoveryGetLiveRoles $service)
            # 🔴 BUG-243 -- THE POLICY ON SCREEN DID NOT GATE THIS PRODUCER (operator, 2026-09-22:
            # "funny enough the entra role discovey ran, even though it is not enabled"). Settings >
            # Discovery offers an auto-create policy per resource type, with **Entra role = flag --
            # log it, do nothing** by default; the Azure / Power BI path honours it
            # (Invoke-PimDiscoveryAutoCreate -PolicyMap), and this branch passed -EnqueueChange
            # unconditionally. On a tenant with no baseline every built-in role is "new", so it
            # queued 145 catalog rows that the operator had explicitly told it not to create.
            # 🪤 And the policy was never READ in this process at all: $global:PIM_DiscoveryAutoCreate
            # is set by the Manager when the policy is saved, in the MANAGER's process -- the tick
            # never loads it, so even the Azure path was judging against an empty map. It is now read
            # from the store (pim.Settings 'DiscoveryAutoCreate') on first use, so choosing 'auto'
            # also does what it says.
            # 🔴 REPORT-ONLY, AND NOTHING IS QUEUED (operator decision, 2026-09-22: *"i dont understand
            # the purpose of serviceroles, explain? if nothing reads it why did you build it"* ->
            # option (a): route it the way Defender/Intune were routed in REQ-U wave 2).
            # 2.4.401 gated this producer on the auto-create policy (BUG-243). Looking at WHY it
            # existed showed the gate was treating the symptom:
            #   * §8's ask is "know when a new built-in role appears". The sweep already delivers
            #     that -- a `resource.discovered` audit event and one opt-in discovery-notice mail.
            #   * The Entra role CATALOGUE is already cached (pim.TenantCache 'entra-roles', written
            #     by the tenant-cache job) and already surfaced: Discovery & gaps lists every role as
            #     Covered (naming the group that grants it) or Gap ("no permission group grants this
            #     built-in role"), with a proposal. That IS the governance answer.
            #   * PIM-Catalog-ServiceRoles has NO reader anywhere in the product. Defender/Intune
            #     were moved off it for exactly that reason ("nothing ever consumed that queue
            #     entity", PIM-WorkloadRoles.ps1); the Entra caller was missed.
            # So the queue write is gone. An auto-create policy never made sense here either: you do
            # not "create" a role Microsoft ships -- which is why 'EntraRole' is no longer offered on
            # the Discovery page.
            $roleArgs = @{
                Service       = $service
                Live          = $live
            }
            if ($whatIf) { $roleArgs['WhatIf'] = $true }
            $rr = Invoke-PimRoleCatalogJobSweep @roleArgs
            # REQ-U (2.4.378): a role catalog that could NOT be read is a FAILED run, never a quiet success -- the job used to
            # report ok with detail "NOT READ ...", which on the Jobs page is indistinguishable from "nothing new". The runner
            # records a thrown error as ok=$false with its message (Invoke-PimScheduledJob).
            if ($rr -and $rr.PSObject.Properties['notRead'] -and $rr.notRead) {
                throw "role catalog for '$service' NOT READ -- $($rr.reason)$(if ("$($rr.endpoint)") { " ($($rr.endpoint))" })"
            }
            # Say where the answer is. "0 queued" must never read as "nothing found", and a run that
            # reports without queueing has to point at the page that shows the result.
            return [pscustomobject]@{ ran=$true; reportOnly=$true; result=$rr; whatIf=[bool]$whatIf
                detail="$($rr.detail) reported only (audit + notice mail); new and undelegated roles are listed on Discovery & gaps -- nothing is queued" }
        }

        if ($scope -ne 'Azure' -and $scope -ne 'PowerBI') {
            return [pscustomobject]@{ ran=$false; detail="discovery scope '$scope' not wired (Azure/PowerBI scope-discovery + Entra role-catalog are handled)"; whatIf=[bool]$whatIf }
        }
        $discovered = @(& $script:PimDiscoveryGetDiscovered $scope)
        $existing   = @(& $script:PimDiscoveryGetExisting   $scope)
        $rules      = @()
        if ($scope -eq 'Azure' -and $script:PimDiscoveryGetAutoRules) { $rules = @(& $script:PimDiscoveryGetAutoRules $scope) }
        $sweepArgs = @{
            Scope         = $scope
            Discovered    = $discovered
            Existing      = $existing
            EnqueueChange = $script:PimDiscoveryEnqueueChange
        }
        if ($scope -eq 'Azure')   { $sweepArgs['AutoImportRules'] = $rules }
        if ($scope -eq 'PowerBI') { $sweepArgs['AutoImport'] = $script:PimDiscoveryAutoImportPbi }
        if ($whatIf) { $sweepArgs['WhatIf'] = $true }
        $r = Invoke-PimDiscoveryJobSweep @sweepArgs
        [pscustomobject]@{ ran=$true; detail="$($r.detail)"; result=$r; whatIf=[bool]$whatIf }
    }
}

# Map a scheduled job TYPE to the PIM-FeatureCatalog feature key it belongs to, so
# the scheduler gate (PIM s29) covers "gates everywhere, not just GUI":
# a disabled feature performs no work no matter how it is triggered (incl. schedule).
# COVERAGE-CATALOG-GATE-1 (owner 2026-12-04): the WORKLOAD role-catalog jobs (discovery-defender / discovery-intune) are
# type 'discovery' but they only READ the Intune / Defender XDR role catalogs the Coverage page needs. They belong to the
# feature that owns those workloads -- connectors.workload ("Workload connectors: Intune + Defender XDR", free) -- and NOT
# to discovery.sweep (Pro, off by default: the Azure / Power BI resource sweep). Mapping every 'discovery' job to the sweep
# left a customer who had switched Intune + Defender on with "feature 'discovery.sweep' disabled -- skipped" every day, and
# the Coverage page never got the catalogs. Keyed on the job's service (or its scope, for a trigger-built job), exactly as
# the discovery handler picks its branch. Returns 'defender' / 'intune', or '' for every other job.
function Get-PimJobWorkloadCatalogService {
    param([object]$Job)
    if ($null -eq $Job) { return '' }
    $svc = ''
    if ($Job.PSObject.Properties['service'] -and "$($Job.service)".Trim()) { $svc = "$($Job.service)".Trim().ToLowerInvariant() }
    elseif ($Job.PSObject.Properties['scope'] -and "$($Job.scope)".Trim() -in @('Defender', 'Intune')) { $svc = "$($Job.scope)".Trim().ToLowerInvariant() }
    if ($svc -in @('defender', 'intune')) { return $svc }
    return ''
}

function Get-PimJobFeatureKey {
    # -Job (COVERAGE-CATALOG-GATE-1): the job itself, so a 'discovery' job that is a workload role catalog maps to the
    # workload connector feature instead of the discovery sweep. Without -Job the answer is the type's, as before.
    param([Parameter(Mandatory)][string]$Type, [object]$Job)
    if ("$Type".ToLowerInvariant() -eq 'discovery' -and (Get-PimJobWorkloadCatalogService -Job $Job)) { return 'connectors.workload' }
    switch ("$Type".ToLowerInvariant()) {
        'discovery'        { return 'discovery.sweep' }
        'daily-summary'    { return 'alerting.email' }
        'tier-report'      { return 'alerting.email' }
        'reminders'        { return 'alerting.email' }
        'escalations'      { return 'alerting.email' }
        'msp-pull'         { return 'msp.downlink' }
        # PIM 100.139: the hybrid worker jobs follow the On-premises Active Directory switch (off by default)
        { $_ -in $script:PimHybridWorkerJobTypes } { return 'hybrid.ad' }
        default            { return $null }   # core/engine jobs are not gated by a feature
    }
}

# REQ-Y (operator 2026-09-19, "Hard, like MSP"): the scheduled job types that ARE a Pro feature of the catalog. Each is
# inert without a Pro licence (Invoke-PimScheduledJob). A job type may carry a kill-switch key (above) AND a Pro key.
function Get-PimJobProFeatureKeys {
    # COVERAGE-CATALOG-GATE-1: a workload role-catalog job (discovery-defender / discovery-intune) belongs to
    # connectors.workload, which is FREE (REQ-Y 2026-09-19: "intune and defender is free") -- so it carries no Pro key.
    param([Parameter(Mandatory)][string]$Type, [object]$Job)
    if ("$Type".ToLowerInvariant() -eq 'discovery' -and (Get-PimJobWorkloadCatalogService -Job $Job)) { return @() }
    switch ("$Type".ToLowerInvariant()) {
        'discovery'     { return @('discovery.sweep') }
        'coverage'      { return @('coverage.gaps') }
        'tier-report'   { return @('reports.tier') }
        'mgmt-report'   { return @('reports.management') }   # MGMT-REPORT: the monthly management report
        # §75.4 / §80.2: every job that writes on-premises AD.
        'hybrid-ad-apply'  { return @('hybrid.ad') }
        'hybrid-ad-groups' { return @('hybrid.ad') }
        'hybrid-ad-sync'   { return @('hybrid.ad') }
        'hybrid-ad-sync-servers' { return @('hybrid.ad') }
        'hybrid-ad-changes' { return @('hybrid.ad') }
        'hybrid-ad-servers' { return @('hybrid.ad') }
        # msp-pull is not here: the tick never pulls (its handler records a skip naming the pull job), and the pull
        # job (tools/pim-engine/downlink-job-entry.ps1) gates itself on the MSP licence.
        default         { return @() }
    }
}

# NO-SILENT-ACTION-1 (framework §12.4a, owner 2026-12-04 at a customer: "nothing happens when i click ..." -- the run was
# refused because the feature was off and the page said "requested"): where a person switches a feature on, in plain words.
$script:PimJobRefusalFeaturesPlace = 'Settings > Features & edition'
$script:PimJobRefusalLicencePlace  = 'Settings > Licence'
function Test-PimJobRefusalLicenceUnread {
    # PURE. A licence answer that says the licence could not be READ from the store (PIM-License.ps1: 'the licence could not be
    # read from the store') -- doubt, never 'you need a licence' (reviewer F, 2026-12-04).
    param([object]$Result)
    if ($null -eq $Result) { return $false }
    if ($Result.PSObject.Properties['unread'] -and $Result.unread) { return $true }
    $txt = (@('reason', 'Reason', 'message', 'Message') | ForEach-Object { $pp = $Result.PSObject.Properties[$_]; if ($pp) { "$($pp.Value)" } }) -join ' '
    return [bool]($txt -match 'could not be read from the store')
}
$script:PimJobLicenceUnreadText = 'Not started: the licence could not be read just now.'
$script:PimJobLicenceUnreadTriggerMinutes = 10   # the page follows a pressed run for 20 minutes
function Test-PimJobLicenceUnread {
    <#
      UNREAD-IS-NOT-NONE-1. Would this job be skipped now only because the licence could not be READ? Then it has not run: a
      scheduled job stays due, a trigger stays queued for a while (Invoke-PimTickJobRun). $false for every other answer -- a
      licence that was read (also: missing, expired), a job outside this worker's scope, a feature that is switched off.
    #>
    param([Parameter(Mandatory)][object]$Job)
    $type = "$($Job.type)"
    if (-not $type.Trim() -or -not (Get-Command Test-PimFeatureProLicence -ErrorAction SilentlyContinue) -or -not (Get-Command Test-PimFeatureAvailable -ErrorAction SilentlyContinue)) { return $false }
    $own = Get-PimJobFeatureKey -Type $type -Job $Job
    $unread = $false
    foreach ($k in @(@(Get-PimJobProFeatureKeys -Type $type -Job $Job) + @($own) | Where-Object { $_ } | Select-Object -Unique)) {
        $pl = Test-PimFeatureProLicence -Key $k
        if ($pl.required -and -not $pl.ok) { if (Test-PimJobRefusalLicenceUnread -Result $pl) { $unread = $true } else { return $false } }
    }
    if (-not $unread) { return $false }
    if (-not (Test-PimJobInScope -Type $type) -or (Test-PimHybridAdFeatureOff -Type $type) -or (Get-PimHybridWorkerDelegation -Type $type)) { return $false }
    if (-not (Test-PimFeatureAvailable -Key 'scheduler.jobs' -Quiet)) { return $false }
    if ($own -and (Get-Command Test-PimFeatureEnabled -ErrorAction SilentlyContinue) -and -not (Test-PimFeatureEnabled -Key $own)) { return $false }
    return $true
}
function Get-PimJobRunRefusal {
    <#
      The answer below (Get-PimJobRunRefusalCore) plus the DOUBT rules (reviewers E + F, 2026-12-04) -- exactly what the code does:
        * every gate check reads the store again (the gate state, the data-presence read, the licence); each failed read is
          counted ($global:PIM_FeatureStoreReadFailures). A failure counted while this job was checked = doubt: no refusal,
          and $Cache['doubt'] is set, so NO refusal is given for the rest of that view (its cached answers may be defaults);
        * a licence that could not be READ from the store (not: no licence) is doubt the same way (the core says so);
        * before a refusal is given, the gate state is read once more (never cached); a store that cannot be read now = doubt.
    #>
    param([Parameter(Mandatory)][object]$Job, [hashtable]$Cache)
    if ($null -eq $Cache) { $Cache = @{} }
    if ($Cache['doubt']) { return $null }   # a read failed earlier in this view: its cached gate answers may be defaults
    $failBefore = [int]$global:PIM_FeatureStoreReadFailures
    $ans = Get-PimJobRunRefusalCore -Job $Job -Cache $Cache
    # a store read failed WHILE the gates were checked (Get-PimFeatureStoreValue counts every failure): the answers may come
    # from the defaults -- doubt, refuse nothing (now, and for the rest of this view, whose cache holds those answers)
    if ([int]$global:PIM_FeatureStoreReadFailures -ne $failBefore) { $Cache['doubt'] = $true; return $null }
    if ($Cache['doubt']) { return $null }   # the core met an unread licence: doubt
    if ($null -eq $ans) { return $null }
    # and read again for EVERY refusal (never cached): a store that cannot be read now is doubt as well
    $rf2 = $false
    if (Test-Path -LiteralPath 'Function:\Get-PimFeatureGateState') { try { $rf2 = [bool](Get-PimFeatureGateState).readFailed } catch { $rf2 = $true } }
    if ($rf2) { return $null }
    return $ans
}
function Get-PimJobRunRefusalCore {
    <#
      NO-SILENT-ACTION-1 pt 1. Would the dispatcher (Invoke-PimScheduledJob) skip this job because a feature is switched
      off or not licensed? The SAME gates in the SAME order as the dispatcher: On-premises Active Directory off (hybrid
      jobs), 'Scheduled jobs' off, a Pro feature without a Pro licence, the job's own feature off. Run now uses it to refuse
      AT THE CLICK (409, the reason and where to switch it on) instead of queueing a run the engine then skips silently;
      the Jobs view uses it to say so on the row before anyone clicks.
      Returns $null when the job would run -- and also when a gate cannot be read: doubt never blocks a person's run (the
      run is then followed on the page and its own record says what happened). Otherwise
      { code = 'feature-off' | 'licence'; feature; label; reason; where; text }.
      -Cache: one hashtable per view: a gate ANSWER is kept per feature key for that view (the store itself is still read by each check).
    #>
    param([Parameter(Mandatory)][object]$Job, [hashtable]$Cache)
    $type = "$($Job.type)".Trim()
    if (-not $type) { return $null }
    if ($null -eq $Cache) { $Cache = @{} }
    $label = {
        param($k)
        $e = $null; if (Test-Path -LiteralPath 'Function:\Get-PimFeatureCatalogEntry') { try { $e = Get-PimFeatureCatalogEntry -Key $k } catch { $e = $null } }
        if ($e -and "$($e.label)".Trim()) { "$($e.label)" } else { "$k" }
    }
    $offAnswer = {
        param($k)
        $l = & $label $k
        [pscustomobject]@{ code = 'feature-off'; feature = $k; label = $l
            reason = "'$l' is switched off, so this job does not run."
            where  = $script:PimJobRefusalFeaturesPlace
            text   = "'$l' is switched off, so this job does not run. Switch it on under $($script:PimJobRefusalFeaturesPlace)." }
    }
    # the kill switch of one key: $true on, $false off, $null cannot tell (cached per view)
    $enabled = {
        param($k)
        $ck = "en:$k"
        if ($Cache.ContainsKey($ck)) { return $Cache[$ck] }
        $v = $null
        if (Get-Command Test-PimFeatureEnabled -ErrorAction SilentlyContinue) { try { $v = [bool](Test-PimFeatureEnabled -Key $k) } catch { $v = $null } }
        $Cache[$ck] = $v
        return $v
    }
    # 0. doubt never blocks (reviewer E, 2026-12-04): when the feature store could not be read, every gate below would answer
    #    from the DEFAULTS, not from what is persisted -- refuse nothing then (the run is followed and its record says the rest)
    if (-not $Cache.ContainsKey('readFailed')) {
        $rf = $false
        if (Test-Path -LiteralPath 'Function:\Get-PimFeatureGateState') { try { $rf = [bool](Get-PimFeatureGateState).readFailed } catch { $rf = $true } }
        $Cache['readFailed'] = $rf
    }
    if ($Cache['readFailed']) { return $null }
    $lt = $type.ToLowerInvariant()
    # 1. On-premises Active Directory (the dispatcher asks this first, before scope delegation and the licence)
    if ($lt -in $script:PimHybridWorkerJobTypes) {
        if ((& $enabled 'hybrid.ad') -eq $false) { return (& $offAnswer 'hybrid.ad') }
    }
    if (-not (Test-Path -LiteralPath 'Function:\Test-PimFeatureAvailable')) { return $null }   # asked for every job: Get-Command takes milliseconds each time
    # 2. 'Scheduled jobs' (the dispatcher's next gate: the combined gate, enabled AND licensed)
    $ckS = 'av:scheduler.jobs'
    if (-not $Cache.ContainsKey($ckS)) { $sv = $null; try { $sv = [bool](Test-PimFeatureAvailable -Key 'scheduler.jobs' -Quiet) } catch { $sv = $null }; $Cache[$ckS] = $sv }
    if ($Cache[$ckS] -eq $false -and $lt -ne 'emergency-override') { return (& $offAnswer 'scheduler.jobs') }   # an emergency always ends
    # 3. a job that IS a Pro feature, without a Pro licence
    foreach ($pk in @(Get-PimJobProFeatureKeys -Type $type -Job $Job)) {
        if (-not (Get-Command Test-PimFeatureProLicence -ErrorAction SilentlyContinue)) { break }
        $ckL = "lic:$pk"
        if (-not $Cache.ContainsKey($ckL)) { $pl = $null; try { $pl = Test-PimFeatureProLicence -Key $pk } catch { $pl = $null }; $Cache[$ckL] = $pl }
        $pl = $Cache[$ckL]
        if ($pl -and $pl.required -and -not $pl.ok -and (Test-PimJobRefusalLicenceUnread -Result $pl)) { $Cache['doubt'] = $true; return $null }   # unread licence = doubt
        if ($pl -and $pl.required -and -not $pl.ok) {
            $l = & $label $pk
            $why = if ("$($pl.message)".Trim()) { "$($pl.message)".Trim() } else { "'$l' needs a Pro licence." }
            return [pscustomobject]@{ code = 'licence'; feature = $pk; label = $l; reason = $why; where = $script:PimJobRefusalLicencePlace
                text = "This job is part of '$l', which needs a Pro licence: $why See $($script:PimJobRefusalLicencePlace)." }
        }
    }
    # 4. the job's own feature (the combined gate, as the dispatcher asks it)
    $fk = Get-PimJobFeatureKey -Type $type -Job $Job
    if ($fk) {
        $ckF = "av:$fk"
        if (-not $Cache.ContainsKey($ckF)) { $fv = $null; try { $fv = [bool](Test-PimFeatureAvailable -Key $fk -Quiet) } catch { $fv = $null }; $Cache[$ckF] = $fv }
        if ($Cache[$ckF] -eq $false) {
            # reviewer E: the combined gate is false for a missing Pro licence too -- say THAT (licence), not "switched off"
            $ckL4 = "lic:$fk"
            if (-not $Cache.ContainsKey($ckL4)) { $pl4 = $null; if (Get-Command Test-PimFeatureProLicence -ErrorAction SilentlyContinue) { try { $pl4 = Test-PimFeatureProLicence -Key $fk } catch { $pl4 = $null } }; $Cache[$ckL4] = $pl4 }
            $pl4 = $Cache[$ckL4]
            if ($pl4 -and $pl4.required -and -not $pl4.ok -and (Test-PimJobRefusalLicenceUnread -Result $pl4)) { $Cache['doubt'] = $true; return $null }
            if ($pl4 -and $pl4.required -and -not $pl4.ok) {
                $l = & $label $fk
                $why = if ("$($pl4.message)".Trim()) { "$($pl4.message)".Trim() } else { "'$l' needs a Pro licence." }
                return [pscustomobject]@{ code = 'licence'; feature = $fk; label = $l; reason = $why; where = $script:PimJobRefusalLicencePlace
                    text = "This job is part of '$l', which needs a Pro licence: $why See $($script:PimJobRefusalLicencePlace)." }
            }
            return (& $offAnswer $fk)
        }
    }
    return $null
}

function ConvertTo-PimHybridWorkerRefusal {
    <#
      HYBRID-WORKER-NO-CREDENTIAL-1 (3.1.115): a hybrid job that did nothing because this host cannot work in Active Directory
      (no usable account, or in no domain) while work waits. On a HYBRID WORKER (scheduler instance hybrid*) that is a FAILED
      run: returns its text, with the class tag, and marks the result (hybridWorkerRefused) so its record is 'failed'.
      '' everywhere else -- the main engine and an installation without a hybrid worker keep the quiet "hybrid worker required" --
      and for a result that is not such a refusal (a job with nothing defined to do never is one).
      The text is the same on every run while the cause is the same, so it is mailed as one repeated failure.
    #>
    param([AllowNull()][object]$Result)
    if ($null -eq $Result -or -not $Result.PSObject.Properties['requiresHybridWorker'] -or -not $Result.requiresHybridWorker) { return '' }
    if ((Get-PimSchedulerInstance) -notlike 'hybrid*') { return '' }
    $waiting = if ($Result.PSObject.Properties['waiting']) { "$($Result.waiting)".Trim() } else { '' }
    $why = if ($Result.PSObject.Properties['waitingWhy']) { "$($Result.waitingWhy)".Trim() } else { '' }
    $Result | Add-Member -NotePropertyName unimplemented -NotePropertyValue $false -Force
    $Result | Add-Member -NotePropertyName hybridWorkerRefused -NotePropertyValue $true -Force
    return ("[HYBRID-WORKER-NO-CREDENTIAL] Nothing was done in Active Directory: {0}, and this hybrid worker cannot work in it: {1}. Check the account the hybrid worker runs as, and run the hybrid worker setup again on that server. PIM Manager tries again by itself." -f $(if ($waiting) { $waiting } else { 'work is waiting' }), $(if ($why) { $why.TrimEnd('.') } else { 'no usable account' }))
}

function Get-PimJobThatAlwaysGoesOn {
    <#
      What still goes on when 'Scheduled jobs' is switched off, because standing still would leave access open: the emergency
      (it always ends), support access whose end has passed and the reading after it (onlySupportEnd), and a removal somebody confirmed -- then only the
      removals of the waiting list (onlyRemovals).
      Returns the job to run, or $null.
    #>
    param([Parameter(Mandatory)][object]$Job)
    if ("$($Job.type)" -eq 'emergency-override') { return $Job }
    # SUPPORT-ENDS-FIRST-1: only when something is past its end, or when that could not be read. Nothing is reported.
    if ("$($Job.type)" -eq 'uplink' -and (Get-Command Get-PimSupportJitState -ErrorAction SilentlyContinue) -and "$($global:PIM_SqlConnectionString)".Trim()) {
        $sa = Get-PimSupportJitState -Sql { param($q) Invoke-PimSqlScalar -ConnectionString $global:PIM_SqlConnectionString -Sql $q }
        # SUPPORT-CLOSE-READ-1: after a support session the group that administers the database is read, also now
        $waits = [bool]((Get-Command Test-PimSupportGroupWaits -ErrorAction SilentlyContinue) -and (Test-PimSupportGroupWaits -ConnectionString $global:PIM_SqlConnectionString))
        if (-not $waits -and ($sa.installed -eq $false -or ($sa.read -and [int]$sa.expiredOpen -le 0))) { return $null }
        $only = $Job.PSObject.Copy(); $only | Add-Member -NotePropertyName onlySupportEnd -NotePropertyValue $true -Force
        return $only
    }
    if ("$($Job.type)" -ne 'queue-apply' -or -not (Get-Command Get-PimQueueRemovalTypes -ErrorAction SilentlyContinue) -or -not "$($global:PIM_SqlConnectionString)".Trim()) { return $null }
    try {
        $waits = @(Get-PimSqlQueue -ConnectionString $global:PIM_SqlConnectionString -Status 'committed' -Kind 'Action' | Where-Object { "$($_.payload.type)".Trim() -in @(Get-PimQueueRemovalTypes) }).Count
        if (-not $waits -and (Get-Command Get-PimStoppedQueueAction -ErrorAction SilentlyContinue)) { $waits = @(Get-PimStoppedQueueAction -ConnectionString $global:PIM_SqlConnectionString -OnlyRemovals).Count }   # STOPPED-HALFWAY-1
    }
    catch { Write-Warning "[scheduler] 'Scheduled jobs' is off, and it could not be read whether a confirmed removal waits: $($_.Exception.Message)"; return $null }
    if (-not $waits) { return $null }
    $only = $Job.PSObject.Copy(); $only | Add-Member -NotePropertyName onlyRemovals -NotePropertyValue $true -Force
    return $only
}

function Invoke-PimScheduledJob {
    param([Parameter(Mandatory)][object]$Job, [datetime]$NowUtc = [datetime]::UtcNow, [switch]$WhatIf, [string]$CorrelationId = '')
    # BUG-92 -- OUT OF SCOPE IS NOT A FAILURE, and it is checked BEFORE the handler lookup.
    # $env:PIM_SCHED_JOBS scopes a worker to a subset of job types; Select-PimJobHandlers then
    # removes the other handlers. The SCHEDULE still lists every job, so this dispatcher was
    # still called for them, found no handler, and returned ok=$false -- recorded as FAILED.
    # A deployment that had deliberately excluded servicenow-intake, escalations,
    # scheduled-creation, reminders, daily-summary and tier-report therefore showed all six as
    # failing forever, and the real signal (a job IN scope with no implementation) was buried
    # in the noise. Reported as: "i see references to failed jobs including servicenow, i dont
    # have any servicenow".
    if (-not (Test-PimJobInScope -Type "$($Job.type)")) {
        return [pscustomobject]@{ name="$($Job.name)"; type="$($Job.type)"; ok=$true; ran=$false
                                   outOfScope=$true
                                   detail="not scheduled on this worker (PIM_SCHED_JOBS = $((Get-PimJobScope) -join ', '))"
                                   ranUtc=$NowUtc.ToString('o') }
    }
    # PIM 100.139: the On-premises Active Directory feature is switched OFF -- a hybrid job does not run, anywhere (the main
    # tick, the hybrid worker's scheduler and its continuous loops all come through here). Asked BEFORE the worker delegation
    # ("runs on the hybrid worker ...") and before the licence: off is the deliberate answer, and it is calm -- ok, not ran,
    # never "hybrid worker required".
    if (Test-PimHybridAdFeatureOff -Type "$($Job.type)") {
        return [pscustomobject]@{ name="$($Job.name)"; type="$($Job.type)"; ok=$true; ran=$false; detail=$script:PimHybridAdOffText; skippedFeature='hybrid.ad'; featureOff=$true; ranUtc=$NowUtc.ToString('o') }
    }
    # §80.2: a hybrid job whose hybrid worker is alive runs THERE -- the main tick reports it as delegated, not as
    # "hybrid worker required" (which would read as a fault while the worker is doing the job).
    $hwd = Get-PimHybridWorkerDelegation -Type "$($Job.type)" -NowUtc $NowUtc
    if ($hwd) {
        return [pscustomobject]@{ name="$($Job.name)"; type="$($Job.type)"; ok=$true; ran=$false; outOfScope=$true; detail=$hwd; ranUtc=$NowUtc.ToString('o') }
    }
    # 🔴 BUG-113 -- ASK "IS IT SWITCHED OFF?" BEFORE "IS IT IMPLEMENTED HERE?"
    # This gate used to sit BELOW the handler lookup, so a job whose feature is DISABLED but
    # which has no handler on this worker was recorded as **failed / no-handler-registered**
    # instead of the truth, "disabled -- skipped". Reported as: *"it should not report failed
    # if disabled"*.
    # 🔑 Both questions have an answer, and the order decides which one the operator is told.
    #    "Switched off" is the one they can act on, and it is the one they already know is true
    #    -- being told a deliberately-disabled feature FAILED teaches them to distrust the
    #    column. Scope (above) then disabled (here) then implementation (below) runs from the
    #    most deliberate cause to the least.
    if (Get-Command Test-PimFeatureAvailable -ErrorAction SilentlyContinue) {
        $goesOn = $null
        if (-not (Test-PimFeatureAvailable -Key 'scheduler.jobs' -Quiet) -and -not ($goesOn = Get-PimJobThatAlwaysGoesOn -Job $Job)) {
            return [pscustomobject]@{ name="$($Job.name)"; type="$($Job.type)"; ok=$true; ran=$false; detail="feature 'scheduler.jobs' disabled -- skipped"; skippedFeature='scheduler.jobs'; ranUtc=$NowUtc.ToString('o') }
        }
        if ($goesOn) { $Job = $goesOn }
        if (Test-PimJobLicenceUnread -Job $Job) {
            return [pscustomobject]@{ name="$($Job.name)"; type="$($Job.type)"; ok=$true; ran=$false; licenceUnread=$true; detail=$script:PimJobLicenceUnreadText; ranUtc=$NowUtc.ToString('o') }
        }
        # REQ-Y: a job that IS a Pro feature (coverage, the tier-impact report, access review campaigns, discovery) is
        # inert without a Pro licence -- recorded as skipped with the licence line (contact + register command), never as
        # a failure. Asked BEFORE the kill switch: "you need a licence" is the answer that is true either way.
        foreach ($pk in @(Get-PimJobProFeatureKeys -Type "$($Job.type)" -Job $Job)) {
            if (-not (Get-Command Test-PimFeatureProLicence -ErrorAction SilentlyContinue)) { break }
            $pl = Test-PimFeatureProLicence -Key $pk
            if ($pl.required -and -not $pl.ok) {
                return [pscustomobject]@{ name="$($Job.name)"; type="$($Job.type)"; ok=$true; ran=$false; detail="skipped -- $($pl.message)"; skippedFeature=$pk; licence=$true; ranUtc=$NowUtc.ToString('o') }
            }
        }
        $fk = Get-PimJobFeatureKey -Type "$($Job.type)" -Job $Job
        if ($fk -and -not (Test-PimFeatureAvailable -Key $fk -Quiet)) {
            return [pscustomobject]@{ name="$($Job.name)"; type="$($Job.type)"; ok=$true; ran=$false; detail="feature '$fk' disabled -- skipped"; skippedFeature=$fk; ranUtc=$NowUtc.ToString('o') }
        }
    }
    $h = Get-PimJobHandler -Type "$($Job.type)"
    # 🔒 STILL NOT SOFTENED TO GREEN. A job that is in scope, ENABLED, and has no implementation
    # is exactly the signal the BUG-92 noise was hiding -- it stays ok=$false. What changed is
    # only that it can no longer be reached by a job the operator switched OFF, and that the
    # Jobs view counts it as "not runnable here" rather than as a failed RUN (see BUG-113 in
    # Get-PimJobsView): the fault is in the deployment, not in a run that went wrong.
    if (-not $h) { return [pscustomobject]@{ name="$($Job.name)"; type="$($Job.type)"; ok=$false; ran=$false; noHandler=$true; detail='no-handler-registered'; ranUtc=$NowUtc.ToString('o') } }
    # §70.15 LOG-04: one correlation id per job run. The engine stamps it on every change it audits
    # (Write-PimEngineChangeAudit) and the run record uses it as its runId, so "which run made this
    # change" and "what did this run change" are the same lookup.
    $corr = if ("$CorrelationId".Trim()) { "$CorrelationId" } else { [guid]::NewGuid().ToString('N') }
    # a queued action can run BETWEEN the scopes of an engine run: that run's id and name come back afterwards ('finally')
    $prevCorr = "$($global:PIM_JobCorrelationId)"; $prevJobName = "$($global:PIM_JobName)"
    $global:PIM_JobCorrelationId = $corr; $global:PIM_JobName = "$($Job.name)"
    # 🔑 THE RUN'S OWN OUTPUT (operator, 2026-09-14: "when i click logs i expected a real logs with entries"). The Logs
    # button showed only a summary built from the handler's return value; everything the engine prints -- the per-scope
    # desired/live/create lines, warnings, per-item errors -- went to the container console alone. The handler's
    # information (Write-Host) and warning streams are captured HERE, echoed to the console exactly as before, and
    # stored per job (Save-PimJobRunOutput) -- flushed while a long run is still going, so live tail shows progress.
    $cap = New-PimJobOutputCapture -Job $Job -RunId $corr -Persist:(-not $WhatIf)
    try {
        $out = New-Object System.Collections.Generic.List[object]
        & $h $Job $NowUtc.ToUniversalTime() $WhatIf 3>&1 6>&1 | ForEach-Object {
            # The capture must never be what fails a run (2.4.357: an echo error failed every engine job on internal).
            $item = $_
            $isLog = $true
            try { $isLog = [bool](Add-PimJobOutputRecord -Capture $cap -Record $item) }
            catch { $isLog = ($item -is [System.Management.Automation.InformationRecord] -or $item -is [System.Management.Automation.WarningRecord]) }
            if (-not $isLog) { $out.Add($item) }
        }
        $r = if ($out.Count -eq 1) { $out[0] } elseif ($out.Count -eq 0) { $null } else { $out.ToArray() }
        $refusal = ConvertTo-PimHybridWorkerRefusal -Result $r
        if ($refusal) { $cap.lines.Add(([datetime]::UtcNow.ToString('HH:mm:ss')) + " ERROR: $refusal") }
        Complete-PimJobOutputCapture -Capture $cap
        if ($refusal) { return [pscustomobject]@{ name="$($Job.name)"; type="$($Job.type)"; ok=$false; detail=$refusal; result=$r; ranUtc=$NowUtc.ToString('o'); correlationId=$corr } }
        return [pscustomobject]@{ name="$($Job.name)"; type="$($Job.type)"; ok=$true; detail="$($r.detail)"; result=$r; ranUtc=$NowUtc.ToString('o'); correlationId=$corr }
    } catch {
        $cap.lines.Add(([datetime]::UtcNow.ToString('HH:mm:ss')) + " ERROR: $($_.Exception.Message)")
        # IMP-269: WHERE it threw (function, file, line -- no data), so a failed run can be located from its record.
        $__stack = @(ConvertTo-PimErrorStackLines -StackTrace "$($_.ScriptStackTrace)")
        foreach ($__sl in $__stack) { $cap.lines.Add("  $__sl") }
        Complete-PimJobOutputCapture -Capture $cap
        # TELEMETRY-LIVE-1219 (Invardia ruling 2026-12-19): an in-process out-of-memory names its EXCEPTION TYPE in the cause --
        # the only evidence too-large is used on (Get-PimJobErrorDetail); a stop or a timeout never is
        return [pscustomobject]@{ name="$($Job.name)"; type="$($Job.type)"; ok=$false; detail=(Get-PimJobErrorDetail -Exception $_.Exception); stack=$__stack; ranUtc=$NowUtc.ToString('o'); correlationId=$corr }
    } finally {
        $global:PIM_JobCorrelationId = $prevCorr; $global:PIM_JobName = $prevJobName
    }
}

# ---- per-run OUTPUT (the lines a run printed) -------------------------------
# Stored per JOB NAME in pim.Settings 'JobRunOutput:<name>' = the newest $PimJobRunOutputKeep runs, each capped. NOT in
# JobRunHistory: that one value is rewritten on every run of every job and was already 1.98 MB before §70.8 cut it.
$script:PimJobRunOutputKeep          = 3
$script:PimJobRunOutputHeadLines     = 200
$script:PimJobRunOutputTailLines     = 1800
$script:PimJobRunOutputMaxLineChars  = 1000
$script:PimJobRunOutputFlushSeconds  = 30
$script:PimJobRunOutputMemory        = @{}    # this process only (no SQL store / offline tests)

function Get-PimJobRunOutputSettingName {
    param([string]$Name)
    $n = "$Name".Trim(); if ($n.Length -gt 180) { $n = $n.Substring(0, 180) }
    return "JobRunOutput:$n"
}

function Limit-PimJobRunOutputLines {
    # PURE. Keep the first HeadLines and the last TailLines; every line cut to MaxLineChars.
    param([string[]]$Lines = @(), [int]$Head = $script:PimJobRunOutputHeadLines, [int]$Tail = $script:PimJobRunOutputTailLines, [int]$MaxChars = $script:PimJobRunOutputMaxLineChars)
    $all = @($Lines | ForEach-Object { $s = "$_"; if ($s.Length -gt $MaxChars) { $s.Substring(0, $MaxChars) + ' ...' } else { $s } })
    if ($all.Count -le ($Head + $Tail)) { return [pscustomobject]@{ lines = $all; omitted = 0 } }
    $omitted = $all.Count - $Head - $Tail
    $kept = @($all[0..($Head - 1)]) + @("... ($omitted line(s) omitted) ...") + @($all[($all.Count - $Tail)..($all.Count - 1)])
    return [pscustomobject]@{ lines = $kept; omitted = $omitted }
}

function Save-PimJobRunOutput {
    # Persist one run's output under its job, replacing an earlier save of the same run. Never throws: losing the
    # output of a run must not fail the run.
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$RunId, [string[]]$Lines = @(), [switch]$Running)
    try {
        $lim = Limit-PimJobRunOutputLines -Lines $Lines
        $entry = [pscustomobject]@{ runId = "$RunId"; running = [bool]$Running; updatedUtc = [datetime]::UtcNow.ToString('o'); omitted = [int]$lim.omitted; lines = @($lim.lines) }
        $key = Get-PimJobRunOutputSettingName -Name $Name
        $existing = @(Get-PimJobRunOutputEntries -Name $Name | Where-Object { "$($_.runId)" -ne "$RunId" })
        $keep = @(@($entry) + $existing | Select-Object -First $script:PimJobRunOutputKeep)
        $script:PimJobRunOutputMemory[$key] = $keep
        if (Get-Command Set-PimSetting -ErrorAction SilentlyContinue) { Set-PimSetting -Name $key -Value ([object[]]$keep) | Out-Null }
        return $true
    } catch {
        Write-Verbose "[scheduler] output of run $RunId ($Name) not saved: $($_.Exception.Message)"
        return $false
    }
}

function Get-PimJobRunOutputEntries {
    param([Parameter(Mandatory)][string]$Name)
    $key = Get-PimJobRunOutputSettingName -Name $Name
    $v = $null
    if (Get-Command Get-PimSetting -ErrorAction SilentlyContinue) {
        try { $v = Get-PimSetting -Name $key; if ($v -is [string]) { $v = $v | ConvertFrom-Json } } catch { $v = $null }
    }
    if ($null -eq $v -and $script:PimJobRunOutputMemory.ContainsKey($key)) { $v = $script:PimJobRunOutputMemory[$key] }
    return @(@($v) | Where-Object { $_ -and "$($_.runId)" })
}

function Get-PimJobRunOutput {
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$RunId)
    return (@(Get-PimJobRunOutputEntries -Name $Name | Where-Object { "$($_.runId)" -eq "$RunId" }) | Select-Object -First 1)
}

function New-PimJobOutputCapture {
    param([object]$Job, [string]$RunId, [switch]$Persist)
    return [pscustomobject]@{ name = "$($Job.name)"; runId = "$RunId"; persist = [bool]$Persist
        lines = (New-Object System.Collections.Generic.List[string]); lastFlush = [datetime]::UtcNow; flushedCount = 0 }
}

function Test-PimConsoleColorValue {
    # PURE. $true only for a real ConsoleColor (0-15). A container console reports -1 for "no colour".
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $false }
    try { $i = [int]$Value } catch { return $false }
    return ($i -ge 0 -and $i -le 15)
}

function Add-PimJobOutputRecord {
    <#
      One item from the handler's merged output. An information record (Write-Host) or a warning is captured, echoed
      to the console as it was, and $true is returned; anything else is the handler's return value ($false).
    #>
    param([Parameter(Mandatory)][object]$Capture, [AllowNull()][object]$Record)
    $stamp = [datetime]::UtcNow.ToString('HH:mm:ss')
    if ($Record -is [System.Management.Automation.InformationRecord]) {
        $md = $Record.MessageData
        $text = if ($md -is [System.Management.Automation.HostInformationMessage]) { "$($md.Message)" } else { "$md" }
        $Capture.lines.Add("$stamp $text")
        # §100.46: a line the tick keeps off the console (Write-PimQuietLine, tag 'PimQuiet') is kept in the run's own log
        # and NOT echoed -- the console goes to Log Analytics, which the customer pays for per GB.
        $quiet = (@($Record.Tags) -contains 'PimQuiet')
        # 🔴 2.4.357 LIVE REGRESSION (internal, 2026-09-14 20:40Z): in the Linux container a Write-Host with no colour
        # carries ForegroundColor/BackgroundColor = -1 (the console has no colour), and re-echoing that value threw
        # "Cannot process the color because -1 is not a valid color" INSIDE the handler's pipeline -- every engine job
        # failed at its first colourless line. Only a defined ConsoleColor is passed on, and the echo can NEVER fail
        # the job: the console copy is a courtesy, the run is not.
        if (-not $quiet) { try {
            if ($md -is [System.Management.Automation.HostInformationMessage]) {
                $p = @{ Object = $md.Message; NoNewline = [bool]$md.NoNewLine }
                if (Test-PimConsoleColorValue $md.ForegroundColor) { $p.ForegroundColor = $md.ForegroundColor }
                if (Test-PimConsoleColorValue $md.BackgroundColor) { $p.BackgroundColor = $md.BackgroundColor }
                Write-Host @p
            } else { Write-Host $text }
        } catch { try { Write-Host $text } catch { } } }
    } elseif ($Record -is [System.Management.Automation.WarningRecord]) {
        $Capture.lines.Add("$stamp WARNING: $($Record.Message)")
        try { Write-Warning $Record.Message } catch { }
    } else {
        return $false
    }
    if ($Capture.persist -and $script:PimJobRunOutputFlushSeconds -gt 0 -and $Capture.lines.Count -gt $Capture.flushedCount -and
        ([datetime]::UtcNow - $Capture.lastFlush).TotalSeconds -ge $script:PimJobRunOutputFlushSeconds) {
        [void](Save-PimJobRunOutput -Name $Capture.name -RunId $Capture.runId -Lines $Capture.lines.ToArray() -Running)
        $Capture.lastFlush = [datetime]::UtcNow; $Capture.flushedCount = $Capture.lines.Count
    }
    return $true
}

function Complete-PimJobOutputCapture {
    param([Parameter(Mandatory)][object]$Capture)
    # A run that printed nothing stores nothing: queue-apply runs every tick, and an empty entry would be one more
    # pim.Settings write per job per tick for no reader.
    if (-not $Capture.persist -or -not "$($Capture.runId)" -or -not "$($Capture.name)" -or $Capture.lines.Count -eq 0) { return }
    [void](Save-PimJobRunOutput -Name $Capture.name -RunId $Capture.runId -Lines $Capture.lines.ToArray())
}

function Get-PimSchedulerStoreVerdict {
    <#
      BUG-45 -- decide whether an unreachable store is fatal. PURE: no SQL, no env, no output.

      MEASURED on the internal environment 2026-08-09/10. The tick was given correct SQL coordinates, acquired a
      managed-identity token, printed "[scheduler] SQL store wired -> ...", and then every single
      read failed with "Login failed for user '<token-identified principal>'" -- the contained DB
      user had never been created, because the deploy died before the grant (BUG-44). The tick
      could not read FeatureGates, fell back to built-in defaults, skipped EVERY job, and
      **exited 0**. Four consecutive executions reported Succeeded having done nothing at all.

      "Wired" is not "reachable", and that gap is the whole defect: a connection string resolves
      long before anyone proves a connection opens. So the probe is separate from the wiring, and
      its verdict is graded rather than boolean:

        fatal -- HOSTED and the store cannot be reached. There is no useful degraded mode here:
                 scheduler state does not persist (so every job looks due on every tick) and the
                 single-runner lease (BUG-36) cannot arbitrate between processes. Non-zero exit
                 is the only signal a cron Job has; taking it away is what made this invisible.
        warn  -- not hosted (a workstation run). Degrading to a file store is legitimate there.
        ok    -- reachable, or no SQL configured at all (file store by design).

      Deliberately NOT fatal: "every job was skipped by the feature gate". That is the DESIGNED
      safe default for a protected environment (SEC-02) and firing on it would make a correctly
      configured tenant fail forever. The defect is the unreachable store, not the gate.
    #>
    [CmdletBinding()]
    param(
        [bool]$Hosted,
        # SQL coordinates were supplied (PIM_SqlServer / PIM_SqlConnectionString).
        [bool]$SqlConfigured,
        # A connection string was successfully resolved from them.
        [bool]$ConnectionStringResolved,
        # A real read against the store succeeded.
        [bool]$ProbeOk,
        [string]$ProbeError = ''
    )
    if (-not $SqlConfigured) {
        if ($Hosted) {
            return [pscustomobject]@{ level = 'fatal'; reason = 'hosted-no-sql'
                detail = 'PIM_HOSTED=1 but no PIM_SqlServer/PIM_SqlConnectionString. A hosted tick has no durable store: scheduler state cannot survive the container and the single-runner lease cannot arbitrate between runs.' }
        }
        return [pscustomobject]@{ level = 'ok'; reason = 'file-store'; detail = 'no SQL configured -- file store (local run).' }
    }
    if (-not $ConnectionStringResolved) {
        $d = 'SQL coordinates are set but no connection string could be resolved from them.'
        if ($Hosted) { return [pscustomobject]@{ level = 'fatal'; reason = 'no-connection-string'; detail = $d } }
        return [pscustomobject]@{ level = 'warn'; reason = 'no-connection-string'; detail = $d }
    }
    if (-not $ProbeOk) {
        $d = "the SQL store was wired but is NOT reachable: $ProbeError"
        if ($Hosted) {
            return [pscustomobject]@{ level = 'fatal'; reason = 'store-unreachable'
                detail = ($d + " A 'Login failed for user <token-identified principal>' here means the identity has no contained DB user in this database -- the deploy's Grant-PimMiSql step did not run or did not succeed. Refusing to report success for a tick that can do no work.") }
        }
        return [pscustomobject]@{ level = 'warn'; reason = 'store-unreachable'; detail = $d }
    }
    return [pscustomobject]@{ level = 'ok'; reason = 'store-reachable'; detail = 'SQL store reachable.' }
}

# ---- state persistence (SQL settings -> memory) ---------------------------
# 🔒 SQL-ONLY (2026-09-13). SchedulerState, JobRunHistory and JobAcknowledgements live in
# pim.Settings. The JSON files beside $global:PIM_SchedulerStatePath (pim-scheduler-state.json,
# pim-scheduler-runs.json, pim-scheduler-acks.json) are no longer read or written. The in-process
# memory copy remains for ONE process (offline tests, a single tick) and is never presented as
# persistence: a save that does not reach SQL warns.
function Get-PimSchedulerState {
    # §95.2o: the state is merged by compare-and-set (Save-PimSchedulerJobStamps) -- read the same raw row when it has one.
    $cas = Get-PimCasStore
    if ($cas) {
        try {
            $raw = Get-PimSqlSettingRaw -ConnectionString $cas.Cs -Name (Get-PimSchedulerSettingName -Base 'SchedulerState')
            if ("$raw".Trim()) { $v = ConvertFrom-PimStoredJsonValue -Raw $raw; if ($v) { return $v } }
        } catch { Write-Warning "  [scheduler] SchedulerState raw read failed -- trying the settings reader: $($_.Exception.Message)" }
    }
    if (Get-Command Get-PimSetting -ErrorAction SilentlyContinue) {
        # B1-class hardening: Save-PimSchedulerState writes a STRING (already JSON), which
        # Set-PimSqlSetting then JSON-encodes again -- so the read comes back as text today and
        # this parse is correct. It is only correct BY SYMMETRY, though: a single-encoded value
        # (written by any other path) would come back already parsed and the parse would throw
        # into a bare catch, silently reverting the whole scheduler to file/memory state and
        # making every job look due. Accept both shapes, and never fail in silence.
        try {
            $v = Get-PimSetting -Name (Get-PimSchedulerSettingName -Base 'SchedulerState')
            if ($v) { if ($v -is [string]) { return ("$v" | ConvertFrom-Json) } else { return $v } }
        } catch { Write-Warning "  [scheduler] SchedulerState read failed -- using this process's in-memory state: $($_.Exception.Message)" }
    }
    return $script:PimSchedState
}
function Save-PimSchedulerState {
    param([Parameter(Mandatory)][object]$State)
    $script:PimSchedState = $State
    # §95.2o: written the same way it is read and merged (compare-and-set on the raw row) wherever that store exists.
    if (Get-PimCasStore) {
        $r = Update-PimCasSetting -Name (Get-PimSchedulerSettingName -Base 'SchedulerState') -Depth 8 -Mutate { param($cur) $State }
        if (-not $r.ok) { Write-Warning "[scheduler] SchedulerState did NOT persist. Every job will look due on the next tick." }
        return
    }
    $json = $State | ConvertTo-Json -Depth 8
    # 🔴 A PERSIST THAT FAILS SILENTLY IS INVISIBLE; ITS CONSEQUENCE IS NOT.
    # Every tick is a NEW process, so state that does not reach the store does not exist: the next
    # tick sees no last-run times and EVERY JOB LOOKS DUE EVERY TICK. Start-PimScheduler warns
    # loudly when the store is not WIRED -- but wired-and-failing produced the identical outcome
    # with no warning at all, because the write was in a bare catch.
    # 🔑 SQL is the only persistence; the memory copy above serves this process only.
    $saved = $false; $why = 'no SQL settings store (Set-PimSetting) is wired -- PIM v2 is SQL-only'
    if (Get-Command Set-PimSetting -ErrorAction SilentlyContinue) {
        try { Set-PimSetting -Name (Get-PimSchedulerSettingName -Base 'SchedulerState') -Value $json | Out-Null; $saved = $true } catch { $why = "$($_.Exception.Message)" }
    }
    if (-not $saved) { Write-Warning "[scheduler] SchedulerState did NOT persist ($why). Every job will look due on the next tick." }
}

# ---- run history + per-run logs (SQL settings -> memory) -------------------
# The scheduler keeps a bounded ring of recent runs so the Manager GUI can show
# "last run + result + log" and mark in-progress jobs. A run record:
#   { runId; name; type; scope; ok; ran; detail; status(running|completed|failed);
#     startedUtc; finishedUtc; durationMs; log(string) }
# Persisted in SQL pim.Settings 'JobRunHistory' (shared across the manager + scheduler
# processes); the in-memory copy serves one process only. No file (SQL-only).
$script:PimRunHistory     = $null            # in-memory (this process only)
$script:PimRunHistoryRead = $null            # @{ runs } = the runs as the last Update-PimJobRunHistory found or left them in the DATABASE; $null = not known
# §70.8 (2026-09-13): 50 -> 10. The ring is ONE pim.Settings value rewritten on every job run; at 50 per job it
# held 1,227 runs (1.98 MB) on internal and each save took ~6 s against the Basic tier's log-rate cap. Ten recent
# runs per job still answers "did it fail recently, and when" (Jobs tab failure history); full logs live in
# Log Analytics.
$script:PimRunHistoryMax  = 10               # ring size PER job name

function Get-PimJobRunHistory {
    # Returns an array of run records (newest first). Optional -Name filters to one job.
    param([string]$Name)
    $all = $null
    # §95.2o: where the ring is written by compare-and-set (Update-PimJobRunHistory), it is read from the same raw row.
    $cas = Get-PimCasStore
    if ($cas) {
        try {
            $raw = Get-PimSqlSettingRaw -ConnectionString $cas.Cs -Name 'JobRunHistory'
            if ("$raw".Trim()) { $tmp = ConvertFrom-PimStoredJsonValue -Raw $raw; $all = @($tmp) }
        } catch { Write-Warning "  [scheduler] JobRunHistory raw read failed -- trying the settings reader: $($_.Exception.Message)" }
    }
    # NOTE (PS 5.1): assign ConvertFrom-Json to a temp FIRST, then @($tmp). Wrapping the
    # pipeline directly -- @(... | ConvertFrom-Json) -- collapses a JSON array into a
    # single Object[] element (count 1) on Windows PowerShell. The temp forces enumeration.
    if ($null -eq $all -and (Get-Command Get-PimSetting -ErrorAction SilentlyContinue)) {
        # §70.8: two stored shapes -- the legacy double-encoded JSON TEXT (a string that parses to the array), and
        # the compact single-encoded array (comes back already parsed). Accept both; a parse failure is warned,
        # never silently turned into "no history".
        try {
            $v = Get-PimSetting -Name 'JobRunHistory'
            if ($v) {
                if ($v -is [string]) { $tmp = $v | ConvertFrom-Json; $all = @($tmp) }
                else { $all = @($v) }
            }
        } catch { Write-Warning "  [scheduler] JobRunHistory read failed -- using this process's in-memory history: $($_.Exception.Message)" }
    }
    if ($null -eq $all) { $all = @($script:PimRunHistory) }
    $all = @(@($all) | Where-Object { $_ })
    if ("$Name".Trim()) { $all = @($all | Where-Object { "$($_.name)" -eq "$Name" }) }
    return @($all | Sort-Object { Get-PimTimeSortKey $_.startedUtc } -Descending)
}
function Update-PimJobRunHistory {
    <#
      §95.2o: change the run-history ring by ONE compare-and-set (runs go side by side now; a plain read-modify-write lost
      a finished record and brought its 'running' record back). -Mutate gets the current runs and RETURNS the new list
      (or $null = no change). Without a compare-and-set store (one process): the old read-modify-write.
    #>
    # PIM 100.143: whether THIS change reached the store is left in $script:PimRunHistoryWriteOk (no pipeline output -- the
    # callers do not capture one). -Attempts: how many compare-and-set rounds before giving up (Update-PimCasSetting).
    param([Parameter(Mandatory)][scriptblock]$Mutate, [int]$Attempts = 8)
    $script:PimRunHistoryWriteOk = $false; $script:PimRunHistoryRead = $null
    # NOT named $Mutate inside the wrapper below: Update-PimCasSetting has its own $Mutate, and dynamic scope would find it.
    $historyMutate = $Mutate
    $r = Update-PimCasSetting -Name 'JobRunHistory' -Depth 8 -Attempts ([Math]::Max(1, $Attempts)) -Fallback {
        $f = $null
        if (Get-Command Get-PimSetting -ErrorAction SilentlyContinue) { try { $v = Get-PimSetting -Name 'JobRunHistory'; if ($v -is [string]) { $t = $v | ConvertFrom-Json; $f = @($t) } elseif ($v) { $f = @($v) } } catch { } }
        if ($null -eq $f) { $f = @($script:PimRunHistory) }
        ,@(@($f) | Where-Object { $_ })
    } -Mutate {
        param($cur)
        $n = & $historyMutate @(@($cur) | Where-Object { $_ })
        if ($null -eq $n) { return $null }
        ,@(Select-PimJobRunHistoryKept -Runs @($n))
    }
    if ($r.noStore) {
        $script:PimRunHistoryWriteOk = $true
        $n = & $Mutate @(Get-PimJobRunHistory)
        if ($null -ne $n) { Save-PimJobRunHistory -Runs @(Select-PimJobRunHistoryKept -Runs @($n)) }
        return
    }
    $script:PimRunHistoryWriteOk = [bool]$r.ok
    if ($r.ok -and $null -ne $r.value) {
        $script:PimRunHistory = @($r.value)
        $script:PimRunHistoryRead = @{ runs = @($r.value) }
    }
    if (-not $r.ok) { Write-Warning "[scheduler] JobRunHistory did NOT persist. Recent runs will not appear in the Jobs tab." }
}
function Save-PimJobRunHistory {
    param([object[]]$Runs = @())
    $script:PimRunHistory = @($Runs)
    # §95.2o: a store that is written by compare-and-set is overwritten the same way, so the two never disagree.
    if (Get-PimCasStore) {
        $r = Update-PimCasSetting -Name 'JobRunHistory' -Depth 8 -Mutate { param($cur) ,@(@($Runs) | Where-Object { $_ }) }
        if (-not $r.ok) { Write-Warning "[scheduler] JobRunHistory did NOT persist. Recent runs will not appear in the Jobs tab." }
        return
    }
    # Same cascade, same silence: run history that does not persist means the Jobs tab shows no
    # recent runs and an operator cannot tell a job that failed from one that never ran.
    # §70.8: the ARRAY is handed to the store, which serialises it ONCE (compact). This used to pass
    # pre-serialised, indented JSON TEXT, which the store JSON-encoded AGAIN -- every quote and newline
    # escaped, roughly doubling the bytes written on every job run.
    $saved = $false; $why = 'no SQL settings store (Set-PimSetting) is wired -- PIM v2 is SQL-only'
    if (Get-Command Set-PimSetting -ErrorAction SilentlyContinue) {
        try { Set-PimSetting -Name 'JobRunHistory' -Value ([object[]]@($Runs)) | Out-Null; $saved = $true } catch { $why = "$($_.Exception.Message)"; $script:PimRunHistoryWriteOk = $false }
    }
    if (-not $saved) { Write-Warning "[scheduler] JobRunHistory did NOT persist ($why). Recent runs will not appear in the Jobs tab." }
}
function Add-PimJobRunRecord {
    # Append one finished run to the ring, trimming to $script:PimRunHistoryMax per job.
    # -Attempts (PIM 100.143): a FINISHED run's record gets more compare-and-set rounds than a placeholder.
    param([Parameter(Mandatory)][object]$Run, [int]$Attempts = 8)
    # drop any prior 'running' placeholder for the same runId (it's now finished)
    Update-PimJobRunHistory -Attempts $Attempts -Mutate {
        param($all)
        $all = @($all)
        # PIM 100.166 (b): a run a person CANCELLED is final -- a late write by the stopped run (or a retry of its unsaved
        # record) never turns it back into completed / failed / running.
        if ("$($Run.runId)".Trim() -and "$($Run.status)" -ne 'cancelled' -and @($all | Where-Object { "$($_.runId)" -eq "$($Run.runId)" -and "$($_.status)" -eq 'cancelled' }).Count) { return $null }
        if ("$($Run.runId)".Trim()) { $all = @($all | Where-Object { "$($_.runId)" -ne "$($Run.runId)" }) }
        ,@(@($Run) + $all)
    }
}

# ---- PIM 100.143: a finished run's record that could not be written is HANDED OVER, never dropped -------------------
# Live 2026-10-14 07:05 UTC (a customer production environment, 2.4.622): the 07:00 execution started 4.5 minutes late and
# ran beside the 07:05 one, which wrote a record for every hourly job. The 07:00 execution's finished 'delta-admin-tap'
# record lost all 8 compare-and-set rounds on the run-history ring ("JobRunHistory changed under every one of 8 attempts
# -- this change was NOT saved"); the scheduler only warned, released the job's locks and ended Succeeded. Its 'running'
# record stayed, the 07:10 tick closed it as "finished without recording this run's result" and the uplink sent it as a
# FAILED pim-engine-delta, UNCLASSIFIED. Now: the record is kept in memory, retried before every later job and at the end
# of the tick, and the run keeps its 'job:<name>' lock until it lands -- so no other execution closes its 'running' record
# meanwhile, and the same job does not start again before its result is there. Only if the very last attempt fails too
# does the record stay 'running'; it is then closed as RUN-NO-RESULT (interrupted: once is not a failure).
$script:PimUnsavedRunRecords = $null   # runId -> finished run record not yet in the store (this process only)

function Add-PimUnsavedRunRecord {
    param([Parameter(Mandatory)][object]$Run)
    if ($null -eq $script:PimUnsavedRunRecords) { $script:PimUnsavedRunRecords = [ordered]@{} }
    $id = "$($Run.runId)".Trim(); if (-not $id) { return }
    $script:PimUnsavedRunRecords[$id] = $Run
}

function Test-PimRunRecordUnsaved {
    param([string]$RunId)
    return [bool]("$RunId".Trim() -and $null -ne $script:PimUnsavedRunRecords -and $script:PimUnsavedRunRecords.Contains("$RunId".Trim()))
}

function Save-PimUnsavedRunRecords {
    <#
      Write every finished run record this process could not write before, in ONE compare-and-set (each replaces its own
      'running' record by runId; a record another execution already closed as interrupted is replaced by the real result).
      -Owner: release the 'job:<name>' lock each of those runs kept until its record landed. Returns the number still unsaved.
    #>
    param([string]$Owner = '', [int]$Attempts = 16)
    if ($null -eq $script:PimUnsavedRunRecords -or -not $script:PimUnsavedRunRecords.Count) { return 0 }
    $pending = @($script:PimUnsavedRunRecords.Values)
    $ids = @{}; foreach ($p in $pending) { $ids["$($p.runId)"] = $true }
    Update-PimJobRunHistory -Attempts $Attempts -Mutate {
        param($all)
        ,@(@($pending) + @(@($all) | Where-Object { -not $ids.ContainsKey("$($_.runId)") }))
    }
    if (-not $script:PimRunHistoryWriteOk) { return [int]$script:PimUnsavedRunRecords.Count }
    foreach ($p in $pending) {
        $script:PimUnsavedRunRecords.Remove("$($p.runId)")
        Write-Host ("[scheduler] the run record of '{0}' (run {1}) is saved now, on a later attempt" -f "$($p.name)", "$($p.runId)") -ForegroundColor DarkYellow
        # Remove-PimAreaLocks is always loaded (PIM-JobLanes.ps1 is dot-sourced at the end of this file) -- never gated.
        # A release that fails is SAID (the lock then expires at its TTL), never swallowed.
        if ("$Owner".Trim()) {
            try { [void](Remove-PimAreaLocks -Owner $Owner -RunId "$($p.runId)") }
            catch { Write-Warning ("[scheduler] the job lock kept for run {0} ('{1}') was NOT released ({2}) -- it expires at its TTL" -f "$($p.runId)", "$($p.name)", $_.Exception.Message) }
        }
    }
    return 0
}

# BUG-264 (remainder): the ring was PER NAME, and triggered runs carry one-off names ('trigger:engine-delta:<scope list>',
# a live test's 'pime2e-<label>-<HHmmss>'), so every new name started a new ring that nothing ever evicted -- 887 KB on
# internal, read whole on every Jobs/Home load; a test environment held 43 one-off names a day after its rebuild. Names that only ever
# ran as TRIGGERS now share ONE pooled ring; a name that has a scheduled run keeps its own ring of $script:PimRunHistoryMax.
$script:PimRunHistoryAdHocMax = 30
function Select-PimJobRunHistoryKept {
    # PURE. The records to keep, newest first: $script:PimRunHistoryMax per scheduled job name, $script:PimRunHistoryAdHocMax
    # in total over the trigger-only names. A 'running' record is always kept (it is replaced by runId when it finishes).
    param([object[]]$Runs = @())
    $sorted = @(@($Runs) | Where-Object { $_ } | Sort-Object { Get-PimTimeSortKey $_.startedUtc } -Descending)
    $scheduled = @{}
    foreach ($r in $sorted) { if (-not ($r.PSObject.Properties['trigger'] -and [bool]$r.trigger)) { $scheduled["$($r.name)"] = $true } }
    $kept = New-Object System.Collections.Generic.List[object]
    $counts = @{}; $adHoc = 0
    foreach ($r in $sorted) {
        $n = "$($r.name)"
        if ("$($r.status)" -eq 'running') { $kept.Add($r); continue }
        if ($scheduled.ContainsKey($n)) {
            if (-not $counts.ContainsKey($n)) { $counts[$n] = 0 }
            if ($counts[$n] -lt $script:PimRunHistoryMax) { $kept.Add($r); $counts[$n]++ }
        } elseif ($adHoc -lt $script:PimRunHistoryAdHocMax) { $kept.Add($r); $adHoc++ }
    }
    return $kept.ToArray()
}
function Get-PimJobRunLog {
    # Read one run's log text by runId (for the GUI "Logs" button).
    param([Parameter(Mandatory)][string]$RunId)
    $rec = @(Get-PimJobRunHistory | Where-Object { "$($_.runId)" -eq "$RunId" }) | Select-Object -First 1
    if (-not $rec) { return $null }
    # The summary, then what the run PRINTED (Save-PimJobRunOutput) -- for a running job, what it has printed so far.
    $log = "$($rec.log)"
    $lineCount = 0
    $o = $null; try { $o = Get-PimJobRunOutput -Name "$($rec.name)" -RunId "$RunId" } catch { $o = $null }
    if ($o -and @($o.lines).Count) {
        $lineCount = @($o.lines).Count
        $hdr = "---- output ($(if ($o.running) { 'so far, still running' } else { 'complete' })$(if ([int]$o.omitted -gt 0) { "; $($o.omitted) line(s) omitted in the middle" })) ----"
        $log = $log + "`n`n" + $hdr + "`n" + (@($o.lines) -join "`n")
    } elseif ("$($rec.status)" -ne 'running') {
        $log = $log + "`n`n(no output was kept for this run -- it printed nothing, or it ran before run output was recorded)"
    }
    return [pscustomobject]@{ runId="$RunId"; name="$($rec.name)"; type="$($rec.type)"; status="$($rec.status)"; startedUtc="$($rec.startedUtc)"; finishedUtc="$($rec.finishedUtc)"; ok=[bool]$rec.ok; log=$log; outputLines=$lineCount }
}
# ---- [M6] failure history + overdue detection + acknowledge (pure core) -----
# These three are the Jobs-tab gaps called out in PIM s28 [M6]:
#   * failure history  -- recent runs per job with pass/fail/when (not just the last)
#   * overdue detection -- a job that SHOULD have fired by now but did not
#   * acknowledge/clear -- mute a known failure so the operator can clear the signal
# All are PURE (run records + a now-time injected) so they unit-test offline with no
# network, no clock dependency, and no store. The Manager/scheduler wrappers below
# (Get-PimJobFailureHistory / Set-PimRunAcknowledged) bind them to the run-history
# store; the cores take their inputs as parameters.

function Get-PimRunFailingItemCount {
    <#
      PURE. RUN-ITEMS-SHOWN-1: how many of the items that are failing now (Get-PimEngineItemFailures) did THIS run record? An item counts
      when it was last seen while the run ran, in a scope the run worked on: another job that ran at the same moment does not get it.
    #>
    param([Parameter(Mandatory)][object]$Run, [AllowEmptyCollection()][AllowNull()][object[]]$Items = @())
    if (-not @($Items | Where-Object { $_ }).Count -or "$($Run.type)" -notin @('engine-delta', 'engine-full')) { return 0 }
    $from = Get-PimUtcStamp $Run.startedUtc; $to = Get-PimUtcStamp $Run.finishedUtc
    if ($null -eq $from -or $null -eq $to) { return 0 }
    $sc = @(foreach ($k in 'checkedScopes', 'notCheckedScopes') { if ($Run.PSObject.Properties[$k]) { @($Run.$k) | ForEach-Object { "$_".Trim() } | Where-Object { $_ } } })
    if (-not $sc.Count) { $sc = @(Get-PimEngineJobScopeKeys -Job $Run) }
    $n = 0
    foreach ($i in @($Items | Where-Object { $_ })) {
        $seen = Get-PimUtcStamp $i.lastSeenUtc
        if ($null -ne $seen -and $seen -ge $from -and $seen -le $to -and $sc -contains "$($i.scope)") { $n++ }
    }
    return $n
}
function Get-PimRunFailureHistory {
    # PURE: given an array of run records (any order) for ONE OR MANY jobs, return the
    # recent runs newest-first with a normalised { ok; failed; when; status } shape, and
    # the failed subset surfaced. Acknowledged runs are still listed but flagged so the
    # GUI can dim/hide them. -Take bounds the recent window; -Name filters to one job.
    param(
        [object[]]$Runs = @(),
        [string]$Name,
        [int]$Take = 10,
        [string[]]$AcknowledgedRunIds = @(),
        [AllowEmptyCollection()][AllowNull()][object[]]$FailingItems = @()   # what is failing now: each run says how many of them are its own
    )
    $ackSet = @{}
    foreach ($id in @($AcknowledgedRunIds)) { if ("$id".Trim()) { $ackSet["$id"] = $true } }
    $list = @(@($Runs) | Where-Object { $_ })
    if ("$Name".Trim()) { $list = @($list | Where-Object { "$($_.name)" -eq "$Name" }) }
    # Only FINISHED runs count toward history (a 'running' placeholder is not a result).
    $finished = @($list | Where-Object { "$($_.status)" -ne 'running' -and "$($_.finishedUtc)".Trim() })
    $sorted = @($finished | Sort-Object { Get-PimTimeSortKey $_.startedUtc } -Descending)
    if ($Take -gt 0) { $recent = @($sorted | Select-Object -First $Take) } else { $recent = $sorted }
    $shaped = New-Object System.Collections.Generic.List[object]
    foreach ($r in $recent) {
        $rid = "$($r.runId)"
        $shaped.Add([pscustomobject]@{
            runId        = $rid
            name         = "$($r.name)"
            type         = "$($r.type)"
            scope        = "$($r.scope)"
            ok           = [bool]$r.ok
            # §95.2o: an INTERRUPTED run (an update restart, a platform stop) is not a failed run -- listed, never counted.
            # §100.45: a THROTTLED run is not a failed run either (amber, retried) -- until its streak is stuck.
            failed       = (-not [bool]$r.ok -and "$($r.status)" -ne 'interrupted' -and -not ("$($r.status)" -eq 'throttled' -and -not ($r.PSObject.Properties['throttleStuck'] -and [bool]$r.throttleStuck)))
            interrupted  = ("$($r.status)" -eq 'interrupted')
            throttled    = ("$($r.status)" -eq 'throttled')
            throttleStuck = [bool]("$($r.status)" -eq 'throttled' -and $r.PSObject.Properties['throttleStuck'] -and [bool]$r.throttleStuck)
            transientKind = $(if ("$($r.status)" -eq 'throttled' -and $r.PSObject.Properties['transientKind']) { "$($r.transientKind)" } else { '' })   # THROTTLE-TRUE-WORDS-1
            status       = "$($r.status)"
            detail       = "$($r.detail)"
            startedUtc   = "$($r.startedUtc)"
            finishedUtc  = "$($r.finishedUtc)"
            # [int64], not [int] -- a >24.9-day duration overflows Int32 and would throw
            # here even though the record was written correctly (BUG-04; fixing only the
            # write site left this narrowing cast to re-throw on READ).
            durationMs   = $(if ($r.PSObject.Properties['durationMs']) { [int64]$r.durationMs } else { [int64]0 })
            trigger      = [bool]$r.trigger
            reason       = "$($r.reason)"
            acknowledged = [bool]($ackSet.ContainsKey($rid))
            failingItems = [int](Get-PimRunFailingItemCount -Run $r -Items $FailingItems)
        })
    }
    $fails  = @($shaped | Where-Object { $_.failed })
    $unack  = @($fails | Where-Object { -not $_.acknowledged })
    $runsArr = @($shaped.ToArray())
    return [pscustomobject]@{
        runs            = $runsArr
        failures        = $fails
        failureCount    = $fails.Count
        unackedFailures = $unack.Count
        total           = $runsArr.Count
    }
}

function Get-PimJobStuckState {
    <#
      PIM 100.48 -- PURE. Is ONE job genuinely STUCK? Owner 2026-10-10 / 2026-10-13: a run that starts a few minutes late
      (behind another run in its area) is normal and says nothing; only a job that has not run for MORE than 3x its interval
      AND at least -MinMinutes (60) needs attention -- shown as "Has not run since <local time> - PIM Manager will start it
      again", never "overdue". Not stuck: switched off, on-demand (no cadence), running now, or never run (no basis).
      Returns @{ stuck; sinceUtc (the last run, ISO); thresholdMinutes; minutesSince }.
    #>
    param([Parameter(Mandatory)][object]$Job, [datetime]$NowUtc = [datetime]::UtcNow, [string]$LastRunUtc, [bool]$InProgress = $false, [int]$MinMinutes = 60)
    $out = [pscustomobject]@{ stuck = $false; sinceUtc = ''; thresholdMinutes = 0; minutesSince = 0 }
    $en = $true; if ($Job.PSObject.Properties['enabled']) { $en = [bool]$Job.enabled }
    $iv = 0; if ($Job.PSObject.Properties['intervalMinutes']) { $iv = [int]$Job.intervalMinutes }
    if (-not $en -or $iv -le 0 -or $InProgress) { return $out }
    $last = Get-PimUtcStamp $LastRunUtc
    if ($null -eq $last) { return $out }
    $limit = [Math]::Max(3 * $iv, $MinMinutes)
    $since = [int][Math]::Floor(($NowUtc.ToUniversalTime() - $last).TotalMinutes)
    $out.thresholdMinutes = $limit; $out.minutesSince = $since; $out.sinceUtc = $last.ToString('o')
    $out.stuck = ($since -gt $limit)
    return $out
}

function Get-PimJobOverdueState {
    # PURE: is ONE job overdue? Overdue = enabled, has a cadence, and its NEXT scheduled
    # run (last run + interval, or the persisted nextRunUtc) is in the past by more than a
    # grace margin AND it is not currently running. A never-run job is NOT "overdue" -- it
    # has simply never fired yet (the GUI surfaces that separately). Inputs are injected so
    # this is fully testable: -LastRunUtc / -NextRunUtc / -NowUtc.
    #   GraceMinutes = how late counts as overdue (default = max(1 cadence, 5 min)).
    param(
        [Parameter(Mandatory)][object]$Job,
        [datetime]$NowUtc = [datetime]::UtcNow,
        [string]$LastRunUtc,
        [string]$NextRunUtc,
        [bool]$InProgress = $false,
        [int]$GraceMinutes = 0
    )
    $now = $NowUtc.ToUniversalTime()
    $en = $true; if ($Job.PSObject.Properties['enabled']) { $en = [bool]$Job.enabled }
    $iv = 0; if ($Job.PSObject.Properties['intervalMinutes']) { $iv = [int]$Job.intervalMinutes }
    $result = [pscustomobject]@{ overdue = $false; expectedUtc = $null; overdueByMinutes = 0; reason = '' }
    if (-not $en)    { $result.reason = 'disabled';  return $result }
    if ($iv -le 0)   { $result.reason = 'on-demand'; return $result }   # no cadence -> never "overdue"
    if ($InProgress) { $result.reason = 'running';   return $result }
    # Resolve the EXPECTED fire time: prefer an explicit nextRunUtc; else last run + interval.
    $expected = $null
    # IMP-02: locale-safe; an unreadable stamp yields no basis -> 'never-run', not overdue.
    $tmp = Get-PimUtcStamp $NextRunUtc
    if ($null -ne $tmp) {
        $expected = $tmp
    } else {
        $tmp = Get-PimUtcStamp $LastRunUtc
        if ($null -ne $tmp) { $expected = $tmp.AddMinutes($iv) }
    }
    if ($null -eq $expected) { $result.reason = 'never-run'; return $result }   # no basis -> not overdue
    $grace = if ($GraceMinutes -gt 0) { $GraceMinutes } else { [Math]::Max(5, $iv) }
    $deadline = $expected.AddMinutes($grace)
    if ($now -gt $deadline) {
        $result.overdue = $true
        $result.expectedUtc = $expected.ToString('o')
        $result.overdueByMinutes = [int][Math]::Round(($now - $expected).TotalMinutes)
        $result.reason = "expected by $($expected.ToString('o')), now overdue by $($result.overdueByMinutes)m"
    } else {
        $result.expectedUtc = $expected.ToString('o')
        $result.reason = 'on-time'
    }
    return $result
}

# ---- acknowledge / clear (store-backed) -----------------------------------
# A bounded set of acknowledged runIds, persisted like the run history
# (SQL pim.Settings 'JobAcknowledgements'; the memory copy serves this process only).
# Acknowledging a failed run mutes its signal (failure/overdue badges) WITHOUT deleting
# the run record, so the audit trail stays intact.
$script:PimAckRunIds = $null

function ConvertFrom-PimSchedulerStoredList {
    # IMP-49 f (§33.28): one parse for a stored list. A value can come back as JSON text or already parsed
    # (depending on which writer stored it) -- the old `$v | ConvertFrom-Json` inside a bare catch turned an
    # already-parsed value into an exception, swallowed it, and silently served the in-process copy instead.
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return @() }
    if ($Value -is [string]) {
        $s = "$Value".Trim()
        if (-not $s) { return @() }
        # A one-element JSON array read back through ConvertFrom-Json arrives as its bare element -- not JSON.
        if (-not ($s.StartsWith('[') -or $s.StartsWith('{') -or $s.StartsWith('"'))) { return @($s) }
        # PS 5.1: ConvertFrom-Json emits a JSON array as ONE object -- assign first, then @() (the temp-then-@() idiom).
        $tmp = $s | ConvertFrom-Json
        return @(@($tmp) | Where-Object { $null -ne $_ })
    }
    return @(@($Value) | Where-Object { $null -ne $_ })
}
function Get-PimRunAcknowledgements {
    # Returns an array of acknowledged runIds (strings). SQL pim.Settings 'JobAcknowledgements',
    # else this process's memory copy (no file -- SQL-only).
    $all = $null
    if (Get-Command Get-PimSetting -ErrorAction SilentlyContinue) {
        try { $all = @(ConvertFrom-PimSchedulerStoredList -Value (Get-PimSetting -Name 'JobAcknowledgements')) }
        catch { Write-Warning "[scheduler] JobAcknowledgements could not be READ ($($_.Exception.Message)) -- only this process's acknowledgements are shown; acknowledged failures may re-appear." }
    }
    if ($null -eq $all) { $all = @($script:PimAckRunIds) }
    return @(@($all) | Where-Object { "$_".Trim() } | ForEach-Object { "$_" })
}
function Save-PimRunAcknowledgements {
    param([string[]]$RunIds = @())
    $clean = @(@($RunIds) | Where-Object { "$_".Trim() } | Select-Object -Unique | ForEach-Object { "$_" })
    $script:PimAckRunIds = $clean
    $json = (@($clean) | ConvertTo-Json -Depth 4)
    if ($null -eq $json) { $json = '[]' }
    # ConvertTo-Json on a single-element array yields a scalar; force an array literal.
    if ($clean.Count -eq 1) { $json = '["' + $clean[0] + '"]' }
    # An acknowledgement that does not persist re-raises the same failure on the next tick, so the
    # operator acks it again, and again -- looking like a fault that will not clear.
    $saved = $false; $why = 'no SQL settings store (Set-PimSetting) is wired -- PIM v2 is SQL-only'
    if (Get-Command Set-PimSetting -ErrorAction SilentlyContinue) {
        try { Set-PimSetting -Name 'JobAcknowledgements' -Value $json | Out-Null; $saved = $true } catch { $why = "$($_.Exception.Message)" }
    }
    if (-not $saved) { Write-Warning "[scheduler] JobAcknowledgements did NOT persist ($why). Acknowledged failures will re-appear." }
}
function Set-PimRunAcknowledged {
    # Acknowledge ("clear") one run by runId, or un-acknowledge with -Clear. Acknowledging
    # an already-acked run is idempotent. Returns the resulting ack set + whether it changed.
    param([Parameter(Mandatory)][string]$RunId, [switch]$Clear)
    $rid = "$RunId".Trim()
    if (-not $rid) { return [pscustomobject]@{ ok = $false; error = 'runId is required' } }
    $cur = @(Get-PimRunAcknowledgements)
    $has = ($cur -contains $rid)
    $changed = $false
    if ($Clear) {
        if ($has) { $cur = @($cur | Where-Object { $_ -ne $rid }); $changed = $true }
    } else {
        if (-not $has) { $cur = @($cur + $rid); $changed = $true }
    }
    # Bound the ack set so it can't grow forever (keep the most recent 500).
    if ($cur.Count -gt 500) { $cur = @($cur | Select-Object -Last 500) }
    if ($changed) { Save-PimRunAcknowledgements -RunIds $cur }
    return [pscustomobject]@{ ok = $true; runId = $rid; acknowledged = (-not [bool]$Clear); changed = $changed; count = $cur.Count }
}
function Test-PimRunAcknowledged {
    param([Parameter(Mandatory)][string]$RunId)
    return (@(Get-PimRunAcknowledgements) -contains "$RunId".Trim())
}
function Get-PimJobFailureHistory {
    # Store-backed convenience over Get-PimRunFailureHistory: reads the run-history ring +
    # the ack store, returns the recent runs (newest-first) + the failed subset, with each
    # run flagged acknowledged. -Name filters to one job; -Take bounds the window.
    param([string]$Name, [int]$Take = 10)
    $runs = @(Get-PimJobRunHistory -Name $Name)
    $acks = @(Get-PimRunAcknowledgements)
    $items = @(if (Get-Command Get-PimEngineItemFailures -ErrorAction SilentlyContinue) { Get-PimEngineItemFailures })
    return (Get-PimRunFailureHistory -Runs $runs -Name $Name -Take $Take -AcknowledgedRunIds $acks -FailingItems $items)
}

function Get-PimJobsStatus {
    # Build the GUI view model: one row per configured job, joined to the latest run
    # from the run history + the persisted scheduler state (last/next run). In-progress
    # jobs (a 'running' record with no finishedUtc) sort to the TOP, then the rest by
    # most-recent activity. Pure read -- never runs a job. -NowUtc lets tests inject time.
    # -PolicyHoldState (PIM 100.84): the CURRENT policy hold records, read by the caller -- @{ known; held = @(plan hashes);
    # approved = @(plan hashes) }. The Manager passes it (it does not load the engine's hold functions), so a job whose held
    # change set is no longer held by any provider stops saying "needs approval" there too -- the same rule the tick applies.
    param([object[]]$Jobs, [datetime]$NowUtc = [datetime]::UtcNow, [AllowNull()][object]$PolicyHoldState = $null)
    $now = $NowUtc.ToUniversalTime()
    $state = Get-PimSchedulerState
    if (-not $Jobs) {
        # The effective schedule, not state.jobs: state carries the cadence of whichever tick last
        # saved it. Last/next-run stamps are still joined from state below ($stateByName).
        $Jobs = @(Get-PimJobSchedule)
    }
    # The caller may pass the EFFECTIVE schedule (name/type/enabled/cadence only, no
    # last/next-run stamps -- e.g. the Manager's /api/jobs). Build a by-name lookup of the
    # PERSISTED scheduler state so we can fall back to its lastRunUtc/nextRunUtc stamps for
    # overdue/next-run -- otherwise an effective-schedule row would never look overdue.
    $stateByName = @{}
    if ($state -and $state.jobs) { foreach ($sj in @($state.jobs)) { if ("$($sj.name)".Trim()) { $stateByName["$($sj.name)"] = $sj } } }
    # §80.2: the hybrid worker heartbeat, read ONCE for the whole view (BUG-264: never a store read per job row)
    $hwHeartbeat = $null
    if (@($Jobs | Where-Object { "$($_.type)".Trim().ToLowerInvariant() -in $script:PimHybridWorkerJobTypes }).Count -and (Get-Command Get-PimSetting -ErrorAction SilentlyContinue)) {
        try { $raw = Get-PimSetting -Name 'HybridWorkerHeartbeat'; $hwHeartbeat = if ($raw -is [string]) { $raw | ConvertFrom-Json } else { $raw } } catch { $hwHeartbeat = $null }
    }
    if ($null -eq $hwHeartbeat) { $hwHeartbeat = [pscustomobject]@{} }   # "read, nothing there" -- not a reason to read again per row
    $history = @(Get-PimJobRunHistory)
    # BUG-264: the runs grouped by job ONCE (history order kept, newest first) -- a Where-Object over the whole history per
    # job made the Home overview's jobs tile ~2 s on the Manager's single request loop.
    $runsByName = @{}
    foreach ($hr in $history) { $hn = "$($hr.name)"; if (-not $runsByName.ContainsKey($hn)) { $runsByName[$hn] = New-Object System.Collections.ArrayList }; [void]$runsByName[$hn].Add($hr) }
    $acks = @(Get-PimRunAcknowledgements)        # [M6] muted runIds (failure/overdue signals cleared)
    # §95.2o: the lanes, read ONCE for the view -- which areas are held by which run, and which Run now presses are queued.
    # LOCKS-NOT-UNDERSTOOD-1: not known what is being worked on = no job starts, and the row says so
    $lockMap = $null; $locksUnread = ''
    try { $lockRaw = Get-PimSchedulerLocksRaw; if ("$($lockRaw.Backend)" -eq 'error') { $locksUnread = "$($lockRaw.Error)" } else { $lockMap = $lockRaw.Map } } catch { $locksUnread = "the job locks could not be read: $($_.Exception.Message)" }
    $pendTrig = @(); try { $pendTrig = @(Get-PimPendingTriggers) } catch { $pendTrig = @() }
    $jobScopeRead = $false; $jobScopeOnce = $null
    $rrCache = @{}       # NO-SILENT-ACTION-1: one gate read per feature key for the whole view (Get-PimJobRunRefusal)
    $hyOffOnce = $null   # PIM 100.139: is On-premises Active Directory switched off? (read once, on the first hybrid row)
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($j in @($Jobs)) {
        $name = "$($j.name)"
        $sj = $stateByName["$name"]              # persisted-state fallback for this job (may be $null)
        $runs = if ($runsByName.ContainsKey($name)) { @($runsByName[$name].ToArray()) } else { @() }
        # JOB-LAST-REAL-1 (internal 2026-11-15, owner: "this msg is useless"): a run that only SKIPPED this job (another
        # worker's job filter, e.g. a one-off run limited to other jobs) is not this job's result -- it hid the real last
        # outcome behind "not scheduled on this worker". The newest run that really ran wins; a skipped one only when
        # nothing else was ever recorded.
        $last = $runs | Where-Object { "$($_.status)" -ne 'skipped' } | Select-Object -First 1
        if (-not $last) { $last = $runs | Select-Object -First 1 }
        $inProg =@($runs | Where-Object { "$($_.status)" -eq 'running' -or -not "$($_.finishedUtc)".Trim() }) | Select-Object -First 1
        $en = $true; if ($j.PSObject.Properties['enabled']) { $en = [bool]$j.enabled }
        $iv = 0; if ($j.PSObject.Properties['intervalMinutes']) { $iv = [int]$j.intervalMinutes }
        $next = $null
        if ($j.PSObject.Properties['nextRunUtc'] -and "$($j.nextRunUtc)".Trim()) { $next = "$($j.nextRunUtc)" }
        elseif ($sj -and $sj.PSObject.Properties['nextRunUtc'] -and "$($sj.nextRunUtc)".Trim()) { $next = "$($sj.nextRunUtc)" }
        $lastRun = $null
        if ($last) { $lastRun = "$($last.startedUtc)" }
        elseif ($j.PSObject.Properties['lastRunUtc'] -and "$($j.lastRunUtc)".Trim()) { $lastRun = "$($j.lastRunUtc)" }
        elseif ($sj -and $sj.PSObject.Properties['lastRunUtc'] -and "$($sj.lastRunUtc)".Trim()) { $lastRun = "$($sj.lastRunUtc)" }
        $status = 'idle'
        if ($inProg) { $status = 'running' }
        elseif ($last) { $status = "$($last.status)" }
        # "Never run" = no run-history record AND no persisted lastRunUtc on the job.
        # This is the normal state on a fresh deployment (or before the scheduler has
        # ticked once) -- the row must NOT look dead. We synthesize a forward-looking
        # nextRunUtc (now + cadence) so the GUI can say "no runs yet -- next run <time>"
        # instead of an empty "-" for BOTH last and next run. The flag lets the GUI
        # render the explicit message; the synthesized time is clearly marked so it is
        # never mistaken for a scheduler-persisted next-run.
        $neverRun = (-not $last -and -not $lastRun)
        $nextSynth = $false
        if (-not "$next".Trim() -and $en -and $iv -gt 0) {
            $next = (Get-PimNextRunUtc -Job $j -FromUtc $now).ToString('o')
            $nextSynth = $true
        }
        # [M6] OVERDUE: did this job miss its scheduled fire window? Compute against the
        # PERSISTED next-run (job-carried or state-fallback) -- NOT the synthesized one,
        # so a never-run job is not "overdue", only "never fired".
        # 🔴 B10 (2026-09-10) -- A JOB THAT RAN 32 SECONDS AGO WAS SHOWN "overdue 12m".
        # Screenshot: queue-apply, cadence 5 min, Status ok, Last run 32s ago, Next run 12m AGO,
        # and the banner escalating it as "a scheduled run did not fire on time". Those cannot all
        # be true -- a job that ran 32s ago on a 5-minute cadence is next due ~4 minutes from now.
        # 🔑 The view trusted a persisted nextRunUtc that was OLDER THAN THE LAST RUN. A next-run
        # stamp that precedes the run it was supposed to schedule is stale BY DEFINITION: the run
        # already happened, so the stamp describes a fire window that is closed. Whatever failed to
        # advance it (a path that records history without advancing cadence, or two workers each
        # persisting only their own slice of the shared state blob), the view must never claim a
        # job that just ran is late. So: if lastRun >= persistedNext, the stamp is spent -- recompute
        # the expectation from lastRun + cadence, which is what the scheduler itself would have
        # written. This holds regardless of mechanism, which is the point: the operator asked this
        # exact question once before, it was ANSWERED IN CHAT and never guarded, and it came back.
        # 🔒 INVARIANT, asserted in Test-PimScheduler.ps1: after a successful run, nextRun is
        # strictly in the future and overdue is false.
        $persistNext = $null
        if ($j.PSObject.Properties['nextRunUtc'] -and "$($j.nextRunUtc)".Trim()) { $persistNext = "$($j.nextRunUtc)" }
        elseif ($sj -and $sj.PSObject.Properties['nextRunUtc'] -and "$($sj.nextRunUtc)".Trim()) { $persistNext = "$($sj.nextRunUtc)" }
        # B10: retire a next-run stamp the last run has already overtaken, and re-derive it from
        # the run that actually happened. Locale-safe parsing (IMP-02) on both sides; an unreadable
        # stamp changes nothing and falls through to the existing never-run handling.
        $nextStale = $false
        if ("$persistNext".Trim() -and "$lastRun".Trim() -and $iv -gt 0) {
            $pn = Get-PimUtcStamp $persistNext
            $lr = Get-PimUtcStamp $lastRun
            if ($null -ne $pn -and $null -ne $lr -and $lr -ge $pn) {
                $persistNext = $lr.AddMinutes($iv).ToString('o')
                $nextStale = $true
                # The GUI shows this value, so keep the two in step -- a row that says
                # "next run 12m ago" while claiming not to be overdue is just a different lie.
                $next = $persistNext
            }
        }
        # 🔴 THE VIEW SHOWED THE NEW CADENCE AND THE OLD NEXT RUN (internal, 2026-09-12):
        # delta-workloads, "every 30 min", last run 20s ago, next run in 52m. The row's interval came
        # from the effective schedule (30) while its next-run came from state written under the old
        # one (60). A stamp more than one interval past the last run cannot be what the current
        # cadence schedules, so re-derive it -- the same rule Resolve-PimSchedulerJobs applies for the
        # tick, so the view and the runner agree. Also when the stored cadence differs outright
        # (a cadence that GREW would otherwise keep the old, shorter slot on screen).
        if (-not $nextStale -and "$persistNext".Trim() -and $iv -gt 0) {
            $pn = Get-PimUtcStamp $persistNext
            if ($null -ne $pn) {
                $lr = $null; if ("$lastRun".Trim()) { $lr = Get-PimUtcStamp $lastRun }
                $cap = if ($null -ne $lr) { $lr.AddMinutes($iv) } else { $now.AddMinutes($iv) }
                $oldIv = $null
                if ($sj -and $sj.PSObject.Properties['intervalMinutes'] -and "$($sj.intervalMinutes)".Trim()) { try { $oldIv = [int]$sj.intervalMinutes } catch { } }
                $cadenceChanged = ($null -ne $oldIv -and $oldIv -ne $iv -and $null -ne $lr)
                # 120s margin: the runner anchors on the slot, which may sit up to its 60s due tolerance
                # after the job's actual start.
                if ($cadenceChanged -or $pn -gt $cap.AddSeconds(120)) {
                    $persistNext = $cap.ToString('o')
                    $next = $persistNext
                    $nextStale = $true
                }
            }
        }
        $od = Get-PimJobOverdueState -Job $j -NowUtc $now -LastRunUtc "$lastRun" -NextRunUtc "$persistNext" -InProgress ([bool]$inProg)
        # 🔴 BUG-112 -- SCOPE IS A PROPERTY OF THE JOB, NOT OF ITS LAST RUN.
        # BUG-92 stopped RECORDING an out-of-scope dispatch as a failure, but the Jobs view
        # still judged each job by its most recent run record. So nine jobs this deployment
        # never runs sat in `failed / no-handler-registered` from BEFORE that fix, with next
        # runs 7-17 HOURS away -- they would have stayed red until tomorrow, kept an "Ack"
        # button, and counted toward "10 failing" the whole time.
        # 🔑 The last run's status is stale data about a question that no longer applies. The
        # worker's scope is persisted by the runner (Save-PimJobScopeToStore), so the view can
        # answer "does this deployment run this job at all?" directly and stop inferring it
        # from history. Out of scope => never failing, never overdue, never needs attention.
        # BUG-264: read ONCE per view (above the loop) -- it was one SQL read per job, ~0.9 s for 36 jobs on a test environment.
        if (-not $jobScopeRead) { $jobScopeOnce = Get-PimPersistedJobScope; $jobScopeRead = $true }
        $jobScope   = $jobScopeOnce
        $outOfScope = $false
        if ($jobScope -and @($jobScope).Count -gt 0) {
            $outOfScope = ("$($j.type)".Trim().ToLowerInvariant() -notin @($jobScope))
        }
        if ($outOfScope) { $od = [pscustomobject]@{ overdue = $false; expectedUtc = $null; overdueByMinutes = 0; reason = 'not scheduled on this deployment' } }
        # PIM 100.139: a hybrid worker job while On-premises Active Directory is switched OFF under Features -- shown as
        # switched off: never late, never failing, never "hybrid worker not seen", never counted under needs attention. The
        # gate is read ONCE per view (only when the view has a hybrid job at all).
        $featOff = $false
        if ("$($j.type)".Trim().ToLowerInvariant() -in $script:PimHybridWorkerJobTypes) {
            if ($null -eq $hyOffOnce) { $hyOffOnce = [bool](Test-PimHybridAdFeatureOff) }
            $featOff = [bool]$hyOffOnce
        }
        if ($featOff) { $od = [pscustomobject]@{ overdue = $false; expectedUtc = $null; overdueByMinutes = 0; reason = $script:PimHybridAdOffText } }
        # [M6] LAST-RUN ACK: is the latest FAILED run muted? + recent failure count.
        $lastRunId = $(if ($last) { "$($last.runId)" } else { '' })
        $lastAcked = ($lastRunId -and ($acks -contains $lastRunId))
        $finishedRuns = @($runs | Where-Object { "$($_.status)" -ne 'running' -and "$($_.finishedUtc)".Trim() })
        $recentWindow = @($finishedRuns | Sort-Object { Get-PimTimeSortKey $_.startedUtc } -Descending | Select-Object -First 10)
        # §95.2o: an interrupted run (update restart, platform stop) is not a failed run; two in a row at the head are (below).
        # §100.45: a THROTTLED run (Microsoft rate-limited it, nothing applied, retried by the next run) is not a failed run --
        # amber, never red -- until its streak is STUCK (throttleStuck: PIM is not handling it), then it is failing.
        $isThrottleOk = { param($x) "$($x.status)" -eq 'throttled' -and -not ($x.PSObject.Properties['throttleStuck'] -and [bool]$x.throttleStuck) }
        $allNotOk     = @($recentWindow | Where-Object { -not [bool]$_.ok -and "$($_.status)" -ne 'interrupted' -and -not (& $isThrottleOk $_) })
        $interruptedRuns = @($recentWindow | Where-Object { "$($_.status)" -eq 'interrupted' })
        $throttledRuns   = @($recentWindow | Where-Object { "$($_.status)" -eq 'throttled' })
        # 🔴 BUG-113 -- "NO HANDLER HERE" IS NOT A FAILED RUN, IT IS A MISSING CAPABILITY.
        # Measured in prod 2026-08-30: every single red count in the Jobs view -- tenant-cache 9,
        # reminders 9, daily-summary 9, tier-report 9, discovery-entra/azure/powerbi 5 each,
        # full-reconcile 5 -- was `no-handler-registered`, and NOT ONE was a run that went wrong.
        # tenant-cache's most recent run was a healthy refresh of 146 Entra roles.
        # 🔑 Nothing about it is per-run: it is one fact about the worker, repeated once per
        # tick. Counting it per run inflates one deployment fact into "9 failures", attaches an
        # Ack button to something no acknowledgement can fix, and buries the failures that ARE
        # runs. It is the same class BUG-92 fixed at RECORD time -- but records already written
        # live in the history ring for 50 runs, so the view has to answer for them too.
        $unrunnable   = @($allNotOk | Where-Object { "$($_.detail)" -match '^no-handler' })
        $recentFails  = @($allNotOk | Where-Object { "$($_.detail)" -notmatch '^no-handler' })
        # 🔑 A FAILURE THE JOB HAS SINCE RECOVERED FROM IS NOT "FAILING" (operator, 2026-09-14: "3 jobs are still
        # failing, how to fix" -- delta-pim-azure-policies had run clean for two hours, its last run was green, and it
        # still counted as failing with NO Ack button, because Ack is offered only when the LAST run failed). A failed
        # run older than a later COMPLETED, ok run is recovered: still counted and listed under History, never demanding
        # attention. A placeholder ('unimplemented') or skipped run is not a recovery.
        $lastGood = @($recentWindow | Where-Object { [bool]$_.ok -and "$($_.status)" -eq 'completed' }) | Select-Object -First 1
        $lastGoodAt = if ($lastGood) { Get-PimUtcStamp "$($lastGood.startedUtc)" } else { $null }
        $isRecovered = { param($run) if ($null -eq $lastGoodAt) { return $false }; $t = Get-PimUtcStamp "$($run.startedUtc)"; return ($null -ne $t -and $t -lt $lastGoodAt) }
        # 🔴 2026-09-21 (operator: "we should NOT acknowledge something manually. it must show the real time state of the
        # jobs and self-heal"): a job is failing ONLY while its LATEST run failed -- the unbroken run of failures at the
        # head of its history. Any later run that did not fail (completed, or held for approval) ends it by itself; no
        # Ack is consulted. Before this, a failure stayed "failing" until a later COMPLETED run, so a job whose newest
        # run was HELD showed "1 failing" + "1 needs approval" while the Overview (last run) said 0.
        # A placeholder ('unimplemented') / skipped run and a no-handler record say nothing about the job's health, so
        # they are stepped over, not treated as a recovery.
        $headFails = New-Object System.Collections.Generic.List[object]
        # §95.2o: an INTERRUPTED run says nothing about the job (stepped over) -- unless it happens twice in a row at the head,
        # then the job is failing ("interrupted N times in a row" is a real problem: too long, out of memory). A failure that a
        # LATER clean run of OTHER jobs on the same scopes has fixed (it started after the failed run ended) is healed too.
        $intrHead = New-Object System.Collections.Generic.List[object]
        $jobScopeKeys = @(); if ("$($j.type)" -in @('engine-delta', 'engine-full')) { try { $jobScopeKeys = @(Get-PimEngineJobScopeKeys -Job $j) } catch { $jobScopeKeys = @() } }
        $healedBy = $null
        foreach ($r in $recentWindow) {
            $st = "$($r.status)"
            # PIM 100.166 (b): a CANCELLED run (a person stopped it) says nothing about the job's health -- stepped over, never a
            # failure and never a recovery.
            if ($st -in @('unimplemented', 'skipped', 'cancelled') -or "$($r.detail)" -match '^no-handler') { continue }
            if ($st -eq 'interrupted') { if (-not $headFails.Count) { [void]$intrHead.Add($r) }; continue }
            if (& $isThrottleOk $r) { if (-not $headFails.Count) { break }; continue }   # §100.45: the newest throttled run decides: retrying, not failing
            if ([bool]$r.ok -or $st -eq 'held') { break }
            if (-not $headFails.Count) { $healedBy = Get-PimCoveringCleanRun -FailedRun $r -ScopeKeys $jobScopeKeys -History $history; if ($healedBy) { break } }
            [void]$headFails.Add($r)
        }
        if ($intrHead.Count -ge 2) { foreach ($x in @($intrHead.ToArray())) { $headFails.Insert(0, $x) } }
        $headIds = @($headFails.ToArray() | ForEach-Object { "$($_.runId)" })
        $recoveredFails = @($recentFails | Where-Object { "$($_.runId)" -notin $headIds })
        $unackedFails = [object[]]$headFails.ToArray()
        # BUG-112: a job this deployment does not run has no failures to answer for. Its
        # history is real and stays readable under History -- but it must not demand an Ack or
        # be counted as failing, or the operator is asked to acknowledge a bug we already fixed.
        # 🔴 BUG-114 -- a placeholder handler is NOT a clean run, and it is not a failure either.
        # These records carry ok=$true (the dispatch worked), so they never reach $allNotOk and
        # are counted here from their own status. Before this they were indistinguishable from a
        # real converged run: the view called them "no-op".
        $unimplemented = @($recentWindow | Where-Object { "$($_.status)" -eq 'unimplemented' })
        # 71.13: a HELD run (a safety breaker awaiting approval) is neither a failure nor a success. It needs
        # attention until a LATER completed run shows the approved plan applied -- the same recovery rule as a failure.
        $heldRuns = @($recentWindow | Where-Object { "$($_.status)" -eq 'held' })
        $standingHeld = @($heldRuns | Where-Object { -not (& $isRecovered $_) })
        # ...an administrator hold is judged by its own scope (Get-PimJobStandingHold), not by a later good run of the whole job
        $standingHeld = @($heldRuns | Where-Object { $hr = $_; $standingHeld -contains $hr -or @(Get-PimRunAdminHolds -Run $hr).Count })
        # What still waits, and for whom -- one answer for the whole row (Get-PimJobStandingHold).
        $sh = Get-PimJobStandingHold -Runs $recentWindow -Standing $standingHeld -PolicyHoldState $PolicyHoldState
        $standingHeld = @($sh.needsPerson); $approvedPending = $sh.approvedPending; $heldResolved = $sh.heldResolved; $heldRetry = $sh.heldRetry
        if ($outOfScope -or $featOff) { $recentFails = @(); $unackedFails = @(); $recoveredFails = @(); $unrunnable = @(); $unimplemented = @(); $heldRuns = @(); $standingHeld = @() }
        # §95.2o QUEUED / WAITING (operator 2026-10-07: "i have run them manually many times"): a Run now that is queued, or a
        # due run, while another run holds the area it writes, says what it waits for -- never "overdue" or "failed".
        $myTrig = @($pendTrig | Where-Object { $_ -and (("$(if ($_.PSObject.Properties['job']) { $_.job })".Trim() -eq $name) -or (-not "$(if ($_.PSObject.Properties['job']) { $_.job })".Trim() -and "$($_.type)" -eq "$($j.type)" -and "$($_.scope)" -eq "$(if ($j.PSObject.Properties['scope']) { $j.scope })")) })
        $queued = [bool]($myTrig.Count -and -not $inProg -and -not $outOfScope -and -not $featOff)
        $queuedSince = if ($queued) { $q0 = Get-PimUtcStamp $myTrig[0].requestedUtc; if ($null -ne $q0) { $q0.ToString('o') } else { '' } } else { '' }
        $dueNow = $false; if ($en -and "$persistNext".Trim()) { $pnx = Get-PimUtcStamp $persistNext; $dueNow = ($null -ne $pnx -and $pnx -le $now) }
        $waitingFor = ''; $waitingArea = ''; $waitingSince = ''; $waitingSlot = $false
        if (($queued -or $dueNow) -and -not $inProg -and -not $outOfScope -and -not $featOff -and $null -ne $lockMap) {
            $ls = $null; try { $ls = Get-PimJobLaneState -Job $j -Map $lockMap -NowUtc $now } catch { $ls = $null }
            if ($ls -and $ls.conflict) {
                $waitingFor = "$($ls.conflict.job)" -replace '^job:', ''
                $waitingArea = "$($ls.conflict.area)"
                $waitingSince = if ($queuedSince) { $queuedSince } else { "$persistNext" }
            } elseif ($ls -and $ls.capReached) { $waitingSlot = $true; $waitingSince = if ($queuedSince) { $queuedSince } else { "$persistNext" } }
        }
        $waitingWhy = ''
        if ($locksUnread -and ($queued -or $dueNow) -and -not $inProg -and -not $outOfScope -and -not $featOff) {
            $waitingWhy = "Not started: PIM Manager cannot see which jobs are running now, so it starts nothing. It looks again at every run, and the job starts when it can. The reason: $locksUnread."
            $waitingSince = if ($queuedSince) { $queuedSince } else { "$persistNext" }
        }
        if ($waitingFor -or $waitingSlot -or $queued -or $waitingWhy) { $od = [pscustomobject]@{ overdue = $false; expectedUtc = $od.expectedUtc; overdueByMinutes = 0; reason = 'waiting' } }
        # PIM 100.48 (owner 2026-10-10 / 2026-10-13: "people dont undersand what overdue means"): a run that starts a few minutes
        # late is NORMAL -- 'overdue' stays in the data as a quiet "next run waiting", never a badge or a banner. Only a job that
        # is genuinely STUCK (no run for more than 3x its interval AND at least an hour) needs attention.
        $stk = [pscustomobject]@{ stuck = $false; sinceUtc = '' }
        if (-not $outOfScope -and -not $featOff -and -not $queued -and -not $waitingFor -and -not $waitingSlot) {
            $stk = Get-PimJobStuckState -Job $j -NowUtc $now -LastRunUtc "$lastRun" -InProgress ([bool]$inProg)
        }
        $jobAreas = @(); try { $jobAreas = @((Get-PimJobAreas -Job $j).areas) } catch { $jobAreas = @() }
        # PIM 100.166 (c): a RUNNING run whose progress mark (on its lock) has not moved for the threshold -- one calm line,
        # amber, never a number in the menu, never "failed"; it clears itself when the run moves on or ends.
        $np = $null
        if ($inProg -and $null -ne $lockMap) {   # PIM-JobLanes.ps1 is dot-sourced by this file: no capability gate
            $lk = @(@($lockMap.Values) | Where-Object { $_ -and "$($_.runId)".Trim() -and "$($_.runId)" -eq "$($inProg.runId)" }) | Select-Object -First 1
            if ($lk) { try { $np = Get-PimRunProgressState -Lock $lk -NowUtc $now } catch { $np = $null } }
        }
        # STALL-1 (b): the same running run, going more than twice its usual length (median of its last successful runs,
        # 10-min floor) -- reported, never stopped; clears itself when it ends.
        $ou = $null
        if ($inProg -and $null -ne $lockMap -and "$($inProg.runId)".Trim()) {
            $sub = [ordered]@{}; foreach ($lkk in @($lockMap.Keys)) { $lv = $lockMap[$lkk]; if ($lv -and "$($lv.runId)" -eq "$($inProg.runId)") { $sub[$lkk] = $lv } }
            if ($sub.Count) { try { $ou = @(Get-PimStalledRuns -Map $sub -NowUtc $now -Runs $history | Where-Object { $_.overUsual }) | Select-Object -First 1 } catch { $ou = $null } }
        }
        $rows.Add([pscustomobject]@{
            name            = $name
            type            = "$($j.type)"
            scope           = $(if ($j.PSObject.Properties['scope']) { "$($j.scope)" } else { '' })
            intervalMinutes = $iv
            cadence         = (Format-PimCadence -IntervalMinutes $iv)
            enabled         = $en
            status          = $status
            inProgress      = [bool]$inProg
            neverRun        = [bool]$neverRun
            lastRunUtc      = $lastRun
            # SCHED-1: when the last run FINISHED -- the cadence counts from here (the Jobs view says so)
            lastFinishedUtc = $(if ($j.PSObject.Properties['lastFinishedUtc'] -and "$($j.lastFinishedUtc)".Trim()) { "$($j.lastFinishedUtc)" } elseif ($sj -and $sj.PSObject.Properties['lastFinishedUtc'] -and "$($sj.lastFinishedUtc)".Trim()) { "$($sj.lastFinishedUtc)" } elseif ($last -and $last.PSObject.Properties['finishedUtc']) { "$($last.finishedUtc)" } else { '' })
            lastResult      = $(if ($last) { "$($last.detail)" } else { '' })
            lastOk          = $(if ($last) { [bool]$last.ok } else { $null })
            # BUG-92: the GUI needs the THREE-WAY outcome, not just ok/not-ok. Without this
            # the Overview can only ask "did it fail?", and "not scheduled on this worker"
            # has no answer to that question except the wrong one.
            lastStatus      = $(if ($last -and $last.PSObject.Properties['status']) { "$($last.status)" } elseif ($last) { $(if ($last.ok) { 'completed' } else { 'failed' }) } else { '' })
            # BUG-112: the GUI renders these muted and excludes them from "needs attention".
            outOfScope      = [bool]$outOfScope
            # §80.2: the hybrid worker as this job sees it ($null for every other job) -- live / plan-only / not seen
            # PIM 100.139: switched off under Features (On-premises Active Directory) -- the page shows a grey "switched off"
            featureOff      = $(if ($featOff) { 'hybrid.ad' } else { '' })
            featureOffText  = $(if ($featOff) { $script:PimHybridAdOffText } else { '' })
            # NO-SILENT-ACTION-1 pt 1: Run now would be refused (a feature off / not licensed) -- the page says so on the button
            runRefusal      = $($rr = $null; if (-not $outOfScope) { try { $rr = Get-PimJobRunRefusal -Job $j -Cache $rrCache } catch { $rr = $null } }; if ($rr) { [ordered]@{ code = "$($rr.code)"; feature = "$($rr.feature)"; label = "$($rr.label)"; where = "$($rr.where)"; text = "$($rr.text)" } } else { $null })
            # PIM 100.48: genuinely stuck (no run for > 3x the interval AND >= 1 h) -- the only "late" that needs attention
            stuck           = [bool]$stk.stuck
            stuckSinceUtc   = "$($stk.sinceUtc)"
            noProgress        = [bool]($np -and $np.noProgress)
            noProgressSinceUtc = $(if ($np -and $np.noProgress) { "$($np.sinceUtc)" } else { '' })
            noProgressMinutes = $(if ($np -and $np.noProgress) { [int]$np.minutes } else { 0 })
            noProgressText    = $(if ($np -and $np.noProgress) { "$($np.text)" } else { '' })
            overUsual         = [bool]$ou
            overUsualMinutes  = $(if ($ou) { [int]$ou.runMinutes } else { 0 })
            usualMinutes      = $(if ($ou) { $ou.usualMinutes } else { $null })
            overUsualText     = $(if ($ou) { "Running for $($ou.runMinutes) min, over twice its usual $($ou.usualMinutes) min -- the run keeps going; this clears itself when it ends." } else { '' })
            hybridWorker    = $(if ($featOff) { $null } elseif ("$($j.type)".Trim().ToLowerInvariant() -in $script:PimHybridWorkerJobTypes) { Get-PimHybridWorkerJobStatus -Type "$($j.type)" -NowUtc $now -Heartbeat $hwHeartbeat } else { $null })
            lastRan         = $(if ($last) { [bool]$last.ran } else { $null })
            # DRIFT-LINE-TRUE-1: what the last engine run changed, and how many planned changes it left -- $null = not known
            lastApplied     = $(if ($last -and $last.PSObject.Properties['appliedChanges'] -and $null -ne $last.appliedChanges) { [int]$last.appliedChanges } else { $null })
            lastChangesLeft = $(if ($last -and $last.PSObject.Properties['changesLeft'] -and $null -ne $last.changesLeft) { [int]$last.changesLeft } else { $null })
            lastDurationMs  = $(if ($last) { [int64]$last.durationMs } else { $null })   # [int64] -- see BUG-04
            lastRunId       = $lastRunId
            lastAcknowledged   = [bool]$lastAcked
            runningRunId    = $(if ($inProg) { "$($inProg.runId)" } else { '' })
            nextRunUtc      = $next
            nextRunSynthesized = [bool]$nextSynth
            # B10: true when the persisted next-run had been overtaken by the last run and was
            # re-derived here. Surfaced so "why does this differ from the store?" is answerable
            # without reading code -- and so a test can prove the re-derivation actually fired.
            nextRunRederived   = [bool]$nextStale
            overdue            = [bool]$od.overdue
            overdueByMinutes   = [int]$od.overdueByMinutes
            expectedRunUtc     = "$($od.expectedUtc)"
            recentFailureCount = $recentFails.Count
            unackedFailureCount = $unackedFails.Count
            # Failed runs followed by a later clean run (see $isRecovered): shown muted, never "failing".
            recoveredFailureCount = $recoveredFails.Count
            # The runs Ack clears: every failure still standing, not only the newest. A job whose last run was a
            # placeholder (Run now on a tick-only type before 2.4.357) has lastOk=true, and Ack was never offered.
            unackedFailureRunIds = @($unackedFails | ForEach-Object { "$($_.runId)" } | Where-Object { $_ })
            # ISO 'o' from the parsed stamp: pwsh 7's ConvertFrom-Json hands back a [datetime], which "$()" renders in
            # the host culture (the history is JSON-round-tripped through pim.Settings).
            lastSuccessUtc     = $(if ($null -ne $lastGoodAt) { $lastGoodAt.ToUniversalTime().ToString('o') } else { '' })
            # BUG-113: reported SEPARATELY and rendered muted -- the operator still sees that the
            # job has no implementation on this worker, but it never shows as a red failed run.
            unrunnableCount    = $unrunnable.Count
            # BUG-114: reported separately from BOTH failures and successes. "No handler at all"
            # (unrunnableCount) and "a handler that is a placeholder" (this) are different
            # deployment facts, and neither is a run that went wrong.
            unimplementedCount = $unimplemented.Count
            # 71.13: held runs (awaiting an operator's approval), and whether one is still standing.
            heldCount          = $heldRuns.Count
            needsApproval      = [bool]($standingHeld.Count -gt 0)
            approvedPending    = [bool]$approvedPending   # held, but every change set it named is approved -- applies on the next run
            heldResolved       = [bool]$heldResolved      # PIM 100.84: held earlier, and no provider holds that change set any more
            heldRetry          = [bool]$heldRetry         # held only because something could not be read: waits, tries again by itself
            heldDetail         = $(if ($standingHeld.Count) { "$(@($standingHeld)[0].detail)" } else { '' })
            # §95.2o lanes: the Jobs page section, what the job writes, and what a queued / due run waits for
            group              = (Get-PimJobGroup -Type "$($j.type)")
            # UPLINK-QUIET: the label a person sees ('uplink' -> 'Invardia support link'); name / type are unchanged
            displayName        = (Get-PimJobDisplayName -Name "$($j.name)" -Type "$($j.type)")
            areas              = @($jobAreas)
            queued             = [bool]$queued
            queuedSinceUtc     = "$queuedSince"
            waitingFor         = "$waitingFor"
            waitingArea        = "$waitingArea"
            waitingForSlot     = [bool]$waitingSlot
            waitingWhy         = "$waitingWhy"
            waitingSinceUtc    = "$waitingSince"
            interruptedCount   = $interruptedRuns.Count
            # §100.45: throttled runs in the recent window, and whether the latest run's throttled streak is STUCK
            throttledCount     = $throttledRuns.Count
            throttleStuck      = [bool]($last -and "$($last.status)" -eq 'throttled' -and $last.PSObject.Properties['throttleStuck'] -and [bool]$last.throttleStuck)
            transientKind      = $(if ($last -and "$($last.status)" -eq 'throttled' -and $last.PSObject.Properties['transientKind']) { "$($last.transientKind)" } else { '' })   # throttled | service
            healedBy          = $(if ($healedBy) { "$($healedBy.name)" } else { '' })
            healedAtUtc        = $(if ($healedBy) { "$($healedBy.startedUtc)" } else { '' })
        })
    }
    # Running first, then what needs a person -- FAILED (unacknowledged), then NEEDS APPROVAL, then overdue -- then the rest
    # (operator 2026-09-21: "maybe sort the jobs so failed are top in list" / "hard to go through all"); within each group
    # by last activity (newest first), then name.
    $sorted = @($rows | Sort-Object `
        @{ Expression = { if ($_.inProgress) { 0 } elseif ($_.unackedFailureCount -gt 0) { 1 } elseif ($_.needsApproval) { 2 } elseif ($_.stuck) { 3 } elseif ($_.waitingFor -or $_.waitingForSlot -or $_.queued) { 4 } else { 5 } } }, `
        @{ Expression = { "$($_.lastRunUtc)" }; Descending = $true }, `
        @{ Expression = { $_.name } })
    return [pscustomobject]@{
        jobs       = @($sorted)
        generatedUtc = $now.ToString('o')
        runningCount = @($rows | Where-Object { $_.inProgress }).Count
        overdueCount = @($rows | Where-Object { $_.overdue }).Count
        failingCount = @($rows | Where-Object { $_.unackedFailureCount -gt 0 }).Count
        # PIM 100.48: genuinely stuck jobs, and what the "Needs attention" banner + the menu number count: FAILING or STUCK
        # (never merely late -- overdueCount stays in the data only, the page no longer shows it)
        stuckCount     = @($rows | Where-Object { $_.stuck }).Count
        # PIM 100.166 (c): running without progress -- shown on the Jobs page only, NEVER in attentionCount (a warning puts
        # no number in the menu; owner 2026-10-12)
        noProgressCount = @($rows | Where-Object { $_.noProgress }).Count
        attentionCount = @($rows | Where-Object { $_.unackedFailureCount -gt 0 -or $_.stuck }).Count
        # 71.13: jobs with a standing HOLD (needs approval) -- counted under "needs attention", never under failing.
        heldCount    = @($rows | Where-Object { $_.needsApproval }).Count
        # §95.2o: runs waiting for an area (or a free slot) and Run now presses queued -- shown, never counted as attention
        waitingCount = @($rows | Where-Object { $_.waitingFor -or $_.waitingForSlot -or $_.waitingWhy }).Count
        queuedCount  = @($rows | Where-Object { $_.queued }).Count
        laneCap      = (Get-PimLaneCap)
        total        = $rows.Count
        historyCount = $history.Count      # BUG-264: the Home tile's "any run recorded" without a second history read
    }
}
function Format-PimCadence {
    param([int]$IntervalMinutes)
    $m = [int]$IntervalMinutes
    if ($m -le 0)       { return 'on-demand' }
    if ($m -lt 60)      { return "every $m min" }
    if ($m -eq 60)      { return 'hourly' }
    if ($m -lt 1440)    { $h = [Math]::Round($m / 60.0, 1); return "every $h h" }
    if ($m -eq 1440)    { return 'daily' }
    $d = [Math]::Round($m / 1440.0, 1); return "every $d d"
}
function ConvertTo-PimErrorStackLines {
    <#
      PURE. IMP-269. $_.ScriptStackTrace -> at most -Max lines "at <function>, <file name>: line <n>". Only the file NAME
      (no folder) and nothing after the line number, so no path, argument or data reaches the run record.
    #>
    param([AllowEmptyString()][string]$StackTrace = '', [int]$Max = 8)
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($l in @("$StackTrace" -split "`r?`n")) {
        if ($out.Count -ge $Max) { break }
        $t = "$l".Trim(); if (-not $t) { continue }
        if ($t -match '^at (?<fn>[^,]*), (?<file>.*): line (?<n>\d+)') {
            $file = "$($Matches.file)".Trim()
            $leaf = if ($file -and $file -ne '<No file>') { ($file -split '[\\/]')[-1] } else { '<no file>' }
            $out.Add(("at {0}, {1}: line {2}" -f "$($Matches.fn)".Trim(), $leaf, $Matches.n))
        }
    }
    return @($out.ToArray())
}

function ConvertTo-PimRunLogText {
    # Build a readable per-run log from a dispatch result object. Handlers may add a
    # 'log' (string or string[]); otherwise we synthesize from detail + sub-results.
    param([object]$Result, [object]$Job, [datetime]$StartedUtc)
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add(("[{0}] job '{1}' (type={2}{3})" -f $StartedUtc.ToString('o'), "$($Job.name)", "$($Job.type)", $(if ($Job.PSObject.Properties['scope'] -and "$($Job.scope)".Trim()) { " scope=$($Job.scope)" } else { '' })))
    if ($Result) {
        $lines.Add("result.ok      = $([bool]$Result.ok)")
        if ($Result.PSObject.Properties['detail']) { $lines.Add("detail         = $($Result.detail)") }
        # IMP-269: the failed handler's stack (function, file, line).
        if ($Result.PSObject.Properties['stack'] -and @($Result.stack).Count) { foreach ($s in @($Result.stack)) { $lines.Add("stack          $s") } }
        $inner = if ($Result.PSObject.Properties['result']) { $Result.result } else { $null }
        if ($inner) {
            if ($inner.PSObject.Properties['ran'])    { $lines.Add("ran            = $([bool]$inner.ran)") }
            if ($inner.PSObject.Properties['whatIf']) { $lines.Add("whatIf         = $([bool]$inner.whatIf)") }
            if ($inner.PSObject.Properties['detail'] -and "$($inner.detail)" -ne "$($Result.detail)") { $lines.Add("handler.detail = $($inner.detail)") }
            if ($inner.PSObject.Properties['log'] -and $inner.log) { foreach ($l in @($inner.log)) { $lines.Add("$l") } }
        }
    }
    # framework §12.11f item 2 / PIM 100.144a: what the signed-request check said during this run (observe: "would have
    # refused"; enforce: refused), so Jobs > Engine logs & errors shows it. Mode off = no line. Consumed once.
    if (Get-Command Get-PimSignedRequestRunLogLines -ErrorAction SilentlyContinue) { try { foreach ($l in @(Get-PimSignedRequestRunLogLines)) { $lines.Add("$l") } } catch { } }
    return ($lines -join "`n")
}
function Set-PimRunThrottleState {
    <#
      §100.45 (owner 2026-10-10: "did you not fix this across all jobs" / "maybe even have a throttle category ... it is not
      to alert me about, except if you cannot handle it, but this is normal"). THE ONE PLACE, for EVERY job: both completion
      paths (Write-PimJobRunRecord and Invoke-PimJobForceStart) pass their finished record through here before it is stored.
      A 'failed' record whose every cause is Microsoft throttling or a Microsoft service that did not answer and which applied
      nothing (Get-PimRunTransientKind) becomes status 'throttled' -- ok stays $false (the run did not do its work) --
      and carries its streak (Get-PimThrottleStreak): throttleCount, throttleSinceUtc, throttleStuck, throttleAlert.
      THROTTLE-TRUE-WORDS-1 (3.1.97): transientKind = throttled (a rate limit) | service (a Microsoft service did not answer) and
      throttleStreakKind (+ mixed) choose the WORDS here, in the mail and on the page; PIM's own database is neither: 'failed'.
      Anything else is returned unchanged. Never throws: a fault here leaves the record 'failed' (it alerts as before).
      -Previous is for tests; otherwise the job's previous run that says something about its health is read from history.
    #>
    param([Parameter(Mandatory)][object]$Run, [object]$Previous, [switch]$PreviousGiven)
    try {
        if ("$($Run.status)" -ne 'failed') { return $Run }
        if (-not (Get-Command Get-PimRunTransientKind -ErrorAction SilentlyContinue)) { return $Run }
        $trKind = "$(Get-PimRunTransientKind -Text "$($Run.detail)")"
        if (-not $trKind) { return $Run }
        $prev = $Previous
        if (-not $PreviousGiven -and $null -eq $prev) {
            $prev = @(Get-PimJobRunHistory -Name "$($Run.name)" | Where-Object {
                "$($_.runId)" -ne "$($Run.runId)" -and "$($_.finishedUtc)".Trim() -and "$($_.status)" -notin @('running', 'skipped', 'unimplemented', 'interrupted', 'cancelled') }) | Select-Object -First 1
        }
        $Run | Add-Member -NotePropertyName transientKind -NotePropertyValue $trKind -Force
        $thr = if (Get-Command Get-PimThrottleAlertThresholds -ErrorAction SilentlyContinue) { Get-PimThrottleAlertThresholds } else { [pscustomobject]@{ afterRuns = 12; afterHours = 6 } }
        $s = if (Get-Command Get-PimThrottleStreak -ErrorAction SilentlyContinue) { Get-PimThrottleStreak -Previous $prev -Run $Run -AfterRuns $thr.afterRuns -AfterHours $thr.afterHours } else { [pscustomobject]@{ count = 1; sinceUtc = "$($Run.startedUtc)"; stuck = $false; alert = $false; kind = $trKind } }
        $Run | Add-Member -NotePropertyName status -NotePropertyValue 'throttled' -Force
        $Run | Add-Member -NotePropertyName throttled -NotePropertyValue $true -Force
        $Run | Add-Member -NotePropertyName throttleCount -NotePropertyValue ([int]$s.count) -Force
        $Run | Add-Member -NotePropertyName throttleSinceUtc -NotePropertyValue "$($s.sinceUtc)" -Force
        $Run | Add-Member -NotePropertyName throttleStuck -NotePropertyValue ([bool]$s.stuck) -Force
        $Run | Add-Member -NotePropertyName throttleAlert -NotePropertyValue ([bool]$s.alert) -Force
        $Run | Add-Member -NotePropertyName throttleStreakKind -NotePropertyValue "$($s.kind)" -Force
        $trWords = if ($trKind -eq 'service') { "A Microsoft service did not answer; the run is tried again by itself ($([int]$s.count) in a row). " } else { "Microsoft throttled this run; it retries automatically ($([int]$s.count) in a row). " }
        $Run | Add-Member -NotePropertyName detail -NotePropertyValue ($trWords + "$($Run.detail)") -Force
    } catch { Write-Verbose "[scheduler] throttle classification skipped: $($_.Exception.Message)" }
    return $Run
}

function Set-PimRunFailureStreak {
    <#
      ALERT-QUIET-1 (framework ALERT-MAIL-1 point 2, 2026-12-06). Both completion paths pass their finished record through here
      AFTER Set-PimRunThrottleState: every record gets the job's intervalMinutes (daily-or-rarer jobs mail on the first failure),
      and a record still 'failed' gets its streak (Get-PimFailureStreak): failCount, failSinceUtc -- Invoke-PimJobRunAlert mails it
      only from the 3rd in a row. Never throws: a fault leaves the record without failCount, which mails as before.
      -Previous is for tests; otherwise the job's previous run that says something about its health is read from history.
      3.1.84 (3.1.83 review A minor 1): a TRIGGER run (Run now from the Manager, a delta trigger) carries a job built from the
      trigger with NO intervalMinutes -- its cadence is then the EFFECTIVE schedule's row of that name (Get-PimJobSchedule: the
      catalog + the Manager's saved JobSchedule, in memory), so a daily job's failed Run now still mails on the first failure.
      -Schedule is for tests (default Get-PimJobSchedule).
    #>
    param([Parameter(Mandatory)][object]$Run, [AllowNull()][object]$Job, [object]$Previous, [switch]$PreviousGiven, [AllowNull()][object[]]$Schedule = $null)
    try {
        $iv = 0; if ($Job -and $Job.PSObject.Properties['intervalMinutes']) { try { $iv = [int]$Job.intervalMinutes } catch { $iv = 0 } }
        if ($iv -le 0 -and "$($Run.name)".Trim()) {
            $sch = $Schedule; if ($null -eq $sch) { $sch = @(); try { if (Get-Command Get-PimJobSchedule -ErrorAction SilentlyContinue) { $sch = @(Get-PimJobSchedule) } } catch { $sch = @() } }
            $row = @(@($sch) | Where-Object { $_ -and "$($_.name)" -eq "$($Run.name)" }) | Select-Object -First 1
            if ($row -and $row.PSObject.Properties['intervalMinutes']) { try { $iv = [int]$row.intervalMinutes } catch { $iv = 0 } }
            if ($iv -lt 0) { $iv = 0 }
        }
        $Run | Add-Member -NotePropertyName intervalMinutes -NotePropertyValue $iv -Force
        if ("$($Run.status)" -ne 'failed') { return $Run }
        if (-not (Get-Command Get-PimFailureStreak -ErrorAction SilentlyContinue)) { return $Run }
        $prev = $Previous
        if (-not $PreviousGiven -and $null -eq $prev) {
            $prev = @(Get-PimJobRunHistory -Name "$($Run.name)" | Where-Object {
                "$($_.runId)" -ne "$($Run.runId)" -and "$($_.finishedUtc)".Trim() -and "$($_.status)" -notin @('running', 'skipped', 'unimplemented', 'interrupted', 'cancelled') }) | Select-Object -First 1
        }
        $s = Get-PimFailureStreak -Previous $prev -Run $Run
        $Run | Add-Member -NotePropertyName failCount -NotePropertyValue ([int]$s.count) -Force
        $Run | Add-Member -NotePropertyName failSinceUtc -NotePropertyValue "$($s.sinceUtc)" -Force
    } catch { Write-Verbose "[scheduler] failure streak skipped: $($_.Exception.Message)" }
    return $Run
}

function Get-PimEngineAdminHoldText {
    <# PURE over an engine run's results. What the administrator check holds, one line per scope, those that need a person first; '' = nothing. #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$Results = @())
    $all = @(foreach ($r in @($Results)) { if ($r -and $r.PSObject.Properties['warnings']) { foreach ($w in @($r.warnings)) { if ("$w" -match '\[(LAST-GLOBAL-ADMIN|ADMIN-CHECK-RETRY|EMERGENCY-UNNAMED)\]') { "$($r.scope): $w" } } } })
    return (@(@($all | Where-Object { $_ -match '\[(LAST-GLOBAL-ADMIN|EMERGENCY-UNNAMED)\]' }) + @($all | Where-Object { $_ -notmatch '\[(LAST-GLOBAL-ADMIN|EMERGENCY-UNNAMED)\]' })) -join '; ')
}

function Format-PimEngineScopeCounts {
    <# PURE. One area of an engine job's line: 'Groups:c1/u0/r2', plus what could not be read and what was refused. PASS-NOT-MADE-SAID-1: what a step did not make (notMade) is not counted as created. #>
    param([AllowNull()][object]$Result)
    if ($null -eq $Result) { return '' }
    $nr = 0; if ($Result.PSObject.Properties['notRead'] -and $Result.notRead) { $nr = [int]$Result.notRead }
    $nm = 0; if ($Result.PSObject.Properties['notMade'] -and $Result.notMade) { $nm = [int]$Result.notMade }
    return "$($Result.scope):c$(if ($nm) { [Math]::Max(0, [int]$Result.create - $nm) } else { $Result.create })/u$($Result.update)/r$($Result.remove)$(if ($nr) { " (not read: $nr)" })$(if ($nm) { " (not made: $nm)" })"
}

function New-PimEngineRunResult {
    <#
      The ONE place where an engine job's handler makes its result (the run record is written from it). -Fields: what the handler's own branch
      says (detail, waiting, warning ..., held / heldCount / holds of a policy change set). What the administrator check holds is added here for
      every branch: the run is then HELD -- whatever else it was -- with its count and its text. A plan (-WhatIf) holds nothing.
    #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$Results = @(), [Parameter(Mandatory)][System.Collections.IDictionary]$Fields, [switch]$WhatIf)
    $n = 0; if (-not $WhatIf) { foreach ($r in @($Results)) { if ($r -and $r.PSObject.Properties['adminHeld']) { $n += [int]$r.adminHeld } } }
    $o = [ordered]@{ ran = $true; whatIf = [bool]$WhatIf; held = $false; heldCount = 0; detail = '' }
    foreach ($k in @($Fields.Keys)) { $o[$k] = $Fields[$k] }
    # which scopes this run looked at, which it did not, and what the administrator check holds in which -- as lists, on every return
    $chk = @(); $nc = @(); $adm = @(); $ncTxt = @()
    foreach ($r in @($Results)) {
        if ($null -eq $r -or -not "$($r.scope)".Trim()) { continue }
        $sc = "$($r.scope)".Trim(); $off = $r.PSObject.Properties['skippedFeature'] -and "$($r.skippedFeature)".Trim()
        if ($r.PSObject.Properties['notChecked'] -and $r.notChecked) { $ncTxt += "$sc NOT CHECKED ($($r.skippedReason)$($r.error))"; if (-not $off) { $nc += $sc; continue } }
        $chk += $sc   # a feature switched off is looked at: nothing is done there, so nothing waits there
        $w = @(if ($r.PSObject.Properties['warnings']) { @($r.warnings) | ForEach-Object { "$_" } })
        if (@($w | Where-Object { $_ -match '\[(LAST-GLOBAL-ADMIN|EMERGENCY-UNNAMED)\]' }).Count) { $adm += "$sc|last" } elseif (@($w | Where-Object { $_ -match '\[ADMIN-CHECK-RETRY\]' }).Count) { $adm += "$sc|retry" }
    }
    if (-not $Fields.Contains('notChecked')) { $o.notChecked = @($ncTxt); if ($ncTxt.Count) { $o.detail = "$($o.detail) | $($ncTxt -join '; ')" } }
    $o.unreadScopes = @(if (-not $WhatIf) { Get-PimScopesWithUnread -Results @($Results) })
    $o.checkedScopes = @(if (-not $WhatIf) { $chk }); $o.notCheckedScopes = @($nc); $o.adminHolds = @(if (-not $WhatIf) { $adm })
    # DRIFT-LINE-TRUE-1: 'ran' only says that the job ran. appliedChanges = what this run really changed; changesLeft = what it planned and did
    # not change (create / update / remove are PLANNED counts). $null = not known: a scope without the number, a scope not checked, a plan.
    $ap = 0; $left = 0; $seen = 0; $known = $true
    foreach ($r in @($Results)) {
        if ($null -eq $r) { continue }
        $seen++
        if ($r.PSObject.Properties['unreadGroups'] -and @($r.unreadGroups).Count) { $known = $false }   # what waits there is not known
        if (-not $r.PSObject.Properties['applied'] -or $null -eq $r.applied) { $known = $false; continue }
        $ap += [int]$r.applied
        $left += [Math]::Max(0, [int]$r.create + [int]$r.update + [int]$r.remove - [int]$r.applied)
    }
    if (-not $seen) { $known = $false }
    $o.appliedChanges = $(if ($WhatIf) { 0 } elseif ($known -or $ap -gt 0) { $ap } else { $null })
    $o.changesLeft = $(if ($known -and -not $WhatIf -and -not $nc.Count) { $left } else { $null })
    # removals that wait because the protection settings could not be read: said once, a WARNING, what is left is not known
    if (-not $WhatIf -and @(@($Results) | Where-Object { $_ -and $_.PSObject.Properties['settingsWait'] -and $_.settingsWait }).Count) { $o.warning = $true; $o.changesLeft = $null; $o.detail = "$($o.detail) | $(Get-PimSettingsWaitText)" }
    if ($n) { $o.held = $true; $o.heldCount = $n + [int]$o.heldCount; $o.detail = "$($o.detail) | HELD: $(Get-PimEngineAdminHoldText -Results $Results)" }
    return [pscustomobject]$o
}

function Get-PimRunAdminHolds {
    <# PURE. What the administrator check holds in one stored run: @{ scope; basis = last | retry }. A run stored without the list but with the tags: one entry for scope '*'. #>
    param([AllowNull()][object]$Run)
    if ($null -eq $Run) { return @() }
    if ($Run.PSObject.Properties['adminHolds']) { return @(foreach ($x in @($Run.adminHolds)) { $p = "$x" -split '\|', 2; if ($p[0].Trim()) { [pscustomobject]@{ scope = $p[0].Trim(); basis = "$($p[1])".Trim() } } }) }
    $d = "$($Run.detail)"
    if ($d -match '\[(LAST-GLOBAL-ADMIN|EMERGENCY-UNNAMED)\]') { return @([pscustomobject]@{ scope = '*'; basis = 'last' }) }
    if ($d -match '\[ADMIN-CHECK-RETRY\]') { return @([pscustomobject]@{ scope = '*'; basis = 'retry' }) }
    return @()
}

function Test-PimRunSettlesAdminHold {
    <# PURE. Did this (newer) stored run look at -Scope and hold nobody there? Only a run that names the scopes it checked can say so. '*': it looked at all it should and holds nothing. #>
    param([AllowNull()][object]$Run, [Parameter(Mandatory)][string]$Scope)
    if ($null -eq $Run -or "$($Run.status)" -notin @('completed', 'held', 'warning') -or -not $Run.PSObject.Properties['checkedScopes']) { return $false }
    $held = @(Get-PimRunAdminHolds -Run $Run)
    if ($Scope -eq '*') { return (@($Run.checkedScopes).Count -gt 0 -and -not @($Run.notCheckedScopes | Where-Object { "$_".Trim() }).Count -and -not $held.Count) }
    return ((@($Run.checkedScopes) | Where-Object { "$_" -ieq $Scope }) -and -not @($held | Where-Object { $_.scope -ieq $Scope -or $_.scope -eq '*' }).Count)
}

function Get-PimJobStandingHold {
    <#
      The ONE answer to "what of this job's held runs still waits, and for whom". -Runs: its recent runs, newest first; -Standing: the held ones no
      later completed run has settled (for a policy change set). What the administrator check holds is judged per scope: it waits until a newer run
      CHECKED that scope and held nobody there (Test-PimRunSettlesAdminHold) -- a newer run that did not check that scope settles nothing.
        needs a person   an administrator hold that needs a person ('last'); a policy change set (PlanHash) neither approved nor gone; a hold that names neither
        waits, retries   only a read that did not work ('retry')
        approved         every change set it names is approved: it applies on the next run
        resolved         nothing it held waits any more
      @{ needsPerson (runs); heldRetry; approvedPending; heldResolved } -- at most one of the last three, and none while anything needs a person.
      -PolicyHoldState: the hold records the caller read (@{ known; held; approved }); $null = the engine's own functions are asked, once.
    #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$Runs = @(), [AllowNull()][AllowEmptyCollection()][object[]]$Standing = @(), [AllowNull()][object]$PolicyHoldState = $null)
    $hashesOf = { param($r) @([regex]::Matches("$($r.detail)", '(?i)PlanHash\s+([0-9a-f]{64})') | ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() } | Select-Object -Unique) }
    $ids = @{}; foreach ($r in @($Standing)) { if ($r) { $ids["$($r.runId)"] = $true } }
    $approved = @{}; $live = @{}; $known = $false
    if (@($Standing | Where-Object { $_ -and @(& $hashesOf $_).Count }).Count) {
        if ($null -ne $PolicyHoldState) {
            $known = [bool]$PolicyHoldState.known
            foreach ($x in @($PolicyHoldState.approved)) { if ("$x".Trim()) { $approved["$x".Trim().ToLowerInvariant()] = $true } }
            foreach ($x in @($PolicyHoldState.held)) { if ("$x".Trim()) { $live["$x".Trim().ToLowerInvariant()] = $true } }
        } elseif (Get-Command Get-PimPolicyMassChangeApproval -ErrorAction SilentlyContinue) {
            $known = [bool](Get-Command Get-PimPolicyMassHold -ErrorAction SilentlyContinue)
            foreach ($prov in 'GroupsPolicies', 'EntraRolePolicies', 'AzResPolicies') {
                try { $ap = Get-PimPolicyMassChangeApproval -Provider $prov; if ($ap -and "$($ap.planHash)".Trim()) { $approved["$($ap.planHash)".Trim().ToLowerInvariant()] = $true } } catch { Write-Verbose "approval of ${prov} not read: $($_.Exception.Message)" }
                if ($known) { try { $ch = Get-PimPolicyMassHold -Provider $prov; if ($ch -and "$($ch.planHash)".Trim()) { $live["$($ch.planHash)".Trim().ToLowerInvariant()] = $true } } catch { $known = $false } }
            }
        }
    }
    $list = @($Runs | Where-Object { $null -ne $_ })
    $person = @(); $retry = 0; $appr = 0; $any = $false
    for ($i = 0; $i -lt $list.Count; $i++) {
        $r = $list[$i]; if ("$($r.status)" -ne 'held') { continue }
        $stand = $ids.ContainsKey("$($r.runId)")
        $newer = @(if ($i -gt 0) { $list[0..($i - 1)] })
        $adm = @(Get-PimRunAdminHolds -Run $r)
        $open = @($adm | Where-Object { $sc = $_.scope; -not @($newer | Where-Object { Test-PimRunSettlesAdminHold -Run $_ -Scope $sc }).Count })
        if (-not $stand -and -not $open.Count) { continue }
        $any = $true
        $h = @(if ($stand) { & $hashesOf $r })
        $gone = @($h | Where-Object { $known -and -not $live.ContainsKey($_) }); $openH = @($h | Where-Object { -not $approved.ContainsKey($_) -and $gone -notcontains $_ })
        if (@($open | Where-Object { $_.basis -ne 'retry' }).Count -or $openH.Count -or ($stand -and -not $h.Count -and -not $adm.Count)) { $person += $r }
        elseif ($open.Count) { $retry++ }
        elseif ($h.Count -gt $gone.Count) { $appr++ }
    }
    $calm = $any -and -not $person.Count
    return [pscustomobject]@{ needsPerson = $person; heldRetry = [bool]($calm -and $retry); approvedPending = [bool]($calm -and -not $retry -and $appr); heldResolved = [bool]($calm -and -not $retry -and -not $appr) }
}

function Add-PimRunAdminFields {
    <# The scope lists and the change counts of an engine run (New-PimEngineRunResult) onto its run record; nothing when the handler gave none. #>
    param([Parameter(Mandatory)][object]$Run, [AllowNull()][object]$Inner)
    if ($null -eq $Inner) { return $Run }
    foreach ($k in 'checkedScopes', 'notCheckedScopes', 'adminHolds') { if ($Inner.PSObject.Properties[$k]) { $Run | Add-Member -NotePropertyName $k -NotePropertyValue @($Inner.$k) -Force } }
    foreach ($k in 'appliedChanges', 'changesLeft') { if ($Inner.PSObject.Properties[$k]) { $Run | Add-Member -NotePropertyName $k -NotePropertyValue $Inner.$k -Force } }
    return $Run
}

function Set-PimTrialRunMark {
    <#
      TRIAL-CLOSES-NOTHING-1. Both completion paths pass their record through here. A trial run (-WhatIf) that went well is 'skipped': it says
      nothing about the health of the job. Here it says so in its own words, names no scope and no step as good, and closes only what a trial
      run opened: an on-premises worker that stands on plan only has no other runs. The failure of a real run stays open until a real run did its work.
    #>
    param([Parameter(Mandatory)][object]$Run, [switch]$Trial)
    if (-not $Trial) { return $Run }
    $Run | Add-Member -NotePropertyName trialRun -NotePropertyValue $true -Force
    foreach ($k in 'scopes', 'stepsOk') { if ($Run.PSObject.Properties[$k]) { $Run.$k = @() } }
    if ("$($Run.status)" -ne 'skipped') { return $Run }
    $Run.detail = "Trial run, nothing was changed. $($Run.detail)".Trim()
    $trials = 0; $real = $null
    foreach ($h in @(Get-PimJobRunHistory -Name "$($Run.name)")) {
        if ("$($h.runId)" -eq "$($Run.runId)" -or -not "$($h.finishedUtc)".Trim() -or "$($h.status)" -in @('running', 'skipped', 'unimplemented', 'interrupted', 'cancelled')) { continue }
        if ("$($h.status)" -eq 'failed' -and $h.PSObject.Properties['trialRun'] -and [bool]$h.trialRun) { $trials++; continue }
        $real = $h; break
    }
    if ($trials -and ($null -eq $real -or "$($real.status)" -eq 'completed')) { $Run.status = 'completed' }
    return $Run
}

function Write-PimJobRunRecord {
    # Persist a finished run (called from the tick for every scheduled + trigger run).
    # 'ran' reflects whether the handler actually did work (vs a logged no-op stub);
    # 'status' is completed when the dispatch succeeded, failed otherwise.
    # LASTRUN-VERSION-1: -Version / -ModelMark = what the run STARTED under (the tick reads both before the job runs); not
    # passed = this process's version (Get-PimRunningVersion) and no mark (an older caller: firstOfModel stays unknown).
    param([Parameter(Mandatory)][object]$Job, [Parameter(Mandatory)][object]$Result, [datetime]$StartedUtc = [datetime]::UtcNow, [switch]$Trigger, [string]$Reason = '', [string]$RunId = '',
          [AllowNull()][AllowEmptyString()][string]$Version, [AllowNull()][AllowEmptyString()][string]$ModelMark, [switch]$Trial)
    $fin = [datetime]::UtcNow
    $startVer = if ($PSBoundParameters.ContainsKey('Version')) { "$Version".Trim() } else { (Get-PimRunningVersion) }
    $inner = if ($Result.PSObject.Properties['result']) { $Result.result } else { $null }
    $ran = $false; if ($inner -and $inner.PSObject.Properties['ran']) { $ran = [bool]$inner.ran }
    # BUG-114: the handler declares this about itself; it is never inferred from the detail
    # string, because a message is prose and prose gets reworded.
    $unimplemented = $false; if ($inner -and $inner.PSObject.Properties['unimplemented']) { $unimplemented = [bool]$inner.unimplemented }
    # 71.13: the handler declares a HOLD about itself (policy mass-change breaker awaiting approval) -- a FIFTH outcome.
    $held = $false; if ($Result.ok -and $inner -and $inner.PSObject.Properties['held']) { $held = [bool]$inner.held }
    # PIM 100.75: the handler declares a WARNING about itself (the uplink: telemetry not delivered) -- a SIXTH outcome: the run
    # did its work, something needs a look; amber, never 'failed' (framework 12.18 / 12.21), one alert mail a day at most.
    $warnR = $false; if ($Result.ok -and -not $held -and $inner -and $inner.PSObject.Properties['warning']) { $warnR = [bool]$inner.warning }
    $rec = [pscustomobject]@{
        # §70.15 LOG-04: the run's id IS the correlation id the engine stamped on every change it audited.
        # -RunId (the tick's id, also on its 'running' record) wins, so an early return without a correlation id
        # (out of scope / disabled / no handler) still REPLACES the running record instead of leaving it stale.
        runId       = $(if ("$RunId".Trim()) { "$RunId" } elseif ($Result.PSObject.Properties['correlationId'] -and "$($Result.correlationId)".Trim()) { "$($Result.correlationId)" } else { [guid]::NewGuid().ToString('N') })
        name        = "$($Job.name)"
        type        = "$($Job.type)"
        scope       = $(if ($Job.PSObject.Properties['scope']) { "$($Job.scope)" } else { '' })
        ok          = [bool]$Result.ok
        ran         = $ran
        # BUG-92: 'skipped' is a THIRD outcome. Collapsing it into completed would claim work
        # that never happened; collapsing it into failed is what put six job types
        # permanently in red on a healthy deployment.
        # BUG-114: 'unimplemented' is a FOURTH outcome, and it is NOT a clean run. The dispatch
        # succeeds (ok=$true) whenever a handler is registered, even a placeholder that does
        # nothing -- so without this the record said 'completed' and the view said "no-op",
        # i.e. "there was nothing to do". Ordering is deliberate: outOfScope wins, because a job
        # this deployment does not run has nothing to answer for either way (BUG-112).
        # 71.13: 'held' is a FIFTH outcome -- the run did its work and a safety breaker HELD a change set for an
        # operator's approval. Never 'completed' (that would hide the approval), never 'failed' (nothing broke).
        # TRIAL-CLOSES-NOTHING-1: a trial run (nothing is changed) that went well is 'skipped': it says nothing about the job, so an earlier failure stays open
        status      = $(if ($Trial -and $Result.ok) { 'skipped' } elseif (($Result.PSObject.Properties['outOfScope'] -and $Result.outOfScope) -or ($Result.ok -and $inner -and $inner.PSObject.Properties['outOfScope'] -and $inner.outOfScope)) { 'skipped' } elseif ($unimplemented) { 'unimplemented' } elseif ($held) { 'held' } elseif ($warnR) { 'warning' } elseif ($Result.ok) { 'completed' } else { 'failed' })
        held        = [bool]$held
        heldCount   = $(if ($held -and $inner.PSObject.Properties['heldCount']) { [int]$inner.heldCount } else { 0 })
        warning     = [bool]$warnR
        warningKind = $(if ($warnR -and $inner.PSObject.Properties['warningKind']) { "$($inner.warningKind)" } else { '' })
        warningSummary = $(if ($warnR -and $inner.PSObject.Properties['warningSummary']) { "$($inner.warningSummary)" } else { '' })
        # MAILS-TRUE-1 (3.1.103): the class the handler gave its warning (e.g. AA-PARTIAL-READ) -- the run report's class and code
        warningClass = $(if ($warnR -and $inner.PSObject.Properties['warningClass']) { "$($inner.warningClass)" } else { '' })
        # TRUST-1 round 4 item 9 (additive): the handler's own word that its DATA is not whole (trusted = $false) -- $null when it says nothing
        trusted = $(if ($Result.ok -and $inner -and $inner.PSObject.Properties['trusted'] -and $null -ne $inner.trusted) { [bool]$inner.trusted } else { $null })
        detail      = "$($Result.detail)"
        trigger     = [bool]$Trigger
        reason      = "$Reason"
        startedUtc  = $StartedUtc.ToUniversalTime().ToString('o')
        finishedUtc = $fin.ToString('o')
        # [double]0 and [int64] are BOTH load-bearing (audit finding BUG-04).
        # `[Math]::Max(0, <double>)` binds to the Max(Int32,Int32) OVERLOAD -- the literal
        # 0 is an Int32, so PowerShell coerces TotalMilliseconds into an Int32 and THROWS
        # ("Value was either too large or too small for an Int32") once the duration
        # exceeds Int32.MaxValue ms = ~24.9 days. The outer [int] cast overflowed at the
        # same threshold. That killed the WHOLE run-record write, so a run was never
        # recorded at all -- losing Jobs-tab history exactly when something had gone wrong
        # (a stale 'running' placeholder or clock skew is enough to trigger it).
        # [double]0 selects Max(Double,Double); [int64] holds the result.
        durationMs  = [int64][Math]::Max([double]0, ($fin - $StartedUtc.ToUniversalTime()).TotalMilliseconds)
        log         = (ConvertTo-PimRunLogText -Result $Result -Job $Job -StartedUtc $StartedUtc.ToUniversalTime())
        # §95.2o: the engine scopes this run reconciled CLEANLY (a NOT CHECKED scope is not one), so a failure of another
        # job on those scopes that ENDED before this run started is shown healed -- "it should have been fixed long ago".
        scopes      = @(Get-PimRunCleanScopes -Job $Job -Result $Result)
        version     = $startVer
    }
    if ("$ModelMark".Trim()) { $rec | Add-Member -NotePropertyName modelMark -NotePropertyValue "$ModelMark".Trim() -Force }   # LASTRUN-VERSION-1
    if ($Job.PSObject.Properties['platformRetry'] -and [bool]$Job.platformRetry) { $rec | Add-Member -NotePropertyName platformRetry -NotePropertyValue $true -Force }   # PLATFORM-EVENT-NOTICE-1 point 4
    # which scopes were checked, and what the administrator check holds in which (a run the cadence skipped has no handler result: its own counts)
    $rec = Add-PimRunAdminFields -Run $rec -Inner $(if ($null -ne $inner) { $inner } else { $Result })
    $rec = Add-PimRunStepFields -Run $rec -Job $Job   # 2.4.646: stepsOk / failedSteps per provider (Invardia StepsOk)
    $rec = Set-PimTrialRunMark -Run $rec -Trial:$Trial   # TRIAL-CLOSES-NOTHING-1
    $rec = Set-PimRunThrottleState -Run $rec   # §100.45: throttling is a retry, not a failure -- one rule for every job
    $rec = Set-PimRunFailureStreak -Run $rec -Job $Job   # ALERT-QUIET-1: failed N in a row + the job's interval
    # PIM 100.143: more rounds for a FINISHED record, and one that still could not be written is handed over (retried
    # before the next job and at the end of the tick), never dropped with only a warning.
    $script:PimRunHistoryWriteOk = $true   # a writer that does not report (a test seam) counts as written
    Add-PimJobRunRecord -Run $rec -Attempts 16
    if (-not $script:PimRunHistoryWriteOk) {
        Add-PimUnsavedRunRecord -Run $rec
        Write-Warning ("[scheduler] the run record of '{0}' (run {1}) could not be saved yet -- it is kept and saved again before the next job and at the end of this run" -f "$($rec.name)", "$($rec.runId)")
    }
    # §33.0 MORE TELEMETRY round 2: the Graph 429 / 5xx retries this process counted (PIM-Rest.ps1) go into the hourly buckets
    # behind the heartbeat's graphThrottled24h. Writes only when something was counted (or once, to create the record);
    # never throws, never delays the run record above.
    if (Get-Command Save-PimRestRetryCounts -ErrorAction SilentlyContinue) { try { [void](Save-PimRestRetryCounts) } catch { } }
    if (Get-Command Write-PimNoListSummary -ErrorAction SilentlyContinue) { Write-PimNoListSummary -Run "$($rec.name)" }
    # ALERT-01: a finished run raises the failure alert HERE. Previously the ONLY
    # engine-failure producer was the Manager's POST /api/jobs/run handler, so a job
    # that failed on a SCHEDULED tick raised nothing -- alerting worked when someone
    # was already watching and was silent when nobody was. Both real completion paths
    # (this one and Invoke-PimJobForceStart) now go through the same decision.
    # Guarded + never throws: the run record is already persisted above, and an
    # alerting fault must not take the tick down or lose run history.
    if (Get-Command Invoke-PimJobRunAlert -ErrorAction SilentlyContinue) { [void](Invoke-PimJobRunAlert -Run $rec) }
    return $rec
}

function Write-PimJobRunningRecord {
    # §70.18 (operator 2026-09-13: "where do i see what is happening right now in the queue/jobs ? logs ? realtime
    # view ?"). A scheduled tick wrote its run record only when a job FINISHED, so a 10-20 minute engine run was
    # invisible in the Manager until it was over. The tick now writes a 'running' record at the START of every
    # engine job under the run's correlation id; Write-PimJobRunRecord replaces it by that same runId. Engine types
    # only: the short jobs finish within seconds, and every record is a pim.Settings write on a small database.
    # LASTRUN-VERSION-1: -Version / -ModelMark as Write-PimJobRunRecord (the same values the tick hands to both).
    param([Parameter(Mandatory)][object]$Job, [Parameter(Mandatory)][string]$RunId, [datetime]$StartedUtc = [datetime]::UtcNow, [switch]$Trigger, [string]$Reason = '', [string[]]$Areas = @(),
          [AllowNull()][AllowEmptyString()][string]$Version, [AllowNull()][AllowEmptyString()][string]$ModelMark)
    if ("$($Job.type)" -notin @('engine-delta', 'engine-full', 'msp-pull')) { return }
    try {
        $scope = if ($Job.PSObject.Properties['scope']) { "$($Job.scope)" } else { '' }
        $runVer = if ($PSBoundParameters.ContainsKey('Version')) { "$Version".Trim() } else { (Get-PimRunningVersion) }
        $runRec = [pscustomobject]@{
            runId = $RunId; name = "$($Job.name)"; type = "$($Job.type)"; scope = $scope
            ok = $true; ran = $true; status = 'running'
            detail = "running since $($StartedUtc.ToUniversalTime().ToString('HH:mm:ss')) UTC$(if ($scope) { " (scope $scope)" })"
            trigger = [bool]$Trigger; reason = "$Reason"
            owner = "$($script:PimTickOwner)"   # BUG-268: the lease holder, so a takeover can close exactly its records
            # §95.2o: what a later tick needs to say WHY this run never reported back (an update, a platform stop, a crash)
            version = $runVer; execution = (Get-PimSchedulerExecutionName); instance = (Get-PimSchedulerInstance)
            areas = @($Areas)
            startedUtc = $StartedUtc.ToUniversalTime().ToString('o'); finishedUtc = ''; durationMs = 0
            # TELEMETRY-LIVE-1219 (3.1.103): when THIS execution's script started -- job-time-limit's clock (Get-PimInterruptedRunVerdict)
            scriptStartedUtc = (Get-PimSchedulerScriptStartUtc)
            log = ("[{0}] job '{1}' started by the scheduler{2}" -f $StartedUtc.ToUniversalTime().ToString('o'), "$($Job.name)", $(if ($scope) { " scope=$scope" } else { '' }))
            # PLATFORM-EVENT-NOTICE-1 point 6: the job's cadence (a job that runs every few minutes needs no notice when Azure stops it)
            intervalMinutes = $(if ($Job.PSObject.Properties['intervalMinutes']) { try { [int]$Job.intervalMinutes } catch { 0 } } else { 0 })
            # PLATFORM-EVENT-NOTICE-1 point 4: this run IS the one retry after a platform stop (a second stop waits for the normal turn)
            platformRetry = [bool]($Job.PSObject.Properties['platformRetry'] -and $Job.platformRetry)
        }
        if ("$ModelMark".Trim()) { $runRec | Add-Member -NotePropertyName modelMark -NotePropertyValue "$ModelMark".Trim() -Force }
        Add-PimJobRunRecord -Run $runRec
    } catch { Write-Verbose "[scheduler] running record for $($Job.name) not written: $($_.Exception.Message)" }
}

function Close-PimStaleRunningRecords {
    # -Owner (BUG-268): close every 'running' record written by THAT lease holder, whatever its age -- used once the
    # platform has confirmed the holder's execution ended. Records from builds before the owner field are left to the age rule.
    # §95.2o (Invardia fix request: "interrupted: the run started ... and never reported back", 5 hits on one release,
    # one generic sentence for every cause): every closed record now says WHY (Get-PimInterruptedRunVerdict) -- an update restart or a
    # platform stop is 'interrupted' (not a failure; the next run decides the job's state), a crash / the time limit / an
    # execution that ended without a result is 'failed'.
    # -ByLocks -LiveOwners: with per-area locks a run's owner holds a lock for as long as it runs, so a 'running' record
    # whose owner holds NO lock any more (after a short grace) belongs to a run that ended without reporting back -- no
    # 30-minute wait. Records without an owner (a Run now in the Manager, an older build) keep the age rule.
    param([datetime]$NowUtc = [datetime]::UtcNow, [int]$OlderThanMinutes = 30, [string]$Owner = '', [string]$Reason = '',
          [string]$PlatformStatus = '', [string]$Execution = '', [switch]$ByLocks, [string[]]$LiveOwners = @(),
          [int]$LockGraceMinutes = $script:PimLockGraceMinutes, [string]$CurrentVersion = (Get-PimRunningVersion),
          # UPLINK-CAUSES force-cancelled: the executions a forced update stopped (lower case); $null = read the stored record
          [AllowNull()][string[]]$ForceCancelled = $null,
          # PLATFORM-EVENT-NOTICE-1: the executions Azure stopped (Get-PimPlatformEvents); $null = read the stored record
          [AllowNull()][hashtable]$PlatformEvents = $null)
    try {
        $now = $NowUtc.ToUniversalTime()
        if ($null -eq $ForceCancelled) {
            $ForceCancelled = @()
            try {
                $fcSt = Get-PimCasStore
                if ($fcSt -and "$($fcSt.Cs)".Trim()) {
                    $fcRaw = Get-PimSqlSettingRaw -ConnectionString $fcSt.Cs -Name (Get-PimForceCancelledSettingName)
                    $fcJson = if ($fcRaw -and $fcRaw.PSObject.Properties['ValueJson']) { "$($fcRaw.ValueJson)" } elseif ($fcRaw -is [string]) { $fcRaw } else { '' }
                    if ($fcJson.Trim()) { $ForceCancelled = @(Get-PimForceCancelledExecutions -Record ($fcJson | ConvertFrom-Json) -NowUtc $now) }
                }
            } catch { Write-Verbose "[scheduler] the force-cancelled record was not read: $($_.Exception.Message)"; $ForceCancelled = @() }
        }
        if ($null -eq $PlatformEvents) {
            $PlatformEvents = @{}
            try {
                $peSt = Get-PimCasStore
                if ($peSt -and "$($peSt.Cs)".Trim()) {
                    $peRaw = Get-PimSqlSettingRaw -ConnectionString $peSt.Cs -Name (Get-PimPlatformEventSettingName)
                    $peJson = if ($peRaw -and $peRaw.PSObject.Properties['ValueJson']) { "$($peRaw.ValueJson)" } elseif ($peRaw -is [string]) { $peRaw } else { '' }
                    if ($peJson.Trim()) { $PlatformEvents = Get-PimPlatformEvents -Record ($peJson | ConvertFrom-Json) -NowUtc $now }
                }
            } catch { Write-Verbose "[scheduler] the platform-stop record was not read: $($_.Exception.Message)"; $PlatformEvents = @{} }
        }
        $cut = $now.AddMinutes(-$OlderThanMinutes)
        $graceCut = $now.AddMinutes(-[Math]::Max(0, $LockGraceMinutes))
        $inst = Get-PimSchedulerInstance
        $live = @{}; foreach ($o in @($LiveOwners)) { if ("$o".Trim()) { $live["$o"] = $true } }
        $isStale = {
            param($r)
            if ("$($r.status)" -ne 'running' -or "$($r.finishedUtc)".Trim()) { return $false }
            $own = if ($r.PSObject.Properties['owner']) { "$($r.owner)".Trim() } else { '' }
            if ("$Owner".Trim()) { return ($own -eq "$Owner") }
            $ri = if ($r.PSObject.Properties['instance']) { "$($r.instance)".Trim() } else { '' }
            if ($ri -ne $inst) { return $false }                      # another scheduler instance's run is its own business
            $st = Get-PimUtcStamp $r.startedUtc
            if ($null -eq $st) { return $false }
            if ($ByLocks -and $own) { return (-not $live.ContainsKey($own) -and $st -lt $graceCut) }
            return ($st -lt $cut)
        }
        $limit = Get-PimSchedulerTimeLimitSeconds
        $closed = @{ n = 0; causes = @(); relabelled = 0 }
        # the stored next turn of a job, read only when Azure stopped one
        $slotOf = {
            param($n)
            try { $sj = @(@((Get-PimSchedulerState).jobs) | Where-Object { $_ -and "$($_.name)" -eq $n })[0]; if ($sj) { return (Get-PimUtcStamp $sj.nextRunUtc) } } catch { Write-Verbose "[scheduler] the next turn of $n was not read: $($_.Exception.Message)" }
            return $null
        }
        $verdictOf = {
            param($r, $others)
            $ex = if ("$Execution".Trim()) { "$Execution".Trim() } elseif ($r.PSObject.Properties['execution']) { "$($r.execution)".Trim() } else { '' }
            $fv = Get-PimForceCancelledVerdict -Run $r -Execution $ex -ForceCancelled $ForceCancelled
            if ($fv) { return $fv }
            # PLATFORM-EVENT-NOTICE-1 point 1: Azure's own record says it stopped this execution -> cause platform, a plain notice
            $pv = Get-PimPlatformEventVerdict -Run $r -Execution $ex -Events $PlatformEvents -FinishedUtc $now
            if ($pv -and (Test-PimPlatformStopIsSecond -Run $r -Runs $others)) { $pv = Get-PimPlatformEventVerdict -Run $r -Execution $ex -Events $PlatformEvents -FinishedUtc $now -Stops (Get-PimPlatformStopsInRow -Run $r -Runs $others) -SlotUtc (& $slotOf "$($r.name)") }
            if ($pv) { return $pv }
            $ps = if ("$PlatformStatus".Trim()) { "$PlatformStatus".Trim() } elseif ($ex) { Get-PimLockHolderStatus -Execution $ex } else { '' }
            $iv = Get-PimInterruptedRunVerdict -Run $r -CurrentVersion $CurrentVersion -PlatformStatus $ps -Execution $ex -NowUtc $now -TimeLimitSeconds $limit
            # LOCK-NO-ANSWER-1: said on the Jobs page
            if ($ByLocks -and $ex -and -not $ps -and "$($iv.cause)" -eq 'unknown') { $iv.detail = "$($iv.detail) Azure gave no answer whether it still worked, so its work was kept for it a while longer and is free for the next run now." }
            $iv
        }
        Update-PimJobRunHistory -Mutate {
            param($all)
            $all = @($all)
            # PLATFORM-EVENT-NOTICE-1: a run this check closed EARLIER (stopped / crashed / unknown) before the updater read Azure's
            # record of it is re-labelled now: cause platform and the plain notice (the last 24 h only)
            $relabel = Update-PimRunsForPlatformEvents -Runs $all -Events $PlatformEvents -NowUtc $now -SlotOf $slotOf
            $all = @($relabel.runs); $closed.relabelled = [int]$relabel.changed
            $stale = @($all | Where-Object { & $isStale $_ })
            $closed.n = $stale.Count
            if (-not $stale.Count) { if ($closed.relabelled) { return ,@($all) } else { return $null } }
            $ids = @{}; foreach ($s in $stale) { $ids["$($s.runId)"] = $true }
            ,@($all | ForEach-Object {
                if ($ids.ContainsKey("$($_.runId)") -and "$($_.status)" -eq 'running') {
                    $v = & $verdictOf $_ $all
                    # CANCEL-IS-READ-BACK-1: a person asked to stop it, and now it has stopped = cancelled
                    if ($_.PSObject.Properties['stopAskedBy'] -and "$($_.stopAskedBy)".Trim() -and "$($v.cause)" -in @('stopped', 'unknown')) { $closed.causes += 'cancelled'; return (New-PimCancelledRunRecord -Run $_ -By "$($_.stopAskedBy)" -NowUtc $now) }
                    # Add-Member -Force, never `$_.x = `: a record written by an older build may lack a field, and one failed
                    # assignment would abort the whole close (nothing closed, nothing said).
                    $_ | Add-Member -NotePropertyName status -NotePropertyValue "$($v.status)" -Force
                    $_ | Add-Member -NotePropertyName ok -NotePropertyValue $false -Force
                    $_ | Add-Member -NotePropertyName detail -NotePropertyValue $(if ("$Reason".Trim()) { "$Reason" } else { "$($v.detail)" }) -Force
                    $_ | Add-Member -NotePropertyName finishedUtc -NotePropertyValue $now.ToString('o') -Force
                    $_ | Add-Member -NotePropertyName interruptedCause -NotePropertyValue "$($v.cause)" -Force
                    if ($v.PSObject.Properties['platformKind']) { $_ | Add-Member -NotePropertyName platformKind -NotePropertyValue "$($v.platformKind)" -Force }
                    $closed.causes += "$($v.cause)"
                }
                $_ })
        }
        if ($closed.n) { Write-Host ("[scheduler] closed {0} 'running' record(s) whose run never reported back ({1})" -f $closed.n, (@($closed.causes | Select-Object -Unique) -join ', ')) -ForegroundColor DarkYellow }
        if ($closed.relabelled) { Write-Host ("[scheduler] {0} interrupted run(s) re-labelled: Azure's own record says the platform stopped them" -f $closed.relabelled) -ForegroundColor DarkYellow }
        return [int]$closed.n
    } catch { Write-Verbose "[scheduler] stale running records not closed: $($_.Exception.Message)"; return 0 }
}

function Invoke-PimJobForceStart {
    # FORCE-START ("Run now"): run ONE configured job immediately, off-cadence, and
    # record it in the SAME run-history ring the scheduler + the Manager's /api/jobs
    # read. Used by the GUI's per-row "Run now" button. Two records are written so the
    # GUI sees the job MOVE: first a 'running' placeholder (no finishedUtc -> sorts to
    # the TOP, live-tail-able), then -- after the handler returns -- the finished record
    # under the SAME runId (Add-PimJobRunRecord drops the prior placeholder by runId).
    # Resolves the job from the persisted schedule/state by name unless -Job is given.
    # Honors handlers registered in THIS process; an unregistered type records a clear
    # no-handler run rather than throwing (the gap stays visible, nothing crashes).
    param(
        [Parameter(Mandatory)][string]$Name,
        [object]$Job,
        [datetime]$NowUtc = [datetime]::UtcNow,
        [switch]$WhatIf
    )
    $now = $NowUtc.ToUniversalTime()
    if (-not $Job) {
        $state = Get-PimSchedulerState
        $catalog = if ($state -and $state.jobs) { @($state.jobs) } else { @(Get-PimJobSchedule) }
        $Job = @($catalog | Where-Object { "$($_.name)" -eq "$Name" }) | Select-Object -First 1
    }
    if (-not $Job) { return [pscustomobject]@{ ok = $false; error = "no job named '$Name' in the schedule" } }
    if ($script:PimJobHandlers.Count -eq 0) { Initialize-PimDefaultJobHandlers }

    $runId = [guid]::NewGuid().ToString('N')
    $started = $now
    # §95.2o: Run now takes the same area locks as the scheduler. While another run holds the area this job writes, the
    # press is QUEUED for the scheduler (never lost, never run beside it) and says what it waits for. A process that can
    # only READ the locks (no compare-and-set store) runs as before.
    $fsOwner = ''; $fsLocked = $false
    if (-not $WhatIf) {
        $fsOwner = Resolve-PimSchedulerOwner
        $jl = Get-PimJobAreas -Job $Job
        $lr = Request-PimAreaLocks -Owner $fsOwner -Areas (@($jl.job) + $(if ($jl.perScope) { @() } else { @($jl.areas) })) -Job "$($Job.name)" -RunId $runId -NowUtc $now
        if ($lr.ok) { $fsLocked = $true; [void](Invoke-PimRunWaitStep -Name "$($Job.name)" -Type "$($Job.type)" -Step run) }
        elseif ($lr.conflict) {
            $wf = "$($lr.conflict.job)" -replace '^job:', ''
            $sc = if ($Job.PSObject.Properties['scope'] -and "$($Job.scope)".Trim()) { "$($Job.scope)" } else { 'All' }
            [void](Add-PimJobTrigger -Type "$($Job.type)" -Scope $sc -Reason "run-now:$($Job.name)" -JobName "$($Job.name)" -NowUtc $now)
            return [pscustomobject]@{ ok = $true; runId = ''; name = "$($Job.name)"; type = "$($Job.type)"; status = 'queued'; waitingFor = $wf; waitingArea = "$($lr.conflict.area)"
                                      detail = "queued -- starts when $wf has finished (it works on the same area: $($lr.conflict.area))" }
        }
        elseif (-not ($lr.PSObject.Properties['readOnly'] -and $lr.readOnly)) {
            # 🔴 R3-05 (review round 1): neither ok nor a conflict -- the lane cap was reached, the compare-and-set gave up,
            # or the store could not be read (R3-01). It used to fall through and run WITHOUT locks, beside whatever holds
            # them. It is QUEUED for the scheduler instead (which takes the locks itself), or refused when even that fails.
            # Only a process with no compare-and-set store at all (readOnly) still runs as before.
            $why = if ($lr.capReached) { "a free slot: $($lr.busy) runs are in progress (at most $(Get-PimLaneCap) side by side)" } else { "the job locks: $($lr.error)" }
            $sc = if ($Job.PSObject.Properties['scope'] -and "$($Job.scope)".Trim()) { "$($Job.scope)" } else { 'All' }
            $qn = $null; $qErr = ''
            try { $qn = Add-PimJobTrigger -Type "$($Job.type)" -Scope $sc -Reason "run-now:$($Job.name)" -JobName "$($Job.name)" -NowUtc $now } catch { $qErr = "$($_.Exception.Message)" }
            $queuedOk = (-not $qErr -and @(Get-PimPendingTriggers | Where-Object { "$($_.type)" -eq "$($Job.type)" -and "$($_.scope)" -eq $sc }).Count -gt 0)
            if (-not $queuedOk) {
                return [pscustomobject]@{ ok = $false; runId = ''; name = "$($Job.name)"; type = "$($Job.type)"; status = 'not-started'
                                          error = "not started and not queued: waiting for $why$(if ($qErr) { " (queue: $qErr)" })"; detail = "not started: waiting for $why" }
            }
            return [pscustomobject]@{ ok = $true; runId = ''; name = "$($Job.name)"; type = "$($Job.type)"; status = 'queued'; waitingFor = ''; waitingArea = ''
                                      detail = "queued -- not started here: waiting for $why" }
        }
    }
    try {
    # (1) in-progress placeholder -> GUI shows it move to "running" at the top.
    $placeholder = [pscustomobject]@{
        runId       = $runId
        name        = "$($Job.name)"
        type        = "$($Job.type)"
        scope       = $(if ($Job.PSObject.Properties['scope']) { "$($Job.scope)" } else { '' })
        ok          = $true
        ran         = $true
        status      = 'running'
        detail      = 'force-start: running ...'
        trigger     = $true
        reason      = 'force-start'
        startedUtc  = $started.ToString('o')
        finishedUtc = ''
        durationMs  = 0
        log         = ("[{0}] job '{1}' FORCE-START requested{2}" -f $started.ToString('o'), "$($Job.name)", $(if ($Job.PSObject.Properties['scope'] -and "$($Job.scope)".Trim()) { " scope=$($Job.scope)" } else { '' }))
    }
    # §95.2o: a locked Run now names its owner, so a Manager restart mid-run is closed (and said) as soon as its lock lapses
    # LASTRUN-VERSION-1: the version + data model this Run now STARTS under -- on the placeholder and on the finished record
    $fsVer = Get-PimRunningVersion; $fsModel = ''
    if (-not $WhatIf -and "$($Job.type)" -in @('engine-delta', 'engine-full', 'msp-pull')) { $fsModel = Get-PimDataModelMark }
    if ($fsModel) { $placeholder | Add-Member -NotePropertyName modelMark -NotePropertyValue $fsModel -Force }
    if ($fsLocked) { $placeholder | Add-Member -NotePropertyName owner -NotePropertyValue $fsOwner -Force; $placeholder | Add-Member -NotePropertyName version -NotePropertyValue $fsVer -Force }
    Add-PimJobRunRecord -Run $placeholder

    # (2) dispatch the real handler, then (3) replace the placeholder with the finished
    # record under the same runId.
    $res = Invoke-PimScheduledJob -Job $Job -NowUtc $now -WhatIf:$WhatIf -CorrelationId $runId
    if ($res.PSObject.Properties['licenceUnread'] -and $res.licenceUnread) { $res.detail = "$($res.detail) Press Run now again." }
    $fin = [datetime]::UtcNow
    $inner = if ($res.PSObject.Properties['result']) { $res.result } else { $null }
    $ran = $false; if ($inner -and $inner.PSObject.Properties['ran']) { $ran = [bool]$inner.ran }
    # §70.19: the same fourth outcome Write-PimJobRunRecord already records (BUG-114). Run now on a worker with a
    # placeholder handler said "completed" -- measured on internal 2026-09-13, green for a run that did nothing.
    $unimpl = $false; if ($inner -and $inner.PSObject.Properties['unimplemented']) { $unimpl = [bool]$inner.unimplemented }
    $heldF = $false; if ($res.ok -and $inner -and $inner.PSObject.Properties['held']) { $heldF = [bool]$inner.held }   # 71.13
    $warnF = $false; if ($res.ok -and -not $heldF -and $inner -and $inner.PSObject.Properties['warning']) { $warnF = [bool]$inner.warning }   # 100.75
    $rec = [pscustomobject]@{
        runId       = $runId
        name        = "$($Job.name)"
        type        = "$($Job.type)"
        scope       = $(if ($Job.PSObject.Properties['scope']) { "$($Job.scope)" } else { '' })
        ok          = [bool]$res.ok
        ran         = $ran
        status      = $(if ($WhatIf -and $res.ok) { 'skipped' } elseif (($res.PSObject.Properties['outOfScope'] -and $res.outOfScope) -or ($res.ok -and $inner -and $inner.PSObject.Properties['outOfScope'] -and $inner.outOfScope)) { 'skipped' } elseif ($unimpl) { 'unimplemented' } elseif ($heldF) { 'held' } elseif ($warnF) { 'warning' } elseif ($res.ok) { 'completed' } else { 'failed' })   # BUG-92 / BUG-114 / 71.13 / 100.75
        held        = [bool]$heldF
        heldCount   = $(if ($heldF -and $inner.PSObject.Properties['heldCount']) { [int]$inner.heldCount } else { 0 })
        warning     = [bool]$warnF
        warningKind = $(if ($warnF -and $inner.PSObject.Properties['warningKind']) { "$($inner.warningKind)" } else { '' })
        warningSummary = $(if ($warnF -and $inner.PSObject.Properties['warningSummary']) { "$($inner.warningSummary)" } else { '' })
        warningClass = $(if ($warnF -and $inner.PSObject.Properties['warningClass']) { "$($inner.warningClass)" } else { '' })   # MAILS-TRUE-1
        trusted = $(if ($res.ok -and $inner -and $inner.PSObject.Properties['trusted'] -and $null -ne $inner.trusted) { [bool]$inner.trusted } else { $null })   # TRUST-1 round 4 item 9
        detail      = "$($res.detail)"
        trigger     = $true
        reason      = 'force-start'
        startedUtc  = $started.ToString('o')
        finishedUtc = $fin.ToString('o')
        # See Write-PimJobRunRecord: [double]0 picks the Max(Double,Double) overload and
        # [int64] holds a >24.9-day duration. Both are required (BUG-04).
        durationMs  = [int64][Math]::Max([double]0, ($fin - $started).TotalMilliseconds)
        log         = (ConvertTo-PimRunLogText -Result $res -Job $Job -StartedUtc $started)
        scopes      = @(Get-PimRunCleanScopes -Job $Job -Result $res)   # §95.2o, as Write-PimJobRunRecord
        version     = $fsVer   # LASTRUN-VERSION-1: read when this run started
    }
    if ($fsModel) { $rec | Add-Member -NotePropertyName modelMark -NotePropertyValue $fsModel -Force }
    $rec = Add-PimRunAdminFields -Run $rec -Inner $inner   # which scopes were checked, and what the administrator check holds in which
    $rec = Add-PimRunStepFields -Run $rec -Job $Job   # 2.4.646, as Write-PimJobRunRecord
    $rec = Set-PimTrialRunMark -Run $rec -Trial:$WhatIf   # TRIAL-CLOSES-NOTHING-1, as Write-PimJobRunRecord
    $rec = Set-PimRunThrottleState -Run $rec   # §100.45, as Write-PimJobRunRecord
    $rec = Set-PimRunFailureStreak -Run $rec -Job $Job   # ALERT-QUIET-1, as Write-PimJobRunRecord
    Add-PimJobRunRecord -Run $rec
    if (Get-Command Write-PimNoListSummary -ErrorAction SilentlyContinue) { Write-PimNoListSummary -Run "$($rec.name)" }
    # ALERT-01: a finished run raises the failure alert HERE. Previously the ONLY
    # engine-failure producer was the Manager's POST /api/jobs/run handler, so a job
    # that failed on a SCHEDULED tick raised nothing -- alerting worked when someone
    # was already watching and was silent when nobody was. Both real completion paths
    # (this one and Invoke-PimJobForceStart) now go through the same decision.
    # Guarded + never throws: the run record is already persisted above, and an
    # alerting fault must not take the tick down or lose run history.
    if (Get-Command Invoke-PimJobRunAlert -ErrorAction SilentlyContinue) { [void](Invoke-PimJobRunAlert -Run $rec) }
    return [pscustomobject]@{ ok = [bool]$res.ok; runId = $runId; name = "$($Job.name)"; type = "$($Job.type)"; status = $rec.status; detail = "$($res.detail)"
                              warning = [bool]$rec.warning; warningKind = "$($rec.warningKind)" }   # PIM 100.75
    } finally {
        if ($fsLocked) { [void](Remove-PimAreaLocks -Owner $fsOwner -RunId $runId) }
    }
}

# ---- on-demand triggers + change watermark --------------------------------
# Event-driven recompute on COMMIT (not on queue): when the user COMMITS, the manager
# enqueues a trigger and/or bumps a cheap WATERMARK; the runner drains triggers on its
# next (short) tick and recomputes immediately -- no waiting for the per-domain cadence.
# Queuing a change stages rows only and does NOT enqueue a trigger. Triggers persist in
# the shared settings store so the MANAGER and SCHEDULER processes see the same queue.
function Get-PimPendingTriggers {
    if (Get-Command Get-PimSetting -ErrorAction SilentlyContinue) {
        try { return @(ConvertFrom-PimSchedulerStoredList -Value (Get-PimSetting -Name 'SchedulerTriggers')) }
        catch { Write-Warning "[scheduler] SchedulerTriggers could not be READ ($($_.Exception.Message)) -- a requested 'Run now' is not visible to this run." }
    }
    if ($null -eq $script:PimTriggers) { return @() }
    return @(@($script:PimTriggers) | Where-Object { $_ })
}
function Save-PimJobTriggers {
    param([object[]]$Triggers = @())
    $script:PimTriggers = @($Triggers)
    # A trigger that does not persist is a "Run now" the operator pressed and the scheduler will
    # never see -- the button appears to work and nothing happens.
    if (Get-Command Set-PimSetting -ErrorAction SilentlyContinue) {
        try { Set-PimSetting -Name 'SchedulerTriggers' -Value (@($Triggers) | ConvertTo-Json -Depth 6) | Out-Null }
        catch { Write-Warning "[scheduler] SchedulerTriggers did NOT persist ($($_.Exception.Message)). A requested run will not fire." }
    }
}
# 🔴 BUG-275 (live GUI E2E on a test environment, 2026-10-01): the trigger list was a plain read-modify-write. The tick's SQL change
# detector read it at ~09:40:50, the live runner wrote its drift trigger at 09:40:52, and the detector's save at 09:40:54
# ERASED it -- the requested run never happened and the runner waited 25 minutes. The Manager's "Run now", a commit and
# every other writer race the same way. Every change now goes through ONE compare-and-set on the SQL row (retried), like
# the lease; without a SQL store (single process) the old in-process path stays.
function Update-PimJobTriggerList {
    # -Mutate gets the current list and EMITS the new one, item by item (never ,$list -- that arrives as ONE nested item).
    param([Parameter(Mandatory)][scriptblock]$Mutate, [int]$Attempts = 8)
    $cs = Get-PimSchedulerLeaseStoreCs
    if ($cs -and (Get-Command Get-PimSqlSettingRaw -ErrorAction SilentlyContinue) -and (Get-Command Set-PimSqlSettingIfUnchanged -ErrorAction SilentlyContinue)) {
        for ($i = 0; $i -lt $Attempts; $i++) {
            $raw = $null
            try { $raw = Get-PimSqlSettingRaw -ConnectionString $cs -Name 'SchedulerTriggers' } catch { Write-Warning "[scheduler] SchedulerTriggers could not be READ for an update ($($_.Exception.Message))"; return $null }
            $parsed = $null; if ("$raw".Trim()) { try { $parsed = $raw | ConvertFrom-Json } catch { $parsed = $null } }
            $cur = @(ConvertFrom-PimSchedulerStoredList -Value $parsed)   # both stored shapes: an array, or JSON text of one
            $new = @(& $Mutate $cur | Where-Object { $null -ne $_ })
            $json = ConvertTo-Json -InputObject @($new) -Depth 6 -Compress
            if ("$raw" -eq $json) { $script:PimTriggers = $new; return ,$new }
            $n = 0
            try { $n = Set-PimSqlSettingIfUnchanged -ConnectionString $cs -Name 'SchedulerTriggers' -NewValueJson $json -ExpectedValueJson $raw } catch { $n = 0 }
            if ($n -ge 1) { $script:PimTriggers = $new; return ,$new }
            Start-Sleep -Milliseconds (40 * ($i + 1))   # someone else wrote in between: re-read and apply OUR change to theirs
        }
        Write-Warning "[scheduler] SchedulerTriggers changed under every one of $Attempts attempts -- this change was NOT saved."
        return $null
    }
    $new = @(& $Mutate @(Get-PimPendingTriggers) | Where-Object { $null -ne $_ })
    Save-PimJobTriggers -Triggers $new
    return ,$new
}
function Add-PimJobTrigger {
    # Enqueue an on-demand run. Call from the manager right after it writes a change,
    # or from a monitor that detects a SQL change. Deduped by type+scope.
    # -JobName (BUG-235, 77.4): the scheduled job a "Run now" was pressed on. The drain records the run under THAT
    # name, so the job's own row shows the run; without it the run is recorded as 'trigger:<type>:<scope>'.
    # -Changes (§100.12 DRIFT-EXTRAS (i), 2.4.555): a SELECTION-LIMITED run -- the (scope,key) pairs the Drift page's
    # "Apply now" ticked. The trigger carries them as 'changes'; the engine handler passes them to Invoke-PimEngine -Changes,
    # so only those items are created / updated. Merging: a trigger WITHOUT changes already covers everything (a selection
    # joining it adds nothing; a plain trigger joining a selection-limited one widens it to everything); two selections
    # are UNIONED. Any merge gives the merged trigger the new requestedUtc (R3-02), so a run already draining the old one
    # does not remove it (it runs next).
    param([Parameter(Mandatory)][string]$Type, [string]$Scope = 'All', [string]$Reason = '', [string]$JobName = '', [datetime]$NowUtc = [datetime]::UtcNow,
          [object[]]$Changes)
    $jn = "$JobName".Trim()
    $req = $NowUtc.ToUniversalTime().ToString('o')
    $chg = @(ConvertTo-PimTriggerChanges -Changes $Changes)
    $hasChg = ($PSBoundParameters.ContainsKey('Changes') -and $chg.Count -gt 0)
    $res = Update-PimJobTriggerList -Mutate {
        param($t)
        $t = @($t)
        $same = @($t | Where-Object { "$($_.type)" -eq $Type -and "$($_.scope)" -eq $Scope })
        if (-not $same.Count) {
            $o = [ordered]@{ type = $Type; scope = $Scope; reason = $Reason; requestedUtc = $req }
            if ($jn) { $o['job'] = $jn }
            if ($hasChg) { $o['changes'] = @($chg) }
            $t += [pscustomobject]$o
        } else {
            $cur = $same[0]
            $curChg = @(if ($cur.PSObject.Properties['changes']) { ConvertTo-PimTriggerChanges -Changes @($cur.changes) })
            if ($curChg.Count -and -not $hasChg) {
                # a plain run joins a selection-limited one: it now re-applies everything
                $cur.PSObject.Properties.Remove('changes')
            } elseif ($curChg.Count -and $hasChg) {
                $seenK = @{}; foreach ($c in $curChg) { $seenK["$($c.scope)|$($c.key)".ToLowerInvariant()] = $true }
                $added = @($chg | Where-Object { -not $seenK.ContainsKey("$($_.scope)|$($_.key)".ToLowerInvariant()) })
                if ($added.Count) {
                    $cur | Add-Member -NotePropertyName changes -NotePropertyValue @($curChg + $added) -Force
                    $cur | Add-Member -NotePropertyName requestedUtc -NotePropertyValue $req -Force
                }
            }
            # a trigger without changes already covers any selection -- nothing to add
            # 🔴 R3-02 (review round 1): EVERY merge re-arms the trigger with this press's requestedUtc. The drain removes a
            # trigger by type + scope + requestedUtc when ITS run ends; a Run now or a commit merged into a trigger that is
            # already RUNNING kept the old requestedUtc, so it was removed with that run -- and the change made after the run
            # had read the data waited for the next timer. Now the merged trigger survives the running one and runs once more.
            $cur | Add-Member -NotePropertyName requestedUtc -NotePropertyValue $req -Force
        }
        if ($same.Count -and $jn -and -not @($same | Where-Object { $_.PSObject.Properties['job'] -and "$($_.job)".Trim() }).Count) {
            # already queued anonymously (e.g. by a commit): name it, so the run still lands on the job the operator pressed
            $same[0] | Add-Member -NotePropertyName job -NotePropertyValue $jn -Force
        }
        $t
    }
    return @($res).Count
}
function ConvertTo-PimTriggerChanges {
    # PURE. A trigger's selection -> [{ scope; key }], blanks dropped, duplicates (case-insensitive) dropped. Accepts
    # objects / hashtables with scope+key (Entity is read as scope when scope is absent) or "scope|key" strings (split on
    # the FIRST '|' -- an engine key may itself contain '|').
    param([object[]]$Changes)
    $out = New-Object System.Collections.Generic.List[object]; $seen = @{}
    foreach ($c in @($Changes)) {
        if ($null -eq $c) { continue }
        $s = ''; $k = ''
        if ($c -is [string]) { $i = $c.IndexOf('|'); if ($i -gt 0) { $s = $c.Substring(0, $i); $k = $c.Substring($i + 1) } }
        elseif ($c -is [System.Collections.IDictionary]) { $s = "$(if ($c.Contains('scope')) { $c['scope'] } elseif ($c.Contains('Scope')) { $c['Scope'] } elseif ($c.Contains('Entity')) { $c['Entity'] })"; $k = "$(if ($c.Contains('key')) { $c['key'] } elseif ($c.Contains('Key')) { $c['Key'] })" }
        else { $s = "$(if ($c.PSObject.Properties['scope']) { $c.scope } elseif ($c.PSObject.Properties['Entity']) { $c.Entity })"; $k = "$(if ($c.PSObject.Properties['key']) { $c.key })" }
        $s = $s.Trim(); $k = $k.Trim()
        if (-not $s -or -not $k) { continue }
        $id = "$s|$k".ToLowerInvariant(); if ($seen.ContainsKey($id)) { continue }; $seen[$id] = $true
        $out.Add([pscustomobject]@{ scope = $s; key = $k })
    }
    return $out.ToArray()
}
function Request-PimCommit {
    # Call this ONLY when the user COMMITS (not when they queue). Enqueues a recompute +
    # reconcile of the committed scope against the tenant. The monitor/watermark path
    # below does the same for changes committed out-of-band (e.g. another MSP node).
    param([string]$Scope = 'All', [string]$Reason = 'commit')
    Add-PimJobTrigger -Type 'engine-delta' -Scope $Scope -Reason $Reason | Out-Null
}
function Get-PimChangeWatermark {
    # Cheap "desired config changed" signal. The manager bumps 'DataWatermark' on every
    # write; the runner compares it each tick to catch out-of-band changes (e.g. another
    # MSP node) without scanning the whole DB.
    if (Get-Command Get-PimSetting -ErrorAction SilentlyContinue) { try { $v = Get-PimSetting -Name 'DataWatermark'; if ($v) { return "$v" } } catch {} }
    return "$($global:PIM_DataWatermark)"
}
function Test-PimWatermarkChanged {
    param([string]$LastSeen, [string]$Current)
    return ("$Current".Trim() -ne '' -and "$Current" -ne "$LastSeen")
}

# ---- single-runner lease (so two instances don't double-run) --------------
function Test-PimSchedulerLeaseFree {
    # Pure: is the lease free for $Owner at $NowUtc? Free when no lease, expired, or ours.
    param([object]$Lease, [Parameter(Mandatory)][string]$Owner, [Parameter(Mandatory)][datetime]$NowUtc)
    if (-not $Lease -or -not "$($Lease.owner)".Trim()) { return $true }
    if ("$($Lease.owner)" -eq $Owner) { return $true }
    # BUG-02: a lease that is HELD but whose expiry cannot be UNDERSTOOD must be treated
    # as HELD, not free. The old code fell through to `return $true` when TryParse failed,
    # so a truncated / blank / locale-unparseable expiresUtc made EVERY instance believe
    # the lease was free -- two schedulers then run engine ticks against the same tenant,
    # the exact double-apply this lease exists to prevent. Fail CLOSED instead: the cost
    # of a wrongly-held lease is one skipped tick (the next tick retries); the cost of a
    # wrongly-free lease is a concurrent double-apply.
    # IMP-02: parse locale-safely. expiresUtc is always written with ToString('o'), so
    # InvariantCulture is the correct reading of it -- the bare TryParse used ambient
    # culture, which is why a da-DK host could fail to read a stamp it wrote itself.
    $exp = [datetime]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal
    $raw = "$($Lease.expiresUtc)"
    if ([datetime]::TryParse($raw, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$exp)) {
        return ($NowUtc.ToUniversalTime() -ge $exp.ToUniversalTime())
    }
    # Last resort before failing closed: the project's own locale-safe parser, for a lease
    # written by an older build in some other format.
    if (Get-Command Ensure-DateTime -ErrorAction SilentlyContinue) {
        $alt = Ensure-DateTime $raw
        if ($alt -is [datetime]) { return ($NowUtc.ToUniversalTime() -ge $alt.ToUniversalTime()) }
    }
    Write-Warning ("scheduler lease held by '{0}' has an UNREADABLE expiry ('{1}') -- treating the lease as HELD (fail-closed). This instance skips the tick." -f "$($Lease.owner)", $raw)
    return $false
}

# ---- BUG-36: ACQUIRING the lease, not just checking it --------------------
# Test-PimSchedulerLeaseFree above has always been correct. What was missing is that NOTHING
# EVER WROTE A LEASE: the check read $st.lease, found nothing, and returned $true every time.
# The guard has never once refused a tick. That was invisible while exactly one always-on
# worker ran, and becomes a live double-apply the moment cron Jobs can overlap.
#
# The lease is its OWN setting key, deliberately NOT a field inside SchedulerState:
# Save-PimSchedulerState rewrites that whole blob, so a lease living inside it would be
# clobbered by any concurrent state write -- reintroducing the race at a different layer.
$script:PimLeaseSettingName = 'SchedulerLease'
$script:PimLeaseMemory      = $null      # in-memory fallback (single-process deployments)

# ---- BUG-54: WHO holds the lease is the whole safety property --------------
# Two runners are only kept apart if neither can mistake the other's lease for its own.
# The old owner default, "$($env:COMPUTERNAME)-$PID", is Windows-shaped and COLLAPSES in a
# Linux container: COMPUTERNAME is not set there and pwsh is normally pid 1, so every
# container tick took the lease under the literal owner '-1'. Test-PimSchedulerLeaseFree
# then answers "that lease is yours" to ALL of them, and the guard whose entire job is to
# make an overrun tick skip waves every one of them through.
# MEASURED consequence on `ca-pim-tick`: 12 concurrent executions in Running state, each
# renewing one lease under '-1', none completing, the job reporting healthy throughout --
# which is also why three sessions could not work out why the engine "never converged".
#
# So: resolve the owner from whatever the runtime DOES set, and never hold a lease under an
# owner whose host half is empty.
$script:PimSchedulerOwnerKeys = @(
    # Most specific to THIS execution first. In an ACA Job the two runners that must be told
    # apart are two OVERLAPPING EXECUTIONS, and the execution name is both unique per
    # execution and the identifier the operator sees in `az containerapp job execution list`
    # -- so a stuck lease names something they can go and look at.
    'CONTAINER_APP_JOB_EXECUTION_NAME'
    'CONTAINER_APP_REPLICA_NAME'
    'HOSTNAME'          # k8s/ACA always set this to the pod name; unique per replica
    'COMPUTERNAME'      # Windows
)
# Deliberately NOT in that list: CONTAINER_APP_NAME / CONTAINER_APP_JOB_NAME. They name the
# APP, not the instance, so every replica would share one owner -- the '-1' bug again with a
# friendlier spelling.

function Test-PimSchedulerOwnerUsable {
    <#
      PURE. Is this string safe to hold a lease under? Safe means IDENTIFYING: no second,
      unrelated runner may produce the same value. A leading '-' is the structural tell that
      the host half was empty -- '-1' is exactly what "<unset host>-<pid 1>" collapses to.
      That leading '-' is the ONLY structural rejection, because ACA replica names
      legitimately contain '--', so a "no empty segments" rule would refuse good owners.
    #>
    [CmdletBinding()]
    param([string]$Owner)
    $o = "$Owner".Trim()
    if (-not $o) { return $false }
    if ($o.StartsWith('-')) { return $false }
    return $true
}

function Get-PimSchedulerOwnerId {
    <#
      PURE. Build the owner id from an environment MAP + a pid, so the container case is
      testable on Windows -- the defect existed precisely because the real environment was
      only ever read on a machine where COMPUTERNAME happened to be set.
      Returns '' when nothing identifies the instance and no fallback was supplied; the
      caller decides what to do about that rather than a silent degenerate value being coined
      here.
    #>
    [CmdletBinding()]
    param([hashtable]$EnvMap, [int]$ProcessId = 0, [string]$MachineName = '', [string]$FallbackId = '')
    if (-not $EnvMap) { $EnvMap = @{} }
    $hostPart = ''
    foreach ($k in $script:PimSchedulerOwnerKeys) {
        $v = "$($EnvMap[$k])".Trim()
        if ($v) { $hostPart = $v; break }
    }
    if (-not $hostPart) { $hostPart = "$MachineName".Trim() }
    if (-not $hostPart) {
        # No host at all. A GUID is still CORRECT -- uniqueness is what the lease needs, and a
        # guid never collides -- it is only untraceable, so it is labelled as such rather than
        # passed off as a hostname.
        $fb = "$FallbackId".Trim()
        if (-not $fb) { return '' }
        return "unidentified-$fb"
    }
    if ($ProcessId -gt 0) { return "$hostPart-$ProcessId" }
    return $hostPart
}

function Resolve-PimSchedulerOwner {
    # The one impure step: read the real environment. An explicitly-supplied owner wins.
    [CmdletBinding()]
    param([string]$Owner = '')
    if ("$Owner".Trim()) { return "$Owner".Trim() }
    $map = @{}
    foreach ($k in $script:PimSchedulerOwnerKeys) {
        try { $map[$k] = [System.Environment]::GetEnvironmentVariable($k) } catch { }
    }
    $mn = ''; try { $mn = [System.Environment]::MachineName } catch { $mn = '' }
    $id = Get-PimSchedulerOwnerId -EnvMap $map -ProcessId $PID -MachineName $mn `
                                  -FallbackId ([guid]::NewGuid().ToString('N'))
    if ($id -like 'unidentified-*') {
        Write-Warning ("[scheduler] nothing in this runtime identifies the instance (none of " +
                       ($script:PimSchedulerOwnerKeys -join '/') + ", no machine name) -- holding the lease as " +
                       "'$id'. The lease stays UNIQUE and therefore correct, but a stuck lease cannot be traced " +
                       "back to a container.")
    }
    return $id
}

function New-PimSchedulerLease {
    # PURE. The lease document, given an owner, a clock and a TTL. No I/O.
    # BUG-268: -Execution records the Container Apps job execution that holds the lease, so a later tick can ask the
    # platform whether that execution is still alive (Resolve-PimSchedulerDeadLease). Omitted outside ACA.
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Owner, [Parameter(Mandatory)][datetime]$NowUtc, [int]$TtlMinutes = 15, [string]$Execution = '')
    if ($TtlMinutes -lt 1) { $TtlMinutes = 1 }
    $l = [pscustomobject]@{
        owner      = $Owner
        acquiredUtc= $NowUtc.ToUniversalTime().ToString('o')
        expiresUtc = $NowUtc.ToUniversalTime().AddMinutes($TtlMinutes).ToString('o')
    }
    if ("$Execution".Trim()) { $l | Add-Member -NotePropertyName execution -NotePropertyValue "$Execution".Trim() }
    $l
}

# ---- BUG-268: a lease held by an execution the PLATFORM already ended ------------------------------
# Measured on a test environment 2026-09-29: the first pod of a tick execution failed before it started, the platform created a retry,
# then counted the backoff limit and deleted the RUNNING retry ("ManuallyStopped" -- no ARM stop call, no person). That
# retry had just taken the lease and a trigger, so the lease stayed held until its 15-minute TTL: three ticks skipped
# behind a holder that no longer existed, and the trigger waited ~18 minutes. The TTL cannot simply be shortened (one
# Graph read has run 4 minutes with no item to heartbeat on). Instead a tick that finds the lease held asks the platform
# for the holder's execution status and takes the lease over ONLY when the platform says that execution has ENDED.
# Everything else -- no execution recorded, no tick job id, no right to read it, 404, Running, Unknown -- keeps today's
# behaviour: the lease is held (fail closed).
$script:PimLeaseDeadStatuses = @('Succeeded', 'Failed', 'Stopped')

function Get-PimSchedulerExecutionName {
    # The Container Apps job execution this process runs in ('' outside ACA).
    "$([System.Environment]::GetEnvironmentVariable('CONTAINER_APP_JOB_EXECUTION_NAME'))".Trim()
}

function Get-PimJobErrorDetail {
    <#
      PURE. A failed job run's cause: "error: <message>". TELEMETRY-LIVE-1219 (Invardia ruling 2026-12-19: too-large also for an
      in-process OutOfMemoryException PIM measured, ONLY when the record carries that evidence): when the exception or one it
      wraps is an OutOfMemoryException, its TYPE is written into the cause ("error: [System.OutOfMemoryException] <message>"),
      because .NET's own message ("Insufficient memory to continue ...") does not name it. Nothing else is ever called memory.
    #>
    param([AllowNull()][object]$Exception)
    $msg = "$($Exception.Message)"
    $ex = $Exception; $oom = $null
    for ($i = 0; $ex -and $i -lt 8; $i++) { if ($ex -is [System.OutOfMemoryException]) { $oom = $ex; break }; $ex = $ex.InnerException }
    if ($oom -and $msg -notmatch 'System\.OutOfMemoryException') { return "error: [$($oom.GetType().FullName)] $msg" }
    return "error: $msg"
}

function Get-PimSchedulerScriptStartUtc {
    # TELEMETRY-LIVE-1219 (3.1.103, framework UPLINK-CAUSES job-time-limit: "its clock starts when the SCRIPT starts"): when
    # this process started, ISO UTC; '' when it cannot be read (the verdict then keeps the run's own start). Never throws.
    try { return [System.Diagnostics.Process]::GetCurrentProcess().StartTime.ToUniversalTime().ToString('o') } catch { return '' }
}

function Test-PimSchedulerLeaseHolderGone {
    # PURE. True only when the lease names an execution AND the platform's status for it is a terminal one.
    [CmdletBinding()]
    param([object]$Lease, [string]$Status)
    if (-not $Lease -or -not $Lease.PSObject.Properties['execution'] -or -not "$($Lease.execution)".Trim()) { return $false }
    return (@($script:PimLeaseDeadStatuses | Where-Object { $_ -eq "$Status".Trim() }).Count -gt 0)
}

function Get-PimSchedulerExecutionStatus {
    <#
      The platform's status for one execution of the tick job ('' when it cannot be known). Reads the tick job's resource
      id from $env:PIM_TickJobId or pim.Settings 'SchedulerTickJobId', and only asks about an execution of THAT job.
      Needs read on the tick job for the tick's own identity (Initialize-PimHostingAccess grants 'Reader' there).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$ExecutionName)
    $jobId = "$($env:PIM_TickJobId)".Trim()
    if (-not $jobId -and (Get-Command Get-PimSetting -ErrorAction SilentlyContinue)) {
        try { $jobId = "$(Get-PimSetting -Name 'SchedulerTickJobId')".Trim().Trim('"') } catch { $jobId = '' }
    }
    if ($jobId -notmatch '(?i)^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.App/jobs/([^/]+)$') { return '' }
    $jobName = $Matches[1]
    $exec = "$ExecutionName".Trim()
    if ($exec -notmatch ('^(?i)' + [regex]::Escape($jobName) + '-[a-z0-9]+$')) { return '' }
    if (-not (Get-Command Invoke-PimArm -ErrorAction SilentlyContinue)) { return '' }
    try {
        $r = Invoke-PimArm -Path "$jobId/executions/$exec" -ApiVersion '2025-01-01'
        return "$($r.properties.status)".Trim()
    } catch {
        if (-not $script:PimLeaseStatusWarned) {
            $script:PimLeaseStatusWarned = $true
            Write-Warning ("[scheduler] cannot read execution '{0}' of the tick job, so a lease it holds is kept until its TTL: {1}" -f $exec, "$($_.Exception.Message)")
        }
        return ''
    }
}

function Test-PimSchedulerLeaseRenewDue {
    <#
      PURE. Should the holder renew yet? True once we are past HALF the TTL, so a long job
      refreshes well before expiry but we are not writing to the store every few seconds.
      A lease we cannot parse is treated as due -- renewing early is harmless; letting an
      unreadable lease silently lapse while we are still working is not.
    #>
    [CmdletBinding()]
    param([object]$Lease, [Parameter(Mandatory)][datetime]$NowUtc, [int]$TtlMinutes = 15)
    if (-not $Lease -or -not "$($Lease.expiresUtc)".Trim()) { return $true }
    # IMP-02, same styles as Test-PimSchedulerLeaseFree: InvariantCulture because expiresUtc is
    # always written with ToString('o'). NOTE RoundtripKind is NOT usable here -- .NET rejects it
    # combined with AdjustToUniversal/AssumeUniversal, which throws rather than returning false.
    $exp = [datetime]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AdjustToUniversal -bor [System.Globalization.DateTimeStyles]::AssumeUniversal
    if (-not [datetime]::TryParse("$($Lease.expiresUtc)", [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$exp)) { return $true }
    return ($NowUtc.ToUniversalTime() -ge $exp.ToUniversalTime().AddMinutes(-([math]::Max(1, $TtlMinutes / 2))))
}

function Get-PimSchedulerLeaseStoreCs {
    # The SQL connection string, when there IS one. Only the SQL path is truly atomic.
    # R3-01: SQL configured but the string could not be built -> $null AND $script:PimLeaseStoreCsFailed, so the lease / lock
    # readers fail closed instead of taking the in-memory (single-process) path.
    $script:PimLeaseStoreCsFailed = $false
    if ("$($global:PIM_SqlConnectionString)".Trim()) { return "$($global:PIM_SqlConnectionString)" }
    if ((Get-Command Get-PimSqlConnectionString -ErrorAction SilentlyContinue) -and
        ("$($global:PIM_SqlServer)".Trim() -or "$($global:PIM_SqlConnStringVault)".Trim())) {
        try { return (Get-PimSqlConnectionString) } catch { $script:PimLeaseStoreCsFailed = $true; return $null }
    }
    return $null
}

function Get-PimSchedulerLeaseRaw {
    # Returns @{ Raw = <exact stored json or $null>; Lease = <parsed or $null> }. Raw is what a
    # compare-and-set must compare against -- re-serialising would change the bytes.
    # 🔴 R3-01: with SQL configured a read that FAILS is Backend 'error' (Lease $null) -- never the in-memory lease, which
    # this process alone would "hold" while another runner holds the real one. Taking / renewing it then fails closed.
    $cs = Get-PimSchedulerLeaseStoreCs
    $csFailed = ($script:PimLeaseStoreCsFailed -eq $true)
    if ($cs -or $csFailed) {
        $err = ''
        if (-not $cs) { $err = 'the SQL connection string could not be resolved' }
        elseif (Get-Command Get-PimSqlSettingRaw -ErrorAction SilentlyContinue) {
            try {
                $raw = Get-PimSqlSettingRaw -ConnectionString $cs -Name (Get-PimSchedulerSettingName -Base $script:PimLeaseSettingName)
                $obj = $null; if ("$raw".Trim()) { try { $obj = $raw | ConvertFrom-Json } catch { $obj = $null } }
                return @{ Raw = $raw; Lease = $obj; Backend = 'sql'; Cs = $cs; Error = '' }
            } catch { $err = "$($_.Exception.Message)" }
        } else { $err = 'the SQL setting functions are not loaded in this process' }
        return @{ Raw = $null; Lease = $null; Backend = 'error'; Cs = $cs; Error = "the scheduler lease could not be read: $err" }
    }
    $raw = $script:PimLeaseMemory
    $obj = $null; if ("$raw".Trim()) { try { $obj = $raw | ConvertFrom-Json } catch { $obj = $null } }
    return @{ Raw = $raw; Lease = $obj; Backend = 'memory'; Cs = $null }
}

function Request-PimSchedulerLease {
    <#
      Try to take the lease. Returns $true only if THIS process now holds it.
      SQL: a real compare-and-set -- read the exact stored value, decide with the pure
      Test-PimSchedulerLeaseFree, then write ONLY IF the stored value has not changed since.
      Losing the race returns $false, which is the correct outcome, not an error.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Owner, [datetime]$NowUtc = [datetime]::UtcNow, [int]$TtlMinutes = 15)
    # BUG-54: refuse the lease outright rather than take it under an owner that identifies
    # nobody. This is the defence-in-depth half -- Resolve-PimSchedulerOwner should never coin
    # such a value, but ANY caller may pass -Owner, and a caller that computes it the old way
    # ("$env:COMPUTERNAME-$PID") would otherwise re-create the exact 12-stacked-runners defect
    # here. Refusing costs one skipped tick; accepting costs a lease that cannot arbitrate.
    if (-not (Test-PimSchedulerOwnerUsable -Owner $Owner)) {
        Write-Warning (("[scheduler] REFUSING to take the lease under the non-identifying owner '{0}'. " -f $Owner) +
                       "An owner with an empty host half is shared by every instance, so the lease could not tell " +
                       "one runner from another. Pass -Owner explicitly, or let Resolve-PimSchedulerOwner derive it.")
        return $false
    }
    $cur = Get-PimSchedulerLeaseRaw
    # R3-01: fail CLOSED -- an unreadable store is not a free lease
    if ($cur.Backend -eq 'error') { Write-Warning "[scheduler] lease NOT acquired: $($cur.Error)"; return $false }
    if (-not (Test-PimSchedulerLeaseFree -Lease $cur.Lease -Owner $Owner -NowUtc $NowUtc)) { return $false }
    $new  = New-PimSchedulerLease -Owner $Owner -NowUtc $NowUtc -TtlMinutes $TtlMinutes -Execution (Get-PimSchedulerExecutionName)
    $json = $new | ConvertTo-Json -Depth 4 -Compress
    if ($cur.Backend -eq 'sql') {
        try {
            $n = Set-PimSqlSettingIfUnchanged -ConnectionString $cur.Cs -Name (Get-PimSchedulerSettingName -Base $script:PimLeaseSettingName) `
                    -NewValueJson $json -ExpectedValueJson $cur.Raw
            if ($n -ge 1) { $script:PimLeaseHeld = $json; return $true }
            # BUG-41: losing the CAS when we had just read the lease as FREE is not a normal
            # race -- it means the write did not land for some other reason (a store that
            # cannot be written, or a CAS that cannot express "expected absent"). Say so.
            # Reporting every $false as contention is what hid a lease that could never be
            # acquired at all: "another runner holds it" is the one explanation a reader
            # cannot disprove without inspecting the store by hand.
            if (-not "$($cur.Raw)".Trim()) {
                Write-Warning ("[scheduler] lease NOT acquired although the store shows no lease -- the compare-and-set " +
                               "wrote 0 rows. This is NOT contention; the store rejected or ignored the write.")
            }
            return $false
        } catch {
            # fail CLOSED: could not prove we own it, so we do not run -- but never silently.
            Write-Warning "[scheduler] lease acquire FAILED against the SQL store (not contention): $($_.Exception.Message)"
            return $false
        }
    }
    # No SQL store: single-process deployment (VM / local). Best effort, and NOT atomic --
    # said plainly rather than implied, because a file/in-memory "lease" cannot arbitrate
    # between machines. Multi-runner safety requires the SQL store.
    $script:PimLeaseMemory = $json; $script:PimLeaseHeld = $json
    return $true
}

function Update-PimSchedulerLease {
    # Extend OUR lease. CAS from the exact value we wrote, so a lease stolen after expiry is
    # not silently taken back mid-run.
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Owner, [datetime]$NowUtc = [datetime]::UtcNow, [int]$TtlMinutes = 15)
    $cur = Get-PimSchedulerLeaseRaw
    if (-not $cur.Lease -or "$($cur.Lease.owner)" -ne $Owner) { return $false }
    $new  = New-PimSchedulerLease -Owner $Owner -NowUtc $NowUtc -TtlMinutes $TtlMinutes -Execution (Get-PimSchedulerExecutionName)
    $json = $new | ConvertTo-Json -Depth 4 -Compress
    if ($cur.Backend -eq 'sql') {
        try {
            $n = Set-PimSqlSettingIfUnchanged -ConnectionString $cur.Cs -Name (Get-PimSchedulerSettingName -Base $script:PimLeaseSettingName) `
                    -NewValueJson $json -ExpectedValueJson $cur.Raw
            if ($n -ge 1) { $script:PimLeaseHeld = $json; return $true }
            return $false
        } catch { return $false }
    }
    $script:PimLeaseMemory = $json; $script:PimLeaseHeld = $json
    return $true
}

function Remove-PimSchedulerLease {
    # Release, so the NEXT run starts immediately instead of waiting out the TTL. Only ever
    # releases a lease we still own -- never clears someone else's.
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Owner)
    $cur = Get-PimSchedulerLeaseRaw
    if (-not $cur.Lease -or "$($cur.Lease.owner)" -ne $Owner) { return $false }
    if ($cur.Backend -eq 'sql') {
        try {
            $n = Set-PimSqlSettingIfUnchanged -ConnectionString $cur.Cs -Name (Get-PimSchedulerSettingName -Base $script:PimLeaseSettingName) `
                    -NewValueJson $null -ExpectedValueJson $cur.Raw
            $script:PimLeaseHeld = $null
            return ($n -ge 1)
        } catch { return $false }
    }
    $script:PimLeaseMemory = $null; $script:PimLeaseHeld = $null
    return $true
}

function Resolve-PimSchedulerDeadLease {
    <#
      BUG-268. Called when the lease is HELD by someone else. Take it over only when the platform says the holder's
      execution has ended; a compare-and-set against the exact stored value, so a lease renewed or taken meanwhile is left
      alone. Returns @{ TookOver; DeadOwner; Execution; Status }. SQL store only -- the in-memory lease has no other runner.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Owner, [datetime]$NowUtc = [datetime]::UtcNow, [int]$TtlMinutes = 15)
    $out = @{ TookOver = $false; DeadOwner = ''; Execution = ''; Status = '' }
    $cur = Get-PimSchedulerLeaseRaw
    if ($cur.Backend -ne 'sql' -or -not $cur.Lease -or "$($cur.Lease.owner)" -eq $Owner) { return $out }
    if (-not $cur.Lease.PSObject.Properties['execution'] -or -not "$($cur.Lease.execution)".Trim()) { return $out }
    $out.DeadOwner = "$($cur.Lease.owner)"; $out.Execution = "$($cur.Lease.execution)".Trim()
    $out.Status = Get-PimSchedulerExecutionStatus -ExecutionName $out.Execution
    if (-not (Test-PimSchedulerLeaseHolderGone -Lease $cur.Lease -Status $out.Status)) { return $out }
    $json = New-PimSchedulerLease -Owner $Owner -NowUtc $NowUtc -TtlMinutes $TtlMinutes -Execution (Get-PimSchedulerExecutionName) | ConvertTo-Json -Depth 4 -Compress
    try {
        $n = Set-PimSqlSettingIfUnchanged -ConnectionString $cur.Cs -Name (Get-PimSchedulerSettingName -Base $script:PimLeaseSettingName) `
                -NewValueJson $json -ExpectedValueJson $cur.Raw
        if ($n -ge 1) { $script:PimLeaseHeld = $json; $out.TookOver = $true }
    } catch { Write-Warning "[scheduler] lease takeover FAILED against the SQL store: $($_.Exception.Message)" }
    return $out
}

# ---- one tick + the loop --------------------------------------------------
# ---- §87 BUG-281: ONE CLEAN PASS PER SCOPE PER TICK --------------------------
# Measured on a test tenant 2026-10-01 19:20Z: a trigger reconciled Admins, Groups, the policies and the Entra roles, and two
# minutes later -- in the SAME tick -- the scheduled delta-admins, delta-groups-deploy, delta-policies and delta-pim-entra
# ran exactly those scopes again (the policy pass alone ~60 s of throttled reads), every scope `nochange`. A scheduled
# DELTA whose scopes ALL had a clean pass earlier in this tick is therefore recorded as covered and advanced to its next
# slot, not run. Drift correction keeps its cadence: the covering pass read the live tenant moments ago. Only a CLEAN
# pass counts (ok, not held, not waiting, not WhatIf) -- a scope with failed or waiting items runs again on its own job.
$script:PimTickReconciled = @{}
function Get-PimEngineJobScopeKeys {
    # PURE-ish. The canonical (lower-case) REST scopes an engine job runs; @() when it is not an engine job or does not resolve.
    param([Parameter(Mandatory)][object]$Job)
    if ("$($Job.type)" -notin @('engine-delta', 'engine-full')) { return @() }
    if (-not (Get-Command Resolve-PimEngineScope -ErrorAction SilentlyContinue)) { return @() }
    $sc = if ($Job.PSObject.Properties['scope'] -and "$($Job.scope)".Trim()) { "$($Job.scope)".Trim() } else { 'All' }
    $r = $null; try { $r = Resolve-PimEngineScope -Scope $sc } catch { $r = $null }
    if (-not $r -or -not $r.ok) { return @() }
    return @(@($r.scopes) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ } | Sort-Object -Unique)
}
function Test-PimEngineRunClean {
    # PURE. Did this engine job result reconcile its scopes cleanly (nothing held, waiting or failed; not a WhatIf)?
    param([AllowNull()][object]$Result)
    if (-not $Result -or -not $Result.ok) { return $false }
    if ($Result.PSObject.Properties['ran'] -and $Result.ran -eq $false) { return $false }
    $in = if ($Result.PSObject.Properties['result']) { $Result.result } else { $null }
    if (-not $in) { return $false }
    foreach ($k in 'held', 'waiting', 'whatIf', 'leaseLost') { if ($in.PSObject.Properties[$k] -and $in.$k) { return $false } }
    if ($in.PSObject.Properties['ran'] -and $in.ran -eq $false) { return $false }
    return $true
}
function Set-PimRunLeaseLostMark {
    <#
      R3-04 (review round 1). An engine job that ran while this runner's lease / area lock was LOST skipped its remaining items
      (PIM-EngineCore: "skipped -- the scheduler lease was lost"). Such a run did not reconcile its scopes: it must never count
      as clean (the tick would mark the scopes reconciled and skip a later delta as "covered", and the delta-skip would read it
      as a clean pass), and it is recorded amber with the reason -- never green "completed". A failed run stays failed.
      -Heartbeat = $global:PIM_LeaseHeartbeat ({ lost }); $null outside a tick = nothing to mark. Returns the result.
    #>
    param([AllowNull()][object]$Result, [Parameter(Mandatory)][object]$Job, [AllowNull()][object]$Heartbeat)
    if ($null -eq $Result -or $null -eq $Heartbeat) { return $Result }
    if (-not ($Heartbeat.PSObject.Properties['lost'] -and [bool]$Heartbeat.lost)) { return $Result }
    if ("$($Job.type)" -notin @('engine-delta', 'engine-full')) { return $Result }
    if (-not $Result.ok) { return $Result }
    $why = 'another runner took over this run''s lease part-way, so the items left were not applied here; that run or the next one applies them'
    $in = if ($Result.PSObject.Properties['result']) { $Result.result } else { $null }
    if ($null -eq $in) { $in = [pscustomobject]@{}; $Result | Add-Member -NotePropertyName result -NotePropertyValue $in -Force }
    if ($in -is [System.Collections.IDictionary]) { $in['leaseLost'] = $true; $in['warning'] = $true }
    else { $in | Add-Member -NotePropertyName leaseLost -NotePropertyValue $true -Force; $in | Add-Member -NotePropertyName warning -NotePropertyValue $true -Force }
    $d = if ($Result.PSObject.Properties['detail']) { "$($Result.detail)".Trim() } else { '' }
    $Result | Add-Member -NotePropertyName detail -NotePropertyValue $(if ($d) { "$d; $why" } else { $why }) -Force
    return $Result
}
function Get-PimNotCheckedScopeKeys {
    # PURE. The scopes an engine result reports NOT CHECKED ("<Scope> NOT CHECKED (...)" -- an area another run held, a
    # read that failed): they ran no pass, so they never count as reconciled.
    param([AllowNull()][object]$Result)
    $in = if ($Result -and $Result.PSObject.Properties['result']) { $Result.result } else { $null }
    if (-not $in -or -not $in.PSObject.Properties['notChecked']) { return @() }
    return @(@($in.notChecked) | ForEach-Object { if ("$_" -match '^\s*([A-Za-z0-9_-]+)\s+NOT CHECKED') { $Matches[1].ToLowerInvariant() } } | Where-Object { $_ })
}
function Get-PimNotCheckedWarnScopes {
    # PURE. R3-07 (review round 1): the scopes of an engine run's per-scope results that were NOT CHECKED for a reason that
    # makes the run a WARNING -- an area another run held past the scope gate's wait, a soft read failure. A scope whose
    # FEATURE is switched off is not one (nothing is due there). Such a run is recorded amber, never green "completed".
    param([AllowNull()][AllowEmptyCollection()][object[]]$Results = @())
    return @(foreach ($r in @($Results)) {
        if ($null -eq $r -or -not $r.PSObject.Properties['notChecked'] -or -not $r.notChecked) { continue }
        if ($r.PSObject.Properties['skippedFeature'] -and "$($r.skippedFeature)".Trim()) { continue }
        "$($r.scope)"
    })
}
function Get-PimScopesWithUnread {
    # PURE over an engine run's per-scope results. The scopes that ran, but in which something could not be read: rows wait there, or a removal
    # is not proven. They are no clean pass: the scope is not "reconciled cleanly", and its own job looks again.
    param([AllowNull()][AllowEmptyCollection()][object[]]$Results = @())
    return @(foreach ($r in @($Results)) {
        if ($null -eq $r -or -not "$($r.scope)".Trim()) { continue }
        if (@($r.unreadGroups | Where-Object { "$_".Trim() }).Count -or [int]$r.notRead -gt 0 -or @($r.warnings | Where-Object { "$_" -match '\[(GROUP-NOT-READ|LOOKUP-REFUSED|SCOPE-UNKNOWN|NOT-PROVEN-DONE)\]' }).Count) { "$($r.scope)".Trim() }
    })
}
function Get-PimRunCleanScopes {
    # The canonical scopes a CLEAN engine run reconciled (minus the ones it did not check, or could not read in full); @() for anything else.
    param([Parameter(Mandatory)][object]$Job, [AllowNull()][object]$Result)
    if ("$($Job.type)" -notin @('engine-delta', 'engine-full')) { return @() }
    if (-not (Test-PimEngineRunClean -Result $Result)) { return @() }
    $skip = @(Get-PimNotCheckedScopeKeys -Result $Result)
    if ($Result.result.PSObject.Properties['unreadScopes']) { $skip += @($Result.result.unreadScopes | ForEach-Object { "$_".Trim().ToLowerInvariant() }) }
    return @(@(Get-PimEngineJobScopeKeys -Job $Job) | Where-Object { $_ -notin $skip })
}
function ConvertTo-PimRunStepId {
    <# PURE. A provider scope name as an Invardia step id ^[a-z0-9][a-z0-9.-]{0,59}$ ('' when nothing is left). Stable across versions: the scope name, lower-cased. #>
    param([AllowNull()][string]$Scope)
    $s = ("$Scope".Trim().ToLowerInvariant() -replace '[^a-z0-9.-]', '-') -replace '^[^a-z0-9]+', ''
    if ($s.Length -gt 60) { $s = $s.Substring(0, 60) }
    return $s
}
function Get-PimEngineRunSteps {
    <#
      PURE. 2.4.646 (Invardia 2026-10-16/18 StepsOk; owner wizard 2026-10-18): the per-provider outcome of ONE engine job's
      results (Invoke-PimEngine, one item per scope) -> @{ ok = step ids that ran CLEAN; failed = step ids with failed items
      (or no provider), in run order }. A scope NOT CHECKED, or held / waiting without being clean, is in neither list:
      Invardia resolves a step's ticket only on a run that names it in StepsOk, so a step that did not really run must
      never be listed as ok.
    #>
    param([AllowNull()][object[]]$Results)
    $ok = New-Object System.Collections.Generic.List[string]; $failed = New-Object System.Collections.Generic.List[string]
    foreach ($r in @($Results | Where-Object { $_ })) {
        $id = ConvertTo-PimRunStepId -Scope "$($r.scope)"
        if (-not $id) { continue }
        $nc = ($r.PSObject.Properties['notChecked'] -and [bool]$r.notChecked)
        $err = 0; if ($r.PSObject.Properties['errors']) { [void][int]::TryParse("$($r.errors)", [ref]$err) }
        $unbound = ("$($r.detail)" -match 'no provider for scope')
        if ($err -gt 0 -or $unbound) { if (-not $failed.Contains($id)) { [void]$failed.Add($id) }; continue }
        if ($nc) { continue }
        if ($r.PSObject.Properties['ok'] -and [bool]$r.ok -and -not $ok.Contains($id)) { [void]$ok.Add($id) }
    }
    # TELEMETRY-SAME-1 (3.1.70): the same steps WITH their times (the scope's scopeStartedUtc / scopeSec, stamped by
    # Invoke-PimEngine) -> the run record's stepTimes -> the heartbeat's LastRun.steps. result: ok (ran clean) | failed (failed
    # items / no provider) | skipped (not checked, or held / waiting without being clean). A scope without a time is left out.
    $timed = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($Results | Where-Object { $_ })) {
        $id = ConvertTo-PimRunStepId -Scope "$($r.scope)"
        if (-not $id -or -not $r.PSObject.Properties['scopeStartedUtc'] -or -not "$($r.scopeStartedUtc)".Trim()) { continue }
        $res = if ($failed.Contains($id)) { 'failed' } elseif ($ok.Contains($id) -and -not ($r.PSObject.Properties['notChecked'] -and [bool]$r.notChecked)) { 'ok' } else { 'skipped' }
        $sec = 0; if ($r.PSObject.Properties['scopeSec']) { [void][int]::TryParse("$($r.scopeSec)", [ref]$sec) }
        $timed.Add([pscustomobject][ordered]@{ step = $id; startedUtc = "$($r.scopeStartedUtc)"; sec = [int][Math]::Max(0, $sec); result = $res })
    }
    return [pscustomobject]@{ ok = @($ok.ToArray()); failed = @($failed.ToArray()); timed = @($timed.ToArray()) }
}
function Add-PimRunStepFields {
    <#
      The engine handler leaves its per-provider steps in $global:PimEngineRunSteps ({ job; steps }) -- a FAILED engine job
      ends in a throw, so the run record cannot read them from the result. Taken ONCE for the record of that job (then
      cleared, so a later job never inherits them): stepsOk + failedSteps on the run record. Any other job: unchanged.
    #>
    param([Parameter(Mandatory)][object]$Run, [Parameter(Mandatory)][object]$Job)
    $g = $global:PimEngineRunSteps
    if (-not $g -or "$($g.job)" -ne "$($Job.name)") { return $Run }
    $global:PimEngineRunSteps = $null
    $Run | Add-Member -NotePropertyName stepsOk -NotePropertyValue @($g.steps.ok) -Force
    $Run | Add-Member -NotePropertyName failedSteps -NotePropertyValue @($g.steps.failed) -Force
    # TELEMETRY-SAME-1 (3.1.70): the steps with their start + length (LastRun.steps on the heartbeat); at most 20, run order
    if ($g.steps.PSObject.Properties['timed'] -and @($g.steps.timed).Count) { $Run | Add-Member -NotePropertyName stepTimes -NotePropertyValue @(@($g.steps.timed) | Select-Object -First 20) -Force }
    return $Run
}
function Add-PimTickReconciled {
    param([Parameter(Mandatory)][object]$Job, [AllowNull()][object]$Result)
    if (-not (Test-PimEngineRunClean -Result $Result)) { return }
    foreach ($k in @(Get-PimRunCleanScopes -Job $Job -Result $Result)) { $script:PimTickReconciled[$k] = "$($Job.name)" }
}
function Get-PimTickCoverage {
    # A scheduled DELTA whose scopes all had a clean pass earlier in this tick -> the covering job names; $null otherwise.
    param([Parameter(Mandatory)][object]$Job)
    if ("$($Job.type)" -ne 'engine-delta') { return $null }
    $keys = @(Get-PimEngineJobScopeKeys -Job $Job)
    if (-not $keys.Count) { return $null }
    $by = New-Object System.Collections.Generic.List[string]
    foreach ($k in $keys) {
        if (-not $script:PimTickReconciled.ContainsKey($k)) { return $null }
        if (-not $by.Contains($script:PimTickReconciled[$k])) { $by.Add($script:PimTickReconciled[$k]) }
    }
    return @($by.ToArray())
}

function Invoke-PimTickJobRun {
    <#
      §95.2o (operator 2026-10-07: "check why they dont fix themselves" / "why can we only have one job run at the same
      time"). ONE job inside a tick, under its own area locks, recorded when IT ends -- not when the execution ends:
        time-limit check -> lock its areas (or wait: the job stays due / the trigger stays queued) -> re-check it was not
        just run by another execution -> 'running' record -> dispatch -> run record -> its own state stamps / its trigger
        removed -> locks released.
      -Kind scheduled | trigger | queue. Returns @{ outcome = ran | waiting | slot | store | elsewhere | deferred | licence; result;
      detail; started }. 'ran' is the only outcome that dispatched the job; every other one leaves it for a later run.
    #>
    param([Parameter(Mandatory)][object]$Job, [ValidateSet('scheduled', 'trigger', 'queue')][string]$Kind = 'scheduled',
          [Parameter(Mandatory)][datetime]$TickNowUtc, [datetime]$WallStart = [datetime]::UtcNow, [switch]$WhatIf,
          [string]$Owner = '', [switch]$UseLocks, [int]$LeaseTtlMinutes = 15, [string]$Reason = '', [string]$TriggerKey = '',
          [object]$Slot = $null, [object[]]$History = @(), [int]$TimeLimitSeconds = 0, [datetime]$ExecWallStart = [datetime]::UtcNow)
    $name = "$($Job.name)"
    $isTrig = ($Kind -eq 'trigger')
    $out = @{ outcome = 'ran'; result = $null; detail = ''; started = $null }
    # PIM 100.143: an earlier run's record this execution could not write yet goes first (it releases that run's job lock).
    if (-not $WhatIf) { try { [void](Save-PimUnsavedRunRecords -Owner $Owner) } catch { Write-Verbose "[scheduler] unsaved run records: $($_.Exception.Message)" } }
    # (0) the execution time limit: a job that does not fit in what is left of this execution waits for the next one
    # instead of being killed half-way (the 'running' record that then never reports back).
    # LOOKUP-SLOT-1: the on-demand directory lookup is small and bounded -- never deferred on the estimate of the full
    # 'tenant-cache' refresh its trigger shares a name with (hours in a big tenant).
    # (a function-table lookup, not Get-Command: a missing function must not cost a module search on every job)
    $__ownTrig = $false; if (${function:Test-PimOwnSlotTrigger}) { $__ownTrig = Test-PimOwnSlotTrigger -Job $Job }
    if ($Kind -ne 'queue' -and -not $WhatIf -and $TimeLimitSeconds -gt 0 -and -not $__ownTrig) {
        $el = [int]([datetime]::UtcNow - $ExecWallStart).TotalSeconds
        $est = Get-PimJobDurationEstimateSeconds -Job $Job -History $History
        if (-not (Test-PimJobFitsExecution -ElapsedSeconds $el -LimitSeconds $TimeLimitSeconds -EstimateSeconds $est)) {
            $out.outcome = 'deferred'
            $out.detail = ("deferred to the next run: it needs about {0} min and this run has {1} min left" -f [Math]::Ceiling($est / 60.0), [Math]::Floor(($TimeLimitSeconds - $el) / 60.0))
            return [pscustomobject]$out
        }
    }
    $runId = [guid]::NewGuid().ToString('N')
    if (Get-Command Set-PimBeatStep -ErrorAction SilentlyContinue) { Set-PimBeatStep $name }   # QUIESCE-DIED-1: the beat names the job
    $al = Get-PimJobAreas -Job $Job
    $lockOn = ($UseLocks -and -not $WhatIf)
    if ($lockOn) {
        $want = @($al.job) + $(if ($al.perScope) { @() } else { @($al.areas) })
        # UPLINK-SLOT-1 (a): an own-slot job (the uplink) never counts against, and never waits for, the lane cap; its
        # single-writer lock (job:uplink) is still taken, so two uplinks never run at once.
        $capFor = if ($al.PSObject.Properties['ownSlot'] -and $al.ownSlot) { 0 } else { Get-PimLaneCap }
        $lr = Request-PimAreaLocks -Owner $Owner -Areas $want -Job $name -RunId $runId -NowUtc ([datetime]::UtcNow) -TtlMinutes $LeaseTtlMinutes -Cap $capFor
        if (-not $lr.ok) {
            if ($lr.conflict) { $out.outcome = 'waiting'; $out.detail = ("waiting for {0} (area {1})" -f ("$($lr.conflict.job)" -replace '^job:', ''), $lr.conflict.area) }
            elseif ($lr.capReached) { $out.outcome = 'slot'; $out.detail = ("waiting for a free slot: {0} runs are in progress (at most {1} side by side)" -f $lr.busy, (Get-PimLaneCap)) }
            else { $out.outcome = 'store'; $out.detail = "not started: $($lr.error)" }
            # GUARD-1.2 point 5: the wait is recorded once (never throws; it decides nothing here)
            if ($lr.conflict) { if (Test-PimRunWaitCounts -Job $Job -Conflict $lr.conflict -JobArea $al.job) { [void](Invoke-PimRunWaitStep -Name $name -Type "$($Job.type)" -Step waiting -WaitingFor ("$($lr.conflict.job)" -replace '^job:', '') -Area $lr.conflict.area) } }
            elseif ($lr.capReached) { [void](Invoke-PimRunWaitStep -Name $name -Type "$($Job.type)" -Step slot) }
            return [pscustomobject]$out
        }
    }
    try {
        # (1) another execution may have run it while this one waited: never run it twice.
        if ($lockOn -and $Kind -eq 'scheduled') {
            $sn = $null; try { $sn = @(@((Get-PimSchedulerState).jobs) | Where-Object { $_ -and "$($_.name)" -eq $name })[0] } catch { $sn = $null }
            if ($sn) {
                $cl = Get-PimUtcStamp $sn.lastRunUtc; $jl = $null; if ($Job.PSObject.Properties['lastRunUtc']) { $jl = Get-PimUtcStamp $Job.lastRunUtc }
                # Whole seconds: the job got its stamp as text without the fraction (Resolve-PimSchedulerJobs), so the SAME run looked newer in the
                # store, and a job that had to start before its slot (stopped by Azure, or "due now") was never started.
                $later = ($null -ne $cl -and $null -ne $jl -and [Math]::Floor($cl.Ticks / 1e7) -gt [Math]::Floor($jl.Ticks / 1e7))
                if ($later -and -not (Test-PimJobDue -Job $sn -NowUtc $TickNowUtc.Add([datetime]::UtcNow - $WallStart))) {
                    foreach ($p in 'lastRunUtc', 'nextRunUtc', 'lastFinishedUtc') { if ($sn.PSObject.Properties[$p]) { $Job | Add-Member -NotePropertyName $p -NotePropertyValue "$($sn.$p)" -Force } }
                    $out.outcome = 'elsewhere'; $out.detail = "already run by another execution at $("$($sn.lastRunUtc)")"
                    return [pscustomobject]$out
                }
            }
            # Started again because Azure stopped it: another start or a "Run now" may have done that since the history was read, and a "Run now"
            # leaves no time in the state. Now that this run holds the job's lock, the history decides.
            if ($Job.PSObject.Properties['platformRetry'] -and $Job.platformRetry) {
                $still = @(); try { $still = @(Get-PimPlatformRetryNames -Jobs @($Job) -NowUtc $TickNowUtc -History @(Get-PimJobRunHistory)) } catch { $still = @() }
                if (-not $still.Count) {
                    if ($sn -and -not (Test-PimJobDue -Job $sn -NowUtc $TickNowUtc.Add([datetime]::UtcNow - $WallStart))) { $out.outcome = 'elsewhere'; $out.detail = 'already started again by another run'; return [pscustomobject]$out }
                    $Job.platformRetry = $false   # it is its normal turn as well
                }
            }
        }
        if ($lockOn -and $isTrig -and "$TriggerKey".Trim()) {
            $still = @(@(Get-PimPendingTriggers) | Where-Object { "$($_.type)|$($_.scope)|$($_.requestedUtc)" -eq $TriggerKey }).Count
            if (-not $still) { $out.outcome = 'elsewhere'; $out.detail = 'already run by another execution'; return [pscustomobject]$out }
        }
        # UNREAD-IS-NOT-NONE-1: the licence of a Pro job could not be read = the job is not started and nothing is recorded: a
        # scheduled job stays due, a trigger stays queued until it is $PimJobLicenceUnreadTriggerMinutes old. An older one is
        # dispatched, so its run record says that it did not start (and why), and it is removed as always.
        $trigTooOld = $false
        if ($Kind -ne 'queue' -and -not $WhatIf -and (Test-PimJobLicenceUnread -Job $Job)) {
            if ($isTrig) {
                $asked = if ($Job.PSObject.Properties['requestedUtc']) { Get-PimUtcStamp $Job.requestedUtc } else { $null }
                $trigTooOld = ($null -eq $asked -or ($TickNowUtc.Add([datetime]::UtcNow - $WallStart) - $asked).TotalMinutes -ge $script:PimJobLicenceUnreadTriggerMinutes)
            }
            if (-not $trigTooOld) {
                if ($isTrig) { if ($script:PimTriggersKept -isnot [hashtable]) { $script:PimTriggersKept = @{} }; $script:PimTriggersKept["$TriggerKey"] = [datetime]::UtcNow }
                $out.outcome = 'licence'; $out.detail = 'not started: the licence could not be read just now. It is tried again at the next run'
                return [pscustomobject]$out
            }
        }
        $started = [datetime]::UtcNow
        $out.started = $started
        # LASTRUN-VERSION-1: the version + data model this run STARTS under, kept on its running and its finished record
        # (engine types only: LastRun reads nothing else; one small read-only metadata query, '' when it cannot be read).
        # 3.1.84 (3.1.83 review A minor 5): the model mark is read only on the branch that STARTS the run (below) -- a covered /
        # delta-skipped job does no SQL read for it (LastRun ignores a run that did nothing: Get-PimUplinkFirstOfModel).
        $runStartVer = Get-PimRunningVersion; $runStartModel = ''
        $jobStart = $TickNowUtc.Add($started - $WallStart)
        $coveredBy = if ($WhatIf -or $Kind -ne 'scheduled') { $null } else { Get-PimTickCoverage -Job $Job }   # §87 BUG-281
        # 70.17 (owner 2026-10-29 "Delta + skip if unchanged"): a SCHEDULED engine-delta whose scopes are unchanged since its
        # last clean run, with nothing failing / waiting / date-due and the drift sweep not due, is skipped (PIM-DeltaSkip.ps1).
        # Never a trigger, a WhatIf plan or the daily full-reconcile (engine-full). The verdict also carries the signature
        # taken BEFORE the run, which the run records afterwards.
        $dsv = $null
        if (-not $coveredBy -and -not $WhatIf -and $Kind -eq 'scheduled' -and "$($Job.type)" -eq 'engine-delta' -and (Get-Command Get-PimDeltaSkipVerdict -ErrorAction SilentlyContinue)) {
            try { $dsv = Get-PimDeltaSkipVerdict -Job $Job -NowUtc $jobStart } catch { $dsv = $null }
        }
        # UPLINK-SLOT-1 (b): the first run on a new version reads every step for real once (delta-skip code 'version'). Only
        # ONE such run goes at a time across executions: it holds the first-run lease (an ordinary lock -- TTL, renewed by
        # the run's heartbeat, taken over when its execution ended; released with this run's locks below). Another one
        # WAITS: it stays due and holds no slot, so three executions can never fill the cap with first-run passes.
        if ($lockOn -and (Test-PimFirstRunLeaseNeeded -Verdict $dsv)) {
            $fl = Request-PimAreaLocks -Owner $Owner -Areas @(Get-PimFirstRunLeaseArea) -Job $name -RunId $runId -NowUtc ([datetime]::UtcNow) -TtlMinutes $LeaseTtlMinutes -Cap 0
            if (-not $fl.ok) {
                if ($fl.conflict) { $out.outcome = 'waiting'; $out.detail = ("waiting for the first run after the update: {0} runs it now (one at a time)" -f ("$($fl.conflict.job)" -replace '^job:', ''))
                    [void](Invoke-PimRunWaitStep -Name $name -Type "$($Job.type)" -Step waiting -WaitingFor ("$($fl.conflict.job)" -replace '^job:', '') -Area $fl.conflict.area) }
                else { $out.outcome = 'store'; $out.detail = "not started: $($fl.error)" }
                $out.started = $null
                return [pscustomobject]$out
            }
        }
        if ($lockOn) { [void](Invoke-PimRunWaitStep -Name $name -Type "$($Job.type)" -Step run) }   # it goes on now: its wait has ended
        if ($dsv -and $dsv.skip) {
            $res = [pscustomobject]@{ name = $name; type = "$($Job.type)"; ok = $true; ran = $false; cadenceSkipped = $true; skipCode = "$($dsv.code)"
                appliedChanges = 0; changesLeft = $dsv.changesLeft   # DRIFT-LINE-TRUE-1: nothing changed since the last real run, so its number still holds
                detail = ("[cadence] SKIPPED: {0} -- {1}" -f $dsv.code, $dsv.reason); ranUtc = $jobStart.ToString('o'); correlationId = $runId }
            # §100.46: a skip repeats every tick -- printed once per change of state (the run record carries the full text).
            $__sm = ("[scheduler] {0}: [cadence] SKIPPED: {1} (desired state unchanged since its last clean run)" -f $name, $dsv.code)
            if (Get-Command Write-PimLogOnce -ErrorAction SilentlyContinue) { Write-PimLogOnce -Key "sched.deltaskip|$name" -Message $__sm -ForegroundColor DarkGray } else { Write-Host $res.detail -ForegroundColor DarkGray }
        } elseif ($coveredBy) {
            $res = [pscustomobject]@{ name = $name; type = "$($Job.type)"; ok = $true; ran = $false; covered = $true; appliedChanges = 0; changesLeft = $null
                detail = ("covered -- its scopes were reconciled cleanly earlier in this tick by {0}; next run on its own cadence" -f (@($coveredBy) -join ', '))
                ranUtc = $jobStart.ToString('o'); correlationId = $runId }
            $__cm = ("[scheduler] {0}: {1}" -f $name, $res.detail)
            if (Get-Command Write-PimLogOnce -ErrorAction SilentlyContinue) { Write-PimLogOnce -Key "sched.covered|$name" -Message $__cm -ForegroundColor DarkGray } else { Write-Host $__cm -ForegroundColor DarkGray }
        } else {
            if (-not $WhatIf -and "$($Job.type)" -in @('engine-delta', 'engine-full', 'msp-pull')) { $runStartModel = Get-PimDataModelMark }
            if (-not $WhatIf) { [void](Write-PimJobRunningRecord -Job $Job -RunId $runId -StartedUtc $started -Trigger:$isTrig -Reason $Reason -Areas @($al.areas) -Version $runStartVer -ModelMark $runStartModel) }
            # The scope gate belongs to THIS run only: a queue action applied between the scopes of an outer engine run (the
            # between-scopes hook) must not gate -- or release -- the outer run's areas. Saved here, restored after.
            $prevGate = $global:PIM_ScopeGateHook; $prevGateCtx = $script:PimScopeGateCtx
            $global:PIM_ScopeGateHook = $null; $script:PimScopeGateCtx = $null
            if ($lockOn -and $al.perScope) {
                $script:PimScopeGateCtx = @{ owner = $Owner; runId = $runId; job = $name; ttl = $LeaseTtlMinutes; current = '' }
                $global:PIM_ScopeGateHook = { param($s) Invoke-PimScopeGate -Scope $s }
            }
            # The job's OWN clock (the tick's clock + the wall time spent before it), not the tick's start: a job that starts
            # 13 minutes into a tick judges expiries and grace windows at its real time.
            # PLATFORM-EVENT-NOTICE-1 point 5: a run that writes no progress line for 15 minutes says "still working" and what it
            # is doing, from a watch beside the run (a step stuck inside one slow call writes nothing itself)
            $silence = $null; if (-not $WhatIf) { $silence = Start-PimRunSilenceWatch -JobName $name }   # PIM-JobLanes.ps1 is dot-sourced by this file
            try { $res = Invoke-PimScheduledJob -Job $Job -NowUtc $jobStart -WhatIf:$WhatIf -CorrelationId $runId }
            catch {
                $res = [pscustomobject]@{ name = $name; type = "$($Job.type)"; ok = $false; detail = "error: the scheduler failed while running this job: $($_.Exception.Message)"; ranUtc = $jobStart.ToString('o'); correlationId = $runId }
            } finally {
                $global:PIM_ScopeGateHook = $prevGate; $script:PimScopeGateCtx = $prevGateCtx
                if ($silence) { Stop-PimRunSilenceWatch -Watch $silence }
            }
            if ($isTrig) {
                if ($res.PSObject.Properties['licenceUnread'] -and $res.licenceUnread) { $res.detail = "$($res.detail) Press Run now again." }
                $res | Add-Member -NotePropertyName trigger -NotePropertyValue $true -Force
                $res | Add-Member -NotePropertyName reason  -NotePropertyValue "$Reason" -Force
            }
            # A lease lost during this run: its remaining items were skipped -> amber, never clean, never "covers" a delta
            if (-not $WhatIf) { $res = Set-PimRunLeaseLostMark -Result $res -Job $Job -Heartbeat $global:PIM_LeaseHeartbeat }
            if (-not $WhatIf) { Add-PimTickReconciled -Job $Job -Result $res }   # §87
            # 70.17: what this real run saw (signature from BEFORE it, clean or not) decides whether its next run may skip.
            if ($dsv) { [void](Save-PimDeltaSkipRunState -Job $Job -Verdict $dsv -Result $res -StartedUtc $jobStart) }
        }
        $out.result = $res
        # (2) its record, the moment it ends. A record that cannot be built never takes the run's result with it.
        try { Write-PimJobRunRecord -Job $Job -Result $res -StartedUtc $started -Trigger:$isTrig -Reason $Reason -RunId $runId -Version $runStartVer -ModelMark $runStartModel -Trial:$WhatIf | Out-Null }
        catch { Write-Warning "[scheduler] the run record of '$name' could not be written: $($_.Exception.Message)" }
        # (3) its own stamps (scheduled) / its trigger (trigger), BEFORE the locks go -- so no other execution can start it again.
        if ($Kind -eq 'scheduled') {
            # 🔴 lastRun = when THIS job started; SCHED-1: next = when THIS job FINISHED + its interval.
            $slotAt = if ($Slot -is [datetime]) { $Slot } else { $jobStart }
            $jobEnd = $TickNowUtc.Add([datetime]::UtcNow - $WallStart)
            $nrAt = Get-PimNextRunAfterRun -Job $Job -ScheduledUtc $slotAt -StartedUtc $jobStart -FinishedUtc $jobEnd
            # PIM 100.158 (a): a cadence override for this tick (Set-PimJobCadenceOverride) counts the rest with ITS minutes
            $ovm = Get-PimJobCadenceOverrideMinutes -Job $Job
            if ($ovm -gt 0 -and $jobEnd.AddMinutes($ovm) -lt $nrAt) { $nrAt = $jobEnd.AddMinutes($ovm) }
            $nr = $nrAt.ToString('o')
            $lr2 = $jobStart.ToString('o')
            if ($Job.PSObject.Properties['nextRunUtc']) { $Job.nextRunUtc = $nr } else { $Job | Add-Member -NotePropertyName nextRunUtc -NotePropertyValue $nr -Force }
            if ($Job.PSObject.Properties['lastRunUtc']) { $Job.lastRunUtc = $lr2 } else { $Job | Add-Member -NotePropertyName lastRunUtc -NotePropertyValue $lr2 -Force }
            $Job | Add-Member -NotePropertyName lastFinishedUtc -NotePropertyValue ($jobEnd.ToString('o')) -Force
            if ($lockOn) { try { [void](Save-PimSchedulerJobStamps -Jobs @($Job) -RanNames @($name) -NowUtc $jobEnd) } catch { Write-Warning "[scheduler] the stamps of '$name' were not saved: $($_.Exception.Message)" } }
        }
        # 3.1.97: a run that held its changes (the sign-in proof setting could not be read) did NOT do what was asked: the trigger
        # stays queued -- a person's choice may live in it alone. Not again in this process for 4 minutes (Test-PimTriggerKept).
        $keepTrig = $false
        if ($isTrig -and "$TriggerKey".Trim() -and -not $WhatIf -and (Get-Command Get-PimSignedRunHeld -ErrorAction SilentlyContinue)) { $keepTrig = ([int](Get-PimSignedRunHeld -RunId $runId) -gt 0) }
        if ($keepTrig) {
            if ($script:PimTriggersKept -isnot [hashtable]) { $script:PimTriggersKept = @{} }
            $script:PimTriggersKept["$TriggerKey"] = [datetime]::UtcNow
            Write-Host "[scheduler] ${name}: its trigger stays queued, the sign-in proof setting could not be read" -ForegroundColor DarkYellow
        } elseif ($isTrig -and "$TriggerKey".Trim() -and -not $WhatIf) {   # TRIAL-CLOSES-NOTHING-1: after a trial run it still waits
            # BUG-275: the removal is one compare-and-set, so a trigger queued while it is written survives.
            [void](Update-PimJobTriggerList -Mutate { param($cur) @($cur) | Where-Object { "$($_.type)|$($_.scope)|$($_.requestedUtc)" -ne $TriggerKey } })
        }
        return [pscustomobject]$out
    } finally {
        if ($lockOn) {
            # PIM 100.143: a run whose record is not in the store yet keeps its 'job:<name>' lock until it is (Save-PimUnsavedRunRecords
            # releases it; the tick's own release at its end is the last stop). While the owner holds a lock no other execution
            # closes the run's 'running' record as "finished without recording", and the same job does not start again.
            if (Test-PimRunRecordUnsaved -RunId $runId) { [void](Remove-PimAreaLocks -Owner $Owner -RunId $runId -Except @($al.job)) }
            else { [void](Remove-PimAreaLocks -Owner $Owner -RunId $runId) }
        }
    }
}

function Test-PimTriggerKept {
    # Did this process run this trigger less than 4 minutes ago and keep it (Invoke-PimTickJobRun)? Then the next tick takes it.
    param([string]$TriggerKey)
    if ($script:PimTriggersKept -isnot [hashtable] -or -not $script:PimTriggersKept.ContainsKey("$TriggerKey")) { return $false }
    return (([datetime]::UtcNow - $script:PimTriggersKept["$TriggerKey"]).TotalMinutes -lt 4)
}

function Invoke-PimSchedulerTriggerDrain {
    # The tick's "(b) TRIGGERS" block, made callable so the tick can also drain BETWEEN scheduled jobs. Runs every pending
    # trigger whose areas are free (running record -> dispatch -> run record, with the trigger/reason members) and removes
    # each one the moment it ran. §95.2o: a trigger whose area another run holds STAYS queued -- it runs as soon as that
    # area is free, in this execution or the next. Emits the result objects -- and nothing else, so a caller can collect
    # the output straight into its results list.
    param([datetime]$NowUtc = [datetime]::UtcNow, [switch]$WhatIf)
    $now = $NowUtc
    # 🔴 each trigger gets ITS OWN now: the caller's clock advanced by the wall time spent in this drain. One clock for
    # the whole drain let a trigger queued mid-tick judge an expiry against the tick's START (live E2E 2026-09-25: an
    # emergency override that had expired 25 s earlier was kept ACTIVE, approval stayed off until the next tick).
    $drainWall = [datetime]::UtcNow
    $out = New-Object System.Collections.Generic.List[object]
    $triggers = @(Get-PimPendingTriggers)
    # LOOKUP-SLOT-1: the on-demand directory lookups go FIRST, so a long trigger queued ahead of them (a Run now of a full
    # reconcile) never holds back a person waiting in the Manager. The rest keep their order.
    if (${function:Test-PimOwnSlotTrigger} -and $triggers.Count) {
        $__first = @($triggers | Where-Object { $_ -and (Test-PimOwnSlotTrigger -Job $_) })
        if ($__first.Count) { $triggers = @($__first) + @($triggers | Where-Object { -not ($_ -and (Test-PimOwnSlotTrigger -Job $_)) }) }
    }
    $tc = $script:PimTickCtx
    foreach ($tg in $triggers) {
        # BUG-235 (77.4): a Run-now trigger carries the job it was pressed on -- record the run under that name.
        $tname = if ($tg.PSObject.Properties['job'] -and "$($tg.job)".Trim()) { "$($tg.job)".Trim() } else { "trigger:$($tg.type):$($tg.scope)" }
        $tjob = [pscustomobject]@{ name = $tname; type = "$($tg.type)"; scope = "$($tg.scope)"; enabled = $true }
        $tjob | Add-Member -NotePropertyName requestedUtc -NotePropertyValue $tg.requestedUtc -Force   # how long it waits already (the key below is text only)
        # §100.12 (i): a selection-limited trigger (Drift "Apply now") hands its (scope,key) pairs to the handler.
        if ($tg.PSObject.Properties['changes'] -and @($tg.changes).Count) { $tjob | Add-Member -NotePropertyName changes -NotePropertyValue @(ConvertTo-PimTriggerChanges -Changes @($tg.changes)) -Force }
        # 🔴 §70.19: only what actually ran is removed (type + scope + requestedUtc), never the whole list -- a "Run now"
        # pressed while these run must survive.
        $key = "$($tg.type)|$($tg.scope)|$($tg.requestedUtc)"
        if (Test-PimTriggerKept -TriggerKey $key) { continue }
        $o = Invoke-PimTickJobRun -Job $tjob -Kind trigger -TriggerKey $key -Reason "$($tg.reason)" -TickNowUtc $now -WallStart $drainWall -WhatIf:$WhatIf `
                -Owner $(if ($tc) { $tc.owner } else { '' }) -UseLocks:([bool]($tc -and $tc.useLocks)) -LeaseTtlMinutes $(if ($tc) { $tc.ttl } else { 15 }) `
                -History $(if ($tc) { @($tc.history) } else { @() }) -TimeLimitSeconds $(if ($tc) { $tc.limit } else { 0 }) -ExecWallStart $(if ($tc) { $tc.wall } else { $drainWall })
        if ($o.outcome -eq 'ran') { $out.Add($o.result) }
        elseif ($o.outcome -ne 'elsewhere') {
            $__tm = ("[scheduler] {0}: {1}" -f $tname, $o.detail)
            if (Get-Command Write-PimLogOnce -ErrorAction SilentlyContinue) { Write-PimLogOnce -Key "sched.trigger-wait|$tname" -Message $__tm -ForegroundColor DarkYellow } else { Write-Host $__tm -ForegroundColor DarkYellow }
        }
    }
    return $out.ToArray()
}

function Invoke-PimSchedulerTick {
    # Run every due job once; advance each job's nextRunUtc; persist. Returns results.
    #
    # §95.2o (operator 2026-10-07): the tick no longer holds ONE lease for everything. Each job takes the locks of the
    # AREAS it writes (PIM-JobLanes.ps1) for exactly as long as it runs, so a 30-minute full reconcile no longer makes every
    # other tick skip, a Run now pressed meanwhile is queued and starts as soon as its area is free, and every run is
    # recorded when it ends. Overlapping executions (the 5-minute cron, a Run now kick) therefore work side by side on
    # different areas -- at most Get-PimLaneCap at once -- and two runs never write the same area.
    # BUG-36 still holds: the guard is taken HERE, per job, not around the loop -- a cron `-Once` tick is guarded too.
    # A tick-wide lease still held by a LIVE runner belongs to a run of the PREVIOUS version (during an update roll): it is
    # respected (this tick skips), and taken over only when the platform says its execution ended (BUG-268).
    # -NoLease is for offline tests that drive the tick directly (no lease, no locks).
    param([object[]]$Jobs, [datetime]$NowUtc = [datetime]::UtcNow, [switch]$WhatIf,
          [string]$Owner, [int]$LeaseTtlMinutes = 15, [switch]$NoLease)
    $now = $NowUtc.ToUniversalTime()
    # BUG-54: was "$($env:COMPUTERNAME)-$PID", which is '-1' in every Linux container.
    if (-not "$Owner".Trim()) { $Owner = Resolve-PimSchedulerOwner }
    $haveLease = $false; $useLocks = $false
    $tickRuns = $null   # HYBRID-SYNC-TRAFFIC-1: the run history as read ONCE for this tick ($null = not read yet)
    $script:PimExecStatusCache = @{}; $script:PimDeadLockOwners = @{}; $script:PimHeldAreas = @{}
    if (-not $NoLease) {
        # BUG-54: say WHICH of the two failures happened. A refused owner and a lost race are
        # different faults with different fixes, and reporting the second for the first is the
        # mistake BUG-41 already cost a session over.
        if (-not (Test-PimSchedulerOwnerUsable -Owner $Owner)) {
            Write-Host "[scheduler] owner '$Owner' identifies no instance -- skipping tick rather than holding a lease nobody can own" -ForegroundColor Red
            return @([pscustomobject]@{ name = 'lease'; type = 'lease'; ok = $false; ran = $false
                                        detail = "skipped: owner '$Owner' is not identifying -- an empty host half is shared by every instance" })
        }
        $legacy = $null; try { $legacy = (Get-PimSchedulerLeaseRaw).Lease } catch { $legacy = $null }
        if ($legacy -and "$($legacy.owner)".Trim() -and -not (Test-PimSchedulerLeaseFree -Lease $legacy -Owner $Owner -NowUtc $now)) {
            # BUG-268: the holder may be an execution the platform already ended -- take over instead of waiting out the TTL.
            $deadTake = $null
            try { $deadTake = Resolve-PimSchedulerDeadLease -Owner $Owner -NowUtc $now -TtlMinutes $LeaseTtlMinutes } catch { $deadTake = $null }
            if ($deadTake -and $deadTake.TookOver) {
                $haveLease = $true
                Write-Host ("[scheduler] took over the lease from '{0}': the platform reports its execution '{1}' as {2}" -f $deadTake.DeadOwner, $deadTake.Execution, $deadTake.Status) -ForegroundColor DarkYellow
                if (-not $WhatIf) {
                    [void](Close-PimStaleRunningRecords -NowUtc $now -Owner $deadTake.DeadOwner -PlatformStatus $deadTake.Status -Execution $deadTake.Execution)
                }
            } else {
                Write-Host "[scheduler] another runner holds the lease (owner '$($legacy.owner)'); skipping tick" -ForegroundColor DarkYellow
                if (-not (Test-PimSchedulerOwnerUsable -Owner "$($legacy.owner)")) {
                    # Named on sight so nobody re-debugs it: a lease owned by '-1' was written by a
                    # PRE-BUG-54 build. Nothing can release it (no runner answers to that name), so it
                    # clears when the TTL expires and normal ticks resume by themselves.
                    Write-Host "[scheduler]   ^ that owner is non-identifying -- a leftover from a pre-build. It expires at its TTL; no action needed." -ForegroundColor DarkYellow
                }
                return @([pscustomobject]@{ name = 'lease'; type = 'lease'; ok = $true; ran = $false
                                            detail = "skipped: lease held by '$($legacy.owner)'" })
            }
        }
        $useLocks = $true
        # A 'running' record whose owner holds no lock any more belongs to a run that ended without reporting back (a
        # restart, a crash, the time limit): close it now, saying why -- no 30-minute wait, no generic "interrupted".
        if (-not $WhatIf) {
            # PIM 100.166 (c3): an owner whose locks passed their TTL while its execution is still Running is ALIVE -- its
            # 'running' record stays open (a silent long step is not a dead run).
            # 🔴 R3-01: only when the locks were READ. A lock read that failed says nothing about who is alive -- closing on
            # its empty map interrupted live runs; the next tick that can read them closes what really ended.
            $liveOwners = @(); $locksRead = $false
            try { $lr0 = Get-PimSchedulerLocksRaw; if ("$($lr0.Backend)" -ne 'error') { $locksRead = $true; $lm = $lr0.Map; $liveOwners = @(Get-PimLiveLockOwners -Map $lm -NowUtc $now -AliveExecutions (Get-PimAliveExpiredExecutions -Map $lm -NowUtc $now)) } } catch { $liveOwners = @(); $locksRead = $false }
            if ($haveLease) { $liveOwners += $Owner }
            $script:PimRunHistoryRead = $null
            if ($locksRead) { [void](Close-PimStaleRunningRecords -NowUtc $now -ByLocks -LiveOwners $liveOwners -OlderThanMinutes ([Math]::Max(30, 2 * $LeaseTtlMinutes))) }
            else { Write-Warning "[scheduler] the job locks could not be read -- no 'running' record is closed this tick" }
            # PIM 100.166 (c): another execution's run that is alive but has not moved for an hour -> reported once, kept running
            # That step read the history anew, because it may write it. What it found is enough for the rest of the start: here it only says how
            # long a job usually takes (who still works is read from the locks). Not read there = each reads for itself, as before.
            if ($script:PimRunHistoryRead) {   # newest first, as Get-PimJobRunHistory gives them
                try { $tickRuns = @($script:PimRunHistoryRead.runs | Where-Object { $_ } | Sort-Object { Get-PimTimeSortKey $_.startedUtc } -Descending) } catch { $tickRuns = $null }
            }
            [void](Invoke-PimNoProgressCheck -Owner $Owner -NowUtc $now -Runs $tickRuns)
        }
    }
    # In-job heartbeat. Renewing only BETWEEN jobs was not enough: on internal (2026-09-13) one
    # engine job spent 23 minutes in GroupsPolicies, the lease lapsed, and the next cron tick
    # started writing alongside it. The engine calls Invoke-PimSchedulerLeaseHeartbeat while it
    # applies items; it renews this owner's area locks (and the legacy lease when this tick took
    # one over). A no-op outside a guarded tick.
    if ($useLocks -or $haveLease) {
        $global:PIM_LeaseHeartbeat = [pscustomobject]@{ owner = $Owner; ttl = $LeaseTtlMinutes; lastUtc = $now; lost = $false; locks = [bool]$useLocks; legacyLease = [bool]$haveLease }
        $script:PimTickOwner = $Owner
    }
    try {
    # Hydrate JobSchedule + EmailControls from pim.Settings ONCE so even a one-shot
    # (-Once) cold tick honours the GUI-persisted cadence + email controls, not the
    # in-process default. Fail-safe / no-op when no store is configured.
    [void](Import-PimSchedulerSettingsFromStore)
    # BUG-112: publish THIS worker's job scope so the Manager (a different process, here a
    # different machine) can show which jobs this deployment actually runs, instead of judging
    # every job by a last-run record that may be 24h old.
    Save-PimJobScopeToStore -Scope @(Get-PimJobScope)
    Save-PimHybridWorkerHeartbeat -Scope @(Get-PimJobScope) -PlanOnly:([bool]$WhatIf)
    # WORKER-OWN-LIST-1: the engine writes the emergency accounts for the server worker, where there is one
    if (-not $WhatIf -and -not (Get-PimSchedulerInstance) -and (Get-Command Save-PimWorkerEmergencyList -ErrorAction SilentlyContinue) -and (Get-Command Get-PimBreakGlassAccountStatus -ErrorAction SilentlyContinue)) {
        $wsCs = ''; try { $wsCs = "$(Get-PimSqlConnectionString)".Trim() } catch { }
        if ($wsCs) { [void](Save-PimWorkerEmergencyList -ConnectionString $wsCs) }
        # ... and keeps the shared record of the accounts equal to the worker's own
        if ($wsCs -and (Get-Command Sync-PimAdminKnownShared -ErrorAction SilentlyContinue)) { [void](Sync-PimAdminKnownShared -ConnectionString $wsCs) }
        # ... and writes beside each yes that the worker used it
        if ($wsCs -and (Get-Command Sync-PimGuardReleaseUses -ErrorAction SilentlyContinue)) { [void](Sync-PimGuardReleaseUses -ConnectionString $wsCs) }
        # ... and the groups of the new servers a SuperAdmin approved
        if ($wsCs -and (Get-Command Invoke-PimServerGroupsFromApproval -ErrorAction SilentlyContinue)) { [void](Invoke-PimServerGroupsFromApproval) }
    }
    # The tick's own clock, offset by real elapsed time, gives each job's ACTUAL start: the real
    # start in production, and deterministic when a test injects -NowUtc.
    $wallStart = [datetime]::UtcNow
    if (-not $Jobs) {
        # 🔴 This used to be `state.jobs` whenever state existed -- i.e. always after the first tick --
        # so no cadence change ever reached the runner. The EFFECTIVE schedule decides what runs and
        # how often; state supplies only last/next-run stamps. See Resolve-PimSchedulerJobs.
        $st = Get-PimSchedulerState
        $stJobs = @(); if ($st -and $st.PSObject.Properties['jobs'] -and $st.jobs) { $stJobs = @($st.jobs) }
        $Jobs = @(Resolve-PimSchedulerJobs -Schedule @(Get-PimJobSchedule) -StateJobs $stJobs -NowUtc $now)
        # PIM 100.158 (a): a registered cadence override (the uplink job's release window) pulls a next slot in. Never fails a tick.
        try { $Jobs = @(Set-PimJobCadenceOverride -Jobs $Jobs -Overrides (Get-PimJobCadenceOverrides -Jobs $Jobs -NowUtc $now)) }
        catch { Write-Warning "[scheduler] the cadence overrides were not applied: $($_.Exception.Message)" }
    }
    # UPLINK-SLOT-1 (c): a registered "due now" (the uplink on the first tick on a new version) makes that job due in THIS
    # tick, whatever its cadence. No resolver registered (the Manager, an offline test) = nothing changes. Never fails a tick.
    try {
        $dueNow = @(Get-PimJobDueNowNames -Jobs $Jobs -NowUtc $now)
        if ($dueNow.Count) {
            $Jobs = @(Set-PimJobDueNow -Jobs $Jobs -Names $dueNow -NowUtc $now)
            $__dn = ("[scheduler] due now (a new version, or a commit that applied changes): {0}" -f ($dueNow -join ', '))
            if (Get-Command Write-PimLogOnce -ErrorAction SilentlyContinue) { Write-PimLogOnce -Key 'sched.duenow' -Message $__dn -ForegroundColor Cyan } else { Write-Host $__dn -ForegroundColor Cyan }
        }
    } catch { Write-Warning "[scheduler] the due-now check was not applied: $($_.Exception.Message)" }
    # PLATFORM-EVENT-NOTICE-1 point 4: a job whose newest run Azure stopped is started again at once, ONCE (the retry run is
    # marked platformRetry; a second stop waits for the normal turn: Set-PimPlatformStopWait). A job that runs every 15 minutes or more
    # often simply runs again (point 6). Never fails a tick.
    if ($null -eq $tickRuns) { try { $tickRuns = @(Get-PimJobRunHistory) } catch { $tickRuns = @() } }
    try { $Jobs = @(Set-PimPlatformStopWait -Jobs $Jobs -NowUtc $now -History $tickRuns -Save:(-not $WhatIf)) } catch { Write-Warning "[scheduler] the wait after a second stop by Azure was not applied: $($_.Exception.Message)" }
    try { $Jobs = @(Set-PimPlatformRetryJobs -Jobs $Jobs -NowUtc $now -History $tickRuns -ReadAgain) } catch { Write-Warning "[scheduler] the platform retry was not applied: $($_.Exception.Message)" }
    # BUG-134: the RESOLVED list is what runs -- check THAT, not the shipped default (once/process).
    Write-PimJobScopeBindingReport -Schedule @($Jobs)
    $results = New-Object System.Collections.Generic.List[object]
    $ranNames = New-Object System.Collections.Generic.List[string]
    $script:PimTickReconciled = @{}   # §87: a new tick starts with no scope reconciled
    $st = Get-PimSchedulerState
    $lastWm =if ($st -and $st.PSObject.Properties['lastWatermark']) { "$($st.lastWatermark)" } else { '' }
    # §95.2o: what every job run of this tick needs -- the guard, the time limit, the durations to estimate from
    $tickHist = @(); if (-not $WhatIf) { $tickHist = @($tickRuns) }   # only to estimate how long a job takes
    $script:PimTickCtx = @{ owner = $Owner; useLocks = [bool]$useLocks; ttl = $LeaseTtlMinutes; limit = (Get-PimSchedulerTimeLimitSeconds); wall = $wallStart; history = $tickHist }

    # §80.2 🔴 A SECONDARY INSTANCE (the hybrid worker) RUNS ITS OWN JOBS AND NOTHING ELSE. The watermark, the SQL change
    # detector, the queue pickup and the trigger drains below all CONSUME shared signals: run here they would eat the main
    # tick's triggers (the drain clears a trigger after dispatching it, and on a scoped instance "dispatching" an engine
    # trigger is an out-of-scope no-op) and apply committed queue actions with an identity that was never granted them.
    $secondary = [bool](Get-PimSchedulerInstance)
    if ($secondary) { Write-Host "[scheduler] instance '$(Get-PimSchedulerInstance)': own jobs only -- triggers, queue and change detection stay with the main tick" -ForegroundColor DarkGray }

    # (a) WATERMARK: desired config changed out-of-band -> enqueue an immediate recompute.
    $wm = if ($secondary) { '' } else { Get-PimChangeWatermark }
    if (-not $secondary -and -not $WhatIf -and (Test-PimWatermarkChanged -LastSeen $lastWm -Current $wm)) {
        Add-PimJobTrigger -Type 'engine-delta' -Scope 'All' -Reason 'watermark' -NowUtc $now | Out-Null
        $lastWm = $wm
    }

    # (a-sql) ON-DEMAND RECALC ON SQL CHANGE: read the live SQL data signature and
    # enqueue an engine-delta when it changed since we last acted. Catches OUT-OF-BAND
    # SQL writes (another MSP node, a direct SQL edit, the cutover import) that never
    # bumped the in-process watermark above. No-op unless a SQL store is configured.
    $sqlCs = $null
    if (-not $secondary -and (Get-Command Invoke-PimSqlChangeDetector -ErrorAction SilentlyContinue)) {
        if ("$($global:PIM_SqlConnectionString)".Trim()) { $sqlCs = "$($global:PIM_SqlConnectionString)" }
        elseif ((Get-Command Get-PimSqlConnectionString -ErrorAction SilentlyContinue) -and ("$($global:PIM_SqlServer)".Trim() -or "$($global:PIM_SqlConnStringVault)".Trim())) {
            try { $sqlCs = Get-PimSqlConnectionString } catch { $sqlCs = $null }
        }
        if ($sqlCs -and -not $WhatIf) { try { [void](Invoke-PimSqlChangeDetector -ConnectionString $sqlCs -Scope 'All' -Reason 'sql-change') } catch { } }
    }

    # IN-TICK PICKUP (operator 2026-09-13: "why 20 min ... we need things as fast as possible"). Triggers and
    # committed queue actions used to be read ONLY at the start of the tick, so a commit made while (c) ran its
    # 5-10 minutes of scheduled jobs waited for the whole tick AND the next cron start. After each scheduled
    # job we now repeat the cheap part: the SQL change detector (two small aggregate queries), a committed
    # queue-action check, and the trigger drain. Every step is guarded -- a failure here never breaks the tick.
    $qaJob = @(@($Jobs) | Where-Object { $_ -and "$($_.type)" -eq 'queue-apply' -and $_.enabled -ne $false })
    $qaJob = if ($qaJob.Count -and -not $secondary) { $qaJob[0] } else { $null }
    $qaSeen = @{}   # queue entry ids already run between jobs this tick -- never re-run the same entry in a loop
    # 🔴 §70.22 (measured 2026-09-14 07:20Z): a queued TAP re-issue + session revoke committed at 07:20 waited for a
    # `trigger:engine-delta:All` that had started at 07:17 -- ONE job, many scopes, so "between jobs" never came.
    # Queue actions do not depend on engine state, so the engine now calls this between its SCOPES as well
    # ($global:PIM_BetweenScopesHook, Invoke-PimEngine). Queue actions ONLY -- never a nested engine run.
    # §95.2o: under the 'queue' area lock, so two executions never apply the same committed action.
    $queuePickup = {
        $n = 0
        if ($qaJob -and $sqlCs -and (Get-Command Get-PimSqlQueue -ErrorAction SilentlyContinue)) {
            $fresh = @()
            try {
                $fresh = @(@(Get-PimSqlQueue -ConnectionString $sqlCs -Status 'committed') | Where-Object {
                    $_ -and [int]"$(if ($_.PSObject.Properties['attempts']) { $_.attempts } else { 0 })" -eq 0 -and -not $qaSeen.ContainsKey("$($_.id)") })
                if ($fresh.Count -and (Get-Command Get-PimUnnamedNewOrders -ErrorAction SilentlyContinue)) { $fresh = @(Get-PimUnnamedNewOrders -Entries $fresh) }   # an order that waits for the emergency question is no new one, until somebody answered it
            } catch { $fresh = @() }
            if ($fresh.Count -ge 1) {
                try {
                    $qo = Invoke-PimTickJobRun -Job $qaJob -Kind queue -TickNowUtc $now -WallStart $wallStart -Owner $Owner -UseLocks:$useLocks -LeaseTtlMinutes $LeaseTtlMinutes
                    if ($qo.outcome -eq 'ran') {
                        foreach ($fe in $fresh) { $qaSeen["$($fe.id)"] = $true }
                        $results.Add($qo.result)
                        $n++
                    }
                } catch { Write-Warning "[scheduler] in-run queue-apply pickup failed: $($_.Exception.Message)" }
            }
        }
        $n
    }
    if (-not $WhatIf -and -not $secondary) {
        # NO GetNewClosure: a closure is bound to a new module and cannot see functions dot-sourced into a SCRIPT scope (the scheduler
        # entry point and every test do exactly that). The hook runs INSIDE this tick's call stack, so dynamic scoping resolves
        # $queuePickup / $qaJob / $sqlCs / $results; outside a tick it is cleared (finally below) and would fail harmlessly anyway.
        $global:PIM_BetweenScopesHook = {
            $k = 0; try { $k = [int](@(& $queuePickup) | Select-Object -Last 1) } catch { $k = 0 }
            if ($k -gt 0) { Write-Host "[scheduler] applied $k committed queue action(s) between engine scopes" -ForegroundColor Cyan }
        }
    }

    # (b) TRIGGERS: run on-demand requests NOW (event-driven); each is removed the moment it ran.
    if (-not $secondary) {
        foreach ($tr in @(Invoke-PimSchedulerTriggerDrain -NowUtc ($now.Add([datetime]::UtcNow - $wallStart)) -WhatIf:$WhatIf)) { if ($null -ne $tr) { $results.Add($tr) } }
    }

    $interJobPickup = {
        $picked = 0
        if ($secondary) { return 0 }
        if ($sqlCs -and (Get-Command Invoke-PimSqlChangeDetector -ErrorAction SilentlyContinue)) {
            try { [void](Invoke-PimSqlChangeDetector -ConnectionString $sqlCs -Scope 'All' -Reason 'sql-change') } catch { }
        }
        # committed queue actions (not yet attempted; retrying ones keep queue-apply's cadence + backoff) -- see $queuePickup
        try { $picked += [int](@(& $queuePickup) | Select-Object -Last 1) } catch { }
        try {
            # the drain BETWEEN jobs runs minutes after the tick started: hand it the advanced clock, like $jobStart below
            foreach ($tr in @(Invoke-PimSchedulerTriggerDrain -NowUtc ($now.Add([datetime]::UtcNow - $wallStart)))) { if ($null -ne $tr) { $results.Add($tr); $picked++ } }
        } catch { Write-Warning "[scheduler] in-tick trigger drain failed: $($_.Exception.Message)" }
        $picked
    }

    # (c) SCHEDULED: run due jobs on their cadence; advance next-run.
    # UPLINK-SLOT-1: the own-slot jobs (the uplink) go FIRST, so a long engine job of this execution never holds back the
    # report to Invardia (Get-PimTickJobOrder; $Jobs itself keeps its order).
    $tickOrder = @($Jobs); try { $tickOrder = @(Get-PimTickJobOrder -Jobs $Jobs) } catch { $tickOrder = @($Jobs) }
    foreach ($j in $tickOrder) {
        # §80.2: a secondary instance does not even RECORD the jobs outside its scope -- they belong to the main tick (or to
        # the continuous hybrid-ad-sync loop), and a "skipped" row from here would sit in THEIR run history.
        if ($secondary -and -not (Test-PimJobInScope -Type "$($j.type)")) { continue }
        # ...and the MAIN tick does not record a hybrid job the live hybrid worker owns: its "delegated" row would land in
        # the same run history as the worker's real result and the Jobs view would flip between the two.
        if (-not $secondary -and (Get-PimHybridWorkerDelegation -Type "$($j.type)" -NowUtc $now)) { continue }
        # SUPPORT-ENDS-FIRST-1: this job is switched off on the Jobs page. Nothing is reported then, but ended support access still goes.
        if ("$($j.type)" -eq 'uplink' -and -not $secondary -and $j.PSObject.Properties['enabled'] -and -not $j.enabled) {
            $goesOn = $j.PSObject.Copy(); $goesOn.enabled = $true
            if ((Test-PimJobDue -Job $goesOn -NowUtc $now) -and ($goesOn = Get-PimJobThatAlwaysGoesOn -Job $goesOn)) { $j = $goesOn }
        }
        if (Test-PimJobDue -Job $j -NowUtc $now) {
            # The slot this run fills: the stored next-run, or this tick when it was never scheduled.
            $slot = $null
            if ($j.PSObject.Properties['nextRunUtc'] -and "$($j.nextRunUtc)".Trim()) { $slot = Get-PimUtcStamp $j.nextRunUtc }
            if ($null -eq $slot) { $slot = $now }
            $o = Invoke-PimTickJobRun -Job $j -Kind scheduled -Slot $slot -TickNowUtc $now -WallStart $wallStart -WhatIf:$WhatIf `
                    -Owner $Owner -UseLocks:$useLocks -LeaseTtlMinutes $LeaseTtlMinutes -History $tickHist `
                    -TimeLimitSeconds $script:PimTickCtx.limit -ExecWallStart $wallStart
            if ($o.outcome -eq 'ran') {
                $results.Add($o.result); $ranNames.Add("$($j.name)")
            } elseif ($o.outcome -ne 'elsewhere') {
                # waiting for an area / a free slot / the next execution: the job stays due, nothing is recorded as a run
                $results.Add([pscustomobject]@{ name = "$($j.name)"; type = "$($j.type)"; ok = $true; ran = $false; waiting = $true; outcome = "$($o.outcome)"; detail = "$($o.detail)" })
                # §100.46: "waiting for <job> (area job:<job>)" repeats every 5-minute run while a long job holds the area
                $__wm = ("[scheduler] {0}: {1}" -f $j.name, $o.detail)
                if (Get-Command Write-PimLogOnce -ErrorAction SilentlyContinue) { Write-PimLogOnce -Key "sched.waiting|$($j.name)" -Message $__wm -ForegroundColor DarkYellow } else { Write-Host $__wm -ForegroundColor DarkYellow }
                continue
            } else { continue }
            # Renew mid-tick: a scheduled run can outlive the TTL (a full reconcile is not quick), and a lapsed lock
            # would let a second runner start while this one is still writing. Half-TTL-gated, not a per-job write.
            if ($haveLease -and (Test-PimSchedulerLeaseRenewDue -Lease (Get-PimSchedulerLeaseRaw).Lease -NowUtc ([datetime]::UtcNow) -TtlMinutes $LeaseTtlMinutes)) {
                [void](Update-PimSchedulerLease -Owner $Owner -NowUtc ([datetime]::UtcNow) -TtlMinutes $LeaseTtlMinutes)
            }
            if (-not $WhatIf) {
                $pickedN = 0
                try { $pickedN = [int](@(. $interJobPickup) | Select-Object -Last 1) } catch { $pickedN = 0 }
                if ($pickedN -gt 0) {
                    Write-Host "[scheduler] picked up $pickedN trigger(s)/queue action(s) between jobs" -ForegroundColor Cyan
                    try {
                        if ($haveLease -and (Test-PimSchedulerLeaseRenewDue -Lease (Get-PimSchedulerLeaseRaw).Lease -NowUtc ([datetime]::UtcNow) -TtlMinutes $LeaseTtlMinutes)) {
                            [void](Update-PimSchedulerLease -Owner $Owner -NowUtc ([datetime]::UtcNow) -TtlMinutes $LeaseTtlMinutes)
                        }
                    } catch { }
                }
            }
        }
    }
    # (c1) an alert that waited for a save to be carried out is mailed when its time is over and its job is still failing
    # (PIM-JobAlert.ps1). A daily job has no next run that could do it. It never breaks the tick.
    if (-not $secondary -and -not $WhatIf -and (Get-Command Send-PimHeldJobAlerts -ErrorAction SilentlyContinue)) { [void](Send-PimHeldJobAlerts) }
    # (c2) R1-04: staged changes the stored rows already carry out leave the shared list here, before anything counts or mails
    # them. Reading the list in the Manager used to do this; a read writes nothing now. It never breaks the tick.
    if (-not $secondary -and (Get-Command Invoke-PimSharedPendingTickCleanup -ErrorAction SilentlyContinue)) {
        $spc = Invoke-PimSharedPendingTickCleanup -WhatIf:$WhatIf
        if (-not $spc.ok) { Write-Warning "[scheduler] pending-cleanup: $($spc.detail)" }
        elseif ([int]$spc.cleared -gt 0) { Write-Host "[scheduler] pending-cleanup: $($spc.detail)" -ForegroundColor DarkGray }
    }
    # (d) §100.57 PENDING-ACTIONS REMINDER: every tick of the MAIN instance (no job of its own) asks whether something has
    # waited on a SuperAdmin long enough -- open Get Started steps, held change sets, approval / access requests, guard holds
    # and releases -- and mails ONE reminder per cycle (PIM-PendingReminders.ps1: cadence from the PendingReminders setting,
    # the cycle claimed by compare-and-set so two runs never both send, stops by itself). It never breaks the tick; a run
    # that sent, was muted or failed is listed in the results, a quiet "not due" only in the log (once per change).
    if (-not $secondary -and (Get-Command Invoke-PimPendingReminder -ErrorAction SilentlyContinue)) {
        $prr = $null
        try { $prr = Invoke-PimPendingReminder -NowUtc $now -WhatIf:$WhatIf } catch { $prr = [pscustomobject]@{ sent = 0; held = 0; failed = 1; detail = "failed: $($_.Exception.Message)" } }
        if ($prr) {
            if ([int]$prr.sent -gt 0 -or [int]$prr.held -gt 0 -or [int]$prr.failed -gt 0) {
                $results.Add([pscustomobject]@{ name = 'pending-reminder'; type = 'pending-reminder'; ok = ([int]$prr.failed -eq 0); ran = ([int]$prr.sent -gt 0); detail = "$($prr.detail)" })
            } else {
                $__pm = "[scheduler] pending-reminder: $($prr.detail)"
                if (Get-Command Write-PimLogOnce -ErrorAction SilentlyContinue) { Write-PimLogOnce -Key 'sched.pending-reminder' -Message $__pm -ForegroundColor DarkGray } else { Write-Verbose $__pm }
            }
        }
    }
    # (d2) a change that Invardia support asks for and that waits for approval: mailed to the SuperAdmins at the next tick, all
    # new ones in one mail (PIM-PendingReminders.ps1). It never breaks the tick.
    if (-not $secondary -and (Get-Command Invoke-PimSupportProposalMail -ErrorAction SilentlyContinue)) {
        $spm = $null
        try { $spm = Invoke-PimSupportProposalMail -NowUtc $now -WhatIf:$WhatIf } catch { $spm = [pscustomobject]@{ sent = 0; held = 0; failed = 1; detail = "failed: $($_.Exception.Message)" } }
        if ($spm -and ([int]$spm.sent -gt 0 -or [int]$spm.held -gt 0 -or [int]$spm.failed -gt 0)) {
            $results.Add([pscustomobject]@{ name = 'support-request-mail'; type = 'support-request-mail'; ok = ([int]$spm.failed -eq 0); ran = ([int]$spm.sent -gt 0); detail = "$($spm.detail)" })
        }
    }
    # (e) framework 8.15 ENROLL-SIGNAL (PIM 100.74): on a MANAGING tenant every tick of the MAIN instance asks Invardia
    # whether a managed tenant enrolled with its keys changed, and allows a new pull subnet within minutes. Silent when
    # unchanged (no write, no line); one warning line on an error; never breaks the tick. The daily job stays the reconcile.
    if (-not $secondary -and -not $WhatIf) {
        $esr = Invoke-PimEnrollSignalTickStep -Jobs @($Jobs) -NowUtc $now
        if ($esr) { $results.Add($esr) }
    }
    # §95.2o: the stamps are MERGED, never a whole-state overwrite -- another execution's newer stamps are kept.
    # TRIAL-CLOSES-NOTHING-1: a trial run did none of the jobs, so they stay due. Only an on-premises worker that stands on plan only keeps
    # the times of its own jobs: nobody else runs them there, and without the times it would plan all of them every five minutes.
    if (-not $WhatIf -or $secondary) { [void](Save-PimSchedulerJobStamps -Jobs @($Jobs) -RanNames @($ranNames.ToArray()) -LastWatermark $lastWm -NowUtc $now) }
    return $results.ToArray()
    }
    finally {
        # Release even when a job threw. A crash that leaves a lock held would block every
        # later run until the TTL expires -- for a cron deployment that is silent downtime.
        $global:PIM_LeaseHeartbeat = $null
        # WORKER-OWN-LIST-1: this process ends after the tick, so what the jobs were refused goes to Health now
        if ($global:PIM_WorkerStoreToSay) { try { Save-PimHybridWorkerHeartbeat -Scope @(Get-PimJobScope) -PlanOnly:([bool]$WhatIf) } catch { } }
        $global:PIM_BetweenScopesHook = $null
        $global:PIM_ScopeGateHook = $null; $script:PimScopeGateCtx = $null
        $script:PimTickOwner = $null
        $script:PimTickCtx = $null
        # PIM 100.143: the last stop for a finished run's record this execution could not write -- BEFORE the locks go, so
        # no other execution closes its 'running' record meanwhile. Still not written: said loudly; the next tick closes the
        # record as RUN-NO-RESULT (interrupted -- once is not a failure).
        if (-not $WhatIf) {
            $leftN = 0
            try { $leftN = [int](Save-PimUnsavedRunRecords -Owner $Owner -Attempts 24) } catch { $leftN = -1 }
            if ($leftN -ne 0) { Write-Warning ("[scheduler] {0} finished run record(s) could NOT be saved before this execution ends: {1} -- the next run closes them as RUN-NO-RESULT" -f $(if ($leftN -lt 0) { 'the' } else { $leftN }), (@(@($script:PimUnsavedRunRecords.Values) | Where-Object { $_ } | ForEach-Object { "$($_.name) ($($_.runId))" }) -join ', ')) }
            # kept: a looping scheduler (Start-PimScheduler) writes them on its next tick and replaces the closed record
        }
        if ($useLocks) { try { [void](Remove-PimAreaLocks -Owner $Owner) } catch { Write-Warning "[scheduler] this tick's area locks were NOT released ($($_.Exception.Message)) -- they expire at their TTL" } }
        if ($haveLease) { [void](Remove-PimSchedulerLease -Owner $Owner) }
    }
}

function Invoke-PimSchedulerLeaseHeartbeat {
    <#
      Renew the tick's guard from INSIDE a long job. Time-gated in memory (a third of the TTL
      since the last renewal), so calling it once per applied item costs nothing between
      renewals. Returns $false only when the guard is known LOST (someone else holds it), so a
      caller can stop writing; $true otherwise, including when no guarded tick is running.
      §95.2o: a lanes tick renews this owner's AREA LOCKS (and the legacy lease if it took one over).
      PIM 100.166 (c): every call is a PROGRESS mark (an item applied, a page read, a scope started) -- kept in memory and
      written on the locks at the next renewal -- EXCEPT -Waiting (the scope gate waiting for another run's area): that
      keeps the locks alive but is not progress, so a run that only waits is reported after the no-progress threshold.
    #>
    [CmdletBinding()]
    param([datetime]$NowUtc = [datetime]::UtcNow, [switch]$Waiting)
    $hb = $global:PIM_LeaseHeartbeat
    if ($null -eq $hb) { return $true }
    if ($hb.lost) { return $false }
    $now = $NowUtc.ToUniversalTime()
    if (-not $Waiting) { $hb | Add-Member -NotePropertyName progressUtc -NotePropertyValue $now -Force }
    $gap = [math]::Max(1, [int]$hb.ttl / 3)
    if (($now - [datetime]$hb.lastUtc).TotalMinutes -lt $gap) { return $true }
    if ($hb.PSObject.Properties['locks'] -and $hb.locks) {
        $pg = $null; if ($hb.PSObject.Properties['progressUtc']) { $pg = $hb.progressUtc }
        $u = $null; try { $u = Update-PimAreaLocks -Owner $hb.owner -NowUtc $now -TtlMinutes $hb.ttl -ProgressUtc $pg } catch { $u = $null }
        if ($u -and @($u.lost).Count) {
            $hb.lost = $true
            Write-Warning ("[scheduler] area lock LOST mid-job ({0}) -- this run stops applying further items." -f (@($u.lost) -join ', '))
            return $false
        }
        if ($hb.PSObject.Properties['legacyLease'] -and $hb.legacyLease) { try { [void](Update-PimSchedulerLease -Owner $hb.owner -NowUtc $now -TtlMinutes $hb.ttl) } catch { Write-Warning "[scheduler] the taken-over lease was not renewed: $($_.Exception.Message)" } }
        if ($u -and $u.ok) { $hb.lastUtc = $now }
        return $true
    }
    $ok = $false
    try { $ok = [bool](Update-PimSchedulerLease -Owner $hb.owner -NowUtc $now -TtlMinutes $hb.ttl) } catch { $ok = $false }
    if ($ok) { $hb.lastUtc = $now; return $true }
    # Could not renew. Only call it lost when the store shows another owner; a transient store
    # error must not stop a run that still holds a valid lease.
    $seen = $null; try { $seen = (Get-PimSchedulerLeaseRaw).Lease } catch { }
    if ($seen -and "$($seen.owner)" -ne "$($hb.owner)") {
        $hb.lost = $true
        Write-Warning ("[scheduler] lease LOST mid-job to '{0}' -- this run stops applying further items." -f $seen.owner)
        return $false
    }
    return $true
}

function Start-PimScheduler {
    # The container's job loop. Ticks every IntervalSeconds. MaxTicks>0 bounds it
    # (tests/one-shot); 0 = forever. Honors a single-runner lease.
    param([int]$IntervalSeconds = 300, [int]$MaxTicks = 0, [string]$Owner = '',
          [int]$LeaseTtlMinutes = 15, [switch]$WhatIf)
    # BUG-54: the default used to be a bare GUID. Unique, so never WRONG -- but it named
    # nothing, so a lease held by a long-running loop could not be attributed to a replica.
    # Resolve-PimSchedulerOwner yields <replica-or-host>-<pid> and only falls back to a guid
    # when the runtime genuinely identifies nothing.
    $Owner = Resolve-PimSchedulerOwner -Owner $Owner
    if ($script:PimJobHandlers.Count -eq 0) { Initialize-PimDefaultJobHandlers }
    # Hydrate the persisted JobSchedule + EmailControls from pim.Settings at BOOT so a
    # freshly-started scheduler honours the GUI-saved cadence + a GUI-set email kill
    # switch from the first tick (the GUI-state == actual-behavior fix). Fail-safe.
    [void](Import-PimSchedulerSettingsFromStore)
    # BUG-134: prove every engine job binds to a provider BEFORE the first tick, against the
    # hydrated (stored) schedule -- so an environment carrying broken scope names says so at
    # startup instead of reporting green ticks for jobs that cannot do anything.
    Write-PimJobScopeBindingReport -Schedule @(Get-PimJobSchedule)
    Write-Host "[scheduler] starting (interval ${IntervalSeconds}s, owner $Owner)" -ForegroundColor Cyan
    $tick = 0
    while ($true) {
        $now = [datetime]::UtcNow
        # BUG-36: the lease is acquired INSIDE the tick now, so this loop no longer does its own
        # check. The old check here read $st.lease from SchedulerState -- a field nothing ever
        # wrote -- so it found no lease and permitted every tick, unconditionally. Deleting it
        # rather than leaving it alongside the real one matters: two half-guards read as
        # defence-in-depth while neither actually arbitrates.
        $res = @(Invoke-PimSchedulerTick -NowUtc $now -WhatIf:$WhatIf -Owner $Owner -LeaseTtlMinutes $LeaseTtlMinutes)
        foreach ($r in $res) {
            if (Get-Command Write-PimTickResultLine -ErrorAction SilentlyContinue) { Write-PimTickResultLine -Result $r -Format '[scheduler] {0,-16} {1}' -ForegroundColor DarkGray }
            else { Write-Host ("[scheduler] {0,-16} {1}" -f $r.name, $r.detail) -ForegroundColor DarkGray }
        }
        if (Get-Command Save-PimLogOnceState -ErrorAction SilentlyContinue) { [void](Save-PimLogOnceState) }
        $tick++
        if ($MaxTicks -gt 0 -and $tick -ge $MaxTicks) { break }
        Start-Sleep -Seconds $IntervalSeconds
    }
}

# §95.2o: the job lanes (per-area locks, the scope gate, the time limit, why a run was interrupted, the CAS state writes).
. (Join-Path $PSScriptRoot 'PIM-JobLanes.ps1')
# 70.17: skip a timer engine-delta whose scopes are unchanged since its last clean run (Invoke-PimTickJobRun).
if (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'PIM-DeltaSkip.ps1')) { . (Join-Path $PSScriptRoot 'PIM-DeltaSkip.ps1') }
