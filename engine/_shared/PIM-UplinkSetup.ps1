<#
.SYNOPSIS
  PIM 100.10 -- PIM's half of framework 8.7 UPLINK-SETUP: the uplink report Kind=setup
  (Get Started steps, findings, identity permissions and the CONTROL LIST of critical parameters), plus the ring every
  heartbeat / run report carries (8.4 field 'Ring').

.DESCRIPTION
  ONE SOURCE. The control list below ($script:PimSetupControlsMinimum, + $script:PimSetupControlsExtended) is THE list:
    * the uplink job (PIM-Uplink.ps1, job 'uplink') reports EVERY control on EVERY setup report (unknown = could not
      check, never omitted);
    * Home's health notices (Open-PimManager.ps1 Get-PimManagerHealthNotices) show a missing / wrong critical control from
      the SAME evaluation (Get-PimSetupControlStates), so the GUI and the uplink cannot disagree;
    * the hand-over to Invardia (tools/setup/Build-PimSetupCatalog.ps1 -> setup-catalog.json) is built from it.
  INVARDIA'S CLOSED LISTS (data/setup/pim-manager.json, 2026-10-09): seeded with the framework MINIMUM control set only --
  the ids below exactly, 'value' only on the three enum controls. An unknown id rejects the WHOLE report, so until Invardia
  imports PIM's setup-catalog.json the report carries ONLY the minimum controls (+ permission counts / missing permission
  ids, which are shape-checked, not listed). PIM_UPLINK_SETUP_EXTENDED=1 (off by default) adds PIM's own ids: the Get Started
  steps, the findings and the extra controls (tenant-root Reader, break-glass protected, Activator apps, managing link).
  Identified mode only (an install key); anonymous Community sends nothing of this. Never: secret values, user names /
  UPNs, group names, tenant ids, error text -- ids, enums, counts and times only.
  PURE functions first (every one testable offline), then the one fact reader (Get-PimSetupFacts, through -GetSetting).
  Windows PowerShell 5.1 + pwsh 7. ASCII only.
#>
#Requires -Version 5.1
Set-StrictMode -Off
if (-not (Get-Command Get-PimUplinkSwitchText -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-GovernedSettings.ps1') }   # DATA-PIM-011: the report switches live in pim.Setting

# ---------------------------------------------------------------------------------------------------------------------
# THE CONTROL LIST (framework 8.7 minimum -- ids EXACTLY as Invardia seeded them, 2026-10-09). One constant.
# ---------------------------------------------------------------------------------------------------------------------
$script:PimSetupControlsMinimum = @(
    [ordered]@{ id = 'updater-deployed'; title = 'Updater deployed'
        why = 'Without the updater job (ca-pim-update) PIM Manager never receives the fixes and security updates approved for its ring.'
        fix = 'Deploy the updater with Deploy-PimUpdateJob.ps1 (or re-run the guided install), then open Home again.' }
    [ordered]@{ id = 'updater-schedule'; title = 'Updater schedule enabled'; enum = @('enabled', 'disabled')
        why = 'A deployed updater that does not run on its nightly schedule never pulls what its ring approved, so the install falls behind.'
        fix = 'Check the updater job schedule in the resource group (it runs nightly); Jobs > Updates shows when it last ran.' }
    [ordered]@{ id = 'update-ring'; title = 'Update ring set'; enum = @('1', '2', '3')
        why = 'The ring decides which approved version this environment receives; without it the updater cannot choose a version.'
        fix = 'Set the ring with Deploy-PimUpdateJob.ps1 -Ring <1|2|3>; the deployment records it in the environment.' }
    # SUPPORT-LINK-1 point 1: the title a customer reads says "Invardia ..."; the id 'uplink-key' is Invardia's and stays.
    [ordered]@{ id = 'uplink-key'; title = 'Invardia install key present'
        why = 'The Invardia install key identifies this environment on the Invardia support link and lets it take Pro updates.'
        fix = 'Keep "Pro updates from Invardia" on (it claims the key with the licence), or register the key from the customer portal under Settings > Licence.' }
    [ordered]@{ id = 'licence-valid'; title = 'Licence valid'
        why = 'Pro features and Pro updates need a valid licence for this tenant.'
        fix = 'Load the current licence file in Settings > Licence (or let PIM request it automatically).' }
    [ordered]@{ id = 'mail-sender'; title = 'Mail sender works'
        why = 'TAP codes, approvals and alerts go out by mail; if the sender does not work nobody hears about problems.'
        fix = 'Set up the mail sender in Get Started > Mail sender and send a test mail.' }
    [ordered]@{ id = 'alert-recipients'; title = 'Alert recipients set'
        why = 'Guard holds and failing jobs are alerted by mail; without a recipient nobody receives them.'
        fix = 'Add at least one alert recipient in Settings > Alerting.' }
    [ordered]@{ id = 'identity-permissions'; title = 'Identity permissions complete'
        why = 'The engine identity needs every required Microsoft Graph permission; a missing one makes changes fail or be skipped.'
        fix = 'Open Home > Permissions (Verify permissions) and grant what it lists for the engine identity.' }
    [ordered]@{ id = 'last-run-24h'; title = 'Last successful run < 24 h'
        why = 'No successful engine run for a day means committed changes are not applied and the data shown is out of date.'
        fix = 'Open Jobs, fix the failing engine job and run it again (Run now).' }
    [ordered]@{ id = 'backup-configured'; title = 'Backup configured'
        why = 'The daily configuration backup is the restore point when a configuration is lost or broken.'
        fix = 'Keep the config-backup job on (Jobs) and check its last run in Operations > Backups & restore.' }
    [ordered]@{ id = 'update-pinned'; title = 'Update pinned on purpose'; enum = @('no', 'yes'); critical = $false
        why = 'An environment held on its version on purpose (PIM_UPDATE_HOLD=1) is shown as pinned, never as behind its ring.'
        fix = 'Remove PIM_UPDATE_HOLD from the updater job when the hold is over.' }
)
# PIM's own extras (framework 8.7 "PIM adds ..."). Sent only with PIM_UPLINK_SETUP_EXTENDED=1, after Invardia imported them.
$script:PimSetupControlsExtended = @(
    [ordered]@{ id = 'tenant-root-reader'; title = 'Reader at the tenant root'
        why = 'Discovery cannot see Azure management groups and subscriptions without Reader at the tenant root management group.'
        fix = 'Grant the engine identity Reader at the tenant root (Get Started > Engine permissions shows the exact command).' }
    [ordered]@{ id = 'breakglass-protected'; title = 'Break-glass accounts protected'
        why = 'The emergency accounts PIM must never touch have to be defined before the engine changes access.'
        fix = 'Define the break-glass accounts in Get Started > Break-glass accounts.' }
    [ordered]@{ id = 'activator-apps'; title = 'Activator apps set up'; critical = $false
        why = 'Admins activate their access with the PIM Activator browser extension, which needs its Entra apps and settings.'
        fix = 'Do the steps in Get Started > Client onboarding (only when the Activator is used).' }
    [ordered]@{ id = 'managing-link'; title = 'Managing tenant link'
        why = 'A managed tenant takes its baseline from its managing tenant; with the link off nothing is pulled.'
        fix = 'Switch MSP downlink on in Settings > Features & edition (managed tenants only).' }
    #   run-limits  framework JOB-RUN-LIMIT ("a timer job is declared in the product's exception list in code (kind + scope +
    #               reason) and counted ok by its run-limits setup control"); texts approved by Invardia 2026-12-12. MOVED here from
    #               the local set in the 3.1.92 fix round: Invardia's catalogue carries it (invardia.com 1.0.1818, live), so the
    #               uplink setup report and the heartbeat send it. States ok | wrong | unknown (unknown never ok).
    [ordered]@{ id = 'run-limits'; title = 'Job run limits are as designed'
        why = 'A job with a shorter time limit than designed can be stopped in the middle of its work. Every PIM job is set to Azure''s 7-day maximum, except a few that are designed with a shorter limit.'
        fix = 'Run the PIM update. It sets every job back to its designed limit.' }
)
# LOCAL controls (3.1.92): evaluated with the others, shown on Home and handed over in setup-catalog.json, but NOT sent on
# the uplink setup report or the heartbeat until Invardia's closed list (data/setup/pim-manager.json) carries the id -- an
# unknown control id refuses the WHOLE setup report (Invardia packages/core/src/setup.ts). Move the entry to
# $script:PimSetupControlsExtended once Invardia has imported it. Empty since run-limits moved (Invardia 1.0.1818).
$script:PimSetupControlsLocal = @()

# The Get Started steps (pim-manager.html GET_STARTED_STEPS decides them; this is their stable id list for Invardia).
# Test-PimUplinkSetup pins that every step id on the page is here. Ids not listed are never sent.
$script:PimSetupSteps = @(
    [ordered]@{ id = 'naming'; title = 'Naming convention'; required = $true; why = 'PIM names the groups and admin accounts it creates by it; templates and wizards depend on it.' }
    [ordered]@{ id = 'envname'; title = 'Environment name'; required = $true; why = 'Tells several open PIM Managers apart (header and browser tab).' }
    [ordered]@{ id = 'licence'; title = 'Licence'; required = $true; why = 'Pro features and the updates from Invardia depend on it.' }
    [ordered]@{ id = 'permissions'; title = 'Engine permissions'; required = $true; why = 'The engine needs its Microsoft Graph and Azure rights for the workloads in use.' }
    # GS-AZURE-WORKLOADS (owner 2026-11-10): two optional onboarding steps after the engine's rights.
    [ordered]@{ id = 'azure'; title = 'Azure resources'; required = $false; why = 'The Azure scopes PIM manages and the engine identity''s User Access Administrator on each of them.' }
    [ordered]@{ id = 'workloads'; title = 'Workloads'; required = $false; why = 'Defender XDR, Intune and Power BI: what each needs before PIM can delegate it, or Not used.' }
    # PRIVATE-NO-TLS-HOSTLIST-SURFACES (3.1.88): shown on a PRIVATE install only (hidden elsewhere)
    [ordered]@{ id = 'notls'; title = 'No TLS inspection on the firewall (private network)'; required = $false; why = 'A firewall that decrypts outbound TLS breaks the image build and the updates; the hosts must pass without inspection.' }
    [ordered]@{ id = 'mail'; title = 'Mail sender'; required = $true; why = 'TAP codes, approvals and alerts are sent by mail.' }
    [ordered]@{ id = 'departments'; title = 'Departments & owners'; required = $true; why = 'Departments sponsor access; their owners approve and receive the mail.' }
    [ordered]@{ id = 'roles'; title = 'Roles & templates'; required = $true; why = 'The roles people activate.' }
    [ordered]@{ id = 'admins'; title = 'Admin accounts'; required = $false; why = 'The separate admin accounts PIM manages.' }
    [ordered]@{ id = 'policies'; title = 'Policies'; required = $true; why = 'Every policy setting (activation length, multifactor authentication, approval, expiry, mails) has a choice: Microsoft default, PIM Manager recommendation or Keep current. PIM Manager changes no policy on its own.' }
    [ordered]@{ id = 'alerts'; title = 'Alert recipients'; required = $true; why = 'Who receives the alerts when a guard holds something or a job fails.' }
    [ordered]@{ id = 'breakglass'; title = 'Break-glass accounts'; required = $true; why = 'The emergency accounts PIM must never touch.' }
    [ordered]@{ id = 'firstrun'; title = 'First run'; required = $true; why = 'The engine applies the configuration for the first time.' }
    [ordered]@{ id = 'activator'; title = 'Client onboarding'; required = $false; why = 'The browser extension admins activate with.' }
)

# The findings PIM reports (stable ids). area / severity are Invardia's closed lists (framework 8.7).
$script:PimSetupFindings = @(
    [ordered]@{ id = 'job-failing'; title = 'A scheduled job is failing'; severity = 'error'; area = 'config'; productDefect = $true
        why = 'A job whose latest run failed does not do its work (engine changes, discovery, reports ...).'
        fix = 'Open Jobs, read the failing run''s detail and fix the cause; Run now proves it.' }
    [ordered]@{ id = 'update-failing'; title = 'The last update run failed'; severity = 'error'; area = 'update'; productDefect = $true
        why = 'The environment keeps running its current version but does not receive what its ring approved.'
        fix = 'Open Jobs > Updates for the failing step; the run is retried nightly.' }
    [ordered]@{ id = 'engine-permission-denied'; title = 'The engine was refused a permission'; severity = 'error'; area = 'permissions'
        why = 'Microsoft Graph or Azure refused the engine identity; those changes are not deployed.'
        fix = 'Grant the missing permission to the engine identity (Home > Permissions); a new grant can take ~30 minutes to apply.' }
    [ordered]@{ id = 'azure-not-visible'; title = 'Discovery cannot see Azure'; severity = 'warning'; area = 'permissions'
        why = 'The engine was refused the management-group / subscription list, so Azure is not discovered.'
        fix = 'Grant the engine identity Reader at the tenant root management group.' }
)

$script:PimSetupStateSetting = 'UplinkSetupState'
$script:PimSetupPermissionSnapshotSetting = 'PermissionSnapshot'

# ---------------------------------------------------------------------------------------------------------------------
# PURE helpers
# ---------------------------------------------------------------------------------------------------------------------
function Test-PimUplinkSetupExtended {
    <# PURE. PIM_UPLINK_SETUP_EXTENDED: ON BY DEFAULT (HEALTH-TELEMETRY-ON-1, owner 2026-12-08 "health telemetry must be on"; Invardia imported the catalogue, 1.0.1674): PIM's own ids (steps, findings, extras) go on every setup report; only 0 / false / off / no turns them off. #>
    param([AllowNull()][string]$Value = (Get-PimUplinkSwitchText -Name 'SETUP_EXTENDED'))
    return -not [bool]("$Value".Trim() -match '^(?i)(0|false|off|no)$')
}

function Get-PimSetupControlCatalog {
    <# PURE. The declared controls: the framework minimum, plus PIM's extras with -Extended, plus the LOCAL controls with -Local
       (Home + the setup-catalog hand-over only; never the uplink report / heartbeat -- they call it without -Local). #>
    param([switch]$Extended, [switch]$Local)
    $l = @($script:PimSetupControlsMinimum)
    if ($Extended) { $l += @($script:PimSetupControlsExtended) }
    if ($Local) { $l += @($script:PimSetupControlsLocal) }
    return $l
}

function Get-PimSetupField {
    # PURE. A property of a PSCustomObject or a dictionary, $null when absent.
    param([AllowNull()][object]$Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] }; return $null }
    $p = $Object.PSObject.Properties[$Name]; if ($p) { return $p.Value }
    return $null
}

function ConvertTo-PimSetupUtc {
    # PURE. A time (text / [datetime] / [datetimeoffset]) -> UTC [datetime], or $null.
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime }
    $s = "$Value".Trim(); if (-not $s) { return $null }
    try { return ([datetime]::Parse($s, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal)) } catch { return $null }
}

function Resolve-PimUplinkRing {
    <#
      PURE. The update ring every heartbeat / run / setup report carries (framework 8.4 field 'Ring', New-AitUplinkReport -Ring).
      $env:PIM_UPDATE_RING is set on the UPDATE job only -- the uplink runs in the tick job, where it is empty -- so the
      environment's own record wins next: pim.Settings['UpdateState'] (configuredRing = what the last deployment set,
      then ring = what the last update run used). 'ring2' / 'Ring 2' / '2' are one ring. 0..3, else $null.
    #>
    param([AllowNull()][string]$EnvRing, [AllowNull()][object]$UpdateState)
    # RING-AUTHORITY-1 point 4(d) (framework, owner 2026-11-30): Ring = the EFFECTIVE ring the install last updated from. A run
    # record that says where its ring came from (updateRingSource record | own) is that ring -- it wins over PIM_UPDATE_RING
    # (the OWN ring, set on the update job; the post-update heartbeat runs there) and over configuredRing (a redeploy writes the
    # own ring). Without updateRingSource (a Community install, a record from before 3.1.82) the order stays as before.
    $cands = @("$EnvRing", "$(Get-PimSetupField $UpdateState 'configuredRing')", "$(Get-PimSetupField $UpdateState 'ring')")
    if ("$(Get-PimSetupField $UpdateState 'updateRingSource')".Trim().ToLowerInvariant() -in @('record', 'own')) {
        $cands = @("$(Get-PimSetupField $UpdateState 'ring')") + $cands
    }
    foreach ($c in $cands) {
        $n = ("$c".Trim() -replace '^(?i)ring[\s_-]*', '')
        $r = 0
        if ($n -and [int]::TryParse($n, [ref]$r) -and $r -ge 0 -and $r -le 3) { return $r }
    }
    return $null
}

function Resolve-PimSetupInstallKey {
    <#
      The Invardia install key, for the uplink-key control. Resolve-PimInvardiaInstallKey (PIM-InvardiaUpdate.ps1) when it is
      loaded; else the key in pim.Settings['InvardiaInstallKey'] (shape inv-...), never an environment value. '' = none.
    #>
    param([scriptblock]$GetSetting)
    if (Get-Command Resolve-PimInvardiaInstallKey -ErrorAction SilentlyContinue) { return "$(Resolve-PimInvardiaInstallKey -GetSetting $GetSetting)" }
    $k = ''
    if ($GetSetting) { try { $k = "$(& $GetSetting 'InvardiaInstallKey')".Trim() } catch { $k = '' } }
    if ($k -match '^inv-[A-Za-z0-9_-]{20,100}$') { return $k }
    return ''
}

function New-PimPermissionSnapshot {
    <#
      PURE. The compact permission record the Manager stores (pim.Settings 'PermissionSnapshot') each time it really checks
      the engine identity (Get-PimManagerPermissionHealthBody) -- the job that sends the setup report cannot read another
      identity's grants itself. expected = the MANDATORY Graph permissions, missing = those not held (an altRole satisfies),
      extra = granted Graph roles PIM does not name at all. missingIds = permission values only (never a name of a person).
      PIM 95.2i: granted (the Graph permission values held) + engineObjectId are kept too, so the in-cloud updater
      -- which may not read another identity's grants -- can compare them against what a NEWER version needs after a roll.
      They stay in this environment's store: the uplink report sends only expected / missing / extra / missingIds.
    #>
    param([string[]]$Granted = @(), [object[]]$Required = @(), [bool]$Readable = $true, [AllowNull()][object]$RootReader, [datetime]$NowUtc = [datetime]::UtcNow,
          [string]$EngineObjectId = '')
    $have = @{}; foreach ($g in @($Granted)) { if ("$g".Trim()) { $have["$g".Trim()] = $true } }
    $named = @{}
    # PERMISSIONS-FEATURE-GRANTS-1: a feature right whose feature is off (tier 'not-needed', Get-PimRequiredGraphCapabilities) is
    # not expected; HELD it is named in featureOffHeld. It is NOT an extra right: every setup gives it (3.1.118).
    $mand = @($Required | Where-Object { $_ -and "$($_.tier)" -ne 'optional' -and "$($_.tier)" -ne 'not-needed' })
    $offHeld = @($Required | Where-Object { $_ -and "$($_.tier)" -eq 'not-needed' -and $have.ContainsKey("$($_.role)".Trim()) } |
                 ForEach-Object { [ordered]@{ role = "$($_.role)".Trim(); featureKey = "$($_.featureKey)"; note = 'given at setup, used only while its feature is on' } })
    foreach ($r in @($Required | Where-Object { $_ })) { if ("$($r.role)".Trim()) { $named["$($r.role)".Trim()] = $true }; if ("$($r.altRole)".Trim()) { $named["$($r.altRole)".Trim()] = $true } }
    $miss = @($mand | Where-Object { -not ($have.ContainsKey("$($_.role)".Trim()) -or ("$($_.altRole)".Trim() -and $have.ContainsKey("$($_.altRole)".Trim()))) } |
              ForEach-Object { "$($_.role)".Trim() } | Where-Object { $_ } | Sort-Object -Unique)
    $extra = @($have.Keys | Where-Object { -not $named.ContainsKey($_) })
    $rr = $null; if ($RootReader -is [bool]) { $rr = [bool]$RootReader }
    return [ordered]@{ checkedUtc = $NowUtc.ToUniversalTime().ToString('o'); readable = [bool]$Readable
        expected = $(if ($Readable) { $mand.Count } else { 0 }); missing = $(if ($Readable) { $miss.Count } else { 0 }); extra = $(if ($Readable) { $extra.Count } else { 0 })
        missingIds = $(if ($Readable) { @($miss) } else { @() }); rootReader = $rr
        granted = $(if ($Readable) { @($have.Keys | Where-Object { $_ -match '^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$' } | Sort-Object) } else { @() })
        featureOffHeld = $(if ($Readable) { @($offHeld) } else { @() })
        # HEARTBEAT-FIELDS v3 (3.1.99): the extra rights' names (Graph permission values), and the features that are ON by their rights-list
        # key -- $null when one feature's state is not known (tier 'optional' with a featureKey): a list that may lack one is never sent
        extraNames = $(if ($Readable) { , [string[]]@($extra | Where-Object { "$_" -match '^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$' } | Sort-Object) } else { $null })
        featuresOn = $(if ($Readable -and -not @($Required | Where-Object { $_ -and "$($_.featureKey)".Trim() -and "$($_.tier)" -notin @('mandatory', 'not-needed') }).Count) {
                           , [string[]]@($Required | Where-Object { $_ -and "$($_.featureKey)".Trim() -and "$($_.tier)" -eq 'mandatory' } | ForEach-Object { "$($_.featureKey)".Trim() } | Sort-Object -Unique) } else { $null })
        engineObjectId = "$EngineObjectId".Trim() }
}

# ---------------------------------------------------------------------------------------------------------------------
# SETUPSTEPS-TRUTH (b) (Invardia grid check 2026-11-03): THE ENGINE REFRESHES 'PermissionSnapshot' when it is older than 24 h.
# The snapshot was written ONLY when a person opened the Manager's Verify permissions, so on an install nobody looks at it
# went stale (the MSP master: 2026-10-21) and engine-graph-permissions / the updater's 95.2i check read unknown. The engine
# identity (the tick, which runs the uplink job) holds Application.Read.All, so it reads ITS OWN Graph app roles -- the same
# three Graph reads the Manager makes -- and records them with the Manager's own builder (New-PimPermissionSnapshot).
# rootReader (Reader at the tenant root) needs ARM, and the tick reads NO ARM (Test-PimUplink EP18): it is CARRIED from the
# last real check that read it (the Manager's), with that check's own time (rootReaderCheckedUtc), and only while that is 7
# days old or newer -- older = $null (not known). Never a guess. The updater's check (95.2i) reads the root over ARM itself.
# Time-bounded (-BudgetSec), never throws, never fails a heartbeat; a failed read leaves the stored snapshot UNCHANGED.
# ---------------------------------------------------------------------------------------------------------------------
function Get-PimPermissionSnapshotRefreshHours { <# PURE. Refresh when the snapshot is older than this (a literal). #> return 24 }
function Get-PimPermissionSnapshotRootReaderMaxDays { <# PURE. A carried rootReader is kept while its own check is this young (a literal). #> return 7 }

function Test-PimEnginePermissionSnapshotOn {
    <# PURE. PIM_UPLINK_PERMSNAPSHOT: ON by default (it only reads Graph and writes one pim.Settings row); 0 / false / off / no = off. #>
    param([AllowNull()][string]$Value = (Get-PimUplinkSwitchText -Name 'PERMSNAPSHOT'))
    return -not [bool]("$Value".Trim() -match '^(?i)(0|false|off|no)$')
}

function Test-PimPermissionSnapshotRefreshDue {
    <#
      PURE. Is the stored snapshot due a refresh? none / unparsable / no time / older than 24 h -> yes; a time more than a day
      in the FUTURE (a clock or a bad write) -> yes; else no. Returns @{ due; reason }.
    #>
    param([AllowNull()][object]$Snapshot, [datetime]$NowUtc = [datetime]::UtcNow)
    $s = $Snapshot
    for ($i = 0; $i -lt 2 -and $s -is [string]; $i++) { $t = "$s".Trim(); if (-not $t) { $s = $null; break }; try { $s = $t | ConvertFrom-Json } catch { $s = $null } }
    if ($null -eq $s) { return @{ due = $true; reason = 'no permission snapshot is stored' } }
    $at = ConvertTo-PimSetupUtc (Get-PimSetupField $s 'checkedUtc')
    if (-not $at) { return @{ due = $true; reason = 'the stored permission snapshot has no time' } }
    $h = ($NowUtc.ToUniversalTime() - $at).TotalHours
    if ($h -lt -24) { return @{ due = $true; reason = 'the stored permission snapshot is dated in the future' } }
    if ($h -gt (Get-PimPermissionSnapshotRefreshHours)) { return @{ due = $true; reason = ("the stored permission snapshot is {0:N0} h old" -f $h) } }
    return @{ due = $false; reason = ("the stored permission snapshot is fresh ({0:N1} h old)" -f [Math]::Max(0, $h)) }
}

function Get-PimPermissionSnapshotCarriedRootReader {
    <#
      PURE. The rootReader to carry into an engine-made snapshot from the PREVIOUS one: its value only when it is a bool and
      the check that READ it (rootReaderCheckedUtc, else that snapshot's checkedUtc) is 7 days old or newer. Returns
      @{ value = $true | $false | $null; checkedUtc = <ISO> | '' }.
    #>
    param([AllowNull()][object]$Previous, [datetime]$NowUtc = [datetime]::UtcNow)
    $rr = Get-PimSetupField $Previous 'rootReader'
    if (-not ($rr -is [bool])) { return @{ value = $null; checkedUtc = '' } }
    $at = ConvertTo-PimSetupUtc (Get-PimSetupField $Previous 'rootReaderCheckedUtc')
    if (-not $at) { $at = ConvertTo-PimSetupUtc (Get-PimSetupField $Previous 'checkedUtc') }
    if (-not $at) { return @{ value = $null; checkedUtc = '' } }
    $d = ($NowUtc.ToUniversalTime() - $at).TotalDays
    if ($d -gt (Get-PimPermissionSnapshotRootReaderMaxDays) -or $d -lt -1) { return @{ value = $null; checkedUtc = '' } }
    return @{ value = [bool]$rr; checkedUtc = $at.ToString('o') }
}

function Update-PimEnginePermissionSnapshot {
    <#
      The engine's refresh. NEVER throws. READ: Microsoft Graph GET only (-Graph); WRITE: one pim.Settings row (-SetSetting),
      and only after every read succeeded.
        -GetSetting { param($name) }  -SetSetting { param($name, $value) }
        -Graph { param($path) }        Microsoft Graph v1.0 GET (path from '/'); an array (all pages) or an object with .value
        -AppId                         the engine identity's application (client) id (its own token's appid)
        -Required                      Get-PimRequiredGraphCapabilities (the ONE permission map)
        -BudgetSec                     no read starts after it (default 30)
      Returns @{ refreshed = $bool; due = $bool; reason; snapshot }.
    #>
    param([Parameter(Mandatory)][scriptblock]$GetSetting, [Parameter(Mandatory)][scriptblock]$SetSetting, [AllowNull()][scriptblock]$Graph,
          [AllowEmptyString()][string]$AppId = '', [object[]]$Required = @(), [datetime]$NowUtc = [datetime]::UtcNow, [int]$BudgetSec = 30)
    $first = { param($e) $m = ((("$($e.Exception.Message)") -split "`n")[0]).Trim(); if ($m.Length -gt 200) { $m = $m.Substring(0, 197) + '...' }; $m }
    $items = { param($a) if ($null -eq $a) { @() } elseif ($a -is [array]) { @($a | Where-Object { $null -ne $_ }) } elseif ($a.PSObject.Properties['value']) { @(@($a.value) | Where-Object { $null -ne $_ }) } else { @($a) } }
    try {
        $prev = $null; try { $prev = & $GetSetting $script:PimSetupPermissionSnapshotSetting } catch { return @{ refreshed = $false; due = $false; reason = "the stored permission snapshot could not be read: $(& $first $_) -- unchanged"; snapshot = $null } }
        for ($i = 0; $i -lt 2 -and $prev -is [string]; $i++) { $t = "$prev".Trim(); if (-not $t) { $prev = $null; break }; try { $prev = $t | ConvertFrom-Json } catch { $prev = $null } }
        $due = Test-PimPermissionSnapshotRefreshDue -Snapshot $prev -NowUtc $NowUtc
        if (-not $due.due) { return @{ refreshed = $false; due = $false; reason = $due.reason; snapshot = $null } }
        if (-not $Graph) { return @{ refreshed = $false; due = $true; reason = "$($due.reason); no Microsoft Graph access here -- unchanged"; snapshot = $null } }
        $g = [guid]::Empty
        if (-not [guid]::TryParse("$AppId".Trim(), [ref]$g) -or $g -eq [guid]::Empty) { return @{ refreshed = $false; due = $true; reason = "$($due.reason); the engine identity's application id is not known -- unchanged"; snapshot = $null } }
        if (-not @($Required).Count) { return @{ refreshed = $false; due = $true; reason = "$($due.reason); the permission map is not loaded -- unchanged"; snapshot = $null } }
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $step = { param($what) if ($sw.Elapsed.TotalSeconds -ge $BudgetSec) { throw "the refresh took longer than $BudgetSec s (before $what)" } }
        # 1. who am I: the engine identity's service principal (by its own application id)
        & $step 'its own service principal'
        $self = @(& $items (& $Graph ("/servicePrincipals?`$filter=appId eq '{0}'&`$select=id,displayName" -f $g.ToString()))) | Select-Object -First 1
        $oid = "$($self.id)".Trim()
        if (-not $oid) { throw "no service principal was found for the engine's application id $($g.ToString())" }
        # 2. Microsoft Graph's own service principal (its app roles: id -> value)
        & $step 'the Microsoft Graph app roles'
        $gsp = @(& $items (& $Graph "/servicePrincipals?`$filter=appId eq '00000003-0000-0000-c000-000000000000'&`$select=id,appRoles")) | Select-Object -First 1
        if (-not $gsp -or -not "$($gsp.id)".Trim()) { throw 'Microsoft Graph''s service principal was not found' }
        $roleById = @{}; foreach ($r in @($gsp.appRoles)) { if ("$($r.id)".Trim()) { $roleById["$($r.id)".Trim().ToLowerInvariant()] = "$($r.value)".Trim() } }
        # 3. the engine's own app role assignments, on Microsoft Graph only
        & $step 'its app role assignments'
        $asg = @(& $items (& $Graph "/servicePrincipals/$oid/appRoleAssignments"))
        $granted = @($asg | Where-Object { "$($_.resourceId)".Trim() -ieq "$($gsp.id)".Trim() } | ForEach-Object { $roleById["$($_.appRoleId)".Trim().ToLowerInvariant()] } | Where-Object { $_ } | Select-Object -Unique)
        $rr = Get-PimPermissionSnapshotCarriedRootReader -Previous $prev -NowUtc $NowUtc
        $snap = New-PimPermissionSnapshot -Granted @($granted) -Required @($Required) -Readable $true -RootReader $rr.value -NowUtc $NowUtc -EngineObjectId $oid
        $snap['rootReaderCheckedUtc'] = "$($rr.checkedUtc)"
        $snap['source'] = 'engine'
        & $SetSetting $script:PimSetupPermissionSnapshotSetting ([pscustomobject]$snap)
        return @{ refreshed = $true; due = $true; reason = ("$($due.reason); refreshed by the engine identity from Microsoft Graph ({0} Graph permission(s) held, {1} missing{2})" -f @($granted).Count, $snap.missing, $(if ($null -eq $rr.value) { '; Reader at the tenant root not known here' } else { '' })); snapshot = $snap }
    } catch {
        return @{ refreshed = $false; due = $true; reason = "the permission snapshot was not refreshed: $(& $first $_) -- unchanged"; snapshot = $null }
    }
}

function Get-PimSetupRunGroups {
    # PURE. The newest finished run per job TYPE (uplink excluded): @{ '<type>' = run }.
    param([object[]]$Runs = @())
    $by = @{}
    foreach ($r in @($Runs | Where-Object { $_ })) {
        $t = "$($r.type)".Trim().ToLowerInvariant(); if (-not $t) { $t = "$($r.name)".Trim().ToLowerInvariant() }
        if (-not $t -or $t -eq 'uplink') { continue }
        $fin = ConvertTo-PimSetupUtc $r.finishedUtc; if (-not $fin) { continue }
        if (-not $by.ContainsKey($t) -or $fin -gt $by[$t].fin) { $by[$t] = @{ run = $r; fin = $fin } }
    }
    return $by
}

function Test-PimSetupRunOk {
    # PURE. A finished run that did its work (completed / ok), not failed / held / skipped.
    param([AllowNull()][object]$Run)
    $st = "$($Run.status)".Trim().ToLowerInvariant()
    if ($st -in @('failed', 'running', 'skipped', 'unimplemented', 'held', 'interrupted', 'disabled', 'outofscope', 'cancelled', '')) { return $false }   # cancelled (100.166 b): stopped by a person, did not do its work
    if ($Run.PSObject.Properties['ok'] -and -not [bool]$Run.ok) { return $false }
    return $true
}

function Get-PimSetupControlStates {
    <#
      PURE. EVERY declared control, evaluated from -Facts (Get-PimSetupFacts). Returns @( [ordered]@{ id; state; value } ),
      state ok | missing | wrong | unknown; value only for the enum controls and only one of their declared values.
      A fact that could not be read is 'unknown' -- never 'ok', never left out.
      -Local adds the LOCAL controls ($script:PimSetupControlsLocal; Home only); such an entry may carry 'detail' (what is
      wrong, e.g. the jobs and their limits) -- New-PimSetupReport / the heartbeat never call it with -Local.
    #>
    param([Parameter(Mandatory)][object]$Facts, [switch]$Extended, [switch]$Local)
    $now = if ($Facts.NowUtc) { ([datetime]$Facts.NowUtc).ToUniversalTime() } else { [datetime]::UtcNow }
    $out = New-Object System.Collections.Generic.List[object]
    # PIM 100.103: every evaluation also says WHEN the fact was read (checkedUtc) and, for 'unknown', WHY (reason:
    # not-due-yet | no-recent-check | not-readable | not-applicable). New-PimSetupReport copies id / state / value only, so the
    # Kind=setup record is unchanged; the heartbeat's Controls carry them (ConvertTo-PimUplinkHeartbeatControls).
    $nowText = $now.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    $add = {
        param($id, $state, $value, $reason, $checked)
        $o = [ordered]@{ id = $id; state = $state }
        if ($null -ne $value -and "$value" -ne '') { $o['value'] = "$value" }
        $o['checkedUtc'] = $nowText
        $ct = ConvertTo-PimSetupUtc $checked
        if ($ct) { $o['checkedUtc'] = $ct.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) }
        if ("$state" -eq 'unknown') {
            $rs = "$reason".Trim().ToLowerInvariant()
            if ($rs -notin @('not-due-yet', 'no-recent-check', 'not-readable', 'not-applicable')) { $rs = 'not-readable' }
            $o['reason'] = $rs
        }
        [void]$out.Add($o)
    }
    $us = $Facts.UpdateState; $storeOk = [bool]$Facts.StoreReadable
    $runs = Get-PimSetupRunGroups -Runs @($Facts.Runs)

    # updater-deployed: the deployment records itself in UpdateState (kind 'deploy'), every update run replaces it (kind 'run').
    if ($us) { & $add 'updater-deployed' 'ok' $null } elseif ($storeOk) { & $add 'updater-deployed' 'missing' $null } else { & $add 'updater-deployed' 'unknown' $null 'not-readable' }

    # updater-schedule: the nightly run reported within 48 h = enabled; a record older than that = disabled (wrong).
    if (-not $us) { if ($storeOk) { & $add 'updater-schedule' 'missing' $null } else { & $add 'updater-schedule' 'unknown' $null 'not-readable' } }
    else {
        $last = ConvertTo-PimSetupUtc (Get-PimSetupField $us 'tsUtc')
        $deployed = ConvertTo-PimSetupUtc (Get-PimSetupField $us 'configuredUtc'); if (-not $deployed) { $deployed = ConvertTo-PimSetupUtc (Get-PimSetupField $us 'recordedUtc') }
        # FIXED 2026-11-27 (3.1.72 final review D3, for 3.1.73): the updater recorded its CODE day pattern (PIM_UPDATE_NIGHTLY_DAYS)
        # as unreadable (UpdateState.setupFacts.updaterCodeDays) -> its schedule never runs a code update = wrong / disabled,
        # heartbeat-visible (the existing control and its enum; the fix text names Deploy-PimUpdateJob).
        $cdState = ''; try { $cdState = "$(Get-PimSetupField (Get-PimSetupField $us 'setupFacts') 'updaterCodeDays')".Trim() } catch { $cdState = '' }
        # 100.103: the updater records EVERY run (also "nothing to do") in UpdateState.tsUtc -- checkedUtc = that run.
        if ($cdState -eq 'unreadable') { & $add 'updater-schedule' 'wrong' 'disabled' $null $last }
        elseif ($last -and ($now - $last).TotalHours -le 48) { & $add 'updater-schedule' 'ok' 'enabled' $null $last }
        elseif ($last) { & $add 'updater-schedule' 'wrong' 'disabled' $null $last }
        elseif ($deployed -and ($now - $deployed).TotalHours -le 48) { & $add 'updater-schedule' 'unknown' $null 'not-due-yet' }   # installed, first nightly run not due yet
        else { & $add 'updater-schedule' 'wrong' 'disabled' }
    }

    # update-ring (+ value 1|2|3; ring 0 = dev, reported ok without a value -- '0' is not in Invardia's list)
    $ring = Resolve-PimUplinkRing -EnvRing "$($Facts.EnvRing)" -UpdateState $us
    if ($null -ne $ring) { & $add 'update-ring' 'ok' $(if ($ring -ge 1) { "$ring" } else { $null }) }
    elseif ($us -or $storeOk) { & $add 'update-ring' 'missing' $null } else { & $add 'update-ring' 'unknown' $null 'not-readable' }

    # uplink-key
    if ([bool]$Facts.KeyPresent) { & $add 'uplink-key' 'ok' $null } elseif ([bool]$Facts.KeyNotRead) { & $add 'uplink-key' 'unknown' $null 'not-readable' } else { & $add 'uplink-key' 'missing' $null }

    # licence-valid: Valid / Grace for THIS tenant = ok (grace shows yellow through the heartbeat's licence state);
    # Expired, or a licence for another tenant = wrong; none = missing.
    $ls = "$(Get-PimSetupField $Facts.License 'Status')"
    if ($null -eq $Facts.License) { & $add 'licence-valid' 'missing' $null }
    elseif ($ls -in @('Valid', 'Grace')) { & $add 'licence-valid' $(if ([bool]$Facts.ProHere) { 'ok' } else { 'wrong' }) $null }
    elseif ($ls -eq 'Expired' -or $ls -eq 'Invalid') { & $add 'licence-valid' 'wrong' $null }
    else { & $add 'licence-valid' 'missing' $null }

    # mail-sender: the Get Started verdict (Get-PimMailSetupState) -- done = ok, a failed test mail = wrong, none = missing.
    $ms = $Facts.Mail
    if ($null -eq $ms) { & $add 'mail-sender' 'unknown' $null 'not-readable' }
    # MAIL-OFF-1 (2026-11-17): mail switched off ON PURPOSE (MailMode none) -> 'unknown' + reason 'not-applicable' (the
    # contract's own neutral pair; never missing / wrong, so no red control, no fix request, no ticket).
    elseif ([bool](Get-PimSetupField $ms 'off') -or "$(Get-PimSetupField $ms 'mode')" -eq 'none') { & $add 'mail-sender' 'unknown' $null 'not-applicable' }
    elseif ((Get-PimSetupField $ms 'proven') -eq $false) { & $add 'mail-sender' 'wrong' $null }
    elseif ([bool](Get-PimSetupField $ms 'done')) { & $add 'mail-sender' 'ok' $null }
    else { & $add 'mail-sender' 'missing' $null }

    # alert-recipients
    if ($null -eq $Facts.AlertRecipients) { & $add 'alert-recipients' 'unknown' $null 'not-readable' }
    elseif (@($Facts.AlertRecipients | Where-Object { "$_".Trim() }).Count) { & $add 'alert-recipients' 'ok' $null }
    else { & $add 'alert-recipients' 'missing' $null }

    # identity-permissions: the Manager's last real check (<= 7 days old), else unknown.
    $ps = $Facts.Permissions; $psAt = ConvertTo-PimSetupUtc (Get-PimSetupField $ps 'checkedUtc')
    $psFresh = ($ps -and $psAt -and ($now - $psAt).TotalDays -le 7 -and [bool](Get-PimSetupField $ps 'readable'))
    # 100.103: unknown says why -- no check on record, or one older than 7 days = no-recent-check (checkedUtc = that old
    # check when there is one); a recent check that could not read the grants = not-readable.
    if (-not $psFresh) { & $add 'identity-permissions' 'unknown' $null $(if ($ps -and $psAt -and ($now - $psAt).TotalDays -le 7) { 'not-readable' } else { 'no-recent-check' }) $psAt }
    elseif ([int](Get-PimSetupField $ps 'missing') -gt 0) { & $add 'identity-permissions' 'missing' $null $null $psAt }
    else { & $add 'identity-permissions' 'ok' $null $null $psAt }

    # last-run-24h: the engine jobs (engine-* / queue-apply); without any of them in the history, any job.
    $eng = @($runs.Keys | Where-Object { $_ -match '^engine' -or $_ -eq 'queue-apply' })
    if (-not $eng.Count) { $eng = @($runs.Keys) }
    if (-not $eng.Count) { & $add 'last-run-24h' $(if ($storeOk) { 'missing' } else { 'unknown' }) $null 'not-readable' }
    else {
        # the newest SUCCESSFUL run of those jobs, from every run (the per-type newest may have failed)
        $okRuns = @($Facts.Runs | Where-Object { $_ -and (Test-PimSetupRunOk $_) } | Where-Object {
                    $t = "$($_.type)".Trim().ToLowerInvariant(); if (-not $t) { $t = "$($_.name)".Trim().ToLowerInvariant() }; $eng -contains $t } |
                  ForEach-Object { ConvertTo-PimSetupUtc $_.finishedUtc } | Where-Object { $_ } | Sort-Object -Descending)
        if ($okRuns.Count -and ($now - $okRuns[0]).TotalHours -le 24) { & $add 'last-run-24h' 'ok' $null } else { & $add 'last-run-24h' 'wrong' $null }
    }

    # backup-configured: the daily config-backup job ran OK within 48 h.
    if (-not $runs.ContainsKey('config-backup')) { & $add 'backup-configured' $(if ($storeOk) { 'missing' } else { 'unknown' }) $null 'not-readable' }
    else {
        $b = $runs['config-backup']
        if ((Test-PimSetupRunOk $b.run) -and ($now - $b.fin).TotalHours -le 48) { & $add 'backup-configured' 'ok' $null } else { & $add 'backup-configured' 'wrong' $null }
    }

    # update-pinned (+ value no|yes): PIM_UPDATE_HOLD=1 on the updater, recorded in UpdateState.hold.
    $hold = ("$($Facts.EnvHold)".Trim() -eq '1') -or [bool](Get-PimSetupField $us 'hold')
    if ($hold) { & $add 'update-pinned' 'ok' 'yes' } elseif ($us) { & $add 'update-pinned' 'ok' 'no' } else { & $add 'update-pinned' 'unknown' $null $(if ($storeOk) { 'not-applicable' } else { 'not-readable' }) }   # no updater on record = nothing to pin

    if ($Extended) {
        $rr = Get-PimSetupField $ps 'rootReader'
        if (-not $psFresh -or -not ($rr -is [bool])) { & $add 'tenant-root-reader' 'unknown' $null 'no-recent-check' $psAt } elseif ($rr) { & $add 'tenant-root-reader' 'ok' $null } else { & $add 'tenant-root-reader' 'missing' $null }
        $gs = @(Get-PimSetupField $Facts.GetStarted 'steps')
        $stepOf = { param($id) @($gs | Where-Object { $_ -and "$($_.id)" -eq $id }) | Select-Object -First 1 }
        $bg = & $stepOf 'breakglass'
        if (-not $bg) { & $add 'breakglass-protected' 'unknown' $null 'no-recent-check' } elseif ([bool]$bg.done) { & $add 'breakglass-protected' 'ok' $null } else { & $add 'breakglass-protected' 'missing' $null }
        $ac = & $stepOf 'activator'
        if (-not $ac) { & $add 'activator-apps' 'unknown' $null 'no-recent-check' } elseif ([bool]$ac.done) { & $add 'activator-apps' 'ok' $null } else { & $add 'activator-apps' 'missing' $null }
        if ("$($Facts.MspRole)" -ne 'Slave') { & $add 'managing-link' 'ok' $null }
        elseif ($null -eq $Facts.DownlinkOn) { & $add 'managing-link' 'unknown' $null 'not-readable' }
        elseif ([bool]$Facts.DownlinkOn) { & $add 'managing-link' 'ok' $null } else { & $add 'managing-link' 'missing' $null }
        # run-limits (framework JOB-RUN-LIMIT; an EXTENDED control since Invardia 1.0.1818): the updater's READ-ONLY read of every
        # PIM job's replicaTimeout, recorded in UpdateState.setupFacts (runLimits = ok | wrong | unknown, runLimitsDetail = the
        # jobs + limits that are not as designed; engine/_shared/PIM-TenantSizing.ps1 Read-PimJobRunLimitFact). No record / a
        # record older than 48 h / unknown = unknown. The 'detail' rides only the Home view (-Local), never the report / heartbeat.
        $sf = Get-PimSetupField $us 'setupFacts'
        $rlState = "$(Get-PimSetupField $sf 'runLimits')".Trim().ToLowerInvariant()
        $rlAt = ConvertTo-PimSetupUtc (Get-PimSetupField $sf 'checkedUtc'); if (-not $rlAt) { $rlAt = ConvertTo-PimSetupUtc (Get-PimSetupField $us 'tsUtc') }
        if (-not $rlState) { & $add 'run-limits' 'unknown' $null $(if ($us -or $storeOk) { 'no-recent-check' } else { 'not-readable' }) $rlAt }
        elseif ($rlAt -and ($now - $rlAt).TotalHours -gt 48) { & $add 'run-limits' 'unknown' $null 'no-recent-check' $rlAt }
        elseif ($rlState -eq 'ok') { & $add 'run-limits' 'ok' $null $null $rlAt }
        elseif ($rlState -eq 'wrong') {
            & $add 'run-limits' 'wrong' $null $null $rlAt
            $dt = "$(Get-PimSetupField $sf 'runLimitsDetail')".Trim(); if ($dt -and $Local) { $out[$out.Count - 1]['detail'] = $dt }
        }
        else { & $add 'run-limits' 'unknown' $null 'not-readable' $rlAt }
    }
    return @($out.ToArray())
}

function Get-PimSetupStepStates {
    <#
      PURE. The recorded Get Started status (pim.Settings 'GetStartedStatus', written by the page) -> @( [ordered]@{ step;
      required; state; reasonClass } ). done -> done, a skipped required step -> skipped, a step whose control is WRONG
      (mail -> mail-sender, licence -> licence-valid, firstrun -> last-run-24h) -> failing, else open. Unknown ids dropped.
    #>
    param([AllowNull()][object]$Status, [object[]]$Controls = @())
    $known = @{}; foreach ($s in $script:PimSetupSteps) { $known[$s.id] = $s }
    $ctl = @{}; $ctlWhy = @{}; foreach ($c in @($Controls)) { if ($c) { $ctl["$($c.id)"] = "$($c.state)"; $ctlWhy["$($c.id)"] = "$(Get-PimSetupField $c 'reason')" } }
    $failOn = @{ mail = 'mail-sender'; licence = 'licence-valid'; firstrun = 'last-run-24h'; permissions = 'identity-permissions' }
    $steps = @()
    if (Get-Command ConvertTo-PimGetStartedStatus -ErrorAction SilentlyContinue) { $steps = @((ConvertTo-PimGetStartedStatus $Status).steps) }
    else { $steps = @(Get-PimSetupField $Status 'steps') }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($s in @($steps | Where-Object { $_ })) {
        $id = "$($s.id)".Trim().ToLowerInvariant()
        if (-not $known.ContainsKey($id)) { continue }
        $req = [bool]$known[$id].required
        $done = ("$($s.done)".Trim().ToLowerInvariant() -in @('true', '1'))
        $def = ("$($s.deferred)".Trim().ToLowerInvariant() -in @('true', '1'))
        $state = 'open'; $rc = $null
        # MAIL-OFF-1 (2026-11-17): mail switched off on purpose (control mail-sender unknown / not-applicable) -> the Mail
        # sender step is 'skipped' with reasonClass 'mail-off-on-purpose' -- never open, never failing
        if ($id -eq 'mail' -and $ctl['mail-sender'] -eq 'unknown' -and $ctlWhy['mail-sender'] -eq 'not-applicable') { $state = 'skipped'; $rc = 'mail-off-on-purpose' }
        elseif ($done) { $state = 'done' }
        elseif ($def) { $state = 'skipped'; $rc = 'skipped-for-now' }
        elseif ($failOn.ContainsKey($id) -and $ctl[$failOn[$id]] -eq 'wrong') { $state = 'failing'; $rc = "control-$($failOn[$id])" }
        $o = [ordered]@{ step = $id; required = $req; state = $state }
        if ($rc) { $o['reasonClass'] = $rc }
        [void]$out.Add($o)
    }
    return @($out.ToArray())
}

function Get-PimSetupFindingStates {
    <# PURE. The findings present now: @( [ordered]@{ id; severity; area; count } ). An absent finding is not listed. #>
    param([Parameter(Mandatory)][object]$Facts)
    $def = @{}; foreach ($f in $script:PimSetupFindings) { $def[$f.id] = $f }
    $out = New-Object System.Collections.Generic.List[object]
    $add = { param($id, $n) if ($n -gt 0) { [void]$out.Add([ordered]@{ id = $id; severity = $def[$id].severity; area = $def[$id].area; count = [int]$n }) } }
    $groups = Get-PimSetupRunGroups -Runs @($Facts.Runs)
    & $add 'job-failing' @($groups.Values | Where-Object { "$($_.run.status)".Trim().ToLowerInvariant() -eq 'failed' -or ($_.run.PSObject.Properties['ok'] -and -not [bool]$_.run.ok -and "$($_.run.status)" -notin @('skipped', 'running', 'held', 'interrupted', 'unimplemented', 'throttled')) }).Count   # §100.45: throttled is not failing
    $us = $Facts.UpdateState
    & $add 'update-failing' $(if ($us -and "$(Get-PimSetupField $us 'outcome')" -eq 'failed') { 1 } else { 0 })
    $fails = @($Facts.EngineFailures | Where-Object { $_ })
    & $add 'engine-permission-denied' @($fails | Where-Object { "$($_.code)" -eq 'PERMISSION-DENIED' }).Count
    & $add 'azure-not-visible' @($fails | Where-Object { "$($_.code)" -eq 'AZURE-NOT-VISIBLE' }).Count
    return @($out.ToArray())
}

function Update-PimSetupSince {
    <#
      PURE. Adds sinceUtc to every item (when it ENTERED its current state) from the previous map, and returns the new map.
      -Items: @( @{ key; state; item } ). -Previous: @{ '<key>' = @{ state; sinceUtc } } (PSCustomObject or dictionary).
    #>
    param([object[]]$Items = @(), [AllowNull()][object]$Previous, [datetime]$NowUtc = [datetime]::UtcNow)
    $prev = @{}
    if ($Previous -is [System.Collections.IDictionary]) { foreach ($k in $Previous.Keys) { $prev["$k"] = $Previous[$k] } }
    elseif ($Previous) { foreach ($p in $Previous.PSObject.Properties) { $prev[$p.Name] = $p.Value } }
    $map = [ordered]@{}
    foreach ($i in @($Items)) {
        $p = $prev["$($i.key)"]; $since = $NowUtc.ToUniversalTime().ToString('o')
        if ($p -and "$(Get-PimSetupField $p 'state')" -eq "$($i.state)") { $t = ConvertTo-PimSetupUtc (Get-PimSetupField $p 'sinceUtc'); if ($t) { $since = $t.ToString('o') } }
        $i.item['sinceUtc'] = ([datetime]$since).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        $map["$($i.key)"] = [ordered]@{ state = "$($i.state)"; sinceUtc = $since }
    }
    return $map
}

function New-PimSetupReport {
    <#
      PURE. The Kind=setup record (framework 8.7) in the shape Invardia's validateUplinkReport accepts: top-level Schema, Kind,
      Product, Version, Ring, Edition, LastSeenUtc, GetStarted, Findings, Permissions, MissingIds, Controls -- NOTHING else
      (no tenant, no host, no install id: the key proves the environment). Every declared control on every report; ids not
      in the declared lists are dropped; value only on an enum control and only one of its values.
      Returns @{ record; fingerprint; since } -- fingerprint = the states without times (a change = send now).
    #>
    param([Parameter(Mandatory)][object]$Facts, [string]$Product = 'pim-manager', [string]$Version = '', [AllowNull()][object]$Ring,
          [string]$Edition = '', [switch]$Extended, [AllowNull()][object]$PreviousSince, [datetime]$NowUtc = [datetime]::UtcNow)
    $cat = Get-PimSetupControlCatalog -Extended:$Extended
    $byId = @{}; foreach ($c in $cat) { $byId[$c.id] = $c }
    $controls = New-Object System.Collections.Generic.List[object]
    $got = @{}; foreach ($c in @(Get-PimSetupControlStates -Facts $Facts -Extended:$Extended)) { $got["$($c.id)"] = $c }
    foreach ($c in $cat) {   # EVERY declared control, in the declared order; one the evaluation missed = unknown (never omitted)
        $e = $got[$c.id]
        $o = [ordered]@{ id = $c.id; state = $(if ($e -and "$($e.state)" -in @('ok', 'missing', 'wrong', 'unknown')) { "$($e.state)" } else { 'unknown' }) }
        if ($e -and $e.Contains('value') -and $c.Contains('enum') -and (@($c.enum) -contains "$($e.value)")) { $o['value'] = "$($e.value)" }
        [void]$controls.Add($o)
    }
    $steps = @(); $findings = @()
    if ($Extended) {
        # the EVALUATED controls (with their unknown-reason -- MAIL-OFF-1 reads 'not-applicable'); the record keeps id/state/value
        $steps = @(Get-PimSetupStepStates -Status $Facts.GetStarted -Controls @($got.Values))
        $fdef = @{}; foreach ($f in $script:PimSetupFindings) { $fdef[$f.id] = $true }
        $findings = @(Get-PimSetupFindingStates -Facts $Facts | Where-Object { $fdef.ContainsKey("$($_.id)") })
    }
    $items = @()
    foreach ($c in $controls) { $items += @{ key = "c:$($c.id)"; state = "$($c.state)|$($c['value'])"; item = $c } }
    foreach ($s in $steps) { $items += @{ key = "s:$($s.step)"; state = "$($s.state)"; item = $s } }
    foreach ($f in $findings) { $items += @{ key = "f:$($f.id)"; state = "$($f.severity)"; item = $f } }
    $since = Update-PimSetupSince -Items $items -Previous $PreviousSince -NowUtc $NowUtc
    if ($Extended) { foreach ($s in $steps) { if (-not $s.Contains('reasonClass')) { $s['reasonClass'] = $null } } }

    $o = [ordered]@{ Schema = 2; Kind = 'setup'; Product = "$Product".Trim().ToLowerInvariant() }
    $ver = "$Version".Trim(); if ($ver -match '^[0-9A-Za-z.+-]{1,50}$') { $o['Version'] = $ver }
    $rp = 0; if ($null -ne $Ring -and "$Ring" -ne '' -and [int]::TryParse("$Ring", [ref]$rp) -and $rp -ge 0 -and $rp -le 10) { $o['Ring'] = $rp }
    $ed = "$Edition".Trim().ToLowerInvariant(); if ($ed -in @('community', 'pro', 'trial')) { $o['Edition'] = $ed }
    if ($Extended) { $o['GetStarted'] = @($steps); $o['Findings'] = @($findings) }
    $ps = $Facts.Permissions; $psAt = ConvertTo-PimSetupUtc (Get-PimSetupField $ps 'checkedUtc')
    $nowU = $NowUtc.ToUniversalTime()
    $permOut = $null
    if ($ps -and $psAt -and ($nowU - $psAt).TotalDays -le 7 -and [bool](Get-PimSetupField $ps 'readable')) {
        $nat = { param($v) $n = 0; if ([int]::TryParse("$v", [ref]$n) -and $n -ge 0 -and $n -le 10000) { $n } else { 0 } }
        $permOut = [ordered]@{ expected = (& $nat (Get-PimSetupField $ps 'expected')); missing = (& $nat (Get-PimSetupField $ps 'missing')); extra = (& $nat (Get-PimSetupField $ps 'extra')) }
        # HEARTBEAT-FIELDS v3 (live at Invardia since 2026-12-12): extraNames + features, only from a snapshot that recorded them ([] = read, none)
        $xn = $(if ($ps -is [System.Collections.IDictionary]) { , $ps['extraNames'] } else { , $ps.extraNames }); $fo = $(if ($ps -is [System.Collections.IDictionary]) { , $ps['featuresOn'] } else { , $ps.featuresOn })
        if ($null -ne $xn) { $permOut['extraNames'] = [string[]]@(@($xn) | ForEach-Object { "$_" } | Where-Object { $_ -match '^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$' } | Select-Object -First 20) }
        if ($null -ne $fo) { $permOut['features'] = [string[]]@(@($fo) | ForEach-Object { "$_" } | Where-Object { $_ -cmatch '^[a-z][A-Za-z0-9.-]{0,63}$' } | Select-Object -First 50) }
        $o['Permissions'] = $permOut
        $o['MissingIds'] = @(@(Get-PimSetupField $ps 'missingIds') | ForEach-Object { "$_".Trim() } | Where-Object { $_ -match '^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$' } | Select-Object -Unique -First 200)
    }
    $o['Controls'] = @($controls.ToArray())
    $o['LastSeenUtc'] = $nowU.ToString('yyyy-MM-ddTHH:mm:ssZ')
    # the fingerprint: states, values, counts -- no times (a time alone never makes a report due)
    $fp = (@($controls | ForEach-Object { "c:$($_.id)=$($_.state)/$($_['value'])" }) + @($steps | ForEach-Object { "s:$($_.step)=$($_.state)" }) +
           @($findings | ForEach-Object { "f:$($_.id)=$($_.severity)/$($_.count)" }) + @("p:$(if ($permOut) { "$($permOut.expected)/$($permOut.missing)/$($permOut.extra)" })")) -join ';'
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $fph = ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($fp)))).Replace('-', '').Substring(0, 16).ToLowerInvariant() } finally { $sha.Dispose() }
    return [pscustomobject]@{ record = [pscustomobject]$o; fingerprint = $fph; since = $since }
}

function Get-PimSetupReportDue {
    <# PURE. Daily, and on every change of state (a different fingerprint). #>
    param([AllowNull()][object]$State, [string]$Fingerprint, [datetime]$NowUtc = [datetime]::UtcNow)
    $last = ConvertTo-PimSetupUtc (Get-PimSetupField $State 'lastSentUtc')
    if (-not $last) { return $true }
    if ("$(Get-PimSetupField $State 'fingerprint')" -ne "$Fingerprint") { return $true }
    return (($NowUtc.ToUniversalTime() - $last).TotalHours -ge 24)
}

# ---------------------------------------------------------------------------------------------------------------------
# The facts (one reader, every read through -GetSetting; a read that throws = unknown, never ok)
# ---------------------------------------------------------------------------------------------------------------------
function Get-PimSetupFacts {
    param([Parameter(Mandatory)][scriptblock]$GetSetting, [object[]]$Runs = @(), [AllowNull()][object]$License, [bool]$ProHere = $false,
          [string]$InstallKey = '', [AllowNull()][string]$EnvRing = $env:PIM_UPDATE_RING, [AllowNull()][string]$EnvHold = $env:PIM_UPDATE_HOLD,
          [AllowNull()][string]$MspRole = '', [AllowNull()][object]$DownlinkOn = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    $readOk = $true
    $rd = {
        param($n)
        try {
            $v = & $GetSetting $n
            for ($i = 0; $i -lt 2 -and $v -is [string]; $i++) { $t = "$v".Trim(); if ($t.StartsWith('{') -or $t.StartsWith('[')) { try { $v = $t | ConvertFrom-Json } catch { break } } else { break } }
            return $v
        } catch { $script:PimSetupReadFailed = $true; return $null }
    }
    $script:PimSetupReadFailed = $false
    $us = & $rd 'UpdateState'
    $alert = & $rd 'Alerting'
    $recips = $null
    if (-not $script:PimSetupReadFailed) { $recips = @(@(Get-PimSetupField $alert 'recipients') | Where-Object { "$_".Trim() }) }
    $readOk = -not $script:PimSetupReadFailed
    $mail = $null
    try {
        $mode = & $rd 'MailMode'; $sender = & $rd 'MailSender'; $relay = & $rd 'SmtpRelay'; $lt = & $rd 'MailLastTest'
        if (Get-Command Get-PimMailSetupState -ErrorAction SilentlyContinue) { $mail = Get-PimMailSetupState -Mode "$mode" -Sender "$sender" -SmtpRelay $relay -LastTest $lt }
        else { $mail = @{ done = [bool]("$sender".Trim()); proven = $(if ($lt -and "$(Get-PimSetupField $lt 'ok')" -eq 'False') { $false } else { $null }) } }
    } catch { $mail = $null }
    $fails = @(& $rd 'EngineItemFailures')
    $perm = & $rd $script:PimSetupPermissionSnapshotSetting
    $gs = & $rd 'GetStartedStatus'
    $readOk = $readOk -and -not $script:PimSetupReadFailed
    # no key: is there none, or could the setting not be read? (Resolve-PimSetupInstallKey answers '' for both)
    $keyNotRead = $false
    if (-not "$InstallKey".Trim()) { try { [void](& $GetSetting 'InvardiaInstallKey') } catch { $keyNotRead = $true; $readOk = $false } }
    # OPEN-01: the UPDATER's last consent decision (information only here -- the engine never applies consent)
    $sc = $null; try { $sc = & $GetSetting 'SupportConsentState'; if ($sc -is [string] -and "$sc".Trim().StartsWith('{')) { $sc = "$sc" | ConvertFrom-Json } } catch { $sc = $null }
    # WAITING-CUSTOMER (framework, Invardia 2026-11-08): { "<step key>": "SUP-yyyy-nnnnn" } -- the customer ticket a step waits on
    $stk = $null; try { $stk = & $GetSetting 'SetupStepTickets'; if ($stk -is [string] -and "$stk".Trim().StartsWith('{')) { $stk = "$stk" | ConvertFrom-Json } } catch { $stk = $null }
    return [pscustomobject]@{
        SetupStepTickets = $stk
        NowUtc = $NowUtc.ToUniversalTime(); StoreReadable = $readOk; UpdateState = $us; EnvRing = "$EnvRing"; EnvHold = "$EnvHold"
        KeyPresent = [bool]("$InstallKey".Trim()); KeyNotRead = $keyNotRead; License = $License; ProHere = $ProHere; Mail = $mail; AlertRecipients = $recips
        Permissions = $perm; Runs = @($Runs); GetStarted = $gs
        EngineFailures = @($fails | Where-Object { $_ }); MspRole = "$MspRole"; DownlinkOn = $DownlinkOn
        SupportConsentState = $sc
    }
}
