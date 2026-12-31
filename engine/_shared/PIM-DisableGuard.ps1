<#
  PIM4EntraPS -- account-disable SAFETY GUARDS (circuit breaker).

  WHY THIS EXISTS (incident 2026-06-15)
  -------------------------------------
  The REST 'Admins' engine provider (New-PimAdminsProvider) reads LIVE = the WHOLE
  tenant user population and, under -Mode Full -Prune, treats every live user NOT
  present in the desired Account-Definitions-Admins set as a "remove" -> it sets
  accountEnabled=$false. A run whose desired admin set was read EMPTY/WRONG (e.g. a
  config-key rename leaving the SQL entity unresolved) therefore concluded "disable
  (almost) everything it scanned" and disabled the entire scanned population.

  These guards make a mass account-disable IMPOSSIBLE without a deliberate, positively
  confirmed desired set, a sane blast radius, and an explicit opt-in:

    GUARD 1  Never disable on an empty/unresolved desired set.
             A disable requires a POSITIVELY-confirmed desired set. If the desired
             set is null, empty, or could not be positively resolved (the SQL read
             threw / the store was unreachable), the disable pass ABORTS fail-hard.
             This is the same intent as the create engine's empty-store preflight,
             extended to the disable path (which previously had no such gate of its
             own once a provider opted out of the generic empty-desired prune guard).

    GUARD 2  Mass-disable circuit breaker.
             Refuse to disable when the NUMBER of accounts to disable in a single run
             exceeds the limit (a count -- PIM 100.119 removed the percentage). On a
             trip the WHOLE disable pass aborts (disable NOTHING -- never a partial
             mass-disable), logs loudly and surfaces an alert. The limit is set by a
             SuperAdmin on Operations > Guards inside a floor and a ceiling; default 3.

    GUARD 3  Feature OFF by default.
             The account-disable / offboarding capability is DISABLED unless an
             explicit, persisted opt-in is set. With it off, zero disables ever run.

  All three are PURE decision functions (no I/O) so they are fully unit-testable and
  identical offline and live. PS 5.1-safe: no ?./??, no ternary, null-guarded.
#>

Set-StrictMode -Off

# IMP-03: the one visible way to swallow a non-fatal error (loaded defensively --
# this file is dot-sourced standalone by its own suite).
if (-not (Get-Command Write-PimSwallowed -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-Swallow.ps1') }
# ALERT-FINDS-SOMEBODY-1: who gets an alert, and the list of alerts. A run that the planner did not start (an engine run by hand, the job
# of a managed customer) did not have them, so it did not know the people set on the page and kept no record of its alerts.
foreach ($__dgNeed in @('New-PimAlertRecord', 'PIM-AlertFeed.ps1'), @('Get-PimAlertReceivers', 'PIM-JobAlert.ps1')) {
    if (-not (Get-Command $__dgNeed[0] -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot $__dgNeed[1]))) { . (Join-Path $PSScriptRoot $__dgNeed[1]) }
}

# =============================================================================
# SEC-07 -- ONE reader for every safety knob. DATA-PIM-003 (framework DATA-IN-SQL-1, 2026-12-22): the knobs live in
# SQL now, in the governed settings table pim.Setting (engine/_shared/PIM-GovernedSettings.ps1), written only by
# pim.usp_SettingSet (audited: who, when, before / after), changed by a SuperAdmin on Settings > Protection, and a
# change that weakens a control raises a safety alert.
#
# THE ENVIRONMENT IS NO LONGER READ. SEC-07 made the knobs honour the container environment because nothing else could
# set them in a hosted install; the owner's rule (2026-12-22: "all data, settings, configurations, vital data must be in
# sql") replaces that channel: an environment variable may hold a bootstrap pointer only, and an env value set in
# production is IGNORED. A value that was set only in an environment is imported into the store ONCE by the updater
# (Import-PimGovernedSettingsFromEnvironment), audited, and the store decides from then on.
#
# Precedence: $global:<Name> (an in-process value: a test, an in-process caller -- nothing in the product sets it from
# outside), then the store (hydrated by Import-PimSettingsFromStore), then the shipped default. A FAILED store read gives
# the SAFE value of each knob (Get-PimGovernedSettingCatalog failSafe):
#     AccountDisableEnabled  OFF                     DisableMaxCount / RemoveMaxCount  the shipped cap (3 / 5); the
#                                                        limit in use is then 0 (Get-PimGuardEffectiveLimit)
#     TestTenantIds          no test tenant          AlertRecipient                    none (the Alerting recipients only)
# The break-glass list is NOT a knob any more: it is the stored, audited list (PIM-BreakGlassAccounts.ps1).
# =============================================================================
if (-not (Get-Command Get-PimGovernedSettingState -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'PIM-GovernedSettings.ps1'))) { . (Join-Path $PSScriptRoot 'PIM-GovernedSettings.ps1') }

function Get-PimSafetyKnob {
    <#
      Resolve one safety knob: $global:<Name> -> the governed store (pim.Setting) -> $null (the caller's default).
      $false is a VALUE, not "unset" -- only $null / empty / whitespace fall through, or an explicit opt-OUT would be
      indistinguishable from no setting at all. A store value comes back in the shape the callers always read: a flag as
      [bool], a count as [int], a list as ';'-joined text. -EnvName is accepted for old callers and IGNORED: no knob is
      read from the environment (DATA-PIM-003).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Name, [string]$EnvName)
    $g = Get-Variable -Name $Name -Scope Global -ValueOnly -ErrorAction SilentlyContinue
    if ($null -ne $g -and "$g".Trim() -ne '') { return $g }
    if (-not (Get-Command Get-PimGovernedSettingState -ErrorAction SilentlyContinue)) { return $null }
    $d = Get-PimGovernedSettingDefinition -Key $Name
    if ($null -eq $d) { return $null }
    $st = $null
    try { $st = Get-PimGovernedSettingState -Key "$($d.key)" } catch { $st = $null }
    if ($null -eq $st) { return $null }
    $v = $st.value
    if ($null -eq $v) { return $null }
    if ("$($d.type)" -in @('ids', 'emails')) { $t = (@(@($v) | Where-Object { "$_".Trim() }) -join ';'); if ($t) { return $t }; return $null }
    return $v
}

# The complete knob inventory: the GLOBAL name a test may set, the governed KEY in pim.Setting, what it does.
# Test-PimSafetyKnobStoreBacked (tests/Test-PimSafetyKnobs.ps1) asserts that EVERY entry here is read from the store and
# NOT from the environment, so a knob cannot be added later with an environment channel.
function Get-PimSafetyKnobNames {
    [CmdletBinding()] param()
    @(
        @{ name = 'PIM_AccountDisableEnabled'; key = 'AccountDisableEnabled'; what = 'the account-disable opt-in/opt-out' }
        @{ name = 'PIM_DisableMaxCount';       key = 'DisableMaxCount';       what = 'G2 blast-radius cap (can only LOWER the limit set on the Guards page)' }
        # PIM 100.119 (owner 2026-10-13: counts only, "no percentage anywhere"): PIM_DisableMaxPercent IS GONE with the
        # percentage rule it set. Nothing reads it, so it is not listed -- a knob that does nothing is not advertised.
        @{ name = 'PIM_RemoveMaxCount';        key = 'RemoveMaxCount';        what = 'G4 universal removal budget (can only LOWER the limit set on the Guards page)' }
        # 71.22 -- PIM_RemoveUnmanagedAdmins IS GONE. It gated a capability that no longer
        # exists: PIM never disables an account merely because it is absent from the desired set
        # (operator, 2026-09-16). Nothing reads the knob, so listing it would advertise a switch
        # that does nothing -- and a switch that does nothing is how it comes back.
        @{ name = 'PIM_TestTenantIds';         key = 'TestTenantIds';         what = 'which tenants classify as test' }
        # DATA-PIM-003: PIM_BreakGlassAccounts / env PIM_BREAKGLASS_ACCOUNTS is gone as a knob -- the break-glass list is
        # pim.Settings['BreakGlassAccounts'] (maker-checker, audited); an env list is imported into it once by the updater.
        @{ name = 'PIM_AlertRecipient';        key = 'AlertRecipient';        what = 'who is paged when a guard trips' }
    )
}

# ---- environment class (operator decision: test vs protected) ----------------
# Refinement of the post-incident flat OFF-by-default (PR #76): a flat OFF blocks
# legitimate testing in true test tenants. We instead make the destructive feature
# flags ENVIRONMENT-AWARE while keeping the real (protected) tenant safe and the
# catastrophe guards (G1 empty-desired + G2 mass-disable breaker) ALWAYS ON.
#
#   env = test       -> the CONNECTED tenant id is in $global:PIM_TestTenantIds.
#                       Destructive features DEFAULT ON (operator is in a sandbox).
#   env = protected  -> anything else, INCLUDING the real internal tenant and an
#                       unknown/absent tenant id. Destructive features DEFAULT OFF.
#
# An EXPLICIT operator setting (true/false) on a feature flag ALWAYS overrides the
# env default in either direction. The env class only decides the DEFAULT used when
# the flag is left unset. Layer 1 (env=protected default OFF) + layer 2 (explicit
# opt-in still possible) + layer 3 (always-on breaker) make a silent real-tenant
# mass-disable impossible.

function Get-PimTestTenantIds {
    # The list of tenant ids classified as TEST (destructive default ON).
    #
    # SEC-02: this list used to SHIP with two real tenant GUIDs baked in. That is a leak
    # of real identifiers into a tree that is mirrored publicly (solution.publish.json has
    # publishReady:true), and worse, it is the list that decides where destructive features
    # default ON -- so the security posture of a deployment was set by a literal published
    # to the world. The real values now live only in `internal/` (stripped at publish) and
    # are supplied at runtime.
    #
    # The built-in default is now EMPTY, which is the fail-SAFE direction: with no list
    # configured, no tenant classifies as 'test', so Resolve-PimEnvironmentClass returns
    # 'protected' for everything and destructive features default OFF. A test tenant must
    # be named deliberately, never inherited from shipped source.
    #
    # Configured on Settings > Protection (pim.Setting 'TestTenantIds', DATA-PIM-003) or $global:PIM_TestTenantIds in-process (string or array;
    # comma/semicolon/whitespace separated).
    $v = Get-PimSafetyKnob -Name 'PIM_TestTenantIds'
    if ($null -eq $v) { return @() }
    $list = @()
    foreach ($x in @($v)) {
        if ($null -eq $x) { continue }
        foreach ($p in ("$x" -split '[,;\s]+')) { $t = "$p".Trim(); if ($t) { $list += $t.ToLowerInvariant() } }
    }
    return $list
}

function Resolve-PimEnvironmentClass {
    # Classify the CONNECTED tenant. Returns 'test' when its id is in the test-tenant
    # list, otherwise 'protected' (the SAFE default -- real tenant, unknown, or absent).
    # $TenantId override is for tests / explicit callers; otherwise the connected tenant
    # id is resolved the canonical way (Get-PimTenantId -> $global:/$env: -> $null).
    [CmdletBinding()]
    param([string]$TenantId = $null)
    $tid = $TenantId
    if (-not $tid) {
        if (Get-Command Get-PimTenantId -ErrorAction SilentlyContinue) { $tid = Get-PimTenantId }
        if (-not $tid) { $tid = "$($global:PIM_TenantId)" }
    }
    $tid = "$tid".Trim().ToLowerInvariant()
    if (-not $tid) { return 'protected' }            # unknown/absent -> safe default
    $testIds = @(Get-PimTestTenantIds | ForEach-Object { "$_".Trim().ToLowerInvariant() })
    if ($testIds -contains $tid) { return 'test' }
    return 'protected'
}

function Resolve-PimDestructiveFeatureDefault {
    # The env-driven DEFAULT for a destructive feature flag when the operator has NOT
    # set it explicitly. ON in a test tenant, OFF in a protected one. Pure boolean.
    [CmdletBinding()]
    param([string]$TenantId = $null)
    return ((Resolve-PimEnvironmentClass -TenantId $TenantId) -eq 'test')
}

function Test-PimExplicitFlagValue {
    # Interpret a possibly-set feature flag value. Returns:
    #   $true  -> explicitly truthy
    #   $false -> explicitly falsy
    #   $null  -> NOT explicitly set (null/empty/whitespace) => caller uses env default
    # Keeps the same truthy vocabulary used across the engine. PS 5.1-safe.
    [CmdletBinding()]
    param([object]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [bool]) { return [bool]$Value }
    $s = "$Value".Trim()
    if (-not $s) { return $null }
    $sl = $s.ToLowerInvariant()
    if ($sl -in @('1','true','yes','y','on','enable','enabled'))  { return $true }
    if ($sl -in @('0','false','no','n','off','disable','disabled')) { return $false }
    # any other non-empty string: treat as NOT a clear opt-in (safe), but it WAS set,
    # so honour it as falsy rather than silently flipping to the env default.
    return $false
}

# ---- tunables (safe defaults; override via $global:* or config) --------------
# These describe the maximum BLAST RADIUS a single run may disable. Conservative on
# purpose: a real offboarding disables a handful of accounts, never dozens/hundreds.
# IMP-01: the overrides below are CLAMPED. §22 states as a rule "Do NOT raise the caps or
# auto-enable the opt-in to 'make a run go through'" -- but until now nothing in code
# enforced it, so `$global:PIM_DisableMaxCount = 100000` silently neutered G2 while the
# guard still reported itself as active. A cap that can be raised without limit is not a
# circuit breaker, it is a suggestion. The ceilings are deliberately generous enough for
# any legitimate offboarding batch and far below "the whole tenant".
#
# PIM 100.119 (owner 2026-10-13: "drop the percentage in the guards and focus alone on amounts like 5" / "Approved,
# SuperAdmin sets them"): the breaker is a COUNT, and only a count -- the percentage dimension and its
# PIM_DisableMaxPercent knob are removed. The count is the limit a SuperAdmin sets on Operations > Guards
# (PIM-GuardLimits.ps1, pim.Settings 'GuardLimits', inside its floor and ceiling; default 3). The PIM_DisableMaxCount knob
# ($global: / the store, DATA-PIM-003) can still LOWER it and can no longer raise it: the people who may raise a
# limit are the tenant's SuperAdmins, on the page, audited -- not an environment variable.
# Every number below is a literal returned by a function, never a $script: variable (BUG-79-6b).
if (-not (Get-Command Get-PimGuardLimit -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'PIM-GuardLimits.ps1'))) { . (Join-Path $PSScriptRoot 'PIM-GuardLimits.ps1') }

# The DEFAULT is 3 (owner 2026-10-13, after the review; it was 5): a literal here and in the limit catalog.
function Get-PimDisableMaxCountDefault { 3 }

function Get-PimDisableMaxCount {
    # The cap: refuse a run that would disable MORE than this many accounts.
    # CmdletBinding so a caller can route/suppress the warning below (-WarningAction / -WarningVariable).
    [CmdletBinding()] param()
    # CODE REVIEW 2 (2026-10-13, owner decision 59): the number is the EFFECTIVE limit -- the same function GET /api/guards
    # shows (Get-PimGuardEffectiveLimit), so the page and the engine can never disagree. 0 stays possible (a full stop).
    if (Get-Command Get-PimGuardEffectiveLimit -ErrorAction SilentlyContinue) {
        $e = $null; try { $e = Get-PimGuardEffectiveLimit -GuardId 'engine.disable-guard' } catch { $e = $null }
        if ($e) {
            if ($e.ignored -and "$($e.note)") { Write-Warning ("PIM_DisableMaxCount: {0}. This setting can only lower the limit; a SuperAdmin raises it on Operations > Guards." -f $e.note) }
            return [int]$e.effective
        }
    }
    $lim = 3
    if (Get-Command Get-PimGuardLimit -ErrorAction SilentlyContinue) { try { $lim = [int](Get-PimGuardLimit -GuardId 'engine.disable-guard' -Fallback 3) } catch { $lim = 3 } }
    if ($lim -lt 1) { $lim = 3 }
    $v = Get-PimSafetyKnob -Name 'PIM_DisableMaxCount'      # SEC-07 / DATA-PIM-003: $global: then the store
    if ($null -ne $v -and "$v" -match '^\d+$') {
        $req = [int]$v
        if ($req -gt $lim) {
            Write-Warning ("PIM_DisableMaxCount={0} is above the limit of {1} set for the account-disable breaker -- IGNORED, {1} applies. This setting can only lower the limit; a SuperAdmin raises it on Operations > Guards." -f $req, $lim)
            return $lim
        }
        return $req
    }
    return $lim
}

function Test-PimAccountDisableEnabled {
    # GUARD 3 -- the opt-in, now ENVIRONMENT-AWARE.
    #   * An explicit -Override (tests / callers) ALWAYS wins.
    #   * Else an explicitly-set $global:PIM_AccountDisableEnabled (true/false) wins.
    #   * Else the ENV DEFAULT: ON in a test tenant, OFF in a protected one.
    # This keeps the real (protected) tenant OFF-by-default (layer 1) while letting a
    # true test tenant exercise the path without a manual flag -- and an operator can
    # still explicitly flip it either way (layer 2). The catastrophe guards (G1/G2)
    # remain ALWAYS ON regardless of env. $TenantId override is for tests.
    [CmdletBinding()]
    param([object]$Override = $null, [string]$TenantId = $null)
    if ($null -ne $Override) {
        $ov = Test-PimExplicitFlagValue -Value $Override
        if ($null -ne $ov) { return [bool]$ov }
    }
    # SEC-07 / DATA-PIM-003: $global: then the store (never the environment). Before SEC-07, an operator's explicit opt-OUT set on the
    # container app was accepted and silently ignored -- the env default decided instead.
    $explicit = Test-PimExplicitFlagValue -Value (Get-PimSafetyKnob -Name 'PIM_AccountDisableEnabled')
    if ($null -ne $explicit) { return [bool]$explicit }
    return [bool](Resolve-PimDestructiveFeatureDefault -TenantId $TenantId)
}

function Test-PimDesiredSetResolved {
    # GUARD 1 (input half) -- was the desired set POSITIVELY resolved? A disable may
    # proceed only against a desired set we are sure about. Returns $false when the set
    # is null, empty, or was flagged unresolved (a SQL read that errored). $Resolved is
    # the explicit "the read succeeded" signal the caller passes from Get-PimDesiredRows;
    # when omitted we fall back to "non-empty == resolved".
    [CmdletBinding()]
    param([object[]]$Desired = @(), [Nullable[bool]]$Resolved = $null)
    $count = @($Desired | Where-Object { $null -ne $_ }).Count
    if ($null -ne $Resolved -and -not $Resolved) { return $false }
    return ($count -gt 0)
}

function Test-PimMassDisableSafe {
    # GUARD 2 -- blast-radius check. Returns the decision object for a disable pass.
    #   abort  = $true  -> DO NOT disable anything this run (caller must skip ALL removes)
    #   reason = why
    # Trips when the proposed disable count exceeds the cap. PIM 100.119: a COUNT only -- the share of the scanned
    # population no longer decides anything (the owner's example: 2 of 3 is 67 % and says nothing about 2 being many).
    # -MaxPercent is still ACCEPTED so an older caller keeps binding, and is IGNORED.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][int]$ToDisable,   # how many accounts this run would disable
        [Parameter(Mandatory)][int]$Scanned,     # size of the scanned live population (reported, never a rule)
        [int]$MaxCount = -1,
        [double]$MaxPercent = -1
    )
    $wait = $false
    if ($MaxCount   -lt 0) { $MaxCount   = Get-PimDisableMaxCount; $wait = ($MaxCount -eq 0 -and (Test-PimGuardSettingsWait -GuardId 'engine.disable-guard')) }
    if ($ToDisable -le 0) {
        return [pscustomobject]@{ abort=$false; reason='nothing to disable'; toDisable=$ToDisable; scanned=$Scanned; maxCount=$MaxCount }
    }
    if ($wait) { return [pscustomobject]@{ abort=$true; reason=(Get-PimSettingsWaitText); toDisable=$ToDisable; scanned=$Scanned; maxCount=$MaxCount; settingsUnread=$true } }
    if ($ToDisable -gt $MaxCount) {
        return [pscustomobject]@{ abort=$true; reason=("would disable $ToDisable accounts (more than the limit of $MaxCount per run)"); toDisable=$ToDisable; scanned=$Scanned; maxCount=$MaxCount }
    }
    return [pscustomobject]@{ abort=$false; reason='within the limit'; toDisable=$ToDisable; scanned=$Scanned; maxCount=$MaxCount }
}

function Test-PimDisablePassAllowed {
    # The single decision the engine asks before APPLYING any account-disable removals.
    # Composes all three guards. Returns:
    #   { allowed=[bool]; abort=[bool]; reason; tripped=<which guard>; ...blast-radius fields }
    # allowed=$true ONLY when: the feature is opted in (G3) AND the desired set is
    # positively resolved (G1) AND the blast radius is within limits (G2). Otherwise the
    # WHOLE disable pass must be skipped -- never a partial mass-disable.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][int]$ToDisable,
        [Parameter(Mandatory)][int]$Scanned,
        [object[]]$Desired = @(),
        [Nullable[bool]]$DesiredResolved = $null,
        [object]$FeatureOverride = $null,
        [int]$MaxCount = -1,
        [double]$MaxPercent = -1,
        # BUG-03: the tenant the decision is made AGAINST. Previously this function had no
        # -TenantId at all, so it always resolved the tenant from Get-PimTenantId /
        # $global:PIM_TenantId while callers reported an environment class computed from
        # their OWN -TenantId. A sweep invoked with an explicit -TenantId could therefore
        # print environment=test while the guard had actually decided against the ambient
        # (or absent) tenant and applied the protected default -- a safety readout that
        # disagrees with the decision it describes. Forwarded to G3 below, and echoed back
        # as .tenantId/.environment so the caller reports the class the guard USED.
        [string]$TenantId = $null
    )
    $envUsed = if (Get-Command Resolve-PimEnvironmentClass -ErrorAction SilentlyContinue) { Resolve-PimEnvironmentClass -TenantId $TenantId } else { 'protected' }
    # G3: feature opt-in
    if (-not (Test-PimAccountDisableEnabled -Override $FeatureOverride -TenantId $TenantId)) {
        # SETTINGS-UNREAD-1: nobody switched it off, the switch itself could not be read. It waits like the limit below: no mail, nothing to release.
        if ($ToDisable -gt 0 -and $null -eq $FeatureOverride -and (Get-Command Test-PimGuardKnobUnread -ErrorAction SilentlyContinue) -and (Test-PimGuardKnobUnread -Name 'PIM_AccountDisableEnabled')) {
            return [pscustomobject]@{ allowed=$false; abort=$true; tripped='mass-disable'; reason=(Get-PimSettingsWaitText); toDisable=$ToDisable; scanned=$Scanned; maxCount=0; tenantId=$TenantId; environment=$envUsed; settingsUnread=$true }
        }
        return [pscustomobject]@{ allowed=$false; abort=$true; tripped='feature-off'; reason='account-disable is OFF (opt-in required: set PIM_AccountDisableEnabled)'; toDisable=$ToDisable; scanned=$Scanned; tenantId=$TenantId; environment=$envUsed }
    }
    # G1: positively-resolved, non-empty desired set
    if (-not (Test-PimDesiredSetResolved -Desired $Desired -Resolved $DesiredResolved)) {
        return [pscustomobject]@{ allowed=$false; abort=$true; tripped='empty-desired'; reason='desired set is empty/unresolved -- refusing to disable (a disable requires a positively-confirmed desired set)'; toDisable=$ToDisable; scanned=$Scanned; tenantId=$TenantId; environment=$envUsed }
    }
    # G2: blast radius -- a COUNT (PIM 100.119). -MaxPercent is accepted for older callers and ignored.
    $mass = Test-PimMassDisableSafe -ToDisable $ToDisable -Scanned $Scanned -MaxCount $MaxCount
    if ($mass.abort -and $mass.PSObject.Properties['settingsUnread']) {
        return [pscustomobject]@{ allowed=$false; abort=$true; tripped='mass-disable'; reason="$($mass.reason)"; toDisable=$ToDisable; scanned=$Scanned; maxCount=$mass.maxCount; tenantId=$TenantId; environment=$envUsed; settingsUnread=$true }
    }
    if ($mass.abort) {
        return [pscustomobject]@{ allowed=$false; abort=$true; tripped='mass-disable'; reason=("circuit breaker: " + $mass.reason); toDisable=$ToDisable; scanned=$Scanned; maxCount=$mass.maxCount; tenantId=$TenantId; environment=$envUsed }
    }
    return [pscustomobject]@{ allowed=$true; abort=$false; tripped=$null; reason='ok'; toDisable=$ToDisable; scanned=$Scanned; maxCount=$mass.maxCount; tenantId=$TenantId; environment=$envUsed }
}

# =============================================================================
# EXPLICIT per-row disables (v1 parity, operator 2026-09-12: "we cannot leave customers on
# pim v1 in a worse situation going to pim v2").
#
# The guards above were built for the INFERRED disable: "this live admin is not in my desired
# set, so disable it" -- the path that disabled 53 users on 2026-06-15. A row that SAYS
# AccountStatus=Disabled / Revoked, or carries a past AutoDisableDate, is a different thing: the
# operator asked for it, by name, on that row. v1 honoured it on every run with no opt-in, and a
# kill switch that is OFF by default is not a kill switch -- a revoked admin would stay usable.
#
# So an explicit disable keeps G1 (the desired set must be positively resolved) and G2's
# ABSOLUTE cap (a bulk "set AccountStatus" edit across many rows still trips it), but:
#   * G3 defaults ON for it. An EXPLICIT PIM_AccountDisableEnabled=false still wins (SEC-07: a
#     switch that can be ignored is not a switch), so an operator can still turn it off.
#   * G2 is a COUNT. (It used to have a percentage dimension that this path switched off: in an
#     8-admin tenant disabling ONE named admin is an eighth of the population and tripped it on
#     every run. PIM 100.119 removed the percentage from the breaker altogether.)
# =============================================================================
function Resolve-PimExplicitDisableOverride {
    # $true when the account-disable knob is UNSET (explicit per-row disables are on by
    # default); $null when the operator set it either way, so G3 reads their value.
    [CmdletBinding()] param()
    $explicit = Test-PimExplicitFlagValue -Value (Get-PimSafetyKnob -Name 'PIM_AccountDisableEnabled')
    if ($null -eq $explicit) { return $true }
    return $null
}

function Test-PimExplicitDisablePassAllowed {
    # The decision for a pass of EXPLICIT per-row disables (kill switch, offboarding). Same
    # return shape as Test-PimDisablePassAllowed -- it IS that function, with the two
    # differences documented above.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][int]$ToDisable,
        [Parameter(Mandatory)][int]$Scanned,
        [object[]]$Desired = @(),
        [Nullable[bool]]$DesiredResolved = $null,
        [int]$MaxCount = -1,
        [string]$TenantId = $null
    )
    return (Test-PimDisablePassAllowed -ToDisable $ToDisable -Scanned $Scanned -Desired $Desired -DesiredResolved $DesiredResolved `
                -FeatureOverride (Resolve-PimExplicitDisableOverride) -MaxCount $MaxCount -TenantId $TenantId)
}

# =============================================================================
# BUG-12 -- WHICH ACCOUNTS MAY THE ADMINS SCOPE EVEN CONSIDER?
#
# The root cause of the 2026-06-15 incident, still present until 2026-08-06: the
# Admins provider's GetLive was `/users` with NO filter -- the WHOLE tenant user
# population -- while GetDesired is the admin definitions. Measured on the live
# tenant: 79 users returned, of which 13 were admin accounts and 66 were ordinary
# users (59 enabled). So the provider asked "which of these 79 is not one of my 8
# admins?" and answered 71. The incident was closed with guards; the MODEL that
# produced it was not changed.
#
# The guards cannot fix this because they are blast-radius limiters, not
# correctness controls: a tenant with 50 users of which 47 are defined admins
# yields 3 removals -- under every threshold -- and disables 3 real people
# silently. Small tenants get the LEAST protection.
#
# The fix is to make an ordinary user impossible to classify as a removal:
# restrict the live population to ADMIN ACCOUNTS, by the naming convention the
# solution already owns (s17, config-driven, per-tenant overridable).
#
# FAILS CLOSED. If no admin naming prefix can be resolved we THROW rather than
# scanning everything -- an unfiltered fallback is exactly the defect. (Note the
# legacy Graph-module helper Get-PimAdminsFiltered does fall back to
# `Get-MgUser -All`; that fallback must never be copied here.)
# =============================================================================
# --- BUG-14 / IMP-39: break-glass, available to the ENGINE ---------------------------
# BUG-14: these existed only in PIM-ApprovalGate.ps1, which the REST engine does NOT load -- so the
# path that actually sets accountEnabled=$false had no break-glass exclusion at all.
# IMP-39 (§33.28): the list now lives in SQL (pim.Settings['BreakGlassAccounts'], unioned with the
# legacy global/env), and the ONE definition of Get-PimBreakGlassIdentifiers / Test-PimRowIsBreakGlass
# is PIM-BreakGlassAccounts.ps1. An unreadable store makes EVERY row read as break-glass (fail safe).
if (-not (Get-Command Get-PimBreakGlassAccountList -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'PIM-BreakGlassAccounts.ps1') }

function Get-PimUpnLocalPart {
    # BUG-13. The identity-bearing half of a UPN, lower-cased. Admin accounts are named
    # by convention (Admin-MOK-ID); the DOMAIN is a tenant detail, and a tenant
    # legitimately holds admins across several verified domains.
    [CmdletBinding()] param([string]$Upn)
    $s = "$Upn".Trim()
    if (-not $s) { return '' }
    $i = $s.IndexOf('@')
    if ($i -lt 0) { return $s.ToLowerInvariant() }
    return $s.Substring(0, $i).ToLowerInvariant()
}

function Select-PimDisableRemovals {
    <#
      BUG-13 + BUG-14 + 🔴 71.22. Classify a disable scope's proposed account removals.
      PURE. Returns @{ remove; breakGlass; unmanaged; attributable; reportOnly; reason }.

      🔴 71.22 -- `remove` IS ALWAYS EMPTY. PIM never disables a user account merely because
      it is absent from the desired set (operator, 2026-09-16: "i dont like flow 3 and that
      should be removed"). The three classes are now REPORTS, not decisions:
        * BREAK-GLASS (BUG-14) -- the account you reach for when everything else is locked
          out. By design absent from normal definitions, so it landed in the removal set.
        * ATTRIBUTABLE (BUG-13) -- the identity IS desired but the KEY did not match (a
          second verified domain). Matching is domain-independent (local part); anything
          still reported here is a key defect to fix.
        * UNMANAGED -- genuinely absent from the desired set. Reported so the operator can
          SEE it. Disabling it is a human decision, taken on the row itself
          (AccountStatus=Disabled, or an AutoDisableDate) -- never inferred from absence.

      Group and membership pruning is a DIFFERENT path and is unaffected: this function only
      ever saw ACCOUNTS (isAccountDisable scopes).
    #>
    [CmdletBinding()]
    param(
        [object[]]$Remove = @(),
        [object[]]$Desired = @(),
        [string]$UpnProperty = 'userPrincipalName'
    )
    $bg = @()
    if (Get-Command Get-PimBreakGlassIdentifiers -ErrorAction SilentlyContinue) { $bg = @(Get-PimBreakGlassIdentifiers) }

    # Desired identities, domain-independent.
    $desiredLocals = @{}
    $keyOf = [bool]((Get-Command Get-PimAdminRowKey -ErrorAction SilentlyContinue) -and (Get-Command Test-PimAdminRowIsCentral -ErrorAction SilentlyContinue))
    foreach ($d in @($Desired)) {
        if ($null -eq $d) { continue }
        # SAME-NAME-1: a shared administrator is only the account at its own address, never somebody else with that name
        if ($keyOf -and (Test-PimAdminRowIsCentral -Row $d)) { $lp = Get-PimAdminRowKey -Row $d; if ($lp) { $desiredLocals[$lp] = $true }; continue }
        foreach ($k in 'userPrincipalName','UserPrincipalName','UPN','upn','UserName','Username') {
            $p = $d.PSObject.Properties[$k]
            if ($p -and "$($p.Value)".Trim()) {
                $lp = Get-PimUpnLocalPart -Upn "$($p.Value)"
                if ($lp) { $desiredLocals[$lp] = $true }
            }
        }
    }
    # 🔴 71.22 -- "ABSENT FROM THE DESIRED SET" IS NO LONGER A REASON TO TOUCH AN ACCOUNT.
    # Operator, 2026-09-16: "i dont like flow 3 and that should be removed."
    # The MSP reading (2026-08-06) was that the desired set is AUTHORITATIVE, so an admin who
    # had left was SUPPOSED to be deprovisioned here -- which made "not in my CSV" a disable
    # instruction, guarded only by opt-in + breaker + budget. Every one of those guards is a
    # ceiling on how MANY accounts get disabled, not a check on WHETHER the reason is sound; a
    # partial read, a renamed domain or a half-loaded desired set all look identical to "they
    # left". The capability is REMOVED, not defaulted off, along with its PIM_RemoveUnmanagedAdmins
    # knob -- a knob is one config mistake away from being back on.
    # What remains is the REPORT: the run still says exactly which live admin accounts are not in
    # the desired set, because seeing them is useful. Acting on them is a human decision, made
    # through the row (AccountStatus / AutoDisableDate), which is flows 1 and 2 -- both untouched.
    # tests/Test-PimNoUnmanagedDisable.ps1 fails the suite if this path ever comes back.
    $keep = New-Object System.Collections.Generic.List[object]
    $bgHit = New-Object System.Collections.Generic.List[string]
    $unmanaged = New-Object System.Collections.Generic.List[string]
    $attributable = New-Object System.Collections.Generic.List[string]
    foreach ($r in @($Remove)) {
        if ($null -eq $r) { continue }
        $row = if ($r.PSObject.Properties['live'] -and $r.live) { $r.live } else { $r }
        $upn = "$($row.$UpnProperty)"
        if (-not $upn) { $upn = "$($r.key)" }

        # 1. BREAK-GLASS -- never removable, no override (BUG-14).
        if ($bg.Count -gt 0 -and (Test-PimRowIsBreakGlass -Row $row -Identifiers $bg)) { [void]$bgHit.Add($upn); continue }

        # 2. ATTRIBUTABLE to a desired row -- this account IS managed, so it must not be
        #    disabled at all. Reaching here means the diff keyed it as "not desired"
        #    while its identity IS desired: a key mismatch (BUG-13's shape, e.g. a second
        #    verified domain). Excluding it is the safe reading, and it is REPORTED
        #    because a key mismatch is a defect to fix, not a condition to live with.
        $lp = if ($keyOf) { Get-PimAdminRowKey -Row ([pscustomobject]@{ UserPrincipalName = $upn }) } else { Get-PimUpnLocalPart -Upn $upn }
        if ($desiredLocals.ContainsKey($lp)) { [void]$attributable.Add($upn); continue }

        # 3. UNMANAGED -- genuinely absent from the desired set. 71.21/71.22: REPORTED ONLY.
        #    It is never added to $keep, under any flag, in any mode, in any tenant.
        [void]$unmanaged.Add($upn)
    }
    # $keep can only ever be EMPTY now: branch 1 excludes break-glass, branch 2 excludes an
    # attributable key mismatch, branch 3 reports. It is still returned (rather than a bare @())
    # so the caller's shape is unchanged and a future branch cannot silently bypass this comment.
    return [pscustomobject]@{
        remove       = $keep.ToArray()
        breakGlass   = $bgHit.ToArray()
        unmanaged    = $unmanaged.ToArray()
        attributable = $attributable.ToArray()
        reportOnly   = $true
        reason       = ("{0} kept, {1} break-glass excluded, {2} attributable-to-desired excluded (key mismatch), {3} unmanaged REPORTED ONLY -- PIM never disables an account merely because it is absent from the desired set (71.22)" -f `
                        $keep.Count, $bgHit.Count, $attributable.Count, $unmanaged.Count)
    }
}

# IMP-33: the unmanaged-admin report functions live in their own file (the Manager loads ONLY that file -- loading this
# one there changed its offboard gate). Loaded here so every engine path that has the guard has the report too.
. (Join-Path $PSScriptRoot 'PIM-UnmanagedAdmins.ps1')

# ADMIN-NAME-MATCH-1: the entry parser (ConvertTo-PimAdminNameMatchEntry) lives in PIM-Naming.ps1, which the Manager loads for
# its Settings save check. Loaded here when the host has not, so the engine and the Manager judge an entry the same way.
if (-not (Get-Command ConvertTo-PimAdminNameMatchEntry -ErrorAction SilentlyContinue)) {
    $__pimNamingLibDg = Join-Path $PSScriptRoot 'PIM-Naming.ps1'
    if (Test-Path -LiteralPath $__pimNamingLibDg) { . $__pimNamingLibDg }
}

function Get-PimAdminNameMatchLiterals {
    <#
      ADMIN-NAME-MATCH-1 (owner 2026-11-10) -- PURE. The literals of the 'Recognised admin names' entries of one kind:
        -Kind start : 'Admin-*' and 'Admin-' (no *) -> 'Admin-'   (an entry starting with '-' is left out: no name starts so)
        -Kind end   : '*-a-id'                       -> '-a-id'
      A refused entry ('*', '**', 'a*b', '*-a-*', no text) is never returned -- it would mean listing every user (BUG-12).
    #>
    [CmdletBinding()] param([AllowNull()][object]$Entries, [Parameter(Mandatory)][ValidateSet('start', 'end')][string]$Kind)
    $list = if (Get-Command ConvertTo-PimAdminNameMatchList -ErrorAction SilentlyContinue) { @(ConvertTo-PimAdminNameMatchList -Entries $Entries) }
            elseif ($Entries -is [System.Collections.IDictionary]) { @($Entries.Values | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) }
            else { @(@($Entries) | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) }
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($s in $list) {
        if (Get-Command ConvertTo-PimAdminNameMatchEntry -ErrorAction SilentlyContinue) {
            $r = ConvertTo-PimAdminNameMatchEntry -Entry $s
            if (-not $r.ok -or $r.kind -ne $Kind) { continue }
            $lit = "$($r.literal)"
        } else {
            # PIM-Naming.ps1 absent: only today's plain starts are understood; anything with a * is left out (fail closed).
            if ($Kind -ne 'start' -or $s.Contains('*')) { continue }
            $lit = $s
        }
        if ($Kind -eq 'start' -and $lit.StartsWith('-')) { continue }
        if (-not $out.Contains($lit)) { [void]$out.Add($lit) }
    }
    return @($out.ToArray())
}

function Get-PimAdminAccountSuffixes {
    <#
      ADMIN-NAME-MATCH-1 -- PURE. The name ENDINGS that identify an admin account: the '*<ending>' entries of
      NamingConventions.AdminAccountPatterns, lower-cased, de-duplicated. These are the ONLY source of endings: nothing is
      derived from AdminAccountPattern (owner 2026-11-10). Empty when none is configured.
    #>
    [CmdletBinding()] param([object]$NamingConventions = $null)
    $nc = $NamingConventions; if (-not $nc) { $nc = $global:PIM_NamingConventions }
    if (-not $nc) { return @() }
    $pats = $null; try { $pats = $nc.AdminAccountPatterns } catch { $pats = $null }
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($l in @(Get-PimAdminNameMatchLiterals -Entries $pats -Kind 'end')) { $lc = "$l".ToLowerInvariant(); if (-not $out.Contains($lc)) { [void]$out.Add($lc) } }
    return @($out.ToArray())
}

function Get-PimAdminNameMatchIssues {
    # ADMIN-NAME-MATCH-1 -- PURE. What the engine ignores in the stored entries, and why: @{ refused = @(@{entry;reason}); warnings = @() }.
    [CmdletBinding()] param([object]$NamingConventions = $null)
    $nc = $NamingConventions; if (-not $nc) { $nc = $global:PIM_NamingConventions }
    if (-not $nc -or -not (Get-Command Test-PimAdminNameMatchEntries -ErrorAction SilentlyContinue)) { return @{ refused = @(); warnings = @() } }
    $pats = $null; try { $pats = $nc.AdminAccountPatterns } catch { $pats = $null }
    $t = Test-PimAdminNameMatchEntries -Entries $pats
    return @{ refused = @($t.refused); warnings = @($t.warnings) }
}

function Get-PimAdminSuffixUserQueries {
    <#
      ADMIN-NAME-MATCH-1 -- PURE. The Graph reads for the name ENDINGS: one endswith(userPrincipalName,'<ending>@<domain>')
      per ending x domain. endswith is an ADVANCED query, so each carries ConsistencyLevel: eventual and $count=true.
      No ending or no domain -> NO query (never a read without a filter: BUG-12 / the LEAN context).
      Returns @( @{ path; headers; suffix; domain } ).
    #>
    [CmdletBinding()] param([string[]]$Suffixes = @(), [string[]]$Domains = @(), [string]$Select = 'id,userPrincipalName')
    $out = New-Object System.Collections.Generic.List[object]
    $doms = @(@($Domains) | ForEach-Object { "$_".Trim().TrimStart('@').ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique)
    $sufs = @(@($Suffixes) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ -and -not $_.Contains('*') } | Select-Object -Unique)
    foreach ($s in $sufs) {
        foreach ($d in $doms) {
            $lit = ("$s@$d").Replace("'", "''")
            [void]$out.Add([pscustomobject]@{
                path    = "/users?`$select=$Select&`$filter=endswith(userPrincipalName,'$lit')&`$count=true"
                headers = @{ ConsistencyLevel = 'eventual' }
                suffix  = $s; domain = $d })
        }
    }
    return @($out.ToArray())
}

function Get-PimAdminAccountPrefixes {
    <#
      PURE. The UPN prefixes that identify an ADMIN account, from
      $global:PIM_NamingConventions.AdminAccountPatterns (string[] | hashtable |
      string) with AdminAccountPattern/HighPriv as legacy fallbacks. A pattern may
      be a template ('Admin-{Initial}{Platform}') -- we take the LITERAL HEAD up to
      the first '{', which is what a startswith filter can actually use.
      Returns a de-duplicated, lower-cased string[]; EMPTY when nothing is configured
      (the caller must treat empty as fail-closed, never as "match everything").
    #>
    [CmdletBinding()] param([object]$NamingConventions = $null)
    $nc = $NamingConventions; if (-not $nc) { $nc = $global:PIM_NamingConventions }
    $out = New-Object System.Collections.Generic.List[string]
    $add = {
        param($v)
        $s = "$v".Trim()
        if (-not $s) { return }
        $i = $s.IndexOf('{')
        if ($i -ge 0) { $s = $s.Substring(0, $i) }     # literal head of a template
        $s = $s.Trim()
        if (-not $s) { return }                        # a pure template ('{X}...') yields nothing
        $lc = $s.ToLowerInvariant()
        if (-not $out.Contains($lc)) { [void]$out.Add($lc) }
    }
    # 🔴 2026-09-20 -- RESOLVE {AdminWord} AND {AdminTypePrefix} BEFORE TAKING THE LITERAL HEAD.
    # Operator: "a customer must be able to choose any acronym for admin, like adm, admin, etc."
    # $add takes the head up to the first '{', so a fully tokenised pattern such as
    # '{AdminTypePrefix}{AdminWord}-{Initial}{Platform}' begins with '{' and contributed NOTHING --
    # the prefix list then fell back to the shipped literals ('Admin-', 'x-Admin', 'g-Admin').
    # For a customer using AdminWord='adm' that is the IMP-13 catastrophe in slow motion: their real
    # accounts are 'adm-mok-id', no prefix matches, the Admins provider's live set is empty, and every
    # admin is RE-CREATED on every tick -- silently accumulating unmanaged privileged accounts.
    # Expanding the two tokens we actually know turns that pattern into 'adm-' and 'x-adm-', which is
    # what a startswith filter needs. Unknown tokens ({Initial}, {Platform}) still end the head.
    $expand = {
        param($tpl)
        $t = "$tpl"
        if (-not $t.Trim()) { return @() }
        $word = 'Admin'
        try { if ("$($nc.AdminWord)".Trim()) { $word = "$($nc.AdminWord)".Trim() } } catch { }
        $t = $t.Replace('{AdminWord}', $word)
        if ($t -notmatch '\{AdminTypePrefix\}') { return @($t) }
        # One candidate per configured admin-type prefix ('' , 'x-', ...), so every type is matchable.
        $tp = $null
        try { $tp = $nc.AdminTypePrefixes } catch { $tp = $null }
        $vals = New-Object System.Collections.Generic.List[string]
        if ($tp -is [System.Collections.IDictionary]) { foreach ($v in $tp.Values) { [void]$vals.Add("$v") } }
        elseif ($tp -is [System.Management.Automation.PSCustomObject]) { foreach ($p in $tp.PSObject.Properties) { [void]$vals.Add("$($p.Value)") } }
        if (-not $vals.Count) { [void]$vals.Add('') }
        # 2026-09-21 (operator: "make sure i can use any variables here"): a prefix may itself carry tokens
        # ('adm-{TenantCommonName}-', '{AdminWord}-'). Expand the two we know AFTER inserting it, the way the name
        # generator does (Expand-PimNamePattern now repeats until stable). {TenantCommonName} only when it is SET:
        # blank, the generator collapses the '--' it leaves, and a head carrying '--' would match no real account --
        # leaving the token in place instead ends the head at '{', which is broader and therefore safe.
        $tcn = ''
        # the SAME cleaning the generator applies (ConvertTo-PimNamePart): spaces -> '-', keep [A-Za-z0-9.-]
        try { $tcn = (("$($nc.TenantCommonName)".Trim() -replace '\s+', '-') -replace '[^A-Za-z0-9.\-]', '') } catch { $tcn = '' }
        @($vals | ForEach-Object {
            $e = $t.Replace('{AdminTypePrefix}', "$_").Replace('{AdminWord}', $word)
            if ($tcn) { $e = [regex]::Replace($e, '\{TenantCommonName\}', $tcn, 'IgnoreCase') }
            $e -replace '--+', '-'
        })
    }
    if ($nc) {
        $pats = $null
        try { $pats = $nc.AdminAccountPatterns } catch { $pats = $null }
        # ADMIN-NAME-MATCH-1 (owner 2026-11-10): only the START entries ('Admin-*', or 'Admin-' without a *) are prefixes.
        # An ENDING ('*-a-id') is Get-PimAdminAccountSuffixes'; a refused entry ('*', 'a*b', '*-a-*') and a start that
        # begins with '-' (no account name can) contribute nothing here -- Get-PimAdminNameMatchIssues says why.
        foreach ($v in @(Get-PimAdminNameMatchLiterals -Entries $pats -Kind 'start')) { foreach ($e in (& $expand $v)) { & $add $e } }
        foreach ($k in 'AdminAccountPattern','AdminAccountPatternHighPriv') {
            try { if ("$($nc.$k)".Trim()) { foreach ($e in (& $expand $nc.$k)) { & $add $e } } } catch { }
        }
    }
    return $out.ToArray()
}

function Test-PimIsAdminAccountName {
    # PURE. Does this UPN/name look like an ADMIN account under the configured
    # prefixes? Empty prefix list => $false (fail closed), never $true.
    # ADMIN-NAME-MATCH-1 (owner 2026-11-10): -Suffixes = the '*<ending>' entries; the LOCAL part (before '@') must END with
    # one. -UseNamePatterns: a local part matching the admin name patterns (Test-PimAdminName) also counts. Each rule is a
    # literal starts-with / ends-with or a full-pattern regex match -- never a contains.
    [CmdletBinding()] param([string]$Name, [string[]]$Prefixes = @(), [string[]]$Suffixes = @(), [switch]$UseNamePatterns)
    $n = "$Name".Trim().ToLowerInvariant()
    if (-not $n) { return $false }
    foreach ($p in @($Prefixes)) {
        $pp = "$p".Trim().ToLowerInvariant()
        if ($pp -and $n.StartsWith($pp)) { return $true }
    }
    $local = $n; $at = $local.IndexOf('@'); if ($at -ge 0) { $local = $local.Substring(0, $at) }
    foreach ($s in @($Suffixes)) {
        $ss = "$s".Trim().ToLowerInvariant()
        # strictly longer than the ending: the ending alone is not a person's admin account.
        if ($ss -and $local.Length -gt $ss.Length -and $local.EndsWith($ss)) { return $true }
    }
    if ($UseNamePatterns -and $local -and (Get-Command Test-PimAdminName -ErrorAction SilentlyContinue) -and (Get-Command Get-PimNamingConvention -ErrorAction SilentlyContinue)) {
        # Test-PimAdminName answers TRUE when no pattern is configured ("nothing to enforce") -- that must not admit anyone here.
        $c = $null; try { $c = Get-PimNamingConvention } catch { $c = $null }
        if ($c -and ("$($c.AdminAccountPattern)".Trim() -or "$($c.AdminAccountPatternHighPriv)".Trim())) {
            try { if (Test-PimAdminName -Name $local) { return $true } } catch { }
        }
    }
    return $false
}

function Assert-PimAdminPopulationComparable {
    <#
      BUG-12's structural assertion: the two sides of the comparison must be drawn
      from the SAME population. Given the live rows the Admins scope will diff and
      the configured prefixes, returns @{ ok; offenders; reason }.
      An ordinary user in the LIVE set is a hard stop -- that is the incident shape.
    #>
    [CmdletBinding()]
    param([object[]]$Live = @(), [string[]]$Prefixes = @(), [string]$UpnProperty = 'userPrincipalName',
          # 🔴 2026-09-22 (operator: "you can not block admins due to different name pattern"). Accounts
          # a DESIRED ROW names are part of this population by definition -- PIM is already managing
          # them, by the store, not by what they are called. On a managed tenant those rows come from
          # the managing tenant and carry ITS naming, so without this the assertion would reject the very rows
          # the tenant was told to hold. It does NOT widen discovery: the caller passes only the UPNs
          # its desired set actually names, so an account no row asks for still cannot get in here.
          [string[]]$AlsoAllowed = @(),
          # ADMIN-NAME-MATCH-1 (owner 2026-11-10): accounts admitted by a '*<ending>' entry, and (with -UseNamePatterns) a
          # local part matching the admin name patterns. Same strictness: a literal end / full-pattern match, never a contains.
          [string[]]$Suffixes = @(), [switch]$UseNamePatterns)
    if (@($Prefixes | Where-Object { "$_".Trim() }).Count -eq 0 -and @($Suffixes | Where-Object { "$_".Trim() }).Count -eq 0) {
        return [pscustomobject]@{ ok=$false; offenders=@()
            reason='no admin naming prefix is configured -- refusing to treat the whole user population as admin candidates (set $global:PIM_NamingConventions.AdminAccountPatterns)' }
    }
    $allow = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
    foreach ($a in @($AlsoAllowed)) { if ("$a".Trim()) { [void]$allow.Add("$a".Trim()) } }
    $bad = New-Object System.Collections.Generic.List[string]
    foreach ($l in @($Live)) {
        if ($null -eq $l) { continue }
        $upn = "$($l.$UpnProperty)"
        if ($allow.Contains("$upn".Trim())) { continue }
        if (-not (Test-PimIsAdminAccountName -Name $upn -Prefixes $Prefixes -Suffixes $Suffixes -UseNamePatterns:$UseNamePatterns)) { [void]$bad.Add($upn) }
    }
    if ($bad.Count -gt 0) {
        return [pscustomobject]@{ ok=$false; offenders=$bad.ToArray()
            reason=("{0} non-admin account(s) reached the Admins scope's live set (e.g. {1}). Desired is admin definitions, so these would be classed as removals -- the 2026-06-15 incident shape. Refusing." -f $bad.Count, (($bad | Select-Object -First 3) -join ', ')) }
    }
    return [pscustomobject]@{ ok=$true; offenders=@(); reason='live set contains only admin accounts' }
}

# =============================================================================
# G4 -- UNIVERSAL REMOVAL BUDGET (operator directive 2026-08-06)
#
# The existing breaker (G1/G2/G3) guards ONE path: providers flagged isAccountDisable,
# i.e. Admins. Nothing capped removals anywhere else -- a -Prune on RolesAUs,
# GroupMembers or AzRes could remove EVERY live row (BUG-11), and the offboarding
# delete / group-retirement paths had no ceiling at all.
#
# BUG-12 is why a per-scope ceiling matters even when the desired set is "correct": the
# Admins provider compares the WHOLE user population against the admin definitions, so
# a legitimate-looking config can still classify real users as removals.
#
# This gate is DELIBERATELY DIFFERENT from the others:
#   * ALWAYS ON -- not opt-in, not environment-aware. It applies in a test tenant too.
#   * applies to EVERY scope's remove set and to the delete paths, not just disable.
#   * its limit is a COUNT, default 5, that only a SuperAdmin changes (Operations > Guards, inside
#     a floor and a ceiling). An environment setting may lower it and can never raise it, the
#     same lesson as IMP-01 (an override that can neuter the guard is not a guard).
# A trip DROPS the whole remove set for that scope -- never a partial removal -- and
# ALERTS by email, because the operator's instruction was that this must be noticed.
# PIM 100.119 (owner 2026-10-13): two ways past it, both for an EXACT LIST, both a SuperAdmin of the tenant, both recorded:
#   * the list is approved when it is COMMITTED (the commit popup) -- the run applies exactly those items without counting
#     them against the budget, whatever their number (Resolve-PimRemoveBudgetApproval, PIM-GuardRelease.ps1);
#   * a plan the run already holds is RELEASED on Operations > Guards for one run or until <= 24 h (plan hash).
# The ceiling of 50 on a release is gone: what is approved is the list itself, not a number.
# THE BUDGET ITSELF is the limit a SuperAdmin sets on Operations > Guards (PIM-GuardLimits.ps1, pim.Settings 'GuardLimits',
# inside its floor and ceiling; default 5). The PIM_RemoveMaxCount knob ($global: / the store, DATA-PIM-003) can only LOWER it.
# Every number is a literal returned by a function, never a $script: variable (BUG-79-6b).
# =============================================================================
function Get-PimRemoveBudgetDefault { 5 }

function Get-PimRemoveBudget {
    # The max removals/deletes allowed in ONE scope pass: the limit set on the Guards page (default 5). The knob can
    # lower it for this process; a knob above the limit is ignored and warned about (IMP-01's lesson).
    [CmdletBinding()] param()
    # CODE REVIEW 2 (2026-10-13, owner decision 59): the EFFECTIVE limit, the same number GET /api/guards shows.
    if (Get-Command Get-PimGuardEffectiveLimit -ErrorAction SilentlyContinue) {
        $e = $null; try { $e = Get-PimGuardEffectiveLimit -GuardId 'engine.remove-budget' } catch { $e = $null }
        if ($e) {
            if ($e.ignored -and "$($e.note)") { Write-Warning ("PIM_RemoveMaxCount: {0}. This setting can only lower the budget; a SuperAdmin raises it on Operations > Guards." -f $e.note) }
            return [int]$e.effective
        }
    }
    $lim = 5
    if (Get-Command Get-PimGuardLimit -ErrorAction SilentlyContinue) { try { $lim = [int](Get-PimGuardLimit -GuardId 'engine.remove-budget' -Fallback 5) } catch { $lim = 5 } }
    if ($lim -lt 1) { $lim = 5 }
    $req = Get-PimSafetyKnob -Name 'PIM_RemoveMaxCount'     # SEC-07 / DATA-PIM-003: $global: then the store
    if ($null -eq $req -or "$req".Trim() -eq '') { return $lim }
    $n = 0
    if (-not [int]::TryParse("$req".Trim(), [ref]$n)) { return $lim }
    if ($n -lt 0) { return 0 }
    if ($n -gt $lim) {
        Write-Warning ("PIM_RemoveMaxCount={0} is above the removal budget of {1} -- IGNORED, {1} applies. This setting can only lower the budget; a SuperAdmin raises it on Operations > Guards." -f $n, $lim)
        return $lim
    }
    return $n
}

function Get-PimRemoveBudgetWayThrough {
    <#
      PURE. How a held removal of -Scope gets through, in the words of what is really possible there (PIM 100.117 found the
      mail sending people to a release that did not exist for group deletion):
        kind 'commit+release'  the engine's remove pass and group deletion: approved at commit, or released on the Guards page
        kind 'batches'         a path with no approval of a list (the offboarding pass, a group DELETE from the queue)
      @{ kind; mail (HTML-safe sentence); todo (plain); action (plain, for the guard record) }.
    #>
    param([string]$Scope = '', [int]$Budget = 5)
    $s = "$Scope".Trim()
    # CODE REVIEW 2 FIXES 2026-10-13 (owner decision 60): the offboarding pass, a group DELETE from the queue and a managed
    # tenant's retractions now record a REAL hold -- released by a SuperAdmin on Operations > Guards, for exactly that list.
    if ($s -in @('AdminOffboarding', 'GroupDelete', 'TakeBack', 'ActiveDirectory', 'ActiveDirectoryServers') -or $s -like 'Downlink-*') {
        $what = switch -Wildcard ($s) { 'AdminOffboarding' { 'offboardings' } 'GroupDelete' { 'group deletes' } 'TakeBack' { 'rights that are taken back' } 'ActiveDirectory*' { 'people who would be taken out of Active Directory groups' } default { 'rows the managing tenant stopped sending' } }
        $mail = ("Let a SuperAdmin approve exactly this list: open Operations &gt; Guards, read the held {0} and release that plan -- the next run applies exactly those, whatever their number. Nothing is applied before that." -f $what)
        return [pscustomobject]@{ kind = 'release'; mail = $mail; todo = ("Read the held {0} on Operations > Guards and let a SuperAdmin release exactly that plan" -f $what)
                                  action = ("Open Operations > Guards: a SuperAdmin reads the held {0} and releases exactly that plan for one run." -f $what) }
    }
    $what = if ($s -eq 'GroupRetirement') { 'groups' } else { 'removals' }
    $mail = ("Apply them in batches of at most {1}, or let a SuperAdmin approve exactly this list: open Operations &gt; Guards, read the held {0} and release that plan for one run -- " +
             "the next run then applies exactly those, whatever their number. The next time, approve the list when you commit it: " +
             "Review &amp; commit asks a SuperAdmin for it and the run does not hold it.") -f $what, $Budget
    $todo = ("Read the held items on Operations > Guards and let a SuperAdmin release exactly that plan for one run, or apply them in batches of at most {0}" -f $Budget)
    $action = ("Open Operations > Guards: a SuperAdmin reads the held {0} and releases exactly that plan for one run. A list approved at commit (Review & commit) is not held." -f $what)
    return [pscustomobject]@{ kind = 'commit+release'; mail = $mail; todo = $todo; action = $action }
}

function Test-PimRemoveBudgetAllowed {
    <#
      G4. Is a removal/delete pass of $ToRemove items allowed in scope $Scope?
      PURE + always-on. Returns the same decision shape as the disable guard so callers
      and tests treat them alike.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][int]$ToRemove,
        [string]$Scope = '',
        [int]$Scanned = 0,
        [string]$Operation = 'remove',
        # WHAT the removals are, so the alert can say it (operator 2026-09-20: the mail read as though the
        # engine had decided to delete things by itself). Optional: 0/0 keeps the old generic wording.
        [int]$TypeChanges = 0,
        [int]$RemoveRows = 0
    )
    $budget = Get-PimRemoveBudget
    if ($ToRemove -le 0) {
        return [pscustomobject]@{ allowed=$true; abort=$false; tripped=$null; reason='nothing to remove'
                                  toRemove=$ToRemove; budget=$budget; scope=$Scope; operation=$Operation; scanned=$Scanned
                                  typeChanges=$TypeChanges; removeRows=$RemoveRows }
    }
    if ($ToRemove -gt $budget -and $budget -eq 0 -and (Test-PimGuardSettingsWait -GuardId 'engine.remove-budget')) {
        return [pscustomobject]@{ allowed=$false; abort=$true; tripped='remove-budget'; reason=(Get-PimSettingsWaitText); settingsUnread=$true
            toRemove=$ToRemove; budget=$budget; scope=$Scope; operation=$Operation; scanned=$Scanned
            typeChanges=$TypeChanges; removeRows=$RemoveRows }
    }
    if ($ToRemove -gt $budget) {
        return [pscustomobject]@{ allowed=$false; abort=$true; tripped='remove-budget'
            reason=("{0} would {1} {2} item(s) in scope '{3}' -- over the removal budget of {4}. Dropping ALL removals for this scope (never a partial mass-removal)." -f 'engine', $Operation, $ToRemove, $Scope, $budget)
            toRemove=$ToRemove; budget=$budget; scope=$Scope; operation=$Operation; scanned=$Scanned
            typeChanges=$TypeChanges; removeRows=$RemoveRows }
    }
    return [pscustomobject]@{ allowed=$true; abort=$false; tripped=$null
        reason=("{0} {1} item(s) is within the removal budget of {2}" -f $Operation, $ToRemove, $budget)
        toRemove=$ToRemove; budget=$budget; scope=$Scope; operation=$Operation; scanned=$Scanned
        typeChanges=$TypeChanges; removeRows=$RemoveRows }
}

# =============================================================================
# 🔴 BUG-184 (§33.28) -- THE THREE SAFETY ALERTS WERE NEVER SENT.
# The removal-budget trip, the account-disable circuit breaker and the policy mass-change HOLD all
# called `Send-PimNotifyMail -Type 'alert'`. There is no 'alert' template -- only 'alert-notice' -- so
# every send returned { sent=$false; reason="no template 'alert'" }, the result was piped to Out-Null,
# and the budget path then printed "alert emailed to <x>" anyway. The token names (Subject/Body) did
# not match the template's either (AlertTitle/AlertDetail/...).
# ONE sender for all three now: the real template, the template's own tokens, the result READ, and a
# failed or impossible send REPORTED as such -- never "emailed" unless it was.
# Recipients: the PIM_AlertRecipient knob (';'/',' list) UNION the Manager's Alerting recipients
# (pim.Settings['Alerting'], the same list the job-failure alert uses), so an environment configured
# only in the Manager is paged too.
# =============================================================================
function Get-PimSafetyAlertRecipients {
    # -Unread: a [ref] that gets the reason when the list set on the page could not be read
    [CmdletBinding()] param([AllowNull()][ref]$Unread)
    $out = New-Object System.Collections.Generic.List[string]
    $add = { param($v) $t = "$v".Trim(); if ($t -and -not (@($out) | Where-Object { $_ -ieq $t })) { $out.Add($t) } }
    foreach ($x in ("$(Get-PimSafetyKnob -Name 'PIM_AlertRecipient')" -split '[|;,]')) { & $add $x }   # SEC-07: one reader
    if (Get-Command Get-PimJobAlertingConfig -ErrorAction SilentlyContinue) {
        try { $cfg = Get-PimJobAlertingConfig; foreach ($x in @($cfg.recipients)) { & $add $x }; if ("$($cfg.unread)".Trim()) { throw "$($cfg.unread)" } }
        catch { if ($Unread) { $Unread.Value = "$($_.Exception.Message)" }
             Write-Warning "[engine] the Manager's alert recipients (pim.Settings['Alerting']) could not be read: $($_.Exception.Message)" }
    }
    return $out.ToArray()
}

function Send-PimSafetyAlert {
    <#
      Send one safety alert through the 'alert-notice' template to every configured recipient.
      NEVER throws (a failed alert must never mask the safe outcome it reports). Returns
        @{ status = sent|partial|failed|no-recipient|no-mailer|debounced; sent; recipients; failures; detail }
      and says on the console exactly which of those happened. -SwallowScope names the IMP-03 scope a
      failure is recorded under, so each caller keeps its own.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)][string]$Detail,
        [string]$Event = 'engine-failure',
        [string]$Tab = 'jobs',
        [string]$SwallowScope = 'safety-alert-mail',
        [int]$DebounceMinutes = 60,
        # The one-line verdict, and what the reader should DO. Optional: both default (see the tokens below).
        [string]$Headline = '',
        [string]$Action = '',
        # §79.14: files for every recipient -- @{ name; contentType; bytes } (the CAB workbook of a policy hold).
        [object[]]$Attachments = @(),
        # PIM 100.105: the alert table's own rows (plain text): who acts, the status ("Held back" only when the caller says a
        # safety check paused a change on purpose), the problem and what to do. Empty = the mail's safe default. Labels in
        # the mail only -- what the guard blocks or holds is decided elsewhere.
        [string]$Who = '', [string]$Status = '', [string]$Problem = '', [string]$Todo = '', [object[]]$Findings = @(),
        # the answer to "Was anything changed?"; empty = the mail's own answer
        [string]$Changed = '',
        # more addresses than the alert recipients (each once): the SuperAdmins, when only they can act
        [string[]]$AlsoTo = @()
    )
    $res = [ordered]@{ status = ''; sent = 0; recipients = @(); failures = @(); detail = ''; unread = $false }
    try {
        $listUnread = ''
        $to = @(Get-PimSafetyAlertRecipients -Unread ([ref]$listUnread))
        foreach ($x in @($AlsoTo)) { $x = "$x".Trim(); if ($x -and -not @($to | Where-Object { "$_" -ieq $x }).Count) { $to += $x } }
        $cs = $null; $key = $null; $toAdmins = $false
        if (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue) { try { $cs = Get-PimSqlSettingsConnectionString } catch { $cs = $null } }
        # ALERT-FINDS-SOMEBODY-1: what a safety check held back is always serious: nobody set = the SuperAdmins get it
        if (-not $to.Count -and (Get-Command Get-PimAlertReceivers -ErrorAction SilentlyContinue)) {
            $w = Get-PimAlertReceivers -Unread $listUnread -Serious -Key (Get-PimAlertDedupeKey -Event $Event -Title $Title -Detail $Detail) -ConnectionString "$cs"
            $to = @($w.to); $toAdmins = [bool]$w.superAdmins
            if (-not $to.Count) {
                $res.unread = "$($w.reason)".StartsWith((Get-PimAlertListUnreadText))
                if ($cs -and -not $w.known) {
                    try { [void](Write-PimAlertFeedSql -ConnectionString $cs -Record (New-PimAlertRecord -Event $Event -Title $Title -Detail $Detail -LinkTab $Tab -SendResult @{ fired = $true; sent = 0; recipients = @(); reason = "$($w.reason)"; failed = $true } -Instance 'engine')) }
                    catch { Write-Warning "[engine] safety alert '$Title' reached nobody, and that could not be recorded in the alert feed ($($_.Exception.Message))." }
                }
            }
        }
        $res.recipients = $to
        if (-not $to.Count) {
            $res.status = $(if ($res.unread) { 'failed' } else { 'no-recipient' })
            $res.detail = $(if ($res.unread) { "$(Get-PimAlertListUnreadText) ($listUnread), so '$Title' is NOT emailed yet" } else { "NO alert recipient is configured (PIM_AlertRecipient, or Manager > Alerting recipients) -- '$Title' could NOT be emailed" })
            try { Write-Host "  [engine] $($res.detail)" -ForegroundColor Red } catch { }
            return [pscustomobject]$res
        }
        if (-not (Get-Command Send-PimNotifyMail -ErrorAction SilentlyContinue)) {
            $res.status = 'no-mailer'
            $res.detail = "the mail sender is not loaded in this runtime -- '$Title' was NOT emailed to $($to -join ', ')"
            try { Write-Host "  [engine] $($res.detail)" -ForegroundColor Red } catch { }
            if (Get-Command Write-PimSwallowed -ErrorAction SilentlyContinue) {
                Write-PimSwallowed -Scope $SwallowScope -ErrorRecord $null -Consequence "the safety alert '$Title' was NOT sent (no mail sender loaded) -- nobody is being paged for this trip"
            }
            return [pscustomobject]$res
        }
        # Debounce against the shared alert feed, so a breaker that stays tripped does not mail every tick. ALERT-NOT-TWICE-1: who was refused is still tried again.
        $turn = $null; $had = @(); $meant = $to
        if ($DebounceMinutes -gt 0 -and $cs -and (Get-Command Get-PimAlertTurn -ErrorAction SilentlyContinue) -and
            (Get-Command Read-PimAlertFeedSql -ErrorAction SilentlyContinue) -and (Get-Command Get-PimAlertDedupeKey -ErrorAction SilentlyContinue)) {
            try {
                $key = Get-PimAlertDedupeKey -Event $Event -Title $Title -Detail $Detail
                $turn = Get-PimAlertTurn -ConnectionString $cs -Key $key -To $to -DebounceMinutes $DebounceMinutes
                if ($turn.nothing) {
                    $res.status = 'debounced'
                    $res.detail = "'$Title' was already alerted within the last $DebounceMinutes minute(s) -- not re-sent"
                    try { Write-Host "  [engine] $($res.detail)" -ForegroundColor DarkYellow } catch { }
                    return [pscustomobject]$res
                }
                $had = @($turn.had); $to = @($turn.to); $meant = @($had) + @($turn.tell) + @($to)
            } catch { $turn = $null }
        }
        $tokens = @{
            AlertTitle  = $Title
            AlertEvent  = $Event
            AlertDetail = $Detail
            AlertTab    = $Tab
            # MAIL-1: never "this tenant" -- the environment's own name (operator: "i cannot see which tenant it is")
            TenantName  = $(if (Get-Command Get-PimMailEnvironmentInfo -ErrorAction SilentlyContinue) { "$((Get-PimMailEnvironmentInfo).name)" } elseif ("$($global:PIM_TenantName)".Trim()) { "$($global:PIM_TenantName)" } else { "$($global:PIM_TenantId)" })
            Instance    = 'engine'
            WhenUtc     = [datetime]::UtcNow.ToString('yyyy-MM-dd HH:mm:ss') + ' UTC'
            # The verdict and the next step, kept OUT of the detail so the reader gets them first.
            # Defaulted here so every existing caller keeps working without passing them.
            AlertHeadline = $(if ("$Headline".Trim()) { "$Headline" } else { 'PIM Manager raised an alert.' })
            AlertAction   = $(if ("$Action".Trim()) { "$Action" } else { "Open the PIM Manager and review the $Tab view." })
            # PIM 100.105: the four words of the alert table and its findings
            AlertWho = "$Who"; AlertStatus = "$Status"; AlertProblem = "$Problem"; AlertTodo = "$Todo"; AlertFindings = @($Findings)
        }
        if ("$Changed".Trim()) { $tokens['AlertChanged'] = "$Changed" }
        $fails = New-Object System.Collections.Generic.List[string]
        $isHold = { param($x) (Get-Command Test-PimMailHoldReason -ErrorAction SilentlyContinue) -and (Test-PimMailHoldReason -Reason ("$x" -replace '^[^:]*:\s*', '')) }
        $isOpen = { param($x) (Get-Command Test-PimMailNotKnown -ErrorAction SilentlyContinue) -and (Test-PimMailNotKnown -Reason "$x") }
        if ($turn) { foreach ($r in $turn.tell) { $fails.Add("${r}: $(Get-PimMailNotKnownText)") } }
        $now = $to; $asked = $toAdmins -or ($turn -and ($turn.recorded -or $had.Count)); $say = @{}   # somebody has it already = the SuperAdmins need not step in
        while ($true) {
          foreach ($r in $now) {
            $why = ''; $ok = $false
            if ($turn) { $say["$r"] = 'asked'; Set-PimAlertReceipt -ConnectionString $cs -Key $key -Say $say; $say = @{} }
            try {
                $m = Send-PimNotifyMail -Type 'alert-notice' -Tokens $tokens -Recipient $r -Attachments @($Attachments)
                $ok = $false
                if ($m -is [hashtable]) { $ok = [bool]$m['sent']; $why = "$($m['reason'])" }
                elseif ($m -and $m.PSObject.Properties['sent']) { $ok = [bool]$m.sent; $why = "$($m.reason)" }
                else { $why = 'the mail sender returned no result' }
                if ($ok) { $res.sent++ } else { $fails.Add("${r}: $(if ($why) { $why } else { 'not sent' })") }
            } catch { $why = "$($_.Exception.Message)"; $fails.Add("${r}: $why") }
            $say["$r"] = $(if ($ok) { 'got' } elseif (& $isOpen $why) { 'open' } else { 'no' })
          }
          # ALERT-FINDS-SOMEBODY-1: everybody who is set was refused (they have left, the address is wrong) = the SuperAdmins get it
          if ($asked -or $res.sent -or @($fails | Where-Object { (& $isHold $_) -or (& $isOpen $_) }).Count -or -not (Get-Command Get-PimAlertSuperAdmins -ErrorAction SilentlyContinue)) { break }
          $asked = $true
          $now = @((Get-PimAlertSuperAdmins -ConnectionString "$cs" -Except $to).to)
          if (-not $now.Count) { break }
          $to = @($to) + $now; $meant = @($meant) + $now; $toAdmins = $true
        }
        $res.recipients = $meant
        if ($turn -and $say.Count) { Set-PimAlertReceipt -ConnectionString $cs -Key $key -Say $say }
        $res.failures = $fails.ToArray()
        if ($turn -and -not $res.sent -and -not $turn.tell.Count -and ($turn.recorded -or -not $to.Count)) {
            # nothing new to tell: the list has it already, or everybody has the mail and only the list still has to say so
            $res.status = 'debounced'; $res.detail = "'$Title' was already alerted within the last $DebounceMinutes minute(s)$(if ($fails.Count) { ", and still NOT delivered to: $($fails -join '; ')" })"
            try { Write-Host "  [engine] $($res.detail)" -ForegroundColor DarkYellow } catch { }
            if (-not $had.Count) { Set-PimAlertReceipt -ConnectionString $cs -Key $key -Done; return [pscustomobject]$res }
        }
        elseif (($res.sent -or $had.Count) -and -not $fails.Count) { $res.status = 'sent' } elseif ($res.sent -or $had.Count) { $res.status = 'partial' } else { $res.status = 'failed' }
        if ($res.sent) { try { Write-Host ("  [engine] safety alert emailed to {0} of {1} recipient(s)" -f $res.sent, $meant.Count) -ForegroundColor Yellow } catch { } }
        if ($fails.Count -and $res.status -ne 'debounced') {
            $res.detail = "safety alert '$Title' was NOT sent to: " + ($fails -join '; ')
            try { Write-Host "  [engine] $($res.detail)" -ForegroundColor Red } catch { }
            try { Write-Warning $res.detail } catch { }
            if (Get-Command Write-PimSwallowed -ErrorAction SilentlyContinue) {
                $cons = if ($res.sent + $had.Count) { "the safety alert '$Title' reached only $($res.sent + $had.Count) of $($meant.Count) recipient(s)" } else { "the safety alert '$Title' was NOT sent -- nobody is being paged for this trip" }
                Write-PimSwallowed -Scope $SwallowScope -ErrorRecord $null -Consequence ($cons + ' (' + ($fails -join '; ') + ')')
            }
        }
        # Record it in the shared alert feed (the proof, and what the debounce reads next tick).
        if ($cs -and (Get-Command New-PimAlertRecord -ErrorAction SilentlyContinue) -and (Get-Command Write-PimAlertFeedSql -ErrorAction SilentlyContinue)) {
            try {
                # Nothing delivered for a real fault (not a deliberate mail hold) = 'failed': the debounce then lets the
                # next tick try again instead of reading this attempt as "already alerted".
                # Not known whether one of them has it = not tried again either: that could be the second mail.
                $refused = @($fails | Where-Object { -not (& $isHold $_) -and -not (& $isOpen $_) } | ForEach-Object { ("$_" -split ': ', 2)[0] })
                $realFail = $refused.Count; if (@($fails | Where-Object { & $isOpen $_ }).Count) { $realFail = 0 }
                $sr = [ordered]@{ event = $Event; fired = $true; sent = $res.sent + $had.Count; recipients = @($meant); reason = ($fails -join '; '); refused = $refused; toSuperAdmins = ($toAdmins -and $res.sent + $had.Count -gt 0); failed = ($res.sent + $had.Count -eq 0 -and $realFail -gt 0) }
                [void](Write-PimAlertFeedSql -ConnectionString $cs -Record (New-PimAlertRecord -Event $Event -Title $Title -Detail $Detail -LinkTab $Tab -SendResult $sr -Instance 'engine'))
                if ($turn) { Set-PimAlertReceipt -ConnectionString $cs -Key $key -Done }
            } catch { Write-Warning "[engine] safety alert '$Title' was raised but NOT recorded in the alert feed ($($_.Exception.Message))." }
        }
    } catch {
        $res.status = 'failed'; $res.detail = "safety alert '$Title' failed: $($_.Exception.Message)"
        try { Write-Warning $res.detail } catch { }
        if (Get-Command Write-PimSwallowed -ErrorAction SilentlyContinue) {
            Write-PimSwallowed -Scope $SwallowScope -ErrorRecord $_ -Consequence "the safety alert '$Title' was NOT sent -- nobody is being paged for this trip"
        }
    }
    return [pscustomobject]$res
}


function Write-PimRemoveBudgetAlert {
    # Loud + EMAILED alert when G4 trips. NEVER throws (an alert failure must not mask the
    # abort). The recipient is CONFIGURED, never hardcoded: a real address in shipped
    # source is exactly what SEC-05 removed. Set $global:PIM_AlertRecipient (or
    # Settings > Protection, pim.Setting 'AlertRecipient'), or the Manager's Alerting recipients.
    # BUG-184: sent through Send-PimSafetyAlert ('alert-notice', result READ) -- the console says
    # "emailed" only when a mail actually went out. -PassThru returns the send result.
    # -PlanOnly: the run is a PLAN / verify (-WhatIf), which removes nothing whatever the budget says. It is
    # logged as a plan finding and NEITHER audited as a trip NOR mailed. Incident 2026-09-18: once BUG-184 made
    # these alerts really send, the read-only convergence check mailed "engine-failure: REMOVAL BUDGET tripped"
    # on every full plan, although nothing had been, or could be, removed.
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Decision, [switch]$PassThru, [switch]$PlanOnly)
    if ($PlanOnly) {
        $pm = ("[engine] PLAN ONLY -- scope '{0}': {1} live item(s) are not in the desired set (budget {2}). This run removes nothing; no alert is sent for a plan." -f `
                $Decision.scope, $Decision.toRemove, $Decision.budget)
        try { Write-Host $pm -ForegroundColor DarkYellow } catch { }
        if ($PassThru) { return [pscustomobject]@{ sent = $false; skipped = $true; reason = 'plan-only run: nothing is removed, so no alert' } }
        return
    }
    if ($Decision.PSObject.Properties['settingsUnread']) {
        Write-PimSettingsWait -Area "$($Decision.scope)"
        if ($PassThru) { return [pscustomobject]@{ sent = $false; skipped = $true; reason = (Get-PimSettingsWaitText) } }
        return
    }
    $msg = ("[engine] REMOVAL BUDGET EXCEEDED in scope '{0}': {1} would {2} {3} item(s), budget {4}. Removed NOTHING in this scope." -f `
            $Decision.scope, 'the engine', $Decision.operation, $Decision.toRemove, $Decision.budget)
    try { Write-Host $msg -ForegroundColor Red } catch { }
    try { Write-Warning $msg } catch { }
    # 🔑 2026-09-20 (operator: "text is wrong (budget ??) confusing") -- WHAT THE MAIL SAYS.
    # The old mail was the console line verbatim, plus the same two numbers again:
    #   "the engine would remove 9 item(s), budget 5. Removed NOTHING in this scope. Scanned: 247.
    #    Budget: 5. Nothing was removed. Investigate the desired set before re-running."
    # Three faults, all of which made a SAFE outcome read as a dangerous one:
    #   1. "budget" is an internal term. Nothing told the reader it is a per-run safety ceiling.
    #   2. "the engine would remove N items" reads as the engine deciding to delete things on its own.
    #      It never does: a removal comes either from a row the operator marked Action=Remove, or from an
    #      assignment TYPE CHANGE (Eligible <-> Active), which deletes the old type before writing the new.
    #      The kind is known here and was simply not said.
    #   3. The headline fact -- NOTHING WAS CHANGED -- came third, after the alarming part.
    # The mail now leads with the verdict, names the kind, and gives one instruction.
    $kinds = @()
    if ($Decision.PSObject.Properties['typeChanges'] -and [int]$Decision.typeChanges -gt 0) { $kinds += ("{0} assignment type change(s) (Eligible/Active swap, which deletes the old type first)" -f [int]$Decision.typeChanges) }
    if ($Decision.PSObject.Properties['removeRows'] -and [int]$Decision.removeRows -gt 0)   { $kinds += ("{0} row(s) marked Action=Remove" -f [int]$Decision.removeRows) }
    $what = if ($kinds.Count) { ($kinds -join ' and ') } else { ("{0} item(s)" -f $Decision.toRemove) }
    $headline = ("Nothing was changed. PIM Manager stopped itself before deleting {0} in '{1}'." -f $Decision.toRemove, $Decision.scope)
    $detail = ("A single engine run is allowed to delete at most {0} item(s) in one area -- a safety ceiling that exists so a bad " +
               "read or a bulk edit can never clear out access in one pass. This run wanted to delete {1}, which is over that ceiling, " +
               "so it applied NONE of them and left '{2}' exactly as it was. {3}") -f `
               $Decision.budget, $what, $Decision.scope, $(if ($kinds.Count) { '' } else { 'Nothing else in this run was affected.' })
    # GUARD-STRICT: the trip record says that Strict was on; Strict changes no limit (v2), so the text is empty
    $strictT = if (Get-Command Get-PimGuardStrictTripText -ErrorAction SilentlyContinue) { Get-PimGuardStrictTripText -GuardId 'engine.remove-budget' } else { @{ text = ''; strict = $false } }
    if ($strictT.text) { $detail = "$detail $($strictT.text)" }
    # PIM 100.119 (7) / 100.117: the way through is said per scope -- the old text sent every reader to "release it on
    # Operations > Guards (at most 50)", which was not possible for group deletion and is no longer a limit anywhere.
    $way = Get-PimRemoveBudgetWayThrough -Scope "$($Decision.scope)" -Budget ([int]$Decision.budget)
    $action = ("Open Jobs > Engine logs &amp; errors and read the {0} held item(s) -- each one names exactly what it would have deleted. " +
               "If they are all intended: {1} If they are NOT intended, nothing needs undoing: " +
               "no change was made.") -f $Decision.toRemove, $way.mail
    try {
        if (Get-Command Write-PimAuditEvent -ErrorAction SilentlyContinue) {
            Write-PimAuditEvent -Action 'engine.remove.budget.exceeded' -Target "$($Decision.scope)" -After @{
                operation=$Decision.operation; toRemove=$Decision.toRemove; budget=$Decision.budget; scanned=$Decision.scanned } | Out-Null
        }
    } catch {
        if (Get-Command Write-PimSwallowed -ErrorAction SilentlyContinue) {
            Write-PimSwallowed -Scope 'remove-budget-audit' -ErrorRecord $_ -Consequence 'the removal-budget trip was NOT written to the audit trail'
        }
    }
    # LEAVER-HOLD-MAIL-1: an offboarding list is PEOPLE -- the mail says how many, who, and where to release it (once per person)
    $lv = $null
    if ("$($Decision.scope)" -ieq 'AdminOffboarding' -and (Get-Command Send-PimLeaverHoldMail -ErrorAction SilentlyContinue)) {
        $lv = Send-PimLeaverHoldMail -Limit ([int]$Decision.budget) -Reasons $(if ($Decision.PSObject.Properties['people']) { $Decision.people } else { $null })
    }
    $r = if ($lv -and $lv.handled) { [pscustomobject]@{ status = $lv.status; sent = [int]$lv.sent; recipients = @(); failures = @(); detail = '' } } else { Send-PimSafetyAlert -SwallowScope 'remove-budget-alert-mail' `
            -Title ("{0} deletion(s) in '{1}' were blocked -- nothing was changed" -f $Decision.toRemove, $Decision.scope) `
            -Headline $headline -Detail $detail -Action $action `
            -Who 'Customer' -Status 'Held back' `
            -Problem ("{0} deletion(s) in '{1}' were held back by a safety limit of {2} per run: nothing was changed" -f $Decision.toRemove, $Decision.scope, $Decision.budget) `
            -Todo $way.todo }
    # GUARD-1: state + audit 'guard.event.trip' + telemetry (the mail above IS this guard's mail)
    if (Get-Command Invoke-PimGuardTrip -ErrorAction SilentlyContinue) {
        [void](Invoke-PimGuardTrip -GuardId 'engine.remove-budget' -Outcome halted -Area "$($Decision.scope)" -Job 'engine' -CallerMailed `
            -Title ("{0} deletion(s) in '{1}' were blocked" -f $Decision.toRemove, $Decision.scope) -Detail $headline -ActionText $way.action `
            -Measured @{ toRemove = $Decision.toRemove } -Thresholds $(if ($strictT.strict) { @{ budget = $Decision.budget; strict = $true; configured = [int]$strictT.configured } } else { @{ budget = $Decision.budget } }) -HeldCount ([int]$Decision.toRemove))
    }
    if ($PassThru) { return $r }
}

function Write-PimDisableAbortAlert {
    # Loud, structured alert when a disable pass is aborted by a guard. Best-effort: logs
    # to the console + the run-log; raises a run-log/audit event when those helpers exist
    # so the operator + monitoring see it. NEVER throws (an alert failure must not mask
    # the abort, which is the safe outcome).
    [CmdletBinding()]
    # -Waits: only the named accounts wait for a yes, the others of this run went on (HYBRID-LEAVER-1, the first look)
    param([Parameter(Mandatory)][string]$Scope, [Parameter(Mandatory)][object]$Decision, [switch]$PassThru, [switch]$Waits)
    if ($Decision.PSObject.Properties['settingsUnread']) {
        Write-PimSettingsWait -Area $Scope
        if ($PassThru) { return [pscustomobject]@{ sent = $false; skipped = $true; reason = (Get-PimSettingsWaitText) } }
        return
    }
    $many = [int]$(if ($Decision.PSObject.Properties['toDisable']) { $Decision.toDisable } else { 0 })
    $msg = if ($Waits) { "[engine] {0}: {1} wait{2} for a SuperAdmin -- {3}." -f $Scope, $(if ($many -eq 1) { 'one account' } else { "$many accounts" }), $(if ($many -eq 1) { 's' } else { '' }), $Decision.reason } else { "[engine] {0}: account-disable pass ABORTED by safety guard [{1}] -- {2}. Disabled NOTHING this run." -f $Scope, $Decision.tripped, $Decision.reason }
    Write-Host $msg -ForegroundColor Red
    try { if (Get-Command Write-Warning -ErrorAction SilentlyContinue) { Write-Warning $msg } } catch {}
    # IMP-03: the two channels below stay non-rethrowing -- BUG-01's whole point is that
    # a trip must be announced, and an alert-channel failure must not turn a safe abort
    # into an exception. But a channel that fails silently is the same as no alert at
    # all, so each one says so on the console/warning stream it still has.
    try {
        if (Get-Command Write-PimAuditEvent -ErrorAction SilentlyContinue) {
            Write-PimAuditEvent -Action 'account.disable.aborted' -Target $Scope -After @{ tripped=$Decision.tripped; reason=$Decision.reason; toDisable=$Decision.toDisable; scanned=$Decision.scanned } | Out-Null
        }
    } catch {
        if (Get-Command Write-PimSwallowed -ErrorAction SilentlyContinue) {
            Write-PimSwallowed -Scope 'disable-abort-audit' -ErrorRecord $_ `
                -Consequence ("the circuit-breaker trip for '{0}' was NOT written to the audit trail (the console line above is the only record)" -f $Scope)
        }
    }
    # SEC-07 (same class): the recipient is read $global: then the store (DATA-PIM-003; never an environment
    # variable). BUG-184: through Send-PimSafetyAlert, so the send actually uses a template that exists and
    # a failed send is reported under 'disable-abort-alert-mail' ("nobody is being paged").
    # GUARD-STRICT: the trip record says that Strict was on; Strict changes no limit (v2), so the text is empty
    $strictD = if (Get-Command Get-PimGuardStrictTripText -ErrorAction SilentlyContinue) { Get-PimGuardStrictTripText -GuardId 'engine.disable-guard' } else { @{ text = '' } }
    # LEAVER-HOLD-MAIL-1: too many disables in one run = a hold of named people (only where the hold was recorded; else the words below)
    $lv = $null
    if ("$($Decision.tripped)" -eq 'mass-disable' -and "$Scope" -match '^(Admins|AdminOffboarding|HybridAd)\b' -and (Get-Command Send-PimLeaverHoldMail -ErrorAction SilentlyContinue)) {
        $lv = Send-PimLeaverHoldMail -Own:("$Scope" -match '^HybridAd\b') -Limit ([int]$(if ($Decision.PSObject.Properties['maxCount']) { $Decision.maxCount } else { 0 })) `
                -Reasons $(if ($Decision.PSObject.Properties['people']) { $Decision.people } else { $null })
    }
    $r = if ($lv -and $lv.handled) { [pscustomobject]@{ status = $lv.status; sent = [int]$lv.sent; recipients = @(); failures = @(); detail = '' } } else { Send-PimSafetyAlert -SwallowScope 'disable-abort-alert-mail' `
            -Title $(if ($Waits) { 'accounts in the own directory wait for a SuperAdmin' } else { "account-disable circuit breaker tripped -- {0} [{1}]" -f $Scope, $Decision.tripped }) -Detail $(if ($strictD.text) { "$msg $($strictD.text)" } else { $msg }) `
            -Who 'Customer' -Status 'Held back' `
            -Problem $(if ($Waits) { "$(if ($many -eq 1) { 'One account waits' } else { "$many accounts wait" }) for a SuperAdmin and $(if ($many -eq 1) { 'is' } else { 'are' }) still on in Active Directory" } else { "Disabling accounts in '{0}' was held back by a safety check: no account was disabled" -f $Scope }) `
            -Todo $(if ($Waits) { 'Check the names on Operations > Guards and release the list there' } elseif ($many -eq 1) { 'Open Jobs > Engine logs & errors and check why this account would be disabled before the next run' } else { "Open Jobs > Engine logs & errors and check why $(if ($many) { "these $many" } else { 'the' }) accounts would be disabled before the next run" }) }
    # GUARD-1: state + audit 'guard.event.trip' + telemetry (the mail above IS this guard's mail)
    if (Get-Command Invoke-PimGuardTrip -ErrorAction SilentlyContinue) {
        $dm = @{}; foreach ($k in 'toDisable', 'scanned') { if ($Decision.PSObject.Properties[$k]) { $dm[$k] = $Decision.$k } }
        [void](Invoke-PimGuardTrip -GuardId 'engine.disable-guard' -Outcome halted -Area $Scope -Job 'engine' -CallerMailed `
            -Title $(if ($Waits) { "accounts wait for a SuperAdmin in {0}" -f $Scope } else { "account-disable stopped in {0} [{1}]" -f $Scope, $Decision.tripped }) -Detail $msg -ActionText $(if ($Waits) { 'Check the names on Operations > Guards and release the list there.' } else { 'Open Jobs > Engine logs & errors; the run disabled nothing.' }) `
            -Measured $dm -HeldCount ([int]$(if ($Decision.PSObject.Properties['toDisable']) { $Decision.toDisable } else { 0 })))
    }
    if ($PassThru) { return $r }
}

# ---------------------------------------------------------------------------------------------------------------------
# ADMIN-DISABLE-PROTECTED-1 (c) (owner 2026-11-25 on internal, "this is very bad" / "nothing works"): disabling a PIM admin that
# is a member (eligible or active) of a ROLE-* (role-assignable) group was answered by Graph with a raw
# "403 Authorization_RequestDenied" -- Microsoft protects such accounts: accountEnabled is a protected property that needs the
# Entra role Privileged Authentication Administrator; User.ReadWrite.All is not enough. The engine now says the cause and the fix
# in plain words, and keeps the raw answer in the details.
# ---------------------------------------------------------------------------------------------------------------------
function Test-PimAccountEnabledRefusal {
    <#
      PURE. Is this error Graph refusing an accountEnabled change of a user (HTTP 403 / Authorization_RequestDenied /
      "Insufficient privileges")? A 404, a 429, a 5xx or any other text is not. -Text: the error message (and its details).
    #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $t = "$Text"
    if (-not $t.Trim()) { return $false }
    if ($t -match '(?i)Authorization_RequestDenied|Insufficient privileges') { return $true }
    if ($t -match '(?i)\b(404|429)\b|NotFound|TooManyRequests|ServiceUnavailable') { return $false }
    return [bool]($t -match '(?i)\b403\b|Forbidden')
}

function Get-PimEnginePrivAuthAdminHeldFact {
    <#
      3.1.69 review. Does the engine identity hold Privileged Authentication Administrator, by the engine's OWN recorded facts
      (PIM-EngineDirectoryFacts.ps1: the 'pim-identities' book -- its engine object id and its recorded
      roleManagement/directory/roleAssignments read)? Called only on the refusal path (one cached read, no Graph call).
      $true / $false, or $null when not known (the library or the book is missing, the read was not recorded or was refused).
      -Book: a test seam (an answer book).
    #>
    param($Book = $null)
    try {
        $bk = $Book
        if ($null -eq $bk) {
            if (-not (Get-Command Get-PimEngineRecordedBook -ErrorAction SilentlyContinue)) { return $null }
            $bk = Get-PimEngineRecordedBook
        }
        if ($null -eq $bk -or -not (Get-Command Invoke-PimEngineRecordedGraph -ErrorAction SilentlyContinue)) { return $null }
        $oid = "$(if ($bk -is [System.Collections.IDictionary]) { $bk['engineObjectId'] } else { $bk.engineObjectId })".Trim()
        if (-not $oid) { return $null }
        $asg = @(Invoke-PimEngineRecordedGraph -Book $bk -All -Path ("/roleManagement/directory/roleAssignments?`$filter=principalId eq '{0}'&`$expand=roleDefinition" -f $oid))
        foreach ($a in $asg) {
            if ($null -eq $a) { continue }
            $sc = "$($a.directoryScopeId)".Trim()
            if ($sc -and $sc -ne '/') { continue }
            $ids = @("$($a.roleDefinitionId)"); if ($a.PSObject.Properties['roleDefinition'] -and $a.roleDefinition) { $ids += "$($a.roleDefinition.templateId)" }
            if (@($ids | Where-Object { "$_".Trim() -ieq '7be44c8a-adaf-4e2a-84d6-ab2649e08a13' }).Count) { return $true }
        }
        return $false
    } catch { return $null }
}

function ConvertTo-PimAccountEnabledRefusalText {
    <#
      PURE. The customer-plain sentence for a refused accountEnabled change (Test-PimAccountEnabledRefusal true), with the raw
      Graph answer kept in the details. -Enable: the change was an ENABLE (portal re-enable / AccountStatus=Enabled). -Admin:
      the account's sign-in name. Returns '' when the error is not such a refusal (the caller then keeps the raw error).
      The text keeps "403" + "Authorization_RequestDenied" in the details, so the failure catalog still files it under
      PERMISSION-DENIED (the engine identity lacks a permission).
    #>
    param([AllowNull()][AllowEmptyString()][string]$ErrorText, [string]$Admin = '', [switch]$Enable,
          # 3.1.69 review: a 403 can have another cause (a missing User.ReadWrite.All, a policy). The protected-account cause is
          # said FIRMLY only when the engine's role facts show Privileged Authentication Administrator is NOT held ($false).
          # $null (the default: not known here) = "most likely"; $true (held) = the role is not the cause, the raw answer says what is.
          [AllowNull()][object]$PrivAuthAdminHeld = $null)
    if (-not (Test-PimAccountEnabledRefusal -Text $ErrorText)) { return '' }
    $verb = if ($Enable) { 'enable' } else { 'disable' }
    $who = if ("$Admin".Trim()) { "the admin $("$Admin".Trim())" } else { 'this admin' }
    $raw = "$ErrorText".Trim() -replace '\s+', ' '
    if ($raw.Length -gt 600) { $raw = $raw.Substring(0, 597) + '...' }
    $check = 'run the permission check in PIM Manager > Get Started > Engine permissions (or the setup check, Confirm-PimInstall.ps1) and grant what it lists'
    if ($PrivAuthAdminHeld -is [bool] -and -not $PrivAuthAdminHeld) {
        return ("PIM cannot $verb $who because the account is a member of a role-assignable group, which Entra protects, and the PIM engine " +
                "does not hold the Entra role Privileged Authentication Administrator that this needs -- $check. Details: $raw")
    }
    if ($PrivAuthAdminHeld -is [bool] -and $PrivAuthAdminHeld) {
        return ("Entra refused to $verb $who (HTTP 403). The PIM engine holds Privileged Authentication Administrator, so a missing " +
                "Microsoft Graph permission is the likelier cause -- $check. Details: $raw")
    }
    return ("Entra refused to $verb $who (HTTP 403), most likely because the account is a member of a role-assignable group, which Entra " +
            "protects: the PIM engine then needs the Entra role Privileged Authentication Administrator -- $check. Details: $raw")
}
