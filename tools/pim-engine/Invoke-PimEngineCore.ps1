<#
.SYNOPSIS
  PIM4EntraPS engine entrypoint -- runs the NEW REST + SQL engine (PIM-EngineCore +
  providers). This IS the engine the scheduler, container worker and VM call; it is not
  a test harness. It reads DESIRED state from SQL, the LIVE tenant over Graph/ARM REST
  (no modules), diffs, and applies via the engine SPN (app-only, certificate auth).

.DESCRIPTION
  Identity + targets come from configuration (env vars / launcher globals / the
  AutomateIT framework), never hardcoded:
     PIM_ClientId           engine SPN appId            (or $global:PIM_ClientId)
     PIM_CertThumbprint     engine SPN cert thumbprint  (or $global:PIM_CertThumbprint)
     PIM_TenantId           tenant id                   (or $global:PIM_TenantId)
     PIM_SqlServer          Azure SQL FQDN              (or $global:PIM_SqlServer)
     PIM_SqlDatabase        database name               (or $global:PIM_SqlDatabase)
  When no client id is present and a managed identity is available (container / VM),
  authentication falls back to MI automatically.

  Modes (see PIM-EngineCore):
     -Mode Full              whole-scope reconcile (create/update + prune removals)
     -Mode Delta             create/update everything that differs (no prune)
     -Mode Delta -FromQueue  carry out ONLY the changes somebody confirmed; nothing confirmed = it says so and ends with 0

.EXAMPLE
  .\Invoke-PimEngineCore.ps1 -Scope All -Mode Delta
.EXAMPLE
  .\Invoke-PimEngineCore.ps1 -Scope Groups -WhatIf          # plan only
.EXAMPLE
  .\Invoke-PimEngineCore.ps1 -Mode Delta -FromQueue          # commit-triggered run
#>
[CmdletBinding()]
param(
    [string]$Scope = 'All',
    [ValidateSet('Full','Delta')][string]$Mode = 'Delta',
    [switch]$WhatIf,
    [switch]$Prune,            # destructive prune of live-not-in-desired (Full only; opt-in)
    [switch]$FromQueue,
    [string]$LogDir,

    # --- RUNTIME CONTEXT AS PARAMETERS (added 2026-08-10) --------------------
    # Same reason as Start-PimScheduler: an external scheduler passes ARGUMENTS, not environment.
    # This is the COMMIT-TRIGGERED entry point (`-Mode Delta -FromQueue` applies only the pending
    # queue entries), so it is precisely the one an external change-trigger invokes -- and it
    # could not be handed an identity without setting machine-wide environment variables first.
    # Use-Cfg below already prefers an existing global over the environment, so setting the
    # globals here makes a supplied parameter win without disturbing the env-driven paths.
    [string]$TenantId,
    [string]$ClientId,
    [string]$CertThumbprint,
    [string]$SqlServer,
    [string]$SqlDatabase,
    [ValidateSet('','sql','file')][string]$StorageBackend = ''
)
$ErrorActionPreference = 'Stop'

# Parameters win over the environment. Set as GLOBALS (not env) because Use-Cfg below only fills
# a global that is still empty -- so a global set here is authoritative, and an omitted parameter
# leaves the existing env-driven behaviour exactly as it was.
if ("$TenantId".Trim())       { $global:PIM_TenantId       = $TenantId.Trim() }
if ("$ClientId".Trim())       { $global:PIM_ClientId       = $ClientId.Trim() }
if ("$CertThumbprint".Trim()) { $global:PIM_CertThumbprint = $CertThumbprint.Trim() }
if ("$SqlServer".Trim())      { $global:PIM_SqlServer      = $SqlServer.Trim(); $env:PIM_SqlServer = $SqlServer.Trim() }
if ("$SqlDatabase".Trim())    { $global:PIM_SqlDatabase    = $SqlDatabase.Trim(); $env:PIM_SqlDatabase = $SqlDatabase.Trim() }
if ("$StorageBackend".Trim()) { $global:PIM_StorageBackend = $StorageBackend.Trim(); $env:PIM_StorageBackend = $StorageBackend.Trim() }
$here   = Split-Path -Parent $MyInvocation.MyCommand.Path
$shared = Resolve-Path "$here\..\..\engine\_shared"
$config = Resolve-Path "$here\..\..\config"

# --- log output to a timestamped file (engine run log) -------------------------
if (-not $LogDir) { $LogDir = if ($env:PIM_LogDir) { $env:PIM_LogDir } else { Join-Path $here '..\..\output\engine-logs' } }
try { if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null } } catch {}
$stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
$logFile = Join-Path $LogDir "pim-engine-$Scope-$Mode-$stamp.log"
try { Start-Transcript -Path $logFile -Force | Out-Null; $script:__transcript = $true } catch { $script:__transcript = $false }

# --- configuration (env -> existing globals; nothing hardcoded) ----------------
$global:PIM_UseGraphSdk = $false   # REST-only, no Graph/Az modules
function Use-Cfg($globalName, $envName) {
    $cur = Get-Variable -Name $globalName -Scope Global -ValueOnly -ErrorAction SilentlyContinue
    if (-not $cur -and (Test-Path "Env:\$envName")) { Set-Variable -Name $globalName -Scope Global -Value (Get-Item "Env:\$envName").Value }
}
Use-Cfg 'PIM_ClientId'       'PIM_ClientId'
Use-Cfg 'PIM_CertThumbprint' 'PIM_CertThumbprint'
Use-Cfg 'PIM_TenantId'       'PIM_TenantId'
Use-Cfg 'PIM_SqlServer'      'PIM_SqlServer'
Use-Cfg 'PIM_SqlDatabase'    'PIM_SqlDatabase'
# IMP-06a: the mail SENDER had no configuration surface at all -- not here, not in the container
# env vars Setup-PimContainers sets, and not in the settings hydrate (which projects only the
# EmailControls record). The consequence was silent: with no sender the notify path RENDERS the
# mail and returns without sending (PIM-Notify.ps1 L201, warning only), while account creation and
# TAP minting still report success -- so a mail-mute environment looks completely healthy. Reading
# it here is the deploy-time half (onboarding bakes the sender into the container); the persisted
# pim.Settings 'MailSender' key is the runtime half, and it overrides this when present.
Use-Cfg 'PIM_MailSender'     'PIM_MailSender'
# DESIRED store: the engine reads pim.Rows from SQL -- the server NAMED in PIM_SqlServer (an Azure SQL FQDN,
# ...database.windows.net, reached with MI / SPN AccessToken). Get-PimSqlConnectionString still accepts an explicitly
# configured non-Azure server, but NOTHING defaults to one.
# 🔴 BUG-178 -- NO `.\SQLEXPRESS` DEFAULT (operator 2026-08-28: "SQL Express is not used, anywhere"). This used to fall
# back to .\SQLEXPRESS "the default" with a DarkYellow note, which is BUG-78's shape (PIM-ScenarioProfile.ps1): a
# container that lost its PIM_SqlServer env ran against a store that cannot exist in the image and failed as a
# connectivity error that pointed away from the missing setting. Both the server and the database are mandatory.
if (-not "$($global:PIM_SqlServer)".Trim()) {
    if ("$($env:PIM_SqlServer)".Trim()) { $global:PIM_SqlServer = "$($env:PIM_SqlServer)".Trim() }
    else { throw "Engine config missing: set PIM_SqlServer (the desired-store SQL server, <server>.database.windows.net). There is no local default -- SQL Express is not a store this product uses." }
}
if (-not $global:PIM_SqlDatabase) { throw "Engine config missing: set PIM_SqlDatabase (the desired-store database name, e.g. PimPlatform)." }

# --- §31.3 SCENARIO RESOLUTION (opt-in) ----------------------------------------
# When a deployment scenario is active ($global:PIM_ActiveScenario / $env:PIM_Scenario),
# resolve the SPN MODEL so the engine cert-SPN auth targets the RIGHT tenant:
#   * multi-tenant-spn (S5): the same multi-tenant engine app authenticates AGAINST
#     the MANAGED tenant id (the central host reaches into the managed tenant) -- set
#     $global:PIM_TenantId to the managed tenant ($env:PIM_ManagedTenantId).
#   * local-spn (S1-S4/S6): a local single-tenant SPN against the ambient local tenant
#     -- no change.
# PURE resolver (Resolve-PimScenarioSpnAuth) decides; only this block applies it.
# Default behaviour is unchanged when no scenario is set (Set-PimScenarioContext is
# only called when a scenario id is present; the SPN tenant override only fires for S5).
. "$shared\PIM-ScenarioProfile.ps1"
if (-not $global:PIM_ActiveScenario -and $env:PIM_Scenario) { $global:PIM_ActiveScenario = "$env:PIM_Scenario" }
if ($global:PIM_ActiveScenario) {
    try {
        $scn = Get-PimScenario -Id "$($global:PIM_ActiveScenario)"
        if ($scn) {
            $scnCtx = Set-PimScenarioContext -Scenario $scn -Quiet   # 100.121: the banner reads the context, not a global copy
            $spnAuth = Resolve-PimScenarioSpnAuth -Scenario $scn -LocalTenantId "$($global:PIM_TenantId)"
            Write-Host "    Scenario: $($scn.id) ($($scn.role)) -- spnModel=$($spnAuth.spnModel) hosting=$($scnCtx.hostingLocation)" -ForegroundColor DarkCyan
            if ($spnAuth.multiTenant -and "$($spnAuth.tenantId)".Trim()) {
                Write-Host "    Auth   : multi-tenant SPN -> authenticating against MANAGED tenant $($spnAuth.tenantId) (was $($global:PIM_TenantId))" -ForegroundColor DarkYellow
                $global:PIM_TenantId = "$($spnAuth.tenantId)"
            } elseif ($spnAuth.multiTenant) {
                Write-Host "    Note   : scenario $($scn.id) is multi-tenant but no managed tenant id (set PIM_ManagedTenantId) -- using ambient tenant." -ForegroundColor DarkYellow
            }
        } else {
            Write-Host "    Note   : PIM_Scenario='$($global:PIM_ActiveScenario)' is not a known scenario id (S1-S6) -- ignoring." -ForegroundColor DarkYellow
        }
    } catch { Write-Host "    Note   : scenario resolution skipped: $($_.Exception.Message)" -ForegroundColor DarkYellow }
}

# --- load the engine (identical chain to the scheduler) ------------------------
. "$shared\PIM-Rest.ps1"
# 🔒 IDENTITY-TIERS-1 / SUPPORT-APP-1: the engine runs as ITS OWN identity (managed identity or SPN + certificate) --
# never a client secret, never the setup / deploy identity a setup session left in this process. Refused here, before
# the first token, with the reason; from here on Get-PimRestToken refuses any secret in this process too.
Assert-PimRuntimeIdentity -Role engine -OwnIdentityGiven:([bool]"$ClientId".Trim())
. "$shared\PIM-AuthDiagnostics.ps1"   # P2-LICENCE-1: a refused call names the right that is missing (PIM-Rest.ps1)
. "$shared\PIM-SqlStore.ps1"
. "$shared\PIM-AuditEvent.ps1"        # REQ 100.42 / BUG: Write-PimAuditEvent, the engine's audit writer -- it lived only in the deleted PIM-Functions.psm1, which this entry point never loaded, so every guarded engine audit call (account.create, tap.create, approval.*, license.blocked, rfa.*) was a silent no-op
$global:PIM_AuditRequired = $true    # AUDIT-1: a real run makes no change whose audit row cannot be written (Assert-PimAuditBeforeWrite)
. "$shared\PIM-ChangeQueue.ps1"
. "$shared\PIM-QueueActions.ps1"   # §65 -- the ACTION drain (see PIM-Functions.psm1)
. "$shared\PIM-PermissionWizard.ps1"      # naming helpers (ConvertTo-PimNameSegment / New-PimPermissionGroupName / scope-depth+plane) for discovery
if (Test-Path -LiteralPath "$shared\..\discovery\PIM-AzureDiscovery.ps1") { . "$shared\..\discovery\PIM-AzureDiscovery.ps1" }   # §84 Pro: loaded only when present        # Azure scope reconcile planner (Power BI discovery mirrors its shape)
if (Test-Path -LiteralPath "$shared\..\discovery\PIM-Discovery.ps1") { . "$shared\..\discovery\PIM-Discovery.ps1" }   # §84 Pro: loaded only when present             # Power BI / service-role / auto-map / delta discovery layer (REST-only)
. "$shared\PIM-ContextBuilder.ps1"
# 🔴 2026-09-20 -- LOADED EXPLICITLY, because the PREFLIGHT below refuses to run without a stored naming
# convention and that guard is written as `if (Get-Command Test-PimNamingConventionsUsable ...)`. This
# entry point never dot-sourced PIM-Naming.ps1, so the Get-Command was false FOREVER and the refusal
# could never fire -- the INERT-CAPABILITY class, caught by tests/Test-PimCodeAudit.ps1 before it shipped.
. "$shared\PIM-Naming.ps1"
. "$shared\PIM-License.ps1"                     # offline Core/Pro edition model (Get-PimEdition)
. "$shared\PIM-FeatureCatalog.ps1"              # feature catalog + gates (Test-PimFeatureAvailable) -- s29/s30
. "$shared\PIM-FailureCatalog.ps1"              # classified item failures (cause/remedy/auto-fix)
. "$shared\PIM-EngineCore.ps1"
. "$shared\PIM-DisableGuard.ps1"                # account-disable circuit breaker (incident 2026-06-15)
. "$shared\PIM-Guard.ps1"                       # GUARD-1: a guard trip -> state + audit + mail + telemetry
. "$shared\PIM-Notify.ps1"                      # mail notifications (REST sendMail)
if (Test-Path -LiteralPath "$shared\..\hybrid-ad\PIM-HybridAd.ps1") { . "$shared\..\hybrid-ad\PIM-HybridAd.ps1" }   # §84 Pro: loaded only when present                    # on-prem AD/gMSA-sMSA PLANNER + hybrid-worker seam (on-prem write is worker-only)
if (Test-Path -LiteralPath "$shared\..\hybrid-ad\PIM-HybridAdGroups.ps1") { . "$shared\..\hybrid-ad\PIM-HybridAdGroups.ps1" }   # §84 Pro: loaded only when present              # §80.2 PIM-for-AD replacement: AD group mirror + JIT membership (hybrid worker only)
# PIM 100.123 (lane adclean): the customer's server discovery filters + automatic groups per OU, and the reviewed AD clean-up. After PIM-HybridAdGroups.ps1.
if (Test-Path -LiteralPath "$shared\..\hybrid-ad\PIM-HybridAdServerDiscovery.ps1") { . "$shared\..\hybrid-ad\PIM-HybridAdServerDiscovery.ps1" }
if (Test-Path -LiteralPath "$shared\..\hybrid-ad\PIM-HybridAdCleanup.ps1") { . "$shared\..\hybrid-ad\PIM-HybridAdCleanup.ps1" }
. "$shared\PIM-EngineProviders.ps1"
# 🔒 No filters FILE (operator, 2026-09-12: "we dont support files in pim v2" -- "we support filters,
# but from sql"). The v1 Filters.locked.ps1 only fed filtered lists no v2 code reads; v2 filters live in
# pim.Settings['Filters'], and Build-PimContext loads the raw groups/AUs/role catalog without it.
Register-PimDefaultEngineProviders
$global:PIM_EngineSqlCs = Get-PimSqlConnectionString
# GROUP-SAME-NAME-1: started by hand, or by the fetch job of a managed company, nobody gives the engine the settings functions the
# planned job has (Start-PimScheduler.ps1). It then takes them itself, from the store it was started with: without them it does
# not know which groups are its own, and sees no approval, hold or limit.
$__ownSettings = -not (Get-Command Get-PimSetting -ErrorAction SilentlyContinue)
if (-not (Get-Command Get-PimSetting -ErrorAction SilentlyContinue)) {
    function Get-PimSetting { param([Parameter(Mandatory)][string]$Name) Get-PimSqlSetting -ConnectionString $global:PIM_EngineSqlCs -Name $Name }
}
if (-not (Get-Command Set-PimSetting -ErrorAction SilentlyContinue)) {
    function Set-PimSetting { param([Parameter(Mandatory)][string]$Name, [object]$Value) Set-PimSqlSetting -ConnectionString $global:PIM_EngineSqlCs -Name $Name -Value $Value }
}
if (-not (Get-Command Get-PimSettingRaw -ErrorAction SilentlyContinue)) {
    function Get-PimSettingRaw { param([Parameter(Mandatory)][string]$Name) Get-PimSqlSettingRaw -ConnectionString $global:PIM_EngineSqlCs -Name $Name }
}
if (-not (Get-Command Set-PimSettingIfUnchanged -ErrorAction SilentlyContinue)) {
    function Set-PimSettingIfUnchanged { param([Parameter(Mandatory)][string]$Name, [string]$NewValueJson, [string]$ExpectedValueJson) [int](Set-PimSqlSettingIfUnchanged -ConnectionString $global:PIM_EngineSqlCs -Name $Name -NewValueJson $NewValueJson -ExpectedValueJson $ExpectedValueJson) }
}

$idLabel = if ($global:PIM_ClientId) { "SPN $($global:PIM_ClientId)" + $(if ($global:PIM_CertThumbprint) { " (cert $($global:PIM_CertThumbprint.Substring(0,8))...)" } else { '' }) } else { 'managed identity / ambient' }
Write-Host "==> PIM4EntraPS engine" -ForegroundColor Cyan
Write-Host "    SQL    : $($global:PIM_SqlServer) / $($global:PIM_SqlDatabase)"
Write-Host "    Auth   : $idLabel"
Write-Host "    Run    : scope=$Scope mode=$Mode whatIf=$([bool]$WhatIf) fromQueue=$([bool]$FromQueue)"
Write-Host "    Scopes : $((Get-PimEngineScopes) -join ', ')"

if ($Prune -and $Mode -ne 'Full') { Write-Host "    Note   : -Prune is only honoured with -Mode Full; ignoring." -ForegroundColor DarkYellow }

# --- PRECONDITION GUARD -------------------------------------------------------
# Fail HARD before touching the tenant if the expected inputs aren't there, instead of
# silently producing empty scopes (which on a wrong/un-provisioned target could mass-create
# from scratch or, in Full+Prune, mass-delete). Each check throws a clear, actionable error.
# Opt out only deliberately with -SkipPreflight (set $env:PIM_SkipPreflight=1).
if (-not $env:PIM_SkipPreflight) {
    Write-Host "    Preflight..." -ForegroundColor DarkCyan
    # 1) DESIRED store reachable + non-empty. An empty desired set against a live tenant is the
    #    classic "pointed at the wrong/empty store" mistake -- never silently proceed.
    try { if (-not (Test-PimSqlConnectivity -ConnectionString $global:PIM_EngineSqlCs)) { throw 'no SELECT 1' } }
    catch { throw "Preflight FAILED: cannot reach the desired store ($($global:PIM_SqlServer)/$($global:PIM_SqlDatabase)): $($_.Exception.Message)" }
    $desiredTotal = 0
    foreach ($e in @('PIM-Definitions-AU','PIM-Definitions-Roles','PIM-Definitions-Services','PIM-Definitions-Organization','PIM-Definitions-Tasks','Account-Definitions-Admins')) {
        $desiredTotal += @(Get-PimSqlRows -ConnectionString $global:PIM_EngineSqlCs -Entity $e).Count
    }
    if ($desiredTotal -eq 0) { throw "Preflight FAILED: the desired store ($($global:PIM_SqlServer)/$($global:PIM_SqlDatabase)) has NO definition/admin rows. Refusing to run against a live tenant with an empty desired set (seed the store, or check PIM_SqlServer/PIM_SqlDatabase)." }
    # 1b) 🔴 THE NAMING CONVENTION MUST COME FROM THE STORE -- OR THE ENGINE DOES NOT RUN.
    # Operator 2026-09-20: "naming is defined at build time and goes into sql ... we can not have drifts
    # here or sudden changes o admin accounts or group names. that is a critical no-go" -> "refuse engine
    # to run". The shipped defaults are a SEED for a new store (Initialize-PimSqlStore), never a silent
    # runtime substitute: MSP-SETUP-GUIDE §5 / IMP-13 measured what a wrong name does -- the Admins
    # provider matches its live set by userPrincipalName prefix, so an account built from the wrong
    # convention is invisible to it and is RE-CREATED every tick, quietly accumulating unmanaged
    # privileged accounts. Refusing is loud; guessing is not recoverable.
    if (Get-Command Test-PimNamingConventionsUsable -ErrorAction SilentlyContinue) {
        $__ncStored = $null
        try { $__ncStored = Get-PimSqlSetting -ConnectionString $global:PIM_EngineSqlCs -Name 'NamingConventions' }
        catch { throw "Preflight FAILED: the naming convention could not be read from $($global:PIM_SqlServer)/$($global:PIM_SqlDatabase): $($_.Exception.Message). The engine does not run on a guessed naming convention." }
        $__ncV = Test-PimNamingConventionsUsable -Stored $__ncStored
        if (-not $__ncV.ok) {
            throw ("Preflight FAILED: {0}. The engine REFUSES to run: naming is per customer and is defined at build time into SQL, " +
                   "so falling back to the shipped defaults would silently rename the admin accounts and groups this tenant already has. " +
                   "Seed it (tools\setup\Initialize-PimTenantStore.ps1 writes the default template on a new store) or set the tenant's own " +
                   "convention in the Manager (Settings > Naming), then re-run.") -f $__ncV.reason
        }
        # NAME-1 (2026-10-09): a key that is present but BLANK no longer stops the run -- the shipped default is used for it
        # (Get-PimNamingConvention), and it is said here, loudly, every run until the tenant sets its own pattern.
        if (@($__ncV.blank).Count) { Write-Warning ("    Naming : {0}" -f $__ncV.reason) }
        Write-Host "    Naming : from the store ($(@(Get-PimRequiredNamingConventionKeys).Count) required key(s) present)" -ForegroundColor DarkCyan
    }
    # 2) Tenant identity actually works -- mint a Graph token + resolve the org, so a wrong/missing
    #    credential is caught here, not after a half-applied run.
    try {
        $tok = Get-PimRestToken -Resource 'graph'
        if (-not $tok) { throw 'no token' }
        $org = Invoke-PimGraph -Path "/organization?`$select=displayName,id"
        $orgName = if ($org.value) { $org.value[0].displayName } else { $org.displayName }
        Write-Host "    Tenant : $orgName ($($global:PIM_TenantId))  desired rows=$desiredTotal" -ForegroundColor DarkCyan
    } catch { throw "Preflight FAILED: could not authenticate to the tenant / resolve the organization (check PIM_TenantId / PIM_ClientId / PIM_CertThumbprint or MI): $($_.Exception.Message)" }
}

# GROUP-SAME-NAME-1: the stored settings (limits, switches, mail), as the planned job reads them at its start. Not read = nothing is touched.
if ($__ownSettings -and [int](Import-PimSettingsFromStore -ConnectionString $global:PIM_EngineSqlCs) -lt 0) {
    throw "The settings of PIM Manager could not be read from $($global:PIM_SqlServer)/$($global:PIM_SqlDatabase). Nothing was changed. Check the connection to the database and start the engine again."
}

# WEB-AUTH-SELF-CHECK-1 (framework, binding) / AUTH-MODERN-1: before the engine verifies any signed request, the token library
# (Microsoft.IdentityModel, hash-pinned) is proven end to end on three made-up tokens (accepted / another key refused / alg none
# refused) through the SAME function the checks use. Only when signed requests are on (off = nothing is verified, nothing to
# prove) and never for a plan. A deviation = one red line and exit 1 (fail closed); OK = one line.
if (-not $WhatIf -and (Get-Command Test-PimSignedRequestSelfCheckNeeded -ErrorAction SilentlyContinue) -and (Test-PimSignedRequestSelfCheckNeeded)) {
    $__sc = Invoke-PimSignedRequestSelfCheck
    Write-Host ("    " + $__sc.line) -ForegroundColor $(if ($__sc.ok) { 'DarkCyan' } else { 'Red' })
    if (-not $__sc.ok) { exit 1 }
}

if ($FromQueue) {
    # COMMIT-BY-HAND-1: the locks of the planned jobs (PIM-JobLanes.ps1, loaded by PIM-Scheduler.ps1), so nothing is done twice.
    . "$shared\PIM-Scheduler.ps1"
    $__hand = "by-hand-$(Resolve-PimSchedulerOwner)"
    $__take = Invoke-PimEngineQueueTake -ConnectionString $global:PIM_EngineSqlCs -Owner $__hand -WhatIf:$WhatIf
    if ($__take.error) { throw "The confirmed changes were not carried out: $($__take.error). They still wait." }
    foreach ($__n in $__take.notDone) { Write-Warning "NOT carried out: $__n" }
    if ($__take.actions) { Write-Host "    $($__take.actions) confirmed action(s), such as rights taken back, are carried out by the planned job, not by this run." -ForegroundColor Yellow }
    $res = @()
    if (@($__take.changes).Count) {
        Write-Host "    $(@($__take.changes).Count) confirmed change(s)$(if ($WhatIf) { ' would be carried out' } else { ' put in place; the engine now carries them out' })." -ForegroundColor Cyan
        $__gate = $global:PIM_ScopeGateHook; $__beat = $global:PIM_LeaseHeartbeat
        try {
            if (-not $WhatIf) {
                # one area at a time, renewed while the run works, exactly as a planned run over several areas
                $script:PimScopeGateCtx = @{ owner = $__hand; runId = [guid]::NewGuid().ToString('N'); job = 'commit-by-hand'; ttl = 15; current = '' }
                $global:PIM_LeaseHeartbeat = [pscustomobject]@{ owner = $__hand; ttl = 15; lastUtc = [datetime]::UtcNow; lost = $false; locks = $true; legacyLease = $false }
                $global:PIM_ScopeGateHook = { param($s) Invoke-PimScopeGate -Scope $s }
            }
            $res = Invoke-PimEngine -Changes @($__take.changes) -Scope $Scope -Mode $Mode -WhatIf:$WhatIf -Prune:$Prune
        } finally {
            if (-not $WhatIf) { [void](Remove-PimAreaLocks -Owner $__hand) }
            $global:PIM_ScopeGateHook = $__gate; $global:PIM_LeaseHeartbeat = $__beat; $script:PimScopeGateCtx = $null
        }
    }
    elseif ($__take.busy) { Write-Host "    Nothing was carried out by this run: '$($__take.busy)' is working on the confirmed changes now." -ForegroundColor Yellow }
    else { Write-Host '    Nothing was carried out: no change to a list is confirmed and waiting.' -ForegroundColor Cyan }
} else {
    # BY-HAND-WAITS-1: a run started by hand does not work on something another run (its lock, PIM-JobLanes.ps1) works on. It waits a few
    # minutes in all, then leaves that part alone and says who works. It takes no lock itself. The fetch job of a managed company is not
    # a run by hand, and a caller that has its own gate keeps it.
    $__gate = $global:PIM_ScopeGateHook; $__until = @{ utc = $null }
    $__byHand = -not $WhatIf -and $__gate -isnot [scriptblock] -and "$($MyInvocation.ScriptName)" -notmatch '[\\/]PIM-Downlink\.ps1$'
    try {
        if ($__byHand) {
            $global:PIM_ScopeGateHook = {
                param($s)
                . "$shared\PIM-Scheduler.ps1"   # in this block only: the engine does not see these functions
                $area = Get-PimEngineScopeArea -Scope $s; $said = $false
                while ($true) {
                    $script:PimExecStatusCache = @{}; $now = [datetime]::UtcNow; $locks = Get-PimSchedulerLocksRaw; $who = ''
                    if ($locks.Backend -eq 'error') { $who = "it is not known who works ($($locks.Error))" }
                    else {
                        # a lock whose run has ended counts as free (as in Request-PimAreaLocks); one that ran out too
                        $c = Get-PimLockConflict -Map $locks.Map -Areas @($area) -Owner '' -NowUtc $now -AliveExecutions (Get-PimAliveExpiredExecutions -Map $locks.Map -NowUtc $now)
                        if ($c -and -not (Test-PimSchedulerLeaseHolderGone -Lease $c -Status (Get-PimLockHolderStatus -Execution $c.execution))) { $who = "another run is still working on it: $("$($c.job)" -replace '^job:', '')" }
                    }
                    if (-not $who) { return [pscustomobject]@{ ok = $true; detail = '' } }
                    if (-not $__until.utc) { $__until.utc = $now.AddSeconds(120) }
                    if ($now -ge $__until.utc) { return [pscustomobject]@{ ok = $false; detail = "$who. Nothing was done here; start it again later" } }
                    if (-not $said) { Write-Host "    $s waits: $who" -ForegroundColor DarkYellow; $said = $true }
                    Start-Sleep -Seconds 5
                }
            }
        }
        $res = Invoke-PimEngine -Scope $Scope -Mode $Mode -WhatIf:$WhatIf -Prune:$Prune
    } finally { $global:PIM_ScopeGateHook = $__gate }
}

# --- discovery sweep + per-type auto-create policy (§8) ------------
# Run on a normal full/delta sweep (NOT a commit-triggered -FromQueue run, which only
# drains the queue). New resources of a type whose policy = 'auto' are enqueued as a
# Create on the SAME change queue (applied by the next/commit run); 'pending' stages a
# desired row for review; 'flag' (the default for every type) only logs the discovery.
# Best-effort: a discovery failure never fails the engine run.
if (-not $FromQueue) {
    try { [void](Invoke-PimEngineDiscoverySweep -WhatIf:$WhatIf -ConnectionString $global:PIM_EngineSqlCs) }
    catch { Write-Warning "  [discovery] sweep failed (non-fatal): $($_.Exception.Message)" }
}

$tot = [pscustomobject]@{ kind='pim-engine-summary'; scope=$Scope; mode=$Mode; whatIf=[bool]$WhatIf; create=0; update=0; remove=0; applied=0; skipped=0; errors=0; perScope=@($res) }
foreach ($r in @($res)) { $tot.create+=$r.create; $tot.update+=$r.update; $tot.remove+=$r.remove; $tot.applied+=$r.applied; $tot.skipped+=([int]$r.skipped); $tot.errors+=$r.errors }
# 71.13: approval HOLDS (policy mass-change breaker) are counted apart from real errors, so a caller can tell
# "needs approval" from "failed". errors keeps its meaning (every item that did not apply, holds included).
$__outcome = if (Get-Command Get-PimEngineRunOutcome -ErrorAction SilentlyContinue) { Get-PimEngineRunOutcome -Results @($res) } else { $null }
$__heldItems = 0
foreach ($r in @($res)) { if ($r.PSObject.Properties['failures'] -and (Get-Command Test-PimEngineFailureIsApprovalHold -ErrorAction SilentlyContinue)) { $__heldItems += @(@($r.failures) | Where-Object { Test-PimEngineFailureIsApprovalHold $_ }).Count } }
$tot | Add-Member -NotePropertyName held -NotePropertyValue ([int]$__heldItems)
# Framework 12.27 SQL-STATS: same rule as the scheduler's engine job -- a Full run, or a run that wrote, refreshes the stale
# pim.* statistics. Best effort: never throws, one warning line.
if (-not $WhatIf -and ($Mode -eq 'Full' -or ($tot.create + $tot.update + $tot.remove + $tot.applied) -gt 0)) {
    [void](Invoke-PimSqlStatisticsRefresh -ConnectionString $global:PIM_EngineSqlCs -Reason "engine $Mode run")
}
$tot | Add-Member -NotePropertyName outcome -NotePropertyValue $(if ($__outcome) { "$($__outcome.outcome)" } elseif ($tot.errors) { 'failed' } else { 'ok' })
$tot | Add-Member -NotePropertyName heldDetail -NotePropertyValue $(if ($__outcome) { "$($__outcome.detail)" } else { '' })
Write-Host ("==> Done. create={0} update={1} remove={2} applied={3} skipped={4} errors={5}{6}" -f $tot.create,$tot.update,$tot.remove,$tot.applied,$tot.skipped,$tot.errors,$(if ($tot.held) { " (held for approval=$($tot.held))" } else { '' })) -ForegroundColor $(if ($tot.errors) {'Yellow'} else {'Green'})
if ($tot.outcome -eq 'held') { Write-Host "    NEEDS APPROVAL: $($tot.heldDetail)" -ForegroundColor Yellow }
Write-Host "    Log    : $logFile"
if ($script:__transcript) { try { Stop-Transcript | Out-Null } catch {} }
# Emit the structured run summary to the pipeline so callers (e.g. the scenario-bound
# runner Invoke-PimScenarioDeploy + the §31 live matrix's idempotency assertion) can
# capture the REAL create/update/remove counts -- a second pass asserting zero changes
# needs these numbers, not just a Write-Host. Tagged kind='pim-engine-summary'.
$tot
# 71.13: a run held ONLY for approval is not a failed run.
if ($tot.errors -and $tot.outcome -ne 'held') { exit 1 }
if ($FromQueue -and @($__take.notDone).Count) { exit 1 }   # a confirmed change that was not put in place
if ($__byHand -and @($res | Where-Object { $_ -and $_.PSObject.Properties['skippedReason'] -and "$($_.skippedReason)" -match 'Nothing was done here' }).Count) { exit 1 }   # BY-HAND-WAITS-1: a part was left alone
