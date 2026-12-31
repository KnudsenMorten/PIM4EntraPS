<#
.SYNOPSIS
    Verifies a PIM Manager installation at the end of the install (and any time later): it reads every result an install must leave behind, repairs what can be repaired, prints one table with the fix for each line, and refuses "done" when a required line fails.

.DESCRIPTION
    INSTALL-HARDEN-1 (PIM §99, owner 2026-10-08) -- the END-OF-INSTALL VERIFY.
    -WhatIf (or -NoRepair): every line is read and the table printed; no repair runs (each one is previewed as "What if:").
    The last step of every install path: Invoke-PimDeployAll ('verify-install'), the MSP build Master + Slave
    ('verify-install'), and the guided / trial install (Install-PimManager 'verify-install').

    Lines (Get-PimInstallVerifyRows, _PimInstallVerify.ps1, decides each one):
      superadmins         every SuperAdmin of the install is a SuperAdmin BOUND TO AN OBJECT ID in pim.Settings['ManagerAccess'];
                          a name-only SuperAdmin entry is REPORTED by name. NO repair (never written by name -- the first
                          SuperAdmin comes only through the one-time oid-bound hand-over, FIRST-SUPERADMIN-1)
      updater             the updater job exists, its PIM_UPDATE_RING reads back (+ the update-state record) REPAIRS (Deploy-PimUpdateJob)
      licence             the licence is registered (+ the install key stored / its claim queued) -- Pro, trial and MSP
      mailsender          a mail sender is set AND every sending identity (engine job + Manager) is InScope
                          (Exchange Test-ServicePrincipalAuthorization; WARNING only when Exchange is not reachable)
      alerting            the alert recipients are not empty                                               REPAIRS (Set-PimAlertRecipients)
      engine-graph        the engine job holds every required Microsoft Graph app role and the Entra role
                          Privileged Authentication Administrator (read-only check; the fix names the grant)
      engine-root-reader  the engine job holds Reader at the tenant root management group                    REPAIRS (one grant attempt)
      manager-rg-reader   the Manager holds Reader on the PIM resource group only (the System Documentation)   REPAIRS (one grant attempt; a WARNING, never a stop)
      engine-size         the engine job is at least the size its tenant count needs (framework 12.15; WARNING with the az
                          command for that tier -- 1.0 CPU / 2Gi below 15,000 objects, 4.0 / 8Gi from 15,000, run limit 7 days);
                          the same line shows + checks the Manager web app against the product size (4 CPU / 8 GiB) and
                          the database against the product tier (S3; a pinned database is said, never changed) -- PIM 100.114
      scheduler           'scheduler.jobs' is ON and the tick has run since the install (SchedulerState / the tick's last
                          execution) -- a WARNING otherwise, never a stop (PIM 100.75)
      telemetry           the Invardia support link ('telemetry.uplink') is ON and its job ('uplink') reported
                          (UplinkState): identified with a clean last result = ok; not run yet = WARNING "first report due within 60 min"; failing / anonymous on a
                          licensed install = WARNING with the reason; never a stop (PIM 100.75)
      easyauth            Easy Auth is on and every SuperAdmin may sign in
      support-sql         the Invardia Support app's read-only database access (PIM 100.116, OPEN-01): "in place" only on
                          evidence -- a database user with the Support app's id in the read role pim_support_read, read
                          from the database (and, when this check runs AS the Support app, that read is its own database
                          sign-in); the same user also in db_owner (an earlier standing grant) is a WARNING, never ok;
                          otherwise a WARNING "could not be checked" / "NOT in place" with the installation's own grant
                          command; "not checked" when no Support app was named. The line also reads whether the Support
                          app is the SQL server's administrator or in the administrator group (by its client id and its
                          object id): yes, or not readable = a WARNING with the next step. Read only. Never a stop.
      sql-host-rule      no 'AllowSetupHost' SQL firewall rule is left                                      REPAIRS when this run owns it
      managed tenant only: registered on the managing tenant, its pull subnet allowed, the first pull OK
                          (WARNING with the exact step when the managing tenant cannot be read from here)
                          -EnrollmentWait (an ENROLLED managed tenant, PIM 100.74): a subnet not allowed yet and a first pull
                          that has not succeeded are WAITING ("waiting for the managing tenant to allow this network (usually
                          within 5 minutes)") -- a follow-up, never a failure; the pull job retries every 5 minutes
    A failed line carries its fix: the published scripts (browser sign-in), the PIM Manager page, or the resume command of
    the install that ran -- never a certificate.

    CONVERGE ENGINE ACCESS (PIM 95.2k), after the lines: the Azure scopes the store defines (PIM-Assignments-Azure-Resources,
    PIM-Definitions-Resources) decide the engine's Azure rights. A defined scope the engine does not hold User Access
    Administrator at (or above) is granted it -- read back -- when repairs run; -WhatIf / -NoRepair = plan only. A refusal
    is a WARNING with the exact command for an Owner / User Access Administrator of that scope; it never changes the
    verdict. The tenant root stays opt-in (-EngineAzureRootUserAccessAdmin); never a remove, never Owner
    (engine\_shared\PIM-EngineAzureAccess.ps1).

    Exit codes: 0 done (warnings allowed); 1 a required line failed (the table says which, and how to fix it).

.NOTES
    PERMISSIONS AND CHANGES (from Confirm-PimInstall.ps1 manifest, PIM Manager, kept in step with the manifest by Test-PimScriptDocs C9p; full page: https://invardia.com/docs/pim/scripts/Confirm-PimInstall/)
    The person running it needs:
      - Reader [azureRbac, the PIM resource group (Contributor for the updater repair; Owner or User Access Administrator for the role repairs)] -- Reads the Manager app, the engine and updater jobs, their identities, role assignments and the SQL firewall rules. A repair (updater re-install, the Manager's Reader on the resource group, removing this run's 'AllowSetupHost' rule) needs the matching write right; without it the line stays failed or a warning, with its fix.
      - Member of the environment's SQL admin group (grp-pim-sql-admins), signed in through the browser or the Invardia Support app session (-UseSignedInAccount), or an admin application with a certificate (-ClientId + -CertThumbprint) [other, the environment's SQL database] -- Reads ManagerAccess, the licence, the mail sender and the alert recipients from pim.Settings; the alert-recipient repair writes them (Set-PimAlertRecipients); the SuperAdmins are only checked (bound to an object id) and never written by this check.
      - Global Reader (or any role that can read service principals and their application permission assignments) [entraRole, the tenant] -- Checks that the engine identity holds every required Microsoft Graph application permission (appRoleAssignments) and that every SuperAdmin may sign in to the Manager (Easy Auth assignments). With -SupportAppId also whether the Invardia Support app is in the SQL server's administrator group; without this role that line can read 'could not be checked' (a warning).
      - Global Administrator (only for the tenant-root Reader repair) [entraRole, the tenant root management group] -- The one grant attempt of the engine's Reader at the tenant root. Without it the line is a warning carrying the Global Administrator's command; the install is still done. Missing Graph permissions are granted by a Privileged Role Administrator with Grant-PimEnginePermissions.ps1 (printed as the fix).
      - Exchange Administrator (optional) [exchange, Exchange Online] -- Tests that each sending identity holds the scoped 'Application Mail.Send' right (Test-ServicePrincipalAuthorization). Without it the mail line is a warning; mail is optional.
    What it creates, changes or grants:
      - update pim.Settings alert recipients (empty) -- repair, via Set-PimAlertRecipients (Environment SQL database) @ this environment -- An install must not leave alerting without recipients. Undo: Manager > Settings > Alerting > Recipients.
      - update the updater job (missing or wrong ring) -- repair, via Deploy-PimUpdateJob on the running image (PIM resource group) @ this installation -- A Pro installation must keep itself updated. Undo: Delete or change the updater job (its ring is PIM_UPDATE_RING).
      - grant the engine job's managed identity -- one attempt (Azure RBAC): Reader (plus User Access Administrator with -EngineAzureRootUserAccessAdmin) @ the tenant root management group -- So the engine sees every subscription. Refused = a warning with the command. Undo: Remove the role assignment at the tenant root.
      - grant the Manager's managed identity -- one attempt (Azure RBAC): Reader @ the PIM resource group only -- The Manager's System Documentation reads its own resources. Undo: Remove the role assignment on the resource group.
      - grant the engine job's managed identity -- only at a defined Azure scope it does not already hold it at (or above), read back (Azure RBAC): User Access Administrator (never Owner) @ each Azure scope the store defines (Azure resource assignments and definitions: management groups, subscriptions, resource groups); the tenant root only with -EngineAzureRootUserAccessAdmin -- The engine creates the Azure role assignments and role policies defined there. Refused = a warning with the command; nothing is ever removed. Undo: Remove the role assignment at that scope (its description says 'converge engine access').
      - remove the 'AllowSetupHost' rule setup wrote on this computer (only with -CloseSetupHostRule and -SetupHostRuleOwner this; another rule stays) (SQL server firewall) @ the environment's SQL server -- No setup-time firewall opening is left behind. Undo: None needed (an install opens it again when it needs it).
      - create the result as JSON (done, failed, warnings, rows) (Local file (only with -OutFile)) @ this computer -- For a caller that reads the outcome. Undo: Delete the file.
    -WhatIf: Reads every line and prints the table with each fix; every repair it would make is previewed as 'What if: Performing the operation "repair" on target "install check '<line>'"' and not run, so a repairable line keeps its failed state. Nothing is written.
    Undo: Nothing to undo for the check itself. A repair is undone the way its line says: the alert recipients in the Manager's Settings, the updater job, the two Reader role assignments.
    TEST seams: -Probe param($lineId, $ctx) -> the fact for that line (replaces every live read); -Repair param($lineId, $ctx)
    -> $true when the repair ran (replaces every live repair). tests/Test-PimInstallVerify.ps1.

.LINK
    https://invardia.com/docs/pim/scripts/Confirm-PimInstall/
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('Single', 'Master', 'Slave')][string]$Role = 'Single',
    [Parameter(Mandatory)][string]$TenantId,
    [Parameter(Mandatory)][string]$SubscriptionId,
    [Parameter(Mandatory)][string]$ResourceGroup,
    [Parameter(Mandatory)][string]$SqlServerFqdn,
    [string]$SqlDatabase = 'PimPlatform',
    [string]$SqlResourceGroup,
    [string]$ManagerApp = 'ca-pim-manager',
    [string]$TickJobName = 'ca-pim-tick',
    [string]$UpdateJobName = 'ca-pim-update',
    [string]$DownlinkJobName = 'ca-pim-downlink-s6',
    [string]$EnvName,
    [string]$AcrName,
    [string]$ImageRepo = 'pim-manager',
    [string]$AcrAgentPoolName,
    [string[]]$SuperAdmins = @(),
    [string[]]$AlertRecipients = @(),
    [int]$UpdateRing = -1,
    [string]$UpdateSource,
    # community install without a feed: there is no in-cloud updater by design (Update-PimCommunity.ps1 is the updater)
    [switch]$NoUpdater,
    [switch]$LicenceExpected,
    # a trial / Pro install deployed WITHOUT a licence (ONE-LINE-INSTALL): the licence line is a reminder (warning), never a stop
    [switch]$LicenceLater,
    # why the install could not set the mail sender itself (a signed-in PERSON without an Exchange role): the line is then a
    # WARNING with the Get Started follow-up instead of a failure
    [string]$MailDeferredReason,
    # 'this' = with -CloseSetupHostRule the verify removes the 'AllowSetupHost' setup wrote on this computer (its note) and reads it back;
    # 'caller' = the install, the deploy or the MSP build owns the window and closes it afterwards (-ClosingStep); 'none' = not applicable
    [ValidateSet('this', 'caller', 'none')][string]$SetupHostRuleOwner = 'this',
    [string]$ClosingStep = 'sqlhostclose',
    [switch]$CloseSetupHostRule,
    [switch]$EngineAzureRootUserAccessAdmin,
    # PIM 100.116 (framework 4.1b): the Invardia Support app's application (client) id, when the install named one -- the
    # line 'support-sql' then proves its read-only database access (its own database user, by that id, in pim_support_read)
    [ValidatePattern('^$|^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')][string]$SupportAppId = '',
    # managed tenant: where the managing tenant is, for the lines it can read from here
    [string]$MasterSubscriptionId,
    [string]$MasterStorageAccount,
    [string]$ManagingTenantStep,
    # PIM 100.74: an ENROLLED managed tenant -- its managing tenant allows this network by itself within minutes (framework 8.15)
    [switch]$EnrollmentWait,
    # the command that re-runs this install's verify (and with it every repair): shown as the fix of a repairable line
    [string]$ResumeCommand,
    [string]$ClientId,
    [string]$CertThumbprint,
    [switch]$UseSignedInAccount,
    [switch]$NoRepair,
    [string]$OutFile,
    [scriptblock]$Probe,
    [scriptblock]$Repair,
    # TEST seams (INSTALL-FIX 100.25): -StoreRead param($kind, $name) -> the store's value for that setting, in place of
    # the SQL read ($kind 'raw' = the ValueJson column as stored; 'setting' = as Get-PimSqlSetting returns it; 'scalar' = a
    # statement; 'arm' / 'graph' = the support-sql line's Azure / Microsoft Graph read, $name = "<method> <path>"). A -Probe that
    # answers '<live>' for a line lets that line run its real code against -StoreRead. -TestLicenceCertB64: an ephemeral
    # licensing certificate for the licence line (never the real key).
    [scriptblock]$StoreRead,
    [string]$TestLicenceCertB64,
    # PIM 95.2k CONVERGE ENGINE ACCESS (after the lines): the engine's Azure rights follow the Azure scopes the store
    # defines -- User Access Administrator granted where missing (read back), a WARNING with the exact command when this
    # identity may not grant it, never a stop. -SkipEngineAzureAccess turns it off. TEST seams: -EngineAzureArm
    # param($method, $path, $body) replaces ARM; -EngineAzureRows @{ assignments = @(..); definitions = @(..) } replaces the
    # store read. Under -Probe the step runs only when one of the two seams is given.
    [switch]$SkipEngineAzureAccess,
    [scriptblock]$EngineAzureArm,
    [object]$EngineAzureRows
)

#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
. (Join-Path $here '_PimInstallVerify.ps1')
# the tenant-root helpers (Get-PimTenantRootScope / Get-PimRootAzureHoldings / Get-PimRootAzureFixCommand), pure
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-DateSafe.ps1')   # Get-PimTimeSortKey: the last job run is picked by time
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-PermissionHealth.ps1')
# PIM 95.2k: converge engine access -- the planner (pure), the read-back apply, the fix command
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-EngineAzureAccess.ps1')
# 100.31: the engine job's size for the tenant (Test-PimJobUndersized / ConvertFrom-PimTenantSizingTags), pure
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-TenantSizing.ps1')
# SCRIPT-DOC-1 (framework 12.7): every fix command this check prints carries the script's doc page + the checksum check
. (Join-Path $PSScriptRoot '_PimSignInIdentity.ps1')   # IDENTITY-MOVE-1: the identity an app / job signs in as
. (Join-Path $PSScriptRoot '_PimScriptDoc.ps1')
# PIM 100.116: the Support app's database user -- the read (by SID), pure
. (Join-Path $PSScriptRoot '_PimSupportSqlAccess.ps1')
# OPEN-01 (framework SECAUDIT-1a): the support read role pim_support_read (Get-PimSupportJitReadOnlyRole), pure
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-SupportJit.ps1')
# 🔴 The store: Connect-PimSetupStore + its token provider (PIM-Rest: Get-PimRestToken) + the reads (PIM-SqlStore:
# Get-PimSqlSetting / Invoke-PimSqlScalar) -- loaded HERE, AT FILE SCOPE. The live proof on a managing tenant
# (2026-10-08, the check run ON ITS OWN through the Invardia Support app) failed every store line twice over, and both
# were the one 71.32 scoping trap: _PimSetupSql.ps1 was dot-sourced INSIDE Get-CvStore, so everything it loads was
# discarded when that function returned --
#   1. "The term 'Get-PimSqlSetting' is not recognized" (inside an install the caller had happened to load the store);
#   2. with the store loaded, "Login failed for user ''": New-PimSqlConnection found NO Get-PimRestToken, so the
#      connection carried no token at all -- in -UseSignedInAccount mode the signed-in az session's SQL token
#      (https://database.windows.net/, minted and checked by Connect-PimSignedInSql) never reached it. The SPN path
#      had the same hole. Loaded at file scope, both identities reach every store read.
# Always loaded (never "only if a caller has not"): what a caller happened to load is exactly what hid cause 1 inside an install.
. (Join-Path $here '_PimSetupSql.ps1')
# §100.41: the ARM / Graph REST layer for the live reads (no az) -- file scope, always (same 71.32 rule).
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-ArmSetup.ps1')
# 🔴 INSTALL-FIX (100.25 item 1, 2026-10-09): the licence functions -- loaded HERE, AT FILE SCOPE, ALWAYS. The licence
# line loaded PIM-License.ps1 only "if Get-PimLicense is not loaded yet", INSIDE Get-CvFact. Install-PimManager (the caller)
# has it loaded, so nothing was loaded here, and the caller's Get-PimLicense ran in THIS script, where its $script: trusted
# signing certificates do not exist -- every licence read "Invalid", and a production install refused "done" while its licence
# step had just stored and read back a Valid licence. Loaded here, the certificates live in this script's own scope.
# PIM 100.75: the feature catalog (Resolve-PimFeatureGate -- 'scheduler.jobs' / 'telemetry.uplink' with the catalog defaults),
# file scope, BEFORE the licence line below (it loads PIM-License.ps1 itself; the explicit load stays the last word).
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-FeatureCatalog.ps1')
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-License.ps1')
$null = Start-PimScriptRun -Script 'Confirm-PimInstall'
$script:cvRc = 0
$script:cvCmdlet = $PSCmdlet
try {
$norm = { param($l) @(@($l) | ForEach-Object { "$_" -split '[,;]' } | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) }
$SuperAdmins = @(& $norm $SuperAdmins); $AlertRecipients = @(& $norm $AlertRecipients)
$sqlServer = ("$SqlServerFqdn".Trim() -split '\.')[0]
$sqlRg = if ("$SqlResourceGroup".Trim()) { "$SqlResourceGroup".Trim() } else { $ResourceGroup }
$ctx = [ordered]@{ role = $Role; tenantId = $TenantId; subscriptionId = $SubscriptionId; resourceGroup = $ResourceGroup; sqlServerFqdn = $SqlServerFqdn
                   superAdmins = $SuperAdmins; alertRecipients = $AlertRecipients; updateRing = $UpdateRing; noUpdater = [bool]$NoUpdater
                   setupHostRuleOwner = $SetupHostRuleOwner; closeSetupHostRule = [bool]$CloseSetupHostRule; mailDeferredReason = "$MailDeferredReason" }
$idArgs = if ($UseSignedInAccount) { @{ UseSignedInAccount = $true } } else { @{ ClientId = $ClientId; CertThumbprint = $CertThumbprint } }

# ============================================================================ live reads (replaced by -Probe in tests)
$script:cv = @{}
# §100.41 (NO-AZ, framework 12.17): every live read goes over ARM / Graph REST (engine\_shared\PIM-ArmSetup.ps1) with a
# token from PIM-Rest's ONE client -- the signed-in session (Invardia Support app / browser) or the certificate identity.
# Connected lazily (the first live read), so a -Probe run never signs in.
function Connect-CvRest {
    if ($script:cv.ContainsKey('rest')) { return }
    # (PIM-Rest via _PimSetupSql.ps1 and PIM-ArmSetup.ps1 are loaded at FILE scope above -- 71.32: never inside a function)
    if ($UseSignedInAccount) {
        # the build's step launcher / the guided install already pointed PIM-Rest at the signed-in session: keep it
        if (-not $global:PIM_SetupRestMode -and -not $global:PIM_SignedInAccount) { [void](Connect-PimSetupRest -TenantId $TenantId -SubscriptionId $SubscriptionId) }
    } elseif ("$ClientId".Trim() -and "$CertThumbprint".Trim()) {
        [void](Connect-PimSetupRest -TenantId $TenantId @idArgs)   # the certificate identity ($idArgs: ClientId + CertThumbprint)
    }
    $script:cv['rest'] = $true
}
function Get-CvToken([string]$Resource) {
    Connect-CvRest
    $t = ''; try { $t = "$(Get-PimRestToken -Resource $Resource -TenantId $TenantId)".Trim() } catch { $t = '' }
    return $t
}
function Get-CvArm([string]$Path, [string]$Api = 'aca', [switch]$All) {
    # a failed read THROWS (the line is "not checked: <reason>"); a missing resource answers $null
    Connect-CvRest
    Invoke-PimSetupArm -Path $Path -ApiVersion (Get-PimSetupApiVersion $Api) -NotFoundOk -All:$All
}
function Get-CvResId([string]$Type, [string]$Name, [string]$Child = '', [string]$Rg = $ResourceGroup) { Connect-CvRest; Get-PimArmResourceId $SubscriptionId $Rg $Type $Name $Child }
function Invoke-CvGraph([string]$Path, [switch]$All) {
    $tok = Get-CvToken 'https://graph.microsoft.com'
    if (-not $tok) { throw 'no Microsoft Graph token for the signed-in identity' }
    $u = if ($Path -match '^https://') { $Path } else { "https://graph.microsoft.com/beta/$Path" }
    if (-not $All) { return (Invoke-RestMethod -Uri $u -Headers @{ Authorization = "Bearer $tok" } -TimeoutSec 60) }
    $items = @()
    while ($u) { $r = Invoke-RestMethod -Uri $u -Headers @{ Authorization = "Bearer $tok" } -TimeoutSec 60; $items += @($r.value); $u = "$($r.'@odata.nextLink')"; if ($u) { $u = Get-PimNextPage -Next $u -From 'https://graph.microsoft.com' } }
    return $items
}
function New-CvStoreError([string]$Message) {
    # A store read that failed is "not checked (could not read the store: <reason>)", never "<the thing> is missing":
    # the exception carries a marker the fact keeps (store = $true) so the row can say so.
    $m = (("$Message" -split "`n")[0]) -replace '^Exception calling "[^"]+" with "\d+" argument\(s\): ', ''
    $e = [System.InvalidOperationException]::new("$m".Trim().Trim('"')); $e.Data['pimStore'] = $true
    return $e
}
function Get-CvStore {
    if ($script:cv.ContainsKey('cs')) { return $script:cv['cs'] }
    # a connect that failed once fails every store line with the same reason (no second sign-in attempt per line)
    if ($script:cv.ContainsKey('csErr')) { throw (New-CvStoreError $script:cv['csErr']) }
    try { $script:cv['cs'] = Connect-PimSetupStore -SqlServerFqdn $SqlServerFqdn -SqlDatabase $SqlDatabase -TenantId $TenantId @idArgs }
    catch { $script:cv['csErr'] = "$($_.Exception.Message)"; throw (New-CvStoreError $script:cv['csErr']) }
    return $script:cv['cs']
}
function Invoke-CvStoreRead([scriptblock]$Read) {
    # Every store read runs through here: connect (signed-in az token, or the SPN), then the read; any failure is a STORE failure.
    $cs = Get-CvStore
    try { return (& $Read $cs) } catch { throw (New-CvStoreError "$($_.Exception.Message)") }
}
function Get-CvSettingRaw([string]$Name) {
    # the ValueJson column exactly as stored (a licence is a JSON string literal holding the licence document)
    if ($StoreRead) { return (& $StoreRead 'raw' $Name) }
    return (Invoke-CvStoreRead { param($cs) Invoke-PimSqlScalar -ConnectionString $cs -Sql 'SELECT ValueJson FROM pim.Settings WHERE Name = @n' -Parameters @{ n = $Name } })
}
function Get-CvSetting([string]$Name) {
    # DATA-PIM-001: 'ManagerAccess' = the active grants of pim.AccessGrant (the settings row is no longer read)
    if ($Name -eq 'ManagerAccess' -and -not $StoreRead) {
        if (-not (Get-Command Get-PimAccessGrantModel -ErrorAction SilentlyContinue)) { . (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-AccessGrant.ps1') }
        return (Invoke-CvStoreRead { param($cs) Get-PimAccessGrantModel -ConnectionString $cs })
    }
    $v = if ($StoreRead) { & $StoreRead 'setting' $Name } else { Invoke-CvStoreRead { param($cs) Get-PimSqlSetting -ConnectionString $cs -Name $Name } }
    if ($v -is [string]) { try { $v = $v | ConvertFrom-Json } catch { } }
    return $v
}
function Get-CvMiOid([string]$Kind, [string]$Name) {
    $k = "mi:${Kind}:${Name}"; if ($script:cv.ContainsKey($k)) { return $script:cv[$k] }
    $res = Get-CvArm (Get-CvResId $(if ($Kind -eq 'job') { 'Microsoft.App/jobs' } else { 'Microsoft.App/containerApps' }) $Name)
    # IDENTITY-MOVE-1 (2026-11-09): the identity it SIGNS IN AS (id-pim-<role> after the move), never the retired system one
    $script:cv[$k] = Get-PimSignInPrincipalId -Resource $res; return $script:cv[$k]
}

function Get-CvSupportServerAdmin {
    # SUPPORT-APP-DB-1: is the Support app the SQL server's administrator, or in the administrator group? READ ONLY (ARM GET,
    # Graph GET, and checkMemberObjects, which only answers). Never throws. -> @{ state; group; reason }:
    # clear | server-admin | group-member | unread. Anything not SEEN is 'unread', never 'clear'.
    $ans = { param($s, $why = '', $g = '') @{ state = $s; reason = (("$why" -split "`n")[0]).Trim(); group = "$g".Trim() } }
    try {
        $supAppId = "$SupportAppId".Trim()
        if ($StoreRead) {
            $admArm = { param($m, $p, $b) & $StoreRead 'arm' "$m $p" }
            $admGraph = { param($m, $p, $b) & $StoreRead 'graph' "$m $p" }
        } else {
            Connect-CvRest
            $admArm = { param($m, $p, $b) Invoke-PimSetupArm -Method $m -Path $p -Body $b -ApiVersion (Get-PimSetupApiVersion sql) }
            $admGraph = { param($m, $p, $b) Invoke-PimSetupGraph -Method $m -Path $p -Body $b -Beta }
        }
        $rd = Read-PimSupportSqlServerAdmin -Arm $admArm -SubscriptionId $SubscriptionId -ResourceGroup $sqlRg -Name $sqlServer
        if ("$($rd.state)" -ne 'read') { return (& $ans 'unread' "the SQL server's administrator could not be read ($($rd.detail))") }
        $admSid = "$($rd.admin['sid'])".Trim(); $admLogin = "$($rd.admin['login'])".Trim()
        # by the client id first: that needs no Microsoft Graph
        if (Test-PimSupportAppIsSqlAdmin -AdminSid $admSid -SupportAppId $supAppId) { return (& $ans 'server-admin') }
        # then by the object id of its service principal here (picked by its app id, never the first row of an answer)
        $spF = [uri]::EscapeDataString("appId eq '$supAppId'")
        $supSp = @(Get-PimSupportSqlGraphAll -Graph $admGraph -Path "/servicePrincipals?`$select=id,appId,displayName&`$filter=$spF" | Where-Object { $_ -and "$($_.appId)" -ieq $supAppId }) | Select-Object -First 1
        if ($supSp -and (Test-PimSupportAppIsSqlAdmin -AdminSid $admSid -SupportObjectId "$($supSp.id)")) { return (& $ans 'server-admin') }
        $kind = Get-PimSupportSqlAdminKind -Graph $admGraph -PrincipalType "$($rd.admin['principalType'])" -Sid $admSid
        if ("$($kind.kind)" -eq 'other') { return (& $ans 'clear') }   # another person or application
        if ("$($kind.kind)" -ne 'group') { return (& $ans 'unread' "$($kind.detail)") }
        $mem = Get-PimSupportSqlAdminGroupMember -Graph $admGraph -SupportAppId $supAppId -GroupId $admSid
        switch ("$($mem.state)") {
            'member'     { return (& $ans 'group-member' '' $admLogin) }
            'not-member' { return (& $ans 'clear') }
            'no-sp'      { return (& $ans 'clear') }   # the application is not in this tenant, so it is in no group here
        }
        return (& $ans 'unread' "$($mem.detail)")
    } catch { return (& $ans 'unread' "$($_.Exception.Message)") }
}

function Get-CvFact([string]$Id) {
    if ($Probe) { $pf = & $Probe $Id $ctx; if (-not ($pf -is [string] -and $pf -eq '<live>')) { return $pf } }
    try {
        switch ($Id) {
            'superadmins' {
                $cur = Get-CvSetting 'ManagerAccess'
                $stored = @(if ($cur -and $cur.PSObject.Properties['managerAccess']) { $cur.managerAccess } elseif ($cur) { $cur })
                return @{ readable = $true; stored = $stored; want = $SuperAdmins }
            }
            'updater' {
                if ($NoUpdater) { return @{ readable = $true; notApplicable = $true; reason = 'community edition without a release feed: no in-cloud updater by design -- keep it current with tools\setup\Update-PimCommunity.ps1 -Apply' } }
                $updJob = Get-CvArm (Get-CvResId 'Microsoft.App/jobs' $UpdateJobName)
                if (-not $updJob) { return @{ readable = $true; jobExists = $false } }
                $jobEnv = @($updJob.properties.template.containers)[0].env
                $ring = "$(@(@($jobEnv) | Where-Object { "$($_.name)" -eq 'PIM_UPDATE_RING' }) | Select-Object -First 1 | ForEach-Object { $_.value })".Trim()
                $us = Get-CvSetting 'UpdateState'
                $seed = [bool](Select-String -LiteralPath (Join-Path $here '_PimUpdateRing.ps1') -Pattern 'function Get-PimUpdateStateSeedPlan' -Quiet)
                return @{ readable = $true; jobExists = $true; ringEnv = $ring; wantRing = $(if ($UpdateRing -ge 0) { "$UpdateRing" } else { '' }); seedSupported = $seed; stateRing = "$(Get-PimFactValue $us 'ring')".Trim() }
            }
            'licence' {
                # pim.Settings stores the licence as a JSON STRING LITERAL holding the document: always unwrap it
                # (ConvertFrom-PimLicenseSettingRaw, loaded at file scope above) -- the raw string itself never reaches Get-PimLicense.
                $txt = ConvertFrom-PimLicenseSettingRaw (Get-CvSettingRaw 'License')
                $st = ''; $why = ''
                if ($txt) {
                    try { $lic = if ($TestLicenceCertB64) { Get-PimLicense -LicenseText $txt -PublicCertB64 $TestLicenceCertB64 } else { Get-PimLicense -LicenseText $txt }; $st = "$($lic.Status)"; $why = "$($lic.Reason)" }
                    catch { $st = 'Unreadable'; $why = "$($_.Exception.Message)" }
                }
                $key = "$(Get-CvSetting 'InvardiaInstallKey')".Trim()
                $trig = @(@(Get-CvSetting 'SchedulerTriggers') | Where-Object { $_ -and "$($_.type)" -eq 'install-key' })
                $claim = Get-CvSetting 'InstallKeyClaimState'
                # INSTALL-LICENCE-KNOCK-1: has the engine sent the licence request (LicenceRequestState.requestedUtc), or is it queued?
                $knTrig = @(@(Get-CvSetting 'SchedulerTriggers') | Where-Object { $_ -and "$($_.type)" -eq 'licence-request' })
                $lrs = $null; try { $lrs = Get-CvSetting 'LicenceRequestState' } catch { $lrs = $null }
                $knAt = Get-PimFactValue $lrs 'requestedUtc'; $knAt = if ($knAt -is [datetime]) { $knAt.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { "$knAt" }
                return @{ readable = $true; present = [bool]$txt; status = $st; reason = $(if ($st -notin 'Valid', 'Grace') { $why } else { '' }); installKey = ([bool]$key -or "$(Get-PimFactValue $claim 'action')" -eq 'claimed'); claimQueued = [bool]$trig.Count
                          knockQueued = [bool]$knTrig.Count; knockSentUtc = "$knAt".Trim(); knockStatus = "$(Get-PimFactValue $lrs 'status')".Trim() }
            }
            'mailsender' {
                $sender = "$(Get-CvSetting 'MailSender')".Trim().Trim('"')
                $f = @{ readable = $true; sender = $sender; deferredReason = "$MailDeferredReason".Trim(); exoReachable = $false; identities = @(); exoError = '' }
                if (-not $sender) { return $f }
                # INSTALL-FIX (100.25 item 4): the PRIMARY SMTP address the customer chose. MailSender is the mailbox's UPN
                # (BUG-296); the address is the record the mail-sender setup stored (pim.Settings 'MailSenderAddress', only while
                # it belongs to THIS sender), else the directory's own 'mail' of that UPN (Microsoft Graph, no Exchange needed).
                $rec = $null; try { $rec = Get-CvSetting 'MailSenderAddress' } catch { $rec = $null }
                $f.address = if ($rec -and "$(Get-PimFactValue $rec 'sender')".Trim() -ieq $sender) { "$(Get-PimFactValue $rec 'address')".Trim() } else { '' }
                if (-not $f.address -and -not $StoreRead) { try { $f.address = "$((Invoke-CvGraph "users/$([uri]::EscapeDataString($sender))?`$select=mail").mail)".Trim() } catch { $f.address = '' } }
                $ids = @()
                foreach ($res in @(@{ kind = 'job'; name = $TickJobName; label = "engine job $TickJobName" }, @{ kind = 'app'; name = $ManagerApp; label = "Manager $ManagerApp" })) {
                    $oid = ''; try { $oid = Get-CvMiOid $res.kind $res.name } catch { $oid = '' }
                    if (-not $oid) { continue }
                    $app = ''; try { $app = "$((Invoke-CvGraph "servicePrincipals/$oid`?`$select=appId").appId)".Trim() } catch { $app = '' }
                    $ids += @{ label = $res.label; objectId = $oid; appId = $app; inScope = $null }
                }
                $f.identities = $ids
                $tok = Get-CvToken 'https://outlook.office365.com'
                if (-not $tok) { $f.exoError = 'no Exchange Online token for the installer'; return $f }
                $exo = "https://outlook.office365.com/adminapi/beta/$TenantId/InvokeCommand"
                $h = @{ Authorization = "Bearer $tok"; 'Content-Type' = 'application/json; charset=utf-8'; 'X-ResponseFormat' = 'json'; 'X-AnchorMailbox' = "UPN:$sender" }
                foreach ($i in $ids) {
                    if (-not $i.appId) { $i.inScope = $false; continue }
                    $body = @{ CmdletInput = @{ CmdletName = 'Test-ServicePrincipalAuthorization'; Parameters = @{ Identity = $i.appId; Resource = $sender } } } | ConvertTo-Json -Depth 6
                    try { $r = Invoke-RestMethod -Method POST -Uri $exo -Headers $h -Body ([Text.Encoding]::UTF8.GetBytes($body)) -TimeoutSec 90 }
                    catch {
                        $m = "$($_.Exception.Message)"
                        if ($m -match '\b(401|403)\b|Unauthorized|Forbidden') { $f.exoReachable = $false; $f.exoError = 'Exchange refused the installer (no Exchange role)'; return $f }
                        $i.inScope = $false; continue
                    }
                    $f.exoReachable = $true
                    $i.inScope = [bool](@(@($r.value) | Where-Object { "$($_.RoleName)" -eq 'Application Mail.Send' -and "$($_.InScope)" -eq 'True' }).Count)
                }
                if ($ids.Count -and -not @($ids | Where-Object { $_.appId }).Count) { $f.exoReachable = $true }
                return $f
            }
            'alerting' {
                $a = Get-CvSetting 'Alerting'
                return @{ readable = $true; recipients = @(& $norm (Get-PimFactValue $a 'recipients')) }
            }
            'engine-graph' {
                if (-not (Get-Command Get-PimGraphAppRoleMap -ErrorAction SilentlyContinue)) { . (Join-Path $here '_PimSetupShared.ps1') }
                $oid = Get-CvMiOid 'job' $TickJobName
                if (-not $oid) { return @{ readable = $false; error = "the engine job '$TickJobName' has no managed identity" } }
                $map = Get-PimGraphAppRoleMap -RoleSet Engine
                $have = @(Invoke-CvGraph "servicePrincipals/$oid/appRoleAssignments" -All | ForEach-Object { "$($_.appRoleId)".ToLowerInvariant() })
                # PERMISSIONS-FEATURE-GRANTS-1: a FEATURE right (Intune / Defender XDR -> connectors.workload) is given at every
                # setup, but a customer may refuse it, so it is never "missing" here; the updater's permission check
                # names one that is missing while its feature is on.
                $featR = @{}; if (Get-Command Get-PimGraphFeatureRights -ErrorAction SilentlyContinue) { $featR = Get-PimGraphFeatureRights }
                $miss = @($map.Keys | Where-Object { -not $featR.Contains("$_") -and "$($map[$_])".ToLowerInvariant() -notin $have } | Sort-Object)
                # ADMIN-DISABLE-PROTECTED-1 (b): the engine's Entra directory role (Privileged Authentication Administrator).
                # An unreadable read = $null = not checked (never "missing"); the line then reports the app roles only.
                $dirMiss = $null
                if (Get-Command Get-PimEngineDirectoryRolePlan -ErrorAction SilentlyContinue) {
                    try {
                        $dra = @(Invoke-CvGraph "roleManagement/directory/roleAssignments?`$filter=principalId eq '$oid'" -All)
                        $dirMiss = @(Get-PimEngineDirectoryRolePlan -Assignments $dra | Where-Object { $_.action -eq 'grant' } | ForEach-Object { "$($_.role)" })
                    } catch { $dirMiss = $null }
                }
                return @{ readable = $true; missing = $miss; required = @($map.Keys | Where-Object { -not $featR.Contains("$_") }).Count; objectId = $oid; dirRolesReadable = ($null -ne $dirMiss); dirRolesMissing = @($dirMiss | Where-Object { $_ }) }
            }
            'engine-root-reader' {
                # (Get-PimRootAzureHoldings is loaded at the top: PIM-PermissionHealth.ps1)
                $oid = Get-CvMiOid 'job' $TickJobName
                if (-not $oid) { return @{ readable = $false; error = "the engine job '$TickJobName' has no managed identity" } }
                $scope = Get-PimTenantRootScope -TenantId $TenantId
                $asg = @(Get-PimArmRoleAssignments -Scope $scope -PrincipalId $oid -IncludeInherited -SubscriptionId $SubscriptionId)
                $hold = Get-PimRootAzureHoldings -Assignments $asg -TenantId $TenantId
                return @{ readable = $true; reader = [bool]$hold.reader; scope = $scope; objectId = $oid }
            }
            'manager-rg-reader' {
                # PIM 100.22 (b): Reader assigned AT the resource group itself (never read as "covered" by something wider).
                if (-not (Get-Command Get-PimManagerRgReaderScope -ErrorAction SilentlyContinue)) { . (Join-Path $here '_PimSetupShared.ps1') }
                $oid = Get-CvMiOid 'app' $ManagerApp
                if (-not $oid) { return @{ readable = $false; error = "the Manager '$ManagerApp' has no managed identity" } }
                $scope = Get-PimManagerRgReaderScope -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
                $asg = @(Get-PimArmRoleAssignments -Scope $scope -PrincipalId $oid -Role 'Reader' -SubscriptionId $SubscriptionId)
                $held = @($asg | Where-Object { $_ -and "$($_.scope)".TrimEnd('/') -ieq $scope })
                return @{ readable = $true; reader = [bool]$held.Count; scope = $scope; objectId = $oid }
            }
            'engine-first-run' {
                $ex = @(Get-CvArm (Get-CvResId 'Microsoft.App/jobs' $TickJobName 'executions') -All | Where-Object { $_ })
                $last = @($ex | Sort-Object { Get-PimTimeSortKey $_.properties.startTime } -Descending) | Select-Object -First 1
                return @{ readable = $true; status = "$($last.properties.status)"; at = "$($last.properties.startTime)" }
            }
            'scheduler' {
                # PIM 100.75: the switch (catalog default when nothing is stored), the newest job stamp the tick wrote
                # (SchedulerState jobs[].lastRunUtc / lastFinishedUtc), and the tick job's latest execution (ARM, best-effort).
                $gates = (Resolve-PimFeatureGate -Raw (Get-CvSetting 'FeatureGates')).gates
                $ss = Get-CvSetting 'SchedulerState'; if ($ss -is [string]) { try { $ss = $ss | ConvertFrom-Json } catch { $ss = $null } }
                $newest = $null
                foreach ($sj in @(Get-PimFactValue $ss 'jobs')) {
                    foreach ($p in 'lastRunUtc', 'lastFinishedUtc') {
                        $t = $null; try { if ("$(Get-PimFactValue $sj $p)".Trim()) { $t = ([datetime](Get-PimFactValue $sj $p)).ToUniversalTime() } } catch { $t = $null }
                        if ($t -and (-not $newest -or $t -gt $newest)) { $newest = $t }
                    }
                }
                $st = ''; $at = ''
                if (-not $StoreRead) {
                    try {
                        $ex = @(Get-CvArm (Get-CvResId 'Microsoft.App/jobs' $TickJobName 'executions') -All | Where-Object { $_ })
                        $lx = @($ex | Sort-Object { Get-PimTimeSortKey $_.properties.startTime } -Descending) | Select-Object -First 1
                        $st = "$($lx.properties.status)"; $at = "$($lx.properties.startTime)"
                    } catch { $st = '' }
                }
                return @{ readable = $true; schedulerOn = [bool]$gates['scheduler.jobs']; lastTickUtc = $(if ($newest) { $newest.ToString('o') } else { '' }); tickStatus = $st; tickAt = $at }
            }
            'telemetry' {
                # PIM 100.75: what the uplink job recorded (UplinkState) + the switches + whether a usable install key is stored.
                $gates = (Resolve-PimFeatureGate -Raw (Get-CvSetting 'FeatureGates')).gates
                $us = Get-CvSetting 'UplinkState'; if ($us -is [string]) { try { $us = $us | ConvertFrom-Json } catch { $us = $null } }
                $raw = "$(Get-CvSetting 'InvardiaInstallKey')".Trim().Trim('"')
                return @{ readable = $true; uplinkOn = [bool]$gates['telemetry.uplink']; schedulerOn = [bool]$gates['scheduler.jobs']
                          mode = "$(Get-PimFactValue $us 'mode')"; lastResult = "$(Get-PimFactValue $us 'lastResult')"; lastCycleUtc = "$(Get-PimFactValue $us 'lastCycleUtc')"
                          lastFailed = (Get-PimFactValue $us 'lastFailed'); keyStored = [bool]$raw; keyValid = [bool]($raw -match '^inv-[A-Za-z0-9_-]{20,100}$') }
            }
            'engine-size' {
                # 100.31 / framework 12.15: the job's size vs the tier for the tenant count RECORDED on it at install (its
                # pim-sizing-* tags); no recorded count -> counted now (Graph $count as the installer). Never a stop.
                $jo = Get-CvArm (Get-CvResId 'Microsoft.App/jobs' $TickJobName)
                if (-not $jo) { return @{ readable = $false; error = "the engine job '$TickJobName' was not found" } }
                $res = @($jo.properties.template.containers)[0].resources
                $rec = ConvertFrom-PimTenantSizingTags -Tags $jo.tags -Job $TickJobName
                $counts = $rec.counts; $from = "recorded $($rec.sizedUtc)"
                if (-not $rec.recorded) {
                    $tok = Get-CvToken 'https://graph.microsoft.com'
                    if (-not $tok) { return @{ readable = $false; error = 'no tenant size is recorded on the job, and no Microsoft Graph token to count it' } }
                    $cnt = Get-PimTenantObjectCounts -GraphGet { param($p) Invoke-RestMethod -Uri ('https://graph.microsoft.com/beta' + $p) -Headers @{ Authorization = "Bearer $tok"; ConsistencyLevel = 'eventual' } -TimeoutSec 60 }
                    if (-not $cnt.ok) { return @{ readable = $false; error = "no tenant size is recorded on the job, and counting failed: $($cnt.error)" } }
                    $counts = @{ Users = $cnt.Users; Groups = $cnt.Groups; ServicePrincipals = $cnt.ServicePrincipals }; $from = 'counted now'
                }
                $u = Test-PimJobUndersized -Counts $counts -Cpu "$($res.cpu)" -Memory "$($res.memory)" -ReplicaTimeout ([int]"0$($jo.properties.configuration.replicaTimeout)") `
                        -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -JobName $TickJobName -Settings $rec.settings
                $sizeFact = @{ readable = $true; undersized = [bool]$u.undersized; reason = "$($u.reason) ($from)"; command = "$($u.command)" }
                # PIM 100.114 (owner 2026-10-12): the Manager web app against the product size (4 CPU / 8 GiB, or the size the
                # customer set) and the database against the product tier (S3; a pin below it is said, never changed). Each
                # is its own read: one that fails is "not read", never a failed check and never a hidden one.
                try {
                    $ma = Get-CvArm (Get-CvResId 'Microsoft.App/containerApps' $ManagerApp)
                    $mres = @(@($ma.properties.template.containers) | Where-Object { $_ -and "$($_.name)" -ne 'signin-front' })[0].resources   # the Manager, never [0] = the sign-in front
                    $mu = Test-PimManagerAppUndersized -Cpu "$($mres.cpu)" -Memory "$($mres.memory)" -Tags $ma.tags -AppName $ManagerApp -App $ma
                    $sizeFact['manager'] = @{ readable = [bool]$mu.readable; undersized = [bool]$mu.undersized; reason = "$($mu.reason)"; fix = "$($mu.fix)" }
                } catch { $sizeFact['manager'] = @{ readable = $false; undersized = $false; reason = "the Manager web app's size was not read: $((("$($_.Exception.Message)") -split "`n")[0])"; fix = '' } }
                try {
                    if (-not "$sqlServer".Trim()) { throw 'no SQL server name' }
                    $dbo = Get-CvArm (Get-CvResId 'Microsoft.Sql/servers' $sqlServer "databases/$SqlDatabase" $sqlRg) 'sql'
                    $dbPin = ''; if ($dbo -and $dbo.tags -and $dbo.tags.PSObject.Properties['pim-sql-tier-pin']) { $dbPin = "$($dbo.tags.'pim-sql-tier-pin')" }
                    $du = Test-PimSqlTierBelowDefault -Current (Resolve-PimSqlServiceObjective -Database $dbo) -Pin $dbPin -ElasticPool "$($dbo.properties.elasticPoolId)" -CurrentMaxSizeBytes $dbo.properties.maxSizeBytes -Database $SqlDatabase
                    $sizeFact['database'] = @{ readable = [bool]$du.readable; below = [bool]$du.below; reason = "$($du.reason)"; fix = "$($du.fix)" }
                } catch { $sizeFact['database'] = @{ readable = $false; below = $false; reason = "the database tier was not read: $((("$($_.Exception.Message)") -split "`n")[0])"; fix = '' } }
                return $sizeFact
            }
            'easyauth' {
                # ARM's authConfigs/current carries platform / identityProviders under .properties (az flattened them)
                $auth = (Get-CvArm (Get-CvResId 'Microsoft.App/containerApps' $ManagerApp 'authConfigs/current')).properties
                # GUIDED-INSTALL-FRONT (2026-10-21): a PIM Manager behind the sign-in front has Easy Auth OFF by design -- the
                # front's own registration (SIGNIN_CLIENT_ID) then decides who may sign in, and its settings must be complete.
                $caApp = Get-CvArm (Get-CvResId 'Microsoft.App/containerApps' $ManagerApp)
                $reg = Get-PimManagerSignInRegistration -App $caApp -Auth $auth
                if ($reg.layer -eq 'none') { return @{ readable = $true; ok = $false; reason = "$($reg.reason)" } }
                if (@($reg.missing).Count) { return @{ readable = $true; ok = $false; reason = "$($reg.reason)" } }
                $appId = "$($reg.appId)".Trim()
                if (-not $appId) { return @{ readable = $true; ok = $false; reason = $(if ($reg.layer -eq 'signin-front') { 'the sign-in front names no Microsoft Entra application (SIGNIN_CLIENT_ID)' } else { 'Easy Auth has no Microsoft Entra registration' }) } }
                $sp = @(Invoke-CvGraph "servicePrincipals?`$filter=appId eq '$appId'&`$select=id,appRoleAssignmentRequired,displayName" -All) | Select-Object -First 1
                if (-not $sp) { return @{ readable = $true; ok = $false; reason = "the Easy Auth application $appId has no service principal in this tenant" } }
                $assigned = @(Invoke-CvGraph "servicePrincipals/$($sp.id)/appRoleAssignedTo?`$select=principalId" -All | ForEach-Object { "$($_.principalId)" })
                $sa = @()
                foreach ($u in $SuperAdmins) {
                    $id = ''; $groups = @()
                    try { $id = "$((Invoke-CvGraph "users/$([uri]::EscapeDataString($u))?`$select=id").id)" } catch { $id = '' }
                    if ($id -and [bool]$sp.appRoleAssignmentRequired) { try { $groups = @(Invoke-CvGraph "users/$id/transitiveMemberOf/microsoft.graph.group?`$select=id" -All | ForEach-Object { "$($_.id)" }) } catch { $groups = @() } }
                    $sa += @{ upn = $u; id = $id; groupIds = $groups }
                }
                $v = Test-PimEasyAuthSignInAllowed -Enabled $true -AssignmentRequired ([bool]$sp.appRoleAssignmentRequired) -AssignedPrincipalIds $assigned -SuperAdmins $sa
                return @{ readable = $true; ok = $v.ok; reason = "$(if ($reg.layer -eq 'signin-front') { 'sign-in front: ' } else { 'Easy Auth: ' })$($v.reason)"; appName = "$($sp.displayName)"; layer = "$($reg.layer)" }
            }
            'schema-owner' {
                if (-not (Get-Command Get-PimSqlSchemaOwnerReadSql -ErrorAction SilentlyContinue)) { . (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-SqlAccess.ps1') }
                $soQ = Get-PimSqlSchemaOwnerReadSql
                $soA = if ($StoreRead) { & $StoreRead 'scalar' $soQ } else { Invoke-CvStoreRead { param($cs) Invoke-PimSqlScalar -ConnectionString $cs -Sql $soQ } }
                return @{ readable = $true; answer = "$soA" }
            }
            'support-sql' {
                # PIM 100.116 (framework 4.1b item 3). Evidence 1: a database user with the Support app's id (the client id
                # as a SID), in the role -- read from the database. Evidence 2, where this run has it: the read itself was a
                # database sign-in AS the Support app (the SQL token's application id is the Support app's).
                if (-not "$SupportAppId".Trim()) { return @{ readable = $true; notApplicable = $true; reason = 'not checked: no Invardia Support app was named to this check (no support access was asked for, or -SupportAppId was not passed)' } }
                # OPEN-01 (framework SECAUDIT-1a): the role is the READ role pim_support_read; db_owner held as a standing
                # right (an earlier grant) is read too and never counts as "in place"
                $supRole = Get-PimSupportJitReadOnlyRole
                # SUPPORT-APP-DB-1: read on its own, so a database that does not answer never hides an administrator right
                $supAdm = Get-CvSupportServerAdmin
                try {
                    $supQ = Get-PimSupportSqlUserReadSql -AppId $SupportAppId -Role $supRole
                    $supRaw = if ($StoreRead) { & $StoreRead 'scalar' $supQ } else { Invoke-CvStoreRead { param($cs) Invoke-PimSqlScalar -ConnectionString $cs -Sql $supQ } }
                    $supSt = ConvertFrom-PimSupportSqlUserRead $supRaw
                    $supOwnQ = Get-PimSupportSqlUserReadSql -AppId $SupportAppId -Role 'db_owner'
                    $supOwnRaw = if ($StoreRead) { & $StoreRead 'scalar' $supOwnQ } else { Invoke-CvStoreRead { param($cs) Invoke-PimSqlScalar -ConnectionString $cs -Sql $supOwnQ } }
                    $supOwner = [bool](ConvertFrom-PimSupportSqlUserRead $supOwnRaw).inRole
                } catch { return @{ readable = $false; error = (("$($_.Exception.Message)" -split "`n")[0]); store = [bool]($_.Exception.Data -and $_.Exception.Data.Contains('pimStore')); serverAdmin = $supAdm } }
                $asSup = $null
                if (-not $StoreRead) {
                    try {
                        $supTok = Get-CvToken 'https://database.windows.net'
                        if ($supTok -and (Get-Command ConvertFrom-PimJwtClaims -ErrorAction SilentlyContinue)) {
                            $supClaims = ConvertFrom-PimJwtClaims -Token $supTok
                            $supTokApp = "$(if ($supClaims.appid) { $supClaims.appid } else { $supClaims.azp })".Trim()
                            $supIsUser = [bool]"$(if ($supClaims.upn) { $supClaims.upn } else { $supClaims.unique_name })".Trim()
                            $asSup = ((-not $supIsUser) -and $supTokApp -ieq "$SupportAppId".Trim())
                        }
                    } catch { $asSup = $null }
                    $supTok = $null
                }
                return @{ readable = $true; userName = "$($supSt.userName)"; inRole = [bool]$supSt.inRole; role = $supRole; standingOwner = $supOwner; signedInAsSupport = $asSup; serverAdmin = $supAdm }
            }
            'sql-host-rule' {
                if ($SetupHostRuleOwner -eq 'none') { return @{ readable = $true; notApplicable = $true; reason = 'no setup-host window in this install (private store or no host-side SQL)' } }
                $n = Get-CvArm (Get-CvResId 'Microsoft.Sql/servers' $sqlServer 'firewallRules/AllowSetupHost' $sqlRg) 'sql'
                return @{ readable = $true; present = [bool]$n; owner = $SetupHostRuleOwner; closingStep = $ClosingStep }
            }
            'msp-registered' {
                return @{ readable = $false; value = $null; step = $(if ("$ManagingTenantStep".Trim()) { "$ManagingTenantStep" } else { 'the managing tenant registers this tenant in its build (Invoke-PimMspBuild -Role Master -From register-<n>), or by itself with an enrollment key' }) }
            }
            'msp-subnet' {
                $step = if ("$ManagingTenantStep".Trim()) { "$ManagingTenantStep" } else { 'the managing tenant allows this subnet (Invoke-PimMspBuild -Role Master -From network-<n>), or by itself with an enrollment key' }
                if (-not "$MasterSubscriptionId".Trim() -or -not "$MasterStorageAccount".Trim() -or -not "$EnvName".Trim()) { return @{ readable = $false; value = $null; step = $step } }
                $subnet = "$((Get-CvArm (Get-CvResId 'Microsoft.App/managedEnvironments' $EnvName)).properties.vnetConfiguration.infrastructureSubnetId)"
                # the managing tenant's account, found by name in ITS subscription (az storage account show -n, no -g)
                $acct = $null
                try { $acct = @(Get-CvArm "/subscriptions/$MasterSubscriptionId/providers/Microsoft.Storage/storageAccounts" 'storage' -All | Where-Object { $_ -and "$($_.name)" -ieq $MasterStorageAccount }) | Select-Object -First 1 } catch { $acct = $null }
                if (-not $acct) { return @{ readable = $false; value = $null; step = $step } }
                $rules = @(@($acct.properties.networkAcls.virtualNetworkRules) | ForEach-Object { "$($_.id)" })
                $hit = @($rules | Where-Object { "$_".Trim() -and "$_".Trim() -ieq "$subnet".Trim() }).Count -gt 0
                return @{ readable = $true; value = $hit; detail = $(if ($hit) { "this subnet is allowed on $MasterStorageAccount" } else { "this subnet is NOT allowed on $MasterStorageAccount -- $step" }); step = $step }
            }
            'msp-first-pull' {
                $ex = @(Get-CvArm (Get-CvResId 'Microsoft.App/jobs' $DownlinkJobName 'executions') -All | Where-Object { $_ })
                $last = @($ex | Sort-Object { Get-PimTimeSortKey $_.properties.startTime } -Descending) | Select-Object -First 1
                return @{ readable = $true; status = "$($last.properties.status)"; at = "$($last.properties.startTime)" }
            }
        }
    } catch {
        $ex = $_.Exception
        return @{ readable = $false; error = (("$($ex.Message)" -split "`n")[0]); store = [bool]($ex.Data -and $ex.Data.Contains('pimStore')) }
    }
    return $null
}

function Get-CvImageVersion {
    # PURE. The version a resource runs: its image's tag; an image by digest (Invardia's shared image-update job puts those on) =
    # the resource's own tag invardia-code-version; '' when neither says it -- never the digest's hex.
    param([AllowEmptyString()][string]$Image, [AllowNull()][object]$Resource)
    if ("$Image" -match '@') {
        $cv = "$(if ($Resource -and $Resource.tags) { $Resource.tags.'invardia-code-version' })".Trim()
        return $(if ($cv -match '^\d+\.\d+\.\d+$') { $cv } else { '' })
    }
    return $(if ("$Image" -match ':([^:/@]+)$') { $Matches[1] } else { '' })
}

# ============================================================================ repairs (replaced by -Repair in tests)
function Invoke-CvRepair([string]$Id, $Fact, [scriptblock]$AuditWriter) {
    if ($NoRepair) { return $false }
    # -WhatIf: the repair is previewed ("What if: ... repair <line>"), never run -- the line keeps its state.
    if (-not $script:cvCmdlet.ShouldProcess("install check '$Id'", 'repair')) { return $false }
    if ($Repair) { return [bool](& $Repair $Id $ctx) }
    $global:LASTEXITCODE = 0
    try {
        switch ($Id) {
            # FIRST-SUPERADMIN-1 (Invardia 2026-11-20): NO 'superadmins' repair. The old one wrote the named SuperAdmins BY NAME
            # (Set-PimManagerAccess) -- a typed name as the binding. The first SuperAdmin comes only through the one-time,
            # oid-bound hand-over; a missing or name-only SuperAdmin is reported, never written here.
            'updater' {
                if ($NoUpdater -or -not "$AcrName".Trim() -or -not "$EnvName".Trim()) { return $false }
                $mgrNow = Get-CvArm (Get-CvResId 'Microsoft.App/containerApps' $ManagerApp)
                $img = "$(@(@($mgrNow.properties.template.containers) | Where-Object { $_ -and "$($_.name)" -ne 'signin-front' })[0].image)".Trim()   # the Manager, never [0] = the sign-in front
                $tag = Get-CvImageVersion -Image $img -Resource $mgrNow
                if (-not $tag) {
                    if ($img -match '@sha256:') { Write-Host "    the Manager runs an image by digest and has no tag invardia-code-version -- its version is unknown, so the updater is not re-installed on a guess; the next update run writes the tag" -ForegroundColor Yellow }
                    return $false
                }
                $a = @{ SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; EnvName = $EnvName; AcrName = $AcrName; ImageRepo = $ImageRepo; ImageTag = $tag
                        TargetImage = "$img".Trim(); TargetVersion = $tag; LastBuiltVersion = $tag; JobName = $UpdateJobName; ManagerApp = $ManagerApp; TickJobName = $TickJobName; TenantId = $TenantId }
                if ($UpdateRing -ge 0) { $a['UpdateRing'] = $UpdateRing }
                if ("$UpdateSource".Trim()) { $a['UpdateSource'] = "$UpdateSource".Trim() }
                if ("$AcrAgentPoolName".Trim()) { $a['AcrAgentPoolName'] = "$AcrAgentPoolName".Trim() }
                if ($UseSignedInAccount) { $a['UseSignedInAccount'] = $true } else { $a['SqlAdminClientId'] = $ClientId; $a['SqlAdminCertThumbprint'] = $CertThumbprint }
                Write-Host "    repair: re-install the updater '$UpdateJobName' on the running image $tag (Deploy-PimUpdateJob)" -ForegroundColor Yellow
                & (Join-Path $here 'Deploy-PimUpdateJob.ps1') @a | Out-Host
                return (-not $LASTEXITCODE)
            }
            'alerting' {
                $a = @{ SqlServerFqdn = $SqlServerFqdn; SqlDatabase = $SqlDatabase; TenantId = $TenantId; SubscriptionId = $SubscriptionId; AlertRecipients = $AlertRecipients; SuperAdmins = $SuperAdmins } + $idArgs
                Write-Host '    repair: set the alert recipients (Set-PimAlertRecipients)' -ForegroundColor Yellow
                & (Join-Path $here 'Set-PimAlertRecipients.ps1') @a | Out-Host
                return ($LASTEXITCODE -eq 0)
            }
            'engine-root-reader' {
                $oid = "$(Get-PimFactValue $Fact 'objectId')"; if (-not $oid) { try { $oid = Get-CvMiOid 'job' $TickJobName } catch { $oid = '' } }
                if (-not $oid) { return $false }
                if (-not (Get-Command Grant-PimEngineRootAzureAccess -ErrorAction SilentlyContinue)) { . (Join-Path $here '_PimSetupShared.ps1') }
                Write-Host '    repair: grant the engine Reader at the tenant root (one attempt)' -ForegroundColor Yellow
                $r = Grant-PimEngineRootAzureAccess -MiObjectId $oid -Name $TickJobName -TenantId $TenantId -SubscriptionId $SubscriptionId -IncludeUserAccessAdministrator:$EngineAzureRootUserAccessAdmin
                return [bool]$r.ok
            }
            'manager-rg-reader' {
                $oid = "$(Get-PimFactValue $Fact 'objectId')"; if (-not $oid) { try { $oid = Get-CvMiOid 'app' $ManagerApp } catch { $oid = '' } }
                if (-not $oid) { return $false }
                if (-not (Get-Command Grant-PimManagerRgReader -ErrorAction SilentlyContinue)) { . (Join-Path $here '_PimSetupShared.ps1') }
                Write-Host '    repair: grant the Manager Reader on the PIM resource group only (one attempt)' -ForegroundColor Yellow
                $r = Grant-PimManagerRgReader -MiObjectId $oid -Name $ManagerApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
                return [bool]$r.ok
            }
            'sql-host-rule' {
                if ($SetupHostRuleOwner -ne 'this' -or -not $CloseSetupHostRule) { return $false }
                Connect-CvRest
                $cvRuleIp = { "$((Get-PimArmSqlFirewallRule -SubscriptionId $SubscriptionId -ResourceGroup $sqlRg -Server $sqlServer -Name 'AllowSetupHost').properties.startIpAddress)".Trim() }
                $cvIp = & $cvRuleIp
                # SETUP-GAVE-IT-1: only the rule setup wrote on this computer is removed; one that was there before, or that cannot be told apart, stays
                if ($cvIp -and -not (Test-PimSetupHostRuleOurs -SubscriptionId $SubscriptionId -Server $sqlServer -Ip $cvIp)) {
                    Write-Host "    'AllowSetupHost' ($cvIp) on $sqlServer was not written by setup on this computer -- it stays" -ForegroundColor Yellow
                    return $false
                }
                Write-Host "    repair: remove setup's 'AllowSetupHost' from $sqlServer" -ForegroundColor Yellow
                # both rows in PIM's audit log before the rule goes (after it this computer cannot reach the database)
                if ($cvIp) {
                    if (-not (Get-Command Write-PimSetupHostRuleAudit -ErrorAction SilentlyContinue)) { . (Join-Path $here '_PimSqlAdminGroup.ps1') }
                    $cvCs = ''; $cvNoDb = ''
                    if ($StoreRead -or $Probe) { $cvNoDb = 'a test run has no database' } else { try { $cvCs = Get-CvStore } catch { $cvNoDb = "$($_.Exception.Message)" } }
                    $cvWho = if ("$ClientId".Trim()) { "$ClientId".Trim() } else { "$($global:PIM_SetupActor)".Trim() }
                    [void](Write-PimSetupHostRuleAudit -Server $sqlServer -Ip $cvIp -Actor "setup:$cvWho" -NoDatabase $cvNoDb -ConnectionString $cvCs -Writer $AuditWriter)
                }
                [void](Remove-PimArmSqlFirewallRule -SubscriptionId $SubscriptionId -ResourceGroup $sqlRg -Server $sqlServer -Name 'AllowSetupHost')
                try { if (-not (& $cvRuleIp)) { [void](Set-PimSetupHostRuleNote -SubscriptionId $SubscriptionId -Server $sqlServer) } } catch { Write-Verbose "AllowSetupHost not read after the removal: $($_.Exception.Message)" }   # read as gone: the note goes too
                return $true
            }
        }
    } catch { Write-Host "    repair of '$Id' failed: $((("$($_.Exception.Message)") -split "`n")[0])" -ForegroundColor Yellow; return $false }
    return $false
}

# ============================================================================ fix commands (never a certificate)
. (Join-Path $here '_PimMailSenderPlan.ps1')
$resume = "$ResumeCommand".Trim()
$fix = @{}
$viaResume = { param($what) if ($resume) { "re-run the install's verify (it repairs $what): $resume" } else { '' } }
# FIRST-SUPERADMIN-1: no name-only write as the fix -- the first SuperAdmin is the person who runs the install (their own
# sign-in), or the administrator the customer named for an Invardia Support-app install (-FirstSuperAdminUpn, looked up in the
# directory); a name-only entry is changed by a SuperAdmin in the Manager
$fix['superadmins'] = (@('The first SuperAdmin is bound to an object id: the customer''s administrator runs the installer themselves (their own sign-in becomes the first SuperAdmin), or the Invardia Support app runs it again naming them with -FirstSuperAdminUpn. A name-only SuperAdmin entry is changed by a SuperAdmin in PIM Manager > Settings > Manager access & roles.', $(if ($resume) { "then re-run the install's verify: $resume" })) | Where-Object { $_ }) -join "`n"
$fix['updater'] = (@((& $viaResume 'this'), ".\tools\setup\Deploy-PimUpdateJob.ps1 -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -EnvName $(if ($EnvName) { $EnvName } else { '<env>' }) -AcrName $(if ($AcrName) { $AcrName } else { '<acr>' }) -UseSignedInAccount$(if ($UpdateRing -ge 0) { " -UpdateRing $UpdateRing" })$(if ($UpdateSource) { " -UpdateSource $UpdateSource" })") | Where-Object { $_ }) -join "`n"
$fix['licence'] = (@('PIM Manager > Settings > Licence: upload the .pimlicense file (the install key is claimed by the engine within minutes)', (& $viaResume 'the check')) | Where-Object { $_ }) -join "`n"
$mailCmd = New-PimMailSenderCommand -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -TickJobName $TickJobName -ManagerAppName $ManagerApp -SqlServerFqdn $SqlServerFqdn
$fix['mailsender'] = (@('PIM Manager > Get Started > Mail sender (shared mailbox: an Exchange or Global Administrator runs this in a browser sign-in; it also gives BOTH identities the scoped send right):') + @($mailCmd)) -join "`n"
$fix['alerting'] = (@('PIM Manager > Settings > Alerting > Recipients', (& $viaResume 'this')) | Where-Object { $_ }) -join "`n"
$fix['engine-graph'] = (@('A Privileged Role Administrator runs this (browser sign-in):') + @(Get-PimSupportScriptCommand -Script 'Grant-PimEnginePermissions' -Run @(".\Grant-PimEnginePermissions.ps1 -TenantId '$TenantId' -EngineObjectId '<engine job object id>' -GraphPermissions <the missing ones above>"))) -join "`n"
$fix['engine-root-reader'] = ''
# PIM 100.22 (b): the Manager's Reader on the resource group -- the exact command (the object id is filled in below once read)
$fix['manager-rg-reader'] = "Azure portal > resource group $ResourceGroup > Access control (IAM) > Add role assignment > Reader > Managed identity > Container App $ManagerApp (object id <Manager managed identity object id>)`n(an Owner or User Access Administrator of the resource group)"
$fix['easyauth'] = (@("Microsoft Entra admin center > Enterprise applications > the PIM Manager's sign-in application > Users and groups: assign the SuperAdmins (or a group that holds them)", (& $viaResume 'the check')) | Where-Object { $_ }) -join "`n"
# REQ 98.4 (b): when the rule is THIS install's own (-CloseSetupHostRule) the resume closes it -- the portal is the second way, not the only one
$fix['sql-host-rule'] = (@($(if ($SetupHostRuleOwner -eq 'this' -and $CloseSetupHostRule) { & $viaResume 'this' }), "Azure portal > SQL server $sqlServer (resource group $sqlRg) > Networking > Firewall rules: delete 'AllowSetupHost'") | Where-Object { $_ }) -join "`n"
# OPEN-01 (framework SECAUDIT-1a): the installation's own grant from the release folder -- the read-only user + the support
# access module, never a standing administrator right -- run by a database owner here (a member of the SQL admin group /
# the server's administrator); -WhatIf shows it first. (The one-time script for older installs gives the pre-OPEN-01
# standing right, so it is not handed out here.)
$fix['schema-owner'] = (@('Run the installer again from the installation''s release folder with the same parameters: its database step gives the schemas to dbo. Then run this check again. If it still says so, send this text to Invardia support.', (& $viaResume 'the check')) | Where-Object { $_ }) -join "`n"
$fix['support-sql'] = if ("$SupportAppId".Trim()) { (@('Run once from the installation''s release folder (a member of the SQL admin group; -WhatIf shows it first):', ".\tools\setup\Grant-PimSupportAccess.ps1 -AppId $("$SupportAppId".Trim()) -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $sqlRg -SqlServer $("$SqlServerFqdn".Trim())",(& $viaResume 'the check')) | Where-Object { $_ }) -join "`n" } else { '' }
# SUPPORT-APP-DB-1: the next step when the Support app holds the server's administrator right (a person does it; nothing is changed here)
$fix['support-sql-admin'] = "Azure portal > SQL server $sqlServer (resource group $sqlRg) > Settings > Microsoft Entra ID > Set admin: choose your SQL admin group (grp-pim-sql-admins) instead of the Invardia Support app (an Owner or Contributor of the server), then run this check again"
$fix['support-sql-group'] = 'Microsoft Entra admin center > Groups > the administrator group named above > Members: remove the Invardia Support app, or the group in it that holds the app (an owner of the group or a Privileged Role Administrator), then run this check again'
$fix['support-sql-unread'] = "Run this check again signed in as a person with Reader on the SQL server $sqlServer and Global Reader in Microsoft Entra ID"
$fix['msp-registered'] = 'on the managing tenant: Invoke-PimMspBuild.ps1 -Role Master -ConfigPath <its config> -Apply -From register-<n> (with an enrollment key this happens by itself)'
$fix['msp-subnet'] = "on the managing tenant: add this tenant's pull subnet id as slaves[<n>].subnetResourceId, then Invoke-PimMspBuild.ps1 -Role Master -ConfigPath <its config> -Apply -From network-<n> (with an enrollment key this happens by itself)"
$fix['msp-first-pull'] = "Azure portal > Container Apps job $DownlinkJobName > Run now (after the managing tenant allows the subnet; it also retries every 5 minutes by itself)"
$fix['engine-size'] = "Azure portal > Container Apps job $TickJobName > Containers > Edit: CPU 1.0, memory 2Gi; Settings > Configuration: replica timeout 604800 (7 days)   (4.0 CPU / 8Gi from 15,000 objects)"
$fix['engine-first-run'] = 'PIM Manager > Home (the engine status and its last run), or Settings > Job schedule > Run now'
# PIM 100.75
$fix['scheduler'] = 'PIM Manager > Settings > Features & edition: Scheduled jobs ON; then Home shows the tick (it runs every 5 minutes)'
$fix['telemetry'] = 'PIM Manager > Jobs > Invardia support link (its result names the reason; Run now sends at once) -- Settings > Features & edition: Invardia support link ON; Settings > Licence shows the install key'

# ============================================================================ run
Write-Host "`n==> END-OF-INSTALL VERIFY ($Role) -- $ResourceGroup / $SqlServerFqdn" -ForegroundColor Cyan
$facts = @{}
$lineIds = Get-PimInstallVerifyLineIds -Role $Role
foreach ($id in $lineIds) { $facts[$id] = Get-CvFact $id }
# The engine identity's object id for the root fix command (the fact carries it when it was read).
$eoid = "$(Get-PimFactValue $facts['engine-root-reader'] 'objectId')"
$fix['engine-root-reader'] = (Get-PimRootAzureFixCommand -TenantId $TenantId -EngineObjectId $eoid -Roles @('Reader')) + "`n(a Global Administrator, browser sign-in; first turn on Microsoft Entra ID > Properties > Access management for Azure resources)"
# ADMIN-DISABLE-PROTECTED-1 (b): the engine's Entra role, when the line found it missing -- its own grant (the same published script)
$egDirMiss = @(if ($facts['engine-graph'] -and (Get-PimFactValue $facts['engine-graph'] 'dirRolesReadable') -eq $true) { @(Get-PimFactValue $facts['engine-graph'] 'dirRolesMissing' | Where-Object { "$_".Trim() }) })
if ($egDirMiss.Count) {
    $fix['engine-graph'] = (@($fix['engine-graph'], 'The Entra role for the engine (a Global Administrator or Privileged Role Administrator, browser sign-in):') +
        @(Get-PimSupportScriptCommand -Script 'Grant-PimEnginePermissions' -Run @(".\Grant-PimEnginePermissions.ps1 -TenantId '$TenantId' -EngineObjectId '<engine job object id>' -DirectoryRoles " + (@($egDirMiss | ForEach-Object { "'$_'" }) -join ',')))) -join "`n"
}
if ($eoid) { $fix['engine-graph'] = $fix['engine-graph'].Replace('<engine job object id>', $eoid) }
$moid = "$(Get-PimFactValue $facts['manager-rg-reader'] 'objectId')"
if ($moid) { $fix['manager-rg-reader'] = $fix['manager-rg-reader'].Replace('<Manager managed identity object id>', $moid) }
# PIM 100.77 (owner 2026-10-11): these fix texts leave as PLAIN TEXT -- this window, the install's progress events
# (Invardia's install mails, tickets and "Send to customer"), the managed build's step messages -- where no link can sit
# next to the command. Each published-script block gets ONE line "What does this script do: <doc page>" UNDER its two
# lines, outside the block (the block itself is unchanged).
foreach ($fk in @($fix.Keys)) { $fix[$fk] = Add-PimSupportScriptDocLines -Text $fix[$fk] }

# Repair pass: a line that FAILS and has a repair is repaired once, then read again.
$rows0 = Get-PimInstallVerifyRows -Role $Role -Facts $facts -Fix $fix -LicenceExpected ([bool]$LicenceExpected) -LicenceLater ([bool]$LicenceLater)
# FIRST-SUPERADMIN-1: 'superadmins' is NOT in this list -- it is reported, never repaired (no write by name)
foreach ($r in @($rows0 | Where-Object { ($_.state -eq 'failed' -and $_.id -in 'updater', 'alerting', 'engine-root-reader', 'sql-host-rule') -or ($_.state -eq 'warning' -and $_.id -eq 'engine-root-reader') -or
                                    ($_.state -eq 'warning' -and $_.id -eq 'manager-rg-reader' -and [bool](Get-PimFactValue $facts[$_.id] 'readable')) })) {
    if ($r.id -eq 'sql-host-rule' -and -not [bool](Get-PimFactValue $facts[$r.id] 'readable')) { continue }
    # a line the STORE could not be read for is never "repaired": what is there is unknown, and a write (Set-PimManagerAccess,
    # Set-PimAlertRecipients) over an unread value could replace what an administrator chose. It stays not-done (fail closed).
    if ((Get-PimFactValue $facts[$r.id] 'readable') -eq $false -and [bool](Get-PimFactValue $facts[$r.id] 'store')) { continue }
    if (Invoke-CvRepair $r.id $facts[$r.id]) {
        $again = Get-CvFact $r.id
        if ($again -is [System.Collections.IDictionary]) { $again['repaired'] = $true } elseif ($again) { $again | Add-Member -NotePropertyName repaired -NotePropertyValue $true -Force }
        $facts[$r.id] = $again
    } elseif ($r.id -eq 'engine-root-reader' -and -not $NoRepair) {
        # §97: the one grant attempt was refused (the installer holds no right at the tenant root) -- a warning, not a stop
        $f0 = $facts[$r.id]
        if ($f0 -is [System.Collections.IDictionary]) { $f0['refused'] = $true } elseif ($f0) { $f0 | Add-Member -NotePropertyName refused -NotePropertyValue $true -Force }
    }
}
# ============================================================================ PIM 95.2k: converge engine access
# The engine's Azure rights follow the Azure scopes the store DEFINES (owner: "dont do any manual chg"). Plan first; grant
# User Access Administrator only where a defined scope is not covered (at it or above it), only when repairs run
# (-NoRepair / -WhatIf = plan only), read back. A refusal is a WARNING with the exact command for an Owner / User Access
# Administrator of that scope -- the install continues (this never changes the verdict). Never a remove, never Owner.
$script:cvEaa = $null
if (-not $SkipEngineAzureAccess -and (-not $Probe -or $EngineAzureArm -or $null -ne $EngineAzureRows)) {
    Write-Host "`n==> CONVERGE ENGINE ACCESS (95.2k) -- the engine's Azure rights follow the defined Azure scopes" -ForegroundColor Cyan
    try {
        $eaOid = $eoid
        if (-not $eaOid -and -not $EngineAzureArm) { try { $eaOid = Get-CvMiOid 'job' $TickJobName } catch { $eaOid = '' } }
        if (-not "$eaOid".Trim()) { throw "the engine job '$TickJobName' has no managed identity that could be read" }
        if ($null -ne $EngineAzureRows) { $eaA = @(Get-PimFactValue $EngineAzureRows 'assignments'); $eaD = @(Get-PimFactValue $EngineAzureRows 'definitions') }
        else {
            $eaA = @(Invoke-CvStoreRead { param($cs) Get-PimSqlRows -ConnectionString $cs -Entity 'PIM-Assignments-Azure-Resources' })
            $eaD = @(Invoke-CvStoreRead { param($cs) Get-PimSqlRows -ConnectionString $cs -Entity 'PIM-Definitions-Resources' })
        }
        $eaArm = $EngineAzureArm
        if (-not $eaArm) {
            Connect-CvRest
            $eaArm = { param($m, $p, $b) if ($null -ne $b) { Invoke-PimSetupArm -Method $m -Path $p -Body $b -ApiVersion '2022-04-01' } else { Invoke-PimSetupArm -Method $m -Path $p -ApiVersion '2022-04-01' } }
        }
        $eaArgs = @{ Arm = $eaArm; AssignmentRows = $eaA; DefinitionRows = $eaD; EngineObjectId = "$eaOid".Trim(); TenantId = $TenantId; Name = $TickJobName
                     IncludeRootUserAccessAdministrator = [bool]$EngineAzureRootUserAccessAdmin }
        if ($EngineAzureArm) { $eaArgs['ReadBackDelaySeconds'] = 0 }
        $ea = Invoke-PimEngineAzureAccessConverge @eaArgs -Apply $false
        if (@($ea.rows | Where-Object { $_.state -eq 'would grant' }).Count -and -not $NoRepair -and
            $script:cvCmdlet.ShouldProcess("engine '$TickJobName' at $(@($ea.rows | Where-Object { $_.state -eq 'would grant' } | ForEach-Object { $_.scope }) -join ', ')", 'grant User Access Administrator (converge engine access)')) {
            $ea = Invoke-PimEngineAzureAccessConverge @eaArgs -Apply $true
        }
        $script:cvEaa = $ea
        Write-Host "    $($ea.summary)" -ForegroundColor $(if ($ea.ok) { 'DarkGray' } else { 'Yellow' })
        foreach ($er in @($ea.rows)) {
            Write-Host ("    {0,-12} {1} -- {2}" -f $er.state, $er.scope, $er.detail) -ForegroundColor $(switch ($er.state) { 'granted' { 'Green' } 'covered' { 'DarkGray' } 'would grant' { 'Cyan' } default { 'Yellow' } })
        }
        foreach ($nn in @($ea.notNeeded)) { Write-Host "    not needed  $($nn.scope) -- $($nn.reason)" -ForegroundColor DarkGray }
        if (-not $ea.ok -and "$($ea.fix)".Trim()) {
            Write-Warning ("  ENGINE AZURE ACCESS NOT CONVERGED: $TickJobName ($eaOid) still lacks User Access Administrator at " + (@($ea.refused) -join ', ') +
                           ". The engine cannot create the Azure role assignments / policies defined there until it holds it. The install continues. " +
                           "Fix -- an Owner or User Access Administrator of those scopes, browser sign-in, no modules:")
            Write-Host ("      " + ((Add-PimSupportScriptDocLines -Text $ea.fix) -replace "`n", "`n      ")) -ForegroundColor Yellow
        }
    } catch {
        Write-Warning "  converge engine access: not checked -- $((("$($_.Exception.Message)") -split "`n")[0]). The install continues; re-run Confirm-PimInstall.ps1 as an Owner / User Access Administrator of the defined Azure scopes."
    }
}

$rows = Get-PimInstallVerifyRows -Role $Role -Facts $facts -Fix $fix -LicenceExpected ([bool]$LicenceExpected) -EnrollmentWait ([bool]$EnrollmentWait) -LicenceLater ([bool]$LicenceLater)
$verdict = Get-PimInstallVerifyVerdict -Rows $rows
# PIM 100.74: a WAITING line is reported to the install's progress feed as state 'waiting' (the MSP build relays the marker
# as 'verify-install.<line>' when it asked for markers) -- the install completes with this follow-up instead of failing.
if ("$env:PIM_SUBSTEP_EVENTS".Trim() -eq '1' -and @($rows | Where-Object { $_.state -eq 'waiting' }).Count) {
    try {
        # ALWAYS loaded here (never "if not already defined"): the marker prefix is a $script: value of that file, and a copy
        # of the function inherited from a caller resolves it in the caller's scope (measured: the prefix came out empty).
        . (Join-Path $here '_PimInstallTracking.ps1')
        foreach ($wr in @($rows | Where-Object { $_.state -eq 'waiting' })) { Write-Host (Format-PimSubStepEventLine -Key "$($wr.id)" -Name "$($wr.title)" -State 'waiting' -Detail "$($wr.detail)") }
    } catch { Write-Verbose "waiting marker not written: $($_.Exception.Message)" }
}
Write-Host ''
foreach ($l in (Format-PimInstallVerifyTable -Rows $rows)) {
    $c = if ($l -match '^\s+FAILED') { 'Red' } elseif ($l -match '^\s+(WARNING|WAITING)') { 'Yellow' } elseif ($l -match '^\s+(OK|REPAIRED)') { 'Green' } elseif ($l -match '^\s+fix:|^\s{14}') { 'Yellow' } else { 'Gray' }
    Write-Host $l -ForegroundColor $c
}
Write-Host ''
Write-Host "    $($verdict.sentence)" -ForegroundColor $(if ($verdict.done) { 'Green' } else { 'Red' })
if ("$OutFile".Trim()) { try { [ordered]@{ done = $verdict.done; failed = $verdict.failed; warnings = $verdict.warnings; sentence = $verdict.sentence; rows = $rows } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $OutFile -Encoding UTF8 } catch { } }
[pscustomobject]@{ done = $verdict.done; failed = $verdict.failed; warnings = $verdict.warnings; sentence = $verdict.sentence; rows = $rows; engineAzureAccess = $script:cvEaa }
if (-not $verdict.done) { $script:cvRc = 1 }
} finally { Stop-PimScriptRun -Script 'Confirm-PimInstall' }
exit $script:cvRc
