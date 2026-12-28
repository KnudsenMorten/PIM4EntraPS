<#
.SYNOPSIS
  Gives the Invardia Support app its read-only access to the database of an existing PIM Manager installation: its own database user (created from the application's client id) in the read role pim_support_read, and the support access step that gives admin rights while a support session is open or a support ticket is active (closed after 8 hours at the latest; opened again while a ticket is active). Run once per installation; -WhatIf shows it first.

.DESCRIPTION
  PIM 100.116 (framework 4.1b, SECAUDIT-1a). A new installation does this by itself when a Support app is
  named. This script brings an EXISTING installation to the same state. It changes nothing else, and it leaves the SQL
  server's administrator and its firewall exactly as it found them.

  What it does, in order:
    1. Reads and keeps the SQL server's Microsoft Entra administrator and its Entra-only setting, and reads the
       setup firewall rule 'AllowSetupHost'. Prints them ("before").
    2. Reads whether the Invardia Support app is a member of the SQL admin group (grp-pim-sql-admins). It never adds
       it. A membership an earlier version gave is shown as a WARNING and left as found.
    3. Opens the firewall rule 'AllowSetupHost' for this machine's public address, when it is not there. A rule that
       is already there for another address stops the run (another setup may be using it); nothing is changed.
    4. Signs in to the database as you (a member of the SQL admin group). When this window is the Invardia Support
       app's session, the step ALWAYS runs through the installation's OWN database job instead (the same one-time job
       as Invoke-PimSupportSqlAccessJob.ps1, with the identity of the installation's database job), whatever the
       Support app's own sign-in would answer. The Support app is never made the server's administrator or a member of
       the SQL admin group, and runs no database step as itself. When the installation has no usable database job, the
       script stops, changes nothing and says what to do. In that session -ConsentLevel is refused: the consent level
       is the customer's (the level already recorded is used, troubleshoot when none).
    5. Installs the support access step with the consent level (-ConsentLevel; without it the level already recorded,
       else troubleshoot): the database user from the Support app's client id when no user has that id (an existing
       user of the Support app is reused whatever its name), in pim_support_read only. Reads it back. A database owner
       role an earlier version gave is shown as a WARNING and left as found; it is never added.
    6. ALWAYS, also after a failed step: removes the firewall rule it opened and reads that back. Before that it writes
       two lines to PIM Manager's own audit log: that the rule was opened, and that it is being closed (not in the
       Invardia Support app's session; the run then says so). The server's
       administrator is never changed.
    7. Proof: in a Support session, a new database sign-in as the Support app. Otherwise it says "not checked" and
       why; the evidence is then the user and its role, read back.
  Prints "before" and "after", and what it restored.

  Admin rights: consent 'setup' adds the database owner role while a support session is open or a support ticket is active (closed after 8 hours at the latest; opened again while a ticket is active); consent 'troubleshoot' is read-only. Otherwise the Support app reads only.

  Sign-in: the Invardia Support app's session open in this window, otherwise your own browser sign-in. No Azure CLI,
  no PowerShell module, no secret on the command line. Every token is pinned to -TenantId.

  Exit codes: 0 done (warnings allowed); 1 not done (the reason and the next step are printed).

.EXAMPLE
  .\Grant-PimSupportSqlAccess.ps1 -TenantId <tenant id> -SubscriptionId <subscription id> -ResourceGroup rg-pim -SqlServerName sql-pim-contoso -SupportAppId <Invardia Support app client id> -WhatIf
  Preview: reads everything and prints what it would do. Then the same command without -WhatIf.

.NOTES
  Requirements:
    PowerShell: 7.0 or later (pwsh). Windows PowerShell 5.1 is not supported.
    Role: SQL Server Contributor (or Contributor / Owner) on the PIM SQL server or its resource group (Azure); a
          database owner -- a member of the SQL admin group or the server's Microsoft Entra administrator. In the
          Invardia Support app's session: Contributor on the installation's resource group (the one-time database job)
          and, to show the job's log lines, Log Analytics Reader (optional).
    Hosts: login.microsoftonline.com, management.azure.com, graph.microsoft.com, *.database.windows.net (port 1433),
           api.ipify.org (this machine's public address, unless -SetupHostIp is given), api.loganalytics.io (the
           database job's log lines, Support session only)

.LINK
  https://invardia.com/docs/pim/scripts/Grant-PimSupportSqlAccess/
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')][string]$TenantId,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')][string]$SubscriptionId,
    # the resource group of the SQL server
    [Parameter(Mandatory)][string]$ResourceGroup,
    # the SQL server name or its FQDN (<sql-server> or <sql-server>.database.windows.net)
    [Parameter(Mandatory)][string]$SqlServerName,
    [string]$SqlDatabase = 'PimPlatform',
    # the Invardia Support app's application (client) id. In the Support app's own session it may be left out.
    [ValidatePattern('^$|^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')][string]$SupportAppId = '',
    [string]$DbUserName = 'invardia-support',
    [string]$SqlAdminGroupName = 'grp-pim-sql-admins',
    # this machine's public address for the firewall rule; without it the address is read from api.ipify.org
    [ValidatePattern('^$|^\d{1,3}(\.\d{1,3}){3}$')][string]$SetupHostIp = '',
    # the consent level recorded with the read-only user: troubleshoot (read only) or setup (admin while a support session is open or a support ticket is active (closed after 8 hours at the latest; opened again while a ticket is active)); without it the level already recorded on this installation, else troubleshoot
    [ValidateSet('', 'troubleshoot', 'setup')][string]$ConsentLevel = '',
    # --- test seams (tests/Test-PimSupportSqlAccess.ps1); omit them for a real run ---
    [scriptblock]$Arm,
    [scriptblock]$Graph,
    [scriptblock]$Sql,
    [scriptblock]$Sleep,
    # the installation's own database job (SQLADMIN-SUPPORT-NEVER-1): { param([string]$ConsentLevel) } -> Invoke-PimSupportSqlJobGrant's result
    [scriptblock]$DatabaseJob,
    # marks the seam run as the Support app's session (tests only; a real run reads the session from the sign-in)
    [switch]$AsSupportSession
)

#Requires -Version 7.0
$ErrorActionPreference = 'Stop'
# Published as ONE standalone file (https://invardia.com/support/pim/Grant-PimSupportSqlAccess.ps1): every helper is
# dot-sourced by a literal path relative to this script's folder, so Build-PimSupportScripts.ps1 inlines it. The next line
# tells the build to leave out the OPTIONAL loads the engine libraries end with and to fail on any load left.
# BUILD-NO-OPTIONAL-LOADS
. (Join-Path $PSScriptRoot '_PimScriptDoc.ps1')
. (Join-Path $PSScriptRoot '..\..\engine\_shared\PIM-Rest.ps1')       # the ONE token client (framework 12.17)
. (Join-Path $PSScriptRoot '..\..\engine\_shared\PIM-SqlStore.ps1')   # Resolve-PimSqlClientType (.NET SqlClient, no module)
. (Join-Path $PSScriptRoot '_PimSignedIn.ps1')                        # the sign-in rule: the Support session, else the browser
. (Join-Path $PSScriptRoot '..\..\engine\_shared\PIM-SetupHostRule.ps1')   # setup's note of its own firewall rule + its two audit rows
. (Join-Path $PSScriptRoot '_PimSupportSqlAccess.ps1')
. (Join-Path $PSScriptRoot '..\..\engine\_shared\PIM-SupportJit.ps1')   # OPEN-01: the support access step (the read role, the consent)
. (Join-Path $PSScriptRoot '_PimSupportSqlJob.ps1')                   # SQLADMIN-SUPPORT-NEVER-1: the installation's own database job (a Support session)
$null = Start-PimScriptRun -Script 'Grant-PimSupportSqlAccess'
$script:gssRc = 1
try {
$srv = ("$SqlServerName".Trim() -replace '^tcp:', '' -replace ',\d+$', '').Split('.')[0].ToLowerInvariant()
if ($srv -notmatch '^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$') { throw "Grant-PimSupportSqlAccess: not a SQL server name: $SqlServerName" }
if ($SqlDatabase -notmatch '^[^<>*%&:\\/?\[\]'';]{1,128}$') { throw "Grant-PimSupportSqlAccess: not a database name: $SqlDatabase" }
$tid = "$TenantId".Trim().ToLowerInvariant(); $sub = "$SubscriptionId".Trim().ToLowerInvariant()

Write-Host ('=' * 78) -ForegroundColor Cyan
Write-Host " PIM MANAGER -- INVARDIA SUPPORT: READ-ONLY DATABASE ACCESS  ($srv / $SqlDatabase)$(if ($WhatIfPreference) { '   PREVIEW' })" -ForegroundColor Cyan
Write-Host ('=' * 78) -ForegroundColor Cyan

# ---- sign-in: the Support app's session in this window, else the person's browser (asserted: this tenant, this subscription)
$sessionApp = ''
if (-not ($Arm -and $Graph)) {
    $who = Get-PimSignedInIdentity -TenantId $tid -SubscriptionId $sub
    if (-not $who.ok) { throw "Grant-PimSupportSqlAccess: REFUSED (nothing was touched) -- $($who.reason)" }
    $sessionApp = "$($who.supportAppId)".Trim().ToLowerInvariant()
    Write-Host "  $($who.reason)" -ForegroundColor DarkGray
}
$app = "$SupportAppId".Trim().ToLowerInvariant()
if (-not $app) { $app = $sessionApp }
if (-not $app) { throw 'Grant-PimSupportSqlAccess: pass -SupportAppId <the Invardia Support app''s client id> (it is only known by itself in the Support app''s own session). Nothing was touched.' }
if ($sessionApp -and $sessionApp -ne $app) { throw "Grant-PimSupportSqlAccess: this window is the session of the Support app $sessionApp, but -SupportAppId names $app -- REFUSED (the right would go to another application). Nothing was touched." }
$isSupportSession = [bool](($sessionApp -and $sessionApp -eq $app) -or ($AsSupportSession -and $Arm -and $Graph))
Write-Host "  Invardia Support app: $app$(if ($isSupportSession) { ' (this window is its session)' })" -ForegroundColor DarkGray
# review 3.1.97: the consent level is the CUSTOMER's -- the Invardia Support app never sets it from its command line
if ($isSupportSession -and "$ConsentLevel".Trim()) { throw "Grant-PimSupportSqlAccess: REFUSED -- the consent level is the customer's: set it in PIM Manager. In the Invardia Support app's session -ConsentLevel is not taken (the level already recorded is used, troubleshoot when none); run again without it. Nothing was touched." }

# ---- the callers (REST / .NET only) ---------------------------------------------------------------------------------
# PLAIN scriptblocks over script-level functions, never a bound closure: a closure runs in its own module scope and
# cannot see the functions this script loaded (the token client, the SQL client type).
$script:gssTenant = $tid
$script:gssConn = "Server=tcp:$srv.database.windows.net,1433;Database=$SqlDatabase;Encrypt=True;TrustServerCertificate=False;Connection Timeout=30;Pooling=False"
function Invoke-GssRest {
    param([string]$Base, [string]$Resource, [string]$Method = 'GET', [string]$Path, $Body)
    $WhatIfPreference = $false   # the reads of a preview are real; every write is gated before it gets here
    $tok = "$(Get-PimRestToken -Resource $Resource -TenantId $script:gssTenant)".Trim()
    if (-not $tok) { throw "no token for $Resource in tenant $($script:gssTenant)" }
    $a = @{ Method = $Method; Uri = $(if ($Path -match '^https://') { $Path } else { "$Base$Path" }); Headers = @{ Authorization = "Bearer $tok" } }
    if ($null -ne $Body) { $a['Body'] = [Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 8 -Compress)); $a['ContentType'] = 'application/json; charset=utf-8' }
    try { return (Invoke-RestMethod @a) }
    catch {
        $code = 0; try { $code = [int]$_.Exception.Response.StatusCode } catch { $code = 0 }
        throw "$Method $Path -> HTTP $code : $((("$($_.ErrorDetails.Message) $($_.Exception.Message)") -replace '\s+', ' ').Trim())"
    }
}
function Invoke-GssSqlScalar {
    param([string]$Query)
    # a NEW token and a NEW connection each call: a right given a moment ago is not in an older token
    $tok = "$(Get-PimRestToken -Resource 'https://database.windows.net' -TenantId $script:gssTenant -Force)".Trim()
    if (-not $tok) { throw "no database token in tenant $($script:gssTenant)" }
    $c = New-Object (Resolve-PimSqlClientType).FullName $script:gssConn
    $c.AccessToken = $tok; $c.Open()
    try { $cmd = $c.CreateCommand(); $cmd.CommandText = $Query; $cmd.CommandTimeout = 60; return $cmd.ExecuteScalar() } finally { $c.Close() }
}
if (-not $Arm) { $Arm = { param([string]$Method = 'GET', [string]$Path, $Body) Invoke-GssRest -Base 'https://management.azure.com' -Resource 'https://management.azure.com' -Method $Method -Path $Path -Body $Body } }
if (-not $Graph) { $Graph = { param([string]$Method = 'GET', [string]$Path, $Body) Invoke-GssRest -Base 'https://graph.microsoft.com/beta' -Resource 'https://graph.microsoft.com' -Method $Method -Path $Path -Body $Body } }
if (-not $Sql) { $Sql = { param([string]$Query) Invoke-GssSqlScalar -Query $Query } }
function Get-GssLogLines {
    # The console lines of one execution of the database job, from the environment's Log Analytics workspace. A read only.
    param([string]$WorkspaceId, [string]$Execution)
    $q = Get-PimSupportSqlJobLogQuery -Execution $Execution
    $r = Invoke-GssRest -Base 'https://api.loganalytics.io' -Resource 'https://api.loganalytics.io' -Method 'POST' -Path "/v1/workspaces/$WorkspaceId/query" -Body @{ query = $q; timespan = 'P1D' }
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($tb in @(@($r.tables) | Select-Object -First 1)) {
        $at = 0; $cols = @($tb.columns)
        for ($i = 0; $i -lt $cols.Count; $i++) { if ("$($cols[$i].name)" -eq 'Log_s') { $at = $i } }
        foreach ($row in @($tb.rows)) { $out.Add("$(@($row)[$at])") }
    }
    return @($out.ToArray())
}
function Invoke-GssDatabaseJob {
    # SQLADMIN-SUPPORT-NEVER-1: the support access step through the installation's OWN database job (ca-pim-dbinit, else
    # caj-pim-dbinit) -- the route Invoke-PimSupportSqlAccessJob.ps1 and the guided install take in a Support session. The
    # job is planned from that job's identity; no identity gets a new right. No usable job: its problems, nothing changed.
    param([string]$ConsentLevel)
    $tpl = 'ca-pim-dbinit'
    foreach ($tn in @('ca-pim-dbinit', 'caj-pim-dbinit')) {
        $found = $null
        try { $found = & $script:gssArm 'GET' "/subscriptions/$($script:gssSub)/resourceGroups/$($script:gssRg)/providers/Microsoft.App/jobs/${tn}?api-version=$(Get-PimSupportSqlJobAcaApi)" $null } catch { $found = $null }
        if ($found) { $tpl = $tn; break }
    }
    $ja = @{ Arm = $script:gssArm; Graph = $script:gssGraph; Logs = { param([string]$WorkspaceId, [string]$Execution) Get-GssLogLines -WorkspaceId $WorkspaceId -Execution $Execution }
             SubscriptionId = $script:gssSub; ResourceGroup = $script:gssRg; SupportAppId = $script:gssApp; TemplateJobName = $tpl; DbUserName = $script:gssDbUser
             Mode = 'standing'; ConsentLevel = "$ConsentLevel"; OpenedBy = "Invardia Support app $($script:gssApp)"; SupportSession = $true }
    if ($script:gssSleep) { $ja['Sleep'] = $script:gssSleep }
    return (Invoke-PimSupportSqlJobGrant @ja)
}
$script:gssArm = $Arm; $script:gssGraph = $Graph; $script:gssSub = $sub; $script:gssRg = $ResourceGroup; $script:gssApp = $app; $script:gssDbUser = $DbUserName; $script:gssSleep = $Sleep
if (-not $DatabaseJob) { $DatabaseJob = { param([string]$ConsentLevel) Invoke-GssDatabaseJob -ConsentLevel $ConsentLevel } }

$whatIfOnly = -not $PSCmdlet.ShouldProcess("SQL server $srv, database $SqlDatabase", "give the Invardia Support app $app its read-only database access (database user in pim_support_read only; no database owner role, no SQL admin group membership)")
$ip = "$SetupHostIp".Trim()
if (-not $ip -and -not $whatIfOnly) {
    try { $ip = "$(Invoke-RestMethod -Uri 'https://api.ipify.org' -TimeoutSec 20)".Trim(); Write-Host "  this machine's public address (read from api.ipify.org): $ip" -ForegroundColor DarkGray }
    catch { $ip = '' }
}
$ga = @{ Arm = $Arm; Graph = $Graph; Sql = $Sql; TenantId = $tid; SubscriptionId = $sub; ResourceGroup = $ResourceGroup; SqlServerName = $srv; SqlDatabase = $SqlDatabase
         SupportAppId = $app; SessionIsSupportApp = $isSupportSession; DbUserName = $DbUserName; SqlAdminGroupName = $SqlAdminGroupName; HostIp = $ip
         DatabaseJob = $DatabaseJob; ConsentLevel = $ConsentLevel; WhatIfOnly = $whatIfOnly }
if ($Sleep) { $ga['Sleep'] = $Sleep }
$r = Invoke-PimSupportSqlAccessGrant @ga

foreach ($w in @($r.warnings)) { Write-Host "  WARNING: $w" -ForegroundColor Yellow }
foreach ($p in @($r.problems)) { Write-Host "  NOT DONE: $p" -ForegroundColor Red }
Write-Host ''
if ($r.whatIf) { Write-Host "RESULT: preview only -- nothing was changed$(if (@($r.problems).Count) { ' (see NOT DONE above)' })." -ForegroundColor DarkYellow }
elseif ($r.exit -ne 0) { Write-Host "RESULT: NOT DONE -- the server's administrator was not touched$(if ($r.viaJob -and $r.job -and $r.job.jobCreated) { $(if ($r.job.jobRemoved) { '; the one-time database job was removed' } else { '; THE ONE-TIME DATABASE JOB IS STILL THERE (see above)' }) })." -ForegroundColor Red }
else {
    $proof = if ("$($r.proof.state)" -eq 'proven') { 'proven by a database sign-in as the Support app' } else { "the user and its role were read back; a sign-in as the Support app was not checked ($($r.proof.detail))" }
    Write-Host "RESULT: done$(if (@($r.warnings).Count) { " with $(@($r.warnings).Count) warning(s)" }) -- database user [$($r.user.userName)] in pim_support_read (read-only), consent '$($r.user.consented)'; $proof.$(if ($r.viaJob) { " Made by the installation's own database job; the server's administrator was not touched." })" -ForegroundColor Green
    Write-Host '  The customer ends this access by switching the Invardia Support app off in Microsoft Entra ID (or Grant-PimSupportAccess.ps1 -Remove).' -ForegroundColor DarkGray
}
$script:gssRc = [int]$r.exit
if ($r.whatIf -and -not @($r.problems).Count) { $script:gssRc = 0 }
} finally { Stop-PimScriptRun -Script 'Grant-PimSupportSqlAccess' }
exit $script:gssRc
