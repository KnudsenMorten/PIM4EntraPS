<#
.SYNOPSIS
  Gives the Invardia Support app its read-only database user on a PIM Manager installation whose database is private (public network access off), from inside: a one-time job in the installation's own environment runs the support access step (the user from the application's client id, in the read role pim_support_read only), the result is read back, and the job is removed. Nothing is opened; -WhatIf shows it first. With -SupportHours the database owner role is given for that many hours only (never above the level you consented to): the job stays, takes the role back at the end by itself, and the read-only access stays.

.DESCRIPTION
  PIM 100.116 (framework 4.1b). On an installation with a public database, Grant-PimSupportSqlAccess.ps1
  does this from the machine it runs on. A PRIVATE database has no route from outside, and none is made for this: no
  firewall rule, no public access, no jump host. The grant runs inside the installation's own network instead, and
  you -- the customer -- start it.

  What it does, in order:
    1. Reads the installation's own database setup job (ca-pim-dbinit, else caj-pim-dbinit): its environment, its image, the SQL server and
       database it names, and the user-assigned identity it signs in to the database with. That identity is the SQL
       server's administrator (or a member of the SQL admin group); it is used as it is. No role, no group membership
       and no permission is given to any identity. When the installation has no such job or identity, the script
       STOPS, changes nothing, and prints the options.
    2. Reads whether a job of the one-time name is already there (a leftover of a killed run of this script is removed
       first; any other job of that name is not touched and stops the run), and that the Invardia Support app exists
       in this tenant.
    3. Creates the one-time job (caj-pim-supportsql) in the same environment, with that identity and a tag that says
       what it is.
    4. Starts it once. In the database, the job runs the support access step with the consent level (-ConsentLevel
       troubleshoot | setup; without it the level already recorded, else troubleshoot): the user from the Support app's
       client id when no user has that id (an existing user of the Support app is reused whatever its name), in
       pim_support_read only, then reads it back. It never adds the database owner role; one an earlier version gave
       is shown as a WARNING and left as found.
    5. Waits for the execution, reads its result and its log lines, and prints PASS or FAIL with them.
    6. ALWAYS, also after a failed step: removes the one-time job and reads back that it is gone.

  Time-limited access, in three steps:
    -InstallSupportAccess -ConsentLevel none|troubleshoot|setup  ONCE per installation (an owner-level step): records the level
        you consent to, gives the Support app's database user read-only access, and installs the signed procedures that
        give and take back the time-limited access. They take no user as a parameter: the Support app and your consent
        level are read from a table only a database owner can change.
    -SupportHours 1-8 [-Level setup|troubleshoot]  opens it: the level given is the LOWER of the level asked and the level you
        consented to; for the database owner role the end is recorded with the role. The job stays and takes the role
        back at the end by itself, then ends the Support app's open database sessions; the read-only access stays.
        Nothing else has to happen for the access to end. The end is the LATEST end: PIM Manager's update check (every 15
        minutes) takes the database owner role back sooner when Invardia has no setup support session open for this
        installation. A role the Support app held before is never taken away.
    -CloseSupportAccess  ends every open time-limited access now.
  Every run of the job first takes back any time-limited access whose end has passed, and so do the background jobs of
  PIM Manager on their own schedule; each of them reports what it took back. When the access is opened, the script waits
  for the job's result (read from its log lines) and leaves the job running; the next run of this script removes it.

  The step the job runs is the one Grant-PimSupportSqlAccess.ps1 runs: the job's script is built from the same
  functions. No SQL admin group membership is given by this script.

  Admin rights: consent 'setup' lets a support session (-SupportHours, at most 8) add the database owner role until its
  end; consent 'troubleshoot' is read-only. Otherwise the Support app reads only.

  The consent level is the customer's. In the Invardia Support app's own session a level is recorded only when none is
  recorded yet for the installation (its first install); a recorded level is never changed there -- a different one is
  refused ("the consent level is the customer's: set it in PIM Manager") and nothing is changed. Your own sign-in may change it.

  Sign-in: your own browser sign-in (or the Invardia Support app's session open in this window). No Azure CLI, no
  PowerShell module, no secret on the command line. Every token is pinned to -TenantId.

  Exit codes: 0 PASS (or a preview with nothing in the way); 1 FAIL -- the reason and the next step are printed.

.EXAMPLE
  .\Invoke-PimSupportSqlAccessJob.ps1 -TenantId <tenant id> -SubscriptionId <subscription id> -ResourceGroup rg-pim -SupportAppId <Invardia Support app client id> -WhatIf
  Preview: reads everything, prints what it would do and the script the job would run. Then the same command without -WhatIf.

.EXAMPLE
  .\Invoke-PimSupportSqlAccessJob.ps1 -TenantId <tenant id> -SubscriptionId <subscription id> -ResourceGroup rg-pim -SupportAppId <Invardia Support app client id> -SupportHours 8 -TicketNumber 12345 -Reason 'database repair'
  Time-limited: the database owner role for 8 hours, taken back by the job at the end.

.EXAMPLE
  .\Invoke-PimSupportSqlAccessJob.ps1 -TenantId <tenant id> -SubscriptionId <subscription id> -ResourceGroup rg-pim -SupportAppId <Invardia Support app client id> -InstallSupportAccess -ConsentLevel owner
  Once per installation: records the consent level and installs the time-limited support access.

.NOTES
  Requirements:
    PowerShell: 7.0 or later (pwsh). Windows PowerShell 5.1 is not supported.
    Role: Contributor (or Owner) on the resource group of the PIM Manager installation (Azure); Log Analytics Reader on
          the installation's Log Analytics workspace to show the job's log lines (optional).
    Hosts: login.microsoftonline.com, management.azure.com, graph.microsoft.com, api.loganalytics.io. Nothing to the
           SQL server from this computer: only the job, inside the installation's network, reaches the database.

.LINK
  https://invardia.com/docs/pim/scripts/Invoke-PimSupportSqlAccessJob/
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')][string]$TenantId,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')][string]$SubscriptionId,
    # the resource group of the PIM Manager installation (its Container Apps environment and jobs)
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9_.()-]{1,90}$')][string]$ResourceGroup,
    # the Invardia Support app's application (client) id. In the Support app's own session it may be left out.
    [ValidatePattern('^$|^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')][string]$SupportAppId = '',
    [string]$DbUserName = 'invardia-support',
    # the installation's own job the identity, the image and the database are read from
    [ValidatePattern('^[a-z][a-z0-9-]{0,30}[a-z0-9]$')][string]$TemplateJobName = 'ca-pim-dbinit',
    # the name of the one-time job (created, run once, removed)
    [ValidatePattern('^[a-z][a-z0-9-]{0,30}[a-z0-9]$')][string]$JobName = 'caj-pim-supportsql',
    # only when the template job does not name its database identity itself: the client id of a user-assigned identity it already carries
    [ValidatePattern('^$|^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')][string]$SqlIdentityClientId = '',
    [ValidateRange(60, 3600)][int]$TimeoutSeconds = 600,
    # time-limited access: the database owner role for this many hours (1-8), taken back by the job at the end; 0 = the standing access
    [ValidateRange(0, 8)][int]$SupportHours = 0,
    # with -SupportHours: the level asked (the level given is the lower of this and the consented level); v1 owner / read = setup / troubleshoot
    [ValidateSet('setup', 'troubleshoot', 'owner', 'read')][string]$Level = 'setup',
    # with -SupportHours: why the access is opened, and the support ticket it belongs to (recorded with the end)
    [ValidatePattern('^[A-Za-z0-9 ._@:#/()+,-]{0,120}$')][string]$Reason = '',
    [ValidatePattern('^[A-Za-z0-9._#-]{0,40}$')][string]$TicketNumber = '',
    # once per installation: record the consent level and install the time-limited support access
    [switch]$InstallSupportAccess,
    # with -InstallSupportAccess: none | troubleshoot | setup; without a step switch (the read-only user): troubleshoot | setup
    # ('' = the level already recorded, else troubleshoot)
    [ValidateSet('', 'none', 'troubleshoot', 'setup', 'read', 'owner')][string]$ConsentLevel = '',   # v1 read / owner = troubleshoot / setup
    # end every open time-limited support access now
    [switch]$CloseSupportAccess,
    # --- test seams (tests/Test-PimSupportSqlJob.ps1); omit them for a real run ---
    [scriptblock]$Arm,
    [scriptblock]$Graph,
    [scriptblock]$Logs,
    [scriptblock]$Sleep,
    [int]$PollSeconds = 10,
    [int]$LogWaitSeconds = 180
)

#Requires -Version 7.0
$ErrorActionPreference = 'Stop'
# Published as ONE standalone file (https://invardia.com/support/pim/Invoke-PimSupportSqlAccessJob.ps1): every helper is
# dot-sourced by a literal path relative to this script's folder, so Build-PimSupportScripts.ps1 inlines it.
. (Join-Path $PSScriptRoot '_PimScriptDoc.ps1')
. (Join-Path $PSScriptRoot '..\..\engine\_shared\PIM-Rest.ps1')       # the ONE token client (framework 12.17)
. (Join-Path $PSScriptRoot '_PimSignedIn.ps1')                        # the sign-in rule: the Support session, else the browser
. (Join-Path $PSScriptRoot '_PimSupportSqlAccess.ps1')                # the grant itself: the SID, the statement, the read-back
. (Join-Path $PSScriptRoot '_PimSupportSqlJob.ps1')                   # the one-time job around it
$null = Start-PimScriptRun -Script 'Invoke-PimSupportSqlAccessJob'
$script:ssjRc = 1
try {
$tid = "$TenantId".Trim().ToLowerInvariant(); $sub = "$SubscriptionId".Trim().ToLowerInvariant()
if ($JobName -ieq $TemplateJobName) { throw "Invoke-PimSupportSqlAccessJob: -JobName and -TemplateJobName are the same ('$JobName') -- the one-time job is created and removed, the installation's own job is only read. Nothing was touched." }

Write-Host ('=' * 78) -ForegroundColor Cyan
Write-Host " PIM MANAGER -- INVARDIA SUPPORT: DATABASE ACCESS FROM INSIDE (PRIVATE DATABASE)  ($ResourceGroup)$(if ($WhatIfPreference) { '   PREVIEW' })" -ForegroundColor Cyan
Write-Host ('=' * 78) -ForegroundColor Cyan

# ---- sign-in: the Support app's session in this window, else the person's browser (asserted: this tenant, this subscription)
$sessionApp = ''
if (-not ($Arm -and $Graph)) {
    $who = Get-PimSignedInIdentity -TenantId $tid -SubscriptionId $sub
    if (-not $who.ok) { throw "Invoke-PimSupportSqlAccessJob: REFUSED (nothing was touched) -- $($who.reason)" }
    $sessionApp = "$($who.supportAppId)".Trim().ToLowerInvariant()
    Write-Host "  $($who.reason)" -ForegroundColor DarkGray
}
$app = "$SupportAppId".Trim().ToLowerInvariant()
if (-not $app) { $app = $sessionApp }
if (-not $app) { throw 'Invoke-PimSupportSqlAccessJob: pass -SupportAppId <the Invardia Support app''s client id> (it is only known by itself in the Support app''s own session). Nothing was touched.' }
if ($sessionApp -and $sessionApp -ne $app) { throw "Invoke-PimSupportSqlAccessJob: this window is the session of the Support app $sessionApp, but -SupportAppId names $app -- REFUSED (the right would go to another application). Nothing was touched." }
Write-Host "  Invardia Support app: $app" -ForegroundColor DarkGray

# ---- the callers (REST only) ------------------------------------------------------------------------------------------
# PLAIN scriptblocks over script-level functions, never a bound closure: a closure runs in its own module scope and
# cannot see the functions this script loaded (the token client).
$script:ssjTenant = $tid
function Invoke-SsjRest {
    param([string]$Base, [string]$Resource, [string]$Method = 'GET', [string]$Path, $Body)
    $WhatIfPreference = $false   # the reads of a preview are real; every write is gated before it gets here
    $tok = "$(Get-PimRestToken -Resource $Resource -TenantId $script:ssjTenant)".Trim()
    if (-not $tok) { throw "no token for $Resource in tenant $($script:ssjTenant)" }
    $a = @{ Method = $Method; Uri = $(if ($Path -match '^https://') { $Path } else { "$Base$Path" }); Headers = @{ Authorization = "Bearer $tok" } }
    if ($null -ne $Body) { $a['Body'] = [Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 12 -Compress)); $a['ContentType'] = 'application/json; charset=utf-8' }
    try { return (Invoke-RestMethod @a) }
    catch {
        $code = 0; try { $code = [int]$_.Exception.Response.StatusCode } catch { $code = 0 }
        throw "$Method $Path -> HTTP $code : $((("$($_.ErrorDetails.Message) $($_.Exception.Message)") -replace '\s+', ' ').Trim())"
    }
}
function Get-SsjLogLines {
    # The console lines of one execution, from the environment's Log Analytics workspace. A read; never part of the verdict.
    param([string]$WorkspaceId, [string]$Execution)
    $q = Get-PimSupportSqlJobLogQuery -Execution $Execution
    $r = Invoke-SsjRest -Base 'https://api.loganalytics.io' -Resource 'https://api.loganalytics.io' -Method 'POST' -Path "/v1/workspaces/$WorkspaceId/query" -Body @{ query = $q; timespan = 'P1D' }
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($t in @(@($r.tables) | Select-Object -First 1)) {
        $at = 0; $cols = @($t.columns)
        for ($i = 0; $i -lt $cols.Count; $i++) { if ("$($cols[$i].name)" -eq 'Log_s') { $at = $i } }
        foreach ($row in @($t.rows)) { $out.Add("$(@($row)[$at])") }
    }
    return @($out.ToArray())
}
if (-not $Arm) { $Arm = { param([string]$Method = 'GET', [string]$Path, $Body) Invoke-SsjRest -Base 'https://management.azure.com' -Resource 'https://management.azure.com' -Method $Method -Path $Path -Body $Body } }
if (-not $Graph) { $Graph = { param([string]$Method = 'GET', [string]$Path, $Body) Invoke-SsjRest -Base 'https://graph.microsoft.com/beta' -Resource 'https://graph.microsoft.com' -Method $Method -Path $Path -Body $Body } }
if (-not $Logs) { $Logs = { param([string]$WorkspaceId, [string]$Execution) Get-SsjLogLines -WorkspaceId $WorkspaceId -Execution $Execution } }

# ---- which step: the standing access (as before), the support-session install, open, or close ------------------------
$steps = @(@($InstallSupportAccess, $CloseSupportAccess, ($SupportHours -gt 0)) | Where-Object { $_ })
if ($steps.Count -gt 1) { throw 'Invoke-PimSupportSqlAccessJob: -InstallSupportAccess, -SupportHours and -CloseSupportAccess are separate steps -- pass one. Nothing was touched.' }
$mode = if ($InstallSupportAccess) { 'install' } elseif ($CloseSupportAccess) { 'close' } elseif ($SupportHours -gt 0) { 'grant' } else { 'standing' }
if ($mode -eq 'install' -and -not $ConsentLevel) { throw 'Invoke-PimSupportSqlAccessJob: -InstallSupportAccess needs -ConsentLevel none, troubleshoot or setup (the level the customer consents to). Nothing was touched.' }
if ($mode -eq 'grant') { Write-Host "  time-limited: level '$Level' for $SupportHours hour(s) (never above the consented level), taken back by the job at the end" -ForegroundColor DarkGray }
$openedBy = if ($sessionApp) { "Invardia Support app $sessionApp" } elseif ($who -and "$($who.userName)".Trim()) { "$($who.userName)".Trim() } else { '' }
$what = switch ($mode) {
    'install' { "create, run once and remove the job '$JobName', which records the consent level '$ConsentLevel' for the Invardia Support app $app and installs the time-limited support access" }
    'close'   { "create, run once and remove the job '$JobName', which ends every open time-limited support access" }
    'grant'   { "create and start the job '$JobName', which gives the Invardia Support app $app level '$Level' (at most the consented level) for $SupportHours hour(s) and takes it back then" }
    default   { "create, run once and remove the job '$JobName', which gives the Invardia Support app $app its read-only database user (pim_support_read only) from inside the installation" }
}
$whatIfOnly = -not $PSCmdlet.ShouldProcess("resource group $ResourceGroup", $what)
# OPEN-06: the installation's database job is ca-pim-dbinit (today's name) or caj-pim-dbinit (an installation made with the
# new names, or created by the updater there). Not named with -TemplateJobName: the first of the two that exists is read.
if (-not $PSBoundParameters.ContainsKey('TemplateJobName')) {
    foreach ($tn in @('ca-pim-dbinit', 'caj-pim-dbinit')) {
        $tFound = $null
        try { $tFound = & $Arm 'GET' "/subscriptions/$sub/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/${tn}?api-version=2025-01-01" $null } catch { $tFound = $null }
        if ($tFound) { $TemplateJobName = $tn; break }
    }
    if ($JobName -ieq $TemplateJobName) { throw "Invoke-PimSupportSqlAccessJob: -JobName and -TemplateJobName are the same ('$JobName') -- the one-time job is created and removed, the installation's own job is only read. Nothing was touched." }
    Write-Host "  the installation's database job: $TemplateJobName" -ForegroundColor DarkGray
}
$ja = @{ Arm = $Arm; Graph = $Graph; Logs = $Logs; SubscriptionId = $sub; ResourceGroup = $ResourceGroup; SupportAppId = $app; TemplateJobName = $TemplateJobName; JobName = $JobName
         DbUserName = $DbUserName; SqlIdentityClientId = $SqlIdentityClientId; TimeoutSeconds = $TimeoutSeconds; PollSeconds = $PollSeconds; LogWaitSeconds = $LogWaitSeconds; WhatIfOnly = $whatIfOnly
         Mode = $mode; SupportHours = $SupportHours; Level = $Level; ConsentLevel = $ConsentLevel; Reason = $Reason; TicketNumber = $TicketNumber; OpenedBy = $openedBy
         # CONSENT-KEPT-1 (security review 3.1.97): in the Invardia Support app's session the job records a consent level ONLY when none is
         # recorded yet (the first install) and never changes a recorded one -- a different level is refused before anything is written
         SupportSession = [bool]$sessionApp }
if ($Sleep) { $ja['Sleep'] = $Sleep }
$r = Invoke-PimSupportSqlJobGrant @ja

foreach ($w in @($r.warnings)) { Write-Host "  WARNING: $w" -ForegroundColor Yellow }
foreach ($p in @($r.problems)) { Write-Host "  NOT DONE: $p" -ForegroundColor Red }
Write-Host ''
if ($r.whatIf) { Write-Host "RESULT: preview only -- nothing was changed$(if (@($r.problems).Count) { ' (see NOT DONE above)' })." -ForegroundColor DarkYellow }
elseif ($r.exit -ne 0) {
    $tail = if ($r.jobCreated -and $r.jobRemoved) { ' The one-time job was removed.' } elseif ($r.jobCreated) { ' THE ONE-TIME JOB IS STILL THERE (see above).' } else { ' No job was created.' }
    $done = if ("$($r.status)" -eq 'Succeeded' -and -not ($r.result -and -not [bool]$r.result.ok)) { ' The database user is in place (the job read it back); what failed is above.' } else { '' }
    Write-Host "RESULT: FAIL.$done$tail" -ForegroundColor Red
} elseif ($mode -eq 'grant' -and $r.jobKept) {
    $what = switch ("$($r.result.state)") {
        'read-only'    { "the level given is read-only (asked '$($r.result.requested)', consented '$($r.result.consented)') -- nothing was added" }
        'pre-existing' { "the Support app's database user already held db_owner before -- recorded until $($r.result.untilUtc) (UTC) and NOT taken away then" }
        default        { "the Support app's database user in db_owner until $($r.result.untilUtc) (UTC) (asked '$($r.result.requested)', consented '$($r.result.consented)'), read back by the job; the job takes db_owner back then by itself at the latest (the update check takes it back sooner when Invardia has no setup support session open) and the read-only access stays" }
    }
    Write-Host "RESULT: PASS$(if (@($r.warnings).Count) { " with $(@($r.warnings).Count) warning(s)" }) -- $what. No firewall rule and no network path was opened." -ForegroundColor Green
} elseif ($mode -in @('install', 'close')) {
    $what = if ($mode -eq 'install') { "the time-limited support access is installed (consent '$($r.result.consented)'), read back by the job" } else { "$($r.result.closed) open time-limited support access grant(s) closed, $($r.result.sessionsEnded) session(s) ended; the read-only access stays" }
    Write-Host "RESULT: PASS$(if (@($r.warnings).Count) { " with $(@($r.warnings).Count) warning(s)" }) -- $what. The one-time job was removed; no firewall rule and no network path was opened." -ForegroundColor Green
} else {
    $what = if ($r.result) { "database user [$($r.result.userName)] in pim_support_read, read-only ($(switch ("$($r.result.state)") { 'created' { 'created' } 'in-place' { 'was already there' } default { 'in place' } }); consent '$($r.result.consented)'), read back by the job" }
            else { 'the job ended Succeeded, which it does only after reading the user and its role back' }
    Write-Host "RESULT: PASS$(if (@($r.warnings).Count) { " with $(@($r.warnings).Count) warning(s)" }) -- $what. The one-time job was removed; no firewall rule and no network path was opened." -ForegroundColor Green
    Write-Host '  The customer ends this access by switching the Invardia Support app off in Microsoft Entra ID (or Grant-PimSupportAccess.ps1 -Remove).' -ForegroundColor DarkGray
}
$script:ssjRc = [int]$r.exit
# the guided install reads this: the customer withdrew the support access here ('withdrawn'), or the job could not read whether that is so ('unread')
$global:PIM_SupportAccessKept = $(if ($mode -ne 'install' -or $r.exit -eq 0 -or -not $r.result -or -not $r.result.PSObject.Properties['withdrawn']) { '' } elseif ($null -eq $r.result.withdrawn) { 'unread' } elseif ($r.result.withdrawn -eq $true) { 'withdrawn' } else { '' })
if ($r.whatIf -and -not @($r.problems).Count) { $script:ssjRc = 0 }
} finally { Stop-PimScriptRun -Script 'Invoke-PimSupportSqlAccessJob' }
exit $script:ssjRc
