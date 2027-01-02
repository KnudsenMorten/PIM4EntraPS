# BUILD-PUBLISH-REQUIRES-7
# (SITE-PARITY-1 row 12: the package keeps 5.1; the published copy on invardia.com/support/pim/ is for PowerShell 7)

<#
.SYNOPSIS
  Gives (or with -Remove takes back) the customer's Invardia Support app its access to this PIM Manager installation: its own read-only database user (the read role pim_support_read) and the time-limited support access module with the level as the consent ('asbuilt' and 'troubleshoot' read only; 'setup' admin rights while a support session is open or a support ticket is active (closed after 8 hours at the latest; opened again while a ticket is active)); asbuilt = start the as-built job (caj-pim-asbuilt) and read the PDFs it writes (troubleshoot and setup include it). The Support app is never made a member of the SQL admin group, never a database owner and never an owner of PIM's app registrations or groups. Every change is read back.

.DESCRIPTION
  §95.2 / GUIDED-INSTALL §4.6; framework SECAUDIT-1a / OPEN-01 (the Support app's standing access is read-only).
  Grant-PimSupportAccess -AppId <support app client id> -Level troubleshoot|setup|asbuilt [-Remove]
      -TenantId <t> -SubscriptionId <s> -ResourceGroup <rg> -SqlServer <server>.database.windows.net [-EnvLabel <label>]

  EVERY level gives the Support app ONE standing right: its own database user -- created from the application's client
  id as a SID (never FROM EXTERNAL PROVIDER), found by that id whatever its name -- in the read role pim_support_read
  (SELECT on the product schemas pim and platform, nothing else). It is made by the time-limited support access module,
  installed in the same run (the consent table, the read role, the signed procedures), with this level as the consent:
  troubleshoot  the read-only user, and nothing more -- never admin rights, in or out of a support session.
  setup         the read-only user; admin rights (db_owner) while a support session is open or a support ticket is active (closed after 8 hours at the latest; opened again while a ticket is active),
                opened and closed by the installation's own support job -- never a standing right.
  asbuilt       (PIM 100.61, framework 8.12) the read-only user (with -SqlServer; consent troubleshoot), and the as-built
                document: the custom role 'PIM Manager as-built runner (<rg>)' (Microsoft.App/jobs/start/action +
                Microsoft.App/jobs/executions/read) on the ONE job caj-pim-asbuilt, and Storage Blob Data Reader on the ONE
                container 'asbuilt' of the PIM storage account (the account the job names in PIM_ASBUILT_STORAGE).
                troubleshoot and setup include it when -SubscriptionId and -ResourceGroup are given; there a failure is
                reported and the rest of the access stands. Needs Owner / User Access Administrator (or Role Based Access
                Control Administrator once the role exists) on the PIM resource group.
  -Remove       takes back everything a grant of this or an earlier version gave: the database user (by the Support app's
                id, with every role it holds), a membership of the SQL admin group, owner entries on PIM's app
                registrations and groups, and the as-built assignments. It also WITHDRAWS the support consent in the
                database (consent none, every open support access closed first), recorded as your withdrawal and read
                back, so the installation's updater does not give the access again; a new grant with a level ends it.

  -KeepWithdrawal  setup passes it. When you took the support access back on this installation (-Remove), the run changes nothing,
                says so in one line and ends well (exit 0). When that cannot be read, nothing is changed either (exit 1). Without it, a
                run with a level is your new consent and gives the access again.

  No level adds the Support app to the SQL admin group, puts it in db_owner or db_datareader, grants it VIEW DEFINITION
  or makes it an owner of PIM's app registrations or groups. A re-run on an installation where an earlier version gave
  any of these says so in one line and leaves it as found; -Remove takes it back.
  Without -SqlServer no database user is made: said in one line (a problem at troubleshoot and setup).

  The support app's Azure roles and API permissions are granted by Invardia's New-InvardiaSupportApp.ps1, not here.
  Runs as the signed-in account (PIM-Rest: the Invardia Support app's REST session, else the browser sign-in; no Azure CLI);
  never a stored secret. Every change is read back. The database part needs a database owner sign-in (a member of the
  SQL admin group or the server's Entra admin -- the installer during an installation). Removing a member from the
  role-assignable SQL admin group (-Remove) needs Privileged Role Administrator; without it that part is reported and the
  rest continues (exit 1). Container installs have no Key Vault, so there is no vault grant.

.EXAMPLE
  ./Grant-PimSupportAccess.ps1 -AppId 00000000-0000-0000-0000-000000000000 -Level setup -TenantId <t> -SubscriptionId <s> `
      -ResourceGroup rg-pim -SqlServer <sql-server>.database.windows.net

.NOTES
  Requirements:
    PowerShell: 7.0 or later (pwsh) for the published copy.
    Role: a database owner of the PIM database (a member of the SQL admin group or the server's Microsoft Entra
          administrator); for the as-built part Owner or User Access Administrator on the PIM resource group; for -Remove
          of a SQL admin group membership Privileged Role Administrator (without it that part is reported, exit 1).
    Hosts: login.microsoftonline.com, management.azure.com, graph.microsoft.com, *.database.windows.net (port 1433)

.LINK
  https://invardia.com/docs/pim/scripts/Grant-PimSupportAccess/
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')][string]$AppId,
    [ValidateSet('troubleshoot', 'setup', 'asbuilt')][string]$Level = 'troubleshoot',
    [Parameter(Mandatory)][string]$TenantId,
    [string]$SubscriptionId = '',
    [string]$ResourceGroup = '',
    [string]$SqlServer = '',
    [string]$SqlDatabase = 'PimPlatform',
    [ValidatePattern('^$|^[a-z0-9][a-z0-9-]{0,19}$')][string]$EnvLabel = '',
    [string]$SqlAdminGroupName = 'grp-pim-sql-admins',
    [string]$DbUserName = 'invardia-support',
    [string]$AsBuiltJobName = 'caj-pim-asbuilt',
    [switch]$Remove,
    # setup passes this: where the customer withdrew the support access, nothing is changed
    [switch]$KeepWithdrawal,
    # --- test seams (tests/Test-PimSupportAccess.ps1) ---
    [scriptblock]$Graph,
    [scriptblock]$Sql,
    # ARM: param([string]$Method, [string]$Path, $Body, [string]$ApiVersion) -> the response object ($null = not found)
    [scriptblock]$Arm
)
#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
# SITE-PARITY-1 row 12 (published standalone): only the two helpers this script uses -- PIM-Rest's ONE token client and the
# ARM / setup sign-in (PIM-ArmSetup: Connect-PimSetupRest, Invoke-PimSetupArm, Get-PimSetupApiVersion) -- not _PimSetupShared.ps1
# (az-era install helpers). Loaded only when the caller has not loaded them: re-loading PIM-Rest would reset its identity.
if (-not (Get-Command Get-PimRestToken -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\..\engine\_shared\PIM-Rest.ps1')
}
if (-not (Get-Command Invoke-PimSetupArm -ErrorAction SilentlyContinue)) {
    . (Join-Path $PSScriptRoot '..\..\engine\_shared\PIM-ArmSetup.ps1')
}
. (Join-Path $PSScriptRoot '_PimScriptDoc.ps1')
. (Join-Path $PSScriptRoot '_PimSupportSqlAccess.ps1')   # 100.116: the Support app's database user, found by SID (the read)
# OPEN-01 (framework SECAUDIT-1a): the time-limited support access module -- the read role pim_support_read, the consent, the
# signed procedures (Invoke-PimSupportJitInstall). The Support app's ONLY standing database right is that read role.
. (Join-Path $PSScriptRoot '..\..\engine\_shared\PIM-SupportJit.ps1')
$null = Start-PimScriptRun -Script 'Grant-PimSupportAccess'
$script:grantRc = 0
# R8-06: what this run did, for its ONE row in the installation's audit list (consented / withdrawn only as read back)
$script:gsaDone = New-Object System.Collections.Generic.List[string]
$script:gsaConsented = ''; $script:gsaWithdrawn = $false
function Write-GsaAudit([string]$Result, [string[]]$Reasons = @()) {
    # Never throws and never changes the run's own result: a row that cannot be written is SAID, and the installation records it itself.
    if ($WhatIfPreference) { return }
    $why = 'the database was not reached in this run'
    if ($Sql) {
        try {
            $after = [ordered]@{ appId = "$AppId"; level = $(if ($Remove) { '' } else { "$Level" }); consented = "$($script:gsaConsented)"; withdrawn = [bool]$script:gsaWithdrawn; done = @($script:gsaDone.ToArray()); problems = @($Reasons)
                                 server = "$SqlServer"; database = "$SqlDatabase"; subscriptionId = "$SubscriptionId"; resourceGroup = "$ResourceGroup" }
            $who = & $Sql (Get-PimSupportAccessAuditSql -Action $(if ($Remove) { 'support.access.take' } else { 'support.access.give' }) -Target "Invardia Support app $AppId" -Result $Result -After $after)
            Write-Host "  written to the installation's audit list$(if ("$who".Trim()) { " as $who" }): support access $(if ($Remove) { 'taken away' } else { 'given' }), result $Result" -ForegroundColor DarkGray
            return
        } catch { $why = (("$($_.Exception.Message)" -split "`n")[0]).Trim() }
    }
    Write-Host "  NOT written to the installation's audit list: $why" -ForegroundColor Yellow
    Write-Host '  The installation compares the support access in its database at its next update check and writes a change to the audit list itself.' -ForegroundColor Yellow
    Write-Host '  It cannot see who made the change. Changes in Azure and Microsoft Entra are in the Azure activity log and the Entra audit log.' -ForegroundColor Yellow
}
try {

$G = 'https://graph.microsoft.com/beta'
# 100.41 (NO-AZ): every token comes from PIM-Rest's ONE token client, PINNED to -TenantId -- never a default context, which
# on a machine holding several logins is another directory (code audit 2026-10-04). A caller that already set up PIM-Rest's
# identity keeps it; otherwise sign in: the Invardia Support app's REST session for this tenant, else the person's browser.
. (Join-Path $PSScriptRoot '..\..\engine\_shared\PIM-AsBuilt.ps1')   # 100.61: the as-built grants (pure)
. (Join-Path $PSScriptRoot '..\..\engine\_shared\PIM-InstallNames.ps1')   # CR5: names + display-name forms
# 100.61 (framework 8.12): the as-built document access -- start the ONE job caj-pim-asbuilt + read its executions, and
# Storage Blob Data Reader on the ONE container 'asbuilt'. Level asbuilt grants ONLY that; troubleshoot and setup include it
# (it is less than either); -Remove takes it back. Needs the subscription + resource group (where the job is).
$abWanted = ($Level -eq 'asbuilt') -or ($Level -in @('troubleshoot', 'setup')) -or $Remove
$abScoped = [bool]("$SubscriptionId".Trim() -and "$ResourceGroup".Trim())
# A failure is a PROBLEM (exit 1) when the as-built access is the point of the run (-Level asbuilt) or when it is taken back
# (-Remove); with troubleshoot / setup it is REPORTED and the rest of the access stands.
$abHard = ($Level -eq 'asbuilt') -or $Remove
# OPEN-01: the read-only database user is given at EVERY level, so -Level asbuilt reaches the database too when -SqlServer
# is given (asbuilt never goes looking for the server itself).
$needRest = (-not $Graph) -or (-not $Sql -and ("$SqlServer".Trim() -or ($Level -ne 'asbuilt' -and "$ResourceGroup".Trim() -and "$SubscriptionId".Trim()))) -or ($abWanted -and $abScoped -and -not $Arm)
if ($needRest -and -not $global:PIM_SetupRestMode -and -not "$($global:PIM_ClientId)".Trim()) {
    if ("$SubscriptionId".Trim()) { [void](Connect-PimSetupRest -SubscriptionId "$SubscriptionId".Trim() -TenantId $TenantId) } else { [void](Connect-PimSetupRest -TenantId $TenantId) }
}
# No -SqlServer given: the PIM store in -ResourceGroup (a guided install has exactly one). az sql server list -g over ARM.
$script:gsaSqlAdminGroupId = ''
if ($Level -ne 'asbuilt' -and -not "$SqlServer".Trim() -and "$ResourceGroup".Trim() -and "$SubscriptionId".Trim() -and -not $Sql) {
    $srvList = @(@(Invoke-PimSetupArm -Path "/subscriptions/$("$SubscriptionId".Trim())/resourceGroups/$ResourceGroup/providers/Microsoft.Sql/servers" -ApiVersion (Get-PimSetupApiVersion sql) -All -ErrorAsNull) |
                 Where-Object { $_ -and "$($_.properties.fullyQualifiedDomainName)".Trim() })
    $found = @($srvList | ForEach-Object { "$($_.properties.fullyQualifiedDomainName)".Trim() })
    if ($found.Count -eq 1) {
        $SqlServer = "$($found[0])".Trim(); Write-Host "  SQL server in $($ResourceGroup): $SqlServer" -ForegroundColor DarkGray
        # 33.0 item 5 (2026-10-20): the server list already carries the server's Entra administrator -- when it is a GROUP its
        # sid IS the SQL admin group's object id, and Find-One reads the group by that id (a renamed group is still found)
        $adm1 = $srvList[0].properties.administrators
        if ($adm1 -and "$($adm1.principalType)" -ieq 'Group' -and "$($adm1.sid)".Trim()) { $script:gsaSqlAdminGroupId = "$($adm1.sid)".Trim() }
    }
    elseif ($found.Count -gt 1) { throw "resource group '$ResourceGroup' holds $($found.Count) SQL servers -- name the PIM one with -SqlServer" }
}
if (-not $Graph) {
    $gTok = ''; try { $gTok = "$(Get-PimRestToken -Resource 'graph' -TenantId $TenantId)".Trim() } catch { $gTok = '' }
    if (-not $gTok) { throw "no Graph token for tenant $TenantId -- sign in to that tenant (a browser sign-in opens in a PowerShell window), or connect its Invardia Support app (Connect-InvardiaSupport.ps1 -Environment <handle>)" }
    $gsaNextPath = ${function:ConvertTo-PimSupportSqlGraphNextPath}   # captured: the closure below cannot see script functions
    $Graph = {
        param([string]$Method, [string]$Path, $Body)
        $h = @{ Authorization = "Bearer $gTok"; ConsistencyLevel = 'eventual' }
        # EVERY path goes through ConvertTo-PimSupportSqlGraphNextPath -- an absolute URL
        # only when it is https://graph.microsoft.com/beta/... (made relative), a relative '/path' without '..'; anything else
        # THROWS and the token is never sent. The call is always "$G<relative path>" (pinned to /beta/, GRAPH-BETA-1).
        $uri = "$G$(& $gsaNextPath -NextLink "$Path")"
        $a = @{ Method = $Method; Uri = $uri; Headers = $h }
        if ($null -eq $Body -and $Method -eq 'POST') { $Body = @{} }   # Graph refuses a POST without a body (415), e.g. the cancel of a request
        if ($null -ne $Body) { $a['Body'] = [Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Depth 6 -Compress)); $a['ContentType'] = 'application/json; charset=utf-8' }
        Invoke-RestMethod @a
    }.GetNewClosure()
}
if (-not $Sql -and "$SqlServer".Trim()) {
    . (Join-Path $PSScriptRoot '..\..\engine\_shared\PIM-SqlStore.ps1')
    $script:gsaSqlToken = ''; try { $script:gsaSqlToken = "$(Get-PimRestToken -Resource 'https://database.windows.net' -TenantId $TenantId)".Trim() } catch { $script:gsaSqlToken = '' }
    $script:gsaSqlConn = "Server=tcp:$SqlServer,1433;Database=$SqlDatabase;Encrypt=True;TrustServerCertificate=False;Connection Timeout=30"
    # 100.116 (the defect found): this was a .GetNewClosure() block. A closure runs in its own module scope and cannot see
    # Resolve-PimSqlClientType, which the line above loads into THIS script's scope (the trap recorded in
    # engine\_shared\PIM-EngineCore.ps1, 2.4.466) -- so a real run (no -Sql seam) ends in "The term
    # 'Resolve-PimSqlClientType' is not recognized", the SQL part is reported as not done, and the Support app gets no
    # database user. Found by reading the code; every test hands in -Sql. A PLAIN scriptblock sees this script's scope.
    $Sql = {
        param([string]$Query)
        $c = New-Object (Resolve-PimSqlClientType).FullName $script:gsaSqlConn
        $c.AccessToken = $script:gsaSqlToken; $c.Open()
        try { $cmd = $c.CreateCommand(); $cmd.CommandText = $Query; $cmd.CommandTimeout = 60; return $cmd.ExecuteScalar() } finally { $c.Close() }
    }
}

$problems = New-Object System.Collections.Generic.List[string]
function Say([string]$m, [string]$c = 'Gray') { if ($c -eq 'Green') { $script:gsaDone.Add($m) }; Write-Host "  $m" -ForegroundColor $c }
function Find-One([string]$Kind, [string]$DisplayName, [string]$Id = '') {
    # 33.0 item 5 (2026-10-20): -Id (the SQL server administrator's sid, when the script has it) is read first; the
    # display name below is the fallback (an id that does not read falls through to it)
    if ("$Id".Trim()) {
        try { $byId = & $Graph 'GET' "/$Kind/$([uri]::EscapeDataString("$Id".Trim()))?`$select=id,displayName" $null; if ($byId -and "$($byId.id)".Trim()) { return $byId } } catch { }
    }
    # CR5 item 5: the name in BOTH forms ('PIM4EntraPS Manager ...' / 'PIM Manager ...') -- the update may have renamed it,
    # and a new-name install (CR5 step 2) created it with the new one
    foreach ($dn in @(Get-PimDisplayNameForms $DisplayName)) {
        $f = [uri]::EscapeDataString("displayName eq '$($dn.Replace("'", "''"))'")
        $hit = @((& $Graph 'GET' "/$Kind`?`$select=id,displayName,appId&`$filter=$f" $null).value) | Select-Object -First 1
        if ($hit) { return $hit }
    }
    return $null
}

# ---- setup only (-KeepWithdrawal): a withdrawal by the customer always wins, and only the customer's new consent ends it. The database is asked
# before anything is given; the consent step below asks it once more in its own statement.
$global:PIM_SupportAccessKept = ''   # the guided install reads it: '' | 'withdrawn' | 'unread'
function Say-SupportWithdrawn {
    $global:PIM_SupportAccessKept = 'withdrawn'
    Write-Host "  The customer withdrew the support access on this installation, so nothing was changed. To give it again, run: Grant-PimSupportAccess.ps1 -AppId $AppId -Level $Level -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -SqlServer $SqlServer" -ForegroundColor Yellow
}
if ($KeepWithdrawal -and -not $Remove) {
    $kw = Read-PimSupportJitWithdrawn -Sql $Sql
    if ($kw -eq $true) { Say-SupportWithdrawn; $global:LASTEXITCODE = 0; exit 0 }
    if ($null -eq $kw -and -not $WhatIfPreference) {
        $global:PIM_SupportAccessKept = 'unread'
        Write-Host '  It could not be read whether the customer withdrew the support access on this installation, so nothing was changed. Run setup again when the database answers.' -ForegroundColor Yellow
        $global:LASTEXITCODE = 1; exit 1
    }
}

# ---- the support app's service principal in THIS tenant
# -AppId is a GUID (ValidatePattern); the service principal is picked CLIENT-side by its appId
$sp = @(@((& $Graph 'GET' "/servicePrincipals?`$select=id,appId,displayName&`$filter=$([uri]::EscapeDataString("appId eq '$AppId'"))" $null).value) | Where-Object { $_ -and "$($_.appId)" -ieq "$AppId" }) | Select-Object -First 1
if (-not $sp) { throw "the support app $AppId has no service principal in tenant $TenantId -- run Invardia's New-InvardiaSupportApp.ps1 (admin consent) first" }
Write-Host "Invardia Support app: $($sp.displayName) ($AppId) -- $(if ($Remove) { 'REMOVE all access' } else { "grant '$Level'" })" -ForegroundColor Cyan

# ---- PIM's own objects (a label = the per-environment names of Invoke-PimDeployAll -EnvLabel)
$suffix = if ("$EnvLabel".Trim()) { " ($EnvLabel)" } else { '' }
$objects = @(
    @{ kind = 'groups';       name = $SqlAdminGroupName;                                                                  what = 'SQL admin group' }
    @{ kind = 'applications'; name = "PIM4EntraPS Manager$suffix";                                                          what = 'Manager sign-in app' }
    @{ kind = 'applications'; name = "PIM access request API$suffix";                                                       what = 'access request API app' }
    @{ kind = 'groups';       name = $(if ($suffix) { "PIM4EntraPS Manager users$suffix (members, no guests)" } else { 'PIM4EntraPS Manager users (members, no guests)' }); what = 'Manager members group' }
)

# ---- PIM's own objects. OPEN-01 (framework SECAUDIT-1a): a grant ADDS nothing here -- the Support app is never made a
# member of the SQL admin group (a standing database administrator) and never an owner of PIM's app registrations or
# groups. A grant only READS whether an earlier version left a membership, and says so; -Remove takes back the membership
# and every owner entry an earlier grant gave.
$earlier = New-Object System.Collections.Generic.List[string]
foreach ($o in $objects) {
    if (-not $Remove -and $o.what -ne 'SQL admin group') { continue }
    $obj = Find-One $o.kind $o.name $(if ($o.what -eq 'SQL admin group') { $script:gsaSqlAdminGroupId } else { '' })
    # review 2: -Remove of the SQL admin group goes on to the ONE close also when no group has the name -- the close reads the SQL
    # server's own administrator (a renamed group, or the Support app itself), so "no such name" is never the proof
    $closeAnyway = [bool](-not $obj -and $Remove -and $o.what -eq 'SQL admin group')
    if (-not $obj -and -not $closeAnyway) { Say "($($o.what) '$($o.name)' does not exist here -- nothing to do)" 'DarkGray'; continue }
    if ($Remove -and $obj) {
        # the owners are read on EVERY page, and "owner removed" is said only after a paged READ-BACK
        $ownerIds = { @(Get-PimSupportSqlGraphAll -Graph $Graph -Path "/$($o.kind)/$($obj.id)/owners?`$select=id" | ForEach-Object { "$($_.id)".ToLowerInvariant() }) }
        $isOwner = $null
        try { $isOwner = (& $ownerIds) -contains "$($sp.id)".ToLowerInvariant() } catch { $problems.Add("the owners of '$($o.name)' could not be read: $((("$($_.Exception.Message)" -split "`n")[0]).Trim()) -- not proven absent") }
        if ($Remove -and $isOwner -eq $true -and $PSCmdlet.ShouldProcess($o.name, 'remove owner')) {
            try {
                [void](& $Graph 'DELETE' "/$($o.kind)/$($obj.id)/owners/$($sp.id)/`$ref" $null)
                if ((& $ownerIds) -contains "$($sp.id)".ToLowerInvariant()) { $problems.Add("remove owner of '$($o.name)': the Support app is STILL an owner after the removal (read back)") }
                else { Say "owner removed: $($o.what) '$($o.name)' (read back)" 'Green' }
            } catch { $problems.Add("remove owner of '$($o.name)': $($_.Exception.Message)") }
        }
    }
    if ($o.what -ne 'SQL admin group') { continue }
    # ROLE-ASSIGNABLE-MEMBERS-READ-1 (framework SUPPORT-SQL-JIT-1 "from the member's side", 2026-12-04): the SQL admin group is
    # role-assignable, and its /members list can read 0 entries to the caller while the Support app IS a member. Membership is
    # read from the MEMBER's side (checkMemberObjects, a read-only POST); the list can only ADD a "member", a miss is no proof.
    $isMember = $null; $gsch = @{ ok = $true; items = @(); error = '' }
    if ($obj) {
    try { $cmo = & $Graph 'POST' "/servicePrincipals/$($sp.id)/checkMemberObjects" @{ ids = @("$($obj.id)") }; $isMember = [bool](@(@($cmo.value) | ForEach-Object { "$_".ToLowerInvariant() }) -contains "$($obj.id)".ToLowerInvariant()) } catch { $isMember = $null }
    if ($isMember -ne $true) {
        # the list on EVERY page (the page helper: Graph v1.0 only, a page cap); a failed read is "not proven"
        try {
            $members = @(Get-PimSupportSqlGraphAll -Graph $Graph -Path "/groups/$($obj.id)/members?`$select=id" | ForEach-Object { "$($_.id)".ToLowerInvariant() })
            if ($members -contains "$($sp.id)".ToLowerInvariant()) { $isMember = $true }
        } catch { if ($null -eq $isMember) { $problems.Add("SQL admin group '$($o.name)': its member list could not be read either ($((("$($_.Exception.Message)" -split "`n")[0]).Trim())) -- not proven absent") } }
    }
    # SUPPORT-SQL-JIT-1 "How to check": a PIM-for-Groups assignment / eligibility does not show as a member --
    # read it too (member AND owner)
    $gsch = Get-PimSupportSqlGroupSchedules -Graph $Graph -GroupId "$($obj.id)" -SpObjectId "$($sp.id)"
    }
    $doClose = [bool]($Remove -and $PSCmdlet.ShouldProcess($o.name, 'remove the Support app''s membership, PIM-for-Groups assignments and ownership'))
    # whenever the close does NOT run (a grant, or -Remove -WhatIf), an unread answer is still said
    if (-not $doClose) {
        if ($null -eq $isMember) { $problems.Add("SQL admin group '$($o.name)': the Support app's membership could not be read from its side (checkMemberObjects) -- not proven absent") }
        if (-not $gsch.ok) { $problems.Add("SQL admin group '$($o.name)': the Support app's PIM-for-Groups assignments could not be read ($($gsch.error)) -- not proven absent") }
    }
    if ($Remove -and $doClose) {
        # ONE close path -- adminRemove, else members/$ref, then the schedules and the owner entry; "removed" is
        # said only after the MEMBER side reads "not a member" and the schedules read back empty
        # review 2: with the SQL server named, its own administrator is read too (and says which group it is)
        $gsaArm = $null
        if ($Arm) { $gsaArmIn = $Arm; $gsaArm = { param($m, $p, $b) $av = ''; if ("$p" -match '[?&]api-version=([^&]+)') { $av = $Matches[1] }; & $gsaArmIn $m ("$p" -replace '\?api-version=[^&]+$', '') $b $av }.GetNewClosure() }
        elseif ($global:PIM_SetupRestMode -or "$($global:PIM_ClientId)".Trim()) { $gsaArm = { param($m, $p, $b) Invoke-PimSetupRest -Method $m -Url "https://management.azure.com$p" -Body $b -Resource 'arm' } }
        $gc = Invoke-PimSupportSqlAdminGroupClose -Graph $Graph -SupportAppId $AppId -GroupName "$(if ($obj -and "$($obj.displayName)".Trim()) { $obj.displayName } else { $o.name })" -GroupId $script:gsaSqlAdminGroupId `
                  -Arm $gsaArm -SubscriptionId "$SubscriptionId".Trim() -ResourceGroup "$ResourceGroup".Trim() -SqlServerName "$SqlServer".Trim()
        if ("$($gc.state)" -eq 'unread' -and -not ("$SqlServer".Trim() -and "$SubscriptionId".Trim())) { $gc.detail = "$($gc.detail) Run it again with -SqlServer, -SubscriptionId and -ResourceGroup." }
        if ($gc.ok) { Say "SQL admin group '$($o.name)': $($gc.detail)" 'Green' }
        else { $problems.Add("SQL admin group '$($o.name)': $($gc.detail)") }
    } elseif (-not $Remove -and $isMember -eq $true) {
        $earlier.Add("a member of the SQL admin group '$($o.name)'")
    } elseif (-not $Remove -and $isMember -eq $false -and $gsch.ok -and -not @($gsch.items).Count) { Say "SQL admin group '$($o.name)': the Support app is not a member (no standing administrator right)" 'DarkGray' }
    if (-not $Remove) {
        foreach ($it in @($gsch.items)) { $earlier.Add("a PIM-for-Groups $(if ($it.kind -eq 'eligibility') { 'eligible' } else { 'active' }) $($it.accessId)$(if ($it.standing) { ' (no end date)' }) of the SQL admin group '$($o.name)'") }
    }
}

# ---- OPEN-01 (framework SECAUDIT-1a, Invardia audit item 3): the Support app's ONE standing database right -- its own
# database user, looked up BY ITS ID (the client id as a SID, never by name, never FROM EXTERNAL PROVIDER), in the read
# role pim_support_read. Made by the time-limited support access module (Invoke-PimSupportJitInstall), installed in this
# run with the level as the consent: 'asbuilt' and 'troubleshoot' read only; 'setup' admin rights while a support session is open or a support ticket is active (closed after 8 hours at the latest; opened again while a ticket is active) -- framework SHARED-METHOD-1 pick 6 (2026-12-08): troubleshoot never db_owner.
# No db_owner, no db_datareader, no VIEW DEFINITION from here.
if (-not $Remove) {
    $readRole = Get-PimSupportJitReadOnlyRole
    $consent = if ($Level -eq 'setup') { 'setup' } else { 'troubleshoot' }
    if (-not $Sql) {
        Write-Host '  read-only database access NOT set: no -SqlServer given -- no database user was created for the Support app' -ForegroundColor Yellow
        if ($Level -ne 'asbuilt') { $problems.Add('no -SqlServer given -- the database part was not done') }
    } elseif ($PSCmdlet.ShouldProcess("$SqlServer/$SqlDatabase", "the Support app's own database user (from its client id) in $readRole only, and the support access module with consent '$consent'")) {
        try {
            # a user of the Support app that already exists under another name is the one every statement uses
            $pre = Invoke-PimSupportSqlUser -Sql $Sql -AppId $AppId -DbUserName $DbUserName -Role $readRole -ReadOnly
            if ("$($pre.userName)".Trim()) { $DbUserName = "$($pre.userName)" }
            elseif ("$($pre.problem)" -ne 'the Support app has no database user') { throw "$($pre.problem)" }   # the database did not answer the read
            $ji = Invoke-PimSupportJitInstall -Sql $Sql -SupportAppId $AppId -ConsentLevel $consent -UserName $DbUserName -SetBy 'Grant-PimSupportAccess (installation)' -KeepWithdrawal:$KeepWithdrawal
            if ($KeepWithdrawal -and -not $ji.ok) {
                $kw = Read-PimSupportJitWithdrawn -Sql $Sql
                if ($kw -eq $true) { Say-SupportWithdrawn; $global:LASTEXITCODE = 0; exit 0 }
                if ($null -eq $kw) {
                    $global:PIM_SupportAccessKept = 'unread'
                    Write-Host "  The support access was not given ($(@($ji.problems) -join '; ')), and it could not be read whether the customer withdrew it on this installation, so nothing more is given. Run setup again when the database answers." -ForegroundColor Yellow
                    $global:LASTEXITCODE = 1; exit 1
                }
            }
            if ($ji.ok) { $script:gsaConsented = $consent }
            $st = Invoke-PimSupportSqlUser -Sql $Sql -AppId $AppId -DbUserName $DbUserName -Role $readRole -ReadOnly
            if ($ji.ok -and $st.ok) {
                Say "read-only database access: database user [$($st.userName)] ($(if ($pre.userName) { 'already there' } else { 'created from the client id' })) is in $readRole only (read back); support access consent '$consent'$(if ($consent -eq 'setup') { ' -- admin rights while a support session is open or a support ticket is active (closed after 8 hours at the latest; opened again while a ticket is active)' }). It ends when the Support app is switched off in Microsoft Entra ID, or with -Remove." 'Green'
                # what an EARLIER version of this script gave is said, never added again and never widened
                foreach ($legacyRole in @('db_owner', (Get-PimSupportJitLegacyReadOnlyRole))) {
                    $lr = Invoke-PimSupportSqlUser -Sql $Sql -AppId $AppId -DbUserName $DbUserName -Role $legacyRole -ReadOnly
                    if ($lr.inRole) { $earlier.Add("in $legacyRole") }
                }
            } else {
                $why = @(@($ji.problems) + @($(if (-not $st.ok) { "$($st.problem)" })) | Where-Object { "$_".Trim() }) -join '; '
                $problems.Add("read-only database access: $why (the signed-in account must be a member of '$SqlAdminGroupName' or the server's Entra admin)")
            }
        } catch { $problems.Add("read-only database access: $((("$($_.Exception.Message)") -split "`n")[0]) (the signed-in account must be a member of '$SqlAdminGroupName' or the server's Entra admin)") }
    }
    if ($earlier.Count) {
        Write-Host "  from an earlier grant the Support app is still $($earlier -join ', ') -- this run did not add it and left it as found; -Remove takes it back" -ForegroundColor Yellow
    }
}

# ---- -Remove: the user of the Support app's id whatever its name (with every role it holds), then the one of this name
if ($Remove -and $Sql) {
    $u = $DbUserName.Replace(']', ']]')
    try {
        if ($PSCmdlet.ShouldProcess("$SqlServer/$SqlDatabase", "withdraw the support consent (none) and DROP USER [$DbUserName]")) {
            # R8-02 (review round 1): FIRST the consent is WITHDRAWN in the database -- the support access step with consent none (every
            # open grant closed through the signed revoke, the Support app's sessions ended, its user dropped by SID), recorded as the
            # CUSTOMER's withdrawal (Get-PimSupportJitWithdrawnBy), so the updater never re-creates the user from Invardia's channel
            $wd = Invoke-PimSupportJitInstall -Sql $Sql -SupportAppId $AppId -ConsentLevel 'none' -UserName $DbUserName -SetBy (Get-PimSupportJitWithdrawnBy)
            if (-not $wd.ok) { $problems.Add("withdraw the support consent: $(@($wd.problems) -join '; ')") }
            [void](& $Sql (Get-PimSupportSqlUserDropSql -AppId $AppId))
            [void](& $Sql "IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'$($DbUserName.Replace("'", "''"))') DROP USER [$u];")
            # READ BACK: no user of the Support app's id or of this name, the consent recorded as the customer's withdrawal
            $rb = Invoke-PimSupportSqlUser -Sql $Sql -AppId $AppId -DbUserName $DbUserName -Role (Get-PimSupportJitReadOnlyRole) -ReadOnly
            $rbS = $null; try { $rbS = ConvertFrom-PimSupportJitAnswer (& $Sql "EXEC [$(Get-PimSupportJitSchemaName)].[usp_SupportState];") } catch { $rbS = $null }
            if ("$($rb.userName)".Trim() -or ($rbS -and "$($rbS.userExists)" -eq '1')) { $problems.Add("SQL user of the Support app: STILL there after the removal (read back)") }
            elseif (-not $rbS -or "$($rbS.withdrawn)" -ne '1') { $problems.Add("the support consent is not read back as withdrawn by the customer -- the updater may give the access again") }
            else { $script:gsaConsented = 'none'; $script:gsaWithdrawn = $true; Say "SQL user [$DbUserName] removed and the support consent withdrawn (read back: no Support user, consent none by the customer)" 'Green' }
        }
    } catch { $problems.Add("SQL on $SqlServer : $($_.Exception.Message) (the signed-in account must be a member of '$SqlAdminGroupName' or the server's Entra admin)") }
} elseif ($Remove -and -not $Sql) { $problems.Add('no -SqlServer given -- the SQL part was not done') }

# ---- 100.61 as-built: start + read executions on the job caj-pim-asbuilt, Storage Blob Data Reader on the container 'asbuilt'
$abNotes = New-Object System.Collections.Generic.List[string]
$abProblem = { param($m) if ($abHard) { $problems.Add("as-built: $m") } else { $abNotes.Add($m) } }
if ($abWanted -and -not $abScoped) {
    if ($abHard) { $problems.Add('as-built: no -SubscriptionId / -ResourceGroup given -- the as-built access was not done') }
} elseif ($abWanted) {
    if (-not $Arm) {
        $Arm = {
            param([string]$Method, [string]$Path, $Body, [string]$ApiVersion)
            if ($Method -eq 'GET') { return (Invoke-PimSetupArm -Path $Path -ApiVersion $ApiVersion -NotFoundOk) }
            if ($null -ne $Body) { return (Invoke-PimSetupArm -Method $Method -Path $Path -Body $Body -ApiVersion $ApiVersion) }
            return (Invoke-PimSetupArm -Method $Method -Path $Path -ApiVersion $ApiVersion)
        }
    }
    $sub = "$SubscriptionId".Trim(); $rg = "$ResourceGroup".Trim()
    $apiAuth = Get-PimSetupApiVersion authorization; $apiAca = Get-PimSetupApiVersion aca
    try {
        $job = & $Arm 'GET' "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs/$AsBuiltJobName" $null $apiAca
        if (-not $job) { & $abProblem "the as-built job '$AsBuiltJobName' is not deployed in $rg (tools/setup/Deploy-PimAsBuiltJob.ps1 installs it) -- nothing granted for it" }
        else {
            # where the job writes: its own env (Deploy-PimAsBuiltJob stamped it) -- never a guess
            $jenv = @{}; foreach ($c in @($job.properties.template.containers)) { foreach ($e in @($c.env)) { if ($e -and "$($e.name)") { $jenv["$($e.name)"] = "$($e.value)" } } }
            $acct = "$($jenv['PIM_ASBUILT_STORAGE'])".Trim(); $cont = "$($jenv['PIM_ASBUILT_CONTAINER'])".Trim(); if (-not $cont) { $cont = 'asbuilt' }
            if ($acct -notmatch '^[a-z0-9]{3,24}$') { & $abProblem "the job '$AsBuiltJobName' names no storage account (PIM_ASBUILT_STORAGE) -- re-run Deploy-PimAsBuiltJob.ps1" }
            else {
                $grants = @(Get-PimAsBuiltSupportGrants -SubscriptionId $sub -ResourceGroup $rg -StorageAccount $acct -JobName $AsBuiltJobName -Container $cont)
                # the custom role (start + read executions only) must exist before it can be assigned
                $rd = Get-PimAsBuiltRoleDefinition -SubscriptionId $sub -ResourceGroup $rg
                if (-not $Remove -and $PSCmdlet.ShouldProcess($rd.body.properties.roleName, 'create / converge the custom role (start the as-built job + read its executions)')) {
                    $have = $null; try { $have = & $Arm 'GET' $rd.path $null $apiAuth } catch { $have = $null }
                    if (-not $have) { [void](& $Arm 'PUT' $rd.path $rd.body $apiAuth); Say "custom role created: $($rd.body.properties.roleName)" 'Green' }
                }
                foreach ($g in $grants) {
                    $wantGuid = (("$($g.roleDefinitionId)" -split '/')[-1]).ToLowerInvariant()
                    $f = [uri]::EscapeDataString("principalId eq '$($sp.id)'")
                    $list = & $Arm 'GET' "$($g.scope)/providers/Microsoft.Authorization/roleAssignments?`$filter=$f" $null $apiAuth
                    $mine = @(@($list.value) | Where-Object { $_ -and "$($_.properties.principalId)" -eq "$($sp.id)" -and "$($_.properties.scope)".TrimEnd('/') -ieq $g.scope -and (("$($_.properties.roleDefinitionId)" -split '/')[-1]).ToLowerInvariant() -eq $wantGuid })
                    if ($Remove) {
                        foreach ($a in $mine) {
                            if ($PSCmdlet.ShouldProcess($g.scope, "remove: $($g.what)")) { [void](& $Arm 'DELETE' "$($a.id)" $null $apiAuth); Say "removed: $($g.what)" 'Green' }
                        }
                        continue
                    }
                    if ($mine.Count) { Say "(already) $($g.what)"; continue }
                    if (-not $PSCmdlet.ShouldProcess($g.scope, "grant: $($g.what)")) { continue }
                    $body = @{ properties = @{ roleDefinitionId = $g.roleDefinitionId; principalId = "$($sp.id)"; principalType = 'ServicePrincipal' } }
                    try { [void](& $Arm 'PUT' "$($g.scope)/providers/Microsoft.Authorization/roleAssignments/$([guid]::NewGuid().ToString())" $body $apiAuth) }
                    catch { if ("$($_.Exception.Message)" -notmatch '(?i)RoleAssignmentExists|already exists') { throw } }
                    $back = & $Arm 'GET' "$($g.scope)/providers/Microsoft.Authorization/roleAssignments?`$filter=$f" $null $apiAuth
                    $ok = @(@($back.value) | Where-Object { $_ -and "$($_.properties.principalId)" -eq "$($sp.id)" -and (("$($_.properties.roleDefinitionId)" -split '/')[-1]).ToLowerInvariant() -eq $wantGuid }).Count -gt 0
                    if ($ok) { Say "granted (read back): $($g.what)" 'Green' } else { & $abProblem "not read back: $($g.what) on $($g.scope)" }
                }
            }
        }
    } catch { & $abProblem "$($_.Exception.Message) (assigning Azure roles needs Owner, User Access Administrator or Role Based Access Control Administrator on the PIM resource group; creating the custom role needs Owner or User Access Administrator)" }
}
foreach ($n in $abNotes) { Write-Host "  as-built access NOT given: $n (the rest of the access stands)" -ForegroundColor Yellow }

# ---- PRIVATE-SUPPORT-READ-1 v4 point 1: the Support app's Storage Queue Data Message Sender on the ONE queue pim-support-query
# (the queue the event-triggered job caj-pim-support-query reads -- the job's scale rule names its storage account). Given at
# EVERY level (each is at least the read / metadata level), removed by -Remove (level off), read back. NEVER a job right, never
# another queue, never the account. No support-query job deployed yet = said in one line, never a problem: the rest stands.
$sqQueue = 'pim-support-query'; $sqJob = 'caj-pim-support-query'; $sqSender = 'c6a89b2d-59bc-44d0-9896-0f6e12d7b80a'
if ($abScoped -and $Arm) {
    $sub = "$SubscriptionId".Trim(); $rg = "$ResourceGroup".Trim()
    $apiAuth = Get-PimSetupApiVersion authorization; $apiAca = Get-PimSetupApiVersion aca
    try {
        $sqj = $null; try { $sqj = & $Arm 'GET' "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.App/jobs/$sqJob" $null $apiAca } catch { $sqj = $null }
        $sqAcct = ''
        foreach ($rule in @($sqj.properties.configuration.eventTriggerConfig.scale.rules)) { if ($rule -and "$($rule.metadata.queueName)" -eq $sqQueue) { $sqAcct = "$($rule.metadata.accountName)".Trim() } }
        if (-not $sqj) { Write-Host "  support query: the job '$sqJob' is not deployed in $rg (tools/setup/Deploy-PimSupportQueryJob.ps1 installs it) -- no queue right given" -ForegroundColor DarkGray }
        elseif ($sqAcct -notmatch '^[a-z0-9]{3,24}$') { Write-Host "  support query: the job '$sqJob' names no storage account for its queue -- no queue right given" -ForegroundColor Yellow }
        else {
            $sqScope = "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.Storage/storageAccounts/$sqAcct/queueServices/default/queues/$sqQueue"
            $f = [uri]::EscapeDataString("principalId eq '$($sp.id)'")
            $list = & $Arm 'GET' "$sqScope/providers/Microsoft.Authorization/roleAssignments?`$filter=$f" $null $apiAuth
            $mine = @(@($list.value) | Where-Object { $_ -and "$($_.properties.principalId)" -eq "$($sp.id)" -and "$($_.properties.scope)".TrimEnd('/') -ieq $sqScope -and (("$($_.properties.roleDefinitionId)" -split '/')[-1]).ToLowerInvariant() -eq $sqSender })
            if ($Remove) {
                foreach ($a in $mine) { if ($PSCmdlet.ShouldProcess($sqScope, 'remove: Storage Queue Data Message Sender (support query)')) { [void](& $Arm 'DELETE' "$($a.id)" $null $apiAuth); Say "removed: Storage Queue Data Message Sender on $sqAcct/$sqQueue" 'Green' } }
            } elseif ($mine.Count) { Say "(already) Storage Queue Data Message Sender on $sqAcct/$sqQueue (signed support reads)" }
            elseif ($PSCmdlet.ShouldProcess($sqScope, 'grant: Storage Queue Data Message Sender (support query)')) {
                $body = @{ properties = @{ roleDefinitionId = "/subscriptions/$sub/providers/Microsoft.Authorization/roleDefinitions/$sqSender"; principalId = "$($sp.id)"; principalType = 'ServicePrincipal' } }
                try { [void](& $Arm 'PUT' "$sqScope/providers/Microsoft.Authorization/roleAssignments/$([guid]::NewGuid().ToString())" $body $apiAuth) }
                catch { if ("$($_.Exception.Message)" -notmatch '(?i)RoleAssignmentExists|already exists') { throw } }
                $back = & $Arm 'GET' "$sqScope/providers/Microsoft.Authorization/roleAssignments?`$filter=$f" $null $apiAuth
                $ok = @(@($back.value) | Where-Object { $_ -and "$($_.properties.principalId)" -eq "$($sp.id)" -and (("$($_.properties.roleDefinitionId)" -split '/')[-1]).ToLowerInvariant() -eq $sqSender }).Count -gt 0
                if ($ok) { Say "granted (read back): Storage Queue Data Message Sender on $sqAcct/$sqQueue only (signed support reads)" 'Green' } else { $problems.Add("support query: not read back: Storage Queue Data Message Sender on $sqScope") }
            }
        }
    } catch { $problems.Add("support query: $($_.Exception.Message) (assigning an Azure role needs Owner, User Access Administrator or Role Based Access Control Administrator on the PIM resource group)") }
}

Write-GsaAudit $(if ($problems.Count) { 'failed' } else { 'ok' }) @($problems.ToArray())
if ($problems.Count) {
    Write-Host 'NOT everything was done:' -ForegroundColor Yellow
    foreach ($p in $problems) { Write-Host "  - $p" -ForegroundColor Yellow }
    $script:grantRc = 1
} elseif ($WhatIfPreference) {
    Write-Host 'preview only -- nothing was changed' -ForegroundColor Green
} else {
    Write-Host 'done' -ForegroundColor Green
}
} catch { Write-GsaAudit 'refused' @((("$($_.Exception.Message)" -split "`n")[0]).Trim()); throw } finally { Stop-PimScriptRun -Script 'Grant-PimSupportAccess' }
$global:LASTEXITCODE = $script:grantRc
exit $script:grantRc
