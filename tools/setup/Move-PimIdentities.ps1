<#
.SYNOPSIS
  Moves each PIM Manager app and job of one install from its current identity (system-assigned, or a shared user-assigned identity) to its own user-assigned identity id-pim-<role>, with the same rights, proven. The old identity keeps its rights unless you ask for -RemoveOld.

.DESCRIPTION
  NAM-03 (framework 12.11c item 3 + CR8). Without -Apply the script only PLANS (read-only): per role the apps / jobs, the
  identity each signs in with today, the target id-pim-<role> and whether it exists, every right to copy (Graph application
  roles, PIM group memberships, directory roles, Azure role assignments at every scope -- Key Vault RBAC and AcrPull among
  them -- Key Vault access policies, the database user) and the settings that name the identity (registry pull identity,
  Key Vault secret references, PIM_ManagedIdentityClientId, every env value equal to an old client id).

  With -Apply -Role <role>[,<role>] it moves those roles, in this order, each step read back before the next:
    identity -> Graph app roles + PIM groups + directory roles -> Azure role assignments -> Key Vault access policies ->
    database user (the in-network database job) -> attach + switch the settings on each app / job -> PROOF (the web app's
    new revision healthy and signing in as the new identity; the engine: one tick run Succeeded; another job: its next run
    after the switch) -> the install record names the new identity (the docs and database jobs: written by one run of the
    database job and read back) -> only then the old identity's copied rights are removed (a system-assigned identity stays
    enabled with its rights stripped; a shared user-assigned identity is detached from the app, and its rights go only when
    nothing in the group still uses it). While the install record still names the old identity nothing old is removed.
  A failure at any step stops the run and writes a rollback record (everything done, in order, with the exact undo command).
  A right at the tenant root where the Support app has no root User Access Administrator is a CUSTOMER step (the exact
  command is printed); the role does not switch until it reads back. -WhatIf writes nothing.
  The right to send mail from the sender mailbox is NOT moved: the plan prints the mail step (a command for an Exchange
  administrator, run after the move of the engine or the requests role) before anything moves, and the run prints it again.

  Run it in a PowerShell session connected to the install's tenant through the Invardia Support app (its REST context).
  Never touches an identity, app or group that is not PIM's own.

.PARAMETER SubscriptionId
  The subscription of the PIM install.
.PARAMETER ResourceGroup
  The resource group of the PIM install (its container apps, jobs and identities).
.PARAMETER TenantId
  The tenant id (names the tenant root management group). Default: the session's.
.PARAMETER Apply
  Move the roles in -Role. Without it the script only plans.
.PARAMETER Role
  The roles to move with -Apply: web, engine, updater, downlink, publish, requests, mcp, dbinit, asbuilt.
.PARAMETER SupportHasRootAccess
  The Support app holds User Access Administrator at the tenant root of this install. Without it every root right is a
  customer step.
.PARAMETER ExtraScopes
  More scopes to read the old identity's Azure roles at (for example a registry outside the subscription).
.PARAMETER PimGroupNames
  More PIM group names whose membership moves (grp-pim-* always does).
.PARAMETER StartJobRoles
  The roles whose job the script starts once for the proof. Default: engine (one tick).
.PARAMETER RemoveOld
  After the proof, also remove the old identity's copied rights. Without it the old rights stay, and the script says so.
.PARAMETER NoCleanup
  The default since 3.1.118, kept so that older commands still run: stop after the proof; the old rights stay.
.PARAMETER NeedOnly
  Copy only the rights the role needs. Every right left behind is listed as "not copied". The SQL admin group is never copied
  to a role other than the database job.
.PARAMETER CopyAll
  The default, kept so that older commands still run: copy every right the old identity holds. Never: User Access Administrator or Owner for a
  role other than the engine, and nothing wider than the resource group of the installation.
.PARAMETER LogDir
  Where the plan and the per-role records are written as JSON.
.PARAMETER Http
  How the web role's proof reads the hosted front (/ and /api without a session). Default: a plain HTTPS GET from where the
  script runs. A front that cannot be reached from there leaves the web proof pending (run the hosted smoke), never passed.

.EXAMPLE
  .\Move-PimIdentities.ps1 -SubscriptionId <sub> -ResourceGroup <rg>
.EXAMPLE
  .\Move-PimIdentities.ps1 -SubscriptionId <sub> -ResourceGroup <rg> -SupportHasRootAccess -Apply -Role web -LogDir C:\temp\move

.NOTES
  Requirements:
    PowerShell: 5.1 or 7.
    Role: the Invardia Support app (AppRoleAssignment.ReadWrite.All, RoleManagement.ReadWrite.Directory, GroupMember.ReadWrite.All; Contributor + User Access Administrator at the PIM subscription).
    Hosts: management.azure.com, graph.microsoft.com, login.microsoftonline.com

    PERMISSIONS AND CHANGES (from Move-PimIdentities.ps1 manifest, PIM Manager, kept in step with the manifest by Test-PimScriptDocs C9p; full page: https://invardia.com/docs/pim/scripts/Move-PimIdentities/)
    The person running it needs:
      - The Invardia Support app's session in this window (PIM's REST context) with AppRoleAssignment.ReadWrite.All, RoleManagement.ReadWrite.Directory and GroupMember.ReadWrite.All [other, the tenant of the install] -- Reads the old identity's application permission grants, PIM group memberships and directory role assignments, and gives the same to the new identity; removes them from the old one only with -RemoveOld, after the proof.
      - Contributor + User Access Administrator [azureRbac, the PIM subscription] -- Creates the user-assigned identity, attaches it to the container apps and jobs, writes Azure role assignments (Key Vault, AcrPull, the resource group) and Key Vault access policies, starts the database job and the proof run.
      - User Access Administrator (only with -SupportHasRootAccess) [azureRbac, the tenant root] -- Copies a right the old identity holds at the tenant root (the engine's Reader). Without it that right is a customer step with the exact command.
    What it creates, changes or grants:
      - create the user-assigned managed identity id-pim-<role>, tagged pim-component=<role> (Azure (the install's resource group)) @ the PIM resource group -- One identity per role, named by the standard. Undo: Invoke-PimArm -Method DELETE on the identity (the command is in the run record).
      - grant every application permission (appRoleAssignments) the old identity holds, given to id-pim-<role> (Microsoft Entra ID): the same application permissions as the old identity (application permission) @ the tenant -- The same rights on the new identity before anything switches. Undo: DELETE the assignment on the new identity (the command is in the run record).
      - grant membership of PIM's own groups (grp-pim-*, members/$ref) the old identity is in (Microsoft Entra ID): member of the same PIM groups @ PIM's groups only -- The SQL admin group and the other PIM groups the role needs. Undo: Remove the member (the command is in the run record).
      - grant the directory role assignments of the old identity, given to the new one (for the engine: Fabric Administrator for its Power BI reads, and Privileged Authentication Administrator to disable and re-enable admins in role-assignable groups) (Microsoft Entra ID): the same directory role @ the same directory scope -- No regression in the move. Undo: DELETE the directory role assignment (the command is in the run record).
      - grant owner of PIM's own product app registrations (owners/$ref) -- the UPDATER role only, the identity that owns them (Microsoft Entra ID): owner of the same PIM registrations @ PIM's product registrations only -- The updater proves and keeps its app-registration ownership as its new identity. Undo: Remove the owner (the command is in the run record).
      - grant the sign-in front's federated credential (federatedIdentityCredentials) on the PIM Manager registration, for the new web identity -- the WEB role only (Microsoft Entra ID): a federated credential trusting the new identity @ the PIM Manager registration -- The sign-in front signs in as the web identity, with no secret. Undo: DELETE the credential (the command is in the run record).
      - grant every Azure role assignment held directly by the old identity (Key Vault RBAC -- Key Vault Secrets User only at a vault or a secret in it, and the updater's Key Vault Secrets Officer only at a vault --, AcrPull, Storage Blob Data Contributor for the as-built report, the resource group, the tenant root with -SupportHasRootAccess) (Azure): the same Azure role @ the same scope -- The same rights on the new identity before anything switches. Undo: DELETE the role assignment (the command is in the run record).
      - grant the old identity's access policy permissions, given to the new identity (Azure Key Vault): the same key / secret / certificate permissions @ the vaults of the PIM resource group -- Vaults on access policies (not RBAC). Undo: accessPolicies/remove for the new identity (the command is in the run record).
      - grant the contained database user id-pim-<role>, made by one run of the in-network database job (The PIM database): the role's database roles from the access catalog (for example pim_engine; the updater also db_ddladmin and db_owner of the PIM database only) @ the PIM database -- The new identity signs in to the database with its own user. Undo: The user stays harmless until the switch; remove it with the database job if wanted.
      - update each app / job of the role: the new identity attached, the registry pull identity, Key Vault secret references and PIM_ManagedIdentityClientId (and every setting equal to the old client id) switched to it (Azure Container Apps) @ the PIM apps and jobs of the role -- The app / job signs in as its own identity. Undo: Set-PimIdentityMoveSwitch with the old identity (the command is in the run record).
      - update one run of the engine job (and of each job in -StartJobRoles) for the proof (Azure Container Apps) @ the job -- Proves the role works as the new identity before any old right is removed. Undo: Nothing to undo: a normal run.
      - update the install record (the identity name of the moved role: the docs job and the database job), written by one run of PIM's own database job (inside your network) and read back by it (The PIM database) @ the PIM database -- The updater keeps each job on the identity the install record names; without the new name it would put the old identity back. Nothing old is removed while the record still names the old identity. Undo: Run the database job once with the old identity name (the command is in the run record).
      - remove ONLY with -RemoveOld, and only after the proof: the old identity's copied rights (application permissions, PIM group memberships, directory roles, Azure role assignments, access policies); a shared user-assigned identity is detached from the app and keeps its rights while anything else uses it; a system-assigned identity stays enabled (Microsoft Entra ID and Azure) @ the old identity -- One identity per role; no right left on the identity that no longer runs the role. Undo: Each removal has its exact re-grant command in the run record.
    -WhatIf: Without -Apply the script is read-only either way. With -Apply -WhatIf it reads everything, prints the plan and, per role, one line for each step it would take (create, grant, switch, prove, remove) -- nothing is written.
    Undo: Every run writes a record to -LogDir with each change in order and its exact undo command; a failed run prints them newest first. Nothing old is removed before the proof.

.LINK
    https://invardia.com/docs/pim/scripts/Move-PimIdentities/
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$SubscriptionId,
    [Parameter(Mandatory)][string]$ResourceGroup,
    [string]$TenantId = '',
    [switch]$Apply,
    [ValidateSet('web', 'engine', 'updater', 'downlink', 'publish', 'requests', 'mcp', 'dbinit', 'asbuilt')][string[]]$Role = @(),
    [switch]$SupportHasRootAccess,
    [string[]]$ExtraScopes = @(),
    [string[]]$PimGroupNames = @(),
    [string[]]$StartJobRoles = @('engine'),
    [switch]$NoCleanup,
    [switch]$RemoveOld,
    [string]$LogDir = '',
    # copy only what the role needs; the rest is listed. A person asks for it (NO-RIGHT-TAKEN-1, 3.1.118)
    [switch]$NeedOnly,
    # the default: copy everything the old identity holds
    [switch]$CopyAll,
    # TEST seams (tests\Test-PimIdentityMove.ps1): replace ARM / Graph / the database job / the proof / the wait
    [scriptblock]$Arm,
    [scriptblock]$Graph,
    [scriptblock]$DbInit, [scriptblock]$Http,
    [scriptblock]$Prove,
    [scriptblock]$Sleep,
    # MOVE-IDENTITIES-INSTALLNAMES-1 test seam: the install-record write (default: the database job)
    [scriptblock]$InstallNames
)

#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
$here    = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$solRoot = Split-Path -Parent (Split-Path -Parent $here)   # tools\setup -> tools -> <solution root>
. (Join-Path $solRoot 'engine\_shared\PIM-Rest.ps1')
. (Join-Path $solRoot 'engine\_shared\PIM-IdentitySplit.ps1')
. (Join-Path $solRoot 'engine\_shared\PIM-IdentityMove.ps1')
. (Join-Path $PSScriptRoot '_PimScriptDoc.ps1')
$null = Start-PimScriptRun -Script 'Move-PimIdentities'
try {
    function Say($m, $c = 'Gray') { Write-Host $m -ForegroundColor $c }
    $dry = [bool]$WhatIfPreference
    if (-not $Arm)   { $Arm   = { param($m, $p, $b) if ($null -ne $b) { Invoke-PimArm -Method $m -Path $p -Body $b } else { Invoke-PimArm -Method $m -Path $p } } }
    if (-not $Graph) { $Graph = { param($m, $p, $b) if ($null -ne $b) { Invoke-PimGraph -Method $m -Path $p -Body $b } else { Invoke-PimGraph -Method $m -Path $p } } }
    if (-not $Sleep) { $Sleep = { param($s) Start-Sleep -Seconds $s } }
    $tid = if ("$TenantId".Trim()) { "$TenantId".Trim() } else { "$($global:PIM_TenantId)".Trim() }
    if (-not "$LogDir".Trim()) { $LogDir = Join-Path ([IO.Path]::GetTempPath()) 'pim-identity-move' }
    if (-not (Test-Path -LiteralPath $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
    $stamp = [datetime]::UtcNow.ToString('yyyyMMdd-HHmmss')
    # the SQL access catalog (the database roles of each role's user), when it loads
    try { . (Join-Path $solRoot 'engine\_shared\PIM-SqlAccess.ps1') } catch { Say "  (the SQL access catalog did not load: $($_.Exception.Message) -- the built-in role list is used)" 'DarkGray' }

    Say "=== Identity move: $ResourceGroup ($(if ($Apply) { if ($dry) { 'APPLY, What if' } else { 'APPLY ' + ($Role -join ', ') } } else { 'PLAN, read-only' })) ===" 'Cyan'
    Say "  subscription $SubscriptionId  tenant $(if ($tid) { $tid } else { '(not known: root scopes read as / only)' })  root access for the Support app: $(if ($SupportHasRootAccess) { 'yes' } else { 'NO -- root rights are customer steps' })" 'DarkGray'
    if ($Apply -and -not @($Role).Count) { throw '-Apply needs -Role (one role at a time is the agreed way: web, engine, updater, ...)' }

    if ($RemoveOld -and $NoCleanup) { throw '-RemoveOld and -NoCleanup are opposites -- give one of them' }
    if ($CopyAll -and $NeedOnly) { throw '-CopyAll and -NeedOnly are opposites -- give one of them' }
    # NO-RIGHT-TAKEN-1 (3.1.118): everything is copied and nothing old is removed, unless the person asks for it
    if (-not $NeedOnly) { $CopyAll = [switch]$true }
    if (-not $RemoveOld) { $NoCleanup = [switch]$true }
    # SEC-108: what each role needs of Microsoft Graph, from the product's own grant sets
    $mvNeeds = $null
    # the lists are read always: with everything copied they still say which Graph rights the web app may have
    try { . (Join-Path $solRoot 'engine\_shared\PIM-UpdaterGraphRoles.ps1'); . (Join-Path $solRoot 'engine\_shared\PIM-RightsList.ps1') } catch { Say "  (the rights list did not load: $($_.Exception.Message))" 'DarkGray' }
    $mvNeeds = Get-PimIdentityMoveGraphNeeds
    if ($null -eq $mvNeeds) { Say "  the rights list could not be read: the web app gets no Graph right$(if (-not $CopyAll) { '; the other roles keep all of theirs' })" 'Yellow' }
    $plan = Get-PimIdentityMovePlan -Arm $Arm -Graph $Graph -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -TenantId $tid `
                -SupportHasRootAccess:$SupportHasRootAccess -ExtraScopes $ExtraScopes -PimGroupNames $PimGroupNames -NeedOnly:$NeedOnly -CopyAll:$CopyAll -GraphNeeds $mvNeeds
    $mvEngJob = "$(@(@($plan.roles | Where-Object { $_.role -eq 'engine' })[0].resources | Where-Object { $_ })[0].resource)"
    $mailStep = { param($mvMr) Get-PimIdentityMoveMailStep -Role $mvMr -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -TenantId $tid -EngineJob $mvEngJob }
    foreach ($mvRp in @($plan.roles)) {
        Say ''
        Say ("[{0}] {1} -> {2}{3}" -f $mvRp.state, $mvRp.role, $mvRp.target, $(if ($mvRp.targetExists) { ' (exists)' } else { ' (to create)' })) $(if ($mvRp.state -eq 'ok') { 'Green' } else { 'White' })
        foreach ($mvRes in @($mvRp.resources)) {
            Say ("    {0} ({1}) signs in as: {2}" -f $mvRes.resource, $mvRes.kind, $(if ($mvRes.signsInAsTarget) { $mvRes.target } elseif ($mvRes.currentClientId) { "client id $($mvRes.currentClientId)" } else { 'the system-assigned identity' })) 'Gray'
            foreach ($mvSrc in @($mvRes.sources)) { Say "      old identity: $($mvSrc.name) ($($mvSrc.kind))" 'DarkGray' }
            foreach ($mvIgn in @($mvRes.ignored)) { Say "      not PIM's, never touched: $mvIgn" 'DarkGray' }
            foreach ($mvSet in @($mvRes.settings)) { Say "      setting to switch: $($mvSet.where) $($mvSet.name)" 'DarkGray' }
        }
        $mvTc = $mvRp.toCopy
        Say ("    to copy: {0} app role(s), {1} PIM group(s), {2} directory role(s), {3} Azure role(s), {4} Key Vault access polic(ies){5}" -f @($mvTc.graph).Count, @($mvTc.groups).Count, @($mvTc.dirRoles).Count, @($mvTc.azure).Count, @($mvTc.kv).Count, $(if ($mvRp.sql.needed) { ", database user $($mvRp.sql.user) ($(@($mvRp.sql.roles) -join ', ')) via $(if ($mvRp.sql.job) { $mvRp.sql.job } else { 'the database job -- NOT ON THIS INSTALL' })" } else { '' })) 'Gray'
        foreach ($mvAz in @($mvTc.azure)) { Say "      Azure: $(@("$($mvAz.roleDefinitionId)" -split '/')[-1]) at $($mvAz.scope)" 'DarkGray' }
        foreach ($mvGr in @($mvTc.graph)) { Say "      app role: $($mvGr.appRoleId) of $(if ($mvGr.resourceDisplayName) { $mvGr.resourceDisplayName } else { $mvGr.resourceId })" 'DarkGray' }
        foreach ($mvNc in @($mvRp.notCopied)) { Say "      not copied (the role does not need it): $mvNc" 'DarkGray' }
        foreach ($mvCs in @($mvRp.customerSteps)) { Say "    CUSTOMER STEP ($($mvCs.when)): $($mvCs.what)" 'Yellow'; Say "      $($mvCs.command)" 'Yellow' }
        # IDENTITY-MOVE-1 line 3: the mailbox right is not carried by this move -- said here, before anything moves
        $mvMail = if ($mvRp.state -eq 'move') { & $mailStep $mvRp.role } else { $null }
        if ($mvMail) { Say "    MAIL STEP (after the move): $($mvMail.what)" 'Yellow'; Say "      $($mvMail.command)" 'Yellow' }
    }
    $planOut = Join-Path $LogDir "identity-move-plan-$stamp.json"
    $planJson = [pscustomobject]@{ subscriptionId = $plan.subscriptionId; resourceGroup = $plan.resourceGroup; tenantId = $plan.tenantId; supportHasRootAccess = $plan.supportHasRootAccess
        roles = @($plan.roles | ForEach-Object { [pscustomobject]@{ role = $_.role; target = $_.target; targetExists = $_.targetExists; state = $_.state
            resources = @($_.resources | ForEach-Object { [pscustomobject]@{ resource = $_.resource; kind = $_.kind; signsInAsTarget = $_.signsInAsTarget; sources = @($_.sources | ForEach-Object { $_.name }); ignored = @($_.ignored); settings = @($_.settings) } })
            toCopy = $_.toCopy; customerSteps = $_.customerSteps; notCopied = $_.notCopied; sql = $_.sql } }) }
    Set-Content -LiteralPath $planOut -Value ($planJson | ConvertTo-Json -Depth 12) -Encoding UTF8
    Say "`n  plan written: $planOut" 'DarkGray'

    if (-not $Apply) { Say "`nPLAN ONLY -- nothing was changed. Move a role with -Apply -Role <role>." 'Cyan'; exit 0 }

    $records = New-Object System.Collections.Generic.List[object]
    $bad = $false
    foreach ($ro in @($Role)) {
        Say "`n--- $ro ---" 'Cyan'
        if ($dry) { Say "What if: Performing the operation `"move to id-pim-$ro`" on target `"$ResourceGroup`" -- every step below is what WOULD happen; nothing is written." 'Yellow' }
        # item 21 (c): the WEB proof checks the hosted front itself (/ -> the sign-in, /api -> 401) -- the library takes it as a seam
        # one GET, redirects NOT followed (Invoke-WebRequest -MaximumRedirection 0 threw "Operation is not valid due to the
        # current state of the object" on the front's 302, internal 2026-11-08): .NET HttpClient, status + Location back
        $mvHttp = if ($Http) { $Http } else { { param($url) $hh = [System.Net.Http.HttpClientHandler]::new(); $hh.AllowAutoRedirect = $false; $hc = [System.Net.Http.HttpClient]::new($hh); $hc.Timeout = [TimeSpan]::FromSeconds(120)
                try { $rsp = $hc.GetAsync($url).GetAwaiter().GetResult(); @{ status = [int]$rsp.StatusCode; location = "$($rsp.Headers.Location)"; error = '' } } catch { @{ status = 0; location = ''; error = "$($_.Exception.Message)" } } finally { $hc.Dispose() } } }
        $mvRec = Invoke-PimIdentityMoveRole -Plan $plan -Role $ro -Arm $Arm -Graph $Graph -DbInit $DbInit -Prove $Prove -Sleep $Sleep -StartJobRoles $StartJobRoles -DryRun:$dry -NoCleanup:$NoCleanup -Http $mvHttp -InstallNames $InstallNames
        $records.Add($mvRec)
        foreach ($mvStep in @($mvRec.steps.ToArray())) {
            $mvLine = '  [' + [string]$mvStep.step + '] ' + [string]$mvStep.what
            if ([string]$mvStep.readBack) { $mvLine += '  (' + [string]$mvStep.readBack + ')' }
            Say $mvLine 'Gray'
        }
        foreach ($mvKept in $mvRec.kept.ToArray()) { Say "  kept: $mvKept" 'DarkGray' }
        foreach ($mvCs2 in $mvRec.customerSteps.ToArray()) { Say "  CUSTOMER STEP ($($mvCs2.when)): $($mvCs2.what)" 'Yellow'; Say "    $($mvCs2.command)" 'Yellow' }
        $col = switch ($mvRec.state) { 'done' { 'Green' } 'nothing-to-do' { 'Green' } 'dry-run' { 'Yellow' } 'proven' { 'Green' } 'failed' { 'Red' } default { 'Yellow' } }
        Say "  RESULT $ro : $($mvRec.state)$(if ($mvRec.error) { ' -- ' + $mvRec.error })" $col
        $mvMail2 = if ($mvRec.state -in @('done', 'proven', 'proof-pending') -and @($plan.roles | Where-Object { $_.role -eq $ro -and $_.state -eq 'move' }).Count) { & $mailStep $ro } else { $null }
        if ($mvMail2) { Say "  MAIL STEP (now): $($mvMail2.what)" 'Yellow'; Say "    $($mvMail2.command)" 'Yellow' }
        if ($mvRec.state -eq 'failed') {
            $bad = $true
            Say "  STOPPED at step '$($mvRec.failedStep)'. Nothing old was removed. To undo what this run did (newest first):" 'Red'
            foreach ($mvUndo in @($mvRec.rollback)) { Say "    $($mvUndo.undo)" 'Red' }
        }
        $recOut = Join-Path $LogDir "identity-move-$ro-$stamp.json"
        Set-Content -LiteralPath $recOut -Value ([pscustomobject]$mvRec | ConvertTo-Json -Depth 10) -Encoding UTF8
        Say "  record written: $recOut" 'DarkGray'
        if ($bad) { break }
    }
    Say "`n  role | old -> new | state | copied (read back) | proof | old rights removed" 'Cyan'
    foreach ($mvRow in @(Format-PimIdentityMoveTable -Records $records.ToArray() -Plan $plan)) {
        Say ("  {0} | {1} -> {2} | {3} | {4} | {5} | {6}" -f $mvRow.role, $mvRow.old, $mvRow.new, $mvRow.state, $mvRow.copied, $mvRow.proof, $mvRow.removed) 'Gray'
    }
    if ($dry) { Say "`nWhat if: nothing was changed." 'Yellow' }
    if ($bad) { exit 1 }
    exit 0
} finally {
    Stop-PimScriptRun -Script 'Move-PimIdentities'
}
