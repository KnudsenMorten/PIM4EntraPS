<#
.SYNOPSIS
  Idempotently grant the PIM engine SPN its required Microsoft Graph application permissions,
  using a CERTIFICATE-authenticated admin SPN over pure Graph REST (no Graph SDK module, no
  device-code flow). Companion to Install-PimEngineAppRegistration.ps1.

.DESCRIPTION
  The engine needs a fixed set of Graph app roles. When new releases add a
  permission, or a tenant's engine SPN was created elsewhere, the SPN can fall behind. This
  script reads the engine SPN's current Graph app-role assignments and grants only the missing
  ones. It authenticates as an ADMIN SPN (one that can write appRoleAssignments -- e.g. a
  Privileged Role Administrator / the AutomateIT management SPN) by certificate; it never uses
  a client secret, device code, or interactive human sign-in.

  Two permissions are easy to miss and break real features:
    * RoleManagementPolicy.ReadWrite.AzureADGroup (+ ...Directory) -- without it the engine
      cannot read/write a PIM-for-Groups member policy, so the approval-required policy apply
      fails with a swallowed 403 surfacing as "no member policy".
    * AccessReview.Read.All -- without it the AccessReviews provider 403s (handled gracefully,
      but the provider stays a no-op).

.EXAMPLE
  # using the management SPN cert on this host:
  .\Grant-PimGraphAppRoles.ps1 -TenantId <tenant> -AdminClientId <mgmt-spn-appid> `
      -AdminCertThumbprint <thumb> -EngineAppId <engine-spn-appid>
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$TenantId,
    [Parameter(Mandatory)][string]$AdminClientId,
    [Parameter(Mandatory)][string]$AdminCertThumbprint,
    [Parameter(Mandatory)][string]$EngineAppId,
    # PERMISSIONS-FEATURE-GRANTS-1 (framework PERMISSIONS-DECLARED-1 + RIGHTS-1): the feature catalog keys that are ON. With no
    # -Permissions, a FEATURE right of the engine set (engine\_shared\PIM-GraphFeatureRights.ps1, e.g. connectors.workload) is
    # granted only when its key is here; else [SKIP] "feature <key> off". A held one with its feature off is reported
    # ("granted, feature off - not needed") and NEVER removed -- this script only adds.
    [string[]]$EnabledFeatures = @(),
    # 🔒 'Mail.Send' IS DELIBERATELY ABSENT (operator, 2026-08-12). Granting it here re-broke the
    # mail scoping every time this script ran. Measured in a test tenant, both directions, with a real
    # out-of-scope decoy mailbox:
    #     WITH tenant-wide Mail.Send     in-scope send ACCEPTED, out-of-scope send ACCEPTED  <- unscoped
    #     WITHOUT it (Exchange RBAC only) in-scope send ACCEPTED, out-of-scope send DENIED    <- scoped
    # Exchange RBAC for Applications does not RESTRICT a tenant-wide Graph consent -- it GRANTS
    # scoped access in its own right, and a tenant-wide consent alongside it keeps winning. So the
    # engine's send right comes from the scoped RBAC assignment that Initialize-PimMailSender.ps1
    # creates (New-ServicePrincipal + New-ManagementScope + New-ManagementRoleAssignment -App), and
    # adding Mail.Send back here would silently widen it to send-as-ANY-mailbox tenant-wide (IMP-06e).
    # 🔴 BUG-181 -- NO LIST HERE ANY MORE. This was a literal copy of the engine's role set whose own comment said "THIS
    # LIST AND THE MI MAP MUST NOT DRIFT" -- and it had drifted: no RoleManagement.ReadWrite.Directory (70.16: creating a
    # role-assignable ROLE-* group needs it), no UserAuthenticationMethod.ReadWrite.All (TAPs), no Domain.Read.All (the
    # downlink's default domain), no AppRoleAssignment / Application.Read / Defender / DeviceManagementRBAC / .Remove.*.
    # Omitted = EXACTLY the engine map in tools/setup/_PimSetupShared.ps1 (Get-PimEngineSpnGraphRoles), the one source the
    # managed identity is granted from too. Pass -Permissions only for a deliberate, named extra grant; the run then says
    # which engine roles that explicit list leaves out.
    [string[]]$Permissions
)
$ErrorActionPreference = 'Stop'
$here   = Split-Path -Parent $MyInvocation.MyCommand.Path
$shared = Resolve-Path "$here\..\..\engine\_shared"
. "$shared\PIM-Rest.ps1"
. (Join-Path $here '_PimSetupShared.ps1')   # Get-PimEngineSpnGraphRoles / Get-PimGraphAppRoleMap (BUG-181)
$engineRoles = @(Get-PimEngineSpnGraphRoles)
$engineMap   = Get-PimGraphAppRoleMap -RoleSet Engine
if ($PSBoundParameters.ContainsKey('Permissions') -and @($Permissions).Count) {
    $notAsked = @($engineRoles | Where-Object { @($Permissions) -notcontains $_ })
    if ($notAsked.Count) { Write-Host "  NOTE: the explicit -Permissions list leaves out $($notAsked.Count) role(s) the ENGINE needs: $($notAsked -join ', ')" -ForegroundColor Yellow }
    if (@($Permissions) -contains 'Mail.Send') { throw 'Mail.Send is REFUSED: a tenant-wide Mail.Send defeats the scoped Exchange RBAC send right.' }
} else {
    $Permissions = $engineRoles
}
$global:PIM_UseGraphSdk    = $false
$global:PIM_TenantId       = $TenantId
$global:PIM_ClientId       = $AdminClientId
$global:PIM_CertThumbprint = $AdminCertThumbprint

$graphAppId = '00000003-0000-0000-c000-000000000000'
$graphSp = @(Invoke-PimGraph -All -Path "/servicePrincipals?`$filter=appId eq '$graphAppId'&`$select=id,appRoles")
if (-not $graphSp.Count) { throw 'Microsoft Graph SPN not found in this tenant.' }
$graphSpId = $graphSp[0].id
$roleByValue = @{}; foreach ($r in $graphSp[0].appRoles) { if ($r.allowedMemberTypes -contains 'Application') { $roleByValue[$r.value] = $r.id } }

$eng = @(Invoke-PimGraph -All -Path "/servicePrincipals?`$filter=appId eq '$EngineAppId'&`$select=id,displayName")
if (-not $eng.Count) { throw "Engine SPN '$EngineAppId' not found in tenant '$TenantId'." }
$spid = $eng[0].id
Write-Host "Engine SPN: $($eng[0].displayName) ($spid) in tenant $TenantId" -ForegroundColor Cyan

$existing = @(Invoke-PimGraph -All -Path "/servicePrincipals/$spid/appRoleAssignments?`$top=200")
$haveIds  = @($existing | Where-Object { $_.resourceId -eq $graphSpId } | ForEach-Object { $_.appRoleId })

# PERMISSIONS-FEATURE-GRANTS-1: the report words are the declared list's -- [OK] held, [GRANTED] added and read back, [FAIL] not
# added, [SKIP] feature off. Only when the ENGINE set is granted (no -Permissions): an explicit -Permissions list is a named grant.
$skipped = 0
if (-not $PSBoundParameters.ContainsKey('Permissions') -or -not @($PSBoundParameters['Permissions']).Count) {
    $plan = @(Get-PimGraphRoleGrantPlan -Roles $engineMap -EnabledFeatures @($EnabledFeatures) -HeldIds @($haveIds))
    foreach ($s in @($plan | Where-Object { $_.action -in @('skip', 'extra') })) { Write-Host "  $($s.line)" -ForegroundColor Yellow; $skipped++ }
    $Permissions = @($plan | Where-Object { $_.action -in @('present', 'grant') } | ForEach-Object { $_.role })
}
$granted = 0; $already = 0; $failed = 0; $invalid = 0
$postedOk = @()
# Self-review 3.1.103 point 15: an OPTIONAL right (Get-PimGraphOptionalReadRights) that Graph's service principal does not offer --
# its name or its id not found -- is skipped with ONE plain line and never fails this run; required rights fail as before.
$optional = @(Get-PimGraphOptionalRoleNames)
foreach ($p in $Permissions) {
    $rid = $roleByValue[$p]
    if ($optional -contains $p -and (-not $rid -or ($engineMap.ContainsKey($p) -and "$($engineMap[$p])" -ne "$rid"))) { Write-Host "  $(Get-PimGraphOptionalSkipLine -Name $p)" -ForegroundColor Yellow; $skipped++; continue }
    if (-not $rid)              { Write-Host "  [FAIL]    $p -- not a Graph application role" -ForegroundColor Yellow; $invalid++; continue }
    # SEC-18's lesson: the map id must BE the live id, or the map grants something else somewhere else. Refuse a mismatch.
    if ($engineMap.ContainsKey($p) -and "$($engineMap[$p])" -ne "$rid") { Write-Host "  [FAIL]    $p -- the engine map id $($engineMap[$p]) is not the live id $rid (fix _PimSetupShared.ps1); NOT granted" -ForegroundColor Red; $invalid++; continue }
    if ($haveIds -contains $rid){ Write-Host "  [OK]      $p" -ForegroundColor DarkGray; $already++; continue }
    try {
        Invoke-PimGraph -Method POST -Path "/servicePrincipals/$spid/appRoleAssignments" -Body @{ principalId=$spid; resourceId=$graphSpId; appRoleId=$rid } | Out-Null
        $postedOk += [pscustomobject]@{ role = $p; id = $rid }
    } catch {
        # Invardia ruling 2026-12-20: the [SKIP] line names the right AND Graph's own reason (error.code + error.message of the body
        # Invoke-PimGraph kept for this POST), else the status text -- one line, no token
        $gErr = $_; $gBody = ''; try { if ($global:PimLastRestError -and "$($global:PimLastRestError.method)" -eq 'POST' -and "$($global:PimLastRestError.url)" -like '*appRoleAssignments*') { $gBody = "$($global:PimLastRestError.body)" } } catch { }
        if ($optional -contains $p) { Write-Host "  $(Get-PimGraphOptionalSkipLine -Name $p -Why "Graph refused it ($(Get-PimGraphRefusalText -ErrorRecord $gErr -Body $gBody))")" -ForegroundColor Yellow; $skipped++ }
        else { Write-Host "  [FAIL]    $p -- $($gErr.Exception.Message)" -ForegroundColor Red; $failed++ }
    }
}
if ($postedOk.Count) {
    # read back: [GRANTED] only for a role the engine SPN's assignments now show
    $backIds = @()
    foreach ($w in @(0, 5, 10)) {
        if ($w) { Start-Sleep -Seconds $w }
        try { $backIds = @(Invoke-PimGraph -All -Path "/servicePrincipals/$spid/appRoleAssignments?`$top=200" | Where-Object { $_.resourceId -eq $graphSpId } | ForEach-Object { "$($_.appRoleId)" }) } catch { $backIds = @() }
        if (-not @($postedOk | Where-Object { $backIds -notcontains $_.id }).Count) { break }
    }
    foreach ($po in $postedOk) {
        if ($backIds -contains $po.id) { Write-Host "  [GRANTED] $($po.role) (read back)" -ForegroundColor Green; $granted++ }
        else { Write-Host "  [FAIL]    $($po.role) -- POSTed but not found on read-back" -ForegroundColor Red; $failed++ }
    }
}
Write-Host ("Done. granted=$granted already=$already failed=$failed invalid=$invalid skipped=$skipped") -ForegroundColor $(if ($failed) {'Yellow'} else {'Green'})
if ($granted) { Write-Host "Restart any long-running engine process (it caches perms at token-mint time); allow a minute for propagation." -ForegroundColor Yellow }
# A role that could not even be resolved is not granted either -- the engine is short of it, so this run did not succeed.
if ($failed -or $invalid)  { exit 1 }
