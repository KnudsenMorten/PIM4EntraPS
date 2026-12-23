<#
.SYNOPSIS
    REQ 92 NET-2 -- rebuild a PIM environment that was built EXTERNAL so it is INTERNAL-ONLY (reachable only from its
    VNet and the networks peered to it). PLANS by default; changes nothing without -Apply.

.DESCRIPTION
    Converts a public (external) PIM Manager environment to private (internal-only): it captures the live PIM Manager and jobs, deletes and recreates the Container Apps environment internal-only on the same subnet and workspace, restores the apps from the capture and compares them, repairs what is keyed to the new identities, attaches sign-in and publishes the private DNS zone for the new address. Data is kept. It plans unless -Apply is given.

    The Container Apps environment's internal-only flag is IMMUTABLE, so the only way to change it is to delete and
    recreate the environment. This is the SAME tool as Rebuild-PimEnvExternal.ps1 run in the other direction: a fresh
    capture of the live environment, delete the jobs / Manager / environment, recreate it --internal-only true on the
    SAME subnet and workspace, restore the Manager (ingress internal first) and every job from the capture and DIFF
    them, repair the identity-keyed state (SQL contained users, Azure roles, and with -HostingAccessTenantId the Graph
    app roles), attach Easy Auth, then publish the private DNS zone for the new default domain (apex + wildcard A ->
    the environment's static IP) linked to the spoke VNet and every -HubVnetId.

    Nothing that holds data is touched (SQL, registry, Key Vault, storage, VNet, identities, workspace) -- the
    keep-list is recorded before and re-verified after, exactly as on the external path.

    What it does NOT change on its own, and says so in the plan (REQ 92 NET-3):
      * the registry's public network access -- only with -LockRegistry, and refused without a private endpoint
        (the environment pulls images and the in-cloud updater builds over it);
      * a SQL private endpoint -- New-PimHostingPrerequisites.ps1 -SqlPrivateEndpoint adds it.

.EXAMPLE
    # 1. plan (writes a capture, changes nothing)
    ./Rebuild-PimEnvInternal.ps1 -Tag ab123 -SubscriptionId <sub> -ResourceGroup rg-pim-ab123 `
        -HubVnetId /subscriptions/<hubsub>/resourceGroups/<hubrg>/providers/Microsoft.Network/virtualNetworks/<hub>

    # 2. do it
    ./Rebuild-PimEnvInternal.ps1 ... -EasyAuthTenantId <tenant> -HostingAccessTenantId <tenant> `
        -HostingAccessClientId <cert SPN> -HostingAccessCertThumbprint <thumb> -SqlServer <server> -Apply

    -WhatIf: the plan (it wins over -Apply) -- the live environment is read, nothing is deleted or created.

.NOTES
    PERMISSIONS AND CHANGES (from Rebuild-PimEnvInternal.ps1 manifest, PIM Manager, kept in step with the manifest by Test-PimScriptDocs C9p; full page: https://invardia.com/docs/pim/scripts/Rebuild-PimEnvInternal/)
    The person running it needs:
      - Owner, or Contributor + User Access Administrator [azureRbac, the PIM resource group (role re-grants: their original scopes)] -- Deletes and recreates the Container Apps environment, the PIM Manager and the jobs, and grants the new system identities the Azure roles the old ones had. Signed in through the browser or the Invardia Support app session (no Azure CLI, no modules).
      - Application Administrator (or owner of the PIM Manager's sign-in app) [entraRole, the PIM Manager's sign-in app registration] -- Sign-in (Easy Auth) is attached to the new private address; the reply address is added to the app registration.
      - Optional: an identity in the SQL admin group (grp-pim-sql-admins) with a certificate (-SqlAdminClientId + -SqlAdminCertThumbprint) [other, the environment's SQL database] -- Repairs the database users of the recreated apps. Without it the Azure roles are still repaired and the script says the database half is owed.
      - Optional: Privileged Role Administrator (with -HostingAccessTenantId) [entraRole, the tenant] -- Re-grants the new identities' Microsoft Graph application permissions (Initialize-PimHostingAccess.ps1).
    What it creates, changes or grants:
      - create the capture of the live environment, the PIM Manager and every job (secret values DPAPI-protected) in -CaptureDir (Local file (temp folder)) @ this computer, this Windows user -- The rebuild restores from it and resumes from it; files holding secret values are shredded when the rebuild completes. Undo: Delete the capture folder once the rebuild has completed.
      - remove the Container Apps jobs, the PIM Manager app and the public Container Apps environment (only with -Apply) (Azure (the PIM resource group)) @ the resource group given -- The internal/external setting of a Container Apps environment cannot be changed in place. Undo: Re-run with -ResumeFromCapture -CaptureDir <the printed folder>; or rebuild public again with Rebuild-PimEnvExternal.ps1.
      - create the internal-only Container Apps environment on the same subnet and workspace, the PIM Manager (ingress internal first) and every job, from the capture (Azure (the PIM resource group)) @ the resource group given -- The conversion itself; the restore is compared with the capture. Undo: Rebuild-PimEnvExternal.ps1 -Apply (the same tool in the other direction).
      - grant each recreated app's and job's new system identity gets the Azure role assignments its old identity had (Azure (role assignments)): the same Azure roles the old identity held (recorded before the delete) @ the scopes recorded before the delete -- A recreated app gets a new identity. Undo: Remove the role assignments of the new identities.
      - update the database users of the recreated apps, created again from the new identities with their recorded roles (only with a SQL admin credential) (Environment SQL database) @ the environment's SQL database -- Without the repair the PIM Manager cannot sign in to SQL. Undo: None needed; the users match the live identities.
      - update sign-in (Easy Auth) on the new private address and its reply address on the sign-in app registration; then ingress on for the VNet (Entra ID and the PIM Manager) @ the PIM Manager and its sign-in app -- Without sign-in the PIM Manager stays on internal ingress. Undo: Remove the reply address.
      - create the private DNS zone for the new default domain (apex and wildcard to the static IP), linked to the PIM VNet and each -HubVnetId (Azure (private DNS)) @ the PIM resource group or -PrivateDnsResourceGroup -- Clients in the VNet and the peered networks must resolve the new private address. Undo: Delete the zone.
      - update public network access OFF (only with -LockRegistry; refused unless the registry is Premium with a private endpoint) (Azure (container registry)) @ the registry in the resource group -- A private environment pulls images and builds over the private endpoint. Undo: Turn public network access back on for the registry.
    -WhatIf: Reads the live environment and prints the plan: 'direction : EXTERNAL -> INTERNAL-ONLY', the captured PIM Manager and jobs, the keep-list, then 'PLAN ONLY -- nothing was changed' with the would DELETE / CREATE ('--internal-only true') / RESTORE lines, the private DNS zone it would create, notes on the registry and SQL, and 'capture NOT written (-WhatIf)'. -WhatIf wins over -Apply. Nothing is deleted or created.
    Undo: Rebuild-PimEnvExternal.ps1 -Tag <tag> -SubscriptionId <subscription> -ResourceGroup <rg> -EasyAuthTenantId <tenant> -Apply rebuilds the environment public again. A run that stopped part-way resumes with -ResumeFromCapture -CaptureDir <the printed folder>. Data is never touched.

.LINK
    https://invardia.com/docs/pim/scripts/Rebuild-PimEnvInternal/
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$Tag,
    [Parameter(Mandatory)][string]$SubscriptionId,
    [Parameter(Mandatory)][string]$ResourceGroup,
    [string]$EnvName = 'cae-pim',
    [string]$ManagerApp = 'ca-pim-manager',
    [string]$CaptureDir,
    [string]$EasyAuthTenantId,
    [string]$AzureConfigDir,
    [switch]$SkipEasyAuth,
    [switch]$ResumeFromCapture,
    [int]$DeleteTimeoutSeconds = 2700,
    [string]$SqlServer,
    [string]$SqlDatabase = 'PimPlatform',
    [string]$SqlAdminClientId,
    [string]$SqlAdminClientSecret,
    [string]$SqlAdminCertThumbprint,
    [switch]$SkipIdentityRepair,
    [string[]]$EasyAuthAllowedPrincipals = @(),
    [switch]$EasyAuthAllowAllTenantUsers,
    [string[]]$HubVnetId = @(),
    [string]$PrivateDnsResourceGroup,
    [switch]$LockRegistry,
    [string]$HostingAccessTenantId,
    [string]$HostingAccessClientId,
    [string]$HostingAccessCertThumbprint,
    [switch]$Apply
)

#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '_PimScriptDoc.ps1')
$null = Start-PimScriptRun -Script 'Rebuild-PimEnvInternal'
try {
    # -WhatIf travels in $PSBoundParameters: the rebuild then runs as its plan (it wins over -Apply). The banner and the
    # transcript stay this script's (the rebuild prints no second banner in the same process).
    $p = @{} + $PSBoundParameters
    $p['ToExposure'] = 'Internal'
    & (Join-Path $PSScriptRoot 'Rebuild-PimEnvExternal.ps1') @p
} finally { Stop-PimScriptRun -Script 'Rebuild-PimEnvInternal' }
