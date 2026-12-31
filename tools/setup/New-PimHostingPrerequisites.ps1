<#
.SYNOPSIS
  Everything a tenant needs BEFORE Setup-PimContainers.ps1 can run. Unattended, idempotent.

.DESCRIPTION
  Creates, or finds and reuses, what a PIM Manager environment needs in the subscription before the containers are deployed: the resource providers, the resource group, the VNet with its delegated Container Apps subnet, Log Analytics, the container registry (optionally Premium with a private endpoint and a build pool), the image-pull identity, and the SQL server and database with Entra-only sign-in and the SQL admin group. Every step is find-or-create and read back at the end.

  Setup-PimContainers.ps1 assumes the plumbing already exists: registered resource providers,
  a VNet with a delegated Container Apps subnet (/27+ for workload profiles), a Log Analytics workspace, a container
  registry, and a SQL server the Manager's managed identity can actually use. On a FRESH
  subscription none of that is true, so the setup script fails on its first Azure call.

  This script creates that plumbing and nothing else. It is deliberately separate from
  Setup-PimContainers so the two concerns stay apart: this one is "make the subscription
  ready", that one is "deploy PIM".

  🔒 NO MANUAL STEPS. Every action taken by hand while bringing the test estate up -- provider
  registration, the `master` dbmanager grant, the contained DB user -- is scripted here. A
  proof environment must be reachable ONLY by automation, so anything a human had to do by
  hand is a defect in this script, not a runbook step.

.PARAMETER AddressBase
  The /16 the per-environment /21 is carved from. Each environment gets
  <AddressBase>.<Index*8>.0/21 with the ACA subnet as the first /23 inside it -- deterministic
  from the environment index, so two environments can never collide and the plan is
  reproducible without state.

.NOTES
    PERMISSIONS AND CHANGES (from New-PimHostingPrerequisites.ps1 manifest, PIM Manager, kept in step with the manifest by Test-PimScriptDocs C9p; full page: https://invardia.com/docs/pim/scripts/New-PimHostingPrerequisites/)
    The person running it needs:
      - Owner, or Contributor + User Access Administrator [azureRbac, the PIM subscription] -- Registers resource providers, creates the resource group and everything in it, and grants the image-pull identity AcrPull on the registry. Signed in through the browser or the Invardia Support app session (-UseSignedInAccount; no Azure CLI, no modules).
      - Privileged Role Administrator [entraRole, the tenant] -- Creates the role-assignable SQL admin group (grp-pim-sql-admins) and adds its members.
    What it creates, changes or grants:
      - update resource provider registrations: Microsoft.App, Microsoft.ContainerRegistry, Microsoft.OperationalInsights, Microsoft.Network, Microsoft.Sql, Microsoft.Storage, Microsoft.KeyVault, Microsoft.ManagedIdentity, Microsoft.Insights (Azure (subscription)) @ the subscription -- A fresh subscription refuses the creates without them. Undo: Not needed (a registration costs nothing); unregister in the portal if required.
      - create the resource group, the VNet and the Container Apps subnet (delegated to Microsoft.App/environments), the Log Analytics workspace and the container registry (find-or-create; an existing registry is upgraded to the requested SKU, never downgraded) (Azure (the PIM resource group)) @ the resource group (-ResourceGroupName) -- Everything the container deploy assumes exists. Undo: Delete the resources (or the resource group) -- only when the environment is removed.
      - create with -AcrPublicAccess false / -SqlPrivateEndpoint: the private-endpoint subnet, the registry's and SQL server's private endpoints, the privatelink.azurecr.io / privatelink.database.windows.net zones linked to the VNet, and the registry build pool (-AcrAgentPoolName) (Azure (private networking)) @ the resource group or -PrivateDnsResourceGroup (same subscription) -- A private registry and database are reachable only through private endpoints; the build pool builds images inside the VNet. Undo: Delete the private endpoints, zones and build pool.
      - create with -InternalRanges and -FirewallIp, in a network the installation made: route table rt-pim (one route per range, next hop VirtualAppliance -> the firewall, BGP route propagation off) attached to the apps subnet (its other settings kept), and the two answers as tags on the resource group (pim-return-ranges, pim-return-firewall) so the nightly updater can report a missing route (Azure (network)) @ the resource group and the apps subnet -- Behind a hub firewall the replies to your network must go back through the firewall, or they time out. Undo: Detach the route table from the subnet, delete rt-pim and remove the two tags.
      - grant the image-pull identity id-pim-pull (created; an existing installation keeps its id-pim-<token>) gets AcrPull on the registry, its only right; with private SQL the SQL setup identity id-pim-sqlsetup is created (an existing installation keeps its id-pim-sql-<token>) (Azure (identities)): AcrPull @ the container registry -- The Container Apps pull images with this identity; no registry password is kept. Undo: Remove the role assignment and the identity.
      - create the SQL server (Entra-only authentication, TLS 1.2) and the database PimPlatform (S0 minimum), the connection policy (-SqlConnectionPolicy), the AllowAzureServices rule only when no subnet path exists, and the temporary AllowSetupHost rule for this host (Azure SQL) @ the resource group -- The PIM store. The setup-host rule is the setup window; Invoke-PimDeployAll removes it at the end of its run. Undo: Delete the AllowSetupHost rule when done (standalone run); the server and database hold the data and are never removed by PIM.
      - grant the SQL server's Entra admin converges on the role-assignable group grp-pim-sql-admins; members: the environment identities, the SQL identity and the person or identity that runs the deploy; PIM Manager never makes the Invardia Support app a member, also not during an install that you let the Support app run (Entra ID): SQL Entra admin (through the group membership) @ the SQL server -- One admin model for public and private SQL; nobody loses access when the admin moves. Undo: Remove members from the group, or set another Entra admin on the SQL server.
    -WhatIf: Checks the names, the address plan and the options from the parameters, prints the summary (subscription, location, VNet / subnet, registry / workspace) and one 'What if: would ...' line per step (providers, resource group, VNet, Log Analytics, registry, private endpoints, pull identity with AcrPull, SQL server and database, SQL admin group), then 'RESULT: WHAT-IF'. Nothing is signed in to and nothing is created.
    Undo: The resources are find-or-create and hold the environment; remove them only together with the environment (delete the resource group, the SQL admin group and the sign-in app registration). After a standalone run, delete the temporary AllowSetupHost SQL firewall rule once the deploy's SQL steps are done.
  Idempotent: every step is find-or-create and safe to re-run.
  -WhatIf: the names, address plan and options are checked and the plan printed; nothing is signed in to and nothing
  is created.

.LINK
    https://invardia.com/docs/pim/scripts/New-PimHostingPrerequisites/
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$TenantId,
    [Parameter(Mandatory)][string]$SubscriptionId,
    [Parameter(Mandatory)][string]$Token,          # estate token / short suffix, e.g. ab123
    # Stable index -> address space, for the ESTATE scheme only. No longer Mandatory: a customer
    # brings their own IP plan and must not be made to invent an index just to satisfy a parameter
    # whose value is then thrown away. Supply EITHER -Index (estate) OR the two explicit CIDRs
    # (customer). The either/or is enforced below -- neither means no addressing at all.
    [int]$Index = -1,
    [string]$AdminAppId,                           # SPN used to create things (Owner on the sub) -- or -UseSignedInAccount
    # 71.33: create everything as the SIGNED-IN az user (asserted: a user in -TenantId for -SubscriptionId). No SPN login,
    # no isolated profile; the user becomes the create-time SQL Entra admin and a member of the SQL admin group.
    [switch]$UseSignedInAccount,
    # ONE of these two. The estate's throwaway tenants onboard with a secret; a REAL tenant must
    # not -- the repo-root rule is "authenticate as its SPN using a CERTIFICATE, never a client
    # secret". Cert auth was added 2026-08-09 for the internal PRODUCTION build (PIM §34),
    # because this script previously made secret auth structurally mandatory and so could not be
    # pointed at a production tenant at all without breaking that rule.
    [string]$AdminSecret,
    [string]$AdminCertPem,                         # PEM of -AdminAppId (only its CERTIFICATE is read; the key is in the store)
    # DATA-PIM-008 (a): the deploy identity's Key Vault certificate id (non-exportable key; Key Vault signs the assertion)
    [string]$AdminKeyVaultCertId,
    [string]$Location    = 'swedencentral',        # westeurope/northeurope refuse new resources on FRESH subs
    # 🔴 §52.18 -- S0, NOT Basic. Basic caps the database at 300 CONCURRENT SESSIONS and 5 DTU, and
    # a live environment reaches that: the deploy steps, the Manager, the tick job and an operator's
    # own shell each hold sessions, and a CSV import then fails halfway with "The session limit for
    # the database is 300 and has been reached" -- measured at a live customer 2026-09-09. S0 is
    # 600 sessions and 10 DTU for practically the same money. Overridable for a lab that wants the
    # cheapest possible database.
    # PIM 100.114 (owner 2026-10-12: "S3 at every ring 1+2 install"): left EMPTY, the database is created at the product
    # tier -- Get-PimSqlDefaultTier (engine/_shared/PIM-TenantSizing.ps1; S3, Standard, 250 GB max size), the one place
    # that defines it. A Standard tier named here that is BELOW it (S0, S1, S2) is your own choice: the database is created
    # at that tier and tagged pim-sql-tier-pin, so no update raises it. Basic is never created.
    [string]$SqlServiceObjective = '',
    # 🔑 AZURE SQL'S CONNECTION POLICY, AND WHY A FIREWALLED DEPLOYMENT NEEDS 'Proxy'.
    # From inside Azure the default is 'Redirect': the client connects to the gateway on 1433, is
    # handed the node's address, and reconnects on a port in 11000-11999. Behind a firewall that
    # allows only 1433 this produces a connection that AUTHENTICATES AND THEN HANGS -- which reads
    # as a database or credential problem, not a port one, and is a long way to debug.
    # 'Proxy' keeps every connection on 1433 (all traffic through the gateway, slightly higher
    # latency). 'Default' leaves whatever Azure chooses.
    [ValidateSet('Default','Proxy','Redirect')][string]$SqlConnectionPolicy = 'Default',
    # 🔑 BASIC AND STANDARD REGISTRIES HAVE NO NETWORK CONTROLS AT ALL -- no private endpoint, no
    # firewall rules. "A registry with public network access disabled" is a PREMIUM-ONLY state, so a
    # tenant whose policy forbids public registries is not asking for a setting, it is asking for a
    # SKU. Basic stays the default because it is ~10x cheaper and right for an estate that does not
    # have that policy.
    # 🪤 With -AcrPublicAccess false, `az acr build` CANNOT run from outside the VNet: ACR Tasks live
    # in ACR's own infrastructure and the registry is no longer reachable from your host. Build
    # first, lock down after -- or run the deploy from inside the network.
    [ValidateSet('Basic','Standard','Premium')][string]$AcrSku = 'Basic',
    [ValidateSet('Default','true','false')][string]$AcrPublicAccess = 'Default',

    # ---- PRIVATE ENDPOINTS (an internal-only design, reproducibly) -------------------------------
    # 🔴 A PRIVATE ENDPOINT CANNOT LIVE IN THE ACA SUBNET. That subnet is delegated to
    # Microsoft.App/environments, and a delegated subnet accepts nothing else -- so an internal
    # deployment needs a SECOND subnet, and deciding that after the VNet is built means moving
    # endpoints, which means recreating them.
    # Required whenever -AcrPublicAccess false: a registry with no public access and no private
    # endpoint is not "locked down", it is unreachable, and the deploy would fail at the pull with
    # an authentication error that names the registry rather than the missing route.
    [string]$PrivateEndpointSubnetName = 'pim-endpoints',
    [string]$PrivateEndpointSubnetAddressPrefix,
    # 🪤 ACR NEEDS **TWO** DNS RECORDS, not one: <name>.azurecr.io AND
    # <name>.<region>.data.azurecr.io -- the data endpoint is where layers actually move. Creating
    # the zone by hand and missing the data record yields a login that succeeds and a pull that
    # hangs. The dns-zone-group below registers both, which is why it is used instead of hand-built
    # A records.
    [string]$PrivateDnsResourceGroup,
    # PRIVATE NETWORK (framework INSTALL-1 item 5): the customer's CENTRAL privatelink zones, as a resource group
    # id (any subscription). USED, never created or written: a zone that is not there stops this step (nothing is made in its
    # place) and no virtual network link is written -- the zone must already answer inside the VNet. Only the private
    # endpoint's own DNS zone group points at it. Empty = today's behaviour (-PrivateDnsResourceGroup, created when missing).
    [string]$PrivateDnsZonesResourceGroupId,
    # PRIVATE NETWORK (INSTALL-1 item 5, Invardia 2026-11-02): the VNet's OWN resource group when it is not the install's (a
    # customer's network resource group, same subscription). The VNet, its subnets and the private endpoints' subnet are read
    # and created there; everything else stays in -ResourceGroupName. Empty = the install's resource group (as before).
    [string]$VnetResourceGroup,
    # PRIVATE STAYS PRIVATE (INSTALL-1 item 5): with -SqlPrivateEndpoint, the SQL server is created
    # with public network access DISABLED (an existing one is switched off once its private endpoint exists), and NO
    # firewall rule is written (no AllowAzureServices, no AllowSetupHost). Off = today's behaviour.
    [switch]$SqlPublicAccessDisabled,
    # -LinkZonesToHub (INSTALL-1 item 5): the install's OWN privatelink zones are also linked to these VNets (the hub). Never
    # used for the customer's central zones (-PrivateDnsZonesResourceGroupId: read only).
    [string[]]$PrivateDnsZoneLinkVnetIds = @(),
    # framework installer rule 11d (2026-11-04) -- THE RETURN ROUTE (found live at a customer install: the private web app timed
    # out from the LAN because replies to the on-premises range left by Azure's default route instead of the hub firewall).
    # -InternalRanges + -FirewallIp (both or neither): route table rt-pim in -ResourceGroupName, one route per range ->
    # -FirewallIp (VirtualAppliance), BGP route propagation off, attached to the apps subnet, read back. A 401 / 403 is a
    # warning + the network hand-off line, never a stop (rule 16). -ReturnRouteHandOffOnly: the VNet is the customer's own
    # (-VnetId at install) -- nothing is written to it, the route is on the hand-off. Empty = nothing (as before).
    [string[]]$InternalRanges = @(),
    [string]$FirewallIp = '',
    [switch]$ReturnRouteHandOffOnly,
    # 🔑 ACR TASKS RUN IN ACR'S OWN INFRASTRUCTURE, so `az acr build` cannot reach a registry whose
    # public access is off -- from anywhere outside the VNet. A dedicated agent pool runs those
    # tasks INSIDE the VNet instead, which is what makes an internal-only build reproducible from a
    # host that is not itself on the network. Premium-only; billed per agent-hour while running.
    # 🔑 SQL with no public endpoint is reachable from NOWHERE until this exists -- it is PaaS, not
    # a VNet resource. Implied by an internal-only design; the ACA env then reaches its own database
    # inside the VNet, and no deploy host ever needs a path to it.
    [switch]$SqlPrivateEndpoint,
    # SQLADMIN-SUPPORT-NEVER-1: the database is administered by the install's own SQL setup identity (and its database job), never by
    # the deploy identity -- the SQL server keeps its public endpoint. Implied when the deploy runs as the Invardia Support app.
    [switch]$SqlAdminViaJob,
    [string]$AcrAgentPoolName,
    # BUILDPOOL-11G (framework rule 11g): S2 with 0 instances between builds -- each build scales it to 2 and back to 0
    [int]$AcrAgentPoolCount = 0,
    [ValidateSet('S1','S2','S3')][string]$AcrAgentPoolTier = 'S2',
    [string]$AddressBase = '10.220',

    # ---- §38.1a PER-CUSTOMER OVERRIDES -------------------------------------------------
    # 🔒 EVERY ONE OF THESE DEFAULTS TO THE TOKEN/INDEX-DERIVED VALUE, so the 28-tenant estate
    # and all ~30 existing environments are bit-for-bit unchanged: pass nothing and this script
    # behaves exactly as it did. Only a CUSTOMER supplies them.
    # Why they exist (operator, 2026-09-08): "all customers are individual". The estate contract
    # -- one token deriving every name, one index deriving every address -- is right for
    # throwaway test tenants and wrong for a customer who arrives with their own naming standard
    # and their own IP plan, and who cannot be given a /21 we chose for them.
    # ⚠️ Invoke-PimDeployAll cross-checks these names against the ones the deploy will use. That
    # check compares the EFFECTIVE names (§38.1b) -- keep it: mismatched names silently build
    # half an environment in one place and half in another.
    [string]$ResourceGroupName,
    [string]$VnetName,
    [string]$SubnetName,
    [string]$VnetAddressPrefix,
    [string]$SubnetAddressPrefix,
    [string]$AcrName,
    [string]$LogAnalyticsName,
    [string]$SqlServerName,
    [switch]$SkipSql,
    # ---- 2026-09-15 THE SQL ADMIN GROUP ------------------------------------------------------------
    # The SQL server's Entra admin converges on this security group, holding the environment identity,
    # the SQL identity (private SQL), this deploy identity, the Invardia Support app and whoever was
    # admin before. Same model on public and private SQL. -SkipSqlAdminGroup keeps the single-principal
    # admin of earlier versions.
    [string]$SqlAdminGroupName = 'grp-pim-sql-admins',
    # CR5 step 1 (PIM 100.149): the updater job's name, a parameter (today's name is the default), never a literal below
    [string]$UpdateJobName = 'ca-pim-update',
    # The Invardia Support app's application id -- NEVER added to the SQL admin group (framework SECAUDIT-1a: database admin rights of its own while a support session is open or a support ticket is active (closed after 8 hours at the latest; opened again while a ticket is active)); the group step only says so. The old name -TroubleshootingAppId still binds.
    [Alias('TroubleshootingAppId')][string]$SupportAppId,
    [switch]$SkipSqlAdminGroup,
    # IMP-49 t -- THIS host's public IP for the setup-host firewall rule. Without it the IP is read from
    # https://api.ipify.org, a third-party web service -- and that is now SAID on screen, every time.
    # The rule is the SETUP window, not a standing grant: Invoke-PimDeployAll removes it when its run
    # ends; run standalone, remove it yourself once the deploy's SQL steps are done (printed below).
    [string]$SetupHostIp
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '_PimSqlAdminGroup.ps1')     # the SQL admin group (plan + converge + read-back)
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-TenantSizing.ps1')   # Get-PimSqlTierPlan
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-SqlAudit.ps1')       # SECPACK-SQL-AUDIT the server's audit -> the workspace
# PIM 100.114: the database tier this run creates. No -SqlServiceObjective = the product tier (Get-PimSqlDefaultTier).
$sqlTierDefault = Get-PimSqlDefaultTier
$sqlTierChosen = "$SqlServiceObjective".Trim()     # '' = nobody chose: the product tier
if (-not $sqlTierChosen) { $SqlServiceObjective = $sqlTierDefault }
# 100.41 NO-AZ (framework 12.17): every Azure call below is ARM / Graph REST through PIM-Rest's ONE token client.
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-Rest.ps1')
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-ArmSetup.ps1')
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-ReturnRoute.ps1')   # rule 11d: the return route
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-TlsInspection.ps1') # PRIVATE-NO-TLS-INSPECT-1: a failed build pool names TLS inspection
. (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-InstallNames.ps1')  # NAMING-PROGRAMME-1: id-pim-pull / id-pim-sqlsetup (old names as the fallback)
. (Join-Path $PSScriptRoot '_PimScriptDoc.ps1')
. (Join-Path $PSScriptRoot '_PimRegions.ps1')            # BUG-300: the SQL region check after Microsoft.Sql is registered
$null = Start-PimScriptRun -Script 'New-PimHostingPrerequisites'
try {

function Get-PimEffective { param([string]$Override,[string]$Derived)
    if ("$Override".Trim()) { "$Override".Trim() } else { $Derived }
}
function Resolve-PrereqPrivatelinkZone {
    # INSTALL-1 item 5: the privatelink zone a private endpoint registers in -> @{ id; sub; rg }. With
    # -PrivateDnsZonesResourceGroupId: the customer's central zone, READ only (missing = a stop; no zone and no link is
    # written there). Without it: today's behaviour -- created when missing in -OwnResourceGroup and linked to the spoke.
    param([Parameter(Mandatory)][string]$Zone, [Parameter(Mandatory)][string]$OwnResourceGroup)
    $cz = [regex]::Match("$PrivateDnsZonesResourceGroupId".Trim(), '(?i)^/subscriptions/([^/]+)/resourceGroups/([^/]+?)/?$')
    if ("$PrivateDnsZonesResourceGroupId".Trim()) {
        if (-not $cz.Success) { throw "-PrivateDnsZonesResourceGroupId '$PrivateDnsZonesResourceGroupId' is not a resource group id (/subscriptions/<id>/resourceGroups/<name>)." }
        # framework installer rule 16 (2026-11-04): the central zone is OUTSIDE the install's resource group -- a REFUSED read
        # (401 / 403) is a customer task with a warning, never a stop (a missing zone was already listed by the preflight)
        $czObj = $null
        try { $czObj = Get-PimArmPrivateDnsZone -SubscriptionId $cz.Groups[1].Value -ResourceGroup $cz.Groups[2].Value -Name $Zone }
        catch {
            if ("$($_.Exception.Message)" -match '\b(401|403)\b|Forbidden|AuthorizationFailed') {
                Write-Warning "    $Zone in $PrivateDnsZonesResourceGroupId may not be READ by this sign-in (refused) -- CUSTOMER TASK: the network team confirms the zone and registers this install's endpoint in it. The install goes on."
                return @{ id = "$PrivateDnsZonesResourceGroupId/providers/Microsoft.Network/privateDnsZones/$Zone"; sub = $cz.Groups[1].Value; rg = $cz.Groups[2].Value; refused = $true }
            }
            $czObj = $null
        }
        $czId = "$($czObj.id)"
        if (-not "$czId".Trim()) { throw "the zone '$Zone' is not in $PrivateDnsZonesResourceGroupId -- your central zones are used and never created: create it there, or leave -PrivateDnsZonesResourceGroupId out." }
        Write-Host "    $Zone -- your central zone in $PrivateDnsZonesResourceGroupId (used; no zone or link is written there -- it must answer inside $vnet)"
        return @{ id = $czId; sub = $cz.Groups[1].Value; rg = $cz.Groups[2].Value }
    }
    try { [void](New-PimArmPrivateDnsZone -SubscriptionId $SubscriptionId -ResourceGroup $OwnResourceGroup -Name $Zone) } catch { Write-Verbose "zone create: $($_.Exception.Message)" }
    $zid = "$((Get-PimArmPrivateDnsZone -SubscriptionId $SubscriptionId -ResourceGroup $OwnResourceGroup -Name $Zone -ErrorAsNull).id)"
    if (-not "$zid".Trim()) { throw "could not create the '$Zone' zone in '$OwnResourceGroup' -- the name will not resolve." }
    try { New-PimArmPrivateDnsLink -SubscriptionId $SubscriptionId -ResourceGroup $OwnResourceGroup -ZoneName $Zone -Name "link-$vnet" -VnetId $vnetId -RegistrationEnabled $false } catch { Write-Verbose "zone link: $($_.Exception.Message)" }
    # -LinkZonesToHub: the install's OWN zone is linked to the hub too (read back; a refusal is a stop, never half done silently)
    foreach ($lv in @($PrivateDnsZoneLinkVnetIds | ForEach-Object { "$_".Trim() } | Where-Object { $_ })) {
        $ln = "link-$(($lv -split '/')[-1])"
        try { New-PimArmPrivateDnsLink -SubscriptionId $SubscriptionId -ResourceGroup $OwnResourceGroup -ZoneName $Zone -Name $ln -VnetId $lv -RegistrationEnabled $false }
        catch {
            # framework installer rule 16: the hub network is OUTSIDE the install's resource group -- a refusal is a customer task
            if ("$($_.Exception.Message)" -match '\b(401|403)\b|Forbidden|AuthorizationFailed|LinkedAuthorizationFailed') {
                Write-Warning "    the zone '$Zone' may not be linked to $(($lv -split '/')[-1]) by this sign-in (refused) -- CUSTOMER TASK on the network hand-off: link $Zone to that network. The install goes on."
                continue
            }
            throw "the zone '$Zone' could not be linked to $lv ($($_.Exception.Message)) -- leave -LinkZonesToHub out and the link is on the network hand-off."
        }
        Write-Host "    $Zone linked to $(($lv -split '/')[-1])"
    }
    return @{ id = $zid; sub = $SubscriptionId; rg = $OwnResourceGroup }
}

$rg      = Get-PimEffective $ResourceGroupName "rg-automateit-$Token"
$vnet    = Get-PimEffective $VnetName          "vnet-pim-$Token"
$vnetRg  = Get-PimEffective $VnetResourceGroup $rg                  # INSTALL-1 item 5: the VNet's own resource group
if ($SqlPublicAccessDisabled -and -not $SqlPrivateEndpoint -and -not $SkipSql) { throw '-SqlPublicAccessDisabled needs -SqlPrivateEndpoint: a SQL server with no public endpoint and no private one is reachable from nowhere.' }
# rule 11d: the return route's answers are checked BEFORE anything is created (a parameter error, never half a route)
$rrRanges = @(ConvertTo-PimReturnRouteRangeList $InternalRanges)
if ([bool]$rrRanges.Count -ne [bool]"$FirewallIp".Trim()) { throw '-InternalRanges and -FirewallIp go together: the return route sends your internal ranges to your hub firewall -- give both, or neither.' }
foreach ($rrR in $rrRanges) { $rrWhy = Test-PimReturnRouteRange -Cidr $rrR; if ($rrWhy) { throw "-InternalRanges: $rrWhy" } }
if ("$FirewallIp".Trim()) { $rrWhy = Test-PimReturnRouteFirewallIp -Ip $FirewallIp; if ($rrWhy) { throw "-FirewallIp: $rrWhy" } }
$subnet  = Get-PimEffective $SubnetName        'snet-pim-aca'
$law     = Get-PimEffective $LogAnalyticsName  "law-pim-$Token"
# ACR: alphanumeric only. An OVERRIDE is sanitised the same way a derived name is -- silently
# accepting 'acr-customer' here would fail minutes later inside az with a name-rules error.
# BUG-274: the call needs its own parentheses -- without them `-replace` was handed to Get-PimEffective as an argument
# (silently, into $args) and an override like 'acr-Customer' kept its hyphen.
$acr     = ((Get-PimEffective $AcrName ("acrpim$Token")) -replace '[^A-Za-z0-9]','').ToLowerInvariant()
$sqlSrv  = Get-PimEffective $SqlServerName     "sql-ait-$Token"
$sqlDb   = 'PimPlatform'
# 🔒 ADDRESSING COMES FROM EXACTLY ONE PLACE, and the caller chooses which:
#   * the CUSTOMER's own plan  -> -VnetAddressPrefix + -SubnetAddressPrefix (any range they like;
#     -Index and -AddressBase are then never consulted, so no 10.220 default can leak in), or
#   * the ESTATE scheme        -> -Index, giving <AddressBase>.<Index*8>.0/21.
# Supplying NEITHER is refused rather than defaulted. A default address range is the one thing
# that must never be guessed: two environments that silently share a CIDR cannot be peered to a
# hub afterwards, and that is discovered months later, by which point it is unfixable.
$haveExplicitCidr = ("$VnetAddressPrefix".Trim() -and "$SubnetAddressPrefix".Trim())
if (-not $haveExplicitCidr) {
    if ("$VnetAddressPrefix".Trim() -or "$SubnetAddressPrefix".Trim()) {
        throw "Supply BOTH -VnetAddressPrefix and -SubnetAddressPrefix, or neither. Half an address plan is not one -- the missing half would silently fall back to the estate's $AddressBase scheme and could overlap another environment."
    }
    if ($Index -lt 0) {
        throw "No address plan given. Pass either -VnetAddressPrefix + -SubnetAddressPrefix (the customer's own range) or -Index (the estate scheme, <AddressBase>.<Index*8>.0/21). Refusing to default: two environments sharing a CIDR cannot be peered later."
    }
}
$vnetCidr   = $(if ($haveExplicitCidr) { "$VnetAddressPrefix".Trim() }   else { "$AddressBase.$($Index * 8).0/21" })
$subnetCidr = $(if ($haveExplicitCidr) { "$SubnetAddressPrefix".Trim() } else { "$AddressBase.$($Index * 8).0/23" })

# 🔴 A CUSTOMER CIDR IS NOT DERIVED, SO IT IS NOT AUTOMATICALLY SANE. The derived pair cannot
# disagree -- both come from the same index. An overridden pair can, and the failure is ugly and
# late: ACA accepts a subnet outside the VNet only to fail at environment creation, and a subnet
# too small for the environment kind fails after the VNet already exists. Check both here first.
if ($subnetCidr -notmatch '^\d{1,3}(\.\d{1,3}){3}/(\d{1,2})$') { throw "SubnetAddressPrefix '$subnetCidr' is not valid CIDR." }
if ($vnetCidr   -notmatch '^\d{1,3}(\.\d{1,3}){3}/(\d{1,2})$') { throw "VnetAddressPrefix '$vnetCidr' is not valid CIDR." }
# 🔑 THE MINIMUM DEPENDS ON THE ENVIRONMENT KIND, and this script builds the WORKLOAD-PROFILES
# kind (Setup-PimContainers passes --enable-workload-profiles). Microsoft's requirement:
#     workload profiles  -> /27 or larger    <-- what we create
#     Consumption-only   -> /23 or larger    (the LEGACY kind; we never create it)
# This demanded /23 unconditionally, which is the legacy number, and so refused a customer's
# perfectly valid /24 network outright -- measured 2026-09-08, where the customer owned only a
# /24 and could not be given a /23 at all.
$subnetBits = [int]($subnetCidr -split '/')[1]
if ($subnetBits -gt 27) {
    throw "SubnetAddressPrefix '$subnetCidr' is smaller than /27. A workload-profiles Container Apps environment requires /27 or larger for its infrastructure subnet, and this fails at environment creation -- after the VNet exists."
}
elseif ($subnetBits -gt 23) {
    # Valid, but say it out loud now rather than let it be discovered during an update.
    # ACA reserves 12 addresses for infrastructure and Azure reserves 5 more, so a /27 (32) leaves
    # roughly 15 usable. A deploy rolls a NEW revision while the OLD one is still running, so peak
    # demand is higher than steady state -- the tightest moment is an update, not day one.
    # 🪤 NAME A PREFIX THAT IS ACTUALLY BIGGER THAN THE ONE SUPPLIED. This used to end with a flat
    # "give this subnet /26 or larger", which told an operator deploying a /26 to use a /26 --
    # advice that cannot be acted on, so it reads as a defect in the tool rather than a hint.
    # Measured at a live customer 2026-09-08.
    $usable  = [math]::Pow(2, 32 - $subnetBits) - 17    # 12 reserved by ACA + 5 by Azure
    $suggest = "/$($subnetBits - 1)"
    Write-Warning ("subnet $subnetCidr is valid for a workload-profiles environment (/27 minimum) but has little " +
                   "headroom: Container Apps reserves 12 addresses and Azure 5, leaving about $usable usable, and a " +
                   "revision roll needs the old and new revisions at once. If the VNet has room, $suggest or larger " +
                   "gives more room to roll.")
}

Write-Host "=== hosting prerequisites -- $Token ===" -ForegroundColor Cyan
Write-Host "  subscription : $SubscriptionId"
Write-Host "  location     : $Location"
Write-Host "  vnet/subnet  : $vnet $vnetCidr  /  $subnet $subnetCidr"
Write-Host "  acr / law    : $acr / $law"

# 12.7 -WhatIf: everything above is checked from the parameters alone; below this line every step signs in and creates.
# The plan is printed from the same derived names, and the run stops before the first token is requested.
if ($WhatIfPreference) {
    $sqlPlan = $(if ($SkipSql) { 'skipped (-SkipSql)' } else { "$sqlSrv / $sqlDb ($SqlServiceObjective, Entra-only, connection policy $SqlConnectionPolicy$(if ($SqlPrivateEndpoint) { ', private endpoint' }))" })
    $acrPlan = "$acr ($AcrSku$(if ($AcrPublicAccess -ne 'Default') { ", public access $AcrPublicAccess" })$(if ("$AcrAgentPoolName".Trim()) { ", build pool $AcrAgentPoolName ($AcrAgentPoolTier x $AcrAgentPoolCount)" }))"
    foreach ($w in @(
        "register the resource providers $((Get-PimSetupProviderList) -join ', ') in $SubscriptionId",
        "find or create resource group $rg in $Location",
        "find or create VNet $vnet ($vnetCidr) with subnet $subnet ($subnetCidr) delegated to Microsoft.App/environments",
        $(if ($rrRanges.Count) { $(if ($ReturnRouteHandOffOnly) { "NOT write your network: the return route is on the network hand-off ($(Get-PimReturnRouteHandoffLine -InternalRanges $rrRanges -FirewallIp $FirewallIp -SubnetName $subnet))" } else { "find or create route table $(Get-PimReturnRouteTableName) ($(@($rrRanges | ForEach-Object { "$_ -> $("$FirewallIp".Trim())" }) -join ', '), VirtualAppliance, BGP route propagation off) and attach it to $subnet" }) }),
        "find or create Log Analytics workspace $law",
        "find or create container registry $acrPlan",
        $(if ($AcrPublicAccess -eq 'false' -or $SqlPrivateEndpoint) { "find or create private-endpoint subnet $PrivateEndpointSubnetName ($PrivateEndpointSubnetAddressPrefix) and the privatelink DNS zone(s)$(if ("$PrivateDnsZonesResourceGroupId".Trim()) { " -- your central zones in $PrivateDnsZonesResourceGroupId, used only (nothing created or written there)" } elseif ("$PrivateDnsResourceGroup".Trim()) { " in $PrivateDnsResourceGroup" })" }),
        "find (id-pim-pull, or an existing installation's id-pim-$Token) or create the image-pull identity id-pim-pull with AcrPull on $acr (its only right)",
        "find or create SQL server and database $sqlPlan",
        $(if (-not $SkipSql -and $SqlPrivateEndpoint) { "find (id-pim-sqlsetup, or an existing installation's id-pim-sql-$Token) or create the SQL setup identity id-pim-sqlsetup (it administers the private database from inside the network)" }),
        $(if (-not $SkipSql -and -not $SkipSqlAdminGroup) { "converge the SQL server's Entra admin on the group $SqlAdminGroupName (never with the Invardia Support app)" }),
        $(if (-not $SkipSql) { "switch on SQL auditing of $sqlSrv to $law (security events: sign-ins, schema and permission changes; kept 90 days)" }))) {
        if ("$w".Trim()) { Write-Host "What if: would $w" }
    }
    Write-Host 'RESULT: WHAT-IF -- nothing was signed in to and nothing was created.' -ForegroundColor Yellow
    return
}

$signedIn = $null
if ($UseSignedInAccount) {
    if ("$AdminAppId".Trim() -or $AdminSecret -or $AdminCertPem -or "$AdminKeyVaultCertId".Trim()) { throw '-UseSignedInAccount cannot be combined with -AdminAppId / -AdminSecret / -AdminCertPem / -AdminKeyVaultCertId -- pick ONE identity.' }
    . (Join-Path $PSScriptRoot '_PimSignedIn.ps1')
    $signedIn = Get-PimSignedInIdentity -TenantId $TenantId -SubscriptionId $SubscriptionId
    if (-not $signedIn.ok) { throw "REFUSED: $($signedIn.reason)" }
    Write-Host "  auth         : SIGNED-IN user $($signedIn.userName) ($($signedIn.objectId))" -ForegroundColor DarkGray
    # The person's own tokens, from PIM-Rest's client (browser sign-in where no session token exists). No app identity.
    [void](Connect-PimSetupRest -SubscriptionId $SubscriptionId -TenantId $TenantId)
} else {
if (-not "$AdminAppId".Trim()) { throw 'give -AdminAppId with -AdminKeyVaultCertId or -AdminCertPem (or -AdminSecret), or -UseSignedInAccount.' }
if ("$AdminKeyVaultCertId".Trim()) {
    # DATA-PIM-008 (a): the Key Vault certificate -- no key on this host, Key Vault signs every assertion.
    if ($AdminSecret -or $AdminCertPem) { throw 'pass ONE of -AdminKeyVaultCertId / -AdminCertPem / -AdminSecret, not several.' }
    try {
        Write-Host "  auth         : KEY VAULT CERTIFICATE ($AdminAppId)" -ForegroundColor DarkGray
        [void](Connect-PimSetupRest -SubscriptionId $SubscriptionId -TenantId $TenantId -ClientId $AdminAppId -KeyVaultCertificateId "$AdminKeyVaultCertId".Trim())
    } catch { throw "sign-in failed for $AdminAppId in ${TenantId}: $($_.Exception.Message)" }
} else {
# No az profile, no token cache on disk: PIM-Rest mints every token in THIS process, so a permission granted between two
# runs always takes effect on the next one (the stale-cached-token trap of the old az sign-in cannot happen here).
# Exactly one credential. Refusing BOTH is not pedantry: silently preferring one would make a
# production run that *thought* it was cert-authenticating actually use a secret.
if ($AdminSecret -and $AdminCertPem) { throw 'pass EITHER -AdminSecret OR -AdminCertPem, not both.' }
if (-not $AdminSecret -and -not $AdminCertPem) { throw 'one of -AdminSecret / -AdminCertPem is required.' }
if ($AdminCertPem -and -not (Test-Path $AdminCertPem)) { throw "certificate PEM not found: $AdminCertPem" }
try {
    if ($AdminCertPem) {
        Write-Host "  auth         : CERTIFICATE ($AdminAppId)" -ForegroundColor DarkGray
        [void](Connect-PimSetupRest -SubscriptionId $SubscriptionId -TenantId $TenantId -ClientId $AdminAppId -CertificatePem $AdminCertPem)
    } else {
        Write-Host "  auth         : client secret ($AdminAppId)" -ForegroundColor DarkGray
        [void](Connect-PimSetupRest -SubscriptionId $SubscriptionId -TenantId $TenantId -ClientId $AdminAppId -ClientSecret $AdminSecret)
    }
} catch { throw "sign-in failed for $AdminAppId in ${TenantId}: $($_.Exception.Message)" }
}
}
# FAIL LOUDLY on a bad sign-in instead of running every step against nothing: the first token is minted HERE, and the
# subscription must be visible to it (the REST equivalent of the old `az login` exit check + `az account set`).
$subObj = $null
try { $subObj = Get-PimArmSubscription -SubscriptionId $SubscriptionId }
catch { throw "sign-in failed for $(if ($signedIn) { $signedIn.userName } else { $AdminAppId }) in ${TenantId}: $($_.Exception.Message)" }
if (-not $subObj) { throw "subscription $SubscriptionId is not visible to $(if ($signedIn) { $signedIn.userName } else { $AdminAppId }) in tenant $TenantId -- REFUSING (nothing below could be created)." }
if ("$($subObj.tenantId)".Trim() -and "$($subObj.tenantId)".Trim() -ine "$TenantId".Trim()) { throw "subscription $SubscriptionId belongs to tenant '$($subObj.tenantId)', not $TenantId -- REFUSING." }

# Graph + ARM callers for the SQL admin group step (_PimSqlAdminGroup.ps1's contract: param($Method, $Path, $Body), throw
# "<METHOD> <path> -> HTTP <code> : <detail>") -- over the same REST session, never an az context.
$prereqGraph = { param([string]$Method = 'GET', [string]$Path, [object]$Body)
    $u = if ($Path -match '^https?://') { Get-PimNextPage -Next $Path -From 'https://graph.microsoft.com' } else { "https://graph.microsoft.com/beta$Path" }
    Invoke-PimSetupRest -Method $Method -Url $u -Body $Body -Resource 'graph' }
$prereqArm = { param([string]$Method = 'GET', [string]$Path, [object]$Body)
    $u = if ($Path -match '^https?://') { Get-PimNextPage -Next $Path -From 'https://management.azure.com' } else { "https://management.azure.com$Path" }
    Invoke-PimSetupRest -Method $Method -Url $u -Body $Body -Resource 'arm' }
# Print a REST failure the way az printed its stderr, and go on (the call sites that ignored az's exit code).
function Write-PrereqRestNote { param([string]$Text) if ("$Text".Trim()) { Write-Host "    $Text" -ForegroundColor DarkYellow } }

# ---- 1. resource providers --------------------------------------------------
# A fresh subscription has none of these. INSTALL-PROVIDERS-1 v2: all missing ones are registered at once, the set-up waits 2
# minutes at most, and a create Azure still refuses as "not registered" waits and is sent once more (PIM-ArmSetup.ps1).
Write-Host "[1] resource providers ..." -ForegroundColor Yellow
# 🔴 Microsoft.Storage added 2026-08-25 (operator: "register microsoft.storage must be in the
# script" -- no manual prereqs). The MSP baseline bundle is published to blob, so a managing tenant
# needs this provider; a single-tenant install never notices, which is exactly why it was missing.
# 🪤 THE FAILURE DOES NOT SAY "PROVIDER": creating a storage account against an unregistered
# Microsoft.Storage answers `(SubscriptionNotFound) Subscription <id> was not found`. That reads as
# a wrong-tenant or a permissions fault and sends you to check logins and RBAC -- both of which are
# fine. Measured on a test tenant's subscription, which had every OTHER provider registered by this very
# list. Registering here costs nothing when it is already registered (the loop probes first).
# Microsoft.KeyVault (2026-10-08, a production MSP build on an EMPTY subscription): the managing tenant's signing-key vault
# failed with 409 MissingSubscriptionRegistration at step signingkey -- every provider the build uses is registered HERE.
# The list itself: Get-PimSetupProviderList (PIM-ArmSetup.ps1), the same one the installation's own check reads.
$provRun = Confirm-PimArmProviders -SubscriptionId $SubscriptionId -Namespaces (Get-PimSetupProviderList)
$sqlJustRegistered = $provRun.missing -contains 'Microsoft.Sql'
# BUG-300: the install's region preflight could not read Azure SQL's capabilities while Microsoft.Sql was unregistered and
# said "the region check for SQL runs then" -- THIS is "then": right after the registration, before anything is created.
if ($sqlJustRegistered -and -not $SkipSql) {
    $sqlCapNow = Invoke-PimSetupArm -Path "/subscriptions/$SubscriptionId/providers/Microsoft.Sql/locations/$(ConvertTo-PimRegionKey $Location)/capabilities" -ApiVersion '2021-11-01' -ErrorAsNull
    $sqlRegion = Test-PimSqlRegionAfterRegistration -Capabilities $sqlCapNow -Location (ConvertTo-PimRegionKey $Location)
    Write-Host "    SQL region check: $($sqlRegion.message)" -ForegroundColor $(switch ($sqlRegion.state) { 'ok' { 'Gray' } 'warning' { 'Yellow' } default { 'Red' } })
    if ($sqlRegion.state -eq 'failed') { throw "REFUSED -- $($sqlRegion.message)" }
}

# ---- 2. resource group ------------------------------------------------------
Write-Host "[2] resource group ..." -ForegroundColor Yellow
# An existing group keeps its own location (metadata only -- see step 3); a failure is printed and the VNet step below
# stops the run on a missing group, as before.
try { [void](Set-PimArmResourceGroup -SubscriptionId $SubscriptionId -Name $rg -Location $Location) } catch { Write-PrereqRestNote $_.Exception.Message }
Write-Host "    $rg"

# ---- 3. VNet + ACA subnet ---------------------------------------------------
# Container Apps needs a dedicated subnet delegated to Microsoft.App/environments, minimum /23.
# 🪤 -l $Location is NOT optional here. Without it the VNet inherits the RESOURCE GROUP's
# location -- which is the same region every OTHER resource below pins explicitly. That works
# by coincidence wherever this script also created the RG, and fails wherever the RG predates
# it: on the managing test environment the RG is a westeurope remnant of hand-driven work, so the
# VNet was attempted in westeurope and Azure refused it with "The selected region is currently
# not accepting new customers" -- the exact constraint the -Location default exists to avoid.
# An RG's location is metadata only, so a swedencentral VNet in a westeurope RG is fine.
Write-Host "[3] vnet + delegated subnet ..." -ForegroundColor Yellow
$vnetId = "$((Get-PimArmVnet -SubscriptionId $SubscriptionId -ResourceGroup $vnetRg -Name $vnet -ErrorAsNull).id)"
if (-not $vnetId) {
    try { [void](New-PimArmVnet -SubscriptionId $SubscriptionId -ResourceGroup $vnetRg -Name $vnet -Location $Location -AddressPrefixes $vnetCidr -SubnetName $subnet -SubnetPrefix $subnetCidr) }
    catch { Write-PrereqRestNote $_.Exception.Message }
    # 🔴 STOP HERE IF THE CREATE DID NOT HAPPEN. Measured at a customer 2026-09-11: Azure Policy
    # denied the VNet, the denial was printed -- and the script carried on to `subnet update` and
    # `subnet show` against a VNet that does not exist, finally dying several lines later with
    # "You cannot call a method on a null-valued expression". The policy message was the LAST
    # useful line on screen and the crash was the first thing the operator read, so the real cause
    # was above the noise rather than at the point of failure.
    # A create whose result is never read is the unverified-write class this repo keeps finding.
    $vnetId = "$((Get-PimArmVnet -SubscriptionId $SubscriptionId -ResourceGroup $vnetRg -Name $vnet -ErrorAsNull).id)"
    if (-not $vnetId) {
        throw ("the VNet '$vnet' was NOT created in '$rg' -- see the failure printed immediately above " +
               "(an Azure Policy denial names its assignment and the field it evaluated). Nothing further " +
               "can be built on it, so this stops here rather than failing further down on a null.")
    }
}
# INSTALL-1 item 5 (-VnetId: a network that already exists): a MISSING Container Apps subnet is created with its range
# (the update below carried only the delegation, which Azure refuses for a subnet that is not there yet)
$snPre = Get-PimArmSubnet -SubscriptionId $SubscriptionId -ResourceGroup $vnetRg -VnetName $vnet -Name $subnet -ErrorAsNull
try { [void](Set-PimArmSubnet -SubscriptionId $SubscriptionId -ResourceGroup $vnetRg -VnetName $vnet -Name $subnet -AddressPrefix $(if ($snPre) { '' } else { $subnetCidr }) -Delegation 'Microsoft.App/environments') }
catch { Write-PrereqRestNote $_.Exception.Message }
$snObj = Get-PimArmSubnet -SubscriptionId $SubscriptionId -ResourceGroup $vnetRg -VnetName $vnet -Name $subnet -ErrorAsNull
$sn = if ($snObj) { "$($snObj.properties.addressPrefix)`t$(@($snObj.properties.delegations)[0].properties.serviceName)" } else { '' }
if (-not "$sn".Trim()) {
    throw ("subnet '$subnet' is missing or not readable in '$vnet'. The ACA environment cannot be " +
           "created without a subnet delegated to Microsoft.App/environments.")
}
Write-Host "    $vnet / $subnet -> $sn"

# ---- 3b. THE RETURN ROUTE (framework installer rule 11d, 2026-11-04) ------------------------------------------------
# Found live at a customer install: DNS right, hub peering Connected, and the private PIM Manager still timed out from the
# LAN -- the apps subnet had no route table, so the REPLIES to the on-premises range took Azure's default route instead of
# going back through the hub firewall the request came in by, and the firewall dropped the asymmetric flow. Only when the
# install was given -InternalRanges + -FirewallIp. A network PIM made: rt-pim (this resource group), one route per range ->
# the firewall (VirtualAppliance), BGP propagation off, attached to the apps subnet (read-modify-write), READ BACK. The
# customer's own network (-ReturnRouteHandOffOnly): nothing is written there -- the route is on the network hand-off. A 401 /
# 403 (rule 16) or any other failure: a warning + the hand-off line; the install goes on (everything else still works).
# The answers are also recorded as tags on THIS resource group: the nightly updater reports a missing route from them (it
# never writes one). $global:PimReturnRouteState tells the guided install which hand-off line to print.
$global:PimReturnRouteState = ''
if ($rrRanges.Count) {
    Write-Host "[3b] return route ..." -ForegroundColor Yellow
    $rrApi = Get-PimSetupApiVersion network
    $rrArm = {
        param([string]$Method, [string]$Path, [object]$Body)
        if ($Method -eq 'GET') { return (Invoke-PimSetupArm -Path $Path -ApiVersion $rrApi -NotFoundOk) }
        $r = Invoke-PimSetupArm -Method $Method -Path $Path -Body $Body -ApiVersion $rrApi
        # a route table / subnet PUT is accepted before it is done: wait, so the next write (the subnet) is not refused
        # AnotherOperationInProgress and the read-back reads the finished state
        [void](Wait-PimArmProvisioned -Path ($Path -replace '\?.*$', '') -ApiVersion $rrApi)
        return $r
    }
    $rrRes = Invoke-PimReturnRouteConverge -InternalRanges $rrRanges -FirewallIp $FirewallIp -Location $Location -CustomerNetwork:$ReturnRouteHandOffOnly `
                 -SubnetId (Get-PimArmResourceId $SubscriptionId $vnetRg 'Microsoft.Network/virtualNetworks' $vnet "subnets/$subnet") `
                 -ResourceGroupId "/subscriptions/$SubscriptionId/resourceGroups/$rg" -Arm $rrArm
    foreach ($l in @($rrRes.lines)) {
        if ($l.level -eq 'warn') { Write-Warning "    $($l.text)" } else { Write-Host "    $($l.text)" -ForegroundColor $(if ($l.level -eq 'changed') { 'Cyan' } else { 'Gray' }) }
    }
    $global:PimReturnRouteState = "$($rrRes.state)"
    # the updater's memory of the answers: a MERGE onto this install's OWN resource group (never the customer's network group)
    try { [void](Merge-PimArmTags -ResourceId "/subscriptions/$SubscriptionId/resourceGroups/$rg" -Tags (Get-PimReturnRouteTags -InternalRanges $rrRanges -FirewallIp $FirewallIp)) }
    catch { Write-Warning "    the return route's answers could not be recorded on $rg ($((("$($_.Exception.Message)") -split "`n")[0])) -- the nightly updater then cannot report a missing return route" }
}

# ---- 4. Log Analytics (ACA requires a workspace) ----------------------------
Write-Host "[4] log analytics ..." -ForegroundColor Yellow
try { [void](New-PimArmLogAnalytics -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $law -Location $Location) } catch { Write-PrereqRestNote $_.Exception.Message }
$lawId = "$((Get-PimArmLogAnalytics -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $law -ErrorAsNull).properties.customerId)"
if (-not "$lawId".Trim()) {
    throw ("the Log Analytics workspace '$law' was NOT created in '$rg' -- see the failure printed " +
           "immediately above. The ACA environment cannot be created without a workspace, and " +
           "without THIS one it would silently generate its own while '$law' sits empty and billing.")
}
Write-Host "    $law ($lawId)"

# ---- 5. container registry --------------------------------------------------
Write-Host "[5] container registry ..." -ForegroundColor Yellow
$acrExisting = "$((Get-PimArmAcr -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $acr -ErrorAsNull).sku.name)"
if ("$acrExisting".Trim()) {
    Write-Host "    reusing existing registry ($acrExisting)"
    # Upgrade only ever UPWARDS, and only when asked. A downgrade would silently drop private
    # endpoints and firewall rules -- turning a locked-down registry public without saying so.
    $rank = @{ Basic = 1; Standard = 2; Premium = 3 }
    if ($rank[$AcrSku] -gt $rank["$acrExisting".Trim()]) {
        Write-Host "    upgrading $acrExisting -> $AcrSku"
        try { [void](Update-PimArmAcr -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $acr -Sku $AcrSku) } catch { Write-Verbose "acr sku update: $($_.Exception.Message)" }
    } elseif ($rank[$AcrSku] -lt $rank["$acrExisting".Trim()]) {
        Write-Warning "    registry is $acrExisting and -AcrSku is $AcrSku -- NOT downgrading (that would drop private endpoints and firewall rules)."
    }
} else {
    # Only pass the property when the caller chose one: on a tenant with no such policy the ARM default
    # is correct, and passing it explicitly would be a change nobody asked for.
    $acrProps = @{}
    if ($AcrPublicAccess -ne 'Default') { $acrProps['publicNetworkAccess'] = $(if ($AcrPublicAccess -eq 'true') { 'Enabled' } else { 'Disabled' }) }
    # A denied create is printed (a policy denial is summarised) and the read-back below stops the run.
    try { [void](New-PimArmAcr -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $acr -Location $Location -Sku $AcrSku -Properties $acrProps) }
    catch { Write-PrereqRestNote $_.Exception.Message }
}
$acrObj   = Get-PimArmAcr -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $acr -ErrorAsNull
$acrLogin = "$($acrObj.properties.loginServer)"
$acrId    = "$($acrObj.id)"
# 🔴 Same unverified-create class as the VNet above: a DENIED create left $acrId null, and the run
# carried on to the AcrPull role assignment and later to the image build before dying on a null --
# so the policy denial scrolled past and a null-reference crash was what the operator read.
if (-not "$acrId".Trim()) {
    $hint = if ($AcrSku -eq 'Basic') {
        "You created a BASIC registry. Basic and Standard registries have NO network controls at " +
        "all -- no private endpoint, no firewall rules -- so a 'Disable public network access - " +
        "Container registries' policy cannot be satisfied by one at any setting: it is asking for a " +
        "SKU, not a flag. Re-run with -AcrSku Premium -AcrPublicAccess false."   # framework installer rule 17: only a safe change is advised
    } else {
        "Re-read the denial above: the assignment names the field it evaluated, which may not match " +
        "its display name."
    }
    throw ("the container registry '$acr' ($AcrSku) was NOT created in '$rg' -- see the failure " +
           "printed immediately above. $hint Nothing downstream can build or pull an image without it.")
}
# 🪤 SAY IT BEFORE THE BUILD FAILS, NOT AFTER. ACR Tasks run inside ACR's own infrastructure, so a
# registry with public access off is unreachable from a host outside the VNet -- `az acr build`
# simply cannot start. Later updates are unaffected (the in-cloud update job runs INSIDE the
# environment); it is the FIRST build that needs reachability.
# ---- 5a. PRIVATE ENDPOINT for the registry, when it has no public access ------------------------
# Built HERE, in the same idempotent pass that creates the registry, because a registry with public
# access off and no private endpoint is not locked down -- it is unreachable, and the first symptom
# is every container app failing to pull.
if ($AcrPublicAccess -eq 'false') {
    Write-Host "[5a] private endpoint for $acr ..." -ForegroundColor Yellow
    $peSubnet = $PrivateEndpointSubnetName
    $peSubnetId = "$((Get-PimArmSubnet -SubscriptionId $SubscriptionId -ResourceGroup $vnetRg -VnetName $vnet -Name $peSubnet -ErrorAsNull).id)"
    if (-not "$peSubnetId".Trim()) {
        if (-not "$PrivateEndpointSubnetAddressPrefix".Trim()) {
            throw ("-AcrPublicAccess false needs a subnet for the private endpoint, and '$peSubnet' does " +
                   "not exist. The ACA subnet cannot be used: it is delegated to " +
                   "Microsoft.App/environments and a delegated subnet accepts nothing else. Pass " +
                   "-PrivateEndpointSubnetAddressPrefix <cidr inside $vnetCidr> (a /26 is plenty; each " +
                   "endpoint takes one address). Refusing to pick a range inside the customer's VNet.")
        }
        # framework rule 11b: a subnet PIM creates keeps an outbound path for the build pool (new subnets are private by default)
        $doaArg = @{}; if ("$AcrAgentPoolName".Trim()) { $doaArg['DefaultOutboundAccess'] = $true }
        try { [void](Set-PimArmSubnet -SubscriptionId $SubscriptionId -ResourceGroup $vnetRg -VnetName $vnet -Name $peSubnet -AddressPrefix $PrivateEndpointSubnetAddressPrefix @doaArg) }
        catch { Write-PrereqRestNote $_.Exception.Message }
        $peSubnetId = "$((Get-PimArmSubnet -SubscriptionId $SubscriptionId -ResourceGroup $vnetRg -VnetName $vnet -Name $peSubnet -ErrorAsNull).id)"
        if (-not "$peSubnetId".Trim()) { throw "could not create the private-endpoint subnet '$peSubnet' ($PrivateEndpointSubnetAddressPrefix) -- see the failure above." }
        Write-Host "    subnet $peSubnet $PrivateEndpointSubnetAddressPrefix$(if ($doaArg.Count) { ' (default outbound access on, for the build pool)' })"
    } else { Write-Host "    subnet $peSubnet (exists)" }

    $peName = "pe-$acr"
    $peId = "$((Get-PimArmPrivateEndpoint -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $peName -ErrorAsNull).id)"
    if (-not "$peId".Trim()) {
        # A private endpoint lives in its VNet's region (the VNet is pinned to -Location in step 3).
        $peLoc = "$((Get-PimArmVnet -SubscriptionId $SubscriptionId -ResourceGroup $vnetRg -Name $vnet -ErrorAsNull).location)"; if (-not $peLoc) { $peLoc = $Location }
        try { [void](New-PimArmPrivateEndpoint -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $peName -Location $peLoc -SubnetId $peSubnetId -TargetResourceId $acrId -GroupId registry -ConnectionName acr) }
        catch { Write-PrereqRestNote $_.Exception.Message }
        $peId = "$((Get-PimArmPrivateEndpoint -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $peName -ErrorAsNull).id)"
        if (-not "$peId".Trim()) { throw "the private endpoint '$peName' was NOT created -- see the failure above. Without it '$acr' is unreachable." }
    }
    Write-Host "    $peName"

    # The zone lives in the customer's OWN resource group by default -- never in a shared hub RG,
    # which an operator may have no mandate to write into.
    $dnsRg = $(if ("$PrivateDnsResourceGroup".Trim()) { $PrivateDnsResourceGroup } else { $rg })
    # INSTALL-1 item 5: the zone is found or made (and linked) here -- or, with -PrivateDnsZonesResourceGroupId, the customer's
    # central zone is only read (Resolve-PrereqPrivatelinkZone)
    $zr = Resolve-PrereqPrivatelinkZone -Zone 'privatelink.azurecr.io' -OwnResourceGroup $dnsRg
    $zoneId = $zr.id
    # 🪤 BOTH records come from the zone group. Hand-built A records routinely miss
    # <name>.<region>.data.azurecr.io, which is where layers move -- giving a login that works and a
    # pull that hangs.
    try { Set-PimArmPrivateDnsZoneGroup -SubscriptionId $SubscriptionId -ResourceGroup $rg -EndpointName $peName -Name zg -ZoneId $zoneId -ConfigName acr } catch { Write-Verbose "zone group: $($_.Exception.Message)" }
    $recs = @(Get-PimArmPrivateDnsARecords -SubscriptionId $zr.sub -ResourceGroup $zr.rg -ZoneName 'privatelink.azurecr.io' -ErrorAsNull | ForEach-Object { "$($_.name)" } | Where-Object { $_ })
    Write-Host ("    privatelink.azurecr.io in $($zr.rg) -- {0} record(s): {1}" -f $recs.Count, ($recs -join ', '))
    if ($recs.Count -lt 2) {
        Write-Warning ("    expected TWO records (the registry and its .data endpoint). Only $($recs.Count) " +
                       "present -- a pull will authenticate and then hang. Give the zone group a moment and re-run.")
    }
}

# ---- 5c. AGENT POOL so `az acr build` can run against a private registry ------------------------
# Without this, an internal-only registry can only be built from a host inside the VNet -- which
# makes the deploy depend on WHERE it is run from, and that is not reproducible.
if ("$AcrAgentPoolName".Trim()) {
    Write-Host "[5c] acr agent pool $AcrAgentPoolName ..." -ForegroundColor Yellow
    if ($AcrSku -ne 'Premium') { throw "-AcrAgentPoolName needs a Premium registry (this one is $AcrSku): agent pools are a Premium feature." }
    $poolState = "$((Get-PimArmAcrAgentPool -SubscriptionId $SubscriptionId -ResourceGroup $rg -Registry $acr -Name $AcrAgentPoolName -ErrorAsNull).properties.provisioningState)"
    if (-not (Get-Command Remove-PimAcrBuildPoolForRecreate -ErrorAction SilentlyContinue)) { . (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-AcrBuild.ps1') }
    # every pool call below goes through the installer's own ARM helper (Invoke-PimSetupArm); a GET 404 reads as $null
    $poolArmNew = { param($m, $p, $b, $api) if ($null -ne $b) { Invoke-PimSetupArm -Method $m -Path $p -Body $b -ApiVersion $api } else { Invoke-PimSetupArm -Method $m -Path $p -ApiVersion $api -NotFoundOk } }
    # framework installer rule 15 (2026-11-04): a pool whose create ended Failed / Canceled is NOT an existing pool -- it is
    # removed and made again on this run (a resume), never printed as if it were there
    if ("$poolState".Trim() -in 'Failed', 'Canceled') {
        Write-Warning "    the build pool '$AcrAgentPoolName' is '$poolState' from an earlier run -- removing it and creating it again"
        $poolPath = Get-PimArmResourceId $SubscriptionId $rg 'Microsoft.ContainerRegistry/registries' $acr "agentPools/$AcrAgentPoolName"
        # POOL-RECREATE-WAIT-1: DELETE, wait for 404, then a fixed pause (>= 180 s) -- Azure is still removing the old
        # pool's storage queue when the GET first reads 404, and a create in that window fails "409 QueueBeingDeleted"
        Write-Host "    waiting for the old pool to go, then $(Get-PimAcrPoolRecreatePauseSeconds) s while Azure removes its queue ..."
        $poolRm = Remove-PimAcrBuildPoolForRecreate -PoolPath $poolPath -Arm $poolArmNew
        if (-not $poolRm.ok) { throw "the build pool '$AcrAgentPoolName' is still being deleted ($($poolRm.reason)) -- run the install again in a few minutes; it is not created over a pool that is going." }
        $poolState = ''
    }
    if (-not "$poolState".Trim()) {
        $poolSubnet = Get-PimArmSubnet -SubscriptionId $SubscriptionId -ResourceGroup $vnetRg -VnetName $vnet -Name $PrivateEndpointSubnetName -ErrorAsNull
        $poolSubnetId = "$($poolSubnet.id)"
        # framework rule 11b: READ the outbound path BEFORE the pool -- a pool in a subnet with no way out fails inside
        # Microsoft's deployment ("Deployment failed", found live 2026-11-04); never create a pool that must fail
        $poolRt = $null
        if ($poolSubnet -and $poolSubnet.properties.routeTable -and "$($poolSubnet.properties.routeTable.id)".Trim()) {
            $poolRt = Invoke-PimSetupArm -Path "$($poolSubnet.properties.routeTable.id)" -ApiVersion (Get-PimSetupApiVersion network) -NotFoundOk -ErrorAsNull
        }
        $ob = Get-PimAcrPoolOutboundVerdict -Subnet $poolSubnet -RouteTable $poolRt
        if (-not $ob.ok) { throw "the ACR agent pool '$AcrAgentPoolName' is NOT created: $($ob.reason)" }
        Write-Host "    outbound path for the build pool: $($ob.how)"
        # The pool lives in the registry's region (as `acr agentpool create` placed it).
        $poolLoc = "$($acrObj.location)"; if (-not $poolLoc) { $poolLoc = $Location }
        # BUILDPOOL-11G-RECREATE (2026-11-05): Azure REFUSES to create a pool with count 0 (400 AgentPoolInvalidCount); a
        # PATCH of an existing pool to 0 is accepted. New-PimAcrBuildPoolIdle creates it with 1 instance, waits for
        # Succeeded (up to 30 minutes), then sets it to -AcrAgentPoolCount and reads tier / count / subnet back.
        $poolNewPath = Get-PimArmResourceId $SubscriptionId $rg 'Microsoft.ContainerRegistry/registries' $acr "agentPools/$AcrAgentPoolName"
        # POOL-RECREATE-WAIT-1: a create that fails "QueueBeingDeleted" waits and is made once more; any other failure is
        # not retried and carries Azure's own statusMessage (activity log) in $poolMk.reason / .detail
        $poolMk = New-PimAcrBuildPoolAfterDelete -PoolPath $poolNewPath -Location $poolLoc -Tier $AcrAgentPoolTier -Count $AcrAgentPoolCount -SubnetId $poolSubnetId -Arm $poolArmNew
        if ($poolMk.retried) { Write-Host "    the first create met Azure still removing the old pool's queue (QueueBeingDeleted) -- waited and created once more" }
        if (-not $poolMk.ok -and $poolMk.stage -in 'put', 'provision') { Write-PrereqRestNote $poolMk.reason }
        $poolState = "$((Get-PimArmAcrAgentPool -SubscriptionId $SubscriptionId -ResourceGroup $rg -Registry $acr -Name $AcrAgentPoolName -ErrorAsNull).properties.provisioningState)"
        $poolWhy = $(if ("$($poolMk.detail)".Trim()) { " Azure says: $($poolMk.detail)" } elseif (-not $poolMk.ok) { " ($($poolMk.reason))" } else { '' })
        if (-not "$poolState".Trim()) { throw "the ACR agent pool '$AcrAgentPoolName' was NOT created.$poolWhy Without it 'az acr build' cannot reach a private registry." }
        # rule 15: awaited to Succeeded (New-PimAcrBuildPoolIdle waits up to 1800 s); anything else is said, and the next run makes it again
        # PRIVATE-NO-TLS-INSPECT-1 point 3 of the item: the first thing to check is TLS inspection -- the pool's build agents fail
        # inside Microsoft's deployment with no reason given. Said in EVERY private install (traffic can also be forced through a
        # gateway or a proxy); only a 0.0.0.0/0 route to a firewall appliance words it as the firewall's doing
        $poolSnLabel = Get-PimTlsSubnetLabel -Subnet $poolSubnet; if (-not $poolSnLabel) { $poolSnLabel = "$PrivateEndpointSubnetName" }
        $poolTls = ' ' + (Get-PimTlsBuildPoolHint -ApplianceRoute ([bool](Get-PimTlsApplianceDefaultRoute -RouteTable $poolRt).appliance) -SubnetLabel $poolSnLabel)
        if ("$poolState".Trim() -ne 'Succeeded') { throw "the ACR agent pool '$AcrAgentPoolName' ended '$poolState', not Succeeded (waited up to 30 minutes).$poolWhy$poolTls Run the install again: a Failed pool is removed and made again." }
        # the pool is there and usable; one that could not be set back to its idle count (or reads back otherwise) is ONE
        # warning -- it is billed while it runs, and the updater's converge sets it to 0 on its next run
        if (-not $poolMk.ok -and $poolMk.stage -eq 'scale') { Write-Warning "    $(Get-PimAcrBuildPoolScaleUpLine -PoolName $AcrAgentPoolName -Reason $poolMk.reason)" }
        elseif (-not $poolMk.ok) { Write-Warning "    build pool '$AcrAgentPoolName': $($poolMk.reason) -- the updater's converge checks it on its next run" }
    } else {
        # BUILDPOOL-11G: a pool made before rule 11g (S1, always on) is made again at S2 / 0 (same subnet), only while no
        # build is queued or running; one left running is set back to 0 -- the same converge the nightly updater runs
        if (-not (Get-Command Invoke-PimAcrBuildPoolConverge -ErrorAction SilentlyContinue)) { . (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'engine\_shared\PIM-AcrBuild.ps1') }
        $poolArm = { param($m, $p, $b, $api) if ($null -ne $b) { Invoke-PimSetupArm -Method $m -Path $p -Body $b -ApiVersion $api } else { Invoke-PimSetupArm -Method $m -Path $p -ApiVersion $api -NotFoundOk } }
        $poolCv = Invoke-PimAcrBuildPoolConverge -SubscriptionId $SubscriptionId -ResourceGroup $rg -RegistryName $acr -PoolName $AcrAgentPoolName -Arm $poolArm
        if (-not $poolCv.ok) { Write-Warning "    $($poolCv.line)" } else { Write-Host "    $($poolCv.line)" }
    }
    Write-Host "    $AcrAgentPoolName ($poolState) -- pass -AcrAgentPool $AcrAgentPoolName to the build"
}
Write-Host "    $acr ($acrLogin)"

# ---- 5b. pull identity for the container apps -------------------------------
# WHY A USER-ASSIGNED IDENTITY, created HERE rather than in Setup-PimContainers.
# A container app cannot pull its own first image with its SYSTEM-assigned identity: that
# identity does not exist until the app is created, so it cannot hold AcrPull at the moment
# the very first pull happens. Setup-PimContainers solved that with the registry's ADMIN
# username/password -- but this script never enabled the admin account, so those credentials
# came back EMPTY and step 6 could not create anything.
# A USER-assigned identity has neither problem: it exists before any app, so it can hold
# AcrPull up front, and it leaves NO standing registry credential behind (operator decision
# 2026-08-09, chosen over enabling the ACR admin account). The apps still get their OWN
# system-assigned identity for SQL + Graph -- this one is for the registry pull ONLY.
# NAMING-PROGRAMME-1 (framework naming-standard.json role 'pull', 2026-12-12): a NEW install creates id-pim-pull. An EXISTING
# install keeps its id-pim-<token> (found here first, so a re-run never creates a second pull identity next to it); the
# programme's rename run moves it, never this script. Its ONLY right is AcrPull on this install's registry (below).
$uami = Get-PimPullIdentityName
foreach ($uamiCand in @(Get-PimInstallIdentityCandidates -Role pull -Token $Token)) {
    if ("$((Get-PimArmIdentity -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $uamiCand -ErrorAsNull).id)".Trim()) { $uami = $uamiCand; break }
}
Write-Host "[5b] pull identity ..." -ForegroundColor Yellow
try { [void](New-PimArmIdentity -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $uami -Location $Location) } catch { Write-PrereqRestNote $_.Exception.Message }
$uamiObj      = Get-PimArmIdentity -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $uami -ErrorAsNull
$uamiId       = "$($uamiObj.id)"
$uamiPrincipal= "$($uamiObj.properties.principalId)"
if (-not "$uamiId".Trim() -or -not "$uamiPrincipal".Trim()) {
    throw ("the pull identity '$uami' was NOT created in '$rg' -- see the failure printed immediately " +
           "above. Every container app pulls its image through this identity, so nothing can start " +
           "without it.")
}
# 🪤 AcrPull IS NOT OPTIONAL, AND ITS FAILURE IS SILENT. The guard used to be `if ($uamiPrincipal
# -and $acrId)` with the result discarded -- so a denied or unauthorised role assignment produced a
# perfectly green prereq, and the first symptom was every container app failing to pull its image
# with an authentication error pointing at the registry rather than at the missing grant.
$raOut = ''
try { [void](New-PimArmRoleAssignment -Scope $acrId -PrincipalId $uamiPrincipal -Role AcrPull -PrincipalType ServicePrincipal -SubscriptionId $SubscriptionId) }
catch { $raOut = "$($_.Exception.Message)" }
if ($raOut -and "$raOut" -notmatch 'already exists|RoleAssignmentExists') {
    throw ("could not grant AcrPull on '$acr' to '$uami': $raOut`n" +
           "Without it every container app fails to pull its image, and the error names the " +
           "registry rather than this grant.")
}
Write-Host "    $uami"
Write-Host "    $uamiId"
# published for the orchestrator (Invoke-PimDeployAll), like the SQL setup identity below: the name it then reads first
$global:PIM_PullIdentityName       = $uami
$global:PIM_PullIdentityResourceId = $uamiId

# ---- 6. SQL server + database, Entra-only ----------------------------------
# Skipped for hostingLocation=central-msp: an S5 managed tenant has NO store of its own, it
# uses the managing tenant's. Creating one here would quietly turn S5 into S6.
if ($SkipSql) {
    Write-Host "[6] sql ... SKIPPED (this environment uses a central store, by design)" -ForegroundColor DarkGray
} else {
    Write-Host "[6] sql server + database (Entra-only auth) ..." -ForegroundColor Yellow

    # ---- 6a. THE IDENTITY THAT ADMINISTERS SQL, AND WHY IT IS NOT THE DEPLOY SPN ----------------
    # 🔑 THE ENVIRONMENT MUST BE ABLE TO SET UP ITS OWN DATABASE, FROM INSIDE.
    # With publicNetworkAccess disabled (which a policy-restricted tenant requires, and which is
    # correct -- SQL needs no inbound path from the internet), a deploy host OUTSIDE the VNet has no
    # route to SQL at all. Making the deploy SPN the Entra admin therefore hands administration to
    # the one identity that cannot reach the server.
    #
    # A USER-ASSIGNED identity solves it the same way the pull identity solved the first-image
    # problem: it exists BEFORE any container app, so it can be the admin at server-creation time;
    # and it SURVIVES the app being deleted and recreated, unlike a system-assigned identity whose
    # principal is regenerated (measured 2026-09-11 -- that regeneration orphaned every contained
    # user and role assignment in a live environment).
    #
    # 🔒 SEPARATE FROM THE PULL IDENTITY, deliberately. id-pim-pull (id-pim-<token>) holds AcrPull and nothing
    # else; this one administers a database. Collapsing them would mean anything that can pull an
    # image can also administer SQL -- the exact least-privilege split the operator asked for.
    # 🔴 INTERNAL AND EXTERNAL ARE DIFFERENT DESIGNS HERE, AND CONFLATING THEM BREAKS EXTERNAL.
    # An EXTERNAL environment's SQL server keeps a public endpoint, so the deploy host CAN reach it
    # -- and it is the deploy host that creates the contained users and applies the schema today.
    # Handing the Entra admin to a managed identity there would take that ability away from the one
    # identity that uses it, while the in-cloud replacement does not exist yet: every external
    # deploy would break at the store step.
    # The takeover therefore happens ONLY where the in-cloud path is the one being used -- i.e.
    # where SQL is private and no deploy host has a route to it.
    $sqlUami = $null; $sqlUamiId = $null; $sqlUamiOid = $null; $sqlUamiCid = $null
    $deploySp = if ($signedIn) { $null } else { Get-PimGraphServicePrincipal -Id $AdminAppId -ErrorAsNull }
    if (-not $signedIn -and -not $deploySp -and "$global:PimSetupRestLastError".Trim()) { Write-PrereqRestNote $global:PimSetupRestLastError }
    $spOid  = if ($signedIn) { $signedIn.objectId } else { "$($deploySp.id)" }
    $deployWho = if ($signedIn) { "(signed-in user $($signedIn.userName))" } else { "$AdminAppId" }
    # ---- 6a-group. 2026-09-15 -- converge the Entra admin onto the SQL ADMIN GROUP ---------------------
    # 🔑 A single-principal admin could administer the database alone; every other identity that must --
    # the unattended updater's schema step, the Invardia Support app -- needed a contained
    # user made by that one principal, and an environment whose admin could not be used unattended was
    # stuck (both test tenants refused every release for two nights). A group holding all of them is the model on
    # public AND private SQL. Converged AFTER the server exists (a group admin is not a create-time option
    # here) and read back; the previous admin is always kept as a member.
    # 🪤 Graph may refuse the deploy identity (a customer's least-privilege deploy identity holds no group
    # rights). That is NOT fatal: the single-principal admin of earlier versions stays, and the exact
    # command to converge later with a privileged identity is printed. Any OTHER failure stops the run --
    # a half-moved admin is not a state to build on.
    $sqlAdminGroupOk = $false
    $sqlAdminGroupSkipped = ''
    $sqlAdminHolds = @()             # our identities that are in the group this server keeps as its administrator
    $sqlAdminGroupWaiting = $false   # G3a: the members are not 24 hours in the group yet, so the present administrator must stay
    function Invoke-PimPrereqSqlAdminGroup {
        param([object[]]$ExtraMembers)
        if ($SkipSqlAdminGroup) { $script:sqlAdminGroupSkipped = '-SkipSqlAdminGroup'; return }
        Write-Host "    [6a] sql admin GROUP '$SqlAdminGroupName' ..." -ForegroundColor Yellow
        # The SAME REST session as every other step (no az context): the deploy identity, or the signed-in person.
        $inv = [pscustomobject]@{ Graph = $prereqGraph; Arm = $prereqArm; TenantId = "$TenantId".Trim().ToLowerInvariant() }
        try { [void](Get-PimRestToken -Resource 'graph') }
        catch {
            $script:sqlAdminGroupSkipped = "no Graph/ARM token for the group step ($($_.Exception.Message))"
            Write-Warning "the SQL admin group step could not start: $($_.Exception.Message) -- the server keeps its current admin."
            return
        }
        $r = Invoke-PimSqlAdminGroupStep -Graph $inv.Graph -Arm $inv.Arm -TenantId $inv.TenantId -SubscriptionId $SubscriptionId `
                -ResourceGroup $rg -SqlServerName $sqlSrv -GroupName $SqlAdminGroupName -NoDiscovery -UpdateJobName $UpdateJobName `
                -SupportAppId $SupportAppId -RefuseIds @("$(if ($signedIn) { $signedIn.supportAppId })") -ExtraMembers $ExtraMembers -RunIdentityIds @("$spOid") -Mode converge
        Write-PimSqlAdminGroupReport -Result $r -Indent '         '
        if ($r.ok -and $r.waiting) { $script:sqlAdminGroupWaiting = $true; $script:sqlAdminGroupSkipped = "the SQL admin group takes over after $($r.waitUntil.AddSeconds(59).ToString('yyyy-MM-dd HH:mm')) UTC, when this is run again"; return }
        # NO-RIGHT-TAKEN-1 (3.1.118): an existing server keeps its administrator, so the group is not in charge there
        if ($r.ok -and -not $r.adminIsGroup) {
            $script:sqlAdminGroupSkipped = 'this SQL server keeps the administrator it has'
            # that administrator can be a group of the customer's own with one of our identities in it: then the database steps work
            $adminK = @(Get-PimArmSqlAdmins -SubscriptionId $SubscriptionId -ResourceGroup $rg -Server $sqlSrv) | Select-Object -First 1
            $script:sqlAdminHolds = @(foreach ($m in @($ExtraMembers)) { if ("$($adminK.sid)".Trim() -and (Test-PimSqlAdminMemberSide -Graph $inv.Graph -ObjectId "$($m.objectId)" -GroupId "$($adminK.sid)".Trim()) -eq $true) { "$($m.objectId)".Trim() } })
            return
        }
        if ($r.ok) { $script:sqlAdminGroupOk = $true; return }
        if ($r.permissionDenied) {
            $script:sqlAdminGroupSkipped = 'the deploy identity was refused by Microsoft Graph'
            Write-Warning ("the SQL admin group could not be converged with this deploy identity -- the server keeps its current admin. " +
                           "Converge it with an identity that holds the Graph group rights: tools/setup/Initialize-PimSqlAdminGroup.ps1 " +
                           "-SubscriptionId $SubscriptionId -ResourceGroup $rg -SqlServerName $sqlSrv -TenantId $TenantId -ClientId <app id> -CertThumbprint <thumbprint> -ReplaceAdministrator")
            return
        }
        if (@($r.unexpectedMembers).Count) { throw "$(@($r.problems) -join ' ')" }   # who is in the group, and how to go on
        if ($r.adminChanged -or $r.adminIsGroup) { throw "$(@($r.problems) -join ' ')" }   # the group is the administrator already: the text says what to do
        throw ("the SQL admin group '$SqlAdminGroupName' was NOT converged on $sqlSrv -- see [FAIL] above. The Entra admin is left " +
               "as it was; fix the cause and re-run (every step is idempotent).")
    }
    # SQLADMIN-SUPPORT-NEVER-1 (decision 2e3e8e43): the Invardia Support app is never a member of the SQL admin group and never the
    # server's administrator -- a deploy run as it takes the setup-identity shape (the database job administers the database)
    $sqlSupportApp = [bool]($signedIn -and "$($signedIn.supportAppId)".Trim())
    $sqlViaJob = [bool]($SqlPrivateEndpoint -or $SqlAdminViaJob -or $sqlSupportApp)
    if (-not $sqlViaJob -and -not $signedIn) {
        # review 2: the deploy application becomes the new server's administrator -- never the Invardia Support app, never one that cannot be read
        # (the service principal read above, whole: its tags and name)
        $rfP = Get-PimSetupAppSupportRefusal -Graph { param($Method, $Path, $Body) if ($deploySp) { return @{ value = @($deploySp) } }; throw "its service principal could not be read $global:PimSetupRestLastError" } -AppId $AdminAppId -SupportAppId "$SupportAppId"
        # 3.1.99 (review 3): one that cannot be READ is refused only when a NEW server would get it as its administrator
        if ($rfP.refuse -and ($rfP.checked -or -not "$((Get-PimArmSqlServer -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $sqlSrv -ErrorAsNull).id)".Trim())) { throw "REFUSED (the SQL server was not created): $($rfP.reason)" }
    }
    if (-not $sqlViaJob) {
        Write-Host "    [6a] sql admin: the DEPLOY SPN at create, then the SQL admin group (external/public SQL)" -ForegroundColor Yellow
        $spName = if ($signedIn) { $signedIn.userName } else { "$($deploySp.displayName)" }
        $sqlId = "$((Get-PimArmSqlServer -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $sqlSrv -ErrorAsNull).id)"
        if (-not $sqlId) {
            # Entra-only authentication with the deploy identity as the create-time Entra admin (az sql server create
            # --enable-ad-only-auth --external-admin-*), TLS 1.2 minimum as the CLI set it.
            # APP-IDENTITY INSTALL (2026-10-21): a signed-in APPLICATION (the Invardia Support app) is an 'Application' admin
            # named by its client id -- never 'User' (Get-PimSignedInSqlCreateAdmin); the group step below takes it over.
            $ca0 = if ($signedIn) { Get-PimSignedInSqlCreateAdmin -SignedIn $signedIn } else { @{ principalType = 'Application'; login = "$spName"; sid = "$spOid" } }
            $sqlProps = @{ minimalTlsVersion = '1.2'
                           administrators = @{ administratorType = 'ActiveDirectory'; azureADOnlyAuthentication = $true
                                               principalType = $ca0.principalType; login = "$($ca0.login)"; sid = "$($ca0.sid)"; tenantId = "$TenantId" } }
            # §94 (live 2026-10-03): 'West Europe is not accepting creation of new SQL servers' for a sponsorship
            # subscription -- the run went on and failed at the admin GROUP, which then took the blame. Stop HERE.
            try { [void](New-PimArmSqlServer -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $sqlSrv -Location $Location -Properties $sqlProps) }
            catch { throw ("could NOT create the SQL server '$sqlSrv' in '$Location' ($($_.Exception.Message); " +
                                        "'RegionDoesNotAllowProvisioning' means the region refuses new SQL servers for this subscription: deploy with another -Location).") }
        }
        # The deploy identity stays able to administer the database through the group FOR THE LENGTH OF THE INSTALL -- it
        # is what creates the contained users and applies the schema from this host on public SQL; Invoke-PimDeployAll
        # takes it out again at the end (PIM 100.156 B, framework 12.23 P5). The pull identity id-pim-pull (id-pim-<token>) is
        # NOT a member any more: it only pulls the image.
        Invoke-PimPrereqSqlAdminGroup -ExtraMembers @(
            [pscustomobject]@{ objectId = "$spOid".Trim();         label = "deploy identity $deployWho" })
        if ($sqlAdminGroupWaiting) {
            # The present administrator stays for the wait. When that is not who runs this, the next steps cannot work in the database: stop
            # here, before a caller (Convert-PimToPrivate, a new deployment) takes anything down.
            $adminW = @(Get-PimArmSqlAdmins -SubscriptionId $SubscriptionId -ResourceGroup $rg -Server $sqlSrv) | Select-Object -First 1
            if ("$($adminW.sid)".Trim() -notin @(@("$spOid".Trim(), $(if (-not $signedIn) { "$AdminAppId".Trim() })) | Where-Object { $_ })) {
                throw ("STOPPED, the SQL administrator was not changed: $sqlAdminGroupSkipped. Until then '$(if ("$($adminW.login)".Trim()) { "$($adminW.login)".Trim() } else { 'the present administrator' })' stays the administrator of $sqlSrv " +
                       "and everything keeps working. The rest of this setup works inside the database and needs the group. Run the same command again after that time.")
            }
        } elseif (-not $sqlAdminGroupOk -and $sqlId) {
            # NO-RIGHT-TAKEN-1 (3.1.118): a server in use keeps its administrator. The next steps work in the database as who runs this, so
            # that must be possible with the administrator it has. If not: stop HERE, before a caller (Convert-PimToPrivate) takes the apps down.
            $adminK2 = @(Get-PimArmSqlAdmins -SubscriptionId $SubscriptionId -ResourceGroup $rg -Server $sqlSrv) | Select-Object -First 1
            $keptBy = if ("$($adminK2.login)".Trim()) { "$($adminK2.login)".Trim() } else { 'the present administrator' }
            $reach = Test-PimSqlAdminReach -Graph $prereqGraph -Admin $adminK2 -ObjectId "$spOid" -WhoIds @("$(if (-not $signedIn) { $AdminAppId })")
            if ($reach -eq $true) { Write-Host "         Entra admin verified: '$keptBy' stays, and $deployWho can work in the database with it" }
            elseif ($null -eq $reach -and $keptBy -ieq "$SqlAdminGroupName".Trim()) {
                Write-Warning "         the Entra admin is the SQL admin group '$SqlAdminGroupName' -- kept; its members were NOT verified by this run ($sqlAdminGroupSkipped)."
            } else {
                throw ("STOPPED, the SQL administrator was not changed: '$keptBy' stays the administrator of $sqlSrv and everything keeps working. " +
                       "The rest of this setup works inside the database as $deployWho, and $(if ($null -eq $reach) { 'it could not be read whether that identity is' } else { 'that identity is not' }) in '$keptBy'. " +
                       "If '$keptBy' is a group, add that identity to it and run the same command again. " +
                       "To make the group '$SqlAdminGroupName' the administrator instead, run Initialize-PimSqlAdminGroup.ps1 with -ReplaceAdministrator.")
            }
        }
    } else {

    # NAMING-PROGRAMME-1 (role 'sqlsetup', 2026-12-12): a NEW private-SQL install creates id-pim-sqlsetup; an EXISTING one
    # keeps its id-pim-sql-<token> (found first -- never a second setup identity next to it; the rename run moves it).
    $sqlUami = Get-PimSqlSetupIdentityName
    foreach ($sqlCand in @(Get-PimInstallIdentityCandidates -Role sqlsetup -Token $Token)) {
        if ("$((Get-PimArmIdentity -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $sqlCand -ErrorAsNull).id)".Trim()) { $sqlUami = $sqlCand; break }
    }
    Write-Host "    [6a] sql admin identity $sqlUami ($(if ($SqlPrivateEndpoint) { 'private SQL' } else { 'the database job administers the database' }) -- the environment administers itself)" -ForegroundColor Yellow
    try { [void](New-PimArmIdentity -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $sqlUami -Location $Location) } catch { Write-PrereqRestNote $_.Exception.Message }
    $sqlUamiObj  = Get-PimArmIdentity -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $sqlUami -ErrorAsNull
    $sqlUamiId   = "$($sqlUamiObj.id)"
    $sqlUamiOid  = "$($sqlUamiObj.properties.principalId)"
    $sqlUamiCid  = "$($sqlUamiObj.properties.clientId)"
    if (-not "$sqlUamiOid".Trim() -or -not "$sqlUamiCid".Trim()) {
        throw ("the SQL admin identity '$sqlUami' was NOT created in '$rg' -- see the failure above. " +
               "Without it the environment cannot administer its own database and SQL would have to " +
               "be opened to the deploy host instead.")
    }
    Write-Host "         principal $sqlUamiOid  client $sqlUamiCid"

    $sqlId = "$((Get-PimArmSqlServer -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $sqlSrv -ErrorAsNull).id)"
    if (-not $sqlId) {
        # 🪤 AZURE SQL ALLOWS EXACTLY ONE ENTRA ADMIN. Naming the identity here means the deploy SPN
        # is NOT an admin -- by design. Everything that administers this database runs inside the
        # VNet on this identity; nothing outside needs, or gets, a way in.
        $sqlProps = @{ minimalTlsVersion = '1.2'
                       administrators = @{ administratorType = 'ActiveDirectory'; azureADOnlyAuthentication = $true
                                           principalType = 'Application'; login = "$sqlUami"; sid = "$sqlUamiOid"; tenantId = "$TenantId" } }
        # PRIVATE STAYS PRIVATE (INSTALL-1 item 5): created with no public endpoint at all -- never public for a moment
        if ($SqlPublicAccessDisabled) { $sqlProps['publicNetworkAccess'] = 'Disabled' }
        try { [void](New-PimArmSqlServer -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $sqlSrv -Location $Location -Properties $sqlProps) }
        catch { throw ("could NOT create the SQL server '$sqlSrv' in '$Location' ($($_.Exception.Message); " +
                                    "'RegionDoesNotAllowProvisioning' means the region refuses new SQL servers for this subscription: deploy with another -Location).") }
    }
    # The SQL identity MUST be a member: the in-cloud bootstrap job administers the database as it.
    # PIM 100.156 B: the pull identity id-pim-pull (id-pim-<token>) is NOT a member (it only pulls the image).
    $sqlExtra = @([pscustomobject]@{ objectId = "$sqlUamiOid".Trim(); label = "SQL identity $sqlUami" })
    # review 1: -SqlAdminViaJob is set only when the deploy runs as the Support app (signed in, or its certificate in an MSP build)
    if (-not $sqlSupportApp -and -not $SqlAdminViaJob) { $sqlExtra += [pscustomobject]@{ objectId = "$spOid".Trim(); label = "deploy identity $deployWho" } }
    Invoke-PimPrereqSqlAdminGroup -ExtraMembers $sqlExtra
    $admin0        = @(Get-PimArmSqlAdmins -SubscriptionId $SubscriptionId -ResourceGroup $rg -Server $sqlSrv) | Select-Object -First 1
    $adminNowSid   = "$($admin0.sid)".Trim()
    $adminNowLogin = "$($admin0.login)".Trim()
    if ($sqlAdminGroupOk) {
        Write-Host "         Entra admin verified: the SQL admin group '$SqlAdminGroupName' (holds $sqlUami)"
    } elseif ($adminNowLogin -and $adminNowLogin -ieq "$SqlAdminGroupName".Trim()) {
        # 🔴 NEVER MOVE A GROUP ADMIN BACK TO THE IDENTITY. The group was converged earlier (by a
        # privileged identity) and this run simply could not read its members -- moving the admin to the
        # UAMI here would remove the updater and the Invardia Support app from the database.
        Write-Warning "         the Entra admin is the SQL admin group '$SqlAdminGroupName' -- kept; its members were NOT verified by this run ($sqlAdminGroupSkipped)."
    } elseif ($sqlAdminGroupWaiting -and $adminNowSid -ine "$sqlUamiOid".Trim()) {
        # The wait keeps the present administrator. Taking the administration over for the setup identity here would lock out, at once,
        # everybody who reaches the database through it. The database job needs that identity, so the run stops and goes on after the wait.
        throw ("STOPPED, the SQL administrator was not changed: $sqlAdminGroupSkipped. Until then '$(if ($adminNowLogin) { $adminNowLogin } else { 'the present administrator' })' stays the administrator of $sqlSrv " +
               "and everything keeps working. The rest of this setup works inside the database and needs the group. Run the same command again after that time.")
    } else {
        # Legacy single-principal design (no group rights, or -SkipSqlAdminGroup): the SQL identity is the admin.
        $sqlAdminInside = [bool](@($sqlAdminHolds) -contains "$sqlUamiOid".Trim())
        if ($adminNowSid -ne "$sqlUamiOid".Trim() -and -not $sqlAdminInside) {
            # a new server (no database yet) gets the setup identity as its administrator; one whose databases cannot be read counts as in use
            $srvArm = "/subscriptions/$SubscriptionId/resourceGroups/$rg/providers/Microsoft.Sql/servers/$sqlSrv"
            $sqlInUse = [bool](Get-PimSqlAdminMoveWait -Arm $prereqArm -ServerPath $srvArm -GroupId '' -MembersChange $true).until
            # NO-RIGHT-TAKEN-1 (3.1.118): a server has one administrator, so setting ours would take the right from the one there. Setup never does.
            if ($sqlInUse -and $adminNowSid) {
                throw ("STOPPED, the SQL administrator was not changed: '$(if ($adminNowLogin) { $adminNowLogin } else { $adminNowSid })' stays the administrator of $sqlSrv and everything keeps working. " +
                       "The rest of this setup works inside the database as $sqlUami. If '$(if ($adminNowLogin) { $adminNowLogin } else { $adminNowSid })' is a group, add $sqlUami to it and run the same command again. " +
                       "To make the group '$SqlAdminGroupName' the administrator instead, run Initialize-PimSqlAdminGroup.ps1 with -ReplaceAdministrator.")
            }
            Write-Host "         the Entra admin of the new server: $sqlUami$(if ($adminNowSid) { " (was '$adminNowLogin' $adminNowSid)" })"
            try { Set-PimArmSqlAdmin -SubscriptionId $SubscriptionId -ResourceGroup $rg -Server $sqlSrv -Login $sqlUami -ObjectId $sqlUamiOid -TenantId $TenantId } catch { Write-Verbose "ad-admin: $($_.Exception.Message)" }
            $adminNowSid = "$((@(Get-PimArmSqlAdmins -SubscriptionId $SubscriptionId -ResourceGroup $rg -Server $sqlSrv) | Select-Object -First 1).sid)".Trim()
        }
        if ($adminNowSid -ne "$sqlUamiOid".Trim() -and -not $sqlAdminInside) {
            throw ("the SQL Entra admin is '$adminNowSid', not '$sqlUamiOid' ($sqlUami) or the SQL admin group. Nothing inside the " +
                   "environment could then create database users, and the deploy does not connect to SQL " +
                   "at all by design -- so this must be right before anything else runs.")
        }
        if ($sqlAdminInside) { Write-Host "         Entra admin verified: '$adminNowLogin' stays, and $sqlUami is in it" } else { Write-Host "         Entra admin verified: $sqlUami (single-principal admin: $sqlAdminGroupSkipped)" }
        $ckA = Confirm-PimSqlAdminAfterMove -Arm $prereqArm -SubscriptionId $SubscriptionId -ResourceGroup $rg -SqlServerName $sqlSrv -Who $sqlUami -Moved $false
        if ($ckA.note) { Write-Host "         $($ckA.note)" -ForegroundColor Yellow }
        if ($ckA.problem) { throw $ckA.problem }
    }
    }   # end of the private-SQL branch
    # SECPACK-SQL-AUDIT (owner 2026-10-23 "SQL auditing at install"): the server audits its security events to THIS install's
    # workspace, kept 90 days -- what the security pack says. One converge (engine/_shared/PIM-SqlAudit.ps1), the updater runs
    # the same on existing installs. Never fatal: a refusal is printed and the next update tries again.
    Write-Host "    [6b] SQL auditing -> $law (security events, 90 days)" -ForegroundColor Yellow
    $sqlAud = Invoke-PimSqlAuditConverge -SubscriptionId $SubscriptionId -ResourceGroup $rg -SqlServer $sqlSrv -Workspace $law -Arm $prereqArm
    foreach ($l in @($sqlAud.lines)) { Write-Host "         $($l.text)" -ForegroundColor $(switch ($l.level) { 'changed' { 'Green' } 'warn' { 'Yellow' } default { 'DarkGray' } }) }
    # 100.37 (owner 2026-10-09): a Standard database is CREATED with a 250 GB max size (a tier raise later does not grow it
    # by itself -- an S2 with Basic's 2 GB limit filled up and every write failed "has reached its size quota").
    # Never Basic (owner 2026-10-09; the product tier is S3 since 2026-10-12): a -SqlServiceObjective Basic is created at the
    # product tier, and said.
    if ("$SqlServiceObjective" -match '^(?i)basic$') { Write-Warning "    -SqlServiceObjective Basic is below PIM's minimum -- the database is created as $sqlTierDefault (100.37 / 100.114)"; $SqlServiceObjective = $sqlTierDefault; $sqlTierChosen = '' }
    # A Standard tier BELOW the product tier that the installer NAMED is a customer decision: created at that tier and
    # pinned (pim-sql-tier-pin), so the plan below and every update leave it there. Nothing else in the product writes a pin.
    $createTags = @{ purpose = 'automateit'; estate = "$Token" }
    $sqlRank = { param($s) if ("$s" -match '^(?i)S(\d+)$') { return [int]$Matches[1] }; return -1 }
    if ($sqlTierChosen -and (& $sqlRank $sqlTierChosen) -ge 0 -and (& $sqlRank $sqlTierChosen) -lt (& $sqlRank $sqlTierDefault)) {
        $createTags['pim-sql-tier-pin'] = $sqlTierChosen.ToUpperInvariant()
        Write-Host "    SQL database ${sqlDb}: -SqlServiceObjective $($sqlTierChosen.ToUpperInvariant()) is below the product tier $sqlTierDefault -- a NEW database is created at $($sqlTierChosen.ToUpperInvariant()) and pinned (tag pim-sql-tier-pin), so updates keep it there"
    }
    # The DTU sku of an objective as ARM takes it (S0..S12 Standard, P1.. Premium, Basic); any other objective by name only.
    $dbSku = { param([string]$So) $t = if ($So -match '^(?i)S\d+$') { 'Standard' } elseif ($So -match '^(?i)P\d+$') { 'Premium' } elseif ($So -match '^(?i)Basic$') { 'Basic' } else { '' }
               if ($t) { @{ name = $So; tier = $t } } else { @{ name = $So } } }
    # The read the plan works from (az sql db show: so / pool / max / tags), $null when the database cannot be read.
    $readDb = {
        $d = Get-PimArmSqlDb -SubscriptionId $SubscriptionId -ResourceGroup $rg -Server $sqlSrv -Name $sqlDb -ErrorAsNull
        if (-not $d) { return $null }
        [pscustomobject]@{ so = (Resolve-PimSqlServiceObjective -Database $d); pool = $(if ("$($d.properties.elasticPoolId)".Trim()) { ("$($d.properties.elasticPoolId)" -split '/')[-1] } else { '' })
                           max = $d.properties.maxSizeBytes; tags = $d.tags; status = "$($d.properties.status)" } }
    $createMax = @{}; if ("$SqlServiceObjective" -match '^(?i)S\d+$') { $createMax = @{ maxSizeBytes = (Get-PimSqlDefaultMaxSizeBytes) } }   # 250 GB
    # Created ONLY when absent: an existing database keeps its tier and size here -- the plan below is the one place that
    # changes them (raise only, never on a pinned database, never lowered).
    if (-not (& $readDb)) {
        try { [void](Set-PimArmSqlDb -SubscriptionId $SubscriptionId -ResourceGroup $rg -Server $sqlSrv -Name $sqlDb -Create -Sku (& $dbSku $SqlServiceObjective) -Properties $createMax -Tags $createTags) }
        catch { Write-PrereqRestNote $_.Exception.Message }
    }
    # 100.31 / 100.37 -- an EXISTING database's tier, max size and tier pin are read
    # back: below the product tier -> S3 (never on a 'pim-sql-tier-pin' database -- a pin below it is SAID, not changed),
    # every Standard database gets the 250 GB max size (Get-PimSqlTierPlan; never lowered; owner 2026-10-12: PIM's
    # database is S3 at every install, every edition).
    $dbCur = & $readDb
    $dbPin = $null; if ($dbCur -and $dbCur.tags -and $dbCur.tags.PSObject.Properties['pim-sql-tier-pin']) { $dbPin = "$($dbCur.tags.'pim-sql-tier-pin')" }
    $tier = Get-PimSqlTierPlan -Current "$($dbCur.so)" -ElasticPool "$($dbCur.pool)" -CurrentMaxSizeBytes $dbCur.max -Pin $dbPin
    if ($tier.action -eq 'raise' -or $tier.maxSizeAction -eq 'set') {
        Write-Host "    SQL database ${sqlDb}: $($tier.reason)"
        $updSku = $null; $updProps = @{}
        if ($tier.action -eq 'raise') { $updSku = & $dbSku $tier.target }
        if ($tier.maxSizeAction -eq 'set') { $updProps['maxSizeBytes'] = [int64]$tier.maxSizeBytes }
        try { [void](Set-PimArmSqlDb -SubscriptionId $SubscriptionId -ResourceGroup $rg -Server $sqlSrv -Name $sqlDb -Sku $updSku -Properties $updProps) } catch { Write-Verbose "sql db update: $($_.Exception.Message)" }
        # A GET right after a tier change can answer 404 for a few seconds while the scale runs: read back with a short retry.
        $after = $null
        for ($rb = 0; $rb -lt 6 -and -not $after; $rb++) { $after = & $readDb; if (-not $after) { Start-Sleep -Seconds 10 } }
        $gb = { param($b) if ("$b" -match '^\d+$') { '{0:N0} GB' -f ([int64]$b / 1GB) } else { 'unknown' } }
        Write-Host ("    SQL database {0}: {1}, max size {2} -> {3} (read back)" -f $sqlDb, "$($after.so)", (& $gb $dbCur.max), (& $gb $after.max))
        if ($tier.action -eq 'raise' -and "$($after.so)" -ne $tier.target) { Write-Warning "    the database is '$($after.so)' after the raise to $($tier.target) (a tier change can take minutes; the updater raises it again on its next run)" }
        if ($tier.maxSizeAction -eq 'set' -and -not ("$($after.max)" -match '^\d+$' -and [int64]$after.max -ge [int64]$tier.maxSizeBytes)) { Write-Warning "    the max size did not read back as 250 GB -- the updater sets it again on its next run" }
    } else { Write-Host "    SQL database ${sqlDb}: $($tier.reason)" -ForegroundColor DarkGray }
    $global:LASTEXITCODE = 0
    # ACA reaches SQL from inside the VNet; allow Azure services + this host for setup/tests.
    # PRIVATE STAYS PRIVATE (INSTALL-1 item 5): -SqlPublicAccessDisabled writes NO firewall rule at all.
    if ($SqlPublicAccessDisabled) { Write-Host "    firewall: none -- the server has no public endpoint (-SqlPublicAccessDisabled); the route is the private endpoint" -ForegroundColor DarkGray }
    if (-not $SqlPublicAccessDisabled) {
    try { [void](Set-PimArmSqlFirewallRule -SubscriptionId $SubscriptionId -ResourceGroup $rg -Server $sqlSrv -Name AllowAzureServices -StartIp '0.0.0.0' -EndIp '0.0.0.0') } catch { Write-Verbose "firewall AllowAzureServices: $($_.Exception.Message)" }
    try {
        # IMP-49 t: say WHERE the address comes from. It used to ask a third-party web service
        # silently; an operator (or a customer's security review) is entitled to know that.
        $myIp = "$SetupHostIp".Trim()
        if ($myIp) { Write-Host "    setup host IP: $myIp (from -SetupHostIp; no external lookup)" }
        else {
            $myIp = "$((Invoke-RestMethod -Uri 'https://api.ipify.org?format=json' -TimeoutSec 20).ip)".Trim()
            Write-Host "    setup host IP: $myIp -- read from https://api.ipify.org (a third-party service; pass -SetupHostIp to skip the lookup)"
        }
        if ($myIp -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { throw "not an IPv4 address: '$myIp'" }
        # SETUP-GAVE-IT-1: a rule that is there with another address belongs to somebody else and is not overwritten; not readable = the same
        $hostNow = ''; $hostRead = $false
        try { $hostNow = "$((Get-PimArmSqlFirewallRule -SubscriptionId $SubscriptionId -ResourceGroup $rg -Server $sqlSrv -Name AllowSetupHost).properties.startIpAddress)".Trim(); $hostRead = $true } catch { Write-Verbose "firewall AllowSetupHost read: $($_.Exception.Message)" }
        if (-not $hostRead) { Write-Warning "    'AllowSetupHost' could not be read on $sqlSrv -- it is left as it is; if a database step is refused, run the same command again" }
        elseif ($hostNow -and $hostNow -ne $myIp -and -not (Test-PimSetupHostRuleOurs -SubscriptionId $SubscriptionId -Server $sqlSrv -Ip $hostNow)) { Write-Warning "    'AllowSetupHost' on $sqlSrv is there for another address ($hostNow) -- it is left as it is. If a database step is refused and nobody uses it: Azure portal > SQL servers > $sqlSrv > Networking > Firewall rules, delete it and run the same command again" }
        elseif ($hostNow -ne $myIp) { [void](Set-PimSetupHostRuleNote -SubscriptionId $SubscriptionId -Server $sqlSrv -Ip $myIp -OldIp $hostNow); try { [void](Set-PimArmSqlFirewallRule -SubscriptionId $SubscriptionId -ResourceGroup $rg -Server $sqlSrv -Name AllowSetupHost -StartIp $myIp -EndIp $myIp) } catch { Write-Verbose "firewall AllowSetupHost: $($_.Exception.Message)" } }
        if ($hostRead -and $hostNow -eq $myIp -and -not (Test-PimSetupHostRuleOurs -SubscriptionId $SubscriptionId -Server $sqlSrv -Ip $myIp)) { Write-Warning "    'AllowSetupHost' ($myIp) was already on $sqlSrv before this run -- it is used and it stays. If nobody needs it afterwards: Azure portal > SQL servers > $sqlSrv > Networking > Firewall rules, delete it" }
        elseif ($hostRead -and (-not $hostNow -or (Test-PimSetupHostRuleOurs -SubscriptionId $SubscriptionId -Server $sqlSrv -Ip $hostNow))) { Write-Host ("    'AllowSetupHost' ($myIp) is the SETUP WINDOW for this deploy, not a standing grant: Invoke-PimDeployAll " +
                    "removes it at the end of its run. Standalone, remove it when done: Azure portal > SQL servers > $sqlSrv > " +
                    "Networking > Firewall rules, delete 'AllowSetupHost'. The database is not ready here: the run that removes the rule writes both steps to PIM's audit log") -ForegroundColor DarkGray }
    } catch { Write-Warning "    could not add a setup-host firewall rule: $($_.Exception.Message)" }
    }   # end: firewall rules only for a server with a public endpoint
    # Applied on EVERY run, not just at create: the policy is a property of an existing server, and
    # an environment that was built before this parameter existed must be able to acquire it by
    # re-running the (idempotent) prereq step rather than by a remembered manual command.
    if ($SqlConnectionPolicy -ne 'Default') {
        $curPol = Get-PimArmSqlConnectionPolicy -SubscriptionId $SubscriptionId -ResourceGroup $rg -Server $sqlSrv
        if ("$curPol".Trim() -ieq $SqlConnectionPolicy) {
            Write-Host "    connection policy already '$SqlConnectionPolicy'"
        } else {
            try { Set-PimArmSqlConnectionPolicy -SubscriptionId $SubscriptionId -ResourceGroup $rg -Server $sqlSrv -ConnectionType $SqlConnectionPolicy } catch { Write-Verbose "conn-policy: $($_.Exception.Message)" }
            # Read it back. A connection policy that silently failed to apply looks identical to one
            # that applied, right up until the first connection hangs behind a firewall.
            $newPol = Get-PimArmSqlConnectionPolicy -SubscriptionId $SubscriptionId -ResourceGroup $rg -Server $sqlSrv
            if ("$newPol".Trim() -ieq $SqlConnectionPolicy) { Write-Host "    connection policy '$curPol' -> '$SqlConnectionPolicy'" }
            else { Write-Warning "    connection policy is still '$newPol', wanted '$SqlConnectionPolicy' -- behind a firewall that allows only 1433, connections will hang after authenticating." }
        }
    }
    # ---- 6b. PRIVATE ENDPOINT FOR SQL ----------------------------------------------------------
    # 🔑 SQL IS PaaS -- IT IS NOT IN THE VNET. Turning publicNetworkAccess off does not make it
    # reachable privately; it makes it reachable from NOWHERE until an endpoint exists. This is what
    # gives the container apps a path to their own database with nothing public anywhere.
    # Same shape as the ACR endpoint above, including the DNS zone group: the zone must carry the
    # record the client actually resolves, and a hand-built A record is how that gets missed.
    if ($SqlPrivateEndpoint) {
        Write-Host "    [6b] private endpoint for $sqlSrv ..." -ForegroundColor Yellow
        $peSubnet = $PrivateEndpointSubnetName
        $peSubnetId = "$((Get-PimArmSubnet -SubscriptionId $SubscriptionId -ResourceGroup $vnetRg -VnetName $vnet -Name $peSubnet -ErrorAsNull).id)"
        if (-not "$peSubnetId".Trim()) {
            if (-not "$PrivateEndpointSubnetAddressPrefix".Trim()) {
                throw ("-SqlPrivateEndpoint needs a subnet for it, and '$peSubnet' does not exist. The ACA " +
                       "subnet cannot be used (delegated to Microsoft.App/environments). Pass " +
                       "-PrivateEndpointSubnetAddressPrefix <cidr inside $vnetCidr>.")
            }
            try { [void](Set-PimArmSubnet -SubscriptionId $SubscriptionId -ResourceGroup $vnetRg -VnetName $vnet -Name $peSubnet -AddressPrefix $PrivateEndpointSubnetAddressPrefix) } catch { Write-Verbose "pe subnet: $($_.Exception.Message)" }
            $peSubnetId = "$((Get-PimArmSubnet -SubscriptionId $SubscriptionId -ResourceGroup $vnetRg -VnetName $vnet -Name $peSubnet -ErrorAsNull).id)"
            if (-not "$peSubnetId".Trim()) { throw "could not create the private-endpoint subnet '$peSubnet'." }
        }
        $sqlSrvId = "$((Get-PimArmSqlServer -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $sqlSrv -ErrorAsNull).id)"
        $peName = "pe-$sqlSrv"
        $peId = "$((Get-PimArmPrivateEndpoint -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $peName -ErrorAsNull).id)"
        if (-not "$peId".Trim()) {
            $peLoc = "$((Get-PimArmVnet -SubscriptionId $SubscriptionId -ResourceGroup $vnetRg -Name $vnet -ErrorAsNull).location)"; if (-not $peLoc) { $peLoc = $Location }
            try { [void](New-PimArmPrivateEndpoint -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $peName -Location $peLoc -SubnetId $peSubnetId -TargetResourceId $sqlSrvId -GroupId sqlServer -ConnectionName sql) }
            catch { Write-PrereqRestNote $_.Exception.Message }
            $peId = "$((Get-PimArmPrivateEndpoint -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $peName -ErrorAsNull).id)"
            if (-not "$peId".Trim()) { throw "the private endpoint '$peName' was NOT created -- see the failure above. Without it '$sqlSrv' is reachable from nowhere." }
        }
        $dnsRg2 = $(if ("$PrivateDnsResourceGroup".Trim()) { $PrivateDnsResourceGroup } else { $rg })
        # INSTALL-1 item 5: found or made (and linked) here -- or the customer's central zone, only read
        $zr2 = Resolve-PrereqPrivatelinkZone -Zone 'privatelink.database.windows.net' -OwnResourceGroup $dnsRg2
        $zoneId2 = $zr2.id
        try { Set-PimArmPrivateDnsZoneGroup -SubscriptionId $SubscriptionId -ResourceGroup $rg -EndpointName $peName -Name zg -ZoneId $zoneId2 -ConfigName sql } catch { Write-Verbose "zone group: $($_.Exception.Message)" }
        $recs2 = @(Get-PimArmPrivateDnsARecords -SubscriptionId $zr2.sub -ResourceGroup $zr2.rg -ZoneName 'privatelink.database.windows.net' -ErrorAsNull | ForEach-Object { "$($_.name)" } | Where-Object { $_ })
        Write-Host ("         privatelink.database.windows.net in $($zr2.rg) -- {0} record(s): {1}" -f $recs2.Count, ($recs2 -join ', '))
        if (-not $recs2.Count) { Write-Warning "         no A record yet -- the zone group may still be settling; re-run to confirm." }
        # PRIVATE STAYS PRIVATE (INSTALL-1 item 5): an EXISTING server (created before, public) loses its public endpoint here,
        # only now that its private endpoint exists -- read back.
        if ($SqlPublicAccessDisabled) {
            $pnaNow = "$((Get-PimArmSqlServer -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $sqlSrv -ErrorAsNull).properties.publicNetworkAccess)".Trim()
            if ($pnaNow -ne 'Disabled') {
                try { [void](Update-PimArmSqlServer -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $sqlSrv -Properties @{ publicNetworkAccess = 'Disabled' }) } catch { Write-PrereqRestNote $_.Exception.Message }
                $pnaNow = "$((Get-PimArmSqlServer -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $sqlSrv -ErrorAsNull).properties.publicNetworkAccess)".Trim()
                if ($pnaNow -ne 'Disabled') { throw "the SQL server '$sqlSrv' still has public network access '$pnaNow' -- a private install stays private: an Azure Policy may govern Microsoft.Sql/servers/publicNetworkAccess." }
            }
            Write-Host "         public network access: Disabled (read back)"
        }
    }

    $fqdn = "$((Get-PimArmSqlServer -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $sqlSrv -ErrorAsNull).properties.fullyQualifiedDomainName)"
    Write-Host "    $sqlSrv / $sqlDb ($fqdn)"
    if ($sqlUami) {
        Write-Host "    sql admin identity : $sqlUami (client $sqlUamiCid) -- the environment administers its own database" -ForegroundColor Green
        # HAND IT TO THE CALLER. Setup-PimContainers needs the resource id (to attach the identity
        # to the bootstrap job) and the client id (so the job asks IMDS for THIS identity rather
        # than the system one, which has no database rights). Published rather than re-derived, so
        # the two halves cannot disagree about which identity administers the database.
        $global:PIM_SqlAdminIdentityResourceId = $sqlUamiId
        $global:PIM_SqlAdminIdentityClientId   = $sqlUamiCid
    }
}

# ---- 7. VERIFY by reading back, never by trusting the create calls ----------
Write-Host ""
Write-Host "=== VERIFY ===" -ForegroundColor Cyan
$ok = $true
function Chk($label, $cond, $detail) {
    if ($cond) { Write-Host ("  {0,-22}: {1}" -f $label, $detail) }
    else { Write-Host ("  {0,-22}: MISSING" -f $label) -ForegroundColor Red; $script:ok = $false }
}
$vnetOk   = "$(@((Get-PimArmVnet -SubscriptionId $SubscriptionId -ResourceGroup $vnetRg -Name $vnet -ErrorAsNull).properties.addressSpace.addressPrefixes)[0])"
$snOk     = "$(@((Get-PimArmSubnet -SubscriptionId $SubscriptionId -ResourceGroup $vnetRg -VnetName $vnet -Name $subnet -ErrorAsNull).properties.delegations)[0].properties.serviceName)"
$lawOk    = "$((Get-PimArmLogAnalytics -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $law -ErrorAsNull).properties.customerId)"
$acrOk    = "$((Get-PimArmAcr -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $acr -ErrorAsNull).properties.loginServer)"
Chk 'vnet'          ([bool]$vnetOk) $vnetOk
Chk 'aca subnet'    ($snOk -eq 'Microsoft.App/environments') "$subnetCidr delegated to $snOk"
Chk 'log analytics' ([bool]$lawOk)  $law
Chk 'acr'           ([bool]$acrOk)  $acrOk
# Verify the ROLE, not just the identity: an identity without AcrPull looks identical to a
# working one right up until the first image pull fails.
$uamiOk = "$((Get-PimArmIdentity -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $uami -ErrorAsNull).id)"
$pullOk = $null
if ($uamiPrincipal -and $acrId) {
    try { $pullOk = "$((@(Get-PimArmRoleAssignments -Scope $acrId -PrincipalId $uamiPrincipal -Role AcrPull -SubscriptionId $SubscriptionId) | Select-Object -First 1).roleDefinitionName)" } catch { $pullOk = $null }
}
Chk 'pull identity'  ([bool]$uamiOk) $uami
Chk 'acrpull grant'  ($pullOk -eq 'AcrPull') "$uami -> AcrPull on $acr"
if (-not $SkipSql) {
    $dbOk = "$((Get-PimArmSqlDb -SubscriptionId $SubscriptionId -ResourceGroup $rg -Server $sqlSrv -Name $sqlDb -ErrorAsNull).properties.status)"
    Chk 'sql database' ($dbOk -eq 'Online') "$sqlSrv/$sqlDb ($dbOk)"
    $adminLoginNow = "$((@(Get-PimArmSqlAdmins -SubscriptionId $SubscriptionId -ResourceGroup $rg -Server $sqlSrv) | Select-Object -First 1).login)".Trim()
    Chk 'sql entra admin' ([bool]$adminLoginNow) $(if ($sqlAdminGroupOk) { "$adminLoginNow (SQL admin group, members read back)" } else { "$adminLoginNow (single-principal admin: $sqlAdminGroupSkipped)" })

    # 🔴 A DATABASE THAT IS "Online" IS NOT A DATABASE THIS HOST CAN REACH, and until now nothing
    # here noticed the difference. The two firewall-rule creates above swallow their errors, and
    # VERIFY only asked whether the database existed -- so on a policy-restricted tenant the server
    # came up with publicNetworkAccess=Disabled, BOTH rules were denied, and prereq still printed
    # "RESULT: OK -- ready for Setup-PimContainers". The deploy then failed two steps later, in
    # Grant-PimMiSql, with "Connection was denied because Deny Public Network Access is set to Yes"
    # -- a long way from the cause. Measured at a live customer 2026-09-08.
    # Reported, NOT failed: a deploy host INSIDE the VNet (private endpoint) is a legitimate and
    # policy-preferred topology, and prereq cannot tell from here whether this host is in it. So say
    # precisely what will break and how to fix it, and let the operator decide.
    # BUG-215: both reads are scoped to -SubscriptionId explicitly (REST paths carry it; there is no default context).
    $pna     = "$((Get-PimArmSqlServer -SubscriptionId $SubscriptionId -ResourceGroup $rg -Name $sqlSrv -ErrorAsNull).properties.publicNetworkAccess)".Trim()
    $fwSetup = "$((Get-PimArmSqlFirewallRule -SubscriptionId $SubscriptionId -ResourceGroup $rg -Server $sqlSrv -Name AllowSetupHost -ErrorAsNull).name)".Trim()
    if ($pna -eq 'Disabled' -and $SqlPublicAccessDisabled) {
        # INSTALL-1 item 5: the intended state of a private install -- its SQL steps run from inside the network
        Write-Host ("  {0,-22}: public access Disabled by design (private install: the route is the private endpoint)" -f 'sql reachability')
    }
    elseif ($pna -eq 'Disabled') {
        Write-Host ("  {0,-22}: PUBLIC ACCESS DISABLED" -f 'sql reachability') -ForegroundColor Yellow
        Write-Warning ("SQL server '$sqlSrv' has publicNetworkAccess=Disabled, so THIS host cannot reach it. " +
                       "The next steps (contained users, schema) will fail with 'Deny Public Network Access is set to Yes'. " +
                       "Run the deploy from a machine inside the VNet (a host that reaches the SQL private endpoint).")   # framework installer rule 17: never advise opening public access
    }
    elseif (-not $fwSetup) {
        Write-Host ("  {0,-22}: NO AllowSetupHost RULE" -f 'sql reachability') -ForegroundColor Yellow
        Write-Warning ("public access is $pna but the AllowSetupHost firewall rule is missing -- its create was " +
                       "denied or failed. This host will be refused at the contained-user and schema steps. Add it: " +
                       "az sql server firewall-rule create --subscription $SubscriptionId -g $rg -s $sqlSrv -n AllowSetupHost " +
                       "--start-ip-address <this host> --end-ip-address <this host>")
    }
    else {
        Write-Host ("  {0,-22}: public access {1} + AllowSetupHost present" -f 'sql reachability', $pna)
    }
}
Write-Host ""
if ($ok) { Write-Host "RESULT: OK -- $Token is ready for Setup-PimContainers" -ForegroundColor Green; exit 0 }
else     { Write-Host "RESULT: FAILED" -ForegroundColor Red; exit 1 }
} finally { Stop-PimScriptRun -Script 'New-PimHostingPrerequisites' }
