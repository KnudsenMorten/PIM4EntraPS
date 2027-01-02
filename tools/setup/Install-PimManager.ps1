<#
.SYNOPSIS
  Install PIM Manager into your own Azure subscription in one guided run: check the answers, check your sign-in, rights and subscription, deploy PIM Manager, give the Invardia Support app its access when you named one, and verify the installation.
  section 95.2 -- the GUIDED INSTALL of the PIM Manager. ONE-LINE-INSTALL (owner 2026-11-02): one line, every value a parameter.

.DESCRIPTION
  -WhatIf: runs the checks (sign-in, subscription, rights, resource providers, names, every service PIM Manager needs in the chosen region -- reads only),
  then prints what the installation WOULD do -- the deploy's own plan included -- and stops before the first change
  (no Azure / Entra / SQL change, no state file outside the temp folder).

  Install-PimManager -TenantId <tenant id> -SubscriptionId <subscription id> [-Location <region>] [-ResourceGroup <name>]
      [-SuperAdmins <upn,...>] [-AlertRecipients <mail,...>] [-MailSender <mail>] [-PortalUsers <upn,...>] [-AllowAllMembers]
      [-VnetAddressPrefix <cidr>] [-VnetName <name>] [-AppsSubnetName <name>] [-AppsSubnetPrefix <cidr>]
      [-PrivateNetwork [-VnetId <id>] [-EndpointsSubnetName <name>] [-EndpointsSubnetPrefix <cidr>]
       [-PrivateDnsZonesResourceGroupId <id>] [-HubVnetId <id> [-PeerToHub] [-LinkZonesToHub]]
       [-InternalRanges <cidr,...> -FirewallIp <ip>] [-WebAppAccess internal]]
      [-Edition Community|Trial|Pro] [-UpdateRing 2|3] [-KeyVaultName <name>] [-EngineAzureRootUserAccessAdmin] [-WebAppAlwaysOn] [-InstallId <id>]
      [-SupportAppId <client id> [-SupportAccess troubleshoot|setup|asbuilt]] [-FirstSuperAdminUpn <upn>] [-Reporter <scriptblock>] [-StatePath <dir>]
      [-Resume] [-PreflightOnly] [-ViaSupportApp] [-WhatIf]

  INVARDIA SUPPORT ACCESS (INSTALL-1 ALIGN). The Invardia Support app gets 'troubleshoot' access (or the -SupportAccess
  level) only when -SupportAppId names it: the Support app is named by its id, never found by name. Without -SupportAppId
  nothing is granted. -ViaSupportApp: the installation runs as the Invardia Support app and needs a Connect-InvardiaSupport
  session for -TenantId in this PowerShell window (refused otherwise).

  EVERY ANSWER IS A PARAMETER, WITH ITS REAL VALUE (owner 2026-11-02). There is no answers file, no key and no licence in the
  command. Only -TenantId and -SubscriptionId are needed; everything else has a default (install-parameters.json:
  swedencentral, resource group rg-pim, 10.220.0.0/22 + /23, you as the administrator, the administrators' mailboxes for
  alerts) or is derived (the installation id, and from it every resource name and the state folder -- the same tenant,
  subscription and resource group give the same ones, so -Resume finds them). -Reporter is optional: without it every step
  is printed as one readable line.

  EDITION. No -Edition = PIM Manager COMMUNITY (free): one line says so, the Core features are installed, no multi-tenant
  (MSP) gate is switched on (that is Pro), and the updater follows the Community channel of the public release.
  -Edition Pro (or Trial) deploys exactly the same way, with the Pro updater: the environment is installed WITHOUT a
  licence, and the end of the installation says what to do next -- sign in to PIM Manager and add your licence in
  Settings > Licence. The Pro features switch on with the licence, and PIM Manager then registers itself with Invardia
  for its updates. Several tenants (MSP) are set up with the managing-tenant build, not this command.

  NETWORK. Public by default: the PIM Manager is reachable on the internet behind Microsoft Entra sign-in, in its own
  virtual network vnet-pim (-VnetAddressPrefix, default 10.220.0.0/22; the Container Apps subnet -AppsSubnetName /
  -AppsSubnetPrefix, default snet-pim-aca 10.220.0.0/23). -PrivateNetwork installs the PRIVATE shape with the same
  command: the Container Apps environment is internal (no public address; -WebAppAccess is then internal), the database and
  the registry are reached only over private endpoints in -EndpointsSubnetName / -EndpointsSubnetPrefix (default
  pim-endpoints, the /26 right after the apps subnet): SQL is created with public network access disabled and no firewall
  rule, the registry is Premium with public access disabled and builds its images on its agent pool (pimpool) inside the
  network. -VnetId uses a network you already have instead of making one (any resource group of the installation's
  subscription). -PrivateDnsZonesResourceGroupId names your central privatelink zones: they are used, never created or
  written. -HubVnetId names your hub; -PeerToHub peers it (your rights on both networks are checked first, and a peering is
  never left half made) and -LinkZonesToHub links all of PIM Manager's own private zones to it (both off). Behind a hub
  firewall, -InternalRanges (the ranges your users connect from) with -FirewallIp (the firewall's private IP) give the app
  subnet its return route: in a network the installation makes, route table rt-pim (one route per range -> the firewall,
  next hop VirtualAppliance, BGP route propagation off), read back; with -VnetId your network is not written and the
  route is on the network hand-off (as it is when the installation may not write it). The same command
  with -PrivateNetwork on an existing PUBLIC installation converts it (Convert-PimToPrivate.ps1 runs underneath, data kept).
  Before anything is created the step 'preflight-network' reads the network, the hub's range and the central zones; at the
  end the network hand-off (peering, DNS for the PIM Manager, the database and the registry) is printed and written to
  network-hand-off.txt in the state folder. A private install runs from a machine inside that network or one peered to
  it (its SQL steps reach the database over the private endpoint), and so do its later setup scripts and a -Resume.

  Start it from the launcher (Start-PimManagerInstall.ps1, a release file of the public release: it downloads that
  release and runs this script from it with the same parameters), or from a copy of the release.

  Runs in PowerShell 7 on the administrator's own machine, signed in in the browser as that administrator -- never a
  secret, no Azure CLI, no PowerShell modules (2.4.554+). It:
    1. checks the answers (the parameters)                                                              -> exit 3 when bad
    2. preflight: sign-in, tenant + subscription, rights, providers, names, services in the region     -> exit 2 when failed
       (-PreflightOnly stops here, exit 0)
    3. deploys with Invoke-PimDeployAll (the signed-in Container Apps shape, public or -PrivateNetwork; the public
       release), reporting every step                                                                    -> exit 1 when failed
    4. grants the Invardia Support app its access when -SupportAppId names one, runs the END-OF-INSTALL CHECK
       ('verify-install', Confirm-PimInstall.ps1: SuperAdmins, updater + ring, licence (Pro: a reminder until it is added),
       mail sender + both sending identities in scope, alert recipients, the engine's Graph rights + Reader at the tenant
       root, sign-in, the SQL window; repairs what it can; a failed required line = exit 1 with that line's fix), checks
       health, and reports 'completed' with the outputs Invardia's support needs                       -> exit 0
  A step that needs a higher role than the installer holds ends as a WARNING with the command for the right person; the
  install continues. -Resume re-runs from where it stopped with the SAME parameters: completed preflight / support steps
  are skipped, and the deploy itself is idempotent (each of its steps checks what exists first). The installation keeps
  its own state (state.json in -StatePath; no key or token is ever written there), including that THIS install opened
  the SQL firewall rule 'AllowSetupHost': the install closes that rule on every way out (the end, a failed step, the next
  run), and never removes a rule it did not open itself. The preflight also checks the PIM Manager administrators: a
  sign-in name that is not in the tenant, or administrators without a mailbox and no alert recipients, stops the install
  there (exit 2), before anything is created.

  Reporter events: @{ installId; step = @{ id; title }; state = started|ok|warning|failed|skipped|completed; message;
  action = @{ text; command }; detail; outputs }. This script never calls invardia.com.

.EXAMPLE
  ./tools/setup/Install-PimManager.ps1 -TenantId '<tenant id>' -SubscriptionId '<subscription id>'
  The most common: PIM Manager Community in your own subscription, signed in in the browser, every other answer a default.
.EXAMPLE
  ./tools/setup/Install-PimManager.ps1 -TenantId '<tenant id>' -SubscriptionId '<subscription id>' -WhatIf
  To see the plan first: the checks run, then every step the installation would take is printed, and nothing is changed.
.EXAMPLE
  ./tools/setup/Install-PimManager.ps1 -TenantId '<tenant id>' -SubscriptionId '<subscription id>' -Location westeurope -ResourceGroup rg-pim-manager -SuperAdmins 'admin1@contoso.com','admin2@contoso.com' -AlertRecipients 'pim-alerts@contoso.com'
  When you choose the region and the resource group yourself, and name the PIM Manager administrators and who gets the alerts.
.EXAMPLE
  ./tools/setup/Install-PimManager.ps1 -TenantId '<tenant id>' -SubscriptionId '<subscription id>' -Edition Pro
  Pro or a trial: the same installation with the Pro updater; afterwards sign in to PIM Manager and add your licence in Settings > Licence.
.EXAMPLE
  ./tools/setup/Install-PimManager.ps1 -TenantId '<tenant id>' -SubscriptionId '<subscription id>' -Resume
  After a stop: run the same command with -Resume; finished steps are skipped and the installation goes on where it stopped.

.NOTES
  Requirements:
    PowerShell: 7.0 or later (pwsh; Azure Cloud Shell has it). Windows PowerShell 5.1 is not supported.
    Role: Owner on the target subscription (Azure); Privileged Role Administrator and Application Administrator
          (Microsoft Entra); Exchange Administrator only for the mail sender (optional). A -PrivateNetwork install with
          -PeerToHub / -LinkZonesToHub also needs the right to write the peering / the zone link on the hub network.
    Hosts: login.microsoftonline.com, management.azure.com, graph.microsoft.com, *.database.windows.net (port 1433),
           *.azurecr.io, outlook.office365.com (mail sender)

    PERMISSIONS AND CHANGES (from Install-PimManager.ps1 manifest, PIM Manager, kept in step with the manifest by Test-PimScriptDocs C9p; full page: https://invardia.com/docs/pim/scripts/Install-PimManager/)
    The person running it needs:
      - Owner [azureRbac, the target subscription] -- The deploy creates the resource group and its resources and assigns Azure roles to the identities it creates (Contributor + User Access Administrator is the equivalent). The check 'preflight-rights' refuses without it and prints the az role assignment create --role Owner command for a subscription Owner.
      - Privileged Role Administrator [entraRole, tenant] -- Microsoft Graph application permissions for the engine and Manager identities, the role-assignable SQL admin group. Global Administrator also works. Without an Entra admin role the install continues with a warning and the command for the right person.
      - Application Administrator [entraRole, tenant] -- The Manager's sign-in app registration.
      - Exchange Administrator [exchange, Exchange Online (optional)] -- Only for the mail sender (shared mailbox + its scoped send right). Without it the step is a warning with the command for an Exchange Administrator.
      - Signed in in the browser as yourself (or the Invardia Support app session opened by Invardia's connect script) [other, the tenant and subscription you name] -- Never a secret or certificate: a service principal, another tenant or another subscription is refused before anything is touched. When the Invardia Support app installs, it needs Owner on the subscription and the Graph application permissions RoleManagement.ReadWrite.Directory, AppRoleAssignment.ReadWrite.All and DelegatedPermissionGrant.ReadWrite.All (granted by Invardia's New-InvardiaSupportApp.ps1, checked here).
      - Or the Invardia Support app itself (an application, no person) [other, the tenant and the target subscription] -- Install-Invardia -ViaSupportApp runs the install inside a Connect-InvardiaSupport session. The application needs Contributor + User Access Administrator on the subscription and the Microsoft Graph application permissions RoleManagement.ReadWrite.Directory, AppRoleAssignment.ReadWrite.All, Application.ReadWrite.All, DelegatedPermissionGrant.ReadWrite.All, Group.Create, GroupMember.ReadWrite.All and Directory.Read.All (broader ones count: Group.ReadWrite.All, Directory.ReadWrite.All); the preflight names any that is missing. The first administrator then comes only from -FirstSuperAdminUpn (required: without it the install is refused before anything is changed; -SuperAdmins alone seeds nobody); no Exchange role, so mail is set up later.
    What it creates, changes or grants:
      - create the whole PIM Manager deployment (Invoke-PimDeployAll.ps1, signed in, external Container Apps): resource group, virtual network, container registry, Log Analytics, Azure SQL server + database, managed identities, Container Apps environment, the Manager app, the engine, database and updater jobs (Azure) -- PIM Manager runs entirely in your own subscription. Undo: Delete the resource group (export the database first). The deploy's own page lists every object: https://invardia.com/docs/pim/scripts/Invoke-PimDeployAll/
      - remove only when Azure could not make it: the Container Apps environment of this installation that Azure left failed and that holds no app and no job (Azure) -- Azure keeps an environment it could not make; it is removed and made again. One that holds anything is never removed. Undo: None needed: it held nothing.
      - create -PrivateNetwork only: the Container Apps environment internal (no public address); Azure SQL with public network access DISABLED and no firewall rule; a Premium registry with public access DISABLED and its agent pool pimpool (the image builds run inside the network, billed while it exists); a subnet for private endpoints; private endpoints for the database and the registry with their privatelink zones in the PIM resource group linked to the PIM network (or, with -PrivateDnsZonesResourceGroupId, registrations in your central zones through the endpoints' DNS zone groups -- no zone or link is written there); the environment's private zone linked to the PIM network; with -PeerToHub the peering with -HubVnetId (rights on both networks checked first, never half made), with -LinkZonesToHub all the installation's own zones linked to the hub (Azure) -- The private network install: PIM Manager, its database and its registry are reached only from your network. Undo: Delete the resource group; remove the peering and the hub links on the hub when they were made.
      - update -PrivateNetwork on an existing PUBLIC installation: the conversion to the private network (Convert-PimToPrivate.ps1 underneath: safety copy, private registry, the Container Apps part re-created internal, SQL private endpoint, then the public access of the registry and SQL off) (Azure) -- The same two lines convert a public installation; data is kept. Undo: The conversion prints its rollback; Rebuild-PimEnvExternal.ps1 returns the Container Apps part to public.
      - create -PrivateNetwork only: network-hand-off.txt in the state folder (what your network team peers and links) (Local machine) -- The network hand-off of a private install, also printed at the end. Undo: Delete the file.
      - grant the engine job identity (engine set) and the Manager identity (read-only set) (Microsoft Graph): Microsoft Graph application permissions -- the engine set (role, group and PIM-for-Groups assignment, role-assignable groups, administrative units, Temporary Access Passes, access reviews, Defender and Intune roles; RoleManagement.ReadWrite.Directory, AppRoleAssignment.ReadWrite.All, ...) and the read-only set; never a tenant-wide Mail.Send @ tenant -- The engine applies the access you define; the Manager only reads. Undo: Remove the app role assignments of the identities (Enterprise applications > Permissions).
      - grant the update identity id-pim-updater (Microsoft Graph): GroupMember.Read.All, Application.Read.All, Application.ReadWrite.OwnedBy, User.ReadBasic.All (application; all read only except Application.ReadWrite.OwnedBy, which writes only the PIM app registrations it owns) @ tenant -- Each update reads back what the installation needs and keeps its own app registrations right. Undo: Remove the app role assignments of id-pim-updater (Enterprise applications > Permissions).
      - grant the managed identities (Azure RBAC): AcrPull (registry), Reader (subscription; tenant root management group for the engine), Contributor (the update identity id-pim-updater, on the resource group) @ registry / subscription / tenant root / resource group -- Image pull without passwords, Azure discovery, the nightly update. Undo: Remove the role assignments.
      - grant the Manager's managed identity (verified and repaired by the end-of-install check) (Azure RBAC): Reader @ the PIM resource group only -- The System Documentation reads the installation's own architecture (apps, jobs, registry, SQL, Key Vault, network). Undo: Remove the role assignment (the System Documentation then shows the architecture as not readable).
      - create group grp-pim-sql-admins (role-assignable) as the SQL server's Entra admin; you (the person installing) are added as a member (Entra ID) -- The store steps connect to Azure SQL as you; the group is the one admin of the store. Undo: Remove yourself from the group; set another admin and delete it.
      - grant database users (CREATE USER from each identity's application id) (Azure SQL): one least-privilege role per component: pim_web (the Manager), pim_engine (the engine job), pim_updater + db_ddladmin (the updater) -- no db_datareader / db_datawriter @ the PIM database -- Each container reads and writes only what its job needs; only the updater applies the schema. Undo: DROP USER [<name>].
      - create the least-privilege access model: a signed access procedure (pimaccess.usp_ApplyAccess) with an in-database certificate (expires 2099, private key removed) and the component roles (Azure SQL): the updater may only EXECUTE the procedure @ the PIM database -- Every later update applies its grants through the procedure alone -- nothing routine needs a SQL administrator again. Undo: none needed (it holds no secret and grants only the component roles).
      - remove the signed-in installer's membership of the SQL admin group (Microsoft Entra ID): group membership @ the SQL admin group -- The installer is a SQL administrator only for the length of the install; PIM Manager never makes the Invardia Support app a member, also not during an install that you let the Support app run. Undo: a Privileged Role Administrator adds a member again (Microsoft Entra admin center).
      - create the Manager's sign-in app registration with delegated sign-in consent, assignment required; the portal users from the answers assigned (appRoleAssignedTo), or a members-only group (Entra ID) -- Only the people you named sign in to the Manager. Undo: Delete the app registration and the group.
      - update pim.Settings: ManagerAccess (the superAdmins, or you), feature gates, alert recipients; for a Trial or Pro installation also InstallEdition (the edition it was installed as) (Azure SQL) -- A new installation has an administrator and working alerts from the start; a Trial or Pro installation asks Invardia for its licence by itself. Undo: Change them in the Manager's Settings.
      - grant the Invardia Support app (only when -SupportAppId names one; Grant-PimSupportAccess.ps1), every level (Azure SQL): its own database user, created from its client id, in the read role pim_support_read only (SELECT on the product schemas) + the time-limited support access module with -SupportAccess as the consent: 'asbuilt' and 'troubleshoot' read only; 'setup' admin rights while a support session is open or a support ticket is active (closed after 8 hours at the latest; opened again while a ticket is active) @ the PIM database -- Invardia support can read the store to help you; admin rights for a repair exist while a support session is open or a support ticket is active (closed after 8 hours at the latest; opened again while a ticket is active). The Support app is not made a member of the SQL admin group, a database owner or an owner of PIM's app registrations or groups. Undo: Grant-PimSupportAccess.ps1 -Remove (drops the user; its rights go with it).
      - create the shared sender mailbox + an Exchange RBAC send right (Application Mail.Send) scoped to that one mailbox for the Manager and engine identities (only with Exchange Administrator) (Exchange Online) -- Notification mail is sent by the solution's own identities from one mailbox only. Undo: Remove the management role assignment and scope, then the mailbox.
      - create the installation's own state file state.json (the completed steps and a note that this installation opened the SQL firewall rule AllowSetupHost -- never a key or a token) and verify-install.json in the state folder (clouddrive/invardia/<install id> in Cloud Shell, else your home folder) (Local machine) -- -Resume with the same parameters continues where a run stopped. Undo: Delete the state folder.
      - create the installation's own Key Vault (-KeyVaultName, else kv-pim-<token>; Standard, Azure RBAC, soft delete 90 days, purge protection; private on a private installation) -- no key in it (Azure) -- The place PIM keeps the few secrets it has. Undo: Delete the Key Vault with the resource group (purge protection keeps it 90 days).
      - grant the update identity id-pim-updater (a user-assigned identity in the PIM resource group, created when it is not there) (Azure RBAC): Key Vault Secrets Officer @ the installation's own Key Vault only -- So updates can store the installation's secrets in its own Key Vault. Read back after it is given; the update job never gives a right itself. Undo: Remove the role assignment on the Key Vault (updates then leave the secrets where they are).
      - create the web identity id-pim-web (when the Manager has none) attached to the Manager, and the blob container pim-auth-tokens in the installation's storage account (shared-key access off; created as stpimab<hash> when none exists) (Azure) -- Microsoft's built-in sign-in signs in with the web identity (no client secret) and keeps the signed sign-in tokens in that container. Undo: Delete the container and detach / delete the identity (sign-in then stops working).
      - grant the web identity id-pim-web (Azure RBAC): Storage Blob Data Contributor @ the container pim-auth-tokens only -- The token store: nothing else in the account, and no Key Vault role. Undo: Remove the role assignment on the container.
      - update the Manager's sign-in app registration: a federated credential for id-pim-web (issuer = this tenant, audience api://AzureADTokenExchange), the reply URL https://<fqdn>/.auth/login/aad/callback, ID tokens on, access tokens off; older easyauth* client secrets removed (Entra ID) -- Microsoft's built-in sign-in without a client secret. Undo: Remove the federated credential (sign-in then stops working).
      - update the Manager app: built-in authentication ON (RedirectToLoginPage, the account picker, the token store, an 8-hour session), the setting override-use-mi-fic-assertion-client-id (the web identity's client id), and the Manager container set to verify the signed token itself (Azure) -- Every new installation signs people in with Microsoft's built-in sign-in (the deploy's easyauth step, read back). Undo: Turn built-in authentication off in the Container App's Authentication blade (the Manager then refuses every request).
    -WhatIf: Runs the checks (reads only) and then prints what the installation would do, step by step, including the deploy's own plan with every object, permission and scope -- and stops before the first change: no Azure / Entra ID / SQL / Exchange change, no state file. The end-of-install check repairs, so it is named but not run.
    Undo: Delete the resource group (export the database first), the Entra objects the deploy created (the Manager's sign-in app, grp-pim-sql-admins, the members group), the Reader assignment at the tenant root management group, the Exchange scoped send right and mailbox; Grant-PimSupportAccess.ps1 -Remove takes back the Invardia Support app's access.

  PERMISSIONS (the full list, with scope, reason and undo, is on the documentation page and in Install-PimManager.doc.json):
  The person running it needs: Owner (or Contributor + User Access Administrator) on the subscription; in Entra ID
  Privileged Role Administrator (Graph app roles for the managed identities, the role-assignable SQL admin group) and
  Application Administrator (the Manager's sign-in app). Exchange Administrator only for the mail sender step.
  It creates: a resource group with a virtual network, a container registry, a Log Analytics workspace, Azure SQL server +
  database, managed identities, the Container Apps environment, the Manager app and its jobs (tick, updater), the Entra
  sign-in app and its members group, the SQL admin group grp-pim-sql-admins. It grants: Microsoft Graph application
  permissions to the engine job identity (the engine set) and the Manager identity (a read-only set); AcrPull, Reader,
  Contributor (updater, on the resource group), Key Vault Secrets Officer on the installation's own Key Vault only (the
  update identity id-pim-updater) and Reader at the tenant root to the engine; the least-privilege SQL
  model (one database role per component: pim_web, pim_engine, pim_updater + db_ddladmin; a signed access procedure),
  the installer leaving the SQL admin group again at the end; the Invardia Support app's access when named -- at
  every level its own READ-ONLY database user (the read role pim_support_read) and the time-limited support access
  module ('asbuilt' and 'troubleshoot' read only; 'setup' admin rights while a support session is open or a support ticket is active (closed after 8 hours at the latest; opened again while a ticket is active)). The Support app is not
  made a member of the SQL admin group, a database owner or an owner of PIM's app registrations or groups.
  Logs: a transcript of the run in the temp folder (pim-manager-logs); its path is printed.

.LINK
    https://invardia.com/docs/pim/scripts/Install-PimManager/
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    # ONE-LINE-INSTALL (owner 2026-11-02): every answer is a PARAMETER with its real value -- no answers file, no key, no
    # licence. -TenantId and -SubscriptionId are required; everything else has a default.
    [string]$TenantId = '',
    [string]$SubscriptionId = '',
    [string]$Location = '',
    [string]$ResourceGroup = '',
    [string[]]$SuperAdmins = @(),
    [string[]]$AlertRecipients = @(),
    [string]$MailSender = '',
    # who may sign in to the PIM Manager (default: the SuperAdmins); -AllowAllMembers = every member account of the tenant
    [string[]]$PortalUsers = @(),
    [switch]$AllowAllMembers,
    [string]$VnetAddressPrefix = '',
    # the old names of -AppsSubnetPrefix / -PrivateNetwork, kept one release for a printed -Resume command of an earlier run
    [Parameter(DontShow)][string]$SubnetAddressPrefix = '',
    [Parameter(DontShow)][string]$Exposure = '',
    # --- PRIVATE NETWORK (framework INSTALL-1 item 5): SI's names, name for name; public when -PrivateNetwork is not given ---
    [switch]$PrivateNetwork,
    [string]$VnetId = '',
    [string]$VnetName = '',
    [string]$AppsSubnetName = '',
    [string]$AppsSubnetPrefix = '',
    [string]$EndpointsSubnetName = '',
    [string]$EndpointsSubnetPrefix = '',
    [string]$PrivateDnsZonesResourceGroupId = '',
    [string]$HubVnetId = '',
    [switch]$LinkZonesToHub,
    [switch]$PeerToHub,
    # framework installer rule 11d (2026-11-04), private only, both or neither: your internal ranges (the networks your users
    # connect from) and your hub firewall's private IP -- the return route on the app subnet (rt-pim, VirtualAppliance, BGP off)
    [string[]]$InternalRanges = @(),
    [string]$FirewallIp = '',
    [ValidateSet('', 'external', 'internal')][string]$WebAppAccess = '',
    # Community = the free edition, the Core features (the default when no edition is given). Trial / Pro install the same
    # way with the Pro updater and NO licence: the licence is added afterwards in PIM Manager > Settings > Licence.
    [ValidateSet('', 'Community', 'Trial', 'Pro')][string]$Edition = '',
    # Pro / trial: the update ring (2 = design partners, 3 = broad, the default)
    [ValidateSet('', '2', '3')][string]$UpdateRing = '',
    # the install's own Key Vault name (where PIM keeps its secrets); default kv-pim-<token>
    [string]$KeyVaultName = '',
    # section 97: also give the engine User Access Administrator at the tenant root (off by default; Reader there is always given)
    [switch]$EngineAzureRootUserAccessAdmin,
    # WEBAPP-ONDEMAND-1 point 2: run the PIM Manager website 24x7 (one replica always). Not given = on demand (the default):
    # the first page after a quiet period takes a few seconds. Changeable later in PIM Manager > Settings > Features & edition.
    [switch]$WebAppAlwaysOn,
    # the installation id (resource names + the state folder); default: derived from tenant, subscription and resource group
    [string]$InstallId = '',
    # the Invardia Support app's client id -- only when you want Invardia support to have access (nothing is granted otherwise)
    [string]$SupportAppId = '',
    [ValidateSet('', 'troubleshoot', 'setup', 'asbuilt')][string]$SupportAccess = '',
    # FIRST-SUPERADMIN-1 (Support-app install, Invardia 2026-11-20): the CUSTOMER's named administrator -- a lookup KEY (the
    # Invardia Support tooling passes it from the order / portal request / the install's admin contact), never the binding.
    # Used ONLY when the installation runs as the Invardia Support app: looked up in this tenant (a Member, enabled account)
    # and THAT object id becomes the first SuperAdmin. Not given = nobody is seeded (never taken from -SuperAdmins).
    [string]$FirstSuperAdminUpn = '',
    [scriptblock]$Reporter,
    [string]$StatePath = '',
    [switch]$Resume,
    [switch]$PreflightOnly,
    # INSTALL-1 ALIGN (6): run as the Invardia Support app -- requires a Connect-InvardiaSupport session for -TenantId
    [switch]$ViaSupportApp,
    # COMMUNITY-CLAIM-ON-YES (owner 2026-11-11): a Community install asks "Connect this install to Invardia: health reports +
    # updates on request". -ConnectToInvardia answers yes, -NoConnectToInvardia answers no (scripted installs); neither = asked
    # (no answer = no). Pro / Trial are licensed and always connected: neither switch changes them.
    [switch]$ConnectToInvardia,
    [switch]$NoConnectToInvardia,
    # --- test seams (offline tests/Test-PimCommunityConnect.ps1): param([string]$Question) -> the typed answer; and the claim's
    # HTTP param($Method, $Url, $Body, $Headers) -> @{ status; body; error }. Omit them for a real install. ---
    [scriptblock]$ReadConnectAnswer,
    [scriptblock]$ConnectHttp,
    # --- test seams (offline tests/Test-PimGuidedInstall.ps1); omit them for a real install ---
    [scriptblock]$Az,
    [scriptblock]$Deploy,
    [scriptblock]$GrantSupport,
    [scriptblock]$ResolveHost,
    [scriptblock]$Http,
    # REGION-ACCEPTS-NEW test seam: param([string]$Url, [string]$Body) -> @{ StatusCode; Content } (the ARM deployment VALIDATE
    # POST). A real install (no -Http seam) posts over REST; a test that passes -Http without this one runs no validate.
    [scriptblock]$HttpPost,
    # INSTALL-HARDEN-1: param([hashtable]$VerifyArgs) -> @{ done; failed[]; warnings[]; sentence; rows[] } (Confirm-PimInstall.ps1)
    [scriptblock]$VerifyInstall,
    # test seam (REQ 98.4 b): param([string]$Op, $Target) -- 'get' answers the address of the SQL firewall rule 'AllowSetupHost'
    # ('' = not there; throws = not readable), 'remove' deletes it. A real install uses ARM REST (below).
    [scriptblock]$SetupHostRule,
    # test seam (PIM 100.156 B, framework 12.23 P5): param([string]$ObjectId, [string]$SqlServer, [string]$ResourceGroup) ->
    # @{ ok; released; reason } -- the signed-in installer leaves the SQL admin group at the end of the install. A real
    # install: Invoke-PimSqlAdminGroupSetupRelease (_PimSqlAdminGroup.ps1). Not run for an Invardia Support-app session (the Support
    # app is never a member -- its end runs the Support-app cleanup, -SupportSqlCleanup below) or a managed-tenant install.
    [scriptblock]$ReleaseSqlAdmin,
    # test seam (SQLADMIN-SUPPORT-NEVER-1): param([hashtable]$A) -> the close's answer { ok; state; detail } -- the Invardia Support app's
    # SQL admin group access taken out at every end of a Support-app install. A real install: Invoke-PimSupportAppSqlCleanup.
    [scriptblock]$SupportSqlCleanup,
    # test seam (INSTALL-1 GAP): param([string]$Sql) -> one scalar from the PIM database, as the installer -- records the trial /
    # Pro install edition (Set-PimInstallEditionSetting). A real install: New-PimInstallIo's database I/O.
    [scriptblock]$StoreSql,
    # --- test seam (BUILT-IN-AUTH-1, offline tests/Test-PimGuidedInstall.ps1): param([hashtable]$A, [scriptblock]$OnStep)
    # -> @{ ok; failedStep; reason; completed[]; keyVaultId } in place of Invoke-PimInstallKeyVault -- omit it for a real install ---
    [scriptblock]$InstallKeyVault,
    # --- test seam (INSTALL-1 item 5, public -> private): param([hashtable]$A) -> the exit code of Convert-PimToPrivate.ps1 ---
    [scriptblock]$ConvertToPrivate
)

#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
# INSTALL-SAMPLES: the command-line answers, captured FIRST -- PowerShell variables are case-insensitive, and this script's own
# $installId (assigned below) IS the -InstallId parameter; read the answers only from this copy.
$pimCli = @{}
foreach ($pk in @($PSBoundParameters.Keys)) { $pimCli[$pk] = $PSBoundParameters[$pk] }
$here = $PSScriptRoot
$sol = Split-Path -Parent (Split-Path -Parent $here)
# FOLDER-CHECKED-1 (decided by Invardia 2026-12-29): nothing is installed from a folder that was not checked against what Invardia
# signed. Checked again here, before any other file of the folder is loaded, and then Invardia is asked whether it still offers this
# release (Test-PimReleaseNow). A plan (-WhatIf) and the checks (-PreflightOnly) go on.
if (-not $WhatIfPreference -and -not $PreflightOnly) {
    . (Join-Path $sol 'engine/_shared/InvardiaUpdate.verify.ps1')
    . (Join-Path $sol 'engine/_shared/PIM-CheckedRelease.ps1')
    $pimChecked = Test-PimCheckedRelease -Root $sol
    if ($pimChecked.ok) { $pimChecked = & { . (Join-Path $here '_PimReleaseNow.ps1'); Test-PimReleaseNow -Checked $pimChecked -TenantId "$TenantId" } }
    if (-not $pimChecked.ok) {
        . (Join-Path $here '_PimScriptDoc.ps1')
        Write-PimNotCheckedLines -Root $sol -Reason $pimChecked.reason -Asked:([bool]$pimChecked.asked) -Edition $(if ("$Edition" -in 'Pro', 'Trial' -or $pimChecked.kind -eq 'code') { 'Pro' } else { 'Community' })
        $global:LASTEXITCODE = 3; exit 3
    }
}
. (Join-Path $here '_PimGuidedInstall.ps1')
. (Join-Path $here '_PimSignedIn.ps1')
. (Join-Path $here '_PimAcaEnvironment.ps1')   # ENV-CAPACITY-1: a failed environment is never 'there'
. (Join-Path $sol 'engine\_shared\PIM-License.ps1')
# COMMUNITY-CLAIM-ON-YES: the question, the answer rules and the Community claim (the same functions the engine uses)
. (Join-Path $sol 'engine\_shared\PIM-InvardiaUpdate.ps1')
. (Join-Path $PSScriptRoot '_PimScriptDoc.ps1')     # framework 12.7: the Documentation line + the transcript
# section 100.41 (NO-AZ, framework 12.17): the installer's reads go over ARM / Graph REST with PIM-Rest's ONE token client (the
# Invardia Support-app session, else the person's browser sign-in -- Get-PimSignedInIdentity). Loaded at FILE scope (71.32).
. (Join-Path $sol 'engine\_shared\PIM-Rest.ps1')
. (Join-Path $sol 'engine\_shared\PIM-ArmSetup.ps1')
# BUILT-IN-AUTH-1 (owner 2026-11-14): the install ends on Microsoft's built-in sign-in (the deploy's 'easyauth' step); from
# _PimInstallKeyVault.ps1 it runs the install's own Key Vault step and the database I/O (New-PimInstallIo). The shared
# sign-in front is retired (framework SECURE-WEB-1 ONE STANDARD (a)): nothing installs, builds or moves to it.
. (Join-Path $here '_PimInstallKeyVault.ps1')
# the database I/O (PIM-SqlStore): loaded HERE, at file scope -- a library dot-sourced inside a function is gone when that
# function returns
if (-not (Get-Command Resolve-PimSqlClientType -ErrorAction SilentlyContinue)) { . (Join-Path $sol 'engine\_shared\PIM-SqlStore.ps1') }
$null = Start-PimScriptRun -Script 'Install-PimManager'
# framework 8.13 INSTALL-HANDOFF (REQ 100.66): Invardia's bootstrap may have signed the person in already and handed this
# process ACCESS tokens in PIM_HANDOFF_TOKENS. Take them out of the environment at once -- from here they live in memory
# only (checked after the answers are read, below). Child processes never inherit this variable: the managed-tenant build
# hands each step process its own short-lived tokens. A previous run's handoff in this session is never reused.
$script:PimHandoffRaw = "$env:PIM_HANDOFF_TOKENS"
if ($script:PimHandoffRaw.Trim()) { $env:PIM_HANDOFF_TOKENS = $null }
$global:PimHandoffTokens = $null
$script:PimInstallVersion = $(try { "$((Get-Content -LiteralPath (Join-Path $sol 'VERSION') -Raw -ErrorAction Stop))".Trim() } catch { 'unknown' })   # in every config-OK event (2026-10-10)
try {

# -Az is the LEGACY az-shaped TEST seam (tests/Test-PimGuidedInstall.ps1 scripts az's answers). Without it -- every real
# install -- the same az-shaped reads are answered over REST by Invoke-PimInstallRestRead: no az CLI is needed or invoked.
$azSeam = [bool]$Az
function Invoke-PimInstallRestRead {
    <#
      The installer's az-shaped reads, answered over ARM / Graph REST (PIM-ArmSetup.ps1). ONLY the shapes this script uses
      are known; anything else THROWS (fails closed -- never a silent empty answer that would read as "absent").
      Output = what az printed: JSON text (-o json / no --query) or the --query value as text (-o tsv); '' when absent.
    #>
    param([string[]]$AzArgs)
    $words = @(); $opt = @{}; $i = 0
    while ($i -lt $AzArgs.Count -and "$($AzArgs[$i])" -notmatch '^-') { $words += "$($AzArgs[$i])"; $i++ }
    while ($i -lt $AzArgs.Count) {
        $k = "$($AzArgs[$i])"; $v = $true
        if ($i + 1 -lt $AzArgs.Count -and "$($AzArgs[$i + 1])" -notmatch '^--?[a-z]') { $v = "$($AzArgs[$i + 1])"; $i++ }
        $opt[$k] = $v; $i++
    }
    $o = { param($names) foreach ($n in $names) { if ($opt.ContainsKey($n)) { return "$($opt[$n])" } }; '' }
    $sub = & $o @('--subscription'); $rg = & $o @('-g', '--resource-group'); $name = & $o @('-n', '--name')
    $cmd = $words -join ' '
    $val = switch ($cmd) {
        'account show' {
            $s = Get-PimArmSubscription -SubscriptionId $sub
            if ($s) { [pscustomobject]@{ id = "$($s.subscriptionId)"; tenantId = "$($s.tenantId)"; name = "$($s.displayName)"; state = "$($s.state)" } }
        }
        'account get-access-token' { [pscustomobject]@{ accessToken = "$(Get-PimRestToken -Resource (& $o @('--resource')) -TenantId $cfg.tenantId)" } }
        'role assignment list' {
            # --include-groups: assignedTo() returns the principal's own AND its groups' assignments; --include-inherited
            # keeps the ones AT the scope or above it (az --scope never lists the ones below).
            $scope = (& $o @('--scope')).TrimEnd('/'); $oid = & $o @('--assignee')
            $f = [uri]::EscapeDataString("assignedTo('$oid')")
            @(Invoke-PimSetupArm -Path "$scope/providers/Microsoft.Authorization/roleAssignments?`$filter=$f" -ApiVersion (Get-PimSetupApiVersion authorization) -All |
                Where-Object { $_ -and (Test-PimInstallScopeAtOrAbove -Scope $scope -AssignmentScope "$($_.properties.scope)") } |
                ForEach-Object { [pscustomobject]@{ roleDefinitionName = (Get-PimArmRoleName -RoleDefinitionId "$($_.properties.roleDefinitionId)") } })
        }
        'provider show' { [pscustomobject]@{ registrationState = (Get-PimArmProviderState -SubscriptionId $sub -Namespace $name) } }
        'group show' { Get-PimArmResourceGroup -SubscriptionId $sub -Name $name }
        'sql server show' { Get-PimArmSqlServer -SubscriptionId $sub -ResourceGroup $rg -Name $name }
        'acr check-name' {
            Invoke-PimSetupArm -Method POST -Path "/subscriptions/$sub/providers/Microsoft.ContainerRegistry/checkNameAvailability" -ApiVersion (Get-PimSetupApiVersion acr) `
                -Body @{ name = $name; type = 'Microsoft.ContainerRegistry/registries' }
        }
        'acr show' { Get-PimArmAcr -SubscriptionId $sub -ResourceGroup $rg -Name $name }
        # GLOBAL-NAME-TOKEN-1 point 3: the Key Vault name -- free in all of Azure? ours? held by a deleted vault? (reads only)
        # GLOBAL-NAME-TOKEN-1 point 2 (review B 3.1.82): the install's resource group, ONE paged read: { found; names }.
        # A plain 404 (no such group) = found false, no names; any OTHER failure THROWS (401 / 403 / 429 / 5xx / network).
        # Review of 3.1.82, lupd round 3: only an HTTP 404 / ResourceGroupNotFound is "not there" (Get-PimArmResourceGroupResources).
        'resource list' { Get-PimArmResourceGroupResources -SubscriptionId $sub -ResourceGroup $rg }
        'keyvault check-name' {
            Invoke-PimSetupArm -Method POST -Path "/subscriptions/$sub/providers/Microsoft.KeyVault/checkNameAvailability" -ApiVersion (Get-PimSetupApiVersion keyVault) `
                -Body @{ name = $name; type = 'Microsoft.KeyVault/vaults' }
        }
        'keyvault list-deleted' { @(Invoke-PimSetupArm -Path "/subscriptions/$sub/providers/Microsoft.KeyVault/deletedVaults" -ApiVersion (Get-PimSetupApiVersion keyVault) -All) }
        'containerapp job show' { Get-PimArmAcaJob -SubscriptionId $sub -ResourceGroup $rg -Name $name }
        'containerapp show' { Get-PimArmAcaApp -SubscriptionId $sub -ResourceGroup $rg -Name $name }
        'monitor log-analytics workspace show' { Get-PimArmLogAnalytics -SubscriptionId $sub -ResourceGroup $rg -Name $name }
        default { throw "Invoke-PimInstallRestRead: no REST form for 'az $cmd'" }
    }
    $q = & $o @('--query')
    if ($q) {
        # the --query forms this script uses: a dotted path, or '[].<field>' over a list
        if ($q -match '^\[\]\.(\w+)$') { $f = $Matches[1]; return (@(@($val) | ForEach-Object { "$($_.$f)" } | Where-Object { $_ }) -join "`n") }
        $cur = $val; foreach ($p in ($q -split '\.')) { if ($null -eq $cur) { break }; $cur = $cur.$p }
        if ($cur -is [bool]) { return "$cur".ToLowerInvariant() }
        return "$cur"
    }
    if ($null -eq $val) { return '' }
    return ($val | ConvertTo-Json -Depth 20)
}
# A failed READ answers '' exactly as the az wrapper did (2>$null); a shape with no REST form is a code defect and throws.
if (-not $Az) { $Az = { param([string[]]$AzArgs) try { Invoke-PimInstallRestRead -AzArgs $AzArgs } catch { if ("$($_.Exception.Message)" -like 'Invoke-PimInstallRestRead: no REST form*') { throw }; Write-Verbose "$($_.Exception.Message)"; '' } } }
if (-not $ResolveHost) { $ResolveHost = { param([string]$HostName) try { @([System.Net.Dns]::GetHostAddresses($HostName)).Count -gt 0 } catch { $false } } }
# REQ 98.4 (b): the SQL firewall rule this install opens, read and removed over ARM REST (PIM-ArmSetup.ps1). A failed read
# THROWS (the caller then treats the rule as "not readable" and removes nothing); a rule or server that is not there = ''.
# Under the offline -Az seam there is no ARM: the rule is then tracked only when a test hands in -SetupHostRule.
if (-not $SetupHostRule -and -not $azSeam) {
    $SetupHostRule = { param([string]$Op, $Target)
        switch ($Op) {
            'get'    { return "$((Get-PimArmSqlFirewallRule -SubscriptionId $Target['subscriptionId'] -ResourceGroup $Target['resourceGroup'] -Server $Target['server'] -Name $Target['name']).properties.startIpAddress)".Trim() }
            'remove' { [void](Remove-PimArmSqlFirewallRule -SubscriptionId $Target['subscriptionId'] -ResourceGroup $Target['resourceGroup'] -Server $Target['server'] -Name $Target['name']) }
        }
    }
}

$events = New-Object System.Collections.Generic.List[object]
$installId = ''
function Send-Event([System.Collections.IDictionary]$Event) {
    if (-not $Event) { return }
    if ($installId -and -not "$($Event['installId'])") { $Event['installId'] = $installId }
    $events.Add($Event) | Out-Null
    $colour = switch ("$($Event.state)") { 'failed' { 'Red' } 'warning' { 'Yellow' } 'ok' { 'Green' } 'completed' { 'Green' } default { 'Gray' } }
    Write-Host ("[{0,-9}] {1,-22} {2}" -f $Event.state, $Event.step.id, $Event.message) -ForegroundColor $colour
    if ($Event.action -and "$($Event.action.command)") { Write-Host "            -> $($Event.action.text) $($Event.action.command)" -ForegroundColor Yellow }
    if ($Reporter) { try { & $Reporter $Event | Out-Null } catch { Write-Verbose "reporter failed: $($_.Exception.Message)" } }
}
function Emit([string]$Id, [string]$State, [string]$Message = '', [string]$ActionText = '', [string]$ActionCommand = '', [System.Collections.IDictionary]$Detail, [System.Collections.IDictionary]$Outputs) {
    $a = @{ StepId = $Id; State = $State; Message = $Message; ActionText = $ActionText; ActionCommand = $ActionCommand; InstallId = $installId }
    if ($Detail) { $a['Detail'] = $Detail }
    if ($Outputs) { $a['Outputs'] = $Outputs }
    Send-Event (New-PimInstallEvent @a)
}
# 2026-10-10 (a customer's install looked frozen while a browser sign-in waited in a hidden window): every browser sign-in
# announces itself in the progress feed first, so Invardia and the person see WHAT is waiting.
$global:PIM_SignInNotify = { param($Audience, $Tenant)
    try { Emit 'preflight-signin' 'waiting' "sign-in required for $Audience in tenant $Tenant -- complete it in the private (InPrivate) browser window, or open the address printed in this PowerShell window" } catch { } }
function Az-Text([string[]]$AzArgs) { "$(@(& $Az $AzArgs) -join "`n")".Trim() }
function Az-Json([string[]]$AzArgs) { $t = Az-Text ($AzArgs + @('-o', 'json')); if ($t) { try { return ($t | ConvertFrom-Json) } catch { } }; return $null }
# A REST read with a token taken FOR THE TARGET SUBSCRIPTION (its tenant). Never `az rest`: it has no --subscription and
# uses the default account's tenant -- on a machine holding several logins that is another directory.
$pimHttpSeamGiven = [bool]$Http   # REGION-ACCEPTS-NEW: a test that hands -Http (and no -HttpPost) runs no live validate
if (-not $Http) { $Http = { param([string]$Url, [string]$Token) Invoke-RestMethod -Method GET -Uri $Url -Headers @{ Authorization = "Bearer $Token" } -TimeoutSec 60 } }
function Get-InstallRest([string]$Url, [string]$Resource) {
    $t = Az-Json @('account', 'get-access-token', '--subscription', $cfg.subscriptionId, '--resource', $Resource)
    if (-not "$($t.accessToken)") { return $null }
    try { return (& $Http $Url "$($t.accessToken)") } catch { return $null }
}
function Get-InstallRestRefused([string]$Url, [string]$Resource) {
    # framework installer rule 16 (2026-11-04): a read OUTSIDE the install's own resource group tells REFUSED (401 / 403) from
    # NOT FOUND -- a refusal becomes a customer task with a warning, never "missing" and never a stop. 'found' | 'missing' |
    # 'refused' | 'unknown'.
    $t = Az-Json @('account', 'get-access-token', '--subscription', $cfg.subscriptionId, '--resource', $Resource)
    if (-not "$($t.accessToken)") { return 'unknown' }
    try { $o = & $Http $Url "$($t.accessToken)"; if ($null -ne $o) { return 'found' } else { return 'missing' } }
    catch {
        $m = "$($_.Exception.Message) $(try { [int]$_.Exception.Response.StatusCode } catch { '' })"
        if ($m -match '\b(401|403)\b|Forbidden|Unauthorized|AuthorizationFailed') { return 'refused' }
        if ($m -match '\b404\b|NotFound|ResourceNotFound') { return 'missing' }
        return 'unknown'
    }
}
# REQ 98.4 (b): what this install remembers for its next run, written to the state file with the completed steps: the SQL
# firewall rule this install opened. Read as a plain variable (never $script:): the state is also saved from the deploy's
# -OnStep, a CHILD script, where $script: is the deploy's own.
$pimInstallMem = @{ hostRule = $null; hostRuleAudited = $false; signedIn = $false; installToken = ''; sqlMembers = @() }
function Save-InstallState {
    # -WhatIf: the state file lives outside the temp folder (clouddrive / home), so a preview never writes it. GLOBAL-NAME-TOKEN-1 point 2: the chosen name token travels in it (a resume pins it).
    if (-not $WhatIfPreference) { Save-PimInstallState -StatePath $StatePath -InstallId $installId -Completed @($done) -SetupHostRule $pimInstallMem.hostRule -InstallToken "$($pimInstallMem.installToken)" -SqlAdminGroupMembers @($pimInstallMem.sqlMembers) }
}
function Test-InstallHostRuleForeign($Target, [string]$Ip) {
    # SETUP-GAVE-IT-1: setup's note names another address than the rule has now = somebody gave the rule that address since. No note (an
    # installation an earlier version started) = no: the record alone decides, as before. No rule = no.
    if (-not "$Ip".Trim() -or -not (Get-Command Test-PimSetupHostRuleOurs -ErrorAction SilentlyContinue)) { return $false }
    $noteAt = @{ SubscriptionId = "$($Target['subscriptionId'])"; Server = "$($Target['server'])" }
    return [bool]((Test-Path -LiteralPath (Get-PimSetupHostRuleNotePath @noteAt)) -and -not (Test-PimSetupHostRuleOurs @noteAt -Ip $Ip))
}
function Write-InstallHostRuleAudit([scriptblock]$AuditWriter) {
    # SETUP-GAVE-IT-1: the rule's two rows in PIM's audit log, once per run, before the installing person leaves the SQL admin group and
    # before the rule is closed. Only for the rule this installation opened. Never throws.
    if ($WhatIfPreference -or $PreflightOnly -or -not $SetupHostRule -or -not $pimInstallMem.hostRule -or -not $pimInstallMem.signedIn -or $pimInstallMem.hostRuleAudited -or ($azSeam -and -not $AuditWriter)) { return }
    try {
        $t = $pimInstallMem.hostRule
        $ipNow = "$(& $SetupHostRule 'get' $t)".Trim()
        if (-not $ipNow -or (Test-InstallHostRuleForeign $t $ipNow)) { return }   # a rule that stays gets no 'closed' row
        $pimInstallMem.hostRuleAudited = $true
        if (-not (Get-Command Write-PimSetupHostRuleAudit -ErrorAction SilentlyContinue)) { . (Join-Path $here '_PimSqlAdminGroup.ps1') }
        $noDb = $(if (-not $pimPersonRelease.due) { 'the installation stopped before it set up its database' } elseif ("$($script:who.supportAppId)".Trim()) { 'the Invardia Support app does not write to the database' } else { '' })
        [void](Write-PimSetupHostRuleAudit -Server "$($t['server'])" -Ip $ipNow -Actor "installer:$($script:who.objectId)" -NoDatabase $noDb -SqlServerFqdn "$($names.sqlFqdn)" -SqlDatabase "$($names.sqlDatabase)" -TenantId "$($cfg.tenantId)" -SignedIn -Writer $AuditWriter)
    } catch { Write-Verbose "setup-host rule audit: $($_.Exception.Message)" }
}
function Close-InstallHostRule([scriptblock]$AuditWriter) {
    # REQ 98.4 (b): close the SQL firewall rule THIS install opened -- on every way out (the normal end, a failed step, a
    # resume), read back; the record leaves the state file only when the rule is gone, so a run that could not close it
    # hands it to the next one. A rule this install did not open has no record and is never touched. Not before the
    # sign-in passed (no browser sign-in just to close), and never under -WhatIf / -PreflightOnly (they change nothing).
    if ($WhatIfPreference -or $PreflightOnly -or -not $SetupHostRule -or -not $pimInstallMem.hostRule -or -not $pimInstallMem.signedIn) { return }
    $t = $pimInstallMem.hostRule
    try {
        Write-InstallHostRuleAudit -AuditWriter $AuditWriter    # already written on every way through Finish
        $ipThere = "$(& $SetupHostRule 'get' $t)".Trim()
        if (Test-InstallHostRuleForeign $t $ipThere) {
            $pimInstallMem.hostRule = $null; Save-InstallState
            Write-Host "    the database firewall rule '$($t['name'])' on $($t['server']) has another address now ($ipThere) than setup gave it -- it stays. If nobody uses it: Azure portal > SQL servers > $($t['server']) > Networking > Firewall rules, delete it" -ForegroundColor Yellow; return
        }
        if ($ipThere) { & $SetupHostRule 'remove' $t | Out-Null }
        if ("$(& $SetupHostRule 'get' $t)".Trim()) { Write-Host "    the database firewall rule '$($t['name'])' on $($t['server']) is still there -- the next run of this installation closes it" -ForegroundColor Yellow; return }
        if (Get-Command Set-PimSetupHostRuleNote -ErrorAction SilentlyContinue) { [void](Set-PimSetupHostRuleNote -SubscriptionId "$($t['subscriptionId'])" -Server "$($t['server'])") }   # gone: setup's note goes too
        $pimInstallMem.hostRule = $null
        Save-InstallState
        Write-Host "    the database firewall rule '$($t['name'])' this installation opened on $($t['server']) is closed" -ForegroundColor DarkGray
    } catch { Write-Host "    the database firewall rule '$($t['name'])' on $($t['server']) could not be closed now ($((("$($_.Exception.Message)") -split "`n")[0])) -- the next run of this installation closes it" -ForegroundColor Yellow }
}
# SQLADMIN-SUPPORT-NEVER-1 (decision 2e3e8e43): an installation run by the Invardia Support app never makes it a member of the SQL
# admin group, and every way it ends takes out any SQL admin group access the Support app holds -- the normal end, a failed step
# (Finish), a throw or an interrupted run (the finally at the end). A marker in the state folder is written before anything is
# changed and removed only when the cleanup is proven; the next run finishes what a stopped run left open, first.
$pimSupportClean = @{ due = $false; done = $false; marker = ''; appId = ''; result = $null }
function Invoke-InstallSupportCleanup {
    if (-not $pimSupportClean.due -or $pimSupportClean.done -or $WhatIfPreference -or $PreflightOnly) { return $pimSupportClean.result }
    $inv = $null
    if (-not $SupportSqlCleanup) {
        try { if (-not (Get-Command New-PimSqlAdminGroupInvokers -ErrorAction SilentlyContinue)) { . (Join-Path $here '_PimSqlAdminGroup.ps1') }; $inv = New-PimSqlAdminGroupInvokers -SubscriptionId $cfg.subscriptionId -TenantId $cfg.tenantId } catch { $inv = $null }
    }
    $r = Invoke-PimSupportAppSqlCleanup -Graph $(if ($inv) { $inv.Graph }) -Arm $(if ($inv) { $inv.Arm }) -SupportAppId $pimSupportClean.appId -SubscriptionId $cfg.subscriptionId `
             -ResourceGroup $names.resourceGroup -SqlServerName "$($names.sqlServer)" -MarkerPath $pimSupportClean.marker -RunId "$installId" -Close $SupportSqlCleanup
    $pimSupportClean.result = $r
    if ($r.ok) { $pimSupportClean.done = $true }
    Write-Host "    SQL admin group (Invardia Support app): $($r.detail)" -ForegroundColor $(if ($r.ok) { 'DarkGray' } else { 'Red' })
    return $r
}
# PIM 100.156 B (framework 12.23 P5) + R7-01 (review round 1): the installing PERSON is a member of the SQL admin group only for
# the length of the install. due = the deploy was started (it adds the person); the release runs ONCE: at the end of a good
# install, and on EVERY other way out -- a failed step (Finish) or a throw / an interrupted run (the finally at the end) -- so a
# failed install never leaves the person a standing database admin. A -Resume adds the person again (the deploy's prereq step).
# Never for an Invardia Support-app session (it is never a member: SQLADMIN-SUPPORT-NEVER-1).
$pimPersonRelease = @{ due = $false; attempted = $false; result = $null }
function Invoke-InstallPersonSqlRelease {
    if (-not $pimPersonRelease.due -or $pimPersonRelease.attempted -or $WhatIfPreference -or $PreflightOnly) { return $pimPersonRelease.result }
    if (-not "$($script:who.objectId)".Trim() -or "$($script:who.supportAppId)".Trim() -or -not $names -or -not "$($names.sqlServer)".Trim()) { return $null }
    $pimPersonRelease.attempted = $true
    $relR = $null
    try {
        if ($ReleaseSqlAdmin) { $relR = & $ReleaseSqlAdmin "$($script:who.objectId)" "$($names.sqlServer)" "$($names.resourceGroup)" }
        elseif (-not $azSeam) {
            if (-not (Get-Command Invoke-PimSqlAdminGroupSetupRelease -ErrorAction SilentlyContinue)) { . (Join-Path $here '_PimSqlAdminGroup.ps1') }
            $invR = New-PimSqlAdminGroupInvokers -SubscriptionId $cfg.subscriptionId -TenantId $cfg.tenantId
            $relR = Invoke-PimSqlAdminGroupSetupRelease -Graph $invR.Graph -Arm $invR.Arm -SubscriptionId $cfg.subscriptionId -SqlResourceGroup $names.resourceGroup `
                        -SqlServerName $names.sqlServer -MemberObjectId "$($script:who.objectId)" -Label 'the signed-in administrator' `
                        -Audit { param($gId, $gName) Write-PimSqlAdminGivenAudit -GroupId $gId -GroupName $gName -MemberObjectId "$($script:who.objectId)" -Actor "installer:$($script:who.objectId)" -TenantId $cfg.tenantId -SignedIn -SqlServerFqdn $names.sqlFqdn -SqlDatabase $names.sqlDatabase }
        }
    } catch { $relR = @{ ok = $false; reason = "$($_.Exception.Message)" } }
    $pimPersonRelease.result = $relR
    if ($relR) { Write-Host "    SQL admin group: $($relR.reason)" -ForegroundColor $(if ($relR.ok) { 'DarkGray' } else { 'Yellow' }) }
    return $relR
}
function Finish([int]$Code) {
    # the order: the audit rows, the memberships, the firewall rule LAST (without it this computer cannot write to the database)
    Write-InstallHostRuleAudit
    try { $scF = Invoke-InstallSupportCleanup; if ($scF -and -not $scF.ok -and $Code -eq 0) { $Code = 1 } } catch { Write-Host "    the SQL admin group cleanup stopped: $($_.Exception.Message) -- the next run of this installation finishes it" -ForegroundColor Red; if ($Code -eq 0) { $Code = 1 } }
    # R7-01: a failed install takes the person out of the SQL admin group too (not read back = said, never silent)
    try {
        $prF = Invoke-InstallPersonSqlRelease
        if ($prF -and -not [bool]$prF.ok) {
            Write-Host "    your removal from the SQL admin group was not read back (you may still be a database admin) -- an administrator who may change the SQL admin group's members removes you there" -ForegroundColor Red
            if ($Code -eq 0) { $Code = 1 }
        }
    } catch { Write-Host "    your removal from the SQL admin group stopped: $($_.Exception.Message) -- an administrator who may change the SQL admin group's members removes you there" -ForegroundColor Red; if ($Code -eq 0) { $Code = 1 } }
    try { Close-InstallHostRule } catch { Write-Verbose "setup-host rule close failed: $($_.Exception.Message)" }
    Remove-Item Env:\PIM_GUIDED_INSTALL_RUN -ErrorAction SilentlyContinue
    $global:LASTEXITCODE = $Code; exit $Code
}

# ================================================================== 1. the answers (the parameters)
Emit 'config' 'started'
# ONE-LINE-INSTALL (owner 2026-11-02): the answers = the parameters, nothing else (ConvertTo-PimInstallAnswers builds the
# answers object Test-PimInstallConfig validates; every check, name and step below runs on it).
$cliAnswers = @{ tenantId = $TenantId; subscriptionId = $SubscriptionId; location = $Location; resourceGroup = $ResourceGroup
                 superAdmins = @($SuperAdmins); alertRecipients = @($AlertRecipients); mailSender = $MailSender; portalUsers = @($PortalUsers)
                 vnetAddressPrefix = $VnetAddressPrefix; subnetAddressPrefix = $SubnetAddressPrefix; exposure = $Exposure
                 edition = $Edition; updateRing = $UpdateRing; keyVaultName = $KeyVaultName
                 installId = "$($pimCli['InstallId'])"; supportAppId = $SupportAppId; supportAccess = $SupportAccess }
# a switch is an answer only when it is GIVEN (a "False" text would read as true)
if ($AllowAllMembers) { $cliAnswers['allowAllMembers'] = $true }
if ($EngineAzureRootUserAccessAdmin) { $cliAnswers['engineAzureRootUserAccessAdmin'] = $true }
if ($WebAppAlwaysOn) { $cliAnswers['webAppAlwaysOn'] = $true }   # WEBAPP-ONDEMAND-1 point 2
# PRIVATE NETWORK (INSTALL-1 item 5): SI's names, only what was GIVEN (Test-PimInstallNetworkAnswers checks them)
foreach ($nk in 'VnetId', 'VnetName', 'AppsSubnetName', 'AppsSubnetPrefix', 'EndpointsSubnetName', 'EndpointsSubnetPrefix', 'PrivateDnsZonesResourceGroupId', 'HubVnetId', 'WebAppAccess') {
    if ($pimCli.ContainsKey($nk)) { $cliAnswers[$nk.Substring(0, 1).ToLowerInvariant() + $nk.Substring(1)] = "$($pimCli[$nk])" }
}
foreach ($nk in 'PrivateNetwork', 'LinkZonesToHub', 'PeerToHub') { if ($pimCli.ContainsKey($nk) -and [bool]$pimCli[$nk]) { $cliAnswers[$nk.Substring(0, 1).ToLowerInvariant() + $nk.Substring(1)] = $true } }
# rule 11d: the return route's answers (a list + one address), only what was GIVEN (Test-PimInstallNetworkAnswers checks them)
if ($pimCli.ContainsKey('InternalRanges')) { $cliAnswers['internalRanges'] = @(@($pimCli['InternalRanges']) | ForEach-Object { "$_" -split '[,;\s]+' } | Where-Object { "$_".Trim() }) }
if ($pimCli.ContainsKey('FirewallIp')) { $cliAnswers['firewallIp'] = "$($pimCli['FirewallIp'])" }
$ans = ConvertTo-PimInstallAnswers -Parameters $cliAnswers
if (@($ans.missing).Count) {
    Emit 'config' 'failed' ("missing: " + (@($ans.missing | ForEach-Object { '-' + $_.Substring(0, 1).ToUpperInvariant() + $_.Substring(1) }) -join ' and ') + " -- the Microsoft Entra tenant and the Azure subscription to install PIM Manager into") 'Run the command again with them:' "-TenantId '<tenant id>' -SubscriptionId '<subscription id>'"
    Finish 3
}
$chk = Test-PimInstallConfig -Config $ans.answers
if (-not $chk.ok) { Emit 'config' 'failed' ("the answers cannot be used: " + (@($chk.errors) -join '; ')) 'Correct the parameters, then run the command again.'; Finish 3 }
$cfg = $chk.config
$installId = $cfg.installId
# No edition given = the free COMMUNITY edition, said in one calm line. Trial / Pro install the same way with the Pro updater
# and no licence: the licence is added in PIM Manager > Settings > Licence after the installation (ConvertTo-PimInstallDeployArgs).
$autoCommunity = $false
if (-not $ans.editionGiven) { $cfg.edition = 'community'; $autoCommunity = $true }
$community = ("$($cfg.edition)" -eq 'community')
$licenceLater = -not $community
$licenceHint = 'sign in to PIM Manager and add your licence in Settings > Licence -- the Pro features switch on with it'
if ($autoCommunity) { Write-Host '    This installs PIM Manager Community (free). For Pro, run the same command with -Edition Pro; you can also add a licence later in PIM Manager > Settings > Licence.' -ForegroundColor Cyan }
# COMMUNITY-CLAIM-ON-YES (owner 2026-11-11): ONE question for a Community install, asked here (before anything is created),
# acted on at the licence step. Both switches = a contradiction (exit 3). Pro / Trial: never asked, nothing recorded.
if ($ConnectToInvardia -and $NoConnectToInvardia) { Emit 'config' 'failed' 'give -ConnectToInvardia or -NoConnectToInvardia, not both' 'Run the command again with one of them.'; Finish 3 }
$pimConnect = $null
if ($community) {
    $ccMode = if ($ConnectToInvardia) { 'yes' } elseif ($NoConnectToInvardia) { 'no' } else { 'ask' }
    $ccInteractive = $false
    if ($ReadConnectAnswer) { $ccInteractive = $true }
    elseif (-not $WhatIfPreference -and -not $PreflightOnly -and -not $azSeam) {   # an offline test run (-Az seam) never prompts
        try { $ccInteractive = [bool]([Environment]::UserInteractive -and $Host.Name -eq 'ConsoleHost' -and -not [Console]::IsInputRedirected -and -not (@([Environment]::GetCommandLineArgs()) -match '^-(?i)noni')) } catch { $ccInteractive = $false }
    }
    $ccRead = if ($ReadConnectAnswer) { $ReadConnectAnswer } else { { param($Question) Read-Host "$Question [y/N]" } }
    $pimConnect = Resolve-PimCommunityConnectAnswer -Mode $ccMode -Interactive $ccInteractive -ReadAnswer $ccRead
    Write-Host "    $($pimConnect.line)" -ForegroundColor $(if ($pimConnect.connect) { 'Cyan' } else { 'DarkGray' })
}
$defaultStatePath = Get-PimInstallDefaultStatePath -InstallId $installId
if (-not "$StatePath".Trim()) { $StatePath = $defaultStatePath }
$state = Read-PimInstallState -StatePath $StatePath
if ($state.installId -eq $installId) { $pimInstallMem.sqlMembers = @($state.sqlAdminGroupMembers | Where-Object { $_ }) }
$done = New-Object System.Collections.Generic.List[string]
if ($Resume -and $state.installId -eq $installId) { foreach ($c in $state.completed) { $done.Add("$c") | Out-Null } }
function Mark([string]$Id) { if (-not $done.Contains($Id)) { $done.Add($Id) | Out-Null }; Save-InstallState }
$fullPath = { param([string]$p) if (-not "$p".Trim()) { return '' }; try { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath("$p".Trim()) } catch { "$p".Trim() } }
# The printed resume command: the installer by its full path (a new PowerShell window needs no function defined), the SAME
# choices this run was given, -Resume. Parameters only -- never a file to write. INSTALL-LINE-MINIMAL (owner 2026-11-03):
# the line carries only the tenant, the subscription, the region and the choices that differ from the default --
# Get-PimInstallLineArgs leaves out a default restated (the launcher passes -Edition Community / -UpdateRing 3), an empty
# value, a parameter of an option not chosen, and the state folder when it is the one the installation derives by itself.
$stateFull = & $fullPath $StatePath
$cliResume = Get-PimInstallLineArgs -Given $pimCli -StatePath $stateFull -DefaultStatePath (& $fullPath $defaultStatePath)
$resumeCmd = "& '$PSCommandPath'$cliResume -Resume"
$editionText = if ($community) { 'Community (no licence needed)' } else { "$((Get-Culture).TextInfo.ToTitleCase("$($cfg.edition)")) -- installed without a licence; afterwards $licenceHint" }
Emit 'config' 'ok' ("PIM Manager $($script:PimInstallVersion): installing into resource group '$($cfg.resourceGroup)' in $($cfg.location); edition: $editionText") -Detail @{ resourceGroup = $cfg.resourceGroup; location = $cfg.location; edition = $cfg.edition }
$names = Get-PimInstallNames -Config $cfg
# REQ 98.4 (b): the SQL firewall rule of THIS install (a single-tenant install; a managed tenant's build owns its own window
# and closes it in its last step). A record in the state file counts only when it names exactly this install's rule.
$hostRuleTarget = [ordered]@{ name = 'AllowSetupHost'; server = "$($names.sqlServer)"; resourceGroup = "$($names.resourceGroup)"; subscriptionId = "$($cfg.subscriptionId)" }
if ($state.installId -eq $installId -and (Test-PimInstallSetupHostRuleRecord -Record $state.setupHostRule -Target $hostRuleTarget)) { $pimInstallMem.hostRule = $state.setupHostRule }

# ================================================================== 1b. framework 8.13: the handed-over sign-in
# Each audience is checked on its own claims (Import-PimHandoffTokens, PIM-Rest.ps1): this installation's tenant, a signed-in
# USER (not an application), more than 5 minutes left. A token for ANOTHER tenant refuses the whole handoff and stops here
# (the bootstrap and the answers disagree about the tenant -- nothing is used and no browser opens). Any other refusal, or an
# audience that was not handed over, falls back to PIM's own browser sign-in for that audience only, when it is first needed.
# Only the reasons are ever printed or reported -- never token text.
# APP-IDENTITY INSTALL (owner via Invardia 2026-10-21, Install-Invardia -ViaSupportApp): inside a Connect-InvardiaSupport
# session the handoff carries the Invardia Support APP's tokens -- accepted for exactly that app of THIS tenant, never another.
$script:handoffAppId = ''
$isa = $global:InvardiaSupportState
# INSTALL-1 ALIGN (6): -ViaSupportApp makes the Support-app install explicit -- without a Connect-InvardiaSupport session for
# THIS tenant it stops here, before any sign-in or change. Without the switch nothing changes.
if ($ViaSupportApp -and -not ($isa -is [hashtable] -and "$($isa.TenantId)".Trim() -ieq "$($cfg.tenantId)".Trim())) {
    Emit 'preflight-signin' 'failed' "-ViaSupportApp: this PowerShell window has no Invardia Support session for tenant $($cfg.tenantId) -- nothing was changed" 'Connect the Invardia Support app for this tenant first, then run the command again:' 'Connect-InvardiaSupport.ps1 -Environment <handle>'
    Finish 2
}
if ($isa -is [hashtable] -and "$($isa.TenantId)".Trim() -ieq "$($cfg.tenantId)".Trim() -and "$($isa.AppId)" -match '^[0-9a-fA-F-]{36}$') { $script:handoffAppId = "$($isa.AppId)".Trim().ToLowerInvariant() }
$script:handoff = Import-PimHandoffTokens -Json $script:PimHandoffRaw -TenantId $cfg.tenantId -AllowedAppId $script:handoffAppId
$script:PimHandoffRaw = $null
$script:handoffBrowserFor = @()
if ($script:handoff.present) {
    if ($script:handoff.refused) {
        Emit 'signin' 'failed' "$($script:handoff.reason)" 'Start the installation again and sign in with an account of the tenant -TenantId names (or correct -TenantId):' ''
        Finish 2
    }
    foreach ($f in @($script:handoff.fallback)) {
        $script:handoffBrowserFor += "$($f.audience)"
        Write-Host "    the sign-in handed over for $($f.audience) is not used: $($f.reason) -- you sign in in the browser for it when it is needed" -ForegroundColor Yellow
    }
    foreach ($need in 'https://management.azure.com', 'https://graph.microsoft.com', 'https://database.windows.net') {
        if (-not $script:handoff.accepted.ContainsKey((Get-PimHandoffAudienceKey $need)) -and -not @($script:handoff.fallback | Where-Object { (Get-PimHandoffAudienceKey $_.audience) -eq (Get-PimHandoffAudienceKey $need) }).Count) {
            $script:handoffBrowserFor += $need
            Write-Host "    no sign-in was handed over for $need -- you sign in in the browser for it when it is needed" -ForegroundColor DarkGray
        }
    }
    if ($script:handoff.accepted.Count) { $global:PimHandoffTokens = @{ tenantId = "$($cfg.tenantId)".Trim().ToLowerInvariant(); tokens = $script:handoff.accepted } }
}

# ================================================================== 2. preflight
$who = $null
$preflightFailed = $false
function Pre([string]$Id, [scriptblock]$Body) {
    if ($done.Contains($Id) -and $Id -ne 'preflight-signin') { Emit $Id 'skipped' 'already checked (resume)'; return }
    Emit $Id 'started'
    try { $r = & $Body } catch { $r = @{ state = 'failed'; message = "the check could not run: $($_.Exception.Message)" } }
    Emit $Id $r.state "$($r.message)" "$($r.actionText)" "$($r.actionCommand)"
    if ($r.state -eq 'failed') { $script:preflightFailed = $true } else { Mark $Id }
}

Pre 'preflight-signin' {
    # section 100.41: a real install signs in over REST (Get-PimSignedInIdentity: the Support-app session, else the browser);
    # the az-shaped -Az seam (Get-PimInstallSignedInIdentity, _PimGuidedInstall.ps1) is for the offline tests only.
    $script:who = if ($azSeam) { Get-PimInstallSignedInIdentity -TenantId $cfg.tenantId -SubscriptionId $cfg.subscriptionId -Az $Az } else { Get-PimSignedInIdentity -TenantId $cfg.tenantId -SubscriptionId $cfg.subscriptionId }
    if (-not $script:who.ok) { return @{ state = 'failed'; message = $script:who.reason; actionText = 'Run the installation in a PowerShell window (a browser sign-in opens), or connect the Invardia Support app first:'; actionCommand = 'Connect-InvardiaSupport.ps1 -Environment <handle>' } }
    # 2026-10-06 (SI finding K): with no superAdmins named, the PERSON who installs becomes the Manager's first SuperAdmin.
    # The Invardia Support app is an application -- it must never be that admin. Refused before anything is written.
    # APP-IDENTITY INSTALL (owner via Invardia 2026-10-21): superAdmins / portalUsers come ONLY from the answers -- an
    # application is never "the signed-in admin". A bad ANSWER, so exit 3 (nothing was touched), with the line to add.
    # R7-03: FIRST-SUPERADMIN-1 (Invardia 2026-11-20) seeds ONLY -FirstSuperAdminUpn on a Support-app install -- a -SuperAdmins
    # list is never turned into the named admin. A Support-app install without it used to deploy everything, seed nobody and
    # then fail the end-of-install check (exit 1). It is now refused HERE, before anything is written (exit 3, the line to add).
    if ("$($script:who.supportAppId)".Trim() -and -not "$FirstSuperAdminUpn".Trim()) {
        $script:appNoAdmins = $true
        $hasList = [bool]@($cfg.superAdmins | Where-Object { "$_".Trim() }).Count
        return @{ state = 'failed'; message = $(if ($hasList) { 'the installation runs as an application (the Invardia Support app): -SuperAdmins alone seeds nobody -- name the customer''s first administrator with -FirstSuperAdminUpn (nothing was changed)' } else { 'the installation runs as an application (the Invardia Support app), so it cannot make the installer the PIM Manager administrator -- name the customer''s first administrator with -FirstSuperAdminUpn (nothing was changed)' }); actionText = 'Name the first administrator with -FirstSuperAdminUpn, then start the installation again:'; actionCommand = '-FirstSuperAdminUpn admin@contoso.com' }
    }
    @{ state = 'ok'; message = "signed in as $($script:who.userName)" }
}
if ($preflightFailed) { Finish $(if ($script:appNoAdmins) { 3 } else { 2 }) }
$pimInstallMem.signedIn = $true   # REQ 98.4 (b): from here a way out may close this install's own SQL firewall rule (Close-InstallHostRule)
# framework 8.13: ONE event says HOW the person signed in, so Invardia's tracked install can show it. Audience names and
# the source only -- never token content. "Through Invardia" = the Azure (ARM) sign-in the checks above used was handed over.
$hoAccepted = @(if ($script:handoff -and $script:handoff.accepted) { @($script:handoff.accepted.Keys) | Sort-Object })
if ($hoAccepted -contains (Get-PimHandoffAudienceKey 'https://management.azure.com')) {
    Emit 'signin' 'ok' $(if ("$($script:handoff.kind)" -eq 'app') { 'signed in once through Invardia (handoff) as the Invardia Support app' } else { 'signed in once through Invardia (handoff)' }) -Detail ([ordered]@{ source = 'handoff'; principal = $(if ("$($script:handoff.kind)" -eq 'app') { 'application' } else { 'user' }); handedOver = @($hoAccepted); browserFor = @($script:handoffBrowserFor) })
} elseif ("$($who.supportAppId)".Trim()) {
    Emit 'signin' 'ok' 'signed in as the Invardia Support app' -Detail ([ordered]@{ source = 'support-app'; handedOver = @($hoAccepted) })
} else {
    Emit 'signin' 'ok' 'signed in in the browser' -Detail ([ordered]@{ source = 'browser'; handedOver = @($hoAccepted) })
}

# GLOBAL-NAME-TOKEN-1 (framework 12.11d, owner 2026-12-04; PIM 3.1.82): a NEW install's globally unique names (database server,
# registry, Key Vault) carry a 12-hex token; an EXISTING or half-done install keeps the token its resources already carry (6 hex
# before 3.1.82 -- Azure cannot rename). Decided ONCE, right after the sign-in and on EVERY run (a resume included -- never
# inside a check a resume skips), from reads of the install's own resource group only. The names below follow it.
# Review B 3.1.82 (blocker): THREE states -- found / not there (a plain 404, or a group without these names) / NOT READABLE
# (401 / 403 / 429 / 5xx / network). Not readable = STOP before anything is created: the 12-hex names are never used on a
# failed read. The read is ONE list of the resource group (Invoke-PimInstallRestRead 'resource list', which throws on a failed
# read -- the default az wrapper would turn a failure into ''), so the database server, registry AND Key Vault are probed. The
# chosen token goes into the install's state file and a resume reads it back as the pinned token.
# Review of 3.1.82, lupd round 3: the answers' installToken is -Pinned; the STATE FILE's token is -Recorded (kept only when it
# is this install id's own token); and a FAILED read stops the install whatever is pinned (-ReadError).
$tokPinned = if ($cfg.PSObject.Properties['installToken'] -and "$($cfg.installToken)".Trim()) { "$($cfg.installToken)" } else { '' }
$tokRecorded = if ($state.installId -eq $installId) { "$($state.installToken)" } else { '' }
$tokRgNames = @(); $tokRgItems = @(); $tokRgErr = ''
try {
    $tokArgs = @('resource', 'list', '-g', $cfg.resourceGroup, '--subscription', $cfg.subscriptionId, '-o', 'json')
    # the offline seam answers az-shaped; '' there = nothing in the group. The real read is REST and never answers '' (it throws).
    $tokText = if ($azSeam) { "$(@(& $Az $tokArgs) -join "`n")".Trim() } else { "$(Invoke-PimInstallRestRead -AzArgs $tokArgs)".Trim() }
    if ($tokText) { $tokList = $tokText | ConvertFrom-Json -ErrorAction Stop; $tokRgNames = @(@($tokList.names) | Where-Object { $_ } | ForEach-Object { "$_".ToLowerInvariant() }); $tokRgItems = @($tokList.items | Where-Object { $_ }) }
} catch { $tokRgErr = ((("$($_.Exception.Message)") -split "`n")[0]); if (-not $tokRgErr) { $tokRgErr = 'the read failed' } }
$tokRes = Resolve-PimInstallNameToken -InstallId $installId -Pinned $tokPinned -Recorded $tokRecorded -ReadError $tokRgErr -Exists {
    param($Kind, $Name)
    if ($tokRgErr) { throw $tokRgErr }
    return ($tokRgNames -contains "$Name".ToLowerInvariant())
}
if ($tokRes.stop) {
    $tokAction = if ("$($tokRes.source)" -eq 'ambiguous') { "Remove (or move to another resource group) the set of names in resource group '$($cfg.resourceGroup)' that is not in use, then resume:" }
                 else { "Give the signed-in account Reader on resource group '$($cfg.resourceGroup)' (Azure portal > Resource groups > $($cfg.resourceGroup) > Access control (IAM)), then resume:" }
    Emit 'preflight-names' 'failed' "$($tokRes.reason)" $tokAction $resumeCmd
    Finish 2
}
$pimInstallMem.installToken = "$($tokRes.token)"
if ("$($tokRes.token)" -ne "$($names.token)") {
    $cfg | Add-Member -NotePropertyName installToken -NotePropertyValue "$($tokRes.token)" -Force
    $names = Get-PimInstallNames -Config $cfg
    $hostRuleTarget.server = "$($names.sqlServer)"
    if ($state.installId -eq $installId -and (Test-PimInstallSetupHostRuleRecord -Record $state.setupHostRule -Target $hostRuleTarget)) { $pimInstallMem.hostRule = $state.setupHostRule }
} elseif (-not $cfg.PSObject.Properties['installToken']) { $cfg | Add-Member -NotePropertyName installToken -NotePropertyValue "$($tokRes.token)" -Force }
Write-Host "    names: $($tokRes.reason) ($($names.sqlServer), $($names.acr), $($names.keyVault))" -ForegroundColor DarkGray

# ENV-CAPACITY-1: an install cannot move to another region. Decided on EVERY run (a resume too), from the same list, before
# anything is changed: another -Location than the region this install is in stops; no -Location = the region that is there.
$regV = Get-PimInstallRegionVerdict -Config $cfg -Names $names -Items $tokRgItems -Given $pimCli -ScriptPath $PSCommandPath -StatePath $stateFull -DefaultStatePath (& $fullPath $defaultStatePath)
if ($regV.action -eq 'stop') { Emit 'preflight-names' 'failed' $regV.message $regV.actionText $regV.actionCommand; Finish 2 }
if ($regV.action -eq 'use') { $cfg.location = $regV.region; Write-Host "    region: $($regV.message)" -ForegroundColor Cyan }

Pre 'preflight-target' {
    $acc = Az-Json @('account', 'show', '--subscription', $cfg.subscriptionId)
    if (-not $acc) { return @{ state = 'failed'; message = "subscription $($cfg.subscriptionId) is not visible to $($who.userName)" } }
    if ("$($acc.tenantId)" -ine $cfg.tenantId) { return @{ state = 'failed'; message = "subscription $($cfg.subscriptionId) belongs to tenant $($acc.tenantId), not $($cfg.tenantId)" } }
    if ("$($acc.state)" -and "$($acc.state)" -ne 'Enabled') { return @{ state = 'failed'; message = "subscription '$($acc.name)' is $($acc.state)" } }
    @{ state = 'ok'; message = "subscription '$($acc.name)' in tenant $($cfg.tenantId)" }
}

$script:rights = $null
Pre 'preflight-rights' {
    $roles = @((Az-Text @('role', 'assignment', 'list', '--assignee', $who.objectId, '--scope', "/subscriptions/$($cfg.subscriptionId)", '--include-inherited', '--include-groups', '--subscription', $cfg.subscriptionId, '--query', '[].roleDefinitionName', '-o', 'tsv')) -split "`r?`n" | Where-Object { "$_".Trim() })
    # 2026-10-06 (install rehearsal): the Invardia Support app is an application -- there is no /me. Read ITS directory roles
    # and its Graph app permissions (the 'roles' claim of its own Graph token); the warning was false for it.
    $appRoles = @()
    if ("$($who.supportAppId)".Trim()) {
        $dir = Get-InstallRest "https://graph.microsoft.com/beta/servicePrincipals/$($who.objectId)/transitiveMemberOf/microsoft.graph.directoryRole?`$select=roleTemplateId" 'https://graph.microsoft.com'
        $gt = Az-Json @('account', 'get-access-token', '--subscription', $cfg.subscriptionId, '--resource', 'https://graph.microsoft.com')
        try {
            $seg = "$($gt.accessToken)".Split('.')[1].Replace('-', '+').Replace('_', '/'); $seg += '=' * ((4 - $seg.Length % 4) % 4)
            $appRoles = @((([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($seg))) | ConvertFrom-Json).roles)
        } catch { $appRoles = @() }
    } else {
        $dir = Get-InstallRest 'https://graph.microsoft.com/beta/me/transitiveMemberOf/microsoft.graph.directoryRole?$select=roleTemplateId' 'https://graph.microsoft.com'
    }
    $tpl = @(@($dir.value) | ForEach-Object { "$($_.roleTemplateId)" })
    $isApp = [bool]"$($who.supportAppId)".Trim()
    $v = Get-PimInstallRightsVerdict -AzureRoles $roles -DirectoryRoleTemplateIds $tpl -AppRoles $appRoles -IsApp:$isApp
    $script:rights = $v
    if (-not $v.azureOk) { return @{ state = 'failed'; message = $v.message; actionText = 'Ask a subscription Owner to grant you Owner (or Contributor + User Access Administrator) on this subscription -- Azure portal > Subscriptions > the subscription > Access control (IAM) > Add role assignment:'; actionCommand = "$($who.userName) -> Owner on /subscriptions/$($cfg.subscriptionId)" } }
    if (-not $v.entraOk) { return @{ state = 'warning'; message = $v.message } }
    @{ state = 'ok'; message = $(if ($isApp) { 'Owner-level rights on the subscription and every Microsoft Graph application permission the installation uses' } else { 'Owner-level rights on the subscription and an active directory admin role' }) }
}

Pre 'preflight-providers' {
    $need = @(Get-PimSetupProviderList)   # the list the prerequisites step registers (INSTALL-PROVIDERS-1: one list)
    $missing = @($need | Where-Object { (Az-Text @('provider', 'show', '-n', $_, '--subscription', $cfg.subscriptionId, '--query', 'registrationState', '-o', 'tsv')) -ne 'Registered' })
    if (-not $missing.Count) { return @{ state = 'ok'; message = 'all required resource providers are registered' } }
    if ($script:rights -and $script:rights.azureOk) { return @{ state = 'ok'; message = "will be registered by the installation: $($missing -join ', ')" } }
    @{ state = 'failed'; message = "not registered: $($missing -join ', ')"; actionText = 'Ask a subscription Owner to register them -- Azure portal > Subscriptions > the subscription > Resource providers > select each > Register:'; actionCommand = ($missing -join ', ') }
}

Pre 'preflight-names' {
    $msgs = @()
    $grp = Az-Json @('group', 'show', '-n', $names.resourceGroup, '--subscription', $cfg.subscriptionId)
    if ($grp) { $msgs += "resource group '$($names.resourceGroup)' exists and is used" ; if ("$($grp.location)" -and "$($grp.location)" -ne $cfg.location) { $msgs += "(it is in $($grp.location); the new resources go to $($cfg.location))" } }
    $ours = if ($grp) { Az-Json @('sql', 'server', 'show', '-g', $names.resourceGroup, '-n', $names.sqlServer, '--subscription', $cfg.subscriptionId) } else { $null }
    if (-not $ours -and ($tokRgNames -contains "$($names.sqlServer)".ToLowerInvariant())) { $ours = $true }   # the group list read above
    # GLOBAL-NAME-TOKEN-1 point 3: a globally unique name another subscription / tenant holds stops HERE, before anything is
    # created, in plain words with the way out (Get-PimInstallNameTakenMessage) -- never a raw 409 from a later create.
    if (-not $ours -and (& $ResolveHost $names.sqlFqdn)) { return @{ state = 'failed'; message = (Get-PimInstallNameTakenMessage -Kind sql -Name $names.sqlServer) } }
    $acrFree = Az-Text @('acr', 'check-name', '-n', $names.acr, '--subscription', $cfg.subscriptionId, '--query', 'nameAvailable', '-o', 'tsv')
    if ($acrFree -eq 'false') {
        $acrOurs = if ($grp) { Az-Json @('acr', 'show', '-g', $names.resourceGroup, '-n', $names.acr, '--subscription', $cfg.subscriptionId) } else { $null }
        if (-not $acrOurs -and ($tokRgNames -contains "$($names.acr)".ToLowerInvariant())) { $acrOurs = $true }
        if (-not $acrOurs) { return @{ state = 'failed'; message = (Get-PimInstallNameTakenMessage -Kind acr -Name $names.acr) } }
    }
    $kvFree = Az-Text @('keyvault', 'check-name', '-n', $names.keyVault, '--subscription', $cfg.subscriptionId, '--query', 'nameAvailable', '-o', 'tsv')
    if ($kvFree -eq 'false') {
        # ours = in the install's own resource group, from the list read above (a read that worked -- a failed read stopped the
        # install before this check, so a failed read is never "taken elsewhere"); held = a DELETED vault of this name anywhere
        # in the subscription (as New-PimTenantKeyVault does)
        $kvOurs = ($tokRgNames -contains "$($names.keyVault)".ToLowerInvariant())
        if (-not $kvOurs) {
            # review of 3.1.82, lupd round 3: read DIRECTLY (Invoke-PimInstallRestRead throws on a failed read) -- the Az-Text
            # wrapper turns a failure into '', which read as "not held, so taken elsewhere". A failed read STOPS: the
            # deleted-vault state is unknown, and "taken by another subscription" is never said on a read that did not work.
            $kvDelArgs = @('keyvault', 'list-deleted', '--subscription', $cfg.subscriptionId, '--query', '[].name', '-o', 'tsv')
            $kvDel = ''
            try { $kvDel = if ($azSeam) { "$(@(& $Az $kvDelArgs) -join "`n")" } else { "$(Invoke-PimInstallRestRead -AzArgs $kvDelArgs)" } }
            catch {
                $kvWhy = ((("$($_.Exception.Message)") -split "`n")[0]); if (-not $kvWhy) { $kvWhy = 'the read failed' }
                return @{ state = 'failed'; message = "the Key Vault name '$($names.keyVault)' is not free, and the subscription's deleted Key Vaults could not be read ($kvWhy) -- whether a deleted vault of this install holds it is unknown, so nothing was created and no new -InstallId is advised"
                          actionText = "Give the signed-in account Reader (or more) on subscription $($cfg.subscriptionId), then resume:"; actionCommand = $resumeCmd }
            }
            $kvHeld = @("$kvDel" -split "`r?`n" | Where-Object { "$_".Trim() -ieq "$($names.keyVault)" }).Count -gt 0
            return @{ state = 'failed'; message = (Get-PimInstallNameTakenMessage -Kind kv -Name $names.keyVault -Held $kvHeld) }
        }
    }
    $msgs += "names: $($names.sqlServer), $($names.acr), $($names.keyVault), $($names.environment)"
    @{ state = 'ok'; message = ($msgs -join ' ') }
}

# PRIVATE NETWORK (INSTALL-1 item 5): a -PrivateNetwork install reads, before anything is created, the network it is given
# (-VnetId: there, same region, subnets usable / free), the hub's range (no overlap) and the central zones (there -- they are
# never created). Reads only; the verdict is Get-PimInstallNetworkVerdict (pure, _PimGuidedInstall.ps1). A public install
# has no such step.
if ($cfg.privateNetwork) {
    Write-Host "    network: PRIVATE -- PIM Manager has no public address (Container Apps environment internal, database over a private endpoint)" -ForegroundColor Cyan
    # PRIVATE-NO-TLS-INSPECT-1 point 1 (framework, owner 2026-12-07): BEFORE anything is created, the hosts each subnet must
    # reach with no TLS inspection (the same lines are in the network hand-off and the private-install docs)
    foreach ($tl in @(Get-PimInstallNoTlsInspectionLines -Config $cfg)) { Write-Host "    $tl" -ForegroundColor Yellow }
    Pre 'preflight-network' {
        $armGet = { param([string]$Id, [string]$Api) if (-not "$Id".Trim()) { return $null }; Get-InstallRest "https://management.azure.com$("$Id".Trim())?api-version=$Api" 'https://management.azure.com/' }
        $vn = if ("$($cfg.vnetId)".Trim()) { & $armGet $cfg.vnetId '2023-09-01' } else { $null }
        # PRIVATE-NO-TLS-INSPECT-1: a subnet of your network whose route table sends 0.0.0.0/0 to a firewall appliance -> ask to
        # confirm the exemption (reads only; the setupSteps step 'private-no-tls-inspection' follows it after the install)
        $tlsAsk = Get-PimInstallTlsApplianceAsk -Config $cfg -Vnet $vn -GetRouteTable { param($rtId) & $armGet $rtId '2023-09-01' }
        if ($tlsAsk) { Write-Host "    $tlsAsk" -ForegroundColor Yellow }
        $hb = if ("$($cfg.hubVnetId)".Trim()) { & $armGet $cfg.hubVnetId '2023-09-01' } else { $null }
        $zs = @{}
        if ("$($cfg.privateDnsZonesResourceGroupId)".Trim()) { foreach ($z in @(Get-PimInstallPrivateZoneNames)) { $zs[$z] = Get-InstallRestRefused "https://management.azure.com$("$($cfg.privateDnsZonesResourceGroupId)".Trim())/providers/Microsoft.Network/privateDnsZones/$z`?api-version=2020-06-01" 'https://management.azure.com/' } }   # rule 16: found | missing | refused
        Get-PimInstallNetworkVerdict -Config $cfg -Vnet $vn -Hub $hb -Zones $zs
    }
}

# 100.62 THE CUSTOMER DECIDES THE REGION: no region list -- this step reads, for THIS subscription, whether every service PIM
# Manager creates is offered in the chosen region (ARM provider locations + Azure SQL's capabilities: region open, Standard S0),
# names exactly what is missing and suggests the nearest region that has all of it. Reads only; the step id is kept (the
# progress feed and Invardia's wizard know it).
Pre 'preflight-sql-region' {
    # REGION-ACCEPTS-NEW (framework installer rule 9): also an ARM deployment VALIDATE of the install's own resources (creates
    # nothing) -- a region can offer every service and still refuse NEW resources for this subscription. A policy refusal or a
    # 403 is a warning ("could not be checked"), never a stop.
    $rgPost = $HttpPost
    if (-not $rgPost -and -not $pimHttpSeamGiven -and -not $azSeam) {
        $rgPost = {
            param([string]$Url, [string]$Body)
            $t = Az-Json @('account', 'get-access-token', '--subscription', $cfg.subscriptionId, '--resource', 'https://management.azure.com/')
            if (-not "$($t.accessToken)") { return @{ StatusCode = 0; Content = 'no ARM token' } }
            # 5.1 and 7: a 4xx answer throws -- its status from the response, its body from ErrorDetails
            try {
                $r = Invoke-WebRequest -Method POST -Uri $Url -Headers @{ Authorization = "Bearer $($t.accessToken)" } -ContentType 'application/json; charset=utf-8' -Body $Body -TimeoutSec 120 -UseBasicParsing
                @{ StatusCode = [int]$r.StatusCode; Content = "$($r.Content)" }
            } catch {
                $resp = $_.Exception.Response
                @{ StatusCode = $(if ($resp) { [int]$resp.StatusCode } else { 0 }); Content = $(if ("$($_.ErrorDetails.Message)") { "$($_.ErrorDetails.Message)" } else { "$($_.Exception.Message)" }) }
            }
        }
    }
    $rgArgs = @{}
    if ($rgPost) {
        $rgNames = Get-PimInstallNames -Config $cfg
        $rgUrlPost = { param([string]$Path, [string]$Body) & $rgPost ("https://management.azure.com$Path") $Body }.GetNewClosure()
        $rgExists = $null -ne (Get-InstallRest "https://management.azure.com/subscriptions/$($cfg.subscriptionId)/resourcegroups/$($rgNames.resourceGroup)?api-version=2021-04-01" 'https://management.azure.com/')
        $rgIsApp = [bool]"$($who.supportAppId)".Trim()
        $rgArgs = @{ Post = $rgUrlPost; ProbeNames = $rgNames; ResourceGroup = "$($rgNames.resourceGroup)"; ResourceGroupExists = $rgExists; TenantId = "$($cfg.tenantId)"
                     AdminObjectId = $(if ($rgIsApp) { "$($who.supportAppId)" } else { "$($who.objectId)" }); AdminType = $(if ($rgIsApp) { 'Application' } else { 'User' }); PrivateNetwork = [bool]$cfg.privateNetwork }
    }
    $rv = Invoke-PimRegionPreflight -SubscriptionId $cfg.subscriptionId -Location $cfg.location -Get { param($u) Get-InstallRest $u 'https://management.azure.com/' } @rgArgs
    if (-not $rv.ok) {
        return @{ state = 'failed'; message = $rv.message; actionText = 'Choose another region with -Location, then start the installation again:'
                  actionCommand = $(if (-not $rv.suggestion) { '' } else { "-Location $($rv.suggestion)" }) }
    }
    if (@($rv.unknown).Count) { return @{ state = 'warning'; message = "$($rv.message) -- the deploy steps will tell" } }
    @{ state = 'ok'; message = $rv.message }
}

# REQ 98.4 (c) + (d) (install findings 2026-10-11): the PIM Manager administrators are checked HERE, before anything is
# created. (d) a sign-in name that is not in the tenant used to stop the sign-in step about an hour into the install;
# (c) administrators without a mailbox and no alert recipients used to fail the end-of-install check after everything was
# built. One Graph read per administrator (a $filter, so "not there" is an empty answer and never a guessed error); the
# person installing is looked up by object id (a guest's sign-in name differs from the name in the token). A read that
# fails is a WARNING, never a stop. The verdict is Get-PimInstallAdminVerdict (pure, _PimGuidedInstall.ps1).
Pre 'preflight-admins' {
    # An object id is looked up by id. A value that is neither an address nor an object id (the sign-in step also accepts a
    # GROUP name) is not a user this check can judge: it gets no filter and ends as "could not be checked", never a stop.
    $ask = @($cfg.superAdmins | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | ForEach-Object {
        if ($_ -match '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$') { @{ upn = $_; filter = "id eq '$_'"; byId = $true } }
        elseif ($_ -match '^[^\s@]+@[^\s@]+$') { @{ upn = $_; filter = "userPrincipalName eq '$($_.Replace("'", "''"))'" } }
        else { @{ upn = $_; filter = '' } } })
    if (-not $ask.Count -and "$($who.userName)".Trim() -and "$($who.objectId)".Trim() -and -not "$($who.supportAppId)".Trim()) { $ask = @(@{ upn = "$($who.userName)".Trim(); filter = "id eq '$("$($who.objectId)".Trim())'" }) }
    $admins = @(foreach ($a in $ask) {
        if (-not $a.filter) { @{ upn = $a.upn; found = $null; mail = '' }; continue }
        $r = Get-InstallRest('https://graph.microsoft.com/beta/users?$filter=' + [uri]::EscapeDataString($a.filter) + '&$select=id,userPrincipalName,mail') 'https://graph.microsoft.com'
        if ($null -eq $r -or -not $r.PSObject.Properties['value']) { @{ upn = $a.upn; found = $null; mail = '' } }
        else {
            $hit = @($r.value | Where-Object { $_ }) | Select-Object -First 1
            # an object id that is no USER may be a group or an app the sign-in step accepts by id: not judged here
            if (-not $hit -and $a.byId) { @{ upn = $a.upn; found = $null; mail = '' } }
            else { @{ upn = $a.upn; found = [bool]$hit; mail = "$($hit.mail)".Trim() } }
        }
    })
    $av = Get-PimInstallAdminVerdict -Admins $admins -AlertRecipients @($cfg.alertRecipients)
    # An installation that COMPLETED before (a re-run): its alert recipients may have been set in the PIM Manager since, and
    # the preflight cannot read the store -- then the missing mailbox is a reminder, and the end-of-install check decides.
    if ("$($av.kind)" -eq 'no-mailbox' -and $state.installId -eq $installId -and @($state.completed) -contains 'completed') {
        return @{ state = 'warning'; message = "$("$($av.message)" -replace '; nothing was created$', '') -- this installation completed before: check PIM Manager > Settings > Alerting > Recipients" }
    }
    $av
}
if ($preflightFailed) { Finish 2 }
# UPDATER-VAULT-RIGHT-1 / NEW-INSTALL-UPDATER-ID-1 (3.1.97): said BEFORE anything starts, in every kind of run (checks only, -WhatIf, real)
Write-Host '    Rights a new installation gives the update identity id-pim-updater (every right of PIM Manager: https://invardia.com/docs/pim/scripts/Install-PimManager/):' -ForegroundColor Cyan
foreach ($rl in @(Get-PimInstallGivenRightsLines -KeyVaultName "$($names.keyVault)" -ResourceGroup "$($names.resourceGroup)")) { Write-Host "      - $rl" -ForegroundColor Cyan }
if ($PreflightOnly) { Write-Host 'preflight passed -- nothing was changed (-PreflightOnly)' -ForegroundColor Green; Finish 0 }

# ================================================================== framework 12.7: -WhatIf = the checks above + this preview
# Everything after this point writes (Azure, Entra ID, SQL, the state file), so a preview stops HERE and only describes
# it. The deploy's own plan is read with Invoke-PimDeployAll in its plan-only mode (reads only).
if ($WhatIfPreference) {
    Write-Host ''
    Write-Host 'WHAT IF -- the checks passed. The installation WOULD now do this (nothing below is done under -WhatIf):' -ForegroundColor Cyan
    $wiArgs = @{}
    $wiDeploy = ConvertTo-PimInstallDeployArgs -Config $cfg -SignedInUpn $who.userName
    foreach ($k in @($wiDeploy.Keys)) { if ("$k" -ne 'Apply') { $wiArgs[$k] = $wiDeploy[$k] } }
    $wiArgs['WhatIf'] = $true
    Write-Host "  What if: deploy PIM Manager into resource group '$($names.resourceGroup)' ($($cfg.location)) -- the deploy's plan, read now:" -ForegroundColor Yellow
    try { $null = @(& $Deploy $wiArgs { param($ev) }) }
    catch { Write-Host "    the deploy plan could not be read: $($_.Exception.Message)" -ForegroundColor Yellow }
    if ($community) { Write-Host '  What if: no licence step -- the Community edition (the Core features, updates from the Community channel); a licence can be added later in PIM Manager > Settings > Licence' -ForegroundColor Yellow }
    if ($community) { Write-Host "  What if: '$(Get-PimCommunityConnectQuestion)' -- $(if ($pimConnect -and $pimConnect.connect) { 'yes: the choice is recorded and the install key is claimed from Invardia' } else { 'no (or not answered): the choice is recorded, nothing is sent to Invardia' }) (asked for real without -WhatIf)" -ForegroundColor Yellow }
    else { Write-Host "  What if: no licence step -- the $($cfg.edition) installation is deployed without a licence (the Pro updater included); afterwards $licenceHint" -ForegroundColor Yellow }
    if ("$($cfg.supportAppId)".Trim()) {
        Write-Host "  What if: give the Invardia Support app $($cfg.supportAppId) '$($cfg.supportAccess)' access (Grant-PimSupportAccess.ps1: at EVERY level its own read-only database user in the read role pim_support_read and the time-limited support access module, with the level as the consent; 'asbuilt' and 'troubleshoot' read only; 'setup' admin rights while a support session is open or a support ticket is active (closed after 8 hours at the latest; opened again while a ticket is active); every level also lets it start the as-built job and read its PDF container. It is not made a member of the SQL admin group, a database owner or an owner of PIM's app registrations or groups)" -ForegroundColor Yellow
    }
    if ($cfg.privateNetwork) { Write-Host '  What if: private network -- when this resource group already holds a PUBLIC PIM Manager, it is first converted to the private network (Convert-PimToPrivate.ps1 underneath, data kept); SQL and the registry get NO public access and no firewall rule; the network hand-off is printed at the end' -ForegroundColor Yellow }
    Write-Host '  What if: run the end-of-install check (Confirm-PimInstall.ps1). It REPAIRS what it can, so it is not run under -WhatIf -- run without -WhatIf to apply.' -ForegroundColor Yellow
    Write-Host 'WHAT IF -- nothing was changed.' -ForegroundColor Green
    Finish 0
}

# 2026-10-11: this run IS the install (or its resume) -- the ring gate lets the install deploy the release it fetched even
# when a previous attempt already created the updater. Step processes inherit it; Finish removes it.
$env:PIM_GUIDED_INSTALL_RUN = '1'

# SQLADMIN-SUPPORT-NEVER-1: a Support-app install first finishes a cleanup an earlier run left open, then writes its own marker --
# before anything is created or changed. (Under the legacy offline -Az seam without -SupportSqlCleanup there is no Azure to clean.)
if ("$($who.supportAppId)".Trim() -and (-not $azSeam -or $SupportSqlCleanup)) {
    . (Join-Path $here '_PimSupportAppSqlCleanup.ps1')
    $pimSupportClean.marker = Get-PimSupportAppCleanupMarkerPath -StatePath $StatePath
    $pimSupportClean.appId = "$($who.supportAppId)".Trim()
    $invR0 = $null
    if (-not $SupportSqlCleanup) { try { if (-not (Get-Command New-PimSqlAdminGroupInvokers -ErrorAction SilentlyContinue)) { . (Join-Path $here '_PimSqlAdminGroup.ps1') }; $invR0 = New-PimSqlAdminGroupInvokers -SubscriptionId $cfg.subscriptionId -TenantId $cfg.tenantId } catch { $invR0 = $null } }
    $rs0 = Resume-PimSupportAppSqlCleanup -MarkerPath $pimSupportClean.marker -Graph $(if ($invR0) { $invR0.Graph }) -Arm $(if ($invR0) { $invR0.Arm }) -Close $SupportSqlCleanup `
               -SupportAppId $pimSupportClean.appId -SubscriptionId $cfg.subscriptionId -SqlServerName "$($names.sqlServer)"
    if ($rs0.found) { Write-Host "    SQL admin group: $($rs0.detail)" -ForegroundColor $(if ($rs0.ok) { 'DarkGray' } elseif ($rs0.goesOn) { 'Yellow' } else { 'Red' }) }
    # goesOn: the earlier run stopped before its SQL server existed and the group is clean -- this run creates the server, its end proves the cleanup
    if (-not $rs0.ok -and -not $rs0.goesOn) {
        Emit 'prereq' 'failed' "the Invardia Support app's access to the SQL admin group, left by an earlier run, could not be confirmed as removed -- nothing was changed: $($rs0.detail)" "$(Get-PimSupportAppCleanupNextStep -Resumed $rs0) Then resume the installation:" $resumeCmd
        Finish 1
    }
    $mk0 = Write-PimSupportAppCleanupMarker -Path $pimSupportClean.marker -RunId "$installId" -SupportAppId $pimSupportClean.appId -SubscriptionId $cfg.subscriptionId `
               -ResourceGroup $names.resourceGroup -SqlServerName "$($names.sqlServer)" -State 'due'
    if (-not $mk0.ok) { Emit 'prereq' 'failed' "nothing was changed: $($mk0.reason)" 'Make the state folder writable, then resume the installation:' $resumeCmd; Finish 1 }
    $pimSupportClean.due = $true
}

# ================================================================== 3. deploy
# APP-IDENTITY INSTALL (2026-10-21): an application is never the default SuperAdmin / portal user -- only the answers name them.
$deployArgs = ConvertTo-PimInstallDeployArgs -Config $cfg -SignedInUpn $(if ("$($who.supportAppId)".Trim()) { '' } else { $who.userName })
# FIRST-SUPERADMIN-1 (Support-app install, Invardia 2026-11-20): the customer's named administrator reaches the deploy as a
# lookup KEY (the deploy resolves it in the directory: a Member, enabled account, bound to ITS object id; else nobody, said).
# A person's own install never passes one -- that person is the first SuperAdmin.
# Invardia 2026-11-20: ONLY -FirstSuperAdminUpn names that person -- a -SuperAdmins list is never turned into the named admin.
$script:firstAdminKey = ''
if ("$($who.supportAppId)".Trim()) {
    $script:firstAdminKey = "$FirstSuperAdminUpn".Trim()
    if ($script:firstAdminKey) { $deployArgs['FirstSuperAdminUpn'] = $script:firstAdminKey; Write-Host "    first SuperAdmin: the administrator the customer named, $($script:firstAdminKey) -- looked up in the directory (a member account, enabled) and bound to its object id" -ForegroundColor DarkGray }
    else { Write-Host "    first SuperAdmin: NOBODY is seeded -- the installation runs as the Invardia Support app and no administrator was named (-FirstSuperAdminUpn). The customer's administrator runs the installer themselves, or the Support app runs it again naming them." -ForegroundColor Yellow }
}
# ================================================================== 3a. PUBLIC -> PRIVATE (INSTALL-1 item 5, Invardia 2026-11-02)
# "the SAME two lines + -PrivateNetwork on an existing PUBLIC PIM install converts it": the install reads its own Container
# Apps environment; when it is EXTERNAL, Convert-PimToPrivate.ps1 runs underneath with the mapped values (the customer never
# runs it by hand), then the deploy below continues on the private shape (idempotent). A stop where the network team must
# act (its exit 10) ends this run with the -Resume command; the conversion then continues where it stopped.
if ($cfg.privateNetwork -and -not $done.Contains('convert-private')) {
    $cvEnv = Get-InstallRest "https://management.azure.com/subscriptions/$($cfg.subscriptionId)/resourceGroups/$($names.resourceGroup)/providers/Microsoft.App/managedEnvironments/$($names.environment)?api-version=2025-01-01" 'https://management.azure.com/'
    # ENV-CAPACITY-1: an environment Azure left Failed and that holds nothing is no public installation to convert: the deploy
    # below makes it again. One that holds an app or a job, or could not be read, is judged as before.
    if (Test-PimAcaEnvironmentFailed $cvEnv) {
        try {
            $cvHolds = @(Get-PimAcaEnvironmentUse -SubscriptionId $cfg.subscriptionId -EnvironmentId "$($cvEnv.id)" -Read {
                param([string]$Path)
                $cvL = Get-InstallRest "https://management.azure.com${Path}?api-version=2025-01-01" 'https://management.azure.com/'
                if ($null -eq $cvL -or $null -eq $cvL.value -or "$($cvL.nextLink)") { throw 'the list could not be read whole' }
                $cvL.value })
            if (-not $cvHolds.Count) { $cvEnv = $null }
        } catch { Write-Verbose "failed environment: $($_.Exception.Message)" }
    }
    $cvd = Get-PimInstallConvertDecision -Config $cfg -Environment $cvEnv
    if ($cvd.refuse) { Emit 'prereq' 'failed' "$($cvd.reason) -- nothing was changed" 'Run the same command without -VnetId.'; Finish 2 }
    if ($cvd.convert -or $done.Contains('convert-started')) {
        Emit 'prereq' 'started' "$(if ($cvd.reason) { $cvd.reason } else { 'continuing the conversion to the private network' })"
        $cvArgs = ConvertTo-PimInstallConvertArgs -Config $cfg -Names $names -PortalUsers @($deployArgs['EasyAuthAllowedPrincipals']) -AllMembers:([bool]$cfg.allowAllMembers) -Resume:($done.Contains('convert-started'))
        if (-not $ConvertToPrivate) { $ConvertToPrivate = { param([hashtable]$A) $global:LASTEXITCODE = 0; & (Join-Path $here 'Convert-PimToPrivate.ps1') @A | Out-Host; [int]$LASTEXITCODE } }
        Mark 'convert-started'
        $cvCode = 1
        try { $cvCode = [int](@(& $ConvertToPrivate ([hashtable]$cvArgs)) | Select-Object -Last 1) } catch { Write-Host "    the conversion stopped: $($_.Exception.Message)" -ForegroundColor Red; $cvCode = 1 }
        if ($cvCode -eq 10) { Emit 'prereq' 'failed' 'the conversion to the private network stopped where your network team must act (printed above: the hub side of the peering, or the check from inside the network)' 'When that is done, run the same command again with -Resume:' $resumeCmd; Finish 1 }
        if ($cvCode -ne 0) { Emit 'prereq' 'failed' "the conversion to the private network did not complete (exit $cvCode) -- its rollback is printed above; the data is kept" 'Fix the cause above, then resume the installation:' $resumeCmd; Finish 1 }
        Mark 'convert-private'
        Write-Host '    converted to the private network (Convert-PimToPrivate.ps1) -- the installation continues on the private shape' -ForegroundColor Cyan
    }
}
# REQ 98.4 (b) (install finding 2026-10-11): a run that DIED left 'AllowSetupHost' on the SQL server, the next run took it
# for somebody else's and the end-of-install check failed with a fix only possible in the portal. Now THIS install owns its
# window: before the deploy starts it reads the rule and -- when it is not there -- writes into the state file that the rule
# opened from here on is its own (before anything is created, so a run that dies still leaves the record). The deploy is
# told the caller owns the window (-KeepSetupHostRule: it opens / moves the rule and leaves it open for the licence step
# and the check), and the install closes it after the check and after the installing person left the SQL admin group, read
# back; every way out (Finish, the finally below) closes what is left. A rule that was there BEFORE this install has no record: never removed.
# PRIVATE STAYS PRIVATE (INSTALL-1 item 5): a private install opens NO firewall window -- its SQL has no public endpoint and
# its SQL steps run from inside the network.
if ($SetupHostRule -and -not $cfg.privateNetwork) {
    $ruleNow = $null
    try { $ruleNow = "$(& $SetupHostRule 'get' $hostRuleTarget)".Trim() } catch { $ruleNow = $null; Write-Verbose "setup-host rule read failed: $($_.Exception.Message)" }
    $hostPlan = Get-PimInstallSetupHostRulePlan -Recorded $pimInstallMem.hostRule -Target $hostRuleTarget -RuleIp $ruleNow
    if ($hostPlan.record) {
        $pimInstallMem.hostRule = [ordered]@{ name = $hostRuleTarget.name; server = $hostRuleTarget.server; resourceGroup = $hostRuleTarget.resourceGroup; subscriptionId = $hostRuleTarget.subscriptionId; openedUtc = [datetime]::UtcNow.ToString('o') }
        Save-InstallState
    }
    Write-Host "    database firewall rule 'AllowSetupHost': $($hostPlan.reason)" -ForegroundColor DarkGray
    # SETUP-GAVE-IT-1: this installation's own record says the rule is its own: the deploy may move it to this computer's address. Only
    # without a note (an earlier version started it): a note that names another address than the rule has now is never written over
    if ($hostPlan.owned -and $ruleNow -and (Get-Command Set-PimSetupHostRuleNote -ErrorAction SilentlyContinue) -and -not (Test-Path -LiteralPath (Get-PimSetupHostRuleNotePath -SubscriptionId $cfg.subscriptionId -Server $names.sqlServer))) { [void](Set-PimSetupHostRuleNote -SubscriptionId $cfg.subscriptionId -Server $names.sqlServer -Ip $ruleNow) }
    if ($hostPlan.owned) { $deployArgs['KeepSetupHostRule'] = $true }
}
$onStep = { param($ev) $e = ConvertTo-PimInstallStepEvent -DeployEvent $ev -InstallId $installId -ResumeCommand $resumeCmd; if ($e) { Send-Event $e; if ("$($e.state)" -in 'ok', 'warning', 'skipped') { Mark "$($e.step.id)" } } }
if (-not $Deploy) { $Deploy = { param([hashtable]$DeployArgs, [scriptblock]$OnStep) & (Join-Path $here 'Invoke-PimDeployAll.ps1') @DeployArgs -OnStep $OnStep } }
$summary = $null
$global:PimReturnRouteState = ''   # rule 11d: the prereq step sets it ('done' / 'handoff' / 'refused' / 'failed'); read for the hand-off
# a SQL admin group that is there already: the person at the screen is asked about members and owners this installation did not add
$askPerson = $false
if (-not $azSeam) { try { $askPerson = [bool]([Environment]::UserInteractive -and $Host.Name -eq 'ConsoleHost' -and -not [Console]::IsInputRedirected -and -not (@([Environment]::GetCommandLineArgs()) -match '^-(?i)noni')) } catch { $askPerson = $false } }
if (-not (Get-Command New-PimSqlAdminGroupGuide -ErrorAction SilentlyContinue)) { . (Join-Path $here '_PimSqlAdminGroup.ps1') }
$sqlGuide = New-PimSqlAdminGroupGuide -Interactive $askPerson -Own @($pimInstallMem.sqlMembers)
$global:PimSqlAdminGroupGuide = $sqlGuide
function Close-InstallSqlGroupGuide {
    # the deployment is over: nobody is asked any more, and whom it added to the group goes into this installation's state file
    $global:PimSqlAdminGroupGuide = $null
    if ($sqlGuide.added.Count -gt @($pimInstallMem.sqlMembers).Count) { $pimInstallMem.sqlMembers = @($sqlGuide.added.ToArray()); Save-InstallState }
}
$pimPersonRelease.due = $true      # R7-01: from here the deploy may have made the person a member of the SQL admin group
try { $summary = @(& $Deploy $deployArgs $onStep) | Where-Object { $_ -and $_.PSObject.Properties['status'] } | Select-Object -Last 1 }
catch { Close-InstallSqlGroupGuide; Emit 'verify' 'failed' "the deployment stopped: $($_.Exception.Message)" (Get-PimInstallStopActionText "$($_.Exception.Message)") $resumeCmd; Finish 1 }
Close-InstallSqlGroupGuide
if (-not $summary -or "$($summary.status)" -notin 'success', 'unverified') {
    $failed = @($summary.failedSteps | Where-Object { $_ }) -join ', '
    if (-not @($events | Where-Object { $_.state -eq 'failed' }).Count) { Emit 'verify' 'failed' "the deployment did not complete$(if ($failed) { " (failed: $failed)" })" 'Fix the cause above, then resume the installation:' $resumeCmd }
    Finish 1
}

# Framework section 5.5 THE AGREED LIST (owner 2026-11-04, the new names ON by default): the deploy decided the names from what the
# resource group already holds (Resolve-PimSetupInstallNameChoice) -- an install made before keeps today's names. Every
# later step here follows what the deploy really used: read back; the new ENGINE job absent but today's there = today's names.
# JOB-RENAME 3.0.68: the web app is never renamed (ca-pim-manager either way), so the ENGINE JOB tells the two apart.
if ($names.newNames -and -not $azSeam) {
    $nnBase = "/subscriptions/$($cfg.subscriptionId)/resourceGroups/$($names.resourceGroup)/providers/Microsoft.App/jobs"
    $nnWeb = $null; $nnOld = $null
    try { $nnWeb = Invoke-PimSetupArm -Path "$nnBase/$($names.tickJob)" -ApiVersion '2025-01-01' -NotFoundOk -ErrorAsNull } catch { $nnWeb = $null }
    if (-not $nnWeb) {
        $nnDef = Get-PimInstallNameDefaults
        try { $nnOld = Invoke-PimSetupArm -Path "$nnBase/$($nnDef.engine)" -ApiVersion '2025-01-01' -NotFoundOk -ErrorAsNull } catch { $nnOld = $null }
        if ($nnOld) {
            $names.managerApp = $nnDef.web; $names.tickJob = $nnDef.engine; $names.updateJob = $nnDef.updater; $names.newNames = $false
            Write-Host "    names: this resource group already runs PIM Manager's engine as $($nnDef.engine) -- today's names kept (Rename-PimJobs.ps1 moves the jobs)" -ForegroundColor DarkGray
        }
    }
}

# Framework section 5.5 / OPEN-30 (owner 2026-11-04): the resource group carries the 7 tags (product, ring, edition, hosting,
# tenant, owner, purpose) -- the names carry no edition / ring. Merged: the customer's own tags are kept. Read back; a
# refusal is a warning, never a failed install. Every run, -Resume too (idempotent).
if (-not $azSeam) {
    try {
        $rgCur = Get-PimArmResourceGroup -SubscriptionId $cfg.subscriptionId -Name $names.resourceGroup
        $rgTags = Get-PimInstallResourceGroupTags -Config $cfg -Owner "$($who.userName)" -Existing $rgCur.tags
        [void](Set-PimArmResourceGroup -SubscriptionId $cfg.subscriptionId -Name $names.resourceGroup -Location "$($rgCur.location)" -Tags ([hashtable]$rgTags))
        $rgBack = (Get-PimArmResourceGroup -SubscriptionId $cfg.subscriptionId -Name $names.resourceGroup).tags
        $rgMiss = @('product', 'ring', 'edition', 'hosting', 'tenant', 'owner', 'purpose' | Where-Object { -not "$($rgBack.$_)".Trim() })
        if ($rgMiss.Count) { Write-Host "    resource group tags: read back WITHOUT $($rgMiss -join ', ')" -ForegroundColor Yellow }
        else { Write-Host "    resource group $($names.resourceGroup): the 7 tags set (product, ring, edition, hosting, tenant, owner, purpose), read back" -ForegroundColor DarkGray }
    } catch { Write-Host "    resource group tags not set: $((("$($_.Exception.Message)") -split "`n")[0]) -- the install goes on" -ForegroundColor Yellow }
}

# ================================================================== 4. licence, support access, health, outputs
# ONE-LINE-INSTALL (owner 2026-11-02: "license will come automatically when env is deployed. then i login and add"): the
# install never registers a licence. Community needs none; a trial / Pro environment is deployed WITHOUT one, and the
# administrator adds it in PIM Manager > Settings > Licence -- then the Pro features switch on and the engine claims the
# install key itself (the Manager queues that claim when the licence is stored). A warning, never a failed install.
# INSTALL-1 GAP (2026-11-02, owner: "make sure anyone can make a trial without me having to approve it"): a trial / Pro
# install records the edition it was installed as (pim.Settings 'InstallEdition'), so the engine's licence-request job knows
# it is meant to be Pro and asks Invardia for its licence on its first tick (Invardia auto-approves a tenant on the 60-day
# trial). Community records nothing and never asks. Every run, -Resume too (idempotent, read back); never a failed install.
$editionNote = ''
# SQLADMIN-SUPPORT-NEVER-1: a Support-app installation writes nothing to the store from here (it holds no write right in the database)
$supSession = [bool]"$($who.supportAppId)".Trim()
if ($supSession -and -not $community) { $editionNote = ' (a Support-app installation does not record the install edition: the Invardia Support app holds no write right in the database)' }
if (-not $StoreSql -and -not $azSeam -and -not $supSession) {
    $StoreSql = { param([string]$Sql)
        $Io = New-PimInstallIo -SubscriptionId $cfg.subscriptionId -ResourceGroup $names.resourceGroup -TenantId $cfg.tenantId `
                -SqlServerFqdn $names.sqlFqdn -SqlDatabase $names.sqlDatabase
        & $Io.Sql $Sql }
}
$connectNote = ''
if ($community -and $pimConnect) {
    # COMMUNITY-CLAIM-ON-YES: record the answer (pim.Settings 'InvardiaConnect') and, on yes, claim the install key through the
    # Community claim route -- stored where Pro keeps its key. A route that is not live yet (404) = anonymous + one plain line;
    # the engine's install-key job asks again every 6 hours. NEVER fails the install. On no: NOTHING is sent to Invardia.
    $ccHttp = if ($ConnectHttp) { $ConnectHttp } else { { param($m, $u, $b, $h) Invoke-PimCommunityConnectHttp -Method $m -Url $u -Body $b -Headers $h } }
    $ccR = if ($StoreSql) { Invoke-PimInstallCommunityConnect -Connect ([bool]$pimConnect.connect) -Sql $StoreSql -Http $ccHttp -TenantId "$($cfg.tenantId)" }
           else { @{ ok = $false; claim = $null; line = 'the connect choice was not recorded (no database access from this run) -- set it in PIM Manager > Settings > Licence' } }
    Write-Host "    connect to Invardia: $($ccR.line)" -ForegroundColor $(if ($ccR.ok) { 'DarkGray' } else { 'Yellow' })
    $connectNote = "; $(Get-PimCommunityConnectQuestion): $($ccR.line)"
}
if (-not $community) {
    if ($StoreSql) {
        $edR = Set-PimInstallEditionSetting -Edition "$($cfg.edition)" -Sql $StoreSql
        Write-Host "    install edition: $($edR.reason)" -ForegroundColor $(if ($edR.ok) { 'DarkGray' } else { 'Yellow' })
        if (-not $edR.ok) { $editionNote = " (the install edition was not recorded, so the licence is not requested by itself: $($edR.reason) -- run the installation again with -Resume)" }
        else {
            # INSTALL-LICENCE-KNOCK-1 (3.1.81): the engine's first tick may have run BEFORE the edition was recorded (it then
            # said "community edition" and waited 30 minutes). Now that it is recorded, queue licence-request + uplink so the
            # next 5-minute tick sends them at once. Read back; never a failed install (the 30-minute interval still covers it).
            $knR = Add-PimInstallLicenceKnockTrigger -Edition "$($cfg.edition)" -Sql $StoreSql
            Write-Host "    licence request: $($knR.reason)" -ForegroundColor $(if ($knR.ok) { 'DarkGray' } else { 'Yellow' })
        }
    }
}
if ($community) { Emit 'licence' 'skipped' "the Community edition has no licence -- a licence can be added later in PIM Manager > Settings > Licence$connectNote" }
else { Emit 'licence' 'warning' "no licence yet: $licenceHint$editionNote" 'After the installation:' 'PIM Manager > Settings > Licence' }

# OPEN-01 (framework SECAUDIT-1a, Invardia audit item 3): a named Support app gets its READ-ONLY database access here --
# its own database user (from its client id) in pim_support_read, made by the time-limited support access module with
# -SupportAccess as the consent -- while this install can still reach the database (the setup firewall rule is closed by
# the check below). Never a membership of the SQL admin group, never db_owner, never an owner entry. The check's line
# 'support-sql' then proves it. No Support app named: nothing is created, and this one line says so.
if (-not "$($cfg.supportAppId)".Trim()) { Emit 'support-app-access' 'skipped' 'no Invardia Support app was named -- no support access and no database user for Invardia support were created' }
elseif ($done.Contains('support-app-access')) { Emit 'support-app-access' 'skipped' 'already granted (resume)' }
else {
    Emit 'support-app-access' 'started'
    # INSTALL-LINE-MINIMAL: -Level only when it is not Grant-PimSupportAccess's own default (troubleshoot)
    $grantCmd = "Grant-PimSupportAccess -AppId $($cfg.supportAppId)$(if ("$($cfg.supportAccess)" -ne 'troubleshoot') { " -Level $($cfg.supportAccess)" }) -TenantId $($cfg.tenantId) -SubscriptionId $($cfg.subscriptionId) -ResourceGroup $($names.resourceGroup) -SqlServer $($names.sqlFqdn)"
    # SQLADMIN-SUPPORT-NEVER-1: a Support-app installation gives the read-only database user through the installation's own database
    # job (Invoke-PimSupportSqlAccessJob.ps1, a one-time job) -- never as a member of the SQL admin group
    if (-not $GrantSupport) {
        $GrantSupport = { param([hashtable]$A)
            $global:LASTEXITCODE = 0; $global:PIM_SupportAccessKept = ''
            if ($A['ViaDatabaseJob']) {
                & (Join-Path $here 'Invoke-PimSupportSqlAccessJob.ps1') -TenantId $A.TenantId -SubscriptionId $A.SubscriptionId -ResourceGroup $A.ResourceGroup -SupportAppId $A.AppId `
                    -InstallSupportAccess -ConsentLevel $(if ("$($A.Level)" -eq 'setup') { 'setup' } else { 'troubleshoot' }) | Out-Host
            } else { & (Join-Path $here 'Grant-PimSupportAccess.ps1') @A -KeepWithdrawal | Out-Host }   # a withdrawal by the customer stays
            @{ ok = (-not $LASTEXITCODE); kept = "$($global:PIM_SupportAccessKept)" } }
    }
    $grA = @{ AppId = $cfg.supportAppId; Level = $cfg.supportAccess; TenantId = $cfg.tenantId; SubscriptionId = $cfg.subscriptionId; ResourceGroup = $names.resourceGroup; SqlServer = $names.sqlFqdn }
    if ($supSession) { $grA['ViaDatabaseJob'] = $true }
    $gr = $null
    try { $gr = & $GrantSupport $grA } catch { $gr = $null }
    if ($gr -and "$($gr.kept)" -eq 'withdrawn') { Emit 'support-app-access' 'skipped' "the customer withdrew the support access on this installation, so nothing was changed" 'To give it again, run from the release folder:' $grantCmd }
    elseif ($gr -and "$($gr.kept)" -eq 'unread') { Emit 'support-app-access' 'warning' 'it could not be read whether the customer withdrew the support access on this installation, so nothing was changed' 'Run setup again when the database answers. To give the access yourself, run from the release folder:' $grantCmd }
    elseif ($gr -and $gr.ok) { Emit 'support-app-access' 'ok' "the Invardia Support app has '$($cfg.supportAccess)' access: its own read-only database user$(if ("$($cfg.supportAccess)" -eq 'setup') { ', and admin rights while a support session is open or a support ticket is active (closed after 8 hours at the latest; opened again while a ticket is active)' }). It is not a member of the SQL admin group and not a database owner. You end it by switching the Invardia Support app off in Microsoft Entra ID"; Mark 'support-app-access' }
    else { Emit 'support-app-access' 'warning' 'the Invardia Support app could not be given its access with your rights' 'Ask a member of the SQL admin group (a database owner) to run, from the release folder:' $grantCmd }
}

# ================================================================== 4a. BUILT-IN-AUTH-1: the install's Key Vault (no sign-in front)
# Owner 2026-11-14: Microsoft's built-in sign-in is the standard. The deploy's 'easyauth' step (Set-PimManagerEasyAuth.ps1)
# put it on -- no client secret (a federated credential with id-pim-web), token store, account picker -- and read it back.
# The sign-in front is NOT installed: no 'signin-front' key and no role on it, no front state, image or container, no
# /signin-oidc reply URL, no PIM_SIGNIN_FRONT_* setting. What stays from the old front step is the install's OWN Key Vault
# (Standard, RBAC, purge protection; private on a private install) -- the place PIM's secrets go (SEC-10). One step,
# 'install-keyvault'; a resume skips it when done. Here, BEFORE the end-of-install check.
# Under the LEGACY offline -Az seam with no -InstallKeyVault seam there is no Azure to talk to: nothing is run (tests only).
if ($InstallKeyVault -or -not $azSeam) {
    $kvStep = Get-PimInstallKeyVaultStepId
    $kvOnStep = { param($Id, $State, $Message) Emit $Id $State $Message; if ("$State" -in 'ok', 'skipped') { Mark $Id } }
    $kvArgs = @{ SubscriptionId = $cfg.subscriptionId; ResourceGroup = $names.resourceGroup; TenantId = $cfg.tenantId; Location = $cfg.location
                 ManagerApp = $names.managerApp; KeyVaultName = $names.keyVault; SolutionRoot = $sol; Done = @(@($kvStep) | Where-Object { $done.Contains($_) })
                 PrivateNetwork = [bool]$cfg.privateNetwork }   # rule 11: a private install's vault is private (made / recovered / found)
    if (-not $InstallKeyVault) {
        $InstallKeyVault = { param([hashtable]$A, [scriptblock]$OnStep)
            $io = New-PimInstallIo -SubscriptionId $A.SubscriptionId -ResourceGroup $A.ResourceGroup -TenantId $A.TenantId `
                    -SqlServerFqdn $names.sqlFqdn -SqlDatabase $names.sqlDatabase
            Invoke-PimInstallKeyVault @A -OnStep $OnStep -Io $io }
    }
    $kvR = $null
    try { $kvR = & $InstallKeyVault $kvArgs $kvOnStep } catch { $kvR = @{ ok = $false; failedStep = $kvStep; reason = "$($_.Exception.Message)" } }
    if (-not $kvR -or -not [bool]$kvR.ok) {
        if (-not @($events | Where-Object { "$($_.step.id)" -eq $kvStep -and $_.state -eq 'failed' }).Count) { Emit $kvStep 'failed' "$(if ($kvR) { $kvR.reason } else { 'the Key Vault step did not answer' })" }
        Emit 'verify-install' 'failed' "the install's Key Vault is not in place: $(if ($kvR) { $kvR.reason })" 'The PIM Manager is protected by Microsoft''s built-in sign-in. Fix the cause above, then resume the installation:' $resumeCmd
        Finish 1
    }
    if ("$($kvR.keyVaultId)".Trim()) { $pimInstallMem['keyVaultId'] = "$($kvR.keyVaultId)".Trim() }
}

# ================================================================== 4b. INSTALL-HARDEN-1: the END-OF-INSTALL VERIFY
# Owner 2026-10-08: "make sure that customers requesting a trial version will not have these issues". Every result the
# install must leave is read back -- SuperAdmins, updater + ring, licence + install key, mail sender + both sending
# identities in scope, alert recipients, the engine's Graph rights and its Reader at the tenant root, sign-in, the SQL
# window -- what is missing is repaired where it can be, and the install is NOT 'completed' while a required line fails.
# Always run (also on -Resume): it is a check, and re-running it is how a repaired line turns green.
Emit 'verify-install' 'started'
$mailEv = @($events | Where-Object { "$($_.step.id)" -eq 'mailsender' -and "$($_.state)" -eq 'warning' }) | Select-Object -Last 1
$vArgs = @{ Role = 'Single'; TenantId = $cfg.tenantId; SubscriptionId = $cfg.subscriptionId; ResourceGroup = $names.resourceGroup; SqlServerFqdn = $names.sqlFqdn
            SqlDatabase = $names.sqlDatabase; ManagerApp = $names.managerApp; EnvName = $names.environment; AcrName = $names.acr
            TickJobName = $names.tickJob; UpdateJobName = $names.updateJob   # CR5: the names this install was made with
            # FIRST-SUPERADMIN-1: the install seeds ONE SuperAdmin -- the person running it (their object id); the others named
            # are added by that person in Settings, so the check looks for the installing person only (an app install: as named)
            # a Support-app install: the ONE named administrator (the only one seeded), bound to its object id
            SuperAdmins = $(if ("$($who.userName)".Trim() -and -not "$($who.supportAppId)".Trim()) { @("$($who.userName)".Trim()) } elseif ($script:firstAdminKey) { @($script:firstAdminKey) } else { @("$($deployArgs['ManagerSuperAdmins'])" -split '[,;]' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) })
            AlertRecipients = @($cfg.alertRecipients); LicenceExpected = $false; LicenceLater = $licenceLater; SetupHostRuleOwner = 'this'; UseSignedInAccount = $true; ResumeCommand = $resumeCmd
            OutFile = (Join-Path $StatePath 'verify-install.json') }
if ($deployArgs.Contains('UpdateRing')) { $vArgs['UpdateRing'] = [int]$deployArgs['UpdateRing'] }
if ($deployArgs.Contains('UpdateSource')) { $vArgs['UpdateSource'] = "$($deployArgs['UpdateSource'])" }
if ($cfg.engineAzureRootUserAccessAdmin) { $vArgs['EngineAzureRootUserAccessAdmin'] = $true }
if ($mailEv) { $vArgs['MailDeferredReason'] = "$($mailEv.message)" }
if ("$($cfg.supportAppId)".Trim()) { $vArgs['SupportAppId'] = "$($cfg.supportAppId)".Trim() }   # 100.116: the 'support-sql' line
# REQ 98.4 (b): the rule this install opened is closed by THIS installer, right after the check: first the audit rows, then the
# installing person leaves the SQL admin group, then the rule goes and is read back (a rule that stays stops the installation). So
# the check only reads it and never fails for this install's own window. Without a record the check only reads.
if ($pimInstallMem.hostRule) { $vArgs['SetupHostRuleOwner'] = 'caller'; $vArgs['ClosingStep'] = 'close the database firewall rule' }
if (-not $VerifyInstall) { $VerifyInstall = { param([hashtable]$A) @(& (Join-Path $here 'Confirm-PimInstall.ps1') @A) | Where-Object { $_ -and $_.PSObject.Properties['done'] } | Select-Object -Last 1 } }
$vr = $null
try { $vr = & $VerifyInstall $vArgs } catch { $vr = $null; Write-Verbose "verify-install threw: $($_.Exception.Message)" }
# REQ 100.77 (b): each line's fix = its command lines only; the script's doc page rides in its own docUrl (the event's action
# takes the same split in New-PimInstallEvent).
$vRows = @(@($vr.rows) | Where-Object { $_ } | ForEach-Object {
    $sp = Split-PimInstallDocLines -Text "$($_.fix)"
    $row = [ordered]@{ id = "$($_.id)"; title = "$($_.title)"; state = "$($_.state)"; detail = "$($_.detail)"; fix = "$($sp.text)" }
    if ($sp.docUrl) { $row['docUrl'] = $sp.docUrl }
    $row })
if (-not $vr) { Emit 'verify-install' 'failed' 'the end-of-install check could not run' 'Fix the cause above, then resume the installation:' $resumeCmd; Finish 1 }
if (-not [bool]$vr.done) {
    $bad = @($vRows | Where-Object { $_.state -eq 'failed' })
    $first = @($bad | Select-Object -First 1)
    Emit 'verify-install' 'failed' "$($vr.sentence)" "Fix: $(if ($first) { "$($first[0].title) -- " })the command below, then resume the installation:" $(if ($first -and "$($first[0].fix)".Trim()) { "$($first[0].fix)" + $(if ($first[0].Contains('docUrl')) { "`nWhat does this script do: $($first[0]['docUrl'])" } else { '' }) } else { $resumeCmd }) -Detail ([ordered]@{ lines = $vRows })
    Finish 1
}
if (@($vr.warnings).Count) { Emit 'verify-install' 'warning' "$($vr.sentence)" -Detail ([ordered]@{ lines = $vRows }) }
else { Emit 'verify-install' 'ok' "$($vr.sentence)" -Detail ([ordered]@{ lines = $vRows }) }

# PIM 100.156 B (framework 12.23 P5): the installing PERSON was a member of the SQL admin group only for the length of the install
# (the deploy keeps it -- -SkipInstallVerify -- because the licence, support and verify steps above still needed SQL). Now
# it leaves the group again, read back. Never fatal, never an event of its own (the install is complete either way). Not for a
# Support-app session: it is never a member (SQLADMIN-SUPPORT-NEVER-1, above).
# SETUP-GAVE-IT-1: the order is the rule's audit rows, the membership, the rule -- after the membership the database is closed to this run.
Write-InstallHostRuleAudit
if ("$($script:who.objectId)".Trim() -and -not "$($script:who.supportAppId)".Trim()) {
    $relR = Invoke-InstallPersonSqlRelease   # R7-01: the ONE release (Finish / the finally run it on every other way out)
    # NO-PERSON-DB-ADMIN D1 (framework 12.23 / SEC-08): a removal that was refused, could not be checked or is not read back
    # is a HARD STOP naming the step 'sql-admin-release' -- never a silent standing database admin. (Same rule as
    # Invoke-PimDeployAll's own release: _PimDbAdminWindow.ps1 Get-PimDbAdminReleaseVerdict.)
    if ($relR -and -not [bool]$relR.ok) {
        Emit 'health-check' 'failed' "STOPPED at step 'sql-admin-release': your removal from the SQL admin group was not read back (you may still be a database admin) -- $($relR.reason)" 'An administrator who may change the SQL admin group''s members removes you there, then resume the installation:' $resumeCmd
        Finish 1
    }
}
Close-InstallHostRule
if ($SetupHostRule -and $pimInstallMem.hostRule) {
    Emit 'health-check' 'failed' "STOPPED at step 'sql-host-rule': the database firewall rule '$($pimInstallMem.hostRule['name'])' this installation opened on $($pimInstallMem.hostRule['server']) could not be removed -- this computer keeps network access to the database server" 'Resume the installation (it removes the rule first):' $resumeCmd
    Finish 1
}

Emit 'health-check' 'started'
$healthy = ("$($summary.status)" -eq 'success') -and [bool]$summary.healthy
$warnings = @($events | Where-Object { $_.state -eq 'warning' } | ForEach-Object { $_.step.id } | Select-Object -Unique)
if ($healthy -and -not $warnings.Count) { Emit 'health-check' 'ok' 'the PIM Manager is deployed and healthy' }
elseif ($healthy) { Emit 'health-check' 'warning' "deployed and healthy; still waiting for: $($warnings -join ', ')" }
else { Emit 'health-check' 'warning' 'deployed, but the health check could not verify every part -- open the PIM Manager and check the status page' }

$tickPid = Az-Text @('containerapp', 'job', 'show', '-g', $names.resourceGroup, '-n', $names.tickJob, '--subscription', $cfg.subscriptionId, '--query', 'identity.principalId', '-o', 'tsv')
$fqdn = Az-Text @('containerapp', 'show', '-g', $names.resourceGroup, '-n', $names.managerApp, '--subscription', $cfg.subscriptionId, '--query', 'properties.configuration.ingress.fqdn', '-o', 'tsv')
$verFile = Join-Path $sol 'VERSION'
$outputs = [ordered]@{
    subscriptionId          = $cfg.subscriptionId
    resourceGroup           = $names.resourceGroup
    sqlServerId             = (Az-Text @('sql', 'server', 'show', '-g', $names.resourceGroup, '-n', $names.sqlServer, '--subscription', $cfg.subscriptionId, '--query', 'id', '-o', 'tsv'))
    logAnalyticsWorkspaceId = (Az-Text @('monitor', 'log-analytics', 'workspace', 'show', '-g', $names.resourceGroup, '-n', $names.logAnalytics, '--subscription', $cfg.subscriptionId, '--query', 'id', '-o', 'tsv'))
    keyVaultId              = $(if ($pimInstallMem -and $pimInstallMem.Contains('keyVaultId')) { "$($pimInstallMem['keyVaultId'])" } else { '' })   # GUIDED-INSTALL-FRONT: the install's own vault
    runtimeIdentity         = 'mi-container'
    runtimeIdentityClientId = $(if ($tickPid) { "$((Get-InstallRest "https://graph.microsoft.com/beta/servicePrincipals/$tickPid`?`$select=appId" 'https://graph.microsoft.com').appId)" } else { '' })   # never `az ad`: it follows the default account's tenant
    version                 = $(if (Test-Path -LiteralPath $verFile) { "$(Get-Content -Raw -LiteralPath $verFile)".Trim() } else { '' })
    portalUrl               = $(if ($fqdn) { "https://$fqdn" } else { '' })
}
Mark 'completed'
# the end-of-install summary: a Pro / trial environment says what to do next, in the completed line and on the screen
$doneMsg = $(if ($outputs.portalUrl) { "open the PIM Manager: $($outputs.portalUrl)" } else { 'installation complete' })
if ($licenceLater) { $doneMsg += " -- next: $licenceHint" }
# PRIVATE NETWORK (INSTALL-1 item 5): the network hand-off -- peering, DNS for the PIM Manager and the
# database, where later scripts run -- on the screen, in the completed event and in network-hand-off.txt in the state folder
# (named "network notes" in code: the word handoff is reserved for the sign-in tokens, which are never written -- Test-PimInstallHandoff D2)
$netNotes = @(Get-PimInstallNetworkHandoff -Config $cfg -Names $names -PortalFqdn $fqdn -ReturnRouteState "$global:PimReturnRouteState")
$doneDetail = $null
if ($netNotes.Count) {
    $doneMsg += ' -- next: your network team makes it reachable (network hand-off below)'
    $doneDetail = [ordered]@{}
    $doneDetail['networkHandoff'] = @($netNotes)
    try { Set-Content -LiteralPath (Join-Path $StatePath 'network-hand-off.txt') -Value $netNotes -Encoding utf8 } catch { Write-Verbose "network notes file: $($_.Exception.Message)" }
}
# SQLADMIN-SUPPORT-NEVER-1 (decision 2e3e8e43): a Support-app install was never a member; any SQL admin group access the Support app
# holds is taken out now and read back (Invoke-InstallSupportCleanup) -- not proven = STOPPED, the marker stays for the next run.
if ($pimSupportClean.due) {
    $scE = Invoke-InstallSupportCleanup
    if (-not $scE -or -not $scE.ok) {
        Emit 'health-check' 'failed' "STOPPED at step 'sql-admin-cleanup': the Invardia Support app's access to the SQL admin group could not be confirmed as removed -- $(if ($scE) { $scE.detail })" 'A Privileged Role Administrator removes the Invardia Support app from the SQL admin group (Entra admin center > Groups > grp-pim-sql-admins > Members), then resume the installation:' $resumeCmd
        Finish 1
    }
}
Emit 'completed' 'completed' $doneMsg -Outputs $outputs -Detail $doneDetail
if ($netNotes.Count) {
    Write-Host '    Network hand-off (also in network-hand-off.txt in the state folder):' -ForegroundColor Cyan
    foreach ($hl in $netNotes) { Write-Host "      - $hl" -ForegroundColor Cyan }
}
if ($licenceLater) { Write-Host "    Next: $licenceHint. PIM Manager then registers itself with Invardia for its updates." -ForegroundColor Cyan }
Finish 0
} finally {
    # REQ 98.4 (b): a way out that did not pass Finish (a throw, an interrupted run) still closes this install's own SQL
    # firewall rule -- while the handed-over sign-in below is still in memory. Nothing to do when Finish already closed it.
    # The same order as Finish: the audit rows, the memberships, the rule last.
    if ($pimInstallMem -and $pimInstallMem.hostRule -and (Get-Command Write-InstallHostRuleAudit -ErrorAction SilentlyContinue)) { Write-InstallHostRuleAudit }
    # SQLADMIN-SUPPORT-NEVER-1: a throw or an interrupted run still takes the Support app's SQL admin group access out (not proven =
    # the marker stays for the next run). Nothing to do when Finish already did it.
    if ($pimSupportClean -and $pimSupportClean.due -and -not $pimSupportClean.done -and (Get-Command Invoke-InstallSupportCleanup -ErrorAction SilentlyContinue)) { try { [void](Invoke-InstallSupportCleanup) } catch { Write-Host "    the SQL admin group cleanup stopped: $($_.Exception.Message) -- the next run of this installation finishes it" -ForegroundColor Red } }
    # R7-01: a throw or an interrupted run still takes the installing person out of the SQL admin group (once; said when not read back)
    if ($pimPersonRelease -and $pimPersonRelease.due -and -not $pimPersonRelease.attempted -and (Get-Command Invoke-InstallPersonSqlRelease -ErrorAction SilentlyContinue)) {
        try { $prX = Invoke-InstallPersonSqlRelease; if ($prX -and -not [bool]$prX.ok) { Write-Host "    your removal from the SQL admin group was not read back (you may still be a database admin) -- an administrator who may change the SQL admin group's members removes you there" -ForegroundColor Red } }
        catch { Write-Host "    your removal from the SQL admin group stopped: $($_.Exception.Message)" -ForegroundColor Red }
    }
    if ($pimInstallMem -and $pimInstallMem.hostRule -and (Get-Command Close-InstallHostRule -ErrorAction SilentlyContinue)) { try { Close-InstallHostRule } catch { Write-Verbose "setup-host rule close failed: $($_.Exception.Message)" } }
    # framework 8.13: the handed-over tokens never outlive this run -- the bootstrap runs this script in ITS session, so a
    # global left behind would sit in the caller's memory after the install returns.
    $global:PimHandoffTokens = $null; $script:handoff = $null; $script:PimHandoffRaw = $null; $global:PimSqlAdminGroupGuide = $null
    Stop-PimScriptRun -Script 'Install-PimManager'   # framework 12.7: "Log written: <path>" on every exit
}
