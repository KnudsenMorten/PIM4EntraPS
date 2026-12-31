<#
.SYNOPSIS
    PIM4EntraPS — hosted container deployment (Azure Container Apps), config-driven.

.DESCRIPTION
    Stands up the whole PIM platform as containers on an INTERNAL Azure Container
    Apps environment in a spoke VNet peered to the connectivity hub. Codifies every
    hard-won lesson from the build-out so it is repeatable per tenant (internal or MSP):

      * Internal, workload-profile ACA environment in a DELEGATED subnet
        (Microsoft.App/environments). Workload-profile is required for the env
        Private Endpoint option and is the robust ingress stack.
      * The web Manager uses **--ingress external** which, on an internal-only env,
        is **VNet-private (no public IP)** and is the ONLY ingress reachable from
        peered/hub VNet clients (MGMT/DC/GSA). `--ingress internal` is env-internal
        ONLY (app-to-app) and is NOT reachable from VNet clients — that one setting
        was the multi-hour gotcha.
      * Worker containers run the SAME image with $env:PIM_SCHED_JOBS selecting which
        job types each runs — so you deploy as many/few workers as you want
        (all-in-one, or split engine / connector / delta-queue / discovery).
      * SQL is **MI-only** (no secret, no SQL user/pwd). Each app's system MI is added
        as a contained DB user via an explicit SID **derived from the MI's appId**
        (NOT objectId — the managed-identity gotcha) using TYPE=E, so the SQL server
        needs no Directory-Reader identity.
      * ACR pull switches to the app MI (AcrPull) after first create.
      * DNS: the app's external FQDN drops ".internal"; this registers it on the
        on-prem/AD DNS server so hub clients resolve it to the env static IP.

.PARAMETER WhatIf
    Print the plan without creating anything.

.NOTES
    Re-runnable. Existing resources are reused/updated. No az CLI and no PowerShell module for
    Azure (§100.41): every Azure call is ARM / Graph REST with a token from PIM-Rest (certificate,
    client secret, or the person's browser sign-in). Requires: the SQL AAD-admin SPN creds (to mint
    the contained DB users). -DnsServer needs no module: the AD DNS records are printed for the admin
    to add (BUG-298), never written.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    # --- target subscription / tenant (no real ids baked in; pass your own) ---
    [Parameter(Mandatory)][string]$SubscriptionId,
    [Parameter(Mandatory)][string]$TenantId,
    # OPTIONAL explicit sign-in. Without these the script uses whatever az context is already
    # active -- right when a human runs it, wrong for an unattended estate run, where each step
    # runs in its OWN process and inherits no context at all. Supply them and the script signs
    # in itself, into an isolated az profile.
    [string]$AdminAppId,
    [string]$AdminSecret,
    # SEC-11: cert auth, so the deploy identity can follow the repo-root rule ("never use client
    # secrets"). This was the ONLY setup script without it -- New-PimHostingPrerequisites and
    # Build-PimManagerImage both take a PEM -- which meant a cert-only operator could pass no
    # identity at all and INFRA silently fell back to the AMBIENT az context: the very hole
    # SS34.2c closed for secret-holders. The secret path stays for community/local callers.
    [string]$AdminCertPem,                             # PEM of -AdminAppId (only its CERTIFICATE is read; the key is in the store)
    # DATA-PIM-008 (a): the deploy identity's Key Vault certificate id (non-exportable key; Key Vault signs the assertion)
    [string]$AdminKeyVaultCertId,
    [string]$Location       = 'westeurope',            # 100.62: any Azure region (the customer decides; checked before anything is created)

    # --- resource group + networking (spoke VNet peered to hub) ---
    [Parameter(Mandatory)][string]$ResourceGroup,
    [Parameter(Mandatory)][string]$VnetName,
    [Parameter(Mandatory)][string]$VnetResourceGroup,
    [string]$SubnetName     = 'snet-pim-aca',
    [string]$SubnetPrefix   = '10.100.40.0/23',           # /23 dedicated, delegated to ACA
    [string]$EnvName        = 'cae-pim',

    # --- container registry + image ---
    [Parameter(Mandatory)][string]$AcrName,
    [string]$ImageRepo      = 'pim-manager',
    [Parameter(Mandatory)][string]$ImageTag,
    # Resource id of a USER-assigned identity that already holds AcrPull on $AcrName
    # (New-PimHostingPrerequisites creates `id-pim-<token>` and grants it). Preferred: an app's
    # SYSTEM-assigned identity cannot pull its own FIRST image, because that identity does not
    # exist until the app is created -- which is why this script previously fell back to the
    # registry ADMIN account. When this is supplied no admin credential is used, or needed.
    # Omit it to keep the legacy admin-credential path (community/VM deployments, and any
    # registry that already has admin enabled).
    [string]$RegistryIdentityResourceId,

    # --- SQL (MI-only) ---
    [Parameter(Mandatory)][string]$SqlServerFqdn,
    [string]$SqlDatabase    = 'PimPlatform',
    # SQL AAD-admin SPN (used ONLY here to CREATE the contained MI users; never stored in apps)
    # (71.33: no longer Mandatory -- -UseSignedInAccount is the other way. Missing both is refused below, not prompted.)
    [string]$SqlAdminClientId,
    # ONE of these two -- see Grant-PimMiSql. A cert-only tenant (any real customer, per the
    # repo-root rule) could not deploy at all while the secret was Mandatory.
    [string]$SqlAdminClientSecret,
    [string]$SqlAdminCertThumbprint,
    # 71.33: create the contained users as the SIGNED-IN az user (a member of the SQL admin group).
    [switch]$UseSignedInAccount,

    # --- Support access to the store (operator, 2026-09-12) -------------------
    # The principal an operator uses to TROUBLESHOOT a customer's PIM store from outside:
    # *"so i can troubleshoot any customer from here if i get the spn id + secret + tenant id.
    # it must have the needed permissions incl. sql write"*.
    # 🪤 It is NOT made the server's Entra admin, and cannot be: Azure SQL allows exactly ONE, and
    # that one must be the in-VNet SQL identity or a PRIVATE server has no administrator that can
    # reach it (see the note above Invoke-PimDbInitJob). Instead it gets a CONTAINED DATABASE USER
    # -- db_datareader + db_datawriter + db_ddladmin -- created by the same in-cloud bootstrap job
    # that creates every other principal. Database rights, never server admin.
    # 🔑 DECLARING IT HERE IS THE POINT. Internal had this access only because its Entra admin had
    # drifted to the deploy SPN; re-running the prerequisites would have moved the admin back and
    # silently removed it. An undeclared capability is one the next deploy deletes.
    # Leave blank to grant no support access at all.
    [string]$SupportDbAppId   = "$($env:PIM_SUPPORT_DB_APPID)",
    [string]$SupportDbUserName = $(if ("$($env:PIM_SUPPORT_DB_USER)".Trim()) { "$($env:PIM_SUPPORT_DB_USER)".Trim() } else { 'PIM4EntraPS-Deploy' }),

    # --- Engine SPN identity (IMP-08) ----------------------------------------
    # The engine authenticates to Graph as ITS OWN SPN -- never as the container's managed
    # identity. Passing nothing here is what caused the hosted 403s: with no PIM_ClientId the
    # engine took Get-PimRestToken's "MI is plan A" branch and ran as the container identity,
    # which exists for SQL and holds ZERO Graph app-roles. Measured in a test tenant: engine SPN 100
    # app-roles, pim-tick and pim-manager 0, every hosted Graph call 403
    # Authorization_RequestDenied. MI remains the identity for SQL only.
    # 🔒 IDENTITY-TIERS-1 / SUPPORT-APP-1 (3.1.91): the runtime identity is the container's MANAGED IDENTITY (the default)
    # or, on a VM / build host, an SPN with a CERTIFICATE -- never a client secret. -EngineClientSecret was REMOVED: the
    # runtime refuses a secret (Get-PimRestToken / Assert-PimRuntimeIdentity), so wiring one in would only stop the engine.
    # A client secret stays ONLY on the setup sign-in (-AdminAppId + -AdminSecret, the Invardia Support app).
    [string]$EngineClientId,
    [string]$EngineCertThumbprint,

    # --- Mail sender (IMP-06a) -----------------------------------------------
    # UPN of the shared sender mailbox the notify path sends AS. Optional, and deliberately so:
    # an environment with no Exchange plan cannot have one, and refusing to deploy over that
    # would block the whole stack for a mail-only gap. But an UNSET sender is silent -- the
    # notify path renders the mail and returns without sending (PIM-Notify.ps1 L201, warning
    # only) while account creation and TAP minting still report success. So when it is not
    # supplied, this script SAYS SO in the deploy output rather than leaving it to be discovered
    # when a TAP never arrives. Initialize-PimMailSender.ps1 is what normally provides it.
    [string]$MailSender,

    # --- Log Analytics (BUG-37) ----------------------------------------------
    # The workspace New-PimHostingPrerequisites already created (`law-pim-<token>`). ACA REQUIRES
    # a workspace, and if it is not given one it silently GENERATES its own
    # (`workspace-<rg-ish><random>`) -- so the environment ends up with two: the intended one,
    # empty and paid for, and an auto-created one holding every log. Measured twice on
    # a test environment, and it is why the first log queries of a fresh deploy come back empty:
    # they run against the workspace we created, not the one ACA is writing to.
    # Blank = do not pass one, which means ACA generates it -- WARNED about loudly below rather
    # than left to be discovered later.
    [string]$LogAnalyticsWorkspaceName = '',
    [string]$LogAnalyticsResourceGroup = '',              # defaults to -ResourceGroup

    # --- REACHABILITY (BUG-49). The deploy used to build an ISLAND ------------
    # The spoke VNet above is created isolated and nothing ever peered it, and no name was ever
    # published for the environment -- so a deploy could finish with every resource-level check
    # green and a Manager that had no route from anywhere and an FQDN that resolved nowhere.
    # Measured live on the production environment, which was reported as LIVE for a day with a
    # GUI nobody could open. Blank hub = skip peering, and SAY SO rather than pass over it.
    [string]$HubVnetName            = '',   # the VNet the CLIENTS live on (e.g. the platform hub)
    [string]$HubVnetResourceGroup   = '',
    [string]$HubVnetSubscriptionId  = '',   # defaults to -SubscriptionId (same-sub hub)
    # Where the Azure Private DNS zone for the ACA default domain is created. Defaults to the
    # HUB's resource group -- a connectivity zone belongs with the connectivity, not inside a
    # per-environment RG that a redeploy might replace.
    [string]$PrivateDnsResourceGroup = '',
    # The digest to deploy, when the caller already knows it. A private registry cannot be queried
    # from outside its VNet, so the build publishes what it pushed rather than making this step ask.
    [string]$ImageDigest,
    # ---- IN-CLOUD DATABASE BOOTSTRAP --------------------------------------------
    # Create the contained users from a one-shot job INSIDE the environment instead of from this
    # host. Required when SQL has no public endpoint, because then this host has no route at all --
    # disabling public access does not create a private path, it removes the only one.
    [switch]$UseInCloudDbInit,
    # SQLADMIN-SUPPORT-NEVER-1: the database users, schema and access model are made by the in-cloud database job as with
    # -UseInCloudDbInit, but the SQL server keeps its public endpoint (the network steps are those of public SQL). Set when the
    # deploy runs as the Invardia Support app, which is never a member of the SQL admin group.
    [switch]$DatabaseViaJob,
    # The feature baseline, carried by the same in-cloud job. Set-PimFeatureBaseline applies these
    # over a SQL connection from the DEPLOY HOST, which a private store does not have -- and that
    # step HALTS the deploy, so unlike the mail sender it cannot simply degrade. Defaults match
    # Set-PimFeatureBaseline's own, so the two paths turn on the same things.
    [string[]]$FeatureGates        = @('scheduler.jobs','alerting.email','msp.downlink'),
    [string[]]$FeatureGatesDisable = @(),
    # Who administers the Manager. FIRST-SUPERADMIN-1 (Invardia 2026-11-20): NOT carried by the job any more (framework SEC-08
    # point 8: nothing about a SuperAdmin on the job definition or its start). The FIRST SuperAdmin is the person running this
    # setup -- their object id from their OWN sign-in token, handed to the job through ONE secret in the install's own Key
    # Vault (-KeyVaultName). The names here are only compared with that person: anyone else is added by the first
    # SuperAdmin in PIM Manager > Settings > Manager access & roles (said at the end).
    [string[]]$ManagerSuperAdmins  = @(),
    # FIRST-SUPERADMIN-1 (Support-app install, Invardia 2026-11-20): the CUSTOMER's named administrator (a lookup KEY only).
    # Used ONLY when this setup runs as the Invardia Support app (no person): resolved in this tenant's directory to a
    # Member + enabled account, and THAT object id is handed over. A person's own setup ignores it (said).
    [string]$FirstSuperAdminUpn = '',
    # The install's OWN Key Vault (made here when missing, private on a private install -- the same step the guided install's
    # 'install-keyvault' runs). Blank = 'kv-pim-<token>' from the SQL server's 'sql-pim-<token>' name.
    [string]$KeyVaultName = '',
    [string]$DbInitJobName = 'ca-pim-dbinit',
    # The user-assigned identity that IS the SQL Entra admin (New-PimHostingPrerequisites creates
    # 'id-pim-sql-<token>'). The job authenticates as this, not as its system identity -- which has
    # no database rights at the moment it runs.
    [string]$SqlAdminIdentityResourceId,
    [string]$SqlAdminIdentityClientId,
    [switch]$SkipPrivateDns,
    # 🔑 LEAVE THE PEERING TO THE CUSTOMER, KEEP THE DNS. The peering pair names are DERIVED
    # (`<hub-short>-to-<spoke-short>` / the reverse), and a customer with a naming standard cannot
    # accept a derived name on their hub -- which previously left only one option: omit the hub
    # entirely and lose the private DNS zone too, because the zone has to be LINKED to the hub VNet
    # to be worth anything. That is two manual steps to control the naming of one.
    # With this set, the hub is still named (so the zone is created and linked) and only the peering
    # itself is left alone. The reachability check still reports the peering honestly -- an absent
    # peering is reported as absent, never assumed to be fine because it was skipped on purpose.
    [switch]$SkipPeering,
    # PRIVATE NETWORK (framework INSTALL-1 item 5: -LinkZonesToHub is OFF by default): the hub stays named, but the
    # environment's private zone is linked to the spoke only -- the hub link goes on the install's network hand-off.
    [switch]$SkipZoneLinkToHub,
    # INSTALL-1 item 5 (-PeerToHub): rights on BOTH VNets first, never half a peering (Set-PimVnetPeering -AllOrNothing)
    [switch]$PeeringAllOrNothing,
    # §52.1. The deploy grants this environment network access to the SQL server (subnet service
    # endpoint + VNet rule, with the Azure-services firewall rule verified as a belt). Skip it
    # ONLY when the store is reached over a private endpoint -- without one of those paths the
    # Manager starts, is refused by SQL, and dies before it can serve.
    [switch]$SkipSqlNetworkAccess,

    # --- AZURE RBAC for the workload identities (BUG-51) ----------------------
    # The deploy granted these identities their GRAPH app-roles and NO ARM rights, so PIM's
    # entire Azure half was blind: `azure-scopes=0 azure-rbac-roles=0` next to a perfectly
    # healthy directory half. Reader at the subscription is the intended standing privilege;
    # a management-group scope is deliberately opt-in (it is a wider grant).
    [string[]]$AzureRbacRoles           = @('Reader'),
    [string]$AzureRbacManagementGroupId = '',
    [switch]$SkipAzureRbac,
    # PERMISSIONS-FEATURE-GRANTS-1: the feature catalog keys that are ON (a re-run on an install that switched a feature on);
    # empty (a new install) = the engine's FEATURE Graph rights (connectors.workload) are not granted -- Grant-PimMiGraph [SKIP].
    [string[]]$EnabledFeatures = @(),
    [switch]$RequireAzureRbac,          # make a failed role assignment fail the deploy
    # §97 (owner 2026-10-08): the tick (engine) identity ALSO gets Reader at the TENANT ROOT management group by default, so
    # Discovery can list management groups + subscriptions (a production managing tenant went red on that 403). User
    # Access Administrator there is opt-in (SEC-34): this switch. Never fatal -- a refusal warns with the exact fix.
    [switch]$EngineAzureRootUserAccessAdmin,
    [switch]$SkipEngineAzureRootAccess,

    # --- on-prem/AD DNS (hub clients resolve the env FQDN here); blank = skip ---
    [string]$DnsServer      = '',
    # --- persistent-SQL enforcement (PIM S5): disable serverless auto-pause ---
    [string]$SqlResourceGroup,                            # RG of the SQL server (for auto-pause assert)
    [switch]$SkipPersistentSqlCheck,

    # --- HOW THE SCHEDULE RUNS (ESTATE-06) -----------------------------------
    # 'always-on' : the historical six-app worker matrix. Every app sits at minReplicas 1, so
    #               it is ~3 vCPU / 6 GiB running 24/7 per tenant -- materially more per environment (never measured)
    #               -- to run a timer loop whose delta scopes fire every 15-60 MINUTES.
    # 'cron'      : ONE scheduled ACA Job runs `Start-PimScheduler -Once` on -TickCron. The tick
    #               already decides what is due (Test-PimJobDue), so the SAME job schedule drives
    #               it -- deltas, queue-apply, reminders, discovery, the daily engine-full. A
    #               5-minute cron tick is therefore FASTER than the always-on matrix, and it fits
    #               inside the ACA free grant (180,000 vCPU-seconds per subscription per month),
    #               so it costs ~$0. Framework §10.0d.
    # ONE job, not one per domain, is deliberate: the single-runner lease (BUG-36) is global, so
    # parallel domain jobs would simply refuse each other. Serialised-and-cheap beats
    # parallel-and-contending, and an overrun tick is skipped, not doubled.
    # 🔴 §33.28 (2.4.373): the DEFAULT is 'cron' -- the v2 shape Invoke-PimDeployAll and Invoke-PimMspBuild already
    # deploy. It was 'always-on', the v1-named scheduler worker matrix, so a direct run built the expensive historical
    # shape. 'always-on' stays available (explicit -WorkerMode always-on), and an environment that already runs the
    # worker matrix keeps it when -WorkerMode is not passed (see "Existing shape" after the az context check).
    [ValidateSet('always-on','cron')][string]$WorkerMode = 'cron',
    [string]$TickCron        = '*/5 * * * *',     # UTC, 5 fields
    [string]$TickJobName     = 'ca-pim-tick',
    [int]$TickReplicaTimeout = 604800,            # framework 12.24 JOB-RUN-LIMIT: 7 days (never lower; sizing enforces it)
    # 🔴 100.31 / framework 12.15 TENANT-SIZING-1 (2026-10-09): the tick is SIZED FOR THE TENANT. A ~10.8k-object tenant ran
    # the active-assignments snapshot out of memory at the 0.5 CPU / 1 GiB every tenant got. The users + groups + service
    # principals are counted here ONCE (Graph $count) and the job gets the band for that count (engine/_shared/
    # PIM-TenantSizing.ps1: < 15,000 1 CPU / 2 GiB, >= 15,000 4 CPU / 8 GiB, always the 7-day run limit; ENGINE-SIZE-1), raise
    # only; PIM_Bootstrap_Cpu_Tick / PIM_Bootstrap_Memory_Tick / PIM_Bootstrap_ReplicaTimeout_Tick in this process's
    # environment win. The counts and the size are RECORDED on the job (pim-sizing-* tags) for the updater, the end-of-install
    # check and the System Documentation. -TenantObjectCounts @{ Users; Groups; ServicePrincipals } skips the count (a caller
    # that already counted); a failed count keeps the recorded one, else the default -- and says so.
    [hashtable]$TenantObjectCounts,
    # Manager replicas. 0 = SCALE TO ZERO: the GUI costs nothing while nobody is using it and
    # cold-starts on the first request. Nothing is lost by being asleep -- the Manager is a
    # read/write front end over SQL, not a listener that could miss an event.
    # WEBAPP-ONDEMAND-1 (framework, owner 2026-11-29: "ondemand by default for all solutions"): default 0 (was 1) -- the same
    # as Invoke-PimDeployAll. The updater keeps it to the customer's choice afterwards (WEBAPP-ALWAYSON-APPLY-1).
    [int]$ManagerMinReplicas = 0,
    # WEBAPP-ONDEMAND-1 point 2: the install parameter WebAppAlwaysOn -- 24x7 (min replicas 1), recorded on the Manager app
    # as the tag invardia-webapp-alwayson = true so every update keeps it. Not given = on demand (the default, no tag).
    # A switch (survives `pwsh -File`); changed later in PIM Manager > Settings > Features & edition.
    [switch]$WebAppAlwaysOn,

    # §38.2a -- ACA environment exposure.
    # 🪤 A STRING ENUM, NOT [bool] AND NOT [switch], AND THAT IS THE WHOLE POINT.
    #   [bool] does not survive `pwsh -File`: -File stringifies EVERY argument, so the caller's
    #   $false arrives as the text "False" and binding dies with "Cannot convert value
    #   System.String to type System.Boolean". Measured 2026-09-08 -- the onboarding driver
    #   invokes Invoke-PimDeployAll exactly that way, so the parameter was unusable end to end.
    #   [switch] would bind, but defaults to $false = EXTERNAL, silently flipping every
    #   environment sync reaches to public ingress the moment it shipped.
    # A ValidateSet string binds identically in-process and through -File, and reads correctly in
    # a log line. Default 'internal' keeps today's behaviour; a customer opts in with 'external'.
    # 🔴 IMMUTABLE ONCE CREATED -- see the comment at the env-create call. This is the choice to
    # get right on day one; the app-level ingress below is the one you can change afterwards.
    # 🔴 §38.2b -- DEFAULT IS external (operator decision, 2026-09-10: "they must be accessible
    # from external"). It was 'internal', which meant the exposure switch existed and nothing ever
    # used it: four environments were built internal-only and CANNOT be opened, because an ACA
    # environment's internal setting is immutable (see the create block below).
    # 🔑 The asymmetry is the whole argument: built EXTERNAL, the Manager can be locked down later
    # with one reversible command (`az containerapp ingress update --type internal`). Built
    # INTERNAL, the only way out is deleting the environment and every app in it.
    # 🔒 External ingress is NOT unauthenticated exposure: the Manager sits behind Easy Auth, which
    # the deploy makes a fatal step precisely so it can never finish with an open console.
    [ValidateSet('internal','external')][string]$Exposure = 'external',

    # --- 2026-09-13: THE RING GATE ------------------------------------------------------------
    # Re-running infra on an EXISTING environment rolls its apps and tick Job to -ImageTag. On an
    # environment whose updater follows ring >= 2 that is refused unless channel.json approves that
    # version for the ring ("nothing releases to ring 2 without my approve"). Greenfield installs and
    # ring 0/1 are unaffected. -OverrideRingGate needs -Reason and is printed/audited.
    [string]$UpdateJobName = 'ca-pim-update',
    # --- CR5 step 2 (framework §12.11c items 2-3, PIM 100.149): the NEW names, NEW installs only ----------------------
    # -ManagerApp names the Manager entry of -Workers (empty = the entry's own name, 'ca-pim-manager'). -NewInstallNames
    # (decided by Invoke-PimDeployAll from what the resource group holds -- Azure cannot rename) also puts the names on the
    # Manager and the tick job (PIM_ManagerApp / PIM_TickJobName / PIM_UpdateJobName), so every reader resolves them
    # before the updater writes the install record. Without the switch nothing here changes.
    [string]$ManagerApp = '',
    [switch]$NewInstallNames,
    [switch]$OverrideRingGate,
    [string]$Reason,
    # BUG-170 (via agent C1): the ring (and source) the SAME deploy run installs on an environment that
    # carries none yet -- Invoke-PimDeployAll passes these when its updater step runs with an explicit
    # -UpdateRing. The gate then judges this roll by that ring instead of refusing a ring-less environment.
    # -1 = none (the gate's own behaviour: refuse a deployed environment that has no ring).
    [ValidateRange(-1,3)][int]$PendingUpdateRing = -1,
    [string]$PendingUpdateSourceUrl = '',

    # --- 71.40: what the Manager's Downlink view verifies against -------------------------------
    # The managing tenant signing key id(s) the MANAGER pins (PIM_BaselineTrustedKeys) and the PLAIN URL the managing tenant publishes
    # the signed bundle to (PIM_BaselineDocUrl). Without them a hosted Manager said "no baseline document configured"
    # on every environment, and could not verify a Key Vault signed bundle even when it had one. Manager only (the
    # pull job carries its own pins, Deploy-PimDownlinkJob). Blank = not set, exactly as before.
    [string[]]$BaselineTrustedKeys = @(),
    [string]$BaselineDocUrl,

    # --- the worker matrix: deploy as many/few as you want -------------------
    # Ignored when -WorkerMode cron (the tick Job replaces the scheduler workers).
    # Each entry: name, ingress ('external'=VNet-private web | 'none'=worker),
    # entry ('manager' | 'scheduler'), jobs (PIM_SCHED_JOBS for scheduler workers).
    [object[]]$Workers = @(
        @{ name = 'ca-pim-manager';    ingress = 'external'; entry = 'manager';   jobs = '' }
        @{ name = 'ca-pim-scheduler';  ingress = 'none';     entry = 'scheduler'; jobs = 'queue-apply,reminders,escalations' }
        @{ name = 'ca-pim-engine';     ingress = 'none';     entry = 'scheduler'; jobs = 'engine-delta,engine-full,drift-snapshot,coverage' }
        @{ name = 'ca-pim-connector';  ingress = 'none';     entry = 'scheduler'; jobs = 'connector-sync' }
        @{ name = 'ca-pim-deltaqueue'; ingress = 'none';     entry = 'scheduler'; jobs = 'delta-queue' }
        # 2.4.378: the two workload-role discovery jobs (REQ-U) run with the other discovery jobs; drift-snapshot + coverage are
        # reads of the whole tenant and run on the engine worker. (The default hosting -- the tick Job -- runs every job.)
        @{ name = 'ca-pim-discovery';  ingress = 'none';     entry = 'scheduler'; jobs = 'discovery-entra,discovery-azure,discovery-powerbi,discovery-defender,discovery-intune' }
    )
)
#requires -Version 5.1

$ErrorActionPreference = 'Stop'
# 🔴 BUG-215 -- THE CALLER'S SHELL IS NEVER CHANGED. This script used to point the az profile directory at an
# isolated one for its own sign-in and had to put it back on every exit; on the REST path (§100.41) the identity
# lives in this process only (PIM-Rest's token client), so there is no profile, no directory and nothing to restore.
function Step($m){ Write-Host "==> $m" -ForegroundColor Cyan }
function Note($m){ Write-Host "    $m" -ForegroundColor DarkGray }
# 🔴 THIS WAS MISSING, AND IT TOOK DOWN STEP 6 OF EVERY ESTATE DEPLOY THAT PASSED A CERT.
# Warn is called three times on the engine-identity branch below, and was never defined here --
# the sibling setup scripts (Build-PimManagerImage.ps1, Deploy-PimDownlinkJob.ps1) each define it
# and this copy dropped it. The failure mode is the worst possible shape: the branch exists ONLY
# to say "a container has no cert store, pass -EngineClientSecret instead", so passing the
# cert-only credential the machine rules mandate killed the deploy with
# "The term 'Warn' is not recognized" -- the message that would have told you what to do IS the
# thing that crashed. Measured 2026-09-03 on the managing test tenant: steps 1-5 green, step 6 FAILED(1).
function Warn($m){ Write-Host "    $m" -ForegroundColor Yellow }
$here = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$solRoot = Split-Path -Parent (Split-Path -Parent $here)   # ...\PIM4EntraPS

# FOLDER-CHECKED-1: no program is put on from a folder that was not checked against what Invardia signed. No switch passes this,
# also not -OverrideRingGate: that one is about which version goes where.
if (-not $WhatIfPreference) {
    $pimTree = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $pimTree 'engine/_shared/InvardiaUpdate.verify.ps1')
    . (Join-Path $pimTree 'engine/_shared/PIM-CheckedRelease.ps1')
    $pimChecked = Test-PimCheckedRelease -Root $pimTree
    if (-not $pimChecked.ok) {
        . (Join-Path $PSScriptRoot '_PimScriptDoc.ps1')
        Write-PimNotCheckedLines -Root $pimTree -Reason $pimChecked.reason -Edition $(if ($pimChecked.kind -eq 'code') { 'Pro' } else { 'Community' })
        throw "Nothing was installed: the folder '$pimTree' was not checked ($($pimChecked.reason))"
    }
}
# Shared setup helpers (banner, region guard, Grant-PimMiSql/Graph, DNS, GSA guidance,
# Set-PimSqlNoAutoPause) + the engine REST/SQL cores the SQL grant needs.
. "$here\_PimSetupShared.ps1"
. (Join-Path $PSScriptRoot '_PimSignInIdentity.ps1')   # IDENTITY-MOVE-1: the identity an app / job signs in as
. (Join-Path $PSScriptRoot '_PimAcaEnvironment.ps1')   # ENV-CAPACITY-1: a failed environment is never 'there'
. "$solRoot\engine\_shared\PIM-Rest.ps1"
. "$solRoot\engine\_shared\PIM-ArmSetup.ps1"          # §100.41 NO-AZ: ARM / Graph REST for every Azure call (one connect path)
. "$solRoot\engine\_shared\PIM-ArmContainerApps.ps1"
. "$solRoot\engine\_shared\PIM-SqlStore.ps1"
. "$solRoot\engine\_shared\PIM-TenantSizing.ps1"   # 100.31 the tick's size for this tenant (pure; Get-PimContainerJobResources)
. "$solRoot\engine\_shared\PIM-DbInitJob.ps1"      # OPEN-06 the database job's ONE definition (Get-PimDbInitJobSpec), shared with the updater
. "$solRoot\engine\_shared\PIM-SupportLegacyOwner.ps1"  # SUPPORT-STEP-ONLY-1: the one check before the database job is started
. "$solRoot\engine\_shared\PIM-DbInitMembership.ps1" # framework 4.5 point 5: the job identity in the SQL admin group + read back before the first start (same as the updater)
. "$solRoot\engine\_shared\PIM-FirstAdminSeed.ps1"   # FIRST-SUPERADMIN-1: the first SuperAdmin through ONE Key Vault secret (never on the job)
. "$here\_PimInstallKeyVault.ps1"                    # FIRST-SUPERADMIN-1: the install's own vault, made before the job's first run
# CUSTOMER-TRUST-LAYER-1: a re-run KEEPS the customer CA layer when the install vault has the secret 'customer-trust-ca', and
# never adds it when it does not (engine\_shared\PIM-CustomerTrust.ps1 + Invardia's shared helper; PowerShell 7 only -- on
# Windows PowerShell 5.1 the keep step says it did not run).
. "$solRoot\engine\_shared\PIM-CustomerTrustState.ps1"   # 5.1-safe: the layer check that needs no helper (Get-PimCtSetupGuard)
$script:PimCtLoaded = $false
if ($PSVersionTable.PSVersion.Major -ge 7) { try { . "$solRoot\engine\_shared\PIM-CustomerTrust.ps1"; $script:PimCtLoaded = $true } catch { $script:PimCtLoaded = $false } }
$script:PimCtArm = { param($m, $p, $b) if ("$m" -eq 'GET') { Invoke-PimSetupArm -Path $p -ApiVersion '2025-01-01' } else { Invoke-PimSetupArm -Method $m -Path $p -Body $b -ApiVersion '2025-01-01' } }
# §84 P1: the cron check is Test-PimJobCron (_PimSetupShared.ps1) -- this used to dot-source PIM-DownlinkJob.ps1, an MSP
# (Pro) file, for one 5-field check, so a Community copy without the MSP code could not run setup.

# 71.40 -- the Manager's baseline trust + document URL, decided and REFUSED here, before any Azure call: a malformed pin
# would otherwise land as an env var that pins nothing and looks configured. Loaded only when asked for.
$managerBaselineEnv = @()
if (@($BaselineTrustedKeys | Where-Object { "$_".Trim() }).Count -or "$BaselineDocUrl".Trim()) {
    # §84 Pro (MSP): the baseline trust belongs to the MSP edition -- say so plainly when its code is not installed.
    if (Test-Path -LiteralPath "$solRoot\engine\msp\PIM-DownlinkManager.ps1") { . "$solRoot\engine\msp\PIM-DownlinkManager.ps1" } else { throw '-BaselineTrustedKeys / -BaselineDocUrl configure the MSP (Pro) baseline, and the MSP code is not installed in this copy.' }
    $mbe = Get-PimManagerBaselineEnvPlan -TrustedKeys $BaselineTrustedKeys -DocUrl $BaselineDocUrl
    if (-not $mbe.ok) { throw $mbe.reason }
    $managerBaselineEnv = @($mbe.env)
}

Show-PimSetupBanner -ScriptName 'Setup-PimContainers' -SolutionRoot $solRoot
$Location = Assert-PimSetupRegion -Location $Location   # 100.62: the customer decides the region; a malformed name is refused

# BUG-40: this is the TAG reference -- provenance for humans and logs only. What actually gets
# deployed is $image, which is re-pointed at the immutable DIGEST once there is an az context to
# resolve it with (see "Resolve the image tag to its digest" below). Deploying the tag is what
# let a rebuilt image go un-pulled while every step reported success.
$imageTagRef = "$AcrName.azurecr.io/$ImageRepo`:$ImageTag"
$image = $imageTagRef
$subnetId = "/subscriptions/$SubscriptionId/resourceGroups/$VnetResourceGroup/providers/Microsoft.Network/virtualNetworks/$VnetName/subnets/$SubnetName"
# Every Azure call names $SubscriptionId in its ARM path (ESTATE-14 / BUG-102: a default context on a host
# with two logins is not reliably the one this run set -- there is no default context on the REST path at all).

# ESTATE-06: in cron mode the scheduler WORKERS are replaced by one scheduled Job, so the app
# set collapses to the Manager alone. Done here (not by asking the caller to pass -Workers)
# so the mode is a single switch and the two shapes cannot drift apart.
# CR5 step 2: -ManagerApp renames the Manager ENTRY (the role is the entry, never the name -- see the Graph / Azure grants)
$mgrWanted = "$ManagerApp".Trim()
if ($mgrWanted) {
    $Workers = @($Workers | ForEach-Object { if ($_.entry -eq 'manager' -and "$($_.name)" -ne $mgrWanted) { $c = @{} + $_; $c.name = $mgrWanted; $c } else { $_ } })
}
$workersAll = @($Workers)   # the full matrix, kept for an existing always-on environment (see "Existing shape" below)
if ($WorkerMode -eq 'cron') {
    $cronCheck = Test-PimJobCron -Cron $TickCron
    if (-not $cronCheck.ok) { throw "-TickCron is not a valid 5-field cron expression: $($cronCheck.reason)" }
    $mgrOnly = @($Workers | Where-Object { $_.entry -eq 'manager' })
    if (-not $mgrOnly.Count) { throw "-WorkerMode cron still needs a manager entry in -Workers (the GUI front end)." }
    $Workers = $mgrOnly
}
# 🔴 IMP-49 n -- $ManagerApp WAS NEVER DEFINED IN THIS SCRIPT. Two places used it: the closing advice
# printed `-n ` with nothing after it, and -- worse -- the line that publishes the Manager's managed
# identity for the mail-sender step compared every app name with $null, so it NEVER published it and
# an MI-only deploy fell through to a second lookup (or none). The Manager is the 'manager' entry.
$ManagerApp = "$(@($Workers | Where-Object { $_.entry -eq 'manager' } | ForEach-Object { $_.name }) | Select-Object -First 1)".Trim()
if (-not $ManagerApp) { $ManagerApp = 'ca-pim-manager' }

Step "Target: sub $SubscriptionId / RG $ResourceGroup / env $EnvName / $Location"
Note "image=$image  subnet=$SubnetName ($SubnetPrefix)  sql=$SqlServerFqdn/$SqlDatabase"
Note ("mode: $WorkerMode" + $(if ($WorkerMode -eq 'cron') { "  tick='$TickCron' -> $TickJobName" } else { '' }))
Note ("apps: " + (($Workers | ForEach-Object { $_.name }) -join ', ') + $(if ($WebAppAlwaysOn) { '  (manager: 24x7, min-replicas 1 -- WebAppAlwaysOn)' } else { "  (manager min-replicas $ManagerMinReplicas$(if ($ManagerMinReplicas -eq 0) { ' = on demand (scale-to-zero)' } else { '' }))" }))
if ($WhatIfPreference) { Note 'WhatIf — plan only, nothing created.'; }

# SEC-11: exactly ONE credential, and refusing both is not pedantry -- silently preferring one
# would make a run that THOUGHT it was cert-authenticating actually use a secret. Same contract as
# New-PimHostingPrerequisites / Build-PimManagerImage, so the three sign-ins cannot disagree.
if ($AdminSecret -and $AdminCertPem) { throw 'pass EITHER -AdminSecret OR -AdminCertPem, not both.' }
# 🔒 §100.41 / framework 12.17 NO-AZ: ONE connect path. Every Azure call below is ARM / Graph REST through
# engine\_shared\PIM-ArmSetup.ps1, and the token comes from PIM-Rest's own client -- never `az login`.
#   * -AdminAppId with -AdminCertPem : the certificate, found in the store BY THE PEM's THUMBPRINT (no key read from a file)
#   * -AdminAppId with -AdminSecret  : the client secret (the Invardia Support app / an estate test SPN)
#   * neither                        : the person at the keyboard (PIM-Rest's browser sign-in)
# Every token is pinned to -TenantId, so the old "default az account is in another tenant" trap (BUG-215) cannot
# happen: there is no default context any more, and nothing here changes anybody else's.
if ("$AdminKeyVaultCertId".Trim() -and ($AdminSecret -or $AdminCertPem)) { throw 'pass ONE of -AdminKeyVaultCertId / -AdminCertPem / -AdminSecret, not several.' }
if ($AdminAppId -and "$AdminKeyVaultCertId".Trim()) {
    # DATA-PIM-008 (a): no key on this host -- Key Vault signs every assertion.
    Step "sign-in (service principal, KEY VAULT certificate) -> tenant $TenantId"
    $conn = Connect-PimSetupRest -SubscriptionId $SubscriptionId -TenantId $TenantId -ClientId $AdminAppId -KeyVaultCertificateId "$AdminKeyVaultCertId".Trim()
} elseif ($AdminAppId -and ($AdminSecret -or $AdminCertPem)) {
    if ($AdminCertPem) {
        if (-not (Test-Path $AdminCertPem)) { throw "certificate PEM not found: $AdminCertPem" }
        Step "sign-in (service principal, CERTIFICATE) -> tenant $TenantId"
        $conn = Connect-PimSetupRest -SubscriptionId $SubscriptionId -TenantId $TenantId -ClientId $AdminAppId -CertificatePem $AdminCertPem
    } else {
        Step "sign-in (service principal, client secret) -> tenant $TenantId"
        $conn = Connect-PimSetupRest -SubscriptionId $SubscriptionId -TenantId $TenantId -ClientId $AdminAppId -ClientSecret $AdminSecret
    }
} else {
    $conn = Connect-PimSetupRest -SubscriptionId $SubscriptionId -TenantId $TenantId
}

# FAIL FAST. Without this the script ran on with NO usable identity: every call failed
# quietly, `env static IP =` printed empty, and the run only died four steps later inside a SQL
# grant with "Cannot bind argument to parameter 'MiAppId' because it is an empty string" -- an
# error that points at the wrong thing entirely. Prove the subscription is readable, in the right
# tenant, BEFORE creating anything.
$subObj = Get-PimArmSubscription -SubscriptionId $SubscriptionId -ErrorAsNull
$activeSub = "$($subObj.subscriptionId)".Trim()
$activeTid = "$($subObj.tenantId)".Trim()
if (-not $activeSub -or $activeSub -ne $SubscriptionId -or ($activeTid -and $activeTid -ne $TenantId)) {
    throw ("No usable sign-in for subscription $SubscriptionId in tenant $TenantId (found: '$activeSub' in '$activeTid'" +
           $(if ("$($global:PimSetupRestLastError)".Trim()) { "; $($global:PimSetupRestLastError)" } else { '' }) + "). " +
           "Pass -AdminAppId with -AdminCertPem (or -AdminSecret) so this script can sign in, " +
           "or run it as a person who can read that subscription. " +
           "Refusing to continue -- every subsequent call would fail.")
}
Note "sign-in OK ($($conn.mode)) -> subscription $activeSub (tenant $activeTid)"

# ---- CUSTOMER-TRUST-LAYER-1 (framework point 5: a setup re-run keeps it): a run that CANNOT keep the layer (Windows PowerShell
# 5.1 -- the helper needs PowerShell 7) would rewrite the engine job from code and strip it, and the engine then breaks behind
# TLS inspection. So BEFORE any app / job write: an install whose apps or jobs carry it (a volume 'customer-trust' or a secret
# 'customer-trust-ca', a plain read) is REFUSED here. Nothing is written. A list that cannot be read stops the run too.
if (-not $script:PimCtLoaded) {
    $ctRg = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App"
    $ctAll = @(@(Invoke-PimSetupArm -Path "$ctRg/containerApps" -ApiVersion '2025-01-01' -All -NotFoundOk) + @(Invoke-PimSetupArm -Path "$ctRg/jobs" -ApiVersion '2025-01-01' -All -NotFoundOk) | Where-Object { $_ })
    $ctGuard = Get-PimCtSetupGuard -Resources $ctAll -CanKeep $false
    if ($ctGuard.refuse) { throw "REFUSED: $($ctGuard.message)" }
}

# ---- Existing shape: the cron default must not silently reshape an ALWAYS-ON environment ----------
# 'cron' became the default (§33.28, 2.4.373: v2 and Invoke-PimMspBuild run the tick Job; the v1-named scheduler
# workers are the historical shape). A DIRECT re-run on an environment that still runs the worker matrix would
# otherwise add a tick Job NEXT TO the running workers and stop updating them. So when -WorkerMode was not passed
# and any scheduler worker app of -Workers already exists here, this run keeps 'always-on' and says so; an
# explicit -WorkerMode always wins (pass -WorkerMode cron to migrate, then delete the worker apps).
if (-not $PSBoundParameters.ContainsKey('WorkerMode') -and $WorkerMode -eq 'cron') {
    $schedNames = @($workersAll | Where-Object { $_.entry -eq 'scheduler' } | ForEach-Object { "$($_.name)" })
    $existingApps = @(Get-PimArmAcaAppNames -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup)
    $liveWorkers = @($schedNames | Where-Object { $existingApps -contains $_ })
    if ($liveWorkers.Count -gt 0) {
        Warn ("this environment already runs the ALWAYS-ON worker matrix (" + ($liveWorkers -join ', ') + "), so this run keeps " +
              "-WorkerMode always-on instead of the cron default. To move it to the on-demand shape, re-run with -WorkerMode cron " +
              "and then delete those worker apps.")
        $WorkerMode = 'always-on'
        $Workers = $workersAll
        Note ("mode: $WorkerMode (kept from the existing environment)")
        Note ("apps: " + (($Workers | ForEach-Object { $_.name }) -join ', '))
    }
}

# ---- 2026-09-13: the RING GATE, before anything in an existing environment is touched ----------
. "$here\_PimUpdateRing.ps1"
Step "Ring gate: may $ResourceGroup take $ImageTag?"
[void](Assert-PimRollRingGate -ResourceGroup $ResourceGroup -SubscriptionArgs @('--subscription', $SubscriptionId) `
          -TargetVersion $ImageTag -UpdateJobName $UpdateJobName -OverrideRingGate:$OverrideRingGate -Reason $Reason `
          -PendingUpdateRing $PendingUpdateRing -PendingUpdateSourceUrl $PendingUpdateSourceUrl `
          -Caller 'Setup-PimContainers')

# the three-part version the image carries: it goes out as the tag invardia-code-version on every app and job written below,
# in the image's own write (an image by digest does not say its version itself). '' = not a version: no such tag is written.
$imageCode = ConvertTo-PimIuCodeVersion -Value $ImageTag

# --- BUG-40: resolve the image tag to its digest, and deploy THAT --------------
# A tag is a mutable pointer. Rebuilding `pim-manager:2.4.245` moves it to new content, but the
# container app's image FIELD is unchanged -- so ARM sees no change, makes no revision, and the
# platform keeps running what it already pulled. Measured live: a code fix built + rolled under
# the same tag reported success and the next two scheduled executions ran the OLD image.
# Pinning the digest makes new content a CHANGED FIELD, which is the only thing ARM reacts to.
if (-not $WhatIfPreference) {
    Step "Resolve $ImageRepo`:$ImageTag -> digest (deploy content, not a mutable tag)"
    # 🔑 A PRIVATE REGISTRY CANNOT BE QUERIED FROM OUTSIDE ITS VNET, AND THIS IS THE THIRD PLACE
    # THAT MATTERED. Resolve-PimAcrImageDigest reads the registry's DATA PLANE -- exactly what
    # -AcrPublicAccess false closes -- so on an internal-only deployment it fails with "Unable to
    # authenticate using AAD or admin login credentials", having just successfully BUILT the image
    # on an in-VNet agent pool. Measured at a customer 2026-09-11.
    # The build already knows the digest (it reads it out of the ACR build output) and publishes it
    # here. Use that when it is for THIS exact image; otherwise resolve as before.
    $imageDigest = $null
    if ($ImageDigest) { $imageDigest = "$ImageDigest".Trim(); Note "digest supplied by the caller (registry not queried)" }
    elseif ($global:PIM_LastBuiltDigest -and
            "$($global:PIM_LastBuiltImageRef)" -eq "$AcrName/$ImageRepo`:$ImageTag") {
        $imageDigest = "$($global:PIM_LastBuiltDigest)".Trim()
        Note "digest from the build that just ran (registry not queried)"
    }
    if (-not $imageDigest) { $imageDigest = Resolve-PimAcrImageDigest -AcrName $AcrName -Repository $ImageRepo -Tag $ImageTag -SubscriptionId $SubscriptionId }
    $image = New-PimImageReference -Registry "$AcrName.azurecr.io" -Repository $ImageRepo -Digest $imageDigest
    Note "tag $ImageTag => $imageDigest"
    Note "deploying $image"
} else {
    Note "WhatIf -- tag would be resolved to a digest here; plan shows the tag reference $imageTagRef."
}

Step 'Register resource providers (idempotent)'
if ($PSCmdlet.ShouldProcess('Microsoft.App / Microsoft.OperationalInsights','register')) {
    # INSTALL-PROVIDERS-1: a refused registration stops here, before anything is created
    [void](Confirm-PimArmProviders -SubscriptionId $SubscriptionId -Namespaces 'Microsoft.App', 'Microsoft.OperationalInsights')
}

Step "Subnet $SubnetName delegated to Microsoft.App/environments"
if ($PSCmdlet.ShouldProcess($SubnetName,'create/delegate')) {
    $exists = "$((Get-PimArmSubnet -SubscriptionId $SubscriptionId -ResourceGroup $VnetResourceGroup -VnetName $VnetName -Name $SubnetName -ErrorAsNull).name)"
    if (-not $exists) {
        [void](Set-PimArmSubnet -SubscriptionId $SubscriptionId -ResourceGroup $VnetResourceGroup -VnetName $VnetName -Name $SubnetName `
            -AddressPrefix $SubnetPrefix -Delegation 'Microsoft.App/environments')
    } else { Note 'subnet exists' }
}

# 🪤 The word here was hardcoded "internal" and stayed that way after exposure became a choice, so
# a deploy creating a PUBLIC environment announced "(internal, workload-profile)". A step header
# that contradicts what the step is doing is how a wrong exposure goes unnoticed until DNS says so.
Step "ACA environment $EnvName ($Exposure, workload-profile)"
if ($PSCmdlet.ShouldProcess($EnvName,'create')) {
    # ENV-CAPACITY-1: one Azure left Failed is not "there" -- removed when it holds nothing, else this stops (nothing removed)
    $envObj = Resolve-PimAcaEnvironment -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $EnvName -SubnetId $subnetId
    $exists = "$($envObj.name)"
    if (-not $exists) {
        # BUG-37: hand ACA the workspace we already created. Without --logs-workspace-id it
        # GENERATES one and writes every log there, leaving `law-pim-<token>` empty and billed --
        # and leaving anyone reading logs pointed at the wrong workspace. The key is a secret:
        # it is passed to az and never printed.
        # 🔴 §38.2a -- THIS FLAG IS THE ONE DECISION YOU CANNOT UNDO. An ACA environment's
        # internal-only setting is IMMUTABLE: `az containerapp env update` exposes no option for
        # it (verified 2026-09-08), so changing your mind means deleting the environment and every
        # app in it. The APP's ingress, by contrast, IS mutable
        # (`az containerapp ingress update --type external|internal`).
        # ⇒ Build the environment EXTERNAL-CAPABLE and you can lock the Manager down later, and
        #   re-open it, with one reversible command. Build it internal-only and you are committed.
        # §38.2b (operator, 2026-09-10): the default is now EXTERNAL. The old default was internal
        # "so existing behaviour must not move" -- but an existing environment is never recreated
        # by a deploy, so that default protected nothing and instead guaranteed that every new
        # environment was built the one way that can never be undone. Four were, and none of them
        # can be reached to test. A customer who wants a private one OPTS IN with -Exposure internal.
        $internalOnly = $(if ($Exposure -eq 'internal') { 'true' } else { 'false' })
        Note ("ACA environment exposure: --internal-only $internalOnly" + $(if ($internalOnly -eq 'true') {
                  ' (VNet-private; reachable only from peered/hub clients -- and NOT changeable later)' }
              else { ' (external-capable; lock the Manager down later with `az containerapp ingress update --type internal`)' }))
        # The environment as ARM takes it (what `az containerapp env create --infrastructure-subnet-resource-id
        # --internal-only --enable-workload-profiles --logs-destination log-analytics` sent): the Consumption
        # workload profile, the delegated subnet, the exposure, and the Log Analytics workspace by id + key.
        $envProps = @{
            vnetConfiguration = @{ infrastructureSubnetId = $subnetId; internal = ($internalOnly -eq 'true') }
            workloadProfiles  = @(@{ name = 'Consumption'; workloadProfileType = 'Consumption' })
        }
        if ("$LogAnalyticsWorkspaceName".Trim()) {
            $lawRg  = $(if ("$LogAnalyticsResourceGroup".Trim()) { $LogAnalyticsResourceGroup } else { $ResourceGroup })
            $lawCid = "$((Get-PimArmLogAnalytics -SubscriptionId $SubscriptionId -ResourceGroup $lawRg -Name $LogAnalyticsWorkspaceName -ErrorAsNull).properties.customerId)"
            $lawKey = Get-PimArmLogAnalyticsKey -SubscriptionId $SubscriptionId -ResourceGroup $lawRg -Name $LogAnalyticsWorkspaceName
            if (-not "$lawCid".Trim() -or -not "$lawKey".Trim()) {
                throw ("Could not read Log Analytics workspace '$LogAnalyticsWorkspaceName' in RG '$lawRg' " +
                       "(customerId='$lawCid', key=$(if ("$lawKey".Trim()) { 'present' } else { 'MISSING' })). " +
                       "Refusing to create the ACA environment without it -- ACA would silently generate a " +
                       "SECOND workspace and write every log there.")
            }
            Note "logs -> $LogAnalyticsWorkspaceName ($lawCid)"
        } else {
            Write-Warning ("no -LogAnalyticsWorkspaceName given: ACA will GENERATE its own Log Analytics " +
                           "workspace and write every log there. Any workspace you created for this " +
                           "environment will sit empty and still be billed.")
            # What `az containerapp env create` did client-side when no workspace was named: create one beside the
            # environment ("workspace-<rg><random>") and log there. ARM itself will not -- it needs a workspace.
            $genLaw = ('workspace-' + (($ResourceGroup -replace '[^A-Za-z0-9-]', '').ToLowerInvariant()) + ([guid]::NewGuid().ToString('N').Substring(0, 4)))
            if ($genLaw.Length -gt 63) { $genLaw = $genLaw.Substring(0, 59) + $genLaw.Substring($genLaw.Length - 4) }
            $gen = New-PimArmLogAnalytics -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $genLaw -Location $Location
            $lawCid = "$($gen.properties.customerId)"
            $lawKey = Get-PimArmLogAnalyticsKey -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $genLaw
            Note "logs -> generated workspace $genLaw ($lawCid)"
        }
        $envProps.appLogsConfiguration = @{ destination = 'log-analytics'; logAnalyticsConfiguration = @{ customerId = "$lawCid".Trim(); sharedKey = "$lawKey".Trim() } }
        try { [void](Set-PimArmAcaEnv -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $EnvName -Properties $envProps -Create -Location $Location) }
        catch { throw "Container Apps environment create failed: $(Get-PimAcaEnvironmentCreateError -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $EnvName -Location $Location -ErrorText $_.Exception.Message -OtherRegion "Or install in another region, in a resource group of its own (the network and the database made here stay in ${Location}): the same command without -Resume, with -Location <region> -ResourceGroup <new name>.")" }
    } else {
        # §38.2a -- an existing environment KEEPS whatever exposure it was created with, and
        # nothing here can change it. Silently skipping would let a deploy that asked for
        # external quietly produce an internal-only environment (or the reverse) and still report
        # success -- the split-brain shape this file already guards against elsewhere. Say it.
        $actualInternal = "$($envObj.properties.vnetConfiguration.internal)"
        $wantInternal   = $(if ($Exposure -eq 'internal') { 'true' } else { 'false' })
        if ("$actualInternal".Trim() -and "$actualInternal".Trim().ToLowerInvariant() -ne $wantInternal) {
            Write-Warning ("env exists with --internal-only=$actualInternal but this deploy asked for " +
                           "$wantInternal. THIS CANNOT BE CHANGED: an ACA environment's internal setting is " +
                           "immutable, so the environment stays $actualInternal. To change it you must delete " +
                           "environment '$EnvName' and every app in it and redeploy. If you only need to change " +
                           "who can reach the Manager, use the APP instead: " +
                           "az containerapp ingress update --subscription $SubscriptionId -g $ResourceGroup -n ca-pim-manager --type internal|external.")
        } else { Note "env exists (--internal-only=$actualInternal)" }
    }
}
# VERIFY, do not assume: read back which workspace the environment actually logs to. A create that
# quietly fell back to a generated workspace looks identical to a correct one until someone queries
# logs and finds nothing -- which is exactly how BUG-37 surfaced.
if (-not $WhatIfPreference -and "$LogAnalyticsWorkspaceName".Trim()) {
    $envCid = "$((Get-PimArmAcaEnv -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $EnvName -ErrorAsNull).properties.appLogsConfiguration.logAnalyticsConfiguration.customerId)"
    $lawRg2 = $(if ("$LogAnalyticsResourceGroup".Trim()) { $LogAnalyticsResourceGroup } else { $ResourceGroup })
    $wantCid = "$((Get-PimArmLogAnalytics -SubscriptionId $SubscriptionId -ResourceGroup $lawRg2 -Name $LogAnalyticsWorkspaceName -ErrorAsNull).properties.customerId)"
    if ("$envCid".Trim() -and "$wantCid".Trim() -and "$envCid".Trim() -ne "$wantCid".Trim()) {
        # 🪤 THIS USED TO SAY "delete and recreate it to move the logs", AND THAT WAS WRONG --
        # dangerously so: deleting an ACA environment takes the Manager app and the tick Job with
        # it, and the advice was aimed at a PRODUCTION environment. It was never tested; it was
        # inferred from the create-time behaviour (a create with no workspace generates one).
        # MEASURED 2026-08-10 on the internal environment: `az containerapp env update --logs-destination log-analytics
        # --logs-workspace-id/--logs-workspace-key` moves an EXISTING environment's workspace in
        # place, 8565d575… -> 9b0ed93b…, with no recreate and no downtime.
        # So this now REPAIRS the environment instead of telling the operator to destroy it.
        Write-Warning ("ACA environment '$EnvName' logs to workspace $envCid, NOT the intended " +
                       "'$LogAnalyticsWorkspaceName' ($wantCid) -- repairing it in place.")
        $lawKey2 = Get-PimArmLogAnalyticsKey -SubscriptionId $SubscriptionId -ResourceGroup $lawRg2 -Name $LogAnalyticsWorkspaceName
        if (-not "$lawKey2".Trim()) {
            throw ("ACA environment '$EnvName' logs to the WRONG workspace ($envCid) and the shared key for " +
                   "'$LogAnalyticsWorkspaceName' could not be read, so it cannot be repaired. Grant the " +
                   "deploying identity read on that workspace and re-run.")
        }
        try {
            [void](Set-PimArmAcaEnv -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $EnvName -Properties @{
                appLogsConfiguration = @{ destination = 'log-analytics'; logAnalyticsConfiguration = @{ customerId = "$wantCid".Trim(); sharedKey = "$lawKey2".Trim() } } })
        } catch { throw "Container Apps environment update (log workspace repair) failed: $($_.Exception.Message)" }
        # Read back AGAIN -- a repair that reports success and changes nothing is the whole reason
        # this verification block exists in the first place.
        $envCid2 = "$((Get-PimArmAcaEnv -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $EnvName -ErrorAsNull).properties.appLogsConfiguration.logAnalyticsConfiguration.customerId)"
        if ("$envCid2".Trim() -ne "$wantCid".Trim()) {
            throw ("ACA environment '$EnvName' still logs to $envCid2 after the repair (wanted $wantCid). " +
                   "Do NOT assume the logs moved.")
        }
        Note "logs REPAIRED -> $LogAnalyticsWorkspaceName ($envCid2)"
    } elseif ("$envCid".Trim()) {
        Note "logs verified -> $LogAnalyticsWorkspaceName ($envCid)"
    }
}
$envNow    = Get-PimArmAcaEnv -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $EnvName -ErrorAsNull
$envStatic = "$($envNow.properties.staticIp)"
$envDomain = "$($envNow.properties.defaultDomain)"
Note "env static IP = $envStatic   domain = $envDomain"

# --- BUG-49: MAKE THE ENVIRONMENT REACHABLE ----------------------------------
# This is the step whose ABSENCE produced a deployed, healthy-looking, unreachable Manager. It
# runs HERE -- immediately after the environment exists and its static IP is known -- because
# both halves depend on that IP and neither depends on the apps.
#
# Two halves, and BOTH are required. Peering alone gives a client a route to an address it
# cannot name; DNS alone gives it a name it cannot reach.
$hubSubForPeering = $(if ("$HubVnetSubscriptionId".Trim()) { $HubVnetSubscriptionId } else { $SubscriptionId })
if ("$HubVnetName".Trim() -and "$HubVnetResourceGroup".Trim() -and $SkipPeering) {
    # Say it LOUDLY, and say what is now owed. A skipped step that prints quietly is
    # indistinguishable from one that ran -- the same reason the no-hub branch below warns.
    Write-Warning ("-SkipPeering: the peering between '$VnetName' and '$HubVnetName' was NOT created, by request. " +
                   "The private DNS zone IS still created and linked. Until you create the peering yourself, the " +
                   "Manager has a NAME but no ROUTE, and every resource-level check will still report a healthy deploy.")
    Note ("create it with your own names, e.g.:")
    Note ("  az network vnet peering create -g $VnetResourceGroup --vnet-name $VnetName -n <your-spoke-side-name> " +
          "--remote-vnet /subscriptions/$hubSubForPeering/resourceGroups/$HubVnetResourceGroup/providers/Microsoft.Network/virtualNetworks/$HubVnetName " +
          "--allow-vnet-access")
    Note ("  az network vnet peering create -g $HubVnetResourceGroup --vnet-name $HubVnetName -n <your-hub-side-name> " +
          "--remote-vnet /subscriptions/$SubscriptionId/resourceGroups/$VnetResourceGroup/providers/Microsoft.Network/virtualNetworks/$VnetName " +
          "--allow-vnet-access --subscription $hubSubForPeering")
} elseif ("$HubVnetName".Trim() -and "$HubVnetResourceGroup".Trim()) {
    Step "Peering: $VnetName <-> $HubVnetName (the spoke is created isolated)"
    Set-PimVnetPeering -SpokeVnetName $VnetName -SpokeResourceGroup $VnetResourceGroup `
        -SpokeSubscriptionId $SubscriptionId -HubVnetName $HubVnetName `
        -HubResourceGroup $HubVnetResourceGroup -HubSubscriptionId $hubSubForPeering -AllOrNothing:$PeeringAllOrNothing
} elseif ($Exposure -eq 'internal') {
    # Not a Note. A skipped reachability step that prints quietly is indistinguishable from one
    # that ran, and that is exactly how an unreachable environment gets called deployed.
    Write-Warning ("NO HUB VNET GIVEN (-HubVnetName/-HubVnetResourceGroup): the PIM spoke VNet '$VnetName' is " +
                   "left ISOLATED. The ACA environment is --internal-only, so the Manager will have NO ROUTE " +
                   "from any client and every resource-level check will still report a healthy deploy.")
}
else {
    # 🪤 THE SECOND COPY OF THE BUG-49 WARNING. Invoke-PimDeployAll's copy was made conditional on
    # exposure when -Exposure shipped; THIS one was not, so an EXTERNAL deploy printed
    # "the ACA environment is --internal-only, so the Manager will have NO ROUTE from any client"
    # immediately after creating an environment with a PUBLIC static IP. Measured at a live customer
    # 2026-09-08, with the customer watching. A warning that is confidently wrong is worse than none:
    # it teaches the operator to ignore the next one, which will be right.
    Note ("no hub VNet given, and none is needed: this environment is EXTERNAL, so the Manager is " +
          "reachable without peering. Lock it down later with " +
          "'az containerapp ingress update --subscription $SubscriptionId -g $ResourceGroup -n ca-pim-manager --type internal'.")
}

if ($SkipPrivateDns) {
    Write-Warning "  -SkipPrivateDns: the ACA default domain '$envDomain' is NOT published, so the Manager FQDN will not resolve for peered clients."
} elseif ($Exposure -eq 'external') {
    # 🪤 A PRIVATE DNS ZONE IS FOR A PRIVATE ENDPOINT. On an EXTERNAL environment the default domain
    # already resolves publicly to a public static IP, so publishing a private zone for it only
    # SHADOWS the public name inside every linked VNet -- and the code already knew: it created the
    # zone and then warned "static IP ... is NOT in RFC1918 space -- this environment does not look
    # --internal-only. A private DNS zone ... would SHADOW the public name". Measured at a live
    # customer 2026-09-08: zone created, warning printed, both in the same breath.
    # Harmless while the addresses agree; stale and misleading the moment the environment's IP moves.
    Note ("private DNS skipped: '$envDomain' resolves publicly on an EXTERNAL environment, so a " +
          "private zone would only shadow it inside linked VNets.")
} elseif ("$envDomain".Trim() -and "$envStatic".Trim()) {
    $dnsRg = $(if ("$PrivateDnsResourceGroup".Trim()) { $PrivateDnsResourceGroup }
               elseif ("$HubVnetResourceGroup".Trim()) { $HubVnetResourceGroup }
               else { $ResourceGroup })
    # §95.2 (verified 2026-10-04): the zone lives in the SUBSCRIPTION THAT OWNS ITS RESOURCE GROUP. Defaulting to the hub's
    # resource group but creating the zone with the PIM subscription made a resource group named after the hub's inside the
    # PIM subscription whenever the hub sits in another one. A named -PrivateDnsResourceGroup stays in the PIM subscription.
    $dnsSub = $(if (-not "$PrivateDnsResourceGroup".Trim() -and "$HubVnetResourceGroup".Trim()) { $hubSubForPeering } else { $SubscriptionId })
    # Link BOTH sides: the hub so clients resolve it, and the spoke so anything running inside
    # the PIM VNet (the tick Job calling the Manager) resolves the same name to the same IP.
    $linkVnets = New-Object System.Collections.Generic.List[string]
    $linkVnets.Add((New-PimVnetResourceId -SubscriptionId $SubscriptionId -ResourceGroup $VnetResourceGroup -VnetName $VnetName)) | Out-Null
    if ("$HubVnetName".Trim() -and "$HubVnetResourceGroup".Trim() -and -not $SkipZoneLinkToHub) {
        $linkVnets.Add((New-PimVnetResourceId -SubscriptionId $hubSubForPeering -ResourceGroup $HubVnetResourceGroup -VnetName $HubVnetName)) | Out-Null
    } elseif ("$HubVnetName".Trim() -and $SkipZoneLinkToHub) {
        Note "private DNS: the zone '$envDomain' is linked to the spoke only (-SkipZoneLinkToHub) -- linking it to '$HubVnetName' is on the network hand-off"
    }
    Step "Private DNS: zone '$envDomain' -> $envStatic (in $dnsRg)"
    Set-PimPrivateDnsZone -EnvDomain $envDomain -StaticIp $envStatic -ResourceGroup $dnsRg `
        -SubscriptionId $dnsSub -LinkVnetIds @($linkVnets.ToArray())
} elseif (-not $WhatIfPreference) {
    Write-Warning "  could not read the environment's defaultDomain/staticIp -- skipping the private DNS zone. The Manager FQDN will not resolve."
}

# --- THE MANAGER COULD NOT REACH ITS OWN DATABASE ----------------------------
# 🔴 §52.1 / §52.10. The logic lives in Set-PimSqlNetworkAccess.ps1 and the DEPLOY runs it as its
# own always-run step, because putting it HERE alone is what made the first fix a no-op: this
# script is the INFRA step, and INFRA is skipped as "already current" the moment the ACA
# environment exists -- so on the very environment that needed the repair it never executed.
# 🪤 §45.1's rule, re-learned at a customer: a repair gated on a condition that cannot observe the
# thing being repaired is not a repair.
# It is still called here so a FIRST install gets the access in the same pass that creates the
# environment, rather than waiting for the step further down the plan.
if ($UseInCloudDbInit) {
    # 🔑 A PRIVATE SQL SERVER HAS NO FIREWALL TO CONFIGURE, AND TRYING READS AS A FAILURE.
    # -UseInCloudDbInit is set exactly when the server's public endpoint is disabled, and Azure
    # refuses every firewall / vnet-rule call against such a server:
    #     (FirewallChangesDeniedBecausePublicEndpointDisabled) Unable to create or modify firewall
    #     rules when public network access for the server is disabled.
    # That is the CORRECT state -- the route is the private endpoint, not a rule -- but the step
    # printed two red az failures and then "AllowAzureServices is MISSING -- creating it", in the
    # middle of a deploy that was working. An operator reading that log concludes the deploy is
    # broken and starts opening the server, which is the one thing this design exists to prevent.
    # 🪤 Do NOT reach for -SkipSqlNetworkAccess instead: its warning says the Manager will CRASH AT
    # BOOT, which is false for this topology and misleading in a different direction.
    Write-Host "==> SQL network access: NOT APPLICABLE -- $SqlServerFqdn has no public endpoint." -ForegroundColor DarkGray
    Write-Host "    The route is the private endpoint in this VNet; a firewall rule cannot exist on such a server." -ForegroundColor DarkGray
} elseif ($SkipSqlNetworkAccess) {
    Write-Warning ("  -SkipSqlNetworkAccess: nothing will grant this environment access to $SqlServerFqdn. " +
                   "Unless the store is reached over a private endpoint, the Manager will CRASH AT BOOT with " +
                   "'Client with IP address ... is not allowed to access the server'.")
} elseif ("$SqlServerFqdn".Trim()) {
    $sqlNetScript = Join-Path $PSScriptRoot 'Set-PimSqlNetworkAccess.ps1'
    if (-not (Test-Path -LiteralPath $sqlNetScript)) {
        Write-Warning "  Set-PimSqlNetworkAccess.ps1 not found next to this script -- SQL network access NOT configured."
    } else {
        [void](& $sqlNetScript -SubscriptionId $SubscriptionId -SqlServerFqdn $SqlServerFqdn `
                 -ResourceGroup $ResourceGroup -EnvName $EnvName -SubnetId $subnetId)
    }
}

$acrId = "$((Get-PimArmAcr -SubscriptionId $SubscriptionId -Name $AcrName -ErrorAsNull).id)"
# 🪤 A RESOURCE ID THAT ARRIVES LOOKING LIKE A LOCAL PATH WAS MANGLED BY THE CALLER'S SHELL.
# Measured rebuilding the internal environment 2026-09-10: the value reached here as
#     C:/Program Files/Git/subscriptions/<sub>/resourceGroups/.../id-pim-<env>
# because MSYS (Git Bash) rewrites any argument that looks like an absolute Unix path into a
# Windows one -- and an Azure resource id looks exactly like one. az then answered
#     --registry-identity must be an identity resource ID or 'system' or 'system-environment'
# which reads as "wrong kind of value" about a value the CALLER had typed correctly, and sent the
# diagnosis into az's validator (both casings are accepted there; that was a wrong turn) instead of
# at the shell. Same cause makes `--scope /subscriptions/...` fail as MissingSubscription.
# Say so here, where the evidence is, rather than let the next reader repeat the hunt.
if ("$RegistryIdentityResourceId".Trim() -and "$RegistryIdentityResourceId" -notmatch '^/subscriptions/') {
    throw ("Setup-PimContainers: -RegistryIdentityResourceId is not a resource id: " +
           "'$RegistryIdentityResourceId'. It must start with '/subscriptions/'. A value beginning " +
           "with a local path was mangled by the calling shell -- Git Bash/MSYS rewrites arguments " +
           "that look like absolute Unix paths. Re-run with MSYS_NO_PATHCONV=1, or call from PowerShell.")
}
$useRegistryIdentity = [bool]$RegistryIdentityResourceId
$acrU = $null; $acrP = $null
if ($useRegistryIdentity) {
    Step "Registry auth: USER-ASSIGNED IDENTITY (no admin credential)"
    Note $RegistryIdentityResourceId
} else {
    # Legacy path. `az acr credential show` returns EMPTY unless the registry was created with
    # --admin-enabled, and an empty username/password does not fail loudly -- it produces a
    # container app that cannot pull. Say so here rather than let it surface as a pull error.
    $acrCred = if ("$acrId".Trim()) { Get-PimArmAcrCredential -SubscriptionId $SubscriptionId -ResourceId $acrId } else { $null }
    $acrU = if ($acrCred) { "$($acrCred.username)".Trim() } else { $null }
    $acrP = if ($acrCred) { "$($acrCred.password)".Trim() } else { $null }
    if (-not $acrU -or -not $acrP) {
        throw ("Registry '$AcrName' has no admin credentials (admin account not enabled), and " +
               "-RegistryIdentityResourceId was not supplied. Pass the user-assigned identity that " +
               "holds AcrPull (New-PimHostingPrerequisites creates 'id-pim-<token>'), or enable the " +
               "registry admin account. Refusing to create container apps that cannot pull.")
    }
    Step 'Registry auth: admin credentials (legacy path)'
}

# SQL contained-DB-user + Graph app-role grants come from _PimSetupShared.ps1
# (Grant-PimMiSql / Grant-PimMiGraph). A thin local wrapper binds this script's
# SQL coordinates so the worker loop call stays a one-liner.
# 🔑 TWO WAYS TO CREATE A CONTAINED USER, AND THE NETWORK DECIDES WHICH.
#   * PUBLIC SQL  -- the deploy host can reach the server, so it grants directly. Unchanged.
#   * PRIVATE SQL -- the deploy host has NO ROUTE AT ALL (publicNetworkAccess=Disabled does not
#     create a private path, it removes the only one). Granting from here cannot work, so the
#     principals are COLLECTED and handed to a one-shot job that runs INSIDE the VNet as the
#     identity that is the server's Entra admin. See tools/pim-engine/dbinit-job-entry.ps1.
# Collecting rather than granting also fixes an ordering problem: the job creates every user in ONE
# connection, so it can refuse a partial set instead of leaving half of them made.
$script:PimDbInitPrincipals = @()
# PIM 100.156 B (framework 12.23 P2/P3/P8): every component user gets ONLY its pim_* role (Get-PimSetupSqlUserRoles -- the
# access catalog's answer); the updater pim_updater + db_ddladmin. No db_datareader / db_datawriter / db_ddladmin for the
# web app or the engine any more. The grants behind the roles come from the access model at the end of this step.
$script:PimSqlUsersGranted = @()
$script:PimSqlModelInstalled = $false
function Grant-PimMiSqlHere {
    param([string]$DbUserName,[string]$MiAppId,[string[]]$Roles)
    if (-not $PSBoundParameters.ContainsKey('Roles')) { $Roles = @(Get-PimSetupSqlUserRoles -DbUserName $DbUserName) }
    $script:PimSqlUsersGranted += [pscustomobject]@{ name = $DbUserName; appId = $MiAppId; roles = @($Roles) }
    if ($UseInCloudDbInit -or $DatabaseViaJob) {
        $script:PimDbInitPrincipals += @{ name = $DbUserName; appId = $MiAppId; roles = @($Roles) }
        Note "db user '$DbUserName' ($(@($Roles) -join ' + ')) queued for the in-cloud bootstrap ($(if ($UseInCloudDbInit) { 'SQL is private; this host has no route' } else { 'the database job administers the database' }))"
        return
    }
    # The model goes in BEFORE the first user (public SQL): the roles exist with their grants when a user joins one, and
    # Grant-PimMiSql's fallback for a database without the model (today's set) stays inert on a new install.
    if (-not $script:PimSqlModelInstalled) { Invoke-PimSqlAccessModelHere; $script:PimSqlModelInstalled = $true }
    if ($UseSignedInAccount) {
        Grant-PimMiSql -DbUserName $DbUserName -MiAppId $MiAppId -SqlServerFqdn $SqlServerFqdn -SqlDatabase $SqlDatabase -TenantId $TenantId -UseSignedInAccount -Roles $Roles
        return
    }
    if (-not "$SqlAdminClientId".Trim()) { throw "db user '$DbUserName': no -SqlAdminClientId (with -SqlAdminCertThumbprint) and no -UseSignedInAccount -- nothing can create the contained user." }
    $cred = if ($SqlAdminCertThumbprint) { @{ SqlAdminCertThumbprint = $SqlAdminCertThumbprint } }
            else                          { @{ SqlAdminClientSecret   = $SqlAdminClientSecret } }
    Grant-PimMiSql -DbUserName $DbUserName -MiAppId $MiAppId `
        -SqlServerFqdn $SqlServerFqdn -SqlDatabase $SqlDatabase -TenantId $TenantId `
        -SqlAdminClientId $SqlAdminClientId @cred -Roles $Roles
}

function Invoke-PimSqlAccessModelHere {
    <#
      PIM 100.156 B: the ADMIN run of the least-privilege model (framework 12.23 P4/P8/P9) at the end of the infra step,
      while this setup identity is still a SQL admin -- the same product code as the Support-app cut-over. Public SQL: from
      this host (Invoke-PimSetupSqlAccessModel). Private SQL: the in-network init job does it (PIM_DBINIT_SQL_ACCESS).
    #>
    param([string]$UpdaterUserName = '', [string]$UpdaterAppId = '')
    if ($UseInCloudDbInit -or $DatabaseViaJob -or $WhatIfPreference) { return }
    Step 'SQL least-privilege model: signed access procedure + component roles'
    $a = @{ SqlServerFqdn = $SqlServerFqdn; SqlDatabase = $SqlDatabase; TenantId = $TenantId; UpdaterUserName = $UpdaterUserName; UpdaterAppId = $UpdaterAppId }
    if ($UseSignedInAccount) { $a['UseSignedInAccount'] = $true }
    else {
        $a['SqlAdminClientId'] = $SqlAdminClientId
        if ($SqlAdminCertThumbprint) { $a['SqlAdminCertThumbprint'] = $SqlAdminCertThumbprint } else { $a['SqlAdminClientSecret'] = $SqlAdminClientSecret }
    }
    $r = Invoke-PimSetupSqlAccessModel @a
    if ($r.skipped) { Warn "access model: $($r.reason)"; return }
    Note ("access model installed: signer $($r.signer) (expires $($r.signerExpiry)); " +
          "$($r.converge.statements) statement(s) converged; users $(@($r.converge.users) -join ', ')")
}

function Invoke-PimDbInitJob {
    <#
      Create (or refresh) the one-shot bootstrap job and RUN it, then gate on its result.
      Manual trigger: this is not a schedule, it is a step of the deploy that happens to execute
      somewhere the deploy cannot reach.
    #>
    param([object[]]$Principals)
    if (-not @($Principals).Count) { Note 'in-cloud db bootstrap: no principals queued -- nothing to do.'; return }
    Step "DB bootstrap: create $DbInitJobName and run it INSIDE the environment"

    $payload = (@($Principals) | ConvertTo-Json -Compress -Depth 5)
    # 🪤 A JSON ARRAY OF ONE COLLAPSES TO AN OBJECT in ConvertTo-Json, and the job then reads a
    # single principal as a set of properties. Force an array shape.
    if ($payload -notmatch '^\s*\[') { $payload = "[$payload]" }

    # (The identities are attached in the ARM resource body below -- the whole job definition is ONE
    # write, for the reason explained there.)

    $envVars = @(
        "PIM_SqlServer=$SqlServerFqdn"
        "PIM_SqlDatabase=$SqlDatabase"
        "PIM_DBINIT_PRINCIPALS=$payload"
        # 🔑 THE SCHEMA COMES WITH THE USERS, BECAUSE NEITHER CAN BE APPLIED FROM OUTSIDE.
        # This job exists precisely because the deploy host has no route to a private SQL server --
        # and Invoke-PimUpdate's first-install schema apply runs over exactly that missing route.
        # Leaving it to the deploy host would stand up a healthy Manager against an EMPTY database:
        # the BUG-50 shape, green everywhere and functional nowhere. The job is already inside, is
        # already the Entra admin, and is already connected; applying the shipped (idempotent,
        # IF-NOT-EXISTS-guarded) schema here costs one more round trip on the same connection.
        'PIM_DBINIT_SCHEMA=1'
    )
    # PIM 100.156 B (framework 12.23 P8 "new installs get the model on day one"): the job's admin run of the least-privilege
    # model is ON for every install this script sets up -- the signed procedure, its 2099 certificate, the component roles,
    # the updater's DDL user (when the updater exists already). Same product code as the Support-app cut-over.
    $updP = @($script:PimSqlUsersGranted | Where-Object { @($_.roles) -contains 'pim_updater' }) | Select-Object -First 1
    $envVars += ('PIM_DBINIT_SQL_ACCESS=' + (ConvertTo-Json -Compress -InputObject ([ordered]@{
                    mode = 'setup'   # the job's setup gate: an existing install never cut over is left to the cut-over (P8)
                    ownerCheck = $true   # SCHEMA-OWNER-1: the job fails, and so does this setup, while a schema of PIM is not dbo's
                    updaterUserName = $(if ($updP) { "$($updP.name)" } else { '' }); updaterAppId = $(if ($updP) { "$($updP.appId)" } else { '' }) })))
    if ("$SqlAdminIdentityClientId".Trim()) { $envVars += "PIM_DBINIT_MI_CLIENT_ID=$("$SqlAdminIdentityClientId".Trim())" }
    if (@($FeatureGates).Count)        { $envVars += "PIM_DBINIT_FEATURE_GATES=$((@($FeatureGates)        | Where-Object { "$_".Trim() }) -join ',')" }
    if (@($FeatureGatesDisable).Count) { $envVars += "PIM_DBINIT_FEATURE_DISABLE=$((@($FeatureGatesDisable) | Where-Object { "$_".Trim() }) -join ',')" }
    # FIRST-SUPERADMIN-1 (Invardia 2026-11-20, framework SEC-08 point 8): NO SuperAdmin on this definition (the retired
    # PIM_DBINIT_MANAGER_ACCESS) and none on the start. The job is told only WHERE the install's own vault is; the first
    # SuperAdmin reaches it as ONE secret written below (Invoke-PimFirstAdminForJob), read + deleted by the job.
    $faVault = Get-PimFirstAdminSetupVault
    if ($faVault.ok) { $envVars += "$(Get-PimFirstAdminVaultEnvName)=$($faVault.id)" }

    $dbNow = Get-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $DbInitJobName -ErrorAsNull
    $exists = "$($dbNow.name)"

    # 🔴 THE COMMAND IS AN ARRAY IN THE RESOURCE BODY, NEVER A MULTI-TOKEN --command. THIRD SCRIPT, SAME DEFECT
    # (the history, from the az days, below): command = @('pwsh') and args = the token list, in the ARM body.
    #     az exit 2: ERROR: unrecognized arguments: -NoProfile,-File,/app/.../dbinit-job-entry.ps1
    # az takes only the FIRST token after --command and then tries to parse the rest as its own
    # arguments; --args does not rescue it. The worker containers learned this, Deploy-PimUpdateJob
    # learned it again on 2026-09-09 and wrote "a rule that lives in a test for one script does not
    # protect the next one" -- and then this job was written with --command anyway.
    # 🪤 AND Test-PimSetupHosting WAS ALREADY FAILING ON IT. Its standing assertion
    # ("container workers deploy via --yaml (NOT multi-token --command)") went red the moment this
    # was added, and was read as one of four "pre-existing, unrelated" failures because it was red
    # before the change too -- for a DIFFERENT script. A ratcheted gate that is already red cannot
    # report the next instance, which is the whole reason this defect reached a customer deploy.
    $entry    = '/app/PIM4EntraPS/tools/pim-engine/dbinit-job-entry.ps1'
    $dbEnv    = Get-PimArmAcaEnv -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $EnvName -ErrorAsNull
    $envId    = "$($dbEnv.id)".Trim()
    if (-not $envId) { throw "Container Apps environment '$EnvName' not found in '$ResourceGroup' -- the bootstrap job has nowhere to run." }
    $location = "$($dbEnv.location)".Trim()

    # The job carries the SQL admin identity (to authenticate to the database) and, when they
    # differ, the pull identity (to get the image). Two identities, two jobs, neither able to do
    # the other's -- the same split the prereq created them for.
    $uaIds = @()
    if ("$SqlAdminIdentityResourceId".Trim()) { $uaIds += "$SqlAdminIdentityResourceId".Trim() }
    if ($useRegistryIdentity -and "$RegistryIdentityResourceId".Trim() -and ("$RegistryIdentityResourceId".Trim() -ne "$SqlAdminIdentityResourceId".Trim())) {
        $uaIds += "$RegistryIdentityResourceId".Trim()
    }
    $regIdent = $(if ($useRegistryIdentity -and "$RegistryIdentityResourceId".Trim()) { "$RegistryIdentityResourceId".Trim() } else { 'system' })
    # Values travel as JSON strings in the ARM body -- PIM_DBINIT_PRINCIPALS is a JSON array, and it stays one string
    # value (the YAML era had to quote + escape it so the document did not parse it as flow syntax).
    $dbEnvMap = [ordered]@{}
    foreach ($ev in @($envVars)) { $kv = "$ev" -split '=', 2; $dbEnvMap[$kv[0]] = "$($kv[1])" }
    # OPEN-06: the ONE definition of the database job (engine/_shared/PIM-DbInitJob.ps1), shared with the in-cloud updater
    # that creates the job on installs that do not have it: command + args as ARM arrays, manual trigger, 7 days, the
    # identity as ONE 'SystemAssigned,UserAssigned' value on CREATE only (an update carrying an identity block failed as
    # "Request requires identities to be assigned"). FIRST-SUPERADMIN-1: no -SetupManagerAccess -- no SuperAdmin on it.
    $dbSpec = Get-PimDbInitJobSpec -JobName $DbInitJobName -Image $image -EnvironmentId $envId -Location $location -RegistryServer "$AcrName.azurecr.io" `
                  -RegistryIdentity $regIdent -Env $dbEnvMap -Exists:([bool]"$exists".Trim()) -IdentityResourceIds $uaIds -EntryPath $entry
    if (-not $dbSpec.ok) { throw "the bootstrap job '$DbInitJobName' definition was refused: $($dbSpec.reason)" }
    $dbResource = $dbSpec.resource
    # the tags invardia-image / invardia-code-version in the same write as the image; no version known = no tag
    $dbTags = Get-PimIuWriteTags -Existing $dbNow.tags -Extra $dbResource['tags'] -CodeVersion $imageCode
    if ($dbTags) { $dbResource['tags'] = $dbTags }
    # CUSTOMER-TRUST-LAYER-1 fix round 2 (review B): an existing database job's customer CA layer rides into this write
    # (Add-PimCtLayerToJobWrite); a carry that fails while the layer is set STOPS the run (REFUSED) -- never a write that drops it
    if ("$exists".Trim() -and $script:PimCtLoaded -and -not $WhatIfPreference) {
        $dbResource['properties'] = Add-PimCtLayerToJobWrite -Arm $script:PimCtArm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $DbInitJobName -Properties $dbResource['properties'] -VaultName "$KeyVaultName"
    }
    try {
        if ("$exists".Trim()) { [void](Set-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $DbInitJobName -Resource $dbResource) }
        else                  { [void](Set-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $DbInitJobName -Resource $dbResource -Create) }
    } catch { Write-Host "    $DbInitJobName create/update: $($_.Exception.Message)" -ForegroundColor DarkYellow }
    if (-not "$((Get-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $DbInitJobName -ErrorAsNull).name)".Trim()) {
        throw "the bootstrap job '$DbInitJobName' was NOT created -- see the failure above. Without it no database user can be created, because this host has no route to a private SQL server."
    }
    if ("$exists".Trim()) { Clear-PimCodeTagWhenUnknown -Kind job -Name $DbInitJobName }

    # DBINIT-MEMBERSHIP, SECURE-WEB-1 (Invardia / owner 2026-11-14, 3.1.26): SETUP makes the job's identity a PERMANENT DIRECT
    # member of the SQL admin group ONCE (engine/_shared/PIM-DbInitMembership.ps1 -DirectOnly: a direct add, never a PIM
    # assignment) and READS IT BACK before this first start. Not read back = NOT started (the reason names the refusal and
    # what the identity running setup is missing). The updater only reports the membership; it never writes it. The group
    # is only read, never changed (SEC-32).
    $dbmRg = "/subscriptions/$SubscriptionId/resourceGroups/$(if ($SqlResourceGroup) { $SqlResourceGroup } else { $ResourceGroup })"
    $dbmArm = { param($m, $p, $b) if ($null -ne $b) { Invoke-PimArm -Method $m -Path $p -Body $b } else { Invoke-PimArm -Method $m -Path $p } }
    $dbmGraph = { param($m, $p, $b) if ($null -ne $b) { Invoke-PimGraph -Method $m -Path $p -Body $b } else { Invoke-PimGraph -Method $m -Path $p } }
    $dbmPre = Invoke-PimDbInitMembershipBeforeStart -Arm $dbmArm -Graph $dbmGraph -ResourceGroupId $dbmRg -SqlServer $SqlServerFqdn -IdentityResourceId "$SqlAdminIdentityResourceId".Trim()
    foreach ($l in @(if ($dbmPre.membership) { @($dbmPre.membership.lines) })) { Note $l.text }
    if (-not $dbmPre.start) { throw "'$DbInitJobName' NOT started: $($dbmPre.reason)" }
    Note "database job identity: $($dbmPre.reason)"

    # SUPPORT-STEP-ONLY-1: a start for the support step alone may not stand on the job (the write above can have been refused)
    $dbFree = Assert-PimDbInitJobFree -Arm $dbmArm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -JobName $DbInitJobName
    if ($dbFree) { Note "database job: $dbFree" }

    # FIRST-SUPERADMIN-1: the installing person's ONE secret + the job identity's grant on it, BEFORE the (empty-body) start
    $faIssued = Invoke-PimFirstAdminForJob -Arm $dbmArm -Vault $faVault

    $exec = "$(Start-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $DbInitJobName)".Trim()
    if (-not $exec) { throw "could not start '$DbInitJobName'." }
    Note "execution $exec -- waiting"
    $status = ''
    for ($i = 0; $i -lt 60; $i++) {
        Start-Sleep -Seconds 10
        $status = "$((Get-PimArmAcaJobExecution -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $DbInitJobName -Execution $exec).properties.status)".Trim()
        if ($status -in @('Succeeded','Failed','Degraded')) { break }
    }
    if ($status -ne 'Succeeded') {
        $logTail = @(Get-PimArmAcaJobLogs -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $DbInitJobName -Execution $exec -Tail 100 -EnvironmentName $EnvName)
        # framework 4.5 G3a: the membership was added by THIS run -- the identity's token can keep the old group claims up to
        # 24 h, so a refused sign-in now is 'waiting for the token to refresh', not a failed install (a membership that
        # existed before is never 'waiting').
        $dbmTw = Get-PimDbInitTokenWait -AddedUtc $(if ($dbmPre.membership) { "$($dbmPre.membership.addedUtc)" } else { '' }) -Problems @($logTail + @("$status"))
        if ($dbmTw.wait) { throw "WAITING FOR THE TOKEN TO REFRESH -- '$exec' could not sign in yet: $($dbmTw.reason). Nothing failed; run setup again after $($dbmTw.untilUtc) (or earlier: the sign-in usually works within minutes)." }
        throw ("the database bootstrap '$exec' ended '$status'. " +
               $(if ($logTail.Count) { "Its log (from the environment's Log Analytics workspace):`n  " + ($logTail -join "`n  ") + "`n" }
                 else { "Its log is in the environment's Log Analytics workspace (ContainerAppConsoleLogs_CL, ContainerGroupName_s startswith '$exec'; it arrives a few minutes after the run).`n" }) +
               "Until it succeeds the apps have NO database users and will crash-loop on " +
               "'Login failed for user <token-identified principal>' -- so this deploy stops here rather than exposing that.")
    }
    Note "database bootstrap succeeded ($exec)"
    # FIRST-SUPERADMIN-1 (A): the job deleted the secret -> the job identity's grant on it goes now (this installer may remove
    # role assignments; the job's identity usually may not), read back. Still there = the job did not use it: said.
    if ($faVault.ok -and -not $WhatIfPreference) {
        $faTrim = Invoke-PimFirstAdminGrantTrim -Arm $dbmArm -VaultId $faVault.id
        foreach ($l in @($faTrim.lines)) { if ($faTrim.ok -and -not $faTrim.secretPresent) { Note $l } else { Warn $l } }
        if ($faIssued -and $faIssued.wrote -and $faTrim.secretPresent) {
            Warn 'first SuperAdmin: the database job did NOT use the secret -- nobody can administer this install yet. Its log names why; re-run setup as the same person for a fresh one.'
        }
    }
}

function Get-PimFirstAdminSetupVault {
    <#
      FIRST-SUPERADMIN-1: the install's OWN Key Vault for the first-SuperAdmin secret -- -KeyVaultName, else 'kv-pim-<token>'
      from the SQL server's 'sql-pim-<token>' name (the guided install's names). Made here when missing (private on this
      private install, rule 11 read back -- the same core the guided install's 'install-keyvault' step runs), so it exists
      before the job's first run. @{ ok; id; name; reason }. Never throws.
    #>
    $o = @{ ok = $false; id = ''; name = ''; reason = '' }
    if ($script:PimFirstAdminVault) { return $script:PimFirstAdminVault }
    try {
        $tok = ''
        if ("$SqlServerFqdn" -match '^(?i)sql-pim-([a-z0-9]+)\.') { $tok = $Matches[1] }
        $nm = Get-PimInstallKeyVaultName -Configured "$KeyVaultName" -Token $(if ($tok) { $tok } else { 'x' })
        if (-not $nm.ok -or (-not "$KeyVaultName".Trim() -and -not $tok)) {
            $o.reason = $(if (-not $nm.ok) { $nm.reason } else { 'no -KeyVaultName and the SQL server name carries no install token' })
        } else {
            $o.name = $nm.name
            $o.id = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.KeyVault/vaults/$($nm.name)"
            if ($WhatIfPreference) { $o.ok = $true; $o.reason = 'WhatIf' }
            else {
                $kvIo = @{ Arm = { param($M, $P, $B, $A) if ($M -eq 'GET') { Invoke-PimSetupArm -Path $P -ApiVersion $A -NotFoundOk } else { Invoke-PimSetupArm -Method $M -Path $P -Body $B -ApiVersion $A } }
                           Sleep = { param($s) Start-Sleep -Seconds $s } }
                $core = Invoke-PimInstallVaultCore -SubscriptionId $SubscriptionId -TenantId $TenantId -Location $Location -VaultPath $o.id -KeyVaultName $nm.name `
                            -SqlServer "$SqlServerFqdn" -SolutionRoot $solRoot -PrivateNetwork ([bool]$UseInCloudDbInit) -Io $kvIo -OnLine { param($st, $msg) Note "  key vault: $msg" }
                foreach ($t in @($core.customerTasks)) { Warn "  key vault: $t" }
                $o.ok = $true; $o.reason = "the install's own Key Vault $($nm.name)"
            }
        }
    } catch { $o.reason = "the install's Key Vault is not in place: $((("$($_.Exception.Message)") -split "`n")[0])" }
    if (-not $o.ok) { Warn "first SuperAdmin: $($o.reason) -- no first-SuperAdmin secret can be written; nobody can administer this install until a SuperAdmin is added" }
    $script:PimFirstAdminVault = $o
    return $o
}

function Invoke-PimFirstAdminForJob {
    <#
      FIRST-SUPERADMIN-1: who is installing (the oid of THIS setup's own ARM sign-in token -- never a parameter), whether a
      secret is written (Get-PimFirstAdminIssueDecision: a DIFFERENT person than the one recorded on the vault writes
      nothing), the secret + the job identity's Secrets Officer on that one secret, read back. The other -ManagerSuperAdmins
      are named as NOT seeded. Returns the issue result (or $null). Never throws: a refusal is a loud line, and the job
      still runs (users, schema, access model).
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][object]$Vault)
    if ($WhatIfPreference) { return $null }
    try {
        $tok = "$(if ($global:PIM_SetupRestStub) { $global:PIM_SetupTokenStub } else { Get-PimRestToken -Resource 'arm' })"
        # a person = that person; the Invardia Support app = ONLY the customer's named administrator (-FirstSuperAdminUpn),
        # looked up in this tenant (Member + enabled), else nobody (said)
        $faGraph = { param($m, $p, $b) if ($global:PIM_SetupGraphStub) { & $global:PIM_SetupGraphStub $m $p $b } elseif ($null -ne $b) { Invoke-PimGraph -Method $m -Path $p -Body $b } else { Invoke-PimGraph -Method $m -Path $p } }
        $who = Resolve-PimFirstAdminSubjectLive -Token $tok -TenantId $TenantId -NamedUpn $FirstSuperAdminUpn -Graph $faGraph -SupportState $global:InvardiaSupportState
        foreach ($n in @($who.notes)) { if ($n) { Warn "first SuperAdmin: $n" } }
        if ($who.ok -and $who.namedBy) { Note "first SuperAdmin: $($who.reason)" }
        $other = Get-PimFirstAdminOtherSuperAdminsNote -Named @($ManagerSuperAdmins) -InstallerUpn "$($who.userPrincipalName)"
        if ($other) { Warn "  $other" }
        if (-not $Vault.ok) { return $null }
        $rec = ''
        try { $vv = & $Arm 'GET' "$($Vault.id)?api-version=$(Get-PimFirstAdminKvArmApi)" $null; if ($vv -and $vv.tags) { $rec = "$($vv.tags.(Get-PimFirstAdminIssuerTag))" } } catch { $rec = '' }
        $dec = Get-PimFirstAdminIssueDecision -Installer $who -StoreReadable $false -RecordedIssuerOid $rec
        if (-not $dec.write) { Warn "first SuperAdmin: $($dec.reason)"; return $null }
        Note "first SuperAdmin: $($dec.reason)"
        $ident = $null
        if ("$SqlAdminIdentityResourceId".Trim()) { $ident = & $Arm 'GET' "$("$SqlAdminIdentityResourceId".Trim())?api-version=2023-01-31" $null }
        $r = Invoke-PimFirstAdminSecretIssue -Arm $Arm -VaultId $Vault.id -Installer $who -JobPrincipalId "$($ident.properties.principalId)"
        foreach ($l in @($r.lines)) { Note $l }
        if (-not $r.ok) { Warn "first SuperAdmin: $($r.reason) -- nobody can administer this install until it is fixed (re-run setup as the same person)" }
        return $r
    } catch { Warn "first SuperAdmin: not written ($((("$($_.Exception.Message)") -split "`n")[0]))"; return $null }
}

# BUG-40: read back what the platform says it is running and compare it to what we deployed.
# The decision is made by the pure Test-PimImageDeployed so it is provable offline; this only
# fetches the string. THROWS on mismatch -- an update that reported success while continuing to
# run the previous image is the exact failure being closed here, and it must not be survivable.
function Assert-PimDeployedImage {
    param(
        [Parameter(Mandatory)][ValidateSet('app','job')][string]$Kind,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Expected
    )
    # the image as the platform reports it now -- a job's one container, an app's Manager-side one (never [0] = the sign-in front)
    $obj = if ($Kind -eq 'job') {
        Get-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name -ErrorAsNull
    } else {
        Get-PimArmAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Name -ErrorAsNull
    }
    $running = if ($Kind -eq 'job') { "$(@($obj.properties.template.containers)[0].image)" } else { "$((Get-PimAcaManagerContainer -App $obj -ContainerName $Name).image)" }
    $v = Test-PimImageDeployed -Expected $Expected -Running "$running".Trim()
    if (-not $v.ok) { throw "$Kind '$Name': $($v.reason)" }
    Note "image verified: $($v.reason)"
}

$commonEnv = @(
    "PIM_HOSTED=1","PIM_StorageBackend=sql",
    "PIM_SqlServer=$SqlServerFqdn","PIM_SqlDatabase=$SqlDatabase","PIM_TenantId=$TenantId"
)
# CR5 step 2 (PIM 100.149): an install made with the NEW names carries them on the Manager and the tick job -- the readers'
# second source (Get-PimInstallName: record -> these -> today's name) -- so nothing reads today's name before the updater's
# first run stores the record. Not set without -NewInstallNames: an install with today's names is exactly as before.
if ($NewInstallNames) {
    $commonEnv += @("PIM_ManagerApp=$ManagerApp", "PIM_TickJobName=$TickJobName", "PIM_UpdateJobName=$UpdateJobName")
    Note "names: $ManagerApp / $TickJobName / $UpdateJobName (CR5 new-install names; recorded on the Manager and the tick job)"
}
# IMP-06a: carry the sender to BOTH the Manager and the tick Job -- $commonEnv feeds the job definition
# too, and the tick Job is the process that actually mints TAPs and mails them, so a sender that
# reached only the Manager would look configured in the GUI and still never send.
if ("$MailSender".Trim()) {
    $commonEnv += "PIM_MailSender=$("$MailSender".Trim())"
    Note "mail sender: $("$MailSender".Trim())"
} else {
    # Not fatal -- see the -MailSender parameter comment. But it must never be SILENT.
    Note "mail sender: NOT SET -- this environment will RENDER notification mail and not send it (TAP mails will not arrive). Run Initialize-PimMailSender.ps1, or set a 'MailSender' value in pim.Settings."
}

# --- ENGINE IDENTITY: MANAGED IDENTITY IS THE DESIGN. A credential is the exception. ----------
# 🔑 OPERATOR DECISION 2026-09-11: "we cannot use secrets. i prefer MI if possible."
# That is not aspirational -- it is what the internal production environment has been running all
# along: ca-pim-tick there carries NO secret and NO PIM_ClientId, and its system-assigned identity
# holds all nine Graph app-roles (RoleManagement.ReadWrite.Directory, Group.ReadWrite.All,
# User.ReadWrite.All, Directory.Read.All, AdministrativeUnit.ReadWrite.All,
# PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup, RoleManagementPolicy.ReadWrite.Directory,
# UserAuthenticationMethod.ReadWrite.All, Domain.Read.All). Verified against the live tenant.
#
# THIS SCRIPT IS WHAT MAKES THAT TRUE: it calls Grant-PimMiGraph for the Manager app AND for the
# jobs, and that helper THROWS when a role fails rather than warning (BUG-45) -- so a deploy that
# returns cannot have left the identity short. The old text here claimed the opposite ("managed
# identity ... holds no Graph app-roles. Every Graph call will return 403"), which was stale and
# steered every deployment toward a standing credential it did not need.
#
# 🪤 SETTING PIM_ClientId WITH AN UNUSABLE CREDENTIAL IS WORSE THAN SETTING NOTHING: Get-PimRestToken
# takes the MI branch only when IDENTITY_ENDPOINT is set AND there is NO client id. So a client id
# with no usable secret suppresses MI and authenticates as nothing at all -- green deploy, dead
# engine. That is why the branches below emit NO client id unless a secret accompanies it.
#
# The secret is NEVER a plain env var: it goes in as an ACA *secret*, referenced by name, so it is
# absent from the container spec and from `az containerapp show`.
# The secret is NEVER written as a plain env var. It goes in as an ACA *secret* and is referenced
# by name, so it does not sit in the container spec (or in `az containerapp show`) as clear text.
$engineSecretName = 'pim-engine-client-secret'
$useEngineSecret  = $false   # IDENTITY-TIERS-1 / SUPPORT-APP-1: never set any more -- no runtime secret is ever wired in
if ("$EngineClientId".Trim()) {
    # 🔴 BUG-74 -- THE CERTIFICATE BRANCH CANNOT WORK IN A CONTAINER, AND IT USED TO BE PREFERRED.
    # This block said "certificate preferred, client secret as fallback", and the comment three
    # lines above it said "a container has no cert store, so the estate uses the secret path in
    # practice". Both cannot be true, and the CODE won: given a thumbprint it took the cert branch
    # every time. Resolve-PimCertificate (PIM-Rest.ps1) searches only Cert:\CurrentUser\My and
    # Cert:\LocalMachine\My -- EMPTY in a Linux container -- so the SPN could never authenticate.
    # MEASURED on the greenfield slave 2026-08-26: ca-pim-tick reports Succeeded every 5 minutes
    # while logging ~15x "SPN token failed: could not acquire a token for database.windows.net".
    # 🪤 And setting PIM_ClientId with an unusable credential is WORSE than setting nothing:
    # Get-PimRestToken takes the Managed Identity branch only when IDENTITY_ENDPOINT is set AND
    # there is NO client id. So a cert-only container gets neither SPN auth (no cert store) nor MI
    # (suppressed by the client id) -- it authenticates as nothing at all, and still deploys green.
    # The cert stays correct for build-host/VM runs (Setup-PimVM).
    # 🔒 IDENTITY-TIERS-1 / SUPPORT-APP-1 (3.1.91): the client-secret branch that used to sit here (AZURE_CLIENT_SECRET =
    # secretref:pim-engine-client-secret on the Manager and the tick job) is GONE -- the runtime refuses a secret, and the
    # fleet sweep of 2026-12-05 found 0 of 140 apps / jobs carrying one. The container runs as its managed identity.
    if ("$EngineCertThumbprint".Trim()) {
        # A certificate thumbprint names a Windows cert store the Linux image does not have, so it
        # cannot work here (BUG-74). Emit NEITHER PIM_ClientId NOR PIM_CertThumbprint so the
        # container uses its MANAGED IDENTITY -- which this script grants the Graph app-roles to.
        Note "engine identity: MANAGED IDENTITY (-EngineCertThumbprint ignored -- a container has no certificate store)."
        Note "  The app-roles are granted to that identity by this deploy; nothing else is needed."
    } else {
        Note "engine identity: MANAGED IDENTITY (-EngineClientId is not emitted -- a client id with no usable credential would SUPPRESS the MI branch and authenticate as nothing; a client secret is never a runtime credential)."
    }
} else {
    # THE DEFAULT, AND THE RECOMMENDED SHAPE. No credential exists anywhere in the environment:
    # nothing to store, rotate, leak or expire. Graph, ARM and SQL all run on the identity below.
    Note "engine identity: MANAGED IDENTITY (no credential in this environment -- nothing to rotate or expire)."
    Note "  Graph app-roles are granted to it by this deploy, and a failed grant stops the deploy rather than warning."
}

function Get-PimContainerEnvList {
    # The container `env` array as ARM takes it. A secret is emitted as `secretRef`, never `value`.
    param([string[]]$Pairs, [bool]$WithEngineSecret, [string]$SecretName)
    $list = @(@($Pairs) | Where-Object { "$_".Trim() } | ForEach-Object {
        $kv = "$_" -split '=', 2
        if ("$($kv[1])" -match '^secretref:(.+)$') { @{ name = $kv[0]; secretRef = $Matches[1] } } else { @{ name = $kv[0]; value = "$($kv[1])" } } })
    if ($WithEngineSecret) { $list += @{ name = 'AZURE_CLIENT_SECRET'; secretRef = $SecretName } }
    return ,@($list)
}
function Get-PimContainerSecretList {
    # Merges the engine secret into whatever secrets the registry mode already needs, so the two
    # cannot overwrite each other (configuration carries ONE `secrets` array).
    param([bool]$WithAcrPwd, [string]$AcrPwd, [bool]$WithEngineSecret, [string]$SecretName, [string]$SecretValue)
    $items = @()
    if ($WithAcrPwd)       { $items += @{ name = 'acr-pwd'; value = "$AcrPwd" } }
    if ($WithEngineSecret) { $items += @{ name = $SecretName; value = "$SecretValue" } }
    return ,@($items)
}
function Get-PimContainerIdentityAndRegistry {
    # The identity block + the registries array for one workload, by registry auth mode.
    # 🪤 'SystemAssigned,UserAssigned' is ONE value: the YAML era wrote it unquoted once, flow-mapping syntax split it,
    # and ARM refused the identity ids with "(InvalidResourceIdentityType) The identity ids are only supported for
    # 'UserAssigned' identity type." As a hashtable value it cannot split.
    if ($useRegistryIdentity) {
        $ua = [ordered]@{}; $ua["$RegistryIdentityResourceId"] = @{}
        return @{ identity = @{ type = 'SystemAssigned,UserAssigned'; userAssignedIdentities = $ua }
                  registries = @(@{ server = "$AcrName.azurecr.io"; identity = "$RegistryIdentityResourceId" }) }
    }
    # Legacy admin path: the password travels as the `acr-pwd` secret, referenced by name.
    return @{ identity = @{ type = 'SystemAssigned' }
              registries = @(@{ server = "$AcrName.azurecr.io"; username = "$acrU"; passwordSecretRef = 'acr-pwd' }) }
}
function Clear-PimCodeTagWhenUnknown {
    # an EXISTING app / job that got an image whose code version is not known: its old code version tag names other code -- taken off
    param([Parameter(Mandatory)][ValidateSet('app', 'job')][string]$Kind, [Parameter(Mandatory)][string]$Name)
    if ($imageCode -or $WhatIfPreference) { return }
    $ct = Remove-PimIuResourceTag -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Kind $Kind -Name $Name -Tag (Get-PimIuTagNames).code
    if (-not $ct.ok) { Warn $ct.detail } elseif ($ct.changed) { Note $ct.detail }
}
function Set-PimContainerAppImageHere {
    # `az containerapp update --image` (+ --set-env-vars): read-modify-write of the app's container -- the one named
    # like the app, or the only one -- then one PATCH of the whole template (PIM-ArmSetup: Set-PimArmAcaAppEnvVars).
    # -Resize (PIM 100.114): the size the SAME write carries (the Manager: Get-PimManagerAppResize); none = the size stays.
    param([Parameter(Mandatory)][string]$App, [string]$Image, [hashtable]$Env = @{}, [scriptblock]$Resize)
    $cur = Get-PimArmAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $App
    if (-not $cur) { throw "container app '$App' not found in $ResourceGroup." }
    $cs = @($cur.properties.template.containers)
    $cn = if ($cs.Count -gt 1) { $App } else { '' }
    [void](Set-PimArmAcaAppEnvVars -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $App -Env $Env -ContainerName $cn -Image $Image -Resize $Resize -CodeVersion $(if ("$Image".Trim()) { $imageCode } else { '' }))
}
# PIM 100.114 (owner 2026-10-12: "4 CPU / 8 GB at all ring 1+2 installs") -- the Manager web app's size. The value and the
# decision live in engine/_shared/PIM-TenantSizing.ps1 (Get-PimManagerAppResources: the product size, raise only, the
# customer's PIM_Bootstrap_Cpu_Manager / PIM_Bootstrap_Memory_Manager in this process's environment wins); this script
# only asks. $script:PimManagerSizeEnv is this process's environment, read once.
$script:PimManagerSizeEnv = @{}; foreach ($ev in [Environment]::GetEnvironmentVariables().GetEnumerator()) { $script:PimManagerSizeEnv["$($ev.Key)"] = "$($ev.Value)" }

$script:PimManagerCreatedClosed = $false
function Close-PimNewManagerUntilEasyAuth {
    <#
      SEC-31, the create half. The app was just created on INTERNAL ingress. Put the closing access
      restriction on it (Set-PimManagerEasyAuth -CloseIngressOnly: one rule definition, applied and
      read back), then switch the ingress to external, then READ BOTH BACK. Any failure throws with the
      app still internal or still restricted -- closed either way, never open without Easy Auth.
    #>
    param([Parameter(Mandatory)][string]$App)
    $ea = Join-Path $here 'Set-PimManagerEasyAuth.ps1'
    if (-not (Test-Path -LiteralPath $ea)) { throw "Set-PimManagerEasyAuth.ps1 not found beside this script -- refusing to expose '$App' without the closing restriction (it stays on internal ingress)." }
    $eaClose = @{ App = $App; ResourceGroup = $ResourceGroup; SubscriptionId = $SubscriptionId; TenantId = $TenantId; CloseIngressOnly = $true }
    Step "SECURE BY DEFAULT: '$App' is created CLOSED and stays closed until Easy Auth is configured and verified"
    & $ea @eaClose | Out-Host
    # `az containerapp ingress update --type external`: read-modify-write of the configuration (the closing access
    # restriction, the secrets and the registries stay), one PATCH.
    try {
        [void](Set-PimArmAcaAppConfiguration -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $App -Mutate {
            param($cfg)
            if (-not $cfg.ingress) { throw "'$App' has no ingress block to switch" }
            $cfg.ingress.external = $true
        }.GetNewClosure())
    } catch { throw "could not switch '$App' to external ingress ($($_.Exception.Message)) -- it stays on INTERNAL ingress (closed)." }
    $ext = "$((Get-PimArmAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $App -ErrorAsNull).properties.configuration.ingress.external)".Trim()
    if ($ext -notmatch '(?i)^true$') { throw "read-back: '$App' ingress.external reads '$ext' after the switch -- refusing to continue." }
    # The ingress switch rewrites the ingress block: prove the closing rule survived it (re-applied if not).
    & $ea @eaClose | Out-Host
    $script:PimManagerCreatedClosed = $true
    Note "'$App' is on external ingress and CLOSED (access restriction 'pim-closed-until-easyauth'). Set-PimManagerEasyAuth.ps1 opens it once sign-in is in place."
}

foreach ($w in $Workers) {
    Step "Worker '$($w.name)'  entry=$($w.entry)  ingress=$($w.ingress)  jobs='$($w.jobs)'"
    if (-not $PSCmdlet.ShouldProcess($w.name,'deploy')) { continue }

    $envVars = @($commonEnv)
    if ($w.entry -eq 'scheduler' -and "$($w.jobs)".Trim()) { $envVars += "PIM_SCHED_JOBS=$($w.jobs)" }
    # 71.40: the Manager alone gets the baseline pin + URL (validated above; empty when not asked for).
    if ($w.entry -eq 'manager' -and $managerBaselineEnv.Count) { $envVars += $managerBaselineEnv }

    # create or update
    $exists = "$((Get-PimArmAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $w.name -ErrorAsNull).name)"
    if (-not $exists) {
        # The app as ARM takes it -- one PUT of the whole resource (what `az containerapp create` sent).
        $wEnvId = "$((Get-PimArmAcaEnv -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $EnvName -ErrorAsNull).id)".Trim()
        if (-not $wEnvId) { throw "Container Apps environment '$EnvName' not found in '$ResourceGroup' -- '$($w.name)' has nowhere to run." }
        $ir = Get-PimContainerIdentityAndRegistry
        # Identity + registry differ by auth mode. With a user-assigned identity there is no REGISTRY secret -- but the
        # engine client secret (when that is the credential in use) still has to be declared, so the secrets array is built
        # centrally rather than per-branch: `configuration` carries ONE `secrets` array, and each branch writing its own is
        # how one silently overwrites the other.
        $wSecrets = Get-PimContainerSecretList -WithAcrPwd (-not $useRegistryIdentity) -AcrPwd $acrP `
                        -WithEngineSecret $useEngineSecret -SecretName $engineSecretName -SecretValue ''
        $wEnv = Get-PimContainerEnvList -Pairs $envVars -WithEngineSecret $useEngineSecret -SecretName $engineSecretName
        $wConfig = @{ activeRevisionsMode = 'Single'; registries = $ir.registries }
        if (@($wSecrets).Count) { $wConfig.secrets = @($wSecrets) }
        $wContainer = @{ name = $w.name; image = $image; env = @($wEnv); resources = @{ cpu = 0.5; memory = '1Gi' } }
        $wTags = $null
        if ($w.entry -eq 'manager') {
            # PIM 100.114: the Manager web app is CREATED at the product size (4.0 CPU / 8.0Gi, Consumption) -- or at the
            # size the customer set (PIM_Bootstrap_Cpu_Manager / PIM_Bootstrap_Memory_Manager), which is recorded on the
            # app (pim-sizing-* tags) so an update keeps it. Min / max replicas and everything else are as before.
            $mgrSize = Get-PimManagerAppResources -Current $null -Settings (Get-PimJobSizingSettings -Environment $script:PimManagerSizeEnv)
            $wContainer.resources = @{ cpu = [double]::Parse("$($mgrSize.Cpu)", [Globalization.CultureInfo]::InvariantCulture); memory = "$($mgrSize.Memory)" }
            $mgrSizeTags = Get-PimManagerSizingTags -Size $mgrSize
            $wTags = @{}; foreach ($tk in @($mgrSizeTags.Keys)) { if ("$($mgrSizeTags[$tk])".Trim()) { $wTags["$tk"] = "$($mgrSizeTags[$tk])" } }
            # WEBAPP-ONDEMAND-1 point 2: the choice made at install is recorded on the app (the updater applies setting -> tag -> default)
            if ($WebAppAlwaysOn) { $wTags['invardia-webapp-alwayson'] = 'true' }
            Note ("Manager web app size: {0} CPU / {1} ({2})" -f $mgrSize.Cpu, $mgrSize.Memory, $mgrSize.Source)
            foreach ($mn in @($mgrSize.Notes)) { Note "  $mn" }
            # The system-assigned identity is kept in BOTH paths: the app still needs its own identity for
            # SQL + Graph. The user-assigned one is attached purely so the registry pull has a
            # principal that already holds AcrPull at create time.
            # 🔴 SEC-31 -- CREATED CLOSED. The Manager used to be created with external ingress and
            # nothing in front of it until the Easy Auth step ran later -- and in hosted mode a caller
            # with no principal is a READER, so every assignment and admin row was readable by anyone
            # who found the URL, for as long as that took (or for good, if the Easy Auth step failed:
            # the deploy rolled back CODE only). Now: create it on INTERNAL ingress (external = $false:
            # reachable only from inside the environment), put the closing access restriction on it, and
            # only then switch it to the intended external ingress. Set-PimManagerEasyAuth.ps1 removes the
            # restriction once Easy Auth is configured AND verified -- nothing else does.
            # An EXISTING Manager is never touched by this (the update path below), so a re-deploy of
            # an environment that already has Easy Auth keeps serving exactly as before.
            $wConfig.ingress = @{ external = $false; targetPort = 8080; transport = 'http'; allowInsecure = $false }
            # min-replicas 0 = scale to zero: ACA keeps the HTTP scale rule and cold-starts
            # the Manager on the first request. Safe here because the Manager holds NO state
            # of its own -- it is a front end over the SQL store.
            $wScale = @{ minReplicas = $(if ($WebAppAlwaysOn) { 1 } else { [int]$ManagerMinReplicas }); maxReplicas = 1 }
            if ($useEngineSecret) { Note "  engine secret: an ACA secret ($engineSecretName) + a secretRef env var -- never clear text in the container spec" }
        } else {
            # worker: same image, scheduler entrypoint. The command is a real ARRAY in the body (the reason the YAML era
            # existed: a multi-token --command was split by the CLI's own parser).
            $wContainer.command = @('pwsh')
            $wContainer.args    = @('-NoProfile', '-File', '/app/PIM4EntraPS/tools/pim-scheduler/Start-PimScheduler.ps1')
            $wScale = @{ minReplicas = 1; maxReplicas = 1 }
        }
        $wResource = @{
            location = $Location
            identity = $ir.identity
            properties = @{
                managedEnvironmentId = $wEnvId
                workloadProfileName  = 'Consumption'
                configuration        = $wConfig
                template             = @{ containers = @($wContainer); scale = $wScale }
            }
        }
        $wCodeTags = Get-PimIuWriteTags -Existing $null -Extra $wTags -CodeVersion $imageCode   # $null = the version is not known: no code tag
        if ($wCodeTags) { $wTags = $wCodeTags }
        if ($wTags -and $wTags.Count) { $wResource.tags = $wTags }
        try { [void](Set-PimArmAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $w.name -Resource $wResource -Create) }
        catch { throw "container app create failed for '$($w.name)': $($_.Exception.Message)" }
        if ($w.entry -eq 'manager') { Close-PimNewManagerUntilEasyAuth -App $w.name }
    } else {
        # 71.40: an EXISTING Manager gets the baseline pin + URL too -- the create path above is not the only way in.
        # The env vars MERGE (read-modify-write; never a replace of the list), in the same write as the image.
        $mbeEnv = @{}
        if ($w.entry -eq 'manager' -and $managerBaselineEnv.Count) { foreach ($pair in $managerBaselineEnv) { $kv = "$pair" -split '=', 2; $mbeEnv[$kv[0]] = "$($kv[1])" } }
        # PIM 100.114: an EXISTING Manager below the product size is raised in the SAME write as the image (raise only; a
        # bigger app and a customer-set size are kept) -- never a second write. The other apps keep the size they have.
        $mgrResize = $null
        if ($w.entry -eq 'manager') { $mgrResize = { param($rzContainer, $rzApp) $rzAns = Get-PimManagerAppResize -Container $rzContainer -App $rzApp -Environment $script:PimManagerSizeEnv; $script:PimManagerResizeSaid = "$($rzAns.detail)"; $rzAns } }
        $script:PimManagerResizeSaid = ''
        try { Set-PimContainerAppImageHere -App $w.name -Image $image -Env $mbeEnv -Resize $mgrResize }
        catch {
            if ($mbeEnv.Count) { throw "could not set the baseline pin/URL on $($w.name) ($(@($mbeEnv.Keys) -join ', ')): $($_.Exception.Message)" }
            throw "container app update failed for '$($w.name)': $($_.Exception.Message)"
        }
        Note 'updated existing'
        Clear-PimCodeTagWhenUnknown -Kind app -Name $w.name
        if ($w.entry -eq 'manager' -and $WebAppAlwaysOn) {
            # WEBAPP-ONDEMAND-1 point 2 on an EXISTING Manager: the choice is recorded as the tag (merged, every other tag kept) and
            # read back; the UPDATER applies the min replicas on its next run (WEBAPP-ALWAYSON-APPLY-1) -- never this script.
            try {
                $aoTagPath = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/containerApps/$($w.name)/providers/Microsoft.Resources/tags/default"
                [void](Invoke-PimArm -Method PATCH -Path $aoTagPath -ApiVersion '2021-04-01' -Body @{ operation = 'Merge'; properties = @{ tags = @{ 'invardia-webapp-alwayson' = 'true' } } })
                $aoBack = Invoke-PimArm -Method GET -Path $aoTagPath -ApiVersion '2021-04-01'
                if ("$($aoBack.properties.tags.'invardia-webapp-alwayson')" -eq 'true') { Note 'web app 24x7: recorded (tag invardia-webapp-alwayson = true, read back) -- the updater sets one replica always on its next run' }
                else { Warn 'web app 24x7: the tag invardia-webapp-alwayson did not read back -- choose 24x7 in PIM Manager > Settings > Features & edition' }
            } catch { Warn "web app 24x7: not recorded ($($_.Exception.Message)) -- choose 24x7 in PIM Manager > Settings > Features & edition" }
        }
        if ($w.entry -eq 'manager') {
            # read back: the size the Manager declares now, against the decision
            $mgrApp = Get-PimArmAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $w.name -ErrorAsNull
            $mgrNow = (Get-PimAcaManagerContainer -App $mgrApp -ContainerName $w.name).resources   # never [0] = the sign-in front
            $mgrChk = Test-PimManagerAppUndersized -Cpu "$($mgrNow.cpu)" -Memory "$($mgrNow.memory)" -Tags $mgrApp.tags -AppName $w.name -App $mgrApp
            if ($script:PimManagerResizeSaid) { Note "Manager web app size: $($script:PimManagerResizeSaid)" }
            if ($mgrChk.undersized) { Warn "Manager web app size (read back): $($mgrChk.reason) -- the next update raises it" } else { Note "Manager web app size (read back): $($mgrChk.reason)" }
        }
        if ($mbeEnv.Count) {
            $mbeNames = @($mbeEnv.Keys)
            $got = @(@((Get-PimAcaManagerContainer -App (Get-PimArmAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $w.name -ErrorAsNull) -ContainerName $w.name).env) | ForEach-Object { "$($_.name)" })
            $miss = @($mbeNames | Where-Object { $got -notcontains $_ })
            if ($miss.Count) { throw "read-back: $($w.name) does not carry $($miss -join ', ') after the update" }
            Note "baseline trust on $($w.name): $($mbeNames -join ', ') set and read back"
        }
    }
    Assert-PimDeployedImage -Kind app -Name $w.name -Expected $image

    # MI -> SQL (SID from appId) + AcrPull + switch registry to MI
    # identity.principalId is the SYSTEM-assigned principal even when a user-assigned identity
    # is also attached (those live under identity.userAssignedIdentities), so SQL + Graph keep
    # targeting the app's own identity in both auth modes.
    # IDENTITY-MOVE-1 (2026-11-09): the identity the app SIGNS IN AS. A moved app (id-pim-web, user-assigned) got its SQL user,
    # Graph roles and Azure rights from the identity move -- nothing below is re-granted to it under the app's old database
    # user name, and nothing goes to its retired system identity.
    $wSi = Get-PimSignInIdentity -Resource (Get-PimArmAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $w.name -ErrorAsNull)
    if ("$($wSi.kind)" -eq 'user') {
        Note "$($w.name) signs in as $($wSi.name) ($($wSi.principalId)): its SQL user, Graph roles and Azure rights are the identity move's -- not re-granted here"
        if ($w.name -eq $ManagerApp) { try { $global:PIM_ManagerMiAppId = Resolve-PimMiAppId -ObjectId "$($wSi.principalId)" -What $w.name } catch { } }
        continue
    }
    $oid = "$($wSi.principalId)".Trim()
    if (-not $oid) {
        # A failed create shows up HERE as an empty identity. Left unchecked it flowed into
        # Grant-PimMiSql and surfaced as "Cannot bind argument to parameter 'MiAppId' because it
        # is an empty string" -- an error that blames the grant for the create's failure. Name
        # the real problem at the point it is detectable.
        throw ("Container app '$($w.name)' has no identity -- it was not created successfully. " +
               "Check the error above (the container app create step), not this grant.")
    }
    # BUG-44: retry -- the SP behind a just-created identity is eventually consistent. This call
    # site happened to survive because `containerapp create` blocks on provisioning; the tick Job
    # below does not, and that is where the race actually bit.
    $appId = Resolve-PimMiAppId -ObjectId $oid -What $w.name
    # 🔑 PUBLISH THE MANAGER'S MI APP ID. In an MI-only environment there is no engine app
    # REGISTRATION, so -EngineClientId is legitimately empty -- and the mail-sender step, which
    # needs an identity to receive the scoped Mail.Send, concluded there was none:
    #     RESULT: FAILED -- no -EngineAppId ...
    # leaving the environment MAIL-MUTE: TAPs minted and delivered nowhere, which looks like a
    # working "create admin" right up until the person never receives their credential. The engine
    # identity here IS this managed identity, and this line has just resolved it. Published rather
    # than re-derived, for the same reason as the SQL admin identity.
    if ($w.name -eq $ManagerApp) { $global:PIM_ManagerMiAppId = $appId }
    # 🔴 CR5 step 2: the ROLE comes from the workload ENTRY, never from the name. Every grant below used to ask
    # "$($w.name) -match 'manager'" -- true for ca-pim-manager, FALSE for the new-install name ca-pim-web, which would have
    # handed the web app the ENGINE's Graph write set and the engine's Azure roles. The entry is 'manager' whatever the name.
    $isMgr = ("$($w.entry)" -eq 'manager')
    if ($isMgr) { Grant-PimMiSqlHere -DbUserName $w.name -MiAppId $appId -Roles @(Get-PimSetupSqlUserRoles -DbUserName $w.name -Component 'web') }
    else        { Grant-PimMiSqlHere -DbUserName $w.name -MiAppId $appId }
    if (-not $useRegistryIdentity) {
        # Legacy path only: move the registry off the admin credential and onto the app's own
        # identity now that it exists and can be granted AcrPull.
        # (Both best-effort, as they always were: a failure is visible at the next pull, never fatal here.)
        try { [void](New-PimArmRoleAssignment -Scope $acrId -PrincipalId $oid -Role 'AcrPull' -PrincipalType ServicePrincipal -SubscriptionId $SubscriptionId) }
        catch { Write-Verbose "AcrPull for $($w.name): $($_.Exception.Message)" }
        # `az containerapp registry set --server <acr> --identity system`: that registry entry, now on the system identity.
        try {
            [void](Set-PimArmAcaAppConfiguration -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $w.name -Mutate {
                param($cfg)
                $srv = "$AcrName.azurecr.io"
                $others = @(@($cfg.registries) | Where-Object { $_ -and "$($_.server)" -ine $srv })
                $cfg | Add-Member -NotePropertyName registries -NotePropertyValue (@($others) + @([pscustomobject]@{ server = $srv; identity = 'system' })) -Force
            }.GetNewClosure())
        } catch { Write-Verbose "registry identity for $($w.name): $($_.Exception.Message)" }
    }
    # In identity mode the registry is ALREADY on the user-assigned identity, which already
    # holds AcrPull. Re-pointing it at the system identity here would undo that and force an
    # extra revision for no gain.
    # Directory app-roles for workers that touch Entra/PIM (everything except a pure
    # read-only manager). Without these the engine 403s on directory reads/writes.
    # §65.4 -- the Manager gets the READ-ONLY Graph set; everything else gets the engine set.
    # Keyed off the workload ENTRY (CR5 step 2 -- it used to be the app name, which a new install no longer carries).
    Grant-PimMiGraph -MiObjectId $oid -SubscriptionId $SubscriptionId -ExpectedTenantId $TenantId -RoleSet $(if ($isMgr) { 'Manager' } else { 'Engine' }) -EnabledFeatures $EnabledFeatures
    # BUG-51: the Graph grant above covers the DIRECTORY half only. Without an ARM role this
    # identity sees an empty Azure -- azure-scopes=0, and managementGroups list 403s -- while
    # every directory read works perfectly. Same lesson as framework §10.0b, read backwards.
    if ($SkipAzureRbac) { Write-Warning "  -SkipAzureRbac: $($w.name) gets NO ARM rights, so PIM's Azure half will be blind." }
    else {
        # 🔴 BUG-153 / §65.4 -- THE MANAGER GETS READ-ONLY AZURE RIGHTS, NEVER THE ENGINE'S.
        # The GUI reads ARM directly (Open-PimManager.ps1 ~5242/5254: /subscriptions and
        # roleAssignmentSchedules), so it DOES need Azure rights -- but only to read. Its revokes
        # are queued and performed by the engine (§65.1), which is the identity that holds User
        # Access Administrator.
        # 🪤 MEASURED ON INTERNAL 2026-09-12: ca-pim-manager held **User Access Administrator at the
        # TENANT ROOT MANAGEMENT GROUP** -- the right to grant or remove ANY Azure role assignment,
        # tenant-wide, for a GUI that only reads. `$AzureRbacRoles` defaults to Reader, but the
        # deploy is invoked with the ENGINE's role set to satisfy the tick job, and this call site
        # passed that same set to every workload. Reader covers every ARM call the Manager makes
        # (`*/read` includes roleAssignments and the PIM schedules).
        $wRoles = if ($isMgr) { @('Reader') } else { $AzureRbacRoles }
        if ($isMgr -and @($AzureRbacRoles) -join ',' -ne 'Reader') {
            Note "  $($w.name): Azure RBAC narrowed to Reader -- the GUI only reads Azure; revokes are queued and applied by the engine"
        }
        # RIGHTS-1 B (owner 2026-11-09): the web app is Reader on its OWN resource group only -- every subscription /
        # tenant-root Azure read comes from what the engine recorded (3.0.69), so no subscription or management-group grant
        if ($isMgr) { Note "  $($w.name): no subscription / management-group Azure role (Reader on its resource group only)" }
        else {
            Grant-PimMiAzureRbac -MiObjectId $oid -Name $w.name -SubscriptionId $SubscriptionId `
                -Roles $wRoles -ManagementGroupId $AzureRbacManagementGroupId -Required:$RequireAzureRbac
        }
        # PIM 100.22 (b) (owner 2026-10-09): the Manager ALSO gets Reader on the PIM resource group ONLY, so the Environment
        # report reads the installation's own architecture. Idempotent + read back; Confirm-PimInstall verifies / repairs it.
        if ($isMgr) {
            [void](Grant-PimManagerRgReader -MiObjectId $oid -Name $w.name -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Required:$RequireAzureRbac)
        }
    }
    Note "MI $appId granted SQL (db user [$($w.name)]) + AcrPull + Graph app-roles + Azure RBAC"
}

# --- ESTATE-06: the scheduled tick Job (replaces the always-on worker matrix) ---
# ONE Job runs `Start-PimScheduler -Once` on the cron. The tick itself decides what is due, so
# the SAME job schedule that drove the always-on workers drives this -- and BUG-36's lease makes
# an overrun tick skip rather than double-apply, which is what makes cron safe here at all.
if ($WorkerMode -eq 'cron') {
    Step "Scheduled tick Job '$TickJobName' (cron '$TickCron' UTC)"
    $jobExists = $false
    if (-not $WhatIfPreference) {
        # SIZE-READ-FAILS-1 (3.1.102): only "not found" means there is no job. Any other answer stops here: taken for "no job" or "no size", it
        # made an existing engine the default size again
        try { $jn = "$((Get-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $TickJobName).name)" }
        catch { throw "the job $TickJobName could not be read, so nothing was changed on it ($((("$($_.Exception.Message)") -split "`n")[0])) -- run the same command again" }
        if ("$jn".Trim()) { $jobExists = $true }
    }
    # 🪤 THE COMMAND IS A REAL ARRAY IN THE RESOURCE BODY, never a `--command`. `az ... --command pwsh -NoProfile -File <x>
    # -Once` FAILED with "unrecognized arguments: -NoProfile -File ... -Once": the CLI's parser treated any token starting
    # with '-' as a new OPTION rather than a value, so a command whose arguments carry leading dashes could not be
    # expressed that way AT ALL. The worker apps above learned this first; the shared Build-PimDownlinkJobArgs carried the
    # same latent break (BUG-38). Here the body carries command = @('pwsh') and args = the token list -- no CLI parser.
    # Same shape as the workers, plus the Job's schedule trigger.
    # THIS is the process that runs the engine, so the engine SPN identity matters most here.
    $jobEnvList = Get-PimContainerEnvList -Pairs $commonEnv -WithEngineSecret $useEngineSecret -SecretName $engineSecretName
    $jobSecrets = Get-PimContainerSecretList -WithAcrPwd (-not $useRegistryIdentity) -AcrPwd $acrP `
                    -WithEngineSecret $useEngineSecret -SecretName $engineSecretName -SecretValue ''
    $jobIr = Get-PimContainerIdentityAndRegistry
    $envIdForJob = "$((Get-PimArmAcaEnv -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $EnvName -ErrorAsNull).id)".Trim()

    # 🔴 100.31 / framework 12.15 -- THE TICK'S SIZE FOR THIS TENANT (Get-PimContainerJobResources decides; this only reads).
    # What the job runs now and what was recorded on it are read first: an existing job is never made smaller, and a failed
    # count falls back to the counts recorded at its last sizing rather than to "small".
    $tickCur = $null; $tickRec = $null
    if ($jobExists) {
        try {
            $jo = Get-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $TickJobName
            $jr = @($jo.properties.template.containers)[0].resources
            if ($null -eq (ConvertTo-PimJobCpu $jr.cpu) -or $null -eq (ConvertTo-PimJobMemoryGi $jr.memory)) { throw 'its answer names no size' }
            $tickCur = @{ Cpu = "$($jr.cpu)"; Memory = "$($jr.memory)"; ReplicaTimeout = "$($jo.properties.configuration.replicaTimeout)" }
            $tickRec = ConvertFrom-PimTenantSizingTags -Tags $jo.tags -Job $TickJobName
            # framework SIZING-1 method a: the neutral tag on the engine job is the size set for this installation
            $tickNeutral = Get-PimNeutralSizingOverride -Tags $jo.tags -Job $TickJobName
            if ($tickNeutral.ok) { $tickRec.settings = $tickNeutral.settings } elseif ($tickNeutral.note) { Warn "tick size: $($tickNeutral.note)" }
        } catch { throw "the size of $TickJobName could not be read, so nothing was changed on it ($((("$($_.Exception.Message)") -split "`n")[0])) -- run the same command again" }
    }
    $tickCounts = $null; $tickCountSource = 'none'
    if ($TenantObjectCounts) { $tickCounts = $TenantObjectCounts; $tickCountSource = 'caller' }
    elseif (-not $WhatIfPreference) {
        $cnt = Get-PimSetupTenantObjectCounts -SubscriptionId $SubscriptionId -ExpectedTenantId $TenantId
        if ($cnt.ok) { $tickCounts = @{ Users = $cnt.Users; Groups = $cnt.Groups; ServicePrincipals = $cnt.ServicePrincipals }; $tickCountSource = 'graph' }
        elseif ($tickRec -and $tickRec.recorded) { $tickCounts = $tickRec.counts; $tickCountSource = 'recorded'; Warn "tenant size: the Graph count failed ($($cnt.error)) -- using the counts recorded on $TickJobName ($($tickRec.sizedUtc))" }
        else { Warn "tenant size: the Graph count failed ($($cnt.error)) and none is recorded -- the tick keeps the default size; Confirm-PimInstall and the next update size it once a count is readable" }
    }
    $envSizing = @{}; foreach ($ev in [Environment]::GetEnvironmentVariables().GetEnumerator()) { $envSizing["$($ev.Key)"] = "$($ev.Value)" }
    $tickSize = Get-PimContainerJobResources -Job $TickJobName -Counts $tickCounts -Current $tickCur -DefaultReplicaTimeout $TickReplicaTimeout `
                    -Settings (Get-PimJobSizingSettings -Environment $envSizing -Recorded $(if ($tickRec) { $tickRec.settings } else { @{} }))
    $tickSize.Source = Resolve-PimJobSizingSource -Size $tickSize -Recorded $tickRec   # ENGINE-SIZE-1: setup run again keeps the recorded reason
    Note ("tick size: {0} CPU / {1}, replicaTimeout {2} s ({3}; counts: {4})" -f $tickSize.Cpu, $tickSize.Memory, $tickSize.ReplicaTimeout, $tickSize.Source, $tickCountSource)
    foreach ($tn in @($tickSize.Notes)) { Note "  $tn" }
    $TickReplicaTimeout = [int]$tickSize.ReplicaTimeout
    $jobConfig = @{
        triggerType           = 'Schedule'
        replicaTimeout        = $TickReplicaTimeout
        replicaRetryLimit     = 1
        scheduleTriggerConfig = @{ cronExpression = "$TickCron"; parallelism = 1; replicaCompletionCount = 1 }
        registries            = $jobIr.registries
    }
    if (@($jobSecrets).Count) { $jobConfig.secrets = @($jobSecrets) }
    $jobResource = @{
        location = $Location
        identity = $jobIr.identity
        properties = @{
            environmentId       = $envIdForJob
            workloadProfileName = 'Consumption'
            configuration       = $jobConfig
            template            = @{ containers = @(@{
                name      = $TickJobName
                image     = $image
                command   = @('pwsh')
                args      = @('-NoProfile', '-File', '/app/PIM4EntraPS/tools/pim-scheduler/Start-PimScheduler.ps1', '-Once')
                env       = @($jobEnvList)
                resources = @{ cpu = [double]::Parse("$($tickSize.Cpu)", [Globalization.CultureInfo]::InvariantCulture); memory = "$($tickSize.Memory)" }
            }) }
        }
    }
    # IDENTITY-MOVE-1 line 7 (2026-11-09): an UPDATE keeps the identity the job signs in as. The env list and the identity block
    # above are built from scratch, so an update used to send identity = SystemAssigned[+registry] and an env without
    # PIM_ManagedIdentityClientId -- at a moved install that DETACHED id-pim-engine and put the engine back on its retired
    # system identity (no rights left). Now: an existing job's identities are never sent (an update keeps them), and its
    # PIM_ManagedIdentityClientId is carried over.
    if ($jobExists) {
        $jobResource.Remove('identity')
        # ...and the registry pull it has now (the identity it pulls with may be one the move attached)
        try { if (@($jo.properties.configuration.registries).Count) { $jobResource.properties.configuration.registries = @($jo.properties.configuration.registries) } } catch { }
        $tickKeepCid = ''
        try { foreach ($c0 in @($jo.properties.template.containers)) { foreach ($e0 in @($c0.env)) { if ("$($e0.name)" -eq 'PIM_ManagedIdentityClientId' -and "$($e0.value)".Trim()) { $tickKeepCid = "$($e0.value)".Trim() } } } } catch { }
        if ($tickKeepCid) {
            $jobResource.properties.template.containers[0].env = @(@($jobEnvList | Where-Object { "$($_.name)" -ne 'PIM_ManagedIdentityClientId' }) + @(@{ name = 'PIM_ManagedIdentityClientId'; value = $tickKeepCid }))
            Note "the engine job keeps the identity it signs in as (PIM_ManagedIdentityClientId $tickKeepCid)"
        }
    }
    # CUSTOMER-TRUST-LAYER-1: this update writes the job's configuration + template from code -- the customer CA layer the
    # job carries now goes into the SAME write (Add-PimCtLayerToJobWrite). Fix round 1 (both reviews): when the layer is set and
    # it CANNOT be carried, the job is NOT written -- the run stops with the reason (REFUSED), it never drops the layer.
    if ($jobExists -and $script:PimCtLoaded -and -not $WhatIfPreference) {
        $ctBefore = ($jobResource.properties | ConvertTo-Json -Depth 30 -Compress)
        $jobResource.properties = Add-PimCtLayerToJobWrite -Arm $script:PimCtArm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $TickJobName -Properties $jobResource.properties -VaultName "$KeyVaultName"
        if (($jobResource.properties | ConvertTo-Json -Depth 30 -Compress) -cne $ctBefore) { Note "customer CA layer: kept on $TickJobName in this write" }
        $ctBefore = $null
    }
    # the tags invardia-image / invardia-code-version in the same write as the image; every tag the job has rides along
    $jobCodeTags = Get-PimIuWriteTags -Existing $(if ($jobExists) { $jo.tags } else { $null }) -Extra $jobResource['tags'] -CodeVersion $imageCode
    if ($jobCodeTags) { $jobResource['tags'] = $jobCodeTags }
    $jobAction = $(if ($jobExists) { 'update' } else { 'create' })
    Note "job definition: triggerType=Schedule cron='$TickCron' timeout=${TickReplicaTimeout}s parallelism=1"
    if ($PSCmdlet.ShouldProcess($TickJobName, "$jobAction scheduled job")) {
        # 🔴 THE DEFINITION IS BUILT IN MEMORY, PER RUN -- NEVER A SHARED FILE. In the YAML era the document went through
        # "pim-$TickJobName.yaml", the SAME file for every tenant ($TickJobName is 'ca-pim-tick' everywhere), while
        # Invoke-PlatformEstateDeployment runs 6 environments CONCURRENTLY by default. MEASURED 2026-09-03: the managing test tenant and
        # the managed test tenant deployed in parallel; the managing one's file won the write, the managed one then created its job FROM IT and Azure refused
        # with "The environment 'cae-pim' in resource group 'rg-pim-contoso' was not found". In ONE subscription it
        # would have SUCCEEDED and written one tenant's job definition into the other's resource group.
        # 🪤 THE SERVICE'S OWN ERROR IS KEPT. A bare "failed (exit 1)" is not a diagnosis, and this runs unattended.
        try {
            if ($jobExists) { [void](Set-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $TickJobName -Resource $jobResource) }
            else            { [void](Set-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $TickJobName -Resource $jobResource -Create) }
        } catch {
            throw "container apps job $jobAction failed for '$TickJobName': $($_.Exception.Message)"
        }
        # BUG-40 was MEASURED on this Job: the update succeeded and the next executions still ran
        # the old image. A Job has no revisions to inspect, so the deployed reference is the only
        # thing that can be checked -- which is why it has to be a digest to mean anything.
        Assert-PimDeployedImage -Kind job -Name $TickJobName -Expected $image
        if ($jobExists) { Clear-PimCodeTagWhenUnknown -Kind job -Name $TickJobName }
        # 100.31 -- RECORD the sizing on the job (Merge: the customer's own tags stay). The updater re-sizes from these when
        # its own count fails, Confirm-PimInstall compares the job with them, and the System Documentation shows them.
        try {
            $tickJobId = "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$TickJobName"
            $sizeTags = Get-PimTenantSizingTags -Counts $tickCounts -Size $tickSize -CountSource $tickCountSource
            $tagMap = @{}; foreach ($tk in @($sizeTags.Keys)) { if ("$($sizeTags[$tk])".Trim()) { $tagMap["$tk"] = "$($sizeTags[$tk])" } }
            if ($tagMap.Count) {
                # Merge (az tag update --operation Merge): the customer's own tags on the job stay.
                [void](Merge-PimArmTags -ResourceId $tickJobId -Tags $tagMap)
                Note "recorded the sizing on $TickJobName ($($sizeTags['pim-sizing-size']), $($sizeTags['pim-sizing-objects']) objects)"
            }
        } catch { Warn "could not record the tick's sizing tags on $TickJobName ($($_.Exception.Message)) -- the size is applied; the next update records it" }
        # The Job's SYSTEM identity needs exactly what a worker app needed: a contained DB user
        # and the directory app-roles. Without these the tick starts and then 403s/`Login failed`,
        # which looks like a scheduling problem and is not.
        # IDENTITY-MOVE-1 (2026-11-09): the identity the job SIGNS IN AS. A moved job (id-pim-engine, user-assigned) got its SQL
        # user, Graph roles and Azure rights from the identity move (NAM-03) -- they are NOT re-granted here under the job's
        # old database user name; only a job that signs in as its system identity (a fresh deploy) is granted below.
        $jobSi = Get-PimSignInIdentity -Resource (Get-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $TickJobName -ErrorAsNull)
        $jobOid = "$($jobSi.principalId)"
        if (-not "$jobOid".Trim()) {
            throw "Job '$TickJobName': the identity it signs in as could not be read ($($jobSi.reason)) -- refusing to leave it unable to reach SQL/Graph."
        }
        if ("$($jobSi.kind)" -eq 'user') {
            Note "$TickJobName signs in as $($jobSi.name) ($jobOid): its SQL user, Graph roles and Azure rights are the identity move's -- not re-granted here"
        } else {
        # BUG-44 was MEASURED here: `az containerapp job create` returns as soon as ARM accepts it,
        # so the identity's SP is typically NOT in the directory yet when this runs. The deploy
        # threw, and everything below -- the SQL user and the Graph app-roles -- never happened.
        # The Job then ran on schedule, every five minutes, reporting Succeeded and doing nothing.
        $jobAppId = Resolve-PimMiAppId -ObjectId $jobOid -What $TickJobName
        Grant-PimMiSqlHere -DbUserName $TickJobName -MiAppId $jobAppId
        Grant-PimMiGraph -MiObjectId $jobOid -SubscriptionId $SubscriptionId -ExpectedTenantId $TenantId -EnabledFeatures $EnabledFeatures
        # ADMIN-DISABLE-PROTECTED-1 (b): the Entra role Privileged Authentication Administrator (active, directory scope /), read
        # back; never fatal -- a refusal is a warning with the fix, and the install verify + the permission check report it
        [void](Grant-PimEngineDirectoryRoles -MiObjectId $jobOid -Name $TickJobName -SubscriptionId $SubscriptionId -ExpectedTenantId $TenantId)
        # BUG-51 was MEASURED on THIS identity: the tick ran, the directory half returned
        # entra-roles=146 aus=36 pim-groups=332, and the Azure half returned azure-scopes=0
        # azure-rbac-roles=0. The tick is the workload that actually reconciles, so an
        # Azure-blind tick is the whole Azure feature set silently absent.
        if ($SkipAzureRbac) { Write-Warning "  -SkipAzureRbac: $TickJobName gets NO ARM rights -- the tick will report azure-scopes=0." }
        else {
            Grant-PimMiAzureRbac -MiObjectId $jobOid -Name $TickJobName -SubscriptionId $SubscriptionId `
                -Roles $AzureRbacRoles -ManagementGroupId $AzureRbacManagementGroupId -Required:$RequireAzureRbac
            # §97 -- Reader (default) [+ User Access Administrator, opt-in] at the tenant root, read back, never fatal.
            if (-not $SkipEngineAzureRootAccess -and "$TenantId".Trim()) {
                [void](Grant-PimEngineRootAzureAccess -MiObjectId $jobOid -Name $TickJobName -TenantId $TenantId -SubscriptionId $SubscriptionId `
                           -IncludeUserAccessAdministrator:$EngineAzureRootUserAccessAdmin)
            }
        }
        Note "MI $jobAppId granted SQL (db user [$TickJobName]) + Graph app-roles + Azure RBAC"
        }
        Note "fire one now: az containerapp job start --subscription $SubscriptionId -g $ResourceGroup -n $TickJobName"
    }
}

# --- THE DATABASE BOOTSTRAP, once every identity exists ------------------------
# 🔑 RUN IT HERE, NOT EARLIER. Each app and job contributes its own managed identity, and a
# principal can only be turned into a contained user once its appId is resolvable. Collecting them
# all and creating them in ONE connection is also what lets the job refuse a partial set -- half a
# set of database users is the failure mode where the deploy reports success and one app cannot log
# in, found days later.
# 🔑 SUPPORT ACCESS TO THE STORE IS PART OF THE DESIGN, NOT AN ACCIDENT (operator, 2026-09-12:
# *"i need to make sure ... the deploy spn have sql admin permission inside internal and in the
# design overall, so i can troubleshoot any customer from here ... it must have the needed
# permissions incl. sql write"*).
#
# 🪤 AZURE SQL ALLOWS EXACTLY ONE ENTRA ADMIN, and New-PimHostingPrerequisites gives it to the SQL
# user-assigned identity ON PURPOSE -- that identity is inside the VNet and can therefore reach a
# private server, which the deploy host cannot. So "make the deploy SPN the admin" is not available:
# it was tried, and it handed administration to the one identity with no route to the server.
# ⚠️ Measured on the internal environment 2026-09-12: its Entra admin was the DEPLOY SPN, not the
# UAMI -- i.e. it did NOT match this design, and the operator's ability to troubleshoot rested on
# that drift. Re-running the prerequisites would have moved the admin to the UAMI and silently
# removed that access. A capability nobody declared is a capability the next deploy deletes.
# 🔑 So it is declared here instead: the support principal gets a CONTAINED DATABASE USER with
# read/write/ddl, created by the same in-cloud job that creates every other principal. That works
# on private SQL, survives the admin moving, and grants database rights only -- never server admin.
if ("$SupportDbAppId".Trim()) {
    # Not a runtime component (opt-in, PIM_SUPPORT_DB_APPID): its declared read/write/ddl set is kept as it was. The
    # Invardia Support app is not this user and holds NO standing SQL admin group membership (framework SECAUDIT-1a): its
    # read-only user in pim_support_read, and db_owner while a support session is open or a support ticket is active (closed after 8 hours at the latest; opened again while a ticket is active).
    Grant-PimMiSqlHere -DbUserName $SupportDbUserName -MiAppId $SupportDbAppId -Roles @('db_datareader', 'db_datawriter', 'db_ddladmin')
}
# 🔴 2026-09-13 -- THE NIGHTLY UPDATER CONNECTS TO THE STORE TOO. Its schema step runs as its own managed
# identity before any container moves; with no contained user it cannot verify a release and refuses to
# roll. Same shape as the tick above, and queued into the SAME bootstrap set on private SQL. The updater
# is installed AFTER this step on a first deploy (Deploy-PimUpdateJob grants it then); every later INFRA
# run keeps it granted here. LIST, not show: "not installed yet" is a normal answer.
$updJobs = $null
# IDENTITY-MOVE-1 (2026-11-09): the identity the updater SIGNS IN AS -- a moved updater (id-pim-updater) has its database user
# from the identity move and is not re-granted here; its retired system identity never gets one again.
try { $updJobs = @(Get-PimArmAcaJobList -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -ErrorAsNull | ForEach-Object { $si0 = Get-PimSignInIdentity -Resource $_; [pscustomobject]@{ name = "$($_.name)"; oid = "$($si0.principalId)"; kind = "$($si0.kind)"; idName = "$($si0.name)" } }) } catch { $updJobs = $null }
$updJob = @($updJobs | Where-Object { $_ -and "$($_.name)" -eq $UpdateJobName }) | Select-Object -First 1
if ($updJob -and "$($updJob.kind)" -eq 'user') {
    Note "'$UpdateJobName' signs in as $($updJob.idName) ($($updJob.oid)): its database user is the identity move's -- not re-granted here"
} elseif ($updJob -and "$($updJob.oid)".Trim()) {
    $updAppId = Resolve-PimMiAppId -ObjectId "$($updJob.oid)".Trim() -What $UpdateJobName
    # 100.156 B: the updater = a contained user with db_ddladmin (the one schema right a runtime identity keeps) + its
    # pim_updater role (EXECUTE on the signed procedure, given by the access model below).
    Grant-PimMiSqlHere -DbUserName $UpdateJobName -MiAppId $updAppId -Roles @(Get-PimSetupSqlUserRoles -DbUserName $UpdateJobName -Component 'updater')
    Note "MI $updAppId granted SQL (db user [$UpdateJobName]: $(@(Get-PimSetupSqlUserRoles -DbUserName $UpdateJobName -Component 'updater') -join ' + ') on PIM's database; d4a324be: never the SQL admin group) -- the nightly updater's schema step"
} elseif ($updJob) {
    Warn "'$UpdateJobName' has no system identity -- it cannot be granted a database user; re-run Deploy-PimUpdateJob."
} else {
    Note "'$UpdateJobName' is not installed yet -- Deploy-PimUpdateJob grants its database user when it installs it."
}
if ($UseInCloudDbInit -or $DatabaseViaJob) { Invoke-PimDbInitJob -Principals $script:PimDbInitPrincipals }
elseif (-not $WhatIfPreference -and @($script:PimSqlUsersGranted).Count) {
    # PIM 100.156 B -- the least-privilege model from day one (public SQL; the init job did it above on private SQL).
    $updU = @($script:PimSqlUsersGranted | Where-Object { @($_.roles) -contains 'pim_updater' }) | Select-Object -First 1
    Invoke-PimSqlAccessModelHere -UpdaterUserName $(if ($updU) { "$($updU.name)" } else { '' }) -UpdaterAppId $(if ($updU) { "$($updU.appId)" } else { '' })
}

# --- CUSTOMER-TRUST-LAYER-1: the customer CA layer survives a re-run -------------
# OFF by default; put on only by Invardia support with Set-PimCustomerTrustCa.ps1. When the install vault HAS the secret
# 'customer-trust-ca', every PIM job carries the layer again after this run (read back): a job whose identity cannot read the
# secret yet is given Key Vault Secrets User on that ONE secret first (never the vault; the same right Set-PimCustomerTrustCa.ps1
# gives -- a NEW RIGHT, owner-approved 1b081f4f, 2026-12-09). The internet-facing apps are left to the updater (value route).
# When the secret does NOT exist, nothing is added and nothing is granted. Never removes.
if ($script:PimCtLoaded) {
    Step 'Customer CA certificate layer: keep it where it is set up'
    $ctKeep = Invoke-PimCustomerTrustKeep -Arm $script:PimCtArm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -VaultName "$KeyVaultName" -WhatIfOnly:$WhatIfPreference
    foreach ($l in @($ctKeep.lines)) { if ("$l" -match 'NOT put back|not checked') { Warn $l } else { Note $l } }
} else {
    Warn 'customer CA layer: not checked (it needs PowerShell 7) -- if it is set up, run Set-PimCustomerTrustCa.ps1 again from PowerShell 7'
}

# --- Persistent SQL compute (PIM S5: no auto-pause / cold starts) -----
# Assert/disable serverless auto-pause on the hosted Azure SQL so /health + the
# first post-idle request never cold-start. Needs the SQL server's RG + short name.
if (-not $SkipPersistentSqlCheck) {
    $sqlServerShort = ($SqlServerFqdn -split '\.')[0]
    $sqlRg = if ($SqlResourceGroup) { $SqlResourceGroup } else { $ResourceGroup }
    Step "SQL persistent compute: assert auto-pause disabled ($sqlServerShort/$SqlDatabase)"
    try { Set-PimSqlNoAutoPause -ResourceGroup $sqlRg -SqlServerName $sqlServerShort -SqlDatabase $SqlDatabase -SubscriptionId $SubscriptionId }
    catch { Write-Warning "  persistent-SQL assert skipped: $($_.Exception.Message)" }
}

# --- DNS: the AD DNS records for the manager's FQDN (PRINTED, never written) ---
$mgr = $Workers | Where-Object { $_.entry -eq 'manager' } | Select-Object -First 1
$mgrFqdn = $null
if ($mgr) {
    $mgrFqdn = "$((Get-PimArmAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $mgr.name -ErrorAsNull).properties.configuration.ingress.fqdn)".Trim()
    if (-not $mgrFqdn) { $mgrFqdn = $null }
    if ($mgrFqdn -and $DnsServer) {
        Step "DNS: the records to add on $DnsServer for $mgrFqdn -> $envStatic"
        # BUG-298 (owner 2026-10-10 "Manual only"): PIM never writes AD DNS and needs no RSAT module -- it prints the
        # environment zone's records (host + '*', in the environment's own *.azurecontainerapps.io domain) for the admin.
        try { Show-PimAdDnsRecord -DnsServer $DnsServer -Fqdn $mgrFqdn -EnvDomain $envDomain -StaticIp $envStatic -AcaEnvironmentZone }
        catch { Warn "AD DNS: $($_.Exception.Message) -- register A '$mgrFqdn' -> $envStatic on your DNS manually." }
        Note "Manager URL: https://$mgrFqdn/"
    } elseif ($mgrFqdn -and $Exposure -eq 'internal') {
        Note "Manager FQDN: $mgrFqdn  (no -DnsServer given; register A '$mgrFqdn' -> $envStatic on your DNS manually)"
    } elseif ($mgrFqdn) {
        Note "Manager URL: https://$mgrFqdn/  (EXTERNAL environment -- this name resolves publicly, no DNS record to add)"
    }
}

Step 'Done.'
# 🪤 THE CLOSING GUIDANCE ASSUMED AN INTERNAL ENVIRONMENT, and said so in three ways at once on an
# EXTERNAL deploy: "verify from a hub/VNet client", "register this A record on your DNS manually",
# and a GSA/private-link checklist opening "The Manager stays private ... no public exposure" --
# printed directly under a PUBLIC static IP. Measured at a live customer 2026-09-08. Wrong closing
# advice is the most expensive kind: it is the last thing the operator reads and the first thing
# they act on.
if ($mgrFqdn) {
    if ($script:PimManagerCreatedClosed) {
        # SEC-31: say what the operator will see, and what opens it -- a 403 from a Manager nobody
        # told them was closed reads as a broken deploy.
        Write-Host "The Manager was created CLOSED: https://$mgrFqdn/ answers 403 until Easy Auth is in front of it." -ForegroundColor Yellow
        Write-Host "  Open it by configuring Easy Auth (Invoke-PimDeployAll does this as its easyauth step):" -ForegroundColor Yellow
        Write-Host "  Set-PimManagerEasyAuth.ps1 -App $ManagerApp -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId -TenantId $TenantId -AllowedPrincipals <upn-or-group>" -ForegroundColor White
    }
    if ($Exposure -eq 'internal') {
        Write-Host "Verify from a hub/VNet client:  curl https://$mgrFqdn/   (expect a redirect to sign-in once Easy Auth is on; /api needs the page-embedded token)" -ForegroundColor Green
    } else {
        Write-Host "Verify from anywhere:  curl https://$mgrFqdn/   (expect a redirect to sign-in once Easy Auth is on; /api needs the page-embedded token)" -ForegroundColor Green
        Write-Host "PUBLIC INGRESS: Easy Auth is what lets people in; consider an IP allowlist as well:" -ForegroundColor Yellow
        Write-Host "  az containerapp ingress access-restriction set --subscription $SubscriptionId -g $ResourceGroup -n $ManagerApp --rule-name office --ip-address <x.x.x.x/32> --action Allow" -ForegroundColor Yellow
        Write-Host "  (to lock it down completely later, reversibly: az containerapp ingress update --subscription $SubscriptionId -g $ResourceGroup -n $ManagerApp --type internal)" -ForegroundColor DarkGray
    }
}
# GSA / Private Access + private-link / DNS guidance -- for a PRIVATE Manager only. On an external
# environment none of it applies: the name resolves publicly, there is no private FQDN to publish
# through Global Secure Access, and no privatelink zone for the app.
if ($Exposure -eq 'internal') { Show-PimGsaPrivateLinkGuidance -ManagerFqdn $mgrFqdn }
