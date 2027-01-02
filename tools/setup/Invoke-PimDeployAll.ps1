<#
.SYNOPSIS
    Deploy or update the whole of PIM Manager in your own Azure subscription in one run: the hosting resources, the container image, the containers and their identities, the database schema, the mail sender, sign-in, the code, the nightly updater and the first administrators -- then verify it. Without -Apply it only prints the plan.
    PIM4EntraPS -- ONE-SHOT "deploy everything" orchestrator: stand up OR update the WHOLE
    solution end-to-end for a target customer/environment, then PROVE it with the test-tenant
    validation. PIM sec.3 (Setup / Deploy) -- the "one-shot deploy everything" item.

.DESCRIPTION
    A SINGLE entry that runs the full deploy IN ORDER, idempotently (safe to re-run -- a re-run
    becomes the updater, every already-current step is a clean no-op):

      1. APP-REG  -- ensure the engine app-registration + Graph/Azure grants exist
                     (Install-PimEngineAppRegistration.ps1). Skipped when already present.
      2. INFRA    -- stand up / refresh the infra: hosted = containers/ACA env + worker matrix
                     (Setup-PimContainers.ps1); community/VM = scheduled-task host (Setup-PimVM.ps1).
                     Skipped when the env already exists.
      3. SCHEMA   -- idempotent SQL schema upgrade (preflight -> apply -> re-preflight; NEVER
                     destructive). Composed via Invoke-PimUpdate (its DETECT + guarded-DDL path).
      4. CODE     -- build + deploy the Manager/scheduler/engine image
                     (Invoke-PimUpdate.ps1 -Apply: build-from-pulled-code -> roll the ACA revision;
                     community = local build/relaunch). This is the ONLY rollbackable step.
      5. VERIFY   -- prove the deployment works: the hosted smoke
                     (tests/live/Test-PimManagerHostedSmoke.ps1) + the deploy-validation tests
                     (tests/live/PIM.DeployValidation.Tests.ps1).
      6. SUMMARY + VERIFY-THEN-ROLLBACK -- on a verify failure, auto-roll the CODE step back to
                     the captured pre-deploy revision; print + return the run summary.

    The ORCHESTRATION CORE is pure + offline-unit-tested (engine/_shared/PIM-DeployAll.ps1):
    the ordered step plan, the per-step gate/skip/idempotent-no-op decisions, the
    verify-then-rollback verdict, and the rollback plan all live there with NO az/SQL/HTTP. This
    script only GATHERS facts (is the app-reg present? does the ACA env exist? does the DB
    conform? is the image current?) and INVOKES each step's runner. The runners are INJECTABLE
    (-StepRunner) so the whole flow is offline-testable without touching Azure.

    This script does NOT reinvent the pieces -- it ORCHESTRATES the existing setup family:
    Install-PimEngineAppRegistration.ps1, Setup-PimContainers.ps1 / Setup-PimVM.ps1, and
    Invoke-PimUpdate.ps1 (which itself owns the build/deploy/schema/verify/rollback lifecycle).

    MODES:
      -WhatIf        : plan only (DEFAULT-SAFE). Prints the ordered plan and every change each step would make; makes NO
                       changes. An explicit -WhatIf wins over -Apply / -ValidateOnly (no Invardia claim, no firewall
                       window, no deploy identity, no step runs).
      -Apply         : run the needed steps in order (idempotent); verify; rollback on failure.
      -ValidateOnly  : run ONLY the test-tenant validation (smoke + deploy-validation tests).

    Parameterised for ANY tenant -- NO hardcoded tenant/sub/SQL/RG/KV. Cert-auth,
    unattended-capable. The live deploy+validate against a real test tenant is the RELEASE GATE;
    this script delivers the orchestration -- it does not claim live-verified by itself.

.PARAMETER Source
    'hosted' (the default: Container Apps + Azure SQL) or 'git-pull' (a VM / local install). Drives whether
    INFRA is Setup-PimContainers (hosted) or Setup-PimVM (VM / local).

.PARAMETER TenantId / SubscriptionId
    Target tenant + subscription (no defaults -- pass your own).

.PARAMETER ResourceGroup / VnetName / VnetResourceGroup / AcrName / EnvName
    Hosted infra targets (Setup-PimContainers). Required for a hosted INFRA stand-up.

.PARAMETER SqlServerFqdn / SqlDatabase / SqlConnectionString
    SQL target. SqlConnectionString feeds the schema-drift DETECT + idempotent upgrade.

.PARAMETER ImageTag
    Image tag to build/deploy (default = the pulled VERSION file).

.PARAMETER AcceptBaselineChange
    Accept an image that changes the policy baseline, for this one run. The code step refuses such an image and names
    this switch; give it when the change is intended.

.PARAMETER EngineClientId / EngineCertThumbprint
    Engine SPN identity for the deploy-validation tests (cert-auth, unattended).

.PARAMETER WhatIf / Apply / ValidateOnly
    See MODES above. -WhatIf is the default when neither -Apply nor -ValidateOnly is given.

.PARAMETER StepRunner
    (TEST/advanced) a scriptblock invoked instead of the real per-step runner:
    & $StepRunner $stepKey $context -> returns @{ ok=$bool; ran=$bool; detail='' }. Lets the
    orchestration be exercised end-to-end OFFLINE. Omit it for real deploys.

.PARAMETER OnStep
    (guided install, §95.2) a scriptblock called with ONE object per step event:
    @{ key; name; state = started | ok | warning | failed | skipped; detail }. 'warning' = the step succeeded but
    reported DEGRADED / WARNING (e.g. mail sender skipped). Called for every planned step, including the skipped
    ones. A failing reporter never fails the deploy. Install-PimManager.ps1 maps these to its customer events.

.PARAMETER EnrollmentKey
    framework 8.6 "SINGLE-TENANT enrollment too": an Invardia enrollment key (ek-...) for THIS (single) tenant. With -Apply
    the tenant is claimed FIRST (step 'enroll': Invardia creates the environment under the customer and signs its licence),
    and step 'licence' (after 'features') registers that licence + stores the install key. A managed-tenant key, a refused
    key, or Invardia not yet issuing single-tenant enrollment = a plain sentence, exit 1, nothing touched. Never printed
    (masked), logged or saved in the deploy profile. Without it the plan and every step's arguments are unchanged.

.EXAMPLE
    .\Invoke-PimDeployAll.ps1 -Source hosted -TenantId <tid> -SubscriptionId <sub> `
        -ResourceGroup rg-pim -VnetName vnet -VnetResourceGroup rg-net -AcrName myacr `
        -SqlServerFqdn my.database.windows.net
    Plan-only (default -WhatIf): print the ordered deploy-everything plan; make no changes.

.EXAMPLE
    .\Invoke-PimDeployAll.ps1 -Source hosted -TenantId <tid> -SubscriptionId <sub> `
        -ResourceGroup rg-pim -VnetName vnet -VnetResourceGroup rg-net -AcrName myacr `
        -SqlServerFqdn my.database.windows.net -SqlConnectionString '<conn>' -Apply
    Stand up / update the whole solution, then verify; auto-rollback the code on a verify failure.

.EXAMPLE
    .\Invoke-PimDeployAll.ps1 -Source hosted -TenantId <tid> -ResourceGroup rg-pim `
        -SqlDatabase PimPlatform -EngineClientId <cid> -EngineCertThumbprint <thumb> -ValidateOnly
    Run ONLY the test-tenant validation against an already-deployed environment.

.NOTES
    PERMISSIONS AND CHANGES (from Invoke-PimDeployAll.ps1 manifest, PIM Manager, kept in step with the manifest by Test-PimScriptDocs C9p; full page: https://invardia.com/docs/pim/scripts/Invoke-PimDeployAll/)
    The person running it needs:
      - Owner [azureRbac, the target subscription] -- It creates the resource group and every resource in it and assigns Azure roles to the identities it creates (Contributor + User Access Administrator is the equivalent).
      - User Access Administrator [azureRbac, the target subscription (with Contributor, instead of Owner)] -- Azure role assignments for the managed identities (AcrPull, Reader, Contributor for the updater).
      - Owner or User Access Administrator at the tenant root management group [azureRbac, tenant root management group (optional)] -- Only for the engine's Reader at the tenant root, so it can see every subscription. Without it the step warns and prints the command for the person who has it (Grant-PimEnginePermissions.ps1).
      - Privileged Role Administrator [entraRole, tenant] -- Grants the Microsoft Graph application permissions to the engine and Manager identities and adds members to the role-assignable SQL admin group. Global Administrator also works.
      - Application Administrator [entraRole, tenant] -- Creates the engine app registration and the Manager's sign-in app registration and consents the sign-in scopes. Cloud Application Administrator works for the registrations, not for the consent of Graph application permissions.
      - Groups Administrator [entraRole, tenant] -- Creates the SQL admin group and the Manager's members-only sign-in group.
      - Exchange Administrator [exchange, Exchange Online (optional)] -- Only for the mail sender step (shared mailbox + scoped send right). Without it the step is skipped with a warning and the command for the right person.
      - Signed in as yourself (browser sign-in or the Invardia Support app session; no Azure CLI), or a certificate deploy identity [other, the target tenant + subscription] -- Every call is pinned to -TenantId / -SubscriptionId; a signed-in run (-UseSignedInAccount) refuses a service principal, another tenant and another subscription.
    What it creates, changes or grants:
      - create enrollment of this tenant (only with -EnrollmentKey) (Invardia) -- Links the installation to your Invardia account: Invardia creates the environment, signs the licence and issues an install key. Undo: Ask Invardia support to remove the environment.
      - create deploy identity app registration with a certificate (only when no -AdminAppId and not -UseSignedInAccount; New-PimDeployIdentity.ps1) (Entra ID) -- A one-shot deploy needs an identity that can create the hosting resources unattended. Undo: Delete the app registration 'pim-deploy' and its certificate (Cert:\CurrentUser\My, subject CN=pim-deploy-<tenant>).
      - grant deploy identity (Azure RBAC): Owner (Network Contributor on the hub virtual network when a hub is named) @ the target subscription (the hub virtual network) -- It builds the resource group and assigns roles inside it; peering needs rights on the hub. Undo: Remove the role assignments of the deploy identity.
      - grant deploy identity (only with New-PimDeployIdentity -GrantGraph) (Microsoft Graph): Application.ReadWrite.All, Group.Create, GroupMember.ReadWrite.All, DelegatedPermissionGrant.ReadWrite.All (application) @ tenant -- Lets an unattended deploy identity create the sign-in app, converge the SQL admin group and consent the sign-in scopes. Undo: Remove the app role assignments from the deploy identity's service principal (Enterprise applications > Permissions).
      - create engine app registration + service principal with a certificate credential (step appreg; not with -SkipAppReg) (Entra ID) -- The identity the engine uses outside the containers (and the managing tenant cross-tenant). Undo: Delete the app registration; remove the certificate CN=PIM4EntraPS-Engine from the machine store.
      - grant engine app service principal (Install-PimEngineAppRegistration -IncludeExchange only; this deploy does NOT pass it) (Exchange Online): Exchange.ManageAsApp (application) + Exchange Administrator activated time-bound through PIM @ tenant -- Only for an engine that manages Exchange; documented because the installer the step runs can do it. Undo: Remove the app role assignment; the PIM activation expires by itself.
      - grant engine app service principal and the engine job's managed identity (the engine set) (Microsoft Graph): Directory.Read.All, User.ReadWrite.All, Group.ReadWrite.All, RoleEligibilitySchedule.ReadWrite.Directory, RoleEligibilitySchedule.Remove.Directory, RoleAssignmentSchedule.ReadWrite.Directory, RoleAssignmentSchedule.Remove.Directory, RoleManagement.Read.All, RoleManagement.ReadWrite.Directory, RoleManagementPolicy.ReadWrite.Directory, RoleManagementPolicy.ReadWrite.AzureADGroup, PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup, PrivilegedEligibilitySchedule.Remove.AzureADGroup, PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup, PrivilegedAssignmentSchedule.Remove.AzureADGroup, AppRoleAssignment.ReadWrite.All, Application.Read.All, RoleManagement.ReadWrite.Defender, DeviceManagementRBAC.ReadWrite.All, AccessReview.Read.All, AccessReview.ReadWrite.All, AdministrativeUnit.ReadWrite.All, UserAuthenticationMethod.ReadWrite.All, Domain.Read.All, Policy.Read.All, PrivilegedAccess-CustomExt.Read.All (optional, read only) (application permissions, admin consent) @ tenant -- What the engine needs to apply the access you define: role and group assignments (eligible and active), role-assignable groups, administrative units, Temporary Access Passes, Defender and Intune roles, access reviews. PrivilegedAccess-CustomExt.Read.All is optional: it reads the PIM custom extensions for the Policy templates page, and without it only that list says it was not read. Mail.Send is never granted tenant-wide. Undo: Remove the app role assignments (Enterprise applications > the identity > Permissions), or delete the identity.
      - grant the engine job's managed identity (step infra; Setup-PimContainers.ps1 / Initialize-PimHostingAccess.ps1, Grant-PimEngineDirectoryRoles) (Entra ID): Entra directory role Privileged Authentication Administrator (POST roleManagement/directory/roleAssignments: active, permanent, directory scope /; the built-in role is only assigned, never changed) @ tenant (directory scope /) -- Entra protects admin accounts that are members of role-assignable groups: PIM can disable and re-enable them (offboarding, a disabled admin, the request-for-access portal) only with this role. A refusal never stops the deploy: it is a warning with the exact command, and the end-of-install verify and Get Started > Engine permissions report it. Undo: Entra admin center > Roles & admins > Privileged Authentication Administrator > Assignments > remove the engine identity.
      - create resource group, virtual network + subnet (delegated to Container Apps), container registry, Log Analytics workspace, user-assigned pull identity, Azure SQL server + database (step prereq; New-PimHostingPrerequisites.ps1) (Azure) -- Everything PIM Manager runs on, in your own subscription. Undo: Delete the resource group (this deletes the database: export it first).
      - grant the pull identity, the containers and the jobs (Azure RBAC): AcrPull @ the container registry -- The containers pull their image without registry passwords. Undo: Remove the AcrPull role assignments on the registry.
      - create group grp-pim-sql-admins (role-assignable) as the SQL server's Entra admin, with the environment identities as members; PIM Manager never makes the Invardia Support app a member, also not during an install that you let the Support app run (Entra ID) -- One admin group for the store; role-assignable so a Groups Administrator or User Administrator cannot add themselves to it. Undo: Set another Entra admin on the SQL server, then delete the group.
      - grant the person running a signed-in deploy (Entra ID): member of grp-pim-sql-admins @ the SQL admin group -- The store steps connect to SQL as that person; Azure SQL is Entra-only. Undo: Remove the person from the group.
      - create firewall rule AllowSetupHost for this machine's public IP (read from api.ipify.org unless -SetupHostIp) (Azure SQL) -- The schema, settings and access steps connect from this machine. Undo: Removed by the run at its end; otherwise: az sql server firewall-rule delete -n AllowSetupHost.
      - create container image pim-manager:<version> built in your registry (step image; az acr build from the package's source) (Azure) -- The image is built from the code you downloaded, in your own registry. Undo: Delete the repository in the registry.
      - create Container Apps environment, the Manager app, the engine job, the database job, their system / user-assigned managed identities (step infra; Setup-PimContainers.ps1) (Azure) -- The runtime: the Manager (GUI) and the engine, on a schedule. Undo: Delete the apps, the jobs and the environment (or the resource group).
      - remove only when Azure could not make it: the Container Apps environment of this installation that Azure left failed and that holds no app and no job (Azure) -- Azure keeps an environment it could not make; it is removed and made again. One that holds anything is never removed. Undo: None needed: it held nothing.
      - grant the engine job's managed identity (the Manager gets Reader only) (Azure RBAC): Reader (the -AzureRbacRoles list) @ the subscription, or -AzureRbacManagementGroupId -- So the engine can see the Azure resources whose roles you manage. Undo: Remove the role assignment.
      - grant the Manager's managed identity (step infra; Setup-PimContainers.ps1; verified and repaired by the end-of-install check) (Azure RBAC): Reader @ the PIM resource group only -- The System Documentation reads the installation's own architecture (apps, jobs, registry, SQL, Key Vault, network). Undo: Remove the role assignment (the System Documentation then shows the architecture as not readable).
      - grant the engine job's managed identity (Azure RBAC): Reader (+ User Access Administrator only with -EngineAzureRootUserAccessAdmin) @ tenant root management group -- Discovery across every subscription; User Access Administrator only when the engine must assign the Azure roles you delegate. Undo: Remove the role assignment at the tenant root management group.
      - grant database users (CREATE USER from each identity's application id) for the Manager, the engine, the updater and the support user (Azure SQL): one least-privilege role per component (ALTER ROLE ... ADD MEMBER): pim_web, pim_engine, pim_updater + db_ddladmin; the declared support user keeps db_datareader, db_datawriter, db_ddladmin @ the PIM database -- Each container reads and writes only what its job needs; only the updater applies the schema. Undo: DROP USER [<name>] in the database.
      - create the least-privilege access model: a signed access procedure (pimaccess.usp_ApplyAccess) with an in-database certificate (expires 2099, private key removed) and the component roles; skipped on an existing install that the security cut-over has not reached (Azure SQL): the updater may only EXECUTE the procedure @ the PIM database -- Every later update applies its grants through the procedure alone -- nothing routine needs a SQL administrator again. Undo: none needed (it holds no secret and grants only the component roles).
      - remove the deploy identity's membership of the SQL admin group (at the end of the run; not with -KeepSetupIdentityInSqlAdminGroup) (Microsoft Entra ID): group membership @ the SQL admin group -- A setup identity is a SQL administrator only for the length of an install; it is made a member again by the next run. Undo: a Privileged Role Administrator adds the member again.
      - update subnet service endpoint Microsoft.Sql + a virtual network rule on the SQL server (step sqlaccess; Set-PimSqlNetworkAccess.ps1) (Azure) -- The containers reach SQL from their own subnet. Undo: Remove the virtual network rule and the service endpoint.
      - update the PIM schema (step schema; idempotent, never destructive) (Azure SQL) -- Tables and columns the version needs. Undo: Restore the database from its point-in-time backup.
      - create shared sender mailbox, an Exchange service principal per sending identity (New-ServicePrincipal), a management scope for that one mailbox, filtered on the mailbox's primary SMTP address (New-ManagementScope; an existing scope with that filter is reused, and a scope of the solution's that filters on another address of the mailbox is repaired: its send rights moved with Set-ManagementRoleAssignment, or its filter corrected with Set-ManagementScope), the scoped role assignment 'Application Mail.Send' (New-ManagementRoleAssignment, proven by Test-ServicePrincipalAuthorization InScope = True), a shared mailbox (New-Mailbox) when absent (step mailsender; Initialize-PimMailSender.ps1) (Exchange Online) -- Notification mail is sent by the solution's own identities, from one mailbox only. Undo: Remove-ManagementRoleAssignment, Remove-ManagementScope, then remove the mailbox.
      - grant the Manager and engine identities (Exchange Online): Application Mail.Send (Exchange RBAC) @ the sender mailbox only (management scope) -- They can send only as that mailbox; a tenant-wide Mail.Send found on them is revoked. Undo: Remove-ManagementRoleAssignment for the identity.
      - remove a tenant-wide Mail.Send application permission on the sending identities, if one exists (Microsoft Graph) -- A tenant-wide Mail.Send would bypass the mailbox scope. Undo: Grant it again (not recommended).
      - update pim.Settings feature gates scheduler.jobs, alerting.email, msp.downlink ON (step features) (Azure SQL) -- A deployed engine with its gates off does nothing. Undo: Turn the gates off in Settings or with Set-PimFeatureBaseline.ps1.
      - create the Manager's sign-in app registration ('PIM4EntraPS Manager'), a federated credential that trusts the Managers web identity (no client secret), and a members-only dynamic group when every member account may sign in (step easyauth; Set-PimManagerEasyAuth.ps1) (Entra ID) -- Sign-in in front of the Manager; nobody reaches it without an Entra sign-in. Undo: Remove Easy Auth from the container app and delete the app registration and the group.
      - grant the Manager's sign-in app (Microsoft Graph): openid, profile, email, User.Read (delegated, admin consent via oauth2PermissionGrants) @ tenant (all users) -- So people can sign in without a consent prompt. Undo: Remove the consent (Enterprise applications > the app > Permissions).
      - grant the people / groups in -EasyAuthAllowedPrincipals (or the members-only group) (Entra ID): app role assignment on the sign-in app (appRoleAssignedTo), assignment required @ the Manager's sign-in app -- Only the named people may sign in. Undo: Remove the assignments, or set assignment required off.
      - update the Manager app and the jobs rolled to the new image (step code) (Azure) -- The new version runs. Undo: Roll back to the previous revision (the deploy does this itself when verify fails).
      - create nightly updater job ca-pim-update (step updater; Deploy-PimUpdateJob.ps1) and, when the job is new, its own user-assigned identity id-pim-updater; an updater job that is already there keeps its identity (Azure) -- The installation keeps itself up to date on its ring. Undo: Delete the job (Enable-PimSelfUpdate / -SkipUpdater on a re-run).
      - grant the updater job's managed identity (Azure RBAC): Contributor (+ AcrPull on the registry only when it pulls its own image, Contributor on the registry when it lives in another resource group) @ the PIM resource group (and the registry) -- It rolls the container apps and builds the image of an approved version. Undo: Remove the role assignments; delete the job.
      - grant the new update identity id-pim-updater (Azure RBAC): Key Vault Secrets Officer @ PIM Manager's own Key Vault only, by its name (-KeyVaultName, else kv-pim-<token>); another vault in the resource group is never used -- So updates can store the installation's secrets there. A run of setup again repairs it; the updater never gives a right itself. Undo: Remove the role assignment on the Key Vault.
      - grant the engine job's managed identity (step updater; Deploy-PimUpdateJob.ps1, and Initialize-PimHostingAccess.ps1): Contributor (Azure RBAC) @ the updater job only -- The engine puts the updater job back on the image it last worked with when that job keeps failing. It is needed until the image-update job repairs the updater job itself. Nothing is removed here. Undo: Remove the role assignment on the updater job (once the image-update job repairs the updater job).
      - grant the database job's managed identity (Entra ID): member of grp-pim-sql-admins @ the SQL admin group -- The database job creates the database users and grants. The updater is not a member: it has its own database user. Undo: Remove it from the group.
      - grant the new update identity id-pim-updater (Azure SQL): the database roles pim_updater + db_ddladmin (not db_owner, not the SQL admin group); pim_updater includes SELECT on [pim].[Settings] (read only), which the image-update job reads as this identity @ the PIM database -- It applies the schema of the version it rolls to. The image-update job signs in as the updater and reads the report setting at every run, so it reports to Invardia only while you allow it. Undo: DROP USER [id-pim-updater].
      - grant the updater job's managed identity (step updater; Deploy-PimUpdateJob.ps1) (Microsoft Graph): GroupMember.Read.All, Application.Read.All, Application.ReadWrite.OwnedBy, User.ReadBasic.All (application; all read only except Application.ReadWrite.OwnedBy, which writes only the PIM app registrations it owns) @ tenant; used on the SQL admin group only -- The updater keeps the database job's own identity an active member of the SQL admin group through PIM for Groups (permanent where the group policy allows), reads it back before the database job starts and renews a time-limited membership before it ends. Undo: Remove the app role assignments from the updater's managed identity (Enterprise applications > Managed identities > the identity > Permissions).
      - grant the database job's identity (before its first start; Setup-PimContainers.ps1) (Entra ID): active member of grp-pim-sql-admins (a direct add, else an active PIM-for-Groups member assignment, permanent first; read back before the job starts) @ the SQL admin group -- The in-network database job creates the database users and applies the schema as a member of the SQL admin group; it is not started unless the membership is read back. Undo: Remove the membership (Groups > grp-pim-sql-admins > Members, or Privileged Identity Management > Groups > Assignments).
      - create the as-built job caj-pim-asbuilt (manual trigger) with its managed identity, the PIM storage account (no shared key, no anonymous access), its private container 'asbuilt' and the lifecycle rule that deletes the PDFs after 1 day (step updater; Deploy-PimAsBuiltJob.ps1, best effort) (Azure) -- The as-built PDF can be produced inside the environment on request. Undo: Delete the job, the container (or the storage account) and the lifecycle rule.
      - grant the as-built job's managed identity (Azure RBAC): Storage Blob Data Contributor (+ AcrPull on the registry when there is no registry identity to inherit) @ the container 'asbuilt' only (and the registry) -- It writes the as-built PDF. Undo: Remove the role assignment; delete the job.
      - create the custom role 'PIM Manager as-built runner (<resource group>)': Microsoft.App/jobs/start/action + Microsoft.App/jobs/executions/read, assignable in the PIM resource group (nobody is assigned here) (Azure RBAC) -- Grant-PimSupportAccess.ps1 assigns it to the Invardia Support app on the as-built job only, with the customer's consent. Undo: Delete the role definition (after its assignments).
      - grant the view pim.vw_AsBuiltSettings and a contained user for the as-built job (from its app id as a SID); pim.Settings AsBuiltInstallFacts (region, network, resource group) (Azure SQL): SELECT on pim.vw_AsBuiltSettings only (people and secrets reduced to counts in SQL) @ the PIM database -- The job reads only what the as-built document needs. Undo: DROP USER [caj-pim-asbuilt]; DROP VIEW pim.vw_AsBuiltSettings.
      - update pim.Settings ManagerAccess: the person running the install as the first SuperAdmin, bound to their Entra object id (from their own sign-in, only when no SuperAdmin exists; public SQL: step access, private SQL: the database job) + pim.Settings FirstAdminSeed; other -ManagerSuperAdmins are added by that person in Settings (Azure SQL) -- A new environment needs someone who can administer it, and only the person who installed it. Undo: Change the access in Settings > Manager access & roles.
      - create ONE secret pim-first-superadmin in the installation's own Key Vault (private SQL only; 48 hours; read and deleted by the database job's first run) and the Key Vault itself when missing (Key Vault) -- Hands the first SuperAdmin to the in-network database job without putting a person on the job's definition. Undo: Deleted by the database job; otherwise delete the secret.
      - grant the database job's identity (Azure RBAC): Key Vault Secrets Officer @ the one secret pim-first-superadmin only -- So the database job can read and delete that one secret. Undo: Removed (and read back) as soon as the secret is gone -- by the job, the installer or the updater.
      - update pim.Settings Alerting recipients when empty (step alerting; Set-PimAlertRecipients.ps1) (Azure SQL) -- Someone receives the alerts from day one. Undo: Edit them in Settings.
      - update pim.Settings License + InvardiaInstallKey (step licence, only with an enrollment; Set-PimLicense.ps1) (Azure SQL) -- Registers the licence the enrollment returned. Undo: Remove the licence in Settings > Licence.
      - create the deploy profile (parameters of a successful -Apply, never a secret) for Update-PimCommunity.ps1, in your profile folder (Local machine) -- So a later update can re-run exactly this deploy. Undo: Delete the profile file printed at the end.
    -WhatIf: Prints the ordered plan (every step: run, current, not applicable) and, under it, each change a step marked to run would make (object, permission, scope) -- for example '[infra] Microsoft Graph application permissions -> <engine job> identity (the engine set) @ tenant'. Plan-only reads only; -WhatIf wins over -Apply: no Invardia claim, no deploy identity, no firewall window, no step runs.
    Undo: Delete the resource group (export the database first), the Entra objects it created (engine app registration, the Manager's sign-in app, grp-pim-sql-admins, the members group), the role assignments at the tenant root management group, and the Exchange management role assignment, scope and mailbox. See each change's undo.
    PS 5.1-safe. Pure decision core: engine/_shared/PIM-DeployAll.ps1. Offline tests:
    tests/Test-PimDeployAll.ps1. Live deploy+validate against a test tenant = the release gate.

    PERMISSIONS (the full list, with scope, reason and undo, is on the documentation page and in Invoke-PimDeployAll.doc.json):
    The person (or deploy identity) running it needs: Owner (or Contributor + User Access Administrator) on the
    subscription; in Entra ID Privileged Role Administrator (Graph application permissions for the engine and Manager
    identities, the role-assignable SQL admin group) and Application Administrator (the engine and sign-in app
    registrations); Exchange Administrator only for the mail sender step; Owner / User Access Administrator at the tenant
    root management group for the engine's Reader there (otherwise a warning with the command for the right person).
    It creates: resource group, virtual network + subnet, container registry, Log Analytics workspace, Azure SQL server +
    database, managed identities, Container Apps environment, the Manager app, the tick / bootstrap / updater jobs, the
    engine app registration (unless -SkipAppReg), the Manager's sign-in app + members group, grp-pim-sql-admins.
    It grants: Microsoft Graph application permissions (engine set to the tick identity and the engine app; read-only set
    to the Manager identity; DelegatedPermissionGrant for the sign-in consent); AcrPull, Reader, Contributor (updater, on
    the resource group) and Reader at the tenant root (User Access Administrator only with
    -EngineAzureRootUserAccessAdmin); SQL: the least-privilege model (a signed access procedure; one role per component --
    pim_web, pim_engine, pim_updater + db_ddladmin; framework 12.23); Exchange scoped send right. The identity it runs
    SQL as leaves the SQL admin group again at the end (unless -KeepSetupIdentityInSqlAdminGroup).
    Logs: a transcript of the run in the temp folder (pim-manager-logs); its path is printed.

.LINK
    https://invardia.com/docs/pim/scripts/Invoke-PimDeployAll/
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    # 'hosted' (Container Apps + Azure SQL, the default) or 'git-pull' (a VM / local install). The older spelling of
    # 'hosted' is still accepted, unlisted, so every existing command line and deploy profile keeps working.
    [ArgumentCompleter({ param($c, $p, $w) @('hosted', 'git-pull') | Where-Object { $_ -like "$w*" } })]
    [ValidateScript({ if (@('hosted', 'git-pull', 'sync-automateit') -contains "$_") { $true } else { throw "-Source is 'hosted' or 'git-pull' (got '$_')." } })]
    [string]$Source = 'hosted',
    # s31: stand up the right TOPOLOGY for a deployment SCENARIO (S1..S6). When set, the scenario's
    # resolved update source + managed hosting drive the deploy path (overrides -Source); it is also
    # passed through to Invoke-PimUpdate so the from-master (S5/S6) downlink is honoured end-to-end.
    [ValidateSet('S1','S2','S3','S5','S6')][string]$Scenario,
    # The environment's deployment descriptor (bootstrap\platform-deploy.json). Optional and
    # non-breaking: without it this script behaves exactly as it did, which is what keeps every
    # environment deployed before the descriptor existed working (framework §5.4 -- descriptor
    # presence is the v2/v3 switch).
    # 🔒 THE CLI RULE (framework DEPLOY-2 §4): a deploy command line may carry only WHICH descriptor
    # and WHAT MODE -- never an infrastructure value. Adding a resource-naming parameter here
    # re-opens the second configuration surface the descriptor exists to close.
    [string]$Descriptor,
    [switch]$Apply,
    # Accept an image that changes the policy baseline (the code step refuses it otherwise). For ONE run, when the change
    # is intended -- passed to Invoke-PimUpdate. COMMUNITY-TEST-ENV G1.
    [switch]$AcceptBaselineChange,
    [switch]$ValidateOnly,
    # §100.41 (owner 2026-10-10): OUR dev / release gates from tests\live -- the hosted smoke (az-based) and the Pester
    # deploy-validation tests. OFF by default: a customer install never runs Pester or the az CLI; it gets the community
    # verify (REST: Manager up, page served, engine job present). Internal rebuilds pass -RunDevGates.
    [switch]$RunDevGates,   # 2026-10-10: also tells Update-PimContainers (PIM_DEPLOY_DEV_GATES) whether its GUI smoke may run

    # --- target tenant / subscription (no real ids baked in; pass your own) ---
    [string]$TenantId,
    [string]$SubscriptionId,

    # --- hosted infra targets (Setup-PimContainers) ---
    [string]$ResourceGroup,
    [string]$VnetName,
    [string]$VnetResourceGroup,
    [string]$AcrName,
    # --- COST SHAPE (ESTATE-04). These were MISSING, and their absence was expensive ---------
    # (§33.28, 2.4.373: Setup-PimContainers now defaults to 'cron' as well; its ManagerMinReplicas default is still 1.)
    # Setup-PimContainers defaulted to WorkerMode 'always-on' + ManagerMinReplicas 1: six apps at
    # ~3 vCPU / 6 GiB running 24/7, materially more per environment per month (never measured; do not quote a figure). This orchestrator could
    # not pass anything else, so "deploy everything" SILENTLY deployed the expensive shape --
    # including to a production tenant -- overriding the operator-approved on-demand design that
    # framework §10.0d records. Found 2026-08-09 while deploying PIM §34,
    # before the apply, by checking the SKUs rather than trusting the orchestrator.
    #
    # The defaults here are the APPROVED shape, not the historical one, because this script is the
    # "deploy everything" front door and a front door should not need expert flags to avoid a
    # $230/month surprise. Setup-PimContainers keeps its own default for direct callers.
    # Note §10.0d's conclusion explicitly: on-demand "is not a test-estate concession -- it is the
    # right shape for a paying customer too."
    [ValidateSet('always-on','cron')][string]$WorkerMode = 'cron',
    [int]$ManagerMinReplicas = 0,             # 0 = scale-to-zero; GUI cold-starts on first request
    # WEBAPP-ONDEMAND-1 point 2 (framework, owner 2026-11-29): the web app runs 24x7 (min replicas 1, tag invardia-webapp-alwayson
    # = true) instead of on demand (the default). Passed to Setup-PimContainers; the updater keeps it (WEBAPP-ALWAYSON-APPLY-1).
    [switch]$WebAppAlwaysOn,
    [string]$TickCron        = '*/5 * * * *', # UTC; the tick itself decides what is due
    # In cron mode this Job IS the workload -- the five worker apps do not exist. The infra
    # readiness probe therefore has to know its name (BUG-46), not just the Manager's.
    [string]$TickJobName     = 'ca-pim-tick',
    # 100.31 / framework 12.15: @{ Users; Groups; ServicePrincipals } already counted by the caller -- forwarded to
    # Setup-PimContainers, which otherwise counts the tenant itself (Graph $count) and sizes the tick for it.
    [hashtable]$TenantObjectCounts,
    # IMP-06a: UPN of the shared sender mailbox, forwarded to Setup-PimContainers so BOTH the
    # Manager and the tick Job get it. Optional -- an environment with no Exchange plan cannot
    # have one -- but its absence is REPORTED by Setup-PimContainers rather than left silent,
    # because an unset sender renders notification mail without sending it while account
    # creation and TAP minting still report success. Normally supplied by Initialize-PimMailSender.ps1.
    [string]$MailSender,
    [string]$EnvName        = 'cae-pim',
    [string]$Location       = 'westeurope',
    [string]$ImageRepo      = 'pim-manager',
    [string[]]$Apps         = # empty = DISCOVER (Update-PimContainers.ps1 enumerates the resource group).
    # The hard-coded six-app list was wrong for every real topology -- only ca-pim-manager
    # exists -- and it was copy-pasted into FOUR entry points, so fixing one changed nothing.
    @(),
    [string]$ManagerApp     = 'ca-pim-manager',
    # CR5 step 2 (framework §12.11c items 2-3, PIM 100.149): a NEW install takes the new names (ca-pim-web, ca-pim-engine,
    # caj-pim-updater; display names "PIM Manager ...") -- OFF by default (also $env:PIM_Setup_NewInstallNames = 1). Only
    # names the caller did not pass change. Azure cannot rename: a resource group that already runs PIM keeps the names it
    # has (decided from what is there, before any step), and an install made with the new names keeps them on a re-run.
    [switch]$NewInstallNames,
    [string]$ImageTag,

    # --- SQL ---
    [string]$SqlServerFqdn,
    [string]$SqlDatabase    = 'PimPlatform',
    [string]$SqlConnectionString,
    # The SQL Entra admin used ONLY to create the managed identity's contained DB user. The
    # orchestrator did not expose these at all, so the INFRA step died on "missing mandatory
    # parameters" before touching Azure -- the deploy-everything front door could not run the
    # deploy. Cert is the production form; secret remains for the estate's secret-auth tenants.
    [string]$SqlAdminClientId,
    [string]$SqlAdminClientSecret,
    [string]$SqlAdminCertThumbprint,
    # §64.7b -- support access to a customer store is DECLARED at deploy. Setup-PimContainers gained
    # these two, but this front door never exposed them, so a deploy through it could not declare it.
    [string]$SupportDbAppId    = "$($env:PIM_SUPPORT_DB_APPID)",
    [string]$SupportDbUserName = $(if ("$($env:PIM_SUPPORT_DB_USER)".Trim()) { "$($env:PIM_SUPPORT_DB_USER)".Trim() } else { 'PIM4EntraPS-Deploy' }),
    # 🔴 §34.2c -- THE DEPLOY IDENTITY FOR THE `az` DATA PLANE. Setup-PimContainers has always had
    # its own -AdminAppId/-AdminSecret sign-in (into an ISOLATED AZURE_CONFIG_DIR); this
    # orchestrator never passed them, so INFRA alone ran on whatever `az` context happened to be
    # active while every other step signs itself in. That is the BUG-23 class: a credential path
    # that succeeds while being wrong.
    # 🪤 MEASURED 2026-08-13 on the first real greenfield run: the ambient context was
    # **a DIFFERENT COMPANY's tenant** (it is regularly the default on this machine), and
    # the deploy stopped only because Setup-PimContainers refuses an unusable context. Without that
    # refusal it would have run against another company's tenant. These are CREDENTIALS, not
    # infrastructure values, so they do not belong in the descriptor and do not breach the
    # DEPLOY-2 §4 CLI rule -- secrets never travel in a config file.
    [string]$AdminAppId,
    [string]$AdminSecret,
    # SEC-11: the CERT form of the same deploy identity. The repo-root rule is "never use client
    # secrets", and every other setup script already takes a PEM -- so without this a cert-only
    # operator passed neither credential, the splat below stayed empty, and INFRA fell back to the
    # AMBIENT context: exactly the hole SS34.2c closed, still open for the identity shape this
    # project actually uses. A path is not a secret, so it could live in a descriptor; it stays on
    # the CLI beside its appid because splitting one credential across two surfaces invites the
    # half-configured deploy.
    [string]$AdminCertPem,
    # DATA-PIM-008 (a): the deploy identity's Key Vault certificate id (https://<vault>.vault.azure.net/certificates/<name>):
    # the key is non-exportable and never on this host -- Key Vault signs every client assertion, as YOUR setup sign-in.
    [string]$AdminKeyVaultCertId,
    # DATA-PIM-008 (a): with no -AdminAppId, the deploy identity is made with its certificate IN this vault (an existing
    # vault in the tenant; your sign-in needs Key Vault Certificates Officer + Crypto User on it). Without it the identity is
    # made as before (store certificate; its PEM now holds the certificate only).
    [string]$DeployKeyVaultName,
    # --- BUG-68: the PREREQ step's inputs -------------------------------------------------
    # New-PimHostingPrerequisites DERIVES every name from the estate token (the resource group,
    # vnet-pim-<t>, acrpim<t>, the SQL server, id-pim-<t>) while this orchestrator RECEIVES names
    # explicitly. That mismatch is dangerous, not cosmetic: a token whose derived names disagree
    # with -ResourceGroup/-AcrName would provision a COMPLETE set of resources that `infra` then
    # never looks at -- a silent split-brain deploy, and the most expensive kind of "success".
    # So the step DERIVES the names and REFUSES when they disagree (see the 'prereq' runner).
    [string]$PrereqToken,
    # Stable per-environment index -> address space ($AddressBase.<index*8>.0/21). Mandatory in
    # the prereq script because two environments sharing a CIDR is unrecoverable once peered.
    [int]$PrereqIndex = -1,
    [string]$PrereqAddressBase = '10.220',
    # §38.1a -- the network shape, for a customer who has their own IP plan and cannot be given a
    # /21 we picked for them. All optional: unset means the token/index-derived value, so the
    # estate and every existing environment are unchanged. The NAMES (-ResourceGroup, -AcrName,
    # -VnetName, -LogAnalyticsWorkspaceName, -SqlServerFqdn) are already parameters of this
    # orchestrator and are now forwarded to prereq instead of being re-derived there (§38.1b).
    [string]$PrereqSubnetName,
    [string]$PrereqVnetAddressPrefix,
    [string]$PrereqSubnetAddressPrefix,
    # The AcrPull identity the prereq step creates and INFRA consumes. Derived from the token by
    # the script; named here so the fact-probe can test the ROLE (BUG-42/46) rather than guess.
    [string]$PrereqIdentityName,
    # S5 managed tenants use the MASTER's store and must NOT get one of their own -- creating it
    # here would quietly turn S5 into S6 (the prereq script's own words).
    [switch]$PrereqSkipSql,
    # 'Proxy' for a firewalled environment: Azure SQL's default from inside Azure is 'Redirect',
    # which reconnects on 11000-11999 after the gateway handshake -- so a firewall allowing only
    # 1433 yields a connection that authenticates and then hangs. See New-PimHostingPrerequisites.
    [ValidateSet('Default','Proxy','Redirect')][string]$SqlConnectionPolicy = 'Default',
    # 🔑 DEFAULTS FROM -Exposure WHEN NOT GIVEN (operator rule, 2026-09-11): PREMIUM for internal,
    # BASIC for external. Basic and Standard registries have NO network controls at all -- no private
    # endpoint, no firewall rules -- so "registry with public access disabled" is a Premium-only
    # state. An INTERNAL deployment whose registry is Basic is publicly reachable in the one place
    # the whole design says it should not be, and the only way to deploy it into a tenant that
    # forbids that is a STANDING exemption. External has no such contradiction, and Basic is roughly
    # a tenth of the cost. Pass -AcrSku explicitly to override; the resolved value is printed.
    # 🪤 -AcrPublicAccess false means `az acr build` cannot run from outside the VNet.
    [ValidateSet('Basic','Standard','Premium')][string]$AcrSku,
    [ValidateSet('Default','true','false')][string]$AcrPublicAccess = 'Default',
    # A private endpoint cannot live in the ACA subnet (it is delegated to Microsoft.App), so an
    # internal-only design needs a second subnet. Required when -AcrPublicAccess false and the
    # subnet does not already exist -- never derived, because it is a range inside the customer's
    # own VNet. And the agent pool is what lets `az acr build` reach a private registry at all.
    [string]$PrivateEndpointSubnetName = 'pim-endpoints',
    [string]$PrivateEndpointSubnetAddressPrefix,
    [string]$AcrAgentPoolName,
    # SQL is PaaS: with no public endpoint it is reachable from NOWHERE until this exists. Defaults
    # ON for -Exposure internal, because an internal design with an unreachable database is not a
    # configuration anyone wants -- see the resolution below.
    [switch]$SqlPrivateEndpoint,
    # 🔴 THE POST-DEPLOY GUI SMOKE GATE, OPTED OUT OF. Read this before using it.
    # The gate opens the hosted Manager and asserts it actually WORKS (SQL render mode, tenant
    # cache, read-write, the right version). It is a release gate precisely because a Manager can
    # be "deployed" and inert, so a skip is NEVER a pass and this flag does not make one.
    # 🔑 THE ONE LEGITIMATE USE, and the reason this exists: an --internal-only environment has no
    # route or DNS from a deploy host outside its VNet, so the gate cannot run AT ALL --
    #     the Container Apps environment is VNet-INTERNAL and '<app>.<env>.azurecontainerapps.io'
    #     does not resolve from this host
    # That is not a broken Manager, and it is not something the gate can be given inputs to fix. A
    # gate that structurally cannot run must be opted out of deliberately and LOUDLY, rather than
    # left to fail every deploy until someone starts ignoring it -- which is how a real red gets
    # missed (measured today: an already-red gate could not report a new defect it would have
    # caught). Verify such an environment from inside the VNet, or in a browser from a peered
    # client, and say so in the deployment record.
    [switch]$SkipHostedSmoke,
    # 🔑 ONE GATE LIST, BOTH PATHS. A disabled gate makes the engine a no-op that logs ok=True, so
    # this is the difference between "deployed" and "running" -- and there are now two places that
    # apply it: Set-PimFeatureBaseline from the deploy host (public SQL) and the in-cloud bootstrap
    # job (private SQL, where this host has no route). Letting each default independently is how the
    # two topologies quietly end up with different features on. Defaults match
    # Set-PimFeatureBaseline's own so nothing changes for an existing environment.
    [string[]]$FeatureGates        = @('scheduler.jobs','alerting.email','msp.downlink'),
    [string[]]$FeatureGatesDisable = @(),
    # A genuine VM install (no ACA). Only needed to override the "-Scenario means Container Apps"
    # rule above -- every S1..S6 scenario in the estate is a Container Apps deployment.
    [switch]$NotHosted,
    # The user-assigned identity that holds AcrPull, created by New-PimHostingPrerequisites as
    # 'id-pim-pull' (NAMING-PROGRAMME-1, 2026-12-12; an installation made earlier: 'id-pim-<token>'). Setup-PimContainers refuses to create apps without it (the alternative is
    # enabling the ACR admin account, which this design deliberately does not do -- BUG-42 was apps
    # attached to a user identity but told to pull with the SYSTEM one). The orchestrator could not
    # pass it, so INFRA failed after creating the ACA environment: a half-built environment.
    [string]$RegistryIdentityResourceId,
    # BUG-37. Setup-PimContainers only hands ACA an existing workspace when it is TOLD which one;
    # the parameter defaults to empty and the orchestrator never passed it, so ACA generated its own
    # and every log went there while law-pim-<token> sat empty and billed. The fix existed and was
    # simply unreachable from the front door -- reproduced live on the internal environment 2026-08-09, which is the
    # confirmation §33.10 was waiting for.
    [string]$LogAnalyticsWorkspaceName,
    [string]$LogAnalyticsResourceGroup,

    # --- REACHABILITY + AZURE SIGHT (BUG-49 / BUG-51) -------------------------
    # These were the two things "deploy everything" did NOT deploy, and both are invisible to
    # every resource-level check. `New-PimHostingPrerequisites` creates an ISOLATED spoke VNet
    # and this orchestrator never peered it, never passed -DnsServer, and never granted the
    # workload identities any ARM rights. The result, measured on a production tenant: a Manager
    # with no route from anywhere, an FQDN that resolved nowhere, and a tick reporting
    # azure-scopes=0 -- with a green deploy summary over all of it. At 25 tenants that is 25
    # deployed, healthy-looking, unreachable, Azure-blind environments.
    # They are parameters rather than defaults because only the caller knows which VNet its
    # clients live on; but their ABSENCE is now WARNED about, not passed over.
    # §38.2a -- forwarded to Setup-PimContainers. A ValidateSet STRING, not [bool]: the onboarding
    # driver invokes this script with `pwsh -File`, which stringifies every argument, so a [bool]
    # parameter cannot bind across that boundary at all ("Cannot convert value System.String to
    # type System.Boolean"). Default 'internal' = today's behaviour for every environment sync
    # reaches. IMMUTABLE once the environment exists -- see Setup-PimContainers' env-create note.
    # §38.2b -- default external (operator, 2026-09-10). An internal-only environment cannot be
    # reached to TEST it, and cannot be opened afterwards: the setting is immutable. Built
    # external, the Manager can still be locked down with one reversible `ingress update`.
    [ValidateSet('internal','external')][string]$Exposure = 'external',
    # 71.40 -- forwarded to Setup-PimContainers for the MANAGER: the managing tenant signing key id(s) it pins and the plain URL
    # the managing tenant publishes the signed bundle to (its Downlink view verifies against them). Validated there.
    [string[]]$BaselineTrustedKeys = @(),
    [string]$BaselineDocUrl,
    [string]$HubVnetName,
    [string]$HubVnetResourceGroup,
    [string]$HubVnetSubscriptionId,
    [string]$PrivateDnsResourceGroup,
    [switch]$SkipPrivateDns,
    # Create everything reachability needs EXCEPT the peering itself, which the customer makes with
    # their own naming standard. The hub is still named, so the private DNS zone is created and
    # linked -- omitting the hub entirely would lose that too. See Setup-PimContainers -SkipPeering.
    [switch]$SkipPeering,
    # PRIVATE NETWORK (framework INSTALL-1 item 5; both inert unless given): the customer's CENTRAL
    # privatelink zones (a resource group id, any subscription) -- USED by the prereq step, never created or written (no zone,
    # no virtual network link); and -SkipZoneLinkToHub: the hub stays named (the peering hand-off) but the environment's
    # private zone is linked to the spoke only (the install's -LinkZonesToHub is off by default).
    [string]$PrivateDnsZonesResourceGroupId,
    [switch]$SkipZoneLinkToHub,
    # PRIVATE NETWORK, Invardia's decisions 2026-11-02 (all inert unless given):
    #   -SqlPublicAccessDisabled  with the SQL private endpoint: the server is created with NO public endpoint and no firewall
    #                             rule is written (prereq); the setup-host window never applies to it (already true for a
    #                             private endpoint)
    #   -LinkZonesToHub           the install's own privatelink zones are linked to the hub too (prereq), not only the
    #                             Container Apps environment's zone (infra) -- never the customer's central zones
    #   -PeeringAllOrNothing      the peering checks the rights on BOTH VNets before any write and never leaves half a
    #                             peering (Set-PimVnetPeering -AllOrNothing)
    [switch]$SqlPublicAccessDisabled,
    [switch]$LinkZonesToHub,
    [switch]$PeeringAllOrNothing,
    # framework installer rule 11d (2026-11-04), forwarded to the prereq step (inert unless given): the customer's internal
    # ranges + the hub firewall's private IP -> the return route rt-pim on the apps subnet (VirtualAppliance, BGP off, read
    # back). -ReturnRouteHandOffOnly: the VNet is the customer's own -- nothing is written there, the route is on the hand-off.
    [string[]]$InternalRanges = @(),
    [string]$FirewallIp = '',
    [switch]$ReturnRouteHandOffOnly,
    # §52.1. Forwarded to INFRA, which grants this environment network access to the SQL server
    # (subnet service endpoint + VNet rule, Azure-services firewall rule verified). Skip ONLY for
    # a private-endpoint store: without one of those paths the Manager starts, is refused by SQL,
    # and dies before it can serve -- which is exactly how the first go-live ended.
    [switch]$SkipSqlNetworkAccess,
    # The store can live in ANOTHER SUBSCRIPTION (operator, 2026-09-09) -- a central/shared SQL
    # server is a supported topology. The step searches every subscription the deploy identity can
    # read, so this is only needed when the server's subscription is not in that list.
    [string]$SqlSubscriptionId,
    # AD/on-prem DNS (a domain-joined client resolving via AD DNS does NOT see an Azure private
    # zone unless its DNS forwards to 168.63.129.16 -- so this is the second, independent path).
    [string]$DnsServer,
    [string[]]$AzureRbacRoles = @('Reader'),
    [string]$AzureRbacManagementGroupId,
    [switch]$SkipAzureRbac,
    [switch]$RequireAzureRbac,
    # PERMISSIONS-FEATURE-GRANTS-1: the feature catalog keys that are ON (forwarded to Setup-PimContainers -EnabledFeatures);
    # empty (default, a new install) = the engine's FEATURE Graph rights (connectors.workload) are not granted.
    [string[]]$EnabledFeatures = @(),
    # §97 (owner 2026-10-08): the engine gets Reader at the tenant root by default (Setup-PimContainers); User Access
    # Administrator there is opt-in (SEC-34) -- this switch forwards that choice.
    [switch]$EngineAzureRootUserAccessAdmin,
    [switch]$SkipEngineAzureRootAccess,

    # --- engine identity: deploy-validation tests AND (IMP-08) the containers' Graph auth ---
    # These are now forwarded to Setup-PimContainers as well. Without them the hosted engine falls
    # back to the container's managed identity, which is created for SQL and holds NO Graph
    # app-roles, so every Graph call returns 403 Authorization_RequestDenied and the environment
    # provisions nothing while looking perfectly deployed.
    # Certificate preferred, client secret as fallback (operator, 2026-08-12).
    # 🔴 §57 -- WHO CAN ADMINISTER THIS ENVIRONMENT ONCE IT EXISTS.
    # A hosted Manager FAILS CLOSED: an identity in neither SQL (pim.Settings ManagerAccess) nor
    # the env vars is a Reader. Nothing in the deploy ever wrote a SuperAdmin, so a freshly-built
    # environment had nobody who could save a change -- measured at a live customer as "now noone
    # can make changes to whole platform". Comma-separated UPNs; each becomes a SuperAdmin.
    # 🔒 Written to SQL, so it survives a CSV import: the import writes pim.Rows, and its only
    # touch on Settings adds keys that are not already there.
    [string]$ManagerSuperAdmins = "$($env:PIM_MANAGER_SUPERADMINS)",
    # FIRST-SUPERADMIN-1 (Support-app install, Invardia 2026-11-20): the CUSTOMER's named administrator -- a lookup KEY, never
    # the binding. Used ONLY when this deploy runs as the Invardia Support app (no person): resolved in this tenant's
    # directory (Member + enabled) and THAT object id becomes the first SuperAdmin through the same one-time hand-over.
    # A person's own deploy ignores it (said); a failed lookup seeds nobody (said).
    [string]$FirstSuperAdminUpn = '',
    # FIRST-SUPERADMIN-1 (Invardia 2026-11-20): the install's OWN Key Vault, where a private install's first-SuperAdmin secret
    # goes (forwarded to Setup-PimContainers; blank = kv-pim-<token>). The first SuperAdmin is the person who RUNS this deploy
    # (the oid of its own sign-in token); -ManagerSuperAdmins names others, who are added by that person in Manager > Settings.
    [string]$KeyVaultName = '',
    # The runtime (engine) identity: the containers' managed identity, or an SPN with a CERTIFICATE. 🔒 IDENTITY-TIERS-1 /
    # SUPPORT-APP-1 (3.1.91): -EngineClientSecret was REMOVED -- the runtime refuses a client secret; a secret stays only on
    # the setup sign-in (-AdminAppId + -AdminSecret, the Invardia Support app).
    [string]$EngineClientId,
    [string]$EngineCertThumbprint,
    # ---- what the post-deploy GUI gate needs in order to actually SEE anything -------------
    # Not infrastructure values (DEPLOY-2 §4): these are inputs to the VERIFICATION, and without
    # them the gate self-skips its two most important layers and still exits 0. Defaulted from the
    # same env vars the smoke itself reads, so an operator who exports them once gets a gate that
    # can see, whichever entry point they run.
    [string]$LogAnalyticsWorkspaceId = "$($env:PIM_HOSTED_LA_WORKSPACE)",   # boot-log evidence: render mode SQL vs static
    [string]$EasyAuthAudience        = "$($env:PIM_HOSTED_EASYAUTH_AUD)",   # live HTTP against the served page
    # Front Easy Auth with an app registration you already control. Empty = the deploy creates one
    # (a PRODUCT-named registration in the customer's own tenant), which is the normal case.
    [string]$EasyAuthClientId,
    # §48.1 -- WHO may sign in. Easy Auth alone only proves the caller holds an account in this
    # tenant; on a console that mints TAPs and grants tier-0 roles that is not the question. Given
    # UPNs/groups, the deploy switches the enterprise application to assignment-required and
    # assigns them. Empty leaves it open to the whole tenant, and says so as a warning.
    [string[]]$EasyAuthAllowedPrincipals = @(),
    # 🔴 SEC-44 -- the other explicit answer: every MEMBER account in the tenant, never a guest (a dynamic
    # members-only group, assigned with assignment required -- see Set-PimManagerEasyAuth). A NEW
    # environment with neither this nor -EasyAuthAllowedPrincipals is REFUSED before anything is created.
    [switch]$EasyAuthAllowAllTenantUsers,
    # 🔴 IMP-49 t -- THE SETUP-HOST FIREWALL WINDOW. Host-side SQL steps (schema, grants, feature
    # gates, access) connect from THIS host, so the store must admit its public IP while they run
    # ('AllowSetupHost'). That rule used to be created by prereq and left STANDING forever. Now this run
    # removes the rule at its end when THIS run created it (or opened it); a rule that was already there
    # when the run started belongs to someone else's window and is left alone.
    # -KeepSetupHostRule: for an orchestrator that owns the window itself and closes it later
    # (the MSP build's sqlopen/sqlclose). -SetupHostIp: this host's public IP, so no external lookup
    # is made at all; without it the IP is read from https://api.ipify.org (a third-party service).
    [switch]$KeepSetupHostRule,
    [string]$SetupHostIp,
    # PIM 100.156 B (framework 12.23 P5 "setup identities only for the length of an install, removed after"): at the end of
    # the run the identity this deploy ran SQL as (the signed-in person, or the SQL admin application) leaves the SQL admin
    # group again -- read back; never when it is the server's Entra admin itself (then it is reported). The next run makes
    # it a member again before its first SQL step. -KeepSetupIdentityInSqlAdminGroup: for a caller that still needs SQL
    # after this script and releases it itself (the guided install, Install-PimManager, after its licence / support steps).
    [switch]$KeepSetupIdentityInSqlAdminGroup,
    # SQLADMIN-SUPPORT-NEVER-1 review 1: the CALLER (the guided install, the MSP build) runs the Support-app SQL admin group cleanup
    # and its marker itself -- without it, a deploy run as the Invardia Support app owns that cleanup
    [switch]$CallerOwnsSupportCleanup,
    # §53 -- the nightly updater installed by the `updater` step.
    [string]$UpdateJobName  = 'ca-pim-update',
    [string]$UpdateCron     = '0 3 * * *',   # UTC; stagger across an estate so 100 do not roll at once
    # §55 -- WHERE THIS ENVIRONMENT FETCHES SOURCE, so it can build its own images and never need a
    # build host. A template with {version} in it; the approved version is substituted at run time.
    # (Once produced by Publish-PimSourceArchive.ps1, deleted 3.1.93: UPDATE-SIGNED-ONLY-1.) Without it a fresh install gets an
    # updater that can only ROLL, which means that customer needs someone else to build for it
    # forever -- so pass it on every real deployment. Falls back to $env:PIM_UPDATE_SOURCE_URL so an
    # estate can set it once for the whole run rather than on every command line.
    [string]$UpdateSourceUrlTemplate = "$($env:PIM_UPDATE_SOURCE_URL)",
    # 2026-09-13 -- THE UPDATE RING the environment's updater follows (channel.json beside the source
    # archives). A NEW updater without -UpdateRing gets ring 3 (framework INSTALL-1 point 4, 2026-12-06).
    # Internal and test environments pass -UpdateRing 0-2 explicitly. Not passing it on a REDEPLOY keeps the ring
    # the updater already has (never a silent promote/demote). A ring REQUIRES a source: without
    # -UpdateSourceUrlTemplate / $env:PIM_UPDATE_SOURCE_URL (or one already on the job) the updater
    # step REFUSES instead of installing an updater that would ignore its ring.
    [ValidateRange(0,3)][int]$UpdateRing = 3,
    # §95.4 (2026-10-06) -- WHERE PRO UPDATES COME FROM. 'Invardia' = signed manifests + archives from Invardia for this
    # environment's ring (the install key is claimed by the engine once the Pro licence is in). Forwarded to
    # Deploy-PimUpdateJob; empty keeps whatever the job already carries. UPDATE-SIGNED-ONLY-1 (owner 2026-11-24): the unsigned
    # 'pim-src' choice was removed -- only the signed Invardia sources (Pro / Community) remain.
    [ValidateSet('', 'Invardia', 'InvardiaCommunity')][string]$UpdateSource = '',
    # The HOST-SIDE ring gate (Update-PimContainers / Setup-PimContainers) refuses to roll an
    # environment to a version its ring does not approve. This is the only way past it, and it is
    # printed and audited. -Reason is mandatory with it.
    [switch]$OverrideRingGate,
    [string]$Reason,
    [switch]$SkipUpdater,                    # leaves the environment with NO unattended update path
    # SEC-PATCH-PIPELINE-1 (3.1.70): the separate image-only security job caj-pim-secupdate (cron 7,22,37,52).
    # 3.1.72 K5 (owner 2026-11-27: "it must run in azure" / "no local scripts or jobs"): ON BY DEFAULT -- the updater creates it
    # in Azure on its first run. This switch is kept only so older command lines still work; it changes nothing.
    # ⛔ SUPERSEDED (K5): "OFF by default; only with this switch the setup ran Deploy-PimSecUpdateJob.ps1 -Enable".
    # ⛔ SUPERSEDED 2026-11-27 (SEC-PATCH-PIPELINE-1 pt 8, owner via Invardia "and dont run except when needed"): K5's "ON BY DEFAULT". There is
    # NO separate job: the updater applies security image releases in its 15-minute check. The switch still changes nothing.
    [switch]$SecUpdateJob,
    # MAIL-SKIP (owner 2026-10-31, a customer install): the 'mailsender' step does nothing -- no mailbox, no Exchange role activated for
    # the deploying identity. The tenant's Exchange admin runs Initialize-PimMailSender (browser sign-in) afterwards.
    [switch]$SkipMailSender,
    [string]$DeployMarker   = 'PIMCOREENGINE-',

    # --- app-registration installer passthrough ---
    [string]$EngineAppDisplayName = 'PIM4EntraPS Engine',

    # --- verify knobs ---
    [switch]$SkipVerify,                     # opt out of step 5 entirely (NOT recommended)
    # The engine app-registration is frequently provisioned OUT OF BAND -- by a directory admin, or
    # (the internal tenant) years before this orchestrator existed. The deploying identity then usually
    # has Azure rights but NO Graph rights, and Test-EngineAppRegPresent returns $null meaning
    # "cannot determine", which the plan fail-safes to NEEDED. The step then tries to CREATE an app
    # that already exists and dies with Authorization_RequestDenied -- taking the whole deploy with
    # it at step 1, even though every remaining step would have succeeded. Observed 2026-08-09
    # deploying PIM §34 with an SPN that is Owner at the tenant root management group: Owner is
    # Azure control plane and grants nothing in Graph (the exact inverse of the "Global Admin grants
    # nothing in Azure" lesson in framework §10.0b).
    [switch]$SkipAppReg,

    # 71.18 (Friday build audit, 2026-09-15): the private-store bootstrap job's name. It was USED (infra probe, the
    # updater hand-off and the access step) but never DECLARED, so it was always empty: on private SQL the access step
    # asked `az containerapp job show -n ''` and reported a failure for a job that existed. Same default as
    # Setup-PimContainers.ps1, which creates it.
    [string]$DbInitJobName = 'ca-pim-dbinit',

    # 71.18: forwarded to the prerequisites' SQL admin group step (they were not, so the group never got the
    # Invardia Support app and a non-default group name was ignored).
    [string]$SqlAdminGroupName = 'grp-pim-sql-admins',
    # The Invardia Support app's application id. The old name -TroubleshootingAppId still binds.
    [Alias('TroubleshootingAppId')][string]$SupportAppId,

    # 71.33 -- DEPLOY AS THE SIGNED-IN az USER (a customer administrator), not as a deploy application. No deploy
    # identity is created, no PEM exists, no SQL admin application is used: every sub-step runs as the signed-in user,
    # who is made a member of the SQL admin group before any SQL is touched. Refused together with any -Admin*/-SqlAdmin*
    # credential (one identity per deploy). The user must be a USER in -TenantId for -SubscriptionId (asserted).
    [switch]$UseSignedInAccount,

    # §94 SEVERAL ENVIRONMENTS IN ONE TENANT (operator 2026-10-03: r1-pro / r1-com-ca / r1-com-vm beside the
    # existing internal one). Every Entra object the deploy finds-or-creates is otherwise a TENANT singleton:
    # the Manager's Easy Auth app is keyed on api://<tenant>/pim4entraps-manager, so a second environment
    # ADOPTED the first one's app and rewrote its redirect URIs and assignments. A label makes each of them
    # per environment: app 'PIM4EntraPS Manager (<label>)' keyed on api://<tenant>/pim4entraps-manager-<label>
    # (no legacy-name adoption), its members group, the SQL admin group, the engine app name. Empty = unchanged.
    [ValidatePattern('^$|^[a-z0-9][a-z0-9-]{0,19}$')][string]$EnvLabel = '',

    # --- TEST seam: inject the per-step runner so the whole flow is offline-testable ---
    [scriptblock]$StepRunner,

    # --- guided install (§95.2): a per-step event callback, see .PARAMETER OnStep ---
    [scriptblock]$OnStep,

    # --- INSTALL-HARDEN-1 (PIM §99, owner 2026-10-08) ---
    # Who gets the alerts ('alerting' step): these addresses, else the -ManagerSuperAdmins' mailboxes. A non-empty stored
    # list is never overwritten.
    [string[]]$AlertRecipients = @(),
    # The END-OF-INSTALL VERIFY ('verify-install', the last step) is skipped only by a caller that runs its own (the MSP
    # build and the guided install do, after the steps they add -- the licence, the support access, the managing tenant).
    [switch]$SkipInstallVerify,
    # The licence line of the verify is REQUIRED (Pro / trial / MSP). Default: required when the updates come from Invardia.
    [switch]$LicenceExpected,
    # Support-app install tracking (§99 "Support-app installs report their steps to Invardia"): each step is posted to
    # Invardia with this token (or $env:INVARDIA_INSTALL_TOKEN). Best effort -- a failed post never fails the deploy.
    [string]$InvardiaInstallToken = '',
    [string]$InvardiaInstallEventsUrl = 'https://invardia.com/api/install/events',
    [scriptblock]$InvardiaInstallHttp,
    # --- framework 8.6 "SINGLE-TENANT enrollment too" (PIM 99, owner 2026-10-08) ---
    # An Invardia ENROLLMENT KEY (ek-...): with -Apply the deploy CLAIMS this tenant FIRST (before anything is touched) --
    # Invardia creates the environment under the customer and signs its licence (asynchronously; asked again until ready,
    # at most -EnrollmentTimeoutSeconds) -- and the 'licence' step (after 'features') registers that licence and stores
    # the install key of the LAST claim (every claim issues a new one). A key for a MANAGED tenant (the answer carries a
    # managing block) is refused: that is Invoke-PimMspBuild -Role Slave. The key is a bearer secret: sent only in the
    # claim, never printed (only masked), logged, saved in the deploy profile or passed to a step. Without it: no change.
    [string]$EnrollmentKey,
    [string]$InvardiaBaseUrl = "$($env:PIM_INVARDIA_BASE_URL)",
    # TEST seams: param($method, $url, $body, $headers) -> @{ status; body } and param($seconds), as in Invoke-PimMspBuild.
    [scriptblock]$EnrollmentHttp,
    [scriptblock]$EnrollmentSleep,
    [int]$EnrollmentTimeoutSeconds = 900
)

#requires -Version 5.1
# BRAND-SOURCE-1: -Source normalised ONCE, here, before anything reads it. The customer-facing value is 'hosted'; the
# internal libraries (Get-PimDeployAllPlan, Get-PimUpdateSourceProfile, Invoke-PimUpdate, Build-PimManagerImage) know the
# hosted path by its internal value 'sync-automateit', which also stays accepted on the command line as a silent synonym.
# Everything below compares the internal value; $script:PimDeploySourceLabel is what the run prints. The bound value is
# rewritten too, so the deploy profile (taken from $PSBoundParameters below) holds the internal value an older release
# replaying that profile still binds.
$script:PimDeploySourceLabel = if (@('hosted', 'sync-automateit') -contains "$Source") { 'hosted' } else { "$Source" }
if ("$Source" -eq 'hosted') { $Source = 'sync-automateit' }
if ($PSBoundParameters.ContainsKey('Source')) { $PSBoundParameters['Source'] = $Source }
# customer installs (no -RunDevGates) never run the dev-only GUI smoke in the code step (Update-PimContainers reads this)
$env:PIM_DEPLOY_DEV_GATES = $(if ($RunDevGates) { '1' } else { '0' })

$ErrorActionPreference = 'Stop'
# FOLDER-CHECKED-1 (decided by Invardia 2026-12-29): nothing is installed from a folder that was not checked against what Invardia
# signed. Checked again here, before any other file of the folder is loaded, and then Invardia is asked whether it still offers this
# release (Test-PimReleaseNow). The plan (no -Apply, -WhatIf) and -ValidateOnly go on.
if ($Apply -and -not $WhatIfPreference -and -not $ValidateOnly) {
    function Get-PimDeployReleaseNow {
        # the deploy identity this run was given, if any, is also the one that asks
        $c = @{}
        if (-not $UseSignedInAccount -and "$AdminAppId".Trim()) {
            if ("$AdminKeyVaultCertId".Trim()) { $c = @{ ClientId = "$AdminAppId".Trim(); KeyVaultCertificateId = "$AdminKeyVaultCertId".Trim() } }
            elseif ("$AdminCertPem".Trim()) { $c = @{ ClientId = "$AdminAppId".Trim(); CertificatePem = "$AdminCertPem".Trim() } }
            elseif ("$AdminSecret".Trim()) { $c = @{ ClientId = "$AdminAppId".Trim(); ClientSecret = "$AdminSecret" } }
        }
        . (Join-Path $PSScriptRoot '_PimReleaseNow.ps1')
        return (Test-PimReleaseNow -Checked $pimChecked -TenantId "$TenantId" -Credential $c)
    }
    $pimTree = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $pimTree 'engine/_shared/InvardiaUpdate.verify.ps1')
    . (Join-Path $pimTree 'engine/_shared/PIM-CheckedRelease.ps1')
    $pimChecked = Test-PimCheckedRelease -Root $pimTree
    if ($pimChecked.ok) {
        $pimNow = Get-PimDeployReleaseNow
        # a tenant Invardia does not know yet, with an enrollment key: asked again right after the claim, before anything is made here
        $pimAskAfterClaim = [bool]($pimNow.unknownTenant -and "$EnrollmentKey".Trim())
        if (-not $pimAskAfterClaim) { $pimChecked = $pimNow }
    }
    if (-not $pimChecked.ok) {
        . (Join-Path $PSScriptRoot '_PimScriptDoc.ps1')
        Write-PimNotCheckedLines -Root $pimTree -Reason $pimChecked.reason -Asked:([bool]$pimChecked.asked) -Edition $(if ("$UpdateSource" -eq 'invardia' -or $pimChecked.kind -eq 'code') { 'Pro' } else { 'Community' })
        Write-Host "To update an installation that is there already, this command downloads the release, checks it and installs it: $(Join-Path $PSScriptRoot 'Update-PimCommunity.ps1') -Apply"
        throw "Nothing was installed: $(if ($pimChecked.asked) { $pimChecked.reason } else { "the folder '$pimTree' was not checked ($($pimChecked.reason))" })"
    }
}
# framework 12.7: the Documentation line first, and a transcript of the run -- stopped by the file-scope finally at the end
# of this script on every exit (the plan-only return, the refused enrollment, the trap's rethrow, the final exit), and by
# the PowerShell.Exiting event on an interrupt.
. (Join-Path $PSScriptRoot '_PimScriptDoc.ps1')
. (Join-Path $PSScriptRoot '_PimSignInIdentity.ps1')   # IDENTITY-MOVE-1: the identity an app / job signs in as
$null = Start-PimScriptRun -Script 'Invoke-PimDeployAll'
try {

# =================================================================================================
# BUG-162 (rehearsal master dp998, 2026-09-17) -- $PSBoundParameters IS PER FUNCTION, NOT PER SCRIPT,
# AND THE UPDATE RING WAS DECIDED INSIDE A FUNCTION.
#
# The 'updater' step lives in Invoke-DefaultStepRunner, a function with param($Key,$Ctx). Its test
#     if ($PSBoundParameters.ContainsKey('UpdateRing')) { $upArgs['UpdateRing'] = $UpdateRing }
# therefore asked whether -UpdateRing was passed TO THAT FUNCTION -- which it never is, because the
# function takes Key and Ctx. The answer was ALWAYS false. $UpdateRing itself resolved fine (a script
# variable is visible in the function), so the value was right there and simply never forwarded:
# Deploy-PimUpdateJob ran with its own default and the environment came up on ring 2.
#
# MEASURED: dp998-master.json carries "updater": { "ring": 1 }, PIM-MspBuild forwarded UpdateRing = 1,
# and the deployed ca-pim-update carried PIM_UPDATE_RING=2. That ring then approved 2.4.324 against an
# environment built at 2.4.366, and the nightly updater rolled all five containers 42 versions
# BACKWARD -- which removed publish-job-entry.ps1 and stopped the managing tenant publishing.
#
# So the question is answered ONCE, HERE, at script scope, where $PSBoundParameters means what the
# caller passed. Every later use reads this variable. A ring that was not passed keeps whatever ring
# the updater already carries, and a NEW updater gets the documented default (-UpdateRing's own
# default, stated on screen by Deploy-PimUpdateJob -- never silently).
$script:PimDeployRingExplicit = $PSBoundParameters.ContainsKey('UpdateRing')
# §94: a label renames the tenant singletons -- only those the caller did not name explicitly (script scope, BUG-162).
# The SQL admin group is deliberately NOT one of them (operator 2026-10-03, framework §5.5: "one group per app"): every
# PIM store in a tenant is administered by the same identities, so all of them share grp-pim-sql-admins, as SI's do
# grp-si-sql-admins. Pass -SqlAdminGroupName to give one environment different admins.
if ("$EnvLabel".Trim()) {
    if (-not $PSBoundParameters.ContainsKey('EngineAppDisplayName')) { $EngineAppDisplayName = "PIM4EntraPS Engine ($EnvLabel)" }
}
# The deploy profile (Update-PimCommunity.ps1) is taken from the same script-scope $PSBoundParameters, for the same reason.
$script:PimDeployBound = @{} + $PSBoundParameters
# framework 8.6: the enrollment key is taken into ONE variable and out of everything that is saved or replayed (the deploy
# profile Update-PimCommunity re-runs must never claim again -- a claim issues a new install key).
$script:PimEnrolKey = "$EnrollmentKey".Trim(); $EnrollmentKey = ''
foreach ($k in 'EnrollmentKey', 'EnrollmentHttp', 'EnrollmentSleep', 'EnrollmentTimeoutSeconds', 'InvardiaBaseUrl') { [void]$script:PimDeployBound.Remove($k) }
$script:PimEnrolling = [bool]$script:PimEnrolKey
$script:PimEnrollDir = ''
$script:PimEnrollResult = $null
# §99 install tracking: an UNPASSED token comes from the session ($env:INVARDIA_INSTALL_TOKEN, set by the Support-app runner);
# an explicitly EMPTY one (the guided install -- Invardia's bootstrap posts itself -- and the MSP build's hosting step, whose
# own loop posts) stays empty, so no step is ever posted twice.
if (-not $PSBoundParameters.ContainsKey('InvardiaInstallToken')) { $InvardiaInstallToken = "$($env:INVARDIA_INSTALL_TOKEN)".Trim() }
$script:PimMailDeferredReason = ''

# An array cannot cross `pwsh -File` (the S1 driver and the MSP build call this script that way), so
# callers pass one comma-separated string -- which binds as ONE element. Split it here, once.
$EasyAuthAllowedPrincipals = @(@($EasyAuthAllowedPrincipals) | ForEach-Object { "$_" -split '[,;]' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })

# =================================================================================================
# 🔴 DO NOT LEAVE THE OPERATOR'S az SESSION POINTING AT A SERVICE PRINCIPAL.
#
# The step scripts are invoked with `&`, which runs them IN THIS PROCESS -- and this script is
# normally run straight from the operator's own shell. Setup-PimContainers and
# Build-PimManagerImage each set $env:AZURE_CONFIG_DIR to an isolated per-registry profile and sign
# in there as the deploy SPN. That isolation is right, but nothing ever put the variable back, so
# the setting LEAKED into the caller's shell and survived the run.
#
# MEASURED at a customer 2026-09-11, as two symptoms that did not look related: after a failed run
# the operator had to sign in again (their shell was now reading the SPN's profile directory), and
# a later run then failed with "Insufficient privileges to complete the operation" because that SPN
# holds Owner on the SUBSCRIPTION and nothing in Graph. Both were this one leak.
#
# Captured here and restored on EVERY exit -- success, throw, or Ctrl-C.
$script:PimCallerAzureConfigDir    = $env:AZURE_CONFIG_DIR
$script:PimCallerAzureConfigDirSet = [bool]$env:AZURE_CONFIG_DIR
function Restore-PimCallerAzContext {
    if ($script:PimCallerAzureConfigDirSet) { $env:AZURE_CONFIG_DIR = $script:PimCallerAzureConfigDir }
    elseif (Test-Path Env:\AZURE_CONFIG_DIR) { Remove-Item Env:\AZURE_CONFIG_DIR -ErrorAction SilentlyContinue }
}

# DATA-PIM-008: the PEM New-PimDeployIdentity writes holds ONLY THE CERTIFICATE, no private key (the key stays in the store,
# or in Key Vault, where there is no PEM at all). The steps read it to learn the thumbprint. It can be written again from the
# store in a second, so the one this run made is still overwritten and removed on the way out.
# A -AdminCertPem the CALLER supplied is never touched: that is their file, not ours.
$script:PimEphemeralPem = $null
function Clear-PimEphemeralPem {
    # framework 8.6: the enrollment's per-run directory (the claimed licence + install key) goes with the PEM, on every exit.
    if ($script:PimEnrollDir) {
        if (Get-Command Remove-PimEnrollmentRunDirectory -ErrorAction SilentlyContinue) { Remove-PimEnrollmentRunDirectory -Path $script:PimEnrollDir }
        else { Remove-Item -LiteralPath $script:PimEnrollDir -Recurse -Force -ErrorAction SilentlyContinue }
        $script:PimEnrollDir = ''
    }
    if (-not $script:PimEphemeralPem) { return }
    if (Test-Path -LiteralPath $script:PimEphemeralPem) {
        try {
            # Overwrite before unlinking: deleting a file leaves the bytes on disk until they are reused.
            $len = (Get-Item -LiteralPath $script:PimEphemeralPem).Length
            if ($len -gt 0) {
                $junk = [byte[]]::new($len)
                [System.Security.Cryptography.RandomNumberGenerator]::Fill($junk)
                [System.IO.File]::WriteAllBytes($script:PimEphemeralPem, $junk)
            }
        } catch { }
        Remove-Item -LiteralPath $script:PimEphemeralPem -Force -ErrorAction SilentlyContinue
    }
    $script:PimEphemeralPem = $null
}
# Covers the paths a try/finally around the body would miss: a throw from a nested step, and the
# operator interrupting the run.
$null = Register-EngineEvent -SourceIdentifier PowerShell.Exiting -SupportEvent -Action { Restore-PimCallerAzContext; Clear-PimEphemeralPem; Stop-PimScriptRun -Script 'Invoke-PimDeployAll' }
# 🪤 A BARE `throw` INSIDE A TRAP DISCARDS THE ERROR AND RAISES "ScriptHalted", so the one line
# that says what actually went wrong is replaced by a word that says nothing. Measured at a customer
# 2026-09-11: an infra failure surfaced only as "ScriptHalted" at this line. Rethrow $_.
trap {
    Restore-PimCallerAzContext
    # IMP-49 t: a run that dies still closes the setup-host window it opened (best effort, never masking $_).
    if (Get-Command Close-PimSetupHostWindow -ErrorAction SilentlyContinue) { try { Close-PimSetupHostWindow } catch { } }
    # SQLADMIN-SUPPORT-NEVER-1 review 1: a run as the Invardia Support app that dies still takes out its SQL admin group access
    # (best effort; not proven = the marker stays for the next run)
    if ($script:PimSupportCleanupOwn -and (Get-Command Invoke-PimSupportAppSqlCleanup -ErrorAction SilentlyContinue)) {
        try {
            $scT = Invoke-PimSupportAppSqlCleanup -Graph $(if ($script:PimSupportCleanupInv) { $script:PimSupportCleanupInv.Graph }) -Arm $(if ($script:PimSupportCleanupInv) { $script:PimSupportCleanupInv.Arm }) `
                       -SupportAppId $script:PimSignedInAppId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -SqlServerName ("$SqlServerFqdn".Trim() -split '\.')[0] `
                       -SqlSubscriptionId "$($script:PimSupportCleanupSql.sub)" -SqlResourceGroup "$($script:PimSupportCleanupSql.rg)" -GroupName $SqlAdminGroupName -MarkerPath $script:PimSupportCleanupMarker -RunId 'deploy'
            Write-Host "  SQL admin group (Invardia Support app): $($scT.detail)" -ForegroundColor $(if ($scT.ok) { 'DarkGray' } else { 'Red' })
        } catch { Write-Host "  the SQL admin group cleanup stopped: $((("$($_.Exception.Message)") -split "`n")[0]) -- the next run finishes it (its marker)" -ForegroundColor Red }
    }
    Clear-PimEphemeralPem
    throw $_
}
$here    = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
# 🔒 PIM 100.41 / framework 12.17 NO-AZ: THIS script invokes no az. Its fact probes and reads go over ARM / Graph /
# the registry's data plane through engine\_shared\PIM-ArmSetup.ps1, with the token from PIM-Rest's ONE client (the deploy
# identity's certificate or secret, or the signed-in person). NO-AZ-SHIPPED-SETUP-1 (3.1.93): the guarded az shadow
# (_PimAz.ps1) is gone -- no shipped file invokes az (tests/Test-PimNoAzWholeTree.ps1 is the gate).
$solRoot = Split-Path -Parent (Split-Path -Parent $here)            # SOLUTIONS/PIM4EntraPS
. (Join-Path $solRoot 'engine\_shared\PIM-Rest.ps1')
. (Join-Path $solRoot 'engine\_shared\PIM-ArmSetup.ps1')
function Step($m){ Write-Host "==> $m" -ForegroundColor Cyan }
function Info($m){ Write-Host "    $m" -ForegroundColor DarkGray }
function Warn($m){ Write-Host "    $m" -ForegroundColor Yellow }
function Have($cmd){ [bool](Get-Command $cmd -ErrorAction SilentlyContinue) }
# The REST session of THIS script's own probes and reads (100.41) -- it replaces "is az on PATH?". Set once the deploy
# identity is known (below); RE-APPLIED before every use, so a child step that pointed PIM-Rest at its own identity (the
# store-writing steps set the SQL admin's) never leaves a later probe reading as somebody else. $false = no session: every
# probe answers "unknown" (=> NEEDED), exactly what a host without a signed-in az answered before.
$script:PimDeployRestArgs = $null
function Test-PimDeployRest {
    if (-not $script:PimDeployRestArgs) { return $false }
    $a = $script:PimDeployRestArgs
    $ok = $true
    try { [void](Connect-PimSetupRest @a) } catch { $ok = $false }
    return $ok
}
function Get-PimDeployJobEnvValue {
    # The value of ONE env var on a Container Apps job's first container ('' when the job, the variable or the read is absent).
    param([Parameter(Mandatory)][string]$Job, [Parameter(Mandatory)][string]$Name)
    if (-not "$SubscriptionId".Trim() -or -not "$ResourceGroup".Trim()) { return '' }
    $j = Get-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $Job -ErrorAsNull
    $c = @($j.properties.template.containers) | Select-Object -First 1
    $v = @(@($c.env) | Where-Object { $_ -and "$($_.name)" -eq $Name }) | Select-Object -First 1
    return "$($v.value)"
}

# ---- load the pure decision core (REUSE; never re-implement) ----
. (Join-Path $solRoot 'engine\_shared\PIM-SyncAutomateIT.ps1')
. (Join-Path $solRoot 'engine\_shared\PIM-UpdateLifecycle.ps1')
. (Join-Path $solRoot 'engine\_shared\PIM-DeployAll.ps1')
. (Join-Path $solRoot 'engine\_shared\PIM-ScenarioProfile.ps1')     # s31 scenario -> knob resolver
. (Join-Path $here '_PimRegions.ps1')                                # 100.62: region name check + live capability preflight (below)
. (Join-Path $solRoot 'engine\_shared\PIM-InstallNames.ps1')         # CR5 step 2: the name set (today's / new) + display-name forms
# NO-PERSON-DB-ADMIN D1: the SQL-admin-group decision for a signed-in person + the run through the database job (its gate is
# the database job's own membership read back, engine/_shared/PIM-DbInitMembership.ps1 -- the same one setup uses)
. (Join-Path $solRoot 'engine\_shared\PIM-DbInitJob.ps1')
. (Join-Path $solRoot 'engine\_shared\PIM-DbInitMembership.ps1')
. (Join-Path $here '_PimDbAdminWindow.ps1')
. (Join-Path $solRoot 'engine\_shared\PIM-FirstAdminSeed.ps1')   # FIRST-SUPERADMIN-1: the first SuperAdmin bound to the installer's oid

# ---- the registry SKU follows the EXPOSURE unless the caller said otherwise -------------------
# Stated rather than silent: this is a cost difference (~10x) and a security posture, so a deploy
# must never acquire either one without saying so on screen.
# 🔴 INFRA WAS HANDED AN EMPTY -VnetName AND DIED ON IT, AFTER PREREQ HAD JUST CREATED THE VNET.
# PREREQ derives every name from -PrereqToken (rg-automateit-<tok>, acrpim<tok>, vnet-pim-<tok>) and
# the orchestrator forwards the EFFECTIVE names to it -- but it never derived the VNet for ITSELF,
# so INFRA received "" and Setup-PimContainers refused with "Cannot bind argument to parameter
# 'VnetName' because it is an empty string". Measured at a customer 2026-09-11: prereq reported
# "vnet-pim-pk417 / pim-manager -> 10.200.13.0/26 delegated", the image built, and the next step
# could not name the network that had just been made for it.
# This is the missing-passthrough class again: the value EXISTS and simply was not carried. Derive
# it from the same token prereq used, so the two halves cannot disagree; an explicit -VnetName
# still wins.
if (-not "$VnetName".Trim() -and "$PrereqToken".Trim()) {
    $VnetName = "vnet-pim-$PrereqToken"
    Write-Host "    vnet: $VnetName (derived from -PrereqToken -- the same name prereq creates)" -ForegroundColor DarkGray
}
if (-not "$VnetResourceGroup".Trim() -and "$ResourceGroup".Trim()) {
    # The spoke lives in the environment's own resource group unless told otherwise.
    $VnetResourceGroup = $ResourceGroup
}

# An internal environment whose database has no private endpoint has a database it cannot reach --
# and neither can anything else, since disabling the public endpoint does not create a private one.
# Stated, never silent: this creates a resource and a DNS zone.
if (-not $PSBoundParameters.ContainsKey('SqlPrivateEndpoint') -and $Exposure -eq 'internal' -and "$SqlServerFqdn".Trim()) {
    $SqlPrivateEndpoint = $true
    Write-Host '    sql: private endpoint ON (from -Exposure internal; SQL is PaaS, so disabling its public endpoint makes it reachable from nowhere without one). Override with -SqlPrivateEndpoint:$false.' -ForegroundColor DarkGray
}
# SQLADMIN-SUPPORT-NEVER-1 (decision 2e3e8e43): a deploy run as the Invardia Support app never makes it a member of the SQL admin
# group -- its database work goes through the install's own database job, exactly as on private SQL (the network stays public).
# Known from the Support session of this window now, and from the sign-in below.
$script:PimSupportAppSession = [bool]($UseSignedInAccount -and $global:InvardiaSupportState -is [hashtable] -and "$($global:InvardiaSupportState.TenantId)".Trim() -and "$($global:InvardiaSupportState.TenantId)".Trim() -ieq "$TenantId".Trim())
# review 1 (MSP build in certificate mode): the SQL admin application IS the Invardia Support app (its client id = -SupportAppId) --
# the same: never a member, the database job does the database work
if ("$SqlAdminClientId".Trim() -and "$SupportAppId".Trim() -and "$SqlAdminClientId".Trim() -ieq "$SupportAppId".Trim()) { $script:PimSupportAppSession = $true }
$script:PimSqlViaJob = [bool]($SqlPrivateEndpoint -or $script:PimSupportAppSession)

if (-not $PSBoundParameters.ContainsKey('AcrSku') -or -not "$AcrSku".Trim()) {
    $AcrSku = $(if ($Exposure -eq 'internal') { 'Premium' } else { 'Basic' })
    Write-Host ("    registry SKU: $AcrSku (from -Exposure $Exposure" +
                $(if ($Exposure -eq 'internal') { '; Basic has no private endpoint or firewall rules' } else { '' }) +
                '). Override with -AcrSku.') -ForegroundColor DarkGray
}

# default-safe: a bare run is plan-only (-WhatIf). -Apply opens the gate.
$applyGate = [bool]$Apply
if ($ValidateOnly) { $applyGate = $true }   # validate-only still "runs" its single step
# framework 12.7: an explicit -WhatIf (or one inherited from the caller, e.g. Install-PimManager -WhatIf) ALWAYS means plan
# only -- it wins over -Apply and -ValidateOnly. Before this, -Apply -WhatIf opened the gate: the Invardia enrollment claim,
# the deploy identity and the setup-host firewall window are not ShouldProcess-guarded and would have run.
if ($WhatIfPreference -and $applyGate) {
    Write-Host '    -WhatIf: plan only -- it wins over -Apply / -ValidateOnly; nothing is claimed, created or granted.' -ForegroundColor Yellow
    $applyGate = $false
}

# =================================================================================================
# framework 8.6 "SINGLE-TENANT enrollment too" (owner 2026-10-08: "in single it must still link to customer").
# The CLAIM runs here, FIRST -- before the deploy identity, before any probe or step -- so a refused key leaves the tenant
# exactly as it was. Its result is reported by the plan's 'enroll' step; the licence + the install key of the LAST claim
# are FILES in a restricted per-run directory, handed to the 'licence' step and deleted when the run ends.
# =================================================================================================
if ($script:PimEnrolling -and $ValidateOnly) {
    Write-Host '    enrollment key: not used with -ValidateOnly (nothing is claimed)' -ForegroundColor Yellow
    $script:PimEnrolling = $false; $script:PimEnrolKey = ''
}
if ($script:PimEnrolling) {
    $enrolBase = ''; $enrolWhy = ''
    # Enrollment is Pro code: a Community copy does not carry it, and says so instead of failing on a missing function.
    $enrolLib = Join-Path $solRoot 'engine\msp\PIM-InvardiaEnrollment.ps1'; if (Test-Path -LiteralPath $enrolLib) { . $enrolLib } else { $enrolWhy = 'enrollment keys come with PIM Manager Pro; this copy is the Community edition -- install with the licence file' }
    if (-not $enrolWhy) { try { $enrolBase = Resolve-PimEnrollmentBaseUrl -BaseUrl $InvardiaBaseUrl } catch { $enrolWhy = "$($_.Exception.Message)" } }
    if (-not $enrolWhy -and -not (Test-PimEnrollmentKeyFormat -Key $script:PimEnrolKey)) { $enrolWhy = 'the enrollment key is not in the expected form (ek- followed by 43 letters, digits, - or _). Copy it again from invardia.com.' }
    if (-not $enrolWhy -and ("$TenantId".Trim() -notmatch '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' -or "$SubscriptionId".Trim() -notmatch '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')) { $enrolWhy = 'an enrollment needs -TenantId and -SubscriptionId (GUIDs): Invardia links this tenant and subscription to your company' }
    # The licence step stores the licence + the new install key from THIS host: a store it cannot reach would leave the claimed
    # key nowhere (and the previous one is dead the moment Invardia answers). Refused before the claim, not after it.
    if (-not $enrolWhy -and (-not "$SqlServerFqdn".Trim() -or $script:PimSqlViaJob)) { $enrolWhy = 'an enrollment stores the licence and the install key from this machine, so it needs -SqlServerFqdn on a store this machine reaches (not a private SQL endpoint). Install with the licence file instead (Set-PimLicense.ps1 from inside the network).' }
    if (Get-Command Get-PimEnrollmentKeyMask -ErrorAction SilentlyContinue) { Write-Host ("    enrollment key: {0} -- sent only in the claim to {1}, never written to a log, the store, the deploy profile or telemetry" -f (Get-PimEnrollmentKeyMask -Key $script:PimEnrolKey), $(if ($enrolBase) { $enrolBase } else { 'Invardia' })) -ForegroundColor DarkGray }
    if (-not $enrolWhy -and $applyGate) {
        Write-Host '==> enroll: claiming this tenant at Invardia (environment, licence, install key)' -ForegroundColor Cyan
        $enrolHttp = if ($EnrollmentHttp) { $EnrollmentHttp } else { { param($m, $u, $b, $h) Invoke-PimEnrollmentHttp -Method $m -Url $u -Body $b -Headers $h } }
        $enrolSleep = if ($EnrollmentSleep) { $EnrollmentSleep } else { { param($sec) Start-Sleep -Seconds $sec } }
        $script:PimEnrollDir = New-PimEnrollmentRunDirectory
        $sc = Invoke-PimEnrollmentSingleClaim -Http $enrolHttp -BaseUrl $enrolBase -EnrollmentKey $script:PimEnrolKey -TenantId "$TenantId".Trim() -SubscriptionId "$SubscriptionId".Trim() `
                -Directory $script:PimEnrollDir -TimeoutSeconds $EnrollmentTimeoutSeconds -Sleep $enrolSleep -Progress { param($msg) Write-Host "    $msg" -ForegroundColor DarkGray }
        $script:PimEnrolKey = ''   # used once; never kept for a later step
        if ($sc.ok) {
            $script:PimEnrollResult = @{ ok = $true; ran = $true; detail = "enrolled at Invardia as environment '$($sc.environmentHandle)'; the licence + install key go to the licence step (files in this run's restricted directory)"
                                         licencePath = $sc.licencePath; installKeyPath = $sc.installKeyPath }
            Write-Host "    $($script:PimEnrollResult.detail)" -ForegroundColor Gray
        } elseif ($sc.alreadyInstalled) {
            # Owner 2026-10-08: the tenant's install already succeeded with this key -- Invardia rotates nothing and returns no key.
            # The stored licence + install key are KEPT (never overwritten with nothing); the deploy goes on as a plain re-run.
            Write-Host "    $($sc.reason)" -ForegroundColor Yellow
            Write-Host '    continuing as a re-run of the existing installation: no enroll / licence step, the stored licence and install key stay' -ForegroundColor Yellow
            $script:PimEnrolling = $false
            Remove-PimEnrollmentRunDirectory -Path $script:PimEnrollDir; $script:PimEnrollDir = ''
        } else { $enrolWhy = "$($sc.reason)" }
        if (-not $enrolWhy -and $pimAskAfterClaim) { $pimNow = Get-PimDeployReleaseNow; if (-not $pimNow.ok) { $enrolWhy = "Invardia was asked now whether this release may be installed: $($pimNow.reason)" } }
    }
    if ($enrolWhy) {
        Write-Host "`nENROLLMENT REFUSED: $enrolWhy" -ForegroundColor Red
        Write-Host '    Nothing in this tenant was changed by the deploy.' -ForegroundColor Red
        if ($OnStep) {
            foreach ($stEv in 'started', 'failed') { try { & $OnStep ([pscustomobject]@{ key = 'enroll'; name = 'Claim this tenant with the Invardia enrollment key'; state = $stEv; detail = $(if ($stEv -eq 'failed') { $enrolWhy } else { '' }) }) | Out-Null } catch { } }
        }
        if ($script:PimEnrollDir) { Remove-PimEnrollmentRunDirectory -Path $script:PimEnrollDir; $script:PimEnrollDir = '' }
        Get-PimDeploySummary -StepOutcomes @([pscustomobject]@{ key = 'enroll'; ran = $true; ok = $false })
        exit 1
    }
    if (-not $applyGate) { Write-Host "    What if: claim tenant $TenantId at Invardia with the enrollment key (Invardia creates the environment, signs the licence, issues an install key) -- not done in plan-only mode" -ForegroundColor Yellow }
}

# =================================================================================================
# 0. THE DEPLOY IDENTITY -- created here when it was not supplied.
#
# 🔴 This step exists because its absence was the ONLY genuinely manual prerequisite left in a
# one-shot deploy. The prereq step refuses without -AdminAppId plus a credential, and nothing in
# the toolchain could make one -- so a first deploy into a new customer tenant stopped dead on a
# portal task, performed by hand, in front of the customer.
#
# Supplying -AdminAppId keeps the old behaviour exactly: an operator who has already provisioned a
# deploy identity out of band is never second-guessed. It is only the ABSENCE that now bootstraps.
# The helper is idempotent, so a re-run reuses the registration and the certificate rather than
# stacking duplicates.
# =================================================================================================
$script:PimSignedInOid = ''
$script:PimSignedInAppId = ''
$script:PimSignedInSqlChecked = $false
# NO-PERSON-DB-ADMIN D1: the decision (set after the plan), the database job this install has, and its one run of this deploy
$script:PimDbAdminPlan = $null
$script:PimDbJobName = "$DbInitJobName".Trim()
$script:PimDbJobRun = $null
$script:PimDbAdminRelease = $null
$script:PimDbCodeStore = $null   # D2: Get-PimDbAdminCodeNeedsStore's answer (may 'code' roll without the store?)
$script:PimDbSchemaFit = $null   # D2 (decision A): Get-PimDbAdminSchemaJobFit's answer (does the job's own image carry this deploy's schema?)
$script:PimFirstAdminByInfra = $false   # FIRST-SUPERADMIN-1: infra handed the first SuperAdmin to the database job in this run
$script:PimDeployFirstAdminSubject = $null   # FIRST-SUPERADMIN-1: who the first SuperAdmin is (one directory lookup per run)
# decision A: the gates count as ASKED on a re-run only when the caller passed them (the defaults are not a request)
$script:PimGatesBound = ($PSBoundParameters.ContainsKey('FeatureGates') -or $PSBoundParameters.ContainsKey('FeatureGatesDisable'))
if ($UseSignedInAccount) {
    # 71.33 -- one identity per deploy: a signed-in deploy never also carries an application credential.
    $mixed = @('AdminAppId', 'AdminSecret', 'AdminCertPem', 'AdminKeyVaultCertId', 'SqlAdminClientId', 'SqlAdminClientSecret', 'SqlAdminCertThumbprint') | Where-Object { "$((Get-Variable -Name $_ -ValueOnly))".Trim() }
    if (@($mixed).Count) { throw "Invoke-PimDeployAll: -UseSignedInAccount cannot be combined with -$(@($mixed) -join ', -') -- pick ONE deploy identity." }
    if (-not "$TenantId".Trim() -or -not "$SubscriptionId".Trim()) { throw 'Invoke-PimDeployAll: -UseSignedInAccount needs -TenantId and -SubscriptionId (asserted against the signed-in az account).' }
    . "$here\_PimSignedIn.ps1"
    if (-not $StepRunner) {
        $who = Get-PimSignedInIdentity -TenantId $TenantId -SubscriptionId $SubscriptionId
        if (-not $who.ok) { throw "Invoke-PimDeployAll: REFUSED (nothing was touched) -- $($who.reason)" }
        $script:PimSignedInOid = $who.objectId
        # APP-IDENTITY INSTALL (2026-10-21): the signed-in principal may be the Invardia Support APP (no person) -- the SQL
        # steps recognise it as a direct admin by its object id or its client id.
        $script:PimSignedInAppId = "$($who.supportAppId)".Trim()
        if ($script:PimSignedInAppId) { $script:PimSupportAppSession = $true; $script:PimSqlViaJob = $true }
        Set-PimSignedInGlobals -TenantId $TenantId
        Write-Host "    deploy identity: the SIGNED-IN user $($who.userName) ($($who.objectId)) -- no deploy application, no certificate" -ForegroundColor DarkGray
    }
}
# SQLADMIN-SUPPORT-NEVER-1 (decision 2e3e8e43): a deploy run as the Invardia Support app that owns its own end (the guided install
# owns it for the runs it starts) first FINISHES a cleanup an earlier run left open (its marker), then writes this run's marker
# before anything is changed -- a run that is stopped before its end leaves the marker, and the next run takes the Support app's SQL
# admin group access out first. The end of this run takes it out (Invoke-PimSupportAppSqlCleanup, read back) and removes the marker.
$script:PimSupportCleanupOwn = [bool]($Apply -and -not $StepRunner -and -not $ValidateOnly -and $script:PimSupportAppSession -and "$script:PimSignedInAppId".Trim() -and
                                      -not $CallerOwnsSupportCleanup -and "$SubscriptionId".Trim() -and "$ResourceGroup".Trim())
$script:PimSupportCleanupMarker = ''; $script:PimSupportCleanupInv = $null; $script:PimSupportCleanupSql = @{ sub = "$SqlSubscriptionId".Trim(); rg = '' }
if ($script:PimSupportCleanupOwn) {
    $script:PimSupportCleanupOwn = $false   # owned only once this run's own marker is written (below): a refused run has nothing to clean
    . "$here\_PimSupportAppSqlCleanup.ps1"
    if (-not (Get-Command New-PimSqlAdminGroupInvokers -ErrorAction SilentlyContinue)) { . (Join-Path $here '_PimSqlAdminGroup.ps1') }
    $script:PimSupportCleanupMarker = Get-PimSupportAppCleanupMarkerPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
    try { $script:PimSupportCleanupInv = New-PimSqlAdminGroupInvokers -SubscriptionId $SubscriptionId -TenantId $TenantId } catch { $script:PimSupportCleanupInv = $null; Write-Host "    the Microsoft Graph session for the SQL admin group cleanup could not be opened: $((("$($_.Exception.Message)") -split "`n")[0])" -ForegroundColor Yellow }
    # review 2: no -SqlServerFqdn = refused before the marker; the server (it may sit in another resource group or in -SqlSubscriptionId)
    # is looked up before the marker, and where it is goes INTO the marker
    $stC = Start-PimSupportAppSqlCleanup -MarkerPath $script:PimSupportCleanupMarker -RunId ("deploy-" + [datetime]::UtcNow.ToString('yyyyMMddTHHmmssZ')) -SupportAppId $script:PimSignedInAppId `
               -Graph $(if ($script:PimSupportCleanupInv) { $script:PimSupportCleanupInv.Graph }) -Arm $(if ($script:PimSupportCleanupInv) { $script:PimSupportCleanupInv.Arm }) `
               -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -SqlServer "$SqlServerFqdn" -SqlSubscriptionId "$SqlSubscriptionId" -GroupName $SqlAdminGroupName
    if ($stC.resumed -and $stC.resumed.found) { Write-Host "    SQL admin group: $($stC.resumed.detail)" -ForegroundColor $(if ($stC.resumed.ok) { 'DarkGray' } elseif ($stC.resumed.goesOn) { 'Yellow' } else { 'Red' }) }
    if (-not $stC.ok) { throw "Invoke-PimDeployAll: REFUSED (nothing was changed) -- $($stC.reason)" }
    $script:PimSupportCleanupSql = @{ sub = $stC.sqlSubscriptionId; rg = $stC.sqlResourceGroup }
    $script:PimSupportCleanupOwn = $true
}
$script:PimSetupAppSqlChecked = $false
$script:PimSetupAppSqlOid = ''
function Confirm-PimSetupAppSqlAdminMember {
    # PIM 100.156 B (framework 12.23 P5): the SQL admin APPLICATION this deploy runs SQL as left the SQL admin group at the
    # end of the last run (Invoke-PimSqlAdminGroupSetupRelease), so before the first SQL step it is made a member again
    # (members-only: never creates the group or moves the admin). Best effort and never fatal -- a deploy identity without
    # the Graph rights for a role-assignable group could not have been released either, so it is still a member (or the
    # server's single admin). Once per run; public SQL only (private SQL is administered from inside the network).
    if ($UseSignedInAccount -or $StepRunner -or $script:PimSetupAppSqlChecked) { return }
    if (-not "$SqlServerFqdn".Trim() -or $script:PimSqlViaJob -or -not "$SqlAdminClientId".Trim() -or -not "$TenantId".Trim()) { return }   # review 1: never the Support app
    $script:PimSetupAppSqlChecked = $true
    try {
        if (-not (Get-Command Invoke-PimSqlAdminGroupStep -ErrorAction SilentlyContinue)) { . (Join-Path $here '_PimSqlAdminGroup.ps1') }
        $subG = $(if ("$SqlSubscriptionId".Trim()) { $SqlSubscriptionId } else { $SubscriptionId })
        $inv = New-PimSqlAdminGroupInvokers -SubscriptionId $subG -TenantId $TenantId
        $oid = Resolve-PimServicePrincipalObjectId -Graph $inv.Graph -AppId "$SqlAdminClientId".Trim()
        $script:PimSetupAppSqlOid = "$oid"
        $srv = ("$SqlServerFqdn".Trim() -split '\.')[0]
        $sqlRg = $ResourceGroup
        try { $res = Resolve-PimSqlServerFromFqdn -Arm $inv.Arm -SubscriptionId $subG -Server $srv; if ($res) { $sqlRg = $res.resourceGroup; $srv = $res.name } } catch { }
        $r = Invoke-PimSqlAdminGroupStep -Graph $inv.Graph -Arm $inv.Arm -TenantId $inv.TenantId -SubscriptionId $subG -ResourceGroup $ResourceGroup `
                -SqlResourceGroup $sqlRg -SqlServerName $srv -GroupName $SqlAdminGroupName -UpdateJobName '' -NoDiscovery -Mode membersOnly `
                -ExtraMembers @([pscustomobject]@{ objectId = "$oid"; label = "SQL admin application $SqlAdminClientId (this deploy)" })
        if (@($r.added).Count) { $global:PIM_SetupSqlAdminJustAdded = $true; Info "SQL admin group: this deploy's SQL admin application is a member again for this run" }
    } catch { Write-Verbose "SQL admin group membership of the deploy application not ensured: $($_.Exception.Message)" }
}
function Wait-PimSignedInSqlLogin {
    # NEW-MEMBER-LOGIN-1: Microsoft Entra ID needs a moment (seconds to minutes) before a new sign-in carries a group membership
    # made just now; until then Azure SQL answers "Login failed". Each try is a NEW sign-in token (Connect-PimSignedInSql) and one
    # harmless read. '' = the database lets the person in, or it answered something else (the step itself then says what);
    # else the reason the step must stop.
    param([scriptblock]$TryLogin, [int[]]$WaitSeconds = @(5, 10, 15, 30, 30, 30, 30, 30, 30, 30, 30, 30), [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    if (-not $TryLogin) {
        $TryLogin = {
            if (-not (Get-Command Invoke-PimSqlQuery -ErrorAction SilentlyContinue)) { . (Join-Path $solRoot 'engine\_shared\PIM-SqlStore.ps1') }
            [void](Connect-PimSignedInSql -TenantId $TenantId)
            $loginCs = $(if ("$SqlConnectionString".Trim()) { "$SqlConnectionString" } else { Get-PimSqlConnectionString -Server $SqlServerFqdn -Database $SqlDatabase })
            [void](Invoke-PimSqlQuery -ConnectionString $loginCs -Sql 'SELECT 1 AS ok')
        }
    }
    $told = $false
    foreach ($w in @(0) + $WaitSeconds) {
        if ($w) { & $Sleep $w }
        try { [void](& $TryLogin); if ($told) { Info '  the database lets you in now' }; return '' }
        catch {
            if ("$($_.Exception.Message)" -notmatch 'Login failed') { Write-Verbose "database sign-in check: $($_.Exception.Message)"; return '' }
            if (-not $told) { $told = $true; Info '  the database does not know your new group membership yet -- trying again, for up to 5 minutes' }
        }
    }
    return "Microsoft Entra ID has not passed on your new membership of '$SqlAdminGroupName' to the database yet (tried for 5 minutes); run the same command again with -Resume in a few minutes"
}

function Confirm-PimSignedInSqlAccess {
    # 71.33 -- before the FIRST step that connects to SQL as the signed-in user: make that user a member of the SQL admin
    # group (members-only). Returns '' when fine, else the reason the step must fail. Once per run.
    # PIM 100.156 B: an SQL admin APPLICATION is made a member again here too (Confirm-PimSetupAppSqlAdminMember, never fatal).
    param([string]$Step = '')
    if (-not $UseSignedInAccount) { Confirm-PimSetupAppSqlAdminMember }
    if (-not $UseSignedInAccount -or $StepRunner -or $script:PimSignedInSqlChecked) { return '' }
    if (-not "$SqlServerFqdn".Trim() -or $script:PimSqlViaJob) { return '' }
    # NO-PERSON-DB-ADMIN D1 (framework 12.23 / SEC-08): on an EXISTING install (the database job exists, or could not be read)
    # the person is added ONLY for a step that still connects as the person (D2 open: infra / schema / code / licence) and
    # really runs -- never for a step that goes through the database job. A refusal here is the guard: those steps branch to
    # the job before they ever get here.
    if (-not (Test-PimDbAdminAddAllowed -Plan $script:PimDbAdminPlan -Step $Step)) {
        return "NO-PERSON-DB-ADMIN: the signed-in person is not added to the SQL admin group for step '$Step' on this install ($($script:PimDbAdminPlan.mode)) -- its database work runs through the database job '$($script:PimDbJobName)'"
    }
    $script:PimSignedInSqlChecked = $true
    try {
        $m = Invoke-PimSignedInSqlAdminMembership -SubscriptionId $(if ("$SqlSubscriptionId".Trim()) { $SqlSubscriptionId } else { $SubscriptionId }) -TenantId $TenantId `
                -ResourceGroup $ResourceGroup -SqlServerName $SqlServerFqdn -UserObjectId $script:PimSignedInOid -AppId $script:PimSignedInAppId -GroupName $SqlAdminGroupName
        if (-not $m.ok -or $m.blocked) { $script:PimSignedInSqlChecked = $false; return "the signed-in user cannot reach SQL: $($m.reason)" }
        if ($m.added) {
            $late = Wait-PimSignedInSqlLogin
            if ($late) { $script:PimSignedInSqlChecked = $false; return $late }
        }
        return ''
    } catch { $script:PimSignedInSqlChecked = $false; return "the signed-in user's SQL admin group membership could not be ensured: $($_.Exception.Message)" }
}

$script:PimSuppliedIds = @(@("$AdminAppId", "$SqlAdminClientId") | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Select-Object -Unique)   # the CALLER's applications (an identity created below is this run's own)
if (-not "$AdminAppId".Trim() -and -not $ValidateOnly -and -not $StepRunner -and -not $UseSignedInAccount) {
    Step '0. deploy identity'
    if (-not "$TenantId".Trim() -or -not "$SubscriptionId".Trim()) {
        throw 'no -AdminAppId, and -TenantId/-SubscriptionId are missing -- cannot create a deploy identity either.'
    }
    $mk = Join-Path $here 'New-PimDeployIdentity.ps1'
    if (-not (Test-Path -LiteralPath $mk)) { throw "no -AdminAppId supplied and $mk is missing." }
    Info 'no -AdminAppId supplied -- ensuring one exists (idempotent; reused if already present).'
    Info 'this uses YOUR CURRENT az sign-in, which must be able to create an app registration and assign a role.'
    # When the hub is named, the identity also needs peer rights ON the hub VNet -- Owner on the
    # PIM subscription covers the spoke side only, and a cross-subscription hub is the common case.
    $mkArgs = @{ TenantId = $TenantId; SubscriptionId = $SubscriptionId; Apply = $applyGate }
    if ("$HubVnetName".Trim() -and "$HubVnetResourceGroup".Trim()) {
        $hubSub = $(if ("$HubVnetSubscriptionId".Trim()) { $HubVnetSubscriptionId } else { $SubscriptionId })
        $mkArgs['PeerVnetResourceId'] = "/subscriptions/$hubSub/resourceGroups/$HubVnetResourceGroup/providers/Microsoft.Network/virtualNetworks/$HubVnetName"
    }
    # DATA-PIM-008 (a): the certificate is made in Key Vault (non-exportable) when a vault is named; an older store/PEM
    # identity of this host is migrated there by New-PimDeployIdentity (old credential removed only after the proof).
    if ("$DeployKeyVaultName".Trim()) { $mkArgs['KeyVaultName'] = "$DeployKeyVaultName".Trim() }
    $ident = & $mk @mkArgs
    if ($applyGate) {
        if (-not $ident -or -not "$($ident.AppId)".Trim()) { throw 'the deploy identity could not be created.' }
        $AdminAppId   = $ident.AppId
        if ("$($ident.KeyVaultCertificateId)".Trim()) {
            # No file at all: every step signs in through Key Vault. The thumbprint (the SQL admin below) is mapped to the
            # Key Vault certificate by New-PimDeployIdentity for this process and its children (ids only).
            $AdminKeyVaultCertId = "$($ident.KeyVaultCertificateId)".Trim()
            $AdminCertPem = ''
        } else {
        $AdminCertPem = $ident.PemPath
        # WE created this file, so WE shred it when the run ends -- see Clear-PimEphemeralPem.
        # It is re-derived from the certificate in the store on the next run, in about a second.
        $script:PimEphemeralPem = $ident.PemPath
        }
        # The SQL Entra admin defaults to the SAME identity unless one was named. It is already the
        # subscription Owner, so making it the server's Entra admin adds no privilege it lacks --
        # and leaving it unset makes the infra step refuse several minutes later.
        if (-not "$SqlAdminClientId".Trim()) {
            $SqlAdminClientId = $ident.AppId
            if (-not "$SqlAdminCertThumbprint".Trim()) { $SqlAdminCertThumbprint = $ident.Thumbprint }
            Info "SQL Entra admin defaults to the same identity ($($ident.AppId))."
        }
        Info "deploy identity: $AdminAppId  (cert $($ident.Thumbprint))"
    } else {
        Info 'PLAN: the identity would be created here, and -AdminAppId/-AdminCertPem filled in from it.'
    }
}

# DATA-PIM-008 (a): a Key Vault deploy certificate the CALLER named. Read once (refused unless its key is non-exportable),
# and its thumbprint mapped to it, so the steps that name the same identity by THUMBPRINT (-SqlAdminCertThumbprint) sign
# through Key Vault too -- in this process and in its children (ids only, never key material).
if ("$AdminKeyVaultCertId".Trim() -and "$AdminCertPem".Trim()) { throw 'Invoke-PimDeployAll: pass ONE of -AdminKeyVaultCertId / -AdminCertPem, not both.' }
if ("$AdminKeyVaultCertId".Trim() -and -not $StepRunner -and $applyGate -and (Get-Command Get-PimKvCertificate -ErrorAction SilentlyContinue)) {
    $kvDeploy = $null
    try { $kvDeploy = Get-PimKvCertificate -CertificateId "$AdminKeyVaultCertId".Trim() -TenantId "$TenantId".Trim() }
    catch { throw "Invoke-PimDeployAll: the Key Vault deploy certificate $AdminKeyVaultCertId cannot be used: $($_.Exception.Message)" }
    Register-PimKvCertificateThumbprint -Thumbprint $kvDeploy.thumbprint -CertificateId (Get-PimKvCertificateVersionless -Id "$AdminKeyVaultCertId".Trim())
    Info "deploy identity certificate: Key Vault $(Get-PimKvCertificateVersionless -Id "$AdminKeyVaultCertId".Trim()) (key not exportable, thumbprint $($kvDeploy.thumbprint))"
}

# 100.41 -- the REST session for this script's own probes and reads: the deploy identity (its certificate from the store,
# found by the PEM's thumbprint, or its secret), else the signed-in person -- PIM-Rest's one token client, no az. Not under
# the -StepRunner seam (offline suites: no probe runs). Without a subscription or a tenant there is nothing to point it at.
if (-not $StepRunner -and ("$SubscriptionId".Trim() -or "$TenantId".Trim())) {
    $restArgs = @{}
    if ("$SubscriptionId".Trim()) { $restArgs['SubscriptionId'] = "$SubscriptionId".Trim() }
    if ("$TenantId".Trim())       { $restArgs['TenantId'] = "$TenantId".Trim() }
    $restCred = @{}
    if (-not $UseSignedInAccount -and "$AdminAppId".Trim() -and "$AdminKeyVaultCertId".Trim()) { $restCred = @{ ClientId = "$AdminAppId".Trim(); KeyVaultCertificateId = "$AdminKeyVaultCertId".Trim() } }
    elseif (-not $UseSignedInAccount -and "$AdminAppId".Trim() -and "$AdminCertPem".Trim()) { $restCred = @{ ClientId = "$AdminAppId".Trim(); CertificatePem = "$AdminCertPem".Trim() } }
    elseif (-not $UseSignedInAccount -and "$AdminAppId".Trim() -and "$AdminSecret".Trim()) { $restCred = @{ ClientId = "$AdminAppId".Trim(); ClientSecret = "$AdminSecret" } }
    $restConn = $null
    if ($restCred.Count) {
        try { $restConn = Connect-PimSetupRest @restArgs @restCred; foreach ($k in $restCred.Keys) { $restArgs[$k] = $restCred[$k] } }
        catch { Warn "fact probes: the deploy identity cannot be used for this script's reads ($($_.Exception.Message)) -- reading as the signed-in account instead." }
    }
    if (-not $restConn) {
        try { $restConn = Connect-PimSetupRest @restArgs } catch { Warn "fact probes: no REST session ($($_.Exception.Message)) -- every probe answers 'unknown', so every step is NEEDED." }
    }
    if ($restConn) {
        $restArgs['TenantId'] = "$($restConn.tenantId)"
        $script:PimDeployRestArgs = $restArgs
        Info "fact probes + reads: REST as the $($restConn.mode) identity (tenant $($restConn.tenantId)) -- no az"
        # CUSTOMER-TRUST-LAYER-1 fix round 1 (both reviews): the steps below rewrite PIM jobs with full bodies. On PowerShell 7 each
        # job-deploy script carries the customer CA layer into its write; on Windows PowerShell 5.1 (it cannot) this run is REFUSED
        # here, before any app / job write, when the layer is on any PIM app / job (Assert-PimCtSetupCanKeep).
        if ("$SubscriptionId".Trim() -and "$ResourceGroup".Trim()) {
            . (Join-Path $solRoot 'engine\_shared\PIM-CustomerTrustState.ps1')
            if ($PSVersionTable.PSVersion.Major -ge 7) { try { . (Join-Path $solRoot 'engine\_shared\PIM-CustomerTrust.ps1') } catch { Warn "customer CA library not loaded: $($_.Exception.Message)" } }
            $ctGuardArm = { param($m, $p, $b) Invoke-PimSetupArm -Path $p -ApiVersion '2025-01-01' }
            [void](Assert-PimCtSetupCanKeep -Arm $ctGuardArm -SubscriptionId "$SubscriptionId".Trim() -ResourceGroup "$ResourceGroup".Trim())
        }
    }
}

# SQLADMIN-SUPPORT-NEVER-1 review 2: a deploy that runs with an APPLICATION's certificate or secret makes that application the new SQL
# server's administrator. So before any resource is created the caller's own application(s) are read (tag, name, known id): the
# Invardia Support app is refused. One that cannot be READ is refused only when it would become the administrator of a NEW public SQL
# server (3.1.99, review 3): a redeploy of an existing server makes nobody its administrator, the group step never adds a member it
# cannot prove, and with the database job no application administers it. An MSP build has checked its identity itself, at its start.
if ($Apply -and -not $StepRunner -and -not $ValidateOnly -and -not $UseSignedInAccount -and -not $CallerOwnsSupportCleanup -and @($script:PimSuppliedIds).Count) {
    if (-not (Get-Command Get-PimSetupAppSupportRefusal -ErrorAction SilentlyContinue)) { . (Join-Path $here '_PimSqlAdminGroup.ps1') }
    foreach ($cidS in @($script:PimSuppliedIds)) {
        $rfS = Get-PimSetupAppSupportRefusal -Graph { param([string]$Method = 'GET', [string]$Path, [object]$Body) Invoke-PimSetupGraph -Method $Method -Path $Path } -AppId $cidS -SupportAppId "$SupportAppId"
        if (-not $rfS.refuse) { continue }
        if (-not $rfS.checked) {
            $exS = $script:PimSqlViaJob
            if (-not $exS -and "$SqlServerFqdn".Trim()) {
                if (-not (Get-Command Find-PimSupportSqlServer -ErrorAction SilentlyContinue)) { . (Join-Path $here '_PimSupportSqlAccess.ps1') }
                $exS = ("$((Find-PimSupportSqlServer -Arm { param($m, $p, $b) Invoke-PimSetupRest -Method $m -Url "https://management.azure.com$p" -Resource 'arm' } -SubscriptionIds @("$(if ("$SqlSubscriptionId".Trim()) { $SqlSubscriptionId } else { $SubscriptionId })") -SqlServerName "$SqlServerFqdn").state)" -eq 'found')
            }
            if ($exS) { Warn "the deploy identity $cidS could not be read in Microsoft Graph ($($rfS.reason)) -- going on: the SQL server exists already, and an identity that cannot be read is never added to its admin group"; continue }
        }
        throw "Invoke-PimDeployAll: REFUSED (no resource was created) -- $($rfS.reason)"
    }
}

# ---- s31: a -Scenario resolves the deploy topology, overriding -Source ----
# The DeployAll CORE (Get-PimDeployAllPlan) + the local fact-probes only model git-pull |
# sync-automateit (hosted vs community), so from-master is mapped to a PLAN source by managed
# hosting: central => sync-automateit (ACA/Azure SQL), local => git-pull (local host). The REAL
# from-master downlink is honoured by passing -Scenario through to Invoke-PimUpdate (below).
$planSource    = $Source
$scenarioArgs  = @{}     # splat threaded into Invoke-PimUpdate sub-calls (empty unless -Scenario)
# §94 (found building ring 1, 2026-10-03): Invoke-PimUpdate acted on az's CURRENT subscription because no caller passed
# -SubscriptionId -- in a tenant with several subscriptions (the internal one has 7) that is often not the target, and the
# r1 builds needed their own az profile to work around it. Every Invoke-PimUpdate call takes this splat, so pin it here.
if ("$SubscriptionId".Trim()) { $scenarioArgs['SubscriptionId'] = "$SubscriptionId".Trim() }
# 2026-09-13 -- the ring gate's override, threaded into every step that can ROLL an existing
# environment (infra = Setup-PimContainers, code = Invoke-PimUpdate -> Update-PimContainers). Built
# once so an audited override cannot be honoured by one step and refused by the next. Empty unless the
# operator passed -OverrideRingGate; the gate itself runs regardless.
$ringGateArgs = @{}
if ($OverrideRingGate) {
    if (-not "$Reason".Trim()) { throw "Invoke-PimDeployAll: -OverrideRingGate requires -Reason '<why this environment may take a version its ring does not approve>'." }
    $ringGateArgs = @{ OverrideRingGate = $true; Reason = "$Reason".Trim() }
}
# The SQL identity, threaded into EVERY Invoke-PimUpdate sub-call -- the two DETECT calls as well
# as the schema APPLY. Built once here rather than at each call site: this passthrough has already
# been forgotten once, and a detect that cannot authenticate reports "unknown" instead of failing,
# so a second omission would be silent. Empty unless a SQL admin identity was supplied, which keeps
# every existing caller's behaviour byte-for-byte unchanged.
# BUG-102's rule for this script's OWN reads: every ARM path names -SubscriptionId explicitly (100.41: they are REST now,
# so there is no "default context" left to read somebody else's subscription by accident -- a read without a subscription
# answers "unknown" instead).
$sqlAuthArgs   = @{}
if ("$SqlAdminClientId".Trim()) {
    $sqlAuthArgs['SqlAdminClientId'] = $SqlAdminClientId
    if     ("$SqlAdminCertThumbprint".Trim()) { $sqlAuthArgs['SqlAdminCertThumbprint'] = $SqlAdminCertThumbprint }
    elseif ("$SqlAdminClientSecret".Trim())   { $sqlAuthArgs['SqlAdminClientSecret']   = $SqlAdminClientSecret }
}
if ("$TenantId".Trim()) { $sqlAuthArgs['TenantId'] = $TenantId }

# 🔴 THE SAME IDENTITY, IN THE SHAPE THE STORE-WRITING STEPS ASK FOR.
# Set-PimFeatureBaseline, Set-PimPortalAdmins and Initialize-PimMailSender all take
# -AdminAppId plus -AdminCertThumbprint / -AdminSecret, and all three REFUSE without one:
#     RESULT: FAILED -- supply -AdminSecret or -AdminCertThumbprint
#     Initialize-PimMailSender: one of -AdminSecret / -AdminCertThumbprint is required
# They were being called with only the server, database and tenant -- so 'features' could never
# succeed on any deploy, and 'mailsender' could never provision a sender on any deploy. The
# mailsender step is deliberately non-fatal, which is exactly why nobody noticed: every deploy
# printed "MAIL SENDER NOT PROVISIONED", which reads like an Exchange timing problem and was in
# fact a missing argument. Same class as -AcrName, -Apps and the SQL identity above.
# The SQL admin is the right identity here: it is the one the infra step made the server's Entra
# admin, so it is the one that can write pim.Settings. -AdminCertPem (this script's other admin
# credential) is a FILE for `az login` and cannot be used by these scripts, which want a
# thumbprint in the local store -- passing it would be a different value wearing the same name.
$storeAdminArgs = @{}
if ("$SqlAdminClientId".Trim() -and ("$SqlAdminCertThumbprint".Trim() -or "$SqlAdminClientSecret".Trim())) {
    $storeAdminArgs['AdminAppId'] = $SqlAdminClientId
    if     ("$SqlAdminCertThumbprint".Trim()) { $storeAdminArgs['AdminCertThumbprint'] = $SqlAdminCertThumbprint }
    else                                      { $storeAdminArgs['AdminSecret']         = $SqlAdminClientSecret }
}
if ($UseSignedInAccount) { $storeAdminArgs = @{ UseSignedInAccount = $true } }   # 71.33: the store-writing steps connect as the signed-in user
# COMMUNITY-TEST-ENV G4 (2026-10-28, the Community install gp185; owner: "community does not have msp support, only pro"): a
# SINGLE-tenant install (S2) has no managing tenant, so NO msp.* gate is switched on there -- not from the default list, not
# from a list the caller passed -- and msp.downlink, which deploys before 3.0.2 switched on, is switched off again.
if ("$Scenario".Trim().ToUpperInvariant() -eq 'S2') {
    $mspAsked = @(@($FeatureGates) | Where-Object { "$_" -like 'msp.*' })
    $FeatureGates = @(@($FeatureGates) | Where-Object { "$_" -notlike 'msp.*' })
    if ($mspAsked.Count -and $PSBoundParameters.ContainsKey('FeatureGates')) { Write-Host "  feature gates: $($mspAsked -join ', ') left out -- a single-tenant install (S2) has no MSP" -ForegroundColor Yellow }
    if (@($FeatureGatesDisable) -notcontains 'msp.downlink') { $FeatureGatesDisable = @(@($FeatureGatesDisable) + 'msp.downlink') }
}
if ($Scenario) {
    $sPlan = Get-PimScenarioEntryPlan -Scenario $Scenario
    $planSource = if ($sPlan.updateSource -eq 'from-master') { if ($sPlan.managedHosting -eq 'central') { 'sync-automateit' } else { 'git-pull' } }
                  elseif ($sPlan.updateSource -eq 'sync-automateit') { 'sync-automateit' } else { 'git-pull' }
    $Source = $planSource
    # BRAND-SOURCE-1: the run prints the customer-facing name of the internal value
    $script:PimDeploySourceLabel = if ($planSource -eq 'sync-automateit') { 'hosted' } else { "$planSource" }
    $scenarioArgs['Scenario'] = $Scenario
    Write-Host ("[scenario] {0} ({1}) -> updateSource={2} managedHosting={3} planSource={4} hosting={5} spn={6} edition={7}" -f `
        $sPlan.id, $sPlan.role, $(if ($sPlan.updateSource -eq 'sync-automateit') { 'hosted' } else { $sPlan.updateSource }), $sPlan.managedHosting,
        $script:PimDeploySourceLabel, $sPlan.hostingLocation, $sPlan.spnModel, $sPlan.activeEdition) -ForegroundColor Cyan
}
$srcProfile = Get-PimUpdateSourceProfile -Source $Source
$hosted  = [bool]$srcProfile.isHosted

# 🔴 BUG-67, SECOND HALF: A -Scenario MEANS ACA, AND THE UPDATE SOURCE DOES NOT DECIDE COMPUTE.
# `Get-PimUpdateSourceProfile` keys isHosted off the update SOURCE. For S5/S6 the source resolves
# to 'git-pull' (from-master + managedHosting=local), whose profile says isHosted=$false -- so the
# plan skipped prereq, image, sqlaccess, easyauth, updater and access as "not applicable to the
# hosted flavour", and on -Apply would have sent INFRA to Setup-PimVM.ps1 instead of
# Setup-PimContainers.ps1. For EVERY S5/S6 tenant.
#
# The existing fix reads `provides.container-apps-environment` from a -Descriptor -- correct, and
# the right long-term source of truth. But it only runs when a descriptor is supplied, and the
# estate deploys these scenarios without one, so the wrong inferred value stood. Measured
# 2026-09-11 planning an S6 rebuild: hosted=False on an environment that runs a container app, two
# ACA jobs, a managed environment and its own registry.
#
# S1..S6 are all Container Apps deployments; where they RUN and whose tenant owns them are separate
# axes from what compute they use. A supplied -Descriptor still wins (it is read below and
# overrides this), and -NotHosted remains for a genuine VM install, which is the no-scenario case.
if ($Scenario -and -not $hosted -and -not $NotHosted) {
    # 🪤 -f binds TIGHTER than +, so a format string split across a concatenation only formats the
    # LAST fragment -- the first one printed a literal "{0}". Parenthesise the whole string.
    Write-Host (("[scenario] hosting: False -> True (-Scenario {0} is a Container Apps deployment; " +
                 "the update source '{1}' describes where UPDATES come from, not what compute runs them)") -f $Scenario, $script:PimDeploySourceLabel) -ForegroundColor Yellow
    $hosted = $true
}
if ($NotHosted) { $hosted = $false }

# =============================================================================
# 🔑 BUG-67 -- THE DESCRIPTOR ANSWERS "WHAT COMPUTE", INSTEAD OF IT BEING INFERRED FROM "WHOSE
# TENANT". Read this before touching the $hosted logic above.
#
# `Get-PimUpdateSourceProfile` derives hosting from the MSP TOPOLOGY:
#     from-master + ManagedHosting local  ->  isHosted = $false  ->  VM / local-build path
# but "local" carries two unrelated meanings that were treated as one axis:
#     * MSP topology   -- local = in the CUSTOMER'S OWN tenant (vs central = in the MSP's)
#     * hosting flavour-- local = a VM with a local build      (vs hosted = ACA + ACR)
# A managed tenant is routinely topology-local AND hosting-hosted. MEASURED: an S6 managed tenant
# in the estate runs pim-manager (container app), pim-tick (job), cae-pim-ext (managed environment)
# and its own ACR -- Container Apps end to end -- while the plan resolved it to hosted=False. On
# -Apply that sends INFRA to Setup-PimVM.ps1 instead of Setup-PimContainers.ps1, for EVERY S6
# tenant. It had never been hit only because the orchestrator was not in the estate's deploy path.
#
# The fix is not a new private flag: the environment descriptor ALREADY states this.
# `provides.container-apps-environment` is the environment declaring it has ACA, so hosting becomes
# a fact that is READ rather than a consequence inferred from an unrelated axis.
#
# 🔒 NON-BREAKING BY CONSTRUCTION: with no -Descriptor, nothing below runs and the inferred value
# stands, so every environment deployed before this existed behaves exactly as it did (framework
# §5.4 -- "descriptor presence is the v2/v3 switch").
# =============================================================================
$descriptorDoc = $null
if ($Descriptor) {
    $aitDeploy = Join-Path (Split-Path -Parent (Split-Path -Parent $solRoot)) 'sync\_AitPlatformDeploy.ps1'
    # BUG-157: the descriptor reader is part of the AutomateIT framework, which the public community
    # edition does not include. Say that, instead of naming a path that can never exist there.
    if (-not (Test-Path -LiteralPath $aitDeploy)) { throw "-Descriptor needs the framework's descriptor reader ($aitDeploy), which the public community edition does not include. Omit -Descriptor and pass the deployment values as parameters." }
    . $aitDeploy
    $descriptorDoc = Get-AitPlatformDeploy -Path $Descriptor
    if (-not $descriptorDoc) { throw "-Descriptor '$Descriptor' is missing or empty. Refusing to deploy against a descriptor that says nothing -- that is indistinguishable from deploying with no configuration at all." }

    $resolved = Resolve-AitSolutionDeploy -Config $descriptorDoc -SolutionName 'PIM4EntraPS'

    # THE BUG-67 FIX ITSELF, and it is resolved FIRST because the validation below depends on it:
    # ACA declared => hosted, whatever the MSP topology says.
    $hasAca = $false
    foreach ($k in $resolved.Provides.Keys) { if ("$k".ToLowerInvariant() -eq 'container-apps-environment') { $hasAca = $true; break } }
    if ($hasAca -ne $hosted) {
 Write-Host ("[descriptor] hosting: {0} -> {1} (the descriptor {2} declare container-apps-environment; the MSP topology is a SEPARATE axis)" -f `
            $hosted, $hasAca, $(if ($hasAca) { 'DOES' } else { 'does NOT' })) -ForegroundColor Yellow
    }
    $hosted = $hasAca

    # Validate BEFORE anything is created. An unresolved dependency must stop the deploy here,
    # where the message is actionable, rather than three scripts deep after infra exists.
    #
    # 🪤 VALIDATE THE CAPABILITIES THAT WILL ACTUALLY RUN, not a fixed list. `infra`'s own
    # `requires` (registry, container-apps-environment, sql) are ACA-SPECIFIC, so demanding them of
    # a VM-hosted environment would make PIM's contract contradict itself: `infra` is declared
    # OPTIONAL precisely so a differently-hosted install is supported, and a validator that refuses
    # that install has turned a supported topology into an error. An earlier version of this block
    # enabled `infra` unconditionally and did exactly that.
    $contractPath = Join-Path $solRoot 'solution.deploy.json'
    if (Test-Path -LiteralPath $contractPath) {
        $contract = Get-Content $contractPath -Raw | ConvertFrom-Json
        $enabled  = @('code', 'schema')
        if (-not $SkipAppReg) { $enabled += 'appreg' }
        if ($hasAca)          { $enabled += 'infra' }
        $verdict = Test-AitSolutionDeployReady -Resolved $resolved -Contract $contract -EnabledCapabilities $enabled
        Format-AitDeployReadiness -Verdict $verdict -SolutionName 'PIM4EntraPS' | ForEach-Object {
            Write-Host $_ -ForegroundColor $(if ($verdict.Ready) { 'Green' } else { 'Red' })
        }
        if (-not $verdict.Ready) { throw 'the descriptor does not satisfy PIM''s own deploy contract (see above). Refusing to deploy.' }
    }
}

# =================================================================================================
# CR5 STEP 2 (framework §12.11c items 2-3, PIM 100.149) -- WHICH NAMES THIS INSTALL USES, decided ONCE, here, before the
# plan names anything. Azure cannot rename a container app or job, so the resource group decides first:
#   today's Manager / tick / updater there  -> today's names (a requested switch is refused, said in one line)
#   the new-name Manager / engine / updater -> the new names (an install made with them, re-run without the switch)
#   nothing of PIM there                    -> the switch: -NewInstallNames / $env:PIM_Setup_NewInstallNames (OFF)
# Only names the caller did not pass change (an explicit -ManagerApp / -TickJobName / -UpdateJobName always wins). The new
# names need the on-demand (cron) shape: the always-on worker matrix has its own 'ca-pim-engine' app.
# With the switch off and no new-name install in the group, NOTHING below changes a name: today's install, byte for byte.
# =================================================================================================
$script:PimNewNamesRequested = Test-PimNewInstallNamesSwitch -Explicit $(if ($PSBoundParameters.ContainsKey('NewInstallNames')) { [bool]$NewInstallNames } else { $null })
$script:PimUseNewNames = $false
if ($hosted -and "$ResourceGroup".Trim() -and "$SubscriptionId".Trim()) {
    $nnApps = @(); $nnJobs = @(); $nnReadOk = $false
    if (Test-PimDeployRest) {
        $nnReadOk = $true
        foreach ($nnKind in 'containerApps', 'jobs') {
            try {
                $nnList = @(@(Invoke-PimSetupArm -Path "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/$nnKind" -ApiVersion (Get-PimSetupApiVersion aca) -All) |
                            Where-Object { $_ } | ForEach-Object { "$($_.name)".Trim() } | Where-Object { $_ })
                if ($nnKind -eq 'jobs') { $nnJobs = $nnList } else { $nnApps = $nnList }
            } catch {
                # a resource group that does not exist yet is an empty one (a new install); anything else is "could not read"
                if ("$($_.Exception.Message)" -notmatch '(?i)ResourceGroupNotFound|HTTP 404\b') { $nnReadOk = $false }
            }
        }
    }
    $nnChoice = Resolve-PimSetupInstallNameChoice -RequestNew ([bool]$script:PimNewNamesRequested) -ExistingApps $nnApps -ExistingJobs $nnJobs -ReadOk $nnReadOk
    if ($nnChoice.useNew -and $WorkerMode -ne 'cron') {
        $nnChoice = @{ useNew = $false; refused = $true; reason = "the new names need the on-demand shape (-WorkerMode cron); '$WorkerMode' keeps today's names" }
    }
    $script:PimUseNewNames = [bool]$nnChoice.useNew
    if ($script:PimUseNewNames) {
        $nnSet = Get-PimInstallNameSet -New
        # JOB-RENAME 3.0.68: the names the group REALLY holds win (a legacy CR5 install's ca-pim-web / ca-pim-engine, a renamed
        # install's caj-pim-engine) -- a re-run never makes a second Manager or engine next to them
        if ($nnChoice.existing) { foreach ($nnK in @($nnChoice.existing.Keys)) { if ("$($nnChoice.existing[$nnK])".Trim()) { $nnSet[$nnK] = "$($nnChoice.existing[$nnK])".Trim() } } }
        if (-not $PSBoundParameters.ContainsKey('ManagerApp'))    { $ManagerApp    = $nnSet.web }
        if (-not $PSBoundParameters.ContainsKey('TickJobName'))   { $TickJobName   = $nnSet.engine }
        if (-not $PSBoundParameters.ContainsKey('UpdateJobName')) { $UpdateJobName = $nnSet.updater }
        if (-not $PSBoundParameters.ContainsKey('EngineAppDisplayName')) { $nnEa = ConvertTo-PimNewDisplayName $EngineAppDisplayName; if ($nnEa) { $EngineAppDisplayName = $nnEa } }
        Info "names: $ManagerApp / $TickJobName / $UpdateJobName -- $($nnChoice.reason)"
    } elseif ($nnChoice.refused) {
        Warn "names: today's ($ManagerApp / $TickJobName / $UpdateJobName) -- $($nnChoice.reason)"
    }
} elseif ($script:PimNewNamesRequested) {
    Warn "names: today's -- the new names are for a hosted install with a resource group and subscription"
}

# 🪤 -Apps DEFAULTS TO THE SIX-APP MATRIX, WHICH ONLY EXISTS IN 'always-on' MODE. In cron mode
# Setup-PimContainers creates the Manager and ONE tick Job -- the five workers are never created,
# because the tick replaces them. Leaving the default alone made the CODE step ask
# Update-PimContainers to roll six apps, five of which cannot exist, and it correctly refused with
# "no requested app exists in the resource group" -- an error that describes the symptom and hides
# the cause. Only override the DEFAULT: an explicit -Apps from the caller always wins.
if ($WorkerMode -eq 'cron' -and -not $PSBoundParameters.ContainsKey('Apps')) {
    $Apps = @($ManagerApp)
}

# 🔴 THE REGION IS A PREFLIGHT CHECK (BUG-299), and since 100.62 THE CUSTOMER DECIDES THE REGION: no list. Offline, only a
# malformed name is refused. Live (reads only, before the prereq step creates anything): every service PIM Manager creates
# must be offered in -Location for THIS subscription -- ARM provider locations + Azure SQL's capabilities (region open,
# Standard S0) -- else the deploy is refused naming exactly what is missing and the nearest region that has all of it.
# An EXISTING environment (its resource group is already there) is warned, never refused: its resources already exist, and a
# roll must not be blocked by a region that has since closed to new SQL servers. Only a hosted deploy creates Azure hosting
# in -Location; a VM-hosted / code-only run does not use it.
if ($hosted) {
    $regionWhy = Test-PimSetupRegion -Location $Location
    if ($regionWhy) { throw "Invoke-PimDeployAll: REFUSED (nothing was touched) -- -Location: $regionWhy" }
    $Location = ConvertTo-PimRegionKey $Location
    if ("$SubscriptionId".Trim() -and (Test-PimDeployRest)) {
        $regionV = Invoke-PimRegionPreflight -SubscriptionId "$SubscriptionId".Trim() -Location $Location -NoSql:$PrereqSkipSql `
            -Get { param($u) Invoke-PimSetupArm -Path $u -ApiVersion (Get-PimSetupApiVersion resources) -ErrorAsNull }
        if ($regionV.ok) {
            if (@($regionV.unknown).Count) { Warn "region: $($regionV.message)" } else { Info "region: $($regionV.message)" }
        } else {
            $regionRgExists = ("$ResourceGroup".Trim() -and "$((Get-PimArmResourceGroup -SubscriptionId "$SubscriptionId".Trim() -Name "$ResourceGroup".Trim() -ErrorAsNull).name)".Trim())
            if ($regionRgExists) { Warn "region: $($regionV.message) (resource group '$ResourceGroup' already exists -- an existing environment is not refused)" }
            else { throw "Invoke-PimDeployAll: REFUSED (nothing was touched) -- -Location: $($regionV.message)" }
        }
    } elseif (-not $StepRunner) {
        Warn "region: '$Location' not checked live (no REST session / no -SubscriptionId) -- the prereq step will tell if a service is not offered there."
    }
}

Write-Host "=== PIM Manager DEPLOY-ALL ($($script:PimDeploySourceLabel);$(if($ValidateOnly){'VALIDATE-ONLY'}elseif($Apply){'APPLY'}else{'WHATIF / PLAN-ONLY'})) ===" -ForegroundColor Cyan
Info "hosted=$hosted; tenant=$(if($TenantId){'set'}else{'(not set)'}); sub=$(if($SubscriptionId){'set'}else{'(not set)'})"

# =============================================================================
# GATHER FACTS -- the side-effecting reads. The DECISIONS stay in the pure core.
# Each fact answers "is this step NEEDED?" ($true = run; $false = already current).
# Absent / unknown => $true (fail-safe: run rather than skip a real change).
# =============================================================================
function Invoke-PimTenantGraphGet {
    <#
      🔴 BUG-215 -- A GRAPH READ PINNED TO -TenantId. `az rest` and `az ad` took no --subscription: they
      used the DEFAULT az account's tenant, which on a host signed in to more than one directory is
      regularly ANOTHER COMPANY's (the other-company default recorded in the repo rules). The token comes
      from PIM-Rest's client for THIS tenant by name (Connect-PimSetupRest pins it; 100.41, no az).
      $null = "could not read", never "empty".
    #>
    param([Parameter(Mandatory)][string]$Path)
    if (-not "$TenantId".Trim() -or -not (Test-PimDeployRest)) { return $null }
    return (Invoke-PimSetupGraph -Path $Path -ErrorAsNull)
}
function Test-EngineAppRegPresent {
    # present when an app with the engine display name exists AND has a credential. Best-effort
    # via az; unknown (no az / not logged in) => NEEDED=$true (let the idempotent installer run).
    #
    # 🪤 THIS ONE IS A PROBE, NOT A LOOKUP -- and the difference matters. Set-PimManagerEasyAuth
    # used a display-name search to DECIDE WHICH APP TO USE, so a rename made it create a duplicate
    # (proven in two tenants). Here the answer only decides whether to RUN the idempotent installer:
    # a miss re-runs a step that is safe to re-run, and never creates a second registration. So the
    # name search stays, and says so -- an unexplained inconsistency between the two would look like
    # one of them had been forgotten.
    # 🔑 The installer downstream is what owns identity, and it is the place to key stably.
    if (-not (Test-PimDeployRest)) { return $null }
    try {
        # BUG-215: asked of -TenantId by name -- `az ad app list` would ask the DEFAULT account's tenant,
        # and an app of the same name in another company's directory would read as "present here".
        # CR5 item 5: the name in BOTH forms ('PIM4EntraPS Engine' / 'PIM Manager Engine') -- the update may have renamed it
        foreach ($eaForm in @(Get-PimDisplayNameForms "$EngineAppDisplayName")) {
            $apps = Invoke-PimTenantGraphGet -Path ("/applications?`$filter=displayName eq '" + "$eaForm".Replace("'", "''") + "'&`$select=appId")
            if ($null -eq $apps) { return $null }
            if (@(@($apps.value) | Where-Object { "$($_.appId)".Trim() }).Count) { return $true }
        }
        return $false
    } catch { return $null }
}
function Get-EffectiveImageTag {
    if ("$ImageTag".Trim()) { return $ImageTag }
    $vf = Join-Path $solRoot 'VERSION'
    if (Test-Path $vf) { return (Get-Content -LiteralPath $vf -Raw).Trim() }
    return 'latest'
}

function Get-PimDeployInstallToken {
    # The installation token: -PrereqToken, else the one the registry name carries (acrpim<token>), else ''.
    if ("$PrereqToken".Trim()) { return "$PrereqToken".Trim() }
    if ("$AcrName".Trim() -match '^acrpim(?<t>[a-z0-9]+)$') { return $Matches['t'] }
    return ''
}

function Resolve-PimDeployInstallIdentity {
    <#
      NAMING-PROGRAMME-1 (framework naming-standard.json roles 'pull' / 'sqlsetup', 2026-12-12): the install's image-pull or
      private-SQL setup identity, READ from Azure in the one order every reader uses (engine\_shared\PIM-InstallNames.ps1
      Get-PimInstallIdentityCandidates): -Preferred (a name the caller passed), the standard name (id-pim-pull /
      id-pim-sqlsetup -- a NEW install), the old name from the token (id-pim-<token> / id-pim-sql-<token> -- an EXISTING install,
      renamed only by the programme's rename run). Returns the ARM identity object, or $null when none exists / no read.
    #>
    param([Parameter(Mandatory)][ValidateSet('pull', 'sqlsetup')][string]$Role, [string]$Preferred = '')
    if (-not (Test-PimDeployRest) -or -not "$ResourceGroup".Trim() -or -not "$SubscriptionId".Trim()) { return $null }
    foreach ($n in @(Get-PimInstallIdentityCandidates -Role $Role -Token (Get-PimDeployInstallToken) -Preferred $Preferred)) {
        $o = Get-PimArmIdentity -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $n -ErrorAsNull
        if ("$($o.id)".Trim() -match '^/subscriptions/') { return $o }
    }
    return $null
}

function Test-HostingPrereqsPresent {
    <#
      BUG-68 -- the `prereq` fact. New-PimHostingPrerequisites creates, in order: resource group,
      VNet + delegated subnet, Log Analytics, ACR, the AcrPull identity (and its ROLE), and the
      SQL server + database.

      🔴 PROBE THE LAST THING THE STEP DOES, NOT ITS FIRST ARTEFACT -- the BUG-46 lesson, which
      this codebase has now learned three times. "The resource group exists" is the `az group
      create` on line 102 of a script that then does six more things; a run that died anywhere
      after it would leave a half-built tenant that every later run called "already current" and
      SKIPPED. So this tests the artefacts that are created LAST and fail SILENTLY:
        * the AcrPull ROLE ASSIGNMENT, not merely the identity -- an identity without AcrPull is
          indistinguishable from a working one right up until the first image pull fails, which
          happens inside `infra`, several steps away from the cause (this is BUG-42's shape).
        * the SQL SERVER, unless the environment uses a central store (-SkipSql / S5), because
          `schema` two steps later has nothing to talk to without it.
      Unreadable => $null => NEEDED (fail-safe): one extra idempotent re-run costs far less than
      a permanently half-built tenant.
    #>
    if (-not $hosted) { return $false }
    if (-not (Test-PimDeployRest) -or -not "$ResourceGroup".Trim() -or -not "$AcrName".Trim() -or -not "$SubscriptionId".Trim()) { return $null }
    try {
        $g = "$((Get-PimArmResourceGroup -SubscriptionId $SubscriptionId -Name $ResourceGroup -ErrorAsNull).name)"
        if (-not "$g".Trim()) { return $false }
        $acrId = "$((Get-PimArmAcr -SubscriptionId $SubscriptionId -Name $AcrName -ErrorAsNull).id)"
        if (-not "$acrId".Trim()) { return $false }
        # the identity AND its role -- see above.
        $uamiPrincipal = "$((Get-PimArmIdentity -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $PrereqIdentityName -ErrorAsNull).properties.principalId)"
        if (-not "$uamiPrincipal".Trim()) {
            Write-Host "  prereq: registry '$AcrName' exists but pull identity '$PrereqIdentityName' does NOT -- half-built; re-running PREREQ." -ForegroundColor Yellow
            return $false
        }
        $pull = ''
        try { $pull = "$(@(Get-PimArmRoleAssignments -Scope $acrId -PrincipalId "$uamiPrincipal".Trim() -Role AcrPull -SubscriptionId $SubscriptionId)[0].roleDefinitionName)" } catch { $pull = '' }
        if (-not "$pull".Trim()) {
            Write-Host "  prereq: '$PrereqIdentityName' exists but holds NO AcrPull on '$AcrName' -- every image pull would fail in INFRA; re-running PREREQ." -ForegroundColor Yellow
            return $false
        }
        if (-not $PrereqSkipSql) {
            $srv = ("$SqlServerFqdn" -split '\.')[0]
            if ("$srv".Trim()) {
                $s = "$((Get-PimArmSqlServer -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $srv -ErrorAsNull).name)"
                if (-not "$s".Trim()) {
                    Write-Host "  prereq: SQL server '$srv' does NOT exist -- SCHEMA would have nothing to talk to; re-running PREREQ." -ForegroundColor Yellow
                    return $false
                }
                # 🔴 -SqlPrivateEndpoint CHANGES WHAT "PREREQ IS CURRENT" MEANS, AND THIS PROBE COULD
                # NOT SEE IT. An environment first built WITHOUT the switch has a server, an ACR, a
                # pull identity and its AcrPull -- so every check above passed and prereq was skipped
                # as "already current". But the private-SQL half had never run: no 'id-pim-sql-<token>',
                # no private endpoint, and the Entra admin still the DEPLOY SPN. INFRA then threw
                #     the SQL admin identity was not published by the prereq step
                # from three scripts down, about a step the plan had just called current. Measured at
                # a customer on 2026-09-11; it is the same §45.1 rule the header above cites -- a
                # probe that cannot observe the thing it gates is not a probe.
                # 🪤 The admin is checked by SID, not by existence. A server whose admin is the deploy
                # SPN looks identically "administered" to one whose admin is the identity, and only
                # the second one can be reached from inside the VNet.
                if ($script:PimSqlViaJob) {
                    # NAMING-PROGRAMME-1: id-pim-sqlsetup first (a new install), then the old id-pim-sql-<token> (an existing one)
                    $sqlUamiObj  = Resolve-PimDeployInstallIdentity -Role sqlsetup
                    $sqlUamiName = if ($sqlUamiObj) { "$($sqlUamiObj.name)" } else { (@(Get-PimInstallIdentityCandidates -Role sqlsetup -Token (Get-PimDeployInstallToken)) -join "' / '") }
                    $sqlUamiOid  = "$($sqlUamiObj.properties.principalId)"
                    if (-not "$sqlUamiOid".Trim()) {
                        Write-Host "  prereq: -SqlPrivateEndpoint is set but the SQL setup identity '$sqlUamiName' does NOT exist -- nothing inside the environment could create its database users; re-running PREREQ." -ForegroundColor Yellow
                        return $false
                    }
                    # 🔴 FIXED 2026-12-12 (NAMING-PROGRAMME-1 rule 4): the probe compared the admin SID with the identity's object id
                    # only, so a server administered by the SQL admin GROUP (the model since 2026-09-15) with the setup identity
                    # as its member always read "not current" and re-ran prereq. Group admin + membership IS current.
                    $admin0   = @(Get-PimArmSqlAdmins -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Server $srv)[0]
                    $curAdmin = "$($admin0.sid)".Trim()
                    $members  = $null
                    if ($curAdmin -and $curAdmin -ine "$sqlUamiOid".Trim() -and "$($admin0.login)".Trim() -ieq "$SqlAdminGroupName".Trim()) {
                        try { $members = @(@(Invoke-PimSetupGraph -Path "/groups/$curAdmin/members?`$select=id" -All) | Where-Object { $_ } | ForEach-Object { "$($_.id)" }) } catch { $members = $null }
                    }
                    $adminCur = Test-PimSqlSetupAdminCurrent -AdminSid $curAdmin -AdminLogin "$($admin0.login)" -SetupObjectId $sqlUamiOid -GroupName $SqlAdminGroupName -GroupMemberIds $members
                    if ($null -eq $adminCur) {
                        Write-Host "  prereq: the Entra admin on '$srv' is the group '$SqlAdminGroupName', but its members could not be read -- '$sqlUamiName' membership UNDETERMINED; re-running PREREQ." -ForegroundColor Yellow
                        return $null
                    }
                    if (-not $adminCur) {
                        Write-Host "  prereq: the Entra admin on '$srv' is '$curAdmin', neither '$sqlUamiName' nor the group '$SqlAdminGroupName' holding it -- the in-cloud bootstrap would authenticate as an identity with no rights; re-running PREREQ." -ForegroundColor Yellow
                        return $false
                    }
                    $pe = "$((Get-PimArmPrivateEndpoint -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name "pe-$srv" -ErrorAsNull).id)"
                    if (-not "$pe".Trim()) {
                        Write-Host "  prereq: no private endpoint 'pe-$srv' -- with its public endpoint disabled the server is reachable from NOWHERE; re-running PREREQ." -ForegroundColor Yellow
                        return $false
                    }
                }
            }
        }
        return $true
    } catch { return $null }
}
function Test-ManagerImagePresent {
    <#
      BUG-68 -- the `image` fact, and it is deliberately NOT the same question as `code`'s.
      `code` asks "is the RUNNING app on current content?" (Test-ManagerImageCurrent, via the GUI
      detect). This asks only "does the tag EXIST in the registry?", because that is the single
      thing `infra` requires in order to resolve a digest and stand anything up. On a tenant that
      has never been deployed there is no running app to compare against, so the `code` question
      has no answer there -- which is exactly how the cycle stayed invisible.
      Unreadable / no registry => $false (build it): the build is idempotent, and `az acr build`
      on an existing tag is cheap next to a deploy that cannot start.
    #>
    if (-not $hosted) { return $false }
    if (-not (Test-PimDeployRest) -or -not "$AcrName".Trim()) { return $null }
    try {
        $tag = Get-EffectiveImageTag
        if (-not "$tag".Trim()) { return $null }
        # 🔴 ASK "WHICH TAGS EXIST", NOT "SHOW ME THIS ONE".
        # `az acr repository show --image repo:tag` ERRORS when the tag is absent, and absent is the
        # NORMAL answer here -- this runs before the image for a new version has been built. So the
        # very first thing a customer saw on every deploy was:
        #     az exit 3: ERROR: ... the specified tag does not exist. Correlation ID: ...
        # printed by a probe whose job is to ask a question, on a deploy that then proceeded
        # perfectly. An error message that appears during correct operation teaches the reader to
        # ignore error messages.
        # Listing the tags and matching in PowerShell asks the same question with no error (the
        # registry's own data plane, 100.41 -- no az; an unreadable registry answers no tags).
        $tags = @(Get-PimAcrRepositoryTags -Registry $AcrName -Repository $ImageRepo) |
                Where-Object { "$_".Trim() }
        return ([bool](@($tags) -contains "$tag".Trim()))
    } catch { return $null }
}
function Test-AcaEnvPresent {
    <#
      🔴 THE PROBE MUST TEST WHAT THE STEP BUILDS, NOT ITS FIRST ARTEFACT.

      This used to return $true as soon as the ACA ENVIRONMENT existed. But the INFRA step's job is
      the environment AND the container apps, and the environment is created FIRST -- so any run
      that died after the environment (this one did, on the missing AcrPull identity) left a
      half-built environment that every later run reported as "target already current" and SKIPPED.
      The apps were then never created, and the deploy failed downstream in `schema` with a
      confusing "no requested app exists", pointing at the wrong step entirely.

      Across 25 customer tenants that is the difference between "one deploy needs a re-run" and
      "one tenant is permanently half-built and the tool refuses to touch it".

      Same family as the SEC-08 read-probe-guarding-a-write: the capability being probed must be
      the capability being used.

      🔴 BUG-46 -- AND IT WAS STILL NOT ENOUGH. Widening the probe from "environment" to
      "environment + Manager app" fixed the case that had just been seen and stopped one artefact
      short of the truth again. In `cron` mode the INFRA step also creates the **tick Job** and --
      the part that actually matters -- **grants its identity a SQL contained user and Graph
      app-roles**. On the internal environment the environment existed, the Manager existed, and the tick Job existed,
      so this returned "already current" and the step was skipped on every re-run. But BUG-44 had
      killed the previous run *between* creating the Job and granting it anything, so the grants
      were permanently missing and the only thing that could have created them was the step this
      probe kept skipping. The Job then ran every five minutes, could not log in to SQL, gated every
      job off and exited 0 (BUG-45). A green deploy, a green Job, and no work being done.

      So the probe now tests the LAST thing the step does, not the first: the app-role assignments.
      Absent or unreadable => NOT current => re-run INFRA, which is idempotent and cheap. Being
      wrong in that direction costs one re-run; being wrong the other way costs a tenant.
    #>
    if (-not $hosted) { return $false }       # non-hosted: infra step is the VM host (handled below)
    if (-not (Test-PimDeployRest) -or -not "$ResourceGroup".Trim() -or -not "$SubscriptionId".Trim()) { return $null }
    try {
        $eObj = Get-PimArmAcaEnv -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $EnvName -ErrorAsNull
        $e = "$($eObj.name)"
        if (-not "$e".Trim()) { return $false }
        # ENV-CAPACITY-1: one Azure left Failed is not "there" -- INFRA decides (_PimAcaEnvironment.ps1)
        if ("$($eObj.properties.provisioningState)".Trim() -match '^(?i)(Failed|Canceled)$') {
            Write-Host "  infra: ACA environment '$EnvName' was left '$($eObj.properties.provisioningState)' by Azure -- re-running INFRA." -ForegroundColor Yellow
            return $false
        }
        # The environment exists. Now the part that actually matters: does the MANAGER app exist?
        $mApp = Get-PimArmAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $ManagerApp -ErrorAsNull
        $m = "$($mApp.name)"
        if (-not "$m".Trim()) {
            Write-Host "  infra: ACA environment '$EnvName' exists but app '$ManagerApp' does NOT -- half-built; re-running INFRA." -ForegroundColor Yellow
            return $false
        }
        # 🔴 EXISTING IS NOT PROVISIONED, AND THAT DISTINCTION COST A WHOLE DEPLOY.
        # An app whose creation FAILED still answers `containerapp show` with its name -- so this
        # probe said "already current" about an app in provisioningState=Failed with ZERO revisions
        # and no ingress FQDN. Every re-run then skipped INFRA, the only step that could repair it,
        # and the deploy died four steps later in easyauth with
        #     no ingress FQDN on ca-pim-manager -- is ingress enabled?
        # which points at ingress configuration and is nothing to do with it.
        # 🔑 THE CAUSE IS WORTH KNOWING because it will recur on every greenfield: the app is created
        # seconds after its identity is granted AcrPull, and AZURE RBAC HAS NOT PROPAGATED YET --
        #     unable to pull image using Managed identity id-pim-<token> for registry acrpim<token>
        # The grant is correct; it is simply not effective yet. Re-running INFRA once the assignment
        # has landed creates the app cleanly, which is exactly what this probe must allow to happen.
        # Same §45.1 rule as the comments above: a repair gated on a condition that cannot observe
        # the thing being repaired is not a repair.
        $mState = "$($mApp.properties.provisioningState)"
        $mFqdn  = "$($mApp.properties.configuration.ingress.fqdn)"
        if ("$mState".Trim() -and "$mState".Trim() -notmatch '(?i)^Succeeded$') {
            Write-Host "  infra: app '$ManagerApp' exists but provisioningState='$mState' (not Succeeded) -- it never came up; re-running INFRA." -ForegroundColor Yellow
            Write-Host "         On a greenfield this is usually AcrPull RBAC that had not propagated when the app was first created." -ForegroundColor DarkGray
            return $false
        }
        if (-not "$mFqdn".Trim()) {
            Write-Host "  infra: app '$ManagerApp' has NO ingress FQDN -- Easy Auth and every client need one; re-running INFRA." -ForegroundColor Yellow
            return $false
        }
        # 🔴 WITH PRIVATE SQL, INFRA IS THE ONLY THING THAT CAN APPLY MANAGER ACCESS -- so if the
        # bootstrap job does not carry the CURRENT SuperAdmin list, infra is NOT current.
        # The `access` step cannot write to a private store itself; it hands the work to the
        # bootstrap job, and only INFRA stamps the list onto that job and runs it. Once an
        # environment converged, infra was skipped, the job kept whatever list it had (or none), and
        # `access` reported success against a job that had never been told. Measured at a customer
        # 2026-09-12: a green end-to-end deploy, and no SuperAdmin in the Manager.
        # 🪤 Being wrong here costs one idempotent re-run of infra. Being wrong the other way costs
        # the environment its administrators, silently -- the same asymmetry as the BUG-49/51 checks
        # above, which is why this belongs in the probe and not in a warning.
        # FIRST-SUPERADMIN-1 (Invardia 2026-11-20): the job carries NO SuperAdmin any more (framework SEC-08 point 8), so a
        # missing PIM_DBINIT_MANAGER_ACCESS is no reason to re-run INFRA. The first SuperAdmin reaches a private store through
        # ONE Key Vault secret; a lost / refused one is re-issued by the 'access' step for the same installing person.
        # 🔴 THE SAME LESSON AGAIN, ONE ARTEFACT FURTHER OUT (BUG-49/BUG-51).
        # The INFRA step now also peers the spoke VNet, publishes the environment's default
        # domain, and grants the workload identities their ARM role. If this probe does not test
        # those, then the FIRST re-run of any environment deployed before they existed reports
        # "already current" and skips the only step that could create them -- which is precisely
        # how BUG-44's missing grants became permanent. Being wrong here costs one idempotent
        # re-run; being wrong the other way costs a tenant its reachability, invisibly.
        if ("$HubVnetName".Trim() -and "$HubVnetResourceGroup".Trim() -and "$VnetName".Trim()) {
            $spokeShort = "$VnetName".ToLowerInvariant(); if ($spokeShort -like 'vnet-*') { $spokeShort = $spokeShort.Substring(5) }
            $hubShort   = "$HubVnetName".ToLowerInvariant(); if ($hubShort -like 'vnet-*') { $hubShort = $hubShort.Substring(5) }
            $peerState = "$((Get-PimArmVnetPeering -SubscriptionId $SubscriptionId -ResourceGroup $VnetResourceGroup -VnetName $VnetName -Name "$spokeShort-to-$hubShort" -ErrorAsNull).properties.peeringState)"
            if ("$peerState".Trim() -ne 'Connected') {
                Write-Host "  infra: spoke VNet '$VnetName' is NOT peered to '$HubVnetName' (state='$peerState') -- the Manager has no route from any client; re-running INFRA." -ForegroundColor Yellow
                return $false
            }
        }
        # ARM rights on the identity that actually reconciles: the tick Job in cron mode, the
        # Manager otherwise. Zero role assignments = PIM's Azure half is blind (BUG-51).
        if (-not $SkipAzureRbac -and "$SubscriptionId".Trim()) {
            # BUG-215: the subscription is named on both -- a bare call read whatever subscription was the default.
            # IDENTITY-MOVE-1 (3.0.67): the identity it SIGNS IN AS -- the retired system identity of a moved install holds nothing,
            # so this probe said "re-running INFRA" on every run
            $rbacOid = $(if ($WorkerMode -eq 'cron') { Get-PimSignInPrincipalId -Resource (Get-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $TickJobName -ErrorAsNull) }
                         else { Get-PimSignInPrincipalId -Resource $mApp })
            if ("$rbacOid".Trim()) {
                $armRoles = @()
                try { $armRoles = @(Get-PimArmRoleAssignments -Scope "/subscriptions/$SubscriptionId" -PrincipalId "$rbacOid".Trim() -SubscriptionId $SubscriptionId | ForEach-Object { "$($_.id)" } | Where-Object { "$_".Trim() }) } catch { $armRoles = @() }
                $armRoles = @($armRoles).Count
                if ("$armRoles".Trim() -and [int]"$armRoles".Trim() -eq 0) {
                    Write-Host "  infra: workload identity holds NO Azure role assignment on /subscriptions/$SubscriptionId -- PIM's Azure half is blind (azure-scopes=0); re-running INFRA." -ForegroundColor Yellow
                    return $false
                }
            }
        }

        # always-on mode: the worker apps are the workload and the Manager standing means the loop
        # ran. cron mode: the tick Job is the workload, so keep going.
        if ($WorkerMode -ne 'cron') { return $true }
        $jobOid = Get-PimSignInPrincipalId -Resource (Get-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $TickJobName -ErrorAsNull)   # IDENTITY-MOVE-1 (3.0.67)
        if (-not "$jobOid".Trim()) {
            Write-Host "  infra: tick Job '$TickJobName' is missing (or has no identity) -- half-built; re-running INFRA." -ForegroundColor Yellow
            return $false
        }
        # The Job exists. Its GRANTS are the step's real output -- and they are what BUG-44 skipped.
        # BUG-215: read in -TenantId by name, not in whatever tenant the default az account is in.
        # Unreadable is "cannot tell" ($null -> NEEDED, the fail-safe), never "zero".
        $ra = Invoke-PimTenantGraphGet -Path "/servicePrincipals/$("$jobOid".Trim())/appRoleAssignments"
        if ($null -eq $ra) { return $null }
        $roles = @(@($ra.value) | Where-Object { $_ -and "$($_.id)".Trim() }).Count
        if ($roles -eq 0) {
            Write-Host "  infra: tick Job '$TickJobName' exists but its identity holds NO Graph app-roles -- the grant step never completed; re-running INFRA." -ForegroundColor Yellow
            return $false
        }
        return $true
    } catch { return $null }
}
$script:PimSqlHostResolvable = $null
function Test-PimSqlHostResolvable {
    # 🪤 BUG-249 (live E2E build, 2026-09-23): on a GREENFIELD tenant the SQL server does not exist
    # yet, and both DETECT probes below still ran Invoke-PimUpdate's column read -- one failed
    # connect ("No such host is known") PER TABLE, each with SqlClient's retries. The deploy sat
    # silent for many minutes before printing its plan, which reads exactly like a hang. A name that
    # does not resolve cannot answer either probe, so both return "unknown" (=> needed) at once.
    # Cached: asked once per run.
    if ($null -ne $script:PimSqlHostResolvable) { return $script:PimSqlHostResolvable }
    $h = "$SqlServerFqdn".Trim()
    if (-not $h -and "$SqlConnectionString" -match '(?i)(?:Server|Data Source)\s*=\s*(?:tcp:)?([^,;]+)') { $h = $Matches[1].Trim() }
    if (-not $h) { $script:PimSqlHostResolvable = $true; return $true }   # nothing to judge -- let the probe decide
    try { [void][System.Net.Dns]::GetHostAddresses($h); $script:PimSqlHostResolvable = $true }
    catch {
        $script:PimSqlHostResolvable = $false
        Write-Host "  sql: '$h' does not resolve (greenfield -- prereq creates it); schema + code probes skipped, both steps NEEDED." -ForegroundColor Yellow
    }
    return $script:PimSqlHostResolvable
}
function Test-SchemaConformant {
    # reuse Invoke-PimUpdate's SQL DETECT (it reads the deployed columns + builds the plan). We do
    # NOT duplicate that logic -- we call the detect-only path and read SqlUpdateRequired.
    if (-not "$SqlConnectionString".Trim()) { return $null }   # cannot read => run schema step
    # 🪤 A PRIVATE SQL SERVER CANNOT BE PROBED FROM HERE EITHER, and trying costs the full connect
    # timeout ON EVERY DEPLOY before answering "unknown" -- the same answer this line gives for
    # free. The schema step itself is owned by the in-cloud bootstrap in this topology.
    if ($script:PimSqlViaJob) { return $null }
    if (-not (Test-PimSqlHostResolvable)) { return $null }
    try {
        $upd = Join-Path $here 'Invoke-PimUpdate.ps1'
        $det = & $upd -Source $Source @scenarioArgs @sqlAuthArgs -DetectOnly -SqlConnectionString $SqlConnectionString `
                    -ResourceGroup $ResourceGroup -ManagerApp $ManagerApp -ImageTag $ImageTag 6>$null
        $last = @($det) | Where-Object { $_ -and ($_.PSObject.Properties.Name -contains 'SqlUpdateRequired') } | Select-Object -Last 1
        if ($last) { return (-not [bool]$last.SqlUpdateRequired) }
        return $null
    } catch { return $null }
}
function Test-ManagerImageCurrent {
    # reuse Invoke-PimUpdate's GUI DETECT (pulled content hash vs running image). Same as above:
    # detect-only, read GuiUpdateRequired. Unknown => run the code step.
    if (-not (Test-PimSqlHostResolvable)) { return $null }   # BUG-249 -- greenfield: nothing to compare against
    try {
        $upd = Join-Path $here 'Invoke-PimUpdate.ps1'
        $det = & $upd -Source $Source @scenarioArgs @sqlAuthArgs -DetectOnly -SqlConnectionString $SqlConnectionString `
                    -ResourceGroup $ResourceGroup -ManagerApp $ManagerApp -ImageTag $ImageTag 6>$null
        $last = @($det) | Where-Object { $_ -and ($_.PSObject.Properties.Name -contains 'GuiUpdateRequired') } | Select-Object -Last 1
        if ($last) { return (-not [bool]$last.GuiUpdateRequired) }
        return $null
    } catch { return $null }
}

# Build the NEEDED facts. A fact of $true => the target is CURRENT => step NOT needed.
# Get-PimDeployAllPlan wants NEEDED=$true to RUN, so we invert "present/current" facts.
# TEST SEAM: when a -StepRunner is injected the whole flow runs OFFLINE, so we must NOT call the
# side-effecting az/SQL fact probes (they'd hit real Azure, be slow, and make the plan depend on
# the host's logged-in tenant). With the seam present, every step is NEEDED (the fail-safe default)
# so the full ordered plan flows through the injected runner.
$facts = @{}
if (-not $ValidateOnly) {
    if ($StepRunner) {
        $facts['appreg'] = $true; $facts['infra'] = $true; $facts['schema'] = $true; $facts['code'] = $true
        $facts['prereq'] = $true; $facts['image'] = $true   # BUG-68 -- the seam must offer every catalog step
    } else {
        if ($SkipAppReg) {
            # Say it out loud. A skipped step that prints nothing is indistinguishable from a step
            # that ran, which is exactly how a half-deployed environment gets called deployed.
            Write-Host "  appreg: SKIPPED by -SkipAppReg (app-registration assumed provisioned out of band)" -ForegroundColor Yellow
            $facts['appreg'] = $false
        } else {
            $appRegPresent = Test-EngineAppRegPresent
            if ($null -eq $appRegPresent) {
                # NOT the same as absent, and the difference decides whether this deploy can work.
                Write-Host "  appreg: presence UNDETERMINED (no Graph read with this identity) -- assuming NEEDED." -ForegroundColor Yellow
                Write-Host "          If it already exists, re-run with -SkipAppReg." -ForegroundColor DarkGray
            }
            $facts['appreg'] = if ($null -eq $appRegPresent) { $true } else { -not $appRegPresent }  # missing => needed
        }

        # BUG-68: prereq + image, both probed the same idempotent way as everything else. They sit
        # BEFORE infra's fact deliberately -- on a greenfield tenant infra's probe cannot even run
        # (no resource group), and reading these first is what makes the plan legible.
        # $PrereqIdentityName defaults to the script's own convention so the probe tests the REAL
        # identity rather than an empty name that would always read "missing".
        # NAMING-PROGRAMME-1: the EXISTING one, in order (id-pim-pull, then an existing install's id-pim-<token>); none = a new
        # install, whose prereq creates id-pim-pull -- so the probe looks for that one.
        if (-not "$PrereqIdentityName".Trim()) {
            $pullObj0 = Resolve-PimDeployInstallIdentity -Role pull
            $PrereqIdentityName = if ($pullObj0) { "$($pullObj0.name)" } else { Get-PimPullIdentityName }
        }
        $prereqOk = Test-HostingPrereqsPresent
        $facts['prereq'] = if ($null -eq $prereqOk) { $true } else { -not $prereqOk }             # missing => needed

        $imgPresent = Test-ManagerImagePresent
        $facts['image'] = if ($null -eq $imgPresent) { $true } else { -not $imgPresent }          # absent => needed
        $acaPresent = Test-AcaEnvPresent
        $facts['infra'] = if ($null -eq $acaPresent) { $true } else { -not $acaPresent }             # missing => needed

        $schemaOk = Test-SchemaConformant
        $facts['schema'] = if ($null -eq $schemaOk) { $true } else { -not $schemaOk }                # drift => needed

        $imgCurrent = Test-ManagerImageCurrent
        $facts['code'] = if ($null -eq $imgCurrent) { $true } else { -not $imgCurrent }              # stale => needed
    }
}
# 'mailsender' and 'features' are ALWAYS needed, deliberately: both are idempotent (the mail
# setup re-ensures an existing mailbox, the baseline re-asserts gates that are already on), and
# there is no cheap, trustworthy "is it current?" probe for either. The failure they exist to
# prevent -- a deployed-but-inert tenant -- is silent, so the fail-safe is to re-assert every
# deploy rather than to skip on an inference. Both honour -WhatIf through the same gate.
$facts['mailsender'] = $true
$facts['features']   = $true
# INSTALL-HARDEN-1: the alert recipients are re-asserted every deploy (never overwritten when set); the end-of-install verify
# runs unless a caller that runs its own asked to skip it.
$facts['alerting']       = $true
$facts['verify-install'] = (-not $SkipInstallVerify)
# verify is always NEEDED (always prove a deploy) unless explicitly skipped.
$facts['verify'] = (-not $SkipVerify)

# =============================================================================
# PLAN -- the pure core fixes the order + gate/skip/no-op decisions.
# =============================================================================
# $hosted may have been corrected from the descriptor (BUG-67) -- pass it, or the plan re-derives
# the stale value from $Source and disagrees with the runner about which infra path to take.
$planArgs = @{}
# Pass the CORRECTED value whenever anything corrected it -- a descriptor, or the -Scenario rule
# above. Without this the plan re-derives hosted from the update source and silently disagrees with
# the steps that already ran against the corrected value.
if ($Descriptor -or $Scenario -or $NotHosted) { $planArgs['HostedOverride'] = $hosted }
# framework 8.6: with an enrollment key the plan carries 'enroll' (first) and 'licence' (after features). Without one the
# plan is built exactly as before -- the switch is not even passed.
if ($script:PimEnrolling) { $planArgs['Enrollment'] = $true; $facts['enroll'] = $true; $facts['licence'] = $true }
$plan = Get-PimDeployAllPlan -Source $Source -Facts $facts -Apply:$applyGate -ValidateOnly:$ValidateOnly @planArgs

Write-Host ""
Write-Host "  DEPLOY-ALL PLAN ($(if($plan.whatIf){'WHATIF'}else{'APPLY'}); hosted=$($plan.hosted)):" -ForegroundColor Cyan
$i = 0
foreach ($s in $plan.steps) { $i++; Write-Host ("    {0}. {1,-8} [{2,-20}] {3}" -f $i, $s.key, $s.action, $s.reason) }
Write-Host ""

# =================================================================================================
# NO-PERSON-DB-ADMIN D1 (framework 12.23 / SEC-08, owner 2026-11-03 "make it the rule") -- WHO IS A DATABASE ADMIN THIS RUN.
# A signed-in person against public SQL: the database job decides. It EXISTS (an existing install) -> the steps that need a
# database admin run through it and the person is added only for a step that still connects as the person (D2 open) and
# really runs. It does NOT exist (a brand-new install) -> the time-boxed window: added, removed at the end, read back. A read
# that failed is never taken as "absent". Pure decision: _PimDbAdminWindow.ps1 (Get-PimDeployDbAdminPlan).
# =================================================================================================
if ($UseSignedInAccount -and -not $StepRunner -and -not $ValidateOnly -and "$SqlServerFqdn".Trim() -and -not $script:PimSqlViaJob) {
    $dbState = 'unknown'
    if ("$SubscriptionId".Trim() -and "$ResourceGroup".Trim() -and (Test-PimDeployRest)) {
        $dbCands = @("$DbInitJobName".Trim())
        try { $dbNew = Get-PimInstallNameNewDefaults; if ($dbNew.Contains('dbinit')) { $dbCands += "$($dbNew['dbinit'])" } } catch { }
        $dbStates = @(); $dbPresentJob = $null
        foreach ($dbn in @($dbCands | Where-Object { $_ } | Select-Object -Unique)) {
            $dbJob = $null; $dbErr = ''
            try { $dbJob = Get-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $dbn } catch { $dbErr = "$($_.Exception.Message)"; if (-not $dbErr) { $dbErr = 'read failed' } }
            $st1 = ConvertTo-PimDbJobState -Job $dbJob -ReadError $dbErr
            $dbStates += $st1
            if ($st1 -eq 'present') { $script:PimDbJobName = $dbn; $dbPresentJob = $dbJob; break }
        }
        $dbState = $(if ($dbStates -contains 'present') { 'present' } elseif ($dbStates -contains 'unknown' -or -not $dbStates.Count) { 'unknown' } else { 'absent' })
    }
    $dbRun = @($plan.steps | Where-Object { $_.do -or "$($_.action)" -notmatch '^(?i)skip' } | ForEach-Object { "$($_.key)" })
    # NO-PERSON-DB-ADMIN D2: may the 'code' step roll WITHOUT the store? Only when an update ring governs the roll (the updater
    # carries PIM_UPDATE_RING, or this run installs one) -- with no ring the roll's ring gate reads the edition from the store.
    # An updater that could not be read = the safe side (the code step keeps the window, named in the plan).
    $dbUpdRing = ''; $dbUpdReadable = $false
    if ("$SubscriptionId".Trim() -and "$ResourceGroup".Trim() -and "$UpdateJobName".Trim() -and (Test-PimDeployRest)) {
        try {
            $dbUpdJob = Get-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name "$UpdateJobName".Trim()
            $dbUpdReadable = $true
            if ($dbUpdJob) { $dbUpdRing = "$((@(@(@($dbUpdJob.properties.template.containers) | Select-Object -First 1).env) | Where-Object { $_ -and "$($_.name)" -ceq 'PIM_UPDATE_RING' } | Select-Object -First 1).value)".Trim() }
        } catch { $dbUpdReadable = $false }
    }
    $dbPendDec = Get-PimUpdaterStepDecision -Scenario "$Scenario" -SourceUrlTemplate "$UpdateSourceUrlTemplate" -SkipUpdater:$SkipUpdater -UpdateSource "$UpdateSource"
    $dbPendRing = $(if ($script:PimDeployRingExplicit -and @($plan.steps | Where-Object { "$($_.key)" -eq 'updater' -and $_.do }).Count -and $dbPendDec -in @('install', 'install-community')) { [int]$UpdateRing } else { -1 })
    $script:PimDbCodeStore = Get-PimDbAdminCodeNeedsStore -UpdaterRing $dbUpdRing -PendingRing $dbPendRing -UpdaterReadable $dbUpdReadable
    # D2 (decision A): the schema goes through the job only when the job's OWN image is this deploy's version (nothing may be
    # written on the job, so it can only apply its own version's schema)
    $script:PimDbSchemaFit = Get-PimDbAdminSchemaJobFit -Job $dbPresentJob -DeployTag "$(Get-EffectiveImageTag)"
    $script:PimDbAdminPlan = Get-PimDeployDbAdminPlan -SignedIn $true -PublicSql $true -DbJobState $dbState -RunSteps $dbRun `
                                 -CallerOwnsWindow ([bool]($KeepSetupIdentityInSqlAdminGroup -or $SkipInstallVerify)) -DbJobName $script:PimDbJobName `
                                 -CodeNeedsStore ([bool]$script:PimDbCodeStore.needsStore) -SchemaViaJob ([bool]$script:PimDbSchemaFit.viaJob)
    foreach ($l in @($script:PimDbAdminPlan.lines)) { Write-Host "  $l" -ForegroundColor $(if ($script:PimDbAdminPlan.addPerson) { 'Yellow' } else { 'DarkGray' }) }
    if ("$($script:PimDbAdminPlan.mode)" -eq 'database-job' -and @($dbRun) -contains 'code') { Write-Host "    (code: $($script:PimDbCodeStore.reason))" -ForegroundColor DarkGray }
    if ("$($script:PimDbAdminPlan.mode)" -eq 'database-job' -and @($dbRun) -contains 'schema') { Write-Host "    (schema: $($script:PimDbSchemaFit.reason))" -ForegroundColor DarkGray }
    Write-Host ""
}

function Invoke-PimDeployDbJobStep {
    # NO-PERSON-DB-ADMIN D2 (Invardia decision A, 2026-11-20): ONE execution of this install's EXISTING database job for the
    # deploy's SCHEMA step -- started with the EMPTY body and nothing written on the job (no setting rides a start or the
    # definition; ACA-START-OVERRIDE + point 8). The job runs what its OWN definition says (its schema switch = the schema
    # upgrade of an existing store) on its OWN image -- the plan routes schema here only when that image carries this deploy's
    # version (Get-PimDbAdminSchemaJobFit). The job's identity is read back in the SQL admin group first; the person is never
    # added. _PimDbAdminWindow.ps1 Invoke-PimDeployDbJobRun.
    try {
        if (-not (Get-Command New-PimSqlAdminGroupInvokers -ErrorAction SilentlyContinue)) { . (Join-Path $here '_PimSqlAdminGroup.ps1') }
        $subJ = "$SubscriptionId".Trim()
        $subS = $(if ("$SqlSubscriptionId".Trim()) { "$SqlSubscriptionId".Trim() } else { $subJ })
        $invJ = New-PimSqlAdminGroupInvokers -SubscriptionId $subJ -TenantId $TenantId
        $sqlRgJ = $ResourceGroup
        try { $resJ = Resolve-PimSqlServerFromFqdn -Arm $invJ.Arm -SubscriptionId $subS -Server (("$SqlServerFqdn".Trim() -split '\.')[0]); if ($resJ) { $sqlRgJ = $resJ.resourceGroup } } catch { }
        $r = Invoke-PimDeployDbJobRun -Arm $invJ.Arm -Graph $invJ.Graph -SubscriptionId $subJ -ResourceGroup $ResourceGroup -JobName $script:PimDbJobName `
                 -SqlServerFqdn $SqlServerFqdn -SqlResourceGroupId "/subscriptions/$subS/resourceGroups/$sqlRgJ" -MaxPolls 90
    } catch { $r = [pscustomobject]@{ ok = $false; execution = ''; status = ''; reason = "the database job could not be run: $($_.Exception.Message)" } }
    $script:PimDbJobRun = @{ result = $r }
    Info "  database job: $($r.reason)"
    return $r
}

function Read-PimDeployStoreSetting {
    # NO-PERSON-DB-ADMIN decision A: ONE pim.Settings value READ ONLY, as whoever this deploy is (the signed-in person is NOT
    # added to anything for it). A refused / failed read is $null-with-a-reason -- the comparison then says it could not
    # compare, never that nothing changed. Returns @{ ok; value; reason }.
    param([Parameter(Mandatory)][string]$Name)
    if (-not "$SqlConnectionString".Trim()) { return @{ ok = $false; value = $null; reason = 'no -SqlConnectionString' } }
    try {
        if (-not (Get-Command Get-PimSqlSetting -ErrorAction SilentlyContinue)) {
            if (-not (Get-Command Get-PimChangeQueueDdl -ErrorAction SilentlyContinue)) { . (Join-Path $solRoot 'engine\_shared\PIM-ChangeQueue.ps1') }
            . (Join-Path $solRoot 'engine\_shared\PIM-SqlStore.ps1')
        }
        # the gates compare against the catalog's defaults too (a gate never stored rides its default)
        if ($Name -eq 'FeatureGates' -and -not (Get-Command Resolve-PimFeatureGate -ErrorAction SilentlyContinue)) { . (Join-Path $solRoot 'engine\_shared\PIM-FeatureCatalog.ps1') }
        # DATA-PIM-001: Manager access is the access table pim.AccessGrant (active grants) -- read in the old shape
        # { managerAccess = [{ identity; role; objectId }] } so every comparison here keeps working; pim.Settings ManagerAccess is not read
        if ($Name -eq 'ManagerAccess') { return (Read-PimDeployAccessGrantModel -ConnectionString $SqlConnectionString) }
        $v = Get-PimSqlSetting -ConnectionString $SqlConnectionString -Name $Name
        # resolved HERE (the catalog is loaded in this function's scope only): the effective gates, defaults included
        if ($Name -eq 'FeatureGates') { $v = [pscustomobject]@{ gates = (Resolve-PimFeatureGate -Raw $v).gates } }
        return @{ ok = $true; value = $v; reason = '' }
    } catch { return @{ ok = $false; value = $null; reason = "$((("$($_.Exception.Message)") -split "`n")[0])" } }
}

function Read-PimDeployAccessGrantModel {
    # DATA-PIM-001: the ACTIVE grants of pim.AccessGrant as { managerAccess = [{ identity; role; objectId }] }, read page by page.
    # A failed read = @{ ok = $false; reason } (never "empty"). Returns @{ ok; value; reason }.
    param([Parameter(Mandatory)][string]$ConnectionString)
    try {
        if (-not (Get-Command Get-PimAccessGrantAll -ErrorAction SilentlyContinue)) { . (Join-Path $solRoot 'engine\_shared\PIM-AccessGrant.ps1') }
        $all = Get-PimAccessGrantAll -ConnectionString $ConnectionString -ActiveOnly
        if (-not $all.ok) { return @{ ok = $false; value = $null; reason = "the access table could not be read: $($all.error)" } }
        $list = @($all.rows | ForEach-Object { $e = ConvertTo-PimAccessGrantEntry -Row $_; [pscustomobject]@{ identity = $e.identity; role = $e.role; objectId = $e.objectId } })
        return @{ ok = $true; value = [pscustomobject]@{ managerAccess = $list }; reason = '' }
    } catch { return @{ ok = $false; value = $null; reason = "$((("$($_.Exception.Message)") -split "`n")[0])" } }
}

function Get-PimDeployFirstAdminInstaller {
    # FIRST-SUPERADMIN-1: WHO runs this deploy -- the oid / sign-in name of THIS process's own ARM sign-in token (never a
    # parameter). An application sign-in = no person (ok = $false, said).
    $tok = ''
    try { $tok = "$(if ($global:PIM_SetupRestStub) { $global:PIM_SetupTokenStub } else { Get-PimRestToken -Resource 'arm' -TenantId $TenantId })" } catch { $tok = '' }
    # Support-app install: ONLY the customer's named administrator (-FirstSuperAdminUpn), looked up in THIS tenant's directory
    # (Member + enabled) -- else nobody, said (Resolve-PimFirstAdminSubjectLive / Get-PimFirstAdminSubject)
    $faGraph = { param($m, $p, $b) if ($global:PIM_SetupGraphStub) { & $global:PIM_SetupGraphStub $m $p $b } elseif ($null -ne $b) { Invoke-PimGraph -Method $m -Path $p -Body $b } else { Invoke-PimGraph -Method $m -Path $p } }
    # ONE lookup per run (the 'access' step and the end-of-install check ask the same question)
    if ($script:PimDeployFirstAdminSubject) { return $script:PimDeployFirstAdminSubject }
    $s = Resolve-PimFirstAdminSubjectLive -Token $tok -TenantId $TenantId -NamedUpn $FirstSuperAdminUpn -Graph $faGraph -SupportState $global:InvardiaSupportState
    foreach ($n in @($s.notes)) { if ($n) { Warn "  first SuperAdmin: $n" } }
    if ($s.ok -and $s.namedBy) { Info "  first SuperAdmin: $($s.reason)" }
    if ("$tok".Trim()) { $script:PimDeployFirstAdminSubject = $s }
    return $s
}

function Get-PimDeployFirstAdminVaultId {
    # FIRST-SUPERADMIN-1: the install's own vault -- -KeyVaultName, else kv-pim-<token> (-PrereqToken, else the SQL server's
    # sql-pim-<token>). '' when no name can be had.
    $n = Get-PimDeployOwnVaultName
    if (-not $n -or -not "$SubscriptionId".Trim() -or -not "$ResourceGroup".Trim()) { return '' }
    return "/subscriptions/$("$SubscriptionId".Trim())/resourceGroups/$("$ResourceGroup".Trim())/providers/Microsoft.KeyVault/vaults/$n"
}

function Get-PimDeployOwnVaultName {
    # the NAME of the install's own vault (Get-PimDeployFirstAdminVaultId), without needing the subscription or resource group to be known
    $tok = "$PrereqToken".Trim(); if (-not $tok -and "$SqlServerFqdn" -match '^(?i)sql-pim-([a-z0-9]+)\.') { $tok = $Matches[1] }
    $n = "$KeyVaultName".Trim().ToLowerInvariant()
    if (-not $n -and $tok) { $n = "kv-pim-$(("$tok".ToLowerInvariant()) -replace '[^a-z0-9]', '')"; if ($n.Length -gt 24) { $n = $n.Substring(0, 24).TrimEnd('-') } }
    return $n
}

function Invoke-PimDeployFirstAdminPublic {
    <#
      FIRST-SUPERADMIN-1 item 7: a PUBLIC-SQL install -- the installer writes the store directly (the person's SQL window), with
      the SAME binding as the private path: the installing person's oid, seededBy first-install, ONLY when ManagerAccess holds no
      SuperAdmin (never overwritten), read back, FirstAdminSeed recorded. Returns @{ ok; ran; detail }.
    #>
    param([Parameter(Mandatory)][object]$Installer)
    try {
        if (-not (Get-Command Get-PimSqlSettingRaw -ErrorAction SilentlyContinue)) {
            if (-not (Get-Command Get-PimChangeQueueDdl -ErrorAction SilentlyContinue)) { . (Join-Path $solRoot 'engine\_shared\PIM-ChangeQueue.ps1') }
            . (Join-Path $solRoot 'engine\_shared\PIM-SqlStore.ps1')
        }
        if ($UseSignedInAccount -and (Get-Command Connect-PimSignedInSql -ErrorAction SilentlyContinue)) { [void](Connect-PimSignedInSql -TenantId $TenantId) }
        $cs = $(if ("$SqlConnectionString".Trim()) { "$SqlConnectionString" } else { Get-PimSqlConnectionString -Server $SqlServerFqdn -Database $SqlDatabase })
        # DATA-PIM-001: the access table pim.AccessGrant (the schema step created it); a failed read writes nothing
        $entries = $null
        $agRead = Read-PimDeployAccessGrantModel -ConnectionString $cs
        if (-not $agRead.ok) { return @{ ok = $false; ran = $true; detail = "first SuperAdmin: the access table could not be read ($($agRead.reason)) -- refusing to write an unread access model" } }
        $entries = @(ConvertTo-PimFirstAdminAccessEntries -Raw $agRead.value)
        $seed = @{ objectId = "$($Installer.objectId)"; userPrincipalName = "$($Installer.userPrincipalName)" }
        $plan = Get-PimFirstAdminSeedPlan -Entries $entries -Seed $seed
        if (-not $plan.seed) { return @{ ok = $true; ran = $false; detail = "first SuperAdmin: $($plan.reason) -- nothing written (others are added in PIM Manager > Settings > Manager access & roles)" } }
        # SEC-104: a NEW install gives a signed-in person without a role no access -- decided before the first grant exists
        if (Get-Command Set-PimAccessNewInstallDefaultRole -ErrorAction SilentlyContinue) {
            $ndR = Set-PimAccessNewInstallDefaultRole -ConnectionString $cs; Write-Host "  first SuperAdmin: $($ndR.detail)"
            if ($ndR.wrote) { try { Write-PimSqlAuditEvent -ConnectionString $cs -Actor "installer:$($Installer.objectId)" -ActorSource 'installer' -Action 'access.default-role' -Target 'settings:HostedDefaultRole' -After @{ role = 'None' } -Result 'ok' } catch { Warn "  first SuperAdmin: the setting for people without a role was not audited ($($_.Exception.Message))" } }
        }
        # DATA-PIM-001: ONE grant through pim.usp_AccessGrantSet (GrantedBy 'first-install'; audited by the procedure), in the
        # installing person's own tenant
        $faTidW = "$($Installer.tenantId)".Trim(); if (-not $faTidW) { $faTidW = "$TenantId".Trim() }
        $faW = Invoke-PimAccessGrantChange -ConnectionString $cs -Action 'set' -ObjectId "$($Installer.objectId)" -TenantId $faTidW -Role 'SuperAdmin' `
                   -DisplayName "$($Installer.userPrincipalName)" -GrantedBy (Get-PimFirstAdminSeededBy) -Reason 'the first SuperAdmin (installer)' `
                   -Actor $(if ($Installer['namedBy']) { "support-app:$($Installer['namedBy'].appId)" } else { "installer:$($Installer.objectId)" }) -ActorSource 'installer'
        if (-not $faW.ok) { return @{ ok = $false; ran = $true; detail = "first SuperAdmin: not written ($($faW.error))" } }
        $faAl = Get-PimAccessGrantAlertLine -Result $faW; if (-not $faAl.ok) { Warn "  first SuperAdmin: $($faAl.text)" }   # ACCESS-ALERT-QUEUE-1
        $agBack = Read-PimDeployAccessGrantModel -ConnectionString $cs
        $back = @(if ($agBack.ok) { ConvertTo-PimFirstAdminAccessEntries -Raw $agBack.value })
        if (-not (Test-PimFirstAdminSeedLanded -Entries $back -ObjectId "$($Installer.objectId)")) { return @{ ok = $false; ran = $true; detail = 'first SuperAdmin: written but NOT read back -- nobody can administer this environment yet' } }
        try {
            $rec = New-PimFirstAdminSeedRecord -State 'used' -ObjectId "$($Installer.objectId)" -Reason 'written by the installer (public SQL)' `
                       -NamedBy $Installer['namedBy'] -Named "$($Installer.userPrincipalName)"
            Set-PimSqlSetting -ConnectionString $cs -Name (Get-PimFirstAdminSettingName) -ValueJson (ConvertTo-Json -InputObject $rec -Depth 6 -Compress)
            # the install's audit: who became the first SuperAdmin -- for a Support-app install who was named, by which Support
            # app, with its session's reason / ticket, and the object id (-After = the record)
            $nbA = $Installer['namedBy']
            $aActor = $(if ($nbA) { "support-app:$($nbA.appId)" } else { "installer:$($Installer.objectId)" })
            $aTarget = $(if ($nbA) { "used; $($Installer.userPrincipalName) named by the Invardia Support app $($nbA.appId)" } else { 'used' })
            if (Get-Command Write-PimSqlAuditEvent -ErrorAction SilentlyContinue) {
                try { Write-PimSqlAuditEvent -ConnectionString $cs -Actor $aActor -ActorSource 'installer' -Action 'first-superadmin' -Target $aTarget -After $rec -Result 'used' } catch { Warn "  first SuperAdmin: not audited ($($_.Exception.Message))" }
            }
        } catch { Warn "  first SuperAdmin: the answer could not be recorded ($($_.Exception.Message))" }
        return @{ ok = $true; ran = $true; detail = "first SuperAdmin: $($Installer.userPrincipalName) (bound to its object id), read back" }
    } catch { return @{ ok = $false; ran = $true; detail = "first SuperAdmin: not written ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
}

function Invoke-PimDeployFirstAdminRecovery {
    <#
      FIRST-SUPERADMIN-1 (B): a PRIVATE install re-run. A SuperAdmin KNOWN to exist (the store was readable) = nothing. Else, by
      Get-PimFirstAdminIssueDecision: the SAME installing person (the vault's issuer tag) writes a FRESH secret (new nonce, new
      48 h) + the job identity's grant, starts the database job with the EMPTY body (it reads the secret; never overwrites a
      SuperAdmin), then removes the grant once the secret is gone (read back). A DIFFERENT person writes nothing. The job must
      know the vault (PIM_KeyVaultId on its definition -- an install set up before this release does not; said, nothing
      written). -Store = Read-PimDeployStoreSetting's answer. Returns @{ ok; ran; detail }.
    #>
    param([Parameter(Mandatory)][object]$Installer, [AllowNull()][object]$Store = $null)
    $readable = [bool]($Store -and $Store.ok); $has = $false
    if ($readable) { try { $has = Test-PimFirstAdminHasSuperAdmin -Entries @(ConvertTo-PimFirstAdminAccessEntries -Raw $Store.value) } catch { $readable = $false } }
    if ($readable -and $has) { return @{ ok = $true; ran = $false; detail = 'first SuperAdmin: a SuperAdmin exists -- nothing written' } }
    if (-not $script:PimSqlViaJob) {
        if ($readable) { return @{ ok = $false; ran = $false; detail = 'first SuperAdmin: the store holds NO SuperAdmin -- NOBODY can administer this environment yet. The installing person re-runs the installer, or an operator grants one with tools/setup/Set-PimManagerAccess.ps1' } }
        return @{ ok = $true; ran = $false; detail = 'first SuperAdmin: the store could not be read from here -- nothing written' }
    }
    if ($script:PimFirstAdminByInfra) { return @{ ok = $true; ran = $false; detail = 'first SuperAdmin: handed to the database job by infra in this run' } }
    $vid = Get-PimDeployFirstAdminVaultId
    if (-not $vid) { return @{ ok = $true; ran = $false; detail = 'first SuperAdmin: the install''s Key Vault is not known (-KeyVaultName) -- nothing written' } }
    try {
        if (-not (Get-Command New-PimSqlAdminGroupInvokers -ErrorAction SilentlyContinue)) { . (Join-Path $here '_PimSqlAdminGroup.ps1') }
        $inv = New-PimSqlAdminGroupInvokers -SubscriptionId "$SubscriptionId".Trim() -TenantId $TenantId
        $job = Invoke-PimFirstAdminArmGet -Arm $inv.Arm -Path "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.App/jobs/$DbInitJobName`?api-version=$(Get-PimDbAdminJobApi)"
        if (-not $job) { return @{ ok = $true; ran = $false; detail = "first SuperAdmin: no database job '$DbInitJobName' -- nothing written" } }
        $jEnv = @(@($job.properties.template.containers)[0].env)
        $jVault = "$(@($jEnv | Where-Object { "$($_.name)" -ceq (Get-PimFirstAdminVaultEnvName) }) | Select-Object -First 1 | ForEach-Object { $_.value })".Trim()
        if ($jVault -ine $vid) { return @{ ok = $true; ran = $false; detail = "first SuperAdmin: the database job does not name the install's vault ($(Get-PimFirstAdminVaultEnvName)) -- nothing written (an install set up before this release keeps its SuperAdmins in the store)" } }
        $rec = ''
        $v = Invoke-PimFirstAdminArmGet -Arm $inv.Arm -Path "$vid`?api-version=$(Get-PimFirstAdminKvArmApi)"
        if (-not $v) { return @{ ok = $true; ran = $false; detail = 'first SuperAdmin: the install''s Key Vault was not found -- nothing written' } }
        if ($v.tags) { $rec = "$($v.tags.(Get-PimFirstAdminIssuerTag))" }
        $dec = Get-PimFirstAdminIssueDecision -Installer $Installer -StoreReadable $readable -StoreHasSuperAdmin $has -RecordedIssuerOid $rec
        if (-not $dec.write) { return @{ ok = $true; ran = $false; detail = "first SuperAdmin: $($dec.reason)" } }
        $idp = Get-PimDbJobIdentityPrincipal -Job $job
        if (-not $idp.ok) { return @{ ok = $false; ran = $false; detail = "first SuperAdmin: $($idp.reason) -- nothing written" } }
        if ($WhatIfPreference -or ($PSCmdlet -and -not $PSCmdlet.ShouldProcess($vid, 'write a fresh first-SuperAdmin secret and run the database job'))) { return @{ ok = $true; ran = $false; detail = 'skipped by ShouldProcess' } }
        $iss = Invoke-PimFirstAdminSecretIssue -Arm $inv.Arm -VaultId $vid -Installer $Installer -JobPrincipalId "$($idp.principalId)"
        foreach ($l in @($iss.lines)) { Info "  $l" }
        if (-not $iss.ok) { return @{ ok = $false; ran = $true; detail = "first SuperAdmin: $($iss.reason)" } }
        $script:PimDbJobName = $DbInitJobName
        $run = Invoke-PimDeployDbJobStep
        $trim = Invoke-PimFirstAdminGrantTrim -Arm $inv.Arm -VaultId $vid
        foreach ($l in @($trim.lines)) { if ($trim.ok -and -not $trim.secretPresent) { Info "  $l" } else { Warn "  $l" } }
        if (-not $run.ok) { return @{ ok = $false; ran = $true; detail = "first SuperAdmin: a fresh secret was written ($($dec.reason)) but the database job did not run: $($run.reason)" } }
        if ($trim.secretPresent) { return @{ ok = $false; ran = $true; detail = 'first SuperAdmin: the database job ran but did NOT use the secret -- its log names why' } }
        return @{ ok = $true; ran = $true; detail = "first SuperAdmin: $($dec.reason); the database job used it" }
    } catch { return @{ ok = $false; ran = $true; detail = "first SuperAdmin: not done ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
}

function Get-PimDeployAllStepChanges {
    # framework 12.7 -- PURE given the script's parameters: what ONE step would create / grant, as lines "object -- permission
    # @ scope". Printed under the plan in plan-only mode, so a preview names every change, not only the step. The full
    # list with reasons and undo is Invoke-PimDeployAll.doc.json (the documentation page).
    param([string]$Key)
    $rg = $(if ("$ResourceGroup".Trim()) { "$ResourceGroup".Trim() } else { '<resource group>' })
    $sub = $(if ("$SubscriptionId".Trim()) { "/subscriptions/$("$SubscriptionId".Trim())" } else { '<subscription>' })
    $sql = $(if ("$SqlServerFqdn".Trim()) { "$SqlServerFqdn".Trim() } else { '<SQL server>' })
    switch ($Key) {
        'enroll'     { @("Invardia: claim tenant $TenantId (environment, signed licence, install key)") }
        'appreg'     { @("Entra ID: app registration + service principal '$EngineAppDisplayName' with a certificate credential",
                         "Entra ID: Microsoft Graph application permissions with admin consent (the engine set) -> '$EngineAppDisplayName' @ tenant") }
        'prereq'     { @("Azure: resource group $rg, virtual network + subnet, container registry $AcrName ($AcrSku), Log Analytics workspace, managed identity, Azure SQL server $sql + database $SqlDatabase",
                         "Azure: AcrPull -> the pull identity @ registry $AcrName",
                         "Entra ID: group $SqlAdminGroupName (role-assignable) as the SQL server's Entra admin; members: the environment identities (never the Invardia Support app: it has its own database user)",
                         "Azure SQL: firewall rule AllowSetupHost for this host's public IP (removed at the end of the run)") }
        'image'      { @("Azure: build + push image $ImageRepo`:$(Get-EffectiveImageTag) in registry $AcrName (az acr build from this folder's source)") }
        'infra'      { @("Azure: Container Apps environment $EnvName ($Exposure), app $ManagerApp, job $TickJobName ($TickCron), bootstrap job $DbInitJobName",
                         "Entra ID: Microsoft Graph application permissions -> $TickJobName identity (the engine set) and $ManagerApp identity (the read-only set) @ tenant",
                         "Azure: $(@($AzureRbacRoles) -join ', ') -> $TickJobName identity @ $(if ("$AzureRbacManagementGroupId".Trim()) { "management group $AzureRbacManagementGroupId" } else { $sub })",
                         "Azure: Reader$(if ($EngineAzureRootUserAccessAdmin) { ' + User Access Administrator' }) -> $TickJobName identity @ tenant root management group$(if ($SkipEngineAzureRootAccess) { ' (skipped: -SkipEngineAzureRootAccess)' })",
                         "Azure: Reader -> $ManagerApp identity @ resource group $rg only (the System Documentation reads the architecture)",
                         "Azure SQL: the least-privilege model @ ${SqlDatabase}: a signed access procedure + one role per component; database users for $ManagerApp (pim_web) and $TickJobName (pim_engine), the updater pim_updater + db_ddladmin -- no db_datareader / db_datawriter") }
        'sqlaccess'  { @("Azure: subnet service endpoint Microsoft.Sql + a virtual network rule on $sql (Azure-services firewall rule verified)") }
        'schema'     { @("Azure SQL: idempotent schema upgrade of $SqlDatabase (never destructive)") }
        'mailsender' { @("Exchange Online: the shared sender mailbox$(if ("$MailSender".Trim()) { " $MailSender" }) + an Exchange RBAC send right scoped to that one mailbox for the Manager and tick identities") }
        'features'   { @("Azure SQL: pim.Settings feature gates ON: $(@($FeatureGates) -join ', ')") }
        'easyauth'   { @("Entra ID: the Manager's sign-in app registration + a federated credential for the Managers web identity (no client secret), delegated sign-in consent (openid, profile, email, User.Read) @ tenant",
                         "Entra ID: sign-in restricted (assignment required) to $(if (@($EasyAuthAllowedPrincipals).Count) { @($EasyAuthAllowedPrincipals) -join ', ' } elseif ($EasyAuthAllowAllTenantUsers) { 'a members-only dynamic group' } else { 'the principals already assigned' })") }
        'code'       { @("Azure: roll $ManagerApp (and the jobs) to image $(Get-EffectiveImageTag)") }
        # the ring the step really writes (framework INSTALL-1 point 4): explicit = that ring; not given = the job's recorded ring, a new job 3
        'updater'    { @("Azure: job $UpdateJobName ($UpdateCron, ring $(if ($script:PimDeployRingExplicit) { $UpdateRing } else { 'kept, or 3 on a new job' })) signing in as id-pim-updater when it is new (an existing job keeps its identity)",
                         "Azure: Contributor -> id-pim-updater @ $rg, and @ registry $AcrName only when it is in another resource group; AcrPull -> id-pim-updater @ registry $AcrName only when no image-pull identity is used",
                         "Azure: Key Vault Secrets Officer -> id-pim-updater @ PIM's own Key Vault $(Get-PimDeployOwnVaultName) only (given here when the vault is there, else by the step that makes it)",
                         "Entra ID: Microsoft Graph GroupMember.Read.All, Application.Read.All, Application.ReadWrite.OwnedBy, User.ReadBasic.All -> id-pim-updater @ tenant",
                         "Azure SQL: database user id-pim-updater in pim_updater + db_ddladmin (not db_owner) @ $SqlDatabase") }
        'access'     { @("Azure SQL: pim.Settings ManagerAccess SuperAdmin: the person running this deploy, bound to their object id$(if ("$FirstSuperAdminUpn".Trim()) { " (an Invardia Support-app deploy: the named administrator $("$FirstSuperAdminUpn".Trim()), looked up in the directory -- a Member, enabled account -- and bound to ITS object id)" }) (only when no SuperAdmin exists$(if ("$ManagerSuperAdmins".Trim()) { "; named, NOT seeded here: $ManagerSuperAdmins" }))",
                         "Key Vault (private SQL): ONE secret pim-first-superadmin (48 h) + Key Vault Secrets Officer on that secret -> the database job's identity, both removed after the job used it") }
        'alerting'   { @("Azure SQL: pim.Settings Alerting recipients (only when the stored list is empty)") }
        'licence'    { @("Azure SQL: pim.Settings License + InvardiaInstallKey (from the enrollment)") }
        'verify'     { @("reads only: hosted smoke + deploy-validation tests") }
        'verify-install' { @("the end-of-install check (it repairs what it can)") }
        default      { @() }
    }
}
if ($plan.whatIf) {
    Write-Host "  WHAT THE PLAN WOULD CHANGE (steps marked to run on -Apply; plan-only makes none of these):" -ForegroundColor Cyan
    foreach ($s in $plan.steps) {
        if ("$($s.action)" -match '^(?i)skip') { continue }
        foreach ($line in @(Get-PimDeployAllStepChanges -Key "$($s.key)")) { Write-Host ("    What if: [{0}] {1}" -f $s.key, $line) -ForegroundColor Yellow }
    }
    Write-Host ""
}

# =================================================================================================
# 🔴 IMP-49 t -- THE SETUP-HOST FIREWALL WINDOW: opened for this run, closed at its end.
# Host-side SQL steps connect from THIS host's public IP. Prereq used to create 'AllowSetupHost' and
# nothing ever removed it -- a standing hole for whichever machine last deployed. Now the run records
# what it found, opens the window only if it has to, and removes at the end what IT created (a rule
# that pre-dates the run belongs to another window -- the MSP build's -- and is left alone).
# =================================================================================================
$script:PimSetupHostWindow = $null
function Get-PimSetupHostWindowPlan {
    # PURE. What this run does with 'AllowSetupHost', decided from what exists when it starts.
    # -Unread (SETUP-GAVE-IT-1): the server or its rules could not be read = the rule counts as there before: not written, not removed.
    # -Ours: the rule that is there carries setup's own note (an earlier run that was stopped): used again and closed like this run's own.
    param([bool]$Applicable, [bool]$ServerExists, [bool]$RuleExists, [bool]$Keep, [bool]$Unread, [bool]$Ours)
    if (-not $Applicable) { return @{ open = $false; closeAtEnd = $false; reason = 'not applicable (not a hosted apply against a public SQL server)' } }
    if ($Unread) { return @{ open = $false; closeAtEnd = $false; reason = "the SQL server's firewall rules could not be read -- 'AllowSetupHost' counts as there before this run: it is not written and not removed. If a database step is refused, run the same command again" } }
    if ($ServerExists -and $RuleExists -and $Ours) { return @{ open = $false; closeAtEnd = (-not $Keep); reason = "'AllowSetupHost' is there from an earlier run of setup on this computer -- used again, $(if ($Keep) { 'kept at the end (-KeepSetupHostRule: the caller owns the window and closes it)' } else { 'removed at the end of this run' })" } }
    if ($ServerExists -and $RuleExists) { return @{ open = $false; closeAtEnd = $false; reason = "'AllowSetupHost' already existed when this run started -- another window owns it, so it is left exactly as found" } }
    $closeWhy = $(if ($Keep) { 'kept at the end (-KeepSetupHostRule: the caller owns the window and closes it)' } else { 'removed at the end of this run' })
    if ($ServerExists) { return @{ open = $true; closeAtEnd = (-not $Keep); reason = "this host is not allowed yet -- opened for this run, $closeWhy" } }
    return @{ open = $false; closeAtEnd = (-not $Keep); reason = "the SQL server does not exist yet -- prereq creates it with this host allowed; that rule is this run's and is $closeWhy" }
}
function Get-PimSetupHostSqlTarget {
    # The server's subscription + resource group, or $null when this identity cannot see it.
    $srv = ("$SqlServerFqdn".Trim() -split '\.')[0]
    $sqlSub = $(if ("$SqlSubscriptionId".Trim()) { "$SqlSubscriptionId".Trim() } else { "$SubscriptionId".Trim() })
    if (-not $srv -or -not $sqlSub) { return $null }
    $hit = @(Get-PimArmSqlServers -SubscriptionId $sqlSub | Where-Object { "$($_.name)" -eq $srv }) | Select-Object -First 1
    $rg = "$(if ($hit) { Get-PimArmIdPart -Id "$($hit.id)" -Segment 'resourceGroups' })".Trim()
    if (-not $rg) { return @{ server = $srv; sub = $sqlSub; rg = ''; exists = $false } }
    return @{ server = $srv; sub = $sqlSub; rg = $rg; exists = $true }
}
function Get-PimSetupHostRuleIp([hashtable]$T) {
    $rule = @(Get-PimArmSqlFirewallRules -SubscriptionId $T.sub -ResourceGroup $T.rg -Server $T.server | Where-Object { "$($_.name)" -eq 'AllowSetupHost' }) | Select-Object -First 1
    $ip = "$($rule.properties.startIpAddress)".Trim()
    return $ip
}
function Test-PimSetupHostRuleAbsent([hashtable]$T, [scriptblock]$Servers, [scriptblock]$Rule, [scriptblock]$Sleep = { Start-Sleep -Seconds 5 }) {
    # SETUP-GAVE-IT-1: is 'AllowSetupHost' READ as not there? The two reads above answer "nothing" also when they are refused; these two
    # throw then. $true = no such server in the list, or the server is there and has no such rule. A failed read (three tries) = $false.
    if (-not $Servers) { $Servers = { param($sub) @(Invoke-PimSetupArm -Path "/subscriptions/$sub/providers/Microsoft.Sql/servers" -ApiVersion (Get-PimSetupApiVersion sql) -All | Where-Object { $_ }) } }
    if (-not $Rule) { $Rule = { param($sub, $rg, $srv) Get-PimArmSqlFirewallRule -SubscriptionId $sub -ResourceGroup $rg -Server $srv -Name 'AllowSetupHost' } }
    for ($i = 0; $i -lt 3; $i++) {
        if ($i) { & $Sleep }
        try {
            if ($T.exists) { $r = & $Rule $T.sub $T.rg $T.server; return [bool](-not ($r -and "$($r.properties.startIpAddress)".Trim())) }
            return [bool](-not @(& $Servers $T.sub | Where-Object { "$($_.name)" -eq $T.server }).Count)
        } catch { Write-Verbose "AllowSetupHost not readable: $($_.Exception.Message)" }
    }
    return $false
}
function Open-PimSetupHostWindow {
    $applicable = [bool]($hosted -and $applyGate -and -not $ValidateOnly -and -not $StepRunner -and "$SqlServerFqdn".Trim() -and
                         -not $script:PimSqlViaJob -and -not $PrereqSkipSql -and (Test-PimDeployRest))
    $t = $(if ($applicable) { Get-PimSetupHostSqlTarget } else { $null })
    if ($applicable -and -not $t) { $applicable = $false }
    $ruleIp = $(if ($t -and $t.exists) { Get-PimSetupHostRuleIp $t } else { '' })
    $unread = [bool]($applicable -and -not $ruleIp -and -not (Test-PimSetupHostRuleAbsent $t))
    # SETUP-GAVE-IT-1: 'ours' = the note setup wrote before it opened the rule names exactly the address the rule has now.
    $ours = [bool]$ruleIp -and (Test-PimSetupHostRuleOurs -SubscriptionId $t.sub -Server $t.server -Ip $ruleIp)
    $p = Get-PimSetupHostWindowPlan -Applicable $applicable -ServerExists ([bool]($t -and $t.exists)) -RuleExists ([bool]$ruleIp) -Keep ([bool]$KeepSetupHostRule) -Unread $unread -Ours $ours
    $script:PimSetupHostWindow = @{ plan = $p; target = $t; opened = $false; audited = $false }
    if (-not $applicable) { return }
    Info "sql setup-host window: $($p.reason)"
    # 2026-10-10 (a customer's RESUME hours later from a new public IP: "Client with IP address ... is not allowed"): when the
    # rule is there and is setup's OWN, move it to this host's CURRENT address if that changed. Somebody else's is left alone.
    $refresh = (-not $p.open) -and $ours
    if (-not $p.open -and -not $refresh) {
        if ($ruleIp -and $KeepSetupHostRule) { Info "  'AllowSetupHost' ($ruleIp) was not opened by setup on this computer -- it is left as it is and not removed at the end. If a database step is refused and nobody uses the rule: Azure portal > SQL servers > $($t.server) > Networking > Firewall rules, delete it and run the same command again" }
        return
    }
    $ip = "$SetupHostIp".Trim()
    if (-not $ip) {
        # Stated every time: the deploy asks a THIRD-PARTY web service for this host's public address.
        try { $ip = "$((Invoke-RestMethod -Uri 'https://api.ipify.org?format=json' -TimeoutSec 20).ip)".Trim() } catch { $ip = '' }
        Info "  this host's public IP: '$ip' -- read from https://api.ipify.org (a third-party service; pass -SetupHostIp to skip the lookup)"
    } else { Info "  this host's public IP: $ip (from -SetupHostIp; no external lookup)" }
    if ($ip -notmatch '^\d{1,3}(\.\d{1,3}){3}$') {
        Warn "sql setup-host window NOT opened: this host's public IP could not be determined ('$ip'). Host-side SQL steps will be refused by the firewall; pass -SetupHostIp."
        return
    }
    if ($refresh -and $ip -eq $ruleIp) { Info "  'AllowSetupHost' already allows this host ($ip)"; return }
    if ($refresh) { Info "  this host's public IP changed ($ruleIp -> $ip) -- moving 'AllowSetupHost' to it" }
    # the note is there before the rule is written; a rule that is MOVED keeps its old address in the note until the new one is read back
    [void](Set-PimSetupHostRuleNote -SubscriptionId $t.sub -Server $t.server -Ip $ip -OldIp $(if ($refresh) { $ruleIp } else { '' }))
    try { [void](Set-PimArmSqlFirewallRule -SubscriptionId $t.sub -ResourceGroup $t.rg -Server $t.server -Name AllowSetupHost -StartIp $ip -EndIp $ip) } catch { Write-Verbose "AllowSetupHost write failed: $($_.Exception.Message)" }
    $backIp = Get-PimSetupHostRuleIp $t
    if ($backIp -ne $ip) {
        if ($refresh -and $backIp -eq $ruleIp) { [void](Set-PimSetupHostRuleNote -SubscriptionId $t.sub -Server $t.server -Ip $ruleIp) }   # refused: the rule is as it was, and still setup's own
        Warn "sql setup-host window NOT opened: 'AllowSetupHost' for $ip did not read back on $($t.server). Host-side SQL steps will be refused by the firewall."
        return
    }
    if ($refresh) { [void](Set-PimSetupHostRuleNote -SubscriptionId $t.sub -Server $t.server -Ip $ip) }
    $script:PimSetupHostWindow.opened = $true
    Info "  OPENED: 'AllowSetupHost' = $ip on $($t.server) (read back; waiting 30s for the firewall to apply)"
    Start-Sleep -Seconds 30
}
function Write-PimSetupHostWindowAudit([hashtable]$Window = $script:PimSetupHostWindow, [scriptblock]$Writer) {
    # SETUP-GAVE-IT-1: the rule's two rows in PIM's audit log, once per run, while the setup identity still reaches the database: before it
    # leaves the SQL admin group (or, in a run that stops earlier, right before the close). Only when THIS run removes the rule and the rule
    # is setup's own. Never throws.
    if (-not $Window -or -not $Window.plan.closeAtEnd -or $Window.audited) { return }
    try {
        [void](Test-PimDeployRest)
        $t = $(if ($Window.target -and $Window.target.exists) { $Window.target } else { Get-PimSetupHostSqlTarget })
        if (-not $t -or -not $t.exists) { return }
        $ip = Get-PimSetupHostRuleIp $t
        if (-not $ip -or -not (Test-PimSetupHostRuleOurs -SubscriptionId $t.sub -Server $t.server -Ip $ip)) { return }
        $Window.audited = $true
        if (-not (Get-Command Write-PimSetupHostRuleAudit -ErrorAction SilentlyContinue)) { . (Join-Path $here '_PimSqlAdminGroup.ps1') }
        $who = @("$script:PimSignedInOid", "$script:PimSetupAppSqlOid", "$SqlAdminClientId", "$AdminAppId" | Where-Object { "$_".Trim() }) | Select-Object -First 1
        # a person who did not use the database in this run is not asked to sign in for these rows
        $noDb = $(if ($UseSignedInAccount -and -not $script:PimSignedInSqlChecked) { 'this run did not use the database as the signed-in person' } else { '' })
        [void](Write-PimSetupHostRuleAudit -Server $t.server -Ip $ip -Actor "setup:$who" -NoDatabase $noDb -ConnectionString "$SqlConnectionString" -SqlServerFqdn "$SqlServerFqdn" -SqlDatabase "$SqlDatabase" `
                   -TenantId "$TenantId" -SignedIn:([bool]$UseSignedInAccount) -ClientId "$SqlAdminClientId" -CertThumbprint "$SqlAdminCertThumbprint" -Writer $Writer)
    } catch { Info "sql setup-host window: not in PIM's audit log: $((("$($_.Exception.Message)") -split "`n")[0])" }
}
function Close-PimSetupHostWindow([scriptblock]$AuditWriter) {
    $w = $script:PimSetupHostWindow
    if (-not $w -or -not $w.plan.closeAtEnd) { return }
    $script:PimSetupHostWindow = $null           # once, whichever exit path gets here first
    [void](Test-PimDeployRest)                    # back on this script's own identity (a step may have re-pointed PIM-Rest)
    $t = $(if ($w.target -and $w.target.exists) { $w.target } else { Get-PimSetupHostSqlTarget })
    if (-not $t -or -not $t.exists) { return }
    $closeIp = Get-PimSetupHostRuleIp $t
    if ($closeIp -and -not (Test-PimSetupHostRuleOurs -SubscriptionId $t.sub -Server $t.server -Ip $closeIp)) { Info "sql setup-host window: 'AllowSetupHost' ($closeIp) on $($t.server) was not written by this setup -- it stays"; return }
    if (-not $closeIp) { Info "sql setup-host window: nothing to close ('AllowSetupHost' is not on $($t.server))"; return }
    Write-PimSetupHostWindowAudit -Window $w -Writer $AuditWriter    # a run that stopped before its end; else already written
    [void](Test-PimDeployRest)                    # the database sign-in may have re-pointed PIM-Rest
    try { [void](Remove-PimArmSqlFirewallRule -SubscriptionId $t.sub -ResourceGroup $t.rg -Server $t.server -Name AllowSetupHost) } catch { Write-Verbose "AllowSetupHost delete failed: $($_.Exception.Message)" }
    if (Get-PimSetupHostRuleIp $t) {
        $script:PimSetupHostStillOpen = $true
        Warn "sql setup-host window NOT CLOSED: 'AllowSetupHost' is still on $($t.server) -- this host keeps SQL network access until it is removed:"
        Warn "  Azure portal > SQL servers > $($t.server) > Networking > Firewall rules: delete 'AllowSetupHost' (resource group $($t.rg))"
    } else { [void](Set-PimSetupHostRuleNote -SubscriptionId $t.sub -Server $t.server); Info "sql setup-host window CLOSED: 'AllowSetupHost' removed from $($t.server) and read back" }
}

# 🔴 SEC-44 -- WHO MAY SIGN IN IS DECIDED AT THE FRONT DOOR, for a Manager that does not exist yet.
# Without an answer the Easy Auth step refuses (it never again defaults to "every account in the
# tenant, guests included"), and on a NEW environment that refusal would arrive after the
# infrastructure had been built. So ask first. An EXISTING Manager is left to the step itself, which
# keeps an application that is already assignment-required and refuses anything else.
$easyAuthPlanned = @($plan.steps | Where-Object { "$($_.key)" -eq 'easyauth' -and $_.do }).Count -gt 0
# §79.11 (community install proof, 2026-09-25): the PLAN said nothing about this, so the first -Apply of the README command
# was refused -- after the operator had reviewed a clean plan. Say it in the plan too.
$easyAuthInPlan = @($plan.steps | Where-Object { "$($_.key)" -eq 'easyauth' -and "$($_.action)" -ne 'skip-current' }).Count -gt 0
if ($plan.whatIf -and $easyAuthInPlan -and -not $StepRunner -and
    -not @($EasyAuthAllowedPrincipals | Where-Object { "$_".Trim() }).Count -and -not $EasyAuthAllowAllTenantUsers) {
    Warn ("sign-in: on -Apply a NEW Manager is REFUSED until you say who may sign in -- add -EasyAuthAllowedPrincipals " +
          "<upn-or-group>[,...] (recommended), or -EasyAuthAllowAllTenantUsers to admit every member account.")
}
if ($easyAuthPlanned -and -not $plan.whatIf -and -not $StepRunner -and
    -not @($EasyAuthAllowedPrincipals | Where-Object { "$_".Trim() }).Count -and -not $EasyAuthAllowAllTenantUsers) {
    $mgrExistsNow = ''
    if ((Test-PimDeployRest) -and "$ResourceGroup".Trim() -and "$SubscriptionId".Trim()) { $mgrExistsNow = "$((Get-PimArmAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $ManagerApp -ErrorAsNull).name)".Trim() }
    if (-not $mgrExistsNow) {
        throw ("REFUSED before any deploy step ran: say who may sign in to the Manager. Pass -EasyAuthAllowedPrincipals " +
               "<upn-or-group>[,...] to admit exactly those, or -EasyAuthAllowAllTenantUsers to admit every member account " +
               "(guests are never admitted by that). A new Manager is not deployed open to every account in the tenant.")
    }
    Info "sign-in: no -EasyAuthAllowedPrincipals / -EasyAuthAllowAllTenantUsers -- the existing Manager's restriction is kept if it has one; the easyauth step refuses otherwise."
}

if ($plan.whatIf) {
    Step 'WHATIF / PLAN-ONLY -- no changes made. Re-run with -Apply to execute the plan above.'
    $global:LASTEXITCODE = 0   # a plan-only run is clean -- don't leak a best-effort az probe's exit code
    return (Get-PimDeploySummary -StepOutcomes @($plan.steps | ForEach-Object { [pscustomobject]@{ key=$_.key; ran=$false; ok=$true } }) -Verdict $null -PlanOnly)
}

# =============================================================================
# default per-step RUNNERS (the real side-effecting work). Each returns
# @{ ok; ran; detail }. Injected -StepRunner overrides ALL of them (offline tests).
#
# BUG-25 ROOT CAUSE -- why every child invocation below ends in `| Out-Host`.
# A runner's contract is "return EXACTLY ONE @{ok;ran;detail}". `& $child` runs the child
# IN THIS PROCESS, so every object the child puts on its SUCCESS stream -- an uncaptured
# `az ...` line, a stray bare string -- becomes part of THIS function's output. The return
# value then arrives at the caller as an Object[] of {leaked output..., hashtable}, the
# caller's `$res -is [IDictionary]` test fails, `.ok` read off an ARRAY is $null, and
# [bool]$null is $false. A COMPLETELY SUCCESSFUL step was therefore reported as:
#       -> ok=False ran=True            <- note the EMPTY detail: the tell
#     step 'code' FAILED -- halting the deploy.
#     ROLLBACK: code -> reactivate prior ACA revision ...
# ...and the orchestrator tried to roll back a healthy, verified fleet.
# This was NEVER about $LASTEXITCODE -- proven: with the child exiting 0, $LASTEXITCODE
# IS 0 and the step is STILL read as failed, because the verdict never survives the array.
# The two earlier fixes (the updater's explicit `exit 0`; clearing $LASTEXITCODE first)
# were correct and are kept -- they were simply not the cause.
# `| Out-Host` keeps the child's output VISIBLE while emitting nothing downstream, so the
# hashtable is the function's only output. Verified both ways: a child that exits 0 now
# reads ok=True, and one that exits non-zero STILL reads ok=False -- real failures are not
# masked. Every runner clears $LASTEXITCODE first so no step inherits an earlier probe's.
# =============================================================================
function Get-PimEasyAuthFailureAction {
    <#
      PURE (SEC-31). The Easy Auth step failed -- what happens to the Manager's ingress?
        'already-closed'            the closing access restriction is on it (a NEW Manager): leave it.
        'close'                     no working Easy Auth in front of it (disabled, or UNREADABLE -- could
                                    not tell is not "protected"): close it now.
        'keep-behind-existing-auth' Easy Auth is enabled from an earlier run: it keeps serving behind it.
    #>
    param([string]$AuthEnabled, $GatePresent)
    if ($GatePresent -eq $true) { return 'already-closed' }
    if ("$AuthEnabled".Trim() -match '(?i)^true$') { return 'keep-behind-existing-auth' }
    return 'close'
}
function Close-PimManagerAfterEasyAuthFailure {
    # SEC-31 -- the easyauth step failed: make sure the Manager is not left open. Returns one sentence
    # for the step's detail; every branch is stated, none is silent.
    param([string]$EaScript, [hashtable]$EaArgs)
    $enabled = ''; $gatePresent = $null
    if ((Test-PimDeployRest) -and "$SubscriptionId".Trim()) {
        # az's `auth show --query platform.enabled -o tsv` printed True/False; the same text, from authConfigs/current.
        $authCfg = Get-PimArmAcaAuthConfig -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $ManagerApp -ErrorAsNull
        if ($authCfg -and $null -ne $authCfg.properties.platform.enabled) { $enabled = "$($authCfg.properties.platform.enabled)".Trim() }
        # the ingress access restrictions (az's `ingress access-restriction list`); unreadable app = cannot tell ($null).
        $gateApp = Get-PimArmAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $ManagerApp -ErrorAsNull
        if ($gateApp) { $gatePresent = [bool](@($gateApp.properties.configuration.ingress.ipSecurityRestrictions) | Where-Object { $_ -and "$($_.name)" -eq 'pim-closed-until-easyauth' }) }
    }
    switch (Get-PimEasyAuthFailureAction -AuthEnabled $enabled -GatePresent $gatePresent) {
        'already-closed'            { return 'The Manager stays CLOSED: it still carries the closing access restriction, which only a successful Easy Auth run removes.' }
        'keep-behind-existing-auth' { return "The Manager keeps serving behind the Easy Auth configuration it ALREADY had (platform.enabled=$enabled); it was not closed, because that would take a protected console offline over a failed re-run." }
        default {
            $closeArgs = @{ App = $ManagerApp; ResourceGroup = $ResourceGroup; TenantId = $TenantId; CloseIngressOnly = $true }
            if ("$SubscriptionId".Trim()) { $closeArgs['SubscriptionId'] = $SubscriptionId }
            try { & $EaScript @closeArgs | Out-Host; return "The Manager had NO working Easy Auth (platform.enabled='$enabled'), so it was CLOSED now (access restriction applied and read back)." }
            catch {
                Warn "COULD NOT CLOSE the Manager: $($_.Exception.Message)"
                Warn "  Lock it down by hand NOW: Azure portal > Container Apps > $ManagerApp > Ingress: set Ingress traffic to 'Limited to Container Apps Environment' and Save"
                return "The Manager has NO working Easy Auth and could NOT be closed ($($_.Exception.Message)) -- lock it down by hand: Azure portal > Container Apps > $ManagerApp > Ingress: set Ingress traffic to 'Limited to Container Apps Environment' and Save"
            }
        }
    }
}

function Invoke-DefaultStepRunner {
    param([string]$Key,[hashtable]$Ctx)
    switch ($Key) {
        'appreg' {
            $installer = Join-Path $here 'Install-PimEngineAppRegistration.ps1'
            if (-not (Test-Path $installer)) { return @{ ok=$false; ran=$true; detail="installer not found: $installer" } }
            if ($PSCmdlet.ShouldProcess($EngineAppDisplayName, 'ensure engine app-registration + grants')) {
                $global:LASTEXITCODE = 0
                & $installer -DisplayName $EngineAppDisplayName -TenantId $TenantId -GrantConsent | Out-Host
                $ok = (-not $LASTEXITCODE) -or ($LASTEXITCODE -eq 0)
                return @{ ok=$ok; ran=$true; detail='app-registration ensured' }
            }
            return @{ ok=$true; ran=$false; detail='skipped by ShouldProcess' }
        }
        'prereq' {
            # BUG-68: stand up what every later step assumes already exists. This WRAPS the
            # existing, proven New-PimHostingPrerequisites.ps1 -- no provisioning logic was
            # written here, deliberately: the script is idempotent, verifies by reading back, and
            # is what actually built the estate by hand.
            $prq = Join-Path $here 'New-PimHostingPrerequisites.ps1'
            if (-not (Test-Path $prq)) { return @{ ok=$false; ran=$true; detail="prereq script not found: $prq" } }
            if (-not "$PrereqToken".Trim()) {
                return @{ ok=$false; ran=$true; detail='PREREQ needs -PrereqToken (the estate token, e.g. ab123): every prerequisite name is derived from it.' }
            }
            # An address plan is required, but it can come from EITHER source. A customer with
            # their own IP range must not be made to invent an estate index whose value is then
            # discarded -- that is how a meaningless number ends up copied between customers.
            $haveCidr = ("$PrereqVnetAddressPrefix".Trim() -and "$PrereqSubnetAddressPrefix".Trim())
            if (-not $haveCidr -and $PrereqIndex -lt 0) {
                # Still not defaulted, for the original reason: the address range picks the VNet
                # CIDR, and two environments silently sharing one is unrecoverable once anything
                # is peered -- so a wrong guess here is far worse than a refusal.
                return @{ ok=$false; ran=$true; detail=('PREREQ needs an address plan: either -PrereqVnetAddressPrefix + ' +
                    '-PrereqSubnetAddressPrefix (the customer''s own range, any addresses they like) or -PrereqIndex ' +
                    '(the estate scheme, <AddressBase>.<Index*8>.0/21). Refusing to guess: two environments sharing a ' +
                    'CIDR cannot be un-peered.') }
            }
            # 🔴 THE SPLIT-BRAIN GUARD. The prereq script derives names from the token; this
            # orchestrator was given them explicitly. If they disagree, prereq would create a
            # COMPLETE, correct-looking set of resources that infra never touches -- and both
            # halves would report success. Prove agreement BEFORE creating anything.
            # §38.1b -- THE GUARD NOW COMPARES EFFECTIVE NAMES, AND THE OVERRIDES ARE FORWARDED.
            # It used to re-derive the names from the token and refuse anything else, which made
            # an explicit -ResourceGroup structurally unusable: a customer with their own naming
            # standard could not be onboarded at all. The guard's PURPOSE is unchanged and still
            # load-bearing -- prereq must never provision under names infra will not read -- but
            # the way to satisfy it is to give prereq the SAME names infra uses, not to force
            # everyone onto the estate's.
            $derived = @{
                ResourceGroup = "rg-automateit-$PrereqToken"
                AcrName       = ("acrpim$PrereqToken" -replace '[^a-z0-9]','').ToLowerInvariant()
                VnetName      = "vnet-pim-$PrereqToken"
            }
            $eff = @{
                ResourceGroup = $(if ("$ResourceGroup".Trim()) { "$ResourceGroup".Trim() } else { $derived.ResourceGroup })
                AcrName       = $(if ("$AcrName".Trim())       { "$AcrName".Trim() }       else { $derived.AcrName })
                VnetName      = $(if ("$VnetName".Trim())      { "$VnetName".Trim() }      else { $derived.VnetName })
            }
            # The VNet may live in its own RG (an existing customer hub/spoke). INSTALL-1 item 5 (Invardia 2026-11-02): the
            # split-brain guard is now met by FORWARDING it -- prereq reads / creates the VNet, its subnets and the private
            # endpoints' subnet in the SAME -VnetResourceGroup infra reads (New-PimHostingPrerequisites -VnetResourceGroup),
            # instead of refusing a network in its own resource group. The purpose is unchanged: never a silent half-deploy
            # (prereq building a VNet that INFRA never reads) -- both halves now name the same resource group.
            $prqVnetRg = @{}
            if ("$VnetResourceGroup".Trim() -and "$VnetResourceGroup".Trim() -ne $eff.ResourceGroup) { $prqVnetRg['VnetResourceGroup'] = "$VnetResourceGroup".Trim() }
            if ($PSCmdlet.ShouldProcess($eff.ResourceGroup, 'create hosting prerequisites (RG, VNet, ACR, Log Analytics, SQL, AcrPull identity)')) {
                $prqId = @{}
                if ($UseSignedInAccount)              { $prqId['UseSignedInAccount'] = $true }
                elseif ($AdminAppId -and "$AdminKeyVaultCertId".Trim()) { $prqId['AdminAppId'] = $AdminAppId; $prqId['AdminKeyVaultCertId'] = "$AdminKeyVaultCertId".Trim() }
                elseif ($AdminAppId -and $AdminCertPem)   { $prqId['AdminAppId'] = $AdminAppId; $prqId['AdminCertPem'] = $AdminCertPem }
                elseif ($AdminAppId -and $AdminSecret){ $prqId['AdminAppId'] = $AdminAppId; $prqId['AdminSecret']  = $AdminSecret }
                else {
                    # This script REQUIRES one of the two (-AdminAppId is Mandatory and it throws
                    # without a credential), so say so here rather than let it throw from inside.
                    return @{ ok=$false; ran=$true; detail='PREREQ needs a deploy identity: -AdminAppId plus -AdminCertPem (production) or -AdminSecret.' }
                }
                # §38.1a/b -- forward the EFFECTIVE names and the network shape. Splatted so an
                # unsupplied value is genuinely absent and prereq falls back to its own derived
                # default: passing '' would override the default WITH emptiness.
                $prqShape = @{
                    ResourceGroupName = $eff.ResourceGroup
                    AcrName           = $eff.AcrName
                    VnetName          = $eff.VnetName
                }
                if ("$PrereqSubnetName".Trim())           { $prqShape['SubnetName']          = "$PrereqSubnetName".Trim() }
                if ("$PrereqVnetAddressPrefix".Trim())    { $prqShape['VnetAddressPrefix']   = "$PrereqVnetAddressPrefix".Trim() }
                if ("$PrereqSubnetAddressPrefix".Trim())  { $prqShape['SubnetAddressPrefix'] = "$PrereqSubnetAddressPrefix".Trim() }
                if ("$LogAnalyticsWorkspaceName".Trim())  { $prqShape['LogAnalyticsName']    = "$LogAnalyticsWorkspaceName".Trim() }
                # The orchestrator carries the SQL server as an FQDN; prereq creates a server by
                # NAME. Take the first label rather than making the caller pass the same thing twice.
                if ("$SqlServerFqdn".Trim())              { $prqShape['SqlServerName']       = ("$SqlServerFqdn".Trim() -split '\.')[0] }
                if ("$SqlAdminGroupName".Trim())          { $prqShape['SqlAdminGroupName']   = "$SqlAdminGroupName".Trim() }
                if ("$SupportAppId".Trim())               { $prqShape['SupportAppId']        = "$SupportAppId".Trim() }
                if ("$SetupHostIp".Trim())                { $prqShape['SetupHostIp']         = "$SetupHostIp".Trim() }   # IMP-49 t: no external lookup
                if ("$PrivateDnsZonesResourceGroupId".Trim()) { $prqShape['PrivateDnsZonesResourceGroupId'] = "$PrivateDnsZonesResourceGroupId".Trim() }   # INSTALL-1 item 5: central zones, used only
                # INSTALL-1 item 5 (Invardia 2026-11-02): private stays private; the own zones linked to the hub when asked
                if ($SqlPublicAccessDisabled)             { $prqShape['SqlPublicAccessDisabled'] = $true }
                # rule 11d: the return route (both or neither -- the prereq refuses half of it before anything is created)
                if (@($InternalRanges | Where-Object { "$_".Trim() }).Count -or "$FirewallIp".Trim()) {
                    $prqShape['InternalRanges'] = [string[]]@($InternalRanges | Where-Object { "$_".Trim() }); $prqShape['FirewallIp'] = "$FirewallIp".Trim()
                    if ($ReturnRouteHandOffOnly) { $prqShape['ReturnRouteHandOffOnly'] = $true }
                }
                if ($LinkZonesToHub -and "$HubVnetName".Trim() -and "$HubVnetResourceGroup".Trim()) {
                    $prqShape['PrivateDnsZoneLinkVnetIds'] = @("/subscriptions/$(if ("$HubVnetSubscriptionId".Trim()) { "$HubVnetSubscriptionId".Trim() } else { $SubscriptionId })/resourceGroups/$HubVnetResourceGroup/providers/Microsoft.Network/virtualNetworks/$HubVnetName")
                }
                $global:LASTEXITCODE = 0
                try {
                & $prq @prqId @prqShape @prqVnetRg -TenantId $TenantId -SubscriptionId $SubscriptionId -Token $PrereqToken `
                    -Index $PrereqIndex -Location $Location -AddressBase $PrereqAddressBase `
                    -SkipSql:$PrereqSkipSql -SqlConnectionPolicy $SqlConnectionPolicy `
                    -AcrSku $AcrSku -AcrPublicAccess $AcrPublicAccess `
                    -PrivateEndpointSubnetName $PrivateEndpointSubnetName `
                    -PrivateEndpointSubnetAddressPrefix $PrivateEndpointSubnetAddressPrefix `
                    -AcrAgentPoolName $AcrAgentPoolName `
                    -SqlPrivateEndpoint:$SqlPrivateEndpoint -SqlAdminViaJob:([bool]$script:PimSupportAppSession) `
                    -PrivateDnsResourceGroup $PrivateDnsResourceGroup | Out-Host
                } finally { Restore-PimCallerAzContext }
                $ok = (-not $LASTEXITCODE) -or ($LASTEXITCODE -eq 0)
                return @{ ok=$ok; ran=$true; detail=("hosting prerequisites for '$PrereqToken'" + $(if ($PrereqSkipSql) { ' (SQL skipped -- central store)' } else { '' })) }
            }
            return @{ ok=$true; ran=$false; detail='skipped by ShouldProcess' }
        }
        'image' {
            # BUG-68: build + push ONLY. This is the half that had to come out of `code`, because
            # `code` also ROLLS the apps and the roll refuses to roll zero of them -- so on a
            # tenant with no apps yet, `code` could never run, and `infra` (which needs the image)
            # could never run either. Building here breaks that cycle; the roll stays in `code`.
            $bld = Join-Path $here 'Build-PimManagerImage.ps1'
            if (-not (Test-Path $bld)) { return @{ ok=$false; ran=$true; detail="image builder not found: $bld" } }
            if (-not "$AcrName".Trim()) { return @{ ok=$false; ran=$true; detail='IMAGE needs -AcrName (az acr build targets a registry; it does not create one -- that is PREREQ).' } }
            if ($PSCmdlet.ShouldProcess("$AcrName/$ImageRepo", 'build + push the Manager image')) {
                $bldId = @{}
                if ($AdminAppId -and "$AdminKeyVaultCertId".Trim()) { $bldId['AdminAppId'] = $AdminAppId; $bldId['AdminKeyVaultCertId'] = "$AdminKeyVaultCertId".Trim() }
                elseif ($AdminAppId -and $AdminCertPem)    { $bldId['AdminAppId'] = $AdminAppId; $bldId['AdminCertPem'] = $AdminCertPem }
                elseif ($AdminAppId -and $AdminSecret) { $bldId['AdminAppId'] = $AdminAppId; $bldId['AdminSecret']  = $AdminSecret }
                $global:LASTEXITCODE = 0
                # A registry with no public access can only be built through an agent pool inside
                # the VNet -- otherwise the build works or fails depending on WHERE it is run, which
                # is not reproducible.
                if ("$AcrAgentPoolName".Trim()) { $bldId['AcrAgentPool'] = "$AcrAgentPoolName".Trim() }
                # §94 (live 2026-10-03): the builder signs in as the SPN, and az then picks the tenant's FIRST subscription.
                # With one subscription per tenant (every test tenant) that was right by luck; in the internal tenant (7) the
                # build looked for the registry in a demo subscription. The builder scopes every call by -SubscriptionId.
                if ("$SubscriptionId".Trim()) { $bldId['SubscriptionId'] = "$SubscriptionId".Trim() }
                try {
                & $bld @bldId -Source $Source -TenantId $TenantId -AcrName $AcrName -ImageRepo $ImageRepo `
                    -ImageTag (Get-EffectiveImageTag) | Out-Host
                } finally { Restore-PimCallerAzContext }
                $ok = (-not $LASTEXITCODE) -or ($LASTEXITCODE -eq 0)
                # 🪤 DO NOT NAME AN ACR IMAGE THAT WAS NEVER PUSHED. This line reported
                #     built acrpim<token>/pim-manager:2.4.324
                # even when the builder had taken its LOCAL-PACKAGE path and pushed nothing, so the
                # deploy log said the image existed and infra then failed with "the specified tag
                # does not exist" -- two lines apart, contradicting each other. The builder
                # publishes the digest it actually produced; if there is none, say what happened
                # instead of claiming a registry reference.
                $builtRef = "$($global:PIM_LastBuiltDigest)".Trim()
                $detail = if ($builtRef -match '^sha256:') { "built $AcrName/$ImageRepo`:$(Get-EffectiveImageTag) ($builtRef)" }
                          else { "build step ran but NO image reached '$AcrName' -- a local package is not a registry image" }
                return @{ ok=$ok; ran=$true; detail=$detail }
            }
            return @{ ok=$true; ran=$false; detail='skipped by ShouldProcess' }
        }
        'infra' {
            # Build the SQL-admin credential splat once. Fail here, before any Azure call, if the
            # caller gave neither -- "missing mandatory parameters" thrown from three scripts deep
            # is the least useful place to learn that a credential was not supplied.
            $sqlAdminCred = @{}
            if ($UseSignedInAccount) {
                $sqlAdminCred['UseSignedInAccount'] = $true
                $why = Confirm-PimSignedInSqlAccess -Step 'infra'
                if ($why) { return @{ ok=$false; ran=$true; detail="INFRA: $why" } }
            }
            elseif ($SqlAdminCertThumbprint) { $sqlAdminCred['SqlAdminCertThumbprint'] = $SqlAdminCertThumbprint }
            elseif ($SqlAdminClientSecret) { $sqlAdminCred['SqlAdminClientSecret'] = $SqlAdminClientSecret }
            elseif ($hosted) {
                return @{ ok=$false; ran=$true; detail='INFRA needs a SQL Entra admin: pass -SqlAdminClientId plus -SqlAdminCertThumbprint (production) or -SqlAdminClientSecret.' }
            }
            # PIM 100.156 B: the SQL admin application released at the end of the last run is a member again first.
            if (-not $UseSignedInAccount) { Confirm-PimSetupAppSqlAdminMember }
            # Declared support access (§64.7b): forwarded only when set, so an unset value stays ABSENT.
            if ("$SupportDbAppId".Trim()) {
                $sqlAdminCred['SupportDbAppId']    = "$SupportDbAppId".Trim()
                $sqlAdminCred['SupportDbUserName'] = $SupportDbUserName
            }
            # 🔴 THE PULL IDENTITY MUST REACH INFRA EVEN WHEN NOBODY TYPED IT -- the BUG-46 class
            # again, and it stopped a customer deploy dead on 2026-09-11:
            #     Registry 'acrpim<token>' has no admin credentials (admin account not enabled), and
            #     -RegistryIdentityResourceId was not supplied. ... Refusing to create container apps
            #     that cannot pull.
            # The refusal is right; the gap is that this orchestrator ALREADY KNOWS the identity.
            # New-PimHostingPrerequisites creates it as 'id-pim-<token>' and $PrereqIdentityName is
            # derived from exactly that convention a few hundred lines up -- the value was simply
            # never forwarded, so every deploy had to pass by hand a resource id the front door could
            # compute. Worse, it is unforwardable in practice: a resource id typed into Git Bash is
            # rewritten to a local path by MSYS (see Setup-PimContainers' guard), so the manual
            # workaround has its own trap.
            # 🪤 RESOLVED, NOT CONSTRUCTED. Building the id from strings would hand Setup-PimContainers
            # a well-formed id for an identity that may not exist, turning a clear refusal into an
            # opaque ACA failure at app-create time. If the read comes back empty we forward nothing
            # and the existing refusal stands, naming the real problem.
            # 2026-10-10 (a customer's RESUME after a partial first run): the name was empty on the resume path, so nothing was
            # resolved and the refusal fired although id-pim-<token> existed. The name now falls back to the token, then to the
            # registry name (acrpim<token>), and last to the ONE 'id-pim-*' identity in the resource group (not id-pim-sql-*).
            # NAMING-PROGRAMME-1 (2026-12-12): ORDERED and EXPLICIT -- the name prereq published / the caller passed, the standard
            # id-pim-pull (a new install), the old id-pim-<token> (token from -PrereqToken or acrpim<token>; an existing install),
            # and last the ONE identity matching the OLD pattern (^id-pim-[a-z]*[0-9][a-z0-9]*$) -- which can never be a standard
            # role identity (id-pim-web / -engine / -docs / -dbinit / -updater / -sqlsetup ...: refused by name, and no role
            # word has a digit), nor the SQL setup identity id-pim-sql-*.
            $pullPref = if ("$($global:PIM_PullIdentityName)".Trim()) { "$($global:PIM_PullIdentityName)".Trim() } else { "$PrereqIdentityName".Trim() }
            $pullName = $pullPref
            if (-not "$RegistryIdentityResourceId".Trim() -and "$ResourceGroup".Trim() -and "$SubscriptionId".Trim() -and (Test-PimDeployRest)) {
                $derivedPull = ''
                $pullObj = Resolve-PimDeployInstallIdentity -Role pull -Preferred $pullPref
                if ($pullObj) { $derivedPull = "$($pullObj.id)"; $pullName = "$($pullObj.name)" }
                if ("$derivedPull".Trim() -notmatch '^/subscriptions/') {
                    $ids = @(Invoke-PimSetupArm -Path "/subscriptions/$SubscriptionId/resourceGroups/$ResourceGroup/providers/Microsoft.ManagedIdentity/userAssignedIdentities" -ApiVersion (Get-PimSetupApiVersion msi) -All -ErrorAsNull | Where-Object { $_ })
                    $selPull = Select-PimInstallIdentity -Role pull -Identities $ids -Token (Get-PimDeployInstallToken)
                    if ($selPull.identity) { $derivedPull = "$($selPull.identity.id)"; $pullName = "$($selPull.name)" }
                    elseif ($selPull.note) { Write-Host "    pull identity: $($selPull.note)" -ForegroundColor Yellow }
                }
                if ("$derivedPull".Trim() -match '^/subscriptions/') {
                    $RegistryIdentityResourceId = "$derivedPull".Trim()
                    Write-Host "    pull identity: $pullName (resolved -- no -RegistryIdentityResourceId needed)" -ForegroundColor DarkGray
                } else { Write-Host "    pull identity: NOT found in $ResourceGroup (looked for $(@(Get-PimInstallIdentityCandidates -Role pull -Token (Get-PimDeployInstallToken) -Preferred $pullPref) -join ', ') and one old id-pim-<token>)" -ForegroundColor Yellow }
            }
            $registryIdentity = @{}
            if ($RegistryIdentityResourceId) { $registryIdentity['RegistryIdentityResourceId'] = $RegistryIdentityResourceId }
            if ($LogAnalyticsWorkspaceName)  { $registryIdentity['LogAnalyticsWorkspaceName']  = $LogAnalyticsWorkspaceName }
            if ($LogAnalyticsResourceGroup)  { $registryIdentity['LogAnalyticsResourceGroup']  = $LogAnalyticsResourceGroup }
            # BUG-49/BUG-51 passthrough. Every one of these already existed downstream or was
            # added with them; the defect was that the FRONT DOOR could not reach any of it --
            # the same missing-passthrough class as BUG-37/BUG-42/BUG-46, and the one with the
            # worst failure mode, because what it silently omits is invisible to every check.
            $reach = @{}
            if ($HubVnetName)                { $reach['HubVnetName']                = $HubVnetName }
            if ($HubVnetResourceGroup)       { $reach['HubVnetResourceGroup']       = $HubVnetResourceGroup }
            if ($HubVnetSubscriptionId)      { $reach['HubVnetSubscriptionId']      = $HubVnetSubscriptionId }
            if ($PrivateDnsResourceGroup)    { $reach['PrivateDnsResourceGroup']    = $PrivateDnsResourceGroup }
            if ($SkipPrivateDns)             { $reach['SkipPrivateDns']             = $true }
            if ($SkipPeering)                { $reach['SkipPeering']                = $true }
            if ($SkipZoneLinkToHub)          { $reach['SkipZoneLinkToHub']          = $true }   # INSTALL-1 item 5
            if ($PeeringAllOrNothing)        { $reach['PeeringAllOrNothing']        = $true }   # INSTALL-1 item 5: rights first, never half
            if ($SkipSqlNetworkAccess)       { $reach['SkipSqlNetworkAccess']       = $true }
            if ($DnsServer)                  { $reach['DnsServer']                  = $DnsServer }
            if ($AzureRbacRoles)             { $reach['AzureRbacRoles']             = $AzureRbacRoles }
            if ($AzureRbacManagementGroupId) { $reach['AzureRbacManagementGroupId'] = $AzureRbacManagementGroupId }
            if ($SkipAzureRbac)              { $reach['SkipAzureRbac']              = $true }
            if ($RequireAzureRbac)           { $reach['RequireAzureRbac']           = $true }
            # PERMISSIONS-FEATURE-GRANTS-1: absent unless set -- no feature right is granted for a feature nobody switched on
            if (@($EnabledFeatures | Where-Object { "$_".Trim() }).Count) { $reach['EnabledFeatures'] = @($EnabledFeatures | Where-Object { "$_".Trim() }) }
            if ($EngineAzureRootUserAccessAdmin) { $reach['EngineAzureRootUserAccessAdmin'] = $true }   # §97 opt-in
            if ($SkipEngineAzureRootAccess)      { $reach['SkipEngineAzureRootAccess']      = $true }
            # 71.40 -- the Manager's baseline trust + document URL (absent unless set, so nothing changes for anyone else).
            if (@($BaselineTrustedKeys | Where-Object { "$_".Trim() }).Count) { $reach['BaselineTrustedKeys'] = @($BaselineTrustedKeys | Where-Object { "$_".Trim() }) }
            if ("$BaselineDocUrl".Trim())    { $reach['BaselineDocUrl']             = "$BaselineDocUrl".Trim() }
            # §38.2a -- the BUG-49 warning is about an ISOLATED VNet, so it only applies when the
            # environment is internal-only. Firing it on an external-capable deploy would be
            # false: that Manager is reachable without any peering, which is the whole point of
            # asking for external. A warning that is wrong half the time gets ignored the other half.
            if ($hosted -and $Exposure -eq 'internal' -and -not ($HubVnetName -and $HubVnetResourceGroup)) {
                # Say it at the FRONT DOOR, before anything is created -- not three scripts deep
                # where it reads as a detail of the container setup.
                Warn ("no -HubVnetName/-HubVnetResourceGroup: the PIM spoke VNet will be left ISOLATED and the " +
                      "Manager unreachable from any client. The deploy will still report success. " +
                      "If this environment is meant to be reachable without peering, deploy it with " +
                      "-Exposure external -- that choice is IMMUTABLE after the environment is created.")
            }
            if ($hosted -and $Exposure -eq 'external') {
                Warn ("-Exposure external -- the Container Apps environment will have PUBLIC ingress. " +
                      "Easy Auth must be in front of the Manager, and consider " +
                      "'az containerapp ingress access-restriction set' to allowlist client IPs. " +
                      "The environment's exposure cannot be changed later; the APP's ingress can.")
            }
            if ($hosted) {
                $setup = Join-Path $here 'Setup-PimContainers.ps1'
                if (-not (Test-Path $setup)) { return @{ ok=$false; ran=$true; detail="setup not found: $setup" } }
                if ($PSCmdlet.ShouldProcess($ResourceGroup, 'stand up / refresh ACA infra')) {
                    $global:LASTEXITCODE = 0
                    # §34.2c: pass the deploy identity so INFRA signs itself in to an isolated
                    # AZURE_CONFIG_DIR like every other step, instead of inheriting the ambient
                    # context. Splatted so an omitted identity keeps the previous behaviour.
                    # 🔴 §38.1a -- INFRA MUST USE THE SUBNET PREREQ ACTUALLY CREATED. Setup-PimContainers
                    # carries its own defaults (snet-pim-aca / 10.100.40.0/23), and those were being used
                    # while prereq had just built the customer's real subnet from -PrereqSubnetName /
                    # -PrereqSubnetAddressPrefix. The two halves then disagreed and ACA refused with
                    # NetcfgSubnetRangeOutsideVnet -- the estate default range is not inside a customer's
                    # VNet. Measured at a live customer 2026-09-08: prereq created snet-pim-manager
                    # 10.200.12.0/26 inside 10.200.12.0/24, infra asked for snet-pim-aca 10.100.40.0/23.
                    # Same split-brain the name guard above exists to prevent, one level down: forward
                    # the SAME values to both, never let each side default independently.
                    $infraSubnet = @{}
                    if ("$PrereqSubnetName".Trim())          { $infraSubnet['SubnetName']   = "$PrereqSubnetName".Trim() }
                    if ("$PrereqSubnetAddressPrefix".Trim()) { $infraSubnet['SubnetPrefix'] = "$PrereqSubnetAddressPrefix".Trim() }
                    # 🔑 WHO CREATES THE DATABASE USERS. With a PRIVATE SQL server this host has no
                    # route to it at all, so the users are created by a one-shot job inside the
                    # environment, as the identity prereq made the server's Entra admin. Prereq
                    # publishes that identity rather than this step re-deriving its name -- the two
                    # halves disagreeing about which identity administers the database would be a
                    # deploy that looks complete and a Manager that cannot log in.
                    $dbInit = @{}
                    if ($script:PimSqlViaJob) {
                        if ($SqlPrivateEndpoint) { $dbInit['UseInCloudDbInit'] = $true } else { $dbInit['DatabaseViaJob'] = $true }   # SQLADMIN-SUPPORT-NEVER-1: a Support-app deploy keeps public SQL, the database job does the database work
                        # The same list the host-side `features` step would have used -- forwarded
                        # rather than re-defaulted, so both topologies enable the same features.
                        if (@($FeatureGates).Count)        { $dbInit['FeatureGates']        = @($FeatureGates) }
                        if (@($FeatureGatesDisable).Count) { $dbInit['FeatureGatesDisable'] = @($FeatureGatesDisable) }
                        # Same list the host-side `access` step would have written.
                        # FIRST-SUPERADMIN-1: the names only feed the "not seeded" line -- the job never carries them; the
                        # first SuperAdmin is the person running this (ONE secret in the install's own vault).
                        $saList = @("$ManagerSuperAdmins" -split '[,;]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
                        if ($saList.Count) { $dbInit['ManagerSuperAdmins'] = $saList }
                        # Support-app install: the customer's named administrator (a lookup key; setup resolves it)
                        if ("$FirstSuperAdminUpn".Trim()) { $dbInit['FirstSuperAdminUpn'] = "$FirstSuperAdminUpn".Trim() }
                        if ("$KeyVaultName".Trim()) { $dbInit['KeyVaultName'] = "$KeyVaultName".Trim() }
                        if ("$($global:PIM_SqlAdminIdentityResourceId)".Trim()) { $dbInit['SqlAdminIdentityResourceId'] = "$($global:PIM_SqlAdminIdentityResourceId)".Trim() }
                        if ("$($global:PIM_SqlAdminIdentityClientId)".Trim())   { $dbInit['SqlAdminIdentityClientId']   = "$($global:PIM_SqlAdminIdentityClientId)".Trim() }
                        # 🔴 PUBLISHED *OR* RESOLVED -- AND "PREREQ IS CURRENT" IS THE COMMON CASE.
                        # The globals above are only set when prereq RUNS. Once an environment is
                        # fully built, prereq correctly reports current and is skipped, so a second
                        # deploy of an unchanged environment reached this throw:
                        #     the SQL admin identity was not published by the prereq step
                        # -- about a step the plan had just, correctly, called current. Measured at a
                        # customer 2026-09-11, on the very next run after the probe was taught to see
                        # the private-SQL artefacts. The pull identity had the identical defect and was
                        # fixed an hour earlier; fixing one half of a symmetry and not the other is how
                        # this class keeps coming back.
                        # 🪤 RESOLVED FROM AZURE, NEVER CONSTRUCTED FROM STRINGS. Building the client
                        # id would be impossible anyway, but even the resource id must be READ: handing
                        # the bootstrap job a well-formed id for an identity that does not exist turns
                        # this clear refusal into a container that starts and cannot authenticate.
                        # NAMING-PROGRAMME-1: id-pim-sqlsetup (a new install) first, then the old id-pim-sql-<token> (an existing one)
                        $sqlIdLooked = @(Get-PimInstallIdentityCandidates -Role sqlsetup -Token (Get-PimDeployInstallToken)) -join "' / '"
                        if (-not $dbInit.ContainsKey('SqlAdminIdentityClientId') -and "$ResourceGroup".Trim() -and "$SubscriptionId".Trim() -and (Test-PimDeployRest)) {
                            $sqlIdObj  = Resolve-PimDeployInstallIdentity -Role sqlsetup
                            $sqlIdName = "$($sqlIdObj.name)"
                            $sqlIdRes  = "$($sqlIdObj.id)"
                            $sqlIdCid  = "$($sqlIdObj.properties.clientId)"
                            if ("$sqlIdRes".Trim() -match '^/subscriptions/' -and "$sqlIdCid".Trim()) {
                                $dbInit['SqlAdminIdentityResourceId'] = "$sqlIdRes".Trim()
                                $dbInit['SqlAdminIdentityClientId']   = "$sqlIdCid".Trim()
                                Write-Host "    sql admin identity: $sqlIdName (resolved -- prereq was already current)" -ForegroundColor DarkGray
                            }
                        }
                        if (-not $dbInit.ContainsKey('SqlAdminIdentityClientId')) {
                            throw ('-SqlPrivateEndpoint is set, so the database users must be created from inside the ' +
                                   "environment -- but the SQL setup identity ('$sqlIdLooked') could not be found " +
                                   "in '$ResourceGroup', and prereq did not publish one. Run prereq in the same " +
                                   'invocation, or pass the identity explicitly. Refusing to create a bootstrap job ' +
                                   'that would authenticate as the wrong identity.')
                        }
                    }
                    $deployId = @{}
                    if ($AdminAppId -and "$AdminKeyVaultCertId".Trim()) { $deployId['AdminAppId'] = $AdminAppId; $deployId['AdminKeyVaultCertId'] = "$AdminKeyVaultCertId".Trim() }
                    elseif ($AdminAppId -and ($AdminSecret -or $AdminCertPem)) {
                        $deployId['AdminAppId'] = $AdminAppId
                        if ($AdminCertPem) { $deployId['AdminCertPem'] = $AdminCertPem } else { $deployId['AdminSecret'] = $AdminSecret }
                    }
                    $tickSizing = @{}
                    if ($TenantObjectCounts) { $tickSizing['TenantObjectCounts'] = $TenantObjectCounts }   # 100.31
                    # CR5 step 2: the new-install names (decided above) reach the Manager entry and the env of both workloads
                    if ($script:PimUseNewNames) { $tickSizing['ManagerApp'] = $ManagerApp; $tickSizing['NewInstallNames'] = $true }
                    # FIRST-SUPERADMIN-1: infra hands the first SuperAdmin to the database job itself (the secret + one run) --
                    # the 'access' step of THIS run then does not issue a second one
                    if ($dbInit.ContainsKey('UseInCloudDbInit')) { $script:PimFirstAdminByInfra = $true }
                    try {
                    & $setup @deployId @tickSizing -SubscriptionId $SubscriptionId -TenantId $TenantId -Location $Location `
                        -ResourceGroup $ResourceGroup -VnetName $VnetName -VnetResourceGroup $VnetResourceGroup `
                        @infraSubnet `
                        -EnvName $EnvName -AcrName $AcrName -ImageRepo $ImageRepo -ImageTag (Get-EffectiveImageTag) `
                        -SqlServerFqdn $SqlServerFqdn -SqlDatabase $SqlDatabase `
                        -WorkerMode $WorkerMode -ManagerMinReplicas $ManagerMinReplicas -WebAppAlwaysOn:([bool]$WebAppAlwaysOn) -TickCron $TickCron `
                        -TickJobName $TickJobName -MailSender $MailSender `
                        -EngineClientId $EngineClientId -EngineCertThumbprint $EngineCertThumbprint `
                        -Exposure $Exposure `
                        @dbInit @ringGateArgs @pendingRingArgs -UpdateJobName $UpdateJobName `
                        -SqlAdminClientId $SqlAdminClientId @sqlAdminCred @registryIdentity @reach | Out-Host
                    } finally { Restore-PimCallerAzContext }
                    $ok = (-not $LASTEXITCODE) -or ($LASTEXITCODE -eq 0)
                    return @{ ok=$ok; ran=$true; detail='ACA infra ensured' }
                }
            } else {
                $setup = Join-Path $here 'Setup-PimVM.ps1'
                if (-not (Test-Path $setup)) { return @{ ok=$false; ran=$true; detail="setup not found: $setup" } }
                if ($PSCmdlet.ShouldProcess('local VM host', 'stand up / refresh VM scheduled-task host')) {
                    $global:LASTEXITCODE = 0
                    & $setup -SqlServerFqdn $SqlServerFqdn -SqlDatabase $SqlDatabase -TenantId $TenantId | Out-Host
                    $ok = (-not $LASTEXITCODE) -or ($LASTEXITCODE -eq 0)
                    return @{ ok=$ok; ran=$true; detail='VM host ensured' }
                }
            }
            return @{ ok=$true; ran=$false; detail='skipped by ShouldProcess' }
        }
        'mailsender' {
            # Onboarding step 7, now a DEPLOY step (operator 2026-08-13: nothing may be left
            # un-provisioned). Ensures the EXO precondition, the shared sender mailbox, the
            # SCOPED send right, and persists MailSender into pim.Settings so a cold-booted
            # scheduled job finds it -- the deploy-time -MailSender passthrough only reaches the
            # container's env, which is why an environment could look configured and still be mute.
            if ($SkipMailSender) {
                Warn 'mail sender: SKIPPED by -SkipMailSender -- no mailbox is created and no Exchange role is used. The tenant''s Exchange admin runs Initialize-PimMailSender (PIM Manager > Get Started > Mail sender); until then no mail is sent.'
                # 'DEGRADED' = a WARNING event: Install-PimManager hands it to the end-of-install verify as the deferred mail
                # sender (a follow-up for the Exchange admin, never a failed required line).
                return @{ ok=$true; ran=$false; detail='DEGRADED: mail sender skipped by -SkipMailSender -- the Exchange admin sets it up (Get Started > Mail sender)' }
            }
            $init = Join-Path $here 'Initialize-PimMailSender.ps1'
            if (-not (Test-Path $init)) { return @{ ok=$false; ran=$true; detail="mail-sender setup not found: $init" } }
            if ($PSCmdlet.ShouldProcess($TenantId, 'ensure the notification sender mailbox + send right')) {
                $global:LASTEXITCODE = 0
                $mailArgs = @{ TenantId = $TenantId; SqlServerFqdn = $SqlServerFqdn; SqlDatabase = $SqlDatabase }
                # 🪤 Initialize-PimMailSender takes -MailboxName + -MailDomain, NOT -MailSender. Passing
                # the address straight through threw "A parameter cannot be found that matches parameter
                # name 'MailSender'" on EVERY deploy that supplied -MailSender (measured 2026-09-26, env 27).
                if ("$MailSender".Trim()) {
                    $mailParts = "$MailSender".Trim() -split '@', 2
                    if ($mailParts[0]) { $mailArgs['MailboxName'] = $mailParts[0] }
                    if ($mailParts.Count -eq 2 -and $mailParts[1]) { $mailArgs['MailDomain'] = $mailParts[1] }
                } elseif ("$EnvLabel".Trim()) {
                    # §94: PIM-Engine@ is the tenant's first environment's sender -- each labelled one gets its own mailbox
                    $mailArgs['MailboxName'] = "PIM-Engine-$EnvLabel"
                    $mailArgs['DisplayName'] = 'PIM Manager'   # owner 2026-10-18: every sender is "PIM Manager"; the address tells them apart
                }
                # Without this the script THROWS on its own first line -- "one of -AdminSecret /
                # -AdminCertThumbprint is required" -- and this step's deliberate
                # non-fatality turned that into "MAIL SENDER NOT PROVISIONED" on every deploy,
                # which reads like an Exchange provisioning delay. It was a missing argument.
                # 🔴 SKIP, DO NOT INVOKE, WHEN THERE IS NO IDENTITY -- because -AdminAppId is a
                # MANDATORY parameter over there, and PowerShell's answer to a missing mandatory
                # parameter is to PROMPT:
                #     cmdlet Initialize-PimMailSender.ps1 at command pipeline position 1
                #     Supply values for the following parameters:
                #     AdminAppId:
                # An unattended deploy then waits there forever. Measured at a live customer
                # 2026-09-08: the deploy ran cleanly through the schema and stopped dead on a
                # prompt nobody was there to answer. A missing argument that THROWS is a bug; a
                # missing argument that PROMPTS is a hang, and a hang in a nightly job is
                # indistinguishable from a network outage until someone reads the console.
                $mailSignedInApp = ''
                if ($UseSignedInAccount) {
                    # MAIL-1 (framework 12.3 (a), owner 2026-10-08: "why did it not create the mailbox during the initial
                    # deployment"). Exchange provisioning needs an APPLICATION identity (app-only Exchange token + a
                    # time-boxed directory role for that app). A signed-in deploy run as the Invardia Support app IS one:
                    # Initialize-PimMailSender -UseSignedInAccount -AdminAppId <that app> activates its own Exchange
                    # Administrator through PIM and creates the mailbox + the scoped send right in this run (proven live
                    # 2026-10-07/08). Only a signed-in PERSON is skipped -- loud, not fatal, and saying how to finish it.
                    $mailAcct = $null
                    # 100.41: az account show -> who PIM-Rest's token says this deploy runs as (same shape).
                    if (Test-PimDeployRest) { $mailAcct = Get-PimSetupAccount -SubscriptionId $SubscriptionId -TenantId $TenantId }
                    if (-not (Get-Command Resolve-PimDeployMailSignedIn -ErrorAction SilentlyContinue)) { . (Join-Path $here '_PimMailSenderPlan.ps1') }
                    # INSTALL-HARDEN-1 (the trial: a PERSON in Cloud Shell): does the person hold an ACTIVE Exchange / Global
                    # Administrator role, and does az mint them an Exchange Online token? Then their own role creates the
                    # mailbox (no app is granted anything). Read from the token's 'wids' claim, else their directory roles.
                    $personRoles = @(); $personExo = $false
                    if ("$($mailAcct.user.type)" -ieq 'user') {
                        $exoTok = ''
                        try { $exoTok = "$(Get-PimRestToken -Resource 'https://outlook.office365.com' -TenantId $TenantId)".Trim() } catch { $exoTok = '' }
                        $personExo = [bool]$exoTok
                        if ($exoTok) {
                            try { $seg = $exoTok.Split('.')[1].Replace('-', '+').Replace('_', '/'); while ($seg.Length % 4) { $seg += '=' }
                                  $personRoles = @((([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($seg))) | ConvertFrom-Json).wids) } catch { $personRoles = @() }
                        }
                        if (-not @($personRoles | Where-Object { $_ }).Count) {
                            try { $personRoles = @(@((Invoke-PimTenantGraphGet -Path '/me/transitiveMemberOf/microsoft.graph.directoryRole?$select=roleTemplateId').value) | ForEach-Object { "$($_.roleTemplateId)" }) } catch { $personRoles = @() }
                        }
                    }
                    $mailPlan = Resolve-PimDeployMailSignedIn -Account $mailAcct -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup `
                                    -TickJobName $(if ($WorkerMode -eq 'cron') { $TickJobName } else { '' }) -ManagerAppName $ManagerApp -SqlServerFqdn $SqlServerFqdn `
                                    -PersonRoleTemplateIds $personRoles -PersonExoToken $personExo
                    if (-not $mailPlan.run) {
                        foreach ($l in @($mailPlan.lines)) { Warn $l }
                        $script:PimMailDeferredReason = "$($mailPlan.why)"
                        return @{ ok=$true; ran=$false; detail="DEGRADED: mail sender not run ($($mailPlan.why)) -- environment is mail-mute until it is set up from PIM Manager > Get Started > Mail sender" }
                    }
                    $mailSignedInApp = "$($mailPlan.appId)"
                    $mailArgs['UseSignedInAccount'] = $true
                    if ($mailPlan.person) {
                        $mailSignedInApp = '(signed-in person)'
                        Write-Host "    mail: the signed-in person $($mailAcct.user.name) holds an active Exchange role -- their own role creates the sender mailbox + the scoped send right now" -ForegroundColor DarkGray
                    } else {
                        $mailArgs['AdminAppId'] = $mailSignedInApp
                        Write-Host "    mail: the signed-in deploy runs as the application $mailSignedInApp -- it creates the sender mailbox + the scoped send right now" -ForegroundColor DarkGray
                    }
                }
                # INSTALL-HARDEN-1 item 4: the bounded Exchange wait reports each attempt to the install's reporter ('waiting').
                if ($OnStep -or (Test-PimDeploySubStepMarkers)) { $mailArgs['OnProgress'] = { param($m) Send-PimDeployStepEvent ([pscustomobject]@{ key = 'mailsender'; name = 'mail sender' }) 'waiting' "$m" } }
                if (-not $mailSignedInApp -and -not $storeAdminArgs.Count) {
                    Warn 'mail sender: SKIPPED -- no SQL admin identity was supplied, and this step cannot authenticate without one.'
                    Warn '  Pass -SqlAdminClientId with -SqlAdminClientSecret, or do it afterwards: PIM Manager > Get Started > Mail sender (shared mailbox: a browser sign-in command; or SMTP relay).'
                    Warn '  This environment is MAIL-MUTE until then: TAPs will be minted and delivered nowhere.'
                    return @{ ok=$true; ran=$false; detail='DEGRADED: mail sender skipped (no admin identity) -- environment is mail-mute' }
                }
                if (-not $mailSignedInApp) { $mailArgs += $storeAdminArgs }
                # -EngineAppId is the SPN that RECEIVES the scoped Mail.Send -- a different identity
                # from the admin that performs the grant, and without it the script gets as far as
                # resolving the sender and then stops:
                #   RESULT: FAILED -- no -EngineAppId, and no -KeyVaultName/-BootstrapAppId/
                #   -BootstrapThumbprint to read Modern-AppId from
                # Measured at a live customer 2026-09-08. The S1 driver's own 'mail' phase has
                # always passed it; this step, which does the same job inside the deploy, did not.
                # 🔴 AN MI-ONLY ENVIRONMENT HAS NO ENGINE APP REGISTRATION, AND THAT IS THE DESIGN.
                # -EngineClientId is legitimately empty there, so this warned and the step failed --
                # leaving the environment MAIL-MUTE, which looks like a working "create admin" right
                # up until the person never receives their TAP. The engine identity IS the Manager's
                # managed identity; infra resolved its appId while granting it SQL, and now publishes
                # it. Measured at a customer 2026-09-11.
                # 🪤 Resolve it here too, for the case where infra was SKIPPED as already-current --
                # the same gap that broke the pull identity and the SQL admin identity today. An
                # environment whose infra is up is exactly when this step still has work to do.
                $engineForMail = "$EngineClientId".Trim()
                if (-not $engineForMail) { $engineForMail = "$($global:PIM_ManagerMiAppId)".Trim() }
                if (-not $engineForMail -and "$ResourceGroup".Trim() -and "$SubscriptionId".Trim() -and (Test-PimDeployRest)) {
                    $mgrOid = Get-PimSignInPrincipalId -Resource (Get-PimArmAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $ManagerApp -ErrorAsNull)   # IDENTITY-MOVE-1 (3.0.67): the identity it signs in as
                    if ("$mgrOid".Trim()) {
                        # BUG-215: tenant-pinned (az ad reads the DEFAULT account's directory).
                        $mgrApp = "$((Invoke-PimTenantGraphGet -Path "/servicePrincipals/$("$mgrOid".Trim())").appId)"
                        if ("$mgrApp".Trim() -match '^[0-9a-fA-F-]{36}$') {
                            $engineForMail = "$mgrApp".Trim()
                            Write-Host "    mail: scoping the send right to the Manager's managed identity $engineForMail (no engine app registration in this environment)" -ForegroundColor DarkGray
                        }
                    }
                }
                if ($engineForMail) { $mailArgs['EngineAppId'] = $engineForMail }
                # 🔒 PIM 65.11 (operator decision 2026-09-13): the HOSTED engine sends as its
                # MANAGED IDENTITY, so the scoped Exchange assignment must name that identity -- the tick
                # job's (engine mail: TAP delivery, reminders, alerts, and every notice the web app queues).
                # Picked by the same rule the token call uses (PIM_ManagedIdentityClientId -> that
                # user-assigned identity, else system-assigned), in _PimMailSenderPlan.ps1.
                # 🔒 SECURE-WEB-1 (3.1.26) / MAIL-WEB-RIGHTS-1: the web app (the Manager) sends NO mail, so in the
                # on-demand shape (cron: the engine is the tick job) its identity is never named as a sender.
                # (The legacy always-on shape has no tick job here and keeps its old sender list.)
                $mailMiOids = @()
                if ("$ResourceGroup".Trim() -and "$SubscriptionId".Trim() -and (Test-PimDeployRest)) {
                    . (Join-Path $here '_PimMailSenderPlan.ps1')
                    $senderResources = @()
                    if ($WorkerMode -eq 'cron') { $senderResources += @{ what = "tick job '$TickJobName'"; obj = (Get-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $TickJobName -ErrorAsNull) } }
                    else { $senderResources += @{ what = "Manager '$ManagerApp'"; obj = (Get-PimArmAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $ManagerApp -ErrorAsNull) } }
                    foreach ($res in $senderResources) {
                        if ($null -eq $res.obj) { continue }
                        $pick = $null
                        try { $pick = Get-PimJobManagedIdentityPrincipalId -Job $res.obj } catch { $pick = $null }
                        if ($pick -and $pick.principalId) {
                            if ($mailMiOids -notcontains $pick.principalId) { $mailMiOids += $pick.principalId }
                            Write-Host "    mail: $($res.what) sends as its $($pick.kind)-assigned managed identity $($pick.principalId)" -ForegroundColor DarkGray
                        } elseif ($pick) { Warn "mail sender: $($res.what): $($pick.reason)" }
                    }
                }
                if ($mailMiOids.Count) { $mailArgs['ManagedIdentityObjectId'] = $mailMiOids }
                if (-not $engineForMail -and -not $mailMiOids.Count) { Warn 'mail sender: no engine identity could be resolved (no -EngineClientId, and neither the tick job nor the Manager has a managed identity) -- this step will not be able to finish.' }
                # Owner 2026-10-10 ("make the mail sender non-blocking"): a customer's install sat 40+ minutes in the Exchange
                # "not ready" wait. Inside the deploy the mail sender never waits for Exchange: not ready = DEFERRED with a
                # warning, the install goes on, and Get Started > Mail sender (or a re-run) finishes it.
                if (-not $mailArgs.ContainsKey('ExchangeReadyMinutes')) { $mailArgs['ExchangeReadyMinutes'] = 0 }
                # MAIL-SCOPE-SMTP: the in-scope read-back is non-blocking here too (owner 2026-10-10) -- one read; a run that just
                # created the send right and is not in scope yet ends PENDING (exit 3): Exchange applies it within ~2 h.
                if (-not $mailArgs.ContainsKey('InScopeWaitMinutes')) { $mailArgs['InScopeWaitMinutes'] = 0 }
                & $init @mailArgs | Out-Host
                if ($LASTEXITCODE -eq 3) {
                    Warn 'mail sender: PENDING -- the mailbox and its scoped send right are set up; Exchange has not applied the send right yet (it can take up to 2 hours). Re-run Initialize-PimMailSender later to confirm it; nothing more to change.'
                    return @{ ok=$true; ran=$true; detail='DEGRADED: mail sender PENDING -- Exchange has not applied the send right yet (up to 2 hours); re-run Initialize-PimMailSender later to confirm' }
                }
                $ok = (-not $LASTEXITCODE) -or ($LASTEXITCODE -eq 0)
                # 🪤 Not fatal to the deploy, and deliberately so: a tenant whose Exchange org is
                # still provisioning (the measured 'Substrate Only Agent' case) would otherwise
                # block infra that is otherwise fine. But it MUST be loud -- a silent mail-mute
                # environment is exactly the failure this step was added to end.
                # 🪤 §52.3 -- "once Exchange is ready" NAMES THE WRONG CAUSE, AND IT WAS MEASURED.
                # The live run failed with "could not assign Exchange Administrator to the onboarding
                # SPN: 403 (Forbidden)" -- the SPN cannot grant itself a directory role, and the
                # fallback (the signed-in az context) is the same SPN. That is a PERMISSION the
                # tenant has to grant once, not a provisioning delay that will clear on its own, so
                # an operator who believes this message waits for something that will never happen.
                if (-not $ok) {
                    Warn 'MAIL SENDER NOT PROVISIONED -- this environment is MAIL-MUTE: TAPs will be minted and delivered nowhere.'
                    Warn '  If the failure above was 403/Forbidden assigning "Exchange Administrator": an SPN cannot grant'
                    Warn '  itself a directory role. Have a Privileged Role Administrator assign Exchange Administrator to'
                    Warn '  the onboarding SPN once, then re-run Initialize-PimMailSender.ps1 -- it will NOT clear by waiting.'
                    Warn '  If it was a missing Exchange plan or a mailbox still provisioning, THAT one does clear -- re-run later.'
                }
                return @{ ok=$true; ran=$true; detail=$(if ($ok) { 'sender mailbox + send right ensured' } else { 'DEFERRED: mail sender not provisioned yet (Exchange not ready or refused) -- the install continued; finish it in PIM Manager > Get Started > Mail sender, or re-run the installation later' }) }
            }
            return @{ ok=$true; ran=$false; detail='skipped by ShouldProcess' }
        }
        'features' {
            # Onboarding step 8 (IMP-07). A disabled gate makes the engine a no-op that logs
            # ok=True, so this is the difference between "deployed" and "running".
            $fb = Join-Path $here 'Set-PimFeatureBaseline.ps1'
            if (-not (Test-Path $fb)) { return @{ ok=$false; ran=$true; detail="feature baseline not found: $fb" } }
            # 🔴 PRIVATE SQL: THIS HOST HAS NO ROUTE, AND THIS STEP HALTS THE DEPLOY.
            # The schema step above defers to the in-cloud bootstrap for exactly this reason; so
            # must this one. Measured at a customer 2026-09-11 -- the users and schema were created
            # in-cloud, the deploy walked past a DEGRADED mail sender, and then died here on
            #     could not read existing FeatureGates: ... A network-related or instance-specific
            #     error occurred while establishing a connection
            # which reads like a database problem and is a routing one. The gates are applied by the
            # bootstrap job, on the connection it already holds, and verified there before the
            # deploy was allowed past infra.
            if ($script:PimSqlViaJob) {
                return @{ ok=$true; ran=$false; detail=(
                    'features: handled by the database job (private SQL -- this host has no route). The features named for this setup are used only when ' +
                    'nothing was stored yet; what is stored stays. Change them in PIM Manager > Settings > Features.') }
            }
            # NO-PERSON-DB-ADMIN (Invardia decision A, 2026-11-20): an EXISTING install -- the gates live in the install's
            # store and are changed in PIM Manager > Settings > Features. Nothing is written from here and no job is started
            # for them. A re-run that ASKS for different gates says so plainly (read-only comparison, never a silent drop).
            if (Test-PimDbAdminJobRoute -Plan $script:PimDbAdminPlan -Step 'features') {
                $fgAsk = @(if ($script:PimGatesBound) { @($FeatureGates) | ForEach-Object { "$_".Trim() } | Where-Object { $_ } })
                $fgDis = @(if ($script:PimGatesBound) { @($FeatureGatesDisable) | ForEach-Object { "$_".Trim() } | Where-Object { $_ } })
                $fgCmp = Get-PimDbAdminSettingsChange -Kind 'features' -Asked $fgAsk -AskedDisable $fgDis -Store $(if ($fgAsk.Count -or $fgDis.Count) { Read-PimDeployStoreSetting -Name 'FeatureGates' } else { $null })
                foreach ($l in @($fgCmp.lines)) { Warn "  $l" }
                return @{ ok=$true; ran=$false; detail="features: $($fgCmp.detail)" }
            }
            if ($PSCmdlet.ShouldProcess($SqlDatabase, 'turn the shipped feature gates ON')) {
                $global:LASTEXITCODE = 0
                if (-not $storeAdminArgs.Count) {
                    return @{ ok=$false; ran=$true; detail=(
                        "the feature baseline needs an identity that can write the store, and none was supplied. " +
                        "Pass -SqlAdminClientId with -SqlAdminCertThumbprint (or -SqlAdminClientSecret). Refusing " +
                        "rather than running a step that can only answer 'supply -AdminSecret or -AdminCertThumbprint'.") }
                }
                $why = Confirm-PimSignedInSqlAccess -Step 'features'
                if ($why) { return @{ ok=$false; ran=$true; detail="features: $why" } }
                $fbGates = @{}
                if (@($FeatureGates).Count)        { $fbGates['Gates']   = @($FeatureGates) }
                if (@($FeatureGatesDisable).Count) { $fbGates['Disable'] = @($FeatureGatesDisable) }
                & $fb -SqlServerFqdn $SqlServerFqdn -SqlDatabase $SqlDatabase -TenantId $TenantId @storeAdminArgs @fbGates | Out-Host
                $ok = (-not $LASTEXITCODE) -or ($LASTEXITCODE -eq 0)
                return @{ ok=$ok; ran=$true; detail='feature gates enabled + verified' }
            }
            return @{ ok=$true; ran=$false; detail='skipped by ShouldProcess' }
        }
        'sqlaccess' {
            # §52.10. Always runs (no 'current' fact) -- see the catalog comment in PIM-DeployAll.ps1.
            $sqlNet = Join-Path $here 'Set-PimSqlNetworkAccess.ps1'
            if (-not (Test-Path $sqlNet)) { return @{ ok=$false; ran=$true; detail="SQL network-access script not found: $sqlNet" } }
            if ($SkipSqlNetworkAccess) {
                Warn 'SQL network access: SKIPPED (-SkipSqlNetworkAccess). Unless the store is reached over a private endpoint, the Manager will crash at boot being refused by the SQL firewall.'
                return @{ ok=$true; ran=$false; detail='skipped by -SkipSqlNetworkAccess' }
            }
            if (-not "$SqlServerFqdn".Trim()) { return @{ ok=$true; ran=$false; detail='no -SqlServerFqdn -- nothing to grant access to' }
            }
            if ($PSCmdlet.ShouldProcess($SqlServerFqdn, 'grant this environment network access to the SQL server')) {
                $global:LASTEXITCODE = 0
                # The subnet is READ FROM THE ACA ENVIRONMENT by the script itself; the parameter
                # trio is only its fallback. §38.1a is why: the subnet NAME has already been wrong
                # in this area once, and the environment is the only authority on its own subnet.
                $netArgs = @{ SubscriptionId = $SubscriptionId; SqlServerFqdn = $SqlServerFqdn
                              ResourceGroup = $ResourceGroup; EnvName = $EnvName; VnetName = $VnetName }
                if ("$VnetResourceGroup".Trim()) { $netArgs['VnetResourceGroup'] = $VnetResourceGroup }
                if ("$PrereqSubnetName".Trim())  { $netArgs['SubnetName']        = $PrereqSubnetName }
                if ("$SqlSubscriptionId".Trim()) { $netArgs['SqlSubscriptionId'] = $SqlSubscriptionId }
                # 🔴 READ THE RESULT OBJECT, NOT $LASTEXITCODE. This script's job is a series of
                # az PROBES -- `vnet-rule show` on a rule that does not exist yet exits NON-ZERO by
                # design, and so does `firewall-rule show`. Judging the step by the last exit code
                # would therefore fail a step that did its work perfectly, halt the deploy, and
                # roll back a good build. The script returns { ok; vnetRule; firewallRule; reason },
                # which is the actual verdict.
                # 🪤 Same class as §51.2: ask for the fact, do not infer it from a side channel.
                $netRes = & $sqlNet @netArgs 4>&1 5>&1 | ForEach-Object {
                    if ($_ -is [System.Collections.IDictionary] -and $_.Contains('ok')) { $_ } else { $_ | Out-Host }
                } | Select-Object -Last 1
                $global:LASTEXITCODE = 0
                if (-not $netRes) { return @{ ok=$false; ran=$true; detail='SQL network access: the step returned no verdict' } }
                $detail = "vnet-rule=$($netRes.vnetRule) firewall=$($netRes.firewallRule) endpoint=$($netRes.serviceEndpoint)"
                # A store this deploy cannot SEE (central/shared, another subscription) is not a
                # failure -- nothing tried to configure it before this step existed either. Halting
                # here would invent a new failure mode for a topology that works.
                if ($netRes.notApplicable) {
                    Warn "SQL network access: NOT CONFIGURED -- $($netRes.reason)."
                    Warn '  If the Manager cannot reach the store, add a VNet rule for its subnet on that server yourself.'
                    return @{ ok=$true; ran=$false; detail="not applicable: $($netRes.reason)" }
                }
                if (-not $netRes.ok) {
                    return @{ ok=$false; ran=$true; detail=(
                        "nothing grants this environment network access to $SqlServerFqdn ($detail). The Manager " +
                        "WILL crash at boot being refused by the SQL firewall. The deploy identity needs SQL Server " +
                        "Contributor on the server's resource group, or pass -SkipSqlNetworkAccess for a " +
                        "private-endpoint store. $($netRes.reason)") }
                }
                return @{ ok=$true; ran=$true; detail="SQL network access ensured + verified ($detail)" }
            }
            return @{ ok=$true; ran=$false; detail='skipped by ShouldProcess' }
        }
        'schema' {
            # delegate the idempotent schema upgrade to Invoke-PimUpdate (preflight->apply->re-preflight).
            $upd = Join-Path $here 'Invoke-PimUpdate.ps1'
            if (-not (Test-Path $upd)) { return @{ ok=$false; ran=$true; detail="updater not found: $upd" } }
            if ($PSCmdlet.ShouldProcess($SqlDatabase, 'apply idempotent SQL schema upgrade')) {
                $global:LASTEXITCODE = 0
                # -AcrName / -ImageRepo were MISSING here while the 'code' step below passes them.
                # Invoke-PimUpdate -Apply runs its whole detect->build->deploy chain, so it needs the
                # registry even when this step only wants the schema half; without it the step dies
                # with "supply -AcrName" AFTER the infra is already standing. Same missing-passthrough
                # class as the four in Setup-PimContainers, one layer deeper.
                # -Apps was ALSO missing here, and for the same reason: this step only wants the
                # schema half, but `Invoke-PimUpdate -Apply` runs its whole detect->build->deploy
                # chain, so it rolled with ITS OWN default -- the six-app always-on matrix. In cron
                # mode five of those apps do not exist, so the step died with "requested app(s) not
                # found: ca-pim-scheduler, ca-pim-engine, ..." AFTER building and pushing an image.
                # The cron override at the top of this script had already narrowed $Apps correctly;
                # it just never reached here. Measured on the internal environment 2026-08-10.
                # 🔴 BUG-50 -- WITHOUT A CONNECTION STRING THIS STEP APPLIES NOTHING AND SAID IT DID.
                # `Invoke-PimUpdate` degrades to "print the guarded DDL plan" when it has no
                # -SqlConnectionString: it WARNS, sets its own $schemaUpgraded=$false, and still
                # exits 0. This step then reported `ok=True ... 'schema upgrade applied'`, and the
                # deploy summary said the environment was fine.
                # MEASURED on the internal environment 2026-08-10: the store had **3 tables** and
                # RecalcSignature "rows=0|max=none" after repeated "successful" deploys. The
                # Manager and the tick both came up healthy against a database with no schema --
                # so nothing failed, it just could never do any work. At 25 tenants this is the
                # worst possible shape: every environment green, none of them functional.
                # A hosted deploy therefore REFUSES to claim a schema upgrade it cannot perform.
                # 🔴 WITH A PRIVATE SQL SERVER THIS HOST CANNOT APPLY THE SCHEMA, AND MUST NOT TRY.
                # -SqlPrivateEndpoint means the server has no public endpoint, so the connection
                # below cannot be opened from here at all -- it hangs for the connect timeout and
                # then fails in a way that reads like a credential problem. The INFRA step above
                # already applied the shipped schema from INSIDE the environment, on the same
                # bootstrap job that created the contained users (PIM_DBINIT_SCHEMA), and that job's
                # result GATES the deploy -- so by the time this step is reached the store is either
                # created and verified, or the deploy has already stopped.
                # 🪤 This is a SKIP, not a silent pass: say which component owns the work, because a
                # step that prints nothing is indistinguishable from a step that did nothing (the
                # BUG-50 lesson this very step exists to carry).
                if ($script:PimSqlViaJob) {
                    return @{ ok=$true; ran=$false; detail=(
                        'schema applied IN-CLOUD by the bootstrap job (private SQL -- this host has no route). ' +
                        'The job verified the pim schema before the deploy was allowed to continue.') }
                }
                # NO-PERSON-DB-ADMIN D2 (framework 12.23 / SEC-08): an EXISTING install (the database job exists, or could not
                # be read) whose job runs THIS deploy's version -- ONE execution of the database job, EMPTY start body, nothing
                # written on the job (decision A): its own definition (PIM_DBINIT_SCHEMA) upgrades the store (the access model is
                # converged by the updater's next run, as on every update), as its own identity. The signed-in person is NOT made a database admin for it; a failed run halts
                # the deploy here, before 'code' (nothing rolled).
                if (Test-PimDbAdminJobRoute -Plan $script:PimDbAdminPlan -Step 'schema') {
                    $jrS = Invoke-PimDeployDbJobStep
                    return @{ ok=[bool]$jrS.ok; ran=$true; detail=$(if ($jrS.ok) { "schema upgraded through the database job: $($jrS.reason)" } else { "schema: the database job did not upgrade the store -- $($jrS.reason). You were NOT made a database admin; fix the job run (its log is named above) and run the deploy again." }) }
                }
                if (-not "$SqlConnectionString".Trim()) {
                    if ($hosted) {
                        return @{ ok=$false; ran=$true; detail=(
                            "no -SqlConnectionString, so the SQL schema CANNOT be applied -- the updater would only " +
                            "PRINT the DDL while reporting success. Pass -SqlConnectionString for " +
                            "$SqlServerFqdn/$SqlDatabase, or apply sql/platform-schema.sql " +
                            "with your SQL deploy identity. Refusing to report a schema upgrade that did not happen.") }
                    }
                    Write-Host "  schema: no -SqlConnectionString and not hosted -- DDL plan only." -ForegroundColor Yellow
                }
                # 🔴 THE CONNECTION STRING WITHOUT THE IDENTITY IS HALF A PASSTHROUGH.
                # Azure SQL here is Entra-only, so the string deliberately carries no credential --
                # the updater has to mint a token, and until this splat existed it had nothing to
                # mint one WITH on a deploy host. The infra step above sets this very identity as
                # the server's Entra admin, then this step opened the connection as nobody:
                # "Login failed for user ''", measured at a live customer 2026-09-08 on the first
                # deploy that ever got this far. The same missing-passthrough class as -AcrName and
                # -Apps above -- third time in this one step.
                # 🔴 §52.12 -- -SchemaOnly. Without it this step ran the updater's WHOLE
                # detect->build->deploy chain: it BUILT the image and ROLLED the apps, and then the
                # `code` step below did both again. One deploy, THREE builds of identical source and
                # TWO rolls of the same version -- about four minutes wasted on every deploy,
                # measured at a live customer 2026-09-09. -AcrName/-Apps stay because the updater
                # still validates them, but they are no longer feeding a build that should not run.
                $why = Confirm-PimSignedInSqlAccess -Step 'schema'
                if ($why) { return @{ ok=$false; ran=$true; detail="schema: $why" } }
                & $upd -Source $Source @scenarioArgs -Apply -SqlConnectionString $SqlConnectionString `
                    -ResourceGroup $ResourceGroup -ManagerApp $ManagerApp -ImageTag (Get-EffectiveImageTag) `
                    -AcrName $AcrName -ImageRepo $ImageRepo -Apps $Apps @sqlAuthArgs `
                    -SchemaOnly -SkipVerify -SkipNotify -InstallSqlAccessModel | Out-Host
                $ok = (-not $LASTEXITCODE) -or ($LASTEXITCODE -eq 0)
                return @{ ok=$ok; ran=$true; detail='schema upgrade applied (preflight->apply->re-preflight)' }
            }
            return @{ ok=$true; ran=$false; detail='skipped by ShouldProcess' }
        }
        'easyauth' {
            # §44.5 / §47.3. Fatal on a hosted deploy, deliberately: the alternative is finishing
            # "successfully" with an unauthenticated privileged-access console on the public
            # internet, which is the failure this step exists to make impossible. -EasyAuthClientId
            # lets an operator front it with a registration they already control instead.
            $ea = Join-Path $here 'Set-PimManagerEasyAuth.ps1'
            if (-not (Test-Path $ea)) { return @{ ok=$false; ran=$true; detail="Easy Auth setup not found: $ea" } }
            if ($PSCmdlet.ShouldProcess($ManagerApp, 'put Easy Auth in front of the Manager')) {
                $global:LASTEXITCODE = 0
                $eaArgs = @{ App = $ManagerApp; ResourceGroup = $ResourceGroup; TenantId = $TenantId }
                if ("$SubscriptionId".Trim())      { $eaArgs['SubscriptionId'] = $SubscriptionId }
                if ("$EasyAuthClientId".Trim())    { $eaArgs['ClientId']       = $EasyAuthClientId }
                if ($EasyAuthAllowedPrincipals.Count) { $eaArgs['AllowedPrincipals'] = @($EasyAuthAllowedPrincipals) }
                if ($EasyAuthAllowAllTenantUsers)     { $eaArgs['AllowAllTenantUsers'] = $true }
                if ("$EnvLabel".Trim()) {
                    # §94: this environment's OWN registration -- never the tenant's first one found by uri or legacy name
                    $eaArgs['AppDisplayName']      = "PIM4EntraPS Manager ($EnvLabel)"
                    $eaArgs['StableIdentifierUri'] = "api://$TenantId/pim4entraps-manager-$EnvLabel"
                    $eaArgs['LegacyDisplayNames']  = @()
                    $eaArgs['MembersGroupName']    = "PIM4EntraPS Manager users ($EnvLabel) (members, no guests)"
                }
                # CR5 (framework §12.11c item 5): a new-name install (step 2), or an install whose owner switched the display
                # names on (PIM_Update_RenameDisplayNames), is "PIM Manager" where people read. The app and the group are
                # FOUND by their stable identifier uri / mailNickname (both kept), so the name is a label only.
                if ($script:PimUseNewNames -or (Test-PimRenameDisplayNamesSwitch)) {
                    $eaArgs['AppDisplayName']   = ConvertTo-PimNewDisplayName $(if ($eaArgs.Contains('AppDisplayName')) { $eaArgs['AppDisplayName'] } else { 'PIM4EntraPS Manager' })
                    $eaArgs['MembersGroupName'] = ConvertTo-PimNewDisplayName $(if ($eaArgs.Contains('MembersGroupName')) { $eaArgs['MembersGroupName'] } else { 'PIM4EntraPS Manager users (members, no guests)' })
                    if (-not "$EnvLabel".Trim()) { $eaArgs['LegacyDisplayNames'] = @('PIM4EntraPS Manager', 'PIM4EntraPS-Manager', 'PIM-Manager-Hosted') }
                }
                # 🪤 A THROW IS A FAILURE TOO. Set-PimManagerEasyAuth reports most refusals by throwing, and
                # an unhandled throw here escaped the runner before the Manager could be closed below.
                $eaWhy = ''
                try { & $ea @eaArgs | Out-Host } catch { $eaWhy = "$($_.Exception.Message)" }
                $ok = (-not $eaWhy) -and ((-not $LASTEXITCODE) -or ($LASTEXITCODE -eq 0))
                if (-not $ok) {
                    # 🔴 SEC-31 -- LEAVE IT CLOSED, AND SAY WHICH. A NEW Manager still carries the closing
                    # restriction (only a successful run of that script removes it). A Manager with NO Easy
                    # Auth in front of it (an environment built before this safeguard) is closed NOW. One
                    # that already had Easy Auth keeps serving behind it: closing a working, protected
                    # console over a failed re-run (a transient consent read, say) would be an outage.
                    $closed = Close-PimManagerAfterEasyAuthFailure -EaScript $ea -EaArgs $eaArgs
                    return @{ ok=$false; ran=$true; detail=(
                        "Easy Auth could not be configured$(if ($eaWhy) { ": $eaWhy" } else { '' }). $closed " +
                        'This halts the deploy rather than leaving a privileged console open. Re-run, or pass ' +
                        '-EasyAuthClientId to use an app registration you already control.') }
                }
                return @{ ok=$true; ran=$true; detail='Easy Auth configured + verified (sign-in required and restricted), then the Manager was opened' }
            }
            return @{ ok=$true; ran=$false; detail='skipped by ShouldProcess' }
        }
        'code' {
            # build-from-pulled-code + roll the ACA revision via Invoke-PimUpdate (its lifecycle).
            $upd = Join-Path $here 'Invoke-PimUpdate.ps1'
            if (-not (Test-Path $upd)) { return @{ ok=$false; ran=$true; detail="updater not found: $upd" } }
            if ($PSCmdlet.ShouldProcess($ManagerApp, 'build + deploy Manager/scheduler/engine code')) {
                # BUG-25: clear the exit code FIRST so this step's verdict cannot inherit a
                # stale one from an earlier best-effort native probe (the same leak the
                # plan-only path already guards against above). The updater now also exits 0
                # explicitly on success, so this reads its real status either way.
                # `| Out-Host` is the ROOT-CAUSE fix -- see the block comment above.
                $global:LASTEXITCODE = 0
                # -TickJobName threaded through (BUG-48): the code step is what rebuilds the tag,
                # so the tick Job must be re-stamped from HERE, off the digest the roll resolves.
                # INFRA stamped it earlier in this same run, before this rebuild existed.
                # 🪤 THE AGENT POOL, or this rebuild is refused by the registry's own firewall while
                # the deploy's `image` step (which DOES pass it) succeeded minutes earlier on the
                # very same source. Splatted so an environment without a pool is unaffected.
                # NO-PERSON-DB-ADMIN D2: an EXISTING install whose roll is governed by an update ring -- the schema step owns the
                # database work (the database job, or its own window), so this roll opens NO store connection (-StoreViaDatabaseJob) and the
                # signed-in person is not added. With no ring the plan kept 'code' in the window (the edition read).
                # SQLADMIN-SUPPORT-NEVER-1: a Support-app deploy on public SQL rolls without a store connection too (it holds no write right in the database)
                $codeNoStore = [bool]((Test-PimDbAdminJobRoute -Plan $script:PimDbAdminPlan -Step 'code') -or ($script:PimSqlViaJob -and -not $SqlPrivateEndpoint))
                if (-not $codeNoStore) {
                    $whyC = Confirm-PimSignedInSqlAccess -Step 'code'
                    if ($whyC) { return @{ ok=$false; ran=$true; detail="code: $whyC" } }
                }
                $updPool = @{}
                $codeStore = @{ SqlConnectionString = $SqlConnectionString }
                if ($codeNoStore) { $codeStore = @{ StoreViaDatabaseJob = $true } }
                if ("$AcrAgentPoolName".Trim()) { $updPool['AcrAgentPool'] = "$AcrAgentPoolName".Trim() }
                # Invoke-PimUpdate expresses the gate opt-out as -SkipVerify (it maps it onto the
                # roller's -SkipSmoke). Say it loudly here too: the deploy summary is what an
                # operator reads, and a gate that did not run must not look like one that passed.
                # COMMUNITY-TEST-ENV G1 (2026-10-28, measured on the Community install gp185): the update refused a policy
                # baseline change and named -AcceptBaselineChange -- which neither this script nor Update-PimCommunity could
                # pass, so a Community customer was stuck. Passed through to Invoke-PimUpdate (it exists there).
                if ($AcceptBaselineChange) { $updPool['AcceptBaselineChange'] = $true }
                if ($SkipHostedSmoke) {
                    $updPool['SkipVerify'] = $true
                    Warn '  -SkipHostedSmoke: the post-deploy GUI smoke gate will NOT run. This is NOT a pass --'
                    Warn '  nothing has confirmed the hosted Manager actually works. Verify it from inside the VNet.'
                }
                & $upd -Source $Source @scenarioArgs -Apply -ResourceGroup $ResourceGroup -AcrName $AcrName -ImageRepo $ImageRepo `
                    -ManagerApp $ManagerApp -Apps $Apps -ImageTag (Get-EffectiveImageTag) -TickJobName $TickJobName `
                    @codeStore @sqlAuthArgs @updPool @ringGateArgs @pendingRingArgs -UpdateJobName $UpdateJobName -SkipNotify | Out-Host
                $ok = (-not $LASTEXITCODE) -or ($LASTEXITCODE -eq 0)
                return @{ ok=$ok; ran=$true; detail=$(if ($codeNoStore) { 'code built + deployed (no store connection: the update ring governs the roll; no database admin needed for it)' } else { 'code built + deployed' }) }
            }
            return @{ ok=$true; ran=$false; detail='skipped by ShouldProcess' }
        }
        'updater' {
            # §53. Installs the nightly Container Apps Job that rolls this environment. Runs after
            # `code`, so the image it points at is the one just built.
            $upj = Join-Path $here 'Deploy-PimUpdateJob.ps1'
            if (-not (Test-Path $upj)) { return @{ ok=$false; ran=$true; detail="update-job deployer not found: $upj" } }
            # BUG-156: decided by the pure core, so a community install without a feed skips
            # cleanly instead of failing the step and rolling back a working environment.
            $updDecision = Get-PimUpdaterStepDecision -Scenario "$Scenario" -SourceUrlTemplate "$UpdateSourceUrlTemplate" -SkipUpdater:$SkipUpdater -UpdateSource "$UpdateSource"
            switch ($updDecision) {
                'skip-flag'      { return @{ ok=$true; ran=$false; detail='skipped by -SkipUpdater -- this environment will NOT update itself (manual updates only: tools\setup\Update-PimCommunity.ps1, which checks the same signed manifest)' } }
            }
            if (-not "$AcrName".Trim() -or -not "$EnvName".Trim()) {
                return @{ ok=$true; ran=$false; detail='no -AcrName/-EnvName -- nightly updater not installed (environment will not update itself)' }
            }
            if ($PSCmdlet.ShouldProcess($UpdateJobName, 'install the nightly updater job')) {
                $global:LASTEXITCODE = 0
                $tag = Get-EffectiveImageTag
                $upArgs = @{ SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; EnvName = $EnvName
                             AcrName = $AcrName; ImageRepo = $ImageRepo; ImageTag = $tag
                             JobName = $UpdateJobName; ManagerApp = $ManagerApp; TickJobName = $TickJobName
                             Cron = $UpdateCron }
                # Without this the nightly build is refused by a private registry's firewall -- the
                # one failure in this deploy that nobody would be awake to see.
                if ("$AcrAgentPoolName".Trim()) { $upArgs['AcrAgentPoolName'] = "$AcrAgentPoolName".Trim() }
                # The environment it was just deployed to IS the approved target until an operator
                # publishes a newer one, so the job starts armed and consistent rather than idle.
                $upArgs['TargetImage'] = "$AcrName.azurecr.io/$ImageRepo" + ':' + $tag
                # 🔴 §55 -- WITHOUT A SOURCE, A NEW DEPLOYMENT INSTALLS A ROLLER, NOT AN UPDATER.
                # 🔒 2026-09-13: and a ring without a source is a ring the updater IGNORES. Deploy-
                # PimUpdateJob now REFUSES that (it resolves -SourceUrlTemplate, then
                # $env:PIM_UPDATE_SOURCE_URL, then the source the job already carries) -- the old
                # "degrade to a roller" branch is gone, because a roller does not honour a ring.
                if ("$UpdateSourceUrlTemplate".Trim()) { $upArgs['SourceUrlTemplate'] = "$UpdateSourceUrlTemplate".Trim() }
                if ("$UpdateSource".Trim()) { $upArgs['UpdateSource'] = "$UpdateSource".Trim() }
                $upArgs['TargetVersion']    = $tag
                # This deploy just rolled the environment onto $tag, so that IS what it last built: its
                # first nightly run rolls instead of rebuilding the same version.
                $upArgs['LastBuiltVersion'] = $tag
                # Forwarded ONLY when the operator passed it: an unpassed -UpdateRing must not overwrite
                # the ring an existing environment already follows.
                # BUG-162: read the SCRIPT-scope answer. $PSBoundParameters here is this FUNCTION's, and
                # it can never contain UpdateRing -- see the capture at the top of this file.
                if ($script:PimDeployRingExplicit) { $upArgs['UpdateRing'] = $UpdateRing }
                # COMMUNITY-INCLOUD-UPDATER: a Community install's updater reads Invardia's signed Community channel (rings 2
                # and 3; ring 3 = the public release, as the mirror). No ring is forced here (framework INSTALL-1 point 4,
                # 2026-12-06): not given = the updater deploy keeps a re-run's recorded ring and gives a NEW install ring 3.
                if ($updDecision -eq 'install-community') {
                    $upArgs['UpdateSource'] = 'InvardiaCommunity'
                }
                if ("$RegistryIdentityResourceId".Trim()) { $upArgs['RegistryIdentityResourceId'] = $RegistryIdentityResourceId }
                # 3.1.97: the one vault the updater's identity gets a right on, by NAME (never "the one vault of the resource group")
                if (Get-PimDeployOwnVaultName) { $upArgs['KeyVaultName'] = Get-PimDeployOwnVaultName }
                # 2026-09-13 -- the updater copies the Manager's PIM_SqlServer / PIM_SqlDatabase, and its
                # identity needs a contained database user for the schema step: the same SQL-admin SPN
                # and the same private-SQL route (the in-cloud bootstrap job) the INFRA step uses.
                if ("$TenantId".Trim())               { $upArgs['TenantId']               = "$TenantId".Trim() }
                if ("$SqlAdminClientId".Trim())       { $upArgs['SqlAdminClientId']       = "$SqlAdminClientId".Trim() }
                if ("$SqlAdminCertThumbprint".Trim()) { $upArgs['SqlAdminCertThumbprint'] = "$SqlAdminCertThumbprint".Trim() }
                elseif ("$SqlAdminClientSecret".Trim()) { $upArgs['SqlAdminClientSecret'] = $SqlAdminClientSecret }
                # NO-PERSON-DB-ADMIN D1: on an EXISTING install the updater's database user is made by the database job --
                # Deploy-PimUpdateJob's database-job route (-SqlPrivate = "this host runs no SQL"), the person is not added.
                $updViaJob = (Test-PimDbAdminJobRoute -Plan $script:PimDbAdminPlan -Step 'updater')
                if ($UseSignedInAccount) {
                    $upArgs['UseSignedInAccount'] = $true
                    if (-not $updViaJob) {
                        $why = Confirm-PimSignedInSqlAccess -Step 'updater'
                        if ($why) { return @{ ok=$false; ran=$true; detail="updater: $why" } }
                    }
                }
                if ($script:PimSqlViaJob -or $updViaJob) { $upArgs['SqlPrivate']             = $true }
                if ("$script:PimDbJobName".Trim())    { $upArgs['DbInitJobName']          = "$script:PimDbJobName".Trim() }
                try { & $upj @upArgs | Out-Host }
                catch { return @{ ok=$false; ran=$true; detail="nightly updater NOT installed: $($_.Exception.Message)" } }
                $ok = (-not $LASTEXITCODE) -or ($LASTEXITCODE -eq 0)
                $ringTxt = if ($script:PimDeployRingExplicit) { "ring $UpdateRing (as configured)" } else { 'ring kept (or ring 3 on a new updater -- pass -UpdateRing to decide it)' }
                # PIM 100.61 (framework 8.12): the as-built job caj-pim-asbuilt (manual trigger) + the PIM storage account's
                # 'asbuilt' container with its 1-day lifecycle rule -- same image, installed with the updater. Best effort: a
                # failure is REPORTED in this step's detail and never fails a working environment's deploy. Private SQL: this
                # host has no route, so the job's view + reader user are left to a re-run from inside the network (said so).
                $abDetail = ''
                $abj = Join-Path $here 'Deploy-PimAsBuiltJob.ps1'
                if ($ok -and (Test-Path -LiteralPath $abj) -and "$SqlServerFqdn".Trim()) {
                    $abArgs = @{ SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; EnvName = $EnvName; AcrName = $AcrName; ImageRepo = $ImageRepo
                                 ImageTag = $tag; ManagerApp = $ManagerApp; SqlServerFqdn = "$SqlServerFqdn".Trim(); SqlDatabase = $SqlDatabase }
                    if ("$RegistryIdentityResourceId".Trim()) { $abArgs['RegistryIdentityResourceId'] = $RegistryIdentityResourceId }
                    if ($script:PimSqlViaJob -or $updViaJob) { $abArgs['SkipSqlGrant'] = $true }   # D1: no person SQL on an existing install
                    $global:LASTEXITCODE = 0
                    try { & $abj @abArgs | Out-Host; $abDetail = "; as-built job caj-pim-asbuilt installed$(if ($script:PimSqlViaJob) { ' (private SQL: the in-cloud updater creates its view + database user on its next run -- it is inside the network)' })" }
                    catch { $abDetail = "; as-built job NOT installed: $($_.Exception.Message) (re-run tools/setup/Deploy-PimAsBuiltJob.ps1)" }
                    $global:LASTEXITCODE = 0
                }
                # WAKE-1 (3.1.26, framework SECURE-WEB-1 point 1): the wake queue in the same storage account + the event-triggered
                # wake job + the rights on that queue only (web: send; engine: read / delete) -- Commit / Run now start the engine
                # within a minute, the web holds no job right. Best effort like the as-built job: REPORTED, never fails the deploy.
                $wkj = Join-Path $here 'Deploy-PimWakeJob.ps1'
                if ($ok -and (Test-Path -LiteralPath $wkj)) {
                    $wkArgs = @{ SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; TickJobName = $TickJobName; ManagerApp = $ManagerApp }
                    if ("$SqlServerFqdn".Trim() -and "$TenantId".Trim() -and -not $script:PimSqlViaJob -and -not $updViaJob) {
                        $wkArgs['SqlServerFqdn'] = "$SqlServerFqdn".Trim(); $wkArgs['SqlDatabase'] = $SqlDatabase; $wkArgs['TenantId'] = $TenantId
                        if ($UseSignedInAccount) { $wkArgs['UseSignedInAccount'] = $true }
                    }
                    $global:LASTEXITCODE = 0
                    try { & $wkj @wkArgs | Out-Host; $abDetail += '; wake queue + wake job caj-pim-wake installed (Commit / Run now start the engine within a minute)' }
                    catch { $abDetail += "; wake job NOT installed: $($_.Exception.Message) (Commit / Run now wait for the next scheduled start; re-run tools/setup/Deploy-PimWakeJob.ps1)" }
                    $global:LASTEXITCODE = 0
                }
                # PRIVATE-SUPPORT-READ-1 v4 (owner decision 15f4b90b): the support read path -- the queue pim-support-query, the read
                # identity id-pim-support-read, the event-triggered job caj-pim-support-query, their rights (queue + AcrPull only), the
                # read schema through the install's own database job, and the identity's registration with Invardia. Best effort
                # like the wake job: REPORTED, never fails the deploy (the in-cloud updater converges it again on its next run).
                $sqj = Join-Path $here 'Deploy-PimSupportQueryJob.ps1'
                if ($ok -and (Test-Path -LiteralPath $sqj)) {
                    $sqArgs = @{ SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; TickJobName = $TickJobName }
                    if ("$SqlServerFqdn".Trim() -and "$TenantId".Trim() -and -not $script:PimSqlViaJob -and -not $updViaJob) {
                        $sqArgs['SqlServerFqdn'] = "$SqlServerFqdn".Trim(); $sqArgs['SqlDatabase'] = $SqlDatabase; $sqArgs['TenantId'] = $TenantId
                        if ($UseSignedInAccount) { $sqArgs['UseSignedInAccount'] = $true }
                    }
                    $global:LASTEXITCODE = 0
                    try { & $sqj @sqArgs | Out-Host; $abDetail += '; support read path caj-pim-support-query installed (signed Invardia support reads, inside the install)' }
                    catch { $abDetail += "; support read path NOT installed: $($_.Exception.Message) (re-run tools/setup/Deploy-PimSupportQueryJob.ps1; the updater converges it again)" }
                    $global:LASTEXITCODE = 0
                }
                # SEC-PATCH-PIPELINE-1 (3.1.70) / 3.1.72 K5 (owner 2026-11-27: "it must run in azure" / "no local scripts or jobs"):
                # the security image job is ON BY DEFAULT and created IN AZURE by the updater's own converge (step 2e-secupdate,
                # its first run) -- nothing is run from this host for it any more.
                # ⛔ SUPERSEDED (K5): "ONLY with -SecUpdateJob / PIM_Setup_SecUpdateJob=1 this step ran Deploy-PimSecUpdateJob.ps1 -Enable".
                # -SecUpdateJob is kept so older command lines still work; it changes nothing.
                # ⛔ SUPERSEDED 2026-11-27 (SEC-PATCH-PIPELINE-1 pt 8, owner via Invardia "and dont run except when needed"): "created by the updater in
                # Azure on its first run" -- no separate job; the updater applies security image releases in its 15-minute check.
                if ($ok) { $abDetail += "; security image releases: applied by the updater's 15-minute check (no separate job)" }
                # CUSTOMER-TRUST-LAYER-1: when the install vault has the secret 'customer-trust-ca', every PIM job this step (re)wrote
                # gets the layer back (a job already carrying it is kept); a job whose identity cannot read the secret yet is first
                # given Key Vault Secrets User on that ONE secret -- only while the owner's decision allows it (the switch
                # $script:PimCtItemReadApproved; until then it grants nothing and says so). Nothing is added when the secret is not
                # set; never removes; never fails the step. On 5.1 this run was refused at the start when the layer is set.
                if ($ok -and $PSVersionTable.PSVersion.Major -ge 7) {
                    try {
                        . (Join-Path $solRoot 'engine\_shared\PIM-CustomerTrust.ps1')
                        $ctArm = { param($m, $p, $b) if ("$m" -eq 'GET') { Invoke-PimSetupArm -Path $p -ApiVersion '2025-01-01' } else { Invoke-PimSetupArm -Method $m -Path $p -Body $b -ApiVersion '2025-01-01' } }
                        $ctKeep = Invoke-PimCustomerTrustKeep -Arm $ctArm -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -VaultName "$KeyVaultName"
                        foreach ($l in @($ctKeep.lines)) { Write-Host "    $l" -ForegroundColor $(if ("$l" -match 'NOT put back|not checked') { 'Yellow' } else { 'DarkGray' }) }
                        if ($ctKeep.set) { $abDetail += '; customer CA layer kept' }
                    } catch { $abDetail += "; customer CA layer not checked: $((("$($_.Exception.Message)") -split "`n")[0])" }
                }
                return @{ ok=$ok; ran=$true; detail="nightly updater '$UpdateJobName' installed ($UpdateCron UTC) -- builds its own images, $ringTxt$abDetail" }
            }
            return @{ ok=$true; ran=$false; detail='skipped by ShouldProcess' }
        }
        'access' {
            # §57 -- the environment must have somebody who can administer it.
            $acc = Join-Path $here 'Set-PimManagerAccess.ps1'
            if (-not (Test-Path $acc)) { return @{ ok=$false; ran=$true; detail="manager-access tool not found: $acc" } }
            $who = @("$ManagerSuperAdmins" -split '[,;]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
            # FIRST-SUPERADMIN-1 (Invardia approved 2026-11-20): the FIRST SuperAdmin is the person RUNNING this deploy -- the
            # oid of its own sign-in token, never a name or an id from the command line. -ManagerSuperAdmins naming others:
            # they are NOT seeded here (said); the first SuperAdmin adds them in PIM Manager > Settings > Manager access & roles.
            $faMe = Get-PimDeployFirstAdminInstaller
            $faOther = Get-PimFirstAdminOtherSuperAdminsNote -Named $who -InstallerUpn "$($faMe.userPrincipalName)"
            if ($faOther) { Warn "  $faOther" }
            # NO-PERSON-DB-ADMIN (Invardia decision A, 2026-11-20): an EXISTING install -- the SuperAdmins live in the
            # install's store and are changed in PIM Manager > Settings > Manager access & roles. Nothing about a person is
            # written on the job or rides a start (point 8). A re-run that ASKS for SuperAdmins the store does not hold says so
            # plainly (read-only, never a silent drop). FIRST-SUPERADMIN-1 (B): an install with NO SuperAdmin is recovered by
            # the same installing person (a fresh secret, the job started with the EMPTY body) -- never locked with no way in.
            if (Test-PimDbAdminJobRoute -Plan $script:PimDbAdminPlan -Step 'access') {
                $saStore = Read-PimDeployStoreSetting -Name 'ManagerAccess'
                $saCmp = Get-PimDbAdminSettingsChange -Kind 'access' -Asked $who -Store $(if ($who.Count) { $saStore } else { $null })
                foreach ($l in @($saCmp.lines)) { Warn "  $l" }
                $faR = Invoke-PimDeployFirstAdminRecovery -Installer $faMe -Store $saStore
                return @{ ok=$faR.ok; ran=$faR.ran; detail="access: $($saCmp.detail); $($faR.detail)" }
            }
            if (-not [bool]$faMe.ok) {
                # 🪤 NOT AN ERROR, AND NOT SILENCE. No person runs this deploy (an application sign-in), so nobody is seeded --
                # an environment that fails closed is correct security and a terrible surprise. Say exactly what to do.
                # FIRST-SUPERADMIN-1 (Support-app install): never a name-only SuperAdmin as the way out -- the reason says who
                # can become the first one (the customer's administrator through their own run, or the named-person lookup)
                return @{ ok=$true; ran=$false; detail=("no first SuperAdmin written: $($faMe.reason)" +
                          $(if ("$($faMe.reason)" -notmatch 'NOBODY') { '. Unless one exists, NOBODY can administer this environment yet: the customer''s administrator runs the installer themselves, or the Invardia Support app runs it again naming them (-FirstSuperAdminUpn)' } else { '' })) }
            }
            if (-not "$SqlServerFqdn".Trim()) { return @{ ok=$true; ran=$false; detail='no -SqlServerFqdn -- manager access not written' } }
            # 🔴 PRIVATE SQL -- THIS HOST HAS NO ROUTE. FIRST-SUPERADMIN-1: on a first install INFRA (Setup-PimContainers)
            # wrote the installing person's ONE secret in the install's vault, granted the database job's identity Secrets
            # Officer on it and ran the job (which seeded, deleted the secret and recorded FirstAdminSeed). A RE-RUN here is
            # the recovery (B): the same installing person gets a fresh secret + one empty-body job run; anyone else nothing.
            # 🔑 "Another component did it" is still never claimed from the outside: the vault is READ back (secret gone =
            # used; still there = not used, said).
            if ($script:PimSqlViaJob) {
                $faR = Invoke-PimDeployFirstAdminRecovery -Installer $faMe -Store (Read-PimDeployStoreSetting -Name 'ManagerAccess')
                return @{ ok=$faR.ok; ran=$faR.ran; detail=$faR.detail }
            }
            # PUBLIC SQL (item 7): the installer writes the store directly through the person's SQL window -- the same oid
            # binding, only when no SuperAdmin exists (never overwritten), read back, FirstAdminSeed recorded.
            if (-not "$SqlAdminClientId".Trim() -and -not $UseSignedInAccount) {
                return @{ ok=$true; ran=$false; detail='no -SqlAdminClientId -- cannot write the access table (pim.AccessGrant); grant it with Set-PimManagerAccess.ps1' }
            }
            if ($PSCmdlet.ShouldProcess("$($faMe.userPrincipalName)", 'seed the first Manager SuperAdmin (bound to the object id)')) {
                if ($UseSignedInAccount) {
                    $whyA = Confirm-PimSignedInSqlAccess -Step 'access'
                    if ($whyA) { return @{ ok=$false; ran=$true; detail="access: $whyA" } }
                }
                return (Invoke-PimDeployFirstAdminPublic -Installer $faMe)
            }
            return @{ ok=$true; ran=$false; detail='skipped by ShouldProcess' }
        }
        'licence' {
            # framework 8.6 single-tenant enrollment: register the licence the claim returned and store the install key of the
            # LAST claim -- both read from FILES (the key is never an argument). Set-PimLicense verifies the document before
            # the store is touched and reads both back. A failure halts the deploy BEFORE 'code' (nothing to roll back).
            $lp = "$($Ctx['enrollLicencePath'])"; $kp = "$($Ctx['enrollInstallKeyPath'])"
            if (-not $lp -or -not $kp -or -not (Test-Path -LiteralPath $lp) -or -not (Test-Path -LiteralPath $kp)) { return @{ ok=$false; ran=$true; detail='the licence and install key of the enrollment are missing -- run the deploy again with -EnrollmentKey' } }
            $sl = Join-Path $here 'Set-PimLicense.ps1'
            $slArgs = @{ LicensePath = $lp; InstallKeyPath = $kp; SqlServer = $SqlServerFqdn; Database = $SqlDatabase; TenantId = $TenantId }
            if ($UseSignedInAccount) {
                $whyL = Confirm-PimSignedInSqlAccess -Step 'licence'
                if ($whyL) { return @{ ok=$false; ran=$true; detail="licence: $whyL" } }
                $slArgs['UseSignedInAccount'] = $true
            } elseif ("$SqlAdminClientId".Trim() -and "$SqlAdminCertThumbprint".Trim()) {
                $slArgs['AdminAppId'] = $SqlAdminClientId; $slArgs['AdminCertThumbprint'] = $SqlAdminCertThumbprint
            } elseif ("$SqlAdminClientId".Trim() -and "$SqlAdminClientSecret".Trim()) {
                $slArgs['AdminAppId'] = $SqlAdminClientId; $slArgs['AdminSecret'] = $SqlAdminClientSecret
            } else { return @{ ok=$false; ran=$true; detail='licence: no signed-in account or store admin identity can write the store -- run the deploy again with -UseSignedInAccount (or -SqlAdminClientId)' } }
            if (-not $PSCmdlet.ShouldProcess('pim.Settings License + InvardiaInstallKey', 'register the enrolled licence + install key')) { return @{ ok=$true; ran=$false; detail='skipped by ShouldProcess' } }
            $global:LASTEXITCODE = 0
            try { & $sl @slArgs | Out-Host } catch { return @{ ok=$false; ran=$true; detail="the enrolled licence could not be stored: $($_.Exception.Message)" } }
            $okL = (-not $LASTEXITCODE) -or ($LASTEXITCODE -eq 0)
            return @{ ok=$okL; ran=$true; detail=$(if ($okL) { 'the enrolled licence is registered and the install key stored (Pro features on)' } else { "the enrolled licence could not be stored (exit $LASTEXITCODE) -- run the deploy again with -EnrollmentKey" }) }
        }
        'alerting' {
            # INSTALL-HARDEN-1 item 5. NEVER fatal (a halt would roll the code back): a failure here is a WARNING, and the
            # end-of-install verify's 'alerting' line is what refuses "done".
            $ar = Join-Path $here 'Set-PimAlertRecipients.ps1'
            if (-not "$SqlServerFqdn".Trim()) { return @{ ok=$true; ran=$false; detail='WARNING: no -SqlServerFqdn -- alert recipients not set' } }
            if ($script:PimSqlViaJob) { return @{ ok=$true; ran=$false; detail='WARNING: private SQL -- this host has no route; set them in PIM Manager > Settings > Alerting' } }
            # NO-PERSON-DB-ADMIN D1: an EXISTING install -- the person is not made a database admin to write one settings row
            # (when a D2 step of this run already opened the window, the step runs as before -- the person is a member anyway)
            if ((Test-PimDbAdminJobRoute -Plan $script:PimDbAdminPlan -Step 'alerting') -and -not $script:PimSignedInSqlChecked) { return @{ ok=$true; ran=$false; detail='an existing install: alert recipients are not written from here (no database admin rights for the signed-in person) -- an existing list is kept; change it in PIM Manager > Settings > Alerting' } }
            $arArgs = @{ SqlServerFqdn = $SqlServerFqdn; SqlDatabase = $SqlDatabase; TenantId = $TenantId; SubscriptionId = $SubscriptionId
                         AlertRecipients = @($AlertRecipients); SuperAdmins = @("$ManagerSuperAdmins" -split '[,;]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
            if ($UseSignedInAccount) {
                $whyR = Confirm-PimSignedInSqlAccess -Step 'alerting'
                if ($whyR) { return @{ ok=$true; ran=$false; detail="WARNING: alert recipients not set: $whyR" } }
                $arArgs['UseSignedInAccount'] = $true
            } elseif ("$SqlAdminClientId".Trim() -and "$SqlAdminCertThumbprint".Trim()) {
                $arArgs['ClientId'] = $SqlAdminClientId; $arArgs['CertThumbprint'] = $SqlAdminCertThumbprint
            } else { return @{ ok=$true; ran=$false; detail='WARNING: no certificate or signed-in store identity -- alert recipients not set; PIM Manager > Settings > Alerting' } }
            if (-not $PSCmdlet.ShouldProcess('pim.Settings Alerting', 'set the alert recipients when empty')) { return @{ ok=$true; ran=$false; detail='skipped by ShouldProcess' } }
            $global:LASTEXITCODE = 0
            try { & $ar @arArgs | Out-Host } catch { return @{ ok=$true; ran=$true; detail="WARNING: alert recipients not set: $($_.Exception.Message)" } }
            switch ([int]$LASTEXITCODE) {
                0 { return @{ ok=$true; ran=$true; detail='alert recipients set (or kept: an existing list is never overwritten)' } }
                2 { return @{ ok=$true; ran=$true; detail='WARNING: no alert recipient could be resolved (no address given, no SuperAdmin mailbox) -- PIM Manager > Settings > Alerting' } }
                default { return @{ ok=$true; ran=$true; detail="WARNING: alert recipients not set (exit $LASTEXITCODE) -- the end-of-install verify reports it" } }
            }
        }
        'verify-install' {
            # INSTALL-HARDEN-1: the END-OF-INSTALL VERIFY. Runs while this run's SQL window is still open (it reads the
            # store), and -- when this run opened 'AllowSetupHost' -- removes it itself and reads that back, so the
            # 'SQL setup host rule closed' line is a fact, not a promise.
            $cv = Join-Path $here 'Confirm-PimInstall.ps1'
            if ($script:PimSqlViaJob) { return @{ ok=$true; ran=$false; detail='WARNING: private SQL -- this host has no route to the store; run tools\setup\Confirm-PimInstall.ps1 from inside the network' } }
            # NO-PERSON-DB-ADMIN D1: an EXISTING install -- the check reads the store, and the person is not made a database admin for it
            if ((Test-PimDbAdminJobRoute -Plan $script:PimDbAdminPlan -Step 'verify-install') -and -not $script:PimSignedInSqlChecked) { return @{ ok=$true; ran=$false; detail='WARNING: an existing install -- the end-of-install check reads the store and the signed-in person is not made a database admin for it; run tools\setup\Confirm-PimInstall.ps1 through the Invardia Support app' } }
            $cvArgs = @{ Role = 'Single'; TenantId = $TenantId; SubscriptionId = $SubscriptionId; ResourceGroup = $ResourceGroup; SqlServerFqdn = $SqlServerFqdn; SqlDatabase = $SqlDatabase
                         ManagerApp = $ManagerApp; TickJobName = $TickJobName; UpdateJobName = $UpdateJobName; EnvName = $EnvName; AcrName = $AcrName; ImageRepo = $ImageRepo
                         SuperAdmins = @("$ManagerSuperAdmins" -split '[,;]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ }); AlertRecipients = @($AlertRecipients) }
            # FIRST-SUPERADMIN-1: a person's install seeds ONE SuperAdmin (that person, by object id) -- the check looks for
            # that one, so its repair never writes the other named people by name (they are added in Manager > Settings)
            $cvMe = Get-PimDeployFirstAdminInstaller
            if ($cvMe.ok) { $cvArgs['SuperAdmins'] = @("$($cvMe.userPrincipalName)") }
            $wt = $script:PimSetupHostWindow
            if ($wt -and $wt.target -and "$($wt.target.rg)".Trim()) { $cvArgs['SqlResourceGroup'] = "$($wt.target.rg)".Trim() }
            if ("$AcrAgentPoolName".Trim()) { $cvArgs['AcrAgentPoolName'] = "$AcrAgentPoolName".Trim() }
            if ($script:PimDeployRingExplicit) { $cvArgs['UpdateRing'] = $UpdateRing }
            if ("$UpdateSource".Trim()) { $cvArgs['UpdateSource'] = "$UpdateSource".Trim() }
            if ((Get-PimUpdaterStepDecision -Scenario "$Scenario" -SourceUrlTemplate "$UpdateSourceUrlTemplate" -SkipUpdater:$SkipUpdater -UpdateSource ("$UpdateSource".Trim())) -notin @('install', 'install-community')) { $cvArgs['NoUpdater'] = $true }
            if ($LicenceExpected -or "$UpdateSource".Trim() -eq 'Invardia' -or $script:PimEnrollResult) { $cvArgs['LicenceExpected'] = $true }
            if ("$script:PimMailDeferredReason".Trim()) { $cvArgs['MailDeferredReason'] = "$script:PimMailDeferredReason" }
            if ($EngineAzureRootUserAccessAdmin) { $cvArgs['EngineAzureRootUserAccessAdmin'] = $true }
            if ("$SupportAppId".Trim()) { $cvArgs['SupportAppId'] = "$SupportAppId".Trim() }   # PIM 100.116: the 'support-sql' line
            $w = $script:PimSetupHostWindow
            if ($KeepSetupHostRule) { $cvArgs['SetupHostRuleOwner'] = 'caller' }
            elseif (-not $w -or -not $w.plan -or ("$($w.plan.reason)" -like 'not applicable*')) { $cvArgs['SetupHostRuleOwner'] = 'none' }
            # SETUP-GAVE-IT-1: this deploy closes its own rule after the setup identity left the SQL admin group (Close-PimSetupHostWindow)
            elseif ($w.plan.closeAtEnd) { $cvArgs['SetupHostRuleOwner'] = 'caller'; $cvArgs['ClosingStep'] = 'close the database firewall rule' }
            else { $cvArgs['SetupHostRuleOwner'] = 'none' }   # a rule that pre-dates this run belongs to another window
            if ($UseSignedInAccount) { $cvArgs['UseSignedInAccount'] = $true }
            elseif ("$SqlAdminClientId".Trim() -and "$SqlAdminCertThumbprint".Trim()) { $cvArgs['ClientId'] = $SqlAdminClientId; $cvArgs['CertThumbprint'] = $SqlAdminCertThumbprint }
            else { return @{ ok=$true; ran=$false; detail='WARNING: verify-install not run -- no certificate or signed-in identity can read the store (a client secret cannot); run tools\setup\Confirm-PimInstall.ps1 -UseSignedInAccount' } }
            $global:LASTEXITCODE = 0
            $cvOut = $null
            try { $cvOut = @(& $cv @cvArgs) | Where-Object { $_ -and $_.PSObject.Properties['done'] } | Select-Object -Last 1 }
            catch { return @{ ok=$false; ran=$true; detail="the end-of-install verify could not run: $($_.Exception.Message)" } }
            $okV = ($LASTEXITCODE -eq 0) -and $cvOut -and [bool]$cvOut.done
            $sent = if ($cvOut) { "$($cvOut.sentence)" } else { 'the end-of-install verify returned no verdict' }
            return @{ ok=$okV; ran=$true; detail=$(if ($okV -and @($cvOut.warnings).Count) { "WARNING: $sent" } else { $sent }) }
        }
        'verify' {
            return (Invoke-DeployValidation)
        }
    }
    return @{ ok=$false; ran=$true; detail="unknown step '$Key'" }
}


# ---- §79.11 COMMUNITY VERIFY -- the check a PUBLIC install can run ------------------------------
# The public edition ships without tests/ (SEC-20), so the hosted smoke and the deploy-validation tests do not exist
# there. The verify step then had NOTHING to run and -- "a skip is not a pass" -- reported every community install as
# FAILED (env 10 proof, 2026-09-25). This small check ships with the product instead: the Manager app is provisioned and
# its latest revision is the ready one, the page is SERVED (Entra sign-in answers 401/302 -- never a 5xx or no answer),
# and the engine's tick job exists. It proves the install came up; it is not the full smoke, and says so.
function Get-PimCommunityVerifyVerdict {
    # PURE. -Facts: @{ appState; latestRevision; readyRevision; httpStatus (int, 0 = no answer); tickState }.
    # Returns @{ exit (0 pass / 1 fail); checks = [ @{ name; ok; detail } ] }.
    param([Parameter(Mandatory)][hashtable]$Facts)
    $c = New-Object System.Collections.Generic.List[object]
    $add = { param($n, $ok, $d) $c.Add([pscustomobject]@{ name = $n; ok = [bool]$ok; detail = $d }) | Out-Null }
    & $add 'manager provisioned' ("$($Facts.appState)" -eq 'Succeeded') "provisioningState=$($Facts.appState)"
    & $add 'latest revision is ready' ("$($Facts.latestRevision)".Trim() -and "$($Facts.latestRevision)" -eq "$($Facts.readyRevision)") "latest=$($Facts.latestRevision) ready=$($Facts.readyRevision)"
    $h = [int]$Facts.httpStatus
    & $add 'page served behind sign-in' ($h -in @(200, 302, 401, 403)) $(if ($h) { "HTTP $h" } else { 'no answer' })
    & $add 'engine tick job exists' ("$($Facts.tickState)" -eq 'Succeeded') "provisioningState=$($Facts.tickState)"
    return @{ exit = $(if (@($c | Where-Object { -not $_.ok }).Count) { 1 } else { 0 }); checks = @($c.ToArray()) }
}
function Invoke-PimCommunityVerify {
    $f = @{ appState = ''; latestRevision = ''; readyRevision = ''; httpStatus = 0; tickState = '' }
    try {
        $app = $null
        if ((Test-PimDeployRest) -and "$SubscriptionId".Trim()) { $app = Get-PimArmAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $ManagerApp -ErrorAsNull }
        if ($app) {
            $f.appState = "$($app.properties.provisioningState)"; $f.latestRevision = "$($app.properties.latestRevisionName)"; $f.readyRevision = "$($app.properties.latestReadyRevisionName)"
            $fqdn = "$($app.properties.configuration.ingress.fqdn)".Trim()
            if ($fqdn) {
                # min replicas 0: the first request wakes the app -- give it up to ~3 minutes.
                # HttpClient with redirects OFF: pwsh 7.6's Invoke-WebRequest -MaximumRedirection 0 THROWS on the very 302
                # that proves the sign-in is there ("Operation is not valid due to the current state of the object").
                $h = New-Object System.Net.Http.HttpClientHandler; $h.AllowAutoRedirect = $false
                # WEBAPP-ONDEMAND-1 point 6: the FIRST call allows a cold start of at least 90 s (120 s here), then the loop retries
                $hc = New-Object System.Net.Http.HttpClient($h); $hc.Timeout = [TimeSpan]::FromSeconds(120)
                try {
                    for ($i = 0; $i -lt 12 -and -not $f.httpStatus; $i++) {
                        try {
                            $code = [int]$hc.GetAsync("https://$fqdn/").GetAwaiter().GetResult().StatusCode
                            if ($code -ge 500) { Start-Sleep -Seconds 15 } else { $f.httpStatus = $code }
                        } catch { Start-Sleep -Seconds 15 }
                    }
                } finally { $hc.Dispose() }
            }
        }
    } catch { }
    try { if ("$SubscriptionId".Trim() -and (Test-PimDeployRest)) { $f.tickState = "$((Get-PimArmAcaJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $TickJobName -ErrorAsNull).properties.provisioningState)".Trim() } } catch { }
    $v = Get-PimCommunityVerifyVerdict -Facts $f
    foreach ($ch in $v.checks) { if ($ch.ok) { Info "verify (community): PASS $($ch.name) -- $($ch.detail)" } else { Warn "verify (community): FAIL $($ch.name) -- $($ch.detail)" } }
    return $v.exit
}

# ---- VERIFY: hosted smoke + deploy-validation tests (the test-tenant validation) ----
$script:smokeExit = 0
$script:validationExit = 0
function Invoke-DeployValidation {
    $smokeExit = -1; $valExit = -1            # -1 = did not run (self-skip), not a fail
    $smoke = Join-Path $solRoot 'tests\live\Test-PimManagerHostedSmoke.ps1'
    # 🔴 -SkipHostedSmoke MUST REACH HERE TOO. It was wired only into the `code` step's updater, so
    # a deploy that correctly skipped the gate mid-flight then ran it again at the END and rolled
    # the whole environment back -- an opt-out that half-worked is worse than none, because the
    # deploy gets all the way to the last step before failing. Measured at a customer 2026-09-11.
    # 🪤 It suppresses the SMOKE ONLY. The deploy-validation tests below do not need a route to the
    # Manager, so they still run and still count: skipping what cannot run must not become skipping
    # what can.
    if ($SkipHostedSmoke) {
        Warn 'verify: hosted smoke SKIPPED by -SkipHostedSmoke -- this is NOT a pass. Nothing has'
        Warn '  confirmed the hosted Manager works; verify it from inside the VNet or a peered client.'
        $smokeExit = -1
    }
    elseif ($hosted -and $RunDevGates -and (Test-Path $smoke)) {
        Info 'verify: hosted smoke (Test-PimManagerHostedSmoke.ps1, -RunDevGates)'
        if ($PSCmdlet.ShouldProcess($ManagerApp, 'run hosted smoke')) {
            # 🔴 THE GATE WAS GIVEN THE APP AND NOTHING ELSE, AND THEN BELIEVED.
            # The smoke takes its evidence from TWO places: the app's boot logs in Log Analytics
            # (which is where "[store] SQL mode" -- the assertion that matters most -- can be
            # read at all) and live HTTP behind Easy Auth. Both need inputs this step held and
            # did not pass: the workspace id, the subscription, the Easy Auth audience. Without
            # them the smoke SELF-SKIPS those layers and exits 0, and `$smokeExit -le 0` below
            # reads that as a pass. So `verify ok=True` could mean "everything checked out" or
            # "nothing was checked", with no way to tell them apart -- which is precisely the
            # §7a rule ("a skip is not a pass") being broken by the step that enforces it.
            # Update-PimContainers already forwards all of this to the same script (DOC-06(b));
            # this step, the one whose verdict decides the deploy, did not.
            $env:PIM_HOSTED_APP = $ManagerApp
            if ("$ResourceGroup".Trim())   { $env:PIM_HOSTED_RG = $ResourceGroup }
            if ("$SubscriptionId".Trim())  { $env:PIM_SUBSCRIPTION_ID = $SubscriptionId }
            if ("$LogAnalyticsWorkspaceId".Trim()) { $env:PIM_HOSTED_LA_WORKSPACE = $LogAnalyticsWorkspaceId }
            # 🔴 §52.13b -- DERIVE WHAT THE ROLLER ALREADY DERIVES, instead of running blind.
            # This step warned "the smoke will run PARTIALLY BLIND -- live HTTP (no
            # -EasyAuthAudience): the served page CANNOT be checked" on the live run, while
            # Update-PimContainers' own gate, minutes earlier, had derived that audience from the
            # app's own auth config and checked the served page with it. The FINAL verdict was
            # therefore weaker than the gate that ran inside the roll -- the same DOC-06(b) shape
            # as §44.3: this step, whose result decides the deploy, was given less than its
            # sibling. Ask the app, exactly as the roller does.
            if (-not "$EasyAuthAudience".Trim() -and $hosted -and "$ResourceGroup".Trim() -and "$SubscriptionId".Trim() -and (Test-PimDeployRest)) {
                try {
                    $authCfgV = Get-PimArmAcaAuthConfig -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $ManagerApp -ErrorAsNull
                    $derivedAud = @($authCfgV.properties.identityProviders.azureActiveDirectory.validation.allowedAudiences) |
                                  Where-Object { "$_".Trim() } | Select-Object -First 1
                    if ("$derivedAud".Trim()) {
                        $EasyAuthAudience = "$derivedAud".Trim()
                        Info "verify: derived the Easy Auth audience from the app's own auth config"
                    }
                } catch { }
            }
            if ("$EasyAuthAudience".Trim()) { $env:PIM_HOSTED_EASYAUTH_AUD = $EasyAuthAudience }
            # What it could NOT be given is named out loud, so a skip is visible as a gap in
            # coverage rather than disguised as a clean run.
            $blind = @()
            # 🪤 NOT BLIND JUST BECAUSE THE CALLER DID NOT PASS IT. The gate DERIVES the workspace
            # from the Container Apps environment itself -- it prints "workspace derived from the
            # Container Apps environment (authoritative)" and then checks all six boot-log
            # assertions. Warning "render mode SQL-vs-static CANNOT be checked" immediately before
            # the run that checks it is simply false, and a false warning on every deploy is how
            # the true one gets ignored. Only claim blindness when the environment cannot answer.
            $envSubnetProbe = ''
            if (-not "$LogAnalyticsWorkspaceId".Trim() -and $hosted -and "$ResourceGroup".Trim() -and "$SubscriptionId".Trim() -and (Test-PimDeployRest)) {
                try {
                    $envId = "$((Get-PimArmAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $ManagerApp -ErrorAsNull).properties.environmentId)"
                    if ("$envId".Trim()) {
                        $envSubnetProbe = "$((Get-PimArmAcaEnv -ResourceId "$envId".Trim() -ErrorAsNull).properties.appLogsConfiguration.logAnalyticsConfiguration.customerId)".Trim()
                    }
                } catch { }
            }
            if (-not "$LogAnalyticsWorkspaceId".Trim() -and -not $envSubnetProbe) { $blind += 'boot-log evidence: no -LogAnalyticsWorkspaceId and the environment does not name a workspace, so render mode SQL-vs-static CANNOT be checked' }
            if (-not "$EasyAuthAudience".Trim())        { $blind += 'live HTTP (no -EasyAuthAudience): the served page CANNOT be checked' }
            if ($blind.Count) {
                Warn 'verify: the smoke will run PARTIALLY BLIND --'
                $blind | ForEach-Object { Warn "  - $_" }
                Warn '  A pass from a partially-blind gate is not evidence the GUI works.'
            }
            # BUG-25: `| Out-Host` -- a native child's stdout is SUCCESS-stream output too, so
            # without it the smoke's console text becomes part of this function's return value.
            # PIM 99 (Cloud Shell): Windows PowerShell where the host has it (Windows, unchanged), else pwsh (Linux).
            $childPs = $(if (Get-Command -Name 'powershell.exe' -CommandType Application -ErrorAction SilentlyContinue) { 'powershell.exe' } else { (Get-Process -Id $PID).Path })
            & $childPs -NoProfile -ExecutionPolicy Bypass -File $smoke | Out-Host
            $smokeExit = $LASTEXITCODE
            # BUG-216: the smoke's contract is 0 = passed, 1 = failed, 2 = SKIPPED checks (not a pass).
            if ($smokeExit -eq 2) { Warn 'verify: the hosted smoke SKIPPED checks (exit 2) -- UNVERIFIED, not a pass; nothing is rolled back for it.' }
        }
    } elseif ($hosted -and (-not $RunDevGates -or -not (Test-Path $smoke)) -and (Test-PimDeployRest) -and "$ResourceGroup".Trim()) {
        # §79.11: the public edition (no tests/) -- run the check that ships with it, as the smoke layer.
        # §100.41: also every install without -RunDevGates (the dev smoke needs the az CLI; a customer host has none).
        Info 'verify: running the community verify (Manager up, page served, engine job present) -- the dev smoke runs only with -RunDevGates'
        if ($PSCmdlet.ShouldProcess($ManagerApp, 'community verify')) { $smokeExit = Invoke-PimCommunityVerify }
    } else { Info 'verify: hosted smoke skipped (community/local or smoke not found)' }

    $val = Join-Path $solRoot 'tests\live\PIM.DeployValidation.Tests.ps1'
    # §100.41 (owner 2026-10-10): Pester is a dev tool -- the deploy-validation layer runs ONLY with -RunDevGates, through the
    # dev runner tests\live\Invoke-PimDeployValidation.ps1 in a child process (no module is loaded by shipped code).
    $valRunner = Join-Path $solRoot 'tests\live\Invoke-PimDeployValidation.ps1'
    if (-not $RunDevGates) { Info 'verify: deploy-validation tests are a dev gate (-RunDevGates) -- not run' }
    elseif ((Test-Path $val) -and (Test-Path $valRunner)) {
        Info 'verify: deploy-validation tests (PIM.DeployValidation.Tests.ps1)'
        if ($PSCmdlet.ShouldProcess($SqlDatabase, 'run deploy-validation tests')) {
            $env:PIM_TenantId      = $TenantId
            $env:PIM_ClientId      = $EngineClientId
            $env:PIM_CertThumbprint= $EngineCertThumbprint
            # §94 (live, r1-pro 2026-10-03): a CONTAINER environment has no engine SPN -- its engine is a managed identity
            # this host cannot use -- so the test signed in with nothing usable ("Login failed for user '<token-identified
            # principal>'") and rolled back a deploy whose smoke had passed 12/0. The deploy identity (a member of the
            # SQL admin group, holding the directory reads) is the read-only validation identity there.
            if (-not "$EngineClientId".Trim() -and "$SqlAdminClientId".Trim() -and "$SqlAdminCertThumbprint".Trim()) {
                $env:PIM_ClientId       = $SqlAdminClientId
                $env:PIM_CertThumbprint = $SqlAdminCertThumbprint
            }
            if ("$SqlAdminClientId".Trim() -and "$SqlAdminCertThumbprint".Trim()) {
                $env:PIM_SqlClientId       = $SqlAdminClientId
                $env:PIM_SqlCertThumbprint = $SqlAdminCertThumbprint
            }
            if ("$SqlServerFqdn".Trim()) { $env:PIM_SqlServer = $SqlServerFqdn }
            $env:PIM_SqlDatabase   = $SqlDatabase
            $env:PIM_DEPLOY_MARKER = $DeployMarker
            # 🔴 §52.13 -- A WRONG PESTER VERSION ROLLED BACK A VERIFIED-GOOD DEPLOYMENT.
            # `-Output Minimal` is Pester 5 syntax. On the Pester 3.x that ships with Windows it is
            # ambiguous (-OutputXml / -OutputFile / -OutputFormat), so the call THREW, the catch
            # below set validation=1, `verify` failed, and the deploy tried to roll back a Manager
            # whose GUI smoke gate had just passed 11/0. Measured at a live customer 2026-09-09.
            # It only did no damage by luck: the prior revision had already been purged, so the
            # rollback found nothing to activate. Had it succeeded it would have put the customer
            # back on the revision that could not reach SQL.
            # 🪤 A TEST RUNNER THAT CANNOT START IS NOT A FAILING TEST. The catch made "Pester is
            # the wrong version on this host" indistinguishable from "the deployed system is
            # broken", and only one of those should ever trigger a rollback. -1 means "did not
            # run", which the verdict below already treats as UNVERIFIED rather than failed --
            # loudly, because an unverified deploy still is not a verified one (§7a).
            $pesterMajor = 0
            try { $pesterMajor = [int](@(Get-Module -ListAvailable Pester | Sort-Object Version -Descending | Select-Object -First 1).Version.Major) } catch { }
            # 🪤 THE FIRST FIX FOR THIS CHANGED THE PARAMETERS AND MISSED THE REAL CONSTRAINT.
            # It detected Pester 3 and called it with 3.x-safe arguments -- and the call then ran
            # and FAILED, because the TEST FILE is Pester 5 (`BeforeDiscovery`), which Pester 3
            # cannot even parse:
            #     CommandNotFoundException: The term 'BeforeDiscovery' is not recognized
            #     Passed: 0 Failed: 1   ->  validation=1  ->  ROLLBACK
            # So the second attempt rolled back a verified-good deployment for exactly the reason
            # the first one did. Measured at a live customer 2026-09-09, twice in one morning.
            # 🔑 The constraint is not "which arguments does this Pester accept", it is "can this
            # Pester run THESE TESTS AT ALL". Pester 5 or the layer does not run -- and not running
            # is UNVERIFIED, never a deployment failure.
            # 🔴 THE TESTS NEED AN IDENTITY TO QUERY LIVE PIM, AND THIS STEP NEVER GAVE THEM ONE.
            #     RuntimeException: Tenant identity not set (PIM_TenantId + PIM_ClientId/cert)
            #     -- cannot query live PIM.
            # They read it from the ENVIRONMENT (PIM_TenantId / PIM_ClientId / PIM_CertThumbprint /
            # PIM_SqlServer / PIM_SqlDatabase), and this orchestrator holds every one of those --
            # it just never exported them, so `verify` failed on a deployment whose GUI smoke had
            # just passed 11/0. Measured rebuilding a customer master 2026-09-11: 12 of 13 steps
            # green and the release gate red for want of five variables the caller already had.
            # Same missing-passthrough class as the pull identity, the SQL admin identity, the
            # agent pool and the engine identity for mail -- the fifth in one deploy.
            # 🪤 SET, DO NOT OVERWRITE A CALLER'S. An operator who exported these deliberately
            # (pointing the validation at a different tenant) must win over our defaults.
            $prevEnv = @{}
            $valEnv = @{}
            if ("$TenantId".Trim())         { $valEnv['PIM_TenantId']      = "$TenantId".Trim() }
            if ("$EngineClientId".Trim())   { $valEnv['PIM_ClientId']      = "$EngineClientId".Trim() }
            elseif ("$AdminAppId".Trim())   { $valEnv['PIM_ClientId']      = "$AdminAppId".Trim() }
            if ("$EngineCertThumbprint".Trim()) { $valEnv['PIM_CertThumbprint'] = "$EngineCertThumbprint".Trim() }
            if ("$SqlServerFqdn".Trim())    { $valEnv['PIM_SqlServer']     = "$SqlServerFqdn".Trim() }
            if ("$SqlDatabase".Trim())      { $valEnv['PIM_SqlDatabase']   = "$SqlDatabase".Trim() }
            foreach ($k in $valEnv.Keys) {
                $prevEnv[$k] = [Environment]::GetEnvironmentVariable($k)
                if (-not "$($prevEnv[$k])".Trim()) { [Environment]::SetEnvironmentVariable($k, $valEnv[$k]) }
            }
            try {
                if ($pesterMajor -ge 5) {
                    $valPs = $(if (Get-Command -Name 'pwsh' -CommandType Application -ErrorAction SilentlyContinue) { 'pwsh' } else { (Get-Process -Id $PID).Path })
                    & $valPs -NoProfile -ExecutionPolicy Bypass -File $valRunner -Path $val | Out-Host
                    $valCode = $LASTEXITCODE; $global:LASTEXITCODE = 0
                    if ($valCode -eq 3) { throw 'the deploy-validation runner could not start Pester 5' }
                    $valExit = if ($valCode) { 1 } else { 0 }
                } else {
                    $found = if ($pesterMajor -gt 0) { "Pester $pesterMajor.x" } else { 'no Pester module' }
                    Warn "deploy-validation tests SKIPPED -- they need Pester 5, and this host has $found."
                    # 100.41/100.42: a shipped script never tells anyone to install a module; Pester is dev-host tooling (-RunDevGates).
                    Warn '  These are DEV gates (-RunDevGates): run them from a dev host that has Pester 5 -- customers never need them.'
                    Warn '  This layer is UNVERIFIED. It is NOT a deployment failure and does NOT roll anything back --'
                    Warn '  the post-deploy GUI gate above is what proves the Manager works.'
                    $valExit = -1
                }
            } catch {
                # Distinguish a runner that could not start from tests that ran and failed.
                Warn "deploy-validation tests COULD NOT RUN: $($_.Exception.Message)"
                Warn "  Pester major version on this host: $pesterMajor. This is a TOOLING problem, not a"
                Warn '  deployment failure -- it is recorded as UNVERIFIED and does NOT trigger a rollback.'
                Warn '  A rollback here would replace a Manager whose smoke gate passed with an older revision.'
                $valExit = -1
            } finally {
                # Put the environment back exactly as it was. $env: is process-wide, and this
                # script is often dot-sourced or called from a longer session -- leaking a tenant
                # id into a later step is the same class of defect as the AZURE_CONFIG_DIR leak.
                foreach ($k in $valEnv.Keys) {
                    if (-not "$($prevEnv[$k])".Trim()) { [Environment]::SetEnvironmentVariable($k, $null) }
                }
            }
        }
    } else { Info 'verify: deploy-validation tests not found -- UNVERIFIED' }

    $script:smokeExit = $smokeExit
    $script:validationExit = $valExit
    $v = Get-PimDeployValidationStepVerdict -SmokeExit $smokeExit -ValidationExit $valExit
    if (-not $v.ok -and $v.unverified) {
        Warn "verify: NOT VERIFIED -- $($v.detail)."
        Warn '  A skip is not a pass: this deploy is reported as FAILED (verify), and nothing is rolled back for it.'
    }
    return @{ ok=$v.ok; ran=$true; detail=$v.detail }
}
function Get-PimDeployValidationStepVerdict {
    <#
      PURE (BUG-216). The verify STEP's own verdict. -1 = "did not run" (a self-skip / opted out / no
      runner), 0 = passed, >0 = ran and failed.
      🔴 It used to be ok=($smoke -le 0 -and $val -le 0) -- so -SkipHostedSmoke on a host without Pester 5
      made verify ok=True with NOTHING checked, and the deploy exited 0 as a success.
      Now: any layer that RAN and failed -> not ok; NEITHER layer ran -> not ok, and flagged UNVERIFIED
      (the summary then reports the deploy failed, while the rollback verdict -- computed from the exit
      codes -- still does not roll back a deploy nobody proved broken). One layer passing is evidence.
    #>
    param([int]$SmokeExit = -1, [int]$ValidationExit = -1)
    # The smoke exits 2 when it SKIPPED checks: that is neither a pass nor a failure -- UNVERIFIED.
    $smokeSkipped = ($SmokeExit -eq 2)
    $ranAny = ($SmokeExit -ge 0) -or ($ValidationExit -ge 0)
    $failed = (($SmokeExit -gt 0) -and -not $smokeSkipped) -or ($ValidationExit -gt 0)
    if ($failed)       { return @{ ok = $false; unverified = $false; detail = "smoke=$SmokeExit validation=$ValidationExit (a layer that ran FAILED)" } }
    if ($smokeSkipped) { return @{ ok = $false; unverified = $true;  detail = "smoke=$SmokeExit validation=$ValidationExit -- UNVERIFIED: the hosted smoke skipped checks (exit 2), and a skip is not a pass" } }
    if (-not $ranAny)  { return @{ ok = $false; unverified = $true;  detail = "smoke=$SmokeExit validation=$ValidationExit -- UNVERIFIED: neither layer ran, and a skip is not a pass" } }
    return @{ ok = $true; unverified = $false; detail = "smoke=$SmokeExit validation=$ValidationExit" }
}

# =============================================================================
# EXECUTE -- walk plan.steps in order; run each 'do' step via the runner; capture
# the pre-deploy rollback target before CODE; verify-then-rollback at the end.
# =============================================================================
$runner = if ($StepRunner) { $StepRunner } else { { param($k,$ctx) Invoke-DefaultStepRunner -Key $k -Ctx $ctx } }
$ctx = @{ source=$Source; hosted=$hosted; tenantId=$TenantId; resourceGroup=$ResourceGroup; managerApp=$ManagerApp; imageTag=$ImageTag }
# framework 8.6: the claimed licence + install key reach the 'licence' step as FILE PATHS only (never the key itself).
if ($script:PimEnrollResult) { $ctx['enrollLicencePath'] = "$($script:PimEnrollResult.licencePath)"; $ctx['enrollInstallKeyPath'] = "$($script:PimEnrollResult.installKeyPath)" }

# capture pre-deploy rollback target (prior ACA revision) BEFORE any code change.
# Skipped under the -StepRunner test seam (would hit real az and probe a non-existent RG).
$prevRev = ''
$prevImage = ''
if (-not $StepRunner -and $hosted -and -not $ValidateOnly -and (Test-PimDeployRest) -and "$ResourceGroup".Trim() -and "$SubscriptionId".Trim()) {
    # 🔴 NO PIPE IN A JMESPath ON WINDOWS. `az` is az.cmd, and cmd.exe treats the `|` inside
    # "[?properties.active].name | [0]" as a SHELL PIPE: it splits the command there and dies with
    # "-o was unexpected at this time" (exit 255). The read then returns nothing, the rollback
    # target prints "(unknown)", and the deploy carries on with NO REVISION TO ROLL BACK TO --
    # silently, because the call swallowed its own stderr. Measured at a live customer 2026-09-08;
    # it only became visible when Invoke-PimAz started reporting az failures instead of hiding them.
    # 🪤 This is the third instance tonight of cmd.exe mangling an az argument (the cost-management
    # --query, the `az rest` JSON body, and now this). The rule: keep JMESPath free of cmd
    # metacharacters -- | & < > ^ -- and do the list-picking in PowerShell, which never re-parses.
    # (100.41: the list is ARM REST now, picked in PowerShell -- in the order ARM returns it, as az did.)
    $revList = @()
    try { $revList = @(Get-PimArmAcaRevisions -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $ManagerApp -ErrorAsNull) } catch { Write-Verbose "revision list read failed: $($_.Exception.Message)" }
    $prevRev = "$(@($revList | Where-Object { $_.properties.active -and "$($_.name)".Trim() } | ForEach-Object { "$($_.name)" }) | Select-Object -First 1)"
    if (-not "$prevRev".Trim()) { $prevRev = "$(@($revList | ForEach-Object { "$($_.name)" }) | Select-Object -First 1)" }
    Info "pre-deploy revision (rollback target): $(if($prevRev){$prevRev}else{'(unknown)'})"
    # §53.6 -- capture the IMAGE too, because the revision may not survive to be rolled back to.
    # Container Apps garbage-collects inactive revisions; on the internal environment 2026-09-10
    # the captured target was already gone by the time the rollback ran, and the safety net told
    # the operator to roll back by hand during a failed deploy. The image is the durable anchor.
    try {
        # the MANAGER container, never [0] (on a sign-in front install [0] is the front, 2026-10-21)
        $prevImage = "$(@(@((Get-PimArmAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $ManagerApp -ErrorAsNull).properties.template.containers) | Where-Object { $_ -and "$($_.name)" -ne 'signin-front' })[0].image)".Trim()
    } catch { Write-Verbose "pre-deploy image read failed: $($_.Exception.Message)" }
    Info "pre-deploy image (rollback fallback): $(if($prevImage){$prevImage}else{'(unknown)'})"
}

Open-PimSetupHostWindow

# BUG-170 (via agent C1): the host-side ring gate now REFUSES to roll a deployed environment that carries
# no PIM_UPDATE_RING. The order here is infra -> code -> updater, so on a first install the code step (and
# a re-run of infra) would be refused for want of the ring the updater step installs a moment later. When
# that updater step WILL run in this same run with an explicit -UpdateRing, the gate is told the pending
# ring (and its source) and judges the roll by it -- exactly as if it were already there. An existing ring
# always wins inside the gate; without an explicit ring nothing is passed and the gate's refusal stands.
$pendingRingArgs = @{}
$updaterPlanned = @($plan.steps | Where-Object { "$($_.key)" -eq 'updater' -and $_.do }).Count -gt 0
$pendingDecision = Get-PimUpdaterStepDecision -Scenario "$Scenario" -SourceUrlTemplate "$UpdateSourceUrlTemplate" -SkipUpdater:$SkipUpdater -UpdateSource "$UpdateSource"
if ($script:PimDeployRingExplicit -and $updaterPlanned -and "$AcrName".Trim() -and "$EnvName".Trim() -and $pendingDecision -in @('install', 'install-community')) {
    $pendingRingArgs['PendingUpdateRing']      = $UpdateRing
    $pendingRingArgs['PendingUpdateSourceUrl'] = "$UpdateSourceUrlTemplate".Trim()
    # §95.4: an Invardia updater has no feed URL of its own -- the gate is told the Invardia archive template, which is also
    # what Deploy-PimUpdateJob writes on the job (_PimUpdateRing.ps1 Test-PimInvardiaUpdateSource recognises it).
    if ("$UpdateSource".Trim() -eq 'Invardia' -and -not "$UpdateSourceUrlTemplate".Trim()) { $pendingRingArgs['PendingUpdateSourceUrl'] = 'https://invardia.com/api/updates/pim-manager/code/{version}/archive' }
    # COMMUNITY-INCLOUD-UPDATER: the Community channel's address (what Deploy-PimUpdateJob writes for InvardiaCommunity)
    if (-not "$UpdateSourceUrlTemplate".Trim() -and $pendingDecision -eq 'install-community') {
        $pendingRingArgs['PendingUpdateSourceUrl'] = 'https://invardia.com/api/updates/pim-manager/community/{version}'
    }
    Info "ring gate: this run installs the updater on ring $UpdateRing -- infra/code are judged by that ring where the environment has none yet"
}

$outcomes = New-Object System.Collections.Generic.List[object]
$ranKeys  = New-Object System.Collections.Generic.List[string]
$verifyResult = $null
$halted = $false
$haltedKey = ''

function Test-PimDeploySubStepMarkers { return ("$env:PIM_SUBSTEP_EVENTS".Trim() -eq '1') }
# §95.2 guided install: one event per step state. A reporter that throws is logged and ignored -- reporting must
# never be the reason a deploy fails.
function Send-PimDeployStepEvent([object]$Step, [string]$State, [string]$Detail) {
    # §99 Support-app install tracking: the same event, posted to Invardia (best effort, scrubbed, never fatal).
    if ($script:PimInstallTracker -and $script:PimInstallTracker.enabled) {
        [void](Send-PimInstallTrackEvent -Tracker $script:PimInstallTracker -StepId "$($Step.key)" -Title "$($Step.name)" -State $State -Message "$Detail")
    }
    # 2026-10-11 hosting sub-step progress: run as the multi-tenant build's 'hosting' step (a child process), the build asks
    # for one marker line per event ($env:PIM_SUBSTEP_EVENTS = '1') and relays it as 'hosting.<key>' (_PimInstallTracking.ps1).
    if (Test-PimDeploySubStepMarkers) {
        try { Write-Host (Format-PimSubStepEventLine -Key "$($Step.key)" -Name "$($Step.name)" -State $State -Detail "$Detail") } catch { Write-Verbose "sub-step marker failed: $($_.Exception.Message)" }
    }
    if (-not $OnStep) { return }
    try { & $OnStep ([pscustomobject]@{ key = "$($Step.key)"; name = "$($Step.name)"; state = $State; detail = "$Detail" }) | Out-Null }
    catch { Write-Verbose "OnStep reporter failed: $($_.Exception.Message)" }
}
. (Join-Path $here '_PimInstallTracking.ps1')
$script:PimInstallTracker = New-PimInstallTracker -Token "$InvardiaInstallToken" -EventsUrl "$InvardiaInstallEventsUrl" -Http $InvardiaInstallHttp
if ($script:PimInstallTracker.enabled) { Info "install tracking: every step is reported to Invardia ($($script:PimInstallTracker.url)); a failed report never fails the deploy" }

foreach ($s in $plan.steps) {
    if (-not $s.do) {
        Step "$($s.key): $($s.action) -- $($s.reason)"
        $outcomes.Add([pscustomobject]@{ key=$s.key; ran=$false; ok=$true }) | Out-Null
        Send-PimDeployStepEvent $s 'skipped' "$($s.action) -- $($s.reason)"
        continue
    }
    Step "$($s.key): RUN -- $($s.name)"
    Send-PimDeployStepEvent $s 'started' ''
    # framework 8.6: the claim already ran FIRST (before anything was touched); this step reports its outcome.
    $res = if ("$($s.key)" -eq 'enroll') { $(if ($script:PimEnrollResult) { @{ ok = $true; ran = $true; detail = "$($script:PimEnrollResult.detail)" } } else { @{ ok = $false; ran = $true; detail = 'the enrollment claim did not run' } }) } else { & $runner $s.key $ctx }
    if (-not $res) { $res = @{ ok=$false; ran=$true; detail='runner returned nothing' } }
    # A runner may return a hashtable, a PSCustomObject, or (defensively) a scalar.
    # Read 'ok'/'ran'/'detail' WITHOUT assuming ContainsKey (PSCustomObject/String lack it).
    #
    # BUG-25 defence in depth: a runner that LEAKS success-stream output hands us an
    # Object[] of {leaked..., result}. Reading '.ok' off the array yields $null, and
    # [bool]$null is $false -- i.e. a healthy step reads as FAILED and drives a rollback
    # of a good deploy. The leak itself is fixed at source (`| Out-Host` in every runner),
    # but this must never be the failure mode again, so unwrap arrays here too: take the
    # LAST element that actually carries an 'ok'. Silence is not a verdict -- if nothing in
    # the return value looks like a result, say exactly that instead of implying the step
    # failed on its own merits.
    $unreadable = $false
    if ($res -isnot [System.Collections.IDictionary] -and -not $res.PSObject.Properties['ok']) {
        $cand = @($res) | Where-Object {
            $_ -and ( ($_ -is [System.Collections.IDictionary] -and $_.Contains('ok')) -or $_.PSObject.Properties['ok'] )
        } | Select-Object -Last 1
        if ($cand) {
            Info "  (runner emitted extra output; read the result object out of $(@($res).Count) emitted items)"
            $res = $cand
        } else {
            $unreadable = $true
        }
    }
    $okRaw = $null; $ranRaw = $null; $detail = ''
    if ($unreadable) {
        # Deliberate: an UNKNOWN outcome is treated as a failure (halt, and roll back if the
        # code step ran). It is not evidence the work failed -- but "we could not tell" must
        # never be reported as success, and reverting to the last known-good revision is the
        # safe direction when the outcome is unknown. Say plainly which of the two it is, so
        # nobody debugs the deploy when the harness is what broke.
        $detail = "RUNNER RESULT UNREADABLE -- no {ok;ran;detail} found in $(@($res).Count) emitted item(s). This is a HARNESS fault, not proof the step's work failed -- but an unknown outcome is treated as a failure (halt + rollback) rather than assumed good. Check the step's own output above to see what actually happened."
    }
    elseif ($res -is [System.Collections.IDictionary]) {
        if ($res.Contains('ok'))     { $okRaw  = $res['ok'] }
        if ($res.Contains('ran'))    { $ranRaw = $res['ran'] }
        if ($res.Contains('detail')) { $detail = $res['detail'] }
    } else {
        if ($res.PSObject.Properties['ok'])     { $okRaw  = $res.ok }
        if ($res.PSObject.Properties['ran'])    { $ranRaw = $res.ran }
        if ($res.PSObject.Properties['detail']) { $detail = $res.detail }
    }
    $ok  = [bool]$okRaw
    $ran = if ($null -ne $ranRaw) { [bool]$ranRaw } else { $true }
    Info "  -> ok=$ok ran=$ran $detail"
    Send-PimDeployStepEvent $s $(if (-not $ok) { 'failed' } elseif ("$detail" -match '^(?i)\s*(DEGRADED|WARNING)\b') { 'warning' } elseif (-not $ran) { 'skipped' } else { 'ok' }) "$detail"
    $outcomes.Add([pscustomobject]@{ key=$s.key; ran=$ran; ok=$ok }) | Out-Null
    if ($ran) { $ranKeys.Add($s.key) | Out-Null }
    if ($s.key -eq 'verify') { $verifyResult = $res }

    # a failed step (other than verify -- verify failure drives rollback below) HALTS the run.
    # INSTALL-HARDEN-1: nor 'verify-install' -- the LAST step; its failure fails the run (summary 'failed', exit 1) but must
    # never roll the code back: the deployed code is healthy, the INSTALL is not finished (the table says what is missing).
    if (-not $ok -and $s.key -notin 'verify', 'verify-install') {
        Warn "step '$($s.key)' FAILED -- halting the deploy."
        $halted = $true
        $haltedKey = "$($s.key)"
        break
    }
}

# =============================================================================
# VERIFY VERDICT + VERIFY-THEN-ROLLBACK on failure.
# =============================================================================
$codeRan = ($ranKeys -contains 'code')
$verdict = $null
if ($verifyResult -or $halted) {
    $verdict = Get-PimDeployVerifyVerdict -SmokeExitCode $script:smokeExit -ValidationExitCode $script:validationExit `
                -PreviousRevision $prevRev -CodeStepRan $codeRan
}

$rolledBack = $false
# BUG-216: only a verdict that FAILED rolls back. UNVERIFIED (the smoke exited 2 -- it skipped checks) is
# not healthy and is reported as such, but nothing proved the deploy broken, so nothing is rolled back.
# 100.73 (a managed-tenant install 2026-10-11): a halted run rolls back ONLY when the halting step is the roll itself ('code'). A later
# step (updater, access, alerting, ...) failing on its own -- a transport drop -- must never take a healthy app back.
$rbDecision = Test-PimDeployRollbackNeeded -HaltedStepKey $(if ($halted) { "$haltedKey" } else { '' }) -Verdict $verdict -CodeRan $codeRan
$needRollback = [bool]$rbDecision.rollback
if ($halted -and $codeRan -and -not $needRollback) { Info "  no rollback: $($rbDecision.reason)" }
if ($needRollback -and $codeRan) {
    $rbPlan = Get-PimDeployRollbackPlan -RanStepKeys @($ranKeys.ToArray()) -PreviousRevision $prevRev -Hosted $hosted
    foreach ($a in $rbPlan.actions) {
        Warn "ROLLBACK: $($a.key) -> $($a.action) ($($a.detail))"
        if ($a.action -eq 'rollback-revision' -and $hosted) {
            # BUG-25: a rollback that cannot run is not a safety net, and one that only LOOKS
            # like it ran is worse. Guard the inputs, read the real outcome, and never claim
            # rolledBack=True on faith.
            $roller = Join-Path $here 'Update-PimContainers.ps1'
            if (-not (Test-Path $roller)) {
                Warn "AUTO-ROLLBACK COULD NOT RUN: roller not found ($roller). ROLL BACK BY HAND."
            } elseif (-not "$prevRev".Trim() -and -not "$prevImage".Trim()) {
                # §53.6: EITHER anchor is enough. Only when both are missing is there nothing to do.
                Warn "AUTO-ROLLBACK COULD NOT RUN: neither the pre-deploy revision nor its image was captured, so there is no target at all. ROLL BACK BY HAND: az containerapp revision list -n $ManagerApp -g $ResourceGroup"
            } else {
                try {
                    if ($PSCmdlet.ShouldProcess($ManagerApp, "rollback to $($a.detail)")) {
                        $global:LASTEXITCODE = 0
                        $rbArgs = @{}
                        if ("$prevImage".Trim()) { $rbArgs['RollbackImage'] = "$prevImage".Trim() }
                        # §94: the rollback rolls back in THIS deploy's subscription, never in az's current one.
                        if ("$SubscriptionId".Trim()) { $rbArgs['SubscriptionId'] = "$SubscriptionId".Trim() }
                        # An empty -Rollback is legal here: with no surviving revision name, the
                        # roller goes straight to the image anchor.
                        & $roller -Rollback ("$prevRev".Trim()) -ResourceGroup $ResourceGroup -AcrName $AcrName -ImageRepo $ImageRepo -Apps $Apps -SkipSmoke -RollbackBy setup @rbArgs | Out-Host   # 3.1.71 review K1: the pin marker names the setup
                        if ((-not $LASTEXITCODE) -or ($LASTEXITCODE -eq 0)) {
                            $rolledBack = $true
                        } else {
                            Warn "AUTO-ROLLBACK FAILED (exit $LASTEXITCODE) -- the fleet is NOT on the prior revision. ROLL BACK BY HAND: $roller -Rollback $prevRev -ResourceGroup $ResourceGroup -AcrName $AcrName"
                        }
                    }
                } catch {
                    Warn "AUTO-ROLLBACK FAILED: $($_.Exception.Message)"
                    Warn "  the fleet is NOT on the prior revision. ROLL BACK BY HAND: $roller -Rollback $prevRev -ResourceGroup $ResourceGroup -AcrName $AcrName"
                }
            }
        }
    }
}

# =============================================================================
# PIM 100.156 B (framework 12.23 P5) -- THE SETUP IDENTITY LEAVES THE SQL ADMIN GROUP.
# Its standing member is the database job's identity only; this run's SQL identity (the signed-in person, or the SQL admin
# application) was a member only for the length of the install. Public SQL only (on private SQL this host never was one).
# Never fatal: a refusal is printed with what to do. -KeepSetupIdentityInSqlAdminGroup: the caller releases it itself.
# =============================================================================
# SETUP-GAVE-IT-1: the firewall rule's audit rows first -- after the release the database no longer lets this run in
Write-PimSetupHostWindowAudit
# A caller that runs its own end-of-install steps (-SkipInstallVerify: the guided install, the MSP build) still needs SQL
# after this script, so it owns the release too.
if ($Apply -and -not $StepRunner -and $hosted -and -not $KeepSetupIdentityInSqlAdminGroup -and -not $SkipInstallVerify -and "$SqlServerFqdn".Trim() -and -not $script:PimSqlViaJob -and "$TenantId".Trim()) {
    $relOid = $(if ($UseSignedInAccount) { "$script:PimSignedInOid" } else { "$script:PimSetupAppSqlOid" })
    try {
        if (-not (Get-Command Invoke-PimSqlAdminGroupSetupRelease -ErrorAction SilentlyContinue)) { . (Join-Path $here '_PimSqlAdminGroup.ps1') }
        $subR = $(if ("$SqlSubscriptionId".Trim()) { $SqlSubscriptionId } else { $SubscriptionId })
        $invR = New-PimSqlAdminGroupInvokers -SubscriptionId $subR -TenantId $TenantId
        if (-not "$relOid".Trim() -and "$SqlAdminClientId".Trim()) { $relOid = Resolve-PimServicePrincipalObjectId -Graph $invR.Graph -AppId "$SqlAdminClientId".Trim() }
        $srvR = ("$SqlServerFqdn".Trim() -split '\.')[0]; $sqlRgR = $ResourceGroup
        try { $resR = Resolve-PimSqlServerFromFqdn -Arm $invR.Arm -SubscriptionId $subR -Server $srvR; if ($resR) { $sqlRgR = $resR.resourceGroup; $srvR = $resR.name } } catch { }
        $rel = Invoke-PimSqlAdminGroupSetupRelease -Graph $invR.Graph -Arm $invR.Arm -SubscriptionId $subR -SqlResourceGroup $sqlRgR -SqlServerName $srvR `
                   -Audit { param($gId, $gName) Write-PimSqlAdminGivenAudit -GroupId $gId -GroupName $gName -MemberObjectId "$relOid" -Actor "setup:$relOid" -TenantId $TenantId -SignedIn:([bool]$UseSignedInAccount) `
                       -ConnectionString "$SqlConnectionString" -SqlServerFqdn $SqlServerFqdn -SqlDatabase $SqlDatabase -ClientId "$SqlAdminClientId" -CertThumbprint "$SqlAdminCertThumbprint" } `
                   -MemberObjectId $relOid -GroupName $SqlAdminGroupName -Label $(if ($UseSignedInAccount) { 'the signed-in administrator' } else { "the SQL admin application $SqlAdminClientId" })
        Step "SQL admin group: $($rel.reason)"
        # a PERSON (not an Invardia Support-app session -- an application, 100.116): a failed removal is a hard stop
        $relPerson = [bool]($UseSignedInAccount -and -not "$script:PimSignedInAppId".Trim())
        if ($relPerson) { $script:PimDbAdminRelease = Get-PimDbAdminReleaseVerdict -Release $rel }
        elseif (-not $rel.ok) { Warn "  the setup identity could not be released -- the install itself is fine; remove it from '$SqlAdminGroupName' as described above." }
    } catch {
        if ($UseSignedInAccount -and -not "$script:PimSignedInAppId".Trim()) { $script:PimDbAdminRelease = Get-PimDbAdminReleaseVerdict -Release $null -ErrorText "$($_.Exception.Message)" }
        else { Warn "SQL admin group: the setup identity was not released ($($_.Exception.Message)) -- remove it from '$SqlAdminGroupName' as a Privileged Role Administrator." }
    }
}
# SQLADMIN-SUPPORT-NEVER-1: the end of a Support-app deploy -- any SQL admin group access the Support app holds is taken out and read
# back; proven = the marker goes, not proven = the marker stays for the next run and this run is not a success.
if ($script:PimSupportCleanupOwn) {
    $scC = Invoke-PimSupportAppSqlCleanup -Graph $(if ($script:PimSupportCleanupInv) { $script:PimSupportCleanupInv.Graph }) -Arm $(if ($script:PimSupportCleanupInv) { $script:PimSupportCleanupInv.Arm }) `
               -SupportAppId $script:PimSignedInAppId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -SqlServerName ("$SqlServerFqdn".Trim() -split '\.')[0] `
               -SqlSubscriptionId "$($script:PimSupportCleanupSql.sub)" -SqlResourceGroup "$($script:PimSupportCleanupSql.rg)" -GroupName $SqlAdminGroupName -MarkerPath $script:PimSupportCleanupMarker -RunId 'deploy'
    Step "SQL admin group (Invardia Support app): $($scC.detail)"
    if (-not $scC.ok) {
        Write-Host "  [sql-admin-cleanup] the Invardia Support app's access could not be confirmed as removed: $($scC.detail) -- the next run takes it out first; a Privileged Role Administrator can remove it now (Entra admin center > Groups > $SqlAdminGroupName > Members)." -ForegroundColor Red
        $outcomes.Add([pscustomobject]@{ key = 'sql-admin-cleanup'; ran = $true; ok = $false }) | Out-Null
    }
}
# NO-PERSON-DB-ADMIN D1: the SIGNED-IN PERSON's removal is never a warning -- refused, not checked or not read back = the run
# STOPS here, named by its step ('sql-admin-release'), so no person is left a standing database admin in silence.
if ($script:PimDbAdminRelease -and $script:PimDbAdminRelease.stop) {
    Write-Host "  [$($script:PimDbAdminRelease.step)] $($script:PimDbAdminRelease.message)" -ForegroundColor Red
    $outcomes.Add([pscustomobject]@{ key = "$($script:PimDbAdminRelease.step)"; ran = $true; ok = $false }) | Out-Null
}
# SETUP-GAVE-IT-1: the firewall rule goes last -- its audit rows and the membership came first. A rule that stays = not a success.
Close-PimSetupHostWindow
if ($script:PimSetupHostStillOpen) { $outcomes.Add([pscustomobject]@{ key = 'sql-host-rule'; ran = $true; ok = $false }) | Out-Null }

# =============================================================================
# SUMMARY.
# =============================================================================
$summary = Get-PimDeploySummary -StepOutcomes @($outcomes.ToArray()) -Verdict $verdict -RolledBack $rolledBack
# §99: the closing tracking event -- 'done' on success; after a failure the failed step stays the last event.
if ($script:PimInstallTracker -and $script:PimInstallTracker.enabled) {
    $verOut = ''; try { $verOut = "$(Get-Content -Raw -LiteralPath (Join-Path $solRoot 'VERSION'))".Trim() } catch { }
    [void](Complete-PimInstallTracker -Tracker $script:PimInstallTracker -Failed:("$($summary.status)" -ne 'success') -Outputs ([ordered]@{ version = $verOut; resourceGroup = "$ResourceGroup"; status = "$($summary.status)" }))
}
Write-Host ""
Step "DONE. status=$($summary.status) healthy=$($summary.healthy) rolledBack=$($summary.rolledBack)"
foreach ($o in $summary.steps) { Info ("  {0,-8} ran={1} ok={2}" -f $o.key, $o.ran, $o.ok) }
if ($summary.failedSteps.Count) { Warn "failed steps: $($summary.failedSteps -join ', ')" }

# =============================================================================
# WHAT TO DO NEXT -- the address, and the commands.
# 🔴 A DEPLOY THAT DOES NOT TELL YOU THE URL IS NOT FINISHED. The operator's words:
# "I have no way to find the url to access pim manager gui". Every ingredient was already in this
# process -- the app name, the resource group, an authenticated az -- and the deploy ended with a
# step table instead. Whoever runs this then goes hunting in the portal for something the script
# knew all along.
if ($hosted -and -not $WhatIfPreference -and $summary.status -eq 'success') {
    $mgrFqdn = ''
    try {
        if ("$SubscriptionId".Trim() -and (Test-PimDeployRest)) { $mgrFqdn = "$((Get-PimArmAcaApp -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Name $ManagerApp -ErrorAsNull).properties.configuration.ingress.fqdn)".Trim() }
    } catch { }
    Write-Host ''
    Write-Host '=============================================================================' -ForegroundColor Cyan
    Write-Host ' PIM Manager is deployed. What you need next:' -ForegroundColor Cyan
    Write-Host '============================================================================='  -ForegroundColor Cyan
    if ($mgrFqdn) {
        Write-Host ''
        Write-Host '  OPEN THE MANAGER' -ForegroundColor Green
        Write-Host "      https://$mgrFqdn" -ForegroundColor White
        Write-Host '      (sign-in required; use a browser -- the API is not reachable from a script)' -ForegroundColor DarkGray
    } else {
        Write-Host '  Manager URL: could not read the ingress FQDN. Get it with:' -ForegroundColor Yellow
        Write-Host "      az containerapp show -g $ResourceGroup -n $ManagerApp --query properties.configuration.ingress.fqdn -o tsv" -ForegroundColor White
    }
    Write-Host ''
    Write-Host '  IMPORT YOUR CSV DATA (v1 file names are taken as they are; nothing to rename)' -ForegroundColor Green
    Write-Host '      $global:PIM_TenantId          = ''' -NoNewline -ForegroundColor White; Write-Host "$TenantId'" -ForegroundColor White
    if ("$SqlAdminClientId".Trim()) {
        Write-Host '      $global:PIM_SqlClientId       = ''' -NoNewline -ForegroundColor White; Write-Host "$SqlAdminClientId'" -ForegroundColor White
    }
    if ("$SqlAdminCertThumbprint".Trim()) {
        Write-Host '      $global:PIM_SqlCertThumbprint = ''' -NoNewline -ForegroundColor White; Write-Host "$SqlAdminCertThumbprint'" -ForegroundColor White
    }
    Write-Host "      $solRoot\tools\setup\Migrate-PimToSql.ps1 ``" -ForegroundColor White
    Write-Host '          -ConfigDir <folder with your CSV files> `' -ForegroundColor White
    Write-Host ("          -ConnectionString `"{0}`" -WhatIf" -f $(if ("$SqlConnectionString".Trim()) { $SqlConnectionString } else { "Server=tcp:$SqlServerFqdn,1433;Initial Catalog=$SqlDatabase;Encrypt=True;TrustServerCertificate=False;Connection Timeout=60;" })) -ForegroundColor White
    Write-Host '      Run it with -WhatIf first: it prints the row count per entity, and it REPLACES' -ForegroundColor DarkGray
    Write-Host '      the full set of rows for every entity it imports. Drop -WhatIf to apply.' -ForegroundColor DarkGray
    # 2026-09-26 -- KEEPING IT CURRENT IS ONE COMMAND. Save the parameters this successful run used (never a secret), so
    # Update-PimCommunity.ps1 can pull the latest release and re-run exactly this deploy.
    # 🪤 Never from a TEST: -StepRunner is the offline suites' seam (mocked steps). The first suite run after this block
    # shipped wrote 'test-tenant-rg-test.json' into the operator's real profile folder, and the updater then refused to
    # pick between two profiles. A run with an injected step runner is not an installation.
    if ($Apply -and "$TenantId".Trim() -and "$ResourceGroup".Trim() -and -not $script:PimDeployBound.ContainsKey('StepRunner')) {
        try {
            . (Join-Path $PSScriptRoot '_PimDeployProfile.ps1')
            $verFile = Join-Path $solRoot 'VERSION'
            $ver = if (Test-Path $verFile) { "$(Get-Content $verFile -Raw)".Trim() } else { '' }
            $saved = Save-PimDeployProfile -Bound $script:PimDeployBound -TenantId $TenantId -ResourceGroup $ResourceGroup -Version $ver
            Write-Host ''
            Write-Host '  KEEP IT UP TO DATE' -ForegroundColor Green
            Write-Host "      $PSScriptRoot\Update-PimCommunity.ps1 -Apply" -ForegroundColor White
            Write-Host "      (pulls the latest release and re-runs this deploy with the parameters saved in $($saved.path))" -ForegroundColor DarkGray
            if (@($saved.omitted).Count) { Write-Host "      not saved, because they carry a secret: $(@($saved.omitted) -join ', ') -- pass them to the updater yourself" -ForegroundColor Yellow }
        } catch { Warn "could not save the deploy profile for Update-PimCommunity.ps1: $($_.Exception.Message)" }
    }
    Write-Host ''
    Write-Host '  WHO CAN SIGN IN' -ForegroundColor Green
    if (@($EasyAuthAllowedPrincipals | Where-Object { "$_".Trim() }).Count) { Write-Host "      the named principal(s): $(@($EasyAuthAllowedPrincipals) -join ', ')" -ForegroundColor White }
    if ($EasyAuthAllowAllTenantUsers) { Write-Host '      every member account in the tenant (guests are not admitted)' -ForegroundColor White }
    if (-not @($EasyAuthAllowedPrincipals | Where-Object { "$_".Trim() }).Count -and -not $EasyAuthAllowAllTenantUsers) {
        Write-Host "      unchanged: the Manager's existing assignments (the application is assignment-required)" -ForegroundColor White
    }
    Write-Host ''
}

# The normal-completion path. The trap and the exiting event cover failure and interrupt; this
# covers success, which is the case that would otherwise leave the key sitting there after a run
# that looked perfect.
Restore-PimCallerAzContext
Close-PimSetupHostWindow        # IMP-49 t -- in the CALLER's az context, where the window was opened
Clear-PimEphemeralPem

$summary
# BUG-216: 'unverified' is not success either -- a deploy nothing verified must not exit 0.
if ($summary.status -eq 'failed' -or $summary.status -eq 'rolledback' -or $summary.status -eq 'unverified') { exit 1 }
} finally { Stop-PimScriptRun -Script 'Invoke-PimDeployAll' }   # framework 12.7: "Log written: <path>" on every exit
