# PIM Manager -- Security review pack

**Product:** PIM Manager &nbsp;|&nbsp; **Version:** 3.1.87 &nbsp;|&nbsp; **Date:** 2026-12-10

This pack is for the CISO and the security team who must approve PIM Manager before it is installed. It describes the product and this version, not one customer's environment. It sets out PIM Manager's security design: architecture, identities and every permission, data, vendor access, supply chain, change control, the threat model, the compliance mapping, exit and the scripts a person runs.

## Contents

1. [Architecture](#architecture)
2. [Identities](#identities)
3. [Permissions with justification](#permissions)
4. [Data](#data)
5. [Access by the vendor](#vendor-access)
6. [Supply chain](#supply-chain)
7. [Change control and audit](#change-control)
8. [Threat model and hardening](#threat-model)
9. [Compliance mapping](#compliance)
10. [Uninstall and exit](#uninstall)
11. [Scripts](#scripts)

<a id="architecture"></a>
## 1. Architecture

PIM Manager keeps privileged access in Microsoft Entra ID and Azure in line with a desired state that your administrators manage. It runs entirely in **your own Azure subscription**, in a resource group you choose (default name `rg-pim`). Invardia hosts no directory data, database or runtime of yours. This pack names every part by its role (the engine, the Manager, the updater, the database job ...); each role's standard resource name, the earlier name an older installation may still carry and the identity it signs in as are in one table in chapter 2. What a part does not hold is said for a new installation: a right that an earlier version gave stays until a person removes it, because PIM Manager takes no right away by itself.

### Components (all in your subscription)
- **The engine** -- an Azure Container Apps job on a schedule. It reads the desired state from SQL and applies it to Entra ID, PIM for Groups, Azure RBAC, Intune and Defender XDR role management through REST calls with its managed identity.
- **The Manager (web app)** -- the web GUI (Container App). Administrators sign in with Entra ID through Microsoft's built-in sign-in on the Container App (OpenID Connect code flow with PKCE, no client secret); the Manager verifies every request's signed token itself. (The earlier sign-in front is retired.) It holds no Microsoft Graph permission: changes are staged in SQL, and on Commit or Run now it puts one wake message on the wake queue; the engine applies them.
- **The wake job** -- an Azure Container Apps job that runs as the engine's identity. It reads a wake message from the wake queue, accepts only a known job name in a recent message, and starts one normal engine run.
- **The updater** -- an Azure Container Apps job that builds the new version from source inside your own container registry and rolls the Manager and jobs (chapter 6).
- **The image-update job** -- an Azure Container Apps job that checks every 15 minutes for Microsoft's security updates of the base images (chapter 6). The updater creates it, at an installation that has an install key, and it signs in as the updater's identity.
- **Azure SQL Database** -- the desired state, settings, audit log and commit journal. Entra-only authentication. The installer creates it on the Standard tier S3 (never Basic, never serverless), with a 250 GB maximum size; a higher tier you set is kept, and a lower tier is your own choice, kept by the `pim-sql-tier-pin` tag, which stops the product changing its tier.
- **Azure Container Registry** -- holds the images built in your subscription (Premium for private network setups, Basic otherwise).
- **Storage account** -- holds the sign-in token store (one blob container) and the wake queue. Microsoft Entra sign-in only; shared-key access is off.
- **Log Analytics workspace** -- receives the Container Apps logs and the SQL audit, which is on by default.
- **Key Vault** -- holds the secrets or keys a feature needs, such as an SMTP relay password or the managing tenant's signing key. The Manager's identity holds no Key Vault role. Purge protection is on.
- Optional: **PIM Activator** browser extension with its own app registration (chapter 2), the **access-request (RFA) broker**, an **MCP endpoint** on the Manager, and a **hybrid worker** VM for on-premises Active Directory.
- MSP installs add a managing-tenant side (a signed baseline bundle published to storage, pulled by each managed tenant).

### What Invardia hosts
- invardia.com: the download of standalone setup scripts, licences, the signed releases for both editions, and the receiver for the Invardia support link (chapter 4). None of these is needed for the product to keep running; the engine runs without any call to Invardia.
- Invardia never hosts your directory data, your SQL database or your runtime.

### Network exposure options
- **Default:** the Container Apps environment is external. A new Manager is created closed (a deny-all ingress rule) and is opened only after Entra sign-in is configured and verified. Worker jobs have no ingress at all.
- **IP-restricted:** ingress IP allow-rules can be added; the update path keeps them.
- **Private:** an internal-only Container Apps environment and a SQL private endpoint with public network access disabled are supported install options (opt-in).
- SQL: Entra-only authentication. Setup sets the SQL server's minimum TLS version to 1.2. A public install uses the Azure rule "Allow Azure services"; private networking (a VNet rule or a private endpoint) is a setup option.

### Data flow summary
- Engine -> Microsoft Graph / Azure Resource Manager / Defender / Power BI / Exchange Online REST: HTTPS, managed identity tokens.
- Manager -> Azure Resource Manager (reads its own resource group) and the wake queue (sends one message): HTTPS, managed identity tokens.
- Engine and Manager -> Azure SQL: TLS (Encrypt=True, certificate validated), managed identity.
- Administrators' browsers -> Manager: HTTPS, Entra sign-in.
- Product -> invardia.com: HTTPS, outbound only (the Invardia support link, licence, optional updates). Nothing from Invardia connects in to your environment.

**The parts of PIM Manager and what they connect to**

![The parts of PIM Manager and what they connect to](diagram-components.svg)

**The three network options**

![The three network options](diagram-network.svg)

<a id="identities"></a>
## 2. Identities

Every identity the product creates or uses, with its purpose and lifetime. Runtime identities are **managed identities**: they hold no secret or certificate. Every part is named by its role. The first table maps each role to its standard resource name, the earlier name an older installation may still carry, and the identity it signs in as; an installation may prefix the names. What a part does not hold is said for a new installation: a right that an earlier version gave stays until a person removes it, because PIM Manager takes no right away by itself.

<!-- naming-table -->
**Names: role, standard name, earlier name, identity**

| Role | Standard name | Earlier name | Identity |
|---|---|---|---|
| The engine (scheduled job) | caj-pim-engine | ca-pim-tick (some installations: ca-pim-engine) | id-pim-engine (before the identity move: the job's system-assigned identity) |
| The wake job (starts the engine on a queued request) | caj-pim-wake | -- | id-pim-engine (it runs as the engine) |
| The Manager (web app) | ca-pim-manager | ca-pim-web (some installations) | id-pim-web (before the identity move: the app's system-assigned identity) |
| The updater (update job) | caj-pim-updater | ca-pim-update | id-pim-updater (before the identity move: the job's system-assigned identity) |
| The database job | caj-pim-dbinit | ca-pim-dbinit | id-pim-dbinit |
| The installation documentation job | caj-pim-docs | caj-pim-asbuilt | id-pim-docs (earlier: id-pim-asbuilt) |
| The access-request broker (RFA option) | ca-pim-rfa | ca-pim-requests (some installations) | id-pim-requests |
| The baseline-publish job (MSP managing tenant) | caj-pim-publish | ca-pim-publish | id-pim-publish |
| The downlink job (MSP managed tenant) | caj-pim-downlink | ca-pim-downlink-s6 | id-pim-downlink |
| The image-pull identity (shared) | -- | -- | id-pim-pull (installations made earlier may still show id-pim-<token>, the installation's short token, until the rename run); it only pulls images, until each part pulls with its own identity |
| The private-SQL setup identity (private SQL only) | -- | -- | id-pim-sqlsetup (installations made earlier may still show id-pim-sql-<token> until the rename run) |
<!-- /naming-table -->

**Identities created or used**

| Identity | Kind | Purpose | Credential | Lifetime |
|---|---|---|---|---|
| The engine | Managed identity of the engine job (its own user-assigned identity after the identity move; before it, the job's system-assigned identity) | Reads the tenant and applies the desired state | None (managed identity) | Lives as long as the job |
| The Manager (web app) | Managed identity of the Manager app (its own user-assigned identity after the identity move; before it, the app's system-assigned identity) | Reads and stages changes in SQL; puts a wake message on the wake queue on Commit / Run now; holds no Microsoft Graph permission and no right on any job | None (managed identity) | Lives as long as the app |
| The updater | Managed identity of the update job (its own user-assigned identity after the identity move; before it, the job's system-assigned identity) | Builds the new version in your registry and rolls the apps; applies schema; reads and reports the database job identity's membership of the SQL admin group (it adds no member). The image-update job signs in as it too | None (managed identity) | Lives as long as the job |
| The image-pull identity | User-assigned managed identity | Pulls images from your registry; attached to the Manager and jobs. Its only right is AcrPull on your registry: no database access, no right on any job, no SQL admin group membership (one that an earlier version made a member stays until a person removes it) | None (managed identity) | Kept until the resource group is removed |
| The private-SQL setup identity | User-assigned managed identity (private SQL only) | SQL administrator for the in-cloud schema bootstrap job | None (managed identity) | Kept until removed |
| Downlink / baseline-publish / RFA broker jobs | System-assigned managed identities (MSP and access-request options only) | Pull or publish the MSP bundle; serve access requests | None (managed identity) | Lives as long as the job/app |
| Manager sign-in app registration | App registration (built-in sign-in) | Entra sign-in to the Manager (OpenID Connect code flow + PKCE, 8 h fixed session); app assignment required | None -- the web app's managed identity is a federated credential on the registration (no secret, no certificate) | Until the Manager is removed |
| Manager users group (members, no guests) | Dynamic security group (optional) | Lets all member accounts sign in, never guests | n/a | Until removed |
| Access-request API app registration | App registration (RFA option) | Token audience for the access-request broker; no API permissions | None | Until removed |
| Engine app registration (certificate) | App registration + service principal (classic deploy path only) | Engine identity for installs that do not run on managed identity | Self-signed certificate, 2 years, on the deploy host | Not used when the installation runs on managed identity; it stays until you delete it |
| Deploy app registration | App registration (optional, unattended deploys) | Runs deploys without a person signed in | Certificate on the deploy host | Until removed |
| grp-pim-sql-admins | Role-assignable security group | The SQL server's Entra administrator. Its standing member is the database job identity; the person who installs is a member for the length of the install only. PIM Manager never makes the Invardia Support app a member, also not during an install that you let the Support app run: support works through its own database user (chapter 5). PIM Manager does not make the identities of the web app, the engine and the updater members (one that an earlier version made a member stays until a person removes it). The updater has its own contained database user in the roles pim_updater + db_ddladmin (an installation made before 3.1.97 may also hold db_owner of the PIM database). People you add yourself are best added just in time through PIM for Groups | n/a | Until removed |
| PIM Activator app registration | App registration (optional) | The browser extension's sign-in; users activate their own eligible roles and groups | None (public client, PKCE) | Until removed |
| Mail sender | Shared mailbox + Exchange RBAC for Applications scope (optional) | Sends TAP codes, approvals and alerts from one mailbox | None (send right on that one mailbox) | Until removed |
| Invardia Support app | Vendor app registration that YOU create in your own tenant with Invardia's setup script | Setup and support by Invardia, with your consent (chapter 5) | Client secret you create with the setup script, with the lifetime you choose (1 to 730 days, 90 if you do not choose); shown to you once, and uploaded by you in Invardia's customer portal | Until you remove it |
| Hybrid worker gMSAs (optional) | Group managed service accounts in on-premises AD | Create/maintain admin accounts and groups in AD | Managed by AD | Until removed |
| Break-glass accounts | Your own emergency accounts (not created by the product) | Listed in Settings; the engine never removes, disables or revokes them | Yours | Yours |

<a id="permissions"></a>
## 3. Permissions with justification

Every permission the product grants or requires, per identity, read from the install and grant code of this version. **Optional** means the grant is made only when you choose that feature or switch. What a part does not hold is said for a new installation: a right that an earlier version gave stays until a person removes it, because PIM Manager takes no right away by itself. The engine needs broad write rights because managing privileged access is its job; chapter 8 explains the controls around that.

> The engine identity's Graph permissions are tier-0 equivalent: RoleManagement.ReadWrite.Directory can assign any directory role and AppRoleAssignment.ReadWrite.All can grant any application permission. Treat the engine identity as a tier-0 asset and monitor it (chapter 8, checklist item 9); the most privileged directory roles (Global Administrator, Privileged Role Administrator) are refused as engine targets.

### Least-privilege choices made in code
- The Manager holds **no Microsoft Graph permission**: its people and group pickers read PIM's database, which the engine writes, and its changes are staged and applied by the engine.
- **Mail.Send is never granted tenant-wide** to the engine or Manager; mail uses Exchange RBAC for Applications scoped to ONE mailbox, and the mail setup names a tenant-wide Mail.Send it finds and removes it only when you ask with -RemoveTenantWideSend.
- Exchange Administrator for mail setup is **activated time-bound through PIM** (default 4 hours), not assigned permanently.
- User Access Administrator at the tenant root is **opt-in**; the default is Reader.
- Workload identities may only be given Reader, User Access Administrator or Role Based Access Control Administrator by the reachability planner; Owner and Contributor are refused there.
- The baseline-publish job has no fixed SQL role: SELECT on named objects only, and db_owner / db_datawriter / db_ddladmin / db_datareader are not given; one that an earlier version gave stays until a person removes it.
- Storage keys are disabled where the product creates storage; access is Azure RBAC.
- **One identity per job in SQL:** every component that uses the database has its own contained database user, mapped from its own managed identity. The image-pull identity has no database access, and the web app holds no db_ddladmin: it cannot change the schema.
- **SQL admin group = the database job identity:** its standing member is the database job identity; the person who installs is a member for the length of the install only, and people you add yourself are best added just in time through PIM for Groups. PIM Manager does not make the identities of the web app, the engine and the updater members (one that an earlier version made a member stays until a person removes it), and PIM Manager never makes the Invardia Support app a member, also not during an install that you let the Support app run: support works through its own database user (chapter 5).
- **One custom database role per component** (pim_web, pim_engine, pim_updater, pim_asbuilt, pim_publish, pim_downlink, pim_hybrid), object- or schema-level, never db_owner (the one exception: at an installation made before 3.1.97 the updater's own user may hold db_owner of the PIM database, nothing at server level). Grants change after a release ONLY through one **certificate-signed procedure** (pim.usp_ApplyAccess) under fixed rules: a pim_ role, SELECT / INSERT / UPDATE / DELETE / EXECUTE, PIM's own schemas, never itself, never a fixed role. Its certificate lives in the database, expires 2099-12-31 and has **no private key** (removed after signing); altering the procedure drops the signature. The updater may only EXECUTE it and is refused when it grants directly; the engine cannot run it. Every update applies schema and grants with the updater's own database user alone, so no person needs to be in the SQL admin group for an update.
- **The web app holds no right on the engine job:** on Commit or Run now it puts one wake message (the job name only) on the wake queue, and the wake job, running as the engine's identity, starts one engine run. No registry push, no SQL admin.

### Least privilege by component
- Access reviews use AccessReview.ReadWrite.All, the narrowest Graph permission that creates and completes reviews.
- At a new installation every component holds only its own custom database role (pim_web, pim_engine, pim_updater, pim_asbuilt, pim_publish, pim_downlink, pim_hybrid); roles an earlier version gave stay until a person removes them; per-component views separate the generic settings and rows tables. Rights change only through the certificate-signed access procedure.
- The updater holds Contributor on its own resource group (and on the registry when it is in another group) (AcrPull only when it pulls its own image), and is a contained database user in the roles pim_updater + db_ddladmin (an installation made before 3.1.97 may also hold db_owner of the PIM database; nothing at server level); it is not made a member of the SQL admin group (one that an earlier version made a member stays until a person removes it). In Microsoft Graph it holds GroupMember.Read.All, Application.Read.All and User.ReadBasic.All (all read only) and Application.ReadWrite.OwnedBy (changes only the PIM app registrations it owns), and nothing else. It reads the database job identity's membership of the SQL admin group and reports it; it adds no member. It holds no directory role and no PIM for Groups permission.
- The optional deploy app registration holds its rights only for the length of an install.
- The standalone Grant-PimEnginePermissions script grants only the roles and scopes on the product's allow-list.

**Permission table (per identity)**

| Identity | Type | Permission | Scope | Why it is needed | What breaks without it | Optional |
|---|---|---|---|---|---|---|
| Engine | Graph application | Directory.Read.All | Tenant | Read users, groups, roles and directory objects to compare with the desired state | Everything -- the engine cannot read the tenant | No |
| Engine | Graph application | User.ReadWrite.All | Tenant | Create and maintain the dedicated admin accounts | Admin account lifecycle (create, update, disable) | No |
| Engine | Graph application | Group.ReadWrite.All | Tenant | Create and maintain PIM groups and their membership | Group-based delegation | No |
| Engine | Graph application | RoleManagement.ReadWrite.Directory | Tenant | Create role-assignable groups and assign directory roles to them | Role-assignable groups and Entra role delegation | No |
| Engine | Graph application | RoleManagement.Read.All | Tenant | Read role definitions and assignments | Role reporting and drift detection | No |
| Engine | Graph application | RoleEligibilitySchedule.ReadWrite.Directory | Tenant | Create eligible Entra role assignments | Eligible Entra role delegation | No |
| Engine | Graph application | RoleEligibilitySchedule.Remove.Directory | Tenant | Remove eligible Entra role assignments on revoke | Revoke of Entra role eligibility | No |
| Engine | Graph application | RoleAssignmentSchedule.ReadWrite.Directory | Tenant | Create active (time-bound) Entra role assignments | Active role assignments | No |
| Engine | Graph application | RoleAssignmentSchedule.Remove.Directory | Tenant | Remove active Entra role assignments on revoke | Revoke of active roles | No |
| Engine | Graph application | RoleManagementPolicy.ReadWrite.Directory | Tenant | Apply Entra role PIM policies (approval, MFA, duration) | PIM policy management for Entra roles | No |
| Engine | Graph application | RoleManagementPolicy.ReadWrite.AzureADGroup | Tenant | Apply PIM-for-Groups policies | PIM policy management for groups | No |
| Engine | Graph application | PrivilegedEligibilitySchedule.ReadWrite.AzureADGroup | Tenant | Create eligible group memberships | Eligible group membership | No |
| Engine | Graph application | PrivilegedEligibilitySchedule.Remove.AzureADGroup | Tenant | Remove eligible group memberships on revoke | Revoke of group eligibility | No |
| Engine | Graph application | PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup | Tenant | Create active group memberships | Active group membership | No |
| Engine | Graph application | PrivilegedAssignmentSchedule.Remove.AzureADGroup | Tenant | Remove active group memberships on revoke | Revoke of group membership | No |
| Engine | Graph application | AdministrativeUnit.ReadWrite.All | Tenant | Create and use administrative units as delegation scopes | AU-scoped delegation | No |
| Engine | Graph application | AppRoleAssignment.ReadWrite.All | Tenant | Manage application role assignments (Entra app-role provider) | App-role delegation | No |
| Engine | Graph application | Application.Read.All | Tenant | Resolve applications and service principals | App-role provider, reporting | No |
| Engine | Graph application | UserAuthenticationMethod.ReadWrite.All | Tenant | Issue a Temporary Access Pass to a new admin account | Onboarding of new admin accounts (TAP) | No |
| Engine | Graph application | AccessReview.Read.All | Tenant | Read access reviews | Access review reporting | No |
| Engine | Graph application | AccessReview.ReadWrite.All | Tenant | Create and run access reviews (broader than needed; no narrower permission exists) | Access reviews | No |
| Engine | Graph application | RoleManagement.ReadWrite.Defender | Tenant (Defender XDR) | Manage Defender XDR (unified RBAC) roles | Defender XDR provider | Yes (given at setup, does nothing until Defender delegation is switched on; may be refused) |
| Engine | Graph application | DeviceManagementRBAC.ReadWrite.All | Tenant (Intune) | Manage Intune RBAC roles | Intune provider | Yes (given at setup, does nothing until Intune delegation is switched on; may be refused) |
| Engine | Graph application | Domain.Read.All | Tenant | Read verified domains for admin account naming | Admin naming | No |
| Engine | Graph application | Policy.Read.All | Tenant | Read authentication and authorization policies used in checks | Policy checks | No |
| Engine | Graph application | PrivilegedAccess-CustomExt.Read.All | Tenant | Read the PIM custom extensions and the role and group settings that use them (read only) | The custom extensions list on the Policy templates page | Yes (optional: without it only that list says it was not read) |
| Engine | Azure RBAC | Reader | Tenant root management group | Discovery of management groups and subscriptions; Azure RBAC reporting | Azure discovery and reporting | No |
| Engine | Azure RBAC | Reader | The hosting subscription | Read Azure resources and role assignments | Azure reporting | No |
| Engine | Azure RBAC | User Access Administrator | Each top Azure scope the store defines (subscription, management group or resource group) -- never Owner | Assign Azure resource roles (eligible / active) and set their PIM policies where Azure delegations are defined | Azure RBAC delegation (read-only without it) | Yes (only where Azure delegations are defined) |
| Engine | Azure RBAC | User Access Administrator | Tenant root management group (opt-in; then it replaces the per-scope grants) | Assign Azure resource roles at every subscription | Azure RBAC delegation at every subscription | Yes (opt-in switch) |
| Engine | Azure RBAC | Reader | The engine job resource | Read its own execution status | Run status in the GUI | No |
| Engine | Azure RBAC | Contributor | The update job only | Put the update job back on the image it last worked with, when its full updates keep failing | The engine repairs a broken updater (until the image-update job does it; then a new installation does not get this right, and an installation that has it keeps it). An older installation can also have Container Apps Jobs Operator here; it is not used any more | No |
| Engine | Azure RBAC | Storage Table Data Contributor | The access-request storage account | Store access-request state | Access requests (RFA) | Yes (RFA option) |
| Engine | Azure RBAC (custom role) | PIM Manager bundle store network rules - <account> (Microsoft.Storage/storageAccounts/read + write only; no data access, no keys) | The managing tenant's bundle store (one storage account), only when it is reached over the internet | Maintain the bundle store's network rules for the enrolled managed tenants | MSP bundle publication | Yes (MSP only) |
| Engine | Azure RBAC | AcrPull | Your container registry | Pull the engine image | Start-up | Yes (when it pulls with its own identity; otherwise the image-pull identity pulls) |
| Engine | Azure RBAC | Storage Queue Data Message Processor | The wake queue pim-wake only (not the storage account) | The wake job (it runs as the engine) reads and deletes the wake message, checks its age and name, then runs the engine once | Wake on Commit / Run now (the next scheduled start still runs) | No |
| Engine | Azure RBAC | Storage Queue Data Reader | The wake queue pim-wake only (not the storage account) | The platform counts the wake messages to start the wake job | Wake on Commit / Run now | No |
| Engine | Azure RBAC | Key Vault Secrets User | The installation's own Key Vault | Read its own secrets as Key Vault references | Secrets kept as Key Vault references | Yes (once the installation's secrets are moved into its Key Vault) |
| Engine | SQL | Role pim_engine (read/write the pim schema, read the tenant registry); db_datareader, db_datawriter, db_ddladmin also, where an earlier version gave them: they stay until a person removes them | The PIM database | Read and write the desired state, audit and journal | Everything | No |
| Engine | Exchange RBAC for Applications | Application Mail.Send | A management scope containing ONE sender mailbox | Send TAP codes, approvals and alerts | Mail (the GUI shows codes instead) | Yes (mail option) |
| Engine | Key Vault RBAC | Key Vault Secrets User | The one SMTP relay secret | Read the SMTP relay password | Mail through an SMTP relay | Yes (SMTP option) |
| Engine | Entra directory role | Fabric Administrator (active, permanent) | Tenant (directory scope) | Give Power BI workspace roles through the Fabric admin API | Power BI provider | Yes (Power BI workload) |
| Engine | Entra directory role | Privileged Authentication Administrator (active, permanent) | Tenant (directory scope) | Disable and re-enable admin accounts that are members of role-assignable groups (Entra protects them; needed for RFA and offboarding) | Admin offboarding, disabling an admin, re-enabling through the request-for-access portal | No |
| Engine | Other | Member of a Power BI security group + the Fabric tenant setting for read-only admin APIs | Power BI / Fabric | Read Power BI workspaces for discovery | Power BI provider | Yes (Power BI workload) |
| Manager | Graph application | None | n/a | The Manager holds no Microsoft Graph permission: its people and group pickers read PIM's database, which the engine writes | Nothing | n/a |
| Manager | Azure RBAC | Reader | The PIM resource group only | Read the installation's own architecture (apps, jobs, registry, SQL, Key Vault, network) for the System Documentation | System Documentation (the architecture section shows "not readable") | No |
| Manager | Azure RBAC | AcrPull | Your container registry | Pull its image | Start-up | Yes (when it pulls with its own identity; otherwise the image-pull identity pulls) |
| Manager | SQL | Role pim_web (read; write staged changes, settings and audit; no schema right) | The PIM database | Read and stage changes, settings and audit | GUI | No |
| Manager | Azure RBAC | Storage Blob Data Contributor | One blob container (pim-auth-tokens) in the installation's storage account, not the account | Microsoft's built-in sign-in keeps its sign-in tokens there (the token store); the Manager holds no Key Vault role | Sign-in sessions are not kept | No |
| Manager | Azure RBAC | Storage Queue Data Message Sender | The wake queue pim-wake only (not the storage account) | Commit / Run now put one wake message (the job name only) on the wake queue, so the engine starts within a minute | Wake on Commit / Run now (the engine's next scheduled start picks the change up) | No |
| Manager | Azure RBAC | Cognitive Services OpenAI User | The one Azure OpenAI resource the AI chat settings name (granted by you on that resource) | The chat in the Manager calls the model without a key | AI chat | Yes (AI chat) |
| Updater | Azure RBAC | Contributor | The PIM resource group only (and the registry when it is in another group) | Update container apps and jobs; schedule image builds | Updates | Can be skipped (then updates are manual) |
| Updater | Azure RBAC | AcrPull | Your container registry | Pull built images | Updates | Yes (when it pulls with its own identity; otherwise the image-pull identity pulls) |
| Updater | Graph application | GroupMember.Read.All | Tenant | Read the SQL admin group and the database job identity's memberships, and the web identity's group memberships for its trim (read only) | The membership report and the web identity's trim | No |
| Updater | Graph application | Application.Read.All | Tenant | Read the database job identity's service principal memberships, and the web identity's app roles and memberships for its trim (read only) | The membership report and the web identity's trim | No |
| Updater | Graph application | Application.ReadWrite.OwnedBy | Only the app registrations the updater owns (the product's own: PIM Manager, and on Pro also PIM Manager Engine, PIM Activator, PIM Manager Deploy, PIM access request API) | Change only the PIM app registrations it owns, instead of with a tenant-wide right | App registration upkeep | No |
| Updater | Graph application | User.ReadBasic.All | Tenant | Read the SuperAdmins' mail addresses for the alert recipients (basic profile only) | Alert recipients | No |
| Updater | Azure RBAC | Key Vault Secrets User | The installation's own Key Vault | Read its own secrets as Key Vault references | Secrets kept as Key Vault references | Yes (once the installation's secrets are moved into its Key Vault) |
| Updater | Azure RBAC | Key Vault Secrets Officer | The installation's own Key Vault | Write the installation's secrets into its own Key Vault and switch the apps and jobs to Key Vault references; given by setup on a new installation, and by Invardia support on an earlier one | Moving secrets into Key Vault | No |
| Updater | SQL | Its own database user with the roles pim_updater + db_ddladmin (an installation made before 3.1.97 may also hold db_owner of the PIM database; nothing at server level) + EXECUTE on the signed grant procedure; not made a member of grp-pim-sql-admins (one that an earlier version made a member stays until a person removes it) | The PIM database | Apply schema changes during an update | Schema updates | No |
| Updater | SQL | SELECT on [pim].[Settings] (read only; part of the role pim_updater) | The PIM database, that one table | The image-update job signs in as the updater and reads your report setting at every run, so it reports to Invardia only while you allow it | Image update reports (without it the job reports that it could not read the setting) | No |
| Image-pull identity | Azure RBAC | AcrPull | Your container registry | Pull images for the Manager and jobs | Start-up | No |
| Image-pull identity | SQL | None -- no database user, and not made a member of grp-pim-sql-admins (one that an earlier version made a member stays until a person removes it) | n/a | Nothing: every component that uses the database has its own database user | Nothing | n/a |
| Private-SQL setup identity | SQL | SQL Entra administrator (or group member) | The SQL server (private SQL only) | Create the database users from inside the private network | Private SQL installs | Yes (private SQL) |
| grp-pim-sql-admins | SQL | SQL server Entra administrator | The SQL server | One managed group instead of a person as SQL admin. Its standing member is the database job identity; the person who installs is a member for the install only; people you add yourself are best added just in time through PIM for Groups. PIM Manager never makes the Invardia Support app a member, also not during an install that you let the Support app run (chapter 5) | Schema changes that need an administrator, recovery | No |
| Database job | Azure RBAC | AcrPull | Your container registry | Pull its own image | Start-up | Yes (when it pulls with its own identity; otherwise the image-pull identity pulls) |
| Database job | SQL | Member of grp-pim-sql-admins (SQL server Entra administrator) | The SQL server | Run the database changes that need an administrator, from inside the installation; started only when such a change is due | Database changes that need an administrator | No |
| Installation documentation job | Azure RBAC | Storage Blob Data Contributor | The asbuilt container only | Write the installation documentation PDF | Installation documentation | No |
| Installation documentation job | Azure RBAC | AcrPull | Your container registry | Pull its own image | Start-up | Yes (when it pulls with its own identity; otherwise the image-pull identity pulls) |
| Installation documentation job | Azure RBAC | Key Vault Secrets User | The installation's own Key Vault | Read its own secrets as Key Vault references | Secrets kept as Key Vault references | Yes (once the installation's secrets are moved into its Key Vault) |
| Installation documentation job | SQL | Role pim_asbuilt (read one view: the installation's configuration, without people or secrets) | The PIM database | Describe the installation's configuration | Installation documentation | No |
| Downlink job (MSP managed tenant) | Graph application | The engine permission set above | The managed tenant | Apply the bundle pulled from the managing tenant | MSP managed tenant | Yes (MSP only) |
| Downlink job (MSP managed tenant) | Azure RBAC | Reader | The pull job itself | Read the status of its own earlier runs | Pull cadence | Yes (MSP only) |
| Downlink job (MSP managed tenant) | Azure RBAC | AcrPull | Your container registry | Pull the engine image | MSP managed tenant | Yes (MSP only) |
| Downlink job (MSP managed tenant) | Azure RBAC | Key Vault Secrets User | The installation's own Key Vault | Read its own secrets as Key Vault references | Secrets kept as Key Vault references | Yes (MSP only, once the secrets are moved into Key Vault) |
| Downlink job (MSP managed tenant) | SQL | Its own database user: roles pim_downlink + pim_engine | The PIM database | Write the settings it pulls and apply them as the engine does | MSP managed tenant | Yes (MSP only) |
| Baseline-publish job (MSP managing tenant) | Azure RBAC | Storage Blob Data Contributor | The bundle container only | Publish the signed bundle | MSP publication | Yes (MSP only) |
| Baseline-publish job (MSP managing tenant) | Key Vault RBAC | Key Vault Crypto User | The signing key only (sign/verify) | Sign the bundle with a non-exportable key | MSP publication | Yes (MSP only) |
| Baseline-publish job (MSP managing tenant) | SQL | SELECT on named objects; INSERT/UPDATE on its own last-run view; no fixed db role is given; one from an earlier version stays until a person removes it | The PIM database | Read the central admin set | MSP publication | Yes (MSP only) |
| Baseline-publish job (MSP managing tenant) | Azure RBAC | Reader | The publish job itself | Read the status of its own earlier runs | Publish cadence | Yes (MSP only) |
| Baseline-publish job (MSP managing tenant) | Azure RBAC | AcrPull | Your container registry | Pull its own image | MSP publication | Yes (MSP only) |
| Access-request broker | Azure RBAC | Storage Table Data Contributor | The access-request storage account (shared keys disabled) | Store access requests | Access requests | Yes (RFA option) |
| Access-request broker | Azure RBAC | AcrPull | Your container registry | Pull the broker image | Access requests | Yes (RFA option) |
| Access-request broker | Exchange RBAC for Applications | Application Mail.Send | The one sender mailbox scope | Mail access-request decisions | RFA mail | Yes |
| Manager sign-in app registration | Graph delegated | openid, profile, email, offline_access, User.Read (admin-consented) | Signed-in user only | Sign the administrator in | Sign-in | No |
| Manager sign-in app registration | Delegated scope (MCP option) | mcp.access (Azure CLI pre-authorised) | Signed-in user, bounded by the Manager role | MCP clients call the Manager as the user | MCP endpoint | Yes (MCP, Pro) |
| PIM Activator app registration | Graph delegated | PrivilegedAccess.ReadWrite.AzureADGroup, Group.Read.All, User.Read, RoleManagement.Read.Directory, RoleManagement.ReadWrite.Directory, AdministrativeUnit.Read.All, Application.Read.All; Azure Service Management user_impersonation | Signed-in user only -- bounded by that user's own eligibility | Users activate and deactivate their OWN eligible groups and roles | Activation from the extension | Yes (Activator option); tenant-wide admin consent by default |
| Deploy app registration (optional) | Azure RBAC | Owner (optional: Network Contributor on a hub VNet) | The hosting subscription | Unattended deploys (resources and role assignments) | Unattended deploys | Yes |
| Deploy app registration (optional) | Graph application | Directory.Read.All, AppRoleAssignment.ReadWrite.All, Application.Read.All, Group.Create, GroupMember.ReadWrite.All, DelegatedPermissionGrant.ReadWrite.All, RoleManagement.ReadWrite.Directory | Tenant | Grant the runtime identities and create the product's groups without a person | Unattended deploys | Yes (-GrantGraph) |
| Deploy app registration (optional) | Key Vault RBAC | Key Vault Reader on the MSP signing key (not granted when it already holds Key Vault Crypto User, Key Vault Crypto Officer or Key Vault Administrator there); may self-grant Key Vault Secrets Officer on the vault it writes | One key / one vault | Read the signing key's public part; write the SMTP secret | MSP build, SMTP setup | Yes |
| Engine app registration (classic path) | Graph application | The engine permission set above | Tenant | Engine identity where managed identity is not used | That install type | Yes |
| Engine app registration (classic path) | Exchange | Exchange.ManageAsApp (standing) + Exchange Administrator activated time-bound through PIM | Tenant | Mail sender setup by the engine identity | That mail setup path | Yes (-IncludeExchange) |
| Engine app registration (classic path) | SQL | db_datareader, db_datawriter, db_ddladmin (db_owner and dbmanager are not given; one from an earlier version stays until a person removes it) | The PIM database | Engine store access | That install type | Yes |
| Engine app registration (classic path) | Azure RBAC | User Access Administrator (optional); Storage Blob Data Contributor (legacy MSP host publisher) | Tenant root; bundle storage account | Azure delegation; legacy bundle publish | Those options | Yes |
| Setup admin app (mail setup, optional) | Exchange + Entra role | Exchange.ManageAsApp (standing), RoleManagement.ReadWrite.Directory, Exchange Administrator activated time-bound through PIM (default 4 h) | Tenant | Create the shared mailbox and its scoped send right without a person | Unattended mail setup | Yes (browser sign-in needs none of these) |
| Person running the setup scripts | Graph delegated + Azure | AppRoleAssignment.ReadWrite.All, Application.Read.All, RoleManagement.ReadWrite.Directory for the directory role (Grant-PimEnginePermissions); Azure user_impersonation | Signed-in person only | Grant the engine its missing rights | That script | n/a (chapter 11 lists rights per script) |
| Hybrid worker VM identity | Graph application | Group.Read.All, User.Read.All, PrivilegedAssignmentSchedule.Read.AzureADGroup; Mail.Send (tenant-wide) only when you deploy or grant the worker with -GrantMailSend (off by default) | Tenant | Read which admins need AD accounts | Hybrid AD | Yes (hybrid worker) |
| Hybrid worker VM identity | SQL | Role pim_hybrid (read settings and definitions; write its own results and its audit records; no schema right) | The PIM database | Read settings and definitions; record results | Hybrid AD | Yes |
| Hybrid worker gMSA (AD) | AD delegation | Create/modify groups in the groups OU; create users + full control on users in the admin-accounts OU; optional: AdminSDHolder member write (tier 0) | The OUs you name | Create and maintain admin accounts and groups on-premises | Hybrid AD | Yes |
| Hybrid worker server gMSA (AD) | AD / GPO | Local Administrators on servers in the server OU (Restricted Groups GPO) | The server OU you name | Just-in-time server admin access | Server JIT | Yes |
| Invardia Support app (read-only database access, every level) | SQL + Entra | Its own database user, created from the application's client id, in the read role pim_support_read only (SELECT on the product schemas). It is never made a member of grp-pim-sql-admins (also not during an install), and it is a database owner only at level Setup, while a support session is open or a support ticket is active (closed after 8 hours at the latest; opened again while a ticket is active). It stays until you switch the Support app off or run Grant-PimSupportAccess.ps1 -Remove | The PIM database (read only) | Read the store when you ask for support | Assisted setup and support | Yes (your choice: only when you name a Support app) |
| Invardia Support app (installation documentation) | Azure RBAC | Storage Blob Data Reader on the one container asbuilt, and a custom role that only starts the installation documentation job and reads its executions | The asbuilt container; the installation documentation job | Read the installation documentation PDF for a support case | Installation documentation for support | Yes (your choice) |
| Invardia Support app (setup level: database admin access) | SQL | db_owner on the same database user, only at level Setup, while a support session is open or a support ticket is active (closed after 8 hours at the latest; opened again while a ticket is active), given and taken back through signed procedures in the database by the installation's support SQL access job; never made a member of grp-pim-sql-admins (also not during an install). The close takes back everything that was given -- the database role, and a SQL admin group membership if one is found -- and reads it back. Every grant and removal is recorded. At Read only and troubleshoot level never | The PIM database | Install and repair on your behalf (create database users, apply the schema) | Assisted setup and repair | Yes (your choice) |
| Invardia Support app (tenant rights) | Graph + Azure RBAC | Granted by Invardia's own setup script, not by PIM Manager -- see chapter 5 | As listed there | Vendor setup and support | Assisted setup / support | Yes (your choice) |

<a id="data"></a>
## 4. Data

### Data read from your tenant
- Users (names, UPN, mail, enabled state, last sign-in time), groups, owners and members, Entra roles and PIM schedules and policies, administrative units, domains, subscribed SKUs, applications and service principals, access reviews.
- Azure management groups, subscriptions, role definitions, role assignments and PIM-for-Azure schedules (Azure Resource Graph).
- Intune and Defender XDR role definitions and assignments; Power BI workspaces (when those workloads are managed).
- Authentication methods of the admin accounts it manages (to issue a Temporary Access Pass).
- On-premises AD users and groups (hybrid worker only).
- **Not read:** sign-in logs, audit logs, risky users, Conditional Access policies, mailbox content, files.

### Data stored (your Azure SQL database, in your subscription)
- Desired state and definitions (admins, groups, roles, departments, workloads) -- includes admin names, UPNs and manager e-mail addresses.
- Settings, a tenant cache of what was read, the managed-object ledger (what the engine owns).
- The change queue and approvals.
- **Audit log** (`pim.AuditEvents`: who, what, before, after) and **commit journal** (`pim.CommitJournal`: before/after of every commit, initiator, approver) -- both append-only by trigger.
- Configuration backups and pre-commit snapshots.
- MSP managing tenants: a registry of managed tenants (app ids and certificate thumbprints only, secrets as Key Vault pointers).
- **Not stored:** TAP codes and generated passwords (shown once, never written). Callers of the access request API sign in with Microsoft Entra application tokens that carry an app role; no API key or shared secret is issued or stored. The SMTP relay password is in Key Vault, not SQL; the emergency passphrase is kept only as a salted, slow hash (PBKDF2-SHA256).

### Retention
- `AuditRetentionMonths` -- default 0 = keep forever; when set, 13 to 1200 months (1-12 refused); a daily job purges and the purge itself is audited.
- Configuration backups -- `ConfigBackupRetentionDays` default 90 (1-3650); pinned and newest kept.
- Pre-commit snapshots -- 10 per entity. Job run history -- 10 per job.
- Commit journal, applied-commit log and change queue -- kept; the audit retention does not purge them, and the commit journal is append-only.
- Log Analytics keeps the workspace default retention (30 days) unless you change it; the SQL audit in it is kept 90 days.

### Data sent to Invardia
All outbound, HTTPS, to invardia.com. Nothing is sent about users, groups or roles by design; the exact fields are below.
- **Invardia support link** (sends PIM Manager's health and run results to Invardia support, so support can see problems and updates can roll out; job name `uplink`; run reports and a heartbeat every hour; feature gate `telemetry.uplink`). **Pro:** on by default. **Community:** only when you chose to connect the installation to Invardia; a Community installation that is not connected sends no status report, no licence request and no error report. Switch it off in Settings > Features & edition; switching off sends one final opt-out record and then nothing. A report carries the tenant id, the host name, exact counts and redacted error text: the redaction removes tokens, keys, SAS signatures and PEM blocks, and also e-mail addresses, UPNs and object names. The heartbeat (hourly) also carries the environment name your administrators gave the installation (the name shown in the Manager header) and the guard mode (`normal`, or `strict` with its end time).
- **Licence request** (gate `licence.autoRequest`; Pro: on by default; Community: only when connected), when no Pro licence is valid or yours ends soon: product, version, tenant id, install id, current licence id and expiry. No contact details. When a licence is installed, the request also proves it: it sends the SHA-256 of the installed licence file and, with an install key, the key in a request header, so only the installation that holds the licence can ask for its renewal.
- **Install-key claim and update manifest** (gate `updates.invardia`): Pro claims its install key and pulls the signed release for its tenant (product, tenant id, licence); Community requests the signed public release, and the request carries no install key, licence or tenant id.
- **Install tracking** (only when an install is started from an Invardia install token): the step names and outcomes.
- Licence validation itself is offline: a signature check with no network call.

### Encryption and residency
- **At rest:** Azure SQL Transparent Data Encryption with service-managed keys. Key Vault for secrets.
- **In transit:** HTTPS to every API; SQL connections with Encrypt=True and certificate validation. Setup sets the SQL server's minimum TLS version to 1.2.
- **Residency:** every resource is created in your subscription in the region you choose. The installer's region list is West Europe, Sweden Central and Denmark East. Invardia receives only the Invardia support link fields above.

### Deletion on uninstall
See chapter 10. Your SQL database (and so all stored data) remains until you delete the resource group or the database.

**Invardia support link -- exact fields**

| Record | Fields | Mode |
|---|---|---|
| Every record | Schema, Kind, Product (pim-manager), Version, Ring, LastSeenUtc | Pro; Community when connected |
| Heartbeat (every hour) | Edition (community / pro / trial), Hosting (container), RuntimeIdentity (managed identity / certificate), LicenceState | Pro; Community when connected |
| Run report (per job, per cycle) | Job name, Outcome, DurationMs, ErrorClass, run count | Pro; Community when connected |
| Guard record | GuardId, GuardOutcome, Severity, Area, Job, measured and threshold numbers, HeldCount, TripCount, FirstSeenUtc | Pro; Community when connected |
| Every report also carries | ClaimedTenantId, Host, ErrorText (redacted, up to 8000 characters), raw counts; guard ActionText (500 characters) and Link | Pro; Community when connected |
| Opt-out | One final optout record, then nothing | Pro; Community when connected |

<a id="vendor-access"></a>
## 5. Access by the vendor

You decide whether the **Invardia Support app** exists in your tenant, at which level, and for how long. **When you name it to the installation, it gets one standing right on the PIM database: a read-only user** (next section). Admin rights on the database (db_owner on its own database user) exist only under your setup consent (troubleshoot is read only), while a support session is open or a support ticket is active (closed after 8 hours at the latest; opened again while a ticket is active). It is never a member of the SQL admin group, also not during an install, and the close of this access takes back everything that was given.

### Database access (when a Support app is named)
- **What:** the Support app has its own database user in the PIM database, in the read role **pim_support_read** (read access to the product's own tables, nothing else). The user is created from the application's client id; no directory lookup is involved. It is **never** made a member of the SQL admin group (`grp-pim-sql-admins`), and it is a database owner only as the next point describes.
- **Database admin access (setup level only):** At level Setup, an open support session or an active support ticket makes the Support app database admin. PIM Manager closes this access after 8 hours at the latest. While a ticket is active, it opens the access again by itself at its next check. A ticket is active until 24 hours after its last change; a message from us counts too. The access (db_owner on the same database user) is given and taken back through signed procedures in the database, run by the installation's support SQL access job. **The close takes back everything that was given:** the database role, and -- should the Support app be found a member of the SQL admin group -- that membership too, read back afterwards; a close that cannot prove this is reported as not done. PIM Manager removes any support access whose end has passed. Every grant and removal is recorded. The levels Read only and Troubleshoot can only read: they never give admin rights.
- **What it reaches:** the one PIM database -- the desired state, settings, audit log and run history described in chapter 4, read only, except while the database admin access above is open. It does not reach other databases, and it is not a right in Entra ID or Azure. At a private installation, support reads through a separate identity of your own installation: it can only read, and it runs inside your network.
- **When it is given:** by the installation, at every support level, when you name a Support app (`Grant-PimSupportAccess.ps1`). With no Support app named, nothing is created.
- **How it is checked:** the end-of-install check has a line for it. It says "in place" only when it read a database user with the Support app's id in pim_support_read from the database; the same user also in db_owner is a warning, never "in place"; otherwise it says it could not be checked, or that it is not in place, with the next step.
- **How you end it:** switch the Support app off or delete it in Entra ID (the access ends at once, because the database user can no longer get a token), or run `Grant-PimSupportAccess.ps1 -Remove` (drops the database user).
- **Installations made before this:** an earlier version gave the Support app a standing db_owner and a membership of the SQL admin group. A new run of `Grant-PimSupportAccess.ps1` does not add them again and says when they are still there; `-Remove` takes them back, and the next close of a support session takes such a membership back too. A standing db_owner an earlier version left stays until a person asks for its removal: PIM Manager takes no right away by itself. Then the installation's database job removes it, never while a support session is open; the removal is read back and recorded.
- **What this means for you:** the Support app reads the PIM database while the app is enabled and its database user exists, and changes it only while the database admin access above is open, under your setup consent. Its sign-ins are in your Entra sign-in log, its changes in Entra ID and Azure in your Entra audit log and Azure Activity Log, and its database statements in the SQL audit in your Log Analytics workspace.

### What the Support app can do
The app's tenant rights are created by Invardia's own setup script (published at invardia.com/support), not by PIM Manager. In that script:
- **Troubleshoot level:** read-only Graph (directory, applications, users, groups, roles, PIM policies and schedules, access reviews); Azure Reader and Log Analytics Reader on the resource groups or subscriptions you name; Key Vault Reader (no secret values). At both levels the app is the owner of itself and holds Application.ReadWrite.OwnedBy, so a renewal you approve can add its next secret; every credential change is in your Entra audit log.
- **Setup level:** adds Application.ReadWrite.All, AppRoleAssignment.ReadWrite.All, DelegatedPermissionGrant.ReadWrite.All, Group.Create, GroupMember.ReadWrite.All and RoleManagement.ReadWrite.Directory in Graph, and Contributor + User Access Administrator on the subscriptions you name (at the tenant root only if you choose it), Key Vault Secrets Officer on the product vaults, and Network Contributor on a hub VNet you name. **Setup level is tier-0 equivalent** -- grant it for an install or repair, then lower it.
- PIM Manager's own grant script (`Grant-PimSupportAccess.ps1`) gives, at every level, the read-only database user described above -- and nothing in Entra ID: no group membership, no ownership of the product's app registrations or groups.
- **Installation documentation (level `asbuilt`, also part of troubleshoot and setup):** the Support app may start the one installation documentation job and read its executions, and may read the one storage container `asbuilt` -- nothing else. The job writes a PDF describing the installation's configuration (no secrets, people, user names or object ids) to that container. The storage account accepts only Entra tokens (shared-key access and public blob access are off), so the PDF is **readable only by the Support app's identity after you grant it**, and it is **deleted after 24 hours**. Your admins download the same PDF from PIM Manager without any of this.

### Security changes to an existing installation
- Security changes to an installation that is already running (for example tightening database rights or turning on SQL auditing) arrive as **signed updates**: the updater applies them in every installation, reads them back and reports the result. Every update is signed and approved by Invardia before it reaches your installation.

### Credential and conditions
- The Support app uses a **client secret** (this is the only identity in the product allowed one, and only for setup and support, never for the runtime). You create it with Invardia's setup script in your own tenant, with the lifetime you choose (1 to 730 days, 90 if you do not choose); it is shown to you once and you upload it yourself in Invardia's customer portal. A new secret replaces the old one, so only one is live. You choose in the portal how it is renewed; the default is Approval required.
- Invardia's support tooling checks that the token's tenant and app match your environment, and stops when you have disabled the environment in the portal.
- A Conditional Access policy (the IP lock) restricts the app to Invardia's support address. The setup script creates it switched off; you switch it on. It needs Microsoft Entra Workload ID Premium licences.

### How you remove it
1. `Grant-PimSupportAccess.ps1 -Remove` -- takes back the SQL user, a membership of the SQL admin group or ownerships an earlier version gave, and the installation documentation job and container access.
2. Invardia's `New-InvardiaSupportApp.ps1 -Action Disable` (sign-in blocked, grants kept) or `-Action Remove` (deletes the app, its Azure roles and the Conditional Access policy).
3. Or simply delete the app registration / service principal in Entra ID.

### Audit trail
- What the Support app does is visible in **your** Entra sign-in and audit logs and the Azure Activity Log.
- Statements the Support app runs against the database are recorded by the SQL audit in your Log Analytics workspace, outside the database; PIM Manager's own audit trail records changes made through PIM Manager. The Review active assignments page shows the Support app's own assignments.

<a id="supply-chain"></a>
## 6. Supply chain

### How code reaches your environment
- Every update **builds the product from source inside your own container registry** and rolls the Manager and jobs. No pre-built vendor image is pulled. The updater does this on its schedule; an installation that turns it off updates by command (below).
- **The signed Invardia release is the only update source.** An updater that is set to anything else refuses: nothing is fetched and nothing changes.
- **Checked before anything is built:** the update manifest is signed (RS256, RSA 4096) and verified against a public key embedded in the product -- never fetched at run time. It must be for this product and your ring, and name a version, a SHA-256, a size and a sequence number (replays are refused). The download must be HTTPS; the archive's SHA-256 and size are checked before unpacking, and the version inside must match the manifest.
- **Checked after the build, before any app or job is updated:** the database schema is brought up to date, and a release that would change the default PIM policies is refused until you accept it. When one of the two fails, no app or job is updated.
- **Checked after the update:** the Manager's health is checked first, and a failed check puts the previous version back. Then the jobs and the other apps are updated, and each one is read back on the new version; the updater updates itself last. The update counts as finished only when every app and job runs the new version.
- **No storage token in the updater:** Pro installations fetch the source archive from invardia.com, Community installations from the public GitHub release, for the version their signed manifest names. The container registry's admin user is off.
- **Updating by command:** `Update-PimCommunity.ps1 -Apply` reads the same signed release and checks it the same way, downloads the archive, checks its SHA-256 and size, and deploys it with the parameters your last deploy saved. Without `-Apply` it shows the version it would move to and the deploy plan. The deploy upgrades the database first, runs a health check and rolls PIM Manager back when the check fails.
- **Licences:** signed (RSA-SHA256) and verified offline against embedded public certificates, both before storing and after reading back.

### Rings, who releases, and your control
- Rings 0-3: **0** development, **1** test, **2** early customers, **3** broad. Ring 2 is never advanced automatically.
- **Every release is signed.** Microsoft's security updates of the base images go out under a standing approval: to all update rings at once, after Invardia has tested them. At an installation with an install key, the image-update job checks for them every 15 minutes, builds the code you already run on the new base image in your own registry, checks every app and job on it, and puts the previous image back when a check fails. Running jobs finish first. An installation without an install key gets them with its nightly update. Code releases update on the nightly schedule.
- A release is built only from a tagged source version and published by a dedicated publisher identity. Each release carries a fingerprint of the engine code and says whether the engine changed since the previous release.
- **Release control:** Invardia refuses a ring 2 or ring 3 release, or an early wave, of a version that has not been marked APPROVED (with a reason, audited, append-only). A wave serves a version to named installations inside a ring only after that version was released to a lower ring; stopping a wave never moves an installation back. After a release that changed engine code, installations that report to Invardia report more often for the first hours, and each release collects evidence (guard trips, the engine's own changes, run results) for the release decision. Rings 0 and 1 are never held. A publish whose answer is lost (a server error) is read back before anything is retried, so a release is never published twice.
- **Strict mode after an engine change:** For 24 hours after an update that changed engine code, PIM Manager warns a SuperAdmin to check that its changes are what they expect. The limits stay as you set them. See chapter 7.
- **Invardia holds the update-signing key.** Your controls: the update hold keeps the environment at its version (only Microsoft's security updates of the base images, and an urgent update that Invardia's management orders, go past it); an older version is refused unless the signed release marks the rollback or you allow it on your update job; a minimum-from version prevents skipping a required step; updates run on a schedule you can change (default 03:00 UTC daily); the update job can be removed for fully manual updates.

### Source availability
- The source is published in a public GitHub repository (linked from invardia.com), so the code you run can be read and compared with what is built. The Community edition is licensed under the PolyForm Shield License 1.0.0 (free to use and change, not to build a competing product); Pro is delivered in the Pro package under a commercial licence and is not in the public repository.

### Dependency policy
- **No PowerShell modules** at runtime: the engine, Manager, updater and the published setup scripts use REST and .NET only, with browser sign-in.
- The container base images are pinned by digest; the container runs as a non-root user.
- The NuGet packages (Microsoft.Data.SqlClient, PDFsharp-MigraDoc and System.Security.Cryptography.Pkcs, with their dependencies) are restored at image build in locked mode, pinned by version and content hash; nothing is downloaded from NuGet at runtime. The vendored Microsoft.IdentityModel files are checked by SHA-256 before they load.
- Exceptions, outside the runtime: the hybrid worker for on-premises AD uses the Windows ActiveDirectory and GroupPolicy modules (RSAT) on its worker VM (an Azure VM the setup builds, domain-joined, in its own VNet peered to your domain controllers); some local-only operator modes of the Manager can use Microsoft Graph / Az modules when already installed.

<a id="change-control"></a>
## 7. Change control and audit

### Every change is staged, then committed
- Changes made in the Manager are **staged** and only reach the tenant when **committed**. The engine applies only what is defined in the database: an object the product does not own is reported, never removed (the managed-object ledger). An unreadable ledger prunes nothing.
- **Commit journal:** every commit records before and after, who initiated it and who approved it, in the same transaction as the change -- if the journal row fails, the change fails. Append-only by trigger.
- **Undo:** a commit can be undone by planning its inverse and committing it through the same gates (SuperAdmin: any commit; Admin: their own).
- **Backup and restore:** a snapshot before every apply; configuration backups on a schedule; an environment backup can be imported with a plan first and the engine paused, never overwriting what exists.

### Approvals
- **Second approver (off by default):** on Pending changes, a SuperAdmin can require that a different administrator commits each sensitive change, or every change. **Maker/checker** (every edition, Community included; off by default): when it is on, changes classified as sensitive (privileged roles, Tier 0/1, guests, offboarding) need a second administrator to approve them, and the person who asks cannot approve. An installation that had allowed self-approval in an earlier version keeps it for these staged changes until the setting below is saved.
- **A second person must approve (one setting, off by default):** one person can approve alone by default, and the audit says so. With the setting on, the person who asks can never approve. Switching it off again needs another SuperAdmin, unless there has been only one for 72 hours. If the setting cannot be read, a second person is needed. An installation that had switched self-approval off in an earlier version keeps asking for a second person. Whatever the setting says, a sponsor never approves an account delete that the sponsor proposed, and an application never approves anything.
- **The break-glass list:** a SuperAdmin changes it with a reason. Every change is in the audit and is mailed to every SuperAdmin; the Manager shows it when that mail was not sent. If you switch on **A second person must approve**, another SuperAdmin approves the change first.
- **The list of applications that may use the API:** the same rules as the break-glass list. An application can never add itself.
- **Two SuperAdmins are good advice**, so that someone can step in. One is enough to run PIM Manager.

### Guards (always on)
- Never disable accounts when the desired admin set is empty or could not be read; account disable is opt-in.
- **Limits are counts.** No guard uses a share of a list or of the scanned accounts. Five guards have a limit that a SuperAdmin sets on the Guards page, inside a fixed range: the commit removal check (default 25 rows of one list in one commit; range 5 to 200), the removal budget (default 5 removals per scope per run; range 1 to 25), the mass-disable breaker (default 3 accounts per run; range 1 to 25), the bulk revoke (default 5 assignments in one batch; range 1 to 25) and account deletes (default 5 per run; range 1 to 25). The removal budget is one number for every way the engine removes: removals in a list, a prune, a reconcile, offboarding, group deletion, a queued group delete and a retraction on a managed tenant. A stored value that is not a whole number inside its range is ignored and the default applies. If the stored limits cannot be read, the lowest number of each range applies until they can be read. If the server settings that can lower a limit cannot be read, the removal budget and the mass-disable breaker let nothing through until they can be read. An environment setting can lower a limit and can never raise it. No guard can be switched off.
- **Commit removal check:** a commit that takes more rows than the limit out of one list, or keeps none of the rows the list has now (also when new rows are added in the same commit), or would leave 2 rows or fewer of a list that has more than 5 rows, is not saved until a SuperAdmin approves exactly those rows in the commit dialog, with a reason. The server decides who may approve; an Admin cannot.
- **Removal budget per scope:** a run that would remove more than the limit removes nothing in that scope and holds the list. A SuperAdmin approves the exact list when it is committed (the run then applies exactly those items, each once, whatever their number), or releases a list a run already holds. Deleting groups goes through the same approval. Anything that is not in the approved list is still held; an approval ends by itself after 48 hours.
- **Mass-disable breaker:** a run that would disable more accounts than the limit disables none and holds the list; a SuperAdmin releases exactly that list of accounts for one run.
- An approval or a release is given only by a SuperAdmin of the tenant signed in to the Manager, is bound to the exact list (a changed list is held again), needs a reason and is audited (who, when, why and every item). A release lasts one run or at most 24 hours. Approvals, releases, held lists and limits are never restored from a configuration backup and never copied by an environment import or a settings copy, so a used or revoked approval cannot come back; a record whose own times do not add up (no start time, a start in the future, an end later than its lifetime allows) counts as ended. The break-glass exclusion, account deletion by a prune or reconcile, shared workload assignments, objects the product does not own and the last Manager SuperAdmin are locked: they have no limit and can never be approved, exempted or released.
- **Account deletion -- one operator-controlled path.** The product never deletes an account it does not manage, and a prune or reconcile never deletes anything: an undefined account is only reported. The only delete is an operator's **Delete account** on a PIM-managed admin account (a SuperAdmin, an Admin, or a delegated operator for admins at or below its level, typing DELETE; that confirmation is the approval). The engine then deletes it once -- sessions revoked first, never a break-glass account, never an enabled account the disable circuit breaker did not allow, at most 5 per run by default, and on a managed tenant an admin account that comes from the managing tenant is only disabled, until a signed-in SuperAdmin of the managing tenant approves the delete of exactly that one account (typing DELETE, with a reason); the managed tenant then deletes at most one such account per run, and never an account that was there before PIM Manager. Entra keeps a deleted user restorable for 30 days. Turn the path off per environment with `PIM_ADMIN_ACCOUNT_DELETE=0`.
- **Strict mode after an engine change.** For 24 hours after an update that changed engine code, PIM Manager warns a SuperAdmin to check that its changes are what they expect. The limits stay as you set them. The header shows "Guard mode: Strict" to SuperAdmins, and the Guards page shows when the 24 hours end. A SuperAdmin can end it early with a reason, which is audited. On the first version that brings Strict to an installation, it only records the engine fingerprint, so the switch itself never starts it.
- Every guard trip is mailed, audited and reported. Every mail subject names the environment and, when it matters, a severity word: `[<Environment>] Failed | Warning | Action needed: <what happened> [<ticket>] [PIM Manager]`, at most 120 characters.
- **Break-glass accounts** in Settings are never removed, disabled or revoked; if the list cannot be read, every account is treated as protected.
- The engine has a dry-run (-WhatIf) mode; scheduled jobs can be paused one by one or all at once.

### Manager roles
- None, Reader, Delegated, Admin, SuperAdmin. Hosted with no authenticated principal = no access (401). The access model refuses to be left without a SuperAdmin.

### Audit
- `pim.AuditEvents` records actor, source, action, target, before, after and dry-run flag; append-only by trigger; purged only by the retention job (minimum 13 months; default keep forever).
- Logs of the Container Apps go to the Log Analytics workspace in your subscription.
- **SQL auditing** is on: the SQL server sends its security audit events to the installation's own Log Analytics workspace, kept 90 days, so every sign-in and every schema, permission and role change by any identity -- including the Invardia Support app -- can be reviewed there.
- Among the components, only the updater holds a schema right; every schema change and every direct SQL statement, by any identity, is recorded by the SQL audit in your workspace, outside the database.

<a id="threat-model"></a>
## 8. Threat model and hardening

The top risks for a privileged-access product and the controls that answer each one. Every control below is part of the design: it is built into the product, applied by setup and kept in place by every update, so no customer has to configure it. What a part does not hold is said for a new installation: a right that an earlier version gave stays until a person removes it, because PIM Manager takes no right away by itself. The checklist after it lists what you can add in your own tenant.

**Threats and controls**

| Threat | Controls | Hardening by design |
|---|---|---|
| Privilege escalation through the engine identity (it can assign any directory role and grant any app permission) | Managed identity (no stored credential); the Manager holds no Graph permission; engine applies only DB-defined objects; guards; break-glass protection; every change audited and journaled | The most privileged directory roles (Global Administrator, Privileged Role Administrator) are refused as engine targets; treat and monitor the engine as tier 0 (checklist item 9) |
| Compromised Manager administrator | Entra sign-in with app assignment required, no guests by default; roles Reader/Admin/SuperAdmin; Microsoft's built-in sign-in (the sign-in front is retired) with no client secret and an 8 h fixed session; every request to the Manager carries the user's verified, signed ID token; security headers (CSP, HSTS, frame-ancestors none, nosniff, same-origin referrer); staged commits; guards with limits that a SuperAdmin sets (for 24 h after an engine change, a SuperAdmin is warned to check the changes); audit and journal; undo | MFA through your Conditional Access on the sign-in app. Optional: a second approver for sensitive changes (off by default, checklist item 4) |
| Update tampering | Invardia channel: signed manifest, embedded key, hash + size + version + ring + replay checks; builds in your registry; HOLD; no automatic ring-2 advance | Every update signature-checked -- the signed manifest, then the archive's SHA-256 and size; the hybrid worker's download too |
| Script tampering (a privileged person runs a modified setup script) | Scripts are single self-contained files with a published SHA256SUMS.txt; no pipe-to-execute in the product; no second-stage code download | The shown command keeps a SHA-256 verify step for whoever checks; download and run stay two lines |
| Vendor (Invardia) access misuse or compromise | The Support app is yours to create, lower, switch off and remove; a secret lifetime you choose; tenant and app checks in Invardia's support tooling | Support levels are scoped; the IP lock (Conditional Access) restricts the app to Invardia's support address when you switch it on; its sign-ins and changes are in your Entra and Azure logs, its database statements in the SQL audit |
| Tampering with the audit trail | Append-only triggers on the audit log and journal; retention minimum 13 months | Among the components, only the updater holds a schema right; every schema change is in the SQL audit, outside the database |
| Lateral movement between product identities | Separate identities per component; one database user per component; the image-pull identity has no database access; the only identity PIM Manager keeps in the SQL admin group is the database job's (people just-in-time); the web app has no db_ddladmin and no right on the engine job (it wakes the engine through the wake queue); publish job without fixed SQL roles | At a new installation each component holds only its own custom role and the updater is not in the SQL admin group; what an earlier version gave stays until a person removes it; no engine secret reaches the Manager |
| Data leaving the tenant | No directory data in the Invardia support link by design; a Community installation that is not connected sends no report; status reports can be switched off | Names and UPNs are removed from error text before it leaves; the licence request sends only what licensing needs |
| Network exposure | Manager created closed until Entra sign-in is verified; workers have no ingress; Entra-only SQL; private options | Private networking is a setup option; setup sets SQL minimum TLS 1.2 and keeps the install in the regions you choose |
| Secrets at rest | Managed identities everywhere at runtime; no sign-in secret (federated credential); no storage SAS in the updater; registry admin user off; Key Vault for secrets with purge protection on the product's own vaults; API keys hashed | The install key and licence token are held as secrets; the emergency passphrase is kept only as a salted, slow hash (PBKDF2-SHA256) in the PIM database, so the internet-facing Manager holds no Key Vault role |

**Hardening checklist you can apply**

| # | Action | Why |
|---|---|---|
| 1 | List your break-glass accounts in Settings (Get Started step) -- the list is empty until you do | The engine then never touches them |
| 2 | Require MFA and compliant devices for the Manager sign-in app with Conditional Access | The product does not enforce MFA itself |
| 3 | Keep the Manager's sign-in limited to named people and groups (assignment required) | The Manager verifies every request's signed token (Microsoft's built-in sign-in; the sign-in front is retired); assignment narrows who can get one |
| 4 | Optional, if you have at least two administrators: set Second approver to Sensitive on Pending changes, or switch on maker/checker or A second person must approve | A second person for sensitive changes. Off by default |
| 5 | Use the private network options: internal Container Apps environment and SQL private endpoint; or add IP allow-rules | Removes public exposure and the 'Allow Azure services' SQL rule |
| 6 | Keep the SQL server's minimum TLS version at 1.2, and set alerts on the SQL security audit table in your workspace | Setup creates the SQL server with a minimum TLS version of 1.2; SQL auditing is on (90 days) and the alerts are yours to choose |
| 7 | Keep User Access Administrator at the tenant root off unless you manage Azure RBAC with the product | Least privilege |
| 8 | Grant the Invardia Support app only when needed, at troubleshoot level, and remove it afterwards; switch on its IP lock (Conditional Access) | Least privilege |
| 9 | Monitor the engine and Manager managed identities with Entra workload identity alerts; treat them as tier 0 | They hold tier-0-equivalent rights |
| 10 | Set AuditRetentionMonths to your policy and Log Analytics retention to match | Defaults keep the audit forever and logs 30 days |
| 11 | Decide on the Invardia support link: a Community installation sends nothing unless you connect it; on Pro, switch status reports off (setting telemetry.uplink) if no error text may leave your tenant | Data leaving the tenant |
| 12 | Before running any setup script (optional, for whoever verifies): compare Get-FileHash with SHA256SUMS.txt and read it; the command PIM Manager shows stays two lines, download then run | The hash shows that the script is the published one |
| 13 | Use the update hold for change windows; review release notes before lifting it | You control when code changes |

<a id="compliance"></a>
## 9. Compliance mapping

How PIM Manager's controls can **support** your own controls. This is not a certification and does not make your organisation compliant; you remain responsible for your controls and their evidence.

**Mapping (supports the customer's control)**

| Framework | Control | How PIM Manager supports it |
|---|---|---|
| ISO/IEC 27001:2022 Annex A | 5.15 Access control / 5.18 Access rights | Desired-state delegation through groups and PIM, reviewed and applied consistently; drift reported |
| ISO/IEC 27001:2022 Annex A | 8.2 Privileged access rights | Dedicated admin accounts, eligible (just-in-time) roles, PIM policies with approval and duration |
| ISO/IEC 27001:2022 Annex A | 5.16 Identity management / 5.11 Return of assets (access) | Admin account lifecycle, auto-disable date, offboarding removes memberships and eligibilities |
| ISO/IEC 27001:2022 Annex A | 5.17 Authentication information | Temporary Access Pass onboarding; no passwords stored |
| ISO/IEC 27001:2022 Annex A | 8.15 Logging / 8.16 Monitoring | Append-only audit log and commit journal in your SQL; container logs in your workspace; guard alerts |
| ISO/IEC 27001:2022 Annex A | 8.32 Change management | Staged commits, optional second approver and maker/checker for sensitive changes, undo, snapshots, release rings and update hold |
| ISO/IEC 27001:2022 Annex A | 5.19-5.22 Supplier relationships | The Support app is under your control; its standing database right is listed in chapters 3 and 5; this pack |
| NIS2 (Article 21) | 21(2)(i) Access control policies and asset management | Least-privilege, just-in-time delegation managed as desired state |
| NIS2 (Article 21) | 21(2)(j) Multi-factor authentication | PIM policies can require MFA on activation; the Manager relies on your Conditional Access |
| NIS2 (Article 21) | 21(2)(d) Supply chain security | Builds from source in your registry; signed updates; ring control; this pack |
| NIS2 (Article 21) | 21(2)(f) Effectiveness assessment | Access reviews, drift and coverage reports, audit export |
| CIS Critical Security Controls v8 | 5.4 Restrict administrator privileges to dedicated admin accounts | Dedicated admin accounts per person |
| CIS Critical Security Controls v8 | 6.1-6.2 Establish access granting and revoking processes | Commit-based grant and revoke with audit |
| CIS Critical Security Controls v8 | 6.8 Define and maintain role-based access control | Role and department definitions applied by the engine |
| CIS Critical Security Controls v8 | 5.3 Disable dormant accounts | Inactivity sweep (guarded, opt-in disable) |
| CIS Critical Security Controls v8 | 8.2 Collect audit logs | Audit log and journal |

<a id="uninstall"></a>
## 10. Uninstall and exit

### Removing the product
- **Fastest complete removal of the Azure side:** delete the resource group the product was installed in. That removes the Container Apps, jobs, SQL server and database (all stored data), registry, Log Analytics workspace, Key Vault (soft-deleted for 90 days, then purged) and user-assigned identities.
- `Remove-PimContainerStack.ps1` removes only the container apps, jobs and Container Apps environment and their role assignments at subscription scope, and deliberately keeps SQL, registry, Key Vault, storage, network and identities -- use it to rebuild, not to exit.

### What remains after deleting the resource group (remove by hand)
- Role assignments made at the tenant root management group or on other subscriptions (Reader, optional User Access Administrator).
- App registrations: the Manager sign-in app, the access-request app, the engine and deploy app registrations (when created), the PIM Activator app.
- Groups: `grp-pim-sql-admins`, the Manager users group, the Power BI admin-API group.
- The mail sender's shared mailbox and its Exchange management scope and role assignment.
- The Invardia Support app (chapter 5).
- **Everything the engine created in your tenant on purpose:** admin accounts, PIM groups, administrative units, role eligibilities and assignments, PIM policies. These are your access model -- they keep working without the product. Remove or keep them as part of your exit plan; the Manager's reports and the managed-object ledger list them before you uninstall.
- On-premises: hybrid worker gMSAs, AD delegations and the server GPO.

### Exit
- Export your configuration (Settings > backups) before removal; it is JSON you keep.
- One uninstall script removes the installation and lists what remains for you to remove by hand.

<a id="scripts"></a>
## 11. Scripts

Scripts are run by highly privileged people, so they are listed here one by one with the rights needed and the changes made. Every published script is: listed in SHA256SUMS.txt; a shown command of two lines, download then run, with SHA256SUMS.txt published for whoever verifies (never pipe-to-execute); no second-stage downloads (one stated exception, the installation launcher, below); -WhatIf preview; a transcript; browser sign-in, no secrets in or out.

### How to run a script
PIM Manager shows every script command as two lines -- line 1 downloads the file from Invardia, line 2 runs it (more run lines only when a flow needs them); the documentation page is the link next to the command:
1. Download it: `Invoke-WebRequest https://invardia.com/support/pim/<Script>.ps1 -OutFile <Script>.ps1`
2. Run it, with `-WhatIf` (or `-PlanOnly` where the table says so) first: `.\<Script>.ps1 -WhatIf`

Optional, for whoever verifies before running (never part of the shown command): compare `Get-FileHash .\<Script>.ps1 -Algorithm SHA256` with the line in `SHA256SUMS.txt` published next to it, and Read it -- each script is one self-contained file; the source is also in the public repository.

### Facts that hold for every published script
- **Listed in SHA256SUMS.txt**, published next to the scripts.
- **No PowerShell modules**; REST and .NET only; browser sign-in (no device code).
- **No pipe-to-execute** anywhere in the product; scripts do not download and run further code -- with one stated exception: Start-PimManagerInstall.ps1, whose job is to download the PIM Manager release into a new folder (Community: the public release on GitHub; Pro and trial: from invardia.com, after your sign-in), compare its SHA-256 with the one Invardia signed for that version, and run the installer of that release. When there is no signed answer, or it does not match, nothing is installed.
- **A transcript** of every run is written; some scripts also write a result file with -OutFile.
- Every script has its documentation page and an entry in the documentation manifest.

**Published support scripts (invardia.com/support/pim/)**

| Script | Purpose | Rights needed to run it | Changes it makes | Preview |
|---|---|---|---|---|
| Start-PimManagerInstall.ps1 | Install PIM Manager with one command: download the public release into a new folder, compare its SHA-256 with the one the release publishes, and run its guided installer (Install-PimManager) with the same parameters | What Install-PimManager needs (below); the launcher itself reads only public release data and needs no sign-in | A new folder in the temp folder with the release, and a note with its path for -Resume; everything else is made by Install-PimManager (below) | -WhatIf (honoured; the release is unpacked in the temp folder and the installer runs with -WhatIf) |
| Grant-PimEnginePermissions.ps1 | Give the engine identity its missing Graph permissions, Azure roles and its Entra directory role (the command the Manager shows) | Global Administrator or Privileged Role Administrator (app permissions, the directory role); Owner or User Access Administrator at the scope (Azure roles) | Graph app-role assignments, Azure role assignments and the directory role Privileged Authentication Administrator for the engine, exactly as listed in the command; only roles and scopes on the product's allow-list | -PlanOnly (no -WhatIf) |
| Initialize-PimSqlAdminGroup.ps1 | Make grp-pim-sql-admins the SQL server's Entra admin with the product's identities as members | Privileged Role Administrator (role-assignable group) + Owner/Contributor on the SQL server | Creates the group; sets the SQL Entra admin on a new server (a server in use keeps its administrator unless a person asks with -ReplaceAdministrator); adds the SQL identity, any identity named on the command line and, when the group replaces an administrator, that administrator; never the updater (it has its own database user in the roles pim_updater + db_ddladmin; an installation made before 3.1.97 may also hold db_owner of the PIM database) and never the Invardia Support app (support works through its own database user) | -PlanOnly (no -WhatIf) |
| Initialize-PimWorkloadPrereqs.ps1 | Fix a workload prerequisite the product cannot fix itself (Power BI group, Fabric setting, Sentinel, Azure rights) | AppRoleAssignment.ReadWrite.All + Group.ReadWrite.All (delegated); Fabric administrator; User Access Administrator at the scope | Power BI security group + engine membership; Fabric tenant setting; engine Graph roles; optional Sentinel workspace (billed) and User Access Administrator; product settings | -WhatIf (honoured) |
| Initialize-PimMailSender.ps1 | Create the sender mailbox and its send right scoped to that one mailbox | Exchange Administrator or Global Administrator (browser); or the Support app (activates Exchange Administrator time-bound) | Shared mailbox; management scope; Application Mail.Send role assignment for the engine identity (PIM Manager's web app sends no mail); names a tenant-wide Graph Mail.Send and removes it only with -RemoveTenantWideSend; product settings | -WhatIf (honoured; changes nothing in Exchange) |
| Set-PimSmtpRelayPassword.ps1 | Store the SMTP relay password in the environment's Key Vault | Key Vault secret write (it can grant itself Key Vault Secrets Officer on that vault if you may) | Optional vault; the secret; Key Vault Secrets User on that one secret for the engine job's identity | -WhatIf (honoured) |
| Set-PimEmergencyPassphrase.ps1 | Set the emergency passphrase that unlocks the Manager's emergency override: only a salted, slow hash of it (PBKDF2-SHA256, 600000 iterations) is stored, in the PIM database; it works at once. -MigrateFromKeyVault moves a passphrase an earlier version kept in Key Vault, without asking for it | Member of the installation's SQL admin group; Reader on the Manager's resource group; with -MigrateFromKeyVault, Key Vault Secrets User on the old secret | The setting EmergencyPassphraseVerifier in the PIM database (replaced when it exists) and one audit event; an optional result file (never the passphrase, its hash or the check). No Key Vault write, no role assignment, no change to the Manager app | -WhatIf (honoured; asks for no passphrase) |
| Set-PimCustomerTrustCa.ps1 | Only with Invardia support, and off by default: set up (or with -Remove take off) your company's CA certificate for a firewall that inspects TLS. Public CA certificates only; a private key, a certificate that is not a CA or an expired one is refused before anything is written | Contributor on the PIM resource group; Key Vault Secrets Officer and Role Based Access Control Administrator (or User Access Administrator / Owner) on the installation's own Key Vault | The Key Vault secret customer-trust-ca (the checked certificates only); Key Vault Secrets User on that one secret for each PIM job identity that cannot read it yet (never the vault, never the web app's identity); on every PIM job a reference to it, a read-only folder and two settings; on the Manager web app the certificates as a value with the same folder and settings (its identity gets no Key Vault right). Every step read back; -Remove takes all of it off | -WhatIf (honoured) |
| Set-PimSqlTier.ps1 | Set the product SQL database to the product tier S3 (Standard, never Basic) with a 250 GB maximum size; a lower Standard tier only by your choice, kept with -Pin | SQL DB Contributor (or Contributor) on the SQL server | The database tier (Basic, S0, S1 or S2 -> S3; never lowered; a pinned database is reported, not changed, unless you name a tier), its maximum size (raised to 250 GB, never lowered) and, with -Pin, its pim-sql-tier-pin tag; nothing else | -WhatIf (honoured) |
| New-PimHubPrepareScript.ps1 | Private install: write the script the hub network owner runs (the hub side of the peering, optional rights for the deploy identity) | None to run it (it only writes a file); the hub owner who runs the written file needs Network Contributor on the hub VNet, and Owner or User Access Administrator there for the optional grants | This script: one local file (prepare-hub-<hub-vnet>.ps1). The written file, when the hub owner runs it: the hub-side peering, optionally Network Contributor on the hub VNet and Private DNS Zone Contributor on the DNS resource group for the deploy identity; it never deletes anything | -WhatIf (honoured) |
| Deploy-PimActivatorBackend.ps1 | Create or update the PIM Activator app registration | Application Administrator or Cloud Application Administrator (active); Privileged Role Administrator or Global Administrator for consent | App registration, service principal, redirect URIs, delegated permissions (chapter 3), tenant-wide admin consent (default on), group assignment | -WhatIf (honoured) |
| Publish-PimActivatorRemediation.ps1 | Build the Intune Remediation (detect + remediate) for the Activator and upload it | Intune Administrator (DeviceManagementScripts.ReadWrite.All, delegated) | Writes the two scripts locally; creates/updates an Intune remediation that runs as SYSTEM; assigns only to the group you name | -WhatIf (honoured) |
| Deploy-PimActivatorClient.ps1 | Install the Activator extension and settings on a machine without Intune | Local administrator (machine scope); none (user scope) | Browser policy registry keys (force-install list, allowed sources, extension settings); the browser then fetches the extension from its update URL | -WhatIf (honoured) |
| Initialize-PimHybridWorkerAd.ps1 | PIM for Active Directory: prepare AD for the hybrid worker (its gMSAs, their least-privilege OU rights, the servers GPO, the Azure VM's offline-join blob) | Domain Admins on a domain controller; Enterprise Admins only with -CreateKdsRootKey | gMSAs + their PermissionGroup / PrincipalsAllowedAccess groups; OU delegations to the PermissionGroup (AdminSDHolder only with -GrantProtectedGroupMembership); optional servers GPO; optional computer account + join blob; optional KDS root key. Modules: the approved GroupPolicy module and Add-KdsRootKey only | -WhatIf (honoured) |
| Install-PimHybridWorker.ps1 | PIM for Active Directory: install the hybrid worker on the worker machine (Azure VM or Azure Arc-enabled server): gMSAs, the PIM code for its ring, the scheduled tasks | SYSTEM / local administrator on the worker (normally through Azure run-command) | PowerShell 7; the gMSAs installed and tested; batch-logon right for them; C:\PIM locked down; six scheduled tasks; on Arc the gMSAs join 'Hybrid agent extension applications'. Modules: the approved in-box ScheduledTasks and CimCmdlets only | -WhatIf (prints the plan) |
| Deploy-PimHybridWorker.ps1 | PIM for Active Directory: deploy the hybrid worker end to end (Azure VM or Azure Arc-enabled server), step by step, and continue later with -Resume | Contributor (or Owner) for the worker's Azure resources; Privileged Role Administrator for the worker identity's Graph read roles; the Microsoft Entra admin of the PIM SQL server. The Active Directory step is printed for the AD administrator | The worker's network and VM (Azure) or nothing in Azure (Arc); the worker identity's Graph read roles and its database user; the install on the worker through run-command; a state file without secrets. One file: the worker's other scripts travel inside it, each checked against its SHA-256 before anything runs, and run from a private temp folder that is removed afterwards | Plan first (without -Apply nothing is changed) |
| Set-PimLicense.ps1 | Register an issued licence file in the environment's store (the two lines Settings > Licence shows); optionally store the install key or queue its claim | Member of the environment's SQL admin group, signed in through the browser (no command-line tool, no PowerShell module, no certificate, no secret) | The License setting in the product database (the signed document, verified before it is written and read back); with the install-key options the install key and its claim state; nothing in Entra or Azure | -WhatIf (honoured) |
| Grant-PimSupportSqlAccess.ps1 | For an installation made before the read-only support access only: gives the Invardia Support app the same read-only database user a new installation gives (chapter 5) | A member of the environment's SQL admin group (or Invardia support in the Support app's session) with SQL Server Contributor on the SQL server. Browser sign-in or the Support session; no command-line tool, no PowerShell module, no secret | The support access step: the Support app's database user in the read role pim_support_read only, the consent level and the signed procedures of the database admin access. No database owner role and no SQL admin group membership is given; one an earlier version gave is shown as a warning and left as found. For the run only: the firewall rule AllowSetupHost (removed again and read back), and -- only in the Support app's own session when the database refuses it -- the SQL server's administrator, put back exactly as it was read and read back, also after a failed step | -WhatIf (honoured; reads only, no database connection) |
| Invoke-PimSupportSqlAccessJob.ps1 | Give the Invardia Support app its read-only database user on an installation whose database is private (public network access off), from inside: a one-time job in the installation's own environment runs the support access step, the result is read back, and the job is removed; run once, by the customer | Contributor (or Owner) on the installation's resource group; optionally Log Analytics Reader on the environment's workspace to show the job's log lines. Browser sign-in or the Support session; no command-line tool, no PowerShell module, no secret | The Support app's database user in the read role pim_support_read only (never db_owner; with -SupportHours this run adds db_owner and takes it back by itself at its end, after 8 hours at the latest). For the run only: the one-time job, running as the identity the installation's own database setup job already uses -- removed again and read back, also after a failed step. It never gives any identity a role, a group membership or a permission, never opens a firewall rule or a network path, and never changes the SQL server or the installation's own jobs; when no existing identity can be used it stops and changes nothing | -WhatIf (honoured; reads only, creates no job) |
| Import-PimV1Data.ps1 | Move from PIM version 1: import its data folder (the CSV files and the naming conventions) into the installation, by key; check + preview by default, -Apply writes | A member of the environment's SQL admin group (or a database user that can read the store for the preview; the database owner role for -Apply); Reader on the subscription to find the installation; SQL Server Contributor on the SQL server only when this machine needs a temporary firewall rule. Browser sign-in or the Support session; no command-line tool, no PowerShell module, no secret | Only with -Apply: the rows the product database does not have yet, added by their key (never a delete; a conflicting row stops the run before anything is written unless the person chooses -OnKeyConflict), and settings from the folder that are still empty (the changed naming conventions). For the run only: a firewall rule for this machine's address when none allows it -- removed again and read back, also after a failed step. A private installation is never opened: the run stops and says to run it from inside the network. The naming conventions file is parsed first and refused when it holds commands | Preview by default (writes no data); -WhatIf (honoured; adds no firewall rule either) |

**Hybrid worker host scripts (invardia.com/support/hybrid-worker/; each has its page under invardia.com/docs/hybrid-worker/scripts/)**

| Script | Purpose | Rights needed to run it | Changes it makes | Preview |
|---|---|---|---|---|
| New-HybridWorkerHost.ps1 | Build the Azure side of the hybrid worker server: its own resource group, network, deny-all firewall and Windows virtual machine, without an outbound gateway. For a server of your own (Azure Arc) it checks the machine and builds nothing | Contributor on the worker's subscription; Network Contributor on every network it peers with; SQL Server Contributor on the SQL server. For an Arc server: Reader on the machine | The resource group, the network with its firewall rules (nothing may connect in), the peerings, the virtual machine without a public address, and one network rule on the SQL server; for a private database also the links to its DNS zone | -WhatIf |
| Set-HybridWorkerHostPeering.ps1 | Show, cut or restore the hybrid worker server's network reach, without deleting anything | Network Contributor on the worker's network and every network it is peered with; Reader to show | The access setting of each network peering, on both sides; on request the gateway setting towards your hub network | -WhatIf (-State Show only reads) |
| Set-HybridWorkerHostEgress.ps1 | Take the server's outbound gateway away, test the way out from the server and put everything back when the test fails; or only test the way out | Network Contributor and Virtual Machine Contributor on the worker's resource group | The subnet's way out, the server's network card (a public address on it is taken off), one stop and start of the server and a record on it; the outbound gateway and its address only when you ask for that | -WhatIf |
| Join-HybridWorkerHost.ps1 | Join the server to your Active Directory domain in two steps that people run with their own sign-in; no tool holds an Active Directory credential | Active Directory: the right to create computer accounts in the chosen OU (first step); local administrator on the server (second step) | The server's computer account, a one-time join file in your own folder (a secret until it is used: delete it afterwards), the server's domain join and a restart | -WhatIf |

**Installer and repository scripts a person runs**

| Script | Purpose | Rights needed to run it | Changes it makes | Preview |
|---|---|---|---|---|
| Install-PimManager.ps1 | The guided install (started by Start-PimManagerInstall.ps1 (the two install lines, from invardia.com in every edition), or run directly from the folder of a release that was checked); the answers are parameters (only the tenant and the subscription are needed), the wizard's answers file is optional; without a licence or an enrollment key it installs Community | Azure Owner, or Contributor + User Access Administrator, on the subscription; Entra Privileged Role Administrator or Global Administrator (active) for the directory steps | Everything in chapters 1-3 for the chosen options; licence; optional Support app access | -PreflightOnly (rights + plan check) |
| Invoke-PimDeployAll.ps1 | Full deploy: identities, infrastructure, schema, image, verify, rollback | As Install-PimManager | As above | Plan by default; -Apply to run |
| Confirm-PimInstall.ps1 | End-of-install check; also repairs some lines (access model, update job, root Reader, firewall rule) | Reader for the check; the repair's own rights | Repairs plan first (-WhatIf) | -WhatIf (honoured) |
| Grant-PimSupportAccess.ps1 | Give or take back the Invardia Support app's access (troubleshoot / setup / asbuilt / -Remove); every level gives a read-only database user; 'asbuilt' and 'troubleshoot' read only; 'setup' admin rights while a support session is open or a support ticket is active (closed after 8 hours at the latest; opened again while a ticket is active) | SQL admin (a member of the SQL admin group); Privileged Role Administrator only for -Remove of an earlier membership | Chapter 5 | -WhatIf (honoured) |
| Invoke-PimMspBuild.ps1 | MSP managing / managed tenant build | As Install-PimManager, per tenant | MSP components (chapter 3) | Plan by default; -Apply |
| Set-PimManagerAccess.ps1, Set-PimBreakGlassAccounts.ps1, Copy-PimSettings.ps1, Import-PimPermissionTemplate.ps1, Register-PimManagedTenant.ps1, Deploy-PimUpdateJob.ps1 | Settings and component scripts the GUI names | SQL admin / Owner on the resource as each states | Product settings; the named component | -WhatIf (honoured) |
| Set-PimManagerMcpAuth.ps1, Set-PimRfaBrokerApiAuth.ps1 | MCP sign-in, access-request API sign-in | Application Administrator; Owner on the app | App registration settings | -Apply switch (plan otherwise) |
| Import-PimEnvironmentBackup.ps1, Update-PimCommunity.ps1, Initialize-PimTenantStore.ps1 | Restore a backup; manual update; store init | SQL admin; repository write | As named | Import plans first (-Apply); others -WhatIf |
| Hybrid worker scripts (Initialize-PimHybridWorkerAd, Install-PimHybridWorker, New-PimHybridWorkerInfra, Grant-PimHybridWorkerAccess, Set-PimHybridWorkerEgress) | On-premises AD worker | Domain Admin (AD delegation, GPO); Owner on the worker resources | gMSAs, AD delegations, server GPO, VM, identity grants (chapter 3) | -WhatIf in all except Install-PimHybridWorker, which writes a transcript and verifies the PowerShell installer's signature |

**Other scripts of the PIM Manager package (each has its page under invardia.com/docs/pim/scripts/)**

| Script | Purpose | Rights needed to run it | Changes it makes | Preview |
|---|---|---|---|---|
| New-PimHostingPrerequisites.ps1 | Create, or find and reuse, what an installation needs before the containers are deployed | Owner, or Contributor + User Access Administrator, on the subscription; Privileged Role Administrator for the directory steps | The resource group, network, Log Analytics workspace, container registry, the SQL server with its database and the image-pull identity; for a private installation the private endpoints | -WhatIf |
| Convert-PimToPrivate.ps1 | Convert a public installation to a private one in one command; it runs the conversion steps in order | Owner, or Contributor + User Access Administrator, on the subscription; Application Administrator and Privileged Role Administrator in the tenant; Network Contributor on a hub network when you use one | The registry becomes private, the Container Apps environment and its parts are made again with an internal address only, with the same rights; a record of the steps on your own computer | -WhatIf |
| Rebuild-PimEnvInternal.ps1 | Make the Container Apps environment again with an internal address only; the database is kept | Owner, or Contributor + User Access Administrator, on the PIM resource group; Application Administrator (or owner of the sign-in app registration) for the sign-in address; optionally a member of the SQL admin group for the database users, and Privileged Role Administrator for the directory rights | The Manager, the jobs and their environment are captured, removed and made again with the same settings and rights; the sign-in address changes with them | Plan by default; -Apply to run |
| Rebuild-PimEnvExternal.ps1 | Make the Container Apps environment again with the other exposure (private to public) | Owner, or Contributor + User Access Administrator, on the PIM resource group; Application Administrator (or owner of the sign-in app registration) for the sign-in address; optionally a member of the SQL admin group for the database users, and Privileged Role Administrator for the directory rights | As Rebuild-PimEnvInternal.ps1 | Plan by default; -Apply to run |
| Remove-PimContainerStack.ps1 | Remove the Container Apps part of one installation, so it can be deployed again with another exposure; the data is kept | Owner, or Contributor + User Access Administrator, on the PIM resource group | The jobs, the apps and their Container Apps environment are deleted, with the Azure role assignments of their system identities. The database, registry, Key Vault, storage and network stay | Plan by default; -Apply to run |
| Set-PimSqlPublicAccess.ps1 | Turn the public network access of the SQL server off, or on again | SQL Server Contributor on the SQL server | One setting of the SQL server; switching off is refused unless an approved private endpoint exists | -WhatIf |
| Set-PimManagerCustomHost.ps1 | Give the Manager a host name of your own | Contributor on the PIM resource group; Application Administrator (or owner) for the sign-in address; DNS, network and Key Vault rights only for the parts you use | The host name and its certificate on the Manager, its DNS record in your zone, the list of known host names, and the sign-in address | -WhatIf |
| Deploy-PimRfaBroker.ps1 | Deploy the access-request portal (Pro) | Owner, or Contributor + User Access Administrator, on the PIM resource group; Network Contributor on the PIM network; Application Administrator and an Exchange administrator application only for the follow-up steps | Its own storage account, network rules, Container Apps environment and app, the storage rights of its identity, its sign-in, and its settings in the database | -WhatIf |
| Export-PimSettings.ps1 | Write the settings of one environment to a file, without secrets, identity or access settings | A member of the environment's SQL admin group | One file on your own computer; nothing in the environment | -WhatIf |
| Import-PimSettings.ps1 | Apply such a file to another environment | A member of the target environment's SQL admin group | The settings that differ, after a backup file of what they replace | Plan by default; -Apply to run |
| Move-PimIdentities.ps1 | Give each part of an earlier installation its own identity, with the same rights | Contributor + User Access Administrator on the PIM resource group; the rights to give application permissions, directory roles and group memberships in the tenant | The new identities and a copy of the rights each part holds; the old rights are removed only after proof, when you ask for it | Plan by default; -Apply to run |
| Rename-PimJobs.ps1 | Give the jobs of an earlier installation their standard names | Contributor + User Access Administrator on the PIM resource group; Log Analytics Reader; access to the settings in the database | A new job with the same settings for each old one, proven by a run; the old job is switched off, and deleted only when you ask for it | Plan by default; -Apply to run |
| Move-PimSecretsToKeyVault.ps1 | Move secrets that are stored as values into the installation's own Key Vault | Contributor on the PIM resource group; User Access Administrator and Key Vault Secrets Officer on that Key Vault | One secret per value in your Key Vault, read access for the identity of each part that needs it, and the reference in its place; a record with names only | -WhatIf |
| Deploy-PimActivatorHybrid.ps1 | Roll out the PIM Activator browser extension without Intune | Local administrator on the computer, or the right to create and link Group Policy Objects in the domain | The browser policies of the extension, on this computer or in one Group Policy Object, or only a file | -WhatIf |
| Set-PimHybridWorkerPeering.ps1 | Show, cut or restore the network reach of an earlier hybrid worker server | Network Contributor on its network and every network it is peered with | The access setting of each network peering, on both sides | -WhatIf (-State Show only reads) |
| Invoke-PimHybridWorkerRunCommand.ps1 | Run the hybrid worker installer on the server through Azure, so nothing has to connect in | Virtual Machine Contributor on the server; for an Arc server Azure Connected Machine Resource Administrator | One run command on the server with the installer, or a script file for the server's administrator | -WhatIf |
| Remove-PimHybridWorker.ps1 | Remove the hybrid worker and everything PIM Manager's scripts made for it | Contributor on the worker's resource group; Network Contributor, SQL Server Contributor and User Access Administrator where it was connected; Privileged Role Administrator in the tenant | The worker's server, peerings, rules, rights and database user; only what PIM Manager made. The Active Directory clean-up is printed for your administrator | Plan by default; -Apply to run |
| Find-PimStrayTestObjects.ps1 | Find groups and administrative units that test runs left behind | A reader in the tenant (Global Reader or Directory Readers) | None: it only reads | Not needed: it only reads |

---

PIM Manager is sold and supported by Invardia, a brand of 2LINKIT. Questions about this pack: info@invardia.com. Support for licensed customers: portal.invardia.com. This pack describes how the product supports your own controls; it is not a certification, and PIM Manager does not hold ISO 27001, SOC 2 or similar certification.
