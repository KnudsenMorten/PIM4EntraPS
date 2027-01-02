# PIM Manager 3.1.126 -- Start-PimManagerInstall.ps1, standalone (built by tools/setup/Build-PimSupportScripts.ps1; helpers inlined: _pimscriptdoc.ps1, _piminstallpropackage.ps1, ../../engine/_shared/invardiaupdate.verify.ps1, ../../engine/_shared/pim-checkedrelease.ps1, ../../engine/_shared/pim-invardiaretry.ps1, _pimloopbackanswer.ps1, ../../engine/_shared/pim-installnames.ps1, pim-standardnames.ps1, _pimsigninfinish.ps1)

# BUILD-NO-OPTIONAL-LOADS

<#
.SYNOPSIS
  Install PIM Manager with one command: download the public PIM Manager release into a new folder, check the download, and run its guided installer (Install-PimManager) with the parameters you give.
  Two short lines: line 1 downloads this file from Invardia, line 2 runs the install with your values.

.DESCRIPTION
  The ONE file a person downloads to install PIM Manager. Invardia gives it out, the same file as in the
  public PIM Manager release on GitHub: line 1 downloads it, line 2 runs it with your values (see the examples). It:
    1. checks that this file is the one published with its release -- a difference stops here, nothing is installed;
    2. asks Invardia which version is released now, and downloads that release from GitHub into a NEW, empty folder in the
       temp folder. No version released, or no answer from Invardia: it says so and installs nothing. An older version cannot
       be installed;
    3. checks that the download is the file Invardia signed -- a difference stops here, the folder is removed and nothing is
       installed;
    4. unpacks it and runs tools/setup/Install-PimManager.ps1 FROM that folder with exactly the parameters you gave (the
       same parameters as Install-PimManager; its help has the details), and ends with its exit code;
    5. prints where the files are. -Resume uses that folder again (no new download) only when it holds the SAME edition,
       the same version this copy installs now and, file by file, what Invardia signed for it (the download is kept beside it); the folder is remembered per tenant and
       subscription in the temp folder. When it is gone (a new Cloud Shell session), or holds another edition or version,
       -Resume says so in one line and downloads the release again -- the installation's own progress is kept in its state folder, so it still
       continues where it stopped.
  -ReleasePath is no longer used: nothing is installed from a folder that was not checked in the same run. It says so and shows
  the two lines that install PIM Manager.
  The copy Invardia gives Pro and trial customers does steps 2-3 with Invardia instead of GitHub: you sign in in the browser
  (an administrator of -TenantId), it asks Invardia for the PIM Manager Pro package of your update ring for that tenant, checks
  that Invardia sealed it (its signed manifest) and the download's size and SHA-256 against it, and then runs the installer from it the same
  way. If Invardia cannot be reached or refuses, it says so in one line and installs nothing -- it never falls back to GitHub.

  Browser sign-in (your own administrator account): no Azure CLI, no PowerShell modules, no secret, no certificate, no
  key and no licence in the command. PowerShell 7 (Azure Cloud Shell, or PowerShell 7 on Windows, macOS or Linux). Only
  -TenantId and -SubscriptionId are needed. The edition comes with the file, never with a parameter: the
  Community copy installs PIM Manager Community (free); the copy Invardia gives Pro and trial customers installs
  PIM Manager Pro, without a licence -- the installation asks Invardia for its licence by itself right after the
  install. A new install follows update ring 3 (broad) unless -UpdateRing 2 is given; running it again keeps the install's ring. The Invardia Support app is named by its id with
  -SupportAppId, never found by name: it then gets 'troubleshoot' access unless -SupportAccess names another level;
  without -SupportAppId nothing is granted. -ViaSupportApp runs the install as the Invardia Support app: it needs a
  Connect-InvardiaSupport session for the same tenant in this PowerShell window. Several tenants (MSP) are set up with
  the managing-tenant build, not this command.
  Public network by default; -PrivateNetwork installs the private shape (no public address) with the same two lines, with
  SI's network parameters (-VnetId, -VnetAddressPrefix, -VnetName, -AppsSubnetName / -AppsSubnetPrefix,
  -EndpointsSubnetName / -EndpointsSubnetPrefix, -PrivateDnsZonesResourceGroupId, -HubVnetId with -PeerToHub /
  -LinkZonesToHub, -InternalRanges with -FirewallIp for the return route behind a hub firewall, -WebAppAccess);
  Install-PimManager's help has the details.

  Exit codes: those of Install-PimManager (0 done, 1 a step failed -- fix it and -Resume, 2 a check failed -- nothing was
  changed, 3 bad answers -- nothing was changed); 3 also when Invardia has no version to install, the release cannot be read or a check of the download fails.

.EXAMPLE
  Invoke-WebRequest https://invardia.com/support/pim/community/Start-PimManagerInstall.ps1 -OutFile Start-PimManagerInstall.ps1
  .\Start-PimManagerInstall.ps1 -TenantId '<tenant id>' -SubscriptionId '<subscription id>'
  The most common: PIM Manager Community in your own subscription, signed in in the browser, every other answer a default.
.EXAMPLE
  Invoke-WebRequest https://invardia.com/support/pim/community/Start-PimManagerInstall.ps1 -OutFile Start-PimManagerInstall.ps1
  .\Start-PimManagerInstall.ps1 -TenantId '<tenant id>' -SubscriptionId '<subscription id>' -WhatIf
  To see the plan first: the checks run, then every step the installation would take is printed, and nothing is changed.
.EXAMPLE
  Invoke-WebRequest https://invardia.com/support/pim/community/Start-PimManagerInstall.ps1 -OutFile Start-PimManagerInstall.ps1
  .\Start-PimManagerInstall.ps1 -TenantId '<tenant id>' -SubscriptionId '<subscription id>' -Location westeurope -ResourceGroup rg-pim-manager -SuperAdmins 'admin1@contoso.com','admin2@contoso.com' -AlertRecipients 'pim-alerts@contoso.com'
  When you choose the region and the resource group yourself, and name the PIM Manager administrators and who gets the alerts.
.EXAMPLE
  Invoke-WebRequest https://invardia.com/support/pim/community/Start-PimManagerInstall.ps1 -OutFile Start-PimManagerInstall.ps1
  .\Start-PimManagerInstall.ps1 -TenantId '<tenant id>' -SubscriptionId '<subscription id>' -FirstSuperAdminUpn 'admin1@contoso.com' -ViaSupportApp
  Through the Invardia Support app, after Connect-InvardiaSupport for this tenant: the installation runs as that app, so name the customer's first PIM Manager administrator.
.EXAMPLE
  Invoke-WebRequest https://invardia.com/support/pim/community/Start-PimManagerInstall.ps1 -OutFile Start-PimManagerInstall.ps1
  .\Start-PimManagerInstall.ps1 -TenantId '<tenant id>' -SubscriptionId '<subscription id>' -Resume
  After a stop: run the same command with -Resume; the downloaded release is checked and used again, and finished steps are skipped.

.NOTES
  Requirements:
    PowerShell: 7.0 or later (pwsh; Azure Cloud Shell has it). Windows PowerShell 5.1 is not supported.
    Role: Owner on the target subscription (Azure); Privileged Role Administrator and Application Administrator
          (Microsoft Entra); Exchange Administrator only for the mail sender (optional).
    Hosts: github.com, api.github.com, objects.githubusercontent.com, release-assets.githubusercontent.com (the release);
           invardia.com (the signature of the release);
           the Pro copy instead: login.microsoftonline.com (your browser sign-in) and invardia.com (the Pro package and the
           short-lived download link it names);
           then the installer's: login.microsoftonline.com, management.azure.com, graph.microsoft.com,
           *.database.windows.net (port 1433), *.azurecr.io, outlook.office365.com (mail sender)

    PERMISSIONS AND CHANGES (from Start-PimManagerInstall.ps1 manifest, PIM Manager 3.1.126; full page: https://invardia.com/docs/pim/scripts/Start-PimManagerInstall/)
    The person running it needs:
      - Owner [azureRbac, the target subscription] -- The installer it runs (Install-PimManager) creates the resource group and its resources and assigns Azure roles to the identities it creates (Contributor + User Access Administrator is the equivalent); its check stops before anything is created without it.
      - Privileged Role Administrator [entraRole, tenant] -- For the installer: Microsoft Graph application permissions for PIM Manager's identities and the SQL admin group. Without it the installation continues and ends with the command for the right person.
      - Application Administrator [entraRole, tenant] -- For the installer: the Manager's sign-in app registration (the same as Install-PimManager).
      - Exchange Administrator (optional) [exchange, Exchange Online] -- For the installer: only for the mail sender (a shared mailbox and its scoped send right). Without it the step is a warning with the command for an Exchange Administrator.
      - Signed in in the browser as yourself (no command-line tool, no PowerShell module, no secret, no certificate) [other, the tenant and subscription you name] -- The installer signs you in in the browser when it first needs Azure or Microsoft Graph. The Community copy itself reads only public release data and needs no sign-in; the Pro copy signs you in in the browser first (an administrator of -TenantId) to download the PIM Manager Pro package from Invardia for that tenant, and hands that sign-in to the installer.
    What it creates, changes or grants:
      - create a new folder in the temp folder (pim-manager-release-<version>-<random>) with the downloaded release zip and its unpacked files, and a small note (pim-manager-install-<id>.json in the temp folder) with that folder's path so -Resume uses it again (Local machine) -- The installer runs from the release it was downloaded with; -Resume needs no new download. Undo: Delete the folder and the note.
      - create the PIM Manager installation, made by Install-PimManager from the downloaded release (every object, permission and scope is listed on its page: https://invardia.com/docs/pim/scripts/Install-PimManager/) (Azure, Microsoft Entra ID, Azure SQL) -- This launcher only fetches the release and starts the installer with your parameters. Undo: As described for Install-PimManager (delete the resource group after exporting the database, and the Entra objects it created).
      - grant the PIM Manager's own sign-in app: its delegated permission user_impersonation (added when it is not there), and the tenant-wide consent of that app to itself for exactly this permission (Microsoft Entra ID): user_impersonation (delegated, of the PIM Manager's own app) @ the PIM Manager's own app only; the consent is for the whole tenant -- Microsoft renews a person's sign-in in the background only with this consent. It gives no access to Microsoft Graph or to any other app. Undo: Remove the consent on the app's Permissions page in Microsoft Entra (people then sign in again about every hour).
    -WhatIf: Downloads and unpacks the release into a new folder in the temp folder (the plan is read from it), then runs Install-PimManager -WhatIf from it: its checks (reads only) and every step it would take. No note is written and nothing in Azure, Microsoft Entra ID or the database is changed.
    Undo: Delete the release folder and the note in the temp folder; the installation itself is undone as described for Install-PimManager.

  Reads: the release metadata at api.github.com (public, no sign-in) and the release zip it names (the Pro copy: the signed
  package answer from invardia.com, with your sign-in, and the zip it names). Writes: a new folder
  in the temp folder (the zip and its unpacked files) and a small note there with that folder's path; everything else is
  the installer's (see Install-PimManager).

.LINK
    https://invardia.com/docs/pim/scripts/Start-PimManagerInstall/
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    # --- the installer's parameters, passed through unchanged (Install-PimManager has the details) ---
    [string]$TenantId = '',
    [string]$SubscriptionId = '',
    [string]$Location = '',
    [string]$ResourceGroup = '',
    [string[]]$SuperAdmins = @(),
    [string[]]$AlertRecipients = @(),
    [string]$MailSender = '',
    [string[]]$PortalUsers = @(),
    [switch]$AllowAllMembers,
    [string]$VnetAddressPrefix = '',
    [Parameter(DontShow)][string]$SubnetAddressPrefix = '',   # old name of -AppsSubnetPrefix (one release)
    [Parameter(DontShow)][string]$Exposure = '',              # old name: -Exposure internal = -PrivateNetwork (one release)
    # PRIVATE NETWORK: SI's names, passed through unchanged; public without -PrivateNetwork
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
    # The return route behind a hub firewall (private only, both or neither)
    [string[]]$InternalRanges = @(),
    [string]$FirewallIp = '',
    [ValidateSet('', 'external', 'internal')][string]$WebAppAccess = '',
    # Not documented any more (the copy decides the edition, $script:PimInstallChannel below). Accepted for ONE release so the
    # 3.0.17 command lines keep working; when given it wins. Drop it in the next release.
    [ValidateSet('', 'Community', 'Trial', 'Pro')][string]$Edition = '',
    # NO literal default -- not given = a new install gets ring 3, a re-run keeps its ring
    [ValidateSet('', '2', '3')][string]$UpdateRing = '',
    [string]$KeyVaultName = '',
    [switch]$EngineAzureRootUserAccessAdmin,
    # Run the PIM Manager website 24x7 (one replica always). Not given = on demand (the default):
    # the first page after a quiet period takes a few seconds. Changeable later in PIM Manager > Settings > Features & edition.
    [switch]$WebAppAlwaysOn,
    [string]$InstallId = '',
    [string]$SupportAppId = '',
    [ValidateSet('', 'troubleshoot', 'setup', 'asbuilt')][string]$SupportAccess = '',
    # The customer's named administrator for an Invardia Support-app install (a lookup key; passed through)
    [string]$FirstSuperAdminUpn = '',
    [scriptblock]$Reporter,
    [string]$StatePath = '',
    [switch]$Resume,
    [switch]$PreflightOnly,
    # run as the Invardia Support app: requires a Connect-InvardiaSupport session for -TenantId in this PowerShell window
    [switch]$ViaSupportApp,
    # COMMUNITY-CLAIM-ON-YES: answer the Community question "Connect this install to Invardia: health reports + updates on
    # request" for a scripted install (passed through); neither = the installer asks (no answer = no)
    [switch]$ConnectToInvardia,
    [switch]$NoConnectToInvardia,
    # --- this launcher's own ---
    # the release to install (e.g. 3.0.5): only the version Invardia has released now; default: that version
    [string]$Version = '',
    # No longer used. Nothing is installed from a folder that this run did not check against Invardia's signature
    [string]$ReleasePath = '',
    # only the last step, on an installation that is already there: complete the sign-in app (nothing is installed)
    [switch]$SignInOnly,
    # --- test seams (offline tests/Test-PimGuidedInstall.ps1 + the -WhatIf case); omit them for a real install ---
    [scriptblock]$GetRelease,
    [scriptblock]$Download,
    [scriptblock]$RunInstaller,
    [string]$TestSelfVersion = '',
    # --- the Pro copy's seams (PRO-PACKAGE-FROM-INVARDIA): the sign-in { param($TenantId) } and Invardia's answer { param($Url, $Token) }
    [scriptblock]$GetInstallToken,
    [scriptblock]$InvardiaHttp,
    # The ARM read of the install's updater ring { param($Url, $Token) } -> @{ status; body; error }
    [scriptblock]$ArmHttp,
    # The wait when Invardia is busy { param($Seconds) }
    [scriptblock]$InvardiaSleep,
    # the last step seam: { param($Tree) } -> @{ ok; changed; reason }. A stubbed installer installed nothing: then there is nothing to finish
    [scriptblock]$FinishSignIn
)
#Requires -Version 7.0
$ErrorActionPreference = 'Stop'
# the ONE line that differs between the two copies. The repository and the GitHub release say 'community'; the copy built
# for Invardia (Build-PimSupportScripts) says 'pro'. Trial and Pro are the same install -- Invardia decides by the licence.
$script:PimInstallChannel = 'community'   # INSTALL-CHANNEL: 'community' (the GitHub release copy) | 'pro' (the copy handed to Invardia)
# ===== BEGIN inlined helper: _PimScriptDoc.ps1 =====
<#
.SYNOPSIS
    The ONE place that knows where a PIM script's documentation page, download and checksum list live, the command form every
    surface shows, and the run frame every script a person runs uses.

.DESCRIPTION
    PURE except Start-PimScriptRun / Stop-PimScriptRun (they print and start / stop a transcript in the temp folder).
    Loaded by every in-scope script (tools\setup + tools\pim-activator), by Build-PimSupportScripts.ps1 (it inlines this
    file into each standalone), by the Manager (Open-PimManager.ps1 hands the constants to the page) and by the engine
    libraries that build fix commands (PIM-PermissionHealth, PIM-MailTransport, PIM-WorkloadPrereqs).
    Change a URL HERE and only here: tests\Test-PimScriptDocs.ps1 fails on any script whose .LINK, page constant or
    manifest docUrl disagrees with it.

    The in-scope list ($script:PimScriptDocScripts) is the set of scripts a person runs that 12.7 covers: each has a
    manifest tools\setup\script-docs\<Script>.doc.json, a .LINK to its page, the Documentation line, -WhatIf, and a
    -WhatIf run case under tests\script-docs\.
#>

# The constants
$script:PimScriptDocBaseUrl     = 'https://invardia.com/docs/pim/scripts/'
$script:PimSupportScriptBaseUrl = 'https://invardia.com/support/pim/'
# Both editions show Invardia's address for the installer launcher: Community this folder, Pro the support base above. The
# file of the public GitHub release stays for older printed lines and is shown nowhere
$script:PimInstallCommunityBaseUrl = 'https://invardia.com/support/pim/community/'
$script:PimSupportScriptSumsUrl = 'https://invardia.com/support/pim/SHA256SUMS.txt'

# The version the banner names. Build-PimSupportScripts.ps1 rewrites the NEXT line in a standalone file to the version it was
# built from (the marker comment is what it looks for); in the repository it stays empty and Get-PimScriptVersion reads the
# solution's VERSION file next to this helper (tools\setup\..\..\VERSION).
$script:PimScriptDocVersion = '3.1.126'   # BUILD-VERSION stamped by Build-PimSupportScripts
$script:PimScriptDocHelperDir = "$PSScriptRoot"

# The SHARED hybrid worker host scripts (tools\hybrid-worker-host) are published at ONE product-neutral path with their OWN
# version (tools\hybrid-worker-host\VERSION). Their banner names that version (Build-PimSupportScripts.ps1 stamps the NEXT
# line in a standalone copy; in the repository it stays empty and the VERSION file is read), their page and download live
# under the hybrid-worker paths below. They are listed apart from PIM's in-scope list: they are not PIM Manager scripts, and
# the PIM hand-over folder does not carry them (its 'hybrid-worker' sub-folder does).
$script:HybridWorkerHostScriptVersion = ''   # BUILD-HOST-VERSION
$script:HybridWorkerHostDocBaseUrl     = 'https://invardia.com/docs/hybrid-worker/scripts/'
$script:HybridWorkerHostSupportBaseUrl = 'https://invardia.com/support/hybrid-worker/'
$script:HybridWorkerHostSumsUrl        = 'https://invardia.com/support/hybrid-worker/SHA256SUMS.txt'
$script:HybridWorkerHostDocScripts = @(
    @{ Path = 'hybrid-worker-host/New-HybridWorkerHost.ps1';        Standalone = $true; Product = 'hybrid-worker' }
    @{ Path = 'hybrid-worker-host/Set-HybridWorkerHostPeering.ps1'; Standalone = $true; Product = 'hybrid-worker' }
    @{ Path = 'hybrid-worker-host/Set-HybridWorkerHostEgress.ps1';  Standalone = $true; Product = 'hybrid-worker' }
    @{ Path = 'hybrid-worker-host/Join-HybridWorkerHost.ps1';       Standalone = $true; Product = 'hybrid-worker' }   # The manual join
)

# --- every script 12.7 covers: path relative to tools\ ; Standalone = published as one file by Build-PimSupportScripts --
$script:PimScriptDocScripts = @(
    @{ Path = 'setup/Initialize-PimSqlAdminGroup.ps1';             Standalone = $true }
    @{ Path = 'pim-activator/Deploy-PimActivatorBackend.ps1';      Standalone = $true }
    @{ Path = 'pim-activator/Publish-PimActivatorRemediation.ps1'; Standalone = $true }
    @{ Path = 'pim-activator/Deploy-PimActivatorClient.ps1';       Standalone = $true }
    @{ Path = 'setup/Grant-PimEnginePermissions.ps1';              Standalone = $true }
    @{ Path = 'setup/Initialize-PimWorkloadPrereqs.ps1';           Standalone = $true }
    @{ Path = 'setup/Initialize-PimMailSender.ps1';                Standalone = $true }
    @{ Path = 'setup/Set-PimSmtpRelayPassword.ps1';                Standalone = $true }
    @{ Path = 'setup/Set-PimSqlTier.ps1';                          Standalone = $true }
    @{ Path = 'setup/New-PimHubPrepareScript.ps1';                 Standalone = $true }
    @{ Path = 'setup/Install-PimManager.ps1';                      Standalone = $false }
    @{ Path = 'setup/Invoke-PimDeployAll.ps1';                     Standalone = $false }
    @{ Path = 'setup/Invoke-PimMspBuild.ps1';                      Standalone = $false }
    @{ Path = 'setup/Copy-PimSettings.ps1';                        Standalone = $false }
    @{ Path = 'setup/Export-PimSettings.ps1';                      Standalone = $false }   # 77.13 / 72.4 settings as code
    @{ Path = 'setup/Import-PimSettings.ps1';                      Standalone = $false }
    @{ Path = 'setup/Set-PimManagerAccess.ps1';                    Standalone = $false }
    @{ Path = 'setup/Set-PimBreakGlassAccounts.ps1';               Standalone = $false }
    @{ Path = 'setup/Set-PimEmergencyPassphrase.ps1';              Standalone = $true }    # The command Settings > Emergency access shows
    @{ Path = 'setup/Find-PimStrayTestObjects.ps1';                Standalone = $false }
    @{ Path = 'setup/Move-PimIdentities.ps1';                      Standalone = $false }   # Identity mover
    @{ Path = 'setup/Rename-PimJobs.ps1';                          Standalone = $false }   # JOB-RENAME 3.0.68 job rename (create, prove, switch, disable)
    @{ Path = 'setup/Move-PimSecretsToKeyVault.ps1';               Standalone = $false }   # App / job secrets -> Key Vault references
    @{ Path = 'setup/Set-PimLicense.ps1';                          Standalone = $true }
    @{ Path = 'pim-activator/Deploy-PimActivatorHybrid.ps1';       Standalone = $false }
    @{ Path = 'setup/Update-PimCommunity.ps1';                     Standalone = $false }
    @{ Path = 'setup/Grant-PimSupportAccess.ps1';                  Standalone = $true }    # The security pack tells the customer to run it (-Remove)
    @{ Path = 'setup/Confirm-PimInstall.ps1';                      Standalone = $false }
    @{ Path = 'setup/Set-PimManagerCustomHost.ps1';                Standalone = $false }
    @{ Path = 'setup/Deploy-PimRfaBroker.ps1';                     Standalone = $false }
    @{ Path = 'setup/Rebuild-PimEnvInternal.ps1';                  Standalone = $false }
    @{ Path = 'setup/Rebuild-PimEnvExternal.ps1';                  Standalone = $false }
    @{ Path = 'setup/Remove-PimContainerStack.ps1';                Standalone = $false }
    @{ Path = 'setup/New-PimHostingPrerequisites.ps1';             Standalone = $false }
    @{ Path = 'setup/Convert-PimToPrivate.ps1';                    Standalone = $false }
    @{ Path = 'setup/Set-PimSqlPublicAccess.ps1';                  Standalone = $false }
    @{ Path = 'setup/Grant-PimSupportSqlAccess.ps1';               Standalone = $true }
    @{ Path = 'setup/Invoke-PimSupportSqlAccessJob.ps1';           Standalone = $true }
    # HYBRID-DEPLOY-STANDALONE: one published file that carries the worker's other scripts (BUILD-CARRY) and runs them from a temp folder
    @{ Path = 'pim-hybrid-worker/Deploy-PimHybridWorker.ps1';      Standalone = $true }
    @{ Path = 'pim-hybrid-worker/New-PimHybridWorkerInfra.ps1';    Standalone = $false }
    @{ Path = 'pim-hybrid-worker/Set-PimHybridWorkerPeering.ps1';  Standalone = $false }
    @{ Path = 'pim-hybrid-worker/Set-PimHybridWorkerEgress.ps1';   Standalone = $false }
    @{ Path = 'pim-hybrid-worker/Grant-PimHybridWorkerAccess.ps1'; Standalone = $false }
    @{ Path = 'pim-hybrid-worker/Invoke-PimHybridWorkerRunCommand.ps1'; Standalone = $false }
    @{ Path = 'pim-hybrid-worker/Remove-PimHybridWorker.ps1';      Standalone = $false }
    # self-contained on the machine they run on (a domain controller; the worker itself): published as one file each
    @{ Path = 'pim-hybrid-worker/Initialize-PimHybridWorkerAd.ps1'; Standalone = $true }
    @{ Path = 'pim-hybrid-worker/Install-PimHybridWorker.ps1';     Standalone = $true }
    # The one-file launcher of the installation (downloads the release, runs its installer)
    @{ Path = 'setup/Start-PimManagerInstall.ps1';                 Standalone = $true }
    # Import a PIM version 1 data folder (check + preview by default)
    @{ Path = 'setup/Import-PimV1Data.ps1';                        Standalone = $true }
    # The customer CA certificate, set up only with Invardia support
    @{ Path = 'setup/Set-PimCustomerTrustCa.ps1';                  Standalone = $true }
)

function Get-PimScriptDocName {
    # PURE. 'Grant-PimEnginePermissions.ps1' / '.\x\Grant-PimEnginePermissions' -> 'Grant-PimEnginePermissions'.
    param([Parameter(Mandatory)][string]$Script)
    $leaf = "$Script".Trim() -replace '^.*[\\/]', ''
    return ($leaf -replace '(?i)\.ps1$', '')
}

function Test-HybridWorkerHostScript {
    # PURE. Is this one of the shared hybrid worker host scripts (own page, download path and version)?
    param([Parameter(Mandatory)][string]$Script)
    $n = Get-PimScriptDocName -Script $Script
    return [bool](@($script:HybridWorkerHostDocScripts | Where-Object { (Get-PimScriptDocName -Script $_.Path) -ieq $n }).Count)
}

function Get-PimScriptDocUrl {
    # PURE. The script's documentation page at Invardia: <base><Script>/ (no .ps1, trailing slash). A shared hybrid worker
    # host script has its page under the hybrid-worker documentation base.
    param([Parameter(Mandatory)][string]$Script)
    $base = if (Test-HybridWorkerHostScript -Script $Script) { $script:HybridWorkerHostDocBaseUrl } else { $script:PimScriptDocBaseUrl }
    return ($base + (Get-PimScriptDocName -Script $Script) + '/')
}

function Get-PimSupportScriptUrl {
    # PURE. The published standalone copy: <support base><Script>.ps1 -- except the installer launcher, whose Community
    # copy has its own folder there (Pro: Get-PimInstallCommandLines).
    param([Parameter(Mandatory)][string]$Script)
    $name = Get-PimScriptDocName -Script $Script
    if ($name -eq 'Start-PimManagerInstall') { return "$script:PimInstallCommunityBaseUrl$name.ps1" }
    if (Test-HybridWorkerHostScript -Script $name) { return ($script:HybridWorkerHostSupportBaseUrl + $name + '.ps1') }   # One shared path
    return ($script:PimSupportScriptBaseUrl + $name + '.ps1')
}

function Get-PimSupportScriptCommand {
    <#
      PURE. The lines every surface shows for a published script:
        Invoke-WebRequest <url> -OutFile <Script>.ps1        line 1: download the file from Invardia
        <-Run lines>                                          line 2 (and more if a flow needs them): the cmdlet(s)
      Never a checksum / comment line in the shown block, never pipe-to-execute: the documentation page is the link
      shown NEXT to the command; SHA256SUMS.txt stays published for whoever verifies.
      The run line is LAST on purpose: callers that append parameters to the returned text extend the run line.
      -Run: the command line(s) that run the saved file, e.g. ".\Grant-PimEnginePermissions.ps1 -TenantId '...'";
      none = ".\<Script>.ps1". Returns string[] (join with a newline to show / send).
    #>
    param([Parameter(Mandatory)][string]$Script, [string[]]$Run = @())
    $name = Get-PimScriptDocName -Script $Script
    $file = "$name.ps1"
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("Invoke-WebRequest $(Get-PimSupportScriptUrl -Script $name) -OutFile $file")
    $runs = @(@($Run) | Where-Object { "$_".Trim() })
    if (-not $runs.Count) { $runs = @(".\$file") }
    foreach ($r in $runs) { $lines.Add("$r") }
    return $lines.ToArray()
}

function Get-PimInstallCommandLines {
    # PURE. The two lines that install PIM Manager, for the edition: both from Invardia, each edition its own copy.
    param([string]$Edition = 'Community')
    $lines = @(Get-PimSupportScriptCommand -Script 'Start-PimManagerInstall' -Run ".\Start-PimManagerInstall.ps1 -TenantId '<tenant id>' -SubscriptionId '<subscription id>'")
    if ("$Edition" -eq 'Pro') { $lines[0] = $lines[0].Replace($script:PimInstallCommunityBaseUrl, $script:PimSupportScriptBaseUrl) }
    return $lines
}

function Get-PimSupportScriptDocLine {
    # PURE. The ONE plain line that goes UNDER a command block in PLAIN TEXT (an install event / install mail, "Send to customer",
    # a console fix, a report), where no link can sit next to the block the way the Manager page shows it: "What does this script
    # do: <the script's doc page>".
    param([Parameter(Mandatory)][string]$Script)
    return ('What does this script do: ' + (Get-PimScriptDocUrl -Script $Script))
}

function Add-PimSupportScriptDocLines {
    <#
      PURE. Plain text that carries one or more published-script command blocks (the lines Get-PimSupportScriptCommand
      returns: "Invoke-WebRequest <support base><Script>.ps1 -OutFile <Script>.ps1", then the ".\<Script>.ps1 ..." run
      line(s)) -> the same text with Get-PimSupportScriptDocLine inserted directly UNDER each block's last run line, at the
      block's indentation. Idempotent (a block already followed by its doc line is left alone); text without a block comes
      back unchanged; the newline style is kept. Use it ONLY where text leaves the page as plain text -- the Manager page
      shows the link next to the block instead.
    #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $t = "$Text"
    if (-not $t) { return $t }
    $nl = if ($t.Contains("`r`n")) { "`r`n" } else { "`n" }
    $lines = @($t -split "\r?\n")
    $base = [regex]::Escape($script:PimSupportScriptBaseUrl)
    $out = New-Object System.Collections.Generic.List[string]
    $i = 0
    while ($i -lt $lines.Count) {
        $l = $lines[$i]; $out.Add($l); $i++
        $m = [regex]::Match($l, "^(?<ind>\s*)Invoke-WebRequest\s+$base(?<n>[A-Za-z0-9-]+)\.ps1\s+-OutFile\s+\k<n>\.ps1\s*$")
        if (-not $m.Success) { continue }
        $n = $m.Groups['n'].Value
        $runRx = '^\s*\.\\' + [regex]::Escape($n) + '\.ps1(\s|$)'
        while ($i -lt $lines.Count -and $lines[$i] -match $runRx) { $out.Add($lines[$i]); $i++ }
        $doc = Get-PimSupportScriptDocLine -Script $n
        if ($i -lt $lines.Count -and $lines[$i].Trim() -eq $doc) { continue }
        $out.Add($m.Groups['ind'].Value + $doc)
    }
    return ($out.ToArray() -join $nl)
}

function Get-PimScriptVersion {
    # The PIM version this script is: the build stamp in a standalone file, else the solution's VERSION file (resolved
    # from this helper's folder), else 'unknown' (a copied helper with nothing around it -- never a failure).
    # -Script naming a shared hybrid worker host script answers the HOST's own version instead -- its build stamp
    # (BUILD-HOST-VERSION), else tools\hybrid-worker-host\VERSION next to this helper's folder, else 'unknown'.
    param([string]$Stamp = "$($script:PimScriptDocVersion)", [string]$HelperDir = "$($script:PimScriptDocHelperDir)", [string]$Script = '',
          [string]$HostStamp = "$($script:HybridWorkerHostScriptVersion)")
    if ("$Script".Trim() -and (Test-HybridWorkerHostScript -Script $Script)) {
        if ("$HostStamp".Trim()) { return "$HostStamp".Trim() }
        if ("$HelperDir".Trim()) {
            try {
                $hf = Join-Path (Join-Path (Split-Path $HelperDir -Parent) 'hybrid-worker-host') 'VERSION'
                if (Test-Path -LiteralPath $hf -PathType Leaf) { $hv = "$([IO.File]::ReadAllText($hf))".Trim(); if ($hv) { return $hv } }
            } catch { }
        }
        return 'unknown'
    }
    if ("$Stamp".Trim()) { return "$Stamp".Trim() }
    if ("$HelperDir".Trim()) {
        try {
            $vf = Join-Path (Split-Path (Split-Path $HelperDir -Parent) -Parent) 'VERSION'
            if (Test-Path -LiteralPath $vf -PathType Leaf) {
                $v = "$([IO.File]::ReadAllText($vf))".Trim()
                if ($v) { return $v }
            }
        } catch { }
    }
    return 'unknown'
}

function Get-PimScriptBannerText {
    # PURE. The banner line: "<Script> version <x.y.z> - documentation: <doc page>".
    param([Parameter(Mandatory)][string]$Script, [Parameter(Mandatory)][string]$Version)
    $name = Get-PimScriptDocName -Script $Script
    return ('{0} version {1} - documentation: {2}' -f $name, $Version, (Get-PimScriptDocUrl -Script $name))
}

function Write-PimScriptBanner {
    <#
      The FIRST line every script a person runs prints -- its own name, version and documentation page -- so a transcript a
      customer sends shows exactly what ran. Called by Start-PimScriptRun (every in-scope script calls that first thing after
      loading its helpers), so it is written once, here. Write-Host = the host / Information stream: Start-Transcript records
      it, the pipeline (JSON, -PassThru) never sees it, -WhatIf does not change it. Printed by the OUTERMOST script only: a
      script called by another in the same process (the owner flag is set until the outer one's Stop-PimScriptRun) or in a
      child process it started (PIM_SCRIPT_BANNER_PID names a live parent) prints nothing. Returns $true when it printed.
    #>
    param([Parameter(Mandatory)][string]$Script)
    $name = Get-PimScriptDocName -Script $Script
    if ("$($global:PimScriptBannerOwner)") { return $false }
    $parentPid = 0
    if ([int]::TryParse("$env:PIM_SCRIPT_BANNER_PID", [ref]$parentPid) -and $parentPid -gt 0 -and $parentPid -ne $PID) {
        if (Get-Process -Id $parentPid -ErrorAction SilentlyContinue) { return $false }
    }
    $global:PimScriptBannerOwner = $name
    $env:PIM_SCRIPT_BANNER_PID = "$PID"
    Write-Host (Get-PimScriptBannerText -Script $name -Version (Get-PimScriptVersion -Script $name))
    return $true
}

function Start-PimScriptRun {
    <#
      Call it right after the param block / helper loading, BEFORE anything else prints.
      "<Script> version <x.y.z> - documentation: <doc page>"; the outermost script only), then "Log: <path>".
      Nested runs (one in-scope script calling another in the same process) keep the outer transcript.
      Returns the log path ('' when the transcript could not start -- the run goes on, with a warning).
      Scripts print no secret values (SECRET-IN-OUTPUT audit), so the transcript holds none either.
    #>
    param([Parameter(Mandatory)][string]$Script)
    $name = Get-PimScriptDocName -Script $Script
    $path = ''
    if ("$($global:PimScriptRunLog)") {
        $path = "$($global:PimScriptRunLog)"
    } elseif ("$env:PIM_SCRIPT_NO_TRANSCRIPT" -ne '1') {
        try {
            $dir = Join-Path ([IO.Path]::GetTempPath()) 'pim-manager-logs'
            if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force -WhatIf:$false -Confirm:$false | Out-Null }
            $path = Join-Path $dir ('{0}-{1}.log' -f $name, [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss'))
            Start-Transcript -LiteralPath $path -Append -WhatIf:$false -Confirm:$false | Out-Null
            $global:PimScriptRunLog = $path
            $global:PimScriptRunOwner = $name
        } catch { $path = '' }
    }
    $null = Write-PimScriptBanner -Script $name   # "<Script> version <x.y.z> - documentation: <page>" (outermost only)
    if ($path) { Write-Host "Log: $path" } elseif ("$env:PIM_SCRIPT_NO_TRANSCRIPT" -ne '1') { Write-Warning 'No transcript could be started for this run.' }
    return $path
}

function Stop-PimScriptRun {
    # Call it in the script's finally block: prints "Log written: <path>" and stops the transcript this script started.
    param([Parameter(Mandatory)][string]$Script)
    $name = Get-PimScriptDocName -Script $Script
    if ("$($global:PimScriptBannerOwner)" -eq $name) {
        # The outermost script is done -- the next script run in this session prints its banner again
        $global:PimScriptBannerOwner = $null
        if ("$env:PIM_SCRIPT_BANNER_PID" -eq "$PID") { $env:PIM_SCRIPT_BANNER_PID = $null }
    }
    if (-not "$($global:PimScriptRunLog)" -or "$($global:PimScriptRunOwner)" -ne $name) { return }
    $path = "$($global:PimScriptRunLog)"
    Write-Host "Log written: $path"
    try { Stop-Transcript | Out-Null } catch { }
    $global:PimScriptRunLog = $null
    $global:PimScriptRunOwner = $null
}

# ===== END inlined helper: _PimScriptDoc.ps1 =====
# ===== BEGIN inlined helper: _PimInstallProPackage.ps1 =====
<#
.SYNOPSIS
    The Pro copy of Start-PimManagerInstall.ps1 takes the PIM Manager package from Invardia, never from GitHub.

.DESCRIPTION
    Loaded by Start-PimManagerInstall.ps1 (inlined into both published copies by Build-PimSupportScripts; only the Pro copy --
    $script:PimInstallChannel = 'pro' -- calls it; the Community copy takes its file from GitHub and Invardia's signature from Get-PimInstallCommunityChoice).

      1. SIGN-IN   the person's own browser sign-in (auth code + PKCE on the localhost loopback, the Azure CLI first-party
                   public client id over REST -- the same client PIM-Rest uses, so no module, no az, never device code), for
                   the TARGET tenant only, audience https://management.azure.com. The token's tid must be -TenantId.
      2. ASK       GET https://invardia.com/api/install/pim-manager/package?ring=<0-3>&tenantId=<guid>
                   Authorization: Bearer <that ARM token>. Invardia checks issuer, tid == tenantId, expiry, and audits it.
      3. VERIFY    the answer is the SAME signed manifest the ring serves the updater: RS256 over manifestB64 by a key in the
                   EMBEDDED trusted list (InvardiaUpdate.verify.ps1 -- Invardia's GET /api/updates/keys, embedded; a key
                   fetched at run time is never trusted), product pim-manager, kind code, THIS ring, a version, SHA-256, size.
      4. DOWNLOAD  the short-lived link into a NEW folder in the temp folder; the zip's size + SHA-256 must be the signed ones,
                   or the folder is removed and nothing runs.
    NO GitHub fallback: any failure is ONE calm line ("Invardia could not be reached" / "Invardia refused ...") and a non-zero
    exit. Nothing here writes outside the new temp folder; no token is printed, logged or written.

    !!! THE ANSWER'S SHAPE IS NOT FINAL. Invardia sends the exact fields and status codes when the route is live; until then
    ConvertFrom-PimInstallProPackageAnswer (below) reads the updater's manifest shape. It is the ONE place to change.
#>

# ===== BEGIN inlined helper: ../../engine/_shared/InvardiaUpdate.verify.ps1 =====
<#
.SYNOPSIS
  The product-NEUTRAL half of an Invardia update client: verify a signed update manifest and the archive it names.

.DESCRIPTION
  A change is made HERE first, then copied byte for byte by every product. Copied BYTE-IDENTICAL into every product that
  takes updates from Invardia (PIM, SecurityInsight, EPS: engine/_shared/) and pinned there by a whole-file drift test. So:
  NO product names, settings, environment variables or layouts in this file -- the product is always PASSED IN (-Product). A
  product never edits its copy.
  1.0.0  the file as PIM wrote it (the platform 7a0109ae0), moved here unchanged.
  1.0.1  a signed manifest that carries a top-level 'schema' field is REFUSED as a code manifest.
  1.0.2  the signed bytes must be one JSON object (an array, number or string is refused); #Requires -Version 5.1.

  * the trusted update-signing public keys, EMBEDDED (a key fetched at run time is never trusted);
  * Test-InvardiaManifestSignature  RS256 (PKCS#1 v1.5, SHA-256) over the base64-DECODED manifest bytes;
  * Test-InvardiaManifest           signature + product + kind + version + SHA-256 + sequence (no replay) + https link;
                                    manualStep / minFromVersion HOLD;
  * Invoke-InvardiaManifestPull     POST <base>/api/updates/<product>/manifest {kind, licence, ring} + X-Invardia-Install-Key
                                    (+ X-Invardia-Install-Id when the product passes its lasting install id -- Invardia S16);
  * Save-InvardiaArchive / Test-InvardiaArchiveFile   the download is a zip of the SIGNED size + SHA-256.
  PS 5.1 + 7. No modules. Nothing here writes anything.
#>

$script:InvardiaUpdateDefaultBase = 'https://invardia.com'
# The trusted update-signing public keys (RSA, JWK n/e base64url), Invardia's list at GET /api/updates/keys, EMBEDDED. Add a
# key here -- never remove the old one in the same release. Then verified against the LIVE GET
# https://invardia.com/api/updates/keys (same keyId, n and e).
$script:InvardiaUpdateTrustedKeys = @(
    @{ keyId = 'https://kv-invardia-gml64wkoe7np.vault.azure.net/keys/invardia-updates'; e = 'AQAB'
       n = 'tLDrlMq1et3H3vIomcjokhFXfkkyaYVT2F-BByLGk8Pa7lrN7xd-53AbJ3keqv0ZZSQG_V0rKFxbt5b0m7YTNKbBUXvsgLLFQQbouDu-Am-8blzNBjIyDKoQKYKYaYfCbL3Tjdil7RD5pFNV6Qt3wW54jzhPEmyArr2xRjVUOg2WYQe9CpD_pd6-ww9dFlGQwtT_VJvLs0xcXsJkitfxe5tJ7PV8BUKoDpXJQNl6j2M6iqILxAujBxFB3_fGHEfooDJGWu1jkqp2mW2yXots_3ZtKUlnAmwANQNAsVWAxLq-8bLy6b3VTIvMMWw9JyZubBhU8OriW3OBKK6O2k5CV_-O5b0zf_TaQSr64Mq2VPtKkzY1weiFRlwDzEfq-aiLzr-HWx1tB43QEISNoBkrdhC-G9wjCQRgWSoINWbnL--2HOnwdivT9GRaJ38Mng9gqPdrPFfrv6t2ZIn6g5X9GOz_ua1Fi0WyfRJ1ICzzQgiivB0bBdlUtxfV89b0TXwIT9JynV7VYS9uv5H56IXpcuDaWzIueq6bVlWqk6p-cEMviDKMdaME3JW_Q-qNBCF1Q-cCAGl269KtFWQt2aLU2f50JkwW8h5slY1I05PXbJaX26n-Zu9pdrq-us3la8D1v_V9ehsR2s6Xj4cKZRZAURd5ut42R8h7EIe7K17KeZE' }
)

function ConvertFrom-InvardiaBase64Url {
    <# PURE. base64url (or plain base64) text -> bytes. #>
    param([AllowEmptyString()][string]$Text)
    $t = "$Text".Trim().Replace('-', '+').Replace('_', '/')
    switch ($t.Length % 4) { 2 { $t += '==' } 3 { $t += '=' } }
    return [Convert]::FromBase64String($t)
}

function Compare-InvardiaReleaseVersion {
    <# PURE. -1 / 0 / 1 for two dotted numeric versions ('2.4.491'); a non-numeric part compares as 0. #>
    param([string]$A, [string]$B)
    $pa = @("$A".Trim() -split '\.'); $pb = @("$B".Trim() -split '\.')
    for ($i = 0; $i -lt [Math]::Max($pa.Count, $pb.Count); $i++) {
        $x = 0; $y = 0
        if ($i -lt $pa.Count) { [void][int]::TryParse($pa[$i], [ref]$x) }
        if ($i -lt $pb.Count) { [void][int]::TryParse($pb[$i], [ref]$y) }
        if ($x -lt $y) { return -1 }; if ($x -gt $y) { return 1 }
    }
    return 0
}

function Test-InvardiaManifestSignature {
    <#
      PURE (crypto only). RS256 over the bytes behind -ManifestB64, signature base64, by the key -KeyId of -TrustedKeys
      (@( @{ keyId; n; e } )). Returns @{ ok; reason }. PS 5.1-safe: RSAParameters + ImportParameters, no ImportFromPem.
    #>
    param([string]$ManifestB64, [string]$Signature, [string]$KeyId, [object[]]$TrustedKeys = $script:InvardiaUpdateTrustedKeys)
    $keys = @($TrustedKeys | Where-Object { $_ })
    if (-not $keys.Count) { return @{ ok = $false; reason = 'no trusted update-signing key is embedded in this version yet -- every manifest is refused until one is' } }
    $k = @($keys | Where-Object { "$($_.keyId)" -ceq "$KeyId" })[0]
    if (-not $k) { return @{ ok = $false; reason = "the manifest is signed by key '$KeyId', which this version does not trust" } }
    try {
        $data = [Convert]::FromBase64String("$ManifestB64".Trim())
        $sig = [Convert]::FromBase64String("$Signature".Trim())
        $p = New-Object System.Security.Cryptography.RSAParameters
        $p.Modulus = ConvertFrom-InvardiaBase64Url "$($k.n)"
        $p.Exponent = ConvertFrom-InvardiaBase64Url "$($k.e)"
        $rsa = [System.Security.Cryptography.RSA]::Create()
        try {
            $rsa.ImportParameters($p)
            $ok = $rsa.VerifyData($data, $sig, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        } finally { $rsa.Dispose() }
        if ($ok) { return @{ ok = $true; reason = '' } }
        return @{ ok = $false; reason = 'the manifest signature does not verify' }
    } catch { return @{ ok = $false; reason = "the manifest signature could not be checked: $($_.Exception.Message)" } }
}

function Test-InvardiaManifest {
    <#
      PURE (given the trusted keys). Everything about a 200 answer, before anything is downloaded. Returns
      @{ ok; hold; reason; version; sequence; sha256; size; downloadUrl; manifest }.
        ok=$false            refused (signature, shape, product, kind, replay) -- nothing moves
        ok=$true, hold=$true  verified, but the release asks for a manual step or a newer starting version -- nothing moves
    #>
    # -Ring: the ring this environment asked for (0-3; every product caller passes the installation's own ring). A manifest for
    # another ring, or one that names no ring, is refused. -1 = the caller names no ring.
    param([Parameter(Mandatory)][object]$Response, [object[]]$TrustedKeys = $script:InvardiaUpdateTrustedKeys,
          [string]$Kind = 'code', [int]$AppliedSequence = 0, [string]$RunningVersion = '', [Parameter(Mandatory)][string]$Product, [int]$Ring = -1)
    $no = { param($why) @{ ok = $false; hold = $false; reason = $why; version = ''; sequence = 0; sha256 = ''; size = 0; downloadUrl = ''; manifest = $null } }
    $g = { param($o, $n) if ($null -eq $o) { return $null }; if ($o -is [System.Collections.IDictionary]) { return $o[$n] }; $pp = $o.PSObject.Properties[$n]; if ($pp) { $pp.Value } }
    $b64 = "$(& $g $Response 'manifestB64')".Trim()
    if (-not $b64) { return (& $no 'the answer carries no manifest') }
    $sv = Test-InvardiaManifestSignature -ManifestB64 $b64 -Signature "$(& $g $Response 'signature')" -KeyId "$(& $g $Response 'keyId')" -TrustedKeys $TrustedKeys
    if (-not $sv.ok) { return (& $no $sv.reason) }
    # Only the SIGNED bytes are read; the answer's own 'manifest' object is ignored.
    $m = $null; try { $m = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64)) | ConvertFrom-Json } catch { return (& $no 'the signed manifest is not JSON') }
    # 1.0.2: the signed bytes must be ONE JSON object -- an array (PowerShell 7 unrolls a one-element array), a number or a
    # string is refused.
    $mText = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b64))
    if (-not $mText.TrimStart().StartsWith('{') -or $m -isnot [System.Management.Automation.PSCustomObject]) { return (& $no 'the signed manifest is not a JSON object') }
    # A code manifest never names a schema; one that does (a vendor-part manifest, signed with the same key) is refused here,
    # whatever its other fields say.
    if ($m.PSObject.Properties['schema']) { return (& $no "the signed manifest carries a 'schema' field ('$($m.schema)') -- it is not a $Kind manifest") }
    if ("$($m.product)" -cne $Product) { return (& $no "the manifest is for '$($m.product)', not $Product") }
    if ("$($m.kind)" -cne $Kind) { return (& $no "the manifest is kind '$($m.kind)', not $Kind") }
    if ($Ring -ge 0) {
        $mr = -1; if (-not [int]::TryParse("$($m.ring)", [ref]$mr)) { return (& $no "the manifest names no ring (this environment asked for ring $Ring)") }
        if ($mr -ne $Ring) { return (& $no "the manifest is for ring $mr, not ring $Ring that this environment asked for") }
    }
    $ver = "$($m.version)".Trim(); if ($ver -notmatch '^\d+\.\d+\.\d+(\.\d{1,4})?$') { return (& $no "the manifest names no release version ('$ver')") }
    $sha = "$($m.sha256)".Trim().ToLowerInvariant(); if ($sha -notmatch '^[0-9a-f]{64}$') { return (& $no 'the manifest carries no SHA-256') }
    $seq = 0; if (-not [int]::TryParse("$($m.sequence)", [ref]$seq) -or $seq -lt 1) { return (& $no 'the manifest carries no sequence') }
    if ($seq -lt $AppliedSequence) { return (& $no "REPLAY refused: sequence $seq is lower than the $AppliedSequence already applied here") }
    # The SIGNED size is required -- a manifest without it (or with 0) is refused, so the archive check below always compares the
    # length, never only the hash.
    $size = [int64]0; if (-not [int64]::TryParse("$($m.size)", [ref]$size) -or $size -lt 1) { return (& $no 'the manifest carries no archive size') }
    $url = "$(& $g $Response 'downloadUrl')".Trim()
    if ($url -notmatch '^https://') { return (& $no 'the download link is not https') }
    $r = @{ ok = $true; hold = $false; reason = "signed manifest: $ver (ring $($m.ring), sequence $seq)"; version = $ver; sequence = $seq; sha256 = $sha; size = $size; downloadUrl = $url; manifest = $m }
    if ("$($m.manualStep)".Trim()) { $r.hold = $true; $r.reason = "HELD -- $ver asks for a manual step first: $("$($m.manualStep)".Trim())" ; return $r }
    $mf = "$($m.minFromVersion)".Trim()
    if ($mf -and "$RunningVersion".Trim() -and (Compare-InvardiaReleaseVersion "$RunningVersion" $mf) -lt 0) {
        $r.hold = $true; $r.reason = "HELD -- $ver can only be installed from $mf or later; this environment runs $RunningVersion"; return $r
    }
    return $r
}

function Get-InvardiaPullReason {
    <# PURE. The admin's sentence for a non-200 pull answer. #>
    param([int]$Status, [AllowNull()][object]$Body, [string]$ErrorText = '')
    $why = if ($Body -and $Body.PSObject.Properties['reason']) { " ($($Body.reason))" } else { '' }
    switch ($Status) {
        204 { return 'nothing is released to this environment''s ring yet' }
        401 { return 'Invardia refused the install key (revoked, reset or wrong) -- claim a new one, or set the install key again' }
        403 { return "Invardia refused the licence$why -- updates need a valid Invardia-issued Pro licence for this tenant" }
        404 { return 'Invardia does not know the product' }
        422 { return "Invardia refused the request$why -- the pull must carry this environment's ring (0-3)" }
        429 { return 'Invardia asked to wait (rate limit) -- the next run asks again' }
        0   { return "Invardia could not be reached: $ErrorText" }
        default { return "Invardia answered HTTP $Status$why" }
    }
}

function Invoke-InvardiaManifestPull {
    <# The pull. -Http { param($Method, $Url, $Body, $Headers) } -> @{ status; body; error } (the product's own HTTP helper). #>
    # -Ring: the environment's OWN ring (0-3), set in the product; Invardia answers with what the product published for that ring
    # (204 when nothing). Required -- Invardia answers 422 without it.
    # -InstallId (Invardia S16): the install's own LASTING id, kept by the product. Sent as X-Invardia-Install-Id only when it
    # is a GUID (lower-cased); '' = no header. Never made up here -- a wrong id would lock the install key.
    param([Parameter(Mandatory)][string]$Product, [Parameter(Mandatory)][scriptblock]$Http, [string]$BaseUrl = '', [Parameter(Mandatory)][string]$InstallKey, [Parameter(Mandatory)][string]$LicenceText, [string]$Kind = 'code',
          [AllowEmptyString()][AllowNull()][string]$InstallId = '',
          [Parameter(Mandatory)][ValidateRange(0, 3)][int]$Ring)
    $base = if ("$BaseUrl".Trim()) { "$BaseUrl".Trim().TrimEnd('/') } else { $script:InvardiaUpdateDefaultBase }
    $h = @{ 'X-Invardia-Install-Key' = $InstallKey }
    $iid = "$InstallId".Trim().ToLowerInvariant()
    if ($iid -match '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') { $h['X-Invardia-Install-Id'] = $iid }
    $r = & $Http 'POST' "$base/api/updates/$Product/manifest" @{ kind = $Kind; licence = $LicenceText; ring = $Ring } $h
    $pullStatus = [int]$r.status
    return @{ status = $pullStatus; body = $r.body; reason = $(if ($pullStatus -eq 200) { '' } else { Get-InvardiaPullReason -Status $pullStatus -Body $r.body -ErrorText "$($r.error)" }) }
}

function Save-InvardiaArchive {
    <# Download the release zip and prove it is the one the manifest names (zip magic, size, SHA-256). @{ ok; bytes; reason }. #>
    param([Parameter(Mandatory)][string]$Url, [Parameter(Mandatory)][string]$OutFile, [Parameter(Mandatory)][string]$ExpectedSha256, [int64]$ExpectedSize = 0, [int]$TimeoutSeconds = 300)
    try { [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12 -bor [System.Net.ServicePointManager]::SecurityProtocol } catch { }
    try { Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing -TimeoutSec $TimeoutSeconds -ErrorAction Stop }
    catch { return @{ ok = $false; bytes = 0; reason = "download failed: $($_.Exception.Message -replace '\?t=[^\s''"]+', '?t=***')" } }
    return (Test-InvardiaArchiveFile -Path $OutFile -ExpectedSha256 $ExpectedSha256 -ExpectedSize $ExpectedSize)
}

function Test-InvardiaArchiveFile {
    <# PURE (file read). The downloaded file is a zip of the size and SHA-256 the SIGNED manifest names. #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$ExpectedSha256, [int64]$ExpectedSize = 0)
    # F4: the signed size is REQUIRED -- no expected size = refused (a caller that has none must not skip the length check)
    if ($ExpectedSize -lt 1) { return @{ ok = $false; bytes = 0; reason = 'no signed archive size to check the download against -- refused' } }
    if (-not (Test-Path -LiteralPath $Path)) { return @{ ok = $false; bytes = 0; reason = 'the download produced no file' } }
    $len = (Get-Item -LiteralPath $Path).Length
    $magic = New-Object byte[] 2
    $fs = [System.IO.File]::OpenRead($Path); try { [void]$fs.Read($magic, 0, 2) } finally { $fs.Dispose() }
    if ($magic[0] -ne 0x50 -or $magic[1] -ne 0x4B) { return @{ ok = $false; bytes = $len; reason = 'the downloaded file is not a zip' } }
    if ($len -ne $ExpectedSize) { return @{ ok = $false; bytes = $len; reason = "the archive is $len bytes, the signed manifest says $ExpectedSize" } }
    $sha = [System.Security.Cryptography.SHA256]::Create(); $fh = [System.IO.File]::OpenRead($Path)
    try { $h = ([BitConverter]::ToString($sha.ComputeHash($fh))).Replace('-', '').ToLowerInvariant() } finally { $fh.Dispose(); $sha.Dispose() }
    if ($h -ne "$ExpectedSha256".Trim().ToLowerInvariant()) { return @{ ok = $false; bytes = $len; reason = "the archive's SHA-256 ($h) is not the one the signed manifest names -- refused" } }
    return @{ ok = $true; bytes = $len; reason = '' }
}

# ===== END inlined helper: ../../engine/_shared/InvardiaUpdate.verify.ps1 =====
# ===== BEGIN inlined helper: ../../engine/_shared/PIM-CheckedRelease.ps1 =====
<#
.SYNOPSIS
    Is this folder, file by file, a release that Invardia signed?

.DESCRIPTION
    Who downloads a release (Start-PimManagerInstall.ps1, Update-PimCommunity.ps1) keeps two files beside the unpacked folder, in a
    folder named checked-<name of that folder>: release.zip as it was downloaded, and signed-answer.json, Invardia's signed answer that
    names it. Install-PimManager.ps1 and Invoke-PimDeployAll.ps1 look there and check everything again before they install:
      1. the signature of the answer, with the key built into the product (InvardiaUpdate.verify.ps1);
      2. the size and the SHA-256 of release.zip against the signed ones;
      3. every file of the folder against release.zip: changed, missing or added = not the release.
    The kept answer says that Invardia signed this release, not that it is still offered. So who installs asks Invardia again after
    this, in the same run (Test-PimReleaseNow, tools/setup/_PimReleaseNow.ps1).
    No switch and no variable takes the place of this. Reads only, except Save-PimCheckedRelease.
    Needs InvardiaUpdate.verify.ps1 (loaded by the caller). Windows PowerShell 5.1 and PowerShell 7, no modules.
#>

function Get-PimCheckedReleaseFolder {
    <# PURE. Where the two files of a release folder are kept: <parent>/checked-<name>. #>
    param([Parameter(Mandatory)][string]$Folder)
    $f = [IO.Path]::GetFullPath($Folder).TrimEnd('\', '/')
    return (Join-Path ([IO.Path]::GetDirectoryName($f)) ('checked-' + [IO.Path]::GetFileName($f)))
}

function Find-PimCheckedReleaseFolder {
    <# The folder with the two files for -Root (the folder that holds VERSION). A release can lie up to three folders deep in what was unpacked. '' = none. #>
    param([Parameter(Mandatory)][string]$Root)
    $at = [IO.Path]::GetFullPath($Root).TrimEnd('\', '/')
    for ($i = 0; $i -lt 4 -and $at; $i++) {
        $up = [IO.Path]::GetDirectoryName($at); if (-not $up) { break }
        $c = Get-PimCheckedReleaseFolder -Folder $at
        if (Test-Path -LiteralPath $c -PathType Container) { return $c }
        $at = $up
    }
    return ''
}

function Save-PimCheckedRelease {
    <#
      Keeps the two files for -Folder (what was unpacked). -KeptIn instead of -Folder: that place itself, for a release that is used
      again; without -Zip only the answer is written again. The download link of the answer is left out: it can be a personal link.
    #>
    param([string]$Folder = '', [string]$KeptIn = '', [string]$Zip = '', [Parameter(Mandatory)][object]$Answer)
    $dir = if ("$KeptIn".Trim()) { $KeptIn } else { Get-PimCheckedReleaseFolder -Folder $Folder }
    [void][IO.Directory]::CreateDirectory($dir)
    if ("$Zip".Trim()) {
        $to = Join-Path $dir 'release.zip'
        if ([IO.File]::Exists($to)) { [IO.File]::Delete($to) }
        [IO.File]::Move([IO.Path]::GetFullPath($Zip), $to)
    }
    $keep = [ordered]@{ manifestB64 = "$($Answer.manifestB64)"; signature = "$($Answer.signature)"; keyId = "$($Answer.keyId)"; downloadUrl = 'https://invardia.com/' }
    [IO.File]::WriteAllText((Join-Path $dir 'signed-answer.json'), ($keep | ConvertTo-Json), (New-Object Text.UTF8Encoding($false)))
}

function Get-PimCheckedZipSha {
    <# The SHA-256 of the kept release.zip itself, read now. '' = it is gone. #>
    param([Parameter(Mandatory)][string]$Root)
    $dir = Find-PimCheckedReleaseFolder -Root $Root; if (-not $dir) { return '' }
    $zip = Join-Path $dir 'release.zip'; if (-not (Test-Path -LiteralPath $zip -PathType Leaf)) { return '' }
    $sha = [System.Security.Cryptography.SHA256]::Create(); $fs = [IO.File]::OpenRead($zip)
    try { return ([BitConverter]::ToString($sha.ComputeHash($fs)).Replace('-', '').ToLowerInvariant()) } finally { $fs.Dispose(); $sha.Dispose() }
}

function Get-PimCheckedFolderDifference {
    <# Every file of -Root against the kept release.zip. '' = the same; else one plain sentence with the first difference. Never throws. #>
    param([Parameter(Mandatory)][string]$Root)
    try {
        $dir = Find-PimCheckedReleaseFolder -Root $Root
        $zip = if ($dir) { Join-Path $dir 'release.zip' } else { '' }
        if (-not $zip -or -not (Test-Path -LiteralPath $zip -PathType Leaf)) { return 'the downloaded release is not kept beside it' }
        if (-not ('System.IO.Compression.ZipFile' -as [type])) { Add-Type -AssemblyName System.IO.Compression; Add-Type -AssemblyName System.IO.Compression.FileSystem }
        $top = (Get-Item -LiteralPath $Root -Force -ErrorAction Stop).FullName.TrimEnd('\', '/')
        $left = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        foreach ($f in @(Get-ChildItem -LiteralPath $top -Recurse -File -Force -ErrorAction Stop)) { [void]$left.Add($f.FullName.Substring($top.Length + 1).Replace('\', '/')) }
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $z = [System.IO.Compression.ZipFile]::OpenRead($zip)
        try {
            # where the release begins inside the zip: the folder that holds tools/setup/Invoke-PimDeployAll.ps1 or Install-PimManager.ps1
            $names = @($z.Entries | ForEach-Object { $_.FullName.Replace('\', '/') })
            $mark = @($names | Where-Object { $_ -match '(^|/)tools/setup/(Install-PimManager|Invoke-PimDeployAll)\.ps1$' } | Sort-Object Length)[0]
            if (-not $mark) { return 'the kept file is not a PIM Manager release' }
            $pre = $mark -replace 'tools/setup/[^/]+$', ''
            foreach ($e in $z.Entries) {
                $n = $e.FullName.Replace('\', '/')
                if ($n.EndsWith('/') -or -not $n.StartsWith($pre, [StringComparison]::Ordinal)) { continue }
                $rel = $n.Substring($pre.Length)
                if (-not $left.Remove($rel)) { return "$rel is missing" }
                $a = $e.Open(); try { $want = [BitConverter]::ToString($sha.ComputeHash($a)) } finally { $a.Dispose() }
                $b = [IO.File]::OpenRead((Join-Path $top $rel)); try { $got = [BitConverter]::ToString($sha.ComputeHash($b)) } finally { $b.Dispose() }
                if ($want -ne $got) { return "$rel was changed" }
            }
        } finally { $z.Dispose(); $sha.Dispose() }
        foreach ($x in $left) { return "$x is not part of the release" }
        return ''
    } catch { return "the folder could not be compared with the release ($((("$($_.Exception.Message)") -split "`n")[0]))" }
}

function Test-PimCheckedRelease {
    <# The whole check for -Root. Returns @{ ok; reason (one plain sentence part); version; kind; ring; sha256 }, the last four as signed. Never throws. #>
    param([Parameter(Mandatory)][string]$Root, [object[]]$TrustedKeys = $script:InvardiaUpdateTrustedKeys)
    $no = { param($why) @{ ok = $false; reason = $why; version = ''; kind = ''; ring = -1; sha256 = '' } }
    try {
        $dir = Find-PimCheckedReleaseFolder -Root $Root
        $note = if ($dir) { Join-Path $dir 'signed-answer.json' } else { '' }
        if (-not $note -or -not (Test-Path -LiteralPath $note -PathType Leaf)) { return (& $no 'there is no signed answer from Invardia beside it') }
        $answer = [IO.File]::ReadAllText($note) | ConvertFrom-Json
        # both editions: Community is signed as 'community', Pro as 'code'
        $v = $null
        foreach ($kind in 'community', 'code') { $v = Test-InvardiaManifest -Response $answer -TrustedKeys $TrustedKeys -Kind $kind -Product 'pim-manager'; if ($v.ok) { break } }
        if (-not $v.ok) { return (& $no "the answer beside it is not signed by Invardia ($($v.reason))") }
        $file = Test-InvardiaArchiveFile -Path (Join-Path $dir 'release.zip') -ExpectedSha256 $v.sha256 -ExpectedSize $v.size
        if (-not $file.ok) { return (& $no "the release beside it is not the one Invardia signed ($($file.reason))") }
        $diff = Get-PimCheckedFolderDifference -Root $Root
        if ($diff) { return (& $no $diff) }
        $ring = -1; if (-not [int]::TryParse("$($v.manifest.ring)", [ref]$ring)) { $ring = -1 }
        return @{ ok = $true; reason = ''; version = "$($v.version)"; kind = "$($v.manifest.kind)"; ring = $ring; sha256 = "$($v.sha256)" }
    } catch { return (& $no "it could not be checked ($((("$($_.Exception.Message)") -split "`n")[0]))") }
}

function Write-PimNotCheckedLines {
    <# What the person reads when a folder is refused: that nothing was installed, why, and the two lines that do install. #>
    # -Asked: the folder itself is right; Invardia was asked again just now
    param([Parameter(Mandatory)][string]$Root, [string]$Reason = '', [string]$Edition = 'Community', [switch]$Asked)
    $what = if ($Asked) { "Invardia was asked now whether the release in '$Root' may be installed" } else { "The folder '$Root' is not a release that was checked against what Invardia signed" }
    Write-Host "Nothing was installed. $what$(if ("$Reason".Trim()) { ": $Reason" }). These two lines download the released version, check it and install it:" -ForegroundColor Red
    foreach ($l in @(Get-PimInstallCommandLines -Edition $Edition)) { Write-Host "  $l" }
}

# ===== END inlined helper: ../../engine/_shared/PIM-CheckedRelease.ps1 =====
# ===== BEGIN inlined helper: ../../engine/_shared/PIM-InvardiaRetry.ps1 =====
<#
.SYNOPSIS

.DESCRIPTION
    Pure helpers and one loop, no other file needed. Loaded by PIM-InvardiaUpdate.ps1 (the updater, the licence and key calls)
    and by tools/setup/_PimInstallProPackage.ps1 (the installer's package download, inlined in the published launcher).
#>

# invardia.com answers an update call during its own deploy with 503 + Retry-After: 30, and a rate limit with 429 + Retry-After.
# Every PIM call to Invardia's update platform (manifest pull, /head, /signal, the Community channel, the archive download,
# the install-key claim, the installer's package and its download) on 503 / 429:
#   * Retry-After <= 120 s (delay-seconds, or an IMF-fixdate HTTP date -- both RFC 9110 forms) -> wait it (30 s when the header
#     is missing) and ask again, 3 attempts in all;
#   * Retry-After > 120 s ("slow down", e.g. a 429 saying 3600) OR UNPARSABLE -> give up THIS check at once; the next
#     scheduled check asks;
#   * then give up for this check as before -- and the check makes NO further Invardia call (busy = $true).
# No retry (one call, its answer final) on: the 15-minute quick check's first call, a job-start wake-up check, and a "Run now"
# started by a person. The nightly full run's calls DO wait and ask again (a miss costs a whole night).
# PIM's earlier UPD-RETRY (no answer / 502 / 504) stays, on the same 3-attempt, 30 s footing (no header to read there).
$script:PimInvardiaRetryMaxAttempts = 3
$script:PimInvardiaRetryDefaultSec = 30
$script:PimInvardiaRetryCapSec = 120

function Get-PimInvardiaAnswerField {
    <# PURE. One field of a seam's answer (hashtable or object); $null when absent. #>
    param([AllowNull()][object]$Answer, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $Answer) { return $null }
    if ($Answer -is [System.Collections.IDictionary]) { if ($Answer.Contains($Name)) { return $Answer[$Name] }; return $null }
    $pr = $Answer.PSObject.Properties[$Name]; if ($pr) { return $pr.Value }
    return $null
}

function Get-PimInvardiaRetryAfterSeconds {
    <#
      PURE. The Retry-After header value -> whole seconds (>= 0); -1 when the header is MISSING (empty); -2 when it is there
      but UNPARSABLE (Get-PimInvardiaRetryStep gives up the check on -2).
      Both forms of RFC 9110: delay-seconds (ANY run of digits; a huge value is capped at [int]::MaxValue, so it gives up at
      once) and an HTTP date in the exact IMF-fixdate form ('Fri, 04 Dec 2026 10:00:30 GMT', format 'r'; no loose parsing;
      a date in the past = 0). A [TimeSpan] (PowerShell 7's typed header) is read too. A READ 0 (or a past date) waits the
      30 s floor in the step -- a value was given, so that is a floor against a zero-second loop, not a guessed default.
    #>
    param([AllowNull()][object]$Value, [datetime]$NowUtc = [datetime]::UtcNow)
    if ($null -eq $Value) { return -1 }
    if ($Value -is [TimeSpan]) { $ts = [Math]::Ceiling($Value.TotalSeconds); if ($ts -ge [int]::MaxValue) { return [int]::MaxValue }; return [int][Math]::Max(0, $ts) }
    $t = "$(@($Value)[0])".Trim()
    if (-not $t) { return -1 }
    if ($t -match '^\d+$') {
        $big = [decimal]0
        if (-not [decimal]::TryParse($t, [Globalization.NumberStyles]::None, [Globalization.CultureInfo]::InvariantCulture, [ref]$big) -or $big -ge [int]::MaxValue) { return [int]::MaxValue }
        return [int]$big
    }
    $d = [datetimeoffset]::MinValue
    if ([datetimeoffset]::TryParseExact($t, 'r', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) {
        $s = [Math]::Ceiling(($d.UtcDateTime - $NowUtc.ToUniversalTime()).TotalSeconds)
        if ($s -ge [int]::MaxValue) { return [int]::MaxValue }
        return [int][Math]::Max(0, $s)
    }
    return -2   # there, but neither delay-seconds nor an IMF-fixdate: UNPARSABLE
}

function Get-PimInvardiaRetryStep {
    <#
      PURE. After attempt -Attempt (1-based) answered -Status with -RetryAfter: ask again? Returns @{ again; waitSec; busy;
      giveUp; line }:
        busy    = the answer was 503 / 429 (the check then makes no further Invardia call)
        giveUp  = '' (asked again, or nothing to retry) | 'no-retry' (this check makes one call) | 'attempts' (3 asked) |
                  'slow-down' (Retry-After above 120 s: never asked sooner than the next scheduled check)
      Only 503 / 429 (Retry-After) are asked again -- and, with -RetryNoAnswer, also 0 / 502 / 504 (no answer); every other
      answer is final.
    #>
    param([int]$Status, [AllowNull()][object]$RetryAfter, [int]$Attempt = 1, [bool]$Retry = $true, [bool]$RetryNoAnswer = $false,
          [int]$MaxAttempts = $script:PimInvardiaRetryMaxAttempts, [int]$CapSec = $script:PimInvardiaRetryCapSec,
          [int]$DefaultSec = $script:PimInvardiaRetryDefaultSec, [datetime]$NowUtc = [datetime]::UtcNow)
    $busy = ($Status -eq 503 -or $Status -eq 429)
    $transport = ($RetryNoAnswer -and ($Status -eq 0 -or $Status -eq 502 -or $Status -eq 504))
    $res = @{ again = $false; waitSec = 0; busy = $busy; giveUp = ''; line = '' }
    if (-not $busy -and -not $transport) { return $res }
    $ra = Get-PimInvardiaRetryAfterSeconds -Value $RetryAfter -NowUtc $NowUtc
    $what = $(if ($busy) { "HTTP $Status" } elseif ($Status -eq 0) { 'no answer' } else { "HTTP $Status" })
    if ($busy -and $ra -gt $CapSec) {
        $res.giveUp = 'slow-down'
        $res.line = "Invardia asked to wait $ra s ($what, above $CapSec s) -- not asked again in this check; the next scheduled check asks"
        return $res
    }
    if ($busy -and $ra -eq -2) {
        # An UNPARSABLE Retry-After gives up this check -- never a guessed 30 s
        $res.giveUp = 'slow-down'
        $res.line = "Invardia asked to wait with a Retry-After that cannot be read ($what) -- not asked again in this check; the next scheduled check asks"
        return $res
    }
    if (-not $Retry) { $res.giveUp = 'no-retry'; $res.line = "Invardia answered $what -- this check asks once; the next check asks again"; return $res }
    if ($Attempt -ge $MaxAttempts) { $res.giveUp = 'attempts'; $res.line = "Invardia answered $what $Attempt times -- given up for this check"; return $res }
    $res.again = $true
    $res.waitSec = $(if ($ra -gt 0) { $ra } else { $DefaultSec })   # missing = 30 s (the rule); a read 0 / a past date = the 30 s floor
    $res.line = "Invardia answered $what -- asking again in $($res.waitSec) s (attempt $($Attempt + 1) of $MaxAttempts)"
    return $res
}

function Invoke-PimInvardiaRetry {
    <#
      Runs -Call { } (-> an answer with 'status' and, when the server sent one, 'retryAfter').
      -Sleep { param($Seconds) } is the seam (default Start-Sleep). Returns @{ answer; attempts; busy; giveUp; waits; line }.
      Never throws for a throwing -Call: that is status 0 ('the request failed').
    #>
    param([Parameter(Mandatory)][scriptblock]$Call, [bool]$Retry = $true, [bool]$RetryNoAnswer = $false, [scriptblock]$Sleep, [string]$What = 'the call')
    $attempt = 0; $waits = New-Object System.Collections.Generic.List[int]; $step = $null; $ans = $null; $seenBusy = $false
    while ($true) {
        $attempt++
        try { $ans = & $Call } catch { $ans = @{ status = 0; body = $null; error = 'the request failed'; reason = 'Invardia could not be reached: the request failed' } }
        $st = 0; try { $st = [int](Get-PimInvardiaAnswerField $ans 'status') } catch { $st = 0 }
        # once a 503 / 429 was met in this check it STAYS busy: a later no-answer / 502 / 504 is not asked again
        $step = Get-PimInvardiaRetryStep -Status $st -RetryAfter (Get-PimInvardiaAnswerField $ans 'retryAfter') -Attempt $attempt -Retry $Retry -RetryNoAnswer ($RetryNoAnswer -and -not $seenBusy)
        if ($step.busy) { $seenBusy = $true }
        # a later answer that is not a success keeps the check busy (no further Invardia call); a success clears it
        if ($seenBusy -and -not ($st -ge 200 -and $st -lt 400)) { $step.busy = $true }
        if (-not $step.again) { break }
        $waits.Add([int]$step.waitSec)
        Write-Verbose "$What`: $($step.line)"
        if ($step.waitSec -gt 0) { if ($Sleep) { & $Sleep $step.waitSec } else { Start-Sleep -Seconds $step.waitSec } }
    }
    return @{ answer = $ans; attempts = $attempt; busy = [bool]$step.busy; giveUp = "$($step.giveUp)"; waits = $waits.ToArray(); line = "$($step.line)" }
}

function Get-PimInvardiaRetryAfterHeader {
    <#
      The Retry-After header of a web answer or of a failed request's response, as text ('' = none). Windows PowerShell 5.1
      (WebHeaderCollection / HttpWebResponse) and PowerShell 7 (HttpResponseHeaders, its typed RetryAfter) both. Never throws.
    #>
    param([AllowNull()][object]$Response)
    if ($null -eq $Response) { return '' }
    try {
        $h = $Response.Headers
        if ($null -eq $h) { return '' }
        $typed = $null; try { if ($h.PSObject.Properties['RetryAfter']) { $typed = $h.RetryAfter } } catch { $typed = $null }
        if ($null -ne $typed) {
            if ($null -ne $typed.Delta) { return "$([int][Math]::Ceiling($typed.Delta.TotalSeconds))" }
            if ($null -ne $typed.Date) { return $typed.Date.UtcDateTime.ToString('r', [Globalization.CultureInfo]::InvariantCulture) }
        }
        $v = $null
        if ($h -is [System.Collections.IDictionary]) { if ($h.Contains('Retry-After')) { $v = $h['Retry-After'] } }
        else {
            try { $v = $h['Retry-After'] } catch { $v = $null }
            # PowerShell 7: a value that is neither seconds nor a date has no typed form -- read it as sent, so it counts as
            # "there but unreadable" (given up), never as "missing" (a guessed 30 s)
            if ($null -eq $v) { try { if ($h.Contains('Retry-After')) { $v = @($h.GetValues('Retry-After'))[0] } } catch { $v = $null } }
        }
        if ($null -ne $v) { return "$(@($v)[0])".Trim() }
    } catch { }
    return ''
}

# ===== END inlined helper: ../../engine/_shared/PIM-InvardiaRetry.ps1 =====
# ===== BEGIN inlined helper: _PimLoopbackAnswer.ps1 =====
# PIM-LoopbackAnswer.ps1 -- the ONE wait for a browser sign-in's answer on the localhost loopback (auth code + PKCE).
# Used by every PIM browser sign-in: the REST library's own (signed-in setup scripts), the mail setup (Initialize-PimMailSender,
# Set-PimSmtpRelayPassword, Set-PimSqlTier), the engine-permissions grant and the Activator deploy scripts. The tools load the
# identical copy in tools\setup (they may not load engine files). Build-PimSupportScripts inlines it into each published script.
#
# Now:
#   1. only a request whose query carries code= or error= is the answer; the loop goes on until one comes;
#   2. EVERY request gets a page (waiting / signed in / failed), never a closed connection;
#   3. after the answer the listener keeps answering for -GraceSeconds (10), so a second load shows "Signed in" too;
#   4. it throws only when no answer came within -Seconds.
# A connection that sends nothing (a speculative preconnect) is dropped after -ReadTimeoutMs and never blocks the loop.

function Test-PimLoopbackAnswerQuery {
    # PURE. Is this request line the sign-in's answer? Returns the query string ('' when not).
    param([AllowEmptyString()][AllowNull()][string]$RequestLine)
    $m = [regex]::Match("$RequestLine", '^GET /[^?\s]*\?(?<q>\S+) HTTP')
    if (-not $m.Success) { return '' }
    $q = $m.Groups['q'].Value
    if ($q -match '(^|&)(code|error)=') { return $q }
    return ''
}

function Get-PimLoopbackPage {
    # PURE. The page for one request: before the answer 'waiting', after it 'done' (or 'failed' when the answer is an error).
    param([ValidateSet('waiting', 'done', 'failed')][string]$Kind, [string]$ReturnTo = 'PowerShell', [string]$ErrorText = '')
    $body = switch ($Kind) {
        'waiting' { '<h3>Waiting for the sign-in...</h3>Finish the sign-in in the other tab.' }
        'done'    { "<h3>Sign-in complete.</h3>You can close this tab and return to $([System.Net.WebUtility]::HtmlEncode($ReturnTo))." }
        'failed'  { "<h3>Sign-in failed</h3>$([System.Net.WebUtility]::HtmlEncode($ErrorText))<br>Return to $([System.Net.WebUtility]::HtmlEncode($ReturnTo))." }
    }
    "<html><head><meta charset=`"utf-8`"></head><body style=`"font-family:sans-serif`">$body</body></html>"
}

function Wait-PimLoopbackAnswer {
    <#
      Waits on the loopback listener(s) (TcpListener, started by the caller; both loopbacks may share one port) for the
      sign-in's answer and returns its raw query string. Throws only when no answer came within -Seconds. The caller still
      checks state / error / code and stops the listeners (this function does not stop them).
    #>
    param([Parameter(Mandatory)][object[]]$Listeners, [int]$Seconds = 300, [int]$GraceSeconds = 10, [int]$ReadTimeoutMs = 2000,
          [string]$ReturnTo = 'PowerShell', [string]$TimeoutMessage = '')
    $deadline = [DateTime]::UtcNow.AddSeconds($Seconds); $graceEnd = $null
    $answer = $null; $kind = 'waiting'; $errText = ''
    while ($true) {
        $now = [DateTime]::UtcNow
        if ($answer) { if ($now -ge $graceEnd) { break } } elseif ($now -ge $deadline) { break }
        $ready = @($Listeners | Where-Object { $_.Pending() })[0]
        if (-not $ready) { Start-Sleep -Milliseconds 100; continue }
        $client = $null
        try {
            $client = $ready.AcceptTcpClient()
            $client.ReceiveTimeout = $ReadTimeoutMs
            $stream = $client.GetStream()
            $reader = New-Object System.IO.StreamReader($stream)
            $line = $null
            try { $line = $reader.ReadLine() } catch { $line = $null }   # a connection that sends nothing: dropped, never waited on
            if ($null -eq $line) { continue }
            if (-not $answer) {
                $q = Test-PimLoopbackAnswerQuery -RequestLine $line
                if ($q) {
                    $answer = $q; $graceEnd = [DateTime]::UtcNow.AddSeconds($GraceSeconds)
                    if ($q -match '(^|&)error=') {
                        $kind = 'failed'
                        $d = [regex]::Match($q, '(^|&)error_description=(?<d>[^&]*)')
                        $errText = if ($d.Success) { [uri]::UnescapeDataString(($d.Groups['d'].Value -replace '\+', ' ')) } else { '' }
                    } else { $kind = 'done' }
                }
            }
            $html = Get-PimLoopbackPage -Kind $kind -ReturnTo $ReturnTo -ErrorText $errText
            $bytes = [Text.Encoding]::UTF8.GetBytes($html)
            $head = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 200 OK`r`nContent-Type: text/html; charset=utf-8`r`nContent-Length: $($bytes.Length)`r`nConnection: close`r`n`r`n")
            $stream.Write($head, 0, $head.Length); $stream.Write($bytes, 0, $bytes.Length); $stream.Flush()
        } catch { }   # a browser that closed the connection itself: nothing to answer
        finally { if ($client) { try { $client.Close() } catch { } } }
    }
    if (-not $answer) {
        throw $(if ("$TimeoutMessage".Trim()) { $TimeoutMessage } else { "Timed out ($([int]($Seconds / 60)) minutes) waiting for the browser to finish the sign-in." })
    }
    return $answer
}

# ===== END inlined helper: _PimLoopbackAnswer.ps1 =====
# ===== BEGIN inlined helper: ../../engine/_shared/PIM-InstallNames.ps1 =====
<#
  EVERY resource / identity name of THIS installation is read from ONE place, never from a literal in code, so the old
  names (every install today) and the standard ones (caj-pim-engine, caj-pim-updater, ... for NEW installs, and for an
  existing install after JOB-RENAME 3.0.68 -- web apps are never renamed) work side by side.

  TODAY'S NAME IS THE DEFAULT: an install with no record and no variable resolves exactly the names it runs with now -- no
  migration, no rename, nothing to set.

  Resolution, per role (first that answers):
    1. the install record: pim.Settings 'InstallNames' { web; engine; updater; asbuilt; asbuiltIdentity; sqlAdminGroup;
       publish; downlink; requests; dbinit; dbinitIdentity; recordedUtc } -- written by the updater (New-PimInstallNamesRecord) from what it was
       deployed with, and by setup at a new install (CR5 step 2)
    2. the environment variables an install already carries (PIM_ManagerApp, PIM_TickJobName, PIM_UpdateJobName,
       PIM_SqlAdminGroupName, PIM_ENGINE_JOB_NAME, PIM_SQL_ADMIN_GROUP, the tick's id PIM_TickJobId)
    3. today's name (Get-PimInstallNameDefaults)
  A record read that fails is never an error: the next source answers (a name is never blocked by a store read).
  Seams: -Record (a hashtable / object), $global:PIM_InstallNames (preloaded record; tests).
  ASCII only; PS 5.1-safe; pure except the one cached store read.
#>
Set-StrictMode -Off

# the one list of standard names. Not there or not readable: only a name no standard name can look like is taken for an old one.
if (-not (Get-Command Get-PimStandardNameTable -ErrorAction SilentlyContinue)) {
    try {
# ===== BEGIN inlined helper: PIM-StandardNames.ps1 =====
<#
  THE one list: PIM-IdentitySplit.ps1 (the setup step 'identity-names') and PIM-InstallNames.ps1 (which identity can never be
  an old pull / SQL setup identity) read it. A data file as code, so the published one-file scripts carry it like every other
  helper. A changed standard is changed HERE and nowhere else. PURE; literal; ASCII; PS 5.1-safe.
#>
function Get-PimStandardNameTable {
    <#
      PURE. One row per role: role; jobs (every job the role runs as); app ('' = none); identity ('' = no identity with a PIM name: the
      hybrid worker signs in as its server's own identity).
    #>
    $row = { param($role, $jobs, $app, $identity) [pscustomobject]@{ role = $role; jobs = @($jobs); app = $app; identity = $identity } }
    return @(
        (& $row 'engine'        @('caj-pim-engine', 'caj-pim-wake') '' 'id-pim-engine')
        (& $row 'web'           @() 'ca-pim-manager' 'id-pim-web')
        (& $row 'updater'       @('caj-pim-updater') '' 'id-pim-updater')
        (& $row 'dbinit'        @('caj-pim-dbinit', 'caj-pim-supportsql', 'caj-pim-supportconsent', 'caj-pim-renamesql') '' 'id-pim-dbinit')
        (& $row 'docs'          @('caj-pim-docs') '' 'id-pim-docs')
        (& $row 'publish'       @('caj-pim-publish') '' 'id-pim-publish')
        (& $row 'downlink'      @('caj-pim-downlink') '' 'id-pim-downlink')
        (& $row 'requests'      @() 'ca-pim-rfa' 'id-pim-requests')
        (& $row 'image-patch'   @('caj-pim-image-patch') '' 'id-pim-image-patch')
        (& $row 'events'        @('caj-pim-events') '' 'id-pim-events')
        (& $row 'pull'          @() '' 'id-pim-pull')
        (& $row 'sqlsetup'      @() '' 'id-pim-sqlsetup')
        (& $row 'hybrid-worker' @() '' '')
        (& $row 'support'       @('caj-pim-support-query') '' 'id-pim-support-read')
    )
}

# ===== END inlined helper: PIM-StandardNames.ps1 =====
    } catch { Write-Verbose "the list of standard names is not loaded: $($_.Exception.Message)" }
}

function Get-PimInstallNameDefaults {
    # PURE. Today's names -- the names every existing install runs with. A literal table in a FUNCTION (the child-scope
    # trap: a $script: table is $null when a caller dot-sources this from another scope).
    return [ordered]@{
        web             = 'ca-pim-manager'
        engine          = 'ca-pim-tick'
        updater         = 'ca-pim-update'
        asbuilt         = 'caj-pim-asbuilt'
        asbuiltIdentity = 'id-pim-asbuilt'
        sqlAdminGroup   = 'grp-pim-sql-admins'
        publish         = 'ca-pim-publish'
        downlink        = 'ca-pim-downlink-s6'
        requests        = 'ca-pim-rfa'
        dbinit          = 'ca-pim-dbinit'      # The in-network database job (manual trigger), every install
        dbinitIdentity  = 'id-pim-dbinit'      # Its dedicated identity (created by the updater with the job)
    }
}

function Get-PimInstallNameRoles { return @((Get-PimInstallNameDefaults).Keys) }

# THE NEW NAMES, NEW INSTALLS ONLY
# Azure cannot rename a container app / job: an EXISTING install keeps today's names for good, and the record (above)
# tells every reader which names it runs with. A NEW install takes these only when setup's switch is on
# (-NewInstallNames / PIM_Setup_NewInstallNames, OFF by default -- with it off setup creates exactly today's names).
function Get-PimInstallNameNewDefaults {
    # PURE. WEB APPS ARE NEVER RENAMED: the Manager stays ca-pim-manager and the access request broker ca-pim-rfa -- at a new
    # install too. The names an earlier step gave a new install (ca-pim-web, ca-pim-engine, ca-pim-requests) stay RECOGNISED
    # (Get-PimInstallNameLegacyNames). JOB-RENAME (3.0.68, tools/setup/Rename-PimJobs.ps1) moves an existing install's jobs to
    # these names.
    return [ordered]@{
        web             = 'ca-pim-manager'
        engine          = 'caj-pim-engine'
        updater         = 'caj-pim-updater'
        asbuilt         = 'caj-pim-docs'       # "Installation documentation" (framework naming-standard.json, docs role)
        asbuiltIdentity = 'id-pim-docs'
        sqlAdminGroup   = 'grp-pim-sql-admins'
        publish         = 'caj-pim-publish'
        downlink        = 'caj-pim-downlink'
        requests        = 'ca-pim-rfa'
        dbinit          = 'caj-pim-dbinit'
        dbinitIdentity  = 'id-pim-dbinit'
    }
}

function Get-PimInstallNameLegacyNames {
    # PURE. A reader that FINDS a resource still answers to them (an install made with them keeps working); setup never gives them
    # to a new install.
    return @{ web = @('ca-pim-web'); engine = @('ca-pim-engine'); requests = @('ca-pim-requests') }
}

function Get-PimInstallNameSet {
    # PURE. The whole name table for a setup run: -New = the CR5 names, else today's.
    param([switch]$New)
    if ($New) { return (Get-PimInstallNameNewDefaults) }
    return (Get-PimInstallNameDefaults)
}

function Get-PimInstallNameCandidates {
    <#
      PURE.
      -Preferred (a name the caller already knows) goes first.
    #>
    param([Parameter(Mandatory)][string]$Role, [AllowEmptyString()][string]$Preferred = '')
    $d = Get-PimInstallNameDefaults
    if (-not $d.Contains($Role)) { throw "Get-PimInstallNameCandidates: unknown role '$Role' (known: $((Get-PimInstallNameRoles) -join ', '))" }
    $n = Get-PimInstallNameNewDefaults
    $lg = Get-PimInstallNameLegacyNames
    $legacy = @(if ($lg.ContainsKey($Role)) { $lg[$Role] })
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($x in @(@("$Preferred".Trim(), "$($d[$Role])", "$($n[$Role])") + $legacy)) { if ((Test-PimInstallNameValue $x) -and -not $out.Contains($x)) { [void]$out.Add($x) } }
    return @($out.ToArray())
}

function Test-PimInstallNameIsRole {
    # PURE. Is -Name one of the names -Role carries at any install (today's or the CR5 one; case-insensitive)?
    param([Parameter(Mandatory)][string]$Role, [AllowEmptyString()][string]$Name)
    $n = "$Name".Trim(); if (-not $n) { return $false }
    return [bool](@(Get-PimInstallNameCandidates -Role $Role | Where-Object { $_ -ieq $n }).Count)
}

function Get-PimInstallIdentityNames {
    <#
      PURE. One identity per role, id-pim-<role>.
    #>
    return [ordered]@{ web = 'id-pim-web'; engine = 'id-pim-engine'; updater = 'id-pim-updater'; mcp = 'id-pim-mcp' }
}

function Test-PimNewInstallNamesSwitch {
    <#
      The setup switch for CR5 step 2 -- ON BY DEFAULT: a NEW install gets ca-pim-manager / caj-pim-engine / caj-pim-updater
      (3.0.68: the web app is never renamed; jobs are caj-pim-<purpose>; before 3.0.68 ca-pim-web / ca-pim-engine). An
      EXISTING install keeps its names whatever this says (Resolve-PimSetupInstallNameChoice reads the resource group).
      -Explicit (a bound -NewInstallNames / a config value) wins; else $env:PIM_Setup_NewInstallNames, else
      $global:PIM_Setup_NewInstallNames:
      1 / true / yes / on = on, anything else given = off. Nothing given = ON.
    #>
    param([AllowNull()][object]$Explicit = $null)
    $on = { param($v) return ("$v".Trim() -match '^(?i)(1|true|yes|on)$') }
    if ($null -ne $Explicit -and "$Explicit".Trim() -ne '') { return [bool](& $on $Explicit) }
    if ("$($env:PIM_Setup_NewInstallNames)".Trim()) { return [bool](& $on $env:PIM_Setup_NewInstallNames) }
    if ($null -ne $global:PIM_Setup_NewInstallNames) { return [bool](& $on $global:PIM_Setup_NewInstallNames) }
    return $true
}

function Resolve-PimSetupInstallNameChoice {
    <#
      PURE. Which name set a setup run uses in ONE resource group, from what is already there (Azure cannot rename):
        today's web app / engine or updater job present -> today's names (an existing install; a requested switch is refused)
        a CR5 web app / engine or updater job present    -> the CR5 names (an install made with them, re-run without the switch)
        nothing of PIM present                           -> what was requested (-RequestNew)
        the resource group could not be read (-ReadOk:$false) and new names requested -> today's names (never guess "new")
      -ExistingApps / -ExistingJobs: the container app / job names in the group. Returns @{ useNew; reason; refused; existing }.
      JOB-RENAME (3.0.68): the web app is never renamed (ca-pim-manager at every install), so the JOBS decide: a standard /
      legacy-CR5 engine or updater job (caj-pim-engine, caj-pim-updater, ca-pim-engine) or the legacy web ca-pim-web = an
      install on the new names -- also a RENAMED install, whose old jobs are kept (disabled) beside the new ones. -existing
      carries the names the group really holds per role (web / engine / updater), so a re-run never makes a second one.
    #>
    param([bool]$RequestNew = $false, [string[]]$ExistingApps = @(), [string[]]$ExistingJobs = @(), [bool]$ReadOk = $true)
    $d = Get-PimInstallNameDefaults; $n = Get-PimInstallNameNewDefaults; $lg = Get-PimInstallNameLegacyNames
    $apps = @(@($ExistingApps) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    $jobs = @(@($ExistingJobs) | ForEach-Object { "$_".Trim().ToLowerInvariant() } | Where-Object { $_ })
    $newEngine = @(@($n.engine) + @($lg.engine)); $newWeb = @($lg.web)
    $hasNewJobs = [bool](@($jobs | Where-Object { $newEngine -contains $_ -or $_ -eq $n.updater }).Count)
    $hasNewWeb  = [bool](@($apps | Where-Object { $newWeb -contains $_ }).Count)
    $hasToday   = ($apps -contains $d.web) -or ($jobs -contains $d.engine) -or ($jobs -contains $d.updater)
    $first = { param($have, $want) foreach ($w in @($want)) { if ($have -contains "$w".ToLowerInvariant()) { return "$w" } }; return '' }
    if ($hasNewJobs -or $hasNewWeb) {
        $ex = @{ web = (& $first $apps (@($newWeb) + @($n.web))); engine = (& $first $jobs $newEngine); updater = (& $first $jobs @($n.updater)) }
        $renamed = ($jobs -contains $d.engine) -or ($jobs -contains $d.updater)
        return @{ useNew = $true; refused = $false; existing = $ex
                  reason = $(if ($renamed) { "this install's jobs were renamed to the standard names ($($ex.engine) / $($ex.updater); the old jobs are kept, disabled) -- kept" } else { "this install already runs with the new names ($(@($ex.web, $ex.engine) | Where-Object { $_ }) -join ' / ')) -- kept" }) }
    }
    if ($hasToday) {
        if ($RequestNew) { return @{ useNew = $false; refused = $true; reason = "this resource group already runs PIM Manager under today's names ($($d.web) / $($d.engine)) -- Azure cannot rename a container app or job, so the install keeps them (Rename-PimJobs.ps1 moves its jobs)" } }
        return @{ useNew = $false; refused = $false; reason = "today's names (an existing install)" }
    }
    if ($RequestNew -and -not $ReadOk) { return @{ useNew = $false; refused = $true; reason = 'the resource group could not be read, so a new install cannot be proven -- today''s names are used' } }
    if ($RequestNew) { return @{ useNew = $true; refused = $false; reason = 'a new install with the new names (PIM_Setup_NewInstallNames)' } }
    return @{ useNew = $false; refused = $false; reason = "today's names (PIM_Setup_NewInstallNames is off)" }
}

# THE DISPLAY NAMES PEOPLE READ
# "Short code in Azure, full name where people read": the product is PIM Manager, never PIM4EntraPS. These helpers map a
# display name PIM gave an object in earlier releases to the name it carries now, and back -- so every FINDER can look for
# both (an object the update renamed must still be found by the setup scripts, and vice versa). Only names PIM itself gave
# are mapped: a name a customer chose is never one of them. Kept: the mailbox ADDRESS, mailNickname, the Exchange scope.
function Test-PimSenderOldDisplayName {
    # PURE. 'PIM4EntraPS Engine (notifications)', 'PIM4EntraPS Engine (<part>, notifications)', and the never-approved 'PIM
    # Manager (notifications)' / 'PIM Manager (<part>, notifications)' that 2.4.647-2.4.650 wrote.
    param([AllowEmptyString()][string]$Name)
    return [bool]("$Name".Trim() -match '^(?i)(PIM4EntraPS Engine|PIM Manager) \((.+, )?notifications\)$')
}

function ConvertTo-PimNewDisplayName {
    # PURE. The display name an object PIM named in an earlier release carries now ('' = not one of PIM's old names).
    param([AllowEmptyString()][string]$Name)
    $s = "$Name".Trim()
    # The SENDER MAILBOX: every one is 'PIM Manager' -- no '(notifications)', no install / ring part; the address tells them
    # apart.
    if (Test-PimSenderOldDisplayName $s) { return 'PIM Manager' }
    if ($s -match '^(?i)PIM4EntraPS Engine(?<r>( .*)?)$')  { return "PIM Manager Engine$($Matches['r'])" }
    if ($s -match '^(?i)PIM4EntraPS Deploy(?<r>( .*)?)$')  { return "PIM Manager Deploy$($Matches['r'])" }
    if ($s -match '^(?i)PIM4EntraPS Manager(?<r>( .*)?)$') { return "PIM Manager$($Matches['r'])" }
    return ''
}

function ConvertTo-PimOldDisplayName {
    # PURE. The earlier-release name of a display name PIM gives now ('' = not one of PIM's names).
    param([AllowEmptyString()][string]$Name)
    $s = "$Name".Trim()
    if ($s -match '^(?i)PIM Manager \(notifications\)$') { return 'PIM4EntraPS Engine (notifications)' }
    if ($s -match '^(?i)PIM Manager Engine(?<r>( .*)?)$')  { return "PIM4EntraPS Engine$($Matches['r'])" }
    if ($s -match '^(?i)PIM Manager Deploy(?<r>( .*)?)$')  { return "PIM4EntraPS Deploy$($Matches['r'])" }
    if ($s -match '^(?i)PIM Manager(?<r>( .*)?)$')         { return "PIM4EntraPS Manager$($Matches['r'])" }
    return ''
}

function Get-PimDisplayNameForms {
    # PURE. -Name and its other form (earlier / current release), -Name first: what a finder searches for.
    param([AllowEmptyString()][string]$Name)
    $s = "$Name".Trim()
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($x in @($s, (ConvertTo-PimNewDisplayName $s), (ConvertTo-PimOldDisplayName $s))) {
        if ("$x".Trim() -and -not @($out | Where-Object { $_ -ieq "$x" }).Count) { [void]$out.Add("$x") }
    }
    return @($out.ToArray())
}

function Test-PimDisplayNameIsNewerForm {
    # PURE. Is -Current the CURRENT form of -Wanted (an old name)? A setup script that still asks for the old name must
    # then leave the object alone -- never rename it back.
    param([AllowEmptyString()][string]$Current, [AllowEmptyString()][string]$Wanted)
    $nw = ConvertTo-PimNewDisplayName $Wanted
    return [bool]($nw -and "$Current".Trim() -ieq $nw)
}

function Test-PimRenameDisplayNamesSwitch {
    <#
      The update's switch for CR5 item 5 (OFF by default until the owner switches it on): -Explicit (a stored setting the
      caller read, pim.Settings 'PIM_Update_RenameDisplayNames') wins; else $env:PIM_Update_RenameDisplayNames, else
      $global:PIM_Update_RenameDisplayNames. 1 / true / yes / on = on.
    #>
    param([AllowNull()][object]$Explicit = $null)
    $on = { param($v) return ("$v".Trim() -match '^(?i)(1|true|yes|on)$') }
    if ($null -ne $Explicit -and "$Explicit".Trim() -ne '') { return [bool](& $on $Explicit) }
    if ("$($env:PIM_Update_RenameDisplayNames)".Trim()) { return [bool](& $on $env:PIM_Update_RenameDisplayNames) }
    if ($null -ne $global:PIM_Update_RenameDisplayNames) { return [bool](& $on $global:PIM_Update_RenameDisplayNames) }
    return $false
}

function Test-PimInstallNameValue {
    # PURE. An Azure resource / group name we accept from a record or a variable: 2-90 of letters, digits, '-', '_', '.'.
    param([AllowNull()][string]$Value)
    return [bool]("$Value".Trim() -match '^[A-Za-z0-9][A-Za-z0-9._-]{1,89}$')
}

function Get-PimInstallNameFromEnvironment {
    # The value an existing install carries in its environment for -Role ('' = none). The tick's id (/.../jobs/<name>)
    # names the engine too.
    param([Parameter(Mandatory)][string]$Role)
    $vars = switch ($Role) {
        'web'           { @('PIM_ManagerApp') }
        'engine'        { @('PIM_TickJobName', 'PIM_ENGINE_JOB_NAME') }   # JOB-RENAME switches these (Rename-PimJobs.ps1)
        'updater'       { @('PIM_UpdateJobName') }
        'sqlAdminGroup' { @('PIM_SqlAdminGroupName', 'PIM_SQL_ADMIN_GROUP') }
        default         { @() }
    }
    foreach ($v in $vars) { $x = "$([Environment]::GetEnvironmentVariable($v))".Trim(); if (Test-PimInstallNameValue $x) { return $x } }
    if ($Role -eq 'engine') {
        $id = "$env:PIM_TickJobId".Trim()
        $m = [regex]::Match($id, '(?i)/providers/Microsoft\.App/jobs/([^/]+)$')
        if ($m.Success -and (Test-PimInstallNameValue $m.Groups[1].Value)) { return $m.Groups[1].Value }
    }
    return ''
}

function Get-PimInstallNamesRecord {
    <#
      The stored install record (pim.Settings 'InstallNames'), read ONCE per process and cached; $null when there is none
      or it cannot be read (never throws). $global:PIM_InstallNames, when set, is the record (preloaded / tests).
      -Refresh reads again.
    #>
    param([switch]$Refresh)
    if ($null -ne $global:PIM_InstallNames) { return $global:PIM_InstallNames }
    if (-not $Refresh -and $script:PimInstallNamesRead) { return $script:PimInstallNamesCache }
    $rec = $null
    try {
        $cs = $null
        if ("$($global:PIM_EngineSqlCs)".Trim()) { $cs = "$($global:PIM_EngineSqlCs)" }
        elseif (Get-Command Get-PimSqlSettingsConnectionString -ErrorAction SilentlyContinue) { $cs = Get-PimSqlSettingsConnectionString }
        if ("$cs".Trim() -and (Get-Command Get-PimSqlSetting -ErrorAction SilentlyContinue)) {
            $rec = Get-PimSqlSetting -ConnectionString $cs -Name 'InstallNames'
            if ($rec -is [string]) { try { $rec = $rec | ConvertFrom-Json } catch { $rec = $null } }
        }
    } catch { $rec = $null }
    $script:PimInstallNamesCache = $rec
    $script:PimInstallNamesRead = $true
    return $rec
}

function Get-PimInstallName {
    <#
      THE name of one part of this installation. -Role: web | engine | updater | asbuilt | asbuiltIdentity | sqlAdminGroup |
      publish | downlink | requests | dbinit | dbinitIdentity. Record -> environment -> today's name (see the header). -Record overrides the stored record
      (a caller that already holds it; tests). Never throws for a known role; an unknown role throws (a typo must not
      silently become someone else's resource).
    #>
    param([Parameter(Mandatory)][string]$Role, [AllowNull()][object]$Record = $null, [switch]$NoRecord)
    $defaults = Get-PimInstallNameDefaults
    if (-not $defaults.Contains($Role)) { throw "Get-PimInstallName: unknown role '$Role' (known: $((Get-PimInstallNameRoles) -join ', '))" }
    $rec = if ($NoRecord) { $null } elseif ($null -ne $Record) { $Record } else { Get-PimInstallNamesRecord }
    if ($null -ne $rec) {
        $v = ''
        if ($rec -is [System.Collections.IDictionary]) { if ($rec.Contains($Role)) { $v = "$($rec[$Role])".Trim() } }
        elseif ($rec.PSObject.Properties[$Role]) { $v = "$($rec.$Role)".Trim() }
        if (Test-PimInstallNameValue $v) { return $v }
    }
    $e = Get-PimInstallNameFromEnvironment -Role $Role
    if ($e) { return $e }
    return [string]$defaults[$Role]
}

function New-PimInstallNamesRecord {
    <#
      PURE. The record the updater stores: -Names (role -> name; empty / invalid left out) merged over -Current (what is
      stored). A role the caller does not know keeps its stored value. Returns @{ record; changed }.
    #>
    param([hashtable]$Names = @{}, [AllowNull()][object]$Current = $null, [datetime]$NowUtc = [datetime]::UtcNow)
    $out = [ordered]@{}
    foreach ($r in (Get-PimInstallNameRoles)) {
        $cur = ''
        if ($null -ne $Current) {
            if ($Current -is [System.Collections.IDictionary]) { if ($Current.Contains($r)) { $cur = "$($Current[$r])".Trim() } }
            elseif ($Current.PSObject.Properties[$r]) { $cur = "$($Current.$r)".Trim() }
        }
        $new = if ($Names.ContainsKey($r)) { "$($Names[$r])".Trim() } else { '' }
        if (Test-PimInstallNameValue $new) { $out[$r] = $new } elseif (Test-PimInstallNameValue $cur) { $out[$r] = $cur }
    }
    $changed = $false
    foreach ($r in @($out.Keys)) {
        $cur = ''
        if ($null -ne $Current) {
            if ($Current -is [System.Collections.IDictionary]) { if ($Current.Contains($r)) { $cur = "$($Current[$r])".Trim() } }
            elseif ($Current.PSObject.Properties[$r]) { $cur = "$($Current.$r)".Trim() }
        }
        if ($cur -ne $out[$r]) { $changed = $true }
    }
    $out['recordedUtc'] = $NowUtc.ToUniversalTime().ToString('o')
    return @{ record = $out; changed = $changed }
}

# The identity mover switched the docs job to its standard identity id-pim-docs but left the install record naming
# id-pim-asbuilt, so the updater's as-built converge put the old identity back and checked the old one's write right. The
# mover now writes the moved role's identity name into the record THROUGH THE DATABASE JOB (PIM_DBINIT_INSTALL_NAMES, the
# same job and identity that already makes its database user -- no new right) and the job reads it back. ONLY the identity
# names of the record are accepted here, and only standard id-pim-<word> values.
function Get-PimInstallNamesIdentityKeys {
    # PURE. LITERAL. The record keys that hold an IDENTITY name, by the mover's role word.
    return [ordered]@{ asbuilt = @('asbuiltIdentity'); dbinit = @('dbinitIdentity') }
}

function Get-PimInstallNamesDbInitSettingName { return 'PIM_DBINIT_INSTALL_NAMES' }

function ConvertTo-PimInstallNamesIdentityAsk {
    <#
      PURE. The database job's PIM_DBINIT_INSTALL_NAMES (JSON object: record key -> identity name) -> @{ ok; names; reason }.
      REFUSED: not JSON / not an object / empty / a key that is not an identity key of the record / a value that is not a
      standard id-pim-<word> name. Nothing else of the record can be changed through it.
    #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    $t = "$Value".Trim()
    if (-not $t) { return @{ ok = $false; names = @{}; reason = "$(Get-PimInstallNamesDbInitSettingName) is empty" } }
    $o = $null
    try { $o = $t | ConvertFrom-Json -ErrorAction Stop } catch { return @{ ok = $false; names = @{}; reason = "$(Get-PimInstallNamesDbInitSettingName) is not valid JSON: $($_.Exception.Message)" } }
    if ($null -eq $o -or $o -is [string] -or $o -is [array] -or $o -is [ValueType]) { return @{ ok = $false; names = @{}; reason = "$(Get-PimInstallNamesDbInitSettingName) is not a JSON object" } }
    $allowed = @((Get-PimInstallNamesIdentityKeys).Values | ForEach-Object { $_ })
    $names = @{}
    foreach ($p in @($o.PSObject.Properties)) {
        $k = "$($p.Name)".Trim(); $v = "$($p.Value)".Trim()
        $hit = @($allowed | Where-Object { $_ -ceq $k })
        if (-not $hit.Count) { return @{ ok = $false; names = @{}; reason = "'$k' is not an identity name of the install record (allowed: $($allowed -join ', '))" } }
        if ($v -cnotmatch '^id-pim-[a-z0-9]+$') { return @{ ok = $false; names = @{}; reason = "'$v' ($k) is not a standard id-pim-<role> identity name" } }
        $names[$k] = $v
    }
    if (-not $names.Count) { return @{ ok = $false; names = @{}; reason = "$(Get-PimInstallNamesDbInitSettingName) names no identity" } }
    return @{ ok = $true; names = $names; reason = '' }
}

function Invoke-PimInstallNamesIdentityStep {
    <#
      The database job's 'install-names' step: -Read { <the stored record or $null> } (a read that THROWS fails the step --
      never read as "nothing stored"), New-PimInstallNamesRecord merges -Names over it (every other key kept), -Write
      { param($record) } only when it changed, then -Read again and every asked name must be there. Never throws:
      @{ ok; changed; record; lines }.
    #>
    param([Parameter(Mandatory)][hashtable]$Names, [Parameter(Mandatory)][scriptblock]$Read, [Parameter(Mandatory)][scriptblock]$Write)
    $lines = New-Object System.Collections.Generic.List[string]
    $want = (@($Names.Keys | Sort-Object) | ForEach-Object { "$_=$($Names[$_])" }) -join ', '
    $cur = $null
    try { $cur = & $Read } catch { $lines.Add("install names NOT written: the stored record could not be read ($($_.Exception.Message)) -- refusing to overwrite an unread record"); return @{ ok = $false; changed = $false; record = $null; lines = @($lines.ToArray()) } }
    if ($cur -is [string] -and "$cur".Trim()) { $lines.Add('install names NOT written: the stored InstallNames is not a JSON object -- refusing to overwrite it'); return @{ ok = $false; changed = $false; record = $null; lines = @($lines.ToArray()) } }
    $m = New-PimInstallNamesRecord -Names $Names -Current $cur
    if ($m.changed) {
        try { & $Write ([pscustomobject]$m.record) } catch { $lines.Add("install names NOT written ($want): $($_.Exception.Message)"); return @{ ok = $false; changed = $false; record = $null; lines = @($lines.ToArray()) } }
    }
    $back = $null
    try { $back = & $Read } catch { $lines.Add("install names written but NOT read back: $($_.Exception.Message)"); return @{ ok = $false; changed = $m.changed; record = $null; lines = @($lines.ToArray()) } }
    $bad = @()
    foreach ($k in @($Names.Keys)) {
        $v = ''
        if ($null -ne $back) {
            if ($back -is [System.Collections.IDictionary]) { if ($back.Contains($k)) { $v = "$($back[$k])".Trim() } }
            elseif ($back.PSObject.Properties[$k]) { $v = "$($back.$k)".Trim() }
        }
        if ($v -cne "$($Names[$k])") { $bad += "$k reads back '$v', not '$($Names[$k])'" }
    }
    if ($bad.Count) { $lines.Add("install names did NOT land: $($bad -join '; ')"); return @{ ok = $false; changed = $m.changed; record = $back; lines = @($lines.ToArray()) } }
    $lines.Add("install names verified: $want$(if ($m.changed) { ' (written)' } else { ' (already recorded)' })")
    return @{ ok = $true; changed = $m.changed; record = $back; lines = @($lines.ToArray()) }
}

# Two user-assigned identities of an install carry the installation token in their name today:
#   the image-pull identity       id-pim-<token>      -> standard id-pim-pull      (its ONLY right: AcrPull on acrpim<token>)
#   the private-SQL setup identity id-pim-sql-<token> -> standard id-pim-sqlsetup  (private SQL only: Entra admin of the SQL
#                                                        server / member of grp-pim-sql-admins, the temporary Key Vault
#                                                        Secrets Officer on the one secret pim-first-superadmin)
# A NEW install creates the standard names. An EXISTING install keeps its old names until the programme's rename run moves
# it -- never a code change. So every lookup below is ORDERED and EXPLICIT: (1) a name the caller already knows, (2) the
# standard name, (3) the old name built from the token, (4) the ONE identity that matches the old name's pattern (never a
# guess between several). The old-pattern step can never pick a standard role identity (id-pim-web, id-pim-docs, ...):
# every standard name is refused by name first, and the pull pattern needs a digit (no standard role word has one).
function Get-PimPullIdentityName { return 'id-pim-pull' }
function Get-PimSqlSetupIdentityName { return 'id-pim-sqlsetup' }

function Get-PimStandardIdentityNames {
    <#
      PURE. Every standard id-pim-<role> identity name (PIM-StandardNames.ps1), plus names that are not the standard's but are never an
      install's pull or SQL setup identity either: id-pim-mcp, the docs role's earlier id-pim-asbuilt, the hybrid worker's role word.
      Without the list: those and the two names this file itself needs (Test-PimStandardNamesKnown says which it is).
    #>
    $std = @(); if (Get-Command Get-PimStandardNameTable -ErrorAction SilentlyContinue) { try { $std = @(Get-PimStandardNameTable | ForEach-Object { "$($_.identity)".Trim() } | Where-Object { $_ }) } catch { $std = @() } }
    return @(@($std) + @('id-pim-mcp', 'id-pim-asbuilt', 'id-pim-hybrid-worker', (Get-PimPullIdentityName), (Get-PimSqlSetupIdentityName)) | Select-Object -Unique)
}

function Test-PimStandardNamesKnown {
    <# PURE. Is the list of standard names loaded and not empty? Never throws. #>
    if (-not (Get-Command Get-PimStandardNameTable -ErrorAction SilentlyContinue)) { return $false }
    try { return [bool](@(Get-PimStandardNameTable | Where-Object { "$($_.identity)".Trim() }).Count) } catch { return $false }
}

function Test-PimStandardIdentityName {
    # PURE. Is -Name one of the standard / role identity names (case-insensitive)?
    param([AllowEmptyString()][string]$Name)
    $n = "$Name".Trim(); if (-not $n) { return $false }
    return [bool](@(Get-PimStandardIdentityNames | Where-Object { $_ -ieq $n }).Count)
}

function Get-PimInstallOwnNames {
    <#
      The names that are THIS installation's own -- its apps, jobs and identities: what the install record says (-Record; else what
      Get-PimInstallName answers), every name a PIM role can carry, and the standard's (PIM-StandardNames.ps1). -Also = names the caller runs
      with. Something else in the same resource group is not PIM's own, whoever made it. Test with Test-PimInstallOwnName.
    #>
    param([AllowNull()][object]$Record = $null, [AllowEmptyCollection()][string[]]$Also = @())
    $out = [System.Collections.Generic.List[string]]::new()
    $add = { param($x) $x = "$x".Trim().ToLowerInvariant(); if ($x -and -not $out.Contains($x)) { $out.Add($x) } }
    foreach ($r in @(Get-PimInstallNameRoles | Where-Object { $_ -ne 'sqlAdminGroup' })) {
        & $add (Get-PimInstallName -Role $r -Record $Record)
        foreach ($c in @(Get-PimInstallNameCandidates -Role $r)) { & $add $c }
    }
    if (Get-Command Get-PimStandardNameTable -ErrorAction SilentlyContinue) { try { foreach ($t in @(Get-PimStandardNameTable)) { foreach ($c in @($t.jobs) + @($t.app)) { & $add $c } } } catch { Write-Verbose "standard names not read: $($_.Exception.Message)" } }
    foreach ($c in @(Get-PimStandardIdentityNames) + @($Also)) { & $add $c }
    return $out.ToArray()
}

function Test-PimInstallOwnName {
    <# PURE. Is -Name one of -Own (Get-PimInstallOwnNames)? A managed tenant's pull job may carry its number: ca-pim-downlink-s<n>. #>
    param([AllowNull()][AllowEmptyString()][string]$Name, [AllowEmptyCollection()][string[]]$Own = @())
    $x = "$Name".Trim().ToLowerInvariant(); if (-not $x) { return $false }
    return [bool]($Own -contains $x -or $x -cmatch '^caj?-pim-downlink-s\d+$')
}

function Test-PimOldPullIdentityName {
    <#
      PURE. The OLD image-pull identity name id-pim-<token> (naming-standard.json oldNames pattern ^id-pim-[a-z]*[0-9][a-z0-9]*$).
      Never a standard / role identity, never the SQL setup identity id-pim-sql-*. With -Token only id-pim-<token> itself.
      Without the list of standard names a token without a digit is refused too: it could spell a role.
    #>
    param([AllowEmptyString()][string]$Name, [AllowEmptyString()][string]$Token = '')
    $n = "$Name".Trim().ToLowerInvariant()
    if (-not $n -or (Test-PimStandardIdentityName $n) -or $n -like 'id-pim-sql*') { return $false }
    $t = "$Token".Trim().ToLowerInvariant()
    if ($t) { return ($n -ceq "id-pim-$t" -and ((Test-PimStandardNamesKnown) -or $n -cmatch '^id-pim-[a-z]*[0-9][a-z0-9]*$')) }
    return ($n -cmatch '^id-pim-[a-z]*[0-9][a-z0-9]*$')
}

function Test-PimOldSqlSetupIdentityName {
    <#
      PURE. The OLD private-SQL setup identity name id-pim-sql-<token> (naming-standard.json oldNames pattern
      ^id-pim-sql-[a-z0-9]+$). Never a standard name. With -Token only id-pim-sql-<token> itself.
    #>
    param([AllowEmptyString()][string]$Name, [AllowEmptyString()][string]$Token = '')
    $n = "$Name".Trim().ToLowerInvariant()
    if (-not $n -or (Test-PimStandardIdentityName $n)) { return $false }
    $t = "$Token".Trim().ToLowerInvariant()
    if ($t) { return ($n -ceq "id-pim-sql-$t") }
    return ($n -cmatch '^id-pim-sql-[a-z0-9]+$')
}

function Test-PimPullIdentityName {
    # PURE. Is -Name an install's image-pull identity -- the standard id-pim-pull or an old id-pim-<token>?
    param([AllowEmptyString()][string]$Name)
    return ("$Name".Trim() -ieq (Get-PimPullIdentityName)) -or (Test-PimOldPullIdentityName -Name $Name)
}

function Test-PimSqlSetupIdentityName {
    # PURE. Is -Name an install's private-SQL setup identity -- the standard id-pim-sqlsetup or an old id-pim-sql-<token>?
    param([AllowEmptyString()][string]$Name)
    return ("$Name".Trim() -ieq (Get-PimSqlSetupIdentityName)) -or (Test-PimOldSqlSetupIdentityName -Name $Name)
}

function Get-PimInstallIdentityCandidates {
    <#
      PURE. The names to look up, IN ORDER, for -Role pull | sqlsetup: -Preferred (a name the caller already knows), the
      standard name, then the old name from -Token (id-pim-<token> / id-pim-sql-<token>; only when it is a valid old name --
      a token that would spell a standard role name is never used).
    #>
    param([Parameter(Mandatory)][ValidateSet('pull', 'sqlsetup')][string]$Role, [AllowEmptyString()][string]$Token = '', [AllowEmptyString()][string]$Preferred = '')
    $t = "$Token".Trim().ToLowerInvariant()
    $out = New-Object System.Collections.Generic.List[string]
    $add = { param($x) $x = "$x".Trim(); if ($x -and -not @($out | Where-Object { $_ -ieq $x }).Count) { [void]$out.Add($x) } }
    & $add $Preferred
    if ($Role -eq 'pull') {
        & $add (Get-PimPullIdentityName)
        if ($t -and (Test-PimOldPullIdentityName -Name "id-pim-$t" -Token $t)) { & $add "id-pim-$t" }
    } else {
        & $add (Get-PimSqlSetupIdentityName)
        if ($t -and (Test-PimOldSqlSetupIdentityName -Name "id-pim-sql-$t" -Token $t)) { & $add "id-pim-sql-$t" }
    }
    return @($out.ToArray())
}

function Select-PimInstallIdentity {
    <#
      PURE. Pick the install's -Role pull | sqlsetup identity from -Identities (the resource group's user-assigned identities:
      objects with name, or only id). Order: each Get-PimInstallIdentityCandidates name (exact, case-insensitive), then the
      ONE identity matching the old pattern (more than one = none, with a note). -Exclude: names never chosen (e.g. an
      identity a container app carries). Returns @{ identity; name; source = preferred|standard|old-name|old-pattern|'';
      note }.
    #>
    param([Parameter(Mandatory)][ValidateSet('pull', 'sqlsetup')][string]$Role, [AllowEmptyCollection()][object[]]$Identities = @(),
          [AllowEmptyString()][string]$Token = '', [AllowEmptyString()][string]$Preferred = '', [AllowEmptyCollection()][string[]]$Exclude = @())
    $nameOf = { param($o) $n = ''
        if ($o -is [string]) { $n = $o } elseif ($o -is [System.Collections.IDictionary]) { $n = "$($o['name'])"; if (-not $n) { $n = "$($o['id'])" } }
        elseif ($null -ne $o) { $n = "$($o.name)"; if (-not $n) { $n = "$($o.id)" } }
        return (@("$n" -split '/' | Where-Object { $_ })[-1]) }
    $ex = @($Exclude | Where-Object { "$_".Trim() } | ForEach-Object { (@("$_" -split '/' | Where-Object { $_ })[-1]).ToLowerInvariant() })
    $ids = @(@($Identities) | Where-Object { $null -ne $_ -and "$(& $nameOf $_)".Trim() -and $ex -notcontains "$(& $nameOf $_)".ToLowerInvariant() })
    $std = if ($Role -eq 'pull') { Get-PimPullIdentityName } else { Get-PimSqlSetupIdentityName }
    $res = @{ identity = $null; name = ''; source = ''; note = '' }
    foreach ($c in @(Get-PimInstallIdentityCandidates -Role $Role -Token $Token -Preferred $Preferred)) {
        $hit = @($ids | Where-Object { "$(& $nameOf $_)" -ieq $c })[0]
        if ($null -ne $hit) {
            $res.identity = $hit; $res.name = "$(& $nameOf $hit)"
            $res.source = if ("$Preferred".Trim() -and $c -ieq "$Preferred".Trim()) { 'preferred' } elseif ($c -ieq $std) { 'standard' } else { 'old-name' }
            return $res
        }
    }
    $pat = @($ids | Where-Object { $n = "$(& $nameOf $_)"; if ($Role -eq 'pull') { Test-PimOldPullIdentityName -Name $n } else { Test-PimOldSqlSetupIdentityName -Name $n } })
    if ($pat.Count -eq 1) { $res.identity = $pat[0]; $res.name = "$(& $nameOf $pat[0])"; $res.source = 'old-pattern'; return $res }
    $what = if ($Role -eq 'pull') { 'image-pull' } else { 'private-SQL setup' }
    if ($pat.Count -gt 1) { $res.note = "$($pat.Count) old $what identities ($(@($pat | ForEach-Object { & $nameOf $_ }) -join ', ')) -- none is guessed; name it explicitly" }
    else { $res.note = "no $what identity ($std or its old name) in the resource group" }
    return $res
}

function Test-PimSqlSetupAdminCurrent {
    <#
      PURE. The deploy's freshness probe for a PRIVATE-SQL install (Invoke-PimDeployAll Test-HostingPrereqsPresent): is the
      SQL server administered by the install's SQL setup identity? CURRENT when
        (a) the server's Entra admin IS the setup identity (single-principal design), or
        (b) the server's Entra admin is the SQL admin GROUP (by login = -GroupName, or the admin SID = -GroupObjectId) AND the
            setup identity is a member of it (-GroupMemberIds: the group's member object ids, $null = not readable).
      Returns $true (current), $false (not current) or $null (the group's members could not be read: undetermined).
    #>
    param([AllowEmptyString()][string]$AdminSid, [AllowEmptyString()][string]$AdminLogin, [AllowEmptyString()][string]$SetupObjectId,
          [AllowEmptyString()][string]$GroupName = 'grp-pim-sql-admins', [AllowEmptyString()][string]$GroupObjectId = '',
          [AllowNull()][object[]]$GroupMemberIds = $null)
    $sid = "$AdminSid".Trim().ToLowerInvariant(); $oid = "$SetupObjectId".Trim().ToLowerInvariant()
    if (-not $oid -or -not $sid) { return $false }
    if ($sid -eq $oid) { return $true }
    $isGroup = ("$GroupName".Trim() -and "$AdminLogin".Trim() -ieq "$GroupName".Trim()) -or ("$GroupObjectId".Trim() -and $sid -eq "$GroupObjectId".Trim().ToLowerInvariant())
    if (-not $isGroup) { return $false }
    if ($null -eq $GroupMemberIds) { return $null }
    return [bool](@(@($GroupMemberIds) | Where-Object { "$_".Trim().ToLowerInvariant() -eq $oid }).Count)
}

# ===== END inlined helper: ../../engine/_shared/PIM-InstallNames.ps1 =====

$script:PimInstallProBaseUrl = 'https://invardia.com'
$script:PimInstallProProduct = 'pim-manager'
$script:PimInstallSupportMail = 'support@invardia.com'
$script:PimInstallArmAudience = 'https://management.azure.com'
# the Microsoft Azure CLI first-party public client APP ID, used over REST (not the az program) -- pre-authorised for ARM in
# every tenant; the same id PIM-Rest's browser sign-in uses (Get-PimInteractiveClientId)
$script:PimInstallSignInClientId = '04b07795-8ddb-461a-bbee-02f9e1bf7b46'
$script:PimInstallGuidRx = '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'

function Resolve-PimInstallPackageRing {
    <#
      PURE. WHICH RING'S PACKAGE the Pro copy downloads.
        -Given      the -UpdateRing the person typed ('' = not given)                          -> that ring, source 'given'
        -RecordRing Invardia's recorded ring for this install (-1 = no answer / not available)   -> that ring, source 'record'
        -Job        @{ ok; ring ('' = no updater job: a NEW install); reason } -- the install's ca-pim-update PIM_UPDATE_RING
                    read through ARM with the same sign-in                                       -> that ring, source 'job'
        nothing recorded and no updater job                                                      -> 3, source 'new'
      A re-run is NEVER given ring 3's package by default: when the job could not be READ (403, 5xx, a value that is not a
      ring) the answer is ok = $false with one calm line asking for -UpdateRing -- never a guess.
      Returns @{ ok; ring; source; line; reason }.
    #>
    param([AllowEmptyString()][string]$Given = '', [int]$RecordRing = -1, [AllowNull()][object]$Job = $null)
    $g = "$Given".Trim()
    if ($g) {
        if ($g -notmatch '^[0-3]$') { return @{ ok = $false; ring = -1; source = ''; line = ''; reason = "-UpdateRing '$g' is not a ring" } }
        return @{ ok = $true; ring = [int]$g; source = 'given'; line = "Update ring $g (as given)"; reason = '' }
    }
    if ($RecordRing -ge 0 -and $RecordRing -le 3) { return @{ ok = $true; ring = $RecordRing; source = 'record'; line = "Update ring $RecordRing (this installation's ring, as Invardia records it)"; reason = '' } }
    if ($null -eq $Job -or -not $Job.ok) {
        $why = if ($null -ne $Job -and "$($Job.reason)".Trim()) { " ($("$($Job.reason)".Trim()))" } else { '' }
        return @{ ok = $false; ring = -1; source = ''; line = ''; reason = "this installation's update ring could not be read$why -- run the command again with -UpdateRing <the ring of this installation>, or check your access to its resource group" }
    }
    $jr = "$($Job.ring)".Trim()
    if (-not $jr) { return @{ ok = $true; ring = 3; source = 'new'; line = 'Update ring 3 (a new installation)'; reason = '' } }
    if ($jr -notmatch '^(?i)(ring)?([0-3])$') { return @{ ok = $false; ring = -1; source = ''; line = ''; reason = "this installation's updater carries the ring '$jr', which is not a ring -- run the command again with -UpdateRing <the ring of this installation>" } }
    $r = [int]$Matches[2]
    return @{ ok = $true; ring = $r; source = 'job'; line = "Update ring $r (this installation's own ring, kept)"; reason = '' }
}

function Get-PimInstallJobRing {
    <#
      The install's updater ring, read through ARM with the person's (or the Support app's) ARM token: GET the ca-pim-update
      job in the install's resource group and take PIM_UPDATE_RING from its container env. Seam -Http { param($Url, $Token) }
      -> @{ status; body; error } (default Invoke-PimInstallProHttp, a plain GET). Returns @{ ok; ring; reason }:
        200 with the value -> ring '<n>'; 200 without it, or 404 (no job / no resource group) -> ring '' (a NEW install);
        anything else -> ok = $false (never read as "new" -- a re-run is never moved to ring 3 by a failed read).
      -JobName '' (default) = EVERY name the updater carries at any install (Get-PimInstallNameCandidates -Role updater:
      ca-pim-update, then caj-pim-updater after JOB-RENAME / at a new install), in order: a 404 asks the next name, the first
      200 answers, any other status stops at once (ok = $false). Only when EVERY name is 404 is it a new install.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [string]$ResourceGroup = 'rg-pim', [AllowEmptyString()][string]$JobName = '',
          [Parameter(Mandatory)][string]$Token, [scriptblock]$Http)
    if (-not $Http) { $Http = { param($u, $k) Invoke-PimInstallProHttp -Url $u -Token $k } }
    $rg = if ("$ResourceGroup".Trim()) { "$ResourceGroup".Trim() } else { 'rg-pim' }
    $names = if ("$JobName".Trim()) { @("$JobName".Trim()) } else { @(Get-PimInstallNameCandidates -Role updater) }
    foreach ($jn in $names) {
        $url = "{0}/subscriptions/{1}/resourceGroups/{2}/providers/Microsoft.App/jobs/{3}?api-version=2025-01-01" -f $script:PimInstallArmAudience, "$SubscriptionId".Trim(), $rg, $jn
        $a = $null
        try { $a = & $Http $url $Token } catch { $a = @{ status = 0; body = $null; error = 'the request failed' } }
        $st = [int]$a.status
        if ($st -eq 404) { continue }
        if ($st -ne 200) { return @{ ok = $false; ring = ''; reason = $(if ($st) { "Azure answered HTTP $st for the updater job $jn in $rg" } else { "Azure could not be reached ($("$($a.error)".Trim()))" }) } }
        $val = ''
        foreach ($c in @($a.body.properties.template.containers)) { foreach ($e in @($c.env)) { if ("$($e.name)" -eq 'PIM_UPDATE_RING') { $val = "$($e.value)".Trim() } } }
        return @{ ok = $true; ring = $val; reason = '' }
    }
    return @{ ok = $true; ring = ''; reason = '' }
}

function Get-PimInstallProPackageUrl {
    <# PURE. The package route for -Ring and -TenantId (lower-cased). -Ring -1 = NO ring: Invardia serves the install's RECORDED
       ring and names it in ring + ringSource. #>
    param([string]$BaseUrl = '', [Parameter(Mandatory)][ValidateRange(-1, 3)][int]$Ring, [Parameter(Mandatory)][string]$TenantId)
    $base = if ("$BaseUrl".Trim()) { "$BaseUrl".Trim().TrimEnd('/') } else { $script:PimInstallProBaseUrl }
    if ($Ring -lt 0) { return ("{0}/api/install/{1}/package?tenantId={2}" -f $base, $script:PimInstallProProduct, "$TenantId".Trim().ToLowerInvariant()) }
    return ("{0}/api/install/{1}/package?ring={2}&tenantId={3}" -f $base, $script:PimInstallProProduct, $Ring, "$TenantId".Trim().ToLowerInvariant())
}

function ConvertFrom-PimInstallProPackageAnswer {
    <#
      THE ONE PLACE THAT KNOWS THE SHAPE OF INVARDIA'S ANSWER (PRO-PACKAGE-FROM-INVARDIA).
        200  FLAT { product; version; sequence; ring; manifest; manifestB64; signature; keyId; downloadUrl; sha256; size } --
             the signature is over manifestB64's bytes with keyId's key (/api/updates/keys); the archive is then checked
             against the SIGNED manifest's sha256 + size (never the unsigned top-level copies). 'package' nesting still read.
        401 notSignedIn | 403 wrongTenant (the token's tid != tenantId) | 404 noEnvironment / nothingReleased / notFound |
        422 invalid | 503 notConfigured -- each { error; message }: the message is shown, the launcher exits 3.
      PURE. Returns @{ ok; response (the object Test-InvardiaManifest reads); refused (Invardia said no) ; reason (one calm
      sentence, never a token) }.
    #>
    param([int]$Status, [AllowNull()][object]$Body, [string]$ErrorText = '', [int]$Ring = 3)
    $g = { param($o, $n) if ($null -eq $o) { return $null }; if ($o -is [System.Collections.IDictionary]) { return $o[$n] }; $pp = $o.PSObject.Properties[$n]; if ($pp) { $pp.Value } }
    # Invardia's refusal is { error; message }: its plain message first, then the code (older answers: 'reason')
    $why = "$(& $g $Body 'message')".Trim(); if (-not $why) { $why = "$(& $g $Body 'reason')".Trim() }; if (-not $why) { $why = "$(& $g $Body 'error')".Trim() }
    if ($why.Length -gt 300) { $why = $why.Substring(0, 297) + '...' }
    $whyTxt = if ($why) { " ($why)" } else { '' }
    switch ($Status) {
        200 {
            $o = $Body
            if (-not "$(& $g $o 'manifestB64')".Trim() -and $null -ne (& $g $o 'package')) { $o = & $g $o 'package' }
            if (-not "$(& $g $o 'manifestB64')".Trim()) { return @{ ok = $false; refused = $false; response = $null; reason = 'Invardia answered, but without a signed package manifest' } }
            # Invardia 1.0.1594: ring = the ring served, ringSource = asked | record | new (-1 / '' when an older answer lacks them)
            $aRing = -1; $rv = "$(& $g $o 'ring')".Trim(); if (-not $rv) { $rv = "$(& $g $Body 'ring')".Trim() }; if ($rv -match '^[0-3]$') { $aRing = [int]$rv }
            $aSrc = "$(& $g $o 'ringSource')".Trim(); if (-not $aSrc) { $aSrc = "$(& $g $Body 'ringSource')".Trim() }
            return @{ ok = $true; refused = $false; response = [pscustomobject]@{ manifestB64 = "$(& $g $o 'manifestB64')"; signature = "$(& $g $o 'signature')"; keyId = "$(& $g $o 'keyId')"; downloadUrl = "$(& $g $o 'downloadUrl')" }; reason = ''; ring = $aRing; ringSource = $aSrc }
        }
        204 { return @{ ok = $false; refused = $true; response = $null; reason = "Invardia has no PIM Manager release for ring $Ring yet" } }
        401 { return @{ ok = $false; refused = $true; response = $null; reason = "Invardia refused the sign-in$whyTxt -- sign in with an administrator account of the tenant you install into" } }
        403 { return @{ ok = $false; refused = $true; response = $null; reason = "Invardia refused the download for this tenant$whyTxt -- sign in with an account of the tenant you install into (-TenantId)" } }
        404 { return @{ ok = $false; refused = $true; response = $null; reason = "Invardia has no PIM Manager package for this tenant and ring $Ring$whyTxt" } }
        422 { return @{ ok = $false; refused = $true; response = $null; reason = "Invardia could not use the request$whyTxt" } }
        503 { return @{ ok = $false; refused = $false; response = $null; reason = "Invardia's install service is not ready$whyTxt -- run the command again later" } }
        429 { return @{ ok = $false; refused = $true; response = $null; reason = 'Invardia asked to wait (rate limit) -- run the command again in a few minutes' } }
        0   { return @{ ok = $false; refused = $false; response = $null; reason = "Invardia could not be reached$(if ("$ErrorText".Trim()) { " ($("$ErrorText".Trim()))" })" } }
        default { return @{ ok = $false; refused = ($Status -ge 400 -and $Status -lt 500); response = $null; reason = "Invardia answered HTTP $Status$whyTxt" } }
    }
}

function Invoke-PimInstallProHttp {
    <# The real seam: one GET with the bearer token, 60 s, @{ status; body; error; retryAfter }. A non-2xx is a status, never a
       throw; the error text never carries the token; retryAfter = the Retry-After header as sent ('' = none). #>
    # -Token '' = asked without a sign-in (the free edition's channel)
    param([Parameter(Mandatory)][string]$Url, [AllowEmptyString()][string]$Token = '')
    try { [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12 -bor [System.Net.ServicePointManager]::SecurityProtocol } catch { }
    try {
        $h = @{ Accept = 'application/json'; 'User-Agent' = 'PIM-Manager-Installer' }; if ($Token) { $h['Authorization'] = "Bearer $Token" }
        $r = Invoke-WebRequest -Uri $Url -Method GET -Headers $h -TimeoutSec 60 -UseBasicParsing -ErrorAction Stop
        $b = $null; if ("$($r.Content)".Trim()) { try { $b = "$($r.Content)" | ConvertFrom-Json } catch { $b = $null } }
        return @{ status = [int]$r.StatusCode; body = $b; error = '' }
    } catch {
        $code = 0; try { if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode } } catch { $code = 0 }
        $b = $null; try { $t = "$($_.ErrorDetails.Message)".Trim(); if ($t.StartsWith('{')) { $b = $t | ConvertFrom-Json } } catch { $b = $null }
        $e = ((("$($_.Exception.Message)") -split "`n")[0]); if ($Token -and $e.Contains($Token)) { $e = 'the request failed' }
        $ra = ''; try { $ra = Get-PimInvardiaRetryAfterHeader -Response $_.Exception.Response } catch { $ra = '' }
        return @{ status = $code; body = $b; error = $e; retryAfter = $ra }
    }
}

function Invoke-PimInstallProAsk {
    <#
      One call to Invardia (-Call { } -> @{ status; body; error; retryAfter }): on 503 / 429 it waits the seconds the answer
      names (30 when it names none) and asks again, three attempts in all. Above 120 s, or a value that cannot be read =
      given up at once. -Once = one attempt. -Sleep { param($Seconds) } is the seam. Returns the last answer with giveUp (''
      | 'attempts' | 'slow-down' | 'no-retry'). The names are this function's own: the blocks run below
      Invoke-PimInvardiaRetry, which has a -Call and a -Sleep too.
    #>
    param([Parameter(Mandatory)][scriptblock]$Call, [scriptblock]$Sleep, [switch]$Once)
    $ipaCall = $Call; $ipaSleep = $Sleep
    $ipaWait = { param($ipaSec)
        Write-Host "Invardia is busy. Trying again in $ipaSec seconds."
        if ($ipaSleep) { $null = & $ipaSleep $ipaSec } else { Start-Sleep -Seconds $ipaSec } }
    $ipaR = Invoke-PimInvardiaRetry -Retry (-not $Once) -Sleep $ipaWait -What 'the install package' -Call { & $ipaCall }
    $ipaA = $ipaR.answer
    $ipaSt = 0; try { $ipaSt = [int](Get-PimInvardiaAnswerField $ipaA 'status') } catch { $ipaSt = 0 }
    return @{ status = $ipaSt; body = (Get-PimInvardiaAnswerField $ipaA 'body'); error = "$(Get-PimInvardiaAnswerField $ipaA 'error')"; giveUp = "$($ipaR.giveUp)"; attempts = [int]$ipaR.attempts }
}

function Get-PimInstallJwtClaims {
    # PURE. The payload claims of a JWT (claims read only, to ASSERT the tenant before it is used; the resource validates the token), or $null.
    param([string]$Token)
    try { $p = "$Token".Split('.')[1].Replace('-', '+').Replace('_', '/'); while ($p.Length % 4) { $p += '=' }; return ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)) | ConvertFrom-Json) } catch { return $null }
}

function Get-PimInstallSignInToken {
    <#
      The person's browser sign-in for the TARGET tenant: auth code + PKCE on the localhost loopback (IPv4 and, where the
      machine has it, IPv6 on the same port), the Azure CLI public client id over REST, -Audience (default ARM). An InPrivate
      Edge window when Edge is there (a saved profile account never signs in silently), else the default browser; the
      address is printed too. Never device code. Returns @{ token; expiresOn (epoch seconds) } in memory only; throws on a
      failed or timed-out sign-in, or a token for another tenant.
    #>
    param([Parameter(Mandatory)][string]$TenantId, [string]$Audience = $script:PimInstallArmAudience)
    $tenant = "$TenantId".Trim().ToLowerInvariant()
    $rnd = New-Object byte[] 32; [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($rnd)
    $b64u = { param([byte[]]$B) [Convert]::ToBase64String($B).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
    $verifier = & $b64u $rnd
    $sha = [System.Security.Cryptography.SHA256]::Create(); try { $challenge = & $b64u ($sha.ComputeHash([Text.Encoding]::ASCII.GetBytes($verifier))) } finally { $sha.Dispose() }
    $state = [guid]::NewGuid().ToString('N')
    $v4 = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0); $v4.Start()
    $listeners = @($v4)
    $port = ([System.Net.IPEndPoint]$v4.LocalEndpoint).Port
    if ([System.Net.Sockets.Socket]::OSSupportsIPv6) { try { $v6 = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::IPv6Loopback, $port); $v6.Start(); $listeners += $v6 } catch { } }
    $redirect = "http://localhost:$port/"
    $scope = "$("$Audience".TrimEnd('/'))/.default offline_access openid profile"
    $authUrl = "https://login.microsoftonline.com/$tenant/oauth2/v2.0/authorize?client_id=$($script:PimInstallSignInClientId)&response_type=code&response_mode=query" +
               "&redirect_uri=$([uri]::EscapeDataString($redirect))&scope=$([uri]::EscapeDataString($scope))&state=$state" +
               "&code_challenge=$challenge&code_challenge_method=S256&prompt=select_account"
    Write-Host "Sign in in the browser as an administrator of tenant $tenant (PIM Manager Pro is downloaded from Invardia for that tenant)." -ForegroundColor Yellow
    Write-Host "  If the browser opens in the wrong profile or account, open this address in the right one: $authUrl" -ForegroundColor DarkGray
    $query = $null
    try {
        $edge = @((Join-Path "${env:ProgramFiles(x86)}" 'Microsoft\Edge\Application\msedge.exe'), (Join-Path "$env:ProgramFiles" 'Microsoft\Edge\Application\msedge.exe')) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
        if ("$env:PIM_SIGNIN_BROWSER".Trim() -ieq 'none') { }
        elseif ($edge) { Start-Process -FilePath $edge -ArgumentList @('--inprivate', '--new-window', $authUrl) -WhatIf:$false }
        else { try { Start-Process $authUrl -WhatIf:$false } catch { } }   # no browser here (Cloud Shell): the printed address
        $query = Wait-PimLoopbackAnswer -Listeners $listeners -Seconds 300 -TimeoutMessage 'the sign-in did not come back within 5 minutes'
    } finally { foreach ($l in $listeners) { try { $l.Stop() } catch { } } }
    $kv = @{}
    foreach ($pair in ("$query" -split '&')) { $k, $v = $pair -split '=', 2; $kv[$k] = if ($null -ne $v) { [uri]::UnescapeDataString(($v -replace '\+', ' ')) } else { '' } }
    if ($kv['error']) { throw "the sign-in failed: $($kv['error'])" }
    if ($kv['state'] -ne $state -or -not $kv['code']) { throw 'the sign-in answer was not this sign-in''s' }
    $r = Invoke-RestMethod -Method POST -Uri "https://login.microsoftonline.com/$tenant/oauth2/v2.0/token" -ContentType 'application/x-www-form-urlencoded' -TimeoutSec 60 -Body @{
        client_id = $script:PimInstallSignInClientId; grant_type = 'authorization_code'; code = $kv['code']; redirect_uri = $redirect; code_verifier = $verifier; scope = $scope }
    $tok = "$($r.access_token)"
    $c = Get-PimInstallJwtClaims -Token $tok
    if (-not $c -or "$($c.tid)".Trim().ToLowerInvariant() -ne $tenant) { throw "you signed in to another tenant than $tenant -- sign in with an administrator account of $tenant" }
    $exp = [long]0; if (-not [long]::TryParse("$($c.exp)", [ref]$exp)) { $exp = [DateTimeOffset]::UtcNow.AddSeconds([int]$r.expires_in).ToUnixTimeSeconds() }
    return @{ token = $tok; expiresOn = $exp }
}

function Get-PimInstallEditionName {
    # PURE. 'pro' -> 'Pro', 'community' -> 'Community', anything else (a note of an older launcher) -> 'edition not recorded'
    param([string]$Channel)
    switch ("$Channel".Trim().ToLowerInvariant()) { 'pro' { 'Pro' } 'community' { 'Community' } default { '(edition not recorded)' } }
}

function Get-PimInstallResumeLine {
    <# PURE. Installer rule 12's ONE line when -Resume does NOT reuse the release downloaded before. #>
    param([string]$BeforeVersion, [string]$BeforeEdition, [string]$NowVersion, [string]$NowEdition)
    $bv = if ("$BeforeVersion".Trim()) { "$BeforeVersion".Trim().TrimStart('v') } else { '(version not recorded)' }
    $nv = if ("$NowVersion".Trim()) { "$NowVersion".Trim().TrimStart('v') } else { 'the current release' }
    return "Resume: the release downloaded before is $bv $(Get-PimInstallEditionName $BeforeEdition); this launcher installs $nv $(Get-PimInstallEditionName $NowEdition) - downloading it. The installation keeps its own progress, so it continues where it stopped."
}

function Get-PimInstallResumeChoice {
    <#
      PURE. On -Resume the launcher reuses the release folder it downloaded before ONLY when that folder is still there,
      really holds the version its note says, was downloaded by the SAME edition (the note's 'edition' = this copy's
      $script:PimInstallChannel; a note without one -- an older launcher -- is never trusted), and -- when the version this
      launcher installs now is known (-WantVersion: -Version, or the release GitHub / the ring serves now) -- is that
      version. Anything else: download afresh, say so in ONE line, and the installation continues from its OWN saved progress
      (its state folder), which the download never touches.
        -Note        the folder note (path, version, edition) or $null      -Tree        the release tree found in note.path, or ''
        -TreeVersion that tree's VERSION file ('' = none)                   -Channel     'community' | 'pro' (this copy)
        -WantVersion the version this launcher installs now ('' = not known yet: folderOk tells whether the folder is still a
                     candidate, and the caller asks again with the version once GitHub / the ring has named it)
        -Sha256 / -WantSha256  the SHA-256 of the file that folder came from, and the one Invardia signed: they must be the same
      Returns @{ reuse; folderOk; tree; version; edition; line } (line '' = nothing to say yet).
    #>
    param([AllowNull()][object]$Note, [string]$Tree = '', [string]$TreeVersion = '', [Parameter(Mandatory)][string]$Channel, [string]$WantVersion = '',
          [string]$Sha256 = '', [string]$WantSha256 = '')
    $norm = { param($v) "$v".Trim().TrimStart('v') }
    $ch = "$Channel".Trim().ToLowerInvariant()
    $prop = { param($o, $n) if ($null -eq $o) { return '' }; if ($o -is [System.Collections.IDictionary]) { return "$($o[$n])" }; $pp = $o.PSObject.Properties[$n]; if ($pp) { "$($pp.Value)" } else { '' } }
    $nVer = & $norm (& $prop $Note 'version')
    $nEd = (& $prop $Note 'edition').Trim().ToLowerInvariant()
    $res = @{ reuse = $false; folderOk = $false; tree = "$Tree"; version = $nVer; edition = $nEd; line = '' }
    if (-not $Note -or -not "$Tree".Trim()) {
        $res.line = 'Resume: the release folder of the first run is not there any more, so the release is downloaded again. The installation keeps its own progress, so it still continues where it stopped.'
        return $res
    }
    if ((& $norm $TreeVersion) -and $nVer -and (& $norm $TreeVersion) -ne $nVer) {
        $res.line = "Resume: the release folder of the first run holds $(& $norm $TreeVersion), not the $nVer it was downloaded as, so the release is downloaded again. The installation keeps its own progress, so it continues where it stopped."
        return $res
    }
    $res.folderOk = $true
    $want = & $norm $WantVersion
    if (-not $want) { return $res }   # the caller resolves the version this launcher installs now, then asks again
    if ($nEd -ne $ch -or -not $nVer -or $want -ne $nVer) {
        $res.line = Get-PimInstallResumeLine -BeforeVersion $nVer -BeforeEdition $nEd -NowVersion $want -NowEdition $ch
        return $res
    }
    if (-not "$WantSha256".Trim() -or "$Sha256".Trim() -ne "$WantSha256".Trim()) {
        $res.line = "Resume: the release downloaded before is not the file Invardia signed for $nVer, so the release is downloaded again. The installation keeps its own progress, so it continues where it stopped."
        return $res
    }
    $res.reuse = $true
    $res.line = "Resume: using the release downloaded before ($nVer $(Get-PimInstallEditionName $nEd)) in $Tree -- nothing is downloaded."
    return $res
}

function Get-PimInstallTreeSha {
    <# One SHA-256 over every file (path + content) of a release folder. '' = not readable or empty. #>
    param([Parameter(Mandatory)][string]$Root)
    try {
        $top = (Get-Item -LiteralPath $Root -ErrorAction Stop).FullName.TrimEnd('\', '/')
        $files = [string[]]@(Get-ChildItem -LiteralPath $top -Recurse -File -Force -ErrorAction Stop | ForEach-Object { $_.FullName.Substring($top.Length + 1) })
        if (-not $files.Count) { return '' }
        [Array]::Sort($files, [StringComparer]::Ordinal)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $list = foreach ($f in $files) {
                $fs = [IO.File]::OpenRead((Join-Path $top $f))
                try { $f + '|' + (-join ($sha.ComputeHash($fs) | ForEach-Object { $_.ToString('x2') })) } finally { $fs.Dispose() }
            }
            return (-join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($list -join "`n"))) | ForEach-Object { $_.ToString('x2') }))
        } finally { $sha.Dispose() }
    } catch { return '' }
}

function Get-PimInstallCommunityChoice {
    <#
      Which Community version a first installation takes, and which SHA-256 Invardia signed for it. The same signed answer
      the update at night reads: GET /api/updates/pim-manager/community/<2|3>, without a sign-in, checked by
      Test-InvardiaManifest. -Version = asked for by the person ('' = the version Invardia released). Seam -Http {
      param($Url) }. Returns @{ ok; reason; version; sha256 (the signed one, always there when ok); newest (the version
      Invardia released); answer (the signed answer) }. ok $false = nothing is installed: no release offered for the ring
      (204 / 404), a wrong signature, no answer, or a -Version that is not the released one. Invardia signs the released
      version of a ring only: there is no signed record to ask for of an older one.
    #>
    param([ValidateRange(2, 3)][int]$Ring = 3, [string]$Version = '', [scriptblock]$Http, [scriptblock]$Sleep, [object[]]$TrustedKeys = $script:InvardiaUpdateTrustedKeys)
    $res = @{ ok = $false; reason = ''; version = "$Version".Trim().TrimStart('v'); sha256 = ''; newest = ''; answer = $null }
    $iccUrl = "$($script:PimInstallProBaseUrl)/api/updates/$($script:PimInstallProProduct)/community/$Ring"
    $iccHttp = if ($Http) { $Http } else { { param($u) Invoke-PimInstallProHttp -Url $u } }
    $a = Invoke-PimInstallProAsk -Sleep $Sleep -Call { try { & $iccHttp $iccUrl } catch { @{ status = 0; body = $null; error = 'the request failed' } } }
    $st = [int]$a.status
    if ($st -in 204, 404) {
        $res.reason = "there is no version to install right now. Try again later, or write to Invardia support ($script:PimInstallSupportMail)"
        return $res
    }
    if ($st -ne 200 -or -not $a.body) { $res.reason = "Invardia's signature of the release could not be read ($(if ($st) { "HTTP $st" } else { 'no answer from invardia.com' })). Try again in a few minutes"; return $res }
    $v = Test-InvardiaManifest -Response $a.body -TrustedKeys $TrustedKeys -Kind 'community' -Product $script:PimInstallProProduct -Ring $Ring
    if (-not $v.ok) { $res.reason = "the release is not signed by Invardia ($($v.reason))"; return $res }
    $res.newest = "$($v.version)"; $res.answer = $a.body
    if (-not $res.version) { $res.version = $res.newest }
    if ($res.version -eq $res.newest) { $res.ok = $true; $res.sha256 = $v.sha256; return $res }
    if ((Compare-InvardiaReleaseVersion $res.version $res.newest) -gt 0) { $res.reason = "Invardia has not released $($res.version); the newest released version is $($res.newest)"; return $res }
    $res.reason = "$($res.version) is an older version and cannot be installed; the version that can be installed is $($res.newest) (run the command without -Version)"
    return $res
}

function Get-PimInstallProPackage {
    <#
      The Pro copy's whole download, every outside call a seam:
        -GetToken { param($TenantId) } -> @{ token; expiresOn } (or a token string)   default: Get-PimInstallSignInToken
        -Http     { param($Url, $Token) } -> @{ status; body; error }                 default: Invoke-PimInstallProHttp
        -Download { param($Url, $OutFile) }                                         the launcher's own download
      -ResumeFrom: @{ version; edition; tree; sha256 } of the release downloaded before (the launcher's
      Get-PimInstallResumeChoice with folderOk). When it is the Pro package of exactly the version the ring serves now, and
      the file that is signed for it, nothing is downloaded (reused = $true); otherwise its ONE line is printed and the
      package the ring serves now is downloaded. Returns @{ ok; reused; line (the reuse line); reason; dir; zip; version;
      sha256; size; token; expiresOn }. ok=$false -> reason is ONE calm sentence (never a token, never a link); the new
      folder is removed. Nothing is ever asked of GitHub.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$TenantId, [ValidateRange(0, 3)][int]$Ring = 3, [string]$Version = '',
          [scriptblock]$GetToken, [scriptblock]$Http, [Parameter(Mandatory)][scriptblock]$Download,
          [object[]]$TrustedKeys = $script:InvardiaUpdateTrustedKeys, [string]$BaseUrl = '', [string]$TempRoot = ([IO.Path]::GetTempPath()),
          [hashtable]$ResumeFrom,
          # { param($Token) } -> Resolve-PimInstallPackageRing's answer, asked AFTER the one sign-in and BEFORE Invardia is asked; its
          # ring replaces -Ring (none = -Ring as given)
          [scriptblock]$ResolveRing, [scriptblock]$Sleep)
    $res = @{ ok = $false; reused = $false; line = ''; reason = ''; dir = ''; zip = ''; version = ''; sha256 = ''; size = 0; token = ''; expiresOn = 0; ring = $Ring; ringSource = '' }
    $tid = "$TenantId".Trim().ToLowerInvariant()
    if ($tid -notmatch $script:PimInstallGuidRx) { $res.reason = 'PIM Manager Pro is downloaded for a tenant: give -TenantId (the tenant id, a GUID)'; return $res }
    if (-not $GetToken) { $GetToken = { param($t) Get-PimInstallSignInToken -TenantId $t } }
    if (-not $Http) { $Http = { param($u, $k) Invoke-PimInstallProHttp -Url $u -Token $k } }
    # 1. sign-in
    $tk = $null
    try { $tk = & $GetToken $tid } catch { $res.reason = "the sign-in for the download did not complete ($((("$($_.Exception.Message)") -split "`n")[0]))"; return $res }
    $token = if ($tk -is [string]) { $tk } else { "$($tk.token)" }
    if (-not $token.Trim()) { $res.reason = 'the sign-in for the download did not complete (no token)'; return $res }
    $res.token = $token; $res.expiresOn = $(if ($tk -isnot [string]) { [long]"$($tk.expiresOn)" } else { 0 })
    # 2. ask Invardia. Only when that route cannot answer (unreachable, 5xx, an answer without a ring) is the install's own ring
    #    read (-ResolveRing:
    #    its updater job through ARM; a new install = 3; an unreadable ring stops -- never ring 3 by default) and the
    #    package asked for that ring. A refusal (401 / 403 / 404 ...) is a refusal, never a fallback.
    #    A 503 / 429 waits as the answer says, three attempts. "Come back later" (over 120 s, or not readable) ends the command at
    #    once: no second route is tried. Three times busy = the second route is asked ONCE.
    $a = $null; $p = $null; $proOnce = $false
    if ($ResolveRing) {
        $proUrl = Get-PimInstallProPackageUrl -BaseUrl $BaseUrl -Ring -1 -TenantId $tid
        $a = Invoke-PimInstallProAsk -Sleep $Sleep -Call { & $Http $proUrl $token }
        $p = ConvertFrom-PimInstallProPackageAnswer -Status ([int]$a.status) -Body $a.body -ErrorText "$($a.error)" -Ring 3
        if ($p.ok -and [int]$p.ring -ge 0) {
            $Ring = [int]$p.ring; $res.ring = $Ring; $res.ringSource = $(if ("$($p.ringSource)".Trim()) { "$($p.ringSource)".Trim() } else { 'record' })
            Write-Host $(if ($res.ringSource -eq 'new') { "Update ring $Ring (a new installation)" } else { "Update ring $Ring (this installation's ring, as Invardia records it)" })
        } elseif ($a.giveUp -ne 'slow-down' -and ($p.ok -or [int]$a.status -eq 0 -or [int]$a.status -ge 500)) {
            $proOnce = ($a.giveUp -eq 'attempts')
            $rr = $null
            try { $rr = & $ResolveRing $token } catch { $rr = @{ ok = $false; reason = "this installation's update ring could not be read ($((("$($_.Exception.Message)") -split "`n")[0]))" } }
            if (-not $rr -or -not $rr.ok) { $res.reason = "$($rr.reason)"; return $res }
            $Ring = [int]$rr.ring; $res.ring = $Ring; $res.ringSource = "$($rr.source)"
            if ("$($rr.line)".Trim()) { Write-Host "$($rr.line)" }
            $p = $null
        } else { $res.reason = $p.reason; return $res }
    }
    if (-not $p) {
        $proUrl = Get-PimInstallProPackageUrl -BaseUrl $BaseUrl -Ring $Ring -TenantId $tid
        $a = Invoke-PimInstallProAsk -Sleep $Sleep -Once:$proOnce -Call { & $Http $proUrl $token }
        $p = ConvertFrom-PimInstallProPackageAnswer -Status ([int]$a.status) -Body $a.body -ErrorText "$($a.error)" -Ring $Ring
    }
    if (-not $p.ok) { $res.reason = $p.reason; return $res }
    # 3. verify the signed manifest exactly as the updater does (this ring, kind code)
    $v = Test-InvardiaManifest -Response $p.response -TrustedKeys $TrustedKeys -Kind 'code' -Product $script:PimInstallProProduct -Ring $Ring
    if (-not $v.ok) { $res.reason = "the package Invardia sent did not verify ($($v.reason)) -- refused"; return $res }
    if ($v.hold) { $res.reason = "the release Invardia holds for ring $Ring cannot be installed by this command ($($v.reason))"; return $res }
    if ("$Version".Trim() -and "$($v.version)" -ne "$Version".Trim().TrimStart('v')) { $res.reason = "ring $Ring holds PIM Manager $($v.version), not $Version"; return $res }
    $res.answer = $p.response
    # 3b. -Resume reuses the package downloaded before only when the ring serves that version now
    if ($ResumeFrom) {
        $rc = Get-PimInstallResumeChoice -Note $ResumeFrom -Tree "$($ResumeFrom.tree)" -Channel 'pro' -WantVersion "$($v.version)" -Sha256 "$($ResumeFrom.sha256)" -WantSha256 $v.sha256
        if ($rc.reuse) { $res.ok = $true; $res.reused = $true; $res.version = "$($v.version)"; $res.line = $rc.line; return $res }
        Write-Host $rc.line -ForegroundColor Yellow
    }
    # 4. download into a NEW folder; size + SHA-256 must be the signed ones
    $dir = Join-Path $TempRoot ("pim-manager-release-{0}-{1}" -f $v.version, [guid]::NewGuid().ToString('N').Substring(0, 6))
    [void][IO.Directory]::CreateDirectory($dir)
    $zip = Join-Path $dir 'release.zip'
    Write-Host "PIM Manager Pro $($v.version) (ring $Ring, signed by Invardia) -- downloading into $dir"
    # the link is Invardia's own archive route, so it waits as the two asks above; every other failure is final as before
    $proLink = "$($v.downloadUrl)"
    $null = Invoke-PimInstallProAsk -Sleep $Sleep -Call {
        try { $null = & $Download $proLink $zip; @{ status = 200 } }
        catch {
            Write-Verbose "download: $((("$($_.Exception.Message)") -split "`n")[0] -replace '\?\S+', '?***')"
            $dlR = $null; try { $dlR = $_.Exception.Response } catch { $dlR = $null }
            $dlS = 0; try { if ($dlR) { $dlS = [int]$dlR.StatusCode } } catch { $dlS = 0 }
            @{ status = $dlS; error = 'the download failed'; retryAfter = (Get-PimInvardiaRetryAfterHeader -Response $dlR) }
        }
    }
    $chk = if (Test-Path -LiteralPath $zip -PathType Leaf) { Test-InvardiaArchiveFile -Path $zip -ExpectedSha256 $v.sha256 -ExpectedSize $v.size } else { @{ ok = $false; reason = 'the download did not complete' } }
    if (-not $chk.ok) { try { [IO.Directory]::Delete($dir, $true) } catch { }; $res.reason = "$($chk.reason) -- nothing was installed, the folder is removed"; return $res }
    $res.ok = $true; $res.dir = $dir; $res.zip = $zip; $res.version = "$($v.version)"; $res.sha256 = $v.sha256; $res.size = $v.size
    return $res
}

# ===== END inlined helper: _PimInstallProPackage.ps1 =====
# ===== BEGIN inlined helper: _PimSignInFinish.ps1 =====
<#
.SYNOPSIS
    The installer's last step: the PIM Manager's sign-in app offers its own API scope, and holds the consent to it.

.DESCRIPTION
    Loaded by Start-PimManagerInstall.ps1 (inlined into both published copies by Build-PimSupportScripts). It runs AFTER the
    release's installer ended well, with the same sign-in, for the ONE Manager this run installed:

      1. SCOPE     the sign-in app registration exposes api://<its own id> with the delegated scope 'user_impersonation' (the
                   sign-in asks for it). Not there -> added; everything already on the registration is kept.
      2. CONSENT the app's service principal holds ONE tenant-wide delegated grant to ITSELF, scope 'user_impersonation'.
                   Microsoft renews the sign-in silently only with it. Not there -> made. Nothing wider, never to another
                   API. Microsoft can answer HTTP 500 for hours when this consent was deleted once; the SAME scope with a
                   space in front is accepted then. It is tried only after a 5xx on the plain text, never after a refusal.
    Both are read back. Idempotent: a second run changes nothing. When a part cannot be made it says so in one plain sentence.
    The HTTP calls are passed in (-Graph / -Arm), so the logic is tested without a tenant.
#>


function Complete-PimInstallSignIn {
    <#
      -Arm   { param($Method, $Path) }          -> the parsed answer (Path carries its api-version)
      -Graph { param($Method, $Path, $Body) }   -> the parsed answer of Microsoft Graph beta (Path from '/')
      @{ ok; changed[]; reason; appId; canSignIn; manual }. Never throws. canSignIn = the app exposes its scope, so people can sign in
      and only the renewal is missing. manual = the way out by hand in Microsoft Entra ('' when this is not about the consent).
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][scriptblock]$Graph,
          [Parameter(Mandatory)][string]$SubscriptionId, [string]$ResourceGroup = '', [int[]]$WaitSeconds = @(0, 5, 20, 40), [scriptblock]$Sleep)
    if (-not $Sleep) { $Sleep = { param($s) Start-Sleep -Seconds $s } }
    $scopeName = 'user_impersonation'
    $changed = New-Object System.Collections.Generic.List[string]
    $appId = ''; $canSignIn = $false; $manual = ''
    $stop = { param($why) @{ ok = $false; changed = @($changed.ToArray()); reason = "$why"; appId = $appId; canSignIn = $canSignIn; manual = $manual } }
    # A line on the screen at least every minute while this step waits: here between two tries, and inside one request (the REST
    # helper waits up to a minute on its own when Microsoft answers 5xx; it finds THIS function, which says so and then lets it wait).
    $clock = @{ line = [datetime]::MinValue }
    $say = { param($Text) Write-Host "    $Text" -ForegroundColor DarkGray; $clock.line = [datetime]::UtcNow }
    $restWait = Get-Command Wait-PimRestBackoff -CommandType Function -ErrorAction SilentlyContinue
    if ($restWait) { $restWait = $restWait.ScriptBlock }
    function Wait-PimRestBackoff {
        param([int]$Seconds, [string]$What = 'a backoff')
        while ($Seconds -gt 0) {
            $part = [Math]::Min($Seconds, 45)
            if (([datetime]::UtcNow - $clock.line).TotalSeconds + $part -gt 50) { & $say 'Microsoft Entra has not accepted the change yet; waiting and trying again' }
            if ($restWait) { & $restWait -Seconds $part -What $What } else { & $Sleep $part }
            $Seconds -= $part
        }
    }
    $guid = '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$'
    # One write, tried again with a NEW request each time (Microsoft answers a write with HTTP 429 / 5xx now and then), and read
    # back after every try: a write whose answer was lost counts when it is there. $true = read back; else the last refusal (text).
    $writeUntil = {
        param([scriptblock]$Write, [scriptblock]$IsThere, [scriptblock]$After5xx)
        $last = 'not read back'
        # a read-back that fails is 'not there yet' (the next try reads again), never the end of the tries
        $there = { try { [bool](& $IsThere) } catch { $false } }
        $try = 0
        foreach ($w in $WaitSeconds) {
            $try++
            if ($w) { & $say "not done yet; trying again in $w seconds (try $try of $($WaitSeconds.Count))"; & $Sleep $w; if (& $there) { return $true } }
            try { [void](& $Write); $last = 'written, but not read back' } catch { $last = (("$($_.Exception.Message)" -split "`n")[0]).Trim() }
            if (& $there) { return $true }
            if ($After5xx -and $last -match '\bHTTP 5\d\d\b') {
                & $say 'Microsoft Entra answered with an error of its own; trying the same consent written in another way'
                try { [void](& $After5xx); $last = 'written, but not read back' } catch { $last = (("$($_.Exception.Message)" -split "`n")[0]).Trim() }
                if (& $there) { return $true }
            }
        }
        return $last
    }
    try {
        # ---- the one Manager of this installation, and the app its sign-in uses
        # one exact resource: the resource group given, else the installer's default. Never picked from a list.
        $rg = $(if ("$ResourceGroup".Trim()) { "$ResourceGroup".Trim() } else { 'rg-pim' })
        $auth = $null
        try { $auth = & $Arm 'GET' "/subscriptions/$SubscriptionId/resourceGroups/$rg/providers/Microsoft.App/containerApps/ca-pim-manager/authConfigs/current?api-version=2025-01-01" }
        catch { return (& $stop "the PIM Manager in the resource group '$rg' could not be read ($((("$($_.Exception.Message)" -split "`n")[0]).Trim())); if it is in another one, name it with -ResourceGroup") }
        $appId = "$($auth.properties.identityProviders.azureActiveDirectory.registration.clientId)".Trim()
        if ($appId -notmatch $guid) { return (& $stop 'the sign-in app of the PIM Manager could not be read from its settings') }

        # ---- 1. the app exposes its own scope
        $uri = "api://$appId"
        $readApp = { & $Graph 'GET' "/applications(appId='$appId')?`$select=id,appId,identifierUris,api" $null }
        $has = { param($a) [bool]($a -and @($a.identifierUris) -contains $uri -and @(@($a.api.oauth2PermissionScopes) | Where-Object { $_ -and "$($_.value)" -eq $scopeName -and $_.isEnabled -eq $true }).Count) }
        $app = & $readApp
        if (-not $app -or "$($app.id)" -notmatch $guid) { return (& $stop 'the sign-in app registration could not be read') }
        if (-not (& $has $app)) {
            $uris = @(@($app.identifierUris) | Where-Object { "$_".Trim() }); if ($uris -notcontains $uri) { $uris += $uri }
            $scopes = @(@($app.api.oauth2PermissionScopes) | Where-Object { $_ })
            $mine = @($scopes | Where-Object { "$($_.value)" -eq $scopeName })
            if ($mine.Count) { foreach ($m in $mine) { $m.isEnabled = $true } }
            else {
                $scopes += [pscustomobject][ordered]@{ id = [guid]::NewGuid().ToString(); value = $scopeName; type = 'User'; isEnabled = $true
                    adminConsentDisplayName = 'Sign in to PIM Manager'; adminConsentDescription = 'Lets the signed-in person use the PIM Manager, within that person''s PIM Manager role.'
                    userConsentDisplayName = 'Sign in to PIM Manager'; userConsentDescription = 'Lets you use the PIM Manager, within your PIM Manager role.' }
            }
            $done = & $writeUntil { & $Graph 'PATCH' "/applications/$($app.id)" @{ identifierUris = @($uris); api = @{ oauth2PermissionScopes = @($scopes) } } } { & $has (& $readApp) }
            if ($done -isnot [bool]) { return (& $stop "the sign-in permission could not be added ($done)") }
            $changed.Add('scope')
        }
        $canSignIn = $true   # the sign-in finds the permission it asks for; what can still be missing is the silent renewal
        $manual = ("What an administrator can do by hand: open the Microsoft Entra admin center (https://entra.microsoft.com) > App registrations > All applications, find the app with the application (client) ID $appId, and open API permissions. " +
                   "If $scopeName of this same app is not in the list, choose Add a permission > APIs my organization uses, find the app by the same ID, select $scopeName and add it. Then press 'Grant admin consent'. This needs a Global Administrator or Privileged Role Administrator.")

        # ---- 2. the app's consent to itself, exactly this scope
        $sp = & $Graph 'GET' "/servicePrincipals(appId='$appId')?`$select=id,appId" $null
        $spId = "$($sp.id)".Trim()
        if ($spId -notmatch $guid) { return (& $stop 'the sign-in app has no enterprise application in this tenant') }
        $readOwn = {
            # an answer without a list is 'not read', never 'none'
            $all = @(); $next = "/servicePrincipals/$spId/oauth2PermissionGrants"
            foreach ($page in 1..200) {
                $r = & $Graph 'GET' $next $null
                if ($null -eq $r -or -not $r.PSObject.Properties['value']) { throw 'the consents could not be read' }
                $all += @(@($r.value) | Where-Object { $_ -and "$($_.resourceId)" -eq $spId -and "$($_.consentType)" -eq 'AllPrincipals' -and "$($_.clientId)" -in '', $spId })
                $next = $(if ($r.PSObject.Properties['@odata.nextLink']) { "$($r.'@odata.nextLink')" -replace '^https://graph\.microsoft\.com/(beta|v1\.0)', '' } else { '' })
                if (-not $next) { break }
            }
            $all
        }
        $covers = { param($g) [bool](@($g | Where-Object { @("$($_.scope)" -split '\s+') -contains $scopeName }).Count) }
        $own = @(& $readOwn)
        if (-not (& $covers $own)) {
            # -Front ' ' = the same scope text with a space in front; every reader here splits on spaces, so both forms read the same
            $write = {
                param([string]$Front = '')
                # planned from a fresh read: an earlier try may have made it, or somebody else
                $now = @(& $readOwn)
                if (& $covers $now) { return }
                if ($now.Count) { & $Graph PATCH "/oauth2PermissionGrants/$($now[0].id)" @{ scope = $Front + ("$($now[0].scope) $scopeName").Trim() } }
                else {
                    & $Graph POST "/oauth2PermissionGrants" @{ clientId = $spId; consentType = "AllPrincipals"; resourceId = $spId; scope = "$Front$scopeName"
                        startTime = [datetime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"); expiryTime = "2299-12-31T00:00:00Z" }
                }
            }
            $done = & $writeUntil $write { & $covers @(& $readOwn) } { & $write ' ' }
            if ($done -isnot [bool]) { return (& $stop "the consent could not be made ($done)") }
            $changed.Add("consent")
        }
        return @{ ok = $true; changed = @($changed.ToArray()); reason = ''; appId = $appId; canSignIn = $true; manual = '' }
    } catch { return (& $stop (("$($_.Exception.Message)" -split "`n")[0]).Trim()) }
}

function Invoke-PimInstallSignInFinish {
    <# The live run: the release's own REST helpers (loaded in this function's scope only), the identity this window already uses. #>
    param([Parameter(Mandatory)][string]$Tree, [Parameter(Mandatory)][string]$TenantId, [Parameter(Mandatory)][string]$SubscriptionId, [string]$ResourceGroup = '')
    try {
        . (Join-Path $Tree 'engine/_shared/PIM-Rest.ps1')       # loaded HERE: Connect-PimSetupRest would load it into its own scope only
        . (Join-Path $Tree 'engine/_shared/PIM-ArmSetup.ps1')
        . (Join-Path $Tree 'tools/setup/_PimSignedIn.ps1')      # who runs this: the person (or the open Support session), never this machine's own identity
        $who = Get-PimSignedInIdentity -TenantId $TenantId -SubscriptionId $SubscriptionId
        if (-not $who.ok) { throw "$($who.reason)" }
        [void](Connect-PimSetupRest -SubscriptionId $SubscriptionId -TenantId $TenantId)
        $arm = { param($m, $p) Invoke-PimSetupArm -Method $m -Path $p -ApiVersion '2025-01-01' }
        $graph = { param($m, $p, $b) if ($null -ne $b) { Invoke-PimSetupGraph -Method $m -Path $p -Body $b -Beta } else { Invoke-PimSetupGraph -Method $m -Path $p -Beta } }
        return (Complete-PimInstallSignIn -Arm $arm -Graph $graph -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup)
    } catch { return @{ ok = $false; changed = @(); reason = (("$($_.Exception.Message)" -split "`n")[0]).Trim(); appId = '' } }
}

# ===== END inlined helper: _PimSignInFinish.ps1 =====
$null = Start-PimScriptRun -Script 'Start-PimManagerInstall'
$launchCode = 0
try {
    $pimRepo = 'KnudsenMorten/PIM4EntraPS'
    $selfAsset = 'Start-PimManagerInstall.ps1'
    if ($PSVersionTable.PSVersion.Major -lt 7) { Write-Host 'This runs best in PowerShell 7 (Azure Cloud Shell, or pwsh on your machine).' -ForegroundColor Yellow }
    if (-not $GetRelease) {
        $GetRelease = { param([string]$Url) Invoke-RestMethod -Method GET -Uri $Url -Headers @{ Accept = 'application/vnd.github+json'; 'User-Agent' = 'PIM-Manager-Installer' } -TimeoutSec 60 }
    }
    if (-not $Download) {
        $Download = { param([string]$Url, [string]$OutFile) Invoke-WebRequest -Method GET -Uri $Url -OutFile $OutFile -UseBasicParsing -Headers @{ 'User-Agent' = 'PIM-Manager-Installer' } -TimeoutSec 900 | Out-Null }
    }
    if (-not $FinishSignIn -and -not $RunInstaller) { $FinishSignIn = { param([string]$Tree) Invoke-PimInstallSignInFinish -Tree $Tree -TenantId $TenantId -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup } }
    if (-not $RunInstaller) {
        $RunInstaller = { param([string]$Path, [hashtable]$A) $global:LASTEXITCODE = 0; & $Path @A | Out-Host; [int]$LASTEXITCODE }
    }
    $tempRoot = [IO.Path]::GetTempPath()
    $sha256Hex = {
        param([string]$Path)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $fs = [IO.File]::OpenRead($Path)
        try { return (-join ($sha.ComputeHash($fs) | ForEach-Object { $_.ToString('x2') })) } finally { $fs.Dispose(); $sha.Dispose() }
    }
    $publishedSha = { param($Asset) if ("$($Asset.digest)" -match '^(?i)sha256:([0-9a-f]{64})$') { $Matches[1].ToLowerInvariant() } else { '' } }
    $releaseUrl = { param([string]$Ver) if ("$Ver".Trim()) { "https://api.github.com/repos/$pimRepo/releases/tags/v$("$Ver".Trim().TrimStart('v'))" } else { "https://api.github.com/repos/$pimRepo/releases/latest" } }
    # the folder note: one per tenant + subscription, so -Resume finds the release it downloaded
    $noteKeySrc = if ("$TenantId".Trim() -and "$SubscriptionId".Trim()) { ("{0}|{1}" -f "$TenantId".Trim(), "$SubscriptionId".Trim()).ToLowerInvariant() } else { 'default' }
    $sha0 = [System.Security.Cryptography.SHA256]::Create()
    try { $noteKey = -join ($sha0.ComputeHash([Text.Encoding]::UTF8.GetBytes($noteKeySrc))[0..5] | ForEach-Object { $_.ToString('x2') }) } finally { $sha0.Dispose() }
    $notePath = Join-Path $tempRoot "pim-manager-install-$noteKey.json"
    $findTree = {
        # the release tree inside an unpacked folder: VERSION at the top, or in its one sub-folder -- and the REPO-SHAPED Pro
        # package from Invardia (pim-manager-src-<v>/SOLUTIONS/PIM4EntraPS/...: the tree is its SOLUTIONS/PIM4EntraPS, the
        # layout the installer runs from in the repository)
        param([string]$Dir)
        $cands = @($Dir)
        $tops = @(Get-ChildItem -LiteralPath $Dir -Directory -ErrorAction SilentlyContinue)
        if ($tops.Count -eq 1) { $cands += $tops[0].FullName }
        foreach ($c in $cands) {
            if (Test-Path -LiteralPath (Join-Path $c 'tools/setup/Install-PimManager.ps1')) { return $c }
            $sol = Join-Path (Join-Path $c 'SOLUTIONS') 'PIM4EntraPS'
            if (Test-Path -LiteralPath (Join-Path $sol 'tools/setup/Install-PimManager.ps1')) { return $sol }
        }
        return ''
    }

    # one pass; a stop on the way sets $launchCode and leaves it with 'break' (the exit code is set after the transcript closes)
    do {
    # No switch can set it.
    $tree = ''
    if ("$ReleasePath".Trim()) {
        Write-Host "Nothing was installed. The folder '$ReleasePath' was not checked against what Invardia signed, so it is not used. These two lines download the released version, check it and install it:" -ForegroundColor Red
        foreach ($l in @(Get-PimInstallCommandLines -Edition "$script:PimInstallChannel")) { Write-Host "  $l" }
        $launchCode = 3; break
    }
    # With it, the run stops here -- before anything is downloaded -- unless Connect-InvardiaSupport connected THIS tenant in this
    # window.
    $isa = $global:InvardiaSupportState
    if ($SignInOnly -and -not ("$TenantId".Trim() -and "$SubscriptionId".Trim())) {
        Write-Host '-SignInOnly needs -TenantId and -SubscriptionId. Nothing was changed.' -ForegroundColor Red; $launchCode = 3; break
    }
    if ($ViaSupportApp -and -not ($isa -is [hashtable] -and "$TenantId".Trim() -and "$($isa.TenantId)".Trim() -ieq "$TenantId".Trim())) {
        Write-Host "-ViaSupportApp: this PowerShell window has no Invardia Support session for tenant '$TenantId' -- run Connect-InvardiaSupport.ps1 -Environment <handle> for that tenant first, then this command again. Nothing was installed." -ForegroundColor Red
        $launchCode = 2; break
    }
    # ---------------------------------------------------------------- 0. this file is the one its release publishes
    # A downloaded copy carries the release version it was published with; a copy run from a release folder or the source
    # tree carries none and is already part of that tree.
    # The Pro copy is not a GitHub release file (Invardia hands it out with its own SHA256SUMS), so it is not checked here.
    $selfVer = if ("$TestSelfVersion".Trim()) { "$TestSelfVersion".Trim() } else { "$($script:PimScriptDocVersion)".Trim() }
    if ($selfVer -and "$script:PimInstallChannel" -ne 'pro') {
        $selfRel = $null
        try { $selfRel = & $GetRelease (& $releaseUrl $selfVer) } catch { $selfRel = $null; Write-Verbose "$($_.Exception.Message)" }
        if (-not $selfRel) { Write-Host "The PIM Manager release $selfVer could not be read from GitHub. Check the network and run the command again." -ForegroundColor Red; $launchCode = 3; break }
        $selfPub = & $publishedSha (@(@($selfRel.assets) | Where-Object { "$($_.name)" -eq $selfAsset }) | Select-Object -First 1)
        if (-not $selfPub -or (& $sha256Hex $PSCommandPath) -ne $selfPub) {
            Write-Host "This copy of $selfAsset is not the one published with PIM Manager release $selfVer. Nothing was installed. Download it again with the first line of the command, then run it again." -ForegroundColor Red
            $launchCode = 3; break
        }
        Write-Host "$selfAsset matches the one published with release $selfVer"
    }

    # ---------------------------------------------------------------- 1. the release folder: remembered, or new
    $resumeChoice = $null
    if ($Resume -and (Test-Path -LiteralPath $notePath)) {
        # The folder of the first run is reused ONLY for the SAME edition AND the version this launcher installs now
        # (Get-PimInstallResumeChoice decides; the version is compared again below once GitHub / the ring has named it). Otherwise:
        # ONE line, a fresh download -- the install's own progress is in its state folder, never in this release folder, so it still
        # continues where it stopped.
        $note = $null; try { $note = [IO.File]::ReadAllText($notePath) | ConvertFrom-Json } catch { $note = $null }
        $rTree = ''; $rTreeVer = ''
        if ($note -and "$($note.path)".Trim() -and (Test-Path -LiteralPath "$($note.path)")) {
            $rTree = & $findTree "$($note.path)"
            if ($rTree) { $rTreeVer = $(try { "$([IO.File]::ReadAllText((Join-Path $rTree 'VERSION')))".Trim() } catch { '' }) }
        }
        $resumeChoice = Get-PimInstallResumeChoice -Note $note -Tree $rTree -TreeVersion $rTreeVer -Channel "$script:PimInstallChannel"
        # The note says only where the folder is. The folder is compared with the downloaded file that is kept beside it, and that
        # file with the SHA-256 Invardia signs in this run (below). Anything else = download again
        $rZipSha = if ($resumeChoice.folderOk) { Get-PimCheckedZipSha -Root $rTree } else { '' }
        $rDiff = if ($resumeChoice.folderOk) { Get-PimCheckedFolderDifference -Root $rTree } else { '' }
        if ($rDiff) {
            Write-Host "Resume: the files of the first run cannot be used ($rDiff), so the release is downloaded again. The installation continues where it stopped." -ForegroundColor Yellow
            $resumeChoice = $null
        }
        elseif ("$($resumeChoice.line)".Trim()) { Write-Host $resumeChoice.line -ForegroundColor Yellow; $resumeChoice = $null }
        # else: the folder is still a candidate -- decided below, once Invardia has said which version it signed, and which file
    }
    $proHandoff = $null
    if (-not $tree -and "$script:PimInstallChannel" -eq 'pro') {
        # The Pro copy downloads the Pro package from Invardia after a browser sign-in -- the SAME signed manifest + zip its ring
        # serves the updater, verified the same way. NO GitHub fallback: a failure is one calm line and exit 3. A re-run is never
        # handed ring 3's package by default.
        $proRing = if ("$UpdateRing".Trim()) { [int]"$UpdateRing".Trim() } else { 3 }
        $proRingResolve = $null
        if (-not "$UpdateRing".Trim()) {
            $prSub = "$SubscriptionId"; $prRg = "$ResourceGroup"; $prHttp = $ArmHttp
            # no GetNewClosure: a closure's module scope would not see this script's functions; called from
            # Get-PimInstallProPackage, the block reads $prSub / $prRg / $prHttp from this (the calling) scope
            $proRingResolve = { param($tok) Resolve-PimInstallPackageRing -Given '' -Job (Get-PimInstallJobRing -SubscriptionId $prSub -ResourceGroup $prRg -Token $tok -Http $prHttp) }
        }
        if (-not $GetInstallToken) {
            $GetInstallToken = if ($ViaSupportApp -and (Get-Command Get-InvardiaSupportToken -ErrorAction SilentlyContinue)) { { param($t) Get-InvardiaSupportToken -Resource 'https://management.azure.com' } }
                               else { { param($t) Get-PimInstallSignInToken -TenantId $t } }
        }
        # -Resume (rule 12): the ring is asked which version it serves now; the package of the first run is reused only when
        # it is that version (one sign-in either way, handed to the installer below)
        $pro = Get-PimInstallProPackage -TenantId "$TenantId" -Ring $proRing -Version "$Version" -GetToken $GetInstallToken -Http $InvardiaHttp -Sleep $InvardiaSleep -Download $Download -TempRoot $tempRoot -ResolveRing $proRingResolve -ResumeFrom $(if ($resumeChoice) { @{ version = $resumeChoice.version; edition = $resumeChoice.edition; tree = $resumeChoice.tree; sha256 = $rZipSha } } else { $null })
        if (-not $pro.ok) { Write-Host "PIM Manager Pro could not be downloaded from Invardia: $($pro.reason). Nothing was installed." -ForegroundColor Red; $launchCode = 3; break }
        if ($pro.reused) {
            $tree = $resumeChoice.tree
            Save-PimCheckedRelease -KeptIn (Find-PimCheckedReleaseFolder -Root $tree) -Answer $pro.answer
            Write-Host $pro.line
        } else {
            # Say what was downloaded and from where (never the short-lived link itself)
            Write-Host "PIM Manager Pro $($pro.version) -- downloaded from Invardia (invardia.com) into $($pro.dir)"
            Write-Host "SHA-256 $($pro.sha256) -- matches the SHA-256 Invardia signed"
            $unpack = Join-Path $pro.dir 'release'
            if (-not ('System.IO.Compression.ZipFile' -as [type])) { Add-Type -AssemblyName System.IO.Compression.FileSystem }
            [System.IO.Compression.ZipFile]::ExtractToDirectory($pro.zip, $unpack)
            $tree = & $findTree $unpack
            if (-not $tree) { Write-Host "The PIM Manager Pro package $($pro.version) does not hold tools/setup/Install-PimManager.ps1. Nothing was installed." -ForegroundColor Red; $launchCode = 3; break }
            $treeVer = $(try { "$([IO.File]::ReadAllText((Join-Path $tree 'VERSION')))".Trim() } catch { '' })
            Save-PimCheckedRelease -Folder $unpack -Zip $pro.zip -Answer $pro.answer
            if ($treeVer -and $treeVer -ne $pro.version) { Write-Host "The package holds version $treeVer, not the signed $($pro.version). Nothing was installed." -ForegroundColor Red; $launchCode = 3; break }
            if (-not $WhatIfPreference) {
                try { [IO.File]::WriteAllText($notePath, ([ordered]@{ path = $tree; version = $pro.version; edition = 'pro'; savedUtc = [datetime]::UtcNow.ToString('o') } | ConvertTo-Json), (New-Object Text.UTF8Encoding($false))) } catch { Write-Verbose "$($_.Exception.Message)" }
            }
        }
        # The person signed in once here -- the installer (same process) takes that ARM ACCESS token from PIM_HANDOFF_TOKENS (checked
        # on its own claims there, removed from the environment at once). Never with -ViaSupportApp (the installer uses the Support
        # session itself); never a refresh token.
        if (-not $ViaSupportApp -and "$($pro.token)".Trim() -and [long]$pro.expiresOn -gt 0) {
            $proHandoff = ([ordered]@{ 'https://management.azure.com/' = [ordered]@{ access_token = "$($pro.token)"; expires_on = [long]$pro.expiresOn } } | ConvertTo-Json -Compress)
        }
        $pro.token = ''
    } elseif (-not $tree) {
        # Invardia's signature first, as the update at night does; GitHub is only where the file comes from.
        $icHttp = if ($InvardiaHttp) { { param($u) & $InvardiaHttp $u '' } } else { $null }
        $signed = Get-PimInstallCommunityChoice -Ring $(if ("$UpdateRing".Trim()) { [int]"$UpdateRing".Trim() } else { 3 }) -Version "$Version" -Http $icHttp -Sleep $InvardiaSleep
        if (-not $signed.ok) { Write-Host "PIM Manager was not installed: $($signed.reason)." -ForegroundColor Red; $launchCode = 3; break }
        $relUrl = & $releaseUrl $signed.version
        $rel = $null
        try { $rel = & $GetRelease $relUrl } catch { $rel = $null; Write-Verbose "$($_.Exception.Message)" }
        if (-not $rel) { Write-Host "The PIM Manager release could not be read from GitHub ($relUrl). Check the network and run the command again." -ForegroundColor Red; $launchCode = 3; break }
        $relVer = "$($rel.tag_name)".Trim().TrimStart('v')
        # -Resume (rule 12): the release of the first run is reused only when it IS the version and the file Invardia signed
        $rc2 = if ($resumeChoice) { Get-PimInstallResumeChoice -Note @{ version = $resumeChoice.version; edition = $resumeChoice.edition } -Tree $resumeChoice.tree -Channel "$script:PimInstallChannel" -WantVersion $relVer -Sha256 $rZipSha -WantSha256 $signed.sha256 } else { $null }
        if ($rc2 -and $rc2.reuse) {
            $tree = $rc2.tree; Write-Host $rc2.line
            Save-PimCheckedRelease -KeptIn (Find-PimCheckedReleaseFolder -Root $tree) -Answer $signed.answer
        }
        elseif ($rc2) { Write-Host $rc2.line -ForegroundColor Yellow }
        if (-not $tree) {
            $asset = @(@($rel.assets) | Where-Object { "$($_.name)" -match '^PIM4EntraPS-v[0-9][0-9A-Za-z.+-]*\.zip$' }) | Select-Object -First 1
            if (-not $asset -or -not "$($asset.browser_download_url)".Trim()) { Write-Host "The release $relVer has no PIM Manager zip to download." -ForegroundColor Red; $launchCode = 3; break }
            $published = & $publishedSha $asset
            if (-not $published) { Write-Host "The release $relVer does not publish the checksum of its zip, so it cannot be checked. Nothing was installed." -ForegroundColor Red; $launchCode = 3; break }
            if ($signed.sha256 -ne $published) { Write-Host "The release $relVer on GitHub is not the one Invardia signed. Nothing was installed." -ForegroundColor Red; $launchCode = 3; break }
            $dir = Join-Path $tempRoot ("pim-manager-release-{0}-{1}" -f $relVer, [guid]::NewGuid().ToString('N').Substring(0, 6))
            [void][IO.Directory]::CreateDirectory($dir)
            $zip = Join-Path $dir 'release.zip'
            Write-Host "PIM Manager release $relVer -- downloading $($asset.name) into $dir"
            try { & $Download "$($asset.browser_download_url)" $zip } catch { Write-Verbose "$($_.Exception.Message)" }
            if (-not (Test-Path -LiteralPath $zip -PathType Leaf)) { Write-Host 'The download did not complete. Check the network and run the command again.' -ForegroundColor Red; try { [IO.Directory]::Delete($dir, $true) } catch { }; $launchCode = 3; break }
            $got = & $sha256Hex $zip
            if ($got -ne $published) {
                Write-Host "The download does not match the SHA-256 the release publishes ($published; the download has $got). Nothing was installed; the folder is removed. Run the command again." -ForegroundColor Red
                try { [IO.Directory]::Delete($dir, $true) } catch { }
                $launchCode = 3; break
            }
            Write-Host "SHA-256 $got -- matches the SHA-256 the release publishes and the one Invardia signed"
            $unpack = Join-Path $dir 'release'
            if (-not ('System.IO.Compression.ZipFile' -as [type])) { Add-Type -AssemblyName System.IO.Compression.FileSystem }
            [System.IO.Compression.ZipFile]::ExtractToDirectory($zip, $unpack)
            $tree = & $findTree $unpack
            if (-not $tree) { Write-Host "The release $relVer does not hold tools/setup/Install-PimManager.ps1." -ForegroundColor Red; $launchCode = 3; break }
            $treeVer = $(try { "$([IO.File]::ReadAllText((Join-Path $tree 'VERSION')))".Trim() } catch { '' })
            Save-PimCheckedRelease -Folder $unpack -Zip $zip -Answer $signed.answer
            if ("$Version".Trim() -and $treeVer -and $treeVer -ne "$Version".Trim().TrimStart('v')) { Write-Host "The release holds version $treeVer, not $Version." -ForegroundColor Red; $launchCode = 3; break }
            # -WhatIf writes nothing outside this new temp folder: the note is written by a real run only
            if (-not $WhatIfPreference) {
                try { [IO.File]::WriteAllText($notePath, ([ordered]@{ path = $tree; version = $(if ($treeVer) { $treeVer } else { $relVer }); edition = 'community'; savedUtc = [datetime]::UtcNow.ToString('o') } | ConvertTo-Json), (New-Object Text.UTF8Encoding($false))) } catch { Write-Verbose "$($_.Exception.Message)" }
            }
        }
    }
    Write-Host "Release files: $tree"
    Write-Host '  (to continue after a stop, run the same command again with -Resume -- this folder is used again)' -ForegroundColor DarkGray

    # ---------------------------------------------------------------- 2. run the installer from the release, same parameters
    $pass = @{}
    foreach ($k in @('TenantId', 'SubscriptionId', 'Location', 'ResourceGroup', 'SuperAdmins', 'AlertRecipients', 'MailSender', 'PortalUsers', 'AllowAllMembers', 'VnetAddressPrefix', 'SubnetAddressPrefix', 'Exposure', 'Edition', 'UpdateRing', 'KeyVaultName', 'EngineAzureRootUserAccessAdmin', 'WebAppAlwaysOn', 'InstallId', 'SupportAppId', 'SupportAccess', 'FirstSuperAdminUpn', 'Reporter', 'StatePath', 'Resume', 'PreflightOnly', 'ViaSupportApp', 'ConnectToInvardia', 'NoConnectToInvardia')) {
        if ($PSBoundParameters.ContainsKey($k)) { $pass[$k] = $PSBoundParameters[$k] }
    }
    # PRIVATE NETWORK: the network parameters, passed through unchanged
    foreach ($k in @('PrivateNetwork', 'VnetId', 'VnetName', 'AppsSubnetName', 'AppsSubnetPrefix', 'EndpointsSubnetName', 'EndpointsSubnetPrefix', 'PrivateDnsZonesResourceGroupId', 'HubVnetId', 'LinkZonesToHub', 'PeerToHub', 'InternalRanges', 'FirewallIp', 'WebAppAccess')) {
        if ($PSBoundParameters.ContainsKey($k)) { $pass[$k] = $PSBoundParameters[$k] }
    }
    # The edition comes from this copy (a given -Edition still wins for one release). The ring is passed only when given: the copy
    # loop above already carries a bound -UpdateRing, nothing else is added.
    if (-not "$($pass['Edition'])".Trim()) { $pass['Edition'] = $(if ("$script:PimInstallChannel" -eq 'pro') { 'Pro' } else { 'Community' }) }
    if ($WhatIfPreference) { $pass['WhatIf'] = $true }
    $installer = Join-Path $tree 'tools/setup/Install-PimManager.ps1'
    if ($proHandoff -and -not "$env:PIM_HANDOFF_TOKENS".Trim()) { $env:PIM_HANDOFF_TOKENS = $proHandoff }
    if ($SignInOnly) { Write-Host 'Only the last step: completing the sign-in of the PIM Manager that is already installed (-SignInOnly). Nothing is installed.' }
    try { if (-not $SignInOnly) { $launchCode = [int](@(& $RunInstaller $installer $pass) | Select-Object -Last 1) } }
    finally { if ($proHandoff) { $env:PIM_HANDOFF_TOKENS = $null; $proHandoff = $null } }
    if ($launchCode -ne 0) { Write-Host "Release files: $tree -- the same command with -Resume continues from here." -ForegroundColor Yellow }
    # ---------------------------------------------------------------- 3. the sign-in app: its scope and its consent, read back
    # The installation is done; without this part people lose their sign-in after about an hour. Never on -WhatIf / -PreflightOnly.
    if ($SignInOnly -and ($PreflightOnly -or $WhatIfPreference)) { Write-Host 'Preview: the last step would be done; nothing was changed.' -ForegroundColor Yellow }
    if ($launchCode -eq 0 -and $FinishSignIn -and -not $PreflightOnly -and -not $WhatIfPreference -and "$TenantId".Trim() -and "$SubscriptionId".Trim()) {
        $fin = & $FinishSignIn $tree
        if ($fin.ok) { Write-Host $(if (@($fin.changed).Count) { "The sign-in of the PIM Manager is completed ($(@($fin.changed) -join ' and '), read back)." } else { "The sign-in of the PIM Manager is complete." }) -ForegroundColor Green }
        else {
            if ($fin.canSignIn) {
                Write-Host "PIM Manager IS installed, and people can sign in. Only its last step is missing: until it is done, the sign-in is not renewed in the background and people must sign in again about every hour. The reason: $($fin.reason)." -ForegroundColor Red
                if ("$($fin.manual)".Trim()) { Write-Host "$($fin.manual)" -ForegroundColor Yellow }
                Write-Host 'To check it afterwards, or to let the set-up try this step again later, run the same command with -SignInOnly.' -ForegroundColor Yellow
            } else {
                Write-Host "PIM Manager IS installed. Only its last step is missing, so signing in may fail until it is done: $($fin.reason). To do only this step, run the same command again with -SignInOnly." -ForegroundColor Red
            }
            $launchCode = 1
        }
    }
    } while ($false)
} finally {
    Stop-PimScriptRun -Script 'Start-PimManagerInstall'   # "Log written: <path>" on every exit
}
$global:LASTEXITCODE = $launchCode
exit $launchCode
